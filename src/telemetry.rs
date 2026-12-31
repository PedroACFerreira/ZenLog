//! Strictly opt-in (`ZLOG_TELEMETRY=1`, off by default, zero network calls) local
//! invocation telemetry & `--stats` rollup under `~/.cache/zlog/v1/telemetry.jsonl`.

use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::sys::{
    JsonOut, cache_root_dir, create_private_dir_all, env_bool, is_symlink_or_junction,
    open_private_ro, open_private_rw, sanitize_tty_str, try_lock_bounded, verify_private_file,
};

const MAX_TELEMETRY_BYTES: u64 = 2 * 1024 * 1024;

fn is_valid_ident(s: &str) -> bool {
    (1..=32).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub fn telemetry_enabled() -> bool {
    env_bool("ZLOG_TELEMETRY") == Some(true)
}

pub fn telemetry_path() -> Option<PathBuf> {
    Some(cache_root_dir()?.join("telemetry.jsonl"))
}

fn with_telemetry_lock<R>(root: &Path, exclusive: bool, f: impl FnOnce() -> R) -> Option<R> {
    let lf = if exclusive {
        open_private_rw(&root.join("telemetry.lock"), false).ok()?
    } else {
        crate::sys::open_private_ro(&root.join("telemetry.lock")).map(|(f, _)| f)?
    };
    if !try_lock_bounded(&lf, exclusive, Duration::from_millis(250)) {
        return None;
    }
    let res = f();
    drop(lf);
    Some(res)
}

/// Appends one redacted summary record (never raw paths or log text) when `ZLOG_TELEMETRY=1`.
pub fn record_run(
    mode: &str,
    bytes_in: u64,
    events: u64,
    templates: usize,
    elapsed_us: u64,
    cache: &str,
) {
    if !telemetry_enabled() || !is_valid_ident(mode) || !is_valid_ident(cache) {
        return;
    }
    let Some(root) = cache_root_dir().filter(|r| create_private_dir_all(r).is_ok()) else { return };
    let _ = with_telemetry_lock(&root, true, || {
        let path = root.join("telemetry.jsonl");
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if is_symlink_or_junction(&meta) {
                return;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() != 1 || meta.uid() != crate::sys::euid() {
                    return;
                }
            }
            if meta.len() > MAX_TELEMETRY_BYTES {
                let bak = root.join("telemetry.jsonl.1");
                if fs::symlink_metadata(&bak).is_ok_and(|bm| is_symlink_or_junction(&bm)) {
                    return;
                }
                let _ = fs::remove_file(&bak);
                let _ = fs::rename(&path, &bak);
            }
        }
        let ts = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let line = format!(
            "{{\"ts\":{ts},\"mode\":\"{mode}\",\"bytes\":{bytes_in},\"events\":{events},\"templates\":{templates},\"us\":{elapsed_us},\"cache\":\"{cache}\"}}\n"
        );
        let mut opts = fs::OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        if let Ok(mut f) = opts.open(&path)
            && verify_private_file(&f).is_some()
        {
            let _ = f.write_all(line.as_bytes());
        }
    });
}

fn fold_telemetry_file(path: &Path, acc: &mut [u64; 6], durs_us: &mut Vec<u64>) {
    let Some((f, _)) = open_private_ro(path) else { return };
    let mut raw = Vec::new();
    let _ = f.take(MAX_TELEMETRY_BYTES + 65_536).read_to_end(&mut raw);
    for raw_line in raw.split(|&b| b == b'\n') {
        let line_b = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let Ok(s) = core::str::from_utf8(line_b) else { continue };
        let st = s.trim_ascii();
        if !st.starts_with('{') || !st.ends_with('}') {
            continue;
        }
        let (Some(_mode), Some(cache)) =
            (extract_ident_field(st, "\"mode\":\""), extract_ident_field(st, "\"cache\":\""))
        else {
            continue;
        };
        let fv = |k| extract_u64_field(st, k).unwrap_or(0);
        let u = fv("\"us\":");
        acc[0] += 1;
        acc[1] += fv("\"bytes\":");
        acc[2] += fv("\"events\":");
        acc[3] += fv("\"templates\":");
        acc[4] += u;
        acc[5] += u64::from(matches!(cache, "hit" | "append_hit" | "append_delta"));
        if durs_us.len() < 262_144 {
            durs_us.push(u);
        }
    }
}

fn fmt_ms(us: u64) -> String {
    if us % 1000 == 0 { (us / 1000).to_string() } else { format!("{:.2}", us as f64 / 1000.0) }
}

pub fn render_stats(json: bool, out: &mut dyn Write) -> io::Result<()> {
    let enabled = telemetry_enabled();
    let Some(path) = telemetry_path() else {
        return if json {
            let mut j = JsonOut::new();
            j.obj(|o| {
                o.v1()
                    .bool("telemetry_enabled", enabled)
                    .str("error", "cache_unavailable")
                    .num("runs", 0);
            });
            j.finish_line(out)
        } else {
            writeln!(out, "zlog stats: cache directory unavailable")
        };
    };
    let (mut acc, mut durs) = ([0u64; 6], Vec::new());
    if let Some(root) = path.parent() {
        let rot = root.join("telemetry.jsonl.1");
        if fs::symlink_metadata(&path).is_ok() || fs::symlink_metadata(&rot).is_ok() {
            let mut fold_both = || {
                fold_telemetry_file(&rot, &mut acc, &mut durs);
                fold_telemetry_file(&path, &mut acc, &mut durs);
            };
            if fs::symlink_metadata(root.join("telemetry.lock")).is_ok() {
                if with_telemetry_lock(root, false, &mut fold_both).is_none() {
                    fold_both();
                }
            } else {
                fold_both();
            }
        }
    }
    durs.sort_unstable();
    let pct_us = |pct: usize| -> u64 {
        if durs.is_empty() { 0 } else { durs[(durs.len() * pct).div_ceil(100).saturating_sub(1)] }
    };
    let [runs, bytes, events, templates, us, hits] = acc;
    let (total_s, p50_s, p95_s) = (
        sanitize_tty_str(&fmt_ms(us), true),
        sanitize_tty_str(&fmt_ms(pct_us(50)), true),
        sanitize_tty_str(&fmt_ms(pct_us(95)), true),
    );
    let saved = events.saturating_mul(25).saturating_sub(runs.saturating_mul(450));
    if json {
        let mut j = JsonOut::new();
        j.obj(|o| {
            o.v1()
                .bool("telemetry_enabled", enabled)
                .num("runs", runs)
                .num("bytes_scanned", bytes)
                .num("events_collapsed", events)
                .num("templates_emitted", templates)
                .num("cache_hits", hits)
                .num("total_ms", &total_s)
                .num("p50_ms", &p50_s)
                .num("p95_ms", &p95_s)
                .num("est_tokens_saved", saved);
        });
        j.finish_line(out)
    } else {
        let st = if enabled {
            "ENABLED via ZLOG_TELEMETRY=1"
        } else {
            "OFF by default (set ZLOG_TELEMETRY=1 to record)"
        };
        let mib = bytes as f64 / (1024.0 * 1024.0);
        writeln!(
            out,
            "zlog --stats (local opt-in telemetry: {st})\n  recorded runs:      {runs} (cache/append hits: {hits})\n  bytes distilled:    {mib:.2} MiB\n  events collapsed:   {events}\n  templates_emitted:  {templates}\n  total_ms:           {total_s} (p50: {p50_s} ms, p95: {p95_s} ms)\n  est. tokens saved:  ~{saved}"
        )
    }
}

fn extract_u64_field(line: &str, key: &str) -> Option<u64> {
    let tail = &line.as_bytes()[line.find(key)? + key.len()..];
    let len = tail.iter().take_while(|b| b.is_ascii_digit()).count();
    core::str::from_utf8(&tail[..len]).ok()?.parse().ok()
}

fn extract_ident_field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let rest = &line[line.find(key)? + key.len()..];
    let val = &rest[..rest.find('"')?];
    is_valid_ident(val).then_some(val)
}
