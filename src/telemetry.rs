//! Strictly opt-in (`ZLOG_TELEMETRY=1`, off by default, zero network calls) local
//! invocation telemetry & `--stats` rollup under `~/.cache/zlog/v1/telemetry.jsonl`.

use std::{
    fs,
    io::{self, Read, Write},
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use crate::sys::{
    JsonOut, cache_root_dir, create_private_dir_all, is_symlink_or_junction, open_private_ro,
    verify_private_file,
};

const MAX_TELEMETRY_BYTES: u64 = 2 * 1024 * 1024;

pub fn telemetry_enabled() -> bool {
    std::env::var_os("ZLOG_TELEMETRY").is_some_and(|v| v == "1" || v == "true")
}

pub fn telemetry_path() -> Option<PathBuf> {
    Some(cache_root_dir()?.join("telemetry.jsonl"))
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
    if !telemetry_enabled() {
        return;
    }
    let Some(root) = cache_root_dir().filter(|r| create_private_dir_all(r).is_ok()) else { return };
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
            let _ = fs::rename(&path, bak);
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
}

pub fn render_stats(json: bool, out: &mut dyn Write) -> io::Result<()> {
    let enabled = telemetry_enabled();
    let Some(path) = telemetry_path() else {
        return if json {
            writeln!(
                out,
                "{{\"telemetry_enabled\":{enabled},\"error\":\"cache_unavailable\",\"runs\":0}}"
            )
        } else {
            writeln!(out, "zlog stats: cache directory unavailable")
        };
    };
    let [mut runs, mut bytes, mut events, mut templates, mut us, mut hits] = [0u64; 6];
    if let Some((f, _)) = open_private_ro(&path) {
        let mut raw = String::new();
        let _ = f.take(MAX_TELEMETRY_BYTES + 4096).read_to_string(&mut raw);
        for line in raw.lines() {
            let f = |k| extract_u64_field(line, k).unwrap_or(0);
            (runs, bytes, events) = (runs + 1, bytes + f("\"bytes\":"), events + f("\"events\":"));
            (templates, us) = (templates + f("\"templates\":"), us + f("\"us\":"));
            hits += u64::from(
                line.contains("\"cache\":\"hit\"") || line.contains("\"cache\":\"append_delta\""),
            );
        }
    }
    let saved = events.saturating_mul(25).saturating_sub(runs.saturating_mul(450));
    if json {
        let mut j = JsonOut::new();
        j.obj(|o| {
            o.bool("telemetry_enabled", enabled).num("runs", runs).num("bytes_scanned", bytes);
            o.num("events_collapsed", events).num("templates_emitted", templates);
            o.num("cache_hits", hits).num("total_ms", us / 1000).num("est_tokens_saved", saved);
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
            "zlog --stats (local opt-in telemetry: {st})\n  recorded runs:      {runs} (cache/append hits: {hits})\n  bytes distilled:    {mib:.2} MiB\n  events collapsed:   {events}\n  est. tokens saved:  ~{saved}"
        )
    }
}

fn extract_u64_field(line: &str, key: &str) -> Option<u64> {
    let tail = &line.as_bytes()[line.find(key)? + key.len()..];
    let len = tail.iter().take_while(|b| b.is_ascii_digit()).count();
    core::str::from_utf8(&tail[..len]).ok()?.parse().ok()
}
