//! Operational lifecycle & self-diagnostic tools:
//! `--doctor`, `--verify <target>`, `--bench`, and `--uninstall [--purge]`.

use std::{
    fs,
    io::{self, Write},
    path::Path,
    time::Instant,
};

use crate::{
    agents::{discover_agents, unwire_all_agents},
    around_diff::find_companion_bin,
    rank::build_flight_digest,
    self_update::{autoupdate_config_path, doctor_autoupdate_summary, sweep_stale_update_dirs},
    simd::simd_tier_name,
    stream::{ScanFilter, open_decoded_reader, scan_reader_streaming, scan_target_path},
    sys::{JsonOut, cache_root_dir, peak_rss_kib, sanitize_tty_str},
};

pub const REPO_SLUG: &str = "PedroACFerreira/ZenLog";

pub fn run_doctor(json: bool, out: &mut dyn Write) -> io::Result<()> {
    let simd = simd_tier_name();
    let zrg = find_companion_bin("zrg");
    let zpeek = find_companion_bin("zpeek");
    let zfd = find_companion_bin("zfd").or_else(|| find_companion_bin("zf"));
    let cache_dir = cache_root_dir();
    let agents = discover_agents();
    let wired_agents = agents.iter().filter(|a| a.skill_wired).count();
    let installed_agents = agents.iter().filter(|a| a.root_present).count();
    let exe = std::env::current_exe().unwrap_or_default();
    let autoupdate = doctor_autoupdate_summary(&fs::canonicalize(&exe).unwrap_or(exe));

    if json {
        let mut j = JsonOut::new();
        j.obj(|o| {
            o.str("tool", "zlog")
                .str("repo", REPO_SLUG)
                .str("version", env!("CARGO_PKG_VERSION"))
                .str("simd", simd)
                .str(
                    "cache_dir",
                    &cache_dir.as_ref().map_or_else(String::new, |p| p.display().to_string()),
                )
                .str("auto_update", &autoupdate)
                .field_obj("companions", |c| {
                    c.bool("zpeek", zpeek.is_some())
                        .bool("zrg", zrg.is_some())
                        .bool("zfd", zfd.is_some());
                })
                .num("agents_installed", installed_agents)
                .num("agents_wired", wired_agents);
        });
        return j.finish_line(out);
    }

    let fmt_opt = |p: Option<std::path::PathBuf>, fallback: &str| {
        p.map_or_else(|| fallback.into(), |x| sanitize_tty_str(&x.display().to_string(), true))
    };
    writeln!(out, "zlog {} --doctor", env!("CARGO_PKG_VERSION"))?;
    writeln!(out, "  simd backend:    {simd}")?;
    writeln!(out, "  cache root:      {}", fmt_opt(cache_dir, "unavailable"))?;
    writeln!(out, "  auto-update:     {}", sanitize_tty_str(&autoupdate, true))?;
    writeln!(
        out,
        "  companions:      zpeek={}  zrg={}  zfd={}",
        fmt_opt(zpeek, "missing"),
        fmt_opt(zrg, "missing"),
        fmt_opt(zfd, "missing"),
    )?;
    writeln!(out, "  agent skills:    {wired_agents}/{installed_agents} installed agents wired")
}

fn scan_uncached(path: &Path, max_threads: usize) -> io::Result<crate::stream::ScanOutcome> {
    scan_target_path(path, &ScanFilter { use_cache: false, max_threads, ..Default::default() })
        .map_err(|e| match e {
            Ok(n) => io::Error::new(io::ErrorKind::InvalidInput, format!("{n:?}")),
            Err(ioe) => ioe,
        })
}

/// Differential self-check (`--verify [file]`): compares parallel `pread` vs sequential ground truth.
pub fn run_verify(target: Option<&Path>, json: bool, out: &mut dyn Write) -> io::Result<bool> {
    if let Some(path) = target {
        let par = scan_uncached(path, 8)?;
        let mut seq_rdr = open_decoded_reader(path)?;
        let (seq, _) = scan_reader_streaming(&mut seq_rdr, 0, &ScanFilter::default());
        fn ff_key(s: &crate::drain::DrainState) -> Option<(u64, &str)> {
            s.first_failure.as_ref().map(|x| (x.line_no, x.summary.as_str()))
        }
        let ok = (par.state.total_events, par.state.total_lines_in_events, par.state.level_counts)
            == (seq.total_events, seq.total_lines_in_events, seq.level_counts)
            && ff_key(&par.state) == ff_key(&seq);
        if json {
            let mut j = JsonOut::new();
            j.obj(|o| {
                o.bool("verified", ok)
                    .num("parallel_events", par.state.total_events)
                    .num("sequential_events", seq.total_events)
                    .opt_num(
                        "first_failure_line",
                        par.state.first_failure.as_ref().map(|x| x.line_no),
                    );
            });
            j.finish_line(out)?;
        } else {
            let tag = if ok { "OK" } else { "MISMATCH" };
            let disp = sanitize_tty_str(&path.display().to_string(), true);
            writeln!(
                out,
                "zlog --verify {disp}: {tag} (events: parallel={} vs sequential={})",
                par.state.total_events, seq.total_events
            )?;
        }
        return Ok(ok);
    }

    let mut synthetic = Vec::with_capacity(600 * 1024);
    for i in 0..8_000u32 {
        let line = if i == 5_432 {
            "2026-12-29T12:05:19.012Z ERROR [shard 7] upstream timeout after 3000ms\n  at db::pool::acquire (src/pool.rs:91)\n  at api::handle (src/api.rs:44)\n".to_string()
        } else {
            format!("2026-12-29T12:00:{:02}.100Z WARN [shard {}] retry in 2.1s\n", i % 60, i % 32)
        };
        synthetic.extend_from_slice(line.as_bytes());
    }
    let (st, _) =
        scan_reader_streaming(&mut io::Cursor::new(&synthetic), 0, &ScanFilter::default());
    let digest =
        build_flight_digest("selftest".into(), synthetic.len() as u64, &st, 36, "mem", None);
    let ok = st.total_events == 8_000
        && st.clusters.len() == 2
        && digest.first_failure.as_ref().is_some_and(|ff| ff.line_no == 5_433);
    if json {
        let ffl = digest.first_failure.as_ref().map_or(0, |f| f.line_no);
        writeln!(
            out,
            "{{\"verified\":{ok},\"events\":{},\"templates\":{},\"first_failure_line\":{ffl}}}",
            st.total_events,
            st.clusters.len()
        )?;
    } else {
        let tag = if ok { "OK" } else { "FAILED" };
        writeln!(
            out,
            "zlog --verify (built-in 8,000-event self-test): {tag} (2 templates, first_failure=L5433)"
        )?;
    }
    Ok(ok)
}

/// Built-in streaming throughput micro-benchmark (`--bench [target]`).
pub fn run_bench(target: Option<&Path>, json: bool, out: &mut dyn Write) -> io::Result<()> {
    let emit = |lbl: Option<&str>,
                b: u64,
                evs: u64,
                tpls: usize,
                secs: f64,
                out: &mut dyn Write| {
        let (mib, ms, rss_mib) =
            (b as f64 / 1048576.0, secs * 1000.0, peak_rss_kib() as f64 / 1024.0);
        let mib_s = mib / secs.max(1e-9);
        if json {
            let mut j = JsonOut::new();
            j.obj(|o| {
                match lbl {
                    Some(t) => o.str("target", t).num("bytes", b),
                    None => o.num("synthetic_bytes", b),
                };
                o.num("events", evs)
                    .num("templates", tpls)
                    .num("ms", format_args!("{ms:.2}"))
                    .num("mib_per_sec", format_args!("{mib_s:.1}"))
                    .num("peak_rss_mib", format_args!("{rss_mib:.2}"));
            });
            return j.finish_line(out);
        }
        match lbl {
            Some(t) => writeln!(
                out,
                "zlog --bench {t}: {mib:.1} MiB in {ms:.2} ms ({mib_s:.0} MiB/s | {evs} events -> {tpls} templates | Peak RSS {rss_mib:.2} MiB)"
            ),
            None => writeln!(
                out,
                "zlog --bench (in-memory {mib:.1} MiB single-core): {ms:.2} ms ({mib_s:.0} MiB/s | {evs} events -> {tpls} template | Peak RSS {rss_mib:.2} MiB)"
            ),
        }
    };
    if let Some(path) = target {
        let t0 = Instant::now();
        let r = scan_uncached(path, 0)?;
        return emit(
            Some(&r.label),
            r.bytes_total,
            r.state.total_events,
            r.state.clusters.len(),
            t0.elapsed().as_secs_f64(),
            out,
        );
    }
    let (mut block, mut i) = (Vec::with_capacity(256 * 1024), 0u32);
    while block.len() + 96 <= 256 * 1024 {
        let _ = writeln!(
            block,
            "2026-12-29T12:00:{:02}.123Z INFO [worker-{}] processed batch={} latency={}ms",
            i % 60,
            i % 16,
            1000 + i,
            12 + (i % 40)
        );
        i += 1;
    }
    struct RepeatSlice<'a>(&'a [u8], usize, usize);
    impl io::Read for RepeatSlice<'_> {
        fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
            if self.1 == 0 {
                return Ok(0);
            }
            let n = (self.0.len() - self.2).min(dst.len());
            dst[..n].copy_from_slice(&self.0[self.2..self.2 + n]);
            self.2 += n;
            if self.2 >= self.0.len() {
                (self.2, self.1) = (0, self.1 - 1);
            }
            Ok(n)
        }
    }
    let (iters, t0) = (128usize, Instant::now());
    let (st, _) =
        scan_reader_streaming(&mut RepeatSlice(&block, iters, 0), 0, &ScanFilter::default());
    emit(
        None,
        (block.len() * iters) as u64,
        st.total_events,
        st.clusters.len(),
        t0.elapsed().as_secs_f64(),
        out,
    )
}

pub fn run_uninstall(purge_cache: bool, out: &mut dyn Write) -> io::Result<()> {
    let _ = unwire_all_agents(false, out)?;
    if purge_cache {
        if let Some(cfg) = autoupdate_config_path() {
            let _ = fs::remove_file(&cfg);
            if let Some(dir) = cfg.parent() {
                let _ = fs::remove_dir(dir);
            }
        }
        if let Some(root) = cache_root_dir() {
            sweep_stale_update_dirs(&root);
            for ent in fs::read_dir(&root).into_iter().flatten().flatten() {
                let name = ent.file_name();
                let Some(s) = name.to_str() else { continue };
                let is_ckpt = s.starts_with("ckpt-") && s.ends_with(".zlidx");
                let is_known = ["zlog.key", "telemetry.jsonl", "autoupdate.", ".zlog-tmp-"]
                    .iter()
                    .any(|p| s.starts_with(p));
                let is_tmp = s.contains(".tmp.")
                    && [".ckpt-", ".zlog.key.", ".telemetry.", ".autoupdate."]
                        .iter()
                        .any(|p| s.starts_with(p));
                if is_ckpt || is_known || is_tmp {
                    let _ = fs::remove_file(ent.path());
                }
            }
            let _ = fs::remove_dir(&root);
            if let Some(parent) =
                root.parent().filter(|p| p.file_name().and_then(|s| s.to_str()) == Some("zlog"))
            {
                for ent in fs::read_dir(parent).into_iter().flatten().flatten() {
                    if ent.file_name().to_str().is_some_and(|s| {
                        s.starts_with("telemetry.jsonl") || s.starts_with("zlog.key")
                    }) {
                        let _ = fs::remove_file(ent.path());
                    }
                }
                let _ = fs::remove_dir(parent);
            }
            writeln!(
                out,
                "zlog --uninstall: purged zlog cache entries in {}",
                sanitize_tty_str(&root.display().to_string(), true)
            )?;
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        let name = exe.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let disp = sanitize_tty_str(&exe.display().to_string(), true);
        if matches!(name, "zlog" | "zlog.exe") {
            #[cfg(windows)]
            if let Some(dir) = exe.parent() {
                let retired = dir.join(format!(".zlog.exe.old.{}", std::process::id()));
                let _ = fs::remove_file(&retired);
                if fs::rename(&exe, &retired).is_ok() {
                    let _ = fs::remove_file(&retired);
                    writeln!(out, "zlog --uninstall: removed binary {disp}")?;
                    return Ok(());
                }
            }
            if fs::remove_file(&exe).is_ok() {
                writeln!(out, "zlog --uninstall: removed binary {disp}")?;
                return Ok(());
            }
        }
        writeln!(out, "zlog --uninstall: binary location is {disp}")?;
    }
    Ok(())
}
