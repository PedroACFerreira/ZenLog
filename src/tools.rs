//! Operational lifecycle & self-diagnostic tools:
//! `--doctor`, `--verify <target>`, `--bench`, and `--uninstall [--purge]`.

use std::{
    fs,
    io::{self, Write},
    path::Path,
    time::Instant,
};

use crate::{
    agents::{count_unmodified_wired_agents, discover_agents, unwire_all_agents},
    around_diff::find_companion_bin,
    rank::build_flight_digest,
    self_update::{
        autoupdate_config_path, autoupdate_last_error, doctor_autoupdate_summary,
        sweep_stale_update_dirs,
    },
    simd::simd_tier_name,
    stream::{
        HandoffNotice, ScanFilter, collect_log_files_list, open_decoded_reader, probe_path_handoff,
        rel_file_label, scan_reader_streaming, scan_target_path,
    },
    sys::{JsonOut, cache_root_dir, peak_rss_kib, sanitize_tty_str},
};

pub const REPO_SLUG: &str = "PedroACFerreira/ZenLog";

pub fn run_doctor(json: bool, out: &mut dyn Write) -> io::Result<()> {
    let simd = simd_tier_name();
    let (zrg, zpeek) = (find_companion_bin("zrg"), find_companion_bin("zpeek"));
    let zfd = find_companion_bin("zfd").or_else(|| find_companion_bin("zf"));
    let (cache_dir, agents) = (cache_root_dir(), discover_agents());
    let wired = agents.iter().filter(|a| a.skill_wired).count();
    let installed = agents.iter().filter(|a| a.root_present).count();
    let exe = std::env::current_exe().unwrap_or_default();
    let (autoupdate, last_err) = (
        doctor_autoupdate_summary(&fs::canonicalize(&exe).unwrap_or(exe)),
        autoupdate_last_error(),
    );
    if json {
        let mut j = JsonOut::new();
        j.obj(|o| {
            let cd = cache_dir.as_ref().map_or_else(String::new, |p| p.display().to_string());
            o.v1()
                .str("repo", REPO_SLUG)
                .str("version", env!("CARGO_PKG_VERSION"))
                .str("simd", simd)
                .str("cache_dir", &cd)
                .str("auto_update", &autoupdate)
                .opt_str("auto_update_last_error", last_err.as_deref())
                .field_obj("companions", |c| {
                    c.bool("zpeek", zpeek.is_some())
                        .bool("zrg", zrg.is_some())
                        .bool("zfd", zfd.is_some());
                })
                .num("agents_installed", installed)
                .num("agents_wired", wired);
        });
        return j.finish_line(out);
    }
    let fmt_o = |p: Option<std::path::PathBuf>, fb: &str| {
        p.map_or_else(|| fb.into(), |x| sanitize_tty_str(&x.display().to_string(), true))
    };
    let (ver, au) = (env!("CARGO_PKG_VERSION"), sanitize_tty_str(&autoupdate, true));
    let (cr, zp, zr, zf) = (
        fmt_o(cache_dir, "unavailable"),
        fmt_o(zpeek, "missing"),
        fmt_o(zrg, "missing"),
        fmt_o(zfd, "missing"),
    );
    writeln!(
        out,
        "zlog {ver} --doctor\n  simd backend:    {simd}\n  cache root:      {cr}\n  auto-update:     {au}\n  companions:      zpeek={zp}  zrg={zr}  zfd={zf}\n  agent skills:    {wired}/{installed} installed agents wired"
    )
}

fn scan_uncached(path: &Path, max_threads: usize) -> io::Result<crate::stream::ScanOutcome> {
    let _ = crate::stream::take_stdin_handoff();
    scan_target_path(path, &ScanFilter { use_cache: false, max_threads, ..Default::default() })
        .map_err(|e| match e {
            Ok(notice) => {
                let reason = match &notice {
                    HandoffNotice::SuggestZpeek { reason, .. }
                    | HandoffNotice::RefuseBinary { reason } => *reason,
                };
                crate::stream::stash_stdin_handoff(notice);
                io::Error::new(io::ErrorKind::InvalidInput, format!("{}: {reason}", path.display()))
            }
            Err(ioe) => io::Error::new(ioe.kind(), format!("{}: {ioe}", path.display())),
        })
}

/// Differential self-check (`--verify [file|dir]`): compares parallel vs sequential ground truth.
pub fn run_verify(target: Option<&Path>, json: bool, out: &mut dyn Write) -> io::Result<bool> {
    if let Some(path) = target {
        if path == Path::new("-") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--verify requires a file or directory path, not stdin",
            ));
        }
        let (par, seq) = if path.is_dir() {
            let par = scan_uncached(path, 4)?;
            let walk = collect_log_files_list(path)?;
            let mut seq = crate::drain::DrainState::new();
            seq.skipped_files += walk.skipped_files;
            seq.unreadable_files += walk.unreadable_files;
            let mut cum_lines = 0u64;
            for fp in &walk.files {
                if probe_path_handoff(fp).is_some() {
                    continue;
                }
                match open_decoded_reader(fp) {
                    Ok(mut rdr) => {
                        let (fst, _) = scan_reader_streaming(&mut rdr, 0, &ScanFilter::default());
                        seq.merge_next_file(fst, &rel_file_label(path, fp), &mut cum_lines);
                    }
                    Err(_) => seq.unreadable_files += 1,
                }
            }
            (par, seq)
        } else {
            let par = scan_uncached(path, 4)?;
            let (seq, _) =
                scan_reader_streaming(&mut open_decoded_reader(path)?, 0, &ScanFilter::default());
            (par, seq)
        };
        fn ff_k(s: &crate::drain::DrainState) -> Option<(u64, &str)> {
            s.first_failure.as_ref().map(|x| (x.line_no, x.summary.as_str()))
        }
        let (pe, se) = (par.state.total_events, seq.total_events);
        let ok = (
            pe,
            par.state.total_lines_in_events,
            par.state.physical_lines(),
            par.state.level_counts,
            ff_k(&par.state),
        ) == (
            se,
            seq.total_lines_in_events,
            seq.physical_lines(),
            seq.level_counts,
            ff_k(&seq),
        );
        if json {
            let ffl = par.state.first_failure.as_ref().map(|x| x.line_no);
            let mut j = JsonOut::new();
            j.obj(|o| {
                o.v1()
                    .bool("verified", ok)
                    .num("parallel_events", pe)
                    .num("sequential_events", se)
                    .opt_num("first_failure_line", ffl);
            });
            j.finish_line(out)?;
        } else {
            let (tag, disp) = (
                if ok { "OK" } else { "MISMATCH" },
                sanitize_tty_str(&path.display().to_string(), true),
            );
            writeln!(
                out,
                "zlog --verify {disp}: {tag} (events: parallel={pe} vs sequential={se})"
            )?;
        }
        return Ok(ok);
    }
    let mut syn = Vec::with_capacity(600 * 1024);
    for i in 0..8_000u32 {
        if i == 5_432 {
            syn.extend_from_slice(b"2026-12-29T12:05:19.012Z ERROR [shard 7] upstream timeout after 3000ms\n  at db::pool::acquire (src/pool.rs:91)\n  at api::handle (src/api.rs:44)\n");
        } else {
            let _ = writeln!(
                syn,
                "2026-12-29T12:00:{:02}.100Z WARN [shard {}] retry in 2.1s",
                i % 60,
                i % 32
            );
        }
    }
    let (st, _) = scan_reader_streaming(&mut io::Cursor::new(&syn), 0, &ScanFilter::default());
    let d = build_flight_digest("selftest".into(), syn.len() as u64, &st, 36, "mem", None);
    let ok = st.total_events == 8_000
        && st.clusters.len() == 2
        && d.first_failure.as_ref().is_some_and(|ff| ff.line_no == 5_433);
    if json {
        let ffl = d.first_failure.as_ref().map_or(0, |f| f.line_no);
        let mut j = JsonOut::new();
        j.obj(|o| {
            o.v1()
                .bool("verified", ok)
                .num("events", st.total_events)
                .num("templates", st.clusters.len())
                .num("first_failure_line", ffl);
        });
        j.finish_line(out)?;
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
pub fn run_bench(
    target: Option<&Path>,
    threads: usize,
    json: bool,
    out: &mut dyn Write,
) -> io::Result<()> {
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
                o.v1();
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
        let r = scan_uncached(path, threads)?;
        let (evs, tpls) = (r.state.total_events, r.state.clusters.len());
        return emit(Some(&r.label), r.bytes_total, evs, tpls, t0.elapsed().as_secs_f64(), out);
    }
    let (mut block, mut i) = (Vec::with_capacity(256 * 1024), 0u32);
    while block.len() + 96 <= 256 * 1024 {
        let (s, w, b, lat) = (i % 60, i % 16, 1000 + i, 12 + (i % 40));
        let _ = writeln!(
            block,
            "2026-12-29T12:00:{s:02}.123Z INFO [worker-{w}] processed batch={b} latency={lat}ms"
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
    let nb = (block.len() * iters) as u64;
    emit(None, nb, st.total_events, st.clusters.len(), t0.elapsed().as_secs_f64(), out)
}

pub fn run_uninstall(purge_cache: bool, out: &mut dyn Write) -> io::Result<()> {
    run_uninstall_opts(purge_cache, false, false, out)
}

pub fn run_uninstall_opts(
    purge_cache: bool,
    json: bool,
    dry_run: bool,
    out: &mut dyn Write,
) -> io::Result<()> {
    let is_real_dir = |p: &Path| crate::sys::is_owned_real_dir(p);
    let is_real_file = |p: &Path| {
        fs::symlink_metadata(p)
            .is_ok_and(|m| m.is_file() && !crate::sys::is_symlink_or_junction(&m))
    };
    let would_unwire = count_unmodified_wired_agents();
    let unwired = if dry_run {
        0
    } else if json {
        unwire_all_agents(false, &mut io::sink())?
    } else {
        unwire_all_agents(false, out)?
    };
    if dry_run && !json && would_unwire > 0 {
        writeln!(out, "[dry-run] unwire {would_unwire} coding-agent SKILL.md file(s)")?;
    }

    let mut cache_disp: Option<String> = None;
    let (mut cache_purged, mut would_purge) = (false, false);
    if purge_cache {
        if !dry_run
            && !crate::self_update::is_config_dir_symlinked()
            && let Some(cfg) = autoupdate_config_path()
            && is_real_file(&cfg)
        {
            let _ = fs::remove_file(&cfg);
            if let Some(dir) = cfg.parent().filter(|d| is_real_dir(d)) {
                let _ = fs::remove_dir(dir);
            }
        }
        if let Some(root) = cache_root_dir() {
            cache_disp = Some(sanitize_tty_str(&root.display().to_string(), true));
            if is_real_dir(&root) {
                would_purge = true;
                if !dry_run {
                    cache_purged = true;
                    sweep_stale_update_dirs(&root);
                    for ent in fs::read_dir(&root).into_iter().flatten().flatten() {
                        let p = ent.path();
                        let Some(name) = ent.file_name().to_str().map(str::to_owned) else {
                            continue;
                        };
                        if name.starts_with("update-tmp.") && is_real_dir(&p) {
                            let _ = fs::remove_dir_all(&p);
                        } else if crate::sys::is_zlog_cache_artifact(&name) && is_real_file(&p) {
                            let _ = fs::remove_file(&p);
                        }
                    }
                    let _ = fs::remove_dir(&root);
                }
            }
            if !dry_run
                && let Some(parent) = root.parent().filter(|p| {
                    p.file_name().and_then(|s| s.to_str()) == Some("zlog") && is_real_dir(p)
                })
            {
                for ent in fs::read_dir(parent).into_iter().flatten().flatten() {
                    let p = ent.path();
                    if ent.file_name().to_str().is_some_and(|s| {
                        s.starts_with("telemetry.")
                            || s.starts_with("zlog.key")
                            || s.contains(".retire.")
                    }) && is_real_file(&p)
                    {
                        let _ = fs::remove_file(&p);
                    }
                }
                let _ = fs::remove_dir(parent);
            }
            if !json {
                let pfx = if dry_run { "[dry-run] purge" } else { "zlog --uninstall: purged" };
                writeln!(
                    out,
                    "{pfx} zlog cache entries in {}",
                    cache_disp.as_deref().unwrap_or("")
                )?;
            }
        }
    }

    let mut bin_disp: Option<String> = None;
    let (mut bin_removed, mut would_remove_bin) = (false, false);
    if let Ok(exe) = std::env::current_exe() {
        let name = exe.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let disp = sanitize_tty_str(&exe.display().to_string(), true);
        let can_rm_exe = matches!(name, "zlog" | "zlog.exe")
            && is_real_file(&exe)
            && !crate::self_update::is_package_managed_binary(&exe)
            && {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    fs::symlink_metadata(&exe).is_ok_and(|m| m.uid() == crate::sys::euid())
                        && exe.parent().and_then(|d| fs::metadata(d).ok()).is_some_and(|dm| {
                            dm.uid() == crate::sys::euid() && (dm.mode() & 0o200) != 0
                        })
                }
                #[cfg(not(unix))]
                {
                    true
                }
            };
        if can_rm_exe {
            bin_disp = Some(disp.clone());
            would_remove_bin = true;
            if dry_run {
                if !json {
                    writeln!(out, "[dry-run] remove binary {disp}")?;
                }
            } else {
                #[cfg(windows)]
                if let Some(dir) = exe.parent().filter(|d| is_real_dir(d)) {
                    let retired = dir.join(format!(".zlog.exe.old.{}", std::process::id()));
                    let _ = fs::remove_file(&retired);
                    if fs::rename(&exe, &retired).is_ok() {
                        let _ = fs::remove_file(&retired);
                        bin_removed = true;
                    }
                }
                if !bin_removed && fs::remove_file(&exe).is_ok() {
                    bin_removed = true;
                }
                if !json {
                    if bin_removed {
                        writeln!(out, "zlog --uninstall: removed binary {disp}")?;
                    } else {
                        writeln!(out, "zlog --uninstall: binary location is {disp}")?;
                    }
                }
            }
        } else if !json {
            writeln!(out, "zlog --uninstall: binary location is {disp}")?;
        }
    }
    if json {
        let mut j = JsonOut::new();
        j.obj(|o| {
            o.v1()
                .bool("dry_run", dry_run)
                .num("agents_unwired", unwired)
                .bool("purged", cache_purged)
                .bool("cache_purged", cache_purged)
                .opt_str("cache_dir", cache_disp.as_deref())
                .bool("binary_removed", bin_removed)
                .opt_str("binary_path", bin_disp.as_deref())
                .num("would_unwire_agents", would_unwire)
                .bool("would_purge", would_purge)
                .bool("would_remove_binary", would_remove_bin);
        });
        j.finish_line(out)?;
    }
    Ok(())
}
