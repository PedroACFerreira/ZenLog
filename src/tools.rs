//! Operational lifecycle & self-diagnostic tools:
//! `--doctor`, `--verify <target>`, `--bench`, `--update`, and `--uninstall [--purge]`.

use std::{
    fs,
    io::{self, Write},
    path::Path,
    process::{Command, Stdio},
    time::Instant,
};

use crate::{
    agents::{discover_agents, unwire_all_agents},
    around_diff::find_companion_bin,
    rank::build_flight_digest,
    simd::simd_tier_name,
    stream::{MultiZstdReader, ScanFilter, scan_reader_streaming, scan_target_path},
    sys::{
        cache_root_dir, json_quote, open_regular_ro, peak_rss_kib, pread_full, sanitize_tty_str,
    },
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

    if json {
        writeln!(
            out,
            "{{\"tool\":\"zlog\",\"version\":{},\"simd\":{},\"cache_dir\":{},\"companions\":{{\"zpeek\":{},\"zrg\":{},\"zfd\":{}}},\"agents_installed\":{installed_agents},\"agents_wired\":{wired_agents}}}",
            json_quote(env!("CARGO_PKG_VERSION")),
            json_quote(simd),
            json_quote(&cache_dir.as_ref().map_or_else(String::new, |p| p.display().to_string())),
            zpeek.is_some(),
            zrg.is_some(),
            zfd.is_some(),
        )
    } else {
        writeln!(out, "zlog {} --doctor", env!("CARGO_PKG_VERSION"))?;
        writeln!(out, "  simd backend:    {simd}")?;
        writeln!(
            out,
            "  cache root:      {}",
            cache_dir.map_or_else(
                || "unavailable".into(),
                |p| sanitize_tty_str(&p.display().to_string(), true)
            )
        )?;
        writeln!(
            out,
            "  companions:      zpeek={}  zrg={}  zfd={}",
            zpeek.map_or_else(
                || "missing".into(),
                |p| sanitize_tty_str(&p.display().to_string(), true)
            ),
            zrg.map_or_else(
                || "missing".into(),
                |p| sanitize_tty_str(&p.display().to_string(), true)
            ),
            zfd.map_or_else(
                || "missing".into(),
                |p| sanitize_tty_str(&p.display().to_string(), true)
            ),
        )?;
        writeln!(
            out,
            "  agent skills:    {wired_agents}/{installed_agents} installed agents wired"
        )?;
        Ok(())
    }
}

/// Differential self-check (`--verify [file]`): compares parallel `pread` + `ZLOGIDX1` cache
/// against a pure single-threaded sequential stream to prove exact event & line parity.
pub fn run_verify(target: Option<&Path>, json: bool, out: &mut dyn Write) -> io::Result<bool> {
    if let Some(path) = target {
        let par = scan_target_path(
            path,
            &ScanFilter { use_cache: false, max_threads: 8, ..Default::default() },
        )
        .map_err(|e| match e {
            Ok(n) => io::Error::new(io::ErrorKind::InvalidInput, format!("{n:?}")),
            Err(ioe) => ioe,
        })?;
        let (file, _) = open_regular_ro(path)?;
        let mut head = [0u8; 4];
        let n_head = pread_full(&file, &mut head, 0)?;
        let mut seq_rdr: Box<dyn io::Read> = if n_head >= 2 && head[0..2] == [0x1f, 0x8b] {
            Box::new(flate2::read::MultiGzDecoder::new(file))
        } else if n_head >= 4
            && (head == [0x28, 0xb5, 0x2f, 0xfd]
                || (u32::from_le_bytes(head) & 0xFFFF_FFF0) == 0x184D_2A50)
        {
            Box::new(MultiZstdReader::new(io::BufReader::with_capacity(64 * 1024, file)))
        } else {
            Box::new(file)
        };
        let (seq, _) = scan_reader_streaming(&mut seq_rdr, 0, &ScanFilter::default());

        let ok = par.state.total_events == seq.total_events
            && par.state.total_lines_in_events == seq.total_lines_in_events
            && par.state.level_counts == seq.level_counts
            && par.state.first_failure.as_ref().map(|x| (x.line_no, &x.summary))
                == seq.first_failure.as_ref().map(|x| (x.line_no, &x.summary));
        if json {
            let ff_json = par
                .state
                .first_failure
                .as_ref()
                .map_or_else(|| "null".to_string(), |x| x.line_no.to_string());
            writeln!(
                out,
                "{{\"verified\":{ok},\"parallel_events\":{},\"sequential_events\":{},\"first_failure_line\":{ff_json}}}",
                par.state.total_events, seq.total_events,
            )?;
        } else {
            writeln!(
                out,
                "zlog --verify {}: {} (events: parallel={} vs sequential={})",
                sanitize_tty_str(&path.display().to_string(), true),
                if ok { "OK" } else { "MISMATCH" },
                par.state.total_events,
                seq.total_events,
            )?;
        }
        return Ok(ok);
    }

    // Built-in synthetic multi-chunk differential self-test (in-memory, zero disk writes)
    let mut synthetic = Vec::with_capacity(600 * 1024);
    for i in 0..8_000u32 {
        let line = if i == 5_432 {
            "2026-12-29T12:05:19.012Z ERROR [shard 7] upstream timeout after 3000ms\n  at db::pool::acquire (src/pool.rs:91)\n  at api::handle (src/api.rs:44)\n".to_string()
        } else {
            format!("2026-12-29T12:00:{:02}.100Z WARN [shard {}] retry in 2.1s\n", i % 60, i % 32)
        };
        synthetic.extend_from_slice(line.as_bytes());
    }
    let mut cur = io::Cursor::new(&synthetic);
    let (st, _) = scan_reader_streaming(&mut cur, 0, &ScanFilter::default());
    let digest =
        build_flight_digest("selftest".into(), synthetic.len() as u64, &st, 36, "mem", None);
    let ok = st.total_events == 8_000
        && st.clusters.len() == 2
        && digest.first_failure.as_ref().is_some_and(|ff| ff.line_no == 5_433);
    if json {
        writeln!(
            out,
            "{{\"verified\":{ok},\"events\":{},\"templates\":{},\"first_failure_line\":{}}}",
            st.total_events,
            st.clusters.len(),
            digest.first_failure.as_ref().map_or(0, |f| f.line_no)
        )?;
    } else {
        writeln!(
            out,
            "zlog --verify (built-in 8,000-event self-test): {} (2 templates, first_failure=L5433)",
            if ok { "OK" } else { "FAILED" }
        )?;
    }
    Ok(ok)
}

/// Built-in streaming throughput micro-benchmark (`--bench [target]`).
pub fn run_bench(target: Option<&Path>, json: bool, out: &mut dyn Write) -> io::Result<()> {
    if let Some(path) = target {
        let t0 = Instant::now();
        let res = scan_target_path(
            path,
            &ScanFilter { use_cache: false, max_threads: 0, ..Default::default() },
        )
        .map_err(|e| match e {
            Ok(n) => io::Error::new(io::ErrorKind::InvalidInput, format!("{n:?}")),
            Err(ioe) => ioe,
        })?;
        let elapsed = t0.elapsed();
        let mib = res.bytes_total as f64 / (1024.0 * 1024.0);
        let mib_s = mib / elapsed.as_secs_f64().max(1e-9);
        let rss_mib = peak_rss_kib() as f64 / 1024.0;
        if json {
            writeln!(
                out,
                "{{\"target\":{},\"bytes\":{},\"events\":{},\"templates\":{},\"ms\":{:.2},\"mib_per_sec\":{:.1},\"peak_rss_mib\":{:.2}}}",
                json_quote(&res.label),
                res.bytes_total,
                res.state.total_events,
                res.state.clusters.len(),
                elapsed.as_secs_f64() * 1000.0,
                mib_s,
                rss_mib
            )
        } else {
            writeln!(
                out,
                "zlog --bench {}: {:.1} MiB in {:.2} ms ({:.0} MiB/s | {} events -> {} templates | Peak RSS {:.2} MiB)",
                res.label,
                mib,
                elapsed.as_secs_f64() * 1000.0,
                mib_s,
                res.state.total_events,
                res.state.clusters.len(),
                rss_mib
            )
        }
    } else {
        // 32 MiB in-memory streaming probe through a single continuous Read adapter (zero per-iter buffer re-init)
        let mut block = Vec::with_capacity(256 * 1024);
        let mut i = 0u32;
        while block.len() + 96 <= 256 * 1024 {
            let line = format!(
                "2026-12-29T12:00:{:02}.123Z INFO [worker-{}] processed batch={} latency={}ms\n",
                i % 60,
                i % 16,
                1000 + i,
                12 + (i % 40)
            );
            block.extend_from_slice(line.as_bytes());
            i += 1;
        }
        struct RepeatSlice<'a> {
            buf: &'a [u8],
            rem_iters: usize,
            pos: usize,
        }
        impl std::io::Read for RepeatSlice<'_> {
            fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
                if self.rem_iters == 0 {
                    return Ok(0);
                }
                let avail = &self.buf[self.pos..];
                let n = avail.len().min(dst.len());
                dst[..n].copy_from_slice(&avail[..n]);
                self.pos += n;
                if self.pos >= self.buf.len() {
                    self.pos = 0;
                    self.rem_iters -= 1;
                }
                Ok(n)
            }
        }
        let iters = 128usize;
        let total_bytes = (block.len() * iters) as u64;
        let t0 = Instant::now();
        let mut rdr = RepeatSlice { buf: &block, rem_iters: iters, pos: 0 };
        let (st, _) = scan_reader_streaming(&mut rdr, 0, &ScanFilter::default());
        let elapsed = t0.elapsed();
        let mib = total_bytes as f64 / (1024.0 * 1024.0);
        let mib_s = mib / elapsed.as_secs_f64().max(1e-9);
        let rss_mib = peak_rss_kib() as f64 / 1024.0;
        if json {
            writeln!(
                out,
                "{{\"synthetic_bytes\":{total_bytes},\"events\":{},\"templates\":{},\"ms\":{:.2},\"mib_per_sec\":{:.1},\"peak_rss_mib\":{:.2}}}",
                st.total_events,
                st.clusters.len(),
                elapsed.as_secs_f64() * 1000.0,
                mib_s,
                rss_mib
            )
        } else {
            writeln!(
                out,
                "zlog --bench (in-memory {:.1} MiB single-core): {:.2} ms ({:.0} MiB/s | {} events -> {} template | Peak RSS {:.2} MiB)",
                mib,
                elapsed.as_secs_f64() * 1000.0,
                mib_s,
                st.total_events,
                st.clusters.len(),
                rss_mib
            )
        }
    }
}

pub fn run_self_update(out: &mut dyn Write) -> io::Result<()> {
    if std::env::var_os("ZLOG_OFFLINE").is_some_and(|v| v == "1") {
        writeln!(out, "zlog --update: skipped (ZLOG_OFFLINE=1)")?;
        return Ok(());
    }
    let api_url = format!("https://api.github.com/repos/{REPO_SLUG}/releases/latest");
    let probe = Command::new("curl")
        .args(["--proto", "=https", "--tlsv1.2", "-fsSL", "--max-time", "10", &api_url])
        .stdin(Stdio::null())
        .output();
    match probe {
        Ok(o) if o.status.success() => {
            let body = String::from_utf8_lossy(&o.stdout);
            let cur = format!("v{}", env!("CARGO_PKG_VERSION"));
            if body.contains(&format!("\"tag_name\":\"{cur}\""))
                || body.contains(&format!("\"tag_name\": \"{cur}\""))
            {
                writeln!(out, "zlog --update: already up to date ({cur}).")?;
            } else {
                writeln!(
                    out,
                    "zlog --update: new release available at https://github.com/{REPO_SLUG}/releases — re-run install.sh to verify SHA256SUMS and upgrade."
                )?;
            }
            Ok(())
        }
        _ => {
            writeln!(
                out,
                "zlog --update: release endpoint https://github.com/{REPO_SLUG}/releases is not reachable yet (current build: v{}).",
                env!("CARGO_PKG_VERSION")
            )
        }
    }
}

pub fn run_uninstall(purge_cache: bool, out: &mut dyn Write) -> io::Result<()> {
    let _ = unwire_all_agents(false, out)?;
    if purge_cache && let Some(root) = cache_root_dir() {
        // Leaf-only cleanup: NEVER call `remove_dir_all`! Delete only zlog's own leaf artifacts.
        if let Ok(rd) = fs::read_dir(&root) {
            for ent in rd.flatten() {
                let name = ent.file_name();
                let Some(s) = name.to_str() else { continue };
                if (s.starts_with("ckpt-") && s.ends_with(".zlidx"))
                    || s.starts_with("zlog.key")
                    || s.starts_with("telemetry.jsonl")
                    || s.starts_with(".zlog-tmp-")
                    || ((s.starts_with(".ckpt-")
                        || s.starts_with(".zlog.key.")
                        || s.starts_with(".telemetry."))
                        && s.contains(".tmp."))
                {
                    let _ = fs::remove_file(ent.path());
                }
            }
        }
        let _ = fs::remove_dir(&root);
        if let Some(parent) = root.parent()
            && parent.file_name().and_then(|s| s.to_str()) == Some("zlog")
        {
            if let Ok(rd) = fs::read_dir(parent) {
                for ent in rd.flatten() {
                    let name = ent.file_name();
                    let Some(s) = name.to_str() else { continue };
                    if s.starts_with("telemetry.jsonl") || s.starts_with("zlog.key") {
                        let _ = fs::remove_file(ent.path());
                    }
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
    if let Ok(exe) = std::env::current_exe() {
        let name = exe.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let disp = sanitize_tty_str(&exe.display().to_string(), true);
        if matches!(name, "zlog" | "zlog.exe") && fs::remove_file(&exe).is_ok() {
            writeln!(out, "zlog --uninstall: removed binary {disp}")?;
            return Ok(());
        }
        writeln!(out, "zlog --uninstall: binary location is {disp}")?;
    }
    Ok(())
}
