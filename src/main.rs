use std::{
    io::{self, BufWriter, IsTerminal, Write},
    process::ExitCode,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use zenlog::{
    agents::{audit_and_optionally_fix, unwire_all_agents},
    around_diff::{diff_drain_states, emit_raw_template_matches, extract_around_slice},
    cli::{CommandKind, HELP_TEXT, parse_args},
    drain::DrainState,
    rank::build_flight_digest,
    render::{OutputMode, render_around, render_diff, render_digest},
    simd::parse_time_spec_ms,
    stream::{HandoffNotice, ScanFilter, scan_target_path},
    sys::{json_quote, sanitize_tty_str},
    telemetry::{record_run, render_stats},
    tools::{run_bench, run_doctor, run_self_update, run_uninstall, run_verify},
};

fn main() -> ExitCode {
    zenlog::sys::ignore_benign_signals();
    let opts =
        match parse_args(std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned())) {
            Ok(o) => o,
            Err(msg) => {
                let _ = writeln!(io::stderr(), "zlog: {}", sanitize_tty_str(&msg, true));
                return ExitCode::from(2);
            }
        };

    let stdout_is_tty = io::stdout().is_terminal();
    let color = stdout_is_tty
        && !opts.no_color
        && !opts.llm
        && !opts.json
        && std::env::var_os("NO_COLOR").is_none()
        && std::env::var("TERM").map(|t| t != "dumb").unwrap_or(true);

    let out_mode = if opts.json {
        OutputMode::Json
    } else if opts.llm {
        OutputMode::Llm
    } else {
        OutputMode::Human { color }
    };

    let stdout = io::stdout();
    let mut out = BufWriter::with_capacity(64 * 1024, stdout.lock());

    let code = match run_command(&opts, out_mode, &mut out) {
        Ok(c) => c,
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => 0,
        Err(e) => {
            let _ = out.flush();
            let _ = writeln!(io::stderr(), "zlog: {}", sanitize_tty_str(&e.to_string(), true));
            1
        }
    };
    let _ = out.flush();
    ExitCode::from(code)
}

fn now_epoch_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

fn build_scan_filter(opts: &zenlog::cli::CliOptions) -> Result<ScanFilter, io::Error> {
    let now_ms = now_epoch_ms();
    let since_ms = match &opts.since_spec {
        Some(s) => Some(parse_time_spec_ms(s, now_ms).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("invalid --since timestamp `{s}`"))
        })?),
        None => None,
    };
    let until_ms = match &opts.until_spec {
        Some(s) => Some(parse_time_spec_ms(s, now_ms).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("invalid --until timestamp `{s}`"))
        })?),
        None => None,
    };
    Ok(ScanFilter {
        since_ms,
        until_ms,
        min_sev: opts.min_level,
        grep_sub: opts.grep.clone(),
        use_cache: opts.use_cache,
        max_threads: opts.threads,
    })
}

fn emit_handoff(
    path: &std::path::Path,
    notice: HandoffNotice,
    json: bool,
    out: &mut dyn Write,
) -> io::Result<u8> {
    match notice {
        HandoffNotice::SuggestZpeek { reason, kind } => {
            if json {
                writeln!(
                    out,
                    "{{\"schema_version\":1,\"error\":\"handoff_to_zpeek\",\"kind\":{},\"path\":{},\"suggestion\":{},\"message\":{}}}",
                    json_quote(kind),
                    json_quote(&path.display().to_string()),
                    json_quote(&format!("zpeek {}", path.display())),
                    json_quote(reason),
                )?;
            } else {
                let safe_p = sanitize_tty_str(&path.display().to_string(), true);
                let _ = writeln!(
                    io::stderr(),
                    "zlog: {safe_p}: {reason}\n  hint: run `zpeek {safe_p}`"
                );
            }
            Ok(3)
        }
        HandoffNotice::RefuseBinary { reason } => {
            if json {
                writeln!(
                    out,
                    "{{\"schema_version\":1,\"error\":\"unsupported_binary\",\"path\":{},\"message\":{}}}",
                    json_quote(&path.display().to_string()),
                    json_quote(reason),
                )?;
            } else {
                let safe_p = sanitize_tty_str(&path.display().to_string(), true);
                let _ = writeln!(io::stderr(), "zlog: {safe_p}: {reason}");
            }
            Ok(3)
        }
    }
}

fn run_command(
    opts: &zenlog::cli::CliOptions,
    out_mode: OutputMode,
    out: &mut dyn Write,
) -> io::Result<u8> {
    match &opts.cmd {
        CommandKind::Help => {
            out.write_all(HELP_TEXT.as_bytes())?;
            Ok(0)
        }
        CommandKind::Version => {
            writeln!(out, "zlog {}", env!("CARGO_PKG_VERSION"))?;
            Ok(0)
        }
        CommandKind::Doctor => {
            run_doctor(opts.json, out)?;
            Ok(0)
        }
        CommandKind::Verify { target } => {
            let ok = run_verify(target.as_deref(), opts.json, out)?;
            Ok(if ok { 0 } else { 1 })
        }
        CommandKind::Bench { target } => {
            run_bench(target.as_deref(), opts.json, out)?;
            Ok(0)
        }
        CommandKind::Stats => {
            render_stats(opts.json, out)?;
            Ok(0)
        }
        CommandKind::AuditAgents { fix } => {
            audit_and_optionally_fix(*fix, opts.json, out)?;
            Ok(0)
        }
        CommandKind::UnwireAgents => {
            unwire_all_agents(opts.json, out)?;
            Ok(0)
        }
        CommandKind::Update => {
            run_self_update(out)?;
            Ok(0)
        }
        CommandKind::Uninstall { purge } => {
            run_uninstall(*purge, out)?;
            Ok(0)
        }
        CommandKind::Around { anchor, target, context } => {
            let t0 = Instant::now();
            let slice = extract_around_slice(target, anchor, *context, opts.use_cache)?;
            render_around(&slice, out_mode, out)?;
            record_run(
                "around",
                0,
                slice.entries.len() as u64,
                0,
                t0.elapsed().as_micros() as u64,
                "none",
            );
            Ok(if slice.entries.is_empty() { 1 } else { 0 })
        }
        CommandKind::Diff { good, bad } => {
            let t0 = Instant::now();
            let filter = build_scan_filter(opts)?;
            let g_out = match scan_target_path(good, &filter) {
                Ok(x) => x,
                Err(Ok(n)) => return emit_handoff(good, n, opts.json, out),
                Err(Err(e)) => return Err(e),
            };
            let b_out = match scan_target_path(bad, &filter) {
                Ok(x) => x,
                Err(Ok(n)) => return emit_handoff(bad, n, opts.json, out),
                Err(Err(e)) => return Err(e),
            };
            let rep = diff_drain_states(
                g_out.label,
                &g_out.state,
                b_out.label,
                &b_out.state,
                opts.budget,
            );
            render_diff(&rep, out_mode, out)?;
            record_run(
                "diff",
                g_out.bytes_total + b_out.bytes_total,
                g_out.state.total_events + b_out.state.total_events,
                rep.items.len(),
                t0.elapsed().as_micros() as u64,
                b_out.cache_status,
            );
            Ok(0)
        }
        CommandKind::Raw { template_id, target, limit } => {
            let filter = build_scan_filter(opts)?;
            let scanned = match scan_target_path(target, &filter) {
                Ok(x) => x,
                Err(Ok(n)) => return emit_handoff(target, n, opts.json, out),
                Err(Err(e)) => return Err(e),
            };
            let digest = build_flight_digest(
                scanned.label,
                scanned.bytes_total,
                &scanned.state,
                256,
                scanned.cache_status,
                scanned.scanned_tail_bytes,
            );
            let n = emit_raw_template_matches(&digest, template_id, target, *limit, out)?;
            Ok(if n == 0 { 1 } else { 0 })
        }
        CommandKind::Digest { targets } => {
            let t0 = Instant::now();
            let filter = build_scan_filter(opts)?;
            if targets.len() == 1 {
                let target = &targets[0];
                let scanned = match scan_target_path(target, &filter) {
                    Ok(x) => x,
                    Err(Ok(n)) => return emit_handoff(target, n, opts.json, out),
                    Err(Err(e)) => return Err(e),
                };
                let digest = build_flight_digest(
                    scanned.label,
                    scanned.bytes_total,
                    &scanned.state,
                    opts.budget,
                    scanned.cache_status,
                    scanned.scanned_tail_bytes,
                );
                render_digest(&digest, out_mode, out)?;
                record_run(
                    "digest",
                    scanned.bytes_total,
                    scanned.state.total_events,
                    digest.unique_templates,
                    t0.elapsed().as_micros() as u64,
                    scanned.cache_status,
                );
                return Ok(0);
            }

            // Multi-file merge into one unified flight-recorder digest
            let mut merged = DrainState::new();
            let mut bytes_sum = 0u64;
            let mut cum_lines = 0u64;
            for target in targets {
                match scan_target_path(target, &filter) {
                    Ok(mut sc) => {
                        bytes_sum += sc.bytes_total;
                        sc.state.offset_lines(cum_lines);
                        cum_lines += sc.state.raw_lf_count.max(sc.state.total_lines_in_events);
                        merged.raw_lf_count = cum_lines;
                        merged.merge_ordered(sc.state);
                    }
                    Err(Ok(n)) => return emit_handoff(target, n, opts.json, out),
                    Err(Err(e)) => return Err(e),
                }
            }
            let label = format!("{} log inputs", targets.len());
            let digest = build_flight_digest(label, bytes_sum, &merged, opts.budget, "multi", None);
            render_digest(&digest, out_mode, out)?;
            record_run(
                "digest_multi",
                bytes_sum,
                merged.total_events,
                digest.unique_templates,
                t0.elapsed().as_micros() as u64,
                "multi",
            );
            Ok(0)
        }
    }
}
