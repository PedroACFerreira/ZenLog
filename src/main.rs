use std::{
    io::{self, BufWriter, IsTerminal, Write},
    path::Path,
    process::ExitCode,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use zenlog::{
    agents::{audit_and_optionally_fix, unwire_all_agents},
    around_diff::{
        diff_drain_states, emit_raw_template_matches_mode,
        emit_raw_template_matches_with_reader_mode, extract_around_slice_filtered,
    },
    cli::{CommandKind, HELP_TEXT, parse_args_os},
    drain::DrainState,
    rank::build_flight_digest,
    render::{OutputMode, render_around, render_diff, render_digest},
    self_update::{maybe_spawn_background_autoupdate, run_autoupdate_cli, run_update_cli},
    simd::parse_time_spec_ms,
    stream::{
        HandoffNotice, ScanFilter, probe_path_handoff, scan_stdin_buffered, scan_target_path,
    },
    sys::{JsonOut, sanitize_tty_str, shell_quote},
    telemetry::{record_run, render_stats},
    tools::{run_bench, run_doctor, run_uninstall_opts, run_verify},
};

fn eprint_msg(msg: &str) {
    let _ = writeln!(io::stderr(), "zlog: {}", sanitize_tty_str(msg, true));
}

fn raw_args_want_json() -> bool {
    let mut skip_next = false;
    for arg in std::env::args_os().skip(1) {
        if skip_next {
            skip_next = false;
            continue;
        }
        let Some(s) = arg.to_str() else { continue };
        if s == "--" {
            break;
        }
        if s == "--json" {
            return true;
        }
        if matches!(
            s,
            "-b" | "--budget"
                | "-l"
                | "--level"
                | "-g"
                | "--grep"
                | "--since"
                | "--until"
                | "-C"
                | "--context"
                | "-n"
                | "--limit"
                | "-j"
                | "--threads"
        ) {
            skip_next = true;
        }
    }
    false
}

fn emit_json_error(out: &mut dyn Write, err_code: &str, msg: &str) {
    let mut j = JsonOut::new();
    j.obj(|o| {
        o.v1().str("error", err_code).str("message", msg);
    });
    let _ = j.finish_line(out);
}

fn main() -> ExitCode {
    zenlog::sys::ignore_benign_signals();
    let opts = match parse_args_os(std::env::args_os().skip(1)) {
        Ok(o) => o,
        Err(msg) => {
            eprint_msg(&msg);
            if raw_args_want_json() {
                let stdout = io::stdout();
                let mut out = stdout.lock();
                emit_json_error(&mut out, "cli_error", &msg);
                let _ = out.flush();
            }
            return ExitCode::from(2);
        }
    };
    if matches!(
        opts.cmd,
        CommandKind::Digest { .. }
            | CommandKind::Around { .. }
            | CommandKind::Diff { .. }
            | CommandKind::Raw { .. }
    ) {
        maybe_spawn_background_autoupdate();
    }
    let color = io::stdout().is_terminal()
        && !(opts.no_color || opts.llm || opts.json)
        && std::env::var_os("NO_COLOR").is_none()
        && std::env::var("TERM").map(|t| t != "dumb").unwrap_or(true);
    let out_mode = match (opts.json, opts.llm) {
        (true, _) => OutputMode::Json,
        (_, true) => OutputMode::Llm,
        _ => OutputMode::Human { color },
    };
    let stdout = io::stdout();
    let mut out = BufWriter::with_capacity(64 * 1024, stdout.lock());
    let mut code = match run_command(&opts, out_mode, &mut out) {
        Ok(c) => c,
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => 0,
        Err(e) => {
            let msg = e.to_string();
            let is_bad = e.kind() == io::ErrorKind::InvalidInput;
            if opts.json {
                emit_json_error(&mut out, if is_bad { "cli_error" } else { "io_error" }, &msg);
            }
            let _ = out.flush();
            eprint_msg(&msg);
            if is_bad { 2 } else { 1 }
        }
    };
    if let Err(e) = out.flush()
        && e.kind() != io::ErrorKind::BrokenPipe
    {
        eprint_msg(&format!("stdout: {e}"));
        code = code.max(1);
    }
    ExitCode::from(code)
}

fn build_scan_filter(opts: &zenlog::cli::CliOptions) -> Result<ScanFilter, io::Error> {
    let now_ms = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64);
    let parse_bound = |spec: &Option<String>, flag: &str| -> io::Result<Option<i64>> {
        spec.as_ref()
            .map(|s| {
                parse_time_spec_ms(s, now_ms).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid {flag} timestamp `{s}`"),
                    )
                })
            })
            .transpose()
    };
    Ok(ScanFilter {
        since_ms: parse_bound(&opts.since_spec, "--since")?,
        until_ms: parse_bound(&opts.until_spec, "--until")?,
        min_sev: opts.min_level,
        grep_sub: opts.grep.clone(),
        use_cache: opts.use_cache,
        max_threads: opts.threads,
    })
}

fn emit_handoff(
    path: &Path,
    notice: HandoffNotice,
    json: bool,
    out: &mut dyn Write,
) -> io::Result<u8> {
    let raw_p = path.display().to_string();
    let safe_p = sanitize_tty_str(&raw_p, true);
    let quoted_raw = shell_quote(&raw_p);
    let quoted_safe = shell_quote(&safe_p);
    let (err_code, kind_opt, reason) = match notice {
        HandoffNotice::SuggestZpeek { reason, kind } => ("handoff_to_zpeek", Some(kind), reason),
        HandoffNotice::RefuseBinary { reason } => ("unsupported_binary", None, reason),
    };
    if json {
        let mut j = JsonOut::new();
        j.obj(|o| {
            o.v1().str("error", err_code);
            if let Some(k) = kind_opt {
                o.str("kind", k);
            }
            o.str("path", &raw_p);
            if kind_opt.is_some() {
                o.str("suggestion", &format!("zpeek {quoted_raw}"));
            }
            o.str("message", reason);
        });
        match j.finish_line(out) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(3),
            Err(e) => return Err(e),
        }
    } else if kind_opt.is_some() {
        let _ =
            writeln!(io::stderr(), "zlog: {safe_p}: {reason}\n  hint: run `zpeek {quoted_safe}`");
    } else {
        let _ = writeln!(io::stderr(), "zlog: {safe_p}: {reason}");
    }
    Ok(3)
}

fn write_update_outcome(
    res: Result<String, (u8, String)>,
    json: bool,
    out: &mut dyn Write,
) -> io::Result<u8> {
    match res {
        Ok(msg) => {
            if json {
                let mut j = JsonOut::new();
                j.obj(|o| {
                    o.v1().str("status", "ok").str("message", &msg);
                });
                j.finish_line(out)?;
            } else if !msg.is_empty() {
                writeln!(out, "{msg}")?;
            }
            Ok(0)
        }
        Err((code, msg)) => {
            if json {
                emit_json_error(out, if code == 2 { "cli_error" } else { "update_error" }, &msg);
            }
            let _ = out.flush();
            let _ = writeln!(io::stderr(), "zlog: {}", sanitize_tty_str(&msg, true));
            Ok(code)
        }
    }
}

fn scan_or_handoff(
    path: &Path,
    filter: &ScanFilter,
    json: bool,
    out: &mut dyn Write,
) -> io::Result<Result<zenlog::stream::ScanOutcome, u8>> {
    match scan_target_path(path, filter) {
        Ok(x) => Ok(Ok(x)),
        Err(Ok(n)) => emit_handoff(path, n, json, out).map(Err),
        Err(Err(e)) => Err(io::Error::new(e.kind(), format!("{}: {e}", path.display()))),
    }
}

fn combine_cache_status(a: &'static str, b: &'static str) -> &'static str {
    match (a, b) {
        ("hit", "hit") => "hit",
        ("hit" | "append_delta", "hit" | "append_delta") => "append_delta",
        _ if a == b => a,
        ("uncached", _) | (_, "uncached") => "uncached",
        _ => "cold_scan",
    }
}

fn telemetry_cache_tag(cs: &'static str, filter: &ScanFilter) -> &'static str {
    match cs {
        "hit" => "hit",
        "append_delta" => "append_hit",
        "cold_scan" if filter.is_unfiltered() => "cold_saved",
        "cold_scan" => "filtered",
        "uncached" => "bypassed",
        other => other,
    }
}

fn run_command(
    opts: &zenlog::cli::CliOptions,
    out_mode: OutputMode,
    out: &mut dyn Write,
) -> io::Result<u8> {
    macro_rules! scan_ok {
        ($p:expr, $f:expr) => {
            match scan_or_handoff($p, $f, opts.json, out)? {
                Ok(x) => x,
                Err(c) => return Ok(c),
            }
        };
    }
    match &opts.cmd {
        CommandKind::Help => out.write_all(HELP_TEXT.as_bytes()).map(|()| 0),
        CommandKind::Version => writeln!(out, "zlog {}", env!("CARGO_PKG_VERSION")).map(|()| 0),
        CommandKind::Doctor => run_doctor(opts.json, out).map(|()| 0),
        CommandKind::Verify { target } => {
            if let Some(p) = target.as_deref()
                && let Some(n) = probe_path_handoff(p)
            {
                return emit_handoff(p, n, opts.json, out);
            }
            match run_verify(target.as_deref(), opts.json, out) {
                Ok(ok) => Ok(u8::from(!ok)),
                Err(e) => {
                    if let (Some(p), Some(n)) =
                        (target.as_deref(), zenlog::stream::take_stdin_handoff())
                    {
                        return emit_handoff(p, n, opts.json, out);
                    }
                    Err(e)
                }
            }
        }
        CommandKind::Bench { target } => {
            if let Some(p) = target.as_deref()
                && let Some(n) = probe_path_handoff(p)
            {
                return emit_handoff(p, n, opts.json, out);
            }
            match run_bench(target.as_deref(), opts.threads, opts.json, out) {
                Ok(()) => Ok(0),
                Err(e) => {
                    if let (Some(p), Some(n)) =
                        (target.as_deref(), zenlog::stream::take_stdin_handoff())
                    {
                        return emit_handoff(p, n, opts.json, out);
                    }
                    Err(e)
                }
            }
        }
        CommandKind::Stats => render_stats(opts.json, out).map(|()| 0),
        CommandKind::AuditAgents { fix } => {
            audit_and_optionally_fix(*fix, opts.json, out).map(|()| 0)
        }
        CommandKind::UnwireAgents => unwire_all_agents(opts.json, out).map(|_| 0),
        CommandKind::Update { args } => write_update_outcome(run_update_cli(args), opts.json, out),
        CommandKind::AutoUpdate { args } => {
            write_update_outcome(run_autoupdate_cli(args), opts.json, out)
        }
        CommandKind::Uninstall { purge, dry_run } => {
            run_uninstall_opts(*purge, opts.json, *dry_run, out).map(|()| 0)
        }
        CommandKind::Around { anchor, target, context } => {
            let filter = build_scan_filter(opts)?;
            if let Some(n) = probe_path_handoff(target) {
                return emit_handoff(target, n, opts.json, out);
            }
            let t0 = Instant::now();
            let slice = match extract_around_slice_filtered(target, anchor, *context, &filter) {
                Ok(s) => s,
                Err(e) => {
                    if let Some(n) = zenlog::stream::take_stdin_handoff() {
                        return emit_handoff(target, n, opts.json, out);
                    }
                    return Err(io::Error::new(e.kind(), format!("{}: {e}", target.display())));
                }
            };
            let us = t0.elapsed().as_micros() as u64;
            let cs = telemetry_cache_tag(slice.cache_status, &filter);
            render_around(&slice, out_mode, out)?;
            record_run("around", slice.bytes_scanned, slice.entries.len() as u64, 0, us, cs);
            Ok(u8::from(slice.entries.is_empty()))
        }
        CommandKind::Diff { good, bad } => {
            let (t0, filter) = (Instant::now(), build_scan_filter(opts)?);
            let (g, b) = (scan_ok!(good, &filter), scan_ok!(bad, &filter));
            let comb_cs = combine_cache_status(g.cache_status, b.cache_status);
            let rep = diff_drain_states(g.label, &g.state, b.label, &b.state, opts.budget);
            let us = t0.elapsed().as_micros() as u64;
            let (bytes, evs) =
                (g.bytes_total + b.bytes_total, g.state.total_events + b.state.total_events);
            render_diff(&rep, out_mode, out)?;
            record_run(
                "diff",
                bytes,
                evs,
                rep.items.len(),
                us,
                telemetry_cache_tag(comb_cs, &filter),
            );
            Ok(0)
        }
        CommandKind::Raw { template_id, target, limit } => {
            let (t0, filter) = (Instant::now(), build_scan_filter(opts)?);
            if target == Path::new("-") {
                let (sb, st, nb) = match scan_stdin_buffered(&filter) {
                    Ok(v) => v,
                    Err(e) => {
                        if let Some(n) = zenlog::stream::take_stdin_handoff() {
                            return emit_handoff(target, n, opts.json, out);
                        }
                        return Err(e);
                    }
                };
                let d = build_flight_digest("stdin".into(), nb, &st, usize::MAX, "stream", None);
                let cur = sb.into_reader();
                let m = emit_raw_template_matches_with_reader_mode(
                    &d,
                    template_id,
                    None,
                    cur,
                    &filter,
                    *limit,
                    out_mode,
                    out,
                )?;
                record_run("raw", nb, m as u64, 1, t0.elapsed().as_micros() as u64, "stream");
                return Ok(u8::from(m == 0));
            }
            let sc = scan_ok!(target, &filter);
            let (cs, b, tail) = (sc.cache_status, sc.bytes_total, sc.scanned_tail_bytes);
            let d = build_flight_digest(sc.label, b, &sc.state, usize::MAX, cs, tail);
            let m = emit_raw_template_matches_mode(
                &d,
                template_id,
                target,
                &filter,
                *limit,
                out_mode,
                out,
            )?;
            let us = t0.elapsed().as_micros() as u64;
            record_run("raw", b, m as u64, 1, us, telemetry_cache_tag(cs, &filter));
            Ok(u8::from(m == 0))
        }
        CommandKind::Digest { targets } => {
            let (t0, filter) = (Instant::now(), build_scan_filter(opts)?);
            let mut worst_code = 0u8;
            let (kind, sc) = if let [target] = targets.as_slice() {
                ("digest", scan_ok!(target, &filter))
            } else {
                let (mut state, mut bytes_total, mut cum, mut ok_files) =
                    (DrainState::new(), 0u64, 0u64, 0usize);
                let (mut multi_cs, mut tail_sum) = (None::<&'static str>, Some(0u64));
                let mut first_json_handoff: Option<(&Path, HandoffNotice)> = None;
                for target in targets {
                    match scan_target_path(target, &filter) {
                        Ok(s) => {
                            bytes_total += s.bytes_total;
                            multi_cs = Some(multi_cs.map_or(s.cache_status, |p| {
                                combine_cache_status(p, s.cache_status)
                            }));
                            tail_sum = tail_sum.zip(s.scanned_tail_bytes).map(|(a, b)| a + b);
                            let lbl = sanitize_tty_str(&target.display().to_string(), true);
                            state.merge_next_file(s.state, &lbl, &mut cum);
                            ok_files += 1;
                        }
                        Err(Ok(notice)) => {
                            worst_code = worst_code.max(3);
                            if opts.json {
                                let _ = emit_handoff(
                                    target,
                                    match &notice {
                                        HandoffNotice::SuggestZpeek { reason, kind } => {
                                            HandoffNotice::SuggestZpeek { reason, kind }
                                        }
                                        HandoffNotice::RefuseBinary { reason } => {
                                            HandoffNotice::RefuseBinary { reason }
                                        }
                                    },
                                    false,
                                    out,
                                );
                                if first_json_handoff.is_none() {
                                    first_json_handoff = Some((target.as_path(), notice));
                                }
                            } else {
                                let _ = emit_handoff(target, notice, false, out)?;
                            }
                        }
                        Err(Err(e)) if e.kind() == io::ErrorKind::BrokenPipe => return Err(e),
                        Err(Err(e)) => {
                            eprint_msg(&format!("{}: {e}", target.display()));
                            state.unreadable_files += 1;
                            worst_code = worst_code.max(1);
                        }
                    }
                }
                if ok_files == 0 {
                    if let Some((hp, hn)) = first_json_handoff {
                        let _ = emit_handoff(hp, hn, true, out)?;
                    } else if opts.json {
                        emit_json_error(out, "io_error", "no readable log inputs");
                    }
                    return Ok(worst_code.max(1));
                }
                let cache_status = multi_cs.unwrap_or("multi");
                let label = format!("{ok_files} log inputs");
                (
                    "digest_multi",
                    zenlog::stream::ScanOutcome {
                        label,
                        bytes_total,
                        state,
                        cache_status,
                        scanned_tail_bytes: tail_sum,
                    },
                )
            };
            let (cs, tail, b, evs) =
                (sc.cache_status, sc.scanned_tail_bytes, sc.bytes_total, sc.state.total_events);
            let d = build_flight_digest(sc.label, b, &sc.state, opts.budget, cs, tail);
            let us = t0.elapsed().as_micros() as u64;
            render_digest(&d, out_mode, out)?;
            record_run(kind, b, evs, d.ranked.len(), us, telemetry_cache_tag(cs, &filter));
            Ok(worst_code)
        }
    }
}
