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
    self_update::{maybe_spawn_background_autoupdate, run_autoupdate_cli, run_update_cli},
    simd::parse_time_spec_ms,
    stream::{HandoffNotice, ScanFilter, scan_target_path},
    sys::{JsonOut, sanitize_tty_str},
    telemetry::{record_run, render_stats},
    tools::{run_bench, run_doctor, run_uninstall, run_verify},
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
    path: &std::path::Path,
    notice: HandoffNotice,
    json: bool,
    out: &mut dyn Write,
) -> io::Result<u8> {
    let raw_p = path.display().to_string();
    let safe_p = sanitize_tty_str(&raw_p, true);
    let (err_code, kind_opt, reason) = match notice {
        HandoffNotice::SuggestZpeek { reason, kind } => ("handoff_to_zpeek", Some(kind), reason),
        HandoffNotice::RefuseBinary { reason } => ("unsupported_binary", None, reason),
    };
    if json {
        let mut j = JsonOut::new();
        j.obj(|o| {
            o.num("schema_version", 1).str("error", err_code);
            if let Some(k) = kind_opt {
                o.str("kind", k);
            }
            o.str("path", &raw_p);
            if kind_opt.is_some() {
                o.str("suggestion", &format!("zpeek {raw_p}"));
            }
            o.str("message", reason);
        });
        j.finish_line(out)?;
    } else if kind_opt.is_some() {
        let _ = writeln!(io::stderr(), "zlog: {safe_p}: {reason}\n  hint: run `zpeek {safe_p}`");
    } else {
        let _ = writeln!(io::stderr(), "zlog: {safe_p}: {reason}");
    }
    Ok(3)
}

fn write_update_outcome(res: Result<String, (u8, String)>, out: &mut dyn Write) -> io::Result<u8> {
    match res {
        Ok(msg) => {
            if !msg.is_empty() {
                writeln!(out, "{msg}")?;
            }
            Ok(0)
        }
        Err((code, msg)) => {
            let _ = out.flush();
            let _ = writeln!(io::stderr(), "zlog: {}", sanitize_tty_str(&msg, true));
            Ok(code)
        }
    }
}

fn scan_or_handoff(
    path: &std::path::Path,
    filter: &ScanFilter,
    json: bool,
    out: &mut dyn Write,
) -> io::Result<Result<zenlog::stream::ScanOutcome, u8>> {
    match scan_target_path(path, filter) {
        Ok(x) => Ok(Ok(x)),
        Err(Ok(n)) => emit_handoff(path, n, json, out).map(Err),
        Err(Err(e)) => Err(e),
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
    let rec = |m, b, ev, tp, t0: Instant, cs| {
        record_run(m, b, ev, tp, t0.elapsed().as_micros() as u64, cs);
    };
    match &opts.cmd {
        CommandKind::Help => out.write_all(HELP_TEXT.as_bytes()).map(|()| 0),
        CommandKind::Version => writeln!(out, "zlog {}", env!("CARGO_PKG_VERSION")).map(|()| 0),
        CommandKind::Doctor => run_doctor(opts.json, out).map(|()| 0),
        CommandKind::Verify { target } => {
            Ok(u8::from(!run_verify(target.as_deref(), opts.json, out)?))
        }
        CommandKind::Bench { target } => run_bench(target.as_deref(), opts.json, out).map(|()| 0),
        CommandKind::Stats => render_stats(opts.json, out).map(|()| 0),
        CommandKind::AuditAgents { fix } => {
            audit_and_optionally_fix(*fix, opts.json, out).map(|()| 0)
        }
        CommandKind::UnwireAgents => unwire_all_agents(opts.json, out).map(|_| 0),
        CommandKind::Update { args } => write_update_outcome(run_update_cli(args), out),
        CommandKind::AutoUpdate { args } => write_update_outcome(run_autoupdate_cli(args), out),
        CommandKind::Uninstall { purge } => run_uninstall(*purge, out).map(|()| 0),
        CommandKind::Around { anchor, target, context } => {
            let t0 = Instant::now();
            let slice = extract_around_slice(target, anchor, *context, opts.use_cache)?;
            render_around(&slice, out_mode, out)?;
            rec("around", 0, slice.entries.len() as u64, 0, t0, "none");
            Ok(u8::from(slice.entries.is_empty()))
        }
        CommandKind::Diff { good, bad } => {
            let (t0, filter) = (Instant::now(), build_scan_filter(opts)?);
            let (g, b) = (scan_ok!(good, &filter), scan_ok!(bad, &filter));
            let rep = diff_drain_states(g.label, &g.state, b.label, &b.state, opts.budget);
            render_diff(&rep, out_mode, out)?;
            let (bytes, evs) =
                (g.bytes_total + b.bytes_total, g.state.total_events + b.state.total_events);
            rec("diff", bytes, evs, rep.items.len(), t0, b.cache_status);
            Ok(0)
        }
        CommandKind::Raw { template_id, target, limit } => {
            let sc = scan_ok!(target, &build_scan_filter(opts)?);
            let tail = sc.scanned_tail_bytes;
            let d = build_flight_digest(
                sc.label,
                sc.bytes_total,
                &sc.state,
                256,
                sc.cache_status,
                tail,
            );
            Ok(u8::from(emit_raw_template_matches(&d, template_id, target, *limit, out)? == 0))
        }
        CommandKind::Digest { targets } => {
            let (t0, filter) = (Instant::now(), build_scan_filter(opts)?);
            let (kind, sc) = if let [target] = targets.as_slice() {
                ("digest", scan_ok!(target, &filter))
            } else {
                let (mut state, mut bytes_total, mut cum) = (DrainState::new(), 0u64, 0u64);
                for target in targets {
                    let s = scan_ok!(target, &filter);
                    bytes_total += s.bytes_total;
                    state.merge_next_file(s.state, &mut cum);
                }
                let label = format!("{} log inputs", targets.len());
                (
                    "digest_multi",
                    zenlog::stream::ScanOutcome {
                        label,
                        bytes_total,
                        state,
                        cache_status: "multi",
                        scanned_tail_bytes: None,
                    },
                )
            };
            let (cs, tail, b, evs) =
                (sc.cache_status, sc.scanned_tail_bytes, sc.bytes_total, sc.state.total_events);
            let d = build_flight_digest(sc.label, b, &sc.state, opts.budget, cs, tail);
            render_digest(&d, out_mode, out)?;
            rec(kind, b, evs, d.unique_templates, t0, cs);
            Ok(0)
        }
    }
}
