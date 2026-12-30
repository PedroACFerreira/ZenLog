//! Compact TTY (`NO_COLOR`-aware), `--llm` (`30–40` line Turn-1 prompt block), and `--json`
//! schema v1 renderers for `ZenLog` (`zlog`).

use std::io::{self, Write};

use crate::{
    around_diff::{AroundEntry, AroundSlice, LogDiffReport},
    rank::FlightDigest,
    simd::{Severity, format_ts_ms_utc},
    sys::{json_quote, sanitize_tty_str},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputMode {
    Human { color: bool },
    Llm,
    Json,
}

fn human_bytes(b: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let bf = b as f64;
    if bf >= GIB {
        format!("{:.2} GiB", bf / GIB)
    } else if bf >= MIB {
        format!("{:.1} MiB", bf / MIB)
    } else if bf >= KIB {
        format!("{:.1} KiB", bf / KIB)
    } else {
        format!("{b} B")
    }
}

fn clamp_chars(s: &str, max_chars: usize) -> String {
    let single_line: String =
        s.chars().map(|c| if matches!(c, '\n' | '\r' | '\t') { ' ' } else { c }).collect();
    let clean = sanitize_tty_str(&single_line, true);
    if clean.chars().count() <= max_chars {
        return clean;
    }
    let mut out: String = clean.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

pub fn render_digest(
    digest: &FlightDigest,
    mode: OutputMode,
    out: &mut dyn Write,
) -> io::Result<()> {
    match mode {
        OutputMode::Json => render_digest_json(digest, out),
        OutputMode::Llm => render_digest_text(digest, false, true, out),
        OutputMode::Human { color } => render_digest_text(digest, color, false, out),
    }
}

fn ascii_sparkline(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '·' => '.',
            '▁' | '▂' => '_',
            '▃' | '▄' => '-',
            '▅' | '▆' => '=',
            '▇' | '█' => '#',
            other if other.is_ascii() => other,
            _ => '#',
        })
        .collect()
}

fn sev_badge(sev: Severity, color: bool) -> &'static str {
    if !color {
        return sev.as_str();
    }
    match sev {
        Severity::Fatal => "\x1b[1;31mFATAL\x1b[0m",
        Severity::Error => "\x1b[31mERROR\x1b[0m",
        Severity::Warn => "\x1b[33mWARN \x1b[0m",
        Severity::Info => "\x1b[32mINFO \x1b[0m",
        Severity::Debug => "\x1b[2mDEBUG\x1b[0m",
        Severity::Unknown => "\x1b[2mUNKN \x1b[0m",
    }
}

fn render_digest_text(
    d: &FlightDigest,
    color: bool,
    llm_compact: bool,
    out: &mut dyn Write,
) -> io::Result<()> {
    let bold = if color { "\x1b[1m" } else { "" };
    let dim = if color { "\x1b[2m" } else { "" };
    let reset = if color { "\x1b[0m" } else { "" };

    let cache_note = match (d.cache_status, d.scanned_tail_bytes) {
        ("hit", _) => " [cache:hit 0B tail]".to_string(),
        ("append_delta", Some(tb)) => format!(" [cache:+{} tail]", human_bytes(tb)),
        _ => String::new(),
    };

    writeln!(
        out,
        "{bold}zlog{reset} {}  ({} | {} lines -> {} events -> {} templates){dim}{cache_note}{reset}",
        sanitize_tty_str(&d.source_label, true),
        human_bytes(d.bytes_scanned),
        d.total_physical_lines,
        d.total_events,
        d.unique_templates,
    )?;

    if let (Some(min_t), Some(max_t)) = (d.min_ts_ms, d.max_ts_ms) {
        let span_s = ((max_t - min_t).max(0)) as f64 / 1000.0;
        let vol_s = if llm_compact {
            ascii_sparkline(&d.volume_sparkline)
        } else {
            d.volume_sparkline.clone()
        };
        let err_s = if llm_compact {
            ascii_sparkline(&d.error_sparkline)
        } else {
            d.error_sparkline.clone()
        };
        writeln!(
            out,
            "span: {} .. {} ({:.1}s)  vol:[{}]  err:[{}]",
            format_ts_ms_utc(min_t),
            format_ts_ms_utc(max_t),
            span_s,
            vol_s,
            err_s,
        )?;
    }

    writeln!(
        out,
        "levels: FATAL={} ERROR={} WARN={} INFO={} DEBUG={} OTHER={}  (~{} distinct msgs)",
        d.level_counts[Severity::Fatal as usize],
        d.level_counts[Severity::Error as usize],
        d.level_counts[Severity::Warn as usize],
        d.level_counts[Severity::Info as usize],
        d.level_counts[Severity::Debug as usize],
        d.level_counts[Severity::Unknown as usize],
        d.approx_unique_messages,
    )?;

    if d.nul_bytes > 0 || d.invalid_utf8 > 0 || d.truncated_stream {
        writeln!(
            out,
            "hazards: nul_bytes={} invalid_utf8={} truncated_stream={}",
            d.nul_bytes, d.invalid_utf8, d.truncated_stream
        )?;
    }

    if let Some(ref ff) = d.first_failure {
        let ts_s = ff.ts_ms.map(|t| format!(" @ {}", format_ts_ms_utc(t))).unwrap_or_default();
        writeln!(
            out,
            "{bold}first_failure:{reset} L{}{ts_s} [{}] (after {} healthy events): {}",
            ff.line_no,
            ff.severity.as_str(),
            ff.preceding_healthy_events,
            clamp_chars(&ff.summary, 140),
        )?;
        if let Some(ref ft) = ff.full_text {
            for (idx, frame) in ft.lines().skip(1).take(4).enumerate() {
                writeln!(out, "  {dim}|{idx}:{reset} {}", clamp_chars(frame, 130))?;
            }
        }
    }

    let cliff_sep = if llm_compact { "--" } else { "—" };
    for cliff in d.cliffs.iter().take(3) {
        writeln!(
            out,
            "cliff[{}]: {} {cliff_sep} {}",
            cliff.kind,
            format_ts_ms_utc(cliff.at_ts_ms),
            cliff.detail
        )?;
    }

    if !d.ranked.is_empty() {
        writeln!(out, "{bold}templates (ranked by root-cause signal):{reset}")?;
        for rt in &d.ranked {
            let cl = &rt.cluster;
            let spark = cl.sparkline();
            let spark_col = if !llm_compact && !spark.is_empty() {
                format!(" [{spark}]")
            } else {
                String::new()
            };
            let tpl = clamp_chars(&cl.template_string(), 92);
            let sample = clamp_chars(&cl.sample_body, 68);
            writeln!(
                out,
                "  {:>3} {:>7}x {} {:<12} L{:<6} {}{}",
                rt.display_id,
                cl.count,
                sev_badge(cl.severity, color),
                rt.role,
                cl.first_line,
                tpl,
                spark_col,
            )?;
            if cl.template_string() != cl.sample_body {
                writeln!(out, "      {dim}e.g. {sample}{reset}")?;
            }
            if rt.role == "stacktrace"
                && d.first_failure.as_ref().is_none_or(|ff| ff.line_no != cl.first_line)
                && let Some(ref ml) = cl.sample_multiline
            {
                for frame in ml.lines().skip(1).take(2) {
                    writeln!(out, "      {dim}| {}{reset}", clamp_chars(frame, 110))?;
                }
            }
        }
    }

    if d.omitted_templates > 0 {
        writeln!(
            out,
            "{dim}... +{} lower-priority templates ({} events) omitted; raise --budget or run `zlog around L<line>` / `zlog raw T1`{reset}",
            d.omitted_templates, d.omitted_events
        )?;
    }
    Ok(())
}

fn render_digest_json(d: &FlightDigest, out: &mut dyn Write) -> io::Result<()> {
    let mut s = String::with_capacity(4096);
    s.push_str("{\"schema_version\":1,\"tool\":\"zlog\",\"source\":");
    s.push_str(&json_quote(&d.source_label));
    s.push_str(&format!(
        ",\"bytes_scanned\":{},\"total_lines\":{},\"total_events\":{},\"unique_templates\":{},\"approx_unique_messages\":{},\"cache_status\":{}",
        d.bytes_scanned,
        d.total_physical_lines,
        d.total_events,
        d.unique_templates,
        d.approx_unique_messages,
        json_quote(d.cache_status),
    ));
    match d.scanned_tail_bytes {
        Some(tb) => s.push_str(&format!(",\"scanned_tail_bytes\":{tb}")),
        None => s.push_str(",\"scanned_tail_bytes\":null"),
    }
    match (d.min_ts_ms, d.max_ts_ms) {
        (Some(a), Some(b)) => s.push_str(&format!(
            ",\"time_span\":{{\"start\":{},\"end\":{},\"start_ms\":{a},\"end_ms\":{b}}}",
            json_quote(&format_ts_ms_utc(a)),
            json_quote(&format_ts_ms_utc(b))
        )),
        _ => s.push_str(",\"time_span\":null"),
    }
    s.push_str(&format!(
        ",\"levels\":{{\"fatal\":{},\"error\":{},\"warn\":{},\"info\":{},\"debug\":{},\"unknown\":{}}}",
        d.level_counts[Severity::Fatal as usize],
        d.level_counts[Severity::Error as usize],
        d.level_counts[Severity::Warn as usize],
        d.level_counts[Severity::Info as usize],
        d.level_counts[Severity::Debug as usize],
        d.level_counts[Severity::Unknown as usize],
    ));
    s.push_str(&format!(
        ",\"hazards\":{{\"nul_bytes\":{},\"invalid_utf8\":{},\"truncated_stream\":{}}}",
        d.nul_bytes, d.invalid_utf8, d.truncated_stream
    ));
    s.push_str(",\"first_failure\":");
    match &d.first_failure {
        None => s.push_str("null"),
        Some(ff) => {
            s.push_str(&format!(
                "{{\"line\":{},\"severity\":{},\"preceding_healthy_events\":{},\"summary\":{}",
                ff.line_no,
                json_quote(ff.severity.as_str()),
                ff.preceding_healthy_events,
                json_quote(&ff.summary),
            ));
            match ff.ts_ms {
                Some(t) => {
                    s.push_str(&format!(",\"timestamp\":{}", json_quote(&format_ts_ms_utc(t))))
                }
                None => s.push_str(",\"timestamp\":null"),
            }
            match &ff.full_text {
                Some(ft) => s.push_str(&format!(",\"stacktrace\":{}", json_quote(ft))),
                None => s.push_str(",\"stacktrace\":null"),
            }
            s.push('}');
        }
    }
    s.push_str(",\"cliffs\":[");
    for (i, c) in d.cliffs.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!(
            "{{\"kind\":{},\"timestamp\":{},\"detail\":{}}}",
            json_quote(c.kind),
            json_quote(&format_ts_ms_utc(c.at_ts_ms)),
            json_quote(&c.detail)
        ));
    }
    s.push_str("],\"templates\":[");
    for (i, rt) in d.ranked.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let cl = &rt.cluster;
        s.push_str(&format!(
            "{{\"id\":{},\"hash\":{},\"role\":{},\"score\":{},\"severity\":{},\"count\":{},\"first_line\":{},\"last_line\":{},\"is_multiline\":{},\"template\":{},\"sample\":{},\"zrg_literal\":{}}}",
            json_quote(&rt.display_id),
            json_quote(&format!("{:016x}", rt.sig_hash)),
            json_quote(rt.role),
            rt.score,
            json_quote(cl.severity.as_str()),
            cl.count,
            cl.first_line,
            cl.last_line,
            cl.is_multiline,
            json_quote(&cl.template_string()),
            json_quote(&cl.sample_body),
            json_quote(&cl.best_static_literal()),
        ));
    }
    s.push_str(&format!(
        "],\"omitted_templates\":{},\"omitted_events\":{}}}\n",
        d.omitted_templates, d.omitted_events
    ));
    out.write_all(s.as_bytes())
}

pub fn render_around(slice: &AroundSlice, mode: OutputMode, out: &mut dyn Write) -> io::Result<()> {
    if mode == OutputMode::Json {
        let mut s = String::from("{\"schema_version\":1,\"mode\":\"around\",\"anchor\":");
        s.push_str(&json_quote(&slice.anchor_desc));
        s.push_str(&format!(",\"target_line\":{},\"entries\":[", slice.target_line));
        for (i, ent) in slice.entries.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            match ent {
                AroundEntry::Collapsed { omitted_events, sample_summary } => {
                    s.push_str(&format!(
                        "{{\"type\":\"collapsed\",\"omitted_events\":{},\"sample\":{}}}",
                        omitted_events,
                        json_quote(sample_summary)
                    ));
                }
                AroundEntry::Event { line_no, ts_ms, severity, body, full_text, is_focus } => {
                    s.push_str(&format!(
                        "{{\"type\":\"event\",\"line\":{},\"focus\":{},\"severity\":{},\"body\":{}",
                        line_no,
                        is_focus,
                        json_quote(severity.as_str()),
                        json_quote(body)
                    ));
                    if let Some(t) = ts_ms {
                        s.push_str(&format!(
                            ",\"timestamp\":{}",
                            json_quote(&format_ts_ms_utc(*t))
                        ));
                    }
                    if let Some(ft) = full_text {
                        s.push_str(&format!(",\"full_text\":{}", json_quote(ft)));
                    }
                    s.push('}');
                }
            }
        }
        s.push_str("]}\n");
        return out.write_all(s.as_bytes());
    }

    if slice.entries.is_empty() {
        writeln!(
            out,
            "zlog around: no matching event found for `{}`",
            sanitize_tty_str(&slice.anchor_desc, true)
        )?;
        return Ok(());
    }

    writeln!(out, "zlog around {}:", sanitize_tty_str(&slice.anchor_desc, true))?;
    for ent in &slice.entries {
        match ent {
            AroundEntry::Collapsed { omitted_events, sample_summary } => {
                writeln!(
                    out,
                    "    [... {omitted_events} background events omitted (e.g. {}) ...]",
                    clamp_chars(sample_summary, 72)
                )?;
            }
            AroundEntry::Event { line_no, ts_ms, severity, body, full_text, is_focus } => {
                let marker = if *is_focus { ">>>" } else { "   " };
                let ts_s =
                    ts_ms.map(|t| format!(" {}", &format_ts_ms_utc(t)[11..])).unwrap_or_default();
                writeln!(
                    out,
                    "{marker} L{:<6}{ts_s} [{}] {}",
                    line_no,
                    severity.as_str(),
                    clamp_chars(body, 140)
                )?;
                if let Some(ft) = full_text {
                    let cap = if *is_focus { 14 } else { 4 };
                    for frame in ft.lines().skip(1).take(cap) {
                        writeln!(out, "       | {}", clamp_chars(frame, 130))?;
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn render_diff(rep: &LogDiffReport, mode: OutputMode, out: &mut dyn Write) -> io::Result<()> {
    if mode == OutputMode::Json {
        let mut s = String::from("{\"schema_version\":1,\"mode\":\"diff\",\"good\":");
        s.push_str(&json_quote(&rep.good_label));
        s.push_str(",\"bad\":");
        s.push_str(&json_quote(&rep.bad_label));
        s.push_str(&format!(
            ",\"good_events\":{},\"bad_events\":{},\"shared_templates\":{},\"deltas\":[",
            rep.good_events, rep.bad_events, rep.shared_templates
        ));
        for (i, it) in rep.items.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!(
                "{{\"kind\":{},\"severity\":{},\"good_count\":{},\"bad_count\":{},\"bad_first_line\":{},\"template\":{},\"sample\":{}}}",
                json_quote(it.kind),
                json_quote(it.severity.as_str()),
                it.good_count,
                it.bad_count,
                it.bad_first_line,
                json_quote(&it.template),
                json_quote(&it.sample),
            ));
        }
        s.push_str("]}\n");
        return out.write_all(s.as_bytes());
    }

    writeln!(
        out,
        "zlog diff: {} ({} events) -> {} ({} events)  [{} unchanged templates hidden]",
        sanitize_tty_str(&rep.good_label, true),
        rep.good_events,
        sanitize_tty_str(&rep.bad_label, true),
        rep.bad_events,
        rep.shared_templates,
    )?;
    if rep.items.is_empty() {
        writeln!(out, "  no new templates, failure spikes, or vanished milestones detected.")?;
        return Ok(());
    }
    for it in &rep.items {
        match it.kind {
            "new_failure" | "new_template" => {
                writeln!(
                    out,
                    "  + NEW [{}] {:<12} {:>6}x (L{})  {}",
                    it.severity.as_str(),
                    it.kind,
                    it.bad_count,
                    it.bad_first_line,
                    clamp_chars(&it.template, 100),
                )?;
                writeln!(out, "      e.g. {}", clamp_chars(&it.sample, 110))?;
            }
            "volume_spike" => {
                writeln!(
                    out,
                    "  ^ SPIKE ({}.{}x) [{}] {} -> {} (L{})  {}",
                    it.ratio_x10 / 10,
                    it.ratio_x10 % 10,
                    it.severity.as_str(),
                    it.good_count,
                    it.bad_count,
                    it.bad_first_line,
                    clamp_chars(&it.template, 92),
                )?;
            }
            "missing_milestone" => {
                writeln!(
                    out,
                    "  - MISSING [{}] ({}x in good -> 0x in bad)  {}",
                    it.severity.as_str(),
                    it.good_count,
                    clamp_chars(&it.template, 100),
                )?;
            }
            _ => {}
        }
    }
    Ok(())
}
