//! Compact TTY (`NO_COLOR`-aware), `--llm` (`30–40` line Turn-1 prompt block), and `--json`
//! schema v1 renderers for `ZenLog` (`zlog`).

use std::io::{self, Write};

use crate::{
    around_diff::{AroundEntry, AroundSlice, LogDiffReport},
    rank::FlightDigest,
    simd::{Severity, format_ts_ms_utc},
    sys::{JsonOut, sanitize_tty_str},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputMode {
    Human { color: bool },
    Llm,
    Json,
}

fn human_bytes(b: u64) -> String {
    let bf = b as f64;
    match () {
        _ if bf >= 1073741824.0 => format!("{:.2} GiB", bf / 1073741824.0),
        _ if bf >= 1048576.0 => format!("{:.1} MiB", bf / 1048576.0),
        _ if bf >= 1024.0 => format!("{:.1} KiB", bf / 1024.0),
        _ => format!("{b} B"),
    }
}

pub(crate) fn to_plain_ascii(s: &str) -> String {
    if s.is_ascii() {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if c.is_ascii() {
            out.push(c);
        } else {
            match c {
                '…' => out.push_str("..."),
                '—' | '–' => out.push_str("--"),
                _ => {
                    use core::fmt::Write as _;
                    let u = c as u32;
                    if u <= 0xffff {
                        let _ = write!(out, "\\u{u:04x}");
                    } else {
                        let _ = write!(out, "\\U{u:08x}");
                    }
                }
            }
        }
    }
    out
}

pub(crate) fn fmt_tty_str(s: &str, ascii_only: bool) -> String {
    let clean = sanitize_tty_str(s, true);
    if ascii_only { to_plain_ascii(&clean) } else { clean }
}

fn clamp_chars_mode(s: &str, max_chars: usize, ascii_only: bool) -> String {
    let one: String =
        s.chars().map(|c| if matches!(c, '\n' | '\r' | '\t') { ' ' } else { c }).collect();
    let clean = fmt_tty_str(&one, ascii_only);
    if ascii_only {
        if clean.len() <= max_chars {
            return clean;
        }
        let mut out = clean;
        out.truncate(max_chars.saturating_sub(3));
        out.push_str("...");
        return out;
    }
    if clean.chars().count() <= max_chars {
        return clean;
    }
    let mut out: String = clean.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

pub fn render_digest(d: &FlightDigest, mode: OutputMode, out: &mut dyn Write) -> io::Result<()> {
    match mode {
        OutputMode::Json => render_digest_json(d, out),
        OutputMode::Llm => render_digest_text(d, false, true, out),
        OutputMode::Human { color } => render_digest_text(d, color, false, out),
    }
}

fn ascii_sparkline(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '·' => '.',
            '▁' | '▂' => '_',
            '▃' | '▄' => '-',
            '▅' | '▆' => '=',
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
    let (bold, dim, reset) = if color { ("\x1b[1m", "\x1b[2m", "\x1b[0m") } else { ("", "", "") };
    let cache_note = match (d.cache_status, d.scanned_tail_bytes) {
        ("hit", _) => " [cache:hit 0B tail]".to_string(),
        ("append_delta", Some(tb)) => format!(" [cache:+{} tail]", human_bytes(tb)),
        _ => String::new(),
    };

    let (src_s, sz_s) = (fmt_tty_str(&d.source_label, llm_compact), human_bytes(d.bytes_scanned));
    let (pl, evs, tpls) = (d.total_physical_lines, d.total_events, d.unique_templates);
    writeln!(
        out,
        "{bold}zlog{reset} {src_s}  ({sz_s} | {pl} lines -> {evs} events -> {tpls} templates){dim}{cache_note}{reset}"
    )?;

    if let (Some(min_t), Some(max_t)) = (d.min_ts_ms, d.max_ts_ms) {
        let span_s = (max_t.max(min_t).abs_diff(min_t)) as f64 / 1000.0;
        let fmt_sp = |s: &str| if llm_compact { ascii_sparkline(s) } else { s.to_string() };
        let (vol_s, err_s) = (fmt_sp(&d.volume_sparkline), fmt_sp(&d.error_sparkline));
        let (t0, t1) = (format_ts_ms_utc(min_t), format_ts_ms_utc(max_t));
        writeln!(out, "span: {t0} .. {t1} ({span_s:.1}s)  vol:[{vol_s}]  err:[{err_s}]")?;
    }

    let lc = &d.level_counts;
    writeln!(
        out,
        "levels: FATAL={} ERROR={} WARN={} INFO={} DEBUG={} OTHER={}  (~{} distinct msgs)",
        lc[5], lc[4], lc[3], lc[2], lc[1], lc[0], d.approx_unique_messages,
    )?;

    if d.nul_bytes > 0
        || d.invalid_utf8 > 0
        || d.truncated_stream
        || d.skipped_files > 0
        || d.unreadable_files > 0
    {
        let (nb, iu, tr) = (d.nul_bytes, d.invalid_utf8, d.truncated_stream);
        write!(out, "hazards: nul_bytes={nb} invalid_utf8={iu} truncated_stream={tr}")?;
        if d.skipped_files > 0 {
            write!(out, " skipped_files={} (2048-file cap)", d.skipped_files)?;
        }
        if d.unreadable_files > 0 {
            write!(out, " unreadable_files={}", d.unreadable_files)?;
        }
        writeln!(out)?;
    }

    if let Some(ref ff) = d.first_failure {
        let ts_s = ff.ts_ms.map(|t| format!(" @ {}", format_ts_ms_utc(t))).unwrap_or_default();
        let loc = match &ff.source_file {
            Some(sf) => format!("{}:L{}", fmt_tty_str(sf, llm_compact), ff.line_no),
            None => format!("L{}", ff.line_no),
        };
        let (sev, pre, sum) = (
            ff.severity.as_str(),
            ff.preceding_healthy_events,
            clamp_chars_mode(&ff.summary, 140, llm_compact),
        );
        writeln!(
            out,
            "{bold}first_failure:{reset} {loc}{ts_s} [{sev}] (after {pre} healthy events): {sum}"
        )?;
        for (idx, frame) in
            ff.full_text.iter().flat_map(|ft| ft.lines().skip(1).take(4)).enumerate()
        {
            writeln!(out, "  {dim}|{idx}:{reset} {}", clamp_chars_mode(frame, 130, llm_compact))?;
        }
    }

    let cliff_sep = if llm_compact { "--" } else { "—" };
    for cliff in d.cliffs.iter().take(3) {
        let (k, ts, det) =
            (cliff.kind, format_ts_ms_utc(cliff.at_ts_ms), fmt_tty_str(&cliff.detail, llm_compact));
        writeln!(out, "cliff[{k}]: {ts} {cliff_sep} {det}")?;
    }

    if !d.ranked.is_empty() {
        writeln!(out, "{bold}templates (ranked by root-cause signal):{reset}")?;
        for rt in &d.ranked {
            let (cl, spark) = (&rt.cluster, rt.cluster.sparkline());
            let spark_col = if !llm_compact && !spark.is_empty() {
                format!(" [{spark}]")
            } else {
                String::new()
            };
            let (tpl_raw, badge) = (cl.template_string(), sev_badge(cl.severity, color));
            let (id, cnt, role, l1, tpl) = (
                &rt.display_id,
                cl.count,
                rt.role,
                cl.first_line,
                clamp_chars_mode(&tpl_raw, 92, llm_compact),
            );
            writeln!(out, "  {id:>3} {cnt:>7}x {badge} {role:<12} L{l1:<6} {tpl}{spark_col}")?;
            if tpl_raw != cl.sample_body {
                writeln!(
                    out,
                    "      {dim}e.g. {}{reset}",
                    clamp_chars_mode(&cl.sample_body, 68, llm_compact)
                )?;
            }
            if rt.role == "stacktrace"
                && d.first_failure.as_ref().is_none_or(|ff| ff.line_no != cl.first_line)
                && let Some(ref ml) = cl.sample_multiline
            {
                for frame in ml.lines().skip(1).take(2) {
                    writeln!(
                        out,
                        "      {dim}| {}{reset}",
                        clamp_chars_mode(frame, 110, llm_compact)
                    )?;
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
    let [u_c, d_c, i_c, w_c, e_c, f_c] = d.level_counts;
    let mut j = JsonOut(String::with_capacity(4096));
    j.obj(|o| {
        o.v1()
            .str("source", &d.source_label)
            .num("bytes_scanned", d.bytes_scanned)
            .num("total_lines", d.total_physical_lines)
            .num("total_events", d.total_events)
            .num("unique_templates", d.unique_templates)
            .num("approx_unique_messages", d.approx_unique_messages)
            .str("cache_status", d.cache_status)
            .opt_num("scanned_tail_bytes", d.scanned_tail_bytes);
        if let (Some(a), Some(b)) = (d.min_ts_ms, d.max_ts_ms) {
            o.field_obj("time_span", |ts| {
                let (sa, sb) = (format_ts_ms_utc(a), format_ts_ms_utc(b));
                ts.str("start", &sa).str("end", &sb).num("start_ms", a).num("end_ms", b);
            });
        } else {
            o.null("time_span");
        }
        o.field_obj("levels", |lv| {
            for (k, v) in [
                ("fatal", f_c),
                ("error", e_c),
                ("warn", w_c),
                ("info", i_c),
                ("debug", d_c),
                ("unknown", u_c),
            ] {
                lv.num(k, v);
            }
        })
        .field_obj("hazards", |hz| {
            hz.num("nul_bytes", d.nul_bytes)
                .num("invalid_utf8", d.invalid_utf8)
                .bool("truncated_stream", d.truncated_stream)
                .num("skipped_files", d.skipped_files)
                .num("unreadable_files", d.unreadable_files);
        });
        if let Some(ff) = &d.first_failure {
            let ts = ff.ts_ms.map(format_ts_ms_utc);
            o.field_obj("first_failure", |f| {
                if let Some(ref sf) = ff.source_file {
                    f.str("file", sf);
                }
                f.num("line", ff.line_no)
                    .str("severity", ff.severity.as_str())
                    .num("preceding_healthy_events", ff.preceding_healthy_events)
                    .str("summary", &ff.summary)
                    .opt_str("timestamp", ts.as_deref())
                    .opt_str("stacktrace", ff.full_text.as_deref());
            });
        } else {
            o.null("first_failure");
        }
        o.field_arr("cliffs", |arr| {
            for c in &d.cliffs {
                arr.obj(|co| {
                    let ts = format_ts_ms_utc(c.at_ts_ms);
                    co.str("kind", c.kind).str("timestamp", &ts).str("detail", &c.detail);
                });
            }
        })
        .field_arr("templates", |arr| {
            for rt in &d.ranked {
                let (cl, h) = (&rt.cluster, format!("{:016x}", rt.sig_hash));
                arr.obj(|to| {
                    to.str("id", &rt.display_id)
                        .str("hash", &h)
                        .str("role", rt.role)
                        .num("score", rt.score)
                        .str("severity", cl.severity.as_str())
                        .num("count", cl.count)
                        .num("first_line", cl.first_line)
                        .num("last_line", cl.last_line)
                        .bool("is_multiline", cl.is_multiline)
                        .str("template", &cl.template_string())
                        .str("sample", &cl.sample_body)
                        .str("zrg_literal", cl.best_static_literal());
                });
            }
        })
        .num("omitted_templates", d.omitted_templates)
        .num("omitted_events", d.omitted_events);
    });
    j.finish_line(out)
}

pub fn render_around(slice: &AroundSlice, mode: OutputMode, out: &mut dyn Write) -> io::Result<()> {
    if mode == OutputMode::Json {
        let mut j = JsonOut::new();
        j.obj(|o| {
            o.v1()
                .str("mode", "around")
                .str("anchor", &slice.anchor_desc)
                .num("target_line", slice.target_line)
                .field_arr("entries", |arr| {
                    for ent in &slice.entries {
                        let _ = match ent {
                            AroundEntry::Collapsed { omitted_events, sample_summary } => {
                                arr.obj(|eo| {
                                    eo.str("type", "collapsed")
                                        .num("omitted_events", omitted_events)
                                        .str("sample", sample_summary);
                                })
                            }
                            AroundEntry::Event {
                                line_no,
                                ts_ms,
                                severity,
                                body,
                                full_text,
                                is_focus,
                            } => arr.obj(|eo| {
                                eo.str("type", "event")
                                    .num("line", line_no)
                                    .bool("focus", *is_focus)
                                    .str("severity", severity.as_str())
                                    .str("body", body);
                                if let Some(t) = ts_ms.map(format_ts_ms_utc) {
                                    eo.str("timestamp", &t);
                                }
                                if let Some(ft) = full_text {
                                    eo.str("full_text", ft);
                                }
                            }),
                        };
                    }
                });
        });
        return j.finish_line(out);
    }
    let llm = mode == OutputMode::Llm;
    let anch = fmt_tty_str(&slice.anchor_desc, llm);
    if slice.entries.is_empty() {
        return writeln!(out, "zlog around: no matching event found for `{anch}`");
    }
    writeln!(out, "zlog around {anch}:")?;
    for ent in &slice.entries {
        match ent {
            AroundEntry::Collapsed { omitted_events, sample_summary } => {
                let s = clamp_chars_mode(sample_summary, 72, llm);
                writeln!(
                    out,
                    "    [... {omitted_events} background events omitted (e.g. {s}) ...]"
                )?;
            }
            AroundEntry::Event { line_no, ts_ms, severity, body, full_text, is_focus } => {
                let (m, sev, b) = (
                    if *is_focus { ">>>" } else { "   " },
                    severity.as_str(),
                    clamp_chars_mode(body, 140, llm),
                );
                let ts_s = ts_ms
                    .map(|t| {
                        let f = format_ts_ms_utc(t);
                        format!(" {}", f.split_once('T').map_or(f.as_str(), |(_, r)| r))
                    })
                    .unwrap_or_default();
                writeln!(out, "{m} L{line_no:<6}{ts_s} [{sev}] {b}")?;
                let cap = if *is_focus { 14 } else { 4 };
                for frame in full_text.iter().flat_map(|ft| ft.lines().skip(1).take(cap)) {
                    writeln!(out, "       | {}", clamp_chars_mode(frame, 130, llm))?;
                }
            }
        }
    }
    Ok(())
}

pub fn render_diff(rep: &LogDiffReport, mode: OutputMode, out: &mut dyn Write) -> io::Result<()> {
    if mode == OutputMode::Json {
        let mut j = JsonOut::new();
        j.obj(|o| {
            o.v1()
                .str("mode", "diff")
                .str("good", &rep.good_label)
                .str("bad", &rep.bad_label)
                .num("good_events", rep.good_events)
                .num("bad_events", rep.bad_events)
                .num("shared_templates", rep.shared_templates)
                .field_arr("deltas", |arr| {
                    for it in &rep.items {
                        arr.obj(|io| {
                            io.str("kind", it.kind)
                                .str("severity", it.severity.as_str())
                                .num("good_count", it.good_count)
                                .num("bad_count", it.bad_count)
                                .num("bad_first_line", it.bad_first_line)
                                .str("template", &it.template)
                                .str("sample", &it.sample);
                        });
                    }
                });
        });
        return j.finish_line(out);
    }

    let llm = mode == OutputMode::Llm;
    let (good_s, bad_s) = (fmt_tty_str(&rep.good_label, llm), fmt_tty_str(&rep.bad_label, llm));
    let (ge, be, sh) = (rep.good_events, rep.bad_events, rep.shared_templates);
    writeln!(
        out,
        "zlog diff: {good_s} ({ge} events) -> {bad_s} ({be} events)  [{sh} unchanged templates hidden]"
    )?;
    if rep.items.is_empty() {
        return writeln!(
            out,
            "  no new templates, failure spikes, or vanished milestones detected."
        );
    }
    for it in &rep.items {
        let (sev, tpl, k, bc, fl) = (
            it.severity.as_str(),
            clamp_chars_mode(&it.template, 100, llm),
            it.kind,
            it.bad_count,
            it.bad_first_line,
        );
        match k {
            "new_failure" | "new_template" => {
                writeln!(out, "  + NEW [{sev}] {k:<12} {bc:>6}x (L{fl})  {tpl}")?;
                writeln!(out, "      e.g. {}", clamp_chars_mode(&it.sample, 110, llm))?;
            }
            "volume_spike" => {
                let (ri, rf, st) =
                    (it.ratio_x10 / 10, it.ratio_x10 % 10, clamp_chars_mode(&it.template, 92, llm));
                writeln!(
                    out,
                    "  ^ SPIKE ({ri}.{rf}x) [{sev}] {} -> {bc} (L{fl})  {st}",
                    it.good_count
                )?;
            }
            "missing_milestone" => {
                writeln!(
                    out,
                    "  - MISSING [{sev}] ({}x in good -> 0x in bad)  {tpl}",
                    it.good_count
                )?;
            }
            _ => {}
        }
    }
    Ok(())
}
