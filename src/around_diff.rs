//! Causal flight-recorder commands: `zlog around`, `zlog diff`, and `zlog raw`.

use core::fmt::Write as _;
use std::{
    collections::{HashMap, VecDeque},
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use crate::{
    drain::{DrainState, TemplateCluster, event_passes_filter},
    multiline::{
        EventStitcher, LogicalEvent, clamp_utf8, is_continuation_raw_line, utf8_floor_boundary,
    },
    rank::{FlightDigest, RankedTemplate, build_flight_digest},
    simd::{
        Severity, format_ts_ms_utc, parse_hms_tod_ms, parse_leading_timestamp, parse_line,
        parse_time_spec_ms,
    },
    stream::{
        CompressionKind, ScanFilter, collect_log_files_list, detect_compression, detect_line_delim,
        open_decoded_reader, probe_path_handoff, rel_file_label, scan_target_path,
    },
    sys::{open_regular_ro, pread_full, sanitize_tty_str},
};

#[derive(Clone, Debug)]
pub enum AroundAnchor {
    Line(u64),
    TimestampMs(i64),
    TimeOfDayMs(i64),
    TemplateQuery(String),
}

pub fn parse_around_anchor(spec: &str) -> AroundAnchor {
    let s = spec.trim();
    if let Some(num) = s.strip_prefix('L').or_else(|| s.strip_prefix("line:")).or_else(|| {
        (!s.is_empty() && s.len() <= 9 && s.bytes().all(|b| b.is_ascii_digit())).then_some(s)
    }) && let Ok(n) = num.parse::<u64>()
    {
        return AroundAnchor::Line(n.max(1));
    }
    if !s.contains('-')
        && s.contains(':')
        && s.len() >= 5
        && let Some(t) = parse_hms_tod_ms(s)
    {
        return AroundAnchor::TimeOfDayMs(t);
    }
    if let Some((ms, _)) = parse_leading_timestamp(s.as_bytes()).filter(|&(_, c)| c == s.len()) {
        return AroundAnchor::TimestampMs(ms);
    }
    if matches!(s.len(), 10 | 13 | 16 | 19)
        && s.bytes().all(|b| b.is_ascii_digit())
        && let Ok(n) = s.parse::<i64>()
    {
        return AroundAnchor::TimestampMs(match s.len() {
            10 => n.saturating_mul(1_000),
            13 => n,
            16 => n / 1_000,
            _ => n / 1_000_000,
        });
    }
    if (s.contains(':') || (s.contains('-') && s.len() >= 10))
        && let Some(ms) = parse_time_spec_ms(s, 0)
    {
        return AroundAnchor::TimestampMs(ms);
    }
    AroundAnchor::TemplateQuery(s.to_string())
}

fn find_ranked_template<'a>(digest: &'a FlightDigest, query: &str) -> Option<&'a RankedTemplate> {
    let q = query.trim();
    let (q_up, q_lo) = (q.to_ascii_uppercase(), q.to_ascii_lowercase());
    let is_hex = (4..=16).contains(&q_lo.len()) && q_lo.bytes().all(|b| b.is_ascii_hexdigit());
    digest.ranked.iter().find(|rt| {
        rt.display_id == q_up
            || (is_hex
                && (rt.cluster.short_id_hex() == q_lo
                    || format!("{:016x}", rt.sig_hash).starts_with(&q_lo)))
    })
}

#[derive(Clone, Debug)]
pub struct AroundSlice {
    pub anchor_desc: String,
    pub target_line: u64,
    pub bytes_scanned: u64,
    pub cache_status: &'static str,
    pub entries: Vec<AroundEntry>,
}

#[derive(Clone, Debug)]
pub enum AroundEntry {
    Event {
        line_no: u64,
        ts_ms: Option<i64>,
        severity: Severity,
        body: String,
        full_text: Option<String>,
        is_focus: bool,
    },
    Collapsed {
        omitted_events: usize,
        sample_summary: String,
    },
}

impl AroundEntry {
    fn from_event(ev: &LogicalEvent, is_focus: bool) -> Self {
        Self::Event {
            line_no: ev.start_line,
            ts_ms: ev.ts_ms,
            severity: ev.severity,
            body: ev.primary_body.clone(),
            full_text: ev.full_text.clone(),
            is_focus,
        }
    }
}

/// Streams `path` in bounded RAM (`<= 256` event ring buffer) to extract a causal slice around `anchor`.
pub fn extract_around_slice(
    path: &Path,
    anchor_spec: &str,
    context_events: usize,
    use_cache: bool,
) -> io::Result<AroundSlice> {
    extract_around_slice_filtered(
        path,
        anchor_spec,
        context_events,
        &ScanFilter { use_cache, ..Default::default() },
    )
}

pub fn extract_around_slice_filtered(
    path: &Path,
    anchor_spec: &str,
    context_events: usize,
    filter: &ScanFilter,
) -> io::Result<AroundSlice> {
    let ctx = context_events.clamp(1, 120);
    let trimmed = anchor_spec.trim();
    let mut anchor = parse_around_anchor(trimmed);
    let flt = filter.as_ref();
    let maybe_hex_id = (4..=16).contains(&trimmed.len())
        && !trimmed.starts_with('L')
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        && (trimmed.len() == 4
            || trimmed.len() >= 14
            || trimmed.bytes().any(|b| !b.is_ascii_digit()));
    let mut stdin_replay: Option<crate::stream::StdinReplay> = None;
    let mut cache_status = if path == Path::new("-") {
        "stream"
    } else if path.is_dir() {
        "dir_scan"
    } else if filter.use_cache {
        "unindexed"
    } else {
        "bypassed"
    };

    if matches!(anchor, AroundAnchor::TemplateQuery(_)) || maybe_hex_id {
        let digest_opt = if path == Path::new("-") {
            let (replay, st, nb) = crate::stream::scan_stdin_buffered(filter)?;
            stdin_replay = Some(replay);
            Some(build_flight_digest("stdin".into(), nb, &st, usize::MAX, "stream", None))
        } else if let Ok(o) = scan_target_path(path, filter) {
            cache_status = o.cache_status;
            Some(build_flight_digest(
                o.label,
                o.bytes_total,
                &o.state,
                usize::MAX,
                o.cache_status,
                o.scanned_tail_bytes,
            ))
        } else {
            None
        };
        if let Some(d) = digest_opt {
            let q_lo = trimmed.to_ascii_lowercase();
            if let Some(rt) = find_ranked_template(&d, trimmed).or_else(|| {
                matches!(anchor, AroundAnchor::TemplateQuery(_))
                    .then(|| {
                        d.ranked.iter().find(|rt| {
                            rt.cluster.template_string().to_ascii_lowercase().contains(&q_lo)
                        })
                    })
                    .flatten()
            }) {
                anchor = AroundAnchor::Line(rt.cluster.first_line);
            }
        }
    }

    let skip_until_line = match anchor {
        AroundAnchor::Line(target_l) => target_l.saturating_sub((ctx as u64 + 1) * 96 + 128),
        _ => 0,
    };

    let mut before_ring: VecDeque<LogicalEvent> = VecDeque::with_capacity(ctx + 1);
    let (mut focus_ev, mut after_vec, mut first_ts_ms) = (None, Vec::with_capacity(ctx), None);
    let (mut fb_before, mut fb_focus, mut fb_after) = (Vec::new(), None, Vec::new());

    let mut on_event = |ev: LogicalEvent| -> bool {
        if let Some(ts) = ev.ts_ms {
            first_ts_ms.get_or_insert(ts);
        }
        if focus_ev.is_none() {
            let hit = match &anchor {
                AroundAnchor::Line(target_l) => {
                    let end_l = ev.start_line + u64::from(ev.line_count.saturating_sub(1));
                    (*target_l >= ev.start_line && *target_l <= end_l) || ev.start_line >= *target_l
                }
                AroundAnchor::TimestampMs(target_ms) => ev.ts_ms.is_some_and(|t| t >= *target_ms),
                AroundAnchor::TimeOfDayMs(tod_ms) => match ev.ts_ms {
                    Some(t) => {
                        let t0 = first_ts_ms.unwrap_or(t);
                        let cand0 = t0 - t0.rem_euclid(86_400_000) + *tod_ms;
                        if cand0 < t0 {
                            if fb_focus.is_none() && t >= cand0 {
                                fb_before = before_ring.iter().cloned().collect();
                                fb_focus = Some(ev.clone());
                            } else if fb_focus.is_some() && fb_after.len() < ctx {
                                fb_after.push(compact_context_event(ev.clone()));
                            }
                            t >= cand0 + 86_400_000
                        } else {
                            t >= cand0
                        }
                    }
                    None => {
                        if fb_focus.is_some() && fb_after.len() < ctx {
                            fb_after.push(compact_context_event(ev.clone()));
                        }
                        false
                    }
                },
                AroundAnchor::TemplateQuery(sub) => {
                    event_passes_filter(&ev, flt)
                        && crate::drain::contains_ascii_nocase(
                            ev.primary_body.as_bytes(),
                            sub.as_bytes(),
                        )
                }
            };
            if hit {
                focus_ev = Some(ev);
            } else {
                if before_ring.len() >= ctx {
                    before_ring.pop_front();
                }
                before_ring.push_back(compact_context_event(ev));
            }
            true
        } else {
            after_vec.push(compact_context_event(ev));
            after_vec.len() < ctx
        }
    };

    let bytes_scanned = if let Some(replay) = stdin_replay {
        let mut rdr = replay.into_reader();
        stream_events_try(rdr.as_mut(), 1, skip_until_line, None, |ev| Ok(on_event(ev)))?.1
    } else if path.is_dir() {
        let walk = collect_log_files_list(path)?;
        let (mut cum_line, mut bytes_acc) = (1u64, 0u64);
        for fp in &walk.files {
            if probe_path_handoff(fp).is_some() {
                continue;
            }
            let Ok(mut rdr) = open_decoded_reader(fp) else { continue };
            let (next_line, nb, cont) =
                stream_events_try(rdr.as_mut(), cum_line, skip_until_line, None, |ev| {
                    Ok(on_event(ev))
                })?;
            cum_line = next_line;
            bytes_acc += nb;
            if !cont {
                break;
            }
        }
        bytes_acc
    } else {
        let mut reader = open_decoded_reader(path)?;
        stream_events_try(reader.as_mut(), 1, skip_until_line, None, |ev| Ok(on_event(ev)))?.1
    };

    if focus_ev.is_none()
        && let Some(fb) = fb_focus
    {
        (before_ring, focus_ev, after_vec) = (fb_before.into(), Some(fb), fb_after);
    }

    let Some(focus) = focus_ev else {
        return Ok(AroundSlice {
            anchor_desc: anchor_spec.to_string(),
            target_line: 0,
            bytes_scanned,
            cache_status,
            entries: Vec::new(),
        });
    };
    let target_line = focus.start_line;
    let anchor_desc = focus.ts_ms.map_or_else(
        || format!("line {target_line}"),
        |ts| format!("line {target_line} ({})", format_ts_ms_utc(ts)),
    );
    let mut entries = Vec::new();
    collapse_context_run(before_ring.make_contiguous(), false, &mut entries);
    entries.push(AroundEntry::from_event(&focus, true));
    collapse_context_run(&after_vec, true, &mut entries);
    Ok(AroundSlice { anchor_desc, target_line, bytes_scanned, cache_status, entries })
}

fn compact_context_event(mut ev: LogicalEvent) -> LogicalEvent {
    if let Some(ref mut ft) = ev.full_text
        && ft.len() > 3072
    {
        ft.truncate(utf8_floor_boundary(ft, 3072));
        ft.push_str("\n…[truncated context stack]");
        ft.shrink_to_fit();
    }
    ev
}

fn collapse_context_run(evs: &[LogicalEvent], is_after: bool, out: &mut Vec<AroundEntry>) {
    let (mut bg_run, total) = (Vec::new(), evs.len());
    for (idx, ev) in evs.iter().enumerate() {
        let near_focus = if is_after { idx < 3 } else { idx + 3 >= total };
        if near_focus || ev.severity >= Severity::Warn || ev.is_multiline {
            flush_bg_run(&mut bg_run, out);
            out.push(AroundEntry::from_event(ev, false));
        } else {
            bg_run.push(ev);
        }
    }
    flush_bg_run(&mut bg_run, out);
}

fn flush_bg_run(bg_run: &mut Vec<&LogicalEvent>, out: &mut Vec<AroundEntry>) {
    if bg_run.len() <= 2 {
        for ev in bg_run.drain(..) {
            out.push(AroundEntry::from_event(ev, false));
        }
    } else {
        let (sample, n) = (bg_run[0].primary_body.clone(), bg_run.len());
        bg_run.clear();
        out.push(AroundEntry::Collapsed { omitted_events: n, sample_summary: sample });
    }
}

fn stream_events_try<F: FnMut(LogicalEvent) -> io::Result<bool>>(
    reader: &mut dyn Read,
    start_line_no: u64,
    skip_until_line: u64,
    grep_pat: Option<&[u8]>,
    mut on_ev: F,
) -> io::Result<(u64, u64, bool)> {
    let (mut buf, mut carry, mut stitcher) =
        (vec![0u8; 128 * 1024], Vec::with_capacity(4096), EventStitcher::new());
    let (mut line_no, mut bytes_read, mut keep_going, mut delim_opt, mut skipped_tail_bytes) =
        (start_line_no, 0u64, true, None::<u8>, false);

    while keep_going {
        let mut hit_eof = false;
        let n = if delim_opt.is_none() {
            let (filled, eof, _) = crate::stream::read_probe_64k(reader, &mut buf);
            hit_eof = eof;
            filled
        } else {
            reader.read(&mut buf).unwrap_or(0)
        };
        if n == 0 {
            break;
        }
        bytes_read += n as u64;
        let delim = *delim_opt.get_or_insert_with(|| {
            detect_line_delim(&buf[..n.min(65_536)], hit_eof && n <= 65_536)
        });
        let mut pos = 0usize;
        if line_no < skip_until_line && carry.is_empty() {
            let (mut adv, mut reached) = (0usize, false);
            for rel in memchr::memchr_iter(delim, &buf[..n]) {
                line_no += 1;
                adv = rel + 1;
                if line_no >= skip_until_line {
                    reached = true;
                    break;
                }
            }
            if !reached {
                skipped_tail_bytes = adv < n;
                if hit_eof {
                    break;
                }
                continue;
            }
            skipped_tail_bytes = false;
            pos = adv;
        }
        while pos < n && keep_going {
            if let Some(rel) = memchr::memchr(delim, &buf[pos..n]) {
                skipped_tail_bytes = false;
                let seg = &buf[pos..pos + rel];
                let raw: &[u8] = if carry.is_empty() {
                    crate::stream::strip_trail_cr(seg, delim)
                } else {
                    carry.extend_from_slice(
                        &seg[..seg.len().min((256 * 1024usize).saturating_sub(carry.len()))],
                    );
                    if delim == b'\n' && carry.last() == Some(&b'\r') {
                        carry.pop();
                    }
                    carry.as_slice()
                };
                if line_no >= skip_until_line
                    && let Some(ev) = stitcher.push_line_with_grep(line_no, raw, grep_pat)
                {
                    keep_going = on_ev(ev)?;
                }
                carry.clear();
                line_no += 1;
                pos += rel + 1;
            } else if line_no >= skip_until_line {
                let seg = &buf[pos..n];
                carry.extend_from_slice(
                    &seg[..seg.len().min((256 * 1024usize).saturating_sub(carry.len()))],
                );
                break;
            } else {
                skipped_tail_bytes = true;
                break;
            }
        }
        if hit_eof {
            break;
        }
    }
    if keep_going && skipped_tail_bytes && carry.is_empty() {
        line_no += 1;
    }
    if keep_going && !carry.is_empty() && line_no >= skip_until_line {
        let tail = if delim_opt != Some(b'\r') {
            carry.strip_suffix(b"\r").unwrap_or(&carry)
        } else {
            carry.as_slice()
        };
        if let Some(ev) = stitcher.push_line_with_grep(line_no, tail, grep_pat) {
            keep_going = on_ev(ev)?;
        }
        line_no += 1;
    }
    if keep_going && let Some(ev) = stitcher.finish() {
        keep_going = on_ev(ev)?;
    }
    Ok((line_no, bytes_read, keep_going))
}

#[derive(Clone, Debug)]
pub struct DiffItem {
    pub kind: &'static str,
    pub severity: Severity,
    pub good_count: u64,
    pub bad_count: u64,
    pub ratio_x10: u64,
    pub template: String,
    pub sample: String,
    pub bad_first_line: u64,
}

#[derive(Clone, Debug)]
pub struct LogDiffReport {
    pub good_label: String,
    pub bad_label: String,
    pub good_events: u64,
    pub bad_events: u64,
    pub shared_templates: usize,
    pub items: Vec<DiffItem>,
}

pub fn diff_drain_states(
    good_label: String,
    good: &DrainState,
    bad_label: String,
    bad: &DrainState,
    budget: usize,
) -> LogDiffReport {
    let good_map: HashMap<u64, &TemplateCluster> =
        good.clusters.iter().map(|c| (c.sig_hash, c)).collect();
    let bad_map: HashMap<u64, &TemplateCluster> =
        bad.clusters.iter().map(|c| (c.sig_hash, c)).collect();
    let (mut shared, mut items) = (0usize, Vec::new());

    let mut push = |kind, cl: &TemplateCluster, gc, bc, rx, sample, bad_first_line| {
        items.push(DiffItem {
            kind,
            severity: cl.severity,
            good_count: gc,
            bad_count: bc,
            ratio_x10: rx,
            template: cl.template_string(),
            sample,
            bad_first_line,
        });
    };
    for bc in &bad.clusters {
        if let Some(&gc) = good_map.get(&bc.sig_hash) {
            shared += 1;
            let rx = (bc.count.saturating_mul(10)) / gc.count.max(1);
            if (rx >= 50 && bc.count >= 10)
                || (bc.severity >= Severity::Warn && rx >= 25 && bc.count >= 3)
            {
                let smp = bc.sample_body.clone();
                push("volume_spike", bc, gc.count, bc.count, rx, smp, bc.first_line);
            }
        } else {
            let k = if bc.severity >= Severity::Warn || bc.is_multiline {
                "new_failure"
            } else {
                "new_template"
            };
            let smp = bc.sample_multiline.clone().unwrap_or_else(|| bc.sample_body.clone());
            push(k, bc, 0, bc.count, bc.count.saturating_mul(10), smp, bc.first_line);
        }
    }
    for gc in &good.clusters {
        if !bad_map.contains_key(&gc.sig_hash) && gc.severity <= Severity::Info && gc.count <= 20 {
            push("missing_milestone", gc, gc.count, 0, 0, gc.sample_body.clone(), 0);
        }
    }
    let rk = |k: &str| match k {
        "new_failure" => 4,
        "volume_spike" => 3,
        "missing_milestone" => 2,
        _ => 1,
    };
    items.sort_by(|a, b| {
        (rk(b.kind), b.severity, b.bad_count).cmp(&(rk(a.kind), a.severity, a.bad_count))
    });
    items.truncate(budget.max(8));
    let (good_events, bad_events) = (good.total_events, bad.total_events);
    LogDiffReport {
        good_label,
        bad_label,
        good_events,
        bad_events,
        shared_templates: shared,
        items,
    }
}

/// Companion jump (`zlog raw <T#|hash> <file|dir|->`): delegates to `zrg` on `PATH` or streams internally.
pub fn emit_raw_template_matches(
    digest: &FlightDigest,
    template_query: &str,
    path: &Path,
    filter: &ScanFilter,
    limit: usize,
    out: &mut dyn Write,
) -> io::Result<usize> {
    emit_raw_template_matches_mode(
        digest,
        template_query,
        path,
        filter,
        limit,
        crate::render::OutputMode::Human { color: false },
        out,
    )
}

#[derive(Default)]
struct RawJsonStreamer {
    started: bool,
    matched: usize,
    scratch: String,
}

impl RawJsonStreamer {
    fn write_header(
        &mut self,
        out: &mut dyn Write,
        digest: &FlightDigest,
        display_id: &str,
        sig_hash: u64,
    ) -> io::Result<()> {
        if self.started {
            return Ok(());
        }
        self.started = true;
        self.scratch.clear();
        self.scratch
            .push_str("{\"schema_version\":1,\"tool\":\"zlog\",\"mode\":\"raw\",\"source\":\"");
        crate::sys::json_escape_into(&mut self.scratch, &digest.source_label);
        self.scratch.push_str("\",\"template_id\":\"");
        crate::sys::json_escape_into(&mut self.scratch, display_id);
        let _ = write!(self.scratch, "\",\"sig_hash\":\"{sig_hash:016x}\",\"matches\":[");
        out.write_all(self.scratch.as_bytes())
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_row(
        &mut self,
        out: &mut dyn Write,
        digest: &FlightDigest,
        display_id: &str,
        sig_hash: u64,
        file_lbl: Option<&str>,
        lno: u64,
        text: &str,
    ) -> io::Result<()> {
        self.write_header(out, digest, display_id, sig_hash)?;
        self.scratch.clear();
        if self.matched > 0 {
            self.scratch.push(',');
        }
        self.scratch.push('{');
        if let Some(f) = file_lbl {
            self.scratch.push_str("\"file\":\"");
            crate::sys::json_escape_into(&mut self.scratch, &sanitize_tty_str(f, false));
            self.scratch.push_str("\",");
        }
        let _ = write!(self.scratch, "\"line\":{lno},\"text\":\"");
        crate::sys::json_escape_into(&mut self.scratch, &sanitize_tty_str(text, false));
        self.scratch.push_str("\"}");
        out.write_all(self.scratch.as_bytes())?;
        if self.scratch.capacity() > 64 * 1024 {
            self.scratch = String::with_capacity(1024);
        }
        self.matched += 1;
        Ok(())
    }

    fn finish(
        &mut self,
        out: &mut dyn Write,
        digest: &FlightDigest,
        display_id: &str,
        sig_hash: u64,
    ) -> io::Result<usize> {
        self.write_header(out, digest, display_id, sig_hash)?;
        writeln!(out, "],\"matched\":{}}}", self.matched)?;
        Ok(self.matched)
    }
}

#[allow(clippy::too_many_arguments)]
fn write_raw_line(
    out: &mut dyn Write,
    digest: &FlightDigest,
    display_id: &str,
    sig_hash: u64,
    file_lbl: Option<&str>,
    lno: u64,
    text: &str,
    mode: crate::render::OutputMode,
    json_stream: &mut RawJsonStreamer,
) -> io::Result<()> {
    match mode {
        crate::render::OutputMode::Json => {
            json_stream.emit_row(out, digest, display_id, sig_hash, file_lbl, lno, text)
        }
        crate::render::OutputMode::Llm => {
            let body = crate::render::fmt_tty_str(text, true);
            match file_lbl {
                Some(f) => writeln!(out, "{}:{lno}:{body}", crate::render::to_plain_ascii(f)),
                None => writeln!(out, "{lno}:{body}"),
            }
        }
        crate::render::OutputMode::Human { .. } => {
            let body = sanitize_tty_str(text, true);
            match file_lbl {
                Some(f) => writeln!(out, "{}:{lno}:{body}", sanitize_tty_str(f, true)),
                None => writeln!(out, "{lno}:{body}"),
            }
        }
    }
}

pub fn emit_raw_template_matches_mode(
    digest: &FlightDigest,
    template_query: &str,
    path: &Path,
    filter: &ScanFilter,
    limit: usize,
    mode: crate::render::OutputMode,
    out: &mut dyn Write,
) -> io::Result<usize> {
    if path.is_dir() {
        let cap = limit.max(1);
        let Some(rt) = find_ranked_template(digest, template_query) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "template `{template_query}` not found in digest (pass T1, T2, or 4-hex ID)"
                ),
            ));
        };
        let flt = filter.as_ref();
        let grep_pat = flt.grep_sub.map(str::as_bytes);
        let walk = collect_log_files_list(path)?;
        let (mut cum_line, mut matched, mut json_stream) =
            (1u64, 0usize, RawJsonStreamer::default());
        for fp in &walk.files {
            if probe_path_handoff(fp).is_some() {
                continue;
            }
            let Ok(mut rdr) = open_decoded_reader(fp) else { continue };
            let lbl = rel_file_label(path, fp);
            let (next_line, _, cont) =
                stream_events_try(rdr.as_mut(), cum_line, 0, grep_pat, |ev| {
                    if event_passes_filter(&ev, flt) && rt.cluster.matches_event(&ev) {
                        let text = ev.full_text.as_deref().unwrap_or(&ev.primary_body);
                        write_raw_line(
                            out,
                            digest,
                            &rt.display_id,
                            rt.sig_hash,
                            Some(&lbl),
                            ev.start_line,
                            text,
                            mode,
                            &mut json_stream,
                        )?;
                        matched += 1;
                    }
                    Ok(matched < cap)
                })?;
            cum_line = next_line;
            if !cont {
                break;
            }
        }
        if mode == crate::render::OutputMode::Json {
            return json_stream.finish(out, digest, &rt.display_id, rt.sig_hash);
        }
        return Ok(matched);
    }
    let reader = open_decoded_reader(path)?;
    emit_raw_template_matches_with_reader_mode(
        digest,
        template_query,
        Some(path),
        reader,
        filter,
        limit,
        mode,
        out,
    )
}

pub fn emit_raw_template_matches_with_reader(
    digest: &FlightDigest,
    template_query: &str,
    file_path: Option<&Path>,
    reader: Box<dyn Read>,
    filter: &ScanFilter,
    limit: usize,
    out: &mut dyn Write,
) -> io::Result<usize> {
    emit_raw_template_matches_with_reader_mode(
        digest,
        template_query,
        file_path,
        reader,
        filter,
        limit,
        crate::render::OutputMode::Human { color: false },
        out,
    )
}

fn prefix_may_hide_raw_literal(fh: &fs::File, limit: u64, lit: &str) -> bool {
    if limit == 0 {
        return false;
    }
    if limit > 8 * 1024 * 1024 {
        return true;
    }
    let synth_risk = lit.starts_with("error=") || lit.ends_with(':') || lit.contains('=');
    let mut buf = [0u8; 65_536];
    let (mut off, mut prev_bs) = (0u64, false);
    while off < limit {
        let want = ((limit - off) as usize).min(buf.len());
        let got = pread_full(fh, &mut buf[..want], off).unwrap_or(0);
        if got == 0 {
            return true;
        }
        let chunk = &buf[..got];
        if memchr::memchr(0x1b, chunk).is_some()
            || (synth_risk && memchr::memchr(b'{', chunk).is_some())
            || (prev_bs && matches!(chunk[0], b'u' | b'b' | b'f'))
            || memchr::memmem::find(chunk, b"\\u").is_some()
            || memchr::memmem::find(chunk, b"\\b").is_some()
            || memchr::memmem::find(chunk, b"\\f").is_some()
        {
            return true;
        }
        prev_bs = chunk[got - 1] == b'\\';
        off += got as u64;
    }
    false
}

#[allow(clippy::too_many_arguments)]
pub fn emit_raw_template_matches_with_reader_mode(
    digest: &FlightDigest,
    template_query: &str,
    file_path: Option<&Path>,
    mut reader: Box<dyn Read>,
    filter: &ScanFilter,
    limit: usize,
    mode: crate::render::OutputMode,
    out: &mut dyn Write,
) -> io::Result<usize> {
    let cap = limit.max(1);
    let Some(rt) = find_ranked_template(digest, template_query) else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("template `{template_query}` not found in digest (pass T1, T2, or 4-hex ID)"),
        ));
    };
    let flt = filter.as_ref();

    let lit = rt.cluster.best_static_literal();
    if filter.is_unfiltered()
        && let Some(path) = file_path
        && path != Path::new("-")
        && !path.is_dir()
        && !rt.cluster.is_multiline
        && lit.len() >= 4
        && let Ok((fh, _)) = open_regular_ro(path)
    {
        let mut probe_buf = [0u8; 8192];
        let np = pread_full(&fh, &mut probe_buf, 0).unwrap_or(0);
        let probe = &probe_buf[..np];
        let is_utf16 = probe.starts_with(b"\xff\xfe") || probe.starts_with(b"\xfe\xff");
        let bad_raw = memchr::memchr(b'\0', probe).is_some()
            || (memchr::memchr(b'\r', probe).is_some() && memchr::memchr(b'\n', probe).is_none());
        if detect_compression(path, probe) == CompressionKind::None
            && !is_utf16
            && !bad_raw
            && !is_continuation_raw_line(rt.cluster.sample_body.as_bytes())
            && let Some(zrg_bin) = find_companion_bin("zrg")
        {
            let probe_cap = cap.saturating_mul(8).max(64);
            let check_next_line = digest.total_physical_lines > digest.total_events;
            if let Ok(mut child) = Command::new(zrg_bin)
                .args([
                    "-n",
                    "-b",
                    "-F",
                    "--color=never",
                    "-m",
                    &probe_cap.to_string(),
                    "-e",
                    lit,
                    "--",
                ])
                .arg(path)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
            {
                let mut raw_out = Vec::new();
                if let Some(so) = child.stdout.take() {
                    let _ = so.take(2 * 1024 * 1024).read_to_end(&mut raw_out);
                }
                let hit_byte_cap = raw_out.len() >= 2 * 1024 * 1024;
                if let Ok(status) = child.wait() {
                    let cluster_total = usize::try_from(rt.cluster.count).unwrap_or(usize::MAX);
                    let (mut staged_n, mut total_m, mut cands, mut ambiguous) =
                        (0usize, 0usize, 0usize, false);
                    let mut max_staged_byte_off = 0u64;
                    let (mut scratch, mut staged, mut json_staged) =
                        (Vec::new(), Vec::new(), RawJsonStreamer::default());
                    let valid_out = if hit_byte_cap {
                        match memchr::memrchr(b'\n', &raw_out) {
                            Some(p) => &raw_out[..=p],
                            None => &[],
                        }
                    } else {
                        &raw_out[..]
                    };
                    let mut next_probe = [0u8; 520];
                    for line in valid_out.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
                        cands += 1;
                        let line = line.strip_suffix(b"\r").unwrap_or(line);
                        let Some(c1) = memchr::memchr(b':', line) else {
                            ambiguous = true;
                            break;
                        };
                        let rest1 = &line[c1 + 1..];
                        let Some(c2) = memchr::memchr(b':', rest1) else {
                            ambiguous = true;
                            break;
                        };
                        let (Ok(lno), Ok(byte_off)) = (
                            core::str::from_utf8(&line[..c1]).unwrap_or("").parse::<u64>(),
                            core::str::from_utf8(&rest1[..c2]).unwrap_or("").parse::<u64>(),
                        ) else {
                            ambiguous = true;
                            break;
                        };
                        if lno < rt.cluster.first_line || lno > rt.cluster.last_line {
                            continue;
                        }
                        let raw_slice = &rest1[c2 + 1..];
                        let raw_body = if lno == 1 {
                            raw_slice.strip_prefix(b"\xef\xbb\xbf").unwrap_or(raw_slice)
                        } else {
                            raw_slice
                        };
                        if lno > 1 {
                            match crate::multiline::classify_line_shape(raw_body) {
                                crate::multiline::LineShape::Empty => continue,
                                crate::multiline::LineShape::AlwaysContinuation => {
                                    let look = byte_off.min(520) as usize;
                                    let nrp = if look > 0 {
                                        pread_full(
                                            &fh,
                                            &mut next_probe[..look],
                                            byte_off - look as u64,
                                        )
                                        .unwrap_or(0)
                                    } else {
                                        0
                                    };
                                    let Some(without_lf) = next_probe[..nrp].strip_suffix(b"\n")
                                    else {
                                        ambiguous = true;
                                        break;
                                    };
                                    let without_eol =
                                        without_lf.strip_suffix(b"\r").unwrap_or(without_lf);
                                    let prev_start = memchr::memrchr(b'\n', without_eol)
                                        .map(|p| p + 1)
                                        .or_else(|| (byte_off == look as u64).then_some(0));
                                    let Some(ps) = prev_start else {
                                        ambiguous = true;
                                        break;
                                    };
                                    let mut prev_ln = &without_eol[ps..];
                                    if byte_off == look as u64 && ps == 0 {
                                        prev_ln = prev_ln
                                            .strip_prefix(b"\xef\xbb\xbf")
                                            .unwrap_or(prev_ln);
                                    }
                                    if matches!(
                                        crate::multiline::classify_line_shape(prev_ln),
                                        crate::multiline::LineShape::StandaloneHeader
                                    ) && prev_ln.len() + 1 + raw_body.len()
                                        < crate::multiline::MAX_EVENT_BYTES
                                    {
                                        continue;
                                    }
                                    ambiguous = true;
                                    break;
                                }
                                crate::multiline::LineShape::Other(_) => {
                                    ambiguous = true;
                                    break;
                                }
                                crate::multiline::LineShape::StandaloneHeader => {}
                            }
                        }
                        let clean_raw = crate::simd::strip_ansi(raw_body, &mut scratch);
                        if check_next_line && raw_body.len() + 1 < crate::multiline::MAX_EVENT_BYTES
                        {
                            let end_off = byte_off.saturating_add(raw_slice.len() as u64);
                            let nr = pread_full(&fh, &mut next_probe, end_off).unwrap_or(0);
                            if nr > 0 {
                                let mut tail = &next_probe[..nr];
                                if tail.first() == Some(&b'\r') {
                                    tail = &tail[1..];
                                }
                                if tail.first() != Some(&b'\n') {
                                    ambiguous = true;
                                    break;
                                }
                                tail = &tail[1..];
                                if !tail.is_empty() {
                                    let full_nl = memchr::memchr(b'\n', tail);
                                    let nl_end = full_nl.unwrap_or(tail.len());
                                    let next_ln = tail[..nl_end]
                                        .strip_suffix(b"\r")
                                        .unwrap_or(&tail[..nl_end]);
                                    let fits_span = raw_body.len() + 1 + next_ln.len()
                                        < crate::multiline::MAX_EVENT_BYTES;
                                    if full_nl.is_none() && nr == next_probe.len() {
                                        if fits_span {
                                            ambiguous = true;
                                            break;
                                        }
                                    } else if crate::multiline::is_effectively_empty_line(next_ln) {
                                        if crate::multiline::line_can_bridge_blank(clean_raw) {
                                            ambiguous = true;
                                            break;
                                        }
                                    } else if fits_span
                                        && crate::multiline::is_continuation_after(
                                            Some(raw_body),
                                            next_ln,
                                        )
                                    {
                                        continue;
                                    }
                                }
                            }
                        }
                        let p = parse_line(clean_raw);
                        if p.json_stack.is_some() {
                            ambiguous = true;
                            break;
                        }
                        let bb = p.body_bytes();
                        let primary_body = clamp_utf8(bb, 4096);
                        let full_text = (bb.len() > 4096)
                            .then(|| clamp_utf8(bb, crate::multiline::MAX_EVENT_BYTES));
                        let ev = LogicalEvent {
                            start_line: lno,
                            line_count: 1,
                            ts_ms: p.ts_ms,
                            severity: p.severity,
                            primary_body,
                            full_text,
                            is_multiline: false,
                            grep_matched: None,
                        };
                        if rt.cluster.matches_event(&ev) {
                            total_m += 1;
                            if (total_m == 1 && lno != rt.cluster.first_line)
                                || total_m > cluster_total
                            {
                                ambiguous = true;
                                break;
                            }
                            if staged_n < cap {
                                let text = ev.full_text.as_deref().unwrap_or(&ev.primary_body);
                                write_raw_line(
                                    &mut staged,
                                    digest,
                                    &rt.display_id,
                                    rt.sig_hash,
                                    None,
                                    lno,
                                    text,
                                    mode,
                                    &mut json_staged,
                                )?;
                                staged_n += 1;
                                max_staged_byte_off = byte_off;
                                if staged.len() > 2 * 1024 * 1024 {
                                    ambiguous = true;
                                    break;
                                }
                            }
                        }
                    }
                    let expected = cap.min(cluster_total);
                    let saw_eof = !hit_byte_cap && cands < probe_cap;
                    let count_ok = if saw_eof {
                        total_m == cluster_total
                    } else {
                        staged_n >= cap
                            && total_m <= cluster_total
                            && !prefix_may_hide_raw_literal(&fh, max_staged_byte_off, lit)
                    };
                    if !ambiguous
                        && count_ok
                        && staged_n >= expected
                        && status.code().is_some_and(|c| c <= 1)
                    {
                        if mode == crate::render::OutputMode::Json {
                            json_staged.finish(&mut staged, digest, &rt.display_id, rt.sig_hash)?;
                        }
                        out.write_all(&staged)?;
                        return Ok(staged_n);
                    }
                }
            }
        }
    }
    let (mut matched, mut json_stream) = (0usize, RawJsonStreamer::default());
    stream_events_try(reader.as_mut(), 1, 0, flt.grep_sub.map(str::as_bytes), |ev| {
        if event_passes_filter(&ev, flt) && rt.cluster.matches_event(&ev) {
            let text = ev.full_text.as_deref().unwrap_or(&ev.primary_body);
            write_raw_line(
                out,
                digest,
                &rt.display_id,
                rt.sig_hash,
                None,
                ev.start_line,
                text,
                mode,
                &mut json_stream,
            )?;
            matched += 1;
        }
        Ok(matched < cap)
    })?;
    if mode == crate::render::OutputMode::Json {
        return json_stream.finish(out, digest, &rt.display_id, rt.sig_hash);
    }
    Ok(matched)
}

/// Searches `PATH` ONLY (skipping empty, `.` and relative segments — never CWD or sibling binary dir!).
pub fn find_companion_bin(name: &str) -> Option<PathBuf> {
    let bin = if cfg!(windows) { format!("{name}.exe") } else { name.to_string() };
    std::env::split_paths(&std::env::var_os("PATH")?)
        .filter(|d| !d.as_os_str().is_empty() && d != Path::new(".") && d.is_absolute())
        .map(|d| d.join(&bin))
        .find(|cand| {
            fs::metadata(cand).is_ok_and(|m| {
                #[cfg(unix)]
                let exec = (std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o111) != 0;
                #[cfg(not(unix))]
                let exec = true;
                m.is_file() && exec
            })
        })
}
