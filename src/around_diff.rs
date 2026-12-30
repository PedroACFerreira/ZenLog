//! Causal flight-recorder commands:
//! - `zlog around <line|ts|T#>` — causal slice around a failure/timestamp, collapsing repetitive
//!   background lines (`[N background lines omitted]`) while expanding stack traces & transitions.
//! - `zlog diff <good.log> <bad.log>` — template-level delta surfacing newly introduced errors,
//!   10x+ volume spikes, and vanished completion milestones.
//! - `zlog raw <T#|hash> <file>` — exact raw-line jump via `zrg` companion or internal SIMD fallback.

use std::{
    collections::{HashMap, VecDeque},
    fs,
    io::{self, Read, Write},
    path::Path,
    process::{Command, Stdio},
};

use flate2::read::MultiGzDecoder;

use crate::{
    drain::{DrainState, TemplateCluster},
    multiline::{EventStitcher, LogicalEvent},
    rank::FlightDigest,
    simd::{Severity, format_ts_ms_utc, parse_time_spec_ms},
    stream::{ScanFilter, scan_target_path},
    sys::{open_regular_ro, sanitize_tty_str},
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
    if let Some(num) = s.strip_prefix('L').or_else(|| s.strip_prefix("line:"))
        && let Ok(n) = num.parse::<u64>()
    {
        return AroundAnchor::Line(n.max(1));
    }
    if s.bytes().all(|b| b.is_ascii_digit())
        && let Ok(n) = s.parse::<u64>()
    {
        // Treat <= 9 digits as 1-based line number, 10 digits as epoch seconds, 13 digits as epoch ms
        if s.len() <= 9 {
            return AroundAnchor::Line(n.max(1));
        }
        if s.len() == 10 {
            return AroundAnchor::TimestampMs((n as i64).saturating_mul(1000));
        }
        if s.len() == 13 {
            return AroundAnchor::TimestampMs(n as i64);
        }
    }
    if !s.contains('-')
        && s.contains(':')
        && s.len() >= 5
        && let Some(tod_ms) = parse_time_spec_ms(s, 0)
        && (0..86_400_000).contains(&tod_ms)
    {
        return AroundAnchor::TimeOfDayMs(tod_ms);
    }
    if (s.contains(':') || s.contains('-') && s.len() >= 10)
        && let Some(ms) = parse_time_spec_ms(s, 0)
    {
        return AroundAnchor::TimestampMs(ms);
    }
    AroundAnchor::TemplateQuery(s.to_string())
}

#[derive(Clone, Debug)]
pub struct AroundSlice {
    pub anchor_desc: String,
    pub target_line: u64,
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

/// Streams `path` in bounded RAM (`<= 256` event ring buffer) to extract a causal slice around `anchor`.
pub fn extract_around_slice(
    path: &Path,
    anchor_spec: &str,
    context_events: usize,
    use_cache: bool,
) -> io::Result<AroundSlice> {
    let ctx = context_events.clamp(4, 120);
    let mut anchor = parse_around_anchor(anchor_spec);

    // Resolve `T1` / short hex template anchor via `scan_target_path` if requested
    if let AroundAnchor::TemplateQuery(ref q) = anchor {
        let filter = ScanFilter { use_cache, max_threads: 0, ..Default::default() };
        if let Ok(out) = scan_target_path(path, &filter) {
            let digest = crate::rank::build_flight_digest(
                out.label,
                out.bytes_total,
                &out.state,
                64,
                out.cache_status,
                out.scanned_tail_bytes,
            );
            let q_up = q.to_ascii_uppercase();
            let q_lo = q.to_ascii_lowercase();
            // Match exact display_id (`T2`) or exact 4-hex short ID BEFORE substring fallback!
            let exact = digest
                .ranked
                .iter()
                .find(|rt| rt.display_id == q_up || rt.cluster.short_id_hex() == q_lo)
                .or_else(|| {
                    digest.ranked.iter().find(|rt| {
                        rt.cluster.template_string().to_ascii_lowercase().contains(&q_lo)
                    })
                });
            if let Some(rt) = exact {
                anchor = AroundAnchor::Line(rt.cluster.first_line);
            }
        }
    }

    let (file, _) = open_regular_ro(path)?;
    let mut head = [0u8; 4];
    let n_head = crate::sys::pread_full(&file, &mut head, 0)?;
    let reader: Box<dyn Read> = if n_head >= 2 && head[0..2] == [0x1f, 0x8b] {
        Box::new(MultiGzDecoder::new(file))
    } else if n_head >= 4
        && (head == [0x28, 0xb5, 0x2f, 0xfd]
            || (u32::from_le_bytes(head) & 0xFFFF_FFF0) == 0x184D_2A50)
    {
        Box::new(crate::stream::MultiZstdReader::new(io::BufReader::with_capacity(64 * 1024, file)))
    } else {
        Box::new(file)
    };

    let mut before_ring: VecDeque<LogicalEvent> = VecDeque::with_capacity(ctx + 1);
    let mut focus_ev: Option<LogicalEvent> = None;
    let mut after_vec: Vec<LogicalEvent> = Vec::with_capacity(ctx);
    let mut first_ts_ms: Option<i64> = None;
    // Fallback same-day candidate when `HH:MM:SS < start_tod`: if the log crosses past `Day+1 HH:MM:SS`,
    // `focus_ev` wins; if the log ends BEFORE `Day+1 HH:MM:SS`, we fall back to `fallback_same_day`!
    let mut fallback_before: Vec<LogicalEvent> = Vec::new();
    let mut fallback_focus: Option<LogicalEvent> = None;
    let mut fallback_after: Vec<LogicalEvent> = Vec::new();

    stream_events_bounded(reader, |ev| {
        if let Some(ts) = ev.ts_ms {
            first_ts_ms.get_or_insert(ts);
        }
        if focus_ev.is_none() {
            let hit = match &anchor {
                AroundAnchor::Line(target_l) => {
                    let end_l = ev.start_line + u64::from(ev.line_count.saturating_sub(1));
                    *target_l >= ev.start_line && *target_l <= end_l || ev.start_line >= *target_l
                }
                AroundAnchor::TimestampMs(target_ms) => ev.ts_ms.is_some_and(|t| t >= *target_ms),
                AroundAnchor::TimeOfDayMs(tod_ms) => match ev.ts_ms {
                    Some(t) => {
                        let t0 = first_ts_ms.unwrap_or(t);
                        let day0 = t0 - t0.rem_euclid(86_400_000);
                        let cand0 = day0 + *tod_ms;
                        if cand0 < t0 {
                            if fallback_focus.is_none() && t >= cand0 {
                                fallback_before = before_ring.iter().cloned().collect();
                                fallback_focus = Some(ev.clone());
                            } else if fallback_focus.is_some() && fallback_after.len() < ctx {
                                fallback_after.push(compact_context_event(ev.clone()));
                            }
                            t >= cand0 + 86_400_000
                        } else {
                            t >= cand0
                        }
                    }
                    None => {
                        if fallback_focus.is_some() && fallback_after.len() < ctx {
                            fallback_after.push(compact_context_event(ev.clone()));
                        }
                        false
                    }
                },
                AroundAnchor::TemplateQuery(sub) => {
                    crate::drain::contains_ascii_nocase(ev.primary_body.as_bytes(), sub.as_bytes())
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
    });

    if focus_ev.is_none()
        && let Some(fb) = fallback_focus
    {
        before_ring = fallback_before.into();
        focus_ev = Some(fb);
        after_vec = fallback_after;
    }

    let Some(focus) = focus_ev else {
        return Ok(AroundSlice {
            anchor_desc: anchor_spec.to_string(),
            target_line: 0,
            entries: Vec::new(),
        });
    };

    let target_line = focus.start_line;
    let anchor_desc = match focus.ts_ms {
        Some(ts) => format!("line {} ({})", target_line, format_ts_ms_utc(ts)),
        None => format!("line {target_line}"),
    };

    let mut entries = Vec::new();
    collapse_context_run(before_ring.make_contiguous(), false, &mut entries);
    entries.push(AroundEntry::Event {
        line_no: focus.start_line,
        ts_ms: focus.ts_ms,
        severity: focus.severity,
        body: focus.primary_body,
        full_text: focus.full_text,
        is_focus: true,
    });
    collapse_context_run(&after_vec, true, &mut entries);

    Ok(AroundSlice { anchor_desc, target_line, entries })
}

fn compact_context_event(mut ev: LogicalEvent) -> LogicalEvent {
    const MAX_CTX_EVENT_BYTES: usize = 3072;
    if let Some(ref mut ft) = ev.full_text
        && ft.len() > MAX_CTX_EVENT_BYTES
    {
        let mut end = MAX_CTX_EVENT_BYTES;
        while end > 0 && !ft.is_char_boundary(end) {
            end -= 1;
        }
        ft.truncate(end);
        ft.push_str("\n…[truncated context stack]");
        ft.shrink_to_fit();
    }
    ev
}

fn collapse_context_run(evs: &[LogicalEvent], is_after: bool, out: &mut Vec<AroundEntry>) {
    let mut bg_run: Vec<&LogicalEvent> = Vec::new();
    let total = evs.len();
    for (idx, ev) in evs.iter().enumerate() {
        // Always keep errors/warnings/multiline events AND the 3 events closest to the focus!
        let near_focus = if is_after { idx < 3 } else { idx + 3 >= total };
        let keep = near_focus || ev.severity >= Severity::Warn || ev.is_multiline;
        if keep {
            flush_bg_run(&mut bg_run, out);
            out.push(AroundEntry::Event {
                line_no: ev.start_line,
                ts_ms: ev.ts_ms,
                severity: ev.severity,
                body: ev.primary_body.clone(),
                full_text: ev.full_text.clone(),
                is_focus: false,
            });
        } else {
            bg_run.push(ev);
        }
    }
    flush_bg_run(&mut bg_run, out);
}

fn flush_bg_run(bg_run: &mut Vec<&LogicalEvent>, out: &mut Vec<AroundEntry>) {
    if bg_run.len() <= 2 {
        for ev in bg_run.drain(..) {
            out.push(AroundEntry::Event {
                line_no: ev.start_line,
                ts_ms: ev.ts_ms,
                severity: ev.severity,
                body: ev.primary_body.clone(),
                full_text: ev.full_text.clone(),
                is_focus: false,
            });
        }
    } else {
        let sample = bg_run[0].primary_body.clone();
        let n = bg_run.len();
        bg_run.clear();
        out.push(AroundEntry::Collapsed { omitted_events: n, sample_summary: sample });
    }
}

fn stream_events_bounded<F: FnMut(LogicalEvent) -> bool>(mut reader: Box<dyn Read>, mut on_ev: F) {
    let mut buf = vec![0u8; 128 * 1024];
    let mut carry: Vec<u8> = Vec::with_capacity(4096);
    let mut stitcher = EventStitcher::new();
    let mut line_no = 1u64;
    let mut keep_going = true;

    while keep_going {
        let Ok(n) = reader.read(&mut buf) else { break };
        if n == 0 {
            break;
        }
        let mut pos = 0usize;
        while pos < n && keep_going {
            if let Some(rel) = memchr::memchr(b'\n', &buf[pos..n]) {
                let seg = &buf[pos..pos + rel];
                let raw: &[u8] = if carry.is_empty() {
                    seg.strip_suffix(b"\r").unwrap_or(seg)
                } else {
                    let rem = (256 * 1024usize).saturating_sub(carry.len());
                    carry.extend_from_slice(&seg[..seg.len().min(rem)]);
                    if carry.last() == Some(&b'\r') {
                        carry.pop();
                    }
                    carry.as_slice()
                };
                if let Some(ev) = stitcher.push_line(line_no, raw) {
                    keep_going = on_ev(ev);
                }
                carry.clear();
                line_no += 1;
                pos += rel + 1;
            } else {
                let rem = (256 * 1024usize).saturating_sub(carry.len());
                let seg = &buf[pos..n];
                carry.extend_from_slice(&seg[..seg.len().min(rem)]);
                break;
            }
        }
    }
    if keep_going
        && !carry.is_empty()
        && let Some(ev) = stitcher.push_line(line_no, carry.strip_suffix(b"\r").unwrap_or(&carry))
    {
        keep_going = on_ev(ev);
    }
    if keep_going && let Some(ev) = stitcher.finish() {
        let _ = on_ev(ev);
    }
}

#[derive(Clone, Debug)]
pub struct DiffItem {
    pub kind: &'static str, // "new_failure", "new_template", "volume_spike", "missing_milestone"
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
    let mut good_map: HashMap<u64, &TemplateCluster> = HashMap::with_capacity(good.clusters.len());
    for c in &good.clusters {
        good_map.insert(c.sig_hash, c);
    }
    let mut bad_map: HashMap<u64, &TemplateCluster> = HashMap::with_capacity(bad.clusters.len());
    for c in &bad.clusters {
        bad_map.insert(c.sig_hash, c);
    }

    let mut shared = 0usize;
    let mut items = Vec::new();

    for bc in &bad.clusters {
        if let Some(&gc) = good_map.get(&bc.sig_hash) {
            shared += 1;
            let ratio_x10 = (bc.count.saturating_mul(10)) / gc.count.max(1);
            // Flag >= 5x volume surge (with >= 10 occurrences) or >= 2x error surge
            if (ratio_x10 >= 50 && bc.count >= 10)
                || (bc.severity >= Severity::Warn && ratio_x10 >= 25 && bc.count >= 3)
            {
                items.push(DiffItem {
                    kind: "volume_spike",
                    severity: bc.severity,
                    good_count: gc.count,
                    bad_count: bc.count,
                    ratio_x10,
                    template: bc.template_string(),
                    sample: bc.sample_body.clone(),
                    bad_first_line: bc.first_line,
                });
            }
        } else {
            let kind = if bc.severity >= Severity::Warn || bc.is_multiline {
                "new_failure"
            } else {
                "new_template"
            };
            items.push(DiffItem {
                kind,
                severity: bc.severity,
                good_count: 0,
                bad_count: bc.count,
                ratio_x10: bc.count.saturating_mul(10),
                template: bc.template_string(),
                sample: bc.sample_multiline.clone().unwrap_or_else(|| bc.sample_body.clone()),
                bad_first_line: bc.first_line,
            });
        }
    }

    // Surface vanished completion / checkpoint milestones present in `good` (`count <= 20`) and `0` in `bad`
    for gc in &good.clusters {
        if !bad_map.contains_key(&gc.sig_hash) && gc.severity <= Severity::Info && gc.count <= 20 {
            items.push(DiffItem {
                kind: "missing_milestone",
                severity: gc.severity,
                good_count: gc.count,
                bad_count: 0,
                ratio_x10: 0,
                template: gc.template_string(),
                sample: gc.sample_body.clone(),
                bad_first_line: 0,
            });
        }
    }

    items.sort_by(|a, b| {
        let rank_kind = |k: &str| match k {
            "new_failure" => 4,
            "volume_spike" => 3,
            "missing_milestone" => 2,
            _ => 1,
        };
        rank_kind(b.kind)
            .cmp(&rank_kind(a.kind))
            .then_with(|| b.severity.cmp(&a.severity))
            .then_with(|| b.bad_count.cmp(&a.bad_count))
    });
    items.truncate(budget.max(8));

    LogDiffReport {
        good_label,
        bad_label,
        good_events: good.total_events,
        bad_events: bad.total_events,
        shared_templates: shared,
        items,
    }
}

/// Companion jump (`zlog raw <T#|hash> <file>`): delegates to `zrg` when installed on `PATH`
/// for uncompressed logs, falling back to `zlog`'s internal bounded scanner.
pub fn emit_raw_template_matches(
    digest: &FlightDigest,
    template_query: &str,
    path: &Path,
    limit: usize,
    out: &mut dyn Write,
) -> io::Result<usize> {
    let q_up = template_query.trim().to_ascii_uppercase();
    let q_lo = template_query.trim().to_ascii_lowercase();
    let Some(rt) = digest.ranked.iter().find(|rt| {
        rt.display_id == q_up
            || rt.cluster.short_id_hex() == q_lo
            || format!("{:016x}", rt.sig_hash).starts_with(&q_lo)
    }) else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("template `{template_query}` not found in digest (pass T1, T2, or 4-hex ID)"),
        ));
    };

    let lit = rt.cluster.best_static_literal();
    let is_compressed = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "gz" | "zst" | "zstd"));

    // Companion fast-path via `zrg` (`ZenGrep`) when available and literal >= 4 chars
    if !is_compressed
        && lit.len() >= 4
        && let Some(zrg_bin) = find_companion_bin("zrg")
        && let Ok(mut child) = Command::new(zrg_bin)
            .args(["-n", "-F", "--color=never", "-m", &limit.max(1).to_string(), "-e", &lit, "--"])
            .arg(path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
    {
        let mut raw_out = Vec::new();
        if let Some(so) = child.stdout.take() {
            let _ = so.take(1024 * 1024).read_to_end(&mut raw_out);
        }
        if child.wait().is_ok_and(|s| s.success()) && !raw_out.is_empty() {
            let text = String::from_utf8_lossy(&raw_out);
            let mut count = 0usize;
            for line in text.lines().take(limit.max(1)) {
                writeln!(out, "{}", sanitize_tty_str(line, true))?;
                count += 1;
            }
            return Ok(count);
        }
    }

    // Internal bounded streaming fallback
    let (file, _) = open_regular_ro(path)?;
    let mut head = [0u8; 4];
    let n_head = crate::sys::pread_full(&file, &mut head, 0)?;
    let reader: Box<dyn Read> = if n_head >= 2 && head[0..2] == [0x1f, 0x8b] {
        Box::new(MultiGzDecoder::new(file))
    } else if n_head >= 4
        && (head == [0x28, 0xb5, 0x2f, 0xfd]
            || (u32::from_le_bytes(head) & 0xFFFF_FFF0) == 0x184D_2A50)
    {
        Box::new(crate::stream::MultiZstdReader::new(io::BufReader::with_capacity(64 * 1024, file)))
    } else {
        Box::new(file)
    };

    let target_sig = rt.sig_hash;
    let mut matched = 0usize;
    stream_events_bounded(reader, |ev| {
        let mut st = DrainState::new();
        let line_no = ev.start_line;
        let display_text = ev.full_text.clone().unwrap_or_else(|| ev.primary_body.clone());
        st.ingest_event(ev, None, None, None, None);
        let is_hit = st.clusters.first().is_some_and(|c| {
            c.sig_hash == target_sig
                || (!lit.is_empty()
                    && crate::drain::contains_ascii_nocase(display_text.as_bytes(), lit.as_bytes()))
        });
        if is_hit {
            let _ = writeln!(out, "{line_no}:{}", sanitize_tty_str(&display_text, true));
            matched += 1;
        }
        matched < limit.max(1)
    });
    let _ = fs::metadata(path);
    Ok(matched)
}

pub fn find_companion_bin(name: &str) -> Option<std::path::PathBuf> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling =
            dir.join(if cfg!(windows) { format!("{name}.exe") } else { name.to_string() });
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(if cfg!(windows) { format!("{name}.exe") } else { name.to_string() });
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}
