//! Causal flight-recorder commands: `zlog around`, `zlog diff`, and `zlog raw`.

use std::{
    collections::{HashMap, VecDeque},
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use crate::{
    drain::{DrainState, TemplateCluster},
    multiline::{EventStitcher, LogicalEvent, utf8_floor_boundary},
    rank::FlightDigest,
    simd::{Severity, format_ts_ms_utc, parse_time_spec_ms},
    stream::{
        CompressionKind, ScanFilter, detect_compression, open_decoded_reader, scan_target_path,
    },
    sys::sanitize_tty_str,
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
        return match s.len() {
            0..=9 => AroundAnchor::Line(n.max(1)),
            10 => AroundAnchor::TimestampMs((n as i64).saturating_mul(1000)),
            13 => AroundAnchor::TimestampMs(n as i64),
            _ => AroundAnchor::TemplateQuery(s.to_string()),
        };
    }
    if !s.contains('-')
        && s.contains(':')
        && s.len() >= 5
        && let Some(tod_ms) = parse_time_spec_ms(s, 0).filter(|t| (0..86_400_000).contains(t))
    {
        return AroundAnchor::TimeOfDayMs(tod_ms);
    }
    if (s.contains(':') || (s.contains('-') && s.len() >= 10))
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
    let ctx = context_events.clamp(4, 120);
    let mut anchor = parse_around_anchor(anchor_spec);

    if let AroundAnchor::TemplateQuery(ref q) = anchor
        && let Ok(out) = scan_target_path(path, &ScanFilter { use_cache, ..Default::default() })
    {
        let d = crate::rank::build_flight_digest(
            out.label,
            out.bytes_total,
            &out.state,
            64,
            out.cache_status,
            out.scanned_tail_bytes,
        );
        let (q_up, q_lo) = (q.to_ascii_uppercase(), q.to_ascii_lowercase());
        if let Some(rt) = d
            .ranked
            .iter()
            .find(|rt| rt.display_id == q_up || rt.cluster.short_id_hex() == q_lo)
            .or_else(|| {
                d.ranked
                    .iter()
                    .find(|rt| rt.cluster.template_string().to_ascii_lowercase().contains(&q_lo))
            })
        {
            anchor = AroundAnchor::Line(rt.cluster.first_line);
        }
    }

    let reader = open_decoded_reader(path)?;
    let mut before_ring: VecDeque<LogicalEvent> = VecDeque::with_capacity(ctx + 1);
    let (mut focus_ev, mut after_vec, mut first_ts_ms) = (None, Vec::with_capacity(ctx), None);
    let (mut fb_before, mut fb_focus, mut fb_after) = (Vec::new(), None, Vec::new());

    stream_events_bounded(reader, |ev| {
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
        && let Some(fb) = fb_focus
    {
        (before_ring, focus_ev, after_vec) = (fb_before.into(), Some(fb), fb_after);
    }

    let Some(focus) = focus_ev else {
        return Ok(AroundSlice {
            anchor_desc: anchor_spec.to_string(),
            target_line: 0,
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
    Ok(AroundSlice { anchor_desc, target_line, entries })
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

fn stream_events_bounded<F: FnMut(LogicalEvent) -> bool>(mut reader: Box<dyn Read>, mut on_ev: F) {
    let (mut buf, mut carry, mut stitcher) =
        (vec![0u8; 128 * 1024], Vec::with_capacity(4096), EventStitcher::new());
    let (mut line_no, mut keep_going) = (1u64, true);

    while keep_going {
        let Some(n) = reader.read(&mut buf).ok().filter(|&n| n > 0) else { break };
        let mut pos = 0usize;
        while pos < n && keep_going {
            if let Some(rel) = memchr::memchr(b'\n', &buf[pos..n]) {
                let seg = &buf[pos..pos + rel];
                let raw: &[u8] = if carry.is_empty() {
                    seg.strip_suffix(b"\r").unwrap_or(seg)
                } else {
                    carry.extend_from_slice(
                        &seg[..seg.len().min((256 * 1024usize).saturating_sub(carry.len()))],
                    );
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
                let seg = &buf[pos..n];
                carry.extend_from_slice(
                    &seg[..seg.len().min((256 * 1024usize).saturating_sub(carry.len()))],
                );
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
                push(
                    "volume_spike",
                    bc,
                    gc.count,
                    bc.count,
                    rx,
                    bc.sample_body.clone(),
                    bc.first_line,
                );
            }
        } else {
            let kind = if bc.severity >= Severity::Warn || bc.is_multiline {
                "new_failure"
            } else {
                "new_template"
            };
            let smp = bc.sample_multiline.clone().unwrap_or_else(|| bc.sample_body.clone());
            push(kind, bc, 0, bc.count, bc.count.saturating_mul(10), smp, bc.first_line);
        }
    }
    for gc in &good.clusters {
        if !bad_map.contains_key(&gc.sig_hash) && gc.severity <= Severity::Info && gc.count <= 20 {
            push("missing_milestone", gc, gc.count, 0, 0, gc.sample_body.clone(), 0);
        }
    }
    let rank_kind = |k: &str| match k {
        "new_failure" => 4,
        "volume_spike" => 3,
        "missing_milestone" => 2,
        _ => 1,
    };
    items.sort_by(|a, b| {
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

/// Companion jump (`zlog raw <T#|hash> <file>`): delegates to `zrg` on `PATH` or streams internally.
pub fn emit_raw_template_matches(
    digest: &FlightDigest,
    template_query: &str,
    path: &Path,
    limit: usize,
    out: &mut dyn Write,
) -> io::Result<usize> {
    let (q_up, q_lo) =
        (template_query.trim().to_ascii_uppercase(), template_query.trim().to_ascii_lowercase());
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
    if detect_compression(path, &[]) == CompressionKind::None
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
            let mut count = 0usize;
            for line in String::from_utf8_lossy(&raw_out).lines().take(limit.max(1)) {
                writeln!(out, "{}", sanitize_tty_str(line, true))?;
                count += 1;
            }
            return Ok(count);
        }
    }

    let reader = open_decoded_reader(path)?;
    let (target_sig, mut matched, mut probe) = (rt.sig_hash, 0usize, DrainState::new());
    stream_events_bounded(reader, |mut ev| {
        probe.reset_single_probe();
        let line_no = ev.start_line;
        let full_opt = ev.full_text.take();
        let lit_hit = !lit.is_empty()
            && crate::drain::contains_ascii_nocase(
                full_opt.as_deref().unwrap_or(&ev.primary_body).as_bytes(),
                lit.as_bytes(),
            );
        let body_save = full_opt.is_none().then(|| ev.primary_body.clone());
        probe.ingest_event(ev, crate::drain::FilterRef::default());
        if probe.clusters.first().is_some_and(|c| c.sig_hash == target_sig || lit_hit) {
            let _ = writeln!(
                out,
                "{line_no}:{}",
                sanitize_tty_str(full_opt.as_deref().or(body_save.as_deref()).unwrap_or(""), true)
            );
            matched += 1;
        }
        matched < limit.max(1)
    });
    Ok(matched)
}

/// Searches `PATH` ONLY (skipping empty, `.` and relative segments — never CWD or sibling binary dir!).
pub fn find_companion_bin(name: &str) -> Option<PathBuf> {
    let bin_name = if cfg!(windows) { format!("{name}.exe") } else { name.to_string() };
    for dir in std::env::split_paths(&std::env::var_os("PATH")?) {
        if dir.as_os_str().is_empty() || dir == Path::new(".") || !dir.is_absolute() {
            continue;
        }
        let cand = dir.join(&bin_name);
        if let Ok(meta) = fs::metadata(&cand)
            && meta.is_file()
        {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if (meta.permissions().mode() & 0o111) == 0 {
                    continue;
                }
            }
            return Some(cand);
        }
    }
    None
}
