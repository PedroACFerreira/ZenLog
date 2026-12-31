//! High-speed zero-allocation SIMD/SWAR Drain-style log template clustering engine.
//! Masks dynamic tokens (`<UUID>`, `<HEX>`, `<IP>`, `<DUR>`, `<SIZE>`, `<PATH>`, `<URL>`, `<NUM>`)
//! via zero-copy `Copy` slice descriptors (`TokPiece`) so 99.99% of lines execute with zero heap allocs.

use std::{
    borrow::Cow,
    collections::HashMap,
    hash::{BuildHasher, Hasher},
};

use crate::{
    auth::{mix64, rapid_hash64},
    multiline::{LogicalEvent, MAX_EVENT_BYTES, truncate_utf8_bytes, utf8_floor_boundary},
    simd::{ChunkHazards, ParsedLine, Severity, parse_line, strip_ansi},
    sketch::{Hll10, TimeHistogram, bucket_index, render_sparkline, rescaled_pow2_span},
};

#[derive(Clone, Copy, Default)]
pub(crate) struct FxHasher(u64);

impl FxHasher {
    #[inline(always)]
    fn mix(&mut self, v: u64) {
        self.0 = (self.0 ^ v).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}

impl Hasher for FxHasher {
    #[inline(always)]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
        bytes.iter().for_each(|&b| self.mix(u64::from(b)));
    }
    #[inline(always)]
    fn write_u64(&mut self, i: u64) {
        self.mix(i);
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct FxBuildHasher;

impl BuildHasher for FxBuildHasher {
    type Hasher = FxHasher;
    #[inline(always)]
    fn build_hasher(&self) -> Self::Hasher {
        FxHasher(0)
    }
}

pub const MAX_TOKENS: usize = 40;
pub const MAX_CLUSTERS: usize = 768;
pub const MAX_HARD_CLUSTERS: usize = 1536;
const MAX_EXACT_MAP: usize = 4096;
const MAX_BUCKET_PROBES: usize = 24;
const MAX_SAMPLE_BODY_BYTES: usize = 512;
const MAX_SAMPLE_MULTILINE_BYTES: usize = 2048;
const SOFT_STATE_BYTES: usize = 384 * 1024;
const MAX_STATE_BYTES: usize = 640 * 1024;
const MERGE_SOFT_BYTES: usize = 512 * 1024;
const MERGE_HARD_BYTES: usize = 896 * 1024;
const SIG_CACHE_LEN: usize = 256;

#[inline]
fn template_similarity_matches(n_toks: usize, sim_static: usize, total_static: usize) -> bool {
    (sim_static >= 2 && sim_static * 5 >= n_toks.max(total_static) * 3)
        || (n_toks == 2 && sim_static == 1 && total_static == 1)
}

#[inline]
fn cluster_byte_footprint(cl: &TemplateCluster) -> usize {
    cl.tokens.iter().map(|t| t.len() + 24).sum::<usize>()
        + cl.sample_body.len()
        + cl.sample_multiline.as_ref().map_or(0, String::len)
        + 192
}

fn clamp_sample_body(s: &str) -> String {
    if s.len() <= MAX_SAMPLE_BODY_BYTES {
        return s.to_string();
    }
    let cut = utf8_floor_boundary(s, MAX_SAMPLE_BODY_BYTES);
    let mut out = String::with_capacity(cut + 14);
    out.push_str(&s[..cut]);
    out.push_str("...[truncated]");
    out
}

fn clamp_opt_multiline(opt: Option<String>) -> Option<String> {
    opt.map(|mut s| {
        if s.len() > MAX_SAMPLE_MULTILINE_BYTES {
            s.truncate(utf8_floor_boundary(&s, MAX_SAMPLE_MULTILINE_BYTES));
            s.push_str("\n...[truncated]");
        }
        s
    })
}

#[inline]
fn attach_sample_multiline(
    dst: &mut TemplateCluster,
    ft: Option<String>,
    retained: &mut usize,
    cap: usize,
) {
    if dst.sample_multiline.is_none()
        && let Some(s) = ft
        && *retained + s.len() <= cap
    {
        *retained += s.len();
        dst.sample_multiline = Some(s);
        dst.is_multiline = true;
    }
}

#[derive(Clone, Debug, Default)]
pub struct TemplateCluster {
    pub sig_hash: u64,
    pub severity: Severity,
    pub tokens: Vec<String>,
    pub is_var: Vec<bool>,
    pub count: u64,
    pub first_line: u64,
    pub last_line: u64,
    pub first_ts_ms: Option<i64>,
    pub last_ts_ms: Option<i64>,
    pub sample_body: String,
    pub sample_multiline: Option<String>,
    pub is_multiline: bool,
    pub time_slots: [u64; 16],
    pub slot_min_ms: i64,
    pub slot_span_ms: i64,
}

impl TemplateCluster {
    pub fn template_string(&self) -> String {
        self.tokens.join(" ")
    }

    pub fn sparkline(&self) -> String {
        if self.time_slots.iter().all(|&x| x == 0) {
            String::new()
        } else {
            render_sparkline(&self.time_slots)
        }
    }

    pub fn short_id_hex(&self) -> String {
        format!("{:04x}", self.sig_hash & 0xffff)
    }

    fn generalize(&mut self, same: impl Fn(usize, &str) -> bool) -> u64 {
        for i in 0..self.tokens.len() {
            if !same(i, &self.tokens[i]) {
                self.tokens[i] = "<*>".to_string();
                self.is_var[i] = true;
            }
        }
        self.sig_hash = compute_cluster_sig_hash(self.severity, &self.tokens);
        self.sig_hash
    }

    pub fn best_static_literal(&self) -> &str {
        fn strip_synth(s: &str) -> &str {
            let c = s.strip_prefix("error=").unwrap_or(s).trim_end_matches(':');
            if c.len() >= 4 { c } else { s }
        }
        let safe = |s: &str| s.is_ascii() && !s.contains(['"', '/', '\\', '<', '>', '&']);
        self.tokens
            .iter()
            .zip(&self.is_var)
            .filter(|&(tok, &var)| !var && safe(tok))
            .map(|(tok, _)| strip_synth(tok.as_str()))
            .max_by_key(|s| s.len())
            .or_else(|| {
                self.tokens
                    .iter()
                    .filter_map(|t| Some(strip_synth(&t[..t.find('<')?])))
                    .filter(|s| safe(s))
                    .max_by_key(|s| s.len())
            })
            .unwrap_or("")
    }

    #[inline]
    pub fn matches_event(&self, ev: &LogicalEvent) -> bool {
        if ev.severity != self.severity {
            return false;
        }
        let body_c = if ev.primary_body.len() <= 32_768 {
            ev.primary_body.as_str()
        } else {
            &ev.primary_body[..utf8_floor_boundary(&ev.primary_body, 32_768)]
        };
        let mut toks_buf = [core::mem::MaybeUninit::<TokPiece>::uninit(); MAX_TOKENS];
        let (toks, exact_hash) = tokenize_and_hash(ev.severity, body_c, &mut toks_buf);
        if exact_hash == self.sig_hash {
            return true;
        }
        toks.len() == self.tokens.len()
            && toks
                .iter()
                .enumerate()
                .all(|(i, tp)| self.tokens[i] == "<*>" || tp.eq_str(body_c, &self.tokens[i]))
    }

    #[inline]
    fn touch(&mut self, count: u64, first_l: u64, last_l: u64, ts_ms: Option<i64>) {
        self.count += count;
        self.first_line = self.first_line.min(first_l);
        self.last_line = self.last_line.max(last_l);
        if let Some(ts) = ts_ms {
            self.record_ts(ts);
        }
    }

    #[inline]
    fn record_ts(&mut self, ts_ms: i64) {
        self.first_ts_ms = Some(self.first_ts_ms.map_or(ts_ms, |a| a.min(ts_ms)));
        self.last_ts_ms = Some(self.last_ts_ms.map_or(ts_ms, |a| a.max(ts_ms)));
        if self.slot_span_ms == 0 {
            (self.slot_min_ms, self.slot_span_ms) = (ts_ms, 1_024);
            self.time_slots[0] += 1;
            return;
        }
        let end = self.slot_min_ms.saturating_add(self.slot_span_ms.saturating_mul(16));
        if ts_ms < self.slot_min_ms {
            self.rescale_slots(ts_ms, end);
        } else if ts_ms >= end {
            self.rescale_slots(self.slot_min_ms, ts_ms);
        }
        self.time_slots[bucket_index(ts_ms, self.slot_min_ms, self.slot_span_ms, 15)] += 1;
    }

    fn absorb_slots(&mut self, src_min: i64, src_span: i64, src: &[u64; 16]) {
        for (i, &cnt) in src.iter().enumerate() {
            if cnt != 0 {
                let mid = src_min
                    .saturating_add((i as i64).saturating_mul(src_span))
                    .saturating_add(src_span / 2);
                self.time_slots[bucket_index(mid, self.slot_min_ms, self.slot_span_ms, 15)] += cnt;
            }
        }
    }

    fn rescale_slots(&mut self, new_min: i64, new_max: i64) {
        let new_span = rescaled_pow2_span(new_min, new_max, self.slot_span_ms, 16);
        let (old_min, old_span, old_slots) = (self.slot_min_ms, self.slot_span_ms, self.time_slots);
        (self.slot_min_ms, self.slot_span_ms, self.time_slots) = (new_min, new_span, [0; 16]);
        self.absorb_slots(old_min, old_span, &old_slots);
    }
}

#[derive(Clone, Debug)]
pub struct FirstFailureRecord {
    pub line_no: u64,
    pub ts_ms: Option<i64>,
    pub severity: Severity,
    pub summary: String,
    pub full_text: Option<String>,
    pub preceding_healthy_events: u64,
    pub source_file: Option<String>,
}

#[derive(Clone, Copy, Default)]
pub struct FilterRef<'a> {
    pub since_ms: Option<i64>,
    pub until_ms: Option<i64>,
    pub min_sev: Option<Severity>,
    pub grep_sub: Option<&'a str>,
}

#[derive(Clone, Default)]
pub struct DrainState {
    pub clusters: Vec<TemplateCluster>,
    pub(crate) exact_map: HashMap<u64, usize, FxBuildHasher>,
    pub(crate) buckets: HashMap<(u8, u8, u32), Vec<usize>, FxBuildHasher>,
    pub(crate) sig_cache: [[(u64, u32); 32]; 8],
    pub timeline: TimeHistogram,
    pub unique_raw_hll: Hll10,
    pub hazards: ChunkHazards,
    pub raw_lf_count: u64,
    pub has_unterminated_tail: bool,
    pub total_events: u64,
    pub total_lines_in_events: u64,
    pub level_counts: [u64; 6],
    pub first_failure: Option<FirstFailureRecord>,
    pub healthy_before_failure: u64,
    pub overflow_events: u64,
    pub truncated_stream: bool,
    pub skipped_files: u64,
    pub unreadable_files: u64,
    pub retained_bytes: usize,
}

#[inline]
fn ff_footprint(ff: &FirstFailureRecord) -> usize {
    ff.summary.len() + ff.full_text.as_ref().map_or(0, String::len) + 64
}

impl DrainState {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn physical_lines(&self) -> u64 {
        (self.raw_lf_count + u64::from(self.has_unterminated_tail)).max(self.total_lines_in_events)
    }

    #[inline(always)]
    fn sig_get(&self, h: u64) -> (usize, (u64, u32)) {
        let i = ((h ^ (h >> 32)) as usize) & (SIG_CACHE_LEN - 1);
        (i, self.sig_cache[i >> 5][i & 31])
    }

    #[inline(always)]
    fn sig_put(&mut self, i: usize, h: u64, idx: usize) {
        self.sig_cache[i >> 5][i & 31] = (h, (idx + 1) as u32);
    }

    pub fn offset_lines(&mut self, base_line_offset: u64) {
        if base_line_offset == 0 {
            return;
        }
        for c in &mut self.clusters {
            c.first_line += base_line_offset;
            c.last_line += base_line_offset;
        }
        if let Some(ref mut ff) = self.first_failure
            && ff.source_file.is_none()
        {
            ff.line_no += base_line_offset;
        }
    }

    pub fn merge_next_file(
        &mut self,
        mut next: DrainState,
        source_label: &str,
        cum_lines: &mut u64,
    ) {
        let cand_ff = next.first_failure.take().map(|mut ff| {
            if ff.source_file.is_none() {
                ff.source_file = Some(source_label.to_string());
            }
            ff
        });
        next.offset_lines(*cum_lines);
        *cum_lines += next.physical_lines();
        self.raw_lf_count = *cum_lines;
        self.has_unterminated_tail = false;
        let prev_healthy = self.healthy_before_failure;
        self.merge_ordered(next);
        match (&self.first_failure, cand_ff) {
            (None, Some(mut ff)) => {
                ff.preceding_healthy_events += prev_healthy;
                self.retained_bytes += ff_footprint(&ff);
                self.first_failure = Some(ff);
            }
            (Some(cur), Some(ff)) if matches!((cur.ts_ms, ff.ts_ms), (Some(tc), Some(tn)) if tn < tc) =>
            {
                self.first_failure = Some(ff);
            }
            _ => {}
        }
    }

    #[inline]
    fn push_bucket(&mut self, bkey: (u8, u8, u32), idx: usize) {
        let bvec = self.buckets.entry(bkey).or_default();
        if bvec.len() < MAX_BUCKET_PROBES * 2 {
            bvec.push(idx);
        }
    }

    pub fn rebuild_lookup_tables(&mut self) {
        self.exact_map.clear();
        self.buckets.clear();
        self.sig_cache = Default::default();
        let mut retained = self.first_failure.as_ref().map_or(0, ff_footprint);
        for idx in 0..self.clusters.len() {
            let bkey = {
                let cl = &self.clusters[idx];
                retained += cluster_byte_footprint(cl);
                self.exact_map.insert(cl.sig_hash, idx);
                (
                    cl.severity as u8,
                    cl.tokens.len().min(255) as u8,
                    anchor_string_hash(&cl.tokens, &cl.is_var),
                )
            };
            self.push_bucket(bkey, idx);
        }
        self.retained_bytes = retained;
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_single_raw_line(
        &mut self,
        line_no: u64,
        raw_line: &[u8],
        ansi_scratch: &mut Vec<u8>,
        since_ms: Option<i64>,
        until_ms: Option<i64>,
        min_sev: Option<Severity>,
        grep_sub: Option<&str>,
    ) {
        let flt = FilterRef { since_ms, until_ms, min_sev, grep_sub };
        self.ingest_single_raw_line_ex(line_no, raw_line, ansi_scratch, flt, (false, false));
    }

    #[inline(always)]
    pub(crate) fn ingest_single_raw_line_ex(
        &mut self,
        line_no: u64,
        line: &[u8],
        ansi_scratch: &mut Vec<u8>,
        flt: FilterRef<'_>,
        (no_ansi, pure_ascii): (bool, bool),
    ) {
        if line.is_empty() {
            return;
        }
        let clean = if no_ansi { line } else { strip_ansi(line, ansi_scratch) };
        if clean.iter().all(u8::is_ascii_whitespace) {
            return;
        }
        let mut pre_matched = None;
        if let Some(pat) = flt.grep_sub {
            let pb = pat.as_bytes();
            let raw_safe = clean.len() <= MAX_EVENT_BYTES
                && memchr::memchr(b'\\', clean).is_none()
                && memchr::memchr(b'{', clean).is_none();
            if raw_safe {
                if !contains_ascii_nocase(clean, pb) {
                    return;
                }
                pre_matched = Some(true);
            }
        }
        let parsed: ParsedLine<'_> = parse_line(clean);
        if flt.since_ms.is_some_and(|s| parsed.ts_ms.is_some_and(|t| t < s))
            || flt.until_ms.is_some_and(|u| parsed.ts_ms.is_some_and(|t| t > u))
            || flt.min_sev.is_some_and(|ms| parsed.severity < ms)
        {
            return;
        }
        if let Some(pat) = flt.grep_sub
            && pre_matched.is_none()
        {
            if !crate::multiline::raw_line_matches_grep(clean, &parsed, pat.as_bytes()) {
                return;
            }
            pre_matched = Some(true);
        }
        let meta = (line_no, 1, parsed.ts_ms, parsed.severity);
        if let Some(ref st) = parsed.json_stack {
            let body_s: Cow<'_, str> = if let Some(ref s) = parsed.owned_body {
                Cow::Borrowed(&s[..utf8_floor_boundary(s, 4096)])
            } else {
                Cow::Owned(crate::multiline::clamp_utf8(parsed.body, 4096))
            };
            let full = crate::multiline::join_json_stack(&body_s, st);
            return self.ingest_borrowed(meta, &body_s, Some(full), true, pre_matched, flt);
        }
        let body_cow: Cow<'_, str> = if let Some(ref s) = parsed.owned_body {
            Cow::Borrowed(&s[..utf8_floor_boundary(s, 4096)])
        } else if pure_ascii {
            let b = parsed.body;
            Cow::Borrowed(unsafe { core::str::from_utf8_unchecked(&b[..b.len().min(4096)]) })
        } else {
            String::from_utf8_lossy(truncate_utf8_bytes(parsed.body, 4096))
        };
        self.ingest_borrowed(meta, &body_cow, None, false, pre_matched, flt);
    }

    #[inline]
    pub fn ingest_event(&mut self, ev: LogicalEvent, flt: FilterRef<'_>) {
        let meta = (ev.start_line, ev.line_count, ev.ts_ms, ev.severity);
        self.ingest_borrowed(
            meta,
            &ev.primary_body,
            ev.full_text,
            ev.is_multiline,
            ev.grep_matched,
            flt,
        );
    }
}

#[inline(always)]
fn matches_filter_parts(
    (ts_ms, severity, grep_matched): (Option<i64>, Severity, Option<bool>),
    primary_body: &str,
    full_text: Option<&str>,
    flt: FilterRef<'_>,
) -> bool {
    if flt.since_ms.is_some_and(|s| ts_ms.is_some_and(|t| t < s))
        || flt.until_ms.is_some_and(|u| ts_ms.is_some_and(|t| t > u))
        || flt.min_sev.is_some_and(|ms| severity < ms)
    {
        return false;
    }
    flt.grep_sub.is_none_or(|pat| {
        grep_matched.unwrap_or_else(|| {
            let pb = pat.as_bytes();
            contains_ascii_nocase(primary_body.as_bytes(), pb)
                || full_text.is_some_and(|ft| contains_ascii_nocase(ft.as_bytes(), pb))
        })
    })
}

#[inline]
pub fn event_passes_filter(ev: &LogicalEvent, flt: FilterRef<'_>) -> bool {
    matches_filter_parts(
        (ev.ts_ms, ev.severity, ev.grep_matched),
        &ev.primary_body,
        ev.full_text.as_deref(),
        flt,
    )
}

impl DrainState {
    #[inline(always)]
    fn ingest_borrowed(
        &mut self,
        (start_line, line_count, ts_ms, severity): (u64, u32, Option<i64>, Severity),
        primary_body: &str,
        full_text: Option<String>,
        is_multiline: bool,
        grep_matched: Option<bool>,
        flt: FilterRef<'_>,
    ) {
        if !matches_filter_parts(
            (ts_ms, severity, grep_matched),
            primary_body,
            full_text.as_deref(),
            flt,
        ) {
            return;
        }

        self.total_events += 1;
        self.total_lines_in_events += u64::from(line_count);
        self.level_counts[severity as usize] += 1;
        self.unique_raw_hll.insert_hash(rapid_hash64(primary_body.as_bytes()));

        let mut full_text = if is_multiline { clamp_opt_multiline(full_text) } else { None };
        let is_err = severity.is_error_or_fatal();
        if let Some(ts) = ts_ms {
            self.timeline.record(ts, is_err);
        }
        if self.first_failure.is_none() {
            if is_err {
                self.record_first_failure(
                    start_line,
                    ts_ms,
                    severity,
                    primary_body,
                    full_text.clone(),
                );
            } else {
                self.healthy_before_failure += 1;
            }
        }

        let body_c = if primary_body.len() <= 32_768 {
            primary_body
        } else {
            &primary_body[..utf8_floor_boundary(primary_body, 32_768)]
        };
        let mut toks_buf = [core::mem::MaybeUninit::<TokPiece>::uninit(); MAX_TOKENS];
        let (toks, exact_hash) = tokenize_and_hash(severity, body_c, &mut toks_buf);
        let (sig_slot_idx, sig_slot) = self.sig_get(exact_hash);
        if sig_slot.1 != 0 && sig_slot.0 == exact_hash {
            let cl = &mut self.clusters[(sig_slot.1 - 1) as usize];
            cl.touch(1, start_line, start_line, ts_ms);
            cl.is_multiline |= is_multiline || full_text.is_some();
            if full_text.is_some() {
                let cap = if is_err { MAX_STATE_BYTES } else { SOFT_STATE_BYTES };
                attach_sample_multiline(cl, full_text.take(), &mut self.retained_bytes, cap);
            }
            return;
        }
        self.ingest_cluster_miss(
            (start_line, ts_ms, severity),
            (primary_body, body_c, toks),
            (exact_hash, sig_slot_idx),
            full_text,
            is_multiline,
        );
    }

    #[cold]
    fn record_first_failure(
        &mut self,
        line_no: u64,
        ts_ms: Option<i64>,
        severity: Severity,
        primary_body: &str,
        full_text: Option<String>,
    ) {
        let summary = clamp_sample_body(primary_body);
        self.retained_bytes += summary.len() + full_text.as_ref().map_or(0, String::len) + 64;
        self.first_failure = Some(FirstFailureRecord {
            line_no,
            ts_ms,
            severity,
            summary,
            full_text,
            preceding_healthy_events: self.healthy_before_failure,
            source_file: None,
        });
    }

    fn best_bucket_match(
        &self,
        bkey: (u8, u8, u32),
        n_toks: usize,
        mut rhs: impl FnMut(usize, &TemplateCluster) -> (bool, bool),
    ) -> Option<usize> {
        let cands = self.buckets.get(&bkey)?;
        let mut best: Option<(usize, usize)> = None;
        for &cidx in cands.iter().take(MAX_BUCKET_PROBES) {
            let cl = &self.clusters[cidx];
            if cl.tokens.len() != n_toks {
                continue;
            }
            let (sim_s, tot_s) = static_similarity(&cl.is_var, |i| rhs(i, cl));
            if template_similarity_matches(n_toks, sim_s, tot_s)
                && best.is_none_or(|(_, prev)| sim_s > prev)
            {
                best = Some((cidx, sim_s));
            }
        }
        best.map(|(i, _)| i)
    }

    fn finish_generalized(&mut self, cidx: usize, new_sig: u64, alias_sig: u64) -> usize {
        if let Some(&sib) = self.exact_map.get(&new_sig).filter(|&&s| s != cidx) {
            let (keep, drop_idx) = if sib < cidx { (sib, cidx) } else { (cidx, sib) };
            let dropped = self.clusters.swap_remove(drop_idx);
            Self::merge_cluster_into(&mut self.clusters[keep], dropped);
            self.rebuild_lookup_tables();
            if self.exact_map.len() < MAX_EXACT_MAP {
                self.exact_map.insert(alias_sig, keep);
            }
            self.exact_map.insert(new_sig, keep);
            return keep;
        }
        if self.exact_map.len() < MAX_EXACT_MAP {
            self.exact_map.insert(alias_sig, cidx);
        }
        self.exact_map.insert(new_sig, cidx);
        cidx
    }

    #[cold]
    fn ingest_cluster_miss(
        &mut self,
        (start_line, ts_ms, severity): (u64, Option<i64>, Severity),
        (primary_body, body_c, toks): (&str, &str, &[TokPiece]),
        (exact_hash, sig_slot_idx): (u64, usize),
        mut full_text: Option<String>,
        is_multiline: bool,
    ) {
        let is_err = severity.is_error_or_fatal();
        let byte_cap = if is_err { MAX_STATE_BYTES } else { SOFT_STATE_BYTES };
        let ev_multiline = is_multiline || full_text.is_some();
        if let Some(&idx) = self.exact_map.get(&exact_hash) {
            self.sig_put(sig_slot_idx, exact_hash, idx);
            let cl = &mut self.clusters[idx];
            cl.touch(1, start_line, start_line, ts_ms);
            cl.is_multiline |= ev_multiline;
            attach_sample_multiline(cl, full_text.take(), &mut self.retained_bytes, byte_cap);
            return;
        }

        let n_toks = toks.len();
        let bkey = (severity as u8, n_toks as u8, anchor_piece_hash(body_c, toks));
        if let Some(cidx) = self.best_bucket_match(bkey, n_toks, |i, cl| {
            (toks[i].is_var(), toks[i].eq_str(body_c, &cl.tokens[i]))
        }) {
            let cl = &mut self.clusters[cidx];
            let new_sig = cl.generalize(|i, s| toks[i].eq_str(body_c, s));
            cl.touch(1, start_line, start_line, ts_ms);
            cl.is_multiline |= ev_multiline;
            attach_sample_multiline(cl, full_text.take(), &mut self.retained_bytes, byte_cap);
            let dst = self.finish_generalized(cidx, new_sig, exact_hash);
            self.sig_put(sig_slot_idx, exact_hash, dst);
            return;
        }

        let cap = if is_err { MAX_HARD_CLUSTERS } else { MAX_CLUSTERS };
        if self.clusters.len() >= cap || self.retained_bytes >= byte_cap {
            self.overflow_events += 1;
            return;
        }

        let tokens: Vec<String> = toks.iter().copied().map(|t| t.into_string(body_c)).collect();
        let tok_bytes: usize = tokens.iter().map(|t| t.len() + 24).sum();
        let is_var: Vec<bool> = toks.iter().map(TokPiece::is_var).collect();
        let sig_hash = exact_hash;
        debug_assert_eq!(sig_hash, compute_cluster_sig_hash(severity, &tokens));
        let sample_body = clamp_sample_body(primary_body);
        let sample_multiline = full_text.filter(|ft| {
            self.retained_bytes + tok_bytes + sample_body.len() + ft.len() + 192 <= byte_cap
        });
        self.retained_bytes +=
            tok_bytes + sample_body.len() + sample_multiline.as_ref().map_or(0, String::len) + 192;
        let mut cluster = TemplateCluster {
            sig_hash,
            severity,
            tokens,
            is_var,
            count: 1,
            first_line: start_line,
            last_line: start_line,
            sample_body,
            sample_multiline,
            is_multiline: ev_multiline,
            ..Default::default()
        };
        if let Some(ts) = ts_ms {
            cluster.record_ts(ts);
        }
        let new_idx = self.clusters.len();
        self.clusters.push(cluster);
        self.exact_map.insert(exact_hash, new_idx);
        self.sig_put(sig_slot_idx, exact_hash, new_idx);
        self.push_bucket(bkey, new_idx);
    }

    pub fn merge_ordered(&mut self, other: DrainState) {
        self.sig_cache = Default::default();
        if self.first_failure.is_none() {
            if let Some(mut ff) = other.first_failure {
                ff.preceding_healthy_events += self.healthy_before_failure;
                self.retained_bytes += ff_footprint(&ff);
                self.first_failure = Some(ff);
            } else {
                self.healthy_before_failure += other.healthy_before_failure;
            }
        }
        self.total_events += other.total_events;
        self.total_lines_in_events += other.total_lines_in_events;
        for i in 0..6 {
            self.level_counts[i] += other.level_counts[i];
        }
        self.overflow_events += other.overflow_events;
        self.truncated_stream |= other.truncated_stream;
        self.skipped_files += other.skipped_files;
        self.unreadable_files += other.unreadable_files;
        self.hazards.merge(&other.hazards);
        self.unique_raw_hll.merge(&other.unique_raw_hll);
        self.timeline.merge(&other.timeline);

        for mut oc in other.clusters {
            let is_err = oc.severity.is_error_or_fatal();
            let merge_byte_cap = if is_err { MERGE_HARD_BYTES } else { MERGE_SOFT_BYTES };
            if let Some(&idx) = self.exact_map.get(&oc.sig_hash) {
                let sample = oc.sample_multiline.take();
                Self::merge_cluster_into(&mut self.clusters[idx], oc);
                attach_sample_multiline(
                    &mut self.clusters[idx],
                    sample,
                    &mut self.retained_bytes,
                    merge_byte_cap,
                );
                continue;
            }
            let n_toks = oc.tokens.len();
            let bkey =
                (oc.severity as u8, n_toks as u8, anchor_string_hash(&oc.tokens, &oc.is_var));
            let cap = if is_err { MAX_HARD_CLUSTERS } else { MAX_CLUSTERS };
            if let Some(cidx) = self.best_bucket_match(bkey, n_toks, |i, cl| {
                (oc.is_var[i], cl.tokens[i] == oc.tokens[i])
            }) {
                let (old_sig, sample) = (oc.sig_hash, oc.sample_multiline.take());
                let cl = &mut self.clusters[cidx];
                let new_sig = cl.generalize(|i, s| s == oc.tokens[i]);
                Self::merge_cluster_into(cl, oc);
                attach_sample_multiline(cl, sample, &mut self.retained_bytes, merge_byte_cap);
                self.finish_generalized(cidx, new_sig, old_sig);
            } else if self.clusters.len() < cap && self.retained_bytes < merge_byte_cap {
                if self.retained_bytes + cluster_byte_footprint(&oc) > merge_byte_cap {
                    oc.sample_multiline = None;
                }
                let fp = cluster_byte_footprint(&oc);
                if self.retained_bytes + fp <= merge_byte_cap {
                    self.retained_bytes += fp;
                    let (sig, idx) = (oc.sig_hash, self.clusters.len());
                    self.clusters.push(oc);
                    self.exact_map.insert(sig, idx);
                    self.push_bucket(bkey, idx);
                } else {
                    self.overflow_events += oc.count;
                }
            } else {
                self.overflow_events += oc.count;
            }
        }
    }

    fn merge_cluster_into(dst: &mut TemplateCluster, src: TemplateCluster) {
        dst.count += src.count;
        dst.first_line = dst.first_line.min(src.first_line);
        dst.last_line = dst.last_line.max(src.last_line);
        if let Some(t) = src.first_ts_ms {
            dst.first_ts_ms = Some(dst.first_ts_ms.map_or(t, |a| a.min(t)));
        }
        if let Some(t) = src.last_ts_ms {
            dst.last_ts_ms = Some(dst.last_ts_ms.map_or(t, |a| a.max(t)));
        }
        dst.is_multiline |= src.is_multiline;
        if dst.sample_multiline.is_none() && src.sample_multiline.is_some() {
            dst.sample_multiline = src.sample_multiline;
            dst.is_multiline = true;
        }
        if src.slot_span_ms > 0 {
            if dst.slot_span_ms == 0 {
                (dst.slot_min_ms, dst.slot_span_ms, dst.time_slots) =
                    (src.slot_min_ms, src.slot_span_ms, src.time_slots);
            } else {
                let new_min = dst.slot_min_ms.min(src.slot_min_ms);
                let new_max = dst
                    .slot_min_ms
                    .saturating_add(dst.slot_span_ms.saturating_mul(16))
                    .max(src.slot_min_ms.saturating_add(src.slot_span_ms.saturating_mul(16)));
                dst.rescale_slots(new_min, new_max);
                dst.absorb_slots(src.slot_min_ms, src.slot_span_ms, &src.time_slots);
            }
        }
    }
}

macro_rules! define_placeholders {
    ($($idx:literal => $name:ident : $lit:literal),* $(,)?) => {
        const PH_STRS: [&str; 14] = ["", $($lit),*];
        const PH_HASHES: [u64; 14] = [rapid_hash64(b""), $(rapid_hash64($lit.as_bytes())),*];
        $(const $name: u8 = $idx;)*
    };
}
define_placeholders! {
    1 => PH_UUID: "<UUID>", 2 => PH_IP: "<IP>", 3 => PH_HEX: "<HEX>", 4 => PH_NUM: "<NUM>",
    5 => PH_DUR: "<DUR>", 6 => PH_SIZE: "<SIZE>", 7 => PH_PCT: "<PCT>", 8 => PH_HASH_NUM: "#<NUM>",
    9 => PH_PATH: "<PATH>", 10 => PH_URL: "<URL>", 11 => PH_EMPTY: "<EMPTY>", 12 => PH_TS: "<TS>",
    13 => PH_MAC: "<MAC>",
}

/// Compact 10-byte zero-heap `Copy` token slice descriptor (`head + PH_STRS[ph_id] + suffix`).
#[derive(Clone, Copy)]
struct TokPiece {
    t_start: u16,
    head_end: u16,
    suf_start: u16,
    t_end: u16,
    ph_id: u8,
}

impl TokPiece {
    #[inline(always)]
    const fn static_tok(t_start: u16, t_end: u16) -> Self {
        Self { t_start, head_end: t_end, suf_start: t_end, t_end, ph_id: 0 }
    }
    #[inline(always)]
    const fn var_tok(t_start: u16, head_end: u16, ph_id: u8, suf_start: u16, t_end: u16) -> Self {
        Self { t_start, head_end, suf_start, t_end, ph_id }
    }
    #[inline(always)]
    fn is_var(&self) -> bool {
        self.ph_id != 0
    }
    #[inline(always)]
    fn parts<'a>(&self, b: &'a [u8]) -> (&'a [u8], &'static str, &'a [u8]) {
        (
            &b[self.t_start as usize..self.head_end as usize],
            PH_STRS[self.ph_id as usize],
            &b[self.suf_start as usize..self.t_end as usize],
        )
    }
    #[inline(always)]
    fn hash64(&self, body: &[u8]) -> u64 {
        if self.ph_id == 0 {
            return rapid_hash64(&body[self.t_start as usize..self.head_end as usize]);
        }
        if self.t_start == self.head_end && self.suf_start == self.t_end {
            return PH_HASHES[self.ph_id as usize];
        }
        let (p0, ph, p2) = self.parts(body);
        let p1 = ph.as_bytes();
        let total = p0.len() + p1.len() + p2.len();
        if total <= 64 {
            let mut stack = [core::mem::MaybeUninit::<u8>::uninit(); 64];
            unsafe {
                let dst = stack.as_mut_ptr() as *mut u8;
                core::ptr::copy_nonoverlapping(p0.as_ptr(), dst, p0.len());
                core::ptr::copy_nonoverlapping(p1.as_ptr(), dst.add(p0.len()), p1.len());
                core::ptr::copy_nonoverlapping(p2.as_ptr(), dst.add(p0.len() + p1.len()), p2.len());
                return rapid_hash64(core::slice::from_raw_parts(dst, total));
            }
        }
        rapid_hash64(&[p0, p1, p2].concat())
    }

    fn eq_str(&self, body: &str, other: &str) -> bool {
        if self.ph_id == 0 {
            return &body.as_bytes()[self.t_start as usize..self.head_end as usize]
                == other.as_bytes();
        }
        let (p0, ph, p2) = self.parts(body.as_bytes());
        let (p1, ob) = (ph.as_bytes(), other.as_bytes());
        ob.len() == p0.len() + p1.len() + p2.len()
            && ob.starts_with(p0)
            && &ob[p0.len()..p0.len() + p1.len()] == p1
            && ob.ends_with(p2)
    }

    fn into_string(self, body: &str) -> String {
        if self.ph_id == 0 {
            return body[self.t_start as usize..self.head_end as usize].to_string();
        }
        let (h, ph, suf) = (
            &body[self.t_start as usize..self.head_end as usize],
            PH_STRS[self.ph_id as usize],
            &body[self.suf_start as usize..self.t_end as usize],
        );
        [h, ph, suf].concat()
    }
}

const C_WS: u8 = 1;
const C_NON_ALPHA: u8 = 2;
const C_DYN: u8 = 4;
const C_DASH: u8 = 8;
const CHAR_CLASS: [u8; 256] = {
    let (mut t, mut c) = ([C_NON_ALPHA; 256], 0usize);
    while c < 256 {
        let b = c as u8;
        t[c] = match b {
            b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c => C_WS | C_NON_ALPHA,
            b'A'..=b'Z' | b'a'..=b'z' => 0,
            b'0'..=b'9' | b'/' | b'\\' | b':' | b'#' => C_NON_ALPHA | C_DYN,
            b'-' => C_NON_ALPHA | C_DASH,
            _ => C_NON_ALPHA,
        };
        c += 1;
    }
    t
};

#[inline]
fn tokenize_and_hash<'b>(
    sev: Severity,
    body: &str,
    out: &'b mut [core::mem::MaybeUninit<TokPiece>; MAX_TOKENS],
) -> (&'b [TokPiece], u64) {
    let bytes = body.as_bytes();
    let (len, mut i, mut n, is_json) = (bytes.len(), 0usize, 0usize, bytes.first() == Some(&b'{'));
    let mut h = (sev as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    while i < len && n < MAX_TOKENS {
        while i < len
            && ((CHAR_CLASS[bytes[i] as usize] & C_WS) != 0 || (is_json && bytes[i] == b','))
        {
            i += 1;
        }
        if i >= len {
            break;
        }
        let (start, b0) = (i, bytes[i]);
        let mut flags = CHAR_CLASS[b0 as usize];
        let mut first_eq = if b0 == b'=' || (is_json && b0 == b':') { 0u16 } else { u16::MAX };
        i += 1;
        if is_json {
            let (mut in_q, mut esc) = (b0 == b'"', false);
            while i < len {
                let b = bytes[i];
                if esc {
                    esc = false;
                } else if b == b'\\' && in_q {
                    esc = true;
                } else if b == b'"' {
                    in_q = !in_q;
                } else if !in_q && ((CHAR_CLASS[b as usize] & C_WS) != 0 || b == b',') {
                    break;
                }
                flags |= CHAR_CLASS[b as usize];
                if (b == b'=' || (!in_q && b == b':')) && first_eq == u16::MAX {
                    first_eq = (i - start) as u16;
                }
                i += 1;
            }
        } else {
            while i < len {
                let b = bytes[i];
                let cc = CHAR_CLASS[b as usize];
                if (cc & C_WS) != 0 {
                    break;
                }
                flags |= cc;
                if b == b'=' && first_eq == u16::MAX {
                    first_eq = (i - start) as u16;
                }
                i += 1;
            }
        }
        let maybe_dyn = (flags & C_DYN) != 0 || ((flags & C_DASH) != 0 && i - start >= 17);
        let piece = if !maybe_dyn {
            TokPiece::static_tok(start as u16, i as u16)
        } else {
            classify_token_piece_with_eq(bytes, start, i, first_eq)
        };
        h = (h ^ piece.hash64(bytes)).wrapping_mul(0x9e37_79b1_85eb_ca87);
        out[n].write(piece);
        n += 1;
    }
    if n == 0 {
        out[0].write(TokPiece::var_tok(0, 0, PH_EMPTY, 0, 0));
        h = (h ^ PH_HASHES[PH_EMPTY as usize]).wrapping_mul(0x9e37_79b1_85eb_ca87);
        n = 1;
    }
    (
        unsafe { core::slice::from_raw_parts(out.as_ptr() as *const TokPiece, n) },
        mix64(h ^ (n as u64)),
    )
}

#[inline]
fn trailing_id_sep(s: &[u8]) -> Option<usize> {
    if !s.last().is_some_and(u8::is_ascii_digit) {
        return None;
    }
    let mut k = s.len() - 1;
    while k > 0 && s[k].is_ascii_digit() {
        k -= 1;
    }
    (k > 0 && matches!(s[k], b'-' | b'_' | b'#')).then_some(k)
}

#[inline]
fn classify_token_piece_with_eq(
    body: &[u8],
    tok_start: usize,
    tok_end: usize,
    first_eq_rel: u16,
) -> TokPiece {
    let bytes = &body[tok_start..tok_end];
    let (ts, te) = (tok_start as u16, tok_end as u16);
    let mut l = 0usize;
    while l < bytes.len() && matches!(bytes[l], b'[' | b'(' | b'"' | b'\'' | b'{') {
        l += 1;
    }
    let mut r = bytes.len();
    while r > l && matches!(bytes[r - 1], b']' | b')' | b',' | b';' | b'"' | b'\'' | b'}') {
        r -= 1;
    }
    let core = &bytes[l..r];
    if core.is_empty() || core.iter().all(u8::is_ascii_alphabetic) {
        return TokPiece::static_tok(ts, te);
    }
    let suf_s = (tok_start + r) as u16;
    let feq = first_eq_rel as usize;
    if first_eq_rel != u16::MAX
        && feq > l
        && feq < r
        && (feq - l) <= 28
        && core[..feq - l]
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-' | b'"'))
    {
        let eq = feq - l;
        let (mut v_l, mut v_r) = (eq + 1, core.len());
        while v_l < v_r && matches!(core[v_l], b'"' | b'\'') {
            v_l += 1;
        }
        while v_r > v_l && matches!(core[v_r - 1], b'"' | b'\'') {
            v_r -= 1;
        }
        let val = &core[v_l..v_r];
        if let Some(ph_id) = classify_dynamic_atom(val) {
            return TokPiece::var_tok(
                ts,
                (tok_start + l + v_l) as u16,
                ph_id,
                (tok_start + l + v_r) as u16,
                te,
            );
        }
        if let Some(k) = trailing_id_sep(val) {
            return TokPiece::var_tok(
                ts,
                (tok_start + l + v_l + k + 1) as u16,
                PH_NUM,
                (tok_start + l + v_r) as u16,
                te,
            );
        }
    }
    if let Some(ph_id) = classify_dynamic_atom(core) {
        return TokPiece::var_tok(ts, (tok_start + l) as u16, ph_id, suf_s, te);
    }
    if let Some(k) = trailing_id_sep(core) {
        return TokPiece::var_tok(ts, (tok_start + l + k + 1) as u16, PH_NUM, suf_s, te);
    }
    TokPiece::static_tok(ts, te)
}

#[inline]
fn classify_dynamic_atom(b: &[u8]) -> Option<u8> {
    let &b0 = b.first()?;
    if b0.is_ascii_digit() || matches!(b0, b'+' | b'-') {
        if b0.is_ascii_digit() && b.len() <= 6 && b.iter().all(u8::is_ascii_digit) {
            return Some(PH_NUM);
        }
        if b0.is_ascii_digit() {
            if (10..=35).contains(&b.len())
                && b[4] == b'-'
                && b[7] == b'-'
                && b[..4].iter().all(u8::is_ascii_digit)
                && b[5..7].iter().all(u8::is_ascii_digit)
                && b[8..10].iter().all(u8::is_ascii_digit)
            {
                return Some(PH_TS);
            }
            if is_hms_or_clf_atom(b) {
                return Some(PH_TS);
            }
            if b.len() >= 7 && (b[1] == b'.' || b[2] == b'.' || b[3] == b'.') && is_ipv4_like(b) {
                return Some(PH_IP);
            }
        }
        if (b.starts_with(b"0x") || b.starts_with(b"0X"))
            && b.len() >= 3
            && b[2..].iter().all(u8::is_ascii_hexdigit)
        {
            return Some(PH_HEX);
        }
        let np = count_numeric_prefix(b);
        if np > 0 {
            if np == b.len() {
                return Some(PH_NUM);
            }
            match &b[np..] {
                b"B" | b"b" | b"KB" | b"KiB" | b"MB" | b"MiB" | b"GB" | b"GiB" | b"TB" | b"TiB"
                | b"kb" | b"kib" | b"mb" | b"mib" | b"gb" | b"gib" | b"tb" | b"tib" => {
                    return Some(PH_SIZE);
                }
                b"%" => return Some(PH_PCT),
                _ if is_duration_atom(b) => return Some(PH_DUR),
                _ => {}
            }
        }
    }
    if b.len() == 36
        && (b[8], b[13], b[18], b[23]) == (b'-', b'-', b'-', b'-')
        && b.iter()
            .enumerate()
            .all(|(i, &c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
    {
        return Some(PH_UUID);
    }
    if b.len() == 17 && is_mac_addr(b) {
        return Some(PH_MAC);
    }
    if b.len() >= 3 && (b0.is_ascii_hexdigit() || b0 == b':') && is_ipv6_like(b) {
        return Some(PH_IP);
    }
    if b.len() >= 8 && b0.is_ascii_hexdigit() {
        let (mut all_hex, mut has_d, mut has_a) = (true, false, false);
        for &c in b {
            let d = c.is_ascii_digit();
            let a = matches!(c | 0x20, b'a'..=b'f');
            if !(d || a) {
                all_hex = false;
                break;
            }
            has_d |= d;
            has_a |= a;
        }
        if all_hex && has_d && has_a {
            return Some(PH_HEX);
        }
    }
    if b0 == b'#' && b.len() >= 2 && b[1..].iter().all(u8::is_ascii_digit) {
        return Some(PH_HASH_NUM);
    }
    if (b0 == b'/' && b.len() >= 4 && memchr::memchr(b'/', &b[1..]).is_some())
        || (b.len() >= 4
            && b0.is_ascii_alphabetic()
            && b[1] == b':'
            && matches!(b[2], b'\\' | b'/'))
    {
        return Some(PH_PATH);
    }
    if matches!(b0, b'h' | b'w' | b'p' | b'r')
        && [b"http://".as_slice(), b"https://", b"ws://", b"wss://", b"postgres://", b"redis://"]
            .iter()
            .any(|p| b.starts_with(p))
    {
        return Some(PH_URL);
    }
    None
}

#[inline]
fn is_hms_or_clf_atom(b: &[u8]) -> bool {
    let dig = |s: &[u8]| s.iter().all(u8::is_ascii_digit);
    if b.len() >= 8
        && (b[2], b[5]) == (b':', b':')
        && [0, 3, 6].into_iter().all(|o| dig(&b[o..o + 2]))
        && (b[0] - b'0') * 10 + (b[1] - b'0') <= 23
        && (b[3] - b'0') * 10 + (b[4] - b'0') <= 59
        && (b[6] - b'0') * 10 + (b[7] - b'0') <= 60
    {
        return b.len() == 8
            || (matches!(b[8], b'.' | b',')
                && b.len() > 9
                && b[9..].iter().all(|&c| {
                    c.is_ascii_digit() || matches!(c, b'Z' | b'z' | b'+' | b'-' | b':')
                }));
    }
    b.len() >= 20
        && (b[2], b[6], b[11], b[14], b[17]) == (b'/', b'/', b':', b':', b':')
        && b[3..6].iter().all(u8::is_ascii_alphabetic)
        && dig(&b[7..11])
        && [0, 12, 15, 18].into_iter().all(|o| dig(&b[o..o + 2]))
}

#[inline]
fn is_duration_atom(b: &[u8]) -> bool {
    #[rustfmt::skip]
    const UNITS: [&[u8]; 14] = [
        b"secs", b"mins", b"sec", b"min", b"hrs", b"\xc2\xb5s", b"\xce\xbcs",
        b"ns", b"us", b"ms", b"hr", b"s", b"m", b"h",
    ];
    let mut pos = 0usize;
    for seg in 0..4 {
        if seg > 0 && matches!(b.get(pos), Some(b'+' | b'-')) {
            return false;
        }
        let np = count_numeric_prefix(&b[pos..]);
        if np == 0 {
            return false;
        }
        pos += np;
        let Some(u) = UNITS.iter().find(|u| b[pos..].starts_with(u)) else { return false };
        pos += u.len();
        if pos == b.len() {
            return true;
        }
    }
    false
}

#[inline]
fn is_mac_addr(b: &[u8]) -> bool {
    let sep = b[2];
    matches!(sep, b':' | b'-')
        && (b[5], b[8], b[11], b[14]) == (sep, sep, sep, sep)
        && b.iter().enumerate().all(|(i, &c)| i % 3 == 2 || c.is_ascii_hexdigit())
}

#[inline]
fn is_ipv6_like(mut b: &[u8]) -> bool {
    if b.len() < 2 || memchr::memchr(b':', b).is_none() {
        return false;
    }
    if let Some(p) = (0..b.len().saturating_sub(2)).find(|&i| &b[i..i + 2] == b"]:") {
        if b[p + 2..].iter().all(u8::is_ascii_digit) {
            b = &b[..p];
        } else {
            return false;
        }
    }
    if let Some(s) = memchr::memchr(b'/', b) {
        if !(1..=3).contains(&(b.len() - s - 1)) || !b[s + 1..].iter().all(u8::is_ascii_digit) {
            return false;
        }
        b = &b[..s];
    }
    if let Some(z) = memchr::memchr(b'%', b) {
        if z + 1 >= b.len()
            || !b[z + 1..]
                .iter()
                .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
        {
            return false;
        }
        b = &b[..z];
    }
    if b.len() < 2 || memchr::memchr(b':', b).is_none() {
        return false;
    }
    let (mut colons, mut dcolons, mut seg_len, mut has_digit, mut i) =
        (0u8, 0u8, 0u8, false, 0usize);
    while i < b.len() {
        let c = b[i];
        if c == b':' {
            colons += 1;
            if i + 1 < b.len() && b[i + 1] == b':' {
                dcolons += 1;
                if dcolons > 1 || (i + 2 < b.len() && b[i + 2] == b':') {
                    return false;
                }
                seg_len = 0;
                i += 2;
                continue;
            }
            if seg_len == 0 {
                return false;
            }
            seg_len = 0;
        } else if c == b'.' {
            let start = i - seg_len as usize;
            return (dcolons == 1 || colons == 6) && is_ipv4_like(&b[start..]);
        } else if c.is_ascii_hexdigit() {
            has_digit |= c.is_ascii_digit();
            seg_len += 1;
            if seg_len > 4 {
                return false;
            }
        } else {
            return false;
        }
        i += 1;
    }
    if !b.ends_with(b"::") && seg_len == 0 {
        return false;
    }
    ((dcolons == 1 && colons <= 7) || (dcolons == 0 && colons == 7))
        && (has_digit || b.starts_with(b"::") || colons >= 3)
}

#[inline]
fn count_numeric_prefix(b: &[u8]) -> usize {
    let mut i = usize::from(b.first().is_some_and(|c| matches!(c, b'+' | b'-')));
    let d0 = i;
    while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'_') {
        i += 1;
    }
    if i == d0 || !b[d0].is_ascii_digit() {
        return 0;
    }
    if i < b.len() && b[i] == b'.' && b.get(i + 1).is_some_and(u8::is_ascii_digit) {
        i += 1;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
    }
    i
}

#[inline]
fn is_ipv4_like(mut b: &[u8]) -> bool {
    if let Some(p) = (0..b.len().saturating_sub(2)).find(|&i| &b[i..i + 2] == b"->") {
        b = &b[..p];
    }
    if b.len() < 7 {
        return false;
    }
    let host = &b[..b.iter().position(|&c| matches!(c, b':' | b'/')).unwrap_or(b.len())];
    let (mut dots, mut seg_len) = (0usize, 0usize);
    for &c in host {
        if c == b'.' {
            if !(1..=3).contains(&seg_len) {
                return false;
            }
            (dots, seg_len) = (dots + 1, 0);
        } else if c.is_ascii_digit() {
            seg_len += 1;
        } else {
            return false;
        }
    }
    dots == 3 && (1..=3).contains(&seg_len)
}

pub fn compute_cluster_sig_hash(sev: Severity, tokens: &[String]) -> u64 {
    let mut h = (sev as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    for t in tokens {
        h = (h ^ rapid_hash64(t.as_bytes())).wrapping_mul(0x9e37_79b1_85eb_ca87);
    }
    mix64(h ^ (tokens.len() as u64))
}

fn anchor_piece_hash(body: &str, toks: &[TokPiece]) -> u32 {
    let b = body.as_bytes();
    toks.iter()
        .find(|t| !t.is_var())
        .map_or(0, |t| rapid_hash64(&b[t.t_start as usize..t.head_end as usize]) as u32)
}

fn anchor_string_hash(tokens: &[String], is_var: &[bool]) -> u32 {
    tokens
        .iter()
        .zip(is_var)
        .find(|(t, v)| !**v && *t != "<*>")
        .map_or(0, |(t, _)| rapid_hash64(t.as_bytes()) as u32)
}

#[inline]
fn static_similarity(
    cl_var: &[bool],
    mut rhs: impl FnMut(usize) -> (bool, bool),
) -> (usize, usize) {
    let (mut same, mut total) = (0usize, 0usize);
    for (i, &cv) in cl_var.iter().enumerate() {
        let (rv, eq) = rhs(i);
        if !cv || !rv {
            total += 1;
            same += usize::from(!cv && !rv && eq);
        }
    }
    (same, total)
}

pub fn contains_ascii_nocase(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if hay.len() < needle.len() {
        return false;
    }
    let rank = |b: u8| match b | 0x20 {
        _ if !b.is_ascii_alphabetic() => 0u8,
        b'q' | b'z' | b'x' | b'j' | b'k' | b'v' | b'w' | b'y' | b'b' | b'f' | b'g' | b'p' => 1,
        b'm' | b'u' | b'c' | b'd' | b'l' | b'h' => 2,
        _ => 3,
    };
    let ai = (0..needle.len()).min_by_key(|&i| rank(needle[i])).unwrap_or(0);
    let (lo, hi) = (needle[ai].to_ascii_lowercase(), needle[ai].to_ascii_uppercase());
    let (limit, mut i) = (hay.len() - needle.len() + 1, 0usize);
    while i < limit {
        let search = &hay[ai + i..ai + limit];
        let rel =
            if lo == hi { memchr::memchr(lo, search) } else { memchr::memchr2(lo, hi, search) };
        let Some(r) = rel else { return false };
        let pos = i + r;
        if hay[pos..pos + needle.len()].eq_ignore_ascii_case(needle) {
            return true;
        }
        i = pos + 1;
    }
    false
}
