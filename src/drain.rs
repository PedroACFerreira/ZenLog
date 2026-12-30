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
    sketch::{Hll10, TimeHistogram, render_sparkline},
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
    fn write_u8(&mut self, i: u8) {
        self.mix(u64::from(i));
    }
    #[inline(always)]
    fn write_u32(&mut self, i: u32) {
        self.mix(u64::from(i));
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

    pub fn best_static_literal(&self) -> String {
        let (mut best, mut cur) = (String::new(), String::new());
        for (tok, &var) in self.tokens.iter().zip(&self.is_var) {
            if !var && !tok.contains('<') {
                if !cur.is_empty() {
                    cur.push(' ');
                }
                cur.push_str(tok);
                if cur.len() > best.len() {
                    best.clone_from(&cur);
                }
            } else {
                cur.clear();
            }
        }
        if best.is_empty() {
            for tok in &self.tokens {
                if let Some(idx) = tok.find('<').filter(|&i| i > best.len()) {
                    best = tok[..idx].to_string();
                }
            }
        }
        best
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
        let delta = (ts_ms - self.slot_min_ms).max(0) as u64;
        let span_u = self.slot_span_ms.max(1) as u64;
        let idx = if span_u.is_power_of_two() {
            (delta >> span_u.trailing_zeros()).min(15) as usize
        } else {
            (delta / span_u).min(15) as usize
        };
        self.time_slots[idx] += 1;
    }

    fn absorb_slots(&mut self, src_min: i64, src_span: i64, src: &[u64; 16]) {
        let dst_span = self.slot_span_ms.max(1) as u64;
        for (i, &cnt) in src.iter().enumerate() {
            if cnt != 0 {
                let mid = src_min
                    .saturating_add((i as i64).saturating_mul(src_span))
                    .saturating_add(src_span / 2);
                let du = if mid <= self.slot_min_ms { 0 } else { mid.abs_diff(self.slot_min_ms) };
                self.time_slots[((du / dst_span).min(15)) as usize] += cnt;
            }
        }
    }

    fn rescale_slots(&mut self, new_min: i64, new_max: i64) {
        let diff_u = if new_max <= new_min { 0 } else { new_max.abs_diff(new_min) };
        let raw_span = (diff_u.saturating_add(15) / 16).max(self.slot_span_ms.max(1) as u64);
        let new_span = (raw_span.checked_next_power_of_two().unwrap_or(1 << 62)) as i64;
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
    pub total_events: u64,
    pub total_lines_in_events: u64,
    pub level_counts: [u64; 6],
    pub first_failure: Option<FirstFailureRecord>,
    pub healthy_before_failure: u64,
    pub overflow_events: u64,
    pub truncated_stream: bool,
    pub retained_bytes: usize,
}

impl DrainState {
    pub fn new() -> Self {
        Self::default()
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

    pub(crate) fn reset_single_probe(&mut self) {
        self.clusters.clear();
        self.exact_map.clear();
        self.buckets.clear();
        self.sig_cache = Default::default();
        (self.total_events, self.total_lines_in_events) = (0, 0);
        (self.healthy_before_failure, self.overflow_events, self.retained_bytes) = (0, 0, 0);
        self.level_counts = [0; 6];
        self.first_failure = None;
    }

    pub fn offset_lines(&mut self, base_line_offset: u64) {
        if base_line_offset == 0 {
            return;
        }
        for c in &mut self.clusters {
            c.first_line += base_line_offset;
            c.last_line += base_line_offset;
        }
        if let Some(ref mut ff) = self.first_failure {
            ff.line_no += base_line_offset;
        }
    }

    pub fn merge_next_file(&mut self, mut next: DrainState, cum_lines: &mut u64) {
        next.offset_lines(*cum_lines);
        *cum_lines += next.raw_lf_count.max(next.total_lines_in_events);
        self.raw_lf_count = *cum_lines;
        self.merge_ordered(next);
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
        let mut retained = self
            .first_failure
            .as_ref()
            .map_or(0, |ff| ff.summary.len() + ff.full_text.as_ref().map_or(0, String::len) + 64);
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
        self.ingest_single_raw_line_ex(line_no, raw_line, ansi_scratch, flt, false);
    }

    #[inline(always)]
    pub fn ingest_single_raw_line_ex(
        &mut self,
        line_no: u64,
        line: &[u8],
        ansi_scratch: &mut Vec<u8>,
        flt: FilterRef<'_>,
        known_clean_ascii: bool,
    ) {
        if line.is_empty() {
            return;
        }
        let clean = if known_clean_ascii { line } else { strip_ansi(line, ansi_scratch) };
        if clean.iter().all(u8::is_ascii_whitespace) {
            return;
        }
        let mut pre_matched = None;
        if let Some(pat) = flt.grep_sub {
            let pb = pat.as_bytes();
            let raw_safe = memchr::memchr(b'\\', clean).is_none()
                && (!clean.trim_ascii_start().starts_with(b"{")
                    || !pb.iter().any(|&c| matches!(c, b'|' | b'=' | b':')));
            if raw_safe {
                if !contains_ascii_nocase(truncate_utf8_bytes(clean, MAX_EVENT_BYTES), pb) {
                    return;
                }
                pre_matched = Some(true);
            }
        }
        let parsed: ParsedLine<'_> = parse_line(clean);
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
            let body_s = crate::multiline::clamp_utf8(parsed.body_bytes(), 4096);
            let full = crate::multiline::join_json_stack(&body_s, st);
            return self.ingest_borrowed(meta, &body_s, Some(full), true, pre_matched, flt);
        }
        let body_cow: Cow<'_, str> = if known_clean_ascii && parsed.owned_body.is_none() {
            let b = parsed.body;
            Cow::Borrowed(unsafe { core::str::from_utf8_unchecked(&b[..b.len().min(4096)]) })
        } else {
            String::from_utf8_lossy(truncate_utf8_bytes(parsed.body_bytes(), 4096))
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
        if flt.since_ms.is_some_and(|s| ts_ms.is_some_and(|t| t < s))
            || flt.until_ms.is_some_and(|u| ts_ms.is_some_and(|t| t > u))
            || flt.min_sev.is_some_and(|ms| severity < ms)
        {
            return;
        }
        if let Some(pat) = flt.grep_sub
            && !grep_matched.unwrap_or_else(|| {
                let pb = pat.as_bytes();
                contains_ascii_nocase(primary_body.as_bytes(), pb)
                    || full_text.as_ref().is_some_and(|ft| contains_ascii_nocase(ft.as_bytes(), pb))
            })
        {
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
        });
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
        if let Some(&idx) = self.exact_map.get(&exact_hash) {
            self.sig_put(sig_slot_idx, exact_hash, idx);
            let cl = &mut self.clusters[idx];
            cl.touch(1, start_line, start_line, ts_ms);
            attach_sample_multiline(cl, full_text.take(), &mut self.retained_bytes, byte_cap);
            return;
        }

        let n_toks = toks.len();
        let bkey = (severity as u8, n_toks as u8, anchor_piece_hash(body_c, toks));
        if let Some(cand_indices) = self.buckets.get(&bkey) {
            let mut best_match: Option<(usize, usize)> = None;
            for &cidx in cand_indices.iter().take(MAX_BUCKET_PROBES) {
                let cl = &self.clusters[cidx];
                if cl.tokens.len() != n_toks {
                    continue;
                }
                let (sim_static, total_static) =
                    similarity_piece_counts(body_c, &cl.tokens, &cl.is_var, toks);
                if template_similarity_matches(n_toks, sim_static, total_static)
                    && best_match.is_none_or(|(_, prev)| sim_static > prev)
                {
                    best_match = Some((cidx, sim_static));
                }
            }
            if let Some((cidx, _)) = best_match {
                let cl = &mut self.clusters[cidx];
                let new_sig = cl.generalize(|i, s| toks[i].eq_str(body_c, s));
                cl.touch(1, start_line, start_line, ts_ms);
                attach_sample_multiline(cl, full_text.take(), &mut self.retained_bytes, byte_cap);
                if self.exact_map.len() < MAX_EXACT_MAP {
                    self.exact_map.insert(exact_hash, cidx);
                    self.sig_put(sig_slot_idx, exact_hash, cidx);
                }
                self.exact_map.insert(new_sig, cidx);
                return;
            }
        }

        let cap = if is_err { MAX_HARD_CLUSTERS } else { MAX_CLUSTERS };
        if self.clusters.len() >= cap || self.retained_bytes >= byte_cap {
            self.overflow_events += 1;
            return;
        }

        let tokens: Vec<String> = toks.iter().copied().map(|t| t.into_string(body_c)).collect();
        let tok_bytes: usize = tokens.iter().map(|t| t.len() + 24).sum();
        let is_var: Vec<bool> = toks.iter().map(TokPiece::is_var).collect();
        let sig_hash = compute_cluster_sig_hash(severity, &tokens);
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
            is_multiline,
            ..Default::default()
        };
        if let Some(ts) = ts_ms {
            cluster.record_ts(ts);
        }
        let new_idx = self.clusters.len();
        self.clusters.push(cluster);
        self.exact_map.insert(exact_hash, new_idx);
        self.exact_map.insert(sig_hash, new_idx);
        self.sig_put(sig_slot_idx, exact_hash, new_idx);
        self.push_bucket(bkey, new_idx);
    }

    pub fn merge_ordered(&mut self, other: DrainState) {
        self.sig_cache = Default::default();
        if self.first_failure.is_none() {
            if let Some(mut ff) = other.first_failure {
                ff.preceding_healthy_events += self.healthy_before_failure;
                self.retained_bytes +=
                    ff.summary.len() + ff.full_text.as_ref().map_or(0, String::len) + 64;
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
            let matched_idx = self.buckets.get(&bkey).and_then(|cands| {
                cands.iter().take(MAX_BUCKET_PROBES).copied().find(|&cidx| {
                    let cl = &self.clusters[cidx];
                    if cl.tokens.len() != n_toks {
                        return false;
                    }
                    let (mut sim_s, mut tot_s) = (0usize, 0usize);
                    for i in 0..n_toks {
                        if !cl.is_var[i] || !oc.is_var[i] {
                            tot_s += 1;
                            sim_s += usize::from(
                                !cl.is_var[i] && !oc.is_var[i] && cl.tokens[i] == oc.tokens[i],
                            );
                        }
                    }
                    template_similarity_matches(n_toks, sim_s, tot_s)
                })
            });
            let cap = if is_err { MAX_HARD_CLUSTERS } else { MAX_CLUSTERS };
            if let Some(cidx) = matched_idx {
                let (old_sig, sample) = (oc.sig_hash, oc.sample_multiline.take());
                let cl = &mut self.clusters[cidx];
                let new_sig = cl.generalize(|i, s| s == oc.tokens[i]);
                Self::merge_cluster_into(cl, oc);
                attach_sample_multiline(
                    &mut self.clusters[cidx],
                    sample,
                    &mut self.retained_bytes,
                    merge_byte_cap,
                );
                if self.exact_map.len() < MAX_EXACT_MAP {
                    self.exact_map.insert(old_sig, cidx);
                }
                self.exact_map.insert(new_sig, cidx);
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
                let new_max = (dst.slot_min_ms + dst.slot_span_ms * 16)
                    .max(src.slot_min_ms + src.slot_span_ms * 16);
                dst.rescale_slots(new_min, new_max);
                dst.absorb_slots(src.slot_min_ms, src.slot_span_ms, &src.time_slots);
            }
        }
    }
}

macro_rules! define_placeholders {
    ($($idx:literal => $name:ident : $lit:literal),* $(,)?) => {
        const PH_STRS: [&str; 13] = ["", $($lit),*];
        const PH_HASHES: [u64; 13] = [rapid_hash64(b""), $(rapid_hash64($lit.as_bytes())),*];
        $(const $name: u8 = $idx;)*
    };
}
define_placeholders! {
    1 => PH_UUID: "<UUID>", 2 => PH_IP: "<IP>", 3 => PH_HEX: "<HEX>", 4 => PH_NUM: "<NUM>",
    5 => PH_DUR: "<DUR>", 6 => PH_SIZE: "<SIZE>", 7 => PH_PCT: "<PCT>", 8 => PH_HASH_NUM: "#<NUM>",
    9 => PH_PATH: "<PATH>", 10 => PH_URL: "<URL>", 11 => PH_EMPTY: "<EMPTY>", 12 => PH_TS: "<TS>",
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
        while i < len && (bytes[i].is_ascii_whitespace() || (is_json && bytes[i] == b',')) {
            i += 1;
        }
        if i >= len {
            break;
        }
        let (start, b0) = (i, bytes[i]);
        let mut non_alpha = !b0.is_ascii_alphabetic();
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
                } else if !in_q && (b.is_ascii_whitespace() || b == b',') {
                    break;
                }
                non_alpha |= !b.is_ascii_alphabetic();
                if (b == b'=' || (!in_q && b == b':')) && first_eq == u16::MAX {
                    first_eq = (i - start) as u16;
                }
                i += 1;
            }
        } else {
            while i < len {
                let b = bytes[i];
                if b.is_ascii_whitespace() {
                    break;
                }
                non_alpha |= !b.is_ascii_alphabetic();
                if b == b'=' && first_eq == u16::MAX {
                    first_eq = (i - start) as u16;
                }
                i += 1;
            }
        }
        let piece = if !non_alpha {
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
        while v_l < v_r && core[v_l] == b'"' {
            v_l += 1;
        }
        while v_r > v_l && core[v_r - 1] == b'"' {
            v_r -= 1;
        }
        let val = &core[v_l..v_r];
        if let Some(ph_id) = classify_dynamic_atom(val) {
            return TokPiece::var_tok(ts, (tok_start + l + eq + 1) as u16, ph_id, suf_s, te);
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
        if b0.is_ascii_digit()
            && (10..=35).contains(&b.len())
            && b[4] == b'-'
            && b[7] == b'-'
            && b[..4].iter().all(u8::is_ascii_digit)
            && b[5..7].iter().all(u8::is_ascii_digit)
            && b[8..10].iter().all(u8::is_ascii_digit)
        {
            return Some(PH_TS);
        }
        if b0.is_ascii_digit()
            && b.len() >= 7
            && (b[1] == b'.' || b[2] == b'.' || b[3] == b'.')
            && is_ipv4_like(b)
        {
            return Some(PH_IP);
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
                b"ns" | b"us" | b"\xc2\xb5s" | b"ms" | b"s" | b"sec" | b"secs" | b"m" | b"min"
                | b"mins" | b"h" | b"hr" => return Some(PH_DUR),
                b"B" | b"KB" | b"KiB" | b"MB" | b"MiB" | b"GB" | b"GiB" | b"TB" | b"TiB"
                | b"kb" | b"mb" | b"gb" => return Some(PH_SIZE),
                b"%" => return Some(PH_PCT),
                _ => {}
            }
        }
    }
    if b.len() == 36
        && b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, &c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
    {
        return Some(PH_UUID);
    }
    if b.len() >= 8
        && b.iter().all(u8::is_ascii_hexdigit)
        && b.iter().any(u8::is_ascii_digit)
        && b.iter().any(u8::is_ascii_alphabetic)
    {
        return Some(PH_HEX);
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
fn is_ipv4_like(b: &[u8]) -> bool {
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

fn similarity_piece_counts(
    body: &str,
    cl_toks: &[String],
    cl_var: &[bool],
    ev_toks: &[TokPiece],
) -> (usize, usize) {
    let (mut same, mut total) = (0usize, 0usize);
    for i in 0..cl_toks.len() {
        let ev_v = ev_toks[i].is_var();
        if !cl_var[i] || !ev_v {
            total += 1;
            same += usize::from(!cl_var[i] && !ev_v && ev_toks[i].eq_str(body, &cl_toks[i]));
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
    let (lo, hi) = (needle[0].to_ascii_lowercase(), needle[0].to_ascii_uppercase());
    let (limit, mut i) = (hay.len() - needle.len() + 1, 0usize);
    while i < limit {
        let rel = if lo == hi {
            memchr::memchr(lo, &hay[i..limit])
        } else {
            memchr::memchr2(lo, hi, &hay[i..limit])
        };
        let Some(r) = rel else { return false };
        let pos = i + r;
        if hay[pos..pos + needle.len()].eq_ignore_ascii_case(needle) {
            return true;
        }
        i = pos + 1;
    }
    false
}
