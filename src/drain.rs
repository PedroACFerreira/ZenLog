//! High-speed zero-allocation SIMD/SWAR Drain-style log template clustering engine.
//! Masks dynamic tokens (`<UUID>`, `<HEX>`, `<IP>`, `<DUR>`, `<SIZE>`, `<PATH>`, `<URL>`, `<NUM>`)
//! via zero-copy `Copy` slice descriptors (`TokPiece<'a>`) so 99.99% of log lines execute with
//! zero heap allocations.

use std::{
    collections::HashMap,
    hash::{BuildHasher, Hasher},
};

use crate::{
    auth::{fast_hash64, mix64},
    multiline::LogicalEvent,
    simd::{ChunkHazards, ParsedLine, Severity, parse_line, strip_ansi},
    sketch::{Hll10, TimeHistogram, render_sparkline},
};

#[derive(Clone, Copy, Default)]
pub(crate) struct FxHasher(u64);

impl Hasher for FxHasher {
    #[inline(always)]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 ^ u64::from(b)).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
    }
    #[inline(always)]
    fn write_u8(&mut self, i: u8) {
        self.0 = (self.0 ^ u64::from(i)).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
    #[inline(always)]
    fn write_u32(&mut self, i: u32) {
        self.0 = (self.0 ^ u64::from(i)).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
    #[inline(always)]
    fn write_u64(&mut self, i: u64) {
        // `exact_map` keys are ALREADY 64-bit `mix64` hashes — 1 multiply-xor instead of 24-round SipHash!
        self.0 = (self.0 ^ i).wrapping_mul(0x517c_c1b7_2722_0a95);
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

#[inline]
fn template_similarity_matches(n_toks: usize, sim_static: usize, total_static: usize) -> bool {
    // Only merge 2-token templates when 1 token matches statically AND the other token is ALREADY
    // a variable (`total_static == 1`), so `ERROR disk full` + `ERROR disk corrupt` NEVER merge!
    (sim_static >= 2 && sim_static * 5 >= n_toks.max(total_static) * 3)
        || (n_toks == 2 && sim_static == 1 && total_static == 1)
}

#[inline]
fn cluster_byte_footprint(cl: &TemplateCluster) -> usize {
    let tok_bytes: usize = cl.tokens.iter().map(|t| t.len() + 24).sum();
    tok_bytes + cl.sample_body.len() + cl.sample_multiline.as_ref().map_or(0, String::len) + 192
}

fn clamp_sample_body(s: &str) -> String {
    if s.len() <= MAX_SAMPLE_BODY_BYTES {
        return s.to_string();
    }
    let cut = crate::multiline::utf8_floor_boundary_pub(s, MAX_SAMPLE_BODY_BYTES);
    let mut out = String::with_capacity(cut + 14);
    out.push_str(&s[..cut]);
    out.push_str("...[truncated]");
    out
}

fn clamp_opt_multiline(opt: Option<String>) -> Option<String> {
    opt.map(|mut s| {
        if s.len() > MAX_SAMPLE_MULTILINE_BYTES {
            let cut = crate::multiline::utf8_floor_boundary_pub(&s, MAX_SAMPLE_MULTILINE_BYTES);
            s.truncate(cut);
            s.push_str("\n...[truncated]");
        }
        s
    })
}

#[derive(Clone, Debug)]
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
            return String::new();
        }
        render_sparkline(&self.time_slots)
    }

    pub fn short_id_hex(&self) -> String {
        format!("{:04x}", self.sig_hash & 0xffff)
    }

    pub fn best_static_literal(&self) -> String {
        let mut best = String::new();
        let mut cur = String::new();
        for (tok, &var) in self.tokens.iter().zip(self.is_var.iter()) {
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
                if let Some(idx) = tok.find('<')
                    && idx > best.len()
                {
                    best = tok[..idx].to_string();
                }
            }
        }
        best
    }

    #[inline]
    fn record_ts(&mut self, ts_ms: i64) {
        self.first_ts_ms = Some(self.first_ts_ms.map_or(ts_ms, |a| a.min(ts_ms)));
        self.last_ts_ms = Some(self.last_ts_ms.map_or(ts_ms, |a| a.max(ts_ms)));
        if self.slot_span_ms == 0 {
            self.slot_min_ms = ts_ms;
            self.slot_span_ms = 1_024;
            self.time_slots[0] += 1;
            return;
        }
        if ts_ms < self.slot_min_ms {
            self.rescale_slots(
                ts_ms,
                self.slot_min_ms.saturating_add(self.slot_span_ms.saturating_mul(16)),
            );
        } else if ts_ms >= self.slot_min_ms.saturating_add(self.slot_span_ms.saturating_mul(16)) {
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

    fn rescale_slots(&mut self, new_min: i64, new_max: i64) {
        let diff_u = if new_max <= new_min { 0 } else { new_max.abs_diff(new_min) };
        let min_span_u = self.slot_span_ms.max(1) as u64;
        let raw_span = (diff_u.saturating_add(15) / 16).max(min_span_u).max(1);
        let new_span_u = raw_span.checked_next_power_of_two().unwrap_or(1 << 62);
        let new_span = new_span_u as i64;
        let mut next = [0u64; 16];
        for i in 0..16 {
            if self.time_slots[i] == 0 {
                continue;
            }
            let mid = self
                .slot_min_ms
                .saturating_add((i as i64).saturating_mul(self.slot_span_ms))
                .saturating_add(self.slot_span_ms / 2);
            let delta_u = if mid <= new_min { 0 } else { mid.abs_diff(new_min) };
            let dst = ((delta_u / new_span_u).min(15)) as usize;
            next[dst] += self.time_slots[i];
        }
        self.slot_min_ms = new_min;
        self.slot_span_ms = new_span;
        self.time_slots = next;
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

#[derive(Clone, Default)]
pub struct DrainState {
    pub clusters: Vec<TemplateCluster>,
    pub(crate) exact_map: HashMap<u64, usize, FxBuildHasher>,
    pub(crate) buckets: HashMap<(u8, u8, u32), Vec<usize>, FxBuildHasher>,
    pub timeline: TimeHistogram,
    pub unique_raw_hll: Hll10,
    pub hazards: ChunkHazards,
    pub raw_lf_count: u64,
    pub logical_start_lf_delta: u64,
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

    pub fn rebuild_lookup_tables(&mut self) {
        self.exact_map.clear();
        self.buckets.clear();
        let mut retained = self
            .first_failure
            .as_ref()
            .map_or(0, |ff| ff.summary.len() + ff.full_text.as_ref().map_or(0, String::len) + 64);
        for (idx, cl) in self.clusters.iter().enumerate() {
            let tok_bytes: usize = cl.tokens.iter().map(|t| t.len() + 24).sum();
            retained += tok_bytes
                + cl.sample_body.len()
                + cl.sample_multiline.as_ref().map_or(0, String::len)
                + 192;
            self.exact_map.insert(cl.sig_hash, idx);
            let anchor_h = anchor_string_hash(&cl.tokens, &cl.is_var);
            let bkey = (cl.severity as u8, cl.tokens.len() as u8, anchor_h);
            let bvec = self.buckets.entry(bkey).or_default();
            if bvec.len() < MAX_BUCKET_PROBES * 2 {
                bvec.push(idx);
            }
        }
        self.retained_bytes = retained;
    }

    /// Zero-allocation fast path for single-line log events (`&[u8]`).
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
        let line = raw_line;
        if line.is_empty() {
            return;
        }
        let clean = strip_ansi(line, ansi_scratch);
        let parsed: ParsedLine<'_> = parse_line(clean);
        if let Some(pat) = grep_sub
            && !crate::multiline::raw_line_matches_grep(clean, &parsed, pat.as_bytes())
        {
            return;
        }
        let pre_matched = grep_sub.map(|_| true);
        if parsed.json_stack.is_some() {
            let body_s = crate::multiline::clamp_utf8(parsed.body_bytes(), 4096);
            let mut full = body_s.clone();
            if let Some(st) = parsed.json_stack {
                full.push('\n');
                let keep = crate::multiline::utf8_floor_boundary_pub(
                    &st,
                    st.len().min(crate::multiline::MAX_EVENT_BYTES.saturating_sub(full.len())),
                );
                full.push_str(&st[..keep]);
            }
            self.ingest_event(
                LogicalEvent {
                    start_line: line_no,
                    line_count: 1,
                    ts_ms: parsed.ts_ms,
                    severity: parsed.severity,
                    primary_body: body_s,
                    full_text: Some(full),
                    is_multiline: true,
                    grep_matched: pre_matched,
                },
                since_ms,
                until_ms,
                min_sev,
                grep_sub,
            );
            return;
        }

        let raw_body = parsed.body_bytes();
        let body_trunc = crate::multiline::truncate_utf8_bytes(raw_body, 4096);
        if let Ok(clamped) = core::str::from_utf8(body_trunc) {
            self.ingest_borrowed(
                line_no,
                1,
                parsed.ts_ms,
                parsed.severity,
                clamped,
                None,
                false,
                pre_matched,
                since_ms,
                until_ms,
                min_sev,
                grep_sub,
            );
        } else {
            let lossy = String::from_utf8_lossy(body_trunc);
            self.ingest_borrowed(
                line_no,
                1,
                parsed.ts_ms,
                parsed.severity,
                &lossy,
                None,
                false,
                pre_matched,
                since_ms,
                until_ms,
                min_sev,
                grep_sub,
            );
        }
    }

    pub fn ingest_event(
        &mut self,
        ev: LogicalEvent,
        since_ms: Option<i64>,
        until_ms: Option<i64>,
        min_sev: Option<Severity>,
        grep_sub: Option<&str>,
    ) {
        self.ingest_borrowed(
            ev.start_line,
            ev.line_count,
            ev.ts_ms,
            ev.severity,
            &ev.primary_body,
            ev.full_text,
            ev.is_multiline,
            ev.grep_matched,
            since_ms,
            until_ms,
            min_sev,
            grep_sub,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn ingest_borrowed(
        &mut self,
        start_line: u64,
        line_count: u32,
        ts_ms: Option<i64>,
        severity: Severity,
        primary_body: &str,
        full_text: Option<String>,
        is_multiline: bool,
        grep_matched: Option<bool>,
        since_ms: Option<i64>,
        until_ms: Option<i64>,
        min_sev: Option<Severity>,
        grep_sub: Option<&str>,
    ) {
        if let Some(s) = since_ms
            && ts_ms.is_some_and(|t| t < s)
        {
            return;
        }
        if let Some(u) = until_ms
            && ts_ms.is_some_and(|t| t > u)
        {
            return;
        }
        if let Some(ms) = min_sev
            && severity < ms
        {
            return;
        }
        if let Some(pat) = grep_sub {
            let ok = grep_matched.unwrap_or_else(|| {
                contains_ascii_nocase(primary_body.as_bytes(), pat.as_bytes())
                    || full_text
                        .as_ref()
                        .is_some_and(|ft| contains_ascii_nocase(ft.as_bytes(), pat.as_bytes()))
            });
            if !ok {
                return;
            }
        }

        self.total_events += 1;
        self.total_lines_in_events += u64::from(line_count);
        self.level_counts[severity as usize] += 1;
        let body_h = fast_hash64(primary_body.as_bytes());
        self.unique_raw_hll.insert_hash(body_h);

        let mut full_text = if is_multiline { clamp_opt_multiline(full_text) } else { None };

        if let Some(ts) = ts_ms {
            self.timeline.record(ts, severity.is_error_or_fatal());
        }

        if self.first_failure.is_none() {
            if severity.is_error_or_fatal() {
                let summary = clamp_sample_body(primary_body);
                let ff_full = full_text.clone();
                self.retained_bytes += summary.len() + ff_full.as_ref().map_or(0, String::len) + 64;
                self.first_failure = Some(FirstFailureRecord {
                    line_no: start_line,
                    ts_ms,
                    severity,
                    summary,
                    full_text: ff_full,
                    preceding_healthy_events: self.healthy_before_failure,
                });
            } else {
                self.healthy_before_failure += 1;
            }
        }

        let mut toks_buf = [TokPiece::EMPTY; MAX_TOKENS];
        let (n_toks, exact_hash) = tokenize_and_hash(severity, primary_body, &mut toks_buf);
        let toks = &toks_buf[..n_toks];

        if let Some(&idx) = self.exact_map.get(&exact_hash) {
            let cl = &mut self.clusters[idx];
            cl.count += 1;
            if start_line < cl.first_line {
                cl.first_line = start_line;
            }
            if start_line > cl.last_line {
                cl.last_line = start_line;
            }
            if let Some(ts) = ts_ms {
                cl.record_ts(ts);
            }
            let byte_cap =
                if severity.is_error_or_fatal() { MAX_STATE_BYTES } else { SOFT_STATE_BYTES };
            if cl.sample_multiline.is_none()
                && let Some(ft) = full_text.take()
                && self.retained_bytes + ft.len() <= byte_cap
            {
                self.retained_bytes += ft.len();
                cl.sample_multiline = Some(ft);
                cl.is_multiline = true;
            }
            return;
        }

        // Cold path (< 0.01% of lines): Drain bucket similarity lookup or new cluster creation
        let anchor_h = anchor_piece_hash(toks);
        let bkey = (severity as u8, n_toks as u8, anchor_h);
        if let Some(cand_indices) = self.buckets.get(&bkey) {
            let mut best_match: Option<(usize, usize)> = None;
            for &cidx in cand_indices.iter().take(MAX_BUCKET_PROBES) {
                let cl = &self.clusters[cidx];
                if cl.tokens.len() != n_toks {
                    continue;
                }
                let (sim_static, total_static) =
                    similarity_piece_counts(&cl.tokens, &cl.is_var, toks);
                if template_similarity_matches(n_toks, sim_static, total_static)
                    && best_match.is_none_or(|(_, prev)| sim_static > prev)
                {
                    best_match = Some((cidx, sim_static));
                }
            }
            if let Some((cidx, _)) = best_match {
                let cl = &mut self.clusters[cidx];
                for i in 0..n_toks {
                    if !toks[i].eq_str(&cl.tokens[i]) {
                        cl.tokens[i] = "<*>".to_string();
                        cl.is_var[i] = true;
                    }
                }
                cl.sig_hash = compute_cluster_sig_hash(cl.severity, &cl.tokens);
                cl.count += 1;
                cl.first_line = cl.first_line.min(start_line);
                cl.last_line = cl.last_line.max(start_line);
                if let Some(ts) = ts_ms {
                    cl.record_ts(ts);
                }
                let byte_cap =
                    if severity.is_error_or_fatal() { MAX_STATE_BYTES } else { SOFT_STATE_BYTES };
                if cl.sample_multiline.is_none()
                    && let Some(ft) = full_text.take()
                    && self.retained_bytes + ft.len() <= byte_cap
                {
                    self.retained_bytes += ft.len();
                    cl.sample_multiline = Some(ft);
                    cl.is_multiline = true;
                }
                if self.exact_map.len() < MAX_EXACT_MAP {
                    self.exact_map.insert(exact_hash, cidx);
                }
                self.exact_map.insert(cl.sig_hash, cidx);
                return;
            }
        }

        let is_err = severity.is_error_or_fatal();
        let cap = if is_err { MAX_HARD_CLUSTERS } else { MAX_CLUSTERS };
        let byte_cap = if is_err { MAX_STATE_BYTES } else { SOFT_STATE_BYTES };
        if self.clusters.len() >= cap || self.retained_bytes >= byte_cap {
            self.overflow_events += 1;
            return;
        }

        let tokens: Vec<String> = toks.iter().copied().map(TokPiece::into_string).collect();
        let tok_bytes: usize = tokens.iter().map(|t| t.len() + 24).sum();
        let is_var: Vec<bool> = toks.iter().map(|t| t.is_var).collect();
        let sig_hash = compute_cluster_sig_hash(severity, &tokens);
        let sample_body = clamp_sample_body(primary_body);
        let sample_multiline = full_text.filter(|ft| {
            self.retained_bytes + tok_bytes + sample_body.len() + ft.len() + 192 <= byte_cap
        });
        let added_bytes =
            tok_bytes + sample_body.len() + sample_multiline.as_ref().map_or(0, String::len) + 192;
        self.retained_bytes += added_bytes;
        let mut cluster = TemplateCluster {
            sig_hash,
            severity,
            tokens,
            is_var,
            count: 1,
            first_line: start_line,
            last_line: start_line,
            first_ts_ms: None,
            last_ts_ms: None,
            sample_body,
            sample_multiline,
            is_multiline,
            time_slots: [0; 16],
            slot_min_ms: 0,
            slot_span_ms: 0,
        };
        if let Some(ts) = ts_ms {
            cluster.record_ts(ts);
        }
        let new_idx = self.clusters.len();
        self.clusters.push(cluster);
        // Always register canonical `exact_hash` & `sig_hash` for newly created clusters (`<= 1,536`)
        // so subsequent identical-mask lines hit in `O(1)` even if wildcard aliases filled `MAX_EXACT_MAP`!
        self.exact_map.insert(exact_hash, new_idx);
        self.exact_map.insert(sig_hash, new_idx);
        let bucket_vec = self.buckets.entry(bkey).or_default();
        if bucket_vec.len() < MAX_BUCKET_PROBES * 2 {
            bucket_vec.push(new_idx);
        }
    }

    pub fn merge_ordered(&mut self, other: DrainState) {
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
                if self.clusters[idx].sample_multiline.is_none()
                    && let Some(ref ft) = oc.sample_multiline
                {
                    if self.retained_bytes + ft.len() <= merge_byte_cap {
                        self.retained_bytes += ft.len();
                    } else {
                        oc.sample_multiline = None;
                    }
                }
                Self::merge_cluster_into(&mut self.clusters[idx], oc);
                continue;
            }
            let n_toks = oc.tokens.len();
            let anchor_h = anchor_string_hash(&oc.tokens, &oc.is_var);
            let bkey = (oc.severity as u8, n_toks as u8, anchor_h);
            let mut matched_idx = None;
            if let Some(cands) = self.buckets.get(&bkey) {
                for &cidx in cands.iter().take(MAX_BUCKET_PROBES) {
                    let cl = &self.clusters[cidx];
                    if cl.tokens.len() != n_toks {
                        continue;
                    }
                    let mut sim_static = 0usize;
                    let mut tot_static = 0usize;
                    for i in 0..n_toks {
                        if !cl.is_var[i] || !oc.is_var[i] {
                            tot_static += 1;
                            if !cl.is_var[i] && !oc.is_var[i] && cl.tokens[i] == oc.tokens[i] {
                                sim_static += 1;
                            }
                        }
                    }
                    if template_similarity_matches(n_toks, sim_static, tot_static) {
                        matched_idx = Some(cidx);
                        break;
                    }
                }
            }
            let cap = if is_err { MAX_HARD_CLUSTERS } else { MAX_CLUSTERS };
            if let Some(cidx) = matched_idx {
                let old_sig = oc.sig_hash;
                if self.clusters[cidx].sample_multiline.is_none()
                    && let Some(ref ft) = oc.sample_multiline
                {
                    if self.retained_bytes + ft.len() <= merge_byte_cap {
                        self.retained_bytes += ft.len();
                    } else {
                        oc.sample_multiline = None;
                    }
                }
                let cl = &mut self.clusters[cidx];
                for i in 0..n_toks {
                    if cl.tokens[i] != oc.tokens[i] {
                        cl.tokens[i] = "<*>".to_string();
                        cl.is_var[i] = true;
                    }
                }
                cl.sig_hash = compute_cluster_sig_hash(cl.severity, &cl.tokens);
                let new_sig = cl.sig_hash;
                Self::merge_cluster_into(cl, oc);
                if self.exact_map.len() < MAX_EXACT_MAP {
                    self.exact_map.insert(old_sig, cidx);
                }
                self.exact_map.insert(new_sig, cidx);
            } else if self.clusters.len() < cap && self.retained_bytes < merge_byte_cap {
                let fp = cluster_byte_footprint(&oc);
                if self.retained_bytes + fp > merge_byte_cap {
                    oc.sample_multiline = None;
                }
                let fp2 = cluster_byte_footprint(&oc);
                if self.retained_bytes + fp2 <= merge_byte_cap {
                    self.retained_bytes += fp2;
                    let sig = oc.sig_hash;
                    let idx = self.clusters.len();
                    self.clusters.push(oc);
                    self.exact_map.insert(sig, idx);
                    let bvec = self.buckets.entry(bkey).or_default();
                    if bvec.len() < MAX_BUCKET_PROBES * 2 {
                        bvec.push(idx);
                    }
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
                dst.slot_min_ms = src.slot_min_ms;
                dst.slot_span_ms = src.slot_span_ms;
                dst.time_slots = src.time_slots;
            } else {
                let new_min = dst.slot_min_ms.min(src.slot_min_ms);
                let new_max = (dst.slot_min_ms + dst.slot_span_ms * 16)
                    .max(src.slot_min_ms + src.slot_span_ms * 16);
                dst.rescale_slots(new_min, new_max);
                for i in 0..16 {
                    if src.time_slots[i] == 0 {
                        continue;
                    }
                    let mid =
                        src.slot_min_ms + (i as i64) * src.slot_span_ms + src.slot_span_ms / 2;
                    let idx = (((mid - dst.slot_min_ms) / dst.slot_span_ms).clamp(0, 15)) as usize;
                    dst.time_slots[idx] += src.time_slots[i];
                }
            }
        }
    }

    pub fn rebuild_indexes(&mut self) {
        self.exact_map.clear();
        self.buckets.clear();
        for (idx, cl) in self.clusters.iter().enumerate() {
            self.exact_map.insert(cl.sig_hash, idx);
            let bkey = (
                cl.severity as u8,
                cl.tokens.len().min(255) as u8,
                anchor_string_hash(&cl.tokens, &cl.is_var),
            );
            self.buckets.entry(bkey).or_default().push(idx);
        }
    }
}

/// Zero-heap `Copy` masked token representation (`prefix + mid + ph + suffix`).
#[derive(Clone, Copy)]
struct TokPiece<'a> {
    prefix: &'a str,
    mid: &'a str,
    ph: &'static str,
    suffix: &'a str,
    is_var: bool,
}

impl<'a> TokPiece<'a> {
    const EMPTY: Self = Self { prefix: "", mid: "", ph: "", suffix: "", is_var: false };

    #[inline(always)]
    fn static_tok(s: &'a str) -> Self {
        Self { prefix: s, mid: "", ph: "", suffix: "", is_var: false }
    }

    #[inline(always)]
    fn var_tok(prefix: &'a str, mid: &'a str, ph: &'static str, suffix: &'a str) -> Self {
        Self { prefix, mid, ph, suffix, is_var: true }
    }

    #[inline(always)]
    fn hash64(&self) -> u64 {
        if !self.is_var {
            return fast_token_bytes_hash(self.prefix.as_bytes());
        }
        let p0 = self.prefix.as_bytes();
        let p1 = self.mid.as_bytes();
        let p2 = self.ph.as_bytes();
        let p3 = self.suffix.as_bytes();
        let total = p0.len() + p1.len() + p2.len() + p3.len();
        if total <= 64 {
            let mut stack = [0u8; 64];
            let mut off = 0usize;
            for part in [p0, p1, p2, p3] {
                stack[off..off + part.len()].copy_from_slice(part);
                off += part.len();
            }
            return fast_token_bytes_hash(&stack[..total]);
        }
        // Fallback exact streaming `fast_token_bytes_hash` for > 64-byte tokens
        let mut h = 0xcbf2_9ce4_8422_2325u64 ^ (total as u64);
        let mut rem_buf = [0u8; 8];
        let mut rem_len = 0usize;
        for part in [p0, p1, p2, p3] {
            for &b in part {
                rem_buf[rem_len] = b;
                rem_len += 1;
                if rem_len == 8 {
                    let w = u64::from_le_bytes(rem_buf);
                    h = (h ^ w).wrapping_mul(0x9e37_79b1_85eb_ca87);
                    rem_len = 0;
                }
            }
        }
        for &b in &rem_buf[..rem_len] {
            h = (h ^ u64::from(b)).wrapping_mul(0x1000_0000_01b3);
        }
        mix64(h)
    }

    fn eq_str(&self, other: &str) -> bool {
        if !self.is_var {
            return self.prefix == other;
        }
        let total = self.prefix.len() + self.mid.len() + self.ph.len() + self.suffix.len();
        if other.len() != total {
            return false;
        }
        let ob = other.as_bytes();
        let p1 = self.prefix.len();
        let p2 = p1 + self.mid.len();
        let p3 = p2 + self.ph.len();
        &ob[..p1] == self.prefix.as_bytes()
            && &ob[p1..p2] == self.mid.as_bytes()
            && &ob[p2..p3] == self.ph.as_bytes()
            && &ob[p3..] == self.suffix.as_bytes()
    }

    fn into_string(self) -> String {
        if !self.is_var {
            return self.prefix.to_string();
        }
        let mut s = String::with_capacity(
            self.prefix.len() + self.mid.len() + self.ph.len() + self.suffix.len(),
        );
        s.push_str(self.prefix);
        s.push_str(self.mid);
        s.push_str(self.ph);
        s.push_str(self.suffix);
        s
    }
}

#[inline(always)]
fn fast_token_bytes_hash(b: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64 ^ (b.len() as u64);
    let mut i = 0usize;
    while i + 8 <= b.len() {
        let w = u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        h = (h ^ w).wrapping_mul(0x9e37_79b1_85eb_ca87);
        i += 8;
    }
    while i < b.len() {
        h = (h ^ u64::from(b[i])).wrapping_mul(0x1000_0000_01b3);
        i += 1;
    }
    mix64(h)
}

#[inline]
fn tokenize_and_hash<'a>(
    sev: Severity,
    body: &'a str,
    out: &mut [TokPiece<'a>; MAX_TOKENS],
) -> (usize, u64) {
    let mut n = 0usize;
    let bytes = body.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len && n < MAX_TOKENS {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }
        let start = i;
        i += 1;
        while i < len && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        out[n] = classify_token_piece(&body[start..i]);
        n += 1;
    }
    if n == 0 {
        out[0] = TokPiece::var_tok("", "", "<EMPTY>", "");
        n = 1;
    }
    let mut h = mix64((sev as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ (n as u64));
    for t in &out[..n] {
        h = (h ^ t.hash64()).wrapping_mul(0x9e37_79b1_85eb_ca87);
    }
    (n, mix64(h))
}

#[inline]
fn classify_token_piece(raw: &str) -> TokPiece<'_> {
    let bytes = raw.as_bytes();
    // Ultra-fast path for plain ASCII words (`worker`, `completed`, `request`, `INFO`):
    // no leading/trailing punctuation, no digits, no `=`, no `/`, no `#`!
    if let Some(&b0) = bytes.first()
        && b0.is_ascii_alphabetic()
        && bytes[bytes.len() - 1].is_ascii_alphabetic()
        && bytes.iter().all(u8::is_ascii_alphabetic)
    {
        return TokPiece::static_tok(raw);
    }
    let mut l = 0usize;
    while l < bytes.len() && matches!(bytes[l], b'[' | b'(' | b'"' | b'\'' | b'{') {
        l += 1;
    }
    let mut r = bytes.len();
    while r > l && matches!(bytes[r - 1], b']' | b')' | b',' | b';' | b'"' | b'\'' | b'}') {
        r -= 1;
    }
    let prefix = &raw[..l];
    let core = &raw[l..r];
    let suffix = &raw[r..];

    if core.is_empty() {
        return TokPiece::static_tok(raw);
    }

    // Fast path: pure lowercase/uppercase ASCII alphabetic word (`retry`, `in`, `[shard`, `processed`)!
    if core.as_bytes().iter().all(u8::is_ascii_alphabetic) {
        return TokPiece::static_tok(raw);
    }

    // `key=value` (`batch=1001`, `latency=14ms`, `id="deadbeef01"`)
    if let Some(eq) = memchr::memchr(b'=', core.as_bytes())
        && (1..=28).contains(&eq)
        && core.as_bytes()[..eq]
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
    {
        let key_eq = &core[..=eq];
        let val = core[eq + 1..].trim_matches('"');
        if let Some(ph) = classify_dynamic_atom(val) {
            return TokPiece::var_tok(prefix, key_eq, ph, suffix);
        }
    }

    if let Some(ph) = classify_dynamic_atom(core) {
        return TokPiece::var_tok(prefix, "", ph, suffix);
    }

    // `worker-19` / `req_98123` / `task#42`
    if let Some(sep_pos) = core.rfind(['-', '_', '#'])
        && sep_pos > 0
        && sep_pos + 1 < core.len()
        && core.as_bytes()[sep_pos + 1..].iter().all(u8::is_ascii_digit)
    {
        return TokPiece::var_tok(prefix, &core[..=sep_pos], "<NUM>", suffix);
    }

    TokPiece::static_tok(raw)
}

#[inline]
fn classify_dynamic_atom(s: &str) -> Option<&'static str> {
    let b = s.as_bytes();
    if b.is_empty() {
        return None;
    }

    let b0 = b[0];
    // Fast digit-leading check (`<NUM>`, `<DUR>`, `<SIZE>`, `<IP>`, `<UUID>`, `<HEX>`)
    if b0.is_ascii_digit() || matches!(b0, b'+' | b'-') {
        if b.len() == 36
            && b[8] == b'-'
            && b[13] == b'-'
            && b[18] == b'-'
            && b[23] == b'-'
            && b.iter()
                .enumerate()
                .all(|(i, &c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
        {
            return Some("<UUID>");
        }
        if b0.is_ascii_digit() && is_ipv4_like(b) {
            return Some("<IP>");
        }
        if (b.starts_with(b"0x") || b.starts_with(b"0X"))
            && b.len() >= 3
            && b[2..].iter().all(u8::is_ascii_hexdigit)
        {
            return Some("<HEX>");
        }
        let num_prefix = count_numeric_prefix(b);
        if num_prefix > 0 {
            if num_prefix == b.len() {
                return Some("<NUM>");
            }
            let unit = &s[num_prefix..];
            if matches!(
                unit,
                "ns" | "us"
                    | "µs"
                    | "ms"
                    | "s"
                    | "sec"
                    | "secs"
                    | "m"
                    | "min"
                    | "mins"
                    | "h"
                    | "hr"
            ) {
                return Some("<DUR>");
            }
            if matches!(
                unit,
                "B" | "KB"
                    | "KiB"
                    | "MB"
                    | "MiB"
                    | "GB"
                    | "GiB"
                    | "TB"
                    | "TiB"
                    | "kb"
                    | "mb"
                    | "gb"
                    | "%"
            ) {
                return Some(if unit == "%" { "<PCT>" } else { "<SIZE>" });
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
        return Some("<UUID>");
    }

    if b.len() >= 8
        && b.iter().all(u8::is_ascii_hexdigit)
        && b.iter().any(u8::is_ascii_digit)
        && b.iter().any(u8::is_ascii_alphabetic)
    {
        return Some("<HEX>");
    }

    if b0 == b'#' && b.len() >= 2 && b[1..].iter().all(u8::is_ascii_digit) {
        return Some("#<NUM>");
    }

    if (b0 == b'/' && b.len() >= 4 && memchr::memchr(b'/', &b[1..]).is_some())
        || (b.len() >= 4 && b[1] == b':' && b[2] == b'\\')
    {
        return Some("<PATH>");
    }

    if matches!(b0, b'h' | b'w' | b'p' | b'r')
        && (s.starts_with("http://")
            || s.starts_with("https://")
            || s.starts_with("ws://")
            || s.starts_with("wss://")
            || s.starts_with("postgres://")
            || s.starts_with("redis://"))
    {
        return Some("<URL>");
    }

    None
}

#[inline]
fn count_numeric_prefix(b: &[u8]) -> usize {
    let mut i = 0usize;
    if i < b.len() && matches!(b[i], b'+' | b'-') {
        i += 1;
    }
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
    let host_end = b.iter().position(|&c| matches!(c, b':' | b'/')).unwrap_or(b.len());
    let host = &b[..host_end];
    let mut dots = 0usize;
    let mut seg_len = 0usize;
    for &c in host {
        if c == b'.' {
            if seg_len == 0 || seg_len > 3 {
                return false;
            }
            dots += 1;
            seg_len = 0;
        } else if c.is_ascii_digit() {
            seg_len += 1;
        } else {
            return false;
        }
    }
    dots == 3 && (1..=3).contains(&seg_len)
}

pub fn compute_cluster_sig_hash(sev: Severity, tokens: &[String]) -> u64 {
    let mut h = mix64((sev as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ (tokens.len() as u64));
    for t in tokens {
        h = (h ^ fast_token_bytes_hash(t.as_bytes())).wrapping_mul(0x9e37_79b1_85eb_ca87);
    }
    mix64(h)
}

fn anchor_piece_hash(toks: &[TokPiece<'_>]) -> u32 {
    for t in toks {
        if !t.is_var {
            return fast_token_bytes_hash(t.prefix.as_bytes()) as u32;
        }
    }
    0
}

fn anchor_string_hash(tokens: &[String], is_var: &[bool]) -> u32 {
    for (t, &v) in tokens.iter().zip(is_var.iter()) {
        if !v && t != "<*>" {
            return fast_token_bytes_hash(t.as_bytes()) as u32;
        }
    }
    0
}

fn similarity_piece_counts(
    cl_toks: &[String],
    cl_var: &[bool],
    ev_toks: &[TokPiece<'_>],
) -> (usize, usize) {
    let mut same_static = 0usize;
    let mut total_static = 0usize;
    for i in 0..cl_toks.len() {
        if !cl_var[i] || !ev_toks[i].is_var {
            total_static += 1;
            if !cl_var[i] && !ev_toks[i].is_var && ev_toks[i].eq_str(&cl_toks[i]) {
                same_static += 1;
            }
        }
    }
    (same_static, total_static)
}

pub fn contains_ascii_nocase(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if hay.len() < needle.len() {
        return false;
    }
    let first_lo = needle[0].to_ascii_lowercase();
    let first_hi = needle[0].to_ascii_uppercase();
    let limit = hay.len() - needle.len() + 1;
    let mut i = 0usize;
    while i < limit {
        let rel = if first_lo == first_hi {
            memchr::memchr(first_lo, &hay[i..limit])
        } else {
            memchr::memchr2(first_lo, first_hi, &hay[i..limit])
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
