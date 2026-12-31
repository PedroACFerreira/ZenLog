//! Zero-allocation streaming sketches: HyperLogLog (`p = 10`), 16-slot sparklines,
//! and adaptive 64-bucket rate/anomaly timeline histograms.

use crate::auth::mix64;

const HLL_BITS: u32 = 10;
const HLL_M: usize = 1 << HLL_BITS;

/// Compact `1 KiB` HyperLogLog (`p = 10`, ~2.2% standard error) mergeable across `pread` workers.
#[derive(Clone)]
pub struct Hll10 {
    pub regs: [u8; HLL_M],
}

impl Default for Hll10 {
    fn default() -> Self {
        Self { regs: [0u8; HLL_M] }
    }
}

impl Hll10 {
    #[inline]
    pub fn insert_hash(&mut self, hash: u64) {
        let h = mix64(hash);
        let idx = (h >> (64 - HLL_BITS)) as usize;
        let rho = (((h << HLL_BITS) | (1u64 << (HLL_BITS - 1))).leading_zeros() + 1) as u8;
        self.regs[idx] = self.regs[idx].max(rho);
    }

    #[inline]
    pub fn merge(&mut self, other: &Self) {
        for (a, &b) in self.regs.iter_mut().zip(other.regs.iter()) {
            *a = (*a).max(b);
        }
    }

    pub fn estimate(&self) -> u64 {
        let (mut sum, mut zeros) = (0.0f64, 0usize);
        for &r in &self.regs {
            zeros += usize::from(r == 0);
            sum += f64::from_bits((1023u64 - u64::from(r)) << 52);
        }
        let m = HLL_M as f64;
        let raw = (0.7213 / (1.0 + 1.079 / m)) * m * m / sum;
        if raw <= 2.5 * m && zeros > 0 {
            (m * (m / (zeros as f64)).ln()).round() as u64
        } else {
            raw.round() as u64
        }
    }

    #[inline]
    pub fn estimate_capped(&self, max: u64) -> u64 {
        self.estimate().min(max)
    }
}

#[inline]
pub(crate) fn bucket_index(ts_ms: i64, min_ms: i64, span_ms: i64, max_idx: usize) -> usize {
    let delta = if ts_ms <= min_ms { 0 } else { ts_ms.abs_diff(min_ms) };
    let span_u = span_ms.max(1) as u64;
    let idx =
        if span_u.is_power_of_two() { delta >> span_u.trailing_zeros() } else { delta / span_u };
    idx.min(max_idx as u64) as usize
}

#[inline]
pub(crate) fn rescaled_pow2_span(min_ms: i64, max_ms: i64, cur_span_ms: i64, slots: u64) -> i64 {
    let diff = if max_ms <= min_ms { 0 } else { max_ms.abs_diff(min_ms) };
    let raw = diff.div_ceil(slots).max(cur_span_ms.max(1) as u64);
    (raw.checked_next_power_of_two().unwrap_or(1 << 62)) as i64
}

const SPARK_CHARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

pub fn render_sparkline(counts: &[u64]) -> String {
    let max_v = counts.iter().copied().max().unwrap_or(0);
    if max_v == 0 {
        return "·".repeat(counts.len());
    }
    let mut out = String::with_capacity(counts.len() * 3);
    for &v in counts {
        if v == 0 {
            out.push('·');
        } else {
            let idx = (((v as u128 * 7) + (max_v as u128 / 2)) / (max_v as u128)).min(7) as usize;
            out.push(SPARK_CHARS[idx]);
        }
    }
    out
}

/// 64-bucket adaptive timeline histogram tracking event throughput, error rate, and gaps.
#[derive(Clone, Debug)]
pub struct TimeHistogram {
    pub min_ts_ms: i64,
    pub max_ts_ms: i64,
    pub events: [u64; 64],
    pub errors: [u64; 64],
    pub bucket_ms: i64,
    pub seeded: bool,
}

impl Default for TimeHistogram {
    fn default() -> Self {
        Self {
            min_ts_ms: i64::MAX,
            max_ts_ms: i64::MIN,
            events: [0; 64],
            errors: [0; 64],
            bucket_ms: 1_000,
            seeded: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimelineCliff {
    pub kind: &'static str,
    pub at_ts_ms: i64,
    pub detail: String,
}

impl TimeHistogram {
    pub fn record(&mut self, ts_ms: i64, is_error: bool) {
        if !self.seeded {
            (self.seeded, self.min_ts_ms, self.max_ts_ms, self.bucket_ms) =
                (true, ts_ms, ts_ms, 1_024);
            (self.events[0], self.errors[0]) = (1, u64::from(is_error));
            return;
        }
        if ts_ms < self.min_ts_ms {
            self.rebase(ts_ms, self.max_ts_ms.max(ts_ms));
        } else if ts_ms >= self.min_ts_ms.saturating_add(self.bucket_ms.saturating_mul(64)) {
            self.rebase(self.min_ts_ms, ts_ms);
        }
        self.max_ts_ms = self.max_ts_ms.max(ts_ms);
        let idx = bucket_index(ts_ms, self.min_ts_ms, self.bucket_ms, 63);
        self.events[idx] += 1;
        self.errors[idx] += u64::from(is_error);
    }

    fn absorb_buckets(&mut self, src_min: i64, src_b: i64, src_ev: &[u64; 64], src_er: &[u64; 64]) {
        for i in 0..64 {
            if src_ev[i] != 0 || src_er[i] != 0 {
                let mid = src_min
                    .saturating_add((i as i64).saturating_mul(src_b))
                    .saturating_add(src_b / 2);
                let dst = bucket_index(mid, self.min_ts_ms, self.bucket_ms, 63);
                self.events[dst] += src_ev[i];
                self.errors[dst] += src_er[i];
            }
        }
    }

    fn rebase(&mut self, new_min: i64, new_max: i64) {
        let new_b = rescaled_pow2_span(new_min, new_max, self.bucket_ms, 64);
        let (old_min, old_b, old_ev, old_er) =
            (self.min_ts_ms, self.bucket_ms, self.events, self.errors);
        (self.min_ts_ms, self.max_ts_ms, self.bucket_ms) =
            (new_min, self.max_ts_ms.max(new_max), new_b);
        (self.events, self.errors) = ([0; 64], [0; 64]);
        self.absorb_buckets(old_min, old_b, &old_ev, &old_er);
    }

    pub fn merge(&mut self, other: &Self) {
        if !other.seeded {
            return;
        }
        if !self.seeded {
            *self = other.clone();
            return;
        }
        let (true_max, new_min) =
            (self.max_ts_ms.max(other.max_ts_ms), self.min_ts_ms.min(other.min_ts_ms));
        let new_max = true_max
            .max(self.min_ts_ms.saturating_add(self.bucket_ms.saturating_mul(64)))
            .max(other.min_ts_ms.saturating_add(other.bucket_ms.saturating_mul(64)));
        self.rebase(new_min, new_max);
        self.max_ts_ms = true_max;
        self.absorb_buckets(other.min_ts_ms, other.bucket_ms, &other.events, &other.errors);
    }

    fn fold_sparkline_16(&self, src: &[u64; 64]) -> String {
        if !self.seeded {
            return String::new();
        }
        let last_used = self.events.iter().rposition(|&c| c > 0).unwrap_or(0) + 1;
        let mut folded = [0u64; 16];
        for (i, &v) in src.iter().enumerate().take(last_used) {
            folded[(i * 16 / last_used.max(1)).min(15)] += v;
        }
        render_sparkline(&folded)
    }

    pub fn sparkline_16(&self) -> String {
        self.fold_sparkline_16(&self.events)
    }

    pub fn error_sparkline_16(&self) -> String {
        self.fold_sparkline_16(&self.errors)
    }

    /// Detects error-burst cliffs, silence/restart gaps, and sudden throughput drops.
    pub fn detect_cliffs(&self) -> Vec<TimelineCliff> {
        let mut cliffs = Vec::new();
        let last_opt = self.seeded.then(|| self.events.iter().rposition(|&c| c > 0)).flatten();
        let Some(last_used) = last_opt.filter(|&i| i >= 2) else { return cliffs };
        let b_ms = self.bucket_ms;
        let mut push = |kind, idx: usize, detail| {
            cliffs.push(TimelineCliff {
                kind,
                at_ts_ms: self.min_ts_ms.saturating_add((idx as i64).saturating_mul(b_ms)),
                detail,
            });
        };

        let mut prior_err_sum = 0u64;
        for (i, &e) in self.errors[..=last_used].iter().enumerate() {
            let base = if i == 0 { 0 } else { prior_err_sum / (i as u64) };
            if e >= 10 && (base == 0 || e >= base.saturating_mul(5)) {
                push(
                    "error_burst",
                    i,
                    format!("error burst spiked to {e} errors/{b_ms}ms window (baseline ~{base})"),
                );
                break;
            }
            prior_err_sum += e;
        }

        let mut i = 1usize;
        while i < last_used {
            if self.events[i] == 0 && self.events[i - 1] >= 5 {
                let start = i;
                while i < last_used && self.events[i] == 0 {
                    i += 1;
                }
                let (gap_b, gap_ms) = (i - start, ((i - start) as i64).saturating_mul(b_ms));
                if gap_b >= 2 && gap_ms >= 5_000 && i <= last_used && self.events[i] > 0 {
                    let s = gap_ms as f64 / 1000.0;
                    push(
                        "silence_gap",
                        start,
                        format!("silent stall / restart gap of {s:.1}s before activity resumed"),
                    );
                    break;
                }
            } else {
                i += 1;
            }
        }

        for k in 2..last_used {
            let (prev_avg, cur) = ((self.events[k - 2] + self.events[k - 1]) / 2, self.events[k]);
            if prev_avg >= 50 && cur > 0 && cur * 5 <= prev_avg {
                let dx = prev_avg as f64 / cur as f64;
                push(
                    "throughput_drop",
                    k,
                    format!("throughput dropped {dx:.1}x ({prev_avg} -> {cur} events/{b_ms}ms)"),
                );
                break;
            }
        }
        cliffs
    }
}
