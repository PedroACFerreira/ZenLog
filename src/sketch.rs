//! Zero-allocation streaming sketches: HyperLogLog (`p = 10`), 16-slot sparklines,
//! and adaptive 64-bucket rate/anomaly timeline histograms.

use crate::auth::mix64;

const HLL_BITS: u32 = 10;
const HLL_M: usize = 1 << HLL_BITS; // 1024 registers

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
        let w = (h << HLL_BITS) | (1u64 << (HLL_BITS - 1));
        let rho = (w.leading_zeros() + 1) as u8;
        if rho > self.regs[idx] {
            self.regs[idx] = rho;
        }
    }

    #[inline]
    pub fn merge(&mut self, other: &Self) {
        for (a, &b) in self.regs.iter_mut().zip(other.regs.iter()) {
            if b > *a {
                *a = b;
            }
        }
    }

    pub fn estimate(&self) -> u64 {
        let mut sum = 0.0f64;
        let mut zeros = 0usize;
        for &r in &self.regs {
            if r == 0 {
                zeros += 1;
            }
            sum += f64::from_bits((1023u64 - u64::from(r)) << 52);
        }
        let m = HLL_M as f64;
        let alpha = 0.7213 / (1.0 + 1.079 / m);
        let raw = alpha * m * m / sum;
        if raw <= 2.5 * m && zeros > 0 {
            (m * (m / (zeros as f64)).ln()).round() as u64
        } else {
            raw.round() as u64
        }
    }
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
            self.seeded = true;
            self.min_ts_ms = ts_ms;
            self.max_ts_ms = ts_ms;
            self.bucket_ms = 1_024;
            self.events[0] = 1;
            if is_error {
                self.errors[0] = 1;
            }
            return;
        }
        if ts_ms < self.min_ts_ms {
            self.rebase(ts_ms, self.max_ts_ms.max(ts_ms));
        } else if ts_ms >= self.min_ts_ms.saturating_add(self.bucket_ms.saturating_mul(64)) {
            self.rebase(self.min_ts_ms, ts_ms);
        }
        if ts_ms > self.max_ts_ms {
            self.max_ts_ms = ts_ms;
        }
        let delta = (ts_ms - self.min_ts_ms).max(0) as u64;
        let b_u = self.bucket_ms.max(1) as u64;
        let idx = if b_u.is_power_of_two() {
            (delta >> b_u.trailing_zeros()).min(63) as usize
        } else {
            (delta / b_u).min(63) as usize
        };
        self.events[idx] += 1;
        if is_error {
            self.errors[idx] += 1;
        }
    }

    fn rebase(&mut self, new_min: i64, new_max: i64) {
        let span = new_max.saturating_sub(new_min).max(1);
        let raw_bucket = ((span + 63) / 64).max(self.bucket_ms).max(1) as u64;
        let new_bucket = (raw_bucket.checked_next_power_of_two().unwrap_or(1 << 62)) as i64;
        let mut next_ev = [0u64; 64];
        let mut next_er = [0u64; 64];
        for i in 0..64 {
            if self.events[i] == 0 && self.errors[i] == 0 {
                continue;
            }
            let mid = self
                .min_ts_ms
                .saturating_add((i as i64).saturating_mul(self.bucket_ms))
                .saturating_add(self.bucket_ms / 2);
            let dst = (((mid - new_min) / new_bucket).clamp(0, 63)) as usize;
            next_ev[dst] += self.events[i];
            next_er[dst] += self.errors[i];
        }
        self.min_ts_ms = new_min;
        self.max_ts_ms = self.max_ts_ms.max(new_max);
        self.bucket_ms = new_bucket;
        self.events = next_ev;
        self.errors = next_er;
    }

    pub fn merge(&mut self, other: &Self) {
        if !other.seeded {
            return;
        }
        if !self.seeded {
            *self = other.clone();
            return;
        }
        let true_max = self.max_ts_ms.max(other.max_ts_ms);
        let new_min = self.min_ts_ms.min(other.min_ts_ms);
        let new_max = true_max
            .max(self.min_ts_ms.saturating_add(self.bucket_ms * 64))
            .max(other.min_ts_ms.saturating_add(other.bucket_ms * 64));
        self.rebase(new_min, new_max);
        self.max_ts_ms = true_max;
        for i in 0..64 {
            if other.events[i] == 0 && other.errors[i] == 0 {
                continue;
            }
            let mid = other
                .min_ts_ms
                .saturating_add((i as i64).saturating_mul(other.bucket_ms))
                .saturating_add(other.bucket_ms / 2);
            let dst = (((mid - self.min_ts_ms) / self.bucket_ms).clamp(0, 63)) as usize;
            self.events[dst] += other.events[i];
            self.errors[dst] += other.errors[i];
        }
    }

    pub fn sparkline_16(&self) -> String {
        if !self.seeded {
            return String::new();
        }
        let last_used = self.events.iter().rposition(|&c| c > 0).unwrap_or(0) + 1;
        let mut folded = [0u64; 16];
        for (i, &ev_count) in self.events.iter().enumerate().take(last_used) {
            let slot = (i * 16 / last_used.max(1)).min(15);
            folded[slot] += ev_count;
        }
        render_sparkline(&folded)
    }

    pub fn error_sparkline_16(&self) -> String {
        if !self.seeded {
            return String::new();
        }
        let last_used = self.events.iter().rposition(|&c| c > 0).unwrap_or(0) + 1;
        let mut folded = [0u64; 16];
        for (i, &err_count) in self.errors.iter().enumerate().take(last_used) {
            let slot = (i * 16 / last_used.max(1)).min(15);
            folded[slot] += err_count;
        }
        render_sparkline(&folded)
    }

    /// Detects error-burst cliffs, silence/restart gaps, and sudden throughput drops.
    pub fn detect_cliffs(&self) -> Vec<TimelineCliff> {
        let mut cliffs = Vec::new();
        if !self.seeded {
            return cliffs;
        }
        let last_used = match self.events.iter().rposition(|&c| c > 0) {
            Some(i) if i >= 2 => i,
            _ => return cliffs,
        };

        // 1. Error-burst cliff: bucket where errors spike >= 5x over preceding baseline.
        let mut prior_err_sum = 0u64;
        for i in 0..=last_used {
            let e = self.errors[i];
            let baseline = if i == 0 { 0 } else { prior_err_sum / (i as u64) };
            if e >= 10 && (baseline == 0 || e >= baseline.saturating_mul(5)) {
                let ts = self.min_ts_ms + (i as i64) * self.bucket_ms;
                cliffs.push(TimelineCliff {
                    kind: "error_burst",
                    at_ts_ms: ts,
                    detail: format!(
                        "error burst spiked to {e} errors/{}ms window (baseline ~{baseline})",
                        self.bucket_ms
                    ),
                });
                break;
            }
            prior_err_sum += e;
        }

        // 2. Silence / restart gap: >= 2 consecutive zero-event interior buckets after steady traffic.
        let mut i = 1usize;
        while i < last_used {
            if self.events[i] == 0 && self.events[i - 1] >= 5 {
                let start = i;
                while i < last_used && self.events[i] == 0 {
                    i += 1;
                }
                let gap_buckets = i - start;
                let gap_ms = (gap_buckets as i64) * self.bucket_ms;
                if gap_buckets >= 2 && gap_ms >= 5_000 && i <= last_used && self.events[i] > 0 {
                    let ts = self.min_ts_ms + (start as i64) * self.bucket_ms;
                    cliffs.push(TimelineCliff {
                        kind: "silence_gap",
                        at_ts_ms: ts,
                        detail: format!(
                            "silent stall / restart gap of {:.1}s before activity resumed",
                            gap_ms as f64 / 1000.0
                        ),
                    });
                    break;
                }
            } else {
                i += 1;
            }
        }

        // 3. Throughput collapse: steady volume drops >= 5x in interior buckets without hitting zero.
        for k in 2..last_used {
            let prev_avg = (self.events[k - 2] + self.events[k - 1]) / 2;
            let cur = self.events[k];
            if prev_avg >= 50 && cur > 0 && cur * 5 <= prev_avg {
                let ts = self.min_ts_ms + (k as i64) * self.bucket_ms;
                cliffs.push(TimelineCliff {
                    kind: "throughput_drop",
                    at_ts_ms: ts,
                    detail: format!(
                        "throughput dropped {:.1}x ({prev_avg} -> {cur} events/{}ms)",
                        prev_avg as f64 / cur as f64,
                        self.bucket_ms
                    ),
                });
                break;
            }
        }
        cliffs
    }
}
