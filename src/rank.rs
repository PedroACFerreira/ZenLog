//! Flight-recorder root-cause & anomaly ranking engine.
//! Distills millions of log lines into a `30–40` line Turn-1 digest prioritizing:
//! 1. The very first error/fatal transition (`first_failure`),
//! 2. Multi-line crash tracebacks & panics,
//! 3. Rare / novel templates (`count <= 3`),
//! 4. Rate cliffs & silent restart gaps, and
//! 5. Collapsed high-volume background templates with sparklines.

use crate::{
    drain::{DrainState, FirstFailureRecord, TemplateCluster},
    simd::Severity,
    sketch::TimelineCliff,
};

#[derive(Clone, Debug)]
pub struct RankedTemplate {
    pub display_id: String,
    pub sig_hash: u64,
    pub role: &'static str,
    pub score: i64,
    pub cluster: TemplateCluster,
}

#[derive(Clone, Debug)]
pub struct FlightDigest {
    pub source_label: String,
    pub bytes_scanned: u64,
    pub total_physical_lines: u64,
    pub total_events: u64,
    pub unique_templates: usize,
    pub approx_unique_messages: u64,
    pub level_counts: [u64; 6],
    pub min_ts_ms: Option<i64>,
    pub max_ts_ms: Option<i64>,
    pub volume_sparkline: String,
    pub error_sparkline: String,
    pub cache_status: &'static str,
    pub scanned_tail_bytes: Option<u64>,
    pub nul_bytes: u64,
    pub invalid_utf8: u64,
    pub truncated_stream: bool,
    pub first_failure: Option<FirstFailureRecord>,
    pub cliffs: Vec<TimelineCliff>,
    pub ranked: Vec<RankedTemplate>,
    pub omitted_templates: usize,
    pub omitted_events: u64,
}

pub fn build_flight_digest(
    source_label: String,
    bytes_scanned: u64,
    state: &DrainState,
    budget_lines: usize,
    cache_status: &'static str,
    scanned_tail_bytes: Option<u64>,
) -> FlightDigest {
    let budget_lines = budget_lines.max(12);
    let cliffs = state.timeline.detect_cliffs();
    let first_fail_ts = state.first_failure.as_ref().and_then(|f| f.ts_ms);

    let mut scored: Vec<(i64, &'static str, &TemplateCluster)> =
        Vec::with_capacity(state.clusters.len());
    for cl in &state.clusters {
        let (score, role) = score_cluster(cl, first_fail_ts, &cliffs);
        scored.push((score, role, cl));
    }

    scored.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.2.severity.cmp(&a.2.severity))
            .then_with(|| a.2.first_line.cmp(&b.2.first_line))
    });

    // Reserve header (~6 lines) + first_failure (~4 lines) + cliffs (~2 lines)
    let mut remaining = budget_lines.saturating_sub(8);
    if state.first_failure.is_some() {
        remaining = remaining.saturating_sub(4);
    }
    remaining = remaining.saturating_sub(cliffs.len().min(3));

    let max_templates = remaining.max(6);
    let mut ranked = Vec::with_capacity(scored.len().min(max_templates));
    let mut omitted_templates = 0usize;
    let mut omitted_events = state.overflow_events;

    for (idx, (score, role, cl)) in scored.into_iter().enumerate() {
        if ranked.len() < max_templates {
            ranked.push(RankedTemplate {
                display_id: format!("T{}", idx + 1),
                sig_hash: cl.sig_hash,
                role,
                score,
                cluster: cl.clone(),
            });
        } else {
            omitted_templates += 1;
            omitted_events += cl.count;
        }
    }

    let physical_lines = state.raw_lf_count.max(state.total_lines_in_events);
    let (min_ts_ms, max_ts_ms) = if state.timeline.seeded {
        (Some(state.timeline.min_ts_ms), Some(state.timeline.max_ts_ms))
    } else {
        (None, None)
    };

    FlightDigest {
        source_label,
        bytes_scanned,
        total_physical_lines: physical_lines,
        total_events: state.total_events,
        unique_templates: state.clusters.len(),
        approx_unique_messages: state.unique_raw_hll.estimate(),
        level_counts: state.level_counts,
        min_ts_ms,
        max_ts_ms,
        volume_sparkline: state.timeline.sparkline_16(),
        error_sparkline: state.timeline.error_sparkline_16(),
        cache_status,
        scanned_tail_bytes,
        nul_bytes: state.hazards.nul_count,
        invalid_utf8: state.hazards.invalid_utf8_count,
        truncated_stream: state.truncated_stream,
        first_failure: state.first_failure.clone(),
        cliffs,
        ranked,
        omitted_templates,
        omitted_events,
    }
}

fn score_cluster(
    cl: &TemplateCluster,
    first_fail_ts: Option<i64>,
    cliffs: &[TimelineCliff],
) -> (i64, &'static str) {
    let mut score: i64 = match cl.severity {
        Severity::Fatal => 10_000,
        Severity::Error => 7_500,
        Severity::Warn => 3_500,
        Severity::Info | Severity::Unknown => 800,
        Severity::Debug => 200,
    };

    let mut role = match cl.severity {
        Severity::Fatal => "fatal",
        Severity::Error => "error",
        Severity::Warn => "warn",
        _ => "background",
    };

    // Multi-line stack traces & panics carry prime root-cause signal.
    if cl.is_multiline {
        score += 3_200;
        if cl.severity >= Severity::Error {
            role = "stacktrace";
        }
    }

    // Rare / novel templates (`count <= 3`): a single novel ERROR/WARN beats 48,000 retry heartbeats!
    if cl.count <= 3 {
        if cl.severity >= Severity::Error {
            score += 2_600;
            if role != "stacktrace" {
                role = "novel_error";
            }
        } else if cl.severity == Severity::Warn {
            score += 2_200;
            role = "rare_anomaly";
        } else {
            score += 900;
            role = "rare_state";
        }
    } else if cl.count >= 100 && cl.severity <= Severity::Warn {
        // High-volume repetitive noise still appears in collapsed table, below root-cause anomalies.
        score += (cl.count.ilog10() as i64) * 120;
        role = if cl.severity == Severity::Warn { "retry_storm" } else { "heartbeat" };
    }

    // Boost templates occurring within +/- 10s of `first_failure` or any rate/gap cliff!
    if let Some(ts) = cl.first_ts_ms {
        if let Some(ff_ts) = first_fail_ts
            && (ts - ff_ts).abs() <= 10_000
        {
            score += 1_500;
        }
        if cliffs.iter().any(|c| (ts - c.at_ts_ms).abs() <= 15_000) {
            score += 1_000;
        }
    }

    (score, role)
}
