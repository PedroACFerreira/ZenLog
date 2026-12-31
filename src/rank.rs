//! Flight-recorder root-cause & anomaly ranking engine.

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
    pub skipped_files: u64,
    pub unreadable_files: u64,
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
    let cliffs = state.timeline.detect_cliffs();
    let first_fail_ts = state.first_failure.as_ref().and_then(|f| f.ts_ms);
    let mut scored: Vec<_> = state
        .clusters
        .iter()
        .map(|cl| {
            let (s, r) = score_cluster(cl, first_fail_ts, &cliffs);
            (s, r, cl)
        })
        .collect();
    scored.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.2.severity.cmp(&a.2.severity))
            .then_with(|| a.2.first_line.cmp(&b.2.first_line))
    });

    let reserve = 8 + if state.first_failure.is_some() { 4 } else { 0 } + cliffs.len().min(3);
    let max_templates = budget_lines.max(12).saturating_sub(reserve).max(6);
    let mut ranked = Vec::with_capacity(scored.len().min(max_templates));
    let (mut omitted_templates, mut omitted_events) = (0usize, state.overflow_events);
    for (idx, (score, role, cl)) in scored.into_iter().enumerate() {
        if ranked.len() < max_templates {
            let display_id = format!("T{}", idx + 1);
            ranked.push(RankedTemplate {
                display_id,
                sig_hash: cl.sig_hash,
                role,
                score,
                cluster: cl.clone(),
            });
        } else {
            (omitted_templates, omitted_events) =
                (omitted_templates + 1, omitted_events + cl.count);
        }
    }
    let (min_ts_ms, max_ts_ms) = if state.timeline.seeded {
        (Some(state.timeline.min_ts_ms), Some(state.timeline.max_ts_ms))
    } else {
        (None, None)
    };
    FlightDigest {
        source_label,
        bytes_scanned,
        total_physical_lines: state.physical_lines(),
        total_events: state.total_events,
        unique_templates: state.clusters.len(),
        approx_unique_messages: state
            .unique_raw_hll
            .estimate_capped(state.total_events)
            .max((state.clusters.len() as u64).min(state.total_events)),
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
        skipped_files: state.skipped_files,
        unreadable_files: state.unreadable_files,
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
    let (mut score, mut role) = match cl.severity {
        Severity::Fatal => (10_000, "fatal"),
        Severity::Error => (7_500, "error"),
        Severity::Warn => (3_500, "warn"),
        Severity::Info | Severity::Unknown => (800, "background"),
        Severity::Debug => (200, "background"),
    };
    if cl.is_multiline {
        score += 3_200;
        if cl.severity >= Severity::Error {
            role = "stacktrace";
        }
    }
    if cl.count <= 3 {
        let (ds, r) = if cl.severity >= Severity::Error {
            (2_600, if role == "stacktrace" { "stacktrace" } else { "novel_error" })
        } else if cl.severity == Severity::Warn {
            (2_200, "rare_anomaly")
        } else {
            (900, "rare_state")
        };
        (score, role) = (score + ds, r);
    } else if cl.count >= 100 && cl.severity <= Severity::Warn {
        score += (cl.count.ilog10() as i64) * 120;
        role = if cl.severity == Severity::Warn { "retry_storm" } else { "heartbeat" };
    }
    if let Some(ts) = cl.first_ts_ms {
        score += if first_fail_ts.is_some_and(|ff| ts.abs_diff(ff) <= 10_000) { 1_500 } else { 0 };
        score += if cliffs.iter().any(|c| ts.abs_diff(c.at_ts_ms) <= 15_000) { 1_000 } else { 0 };
    }
    (score, role)
}
