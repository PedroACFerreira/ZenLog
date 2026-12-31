use std::fs;

use zenlog::{
    around_diff::{
        AroundEntry, diff_drain_states, emit_raw_template_matches, extract_around_slice,
    },
    rank::build_flight_digest,
    stream::{ScanFilter, scan_target_path},
    sys::TestScratchDir,
};

#[test]
fn around_collapses_background_noise_and_focuses_crash() {
    let scratch = TestScratchDir::new("around");
    let log_path = scratch.path().join("app.log");
    let mut content = String::new();
    for i in 1..=30 {
        content.push_str(&format!("2026-12-29T10:00:{:02}Z INFO background tick {i}\n", i % 60));
    }
    content.push_str(
        "2026-12-29T10:01:00Z ERROR database deadlock tx=991\n  at tx::commit (db.rs:45)\n",
    );
    for i in 32..=50 {
        content.push_str(&format!("2026-12-29T10:02:{:02}Z INFO background tick {i}\n", i % 60));
    }
    fs::write(&log_path, content.as_bytes()).unwrap();

    let slice = extract_around_slice(&log_path, "L31", 15, false).unwrap();
    assert_eq!(slice.target_line, 31);
    assert!(slice.entries.iter().any(|e| matches!(e, AroundEntry::Collapsed { .. })));
    assert!(slice.entries.iter().any(|e| matches!(
        e,
        AroundEntry::Event { line_no: 31, is_focus: true, full_text: Some(_), .. }
    )));

    // Also test `zlog raw T1`
    let scanned = scan_target_path(&log_path, &ScanFilter::default()).unwrap();
    let digest = build_flight_digest(
        "app.log".into(),
        scanned.bytes_total,
        &scanned.state,
        36,
        "none",
        None,
    );
    let mut raw_out = Vec::new();
    let hits = emit_raw_template_matches(
        &digest,
        "T1",
        &log_path,
        &ScanFilter::default(),
        5,
        &mut raw_out,
    )
    .unwrap();
    assert!(hits >= 1);
    let raw_s = String::from_utf8(raw_out).unwrap();
    assert!(raw_s.contains("database deadlock"));
}

#[test]
fn diff_surfaces_new_failures_spikes_and_missing_milestones() {
    let scratch = TestScratchDir::new("diff");
    let good_p = scratch.path().join("good.log");
    let bad_p = scratch.path().join("bad.log");

    let mut good = String::new();
    for i in 0..50 {
        good.push_str(&format!("2026-12-29T10:00:{:02}Z INFO processed item={i}\n", i % 60));
    }
    good.push_str("2026-12-29T10:01:00Z WARN transient retry count=1\n");
    good.push_str("2026-12-29T10:02:00Z INFO backup completed cleanly\n");

    let mut bad = String::new();
    for i in 0..50 {
        bad.push_str(&format!("2026-12-29T10:00:{:02}Z INFO processed item={i}\n", i % 60));
    }
    for i in 0..25 {
        bad.push_str(&format!("2026-12-29T10:01:{:02}Z WARN transient retry count={i}\n", i % 60));
    }
    bad.push_str("2026-12-29T10:01:55Z FATAL s3 upload credentials expired\n");

    fs::write(&good_p, good.as_bytes()).unwrap();
    fs::write(&bad_p, bad.as_bytes()).unwrap();

    let gs = scan_target_path(&good_p, &ScanFilter::default()).unwrap();
    let bs = scan_target_path(&bad_p, &ScanFilter::default()).unwrap();
    let rep = diff_drain_states("good".into(), &gs.state, "bad".into(), &bs.state, 20);

    assert!(
        rep.items
            .iter()
            .any(|i| i.kind == "new_failure" && i.template.contains("credentials expired"))
    );
    assert!(rep.items.iter().any(|i| i.kind == "volume_spike" && i.bad_count == 25));
    assert!(
        rep.items
            .iter()
            .any(|i| i.kind == "missing_milestone" && i.template.contains("backup completed"))
    );
}
