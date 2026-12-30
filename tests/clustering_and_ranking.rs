use zenlog::{
    drain::DrainState,
    rank::build_flight_digest,
    simd::Severity,
    stream::{ScanFilter, scan_reader_streaming},
};

#[test]
fn masks_dynamic_tokens_and_ranks_root_cause_above_retry_storm() {
    let mut raw = Vec::with_capacity(512 * 1024);
    for i in 0..5_000u32 {
        let line = format!(
            "2026-12-29T10:{:02}:{:02}.100Z WARN [shard {}] retry in {}.{}s host=10.24.{}.{}:8080 req=550e8400-e29b-41d4-a716-44665544{:04x}\n",
            (i / 60) % 60,
            i % 60,
            i % 32,
            1 + (i % 4),
            i % 9,
            (i >> 8) & 0xff,
            i & 0xff,
            i & 0xffff,
        );
        raw.extend_from_slice(line.as_bytes());
    }
    // Single novel root-cause error + traceback at line 5,001
    raw.extend_from_slice(
        b"2026-12-29T11:24:00.005Z ERROR [db] connection pool exhausted after 5000ms url=postgres://db.internal/prod path=/var/lib/pg/data\n  at pool::checkout (src/db.rs:142)\n  at handler::serve (src/http.rs:88)\n",
    );
    // Single rare fatal exit
    raw.extend_from_slice(
        b"2026-12-29T11:24:01.900Z FATAL worker-99 exiting with code #137 mem=4096MiB ptr=0x7ffd91a0b2c0\n",
    );

    let mut cur = std::io::Cursor::new(&raw);
    let (st, _) = scan_reader_streaming(&mut cur, 0, &ScanFilter::default());

    assert_eq!(st.total_events, 5_002);
    assert_eq!(st.clusters.len(), 3, "5,000 retry lines must collapse into 1 Drain cluster");

    let digest = build_flight_digest("storm.log".into(), raw.len() as u64, &st, 36, "mem", None);
    let ff = digest.first_failure.as_ref().expect("first failure captured");
    assert_eq!(ff.line_no, 5_001);
    assert_eq!(ff.preceding_healthy_events, 5_000);
    assert_eq!(ff.severity, Severity::Error);
    assert!(ff.full_text.as_deref().unwrap_or("").contains("pool::checkout"));

    // Top 2 ranked templates MUST be the FATAL and the novel ERROR stacktrace, ABOVE the 5,000x WARN storm!
    assert!(digest.ranked[0].cluster.severity >= Severity::Error);
    assert!(digest.ranked[1].cluster.severity >= Severity::Error);
    assert_eq!(digest.ranked[2].cluster.count, 5_000);
    let storm_tpl = digest.ranked[2].cluster.template_string();
    assert!(storm_tpl.contains("[shard <NUM>]"), "got: {storm_tpl}");
    assert!(storm_tpl.contains("<DUR>"), "got: {storm_tpl}");
    assert!(storm_tpl.contains("host=<IP>"), "got: {storm_tpl}");
    assert!(storm_tpl.contains("req=<UUID>"), "got: {storm_tpl}");
}

#[test]
fn drain_merges_similar_templates_with_wildcard_token() {
    let lines = b"\
2026-12-29T12:00:01Z INFO payment gateway stripe settled invoice inv_101
2026-12-29T12:00:02Z INFO payment gateway adyen settled invoice inv_102
2026-12-29T12:00:03Z INFO payment gateway paypal settled invoice inv_103
";
    let mut cur = std::io::Cursor::new(&lines[..]);
    let (st, _) = scan_reader_streaming(&mut cur, 0, &ScanFilter::default());
    assert_eq!(st.clusters.len(), 1);
    assert_eq!(st.clusters[0].count, 3);
    assert_eq!(st.clusters[0].template_string(), "payment gateway <*> settled invoice inv_<NUM>");
    let _ = DrainState::new();
}
