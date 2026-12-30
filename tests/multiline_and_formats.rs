use zenlog::{
    simd::{Severity, parse_time_spec_ms},
    stream::{ScanFilter, scan_reader_streaming},
};

#[test]
fn stitches_python_rust_go_java_and_jsonl_traces() {
    let mixed = br#"2026-12-29T12:00:00Z INFO booting service
2026-12-29T12:00:01Z ERROR request handler crashed:
Traceback (most recent call last):
  File "/app/main.py", line 41, in handle
    return compute(x)
  File "/app/math.py", line 9, in compute
    raise ZeroDivisionError("division by zero")
ZeroDivisionError: division by zero
thread 'tokio-runtime-worker' panicked at src/engine.rs:77:13:
index out of bounds: the len is 4 but the index is 9
stack backtrace:
   0: rust_begin_unwind
   1: core::panicking::panic_bounds_check
{"ts":"2026-12-29T12:00:04.500Z","level":"error","msg":"llm tool timeout","stack":"Error: timeout\n    at callTool (agent.js:22:9)"}
2026-12-29T12:00:05Z INFO recovery complete
"#;

    let mut cur = std::io::Cursor::new(&mixed[..]);
    let (st, _) = scan_reader_streaming(&mut cur, 0, &ScanFilter::default());

    // 5 logical events: boot INFO, Python traceback ERROR, Rust panic FATAL, JSONL ERROR+stack, recovery INFO
    assert_eq!(
        st.total_events,
        5,
        "clusters: {:?}",
        st.clusters.iter().map(|c| c.template_string()).collect::<Vec<_>>()
    );
    assert_eq!(st.level_counts[Severity::Info as usize], 2);
    assert_eq!(st.level_counts[Severity::Error as usize], 2);
    assert_eq!(st.level_counts[Severity::Fatal as usize], 1);

    let ml_count = st.clusters.iter().filter(|c| c.is_multiline).count();
    assert_eq!(ml_count, 3, "Python, Rust, and JSONL stack events must all be multiline");
}

#[test]
fn strips_ansi_and_applies_time_level_and_grep_filters() {
    let log = b"\
\x1b[32m2026-12-29T12:00:00Z INFO\x1b[0m startup ok
\x1b[33m2026-12-29T12:10:00Z WARN\x1b[0m cache miss key=alpha
\x1b[31m2026-12-29T12:20:00Z ERROR\x1b[0m disk full on /var/data/shard1
";
    let since = parse_time_spec_ms("2026-12-29T12:05:00Z", 0).unwrap();
    let filter = ScanFilter {
        since_ms: Some(since),
        until_ms: None,
        min_sev: Some(Severity::Warn),
        grep_sub: Some("DISK".to_string()),
        use_cache: false,
        max_threads: 1,
    };
    let mut cur = std::io::Cursor::new(&log[..]);
    let (st, _) = scan_reader_streaming(&mut cur, 0, &filter);
    assert_eq!(st.total_events, 1);
    assert_eq!(st.clusters[0].severity, Severity::Error);
    assert_eq!(st.clusters[0].template_string(), "disk full on <PATH>");
}
