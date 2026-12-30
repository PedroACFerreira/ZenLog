use std::{fs, io::Write};

use flate2::{Compression, write::GzEncoder};
use zenlog::{
    stream::{HandoffNotice, ScanFilter, scan_target_path},
    sys::TestScratchDir,
};

#[test]
fn streams_multi_member_gzip_and_recovers_truncated_gzip() {
    let scratch = TestScratchDir::new("gz");
    let gz_path = scratch.path().join("service.log.gz");

    let mut combined_gz = Vec::new();
    for member in 0..2 {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        for i in 0..100 {
            writeln!(enc, "2026-12-29T12:0{member}:{:02}Z INFO member={member} seq={i}", i % 60)
                .unwrap();
        }
        if member == 1 {
            writeln!(enc, "2026-12-29T12:09:59Z ERROR gzip member failure code=503").unwrap();
        }
        combined_gz.extend_from_slice(&enc.finish().unwrap());
    }
    fs::write(&gz_path, &combined_gz).unwrap();

    let out = scan_target_path(&gz_path, &ScanFilter::default()).unwrap();
    assert_eq!(out.state.total_events, 201);
    assert!(!out.state.truncated_stream);
    assert!(out.state.first_failure.is_some());

    // Truncate last 10 bytes of gzip stream -> must NOT panic, must mark `truncated_stream`!
    let trunc_path = scratch.path().join("truncated.log.gz");
    fs::write(&trunc_path, &combined_gz[..combined_gz.len() - 10]).unwrap();
    let tout = scan_target_path(&trunc_path, &ScanFilter::default()).unwrap();
    assert!(tout.state.truncated_stream);
    assert!(tout.state.total_events >= 100);
}

#[test]
fn hands_off_structured_datasets_to_zpeek_and_refuses_pdfs() {
    let scratch = TestScratchDir::new("handoff");

    let pq = scratch.path().join("events.parquet");
    fs::write(&pq, b"PAR1\x00\x00\x00\x00PAR1").unwrap();
    assert!(matches!(
        scan_target_path(&pq, &ScanFilter::default()),
        Err(Ok(HandoffNotice::SuggestZpeek { kind: "parquet", .. }))
    ));

    let sq = scratch.path().join("app.sqlite");
    fs::write(&sq, b"SQLite format 3\0padding_bytes").unwrap();
    assert!(matches!(
        scan_target_path(&sq, &ScanFilter::default()),
        Err(Ok(HandoffNotice::SuggestZpeek { kind: "sqlite", .. }))
    ));

    let pdf = scratch.path().join("report.pdf");
    fs::write(&pdf, b"%PDF-1.7\n1 0 obj\n").unwrap();
    assert!(matches!(
        scan_target_path(&pdf, &ScanFilter::default()),
        Err(Ok(HandoffNotice::RefuseBinary { .. }))
    ));
}
