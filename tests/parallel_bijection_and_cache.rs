use std::{
    fs::{self, OpenOptions},
    io::Write,
};

use zenlog::{
    stream::{ScanFilter, scan_reader_streaming, scan_target_path},
    sys::TestScratchDir,
};

#[test]
fn parallel_pread_matches_sequential_across_chunk_boundary_tracebacks() {
    let scratch = TestScratchDir::new("bijection");
    let log_path = scratch.path().join("boundary.log");
    let mut buf = Vec::with_capacity(1600 * 1024);

    let mut line_idx = 0u32;
    while buf.len() < 1500 * 1024 {
        line_idx += 1;
        // Inject multi-line tracebacks right near every 256 KiB boundary!
        if (buf.len() % (256 * 1024)) > (256 * 1024 - 90) {
            buf.extend_from_slice(
                b"2026-12-29T14:00:00.000Z ERROR boundary crash detected\n  at mod_a::step_one (a.rs:11)\n  at mod_b::step_two (b.rs:22)\n  Caused by: io timeout\n",
            );
        } else {
            let s = format!(
                "2026-12-29T13:{:02}:{:02}.250Z INFO [worker-{}] handled item={}\n",
                (line_idx / 60) % 60,
                line_idx % 60,
                line_idx % 8,
                line_idx
            );
            buf.extend_from_slice(s.as_bytes());
        }
    }
    fs::write(&log_path, &buf).unwrap();

    let par = scan_target_path(
        &log_path,
        &ScanFilter { use_cache: false, max_threads: 8, ..Default::default() },
    )
    .unwrap();
    let mut f = fs::File::open(&log_path).unwrap();
    let (seq, _) = scan_reader_streaming(&mut f, 0, &ScanFilter::default());

    assert_eq!(par.state.total_events, seq.total_events);
    assert_eq!(par.state.level_counts, seq.level_counts);
    assert_eq!(
        par.state.first_failure.as_ref().map(|x| x.line_no),
        seq.first_failure.as_ref().map(|x| x.line_no)
    );
    assert_eq!(par.state.raw_lf_count, seq.raw_lf_count);
    assert_eq!(par.state.hazards, seq.hazards);

    // Exact canonical template multiset + line-span + sig_hash bijection (`[Atlas rb:783]`)
    let mut par_tmpls: Vec<_> = par
        .state
        .clusters
        .iter()
        .map(|c| (c.severity, c.tokens.clone(), c.count, c.first_line, c.last_line, c.sig_hash))
        .collect();
    let mut seq_tmpls: Vec<_> = seq
        .clusters
        .iter()
        .map(|c| (c.severity, c.tokens.clone(), c.count, c.first_line, c.last_line, c.sig_hash))
        .collect();
    par_tmpls.sort();
    seq_tmpls.sort();
    assert_eq!(
        par_tmpls, seq_tmpls,
        "parallel pread templates must match sequential streaming 1:1"
    );
}

#[test]
fn parallel_directory_scan_matches_single_thread_across_shards() {
    let scratch = TestScratchDir::new("dir_bijection");
    let dir = scratch.path().join("logs");
    fs::create_dir_all(&dir).unwrap();
    for s in 0..8u32 {
        let mut content = String::new();
        for i in 0..300u32 {
            if s == 3 && i == 150 {
                content.push_str(
                    "2026-12-30T10:05:00.000Z ERROR shard failure on conn=42\n  at db::exec (db.rs:88)\n",
                );
            } else {
                content.push_str(&format!(
                    "2026-12-30T10:00:{:02}.100Z INFO worker-{s} batch={i} latency=12ms\n",
                    i % 60
                ));
            }
        }
        fs::write(dir.join(format!("app-{s:02}.log")), content).unwrap();
    }

    let par = scan_target_path(
        &dir,
        &ScanFilter { use_cache: false, max_threads: 8, ..Default::default() },
    )
    .unwrap();
    let seq = scan_target_path(
        &dir,
        &ScanFilter { use_cache: false, max_threads: 1, ..Default::default() },
    )
    .unwrap();
    assert_eq!(par.bytes_total, seq.bytes_total);
    assert_eq!(par.state.total_events, seq.state.total_events);
    assert_eq!(
        par.state.first_failure.as_ref().map(|f| f.line_no),
        seq.state.first_failure.as_ref().map(|f| f.line_no)
    );
}

#[test]
fn zlogidx1_append_checkpoint_hit_delta_truncation_and_tamper() {
    let scratch = TestScratchDir::new("ckpt");
    let cache_dir = scratch.path().join("cache");
    let log_path = scratch.path().join("growing.log");

    // Safety: isolated per-process test cache dir via `ZLOG_CACHE_DIR`
    unsafe {
        std::env::set_var("ZLOG_CACHE_DIR", &cache_dir);
    }

    let mut initial = Vec::with_capacity(128 * 1024);
    for i in 0..2_000u32 {
        let s = format!("2026-12-29T15:00:{:02}.000Z INFO heartbeat seq={i}\n", i % 60);
        initial.extend_from_slice(s.as_bytes());
    }
    fs::write(&log_path, &initial).unwrap();

    let filt = ScanFilter { use_cache: true, max_threads: 4, ..Default::default() };

    // 1. Cold scan populates checkpoint
    let cold = scan_target_path(&log_path, &filt).unwrap();
    assert_eq!(cold.cache_status, "cold_scan");
    assert_eq!(cold.state.total_events, 2_000);

    // 2. Unchanged file -> 0-byte tail hit
    let hit = scan_target_path(&log_path, &filt).unwrap();
    assert_eq!(hit.cache_status, "hit");
    assert_eq!(hit.scanned_tail_bytes, Some(0));
    assert_eq!(hit.state.total_events, 2_000);

    // 3. Append 50 lines + 1 FATAL error -> `append_delta` scans ONLY appended tail!
    let mut tail_bytes = Vec::new();
    for i in 2_000..2_050u32 {
        let s = format!("2026-12-29T15:05:{:02}.000Z INFO heartbeat seq={i}\n", i % 60);
        tail_bytes.extend_from_slice(s.as_bytes());
    }
    tail_bytes.extend_from_slice(b"2026-12-29T15:06:00.000Z FATAL panic on shard=3\n");
    {
        let mut af = OpenOptions::new().append(true).open(&log_path).unwrap();
        af.write_all(&tail_bytes).unwrap();
    }

    let delta = scan_target_path(&log_path, &filt).unwrap();
    assert_eq!(delta.cache_status, "append_delta");
    assert_eq!(delta.scanned_tail_bytes, Some(tail_bytes.len() as u64));
    assert_eq!(delta.state.total_events, 2_051);
    assert_eq!(delta.state.first_failure.as_ref().map(|f| f.line_no), Some(2_051));

    // 4. Tamper with `.zlidx` MAC byte -> rejected cleanly and falls back to `cold_scan`
    for ent in fs::read_dir(&cache_dir).unwrap().flatten() {
        if ent.path().extension().and_then(|s| s.to_str()) == Some("zlidx") {
            let mut raw = fs::read(ent.path()).unwrap();
            let last = raw.len() - 1;
            raw[last] ^= 0xff;
            fs::write(ent.path(), &raw).unwrap();
        }
    }
    let after_tamper = scan_target_path(&log_path, &filt).unwrap();
    assert_eq!(after_tamper.cache_status, "cold_scan");
    assert_eq!(after_tamper.state.total_events, 2_051);

    // 5. `copytruncate` shrink -> rejected cleanly and rescanned
    fs::write(&log_path, b"2026-12-29T16:00:00Z WARN fresh after copytruncate\n").unwrap();
    let after_trunc = scan_target_path(&log_path, &filt).unwrap();
    assert_eq!(after_trunc.state.total_events, 1);
}
