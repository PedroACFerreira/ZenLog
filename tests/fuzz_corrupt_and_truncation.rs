use std::{
    fs,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};

use zenlog::{
    rank::build_flight_digest,
    render::{OutputMode, render_digest},
    stream::{ScanFilter, scan_reader_streaming, scan_target_path},
    sys::{TestScratchDir, sanitize_tty_str},
};

#[test]
fn fuzz_500_corrupt_binary_nul_utf8_and_single_line_monster_inputs() {
    let mut seed = 0x1234_5678_9abc_def0u64;
    let mut next_u64 = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    for case in 0..500usize {
        let len = (next_u64() as usize) % 4096;
        let mut buf = vec![0u8; len];
        for chunk in buf.chunks_mut(8) {
            let r = next_u64().to_le_bytes();
            chunk.copy_from_slice(&r[..chunk.len()]);
        }
        if case % 5 == 0 && !buf.is_empty() {
            let p = buf.len() / 2;
            buf[p] = 0; // Embedded NUL
        }
        let mut cur = std::io::Cursor::new(&buf);
        let (st, _) = scan_reader_streaming(&mut cur, 0, &ScanFilter::default());
        let dig = build_flight_digest("fuzz".into(), buf.len() as u64, &st, 24, "mem", None);
        let mut json_out = Vec::new();
        render_digest(&dig, OutputMode::Json, &mut json_out).unwrap();
        assert!(core::str::from_utf8(&json_out).is_ok());
    }

    // 2 MiB single-line JSONL monster with ZERO newlines -> bounded memory & zero panic!
    let mut monster = Vec::with_capacity(2 * 1024 * 1024);
    monster.extend_from_slice(b"{\"level\":\"error\",\"msg\":\"");
    monster.resize(2 * 1024 * 1024 - 2, b'A');
    monster.extend_from_slice(b"\"}");
    let mut cur = std::io::Cursor::new(&monster);
    let (st, _) = scan_reader_streaming(&mut cur, 0, &ScanFilter::default());
    assert!(st.total_events >= 1);

    // Terminal OSC/CSI injection sanitization
    let esc = sanitize_tty_str("bad\x1b]52;c;SGVsbG8=\x07title\x00nul", true);
    assert!(!esc.contains('\x1b'));
    assert!(!esc.contains('\x07'));
}

#[test]
fn concurrent_live_truncation_and_append_never_panics_or_sigbuses() {
    let scratch = TestScratchDir::new("live-trunc");
    let path = scratch.path().join("live.log");

    let mut payload = Vec::with_capacity(1024 * 1024);
    for i in 0..12_000u32 {
        payload.extend_from_slice(
            format!("2026-12-29T18:00:{:02}Z INFO [w-{}] live event {i}\n", i % 60, i % 4)
                .as_bytes(),
        );
    }
    fs::write(&path, &payload).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_w = Arc::clone(&stop);
    let writer_path = path.clone();

    let writer = thread::spawn(move || {
        let mut iter = 0u32;
        while !stop_w.load(Ordering::Relaxed) {
            iter += 1;
            if let Ok(f) = fs::OpenOptions::new().write(true).open(&writer_path) {
                // Rapidly alternate truncating to 0, 137 KiB, and rewriting 1 MiB!
                let _ = f.set_len(if iter % 2 == 0 { 0 } else { 137 * 1024 });
            }
            let _ = fs::write(&writer_path, &payload);
        }
    });

    let filt = ScanFilter { use_cache: false, max_threads: 4, ..Default::default() };
    for _ in 0..40 {
        let _ = scan_target_path(&path, &filt);
    }

    stop.store(true, Ordering::Relaxed);
    writer.join().unwrap();
}
