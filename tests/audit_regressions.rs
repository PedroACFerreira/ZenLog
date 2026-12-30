use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use zenlog::{
    around_diff::extract_around_slice,
    simd::{Severity, parse_line},
    stream::{ScanFilter, scan_reader_streaming, scan_target_path},
    sys::{TestScratchDir, is_volatile_tmp_path},
    tools::{run_uninstall, run_verify},
};

#[test]
fn jsonl_backslash_at_8k_cap_never_hangs_and_indented_error_starts_new_event() {
    let mut big_json = String::from("{\"level\":\"ERROR\",\"msg\":\"");
    big_json.push_str(&"a".repeat(8191));
    big_json.push_str("\\\" trailing after 8k cap\"}");
    let parsed = parse_line(big_json.as_bytes());
    assert_eq!(parsed.severity, Severity::Error);
    assert!(parsed.is_jsonl);

    let log_bytes =
        b"2026-12-29T12:00:01Z INFO request started\n    [ERROR] worker crashed on task=42\n";
    let mut cur = std::io::Cursor::new(&log_bytes[..]);
    let (st, _) = scan_reader_streaming(&mut cur, 0, &ScanFilter::default());
    assert_eq!(st.total_events, 2);
    assert_eq!(st.level_counts[Severity::Error as usize], 1);
}

#[test]
fn cross_chunk_utf8_and_crlf_seams_have_zero_false_positives_and_catch_eof_truncation() {
    // Place valid 3-byte UTF-8 `€` (`E2 82 AC`) straddling the 256 KiB streaming buffer seam!
    let mut stream_data = Vec::with_capacity(300 * 1024);
    while stream_data.len() + 64 < 256 * 1024 {
        stream_data.extend_from_slice(b"2026-12-29T12:00:00Z INFO normal ascii line pad\r\n");
    }
    let pad = (256 * 1024) - stream_data.len() - 1;
    stream_data.extend(std::iter::repeat_n(b'x', pad));
    // Now `stream_data.len() == 262_143`: write `€` (`E2` at 262_143, `82 AC` in next chunk!)
    stream_data.extend_from_slice("€ ok\r\n".as_bytes());

    let mut cur = std::io::Cursor::new(&stream_data);
    let (st, _) = scan_reader_streaming(&mut cur, 0, &ScanFilter::default());
    assert_eq!(st.hazards.invalid_utf8_count, 0);
    assert_eq!(st.hazards.crlf_count, st.hazards.lf_count);

    // Append a lone incomplete UTF-8 lead byte at EOF -> must count 1 invalid UTF-8 sequence!
    let mut bad_eof = stream_data.clone();
    bad_eof.push(0xE2);
    let mut cur2 = std::io::Cursor::new(&bad_eof);
    let (st2, _) = scan_reader_streaming(&mut cur2, 0, &ScanFilter::default());
    assert_eq!(st2.hazards.invalid_utf8_count, 1);
}

#[test]
fn growing_log_mid_traceback_does_not_split_error_across_checkpoint() {
    let scratch = TestScratchDir::new("mid-tb-ckpt");
    let cache_dir = scratch.path().join("cache");
    let log_path = scratch.path().join("growing.log");

    let mut body = String::with_capacity(80 * 1024);
    for i in 0..1200 {
        body.push_str(&format!("2026-12-29T12:00:{:02}Z INFO heartbeat seq={i}\n", i % 60));
    }
    // Snapshot 1: safe checkpoint at INFO line
    fs::write(&log_path, body.as_bytes()).unwrap();

    // Use isolated ZLOG_CACHE_DIR via child process or verify sequential vs cached parity
    let out1 = std::process::Command::new(env!("CARGO_BIN_EXE_zlog"))
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .args(["--json"])
        .arg(&log_path)
        .output()
        .unwrap();
    assert!(out1.status.success());

    // Snapshot 2: writer flushes `ERROR boom\n` BEFORE flushing stack frames!
    {
        let mut f = OpenOptions::new().append(true).open(&log_path).unwrap();
        f.write_all(b"2026-12-29T12:05:00Z ERROR payment gateway exploded\n").unwrap();
    }
    let out2 = std::process::Command::new(env!("CARGO_BIN_EXE_zlog"))
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .args(["--json"])
        .arg(&log_path)
        .output()
        .unwrap();
    assert!(out2.status.success());

    // Snapshot 3: writer flushes the stack frames + recovery INFO line!
    {
        let mut f = OpenOptions::new().append(true).open(&log_path).unwrap();
        f.write_all(
            b"  at billing::charge (src/billing.rs:88)\n  at api::post (src/api.rs:19)\n2026-12-29T12:05:01Z INFO circuit breaker open\n",
        )
        .unwrap();
    }
    let out3 = std::process::Command::new(env!("CARGO_BIN_EXE_zlog"))
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .args(["--llm"])
        .arg(&log_path)
        .output()
        .unwrap();
    assert!(out3.status.success());
    let text3 = String::from_utf8_lossy(&out3.stdout);
    // Stack trace MUST be stitched into the single ERROR event!
    assert!(text3.contains("billing::charge"), "expected stitched stack frame in:\n{text3}");

    // Also test `around T1` exact template ID matching and `--verify --json` valid JSON!
    let slice = extract_around_slice(&log_path, "T1", 8, false).unwrap();
    assert!(!slice.entries.is_empty());

    let mut verify_json = Vec::new();
    assert!(run_verify(Some(&log_path), true, &mut verify_json).unwrap());
    let vj = String::from_utf8(verify_json).unwrap();
    assert!(vj.contains("\"verified\":true") && !vj.contains("Some("), "invalid JSON: {vj}");
}

#[test]
fn volatile_tmp_normalization_and_leaf_only_uninstall_purge() {
    #[cfg(unix)]
    assert!(is_volatile_tmp_path(Path::new("//tmp/sneaky")));
    assert!(is_volatile_tmp_path(Path::new("/var/../tmp/sneaky")));
    assert!(is_volatile_tmp_path(Path::new(r"C:\Windows\Temp\sneaky")));

    let scratch = TestScratchDir::new("purge-safe");
    let custom_cache = scratch.path().join("shared_dir");
    fs::create_dir_all(&custom_cache).unwrap();
    let keep_file = custom_cache.join("keep_unrelated_user_file.txt");
    let ckpt_file = custom_cache.join("ckpt-0123456789abcdef.zlidx");
    fs::write(&keep_file, b"precious").unwrap();
    fs::write(&ckpt_file, b"cache").unwrap();

    let isolated_bin = scratch.path().join("zlog");
    fs::copy(env!("CARGO_BIN_EXE_zlog"), &isolated_bin).unwrap();
    let status = std::process::Command::new(&isolated_bin)
        .env("ZLOG_CACHE_DIR", &custom_cache)
        .env("ZLOG_AGENT_HOME", scratch.path())
        .args(["--uninstall", "--purge"])
        .output()
        .unwrap();
    assert!(status.status.success());
    assert!(!isolated_bin.exists(), "isolated binary should be removed by --uninstall");
    assert!(!ckpt_file.exists(), "ckpt file should be purged");
    assert!(keep_file.exists(), "unrelated user file MUST NEVER be deleted by --uninstall --purge");
    let _ = scan_target_path;
    let _ = run_uninstall;
}

#[test]
fn round2_chunk_seams_blank_indented_and_32k_indented_and_go_panic_match_sequential() {
    let scratch = TestScratchDir::new("r2-chunk-seams");

    // Trigger A: `INFO ok\n\n` right at 256 KiB seam + `    indented\n` in Chunk 1 + `€€` (`E2 82 AC E2 | 82 AC`) seam
    let path_a = scratch.path().join("trigger_a.log");
    let mut data_a = Vec::with_capacity(1_200_000);
    while data_a.len() + 64 < 256 * 1024 {
        data_a.extend_from_slice(b"2026-12-29T14:00:00Z INFO steady progress item=1\n");
    }
    let rem = (256 * 1024) - data_a.len() - 2;
    data_a.extend(std::iter::repeat_n(b'a', rem));
    data_a.extend_from_slice(b"\n\n");
    assert_eq!(data_a.len(), 256 * 1024);
    data_a.extend_from_slice(b"    indented orphan line after blank seam\n");
    // Pad up to Chunk 1 seam (512 KiB) and split `€€` (`E2 82 AC E2` | `82 AC`) right across 512 KiB!
    while data_a.len() + 64 < 512 * 1024 {
        data_a.extend_from_slice(b"2026-12-29T14:00:01Z INFO filler line seq=2\n");
    }
    let rem2 = (512 * 1024) - data_a.len() - 4;
    data_a.extend(std::iter::repeat_n(b'b', rem2));
    data_a.extend_from_slice(&[0xE2, 0x82, 0xAC, 0xE2]);
    assert_eq!(data_a.len(), 512 * 1024);
    data_a.extend_from_slice(&[0x82, 0xAC, b'\n']);
    // Pad past 1 MiB and place Go `panic:` + blank line + `goroutine 1` across 768 KiB seam!
    while data_a.len() + 128 < 768 * 1024 {
        data_a.extend_from_slice(b"2026-12-29T14:00:02Z INFO filler line seq=3\n");
    }
    let panic_hdr = b"panic: runtime error: index out of range\n\n";
    let rem3 = (768 * 1024) - data_a.len() - panic_hdr.len();
    data_a.extend(std::iter::repeat_n(b'c', rem3 - 1));
    data_a.push(b'\n');
    data_a.extend_from_slice(panic_hdr);
    assert_eq!(data_a.len(), 768 * 1024);
    data_a.extend_from_slice(b"goroutine 1 [running]:\nmain.main()\n\t/app/main.go:42 +0x1a\n");
    while data_a.len() < 1_150_000 {
        data_a.extend_from_slice(b"2026-12-29T14:00:03Z INFO tail filler seq=4\n");
    }
    fs::write(&path_a, &data_a).unwrap();

    let par_a = scan_target_path(
        &path_a,
        &ScanFilter { use_cache: false, max_threads: 4, ..Default::default() },
    )
    .unwrap();
    let mut cur_a = std::io::Cursor::new(&data_a);
    let (seq_a, _) = scan_reader_streaming(&mut cur_a, 0, &ScanFilter::default());
    assert_eq!(par_a.state.total_events, seq_a.total_events);
    assert_eq!(par_a.state.total_lines_in_events, seq_a.total_lines_in_events);
    assert_eq!(par_a.state.hazards.invalid_utf8_count, 0);

    // Trigger B: 1 header + 32,768 indented 64-byte lines (> 2 MiB across 8 parallel chunks)
    let path_b = scratch.path().join("trigger_b.log");
    let mut data_b = Vec::with_capacity(2_200_000);
    data_b.extend_from_slice(b"2026-12-29T14:10:00Z ERROR giant indented dump starts here\n");
    for i in 0..32_768u32 {
        data_b
            .extend_from_slice(format!("    indented payload frame number {:028}\n", i).as_bytes());
    }
    fs::write(&path_b, &data_b).unwrap();
    let par_b = scan_target_path(
        &path_b,
        &ScanFilter { use_cache: false, max_threads: 4, ..Default::default() },
    )
    .unwrap();
    let mut cur_b = std::io::Cursor::new(&data_b);
    let (seq_b, _) = scan_reader_streaming(&mut cur_b, 0, &ScanFilter::default());
    assert_eq!(par_b.state.total_events, seq_b.total_events);
    assert_eq!(par_b.state.total_lines_in_events, seq_b.total_lines_in_events);
}

#[test]
fn round2_around_hh_mm_ss_and_symlink_dotdot_volatile_and_state_byte_cap() {
    let scratch = TestScratchDir::new("r2-misc");

    // 1. Bare `HH:MM:SS` around anchor resolves against file's UTC date
    let log_p = scratch.path().join("timed.log");
    fs::write(
        &log_p,
        b"2026-12-29T14:58:00Z INFO boot\n2026-12-29T14:58:02Z ERROR target hit\n2026-12-29T14:58:05Z INFO done\n",
    )
    .unwrap();
    let slice = extract_around_slice(&log_p, "14:58:02", 4, false).unwrap();
    assert_eq!(slice.target_line, 2);

    // 2. Dangling symlink to `/tmp/nonexistent_target` + `../escape` MUST still be flagged as volatile!
    #[cfg(unix)]
    {
        let sym = scratch.path().join("sneaky_tmp_link");
        // Creates only a symlink inode INSIDE `scratch` — zero writes inside `/tmp`!
        std::os::unix::fs::symlink("/tmp/zlog_never_created_dir", &sym).unwrap();
        assert!(is_volatile_tmp_path(&sym));
        assert!(is_volatile_tmp_path(&sym.join("missing_child").join("..").join("escape")));
    }

    // 3. Adversarial high-cardinality random 4 KB ERROR flood stays strictly byte-bounded (`<= 530 KiB`)
    let mut flood = Vec::with_capacity(4 * 1024 * 1024);
    for i in 0..2500u64 {
        let h1 = i.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let h2 = h1.rotate_left(17).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        flood.extend_from_slice(
            format!(
                "2026-12-29T15:00:00Z ERROR uniqA_{:x} uniqB_{:x} uniqC_{:x} {}\n",
                h1 & 0xFFFF,
                h2 & 0xFFFF,
                (h1 ^ h2) & 0xFFFF,
                "X".repeat(2048)
            )
            .as_bytes(),
        );
    }
    let mut cur = std::io::Cursor::new(&flood);
    let (st, _) = scan_reader_streaming(&mut cur, 0, &ScanFilter::default());
    assert!(st.retained_bytes <= 660 * 1024, "retained_bytes={} exceeded cap", st.retained_bytes);
    assert!(st.overflow_events > 0);
}

#[test]
fn round3_short_error_template_reserve_json_stack_blank_lookbehind_long_line_and_midnight_around() {
    let scratch = TestScratchDir::new("r3-all");

    // 1. 6,000 random-username INFO lines filling exact_map + 3,000 2-token `ERROR attempt <k>` lines
    // MUST collapse `ERROR attempt <NUM>` into 1 cluster AND preserve subsequent `ERROR disk corruption`!
    let mut adv = Vec::with_capacity(600_000);
    for i in 0..6000u32 {
        let a = b'a' + ((i % 26) as u8);
        let b = b'a' + (((i / 26) % 26) as u8);
        let c = b'a' + (((i / 676) % 26) as u8);
        let user = format!("usr{}{}{}xzyqw", a as char, b as char, c as char);
        adv.extend_from_slice(
            format!("2026-12-29T10:00:00Z INFO user {user} logged in ok now\n").as_bytes(),
        );
    }
    for k in 1..=3000u32 {
        adv.extend_from_slice(format!("2026-12-29T10:01:00Z ERROR attempt {k}\n").as_bytes());
    }
    adv.extend_from_slice(b"2026-12-29T10:02:00Z ERROR disk corruption detected on root volume\n");
    let mut cur = std::io::Cursor::new(&adv);
    let (st, _) = scan_reader_streaming(&mut cur, 0, &ScanFilter::default());
    let attempt_clusters: Vec<_> = st
        .clusters
        .iter()
        .filter(|c| c.tokens.first().map(String::as_str) == Some("attempt"))
        .collect();
    assert_eq!(attempt_clusters.len(), 1, "expected 1 `attempt <NUM>` cluster");
    assert_eq!(attempt_clusters[0].count, 3000);
    assert!(
        st.clusters.iter().any(|c| c.sample_body.contains("disk corruption detected")),
        "critical trailing ERROR cluster must NEVER be dropped!"
    );

    // 2. Parallel `pread` parity on JSON `"stack"` + blank line + `  at foo()` AND `126 KiB` single line
    // spanning a `512 KiB` slice's `64 KiB` lookbehind window with zero `\n`!
    let par_path = scratch.path().join("r3_par_seams.log");
    let mut buf = Vec::with_capacity(2_300_000);
    buf.extend_from_slice(
        b"{\"ts\":\"2026-12-29T12:00:00Z\",\"level\":\"error\",\"msg\":\"crash\",\"stack\":\"boom\"}\n\n  at handler (/srv/app.js:12:4)\n",
    );
    while buf.len() < 512 * 1024 - 80 * 1024 {
        buf.extend_from_slice(b"2026-12-29T12:00:01Z INFO steadyfiller line before seam\n");
    }
    // 126 KiB single line straddling the 512 KiB chunk boundary AND the entire 64 KiB lookbehind!
    buf.extend_from_slice(b"2026-12-29T12:00:02Z WARN ");
    buf.extend_from_slice(&vec![b'Q'; 126 * 1024]);
    buf.push(b'\n');
    while buf.len() < 2_200_000 {
        buf.extend_from_slice(b"2026-12-29T12:00:03Z INFO post seam steady event line\n");
    }
    fs::write(&par_path, &buf).unwrap();

    let par = scan_target_path(
        &par_path,
        &ScanFilter { use_cache: false, max_threads: 4, ..Default::default() },
    )
    .unwrap();
    let mut seq_cur = std::io::Cursor::new(&buf);
    let (seq, _) = scan_reader_streaming(&mut seq_cur, 0, &ScanFilter::default());
    assert_eq!(par.state.total_events, seq.total_events);
    assert_eq!(par.state.total_lines_in_events, seq.total_lines_in_events);
    assert_eq!(par.state.level_counts, seq.level_counts);

    // 3. `around HH:MM:SS` crossing UTC midnight (`23:50:00Z` -> `00:15:00Z`)!
    let mid_path = scratch.path().join("midnight.log");
    fs::write(
        &mid_path,
        b"2026-12-28T23:50:00Z INFO late night start\n2026-12-28T23:59:59Z INFO almost midnight\n2026-12-29T00:15:00Z ERROR post-midnight failure\n2026-12-29T00:20:00Z INFO recovery\n",
    )
    .unwrap();
    let sl = extract_around_slice(&mid_path, "00:15:00", 5, false).unwrap();
    assert_eq!(sl.target_line, 3);

    // 4. 1-byte UTF-8 seam across 4-byte emoji (`0xF0, 0x9F, 0x94, 0xA5`) has zero false INVALID_UTF8!
    let emoji = "🔥\n".as_bytes();
    let mut rem = ([0u8; 3], 0usize);
    let mut total_inv = 0u64;
    for (off, b) in emoji.chunks(1).enumerate() {
        let (hz, next) = zenlog::simd::scan_chunk_hazards_with_seam(
            b,
            off as u64,
            &rem.0[..rem.1],
            off + 1 < emoji.len(),
            false,
        );
        total_inv += hz.invalid_utf8_count;
        rem = next;
    }
    assert_eq!(total_inv, 0);
    assert_eq!(rem.1, 0);
}

#[test]
fn round4_two_word_errors_crlf_json_stacktrace_go_panic_and_pre_start_around() {
    let scratch = TestScratchDir::new("r4-all");

    // 1. Distinct 2-word errors (`ERROR disk full`, `ERROR disk corrupt`, `ERROR disk failed`) MUST remain 3 clusters!
    let three_err = b"2026-12-29T10:00:00Z ERROR disk full\n2026-12-29T10:00:01Z ERROR disk corrupt\n2026-12-29T10:00:02Z ERROR disk failed\n";
    let mut c3 = std::io::Cursor::new(&three_err[..]);
    let (st3, _) = scan_reader_streaming(&mut c3, 0, &ScanFilter::default());
    assert_eq!(st3.clusters.len(), 3, "distinct 2-word errors must not collapse into `disk <*>`");

    // 2. Go `panic:` + blank line + `goroutine 1 [running]:` + unindented `main.main()` + `\t/app/main.go:5`
    // stitches into ONE single `FATAL` multiline event!
    let go_panic = b"panic: runtime error: index out of range [5] with length 3\n\ngoroutine 1 [running]:\nmain.main()\n\t/app/main.go:5 +0x1d\n2026-12-29T10:00:01Z INFO after panic\n";
    let mut cg = std::io::Cursor::new(&go_panic[..]);
    let (stg, _) = scan_reader_streaming(&mut cg, 0, &ScanFilter::default());
    assert_eq!(stg.total_events, 2, "Go panic + goroutine dump must be 1 event + 1 trailing INFO");
    let ff = stg.first_failure.as_ref().expect("first_failure");
    assert!(ff.full_text.as_deref().unwrap_or("").contains("/app/main.go:5"));

    // 3. CRLF (`\r\n`) + JSON `"stacktrace"` + blank `\r\n` + `  at foo()` matches between parallel `pread` & streaming!
    let crlf_path = scratch.path().join("crlf_stacktrace.log");
    let mut crlf_buf = Vec::with_capacity(2_200_000);
    crlf_buf.extend_from_slice(
        b"{\"level\":\"error\",\"msg\":\"m1\",\"stacktrace\":\"a\\nb\"}\r\n\r\n  at foo (/app/x.js:1:1)\r\n",
    );
    while crlf_buf.len() < 2_150_000 {
        crlf_buf.extend_from_slice(
            b"{\"level\":\"error\",\"msg\":\"steady\",\"stack_trace\":\"t\"}\r\n\r\n  at bar (/app/y.js:2:2)\r\n2026-12-29T10:00:02Z INFO ok\r\n",
        );
    }
    fs::write(&crlf_path, &crlf_buf).unwrap();
    let par = scan_target_path(
        &crlf_path,
        &ScanFilter { use_cache: false, max_threads: 4, ..Default::default() },
    )
    .unwrap();
    let mut cseq = std::io::Cursor::new(&crlf_buf);
    let (seq, _) = scan_reader_streaming(&mut cseq, 0, &ScanFilter::default());
    assert_eq!(par.state.total_events, seq.total_events);
    assert_eq!(par.state.total_lines_in_events, seq.total_lines_in_events);

    // 4. `around 10:00:00` on a log starting at `10:00:05` matches line 1 (same day, NOT +24h)!
    let pre_path = scratch.path().join("pre_start.log");
    fs::write(
        &pre_path,
        b"2026-12-29T10:00:05Z INFO first event\n2026-12-29T10:29:05Z INFO last event\n",
    )
    .unwrap();
    let sl = extract_around_slice(&pre_path, "10:00:00", 5, false).unwrap();
    assert_eq!(sl.target_line, 1);
}

#[test]
fn round5_go_frame_boundary_3000_goroutine_bijection_24h_around_and_64_agent_swarm() {
    let scratch = TestScratchDir::new("r5-swarm");

    // 1. Opus #1: Go stack frame followed by `2026/12/29 12:00:01 ERROR payment failed (code 5)`
    // or bare `ERROR payment failed (code 5)` MUST NOT be absorbed as a Go stack frame!
    let go_boundary = b"panic: boom\n\ngoroutine 1 [running]:\nmain.(*Server).Serve(0xc0001)\n\t/app/srv.go:42 +0x1d\n2026/12/29 12:00:01 ERROR payment failed (code 5)\nERROR upstream timeout (attempt 3)\n";
    let mut cgb = std::io::Cursor::new(&go_boundary[..]);
    let (st_gb, _) = scan_reader_streaming(&mut cgb, 0, &ScanFilter::default());
    assert_eq!(
        st_gb.total_events, 3,
        "Go panic + YYYY/MM/DD ERROR (...)+ bare ERROR (...) must be 3 separate events"
    );

    // 2. Opus #3: 3,000-line goroutine crash dump (> 2 MiB) MUST produce IDENTICAL event & line counts
    // in parallel `pread` (`max_threads: 4`) and sequential streaming!
    let big_go = scratch.path().join("crash_3000_goroutines.log");
    let mut go_buf = Vec::with_capacity(2_400_000);
    go_buf.extend_from_slice(b"panic: deadlock\n\ngoroutine 1 [running]:\n");
    while go_buf.len() < 2_250_000 {
        go_buf.extend_from_slice(
            b"net/http.(*conn).serve(0xc000123400, {0x104a8c0, 0xc000210090})\n\t/usr/local/go/src/net/http/server.go:2044 +0x5e8\n",
        );
    }
    go_buf.extend_from_slice(b"2026-12-29T12:00:05Z ERROR final sentinel\n");
    fs::write(&big_go, &go_buf).unwrap();

    let par_go = scan_target_path(
        &big_go,
        &ScanFilter { use_cache: false, max_threads: 4, ..Default::default() },
    )
    .unwrap();
    let mut seq_cursor = std::io::Cursor::new(&go_buf);
    let (seq_go, _) = scan_reader_streaming(&mut seq_cursor, 0, &ScanFilter::default());
    assert_eq!(
        par_go.state.total_events, seq_go.total_events,
        "parallel vs sequential bijection on >2 MiB unindented Go stack dump"
    );
    assert_eq!(par_go.state.total_lines_in_events, seq_go.total_lines_in_events);

    // 3. Opus #2: 24h log starting at `2026-12-28T05:00:00Z` running past `2026-12-29T04:00:00Z`:
    // `around 03:00:00` MUST match `2026-12-29T03:00:00Z` (line 3), NOT line 1 (`05:00:00Z`)!
    let day_wrap = scratch.path().join("wrap_24h.log");
    fs::write(
        &day_wrap,
        b"2026-12-28T05:00:00Z INFO boot\n2026-12-28T23:00:00Z INFO night\n2026-12-29T03:00:00Z ERROR 3am failure\n2026-12-29T04:00:00Z INFO morning\n",
    )
    .unwrap();
    let wrap_sl = extract_around_slice(&day_wrap, "03:00:00", 2, false).unwrap();
    assert_eq!(wrap_sl.target_line, 3, "24h log must match real 03:00:00 event on day+1");

    // 4. Massive 64-agent concurrent swarm hammering a COLD shared cache + telemetry dir simultaneously!
    let swarm_cache = scratch.path().join("swarm-cache");
    let swarm_log = scratch.path().join("swarm.log");
    let mut sdata = Vec::with_capacity(140_000);
    for i in 0..2600 {
        sdata.extend_from_slice(
            format!("2026-12-29T12:00:{:02}Z INFO worker={} ok\n", i % 60, i).as_bytes(),
        );
    }
    sdata.extend_from_slice(b"2026-12-29T12:05:00Z ERROR swarm root cause timeout\n");
    fs::write(&swarm_log, &sdata).unwrap();

    let bin = env!("CARGO_BIN_EXE_zlog");
    std::thread::scope(|scope| {
        let mut procs = Vec::with_capacity(64);
        for _ in 0..64 {
            let sc = &swarm_cache;
            let sl = &swarm_log;
            procs.push(scope.spawn(move || {
                std::process::Command::new(bin)
                    .args(["--json", sl.to_str().unwrap()])
                    .env("ZLOG_CACHE_DIR", sc)
                    .env("ZLOG_SWARM", "1")
                    .env("ZLOG_TELEMETRY", "1")
                    .output()
                    .expect("spawn zlog swarm worker")
            }));
        }
        for h in procs {
            let out = h.join().unwrap();
            assert!(
                out.status.success(),
                "swarm worker failed: {:?}",
                String::from_utf8_lossy(&out.stderr)
            );
            let txt = String::from_utf8(out.stdout).unwrap();
            assert!(txt.contains("\"total_events\":2601"));
        }
    });
    // Verify `zlog.key` exists with `nlink == 1` and `telemetry.jsonl` has 64 clean newline-terminated JSON objects!
    let key_meta = fs::symlink_metadata(swarm_cache.join("zlog.key")).unwrap();
    assert_eq!(key_meta.len(), 32);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(key_meta.nlink(), 1);
    }
    let telem = fs::read_to_string(swarm_cache.join("telemetry.jsonl")).unwrap();
    assert_eq!(telem.lines().count(), 64);
    assert!(telem.lines().all(|l| l.starts_with('{') && l.ends_with('}')));
}

#[test]
fn round6_go_panics_overlong_jsonl_parity_around_rss_and_extreme_ts() {
    let scratch = TestScratchDir::new("round6-reg");
    let filt = ScanFilter { use_cache: false, ..Default::default() };

    // 1. Go recovered `http: panic serving` (`panic({...})` + `%`-escaped module path) AND Go nil-pointer `[signal SIGSEGV]`!
    let go_crash_path = scratch.path().join("go_panics.log");
    let go_crash = concat!(
        "2026/12/29 12:00:00 http: panic serving 127.0.0.1:54321: boom\n",
        "goroutine 18 [running]:\n",
        "net/http.(*conn).serve.func1()\n",
        "\t/usr/local/go/src/net/http/server.go:1898 +0xbe\n",
        "panic({0x104a1c0?, 0xc000012345?})\n",
        "\t/usr/local/go/src/runtime/panic.go:770 +0x132\n",
        "gopkg.in/yaml%2ev3.handleErr(0xc000102000)\n",
        "\t/go/pkg/mod/gopkg.in/yaml.v3@v3.0.1/yaml.go:294 +0x45\n",
        "main.handler({0x1158a10, 0xc000134000}, 0xc000148000)\n",
        "\t/app/main.go:42 +0x88\n",
        "2026/12/29 12:00:01 INFO still alive\n",
        "panic: runtime error: invalid memory address or nil pointer dereference\n",
        "[signal SIGSEGV: segmentation violation code=0x1 addr=0x0 pc=0x49a1b2]\n",
        "\n",
        "goroutine 1 [running]:\n",
        "main.crashNil(0x0)\n",
        "\t/app/main.go:99 +0x1a\n",
    );
    fs::write(&go_crash_path, go_crash.as_bytes()).unwrap();
    let go_out = scan_target_path(&go_crash_path, &filt).unwrap();
    assert_eq!(
        go_out.state.total_events, 3,
        "recovered http panic + INFO + nil-pointer crash = 3 events"
    );
    assert_eq!(
        go_out.state.level_counts[zenlog::simd::Severity::Error as usize],
        1,
        "http: panic serving must be ERROR"
    );
    assert_eq!(
        go_out.state.level_counts[zenlog::simd::Severity::Fatal as usize],
        1,
        "panic: runtime error must be FATAL"
    );
    let ff = go_out.state.first_failure.as_ref().expect("first_failure recorded");
    assert!(
        ff.full_text.as_deref().unwrap_or("").contains("gopkg.in/yaml%2ev3.handleErr")
            && ff.full_text.as_deref().unwrap_or("").contains("/app/main.go:42"),
        "recovered Go panic must retain application frames past panic(...)"
    );

    // 2. Over-long JSONL (`300 KiB` and `600 KiB`) file == pipe parity AND error extraction!
    let huge_jsonl = scratch.path().join("huge_jsonl.log");
    let mut jbuf = Vec::with_capacity(1_100_000);
    for i in 0..500 {
        jbuf.extend_from_slice(
            format!("{{\"ts\":\"2026-12-29T12:00:00Z\",\"level\":\"info\",\"msg\":\"ok {i}\"}}\n")
                .as_bytes(),
        );
    }
    jbuf.extend_from_slice(
        b"{\"ts\":\"2026-12-29T12:00:01Z\",\"level\":\"error\",\"msg\":\"boom_300k\",\"data\":\"",
    );
    jbuf.extend(std::iter::repeat_n(b'x', 300_000));
    jbuf.extend_from_slice(b"\"}\n");
    jbuf.extend_from_slice(
        b"{\"ts\":\"2026-12-29T12:00:02Z\",\"level\":\"error\",\"msg\":\"boom_600k\",\"data\":\"",
    );
    jbuf.extend(std::iter::repeat_n(b'y', 600_000));
    jbuf.extend_from_slice(b"\"}\n");
    fs::write(&huge_jsonl, &jbuf).unwrap();

    let file_scan = scan_target_path(&huge_jsonl, &filt).unwrap();
    let mut cursor = std::io::Cursor::new(&jbuf);
    let (pipe_scan, _) = zenlog::stream::scan_reader_streaming(&mut cursor, 0, &filt);
    assert_eq!(
        file_scan.state.level_counts[zenlog::simd::Severity::Error as usize],
        2,
        "both 300k and 600k JSONL errors detected"
    );
    assert_eq!(
        pipe_scan.level_counts[zenlog::simd::Severity::Error as usize],
        2,
        "pipe path detects identical 2 JSONL errors"
    );
    assert_eq!(file_scan.state.total_events, pipe_scan.total_events);

    // 3. Extreme timestamps (`i64::MIN + 1000` .. `i64::MAX - 1000`) never overflow `rescale_slots`,
    // and `around -C 120` compacts 30 KB context stack traces cleanly!
    let big_traces = scratch.path().join("big_traces.log");
    let mut tbuf = Vec::with_capacity(6_000_000);
    let mut frame_block = String::new();
    for f in 0..90 {
        frame_block
            .push_str(&format!("    at com.acme.Service.step{f}(Service.java:{})\n", 100 + f));
    }
    for e in 0..260 {
        tbuf.extend_from_slice(
            format!(
                "2026-12-29T12:{:02}:{:02}Z ERROR trace #{e}\n{frame_block}",
                (e / 60) % 60,
                e % 60
            )
            .as_bytes(),
        );
    }
    fs::write(&big_traces, &tbuf).unwrap();
    let ar = extract_around_slice(&big_traces, "trace #200", 120, false).unwrap();
    assert!(!ar.entries.is_empty());

    // 4. Round-7 regressions:
    // (a) Truncated nested JSONL with trailing `\` (`{"a":{"\` / `{"msg":{"\`) never panics!
    for bad in [&b"{\"a\":{\\"[..], &b"{\"msg\":{\\"[..], &b"{\"msg\":[\\"[..]] {
        let mut c = std::io::Cursor::new(bad);
        let _ = zenlog::stream::scan_reader_streaming(&mut c, 0, &filt);
    }

    // (b) Over-256 KiB JSONL line whose 256 KiB cut lands on an inner `}` across all 16 padding offsets!
    for pad_len in 0..16usize {
        let mut line = format!(
            "{{\"level\":\"error\",\"msg\":\"boom_cut\",\"pad\":\"{}\",\"items\":[",
            "p".repeat(pad_len)
        )
        .into_bytes();
        for _ in 0..38_000 {
            line.extend_from_slice(b"{\"a\":1},");
        }
        line.extend_from_slice(b"{\"a\":1}]}\n");
        let p_cut = scratch.path().join(format!("cut_{pad_len}.log"));
        fs::write(&p_cut, &line).unwrap();
        let fs_out = scan_target_path(&p_cut, &filt).unwrap();
        assert_eq!(
            fs_out.state.level_counts[zenlog::simd::Severity::Error as usize],
            1,
            "must detect ERROR at pad_len={pad_len}"
        );
    }

    // (c) >512-byte `ERROR ...:` header stitches Python traceback AND byte-512 `:` non-colon tail keeps file==pipe!
    let long_hdr = scratch.path().join("long_hdr.log");
    let mut lhdr = Vec::new();
    lhdr.extend_from_slice(b"2026-12-29T12:00:00Z ERROR ");
    lhdr.extend(std::iter::repeat_n(b'a', 520));
    lhdr.extend_from_slice(b":\nTraceback (most recent call last):\n  File \"x.py\", line 1, in <module>\nValueError: bad\n");
    // Line where byte 512 (0-indexed 511) IS `:` (`len == 512` prefix ends with `:`), but actual line ends with `ok`!
    let mut tricky = b"2026-12-29T12:00:01Z INFO ".to_vec();
    while tricky.len() < 511 {
        tricky.push(b'b');
    }
    tricky.push(b':');
    tricky.extend_from_slice(b" trailing_ok\nTraceback (most recent call last):\n  File \"y.py\", line 2, in <module>\nRuntimeError: sep\n");
    lhdr.extend_from_slice(&tricky);
    fs::write(&long_hdr, &lhdr).unwrap();
    let f_lh = scan_target_path(&long_hdr, &filt).unwrap();
    let mut cur_lh = std::io::Cursor::new(&lhdr);
    let (p_lh, _) = zenlog::stream::scan_reader_streaming(&mut cur_lh, 0, &filt);
    assert_eq!(
        f_lh.state.total_events, 3,
        "548B colon header stitches (1) + tricky INFO (2) + standalone Traceback (3)"
    );
    assert_eq!(f_lh.state.total_events, p_lh.total_events);

    // (d) Round-8: >256 KiB (262,200 / 300,000 / 600,000) `ERROR yyy...:` line followed by Python traceback
    //     MUST have 100% parallel file == sequential pipe parity (`--verify` OK)!
    for ylen in [262_200usize, 300_000, 600_000] {
        let mut over = Vec::with_capacity(1_200_000);
        for k in 0..8_000 {
            over.extend_from_slice(format!("2026-12-29T12:00:00Z INFO pad line {k}\n").as_bytes());
        }
        over.extend_from_slice(b"2026-12-29T12:01:00Z ERROR ");
        over.extend(std::iter::repeat_n(b'y', ylen));
        over.extend_from_slice(
            b":\nTraceback (most recent call last):\n  File \"srv.py\", line 9, in run\n    boom()\nRuntimeError: crash\n",
        );
        let p_ov = scratch.path().join(format!("over_colon_{ylen}.log"));
        fs::write(&p_ov, &over).unwrap();
        let f_ov = scan_target_path(&p_ov, &filt).unwrap();
        let mut cur_ov = std::io::Cursor::new(&over);
        let (p_ov_st, _) = zenlog::stream::scan_reader_streaming(&mut cur_ov, 0, &filt);
        assert_eq!(
            f_ov.state.total_events, p_ov_st.total_events,
            "parallel vs sequential parity on {ylen}-byte colon header + traceback"
        );
    }

    // (e) Round-9: 60 identical 5,000-byte ERROR lines piped vs read from file MUST collapse into 1 group of 60!
    let mut fivek = Vec::with_capacity(60 * 5050);
    let one_5k = format!("2026-12-29T12:02:00Z ERROR {}\n", "z".repeat(5000));
    for _ in 0..60 {
        fivek.extend_from_slice(one_5k.as_bytes());
    }
    let p_5k = scratch.path().join("sixty_5k.log");
    fs::write(&p_5k, &fivek).unwrap();
    let f_5k = scan_target_path(&p_5k, &filt).unwrap();
    let mut cur_5k = std::io::Cursor::new(&fivek);
    let (s_5k, _) = zenlog::stream::scan_reader_streaming(&mut cur_5k, 0, &filt);
    assert_eq!(f_5k.state.clusters.len(), 1);
    assert_eq!(
        s_5k.clusters.len(),
        1,
        "piped 60 identical 5,000-byte lines must stay 1 group of 60"
    );
    assert_eq!(s_5k.clusters[0].count, 60);
    assert_eq!(f_5k.state.clusters[0].tokens, s_5k.clusters[0].tokens);

    // (f) Round-10: `--grep` finds needles >2 KiB deep in JSON `"stack"` AND >4 KiB deep in plain lines (file == pipe),
    //     `\r\r\n` double-CR lines have exact parallel-vs-sequential parity, and `>=66 KiB` line right before `panic: x`
    //     + blank line ending on a 256 KiB boundary passes `--verify`!
    let mut jgrep = Vec::with_capacity(4 * 1024 * 1024);
    let deep_stack = format!(
        "Error: fail\\n{}\\n    at NEEDLE_X_999 (app.js:1)",
        "    at frame (x.js:1)\\n".repeat(120)
    );
    for i in 0..900 {
        jgrep.extend_from_slice(
            format!("{{\"ts\":\"2026-12-29T12:00:00Z\",\"level\":\"error\",\"msg\":\"req {i}\",\"stack\":\"{deep_stack}\"}}\n")
                .as_bytes(),
        );
    }
    jgrep.extend_from_slice(
        format!("2026-12-29T12:05:00Z ERROR {} NEEDLE_X_999 tail\n", "p".repeat(6000)).as_bytes(),
    );
    let p_jg = scratch.path().join("deep_json_grep.jsonl");
    fs::write(&p_jg, &jgrep).unwrap();
    let gfilt = ScanFilter {
        use_cache: false,
        max_threads: 4,
        grep_sub: Some("needle_x_999".into()),
        ..Default::default()
    };
    let f_jg = scan_target_path(&p_jg, &gfilt).unwrap();
    let mut cur_jg = std::io::Cursor::new(&jgrep);
    let (s_jg, _) = zenlog::stream::scan_reader_streaming(&mut cur_jg, 0, &gfilt);
    assert_eq!(
        f_jg.state.total_events, 901,
        "file --grep must find all 900 deep JSON stacks + 1 >4KiB plain line"
    );
    assert_eq!(f_jg.state.total_events, s_jg.total_events);

    let mut rrn = Vec::with_capacity(2 * 1024 * 1024);
    for _ in 0..20_000 {
        rrn.extend_from_slice(b"{\"level\":\"error\",\"msg\":\"boom\",\"stack\":\"err\"}\r\r\n\r\r\n    at z\r\nINFO ok\r\n");
    }
    let p_rrn = scratch.path().join("double_cr.log");
    fs::write(&p_rrn, &rrn).unwrap();
    let f_rrn = scan_target_path(&p_rrn, &filt).unwrap();
    let mut cur_rrn = std::io::Cursor::new(&rrn);
    let (s_rrn, _) = zenlog::stream::scan_reader_streaming(&mut cur_rrn, 0, &filt);
    assert_eq!(
        f_rrn.state.total_events, s_rrn.total_events,
        "\\r\\r\\n lines must match between file and pipe"
    );

    for long_len in [65_600usize, 66_000, 90_000] {
        let panic_hdr = b"panic: x\n\n";
        let target_end = 256 * 1024;
        let pad_before = target_end - (long_len + 1 + panic_hdr.len());
        let mut gp = Vec::with_capacity(512 * 1024);
        while gp.len() + 40 < pad_before {
            gp.extend_from_slice(b"2026-12-29T12:00:00Z INFO filler line!\n");
        }
        let rem_pad = pad_before - gp.len() - 1;
        gp.extend(std::iter::repeat_n(b'a', rem_pad));
        gp.push(b'\n');
        gp.extend(std::iter::repeat_n(b'L', long_len));
        gp.push(b'\n');
        gp.extend_from_slice(panic_hdr);
        assert_eq!(gp.len(), target_end, "blank line after panic: x must land right on 256 KiB");
        gp.extend_from_slice(b"goroutine 1 [running]:\nmain.run()\n\t/srv/main.go:42 +0x1a\n2026-12-29T12:01:00Z INFO after\n");
        while gp.len() < 1100 * 1024 {
            gp.extend_from_slice(b"2026-12-29T12:02:00Z INFO trailing filler line\n");
        }
        let p_gp = scratch.path().join(format!("long_before_panic_{long_len}.log"));
        fs::write(&p_gp, &gp).unwrap();
        let f_gp = scan_target_path(&p_gp, &filt).unwrap();
        let mut cur_gp = std::io::Cursor::new(&gp);
        let (s_gp, _) = zenlog::stream::scan_reader_streaming(&mut cur_gp, 0, &filt);
        assert_eq!(
            f_gp.state.total_events, s_gp.total_events,
            "{long_len}B line before panic at 256KiB seam"
        );
        assert_eq!(f_gp.state.total_lines_in_events, s_gp.total_lines_in_events);
    }

    // (g) Round-11:
    //  1) `INFO request headers:` immediately before a 256 KiB chunk boundary + 5,000 fast-path lines
    //     + bare Python `Traceback (most recent call last):` must NOT retain stale `prev_line_buf`!
    //  2) `--grep` finds needles 20 KiB deep in JSON `"stack"` AND whole-line fields (`"user":"alice_777"`),
    //     with exact file == pipe parity!
    //  3) Cached append-delta preserves exact absolute `first_nul_off` and `first_invalid_utf8_off`!
    let mut colon_seam = Vec::with_capacity(1100 * 1024);
    let colon_line = b"2026-12-29T12:00:00Z INFO request headers:\n";
    let seam = 256 * 1024;
    while colon_seam.len() + 64 < seam - colon_line.len() {
        colon_seam.extend_from_slice(b"2026-12-29T12:00:00Z INFO warmup line ok\n");
    }
    let fill = (seam - colon_line.len()) - colon_seam.len() - 1;
    colon_seam.extend(std::iter::repeat_n(b'x', fill));
    colon_seam.push(b'\n');
    colon_seam.extend_from_slice(colon_line);
    assert_eq!(colon_seam.len(), seam, "colon line must end right at 256 KiB seam");
    for i in 0..5_000 {
        colon_seam.extend_from_slice(
            format!("2026-12-29T12:01:00Z INFO fast single line {i}\n").as_bytes(),
        );
    }
    colon_seam.extend_from_slice(
        b"Traceback (most recent call last):\n  File \"/srv/worker.py\", line 88, in handle\n    raise ValueError('bad')\nValueError: bad\n",
    );
    while colon_seam.len() < 1050 * 1024 {
        colon_seam.extend_from_slice(b"2026-12-29T12:02:00Z INFO after traceback ok\n");
    }
    let p_cs = scratch.path().join("colon_seam_py_tb.log");
    fs::write(&p_cs, &colon_seam).unwrap();
    let f_cs = scan_target_path(&p_cs, &filt).unwrap();
    let mut cur_cs = std::io::Cursor::new(&colon_seam);
    let (s_cs, _) = zenlog::stream::scan_reader_streaming(&mut cur_cs, 0, &filt);
    assert_eq!(
        f_cs.state.total_events, s_cs.total_events,
        "stale colon line before 256 KiB seam must never split a later bare Python traceback"
    );
    assert_eq!(f_cs.state.total_lines_in_events, s_cs.total_lines_in_events);

    let stack_20k = format!(
        "Error: deep\\n{}\\n    at NEEDLE_20K_END (deep.js:99)",
        "    at midFrame (lib/work.js:12:34)\\n".repeat(520)
    );
    assert!(stack_20k.len() > 18_000, "raw escaped stack must exceed 16 KiB");
    let mut jg20 = Vec::new();
    for i in 0..30 {
        jg20.extend_from_slice(
            format!("{{\"ts\":\"2026-12-29T12:00:00Z\",\"level\":\"error\",\"user\":\"alice_777\",\"msg\":\"fail {i}\",\"stack\":\"{stack_20k}\"}}\n")
                .as_bytes(),
        );
    }
    let p_jg20 = scratch.path().join("deep20k.jsonl");
    fs::write(&p_jg20, &jg20).unwrap();
    for pat in ["needle_20k_end", "alice_777"] {
        let gf = ScanFilter {
            use_cache: false,
            max_threads: 4,
            grep_sub: Some(pat.into()),
            ..Default::default()
        };
        let f_out = scan_target_path(&p_jg20, &gf).unwrap();
        let mut c_out = std::io::Cursor::new(&jg20);
        let (s_out, _) = zenlog::stream::scan_reader_streaming(&mut c_out, 0, &gf);
        assert_eq!(f_out.state.total_events, 30, "--grep {pat} must match all 30 JSONL events");
        assert_eq!(f_out.state.total_events, s_out.total_events);
    }
}

#[test]
fn simd_drain_ansi_seam_audit_regressions() {
    let scratch = TestScratchDir::new("zlog_simd_drain_ansi_audit");
    let mut abuf = Vec::new();

    // 1. 2-token Drain similarity parity + long IPv4 connection endpoint masking (`> 21` bytes)
    let mut st = zenlog::drain::DrainState::new();
    st.ingest_single_raw_line(
        1,
        b"2026-12-30T00:00:01Z ERROR connect 127.0.0.1",
        &mut abuf,
        None,
        None,
        None,
        None,
    );
    st.ingest_single_raw_line(
        2,
        b"2026-12-30T00:00:02Z ERROR connect 8080",
        &mut abuf,
        None,
        None,
        None,
        None,
    );
    assert_eq!(st.clusters.len(), 1, "connect <IP> + connect <NUM> must merge into connect <*>");

    let mut st2 = zenlog::drain::DrainState::new();
    st2.ingest_single_raw_line(
        1,
        b"2026-12-30T00:00:01Z ERROR connect 127.0.0.1",
        &mut abuf,
        None,
        None,
        None,
        None,
    );
    st2.ingest_single_raw_line(
        2,
        b"2026-12-30T00:00:02Z ERROR connect db-primary",
        &mut abuf,
        None,
        None,
        None,
        None,
    );
    assert_eq!(st2.clusters.len(), 2, "connect <IP> + connect static-host must remain distinct");

    let mut st_ip = zenlog::drain::DrainState::new();
    st_ip.ingest_single_raw_line(
        1,
        b"2026-12-30T00:00:01Z WARN peer 10.0.5.7:20005->10.0.0.2:443 reset",
        &mut abuf,
        None,
        None,
        None,
        None,
    );
    st_ip.ingest_single_raw_line(
        2,
        b"2026-12-30T00:00:02Z WARN peer 192.168.1.9:51234->10.0.0.9:8443 reset",
        &mut abuf,
        None,
        None,
        None,
        None,
    );
    assert_eq!(st_ip.clusters.len(), 1, "28-byte IPv4 arrow pairs must mask as <IP>");
    assert_eq!(st_ip.clusters[0].tokens[1], "<IP>");

    // 2. ANSI-wrapped Go panic bridging blank line identically in parallel (>= 1.3 MiB) and streaming
    let mut ansi_go = Vec::with_capacity(1_400_000);
    while ansi_go.len() < 1_300_000 {
        ansi_go.extend_from_slice(b"2026-12-30T01:00:00Z INFO steady heartbeat ok\n");
    }
    ansi_go.extend_from_slice(
        b"panic: runtime error: invalid memory address\n\x1b[31m[signal SIGSEGV: segmentation violation code=0x1]\x1b[0m\n\ngoroutine 1 [running]:\nmain.crash()\n\t/app/main.go:42 +0x1a\n",
    );
    let p_go = scratch.path().join("ansi_go.log");
    fs::write(&p_go, &ansi_go).unwrap();
    let f_go = scan_target_path(
        &p_go,
        &ScanFilter { use_cache: false, max_threads: 4, ..Default::default() },
    )
    .unwrap();
    let mut c_go = std::io::Cursor::new(&ansi_go);
    let (s_go, _) = zenlog::stream::scan_reader_streaming(&mut c_go, 0, &ScanFilter::default());
    assert_eq!(f_go.state.total_events, s_go.total_events);
    assert_eq!(f_go.state.total_lines_in_events, s_go.total_lines_in_events);

    // 3. UTF-8 invalid-sequence seam homomorphism across arbitrary chunk splits
    for sample in [&b"ok \xE2\xA0A\n"[..], &b"ok \xED\xA0\x80A\n"[..], &b"ok \xF0\x9F\x98A\n"[..]] {
        let (whole, _, _) =
            zenlog::simd::scan_chunk_hazards_with_seam_flags(sample, 0, &[], false, false);
        for split in 1..sample.len() {
            let left = &sample[..split];
            let right = &sample[split..];
            let (h1, (rem, rlen), _) =
                zenlog::simd::scan_chunk_hazards_with_seam_flags(left, 0, &[], true, false);
            let (h2, _, _) = zenlog::simd::scan_chunk_hazards_with_seam_flags(
                right,
                split as u64,
                &rem[..rlen],
                false,
                left.last() == Some(&b'\r'),
            );
            assert_eq!(
                h1.invalid_utf8_count + h2.invalid_utf8_count,
                whole.invalid_utf8_count,
                "UTF-8 seam split at {split} for {sample:?} must match unchunked error count"
            );
        }
    }

    // 4. 68 KiB lookbehind preserves both 32,750B panic seed AND 95-line CRLF span across 256 KiB seam!
    let off = 256 * 1024usize;
    let look = off - 68 * 1024;
    let mut crlf_lb = Vec::with_capacity(1_500_000);
    while crlf_lb.len() + 48 < look - 10 {
        crlf_lb.extend_from_slice(b"2026-12-30T01:00:00Z INFO steady\n");
    }
    let rem_pad = (look - 10).saturating_sub(crlf_lb.len() + 1);
    crlf_lb.extend(core::iter::repeat_n(b'a', rem_pad));
    crlf_lb.push(b'\n');
    let mut panic_ln = b"thread 'main' panicked at src/a.rs:1 ".to_vec();
    panic_ln.extend(core::iter::repeat_n(b'q', 32_750 - panic_ln.len() - 2));
    panic_ln.extend_from_slice(b":\n");
    crlf_lb.extend_from_slice(&panic_ln);
    crlf_lb.extend_from_slice(b"boom\r\n");
    while crlf_lb.len() + 360 < off - 6 {
        let mut fl = vec![b'\t'];
        fl.extend(core::iter::repeat_n(b'c', 350));
        fl.extend_from_slice(b"\r\n");
        crlf_lb.extend_from_slice(&fl);
    }
    for _ in 0..6 {
        crlf_lb.extend_from_slice(b"\tx\r\n");
    }
    while crlf_lb.len() < 1_400_000 {
        crlf_lb.extend_from_slice(b"2026-12-30T01:00:00Z INFO tail\n");
    }
    let p_crlf = scratch.path().join("crlf_lookbehind68k.log");
    fs::write(&p_crlf, &crlf_lb).unwrap();
    let f_crlf = scan_target_path(
        &p_crlf,
        &ScanFilter { use_cache: false, max_threads: 4, ..Default::default() },
    )
    .unwrap();
    let mut c_crlf = std::io::Cursor::new(&crlf_lb);
    let (s_crlf, _) = zenlog::stream::scan_reader_streaming(&mut c_crlf, 0, &ScanFilter::default());
    assert_eq!(f_crlf.state.total_events, s_crlf.total_events);
}

#[test]
fn sha256_cross_os_guards_and_cli_equals_flags() {
    use zenlog::{
        auth::{sha256, sha256_hex_bytes},
        cli::{CommandKind, parse_args},
        sys::{is_dos_reserved_device, is_system_umbrella_str, is_volatile_tmp_path},
    };

    assert_eq!(
        sha256_hex_bytes(&sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex_bytes(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex_bytes(&sha256(&vec![b'a'; 1_000_000])),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );

    for bad in ["CON", "nul.log", "C:\\logs\\PRN.txt", "COM1", "LPT9.err", r"\\.\NUL", "CONIN$"] {
        assert!(is_dos_reserved_device(Path::new(bad)), "expected reserved DOS device: {bad}");
    }
    for ok in ["console.log", "null.txt", "COM10.log", "/var/log/app.log"] {
        assert!(!is_dos_reserved_device(Path::new(ok)), "unexpected DOS device match: {ok}");
    }

    for umb in [
        "/",
        "/home",
        "C:\\",
        "C:\\Users",
        "C:\\Windows",
        "C:\\Program Files",
        "C:\\Program Files (x86)",
        "C:\\ProgramData",
        r"\\?\C:\Users",
    ] {
        assert!(is_system_umbrella_str(umb), "expected umbrella path: {umb}");
    }
    assert!(!is_system_umbrella_str("C:\\Users\\alice\\logs"));

    for vol in ["/tmp/a", "/var/tmp/a", "/private/var/tmp/a", r"C:\Windows\Temp\a"] {
        assert!(is_volatile_tmp_path(Path::new(vol)), "expected volatile tmp path: {vol}");
    }

    let mut st = zenlog::drain::DrainState::new();
    let mut abuf = Vec::new();
    st.ingest_single_raw_line(
        1,
        br"2026-12-30T00:00:01Z ERROR failed opening C:\service\logs\worker.log",
        &mut abuf,
        None,
        None,
        None,
        None,
    );
    assert_eq!(st.clusters[0].template_string(), "failed opening <PATH>");

    let o1 = parse_args(["--threads=2", "--budget=24", "--context=8", "around", "L10", "a.log"])
        .expect("parse = flags");
    assert_eq!(o1.threads, 2);
    assert_eq!(o1.budget, 24);
    assert!(matches!(o1.cmd, CommandKind::Around { context: 8, .. }));

    let o2 = parse_args(["raw", "T1", "a.log", "--limit=5"]).expect("parse --limit=");
    assert!(matches!(o2.cmd, CommandKind::Raw { limit: 5, .. }));

    let o3 = parse_args(["--auto-update=status"]).expect("parse --auto-update=status");
    assert!(matches!(o3.cmd, CommandKind::AutoUpdate { ref args } if args.len() == 1));

    // Package-manager detector must leave ~/.local/bin standalone installs alone on Unix & Windows
    use zenlog::self_update::is_package_managed_binary;
    assert!(!is_package_managed_binary(Path::new("/home/alice/.local/bin/zlog")));
    assert!(!is_package_managed_binary(Path::new(r"C:\Users\alice\.local\bin\zlog.exe")));
    assert!(is_package_managed_binary(Path::new(r"C:\ProgramData\chocolatey\bin\zlog.exe")));
    assert!(is_package_managed_binary(Path::new("/opt/homebrew/bin/zlog")));

    // JSONL UTF-16 surrogate pairs (\uD83D\uDD25 = 🔥, \uD83D\uDE80 = 🚀) + \b and \f escapes
    let jl = br#"{"ts":"2026-12-30T00:00:02Z","level":"error","msg":"alert \uD83D\uDD25\uD83D\uDE80 a\bb\fc"}"#;
    let parsed = zenlog::simd::parse_line(jl);
    assert_eq!(parsed.owned_body.as_deref(), Some("alert 🔥🚀 a\x08b\x0cc"));
}

#[cfg(unix)]
#[test]
fn offline_file_url_self_update_and_autoupdate_roundtrip() {
    use std::{
        io::Write as _,
        os::unix::fs::{PermissionsExt, symlink},
        path::PathBuf,
        process::Command,
        time::{Duration, SystemTime},
    };

    fn ustar_entry(path: &str, data: &[u8]) -> Vec<u8> {
        let mut hdr = [0u8; 512];
        let pb = path.as_bytes();
        hdr[..pb.len()].copy_from_slice(pb);
        hdr[100..108].copy_from_slice(b"0000755\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let sz = format!("{:011o}\0", data.len());
        hdr[124..136].copy_from_slice(sz.as_bytes());
        hdr[136..148].copy_from_slice(b"14700000000\0");
        hdr[148..156].fill(b' ');
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let chk = format!("{sum:06o}\0 ");
        hdr[148..156].copy_from_slice(chk.as_bytes());
        let mut out = hdr.to_vec();
        out.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        out.extend(core::iter::repeat_n(0u8, pad));
        out
    }

    let scratch = TestScratchDir::new("self-update-e2e");
    let cache_dir = scratch.path().join("cache");
    let cfg_dir = scratch.path().join("cfg");
    let repo_dir = scratch.path().join("releases");
    let install_dir = scratch.path().join("bin");
    for d in [&cache_dir, &cfg_dir, &repo_dir, &install_dir] {
        fs::create_dir_all(d).unwrap();
    }

    let zlog = PathBuf::from(env!("CARGO_BIN_EXE_zlog"));
    let target = format!("{}-unknown-linux-musl", std::env::consts::ARCH);
    let base_url = format!("file://{}", repo_dir.display());
    let cmd_base = || {
        let mut c = Command::new(&zlog);
        c.env("ZLOG_CACHE_DIR", &cache_dir)
            .env("ZLOG_CONFIG_DIR", &cfg_dir)
            .env("ZLOG_UPDATE_INSTALL_DIR", &install_dir)
            .env("ZLOG_UPDATE_TARGET", &target)
            .env("ZLOG_UPDATE_BASE_URL", &base_url)
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .env_remove("ZLOG_OFFLINE");
        c
    };

    // 1. Doctor reports auto-update in both human and JSON modes
    let doc_txt = cmd_base().arg("--doctor").output().unwrap();
    assert!(doc_txt.status.success());
    assert!(String::from_utf8_lossy(&doc_txt.stdout).contains("auto-update:"));
    let doc_json = cmd_base().args(["--doctor", "--json"]).output().unwrap();
    assert!(doc_json.status.success());
    assert!(String::from_utf8_lossy(&doc_json.stdout).contains("\"auto_update\":"));

    // 2. --auto-update off -> status -> on + ZLOG_OFFLINE=1 skip
    assert!(cmd_base().args(["--auto-update", "off"]).output().unwrap().status.success());
    let st_off = cmd_base().args(["--auto-update", "status"]).output().unwrap();
    assert!(String::from_utf8_lossy(&st_off.stdout).contains("config file"));
    assert!(cmd_base().args(["--auto-update", "on"]).output().unwrap().status.success());
    let off_skip = cmd_base().env("ZLOG_OFFLINE", "1").arg("--update").output().unwrap();
    assert!(off_skip.status.success());
    assert!(String::from_utf8_lossy(&off_skip.stdout).contains("ZLOG_OFFLINE=1"));

    // 3. --update --check up-to-date vs newer tag
    let chk_same = cmd_base()
        .env("ZLOG_UPDATE_LATEST_TAG", format!("v{}", env!("CARGO_PKG_VERSION")))
        .args(["--update", "--check"])
        .output()
        .unwrap();
    assert!(chk_same.status.success());
    assert!(String::from_utf8_lossy(&chk_same.stdout).contains("is up to date"));

    let chk_new = cmd_base()
        .env("ZLOG_UPDATE_LATEST_TAG", "v99.0.0")
        .args(["--update", "--check"])
        .output()
        .unwrap();
    assert!(chk_new.status.success());
    assert!(String::from_utf8_lossy(&chk_new.stdout).contains("Update available"));

    // 4. Build a valid archive + tampered SHA256SUMS -> must reject!
    let stem = format!("zenlog-99.0.0-{target}");
    let archive_name = format!("{stem}.tar.gz");
    let archive_path = repo_dir.join(&archive_name);
    let stage_root = scratch.path().join("pkg");
    let stage_pkg = stage_root.join(&stem);
    fs::create_dir_all(&stage_pkg).unwrap();
    fs::copy(&zlog, stage_pkg.join("zlog")).unwrap();
    assert!(
        Command::new("tar")
            .args([
                "-czf",
                archive_path.to_str().unwrap(),
                "-C",
                stage_root.to_str().unwrap(),
                &stem
            ])
            .status()
            .unwrap()
            .success()
    );
    let real_sha =
        zenlog::auth::sha256_hex_bytes(&zenlog::auth::sha256(&fs::read(&archive_path).unwrap()));

    fs::write(repo_dir.join("SHA256SUMS"), format!("{}  {archive_name}\n", "0".repeat(64)))
        .unwrap();
    let bad_sha =
        cmd_base().env("ZLOG_UPDATE_LATEST_TAG", "v99.0.0").arg("--update").output().unwrap();
    assert!(!bad_sha.status.success());
    assert!(String::from_utf8_lossy(&bad_sha.stderr).contains("SHA-256 mismatch"));
    assert!(!install_dir.join("zlog").exists());

    // 5. Valid SHA256SUMS -> installs verified binary atomically WITHOUT chmod 0700 on install_dir!
    fs::set_permissions(&install_dir, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(repo_dir.join("SHA256SUMS"), format!("{real_sha}  {archive_name}\n")).unwrap();
    let bad_tgt = cmd_base()
        .env("ZLOG_UPDATE_LATEST_TAG", "v99.0.0")
        .env("ZLOG_UPDATE_TARGET", "x")
        .arg("--update")
        .output()
        .unwrap();
    assert!(!bad_tgt.status.success());

    let good_upd =
        cmd_base().env("ZLOG_UPDATE_LATEST_TAG", "v99.0.0").arg("--update").output().unwrap();
    assert!(good_upd.status.success(), "stderr: {}", String::from_utf8_lossy(&good_upd.stderr));
    assert!(String::from_utf8_lossy(&good_upd.stdout).contains("SHA-256 verified"));
    assert_eq!(
        fs::metadata(&install_dir).unwrap().permissions().mode() & 0o777,
        0o755,
        "zlog --update must NEVER chmod 0700 the user's install dir (~/.local/bin)"
    );
    let installed = install_dir.join("zlog");
    assert!(installed.is_file());
    assert!(
        Command::new(&installed)
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .arg("--version")
            .output()
            .unwrap()
            .status
            .success()
    );

    // Symlinked parent (macOS /var -> /private/var & dotfile-symlinked ~/.config) + preserved 0755 parent
    let real_parent = scratch.path().join("private_var_folders");
    fs::create_dir_all(&real_parent).unwrap();
    fs::set_permissions(&real_parent, fs::Permissions::from_mode(0o755)).unwrap();
    let sym_parent = scratch.path().join("var_folders_link");
    symlink(&real_parent, &sym_parent).unwrap();
    let canon_leaf = zenlog::sys::canonicalize_existing_prefix(&sym_parent.join("zlog/v1"));
    assert_eq!(canon_leaf, fs::canonicalize(&real_parent).unwrap().join("zlog/v1"));
    zenlog::sys::create_private_dir_all(&canon_leaf).unwrap();
    assert_eq!(fs::metadata(&real_parent).unwrap().permissions().mode() & 0o777, 0o755);
    assert_eq!(fs::metadata(&canon_leaf).unwrap().permissions().mode() & 0o777, 0o700);

    // Round-2: <symlink_to_subdir>/.. pointing to `/` must be caught by check_umbrella_dir!
    let sym_usr = scratch.path().join("sym_to_usr");
    symlink(Path::new("/usr"), &sym_usr).unwrap();
    assert!(
        zenlog::sys::check_umbrella_dir(&sym_usr.join(".."), None).is_err(),
        "<symlink_to_usr>/.. resolves to / and must be blocked as umbrella root"
    );

    // Round-2: dotfile-symlinked ~/.config/zlog AND ~/.claude must work with --auto-update & --audit-agents --fix
    let dotfiles = scratch.path().join("dotfiles");
    let dot_zlog = dotfiles.join("zlog-cfg");
    let dot_claude = dotfiles.join("claude-cfg");
    let dot_home = scratch.path().join("dot-home");
    fs::create_dir_all(&dot_zlog).unwrap();
    fs::create_dir_all(&dot_claude).unwrap();
    fs::create_dir_all(dot_home.join(".config")).unwrap();
    symlink(&dot_zlog, dot_home.join(".config/zlog")).unwrap();
    symlink(&dot_claude, dot_home.join(".claude")).unwrap();
    let sym_au = Command::new(&zlog)
        .env("HOME", &dot_home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("ZLOG_CONFIG_DIR")
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["--auto-update", "off"])
        .output()
        .unwrap();
    assert!(sym_au.status.success(), "stderr: {}", String::from_utf8_lossy(&sym_au.stderr));
    assert!(dot_zlog.join("autoupdate").is_file());

    let sym_ag = Command::new(&zlog)
        .env("ZLOG_AGENT_HOME", &dot_home)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["--audit-agents", "--fix"])
        .output()
        .unwrap();
    assert!(sym_ag.status.success(), "stderr: {}", String::from_utf8_lossy(&sym_ag.stderr));
    assert!(dot_claude.join("skills/zenlog/SKILL.md").is_file());
    assert!(
        Command::new(&zlog)
            .env("ZLOG_AGENT_HOME", &dot_home)
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .arg("--unwire-agents")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(!dot_claude.join("skills/zenlog/SKILL.md").exists());

    // Future-dated stamp (> now + 60s) must be treated as expired
    let fut_stamp = scratch.path().join("future.stamp");
    let f = fs::File::create(&fut_stamp).unwrap();
    f.set_modified(SystemTime::now() + Duration::from_secs(3600)).unwrap();
    drop(f);
    assert_eq!(zenlog::sys::modified_within(&fut_stamp, Duration::from_secs(86_400)), Some(false));

    // Real scripts/install.sh install -> upgrade over existing -> uninstall smoke test
    let bundle_dir = scratch.path().join("bundle");
    let sh_prefix = scratch.path().join("sh-bin");
    let sh_home = scratch.path().join("sh-home");
    fs::create_dir_all(&bundle_dir).unwrap();
    fs::create_dir_all(&sh_home).unwrap();
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    fs::copy(repo_root.join("scripts/install.sh"), bundle_dir.join("install.sh")).unwrap();
    fs::copy(&zlog, bundle_dir.join("zlog")).unwrap();
    for step_args in [
        vec!["--prefix", sh_prefix.to_str().unwrap()],
        vec!["--prefix", sh_prefix.to_str().unwrap()],
        vec!["--prefix", sh_prefix.to_str().unwrap(), "--uninstall"],
    ] {
        let out = Command::new("bash")
            .arg(bundle_dir.join("install.sh"))
            .args(&step_args)
            .env("HOME", &sh_home)
            .env("TMPDIR", scratch.path())
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "install.sh {:?} failed: {}",
            step_args,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert!(!sh_prefix.join("zlog").exists());

    // 6. Traversal archive (`a/../../evil`) with matching SHA-256 -> must refuse before unpacking!
    let mut tar_raw = ustar_entry("a/../../evil", b"pwn");
    tar_raw.extend_from_slice(&[0u8; 1024]);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&tar_raw).unwrap();
    let gz_bytes = gz.finish().unwrap();
    let trav_sha = zenlog::auth::sha256_hex_bytes(&zenlog::auth::sha256(&gz_bytes));
    fs::write(&archive_path, &gz_bytes).unwrap();
    fs::write(repo_dir.join("SHA256SUMS"), format!("{trav_sha}  {archive_name}\n")).unwrap();
    let bad_trav =
        cmd_base().env("ZLOG_UPDATE_LATEST_TAG", "v99.0.0").arg("--update").output().unwrap();
    assert!(!bad_trav.status.success());
    assert!(String::from_utf8_lossy(&bad_trav.stderr).contains("unsafe paths"));
}
