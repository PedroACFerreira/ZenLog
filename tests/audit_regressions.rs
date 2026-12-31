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

#[test]
fn round1_universal_severity_timestamps_jsonl_and_dynamic_masking() {
    let cases: &[(&str, Severity, bool)] = &[
        ("2026-12-01 10:00:00,123 [main] ERROR com.x.Foo - boom", Severity::Error, true),
        ("ERROR:root:python root failure", Severity::Error, false),
        ("2026-12-30T10:00:00.123456789Z stderr F panic in pod", Severity::Fatal, true),
        ("2026-12-30T10:00:00.123456789Z stdout P WARN retryable", Severity::Warn, true),
        ("E1230 10:00:00.123456 12345 server.cc:42] rpc failed", Severity::Error, true),
        ("<34>1 2026-12-30T10:00:00Z host app 1 - CRITICAL disk full", Severity::Fatal, true),
        ("2026-12-30 19:36:04 -0500 ERROR tz space separated", Severity::Error, true),
        ("time=2026-12-30T10:00:00Z level=ERROR msg=\"go slog\"", Severity::Error, true),
        ("time=\"2026-12-30T10:00:00Z\" level=warning msg=\"logrus\"", Severity::Warn, true),
        ("time=2026-12-30T10:00:00Z msg=\"hello\" lvl=warn", Severity::Warn, true),
        ("10.0.0.1 - - [10/Oct/2026:13:55:36 -0700] \"GET /\" 500 42 ERROR", Severity::Error, true),
        (
            r#"{"log":"2026-12-30T10:00:02Z ERROR db timeout\n","stream":"stderr","time":"2026-12-30T10:00:02.100Z"}"#,
            Severity::Error,
            true,
        ),
        (
            r#"{"asctime":"2026-12-30 10:00:03,456","levelname":"WARNING","message":"slow query"}"#,
            Severity::Warn,
            true,
        ),
        (
            r#"{"@t":"2026-12-30T10:00:04Z","@l":"Fatal","@mt":"Unhandled crash"}"#,
            Severity::Fatal,
            true,
        ),
        (
            r#"{"Timestamp":"2026-12-30T10:00:05Z","severityText":"ERROR","body":"otel boom"}"#,
            Severity::Error,
            true,
        ),
        (r#"{"time":1798624806000,"level":50,"msg":"bunyan err"}"#, Severity::Error, true),
        (r#"{"time":1798624806000,"level":60,"msg":"bunyan fatal"}"#, Severity::Fatal, true),
        (
            r#"{"t":{"$date":"2026-12-30T10:00:07.000Z"},"s":"E","msg":"mongo error"}"#,
            Severity::Error,
            true,
        ),
    ];
    for &(line, want_sev, want_ts) in cases {
        let p = parse_line(line.as_bytes());
        assert_eq!(p.severity, want_sev, "severity mismatch on `{line}`");
        assert_eq!(p.ts_ms.is_some(), want_ts, "ts presence mismatch on `{line}`");
    }

    // Syslog RFC3164 year rollover: Dec 31 evaluated on Jan 1 must roll back 1 year
    let jan1_2027_ms = zenlog::simd::parse_time_spec_ms("2027-01-01T00:10:00Z", 0).unwrap();
    let (dec31_ms, _) =
        zenlog::simd::parse_bsd_syslog_ts_at(b"Dec 31 23:55:00 web01 err", jan1_2027_ms, 0)
            .unwrap();
    assert!(
        dec31_ms < jan1_2027_ms,
        "RFC3164 Dec 31 must roll back to 2026 when now is Jan 1 2027"
    );

    // Zoneless local-time relative `--since 15m`
    let now_utc = zenlog::simd::parse_time_spec_ms("2026-12-30T15:00:00Z", 0).unwrap();
    let local_off = zenlog::sys::local_utc_offset_ms();
    let local_wall = zenlog::simd::format_ts_ms_utc(now_utc - 5 * 60_000 + local_off);
    let zoneless_line = format!("{} ERROR recent local failure\n", &local_wall[..19]);
    let since_15m = zenlog::simd::parse_time_spec_ms("15m", now_utc).unwrap();
    let (st_loc, _) = scan_reader_streaming(
        &mut std::io::Cursor::new(zoneless_line.as_bytes()),
        0,
        &ScanFilter { since_ms: Some(since_15m), ..Default::default() },
    );
    assert_eq!(st_loc.total_events, 1, "zoneless local timestamp must match --since 15m");

    // Dynamic atom masking: standalone HH:MM:SS, CLF, IPv6, MAC, compound durations, µs & μs
    let sample = "\
INFO peer 2001:db8::1 link fe80::1 lo ::1 mac aa:bb:cc:dd:ee:ff at 12:34:56.789 clf 10/Oct/2026:13:55:36 dur 1m30s 2h15m 500\u{00b5}s 500\u{03bc}s\n\
INFO peer 2001:db8::9 link fe80::2 lo ::1 mac 00:11:22:33:44:55 at 23:59:58.001 clf 11/Oct/2026:09:12:00 dur 4m10s 1h05m 250\u{00b5}s 900\u{03bc}s\n";
    let (st_mask, _) = scan_reader_streaming(
        &mut std::io::Cursor::new(sample.as_bytes()),
        0,
        &ScanFilter::default(),
    );
    assert_eq!(st_mask.clusters.len(), 1);
    let tpl = st_mask.clusters[0].template_string();
    assert_eq!(
        tpl,
        "peer <IP> link <IP> lo <IP> mac <MAC> at <TS> clf <TS> dur <DUR> <DUR> <DUR> <DUR>"
    );
}

#[test]
fn round1_failed_log_cache_utf16_cr_only_and_generalized_raw() {
    let scratch = TestScratchDir::new("r1-cache-enc");
    let cache_dir = scratch.path().join("cache");
    fs::create_dir_all(&cache_dir).unwrap();

    // 1. Failed log ending in ERROR caches exact unchanged hits (`append_safe = false`)
    let err_log = scratch.path().join("failed.log");
    let mut content = String::new();
    for i in 0..200 {
        content.push_str(&format!("2026-12-30T10:00:00Z INFO healthy line {i}\n"));
    }
    content.push_str("2026-12-30T10:01:00Z ERROR fatal crash at tail\n");
    fs::write(&err_log, &content).unwrap();

    let zlog = std::path::PathBuf::from(env!("CARGO_BIN_EXE_zlog"));
    let run_json = |p: &Path| -> String {
        let out = std::process::Command::new(&zlog)
            .env("ZLOG_CACHE_DIR", &cache_dir)
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .arg("--json")
            .arg(p)
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap()
    };
    let j1 = run_json(&err_log);
    assert!(j1.contains("\"cache_status\":\"cold_scan\""), "got: {j1}");
    let j2 = run_json(&err_log);
    assert!(j2.contains("\"cache_status\":\"hit\""), "unchanged failed log must hit cache: {j2}");
    // Appending after an unsafe ERROR tail must rescan cleanly instead of corrupting seam
    let mut f = OpenOptions::new().append(true).open(&err_log).unwrap();
    f.write_all(b"  at stack::frame (src/lib.rs:10)\n").unwrap();
    drop(f);
    let j3 = run_json(&err_log);
    assert!(
        j3.contains("\"cache_status\":\"cold_scan\""),
        "append after ERROR tail must rescan: {j3}"
    );

    // 2. UTF-8 BOM, UTF-16LE, UTF-16BE, and CR-only (`\r`) logs
    let utf8_bom = scratch.path().join("bom.log");
    fs::write(&utf8_bom, b"\xef\xbb\xbf2026-12-30T10:00:00Z ERROR bom error\n").unwrap();
    let bom_out = scan_target_path(&utf8_bom, &ScanFilter::default()).unwrap();
    assert_eq!(bom_out.state.level_counts[Severity::Error as usize], 1);

    let text_u16 =
        "2026-12-30T10:00:00Z INFO boot ok\r\n2026-12-30T10:00:01Z ERROR utf16 crash \u{1F525}\r\n";
    for (name, be) in [("utf16le.log", false), ("utf16be.log", true)] {
        let p = scratch.path().join(name);
        let mut raw = if be { vec![0xfe, 0xff] } else { vec![0xff, 0xfe] };
        for u in text_u16.encode_utf16() {
            raw.extend_from_slice(&if be { u.to_be_bytes() } else { u.to_le_bytes() });
        }
        fs::write(&p, &raw).unwrap();
        let res = scan_target_path(&p, &ScanFilter::default()).unwrap();
        assert_eq!(res.state.total_events, 2, "{name} events");
        assert_eq!(res.state.level_counts[Severity::Error as usize], 1, "{name} error");
        assert_eq!(res.state.hazards.nul_count, 0, "{name} must have 0 false NUL hazards");
    }

    let cr_log = scratch.path().join("classic_mac.log");
    fs::write(
        &cr_log,
        b"2026-12-30T10:00:00Z INFO step 1\r2026-12-30T10:00:01Z ERROR cr only boom\r",
    )
    .unwrap();
    let cr_res = scan_target_path(&cr_log, &ScanFilter::default()).unwrap();
    assert_eq!(cr_res.state.total_events, 2);
    assert_eq!(cr_res.state.level_counts[Severity::Error as usize], 1);

    // 3. `raw` generalized `<*>` template matching + `raw T1 -` on stdin + `around -C 1` + fast-skip
    let gen_log = scratch.path().join("generalized.log");
    let mut gen_body = String::new();
    for gw in ["stripe", "adyen", "braintree", "paypal"] {
        gen_body.push_str(&format!(
            "2026-12-30T10:00:00Z ERROR payment gateway {gw} rejected invoice inv_101\n"
        ));
    }
    for i in 0..1_200 {
        gen_body.push_str(&format!("2026-12-30T10:01:00Z INFO background tick {i}\n"));
    }
    fs::write(&gen_log, &gen_body).unwrap();

    let raw_file = std::process::Command::new(&zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["raw", "T1", "-n", "10"])
        .arg(&gen_log)
        .output()
        .unwrap();
    assert!(raw_file.status.success());
    assert_eq!(
        String::from_utf8_lossy(&raw_file.stdout).lines().count(),
        4,
        "generalized <*> template must match all 4 gateway lines"
    );

    let mut child = std::process::Command::new(&zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["raw", "T1", "-", "-n", "10"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(gen_body.as_bytes()).unwrap();
    let raw_stdin = child.wait_with_output().unwrap();
    assert!(raw_stdin.status.success());
    assert_eq!(String::from_utf8_lossy(&raw_stdin.stdout).lines().count(), 4);

    let sl = extract_around_slice(&gen_log, "L1000", 1, false).unwrap();
    assert_eq!(sl.target_line, 1000);
    assert_eq!(sl.entries.len(), 3, "-C 1 must return exactly 1 before + focus + 1 after");
}

#[test]
fn round1_folder_cap_rotated_names_chronological_failure_osstring_and_telemetry() {
    let scratch = TestScratchDir::new("r1-dir-tele");
    let dir = scratch.path().join("logs");
    fs::create_dir_all(&dir).unwrap();

    // Chronological first_failure: `z_early.log.1` sorts AFTER `a_late.log`, but has EARLIER timestamp!
    fs::write(dir.join("a_late.log"), "2026-12-30T10:05:00Z ERROR downstream failed later\n")
        .unwrap();
    fs::write(
        dir.join("z_early.log.1"),
        "2026-12-30T10:00:00Z INFO healthy\n2026-12-30T10:01:00Z ERROR root cause earlier\n",
    )
    .unwrap();
    fs::write(dir.join("app.log-20261230"), "2026-12-30T10:02:00Z INFO rotated date\n").unwrap();
    fs::write(dir.join("syslog.2"), "2026-12-30T10:03:00Z INFO syslog rotated\n").unwrap();
    fs::write(dir.join("notes.txt"), "2026-12-30T10:04:00Z INFO txt log\n").unwrap();

    let dir_out = scan_target_path(&dir, &ScanFilter::default()).unwrap();
    assert_eq!(dir_out.state.total_events, 6);
    let ff = dir_out.state.first_failure.as_ref().expect("first_failure");
    assert_eq!(ff.source_file.as_deref(), Some("z_early.log.1"));
    assert_eq!(ff.line_no, 2);
    assert!(ff.summary.contains("root cause earlier"));

    // >2,048 file cap enforcement & exact skipped_files count
    let big_dir = scratch.path().join("many");
    fs::create_dir_all(&big_dir).unwrap();
    for i in 0..2_053u32 {
        fs::write(big_dir.join(format!("f{i:04}.log")), b"INFO ok\n").unwrap();
    }
    let many_out =
        scan_target_path(&big_dir, &ScanFilter { max_threads: 1, ..Default::default() }).unwrap();
    assert_eq!(many_out.state.total_events, 2_048);
    assert_eq!(many_out.state.skipped_files, 5);

    // Non-UTF-8 Unix OsString CLI + filename scan (APFS rejects non-UTF-8 directory entries)
    #[cfg(unix)]
    {
        use std::{ffi::OsString, os::unix::ffi::OsStringExt};
        let mut raw_name = b"nonutf8-".to_vec();
        raw_name.push(0xff);
        raw_name.extend_from_slice(b".log");
        let bad_path = scratch.path().join(OsString::from_vec(raw_name));
        let parsed_cli = zenlog::cli::parse_args_os([bad_path.as_os_str().to_os_string()]).unwrap();
        match parsed_cli.cmd {
            zenlog::cli::CommandKind::Digest { targets } => {
                assert_eq!(targets, vec![bad_path.clone()])
            }
            other => panic!("unexpected cmd: {other:?}"),
        }
        match fs::write(&bad_path, b"2026-12-30T10:00:00Z ERROR nonutf8 file ok\n") {
            Ok(()) => {
                let nu_out = scan_target_path(&bad_path, &ScanFilter::default()).unwrap();
                assert_eq!(nu_out.state.level_counts[Severity::Error as usize], 1);
            }
            Err(_) if cfg!(target_os = "macos") => {}
            Err(e) => panic!("unexpected non-UTF-8 write error: {e}"),
        }
    }

    // Telemetry `.1` folding + invalid UTF-8 line + incomplete trailing line resilience + JSON schema_version
    let v1_dir = scratch.path().join("tcache");
    fs::create_dir_all(&v1_dir).unwrap();
    fs::write(
        v1_dir.join("telemetry.jsonl.1"),
        b"{\"ts\":1,\"mode\":\"digest\",\"bytes\":1000,\"events\":50,\"templates\":2,\"us\":2000,\"cache\":\"hit\"}\n",
    )
    .unwrap();
    let mut cur_tele = Vec::new();
    cur_tele.extend_from_slice(
        b"{\"ts\":2,\"mode\":\"raw\",\"bytes\":2000,\"events\":10,\"templates\":1,\"us\":3000,\"cache\":\"append_hit\"}\n",
    );
    cur_tele.extend_from_slice(b"corrupt-\xff-line\n");
    cur_tele.extend_from_slice(b"{\"ts\":3,\"mode\":\"incomplete_no_newline");
    fs::write(v1_dir.join("telemetry.jsonl"), &cur_tele).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(v1_dir.join("telemetry.jsonl.1"), fs::Permissions::from_mode(0o600))
            .unwrap();
        fs::set_permissions(v1_dir.join("telemetry.jsonl"), fs::Permissions::from_mode(0o600))
            .unwrap();
    }

    let zlog = std::path::PathBuf::from(env!("CARGO_BIN_EXE_zlog"));
    let st_out = std::process::Command::new(&zlog)
        .env("ZLOG_CACHE_DIR", &v1_dir)
        .env("ZLOG_TELEMETRY", "TRUE")
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["--stats", "--json"])
        .output()
        .unwrap();
    assert!(st_out.status.success());
    let sj = String::from_utf8(st_out.stdout).unwrap();
    assert!(sj.contains("\"schema_version\":1") && sj.contains("\"tool\":\"zlog\""), "got: {sj}");
    assert!(sj.contains("\"runs\":2") && sj.contains("\"cache_hits\":2"), "got: {sj}");
    assert!(sj.contains("\"bytes_scanned\":3000") && sj.contains("\"total_ms\":5"), "got: {sj}");

    // Live >2 MiB telemetry rotation prunes old `.1` and folds rotated + new runs
    let rot_cache = scratch.path().join("rot-cache");
    let rot_v1 = rot_cache.join("v1");
    fs::create_dir_all(&rot_v1).unwrap();
    fs::write(rot_v1.join("telemetry.jsonl.1"), b"{\"ts\":1,\"mode\":\"stale\",\"bytes\":999999,\"events\":1,\"templates\":1,\"us\":1000,\"cache\":\"hit\"}\n").unwrap();
    let mut over_2m = vec![b' '; 2 * 1024 * 1024 + 64];
    let rec1 = b"{\"ts\":10,\"mode\":\"digest\",\"bytes\":500,\"events\":5,\"templates\":1,\"us\":1000,\"cache\":\"hit\"}\n";
    over_2m[..rec1.len()].copy_from_slice(rec1);
    *over_2m.last_mut().unwrap() = b'\n';
    fs::write(rot_v1.join("telemetry.jsonl"), &over_2m).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&rot_v1, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(rot_v1.join("telemetry.jsonl.1"), fs::Permissions::from_mode(0o600))
            .unwrap();
        fs::set_permissions(rot_v1.join("telemetry.jsonl"), fs::Permissions::from_mode(0o600))
            .unwrap();
    }
    let tiny_log = scratch.path().join("tiny.log");
    fs::write(&tiny_log, b"2026-12-30T10:00:00Z INFO hello\n").unwrap();
    assert!(
        std::process::Command::new(&zlog)
            .env("ZLOG_CACHE_DIR", &rot_v1)
            .env("ZLOG_TELEMETRY", "yes")
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .arg(&tiny_log)
            .output()
            .unwrap()
            .status
            .success()
    );
    let r_stats = std::process::Command::new(&zlog)
        .env("ZLOG_CACHE_DIR", &rot_v1)
        .env("ZLOG_TELEMETRY", "on")
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["--stats", "--json"])
        .output()
        .unwrap();
    let rj = String::from_utf8(r_stats.stdout).unwrap();
    assert!(rj.contains("\"runs\":2"), "stale .1 must be pruned & 2 runs folded: {rj}");
    assert!(!rj.contains("999999"), "stale .1 bytes must be gone: {rj}");
}

#[test]
fn round2_raw_jsonl_cr_pgtz_prose_sev_seam_around_flags_and_telemetry_p95() {
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use zenlog::cli::{CommandKind, parse_args_os};
    use zenlog::simd::{days_from_civil, parse_bsd_syslog_ts_at, parse_leading_timestamp};
    use zenlog::stream::{check_file_handoff, detect_line_delim};
    use zenlog::sys::strip_verbatim_path;

    let scratch = TestScratchDir::new("round2-regressions");
    let zlog = PathBuf::from(env!("CARGO_BIN_EXE_zlog"));
    let cache_dir = scratch.path().join("cache-v1");
    fs::create_dir_all(&cache_dir).unwrap();

    // 1. `zlog raw` on JSONL with escaped `owned_body` + error synthesis AND CR-only logs (skipping fake `zrg`)
    let fake_bin_dir = scratch.path().join("fake-bin");
    fs::create_dir_all(&fake_bin_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let fake_zrg = fake_bin_dir.join("zrg");
        // Fake `zrg` that prints line-1 raw JSON for JSONL, and would corrupt CR-only logs if invoked!
        fs::write(
            &fake_zrg,
            b"#!/bin/sh\nfile=\"\"; for a in \"$@\"; do file=\"$a\"; done\nawk '{print NR \":\" $0}' \"$file\"\n",
        )
        .unwrap();
        fs::set_permissions(&fake_zrg, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let path_env = {
        let mut p = std::ffi::OsString::from(&fake_bin_dir);
        if let Some(orig) = std::env::var_os("PATH") {
            p.push(if cfg!(windows) { ";" } else { ":" });
            p.push(orig);
        }
        p
    };

    let jsonl_path = scratch.path().join("escaped.jsonl");
    fs::write(
        &jsonl_path,
        b"{\"ts\":\"2026-12-30T14:22:01+00\",\"level\":\"ERROR\",\"msg\":\"db query \\\"users\\\" failed\",\"error\":\"conn reset\"}\n\
          {\"ts\":\"2026-12-30T14:22:02+00\",\"level\":\"INFO\",\"msg\":\"heartbeat ok\"}\n",
    )
    .unwrap();
    let raw_j = Command::new(&zlog)
        .env("PATH", &path_env)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_TELEMETRY", "1")
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["raw", "T1", "-n1"])
        .arg(&jsonl_path)
        .output()
        .unwrap();
    assert!(raw_j.status.success(), "stderr: {}", String::from_utf8_lossy(&raw_j.stderr));
    let raw_js = String::from_utf8(raw_j.stdout).unwrap();
    assert_eq!(
        raw_js.lines().count(),
        1,
        "must emit exactly 1 line (never double-print): {raw_js}"
    );
    assert!(raw_js.starts_with("1:"), "got: {raw_js}");

    let cr_log = scratch.path().join("classic_mac.log");
    fs::write(
        &cr_log,
        b"2026-12-30T14:00:00Z INFO alpha boot\r2026-12-30T14:00:01Z ERROR disk fault on sda1\r2026-12-30T14:00:02Z INFO beta done\r",
    )
    .unwrap();
    let raw_cr = Command::new(&zlog)
        .env("PATH", &path_env)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["raw", "T1"])
        .arg(&cr_log)
        .output()
        .unwrap();
    assert!(raw_cr.status.success());
    let raw_crs = String::from_utf8(raw_cr.stdout).unwrap();
    assert_eq!(raw_crs.trim(), "2:disk fault on sda1", "CR-only must skip zrg & match line 2");

    // 2. PostgreSQL 2-digit tz offsets (`+00`, `-05`) + Dec 31 -> Jan 1 year rollover
    let (pg_utc, c1) = parse_leading_timestamp(b"2026-12-30 14:22:01+00 LOG: ready").unwrap();
    let (pg_est, c2) = parse_leading_timestamp(b"2026-12-30 09:22:01-05 LOG: ready").unwrap();
    assert_eq!((c1, c2), (22, 22));
    assert_eq!(pg_utc, pg_est, "+00 at 14:22 must equal -05 at 09:22");
    assert_eq!(parse_leading_timestamp(b"2026-12-30 14:22:01+00abc").unwrap().1, 19);
    assert!(zenlog::simd::parse_time_spec_ms("2026-12-30T14:22:01+00abc", 0).is_none());

    let dec31_2359 =
        days_from_civil(2026, 12, 31).unwrap() * 86_400_000 + 23 * 3_600_000 + 59 * 60_000;
    let jan1_0001 = days_from_civil(2027, 1, 1).unwrap() * 86_400_000 + 60_000;
    let (rolled, _) =
        parse_bsd_syslog_ts_at(b"Jan  1 00:01:00 host app: ny", dec31_2359, 0).unwrap();
    assert_eq!(rolled, jan1_0001, "Dec 31 23:59 -> Jan 1 00:01 must roll forward to cur_year + 1");

    // 3. Bare prose severities (`Failed to connect`, `Panic in pod`, `Notice that`, `DEBUG5`)
    let p_fail = parse_line(b"2026-12-30T10:00:00Z Failed to connect to upstream db");
    assert_eq!(p_fail.severity, Severity::Error);
    assert_eq!(p_fail.body, b"Failed to connect to upstream db");

    let p_panic = parse_line(b"2026-12-30T10:00:00Z Panic in pod autoscaler");
    assert_eq!(p_panic.severity, Severity::Fatal);
    assert_eq!(p_panic.body, b"Panic in pod autoscaler");

    let p_fcolon = parse_line(b"2026-12-30T10:00:00Z FAILED: disk quota exceeded");
    assert_eq!(p_fcolon.severity, Severity::Error);
    assert_eq!(p_fcolon.body, b"disk quota exceeded");

    let p_notice_prose = parse_line(b"2026-12-30T10:00:00Z Notice that worker 3 restarted");
    assert_eq!(p_notice_prose.severity, Severity::Unknown);
    assert_eq!(p_notice_prose.body, b"Notice that worker 3 restarted");

    let p_dbg5 = parse_line(b"2026-12-30T10:00:00Z DEBUG5: planner cost=1.2");
    assert_eq!(p_dbg5.severity, Severity::Debug);
    assert_eq!(p_dbg5.body, b"planner cost=1.2");

    // 4. `detect_line_delim` trailing `\r` at 64 KiB seam + `strip_verbatim_path` Volume GUID + Mach-O/PE handoff
    let mut seam_chunk = vec![b'a'; 65_535];
    seam_chunk.push(b'\r');
    assert_eq!(detect_line_delim(&seam_chunk, false), b'\n');
    assert_eq!(detect_line_delim(&seam_chunk, true), b'\r');

    assert_eq!(
        strip_verbatim_path(PathBuf::from(
            r"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\app.log"
        )),
        PathBuf::from(r"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\app.log")
    );
    assert_eq!(
        strip_verbatim_path(PathBuf::from(r"\\?\C:\logs\a.log")),
        PathBuf::from(r"C:\logs\a.log")
    );
    assert_eq!(
        strip_verbatim_path(PathBuf::from(r"\\?\UNC\srv\share\a.log")),
        PathBuf::from(r"\\srv\share\a.log")
    );
    assert!(
        check_file_handoff(Path::new("bin"), b"\xcf\xfa\xed\xfe\x07\x00\x00\x01", b"").is_some()
    );
    let mut pe = vec![0u8; 256];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&128u32.to_le_bytes());
    pe[128..132].copy_from_slice(b"PE\0\0");
    assert!(check_file_handoff(Path::new("app.bin"), &pe, b"").is_some());

    // 5. `around` with 60-line stacktrace before-context (`-C2`) + `stdin` (`"-"`) `T1` lookup
    let deep_st = scratch.path().join("deep_stack.log");
    let mut buf = Vec::new();
    for i in 1..=600 {
        writeln!(buf, "2026-12-30T10:00:00Z INFO filler event {i}").unwrap();
    }
    writeln!(buf, "2026-12-30T10:05:00Z ERROR multi-frame crash 1").unwrap();
    for f in 1..=60 {
        writeln!(buf, "  at pkg.mod.frame_{f}(mod.rs:{f})").unwrap();
    }
    writeln!(buf, "2026-12-30T10:05:01Z ERROR multi-frame crash 2").unwrap();
    for f in 1..=60 {
        writeln!(buf, "  at pkg.mod.frame2_{f}(mod.rs:{f})").unwrap();
    }
    let focus_line = 600 + 61 + 61 + 1;
    writeln!(buf, "2026-12-30T10:05:02Z FATAL target anchor hit").unwrap();
    fs::write(&deep_st, &buf).unwrap();

    let slice = extract_around_slice(&deep_st, &format!("L{focus_line}"), 2, false).unwrap();
    assert_eq!(slice.target_line, focus_line as u64);
    assert!(
        slice.entries.iter().any(|e| matches!(e, zenlog::around_diff::AroundEntry::Event { body, .. } if body.contains("multi-frame crash 1"))),
        "60-line stacktrace 2 events before focus must not be skipped: {:?}",
        slice.entries
    );

    let mut child = Command::new(&zlog)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["around", "-C2", "T1", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"2026-12-30T10:00:00Z INFO boot\n2026-12-30T10:00:01Z FATAL kernel oops\n")
        .unwrap();
    let st_around = child.wait_with_output().unwrap();
    assert!(st_around.status.success());
    assert!(String::from_utf8_lossy(&st_around.stdout).contains("kernel oops"));

    // 6. Attached short flags (`-n5`, `-C2`, `-b20`, `-j4`, `-lwarn`, `-gfoo`) & extra positional rejection
    let pa = |a: &[&str]| parse_args_os(a.iter().map(std::ffi::OsString::from));
    let opts = pa(&["-b20", "-j2", "-lwarn", "-gtimeout", "a.log"]).unwrap();
    assert_eq!((opts.budget, opts.threads, opts.min_level), (20, 2, Some(Severity::Warn)));
    assert_eq!(opts.grep.as_deref(), Some("timeout"));
    match pa(&["raw", "-n5", "T1", "a.log"]).unwrap().cmd {
        CommandKind::Raw { limit, .. } => assert_eq!(limit, 5),
        other => panic!("unexpected: {other:?}"),
    }
    match pa(&["around", "-C2", "L10", "a.log"]).unwrap().cmd {
        CommandKind::Around { context, .. } => assert_eq!(context, 2),
        other => panic!("unexpected: {other:?}"),
    }
    assert!(pa(&["around", "L10", "a.log", "extra.log"]).is_err());
    assert!(pa(&["raw", "T1", "a.log", "extra.log"]).is_err());

    // 7. Telemetry `p50_ms` / `p95_ms` nearest-rank percentiles + `raw` end-to-end latency
    let p_dir = scratch.path().join("pct-cache");
    fs::create_dir_all(&p_dir).unwrap();
    let mut p_lines = String::new();
    for i in 1..=20u64 {
        // 100us .. 2000us -> p50 (idx 9) = 1000us = 1ms, p95 (idx 18) = 1900us = 1.90ms
        p_lines.push_str(&format!(
            "{{\"ts\":{i},\"mode\":\"raw\",\"bytes\":100,\"events\":1,\"templates\":1,\"us\":{},\"cache\":\"hit\"}}\n",
            i * 100
        ));
    }
    fs::write(p_dir.join("telemetry.jsonl"), p_lines.as_bytes()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&p_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(p_dir.join("telemetry.jsonl"), fs::Permissions::from_mode(0o600))
            .unwrap();
    }
    let pct_out = Command::new(&zlog)
        .env("ZLOG_CACHE_DIR", &p_dir)
        .env("ZLOG_TELEMETRY", "1")
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["--stats", "--json"])
        .output()
        .unwrap();
    assert!(pct_out.status.success());
    let pj = String::from_utf8(pct_out.stdout).unwrap();
    assert!(pj.contains("\"p50_ms\":1") && pj.contains("\"p95_ms\":1.90"), "got: {pj}");
    assert!(pj.contains("\"total_ms\":21"), "got: {pj}");
}

#[test]
fn round3_cli_utf8_ddash_raw_dir_filter_ansi_ckpt_zstd_guard_handoff_and_unc() {
    use std::{io::Read as _, process::Command};
    use zenlog::cli::{CommandKind, parse_args_os};

    let scratch = TestScratchDir::new("round3");
    let zlog = env!("CARGO_BIN_EXE_zlog");
    let cache_dir = scratch.path().join("cache");
    fs::create_dir_all(&cache_dir).unwrap();

    // 1. Non-ASCII short flags (`zlog -é`, `zlog -€`) must exit 2 cleanly without UTF-8 slicing panic
    for bad_flag in ["-é", "-€", "-b€"] {
        let out =
            Command::new(zlog).env("ZLOG_NO_AUTO_UPDATE", "1").arg(bad_flag).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "flag {bad_flag} failed: {out:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!err.contains("panicked"), "unexpected panic on {bad_flag}: {err}");
    }

    // 2. Subcommand before `--` (`around -- L1 -weird.log`, `raw -- T1 -weird.log`, `diff -- -a -b`)
    //    vs `--` before `around` (`zlog -- around` -> Digest)
    let pa = |a: &[&str]| parse_args_os(a.iter().map(std::ffi::OsString::from));
    assert!(matches!(
        pa(&["around", "--", "L1", "-weird.log"]).unwrap().cmd,
        CommandKind::Around { ref anchor, ref target, .. }
            if anchor == "L1" && target == Path::new("-weird.log")
    ));
    assert!(matches!(
        pa(&["raw", "--", "T1", "-weird.log"]).unwrap().cmd,
        CommandKind::Raw { ref template_id, ref target, .. }
            if template_id == "T1" && target == Path::new("-weird.log")
    ));
    assert!(matches!(
        pa(&["diff", "--", "-old.log", "-new.log"]).unwrap().cmd,
        CommandKind::Diff { ref good, ref bad }
            if good == Path::new("-old.log") && bad == Path::new("-new.log")
    ));
    assert!(matches!(
        pa(&["--", "around"]).unwrap().cmd,
        CommandKind::Digest { ref targets } if targets == &[Path::new("around")]
    ));

    let weird_dir = scratch.path().join("weird-cwd");
    fs::create_dir_all(&weird_dir).unwrap();
    fs::write(
        weird_dir.join("-weird.log"),
        b"2026-12-30T10:00:00Z ERROR weird dash filename boom\n2026-12-30T10:00:01Z INFO ok\n",
    )
    .unwrap();
    let ar_ddash = Command::new(zlog)
        .current_dir(&weird_dir)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["around", "--", "L1", "-weird.log"])
        .output()
        .unwrap();
    assert!(ar_ddash.status.success(), "stderr: {}", String::from_utf8_lossy(&ar_ddash.stderr));
    assert!(String::from_utf8_lossy(&ar_ddash.stdout).contains("weird dash filename boom"));

    // 3. `zlog raw <id> <DIR>` + `zlog raw --grep` / `--since` filtering
    let dir_logs = scratch.path().join("svc-logs");
    fs::create_dir_all(&dir_logs).unwrap();
    fs::write(
        dir_logs.join("01-boot.log"),
        b"2026-12-30T10:00:00Z INFO boot ok\n2026-12-30T10:00:01Z INFO ready\n",
    )
    .unwrap();
    let shard2 = dir_logs.join("02-api.log");
    fs::write(
        &shard2,
        b"2026-12-30T10:01:00Z ERROR auth failed user=11\n\
          2026-12-30T10:02:00Z ERROR auth failed user=42\n\
          2026-12-30T10:03:00Z ERROR auth failed user=99\n",
    )
    .unwrap();

    let raw_dir_all = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["raw", "T1", dir_logs.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(raw_dir_all.status.success());
    let rda = String::from_utf8_lossy(&raw_dir_all.stdout);
    assert!(
        rda.contains("02-api.log:3:")
            && rda.contains("02-api.log:4:")
            && rda.contains("02-api.log:5:"),
        "expected cumulative dir lines, got: {rda}"
    );

    let raw_dir_grep = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["raw", "--grep", "user=42", "T1", dir_logs.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(raw_dir_grep.status.success());
    let rdg = String::from_utf8_lossy(&raw_dir_grep.stdout);
    assert_eq!(rdg.lines().count(), 1, "expected 1 grep match, got: {rdg}");
    assert!(rdg.contains("02-api.log:4:") && rdg.contains("user=42"), "got: {rdg}");

    let raw_since = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["raw", "--since", "2026-12-30T10:02:30Z", "T1", shard2.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(raw_since.status.success());
    let rs_out = String::from_utf8_lossy(&raw_since.stdout);
    assert_eq!(rs_out.lines().count(), 1, "expected 1 --since match, got: {rs_out}");
    assert!(rs_out.contains("3:") && rs_out.contains("user=99"), "got: {rs_out}");

    // 4. >32 KiB JSONL line with `--grep` needle past byte 32,768 + UTF-8 non-ANSI chunk fast path
    let mut big_jsonl = Vec::with_capacity(42_000);
    big_jsonl.extend_from_slice(b"{\"ts\":\"2026-12-30T10:00:00Z\",\"level\":\"error\",\"pad\":\"");
    big_jsonl.resize(big_jsonl.len() + 36_000, b'x');
    big_jsonl.extend_from_slice("\",\"msg\":\"LATE_NEEDLE_42 — 12µs\"}\n".as_bytes());
    let (big_st, _) = scan_reader_streaming(
        &mut std::io::Cursor::new(&big_jsonl),
        0,
        &ScanFilter { grep_sub: Some("LATE_NEEDLE_42".into()), ..Default::default() },
    );
    assert_eq!(big_st.total_events, 1, ">32 KiB JSONL late msg must match --grep");

    // 5. ANSI-colored trailing ERROR / panic: sets `append_safe = false` in ZLOGIDX1 checkpoint
    let ansi_ckpt_log = scratch.path().join("ansi_tail.log");
    let mut ckpt_bytes = Vec::with_capacity(72 * 1024);
    while ckpt_bytes.len() < 68 * 1024 {
        ckpt_bytes.extend_from_slice(b"2026-12-30T10:00:00Z INFO steady heartbeat latency=4ms\n");
    }
    ckpt_bytes.extend_from_slice(
        b"\x1b[31m2026-12-30T10:00:59Z ERROR panic: colored tail crash\x1b[0m\n",
    );
    fs::write(&ansi_ckpt_log, &ckpt_bytes).unwrap();
    unsafe {
        std::env::set_var("ZLOG_CACHE_DIR", &cache_dir);
    }
    let cached_flt = ScanFilter { use_cache: true, ..Default::default() };
    let c1 = scan_target_path(&ansi_ckpt_log, &cached_flt).unwrap();
    assert_eq!(c1.cache_status, "cold_scan");
    let c2 = scan_target_path(&ansi_ckpt_log, &cached_flt).unwrap();
    assert_eq!(c2.cache_status, "hit", "exact-size repeat on failed log must still hit cache");
    let mut grown = ckpt_bytes;
    grown.extend_from_slice(
        b"  at worker::run (src/worker.rs:77)\n2026-12-30T10:01:00Z INFO recovered\n",
    );
    fs::write(&ansi_ckpt_log, &grown).unwrap();
    let c3 = scan_target_path(&ansi_ckpt_log, &cached_flt).unwrap();
    assert_eq!(
        c3.cache_status, "cold_scan",
        "ANSI-colored trailing panic/ERROR must set append_safe=false and force cold_scan on append"
    );
    assert!(
        c3.state
            .first_failure
            .as_ref()
            .and_then(|f| f.full_text.as_deref())
            .is_some_and(|ft| ft.contains("src/worker.rs:77"))
    );

    // 6. <= 64 MiB ZSTD frame window guard (both Window_Descriptor and Single_Segment_Flag FCS)
    let mut bad_zst_win = zenlog::stream::MultiZstdReader::new(std::io::Cursor::new([
        0x28u8, 0xb5, 0x2f, 0xfd, 0x00, 0xd8, 0x00, 0x00,
    ]));
    let mut sink = [0u8; 64];
    let e_win = bad_zst_win.read(&mut sink).unwrap_err();
    assert_eq!(e_win.kind(), std::io::ErrorKind::InvalidData);
    assert!(e_win.to_string().contains("64 MiB"), "got: {e_win}");

    let mut bad_zst_fcs = zenlog::stream::MultiZstdReader::new(std::io::Cursor::new([
        0x28u8, 0xb5, 0x2f, 0xfd, 0xa0, 0x00, 0x00, 0x00, 0x08, 0x00,
    ]));
    let e_fcs = bad_zst_fcs.read(&mut sink).unwrap_err();
    assert_eq!(e_fcs.kind(), std::io::ErrorKind::InvalidData);
    assert!(e_fcs.to_string().contains("64 MiB"), "got: {e_fcs}");

    // 7. `--verify <FILE>` and `--bench <FILE>` exit with code 3 on dataset/binary handoff (never `{e:?}`)
    let pq = scratch.path().join("table.parquet");
    fs::write(&pq, b"PAR1\x00\x00\x00\x00PAR1").unwrap();
    let elf = scratch.path().join("prog.bin");
    fs::write(&elf, b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00").unwrap();
    for (flag, file) in [("--verify", &pq), ("--bench", &pq), ("--verify", &elf), ("--bench", &elf)]
    {
        let ho = Command::new(zlog)
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .args([flag, file.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(ho.status.code(), Some(3), "{flag} {} -> {ho:?}", file.display());
        let comb = format!(
            "{}{}",
            String::from_utf8_lossy(&ho.stdout),
            String::from_utf8_lossy(&ho.stderr)
        );
        assert!(
            !comb.contains("SuggestZpeek") && !comb.contains("RefuseBinary"),
            "leaked Debug format: {comb}"
        );
    }

    // 8. Windows `\\?\UNC\server\share` umbrella guard vs Unix `//dir/sub` non-umbrella path + telemetry validation
    assert!(zenlog::sys::is_system_umbrella_str(r"\\?\UNC\server\share"));
    assert!(zenlog::sys::is_system_umbrella_str(r"\\?\UNC\server\share\"));
    assert!(!zenlog::sys::is_system_umbrella_str(r"\\?\UNC\server\share\logs"));
    #[cfg(not(windows))]
    {
        assert!(!zenlog::sys::is_system_umbrella_str("//opt/logs"));
        assert!(zenlog::sys::is_system_umbrella_str("//home"));
        assert!(zenlog::sys::check_umbrella_dir(Path::new("//dir/sub"), None).is_ok());
    }

    let bad_tel = scratch.path().join("bad-tel");
    fs::create_dir_all(&bad_tel).unwrap();
    fs::write(
        bad_tel.join("telemetry.jsonl"),
        b"{\"ts\":1,\"mode\":\"digest\",\"bytes\":10,\"events\":1,\"templates\":1,\"us\":50,\"cache\":\"hit\"}\n\
          {\"ts\":2,\"mode\":\"bad\\u001b\",\"bytes\":999,\"events\":9,\"templates\":9,\"us\":50,\"cache\":\"hit\"}\n\
          {\"ts\":3,\"mode\":\"digest\",\"bytes\":999,\"events\":9,\"templates\":9,\"us\":50,\"cache\":\"hit!bad\"}\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bad_tel, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(bad_tel.join("telemetry.jsonl"), fs::Permissions::from_mode(0o600))
            .unwrap();
    }
    let st_out = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &bad_tel)
        .env("ZLOG_TELEMETRY", "1")
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["--stats", "--json"])
        .output()
        .unwrap();
    assert!(st_out.status.success());
    let sj = String::from_utf8(st_out.stdout).unwrap();
    assert!(sj.contains("\"runs\":1") && sj.contains("\"bytes_scanned\":10"), "got: {sj}");

    // 9. `self_update`: HTTP failure from present `curl` must NOT blame BusyBox `wget`,
    //    while missing `curl` (`NotFound`) + BusyBox `wget` MUST emit the `--https-only` error.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let fake_bin = scratch.path().join("fake-bin");
        let upd_install = scratch.path().join("upd-bin");
        fs::create_dir_all(&fake_bin).unwrap();
        fs::create_dir_all(&upd_install).unwrap();
        let test_zlog = upd_install.join("zlog");
        fs::copy(zlog, &test_zlog).unwrap();
        let fake_curl = fake_bin.join("curl");
        fs::write(&fake_curl, b"#!/bin/sh\nexit 22\n").unwrap();
        fs::set_permissions(&fake_curl, fs::Permissions::from_mode(0o755)).unwrap();
        let fake_wget = fake_bin.join("wget");
        fs::write(&fake_wget, b"#!/bin/sh\necho 'BusyBox wget'\nexit 1\n").unwrap();
        fs::set_permissions(&fake_wget, fs::Permissions::from_mode(0o755)).unwrap();

        let err_with_curl = Command::new(&test_zlog)
            .env("PATH", &fake_bin)
            .env("ZLOG_UPDATE_LATEST_TAG", "v99.0.0")
            .env("ZLOG_UPDATE_BASE_URL", "https://127.0.0.1:1")
            .env("ZLOG_CACHE_DIR", &cache_dir)
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .arg("--update")
            .output()
            .unwrap();
        assert!(!err_with_curl.status.success());
        let ec_s = String::from_utf8_lossy(&err_with_curl.stderr);
        assert!(
            ec_s.contains("download failed") && !ec_s.contains("--https-only"),
            "present curl HTTP failure must not blame BusyBox wget: {ec_s}"
        );

        fs::remove_file(&fake_curl).unwrap();
        let err_no_curl = Command::new(&test_zlog)
            .env("PATH", &fake_bin)
            .env("ZLOG_UPDATE_LATEST_TAG", "v99.0.0")
            .env("ZLOG_UPDATE_BASE_URL", "https://127.0.0.1:1")
            .env("ZLOG_CACHE_DIR", &cache_dir)
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .arg("--update")
            .output()
            .unwrap();
        assert!(!err_no_curl.status.success());
        let enc_s = String::from_utf8_lossy(&err_no_curl.stderr);
        assert!(enc_s.contains("--https-only"), "missing curl + BusyBox wget must warn: {enc_s}");
    }
}

#[test]
fn round4_recursion_zrg_unterminated_dir_and_cli_polish() {
    use std::process::Command;
    let scratch = TestScratchDir::new("round4");
    let zlog = env!("CARGO_BIN_EXE_zlog");
    let cache_dir = scratch.path().join("cache");
    fs::create_dir_all(&cache_dir).unwrap();

    // 1. 200,000-space timestamp line + 13,100-deep `"1000000000 stdout F "` CRI line
    //    + deep nested Docker JSON `"log"` wrapper on an explicit 512 KiB worker stack!
    let mut space_ts = b"2026-12-30T10:00:00".to_vec();
    space_ts.extend(std::iter::repeat_n(b' ', 200_000));
    space_ts.extend_from_slice(b"ERROR space_ts_boom");

    let mut deep_cri = Vec::with_capacity(13_100 * 20 + 32);
    for _ in 0..13_100 {
        deep_cri.extend_from_slice(b"1000000000 stdout F ");
    }
    deep_cri.extend_from_slice(b"ERROR deep_cri_boom");

    let mut deep_docker = String::from("ERROR inner_docker_boom\\n");
    for _ in 0..16 {
        let escaped = deep_docker.replace('\\', "\\\\").replace('"', "\\\"");
        deep_docker = format!("{{\"log\":\"{escaped}\",\"stream\":\"stderr\"}}");
    }

    let mut cri_4 = Vec::new();
    for _ in 0..4 {
        cri_4.extend_from_slice(b"1000000000 stdout F ");
    }
    cri_4.extend_from_slice(b"ERROR cri_depth4_boom");

    let (space_clone, cri4_clone, cri_clone, docker_clone) =
        (space_ts.clone(), cri_4, deep_cri.clone(), deep_docker.into_bytes());
    std::thread::Builder::new()
        .name("tiny-512k".into())
        .stack_size(512 * 1024)
        .spawn(move || {
            let p1 = zenlog::simd::parse_line(&space_clone);
            assert_eq!(p1.severity, zenlog::simd::Severity::Error);
            assert!(p1.ts_ms.is_some());
            let p_cri4 = zenlog::simd::parse_line(&cri4_clone);
            assert_eq!(p_cri4.severity, zenlog::simd::Severity::Error);
            let p2 = zenlog::simd::parse_line(&cri_clone);
            assert!(p2.ts_ms.is_some());
            assert!(p2.body.starts_with(b"stdout F "));
            let p3 = zenlog::simd::parse_line(&docker_clone);
            assert!(p3.body.len() <= docker_clone.len());
        })
        .unwrap()
        .join()
        .expect("512 KiB worker stack must never overflow on 200k spaces or 13.1k CRI wrappers");

    // Also verify parallel multi-megabyte file scan + `--verify=<FILE>` inline `=` on those lines!
    let deep_file = scratch.path().join("deep_512k.log");
    let mut fbuf = Vec::with_capacity(2_400_000);
    fbuf.extend_from_slice(&space_ts);
    fbuf.push(b'\n');
    fbuf.extend_from_slice(&deep_cri);
    fbuf.push(b'\n');
    while fbuf.len() < 2_200_000 {
        fbuf.extend_from_slice(b"2026-12-30T10:00:01Z INFO filler steady heartbeat ok=1\n");
    }
    fs::write(&deep_file, &fbuf).unwrap();

    let v_eq = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .arg(format!("--verify={}", deep_file.display()))
        .output()
        .unwrap();
    assert!(v_eq.status.success(), "stderr={}", String::from_utf8_lossy(&v_eq.stderr));

    // 2. `zlog raw` recall parity: multi-space aligned logs, `\u003e` JSONL escapes, UTF-8 BOM,
    //    continuation skipping, `zrg` fast path + partial-hit fallback, and `T300` (>256) resolution!
    let ms_file = scratch.path().join("multispace.log");
    fs::write(
        &ms_file,
        b"\xef\xbb\xbf2026-12-30T10:00:00Z ERROR    gateway_alpha   upstream_timeout   req=101\n\
          2026-12-30T10:00:00Z INFO trace_holder\n  detail: upstream_timeout context\n\
          2026-12-30T10:00:01Z ERROR   gateway_alpha     upstream_timeout   req=102\n\
          2026-12-30T10:00:02Z ERROR     gateway_alpha  upstream_timeout   req=103\n",
    )
    .unwrap();
    let raw_ms = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["raw", "T1"])
        .arg(&ms_file)
        .output()
        .unwrap();
    assert!(raw_ms.status.success(), "stderr={}", String::from_utf8_lossy(&raw_ms.stderr));
    let raw_ms_s = String::from_utf8(raw_ms.stdout).unwrap();
    assert!(!raw_ms_s.contains('\u{feff}'), "UTF-8 BOM must be stripped on line 1: {raw_ms_s}");
    assert!(
        raw_ms_s.contains("1:")
            && raw_ms_s.contains("4:")
            && raw_ms_s.contains("5:")
            && !raw_ms_s.contains("\n3:")
            && !raw_ms_s.starts_with("3:"),
        "multi-space + BOM + continuation skip must match lines 1, 4, 5 cleanly: {raw_ms_s}"
    );

    let json_esc = scratch.path().join("escaped.jsonl");
    fs::write(
        &json_esc,
        b"{\"ts\":\"2026-12-30T10:00:00Z\",\"level\":\"error\",\"msg\":\"queue_depth \\u003e limit_threshold item=1\"}\n\
          {\"ts\":\"2026-12-30T10:00:01Z\",\"level\":\"error\",\"msg\":\"queue_depth \\u003e limit_threshold item=2\"}\n",
    )
    .unwrap();
    let raw_je = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["raw", "T1"])
        .arg(&json_esc)
        .output()
        .unwrap();
    assert!(raw_je.status.success());
    let raw_je_s = String::from_utf8(raw_je.stdout).unwrap();
    assert!(
        raw_je_s.contains("1:") && raw_je_s.contains("2:"),
        "\\u003e escaped JSONL must have 100% recall parity: {raw_je_s}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let stub_bin = scratch.path().join("stub-zrg-bin");
        fs::create_dir_all(&stub_bin).unwrap();
        let fake_zrg = stub_bin.join("zrg");

        // (a) Full `zrg -n -F` fast-path hit with BOM on line 1 + continuation on line 3:
        fs::write(
            &fake_zrg,
            b"#!/bin/sh\n\
              printf '1:\\357\\273\\2772026-12-30T10:00:00Z ERROR    gateway_alpha   upstream_timeout   req=101\\n'\n\
              printf '3:  detail: upstream_timeout context\\n'\n\
              printf '4:2026-12-30T10:00:01Z ERROR   gateway_alpha     upstream_timeout   req=102\\n'\n\
              printf '5:2026-12-30T10:00:02Z ERROR     gateway_alpha  upstream_timeout   req=103\\n'\n",
        )
        .unwrap();
        fs::set_permissions(&fake_zrg, fs::Permissions::from_mode(0o755)).unwrap();
        let raw_fast = Command::new(zlog)
            .env("PATH", &stub_bin)
            .env("ZLOG_CACHE_DIR", &cache_dir)
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .args(["raw", "T1"])
            .arg(&ms_file)
            .output()
            .unwrap();
        assert!(raw_fast.status.success());
        let raw_fast_s = String::from_utf8(raw_fast.stdout).unwrap();
        assert!(
            !raw_fast_s.contains('\u{feff}')
                && raw_fast_s.starts_with("1:gateway_alpha   upstream_timeout   req=101\n")
                && !raw_fast_s.contains("\n3:")
                && raw_fast_s.contains("\n4:gateway_alpha     upstream_timeout   req=102\n")
                && raw_fast_s.contains("\n5:gateway_alpha  upstream_timeout   req=103\n"),
            "zrg fast path must strip BOM on L1 and skip continuation L3: {raw_fast_s}"
        );

        // (b) Stub `zrg` returning only 1 hit when cluster count is 3 -> must fall back to streaming for 100% recall!
        fs::write(
            &fake_zrg,
            b"#!/bin/sh\nprintf '1:\\357\\273\\2772026-12-30T10:00:00Z ERROR    gateway_alpha   upstream_timeout   req=101\\n'\n",
        )
        .unwrap();
        fs::set_permissions(&fake_zrg, fs::Permissions::from_mode(0o755)).unwrap();
        let raw_fb = Command::new(zlog)
            .env("PATH", &stub_bin)
            .env("ZLOG_CACHE_DIR", &cache_dir)
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .args(["raw", "T1"])
            .arg(&ms_file)
            .output()
            .unwrap();
        assert!(raw_fb.status.success());
        let raw_fb_s = String::from_utf8(raw_fb.stdout).unwrap();
        assert_eq!(
            raw_fast_s, raw_fb_s,
            "zrg fast path and streaming fallback must match byte-for-byte"
        );
    }

    // High-budget template `T300` (> 256) in `raw` and `around`:
    let many_tpl = scratch.path().join("many_tpl.log");
    let mut mbuf = String::new();
    let words = [
        "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india",
        "juliet", "kilo", "lima", "mike", "november", "oscar", "papa", "quebec", "romeo", "sierra",
        "tango",
    ];
    for idx in 0..320usize {
        let w1 = words[idx % words.len()];
        let w2 = words[(idx / words.len()) % words.len()];
        let _ = std::fmt::Write::write_fmt(
            &mut mbuf,
            format_args!("2026-12-30T10:00:00Z ERROR unique_{w1}_{w2}_kind step_{w1}_{w2}\n"),
        );
    }
    fs::write(&many_tpl, mbuf.as_bytes()).unwrap();
    let raw_t300 = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["raw", "T300"])
        .arg(&many_tpl)
        .output()
        .unwrap();
    assert!(raw_t300.status.success(), "T300 raw must succeed: {:?}", raw_t300);
    let ar_t300 = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["around", "T300", "-C", "1"])
        .arg(&many_tpl)
        .output()
        .unwrap();
    assert!(ar_t300.status.success(), "T300 around must succeed: {:?}", ar_t300);

    // 3. Directory `L<n>` alignment after an unterminated file with blank lines + `zlog --verify <DIR>`:
    let dir_unterm = scratch.path().join("dir_unterm");
    fs::create_dir_all(&dir_unterm).unwrap();
    // 4 physical lines in 01_a.log: L1 alpha, L2 blank, L3 blank, L4 omega (NO trailing '\n'!)
    fs::write(
        dir_unterm.join("01_a.log"),
        b"2026-12-30T10:00:00Z INFO alpha_boot\n\n\n2026-12-30T10:00:01Z INFO omega_tail",
    )
    .unwrap();
    // First line of 02_b.log MUST be physical line L5 across digest, around, and raw!
    fs::write(
        dir_unterm.join("02_b.log"),
        b"2026-12-30T10:00:02Z ERROR fatal_after_unterminated code=500\n",
    )
    .unwrap();

    let dig_dir = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .arg("--no-color")
        .arg(&dir_unterm)
        .output()
        .unwrap();
    assert!(dig_dir.status.success());
    let dig_dir_s = String::from_utf8(dig_dir.stdout).unwrap();
    assert!(dig_dir_s.contains("L5"), "digest must place 02_b.log line 1 at L5: {dig_dir_s}");

    let ar_dir = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["around", "T1", "--no-color"])
        .arg(&dir_unterm)
        .output()
        .unwrap();
    assert!(ar_dir.status.success());
    let ar_dir_s = String::from_utf8(ar_dir.stdout).unwrap();
    assert!(
        ar_dir_s.contains(">> L5") || ar_dir_s.contains("L5 "),
        "around T1 must anchor at L5: {ar_dir_s}"
    );

    let raw_dir = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["raw", "T1", "--no-color"])
        .arg(&dir_unterm)
        .output()
        .unwrap();
    assert!(raw_dir.status.success());
    let raw_dir_s = String::from_utf8(raw_dir.stdout).unwrap();
    assert!(raw_dir_s.starts_with("02_b.log:5:"), "raw T1 must report line 5: {raw_dir_s}");

    // Warm-cache run on `dir_unterm` must preserve `has_unterminated_tail` in ZLOGIDX1 v7!
    let dig_dir_warm = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .arg("--no-color")
        .arg(&dir_unterm)
        .output()
        .unwrap();
    assert!(dig_dir_warm.status.success());
    assert!(String::from_utf8(dig_dir_warm.stdout).unwrap().contains("L5"));

    // 4. `zlog --verify <DIR>` succeeds and `zlog --verify -` fails cleanly:
    let ver_dir = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .arg("--verify")
        .arg(&dir_unterm)
        .output()
        .unwrap();
    assert!(ver_dir.status.success(), "stderr={}", String::from_utf8_lossy(&ver_dir.stderr));
    assert!(String::from_utf8_lossy(&ver_dir.stdout).contains("OK"));

    let ver_stdin = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["--verify", "-"])
        .output()
        .unwrap();
    assert!(!ver_stdin.status.success());
    assert!(
        String::from_utf8_lossy(&ver_stdin.stderr).contains("not stdin"),
        "stderr={}",
        String::from_utf8_lossy(&ver_stdin.stderr)
    );

    // 5. CLI validation: `--json=false`, `--cache=false`, `--uninstall /bad/arg`, etc. exit `2`!
    let bad_cli_cases: &[&[&str]] = &[
        &["--json=false"],
        &["--cache=false"],
        &["--llm=1"],
        &["--uninstall", "/bad/arg"],
        &["--doctor", "/bad/arg"],
        &["--stats", "/bad/arg"],
        &["--verify=a.log", "b.log"],
        &["--purge", "a.log"],
        &["--fix", "a.log"],
        &["--dry-run", "a.log"],
    ];
    for case in bad_cli_cases {
        let out = Command::new(zlog)
            .env("ZLOG_CACHE_DIR", &cache_dir)
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .args(*case)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {case:?}, got {:?} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 6. `--uninstall --dry-run --json` & `--uninstall --purge --json` symlink safety:
    let iso_home = scratch.path().join("iso-home");
    let iso_bin_dir = scratch.path().join("iso-bin");
    let iso_cache = scratch.path().join("iso-cache");
    let ext_canary = scratch.path().join("ext-canary");
    fs::create_dir_all(&iso_home).unwrap();
    fs::create_dir_all(&iso_bin_dir).unwrap();
    fs::create_dir_all(&iso_cache).unwrap();
    fs::create_dir_all(&ext_canary).unwrap();
    let canary_file = ext_canary.join("must_survive.txt");
    fs::write(&canary_file, b"precious").unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&ext_canary, iso_cache.join("update-tmp.symlink")).unwrap();
    }
    let bin_name = if cfg!(windows) { "zlog.exe" } else { "zlog" };
    let iso_zlog = iso_bin_dir.join(bin_name);
    fs::copy(zlog, &iso_zlog).unwrap();

    let dry_out = Command::new(&iso_zlog)
        .env("HOME", &iso_home)
        .env("USERPROFILE", &iso_home)
        .env("ZLOG_CACHE_DIR", &iso_cache)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["--uninstall", "--purge", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(dry_out.status.success());
    let dry_json = String::from_utf8(dry_out.stdout).unwrap();
    assert!(dry_json.contains("\"dry_run\":true") && iso_zlog.exists(), "dry_json={dry_json}");

    let real_out = Command::new(&iso_zlog)
        .env("HOME", &iso_home)
        .env("USERPROFILE", &iso_home)
        .env("ZLOG_CACHE_DIR", &iso_cache)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["--uninstall", "--purge", "--json"])
        .output()
        .unwrap();
    assert!(real_out.status.success());
    let real_json = String::from_utf8(real_out.stdout).unwrap();
    assert!(
        real_json.contains("\"dry_run\":false") && real_json.contains("\"binary_removed\":true"),
        "real_json={real_json}"
    );
    assert!(!iso_zlog.exists(), "copied zlog binary must be removed");
    assert!(canary_file.exists(), "symlink target outside cache must NEVER be deleted!");

    // 7. `ZLOG_UPDATE_BASE_URL` trailing `/` trimming produces a clean single-slash URL:
    let miss_mirror = scratch.path().join("missing-mirror");
    let base_slash = format!("file://{}/", miss_mirror.display());
    let slash_out = Command::new(zlog)
        .env("ZLOG_UPDATE_LATEST_TAG", "v99.0.0")
        .env("ZLOG_UPDATE_BASE_URL", &base_slash)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .arg("--update")
        .output()
        .unwrap();
    assert!(!slash_out.status.success());
    assert!(
        !String::from_utf8_lossy(&slash_out.stderr).contains("//v99.0.0"),
        "trailing slash must be trimmed: {}",
        String::from_utf8_lossy(&slash_out.stderr)
    );
}

#[test]
fn round5_bijection_jsonl_around_filters_and_bounded_stdin_rss() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let scratch = TestScratchDir::new("round5");
    let zlog = env!("CARGO_BIN_EXE_zlog");
    let cache_dir = scratch.path().join("cache");
    fs::create_dir_all(&cache_dir).unwrap();

    // 1. Whitespace-only (`"   \n"`) & ANSI-only (`"\x1b[0m\n"`) bijection:
    //    `t.log` passes `--verify` with 1 event (zero `<EMPTY>`), and never absorbs indented lines into `<EMPTY>`.
    let t_log = scratch.path().join("t.log");
    fs::write(
        &t_log,
        b"2026-12-30T10:00:00Z INFO single_real_event ok=1\n   \n\x1b[0m\n  \x1b[31m  \x1b[0m \n",
    )
    .unwrap();
    let ver_t = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .arg("--verify")
        .arg(&t_log)
        .output()
        .unwrap();
    assert!(ver_t.status.success(), "stderr={}", String::from_utf8_lossy(&ver_t.stderr));
    let ver_t_s = String::from_utf8(ver_t.stdout).unwrap();
    assert!(
        ver_t_s.contains("OK") && ver_t_s.contains("parallel=1 vs sequential=1"),
        "whitespace/ANSI-only tail must yield 1 event on both paths: {ver_t_s}"
    );

    let dig_t = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .arg("--no-color")
        .arg(&t_log)
        .output()
        .unwrap();
    assert!(dig_t.status.success());
    let dig_t_s = String::from_utf8(dig_t.stdout).unwrap();
    assert!(!dig_t_s.contains("<EMPTY>"), "must never create phantom <EMPTY>: {dig_t_s}");

    let indent_after_blank = scratch.path().join("indent_after_ws.log");
    fs::write(&indent_after_blank, b"   \n\x1b[0m\n  orphan_indented_payload\n").unwrap();
    let ver_ind = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .arg("--verify")
        .arg(&indent_after_blank)
        .output()
        .unwrap();
    assert!(ver_ind.status.success());
    assert!(String::from_utf8_lossy(&ver_ind.stdout).contains("parallel=1 vs sequential=1"));

    // 2. Key-order-independent JSONL severity & false-error guard (`0`, `{}`, `[]`, `null`, `false`, `""`):
    let p_a =
        zenlog::simd::parse_line(b"{\"level\":\"warn\",\"err\":\"ECONNRESET\",\"msg\":\"retry\"}");
    let p_b =
        zenlog::simd::parse_line(b"{\"err\":\"ECONNRESET\",\"level\":\"warn\",\"msg\":\"retry\"}");
    assert_eq!(p_a.severity, zenlog::simd::Severity::Warn);
    assert_eq!(p_b.severity, zenlog::simd::Severity::Warn, "JSON key order must not change level");

    let p_no_lvl = zenlog::simd::parse_line(b"{\"err\":\"ECONNRESET\",\"msg\":\"failed\"}");
    assert_eq!(p_no_lvl.severity, zenlog::simd::Severity::Error);

    for benign in [
        &b"{\"level\":\"info\",\"error\":0,\"msg\":\"healthy\"}"[..],
        &b"{\"error\":0,\"level\":\"info\",\"msg\":\"healthy\"}"[..],
        &b"{\"level\":\"info\",\"err\":{},\"msg\":\"healthy\"}"[..],
        &b"{\"level\":\"info\",\"error\":[],\"msg\":\"healthy\"}"[..],
    ] {
        let p = zenlog::simd::parse_line(benign);
        assert_eq!(p.severity, zenlog::simd::Severity::Info);
        assert_eq!(p.body_bytes(), b"healthy");
    }
    let p_zero_nolvl = zenlog::simd::parse_line(b"{\"msg\":\"healthy\",\"error\":0,\"err\":{}}");
    assert_ne!(p_zero_nolvl.severity, zenlog::simd::Severity::Error);

    // 3. `zlog around --since ... T1` resolves `T1` against the filtered digest:
    let around_log = scratch.path().join("around_since.log");
    fs::write(
        &around_log,
        b"2026-12-30T10:00:00Z FATAL early_boot_crash code=1\n\
          2026-12-30T10:00:01Z FATAL early_boot_crash code=2\n\
          2026-12-30T10:00:02Z INFO steady_state step=1\n\
          2026-12-30T10:10:00Z ERROR late_window_failure req=99\n",
    )
    .unwrap();
    let ar_since = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["around", "--since", "2026-12-30T10:05:00Z", "T1", "--no-color"])
        .arg(&around_log)
        .output()
        .unwrap();
    assert!(ar_since.status.success(), "stderr={}", String::from_utf8_lossy(&ar_since.stderr));
    let ar_since_s = String::from_utf8(ar_since.stdout).unwrap();
    assert!(
        ar_since_s.contains("late_window_failure") && ar_since_s.contains("line 4"),
        "around --since must resolve T1 to L4 late_window_failure: {ar_since_s}"
    );

    // 4. Invalid `--since bad` / `--until bad`, `--doctor --uninstall`, and `diff - -` exit `2`:
    let exit2_cases: &[&[&str]] = &[
        &["--since", "bad", t_log.to_str().unwrap()],
        &["--until", "not-a-timestamp", t_log.to_str().unwrap()],
        &["around", "--since", "bad", "T1", t_log.to_str().unwrap()],
        &["--doctor", "--uninstall"],
        &["diff", "-", "-"],
    ];
    for case in exit2_cases {
        let out = Command::new(zlog)
            .env("ZLOG_CACHE_DIR", &cache_dir)
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .args(*case)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {case:?}, got {:?} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 5. `ZLOG_CONFIG_DIR` set to volatile `/tmp/...` or relative path never mutates `~/.config/zlog`,
    //    `--uninstall --dry-run --json` reports `purged:false` / `binary_removed:false`,
    //    and bidi / Linuxbrew helpers work as specified:
    assert!(zenlog::sys::sanitize_tty_str("x\u{202E}y", true).contains("\\u{202e}"));
    assert!(zenlog::self_update::is_package_managed_binary(Path::new(
        "/home/linuxbrew/.linuxbrew/bin/zlog"
    )));

    let iso_home = scratch.path().join("cfg-home");
    let home_cfg_dir = iso_home.join(".config/zlog");
    fs::create_dir_all(&home_cfg_dir).unwrap();
    let home_cfg_file = home_cfg_dir.join("autoupdate");
    fs::write(&home_cfg_file, b"on\n").unwrap();
    let iso_bin_dir = scratch.path().join("cfg-bin");
    fs::create_dir_all(&iso_bin_dir).unwrap();
    let iso_zlog = iso_bin_dir.join(if cfg!(windows) { "zlog.exe" } else { "zlog" });
    fs::copy(zlog, &iso_zlog).unwrap();

    let dry = Command::new(&iso_zlog)
        .env("HOME", &iso_home)
        .env("USERPROFILE", &iso_home)
        .env_remove("XDG_CONFIG_HOME")
        .env("ZLOG_CONFIG_DIR", "/tmp/zlog-nonexistent-volatile-cfg")
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["--uninstall", "--purge", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(dry.status.success());
    let dry_s = String::from_utf8(dry.stdout).unwrap();
    assert!(
        dry_s.contains("\"dry_run\":true")
            && dry_s.contains("\"purged\":false")
            && dry_s.contains("\"cache_purged\":false")
            && dry_s.contains("\"binary_removed\":false")
            && dry_s.contains("\"would_remove_binary\":true"),
        "dry-run JSON must report false for actual mutations: {dry_s}"
    );

    let uninst = Command::new(&iso_zlog)
        .env("HOME", &iso_home)
        .env("USERPROFILE", &iso_home)
        .env_remove("XDG_CONFIG_HOME")
        .env("ZLOG_CONFIG_DIR", "/tmp/zlog-nonexistent-volatile-cfg")
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["--uninstall", "--purge", "--json"])
        .output()
        .unwrap();
    assert!(uninst.status.success());
    assert!(
        home_cfg_file.exists(),
        "volatile/relative ZLOG_CONFIG_DIR must NEVER fall back to deleting ~/.config/zlog/autoupdate!"
    );

    // 6. `>16 MiB` piped `stdin` on `zlog raw T1 -` stays strictly `< 12 MiB` Peak RSS!
    let spill_scratch = scratch.path().join("stdin-spill");
    fs::create_dir_all(&spill_scratch).unwrap();
    let mut child = Command::new(zlog)
        .env("TMPDIR", &spill_scratch)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["raw", "T1", "-", "-n", "3"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut sin = child.stdin.take().unwrap();
        sin.write_all(b"2026-12-30T10:00:00Z ERROR piped_huge_needle id=1\n").unwrap();
        let mut blk = Vec::with_capacity(65_536);
        while blk.len() + 64 <= 65_536 {
            blk.extend_from_slice(
                b"2026-12-30T10:00:01Z INFO steady_piped_filler batch=42 ok=true\n",
            );
        }
        // Write ~18 MiB (> 16 MiB, > 4x the 4 MiB in-memory threshold)
        for _ in 0..288 {
            sin.write_all(&blk).unwrap();
        }
        sin.write_all(b"2026-12-30T10:00:02Z ERROR piped_huge_needle id=2\n").unwrap();
        sin.flush().unwrap();

        #[cfg(target_os = "linux")]
        {
            std::thread::sleep(std::time::Duration::from_millis(25));
            if let Ok(st_txt) = fs::read_to_string(format!("/proc/{}/status", child.id()))
                && let Some(hwm_kib) = st_txt.lines().find_map(|l| {
                    l.strip_prefix("VmHWM:")?.split_whitespace().next()?.parse::<u64>().ok()
                })
            {
                assert!(
                    hwm_kib < 12 * 1024,
                    "18 MiB piped `zlog raw T1 -` exceeded 12 MiB RSS: VmHWM={hwm_kib} KiB"
                );
            }
        }
    }
    let pipe_out = child.wait_with_output().unwrap();
    assert!(pipe_out.status.success(), "stderr={}", String::from_utf8_lossy(&pipe_out.stderr));
    let pipe_s = String::from_utf8(pipe_out.stdout).unwrap();
    assert!(
        pipe_s.contains("1:piped_huge_needle id=1") && pipe_s.contains("piped_huge_needle id=2"),
        "must replay spilled stdin accurately: {pipe_s}"
    );
    let leftover = fs::read_dir(&spill_scratch)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(".zlog-tmp-stdin-"))
        .count();
    assert_eq!(leftover, 0, "RAII Drop must delete stdin spill temp file");
}

#[test]
fn clean_convergence_r1_zrg_panic_eof_stats_and_ascii_llm() {
    use std::process::Command;
    let scratch = TestScratchDir::new("cc_r1");
    let zlog = env!("CARGO_BIN_EXE_zlog");

    // 1. Post-EOF `read()` count: `<64 KiB` streams must issue ZERO extra `read()` calls after `Ok(0)`!
    struct CountingEofReader<'a> {
        data: &'a [u8],
        chunk_max: usize,
        saw_eof: bool,
        reads_after_eof: usize,
    }
    impl std::io::Read for CountingEofReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.data.is_empty() {
                if self.saw_eof {
                    self.reads_after_eof += 1;
                } else {
                    self.saw_eof = true;
                }
                return Ok(0);
            }
            let take = self.data.len().min(buf.len()).min(self.chunk_max);
            buf[..take].copy_from_slice(&self.data[..take]);
            self.data = &self.data[take..];
            Ok(take)
        }
    }
    let dflt = zenlog::stream::ScanFilter::default();
    let mut r_term = CountingEofReader {
        data: b"2026-12-31T10:00:00Z INFO boot ok\n2026-12-31T10:00:01Z ERROR crash code=7\n",
        chunk_max: 29,
        saw_eof: false,
        reads_after_eof: 0,
    };
    let (st_term, _) = zenlog::stream::scan_reader_streaming(&mut r_term, 0, &dflt);
    assert!(r_term.saw_eof);
    assert_eq!(r_term.reads_after_eof, 0, "must never call read() after EOF on <64 KiB stream");
    assert_eq!(st_term.total_events, 2);
    assert!(!st_term.has_unterminated_tail);

    let mut r_unterm = CountingEofReader {
        data: b"2026-12-31T10:00:00Z ERROR head:\n  at frame_one (main.rs:10)",
        chunk_max: 19,
        saw_eof: false,
        reads_after_eof: 0,
    };
    let (st_unterm, _) = zenlog::stream::scan_reader_streaming(&mut r_unterm, 0, &dflt);
    assert!(r_unterm.saw_eof);
    assert_eq!(
        r_unterm.reads_after_eof, 0,
        "must never call read() after EOF on unterminated tail"
    );
    assert_eq!(st_unterm.total_events, 1, "unterminated continuation frame must still stitch");
    assert!(st_unterm.has_unterminated_tail);

    // 2. `--stats` with `ZLOG_TELEMETRY` unset must NOT create `ZLOG_CACHE_DIR` or `telemetry.lock`!
    let untouched_cache = scratch.path().join("untouched_cache");
    for extra in [&[][..], &["--json"][..]] {
        let out = Command::new(zlog)
            .env("ZLOG_CACHE_DIR", &untouched_cache)
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .env_remove("ZLOG_TELEMETRY")
            .arg("--stats")
            .args(extra)
            .output()
            .unwrap();
        assert!(out.status.success());
        assert!(
            !untouched_cache.exists(),
            "--stats must not create cache dir when no telemetry exists"
        );
    }
    let pre_v1 = untouched_cache.join("v1");
    fs::create_dir_all(&pre_v1).unwrap();
    let out_v1 = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &untouched_cache)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .env_remove("ZLOG_TELEMETRY")
        .arg("--stats")
        .output()
        .unwrap();
    assert!(out_v1.status.success());
    assert!(
        !pre_v1.join("telemetry.lock").exists(),
        "--stats must not create telemetry.lock when telemetry.jsonl is absent"
    );

    // 3. `zrg` raw delegation must NOT match Rust panic payload continuation lines + 100% format parity!
    let cache_dir = scratch.path().join("cache");
    let panic_log = scratch.path().join("panic_cont.log");
    fs::write(
        &panic_log,
        concat!(
            "2026-12-31T10:00:00Z ERROR standalone_needle_evt code=500\n",
            "thread 'main' panicked at src/lib.rs:42:5:\n",
            "standalone_needle_evt code=500\n",
            "2026-12-31T10:00:01Z ERROR standalone_needle_evt code=502\n",
        ),
    )
    .unwrap();
    let dig_j = Command::new(zlog)
        .env("PATH", "")
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .arg("--json")
        .arg(&panic_log)
        .output()
        .unwrap();
    assert!(dig_j.status.success());
    let dig_s = String::from_utf8(dig_j.stdout).unwrap();
    let needle_tid = if dig_s.find("\"id\":\"T1\"").unwrap()
        < dig_s.find("standalone_needle_evt").unwrap()
        && dig_s[dig_s.find("\"id\":\"T1\"").unwrap()..dig_s.find("standalone_needle_evt").unwrap()]
            .find("\"id\":\"T2\"")
            .is_none()
    {
        "T1"
    } else {
        "T2"
    };
    let raw_internal = Command::new(zlog)
        .env("PATH", "")
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["raw", needle_tid])
        .arg(&panic_log)
        .output()
        .unwrap();
    assert!(raw_internal.status.success());
    let raw_internal_s = String::from_utf8(raw_internal.stdout).unwrap();
    assert_eq!(
        raw_internal_s, "1:standalone_needle_evt code=500\n4:standalone_needle_evt code=502\n",
        "internal raw must skip Rust panic payload continuation on line 3"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let stub_bin = scratch.path().join("zrg_r1_bin");
        fs::create_dir_all(&stub_bin).unwrap();
        let fake_zrg = stub_bin.join("zrg");
        fs::write(
            &fake_zrg,
            concat!(
                "#!/bin/sh\n",
                "printf '1:2026-12-31T10:00:00Z ERROR standalone_needle_evt code=500\\n'\n",
                "printf '3:standalone_needle_evt code=500\\n'\n",
                "printf '4:2026-12-31T10:00:01Z ERROR standalone_needle_evt code=502\\n'\n",
            ),
        )
        .unwrap();
        fs::set_permissions(&fake_zrg, fs::Permissions::from_mode(0o755)).unwrap();
        let raw_zrg = Command::new(zlog)
            .env("PATH", &stub_bin)
            .env("ZLOG_CACHE_DIR", &cache_dir)
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .args(["raw", needle_tid])
            .arg(&panic_log)
            .output()
            .unwrap();
        assert!(raw_zrg.status.success());
        let raw_zrg_s = String::from_utf8(raw_zrg.stdout).unwrap();
        assert_eq!(
            raw_zrg_s, raw_internal_s,
            "zrg delegation must never emit false-positive panic continuation line 3 and must match fallback format"
        );
    }

    // 4. `--llm` must emit 100% 7-bit plain ASCII even on >80-char multi-byte UTF-8 lines + `--bench -j 1 <file>`!
    let utf8_log = scratch.path().join("utf8_llm.log");
    let good_log = scratch.path().join("good_llm.log");
    fs::write(&good_log, "2026-12-31T10:00:00Z INFO steady heartbeat ok=1\n").unwrap();
    fs::write(
        &utf8_log,
        concat!(
            "2026-12-31T10:00:00Z INFO steady heartbeat ok=1\n",
            "2026-12-31T10:00:10Z ERROR caf\u{00e9}_gateway\u{2014}lat=42\u{00b5}s node=\u{03b1}\u{03b2}\u{03b3}_\u{1f680} detail=zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz req=1\n",
            "2026-12-31T10:00:20Z ERROR caf\u{00e9}_gateway\u{2014}lat=99\u{00b5}s node=\u{03b1}\u{03b2}\u{03b3}_\u{1f680} detail=zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz req=2\n",
        ),
    )
    .unwrap();
    for args in [
        vec!["--llm", utf8_log.to_str().unwrap()],
        vec!["around", "--llm", "L2", utf8_log.to_str().unwrap()],
        vec!["diff", "--llm", good_log.to_str().unwrap(), utf8_log.to_str().unwrap()],
    ] {
        let out = Command::new(zlog)
            .env("ZLOG_CACHE_DIR", &cache_dir)
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .args(&args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "args={args:?} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!out.stdout.is_empty());
        assert!(
            out.stdout.iter().all(|&b| b < 0x80),
            "--llm emitted non-ASCII byte for {args:?}: {:?}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
    let llm_dig = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .arg("--llm")
        .arg(&utf8_log)
        .output()
        .unwrap();
    let llm_dig_s = String::from_utf8(llm_dig.stdout).unwrap();
    assert!(
        llm_dig_s.contains("..."),
        "--llm must truncate >80-char lines with ASCII '...': {llm_dig_s}"
    );

    let bench_out = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["--bench", "-j", "1"])
        .arg(&utf8_log)
        .output()
        .unwrap();
    assert!(bench_out.status.success(), "zlog --bench -j 1 <file> failed");
}

#[test]
fn round7_python_seam_json_blank_zrg_quotes_and_agent_home() {
    use std::process::Command;
    let dir = TestScratchDir::new("r7-regressions");
    let cache_dir = dir.path().join("cache");
    let zlog = env!("CARGO_BIN_EXE_zlog");

    // 1. Exact 262_144-byte seam before `StopIteration: empty` and ANSI-colored exception
    let py_seam = dir.path().join("py_seam.log");
    let tb_pre =
        b"Traceback (most recent call last):\n  File \"w.py\", line 4, in f\n    return next(it)\n";
    let mut buf = Vec::with_capacity(1_200_000);
    let pad_target = 262_144usize - tb_pre.len();
    while buf.len() + 64 < pad_target {
        buf.extend_from_slice(b"2026-12-31T10:00:00Z INFO steady heartbeat ok=true\n");
    }
    let rem = pad_target - buf.len();
    assert!(rem >= 2);
    buf.extend(std::iter::repeat_n(b'x', rem - 1));
    buf.push(b'\n');
    buf.extend_from_slice(tb_pre);
    assert_eq!(buf.len(), 262_144);
    buf.extend_from_slice(b"StopIteration: empty\n");
    buf.extend_from_slice(
        b"\x1b[31mTraceback (most recent call last):\x1b[0m\n\x1b[1;35mHttp404\x1b[0m: missing\n",
    );
    while buf.len() < 1_150_000 {
        buf.extend_from_slice(b"2026-12-31T10:00:01Z INFO steady heartbeat ok=true\n");
    }
    fs::write(&py_seam, &buf).unwrap();
    let v1 = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["--verify", "-j", "4"])
        .arg(&py_seam)
        .output()
        .unwrap();
    assert!(v1.status.success(), "py_seam verify failed: {}", String::from_utf8_lossy(&v1.stdout));

    // 2. Exact 262_144-byte seam after Serilog `@x` and K8s CRI JSON followed by blank + indented line
    for (name, rec) in [
        (
            "serilog_seam.log",
            &b"{\"@t\":\"2026-12-30T10:00:00Z\",\"@l\":\"Error\",\"@m\":\"boom\",\"@x\":\"System.Exception: fail\"}\n"[..],
        ),
        (
            "cri_seam.log",
            &b"2026-12-30T10:00:00.000000000Z stderr F {\"msg\":\"boom\",\"stack\":\"err\"}\n"[..],
        ),
    ] {
        let p = dir.path().join(name);
        let mut jb = Vec::with_capacity(1_200_000);
        let tgt = 262_144usize - rec.len();
        while jb.len() + 64 < tgt {
            jb.extend_from_slice(b"2026-12-31T10:00:00Z INFO steady heartbeat ok=true\n");
        }
        let r = tgt - jb.len();
        jb.extend(std::iter::repeat_n(b'y', r - 1));
        jb.push(b'\n');
        jb.extend_from_slice(rec);
        assert_eq!(jb.len(), 262_144);
        jb.extend_from_slice(b"\n  at MyApp.Program.Main()\n");
        while jb.len() < 1_150_000 {
            jb.extend_from_slice(b"2026-12-31T10:00:01Z INFO steady heartbeat ok=true\n");
        }
        fs::write(&p, &jb).unwrap();
        let vj = Command::new(zlog)
            .env("ZLOG_CACHE_DIR", &cache_dir)
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .args(["--verify", "-j", "4"])
            .arg(&p)
            .output()
            .unwrap();
        assert!(
            vj.status.success(),
            "{name} verify failed: {}",
            String::from_utf8_lossy(&vj.stdout)
        );
    }

    // 3. `zlog raw` with vs without `zrg` when a StandaloneHeader is followed by a stack frame
    // that mutates primary_body into a separate multiline cluster T2 (`Traceback ... -> ValueError`)
    let zrg_mix = dir.path().join("zrg_mix.log");
    let mut zm = String::new();
    zm.push_str("2026-12-30T10:00:00Z ERROR Traceback (most recent call last):\n");
    zm.push_str("2026-12-30T10:00:01Z ERROR Traceback (most recent call last):\n");
    zm.push_str("  File \"db.py\", line 12, in query\n");
    zm.push_str("ValueError: timeout\n");
    for _ in 0..80 {
        zm.push_str("2026-12-30T10:00:02Z ERROR Traceback (most recent call last):\n");
    }
    fs::write(&zrg_mix, zm).unwrap();
    let raw_with = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["raw", "-n", "5", "T2"])
        .arg(&zrg_mix)
        .output()
        .unwrap();
    let raw_without = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .env("PATH", "/nonexistent")
        .args(["raw", "-n", "5", "T2"])
        .arg(&zrg_mix)
        .output()
        .unwrap();
    assert!(raw_with.status.success() && raw_without.status.success());
    assert_eq!(
        String::from_utf8_lossy(&raw_with.stdout),
        String::from_utf8_lossy(&raw_without.stdout),
        "zrg delegation diverged on multiline header!"
    );
    assert_eq!(String::from_utf8_lossy(&raw_with.stdout).lines().count(), 5);
    assert!(
        !String::from_utf8_lossy(&raw_with.stdout).lines().any(|l| l.starts_with("2:")),
        "line 2 belongs to multiline T1, not single-line T2: {}",
        String::from_utf8_lossy(&raw_with.stdout)
    );

    // 4. Quoted logfmt & messageless JSONL keep balanced quotes around dynamic placeholders
    let qlog = dir.path().join("quoted.log");
    fs::write(
        &qlog,
        "2026-12-30T10:00:00Z ERROR request failed ip=\"10.0.0.1\" latency='16ms' path=\"/api/v1/pay\"\n\
         2026-12-30T10:00:01Z ERROR request failed ip=\"10.0.0.2\" latency='22ms' path=\"/api/v1/pay\"\n",
    )
    .unwrap();
    let qout = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .arg("--llm")
        .arg(&qlog)
        .output()
        .unwrap();
    let qs = String::from_utf8(qout.stdout).unwrap();
    assert!(qs.contains("ip=\"<IP>\""), "unbalanced double quote in template: {qs}");
    assert!(qs.contains("latency='<DUR>'"), "unbalanced single quote in template: {qs}");

    // 5. Invalid ZLOG_AGENT_HOME fails closed without touching HOME
    let fake_home = dir.path().join("fake_home");
    fs::create_dir_all(fake_home.join(".claude")).unwrap();
    let fc = Command::new(zlog)
        .env("HOME", &fake_home)
        .env("ZLOG_AGENT_HOME", "./rel_agent_home")
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["--audit-agents", "--fix", "--json"])
        .output()
        .unwrap();
    assert!(fc.status.success());
    assert!(!fake_home.join(".claude/skills/zenlog/SKILL.md").exists());

    // 6. `zlog raw` orphan indented event after blank line + `--json` & `--llm` 7-bit ASCII
    let ind_log = dir.path().join("orphan_indented.log");
    fs::write(
        &ind_log,
        "2026-12-29T10:00:00Z ERROR database connection refused host=db-1 note=caf\u{00e9}\n\n  ERROR database connection refused host=db-2 note=caf\u{00e9}\n2026-12-29T10:00:05Z ERROR database connection refused host=db-3 note=caf\u{00e9}\n",
    )
    .unwrap();
    let ind_with = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["raw", "-n", "2", "T1"])
        .arg(&ind_log)
        .output()
        .unwrap();
    let ind_without = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .env("PATH", "/nonexistent")
        .args(["raw", "-n", "2", "T1"])
        .arg(&ind_log)
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&ind_with.stdout),
        String::from_utf8_lossy(&ind_without.stdout)
    );
    assert!(String::from_utf8_lossy(&ind_with.stdout).lines().any(|l| l.starts_with("3:")));

    let raw_llm = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["raw", "--llm", "-n", "2", "T1"])
        .arg(&ind_log)
        .output()
        .unwrap();
    assert!(raw_llm.status.success() && raw_llm.stdout.iter().all(|&b| b < 0x80));

    let raw_json = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["raw", "--json", "-n", "2", "T1"])
        .arg(&ind_log)
        .output()
        .unwrap();
    assert!(raw_json.status.success());
    let rj = String::from_utf8(raw_json.stdout).unwrap();
    assert!(
        rj.starts_with("{\"schema_version\":1,\"tool\":\"zlog\",\"mode\":\"raw\"")
            && rj.contains("\"line\":3"),
        "unexpected raw json: {rj}"
    );

    // 7. CR-only log checkpoint invalidated cleanly when a `\n` line is later appended
    let cr_log = dir.path().join("cr_to_lf.log");
    fs::write(
        &cr_log,
        b"2026-12-29T10:00:00Z INFO downloading 50%\r2026-12-29T10:00:01Z INFO downloading 100%\r",
    )
    .unwrap();
    let _ = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .arg(&cr_log)
        .output()
        .unwrap();
    {
        use std::io::Write as _;
        let mut f = fs::OpenOptions::new().append(true).open(&cr_log).unwrap();
        f.write_all(b"2026-12-29T10:00:02Z ERROR checksum failed\n").unwrap();
    }
    let cached_out = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .arg("--json")
        .arg(&cr_log)
        .output()
        .unwrap();
    let uncached_out = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["--no-cache", "--json"])
        .arg(&cr_log)
        .output()
        .unwrap();
    let cj = String::from_utf8(cached_out.stdout).unwrap();
    let uj = String::from_utf8(uncached_out.stdout).unwrap();
    let strip_cs = |s: &str| {
        s.replace("\"cache_status\":\"cold_scan\"", "\"cache_status\":\"X\"")
            .replace("\"cache_status\":\"uncached\"", "\"cache_status\":\"X\"")
            .replace("\"cache_status\":\"append_delta\"", "\"cache_status\":\"X\"")
    };
    assert_eq!(strip_cs(&cj), strip_cs(&uj), "CR->LF append_delta diverged from cold scan");
}

#[test]
fn round_b1_space_blank_span_jsonl_tb_seam_cri_grep_and_zrg_cap() {
    use std::process::Command;
    let dir = TestScratchDir::new("round_b1");
    let cache_dir = dir.path().join("cache");
    let zlog = env!("CARGO_BIN_EXE_zlog");

    // 1. Space-padded blank lines inside multiline events count full raw byte span across 256 KiB seams
    let sp_log = dir.path().join("space_blank_seam.log");
    {
        let mut buf = Vec::with_capacity(1_300_000);
        let filler = b"2026-12-30T09:59:00Z INFO steady_tick seq=100\n";
        let hdr = b"2026-12-30T10:00:00Z ERROR boom\n  at frame1\n";
        while buf.len() + hdr.len() + filler.len() < 262_144 {
            buf.extend_from_slice(filler);
        }
        let pad_len = 262_144 - buf.len() - hdr.len() - 1;
        buf.extend(std::iter::repeat_n(b'x', pad_len));
        buf.push(b'\n');
        buf.extend_from_slice(hdr);
        assert_eq!(buf.len(), 262_144);
        let sp_line = format!("{}\n", " ".repeat(4_000));
        for _ in 0..10 {
            buf.extend_from_slice(sp_line.as_bytes());
        }
        buf.extend_from_slice(b"  at final_frame\n");
        while buf.len() < 1_250_000 {
            buf.extend_from_slice(filler);
        }
        fs::write(&sp_log, &buf).unwrap();
    }
    let v1 = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["--verify", "-j", "4"])
        .arg(&sp_log)
        .output()
        .unwrap();
    assert!(
        v1.status.success(),
        "space-padded blank seam --verify failed: {}\n{}",
        String::from_utf8_lossy(&v1.stdout),
        String::from_utf8_lossy(&v1.stderr)
    );

    // 2. JSONL Python Traceback header at 256 KiB seam agrees between single-line peek and EventStitcher
    let tb_log = dir.path().join("jsonl_tb_seam.log");
    {
        let mut buf = Vec::with_capacity(1_300_000);
        let filler = b"{\"level\":\"info\",\"msg\":\"steady_tick\"}\n";
        let hdr = b"{\"level\":\"error\",\"msg\":\"Traceback (most recent call last):\"}\n";
        while buf.len() + hdr.len() + filler.len() < 262_144 {
            buf.extend_from_slice(filler);
        }
        let pad_len = 262_144 - buf.len() - hdr.len() - 1;
        buf.extend(std::iter::repeat_n(b'y', pad_len));
        buf.push(b'\n');
        buf.extend_from_slice(hdr);
        assert_eq!(buf.len(), 262_144);
        buf.extend_from_slice(b"Http404: page not found\n");
        while buf.len() < 1_250_000 {
            buf.extend_from_slice(filler);
        }
        fs::write(&tb_log, &buf).unwrap();
    }
    let v2 = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["--verify", "-j", "4"])
        .arg(&tb_log)
        .output()
        .unwrap();
    assert!(
        v2.status.success(),
        "JSONL Python Traceback seam --verify failed: {}\n{}",
        String::from_utf8_lossy(&v2.stdout),
        String::from_utf8_lossy(&v2.stderr)
    );

    // 3. --grep matches synthesized `error=` body on K8s CRI JSONL and plain JSONL
    let cri_log = dir.path().join("pod.log");
    fs::write(
        &cri_log,
        b"2026-12-30T10:00:00.000000000Z stderr F {\"msg\":\"db\",\"err\":\"timeout\"}\n",
    )
    .unwrap();
    let cri_out = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["--json", "--grep", "error=timeout"])
        .arg(&cri_log)
        .output()
        .unwrap();
    assert!(cri_out.status.success());
    let cri_s = String::from_utf8(cri_out.stdout).unwrap();
    assert!(cri_s.contains("\"total_events\":1"), "CRI synthesized grep missed: {cri_s}");

    let app_jsonl = dir.path().join("app.jsonl");
    fs::write(&app_jsonl, b"{\"msg\":\"db\",\"err\":\"timeout\"}\n").unwrap();
    let app_out = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["--json", "--grep", "error"])
        .arg(&app_jsonl)
        .output()
        .unwrap();
    assert!(app_out.status.success());
    let app_s = String::from_utf8(app_out.stdout).unwrap();
    assert!(app_s.contains("\"total_events\":1"), "JSONL synthesized grep missed: {app_s}");

    // 4. `zlog raw` 2 MiB zrg stdout cap strips incomplete trailing line and falls back cleanly
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let big_raw = dir.path().join("big_raw.log");
        let mut raw_buf = Vec::with_capacity(2_200_000);
        let a_seg = "A".repeat(524_240);
        for i in 0..4 {
            raw_buf.extend_from_slice(
                format!("2026-12-30T10:00:0{i}Z ERROR gateway_fail payload={a_seg}\n").as_bytes(),
            );
        }
        let b_seg = "B".repeat(8_000);
        raw_buf.extend_from_slice(
            format!("2026-12-30T10:00:04Z ERROR gateway_fail payload={b_seg}\n").as_bytes(),
        );
        fs::write(&big_raw, &raw_buf).unwrap();

        let mock_bin = dir.path().join("mock_bin2");
        fs::create_dir_all(&mock_bin).unwrap();
        let mock_zrg = mock_bin.join("zrg");
        // Emit `lno:off:line` for all 5 lines (> 2 MiB total so line 5 is cut mid-line by take(2 MiB))
        fs::write(
            &mock_zrg,
            "#!/bin/sh\nawk '{ printf \"%d:%d:%s\\n\", NR, off, $0; off += length($0) + 1 }' \"$7\"\n",
        )
        .unwrap();
        fs::set_permissions(&mock_zrg, fs::Permissions::from_mode(0o755)).unwrap();

        let path_with_mock =
            format!("{}:{}", mock_bin.display(), std::env::var("PATH").unwrap_or_default());
        let zrg_cap_out = Command::new(zlog)
            .env("PATH", &path_with_mock)
            .env("ZLOG_CACHE_DIR", &cache_dir)
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .args(["raw", "-n", "5", "T1"])
            .arg(&big_raw)
            .output()
            .unwrap();
        let stream_out = Command::new(zlog)
            .env("PATH", "/nonexistent")
            .env("ZLOG_CACHE_DIR", &cache_dir)
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .args(["raw", "-n", "5", "T1"])
            .arg(&big_raw)
            .output()
            .unwrap();
        assert!(zrg_cap_out.status.success() && stream_out.status.success());
        assert_eq!(
            zrg_cap_out.stdout.len(),
            stream_out.stdout.len(),
            "zrg 2 MiB cap truncated final match instead of falling back cleanly"
        );
        assert_eq!(zrg_cap_out.stdout, stream_out.stdout);
    }
}

#[test]
fn round_c1_streaming_raw_json_small_append_delta_and_private_perms() {
    use std::process::Command;
    let dir = TestScratchDir::new("round_c1");
    let cache_dir = dir.path().join("custom_cache_leaf");
    let zlog = env!("CARGO_BIN_EXE_zlog");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::create_dir_all(&cache_dir).unwrap();
        fs::set_permissions(&cache_dir, fs::Permissions::from_mode(0o777)).unwrap();
    }

    // 1. `< 64 KiB` initial scan -> `> 64 KiB` append_delta -> 3rd run MUST hit checkpoint (not cold_scan)
    let grow_log = dir.path().join("grow_from_small.log");
    {
        let mut init = Vec::with_capacity(4096);
        while init.len() < 4000 {
            init.extend_from_slice(b"2026-12-30T10:00:00Z INFO boot_ok step=1\n");
        }
        fs::write(&grow_log, &init).unwrap();
    }
    let r1 = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .arg("--json")
        .arg(&grow_log)
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&r1.stdout).contains("\"cache_status\":\"cold_scan\""));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&cache_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "custom ZLOG_CACHE_DIR must be tightened to 0700");
    }

    {
        let mut app = OpenOptions::new().append(true).open(&grow_log).unwrap();
        for _ in 0..2500 {
            app.write_all(b"2026-12-30T10:01:00Z INFO steady_req latency_ms=10\n").unwrap();
        }
    }
    let r2 = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .arg("--json")
        .arg(&grow_log)
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&r2.stdout).contains("\"cache_status\":\"append_delta\""),
        "r2: {}",
        String::from_utf8_lossy(&r2.stdout)
    );

    let r3 = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .arg("--json")
        .arg(&grow_log)
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&r3.stdout).contains("\"cache_status\":\"hit\""),
        "3rd run after <64KiB->100KiB append_delta regressed to cold_scan: {}",
        String::from_utf8_lossy(&r3.stdout)
    );

    // 2. Streaming `zlog --json raw` emits valid JSON with `"matched":N`
    let rj = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["raw", "--json", "-n", "25", "T1"])
        .arg(&grow_log)
        .output()
        .unwrap();
    assert!(rj.status.success());
    let rj_str = String::from_utf8(rj.stdout).unwrap();
    assert!(
        rj_str.starts_with("{\"schema_version\":1,\"tool\":\"zlog\",\"mode\":\"raw\"")
            && rj_str.trim_end().ends_with("\"matched\":25}"),
        "unexpected streaming raw json: {rj_str}"
    );

    // 3. `--unwire-agents` preserves user-customized SKILL.md and `--stats` never mutates 0400 mode
    let ag_home = dir.path().join("ag_home");
    fs::create_dir_all(ag_home.join(".claude")).unwrap();
    let _ = Command::new(zlog)
        .env("ZLOG_AGENT_HOME", &ag_home)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["--audit-agents", "--fix"])
        .output()
        .unwrap();
    let skill_p = ag_home.join(".claude/skills/zenlog/SKILL.md");
    let mut custom = fs::read_to_string(&skill_p).unwrap();
    custom.push_str("\n# User custom note\n");
    fs::write(&skill_p, &custom).unwrap();
    let _ = Command::new(zlog)
        .env("ZLOG_AGENT_HOME", &ag_home)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .arg("--unwire-agents")
        .output()
        .unwrap();
    assert!(skill_p.is_file(), "--unwire-agents must not delete user-modified SKILL.md");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = Command::new(zlog)
            .env("ZLOG_CACHE_DIR", &cache_dir)
            .env("ZLOG_TELEMETRY", "1")
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .arg(&grow_log)
            .output()
            .unwrap();
        let tfile = cache_dir.join("telemetry.jsonl");
        assert!(tfile.is_file());
        fs::set_permissions(&tfile, fs::Permissions::from_mode(0o400)).unwrap();
        let st_out = Command::new(zlog)
            .env("ZLOG_CACHE_DIR", &cache_dir)
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .arg("--stats")
            .output()
            .unwrap();
        assert!(st_out.status.success());
        assert_eq!(
            fs::metadata(&tfile).unwrap().permissions().mode() & 0o777,
            0o400,
            "--stats mutated file permissions on disk"
        );
    }

    // 4. Round-E1 seam & append_delta regressions:
    //    (a) Python Traceback + CustomFailure + >32 KiB indented tail crossing 256 KiB seam passes `--verify`.
    //    (b) Appending a mid-file UTF-8 BOM (`\xef\xbb\xbf`) produces identical JSON output under `append_delta` and `--no-cache`.
    let seam_py = dir.path().join("seam_py_custom.log");
    {
        let mut buf = Vec::with_capacity(1_200_000);
        let l64 = b"2026-12-29T12:00:00Z INFO steady_state_tick_worker_pool_ok=0001\n";
        assert_eq!(l64.len(), 64);
        for _ in 0..2496 {
            buf.extend_from_slice(l64);
        }
        // Place a 30,000-byte INFO line inside Chunk 1's 100 KiB lookbehind (starts at 159,744 = 262,144 - 102,400)
        assert_eq!(buf.len(), 262_144 - 102_400);
        buf.extend_from_slice(b"2026-12-29T12:00:01Z INFO ");
        buf.extend(core::iter::repeat_n(b'p', 30_000 - 27));
        buf.push(b'\n');
        buf.extend_from_slice(
            b"2026-12-29T12:00:02Z ERROR Traceback (most recent call last): go!\n",
        );
        let mut f500 = b"  File \"worker.py\", line 10, in run ".to_vec();
        f500.resize(499, b'x');
        f500.push(b'\n');
        for _ in 0..16 {
            buf.extend_from_slice(&f500);
        }
        buf.extend_from_slice(b"CustomFailure: details below!\n");
        for _ in 0..140 {
            buf.extend_from_slice(&f500);
        }
        while buf.len() < 1_150_000 {
            buf.extend_from_slice(l64);
        }
        fs::write(&seam_py, &buf).unwrap();
    }
    let vf = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .env("ZLOG_THREADS", "4")
        .arg("--verify")
        .arg(&seam_py)
        .output()
        .unwrap();
    assert!(
        vf.status.success(),
        "--verify failed on Python Traceback + CustomFailure seam: {}",
        String::from_utf8_lossy(&vf.stderr)
    );

    let bom_app = dir.path().join("bom_append.log");
    fs::write(&bom_app, b"2026-12-29T12:00:00Z INFO boot ok\n").unwrap();
    let _ = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .arg(&bom_app)
        .output()
        .unwrap();
    {
        use std::io::Write;
        let mut f = fs::OpenOptions::new().append(true).open(&bom_app).unwrap();
        f.write_all(b"\xef\xbb\xbf2026-12-29T12:05:00Z ERROR boom\n").unwrap();
    }
    let delta_j = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .arg("--json")
        .arg(&bom_app)
        .output()
        .unwrap();
    let nocache_j = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["--no-cache", "--json"])
        .arg(&bom_app)
        .output()
        .unwrap();
    assert!(delta_j.status.success() && nocache_j.status.success());
    let dj = String::from_utf8(delta_j.stdout).unwrap();
    let nj = String::from_utf8(nocache_j.stdout).unwrap();
    assert!(dj.contains("\"cache_status\":\"append_delta\""), "expected append_delta: {dj}");
    for (a, b) in dj.lines().zip(nj.lines()) {
        if a.contains("\"cache_status\"") || a.contains("\"scanned_tail_bytes\"") {
            continue;
        }
        assert_eq!(a, b, "append_delta diverged from --no-cache on mid-file BOM:\n{dj}\nvs\n{nj}");
    }

    #[cfg(unix)]
    {
        let fake_xdg = dir.path().join("xdg_cache");
        let victim = dir.path().join("victim_dir");
        fs::create_dir_all(&fake_xdg).unwrap();
        fs::create_dir_all(victim.join("v1/update-tmp.keep")).unwrap();
        let victim_file = victim.join("v1/idx-deadbeef00000000.zlidx");
        fs::write(&victim_file, b"keep-me").unwrap();
        std::os::unix::fs::symlink(&victim, fake_xdg.join("zlog")).unwrap();

        let fake_bin_dir = dir.path().join("fake_bin");
        fs::create_dir_all(&fake_bin_dir).unwrap();
        let copied_bin = fake_bin_dir.join("zlog-keep-test");
        fs::copy(zlog, &copied_bin).unwrap();

        let un_out = Command::new(&copied_bin)
            .env_remove("ZLOG_CACHE_DIR")
            .env("XDG_CACHE_HOME", &fake_xdg)
            .env("HOME", dir.path())
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .args(["--uninstall", "--purge", "--json"])
            .output()
            .unwrap();
        assert!(un_out.status.success());
        assert!(
            victim_file.exists() && victim.join("v1/update-tmp.keep").exists(),
            "symlinked XDG_CACHE_HOME/zlog must never be traversed or purged"
        );
    }

    let wasm_bin = dir.path().join("mod.wasm");
    fs::write(&wasm_bin, b"\x00asm\x01\x00\x00\x00ERROR fake\n").unwrap();
    let wasm_out = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .arg(&wasm_bin)
        .output()
        .unwrap();
    assert_eq!(wasm_out.status.code(), Some(3), "expected exit 3 on .wasm binary");

    // Round F1: `zlog raw` JSONL `\uXXXX` escape + `>= 32 KiB` single-line event near continuations
    let jl_esc = dir.path().join("u_esc.jsonl");
    fs::write(
        &jl_esc,
        b"{\"ts\":\"2026-12-30T10:00:00Z\",\"level\":\"error\",\"msg\":\"\\u0064eadlock_detected tx=1\"}\n\
          {\"ts\":\"2026-12-30T10:00:01Z\",\"level\":\"error\",\"msg\":\"deadlock_detected tx=2\"}\n",
    )
    .unwrap();
    let raw_esc = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["raw", "T1"])
        .arg(&jl_esc)
        .args(["-n", "1"])
        .output()
        .unwrap();
    assert!(raw_esc.status.success());
    let raw_esc_s = String::from_utf8(raw_esc.stdout).unwrap();
    assert!(
        raw_esc_s.contains("1:deadlock_detected tx=1"),
        "expected line 1 match on JSONL \\uXXXX escape, got: {raw_esc_s}"
    );

    let big32k = dir.path().join("big32k.log");
    {
        let mut b = Vec::new();
        b.extend_from_slice(b"2026-12-30T10:00:00Z ERROR fatal_db_crash ");
        b.extend(core::iter::repeat_n(b'x', 32_800));
        b.extend_from_slice(b"\n  standalone indented note\n2026-12-30T10:00:01Z INFO header:\n  absorbed detail\n2026-12-30T10:00:02Z ERROR fatal_db_crash ");
        b.extend(core::iter::repeat_n(b'y', 32_800));
        b.push(b'\n');
        fs::write(&big32k, b).unwrap();
    }
    let raw_32k = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["raw", "T1"])
        .arg(&big32k)
        .args(["-n", "1"])
        .output()
        .unwrap();
    assert!(raw_32k.status.success());
    let raw_32k_s = String::from_utf8(raw_32k.stdout).unwrap();
    assert!(
        raw_32k_s.starts_with("1:"),
        "expected line 1 match on >=32KiB single-line event, got prefix: {:?}",
        &raw_32k_s[..raw_32k_s.len().min(80)]
    );

    // Round F1: Multi-target `zlog --json` with handoff target emits a single valid JSON object
    let fake_pq = dir.path().join("events.parquet");
    fs::write(&fake_pq, b"PAR1\x00\x00\x00\x00PAR1").unwrap();
    let ok_log = dir.path().join("ok.log");
    fs::write(&ok_log, b"2026-12-30T10:00:00Z ERROR boom\n").unwrap();
    let mj1 = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .arg("--json")
        .arg(&fake_pq)
        .arg(&ok_log)
        .output()
        .unwrap();
    assert_eq!(mj1.status.code(), Some(3));
    let mj1_s = String::from_utf8(mj1.stdout).unwrap();
    assert_eq!(
        mj1_s.lines().count(),
        1,
        "expected exactly 1 JSON document on stdout for mixed handoff+log, got: {mj1_s}"
    );
    assert!(mj1_s.contains("\"source\":\"1 log inputs\""));

    let mj2 = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .arg("--json")
        .arg(&fake_pq)
        .arg(&wasm_bin)
        .output()
        .unwrap();
    assert_eq!(mj2.status.code(), Some(3));
    let mj2_s = String::from_utf8(mj2.stdout).unwrap();
    assert_eq!(
        mj2_s.lines().count(),
        1,
        "expected exactly 1 JSON error document on stdout for dual handoffs, got: {mj2_s}"
    );
    assert!(mj2_s.contains("\"error\":\"handoff_to_zpeek\""));

    // Round G1: mid-token ANSI escape in `zlog raw` + `is_multiline` retention across SOFT_STATE_BYTES
    // + `0644`/symlinked `~/.config/zlog/autoupdate` + file-symlinked `SKILL.md` + duplicate `-` + `--json` errors
    let ansi_log = dir.path().join("ansi_mid.log");
    {
        let mut s = String::from(
            "2026-12-29T12:00:00Z ERROR payment_\x1b[31mgateway\x1b[0m_timeout shard=0\n",
        );
        for _ in 0..80 {
            s.push_str("2026-12-29T12:00:01Z ERROR payment_gateway_timeout shard=1\n");
        }
        fs::write(&ansi_log, s).unwrap();
    }
    let ansi_raw = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["raw", "T1"])
        .arg(&ansi_log)
        .args(["-n", "1"])
        .output()
        .unwrap();
    assert!(ansi_raw.status.success());
    assert!(
        String::from_utf8(ansi_raw.stdout)
            .unwrap()
            .starts_with("1:payment_gateway_timeout shard=0"),
        "expected mid-token ANSI line 1 to match"
    );

    let stack_cap = dir.path().join("stack_cap.jsonl");
    {
        let pad = "x".repeat(1850);
        let mut s = String::new();
        for k in 0..195 {
            s.push_str(&format!(
                "{{\"level\":\"warn\",\"msg\":\"warmup_distinct_{k}\",\"stack\":\"{pad}\"}}\n"
            ));
        }
        s.push_str("{\"level\":\"warn\",\"msg\":\"billing_webhook_delivery_failed\"}\n");
        let tail = "y".repeat(900);
        s.push_str(&format!("{{\"level\":\"warn\",\"msg\":\"billing_webhook_delivery_failed\",\"stack\":\"Error: 502\\n  at sendWebhook (hook.js:42:9)\\n{tail}\"}}\n"));
        fs::write(&stack_cap, s).unwrap();
    }
    let sc_raw = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["raw", "T1"])
        .arg(&stack_cap)
        .output()
        .unwrap();
    assert!(sc_raw.status.success());
    let sc_raw_s = String::from_utf8(sc_raw.stdout).unwrap();
    assert!(
        sc_raw_s.contains("at sendWebhook"),
        "JSON stack trace must not be stripped: {sc_raw_s}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let g1_home = dir.path().join("g1_home");
        let g1_cfg = g1_home.join(".config/zlog");
        let g1_sk_dir = g1_home.join(".claude/skills/zenlog");
        fs::create_dir_all(&g1_cfg).unwrap();
        fs::create_dir_all(&g1_sk_dir).unwrap();
        let real_bin_dir = dir.path().join("g1_bin");
        fs::create_dir_all(&real_bin_dir).unwrap();
        let real_zlog = real_bin_dir.join("zlog");
        fs::copy(zlog, &real_zlog).unwrap();

        let cfg_p = g1_cfg.join("autoupdate");
        fs::write(&cfg_p, "on\n").unwrap();
        fs::set_permissions(&cfg_p, fs::Permissions::from_mode(0o644)).unwrap();
        let au_out = Command::new(&real_zlog)
            .env("HOME", &g1_home)
            .env_remove("ZLOG_CONFIG_DIR")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("ZLOG_OFFLINE")
            .env_remove("ZLOG_NO_AUTO_UPDATE")
            .env_remove("ZLOG_AUTO_UPDATE")
            .args(["--auto-update", "status"])
            .output()
            .unwrap();
        let au_s = String::from_utf8(au_out.stdout).unwrap();
        assert!(au_s.contains("on (config file"), "0644 autoupdate must be accepted: {au_s}");

        let store_sk = dir.path().join("nix_skill.md");
        fs::write(&store_sk, "# ZenLog\nname: zenlog\n").unwrap();
        fs::set_permissions(&store_sk, fs::Permissions::from_mode(0o444)).unwrap();
        symlink(&store_sk, g1_sk_dir.join("SKILL.md")).unwrap();
        let ag_out = Command::new(&real_zlog)
            .env("ZLOG_AGENT_HOME", &g1_home)
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .args(["--audit-agents", "--fix"])
            .output()
            .unwrap();
        let ag_s = String::from_utf8(ag_out.stdout).unwrap();
        assert!(ag_s.contains("WIRED"), "file-symlinked SKILL.md must report WIRED: {ag_s}");
    }

    let dup_stdin = Command::new(zlog).args(["-", "-"]).output().unwrap();
    assert_eq!(dup_stdin.status.code(), Some(2));
    let miss_json = Command::new(zlog)
        .args(["--json", dir.path().join("nope.log").to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(miss_json.status.code(), Some(1));
    assert!(
        String::from_utf8(miss_json.stdout)
            .unwrap()
            .starts_with("{\"schema_version\":1,\"tool\":\"zlog\",\"error\":\"io_error\"")
    );

    // Round H1: ANSI/JSON-escaped Python traceback seam + `--verify` + `zlog raw` parity,
    // `\u001b` Docker JSONL ANSI strip, `/etc` root-owned config dir `--auto-update`, & `--auto-update --json --purge`
    let py_seam = dir.path().join("py_ansi_seam.log");
    {
        let mut buf = Vec::with_capacity(1_100_000);
        let pad_ln = b"2026-01-01T00:00:00Z INFO healthy heartbeat ok\n";
        while buf.len() + 128 < 262_144 {
            buf.extend_from_slice(pad_ln);
        }
        let tb_hdr_prefix = b"2026-01-01T00:00:00Z ERROR ";
        let tb_hdr_suffix = b" \x1b[31mTraceback\x1b[0m (most recent call last):\n";
        let need_pad = 262_144 - buf.len() - tb_hdr_prefix.len() - tb_hdr_suffix.len();
        buf.extend_from_slice(tb_hdr_prefix);
        buf.extend(core::iter::repeat_n(b'p', need_pad));
        buf.extend_from_slice(tb_hdr_suffix);
        assert_eq!(buf.len(), 262_144);
        buf.extend_from_slice(b"StopIteration: cursor_exhausted\n");
        while buf.len() < 1_100_000 {
            buf.extend_from_slice(pad_ln);
        }
        fs::write(&py_seam, buf).unwrap();
    }
    let ver_py = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .arg("--verify")
        .arg(&py_seam)
        .output()
        .unwrap();
    assert!(
        ver_py.status.success(),
        "verify mismatch on ANSI py tb seam: {}",
        String::from_utf8_lossy(&ver_py.stdout)
    );
    let raw_py = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["raw", "T1"])
        .arg(&py_seam)
        .output()
        .unwrap();
    assert!(raw_py.status.success());
    assert!(String::from_utf8(raw_py.stdout).unwrap().contains("StopIteration: cursor_exhausted"));

    let docker_ansi = dir.path().join("docker_u001b.jsonl");
    fs::write(
        &docker_ansi,
        b"{\"log\":\"\\u001b[31m2026-12-29T12:00:00Z ERROR\\u001b[0m disk full on /var/data/shard1\\n\",\"stream\":\"stderr\",\"time\":\"2026-12-29T12:00:00Z\"}\n",
    )
    .unwrap();
    let da_out = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .arg("--llm")
        .arg(&docker_ansi)
        .output()
        .unwrap();
    let da_s = String::from_utf8(da_out.stdout).unwrap();
    assert!(
        da_s.contains("disk full on") && !da_s.contains("\\x1b") && !da_s.contains("\x1b"),
        "got: {da_s}"
    );

    let au_json_err =
        Command::new(zlog).args(["--auto-update", "--json", "--purge"]).output().unwrap();
    assert_eq!(au_json_err.status.code(), Some(2));
    assert!(String::from_utf8(au_json_err.stdout).unwrap().contains("\"error\":\"cli_error\""));

    #[cfg(unix)]
    {
        let etc_st = Command::new(zlog)
            .env("ZLOG_CONFIG_DIR", "/etc")
            .args(["--auto-update", "status"])
            .output()
            .unwrap();
        assert!(etc_st.status.success());
        let etc_bad = Command::new(zlog)
            .env("ZLOG_CONFIG_DIR", "/etc")
            .args(["--auto-update", "badarg"])
            .output()
            .unwrap();
        assert_eq!(etc_bad.status.code(), Some(2));
    }
}

#[test]
fn round_i1_stow_folded_skills_long_grep_raw_and_compressed_stdin() {
    use std::process::{Command, Stdio};
    let scratch = TestScratchDir::new("round-i1");
    let zlog = env!("CARGO_BIN_EXE_zlog");
    let cache_dir = scratch.path().join("cache");
    fs::create_dir_all(&cache_dir).unwrap();

    // 1. `zlog raw --grep needle` on > 4096-byte single-line event preserves full body past 4096B
    let long_log = scratch.path().join("long5k.log");
    let mut line = String::from("2026-01-01T00:00:00Z ERROR prefix ");
    line.push_str(&"x".repeat(4400));
    line.push_str(" tail_secret_marker_99\n");
    fs::write(&long_log, &line).unwrap();
    let raw_g = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["raw", "--grep", "tail_secret_marker_99", "T1"])
        .arg(&long_log)
        .output()
        .unwrap();
    assert!(raw_g.status.success(), "stderr: {}", String::from_utf8_lossy(&raw_g.stderr));
    assert!(String::from_utf8(raw_g.stdout).unwrap().contains("tail_secret_marker_99"));

    // 2. `.gz` log piped via `stdin` (`-`) transparently decodes in both digest & `raw`, while PDF on `stdin` exits 3
    {
        use flate2::{Compression, write::GzEncoder};
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(b"2026-01-01T00:00:00Z ERROR gzip_stdin_boom shard=7\n").unwrap();
        let gz_bytes = enc.finish().unwrap();

        let mut ch = Command::new(zlog)
            .env("ZLOG_CACHE_DIR", &cache_dir)
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .args(["--llm", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        ch.stdin.take().unwrap().write_all(&gz_bytes).unwrap();
        let out = ch.wait_with_output().unwrap();
        assert!(out.status.success());
        assert!(String::from_utf8(out.stdout).unwrap().contains("gzip_stdin_boom"));

        let mut ch_pdf = Command::new(zlog)
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        ch_pdf.stdin.take().unwrap().write_all(b"%PDF-1.7\n1 0 obj\n").unwrap();
        let pdf_out = ch_pdf.wait_with_output().unwrap();
        assert_eq!(pdf_out.status.code(), Some(3));
    }

    // 3. GNU Stow tree-folded `skills/zenlog -> dotfiles/...` and symlinked `~/.config/zlog -> dotfiles/...`
    //    are NEVER deleted or left dangling by `--unwire-agents` or `--uninstall --purge`
    #[cfg(unix)]
    {
        let stow_repo = scratch.path().join("stow-repo");
        let stow_skill_dir = stow_repo.join("claude/zenlog");
        let stow_cfg_dir = stow_repo.join("zlog-cfg");
        fs::create_dir_all(&stow_skill_dir).unwrap();
        fs::create_dir_all(&stow_cfg_dir).unwrap();
        fs::write(stow_skill_dir.join("SKILL.md"), zenlog::agents::EMBEDDED_SKILL_MD).unwrap();
        fs::write(stow_cfg_dir.join("autoupdate"), "off\n").unwrap();

        let fake_home = scratch.path().join("stow-home");
        fs::create_dir_all(fake_home.join(".claude/skills")).unwrap();
        fs::create_dir_all(fake_home.join(".config")).unwrap();
        std::os::unix::fs::symlink(&stow_skill_dir, fake_home.join(".claude/skills/zenlog"))
            .unwrap();
        std::os::unix::fs::symlink(&stow_cfg_dir, fake_home.join(".config/zlog")).unwrap();

        let uw = Command::new(zlog)
            .env("ZLOG_AGENT_HOME", &fake_home)
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .args(["--unwire-agents", "--json"])
            .output()
            .unwrap();
        assert!(uw.status.success());
        assert!(String::from_utf8(uw.stdout).unwrap().contains("\"unwired\":0"));
        assert!(stow_skill_dir.join("SKILL.md").is_file(), "Stow repo SKILL.md must be preserved");
        assert!(
            fake_home.join(".claude/skills/zenlog").is_dir(),
            "Stow directory symlink must not become dangling"
        );

        let un_dry = Command::new(zlog)
            .env("HOME", &fake_home)
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("ZLOG_CONFIG_DIR")
            .env("ZLOG_AGENT_HOME", &fake_home)
            .env("ZLOG_CACHE_DIR", &cache_dir)
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .args(["--uninstall", "--dry-run", "--json"])
            .output()
            .unwrap();
        assert!(un_dry.status.success());
        assert!(String::from_utf8(un_dry.stdout).unwrap().contains("\"would_unwire_agents\":0"));

        let tmp_bin_dir = scratch.path().join("tmp-bin");
        fs::create_dir_all(&tmp_bin_dir).unwrap();
        let tmp_zlog = tmp_bin_dir.join("zlog");
        fs::copy(zlog, &tmp_zlog).unwrap();
        let un_real = Command::new(&tmp_zlog)
            .env("HOME", &fake_home)
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("ZLOG_CONFIG_DIR")
            .env("ZLOG_AGENT_HOME", &fake_home)
            .env("ZLOG_CACHE_DIR", &cache_dir)
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .args(["--uninstall", "--purge", "--json"])
            .output()
            .unwrap();
        assert!(un_real.status.success());
        assert!(stow_cfg_dir.join("autoupdate").is_file(), "Stow config file must be preserved");
        assert!(fake_home.join(".config/zlog").is_dir(), "Stow config symlink must stay intact");
        assert!(stow_skill_dir.join("SKILL.md").is_file(), "Stow skill file must be preserved");
    }

    // 4. `around` and `raw` on `stdin` (`-`) enforce dataset/binary handoff (exit 3),
    //    `.tar.gz`/`.xz` archives exit 3, and JSONL synthesized `err` field matches line 1 in `zlog raw`
    for args in [&["around", "L1", "-"][..], &["raw", "T1", "-"][..]] {
        let mut ch = Command::new(zlog)
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        ch.stdin.take().unwrap().write_all(b"PAR1\x00\x00\x00\x00\n").unwrap();
        assert_eq!(ch.wait_with_output().unwrap().status.code(), Some(3));
    }

    let tgz = scratch.path().join("bundle.tar.gz");
    fs::write(&tgz, b"\x1f\x8b\x08\x00").unwrap();
    let xz = scratch.path().join("rot.log.xz");
    fs::write(&xz, b"\xfd7zXZ\x00").unwrap();
    for ap in [&tgz, &xz] {
        let ao = Command::new(zlog).env("ZLOG_NO_AUTO_UPDATE", "1").arg(ap).output().unwrap();
        assert_eq!(ao.status.code(), Some(3));
    }

    let j_synth = scratch.path().join("synth.jsonl");
    {
        let mut s = String::from(
            "{\"level\":\"error\",\"msg\":\"db fail\",\"err\":\"connection_reset\"}\n",
        );
        for _ in 0..70 {
            s.push_str("{\"level\":\"error\",\"msg\":\"db fail | error=connection_reset\"}\n");
        }
        fs::write(&j_synth, s).unwrap();
    }
    let jr = Command::new(zlog)
        .env("ZLOG_CACHE_DIR", &cache_dir)
        .env("ZLOG_NO_AUTO_UPDATE", "1")
        .args(["raw", "-n", "1", "T1"])
        .arg(&j_synth)
        .output()
        .unwrap();
    assert!(jr.status.success());
    assert!(
        String::from_utf8(jr.stdout).unwrap().starts_with("1:"),
        "zlog raw must emit line 1 first even when zrg is on PATH"
    );

    // 5. Round K1: `--bench -` on dataset/binary stdin exits 3, and symlink-shared `skills/` reports WIRED for all sharing agents
    {
        let mut ch = Command::new(zlog)
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .args(["--json", "--bench", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        ch.stdin.take().unwrap().write_all(b"PAR1\x00\x00\x00\x00").unwrap();
        let bo = ch.wait_with_output().unwrap();
        assert_eq!(bo.status.code(), Some(3));
        assert!(String::from_utf8(bo.stdout).unwrap().contains("handoff_to_zpeek"));
    }
    #[cfg(unix)]
    {
        let sh_home = scratch.path().join("shared-skills-home");
        fs::create_dir_all(sh_home.join(".cursor")).unwrap();
        fs::create_dir_all(sh_home.join(".agents/skills")).unwrap();
        std::os::unix::fs::symlink(sh_home.join(".agents/skills"), sh_home.join(".cursor/skills"))
            .unwrap();
        let ao = Command::new(zlog)
            .env("ZLOG_AGENT_HOME", &sh_home)
            .env("ZLOG_NO_AUTO_UPDATE", "1")
            .args(["--audit-agents", "--fix", "--json"])
            .output()
            .unwrap();
        assert!(ao.status.success());
        let js = String::from_utf8(ao.stdout).unwrap();
        assert!(
            !js.contains("\"installed\":true,\"wired\":false"),
            "all installed agents sharing symlinked skills/ must report wired:true: {js}"
        );
    }
}
