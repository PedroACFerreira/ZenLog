//! Bounded-RAM streaming & parallel `pread` log ingestion engine.
//! Supports uncompressed `.log`/`.txt`/`.jsonl`, multi-member `.gz` (`zlib-rs`),
//! `.zst` (`ruzstd`), `stdin` (`-`), directory log walks, and cross-tool handoff.

use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

use flate2::read::MultiGzDecoder;

use crate::{
    cache::{load_append_checkpoint, save_append_checkpoint},
    drain::DrainState,
    multiline::{EventStitcher, is_continuation_raw_line},
    simd::{
        ChunkFastFlags, ChunkHazards, Severity, parse_line, scan_chunk_hazards_with_seam_flags,
    },
    slicer::parallel_pread_fold,
    sys::{FileStamp, check_umbrella_dir, open_regular_ro, pread_full, sanitize_tty_str},
};

pub struct PrefixedReader<R> {
    prefix: [u8; 8],
    pos: usize,
    len: usize,
    inner: R,
}

impl<R: Read> PrefixedReader<R> {
    fn new(inner: R) -> Self {
        Self { prefix: [0u8; 8], pos: 0, len: 0, inner }
    }

    fn unread(&mut self, bytes: &[u8]) {
        let n = bytes.len().min(8);
        self.prefix[..n].copy_from_slice(&bytes[..n]);
        self.pos = 0;
        self.len = n;
    }

    fn read_up_to_8(&mut self, out: &mut [u8; 8]) -> io::Result<usize> {
        let mut got = 0usize;
        while got < 8 {
            let n = self.read(&mut out[got..])?;
            if n == 0 {
                break;
            }
            got += n;
        }
        Ok(got)
    }
}

impl<R: Read> Read for PrefixedReader<R> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.len {
            let avail = (self.len - self.pos).min(dst.len());
            dst[..avail].copy_from_slice(&self.prefix[self.pos..self.pos + avail]);
            self.pos += avail;
            if self.pos == self.len {
                self.pos = 0;
                self.len = 0;
            }
            return Ok(avail);
        }
        self.inner.read(dst)
    }
}

/// Multi-frame Zstd stream decoder supporting concatenated `.zst` frames and skippable frames
/// even across short or 1-byte reader refills.
pub struct MultiZstdReader<R: Read> {
    inner: Option<PrefixedReader<R>>,
    dec: Option<
        ruzstd::decoding::StreamingDecoder<PrefixedReader<R>, ruzstd::decoding::FrameDecoder>,
    >,
}

impl<R: Read> MultiZstdReader<R> {
    pub fn new(inner: R) -> Self {
        Self { inner: Some(PrefixedReader::new(inner)), dec: None }
    }
}

impl<R: Read> Read for MultiZstdReader<R> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        loop {
            if let Some(ref mut d) = self.dec {
                let n = d.read(dst)?;
                if n > 0 {
                    return Ok(n);
                }
                let r = self.dec.take().expect("dec present").into_inner();
                self.inner = Some(r);
            }
            let Some(mut r) = self.inner.take() else {
                return Ok(0);
            };
            // Skip any Zstd skippable frames (`0x184D2A50..=0x184D2A5F`) across arbitrary read sizes
            loop {
                let mut hdr = [0u8; 8];
                let got = r.read_up_to_8(&mut hdr)?;
                if got == 0 {
                    self.inner = Some(r);
                    return Ok(0);
                }
                if got == 8 {
                    let magic = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
                    if (magic & 0xFFFF_FFF0) == 0x184D_2A50 {
                        let skip_len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as u64;
                        let copied = io::copy(&mut (&mut r).take(skip_len), &mut io::sink())?;
                        if copied < skip_len {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated zstd skippable frame",
                            ));
                        }
                        continue;
                    }
                }
                r.unread(&hdr[..got]);
                break;
            }
            let d = ruzstd::decoding::StreamingDecoder::new(r)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            self.dec = Some(d);
        }
    }
}

/// Returns true iff `file[..end_off]` ends on a clean non-continuation, non-error `\n` boundary,
/// ensuring future appended stack-trace lines cannot split an in-flight multi-line error across checkpoints.
fn is_safe_checkpoint_tail(file: &fs::File, end_off: u64) -> bool {
    if end_off == 0 {
        return false;
    }
    let probe_len = (end_off.min(4096)) as usize;
    let mut buf = [0u8; 4096];
    let Ok(n) = pread_full(file, &mut buf[..probe_len], end_off - probe_len as u64) else {
        return false;
    };
    if n == 0 || buf[n - 1] != b'\n' {
        return false;
    }
    let without_lf = &buf[..n - 1];
    let ls = match memchr::memrchr(b'\n', without_lf) {
        Some(p) => p + 1,
        None if end_off > probe_len as u64 => return false,
        None => 0,
    };
    let last_line = without_lf[ls..].strip_suffix(b"\r").unwrap_or(&without_lf[ls..]);
    if last_line.is_empty() || is_continuation_raw_line(last_line) {
        return false;
    }
    let trimmed = last_line.trim_ascii_end();
    if trimmed.ends_with(b":") || memchr::memmem::find(trimmed, b"panic:").is_some() {
        return false;
    }
    parse_line(last_line).severity < Severity::Error
}

fn is_safe_appended_first_line(file: &fs::File, off: u64, end_off: u64) -> bool {
    let want = ((end_off - off).min(512)) as usize;
    if want == 0 {
        return true;
    }
    let mut buf = [0u8; 512];
    let Ok(n) = pread_full(file, &mut buf[..want], off) else {
        return false;
    };
    if n == 0 {
        return false;
    }
    let end = memchr::memchr(b'\n', &buf[..n]).unwrap_or(n);
    let line = buf[..end].strip_suffix(b"\r").unwrap_or(&buf[..end]);
    !line.is_empty() && !is_continuation_raw_line(line)
}

fn incomplete_utf8_suffix(b: &[u8]) -> &[u8] {
    let n = b.len();
    let max_back = n.min(3);
    for back in 1..=max_back {
        let idx = n - back;
        let lead = b[idx];
        if lead < 0x80 {
            return &[];
        }
        if (0xC2..=0xF4).contains(&lead) {
            let width = if lead < 0xE0 {
                2
            } else if lead < 0xF0 {
                3
            } else {
                4
            };
            let tail = &b[idx + 1..];
            if tail.iter().all(|&c| (c & 0xC0) == 0x80) && back < width {
                if let Some(&b1) = tail.first()
                    && ((lead == 0xE0 && b1 < 0xA0)
                        || (lead == 0xED && b1 >= 0xA0)
                        || (lead == 0xF0 && b1 < 0x90)
                        || (lead == 0xF4 && b1 >= 0x90))
                {
                    return &[];
                }
                return &b[idx..];
            }
            return &[];
        }
        if (lead & 0xC0) != 0x80 {
            return &[];
        }
    }
    &[]
}

const STREAM_BUF_BYTES: usize = 256 * 1024;
const MAX_CARRY_LINE_BYTES: usize = 256 * 1024;

#[derive(Clone, Debug, Default)]
pub struct ScanFilter {
    pub since_ms: Option<i64>,
    pub until_ms: Option<i64>,
    pub min_sev: Option<Severity>,
    pub grep_sub: Option<String>,
    pub use_cache: bool,
    pub max_threads: usize,
}

impl ScanFilter {
    pub fn is_unfiltered(&self) -> bool {
        self.since_ms.is_none()
            && self.until_ms.is_none()
            && self.min_sev.is_none()
            && self.grep_sub.is_none()
    }
}

pub struct ScanOutcome {
    pub label: String,
    pub bytes_total: u64,
    pub state: DrainState,
    pub cache_status: &'static str,
    pub scanned_tail_bytes: Option<u64>,
}

#[derive(Debug)]
pub enum HandoffNotice {
    SuggestZpeek { reason: &'static str, kind: &'static str },
    RefuseBinary { reason: &'static str },
}

/// Checks magic bytes and extensions to hand off structured datasets to `zpeek`
/// and refuse non-log binary archives/documents cleanly.
pub fn check_file_handoff(path: &Path, head: &[u8], tail: &[u8]) -> Option<HandoffNotice> {
    if head.starts_with(b"PAR1") || (tail.len() >= 4 && &tail[tail.len() - 4..] == b"PAR1") {
        return Some(HandoffNotice::SuggestZpeek {
            kind: "parquet",
            reason: "Parquet columnar dataset detected — use `zpeek` for zero-scan schema, stats & sample rows",
        });
    }
    if head.starts_with(b"SQLite format 3\0") {
        return Some(HandoffNotice::SuggestZpeek {
            kind: "sqlite",
            reason: "SQLite 3 database detected — use `zpeek` for zero-lock B-tree schema, row counts & samples",
        });
    }
    if head.starts_with(b"ARROW1\0\0") || (tail.len() >= 6 && &tail[tail.len() - 6..] == b"ARROW1")
    {
        return Some(HandoffNotice::SuggestZpeek {
            kind: "arrow_ipc",
            reason: "Arrow IPC / Feather v2 file detected — use `zpeek` for instant schema & batch stats",
        });
    }
    if head.len() >= 12 && &head[8..12] == b"DUCK" {
        return Some(HandoffNotice::SuggestZpeek {
            kind: "duckdb",
            reason: "DuckDB database file detected — use `zpeek` to inspect tables & column stats",
        });
    }
    if head.starts_with(b"%PDF-") {
        return Some(HandoffNotice::RefuseBinary {
            reason: "PDF document detected — `zlog` summarizes text and JSONL logs (.log, .jsonl, .gz, .zst)",
        });
    }
    if head.starts_with(b"PK\x03\x04") {
        return Some(HandoffNotice::RefuseBinary {
            reason: "ZIP / Office archive detected — pass `.gz`, `.zst`, or plain text/JSONL logs to `zlog`",
        });
    }
    if head.starts_with(b"\x7fELF") || head.starts_with(b"MZ\x90\x00") {
        return Some(HandoffNotice::RefuseBinary {
            reason: "compiled executable binary detected — pass text or JSONL logs to `zlog`",
        });
    }

    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        let lower = ext.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "parquet"
                | "pq"
                | "sqlite"
                | "sqlite3"
                | "db"
                | "duckdb"
                | "arrow"
                | "feather"
                | "arrows"
                | "csv"
                | "tsv"
                | "psv"
        ) {
            return Some(HandoffNotice::SuggestZpeek {
                kind: "tabular",
                reason: "tabular/columnar dataset extension detected — use `zpeek` for schema, stats & hazards",
            });
        }
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CompressionKind {
    None,
    Gzip,
    Zstd,
}

fn detect_compression(path: &Path, head: &[u8]) -> CompressionKind {
    if head.len() >= 2 && head[0] == 0x1f && head[1] == 0x8b {
        return CompressionKind::Gzip;
    }
    if head.len() >= 4 && head[0..4] == [0x28, 0xb5, 0x2f, 0xfd] {
        return CompressionKind::Zstd;
    }
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        if ext.eq_ignore_ascii_case("gz") {
            return CompressionKind::Gzip;
        }
        if ext.eq_ignore_ascii_case("zst") || ext.eq_ignore_ascii_case("zstd") {
            return CompressionKind::Zstd;
        }
    }
    CompressionKind::None
}

pub fn scan_target_path(
    path: &Path,
    filter: &ScanFilter,
) -> Result<ScanOutcome, Result<HandoffNotice, io::Error>> {
    if path == Path::new("-") {
        let stdin = io::stdin();
        let mut lock = stdin.lock();
        let (state, bytes) = scan_reader_streaming(&mut lock, 0, filter);
        return Ok(ScanOutcome {
            label: "stdin".to_string(),
            bytes_total: bytes,
            state,
            cache_status: "stream",
            scanned_tail_bytes: None,
        });
    }

    if path.is_dir() {
        return scan_directory_logs(path, filter).map_err(Err);
    }

    let (file, stamp) = open_regular_ro(path).map_err(Err)?;
    let mut head = [0u8; 64];
    let n_head = pread_full(&file, &mut head, 0).map_err(Err)?;
    let mut tail = [0u8; 16];
    let tail_off = stamp.size.saturating_sub(16);
    let n_tail =
        if stamp.size > 0 { pread_full(&file, &mut tail, tail_off).map_err(Err)? } else { 0 };

    if let Some(notice) = check_file_handoff(path, &head[..n_head], &tail[..n_tail]) {
        return Err(Ok(notice));
    }

    let comp = detect_compression(path, &head[..n_head]);
    let label = sanitize_tty_str(&path.display().to_string(), true);

    match comp {
        CompressionKind::Gzip => {
            let mut dec = MultiGzDecoder::new(file);
            let (state, _) = scan_reader_streaming(&mut dec, 0, filter);
            Ok(ScanOutcome {
                label,
                bytes_total: stamp.size,
                state,
                cache_status: "stream_gz",
                scanned_tail_bytes: None,
            })
        }
        CompressionKind::Zstd => {
            let (state, _) = scan_zstd_streaming(file, filter);
            Ok(ScanOutcome {
                label,
                bytes_total: stamp.size,
                state,
                cache_status: "stream_zst",
                scanned_tail_bytes: None,
            })
        }
        CompressionKind::None => {
            let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
            if filter.use_cache
                && filter.is_unfiltered()
                && let Some(mut hit) = load_append_checkpoint(&canon, &file, &stamp)
            {
                if hit.byte_offset == stamp.size {
                    return Ok(ScanOutcome {
                        label,
                        bytes_total: stamp.size,
                        state: hit.state,
                        cache_status: "hit",
                        scanned_tail_bytes: Some(0),
                    });
                }
                if is_safe_appended_first_line(&file, hit.byte_offset, stamp.size) {
                    let delta_bytes = stamp.size - hit.byte_offset;
                    let (tail_state, ended_with_lf) = scan_file_range_sequential(
                        &file,
                        hit.byte_offset,
                        stamp.size,
                        hit.line_offset,
                        filter,
                    )
                    .map_err(Err)?;
                    let new_line_off = hit.line_offset + tail_state.raw_lf_count;
                    hit.state.raw_lf_count = new_line_off;
                    hit.state.merge_ordered(tail_state);
                    if ended_with_lf && is_safe_checkpoint_tail(&file, stamp.size) {
                        let _ = save_append_checkpoint(
                            &canon,
                            &file,
                            &stamp,
                            stamp.size,
                            new_line_off,
                            &hit.state,
                        );
                    }
                    return Ok(ScanOutcome {
                        label,
                        bytes_total: stamp.size,
                        state: hit.state,
                        cache_status: "append_delta",
                        scanned_tail_bytes: Some(delta_bytes),
                    });
                }
            }

            let state =
                scan_uncompressed_parallel(path, &file, &stamp, stamp.size, filter).map_err(Err)?;
            if filter.use_cache
                && filter.is_unfiltered()
                && is_safe_checkpoint_tail(&file, stamp.size)
            {
                let _ = save_append_checkpoint(
                    &canon,
                    &file,
                    &stamp,
                    stamp.size,
                    state.raw_lf_count,
                    &state,
                );
            }
            Ok(ScanOutcome {
                label,
                bytes_total: stamp.size,
                state,
                cache_status: if filter.use_cache { "cold_scan" } else { "uncached" },
                scanned_tail_bytes: Some(stamp.size),
            })
        }
    }
}

fn is_compressed_log_file(path: &Path) -> bool {
    if let Some(ext) = path.extension().and_then(|e| e.to_str())
        && (ext.eq_ignore_ascii_case("gz")
            || ext.eq_ignore_ascii_case("gzip")
            || ext.eq_ignore_ascii_case("zst")
            || ext.eq_ignore_ascii_case("zstd"))
    {
        return true;
    }
    if let Ok(mut f) = std::fs::File::open(path) {
        let mut hdr = [0u8; 4];
        if let Ok(n) = std::io::Read::read(&mut f, &mut hdr) {
            if n >= 2 && hdr[0] == 0x1f && hdr[1] == 0x8b {
                return true;
            }
            if n >= 4 && hdr == [0x28, 0xb5, 0x2f, 0xfd] {
                return true;
            }
        }
    }
    false
}

fn scan_directory_logs(dir: &Path, filter: &ScanFilter) -> io::Result<ScanOutcome> {
    check_umbrella_dir(dir, None)
        .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
    let mut files = Vec::new();
    collect_log_files(dir, 0, &mut files)?;
    files.sort();

    let workers = if filter.max_threads == 0 {
        crate::slicer::max_worker_threads().min(3)
    } else {
        filter.max_threads.min(3)
    }
    .min(files.len().max(1));
    let mut combined = DrainState::new();
    let mut total_bytes = 0u64;
    let mut cum_lines = 0u64;

    if workers <= 1 || files.len() < 4 {
        for fp in &files {
            if let Ok(mut out) = scan_target_path(fp, filter) {
                total_bytes += out.bytes_total;
                out.state.offset_lines(cum_lines);
                cum_lines += out.state.raw_lf_count.max(out.state.total_lines_in_events);
                combined.raw_lf_count = cum_lines;
                combined.merge_ordered(out.state);
            }
        }
    } else {
        let mut sub_filter = filter.clone();
        sub_filter.max_threads = 1;
        let mut cursor = 0usize;
        while cursor < files.len() {
            if is_compressed_log_file(&files[cursor]) {
                // `.zst` decoders allocate up to an 8 MiB window; scan compressed shards 1-by-1 in order (< 12 MiB RSS!).
                if let Ok(mut out) = scan_target_path(&files[cursor], &sub_filter) {
                    total_bytes += out.bytes_total;
                    out.state.offset_lines(cum_lines);
                    cum_lines += out.state.raw_lf_count.max(out.state.total_lines_in_events);
                    combined.raw_lf_count = cum_lines;
                    combined.merge_ordered(out.state);
                }
                cursor += 1;
                continue;
            }
            let mut end = cursor + 1;
            while end < files.len()
                && end - cursor < workers
                && !is_compressed_log_file(&files[end])
            {
                end += 1;
            }
            let batch = &files[cursor..end];
            cursor = end;
            if batch.len() == 1 {
                if let Ok(mut out) = scan_target_path(&batch[0], &sub_filter) {
                    total_bytes += out.bytes_total;
                    out.state.offset_lines(cum_lines);
                    cum_lines += out.state.raw_lf_count.max(out.state.total_lines_in_events);
                    combined.raw_lf_count = cum_lines;
                    combined.merge_ordered(out.state);
                }
                continue;
            }
            let bw = workers.min(batch.len());
            let next_idx = core::sync::atomic::AtomicUsize::new(0);
            let slots: Vec<std::sync::Mutex<Option<ScanOutcome>>> =
                (0..batch.len()).map(|_| std::sync::Mutex::new(None)).collect();
            std::thread::scope(|s| {
                let mut spawned = 0usize;
                for wid in 0..bw {
                    let next_ref = &next_idx;
                    let files_ref = batch;
                    let slots_ref = &slots;
                    let filt_ref = &sub_filter;
                    if std::thread::Builder::new()
                        .name(format!("zlog-dir{wid}"))
                        .stack_size(512 * 1024)
                        .spawn_scoped(s, move || {
                            loop {
                                let idx =
                                    next_ref.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                if idx >= files_ref.len() {
                                    break;
                                }
                                if let Ok(out) = scan_target_path(&files_ref[idx], filt_ref)
                                    && let Ok(mut g) = slots_ref[idx].lock()
                                {
                                    *g = Some(out);
                                }
                            }
                        })
                        .is_ok()
                    {
                        spawned += 1;
                    }
                }
                if spawned == 0 {
                    loop {
                        let idx = next_idx.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                        if idx >= batch.len() {
                            break;
                        }
                        if let Ok(out) = scan_target_path(&batch[idx], &sub_filter)
                            && let Ok(mut g) = slots[idx].lock()
                        {
                            *g = Some(out);
                        }
                    }
                }
            });
            for slot in slots {
                if let Ok(mut g) = slot.into_inner()
                    && let Some(mut out) = g.take()
                {
                    total_bytes += out.bytes_total;
                    out.state.offset_lines(cum_lines);
                    cum_lines += out.state.raw_lf_count.max(out.state.total_lines_in_events);
                    combined.raw_lf_count = cum_lines;
                    combined.merge_ordered(out.state);
                }
            }
        }
    }

    Ok(ScanOutcome {
        label: format!(
            "{} ({} files)",
            sanitize_tty_str(&dir.display().to_string(), true),
            files.len()
        ),
        bytes_total: total_bytes,
        state: combined,
        cache_status: "dir_scan",
        scanned_tail_bytes: Some(total_bytes),
    })
}

fn collect_log_files(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) -> io::Result<()> {
    if depth > 4 || out.len() >= 512 {
        return Ok(());
    }
    for ent in fs::read_dir(dir)?.flatten() {
        let Ok(ft) = ent.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let p = ent.path();
        if ft.is_dir() {
            let name = ent.file_name();
            if name
                .to_str()
                .is_some_and(|s| s.starts_with('.') || s == "node_modules" || s == "target")
            {
                continue;
            }
            let _ = collect_log_files(&p, depth + 1, out);
        } else if ft.is_file() && is_likely_log_filename(&p) {
            out.push(p);
        }
    }
    Ok(())
}

fn is_likely_log_filename(p: &Path) -> bool {
    let Some(name) = p.file_name().and_then(|s| s.to_str()) else { return false };
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".log")
        || lower.ends_with(".jsonl")
        || lower.ends_with(".ndjson")
        || lower.ends_with(".log.gz")
        || lower.ends_with(".log.zst")
        || lower.ends_with(".jsonl.gz")
        || lower.ends_with(".jsonl.zst")
        || lower.ends_with(".out")
        || lower.ends_with(".err")
}

pub fn scan_uncompressed_parallel(
    path: &Path,
    file: &fs::File,
    stamp: &FileStamp,
    file_len: u64,
    filter: &ScanFilter,
) -> io::Result<DrainState> {
    let grep_ref = filter.grep_sub.as_deref();
    let grep_bytes = grep_ref.map(str::as_bytes);
    let batches = parallel_pread_fold(
        path,
        file,
        stamp,
        0,
        file_len,
        filter.max_threads,
        DrainState::new,
        |st, win| {
            let allow_split = win.chunk_idx + 1 < win.total_chunks;
            let lb_pre = win.lookbehind_bytes;
            let prev_cr = lb_pre.last() == Some(&b'\r');
            let utf8_seam = incomplete_utf8_suffix(lb_pre);
            let (hz, _, fast_flags) = scan_chunk_hazards_with_seam_flags(
                win.raw_owned_bytes,
                win.raw_start_offset,
                utf8_seam,
                allow_split,
                prev_cr,
            );
            let chunk_clean_ascii = fast_flags.pure_ascii && !fast_flags.has_ansi;
            let ls = (win.start_byte_offset - win.raw_start_offset) as usize;
            let skipped_lfs = memchr::memchr_iter(
                b'\n',
                &win.raw_owned_bytes[..ls.min(win.raw_owned_bytes.len())],
            )
            .count() as u64;

            let mut rel_line = 1 + st.raw_lf_count + skipped_lfs;
            st.raw_lf_count += hz.lf_count;
            st.hazards.merge(&hz);

            let owned_limit = win.raw_owned_bytes.len().saturating_sub(ls);
            let lb = win.logical_bytes;
            let mut stitcher = EventStitcher::new();
            if let Some(pl) = win.preceding_line {
                stitcher.seed_prev_line(pl);
            }
            let mut ansi_scratch = Vec::new();
            let mut pos = 0usize;
            let mut cached_lf = memchr::memchr(b'\n', lb);
            while pos < lb.len() {
                let (line_end, next_pos) = match cached_lf {
                    Some(lf_pos) => (lf_pos, lf_pos + 1),
                    None => (lb.len(), lb.len()),
                };
                let next_lf = if next_pos < lb.len() {
                    memchr::memchr(b'\n', &lb[next_pos..]).map(|d| next_pos + d)
                } else {
                    None
                };
                cached_lf = next_lf;

                let raw_full = &lb[pos..line_end];
                let raw_no_cr = raw_full.strip_suffix(b"\r").unwrap_or(raw_full);
                // Enforce exact `MAX_CARRY_LINE_BYTES` (256 KiB <= `OVERLAP_BYTES`) parity with `scan_reader_streaming`!
                let raw_line = &raw_no_cr[..raw_no_cr.len().min(MAX_CARRY_LINE_BYTES)];
                if pos < owned_limit {
                    // Zero-alloc single-line fast path, including immediately re-entering after flushing a completed active event!
                    let starts_py_tb = crate::multiline::contains_traceback_header(raw_line);
                    let next_is_cont = if next_pos < lb.len() {
                        let peek_end = next_lf.unwrap_or(lb.len());
                        let peek_line = lb[next_pos..peek_end]
                            .strip_suffix(b"\r")
                            .unwrap_or(&lb[next_pos..peek_end]);
                        if peek_line.is_empty() {
                            let clean_cur = if memchr::memchr(0x1b, raw_line).is_some() {
                                crate::simd::strip_ansi(raw_line, &mut ansi_scratch)
                            } else {
                                raw_line
                            };
                            crate::multiline::line_can_bridge_blank(clean_cur)
                        } else {
                            crate::multiline::is_continuation_after(Some(raw_line), peek_line)
                        }
                    } else {
                        false
                    };

                    if !starts_py_tb && !next_is_cont && !stitcher.would_continue_or_shape(raw_line)
                    {
                        if stitcher.has_active()
                            && let Some(ev) = stitcher.finish()
                        {
                            st.ingest_event(
                                ev,
                                filter.since_ms,
                                filter.until_ms,
                                filter.min_sev,
                                grep_ref,
                            );
                        }
                        st.ingest_single_raw_line_ex(
                            rel_line,
                            raw_line,
                            &mut ansi_scratch,
                            filter.since_ms,
                            filter.until_ms,
                            filter.min_sev,
                            grep_ref,
                            chunk_clean_ascii && line_end <= owned_limit,
                        );
                        stitcher.clear_prev_line();
                    } else if let Some(ev) =
                        stitcher.push_line_with_grep(rel_line, raw_line, grep_bytes)
                    {
                        st.ingest_event(
                            ev,
                            filter.since_ms,
                            filter.until_ms,
                            filter.min_sev,
                            grep_ref,
                        );
                    }
                } else if stitcher.has_active() {
                    if let Some(ev) = stitcher.push_line_with_grep(rel_line, raw_line, grep_bytes) {
                        st.ingest_event(
                            ev,
                            filter.since_ms,
                            filter.until_ms,
                            filter.min_sev,
                            grep_ref,
                        );
                        stitcher.clear_active();
                        break;
                    }
                    if !stitcher.has_active() {
                        break;
                    }
                } else {
                    break;
                }
                rel_line += 1;
                pos = next_pos;
            }
            if let Some(ev) = stitcher.finish() {
                st.ingest_event(ev, filter.since_ms, filter.until_ms, filter.min_sev, grep_ref);
            }
        },
    )?;

    let mut total = DrainState::new();
    let mut cum_raw_lf = 0u64;
    for (_, mut batch_st) in batches {
        batch_st.offset_lines(cum_raw_lf);
        cum_raw_lf += batch_st.raw_lf_count;
        total.merge_ordered(batch_st);
    }
    total.raw_lf_count = cum_raw_lf;
    Ok(total)
}

fn scan_file_range_sequential(
    file: &fs::File,
    start_off: u64,
    end_off: u64,
    base_line_offset: u64,
    filter: &ScanFilter,
) -> io::Result<(DrainState, bool)> {
    struct PreadRangeReader<'a> {
        file: &'a fs::File,
        pos: u64,
        end: u64,
        last_byte: u8,
    }
    impl Read for PreadRangeReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.end {
                return Ok(0);
            }
            let cap = ((self.end - self.pos).min(buf.len() as u64)) as usize;
            let n = pread_full(self.file, &mut buf[..cap], self.pos)?;
            if n > 0 {
                self.last_byte = buf[n - 1];
                self.pos += n as u64;
            }
            Ok(n)
        }
    }
    let mut rdr = PreadRangeReader { file, pos: start_off, end: end_off, last_byte: 0 };
    let (mut st, _) = scan_reader_streaming(&mut rdr, base_line_offset, filter);
    if let Some(ref mut o) = st.hazards.first_nul_off {
        *o += start_off;
    }
    if let Some(ref mut o) = st.hazards.first_invalid_utf8_off {
        *o += start_off;
    }
    Ok((st, rdr.last_byte == b'\n'))
}

fn scan_zstd_streaming(file: fs::File, filter: &ScanFilter) -> (DrainState, u64) {
    let mut dec = MultiZstdReader::new(io::BufReader::with_capacity(64 * 1024, file));
    scan_reader_streaming(&mut dec, 0, filter)
}

/// Bounded-RAM streaming scanner (`<= 512 KiB` working buffers even on 10 MB single-line inputs).
pub fn scan_reader_streaming<R: Read>(
    reader: &mut R,
    base_line_offset: u64,
    filter: &ScanFilter,
) -> (DrainState, u64) {
    let mut st = DrainState::new();
    let mut stitcher = EventStitcher::new();
    let mut ansi_scratch = Vec::new();
    let mut read_buf = vec![0u8; STREAM_BUF_BYTES];
    let mut carry: Vec<u8> = Vec::with_capacity(8192);
    let mut total_bytes = 0u64;
    let mut line_no = base_line_offset + 1;
    let mut dropping_long_line = false;
    let mut utf8_rem = [0u8; 3];
    let mut utf8_rem_len = 0usize;
    let mut prev_cr = false;
    let grep_ref = filter.grep_sub.as_deref();
    let grep_bytes = grep_ref.map(str::as_bytes);

    loop {
        let n = match reader.read(&mut read_buf) {
            Ok(0) => {
                if utf8_rem_len > 0 {
                    if st.hazards.first_invalid_utf8_off.is_none() {
                        st.hazards.first_invalid_utf8_off =
                            Some(total_bytes.saturating_sub(utf8_rem_len as u64));
                    }
                    st.hazards.invalid_utf8_count += 1;
                }
                break;
            }
            Ok(n) => n,
            Err(_) => {
                st.truncated_stream = true;
                break;
            }
        };
        let chunk = &read_buf[..n];
        let (hz, (next_rem, next_rem_len), fast_flags): (
            ChunkHazards,
            ([u8; 3], usize),
            ChunkFastFlags,
        ) = scan_chunk_hazards_with_seam_flags(
            chunk,
            total_bytes,
            &utf8_rem[..utf8_rem_len],
            true,
            prev_cr,
        );
        let chunk_clean_ascii = fast_flags.pure_ascii && !fast_flags.has_ansi;
        utf8_rem = next_rem;
        utf8_rem_len = next_rem_len;
        prev_cr = chunk.last() == Some(&b'\r');
        st.raw_lf_count += hz.lf_count;
        st.hazards.merge(&hz);
        total_bytes += n as u64;

        let mut pos = 0usize;
        let mut cached_lf = memchr::memchr(b'\n', chunk);
        while pos < n {
            if let Some(lf_idx) = cached_lf {
                let seg = &chunk[pos..lf_idx];
                let from_chunk_only = carry.is_empty() && !dropping_long_line;
                let raw_line: &[u8] = if from_chunk_only {
                    let s = seg.strip_suffix(b"\r").unwrap_or(seg);
                    &s[..s.len().min(MAX_CARRY_LINE_BYTES)]
                } else {
                    if !dropping_long_line {
                        let rem = (MAX_CARRY_LINE_BYTES + 1).saturating_sub(carry.len());
                        let take = seg.len().min(rem);
                        carry.extend_from_slice(&seg[..take]);
                        if (seg.is_empty() || take == seg.len()) && carry.last() == Some(&b'\r') {
                            carry.pop();
                        }
                    }
                    &carry[..carry.len().min(MAX_CARRY_LINE_BYTES)]
                };
                let next_pos_in_chunk = lf_idx + 1;
                let next_lf = if next_pos_in_chunk < n {
                    memchr::memchr(b'\n', &chunk[next_pos_in_chunk..n])
                        .map(|d| next_pos_in_chunk + d)
                } else {
                    None
                };
                cached_lf = next_lf;
                let starts_py_tb = crate::multiline::contains_traceback_header(raw_line);
                let next_known_non_cont = if let Some(lf2) = next_lf {
                    let peek_raw = &chunk[next_pos_in_chunk..lf2];
                    let peek_l = peek_raw.strip_suffix(b"\r").unwrap_or(peek_raw);
                    let bridges_blank = if peek_l.is_empty() {
                        let clean_cur = if memchr::memchr(0x1b, raw_line).is_some() {
                            crate::simd::strip_ansi(raw_line, &mut ansi_scratch)
                        } else {
                            raw_line
                        };
                        crate::multiline::line_can_bridge_blank(clean_cur)
                    } else {
                        false
                    };
                    !bridges_blank
                        && !crate::multiline::is_continuation_after(Some(raw_line), peek_l)
                } else {
                    false
                };

                if !starts_py_tb
                    && next_known_non_cont
                    && !stitcher.would_continue_or_shape(raw_line)
                {
                    if stitcher.has_active()
                        && let Some(ev) = stitcher.finish()
                    {
                        st.ingest_event(
                            ev,
                            filter.since_ms,
                            filter.until_ms,
                            filter.min_sev,
                            grep_ref,
                        );
                    }
                    st.ingest_single_raw_line_ex(
                        line_no,
                        raw_line,
                        &mut ansi_scratch,
                        filter.since_ms,
                        filter.until_ms,
                        filter.min_sev,
                        grep_ref,
                        from_chunk_only && chunk_clean_ascii,
                    );
                    stitcher.clear_prev_line();
                } else if let Some(ev) = stitcher.push_line_with_grep(line_no, raw_line, grep_bytes)
                {
                    st.ingest_event(ev, filter.since_ms, filter.until_ms, filter.min_sev, grep_ref);
                }
                carry.clear();
                dropping_long_line = false;
                line_no += 1;
                pos = next_pos_in_chunk;
            } else {
                let seg = &chunk[pos..n];
                if !dropping_long_line {
                    let rem = (MAX_CARRY_LINE_BYTES + 1).saturating_sub(carry.len());
                    let take = seg.len().min(rem);
                    carry.extend_from_slice(&seg[..take]);
                    if carry.len() > MAX_CARRY_LINE_BYTES {
                        carry.truncate(MAX_CARRY_LINE_BYTES);
                        dropping_long_line = true;
                    }
                }
                break;
            }
        }
    }

    if !carry.is_empty() {
        if !dropping_long_line && carry.last() == Some(&b'\r') {
            carry.pop();
        }
        let raw_eof = &carry[..carry.len().min(MAX_CARRY_LINE_BYTES)];
        if let Some(ev) = stitcher.push_line_with_grep(line_no, raw_eof, grep_bytes) {
            st.ingest_event(ev, filter.since_ms, filter.until_ms, filter.min_sev, grep_ref);
        }
    }
    if let Some(ev) = stitcher.finish() {
        st.ingest_event(ev, filter.since_ms, filter.until_ms, filter.min_sev, grep_ref);
    }

    (st, total_bytes)
}
