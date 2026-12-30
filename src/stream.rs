//! Bounded-RAM streaming & parallel `pread` log ingestion engine.
//! Supports uncompressed `.log`/`.txt`/`.jsonl`, multi-member `.gz` (`zlib-rs`),
//! `.zst` (`ruzstd`), `stdin` (`-`), directory log walks, and cross-tool handoff.

use std::{
    fs,
    io::{self, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};

use flate2::read::MultiGzDecoder;

use crate::{
    cache::{load_append_checkpoint, save_append_checkpoint},
    drain::{DrainState, FilterRef},
    multiline::{EventStitcher, is_continuation_raw_line},
    simd::{Severity, parse_line, scan_chunk_hazards_with_seam_flags},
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
        (self.pos, self.len) = (0, n);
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
                (self.pos, self.len) = (0, 0);
            }
            return Ok(avail);
        }
        self.inner.read(dst)
    }
}

/// Multi-frame Zstd stream decoder supporting concatenated `.zst` frames and skippable frames.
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
                self.inner = Some(self.dec.take().expect("dec present").into_inner());
            }
            let Some(mut r) = self.inner.take() else { return Ok(0) };
            loop {
                let mut hdr = [0u8; 8];
                let got = r.read_up_to_8(&mut hdr)?;
                if got == 0 {
                    self.inner = Some(r);
                    return Ok(0);
                }
                if got == 8
                    && (u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) & 0xFFFF_FFF0)
                        == 0x184D_2A50
                {
                    let skip_len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as u64;
                    if io::copy(&mut (&mut r).take(skip_len), &mut io::sink())? < skip_len {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated zstd skippable frame",
                        ));
                    }
                    continue;
                }
                r.unread(&hdr[..got]);
                break;
            }
            self.dec = Some(
                ruzstd::decoding::StreamingDecoder::new(r)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?,
            );
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompressionKind {
    None,
    Gzip,
    Zstd,
}

/// Unified magic + extension detector for gzip (`1f 8b`) and zstd (`28 b5 2f fd` + skippable `184D2A5x`).
pub fn detect_compression(path: &Path, head: &[u8]) -> CompressionKind {
    if head.starts_with(&[0x1f, 0x8b]) {
        return CompressionKind::Gzip;
    }
    if head.len() >= 4 {
        let magic = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
        if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) || (magic & 0xFFFF_FFF0) == 0x184D_2A50 {
            return CompressionKind::Zstd;
        }
    }
    match path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).as_deref() {
        Some("gz" | "gzip") => CompressionKind::Gzip,
        Some("zst" | "zstd") => CompressionKind::Zstd,
        _ => CompressionKind::None,
    }
}

fn wrap_decoded_file(mut file: fs::File, comp: CompressionKind) -> io::Result<Box<dyn Read>> {
    let _ = file.seek(SeekFrom::Start(0));
    Ok(match comp {
        CompressionKind::Gzip => Box::new(MultiGzDecoder::new(file)),
        CompressionKind::Zstd => {
            Box::new(MultiZstdReader::new(io::BufReader::with_capacity(64 * 1024, file)))
        }
        CompressionKind::None => Box::new(file),
    })
}

/// Opens `path` as a transparently decoded reader (`.gz`, `.zst`, or uncompressed regular file).
pub fn open_decoded_reader(path: &Path) -> io::Result<Box<dyn Read>> {
    let (file, _) = open_regular_ro(path)?;
    let mut head = [0u8; 8];
    let n_head = pread_full(&file, &mut head, 0)?;
    wrap_decoded_file(file, detect_compression(path, &head[..n_head]))
}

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
    !trimmed.ends_with(b":")
        && memchr::memmem::find(trimmed, b"panic:").is_none()
        && parse_line(last_line).severity < Severity::Error
}

fn is_safe_appended_first_line(file: &fs::File, off: u64, end_off: u64) -> bool {
    let want = ((end_off - off).min(512)) as usize;
    if want == 0 {
        return true;
    }
    let mut buf = [0u8; 512];
    let Some(n) = pread_full(file, &mut buf[..want], off).ok().filter(|&n| n > 0) else {
        return false;
    };
    let end = memchr::memchr(b'\n', &buf[..n]).unwrap_or(n);
    let line = buf[..end].strip_suffix(b"\r").unwrap_or(&buf[..end]);
    !line.is_empty() && !is_continuation_raw_line(line)
}

fn incomplete_utf8_suffix(b: &[u8]) -> &[u8] {
    let n = b.len();
    for back in 1..=n.min(3) {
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
    #[inline]
    pub fn as_ref(&self) -> FilterRef<'_> {
        FilterRef {
            since_ms: self.since_ms,
            until_ms: self.until_ms,
            min_sev: self.min_sev,
            grep_sub: self.grep_sub.as_deref(),
        }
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

pub fn check_file_handoff(path: &Path, head: &[u8], tail: &[u8]) -> Option<HandoffNotice> {
    const TAB_EXTS: &str = "parquet|pq|sqlite|sqlite3|db|duckdb|arrow|feather|arrows|csv|tsv|psv";
    const R_PQ: &str =
        "Parquet columnar dataset detected — use `zpeek` for zero-scan schema, stats & sample rows";
    const R_SQ: &str = "SQLite 3 database detected — use `zpeek` for zero-lock B-tree schema, row counts & samples";
    const R_AR: &str =
        "Arrow IPC / Feather v2 file detected — use `zpeek` for instant schema & batch stats";
    const R_DK: &str =
        "DuckDB database file detected — use `zpeek` to inspect tables & column stats";
    for (hit, kind, reason) in [
        (head.starts_with(b"PAR1") || tail.ends_with(b"PAR1"), "parquet", R_PQ),
        (head.starts_with(b"SQLite format 3\0"), "sqlite", R_SQ),
        (head.starts_with(b"ARROW1\0\0") || tail.ends_with(b"ARROW1"), "arrow_ipc", R_AR),
        (head.get(8..12) == Some(b"DUCK"), "duckdb", R_DK),
    ] {
        if hit {
            return Some(HandoffNotice::SuggestZpeek { kind, reason });
        }
    }
    const R_BIN: &str = "compiled executable binary detected — pass text or JSONL logs to `zlog`";
    const R_PDF: &str =
        "PDF document detected — `zlog` summarizes text and JSONL logs (.log, .jsonl, .gz, .zst)";
    const R_ZIP: &str =
        "ZIP / Office archive detected — pass `.gz`, `.zst`, or plain text/JSONL logs to `zlog`";
    for (p, reason) in [
        (&b"%PDF-"[..], R_PDF),
        (b"PK\x03\x04", R_ZIP),
        (b"\x7fELF", R_BIN),
        (b"MZ\x90\x00", R_BIN),
    ] {
        if head.starts_with(p) {
            return Some(HandoffNotice::RefuseBinary { reason });
        }
    }
    let is_tab = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| TAB_EXTS.split('|').any(|t| e.eq_ignore_ascii_case(t)));
    is_tab.then_some(HandoffNotice::SuggestZpeek {
        kind: "tabular",
        reason: "tabular/columnar dataset extension detected — use `zpeek` for schema, stats & hazards",
    })
}

pub fn scan_target_path(
    path: &Path,
    filter: &ScanFilter,
) -> Result<ScanOutcome, Result<HandoffNotice, io::Error>> {
    if path == Path::new("-") {
        let (state, bytes_total) = scan_reader_streaming(&mut io::stdin().lock(), 0, filter);
        return Ok(ScanOutcome {
            label: "stdin".into(),
            bytes_total,
            state,
            cache_status: "stream",
            scanned_tail_bytes: None,
        });
    }
    if path.is_dir() {
        return scan_directory_logs(path, filter).map_err(Err);
    }

    let (file, stamp) = open_regular_ro(path).map_err(Err)?;
    let (mut head, mut tail) = ([0u8; 64], [0u8; 16]);
    let n_head = pread_full(&file, &mut head, 0).map_err(Err)?;
    let n_tail = if stamp.size > 0 {
        pread_full(&file, &mut tail, stamp.size.saturating_sub(16)).map_err(Err)?
    } else {
        0
    };
    if let Some(notice) = check_file_handoff(path, &head[..n_head], &tail[..n_tail]) {
        return Err(Ok(notice));
    }

    let comp = detect_compression(path, &head[..n_head]);
    let label = sanitize_tty_str(&path.display().to_string(), true);
    let out_of = |state, cache_status, scanned_tail_bytes| ScanOutcome {
        label: label.clone(),
        bytes_total: stamp.size,
        state,
        cache_status,
        scanned_tail_bytes,
    };
    match comp {
        CompressionKind::Gzip | CompressionKind::Zstd => {
            let mut dec = wrap_decoded_file(file, comp).map_err(Err)?;
            let (state, _) = scan_reader_streaming(&mut dec, 0, filter);
            Ok(out_of(
                state,
                if comp == CompressionKind::Gzip { "stream_gz" } else { "stream_zst" },
                None,
            ))
        }
        CompressionKind::None => {
            let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
            let use_ckpt = filter.use_cache && filter.is_unfiltered();
            let maybe_save = |lines, st: &DrainState, hh| {
                if use_ckpt && is_safe_checkpoint_tail(&file, stamp.size) {
                    let _ =
                        save_append_checkpoint(&canon, &file, &stamp, stamp.size, lines, st, hh);
                }
            };
            if use_ckpt && let Some(mut hit) = load_append_checkpoint(&canon, &file, &stamp) {
                if hit.byte_offset == stamp.size {
                    return Ok(out_of(hit.state, "hit", Some(0)));
                }
                if is_safe_appended_first_line(&file, hit.byte_offset, stamp.size) {
                    let (off, loff) = (hit.byte_offset, hit.line_offset);
                    let (tail_st, ended_lf) =
                        scan_file_range_sequential(&file, off, stamp.size, loff, filter)
                            .map_err(Err)?;
                    let new_lines = loff + tail_st.raw_lf_count;
                    hit.state.raw_lf_count = new_lines;
                    hit.state.merge_ordered(tail_st);
                    if ended_lf {
                        maybe_save(new_lines, &hit.state, Some(hit.head_hash));
                    }
                    return Ok(out_of(hit.state, "append_delta", Some(stamp.size - off)));
                }
            }
            let state =
                scan_uncompressed_parallel(path, &file, &stamp, stamp.size, filter).map_err(Err)?;
            maybe_save(state.raw_lf_count, &state, None);
            let cs = if filter.use_cache { "cold_scan" } else { "uncached" };
            Ok(out_of(state, cs, Some(stamp.size)))
        }
    }
}

fn is_compressed_log_file(path: &Path) -> bool {
    detect_compression(path, &[]) != CompressionKind::None || {
        let mut hdr = [0u8; 4];
        fs::File::open(path)
            .and_then(|mut f| f.read(&mut hdr))
            .is_ok_and(|n| detect_compression(path, &hdr[..n]) != CompressionKind::None)
    }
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
    let (mut total_bytes, mut cum_lines) = (0u64, 0u64);
    let mut absorb = |out: ScanOutcome| {
        total_bytes += out.bytes_total;
        combined.merge_next_file(out.state, &mut cum_lines);
    };

    if workers <= 1 || files.len() < 4 {
        for fp in &files {
            if let Ok(out) = scan_target_path(fp, filter) {
                absorb(out);
            }
        }
    } else {
        let mut sub_filter = filter.clone();
        sub_filter.max_threads = 1;
        let mut cursor = 0usize;
        while cursor < files.len() {
            if is_compressed_log_file(&files[cursor]) {
                if let Ok(out) = scan_target_path(&files[cursor], &sub_filter) {
                    absorb(out);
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
                if let Ok(out) = scan_target_path(&batch[0], &sub_filter) {
                    absorb(out);
                }
                continue;
            }
            let next_idx = core::sync::atomic::AtomicUsize::new(0);
            let slots: Vec<std::sync::Mutex<Option<ScanOutcome>>> =
                (0..batch.len()).map(|_| std::sync::Mutex::new(None)).collect();
            let drain_batch = || loop {
                let idx = next_idx.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                if idx >= batch.len() {
                    break;
                }
                if let Ok(out) = scan_target_path(&batch[idx], &sub_filter)
                    && let Ok(mut g) = slots[idx].lock()
                {
                    *g = Some(out);
                }
            };
            std::thread::scope(|s| {
                let mut spawned = 0usize;
                for wid in 0..workers.min(batch.len()) {
                    if std::thread::Builder::new()
                        .name(format!("zlog-dir{wid}"))
                        .stack_size(512 * 1024)
                        .spawn_scoped(s, drain_batch)
                        .is_ok()
                    {
                        spawned += 1;
                    }
                }
                if spawned == 0 {
                    drain_batch();
                }
            });
            for slot in slots {
                if let Ok(mut g) = slot.into_inner()
                    && let Some(out) = g.take()
                {
                    absorb(out);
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
        #[cfg(windows)]
        if ent.metadata().is_ok_and(|m| crate::sys::is_symlink_or_junction(&m)) {
            continue;
        }
        let p = ent.path();
        if ft.is_dir() {
            if !ent
                .file_name()
                .to_str()
                .is_some_and(|s| s.starts_with('.') || s == "node_modules" || s == "target")
            {
                let _ = collect_log_files(&p, depth + 1, out);
            }
        } else if ft.is_file() && is_likely_log_filename(&p) {
            out.push(p);
        }
    }
    Ok(())
}

fn is_likely_log_filename(p: &Path) -> bool {
    let Some(lower) = p.file_name().and_then(|s| s.to_str()).map(str::to_ascii_lowercase) else {
        return false;
    };
    [".log", ".jsonl", ".ndjson", ".log.gz", ".log.zst", ".jsonl.gz", ".jsonl.zst", ".out", ".err"]
        .iter()
        .any(|suf| lower.ends_with(suf))
}

#[inline(always)]
fn ingest_line_with_lookahead(
    st: &mut DrainState,
    stitcher: &mut EventStitcher,
    ansi_scratch: &mut Vec<u8>,
    (line_no, raw_line, peek_next_line): (u64, &[u8], Option<&[u8]>),
    (eof_known, clean_ascii_hint): (bool, bool),
    flt: FilterRef<'_>,
) {
    let next_known_non_cont = match peek_next_line {
        Some([]) => !crate::multiline::line_can_bridge_blank(crate::simd::strip_ansi(
            raw_line,
            ansi_scratch,
        )),
        Some(peek) => !crate::multiline::is_continuation_after(Some(raw_line), peek),
        None => eof_known,
    };
    if next_known_non_cont
        && !crate::multiline::contains_traceback_header(raw_line)
        && !stitcher.would_continue_or_shape(raw_line)
    {
        if stitcher.has_active()
            && let Some(ev) = stitcher.finish()
        {
            st.ingest_event(ev, flt);
        }
        st.ingest_single_raw_line_ex(line_no, raw_line, ansi_scratch, flt, clean_ascii_hint);
        stitcher.clear_prev_line();
    } else if let Some(ev) =
        stitcher.push_line_with_grep(line_no, raw_line, flt.grep_sub.map(str::as_bytes))
    {
        st.ingest_event(ev, flt);
    }
}

pub fn scan_uncompressed_parallel(
    path: &Path,
    file: &fs::File,
    stamp: &FileStamp,
    file_len: u64,
    filter: &ScanFilter,
) -> io::Result<DrainState> {
    let flt = filter.as_ref();
    let grep_bytes = flt.grep_sub.map(str::as_bytes);
    let batches = parallel_pread_fold(
        path,
        file,
        stamp,
        0,
        file_len,
        filter.max_threads,
        DrainState::new,
        |st, win| {
            let lb_pre = win.lookbehind_bytes;
            let (hz, _, fast_flags) = scan_chunk_hazards_with_seam_flags(
                win.raw_owned_bytes,
                win.raw_start_offset,
                incomplete_utf8_suffix(lb_pre),
                win.chunk_idx + 1 < win.total_chunks,
                lb_pre.last() == Some(&b'\r'),
            );
            let chunk_clean_ascii = fast_flags.pure_ascii && !fast_flags.has_ansi;
            let ls = (win.start_byte_offset - win.raw_start_offset) as usize;
            let skipped = &win.raw_owned_bytes[..ls.min(win.raw_owned_bytes.len())];
            let mut rel_line =
                1 + st.raw_lf_count + memchr::memchr_iter(b'\n', skipped).count() as u64;
            st.raw_lf_count += hz.lf_count;
            st.hazards.merge(&hz);

            let owned_limit = win.raw_owned_bytes.len().saturating_sub(ls);
            let lb = win.logical_bytes;
            let mut stitcher = EventStitcher::new();
            if let Some(pl) = win.preceding_line {
                stitcher.seed_prev_line(pl);
            }
            let (mut ansi_scratch, mut pos, mut cached_lf) =
                (Vec::new(), 0usize, memchr::memchr(b'\n', lb));
            while pos < lb.len() {
                let (line_end, next_pos) =
                    cached_lf.map_or((lb.len(), lb.len()), |lf| (lf, lf + 1));
                let next_lf = (next_pos < lb.len())
                    .then(|| memchr::memchr(b'\n', &lb[next_pos..]).map(|d| next_pos + d))
                    .flatten();
                cached_lf = next_lf;

                let raw_no_cr = lb[pos..line_end].strip_suffix(b"\r").unwrap_or(&lb[pos..line_end]);
                let raw_line = &raw_no_cr[..raw_no_cr.len().min(MAX_CARRY_LINE_BYTES)];
                if pos < owned_limit {
                    let peek = (next_pos < lb.len()).then(|| {
                        let pend = next_lf.unwrap_or(lb.len());
                        lb[next_pos..pend].strip_suffix(b"\r").unwrap_or(&lb[next_pos..pend])
                    });
                    let clean_ok = chunk_clean_ascii && line_end <= owned_limit;
                    ingest_line_with_lookahead(
                        st,
                        &mut stitcher,
                        &mut ansi_scratch,
                        (rel_line, raw_line, peek),
                        (next_pos >= lb.len(), clean_ok),
                        flt,
                    );
                } else if stitcher.has_active() {
                    if let Some(ev) = stitcher.push_line_with_grep(rel_line, raw_line, grep_bytes) {
                        st.ingest_event(ev, flt);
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
                st.ingest_event(ev, flt);
            }
        },
    )?;

    let (mut total, mut cum_raw_lf) = (DrainState::new(), 0u64);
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

/// Bounded-RAM streaming scanner (`<= 512 KiB` working buffers even on 10 MB single-line inputs).
pub fn scan_reader_streaming<R: Read>(
    reader: &mut R,
    base_line_offset: u64,
    filter: &ScanFilter,
) -> (DrainState, u64) {
    let (mut st, mut stitcher, mut ansi_scratch) =
        (DrainState::new(), EventStitcher::new(), Vec::new());
    let (mut read_buf, mut carry) = (vec![0u8; STREAM_BUF_BYTES], Vec::with_capacity(8192));
    let (mut total_bytes, mut line_no) = (0u64, base_line_offset + 1);
    let (mut dropping_long_line, mut prev_cr) = (false, false);
    let (mut utf8_rem, mut utf8_rem_len) = ([0u8; 3], 0usize);
    let flt = filter.as_ref();
    let grep_bytes = flt.grep_sub.map(str::as_bytes);

    loop {
        let n = match reader.read(&mut read_buf) {
            Ok(0) => {
                if utf8_rem_len > 0 {
                    st.hazards
                        .first_invalid_utf8_off
                        .get_or_insert(total_bytes.saturating_sub(utf8_rem_len as u64));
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
        let rem_slice = &utf8_rem[..utf8_rem_len];
        let (hz, (next_rem, next_rem_len), fast_flags) =
            scan_chunk_hazards_with_seam_flags(chunk, total_bytes, rem_slice, true, prev_cr);
        let chunk_clean_ascii = fast_flags.pure_ascii && !fast_flags.has_ansi;
        (utf8_rem, utf8_rem_len, prev_cr) = (next_rem, next_rem_len, chunk.last() == Some(&b'\r'));
        st.raw_lf_count += hz.lf_count;
        st.hazards.merge(&hz);
        total_bytes += n as u64;

        let (mut pos, mut cached_lf) = (0usize, memchr::memchr(b'\n', chunk));
        while pos < n {
            if let Some(lf_idx) = cached_lf {
                let seg = &chunk[pos..lf_idx];
                let from_chunk_only = carry.is_empty() && !dropping_long_line;
                let raw_line: &[u8] = if from_chunk_only {
                    let s = seg.strip_suffix(b"\r").unwrap_or(seg);
                    &s[..s.len().min(MAX_CARRY_LINE_BYTES)]
                } else {
                    if !dropping_long_line {
                        let take =
                            seg.len().min((MAX_CARRY_LINE_BYTES + 1).saturating_sub(carry.len()));
                        carry.extend_from_slice(&seg[..take]);
                        if (seg.is_empty() || take == seg.len()) && carry.last() == Some(&b'\r') {
                            carry.pop();
                        }
                    }
                    &carry[..carry.len().min(MAX_CARRY_LINE_BYTES)]
                };
                let next_pos = lf_idx + 1;
                let next_lf = (next_pos < n)
                    .then(|| memchr::memchr(b'\n', &chunk[next_pos..n]).map(|d| next_pos + d))
                    .flatten();
                cached_lf = next_lf;
                let peek = next_lf.map(|lf2| {
                    chunk[next_pos..lf2].strip_suffix(b"\r").unwrap_or(&chunk[next_pos..lf2])
                });
                let clean_ok = from_chunk_only && chunk_clean_ascii;
                ingest_line_with_lookahead(
                    &mut st,
                    &mut stitcher,
                    &mut ansi_scratch,
                    (line_no, raw_line, peek),
                    (false, clean_ok),
                    flt,
                );
                carry.clear();
                dropping_long_line = false;
                line_no += 1;
                pos = next_pos;
            } else {
                if !dropping_long_line {
                    let seg = &chunk[pos..n];
                    carry.extend_from_slice(
                        &seg[..seg
                            .len()
                            .min((MAX_CARRY_LINE_BYTES + 1).saturating_sub(carry.len()))],
                    );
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
        if let Some(ev) = stitcher.push_line_with_grep(
            line_no,
            &carry[..carry.len().min(MAX_CARRY_LINE_BYTES)],
            grep_bytes,
        ) {
            st.ingest_event(ev, flt);
        }
    }
    if let Some(ev) = stitcher.finish() {
        st.ingest_event(ev, flt);
    }
    (st, total_bytes)
}
