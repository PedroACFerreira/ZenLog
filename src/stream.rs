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
    multiline::{EventStitcher, is_continuation_raw_line, is_effectively_empty_line},
    simd::{Severity, parse_line, scan_chunk_hazards_with_seam_flags},
    slicer::parallel_pread_fold,
    sys::{FileStamp, check_umbrella_dir, open_regular_ro, pread_full, sanitize_tty_str},
};

fn read_up_to<R: Read + ?Sized>(r: &mut R, dst: &mut [u8]) -> io::Result<usize> {
    let mut got = 0usize;
    while got < dst.len() {
        let n = r.read(&mut dst[got..])?;
        if n == 0 {
            break;
        }
        got += n;
    }
    Ok(got)
}

pub struct PrefixedReader<R> {
    prefix: [u8; 24],
    pos: usize,
    len: usize,
    inner: R,
}

impl<R: Read> PrefixedReader<R> {
    fn new(inner: R) -> Self {
        Self { prefix: [0u8; 24], pos: 0, len: 0, inner }
    }
    fn unread(&mut self, bytes: &[u8]) {
        let n = bytes.len().min(24);
        self.prefix[..n].copy_from_slice(&bytes[..n]);
        (self.pos, self.len) = (0, n);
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

pub trait ZstdSkip: Read {
    fn skip_zstd_bytes(&mut self, skip: u64) -> io::Result<()>;
}

impl ZstdSkip for io::BufReader<fs::File> {
    fn skip_zstd_bytes(&mut self, skip: u64) -> io::Result<()> {
        if skip <= self.buffer().len() as u64
            && let Ok(rel) = i64::try_from(skip)
        {
            return self.seek_relative(rel);
        }
        let cur = self.stream_position()?;
        let end = self.get_mut().seek(SeekFrom::End(0))?;
        let target = cur.checked_add(skip).filter(|&t| t <= end).ok_or_else(|| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "truncated zstd skippable frame")
        })?;
        self.seek(SeekFrom::Start(target))?;
        Ok(())
    }
}

impl<T: AsRef<[u8]>> ZstdSkip for io::Cursor<T> {
    fn skip_zstd_bytes(&mut self, skip: u64) -> io::Result<()> {
        let len = self.get_ref().as_ref().len() as u64;
        let target = self.position().checked_add(skip).filter(|&t| t <= len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "truncated zstd skippable frame")
        })?;
        self.set_position(target);
        Ok(())
    }
}

pub(crate) struct StdinZstdStream<R> {
    inner: io::Chain<io::Cursor<Vec<u8>>, R>,
    used: u64,
}

impl<R: Read> Read for StdinZstdStream<R> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        self.inner.read(dst)
    }
}

impl<R: Read> ZstdSkip for StdinZstdStream<R> {
    fn skip_zstd_bytes(&mut self, skip: u64) -> io::Result<()> {
        let next = self.used.saturating_add(skip);
        if next > 16 * 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "zstd skippable frame exceeds 16 MiB stdin stream budget",
            ));
        }
        self.used = next;
        if io::copy(&mut self.inner.by_ref().take(skip), &mut io::sink())? < skip {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated zstd skippable frame",
            ));
        }
        Ok(())
    }
}

/// Multi-frame Zstd stream decoder supporting concatenated `.zst` frames and skippable frames.
pub struct MultiZstdReader<R: ZstdSkip> {
    inner: Option<PrefixedReader<R>>,
    frame_dec: Option<ruzstd::decoding::FrameDecoder>,
    dec: Option<
        ruzstd::decoding::StreamingDecoder<PrefixedReader<R>, ruzstd::decoding::FrameDecoder>,
    >,
    skipped_frames: usize,
}

impl<R: ZstdSkip> MultiZstdReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner: Some(PrefixedReader::new(inner)),
            frame_dec: Some(ruzstd::decoding::FrameDecoder::new()),
            dec: None,
            skipped_frames: 0,
        }
    }
}

impl<R: ZstdSkip> Read for MultiZstdReader<R> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        loop {
            if let Some(ref mut d) = self.dec {
                let n = d.read(dst)?;
                if n > 0 {
                    return Ok(n);
                }
                let mut d = self.dec.take().expect("dec present");
                self.frame_dec =
                    Some(core::mem::replace(&mut d.decoder, ruzstd::decoding::FrameDecoder::new()));
                self.inner = Some(d.into_inner());
            }
            let Some(mut r) = self.inner.take() else { return Ok(0) };
            loop {
                let mut hdr = [0u8; 18];
                let mut got = read_up_to(&mut r, &mut hdr[..8])?;
                if got == 0 {
                    self.inner = Some(r);
                    return Ok(0);
                }
                if got == 8
                    && (u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) & 0xFFFF_FFF0)
                        == 0x184D_2A50
                {
                    self.skipped_frames += 1;
                    if self.skipped_frames > 4096 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "excessive zstd skippable frames",
                        ));
                    }
                    let mut skip_len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as u64;
                    if r.pos < r.len {
                        let avail = ((r.len - r.pos) as u64).min(skip_len);
                        r.pos += avail as usize;
                        if r.pos == r.len {
                            (r.pos, r.len) = (0, 0);
                        }
                        skip_len -= avail;
                    }
                    r.inner.skip_zstd_bytes(skip_len)?;
                    continue;
                }
                if got >= 5 && hdr[..4] == [0x28, 0xb5, 0x2f, 0xfd] {
                    const ZSTD_MAX_WIN: u64 = 64 * 1024 * 1024;
                    let fhd = hdr[4];
                    let single_seg = (fhd & 0x20) != 0;
                    let did_len = [0usize, 1, 2, 4][usize::from(fhd & 0x03)];
                    let fcs_len = [1usize, 2, 4, 8][usize::from(fhd >> 6)];
                    let need = if single_seg { 5 + did_len + fcs_len } else { 6 };
                    if got < need {
                        got += read_up_to(&mut r, &mut hdr[got..need])?;
                    }
                    if got >= need {
                        let req_win = if single_seg {
                            let o = 5 + did_len;
                            match fcs_len {
                                1 => u64::from(hdr[o]),
                                2 => u64::from(u16::from_le_bytes([hdr[o], hdr[o + 1]])) + 256,
                                4 => u64::from(u32::from_le_bytes([
                                    hdr[o],
                                    hdr[o + 1],
                                    hdr[o + 2],
                                    hdr[o + 3],
                                ])),
                                _ => u64::from_le_bytes([
                                    hdr[o],
                                    hdr[o + 1],
                                    hdr[o + 2],
                                    hdr[o + 3],
                                    hdr[o + 4],
                                    hdr[o + 5],
                                    hdr[o + 6],
                                    hdr[o + 7],
                                ]),
                            }
                        } else {
                            let wd = hdr[5];
                            let base = 1u64 << (10 + u32::from(wd >> 3));
                            base + (base >> 3) * u64::from(wd & 7)
                        };
                        if req_win > ZSTD_MAX_WIN {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "zstd frame window exceeds 64 MiB safety cap",
                            ));
                        }
                    }
                }
                r.unread(&hdr[..got]);
                break;
            }
            let fd = self.frame_dec.take().unwrap_or_default();
            self.dec = Some(
                ruzstd::decoding::StreamingDecoder::new_with_decoder(r, fd)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?,
            );
        }
    }
}

struct Utf16Transcoder {
    le: bool,
    odd: Option<u8>,
    high_surr: Option<u16>,
    raw: Vec<u8>,
    out: Vec<u8>,
    out_pos: usize,
}

impl Utf16Transcoder {
    fn new(le: bool, odd: Option<u8>) -> Self {
        Self {
            le,
            odd,
            high_surr: None,
            raw: vec![0u8; 8192],
            out: Vec::with_capacity(12288),
            out_pos: 0,
        }
    }

    fn read_from<R: Read>(&mut self, inner: &mut R, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        loop {
            if self.out_pos < self.out.len() {
                let n = (self.out.len() - self.out_pos).min(dst.len());
                dst[..n].copy_from_slice(&self.out[self.out_pos..self.out_pos + n]);
                self.out_pos += n;
                if self.out_pos == self.out.len() {
                    self.out.clear();
                    self.out_pos = 0;
                }
                return Ok(n);
            }
            let off = usize::from(self.odd.is_some());
            let got = inner.read(&mut self.raw[off..])?;
            if got == 0 {
                for has in [self.high_surr.take().is_some(), self.odd.take().is_some()] {
                    if has {
                        self.out.extend_from_slice("\u{FFFD}".as_bytes());
                    }
                }
                if self.out.is_empty() { return Ok(0) } else { continue }
            }
            if let Some(b) = self.odd.take() {
                self.raw[0] = b;
            }
            let total = off + got;
            if total & 1 == 1 {
                self.odd = Some(self.raw[total - 1]);
            }
            let mut enc = [0u8; 4];
            for &pair in self.raw[..total & !1].as_chunks::<2>().0 {
                let u = if self.le { u16::from_le_bytes(pair) } else { u16::from_be_bytes(pair) };
                if let Some(hi) = self.high_surr.take() {
                    if (0xDC00..=0xDFFF).contains(&u) {
                        let cp = 0x10000 + (((hi - 0xD800) as u32) << 10) + ((u - 0xDC00) as u32);
                        let ch = char::from_u32(cp).unwrap_or('\u{FFFD}');
                        self.out.extend_from_slice(ch.encode_utf8(&mut enc).as_bytes());
                        continue;
                    }
                    self.out.extend_from_slice("\u{FFFD}".as_bytes());
                }
                if (0xD800..=0xDBFF).contains(&u) {
                    self.high_surr = Some(u);
                } else {
                    let ch = char::from_u32(u as u32).unwrap_or('\u{FFFD}');
                    self.out.extend_from_slice(ch.encode_utf8(&mut enc).as_bytes());
                }
            }
        }
    }
}

/// Strips a leading UTF-8 BOM (`EF BB BF`) or streamingly transcodes UTF-16LE/BE (`FF FE`/`FE FF`) to UTF-8.
pub struct BomNormalizedReader<R> {
    inner: R,
    probed: bool,
    stash: [u8; 3],
    stash_pos: u8,
    stash_len: u8,
    u16_dec: Option<Box<Utf16Transcoder>>,
}

impl<R: Read> BomNormalizedReader<R> {
    pub fn new(inner: R) -> Self {
        Self { inner, probed: false, stash: [0; 3], stash_pos: 0, stash_len: 0, u16_dec: None }
    }
}

impl<R: Read> Read for BomNormalizedReader<R> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        if !self.probed {
            self.probed = true;
            let mut p = [0u8; 3];
            let got = read_up_to(&mut self.inner, &mut p)?;
            if got == 0 {
                return Ok(0);
            }
            if got == 3 && p == [0xef, 0xbb, 0xbf] {
                return self.inner.read(dst);
            }
            if got >= 2 && (p[..2] == [0xff, 0xfe] || p[..2] == [0xfe, 0xff]) {
                self.u16_dec =
                    Some(Box::new(Utf16Transcoder::new(p[0] == 0xff, (got == 3).then_some(p[2]))));
            } else {
                self.stash[..got].copy_from_slice(&p[..got]);
                (self.stash_pos, self.stash_len) = (0, got as u8);
            }
        }
        if let Some(ref mut u16d) = self.u16_dec {
            return u16d.read_from(&mut self.inner, dst);
        }
        if self.stash_pos < self.stash_len {
            let avail = ((self.stash_len - self.stash_pos) as usize).min(dst.len());
            let sp = self.stash_pos as usize;
            dst[..avail].copy_from_slice(&self.stash[sp..sp + avail]);
            self.stash_pos += avail as u8;
            return Ok(avail);
        }
        self.inner.read(dst)
    }
}

#[inline]
pub fn detect_line_delim(sample: &[u8], at_eof: bool) -> u8 {
    let s = if at_eof { sample } else { sample.strip_suffix(b"\r").unwrap_or(sample) };
    if !s.is_empty() && memchr::memchr(b'\n', s).is_none() && memchr::memchr(b'\r', s).is_some() {
        b'\r'
    } else {
        b'\n'
    }
}

#[inline]
pub(crate) fn strip_trail_cr(s: &[u8], delim: u8) -> &[u8] {
    if delim == b'\n' { s.strip_suffix(b"\r").unwrap_or(s) } else { s }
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
    let buf = io::BufReader::with_capacity(256 * 1024, file);
    Ok(match comp {
        CompressionKind::Gzip => Box::new(BomNormalizedReader::new(MultiGzDecoder::new(buf))),
        CompressionKind::Zstd => Box::new(BomNormalizedReader::new(MultiZstdReader::new(buf))),
        CompressionKind::None => Box::new(BomNormalizedReader::new(buf)),
    })
}

fn wrap_decoded_stdin_chain<R: Read + 'static>(head: Vec<u8>, rest: R) -> Box<dyn Read> {
    let comp = detect_compression(Path::new("stdin"), &head);
    let ch = io::Cursor::new(head).chain(rest);
    match comp {
        CompressionKind::Gzip => Box::new(BomNormalizedReader::new(MultiGzDecoder::new(ch))),
        CompressionKind::Zstd => {
            Box::new(BomNormalizedReader::new(MultiZstdReader::new(StdinZstdStream {
                inner: ch,
                used: 0,
            })))
        }
        CompressionKind::None => Box::new(BomNormalizedReader::new(ch)),
    }
}

/// Opens `path` (or `"-"` for `stdin`) as a transparently decoded UTF-8 reader.
pub fn open_decoded_reader(path: &Path) -> io::Result<Box<dyn Read>> {
    if path == Path::new("-") {
        TL_STDIN_HANDOFF.with(|c| c.set(None));
        let mut sin = io::stdin();
        let mut head = [0u8; 1024];
        let n = read_up_to(&mut sin, &mut head)?;
        if let Some(notice) = check_file_handoff(Path::new("stdin"), &head[..n], &[]) {
            TL_STDIN_HANDOFF.with(|c| c.set(Some(notice)));
            return Err(io::Error::new(io::ErrorKind::Unsupported, "stdin_handoff"));
        }
        return Ok(wrap_decoded_stdin_chain(head[..n].to_vec(), sin));
    }
    let (file, _) = open_regular_ro(path)?;
    let mut head = [0u8; 8];
    let n_head = pread_full(&file, &mut head, 0)?;
    wrap_decoded_file(file, detect_compression(path, &head[..n_head]))
}

fn is_safe_checkpoint_tail(file: &fs::File, end_off: u64, delim: u8) -> bool {
    if end_off == 0 {
        return false;
    }
    let probe_len = (end_off.min(4096)) as usize;
    let mut buf = [0u8; 4096];
    let Ok(n) = pread_full(file, &mut buf[..probe_len], end_off - probe_len as u64) else {
        return false;
    };
    if n == 0 || buf[n - 1] != delim {
        return false;
    }
    let without_lf = &buf[..n - 1];
    let mut ls = match memchr::memrchr(delim, without_lf) {
        Some(p) => p + 1,
        None if end_off > probe_len as u64 => return false,
        None => 0,
    };
    if end_off == probe_len as u64 && ls == 0 && without_lf.starts_with(b"\xef\xbb\xbf") {
        ls = 3;
    }
    let last_line = strip_trail_cr(&without_lf[ls..], delim);
    if is_effectively_empty_line(last_line) || is_continuation_raw_line(last_line) {
        return false;
    }
    let mut scratch = Vec::new();
    let clean = crate::simd::strip_ansi(last_line, &mut scratch);
    let trimmed = clean.trim_ascii_end();
    !trimmed.is_empty()
        && !is_continuation_raw_line(clean)
        && !trimmed.ends_with(b":")
        && crate::multiline::F_PANIC_COLON.find(trimmed).is_none()
        && !crate::multiline::has_py_tb_hdr_bytes(trimmed)
        && !crate::multiline::line_can_bridge_blank(clean)
        && parse_line(clean).severity < Severity::Error
}

fn is_safe_appended_first_line(file: &fs::File, off: u64, end_off: u64, delim: u8) -> bool {
    let want = ((end_off - off).min(512)) as usize;
    if want == 0 {
        return true;
    }
    let mut buf = [0u8; 512];
    let Some(n) = pread_full(file, &mut buf[..want], off).ok().filter(|&n| n > 0) else {
        return false;
    };
    let line = strip_trail_cr(&buf[..memchr::memchr(delim, &buf[..n]).unwrap_or(n)], delim);
    !is_effectively_empty_line(line) && !is_continuation_raw_line(line)
}

pub(crate) fn read_probe_64k(r: &mut dyn Read, buf: &mut [u8]) -> (usize, bool, bool) {
    let (mut filled, mut eof, mut err) = (0usize, false, false);
    while filled < 65_536 {
        match r.read(&mut buf[filled..]) {
            Ok(0) => {
                eof = true;
                break;
            }
            Ok(k) => filled += k,
            Err(_) => {
                err = true;
                break;
            }
        }
    }
    (filled, eof, err)
}

fn incomplete_utf8_suffix(b: &[u8]) -> &[u8] {
    let n = b.len();
    for back in 1..=n.min(3) {
        let lead = b[n - back];
        if lead < 0x80 {
            return &[];
        }
        if (0xC2..=0xF4).contains(&lead) {
            let width = 2 + usize::from(lead >= 0xE0) + usize::from(lead >= 0xF0);
            let tail = &b[n - back + 1..];
            let bad2 = tail.first().is_some_and(|&b1| {
                (lead == 0xE0 && b1 < 0xA0)
                    || (lead == 0xED && b1 >= 0xA0)
                    || (lead == 0xF0 && b1 < 0x90)
                    || (lead == 0xF4 && b1 >= 0x90)
            });
            return if !bad2 && back < width && tail.iter().all(|&c| (c & 0xC0) == 0x80) {
                &b[n - back..]
            } else {
                &[]
            };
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

#[derive(Clone, Copy, Debug)]
pub enum HandoffNotice {
    SuggestZpeek { reason: &'static str, kind: &'static str },
    RefuseBinary { reason: &'static str },
}

std::thread_local! {
    static TL_STDIN_HANDOFF: std::cell::Cell<Option<HandoffNotice>> = const { std::cell::Cell::new(None) };
}

pub fn take_stdin_handoff() -> Option<HandoffNotice> {
    TL_STDIN_HANDOFF.with(|c| c.take())
}

pub(crate) fn stash_stdin_handoff(n: HandoffNotice) {
    TL_STDIN_HANDOFF.with(|c| c.set(Some(n)));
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
    const R_ARC: &str = "archive / unsupported compression codec detected — pass `.gz`, `.zst`, or plain text/JSONL logs to `zlog`";
    let fname_low =
        path.file_name().and_then(|s| s.to_str()).map(str::to_ascii_lowercase).unwrap_or_default();
    let raw_ext =
        path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).unwrap_or_default();
    let ext_lower = if matches!(raw_ext.as_str(), "gz" | "gzip" | "zst" | "zstd") {
        path.file_stem()
            .and_then(|s| Path::new(s).extension())
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or(raw_ext)
    } else {
        raw_ext
    };
    let is_bz2_magic = head.starts_with(b"BZh")
        && head.get(3).is_some_and(|b| (b'1'..=b'9').contains(b))
        && head.get(4..10) == Some(b"\x31\x41\x59\x26\x53\x59");
    if [".tar.gz", ".tar.gzip", ".tar.zst", ".tar.zstd", ".tar.bz2", ".tar.xz"]
        .iter()
        .any(|s| fname_low.ends_with(s))
        || matches!(
            ext_lower.as_str(),
            "tar"
                | "tgz"
                | "tzst"
                | "tbz2"
                | "txz"
                | "xz"
                | "bz2"
                | "7z"
                | "rar"
                | "ar"
                | "deb"
                | "rpm"
        )
        || head.get(257..262) == Some(b"ustar")
        || head.starts_with(b"\xfd7zXZ\0")
        || head.starts_with(b"7z\xbc\xaf\x27\x1c")
        || is_bz2_magic
    {
        return Some(HandoffNotice::RefuseBinary { reason: R_ARC });
    }
    let is_macho = head.len() >= 4
        && matches!(
            &head[..4],
            b"\xcf\xfa\xed\xfe" | b"\xfe\xed\xfa\xcf" | b"\xce\xfa\xed\xfe" | b"\xfe\xed\xfa\xce"
        );
    let is_fat_or_class = head.len() >= 8
        && matches!(&head[..4], b"\xca\xfe\xba\xbe" | b"\xca\xfe\xba\xbf")
        && (ext_lower == "class"
            || (1..=32).contains(&u32::from_be_bytes([head[4], head[5], head[6], head[7]])));
    let is_pe = head.starts_with(b"MZ\x90\x00")
        || (head.starts_with(b"MZ") && head.len() >= 0x40 && {
            let pe = u32::from_le_bytes([head[0x3c], head[0x3d], head[0x3e], head[0x3f]]) as usize;
            head.get(pe..pe.saturating_add(4)) == Some(b"PE\0\0")
        });
    let is_bin_ext = matches!(
        ext_lower.as_str(),
        "exe" | "dll" | "so" | "dylib" | "wasm" | "class" | "pyc" | "o" | "obj"
    );
    if is_macho
        || is_fat_or_class
        || is_pe
        || head.starts_with(b"\x7fELF")
        || head.starts_with(b"\x00asm\x01\x00\x00\x00")
        || head.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
        || head.starts_with(b"{\\rtf")
        || head.starts_with(b"!<arch>\n")
        || head.starts_with(b"Rar!\x1a\x07")
        || head.starts_with(b"\xed\xab\xee\xdb")
        || is_bin_ext
    {
        return Some(HandoffNotice::RefuseBinary { reason: R_BIN });
    }
    for (p, reason) in [(&b"%PDF-"[..], R_PDF), (b"PK\x03\x04", R_ZIP)] {
        if head.starts_with(p) {
            return Some(HandoffNotice::RefuseBinary { reason });
        }
    }
    if ext_lower == "pdf" {
        return Some(HandoffNotice::RefuseBinary { reason: R_PDF });
    }
    if matches!(ext_lower.as_str(), "zip" | "docx" | "xlsx" | "pptx") {
        return Some(HandoffNotice::RefuseBinary { reason: R_ZIP });
    }
    let is_tab = TAB_EXTS.split('|').any(|t| ext_lower.eq_ignore_ascii_case(t));
    is_tab.then_some(HandoffNotice::SuggestZpeek {
        kind: "tabular",
        reason: "tabular/columnar dataset extension detected — use `zpeek` for schema, stats & hazards",
    })
}

pub fn probe_path_handoff(path: &Path) -> Option<HandoffNotice> {
    if path == Path::new("-") || path.is_dir() {
        return None;
    }
    let (file, stamp) = open_regular_ro(path).ok()?;
    let (mut head, mut tail) = ([0u8; 1024], [0u8; 16]);
    let n_head = pread_full(&file, &mut head, 0).ok()?;
    let n_tail = if stamp.size > 0 {
        pread_full(&file, &mut tail, stamp.size.saturating_sub(16)).ok()?
    } else {
        0
    };
    check_file_handoff(path, &head[..n_head], &tail[..n_tail])
}

const STDIN_MEM_CAP: usize = 2 * 1024 * 1024;
const STDIN_DISK_CAP: u64 = 4 * 1024 * 1024 * 1024;

pub struct StdinSpillFile {
    file: Option<fs::File>,
    path: PathBuf,
}

impl Read for StdinSpillFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.file.as_mut().map_or(Ok(0), |f| f.read(buf))
    }
}

impl Drop for StdinSpillFile {
    fn drop(&mut self) {
        let _ = self.file.take();
        let _ = fs::remove_file(&self.path);
    }
}

pub enum StdinReplay {
    Mem(Vec<u8>),
    Spill(StdinSpillFile),
}

impl StdinReplay {
    pub fn into_reader(self) -> Box<dyn Read> {
        match self {
            Self::Mem(v) => Box::new(io::Cursor::new(v)),
            Self::Spill(sf) => Box::new(sf),
        }
    }
}

fn create_stdin_spill_file() -> io::Result<StdinSpillFile> {
    let dir = crate::sys::scratch_base_dir()
        .or_else(crate::sys::cache_root_dir)
        .ok_or_else(|| io::Error::other("cannot resolve private scratch dir for stdin replay"))?;
    crate::sys::create_private_dir_all(&dir)?;
    let (pid, nonce) = (std::process::id(), crate::sys::proc_nonce());
    for attempt in 0..64u32 {
        let cand = dir.join(format!(".zlog-tmp-stdin-{pid}-{nonce:x}-{attempt}"));
        let mut opts = fs::OpenOptions::new();
        opts.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        match opts.open(&cand) {
            Ok(f) => return Ok(StdinSpillFile { file: Some(f), path: cand }),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("exhausted stdin spill temp slots"))
}

pub fn scan_stdin_buffered(filter: &ScanFilter) -> io::Result<(StdinReplay, DrainState, u64)> {
    struct TeeReader<R> {
        inner: R,
        mem: Vec<u8>,
        spill: Option<StdinSpillFile>,
        spilled: u64,
        err: Option<io::Error>,
    }
    impl<R: Read> Read for TeeReader<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.inner.read(buf)?;
            if n == 0 {
                return Ok(0);
            }
            if self.spill.is_none() && self.mem.len() + n <= STDIN_MEM_CAP {
                self.mem.extend_from_slice(&buf[..n]);
                return Ok(n);
            }
            let res = (|| -> io::Result<()> {
                if self.spill.is_none() {
                    let mut sf = create_stdin_spill_file()?;
                    if !self.mem.is_empty() {
                        io::Write::write_all(sf.file.as_mut().unwrap(), &self.mem)?;
                        self.spilled += self.mem.len() as u64;
                    }
                    self.mem = Vec::new();
                    self.spill = Some(sf);
                }
                if self.spilled < STDIN_DISK_CAP
                    && let Some(sf) = self.spill.as_mut()
                {
                    let rem = (STDIN_DISK_CAP - self.spilled).min(n as u64) as usize;
                    if rem > 0 {
                        io::Write::write_all(sf.file.as_mut().unwrap(), &buf[..rem])?;
                        self.spilled += rem as u64;
                    }
                }
                Ok(())
            })();
            if let Err(e) = res {
                self.err = Some(e);
                return Err(io::Error::other("stdin spill failed"));
            }
            Ok(n)
        }
    }
    TL_STDIN_HANDOFF.with(|c| c.set(None));
    let mut sin = io::stdin();
    let mut head = [0u8; 1024];
    let n_head = read_up_to(&mut sin, &mut head)?;
    if let Some(notice) = check_file_handoff(Path::new("stdin"), &head[..n_head], &[]) {
        TL_STDIN_HANDOFF.with(|c| c.set(Some(notice)));
        return Err(io::Error::new(io::ErrorKind::Unsupported, "stdin_handoff"));
    }
    let mut tee = TeeReader {
        inner: wrap_decoded_stdin_chain(head[..n_head].to_vec(), sin),
        mem: Vec::new(),
        spill: None,
        spilled: 0,
        err: None,
    };
    let (st, nb) = scan_reader_streaming(&mut tee, 0, filter);
    if let Some(e) = tee.err {
        return Err(e);
    }
    let replay = match tee.spill {
        Some(mut sf) => {
            if let Some(f) = sf.file.as_mut() {
                f.seek(SeekFrom::Start(0))?;
            }
            StdinReplay::Spill(sf)
        }
        None => StdinReplay::Mem(tee.mem),
    };
    Ok((replay, st, nb))
}

pub fn scan_target_path(
    path: &Path,
    filter: &ScanFilter,
) -> Result<ScanOutcome, Result<HandoffNotice, io::Error>> {
    if path == Path::new("-") {
        let mut sin = io::stdin();
        let mut head = [0u8; 1024];
        let n_head = read_up_to(&mut sin, &mut head).map_err(Err)?;
        if let Some(notice) = check_file_handoff(Path::new("stdin"), &head[..n_head], &[]) {
            return Err(Ok(notice));
        }
        let mut rdr = wrap_decoded_stdin_chain(head[..n_head].to_vec(), sin);
        let (state, bytes_total) = scan_reader_streaming(&mut rdr, 0, filter);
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
    let (mut head, mut tail) = ([0u8; 1024], [0u8; 16]);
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
            let use_ckpt = filter.use_cache && filter.is_unfiltered();
            let canon = use_ckpt.then(|| {
                fs::canonicalize(path).unwrap_or_else(|_| {
                    std::env::current_dir()
                        .map(|d| crate::sys::canonicalize_existing_prefix(&d.join(path)))
                        .unwrap_or_else(|_| path.to_path_buf())
                })
            });
            let mut ckpt_hit =
                canon.as_deref().and_then(|c| load_append_checkpoint(c, &file, &stamp));
            if let Some(hit) = ckpt_hit.take_if(|h| h.byte_offset == stamp.size) {
                return Ok(out_of(hit.state, "hit", Some(0)));
            }
            let cs = if filter.use_cache { "cold_scan" } else { "uncached" };
            if n_head >= 2 && (&head[..2] == b"\xff\xfe" || &head[..2] == b"\xfe\xff") {
                let _ = (&file).seek(SeekFrom::Start(0));
                let mut dec =
                    BomNormalizedReader::new(io::BufReader::with_capacity(256 * 1024, &file));
                let (st, _) = scan_reader_streaming(&mut dec, 0, filter);
                if let Some(ref c) = canon {
                    let _ = save_append_checkpoint(
                        c,
                        &file,
                        &stamp,
                        stamp.size,
                        st.raw_lf_count,
                        &st,
                        None,
                        false,
                        b'\n',
                    );
                }
                return Ok(out_of(st, cs, Some(stamp.size)));
            }
            let bom_off = if head[..n_head].starts_with(b"\xef\xbb\xbf") { 3u64 } else { 0u64 };
            let head_body = &head[(bom_off as usize).min(n_head)..n_head];
            let (delim, hh) = if n_head as u64 >= stamp.size {
                (
                    detect_line_delim(head_body, true),
                    (use_ckpt && bom_off == 0).then(|| crate::auth::rapid_hash64(&head[..n_head])),
                )
            } else if !use_ckpt && memchr::memchr(b'\n', head_body).is_some() {
                (b'\n', None)
            } else {
                let probe_len = ((stamp.size.saturating_sub(bom_off)).min(65_536)) as usize;
                let mut probe = vec![0u8; probe_len];
                let np = if probe_len > 0 {
                    pread_full(&file, &mut probe, bom_off).map_err(Err)?
                } else {
                    0
                };
                (
                    detect_line_delim(&probe[..np], bom_off + np as u64 >= stamp.size),
                    (use_ckpt && bom_off == 0 && np == probe_len)
                        .then(|| crate::auth::rapid_hash64(&probe[..np])),
                )
            };
            let maybe_save = |lines, st: &DrainState, head_h, ended_delim: bool| {
                if let Some(ref c) = canon {
                    let safe = ended_delim && is_safe_checkpoint_tail(&file, stamp.size, delim);
                    let _ = save_append_checkpoint(
                        c, &file, &stamp, stamp.size, lines, st, head_h, safe, delim,
                    );
                }
            };
            if let Some(mut hit) = ckpt_hit
                && hit.append_safe
                && hit.delim == delim
                && is_safe_appended_first_line(&file, hit.byte_offset, stamp.size, delim)
            {
                let (off, loff) = (hit.byte_offset, hit.line_offset);
                let (tail_st, ended_delim) =
                    scan_file_range_sequential(&file, off, stamp.size, loff, delim, filter)
                        .map_err(Err)?;
                let new_lines = loff + tail_st.raw_lf_count;
                hit.state.raw_lf_count = new_lines;
                hit.state.has_unterminated_tail = !ended_delim;
                hit.state.merge_ordered(tail_st);
                let reused_head = (off >= 64 * 1024).then_some(hit.head_hash);
                maybe_save(new_lines, &hit.state, reused_head, ended_delim);
                return Ok(out_of(hit.state, "append_delta", Some(stamp.size - off)));
            }
            let state =
                scan_uncompressed_parallel(path, &file, &stamp, bom_off, stamp.size, delim, filter)
                    .map_err(Err)?;
            maybe_save(state.raw_lf_count, &state, hh, !state.has_unterminated_tail);
            Ok(out_of(state, cs, Some(stamp.size)))
        }
    }
}

const DIR_FILE_CAP: usize = 2048;

#[derive(Default)]
pub struct DirWalkResult {
    pub files: Vec<PathBuf>,
    pub skipped_files: u64,
    pub unreadable_files: u64,
}

pub fn collect_log_files_list(dir: &Path) -> io::Result<DirWalkResult> {
    check_umbrella_dir(dir, None)
        .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
    let mut walk = DirWalkResult::default();
    collect_log_files(dir, 0, &mut walk)?;
    Ok(walk)
}

pub(crate) fn rel_file_label(dir: &Path, fp: &Path) -> String {
    let rel = fp.strip_prefix(dir).unwrap_or(fp);
    sanitize_tty_str(&rel.display().to_string(), true)
}

fn scan_directory_logs(dir: &Path, filter: &ScanFilter) -> io::Result<ScanOutcome> {
    let walk = collect_log_files_list(dir)?;
    let files = walk.files;

    let workers = if filter.max_threads == 0 {
        crate::slicer::max_worker_threads().min(3)
    } else {
        filter.max_threads.min(3)
    }
    .min(files.len().max(1));
    type ScanRes = Result<ScanOutcome, Result<HandoffNotice, io::Error>>;
    let mut combined = DrainState::new();
    combined.skipped_files += walk.skipped_files;
    combined.unreadable_files += walk.unreadable_files;
    let (mut total_bytes, mut cum_lines) = (0u64, 0u64);
    let mut absorb = |fp: &Path, res: ScanRes| match res {
        Ok(out) => {
            total_bytes += out.bytes_total;
            combined.merge_next_file(out.state, &rel_file_label(dir, fp), &mut cum_lines);
        }
        Err(Err(_)) => combined.unreadable_files += 1,
        Err(Ok(_)) => {}
    };
    if workers <= 1 || files.len() < 4 {
        for fp in &files {
            absorb(fp, scan_target_path(fp, filter));
        }
    } else {
        let sub_filter = ScanFilter { max_threads: 1, ..filter.clone() };
        for batch in files.chunks(workers) {
            if batch.len() == 1 {
                absorb(&batch[0], scan_target_path(&batch[0], &sub_filter));
                continue;
            }
            let next_idx = core::sync::atomic::AtomicUsize::new(0);
            let slots: Vec<_> = (0..batch.len()).map(|_| std::sync::Mutex::new(None)).collect();
            let drain_batch = || {
                while let idx = next_idx.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
                    && idx < batch.len()
                {
                    let res = scan_target_path(&batch[idx], &sub_filter);
                    if let Ok(mut g) = slots[idx].lock() {
                        *g = Some(res);
                    }
                }
            };
            std::thread::scope(|s| {
                let spawned = (0..workers.min(batch.len()))
                    .filter(|wid| {
                        std::thread::Builder::new()
                            .name(format!("zlog-dir{wid}"))
                            .stack_size(512 * 1024)
                            .spawn_scoped(s, drain_batch)
                            .is_ok()
                    })
                    .count();
                if spawned == 0 {
                    drain_batch();
                }
            });
            for (fp, slot) in batch.iter().zip(slots) {
                if let Ok(Some(res)) = slot.into_inner() {
                    absorb(fp, res);
                }
            }
        }
    }
    let d_lbl = sanitize_tty_str(&dir.display().to_string(), true);
    Ok(ScanOutcome {
        label: format!("{d_lbl} ({} files)", files.len()),
        bytes_total: total_bytes,
        state: combined,
        cache_status: "dir_scan",
        scanned_tail_bytes: Some(total_bytes),
    })
}

fn collect_log_files(dir: &Path, depth: usize, walk: &mut DirWalkResult) -> io::Result<()> {
    if depth > 4 || walk.skipped_files >= 100_000 {
        return Ok(());
    }
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) if depth == 0 => return Err(e),
        Err(_) => {
            walk.unreadable_files += 1;
            return Ok(());
        }
    };
    let mut entries = Vec::new();
    for item in rd {
        match item {
            Ok(ent) => entries.push(ent),
            Err(_) => walk.unreadable_files += 1,
        }
    }
    entries.sort_by(|a, b| a.file_name().as_encoded_bytes().cmp(b.file_name().as_encoded_bytes()));
    for ent in entries {
        let Ok(ft) = ent.file_type() else {
            walk.unreadable_files += 1;
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        #[cfg(windows)]
        if ent.metadata().is_ok_and(|m| crate::sys::is_symlink_or_junction(&m)) {
            continue;
        }
        let (p, name_os) = (ent.path(), ent.file_name());
        let nb = name_os.as_encoded_bytes();
        if ft.is_dir() && !nb.starts_with(b".") && nb != b"node_modules" && nb != b"target" {
            let _ = collect_log_files(&p, depth + 1, walk);
        } else if ft.is_file() && is_likely_log_filename(&p) {
            if walk.files.len() < DIR_FILE_CAP {
                walk.files.push(p)
            } else {
                walk.skipped_files += 1
            }
        }
    }
    Ok(())
}

pub fn is_likely_log_filename(p: &Path) -> bool {
    let Some(name) = p.file_name() else { return false };
    let raw = name.as_encoded_bytes();
    if raw.is_empty() || raw.starts_with(b".") {
        return false;
    }
    let ends_icase = |b: &[u8], suf: &[u8]| {
        b.len() >= suf.len() && b[b.len() - suf.len()..].eq_ignore_ascii_case(suf)
    };
    let starts_icase =
        |b: &[u8], pre: &[u8]| b.len() >= pre.len() && b[..pre.len()].eq_ignore_ascii_case(pre);
    let mut stem = raw;
    let mut had_comp = false;
    for comp in [b".gzip".as_slice(), b".zstd", b".gz", b".zst"] {
        if ends_icase(raw, comp) {
            stem = &raw[..raw.len() - comp.len()];
            had_comp = true;
            break;
        }
    }
    if stem.is_empty() || ends_icase(stem, b".tar") {
        return false;
    }
    if [b".log".as_slice(), b".jsonl", b".ndjson", b".out", b".err", b".txt"]
        .iter()
        .any(|suf| ends_icase(stem, suf))
    {
        return true;
    }
    if [b"syslog".as_slice(), b"messages", b"dmesg", b"kern.log", b"auth.log", b"daemon.log"]
        .iter()
        .any(|pre| starts_icase(stem, pre))
    {
        return true;
    }
    for i in 0..stem.len().saturating_sub(4) {
        if stem[i..i + 4].eq_ignore_ascii_case(b".log") {
            let rest = &stem[i + 4..];
            if rest.len() > 1
                && ((rest[0] == b'.' && rest[1..].iter().all(u8::is_ascii_digit))
                    || (rest[0] == b'-' && rest[1..].iter().any(u8::is_ascii_digit)))
            {
                return true;
            }
        }
    }
    had_comp && core::str::from_utf8(stem).is_err()
}

#[inline(always)]
fn ingest_line_with_lookahead(
    st: &mut DrainState,
    stitcher: &mut EventStitcher,
    ansi_scratch: &mut Vec<u8>,
    (line_no, raw_line, peek_next_line): (u64, &[u8], Option<&[u8]>),
    (eof_known, no_ansi, pure_ascii): (bool, bool, bool),
    flt: FilterRef<'_>,
) {
    let next_known_non_cont = match peek_next_line {
        Some(peek) if is_effectively_empty_line(peek) => {
            let s =
                if no_ansi { raw_line } else { crate::simd::strip_ansi(raw_line, ansi_scratch) };
            !crate::multiline::line_can_bridge_blank(s)
        }
        Some(peek) => !crate::multiline::is_continuation_after(Some(raw_line), peek),
        None => eof_known,
    };
    if next_known_non_cont && !stitcher.would_continue_or_shape(raw_line) {
        if stitcher.has_active()
            && let Some(ev) = stitcher.finish()
        {
            st.ingest_event(ev, flt);
        }
        st.ingest_single_raw_line_ex(line_no, raw_line, ansi_scratch, flt, (no_ansi, pure_ascii));
        stitcher.clear_prev_line();
    } else if let Some(ev) =
        stitcher.push_line_ex(line_no, raw_line, flt.grep_sub.map(str::as_bytes), no_ansi)
    {
        st.ingest_event(ev, flt);
    }
}

pub fn scan_uncompressed_parallel(
    path: &Path,
    file: &fs::File,
    stamp: &FileStamp,
    base_offset: u64,
    file_len: u64,
    delim: u8,
    filter: &ScanFilter,
) -> io::Result<DrainState> {
    let flt = filter.as_ref();
    let grep_bytes = flt.grep_sub.map(str::as_bytes);
    let batches = parallel_pread_fold(
        path,
        file,
        stamp,
        base_offset,
        file_len,
        delim,
        filter.max_threads,
        || (DrainState::new(), EventStitcher::new(), Vec::<u8>::new(), false),
        |(st, stitcher, ansi_scratch, saw_bytes), win| {
            stitcher.reset();
            if !win.raw_owned_bytes.is_empty() {
                *saw_bytes = true;
                st.has_unterminated_tail = win.raw_owned_bytes.last() != Some(&delim);
            }
            let lb_pre = win.lookbehind_bytes;
            let (hz, _, fast_flags) = scan_chunk_hazards_with_seam_flags(
                win.raw_owned_bytes,
                win.raw_start_offset,
                incomplete_utf8_suffix(lb_pre),
                win.chunk_idx + 1 < win.total_chunks,
                delim == b'\n' && lb_pre.last() == Some(&b'\r'),
            );
            let (chunk_no_ansi, chunk_pure_ascii) = (!fast_flags.has_ansi, fast_flags.pure_ascii);
            let ls =
                usize::try_from(win.start_byte_offset - win.raw_start_offset).unwrap_or(usize::MAX);
            let skipped = &win.raw_owned_bytes[..ls.min(win.raw_owned_bytes.len())];
            let mut rel_line =
                1 + st.raw_lf_count + memchr::memchr_iter(delim, skipped).count() as u64;
            st.raw_lf_count += if delim == b'\n' {
                hz.lf_count
            } else {
                memchr::memchr_iter(delim, win.raw_owned_bytes).count() as u64
            };
            st.hazards.merge(&hz);

            let owned_limit = win.raw_owned_bytes.len().saturating_sub(ls);
            let lb = win.logical_bytes;
            if let Some(pl) = win.preceding_line {
                stitcher.seed_prev_line(pl);
            }
            let (mut pos, mut cached_lf) = (0usize, memchr::memchr(delim, lb));
            while pos < lb.len() {
                let (line_end, next_pos) =
                    cached_lf.map_or((lb.len(), lb.len()), |lf| (lf, lf + 1));
                let next_lf = (next_pos < lb.len())
                    .then(|| memchr::memchr(delim, &lb[next_pos..]).map(|d| next_pos + d))
                    .flatten();
                cached_lf = next_lf;

                let raw_no_cr = strip_trail_cr(&lb[pos..line_end], delim);
                let raw_line = &raw_no_cr[..raw_no_cr.len().min(MAX_CARRY_LINE_BYTES)];
                if pos < owned_limit {
                    let peek = (next_pos < lb.len()).then(|| {
                        let pend = next_lf.unwrap_or(lb.len());
                        strip_trail_cr(&lb[next_pos..pend], delim)
                    });
                    let in_owned = line_end <= owned_limit;
                    ingest_line_with_lookahead(
                        st,
                        stitcher,
                        ansi_scratch,
                        (rel_line, raw_line, peek),
                        (
                            next_pos >= lb.len(),
                            chunk_no_ansi && in_owned,
                            chunk_pure_ascii && in_owned,
                        ),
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
    for (_, (mut batch_st, _, _, saw_bytes)) in batches {
        if saw_bytes {
            total.has_unterminated_tail = batch_st.has_unterminated_tail;
        }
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
    delim: u8,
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
    let (mut st, _) = scan_reader_streaming_with_delim(
        &mut rdr,
        base_line_offset,
        Some(delim),
        start_off == 0,
        filter,
    );
    for o in [&mut st.hazards.first_nul_off, &mut st.hazards.first_invalid_utf8_off]
        .into_iter()
        .flatten()
    {
        *o += start_off;
    }
    Ok((st, rdr.last_byte == delim))
}

/// Bounded-RAM streaming scanner (`<= 512 KiB` working buffers even on 10 MB single-line inputs).
pub fn scan_reader_streaming<R: Read>(
    reader: &mut R,
    base_line_offset: u64,
    filter: &ScanFilter,
) -> (DrainState, u64) {
    scan_reader_streaming_with_delim(reader, base_line_offset, None, true, filter)
}

fn scan_reader_streaming_with_delim<R: Read>(
    reader: &mut R,
    base_line_offset: u64,
    fixed_delim: Option<u8>,
    strip_bof_bom: bool,
    filter: &ScanFilter,
) -> (DrainState, u64) {
    let (mut st, mut stitcher, mut ansi_scratch) =
        (DrainState::new(), EventStitcher::new(), Vec::new());
    let (mut read_buf, mut carry) = (vec![0u8; STREAM_BUF_BYTES], Vec::with_capacity(8192));
    let (mut total_bytes, mut line_no) = (0u64, base_line_offset + 1);
    let (mut dropping_long_line, mut prev_cr, mut delim_opt) = (false, false, fixed_delim);
    let (mut utf8_rem, mut utf8_rem_len) = ([0u8; 3], 0usize);
    let flt = filter.as_ref();
    let grep_bytes = flt.grep_sub.map(str::as_bytes);

    loop {
        let mut hit_eof = false;
        let n = if delim_opt.is_none() {
            let (filled, eof, err) = read_probe_64k(reader, &mut read_buf);
            hit_eof = eof;
            st.truncated_stream |= err;
            if filled == 0 {
                break;
            }
            filled
        } else {
            match reader.read(&mut read_buf) {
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
            }
        };
        let mut chunk = &read_buf[..n];
        if strip_bof_bom && total_bytes == 0 && chunk.starts_with(b"\xef\xbb\xbf") {
            total_bytes = 3;
            chunk = &chunk[3..];
            if chunk.is_empty() {
                delim_opt.get_or_insert(b'\n');
                if hit_eof {
                    break;
                }
                continue;
            }
        }
        let delim = *delim_opt.get_or_insert_with(|| {
            detect_line_delim(&chunk[..chunk.len().min(65_536)], hit_eof && chunk.len() <= 65_536)
        });
        let cn = chunk.len();
        let rem_slice = &utf8_rem[..utf8_rem_len];
        let (hz, (next_rem, next_rem_len), fast_flags) = scan_chunk_hazards_with_seam_flags(
            chunk,
            total_bytes,
            rem_slice,
            !hit_eof,
            delim == b'\n' && prev_cr,
        );
        let (chunk_no_ansi, chunk_pure_ascii) = (!fast_flags.has_ansi, fast_flags.pure_ascii);
        (utf8_rem, utf8_rem_len, prev_cr) =
            (next_rem, next_rem_len, delim == b'\n' && chunk.last() == Some(&b'\r'));
        st.raw_lf_count += if delim == b'\n' {
            hz.lf_count
        } else {
            memchr::memchr_iter(delim, chunk).count() as u64
        };
        st.hazards.merge(&hz);
        total_bytes += cn as u64;

        let (mut pos, mut cached_lf) = (0usize, memchr::memchr(delim, chunk));
        while pos < cn {
            if let Some(lf_idx) = cached_lf {
                let seg = &chunk[pos..lf_idx];
                let from_chunk_only = carry.is_empty() && !dropping_long_line;
                let raw_line: &[u8] = if from_chunk_only {
                    let s = strip_trail_cr(seg, delim);
                    &s[..s.len().min(MAX_CARRY_LINE_BYTES)]
                } else {
                    if !dropping_long_line {
                        let take =
                            seg.len().min((MAX_CARRY_LINE_BYTES + 1).saturating_sub(carry.len()));
                        carry.extend_from_slice(&seg[..take]);
                        if delim == b'\n'
                            && (seg.is_empty() || take == seg.len())
                            && carry.last() == Some(&b'\r')
                        {
                            carry.pop();
                        }
                    }
                    &carry[..carry.len().min(MAX_CARRY_LINE_BYTES)]
                };
                let next_pos = lf_idx + 1;
                let next_lf = (next_pos < cn)
                    .then(|| memchr::memchr(delim, &chunk[next_pos..cn]).map(|d| next_pos + d))
                    .flatten();
                cached_lf = next_lf;
                let peek = next_lf.map(|lf2| strip_trail_cr(&chunk[next_pos..lf2], delim));
                let eof_known = hit_eof && next_lf.is_none() && next_pos >= cn;
                ingest_line_with_lookahead(
                    &mut st,
                    &mut stitcher,
                    &mut ansi_scratch,
                    (line_no, raw_line, peek),
                    (
                        eof_known,
                        from_chunk_only && chunk_no_ansi,
                        from_chunk_only && chunk_pure_ascii,
                    ),
                    flt,
                );
                carry.clear();
                dropping_long_line = false;
                line_no += 1;
                pos = next_pos;
            } else {
                if !dropping_long_line {
                    let seg = &chunk[pos..cn];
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
        if hit_eof {
            break;
        }
    }
    if !carry.is_empty() {
        st.has_unterminated_tail = true;
        if !dropping_long_line && delim_opt != Some(b'\r') && carry.last() == Some(&b'\r') {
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
