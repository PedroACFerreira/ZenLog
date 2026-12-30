//! Runtime-dispatched `AVX-512` / `AVX2` / `ARM64 NEON` / SWAR structural scanners,
//! timestamp & severity extractors, and zero-DOM JSONL log field extractors.

use std::fmt::Write as _;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Severity {
    Unknown = 0,
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
    Fatal = 5,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fatal => "FATAL",
            Self::Error => "ERROR",
            Self::Warn => "WARN",
            Self::Info => "INFO",
            Self::Debug => "DEBUG",
            Self::Unknown => "INFO",
        }
    }

    pub fn is_error_or_fatal(self) -> bool {
        matches!(self, Self::Error | Self::Fatal)
    }

    pub fn from_filter_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "fatal" | "crit" | "critical" | "panic" => Some(Self::Fatal),
            "err" | "error" => Some(Self::Error),
            "warn" | "warning" => Some(Self::Warn),
            "info" | "notice" => Some(Self::Info),
            "debug" | "trace" => Some(Self::Debug),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChunkHazards {
    pub lf_count: u64,
    pub crlf_count: u64,
    pub nul_count: u64,
    pub first_nul_off: Option<u64>,
    pub invalid_utf8_count: u64,
    pub first_invalid_utf8_off: Option<u64>,
}

impl ChunkHazards {
    pub fn merge(&mut self, other: &Self) {
        self.lf_count += other.lf_count;
        self.crlf_count += other.crlf_count;
        self.nul_count += other.nul_count;
        if let Some(o) = other.first_nul_off {
            self.first_nul_off = Some(self.first_nul_off.map_or(o, |cur| cur.min(o)));
        }
        self.invalid_utf8_count += other.invalid_utf8_count;
        if let Some(o) = other.first_invalid_utf8_off {
            self.first_invalid_utf8_off =
                Some(self.first_invalid_utf8_off.map_or(o, |cur| cur.min(o)));
        }
    }
}

pub fn simd_tier_name() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("avx512bw") {
            return "avx512";
        }
        if std::is_x86_feature_detected!("avx2") {
            return "avx2";
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        return "neon";
    }
    #[allow(unreachable_code)]
    "swar"
}

/// Scans `buf` for `\n`, `\r\n`, `NUL` (`0x00`), and non-ASCII bytes using runtime SIMD dispatch.
/// When `allow_trailing_utf8_split` is true, an incomplete 1..=3 byte valid UTF-8 prefix at the very end
/// of `buf` is NOT counted as invalid UTF-8 (safe for chunked streaming).
pub fn scan_chunk_hazards(
    buf: &[u8],
    base_offset: u64,
    allow_trailing_utf8_split: bool,
) -> ChunkHazards {
    let (h, _) =
        scan_chunk_hazards_with_seam(buf, base_offset, &[], allow_trailing_utf8_split, false);
    h
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChunkFastFlags {
    pub pure_ascii: bool,
    pub has_ansi: bool,
}

/// Seam-exact chunk hazard & UTF-8 validator:
/// - `prev_utf8_tail`: 0..=3 trailing incomplete UTF-8 bytes from the end of the preceding chunk (or lookbehind).
/// - Returns `(ChunkHazards, (new_trailing_utf8_bytes, new_trailing_utf8_len))` where `len` is `0..=3`.
pub fn scan_chunk_hazards_with_seam(
    buf: &[u8],
    base_offset: u64,
    prev_utf8_tail: &[u8],
    allow_trailing_utf8_split: bool,
    prev_ended_with_cr: bool,
) -> (ChunkHazards, ([u8; 3], usize)) {
    let (h, tail, _) = scan_chunk_hazards_with_seam_flags(
        buf,
        base_offset,
        prev_utf8_tail,
        allow_trailing_utf8_split,
        prev_ended_with_cr,
    );
    (h, tail)
}

pub fn scan_chunk_hazards_with_seam_flags(
    buf: &[u8],
    base_offset: u64,
    prev_utf8_tail: &[u8],
    allow_trailing_utf8_split: bool,
    prev_ended_with_cr: bool,
) -> (ChunkHazards, ([u8; 3], usize), ChunkFastFlags) {
    let (mut out, mut flags) = scan_bytes_dispatched(buf, base_offset);
    if !prev_utf8_tail.is_empty() {
        flags.pure_ascii = false;
    }
    if prev_ended_with_cr && buf.first() == Some(&b'\n') {
        out.crlf_count += 1;
    }
    let mut next_tail = ([0u8; 3], 0usize);
    if out.invalid_utf8_count > 0 || !prev_utf8_tail.is_empty() {
        out.invalid_utf8_count = 0;
        let mut start_in_buf = 0usize;
        if !prev_utf8_tail.is_empty() {
            let cont_n = buf.iter().take(3).take_while(|&&b| (b & 0xC0) == 0x80).count();
            let look = cont_n + usize::from(cont_n < buf.len());
            let mut stitched = [0u8; 8];
            let p_len = prev_utf8_tail.len().min(3);
            stitched[..p_len].copy_from_slice(&prev_utf8_tail[..p_len]);
            stitched[p_len..p_len + look].copy_from_slice(&buf[..look]);
            let total_s = p_len + cont_n;
            let look_s = p_len + look;
            match core::str::from_utf8(&stitched[..total_s]) {
                Ok(_) => {
                    start_in_buf = cont_n;
                }
                Err(e) if e.valid_up_to() >= p_len => {
                    start_in_buf = e.valid_up_to() - p_len;
                }
                Err(e)
                    if e.error_len().is_none()
                        && buf.len() == cont_n
                        && total_s <= 3
                        && allow_trailing_utf8_split =>
                {
                    let mut comb = [0u8; 3];
                    comb[..total_s].copy_from_slice(&stitched[..total_s]);
                    return (out, (comb, total_s), flags);
                }
                Err(_) => {
                    out.first_invalid_utf8_off = Some(base_offset.saturating_sub(p_len as u64));
                    out.invalid_utf8_count += 1;
                    let step = match core::str::from_utf8(&stitched[..look_s]) {
                        Err(e2) => (e2.valid_up_to() + e2.error_len().unwrap_or(total_s)).max(1),
                        Ok(_) => total_s,
                    };
                    start_in_buf = step.saturating_sub(p_len).min(cont_n);
                }
            }
        }
        let rem = validate_utf8_stream(
            &buf[start_in_buf..],
            base_offset + start_in_buf as u64,
            allow_trailing_utf8_split,
            &mut out,
        );
        let rlen = rem.len().min(3);
        next_tail.0[..rlen].copy_from_slice(&rem[..rlen]);
        next_tail.1 = rlen;
    }
    (out, next_tail, flags)
}

fn validate_utf8_stream<'a>(
    mut rest: &'a [u8],
    mut cur_off: u64,
    allow_trailing_split: bool,
    out: &mut ChunkHazards,
) -> &'a [u8] {
    while !rest.is_empty() {
        match core::str::from_utf8(rest) {
            Ok(_) => return &[],
            Err(e) => {
                let valid = e.valid_up_to();
                rest = &rest[valid..];
                cur_off += valid as u64;
                match e.error_len() {
                    None if allow_trailing_split => return rest,
                    None => {
                        if out.first_invalid_utf8_off.is_none() {
                            out.first_invalid_utf8_off = Some(cur_off);
                        }
                        out.invalid_utf8_count += 1;
                        return &[];
                    }
                    Some(bad_len) => {
                        if out.first_invalid_utf8_off.is_none() {
                            out.first_invalid_utf8_off = Some(cur_off);
                        }
                        out.invalid_utf8_count += 1;
                        rest = &rest[bad_len..];
                        cur_off += bad_len as u64;
                    }
                }
            }
        }
    }
    &[]
}

fn scan_bytes_dispatched(buf: &[u8], base_offset: u64) -> (ChunkHazards, ChunkFastFlags) {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("avx512bw") {
            return unsafe { scan_avx512(buf, base_offset) };
        }
        if std::is_x86_feature_detected!("avx2") {
            return unsafe { scan_avx2(buf, base_offset) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { scan_neon(buf, base_offset) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        scan_scalar(buf, base_offset)
    }
}

pub fn scan_scalar(buf: &[u8], base_offset: u64) -> (ChunkHazards, ChunkFastFlags) {
    let mut h = ChunkHazards::default();
    let mut has_non_ascii = false;
    let mut has_ansi = false;
    let mut prev_cr = false;
    for (i, &b) in buf.iter().enumerate() {
        if b == b'\n' {
            h.lf_count += 1;
            if prev_cr {
                h.crlf_count += 1;
            }
        } else if b == 0 {
            h.nul_count += 1;
            if h.first_nul_off.is_none() {
                h.first_nul_off = Some(base_offset + i as u64);
            }
        } else if b == 0x1b {
            has_ansi = true;
        }
        has_non_ascii |= b >= 0x80;
        prev_cr = b == b'\r';
    }
    if has_non_ascii {
        h.invalid_utf8_count = 1;
    }
    (h, ChunkFastFlags { pure_ascii: !has_non_ascii, has_ansi })
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn scan_avx2(buf: &[u8], base_offset: u64) -> (ChunkHazards, ChunkFastFlags) {
    use core::arch::x86_64::*;
    let mut h = ChunkHazards::default();
    let mut has_non_ascii = 0i32;
    let mut has_ansi_m = 0u32;
    let mut prev_cr_bit = 0u32;
    let v_lf = _mm256_set1_epi8(b'\n' as i8);
    let v_cr = _mm256_set1_epi8(b'\r' as i8);
    let v_esc = _mm256_set1_epi8(0x1b);
    let v_zero = _mm256_setzero_si256();

    let mut off = 0usize;
    while off + 32 <= buf.len() {
        let v = unsafe { _mm256_loadu_si256(buf.as_ptr().add(off) as *const __m256i) };
        let lf_m = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_lf)) as u32;
        let cr_m = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_cr)) as u32;
        let nul_m = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_zero)) as u32;
        has_ansi_m |= _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_esc)) as u32;
        has_non_ascii |= _mm256_movemask_epi8(v);

        h.lf_count += lf_m.count_ones() as u64;
        let cr_shifted = (cr_m << 1) | prev_cr_bit;
        h.crlf_count += (lf_m & cr_shifted).count_ones() as u64;
        prev_cr_bit = cr_m >> 31;

        if nul_m != 0 {
            h.nul_count += nul_m.count_ones() as u64;
            if h.first_nul_off.is_none() {
                h.first_nul_off = Some(base_offset + off as u64 + nul_m.trailing_zeros() as u64);
            }
        }
        off += 32;
    }

    let mut prev_cr = prev_cr_bit != 0;
    for (i, &b) in buf[off..].iter().enumerate() {
        if b == b'\n' {
            h.lf_count += 1;
            if prev_cr {
                h.crlf_count += 1;
            }
        } else if b == 0 {
            h.nul_count += 1;
            if h.first_nul_off.is_none() {
                h.first_nul_off = Some(base_offset + (off + i) as u64);
            }
        } else if b == 0x1b {
            has_ansi_m = 1;
        }
        if b >= 0x80 {
            has_non_ascii = 1;
        }
        prev_cr = b == b'\r';
    }
    if has_non_ascii != 0 {
        h.invalid_utf8_count = 1;
    }
    (h, ChunkFastFlags { pure_ascii: has_non_ascii == 0, has_ansi: has_ansi_m != 0 })
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw")]
unsafe fn scan_avx512(buf: &[u8], base_offset: u64) -> (ChunkHazards, ChunkFastFlags) {
    use core::arch::x86_64::*;
    let mut h = ChunkHazards::default();
    let mut has_non_ascii = 0u64;
    let mut has_ansi_m = 0u64;
    let mut prev_cr_bit = 0u64;
    let v_lf = _mm512_set1_epi8(b'\n' as i8);
    let v_cr = _mm512_set1_epi8(b'\r' as i8);
    let v_esc = _mm512_set1_epi8(0x1b);
    let v_zero = _mm512_setzero_si512();

    let mut off = 0usize;
    while off + 64 <= buf.len() {
        let v = unsafe { _mm512_loadu_si512(buf.as_ptr().add(off) as *const _) };
        let lf_m = _mm512_cmpeq_epi8_mask(v, v_lf);
        let cr_m = _mm512_cmpeq_epi8_mask(v, v_cr);
        let nul_m = _mm512_cmpeq_epi8_mask(v, v_zero);
        has_ansi_m |= _mm512_cmpeq_epi8_mask(v, v_esc);
        has_non_ascii |= _mm512_movepi8_mask(v);

        h.lf_count += lf_m.count_ones() as u64;
        let cr_shifted = (cr_m << 1) | prev_cr_bit;
        h.crlf_count += (lf_m & cr_shifted).count_ones() as u64;
        prev_cr_bit = cr_m >> 63;

        if nul_m != 0 {
            h.nul_count += nul_m.count_ones() as u64;
            if h.first_nul_off.is_none() {
                h.first_nul_off = Some(base_offset + off as u64 + nul_m.trailing_zeros() as u64);
            }
        }
        off += 64;
    }

    let mut prev_cr = prev_cr_bit != 0;
    for (i, &b) in buf[off..].iter().enumerate() {
        if b == b'\n' {
            h.lf_count += 1;
            if prev_cr {
                h.crlf_count += 1;
            }
        } else if b == 0 {
            h.nul_count += 1;
            if h.first_nul_off.is_none() {
                h.first_nul_off = Some(base_offset + (off + i) as u64);
            }
        } else if b == 0x1b {
            has_ansi_m = 1;
        }
        if b >= 0x80 {
            has_non_ascii = 1;
        }
        prev_cr = b == b'\r';
    }
    if has_non_ascii != 0 {
        h.invalid_utf8_count = 1;
    }
    (h, ChunkFastFlags { pure_ascii: has_non_ascii == 0, has_ansi: has_ansi_m != 0 })
}

#[cfg(target_arch = "aarch64")]
unsafe fn scan_neon(buf: &[u8], base_offset: u64) -> (ChunkHazards, ChunkFastFlags) {
    use core::arch::aarch64::*;
    let mut h = ChunkHazards::default();
    let mut has_non_ascii = false;
    let mut has_ansi = false;
    let mut prev_cr = false;
    let v_lf = unsafe { vdupq_n_u8(b'\n') };
    let v_esc = unsafe { vdupq_n_u8(0x1b) };
    let v_zero = unsafe { vdupq_n_u8(0) };

    let mut off = 0usize;
    while off + 16 <= buf.len() {
        let v = unsafe { vld1q_u8(buf.as_ptr().add(off)) };
        let max_b = unsafe { vmaxvq_u8(v) };
        if max_b >= 0x80 {
            has_non_ascii = true;
        }
        let esc_eq = unsafe { vceqq_u8(v, v_esc) };
        if unsafe { vmaxvq_u8(esc_eq) } != 0 {
            has_ansi = true;
        }
        let lf_eq = unsafe { vceqq_u8(v, v_lf) };
        let nul_eq = unsafe { vceqq_u8(v, v_zero) };
        if unsafe { vmaxvq_u8(lf_eq) } == 0 && unsafe { vmaxvq_u8(nul_eq) } == 0 {
            prev_cr = buf[off + 15] == b'\r';
            off += 16;
            continue;
        }
        for i in 0..16 {
            let b = buf[off + i];
            if b == b'\n' {
                h.lf_count += 1;
                if prev_cr {
                    h.crlf_count += 1;
                }
            } else if b == 0 {
                h.nul_count += 1;
                if h.first_nul_off.is_none() {
                    h.first_nul_off = Some(base_offset + (off + i) as u64);
                }
            }
            prev_cr = b == b'\r';
        }
        off += 16;
    }
    for (i, &b) in buf[off..].iter().enumerate() {
        if b == b'\n' {
            h.lf_count += 1;
            if prev_cr {
                h.crlf_count += 1;
            }
        } else if b == 0 {
            h.nul_count += 1;
            if h.first_nul_off.is_none() {
                h.first_nul_off = Some(base_offset + (off + i) as u64);
            }
        } else if b == 0x1b {
            has_ansi = true;
        }
        has_non_ascii |= b >= 0x80;
        prev_cr = b == b'\r';
    }
    if has_non_ascii {
        h.invalid_utf8_count = 1;
    }
    (h, ChunkFastFlags { pure_ascii: !has_non_ascii, has_ansi })
}

/// Strips ANSI CSI/OSC escape sequences only when `0x1b` is present; borrows `line` otherwise.
#[inline(always)]
pub fn strip_ansi<'a>(line: &'a [u8], scratch: &'a mut Vec<u8>) -> &'a [u8] {
    if memchr::memchr(0x1b, line).is_none() {
        return line;
    }
    strip_ansi_slow(line, scratch)
}

#[cold]
fn strip_ansi_slow<'a>(line: &'a [u8], scratch: &'a mut Vec<u8>) -> &'a [u8] {
    scratch.clear();
    scratch.reserve(line.len());
    let mut i = 0usize;
    while i < line.len() {
        let Some(rel_esc) = memchr::memchr(0x1b, &line[i..]) else {
            scratch.extend_from_slice(&line[i..]);
            break;
        };
        if rel_esc > 0 {
            scratch.extend_from_slice(&line[i..i + rel_esc]);
        }
        i += rel_esc + 1;
        if i < line.len() && line[i] == b'[' {
            i += 1;
            while i < line.len() && !(0x40..=0x7e).contains(&line[i]) {
                i += 1;
            }
            if i < line.len() {
                i += 1;
            }
        } else if i < line.len() && line[i] == b']' {
            i += 1;
            while i < line.len() && line[i] != 0x07 {
                if line[i] == 0x1b && line.get(i + 1) == Some(&b'\\') {
                    i += 2;
                    break;
                }
                i += 1;
            }
            if i < line.len() && line[i] == 0x07 {
                i += 1;
            }
        }
    }
    scratch.as_slice()
}

#[derive(Clone, Debug)]
pub struct ParsedLine<'a> {
    pub ts_ms: Option<i64>,
    pub severity: Severity,
    pub body: &'a [u8],
    pub owned_body: Option<String>,
    pub json_stack: Option<String>,
    pub is_jsonl: bool,
}

impl<'a> ParsedLine<'a> {
    pub fn body_bytes(&self) -> &[u8] {
        match &self.owned_body {
            Some(s) => s.as_bytes(),
            None => self.body,
        }
    }
}

/// Parses timestamp, severity, and semantic message body from plain-text, syslog, logfmt, or JSONL.
pub fn parse_line<'a>(clean_line: &'a [u8]) -> ParsedLine<'a> {
    let trimmed = trim_ascii(clean_line);
    if trimmed.len() >= 2
        && trimmed[0] == b'{'
        && (trimmed[trimmed.len() - 1] == b'}' || trimmed.starts_with(b"{\""))
        && let Some(j) = parse_jsonl_event(trimmed)
    {
        return j;
    }

    let mut cur = trimmed;
    let mut ts_ms = None;

    // Syslog priority `<13>` at start of line
    let mut sev = Severity::Unknown;
    if cur.starts_with(b"<")
        && let Some(end) = cur[1..cur.len().min(6)].iter().position(|&b| b == b'>')
        && cur[1..1 + end].iter().all(u8::is_ascii_digit)
    {
        if let Ok(pri) = core::str::from_utf8(&cur[1..1 + end]).unwrap_or("").parse::<u16>() {
            sev = match pri & 7 {
                0..=2 => Severity::Fatal,
                3 => Severity::Error,
                4 => Severity::Warn,
                5 | 6 => Severity::Info,
                _ => Severity::Debug,
            };
        }
        cur = trim_ascii_start(&cur[2 + end..]);
    }

    // Optional leading `[` around timestamp
    let bracket_ts = cur.starts_with(b"[") && cur.get(1).is_some_and(u8::is_ascii_digit);
    let ts_cand = if bracket_ts { &cur[1..] } else { cur };

    if let Some((parsed_ts, consumed)) = parse_leading_timestamp(ts_cand) {
        ts_ms = Some(parsed_ts);
        let mut adv = consumed + usize::from(bracket_ts);
        if bracket_ts && cur.get(adv) == Some(&b']') {
            adv += 1;
        }
        cur = trim_ascii_start(&cur[adv..]);
    } else if let Some((parsed_ts, consumed)) = parse_bsd_syslog_timestamp(cur) {
        ts_ms = Some(parsed_ts);
        cur = trim_ascii_start(&cur[consumed..]);
        // Skip syslog hostname + tag[pid]:
        if let Some(sp) = cur.iter().position(u8::is_ascii_whitespace) {
            let after_host = trim_ascii_start(&cur[sp..]);
            if let Some(colon) =
                after_host[..after_host.len().min(48)].iter().position(|&b| b == b':')
                && !after_host[..colon].iter().any(u8::is_ascii_whitespace)
            {
                cur = trim_ascii_start(&after_host[colon + 1..]);
            }
        }
    }

    // Extract severity token near the head of `cur`
    let (detected_sev, after_sev) = extract_plain_severity(cur);
    if detected_sev != Severity::Unknown {
        sev = detected_sev;
        cur = after_sev;
    } else if sev == Severity::Unknown {
        sev = infer_implicit_severity(cur);
    }

    ParsedLine {
        ts_ms,
        severity: sev,
        body: if cur.is_empty() { trimmed } else { cur },
        owned_body: None,
        json_stack: None,
        is_jsonl: false,
    }
}

fn trim_ascii(b: &[u8]) -> &[u8] {
    let s = b.iter().position(|x| !x.is_ascii_whitespace()).unwrap_or(b.len());
    let e = b.iter().rposition(|x| !x.is_ascii_whitespace()).map_or(s, |p| p + 1);
    &b[s..e]
}

fn trim_ascii_start(b: &[u8]) -> &[u8] {
    let s = b.iter().position(|x| !x.is_ascii_whitespace()).unwrap_or(b.len());
    &b[s..]
}

#[inline]
fn two_digits(b: &[u8], off: usize) -> Option<u32> {
    let (d0, d1) = (*b.get(off)?, *b.get(off + 1)?);
    if d0.is_ascii_digit() && d1.is_ascii_digit() {
        Some(u32::from(d0 - b'0') * 10 + u32::from(d1 - b'0'))
    } else {
        None
    }
}

#[inline]
fn four_digits(b: &[u8], off: usize) -> Option<i32> {
    Some((two_digits(b, off)? * 100 + two_digits(b, off + 2)?) as i32)
}

/// Howard Hinnant civil-from-days inverse (`days_from_civil`), exact for all proleptic Gregorian dates,
/// with a zero-division table fast path for `2000..=2099`.
#[inline]
pub fn days_from_civil(y: i32, m: u32, d: u32) -> Option<i64> {
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    if (2000..=2099).contains(&y) {
        const MONTH_OFF: [i64; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
        let dy = i64::from(y - 2000);
        let leap_before = (dy + 3) >> 2;
        let leap_this = i64::from((dy & 3) == 0 && m > 2);
        return Some(
            10_957
                + dy * 365
                + leap_before
                + MONTH_OFF[(m - 1) as usize]
                + leap_this
                + i64::from(d - 1),
        );
    }
    let y = i64::from(y) - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146097 + (doe as i64) - 719468)
}

pub fn format_ts_ms_utc(ts_ms: i64) -> String {
    let total_secs = ts_ms.div_euclid(1_000);
    let millis = ts_ms.rem_euclid(1_000);
    let days = total_secs.div_euclid(86_400);
    let sod = total_secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    let hh = sod / 3600;
    let mm = (sod % 3600) / 60;
    let ss = sod % 60;
    format!("{year:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{millis:03}Z")
}

/// Parses ISO-8601 / RFC-3339 (`2026-12-29T19:36:04.123Z`), Go stdlib (`2026/12/29 19:36:04`), or epoch prefix.
#[inline]
pub fn parse_leading_timestamp(b: &[u8]) -> Option<(i64, usize)> {
    if b.len() >= 19
        && ((b[4] == b'-' && b[7] == b'-') || (b[4] == b'/' && b[7] == b'/'))
        && matches!(b[10], b'T' | b't' | b' ' | b'_')
        && b[13] == b':'
        && b[16] == b':'
    {
        let d0 = b[0].wrapping_sub(b'0');
        let d1 = b[1].wrapping_sub(b'0');
        let d2 = b[2].wrapping_sub(b'0');
        let d3 = b[3].wrapping_sub(b'0');
        let d5 = b[5].wrapping_sub(b'0');
        let d6 = b[6].wrapping_sub(b'0');
        let d8 = b[8].wrapping_sub(b'0');
        let d9 = b[9].wrapping_sub(b'0');
        let d11 = b[11].wrapping_sub(b'0');
        let d12 = b[12].wrapping_sub(b'0');
        let d14 = b[14].wrapping_sub(b'0');
        let d15 = b[15].wrapping_sub(b'0');
        let d17 = b[17].wrapping_sub(b'0');
        let d18 = b[18].wrapping_sub(b'0');
        if (d0 | d1 | d2 | d3 | d5 | d6 | d8 | d9 | d11 | d12 | d14 | d15 | d17 | d18) > 9
            && [d0, d1, d2, d3, d5, d6, d8, d9, d11, d12, d14, d15, d17, d18]
                .into_iter()
                .any(|x| x > 9)
        {
            return None;
        }
        let year = (u32::from(d0) * 1000 + u32::from(d1) * 100 + u32::from(d2) * 10 + u32::from(d3))
            as i32;
        let month = u32::from(d5) * 10 + u32::from(d6);
        let day = u32::from(d8) * 10 + u32::from(d9);
        let hour = u32::from(d11) * 10 + u32::from(d12);
        let min = u32::from(d14) * 10 + u32::from(d15);
        let sec = u32::from(d17) * 10 + u32::from(d18);
        if hour > 23 || min > 59 || sec > 60 {
            return None;
        }
        let days = cached_days_from_civil(year, month, day)?;
        let mut ts_ms = days * 86_400_000
            + i64::from(hour) * 3_600_000
            + i64::from(min) * 60_000
            + i64::from(sec) * 1_000;
        let mut pos = 19usize;
        if pos < b.len() && matches!(b[pos], b'.' | b',') {
            pos += 1;
            let frac_start = pos;
            while pos < b.len() && b[pos].is_ascii_digit() {
                pos += 1;
            }
            let frac_len = pos - frac_start;
            if frac_len > 0 {
                let mut ms = 0i64;
                for i in 0..3 {
                    let digit = if i < frac_len { i64::from(b[frac_start + i] - b'0') } else { 0 };
                    ms = ms * 10 + digit;
                }
                ts_ms += ms;
            }
        }
        if pos < b.len() {
            if matches!(b[pos], b'Z' | b'z') {
                pos += 1;
            } else if matches!(b[pos], b'+' | b'-') && pos + 5 <= b.len() {
                let sign = if b[pos] == b'+' { -1i64 } else { 1i64 };
                if let Some(oh) = two_digits(b, pos + 1) {
                    let (om_opt, consumed_tz) =
                        if b.get(pos + 3) == Some(&b':') && pos + 6 <= b.len() {
                            (two_digits(b, pos + 4), 6)
                        } else {
                            (two_digits(b, pos + 3), 5)
                        };
                    if let Some(om) = om_opt {
                        ts_ms += sign * (i64::from(oh) * 3_600_000 + i64::from(om) * 60_000);
                        pos += consumed_tz;
                    }
                }
            }
        }
        return Some((ts_ms, pos));
    }

    // Leading Unix epoch seconds (10 digits) or ms (13 digits) followed by whitespace or separator
    let dlen = b.iter().take(19).take_while(|c| c.is_ascii_digit()).count();
    if matches!(dlen, 10 | 13 | 16 | 19)
        && b.get(dlen).is_none_or(|&c| c.is_ascii_whitespace() || matches!(c, b'.' | b':' | b']'))
    {
        let val = core::str::from_utf8(&b[..dlen]).ok()?.parse::<i64>().ok()?;
        let mut pos = dlen;
        let mut ms = match dlen {
            10 => val * 1_000,
            13 => val,
            16 => val / 1_000,
            19 => val / 1_000_000,
            _ => return None,
        };
        if dlen == 10 && b.get(pos) == Some(&b'.') {
            pos += 1;
            let fstart = pos;
            while pos < b.len() && b[pos].is_ascii_digit() {
                pos += 1;
            }
            let flen = pos - fstart;
            let mut fms = 0i64;
            for i in 0..3 {
                fms = fms * 10 + if i < flen { i64::from(b[fstart + i] - b'0') } else { 0 };
            }
            ms += fms;
        }
        if (946_684_800_000..=4_102_444_800_000).contains(&ms) {
            return Some((ms, pos));
        }
    }
    None
}

static LAST_YMD_DAYS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

#[inline(always)]
fn cached_days_from_civil(year: i32, month: u32, day: u32) -> Option<i64> {
    if (1970..=9999).contains(&year) && (1..=12).contains(&month) && (1..=31).contains(&day) {
        let key = ((year as u32) << 9) | (month << 5) | day;
        let cached = LAST_YMD_DAYS.load(core::sync::atomic::Ordering::Relaxed);
        if (cached >> 32) as u32 == key {
            return Some(i64::from(cached as u32 as i32));
        }
        let d = days_from_civil(year, month, day)?;
        if let Ok(d32) = i32::try_from(d) {
            LAST_YMD_DAYS.store(
                (u64::from(key) << 32) | u64::from(d32 as u32),
                core::sync::atomic::Ordering::Relaxed,
            );
        }
        return Some(d);
    }
    days_from_civil(year, month, day)
}

fn parse_bsd_syslog_timestamp(b: &[u8]) -> Option<(i64, usize)> {
    if b.len() < 15 || b[3] != b' ' || b[6] != b' ' || b[9] != b':' || b[12] != b':' {
        return None;
    }
    let month = match &b[0..3] {
        b"Jan" => 1,
        b"Feb" => 2,
        b"Mar" => 3,
        b"Apr" => 4,
        b"May" => 5,
        b"Jun" => 6,
        b"Jul" => 7,
        b"Aug" => 8,
        b"Sep" => 9,
        b"Oct" => 10,
        b"Nov" => 11,
        b"Dec" => 12,
        _ => return None,
    };
    let d0 = if b[4] == b' ' {
        0
    } else if b[4].is_ascii_digit() {
        u32::from(b[4] - b'0')
    } else {
        return None;
    };
    if !b[5].is_ascii_digit() {
        return None;
    }
    let day = d0 * 10 + u32::from(b[5] - b'0');
    let hour = two_digits(b, 7)?;
    let min = two_digits(b, 10)?;
    let sec = two_digits(b, 13)?;
    if hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let year = current_utc_year();
    let days = days_from_civil(year, month, day)?;
    let ts_ms = days * 86_400_000
        + i64::from(hour) * 3_600_000
        + i64::from(min) * 60_000
        + i64::from(sec) * 1_000;
    Some((ts_ms, 15))
}

fn current_utc_year() -> i32 {
    static CUR_YEAR: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
    *CUR_YEAR.get_or_init(|| {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(1_798_588_800, |d| d.as_secs() as i64);
        let z = secs.div_euclid(86_400) + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = (z - era * 146_097) as u32;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
        let y = (yoe as i64) + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        (y + i64::from(m <= 2)) as i32
    })
}

/// Parses user CLI `--since` / `--until` strings (`5m`, `2h`, `7d`, `30s`, ISO-8601, or epoch).
pub fn parse_time_spec_ms(spec: &str, ref_max_ms: i64) -> Option<i64> {
    let s = spec.trim();
    if s.is_empty() {
        return None;
    }
    // Relative duration (`5m`, `2h`, `1d`, `30s`, `500ms`)
    let num_end = s.bytes().take_while(|b| b.is_ascii_digit() || *b == b'.').count();
    if num_end > 0 && num_end < s.len() {
        let unit = s[num_end..].trim();
        let mult_ms: Option<f64> = match unit {
            "ms" => Some(1.0),
            "s" | "sec" | "secs" => Some(1_000.0),
            "m" | "min" | "mins" => Some(60_000.0),
            "h" | "hr" | "hrs" => Some(3_600_000.0),
            "d" | "day" | "days" => Some(86_400_000.0),
            "w" => Some(604_800_000.0),
            _ => None,
        };
        if let Some(mult) = mult_ms
            && let Ok(v) = s[..num_end].parse::<f64>()
        {
            return Some(ref_max_ms.saturating_sub((v * mult) as i64));
        }
    }
    if let Some((ts, consumed)) = parse_leading_timestamp(s.as_bytes())
        && consumed == s.len()
    {
        return Some(ts);
    }
    // Date-only `YYYY-MM-DD` or time-only `HH:MM:SS`
    if s.len() == 10 && s.as_bytes()[4] == b'-' && s.as_bytes()[7] == b'-' {
        let y = four_digits(s.as_bytes(), 0)?;
        let m = two_digits(s.as_bytes(), 5)?;
        let d = two_digits(s.as_bytes(), 8)?;
        return Some(days_from_civil(y, m, d)? * 86_400_000);
    }
    if s.len() >= 8 && s.as_bytes()[2] == b':' && s.as_bytes()[5] == b':' {
        let hh = two_digits(s.as_bytes(), 0)?;
        let mm = two_digits(s.as_bytes(), 3)?;
        let ss = two_digits(s.as_bytes(), 6)?;
        let day_base = ref_max_ms.div_euclid(86_400_000) * 86_400_000;
        return Some(
            day_base + i64::from(hh) * 3_600_000 + i64::from(mm) * 60_000 + i64::from(ss) * 1_000,
        );
    }
    None
}

fn match_level_word(tok: &[u8]) -> Severity {
    let mut up = [0u8; 12];
    let n = tok.len();
    if !(3..=9).contains(&n) {
        return Severity::Unknown;
    }
    for i in 0..n {
        up[i] = tok[i].to_ascii_uppercase();
    }
    match &up[..n] {
        b"FATAL" | b"CRIT" | b"CRITICAL" | b"PANIC" | b"EMERG" | b"ALERT" => Severity::Fatal,
        b"ERROR" | b"ERR" | b"SEVERE" | b"FAIL" | b"FAILED" => Severity::Error,
        b"WARN" | b"WARNING" => Severity::Warn,
        b"INFO" | b"NOTICE" => Severity::Info,
        b"DEBUG" | b"TRACE" | b"DBG" => Severity::Debug,
        _ => Severity::Unknown,
    }
}

fn extract_plain_severity(cur: &[u8]) -> (Severity, &[u8]) {
    if cur.is_empty() {
        return (Severity::Unknown, cur);
    }
    // Case 1: `[ERROR]` or `(WARN)`
    if matches!(cur[0], b'[' | b'(')
        && let Some(close) =
            cur[1..cur.len().min(14)].iter().position(|&c| matches!(c, b']' | b')'))
    {
        let inner = trim_ascii(&cur[1..1 + close]);
        let s = match_level_word(inner);
        if s != Severity::Unknown {
            let mut rest = trim_ascii_start(&cur[2 + close..]);
            if rest.starts_with(b":") || rest.starts_with(b"-") {
                rest = trim_ascii_start(&rest[1..]);
            }
            return (s, rest);
        }
    }

    // Case 2: Leading word `ERROR:` / `WARN ` / `level=error`
    let wlen = cur.iter().take(16).take_while(|&&c| c.is_ascii_alphabetic() || c == b'=').count();
    if wlen >= 3 {
        let word = &cur[..wlen];
        let s = if let Some(eq) = word.iter().position(|&c| c == b'=') {
            let k = &word[..eq];
            if k.eq_ignore_ascii_case(b"level")
                || k.eq_ignore_ascii_case(b"lvl")
                || k.eq_ignore_ascii_case(b"severity")
            {
                match_level_word(&word[eq + 1..])
            } else {
                Severity::Unknown
            }
        } else {
            match_level_word(word)
        };
        if s != Severity::Unknown
            && cur
                .get(wlen)
                .is_none_or(|&c| c.is_ascii_whitespace() || matches!(c, b':' | b']' | b'-'))
        {
            let mut rest = trim_ascii_start(&cur[wlen..]);
            if rest.starts_with(b":") || rest.starts_with(b"-") {
                rest = trim_ascii_start(&rest[1..]);
            }
            return (s, rest);
        }
    }

    // Case 3: Scan first 64 bytes for `level=warn` or `[ERROR]` after logger/thread tag
    let win = &cur[..cur.len().min(72)];
    for (idx, &b) in win.iter().enumerate() {
        if b == b'['
            && let Some(close) = win[idx + 1..].iter().position(|&c| c == b']')
        {
            let s = match_level_word(trim_ascii(&win[idx + 1..idx + 1 + close]));
            if s != Severity::Unknown {
                let after = trim_ascii_start(&cur[idx + 2 + close..]);
                let after = after.strip_prefix(b":").map_or(after, trim_ascii_start);
                return (s, if after.is_empty() { cur } else { after });
            }
        }
    }
    (Severity::Unknown, cur)
}

static F_PANICKED_AT: std::sync::LazyLock<memchr::memmem::Finder<'static>> =
    std::sync::LazyLock::new(|| memchr::memmem::Finder::new(b"panicked at"));
static F_SEGFAULT: std::sync::LazyLock<memchr::memmem::Finder<'static>> =
    std::sync::LazyLock::new(|| memchr::memmem::Finder::new(b"Segmentation fault"));
static F_OOM_KILLED: std::sync::LazyLock<memchr::memmem::Finder<'static>> =
    std::sync::LazyLock::new(|| memchr::memmem::Finder::new(b"Out of memory: Killed process"));
static F_HTTP_PANIC: std::sync::LazyLock<memchr::memmem::Finder<'static>> =
    std::sync::LazyLock::new(|| memchr::memmem::Finder::new(b"http: panic serving "));

fn infer_implicit_severity(cur: &[u8]) -> Severity {
    if cur.len() < 6 {
        return Severity::Unknown;
    }
    if (cur.starts_with(b"thread '") && F_PANICKED_AT.find(cur).is_some())
        || cur.starts_with(b"panic:")
        || cur.starts_with(b"fatal error:")
        || cur.starts_with(b"FATAL:")
        || (cur.len() >= 18 && F_SEGFAULT.find(cur).is_some())
        || (cur.len() >= 29 && F_OOM_KILLED.find(cur).is_some())
    {
        return Severity::Fatal;
    }
    if cur.starts_with(b"Traceback (most recent call last):")
        || cur.starts_with(b"Caused by:")
        || cur.starts_with(b"Error:")
        || cur.starts_with(b"Exception")
        || (cur.len() >= 20 && F_HTTP_PANIC.find(cur).is_some())
    {
        return Severity::Error;
    }
    Severity::Unknown
}

/// Zero-DOM, zero-allocation top-level JSONL event scanner for structured server & agent transcript logs.
/// Also handles 256 KiB-capped or crash-truncated JSONL lines (`!is_closed`) by salvaging complete prefix fields.
fn parse_jsonl_event<'a>(line: &'a [u8]) -> Option<ParsedLine<'a>> {
    use std::borrow::Cow;
    // A 256 KiB-clamped JSONL line (`>= 250 KiB`) may end right on an inner `}` of a truncated array;
    // never treat >= 250 KiB lines as strictly closed so prefix fields (`level`, `msg`) are always salvaged!
    let is_closed = line.len() >= 2 && line[line.len() - 1] == b'}' && line.len() < 250 * 1024;
    let mut i = 1usize; // past `{`
    let end = if is_closed { line.len() - 1 } else { line.len() };
    let mut ts_ms: Option<i64> = None;
    let mut sev = Severity::Unknown;
    let mut msg_val: Option<Cow<'a, [u8]>> = None;
    let mut err_val: Option<Cow<'a, [u8]>> = None;
    let mut stack_val: Option<String> = None;
    let mut event_type: Option<Cow<'a, [u8]>> = None;
    let mut field_count = 0usize;

    while i < end {
        while i < end && (line[i].is_ascii_whitespace() || line[i] == b',') {
            i += 1;
        }
        if i >= end || (!is_closed && line[i] == b'}' && i + 1 == end) {
            break;
        }
        if line[i] != b'"' {
            if is_closed {
                return None;
            }
            break;
        }
        let Some((key_cow, next_i)) = scan_json_bytes_cow(line, i) else {
            if is_closed {
                return None;
            }
            break;
        };
        i = next_i;
        while i < end && line[i].is_ascii_whitespace() {
            i += 1;
        }
        if line.get(i) != Some(&b':') {
            if is_closed {
                return None;
            }
            break;
        }
        i += 1;
        while i < end && line[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= end {
            if is_closed {
                return None;
            }
            break;
        }

        match key_cow.as_ref() {
            b"ts" | b"timestamp" | b"time" | b"@timestamp" | b"datetime" | b"created_at" => {
                let Some((val_raw, val_cow, after_val)) = scan_json_value_cow(line, i) else {
                    if is_closed {
                        return None;
                    }
                    break;
                };
                i = after_val;
                field_count += 1;
                let probe: &[u8] = val_cow.as_deref().unwrap_or(val_raw);
                if let Some((parsed, _)) = parse_leading_timestamp(probe) {
                    ts_ms = Some(parsed);
                } else if let Ok(num) = core::str::from_utf8(probe).unwrap_or("").parse::<f64>()
                    && num.is_finite()
                    && (946_684_800.0..=4.102_444_8e21).contains(&num)
                {
                    let ms_f = if num > 1e17 {
                        num / 1e6
                    } else if num > 1e14 {
                        num / 1e3
                    } else if num > 1e11 {
                        num
                    } else {
                        num * 1_000.0
                    };
                    if (946_684_800_000.0..=4_102_444_800_000.0).contains(&ms_f) {
                        ts_ms = Some(ms_f as i64);
                    }
                }
            }
            b"level" | b"lvl" | b"severity" | b"log.level" => {
                let Some((val_raw, val_cow, after_val)) = scan_json_value_cow(line, i) else {
                    if is_closed {
                        return None;
                    }
                    break;
                };
                i = after_val;
                field_count += 1;
                if let Some(ref b) = val_cow {
                    let m = match_level_word(b);
                    if m != Severity::Unknown {
                        sev = m;
                    } else if let Ok(n) = core::str::from_utf8(b).unwrap_or("").parse::<u16>() {
                        sev = pino_bunyan_level(n);
                    }
                } else if let Ok(n) = core::str::from_utf8(val_raw).unwrap_or("").parse::<u16>() {
                    sev = pino_bunyan_level(n);
                }
            }
            b"msg" | b"message" | b"log" => match scan_json_value_cow(line, i) {
                Some((val_raw, val_cow, after_val)) => {
                    i = after_val;
                    field_count += 1;
                    msg_val = Some(val_cow.unwrap_or(Cow::Borrowed(val_raw)));
                }
                None if !is_closed && line.get(i) == Some(&b'"') => {
                    let frag = &line[i + 1..(i + 1 + 4096).min(line.len())];
                    field_count += 1;
                    msg_val = Some(Cow::Owned(unescape_json_bytes(frag).into_bytes()));
                    break;
                }
                None => {
                    if is_closed {
                        return None;
                    }
                    break;
                }
            },
            b"error" | b"err" | b"exception" => {
                let Some((val_raw, val_cow, after_val)) = scan_json_value_cow(line, i) else {
                    if is_closed {
                        return None;
                    }
                    break;
                };
                i = after_val;
                field_count += 1;
                let c = val_cow.unwrap_or(Cow::Borrowed(val_raw));
                if c.as_ref() != b"null" && c.as_ref() != b"false" && !c.is_empty() {
                    if sev < Severity::Error {
                        sev = Severity::Error;
                    }
                    err_val = Some(c);
                }
            }
            b"stack" | b"stacktrace" | b"stack_trace" | b"traceback" => {
                let Some((_, val_cow, after_val)) = scan_json_value_cow(line, i) else {
                    if is_closed {
                        return None;
                    }
                    break;
                };
                i = after_val;
                field_count += 1;
                if let Some(c) = val_cow.filter(|b| !b.is_empty()) {
                    if sev < Severity::Error {
                        sev = Severity::Error;
                    }
                    stack_val = Some(String::from_utf8_lossy(&c).into_owned());
                }
            }
            b"event" | b"type" | b"role" if event_type.is_none() => {
                let Some((_, val_cow, after_val)) = scan_json_value_cow(line, i) else {
                    if is_closed {
                        return None;
                    }
                    break;
                };
                i = after_val;
                field_count += 1;
                event_type = val_cow;
            }
            _ => {
                // Fast-skip unknown fields (`"service"`, `"req_id"`, `"data"`, etc.) without allocating!
                let Some(after_val) = skip_json_value(line, i) else {
                    if is_closed {
                        return None;
                    }
                    break;
                };
                i = after_val;
                field_count += 1;
            }
        }
    }

    if field_count == 0 {
        return None;
    }
    if !is_closed
        && ts_ms.is_none()
        && sev == Severity::Unknown
        && msg_val.is_none()
        && err_val.is_none()
        && stack_val.is_none()
        && event_type.is_none()
    {
        return None;
    }

    // Zero-allocation fast path when `msg` is borrowed directly from `line` and `err_val` is absent!
    if let Some(Cow::Borrowed(m_slice)) = msg_val
        && err_val.is_none()
        && !m_slice.is_empty()
    {
        if sev == Severity::Unknown {
            sev = infer_implicit_severity(m_slice);
        }
        return Some(ParsedLine {
            ts_ms,
            severity: sev,
            body: m_slice,
            owned_body: None,
            json_stack: stack_val,
            is_jsonl: true,
        });
    }

    let mut synth = String::new();
    if let Some(m) = msg_val {
        synth.push_str(&String::from_utf8_lossy(&m));
        if let Some(e) = err_val {
            let es = String::from_utf8_lossy(&e);
            if !synth.contains(es.as_ref()) {
                let _ = write!(synth, " | error={es}");
            }
        }
    } else if let Some(e) = err_val {
        let es = String::from_utf8_lossy(&e);
        if let Some(ev) = event_type {
            let _ = write!(synth, "{}: {es}", String::from_utf8_lossy(&ev));
        } else {
            synth.push_str(&es);
        }
    } else if let Some(ev) = event_type {
        let _ = write!(synth, "event={}", String::from_utf8_lossy(&ev));
    }

    if sev == Severity::Unknown && !synth.is_empty() {
        sev = infer_implicit_severity(synth.as_bytes());
    }

    Some(ParsedLine {
        ts_ms,
        severity: sev,
        body: line,
        owned_body: (!synth.is_empty()).then_some(synth),
        json_stack: stack_val,
        is_jsonl: true,
    })
}

fn pino_bunyan_level(n: u16) -> Severity {
    match n {
        60.. => Severity::Fatal,
        50..=59 => Severity::Error,
        40..=49 => Severity::Warn,
        30..=39 => Severity::Info,
        _ => Severity::Debug,
    }
}

#[inline(always)]
fn find_quote_or_esc(s: &[u8]) -> Option<usize> {
    #[cfg(target_arch = "x86_64")]
    if s.len() >= 16 {
        unsafe {
            use core::arch::x86_64::*;
            let v = _mm_loadu_si128(s.as_ptr() as *const __m128i);
            let mq = _mm_cmpeq_epi8(v, _mm_set1_epi8(b'"' as i8));
            let me = _mm_cmpeq_epi8(v, _mm_set1_epi8(b'\\' as i8));
            let mask = _mm_movemask_epi8(_mm_or_si128(mq, me)) as u32;
            if mask != 0 {
                return Some(mask.trailing_zeros() as usize);
            }
        }
        return memchr::memchr2(b'"', b'\\', &s[16..]).map(|p| 16 + p);
    }
    for (idx, &b) in s.iter().take(16).enumerate() {
        if b == b'"' || b == b'\\' {
            return Some(idx);
        }
    }
    if s.len() > 16 { memchr::memchr2(b'"', b'\\', &s[16..]).map(|p| 16 + p) } else { None }
}

#[inline]
fn scan_json_bytes_cow(
    buf: &[u8],
    start_quote: usize,
) -> Option<(std::borrow::Cow<'_, [u8]>, usize)> {
    let mut i = start_quote + 1;
    let mut has_esc = false;
    while i < buf.len() {
        let rel = find_quote_or_esc(&buf[i..])?;
        let pos = i + rel;
        if buf[pos] == b'"' {
            let body = &buf[start_quote + 1..pos];
            if !has_esc {
                let capped = &body[..body.len().min(32_768)];
                return Some((std::borrow::Cow::Borrowed(capped), pos + 1));
            }
            let capped = &body[..body.len().min(196_608)];
            return Some((
                std::borrow::Cow::Owned(unescape_json_bytes(capped).into_bytes()),
                pos + 1,
            ));
        }
        has_esc = true;
        i = pos + 2;
    }
    None
}

#[inline]
fn skip_json_value(buf: &[u8], start: usize) -> Option<usize> {
    match buf[start] {
        b'"' => {
            let mut i = start + 1;
            while i < buf.len() {
                let rel = find_quote_or_esc(&buf[i..])?;
                let pos = i + rel;
                if buf[pos] == b'"' {
                    return Some(pos + 1);
                }
                i = pos + 2;
            }
            None
        }
        b'{' | b'[' => {
            let (_, _, end) = scan_json_value_cow(buf, start)?;
            Some(end)
        }
        _ => {
            let mut i = start;
            while i < buf.len()
                && !matches!(buf[i], b',' | b'}' | b']')
                && !buf[i].is_ascii_whitespace()
            {
                i += 1;
            }
            (i > start).then_some(i)
        }
    }
}

fn unescape_json_bytes(raw: &[u8]) -> String {
    const MAX_OUT: usize = 32_768;
    let mut out = String::with_capacity(raw.len().min(4096));
    let mut i = 0usize;
    let limit = raw.len().min(196_608);
    while i < limit && out.len() < MAX_OUT {
        if raw[i] == b'\\' {
            if i + 1 >= limit {
                break;
            }
            i += 1;
            let push_ch = |out: &mut String, ch: char| -> bool {
                if out.len() + ch.len_utf8() > MAX_OUT {
                    return false;
                }
                out.push(ch);
                true
            };
            match raw[i] {
                b'n' => {
                    if !push_ch(&mut out, '\n') {
                        break;
                    }
                }
                b'r' => {
                    if !push_ch(&mut out, '\r') {
                        break;
                    }
                }
                b't' => {
                    if !push_ch(&mut out, '\t') {
                        break;
                    }
                }
                b'"' => {
                    if !push_ch(&mut out, '"') {
                        break;
                    }
                }
                b'\\' => {
                    if !push_ch(&mut out, '\\') {
                        break;
                    }
                }
                b'/' => {
                    if !push_ch(&mut out, '/') {
                        break;
                    }
                }
                b'u' if i + 4 < limit => {
                    if let Ok(hex) = core::str::from_utf8(&raw[i + 1..i + 5])
                        && let Ok(code) = u32::from_str_radix(hex, 16)
                    {
                        if !push_ch(&mut out, char::from_u32(code).unwrap_or('\u{FFFD}')) {
                            break;
                        }
                        i += 5;
                        continue;
                    }
                    if out.len() + 2 > MAX_OUT {
                        break;
                    }
                    out.push_str("\\u");
                }
                other => {
                    if !push_ch(&mut out, other as char) {
                        break;
                    }
                }
            }
            i += 1;
        } else {
            let rem_out = MAX_OUT.saturating_sub(out.len());
            if rem_out == 0 {
                break;
            }
            let next_esc = memchr::memchr(b'\\', &raw[i..limit]).map_or(limit, |p| i + p);
            let span = &raw[i..next_esc];
            if span.len() <= rem_out {
                out.push_str(&String::from_utf8_lossy(span));
                i = next_esc;
            } else {
                let trunc = crate::multiline::truncate_utf8_bytes(span, rem_out);
                out.push_str(&String::from_utf8_lossy(trunc));
                break;
            }
        }
    }
    out
}

type JsonValueScan<'a> = (&'a [u8], Option<std::borrow::Cow<'a, [u8]>>, usize);

fn scan_json_value_cow(buf: &[u8], start: usize) -> Option<JsonValueScan<'_>> {
    match buf[start] {
        b'"' => {
            let (c, end) = scan_json_bytes_cow(buf, start)?;
            Some((&buf[start + 1..end - 1], Some(c), end))
        }
        b'{' | b'[' => {
            let open = buf[start];
            let close = if open == b'{' { b'}' } else { b']' };
            let mut depth = 1usize;
            let mut i = start + 1;
            while i < buf.len() && depth > 0 {
                match buf[i] {
                    b'"' => {
                        i += 1;
                        while i < buf.len() {
                            let Some(rel) = memchr::memchr2(b'"', b'\\', &buf[i..]) else {
                                i = buf.len();
                                break;
                            };
                            let pos = i + rel;
                            if buf[pos] == b'"' {
                                i = pos + 1;
                                break;
                            }
                            i = pos + 2;
                        }
                    }
                    c if c == open => {
                        depth += 1;
                        i += 1;
                    }
                    c if c == close => {
                        depth -= 1;
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            if depth == 0 && i <= buf.len() { Some((&buf[start..i], None, i)) } else { None }
        }
        _ => {
            let mut i = start;
            while i < buf.len()
                && !matches!(buf[i], b',' | b'}' | b']')
                && !buf[i].is_ascii_whitespace()
            {
                i += 1;
            }
            if i > start && i <= buf.len() { Some((&buf[start..i], None, i)) } else { None }
        }
    }
}
