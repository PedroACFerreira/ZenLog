//! Runtime-dispatched `AVX-512` / `AVX2` / `ARM64 NEON` / SWAR structural scanners,
//! timestamp & severity extractors, and zero-DOM JSONL log field extractors.

use std::{borrow::Cow, cell::Cell, fmt::Write as _, sync::LazyLock};

use memchr::memmem::Finder;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Severity {
    #[default]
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
            Self::Info | Self::Unknown => "INFO",
            Self::Debug => "DEBUG",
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChunkFastFlags {
    pub pure_ascii: bool,
    pub has_ansi: bool,
}

/// Seam-exact chunk hazard & UTF-8 validator returning `(ChunkHazards, (trailing_utf8, len))`.
pub fn scan_chunk_hazards_with_seam(
    buf: &[u8],
    base_off: u64,
    prev_tail: &[u8],
    allow_split: bool,
    prev_cr: bool,
) -> (ChunkHazards, ([u8; 3], usize)) {
    let (h, tail, _) =
        scan_chunk_hazards_with_seam_flags(buf, base_off, prev_tail, allow_split, prev_cr);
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
            let (total_s, look_s) = (p_len + cont_n, p_len + look);
            match core::str::from_utf8(&stitched[..total_s]) {
                Ok(_) => start_in_buf = cont_n,
                Err(e) if e.valid_up_to() >= p_len => start_in_buf = e.valid_up_to() - p_len,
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
                    let step =
                        core::str::from_utf8(&stitched[..look_s]).err().map_or(total_s, |e2| {
                            (e2.valid_up_to() + e2.error_len().unwrap_or(total_s)).max(1)
                        });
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
        let Err(e) = core::str::from_utf8(rest) else { return &[] };
        let valid = e.valid_up_to();
        rest = &rest[valid..];
        cur_off += valid as u64;
        match e.error_len() {
            None if allow_trailing_split => return rest,
            None => {
                out.first_invalid_utf8_off.get_or_insert(cur_off);
                out.invalid_utf8_count += 1;
                return &[];
            }
            Some(bad_len) => {
                out.first_invalid_utf8_off.get_or_insert(cur_off);
                out.invalid_utf8_count += 1;
                rest = &rest[bad_len..];
                cur_off += bad_len as u64;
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
    return unsafe { scan_neon(buf, base_offset) };
    #[cfg(not(target_arch = "aarch64"))]
    scan_scalar(buf, base_offset)
}

#[inline(always)]
fn scan_tail_bytes(
    slice: &[u8],
    abs_base: u64,
    mut h: ChunkHazards,
    mut has_non_ascii: bool,
    mut has_ansi: bool,
    mut prev_cr: bool,
) -> (ChunkHazards, ChunkFastFlags) {
    for (i, &b) in slice.iter().enumerate() {
        if b == b'\n' {
            h.lf_count += 1;
            h.crlf_count += u64::from(prev_cr);
        } else if b == 0 {
            h.nul_count += 1;
            h.first_nul_off.get_or_insert(abs_base + i as u64);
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
#[inline(always)]
fn accum_mask_hazards(
    h: &mut ChunkHazards,
    abs_off: u64,
    lf_m: u64,
    cr_m: u64,
    nul_m: u64,
    prev_cr_bit: &mut u64,
    top_shift: u32,
) {
    h.lf_count += u64::from(lf_m.count_ones());
    h.crlf_count += u64::from((lf_m & ((cr_m << 1) | *prev_cr_bit)).count_ones());
    *prev_cr_bit = (cr_m >> top_shift) & 1;
    if nul_m != 0 {
        h.nul_count += u64::from(nul_m.count_ones());
        h.first_nul_off.get_or_insert(abs_off + u64::from(nul_m.trailing_zeros()));
    }
}

pub fn scan_scalar(buf: &[u8], base_offset: u64) -> (ChunkHazards, ChunkFastFlags) {
    scan_tail_bytes(buf, base_offset, ChunkHazards::default(), false, false, false)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn scan_avx2(buf: &[u8], base_offset: u64) -> (ChunkHazards, ChunkFastFlags) {
    use core::arch::x86_64::*;
    let mut h = ChunkHazards::default();
    let (mut non_ascii, mut ansi_m, mut prev_cr, mut off) = (0i32, 0u32, 0u64, 0usize);
    let (v_lf, v_cr, v_esc, v_z) = (
        _mm256_set1_epi8(b'\n' as i8),
        _mm256_set1_epi8(b'\r' as i8),
        _mm256_set1_epi8(0x1b),
        _mm256_setzero_si256(),
    );
    while off + 32 <= buf.len() {
        let v = unsafe { _mm256_loadu_si256(buf.as_ptr().add(off) as *const __m256i) };
        let lf_m = u64::from(_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_lf)) as u32);
        let cr_m = u64::from(_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_cr)) as u32);
        let nul_m = u64::from(_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_z)) as u32);
        ansi_m |= _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_esc)) as u32;
        non_ascii |= _mm256_movemask_epi8(v);
        accum_mask_hazards(&mut h, base_offset + off as u64, lf_m, cr_m, nul_m, &mut prev_cr, 31);
        off += 32;
    }
    scan_tail_bytes(
        &buf[off..],
        base_offset + off as u64,
        h,
        non_ascii != 0,
        ansi_m != 0,
        prev_cr != 0,
    )
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw")]
unsafe fn scan_avx512(buf: &[u8], base_offset: u64) -> (ChunkHazards, ChunkFastFlags) {
    use core::arch::x86_64::*;
    let mut h = ChunkHazards::default();
    let (mut non_ascii, mut ansi_m, mut prev_cr, mut off) = (0u64, 0u64, 0u64, 0usize);
    let (v_lf, v_cr, v_esc, v_z) = (
        _mm512_set1_epi8(b'\n' as i8),
        _mm512_set1_epi8(b'\r' as i8),
        _mm512_set1_epi8(0x1b),
        _mm512_setzero_si512(),
    );
    while off + 64 <= buf.len() {
        let v = unsafe { _mm512_loadu_si512(buf.as_ptr().add(off) as *const _) };
        let lf_m = _mm512_cmpeq_epi8_mask(v, v_lf);
        let (cr_m, nul_m) = (_mm512_cmpeq_epi8_mask(v, v_cr), _mm512_cmpeq_epi8_mask(v, v_z));
        ansi_m |= _mm512_cmpeq_epi8_mask(v, v_esc);
        non_ascii |= _mm512_movepi8_mask(v);
        accum_mask_hazards(&mut h, base_offset + off as u64, lf_m, cr_m, nul_m, &mut prev_cr, 63);
        off += 64;
    }
    scan_tail_bytes(
        &buf[off..],
        base_offset + off as u64,
        h,
        non_ascii != 0,
        ansi_m != 0,
        prev_cr != 0,
    )
}

#[cfg(target_arch = "aarch64")]
unsafe fn scan_neon(buf: &[u8], base_offset: u64) -> (ChunkHazards, ChunkFastFlags) {
    use core::arch::aarch64::*;
    let mut h = ChunkHazards::default();
    let (mut non_ascii, mut ansi, mut prev_cr, mut off) = (false, false, false, 0usize);
    let (v_lf, v_esc, v_zero) = unsafe { (vdupq_n_u8(b'\n'), vdupq_n_u8(0x1b), vdupq_n_u8(0)) };
    while off + 16 <= buf.len() {
        let v = unsafe { vld1q_u8(buf.as_ptr().add(off)) };
        non_ascii |= unsafe { vmaxvq_u8(v) } >= 0x80;
        ansi |= unsafe { vmaxvq_u8(vceqq_u8(v, v_esc)) } != 0;
        if unsafe { vmaxvq_u8(vceqq_u8(v, v_lf)) } == 0
            && unsafe { vmaxvq_u8(vceqq_u8(v, v_zero)) } == 0
        {
            prev_cr = buf[off + 15] == b'\r';
            off += 16;
            continue;
        }
        for i in 0..16 {
            let b = buf[off + i];
            if b == b'\n' {
                h.lf_count += 1;
                h.crlf_count += u64::from(prev_cr);
            } else if b == 0 {
                h.nul_count += 1;
                h.first_nul_off.get_or_insert(base_offset + (off + i) as u64);
            }
            prev_cr = b == b'\r';
        }
        off += 16;
    }
    scan_tail_bytes(&buf[off..], base_offset + off as u64, h, non_ascii, ansi, prev_cr)
}

/// Strips ANSI CSI/OSC escape sequences only when `0x1b` is present; borrows `line` otherwise.
#[inline(always)]
pub fn strip_ansi<'a>(line: &'a [u8], scratch: &'a mut Vec<u8>) -> &'a [u8] {
    if memchr::memchr(0x1b, line).is_none() { line } else { strip_ansi_slow(line, scratch) }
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
        scratch.extend_from_slice(&line[i..i + rel_esc]);
        i += rel_esc + 1;
        if line.get(i) == Some(&b'[') {
            i += 1;
            while i < line.len() && !(0x40..=0x7e).contains(&line[i]) {
                i += 1;
            }
            i += usize::from(i < line.len());
        } else if line.get(i) == Some(&b']') {
            i += 1;
            while i < line.len() && line[i] != 0x07 {
                if line[i] == 0x1b && line.get(i + 1) == Some(&b'\\') {
                    i += 2;
                    break;
                }
                i += 1;
            }
            i += usize::from(line.get(i) == Some(&0x07));
        }
    }
    scratch.as_slice()
}

#[derive(Clone, Debug, Default)]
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
        self.owned_body.as_deref().map_or(self.body, str::as_bytes)
    }
}

/// Parses timestamp, severity, and semantic message body from plain-text, syslog, logfmt, or JSONL.
pub fn parse_line<'a>(clean_line: &'a [u8]) -> ParsedLine<'a> {
    let trimmed = clean_line.trim_ascii();
    if trimmed.len() >= 2
        && trimmed[0] == b'{'
        && (trimmed[trimmed.len() - 1] == b'}' || trimmed.starts_with(b"{\""))
        && let Some(j) = parse_jsonl_event(trimmed)
    {
        return j;
    }

    let (mut cur, mut ts_ms, mut sev) = (trimmed, None, Severity::Unknown);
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
        cur = cur[2 + end..].trim_ascii_start();
    }

    let bracket_ts = cur.starts_with(b"[") && cur.get(1).is_some_and(u8::is_ascii_digit);
    if let Some((parsed_ts, consumed)) =
        parse_leading_timestamp(if bracket_ts { &cur[1..] } else { cur })
    {
        ts_ms = Some(parsed_ts);
        let mut adv = consumed + usize::from(bracket_ts);
        adv += usize::from(bracket_ts && cur.get(adv) == Some(&b']'));
        cur = cur[adv..].trim_ascii_start();
    } else if let Some((parsed_ts, consumed)) = parse_bsd_syslog_timestamp(cur) {
        ts_ms = Some(parsed_ts);
        cur = cur[consumed..].trim_ascii_start();
        if let Some(sp) = cur.iter().position(u8::is_ascii_whitespace) {
            let after_host = cur[sp..].trim_ascii_start();
            if let Some(colon) =
                after_host[..after_host.len().min(48)].iter().position(|&b| b == b':')
                && !after_host[..colon].iter().any(u8::is_ascii_whitespace)
            {
                cur = after_host[colon + 1..].trim_ascii_start();
            }
        }
    }

    let (detected_sev, after_sev) = extract_plain_severity(cur);
    if detected_sev != Severity::Unknown {
        (sev, cur) = (detected_sev, after_sev);
    } else if sev == Severity::Unknown {
        sev = infer_implicit_severity(cur);
    }

    ParsedLine {
        ts_ms,
        severity: sev,
        body: if cur.is_empty() { trimmed } else { cur },
        ..Default::default()
    }
}

#[inline]
fn two_digits(b: &[u8], off: usize) -> Option<u32> {
    let (d0, d1) = (b.get(off)?.wrapping_sub(b'0'), b.get(off + 1)?.wrapping_sub(b'0'));
    (d0 <= 9 && d1 <= 9).then(|| u32::from(d0) * 10 + u32::from(d1))
}

#[inline]
fn four_digits(b: &[u8], off: usize) -> Option<i32> {
    Some((two_digits(b, off)? * 100 + two_digits(b, off + 2)?) as i32)
}

/// Howard Hinnant `days_from_civil`, with a zero-division table fast path for `2000..=2099`.
#[inline]
pub fn days_from_civil(y: i32, m: u32, d: u32) -> Option<i64> {
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    if (2000..=2099).contains(&y) {
        const MOFF: [i64; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
        let (dy, leap) = (i64::from(y - 2000), i64::from(((y - 2000) & 3) == 0 && m > 2));
        return Some(
            10_957 + dy * 365 + ((dy + 3) >> 2) + MOFF[(m - 1) as usize] + leap + i64::from(d - 1),
        );
    }
    let y = i64::from(y) - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + (153 * mp + 2) / 5 + u64::from(d) - 1;
    Some(era * 146097 + (doe as i64) - 719468)
}

fn civil_from_days(days: i64) -> (i64, u64, u64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    ((yoe as i64) + era * 400 + i64::from(m <= 2), m, doy - (153 * mp + 2) / 5 + 1)
}

pub fn format_ts_ms_utc(ts_ms: i64) -> String {
    let (secs, millis) = (ts_ms.div_euclid(1_000), ts_ms.rem_euclid(1_000));
    let ((year, m, d), sod) = (civil_from_days(secs.div_euclid(86_400)), secs.rem_euclid(86_400));
    let (hh, mm, ss) = (sod / 3600, (sod % 3600) / 60, sod % 60);
    format!("{year:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{millis:03}Z")
}

#[inline(always)]
fn parse_frac_digits_ms(b: &[u8], pos: &mut usize) -> i64 {
    let (mut ms, mut scale, mut k) = (0i64, 100i64, *pos);
    while k < b.len() && b[k].is_ascii_digit() {
        if scale > 0 {
            ms += i64::from(b[k] - b'0') * scale;
            scale /= 10;
        }
        k += 1;
    }
    *pos = k;
    ms
}

#[inline(always)]
fn hms_ms(h: u32, m: u32, s: u32) -> Option<i64> {
    (h <= 23 && m <= 59 && s <= 60)
        .then(|| i64::from(h) * 3_600_000 + i64::from(m) * 60_000 + i64::from(s) * 1_000)
}

/// Parses ISO-8601 / RFC-3339 (`2026-12-29T19:36:04.123Z`), Go stdlib (`2026/12/29 19:36:04`), or epoch prefix.
#[inline]
pub fn parse_leading_timestamp(b: &[u8]) -> Option<(i64, usize)> {
    if b.len() >= 19
        && matches!(b[4], b'-' | b'/')
        && b[4] == b[7]
        && matches!(b[10], b'T' | b't' | b' ' | b'_')
        && (b[13], b[16]) == (b':', b':')
        && let (Some(year), Some(month), Some(day), Some(tod)) = (
            four_digits(b, 0),
            two_digits(b, 5),
            two_digits(b, 8),
            two_digits(b, 11)
                .zip(two_digits(b, 14))
                .zip(two_digits(b, 17))
                .and_then(|((h, m), s)| hms_ms(h, m, s)),
        )
    {
        let mut ts_ms = cached_days_from_civil(year, month, day)? * 86_400_000 + tod;
        let mut pos = 19usize;
        if pos < b.len() && matches!(b[pos], b'.' | b',') {
            pos += 1;
            ts_ms += parse_frac_digits_ms(b, &mut pos);
        }
        if pos < b.len() {
            if matches!(b[pos], b'Z' | b'z') {
                pos += 1;
            } else if matches!(b[pos], b'+' | b'-') && pos + 5 <= b.len() {
                let sign = if b[pos] == b'+' { -1i64 } else { 1i64 };
                if let Some(oh) = two_digits(b, pos + 1) {
                    let (om_opt, ctz) = if b.get(pos + 3) == Some(&b':') && pos + 6 <= b.len() {
                        (two_digits(b, pos + 4), 6)
                    } else {
                        (two_digits(b, pos + 3), 5)
                    };
                    if let Some(om) = om_opt {
                        ts_ms += sign * (i64::from(oh) * 3_600_000 + i64::from(om) * 60_000);
                        pos += ctz;
                    }
                }
            }
        }
        return Some((ts_ms, pos));
    }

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
            ms += parse_frac_digits_ms(b, &mut pos);
        }
        if (946_684_800_000..=4_102_444_800_000).contains(&ms) {
            return Some((ms, pos));
        }
    }
    None
}

thread_local! {
    static LAST_YMD: Cell<u64> = const { Cell::new(0) };
}

#[inline(always)]
fn cached_days_from_civil(year: i32, month: u32, day: u32) -> Option<i64> {
    if (2000..=2099).contains(&year) {
        return days_from_civil(year, month, day);
    }
    if (1970..=9999).contains(&year) && (1..=12).contains(&month) && (1..=31).contains(&day) {
        let key = ((year as u32) << 9) | (month << 5) | day;
        if let Some(hit) = LAST_YMD.with(|c| {
            let v = c.get();
            ((v >> 32) as u32 == key && v != 0).then_some(i64::from(v as u32 as i32))
        }) {
            return Some(hit);
        }
        let d = days_from_civil(year, month, day)?;
        if let Ok(d32) = i32::try_from(d) {
            LAST_YMD.with(|c| c.set((u64::from(key) << 32) | u64::from(d32 as u32)));
        }
        return Some(d);
    }
    days_from_civil(year, month, day)
}

fn parse_bsd_syslog_timestamp(b: &[u8]) -> Option<(i64, usize)> {
    if b.len() < 15
        || b[3] != b' '
        || b[6] != b' '
        || b[9] != b':'
        || b[12] != b':'
        || !b[5].is_ascii_digit()
    {
        return None;
    }
    let month = [
        b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
        b"Dec",
    ]
    .iter()
    .position(|m| &b[0..3] == *m)? as u32
        + 1;
    let d0 = if b[4] == b' ' {
        0
    } else if b[4].is_ascii_digit() {
        u32::from(b[4] - b'0')
    } else {
        return None;
    };
    let tod = hms_ms(two_digits(b, 7)?, two_digits(b, 10)?, two_digits(b, 13)?)?;
    let days = days_from_civil(current_utc_year(), month, d0 * 10 + u32::from(b[5] - b'0'))?;
    Some((days * 86_400_000 + tod, 15))
}

fn current_utc_year() -> i32 {
    static CUR_YEAR: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
    *CUR_YEAR.get_or_init(|| {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(1_798_588_800, |d| d.as_secs() as i64);
        civil_from_days(secs.div_euclid(86_400)).0 as i32
    })
}

/// Parses user CLI `--since` / `--until` strings (`5m`, `2h`, `7d`, `30s`, ISO-8601, or epoch).
pub fn parse_time_spec_ms(spec: &str, ref_max_ms: i64) -> Option<i64> {
    let s = spec.trim();
    if s.is_empty() {
        return None;
    }
    let num_end = s.bytes().take_while(|b| b.is_ascii_digit() || *b == b'.').count();
    if num_end > 0 && num_end < s.len() {
        let mult = match s[num_end..].trim() {
            "ms" => Some(1.0),
            "s" | "sec" | "secs" => Some(1_000.0),
            "m" | "min" | "mins" => Some(60_000.0),
            "h" | "hr" | "hrs" => Some(3_600_000.0),
            "d" | "day" | "days" => Some(86_400_000.0),
            "w" => Some(604_800_000.0),
            _ => None,
        };
        if let (Some(m), Ok(v)) = (mult, s[..num_end].parse::<f64>()) {
            return Some(ref_max_ms.saturating_sub((v * m) as i64));
        }
    }
    if let Some((ts, _)) = parse_leading_timestamp(s.as_bytes()).filter(|&(_, c)| c == s.len()) {
        return Some(ts);
    }
    let sb = s.as_bytes();
    if sb.len() == 10 && sb[4] == b'-' && sb[7] == b'-' {
        return Some(
            days_from_civil(four_digits(sb, 0)?, two_digits(sb, 5)?, two_digits(sb, 8)?)?
                * 86_400_000,
        );
    }
    if sb.len() >= 8 && sb[2] == b':' && sb[5] == b':' {
        let tod = hms_ms(two_digits(sb, 0)?, two_digits(sb, 3)?, two_digits(sb, 6)?)?;
        return Some(ref_max_ms.div_euclid(86_400_000) * 86_400_000 + tod);
    }
    None
}

fn match_level_word(tok: &[u8]) -> Severity {
    let n = tok.len();
    if !(3..=9).contains(&n) {
        return Severity::Unknown;
    }
    let mut up = [0u8; 12];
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

fn strip_sep(rest: &[u8]) -> &[u8] {
    let rest = rest.trim_ascii_start();
    if matches!(rest.first(), Some(b':' | b'-')) { rest[1..].trim_ascii_start() } else { rest }
}

fn extract_plain_severity(cur: &[u8]) -> (Severity, &[u8]) {
    if cur.is_empty() {
        return (Severity::Unknown, cur);
    }
    if matches!(cur[0], b'[' | b'(')
        && let Some(close) =
            cur[1..cur.len().min(14)].iter().position(|&c| matches!(c, b']' | b')'))
    {
        let s = match_level_word(cur[1..1 + close].trim_ascii());
        if s != Severity::Unknown {
            return (s, strip_sep(&cur[2 + close..]));
        }
    }
    let wlen = cur.iter().take(16).take_while(|&&c| c.is_ascii_alphabetic() || c == b'=').count();
    if wlen >= 3 {
        let word = &cur[..wlen];
        let s = if let Some(eq) = word.iter().position(|&c| c == b'=') {
            let k = &word[..eq];
            if [b"level".as_slice(), b"lvl", b"severity"].iter().any(|p| k.eq_ignore_ascii_case(p))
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
            return (s, strip_sep(&cur[wlen..]));
        }
    }
    let win = &cur[..cur.len().min(72)];
    for (idx, &b) in win.iter().enumerate() {
        if b == b'['
            && let Some(close) = win[idx + 1..].iter().position(|&c| c == b']')
        {
            let s = match_level_word(win[idx + 1..idx + 1 + close].trim_ascii());
            if s != Severity::Unknown {
                let after = cur[idx + 2 + close..].trim_ascii_start();
                let after = after.strip_prefix(b":").map_or(after, <[u8]>::trim_ascii_start);
                return (s, if after.is_empty() { cur } else { after });
            }
        }
    }
    (Severity::Unknown, cur)
}

static F_PANICKED_AT: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(b"panicked at"));
static F_SEGFAULT: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(b"Segmentation fault"));
static F_OOM_KILLED: LazyLock<Finder<'static>> =
    LazyLock::new(|| Finder::new(b"Out of memory: Killed process"));
static F_HTTP_PANIC: LazyLock<Finder<'static>> =
    LazyLock::new(|| Finder::new(b"http: panic serving "));

fn infer_implicit_severity(cur: &[u8]) -> Severity {
    if cur.len() < 6 {
        return Severity::Unknown;
    }
    if (cur.starts_with(b"thread '") && F_PANICKED_AT.find(cur).is_some())
        || [b"panic:".as_slice(), b"fatal error:", b"FATAL:"].iter().any(|p| cur.starts_with(p))
        || (cur.len() >= 18 && F_SEGFAULT.find(cur).is_some())
        || (cur.len() >= 29 && F_OOM_KILLED.find(cur).is_some())
    {
        return Severity::Fatal;
    }
    if [b"Traceback (most recent call last):".as_slice(), b"Caused by:", b"Error:", b"Exception"]
        .iter()
        .any(|p| cur.starts_with(p))
        || (cur.len() >= 20 && F_HTTP_PANIC.find(cur).is_some())
    {
        return Severity::Error;
    }
    Severity::Unknown
}

/// Zero-DOM, zero-allocation top-level JSONL event scanner for structured server & agent transcript logs.
fn parse_jsonl_event<'a>(line: &'a [u8]) -> Option<ParsedLine<'a>> {
    let is_closed = line.len() >= 2 && line[line.len() - 1] == b'}' && line.len() < 250 * 1024;
    let (mut i, end) = (1usize, if is_closed { line.len() - 1 } else { line.len() });
    let (mut ts_ms, mut sev, mut field_count) = (None, Severity::Unknown, 0usize);
    let mut msg_val: Option<Cow<'a, [u8]>> = None;
    let mut err_val: Option<Cow<'a, [u8]>> = None;
    let mut event_type: Option<Cow<'a, [u8]>> = None;
    let mut stack_val: Option<String> = None;

    macro_rules! fail_or_break {
        () => {
            if is_closed {
                return None;
            } else {
                break;
            }
        };
    }
    macro_rules! take_val {
        () => {{
            let Some((vr, vc, after)) = scan_json_value_cow(line, i) else { fail_or_break!() };
            i = after;
            field_count += 1;
            (vr, vc)
        }};
    }

    while i < end {
        while i < end && (line[i].is_ascii_whitespace() || line[i] == b',') {
            i += 1;
        }
        if i >= end || (!is_closed && line[i] == b'}' && i + 1 == end) {
            break;
        }
        if line[i] != b'"' {
            fail_or_break!();
        }
        let Some((key_cow, next_i)) = scan_json_bytes_cow(line, i) else { fail_or_break!() };
        i = next_i;
        while i < end && line[i].is_ascii_whitespace() {
            i += 1;
        }
        if line.get(i) != Some(&b':') {
            fail_or_break!();
        }
        i += 1;
        while i < end && line[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= end {
            fail_or_break!();
        }
        match key_cow.as_ref() {
            b"ts" | b"timestamp" | b"time" | b"@timestamp" | b"datetime" => {
                let (val_raw, val_cow) = take_val!();
                let b = val_cow.as_deref().unwrap_or(val_raw);
                if let Some((t, _)) = parse_leading_timestamp(b) {
                    ts_ms = Some(t);
                } else if let Ok(num) = core::str::from_utf8(b).unwrap_or("").parse::<f64>() {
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
                let (val_raw, val_cow) = take_val!();
                let b = val_cow.as_deref().unwrap_or(val_raw);
                let m = if val_cow.is_some() { match_level_word(b) } else { Severity::Unknown };
                if m != Severity::Unknown {
                    sev = m;
                } else if let Ok(n) = core::str::from_utf8(b).unwrap_or("").parse::<u16>() {
                    sev = pino_bunyan_level(n);
                }
            }
            b"msg" | b"message" | b"log" => match scan_json_value_cow(line, i) {
                Some((val_raw, val_cow, after_val)) => {
                    (i, field_count) = (after_val, field_count + 1);
                    msg_val = Some(val_cow.unwrap_or(Cow::Borrowed(val_raw)));
                }
                None if !is_closed && line.get(i) == Some(&b'"') => {
                    field_count += 1;
                    msg_val = Some(Cow::Owned(
                        unescape_json_bytes(&line[i + 1..(i + 1 + 4096).min(line.len())])
                            .into_bytes(),
                    ));
                    break;
                }
                None => fail_or_break!(),
            },
            b"error" | b"err" | b"exception" => {
                let (val_raw, val_cow) = take_val!();
                let c = val_cow.unwrap_or(Cow::Borrowed(val_raw));
                if c.as_ref() != b"null" && c.as_ref() != b"false" && !c.is_empty() {
                    sev = sev.max(Severity::Error);
                    err_val = Some(c);
                }
            }
            b"stack" | b"stacktrace" | b"stack_trace" | b"traceback" => {
                let (_, val_cow) = take_val!();
                if let Some(c) = val_cow.filter(|b| !b.is_empty()) {
                    sev = sev.max(Severity::Error);
                    stack_val = Some(String::from_utf8_lossy(&c).into_owned());
                }
            }
            b"event" | b"type" | b"role" if event_type.is_none() => event_type = take_val!().1,
            _ => {
                let Some(after_val) = skip_json_value(line, i) else { fail_or_break!() };
                (i, field_count) = (after_val, field_count + 1);
            }
        }
    }

    if field_count == 0
        || (!is_closed
            && ts_ms.is_none()
            && sev == Severity::Unknown
            && msg_val.is_none()
            && err_val.is_none()
            && stack_val.is_none()
            && event_type.is_none())
    {
        return None;
    }

    if err_val.is_none()
        && let Some(Cow::Borrowed(b_slice)) = msg_val.as_ref().or(event_type.as_ref())
        && !b_slice.is_empty()
    {
        if sev == Severity::Unknown {
            sev = infer_implicit_severity(b_slice);
        }
        return Some(ParsedLine {
            ts_ms,
            severity: sev,
            body: b_slice,
            owned_body: None,
            json_stack: stack_val,
            is_jsonl: true,
        });
    }

    fn lossy(b: &[u8]) -> Cow<'_, str> {
        String::from_utf8_lossy(b)
    }
    let mut synth = match (msg_val, err_val, event_type) {
        (Some(m), err_opt, _) => {
            let mut s = lossy(&m).into_owned();
            if let Some(e) =
                err_opt.map(|e| lossy(&e).into_owned()).filter(|es| !s.contains(es.as_str()))
            {
                let _ = write!(s, " | error={e}");
            }
            s
        }
        (None, Some(e), Some(ev)) => format!("{}: {}", lossy(&ev), lossy(&e)),
        (None, Some(e), None) | (None, None, Some(e)) => lossy(&e).into_owned(),
        (None, None, None) => String::new(),
    };
    if sev == Severity::Unknown && !synth.is_empty() {
        sev = infer_implicit_severity(synth.as_bytes());
    }
    let owned_body = (!synth.is_empty()).then(|| core::mem::take(&mut synth));
    Some(ParsedLine {
        ts_ms,
        severity: sev,
        body: line,
        owned_body,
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
    memchr::memchr2(b'"', b'\\', s)
}

#[inline]
fn skip_json_str(buf: &[u8], start_quote: usize) -> Option<(usize, bool)> {
    let (mut i, mut has_esc) = (start_quote + 1, false);
    while i < buf.len() {
        let pos = i + find_quote_or_esc(&buf[i..])?;
        if buf[pos] == b'"' {
            return Some((pos + 1, has_esc));
        }
        (has_esc, i) = (true, pos + 2);
    }
    None
}

#[inline]
fn scan_json_bytes_cow(buf: &[u8], start_quote: usize) -> Option<(Cow<'_, [u8]>, usize)> {
    let (end, has_esc) = skip_json_str(buf, start_quote)?;
    let body = &buf[start_quote + 1..end - 1];
    Some(if !has_esc {
        (Cow::Borrowed(&body[..body.len().min(32_768)]), end)
    } else {
        (Cow::Owned(unescape_json_bytes(&body[..body.len().min(196_608)]).into_bytes()), end)
    })
}

#[inline]
fn skip_json_prim(buf: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    while i < buf.len() && !matches!(buf[i], b',' | b'}' | b']') && !buf[i].is_ascii_whitespace() {
        i += 1;
    }
    (i > start).then_some(i)
}

#[inline]
fn skip_json_value(buf: &[u8], start: usize) -> Option<usize> {
    match buf[start] {
        b'"' => skip_json_str(buf, start).map(|(end, _)| end),
        b'{' | b'[' => scan_json_value_cow(buf, start).map(|(_, _, end)| end),
        _ => skip_json_prim(buf, start),
    }
}

fn parse_hex4(b: &[u8]) -> Option<u32> {
    (b.len() == 4 && b.iter().all(u8::is_ascii_hexdigit))
        .then(|| u32::from_str_radix(core::str::from_utf8(b).unwrap(), 16).ok())
        .flatten()
}

fn unescape_json_bytes(raw: &[u8]) -> String {
    const MAX_OUT: usize = 32_768;
    let mut out = String::with_capacity(raw.len().min(4096));
    let (mut i, limit) = (0usize, raw.len().min(196_608));
    while i < limit && out.len() < MAX_OUT {
        if raw[i] != b'\\' {
            let rem = MAX_OUT - out.len();
            let next_esc = memchr::memchr(b'\\', &raw[i..limit]).map_or(limit, |p| i + p);
            let span = &raw[i..next_esc];
            if span.len() > rem {
                out.push_str(&String::from_utf8_lossy(crate::multiline::truncate_utf8_bytes(
                    span, rem,
                )));
                break;
            }
            out.push_str(&String::from_utf8_lossy(span));
            i = next_esc;
            continue;
        }
        if i + 1 >= limit {
            break;
        }
        i += 1;
        if raw[i] == b'u' && i + 4 < limit {
            if let Some(hi) = parse_hex4(&raw[i + 1..i + 5]) {
                let (ch, step) = if (0xD800..=0xDBFF).contains(&hi)
                    && i + 10 < limit
                    && raw[i + 5] == b'\\'
                    && raw[i + 6] == b'u'
                    && let Some(lo) =
                        parse_hex4(&raw[i + 7..i + 11]).filter(|l| (0xDC00..=0xDFFF).contains(l))
                {
                    let cp = 0x10000 + (((hi - 0xD800) << 10) | (lo - 0xDC00));
                    (char::from_u32(cp).unwrap_or('\u{FFFD}'), 11)
                } else {
                    (char::from_u32(hi).unwrap_or('\u{FFFD}'), 5)
                };
                if out.len() + ch.len_utf8() > MAX_OUT {
                    break;
                }
                out.push(ch);
                i += step;
                continue;
            }
            if out.len() + 2 > MAX_OUT {
                break;
            }
            out.push_str("\\u");
            i += 1;
            continue;
        }
        let ch = match raw[i] {
            b'b' => '\x08',
            b'f' => '\x0c',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            other => other as char,
        };
        if out.len() + ch.len_utf8() > MAX_OUT {
            break;
        }
        out.push(ch);
        i += 1;
    }
    out
}

type JsonValueScan<'a> = (&'a [u8], Option<Cow<'a, [u8]>>, usize);

fn scan_json_value_cow(buf: &[u8], start: usize) -> Option<JsonValueScan<'_>> {
    match buf[start] {
        b'"' => {
            scan_json_bytes_cow(buf, start).map(|(c, end)| (&buf[start + 1..end - 1], Some(c), end))
        }
        b'{' | b'[' => {
            let (open, close) = (buf[start], if buf[start] == b'{' { b'}' } else { b']' });
            let (mut depth, mut i) = (1usize, start + 1);
            while i < buf.len() && depth > 0 {
                match buf[i] {
                    b'"' => i = skip_json_str(buf, i).map_or(buf.len(), |(end, _)| end),
                    c => {
                        if c == open {
                            depth += 1;
                        } else if c == close {
                            depth -= 1;
                        }
                        i += 1;
                    }
                }
            }
            (depth == 0 && i <= buf.len()).then_some((&buf[start..i], None, i))
        }
        _ => skip_json_prim(buf, start).map(|end| (&buf[start..end], None, end)),
    }
}
