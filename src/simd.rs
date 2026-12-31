//! Runtime-dispatched `AVX-512` / `AVX2` / `ARM64 NEON` / SWAR structural scanners,
//! timestamp & severity extractors, and zero-DOM JSONL log field extractors.

use std::{borrow::Cow, fmt::Write as _, sync::LazyLock};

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
        let b = s.trim().as_bytes();
        if !(3..=11).contains(&b.len()) {
            return None;
        }
        let mut up = [0u8; 11];
        for (d, &c) in up.iter_mut().zip(b) {
            *d = c.to_ascii_uppercase();
        }
        match match_upper_level(&up[..b.len()], false) {
            Self::Unknown => None,
            sev => Some(sev),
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
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    return "neon";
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
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    return unsafe { scan_neon(buf, base_offset) };
    #[cfg(not(all(target_arch = "aarch64", target_endian = "little")))]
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

#[inline(always)]
fn swar_eq(x: u64, pat: u64) -> u64 {
    const M7F: u64 = 0x7f7f_7f7f_7f7f_7f7f;
    let y = x ^ pat;
    !(((y & M7F).wrapping_add(M7F)) | y) & 0x8080_8080_8080_8080
}

pub fn scan_scalar(buf: &[u8], base_offset: u64) -> (ChunkHazards, ChunkFastFlags) {
    const HI: u64 = 0x8080_8080_8080_8080;
    const LO: u64 = 0x0101_0101_0101_0101;
    let mut h = ChunkHazards::default();
    let (mut or_acc, mut ansi_acc, mut prev_cr_bit, mut off) = (0u64, 0u64, 0u64, 0usize);
    let (chunks, _) = buf.as_chunks::<8>();
    for ch in chunks {
        let w = u64::from_le_bytes(*ch);
        or_acc |= w;
        ansi_acc |= swar_eq(w, LO * 0x1b);
        let (lf_m, cr_m, nul_m) =
            (swar_eq(w, LO * u64::from(b'\n')), swar_eq(w, LO * u64::from(b'\r')), swar_eq(w, 0));
        h.lf_count += u64::from(lf_m.count_ones());
        h.crlf_count += u64::from((lf_m & ((cr_m << 8) | prev_cr_bit)).count_ones());
        prev_cr_bit = (cr_m >> 56) & 0x80;
        if nul_m != 0 {
            h.nul_count += u64::from(nul_m.count_ones());
            h.first_nul_off
                .get_or_insert(base_offset + off as u64 + u64::from(nul_m.trailing_zeros() >> 3));
        }
        off += 8;
    }
    scan_tail_bytes(
        &buf[off..],
        base_offset + off as u64,
        h,
        (or_acc & HI) != 0,
        ansi_acc != 0,
        prev_cr_bit != 0,
    )
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn scan_avx2(buf: &[u8], base_offset: u64) -> (ChunkHazards, ChunkFastFlags) {
    use core::arch::x86_64::*;
    let mut h = ChunkHazards::default();
    let (mut prev_cr, mut off) = (0u64, 0usize);
    let (v_lf, v_cr, v_esc, v_z) = (
        _mm256_set1_epi8(b'\n' as i8),
        _mm256_set1_epi8(b'\r' as i8),
        _mm256_set1_epi8(0x1b),
        _mm256_setzero_si256(),
    );
    let (mut v_or, mut v_ansi) = (v_z, v_z);
    while off + 32 <= buf.len() {
        let v = unsafe { _mm256_loadu_si256(buf.as_ptr().add(off) as *const __m256i) };
        let lf_m = u64::from(_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_lf)) as u32);
        let cr_m = u64::from(_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_cr)) as u32);
        let nul_m = u64::from(_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_z)) as u32);
        v_or = _mm256_or_si256(v_or, v);
        v_ansi = _mm256_or_si256(v_ansi, _mm256_cmpeq_epi8(v, v_esc));
        accum_mask_hazards(&mut h, base_offset + off as u64, lf_m, cr_m, nul_m, &mut prev_cr, 31);
        off += 32;
    }
    let (na, an) = (_mm256_movemask_epi8(v_or) != 0, _mm256_movemask_epi8(v_ansi) != 0);
    scan_tail_bytes(&buf[off..], base_offset + off as u64, h, na, an, prev_cr != 0)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw")]
unsafe fn scan_avx512(buf: &[u8], base_offset: u64) -> (ChunkHazards, ChunkFastFlags) {
    use core::arch::x86_64::*;
    let mut h = ChunkHazards::default();
    let (mut prev_cr, mut off) = (0u64, 0usize);
    let (v_lf, v_cr, v_esc, v_z) = (
        _mm512_set1_epi8(b'\n' as i8),
        _mm512_set1_epi8(b'\r' as i8),
        _mm512_set1_epi8(0x1b),
        _mm512_setzero_si512(),
    );
    let (mut v_or, mut v_esc_min) = (v_z, _mm512_set1_epi8(-1));
    while off + 64 <= buf.len() {
        let v = unsafe { _mm512_loadu_si512(buf.as_ptr().add(off) as *const _) };
        let lf_m = _mm512_cmpeq_epi8_mask(v, v_lf);
        let (cr_m, nul_m) = (_mm512_cmpeq_epi8_mask(v, v_cr), _mm512_cmpeq_epi8_mask(v, v_z));
        v_or = _mm512_or_si512(v_or, v);
        v_esc_min = _mm512_min_epu8(v_esc_min, _mm512_xor_si512(v, v_esc));
        accum_mask_hazards(&mut h, base_offset + off as u64, lf_m, cr_m, nul_m, &mut prev_cr, 63);
        off += 64;
    }
    let (na, an) = (_mm512_movepi8_mask(v_or) != 0, _mm512_cmpeq_epi8_mask(v_esc_min, v_z) != 0);
    scan_tail_bytes(&buf[off..], base_offset + off as u64, h, na, an, prev_cr != 0)
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
unsafe fn scan_neon(buf: &[u8], base_offset: u64) -> (ChunkHazards, ChunkFastFlags) {
    use core::arch::aarch64::*;
    #[inline(always)]
    unsafe fn nibble_mask(cmp: uint8x16_t) -> u64 {
        unsafe {
            vget_lane_u64::<0>(vreinterpret_u64_u8(vshrn_n_u16::<4>(vreinterpretq_u16_u8(cmp))))
        }
    }
    let mut h = ChunkHazards::default();
    let (mut prev_cr_nib, mut off) = (0u64, 0usize);
    let (v_lf, v_cr, v_esc, v_zero) =
        unsafe { (vdupq_n_u8(b'\n'), vdupq_n_u8(b'\r'), vdupq_n_u8(0x1b), vdupq_n_u8(0)) };
    let (mut v_or, mut v_ansi) = (v_zero, v_zero);
    while off + 16 <= buf.len() {
        let v = unsafe { vld1q_u8(buf.as_ptr().add(off)) };
        v_or = unsafe { vorrq_u8(v_or, v) };
        v_ansi = unsafe { vorrq_u8(v_ansi, vceqq_u8(v, v_esc)) };
        let (lf_m, cr_m, nul_m) = unsafe {
            (
                nibble_mask(vceqq_u8(v, v_lf)),
                nibble_mask(vceqq_u8(v, v_cr)),
                nibble_mask(vceqq_u8(v, v_zero)),
            )
        };
        h.lf_count += u64::from(lf_m.count_ones() >> 2);
        h.crlf_count += u64::from((lf_m & ((cr_m << 4) | prev_cr_nib)).count_ones() >> 2);
        prev_cr_nib = cr_m >> 60;
        if nul_m != 0 {
            h.nul_count += u64::from(nul_m.count_ones() >> 2);
            h.first_nul_off
                .get_or_insert(base_offset + off as u64 + u64::from(nul_m.trailing_zeros() >> 2));
        }
        off += 16;
    }
    let (non_ascii, ansi) = unsafe { (vmaxvq_u8(v_or) >= 0x80, vmaxvq_u8(v_ansi) != 0) };
    scan_tail_bytes(&buf[off..], base_offset + off as u64, h, non_ascii, ansi, prev_cr_nib != 0)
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

/// Parses timestamp, severity, and semantic message body from plain-text, syslog, logfmt, CRI, glog, or JSONL.
#[inline]
pub fn parse_line<'a>(clean_line: &'a [u8]) -> ParsedLine<'a> {
    parse_line_depth(clean_line, 0)
}

fn parse_line_depth<'a>(clean_line: &'a [u8], depth: u8) -> ParsedLine<'a> {
    let trimmed = clean_line.trim_ascii();
    if trimmed.len() >= 2
        && trimmed[0] == b'{'
        && (trimmed[trimmed.len() - 1] == b'}' || trimmed.starts_with(b"{\""))
        && let Some(j) = parse_jsonl_event(trimmed, depth)
    {
        return j;
    }

    let (mut cur, mut ts_ms, mut sev) = (trimmed, None, Severity::Unknown);
    if cur.starts_with(b"<")
        && let Some(end) = cur[1..cur.len().min(6)].iter().position(|&b| b == b'>')
        && end > 0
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
        cur = &cur[2 + end..];
        let vlen = cur.iter().take(3).take_while(|c| c.is_ascii_digit()).count();
        if (1..=2).contains(&vlen) && cur.get(vlen).is_some_and(u8::is_ascii_whitespace) {
            cur = &cur[vlen..];
        }
        cur = cur.trim_ascii_start();
    }

    let mut is_glog = false;
    if let Some((g_sev, g_ts, consumed)) = parse_glog_prefix(cur) {
        (sev, ts_ms, cur, is_glog) = (g_sev, Some(g_ts), cur[consumed..].trim_ascii_start(), true);
    } else if let Some((l_ts, consumed)) = parse_logfmt_leading_ts(cur) {
        (ts_ms, cur) = (Some(l_ts), cur[consumed..].trim_ascii_start());
    } else {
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
        } else if let Some(lb) = memchr::memchr(b'[', &cur[..cur.len().min(64)])
            && let Some((clf_ts, _)) = parse_clf_timestamp(&cur[lb + 1..])
        {
            ts_ms = Some(clf_ts);
        }
    }

    if depth < 4
        && ts_ms.is_some()
        && let Some(after_stream) =
            cur.strip_prefix(b"stdout ").or_else(|| cur.strip_prefix(b"stderr "))
        && let Some(inner) =
            after_stream.strip_prefix(b"F ").or_else(|| after_stream.strip_prefix(b"P "))
    {
        let mut inner_p = parse_line_depth(inner, depth + 1);
        inner_p.ts_ms = inner_p.ts_ms.or(ts_ms);
        return inner_p;
    }

    if !is_glog {
        let (detected_sev, after_sev) = extract_plain_severity(cur);
        if detected_sev != Severity::Unknown {
            (sev, cur) = (detected_sev, after_sev);
        } else if sev == Severity::Unknown {
            sev = infer_implicit_severity(cur);
        }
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

#[inline]
fn month_abbr(b: &[u8]) -> Option<u32> {
    if b.len() < 3 {
        return None;
    }
    const MONTHS: [&[u8; 3]; 12] = [
        b"jan", b"feb", b"mar", b"apr", b"may", b"jun", b"jul", b"aug", b"sep", b"oct", b"nov",
        b"dec",
    ];
    let low = [b[0].to_ascii_lowercase(), b[1].to_ascii_lowercase(), b[2].to_ascii_lowercase()];
    MONTHS.iter().position(|m| **m == low).map(|i| i as u32 + 1)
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

#[inline]
fn parse_tz_suffix(b: &[u8]) -> Option<(i64, usize)> {
    let (sp, b) = match b.strip_prefix(b" ") {
        Some(r) if !r.starts_with(b" ") => (1usize, r),
        Some(_) => return None,
        None => (0usize, b),
    };
    let &b0 = b.first()?;
    if matches!(b0, b'Z' | b'z') && b.get(1).is_none_or(|c| !c.is_ascii_alphanumeric()) {
        return Some((0, sp + 1));
    }
    if b.len() >= 3
        && b[..3].eq_ignore_ascii_case(b"UTC")
        && b.get(3).is_none_or(|c| !c.is_ascii_alphanumeric())
    {
        return Some((0, sp + 3));
    }
    if matches!(b0, b'+' | b'-') && b.len() >= 3 {
        let sign = if b0 == b'+' { -1i64 } else { 1i64 };
        let oh = two_digits(b, 1).filter(|&h| h <= 23)?;
        let (om, ctz) = if b.get(3) == Some(&b':') && b.len() >= 6 {
            (two_digits(b, 4)?, 6)
        } else if b.len() >= 5 && b[3].is_ascii_digit() && b[4].is_ascii_digit() {
            (two_digits(b, 3)?, 5)
        } else if !b.get(3).is_some_and(u8::is_ascii_alphanumeric) {
            (0, 3)
        } else {
            return None;
        };
        if om <= 59 && !b.get(ctz).is_some_and(u8::is_ascii_alphanumeric) {
            return Some((sign * (i64::from(oh) * 3_600_000 + i64::from(om) * 60_000), sp + ctz));
        }
    }
    None
}

#[inline]
fn opt_dot_frac_ms(b: &[u8], pos: &mut usize) -> i64 {
    if b.get(*pos).is_some_and(|c| matches!(c, b'.' | b',')) {
        *pos += 1;
        parse_frac_digits_ms(b, pos)
    } else {
        0
    }
}

#[inline]
fn finish_ts_frac_tz(b: &[u8], mut ts_ms: i64, mut pos: usize) -> (i64, usize) {
    ts_ms += opt_dot_frac_ms(b, &mut pos);
    if let Some((adj, ctz)) = parse_tz_suffix(&b[pos..]) {
        (ts_ms + adj, pos + ctz)
    } else {
        (ts_ms - crate::sys::local_utc_offset_ms(), pos)
    }
}

#[inline]
fn parse_clf_timestamp(b: &[u8]) -> Option<(i64, usize)> {
    if b.len() < 20 || b[2] != b'/' || b[6] != b'/' || (b[11], b[14], b[17]) != (b':', b':', b':') {
        return None;
    }
    let (day, month, year) = (two_digits(b, 0)?, month_abbr(&b[3..6])?, four_digits(b, 7)?);
    let tod = hms_ms(two_digits(b, 12)?, two_digits(b, 15)?, two_digits(b, 18)?)?;
    Some(finish_ts_frac_tz(b, days_from_civil(year, month, day)? * 86_400_000 + tod, 20))
}

/// Parses ISO-8601 / RFC-3339, space-separated TZ (`2026-12-30 19:36:04 -0500`), CLF, Go stdlib, or epoch.
#[inline]
pub fn parse_leading_timestamp(b: &[u8]) -> Option<(i64, usize)> {
    if b.len() >= 19
        && matches!(b[4], b'-' | b'/')
        && b[4] == b[7]
        && matches!(b[10], b'T' | b't' | b' ' | b'_')
        && (b[13], b[16]) == (b':', b':')
        && let (Some(year), Some(month), Some(day), Some(h), Some(m), Some(s)) = (
            four_digits(b, 0),
            two_digits(b, 5),
            two_digits(b, 8),
            two_digits(b, 11),
            two_digits(b, 14),
            two_digits(b, 17),
        )
        && let Some(tod) = hms_ms(h, m, s)
    {
        return Some(finish_ts_frac_tz(
            b,
            days_from_civil(year, month, day)? * 86_400_000 + tod,
            19,
        ));
    }

    if b.len() >= 20
        && b[2] == b'/'
        && let Some(clf) = parse_clf_timestamp(b)
    {
        return Some(clf);
    }

    let dlen = b.iter().take(19).take_while(|c| c.is_ascii_digit()).count();
    if matches!(dlen, 10 | 13 | 16 | 19)
        && b.get(dlen).is_none_or(|&c| {
            c.is_ascii_whitespace() || matches!(c, b'.' | b':' | b']' | b'"' | b'\'')
        })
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

fn now_utc_ms_and_year() -> (i64, i32) {
    static NOW: std::sync::OnceLock<(i64, i32)> = std::sync::OnceLock::new();
    *NOW.get_or_init(|| {
        let ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(1_798_588_800_000, |d| d.as_millis() as i64);
        let local_ms = ms.saturating_add(crate::sys::local_utc_offset_ms());
        (ms, civil_from_days(local_ms.div_euclid(86_400_000)).0 as i32)
    })
}

fn infer_yearless_ts_ms(
    month: u32,
    day: u32,
    tod_ms: i64,
    now_ms: i64,
    cur_year: i32,
    local_off_ms: i64,
) -> Option<i64> {
    let at_year = |y| Some(days_from_civil(y, month, day)? * 86_400_000 + tod_ms - local_off_ms);
    let ts = at_year(cur_year)?;
    if ts > now_ms.saturating_add(86_400_000) {
        at_year(cur_year - 1)
    } else if ts < now_ms.saturating_sub(300 * 86_400_000)
        && let Some(next) =
            at_year(cur_year + 1).filter(|&n| n <= now_ms.saturating_add(86_400_000))
    {
        Some(next)
    } else {
        Some(ts)
    }
}

pub fn parse_bsd_syslog_ts_at(b: &[u8], now_ms: i64, local_off_ms: i64) -> Option<(i64, usize)> {
    if b.len() < 15
        || (b[3], b[6], b[9], b[12]) != (b' ', b' ', b':', b':')
        || !b[5].is_ascii_digit()
    {
        return None;
    }
    let month = month_abbr(&b[0..3])?;
    let d0 = if b[4] == b' ' { 0 } else { u32::from(b[4].wrapping_sub(b'0')) };
    if d0 > 9 {
        return None;
    }
    let (mut tod, mut pos) =
        (hms_ms(two_digits(b, 7)?, two_digits(b, 10)?, two_digits(b, 13)?)?, 15);
    if b.get(pos) == Some(&b'.') {
        tod += opt_dot_frac_ms(b, &mut pos);
    }
    let cur_year =
        civil_from_days(now_ms.saturating_add(local_off_ms).div_euclid(86_400_000)).0 as i32;
    let day = d0 * 10 + u32::from(b[5] - b'0');
    Some((infer_yearless_ts_ms(month, day, tod, now_ms, cur_year, local_off_ms)?, pos))
}

fn parse_bsd_syslog_timestamp(b: &[u8]) -> Option<(i64, usize)> {
    parse_bsd_syslog_ts_at(b, now_utc_ms_and_year().0, crate::sys::local_utc_offset_ms())
}

fn parse_glog_prefix(b: &[u8]) -> Option<(Severity, i64, usize)> {
    if b.len() < 14 || (b[5], b[8], b[11]) != (b' ', b':', b':') {
        return None;
    }
    let sev = [Severity::Fatal, Severity::Error, Severity::Warn, Severity::Info, Severity::Debug]
        [b"FEWID".iter().position(|&c| c == b[0])?];
    let (month, day) = (two_digits(b, 1)?, two_digits(b, 3)?);
    let (mut tod, mut pos) =
        (hms_ms(two_digits(b, 6)?, two_digits(b, 9)?, two_digits(b, 12)?)?, 14);
    if b.get(pos) == Some(&b'.') {
        tod += opt_dot_frac_ms(b, &mut pos);
    }
    if b.get(pos).is_some_and(|c| !c.is_ascii_whitespace()) {
        return None;
    }
    let (now_ms, cur_year) = now_utc_ms_and_year();
    let ts =
        infer_yearless_ts_ms(month, day, tod, now_ms, cur_year, crate::sys::local_utc_offset_ms())?;
    Some((sev, ts, pos))
}

fn parse_logfmt_leading_ts(b: &[u8]) -> Option<(i64, usize)> {
    if (*b.first()? | 0x20) != b't' {
        return None;
    }
    let klen = [b"time=".as_slice(), b"ts=", b"timestamp="]
        .iter()
        .find(|p| b.len() > p.len() && b[..p.len()].eq_ignore_ascii_case(p))?
        .len();
    let rest = &b[klen..];
    if matches!(rest.first(), Some(b'"' | b'\'')) {
        let q = rest[0];
        let close = memchr::memchr(q, &rest[1..rest.len().min(48)])?;
        let val = &rest[1..1 + close];
        let (ts, c) = parse_leading_timestamp(val).filter(|&(_, c)| c == val.len())?;
        let _ = c;
        return Some((ts, klen + 2 + close));
    }
    let (ts, c) = parse_leading_timestamp(rest)?;
    rest.get(c).is_none_or(u8::is_ascii_whitespace).then_some((ts, klen + c))
}

pub fn parse_hms_tod_ms(s: &str) -> Option<i64> {
    let sb = s.trim().as_bytes();
    if sb.len() < 8 || sb[2] != b':' || sb[5] != b':' {
        return None;
    }
    let mut tod = hms_ms(two_digits(sb, 0)?, two_digits(sb, 3)?, two_digits(sb, 6)?)?;
    let mut pos = 8usize;
    if sb.get(pos) == Some(&b'.') {
        pos += 1;
        tod += parse_frac_digits_ms(sb, &mut pos);
    }
    (pos == sb.len()).then_some(tod)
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
    let loc_off = crate::sys::local_utc_offset_ms();
    if sb.len() == 10 && sb[4] == b'-' && sb[7] == b'-' {
        return Some(
            days_from_civil(four_digits(sb, 0)?, two_digits(sb, 5)?, two_digits(sb, 8)?)?
                * 86_400_000
                - loc_off,
        );
    }
    if let Some(tod) = parse_hms_tod_ms(s) {
        let local_day = ref_max_ms.saturating_add(loc_off).div_euclid(86_400_000);
        return Some(local_day * 86_400_000 + tod - loc_off);
    }
    None
}

fn match_upper_level(up: &[u8], allow_ext: bool) -> Severity {
    match up {
        b"FATAL" | b"CRIT" | b"CRITICAL" | b"PANIC" | b"EMERG" | b"ALERT" => Severity::Fatal,
        b"ERROR" | b"ERR" | b"SEVERE" => Severity::Error,
        b"FAIL" | b"FAILED" | b"EROR" if allow_ext => Severity::Error,
        b"WARN" | b"WARNING" => Severity::Warn,
        b"INFO" | b"NOTICE" => Severity::Info,
        b"INFORMATION" if allow_ext => Severity::Info,
        b"DEBUG" | b"TRACE" => Severity::Debug,
        b"DBG" | b"VERBOSE" if allow_ext => Severity::Debug,
        _ => Severity::Unknown,
    }
}

fn match_level_word_up(mut tok: &[u8], up: &mut [u8; 12]) -> (Severity, usize) {
    if tok.len() >= 5 && matches!(tok.last(), Some(b'1'..=b'9')) {
        tok = &tok[..tok.len() - 1];
    }
    let n = tok.len();
    if !(3..=11).contains(&n) {
        return (Severity::Unknown, 0);
    }
    for (d, &c) in up[..n].iter_mut().zip(tok) {
        *d = c.to_ascii_uppercase();
    }
    (match_upper_level(&up[..n], true), n)
}

fn match_level_word(tok: &[u8]) -> Severity {
    let mut up = [0u8; 12];
    match_level_word_up(tok, &mut up).0
}

fn strip_sep(rest: &[u8]) -> &[u8] {
    let rest = rest.trim_ascii_start();
    if matches!(rest.first(), Some(b':' | b'-')) { rest[1..].trim_ascii_start() } else { rest }
}

fn try_leading_severity(cur: &[u8]) -> Option<(Severity, &[u8])> {
    let &b0 = cur.first()?;
    if matches!(b0, b'[' | b'(')
        && let Some(close) =
            cur[1..cur.len().min(14)].iter().position(|&c| matches!(c, b']' | b')'))
    {
        let s = match_level_word(cur[1..1 + close].trim_ascii());
        if s != Severity::Unknown {
            return Some((s, strip_sep(&cur[2 + close..])));
        }
    }
    let mut wlen = cur.iter().take(16).take_while(|&&c| c.is_ascii_alphabetic()).count();
    if wlen >= 4 && matches!(cur.get(wlen), Some(b'1'..=b'9')) {
        wlen += 1;
    }
    if (3..=11).contains(&wlen) {
        let mut up = [0u8; 12];
        let (s, ulen) = match_level_word_up(&cur[..wlen], &mut up);
        let next = cur.get(wlen).copied();
        if s != Severity::Unknown
            && next
                .is_none_or(|c| c.is_ascii_whitespace() || matches!(c, b':' | b']' | b'-' | b'|'))
        {
            let has_colon = next == Some(b':');
            let uword = &up[..ulen];
            let is_ambig = matches!(
                uword,
                b"NOTICE" | b"ALERT" | b"INFORMATION" | b"VERBOSE" | b"SEVERE" | b"CRITICAL"
            );
            if is_ambig && !has_colon && cur[..wlen].iter().any(u8::is_ascii_lowercase) {
                return None;
            }
            if matches!(uword, b"FAIL" | b"FAILED" | b"PANIC") && !has_colon {
                return Some((s, cur));
            }
            return Some((s, strip_sep(&cur[wlen..])));
        }
    }
    None
}

fn scan_kv_severity(cur: &[u8]) -> Severity {
    let win = &cur[..cur.len().min(4096)];
    let mut pos = 0usize;
    while let Some(rel_eq) = memchr::memchr(b'=', &win[pos..]) {
        let eq = pos + rel_eq;
        pos = eq + 1;
        let mut ks = eq;
        while ks > 0 && (win[ks - 1].is_ascii_alphabetic() || matches!(win[ks - 1], b'.' | b'_')) {
            ks -= 1;
        }
        let key_delim = ks == 0
            || win[ks - 1].is_ascii_whitespace()
            || matches!(win[ks - 1], b',' | b';' | b'[' | b'(' | b'"');
        let key = &win[ks..eq];
        if key_delim
            && [b"level".as_slice(), b"lvl", b"severity", b"log.level"]
                .iter()
                .any(|p| key.eq_ignore_ascii_case(p))
        {
            let mut vs = eq + 1;
            let quoted = win.get(vs).copied().filter(|&c| matches!(c, b'"' | b'\''));
            vs += usize::from(quoted.is_some());
            let vlen = win[vs..win.len().min(vs + 12)]
                .iter()
                .take_while(|c| c.is_ascii_alphanumeric())
                .count();
            let after_v = vs + vlen;
            let val_delim = match quoted {
                Some(q) => win.get(after_v) == Some(&q),
                None => win.get(after_v).is_none_or(|&c| {
                    c.is_ascii_whitespace() || matches!(c, b',' | b';' | b']' | b')')
                }),
            };
            if val_delim {
                let s = match_level_word(&win[vs..after_v]);
                if s != Severity::Unknown {
                    return s;
                }
            }
        }
    }
    Severity::Unknown
}

fn extract_plain_severity(cur: &[u8]) -> (Severity, &[u8]) {
    if cur.is_empty() {
        return (Severity::Unknown, cur);
    }
    if let Some(hit) = try_leading_severity(cur) {
        return hit;
    }
    let mut scan_after_brackets = cur;
    for _ in 0..2 {
        if matches!(scan_after_brackets.first(), Some(b'[' | b'('))
            && let Some(close) = scan_after_brackets[1..scan_after_brackets.len().min(48)]
                .iter()
                .position(|&c| matches!(c, b']' | b')'))
        {
            scan_after_brackets = scan_after_brackets[2 + close..].trim_ascii_start();
            if let Some((s, rest)) = try_leading_severity(scan_after_brackets) {
                return (s, if rest.is_empty() { cur } else { rest });
            }
        } else {
            break;
        }
    }
    let kv_sev = scan_kv_severity(cur);
    if kv_sev != Severity::Unknown {
        return (kv_sev, cur);
    }
    let win = &cur[..cur.len().min(96)];
    let mut i = 0usize;
    while i < win.len() {
        if i + 2 < win.len() && !win[i + 2].is_ascii_uppercase() {
            i += 3;
            continue;
        }
        if win[i].is_ascii_uppercase() {
            let left_ok = i == 0
                || win[i - 1].is_ascii_whitespace()
                || matches!(win[i - 1], b'[' | b'(' | b'<' | b'|' | b':');
            let mut j = i + 1;
            while j < win.len() && win[j].is_ascii_uppercase() {
                j += 1;
            }
            let right_ok = j - i >= 3
                && (j == cur.len()
                    || cur.get(j).is_some_and(|&c| {
                        c.is_ascii_whitespace()
                            || matches!(c, b']' | b')' | b'>' | b':' | b'|' | b',' | b';')
                    }));
            if left_ok && right_ok {
                let s = match_upper_level(&win[i..j], false);
                if s != Severity::Unknown {
                    if i > 0 && win[i - 1] == b'[' && cur.get(j) == Some(&b']') {
                        let after = strip_sep(&cur[j + 1..]);
                        return (s, if after.is_empty() { cur } else { after });
                    }
                    return (s, cur);
                }
            }
            i = j;
        } else {
            i += 1;
        }
    }
    (Severity::Unknown, cur)
}

pub(crate) static F_PANICKED_AT: LazyLock<Finder<'static>> =
    LazyLock::new(|| Finder::new(b"panicked at "));
static F_SEGFAULT: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(b"Segmentation fault"));
static F_OOM_KILLED: LazyLock<Finder<'static>> =
    LazyLock::new(|| Finder::new(b"Out of memory: Killed process"));
static F_HTTP_PANIC: LazyLock<Finder<'static>> =
    LazyLock::new(|| Finder::new(b"http: panic serving "));
static F_MONGO_DATE: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(b"\"$date\""));
static F_STRING_VALUE: LazyLock<Finder<'static>> =
    LazyLock::new(|| Finder::new(b"\"stringValue\""));

fn infer_implicit_severity(cur: &[u8]) -> Severity {
    if cur.len() < 6 {
        return Severity::Unknown;
    }
    let sub = &cur[..cur.len().min(256)];
    match sub[0] {
        b't' if sub.starts_with(b"thread '") && F_PANICKED_AT.find(sub).is_some() => {
            Severity::Fatal
        }
        b'p' if sub.starts_with(b"panic:") => Severity::Fatal,
        b'f' if sub.starts_with(b"fatal error:") => Severity::Fatal,
        b'F' if sub.starts_with(b"FATAL:") => Severity::Fatal,
        b'T' if sub.starts_with(b"Traceback (most recent call last):") => Severity::Error,
        b'C' if sub.starts_with(b"Caused by:") => Severity::Error,
        b'E' if sub.starts_with(b"Error:") || sub.starts_with(b"Exception") => Severity::Error,
        _ if sub.len() >= 18 && memchr::memchr3(b'S', b'K', b'v', sub).is_some() => {
            if F_SEGFAULT.find(sub).is_some()
                || (sub.len() >= 29 && F_OOM_KILLED.find(sub).is_some())
            {
                Severity::Fatal
            } else if sub.len() >= 20 && F_HTTP_PANIC.find(sub).is_some() {
                Severity::Error
            } else {
                Severity::Unknown
            }
        }
        _ => Severity::Unknown,
    }
}

fn parse_json_ts_bytes(b: &[u8]) -> Option<i64> {
    if b.starts_with(b"{")
        && let Some(dp) = F_MONGO_DATE.find(b)
    {
        let rest = b[dp + 7..].trim_ascii_start().strip_prefix(b":")?.trim_ascii_start();
        if rest.starts_with(b"\"")
            && let Some(end) = memchr::memchr(b'"', &rest[1..])
        {
            return parse_json_ts_bytes(&rest[1..1 + end]);
        }
    }
    if let Some((t, _)) = parse_leading_timestamp(b) {
        return Some(t);
    }
    let num = core::str::from_utf8(b).ok()?.parse::<f64>().ok()?;
    let ms_f = match num {
        n if n > 1e17 => n / 1e6,
        n if n > 1e14 => n / 1e3,
        n if n > 1e11 => n,
        n => n * 1_000.0,
    };
    (946_684_800_000.0..=4_102_444_800_000.0).contains(&ms_f).then_some(ms_f as i64)
}

/// Zero-DOM, zero-allocation top-level JSONL event scanner for structured server & agent transcript logs.
fn parse_jsonl_event<'a>(line: &'a [u8], depth: u8) -> Option<ParsedLine<'a>> {
    let is_closed = line.len() >= 2 && line[line.len() - 1] == b'}' && line.len() < 250 * 1024;
    let (mut i, end) = (1usize, if is_closed { line.len() - 1 } else { line.len() });
    let (mut ts_ms, mut fallback_sev, mut field_count) = (None, Severity::Unknown, 0usize);
    let (mut explicit_level, mut saw_primary_level, mut msg_from_docker_log) =
        (None::<Severity>, false, false);
    let mut msg_val: Option<Cow<'a, [u8]>> = None;
    let mut err_val: Option<Cow<'a, [u8]>> = None;
    let mut event_type: Option<Cow<'a, [u8]>> = None;
    let mut stack_val: Option<String> = None;

    macro_rules! fail_or_break {
        () => {
            if is_closed { return None } else { break }
        };
    }
    macro_rules! take_val {
        () => {{
            let Some((vr, vc, after)) = scan_json_value_cow(line, i) else { fail_or_break!() };
            (i, field_count) = (after, field_count + 1);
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
        let Some((key_end, key_esc)) = skip_json_str(line, i) else { fail_or_break!() };
        let key_raw = &line[i + 1..key_end - 1];
        let key_owned;
        let key: &[u8] = if !key_esc {
            key_raw
        } else {
            key_owned = unescape_json_bytes(&key_raw[..key_raw.len().min(256)]);
            &key_owned
        };
        let rest_c = line[key_end..end].trim_ascii_start();
        let Some(after_colon) = rest_c.strip_prefix(b":").map(<[u8]>::trim_ascii_start) else {
            fail_or_break!();
        };
        if after_colon.is_empty() {
            fail_or_break!();
        }
        i = end - after_colon.len();
        match key {
            b"ts"
            | b"timestamp"
            | b"Timestamp"
            | b"time"
            | b"@timestamp"
            | b"@t"
            | b"datetime"
            | b"asctime"
            | b"created"
            | b"timeUnixNano"
            | b"observedTimeUnixNano"
            | b"t" => {
                let (val_raw, val_cow) = take_val!();
                if (ts_ms.is_none() || key != b"t")
                    && let Some(t) = parse_json_ts_bytes(val_cow.as_deref().unwrap_or(val_raw))
                {
                    ts_ms = Some(t);
                }
            }
            b"level" | b"Level" | b"lvl" | b"severity" | b"log.level" | b"levelname" | b"@l"
            | b"severityText" | b"SeverityText" => {
                let (val_raw, val_cow) = take_val!();
                let b = val_cow.as_deref().unwrap_or(val_raw);
                let m = if val_cow.is_some() { match_level_word(b) } else { Severity::Unknown };
                if m != Severity::Unknown {
                    (explicit_level, saw_primary_level) = (Some(m), true);
                } else if let Ok(n) = core::str::from_utf8(b).unwrap_or("").parse::<u16>() {
                    let s = [
                        Severity::Debug,
                        Severity::Debug,
                        Severity::Debug,
                        Severity::Info,
                        Severity::Warn,
                        Severity::Error,
                        Severity::Fatal,
                    ][(n / 10).min(6) as usize];
                    (explicit_level, saw_primary_level) = (Some(s), true);
                }
            }
            b"severityNumber" | b"SeverityNumber" => {
                let (vr, vc) = take_val!();
                if !saw_primary_level
                    && let Ok(n @ 1..=24) = core::str::from_utf8(vc.as_deref().unwrap_or(vr))
                        .unwrap_or("")
                        .parse::<u8>()
                {
                    let s = [
                        Severity::Debug,
                        Severity::Debug,
                        Severity::Info,
                        Severity::Warn,
                        Severity::Error,
                        Severity::Fatal,
                    ][((n - 1) / 4) as usize];
                    explicit_level = Some(s);
                }
            }
            b"s" => {
                let (_, val_cow) = take_val!();
                if !saw_primary_level
                    && explicit_level.is_none()
                    && let Some(b) = val_cow.as_deref()
                {
                    let m = match b {
                        b"F" => Severity::Fatal,
                        b"E" => Severity::Error,
                        b"W" => Severity::Warn,
                        b"I" => Severity::Info,
                        b"D" | b"D1" | b"D2" | b"D3" | b"D4" | b"D5" => Severity::Debug,
                        _ => Severity::Unknown,
                    };
                    if m != Severity::Unknown {
                        explicit_level = Some(m);
                    }
                }
            }
            b"msg" | b"message" | b"log" | b"@m" | b"@mt" | b"body" | b"Body" => {
                let is_docker_log = key == b"log";
                let is_fallback = matches!(key, b"@mt" | b"body" | b"Body");
                match scan_json_value_cow(line, i) {
                    Some((val_raw, val_cow, after_val)) => {
                        (i, field_count) = (after_val, field_count + 1);
                        if msg_val.is_none() || !is_fallback {
                            let extracted = if val_cow.is_none() && val_raw.starts_with(b"{") {
                                extract_otel_string_value(val_raw).unwrap_or(Cow::Borrowed(val_raw))
                            } else {
                                val_cow.unwrap_or(Cow::Borrowed(val_raw))
                            };
                            msg_val = Some(extracted);
                            msg_from_docker_log = is_docker_log;
                        }
                    }
                    None if !is_closed && line.get(i) == Some(&b'"') => {
                        field_count += 1;
                        msg_val = Some(Cow::Owned(unescape_json_bytes(
                            &line[i + 1..(i + 1 + 4096).min(line.len())],
                        )));
                        msg_from_docker_log = is_docker_log;
                        break;
                    }
                    None => fail_or_break!(),
                }
            }
            b"error" | b"err" | b"exception" | b"@x" => {
                let (val_raw, val_cow) = take_val!();
                let c = val_cow.unwrap_or(Cow::Borrowed(val_raw));
                let ct = c.trim_ascii();
                let empty_agg = (ct.starts_with(b"{")
                    && ct.ends_with(b"}")
                    && ct[1..ct.len() - 1].trim_ascii().is_empty())
                    || (ct.starts_with(b"[")
                        && ct.ends_with(b"]")
                        && ct[1..ct.len() - 1].trim_ascii().is_empty());
                if !matches!(ct, b"" | b"null" | b"false" | b"0") && !empty_agg {
                    fallback_sev = fallback_sev.max(Severity::Error);
                    if key == b"@x" && stack_val.is_none() {
                        stack_val = Some(String::from_utf8_lossy(&c).into_owned());
                    } else {
                        err_val = Some(c);
                    }
                }
            }
            b"stack" | b"stacktrace" | b"stack_trace" | b"traceback" => {
                let (_, val_cow) = take_val!();
                if let Some(c) = val_cow.filter(|b| !b.is_empty()) {
                    fallback_sev = fallback_sev.max(Severity::Error);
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
            && explicit_level.is_none()
            && fallback_sev == Severity::Unknown
            && msg_val.is_none()
            && err_val.is_none()
            && stack_val.is_none()
            && event_type.is_none())
    {
        return None;
    }

    if depth < 4
        && msg_from_docker_log
        && explicit_level.is_none()
        && let Some(m) = msg_val.take()
    {
        let trimmed_log = m.trim_ascii_end();
        let mut inner = parse_line_depth(trimmed_log, depth + 1);
        if inner.severity != Severity::Unknown {
            fallback_sev = fallback_sev.max(inner.severity);
        }
        ts_ms = ts_ms.or(inner.ts_ms);
        if stack_val.is_none() {
            stack_val = inner.json_stack.take();
        }
        msg_val = Some(match m {
            Cow::Borrowed(orig) if inner.owned_body.is_none() => {
                let sub = inner.body;
                let off = sub.as_ptr() as usize - orig.as_ptr() as usize;
                if off <= orig.len() && off + sub.len() <= orig.len() {
                    Cow::Borrowed(&orig[off..off + sub.len()])
                } else {
                    Cow::Owned(sub.to_vec())
                }
            }
            _ => Cow::Owned(inner.body_bytes().to_vec()),
        });
    }

    let mut sev = explicit_level.unwrap_or(fallback_sev);

    if err_val.is_none()
        && let Some(Cow::Borrowed(b)) = msg_val.as_ref().or(event_type.as_ref())
        && !b.is_empty()
    {
        if sev == Severity::Unknown {
            sev = infer_implicit_severity(b);
        }
        return Some(ParsedLine {
            ts_ms,
            severity: sev,
            body: b,
            json_stack: stack_val,
            is_jsonl: true,
            owned_body: None,
        });
    }
    let lossy = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let mut synth = match (msg_val, err_val, event_type) {
        (Some(m), err_opt, _) => {
            let mut s = lossy(&m);
            if let Some(e) = err_opt.map(|e| lossy(&e)).filter(|es| !s.contains(es.as_str())) {
                let _ = write!(s, " | error={e}");
            }
            s
        }
        (None, Some(e), Some(ev)) => format!("{}: {}", lossy(&ev), lossy(&e)),
        (None, Some(e), None) | (None, None, Some(e)) => lossy(&e),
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

fn extract_otel_string_value<'a>(raw_obj: &'a [u8]) -> Option<Cow<'a, [u8]>> {
    let p = F_STRING_VALUE.find(raw_obj)?;
    let rest = raw_obj[p + 13..].trim_ascii_start().strip_prefix(b":")?.trim_ascii_start();
    if rest.first() != Some(&b'"') {
        return None;
    }
    scan_json_bytes_cow(rest, 0).map(|(c, _)| c)
}

#[inline]
fn skip_json_str(buf: &[u8], start_quote: usize) -> Option<(usize, bool)> {
    let (mut i, mut has_esc) = (start_quote + 1, false);
    while i < buf.len() {
        let pos = i + memchr::memchr2(b'"', b'\\', &buf[i..])?;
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
        (Cow::Owned(unescape_json_bytes(&body[..body.len().min(196_608)])), end)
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

fn unescape_json_bytes(raw: &[u8]) -> Vec<u8> {
    const MAX_OUT: usize = 32_768;
    let mut out = Vec::with_capacity(raw.len().min(4096));
    let (mut i, limit) = (0usize, raw.len().min(196_608));
    let mut u8b = [0u8; 4];
    while i < limit && out.len() < MAX_OUT {
        if raw[i] != b'\\' {
            let rem = MAX_OUT - out.len();
            let next_esc = memchr::memchr(b'\\', &raw[i..limit]).map_or(limit, |p| i + p);
            let span = &raw[i..next_esc];
            if span.len() > rem {
                out.extend_from_slice(crate::multiline::truncate_utf8_bytes(span, rem));
                break;
            }
            out.extend_from_slice(span);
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
                let enc = ch.encode_utf8(&mut u8b).as_bytes();
                if out.len() + enc.len() > MAX_OUT {
                    break;
                }
                out.extend_from_slice(enc);
                i += step;
                continue;
            }
            if out.len() + 2 > MAX_OUT {
                break;
            }
            out.extend_from_slice(b"\\u");
            i += 1;
            continue;
        }
        out.push(match raw[i] {
            b'b' => b'\x08',
            b'f' => b'\x0c',
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            other => other,
        });
        i += 1;
    }
    if memchr::memchr(0x1b, &out).is_some() {
        let mut sc = Vec::new();
        strip_ansi(&out, &mut sc);
        return sc;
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
            while depth > 0 {
                let rel = memchr::memchr3(b'"', open, close, &buf[i..])?;
                let p = i + rel;
                match buf[p] {
                    b'"' => i = skip_json_str(buf, p)?.0,
                    c if c == open => (depth, i) = (depth + 1, p + 1),
                    _ => (depth, i) = (depth - 1, p + 1),
                }
            }
            Some((&buf[start..i], None, i))
        }
        _ => skip_json_prim(buf, start).map(|end| (&buf[start..end], None, end)),
    }
}
