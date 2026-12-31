//! Multi-line traceback, panic, and structured error stitcher.
//! Keeps Python exceptions, Rust panics/backtraces, Go goroutine dumps, Java/Node stack frames,
//! and indented error payloads intact as single logical events while capping memory strictly.

use std::sync::LazyLock;

use memchr::memmem::Finder;

use crate::simd::{F_PANICKED_AT, ParsedLine, Severity, parse_line, strip_ansi};

pub const MAX_EVENT_BYTES: usize = 32 * 1024;
pub const MAX_CONTINUATION_LINES: usize = 96;
const PY_TB_HDR: &str = "Traceback (most recent call last):";

pub(crate) static F_PANIC_COLON: LazyLock<Finder<'static>> =
    LazyLock::new(|| Finder::new(b"panic:"));
static F_PY_TB_HDR: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(PY_TB_HDR.as_bytes()));
static F_FATAL_COLON: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(b"fatal error:"));
static F_GO_SRC: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(b".go:"));
static F_ARROW: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(b" -> "));

#[inline]
pub(crate) fn has_py_tb_hdr_bytes(b: &[u8]) -> bool {
    b.len() >= PY_TB_HDR.len() && F_PY_TB_HDR.find(b).is_some()
}

#[inline]
fn has_py_tb_hdr(s: &str) -> bool {
    has_py_tb_hdr_bytes(s.as_bytes())
}

#[inline(always)]
pub fn is_effectively_empty_line(raw: &[u8]) -> bool {
    let s = raw.trim_ascii();
    if s.is_empty() {
        return true;
    }
    if s[0] != 0x1b {
        return false;
    }
    is_ansi_whitespace_only(s)
}

#[cold]
fn is_ansi_whitespace_only(s: &[u8]) -> bool {
    let mut i = 0usize;
    while i < s.len() {
        if s[i].is_ascii_whitespace() {
            i += 1;
        } else if s[i] == 0x1b {
            i += 1;
            if s.get(i) == Some(&b'[') {
                i += 1;
                while i < s.len() && !(0x40..=0x7e).contains(&s[i]) {
                    i += 1;
                }
                i += usize::from(i < s.len());
            } else if s.get(i) == Some(&b']') {
                i += 1;
                while i < s.len() && s[i] != 0x07 {
                    if s[i] == 0x1b && s.get(i + 1) == Some(&b'\\') {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                i += usize::from(s.get(i) == Some(&0x07));
            }
        } else {
            return false;
        }
    }
    true
}
static JSON_STACK_KEYS: LazyLock<[Finder<'static>; 7]> = LazyLock::new(|| {
    [
        "\"stack\"",
        "\"stacktrace\"",
        "\"stack_trace\"",
        "\"traceback\"",
        "\"exc_info\"",
        "\"backtrace\"",
        "\"@x\"",
    ]
    .map(|k| Finder::new(k.as_bytes()))
});

pub(crate) fn join_json_stack(body: &str, st: &str) -> String {
    let mut full = String::with_capacity(body.len() + 1 + st.len().min(MAX_EVENT_BYTES));
    full.push_str(body);
    full.push('\n');
    let keep = utf8_floor_boundary(st, st.len().min(MAX_EVENT_BYTES.saturating_sub(full.len())));
    full.push_str(&st[..keep]);
    full
}

#[derive(Clone, Debug)]
pub struct LogicalEvent {
    pub start_line: u64,
    pub line_count: u32,
    pub ts_ms: Option<i64>,
    pub severity: Severity,
    pub primary_body: String,
    pub full_text: Option<String>,
    pub is_multiline: bool,
    pub grep_matched: Option<bool>,
}

#[inline]
pub fn raw_line_matches_grep(clean: &[u8], parsed: &ParsedLine<'_>, pat: &[u8]) -> bool {
    if pat.is_empty() {
        return true;
    }
    crate::drain::contains_ascii_nocase(truncate_utf8_bytes(clean, MAX_EVENT_BYTES), pat)
        || crate::drain::contains_ascii_nocase(
            truncate_utf8_bytes(parsed.body_bytes(), MAX_EVENT_BYTES),
            pat,
        )
        || parsed.json_stack.as_ref().is_some_and(|st| {
            let keep = utf8_floor_boundary(st, st.len().min(MAX_EVENT_BYTES));
            crate::drain::contains_ascii_nocase(&st.as_bytes()[..keep], pat)
        })
}

pub(crate) enum LineShape<'a> {
    Empty,
    StandaloneHeader,
    AlwaysContinuation,
    Other(&'a [u8]),
}

const HDR_PFX: &[&[u8]] =
    &[b"ERROR ", b"WARN ", b"WARNING ", b"INFO ", b"FATAL ", b"CRITICAL ", b"DEBUG ", b"TRACE "];
const BRK_LVL: &[&[u8]] = &[b"[INFO]", b"[WARN]", b"[ERROR]", b"[DEBUG]", b"[TRACE]", b"[FATAL]"];
const CONT_PFX: &[&[u8]] = &[
    b"Caused by:",
    b"Suppressed:",
    b"During handling of the above exception",
    b"The above exception was the direct cause",
    b"stack backtrace:",
    b"goroutine ",
    b"[signal SIG",
    b"[signal 0x",
    b"DETAIL:",
    b"HINT:",
    b"CONTEXT:",
    b"note: run with `RUST_BACKTRACE",
];

#[inline]
fn is_standalone_header_trimmed(line: &[u8], trimmed: &[u8]) -> bool {
    if trimmed.starts_with(b"{") && trimmed.ends_with(b"}") {
        return true;
    }
    let c = trimmed.strip_prefix(b"[").unwrap_or(trimmed);
    let iso = c.len() >= 19
        && matches!(c[4], b'-' | b'/')
        && c[4] == c[7]
        && matches!(c[10], b'T' | b' ' | b't')
        && c[13] == b':'
        && c[..4].iter().all(u8::is_ascii_digit);
    let glog = c.len() >= 14
        && matches!(c[0], b'I' | b'W' | b'E' | b'F')
        && (c[5], c[8]) == (b' ', b':')
        && c[1..5].iter().all(u8::is_ascii_digit);
    iso || glog
        || (!matches!(line.first(), Some(b' ' | b'\t'))
            && (starts_with_any(trimmed, HDR_PFX) || starts_with_any(trimmed, BRK_LVL)))
}

#[inline]
pub(crate) fn skip_leading_ansi(mut s: &[u8]) -> &[u8] {
    while s.first() == Some(&0x1b) {
        if s.get(1) == Some(&b'[') {
            let mut i = 2usize;
            while i < s.len() && !(0x40..=0x7e).contains(&s[i]) {
                i += 1;
            }
            if i < s.len() {
                s = &s[i + 1..];
                continue;
            }
        }
        break;
    }
    s
}

#[inline]
pub(crate) fn classify_line_shape(raw_line: &[u8]) -> LineShape<'_> {
    if is_effectively_empty_line(raw_line) {
        return LineShape::Empty;
    }
    let line = skip_leading_ansi(raw_line);
    let trimmed = line.trim_ascii_start();
    if is_standalone_header_trimmed(line, trimmed) {
        return LineShape::StandaloneHeader;
    }
    if matches!(line.first(), Some(b' ' | b'\t')) {
        return if !starts_with_any(trimmed, BRK_LVL) {
            LineShape::AlwaysContinuation
        } else {
            LineShape::Other(trimmed)
        };
    }
    if starts_with_any(trimmed, CONT_PFX) || is_python_exception_line_prefix(trimmed) {
        return LineShape::AlwaysContinuation;
    }
    LineShape::Other(trimmed)
}

#[inline]
fn looks_like_go_func_frame(trimmed: &[u8]) -> bool {
    if let Some(after_cb) = trimmed.strip_prefix(b"created by ") {
        let sym = &after_cb
            [..after_cb.iter().position(u8::is_ascii_whitespace).unwrap_or(after_cb.len())];
        return sym.len() >= 3
            && sym[0].is_ascii_alphabetic()
            && memchr::memchr(b'.', sym).is_some()
            && sym.iter().all(|&b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'_' | b'.' | b'/' | b'-' | b'*' | b'%' | b'(' | b')' | b'[' | b']'
                    )
            });
    }
    if !trimmed.ends_with(b")") {
        return false;
    }
    if trimmed.starts_with(b"panic(") {
        return true;
    }
    let (mut i, mut saw_dot, mut arg_open) = (0usize, false, None);
    while i < trimmed.len() {
        let b = trimmed[i];
        if b == b'.' {
            saw_dot = true;
            i += 1;
            if trimmed.get(i) == Some(&b'(') {
                let Some(rel_close) = memchr::memchr(b')', &trimmed[i + 1..]) else { return false };
                let recv = &trimmed[i + 1..i + 1 + rel_close];
                if recv.is_empty()
                    || !recv.iter().all(|&rb| {
                        rb.is_ascii_alphanumeric()
                            || matches!(rb, b'_' | b'*' | b'[' | b']' | b'.' | b'/' | b'%')
                    })
                {
                    return false;
                }
                i += 2 + rel_close;
            }
            continue;
        }
        if b == b'(' {
            arg_open = Some(i);
            break;
        }
        if !(b.is_ascii_alphanumeric()
            || matches!(b, b'_' | b'/' | b'-' | b'[' | b']' | b'*' | b'%'))
        {
            return false;
        }
        i += 1;
    }
    arg_open.is_some_and(|open_p| open_p >= 3 && saw_dot && trimmed[0].is_ascii_alphabetic())
}

/// Pure stateless check for continuation lines without requiring previous-line context.
#[inline]
pub fn is_continuation_raw_line(raw_line: &[u8]) -> bool {
    matches!(classify_line_shape(raw_line), LineShape::AlwaysContinuation)
}

/// Shared predicate: can a single blank line (`""`) immediately after `raw_line` bridge a stack dump?
#[inline]
pub fn line_can_bridge_blank(raw_line: &[u8]) -> bool {
    if raw_line.len() + 1 >= MAX_EVENT_BYTES {
        return false;
    }
    if F_PANIC_COLON.find(raw_line).is_some() || F_FATAL_COLON.find(raw_line).is_some() {
        return true;
    }
    let tr = raw_line.trim_ascii_start();
    tr.starts_with(b"[signal SIG")
        || tr.starts_with(b"[signal 0x")
        || (tr.starts_with(b"{") && JSON_STACK_KEYS.iter().any(|f| f.find(tr).is_some()))
}

#[inline]
fn trim_trailing_ansi(mut s: &[u8]) -> &[u8] {
    s = s.trim_ascii_end();
    while s.last() == Some(&b'm') {
        let floor = s.len().saturating_sub(16);
        let mut i = s.len() - 1;
        while i > floor && (s[i - 1].is_ascii_digit() || s[i - 1] == b';') {
            i -= 1;
        }
        if i >= 2 && s[i - 1] == b'[' && s[i - 2] == 0x1b {
            s = s[..i - 2].trim_ascii_end();
            continue;
        }
        break;
    }
    s
}

/// Context-aware continuation check shared identically by `EventStitcher` and `slicer`.
#[inline]
fn raw_prev_has_py_tb_hdr(p: &[u8]) -> bool {
    if has_py_tb_hdr_bytes(p) {
        return true;
    }
    if memchr::memchr(0x1b, p).is_none() && memchr::memchr(b'\\', p).is_none() {
        return false;
    }
    let mut scratch = Vec::new();
    let clean = strip_ansi(p, &mut scratch);
    let parsed = parse_line(clean);
    let body_str = match parsed.owned_body {
        Some(mut s) => {
            s.truncate(utf8_floor_boundary(&s, 4096));
            s
        }
        None => clamp_utf8(parsed.body, 4096),
    };
    has_py_tb_hdr(&body_str)
}

pub fn is_continuation_after(prev_raw_line: Option<&[u8]>, raw_line: &[u8]) -> bool {
    if matches!(raw_line.first(), Some(b'0'..=b'9' | b'<'))
        && !prev_raw_line.is_some_and(|p| trim_trailing_ansi(p).ends_with(b":"))
    {
        return false;
    }
    let trimmed = match classify_line_shape(raw_line) {
        LineShape::AlwaysContinuation => return true,
        LineShape::Empty | LineShape::StandaloneHeader => return false,
        LineShape::Other(tr) => tr,
    };
    let Some(p) = prev_raw_line.filter(|p| p.len() + 1 < MAX_EVENT_BYTES) else { return false };
    if looks_like_python_tb_final_line(raw_line) && raw_prev_has_py_tb_hdr(p) {
        return true;
    }
    let (head, tail) = if p.len() <= 512 { (p, p) } else { (&p[..256], &p[p.len() - 256..]) };
    let pt = trim_trailing_ansi(tail);
    if pt.ends_with(b":") {
        let head_panicked = F_PANICKED_AT.find(head).is_some()
            || (p.len() > 512 && F_PANICKED_AT.find(pt).is_some());
        if trimmed.starts_with(b"Traceback (most recent call last):") || head_panicked {
            return true;
        }
        if skip_leading_ansi(head).trim_ascii_start().starts_with(b"goroutine ")
            && pt.ends_with(b"]:")
        {
            return looks_like_go_func_frame(trimmed);
        }
    }
    head.starts_with(b"\t")
        && (F_GO_SRC.find(head).is_some() || (p.len() > 512 && F_GO_SRC.find(tail).is_some()))
        && looks_like_go_func_frame(trimmed)
}

fn is_python_exception_line_prefix(trimmed: &[u8]) -> bool {
    if !trimmed.first().is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_') {
        return false;
    }
    let head_len = trimmed
        .iter()
        .take(64)
        .take_while(|&&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
        .count();
    if head_len < 5 {
        return false;
    }
    let last_seg =
        trimmed[..head_len].rsplit(|&b| b == b'.').next().unwrap_or(&trimmed[..head_len]);
    let rest = skip_leading_ansi(&trimmed[head_len..]).trim_ascii_end();
    last_seg.first().is_some_and(u8::is_ascii_uppercase)
        && ends_with_any(
            last_seg,
            &[b"Error", b"Exception", b"Exit", b"Interrupt", b"Fault", b"Warning", b"Panic"],
        )
        && (rest.is_empty() || rest.starts_with(b":"))
}

#[inline]
pub(crate) fn looks_like_python_tb_final_line(raw: &[u8]) -> bool {
    let s = skip_leading_ansi(raw).trim_ascii_start();
    if is_python_exception_line_prefix(s) {
        return true;
    }
    if !s.first().is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_') {
        return false;
    }
    let head_len = s
        .iter()
        .take(96)
        .take_while(|&&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
        .count();
    if head_len < 3 {
        return false;
    }
    let last_seg = s[..head_len].rsplit(|&b| b == b'.').next().unwrap_or(&s[..head_len]);
    let rest = skip_leading_ansi(&s[head_len..]).trim_ascii_end();
    last_seg.first().is_some_and(u8::is_ascii_uppercase)
        && last_seg.iter().any(u8::is_ascii_lowercase)
        && (rest.is_empty() || rest.starts_with(b":"))
}

fn starts_with_any(hay: &[u8], prefixes: &[&[u8]]) -> bool {
    prefixes.iter().any(|p| hay.starts_with(p))
}

fn ends_with_any(hay: &[u8], suffixes: &[&[u8]]) -> bool {
    suffixes.iter().any(|s| hay.ends_with(s))
}

#[inline]
fn store_prev_line_sig(dst: &mut Vec<u8>, line: &[u8]) {
    dst.clear();
    if line.len() + 1 >= MAX_EVENT_BYTES {
        return;
    }
    if line.len() <= 512 {
        dst.extend_from_slice(line);
    } else {
        dst.extend_from_slice(&line[..256]);
        dst.push(b' ');
        dst.extend_from_slice(&line[line.len() - 256..]);
    }
}

pub struct EventStitcher {
    active: Option<LogicalEvent>,
    expect_python_exc_line: bool,
    can_absorb_continuations: bool,
    can_bridge_blank: bool,
    raw_span_bytes: usize,
    prev_line_buf: Vec<u8>,
    ansi_scratch: Vec<u8>,
}

impl Default for EventStitcher {
    fn default() -> Self {
        Self::new()
    }
}

impl EventStitcher {
    pub fn new() -> Self {
        Self {
            active: None,
            expect_python_exc_line: false,
            can_absorb_continuations: false,
            can_bridge_blank: false,
            raw_span_bytes: 0,
            prev_line_buf: Vec::with_capacity(513),
            ansi_scratch: Vec::with_capacity(512),
        }
    }

    #[inline]
    pub fn seed_prev_line(&mut self, raw_line: &[u8]) {
        store_prev_line_sig(&mut self.prev_line_buf, raw_line);
    }
    #[inline]
    pub fn clear_prev_line(&mut self) {
        self.prev_line_buf.clear();
    }
    #[inline]
    pub fn has_active(&self) -> bool {
        self.active.is_some()
    }
    #[inline]
    pub fn active_start_line(&self) -> Option<u64> {
        self.active.as_ref().map(|e| e.start_line)
    }
    #[inline]
    pub fn clear_active(&mut self) {
        let _ = self.finish();
        self.can_bridge_blank = false;
    }
    #[inline]
    pub fn reset(&mut self) {
        let _ = self.finish();
        self.can_bridge_blank = false;
    }

    #[inline(always)]
    pub fn would_continue_or_shape(&self, raw_line: &[u8]) -> bool {
        if self.prev_line_buf.is_empty()
            && !self.expect_python_exc_line
            && matches!(raw_line.first(), Some(b'0'..=b'9' | b'{' | b'<'))
        {
            return false;
        }
        is_effectively_empty_line(raw_line)
            || is_continuation_after(
                (!self.prev_line_buf.is_empty()).then_some(self.prev_line_buf.as_slice()),
                raw_line,
            )
            || (self.expect_python_exc_line && looks_like_python_tb_final_line(raw_line))
    }

    #[inline]
    pub fn push_line(&mut self, line_no: u64, raw_line: &[u8]) -> Option<LogicalEvent> {
        self.push_line_ex(line_no, raw_line, None, false)
    }

    #[inline]
    pub fn push_line_with_grep(
        &mut self,
        line_no: u64,
        line: &[u8],
        grep_pat: Option<&[u8]>,
    ) -> Option<LogicalEvent> {
        self.push_line_ex(line_no, line, grep_pat, false)
    }

    pub fn push_line_ex(
        &mut self,
        line_no: u64,
        line: &[u8],
        grep_pat: Option<&[u8]>,
        no_ansi: bool,
    ) -> Option<LogicalEvent> {
        let is_blank = if no_ansi {
            line.iter().all(u8::is_ascii_whitespace)
        } else {
            is_effectively_empty_line(line)
        };
        if is_blank {
            self.prev_line_buf.clear();
            if self.can_absorb_continuations
                && let Some(ref mut cur) = self.active
                && (cur.line_count > 1 || self.can_bridge_blank)
                && (cur.line_count as usize) < MAX_CONTINUATION_LINES
                && self.raw_span_bytes + line.len() < MAX_EVENT_BYTES
            {
                cur.line_count += 1;
                self.raw_span_bytes += line.len() + 1;
                return None;
            }
            let out = self.finish();
            self.can_bridge_blank = false;
            return out;
        }

        let is_cont_shape = is_continuation_after(
            (!self.prev_line_buf.is_empty()).then_some(self.prev_line_buf.as_slice()),
            line,
        ) || (self.expect_python_exc_line
            && looks_like_python_tb_final_line(line));
        let cont = self.active.is_some() && self.can_absorb_continuations && is_cont_shape;
        store_prev_line_sig(&mut self.prev_line_buf, line);

        if cont {
            let cur = self.active.as_mut().unwrap();
            if (cur.line_count as usize) < MAX_CONTINUATION_LINES
                && self.raw_span_bytes + line.len() < MAX_EVENT_BYTES
            {
                self.raw_span_bytes += line.len() + 1;
                let clean = if no_ansi { line } else { strip_ansi(line, &mut self.ansi_scratch) };
                let clean_s = clamp_utf8(clean, 2048);
                let trimmed = clean_s.trim();
                cur.line_count += 1;
                cur.is_multiline = true;
                if has_py_tb_hdr(trimmed) {
                    self.expect_python_exc_line = true;
                }
                let pb_prev = cur.primary_body.len();
                if is_python_exception_line_prefix(trimmed.as_bytes())
                    || (self.expect_python_exc_line
                        && looks_like_python_tb_final_line(trimmed.as_bytes()))
                {
                    cur.severity = cur.severity.max(Severity::Error);
                    if cur.primary_body.starts_with("Traceback (most recent call last)")
                        && F_ARROW.find(cur.primary_body.as_bytes()).is_none()
                    {
                        cur.primary_body.push_str(" -> ");
                        cur.primary_body.push_str(trimmed);
                    }
                    self.expect_python_exc_line = false;
                } else if starts_with_any(
                    trimmed.as_bytes(),
                    &[b"File \"", b"at ", b"goroutine ", b"panic(", b"[signal SIG", b"[signal 0x"],
                ) {
                    cur.severity = cur.severity.max(Severity::Error);
                }
                let pb_grew = cur.primary_body.len() > pb_prev;
                let full = cur.full_text.get_or_insert_with(|| cur.primary_body.clone());
                let ft_prev = full.len();
                if full.len() < MAX_EVENT_BYTES {
                    full.push('\n');
                    let rem = MAX_EVENT_BYTES - full.len();
                    full.push_str(
                        &clean_s[..utf8_floor_boundary(&clean_s, clean_s.len().min(rem))],
                    );
                }
                let ft_grew = full.len() > ft_prev;
                if let Some(p) = grep_pat
                    && cur.grep_matched == Some(false)
                {
                    let back = p.len().saturating_sub(1);
                    let hit = p.is_empty()
                        || crate::drain::contains_ascii_nocase(
                            truncate_utf8_bytes(clean, MAX_EVENT_BYTES),
                            p,
                        )
                        || (ft_grew
                            && cur.full_text.as_ref().is_some_and(|ft| {
                                crate::drain::contains_ascii_nocase(
                                    &ft.as_bytes()[ft_prev.saturating_sub(back)..],
                                    p,
                                )
                            }))
                        || (pb_grew
                            && crate::drain::contains_ascii_nocase(
                                &cur.primary_body.as_bytes()[pb_prev.saturating_sub(back)..],
                                p,
                            ));
                    if hit {
                        cur.grep_matched = Some(true);
                    }
                }
                return None;
            }
        }

        let flushed = self.active.take();
        self.expect_python_exc_line = false;
        let under_cap = line.len() + 1 < MAX_EVENT_BYTES;
        self.can_absorb_continuations = !is_cont_shape && under_cap;
        self.raw_span_bytes = line.len() + 1;

        let clean = if no_ansi { line } else { strip_ansi(line, &mut self.ansi_scratch) };
        let parsed: ParsedLine<'_> = parse_line(clean);
        let grep_matched = grep_pat.map(|p| raw_line_matches_grep(clean, &parsed, p));
        let keep_long = parsed.json_stack.is_none() && parsed.body_bytes().len() > 4096;
        let long_full = keep_long.then(|| match parsed.owned_body {
            Some(ref s) => s[..utf8_floor_boundary(s, MAX_EVENT_BYTES)].to_owned(),
            None => clamp_utf8(parsed.body, MAX_EVENT_BYTES),
        });
        let body_str = match parsed.owned_body {
            Some(mut s) => {
                s.truncate(utf8_floor_boundary(&s, 4096));
                s
            }
            None => clamp_utf8(parsed.body, 4096),
        };
        if self.can_absorb_continuations && has_py_tb_hdr(&body_str) {
            self.expect_python_exc_line = true;
        }
        let (full_text, is_multiline) = match parsed.json_stack {
            Some(st) => (Some(join_json_stack(&body_str, &st)), true),
            None => (long_full, false),
        };
        self.can_bridge_blank = under_cap && line_can_bridge_blank(clean);
        self.active = Some(LogicalEvent {
            start_line: line_no,
            line_count: 1,
            ts_ms: parsed.ts_ms,
            severity: parsed.severity,
            primary_body: body_str,
            full_text,
            is_multiline,
            grep_matched,
        });
        flushed
    }

    pub fn finish(&mut self) -> Option<LogicalEvent> {
        self.expect_python_exc_line = false;
        self.can_absorb_continuations = false;
        self.raw_span_bytes = 0;
        self.prev_line_buf.clear();
        self.active.take()
    }
}

pub fn utf8_floor_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

pub fn truncate_utf8_bytes(bytes: &[u8], max_bytes: usize) -> &[u8] {
    if bytes.len() <= max_bytes {
        return bytes;
    }
    match core::str::from_utf8(&bytes[..max_bytes]) {
        Ok(_) => &bytes[..max_bytes],
        Err(e) if e.error_len().is_none() => &bytes[..e.valid_up_to()],
        Err(_) => {
            let (mut cut, min_back) = (max_bytes, max_bytes.saturating_sub(3));
            while cut > min_back && (bytes[cut] & 0xC0) == 0x80 {
                cut -= 1;
            }
            if cut < max_bytes {
                let seq = match bytes[cut] {
                    0xC2..=0xDF => 2,
                    0xE0..=0xEF => 3,
                    0xF0..=0xF4 => 4,
                    _ => 0,
                };
                if seq > max_bytes - cut
                    && bytes.get(cut..cut + seq).is_some_and(|s| core::str::from_utf8(s).is_ok())
                {
                    return &bytes[..cut];
                }
            }
            &bytes[..max_bytes]
        }
    }
}

pub fn clamp_utf8(bytes: &[u8], max_bytes: usize) -> String {
    let t = truncate_utf8_bytes(bytes, max_bytes);
    core::str::from_utf8(t).map_or_else(|_| String::from_utf8_lossy(t).into_owned(), str::to_string)
}
