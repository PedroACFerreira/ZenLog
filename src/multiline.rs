//! Multi-line traceback, panic, and structured error stitcher.
//! Keeps Python exceptions, Rust panics/backtraces, Go goroutine dumps, Java/Node stack frames,
//! and indented error payloads intact as single logical events while capping memory strictly.

use std::sync::LazyLock;

use memchr::memmem::Finder;

use crate::simd::{ParsedLine, Severity, parse_line, strip_ansi};

pub const MAX_EVENT_BYTES: usize = 32 * 1024;
pub const MAX_CONTINUATION_LINES: usize = 96;

static F_PANIC_COLON: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(b"panic:"));
static F_FATAL_COLON: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(b"fatal error:"));
static F_PANICKED_AT: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(b"panicked at "));
static F_GO_SRC: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(b".go:"));
static F_TB_HDR: LazyLock<Finder<'static>> =
    LazyLock::new(|| Finder::new(b"Traceback (most recent call last):"));
static F_ARROW: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(b" -> "));
static F_J_STACK: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(b"\"stack\""));
static F_J_STACKTRACE: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(b"\"stacktrace\""));
static F_J_STACK_TRACE: LazyLock<Finder<'static>> =
    LazyLock::new(|| Finder::new(b"\"stack_trace\""));
static F_J_TRACEBACK: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(b"\"traceback\""));
static F_J_EXC_INFO: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(b"\"exc_info\""));
static F_J_BACKTRACE: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(b"\"backtrace\""));

#[inline]
pub fn contains_traceback_header(b: &[u8]) -> bool {
    b.len() >= 34 && F_TB_HDR.find(b).is_some()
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
    let clean_cap = truncate_utf8_bytes(clean, MAX_EVENT_BYTES);
    let body_cap = truncate_utf8_bytes(parsed.body_bytes(), MAX_EVENT_BYTES);
    crate::drain::contains_ascii_nocase(clean_cap, pat)
        || crate::drain::contains_ascii_nocase(body_cap, pat)
        || parsed.json_stack.as_ref().is_some_and(|st| {
            let keep = utf8_floor_boundary(st, st.len().min(MAX_EVENT_BYTES));
            crate::drain::contains_ascii_nocase(&st.as_bytes()[..keep], pat)
        })
}

#[inline]
fn is_standalone_header(line: &[u8]) -> bool {
    let trimmed = trim_start(line);
    if trimmed.starts_with(b"{") && trimmed.ends_with(b"}") {
        return true;
    }
    let cand = trimmed.strip_prefix(b"[").unwrap_or(trimmed);
    // ISO-8601 (`2026-12-29T12:00:00`) or Go stdlib log (`2026/12/29 12:00:00`)
    if cand.len() >= 19
        && cand[0..4].iter().all(u8::is_ascii_digit)
        && ((cand[4] == b'-' && cand[7] == b'-') || (cand[4] == b'/' && cand[7] == b'/'))
        && matches!(cand[10], b'T' | b' ' | b't')
        && cand[13] == b':'
    {
        return true;
    }
    // glog header (`I1229 12:00:00` / `E1229 12:00:00`)
    if cand.len() >= 14
        && matches!(cand[0], b'I' | b'W' | b'E' | b'F')
        && cand[1..5].iter().all(u8::is_ascii_digit)
        && cand[5] == b' '
        && cand[8] == b':'
    {
        return true;
    }
    // Unindented leading severity header (`ERROR ...`, `[ERROR] ...`, etc.)
    if !matches!(line.first(), Some(b' ' | b'\t'))
        && starts_with_any(
            trimmed,
            &[
                b"ERROR ",
                b"WARN ",
                b"WARNING ",
                b"INFO ",
                b"FATAL ",
                b"CRITICAL ",
                b"DEBUG ",
                b"TRACE ",
                b"[ERROR]",
                b"[WARN]",
                b"[INFO]",
                b"[FATAL]",
                b"[DEBUG]",
                b"[TRACE]",
            ],
        )
    {
        return true;
    }
    false
}

/// Strict recognizer for unindented Go goroutine stack function frames:
/// e.g. `main.main()`, `main.handle(0xc000)`, `main.(*Server).Serve(...)`, `net/http.(*conn).serve(...)`,
/// or `created by net/http.(*Server).Serve in goroutine 1`.
/// Rejects log messages like `ERROR payment failed (code 5)` (spaces before `(`, no package `.`).
#[inline]
fn looks_like_go_func_frame(trimmed: &[u8]) -> bool {
    if let Some(after_cb) = trimmed.strip_prefix(b"created by ") {
        let sym_end =
            after_cb.iter().position(|&b| b.is_ascii_whitespace()).unwrap_or(after_cb.len());
        let sym = &after_cb[..sym_end];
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
    // Built-in Go runtime `panic({...})` frame has no package dot!
    if trimmed.starts_with(b"panic(") {
        return true;
    }
    // Find the argument-list `(` (skipping receiver `(*Type)` if present right after `.`)
    let mut i = 0usize;
    let mut saw_dot = false;
    let mut arg_open = None;
    while i < trimmed.len() {
        let b = trimmed[i];
        if b == b'.' {
            saw_dot = true;
            i += 1;
            // Optional Go pointer receiver `.(*Type)`
            if trimmed.get(i) == Some(&b'(') {
                if let Some(rel_close) = memchr::memchr(b')', &trimmed[i + 1..]) {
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
                    continue;
                }
                return false;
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
    let Some(open_p) = arg_open else {
        return false;
    };
    open_p >= 3 && saw_dot && trimmed[0].is_ascii_alphabetic()
}

/// Pure stateless check for continuation lines without requiring previous-line context.
#[inline]
pub fn is_continuation_raw_line(raw_line: &[u8]) -> bool {
    let line = raw_line;
    if line.is_empty() || is_standalone_header(line) {
        return false;
    }

    let trimmed = trim_start(line);
    if matches!(line[0], b' ' | b'\t') {
        if trimmed.is_empty() {
            return false;
        }
        if starts_with_any(
            trimmed,
            &[b"[INFO]", b"[WARN]", b"[ERROR]", b"[DEBUG]", b"[TRACE]", b"[FATAL]"],
        ) {
            return false;
        }
        return true;
    }

    starts_with_any(
        trimmed,
        &[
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
        ],
    ) || is_python_exception_summary_line(trimmed)
}

/// Shared predicate: can a single blank line (`""`) immediately after `raw_line`
/// bridge into a multi-line stack dump (Go `panic:` / `[signal ...]` or JSON `"stack*"` / `"traceback"` / `"exc_info"`)?
#[inline]
pub fn line_can_bridge_blank(raw_line: &[u8]) -> bool {
    let line = raw_line;
    if line.len() + 1 >= MAX_EVENT_BYTES {
        return false;
    }
    if F_PANIC_COLON.find(line).is_some() || F_FATAL_COLON.find(line).is_some() {
        return true;
    }
    let tr = trim_start(line);
    if tr.starts_with(b"[signal SIG") || tr.starts_with(b"[signal 0x") {
        return true;
    }
    tr.starts_with(b"{")
        && (F_J_STACK.find(tr).is_some()
            || F_J_STACKTRACE.find(tr).is_some()
            || F_J_STACK_TRACE.find(tr).is_some()
            || F_J_TRACEBACK.find(tr).is_some()
            || F_J_EXC_INFO.find(tr).is_some()
            || F_J_BACKTRACE.find(tr).is_some())
}

/// Context-aware continuation check shared identically by `EventStitcher` and `slicer::align_chunk_slice`:
/// also stitches Rust 1.73+ unindented panic payload lines (`panicked at ...:\n<payload>`),
/// Go unindented stack function lines (`goroutine 1 [running]:\nmain.main()` or `\t/a.go:5\npkg.Fn()`),
/// and `Traceback (most recent call last):` lines immediately following a `...:` error header.
#[inline]
pub fn is_continuation_after(prev_raw_line: Option<&[u8]>, raw_line: &[u8]) -> bool {
    if is_continuation_raw_line(raw_line) {
        return true;
    }
    let line = raw_line;
    if line.is_empty() || is_standalone_header(line) {
        return false;
    }
    let Some(prev_no_cr) = prev_raw_line else {
        return false;
    };
    if prev_no_cr.len() + 1 >= MAX_EVENT_BYTES {
        return false;
    }
    let mut sig_buf = [0u8; 513];
    let prev: &[u8] = if prev_no_cr.len() <= 512 {
        prev_no_cr
    } else {
        sig_buf[..256].copy_from_slice(&prev_no_cr[..256]);
        sig_buf[256] = b' ';
        sig_buf[257..513].copy_from_slice(&prev_no_cr[prev_no_cr.len() - 256..]);
        &sig_buf
    };
    let pt = trim_end_ws(prev);
    let trimmed = trim_start(line);
    if pt.ends_with(b":") {
        if trimmed.starts_with(b"Traceback (most recent call last):") {
            return true;
        }
        if F_PANICKED_AT.find(pt).is_some() {
            return true;
        }
        // Go goroutine header followed by unindented function frame (`main.main()`, `pkg.Fn(...)`)
        if trim_start(pt).starts_with(b"goroutine ") && pt.ends_with(b"]:") {
            return looks_like_go_func_frame(trimmed);
        }
    }
    // Go tab-indented `.go:` source line followed by the next unindented Go function frame or `created by`
    if prev.starts_with(b"\t") && F_GO_SRC.find(prev).is_some() {
        return looks_like_go_func_frame(trimmed);
    }
    false
}

fn is_python_exception_line_prefix(trimmed: &[u8]) -> bool {
    let head_len = trimmed
        .iter()
        .take(64)
        .take_while(|&&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
        .count();
    if head_len < 5 {
        return false;
    }
    let head = &trimmed[..head_len];
    let last_seg = head.rsplit(|&b| b == b'.').next().unwrap_or(head);
    if !last_seg.first().is_some_and(u8::is_ascii_uppercase) {
        return false;
    }
    let has_exc_suffix = ends_with_any(
        last_seg,
        &[b"Error", b"Exception", b"Exit", b"Interrupt", b"Fault", b"Warning", b"Panic"],
    );
    has_exc_suffix && trimmed.get(head_len).is_none_or(|&b| b == b':')
}

fn is_python_exception_summary_line(trimmed: &[u8]) -> bool {
    is_python_exception_line_prefix(trimmed)
}

fn trim_start(b: &[u8]) -> &[u8] {
    let p = b.iter().position(|x| !x.is_ascii_whitespace()).unwrap_or(b.len());
    &b[p..]
}

fn trim_end_ws(mut b: &[u8]) -> &[u8] {
    while let Some(&last) = b.last() {
        if last.is_ascii_whitespace() {
            b = &b[..b.len() - 1];
        } else {
            break;
        }
    }
    b
}

fn starts_with_any(hay: &[u8], prefixes: &[&[u8]]) -> bool {
    prefixes.iter().any(|p| hay.starts_with(p))
}

fn ends_with_any(hay: &[u8], suffixes: &[&[u8]]) -> bool {
    suffixes.iter().any(|s| hay.ends_with(s))
}

#[inline]
fn store_prev_line_sig(dst: &mut Vec<u8>, raw_line: &[u8]) {
    let line = raw_line;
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
            prev_line_buf: Vec::with_capacity(512),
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
    pub fn would_continue_or_shape(&self, raw_line: &[u8]) -> bool {
        raw_line.is_empty()
            || is_continuation_after(
                (!self.prev_line_buf.is_empty()).then_some(self.prev_line_buf.as_slice()),
                raw_line,
            )
            || (self.expect_python_exc_line
                && is_python_exception_line_prefix(trim_start(raw_line)))
    }

    #[inline]
    pub fn active_start_line(&self) -> Option<u64> {
        self.active.as_ref().map(|e| e.start_line)
    }

    #[inline]
    pub fn clear_active(&mut self) {
        self.active = None;
        self.expect_python_exc_line = false;
        self.can_absorb_continuations = false;
        self.can_bridge_blank = false;
        self.raw_span_bytes = 0;
        self.prev_line_buf.clear();
    }

    #[inline]
    pub fn push_line(&mut self, line_no: u64, raw_line: &[u8]) -> Option<LogicalEvent> {
        self.push_line_with_grep(line_no, raw_line, None)
    }

    pub fn push_line_with_grep(
        &mut self,
        line_no: u64,
        raw_line: &[u8],
        grep_pat: Option<&[u8]>,
    ) -> Option<LogicalEvent> {
        let line = raw_line;
        if line.is_empty() {
            self.prev_line_buf.clear();
            if self.can_absorb_continuations
                && let Some(ref mut cur) = self.active
                && (cur.is_multiline || self.can_bridge_blank)
                && (cur.line_count as usize) < MAX_CONTINUATION_LINES
                && self.raw_span_bytes < MAX_EVENT_BYTES
            {
                cur.line_count += 1;
                self.raw_span_bytes += 1;
                return None;
            }
            let out = self.active.take();
            self.can_absorb_continuations = false;
            self.can_bridge_blank = false;
            self.raw_span_bytes = 0;
            self.expect_python_exc_line = false;
            return out;
        }

        let is_cont_shape = is_continuation_after(
            (!self.prev_line_buf.is_empty()).then_some(self.prev_line_buf.as_slice()),
            line,
        ) || (self.expect_python_exc_line
            && is_python_exception_line_prefix(trim_start(line)));
        let cont = self.active.is_some() && self.can_absorb_continuations && is_cont_shape;

        store_prev_line_sig(&mut self.prev_line_buf, line);

        if cont {
            let cur = self.active.as_mut().unwrap();
            if (cur.line_count as usize) < MAX_CONTINUATION_LINES
                && self.raw_span_bytes + raw_line.len() < MAX_EVENT_BYTES
            {
                self.raw_span_bytes += raw_line.len() + 1;
                let clean = strip_ansi(line, &mut self.ansi_scratch);
                let clean_s = clamp_utf8(clean, 2048);
                let trimmed = clean_s.trim();
                cur.line_count += 1;
                cur.is_multiline = true;

                if contains_traceback_header(trimmed.as_bytes()) {
                    self.expect_python_exc_line = true;
                }
                if is_python_exception_line_prefix(trimmed.as_bytes()) {
                    if cur.severity < Severity::Error {
                        cur.severity = Severity::Error;
                    }
                    if cur.primary_body.starts_with("Traceback (most recent call last)")
                        && F_ARROW.find(cur.primary_body.as_bytes()).is_none()
                    {
                        cur.primary_body.push_str(" -> ");
                        cur.primary_body.push_str(trimmed);
                    }
                    self.expect_python_exc_line = false;
                } else if (trimmed.starts_with("File \"")
                    || trimmed.starts_with("at ")
                    || trimmed.starts_with("goroutine ")
                    || trimmed.starts_with("panic(")
                    || trimmed.starts_with("[signal SIG")
                    || trimmed.starts_with("[signal 0x"))
                    && cur.severity < Severity::Error
                {
                    cur.severity = Severity::Error;
                }
                if line_can_bridge_blank(clean) {
                    self.can_bridge_blank = true;
                }

                let full = cur.full_text.get_or_insert_with(|| cur.primary_body.clone());
                if full.len() < MAX_EVENT_BYTES {
                    full.push('\n');
                    let rem = MAX_EVENT_BYTES - full.len();
                    full.push_str(
                        &clean_s[..utf8_floor_boundary(&clean_s, clean_s.len().min(rem))],
                    );
                }
                if let Some(p) = grep_pat
                    && cur.grep_matched == Some(false)
                {
                    let cont_cap = truncate_utf8_bytes(clean, MAX_EVENT_BYTES);
                    if crate::drain::contains_ascii_nocase(cont_cap, p)
                        || crate::drain::contains_ascii_nocase(cur.primary_body.as_bytes(), p)
                        || cur
                            .full_text
                            .as_ref()
                            .is_some_and(|ft| crate::drain::contains_ascii_nocase(ft.as_bytes(), p))
                    {
                        cur.grep_matched = Some(true);
                    }
                }
                return None;
            }
        }

        let flushed = self.active.take();
        self.expect_python_exc_line = false;
        let under_event_cap = line.len() + 1 < MAX_EVENT_BYTES;
        // CRITICAL for parallel `pread` bijection on 3,000+ goroutine dumps and >=32 KiB lines:
        // overflow continuation lines (`is_cont_shape == true`) or single lines already filling `MAX_EVENT_BYTES`
        // MUST NOT start absorbing continuations!
        self.can_absorb_continuations = !is_cont_shape && under_event_cap;
        self.raw_span_bytes = raw_line.len() + 1;

        let clean = strip_ansi(line, &mut self.ansi_scratch);
        let can_bridge = under_event_cap && line_can_bridge_blank(clean);
        let parsed: ParsedLine<'_> = parse_line(clean);
        let grep_matched = grep_pat.map(|p| raw_line_matches_grep(clean, &parsed, p));
        let body_str = clamp_utf8(parsed.body_bytes(), 4096);
        if contains_traceback_header(body_str.as_bytes()) {
            self.expect_python_exc_line = true;
        }

        let (full_text, is_multiline) = match parsed.json_stack {
            Some(st) => {
                let mut f = body_str.clone();
                f.push('\n');
                let keep =
                    utf8_floor_boundary(&st, st.len().min(MAX_EVENT_BYTES.saturating_sub(f.len())));
                f.push_str(&st[..keep]);
                (Some(f), true)
            }
            None if grep_pat.is_none() && parsed.body_bytes().len() > 4096 => {
                (Some(clamp_utf8(parsed.body_bytes(), MAX_EVENT_BYTES)), false)
            }
            None => (None, false),
        };
        self.can_bridge_blank = is_multiline || can_bridge;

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

pub fn utf8_floor_boundary_pub(s: &str, idx: usize) -> usize {
    utf8_floor_boundary(s, idx)
}

fn utf8_floor_boundary(s: &str, mut idx: usize) -> usize {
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
            let mut cut = max_bytes;
            let min_back = max_bytes.saturating_sub(3);
            while cut > min_back && (bytes[cut] & 0xC0) == 0x80 {
                cut -= 1;
            }
            if cut < max_bytes {
                let seq_len = match bytes[cut] {
                    0xC2..=0xDF => 2,
                    0xE0..=0xEF => 3,
                    0xF0..=0xF4 => 4,
                    _ => 0,
                };
                if seq_len > max_bytes - cut
                    && bytes.len() >= cut + seq_len
                    && core::str::from_utf8(&bytes[cut..cut + seq_len]).is_ok()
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
    match core::str::from_utf8(t) {
        Ok(s) => s.to_string(),
        Err(_) => String::from_utf8_lossy(t).into_owned(),
    }
}
