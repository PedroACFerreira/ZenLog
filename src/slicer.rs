//! `Chunk-0` bandwidth-probed parallel `pread` file slicer (`< 12 MiB` Peak RSS).
//! Never uses `mmap` on target log files, making `SIGBUS` impossible even under live truncation.
//! Partitions `[1..total_chunks]` into at most `max_threads` contiguous worker stripes so at most
//! `1 + max_threads` `DrainState` instances exist in RAM simultaneously, even on 100 GiB logs.

use std::{
    fs::File,
    io,
    path::Path,
    thread,
    time::{Duration, Instant},
};

use crate::{
    multiline::{EventStitcher, MAX_EVENT_BYTES, is_continuation_after},
    sys::{FileStamp, pread_full, reopen_for_worker},
};

pub const CHUNK_BYTES: usize = 256 * 1024;
pub const OVERLAP_BYTES: usize = 256 * 1024;
const LOOKBEHIND_BYTES: usize = 68 * 1024;
const MIN_PARALLEL_BYTES: u64 = 1024 * 1024; // >= 1 MiB
const HELPER_WAKE_COST: Duration = Duration::from_micros(120);

pub fn max_worker_threads() -> usize {
    crate::sys::effective_worker_threads(4, 4)
}

#[derive(Clone, Copy, Debug)]
pub struct SlicedWindow<'a> {
    pub chunk_idx: usize,
    pub total_chunks: usize,
    pub start_byte_offset: u64,
    pub lookbehind_bytes: &'a [u8],
    pub preceding_line: Option<&'a [u8]>,
    pub raw_owned_bytes: &'a [u8],
    pub raw_start_offset: u64,
    pub logical_bytes: &'a [u8],
}

#[inline]
fn preceding_line_in_buf(full_buf: &[u8], line_abs_start: usize) -> Option<&[u8]> {
    if line_abs_start == 0 || full_buf.get(line_abs_start - 1) != Some(&b'\n') {
        return None;
    }
    let before = &full_buf[..line_abs_start - 1];
    let p_start = memchr::memrchr(b'\n', before).map_or(0, |p| p + 1);
    let raw = &before[p_start..];
    Some(raw.strip_suffix(b"\r").unwrap_or(raw))
}

fn find_first_owned_event_start(
    full_buf: &[u8],
    look_len: usize,
    raw_len: usize,
    first_aligned: usize,
    look_starts_at_bof: bool,
) -> usize {
    let lb_first = if look_starts_at_bof || look_len == 0 {
        0
    } else {
        // When `lookbehind` has NO `\n` at all (e.g. a 126 KiB single line spanning across `look_len`),
        // start at `look_len + first_aligned` (the first true `\n` boundary) — NEVER mid-line at `look_len`!
        memchr::memchr(b'\n', &full_buf[..look_len]).map_or(look_len + first_aligned, |p| p + 1)
    };
    let mut stitcher = EventStitcher::new();
    let mut pos = lb_first;
    let limit = look_len + raw_len;
    // Only seed `prev_line` (skipping `pos..pos+d` as context) when the partial line `0..pos-1`
    // is `< MAX_EVENT_BYTES` (`look_len - pos > MAX_EVENT_BYTES`, so no event starting at `pos`
    // could still be active at `look_len`). When `pos >= MAX_EVENT_BYTES`, the preceding line had
    // `>= 32,767` bytes (`under_event_cap == false`), so sequential `EventStitcher` at `pos` is 100% fresh!
    if !look_starts_at_bof
        && pos < MAX_EVENT_BYTES
        && pos < look_len
        && let Some(d) = memchr::memchr(b'\n', &full_buf[pos..look_len])
    {
        let sl0 = full_buf[pos..pos + d].strip_suffix(b"\r").unwrap_or(&full_buf[pos..pos + d]);
        stitcher.seed_prev_line(sl0);
        pos += d + 1;
    }
    while pos < full_buf.len() {
        let (line_end, next_pos) = match memchr::memchr(b'\n', &full_buf[pos..]) {
            Some(d) => (pos + d, pos + d + 1),
            None => (full_buf.len(), full_buf.len()),
        };
        if pos >= limit {
            return raw_len;
        }
        let sl = full_buf[pos..line_end].strip_suffix(b"\r").unwrap_or(&full_buf[pos..line_end]);
        let _ = stitcher.push_line(pos as u64, &sl[..sl.len().min(256 * 1024)]);
        if let Some(ev_off) = stitcher_active_offset(&stitcher)
            && ev_off >= look_len
        {
            return (ev_off - look_len).min(raw_len);
        }
        pos = next_pos;
    }
    raw_len
}

#[inline]
fn stitcher_active_offset(stitcher: &EventStitcher) -> Option<usize> {
    stitcher.active_start_line().map(|v| v as usize)
}

pub fn align_chunk_with_lookbehind(
    full_buf: &[u8],
    look_len: usize,
    raw_len: usize,
    is_first_chunk: bool,
    is_last_chunk: bool,
) -> (usize, usize) {
    align_chunk_with_lookbehind_ex(
        full_buf,
        look_len,
        raw_len,
        look_len == 0,
        is_first_chunk,
        is_last_chunk,
    )
}

pub fn align_chunk_with_lookbehind_ex(
    full_buf: &[u8],
    look_len: usize,
    raw_len: usize,
    look_starts_at_bof: bool,
    is_first_chunk: bool,
    is_last_chunk: bool,
) -> (usize, usize) {
    let slice = &full_buf[look_len..];
    let raw_len = raw_len.min(slice.len());
    if raw_len == 0 {
        return (0, 0);
    }

    let mut start = 0usize;
    if !is_first_chunk {
        let first_aligned = if look_len > 0 && full_buf[look_len - 1] == b'\n' {
            0
        } else {
            match memchr::memchr(b'\n', &slice[..raw_len]) {
                Some(nl) => nl + 1,
                None => return (raw_len, raw_len),
            }
        };
        if first_aligned >= raw_len {
            return (raw_len, raw_len);
        }
        let abs_pos = look_len + first_aligned;
        let line_end =
            memchr::memchr(b'\n', &full_buf[abs_pos..]).map_or(full_buf.len(), |d| abs_pos + d);
        let first_line =
            full_buf[abs_pos..line_end].strip_suffix(b"\r").unwrap_or(&full_buf[abs_pos..line_end]);
        let prev_line = preceding_line_in_buf(full_buf, abs_pos);
        let prev_is_blank = prev_line.is_some_and(|p| p.is_empty());
        if !first_line.is_empty() && !prev_is_blank && !is_continuation_after(prev_line, first_line)
        {
            start = first_aligned;
        } else {
            start = find_first_owned_event_start(
                full_buf,
                look_len,
                raw_len,
                first_aligned,
                look_starts_at_bof,
            );
            if start >= raw_len {
                return (raw_len, raw_len);
            }
        }
    }

    if is_last_chunk || raw_len == slice.len() {
        return (start, raw_len.max(start));
    }

    let end_line = if slice[raw_len - 1] == b'\n' {
        raw_len
    } else {
        match memchr::memchr(b'\n', &slice[raw_len..]) {
            Some(nl) => raw_len + nl + 1,
            None => return (start, slice.len().max(start)),
        }
    };
    let end = (end_line + MAX_EVENT_BYTES + 1024).min(slice.len());
    (start, end.max(start))
}

#[allow(clippy::too_many_arguments)]
fn run_chunk_range<S, FoldChunk>(
    fh: &File,
    buf: &mut [u8],
    base_offset: u64,
    target_end: u64,
    total_chunks: usize,
    start_idx: usize,
    end_idx: usize,
    state: &mut S,
    fold_chunk: &FoldChunk,
) -> io::Result<()>
where
    FoldChunk: Fn(&mut S, SlicedWindow<'_>),
{
    let mut prev_win_start = 0u64;
    let mut prev_win_end = 0u64;
    for idx in start_idx..end_idx {
        let off = base_offset + (idx * CHUNK_BYTES) as u64;
        if off >= target_end {
            break;
        }
        let look_len = ((off - base_offset).min(LOOKBEHIND_BYTES as u64)) as usize;
        let max_after = ((target_end - off).min((CHUNK_BYTES + OVERLAP_BYTES) as u64)) as usize;
        let want_start = off - look_len as u64;
        let want_total = look_len + max_after;
        let want_end = want_start + want_total as u64;
        let reuse_len = if prev_win_end > want_start && want_start >= prev_win_start {
            let roff = (want_start - prev_win_start) as usize;
            let rlen = (prev_win_end.min(want_end) - want_start) as usize;
            buf.copy_within(roff..roff + rlen, 0);
            rlen
        } else {
            0
        };
        let got_new = if reuse_len < want_total {
            pread_full(fh, &mut buf[reuse_len..want_total], want_start + reuse_len as u64)?
        } else {
            0
        };
        let got_total = reuse_len + got_new;
        prev_win_start = want_start;
        prev_win_end = want_start + got_total as u64;
        if got_total <= look_len {
            break;
        }
        let look_slice = &buf[..look_len];
        let slice = &buf[look_len..got_total];
        let raw_n = slice.len().min(CHUNK_BYTES).min((target_end - off) as usize);
        let (ls, le) = align_chunk_with_lookbehind_ex(
            &buf[..got_total],
            look_len,
            raw_n,
            off - look_len as u64 == base_offset,
            false,
            idx + 1 == total_chunks,
        );
        let prev_before_logical = preceding_line_in_buf(&buf[..got_total], look_len + ls);
        fold_chunk(
            state,
            SlicedWindow {
                chunk_idx: idx,
                total_chunks,
                start_byte_offset: off + ls as u64,
                lookbehind_bytes: look_slice,
                preceding_line: prev_before_logical,
                raw_owned_bytes: &slice[..raw_n],
                raw_start_offset: off,
                logical_bytes: &slice[ls..le],
            },
        );
        if slice.len() < raw_n {
            break;
        }
    }
    Ok(())
}

/// Processes `[base_offset .. target_end]` of `file` using `Chunk-0` bandwidth-probed parallel `pread`.
#[allow(clippy::too_many_arguments)]
pub fn parallel_pread_fold<S, Init, FoldChunk>(
    path: &Path,
    file: &File,
    stamp: &FileStamp,
    base_offset: u64,
    target_end: u64,
    requested_threads: usize,
    init_state: Init,
    fold_chunk: FoldChunk,
) -> io::Result<Vec<(usize, S)>>
where
    S: Send,
    Init: Fn() -> S + Sync,
    FoldChunk: Fn(&mut S, SlicedWindow<'_>) + Sync,
{
    if target_end <= base_offset {
        return Ok(Vec::new());
    }
    let span = target_end - base_offset;
    let total_chunks = span.div_ceil(CHUNK_BYTES as u64) as usize;
    let buf_cap = LOOKBEHIND_BYTES + CHUNK_BYTES + OVERLAP_BYTES;
    let mut buf0 = vec![0u8; buf_cap];

    let t0 = Instant::now();
    let want0 = (span.min((CHUNK_BYTES + OVERLAP_BYTES) as u64)) as usize;
    let got0 = pread_full(file, &mut buf0[..want0], base_offset)?;
    let raw0 = got0.min(CHUNK_BYTES).min(span as usize);
    let mut state0 = init_state();
    if got0 > 0 {
        let (ls, le) = align_chunk_with_lookbehind(&buf0[..got0], 0, raw0, true, total_chunks == 1);
        fold_chunk(
            &mut state0,
            SlicedWindow {
                chunk_idx: 0,
                total_chunks,
                start_byte_offset: base_offset + ls as u64,
                lookbehind_bytes: &[],
                preceding_line: None,
                raw_owned_bytes: &buf0[..raw0],
                raw_start_offset: base_offset,
                logical_bytes: &buf0[ls..le],
            },
        );
    }
    let chunk0_dur = t0.elapsed();

    if total_chunks <= 1 || got0 < raw0 {
        return Ok(vec![(0, state0)]);
    }

    let rem_chunks = total_chunks - 1;
    let thread_cap =
        if requested_threads > 0 { requested_threads.min(4) } else { max_worker_threads() };
    let max_threads = if thread_cap <= 1 || span < MIN_PARALLEL_BYTES {
        1
    } else {
        let rem_work = chunk0_dur.saturating_mul(rem_chunks as u32);
        let useful_helpers = (rem_work.as_nanos() / HELPER_WAKE_COST.as_nanos().max(1)) as usize;
        (1 + useful_helpers).clamp(1, thread_cap.min(rem_chunks))
    };

    if max_threads == 1 {
        run_chunk_range(
            file,
            &mut buf0,
            base_offset,
            target_end,
            total_chunks,
            1,
            total_chunks,
            &mut state0,
            &fold_chunk,
        )?;
        return Ok(vec![(0, state0)]);
    }

    let stripe_chunks = rem_chunks.div_ceil(max_threads);
    let mut outputs: Vec<(usize, S)> = Vec::with_capacity(max_threads + 1);
    outputs.push((0, state0));

    let mut worker_results: Vec<io::Result<Option<(usize, S)>>> = Vec::with_capacity(max_threads);
    thread::scope(|scope| {
        let mut handles = Vec::new();
        for worker_id in 0..max_threads {
            let start_idx = 1 + worker_id * stripe_chunks;
            if start_idx >= total_chunks {
                break;
            }
            let end_idx = (start_idx + stripe_chunks).min(total_chunks);
            let init_ref = &init_state;
            let fold_ref = &fold_chunk;
            let reuse_buf = if worker_id == 0 { Some(core::mem::take(&mut buf0)) } else { None };
            match thread::Builder::new()
                .name(format!("zlog-w{worker_id}"))
                .stack_size(512 * 1024)
                .spawn_scoped(scope, move || -> io::Result<Option<(usize, S)>> {
                    let owned_handle = reopen_for_worker(path, stamp);
                    let fh = owned_handle.as_ref().unwrap_or(file);
                    let mut buf = reuse_buf.unwrap_or_else(|| vec![0u8; buf_cap]);
                    let mut st = init_ref();
                    run_chunk_range(
                        fh,
                        &mut buf,
                        base_offset,
                        target_end,
                        total_chunks,
                        start_idx,
                        end_idx,
                        &mut st,
                        fold_ref,
                    )?;
                    Ok(Some((start_idx, st)))
                }) {
                Ok(h) => handles.push(h),
                Err(_) => {
                    // Graceful fallback on OS thread limit: run stripe synchronously on calling thread!
                    let mut fallback_buf = vec![0u8; buf_cap];
                    let mut st = init_state();
                    let r = run_chunk_range(
                        file,
                        &mut fallback_buf,
                        base_offset,
                        target_end,
                        total_chunks,
                        start_idx,
                        end_idx,
                        &mut st,
                        &fold_chunk,
                    )
                    .map(|()| Some((start_idx, st)));
                    worker_results.push(r);
                }
            }
        }
        for h in handles {
            worker_results.push(
                h.join().unwrap_or_else(|_| Err(io::Error::other("zlog parallel worker panicked"))),
            );
        }
    });

    for res in worker_results {
        if let Some(pair) = res? {
            outputs.push(pair);
        }
    }
    outputs.sort_by_key(|(start_idx, _)| *start_idx);
    Ok(outputs)
}
