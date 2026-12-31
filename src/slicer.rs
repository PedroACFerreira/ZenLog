//! `Chunk-0` bandwidth-probed parallel `pread` file slicer (`< 12 MiB` Peak RSS).
//! Never uses `mmap` on target log files, making `SIGBUS` impossible even under live truncation.

use std::{
    fs::File,
    io,
    path::Path,
    thread,
    time::{Duration, Instant},
};

use crate::{
    multiline::{EventStitcher, MAX_EVENT_BYTES, is_continuation_after, is_effectively_empty_line},
    stream::strip_trail_cr as strip_cr,
    sys::{FileStamp, pread_full, reopen_for_worker},
};

pub const CHUNK_BYTES: usize = 256 * 1024;
pub const OVERLAP_BYTES: usize = 256 * 1024;
const LOOKBEHIND_BYTES: usize = 100 * 1024;
const MIN_PARALLEL_BYTES: u64 = 1024 * 1024;
const HELPER_WAKE_COST: Duration = Duration::from_micros(120);

pub fn max_worker_threads() -> usize {
    crate::sys::effective_worker_threads(
        crate::sys::DEFAULT_AUTO_THREADS,
        crate::sys::MAX_EXPLICIT_THREADS,
    )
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
fn preceding_line_in_buf(full_buf: &[u8], line_abs_start: usize, delim: u8) -> Option<&[u8]> {
    if line_abs_start == 0 || full_buf.get(line_abs_start - 1) != Some(&delim) {
        return None;
    }
    let before = &full_buf[..line_abs_start - 1];
    let raw = &before[memchr::memrchr(delim, before).map_or(0, |p| p + 1)..];
    Some(strip_cr(raw, delim))
}

fn find_first_owned_event_start(
    full_buf: &[u8],
    look_len: usize,
    raw_len: usize,
    first_aligned: usize,
    look_starts_at_bof: bool,
    delim: u8,
) -> usize {
    let lb_first = if look_starts_at_bof || look_len == 0 {
        0
    } else {
        memchr::memchr(delim, &full_buf[..look_len]).map_or(look_len + first_aligned, |p| p + 1)
    };
    let mut stitcher = EventStitcher::new();
    let (mut pos, limit) = (lb_first, look_len + raw_len);
    while pos < full_buf.len() {
        let (line_end, next_pos) = match memchr::memchr(delim, &full_buf[pos..]) {
            Some(d) => (pos + d, pos + d + 1),
            None => (full_buf.len(), full_buf.len()),
        };
        if pos >= limit {
            return raw_len;
        }
        let sl = strip_cr(&full_buf[pos..line_end], delim);
        let _ = stitcher.push_line(pos as u64, &sl[..sl.len().min(256 * 1024)]);
        if let Some(ev_off) = stitcher.active_start_line().map(|v| v as usize)
            && ev_off >= look_len
        {
            return (ev_off - look_len).min(raw_len);
        }
        pos = next_pos;
    }
    raw_len
}

fn align_chunk_with_lookbehind(
    full_buf: &[u8],
    look_len: usize,
    raw_len: usize,
    look_starts_at_bof: bool,
    is_first_chunk: bool,
    is_last_chunk: bool,
    delim: u8,
) -> (usize, usize) {
    let slice = &full_buf[look_len..];
    let raw_len = raw_len.min(slice.len());
    if raw_len == 0 {
        return (0, 0);
    }
    let mut start = 0usize;
    if !is_first_chunk {
        let first_aligned = if look_len > 0 && full_buf[look_len - 1] == delim {
            0
        } else {
            let Some(nl) = memchr::memchr(delim, &slice[..raw_len]) else {
                return (raw_len, raw_len);
            };
            nl + 1
        };
        if first_aligned >= raw_len {
            return (raw_len, raw_len);
        }
        let abs_pos = look_len + first_aligned;
        let end =
            memchr::memchr(delim, &full_buf[abs_pos..]).map_or(full_buf.len(), |d| abs_pos + d);
        let first = strip_cr(&full_buf[abs_pos..end], delim);
        let prev = preceding_line_in_buf(full_buf, abs_pos, delim);
        start = if !is_effectively_empty_line(first)
            && !prev.is_some_and(is_effectively_empty_line)
            && first.first() != Some(&0x1b)
            && !is_continuation_after(prev, first)
            && !crate::multiline::looks_like_python_tb_final_line(first)
        {
            first_aligned
        } else {
            find_first_owned_event_start(
                full_buf,
                look_len,
                raw_len,
                first_aligned,
                look_starts_at_bof,
                delim,
            )
        };
        if start >= raw_len {
            return (raw_len, raw_len);
        }
    }
    if is_last_chunk || raw_len == slice.len() {
        return (start, raw_len.max(start));
    }
    let end_line = if slice[raw_len - 1] == delim {
        raw_len
    } else {
        let Some(nl) = memchr::memchr(delim, &slice[raw_len..]) else {
            return (start, slice.len().max(start));
        };
        raw_len + nl + 1
    };
    (start, (end_line + MAX_EVENT_BYTES + 1024).min(slice.len()).max(start))
}

fn run_chunk_range<S, F: Fn(&mut S, SlicedWindow<'_>)>(
    fh: &File,
    buf: &mut [u8],
    (base_offset, target_end, total_chunks, delim): (u64, u64, usize, u8),
    (start_idx, end_idx): (usize, usize),
    state: &mut S,
    fold_chunk: &F,
) -> io::Result<()> {
    let (mut prev_win_start, mut prev_win_end) = (0u64, 0u64);
    for idx in start_idx..end_idx {
        let off = base_offset.saturating_add((idx as u64).saturating_mul(CHUNK_BYTES as u64));
        if off >= target_end {
            break;
        }
        let look_len = ((off - base_offset).min(LOOKBEHIND_BYTES as u64)) as usize;
        let max_after = ((target_end - off).min((CHUNK_BYTES + OVERLAP_BYTES) as u64)) as usize;
        let (want_start, want_total) = (off - look_len as u64, look_len + max_after);
        let want_end = want_start + want_total as u64;
        let reuse_len = if prev_win_end > want_start && want_start >= prev_win_start {
            let (roff, rlen) = (
                (want_start - prev_win_start) as usize,
                (prev_win_end.min(want_end) - want_start) as usize,
            );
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
        (prev_win_start, prev_win_end) = (want_start, want_start + got_total as u64);
        if got_total <= look_len {
            break;
        }
        let slice = &buf[look_len..got_total];
        let raw_n =
            slice.len().min(CHUNK_BYTES).min((target_end - off).min(CHUNK_BYTES as u64) as usize);
        let bof = off - look_len as u64 == base_offset;
        let (ls, le) = align_chunk_with_lookbehind(
            &buf[..got_total],
            look_len,
            raw_n,
            bof,
            false,
            idx + 1 == total_chunks,
            delim,
        );
        fold_chunk(
            state,
            SlicedWindow {
                chunk_idx: idx,
                total_chunks,
                start_byte_offset: off + ls as u64,
                lookbehind_bytes: &buf[..look_len],
                preceding_line: preceding_line_in_buf(&buf[..got_total], look_len + ls, delim),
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
    delim: u8,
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
    let total_chunks = usize::try_from(span.div_ceil(CHUNK_BYTES as u64)).unwrap_or(usize::MAX / 2);
    let buf_cap = LOOKBEHIND_BYTES + CHUNK_BYTES + OVERLAP_BYTES;
    let mut buf0 =
        vec![
            0u8;
            if total_chunks <= 1 { (span.min(buf_cap as u64) as usize).max(1) } else { buf_cap }
        ];

    let t0 = Instant::now();
    let want0 = (span.min((CHUNK_BYTES + OVERLAP_BYTES) as u64)) as usize;
    let got0 = pread_full(file, &mut buf0[..want0], base_offset)?;
    let raw0 = got0.min(CHUNK_BYTES).min(span.min(CHUNK_BYTES as u64) as usize);
    let mut state0 = init_state();
    if got0 > 0 {
        let (ls, le) = align_chunk_with_lookbehind(
            &buf0[..got0],
            0,
            raw0,
            true,
            true,
            total_chunks == 1,
            delim,
        );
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

    let (rem_chunks, grid) = (total_chunks - 1, (base_offset, target_end, total_chunks, delim));
    let thread_cap = if requested_threads > 0 {
        requested_threads.min(crate::sys::MAX_EXPLICIT_THREADS)
    } else {
        max_worker_threads()
    };
    let max_threads = if thread_cap <= 1 || span < MIN_PARALLEL_BYTES {
        1
    } else {
        let useful = (chunk0_dur.saturating_mul(rem_chunks as u32).as_nanos()
            / HELPER_WAKE_COST.as_nanos().max(1))
        .min(thread_cap as u128) as usize;
        (1 + useful).clamp(1, thread_cap.min(rem_chunks))
    };

    let stripe_chunks = rem_chunks.div_ceil(max_threads);
    let stripes: Vec<_> = (0..max_threads)
        .map(|w| 1 + w * stripe_chunks)
        .take_while(|&s| s < total_chunks)
        .map(|s| (s, (s + stripe_chunks).min(total_chunks)))
        .collect();

    let mut win_handles: Vec<Option<File>> = Vec::with_capacity(stripes.len());
    if cfg!(windows) && !stripes.is_empty() {
        for _ in 0..stripes.len() {
            let Some(h) = reopen_for_worker(path, stamp) else {
                win_handles.clear();
                break;
            };
            win_handles.push(Some(h));
        }
    }

    if max_threads == 1 || (cfg!(windows) && win_handles.is_empty()) {
        run_chunk_range(file, &mut buf0, grid, (1, total_chunks), &mut state0, &fold_chunk)?;
        return Ok(vec![(0, state0)]);
    }

    let mut outputs = vec![(0, state0)];
    let (mut worker_results, mut deferred) = (Vec::with_capacity(stripes.len()), Vec::new());
    thread::scope(|scope| {
        let mut handles = Vec::new();
        for (wid, &range) in stripes.iter().enumerate() {
            let owned_handle = win_handles.get_mut(wid).and_then(Option::take);
            if cfg!(windows) && owned_handle.is_none() {
                deferred.push(range);
                continue;
            }
            let (init_ref, fold_ref) = (&init_state, &fold_chunk);
            let reuse_buf = (wid == 0).then(|| core::mem::take(&mut buf0));
            match thread::Builder::new()
                .name(format!("zlog-w{wid}"))
                .stack_size(512 * 1024)
                .spawn_scoped(scope, move || -> io::Result<Option<(usize, S)>> {
                    let (fh, mut st) = (owned_handle.as_ref().unwrap_or(file), init_ref());
                    let mut buf = reuse_buf.unwrap_or_else(|| vec![0u8; buf_cap]);
                    run_chunk_range(fh, &mut buf, grid, range, &mut st, fold_ref)?;
                    Ok(Some((range.0, st)))
                }) {
                Ok(h) => handles.push(h),
                Err(_) => deferred.push(range),
            }
        }
        for h in handles {
            worker_results
                .push(h.join().unwrap_or_else(|_| Err(io::Error::other("zlog worker panicked"))));
        }
    });

    if !deferred.is_empty() {
        let mut fb_buf = if buf0.len() == buf_cap { buf0 } else { vec![0u8; buf_cap] };
        for range in deferred {
            let mut st = init_state();
            run_chunk_range(file, &mut fb_buf, grid, range, &mut st, &fold_chunk)?;
            outputs.push((range.0, st));
        }
    }
    for res in worker_results {
        if let Some(pair) = res? {
            outputs.push(pair);
        }
    }
    outputs.sort_by_key(|(start_idx, _)| *start_idx);
    Ok(outputs)
}
