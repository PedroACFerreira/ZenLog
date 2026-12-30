//! Authenticated `ZLOGIDX1` incremental append-checkpoint cache (`~/.cache/zlog/v1`).
//! Checkpoints `(dev, ino, head_hash_64k, anchor_hash_4k, byte_offset)` + Drain cluster state
//! so re-checking a growing `10 GiB` pipeline log scans ONLY the newly appended tail in `< 1 ms`.

use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

use crate::{
    auth::{cache_secret_for_dir, fast_hash64, keyed_fast_hash64, siphash24_keyed},
    drain::{DrainState, FirstFailureRecord, TemplateCluster},
    simd::{ChunkHazards, Severity},
    sketch::{Hll10, TimeHistogram},
    sys::{
        FileStamp, atomic_write_private, cache_root_dir, create_private_dir_all, le_i64, le_u16,
        le_u32, le_u64, open_private_ro, pread_full,
    },
};

const MAGIC: &[u8; 8] = b"ZLOGIDX1";
const FORMAT_VERSION: u32 = 4;
const HEAD_PROBE_CAP: usize = 64 * 1024;
const ANCHOR_PROBE_CAP: usize = 4 * 1024;
const DEFAULT_MAX_CACHE_MB: u64 = 512;
const MAX_CACHE_FILE_BYTES: u64 = 4 * 1024 * 1024;
const HEADER_LEN: usize = 80;

pub struct CheckpointHit {
    pub state: DrainState,
    pub byte_offset: u64,
    pub line_offset: u64,
}

pub fn cache_file_for_log(canon_path: &Path) -> Option<(PathBuf, PathBuf)> {
    let root = cache_root_dir()?;
    let path_h = fast_hash64(canon_path.as_os_str().as_encoded_bytes());
    let file = root.join(format!("ckpt-{path_h:016x}.zlidx"));
    Some((root, file))
}

fn compute_head_and_anchor_hashes(file: &fs::File, offset: u64) -> io::Result<(u64, u64)> {
    let head_len = (offset.min(HEAD_PROBE_CAP as u64)) as usize;
    let mut head_buf = vec![0u8; head_len];
    let got_h = pread_full(file, &mut head_buf, 0)?;
    let head_hash = fast_hash64(&head_buf[..got_h]);

    let anchor_len = (offset.min(ANCHOR_PROBE_CAP as u64)) as usize;
    let anchor_hash = if offset <= HEAD_PROBE_CAP as u64 && got_h >= anchor_len {
        fast_hash64(&head_buf[got_h - anchor_len..got_h])
    } else {
        let anchor_off = offset - anchor_len as u64;
        let mut anchor_buf = [0u8; ANCHOR_PROBE_CAP];
        let got_a = pread_full(file, &mut anchor_buf[..anchor_len], anchor_off)?;
        fast_hash64(&anchor_buf[..got_a])
    };

    Ok((head_hash, anchor_hash))
}

/// Loads a verified `ZLOGIDX1` checkpoint if `file` has either stayed identical or been strictly appended to.
pub fn load_append_checkpoint(
    canon_path: &Path,
    file: &fs::File,
    stamp: &FileStamp,
) -> Option<CheckpointHit> {
    if stamp.size < 64 * 1024 {
        return None;
    }
    let (root, ckpt_path) = cache_file_for_log(canon_path)?;
    let secret = cache_secret_for_dir(&root)?;
    let (cf, meta) = open_private_ro(&ckpt_path)?;
    if meta.len() < (HEADER_LEN as u64 + 8) || meta.len() > MAX_CACHE_FILE_BYTES {
        return None;
    }
    let mut raw = Vec::with_capacity((meta.len() as usize).min(MAX_CACHE_FILE_BYTES as usize));
    cf.take(MAX_CACHE_FILE_BYTES + 1).read_to_end(&mut raw).ok()?;
    if raw.len() < HEADER_LEN + 8
        || raw.len() as u64 > MAX_CACHE_FILE_BYTES
        || &raw[0..8] != MAGIC
        || le_u32(&raw, 8) != FORMAT_VERSION
    {
        return None;
    }

    let stored_mac = le_u64(&raw, raw.len() - 8);
    let body = &raw[..raw.len() - 8];
    let expected_mac = siphash24_keyed(&secret, &keyed_fast_hash64(&secret, body).to_le_bytes());
    if stored_mac != expected_mac {
        return None;
    }

    let saved_dev = le_u64(body, 16);
    let saved_ino = le_u64(body, 24);
    let saved_off = le_u64(body, 32);
    let saved_lines = le_u64(body, 40);
    let saved_head_h = le_u64(body, 48);
    let saved_anchor_h = le_u64(body, 56);
    let saved_mtime = le_u64(body, 64);
    let saved_ctime = le_u64(body, 72);

    // Reject rotated (`ino` mismatch), truncated (`size < saved_off`), or in-place rewritten files immediately.
    if saved_off == 0
        || stamp.size < saved_off
        || (stamp.ino != 0 && saved_ino != 0 && (stamp.ino != saved_ino || stamp.dev != saved_dev))
        || (stamp.size == saved_off
            && (stamp.mtime_ns != saved_mtime || stamp.ctime_ns != saved_ctime))
    {
        return None;
    }

    let (cur_head_h, cur_anchor_h) = compute_head_and_anchor_hashes(file, saved_off).ok()?;
    if cur_head_h != saved_head_h || cur_anchor_h != saved_anchor_h {
        return None;
    }

    let mut state = deserialize_drain_state(&body[HEADER_LEN..])?;
    state.rebuild_indexes();
    Some(CheckpointHit { state, byte_offset: saved_off, line_offset: saved_lines })
}

pub fn save_append_checkpoint(
    canon_path: &Path,
    file: &fs::File,
    stamp: &FileStamp,
    byte_offset: u64,
    line_offset: u64,
    state: &DrainState,
) -> Option<()> {
    if byte_offset < 64 * 1024 || state.clusters.len() > 16_384 {
        return None;
    }
    let (root, ckpt_path) = cache_file_for_log(canon_path)?;
    create_private_dir_all(&root).ok()?;
    let secret = cache_secret_for_dir(&root)?;
    let (head_h, anchor_h) = compute_head_and_anchor_hashes(file, byte_offset).ok()?;

    let mut buf = Vec::with_capacity(8192);
    buf.extend_from_slice(MAGIC);
    buf.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&stamp.dev.to_le_bytes());
    buf.extend_from_slice(&stamp.ino.to_le_bytes());
    buf.extend_from_slice(&byte_offset.to_le_bytes());
    buf.extend_from_slice(&line_offset.to_le_bytes());
    buf.extend_from_slice(&head_h.to_le_bytes());
    buf.extend_from_slice(&anchor_h.to_le_bytes());
    buf.extend_from_slice(&stamp.mtime_ns.to_le_bytes());
    buf.extend_from_slice(&stamp.ctime_ns.to_le_bytes());
    debug_assert_eq!(buf.len(), HEADER_LEN);

    serialize_drain_state(state, &mut buf);
    if (buf.len() + 8) as u64 > MAX_CACHE_FILE_BYTES {
        return None;
    }
    let mac = siphash24_keyed(&secret, &keyed_fast_hash64(&secret, &buf).to_le_bytes());
    buf.extend_from_slice(&mac.to_le_bytes());

    atomic_write_private(&ckpt_path, "zlidx", &buf).ok()?;
    if crate::sys::should_sweep_cache("ZLOG_CACHE_MAX_MB") {
        enforce_cache_budget(&root);
    }
    Some(())
}

pub fn enforce_cache_budget(root: &Path) {
    let max_mb = std::env::var_os("ZLOG_CACHE_MAX_MB")
        .and_then(|s| s.to_str()?.parse::<u64>().ok())
        .unwrap_or(DEFAULT_MAX_CACHE_MB);
    let max_bytes = max_mb.saturating_mul(1024 * 1024);
    let Ok(rd) = fs::read_dir(root) else { return };
    let mut entries = Vec::new();
    let mut total = 0u64;
    for ent in rd.flatten() {
        let p = ent.path();
        if p.extension().and_then(|e| e.to_str()) != Some("zlidx") {
            continue;
        }
        if let Ok(m) = ent.metadata()
            && m.is_file()
        {
            total += m.len();
            let mt = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs());
            entries.push((mt, m.len(), p));
        }
    }
    if total <= max_bytes {
        return;
    }
    entries.sort_by_key(|(mt, _, _)| *mt);
    for (_, len, path) in entries {
        if total <= max_bytes {
            break;
        }
        if fs::remove_file(&path).is_ok() {
            total = total.saturating_sub(len);
        }
    }
}

fn push_str_u32(buf: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    buf.extend_from_slice(&(b.len() as u32).to_le_bytes());
    buf.extend_from_slice(b);
}

fn read_str_u32(b: &[u8], cur: &mut usize) -> Option<String> {
    if *cur + 4 > b.len() {
        return None;
    }
    let len = le_u32(b, *cur) as usize;
    *cur += 4;
    if *cur + len > b.len() {
        return None;
    }
    let s = core::str::from_utf8(&b[*cur..*cur + len]).ok()?.to_string();
    *cur += len;
    Some(s)
}

fn push_opt_i64(buf: &mut Vec<u8>, v: Option<i64>) {
    match v {
        Some(x) => {
            buf.push(1);
            buf.extend_from_slice(&x.to_le_bytes());
        }
        None => buf.push(0),
    }
}

fn read_opt_i64(b: &[u8], cur: &mut usize) -> Option<Option<i64>> {
    let tag = *b.get(*cur)?;
    *cur += 1;
    match tag {
        0 => Some(None),
        1 => {
            if *cur + 8 > b.len() {
                return None;
            }
            let v = le_i64(b, *cur);
            *cur += 8;
            Some(Some(v))
        }
        _ => None,
    }
}

fn serialize_drain_state(st: &DrainState, buf: &mut Vec<u8>) {
    buf.extend_from_slice(&st.raw_lf_count.to_le_bytes());
    buf.extend_from_slice(&st.total_events.to_le_bytes());
    buf.extend_from_slice(&st.total_lines_in_events.to_le_bytes());
    buf.extend_from_slice(&st.healthy_before_failure.to_le_bytes());
    buf.extend_from_slice(&st.overflow_events.to_le_bytes());
    buf.push(u8::from(st.truncated_stream));
    for &lc in &st.level_counts {
        buf.extend_from_slice(&lc.to_le_bytes());
    }
    // Hazards
    buf.extend_from_slice(&st.hazards.lf_count.to_le_bytes());
    buf.extend_from_slice(&st.hazards.crlf_count.to_le_bytes());
    buf.extend_from_slice(&st.hazards.nul_count.to_le_bytes());
    push_opt_i64(buf, st.hazards.first_nul_off.map(|x| x as i64));
    buf.extend_from_slice(&st.hazards.invalid_utf8_count.to_le_bytes());
    push_opt_i64(buf, st.hazards.first_invalid_utf8_off.map(|x| x as i64));
    // HLL (1024 bytes)
    buf.extend_from_slice(&st.unique_raw_hll.regs);
    // Timeline
    buf.push(u8::from(st.timeline.seeded));
    buf.extend_from_slice(&st.timeline.min_ts_ms.to_le_bytes());
    buf.extend_from_slice(&st.timeline.max_ts_ms.to_le_bytes());
    buf.extend_from_slice(&st.timeline.bucket_ms.to_le_bytes());
    for i in 0..64 {
        buf.extend_from_slice(&st.timeline.events[i].to_le_bytes());
        buf.extend_from_slice(&st.timeline.errors[i].to_le_bytes());
    }
    // First failure
    match &st.first_failure {
        None => buf.push(0),
        Some(ff) => {
            buf.push(1);
            buf.extend_from_slice(&ff.line_no.to_le_bytes());
            push_opt_i64(buf, ff.ts_ms);
            buf.push(ff.severity as u8);
            buf.extend_from_slice(&ff.preceding_healthy_events.to_le_bytes());
            push_str_u32(buf, &ff.summary);
            match &ff.full_text {
                None => buf.push(0),
                Some(ft) => {
                    buf.push(1);
                    push_str_u32(buf, ft);
                }
            }
        }
    }
    // Clusters
    buf.extend_from_slice(&(st.clusters.len() as u32).to_le_bytes());
    for cl in &st.clusters {
        buf.extend_from_slice(&cl.sig_hash.to_le_bytes());
        buf.push(cl.severity as u8);
        buf.push(u8::from(cl.is_multiline));
        buf.extend_from_slice(&(cl.tokens.len() as u16).to_le_bytes());
        for (tok, &var) in cl.tokens.iter().zip(cl.is_var.iter()) {
            buf.push(u8::from(var));
            push_str_u32(buf, tok);
        }
        buf.extend_from_slice(&cl.count.to_le_bytes());
        buf.extend_from_slice(&cl.first_line.to_le_bytes());
        buf.extend_from_slice(&cl.last_line.to_le_bytes());
        push_opt_i64(buf, cl.first_ts_ms);
        push_opt_i64(buf, cl.last_ts_ms);
        push_str_u32(buf, &cl.sample_body);
        match &cl.sample_multiline {
            None => buf.push(0),
            Some(sm) => {
                buf.push(1);
                push_str_u32(buf, sm);
            }
        }
        buf.extend_from_slice(&cl.slot_min_ms.to_le_bytes());
        buf.extend_from_slice(&cl.slot_span_ms.to_le_bytes());
        for &ts_c in &cl.time_slots {
            buf.extend_from_slice(&ts_c.to_le_bytes());
        }
    }
}

fn sev_from_u8(v: u8) -> Option<Severity> {
    Some(match v {
        0 => Severity::Unknown,
        1 => Severity::Debug,
        2 => Severity::Info,
        3 => Severity::Warn,
        4 => Severity::Error,
        5 => Severity::Fatal,
        _ => return None,
    })
}

fn deserialize_drain_state(b: &[u8]) -> Option<DrainState> {
    let mut cur = 0usize;
    let need = |cur: usize, n: usize| cur + n <= b.len();
    if !need(cur, 40 + 1 + 48 + 24) {
        return None;
    }
    let raw_lf_count = le_u64(b, cur);
    cur += 8;
    let total_events = le_u64(b, cur);
    cur += 8;
    let total_lines_in_events = le_u64(b, cur);
    cur += 8;
    let healthy_before_failure = le_u64(b, cur);
    cur += 8;
    let overflow_events = le_u64(b, cur);
    cur += 8;
    let truncated_stream = b[cur] != 0;
    cur += 1;
    let mut level_counts = [0u64; 6];
    for lc in &mut level_counts {
        *lc = le_u64(b, cur);
        cur += 8;
    }
    if !need(cur, 24) {
        return None;
    }
    let lf_count = le_u64(b, cur);
    cur += 8;
    let crlf_count = le_u64(b, cur);
    cur += 8;
    let nul_count = le_u64(b, cur);
    cur += 8;
    let first_nul_off = read_opt_i64(b, &mut cur)?.map(|x| x as u64);
    if !need(cur, 8) {
        return None;
    }
    let invalid_utf8_count = le_u64(b, cur);
    cur += 8;
    let first_invalid_utf8_off = read_opt_i64(b, &mut cur)?.map(|x| x as u64);

    if !need(cur, 1024 + 1 + 24 + 64 * 16) {
        return None;
    }
    let mut hll = Hll10::default();
    hll.regs.copy_from_slice(&b[cur..cur + 1024]);
    cur += 1024;

    let seeded = b[cur] != 0;
    cur += 1;
    let min_ts_ms = le_i64(b, cur);
    cur += 8;
    let max_ts_ms = le_i64(b, cur);
    cur += 8;
    let bucket_ms = le_i64(b, cur).max(1);
    cur += 8;
    let mut events = [0u64; 64];
    let mut errors = [0u64; 64];
    for i in 0..64 {
        events[i] = le_u64(b, cur);
        cur += 8;
        errors[i] = le_u64(b, cur);
        cur += 8;
    }

    let ff_tag = *b.get(cur)?;
    cur += 1;
    let first_failure = if ff_tag == 0 {
        None
    } else if ff_tag == 1 {
        if !need(cur, 8) {
            return None;
        }
        let line_no = le_u64(b, cur);
        cur += 8;
        let ts_ms = read_opt_i64(b, &mut cur)?;
        let severity = sev_from_u8(*b.get(cur)?)?;
        cur += 1;
        if !need(cur, 8) {
            return None;
        }
        let preceding_healthy_events = le_u64(b, cur);
        cur += 8;
        let summary = read_str_u32(b, &mut cur)?;
        let ft_tag = *b.get(cur)?;
        cur += 1;
        let full_text = if ft_tag == 1 { Some(read_str_u32(b, &mut cur)?) } else { None };
        Some(FirstFailureRecord {
            line_no,
            ts_ms,
            severity,
            summary,
            full_text,
            preceding_healthy_events,
        })
    } else {
        return None;
    };

    if !need(cur, 4) {
        return None;
    }
    let n_clusters = le_u32(b, cur) as usize;
    cur += 4;
    if n_clusters > 16_384 {
        return None;
    }
    let mut clusters = Vec::with_capacity(n_clusters);
    for _ in 0..n_clusters {
        if !need(cur, 8 + 1 + 1 + 2) {
            return None;
        }
        let sig_hash = le_u64(b, cur);
        cur += 8;
        let severity = sev_from_u8(b[cur])?;
        cur += 1;
        let is_multiline = b[cur] != 0;
        cur += 1;
        let n_toks = le_u16(b, cur) as usize;
        cur += 2;
        if n_toks > 256 {
            return None;
        }
        let mut tokens = Vec::with_capacity(n_toks);
        let mut is_var = Vec::with_capacity(n_toks);
        for _ in 0..n_toks {
            let v = *b.get(cur)? != 0;
            cur += 1;
            let tok = read_str_u32(b, &mut cur)?;
            is_var.push(v);
            tokens.push(tok);
        }
        if !need(cur, 24) {
            return None;
        }
        let count = le_u64(b, cur);
        cur += 8;
        let first_line = le_u64(b, cur);
        cur += 8;
        let last_line = le_u64(b, cur);
        cur += 8;
        let first_ts_ms = read_opt_i64(b, &mut cur)?;
        let last_ts_ms = read_opt_i64(b, &mut cur)?;
        let sample_body = read_str_u32(b, &mut cur)?;
        let sm_tag = *b.get(cur)?;
        cur += 1;
        let sample_multiline = if sm_tag == 1 { Some(read_str_u32(b, &mut cur)?) } else { None };
        if !need(cur, 16 + 16 * 8) {
            return None;
        }
        let slot_min_ms = le_i64(b, cur);
        cur += 8;
        let slot_span_ms = le_i64(b, cur);
        cur += 8;
        let mut time_slots = [0u64; 16];
        for ts_c in &mut time_slots {
            *ts_c = le_u64(b, cur);
            cur += 8;
        }
        clusters.push(TemplateCluster {
            sig_hash,
            severity,
            tokens,
            is_var,
            count,
            first_line,
            last_line,
            first_ts_ms,
            last_ts_ms,
            sample_body,
            sample_multiline,
            is_multiline,
            time_slots,
            slot_min_ms,
            slot_span_ms,
        });
    }

    let mut st = DrainState {
        clusters,
        exact_map: Default::default(),
        buckets: Default::default(),
        timeline: TimeHistogram { min_ts_ms, max_ts_ms, events, errors, bucket_ms, seeded },
        unique_raw_hll: hll,
        hazards: ChunkHazards {
            lf_count,
            crlf_count,
            nul_count,
            first_nul_off,
            invalid_utf8_count,
            first_invalid_utf8_off,
        },
        raw_lf_count,
        logical_start_lf_delta: 0,
        total_events,
        total_lines_in_events,
        level_counts,
        first_failure,
        healthy_before_failure,
        overflow_events,
        truncated_stream,
        retained_bytes: 0,
        ..DrainState::default()
    };
    st.rebuild_lookup_tables();
    Some(st)
}
