//! Authenticated `ZLOGIDX1` incremental append-checkpoint cache (`~/.cache/zlog/v1`).
//! Checkpoints `(dev, ino, head_hash_64k, anchor_hash_4k, byte_offset)` + Drain cluster state
//! so re-checking a growing `10 GiB` pipeline log scans ONLY the newly appended tail in `< 1 ms`.

use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

use crate::{
    auth::{cache_secret_for_dir, keyed_fast_hash64, rapid_hash64},
    drain::{DrainState, FirstFailureRecord, TemplateCluster},
    simd::{ChunkHazards, Severity},
    sketch::{Hll10, TimeHistogram},
    sys::{
        FileStamp, atomic_write_private, cache_root_dir, create_private_dir_all, le_u32, le_u64,
        modified_within, open_private_ro, pread_full,
    },
};

const MAGIC: &[u8; 8] = b"ZLOGIDX1";
const FORMAT_VERSION: u32 = 8;
const HEAD_PROBE_CAP: usize = 64 * 1024;
const ANCHOR_PROBE_CAP: usize = 4 * 1024;
const DEFAULT_MAX_CACHE_MB: u64 = 512;
const MAX_CACHE_FILE_BYTES: u64 = 4 * 1024 * 1024;
const HEADER_LEN: usize = 80;

pub struct CheckpointHit {
    pub state: DrainState,
    pub byte_offset: u64,
    pub line_offset: u64,
    pub head_hash: u64,
    pub append_safe: bool,
    pub delim: u8,
}

pub fn cache_file_for_log(canon_path: &Path) -> Option<(PathBuf, PathBuf)> {
    let root = cache_root_dir()?;
    let ver_h = rapid_hash64(env!("CARGO_PKG_VERSION").as_bytes());
    let path_h = crate::auth::rapid_hash64_seed(canon_path.as_os_str().as_encoded_bytes(), ver_h);
    Some((root.clone(), root.join(format!("ckpt-{path_h:016x}.zlidx"))))
}

fn compute_head_and_anchor_hashes(
    file: &fs::File,
    offset: u64,
    known_head_hash: Option<u64>,
) -> io::Result<(u64, u64)> {
    let anchor_len = (offset.min(ANCHOR_PROBE_CAP as u64)) as usize;
    if let Some(head_hash) = known_head_hash {
        let mut abuf = [0u8; ANCHOR_PROBE_CAP];
        let got_a = pread_full(file, &mut abuf[..anchor_len], offset - anchor_len as u64)?;
        return Ok((head_hash, rapid_hash64(&abuf[..got_a])));
    }
    let head_len = (offset.min(HEAD_PROBE_CAP as u64)) as usize;
    let mut head_buf = vec![0u8; head_len];
    let got_h = pread_full(file, &mut head_buf, 0)?;
    let head_hash = rapid_hash64(&head_buf[..got_h]);
    let anchor_hash = if offset <= HEAD_PROBE_CAP as u64 && got_h >= anchor_len {
        rapid_hash64(&head_buf[got_h - anchor_len..got_h])
    } else {
        let mut abuf = [0u8; ANCHOR_PROBE_CAP];
        let got_a = pread_full(file, &mut abuf[..anchor_len], offset - anchor_len as u64)?;
        rapid_hash64(&abuf[..got_a])
    };
    Ok((head_hash, anchor_hash))
}

/// Loads a verified `ZLOGIDX1` checkpoint if `file` has stayed identical or been strictly appended to.
pub fn load_append_checkpoint(
    canon_path: &Path,
    file: &fs::File,
    stamp: &FileStamp,
) -> Option<CheckpointHit> {
    if stamp.size == 0 {
        return None;
    }
    let (root, ckpt_path) = cache_file_for_log(canon_path)?;
    let secret = cache_secret_for_dir(&root)?;
    let (cf, meta) = open_private_ro(&ckpt_path)?;
    if !(HEADER_LEN as u64 + 8..=MAX_CACHE_FILE_BYTES).contains(&meta.len()) {
        return None;
    }
    let mut raw = Vec::with_capacity(meta.len() as usize);
    cf.take(MAX_CACHE_FILE_BYTES + 1).read_to_end(&mut raw).ok()?;
    if !(HEADER_LEN + 8..=MAX_CACHE_FILE_BYTES as usize).contains(&raw.len())
        || &raw[0..8] != MAGIC
        || le_u32(&raw, 8) != FORMAT_VERSION
    {
        return None;
    }

    let (body, mac_bytes) = raw.split_at(raw.len() - 8);
    if le_u64(mac_bytes, 0) != keyed_fast_hash64(&secret, body) {
        return None;
    }

    let flags = le_u32(body, 12);
    let append_safe = (flags & 1) != 0;
    let delim = if (flags & 2) != 0 { b'\r' } else { b'\n' };
    let [sd, si, so, sl, sh, sa, sm, sc] =
        [16, 24, 32, 40, 48, 56, 64, 72].map(|o| le_u64(body, o));
    let valid_ino = |i: u64| i != 0 && i != u64::MAX;
    let ino_bad = valid_ino(stamp.ino) && valid_ino(si) && (stamp.ino != si || stamp.dev != sd);
    let win_ct_bad = cfg!(windows) && stamp.ctime_ns != 0 && sc != 0 && stamp.ctime_ns != sc;
    if so == 0
        || stamp.size < so
        || (stamp.size > so && !append_safe)
        || ino_bad
        || win_ct_bad
        || (stamp.size == so && (stamp.mtime_ns != sm || stamp.ctime_ns != sc))
    {
        return None;
    }

    let (cur_head_h, cur_anchor_h) = compute_head_and_anchor_hashes(file, so, None).ok()?;
    if cur_head_h != sh || cur_anchor_h != sa {
        return None;
    }

    Some(CheckpointHit {
        state: deserialize_drain_state(&body[HEADER_LEN..])?,
        byte_offset: so,
        line_offset: sl,
        head_hash: cur_head_h,
        append_safe,
        delim,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn save_append_checkpoint(
    canon_path: &Path,
    file: &fs::File,
    stamp: &FileStamp,
    byte_offset: u64,
    line_offset: u64,
    state: &DrainState,
    known_head_hash: Option<u64>,
    append_safe: bool,
    delim: u8,
) -> Option<()> {
    if byte_offset == 0 || state.clusters.len() > 16_384 {
        return None;
    }
    let (root, ckpt_path) = cache_file_for_log(canon_path)?;
    create_private_dir_all(&root).ok()?;
    let secret = cache_secret_for_dir(&root)?;
    let (head_h, anchor_h) =
        compute_head_and_anchor_hashes(file, byte_offset, known_head_hash).ok()?;

    let mut w = ByteWriter(Vec::with_capacity(8192));
    w.bytes(MAGIC);
    w.u32(FORMAT_VERSION);
    w.u32(u32::from(append_safe) | (u32::from(delim == b'\r') << 1));
    let (mt, ct) = (stamp.mtime_ns, stamp.ctime_ns);
    w.u64s(&[stamp.dev, stamp.ino, byte_offset, line_offset, head_h, anchor_h, mt, ct]);
    debug_assert_eq!(w.0.len(), HEADER_LEN);
    serialize_drain_state(state, &mut w);
    if (w.0.len() + 8) as u64 > MAX_CACHE_FILE_BYTES {
        return None;
    }
    let mac = keyed_fast_hash64(&secret, &w.0);
    w.u64(mac);
    atomic_write_private(&ckpt_path, "zlidx", &w.0).ok()?;
    if crate::sys::should_sweep_cache("ZLOG_CACHE_MAX_MB") {
        enforce_cache_budget(&root);
    }
    Some(())
}

pub fn enforce_cache_budget(root: &Path) {
    let max_bytes = std::env::var_os("ZLOG_CACHE_MAX_MB")
        .and_then(|s| s.to_str()?.parse::<u64>().ok())
        .unwrap_or(DEFAULT_MAX_CACHE_MB)
        .saturating_mul(1024 * 1024);
    let Ok(rd) = fs::read_dir(root) else { return };
    let (mut entries, mut total) = (Vec::new(), 0u64);
    for ent in rd.flatten() {
        let (p, fname) = (ent.path(), ent.file_name());
        let is_retire = fname.to_str().is_some_and(|s| s.contains(".retire."));
        if is_retire
            && modified_within(&p, std::time::Duration::from_secs(600)) == Some(false)
            && fs::remove_file(&p).is_ok()
        {
            continue;
        }
        if (is_retire || p.extension().and_then(|e| e.to_str()) == Some("zlidx"))
            && let Ok(m) = ent.metadata()
            && m.is_file()
        {
            total += m.len();
            let mt = if is_retire {
                0
            } else {
                m.modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_secs())
            };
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

struct ByteWriter(Vec<u8>);
struct ByteReader<'a> {
    b: &'a [u8],
    cur: usize,
}

macro_rules! impl_le_io {
    ($($name:ident : $ty:ty : $n:literal),* $(,)?) => {
        impl ByteWriter { $(fn $name(&mut self, v: $ty) { self.0.extend_from_slice(&v.to_le_bytes()); })* }
        impl<'a> ByteReader<'a> { $(fn $name(&mut self) -> Option<$ty> { Some(<$ty>::from_le_bytes(self.take($n)?.try_into().ok()?)) })* }
    };
}
impl_le_io!(u8: u8: 1, u16: u16: 2, u32: u32: 4, u64: u64: 8, i64: i64: 8);

impl ByteWriter {
    fn bool(&mut self, v: bool) {
        self.u8(u8::from(v));
    }
    fn bytes(&mut self, b: &[u8]) {
        self.0.extend_from_slice(b);
    }
    fn u64s(&mut self, vs: &[u64]) {
        vs.iter().for_each(|&v| self.u64(v));
    }
    fn str(&mut self, s: &str) {
        self.u32(s.len() as u32);
        self.bytes(s.as_bytes());
    }
    fn opt<T>(&mut self, v: Option<T>, f: impl FnOnce(&mut Self, T)) {
        self.bool(v.is_some());
        if let Some(x) = v {
            f(self, x);
        }
    }
}

impl<'a> ByteReader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.cur..self.cur.checked_add(n)?)?;
        self.cur += n;
        Some(s)
    }
    fn bool(&mut self) -> Option<bool> {
        Some(self.u8()? != 0)
    }
    fn u64s<const N: usize>(&mut self) -> Option<[u64; N]> {
        let mut a = [0u64; N];
        for x in &mut a {
            *x = self.u64()?;
        }
        Some(a)
    }
    fn str(&mut self) -> Option<String> {
        let n = self.u32()? as usize;
        Some(core::str::from_utf8(self.take(n)?).ok()?.to_string())
    }
    fn opt<T>(&mut self, f: impl FnOnce(&mut Self) -> Option<T>) -> Option<Option<T>> {
        match self.u8()? {
            0 => Some(None),
            1 => Some(Some(f(self)?)),
            _ => None,
        }
    }
    fn sev(&mut self) -> Option<Severity> {
        const SEVS: [Severity; 6] = [
            Severity::Unknown,
            Severity::Debug,
            Severity::Info,
            Severity::Warn,
            Severity::Error,
            Severity::Fatal,
        ];
        SEVS.get(self.u8()? as usize).copied()
    }
}

fn serialize_drain_state(st: &DrainState, w: &mut ByteWriter) {
    w.u64s(&[
        st.raw_lf_count,
        st.total_events,
        st.total_lines_in_events,
        st.healthy_before_failure,
        st.overflow_events,
    ]);
    w.bool(st.truncated_stream);
    w.bool(st.has_unterminated_tail);
    w.u64s(&st.level_counts);
    w.u64s(&[st.hazards.lf_count, st.hazards.crlf_count, st.hazards.nul_count]);
    w.opt(st.hazards.first_nul_off.map(|x| x as i64), ByteWriter::i64);
    w.u64(st.hazards.invalid_utf8_count);
    w.opt(st.hazards.first_invalid_utf8_off.map(|x| x as i64), ByteWriter::i64);
    w.bytes(&st.unique_raw_hll.regs);
    w.bool(st.timeline.seeded);
    for v in [st.timeline.min_ts_ms, st.timeline.max_ts_ms, st.timeline.bucket_ms] {
        w.i64(v);
    }
    for i in 0..64 {
        w.u64s(&[st.timeline.events[i], st.timeline.errors[i]]);
    }
    w.opt(st.first_failure.as_ref(), |w, ff| {
        w.u64(ff.line_no);
        w.opt(ff.ts_ms, ByteWriter::i64);
        w.u8(ff.severity as u8);
        w.u64(ff.preceding_healthy_events);
        w.str(&ff.summary);
        w.opt(ff.full_text.as_deref(), ByteWriter::str);
        w.opt(ff.source_file.as_deref(), ByteWriter::str);
    });
    w.u32(st.clusters.len() as u32);
    for cl in &st.clusters {
        w.u64(cl.sig_hash);
        w.u8(cl.severity as u8);
        w.bool(cl.is_multiline);
        w.u16(cl.tokens.len() as u16);
        for (tok, &var) in cl.tokens.iter().zip(&cl.is_var) {
            w.bool(var);
            w.str(tok);
        }
        w.u64s(&[cl.count, cl.first_line, cl.last_line]);
        w.opt(cl.first_ts_ms, ByteWriter::i64);
        w.opt(cl.last_ts_ms, ByteWriter::i64);
        w.str(&cl.sample_body);
        w.opt(cl.sample_multiline.as_deref(), ByteWriter::str);
        w.i64(cl.slot_min_ms);
        w.i64(cl.slot_span_ms);
        w.u64s(&cl.time_slots);
    }
}

fn deserialize_drain_state(b: &[u8]) -> Option<DrainState> {
    let mut r = ByteReader { b, cur: 0 };
    let [
        raw_lf_count,
        total_events,
        total_lines_in_events,
        healthy_before_failure,
        overflow_events,
    ] = r.u64s()?;
    let (truncated_stream, has_unterminated_tail, level_counts, [lf_count, crlf_count, nul_count]) =
        (r.bool()?, r.bool()?, r.u64s::<6>()?, r.u64s()?);
    let hazards = ChunkHazards {
        lf_count,
        crlf_count,
        nul_count,
        first_nul_off: r.opt(ByteReader::i64)?.map(|x| x as u64),
        invalid_utf8_count: r.u64()?,
        first_invalid_utf8_off: r.opt(ByteReader::i64)?.map(|x| x as u64),
    };
    let mut unique_raw_hll = Hll10::default();
    unique_raw_hll.regs.copy_from_slice(r.take(1024)?);
    let (seeded, min_ts_ms, max_ts_ms, bucket_ms) =
        (r.bool()?, r.i64()?, r.i64()?, r.i64()?.max(1));
    let (mut events, mut errors) = ([0u64; 64], [0u64; 64]);
    for i in 0..64 {
        (events[i], errors[i]) = (r.u64()?, r.u64()?);
    }
    let first_failure = r.opt(|r| {
        Some(FirstFailureRecord {
            line_no: r.u64()?,
            ts_ms: r.opt(ByteReader::i64)?,
            severity: r.sev()?,
            preceding_healthy_events: r.u64()?,
            summary: r.str()?,
            full_text: r.opt(ByteReader::str)?,
            source_file: r.opt(ByteReader::str)?,
        })
    })?;
    let n_clusters = Some(r.u32()? as usize).filter(|&n| n <= 16_384)?;
    let mut clusters = Vec::with_capacity(n_clusters);
    for _ in 0..n_clusters {
        let (sig_hash, severity, is_multiline, n_toks) =
            (r.u64()?, r.sev()?, r.bool()?, Some(r.u16()? as usize).filter(|&n| n <= 256)?);
        let (mut tokens, mut is_var) = (Vec::with_capacity(n_toks), Vec::with_capacity(n_toks));
        for _ in 0..n_toks {
            is_var.push(r.bool()?);
            tokens.push(r.str()?);
        }
        let ([count, first_line, last_line], first_ts_ms, last_ts_ms) =
            (r.u64s()?, r.opt(ByteReader::i64)?, r.opt(ByteReader::i64)?);
        let (sample_body, sample_multiline) = (r.str()?, r.opt(ByteReader::str)?);
        let (slot_min_ms, slot_span_ms, time_slots) = (r.i64()?, r.i64()?, r.u64s::<16>()?);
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
        timeline: TimeHistogram { min_ts_ms, max_ts_ms, events, errors, bucket_ms, seeded },
        unique_raw_hll,
        hazards,
        raw_lf_count,
        has_unterminated_tail,
        total_events,
        total_lines_in_events,
        level_counts,
        first_failure,
        healthy_before_failure,
        overflow_events,
        truncated_stream,
        ..DrainState::default()
    };
    st.rebuild_lookup_tables();
    Some(st)
}
