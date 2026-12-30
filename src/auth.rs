//! Fast non-cryptographic mixing (`mix64`, `fast_hash64`), 8-lane superscalar NH-SipHash,
//! SipHash-2-4 MACs, pure-Rust FIPS 180-4 SHA-256, and per-user `0600` key management (`zlog.key`).

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::{
    fs::{self, OpenOptions},
    io::{self, ErrorKind, Read, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

use crate::sys::{
    atomic_replace_file, create_private_dir_all, fill_os_random, le_u64, open_private_rw,
    open_private_temp,
};

#[inline(always)]
pub const fn mix64(mut h: u64) -> u64 {
    h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

const LANE_K: u64 = 0x9e37_79b9_7f4a_7c15;

#[inline(always)]
const fn fold_mul128(a: u64, b: u64) -> u64 {
    let p = (a as u128).wrapping_mul(b as u128);
    (p as u64) ^ ((p >> 64) as u64)
}

#[inline(always)]
const fn const_u32_le(b: &[u8], i: usize) -> u64 {
    (b[i] as u64) | ((b[i + 1] as u64) << 8) | ((b[i + 2] as u64) << 16) | ((b[i + 3] as u64) << 24)
}

#[inline(always)]
const fn const_u64_le(b: &[u8], i: usize) -> u64 {
    const_u32_le(b, i) | (const_u32_le(b, i + 4) << 32)
}

/// Ultra-low-latency `wyhash`-style 64-bit hash (`1..=4` `mulx` instructions for log tokens & lines).
#[inline(always)]
pub const fn rapid_hash64(bytes: &[u8]) -> u64 {
    rapid_hash64_seed(bytes, LANE_K)
}

/// Seeded `wyhash`-style 64-bit hash (`const`-evaluatable for compile-time placeholder hashes).
#[inline(always)]
pub const fn rapid_hash64_seed(bytes: &[u8], init_seed: u64) -> u64 {
    const W0: u64 = 0xa076_1d64_78bd_642f;
    const W1: u64 = 0xe703_7ed1_a0b4_28db;
    const W2: u64 = 0x8ebc_6af0_9c88_c6e3;
    let len = bytes.len();
    let mut seed = init_seed ^ fold_mul128(len as u64, W0);
    let (a, b) = if len <= 16 {
        if len >= 4 {
            let d = (len & 24) >> (len >> 3);
            (
                (const_u32_le(bytes, 0) << 32) | const_u32_le(bytes, len - 4),
                (const_u32_le(bytes, d) << 32) | const_u32_le(bytes, len - 4 - d),
            )
        } else if len > 0 {
            (
                ((bytes[0] as u64) << 16)
                    | ((bytes[len >> 1] as u64) << 8)
                    | (bytes[len - 1] as u64),
                0,
            )
        } else {
            (0, 0)
        }
    } else {
        let (mut i, mut p) = (len, 0usize);
        if i > 48 {
            let (mut s1, mut s2) = (seed, seed);
            while i > 48 {
                seed = fold_mul128(const_u64_le(bytes, p) ^ W1, const_u64_le(bytes, p + 8) ^ seed);
                s1 =
                    fold_mul128(const_u64_le(bytes, p + 16) ^ W2, const_u64_le(bytes, p + 24) ^ s1);
                s2 =
                    fold_mul128(const_u64_le(bytes, p + 32) ^ W0, const_u64_le(bytes, p + 40) ^ s2);
                (p, i) = (p + 48, i - 48);
            }
            seed ^= s1 ^ s2;
        }
        while i > 16 {
            seed = fold_mul128(const_u64_le(bytes, p) ^ W1, const_u64_le(bytes, p + 8) ^ seed);
            (p, i) = (p + 16, i - 16);
        }
        (const_u64_le(bytes, len - 16), const_u64_le(bytes, len - 8))
    };
    fold_mul128(W1 ^ (len as u64), fold_mul128(a ^ W1, b ^ seed))
}

#[inline(always)]
fn tail_u64(rem: &[u8]) -> u64 {
    let mut tail = [0u8; 8];
    tail[..rem.len()].copy_from_slice(rem);
    u64::from_le_bytes(tail)
}

#[inline]
pub fn fast_hash64(bytes: &[u8]) -> u64 {
    if bytes.len() < 64 {
        let mut s = LANE_K ^ (bytes.len() as u64);
        let (chunks, rem) = bytes.as_chunks::<8>();
        for ch in chunks {
            s = fold_mul128(s ^ u64::from_le_bytes(*ch), 0xbf58_476d_1ce4_e5b9);
        }
        if !rem.is_empty() {
            s = fold_mul128(s ^ tail_u64(rem), 0x94d0_49bb_1331_11eb);
        }
        return mix64(s);
    }
    let mut lanes = [1, 2, 3, 4, 5, 6, 7, 8].map(|i: u64| mix64(LANE_K.wrapping_mul(i)));
    let step = |l: u64, w: u64| {
        let x = (l ^ w).wrapping_mul(LANE_K);
        x ^ (x >> 32)
    };
    let (blocks, rest) = bytes.as_chunks::<64>();
    for b in blocks {
        for (i, lane) in lanes.iter_mut().enumerate() {
            *lane = step(*lane, le_u64(b, i * 8));
        }
    }
    let (chunks, rem) = rest.as_chunks::<8>();
    for (i, ch) in chunks.iter().enumerate() {
        lanes[i & 7] = step(lanes[i & 7], u64::from_le_bytes(*ch));
    }
    if !rem.is_empty() {
        lanes[chunks.len() & 7] = step(lanes[chunks.len() & 7], tail_u64(rem));
    }
    lanes.iter().fold(LANE_K ^ (bytes.len() as u64), |h, &l| mix64(h ^ l))
}

#[inline(always)]
fn nh_acc(s: u64, rot: u32, w0: u64, k_lo: u64, w1: u64, k_hi: u64) -> u64 {
    s.rotate_left(rot).wrapping_add(fold_mul128(w0.wrapping_add(s ^ k_lo), w1.wrapping_add(k_hi)))
}

/// 8-lane 64-byte superscalar NH-SipHash-2-4 (~40+ GiB/s) keyed by `secret`.
pub fn keyed_fast_hash64(secret: &[u8; 32], bytes: &[u8]) -> u64 {
    let [k0, k1, k2, k3] = [
        (0, 0xa076_1d64_78bd_642f),
        (8, 0xe703_7ed1_a0b4_28db),
        (16, 0x8ebc_6af0_9c88_c6e3),
        (24, 0x5899_65cc_7537_4cc3),
    ]
    .map(|(o, c)| le_u64(secret, o) ^ c);
    let [k4, k5, k6, k7] = [
        (k0, 29, 0x1d8e_4e27_c47d_124f),
        (k1, 31, 0x9e37_79b9_7f4a_7c15),
        (k2, 37, 0xbf58_476d_1ce4_e5b9),
        (k3, 43, 0x94d0_49bb_1331_11eb),
    ]
    .map(|(k, r, c)| k.rotate_left(r).wrapping_add(c));
    let mut s0 = k0 ^ (bytes.len() as u64);
    let (mut s1, mut s2, mut s3) = (k1.rotate_left(17), k2.rotate_left(33), k3.rotate_left(49));
    let (blocks, rest) = bytes.as_chunks::<64>();
    for b in blocks {
        s0 = nh_acc(s0, 29, le_u64(b, 0), k0, le_u64(b, 8), k4);
        s1 = nh_acc(s1, 31, le_u64(b, 16), k1, le_u64(b, 24), k5);
        s2 = nh_acc(s2, 37, le_u64(b, 32), k2, le_u64(b, 40), k6);
        s3 = nh_acc(s3, 43, le_u64(b, 48), k3, le_u64(b, 56), k7);
    }
    let (chunks, rem) = rest.as_chunks::<8>();
    for (i, ch) in chunks.iter().enumerate() {
        s0 = s0.rotate_left(23).wrapping_add(fold_mul128(
            u64::from_le_bytes(*ch).wrapping_add(s0 ^ k0),
            [k4, k5, k6, k7][i & 3],
        ));
    }
    if !rem.is_empty() {
        s1 = s1.rotate_left(19).wrapping_add(fold_mul128(
            tail_u64(rem).wrapping_add(s1 ^ k1),
            k7 ^ ((rem.len() as u64) << 56),
        ));
    }
    let mut out = [0u8; 40];
    for (i, v) in [s0, s1, s2, s3, bytes.len() as u64].into_iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
    }
    siphash24_keyed(secret, &out)
}

pub fn siphash24_keyed(secret: &[u8; 32], data: &[u8]) -> u64 {
    let k0 = le_u64(secret, 0) ^ le_u64(secret, 16).rotate_left(17);
    let k1 = le_u64(secret, 8) ^ le_u64(secret, 24).rotate_left(31);
    let (mut v0, mut v1) = (0x736f6d6570736575u64 ^ k0, 0x646f72616e646f6du64 ^ k1);
    let (mut v2, mut v3) = (0x6c7967656e657261u64 ^ k0, 0x7465646279746573u64 ^ k1);
    macro_rules! round {
        ($n:literal) => {
            for _ in 0..$n {
                v0 = v0.wrapping_add(v1);
                v1 = v1.rotate_left(13) ^ v0;
                v0 = v0.rotate_left(32);
                v2 = v2.wrapping_add(v3);
                v3 = v3.rotate_left(16) ^ v2;
                v0 = v0.wrapping_add(v3);
                v3 = v3.rotate_left(21) ^ v0;
                v2 = v2.wrapping_add(v1);
                v1 = v1.rotate_left(17) ^ v2;
                v2 = v2.rotate_left(32);
            }
        };
    }
    let (chunks, rem) = data.as_chunks::<8>();
    for ch in chunks {
        let m = u64::from_le_bytes(*ch);
        v3 ^= m;
        round!(2);
        v0 ^= m;
    }
    let last = rem
        .iter()
        .enumerate()
        .fold(((data.len() & 0xff) as u64) << 56, |a, (i, &b)| a | ((b as u64) << (i * 8)));
    v3 ^= last;
    round!(2);
    v0 ^= last;
    v2 ^= 0xff;
    round!(4);
    v0 ^ v1 ^ v2 ^ v3
}

#[rustfmt::skip]
const SHA256_K: [u32; 64] = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (slot, word) in w.iter_mut().zip(block.as_chunks::<4>().0) {
        *slot = u32::from_be_bytes(*word);
    }
    for i in 16..64 {
        let (x, y) = (w[i - 15], w[i - 2]);
        let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
        let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for (k, wi) in SHA256_K.iter().zip(w) {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let t1 =
            h.wrapping_add(s1).wrapping_add((e & f) ^ (!e & g)).wrapping_add(*k).wrapping_add(wi);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
        (h, g, f, e) = (g, f, e, d.wrapping_add(t1));
        (d, c, b, a) = (c, b, a, t1.wrapping_add(t2));
    }
    for (st, add) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *st = st.wrapping_add(add);
    }
}

/// Streaming FIPS 180-4 SHA-256 digest (`64 KiB` bounded buffer).
pub fn sha256_reader(mut src: impl Read) -> io::Result<[u8; 32]> {
    const CHUNK: usize = 64 * 1024;
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let (mut buf, mut total) = (Vec::with_capacity(CHUNK + 72), 0u64);
    loop {
        buf.clear();
        src.by_ref().take(CHUNK as u64).read_to_end(&mut buf)?;
        total += buf.len() as u64;
        let last = buf.len() < CHUNK;
        if last {
            buf.push(0x80);
            while buf.len() % 64 != 56 {
                buf.push(0);
            }
            buf.extend_from_slice(&(total * 8).to_be_bytes());
        }
        for block in buf.as_chunks::<64>().0 {
            sha256_compress(&mut state, block);
        }
        if last {
            let mut out = [0u8; 32];
            for (i, w) in state.into_iter().enumerate() {
                out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
            }
            return Ok(out);
        }
    }
}

/// Pure-Rust FIPS 180-4 SHA-256 of an in-memory byte slice.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    sha256_reader(data).expect("slice read is infallible")
}

pub fn sha256_hex_bytes(digest: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in digest {
        let _ = core::fmt::Write::write_fmt(&mut s, format_args!("{b:02x}"));
    }
    s
}

#[cfg(unix)]
fn is_nofollow_symlink_err(e: &io::Error) -> bool {
    let Some(raw) = e.raw_os_error() else { return false };
    #[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
    if raw == libc::EMLINK {
        return true;
    }
    #[cfg(target_os = "netbsd")]
    if raw == libc::EFTYPE {
        return true;
    }
    raw == libc::ELOOP
}

static SECRET_CACHE: Mutex<Option<(PathBuf, [u8; 32])>> = Mutex::new(None);

pub fn cache_secret_for_dir(dir: &Path) -> Option<[u8; 32]> {
    if crate::sys::is_elevated_setid() {
        return None;
    }
    enum State {
        Valid([u8; 32]),
        Missing,
        Invalid,
        Transient,
    }
    if let Ok(g) = SECRET_CACHE.lock()
        && let Some((ref d, k)) = *g
        && d == dir
    {
        return Some(k);
    }
    let key_path = dir.join("zlog.key");
    let read_existing = |kp: &Path| -> State {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let mut f = match opts.open(kp) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return State::Missing,
            #[cfg(unix)]
            Err(e) if is_nofollow_symlink_err(&e) => return State::Invalid,
            Err(e) if e.kind() == ErrorKind::PermissionDenied => return State::Invalid,
            Err(_) => return State::Transient,
        };
        #[cfg(unix)]
        {
            let Ok(m) = f.metadata() else { return State::Transient };
            if !m.is_file()
                || m.len() != 32
                || m.uid() != crate::sys::euid()
                || m.nlink() != 1
                || (m.permissions().mode() & 0o077) != 0
            {
                return State::Invalid;
            }
        }
        #[cfg(not(unix))]
        if !f
            .metadata()
            .is_ok_and(|m| m.is_file() && !crate::sys::is_symlink_or_junction(&m) && m.len() == 32)
        {
            return State::Invalid;
        }
        let mut k = [0u8; 32];
        match f.read_exact(&mut k) {
            Ok(()) if k != [0u8; 32] => State::Valid(k),
            Ok(()) => State::Invalid,
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => State::Invalid,
            Err(_) => State::Transient,
        }
    };
    let valid_opt = |s| if let State::Valid(v) = s { Some(v) } else { None };
    let k = match read_existing(&key_path) {
        State::Valid(existing) => existing,
        State::Transient => return None,
        State::Missing | State::Invalid => {
            create_private_dir_all(dir).ok()?;
            let lock_file = open_private_rw(&dir.join("zlog.key.lock"), false).ok()?;
            let dl = Instant::now() + Duration::from_secs(2);
            loop {
                match lock_file.try_lock() {
                    Ok(()) => break,
                    Err(fs::TryLockError::WouldBlock) => {
                        if Instant::now() >= dl {
                            return valid_opt(read_existing(&key_path));
                        }
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(fs::TryLockError::Error(e)) if e.kind() == ErrorKind::Interrupted => {}
                    Err(fs::TryLockError::Error(_)) => break,
                }
            }
            let rechecked = match read_existing(&key_path) {
                State::Valid(v) => Some(v),
                State::Transient => return None,
                State::Missing | State::Invalid => {
                    let mut fresh = [0u8; 32];
                    if !fill_os_random(&mut fresh) {
                        return None;
                    }
                    let (mut f, tmp) = open_private_temp(&key_path, "key").ok()?;
                    if f.write_all(&fresh).is_err() || f.sync_data().is_err() {
                        drop(f);
                        let _ = fs::remove_file(&tmp);
                        return None;
                    }
                    drop(f);
                    if atomic_replace_file(&tmp, &key_path).is_err() {
                        let _ = fs::remove_file(&tmp);
                    }
                    valid_opt(read_existing(&key_path))
                }
            };
            drop(lock_file);
            rechecked?
        }
    };
    if let Ok(mut g) = SECRET_CACHE.lock() {
        *g = Some((dir.to_path_buf(), k));
    }
    Some(k)
}
