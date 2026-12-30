//! Cross-platform SIGBUS-proof positional I/O, `0700`/`0600` private cache primitives,
//! umbrella directory guards, terminal control-byte sanitization, and isolated scratch helpers.

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(windows)]
use std::os::windows::fs::FileExt;
use std::{
    env,
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{self, ErrorKind, Read, Write},
    path::{Component, Path, PathBuf},
    sync::{
        OnceLock,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

static TEMP_SEQ: AtomicU32 = AtomicU32::new(1);
static PROC_NONCE: OnceLock<u64> = OnceLock::new();

pub fn fill_os_random(buf: &mut [u8]) -> bool {
    #[cfg(unix)]
    {
        File::open("/dev/urandom")
            .is_ok_and(|mut u| u.read_exact(buf).is_ok() && buf.iter().any(|&b| b != 0))
    }
    #[cfg(windows)]
    {
        #[link(name = "bcrypt")]
        unsafe extern "system" {
            fn BCryptGenRandom(h: *mut core::ffi::c_void, p: *mut u8, n: u32, f: u32) -> i32;
        }
        #[link(name = "advapi32")]
        unsafe extern "system" {
            fn SystemFunction036(buf: *mut core::ffi::c_void, len: u32) -> u8;
        }
        let n = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        let ok = unsafe { BCryptGenRandom(core::ptr::null_mut(), buf.as_mut_ptr(), n, 2) == 0 }
            || unsafe { SystemFunction036(buf.as_mut_ptr().cast(), n) != 0 };
        ok && buf.iter().any(|&b| b != 0)
    }
    #[cfg(target_os = "wasi")]
    {
        #[link(wasm_import_module = "wasi_snapshot_preview1")]
        unsafe extern "C" {
            fn random_get(buf: *mut u8, buf_len: usize) -> u16;
        }
        (unsafe { random_get(buf.as_mut_ptr(), buf.len()) == 0 }) && buf.iter().any(|&b| b != 0)
    }
    #[cfg(not(any(unix, windows, target_os = "wasi")))]
    {
        let _ = buf;
        false
    }
}

pub fn proc_nonce() -> u64 {
    *PROC_NONCE.get_or_init(|| {
        let mut raw = [0u8; 8];
        let _ = fill_os_random(&mut raw);
        let ns = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
        let addr = (&raw as *const [u8; 8] as usize) as u64;
        let z = u64::from_ne_bytes(raw)
            ^ ns.rotate_left(29)
            ^ addr.rotate_left(11)
            ^ u64::from(std::process::id()).rotate_left(17)
            ^ 0x9e37_79b9_7f4a_7c15;
        crate::auth::mix64(z).max(1)
    })
}

#[inline]
pub fn should_sweep_cache(env_override_var: &str) -> bool {
    env::var_os(env_override_var).is_some()
        || (proc_nonce().wrapping_add(u64::from(TEMP_SEQ.fetch_add(1, Ordering::Relaxed))) & 63)
            == 0
}

macro_rules! le_int {
    ($($fn_name:ident : $ty:ty : $n:literal),* $(,)?) => { $(
        #[inline(always)]
        pub fn $fn_name(b: &[u8], off: usize) -> $ty {
            <$ty>::from_le_bytes(b[off..off + $n].try_into().unwrap())
        }
    )* };
}
le_int!(le_u16: u16: 2, le_u32: u32: 4, le_u64: u64: 8, le_i64: i64: 8);

#[cfg(unix)]
#[inline]
pub fn euid() -> u32 {
    unsafe { libc::geteuid() }
}

#[inline]
pub fn is_elevated_setid() -> bool {
    #[cfg(unix)]
    {
        static ELEVATED: OnceLock<bool> = OnceLock::new();
        *ELEVATED.get_or_init(|| {
            if unsafe { libc::getuid() != libc::geteuid() || libc::getgid() != libc::getegid() } {
                return true;
            }
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                let mut buf = [0u8; 512];
                match File::open("/proc/self/auxv") {
                    Ok(mut f) => {
                        let (ws, n) =
                            (core::mem::size_of::<usize>(), f.read(&mut buf).unwrap_or(0));
                        for pair in buf[..n].chunks_exact(ws * 2) {
                            let tag = usize::from_ne_bytes(pair[..ws].try_into().unwrap());
                            let val = usize::from_ne_bytes(pair[ws..].try_into().unwrap());
                            if tag == 0 || (tag == 23 && val != 0) {
                                return tag == 23;
                            }
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::PermissionDenied => return true,
                    Err(_) => {}
                }
            }
            false
        })
    }
    #[cfg(not(unix))]
    false
}

pub fn ignore_benign_signals() {
    #[cfg(unix)]
    {
        static ONCE: OnceLock<()> = OnceLock::new();
        ONCE.get_or_init(|| unsafe {
            let _ = libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            let _ = libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        });
    }
}

pub fn effective_worker_threads(default_cap: usize, max_needed: usize) -> usize {
    for var in ["ZLOG_THREADS", "RAYON_NUM_THREADS"] {
        if let Some(n) = env::var_os(var).and_then(|v| v.to_str()?.parse::<usize>().ok())
            && n >= 1
        {
            return n.min(16).min(max_needed.max(1));
        }
    }
    if env::var_os("ZLOG_SWARM").is_some_and(|v| v == "1" || v == "true") {
        return 1;
    }
    let host_cpus = std::thread::available_parallelism().map_or(2, |n| n.get());
    #[cfg_attr(any(not(unix), target_os = "android"), allow(unused_mut))]
    let mut cap = host_cpus.min(default_cap.max(1));
    #[cfg(target_os = "linux")]
    {
        let tiny = |p: &str| -> Option<String> {
            let mut b = [0u8; 64];
            let n = File::open(p).ok()?.read(&mut b).ok()?;
            core::str::from_utf8(&b[..n]).ok().map(str::to_owned)
        };
        if let Some(s) = tiny("/sys/fs/cgroup/cpu.max") {
            let mut it = s.split_whitespace();
            if let (Some(qs), Some(ps)) = (it.next(), it.next())
                && let (Ok(q), Ok(p)) = (qs.parse::<u64>(), ps.parse::<u64>())
                && p > 0
            {
                cap = cap.min(q.div_ceil(p).max(1) as usize);
            }
        } else if let (Some(qs), Some(ps)) = (
            tiny("/sys/fs/cgroup/cpu/cpu.cfs_quota_us"),
            tiny("/sys/fs/cgroup/cpu/cpu.cfs_period_us"),
        ) && let (Ok(q), Ok(p)) = (qs.trim().parse::<i64>(), ps.trim().parse::<i64>())
            && q > 0
            && p > 0
        {
            cap = cap.min(((q + p - 1) / p).max(1) as usize);
        }
    }
    #[cfg(all(unix, not(target_os = "android")))]
    unsafe {
        let phys =
            (libc::sysconf(libc::_SC_NPROCESSORS_ONLN) as isize).max(host_cpus as isize) as f64;
        let mut avg = [0.0f64; 1];
        if libc::getloadavg(avg.as_mut_ptr(), 1) == 1 {
            if avg[0] >= phys * 2.0 {
                cap = 1;
            } else if avg[0] >= phys * 1.25 {
                cap = cap.min(2);
            }
        }
    }
    cap.min(max_needed.max(1)).max(1)
}

#[cfg(target_os = "wasi")]
fn wasi_pread(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::fd::AsRawFd;
    #[repr(C)]
    struct WasiCioved {
        buf: *mut u8,
        buf_len: usize,
    }
    #[link(wasm_import_module = "wasi_snapshot_preview1")]
    unsafe extern "C" {
        fn fd_pread(
            fd: i32,
            iovs: *const WasiCioved,
            iovs_len: usize,
            offset: u64,
            nread: *mut usize,
        ) -> u16;
    }
    let iov = WasiCioved { buf: buf.as_mut_ptr(), buf_len: buf.len() };
    let mut nread = 0usize;
    let rc = unsafe { fd_pread(file.as_raw_fd(), &iov, 1, offset, &mut nread) };
    if rc == 0 { Ok(nread) } else { Err(io::Error::from_raw_os_error(i32::from(rc))) }
}

pub fn pread_full(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<usize> {
    let mut total = 0usize;
    while !buf.is_empty() {
        #[cfg(unix)]
        let res = file.read_at(buf, offset);
        #[cfg(target_os = "wasi")]
        let res = wasi_pread(file, buf, offset);
        #[cfg(windows)]
        let res = file.seek_read(buf, offset);
        #[cfg(not(any(unix, windows, target_os = "wasi")))]
        let res = {
            use std::io::{Seek, SeekFrom};
            file.try_clone()
                .and_then(|mut c| c.seek(SeekFrom::Start(offset)).and_then(|_| c.read(buf)))
        };
        match res {
            Ok(0) => break,
            Ok(n) => {
                (total, offset) = (total + n, offset.saturating_add(n as u64));
                buf = &mut buf[n..];
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

pub fn is_dos_reserved_device(path: &Path) -> bool {
    let s = path.to_string_lossy();
    if s.starts_with(r"\\.\") || s.starts_with("//./") {
        return true;
    }
    let last = s.rsplit(['/', '\\']).next().unwrap_or(&s).trim_end_matches([' ', '.']);
    let up = last.split('.').next().unwrap_or(last).trim_end_matches(' ').to_ascii_uppercase();
    matches!(up.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || (up.len() == 4
            && (up.starts_with("COM") || up.starts_with("LPT"))
            && matches!(up.as_bytes()[3], b'1'..=b'9'))
}

#[inline]
pub fn is_symlink_or_junction(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        return meta.file_type().is_symlink() || (meta.file_attributes() & 0x400) != 0;
    }
    #[cfg(not(windows))]
    meta.file_type().is_symlink()
}

pub fn open_regular_ro(path: &Path) -> io::Result<(File, FileStamp)> {
    #[cfg(windows)]
    if is_dos_reserved_device(path) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("refusing reserved device '{}'", path.display()),
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NONBLOCK);
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("'{}' is not a regular file", path.display()),
        ));
    }
    let stamp = FileStamp::from_file_and_meta(&file, &meta);
    Ok((file, stamp))
}

pub fn reopen_for_worker(path: &Path, expected: &FileStamp) -> Option<File> {
    if !cfg!(windows) {
        return None;
    }
    let (f, got) = open_regular_ro(path).ok()?;
    let no_ino = [expected.ino, got.ino].into_iter().any(|i| i == 0 || i == u64::MAX);
    let same = if no_ino {
        (expected.dev == 0 || got.dev == 0 || got.dev == expected.dev)
            && (got.size, got.mtime_ns) == (expected.size, expected.mtime_ns)
    } else {
        (got.dev, got.ino) == (expected.dev, expected.ino)
    };
    same.then_some(f)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct FileStamp {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_ns: u64,
    pub ctime_ns: u64,
}

impl FileStamp {
    pub fn from_file_and_meta(file: &File, meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            let _ = file;
            let ns = |s: i64, n: i64| (s as u64).wrapping_mul(1_000_000_000).wrapping_add(n as u64);
            Self {
                dev: meta.dev(),
                ino: meta.ino(),
                size: meta.len(),
                mtime_ns: ns(meta.mtime(), meta.mtime_nsec()),
                ctime_ns: ns(meta.ctime(), meta.ctime_nsec()),
            }
        }
        #[cfg(not(unix))]
        {
            let ts = |r: io::Result<SystemTime>| {
                r.ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_nanos() as u64)
            };
            let mtime_ns = ts(meta.modified()).unwrap_or(0);
            let ctime_ns = ts(meta.created()).unwrap_or(mtime_ns);
            #[cfg(windows)]
            let (dev, ino) = win_file_id(file).unwrap_or((0, 0));
            #[cfg(not(windows))]
            let (dev, ino) = {
                let _ = file;
                (0, 0)
            };
            Self { dev, ino, size: meta.len(), mtime_ns, ctime_ns }
        }
    }
}

#[cfg(windows)]
fn win_file_id(file: &File) -> Option<(u64, u64)> {
    use std::os::windows::io::AsRawHandle;
    #[repr(C)]
    struct Info([u32; 13]);
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileInformationByHandle(f: *mut core::ffi::c_void, i: *mut Info) -> i32;
    }
    let mut i = Info([0; 13]);
    (unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut i) } != 0)
        .then(|| (u64::from(i.0[7]), (u64::from(i.0[11]) << 32) | u64::from(i.0[12])))
}

pub fn env_abs_path(key: &str) -> Option<PathBuf> {
    env::var_os(key).filter(|v| !v.is_empty()).map(PathBuf::from).filter(|p| p.is_absolute())
}

pub fn user_home_dir() -> Option<PathBuf> {
    (!is_elevated_setid())
        .then(|| env_abs_path("HOME").or_else(|| env_abs_path("USERPROFILE")))
        .flatten()
        .filter(|p| p.parent().is_some())
}

fn strip_verbatim_and_slash(s: &str) -> String {
    let sw = s.replace('\\', "/");
    if let Some(unc) = sw.strip_prefix("//?/UNC/") {
        format!("//{unc}")
    } else if let Some(rest) = sw.strip_prefix("//?/") {
        rest.to_string()
    } else {
        sw
    }
}

fn is_volatile_str(raw: &str) -> bool {
    let s = strip_verbatim_and_slash(raw);
    if ["/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp", "/dev/shm", "/run/shm"]
        .iter()
        .any(|bad| s == *bad || s.strip_prefix(bad).is_some_and(|r| r.starts_with('/')))
    {
        return true;
    }
    let tail = if s.len() >= 2 && s.as_bytes()[0].is_ascii_alphabetic() && s.as_bytes()[1] == b':' {
        &s[2..]
    } else {
        s.as_str()
    };
    let low = tail.to_ascii_lowercase();
    low == "/windows/temp" || low.starts_with("/windows/temp/")
}

fn is_volatile_lexical(cand: &Path) -> bool {
    is_volatile_str(&cand.to_string_lossy())
        || is_volatile_str(&normalize_lexical(cand).to_string_lossy())
}

fn walk_volatile_check(p: &Path, acc: &mut PathBuf, hops: &mut usize) -> bool {
    for comp in p.components() {
        match comp {
            Component::Prefix(pre) => {
                acc.clear();
                acc.push(pre.as_os_str());
            }
            Component::RootDir => {
                let pre = acc.components().next().and_then(|c| match c {
                    Component::Prefix(p) => Some(p.as_os_str().to_os_string()),
                    _ => None,
                });
                acc.clear();
                acc.extend(pre);
                acc.push(comp.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if is_volatile_lexical(acc) {
                    return true;
                }
                acc.pop();
            }
            Component::Normal(seg) => {
                acc.push(seg);
                if is_volatile_lexical(acc) {
                    return true;
                }
                if let Ok(target) = fs::read_link(&*acc) {
                    if *hops >= 16 {
                        return true;
                    }
                    *hops += 1;
                    if target.is_absolute() {
                        acc.clear()
                    } else {
                        let _ = acc.pop();
                    }
                    if walk_volatile_check(&target, acc, hops) {
                        return true;
                    }
                }
            }
        }
        if is_volatile_lexical(acc) {
            return true;
        }
    }
    false
}

pub fn is_volatile_tmp_path(p: &Path) -> bool {
    is_volatile_lexical(p) || walk_volatile_check(p, &mut PathBuf::new(), &mut 0)
}

pub fn canonicalize_existing_prefix(p: &Path) -> PathBuf {
    let (mut tail, mut cur) = (Vec::new(), p);
    loop {
        if let Ok(canon) = fs::canonicalize(cur) {
            let raw = canon.to_string_lossy();
            let mut base = raw
                .strip_prefix(r"\\?\UNC\")
                .map(|r| PathBuf::from(format!(r"\\{r}")))
                .or_else(|| raw.strip_prefix(r"\\?\").map(PathBuf::from))
                .unwrap_or(canon);
            base.extend(tail.into_iter().rev());
            return base;
        }
        let (Some(parent), Some(name)) = (cur.parent(), cur.file_name()) else {
            return p.to_path_buf();
        };
        if parent == cur {
            return p.to_path_buf();
        }
        tail.push(name.to_os_string());
        cur = parent;
    }
}

pub fn checked_non_volatile_dir(raw: PathBuf) -> Option<PathBuf> {
    if is_volatile_tmp_path(&raw) {
        return None;
    }
    let canon = canonicalize_existing_prefix(&raw);
    (!is_volatile_tmp_path(&canon)).then_some(canon)
}

fn local_app_base() -> Option<PathBuf> {
    env_abs_path("LOCALAPPDATA").or_else(|| user_home_dir().map(|h| h.join("AppData/Local")))
}

pub fn scratch_base_dir() -> Option<PathBuf> {
    if !is_elevated_setid()
        && let Some(p) = env_abs_path("TMPDIR").and_then(checked_non_volatile_dir)
    {
        return Some(p);
    }
    let base = if !is_elevated_setid()
        && let Some(xdg) = env_abs_path("XDG_CACHE_HOME")
    {
        xdg.join("scratch")
    } else if cfg!(windows) {
        local_app_base()?.join("zlog/scratch")
    } else {
        user_home_dir()?.join(".cache/scratch")
    };
    checked_non_volatile_dir(base)
}

pub struct TestScratchDir {
    path: PathBuf,
}

impl TestScratchDir {
    pub fn new(tag: &str) -> Self {
        let base = scratch_base_dir().expect("cannot resolve non-/tmp scratch base dir");
        create_private_dir_all(&base).expect("create scratch base");
        let clean: String =
            tag.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
        let nonce = proc_nonce();
        for _ in 0..128 {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = base.join(format!("zlog-test-{clean}-{nonce:016x}-{seq}"));
            assert!(!is_volatile_tmp_path(&dir), "refusing volatile tmp path");
            if create_private_dir_new(&dir).is_ok() {
                return Self { path: dir };
            }
        }
        panic!("exhausted TestScratchDir slots");
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestScratchDir {
    fn drop(&mut self) {
        let ok = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("zlog-test-"));
        if ok
            && self.path.is_absolute()
            && self.path.components().count() >= 4
            && !is_volatile_tmp_path(&self.path)
        {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn create_private_dir_new(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    return fs::DirBuilder::new().mode(0o700).create(dir);
    #[cfg(not(unix))]
    fs::DirBuilder::new().create(dir)
}

pub fn cache_root_dir() -> Option<PathBuf> {
    if is_elevated_setid() {
        return None;
    }
    if let Some(p) = env_abs_path("ZLOG_CACHE_DIR") {
        return checked_non_volatile_dir(p);
    }
    let root = if cfg!(windows) {
        local_app_base()?.join("zlog/v1")
    } else if env::var_os("XDG_CACHE_HOME").is_some_and(|v| !v.is_empty()) {
        env_abs_path("XDG_CACHE_HOME")?.join("zlog/v1")
    } else {
        user_home_dir()?.join(".cache/zlog/v1")
    };
    checked_non_volatile_dir(root)
}

fn perm_err(msg: &str) -> io::Error {
    io::Error::new(ErrorKind::PermissionDenied, msg)
}

pub fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    if is_volatile_tmp_path(dir) {
        return Err(perm_err("refusing volatile /tmp path"));
    }
    #[cfg(any(unix, windows))]
    {
        let (mut cur, mut created_leaf) = (PathBuf::new(), false);
        for comp in dir.components() {
            cur.push(comp);
            if matches!(comp, Component::Prefix(_) | Component::RootDir) {
                continue;
            }
            created_leaf = false;
            match fs::symlink_metadata(&cur) {
                Ok(m) if is_symlink_or_junction(&m) || !m.is_dir() => {
                    return Err(perm_err("symlink/junction in private path"));
                }
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => match create_private_dir_new(&cur) {
                    Ok(()) => created_leaf = true,
                    Err(ce) if ce.kind() == ErrorKind::AlreadyExists => {
                        let m = fs::symlink_metadata(&cur)?;
                        if is_symlink_or_junction(&m) || !m.is_dir() {
                            return Err(perm_err("race with symlink/junction"));
                        }
                    }
                    Err(ce) => return Err(ce),
                },
                Err(e) => return Err(e),
            }
        }
        #[cfg(windows)]
        let _ = created_leaf;
        #[cfg(unix)]
        {
            let dir_fd = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(dir)?;
            let meta = dir_fd.metadata()?;
            if !meta.is_dir() {
                return Err(perm_err("not a directory"));
            }
            let owned_leaf = dir.file_name().and_then(|n| n.to_str()).is_some_and(|s| {
                matches!(s, "zlog" | "v1")
                    || s.starts_with("zlog-test-")
                    || s.starts_with("update-tmp.")
            });
            if created_leaf || owned_leaf {
                if meta.uid() != euid() {
                    return Err(perm_err("private cache uid mismatch"));
                }
                if (meta.permissions().mode() & 0o077) != 0 {
                    dir_fd.set_permissions(fs::Permissions::from_mode(0o700))?;
                }
            }
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    fs::create_dir_all(dir)
}

pub(crate) fn verify_private_file(f: &File) -> Option<fs::Metadata> {
    let m = f.metadata().ok().filter(|m| m.is_file() && !is_symlink_or_junction(m))?;
    #[cfg(unix)]
    {
        if m.uid() != euid() || m.nlink() != 1 {
            return None;
        }
        if (m.permissions().mode() & 0o077) != 0 {
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
    }
    Some(m)
}

pub fn open_private_ro(path: &Path) -> Option<(File, fs::Metadata)> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let f = opts.open(path).ok()?;
    let m = verify_private_file(&f)?;
    Some((f, m))
}

pub fn read_bounded_regular_file(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let (file, _) = open_regular_ro(path)?;
    let mut buf = Vec::new();
    file.take((max_bytes + 1) as u64).read_to_end(&mut buf)?;
    (buf.len() <= max_bytes)
        .then_some(buf)
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "oversize regular file"))
}

pub fn modified_within(path: &Path, window: Duration) -> Option<bool> {
    let t = fs::metadata(path).and_then(|m| m.modified()).ok()?;
    match t.elapsed() {
        Ok(age) => Some(age < window),
        Err(e) if e.duration() <= Duration::from_secs(60) => Some(!window.is_zero()),
        Err(_) => Some(false),
    }
}

#[cfg(windows)]
pub fn spawn_without_std_handle_inherit(cmd: &mut std::process::Command) {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    const STD_IDS: [u32; 3] = [(-10i32) as u32, (-11i32) as u32, (-12i32) as u32];
    const INHERIT: u32 = 1;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetStdHandle(id: u32) -> isize;
        fn GetHandleInformation(h: isize, fl: *mut u32) -> i32;
        fn SetHandleInformation(h: isize, mask: u32, fl: u32) -> i32;
    }
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut saved = [(0isize, false); 3];
    for (slot, id) in saved.iter_mut().zip(STD_IDS) {
        let (h, mut fl) = (unsafe { GetStdHandle(id) }, 0u32);
        if !matches!(h, 0 | -1)
            && unsafe { GetHandleInformation(h, &mut fl) } != 0
            && (fl & INHERIT) != 0
            && unsafe { SetHandleInformation(h, INHERIT, 0) } != 0
        {
            *slot = (h, true);
        }
    }
    let _ = cmd.spawn();
    for (h, restore) in saved {
        if restore {
            let _ = unsafe { SetHandleInformation(h, INHERIT, INHERIT) };
        }
    }
}

pub fn open_private_rw(path: &Path, truncate: bool) -> io::Result<File> {
    ignore_benign_signals();
    if is_volatile_tmp_path(path) {
        return Err(perm_err("refusing volatile /tmp path"));
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let f = opts.open(path)?;
    verify_private_file(&f).ok_or_else(|| perm_err("untrusted cache file"))?;
    if truncate {
        f.set_len(0)?;
    }
    Ok(f)
}

pub fn open_private_temp(target: &Path, tag: &str) -> io::Result<(File, PathBuf)> {
    ignore_benign_signals();
    if is_volatile_tmp_path(target) {
        return Err(perm_err("refusing volatile /tmp path"));
    }
    let nonce = proc_nonce();
    let base_name = target.file_name().and_then(|n| n.to_str()).unwrap_or("cache");
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    for _ in 0..128 {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".{base_name}.{tag}.tmp.{nonce:016x}.{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        match opts.open(&tmp) {
            Ok(f) => return Ok((f, tmp)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(ErrorKind::AlreadyExists, "exhausted temp file slots"))
}

pub fn atomic_replace_file(staged: &Path, target: &Path) -> io::Result<()> {
    match fs::rename(staged, target) {
        Ok(()) => Ok(()),
        #[cfg(windows)]
        Err(e) if target.exists() => {
            let retired = target.with_extension(format!(
                "retire.{}.{}",
                std::process::id(),
                TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_file(&retired);
            fs::rename(target, &retired).map_err(|_| e)?;
            match fs::rename(staged, target) {
                Ok(()) => {
                    let _ = fs::remove_file(&retired);
                    Ok(())
                }
                Err(re) => {
                    let _ = fs::rename(&retired, target);
                    Err(re)
                }
            }
        }
        Err(e) => Err(e),
    }
}

pub fn atomic_write_private(target: &Path, tag: &str, payload: &[u8]) -> io::Result<()> {
    if let Some(parent) = target.parent() {
        create_private_dir_all(parent)?;
    }
    let (mut f, tmp) = open_private_temp(target, tag)?;
    let res = f.write_all(payload).and_then(|()| f.flush());
    drop(f);
    let res = res.and_then(|()| atomic_replace_file(&tmp, target));
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

pub fn is_system_umbrella_str(raw: &str) -> bool {
    const UNIX_SYS: &str =
        "/|/home|/Users|/Volumes|/mnt|/media|/run|/run/media|/proc|/sys|/dev|/var";
    const WIN_SYS: &str = "|/|/users|/windows|/program files|/program files (x86)|/programdata";
    let s = strip_verbatim_and_slash(raw);
    let tr = if s.len() > 1 { s.trim_end_matches('/') } else { s.as_str() };
    if UNIX_SYS.split('|').any(|u| u == tr) || tr.starts_with("/proc/") || tr.starts_with("/sys/") {
        return true;
    }
    if tr.len() >= 2 && tr.as_bytes()[0].is_ascii_alphabetic() && tr.as_bytes()[1] == b':' {
        let rest = tr[2..].to_ascii_lowercase();
        return WIN_SYS.split('|').any(|w| w == rest) || rest.starts_with("/windows/system32");
    }
    false
}

pub fn check_umbrella_dir(dir: &Path, max_depth: Option<usize>) -> Result<(), String> {
    const HOME_SUBS: &str = "|Desktop|Desktop/Personal_Projects|.cache|.local/share|Library|AppData|AppData/Local|AppData/Roaming";
    if max_depth.is_some_and(|d| d <= 2)
        || env::var_os("ZLOG_ALLOW_UMBRELLA").is_some_and(|v| v == "1")
    {
        return Ok(());
    }
    let clean_canon = |p: &Path| {
        if fs::canonicalize(p).is_ok() {
            canonicalize_existing_prefix(p)
        } else {
            canonicalize_existing_prefix(&normalize_lexical(p))
        }
    };
    let canon = clean_canon(dir);
    let is_sys =
        [canon.as_path(), dir].iter().any(|p| is_system_umbrella_str(&p.to_string_lossy()));
    let is_home = user_home_dir().map(|h| clean_canon(&h)).is_some_and(|h| {
        HOME_SUBS.split('|').any(|r| canon == if r.is_empty() { h.clone() } else { h.join(r) })
    });
    let is_extra = env::var_os("ZLOG_EXTRA_UMBRELLA_DIRS").is_some_and(|raw| {
        env::split_paths(&raw).any(|p| !p.as_os_str().is_empty() && clean_canon(&p) == canon)
    });
    if is_sys || is_home || is_extra {
        return Err(format!(
            "refusing unbounded recursive scan on umbrella path '{}' (pass a specific log directory, `--max-depth 2`, or `ZLOG_ALLOW_UMBRELLA=1`)",
            dir.display()
        ));
    }
    Ok(())
}

fn normalize_lexical(p: &Path) -> PathBuf {
    let mut out = if p.is_absolute() {
        PathBuf::new()
    } else {
        env::current_dir().unwrap_or_else(|_| ".".into())
    };
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

pub fn sanitize_tty_str(input: &str, is_tty: bool) -> String {
    let is_ctrl = |ch: char| {
        let c = ch as u32;
        ch != '\n' && ch != '\t' && (c < 0x20 || c == 0x7f || (0x80..=0x9f).contains(&c))
    };
    if !is_tty && !input.chars().any(is_ctrl) {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if is_ctrl(ch) {
            let _ = write!(out, "\\x{:02x}", ch as u32);
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn json_escape_into(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}

#[derive(Default)]
pub struct JsonOut(pub String);

impl JsonOut {
    pub fn new() -> Self {
        Self(String::with_capacity(512))
    }
    fn sep(&mut self) {
        if !matches!(self.0.as_bytes().last(), Some(b'{' | b'[') | None) {
            self.0.push(',');
        }
    }
    fn key(&mut self, k: &str) {
        self.sep();
        self.0.push('"');
        json_escape_into(&mut self.0, k);
        self.0.push_str("\":");
    }
    fn block(&mut self, open: char, close: char, f: impl FnOnce(&mut Self)) -> &mut Self {
        self.0.push(open);
        f(self);
        self.0.push(close);
        self
    }
    pub fn obj(&mut self, f: impl FnOnce(&mut Self)) -> &mut Self {
        self.sep();
        self.block('{', '}', f)
    }
    pub fn field_obj(&mut self, k: &str, f: impl FnOnce(&mut Self)) -> &mut Self {
        self.key(k);
        self.block('{', '}', f)
    }
    pub fn field_arr(&mut self, k: &str, f: impl FnOnce(&mut Self)) -> &mut Self {
        self.key(k);
        self.block('[', ']', f)
    }
    pub fn str(&mut self, k: &str, v: &str) -> &mut Self {
        self.key(k);
        self.0.push('"');
        json_escape_into(&mut self.0, v);
        self.0.push('"');
        self
    }
    pub fn num(&mut self, k: &str, v: impl core::fmt::Display) -> &mut Self {
        self.key(k);
        let _ = write!(self.0, "{v}");
        self
    }
    pub fn bool(&mut self, k: &str, v: bool) -> &mut Self {
        self.key(k);
        self.0.push_str(if v { "true" } else { "false" });
        self
    }
    pub fn null(&mut self, k: &str) -> &mut Self {
        self.key(k);
        self.0.push_str("null");
        self
    }
    pub fn opt_str(&mut self, k: &str, v: Option<&str>) -> &mut Self {
        if let Some(s) = v { self.str(k, s) } else { self.null(k) }
    }
    pub fn opt_num(&mut self, k: &str, v: Option<impl core::fmt::Display>) -> &mut Self {
        if let Some(n) = v { self.num(k, n) } else { self.null(k) }
    }
    pub fn finish_line(mut self, out: &mut dyn Write) -> io::Result<()> {
        self.0.push('\n');
        out.write_all(self.0.as_bytes())
    }
}

pub fn peak_rss_kib() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let mut buf = Vec::with_capacity(4096);
        if let Ok(f) = File::open("/proc/self/status")
            && f.take(16384).read_to_end(&mut buf).is_ok()
            && let Some(v) = String::from_utf8_lossy(&buf).lines().find_map(|l| {
                l.strip_prefix("VmHWM:")?.split_ascii_whitespace().next()?.parse::<u64>().ok()
            })
        {
            return v;
        }
    }
    #[cfg(unix)]
    unsafe {
        let mut ru = core::mem::zeroed::<libc::rusage>();
        if libc::getrusage(libc::RUSAGE_SELF, &mut ru) == 0 {
            let rss = ru.ru_maxrss as u64;
            return if cfg!(any(target_os = "macos", target_os = "ios")) {
                rss / 1024
            } else {
                rss
            };
        }
    }
    #[cfg(windows)]
    unsafe {
        #[repr(C)]
        struct Pmc(u32, u32, [usize; 8]);
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetCurrentProcess() -> *mut core::ffi::c_void;
            fn K32GetProcessMemoryInfo(p: *mut core::ffi::c_void, c: *mut Pmc, cb: u32) -> i32;
        }
        let mut pmc = Pmc(core::mem::size_of::<Pmc>() as u32, 0, [0; 8]);
        if K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.0) != 0 {
            return (pmc.2[0] as u64) / 1024;
        }
    }
    0
}
