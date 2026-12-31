//! Zero-dependency GitHub Releases self-update and 24h background auto-update.

use std::{
    env,
    ffi::OsString,
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{self, ErrorKind, Read as _},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::{
    auth::{sha256_hex_bytes, sha256_reader},
    sys::{
        atomic_replace_file, atomic_write_private, cache_root_dir, create_private_dir_all,
        env_abs_path, env_bool, is_volatile_tmp_path, modified_within, open_private_ro,
        open_private_rw, parse_bool, read_bounded_regular_file, user_home_dir,
    },
};

const REPO_URL: &str = env!("CARGO_PKG_REPOSITORY");
const VERSION: &str = env!("CARGO_PKG_VERSION");
const STAMP: &str = "autoupdate.stamp";
const BACKOFF_STAMP: &str = "autoupdate.backoff";
const LAST_ERROR_FILE: &str = "autoupdate.last_error";
const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 3600);
const FAILURE_BACKOFF: Duration = Duration::from_secs(3600);
const STALE_AFTER: Duration = Duration::from_secs(600);
const EXE: &str = env::consts::EXE_SUFFIX;
const TARGETS: &str = "x86_64-unknown-linux-musl x86_64-unknown-linux-gnu \
aarch64-unknown-linux-musl aarch64-unknown-linux-gnu aarch64-apple-darwin \
x86_64-apple-darwin x86_64-pc-windows-msvc aarch64-pc-windows-msvc";

macro_rules! ensure {
    ($cond:expr, $($arg:tt)*) => {
        if !($cond) { return Err(format!($($arg)*)); }
    };
}

#[cfg(windows)]
fn win_sys32(rel: &str) -> PathBuf {
    env_abs_path("SystemRoot").unwrap_or_else(|| PathBuf::from(r"C:\Windows")).join(rel)
}

fn curl_bin() -> PathBuf {
    #[cfg(windows)]
    return win_sys32(r"System32\curl.exe");
    #[cfg(not(windows))]
    PathBuf::from("curl")
}

#[cfg(windows)]
fn powershell_bin() -> PathBuf {
    let ps5 = win_sys32(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    if ps5.is_file() {
        return ps5;
    }
    crate::around_diff::find_companion_bin("pwsh")
        .or_else(|| {
            env_abs_path("ProgramFiles")
                .map(|p| p.join(r"PowerShell\7\pwsh.exe"))
                .filter(|p| p.is_file())
        })
        .unwrap_or(ps5)
}

fn raw_zlog_config_dir() -> Option<PathBuf> {
    if crate::sys::is_elevated_setid() {
        return None;
    }
    if env::var_os("ZLOG_CONFIG_DIR").is_some_and(|v| !v.is_empty()) {
        return env_abs_path("ZLOG_CONFIG_DIR");
    }
    #[cfg(windows)]
    if let Some(a) = env_abs_path("APPDATA").map(|p| p.join("zlog"))
        && crate::sys::checked_config_dir(a.clone()).is_some()
    {
        return Some(a);
    }
    let base =
        env_abs_path("XDG_CONFIG_HOME").or_else(|| Some(user_home_dir()?.join(".config")))?;
    Some(base.join("zlog"))
}

pub fn zlog_config_dir() -> Option<PathBuf> {
    raw_zlog_config_dir().and_then(crate::sys::checked_config_dir)
}

pub fn is_config_dir_symlinked() -> bool {
    let Some(raw) = raw_zlog_config_dir() else {
        return true;
    };
    fs::symlink_metadata(&raw).is_ok_and(|m| crate::sys::is_symlink_or_junction(&m))
}

pub fn autoupdate_config_path() -> Option<PathBuf> {
    Some(zlog_config_dir()?.join("autoupdate"))
}

fn autoupdate_policy() -> (bool, &'static str) {
    for k in ["ZLOG_OFFLINE", "ZLOG_NO_AUTO_UPDATE"] {
        if env_bool(k) == Some(true) {
            return (false, k);
        }
    }
    if let Some(on) = env_bool("ZLOG_AUTO_UPDATE") {
        return (on, "ZLOG_AUTO_UPDATE");
    }
    let Some(cfg) = autoupdate_config_path() else { return (false, "no config directory") };
    match fs::symlink_metadata(&cfg) {
        Err(e) if e.kind() == ErrorKind::NotFound => return (true, "default"),
        Err(_) => return (false, "unreadable config file"),
        Ok(_) => {}
    }
    let Some(f) = crate::sys::open_trusted_config_ro(&cfg) else {
        return (false, "unreadable config file");
    };
    let mut b = Vec::new();
    if f.take(257).read_to_end(&mut b).is_err() || b.len() > 256 {
        return (false, "unreadable config file");
    }
    parse_bool(&String::from_utf8_lossy(&b))
        .map_or((false, "unrecognized config file"), |on| (on, "config file"))
}

pub fn is_package_managed_binary(exe: &Path) -> bool {
    const PRE: &str = "/nix/store/ /opt/homebrew/ /home/linuxbrew/ /usr/local/cellar/ /snap/ /usr/bin/ /bin/ /sbin/ /usr/sbin/";
    const SUB: &str = "/cellar/ /snap/ /.cargo/bin/ /cargo/bin/ /scoop/apps/ /scoop/shims/ /chocolatey/ /microsoft/winget/ /winget/";
    let c = fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
    let s = c.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    let cargo_pkg = c
        .parent()
        .and_then(Path::parent)
        .and_then(|r| read_bounded_regular_file(&r.join(".crates.toml"), 262_144).ok())
        .is_some_and(|b| String::from_utf8_lossy(&b).contains("zenlog "));
    PRE.split_ascii_whitespace().any(|p| s.starts_with(p))
        || SUB.split_ascii_whitespace().any(|p| s.contains(p))
        || cargo_pkg
}

fn is_build_artifact(exe: &Path) -> bool {
    let s = exe.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    s.split_once("/target/").is_some_and(|(_, r)| r.contains("debug/") || r.contains("release/"))
        || exe.parent().is_some_and(|p| p.join("deps").is_dir() && p.join(".fingerprint").is_dir())
}

pub fn autoupdate_last_error() -> Option<String> {
    let root = cache_root_dir()?;
    let (f, _) = open_private_ro(&root.join(LAST_ERROR_FILE))?;
    let mut raw = Vec::new();
    f.take(1025).read_to_end(&mut raw).ok().filter(|_| raw.len() <= 1024)?;
    let s = crate::sys::sanitize_tty_str(&String::from_utf8_lossy(&raw), true);
    let trimmed = s.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

pub fn doctor_autoupdate_summary(exe: &Path) -> String {
    if is_package_managed_binary(exe) {
        return "off (installed by a package manager; update through it)".into();
    }
    if is_build_artifact(exe) {
        return "off (local build output)".into();
    }
    if !has_prebuilt_host_target() {
        return "off (source build; no prebuilt release archive for this host)".into();
    }
    let mut base = match autoupdate_policy() {
        (true, why) => format!(
            "on ({why}; checks GitHub Releases every 24h, `zlog --auto-update off` to stop)"
        ),
        (false, why) => format!("off ({why}; `zlog --auto-update on` to enable)"),
    };
    if let Some(err) = autoupdate_last_error() {
        let _ = write!(base, "; last_error: {err}");
    }
    base
}

pub fn run_autoupdate_cli(args: &[OsString]) -> Result<String, (u8, String)> {
    const USAGE: &str = "usage: zlog --auto-update [on | off | status]";
    let mode = match args {
        [] => "status".into(),
        [one] => one.to_string_lossy(),
        _ => return Err((2, USAGE.into())),
    };
    let on = match mode.as_ref() {
        "on" => true,
        "off" => false,
        "status" => {
            let exe = env::current_exe().unwrap_or_default();
            let sum = doctor_autoupdate_summary(&fs::canonicalize(&exe).unwrap_or(exe));
            let shown = autoupdate_config_path()
                .map_or_else(|| "<unavailable>".into(), |p| p.display().to_string());
            return Ok(format!("zlog auto-update: {sum}\n  config file: {shown}"));
        }
        _ => return Err((2, USAGE.into())),
    };
    let cfg =
        autoupdate_config_path().ok_or_else(|| (1, "cannot resolve config directory".into()))?;
    let shown = cfg.display();
    let body: &[u8] = if on { b"on\n" } else { b"off\n" };
    atomic_write_private(&cfg, "cfg", body)
        .map_err(|e| (1, format!("cannot write {shown}: {e}")))?;
    if let Some(root) = cache_root_dir().filter(|_| on) {
        let _ = fs::remove_file(root.join(STAMP));
        let _ = fs::remove_file(root.join(BACKOFF_STAMP));
    }
    let (mut msg, (eff, why)) =
        (format!("zlog auto-update turned {mode} ({shown})"), autoupdate_policy());
    if eff != on {
        let _ = write!(msg, "\nnote: {why} is set in this environment and overrides it");
    }
    Ok(msg)
}

fn touch_named_stamp(root: &Path, name: &str) -> bool {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    create_private_dir_all(root)
        .and_then(|()| open_private_rw(&root.join(name), true))
        .and_then(|mut f| io::Write::write_all(&mut f, format!("{now}\n").as_bytes()))
        .is_ok()
}

struct UpdateLockGuard(PathBuf);
impl Drop for UpdateLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn acquire_update_lock(root: &Path) -> Option<UpdateLockGuard> {
    let lock = root.join("autoupdate.lock");
    if modified_within(&lock, STALE_AFTER) == Some(false) {
        let _ = fs::remove_file(&lock);
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    create_private_dir_all(root).ok()?;
    opts.open(&lock).ok()?;
    Some(UpdateLockGuard(lock))
}

fn claim_background_slot(root: &Path, mark_24h: bool) -> bool {
    let Some(_guard) = acquire_update_lock(root) else { return false };
    if modified_within(&root.join(STAMP), CHECK_INTERVAL) == Some(true)
        || modified_within(&root.join(BACKOFF_STAMP), FAILURE_BACKOFF) == Some(true)
    {
        return false;
    }
    touch_named_stamp(root, if mark_24h { STAMP } else { BACKOFF_STAMP })
}

pub fn maybe_spawn_background_autoupdate() {
    const SKIP: &str =
        "CI RUST_TEST_THREADS NEXTEST NEXTEST_RUN_ID CARGO_MANIFEST_DIR ZLOG_AUTOUPDATE_CHILD";
    if cfg!(test)
        || cfg!(not(any(unix, windows)))
        || env_bool("ZLOG_OFFLINE") == Some(true)
        || env_bool("ZLOG_NO_AUTO_UPDATE") == Some(true)
        || env_bool("ZLOG_AUTO_UPDATE") == Some(false)
        || !has_prebuilt_host_target()
    {
        return;
    }
    let Some(root) = cache_root_dir() else { return };
    if modified_within(&root.join(STAMP), CHECK_INTERVAL) == Some(true)
        || modified_within(&root.join(BACKOFF_STAMP), FAILURE_BACKOFF) == Some(true)
        || SKIP.split_ascii_whitespace().any(|k| env::var_os(k).is_some())
    {
        return;
    }
    let exe = env::current_exe().ok().map(|e| fs::canonicalize(&e).unwrap_or(e));
    if !autoupdate_policy().0 || exe.as_deref().is_none_or(is_package_managed_binary) {
        if env_bool("ZLOG_NO_AUTO_UPDATE") != Some(true) && env_bool("ZLOG_AUTO_UPDATE").is_none() {
            let _ = claim_background_slot(&root, true);
        }
        return;
    }
    let Some(exe) = exe.filter(|e| !is_build_artifact(e)) else { return };
    #[cfg(unix)]
    {
        use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
        let dir = exe.parent().and_then(|d| std::ffi::CString::new(d.as_os_str().as_bytes()).ok());
        let unwritable = dir.is_none_or(|p| unsafe { libc::access(p.as_ptr(), libc::W_OK) } != 0);
        if unwritable || fs::metadata(&exe).map(|m| m.uid()).ok() != Some(crate::sys::euid()) {
            let _ = claim_background_slot(&root, true);
            return;
        }
    }
    if !claim_background_slot(&root, false) {
        return;
    }
    let mut cmd = Command::new(exe);
    cmd.current_dir(&root).env("ZLOG_AUTOUPDATE_CHILD", "1").env_remove("ZLOG_TELEMETRY");
    cmd.args(["--update", "--quiet-auto"]);
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    #[cfg(unix)]
    unsafe {
        use std::os::unix::process::CommandExt;
        let _ = cmd.process_group(0).pre_exec(reset_child_unix).spawn();
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0200);
        let _ = crate::sys::spawn_without_std_handle_inherit(&mut cmd);
    }
}

#[cfg(unix)]
fn reset_child_unix() -> io::Result<()> {
    for s in [libc::SIGPIPE, libc::SIGCHLD, libc::SIGXFSZ] {
        unsafe { libc::signal(s, libc::SIG_DFL) };
    }
    #[cfg(target_os = "linux")]
    if unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 4u32) } == 0 {
        return Ok(());
    }
    for fd in 3..512 {
        let fl = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if fl >= 0 {
            let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, fl | libc::FD_CLOEXEC) };
        }
    }
    Ok(())
}

type SemVer<'a> = ([u64; 3], bool, Vec<Result<u64, &'a str>>);

fn parse_semver(raw: &str) -> Option<SemVer<'_>> {
    let ok_id = |s: &str| {
        s.split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    };
    let t = raw.strip_prefix('v').unwrap_or(raw);
    let (rest, build) = t.split_once('+').map_or((t, None), |(r, b)| (r, Some(b)));
    let (core, pre) = rest.split_once('-').map_or((rest, None), |(c, p)| (c, Some(p)));
    if t.len() > 64 || [build, pre].into_iter().flatten().any(|s| !ok_id(s)) {
        return None;
    }
    let mut it = core.split('.').map(|n| n.parse().ok());
    let nums = [it.next()??, it.next()??, it.next()??];
    let pre_v =
        pre.map_or_else(Vec::new, |p| p.split('.').map(|s| s.parse().map_err(|_| s)).collect());
    it.next().is_none().then_some((nums, pre.is_none(), pre_v))
}

fn run(cmd: &mut Command) -> Option<String> {
    let o = cmd.env("LC_ALL", "C").env_remove("TAR_OPTIONS").stdin(Stdio::null()).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).into_owned())
}

fn download(url: &str, dest: &Path, allow_file_url: bool) -> Result<(), String> {
    if let Some(p) = url.strip_prefix("file://") {
        ensure!(
            allow_file_url,
            "refusing file:// update URL without explicit ZLOG_UPDATE_BASE_URL"
        );
        let pb = p.as_bytes();
        let p = if cfg!(windows)
            && pb.first() == Some(&b'/')
            && pb.get(1).is_some_and(u8::is_ascii_alphabetic)
            && pb.get(2) == Some(&b':')
        {
            &p[1..]
        } else {
            p
        };
        return fs::copy(p, dest).map(drop).map_err(|e| format!("cannot read {p}: {e}"));
    }
    ensure!(url.starts_with("https://"), "refusing non-HTTPS update URL: {url}");
    let mut had_https_tool = false;
    let try_dl = |cmd: &mut Command, had_https: &mut bool| -> bool {
        match cmd.env("LC_ALL", "C").env_remove("TAR_OPTIONS").stdin(Stdio::null()).output() {
            Ok(o) => {
                *had_https = true;
                o.status.success()
            }
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound {
                    *had_https = true;
                }
                false
            }
        }
    };
    let curl_args = "-fsSL --proto =https --tlsv1.2 --connect-timeout 10 --max-time 180 -o";
    if try_dl(
        Command::new(curl_bin()).args(curl_args.split_ascii_whitespace()).arg(dest).arg(url),
        &mut had_https_tool,
    ) {
        return Ok(());
    }
    #[cfg(unix)]
    {
        let (has_wget, wget_https) =
            Command::new("wget").arg("--help").output().map_or((false, false), |o| {
                let help = |b: &Vec<u8>| String::from_utf8_lossy(b).contains("--https-only");
                (true, help(&o.stdout) || help(&o.stderr))
            });
        let freebsd = cfg!(any(target_os = "freebsd", target_os = "dragonfly"));
        let unix_tools: [(bool, &str, &[&str]); 3] = [
            (wget_https, "wget", &["-q", "--https-only", "-T", "30", "-O"]),
            (freebsd, "fetch", &["-q", "-T", "30", "-o"]),
            (cfg!(any(target_os = "openbsd", target_os = "netbsd")), "ftp", &["-V", "-o"]),
        ];
        if unix_tools.into_iter().any(|(on, t, args)| {
            on && try_dl(Command::new(t).args(args).arg(dest).arg(url), &mut had_https_tool)
        }) {
            return Ok(());
        }
        ensure!(
            had_https_tool || !has_wget,
            "refusing `wget` without `--https-only` support (install `curl` or GNU `wget`)"
        );
    }
    #[cfg(windows)]
    {
        const PS: &str = "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]3072}catch{};Invoke-WebRequest -UseBasicParsing -TimeoutSec 180 -Uri $env:ZLOG_U -OutFile $env:ZLOG_O";
        let mut ps = Command::new(powershell_bin());
        ps.args(["-NoProfile", "-NonInteractive", "-Command", PS])
            .env("ZLOG_U", url)
            .env("ZLOG_O", dest);
        if run(&mut ps).is_some() {
            return Ok(());
        }
    }
    Err(format!("download failed: {url}"))
}

fn latest_release_tag(staging: &Path) -> Result<String, String> {
    if let Ok(tag) = env::var("ZLOG_UPDATE_LATEST_TAG") {
        let t = tag.trim();
        return parse_semver(t)
            .map(|_| t.to_owned())
            .ok_or_else(|| "invalid ZLOG_UPDATE_LATEST_TAG".into());
    }
    let (null, latest) =
        (if cfg!(windows) { "NUL" } else { "/dev/null" }, format!("{REPO_URL}/releases/latest"));
    let mut head = Command::new(curl_bin());
    head.args("-fsSLI --proto =https --tlsv1.2 --max-time 20 -o".split_ascii_whitespace());
    head.args([null, "-w", "%{url_effective}", &latest]);
    if let Some(tag) = run(&mut head).and_then(|u| {
        let (_, r) = u.trim().split(['?', '#']).next()?.rsplit_once("/releases/tag/")?;
        let t = r.trim_end_matches('/');
        parse_semver(t).map(|_| t.to_owned())
    }) {
        return Ok(tag);
    }
    let (json, api) = (
        staging.join("latest.json"),
        REPO_URL.replace("https://github.com/", "https://api.github.com/repos/"),
    );
    download(&format!("{api}/releases/latest"), &json, false)?;
    let body = String::from_utf8_lossy(&fs::read(&json).map_err(|e| e.to_string())?).into_owned();
    let found = body.split("\"tag_name\"").skip(1).find_map(|r| {
        let v = r.trim_start().strip_prefix(':')?.trim_start().strip_prefix('"')?;
        let (t, _) = v.split_once('"')?;
        parse_semver(t).map(|_| t.to_owned())
    });
    found.ok_or_else(|| "GitHub returned no usable release tag".into())
}

pub fn sweep_stale_update_dirs(root: &Path) {
    for ent in fs::read_dir(root).into_iter().flatten().flatten() {
        let p = ent.path();
        if ent.file_name().to_str().is_some_and(|n| n.starts_with("update-tmp."))
            && fs::symlink_metadata(&p)
                .is_ok_and(|m| m.is_dir() && !crate::sys::is_symlink_or_junction(&m))
            && modified_within(&p, STALE_AFTER) == Some(false)
        {
            let _ = fs::remove_dir_all(&p);
        }
    }
}

#[cfg(not(windows))]
fn resolve_tar_bin() -> Option<PathBuf> {
    let names: &[&str] = if cfg!(any(target_os = "solaris", target_os = "illumos")) {
        &["gtar", "bsdtar", "tar"]
    } else {
        &["tar", "gtar", "bsdtar"]
    };
    names.iter().find_map(|n| crate::around_diff::find_companion_bin(n)).or_else(|| {
        ["/usr/gnu/bin/tar", "/usr/bin/gtar", "/usr/bin/bsdtar", "/usr/bin/tar", "/bin/tar"]
            .into_iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
    })
}

#[cfg(not(windows))]
fn unpack_archive(archive: &Path, dest: &Path) -> Result<(), String> {
    let tar = resolve_tar_bin().ok_or("corrupt archive or `tar` missing")?;
    let safe = |p: &str| {
        !p.is_empty()
            && !p.starts_with(['/', '\\', ' '])
            && !p.contains(':')
            && !p.bytes().any(|b| b < 0x20)
            && !p.split(['/', '\\']).any(|s| s.trim() == "..")
    };
    let list = |fl: &str| run(Command::new(&tar).arg(fl).arg(archive)).filter(|s| !s.is_empty());
    let (tv, tz) = (
        list("-tvzf").ok_or("corrupt archive or `tar` missing")?,
        list("-tzf").ok_or("corrupt archive")?,
    );
    ensure!(
        tv.lines().all(|l| l.starts_with(['-', 'd'])),
        "refusing release archive: contains links or special files"
    );
    ensure!(tz.lines().all(safe), "refusing release archive: contains unsafe paths");
    let gnu = ["--no-same-owner", "--no-same-permissions", "-xzf"];
    let ok = [gnu.as_slice(), &["-o", "-xzf"]]
        .iter()
        .any(|fl| run(Command::new(&tar).args(*fl).arg(archive).arg("-C").arg(dest)).is_some());
    ensure!(ok, "cannot unpack release archive");
    fn clean(d: &Path) -> bool {
        fs::read_dir(d).is_ok_and(|mut r| {
            r.all(|e| {
                e.is_ok_and(|x| {
                    x.file_type().is_ok_and(|t| t.is_file() || (t.is_dir() && clean(&x.path())))
                })
            })
        })
    }
    ensure!(clean(dest), "refusing archive: unpacked links or special files");
    Ok(())
}

#[cfg(windows)]
fn unpack_archive(archive: &Path, dest: &Path) -> Result<(), String> {
    const PS: &str = r"$ErrorActionPreference='Stop';Add-Type -AssemblyName System.IO.Compression.FileSystem;$root=[IO.Path]::GetFullPath($env:ZLOG_D).TrimEnd('\','/')+[IO.Path]::DirectorySeparatorChar;$z=[System.IO.Compression.ZipFile]::OpenRead($env:ZLOG_Z);try{foreach($e in $z.Entries){if($e.FullName -match '^[\\/ ]|:|(^|[\\/])\s*\.\.\s*([\\/]|$)'){throw 'unsafe'};$fp=[IO.Path]::GetFullPath((Join-Path $root $e.FullName));if(-not $fp.StartsWith($root,[StringComparison]::OrdinalIgnoreCase)){throw 'zip-slip'}}}finally{$z.Dispose()};[System.IO.Compression.ZipFile]::ExtractToDirectory($env:ZLOG_Z,$env:ZLOG_D)";
    let mut ps = Command::new(powershell_bin());
    ps.args(["-NoProfile", "-NonInteractive", "-Command", PS])
        .env("ZLOG_Z", archive)
        .env("ZLOG_D", dest);
    run(&mut ps)
        .map(drop)
        .ok_or_else(|| "refusing release archive: unsafe entries or corrupt zip".into())
}

fn sweep_retired_binaries(dir: &Path) {
    const PFX: &str =
        ".zlog.new. .zlog.exe.new. .zlog.exe.old. zlog.exe.old. zlog.retire. .zlog.retire.";
    for ent in fs::read_dir(dir).into_iter().flatten().flatten() {
        let (p, n) = (ent.path(), ent.file_name());
        let ours = n
            .to_str()
            .and_then(|s| PFX.split_ascii_whitespace().find_map(|k| s.strip_prefix(k)))
            .is_some_and(|r| {
                !r.is_empty() && r.bytes().all(|b| b.is_ascii_hexdigit() || b == b'.')
            });
        if ours && p.is_file() && modified_within(&p, STALE_AFTER) == Some(false) {
            let _ = fs::remove_file(p);
        }
    }
}

fn record_update_error(root: &Path, err: &str) {
    let _ = touch_named_stamp(root, BACKOFF_STAMP);
    let clean = crate::sys::sanitize_tty_str(err, true);
    let _ =
        atomic_write_private(&root.join(LAST_ERROR_FILE), "err", format!("{clean}\n").as_bytes());
}

fn perform_update(check_only: bool, force: bool) -> Result<String, String> {
    let root = cache_root_dir().ok_or("cannot resolve a private cache directory")?;
    let _lock = acquire_update_lock(&root).ok_or("another zlog update is already in progress")?;
    perform_update_locked(&root, check_only, force)
        .inspect(|_| {
            let _ = touch_named_stamp(&root, STAMP);
            let _ = fs::remove_file(root.join(BACKOFF_STAMP));
            let _ = fs::remove_file(root.join(LAST_ERROR_FILE));
        })
        .inspect_err(|err| record_update_error(&root, err))
}

#[cfg(windows)]
fn detect_windows_native_arch() -> Option<&'static str> {
    type IsWow64Process2Fn =
        unsafe extern "system" fn(*mut core::ffi::c_void, *mut u16, *mut u16) -> i32;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn GetModuleHandleW(name: *const u16) -> *mut core::ffi::c_void;
        fn GetProcAddress(
            module: *mut core::ffi::c_void,
            name: *const u8,
        ) -> *const core::ffi::c_void;
    }
    const K32: [u16; 13] = [
        b'k' as u16,
        b'e' as u16,
        b'r' as u16,
        b'n' as u16,
        b'e' as u16,
        b'l' as u16,
        b'3' as u16,
        b'2' as u16,
        b'.' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        0,
    ];
    unsafe {
        let hmod = GetModuleHandleW(K32.as_ptr());
        if !hmod.is_null() {
            let sym = GetProcAddress(hmod, b"IsWow64Process2\0".as_ptr());
            if !sym.is_null() {
                let f: IsWow64Process2Fn = core::mem::transmute(sym);
                let (mut proc_m, mut native_m) = (0u16, 0u16);
                if f(GetCurrentProcess(), &mut proc_m, &mut native_m) != 0 {
                    match native_m {
                        0xAA64 => return Some("aarch64"),
                        0x8664 => return Some("x86_64"),
                        _ => {}
                    }
                }
            }
        }
    }
    let wow = env::var_os("PROCESSOR_ARCHITEW6432")?;
    if wow.eq_ignore_ascii_case("ARM64") {
        Some("aarch64")
    } else if wow.eq_ignore_ascii_case("AMD64") {
        Some("x86_64")
    } else {
        None
    }
}

fn resolve_release_hits() -> (String, Vec<&'static str>) {
    let (os, mut arch) = (env::consts::OS, env::consts::ARCH);
    let mac_rosetta_arm64 = (os, arch) == ("macos", "x86_64")
        && run(Command::new("/usr/sbin/sysctl").args(["-n", "hw.optional.arm64"]))
            .is_some_and(|o| o.trim() == "1");
    if mac_rosetta_arm64 {
        arch = "aarch64";
    }
    #[cfg(windows)]
    let win_native_arch = detect_windows_native_arch();
    #[cfg(not(windows))]
    let win_native_arch: Option<&str> = if os == "windows" {
        env::var_os("PROCESSOR_ARCHITEW6432").and_then(|v| {
            if v.eq_ignore_ascii_case("ARM64") {
                Some("aarch64")
            } else if v.eq_ignore_ascii_case("AMD64") {
                Some("x86_64")
            } else {
                None
            }
        })
    } else {
        None
    };
    if let Some(wa) = win_native_arch {
        arch = wa;
    }
    let explicit_target = env::var("ZLOG_UPDATE_TARGET").ok().filter(|s| !s.trim().is_empty());
    let native = match os {
        "linux" => format!("{arch}-unknown-linux"),
        "macos" => format!("{arch}-apple-darwin"),
        "windows" => format!("{arch}-pc-windows-msvc"),
        _ => format!("{arch}-unknown-{os}"),
    };
    let raw_want = explicit_target.clone().unwrap_or(native);
    let want = raw_want.trim().trim_end_matches('-');
    let hits: Vec<&'static str> = if explicit_target.is_none() && mac_rosetta_arm64 {
        vec!["aarch64-apple-darwin", "x86_64-apple-darwin"]
    } else if explicit_target.is_none() && os == "windows" && arch == "aarch64" {
        vec!["aarch64-pc-windows-msvc", "x86_64-pc-windows-msvc"]
    } else if explicit_target.is_none() && os == "windows" && arch == "x86_64" {
        vec!["x86_64-pc-windows-msvc"]
    } else if want.is_empty() {
        Vec::new()
    } else {
        let allow_pfx = ["-linux", "-apple", "-pc-"].iter().any(|k| want.contains(k));
        let pfx = format!("{want}-");
        TARGETS
            .split_ascii_whitespace()
            .filter(|t| *t == want || (allow_pfx && t.starts_with(&pfx)))
            .collect()
    };
    (raw_want, hits)
}

fn has_prebuilt_host_target() -> bool {
    !resolve_release_hits().1.is_empty()
}

fn perform_update_locked(root: &Path, check_only: bool, force: bool) -> Result<String, String> {
    struct Guard(PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let (raw_want, hits) = resolve_release_hits();
    if !check_only {
        ensure!(!hits.is_empty(), "no prebuilt release for '{raw_want}'");
    }
    sweep_stale_update_dirs(root);
    let nonce = crate::sys::proc_nonce();
    let staging = Guard(root.join(format!("update-tmp.{}.{nonce:x}", std::process::id())));
    let _ = fs::remove_dir_all(&staging.0);
    create_private_dir_all(&staging.0)
        .map_err(|e| format!("cannot stage in {}: {e}", root.display()))?;
    let tag = latest_release_tag(&staging.0)?;
    let ver = tag.strip_prefix('v').unwrap_or(&tag);
    if parse_semver(ver) <= parse_semver(VERSION) && (check_only || !force) {
        return Ok(format!("zlog {VERSION} is up to date (latest release: {ver})"));
    }
    if check_only {
        return Ok(format!("Update available: zlog {VERSION} -> {ver} (run `zlog --update`)"));
    }
    let dir = if let Some(raw) = env::var_os("ZLOG_UPDATE_INSTALL_DIR").filter(|v| !v.is_empty()) {
        let d = PathBuf::from(raw);
        ensure!(
            d.is_absolute() && !is_volatile_tmp_path(&d),
            "unsafe install dir: {}",
            d.display()
        );
        d
    } else {
        let exe = env::current_exe()
            .and_then(fs::canonicalize)
            .map(|p| crate::sys::canonicalize_existing_prefix(&p))
            .map_err(|e| e.to_string())?;
        ensure!(
            force || !is_package_managed_binary(&exe),
            "{} is package-managed; pass --force",
            exe.display()
        );
        exe.parent().map(Path::to_path_buf).ok_or("zlog has no parent folder")?
    };
    let explicit_base = env::var("ZLOG_UPDATE_BASE_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_owned())
        .filter(|s| !s.is_empty());
    let allow_file = explicit_base.is_some();
    let base = explicit_base.unwrap_or_else(|| format!("{REPO_URL}/releases/download/{tag}"));
    let sums_file = staging.0.join("SHA256SUMS");
    download(&format!("{base}/SHA256SUMS"), &sums_file, allow_file)?;
    let sums = fs::read_to_string(&sums_file).map_err(|e| format!("bad SHA256SUMS: {e}"))?;
    let (zlog_name, mut reasons, mut chosen) = (format!("zlog{EXE}"), Vec::new(), None);
    for target in hits {
        let stem = format!("zenlog-{ver}-{target}");
        let name = format!("{stem}.{}", if target.contains("windows") { "zip" } else { "tar.gz" });
        let want_h = sums.lines().find_map(|l| {
            let (h, f) = l.trim().split_once([' ', '\t'])?;
            (f.trim_start_matches([' ', '\t', '*']) == name
                && h.len() == 64
                && h.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| h.to_ascii_lowercase())
        });
        let Some(want_h) = want_h else {
            reasons.push(format!("SHA256SUMS has no entry for {name}"));
            continue;
        };
        let (archive, unpacked) = (staging.0.join(&name), staging.0.join(target));
        download(&format!("{base}/{name}"), &archive, allow_file)?;
        let got = sha256_hex_bytes(
            &File::open(&archive).and_then(sha256_reader).map_err(|e| e.to_string())?,
        );
        ensure!(got == want_h, "SHA-256 mismatch for {name}: expected {want_h}, got {got}");
        create_private_dir_all(&unpacked).map_err(|e| e.to_string())?;
        unpack_archive(&archive, &unpacked)?;
        let bin = unpacked.join(&stem).join(&zlog_name);
        ensure!(bin.is_file(), "{name} has no {zlog_name}");
        if run(Command::new(&bin).env("ZLOG_NO_AUTO_UPDATE", "1").arg("--version")).is_some() {
            chosen = Some(bin);
            break;
        }
        reasons.push(format!("the {target} build does not run here"));
    }
    let (new_bin, dir_s) = (chosen.ok_or_else(|| reasons.join("; "))?, dir.display());
    fs::create_dir_all(&dir).map_err(|e| format!("cannot access {dir_s}: {e}"))?;
    sweep_retired_binaries(&dir);
    let tmp_nonce = crate::sys::proc_nonce();
    let (dst, tmp) = (
        dir.join(&zlog_name),
        dir.join(format!(".{zlog_name}.new.{}.{tmp_nonce:x}", std::process::id())),
    );
    let _ = fs::remove_file(&tmp);
    (|| -> io::Result<()> {
        fs::copy(&new_bin, &tmp)?;
        #[cfg(unix)]
        fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
        OpenOptions::new().write(true).open(&tmp)?.sync_all()?;
        atomic_replace_file(&tmp, &dst)
    })()
    .map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("cannot replace {}: {e}", dst.display())
    })?;
    Ok(format!("Updated zlog {VERSION} -> {ver} in {dir_s} ({zlog_name}, SHA-256 verified)"))
}

pub fn run_update_cli(args: &[OsString]) -> Result<String, (u8, String)> {
    const FLAGS: [&str; 3] = ["--check", "--force", "--quiet-auto"];
    if !args.iter().all(|a| FLAGS.iter().any(|f| a == f)) {
        return Err((2, "usage: zlog --update [--check] [--force]".into()));
    }
    let [check, force, quiet] = FLAGS.map(|f| args.iter().any(|a| a == f));
    if env_bool("ZLOG_OFFLINE") == Some(true) {
        return Ok(if quiet {
            String::new()
        } else {
            "zlog --update: skipped (ZLOG_OFFLINE=1)".into()
        });
    }
    match perform_update(check, force) {
        _ if quiet => Ok(String::new()),
        res => res.map_err(|e| (1, format!("update failed: {e}"))),
    }
}
