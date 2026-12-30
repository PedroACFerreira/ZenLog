//! Zero-dependency GitHub Releases self-update and 24h background auto-update.

use std::{
    env,
    ffi::OsString,
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{self, ErrorKind},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::{
    auth::{sha256_hex_bytes, sha256_reader},
    sys::{
        atomic_replace_file, atomic_write_private, cache_root_dir, checked_non_volatile_dir,
        create_private_dir_all, env_abs_path, is_volatile_tmp_path, modified_within,
        read_bounded_regular_file, user_home_dir,
    },
};

const REPO_URL: &str = env!("CARGO_PKG_REPOSITORY");
const VERSION: &str = env!("CARGO_PKG_VERSION");
const STAMP: &str = "autoupdate.stamp";
const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 3600);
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
    win_sys32(r"System32\WindowsPowerShell\v1.0\powershell.exe")
}

fn parse_bool(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" | "enable" | "enabled" => Some(true),
        "0" | "false" | "off" | "no" | "disable" | "disabled" => Some(false),
        _ => None,
    }
}

fn env_bool(k: &str) -> Option<bool> {
    parse_bool(&env::var_os(k)?.to_string_lossy())
}

pub fn zlog_config_dir() -> Option<PathBuf> {
    if crate::sys::is_elevated_setid() {
        return None;
    }
    if let Some(d) = env_abs_path("ZLOG_CONFIG_DIR").and_then(checked_non_volatile_dir) {
        return Some(d);
    }
    #[cfg(windows)]
    if let Some(a) =
        env_abs_path("APPDATA").map(|p| p.join("zlog")).and_then(checked_non_volatile_dir)
    {
        return Some(a);
    }
    let base =
        env_abs_path("XDG_CONFIG_HOME").or_else(|| Some(user_home_dir()?.join(".config")))?;
    checked_non_volatile_dir(base.join("zlog"))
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
    match read_bounded_regular_file(&cfg, 256) {
        Ok(b) => parse_bool(&String::from_utf8_lossy(&b))
            .map_or((false, "unrecognized config file"), |on| (on, "config file")),
        Err(e) if e.kind() == ErrorKind::NotFound => (true, "default"),
        Err(_) => (false, "unreadable config file"),
    }
}

pub fn is_package_managed_binary(exe: &Path) -> bool {
    const PRE: &str = "/nix/store/ /opt/homebrew/ /usr/bin/ /bin/ /sbin/ /usr/sbin/";
    const SUB: &str =
        "/cellar/ /.cargo/bin/ /cargo/bin/ /scoop/apps/ /scoop/shims/ /chocolatey/ /winget/";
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

pub fn doctor_autoupdate_summary(exe: &Path) -> String {
    if is_package_managed_binary(exe) {
        return "off (installed by a package manager; update through it)".into();
    }
    if is_build_artifact(exe) {
        return "off (local build output)".into();
    }
    match autoupdate_policy() {
        (true, why) => format!(
            "on ({why}; checks GitHub Releases every 24h, `zlog --auto-update off` to stop)"
        ),
        (false, why) => format!("off ({why}; `zlog --auto-update on` to enable)"),
    }
}

pub fn run_autoupdate_cli(args: &[OsString]) -> Result<String, (u8, String)> {
    const USAGE: &str = "usage: zlog --auto-update [on | off | status]";
    let mode = match args {
        [] => "status".into(),
        [one] => one.to_string_lossy(),
        _ => return Err((2, USAGE.into())),
    };
    let cfg =
        autoupdate_config_path().ok_or_else(|| (1, "cannot resolve config directory".into()))?;
    let shown = cfg.display();
    let on = match mode.as_ref() {
        "on" => true,
        "off" => false,
        "status" => {
            let exe = env::current_exe().unwrap_or_default();
            let sum = doctor_autoupdate_summary(&fs::canonicalize(&exe).unwrap_or(exe));
            return Ok(format!("zlog auto-update: {sum}\n  config file: {shown}"));
        }
        _ => return Err((2, USAGE.into())),
    };
    let body: &[u8] = if on { b"on\n" } else { b"off\n" };
    atomic_write_private(&cfg, "cfg", body)
        .map_err(|e| (1, format!("cannot write {shown}: {e}")))?;
    if let Some(root) = cache_root_dir().filter(|_| on) {
        let _ = fs::remove_file(root.join(STAMP));
    }
    let (mut msg, (eff, why)) =
        (format!("zlog auto-update turned {mode} ({shown})"), autoupdate_policy());
    if eff != on {
        let _ = write!(msg, "\nnote: {why} is set in this environment and overrides it");
    }
    Ok(msg)
}

fn touch_stamp(root: &Path) -> bool {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    atomic_write_private(&root.join(STAMP), "stamp", format!("{now}\n").as_bytes()).is_ok()
}

fn claim_daily_slot(root: &Path) -> bool {
    let lock = root.join("autoupdate.lock");
    if modified_within(&lock, STALE_AFTER) == Some(false) {
        let _ = fs::remove_file(&lock);
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    if create_private_dir_all(root).is_err() || opts.open(&lock).is_err() {
        return false;
    }
    let won = modified_within(&root.join(STAMP), CHECK_INTERVAL) != Some(true) && touch_stamp(root);
    let _ = fs::remove_file(&lock);
    won
}

pub fn maybe_spawn_background_autoupdate() {
    const SKIP: &str =
        "CI RUST_TEST_THREADS NEXTEST NEXTEST_RUN_ID CARGO_MANIFEST_DIR ZLOG_AUTOUPDATE_CHILD";
    if cfg!(test) || cfg!(not(any(unix, windows))) || env_bool("ZLOG_OFFLINE") == Some(true) {
        return;
    }
    let Some(root) = cache_root_dir() else { return };
    if modified_within(&root.join(STAMP), CHECK_INTERVAL) == Some(true)
        || SKIP.split_ascii_whitespace().any(|k| env::var_os(k).is_some())
    {
        return;
    }
    let exe = env::current_exe().ok().map(|e| fs::canonicalize(&e).unwrap_or(e));
    if !autoupdate_policy().0 || exe.as_deref().is_none_or(is_package_managed_binary) {
        if env_bool("ZLOG_NO_AUTO_UPDATE") != Some(true) && env_bool("ZLOG_AUTO_UPDATE").is_none() {
            let _ = claim_daily_slot(&root);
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
            let _ = claim_daily_slot(&root);
            return;
        }
    }
    if !claim_daily_slot(&root) {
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
        crate::sys::spawn_without_std_handle_inherit(&mut cmd);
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

fn download(url: &str, dest: &Path) -> Result<(), String> {
    if let Some(p) = url.strip_prefix("file://") {
        let p = if cfg!(windows) { p.trim_start_matches('/') } else { p };
        return fs::copy(p, dest).map(drop).map_err(|e| format!("cannot read {p}: {e}"));
    }
    ensure!(url.starts_with("https://"), "refusing non-HTTPS update URL: {url}");
    let curl_args = "-fsSL --proto =https --tlsv1.2 --connect-timeout 10 --max-time 180 -o";
    if run(Command::new(curl_bin()).args(curl_args.split_ascii_whitespace()).arg(dest).arg(url))
        .is_some()
    {
        return Ok(());
    }
    #[cfg(unix)]
    {
        let wget_https = Command::new("wget").arg("--help").output().is_ok_and(|o| {
            String::from_utf8_lossy(&o.stdout).contains("--https-only")
                || String::from_utf8_lossy(&o.stderr).contains("--https-only")
        });
        let wargs = if wget_https { "-q --https-only -T 30 -O" } else { "-q -T 30 -O" };
        let unix_tools: [(bool, &str, &str); 3] = [
            (true, "wget", wargs),
            (cfg!(any(target_os = "freebsd", target_os = "dragonfly")), "fetch", "-q -T 30 -o"),
            (cfg!(target_os = "openbsd"), "ftp", "-V -o"),
        ];
        if unix_tools.into_iter().filter(|t| t.0).any(|(_, tool, args)| {
            run(Command::new(tool).args(args.split_ascii_whitespace()).arg(dest).arg(url)).is_some()
        }) {
            return Ok(());
        }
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
    download(&format!("{api}/releases/latest"), &json)?;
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
            && modified_within(&p, STALE_AFTER) == Some(false)
        {
            let _ = fs::remove_dir_all(&p);
        }
    }
}

#[cfg(not(windows))]
fn unpack_archive(archive: &Path, dest: &Path) -> Result<(), String> {
    let safe = |p: &str| {
        !p.is_empty()
            && !p.starts_with(['/', '\\', ' '])
            && !p.contains(':')
            && !p.bytes().any(|b| b < 0x20)
            && !p.split(['/', '\\']).any(|s| s.trim() == "..")
    };
    let list = |fl: &str| run(Command::new("tar").arg(fl).arg(archive)).filter(|s| !s.is_empty());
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
        .any(|fl| run(Command::new("tar").args(*fl).arg(archive).arg("-C").arg(dest)).is_some());
    ensure!(ok, "cannot unpack release archive");
    fn clean_tree(d: &Path) -> bool {
        fs::read_dir(d).is_ok_and(|mut rd| {
            rd.all(|e| {
                e.and_then(|x| Ok((x.file_type()?, x.path())))
                    .is_ok_and(|(t, p)| t.is_file() || (t.is_dir() && clean_tree(&p)))
            })
        })
    }
    ensure!(clean_tree(dest), "refusing archive: unpacked links or special files");
    Ok(())
}

#[cfg(windows)]
fn unpack_archive(archive: &Path, dest: &Path) -> Result<(), String> {
    const PS: &str = r"$ErrorActionPreference='Stop';Add-Type -AssemblyName System.IO.Compression.FileSystem;$z=[System.IO.Compression.ZipFile]::OpenRead($env:ZLOG_Z);try{foreach($e in $z.Entries){if($e.FullName -match '^[\\/ ]|:|(^|[\\/])\s*\.\.\s*([\\/]|$)'){throw 'unsafe'}}}finally{$z.Dispose()};[System.IO.Compression.ZipFile]::ExtractToDirectory($env:ZLOG_Z,$env:ZLOG_D)";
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
            .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit() || b == b'.'));
        if ours && p.is_file() && modified_within(&p, STALE_AFTER) == Some(false) {
            let _ = fs::remove_file(p);
        }
    }
}

fn perform_update(check_only: bool, force: bool) -> Result<String, String> {
    struct Guard(PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let root = cache_root_dir().ok_or("cannot resolve a private cache directory")?;
    sweep_stale_update_dirs(&root);
    let staging = Guard(root.join(format!("update-tmp.{}", std::process::id())));
    let _ = fs::remove_dir_all(&staging.0);
    create_private_dir_all(&staging.0)
        .map_err(|e| format!("cannot stage in {}: {e}", root.display()))?;
    let tag = latest_release_tag(&staging.0)?;
    let ver = tag.strip_prefix('v').unwrap_or(&tag);
    let _ = touch_stamp(&root);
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
        let exe = env::current_exe().and_then(fs::canonicalize).map_err(|e| e.to_string())?;
        ensure!(
            force || !is_package_managed_binary(&exe),
            "{} is package-managed; pass --force",
            exe.display()
        );
        exe.parent().map(Path::to_path_buf).ok_or("zlog has no parent folder")?
    };
    let (os, mut arch) = (env::consts::OS, env::consts::ARCH);
    let sysctl = || run(Command::new("/usr/sbin/sysctl").args(["-n", "hw.optional.arm64"]));
    if (os, arch) == ("macos", "x86_64") && sysctl().is_some_and(|o| o.trim() == "1") {
        arch = "aarch64";
    }
    let native = match os {
        "linux" => format!("{arch}-unknown-linux"),
        "macos" => format!("{arch}-apple-darwin"),
        _ => format!("{arch}-pc-{os}-msvc"),
    };
    let raw_want = env::var("ZLOG_UPDATE_TARGET").unwrap_or(native);
    let want = raw_want.trim().trim_end_matches('-');
    let allow_pfx = ["-linux", "-apple", "-pc-"].iter().any(|k| want.contains(k));
    let pfx = format!("{want}-");
    let hits: Vec<_> = TARGETS
        .split_ascii_whitespace()
        .filter(|t| *t == want || (allow_pfx && t.starts_with(&pfx)))
        .collect();
    ensure!(!hits.is_empty() && !want.is_empty(), "no prebuilt release for '{raw_want}'");
    let base = env::var("ZLOG_UPDATE_BASE_URL")
        .unwrap_or_else(|_| format!("{REPO_URL}/releases/download/{tag}"));
    let sums_file = staging.0.join("SHA256SUMS");
    download(&format!("{base}/SHA256SUMS"), &sums_file)?;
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
        download(&format!("{base}/{name}"), &archive)?;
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
    let (dst, tmp) =
        (dir.join(&zlog_name), dir.join(format!(".{zlog_name}.new.{}", std::process::id())));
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
