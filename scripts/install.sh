#!/usr/bin/env bash
# ZenLog (zlog) installer. Bash 3.2+, no root needed, never writes to /tmp.
if [ -z "${BASH_VERSION:-}" ]; then
  echo "error: install.sh requires bash (try: curl -fsSL ... | bash)" >&2
  exit 2
fi
set -euo pipefail
unset TAR_OPTIONS

REPO_SLUG="PedroACFerreira/ZenLog"
PREFIX="${ZLOG_INSTALL_DIR:-}"
DO_UNINSTALL=0
DRY_RUN=0

die1() { echo "error: $*" >&2; exit 1; }
die2() { echo "error: $*" >&2; exit 2; }

usage() {
  printf '%s\n' \
    "ZenLog (zlog) installer" \
    "Usage:" \
    "  curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenLog/main/scripts/install.sh | bash" \
    "  ./scripts/install.sh [OPTIONS]" \
    "" \
    "Options:" \
    "  --prefix <DIR>   Install into this directory (default: ~/.local/bin, or \$ZLOG_INSTALL_DIR)" \
    "  --uninstall      Remove zlog and any agent skill files it installed" \
    "  --dry-run        Print what would happen without changing anything" \
    "  -h, --help       Show this help" \
    "" \
    "Where the binary comes from, in order:" \
    "  1. A zlog binary next to this script (an extracted release archive)." \
    "  2. The latest GitHub release, checked against its SHA256SUMS. Linux gets the" \
    "     static musl build first (zero glibc requirement), falling back to gnu if needed." \
    "  3. A cargo build from source, if no release archive can be downloaded." \
    "" \
    "Set ZLOG_BUILD_FROM_SOURCE=1 to skip steps 1 and 2."
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix=*)  PREFIX="${1#*=}"; [[ -n "$PREFIX" ]] || die2 "option '--prefix' requires a value"; shift ;;
    --prefix)    [[ $# -ge 2 && -n "$2" && "$2" != --* ]] || die2 "option '--prefix' requires a value (try --help)"
                 PREFIX="$2"; shift 2 ;;
    --uninstall) DO_UNINSTALL=1; shift ;;
    --dry-run)   DRY_RUN=1; shift ;;
    -h|--help)   usage; exit 0 ;;
    *)           die2 "unknown option '$1' (try --help)" ;;
  esac
done

HOST_OS="$(uname -s 2>/dev/null || echo unknown)"
case "$HOST_OS" in
  MINGW*|MSYS*|CYGWIN*)
    die2 "Windows shell detected ($HOST_OS); run scripts/install.ps1 in PowerShell instead: powershell -ExecutionPolicy Bypass -File scripts/install.ps1"
    ;;
esac
HOST_ARCH="$(uname -m 2>/dev/null || echo unknown)"

AWK="awk"
if [[ -x /usr/xpg4/bin/awk ]]; then AWK="/usr/xpg4/bin/awk"
elif command -v nawk >/dev/null 2>&1; then AWK="nawk"
elif command -v gawk >/dev/null 2>&1; then AWK="gawk"
fi
TR="tr"
[[ -x /usr/xpg4/bin/tr ]] && TR="/usr/xpg4/bin/tr"
TAR_BIN="tar"
if command -v gtar >/dev/null 2>&1; then TAR_BIN="gtar"
elif command -v bsdtar >/dev/null 2>&1; then TAR_BIN="bsdtar"
fi

[[ -n "${HOME:-}" && "$HOME" == /* && "$HOME" != "/" && "$HOME" != *$'\n'* ]] || die2 "HOME must be set to an absolute user directory"
[[ -n "$PREFIX" ]] || PREFIX="$HOME/.local/bin"

# Collapses '.', '..', and repeated slashes without touching the filesystem or /tmp.
normalize_abs_path() {
  local rest="${1#/}" tok joined=""; local -a parts=()
  while [[ -n "$rest" ]]; do
    if [[ "$rest" == */* ]]; then tok="${rest%%/*}"; rest="${rest#*/}"; else tok="$rest"; rest=""; fi
    case "$tok" in
      ""|".") ;;
      "..") [[ ${#parts[@]} -eq 0 ]] || unset 'parts[${#parts[@]}-1]' ;;
      *) if [[ ${#parts[@]} -eq 0 ]]; then parts=("$tok"); else parts=("${parts[@]}" "$tok"); fi ;;
    esac
  done
  for tok in "${parts[@]+"${parts[@]}"}"; do joined="${joined}/${tok}"; done
  printf '%s' "${joined:-/}"
}

# Resolves symlinks in the part of the path that already exists.
resolve_physical_path() {
  local cur="$1" tail=""
  while [[ "$cur" != "/" && ! -d "$cur" ]]; do
    if [[ -L "$cur" ]]; then return 1; fi
    tail="/${cur##*/}${tail}"
    cur="${cur%/*}"
    [[ -n "$cur" ]] || cur="/"
  done
  cur="$(cd -P "$cur" 2>/dev/null && pwd -P)" || return 1
  normalize_abs_path "${cur%/}${tail}"
}

_SAFE_DIR=""
safe_dir() {
  local norm phys p
  [[ "$1" == /* && "$1" != *$'\n'* && "$1" != *$'\t'* && "$1" != *:* ]] || return 1
  norm="$(normalize_abs_path "$1")"
  phys="$(resolve_physical_path "$norm")" || return 1
  for p in "$norm" "$phys"; do
    case "$p" in
      /|/tmp|/tmp/*|/private/tmp|/private/tmp/*|/var/tmp|/var/tmp/*|/private/var/tmp|/private/var/tmp/*|/dev/shm|/dev/shm/*|/run/shm|/run/shm/*) return 1 ;;
    esac
  done
  _SAFE_DIR="$norm"
}

safe_dir "$PREFIX" || die2 "refusing --prefix '$PREFIX' (need an absolute path outside / and /tmp, with no colons, tabs, or dangling symlinks)"
PREFIX="$_SAFE_DIR"
if safe_dir "${TMPDIR:-}"; then
  SCRATCH_DIR="$_SAFE_DIR"
else
  SCRATCH_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/zlog-install"
  safe_dir "$SCRATCH_DIR" || die2 "no usable scratch directory outside /tmp (set TMPDIR)"
fi
DEST="$PREFIX/zlog"

# True only for a real zlog build, using portable tr+awk (pipefail-safe, no GNU grep -a required).
is_zlog_binary() {
  [[ -f "$1" ]] && (LC_ALL=C "$TR" -c '\040-\176' '\n' < "$1" 2>/dev/null || true) | LC_ALL=C "$AWK" 'index($0,"cache/zlog/v1 append checkpoints"){ok=1;exit} END{if(ok)exit 0;exit 1}'
}

if [[ "$DO_UNINSTALL" -eq 1 ]]; then
  if [[ ! -e "$DEST" && ! -L "$DEST" ]]; then
    echo "Nothing to remove: $DEST does not exist."
  elif ! is_zlog_binary "$DEST"; then
    die1 "$DEST is not a ZenLog binary; leaving it alone"
  elif [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] $DEST --unwire-agents"
    echo "[dry-run] rm -f $DEST"
  else
    ZLOG_NO_AUTO_UPDATE=1 "$DEST" --unwire-agents || echo "warning: could not remove agent skill files" >&2
    rm -f "$DEST"
    echo "Removed $DEST"
  fi
  echo "Checkpoint cache left in ${ZLOG_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/zlog}; it is safe to delete."
  exit 0
fi

[[ ! -d "$DEST" ]] || die1 "$DEST is a directory"
if [[ -e "$DEST" || -L "$DEST" ]] && ! is_zlog_binary "$DEST"; then
  die1 "$DEST exists and is not ZenLog; move it or choose another --prefix"
fi

release_targets() {
  case "$HOST_OS/$HOST_ARCH" in
    Linux/x86_64|Linux/amd64)   echo "x86_64-unknown-linux-musl x86_64-unknown-linux-gnu" ;;
    Linux/aarch64|Linux/arm64)  echo "aarch64-unknown-linux-musl aarch64-unknown-linux-gnu" ;;
    Darwin/arm64)               echo "aarch64-apple-darwin" ;;
    Darwin/x86_64)
      if [[ "$(/usr/sbin/sysctl -n hw.optional.arm64 2>/dev/null || echo 0)" == "1" ]]; then
        echo "aarch64-apple-darwin x86_64-apple-darwin"
      else
        echo "x86_64-apple-darwin"
      fi ;;
  esac
}

WORK_DIR=""
TMP_DEST=""
cleanup() {
  [[ -z "$TMP_DEST" ]] || rm -f "$TMP_DEST" 2>/dev/null || true
  [[ -z "$WORK_DIR" ]] || rm -rf "$WORK_DIR" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

make_work_dir() {
  [[ -z "$WORK_DIR" ]] || return 0
  mkdir -p "$SCRATCH_DIR"
  WORK_DIR="$(mktemp -d "$SCRATCH_DIR/zlog-install.XXXXXX")"
}

download() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto =https --tlsv1.2 --connect-timeout 15 --max-time 180 "$1" -o "$2" 2>/dev/null
    return $?
  fi
  if command -v wget >/dev/null 2>&1; then
    if (wget --help 2>&1 || true) | grep -q -- '--https-only'; then
      wget -q --https-only -T 30 -O "$2" "$1" 2>/dev/null
      return $?
    fi
    command -v cargo >/dev/null 2>&1 && return 1
    die1 "refusing wget without --https-only support (install curl or GNU wget)"
  fi
  return 1
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | "$AWK" '{ print tolower($1); exit }'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | "$AWK" '{ print tolower($1); exit }'
  elif command -v sha256 >/dev/null 2>&1; then
    sha256 -q "$1" | "$AWK" '{ print tolower($1); exit }'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$1" | "$AWK" '{ print tolower($NF); exit }'
  else
    die1 "a SHA-256 tool is required (sha256sum, shasum, sha256, or openssl)"
  fi
}

SRC_BIN=""

# Returns 1 if there is no usable release archive. A checksum mismatch or unsafe archive aborts immediately.
fetch_release_any() {
  local targets="$1" base="https://github.com/${REPO_SLUG}/releases/latest/download"
  local target line name want got rel_dir
  make_work_dir
  download "$base/SHA256SUMS" "$WORK_DIR/SHA256SUMS" || return 1
  for target in $targets; do
    line="$(LC_ALL=C "$AWK" -v t="$target" '{ sub(/\r$/, ""); n = $2; sub(/^\*/, "", n)
      if (n ~ ("^zenlog-[0-9A-Za-z.+-]+-" t "\\.tar\\.gz$")) { print tolower($1), n; exit } }' "$WORK_DIR/SHA256SUMS")"
    [[ -n "$line" ]] || continue
    want="${line%% *}"; name="${line#* }"
    echo "      downloading $name"
    download "$base/$name" "$WORK_DIR/$name" || continue
    got="$(sha256_of "$WORK_DIR/$name")"
    [[ "$got" == "$want" ]] || die1 "SHA-256 mismatch for $name (expected $want, got $got)"
    echo "      SHA-256 verified"
    LC_ALL=C TAR_OPTIONS= "$TAR_BIN" -tvzf "$WORK_DIR/$name" | LC_ALL=C "$AWK" '!/^[-d]/ { bad = 1; exit } END { exit (bad ? 1 : 0) }' \
      || die1 "refusing archive $name: contains links or special files"
    LC_ALL=C TAR_OPTIONS= "$TAR_BIN" -tzf "$WORK_DIR/$name" | LC_ALL=C "$AWK" '
      length($0) == 0 || /^[\/\\ ]/ || /:/ || /(^|[\/\\])[ \t]*\.\.[ \t]*([\/\\]|$)/ { bad = 1; exit }
      END { exit (bad ? 1 : 0) }' || die1 "unsafe path in $name"
    rel_dir="$WORK_DIR/release-$target"
    rm -rf "$rel_dir" && mkdir -p "$rel_dir"
    LC_ALL=C TAR_OPTIONS= "$TAR_BIN" --no-same-owner --no-same-permissions -xzf "$WORK_DIR/$name" -C "$rel_dir" 2>/dev/null \
      || LC_ALL=C TAR_OPTIONS= "$TAR_BIN" -o -xzf "$WORK_DIR/$name" -C "$rel_dir" \
      || die1 "cannot unpack $name"
    SRC_BIN="$rel_dir/${name%.tar.gz}/zlog"
    [[ -f "$SRC_BIN" && ! -L "$SRC_BIN" ]] || die1 "$name does not contain zlog"
    chmod 0755 "$SRC_BIN"
    if ZLOG_NO_AUTO_UPDATE=1 "$SRC_BIN" --version >/dev/null 2>&1; then
      return 0
    fi
    echo "note: the $target prebuilt binary does not run on this machine" >&2
    SRC_BIN=""
  done
  return 1
}

SCRIPT_PATH="${BASH_SOURCE[0]:-}"
SCRIPT_DIR=""
CHECKOUT=""
if [[ -n "$SCRIPT_PATH" && -f "$SCRIPT_PATH" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd -P)"
  if [[ -f "$SCRIPT_DIR/../Cargo.toml" ]] && LC_ALL=C "$AWK" '/^name = "zenlog"$/ { ok = 1; exit } END { if (ok) exit 0; exit 1 }' "$SCRIPT_DIR/../Cargo.toml"; then
    CHECKOUT="$(cd "$SCRIPT_DIR/.." && pwd -P)"
  fi
fi

build_from_source() {
  local root="$CHECKOUT"
  command -v cargo >/dev/null 2>&1 || die1 "cargo not found (install Rust 1.89+ from https://rustup.rs)"
  make_work_dir
  if [[ -z "$root" ]]; then
    command -v git >/dev/null 2>&1 || die1 "git is required to fetch the source"
    root="$WORK_DIR/src"
    git clone --quiet --depth 1 "https://github.com/${REPO_SLUG}.git" "$root"
  fi
  (cd "$root" && TMPDIR="$WORK_DIR" CARGO_TARGET_DIR="$WORK_DIR/target" cargo build --locked --release)
  SRC_BIN="$WORK_DIR/target/release/zlog"
  [[ -f "$SRC_BIN" ]] || die1 "the build finished without producing zlog"
}

TARGETS="$(release_targets)"
FROM_SOURCE="${ZLOG_BUILD_FROM_SOURCE:-0}"

if [[ "$DRY_RUN" -eq 1 ]]; then
  if [[ "$FROM_SOURCE" != "1" && -n "$SCRIPT_DIR" ]] && is_zlog_binary "$SCRIPT_DIR/zlog"; then
    echo "[dry-run] use $SCRIPT_DIR/zlog"
  elif [[ "$FROM_SOURCE" != "1" && -n "$TARGETS" ]]; then
    echo "[dry-run] download the latest (${TARGETS%% *}) release of $REPO_SLUG into $SCRATCH_DIR and verify SHA256SUMS"
    echo "[dry-run] fall back to a cargo build from ${CHECKOUT:-a fresh clone} if no release is available"
  else
    echo "[dry-run] cargo build --locked --release in ${CHECKOUT:-a fresh clone}"
  fi
  echo "[dry-run] install -m 0755 zlog $DEST"
  exit 0
fi

echo "[1/2] Getting zlog ..."
if [[ "$FROM_SOURCE" != "1" && -n "$SCRIPT_DIR" ]] && is_zlog_binary "$SCRIPT_DIR/zlog"; then
  SRC_BIN="$SCRIPT_DIR/zlog"
elif [[ "$FROM_SOURCE" == "1" || -z "$TARGETS" ]] || ! fetch_release_any "$TARGETS"; then
  echo "      building from source"
  build_from_source
fi

echo "[2/2] Installing to $DEST ..."
mkdir -p "$PREFIX"
TMP_DEST="$(mktemp "$PREFIX/.zlog.new.XXXXXX")"
cat "$SRC_BIN" > "$TMP_DEST"
chmod 0755 "$TMP_DEST"
ZLOG_NO_AUTO_UPDATE=1 "$TMP_DEST" --version >/dev/null || die1 "the new binary does not run on this machine"
mv -f "$TMP_DEST" "$DEST"
TMP_DEST=""

echo "Installed $(ZLOG_NO_AUTO_UPDATE=1 "$DEST" --version). Try: zlog path/to/service.log"
echo "To teach your coding agents about it: zlog --audit-agents --fix"
case ":${PATH:-}:" in
  *":$PREFIX:"*) ;;
  *) printf 'note: %s is not on your PATH. Add this to your shell profile:\n      export PATH="%s:$PATH"\n' "$PREFIX" "$PREFIX" ;;
esac
