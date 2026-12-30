#!/usr/bin/env bash
# ZenLog (zlog) installer. Bash 3.2+, no root needed, never writes to /tmp.
set -euo pipefail

REPO_SLUG="PedroACFerreira/ZenLog"
PREFIX="${ZLOG_INSTALL_DIR:-}"
DO_UNINSTALL=0
DRY_RUN=0

die1() { echo "error: $*" >&2; exit 1; }
die2() { echo "error: $*" >&2; exit 2; }

usage() {
  cat <<'EOF'
ZenLog (zlog) installer
Usage:
  curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenLog/main/scripts/install.sh | bash
  ./scripts/install.sh [OPTIONS]

Options:
  --prefix <DIR>   Install into this directory (default: ~/.local/bin, or $ZLOG_INSTALL_DIR)
  --uninstall      Remove zlog and any agent skill files it installed
  --dry-run        Print what would happen without changing anything
  -h, --help       Show this help

Where the binary comes from, in order:
  1. A zlog binary next to this script (an extracted release archive).
  2. The latest GitHub release, checked against its SHA256SUMS. Linux gets the
     static musl build, which runs on any distribution.
  3. A cargo build from source, if no release archive can be downloaded.

Set ZLOG_BUILD_FROM_SOURCE=1 to skip steps 1 and 2.
EOF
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

[[ -n "${HOME:-}" && "$HOME" == /* && "$HOME" != "/" && "$HOME" != *$'\n'* ]] || die2 "HOME must be set to an absolute user directory"
[[ -n "$PREFIX" ]] || PREFIX="$HOME/.local/bin"

HOST_OS="$(uname -s 2>/dev/null || echo unknown)"
HOST_ARCH="$(uname -m 2>/dev/null || echo unknown)"
case "$HOST_OS" in MINGW*|MSYS*|CYGWIN*) die2 "use scripts/install.ps1 from PowerShell on Windows" ;; esac

# Collapses '.', '..', and repeated slashes without touching the filesystem.
normalize_abs_path() {
  local tok joined=""; local -a raw_tokens=() parts=()
  IFS='/' read -r -a raw_tokens <<< "$1"
  for tok in "${raw_tokens[@]+"${raw_tokens[@]}"}"; do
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
      /|/tmp|/tmp/*|/private/tmp|/private/tmp/*|/dev/shm|/dev/shm/*|/run/shm|/run/shm/*) return 1 ;;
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

# True only for a real zlog build, so another program that shares the name is never touched.
is_zlog_binary() {
  [[ -f "$1" ]] && LC_ALL=C grep -Faq 'cache/zlog/v1 append checkpoints' "$1" 2>/dev/null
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
    "$DEST" --unwire-agents || echo "warning: could not remove agent skill files" >&2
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

release_target() {
  case "$HOST_OS/$HOST_ARCH" in
    Linux/x86_64|Linux/amd64)   echo "x86_64-unknown-linux-musl" ;;
    Linux/aarch64|Linux/arm64)  echo "aarch64-unknown-linux-musl" ;;
    Darwin/arm64)               echo "aarch64-apple-darwin" ;;
    Darwin/x86_64)              echo "x86_64-apple-darwin" ;;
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
    curl -fsSL --connect-timeout 15 --max-time 180 "$1" -o "$2" 2>/dev/null
  elif command -v wget >/dev/null 2>&1; then
    wget -q -T 30 -O "$2" "$1" 2>/dev/null
  else
    return 1
  fi
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1"
  elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 -r "$1"
  else die1 "a SHA-256 tool is required (sha256sum, shasum, or openssl)"
  fi | awk '{ print tolower($1); exit }'
}

SRC_BIN=""

# Returns 1 if there is no release to use. A checksum mismatch or unsafe archive stops the install instead.
fetch_release() {
  local target="$1" base="https://github.com/${REPO_SLUG}/releases/latest/download"
  local line name want got entries
  make_work_dir
  download "$base/SHA256SUMS" "$WORK_DIR/SHA256SUMS" || return 1
  line="$(awk -v t="$target" '{ sub(/\r$/, ""); n = $2; sub(/^\*/, "", n)
    if (n ~ ("^zenlog-[0-9A-Za-z.+-]+-" t "\\.tar\\.gz$")) { print tolower($1), n; exit } }' "$WORK_DIR/SHA256SUMS")"
  [[ -n "$line" ]] || return 1
  want="${line%% *}"; name="${line#* }"
  echo "      downloading $name"
  download "$base/$name" "$WORK_DIR/$name" || return 1
  got="$(sha256_of "$WORK_DIR/$name")"
  [[ "$got" == "$want" ]] || die1 "SHA-256 mismatch for $name (expected $want, got $got)"
  echo "      SHA-256 verified"
  entries="$(tar -tzf "$WORK_DIR/$name")" || die1 "corrupt archive $name"
  if grep -Eq '(^/|(^|/)\.\.(/|$))' <<< "$entries"; then die1 "unsafe path in $name"; fi
  mkdir "$WORK_DIR/release"
  tar -xzf "$WORK_DIR/$name" -C "$WORK_DIR/release"
  SRC_BIN="$WORK_DIR/release/${name%.tar.gz}/zlog"
  [[ -f "$SRC_BIN" && ! -L "$SRC_BIN" ]] || die1 "$name does not contain zlog"
  chmod 0755 "$SRC_BIN"
  if ! "$SRC_BIN" --version >/dev/null 2>&1; then
    echo "note: the prebuilt binary does not run on this machine" >&2
    SRC_BIN=""
    return 1
  fi
}

SCRIPT_PATH="${BASH_SOURCE[0]:-}"
SCRIPT_DIR=""
CHECKOUT=""
if [[ -n "$SCRIPT_PATH" && -f "$SCRIPT_PATH" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd -P)"
  if [[ -f "$SCRIPT_DIR/../Cargo.toml" ]] && grep -q '^name = "zenlog"$' "$SCRIPT_DIR/../Cargo.toml"; then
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
  SRC_BIN="$(find "$WORK_DIR/target" -type f -path '*/release/zlog' | head -n 1)"
  [[ -n "$SRC_BIN" ]] || die1 "the build finished without producing zlog"
}

TARGET="$(release_target)"
FROM_SOURCE="${ZLOG_BUILD_FROM_SOURCE:-0}"

if [[ "$DRY_RUN" -eq 1 ]]; then
  if [[ "$FROM_SOURCE" != "1" && -n "$SCRIPT_DIR" ]] && is_zlog_binary "$SCRIPT_DIR/zlog"; then
    echo "[dry-run] use $SCRIPT_DIR/zlog"
  elif [[ "$FROM_SOURCE" != "1" && -n "$TARGET" ]]; then
    echo "[dry-run] download the latest $TARGET release of $REPO_SLUG into $SCRATCH_DIR and verify SHA256SUMS"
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
elif [[ "$FROM_SOURCE" == "1" || -z "$TARGET" ]] || ! fetch_release "$TARGET"; then
  echo "      building from source"
  build_from_source
fi

echo "[2/2] Installing to $DEST ..."
mkdir -p "$PREFIX"
TMP_DEST="$(mktemp "$PREFIX/.zlog.new.XXXXXX")"
cat "$SRC_BIN" > "$TMP_DEST"
chmod 0755 "$TMP_DEST"
"$TMP_DEST" --version >/dev/null || die1 "the new binary does not run on this machine"
mv -f "$TMP_DEST" "$DEST"
TMP_DEST=""

echo "Installed $("$DEST" --version). Try: zlog path/to/service.log"
echo "To teach your coding agents about it: zlog --audit-agents --fix"
case ":${PATH:-}:" in
  *":$PREFIX:"*) ;;
  *) printf 'note: %s is not on your PATH. Add this to your shell profile:\n      export PATH="%s:$PATH"\n' "$PREFIX" "$PREFIX" ;;
esac
