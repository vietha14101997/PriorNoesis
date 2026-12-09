#!/bin/bash
# PriorNoesis one-line installer bootstrap (macOS arm64).
#
#   curl -fsSL https://raw.githubusercontent.com/vietha14101997/PriorNoesis/main/install.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/vietha14101997/PriorNoesis/v2.0.0-alpha.2/install.sh | bash
#
# The bootstrap only downloads, verifies and hands over to the native installer
# (`priornoesis install`), which owns hooks, rules, skills, backups and ownership records.
# Environment: PRIORNOESIS_VERSION, PRIORNOESIS_RELEASE_BASE_URL, PRIORNOESIS_BIN_DIR,
# PRIORNOESIS_NONINTERACTIVE=1. Requires only macOS base tools (bash 3.2, curl, shasum, tar).
set -euo pipefail

VERSION="${PRIORNOESIS_VERSION:-2.0.0-alpha.2}"
BASE_URL="${PRIORNOESIS_RELEASE_BASE_URL:-https://github.com/vietha14101997/PriorNoesis/releases/download}"
ARCHIVE="priornoesis-${VERSION}-macos-arm64.tar.gz"
TOP="priornoesis-${VERSION}-macos-arm64"

say() { printf 'priornoesis-install: %s\n' "$*" >&2; }
die() { say "error: $*"; exit 1; }

# 1. Platform and version checks before any download or state change.
os="$(uname -s)"; arch="$(uname -m)"
[ "$os" = "Darwin" ] && [ "$arch" = "arm64" ] || die "unsupported platform ${os}/${arch}; this release supports macOS arm64 only."
case "$VERSION" in
  [0-9]*.[0-9]*.[0-9]*) ;;
  *) die "invalid version '${VERSION}'" ;;
esac
case "$VERSION" in *[!0-9A-Za-z.-]*) die "invalid version '${VERSION}'" ;; esac
for t in curl shasum tar mktemp; do command -v "$t" >/dev/null 2>&1 || die "missing required tool: $t"; done

TMP="$(mktemp -d "${TMPDIR:-/tmp}/priornoesis-install.XXXXXX")"
chmod 700 "$TMP"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT INT TERM

# 2. Download the explicit release (tag v$VERSION) and its checksum manifest.
url="${BASE_URL}/v${VERSION}"
say "downloading PriorNoesis ${VERSION} (macOS arm64)"
curl -fsSL --proto '=https,file' -o "$TMP/SHA256SUMS.txt" "${url}/SHA256SUMS.txt" || die "cannot download SHA256SUMS.txt from ${url}"
curl -fsSL --proto '=https,file' -o "$TMP/$ARCHIVE" "${url}/${ARCHIVE}" || die "cannot download ${ARCHIVE}"

# 3. Verify the archive checksum before extraction.
expected="$(awk -v f="$ARCHIVE" '$2 == f {print $1}' "$TMP/SHA256SUMS.txt")"
[ -n "$expected" ] || die "${ARCHIVE} is not listed in SHA256SUMS.txt"
actual="$(shasum -a 256 "$TMP/$ARCHIVE" | awk '{print $1}')"
[ "$expected" = "$actual" ] || die "checksum mismatch for ${ARCHIVE} (expected ${expected}, got ${actual})"

# 4. Validate the archive layout: exact member set, regular files/directories only.
listing="$(tar -tvzf "$TMP/$ARCHIVE")" || die "archive is not a readable gzip tar"
names="$(tar -tzf "$TMP/$ARCHIVE" | sed 's#/$##' | sort)"
want="$(printf '%s\n' "$TOP" "$TOP/BINARY_SHA256.txt" "$TOP/INSTALL.md" "$TOP/LICENSE" "$TOP/NOTICE" "$TOP/bin" "$TOP/bin/priornoesis" | sort)"
[ "$names" = "$want" ] || die "unexpected archive layout"
printf '%s\n' "$listing" | while IFS= read -r line; do
  case "${line:0:1}" in d|-) ;; *) die "archive contains a link or special file" ;; esac
done

mkdir "$TMP/x"
tar -xzf "$TMP/$ARCHIVE" -C "$TMP/x"
PKG="$TMP/x/$TOP"
BIN="$PKG/bin/priornoesis"
[ -f "$BIN" ] && [ ! -L "$BIN" ] || die "missing executable in archive"
(cd "$PKG" && shasum -a 256 -c BINARY_SHA256.txt >/dev/null) || die "executable checksum mismatch"
ver="$("$BIN" --version 2>/dev/null || true)"
[ "$ver" = "priornoesis ${VERSION}" ] || die "unexpected runtime identity '${ver}'"

# 5. Detect a fresh installation (no policy, credential or mode yet) before installing.
cfg_dir="${PRIORNOESIS_CONFIG_DIR:-${JEV_CONFIG_DIR:-$HOME/.config/jev}}"
fresh=0
if [ ! -e "$cfg_dir/policy.json" ] && [ ! -e "$cfg_dir/api_key" ] && [ ! -e "$cfg_dir/runtime_mode.json" ]; then fresh=1; fi

# 6. Native installer: dry-run first, then the real installation.
bin_args=()
[ -n "${PRIORNOESIS_BIN_DIR:-}" ] && bin_args=(--bin-dir "$PRIORNOESIS_BIN_DIR")
"$BIN" install --global "${bin_args[@]+"${bin_args[@]}"}" --dry-run --json >"$TMP/dry.json" || { cat "$TMP/dry.json" >&2 || true; die "native installer dry-run refused; nothing was changed"; }
"$BIN" install --global "${bin_args[@]+"${bin_args[@]}"}" --json >"$TMP/install.json" || { cat "$TMP/install.json" >&2 || true; die "native installer failed"; }
INSTALLED="${PRIORNOESIS_BIN_DIR:-$HOME/.local/bin}/priornoesis"
[ -x "$INSTALLED" ] || INSTALLED="$BIN"
say "installed globally: ${INSTALLED}"

# 7. Optional API configuration (fresh installs only; existing credentials and policy are kept).
interactive=0
if [ "${PRIORNOESIS_NONINTERACTIVE:-0}" != "1" ] && (exec </dev/tty) 2>/dev/null; then interactive=1; fi
if [ "$fresh" = "1" ]; then
  online=0
  if [ "$interactive" = "1" ]; then
    printf 'Configure an API key for optional online enrichment now? [y/N] ' >/dev/tty
    read -r ans </dev/tty || ans=""
    case "$ans" in y|Y|yes|YES)
      printf 'Provider [typesafe/openrouter] (default typesafe): ' >/dev/tty
      read -r prov </dev/tty || prov=""
      case "$prov" in openrouter) ;; *) prov="typesafe" ;; esac
      printf 'API key (input hidden): ' >/dev/tty
      stty -echo </dev/tty 2>/dev/null || true
      read -r key </dev/tty || key=""
      stty echo </dev/tty 2>/dev/null || true
      printf '\n' >/dev/tty
      if [ -n "$key" ]; then
        printf '%s' "$key" | "$INSTALLED" key set --stdin --provider "$prov" >/dev/null || say "warning: storing the API key failed"
        key=""
        printf 'Enable online mode? Project data may be sent to %s under your outbound policy. [y/N] ' "$prov" >/dev/tty
        read -r ans2 </dev/tty || ans2=""
        case "$ans2" in y|Y|yes|YES) online=1 ;; esac
      fi ;;
    esac
  fi
  if [ "$online" = "1" ]; then
    "$INSTALLED" policy set --default online >/dev/null
    "$INSTALLED" mode online >/dev/null
  else
    "$INSTALLED" mode offline >/dev/null
  fi
fi

# 8. Report scope, configured mode and effective availability (local; no provider request).
say "scope: global"
"$INSTALLED" mode status >&2 || true
say "per-project assets: run 'priornoesis install --project <DIR>' in each project (existing JEV project installs are upgraded separately)."
say "done."
