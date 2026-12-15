#!/bin/bash
# PriorNoesis one-line installer bootstrap (macOS arm64).
#
#   curl -fsSL https://raw.githubusercontent.com/vietha14101997/PriorNoesis/main/install.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/vietha14101997/PriorNoesis/v2.0.0-alpha.3.1/install.sh | bash
#
# The bootstrap only downloads, verifies and hands over to the native installer
# (`priornoesis install`), which owns hooks, rules, skills, backups and ownership records.
# Environment: PRIORNOESIS_VERSION, PRIORNOESIS_RELEASE_BASE_URL, PRIORNOESIS_BIN_DIR,
# PRIORNOESIS_NONINTERACTIVE=1, PRIORNOESIS_ADOPT_OFFLINE_INSTALLATION=1 (explicit non-interactive
# adoption of an existing offline-build installation). Requires only macOS base tools.
set -euo pipefail

VERSION="${PRIORNOESIS_VERSION:-2.0.0-alpha.3.1}"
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
STTY_SAVED=""
STAGE="download"   # download -> installing -> installed -> onboarding
restore_tty() {
  if [ -n "$STTY_SAVED" ]; then stty "$STTY_SAVED" </dev/tty 2>/dev/null || true; STTY_SAVED=""; fi
}
cleanup() {
  restore_tty
  if [ -n "${TMP:-}" ]; then rm -rf "$TMP"; TMP=""; fi
}
on_signal() {
  trap - EXIT INT TERM
  key=""
  restore_tty
  printf '\n' >&2
  case "$STAGE" in
    download) say "interrupted before installation; nothing was installed." ;;
    installing) say "interrupted while the native installer was running; inspect with 'priornoesis install --global --dry-run' (installer backups are kept). No rollback was performed." ;;
    *) say "interrupted after installation; PriorNoesis is installed. No API key or policy was written by the interrupted step." ;;
  esac
  cleanup
  exit "$1"
}
trap cleanup EXIT
trap 'on_signal 130' INT
trap 'on_signal 143' TERM

# 2. Download the explicit release (tag v$VERSION) and its checksum manifest.
url="${BASE_URL}/v${VERSION}"
say "downloading PriorNoesis ${VERSION} (macOS arm64)"
curl -q -fsSL --proto '=https,file' --proto-redir '=https' -o "$TMP/SHA256SUMS.txt" "${url}/SHA256SUMS.txt" || die "cannot download SHA256SUMS.txt from ${url}"
curl -q -fsSL --proto '=https,file' --proto-redir '=https' -o "$TMP/$ARCHIVE" "${url}/${ARCHIVE}" || die "cannot download ${ARCHIVE}"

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
# Verify identity before executing anything from the archive: exact checksum line, Mach-O arm64.
[ "$(wc -l <"$PKG/BINARY_SHA256.txt" | tr -d ' ')" = "1" ] || die "unexpected BINARY_SHA256.txt"
bin_expected="$(awk '$2 == "bin/priornoesis" {print $1}' "$PKG/BINARY_SHA256.txt")"
bin_actual="$(shasum -a 256 "$BIN" | awk '{print $1}')"
[ -n "$bin_expected" ] && [ "$bin_expected" = "$bin_actual" ] || die "executable checksum mismatch"
magic="$(head -c 8 "$BIN" | od -An -tx1 | tr -d ' \n')"
[ "$magic" = "cffaedfe0c000001" ] || die "executable is not a Mach-O arm64 binary"
ver="$("$BIN" --version 2>/dev/null || true)"
[ "$ver" = "priornoesis ${VERSION}" ] || die "unexpected runtime identity '${ver}'"

# 5. Detect a fresh configuration with the runtime's own path resolution (honors overrides).
status="$("$BIN" mode status --json 2>/dev/null || true)"
fresh=0
case "$status" in
  *'"configured_mode":"unset"'*'"credential_present":false'*'"machine_policy":"missing"'*) fresh=1 ;;
esac

interactive=0
if [ "${PRIORNOESIS_NONINTERACTIVE:-0}" != "1" ] && (exec </dev/tty) 2>/dev/null; then interactive=1; fi
ask() { printf '%s' "$1" >/dev/tty; read -r REPLY </dev/tty || REPLY=""; case "$REPLY" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac; }

# 6. Native installer: dry-run first, then the real installation.
inst_args=(install --global)
[ -n "${PRIORNOESIS_BIN_DIR:-}" ] && inst_args+=(--bin-dir "$PRIORNOESIS_BIN_DIR")
if ! "$BIN" "${inst_args[@]}" --dry-run --json >"$TMP/dry.json" 2>"$TMP/dry.err"; then
  if grep -q BINARY_IDENTITY_MISMATCH "$TMP/dry.json" "$TMP/dry.err" 2>/dev/null; then
    adopt=0
    if [ "${PRIORNOESIS_ADOPT_OFFLINE_INSTALLATION:-0}" = "1" ]; then
      adopt=1
    elif [ "$interactive" = "1" ] && ask 'An offline-build installation exists. Replace it with the standard runtime? It stays offline until you run "priornoesis mode online". [y/N] '; then
      adopt=1
    fi
    [ "$adopt" = "1" ] || die "an offline-build installation exists; rerun interactively and confirm, or set PRIORNOESIS_ADOPT_OFFLINE_INSTALLATION=1 (nothing was changed)"
    inst_args+=(--adopt-offline-installation)
    "$BIN" "${inst_args[@]}" --dry-run --json >"$TMP/dry.json" 2>"$TMP/dry.err" || { cat "$TMP/dry.err" >&2 || true; die "native installer dry-run refused; nothing was changed"; }
    say "adopting the existing offline-build installation (runtime mode stays offline)"
  else
    cat "$TMP/dry.err" "$TMP/dry.json" >&2 2>/dev/null || true
    die "native installer dry-run refused; nothing was changed"
  fi
fi
STAGE="installing"
"$BIN" "${inst_args[@]}" --json >"$TMP/install.json" 2>"$TMP/install.err" || { cat "$TMP/install.err" >&2 || true; die "native installer failed (see its report above; installer backups are kept)"; }
INSTALLED="${PRIORNOESIS_BIN_DIR:-$HOME/.local/bin}/priornoesis"
[ -x "$INSTALLED" ] || INSTALLED="$BIN"
say "installed globally: ${INSTALLED}"
STAGE="installed"

# 7. Optional API configuration (fresh configurations only; existing credentials, policy and mode are kept).
if [ "$fresh" = "1" ] && [ "$interactive" = "1" ] && ask 'Configure an API key for optional online enrichment now? [y/N] '; then
  printf 'Provider [typesafe/openrouter] (default typesafe): ' >/dev/tty
  read -r prov </dev/tty || prov=""
  case "$prov" in openrouter) ;; *) prov="typesafe" ;; esac
  STAGE="onboarding"
  saved="$(stty -g </dev/tty 2>/dev/null || true)"
  if [ -n "$saved" ] && STTY_SAVED="$saved" && stty -echo </dev/tty 2>/dev/null; then
    printf 'API key (input hidden): ' >/dev/tty
    read -r key </dev/tty || key=""
    restore_tty
    printf '\n' >/dev/tty
    if [ -n "$key" ] && printf '%s' "$key" | "$INSTALLED" key set --stdin --provider "$prov" >/dev/null 2>&1; then
      key=""
      if ask "Enable online mode? Project data may be sent to ${prov} under your outbound policy. [y/N] "; then
        "$INSTALLED" policy set --default online >/dev/null && "$INSTALLED" mode online >/dev/null || say "warning: online mode was not enabled"
      fi
    else
      key=""
      say "API key was not stored; staying offline."
    fi
  else
    say "cannot disable terminal echo; skipping API key setup (run 'priornoesis key set --stdin' later)."
  fi
fi

# 8. Report scope, configured mode and effective availability (local; no provider request).
say "scope: global"
"$INSTALLED" mode status >&2 || true
say "per-project assets: run 'priornoesis install --project <DIR>' in each project (existing JEV project installs are upgraded separately)."
say "done."
