# Installing PriorNoesis

## One-line install (macOS arm64)

```bash
curl -fsSL https://raw.githubusercontent.com/vietha14101997/PriorNoesis/main/install.sh | bash
# version-pinned:
curl -fsSL https://raw.githubusercontent.com/vietha14101997/PriorNoesis/v2.0.0-alpha.3.1/install.sh | bash
```

`install.sh` needs only base macOS tools (bash 3.2, curl, shasum, tar), no sudo, and no GitHub authentication once the repository is public. It:
1. rejects platforms other than macOS arm64 before downloading or changing anything;
2. downloads `priornoesis-<version>-macos-arm64.tar.gz` and `SHA256SUMS.txt` from release tag `v<version>` (the version is pinned in the script; override it with `PRIORNOESIS_VERSION`; no "latest" endpoint is used);
3. verifies the archive SHA-256 before extraction, accepts only the exact expected file set (regular files and directories, no links), then verifies the executable against `BINARY_SHA256.txt` and its `--version`;
4. runs the native installer as a dry-run and then for real (`priornoesis install --global`). The native installer alone manages hooks, rules, skills, backups and ownership, and preserves user-modified content;
5. on a fresh installation only (no `policy.json`, `api_key` or `runtime_mode.json`), offers optional API key setup on the terminal, with the key read with echo disabled and stored through `key set --stdin`. Online mode is enabled only after a second explicit confirmation; skipping, or having no terminal, selects offline;
6. leaves an existing installation's credentials, policy and mode unchanged, and reports scope, configured mode and effective availability.
7. if an offline-build installation (`priornoesis-offline`/`jev-offline`) already exists, refuses by default. It adopts only after an interactive confirmation or with `PRIORNOESIS_ADOPT_OFFLINE_INSTALLATION=1`, passing `--adopt-offline-installation` to the native installer, which records offline mode before applying.

Before running anything from the archive, the bootstrap checks the exact `BINARY_SHA256.txt` entry and the Mach-O arm64 header. It ignores any `~/.curlrc` (`curl -q`) and allows only https/file transfers and https redirects. Key entry is skipped if terminal echo cannot be disabled, and online is never enabled if storing the key fails. The original terminal settings are saved before hidden input and restored on every exit path. Ctrl-C (SIGINT, exit 130) or SIGTERM (exit 143) stops the bootstrap immediately: no further key storage, policy or mode change happens, a partially typed key is discarded, and the temporary download directory is removed. The bootstrap then reports the actual state (nothing installed, installer interrupted, or installed). It never claims a rollback.

Environment: `PRIORNOESIS_ADOPT_OFFLINE_INSTALLATION=1`, `PRIORNOESIS_VERSION`, `PRIORNOESIS_BIN_DIR` (binary directory, default `~/.local/bin`), `PRIORNOESIS_NONINTERACTIVE=1` (never prompt; fresh installs become offline), and `PRIORNOESIS_RELEASE_BASE_URL` (mirror; https or file URLs only). The temporary directory is private and is removed on exit.

## Manual install

Download the archive and `SHA256SUMS.txt` from the release page, then:

```bash
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
tar -xzf priornoesis-2.0.0-alpha.3.1-macos-arm64.tar.gz && cd priornoesis-2.0.0-alpha.3.1-macos-arm64
shasum -a 256 -c BINARY_SHA256.txt
./bin/priornoesis install --global --dry-run --json && ./bin/priornoesis install --global
```

## Release builds

Release archives contain all eleven language extractors (Python, JavaScript, TypeScript, Rust, Go, Java, C#, C, C++, Bash, Kotlin and Swift):

- `priornoesis-<version>-macos-arm64.tar.gz`: `cargo build --locked --release -p priornoesis-cli --features tier2-langs` (default features plus `tier2-langs`);
- `priornoesis-<version>-macos-arm64-offline.tar.gz` (zero-network build, executable `bin/priornoesis-offline`): `cargo build --locked --release -p priornoesis-cli --no-default-features --features tier1a-langs,tier1b-langs,tier2-langs`.

A plain `cargo build` keeps the developer default features, which do not include Kotlin and Swift.

## Security notes

- **Signing:** binaries are ad-hoc signed only; they are not Developer ID signed and not notarized. Files downloaded with `curl` normally carry no quarantine attribute. If a browser download is blocked by Gatekeeper, verify the checksums first and then remove the attribute yourself (`xattr -d com.apple.quarantine <file>`). The installer never disables Gatekeeper or removes quarantine silently.
- **Credentials:** API keys are never accepted as command arguments and are never written to logs or temporary files.
- **Network:**
  - **Native local operations** (`prepare`, `locate`, `memory`, `anchor`, `hook`, `lint`, `mode status`, `doctor`) make no network requests.
  - **Optional, explicit semantic judgment** (`decide`, `batch`, `verify`, and the optional Locate/Memory/Anchor judgment steps) contacts the configured provider only when the build is network-capable and `--offline` is not set, no runtime-mode restriction applies, and the machine policy (plus repository policy and data classes, for repository-derived data) allows it. Explicit judgment also requires a local credential.
  - **Explicit software distribution** (`priornoesis update`, `update --check`, the bootstrap) downloads public release metadata and archives without an API key and without the data policy. It is forbidden by `--offline` and in the zero-network build.
  - **Automatic update notice** is off unless enabled (`update --notify on`). It fetches release metadata at most once per 24 hours, only after interactive non-JSON install/uninstall, and never when a runtime-mode restriction applies or the machine ceiling is offline.
  - **Configured offline mode** (`priornoesis mode offline`) blocks all provider requests and the automatic notice; explicit `update` remains available.
  - **The zero-network build** (`priornoesis-offline`) has no network client compiled in.

## Upgrades

- **Global:** rerunning the installer, or `priornoesis install --global`, upgrades the global scope in place.
- **Project scopes:** upgrade each with `priornoesis install --project <DIR>`.
- **Offline build to standard runtime:** moving from `priornoesis-offline` or `jev-offline` to the standard runtime requires `priornoesis install --global --adopt-offline-installation`, which keeps the installation offline until `priornoesis mode online`.
- **Unmanaged assets:** user-modified assets and legacy binaries are left in place; update references before deleting old binaries.

## Updates

`priornoesis update --check` reports the installed and newest eligible version. `priornoesis update --dry-run` downloads and verifies the release and runs the installer dry-run. `priornoesis update` applies after confirmation (`--yes` for scripts). Releases are taken from the prerelease channel by semantic-version precedence, and downgrades are refused. Verification uses the release's SHA-256 checksums, which are not publisher signatures. Enable or disable the optional update notice with `priornoesis update --notify on|off`. The zero-network build is updated manually from the release archive.

## Uninstall

`priornoesis uninstall --global` (and `--project <DIR>`) removes managed integrations. The binary, Memory, Anchor, caches, policy and credentials are kept. `priornoesis uninstall --global --remove-bin` also removes the installer-owned executable when its ownership and exact bytes are verified and no other scope or preserved asset needs it; otherwise it reports why removal was withheld. Reinstalling later reuses all kept data.
