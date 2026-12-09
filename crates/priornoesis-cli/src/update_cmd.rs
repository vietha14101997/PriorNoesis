//! `priornoesis update [--check|--dry-run] [--yes] [--json]` and the opt-in update notice.
//!
//! Distribution networking is separate from semantic-judgment authorization: an explicit update
//! or check reads public release metadata and artifacts without an API key and never touches the
//! outbound data policy. `--offline` and the zero-network build forbid it. Runtime offline mode
//! only suppresses the automatic notice. Release integrity is SHA-256 checksums published with the
//! release, not publisher signatures or notarization.

use clap::Args;
use priornoesis_core::paths::ResolvedPaths;
use priornoesis_core::ExitCode;
use serde_json::{json, Value};
use std::cmp::Ordering;
use std::path::{Path, PathBuf};

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_METADATA_URL: &str = "https://api.github.com/repos/vietha14101997/PriorNoesis/releases?per_page=50";
const DEFAULT_RELEASE_BASE_URL: &str = "https://github.com/vietha14101997/PriorNoesis/releases/download";
const NOTICE_FILE: &str = "update_check.json";
const NOTICE_INTERVAL_SECS: f64 = 24.0 * 3600.0;

#[derive(Args)]
pub struct UpdateArgs {
    /// Report the installed and the newest eligible release without changing anything
    #[arg(long)]
    pub check: bool,
    /// Verify the release and run the native installer dry-run without applying
    #[arg(long = "dry-run")]
    pub dry_run: bool,
    /// Authorize applying the update without an interactive confirmation
    #[arg(long)]
    pub yes: bool,
    /// Target an explicit newer version (downgrades and equal versions are refused)
    #[arg(long = "version", value_name = "VERSION")]
    pub target_version: Option<String>,
    /// Enable or disable the optional automatic update notice (at most one check per 24 h)
    #[arg(long, value_name = "on|off", value_parser = ["on", "off"])]
    pub notify: Option<String>,
    #[arg(long)]
    pub json: bool,
}

// ---------- semantic versions ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<String>,
}

impl SemVer {
    pub fn parse(s: &str) -> Option<Self> {
        let (core, pre) = match s.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (s, None),
        };
        if core.contains('+') || pre.is_some_and(|p| p.contains('+')) {
            return None;
        }
        let nums: Vec<&str> = core.split('.').collect();
        if nums.len() != 3 {
            return None;
        }
        let num = |x: &str| -> Option<u64> {
            if x.is_empty() || (x.len() > 1 && x.starts_with('0')) || !x.bytes().all(|b| b.is_ascii_digit()) {
                None
            } else {
                x.parse().ok()
            }
        };
        let pre: Vec<String> = match pre {
            None => Vec::new(),
            Some(p) => {
                let ids: Vec<&str> = p.split('.').collect();
                if ids.iter().any(|i| i.is_empty() || !i.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')) {
                    return None;
                }
                if ids.iter().any(|i| i.bytes().all(|b| b.is_ascii_digit()) && i.len() > 1 && i.starts_with('0')) {
                    return None;
                }
                ids.into_iter().map(str::to_string).collect()
            }
        };
        Some(Self { major: num(nums[0])?, minor: num(nums[1])?, patch: num(nums[2])?, pre })
    }
}

impl Ord for SemVer {
    fn cmp(&self, o: &Self) -> Ordering {
        (self.major, self.minor, self.patch).cmp(&(o.major, o.minor, o.patch)).then_with(|| {
            match (self.pre.is_empty(), o.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => {
                    for (a, b) in self.pre.iter().zip(o.pre.iter()) {
                        let an = a.bytes().all(|c| c.is_ascii_digit());
                        let bn = b.bytes().all(|c| c.is_ascii_digit());
                        let c = match (an, bn) {
                            (true, true) => a.parse::<u64>().unwrap_or(0).cmp(&b.parse::<u64>().unwrap_or(0)),
                            (true, false) => Ordering::Less,
                            (false, true) => Ordering::Greater,
                            (false, false) => a.cmp(b),
                        };
                        if c != Ordering::Equal {
                            return c;
                        }
                    }
                    self.pre.len().cmp(&o.pre.len())
                }
            }
        })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

pub fn archive_name(v: &str) -> String {
    format!("priornoesis-{v}-macos-arm64.tar.gz")
}

/// Choose the newest eligible release strictly newer than `current` (or exactly `pin` if given and
/// newer). Ineligible: drafts, tags that are not `v<semver>`, releases without the unified archive
/// and `SHA256SUMS.txt`.
pub fn resolve_release(releases: &Value, current: &SemVer, pin: Option<&SemVer>) -> Result<Option<String>, String> {
    let arr = releases.as_array().ok_or("release metadata is not a JSON array")?;
    let mut best: Option<(SemVer, String)> = None;
    for r in arr {
        if r.get("draft").and_then(Value::as_bool) != Some(false) {
            continue;
        }
        let Some(tag) = r.get("tag_name").and_then(Value::as_str) else { continue };
        let Some(vs) = tag.strip_prefix('v') else { continue };
        let Some(v) = SemVer::parse(vs) else { continue };
        let names: Vec<&str> = r
            .get("assets")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|x| x.get("name").and_then(Value::as_str)).collect())
            .unwrap_or_default();
        if !names.contains(&archive_name(vs).as_str()) || !names.contains(&"SHA256SUMS.txt") {
            continue;
        }
        if v <= *current || pin.is_some_and(|p| *p != v) {
            continue;
        }
        if best.as_ref().is_none_or(|(b, _)| v > *b) {
            best = Some((v, vs.to_string()));
        }
    }
    Ok(best.map(|(_, s)| s))
}

/// Validate a `tar -tvzf` listing: exact member set, regular files and directories only.
pub fn validate_listing(listing: &str, names: &str, version: &str) -> Result<(), String> {
    let top = format!("priornoesis-{version}-macos-arm64");
    let mut got: Vec<String> = names.lines().map(|l| l.trim_end_matches('/').to_string()).filter(|l| !l.is_empty()).collect();
    got.sort();
    let mut want: Vec<String> = ["", "/BINARY_SHA256.txt", "/INSTALL.md", "/LICENSE", "/NOTICE", "/bin", "/bin/priornoesis"]
        .iter()
        .map(|s| format!("{top}{s}"))
        .collect();
    want.sort();
    if got != want {
        return Err(format!("unexpected archive layout: {got:?}"));
    }
    for line in listing.lines().filter(|l| !l.trim().is_empty()) {
        if !matches!(line.as_bytes().first(), Some(b'd') | Some(b'-')) {
            return Err("archive contains a link or special file".to_string());
        }
    }
    Ok(())
}

pub fn is_macho_arm64(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && bytes[0..4] == [0xcf, 0xfa, 0xed, 0xfe] && bytes[4..8] == [0x0c, 0x00, 0x00, 0x01]
}

/// Owner-private (0700) temporary directory removed on drop.
struct PrivateTmp(PathBuf);

impl PrivateTmp {
    fn new(prefix: &str) -> std::io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let base = std::env::temp_dir();
        for i in 0..16u32 {
            let nonce = sha256_hex(format!("{}:{}:{i}:{:?}", std::process::id(), priornoesis_core::now_unix_secs(), std::thread::current().id()).as_bytes());
            let p = base.join(format!("{prefix}-{}", &nonce[..16]));
            match std::fs::DirBuilder::new().mode(0o700).create(&p) {
                Ok(()) => return Ok(Self(p)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::other("cannot allocate private temporary directory"))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for PrivateTmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn platform_supported() -> bool {
    #[cfg(debug_assertions)]
    if let Ok(p) = std::env::var("PRIORNOESIS_TEST_PLATFORM") {
        return p == "darwin-arm64";
    }
    cfg!(all(target_os = "macos", target_arch = "aarch64"))
}

fn sha256_hex(b: &[u8]) -> String {
    priornoesis_core::paths::sha256_hex(b)
}

fn curl(url: &str, out: &Path, max_time: u32) -> Result<(), String> {
    let st = std::process::Command::new("curl")
        // `-q` first: ignore any curlrc so user configuration cannot weaken transport/integrity settings.
        .args(["-q", "-fsSL", "--proto", "=https,file", "--proto-redir", "=https", "--max-time", &max_time.to_string(), "-o"])
        .arg(out)
        .arg(url)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("cannot run curl: {e}"))?;
    if st.status.success() {
        Ok(())
    } else {
        Err(format!("download failed: {url}"))
    }
}

fn metadata_url() -> String {
    std::env::var("PRIORNOESIS_UPDATE_METADATA_URL").unwrap_or_else(|_| DEFAULT_METADATA_URL.to_string())
}

fn release_base_url() -> String {
    std::env::var("PRIORNOESIS_RELEASE_BASE_URL").unwrap_or_else(|_| DEFAULT_RELEASE_BASE_URL.to_string())
}

fn fetch_releases(tmp: &Path, max_time: u32) -> Result<Value, String> {
    let f = tmp.join("releases.json");
    curl(&metadata_url(), &f, max_time)?;
    let raw = std::fs::read(&f).map_err(|e| e.to_string())?;
    serde_json::from_slice(&raw).map_err(|e| format!("malformed release metadata: {e}"))
}

fn emit(as_json: bool, v: &Value) {
    if as_json {
        println!("{v}");
    } else if v["ok"] == true {
        if let Some(m) = v["message"].as_str() {
            println!("{m}");
        }
    } else {
        eprintln!("{}", v["message"].as_str().unwrap_or("update failed"));
    }
}

fn fail(as_json: bool, code: &str, msg: String, exit: ExitCode, extra: Value) -> ExitCode {
    let mut v = json!({"ok": false, "error_code": code, "message": msg, "installed_version": CURRENT_VERSION});
    if let (Some(o), Some(e)) = (v.as_object_mut(), extra.as_object()) {
        for (k, x) in e {
            o.insert(k.clone(), x.clone());
        }
    }
    emit(as_json, &v);
    exit
}

fn bin_dir_for_update() -> PathBuf {
    if let Some(v) = priornoesis_core::envcompat::var_os("JEV_BIN_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(v);
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::canonicalize(p).ok())
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| priornoesis_core::paths::resolve_bin_dir(None))
}

pub fn handle_update(args: UpdateArgs, offline_flag: bool) -> ExitCode {
    let as_json = args.json;
    if let Some(n) = args.notify.as_deref() {
        let paths = ResolvedPaths::resolve(None);
        let mut st = read_notice_state(&paths.config_dir);
        st["version"] = json!(1);
        st["enabled"] = json!(n == "on");
        return match priornoesis_core::paths::write_private_atomic(&paths.config_dir.join(NOTICE_FILE), format!("{st}\n").as_bytes()) {
            Ok(()) => {
                emit(as_json, &json!({"ok": true, "notify": n, "message": format!("Automatic update notice {}.", if n == "on" { "enabled (at most one release-metadata check per 24 h; never in offline mode)" } else { "disabled" })}));
                ExitCode::Ok
            }
            Err(e) => fail(as_json, "BAD_REQUEST", format!("Failed writing notice preference: {e}"), ExitCode::BadRequest, json!({})),
        };
    }
    if !cfg!(feature = "online") {
        return fail(as_json, "POLICY_BLOCKED", "The zero-network build (priornoesis-offline) cannot download updates. Update manually: download and verify the release archive, then run its `bin/priornoesis-offline install --global`.".to_string(), ExitCode::PolicyBlocked, json!({}));
    }
    if offline_flag {
        return fail(as_json, "POLICY_BLOCKED", "Update blocked: --offline forbids network access.".to_string(), ExitCode::PolicyBlocked, json!({}));
    }
    if !platform_supported() {
        return fail(as_json, "UNSUPPORTED_PLATFORM", "Updates are published for macOS arm64 only.".to_string(), ExitCode::BadRequest, json!({}));
    }
    let Some(current) = SemVer::parse(CURRENT_VERSION) else {
        return fail(as_json, "BAD_REQUEST", "Installed version is not a semantic version.".to_string(), ExitCode::BadRequest, json!({}));
    };
    let pin = match args.target_version.as_deref() {
        None => None,
        Some(p) => match SemVer::parse(p.trim_start_matches('v')) {
            Some(v) if v > current => Some(v),
            Some(_) => return fail(as_json, "DOWNGRADE_REFUSED", format!("Version {p} is not newer than the installed {CURRENT_VERSION}; downgrades are refused."), ExitCode::BadRequest, json!({})),
            None => return fail(as_json, "BAD_REQUEST", format!("Malformed version '{p}'."), ExitCode::BadRequest, json!({})),
        },
    };
    let tmp = match PrivateTmp::new("priornoesis-update") {
        Ok(t) => t,
        Err(e) => return fail(as_json, "BAD_REQUEST", format!("Cannot create private temporary directory: {e}"), ExitCode::BadRequest, json!({})),
    };
    let releases = match fetch_releases(tmp.path(), 30) {
        Ok(r) => r,
        Err(e) => return fail(as_json, "TRANSIENT_ERROR", format!("Release metadata unavailable: {e}"), ExitCode::TransientError, json!({"availability": "unknown"})),
    };
    let target = match resolve_release(&releases, &current, pin.as_ref()) {
        Ok(t) => t,
        Err(e) => return fail(as_json, "TRANSIENT_ERROR", e, ExitCode::TransientError, json!({"availability": "unknown"})),
    };
    let Some(target) = target else {
        if let Some(p) = args.target_version.as_deref() {
            return fail(as_json, "VERSION_UNAVAILABLE", format!("Requested version {p} is not an eligible published release."), ExitCode::BadRequest, json!({"availability": "unavailable", "requested_version": p}));
        }
        emit(as_json, &json!({"ok": true, "installed_version": CURRENT_VERSION, "available_version": null, "availability": "up_to_date",
            "message": format!("PriorNoesis {CURRENT_VERSION} is the newest eligible release.")}));
        return ExitCode::Ok;
    };
    if args.check {
        emit(as_json, &json!({"ok": true, "installed_version": CURRENT_VERSION, "available_version": target, "availability": "update_available",
            "message": format!("A new version of PriorNoesis is available.\n{CURRENT_VERSION} -> {target}\nRun `priornoesis update` to upgrade.")}));
        return ExitCode::Ok;
    }
    apply_update(&target, tmp.path(), args.dry_run, args.yes, as_json)
}

fn apply_update(target: &str, tmp: &Path, dry_run: bool, yes: bool, as_json: bool) -> ExitCode {
    let base = format!("{}/v{target}", release_base_url());
    let archive = archive_name(target);
    let sums_p = tmp.join("SHA256SUMS.txt");
    let arch_p = tmp.join(&archive);
    let st = json!({"target_version": target, "installation_changed": false});
    if let Err(e) = curl(&format!("{base}/SHA256SUMS.txt"), &sums_p, 60).and_then(|_| curl(&format!("{base}/{archive}"), &arch_p, 600)) {
        return fail(as_json, "TRANSIENT_ERROR", e, ExitCode::TransientError, st);
    }
    let sums = std::fs::read_to_string(&sums_p).unwrap_or_default();
    let expected = sums.lines().find_map(|l| {
        let mut it = l.split_whitespace();
        let (h, n) = (it.next()?, it.next()?);
        (n == archive).then(|| h.to_string())
    });
    let actual = std::fs::read(&arch_p).map(|b| sha256_hex(&b)).unwrap_or_default();
    if expected.as_deref() != Some(actual.as_str()) {
        return fail(as_json, "CHECKSUM_MISMATCH", format!("Archive checksum mismatch for {archive}; nothing was changed."), ExitCode::BadRequest, st);
    }
    let tar = |args: &[&str]| std::process::Command::new("tar").args(args).arg(&arch_p).output();
    let (Ok(lv), Ok(ln)) = (tar(&["-tvzf"]), tar(&["-tzf"])) else {
        return fail(as_json, "INVALID_ARCHIVE", "Cannot list archive.".to_string(), ExitCode::BadRequest, st);
    };
    if !lv.status.success() || !ln.status.success() {
        return fail(as_json, "INVALID_ARCHIVE", "Archive listing failed; nothing was changed.".to_string(), ExitCode::BadRequest, st);
    }
    if let Err(e) = validate_listing(&String::from_utf8_lossy(&lv.stdout), &String::from_utf8_lossy(&ln.stdout), target) {
        return fail(as_json, "INVALID_ARCHIVE", format!("{e}; nothing was changed."), ExitCode::BadRequest, st);
    }
    let x = tmp.join("x");
    let _ = std::fs::create_dir(&x);
    let ok = std::process::Command::new("tar").arg("-xzf").arg(&arch_p).arg("-C").arg(&x).status().is_ok_and(|s| s.success());
    let pkg = x.join(format!("priornoesis-{target}-macos-arm64"));
    let new_bin = pkg.join("bin/priornoesis");
    let bytes = std::fs::read(&new_bin).unwrap_or_default();
    let want_bin = std::fs::read_to_string(pkg.join("BINARY_SHA256.txt")).ok().and_then(|s| s.split_whitespace().next().map(str::to_string));
    if !ok || want_bin.as_deref() != Some(sha256_hex(&bytes).as_str()) || !is_macho_arm64(&bytes) {
        return fail(as_json, "INVALID_ARCHIVE", "Executable checksum or architecture verification failed; nothing was changed.".to_string(), ExitCode::BadRequest, st);
    }
    let ver = std::process::Command::new(&new_bin).arg("--version").output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    if ver != format!("priornoesis {target}") {
        return fail(as_json, "INVALID_ARCHIVE", format!("Unexpected runtime identity '{ver}'; nothing was changed."), ExitCode::BadRequest, st);
    }
    let bin_dir = bin_dir_for_update();
    let install = |extra: &[&str]| {
        std::process::Command::new(&new_bin)
            .args(["install", "--global", "--json", "--bin-dir"])
            .arg(&bin_dir)
            .args(extra)
            .stdin(std::process::Stdio::null())
            .output()
    };
    match install(&["--dry-run"]) {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            return fail(as_json, "INSTALL_PREFLIGHT_REFUSED", format!("Native installer dry-run refused; nothing was changed: {}", String::from_utf8_lossy(&o.stderr).trim()), ExitCode::BadRequest, st)
        }
        Err(e) => return fail(as_json, "INSTALL_PREFLIGHT_REFUSED", format!("Cannot run native installer: {e}"), ExitCode::BadRequest, st),
    }
    if dry_run {
        emit(as_json, &json!({"ok": true, "dry_run": true, "installed_version": CURRENT_VERSION, "target_version": target, "bin_dir": bin_dir, "installation_changed": false,
            "message": format!("Verified PriorNoesis {target} (checksums, layout, arm64, version) and the native installer dry-run; nothing was changed.")}));
        return ExitCode::Ok;
    }
    if !yes && !confirm_on_tty(&format!("Update PriorNoesis {CURRENT_VERSION} -> {target} (global scope, {})? [y/N] ", bin_dir.display())) {
        return fail(as_json, "UPDATE_AUTHORIZATION_REQUIRED", "Update not authorized; nothing was changed (use --yes for non-interactive updates).".to_string(), ExitCode::BadRequest, st);
    }
    let out = install(&[]);
    let installed = bin_dir.join("priornoesis");
    let new_sha = sha256_hex(&bytes);
    match out {
        Ok(o) if o.status.success() => {
            let now_sha = std::fs::read(&installed).map(|b| sha256_hex(&b)).unwrap_or_default();
            let now_ver = std::process::Command::new(&installed).arg("--version").output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
            if now_sha != new_sha || now_ver != format!("priornoesis {target}") {
                return fail(as_json, "UPDATE_VERIFICATION_FAILED", format!("The installer reported success but {} is not the verified {target} executable; inspect the installation (installer backups are kept in the data directory).", installed.display()), ExitCode::BadRequest, json!({"target_version": target, "installation_changed": true}));
            }
            emit(as_json, &json!({"ok": true, "installed_version": target, "previous_version": CURRENT_VERSION, "binary": installed, "sha256": new_sha, "installation_changed": true,
                "scope": "global", "message": format!("Updated PriorNoesis {CURRENT_VERSION} -> {target} (global scope). Project-scoped installations are updated separately with `priornoesis install --project <DIR>`.")}));
            ExitCode::Ok
        }
        Ok(o) => fail(as_json, "UPDATE_APPLY_FAILED", format!("Native installer failed while applying; the installer's own rollback/backups apply and no further rollback was attempted: {}", String::from_utf8_lossy(&o.stderr).trim()), ExitCode::BadRequest, json!({"target_version": target, "installation_changed": "unknown"})),
        Err(e) => fail(as_json, "UPDATE_APPLY_FAILED", format!("Cannot run native installer: {e}"), ExitCode::BadRequest, json!({"target_version": target, "installation_changed": false})),
    }
}

fn confirm_on_tty(prompt: &str) -> bool {
    use std::io::{BufRead, Write};
    let Ok(mut tty) = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty") else { return false };
    let _ = tty.write_all(prompt.as_bytes());
    let mut line = String::new();
    let _ = std::io::BufReader::new(tty).read_line(&mut line);
    matches!(line.trim(), "y" | "Y" | "yes" | "YES")
}

// ---------- opt-in notice ----------

fn read_notice_state(cfg: &Path) -> Value {
    std::fs::read(cfg.join(NOTICE_FILE)).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).filter(Value::is_object).unwrap_or_else(|| json!({}))
}

/// Persist a notice observation. Called only from the automatic notice path (never from explicit
/// `update`, `update --check` or `--dry-run`, which leave the notice cache untouched).
fn record_observation(latest: Option<&str>) {
    let paths = ResolvedPaths::resolve(None);
    let mut st = read_notice_state(&paths.config_dir);
    if st.get("enabled").is_none() {
        return; // never create notice state implicitly
    }
    st["last_checked"] = json!(priornoesis_core::now_unix_secs());
    st["latest_seen"] = json!(latest);
    let _ = priornoesis_core::paths::write_private_atomic(&paths.config_dir.join(NOTICE_FILE), format!("{st}\n").as_bytes());
}

/// Called only after a successful human-interactive command (never for JSON output, hooks,
/// prepare, locate, memory or anchor). Never fails the command.
pub fn maybe_notice(offline_flag: bool) {
    use std::io::IsTerminal;
    if !cfg!(feature = "online") || offline_flag || !std::io::stderr().is_terminal() || std::env::var_os("PRIORNOESIS_NO_UPDATE_NOTICE").is_some_and(|v| v == "1") {
        return;
    }
    let paths = ResolvedPaths::resolve(None);
    if !matches!(priornoesis_core::policy::load_runtime_mode(&paths.config_dir), priornoesis_core::policy::RuntimeModeStatus::Online | priornoesis_core::policy::RuntimeModeStatus::Unset) {
        return;
    }
    if let priornoesis_core::policy::PolicyLoadStatus::Valid(p) = priornoesis_core::policy::load_machine_policy_strict(&paths.policy_file) {
        if p.network_ceiling == "offline" {
            return;
        }
    }
    let st = read_notice_state(&paths.config_dir);
    if st.get("enabled").and_then(Value::as_bool) != Some(true) {
        return;
    }
    let due = st.get("last_checked").and_then(Value::as_f64).is_none_or(|t| priornoesis_core::now_unix_secs() - t >= NOTICE_INTERVAL_SECS);
    let latest = if due && platform_supported() {
        let Ok(tmp) = PrivateTmp::new("priornoesis-notice") else { return };
        let cur = SemVer::parse(CURRENT_VERSION);
        let found = match (fetch_releases(tmp.path(), 3), cur) {
            (Ok(r), Some(c)) => resolve_release(&r, &c, None).ok().flatten(),
            _ => {
                record_observation(None);
                return;
            }
        };
        record_observation(found.as_deref());
        found
    } else {
        st.get("latest_seen").and_then(Value::as_str).map(str::to_string)
    };
    if let (Some(l), Some(c)) = (latest, SemVer::parse(CURRENT_VERSION)) {
        if SemVer::parse(&l).is_some_and(|v| v > c) {
            eprintln!("A new version of PriorNoesis is available.\n{CURRENT_VERSION} -> {l}\nRun `priornoesis update` to upgrade.");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> SemVer {
        SemVer::parse(s).unwrap()
    }

    #[test]
    fn semver_precedence_and_validation() {
        let order = ["2.0.0-alpha.1", "2.0.0-alpha.2", "2.0.0-alpha.10", "2.0.0-alpha.beta", "2.0.0-beta", "2.0.0-rc.1", "2.0.0", "2.0.1", "2.1.0"];
        for w in order.windows(2) {
            assert!(v(w[0]) < v(w[1]), "{} < {}", w[0], w[1]);
        }
        for bad in ["2.0", "2.0.0.1", "02.0.0", "2.0.0-", "2.0.0-a..b", "v2.0.0", "2.0.0+meta", "2.0.0-01"] {
            assert!(SemVer::parse(bad).is_none(), "{bad}");
        }
    }

    fn rel(tag: &str, draft: bool, with_assets: bool) -> Value {
        let vs = tag.trim_start_matches('v');
        let assets = if with_assets { json!([{"name": archive_name(vs)}, {"name": "SHA256SUMS.txt"}]) } else { json!([{"name": "SHA256SUMS.txt"}]) };
        json!({"tag_name": tag, "draft": draft, "prerelease": vs.contains('-'), "assets": assets})
    }

    #[test]
    fn resolver_selects_newest_eligible_prerelease_and_rejects_the_rest() {
        let cur = v("2.0.0-alpha.2");
        let rels = json!([rel("v2.0.0-alpha.1", false, true), rel("v2.0.0-alpha.2", false, true), rel("v2.0.0-alpha.3", false, true),
            rel("v2.0.0-alpha.9", true, true), rel("v2.0.0-alpha.8", false, false), rel("v2.0-memory-accepted", false, true),
            rel("vX", false, true), rel("v2.0.0-alpha.03", false, true)]);
        assert_eq!(resolve_release(&rels, &cur, None).unwrap().as_deref(), Some("2.0.0-alpha.3"));
        assert_eq!(resolve_release(&json!([rel("v2.0.0-alpha.2", false, true), rel("v2.0.0-alpha.1", false, true)]), &cur, None).unwrap(), None);
        assert_eq!(resolve_release(&rels, &cur, Some(&v("2.0.0-alpha.3"))).unwrap().as_deref(), Some("2.0.0-alpha.3"));
        assert_eq!(resolve_release(&rels, &cur, Some(&v("2.0.0-alpha.9"))).unwrap(), None);
        assert!(resolve_release(&json!({"message": "rate limited"}), &cur, None).is_err());
    }

    #[test]
    fn listing_validation_rejects_links_and_extra_members() {
        let v = "2.0.0-alpha.3";
        let t = format!("priornoesis-{v}-macos-arm64");
        let names = format!("{t}/\n{t}/bin/\n{t}/bin/priornoesis\n{t}/INSTALL.md\n{t}/LICENSE\n{t}/NOTICE\n{t}/BINARY_SHA256.txt\n");
        let ok_l = "drwxr-xr-x 0 0 0 0 x\n-rwxr-xr-x 0 0 0 1 y\n";
        assert!(validate_listing(ok_l, &names, v).is_ok());
        assert!(validate_listing("lrwxr-xr-x 0 0 0 0 z\n", &names, v).is_err());
        assert!(validate_listing(ok_l, &format!("{names}{t}/extra\n"), v).is_err());
        assert!(validate_listing(ok_l, &names.replace(&t, "../evil"), v).is_err());
        assert!(is_macho_arm64(&[0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0, 0, 1]));
        assert!(!is_macho_arm64(&[0xcf, 0xfa, 0xed, 0xfe, 0x07, 0, 0, 1]));
    }
}
