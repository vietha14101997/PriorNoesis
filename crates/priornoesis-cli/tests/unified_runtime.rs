//! Unified runtime, runtime mode, update resolution and package lifecycle controls (2.0.0-alpha.2).
//! All network interaction is against a loopback mock provider or `file://` release fixtures.

use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tempfile::TempDir;

struct Env {
    _tmp: TempDir,
    root: PathBuf,
    home: PathBuf,
    cfg: PathBuf,
    data: PathBuf,
    cache: PathBuf,
    bin: PathBuf,
    repo: PathBuf,
}

impl Env {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_path_buf();
        let d = |n: &str| root.join(n);
        let env = Env { home: d("home"), cfg: d("cfg"), data: d("data"), cache: d("cache"), bin: d("bin"), repo: d("repo"), root, _tmp: tmp };
        for p in [&env.home, &env.cfg, &env.data, &env.cache, &env.bin, &env.repo, &env.root.join("tmp")] {
            fs::create_dir_all(p).unwrap();
        }
        use std::os::unix::fs::PermissionsExt;
        for p in [&env.data, &env.root.join("tmp")] {
            fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::write(env.repo.join("a.py"), "from b import apply_retry_budget\n\n\ndef schedule_jobs(items):\n    return apply_retry_budget(list(items))\n").unwrap();
        fs::write(env.repo.join("b.py"), "def apply_retry_budget(items):\n    return items[:-1]\n").unwrap();
        for a in [&["init", "-q", "-b", "main"][..], &["config", "user.email", "u@pn.local"], &["config", "user.name", "U"], &["add", "."], &["commit", "-q", "-m", "f"]] {
            assert!(Command::new("git").args(a).current_dir(&env.repo).status().unwrap().success());
        }
        env
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_priornoesis"));
        c.args(args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("HOME", &self.home)
            .env("TMPDIR", self.root.join("tmp"))
            .env("XDG_CACHE_HOME", &self.cache)
            .env("PRIORNOESIS_CONFIG_DIR", &self.cfg)
            .env("PRIORNOESIS_DATA_DIR", &self.data)
            .env("PRIORNOESIS_CACHE_DIR", &self.cache)
            .env("PRIORNOESIS_CIRCUIT_BREAKER_TTL_SEC", "600")
            .stdin(Stdio::null());
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).output().unwrap()
    }

    fn online_ready(&self) {
        fs::write(self.cfg.join("policy.json"), json!({"version": 1, "default_unconfigured_repo": "online", "network_ceiling": "online", "allow_repo_exceptions": true}).to_string()).unwrap();
        let mut c = self.cmd(&["key", "set", "--stdin", "--provider", "openrouter"]).stdin(Stdio::piped()).spawn().unwrap();
        c.stdin.take().unwrap().write_all(b"sk-or-synthetic-loopback-key-000000\n").unwrap();
        assert!(c.wait().unwrap().success());
        fs::write(self.cfg.join("decide.json"), json!({"state": {"x": 1}, "questions": {"q": {"type": "noul", "instructions": "Check"}}}).to_string()).unwrap();
    }

    fn decide(&self, base: &str, extra: &[&str]) -> Output {
        let input = self.cfg.join("decide.json");
        let mut a: Vec<&str> = extra.to_vec();
        a.extend(["--base-url", base, "decide", "--input", input.to_str().unwrap(), "--repo", self.repo.to_str().unwrap()]);
        self.run(&a)
    }

    fn mode_json(&self) -> Value {
        serde_json::from_slice(&self.run(&["mode", "status", "--json"]).stdout).unwrap()
    }
}

/// Loopback mock provider: answers every request with `status` and counts accepted connections.
fn mock(status: u16) -> (String, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let n = Arc::new(AtomicUsize::new(0));
    let n2 = n.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            n2.fetch_add(1, Ordering::SeqCst);
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut len = 0usize;
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; len];
            let _ = r.read_exact(&mut body);
            let msg = br#"{"error":{"message":"synthetic failure"}}"#;
            let _ = write!(s, "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", msg.len());
            let _ = s.write_all(msg);
        }
    });
    (format!("http://127.0.0.1:{port}"), n)
}

#[test]
fn ur_mode_status_is_local_and_distinguishes_configured_and_effective() {
    let e = Env::new();
    let v = e.mode_json();
    assert_eq!(v["configured_mode"], "unset");
    assert_eq!(v["effective_mode"], "offline");
    assert_eq!(v["fallback_reason"], "machine_policy_missing");
    assert_eq!(v["provider_availability"], "unknown");
    e.online_ready();
    assert!(e.run(&["mode", "online"]).status.success());
    let v = e.mode_json();
    assert_eq!((v["configured_mode"].as_str(), v["effective_mode"].as_str(), v["credential_present"].as_bool()), (Some("online"), Some("online"), Some(true)));
    let v: Value = serde_json::from_slice(&e.run(&["--offline", "mode", "status", "--json"]).stdout).unwrap();
    assert_eq!((v["configured_mode"].as_str(), v["effective_mode"].as_str(), v["fallback_reason"].as_str()), (Some("online"), Some("offline"), Some("offline_flag")));
    assert!(e.run(&["mode", "offline"]).status.success());
    assert_eq!(e.mode_json()["configured_mode"], "offline");
    assert!(fs::read_to_string(e.cfg.join("policy.json")).unwrap().contains("\"network_ceiling\":\"online\""), "mode switching never edits policy");
}

#[test]
fn ur_offline_restrictions_block_with_zero_requests_and_failures_keep_preference() {
    let e = Env::new();
    e.online_ready();
    let (base, n) = mock(500);
    assert!(e.run(&["mode", "offline"]).status.success());
    assert_eq!(e.decide(&base, &[]).status.code(), Some(14));
    assert!(e.run(&["mode", "online"]).status.success());
    assert_eq!(e.decide(&base, &["--offline"]).status.code(), Some(14));
    let alt = e.root.join("alt_policy.json");
    fs::copy(e.cfg.join("policy.json"), &alt).unwrap();
    assert!(e.run(&["mode", "offline"]).status.success());
    let out = e.cmd(&["--base-url", &base, "decide", "--input", e.cfg.join("decide.json").to_str().unwrap(), "--repo", e.repo.to_str().unwrap()]).env("PRIORNOESIS_POLICY_FILE", &alt).output().unwrap();
    assert_eq!(out.status.code(), Some(14), "relocated policy file must not bypass configured offline");
    assert!(e.run(&["mode", "online"]).status.success());
    fs::write(e.cfg.join("policy.json"), json!({"version": 1, "default_unconfigured_repo": "online", "network_ceiling": "offline", "allow_repo_exceptions": true}).to_string()).unwrap();
    assert_eq!(e.decide(&base, &[]).status.code(), Some(14));
    assert_eq!(n.load(Ordering::SeqCst), 0, "no outbound request while any offline restriction applies");
    e.online_ready();
    assert_eq!(e.decide(&base, &[]).status.code(), Some(13), "provider 5xx after bounded retries");
    let used = n.load(Ordering::SeqCst);
    assert!((1..=4).contains(&used), "bounded retries, got {used}");
    assert_eq!(e.mode_json()["configured_mode"], "online", "a failure never changes the preference");
}

#[test]
fn ur_invalid_key_trips_breaker_without_further_requests() {
    let e = Env::new();
    e.online_ready();
    assert!(e.run(&["mode", "online"]).status.success());
    let (base, n) = mock(401);
    assert_eq!(e.decide(&base, &[]).status.code(), Some(10));
    let after_first = n.load(Ordering::SeqCst);
    assert_eq!(e.decide(&base, &[]).status.code(), Some(10));
    assert_eq!(n.load(Ordering::SeqCst), after_first, "open breaker sends no request");
    assert_eq!(e.mode_json()["configured_mode"], "online");
    let (base2, n2) = mock(429);
    let e2 = Env::new();
    e2.online_ready();
    let code = e2.decide(&base2, &[]).status.code();
    assert!(matches!(code, Some(11) | Some(10)), "rate limit or exhausted quota, got {code:?}");
    assert!(n2.load(Ordering::SeqCst) <= 4);
}

#[test]
fn ur_native_capabilities_and_semantic_boundary_in_offline_mode() {
    let e = Env::new();
    assert!(e.run(&["mode", "offline"]).status.success());
    let r = e.repo.to_str().unwrap();
    assert!(e.run(&["locate", "--repo", r, "--goal", "schedule jobs", "--no-cache-result"]).status.success());
    assert!(e.run(&["memory", "remember", "--repo", r, "--kind", "HIDDEN_INVARIANT", "--statement", "apply_retry_budget keeps the final retry slot reserved.", "--file", "b.py", "--symbol", "apply_retry_budget", "--compact"]).status.success());
    let mut p = e.cmd(&["prepare", "--repo", r]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    p.stdin.take().unwrap().write_all(b"Why does `schedule_jobs` lose one job per batch?").unwrap();
    let o = p.wait_with_output().unwrap();
    let t = String::from_utf8_lossy(&o.stdout);
    assert!(o.status.success() && t.contains("via=relation(calls of schedule_jobs)"), "{t}");
    let input = e.cfg.join("decide.json");
    fs::write(&input, json!({"state": {"x": 1}, "questions": {"q": {"type": "noul", "instructions": "Check"}}}).to_string()).unwrap();
    let d = e.run(&["decide", "--input", input.to_str().unwrap(), "--repo", r]);
    assert_ne!(d.status.code(), Some(0), "explicit remote judgment never succeeds offline");
    assert!(!String::from_utf8_lossy(&d.stdout).contains("\"answers\""));
}

#[test]
fn ur_install_records_native_offline_default_and_preserves_existing_mode() {
    let e = Env::new();
    let b = e.bin.to_str().unwrap();
    assert!(e.run(&["install", "--global", "--bin-dir", b, "--dry-run", "--json"]).status.success());
    assert!(!e.cfg.join("runtime_mode.json").exists(), "dry-run performs no mode write");
    let v: Value = serde_json::from_slice(&e.run(&["install", "--global", "--bin-dir", b, "--json"]).stdout).unwrap();
    assert_eq!(v["runtime_mode"]["reason"], "fresh_installation_default");
    assert_eq!(e.mode_json()["configured_mode"], "offline");
    e.online_ready();
    assert!(e.run(&["mode", "online"]).status.success());
    let v: Value = serde_json::from_slice(&e.run(&["install", "--global", "--bin-dir", b, "--json"]).stdout).unwrap();
    assert_eq!(v["runtime_mode"]["action"], "preserved");
    assert_eq!(e.mode_json()["configured_mode"], "online");
    assert!(e.cfg.join("api_key").exists() || fs::read_dir(&e.cfg).unwrap().count() > 2);
}

#[test]
fn ur_remove_bin_requires_ownership_identity_and_no_dependent_scope() {
    let e = Env::new();
    let b = e.bin.to_str().unwrap();
    let proj = e.root.join("proj");
    fs::create_dir_all(&proj).unwrap();
    assert!(e.run(&["install", "--global", "--bin-dir", b, "--json"]).status.success());
    assert!(e.run(&["install", "--project", proj.to_str().unwrap(), "--bin-dir", b, "--json"]).status.success());
    let v: Value = serde_json::from_slice(&e.run(&["uninstall", "--global", "--remove-bin", "--dry-run", "--json"]).stdout).unwrap();
    assert_eq!(v["binary_removal"]["status"], "withheld");
    assert!(v["binary_removal"]["reasons"].to_string().contains("required_by_other_scope"));
    assert_eq!(e.run(&["uninstall", "--project", proj.to_str().unwrap(), "--remove-bin", "--json"]).status.code(), Some(12));
    assert!(e.run(&["uninstall", "--project", proj.to_str().unwrap(), "--json"]).status.success());
    let bin = e.bin.join("priornoesis");
    let mut bytes = fs::read(&bin).unwrap();
    bytes.push(0);
    fs::write(&bin, &bytes).unwrap();
    let v: Value = serde_json::from_slice(&e.run(&["uninstall", "--global", "--remove-bin", "--dry-run", "--json"]).stdout).unwrap();
    assert!(v["binary_removal"]["reasons"].to_string().contains("binary_modified_or_replaced"), "{v}");
    bytes.pop();
    fs::write(&bin, &bytes).unwrap();
    let state_before = fs::read_dir(&e.data).unwrap().count();
    let v: Value = serde_json::from_slice(&e.run(&["uninstall", "--global", "--remove-bin", "--json"]).stdout).unwrap();
    assert_eq!(v["binary_removal"]["status"], "removed", "{v}");
    assert!(!bin.exists());
    assert!(fs::read_dir(&e.data).unwrap().count() >= state_before.min(1), "data directory kept");
    assert!(e.cfg.join("runtime_mode.json").exists(), "settings kept");
}

fn release(tag: &str, draft: bool) -> Value {
    let v = tag.trim_start_matches('v');
    json!({"tag_name": tag, "draft": draft, "prerelease": true, "assets": [{"name": format!("priornoesis-{v}-macos-arm64.tar.gz")}, {"name": "SHA256SUMS.txt"}]})
}

fn check(e: &Env, meta: &Value) -> (Option<i32>, Value) {
    let f = e.root.join("releases.json");
    fs::write(&f, meta.to_string()).unwrap();
    let o = e.cmd(&["update", "--check", "--json"]).env("PRIORNOESIS_UPDATE_METADATA_URL", format!("file://{}", f.display())).output().unwrap();
    (o.status.code(), serde_json::from_slice(&o.stdout).unwrap_or(json!({"stderr": String::from_utf8_lossy(&o.stderr)})))
}

#[test]
fn ur_update_check_resolves_prerelease_channel_without_writes() {
    let e = Env::new();
    let snapshot = |p: &Path| -> Vec<String> { fs::read_dir(p).map(|d| d.flatten().map(|x| x.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default() };
    let before = (snapshot(&e.cfg), snapshot(&e.data), snapshot(&e.bin));
    let (c, v) = check(&e, &json!([release("v2.0.0-alpha.1", false), release("v2.0.0-alpha.4", false), release("v2.0.0-alpha.5", true), release("v2.0-memory-accepted", false), release("v2.0.0-alpha.02", false)]));
    assert_eq!((c, v["availability"].as_str(), v["available_version"].as_str()), (Some(0), Some("update_available"), Some("2.0.0-alpha.4")));
    for meta in [json!([release("v2.0.0-alpha.3.1", false)]), json!([release("v2.0.0-alpha.3", false)]), json!([release("v2.0.0-alpha.1", false)]), json!([])] {
        let (c, v) = check(&e, &meta);
        assert_eq!((c, v["availability"].as_str()), (Some(0), Some("up_to_date")));
    }
    let (c, v) = check(&e, &json!({"message": "API rate limit"}));
    assert_eq!((c, v["error_code"].as_str()), (Some(13), Some("TRANSIENT_ERROR")));
    assert_eq!(before, (snapshot(&e.cfg), snapshot(&e.data), snapshot(&e.bin)), "check writes nothing");
    let o = e.run(&["--offline", "update", "--check", "--json"]);
    assert_eq!(o.status.code(), Some(14));
    let o = e.cmd(&["update", "--check", "--json"]).env("PRIORNOESIS_TEST_PLATFORM", "linux-x86_64").env("PRIORNOESIS_UPDATE_METADATA_URL", "file:///nonexistent/never-read.json").output().unwrap();
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!((o.status.code(), v["error_code"].as_str()), (Some(12), Some("UNSUPPORTED_PLATFORM")));
    let o = e.run(&["update", "--version", "2.0.0-alpha.1", "--json"]);
    assert_eq!(serde_json::from_slice::<Value>(&o.stdout).unwrap()["error_code"], "DOWNGRADE_REFUSED");
}

#[test]
fn ur_update_rejects_checksum_mismatch_without_changes() {
    let e = Env::new();
    let b = e.bin.to_str().unwrap();
    assert!(e.run(&["install", "--global", "--bin-dir", b, "--json"]).status.success());
    let installed = fs::read(e.bin.join("priornoesis")).unwrap();
    let rel = e.root.join("rel/v2.0.0-alpha.4");
    fs::create_dir_all(&rel).unwrap();
    fs::write(rel.join("priornoesis-2.0.0-alpha.4-macos-arm64.tar.gz"), b"not the published archive").unwrap();
    fs::write(rel.join("SHA256SUMS.txt"), format!("{}  priornoesis-2.0.0-alpha.4-macos-arm64.tar.gz\n", "0".repeat(64))).unwrap();
    let meta = e.root.join("releases.json");
    fs::write(&meta, json!([release("v2.0.0-alpha.4", false)]).to_string()).unwrap();
    let o = e.cmd(&["update", "--yes", "--json"]).env("PRIORNOESIS_UPDATE_METADATA_URL", format!("file://{}", meta.display())).env("PRIORNOESIS_RELEASE_BASE_URL", format!("file://{}", e.root.join("rel").display())).env("PRIORNOESIS_BIN_DIR", &e.bin).output().unwrap();
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!((o.status.code(), v["error_code"].as_str(), v["installation_changed"].as_bool()), (Some(12), Some("CHECKSUM_MISMATCH"), Some(false)));
    assert_eq!(fs::read(e.bin.join("priornoesis")).unwrap(), installed);
    assert!(!String::from_utf8_lossy(&o.stderr).contains("new version"), "no notice on JSON paths");
}

/// R1: with notices enabled and a due cache, an interactive non-JSON install/uninstall dry-run
/// performs no release lookup (the cache is untouched) and writes no persistent state.
#[test]
fn ur_c1_dry_run_never_looks_up_releases_or_writes() {
    let e = Env::new();
    let b = e.bin.to_str().unwrap();
    assert!(e.run(&["install", "--global", "--bin-dir", b, "--json"]).status.success());
    assert!(e.run(&["mode", "online"]).status.success());
    assert!(e.run(&["update", "--notify", "on"]).status.success());
    let cache = e.cfg.join("update_check.json");
    fs::write(&cache, json!({"version": 1, "enabled": true, "last_checked": 0}).to_string()).unwrap();
    let meta = e.root.join("releases.json");
    fs::write(&meta, json!([release("v2.0.0-alpha.9", false)]).to_string()).unwrap();
    let snap = |d: &Path| -> Vec<(String, Vec<u8>)> {
        let mut v: Vec<(String, Vec<u8>)> = walk(d).into_iter().map(|p| (p.display().to_string(), fs::read(&p).unwrap_or_default())).collect();
        v.sort();
        v
    };
    let before = (snap(&e.cfg), snap(&e.data), snap(&e.home), snap(&e.bin));
    for args in [vec!["install", "--global", "--bin-dir", b, "--dry-run"], vec!["uninstall", "--global", "--dry-run"], vec!["update", "--check"]] {
        let mut full = vec!["-q", "/dev/null", env!("CARGO_BIN_EXE_priornoesis")];
        full.extend(args.iter().copied());
        let out = Command::new("script").args(&full).envs(e.cmd(&[]).get_envs().filter_map(|(k, v)| v.map(|v| (k.to_owned(), v.to_owned())))).env("PRIORNOESIS_UPDATE_METADATA_URL", format!("file://{}", meta.display())).stdin(Stdio::null()).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        if args[0] != "update" {
            assert!(!text.contains("A new version"), "no notice on dry-run: {text}");
        }
    }
    assert_eq!(before, (snap(&e.cfg), snap(&e.data), snap(&e.home), snap(&e.bin)), "dry-run and explicit check write nothing (notice cache untouched => no lookup)");
    // Positive control: the same interactive path without --dry-run does look up and notify.
    let full = ["-q", "/dev/null", env!("CARGO_BIN_EXE_priornoesis"), "install", "--global", "--bin-dir", b];
    let out = Command::new("script").args(full).envs(e.cmd(&[]).get_envs().filter_map(|(k, v)| v.map(|v| (k.to_owned(), v.to_owned())))).env("PRIORNOESIS_UPDATE_METADATA_URL", format!("file://{}", meta.display())).stdin(Stdio::null()).output().unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("2.0.0-alpha.3.1 -> 2.0.0-alpha.9"), "positive control: {}", String::from_utf8_lossy(&out.stdout));
    let c: Value = serde_json::from_slice(&fs::read(&cache).unwrap()).unwrap();
    assert!(c["last_checked"].as_f64().unwrap_or(0.0) > 0.0);
}

fn walk(d: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(d) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(walk(&p));
            } else {
                out.push(p);
            }
        }
    }
    out
}

/// R3: bare-command references in preserved assets and unreadable custody withhold removal.
#[test]
fn ur_c3_remove_bin_withholds_on_bare_reference_and_unreadable_custody() {
    let e = Env::new();
    let b = e.bin.to_str().unwrap();
    assert!(e.run(&["install", "--global", "--bin-dir", b, "--json"]).status.success());
    let bin_path = e.bin.join("priornoesis");
    let claude = e.home.join(".claude/CLAUDE.md");
    let t = fs::read_to_string(&claude).unwrap().replace(bin_path.to_str().unwrap(), "priornoesis");
    fs::write(&claude, t.replace("One call, no retry", "One call (user edit), no retry")).unwrap();
    let v: Value = serde_json::from_slice(&e.run(&["uninstall", "--global", "--remove-bin", "--dry-run", "--json"]).stdout).unwrap();
    let r = v["binary_removal"]["reasons"].to_string();
    assert!(v["binary_removal"]["status"] == "withheld" && r.contains("referenced_by_preserved_asset") && r.contains("CLAUDE.md"), "{v}");
    let e2 = Env::new();
    let b2 = e2.bin.to_str().unwrap();
    assert!(e2.run(&["install", "--global", "--bin-dir", b2, "--json"]).status.success());
    fs::write(e2.data.join("install_manifests/project_0000000000000000.json"), b"{not json").unwrap();
    let v: Value = serde_json::from_slice(&e2.run(&["uninstall", "--global", "--remove-bin", "--dry-run", "--json"]).stdout).unwrap();
    assert!(v["binary_removal"]["reasons"].to_string().contains("unreadable_install_manifest"), "{v}");
    assert!(e2.bin.join("priornoesis").exists());
}

/// R5: an explicitly requested version that is not published is reported as unavailable.
#[test]
fn ur_c5_requested_unpublished_version_is_unavailable() {
    let e = Env::new();
    let meta = e.root.join("releases.json");
    fs::write(&meta, json!([release("v2.0.0-alpha.3", false)]).to_string()).unwrap();
    let o = e.cmd(&["update", "--check", "--version", "2.0.0-alpha.7", "--json"]).env("PRIORNOESIS_UPDATE_METADATA_URL", format!("file://{}", meta.display())).output().unwrap();
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!((o.status.code(), v["error_code"].as_str(), v["availability"].as_str()), (Some(12), Some("VERSION_UNAVAILABLE"), Some("unavailable")));
}

fn breaker_rows(e: &Env) -> rusqlite::Connection {
    rusqlite::Connection::open(e.cache.join("cache.sqlite")).unwrap()
}

fn trip(e: &Env, provider: &str, base: &str, tripped_at: f64) {
    let sig = format!("{}|{provider}|{base}", priornoesis_core::secrets::key_stat_signature(&e.cfg.join("api_key")));
    breaker_rows(e)
        .execute("INSERT OR REPLACE INTO jev_circuit_breaker (breaker_key, tripped_at, http_status, message) VALUES (?1, ?2, 401, 'synthetic')", rusqlite::params![sig, tripped_at])
        .unwrap();
}

fn clear_all(e: &Env) {
    breaker_rows(e).execute("DELETE FROM jev_circuit_breaker", []).unwrap();
}

fn status_with(e: &Env, pre: &[&str], envs: &[(&str, &str)]) -> Value {
    let mut a = pre.to_vec();
    a.extend(["mode", "status", "--json"]);
    let mut c = e.cmd(&a);
    for (k, v) in envs {
        c.env(k, v);
    }
    serde_json::from_slice(&c.output().unwrap().stdout).unwrap()
}

fn now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64()
}

/// P1: `mode status` reports the circuit breaker for exactly the identity the judgment client uses
/// (resolved key file, provider, provider base URL incl. CLI and env overrides), locally.
#[test]
fn ur_p1_mode_status_breaker_identity_matches_client() {
    for (provider, default_base) in [("typesafe", "https://api.typesafe.ai"), ("openrouter", "https://openrouter.ai")] {
        let e = Env::new();
        e.online_ready();
        let mut c = e.cmd(&["key", "set", "--stdin", "--provider", provider]).stdin(Stdio::piped()).spawn().unwrap();
        c.stdin.take().unwrap().write_all(b"synthetic-rotation-test-key-0001\n").unwrap();
        assert!(c.wait().unwrap().success());
        assert!(e.run(&["mode", "online"]).status.success());
        // End-to-end: a real (mock) 401 trips the client breaker; status agrees and sends nothing.
        let (mock_base, n) = mock(401);
        assert_eq!(e.decide(&mock_base, &[]).status.code(), Some(10));
        let sent = n.load(Ordering::SeqCst);
        let v = status_with(&e, &["--base-url", &mock_base], &[]);
        assert_eq!((v["circuit_breaker"].as_str(), v["effective_mode"].as_str(), v["fallback_reason"].as_str(), v["configured_mode"].as_str()),
            (Some("open"), Some("offline"), Some("circuit_breaker_open"), Some("online")), "{provider} cli override: {v}");
        assert_eq!(n.load(Ordering::SeqCst), sent, "mode status sends no provider request");
        for (k, label) in [("PRIORNOESIS_BASE_URL", "modern env"), ("JEV_BASE_URL", "legacy env")] {
            assert_eq!(status_with(&e, &[], &[(k, &mock_base)])["circuit_breaker"], "open", "{provider} {label}");
        }
        assert_eq!(status_with(&e, &[], &[])["circuit_breaker"], "closed", "{provider}: default endpoint isolated from the mock endpoint");
        // Default provider base URL (not the full decision endpoint).
        clear_all(&e);
        trip(&e, provider, &format!("{default_base}/v1/systemone"), now());
        trip(&e, provider, &format!("{default_base}/api/alpha/decisions"), now());
        assert_eq!(status_with(&e, &[], &[])["circuit_breaker"], "closed", "{provider}: a full endpoint is not the breaker identity");
        trip(&e, provider, default_base, now());
        let v = status_with(&e, &[], &[]);
        assert_eq!((v["circuit_breaker"].as_str(), v["fallback_reason"].as_str()), (Some("open"), Some("circuit_breaker_open")), "{provider} default: {v}");
        // Provider isolation.
        clear_all(&e);
        let other = if provider == "typesafe" { ("openrouter", "https://openrouter.ai") } else { ("typesafe", "https://api.typesafe.ai") };
        trip(&e, other.0, other.1, now());
        assert_eq!(status_with(&e, &[], &[])["circuit_breaker"], "closed", "{provider}: other provider's breaker does not apply");
        // Expired and cleared.
        trip(&e, provider, default_base, now() - 10_000.0);
        assert_eq!(status_with(&e, &[], &[])["circuit_breaker"], "closed", "{provider}: expired");
        trip(&e, provider, default_base, now());
        clear_all(&e);
        assert_eq!(status_with(&e, &[], &[])["circuit_breaker"], "closed", "{provider}: cleared");
        // Key rotation changes the key signature and therefore the breaker identity.
        trip(&e, provider, default_base, now());
        assert_eq!(status_with(&e, &[], &[])["circuit_breaker"], "open");
        std::thread::sleep(std::time::Duration::from_millis(20));
        let mut c = e.cmd(&["key", "set", "--stdin", "--provider", provider]).stdin(Stdio::piped()).spawn().unwrap();
        c.stdin.take().unwrap().write_all(b"synthetic-rotation-test-key-0002-longer\n").unwrap();
        assert!(c.wait().unwrap().success());
        let v = status_with(&e, &[], &[]);
        assert_eq!((v["circuit_breaker"].as_str(), v["configured_mode"].as_str()), (Some("closed"), Some("online")), "{provider}: rotated key");
    }
}

/// P3: `mode status`, actual outbound evaluation and the automatic notice agree on runtime
/// restrictions in the resolved config dir and beside a relocated policy file (modern and legacy
/// env aliases). Effective online <=> the provider is actually contacted; effective offline <=>
/// refusal with zero requests. Mode files are never rewritten by evaluation.
#[test]
fn ur_p3_runtime_restriction_is_consistent_across_status_outbound_and_notice() {
    type Case = (&'static str, Option<&'static str>, Option<&'static str>, Option<&'static str>, &'static str, Option<&'static str>);
    let cases: &[Case] = &[
        // name, primary mode, adjacent mode, policy env var, expected effective, expected reason
        ("ordinary_online", Some("online"), None, None, "online", None),
        ("ordinary_offline", Some("offline"), None, None, "offline", Some("configured_offline")),
        ("primary_online_adjacent_offline_modern", Some("online"), Some("offline"), Some("PRIORNOESIS_POLICY_FILE"), "offline", Some("policy_adjacent_runtime_offline")),
        ("primary_online_adjacent_offline_legacy", Some("online"), Some("offline"), Some("JEV_POLICY_FILE"), "offline", Some("policy_adjacent_runtime_offline")),
        ("primary_offline_adjacent_online", Some("offline"), Some("online"), Some("PRIORNOESIS_POLICY_FILE"), "offline", Some("configured_offline")),
        ("adjacent_malformed", Some("online"), Some("{bad"), Some("PRIORNOESIS_POLICY_FILE"), "offline", Some("invalid_runtime_mode_file")),
        ("primary_malformed", Some("{bad"), Some("online"), Some("JEV_POLICY_FILE"), "offline", Some("invalid_runtime_mode_file")),
        ("both_missing_relocated", None, None, Some("PRIORNOESIS_POLICY_FILE"), "online", None),
        ("equal_online_relocated", Some("online"), Some("online"), Some("JEV_POLICY_FILE"), "online", None),
    ];
    let write_mode = |dir: &Path, m: &str| {
        let body = if m.starts_with('{') { m.to_string() } else { json!({"version": 1, "mode": m}).to_string() };
        fs::write(dir.join("runtime_mode.json"), body).unwrap();
    };
    for (name, primary, adjacent, var, want_eff, want_reason) in cases {
        let e = Env::new();
        e.online_ready();
        let alt = e.root.join("relocated");
        fs::create_dir_all(&alt).unwrap();
        fs::copy(e.cfg.join("policy.json"), alt.join("policy.json")).unwrap();
        if let Some(m) = primary {
            write_mode(&e.cfg, m);
        }
        if let Some(m) = adjacent {
            write_mode(&alt, m);
        }
        let envs: Vec<(String, String)> = var.map(|v| vec![(v.to_string(), alt.join("policy.json").display().to_string())]).unwrap_or_default();
        let snap = || (fs::read(e.cfg.join("runtime_mode.json")).ok(), fs::read(alt.join("runtime_mode.json")).ok(), fs::read(e.cfg.join("policy.json")).unwrap(), fs::read(alt.join("policy.json")).unwrap());
        let before = snap();
        let (base, n) = mock(500);
        let mut c = e.cmd(&["--base-url", &base, "mode", "status", "--json"]);
        for (k, v) in &envs {
            c.env(k, v);
        }
        let v: Value = serde_json::from_slice(&c.output().unwrap().stdout).unwrap();
        assert_eq!((v["effective_mode"].as_str(), v["fallback_reason"].as_str()), (Some(*want_eff), *want_reason), "{name}: {v}");
        let want_conf = match primary { None => "unset", Some(m) if m.starts_with('{') => "invalid", Some(m) => m };
        assert_eq!(v["configured_mode"], *want_conf, "{name}: configured is the primary preference only");
        assert_eq!(n.load(Ordering::SeqCst), 0, "{name}: status is local");
        let input = e.cfg.join("decide.json");
        let mut c = e.cmd(&["--base-url", &base, "decide", "--input", input.to_str().unwrap(), "--repo", e.repo.to_str().unwrap()]);
        for (k, v) in &envs {
            c.env(k, v);
        }
        let code = c.output().unwrap().status.code();
        let reqs = n.load(Ordering::SeqCst);
        if *want_eff == "online" {
            assert!(reqs > 0 && code == Some(13), "{name}: effective online must actually reach the provider (code {code:?}, reqs {reqs})");
        } else {
            assert_eq!((code, reqs), (Some(14), 0), "{name}: effective offline must refuse with zero requests");
        }
        assert_eq!(before, snap(), "{name}: evaluation never rewrites mode or policy files");
    }
}

/// P3: the automatic notice honors a policy-adjacent offline restriction (no lookup, no cache write).
#[test]
fn ur_p3_notice_suppressed_by_policy_adjacent_offline() {
    let e = Env::new();
    let b = e.bin.to_str().unwrap();
    assert!(e.run(&["install", "--global", "--bin-dir", b, "--json"]).status.success());
    assert!(e.run(&["mode", "online"]).status.success());
    assert!(e.run(&["update", "--notify", "on"]).status.success());
    let cache = e.cfg.join("update_check.json");
    fs::write(&cache, json!({"version": 1, "enabled": true, "last_checked": 0}).to_string()).unwrap();
    let meta = e.root.join("releases.json");
    fs::write(&meta, json!([release("v2.0.0-alpha.9", false)]).to_string()).unwrap();
    let alt = e.root.join("relocated");
    fs::create_dir_all(&alt).unwrap();
    fs::write(alt.join("policy.json"), json!({"version": 1, "default_unconfigured_repo": "offline", "network_ceiling": "online", "allow_repo_exceptions": false}).to_string()).unwrap();
    fs::write(alt.join("runtime_mode.json"), json!({"version": 1, "mode": "offline"}).to_string()).unwrap();
    let run_tty = |policy_var: &str| {
        let full = ["-q", "/dev/null", env!("CARGO_BIN_EXE_priornoesis"), "install", "--global", "--bin-dir", b];
        let out = Command::new("script").args(full).envs(e.cmd(&[]).get_envs().filter_map(|(k, v)| v.map(|v| (k.to_owned(), v.to_owned()))))
            .env("PRIORNOESIS_UPDATE_METADATA_URL", format!("file://{}", meta.display())).env(policy_var, alt.join("policy.json")).stdin(Stdio::null()).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    for var in ["PRIORNOESIS_POLICY_FILE", "JEV_POLICY_FILE"] {
        let before = fs::read(&cache).unwrap();
        let t = run_tty(var);
        assert!(!t.contains("A new version"), "{var}: {t}");
        assert_eq!(fs::read(&cache).unwrap(), before, "{var}: no lookup and no cache write");
    }
    fs::write(alt.join("runtime_mode.json"), json!({"version": 1, "mode": "online"}).to_string()).unwrap();
    let t = run_tty("PRIORNOESIS_POLICY_FILE");
    assert!(t.contains("2.0.0-alpha.3.1 -> 2.0.0-alpha.9"), "positive control: {t}");
}

fn breaker_count(e: &Env) -> i64 {
    rusqlite::Connection::open(e.cache.join("cache.sqlite"))
        .ok()
        .and_then(|c| c.query_row("SELECT COUNT(*) FROM jev_circuit_breaker", [], |r| r.get(0)).ok())
        .unwrap_or(-1)
}

/// P4: explicit provider verification is refused locally (POLICY_BLOCKED, exit 14) under every
/// applicable machine-level restriction, before credentials or transport are touched, for both
/// providers and all endpoint overrides; the permitted case reaches the local provider.
#[test]
fn ur_p4_verify_honors_machine_outbound_authority_before_transport() {
    type Setup = fn(&Env, &Path);
    let restricted: &[(&str, Setup, Option<&str>, &[&str])] = &[
        ("primary_offline", |e, _| fs::write(e.cfg.join("runtime_mode.json"), r#"{"version":1,"mode":"offline"}"#).unwrap(), None, &[]),
        ("adjacent_offline_modern", |_, alt| fs::write(alt.join("runtime_mode.json"), r#"{"version":1,"mode":"offline"}"#).unwrap(), Some("PRIORNOESIS_POLICY_FILE"), &[]),
        ("adjacent_offline_legacy", |_, alt| fs::write(alt.join("runtime_mode.json"), r#"{"version":1,"mode":"offline"}"#).unwrap(), Some("JEV_POLICY_FILE"), &[]),
        ("primary_offline_adjacent_online", |e, alt| {
            fs::write(e.cfg.join("runtime_mode.json"), r#"{"version":1,"mode":"offline"}"#).unwrap();
            fs::write(alt.join("runtime_mode.json"), r#"{"version":1,"mode":"online"}"#).unwrap();
        }, Some("PRIORNOESIS_POLICY_FILE"), &[]),
        ("primary_malformed", |e, _| fs::write(e.cfg.join("runtime_mode.json"), "{bad").unwrap(), None, &[]),
        ("adjacent_malformed", |_, alt| fs::write(alt.join("runtime_mode.json"), "{bad").unwrap(), Some("JEV_POLICY_FILE"), &[]),
        ("machine_policy_missing", |e, _| fs::remove_file(e.cfg.join("policy.json")).unwrap(), None, &[]),
        ("machine_policy_invalid", |e, _| fs::write(e.cfg.join("policy.json"), "{not json").unwrap(), None, &[]),
        ("ceiling_offline", |e, _| fs::write(e.cfg.join("policy.json"), json!({"version": 1, "default_unconfigured_repo": "online", "network_ceiling": "offline", "allow_repo_exceptions": true}).to_string()).unwrap(), None, &[]),
        ("explicit_offline_flag", |_, _| {}, None, &["--offline"]),
        ("missing_key_while_blocked", |e, _| {
            fs::write(e.cfg.join("runtime_mode.json"), r#"{"version":1,"mode":"offline"}"#).unwrap();
            fs::remove_file(e.cfg.join("api_key")).unwrap();
        }, None, &[]),
    ];
    for provider in ["typesafe", "openrouter"] {
        for (override_kind, idx) in [("cli", 0), ("modern_env", 1), ("legacy_env", 2)] {
            let run = |e: &Env, base: &str, var: Option<&str>, alt: &Path, extra: &[&str]| -> Output {
                let mut a: Vec<String> = extra.iter().map(|s| s.to_string()).collect();
                if idx == 0 {
                    a.extend(["--base-url".to_string(), base.to_string()]);
                }
                a.push("verify".to_string());
                let refs: Vec<&str> = a.iter().map(String::as_str).collect();
                let mut c = e.cmd(&refs);
                if idx == 1 {
                    c.env("PRIORNOESIS_BASE_URL", base);
                }
                if idx == 2 {
                    c.env("JEV_BASE_URL", base);
                }
                if let Some(v) = var {
                    c.env(v, alt.join("policy.json"));
                }
                c.output().unwrap()
            };
            let fresh = || {
                let e = Env::new();
                e.online_ready();
                let mut c = e.cmd(&["key", "set", "--stdin", "--provider", provider]).stdin(Stdio::piped()).spawn().unwrap();
                c.stdin.take().unwrap().write_all(b"sk-synthetic-verify-key-P4-000000\n").unwrap();
                assert!(c.wait().unwrap().success());
                assert!(e.run(&["mode", "online"]).status.success());
                let alt = e.root.join("relocated");
                fs::create_dir_all(&alt).unwrap();
                fs::copy(e.cfg.join("policy.json"), alt.join("policy.json")).unwrap();
                (e, alt)
            };
            // Positive control: permitted verification reaches the local provider.
            let (e, alt) = fresh();
            let (base, n) = mock(200);
            let o = run(&e, &base, None, &alt, &[]);
            assert!(o.status.success() && n.load(Ordering::SeqCst) >= 1, "{provider}/{override_kind} positive control: {:?} {}", o.status.code(), String::from_utf8_lossy(&o.stderr));
            for (name, setup, var, extra) in restricted {
                let (e, alt) = fresh();
                setup(&e, &alt);
                let breakers = breaker_count(&e);
                let (base, n) = mock(200);
                let o = run(&e, &base, *var, &alt, extra);
                let err: Value = serde_json::from_slice(&o.stderr).unwrap_or(json!({}));
                let all = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
                assert_eq!((o.status.code(), err["error_code"].as_str(), n.load(Ordering::SeqCst)), (Some(14), Some("POLICY_BLOCKED"), 0),
                    "{provider}/{override_kind}/{name}: {all}");
                assert!(o.stdout.is_empty(), "{provider}/{override_kind}/{name}: no verification result");
                assert!(!all.contains("sk-synthetic-verify-key"), "{provider}/{override_kind}/{name}: no credential disclosure");
                assert_eq!(breaker_count(&e), breakers, "{provider}/{override_kind}/{name}: breaker state untouched");
            }
        }
    }
}

/// P4 preservation: decide and batch report policy refusal (exit 14) with zero requests even when
/// the credential is missing, and a repository-level restriction still blocks decide.
#[test]
fn ur_p4_decide_and_batch_refusal_ordering_and_repository_policy() {
    let e = Env::new();
    e.online_ready();
    fs::write(e.cfg.join("runtime_mode.json"), r#"{"version":1,"mode":"offline"}"#).unwrap();
    fs::remove_file(e.cfg.join("api_key")).unwrap();
    let (base, n) = mock(200);
    assert_eq!(e.decide(&base, &[]).status.code(), Some(14), "decide: policy refusal is not masked by a missing key");
    let rows = e.root.join("rows.jsonl");
    fs::write(&rows, format!("{}\n", json!({"id": "r1", "state": {"x": 1}, "questions": {"q": {"type": "noul", "instructions": "Check"}}}))).unwrap();
    let o = e.run(&["--base-url", &base, "batch", "--input", rows.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(14), "batch: {}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(n.load(Ordering::SeqCst), 0);
    let e2 = Env::new();
    e2.online_ready();
    assert!(e2.run(&["mode", "online"]).status.success());
    fs::write(e2.repo.join(".jevpolicy.json"), json!({"version": 1, "network": "offline"}).to_string()).unwrap();
    let (base2, n2) = mock(200);
    assert_eq!(e2.decide(&base2, &[]).status.code(), Some(14), "repository policy offline blocks decide");
    assert_eq!(n2.load(Ordering::SeqCst), 0);
}

/// Loopback mock answering every request with `status` and a fixed JSON body; counts connections.
fn mock_json(status: u16, body: Value) -> (String, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let n = Arc::new(AtomicUsize::new(0));
    let n2 = n.clone();
    let bytes = serde_json::to_vec(&body).unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            n2.fetch_add(1, Ordering::SeqCst);
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut len = 0usize;
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut b = vec![0u8; len];
            let _ = r.read_exact(&mut b);
            let _ = write!(s, "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", bytes.len());
            let _ = s.write_all(&bytes);
        }
    });
    (format!("http://127.0.0.1:{port}"), n)
}

/// P5: for repository-derived judgment, repository policy and data-class restrictions take
/// precedence over credential availability in `decide` and `batch` (POLICY_BLOCKED, exit 14, zero
/// requests); authorized requests still reach the provider or report their genuine KEY_MISSING.
#[test]
fn ur_p5_repository_policy_precedes_credentials_for_decide_and_batch() {
    let answer = json!({"answers": {"q": {"type": "noul", "noul": 0.9}}});
    // scope: explicit --repo, or resolved from the working directory
    for scope in ["explicit", "resolved"] {
        for (name, repo_net, deny_class, key_present, policy_var, want, want_reqs) in [
            ("A_permitted", "online", None, true, None, Some(0), true),
            ("B_no_key", "online", None, false, None, Some(2), false),
            ("C_repo_offline", "offline", None, true, None, Some(14), false),
            ("D_repo_offline_no_key", "offline", None, false, None, Some(14), false),
            ("D_repo_offline_no_key_relocated_policy", "offline", None, false, Some("PRIORNOESIS_POLICY_FILE"), Some(14), false),
            ("D_repo_offline_no_key_legacy_policy", "offline", None, false, Some("JEV_POLICY_FILE"), Some(14), false),
            ("F_data_class_denied_no_key", "restricted", Some("secrets"), false, None, Some(14), false),
        ] {
            let e = Env::new();
            e.online_ready();
            assert!(e.run(&["mode", "online"]).status.success());
            let mut rp = json!({"version": 1, "network": repo_net});
            if let Some(dc) = deny_class {
                rp["deny"] = json!([dc]);
            }
            fs::write(e.repo.join(".jevpolicy.json"), rp.to_string()).unwrap();
            let alt = e.root.join("relocated");
            fs::create_dir_all(&alt).unwrap();
            fs::copy(e.cfg.join("policy.json"), alt.join("policy.json")).unwrap();
            if policy_var.is_some() {
                fs::remove_file(e.cfg.join("policy.json")).unwrap();
            }
            if !key_present {
                fs::remove_file(e.cfg.join("api_key")).unwrap();
            }
            let input = e.cfg.join("decide.json");
            let rows = e.root.join("rows.jsonl");
            fs::write(&rows, format!("{}\n", json!({"id": "r1", "state": {"x": 1}, "questions": {"q": {"type": "noul", "instructions": "Check"}}}))).unwrap();
            for cmd in ["decide", "batch"] {
                let (base, n) = mock_json(200, answer.clone());
                let mut a: Vec<String> = vec!["--base-url".into(), base.clone(), cmd.into(), "--input".into()];
                a.push(if cmd == "decide" { input.display().to_string() } else { rows.display().to_string() });
                if scope == "explicit" {
                    a.extend(["--repo".into(), e.repo.display().to_string()]);
                }
                if let Some(dc) = deny_class {
                    a.extend(["--data-class".into(), dc.into()]);
                }
                let refs: Vec<&str> = a.iter().map(String::as_str).collect();
                let mut c = e.cmd(&refs);
                c.current_dir(&e.repo);
                if let Some(v) = policy_var {
                    c.env(v, alt.join("policy.json"));
                }
                let o = c.output().unwrap();
                let reqs = n.load(Ordering::SeqCst);
                let all = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
                assert_eq!(o.status.code(), want, "{scope}/{name}/{cmd}: {all}");
                assert_eq!(reqs > 0, want_reqs, "{scope}/{name}/{cmd}: requests {reqs}");
                if want == Some(14) {
                    assert!(all.contains("POLICY_BLOCKED") && !all.contains("KEY_MISSING"), "{scope}/{name}/{cmd}: {all}");
                    assert!(!all.contains("\"answers\""), "{scope}/{name}/{cmd}: no semantic result");
                }
                if want == Some(2) {
                    assert!(all.contains("KEY_MISSING"), "{scope}/{name}/{cmd}: genuine credential error: {all}");
                }
            }
        }
    }
}

/// P5 batch preservation: rows are evaluated independently, in order, with per-row errors.
#[test]
fn ur_p5_batch_multi_row_preserves_per_row_execution() {
    let e = Env::new();
    e.online_ready();
    assert!(e.run(&["mode", "online"]).status.success());
    let (base, n) = mock_json(200, json!({"answers": {"q": {"type": "noul", "noul": 0.9}}}));
    let rows = e.root.join("rows.jsonl");
    let good = json!({"id": "r1", "state": {"x": 1}, "questions": {"q": {"type": "noul", "instructions": "Check"}}});
    let good2 = json!({"id": "r3", "state": {"x": 3}, "questions": {"q": {"type": "noul", "instructions": "Check"}}});
    fs::write(&rows, format!("{good}\n{good2}\n")).unwrap();
    let o = e.run(&["--base-url", &base, "batch", "--input", rows.to_str().unwrap(), "--repo", e.repo.to_str().unwrap(), "--workers", "1"]);
    let out = String::from_utf8_lossy(&o.stdout).to_string();
    assert_eq!(o.status.code(), Some(0), "{out}{}", String::from_utf8_lossy(&o.stderr));
    let ids: Vec<String> = out.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()).filter_map(|v| v["id"].as_str().map(String::from)).collect();
    assert_eq!(ids, vec!["r1", "r3"], "ordered per-row output: {out}");
    assert!(n.load(Ordering::SeqCst) >= 2, "each row reached the provider");
    // missing credential with permitted policy: genuine per-row KEY_MISSING, nothing sent
    fs::remove_file(e.cfg.join("api_key")).unwrap();
    let (base2, n2) = mock_json(200, json!({"answers": {}}));
    let o = e.run(&["--base-url", &base2, "batch", "--input", rows.to_str().unwrap(), "--repo", e.repo.to_str().unwrap()]);
    let all = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    assert_eq!(o.status.code(), Some(2), "{all}");
    assert!(all.contains("KEY_MISSING"));
    assert_eq!(n2.load(Ordering::SeqCst), 0);
}

fn cache_rows(e: &Env) -> i64 {
    rusqlite::Connection::open(e.cache.join("cache.sqlite"))
        .ok()
        .and_then(|c| c.query_row("SELECT COUNT(*) FROM jev_response_cache", [], |r| r.get(0)).ok())
        .unwrap_or(-1)
}

/// P6: explicit `decide`/`batch` require the local credential after policy authorization and
/// before response-cache reuse; policy refusal precedes both; cache reuse resumes when the
/// credential is restored. Same request, provider, endpoint, scope and policy throughout.
#[test]
fn ur_p6_credential_precedes_cache_for_explicit_judgment() {
    let answer = json!({"answers": {"q": {"type": "noul", "noul": 0.9}}});
    for provider_sel in ["explicit", "resolved"] {
        for cmd in ["decide", "batch"] {
            let e = Env::new();
            e.online_ready();
            assert!(e.run(&["mode", "online"]).status.success());
            let key_bytes = fs::read(e.cfg.join("api_key")).unwrap();
            let (base, n) = mock_json(200, answer.clone());
            let input = e.cfg.join("decide.json");
            let rows = e.root.join("rows.jsonl");
            fs::write(&rows, format!("{}\n", json!({"id": "r1", "state": {"x": 1}, "questions": {"q": {"type": "noul", "instructions": "Check"}}}))).unwrap();
            let run = |inp: &Path| -> Output {
                let mut a: Vec<String> = vec!["--base-url".into(), base.clone()];
                if provider_sel == "explicit" {
                    a.extend(["--provider".into(), "openrouter".into()]);
                }
                a.extend([cmd.into(), "--input".into(), inp.display().to_string(), "--repo".into(), e.repo.display().to_string()]);
                let refs: Vec<&str> = a.iter().map(String::as_str).collect();
                e.cmd(&refs).output().unwrap()
            };
            let src = if cmd == "decide" { input.clone() } else { rows.clone() };
            let tag = format!("{provider_sel}/{cmd}");
            let has_answer = |o: &Output| String::from_utf8_lossy(&o.stdout).contains("noul");
            // A: cold, credential present -> provider invoked, valid result
            let o = run(&src);
            assert!(o.status.success() && has_answer(&o) && n.load(Ordering::SeqCst) == 1, "{tag} A: {:?}", String::from_utf8_lossy(&o.stderr));
            let cached = cache_rows(&e);
            assert!(cached >= 1, "{tag}: response cached");
            // B: warm, credential present -> cached result, zero new requests
            let o = run(&src);
            assert!(o.status.success() && has_answer(&o) && n.load(Ordering::SeqCst) == 1, "{tag} B");
            // D: warm, credential removed -> KEY_MISSING, no result, zero requests, cache kept
            fs::remove_file(e.cfg.join("api_key")).unwrap();
            let o = run(&src);
            let all = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
            assert_eq!(o.status.code(), Some(2), "{tag} D: {all}");
            assert!(all.contains("KEY_MISSING") && !has_answer(&o) && n.load(Ordering::SeqCst) == 1 && cache_rows(&e) == cached, "{tag} D: {all}");
            // C: cold, credential absent -> KEY_MISSING, zero requests
            let cold = e.root.join(if cmd == "decide" { "cold.json" } else { "cold.jsonl" });
            if cmd == "decide" {
                fs::write(&cold, json!({"state": {"x": 77}, "questions": {"q": {"type": "noul", "instructions": "Check"}}}).to_string()).unwrap();
            } else {
                fs::write(&cold, format!("{}\n", json!({"id": "c1", "state": {"x": 77}, "questions": {"q": {"type": "noul", "instructions": "Check"}}}))).unwrap();
            }
            let o = run(&cold);
            assert_eq!(o.status.code(), Some(2), "{tag} C");
            assert!(!has_answer(&o) && n.load(Ordering::SeqCst) == 1, "{tag} C");
            // E: repository restriction with an existing cached response, credential absent and present
            fs::write(e.repo.join(".jevpolicy.json"), json!({"version": 1, "network": "offline"}).to_string()).unwrap();
            for key in [false, true] {
                if key {
                    fs::write(e.cfg.join("api_key"), &key_bytes).unwrap();
                }
                let o = run(&src);
                let all = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
                assert_eq!(o.status.code(), Some(14), "{tag} E key={key}: {all}");
                assert!(all.contains("POLICY_BLOCKED") && !all.contains("KEY_MISSING") && !has_answer(&o) && n.load(Ordering::SeqCst) == 1, "{tag} E key={key}: {all}");
            }
            // F: restriction lifted, credential restored -> cache reuse, no new request
            fs::remove_file(e.repo.join(".jevpolicy.json")).unwrap();
            let o = run(&src);
            assert!(o.status.success() && has_answer(&o) && n.load(Ordering::SeqCst) == 1, "{tag} F");
            assert_eq!(cache_rows(&e), cached, "{tag}: cache preserved");
        }
    }
}

/// P6 batch preservation: a multi-row batch mixing a cached and an uncached row keeps order and
/// row identity; only the uncached row reaches the provider.
#[test]
fn ur_p6_batch_mixed_cache_rows() {
    let e = Env::new();
    e.online_ready();
    assert!(e.run(&["mode", "online"]).status.success());
    let (base, n) = mock_json(200, json!({"answers": {"q": {"type": "noul", "noul": 0.9}}}));
    let row = |id: &str, x: i64| json!({"id": id, "state": {"x": x}, "questions": {"q": {"type": "noul", "instructions": "Check"}}});
    let first = e.root.join("first.jsonl");
    fs::write(&first, format!("{}\n", row("r1", 1))).unwrap();
    let r = e.repo.to_str().unwrap();
    assert!(e.run(&["--base-url", &base, "batch", "--input", first.to_str().unwrap(), "--repo", r]).status.success());
    assert_eq!(n.load(Ordering::SeqCst), 1);
    let mixed = e.root.join("mixed.jsonl");
    fs::write(&mixed, format!("{}\n{}\n", row("r1", 1), row("r2", 2))).unwrap();
    let o = e.run(&["--base-url", &base, "batch", "--input", mixed.to_str().unwrap(), "--repo", r, "--workers", "1"]);
    let out = String::from_utf8_lossy(&o.stdout).to_string();
    assert!(o.status.success(), "{out}");
    let ids: Vec<String> = out.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()).filter_map(|v| v["id"].as_str().map(String::from)).collect();
    assert_eq!(ids, vec!["r1", "r2"]);
    assert_eq!(n.load(Ordering::SeqCst), 2, "only the uncached row reached the provider");
}

/// P7: optional Locate judgment authorizes against the resolved effective machine policy (modern
/// and legacy relocation), never a reconstructed default path; restricted cases fall back natively
/// with zero provider requests. Every case uses a fresh (cold) environment.
#[test]
fn ur_p7_locate_judgment_uses_effective_policy_file() {
    let online = json!({"version": 1, "default_unconfigured_repo": "online", "network_ceiling": "online", "allow_repo_exceptions": true});
    let offline = json!({"version": 1, "default_unconfigured_repo": "online", "network_ceiling": "offline", "allow_repo_exceptions": true});
    #[derive(Clone, Copy)]
    enum P { Absent, Online, Offline, Malformed }
    let write = |p: &Path, v: P| match v {
        P::Absent => { let _ = fs::remove_file(p); }
        P::Online => fs::write(p, online.to_string()).unwrap(),
        P::Offline => fs::write(p, offline.to_string()).unwrap(),
        P::Malformed => fs::write(p, "{not json").unwrap(),
    };
    // name, default policy, relocated policy (None = no relocation env), adjacent runtime mode, repo policy, expect dispatch
    type Case = (&'static str, P, Option<P>, Option<&'static str>, Option<&'static str>, bool);
    let cases: Vec<Case> = vec![
        ("A_default_permits", P::Online, None, None, None, true),
        ("B_relocated_permits_default_absent", P::Absent, Some(P::Online), None, None, true),
        ("C_default_permits_relocated_prohibits", P::Online, Some(P::Offline), None, None, false),
        ("D_default_prohibits_relocated_permits", P::Offline, Some(P::Online), None, None, true),
        ("E_adjacent_runtime_offline", P::Online, Some(P::Online), Some(r#"{"version":1,"mode":"offline"}"#), None, false),
        ("E_adjacent_runtime_malformed", P::Online, Some(P::Online), Some("{bad"), None, false),
        ("F_relocated_missing", P::Online, Some(P::Absent), None, None, false),
        ("F_relocated_malformed", P::Online, Some(P::Malformed), None, None, false),
        ("G_relocated_permits_repo_offline", P::Absent, Some(P::Online), None, Some("offline"), false),
    ];
    for var in ["PRIORNOESIS_POLICY_FILE", "JEV_POLICY_FILE"] {
        for (name, default, relocated, adjacent, repo_net, want_dispatch) in &cases {
            if relocated.is_none() && var == "JEV_POLICY_FILE" {
                continue;
            }
            let e = Env::new();
            e.online_ready();
            assert!(e.run(&["mode", "online"]).status.success());
            fs::create_dir_all(e.repo.join("src")).unwrap();
            for (f, body) in [("alpha_engine.rs", "pub fn alpha_handler_token(step: u32) -> u64 { (step as u64) * 3 }\n"),
                ("beta_session.rs", "pub fn beta_handler_token(step: u32) -> u64 { (step as u64) * 5 }\n"),
                ("gamma_limiter.rs", "pub fn gamma_handler_token(step: u32) -> u64 { (step as u64) * 7 }\n"),
                ("lib.rs", "pub mod alpha_engine;\npub mod beta_session;\npub mod gamma_limiter;\n")] {
                fs::write(e.repo.join("src").join(f), body).unwrap();
            }
            if let Some(net) = repo_net {
                fs::write(e.repo.join(".jevpolicy.json"), json!({"version": 1, "network": net}).to_string()).unwrap();
            }
            for a in [&["add", "."][..], &["commit", "-q", "-m", "rust"]] {
                assert!(Command::new("git").args(a).current_dir(&e.repo).status().unwrap().success());
            }
            write(&e.cfg.join("policy.json"), *default);
            let alt = e.root.join("relocated");
            fs::create_dir_all(&alt).unwrap();
            if let Some(r) = relocated {
                write(&alt.join("policy.json"), *r);
            }
            if let Some(m) = adjacent {
                fs::write(alt.join("runtime_mode.json"), m).unwrap();
            }
            let (base, n) = mock_json(200, json!({"answers": {}}));
            let r = e.repo.to_str().unwrap();
            let mut c = e.cmd(&["--provider", "openrouter", "--base-url", &base, "locate", "--repo", r, "--goal", "alpha_handler_token beta_handler_token gamma_handler_token", "--json"]);
            if relocated.is_some() {
                c.env(var, alt.join("policy.json"));
            }
            let o = c.output().unwrap();
            let tag = format!("{var}/{name}");
            assert!(o.status.success(), "{tag}: native Locate must succeed: {}", String::from_utf8_lossy(&o.stderr));
            let v: Value = serde_json::from_slice(&o.stdout).unwrap_or(json!({}));
            let reqs = n.load(Ordering::SeqCst);
            assert_eq!(reqs > 0, *want_dispatch, "{tag}: provider requests {reqs}; judgment {}", v["shortlist"]["judgment"]);
            assert!(v["shortlist"]["candidates"].is_array() || v["shortlist"].is_object(), "{tag}: deterministic shortlist present");
        }
    }
}
