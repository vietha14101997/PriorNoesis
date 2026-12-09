use priornoesis_core::git::derive_worktree_id;
use priornoesis_graph::scanner::{
    scan_workspace_worktree, scan_workspace_worktree_digest_only, ScanHooks, ScanOptions,
};
use priornoesis_locate::{evaluate_freshness_and_open, FreshnessPolicy, GraphFreshnessState};
use priornoesis_storage::{LockWaitBudget, StorageManager, StoragePaths};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

fn jev_bin() -> &'static str {
    env!("CARGO_BIN_EXE_priornoesis")
}

#[cfg(unix)]
struct PermRestoreGuard {
    path: PathBuf,
    mode: u32,
}

#[cfg(unix)]
impl Drop for PermRestoreGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.mode));
    }
}

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} in {} failed: {}",
        args,
        dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn git_status_porcelain(dir: &Path) -> String {
    let out = Command::new("git")
        .args(["status", "--porcelain"])
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout).into_owned()
}

struct L6A1Env {
    _tmp: TempDir,
    home: PathBuf,
    tmpdir: PathBuf,
    cfg: PathBuf,
    data: PathBuf,
    cache: PathBuf,
    repo: PathBuf,
    storage: StorageManager,
}

impl L6A1Env {
    fn new(repo_name: &str) -> Self {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let tmpdir = tmp.path().join("tmp");
        let cfg = tmp.path().join("cfg");
        let data = tmp.path().join("data");
        let cache = tmp.path().join("cache");
        let repo = tmp.path().join(repo_name);
        for d in [&home, &tmpdir, &cfg, &data, &cache] {
            fs::create_dir_all(d).unwrap();
        }
        fs::create_dir_all(repo.join("src")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&data, fs::Permissions::from_mode(0o700));
            let _ = fs::set_permissions(&tmpdir, fs::Permissions::from_mode(0o700));
        }
        fs::write(
            cfg.join("policy.json"),
            json!({
                "version": 1,
                "default_unconfigured_repo": "offline",
                "network_ceiling": "offline",
                "allow_repo_exceptions": false
            })
            .to_string(),
        )
        .unwrap();

        run_git(&repo, &["init", "-b", "main"]);
        run_git(&repo, &["config", "user.email", "a1@jev.local"]);
        run_git(&repo, &["config", "user.name", "JEV A1"]);
        fs::write(
            repo.join("src/retry_policy.rs"),
            "pub fn retry_backoff(attempt: u32) -> u64 { 1u64 << attempt.min(4) }\n",
        )
        .unwrap();
        fs::write(
            repo.join("src/lib.rs"),
            "pub mod retry_policy;\npub fn root_sentinel_fn() -> u64 { retry_policy::retry_backoff(2) }\n",
        )
        .unwrap();
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "initial a1 repo"]);

        let storage = StorageManager::from_paths(StoragePaths {
            config_dir: cfg.clone(),
            data_dir: data.clone(),
            cache_dir: cache.clone(),
            state_db_file: data.join("state.sqlite"),
            cache_db_file: cache.join("cache.sqlite"),
            backups_dir: data.join("backups"),
            migrations_dir: data.join("migrations"),
            graphs_dir: cache.join("graphs"),
        });

        Self {
            _tmp: tmp,
            home,
            tmpdir,
            cfg,
            data,
            cache,
            repo,
            storage,
        }
    }

    fn base_cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(jev_bin());
        c.args(args)
            .env("HOME", &self.home)
            .env("TMPDIR", &self.tmpdir)
            .env("XDG_CACHE_HOME", &self.cache)
            .env("JEV_CONFIG_DIR", &self.cfg)
            .env("JEV_DATA_DIR", &self.data)
            .env("JEV_CACHE_DIR", &self.cache)
            .env_remove("HTTP_PROXY")
            .env_remove("HTTPS_PROXY")
            .env_remove("ALL_PROXY")
            .env_remove("NO_PROXY")
            .env_remove("JEV_API_KEY")
            .env_remove("OPENROUTER_API_KEY")
            .env_remove("TYPESAFE_API_KEY");
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.base_cmd(args).output().unwrap()
    }
}

#[test]
fn l6_a1_47_linked_worktree_arbitrary_folder_isolates_outer_cache_and_clean_status() {
    let env = L6A1Env::new("main_repo");
    let linked_wt = env._tmp.path().join("arbitrary_outer_folder/custom_linked_wt");
    fs::create_dir_all(linked_wt.parent().unwrap()).unwrap();
    run_git(
        &env.repo,
        &[
            "worktree",
            "add",
            &linked_wt.to_string_lossy(),
            "-b",
            "wt-isolated",
        ],
    );

    let linked_s = linked_wt.to_string_lossy().into_owned();
    let out = env.run(&[
        "locate",
        "--repo",
        &linked_s,
        "--goal",
        "root_sentinel_fn retry_backoff",
        "--no-jev",
        "--json",
    ]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["cache_persisted"], true);

    assert_eq!(git_status_porcelain(&env.repo), "");
    assert_eq!(git_status_porcelain(&linked_wt), "");
    assert!(!linked_wt.join(".jev").exists());
    assert!(!linked_wt.join("graphs").exists());
    assert!(!linked_wt.join("cache.sqlite").exists());
    assert!(!env.repo.join(".jev").exists());
    assert!(!env.repo.join("graphs").exists());

    let main_wt_id = derive_worktree_id(&fs::canonicalize(&env.repo).unwrap()).unwrap();
    let linked_wt_id = derive_worktree_id(&fs::canonicalize(&linked_wt).unwrap()).unwrap();
    assert_ne!(main_wt_id, linked_wt_id);
    assert!(env.storage.paths.graphs_dir.join(&linked_wt_id).exists());
    assert!(!env.storage.paths.graphs_dir.join(&main_wt_id).exists());
}

#[test]
fn l6_a1_47_nested_worktree_and_subrepo_excluded_across_scan_and_dirty_routes() {
    let env = L6A1Env::new("outer_repo");

    // 1. Nested standalone git repository (.git directory) inside --repo
    let nested_sub = env.repo.join("vendor/subrepo_a");
    fs::create_dir_all(&nested_sub).unwrap();
    run_git(&nested_sub, &["init", "-b", "main"]);
    run_git(&nested_sub, &["config", "user.email", "sub@jev.local"]);
    run_git(&nested_sub, &["config", "user.name", "Sub"]);
    fs::write(
        nested_sub.join("sub_only_alpha.py"),
        "def nested_subrepo_secret_sym():\n    return 1\n",
    )
    .unwrap();
    run_git(&nested_sub, &["add", "."]);
    run_git(&nested_sub, &["commit", "-m", "nested subrepo"]);

    // 2. Nested linked git worktree (.git FILE pointing to external gitdir) inside --repo
    let external_origin = env._tmp.path().join("external_bare_origin");
    fs::create_dir_all(&external_origin).unwrap();
    run_git(&external_origin, &["init", "-b", "main"]);
    run_git(&external_origin, &["config", "user.email", "ext@jev.local"]);
    run_git(&external_origin, &["config", "user.name", "Ext"]);
    fs::write(
        external_origin.join("wt_only_beta.py"),
        "def nested_linked_wt_secret_sym():\n    return 2\n",
    )
    .unwrap();
    run_git(&external_origin, &["add", "."]);
    run_git(&external_origin, &["commit", "-m", "external origin"]);

    let nested_wt = env.repo.join("nested_wt_dir");
    run_git(
        &external_origin,
        &[
            "worktree",
            "add",
            &nested_wt.to_string_lossy(),
            "-b",
            "nested-wt-branch",
        ],
    );
    assert!(nested_wt.join(".git").is_file(), "linked worktree must have a .git file");

    // Route 1: Cold scanner excludes BOTH nested .git/ dir AND nested linked worktree .git file
    let snap1 = scan_workspace_worktree(&env.repo).unwrap();
    assert!(snap1.sources.contains_key("src/lib.rs"));
    assert!(
        !snap1
            .sources
            .keys()
            .any(|k| k.contains("sub_only_alpha") || k.contains("wt_only_beta")),
        "nested repo and linked worktree files must be excluded from scan"
    );

    // Route 2: Digest recheck + CLI default publish exclude both nested boundaries
    let digest_before =
        scan_workspace_worktree_digest_only(&env.repo, &ScanHooks::default(), ScanOptions::default())
            .unwrap();
    fs::write(
        nested_sub.join("sub_untracked.py"),
        "def sub_untracked_secret():\n    return 3\n",
    )
    .unwrap();
    fs::write(
        nested_wt.join("wt_untracked.py"),
        "def wt_untracked_secret():\n    return 4\n",
    )
    .unwrap();
    let digest_after =
        scan_workspace_worktree_digest_only(&env.repo, &ScanHooks::default(), ScanOptions::default())
            .unwrap();
    assert_eq!(digest_before.dirty_sig, digest_after.dirty_sig);
    assert_eq!(digest_before.file_count, digest_after.file_count);

    let repo_s = env.repo.to_string_lossy().into_owned();
    let cli_out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "root_sentinel_fn nested_subrepo_secret_sym nested_linked_wt_secret_sym",
        "--no-jev",
        "--json",
    ]);
    assert!(cli_out.status.success(), "{}", String::from_utf8_lossy(&cli_out.stderr));
    let v: Value = serde_json::from_slice(&cli_out.stdout).unwrap();
    let shortlist_json = v["shortlist"]["shortlist"].to_string();
    assert!(!shortlist_json.contains("sub_only_alpha"));
    assert!(!shortlist_json.contains("wt_only_beta"));

    // Route 3: Dirty overlay admission still admits clean dirty outer edits while excluding nested dirs
    fs::write(
        env.repo.join("src/retry_policy.rs"),
        "pub fn retry_backoff(attempt: u32) -> u64 { 1u64 << attempt.min(5) }\n",
    )
    .unwrap();
    let sess = evaluate_freshness_and_open(
        &env.repo,
        &env.storage.paths.graphs_dir,
        &FreshnessPolicy::default(),
    );
    assert!(
        matches!(sess.state, GraphFreshnessState::UsableWithDirtyOverlay { .. }),
        "dirty outer edit with nested subrepo/worktree must open UsableWithDirtyOverlay cleanly, got {:?}",
        sess.state
    );
    if let GraphFreshnessState::UsableWithDirtyOverlay {
        admitted_delta_paths,
        ..
    } = &sess.state
    {
        assert!(admitted_delta_paths.contains("src/retry_policy.rs"));
        assert!(!admitted_delta_paths
            .iter()
            .any(|p| p.contains("vendor/subrepo_a") || p.contains("nested_wt_dir")));
    }

    // Boundary stat error fail-closed: chmod 0000 on nested dir must fail closed (not be treated as absent!)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let unreadable = env.repo.join("unreadable_probe_dir");
        fs::create_dir_all(&unreadable).unwrap();
        let _guard = PermRestoreGuard {
            path: unreadable.clone(),
            mode: 0o700,
        };
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();

        let probe = env.run(&[
            "locate",
            "--repo",
            &repo_s,
            "--goal",
            "root_sentinel_fn",
            "--no-jev",
            "--json",
        ]);
        assert_eq!(probe.status.code(), Some(12));
        let pv: Value = serde_json::from_slice(&probe.stdout).unwrap();
        assert_eq!(pv["error_code"], "GRAPH_RESOURCE_OR_SCAN_ERROR");
    }
}

#[test]
fn l6_a1_53_default_locate_builds_external_cache_with_zero_repo_footprint() {
    let env = L6A1Env::new("default_build_repo");
    let repo_s = env.repo.to_string_lossy().into_owned();

    // Default `priornoesis locate` (WITHOUT `--allow-build` or `--no-build`) builds graph in external cache_dir.
    let out = env.run(&["locate", "--repo", &repo_s, "--goal", "retry_backoff", "--json"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["cache_persisted"], true);

    assert_eq!(git_status_porcelain(&env.repo), "");
    assert!(!env.repo.join(".jev").exists());
    assert!(!env.repo.join("graphs").exists());
    assert!(!env.repo.join("cache.sqlite").exists());
    assert!(!env.repo.join("state.sqlite").exists());
    assert!(env.storage.paths.graphs_dir.exists());
    assert!(env.storage.paths.cache_db_file.exists());
}

#[test]
fn l6_a1_55_legacy_in_repo_graphify_untouched_and_in_repo_existing_dbs_blocked_exit_12() {
    let env = L6A1Env::new("legacy_db_audit_repo");
    let repo_s = env.repo.to_string_lossy().into_owned();

    // Legacy in-repo graphify-out/ and .jev/ marker MUST remain untouched
    fs::create_dir_all(env.repo.join("graphify-out")).unwrap();
    let legacy_bytes = br#"{"legacy":"graphify","nodes":123}"#.to_vec();
    fs::write(env.repo.join("graphify-out/legacy.json"), &legacy_bytes).unwrap();
    fs::create_dir_all(env.repo.join(".jev")).unwrap();
    let jev_marker = b"legacy-marker-do-not-touch".to_vec();
    fs::write(env.repo.join(".jev/legacy.txt"), &jev_marker).unwrap();

    let ok_out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff",
        "--no-jev",
        "--json",
    ]);
    assert!(ok_out.status.success());
    assert_eq!(
        fs::read(env.repo.join("graphify-out/legacy.json")).unwrap(),
        legacy_bytes
    );
    assert_eq!(
        fs::read(env.repo.join(".jev/legacy.txt")).unwrap(),
        jev_marker
    );

    // Pre-existing in-repo cache_dir/cache.sqlite MUST be rejected exit 12 IN_REPO_CACHE_BLOCKED
    let inside_cache = env.repo.join("inside_cache");
    let inside_data = env.repo.join("inside_data");
    fs::create_dir_all(&inside_cache).unwrap();
    fs::create_dir_all(&inside_data).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&inside_data, fs::Permissions::from_mode(0o700));
    }
    let inside_storage = StorageManager::from_paths(StoragePaths {
        config_dir: env.cfg.clone(),
        data_dir: inside_data.clone(),
        cache_dir: inside_cache.clone(),
        state_db_file: inside_data.join("state.sqlite"),
        cache_db_file: inside_cache.join("cache.sqlite"),
        backups_dir: inside_data.join("backups"),
        migrations_dir: inside_data.join("migrations"),
        graphs_dir: inside_cache.join("graphs"),
    });
    drop(
        inside_storage
            .open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
            .unwrap(),
    );
    let up = priornoesis_memory::upsert_memory_shard(
        &inside_storage,
        &priornoesis_memory::UpsertRequest {
            repo_root: env.repo.clone(),
            kind: priornoesis_memory::ShardKind::OwnerPreference,
            statement: "Preserve retry_backoff backoff cap in src/retry_policy.rs".into(),
            anchors_raw: vec![],
            evidence: Some("user_explicit".into()),
            explicit_supersedes: vec![],
            scope: Some(priornoesis_memory::ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();
    assert!(!up.shard.id.is_empty());

    let before_cache_db = fs::read(inside_cache.join("cache.sqlite")).unwrap();
    let before_state_db = fs::read(inside_data.join("state.sqlite")).unwrap();

    let blk_cache = env
        .base_cmd(&["locate", "--repo", &repo_s, "--goal", "retry_backoff", "--no-jev", "--json"])
        .env("JEV_CACHE_DIR", &inside_cache)
        .env("XDG_CACHE_HOME", &inside_cache)
        .output()
        .unwrap();
    assert_eq!(blk_cache.status.code(), Some(12));
    let bcv: Value = serde_json::from_slice(&blk_cache.stdout).unwrap();
    assert_eq!(bcv["error_code"], "IN_REPO_CACHE_BLOCKED");
    assert_eq!(fs::read(inside_cache.join("cache.sqlite")).unwrap(), before_cache_db);
    assert!(!inside_cache.join("cache.sqlite-wal").exists());
    assert!(!inside_cache.join("cache.sqlite-shm").exists());

    // Offline/read-only Memory recall against existing in-repo state.sqlite uses external cache &
    // mutates 0 bytes of state.sqlite.
    let ro_out = env
        .base_cmd(&[
            "--offline",
            "locate",
            "--repo",
            &repo_s,
            "--goal",
            "retry_backoff",
            "--no-jev",
            "--json",
        ])
        .env("JEV_DATA_DIR", &inside_data)
        .output()
        .unwrap();
    assert!(ro_out.status.success(), "{}", String::from_utf8_lossy(&ro_out.stderr));
    let rov: Value = serde_json::from_slice(&ro_out.stdout).unwrap();
    assert_eq!(rov["memory"]["diagnostics"]["status"], "available");
    assert_eq!(fs::read(inside_data.join("state.sqlite")).unwrap(), before_state_db);

    // Online write-capable locate (when online feature compiled) MUST block in-repo data_dir/state.sqlite!
    #[cfg(feature = "online")]
    {
        let key_path = env.cfg.join("dummy_key");
        fs::write(&key_path, "sk-or-dummy-test-key\n").unwrap();
        let blk_state = env
            .base_cmd(&[
                "--key-file",
                &key_path.to_string_lossy(),
                "locate",
                "--repo",
                &repo_s,
                "--goal",
                "retry_backoff",
                "--json",
            ])
            .env("JEV_DATA_DIR", &inside_data)
            .output()
            .unwrap();
        assert_eq!(blk_state.status.code(), Some(12));
        let bsv: Value = serde_json::from_slice(&blk_state.stdout).unwrap();
        assert_eq!(bsv["error_code"], "IN_REPO_CACHE_BLOCKED");
        assert_eq!(fs::read(inside_data.join("state.sqlite")).unwrap(), before_state_db);
    }

    // Dangling leaf symlink ext_cache/cache.sqlite -> <repo>/dangling_in_repo_cache.sqlite MUST be
    // chased before any SQLite open and fail closed with IN_REPO_CACHE_BLOCKED.
    #[cfg(unix)]
    {
        let ext_dangling_dir = env._tmp.path().join("ext_dangling_leaf_cache");
        fs::create_dir_all(&ext_dangling_dir).unwrap();
        let dangling_target = env.repo.join("dangling_in_repo_cache.sqlite");
        std::os::unix::fs::symlink(&dangling_target, ext_dangling_dir.join("cache.sqlite"))
            .unwrap();
        let out_dangling_leaf = env
            .base_cmd(&["locate", "--repo", &repo_s, "--goal", "retry_backoff", "--no-jev", "--json"])
            .env("JEV_CACHE_DIR", &ext_dangling_dir)
            .output()
            .unwrap();
        assert_eq!(out_dangling_leaf.status.code(), Some(12));
        let vdl: Value = serde_json::from_slice(&out_dangling_leaf.stdout).unwrap();
        assert_eq!(vdl["error_code"], "IN_REPO_CACHE_BLOCKED");
        assert!(!dangling_target.exists());
    }
}

#[cfg(unix)]
#[test]
fn l6_a1_56_home_and_workspace_ancestor_with_empty_cache_env_uses_owner_private_temp() {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::PermissionsExt;

    let env = L6A1Env::new("ws_ancestor_repo");
    let uid = fs::metadata(&env.tmpdir).unwrap().uid();

    // Case A: HOME == repo with empty XDG_CACHE_HOME and unset JEV_CACHE_DIR -> $TMPDIR/jev-cache-uid-<uid>
    let tmp_a = env._tmp.path().join("iso_tmp_a");
    fs::create_dir_all(&tmp_a).unwrap();
    fs::set_permissions(&tmp_a, fs::Permissions::from_mode(0o700)).unwrap();
    let repo_s = env.repo.to_string_lossy().into_owned();
    let out_a = Command::new(jev_bin())
        .args(["locate", "--repo", &repo_s, "--goal", "retry_backoff", "--no-jev", "--json"])
        .env("HOME", &env.repo)
        .env("TMPDIR", &tmp_a)
        .env("XDG_CACHE_HOME", "")
        .env("JEV_CONFIG_DIR", &env.cfg)
        .env("JEV_DATA_DIR", &env.data)
        .env_remove("JEV_CACHE_DIR")
        .output()
        .unwrap();
    assert!(out_a.status.success(), "{}", String::from_utf8_lossy(&out_a.stderr));
    let expected_a = tmp_a.join(format!("jev-cache-uid-{uid}"));
    assert!(expected_a.is_dir());
    assert_eq!(fs::symlink_metadata(&expected_a).unwrap().mode() & 0o777, 0o700);
    assert!(!env.repo.join(".cache").exists());
    assert!(!env.repo.join("Library").exists());

    // Case B: workspace is an ANCESTOR of HOME with XDG_CACHE_HOME="" -> also routes to $TMPDIR/jev-cache-uid-<uid>
    let nested_home = env.repo.join("nested_user_home");
    fs::create_dir_all(&nested_home).unwrap();
    let tmp_b = env._tmp.path().join("iso_tmp_b");
    fs::create_dir_all(&tmp_b).unwrap();
    fs::set_permissions(&tmp_b, fs::Permissions::from_mode(0o700)).unwrap();
    let out_b = Command::new(jev_bin())
        .args(["locate", "--repo", &repo_s, "--goal", "retry_backoff", "--no-jev", "--json"])
        .env("HOME", &nested_home)
        .env("TMPDIR", &tmp_b)
        .env("XDG_CACHE_HOME", "")
        .env("JEV_CONFIG_DIR", &env.cfg)
        .env("JEV_DATA_DIR", &env.data)
        .env_remove("JEV_CACHE_DIR")
        .output()
        .unwrap();
    assert!(out_b.status.success(), "{}", String::from_utf8_lossy(&out_b.stderr));
    let expected_b = tmp_b.join(format!("jev-cache-uid-{uid}"));
    assert!(expected_b.is_dir());
    assert_eq!(fs::symlink_metadata(&expected_b).unwrap().mode() & 0o777, 0o700);
    assert!(!nested_home.join(".cache").exists());
    assert!(!nested_home.join("Library").exists());
}

#[cfg(unix)]
#[test]
fn l6_a1_56_neg_symlink_mode_owner_and_tmpdir_in_repo_rejected_fail_closed() {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::PermissionsExt;

    let env = L6A1Env::new("neg_tmp_repo");
    let repo_s = env.repo.to_string_lossy().into_owned();
    let uid = fs::metadata(&env.tmpdir).unwrap().uid();

    // 1. TMPDIR inside --repo (resolved fallback cache) -> exit 12 IN_REPO_CACHE_BLOCKED BEFORE mkdir
    let inside_tmp = env.repo.join("inside_tmp");
    let out_in_repo = Command::new(jev_bin())
        .args(["locate", "--repo", &repo_s, "--goal", "retry_backoff", "--no-jev", "--json"])
        .env("HOME", &env.repo)
        .env("TMPDIR", &inside_tmp)
        .env("XDG_CACHE_HOME", "")
        .env("JEV_CONFIG_DIR", &env.cfg)
        .env("JEV_DATA_DIR", &env.data)
        .env_remove("JEV_CACHE_DIR")
        .output()
        .unwrap();
    assert_eq!(out_in_repo.status.code(), Some(12));
    let vir: Value = serde_json::from_slice(&out_in_repo.stdout).unwrap();
    assert_eq!(vir["error_code"], "IN_REPO_CACHE_BLOCKED");
    assert!(!inside_tmp.exists(), "must block before creating TMPDIR child inside repo");

    // 2. Wrong mode (0o755) on pre-existing UID-private temp cache -> exit 12 INSECURE_CACHE_DIR
    let tmp_bad_mode = env._tmp.path().join("tmp_bad_mode");
    let uid_dir_mode = tmp_bad_mode.join(format!("jev-cache-uid-{uid}"));
    fs::create_dir_all(&uid_dir_mode).unwrap();
    fs::set_permissions(&uid_dir_mode, fs::Permissions::from_mode(0o755)).unwrap();
    let out_mode = Command::new(jev_bin())
        .args(["locate", "--repo", &repo_s, "--goal", "retry_backoff", "--no-jev", "--json"])
        .env("HOME", &env.repo)
        .env("TMPDIR", &tmp_bad_mode)
        .env("XDG_CACHE_HOME", "")
        .env("JEV_CONFIG_DIR", &env.cfg)
        .env("JEV_DATA_DIR", &env.data)
        .env_remove("JEV_CACHE_DIR")
        .output()
        .unwrap();
    assert_eq!(out_mode.status.code(), Some(12));
    let vm: Value = serde_json::from_slice(&out_mode.stdout).unwrap();
    assert_eq!(vm["error_code"], "INSECURE_CACHE_DIR");
    assert_eq!(
        fs::symlink_metadata(&uid_dir_mode).unwrap().mode() & 0o777,
        0o755,
        "fail-closed preflight must NOT mutate mode of pre-existing insecure cache dir"
    );

    // 3. Symlinked UID-private temp cache -> exit 12 INSECURE_CACHE_DIR (0 writes to target)
    // (Wrong-owner actual_uid != expected_uid check is proven via production helper unit test
    // locate_cmd::tests::l6_a1_56_private_cache_stat_rejects_wrong_owner_wrong_mode_and_symlink in V46.)
    let tmp_sym = env._tmp.path().join("tmp_sym");
    let sym_target = env._tmp.path().join("sym_target");
    fs::create_dir_all(&tmp_sym).unwrap();
    fs::create_dir_all(&sym_target).unwrap();
    fs::set_permissions(&sym_target, fs::Permissions::from_mode(0o700)).unwrap();
    let uid_dir_sym = tmp_sym.join(format!("jev-cache-uid-{uid}"));
    std::os::unix::fs::symlink(&sym_target, &uid_dir_sym).unwrap();
    let out_sym = Command::new(jev_bin())
        .args(["locate", "--repo", &repo_s, "--goal", "retry_backoff", "--no-jev", "--json"])
        .env("HOME", &env.repo)
        .env("TMPDIR", &tmp_sym)
        .env("XDG_CACHE_HOME", "")
        .env("JEV_CONFIG_DIR", &env.cfg)
        .env("JEV_DATA_DIR", &env.data)
        .env_remove("JEV_CACHE_DIR")
        .output()
        .unwrap();
    assert_eq!(out_sym.status.code(), Some(12));
    let vs: Value = serde_json::from_slice(&out_sym.stdout).unwrap();
    assert_eq!(vs["error_code"], "INSECURE_CACHE_DIR");
    assert_eq!(fs::read_dir(&sym_target).unwrap().count(), 0);

    // 4. Lexical `..` over non-existent directory prefix back into --repo -> exit 12 IN_REPO_CACHE_BLOCKED
    let repo_dir_name = env.repo.file_name().unwrap().to_owned();
    let dotdot_in_repo = env
        ._tmp
        .path()
        .join("missing_intermediate_prefix")
        .join("..")
        .join(repo_dir_name)
        .join("cache_via_dotdot");
    let out_dotdot = env
        .base_cmd(&["locate", "--repo", &repo_s, "--goal", "retry_backoff", "--no-jev", "--json"])
        .env("JEV_CACHE_DIR", &dotdot_in_repo)
        .output()
        .unwrap();
    assert_eq!(out_dotdot.status.code(), Some(12));
    let vdd: Value = serde_json::from_slice(&out_dotdot.stdout).unwrap();
    assert_eq!(vdd["error_code"], "IN_REPO_CACHE_BLOCKED");
    assert!(!env.repo.join("cache_via_dotdot").exists());

    // 5. Dangling symlinked JEV_CACHE_DIR targeting inside --repo -> exit 12 IN_REPO_CACHE_BLOCKED
    let dangling_cache_link = env._tmp.path().join("dangling_cache_link");
    let dangling_cache_target = env.repo.join("dangling_cache_target");
    std::os::unix::fs::symlink(&dangling_cache_target, &dangling_cache_link).unwrap();
    let out_dangling_dir = env
        .base_cmd(&["locate", "--repo", &repo_s, "--goal", "retry_backoff", "--no-jev", "--json"])
        .env("JEV_CACHE_DIR", &dangling_cache_link)
        .output()
        .unwrap();
    assert_eq!(out_dangling_dir.status.code(), Some(12));
    let vdl: Value = serde_json::from_slice(&out_dangling_dir.stdout).unwrap();
    assert_eq!(vdl["error_code"], "IN_REPO_CACHE_BLOCKED");
    assert!(!dangling_cache_target.exists());

    // 6. Unresolvable intermediate parent (chmod 0o000) fails closed -> exit 12 IN_REPO_CACHE_BLOCKED
    if uid != 0 {
        let locked_parent = env._tmp.path().join("locked_cache_parent");
        fs::create_dir_all(&locked_parent).unwrap();
        fs::set_permissions(&locked_parent, fs::Permissions::from_mode(0o000)).unwrap();
        let _restore = PermRestoreGuard {
            path: locked_parent.clone(),
            mode: 0o755,
        };
        let locked_child_cache = locked_parent.join("sub_cache");
        let out_locked = env
            .base_cmd(&["locate", "--repo", &repo_s, "--goal", "retry_backoff", "--no-jev", "--json"])
            .env("JEV_CACHE_DIR", &locked_child_cache)
            .output()
            .unwrap();
        assert_eq!(out_locked.status.code(), Some(12));
        let vlock: Value = serde_json::from_slice(&out_locked.stdout).unwrap();
        assert_eq!(vlock["error_code"], "IN_REPO_CACHE_BLOCKED");
    }
}
