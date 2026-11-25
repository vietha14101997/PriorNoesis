use clap::Args;
use directories::BaseDirs;
use jev_core::git::GitSnapshot;
use jev_core::{now_unix_secs, ExitCode, Platform};
use jev_memory::{MemoryAnchor, MemoryShard, ShardKind, ShardScope, ShardStatus, TrustTier};
use jev_storage::{LockWaitBudget, StorageManager};
use jev_symbol::{AnchorId, AnchorState, LegacyV1Resolver};
use rusqlite::{params, TransactionBehavior};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Args, Default)]
pub struct MigrateArgs {
    #[arg(long = "from-v1", help = "Migrate v1.3.x JSONL memory & JSON anchors to v2.0 SQLite")]
    pub from_v1: bool,
    #[arg(long = "v1-memory-dir", help = "Override v1 ~/.cache/jev-memory directory")]
    pub v1_memory_dir: Option<PathBuf>,
    #[arg(long = "v1-anchor-dir", help = "Override v1 ~/.cache/jev-anchor directory")]
    pub v1_anchor_dir: Option<PathBuf>,
    #[arg(long = "dry-run")]
    pub dry_run: bool,
    #[arg(long = "no-python-bridge", help = "Disable optional python3 ast.dump bridge during migration")]
    pub no_python_bridge: bool,
    #[arg(long = "rollback", help = "Roll back a prior migration run_id")]
    pub rollback: Option<String>,
    #[arg(long = "export-v2", help = "Export post-cutover v2 shards to JSONL before downgrade")]
    pub export_v2: Option<PathBuf>,
}

pub fn handle_migrate(args: MigrateArgs) -> ExitCode {
    let storage = StorageManager::new(None);
    if let Some(run_id) = args.rollback {
        return run_rollback(&storage, &run_id, args.export_v2.as_deref());
    }
    if !args.from_v1 {
        eprintln!(
            "{}",
            json!({"ok": false, "error_code": "BAD_REQUEST", "message": "Specify --from-v1 or --rollback <run_id>."})
        );
        return ExitCode::BadRequest;
    }

    let home = BaseDirs::new()
        .map(|b| b.home_dir().to_path_buf())
        .unwrap_or_else(std::env::temp_dir);
    let v1_mem_dir = args
        .v1_memory_dir
        .unwrap_or_else(|| home.join(".cache").join("jev-memory"));
    let v1_anc_dir = args
        .v1_anchor_dir
        .unwrap_or_else(|| home.join(".cache").join("jev-anchor"));

    let now = now_unix_secs();
    let run_id = format!("mig_{}", (now * 1000.0) as u64);
    let backup_dir = storage.paths.backups_dir.join(&run_id);

    if !args.dry_run {
        if let Err(e) = jev_core::paths::ensure_private_dir(&backup_dir) {
            eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
            return ExitCode::BadRequest;
        }
        let _ = copy_dir_if_exists(&v1_mem_dir, &backup_dir.join("jev-memory"));
        let _ = copy_dir_if_exists(&v1_anc_dir, &backup_dir.join("jev-anchor"));
    }

    let mut sdb = match storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE) {
        Ok(db) => db,
        Err(e) => {
            eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
            return ExitCode::BadRequest;
        }
    };

    if !args.dry_run {
        let _ = sdb.conn().execute(
            "INSERT INTO migration_runs (run_id, source_version, backup_dir, status, summary_json, started_at)
             VALUES (?1, 'v1.3.x', ?2, 'in_progress', '{}', ?3)",
            params![&run_id, backup_dir.to_string_lossy().as_ref(), now],
        );
    }

    let resolver = LegacyV1Resolver::with_python_bridge(!args.no_python_bridge);
    let mut shards_migrated = 0usize;
    let mut shards_skipped = 0usize;
    let mut anchors_unavailable = 0usize;
    let mut capsules_migrated = 0usize;

    // 1. Migrate shards.jsonl across all v1 memory stores
    if v1_mem_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&v1_mem_dir) {
            for ent in entries.flatten() {
                let p = ent.path();
                if !p.is_dir() {
                    continue;
                }
                let shards_file = p.join("shards.jsonl");
                if !shards_file.is_file() {
                    continue;
                }
                let store_key = format!("v1::{}", p.file_name().and_then(|n| n.to_str()).unwrap_or("default"));
                if let Ok(raw) = fs::read_to_string(&shards_file) {
                    for line in raw.lines() {
                        let t = line.trim();
                        if t.is_empty() {
                            continue;
                        }
                        let Ok(obj) = serde_json::from_str::<Value>(t) else {
                            continue;
                        };
                        let Some(sid) = obj.get("id").and_then(|v| v.as_str()) else {
                            continue;
                        };
                        let already: bool = sdb
                            .conn()
                            .query_row(
                                "SELECT 1 FROM memory_shards WHERE id = ?1",
                                params![sid],
                                |_| Ok(true),
                            )
                            .unwrap_or(false);
                        if already {
                            shards_skipped += 1;
                            continue;
                        }
                        if args.dry_run {
                            shards_migrated += 1;
                            continue;
                        }

                        let kind = ShardKind::parse_strict(
                            obj.get("kind").and_then(|v| v.as_str()).unwrap_or("HIDDEN_INVARIANT"),
                        )
                        .unwrap_or(ShardKind::HiddenInvariant);
                        let scope = ShardScope::parse_strict(
                            obj.get("scope").and_then(|v| v.as_str()).unwrap_or("repository"),
                        )
                        .unwrap_or(ShardScope::Repository);
                        let trust = TrustTier::parse_lossy(
                            obj.get("trust").and_then(|v| v.as_str()).unwrap_or("TENTATIVE"),
                        );
                        let status = ShardStatus::parse_lossy(
                            obj.get("status").and_then(|v| v.as_str()).unwrap_or("active"),
                        );
                        let stmt_s = obj.get("statement").and_then(|v| v.as_str()).unwrap_or("");
                        let created = obj.get("created_at").and_then(|v| v.as_f64()).unwrap_or(now);
                        let updated = obj.get("updated_at").and_then(|v| v.as_f64()).unwrap_or(now);
                        let corr = obj.get("corroboration_count").and_then(|v| v.as_u64()).unwrap_or(1) as u32;

                        let mut anchors = Vec::new();
                        if let Some(arr) = obj.get("anchors").and_then(|v| v.as_array()) {
                            for (idx, a) in arr.iter().enumerate() {
                                let fp_rel = a.get("file").and_then(|v| v.as_str()).unwrap_or("");
                                let sym = a.get("symbol").and_then(|v| v.as_str()).map(|s| s.to_string());
                                let saved_fp = a.get("fingerprint").and_then(|v| v.as_str()).map(|s| s.to_string());
                                let bytes_opt = Path::new(fp_rel).is_file().then(|| fs::read(fp_rel).ok()).flatten();
                                let vstate = resolver.verify_anchor(
                                    Path::new(fp_rel),
                                    bytes_opt.as_deref(),
                                    sym.as_deref(),
                                    saved_fp.as_deref(),
                                );
                                if vstate == AnchorState::VerificationUnavailable {
                                    anchors_unavailable += 1;
                                }
                                anchors.push(MemoryAnchor {
                                    anchor_id: AnchorId::generate(&store_key, fp_rel, sym.as_deref(), idx).0,
                                    file_path: fp_rel.to_string(),
                                    symbol_name: sym,
                                    canonical_key: None,
                                    signature_hash: None,
                                    fp_v1_legacy: saved_fp,
                                    fp_v2_ast: None,
                                    last_state: vstate,
                                });
                            }
                        }

                        if let Ok(tx) = sdb.conn_mut().transaction_with_behavior(TransactionBehavior::Immediate) {
                            let _ = tx.execute(
                                "INSERT OR IGNORE INTO memory_shards
                                 (id, store_key, kind, statement, scope, trust, status, source_commit, recorded_branch,
                                  evidence_raw, evidence_meta_json, corroboration_count, version, superseded_by, created_at, updated_at)
                                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 1, ?13, ?14, ?15)",
                                params![
                                    sid,
                                    &store_key,
                                    kind.as_str(),
                                    stmt_s,
                                    scope.as_str(),
                                    trust.as_str(),
                                    status.as_str(),
                                    obj.get("source_commit").and_then(|v| v.as_str()),
                                    obj.get("recorded_branch").and_then(|v| v.as_str()),
                                    obj.get("evidence").and_then(|v| v.as_str()).unwrap_or("migrated_v1"),
                                    obj.get("evidence_meta").map(|v| v.to_string()).unwrap_or_else(|| "{}".to_string()),
                                    corr,
                                    obj.get("superseded_by").and_then(|v| v.as_str()),
                                    created,
                                    updated,
                                ],
                            );
                            for (idx, anc) in anchors.iter().enumerate() {
                                let last_s = serde_json::to_string(&anc.last_state)
                                    .unwrap_or_else(|_| "\"ANCHOR_UNCHANGED\"".to_string())
                                    .trim_matches('"')
                                    .to_string();
                                let _ = tx.execute(
                                    "INSERT OR IGNORE INTO memory_anchors
                                     (anchor_id, shard_id, anchor_idx, file_path, symbol_name, canonical_key, signature_hash, fp_v1_legacy, fp_v2_ast, last_state)
                                     VALUES (?1, ?2, ?3, ?4, ?5, NULL, NULL, ?6, NULL, ?7)",
                                    params![
                                        &anc.anchor_id,
                                        sid,
                                        idx as i64,
                                        &anc.file_path,
                                        &anc.symbol_name,
                                        &anc.fp_v1_legacy,
                                        last_s,
                                    ],
                                );
                            }
                            let _ = tx.commit();
                            shards_migrated += 1;
                        }
                    }
                }
            }
        }
    }

    // 2. Migrate v1 manual anchor_*.json
    if v1_anc_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&v1_anc_dir) {
            for ent in entries.flatten() {
                let p = ent.path();
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if !name.starts_with("anchor_") || !name.ends_with(".json") {
                    continue;
                }
                let Ok(raw) = fs::read_to_string(&p) else {
                    continue;
                };
                let Ok(obj) = serde_json::from_str::<Value>(&raw) else {
                    continue;
                };
                let scope_key = name.trim_end_matches(".json");
                let already: bool = sdb
                    .conn()
                    .query_row(
                        "SELECT 1 FROM anchor_capsules WHERE scope_key = ?1",
                        params![scope_key],
                        |_| Ok(true),
                    )
                    .unwrap_or(false);
                if already {
                    continue;
                }
                if args.dry_run {
                    capsules_migrated += 1;
                    continue;
                }
                let snap = obj.get("git_snapshot").cloned().unwrap_or_else(|| {
                    serde_json::to_value(GitSnapshot {
                        repo_root: String::new(),
                        state_key: String::new(),
                        branch: "main".to_string(),
                        head_sha: String::new(),
                        head_full_sha: String::new(),
                        dirty_count: 0,
                        sub_repos: Vec::new(),
                        is_direct_git: true,
                    })
                    .unwrap_or_default()
                });
                let repo_root = snap.get("repo_root").and_then(|v| v.as_str()).unwrap_or("");
                let state_key = snap.get("state_key").and_then(|v| v.as_str()).unwrap_or(scope_key);
                let _ = sdb.conn().execute(
                    "INSERT OR IGNORE INTO anchor_capsules
                     (scope_key, platform, repo_root, worktree_id, branch, task_id, session_id, role,
                      handoff, needs_reinject, revision, source_kind, capsule_json, rendered_markdown,
                      git_snapshot_json, jev_audit_json, injected_sessions, saved_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
                    params![
                        scope_key,
                        Platform::Cli.as_str(),
                        repo_root,
                        state_key,
                        snap.get("branch").and_then(|v| v.as_str()),
                        obj.get("task_id").and_then(|v| v.as_str()),
                        obj.get("session_id").and_then(|v| v.as_str()),
                        obj.get("agent_role").and_then(|v| v.as_str()),
                        if obj.get("handoff_ready").and_then(|v| v.as_bool()) == Some(true) { 1 } else { 0 },
                        if obj.get("needs_reinject").and_then(|v| v.as_bool()) == Some(true) { 1 } else { 0 },
                        obj.get("revision").and_then(|v| v.as_i64()).unwrap_or(1),
                        obj.get("source_kind").and_then(|v| v.as_str()).unwrap_or("migrated_v1"),
                        obj.get("capsule").map(|v| v.to_string()).unwrap_or_else(|| "{}".to_string()),
                        obj.get("rendered_markdown").and_then(|v| v.as_str()).unwrap_or(""),
                        snap.to_string(),
                        obj.get("jev_audit").map(|v| v.to_string()).unwrap_or_else(|| "{}".to_string()),
                        obj.get("injected_sessions").map(|v| v.to_string()).unwrap_or_else(|| "[]".to_string()),
                        obj.get("saved_at").and_then(|v| v.as_f64()).unwrap_or(now),
                    ],
                );
                capsules_migrated += 1;
            }
        }
    }

    let summary = json!({
        "shards_migrated": shards_migrated,
        "shards_skipped": shards_skipped,
        "anchors_unavailable": anchors_unavailable,
        "capsules_migrated": capsules_migrated,
        "dry_run": args.dry_run,
    });
    if !args.dry_run {
        let finished = now_unix_secs();
        let _ = sdb.conn().execute(
            "UPDATE migration_runs SET status = 'completed', summary_json = ?2, finished_at = ?3 WHERE run_id = ?1",
            params![&run_id, summary.to_string(), finished],
        );
    }

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "ok": true,
            "run_id": run_id,
            "backup_dir": backup_dir,
            "summary": summary,
        }))
        .unwrap_or_default()
    );
    ExitCode::Ok
}

fn run_rollback(storage: &StorageManager, run_id: &str, export_v2: Option<&Path>) -> ExitCode {
    let sdb = match storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE) {
        Ok(db) => db,
        Err(e) => {
            eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
            return ExitCode::BadRequest;
        }
    };
    let row: Option<(String, String, Option<f64>)> = sdb
        .conn()
        .query_row(
            "SELECT backup_dir, status, finished_at FROM migration_runs WHERE run_id = ?1",
            params![run_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .ok();
    let Some((backup_dir, _status, finished_at)) = row else {
        eprintln!(
            "{}",
            json!({"ok": false, "error_code": "NOT_FOUND", "message": format!("Migration run '{run_id}' not found.")})
        );
        return ExitCode::BadRequest;
    };

    let cutoff = finished_at.unwrap_or(0.0);
    let new_v2_shards: i64 = sdb
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM memory_shards WHERE created_at > ?1 OR updated_at > ?1",
            params![cutoff],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let new_v2_capsules: i64 = sdb
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM anchor_capsules WHERE saved_at > ?1",
            params![cutoff],
            |r| r.get(0),
        )
        .unwrap_or(0);

    let post_cutover = new_v2_shards > 0 || new_v2_capsules > 0;
    if post_cutover {
        // Post-cutover downgrade safety (ADR-004): MUST run SQLite Online Backup API + export v2 data!
        let snap_path = storage
            .paths
            .backups_dir
            .join(format!("{run_id}_post_cutover.sqlite"));
        if let Err(e) = sdb.online_backup(&snap_path) {
            eprintln!("{}", json!({"ok": false, "message": format!("Online backup failed: {e}")}));
            return ExitCode::BadRequest;
        }
        let Some(exp_path) = export_v2 else {
            eprintln!(
                "{}",
                json!({
                    "ok": false,
                    "error_code": "POST_CUTOVER_EXPORT_REQUIRED",
                    "online_backup": snap_path,
                    "message": "New v2 data exists after cutover. Pass --export-v2 <path> to preserve new v2 shards before downgrade."
                })
            );
            return ExitCode::BadRequest;
        };
        let mut lines = Vec::new();
        if let Ok(mut stmt) = sdb
            .conn()
            .prepare("SELECT id, store_key, kind, statement, scope, trust, status FROM memory_shards")
        {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "store_key": r.get::<_, String>(1)?,
                    "kind": r.get::<_, String>(2)?,
                    "statement": r.get::<_, String>(3)?,
                    "scope": r.get::<_, String>(4)?,
                    "trust": r.get::<_, String>(5)?,
                    "status": r.get::<_, String>(6)?,
                })
                .to_string())
            }) {
                for l in rows.flatten() {
                    lines.push(l);
                }
            }
        }
        if let Err(e) = fs::write(exp_path, lines.join("\n") + if lines.is_empty() { "" } else { "\n" }) {
            eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
            return ExitCode::BadRequest;
        }
        let _ = sdb.conn().execute(
            "UPDATE migration_runs SET status = 'rolled_back' WHERE run_id = ?1",
            params![run_id],
        );
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "mode": "post_cutover_safe_downgrade",
                "run_id": run_id,
                "online_backup": snap_path,
                "exported_v2": exp_path,
                "backup_dir": backup_dir,
            }))
            .unwrap_or_default()
        );
        return ExitCode::Ok;
    }

    let _ = sdb.conn().execute(
        "UPDATE migration_runs SET status = 'rolled_back' WHERE run_id = ?1",
        params![run_id],
    );
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "ok": true,
            "mode": "pre_cutover_rollback",
            "run_id": run_id,
            "backup_dir": backup_dir,
        }))
        .unwrap_or_default()
    );
    ExitCode::Ok
}

fn copy_dir_if_exists(src: &Path, dst: &Path) -> std::io::Result<()> {
    if !src.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(dst)?;
    for ent in fs::read_dir(src)? {
        let ent = ent?;
        let sp = ent.path();
        let dp = dst.join(ent.file_name());
        if sp.is_dir() {
            copy_dir_if_exists(&sp, &dp)?;
        } else if sp.is_file() {
            fs::copy(&sp, &dp)?;
        }
    }
    Ok(())
}

#[allow(dead_code)]
fn _unused_placeholder(_: MemoryShard) {}
