use clap::Args;
use directories::BaseDirs;
use priornoesis_core::git::{discover_child_git_repos, resolve_store_context, StoreContext};
use priornoesis_core::{now_unix_secs, ExitCode, Platform};
use priornoesis_memory::store::bump_revision;
use priornoesis_memory::{MemoryAnchor, ShardKind, ShardScope, ShardStatus, TrustTier};
use priornoesis_storage::{LockWaitBudget, MigrationPreviewState, StateDb, StorageManager};
use priornoesis_graph::UnifiedSymbolResolver;
use priornoesis_symbol::{AnchorId, AnchorResolver, AnchorState, AnchorVerifyInput, SymbolKey};
use rusqlite::{params, TransactionBehavior};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Args, Default)]
pub struct MigrateArgs {
    #[arg(long = "from-v1", help = "Migrate v1.3.x JSONL memory & JSON anchors to v2.0 SQLite")]
    pub from_v1: bool,
    #[arg(short = 'r', long = "repo", help = "Repository path(s) to match legacy store digests")]
    pub repo: Vec<PathBuf>,
    #[arg(
        long = "map-store",
        help = "Explicit mapping <legacy_dir>=<repo_path> for moved/renamed repositories"
    )]
    pub map_store: Vec<String>,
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
        .clone()
        .unwrap_or_else(|| home.join(".cache").join("jev-memory"));
    let v1_anc_dir = args
        .v1_anchor_dir
        .clone()
        .unwrap_or_else(|| home.join(".cache").join("jev-anchor"));

    let legacy_dir_map = match build_legacy_dir_map(&args.repo, &args.map_store, &v1_anc_dir) {
        Ok(m) => m,
        Err(msg) => {
            eprintln!("{}", json!({"ok": false, "error_code": "BAD_REQUEST", "message": msg}));
            return ExitCode::BadRequest;
        }
    };

    if args.dry_run {
        return run_migrate_dry_run(&storage, &v1_mem_dir, &v1_anc_dir, &legacy_dir_map);
    }

    let now = now_unix_secs();
    let run_id = format!("mig_{}", (now * 1000.0) as u64);
    let backup_dir = storage.paths.backups_dir.join(&run_id);

    if let Err(e) = priornoesis_core::paths::ensure_private_dir(&backup_dir) {
        eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
        return ExitCode::BadRequest;
    }
    if let Err(e) = copy_dir_if_exists(&v1_mem_dir, &backup_dir.join("jev-memory")) {
        eprintln!("{}", json!({"ok": false, "message": format!("Failed backing up v1 memory dir: {e}")}));
        return ExitCode::BadRequest;
    }
    if let Err(e) = copy_dir_if_exists(&v1_anc_dir, &backup_dir.join("jev-anchor")) {
        eprintln!("{}", json!({"ok": false, "message": format!("Failed backing up v1 anchor dir: {e}")}));
        return ExitCode::BadRequest;
    }

    let mut sdb = match storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE) {
        Ok(db) => db,
        Err(e) => {
            eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
            return ExitCode::BadRequest;
        }
    };

    if let Err(e) = sdb.online_backup(&backup_dir.join("pre_migration_state.sqlite")) {
        eprintln!(
            "{}",
            json!({"ok": false, "message": format!("Pre-migration state.sqlite backup failed: {e}")})
        );
        return ExitCode::BadRequest;
    }
    if let Err(e) = sdb.conn().execute(
        "INSERT INTO migration_runs (run_id, source_version, backup_dir, status, summary_json, started_at)
         VALUES (?1, 'v1.3.x', ?2, 'in_progress', '{}', ?3)",
        params![&run_id, backup_dir.to_string_lossy().as_ref(), now],
    ) {
        eprintln!("{}", json!({"ok": false, "message": format!("Failed recording migration run: {e}")}));
        return ExitCode::BadRequest;
    }

    match run_migrate_inner(
        &mut sdb,
        &run_id,
        &v1_mem_dir,
        &v1_anc_dir,
        &legacy_dir_map,
        args.no_python_bridge,
        now,
    ) {
        Ok(summary) => {
            let finished = now_unix_secs();
            if let Err(e) = sdb.conn().execute(
                "UPDATE migration_runs SET status = 'completed', summary_json = ?2, finished_at = ?3 WHERE run_id = ?1",
                params![&run_id, summary.to_string(), finished],
            ) {
                eprintln!(
                    "{}",
                    json!({"ok": false, "message": format!("Failed finalizing migration run: {e}")})
                );
                return ExitCode::BadRequest;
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
        Err(err_msg) => {
            let finished = now_unix_secs();
            let fail_json = json!({
                "error": err_msg,
                "v1_memory_dir": v1_mem_dir,
                "v1_anchor_dir": v1_anc_dir,
            })
            .to_string();
            let _ = sdb.conn().execute(
                "UPDATE migration_runs SET status = 'failed', summary_json = ?2, finished_at = ?3 WHERE run_id = ?1",
                params![&run_id, fail_json, finished],
            );
            eprintln!(
                "{}",
                json!({
                    "ok": false,
                    "error_code": "MIGRATION_FAILED",
                    "run_id": run_id,
                    "backup_dir": backup_dir,
                    "message": err_msg,
                })
            );
            ExitCode::BadRequest
        }
    }
}

const MAX_DRY_RUN_FIELD_WARNINGS: usize = 25;

fn push_dry_run_warning(
    warnings: &mut Vec<String>,
    truncated: &mut bool,
    record_had_warning: &mut bool,
    msg: String,
) {
    *record_had_warning = true;
    if warnings.len() < MAX_DRY_RUN_FIELD_WARNINGS {
        warnings.push(msg);
    } else {
        *truncated = true;
    }
}

fn scan_v1_dry_run_sources(
    v1_mem_dir: &Path,
    v1_anc_dir: &Path,
    legacy_dir_map: &HashMap<String, StoreContext>,
) -> Result<DryRunSourceScan, String> {
    let mut shard_entries: Vec<(String, String, Option<PathBuf>)> = Vec::new();
    let mut capsule_keys: Vec<String> = Vec::new();
    let mut unmapped_anchors_count = 0usize;
    let mut mapped_anchors_unverified = 0usize;
    let mut anchors_field_malformed = false;
    let mut unmapped_stores: BTreeSet<String> = BTreeSet::new();
    let mut source_records_with_invalid_fields = 0usize;
    let mut source_field_warnings: Vec<String> = Vec::new();
    let mut source_field_warnings_truncated = false;

    if v1_mem_dir.is_dir() {
        let mut dir_paths = Vec::new();
        for ent in fs::read_dir(v1_mem_dir)
            .map_err(|e| format!("Failed reading v1 memory dir {}: {e}", v1_mem_dir.display()))?
        {
            let ent = ent.map_err(|e| format!("Failed reading v1 memory entry: {e}"))?;
            dir_paths.push(ent.path());
        }
        dir_paths.sort();
        for p in dir_paths {
            if !p.is_dir() {
                continue;
            }
            let shards_file = p.join("shards.jsonl");
            if !shards_file.is_file() {
                continue;
            }
            let dir_name = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("default")
                .to_string();
            let (store_key, code_root_opt) = match legacy_dir_map.get(&dir_name) {
                Some(ctx) => (ctx.store_key.clone(), Some(ctx.effective_code_root.clone())),
                None => {
                    unmapped_stores.insert(dir_name.clone());
                    (format!("unmapped::v1::{dir_name}"), None)
                }
            };
            let raw = fs::read_to_string(&shards_file)
                .map_err(|e| format!("Failed reading {}: {e}", shards_file.display()))?;
            for (line_idx, line) in raw.lines().enumerate() {
                let t = line.trim();
                if t.is_empty() {
                    continue;
                }
                let obj = serde_json::from_str::<Value>(t).map_err(|e| {
                    format!(
                        "Malformed JSONL in {} line {}: {e}",
                        shards_file.display(),
                        line_idx + 1
                    )
                })?;
                let sid = obj
                    .get("id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        format!(
                            "Missing 'id' in {} line {}",
                            shards_file.display(),
                            line_idx + 1
                        )
                    })?
                    .to_string();

                let mut had_warn = false;
                let loc = format!("{}:{}", shards_file.display(), line_idx + 1);
                if sid.trim().is_empty() {
                    push_dry_run_warning(
                        &mut source_field_warnings,
                        &mut source_field_warnings_truncated,
                        &mut had_warn,
                        format!("{loc}: empty or whitespace shard 'id'"),
                    );
                }
                match obj.get("kind") {
                    Some(v) => match v.as_str() {
                        Some(ks) => {
                            if ShardKind::parse_strict(ks).is_err() {
                                push_dry_run_warning(
                                    &mut source_field_warnings,
                                    &mut source_field_warnings_truncated,
                                    &mut had_warn,
                                    format!("{loc} ({sid}): invalid shard 'kind' value '{ks}'"),
                                );
                            }
                        }
                        None => push_dry_run_warning(
                            &mut source_field_warnings,
                            &mut source_field_warnings_truncated,
                            &mut had_warn,
                            format!("{loc} ({sid}): non-string shard 'kind'"),
                        ),
                    },
                    None => push_dry_run_warning(
                        &mut source_field_warnings,
                        &mut source_field_warnings_truncated,
                        &mut had_warn,
                        format!("{loc} ({sid}): missing shard 'kind'"),
                    ),
                }
                if let Some(v) = obj.get("scope") {
                    match v.as_str() {
                        Some(ss) => {
                            if ShardScope::parse_strict(ss).is_err() {
                                push_dry_run_warning(
                                    &mut source_field_warnings,
                                    &mut source_field_warnings_truncated,
                                    &mut had_warn,
                                    format!("{loc} ({sid}): invalid shard 'scope' value '{ss}'"),
                                );
                            }
                        }
                        None => push_dry_run_warning(
                            &mut source_field_warnings,
                            &mut source_field_warnings_truncated,
                            &mut had_warn,
                            format!("{loc} ({sid}): non-string shard 'scope'"),
                        ),
                    }
                }
                if let Some(v) = obj.get("trust") {
                    match v.as_str() {
                        Some(ts)
                            if matches!(
                                ts.trim(),
                                "TENTATIVE"
                                    | "REFERENCE_CONFIRMED"
                                    | "OWNER_CONFIRMED"
                                    | "EVIDENCE_VERIFIED"
                            ) => {}
                        _ => push_dry_run_warning(
                            &mut source_field_warnings,
                            &mut source_field_warnings_truncated,
                            &mut had_warn,
                            format!("{loc} ({sid}): invalid or unrecognized shard 'trust'"),
                        ),
                    }
                }
                if let Some(v) = obj.get("status") {
                    match v.as_str() {
                        Some(st_s)
                            if matches!(
                                st_s.trim(),
                                "active" | "superseded" | "archived" | "forgotten"
                            ) => {}
                        _ => push_dry_run_warning(
                            &mut source_field_warnings,
                            &mut source_field_warnings_truncated,
                            &mut had_warn,
                            format!("{loc} ({sid}): invalid or unrecognized shard 'status'"),
                        ),
                    }
                }
                match obj.get("statement").and_then(|v| v.as_str()) {
                    Some(st) if !st.trim().is_empty() => {}
                    _ => push_dry_run_warning(
                        &mut source_field_warnings,
                        &mut source_field_warnings_truncated,
                        &mut had_warn,
                        format!("{loc} ({sid}): missing, non-string, or empty 'statement'"),
                    ),
                }
                for tfld in ["created_at", "updated_at"] {
                    if let Some(v) = obj.get(tfld) {
                        if !v.as_f64().is_some_and(f64::is_finite) {
                            push_dry_run_warning(
                                &mut source_field_warnings,
                                &mut source_field_warnings_truncated,
                                &mut had_warn,
                                format!("{loc} ({sid}): non-finite or non-numeric '{tfld}'"),
                            );
                        }
                    }
                }
                if let Some(v) = obj.get("corroboration_count") {
                    if v.as_u64().is_none() {
                        push_dry_run_warning(
                            &mut source_field_warnings,
                            &mut source_field_warnings_truncated,
                            &mut had_warn,
                            format!("{loc} ({sid}): invalid non-integer 'corroboration_count'"),
                        );
                    }
                }
                if let Some(anc_val) = obj.get("anchors") {
                    match anc_val.as_array() {
                        Some(arr) => {
                            let mut all_items_ok = true;
                            for (a_idx, item) in arr.iter().enumerate() {
                                let Some(a_obj) = item.as_object() else {
                                    all_items_ok = false;
                                    anchors_field_malformed = true;
                                    push_dry_run_warning(
                                        &mut source_field_warnings,
                                        &mut source_field_warnings_truncated,
                                        &mut had_warn,
                                        format!("{loc} ({sid}): anchors[{a_idx}] is not a JSON object"),
                                    );
                                    continue;
                                };
                                match a_obj.get("file").and_then(|v| v.as_str()) {
                                    Some(fp) if !fp.trim().is_empty() => {}
                                    _ => {
                                        all_items_ok = false;
                                        anchors_field_malformed = true;
                                        push_dry_run_warning(
                                            &mut source_field_warnings,
                                            &mut source_field_warnings_truncated,
                                            &mut had_warn,
                                            format!("{loc} ({sid}): anchors[{a_idx}].file is missing or empty"),
                                        );
                                    }
                                }
                                for opt_key in ["symbol", "fingerprint"] {
                                    if let Some(ov) = a_obj.get(opt_key) {
                                        if !ov.is_null() && !ov.is_string() {
                                            anchors_field_malformed = true;
                                            push_dry_run_warning(
                                                &mut source_field_warnings,
                                                &mut source_field_warnings_truncated,
                                                &mut had_warn,
                                                format!("{loc} ({sid}): anchors[{a_idx}].{opt_key} must be string or null"),
                                            );
                                        }
                                    }
                                }
                            }
                            if all_items_ok {
                                if code_root_opt.is_none() {
                                    unmapped_anchors_count += arr.len();
                                } else {
                                    mapped_anchors_unverified += arr.len();
                                }
                            }
                        }
                        None => {
                            anchors_field_malformed = true;
                            push_dry_run_warning(
                                &mut source_field_warnings,
                                &mut source_field_warnings_truncated,
                                &mut had_warn,
                                format!("{loc} ({sid}): 'anchors' is not a JSON array"),
                            );
                        }
                    }
                }
                if had_warn {
                    source_records_with_invalid_fields += 1;
                }
                shard_entries.push((sid, store_key.clone(), code_root_opt.clone()));
            }
        }
    }

    if v1_anc_dir.is_dir() {
        let mut paths = Vec::new();
        for ent in fs::read_dir(v1_anc_dir)
            .map_err(|e| format!("Failed reading v1 anchor dir {}: {e}", v1_anc_dir.display()))?
        {
            let ent = ent.map_err(|e| format!("Failed reading v1 anchor entry: {e}"))?;
            paths.push(ent.path());
        }
        paths.sort();
        for p in paths {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !name.starts_with("anchor_") || !name.ends_with(".json") {
                continue;
            }
            let raw = fs::read_to_string(&p)
                .map_err(|e| format!("Failed reading {}: {e}", p.display()))?;
            let obj = serde_json::from_str::<Value>(&raw)
                .map_err(|e| format!("Malformed JSON in {}: {e}", p.display()))?;
            if let Some(snap_val) = obj.get("git_snapshot") {
                if !snap_val.is_null() && !snap_val.is_object() {
                    return Err(format!(
                        "Invalid git_snapshot type in {}: expected JSON object or null, got {snap_val}",
                        p.display()
                    ));
                }
            }
            let mut had_warn = false;
            let loc = p.display().to_string();
            if !obj.is_object() {
                push_dry_run_warning(
                    &mut source_field_warnings,
                    &mut source_field_warnings_truncated,
                    &mut had_warn,
                    format!("{loc}: top-level anchor JSON is not an object"),
                );
            } else {
                match obj.get("capsule") {
                    Some(v) if v.is_object() => {}
                    _ => push_dry_run_warning(
                        &mut source_field_warnings,
                        &mut source_field_warnings_truncated,
                        &mut had_warn,
                        format!("{loc}: missing or non-object 'capsule'"),
                    ),
                }
                if let Some(v) = obj.get("saved_at") {
                    if !v.as_f64().is_some_and(f64::is_finite) {
                        push_dry_run_warning(
                            &mut source_field_warnings,
                            &mut source_field_warnings_truncated,
                            &mut had_warn,
                            format!("{loc}: non-finite or non-numeric 'saved_at'"),
                        );
                    }
                }
                if let Some(v) = obj.get("revision") {
                    if v.as_i64().is_none() {
                        push_dry_run_warning(
                            &mut source_field_warnings,
                            &mut source_field_warnings_truncated,
                            &mut had_warn,
                            format!("{loc}: non-integer 'revision'"),
                        );
                    }
                }
                for bfld in ["handoff_ready", "needs_reinject"] {
                    if let Some(v) = obj.get(bfld) {
                        if !v.is_boolean() {
                            push_dry_run_warning(
                                &mut source_field_warnings,
                                &mut source_field_warnings_truncated,
                                &mut had_warn,
                                format!("{loc}: non-boolean '{bfld}'"),
                            );
                        }
                    }
                }
                if let Some(v) = obj.get("injected_sessions") {
                    if !v.is_array() {
                        push_dry_run_warning(
                            &mut source_field_warnings,
                            &mut source_field_warnings_truncated,
                            &mut had_warn,
                            format!("{loc}: non-array 'injected_sessions'"),
                        );
                    }
                }
                if let Some(v) = obj.get("jev_audit") {
                    if !v.is_object() {
                        push_dry_run_warning(
                            &mut source_field_warnings,
                            &mut source_field_warnings_truncated,
                            &mut had_warn,
                            format!("{loc}: non-object 'jev_audit'"),
                        );
                    }
                }
                if let Some(snap_map) = obj.get("git_snapshot").and_then(|v| v.as_object()) {
                    for sf in ["repo_root", "state_key", "branch"] {
                        if let Some(sv) = snap_map.get(sf) {
                            if !sv.is_null() && !sv.is_string() {
                                push_dry_run_warning(
                                    &mut source_field_warnings,
                                    &mut source_field_warnings_truncated,
                                    &mut had_warn,
                                    format!("{loc}: git_snapshot.{sf} must be string or null"),
                                );
                            }
                        }
                    }
                }
            }
            if had_warn {
                source_records_with_invalid_fields += 1;
            }
            capsule_keys.push(name.trim_end_matches(".json").to_string());
        }
    }

    Ok(DryRunSourceScan {
        shard_entries,
        capsule_keys,
        unmapped_anchors_count,
        mapped_anchors_unverified,
        anchors_field_malformed,
        unmapped_stores,
        source_records_with_invalid_fields,
        source_field_warnings,
        source_field_warnings_truncated,
    })
}

struct DryRunSourceScan {
    shard_entries: Vec<(String, String, Option<PathBuf>)>,
    capsule_keys: Vec<String>,
    unmapped_anchors_count: usize,
    mapped_anchors_unverified: usize,
    anchors_field_malformed: bool,
    unmapped_stores: BTreeSet<String>,
    source_records_with_invalid_fields: usize,
    source_field_warnings: Vec<String>,
    source_field_warnings_truncated: bool,
}

fn run_migrate_dry_run(
    storage: &StorageManager,
    v1_mem_dir: &Path,
    v1_anc_dir: &Path,
    legacy_dir_map: &HashMap<String, StoreContext>,
) -> ExitCode {
    let preview_state = storage.inspect_state_db_for_migration_preview(LockWaitBudget::DEFAULT_RECALL);
    let scan = match scan_v1_dry_run_sources(v1_mem_dir, v1_anc_dir, legacy_dir_map) {
        Ok(s) => s,
        Err(err_msg) => {
            eprintln!(
                "{}",
                json!({
                    "ok": false,
                    "error_code": "MIGRATION_FAILED",
                    "dry_run": true,
                    "run_id": Value::Null,
                    "backup_dir": Value::Null,
                    "message": err_msg,
                })
            );
            return ExitCode::BadRequest;
        }
    };

    let source_shards_found = scan.shard_entries.len();
    let source_capsules_found = scan.capsule_keys.len();
    let source_field_validation_ok = scan.source_records_with_invalid_fields == 0;
    let anchors_unavailable_json = if scan.mapped_anchors_unverified > 0 || scan.anchors_field_malformed {
        Value::Null
    } else {
        json!(scan.unmapped_anchors_count)
    };
    let validated_inputs = json!([
        "jsonl_syntax",
        "shard_id_presence",
        "shard_metadata_fields",
        "anchor_json_syntax",
        "git_snapshot_type",
        "capsule_metadata_fields",
        "store_mapping_resolution",
        "existing_db_id_and_scope_key_lookup"
    ]);
    let unvalidated_operations = json!([
        "rw_schema_upgrade_to_v5",
        "pre_migration_backup_io",
        "sqlite_write_locks_and_constraints",
        "symbol_resolver_anchor_verification",
        "downstream_v2_record_decoding"
    ]);

    let (
        existing_state_status,
        existing_state_consistency,
        existing_schema_version,
        schema_upgrade_needed,
        preview_access_mode,
        mut known_shards,
        mut known_capsules,
    ) = match preview_state {
        MigrationPreviewState::Absent => (
            "absent",
            "absent",
            None::<i64>,
            true,
            "none",
            HashMap::<String, String>::new(),
            HashSet::<String>::new(),
        ),
        MigrationPreviewState::Inspected(snap) => (
            "inspected_readonly",
            snap.snapshot_consistency,
            Some(snap.schema_version),
            snap.schema_version < 5,
            snap.access_mode,
            snap.existing_shards,
            snap.existing_capsules,
        ),
        MigrationPreviewState::Unavailable { reason, detail } => {
            let reason_val = serde_json::to_value(reason).unwrap_or_else(|_| json!("unknown"));
            eprintln!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": false,
                    "error_code": "PREVIEW_EXISTING_STATE_UNAVAILABLE",
                    "dry_run": true,
                    "run_id": Value::Null,
                    "backup_dir": Value::Null,
                    "message": format!("Cannot produce conditional migration preview plan because existing state.sqlite could not be inspected read-only: {detail}"),
                    "summary": {
                        "dry_run": true,
                        "forecast_exact": false,
                        "migration_success_guaranteed": false,
                        "forecast_kind": "unavailable_existing_state",
                        "existing_state_status": "unavailable",
                        "existing_state_consistency": "unavailable",
                        "existing_state_reason": reason_val,
                        "existing_state_detail": detail,
                        "existing_schema_version": Value::Null,
                        "schema_upgrade_needed": Value::Null,
                        "preview_access_mode": Value::Null,
                        "source_shards_found": source_shards_found,
                        "source_capsules_found": source_capsules_found,
                        "shards_migrated": Value::Null,
                        "shards_skipped": Value::Null,
                        "shards_rebound": Value::Null,
                        "anchors_unavailable": anchors_unavailable_json,
                        "anchors_unavailable_known_minimum": scan.unmapped_anchors_count,
                        "anchors_unverified_count": scan.mapped_anchors_unverified,
                        "capsules_migrated": Value::Null,
                        "capsules_skipped": Value::Null,
                        "unmapped_stores": scan.unmapped_stores.into_iter().collect::<Vec<_>>(),
                        "affected_store_keys": Vec::<String>::new(),
                        "migrated_shard_ids": Vec::<String>::new(),
                        "migrated_capsule_keys": Vec::<String>::new(),
                        "source_field_validation_ok": source_field_validation_ok,
                        "source_records_with_invalid_fields": scan.source_records_with_invalid_fields,
                        "source_field_warnings": scan.source_field_warnings,
                        "source_field_warnings_truncated": scan.source_field_warnings_truncated,
                        "validated_inputs": validated_inputs,
                        "unvalidated_operations": unvalidated_operations,
                        "v1_memory_dir": v1_mem_dir,
                        "v1_anchor_dir": v1_anc_dir,
                    }
                }))
                .unwrap_or_default()
            );
            return ExitCode::BadRequest;
        }
    };

    let mut shards_migrated = 0usize;
    let mut shards_skipped = 0usize;
    let mut shards_rebound = 0usize;
    for (sid, store_key, code_root_opt) in scan.shard_entries {
        if let Some(prev_sk) = known_shards.get(&sid).cloned() {
            if prev_sk.starts_with("unmapped::v1::") && code_root_opt.is_some() {
                shards_rebound += 1;
                known_shards.insert(sid, store_key);
                continue;
            }
            shards_skipped += 1;
            continue;
        }
        shards_migrated += 1;
        known_shards.insert(sid, store_key);
    }

    let mut capsules_migrated = 0usize;
    let mut capsules_skipped = 0usize;
    for scope_key in scan.capsule_keys {
        if known_capsules.contains(&scope_key) {
            capsules_skipped += 1;
        } else {
            capsules_migrated += 1;
            known_capsules.insert(scope_key);
        }
    }

    let forecast_kind = if source_field_validation_ok {
        "conditional_source_scan_plan"
    } else {
        "conditional_source_scan_plan_with_field_warnings"
    };

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "ok": true,
            "dry_run": true,
            "run_id": Value::Null,
            "backup_dir": Value::Null,
            "summary": {
                "shards_migrated": shards_migrated,
                "shards_skipped": shards_skipped,
                "shards_rebound": shards_rebound,
                "anchors_unavailable": anchors_unavailable_json,
                "anchors_unavailable_known_minimum": scan.unmapped_anchors_count,
                "anchors_unverified_count": scan.mapped_anchors_unverified,
                "capsules_migrated": capsules_migrated,
                "capsules_skipped": capsules_skipped,
                "unmapped_stores": scan.unmapped_stores.into_iter().collect::<Vec<_>>(),
                "affected_store_keys": Vec::<String>::new(),
                "migrated_shard_ids": Vec::<String>::new(),
                "migrated_capsule_keys": Vec::<String>::new(),
                "v1_memory_dir": v1_mem_dir,
                "v1_anchor_dir": v1_anc_dir,
                "dry_run": true,
                "forecast_exact": false,
                "migration_success_guaranteed": false,
                "forecast_kind": forecast_kind,
                "existing_state_status": existing_state_status,
                "existing_state_consistency": existing_state_consistency,
                "existing_schema_version": existing_schema_version,
                "schema_upgrade_needed": schema_upgrade_needed,
                "preview_access_mode": preview_access_mode,
                "source_shards_found": source_shards_found,
                "source_capsules_found": source_capsules_found,
                "source_field_validation_ok": source_field_validation_ok,
                "source_records_with_invalid_fields": scan.source_records_with_invalid_fields,
                "source_field_warnings": scan.source_field_warnings,
                "source_field_warnings_truncated": scan.source_field_warnings_truncated,
                "validated_inputs": validated_inputs,
                "unvalidated_operations": unvalidated_operations,
            }
        }))
        .unwrap_or_default()
    );
    ExitCode::Ok
}

fn build_legacy_dir_map(
    explicit_repos: &[PathBuf],
    map_store_args: &[String],
    v1_anc_dir: &Path,
) -> Result<HashMap<String, StoreContext>, String> {
    let mut map = HashMap::new();
    let mut register_repo = |cand: &Path| {
        if !cand.exists() {
            return;
        }
        let ctx = resolve_store_context(cand);
        let prefix = if ctx.store_key.starts_with("git::") {
            "repo_"
        } else {
            "dir_"
        };
        let dir_key = format!("{prefix}{}", ctx.store_digest);
        map.entry(dir_key).or_insert(ctx);
    };

    if let Ok(cwd) = std::env::current_dir() {
        register_repo(&cwd);
        for (_, child) in discover_child_git_repos(&cwd, 2) {
            register_repo(&child);
        }
    }
    if v1_anc_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(v1_anc_dir) {
            for ent in entries.flatten() {
                let p = ent.path();
                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    if name.starts_with("anchor_") && name.ends_with(".json") {
                        if let Ok(raw) = fs::read_to_string(&p) {
                            if let Ok(obj) = serde_json::from_str::<Value>(&raw) {
                                if let Some(rr) = obj
                                    .get("git_snapshot")
                                    .and_then(|g| g.get("repo_root"))
                                    .and_then(|v| v.as_str())
                                {
                                    let rpath = Path::new(rr);
                                    if rpath.exists() {
                                        register_repo(rpath);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    for r in explicit_repos {
        if !r.exists() {
            return Err(format!("--repo path '{}' does not exist.", r.display()));
        }
        register_repo(r);
    }
    for spec in map_store_args {
        let Some((legacy_dir, repo_str)) = spec.split_once('=') else {
            return Err(format!(
                "Invalid --map-store '{spec}': expected <legacy_dir>=<repo_path>."
            ));
        };
        let ldir = legacy_dir.trim();
        let rpath = Path::new(repo_str.trim());
        if ldir.is_empty() || !rpath.exists() {
            return Err(format!(
                "Invalid --map-store '{spec}': legacy dir must be non-empty and repo path must exist."
            ));
        }
        let ctx = resolve_store_context(rpath);
        map.insert(ldir.to_string(), ctx);
    }
    Ok(map)
}

struct RebindAnchorRow {
    anchor_id: String,
    file_path: String,
    symbol_name: Option<String>,
    fp_v1_legacy: Option<String>,
    last_state: String,
    canonical_key: Option<String>,
    signature_hash: Option<String>,
    fp_v2_ast: Option<String>,
}

fn parse_optional_journal_text<'a>(
    obj: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<Option<&'a str>>, String> {
    match obj.get(key) {
        None => Ok(None),
        Some(Value::Null) => Ok(Some(None)),
        Some(Value::String(s)) => Ok(Some(Some(s.as_str()))),
        Some(other) => Err(format!(
            "Invalid journal type for '{key}': expected string or null, got {other}"
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_migrate_inner(
    sdb: &mut StateDb,
    run_id: &str,
    v1_mem_dir: &Path,
    v1_anc_dir: &Path,
    legacy_dir_map: &HashMap<String, StoreContext>,
    no_python_bridge: bool,
    now: f64,
) -> Result<Value, String> {
    let resolver = UnifiedSymbolResolver::with_python_bridge(!no_python_bridge);
    let mut shards_migrated = 0usize;
    let mut shards_skipped = 0usize;
    let mut shards_rebound = 0usize;
    let mut anchors_unavailable = 0usize;
    let mut capsules_migrated = 0usize;
    let mut capsules_skipped = 0usize;
    let mut unmapped_stores: BTreeSet<String> = BTreeSet::new();
    let mut affected_store_keys: BTreeSet<String> = BTreeSet::new();
    let mut skipped_existing_store_keys: BTreeSet<String> = BTreeSet::new();
    let mut migrated_shard_ids: Vec<String> = Vec::new();
    let mut migrated_capsule_keys: Vec<String> = Vec::new();

    if v1_mem_dir.is_dir() {
        let entries = fs::read_dir(v1_mem_dir)
            .map_err(|e| format!("Failed reading v1 memory dir {}: {e}", v1_mem_dir.display()))?;
        for ent in entries {
            let ent = ent.map_err(|e| format!("Failed reading v1 memory entry: {e}"))?;
            let p = ent.path();
            if !p.is_dir() {
                continue;
            }
            let shards_file = p.join("shards.jsonl");
            if !shards_file.is_file() {
                continue;
            }
            let dir_name = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("default")
                .to_string();

            let (store_key, code_root_opt) = match legacy_dir_map.get(&dir_name) {
                Some(ctx) => (ctx.store_key.clone(), Some(ctx.effective_code_root.clone())),
                None => {
                    unmapped_stores.insert(dir_name.clone());
                    (format!("unmapped::v1::{dir_name}"), None)
                }
            };

            let raw = fs::read_to_string(&shards_file)
                .map_err(|e| format!("Failed reading {}: {e}", shards_file.display()))?;
            for (line_idx, line) in raw.lines().enumerate() {
                let t = line.trim();
                if t.is_empty() {
                    continue;
                }
                let obj = serde_json::from_str::<Value>(t).map_err(|e| {
                    format!(
                        "Malformed JSONL in {} line {}: {e}",
                        shards_file.display(),
                        line_idx + 1
                    )
                })?;
                let sid = obj
                    .get("id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        format!(
                            "Missing 'id' in {} line {}",
                            shards_file.display(),
                            line_idx + 1
                        )
                    })?;

                let existing_sk: Option<String> = sdb
                    .conn()
                    .query_row(
                        "SELECT store_key FROM memory_shards WHERE id = ?1",
                        params![sid],
                        |r| r.get(0),
                    )
                    .ok();

                if let Some(prev_sk) = existing_sk {
                    if prev_sk.starts_with("unmapped::v1::") {
                        if let Some(ref code_root) = code_root_opt {
                            let anc_rows: Vec<RebindAnchorRow> = {
                                let mut stmt = sdb
                                    .conn()
                                    .prepare(
                                        "SELECT anchor_id, file_path, symbol_name, fp_v1_legacy, last_state,
                                                canonical_key, signature_hash, fp_v2_ast
                                         FROM memory_anchors WHERE shard_id = ?1 ORDER BY anchor_idx ASC",
                                    )
                                    .map_err(|e| e.to_string())?;
                                let rows = stmt
                                    .query_map(params![sid], |r| {
                                        Ok(RebindAnchorRow {
                                            anchor_id: r.get(0)?,
                                            file_path: r.get(1)?,
                                            symbol_name: r.get(2)?,
                                            fp_v1_legacy: r.get(3)?,
                                            last_state: r.get(4)?,
                                            canonical_key: r.get(5)?,
                                            signature_hash: r.get(6)?,
                                            fp_v2_ast: r.get(7)?,
                                        })
                                    })
                                    .map_err(|e| e.to_string())?;
                                rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
                            };

                            let before_anchors: Vec<Value> = anc_rows
                                .iter()
                                .map(|a| {
                                    json!({
                                        "anchor_id": a.anchor_id,
                                        "last_state": a.last_state,
                                        "canonical_key": a.canonical_key,
                                        "signature_hash": a.signature_hash,
                                        "fp_v2_ast": a.fp_v2_ast,
                                    })
                                })
                                .collect();
                            let before_state_json = json!({
                                "store_key": prev_sk,
                                "anchors": before_anchors,
                            })
                            .to_string();

                            let tx = sdb
                                .conn_mut()
                                .transaction_with_behavior(TransactionBehavior::Immediate)
                                .map_err(|e| e.to_string())?;
                            tx.execute(
                                "UPDATE memory_shards SET store_key = ?2 WHERE id = ?1",
                                params![sid, &store_key],
                            )
                            .map_err(|e| e.to_string())?;
                            for row in anc_rows {
                                let abs_path = code_root.join(&row.file_path);
                                let (vstate, upg_opt) = if let Some(bytes) = abs_path
                                    .is_file()
                                    .then(|| fs::read(&abs_path).ok())
                                    .flatten()
                                {
                                    let input = AnchorVerifyInput {
                                        rel_path: &row.file_path,
                                        symbol_name: row.symbol_name.as_deref(),
                                        canonical_key: None,
                                        signature_hash: None,
                                        fp_v1_legacy: row.fp_v1_legacy.as_deref(),
                                        fp_v2_ast: None,
                                    };
                                    let ver = resolver.verify_anchor_bytes(&input, &bytes);
                                    let upg = if ver.state == AnchorState::AnchorUnchanged {
                                        ver.upgrade.filter(|u| {
                                            resolver.is_ast_v2_compatible(&u.fp_v2_ast)
                                                && !u
                                                    .signature_hash
                                                    .as_deref()
                                                    .is_some_and(SymbolKey::is_ordinal_sig_hash)
                                                && !SymbolKey::from_canonical_string(&u.canonical_key)
                                                    .is_some_and(|k| k.has_ordinal_discriminator())
                                        })
                                    } else {
                                        None
                                    };
                                    (ver.state, upg)
                                } else {
                                    (AnchorState::TargetRemoved, None)
                                };
                                let last_s = serde_json::to_string(&vstate)
                                    .unwrap_or_else(|_| "\"VERIFICATION_UNAVAILABLE\"".to_string())
                                    .trim_matches('"')
                                    .to_string();
                                // Preserve existing anchor_id during rebind (P0-01 stability)!
                                if let Some(u) = upg_opt {
                                    tx.execute(
                                        "UPDATE memory_anchors
                                         SET canonical_key = ?3,
                                             signature_hash = ?4,
                                             fp_v2_ast = ?5,
                                             last_state = ?2
                                         WHERE anchor_id = ?1",
                                        params![
                                            &row.anchor_id,
                                            &last_s,
                                            &u.canonical_key,
                                            &u.signature_hash,
                                            &u.fp_v2_ast,
                                        ],
                                    )
                                    .map_err(|e| e.to_string())?;
                                } else {
                                    tx.execute(
                                        "UPDATE memory_anchors
                                         SET last_state = ?2
                                         WHERE anchor_id = ?1",
                                        params![&row.anchor_id, &last_s],
                                    )
                                    .map_err(|e| e.to_string())?;
                                }
                            }
                            tx.execute(
                                "INSERT INTO migration_items
                                 (run_id, item_type, item_id, operation, store_key, before_state_json)
                                 VALUES (?1, 'shard', ?2, 'rebind', ?3, ?4)",
                                params![run_id, sid, &store_key, &before_state_json],
                            )
                            .map_err(|e| format!("Failed recording migration journal for rebind {sid}: {e}"))?;
                            bump_revision(&tx, &prev_sk, now).map_err(|e| e.to_string())?;
                            bump_revision(&tx, &store_key, now).map_err(|e| e.to_string())?;
                            tx.commit().map_err(|e| e.to_string())?;
                            affected_store_keys.insert(store_key.clone());
                            shards_rebound += 1;
                            continue;
                        }
                    }
                    skipped_existing_store_keys.insert(prev_sk);
                    shards_skipped += 1;
                    continue;
                }

                let kind = ShardKind::parse_strict(
                    obj.get("kind")
                        .and_then(|v| v.as_str())
                        .unwrap_or("HIDDEN_INVARIANT"),
                )
                .unwrap_or(ShardKind::HiddenInvariant);
                let scope = ShardScope::parse_strict(
                    obj.get("scope")
                        .and_then(|v| v.as_str())
                        .unwrap_or("repository"),
                )
                .unwrap_or(ShardScope::Repository);
                let trust = TrustTier::parse_lossy(
                    obj.get("trust")
                        .and_then(|v| v.as_str())
                        .unwrap_or("TENTATIVE"),
                );
                let status = ShardStatus::parse_lossy(
                    obj.get("status").and_then(|v| v.as_str()).unwrap_or("active"),
                );
                let stmt_s = obj.get("statement").and_then(|v| v.as_str()).unwrap_or("");
                let created = obj.get("created_at").and_then(|v| v.as_f64()).unwrap_or(now);
                let updated = obj.get("updated_at").and_then(|v| v.as_f64()).unwrap_or(now);
                let corr = obj
                    .get("corroboration_count")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(1) as u32;

                let mut anchors = Vec::new();
                if let Some(arr) = obj.get("anchors").and_then(|v| v.as_array()) {
                    for (idx, a) in arr.iter().enumerate() {
                        let fp_rel = a.get("file").and_then(|v| v.as_str()).unwrap_or("");
                        let sym = a
                            .get("symbol")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string());
                        let saved_fp = a
                            .get("fingerprint")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string());
                        let (vstate, canonical_key, signature_hash, fp_v2_ast) =
                            if let Some(ref code_root) = code_root_opt {
                                let abs_path = code_root.join(fp_rel);
                                if let Some(bytes) = abs_path
                                    .is_file()
                                    .then(|| fs::read(&abs_path).ok())
                                    .flatten()
                                {
                                    let input = AnchorVerifyInput {
                                        rel_path: fp_rel,
                                        symbol_name: sym.as_deref(),
                                        canonical_key: None,
                                        signature_hash: None,
                                        fp_v1_legacy: saved_fp.as_deref(),
                                        fp_v2_ast: None,
                                    };
                                    let ver = resolver.verify_anchor_bytes(&input, &bytes);
                                    if ver.state == AnchorState::AnchorUnchanged {
                                        if let Some(upg) = ver.upgrade {
                                            if resolver.is_ast_v2_compatible(&upg.fp_v2_ast)
                                                && !upg
                                                    .signature_hash
                                                    .as_deref()
                                                    .is_some_and(SymbolKey::is_ordinal_sig_hash)
                                                && !SymbolKey::from_canonical_string(
                                                    &upg.canonical_key,
                                                )
                                                .is_some_and(|k| k.has_ordinal_discriminator())
                                            {
                                                (
                                                    ver.state,
                                                    Some(upg.canonical_key),
                                                    upg.signature_hash,
                                                    Some(upg.fp_v2_ast),
                                                )
                                            } else {
                                                (ver.state, None, None, None)
                                            }
                                        } else {
                                            (ver.state, None, None, None)
                                        }
                                    } else {
                                        (ver.state, None, None, None)
                                    }
                                } else {
                                    (AnchorState::TargetRemoved, None, None, None)
                                }
                            } else {
                                (AnchorState::VerificationUnavailable, None, None, None)
                            };
                        if vstate == AnchorState::VerificationUnavailable {
                            anchors_unavailable += 1;
                        }
                        anchors.push(MemoryAnchor {
                            anchor_id: AnchorId::generate(
                                sid,
                                &store_key,
                                fp_rel,
                                sym.as_deref(),
                                idx,
                            )
                            .0,
                            file_path: fp_rel.to_string(),
                            symbol_name: sym,
                            canonical_key,
                            signature_hash,
                            fp_v1_legacy: saved_fp,
                            fp_v2_ast,
                            last_state: vstate,
                        });
                    }
                }

                let tx = sdb
                    .conn_mut()
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(|e| format!("Failed starting migration tx for {sid}: {e}"))?;
                tx.execute(
                    "INSERT INTO memory_shards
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
                        obj.get("evidence")
                            .and_then(|v| v.as_str())
                            .unwrap_or("migrated_v1"),
                        obj.get("evidence_meta")
                            .map(|v| {
                                let mut cleaned = v.clone();
                                if let Some(m) = cleaned.as_object_mut() {
                                    let keys: Vec<String> = m
                                        .keys()
                                        .filter(|k| {
                                            k.starts_with("distill_replay_")
                                                || k.as_str() == "distill_source_capsule_blake3"
                                        })
                                        .cloned()
                                        .collect();
                                    if !keys.is_empty() {
                                        let mut archived = serde_json::Map::new();
                                        for k in keys {
                                            if let Some(removed) = m.remove(&k) {
                                                archived.insert(k, removed);
                                            }
                                        }
                                        m.insert(
                                            "migrated_unverified_replay_meta".to_string(),
                                            Value::Object(archived),
                                        );
                                    }
                                }
                                cleaned.to_string()
                            })
                            .unwrap_or_else(|| "{}".to_string()),
                        corr,
                        obj.get("superseded_by").and_then(|v| v.as_str()),
                        created,
                        updated,
                    ],
                )
                .map_err(|e| format!("Failed inserting migrated shard {sid}: {e}"))?;
                for (idx, anc) in anchors.iter().enumerate() {
                    let last_s = serde_json::to_string(&anc.last_state)
                        .unwrap_or_else(|_| "\"ANCHOR_UNCHANGED\"".to_string())
                        .trim_matches('"')
                        .to_string();
                    tx.execute(
                        "INSERT INTO memory_anchors
                         (anchor_id, shard_id, anchor_idx, file_path, symbol_name, canonical_key, signature_hash, fp_v1_legacy, fp_v2_ast, last_state)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                        params![
                            &anc.anchor_id,
                            sid,
                            idx as i64,
                            &anc.file_path,
                            &anc.symbol_name,
                            &anc.canonical_key,
                            &anc.signature_hash,
                            &anc.fp_v1_legacy,
                            &anc.fp_v2_ast,
                            last_s,
                        ],
                    )
                    .map_err(|e| format!("Failed inserting migrated anchor {} for {sid}: {e}", anc.anchor_id))?;
                }
                tx.execute(
                    "INSERT INTO migration_items
                     (run_id, item_type, item_id, operation, store_key, before_state_json)
                     VALUES (?1, 'shard', ?2, 'insert', ?3, NULL)",
                    params![run_id, sid, &store_key],
                )
                .map_err(|e| format!("Failed recording migration journal for {sid}: {e}"))?;
                bump_revision(&tx, &store_key, now).map_err(|e| e.to_string())?;
                tx.commit()
                    .map_err(|e| format!("Failed committing migrated shard {sid}: {e}"))?;

                affected_store_keys.insert(store_key.clone());
                migrated_shard_ids.push(sid.to_string());
                shards_migrated += 1;
            }
        }
    }

    let mut revisions_initialized = 0usize;
    if !skipped_existing_store_keys.is_empty() {
        let tx = sdb
            .conn_mut()
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("Failed starting legacy revision backfill tx: {e}"))?;
        for sk in &skipped_existing_store_keys {
            let changed = tx
                .execute(
                    "INSERT OR IGNORE INTO memory_store_revisions (store_key, revision, updated_at)
                     SELECT ?1, 1, ?2
                     WHERE EXISTS(SELECT 1 FROM memory_shards WHERE store_key = ?1)
                       AND NOT EXISTS(SELECT 1 FROM memory_store_revisions WHERE store_key = ?1)",
                    params![sk, now],
                )
                .map_err(|e| format!("Failed initializing legacy namespace revision for {sk}: {e}"))?;
            if changed > 0 {
                revisions_initialized += changed;
                affected_store_keys.insert(sk.clone());
            }
        }
        tx.commit()
            .map_err(|e| format!("Failed committing legacy revision backfill tx: {e}"))?;
    }

    if v1_anc_dir.is_dir() {
        let entries = fs::read_dir(v1_anc_dir)
            .map_err(|e| format!("Failed reading v1 anchor dir {}: {e}", v1_anc_dir.display()))?;
        let mut paths = Vec::new();
        for ent in entries {
            let ent = ent.map_err(|e| format!("Failed reading v1 anchor entry: {e}"))?;
            paths.push(ent.path());
        }
        paths.sort();
        for p in paths {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !name.starts_with("anchor_") || !name.ends_with(".json") {
                continue;
            }
            let raw = fs::read_to_string(&p)
                .map_err(|e| format!("Failed reading {}: {e}", p.display()))?;
            let obj = serde_json::from_str::<Value>(&raw)
                .map_err(|e| format!("Malformed JSON in {}: {e}", p.display()))?;
            let scope_key = name.trim_end_matches(".json");
            let (repo_root, state_key, branch_val, git_snapshot_json) = match obj.get("git_snapshot") {
                None | Some(Value::Null) => (
                    String::new(),
                    scope_key.to_string(),
                    None::<String>,
                    "{}".to_string(),
                ),
                Some(Value::Object(map)) => {
                    let rr = map
                        .get("repo_root")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let sk = map
                        .get("state_key")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or(scope_key)
                        .to_string();
                    let br = map
                        .get("branch")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string);
                    let snap_json = serde_json::to_string(map).map_err(|e| {
                        format!("Failed serializing git_snapshot for {scope_key}: {e}")
                    })?;
                    (rr, sk, br, snap_json)
                }
                Some(other) => {
                    return Err(format!(
                        "Invalid git_snapshot type in {}: expected JSON object or null, got {other}",
                        p.display()
                    ));
                }
            };
            let tx = sdb
                .conn_mut()
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("Failed starting capsule migration tx for {scope_key}: {e}"))?;
            let already: bool = tx
                .query_row(
                    "SELECT 1 FROM anchor_capsules WHERE scope_key = ?1",
                    params![scope_key],
                    |_| Ok(true),
                )
                .unwrap_or(false);
            if already {
                tx.commit()
                    .map_err(|e| format!("Failed closing duplicate check tx for {scope_key}: {e}"))?;
                capsules_skipped += 1;
                continue;
            }
            tx.execute(
                "INSERT INTO anchor_capsules
                 (scope_key, platform, repo_root, worktree_id, branch, task_id, session_id, role,
                  handoff, needs_reinject, revision, source_kind, capsule_json, rendered_markdown,
                  git_snapshot_json, jev_audit_json, injected_sessions, saved_at,
                  scope_kind, render_version)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, 'legacy_unresolved', 1)",
                params![
                    scope_key,
                    Platform::Cli.as_str(),
                    repo_root,
                    state_key,
                    branch_val,
                    obj.get("task_id").and_then(|v| v.as_str()),
                    obj.get("session_id").and_then(|v| v.as_str()),
                    obj.get("agent_role").and_then(|v| v.as_str()),
                    if obj.get("handoff_ready").and_then(|v| v.as_bool()) == Some(true) {
                        1
                    } else {
                        0
                    },
                    if obj.get("needs_reinject").and_then(|v| v.as_bool()) == Some(true) {
                        1
                    } else {
                        0
                    },
                    obj.get("revision").and_then(|v| v.as_i64()).unwrap_or(1),
                    obj.get("source_kind")
                        .and_then(|v| v.as_str())
                        .unwrap_or("migrated_v1"),
                    obj.get("capsule")
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "{}".to_string()),
                    obj.get("rendered_markdown")
                        .and_then(|v| v.as_str())
                        .unwrap_or(""),
                    git_snapshot_json,
                    obj.get("jev_audit")
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "{}".to_string()),
                    obj.get("injected_sessions")
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "[]".to_string()),
                    obj.get("saved_at").and_then(|v| v.as_f64()).unwrap_or(now),
                ],
            )
            .map_err(|e| format!("Failed inserting migrated capsule {scope_key}: {e}"))?;
            tx.execute(
                "INSERT INTO migration_items
                 (run_id, item_type, item_id, operation, store_key, before_state_json)
                 VALUES (?1, 'capsule', ?2, 'insert', NULL, NULL)",
                params![run_id, scope_key],
            )
            .map_err(|e| format!("Failed recording migration journal for capsule {scope_key}: {e}"))?;
            tx.commit()
                .map_err(|e| format!("Failed committing migrated capsule {scope_key}: {e}"))?;
            migrated_capsule_keys.push(scope_key.to_string());
            capsules_migrated += 1;
        }
    }

    Ok(json!({
        "shards_migrated": shards_migrated,
        "shards_skipped": shards_skipped,
        "shards_rebound": shards_rebound,
        "anchors_unavailable": anchors_unavailable,
        "capsules_migrated": capsules_migrated,
        "capsules_skipped": capsules_skipped,
        "unmapped_stores": unmapped_stores.into_iter().collect::<Vec<_>>(),
        "affected_store_keys": affected_store_keys.into_iter().collect::<Vec<_>>(),
        "revisions_initialized": revisions_initialized,
        "migrated_shard_ids": migrated_shard_ids,
        "migrated_capsule_keys": migrated_capsule_keys,
        "v1_memory_dir": v1_mem_dir,
        "v1_anchor_dir": v1_anc_dir,
        "dry_run": false,
    }))
}

fn run_rollback(storage: &StorageManager, run_id: &str, export_v2: Option<&Path>) -> ExitCode {
    let mut sdb = match storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE) {
        Ok(db) => db,
        Err(e) => {
            eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
            return ExitCode::BadRequest;
        }
    };
    let row: Option<(String, String, String, Option<f64>)> = sdb
        .conn()
        .query_row(
            "SELECT backup_dir, status, summary_json, finished_at FROM migration_runs WHERE run_id = ?1",
            params![run_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .ok();
    let Some((backup_dir, _status, summary_str, finished_at)) = row else {
        eprintln!(
            "{}",
            json!({"ok": false, "error_code": "NOT_FOUND", "message": format!("Migration run '{run_id}' not found.")})
        );
        return ExitCode::BadRequest;
    };

    let summary_val: Value = serde_json::from_str(&summary_str).unwrap_or_else(|_| json!({}));
    let cutoff = finished_at.unwrap_or(0.0);
    let new_v2_shards: i64 = match sdb.conn().query_row(
        "SELECT COUNT(*) FROM memory_shards WHERE created_at > ?1 OR updated_at > ?1",
        params![cutoff],
        |r| r.get(0),
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
            return ExitCode::BadRequest;
        }
    };
    let new_v2_capsules: i64 = match sdb.conn().query_row(
        "SELECT COUNT(*) FROM anchor_capsules WHERE saved_at > ?1",
        params![cutoff],
        |r| r.get(0),
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
            return ExitCode::BadRequest;
        }
    };

    let post_cutover = finished_at.is_some() && (new_v2_shards > 0 || new_v2_capsules > 0);
    if post_cutover {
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
        let mut stmt = match sdb
            .conn()
            .prepare("SELECT id, store_key, kind, statement, scope, trust, status FROM memory_shards")
        {
            Ok(s) => s,
            Err(e) => {
                eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
                return ExitCode::BadRequest;
            }
        };
        let rows = match stmt.query_map([], |r| {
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
            Ok(r) => r,
            Err(e) => {
                eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
                return ExitCode::BadRequest;
            }
        };
        for l in rows {
            match l {
                Ok(s) => lines.push(s),
                Err(e) => {
                    eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
                    return ExitCode::BadRequest;
                }
            }
        }
        drop(stmt);
        if let Err(e) = fs::write(
            exp_path,
            lines.join("\n") + if lines.is_empty() { "" } else { "\n" },
        ) {
            eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
            return ExitCode::BadRequest;
        }
        if let Err(e) = sdb.conn().execute(
            "UPDATE migration_runs SET status = 'rolled_back' WHERE run_id = ?1",
            params![run_id],
        ) {
            eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
            return ExitCode::BadRequest;
        }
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

    // Scoped pre-cutover / failed / crashed rollback: prefer durable `migration_items` journal.
    type JournalRow = (String, String, String, Option<String>, Option<String>);
    let journal_rows: Vec<JournalRow> = {
        let mut stmt = match sdb.conn().prepare(
            "SELECT item_type, item_id, operation, store_key, before_state_json
             FROM migration_items WHERE run_id = ?1",
        ) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
                return ExitCode::BadRequest;
            }
        };
        let rows = match stmt.query_map(params![run_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(4)?,
            ))
        }) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
                return ExitCode::BadRequest;
            }
        };
        match rows.collect::<Result<Vec<_>, _>>() {
            Ok(v) => v,
            Err(e) => {
                eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
                return ExitCode::BadRequest;
            }
        }
    };

    let now = now_unix_secs();
    let mut removed_v2_shards = 0usize;
    let mut removed_v2_capsules = 0usize;
    let mut reverted_rebinds = 0usize;
    let mut rev_stores: BTreeSet<String> = BTreeSet::new();

    let tx = match sdb
        .conn_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)
    {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
            return ExitCode::BadRequest;
        }
    };

    if !journal_rows.is_empty() {
        for (item_type, item_id, operation, cur_sk_opt, before_opt) in journal_rows {
            match (item_type.as_str(), operation.as_str()) {
                ("shard", "insert") => {
                    match tx.execute("DELETE FROM memory_shards WHERE id = ?1", params![&item_id]) {
                        Ok(n) => removed_v2_shards += n,
                        Err(e) => {
                            eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
                            return ExitCode::BadRequest;
                        }
                    }
                    if let Some(sk) = cur_sk_opt {
                        rev_stores.insert(sk);
                    }
                }
                ("shard", "rebind") => {
                    let Some(before_raw) = before_opt else {
                        eprintln!("{}", json!({"ok": false, "message": format!("Missing before_state_json for rebind {item_id}")}));
                        return ExitCode::BadRequest;
                    };
                    let before_val: Value = match serde_json::from_str(&before_raw) {
                        Ok(v) => v,
                        Err(e) => {
                            eprintln!("{}", json!({"ok": false, "message": format!("Invalid before_state_json for {item_id}: {e}")}));
                            return ExitCode::BadRequest;
                        }
                    };
                    let Some(prev_sk) = before_val.get("store_key").and_then(|v| v.as_str()) else {
                        eprintln!("{}", json!({"ok": false, "message": format!("Missing previous store_key in journal for {item_id}")}));
                        return ExitCode::BadRequest;
                    };
                    match tx.execute(
                        "UPDATE memory_shards SET store_key = ?2 WHERE id = ?1",
                        params![&item_id, prev_sk],
                    ) {
                        Ok(n) => reverted_rebinds += n,
                        Err(e) => {
                            eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
                            return ExitCode::BadRequest;
                        }
                    }
                    if let Some(anc_arr) = before_val.get("anchors").and_then(|v| v.as_array()) {
                        for anc in anc_arr {
                            let Some(obj) = anc.as_object() else {
                                eprintln!("{}", json!({"ok": false, "message": format!("Invalid anchor journal entry for {item_id}")}));
                                return ExitCode::BadRequest;
                            };
                            if let (Some(aid), Some(prev_state)) = (
                                obj.get("anchor_id").and_then(|v| v.as_str()),
                                obj.get("last_state").and_then(|v| v.as_str()),
                            ) {
                                if let Err(e) = tx.execute(
                                    "UPDATE memory_anchors SET last_state = ?2 WHERE anchor_id = ?1",
                                    params![aid, prev_state],
                                ) {
                                    eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
                                    return ExitCode::BadRequest;
                                }
                                let ckey_opt = match parse_optional_journal_text(obj, "canonical_key") {
                                    Ok(v) => v,
                                    Err(msg) => {
                                        eprintln!("{}", json!({"ok": false, "message": msg}));
                                        return ExitCode::BadRequest;
                                    }
                                };
                                if let Some(ckey) = ckey_opt {
                                    if let Err(e) = tx.execute(
                                        "UPDATE memory_anchors SET canonical_key = ?2 WHERE anchor_id = ?1",
                                        params![aid, ckey],
                                    ) {
                                        eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
                                        return ExitCode::BadRequest;
                                    }
                                }
                                let shash_opt = match parse_optional_journal_text(obj, "signature_hash") {
                                    Ok(v) => v,
                                    Err(msg) => {
                                        eprintln!("{}", json!({"ok": false, "message": msg}));
                                        return ExitCode::BadRequest;
                                    }
                                };
                                if let Some(shash) = shash_opt {
                                    if let Err(e) = tx.execute(
                                        "UPDATE memory_anchors SET signature_hash = ?2 WHERE anchor_id = ?1",
                                        params![aid, shash],
                                    ) {
                                        eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
                                        return ExitCode::BadRequest;
                                    }
                                }
                                let fp2_opt = match parse_optional_journal_text(obj, "fp_v2_ast") {
                                    Ok(v) => v,
                                    Err(msg) => {
                                        eprintln!("{}", json!({"ok": false, "message": msg}));
                                        return ExitCode::BadRequest;
                                    }
                                };
                                if let Some(fp2) = fp2_opt {
                                    if let Err(e) = tx.execute(
                                        "UPDATE memory_anchors SET fp_v2_ast = ?2 WHERE anchor_id = ?1",
                                        params![aid, fp2],
                                    ) {
                                        eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
                                        return ExitCode::BadRequest;
                                    }
                                }
                            }
                        }
                    }
                    rev_stores.insert(prev_sk.to_string());
                    if let Some(sk) = cur_sk_opt {
                        rev_stores.insert(sk);
                    }
                }
                ("capsule", "insert") => {
                    match tx.execute("DELETE FROM anchor_capsules WHERE scope_key = ?1", params![&item_id]) {
                        Ok(n) => removed_v2_capsules += n,
                        Err(e) => {
                            eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
                            return ExitCode::BadRequest;
                        }
                    }
                }
                _ => {}
            }
        }
    } else {
        let migrated_shard_ids: Vec<String> = summary_val
            .get("migrated_shard_ids")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let migrated_capsule_keys: Vec<String> = summary_val
            .get("migrated_capsule_keys")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        if let Some(arr) = summary_val.get("affected_store_keys").and_then(|v| v.as_array()) {
            for x in arr {
                if let Some(sk) = x.as_str() {
                    rev_stores.insert(sk.to_string());
                }
            }
        }
        for sid in &migrated_shard_ids {
            match tx.execute("DELETE FROM memory_shards WHERE id = ?1", params![sid]) {
                Ok(n) => removed_v2_shards += n,
                Err(e) => {
                    eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
                    return ExitCode::BadRequest;
                }
            }
        }
        for skey in &migrated_capsule_keys {
            match tx.execute("DELETE FROM anchor_capsules WHERE scope_key = ?1", params![skey]) {
                Ok(n) => removed_v2_capsules += n,
                Err(e) => {
                    eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
                    return ExitCode::BadRequest;
                }
            }
        }
    }

    for sk in &rev_stores {
        if let Err(e) = bump_revision(&tx, sk, now) {
            eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
            return ExitCode::BadRequest;
        }
    }
    if let Err(e) = tx.execute(
        "UPDATE migration_runs SET status = 'rolled_back' WHERE run_id = ?1",
        params![run_id],
    ) {
        eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
        return ExitCode::BadRequest;
    }
    if let Err(e) = tx.commit() {
        eprintln!("{}", json!({"ok": false, "message": e.to_string()}));
        return ExitCode::BadRequest;
    }

    let mut restored_v1_dirs = Vec::new();
    let bdir = Path::new(&backup_dir);
    for (field, sub) in [
        ("v1_memory_dir", "jev-memory"),
        ("v1_anchor_dir", "jev-anchor"),
    ] {
        if let Some(orig_str) = summary_val.get(field).and_then(|v| v.as_str()) {
            let orig_path = Path::new(orig_str);
            let bak_sub = bdir.join(sub);
            if !orig_path.exists() && bak_sub.is_dir() {
                if let Err(e) = copy_dir_if_exists(&bak_sub, orig_path) {
                    eprintln!(
                        "{}",
                        json!({"ok": false, "message": format!("Failed restoring {orig_str}: {e}")})
                    );
                    return ExitCode::BadRequest;
                }
                restored_v1_dirs.push(orig_str.to_string());
            }
        }
    }

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "ok": true,
            "mode": "pre_cutover_rollback",
            "run_id": run_id,
            "backup_dir": backup_dir,
            "removed_v2_shards": removed_v2_shards,
            "removed_v2_capsules": removed_v2_capsules,
            "reverted_rebinds": reverted_rebinds,
            "restored_v1_dirs": restored_v1_dirs,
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
