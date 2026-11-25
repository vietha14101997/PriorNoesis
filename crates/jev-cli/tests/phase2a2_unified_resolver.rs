use jev_anchor::store::persist_validated_capsule_with_resolver;
use jev_core::git::git_snapshot;
use jev_core::Platform;
use jev_graph::UnifiedSymbolResolver;
use jev_hooks::prepare_hook_response_with_resolver;
use jev_memory::maintenance::{
    doctor_relocations_with_resolver, import_shards_with_resolver, relocate_anchor_file,
    upgrade_legacy_anchors,
};
use jev_memory::recall::{recall_shards_with_resolver, verify_shard_against_disk_with_resolver, RecallQuery};
use jev_memory::store::{upsert_memory_shard_with_resolver, UpsertRequest};
use jev_memory::{MemoryAnchor, MemoryShard, ShardKind, ShardScope, ShardStatus, TrustTier};
use jev_storage::{LockWaitBudget, StorageManager, StoragePaths};
use jev_symbol::AnchorState;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn setup_storage(tmp: &TempDir) -> StorageManager {
    let cfg_dir = tmp.path().join("cfg");
    let data_dir = tmp.path().join("data");
    let cache_dir = tmp.path().join("cache");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    StorageManager::from_paths(StoragePaths {
        config_dir: cfg_dir,
        data_dir: data_dir.clone(),
        cache_dir: cache_dir.clone(),
        state_db_file: data_dir.join("state.sqlite"),
        cache_db_file: cache_dir.join("cache.sqlite"),
        backups_dir: data_dir.join("backups"),
        migrations_dir: data_dir.join("migrations"),
        graphs_dir: cache_dir.join("graphs"),
    })
}

fn init_git_repo(dir: &Path) -> String {
    fs::create_dir_all(dir).unwrap();
    Command::new("git")
        .args(["-C", &dir.to_string_lossy(), "init", "-b", "main"])
        .output()
        .unwrap();
    Command::new("git")
        .args(["-C", &dir.to_string_lossy(), "config", "user.email", "t@e.com"])
        .output()
        .unwrap();
    Command::new("git")
        .args(["-C", &dir.to_string_lossy(), "config", "user.name", "T"])
        .output()
        .unwrap();
    fs::write(
        dir.join("auth.py"),
        "def verify_token(tok: str) -> bool:\n    \"\"\"Initial docstring.\"\"\"\n    if tok:\n        return True\n    return False\n",
    )
    .unwrap();
    Command::new("git")
        .args(["-C", &dir.to_string_lossy(), "add", "."])
        .output()
        .unwrap();
    Command::new("git")
        .args(["-C", &dir.to_string_lossy(), "commit", "-m", "init"])
        .output()
        .unwrap();
    let out = Command::new("git")
        .args(["-C", &dir.to_string_lossy(), "rev-parse", "HEAD"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[test]
fn p2a2_python_ast_v2_remember_recall_invariance_mutation_and_parse_error() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(&tmp);
    let repo = tmp.path().join("repo");
    let sha = init_git_repo(&repo);
    let resolver = UnifiedSymbolResolver::new();

    let res = upsert_memory_shard_with_resolver(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "verify_token must fail closed on empty tokens".to_string(),
            anchors_raw: vec![("auth.py".to_string(), Some("verify_token".to_string()))],
            evidence: Some(format!("commit:{sha}")),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
        &resolver,
    )
    .unwrap();
    assert_eq!(res.shard.anchors.len(), 1);
    let anc = &res.shard.anchors[0];
    assert_eq!(
        anc.canonical_key.as_deref(),
        Some("auth.py::verify_token#function")
    );
    assert!(
        anc.fp_v2_ast
            .as_deref()
            .is_some_and(|s| s.starts_with("ast-v2:python:1:1:")),
        "expected AST-v2 fingerprint, got {:?}",
        anc.fp_v2_ast
    );
    assert!(
        anc.fp_v1_legacy
            .as_deref()
            .is_some_and(|s| s.starts_with("py-v1-rust:")),
        "expected dual legacy fingerprint from same buffer, got {:?}",
        anc.fp_v1_legacy
    );

    // 1. Comment + docstring + formatting edits -> AST-v2 stays ANCHOR_UNCHANGED!
    fs::write(
        repo.join("auth.py"),
        "# unrelated header comment\ndef verify_token(\n    tok: str\n) -> bool:\n    \"\"\"Updated docstring only.\"\"\"\n    if tok:\n        return True\n    return False\n",
    )
    .unwrap();
    let (st1, _) = verify_shard_against_disk_with_resolver(&res.shard, &repo, &resolver);
    assert_eq!(st1, AnchorState::AnchorUnchanged);

    // 2. Semantic indentation shift -> CODE_MODIFIED_SINCE_SAVED
    fs::write(
        repo.join("auth.py"),
        "def verify_token(tok: str) -> bool:\n    if tok:\n        return True\n        return False\n",
    )
    .unwrap();
    let (st2, _) = verify_shard_against_disk_with_resolver(&res.shard, &repo, &resolver);
    assert_eq!(st2, AnchorState::CodeModifiedSinceSaved);

    // 3. Mid-edit syntax error -> VERIFICATION_UNAVAILABLE
    fs::write(
        repo.join("auth.py"),
        "def verify_token(tok: str\n    return True\n",
    )
    .unwrap();
    let (st3, _) = verify_shard_against_disk_with_resolver(&res.shard, &repo, &resolver);
    assert_eq!(st3, AnchorState::VerificationUnavailable);
}

#[test]
fn p2a2_overload_and_property_disambiguation_and_ambiguous_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(&tmp);
    let repo = tmp.path().join("repo_ov");
    let sha = init_git_repo(&repo);
    fs::write(
        repo.join("ov.py"),
        "from typing import overload\n\n@overload\ndef parse(x: int) -> bool: ...\n\n@overload\ndef parse(x: str) -> bool: ...\n",
    )
    .unwrap();
    let resolver = UnifiedSymbolResolver::new();

    // Unqualified ambiguous symbol must fail closed on write!
    let err = upsert_memory_shard_with_resolver(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "parse overload must reject invalid input".to_string(),
            anchors_raw: vec![("ov.py".to_string(), Some("parse".to_string()))],
            evidence: Some(format!("commit:{sha}")),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
        &resolver,
    )
    .unwrap_err();
    assert!(err.to_string().contains("ambiguous"), "unexpected err: {err}");

    // Extract canonical key for the `int` overload, save with it, then reorder overloads!
    let ext = jev_graph::python::extract_python_file(
        "ov.py",
        &fs::read(repo.join("ov.py")).unwrap(),
    );
    let int_sym = ext
        .symbols
        .iter()
        .find(|s| s.param_specs[0].annotation.as_deref() == Some("int"))
        .unwrap();
    let int_ckey = int_sym.key.to_canonical_string();

    let saved = upsert_memory_shard_with_resolver(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "parse(int) overload must return bool".to_string(),
            anchors_raw: vec![("ov.py".to_string(), Some(int_ckey.clone()))],
            evidence: Some(format!("commit:{sha}")),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
        &resolver,
    )
    .unwrap();
    assert_eq!(saved.shard.anchors[0].canonical_key.as_deref(), Some(int_ckey.as_str()));

    // Reorder overloads -> canonical sig_hash remains ANCHOR_UNCHANGED!
    fs::write(
        repo.join("ov.py"),
        "from typing import overload\n\n@overload\ndef parse(x: str) -> bool: ...\n\n@overload\ndef parse(x: int) -> bool: ...\n",
    )
    .unwrap();
    let (st, _) = verify_shard_against_disk_with_resolver(&saved.shard, &repo, &resolver);
    assert_eq!(st, AnchorState::AnchorUnchanged);
}

#[test]
fn p2a2_ordinal_discriminator_refused_as_durable_identity_on_write_verify_and_upgrade() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(&tmp);
    let repo = tmp.path().join("repo_ord");
    let sha = init_git_repo(&repo);
    fs::write(
        repo.join("cond.py"),
        "if True:\n    def open_fd(x: int) -> int:\n        return x\nelse:\n    def open_fd(x: int) -> int:\n        return x + 1\n",
    )
    .unwrap();
    let resolver = UnifiedSymbolResolver::new();

    // 1. Writing with a snapshot-local ordinal canonical key (`#<hash>_1` or group member) fails closed
    let ext = jev_graph::python::extract_python_file(
        "cond.py",
        &fs::read(repo.join("cond.py")).unwrap(),
    );
    for sym in &ext.symbols {
        let ckey = sym.key.to_canonical_string();
        let err = upsert_memory_shard_with_resolver(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::HiddenInvariant,
                statement: "open_fd conditional branch must not be durable".to_string(),
                anchors_raw: vec![("cond.py".to_string(), Some(ckey))],
                evidence: Some(format!("commit:{sha}")),
                explicit_supersedes: vec![],
                scope: Some(ShardScope::Repository),
                owner_confirmed: false,
                trust_override: None,
                skip_durability_gate: false,
            },
            None,
            &resolver,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("non-durable") || err.to_string().contains("ambiguous"),
            "expected ordinal refusal, got: {err}"
        );
    }

    // 2. Stored ordinal discriminator on verify NEVER returns AnchorUnchanged
    let mut fake_shard = MemoryShard {
        id: "mem_ord".to_string(),
        store_key: "sk".to_string(),
        kind: ShardKind::HiddenInvariant,
        statement: "Ordinal test shard".to_string(),
        scope: ShardScope::Repository,
        trust: TrustTier::Tentative,
        status: ShardStatus::Active,
        source_commit: Some(sha),
        recorded_branch: Some("main".to_string()),
        evidence_raw: "test".to_string(),
        evidence_meta: json!({}),
        corroboration_count: 1,
        version: 1,
        superseded_by: None,
        created_at: 1.0,
        updated_at: 1.0,
        anchors: vec![MemoryAnchor {
            anchor_id: "anc_ord".to_string(),
            file_path: "cond.py".to_string(),
            symbol_name: Some("open_fd".to_string()),
            canonical_key: Some("cond.py::open_fd#function#deadbeef_1".to_string()),
            signature_hash: Some("deadbeef_1".to_string()),
            fp_v1_legacy: None,
            fp_v2_ast: ext.symbols[1]
                .fingerprint
                .as_ref()
                .map(|f| f.as_storage_string()),
            last_state: AnchorState::AnchorUnchanged,
        }],
        conflicts_with: vec![],
        supersedes_candidates: vec![],
        supersedes: vec![],
    };
    let (st, _) = verify_shard_against_disk_with_resolver(&fake_shard, &repo, &resolver);
    assert_eq!(st, AnchorState::AmbiguousTarget);

    // 3. Upgrade legacy anchor on `cond.py::open_fd` refuses upgrade (skipped_ambiguous == 1)
    fake_shard.anchors[0].canonical_key = None;
    fake_shard.anchors[0].signature_hash = None;
    fake_shard.anchors[0].fp_v2_ast = None;
    fake_shard.anchors[0].fp_v1_legacy = jev_symbol::legacy_v1::python_rust_symbol_fingerprint(
        &fs::read_to_string(repo.join("cond.py")).unwrap(),
        "open_fd",
    );
    let ctx = jev_core::git::resolve_store_context(&repo);
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
    sdb.conn()
        .execute(
            "INSERT INTO memory_shards (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json, corroboration_count, version, created_at, updated_at)
             VALUES (?1, ?2, 'HIDDEN_INVARIANT', 'Ordinal upgrade test', 'repository', 'TENTATIVE', 'active', 'test', '{}', 1, 1, 1.0, 1.0)",
            rusqlite::params![&fake_shard.id, &ctx.store_key],
        )
        .unwrap();
    sdb.conn()
        .execute(
            "INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, symbol_name, fp_v1_legacy, last_state)
             VALUES ('anc_ord_up', ?1, 0, 'cond.py', 'open_fd', ?2, 'ANCHOR_UNCHANGED')",
            rusqlite::params![&fake_shard.id, &fake_shard.anchors[0].fp_v1_legacy],
        )
        .unwrap();
    drop(sdb);

    let rep = upgrade_legacy_anchors(&storage, &repo, &resolver).unwrap();
    assert_eq!(rep.upgraded, 0);
    assert_eq!(rep.skipped_ambiguous, 1);
}

#[test]
fn p2a2_single_buffer_legacy_upgrade_preserves_anchor_id_and_fails_closed_on_drift_or_error() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(&tmp);
    let repo = tmp.path().join("repo_up");
    init_git_repo(&repo);
    fs::write(
        repo.join("drifted.py"),
        "def drifted_fn():\n    return 2\n",
    )
    .unwrap();
    fs::write(
        repo.join("broken.py"),
        "def broken_fn(:\n    return 1\n",
    )
    .unwrap();

    let ctx = jev_core::git::resolve_store_context(&repo);
    let fp_auth_v1 = jev_symbol::legacy_v1::python_rust_symbol_fingerprint(
        &fs::read_to_string(repo.join("auth.py")).unwrap(),
        "verify_token",
    )
    .unwrap();
    let fp_drifted_old =
        jev_symbol::legacy_v1::python_rust_symbol_fingerprint("def drifted_fn():\n    return 1\n", "drifted_fn")
            .unwrap();
    let fp_broken_old = jev_symbol::legacy_v1::python_rust_symbol_fingerprint(
        &fs::read_to_string(repo.join("broken.py")).unwrap(),
        "broken_fn",
    )
    .unwrap();

    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
    for (sid, aid, file, sym, fp1) in [
        ("mem_ok", "anc_keep_ok", "auth.py", "verify_token", fp_auth_v1.clone()),
        ("mem_mod", "anc_keep_mod", "drifted.py", "drifted_fn", fp_drifted_old),
        ("mem_err", "anc_keep_err", "broken.py", "broken_fn", fp_broken_old),
    ] {
        sdb.conn()
            .execute(
                "INSERT INTO memory_shards (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json, corroboration_count, version, created_at, updated_at)
                 VALUES (?1, ?2, 'HIDDEN_INVARIANT', 'Legacy shard test statement', 'repository', 'TENTATIVE', 'active', 'test', '{}', 1, 1, 1.0, 1.0)",
                rusqlite::params![sid, &ctx.store_key],
            )
            .unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, symbol_name, fp_v1_legacy, last_state)
                 VALUES (?1, ?2, 0, ?3, ?4, ?5, 'ANCHOR_UNCHANGED')",
                rusqlite::params![aid, sid, file, sym, fp1],
            )
            .unwrap();
    }
    drop(sdb);

    let resolver = UnifiedSymbolResolver::new();
    let rep = upgrade_legacy_anchors(&storage, &repo, &resolver).unwrap();
    assert_eq!(rep.upgraded, 1);
    assert_eq!(rep.skipped_modified, 1);
    assert_eq!(rep.skipped_unavailable, 1);

    // Verify anc_keep_ok preserved anchor_id + fp_v1_legacy and gained fp_v2_ast + canonical_key
    let shards = jev_memory::store::load_store_shards(
        storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap().conn(),
        &ctx.store_key,
    )
    .unwrap();
    let ok_anc = &shards.iter().find(|s| s.id == "mem_ok").unwrap().anchors[0];
    assert_eq!(ok_anc.anchor_id, "anc_keep_ok");
    assert_eq!(ok_anc.fp_v1_legacy.as_deref(), Some(fp_auth_v1.as_str()));
    assert_eq!(ok_anc.canonical_key.as_deref(), Some("auth.py::verify_token#function"));
    assert!(ok_anc.fp_v2_ast.as_deref().is_some_and(|s| s.starts_with("ast-v2:python:1:1:")));

    // Drifted & broken anchors MUST remain un-upgraded (fp_v2_ast is None)
    let mod_anc = &shards.iter().find(|s| s.id == "mem_mod").unwrap().anchors[0];
    assert_eq!(mod_anc.fp_v2_ast, None);
    let err_anc = &shards.iter().find(|s| s.id == "mem_err").unwrap().anchors[0];
    assert_eq!(err_anc.fp_v2_ast, None);

    // Idempotent second run reports already_v2 == 1, upgraded == 0
    let rep2 = upgrade_legacy_anchors(&storage, &repo, &resolver).unwrap();
    assert_eq!(rep2.upgraded, 0);
    assert_eq!(rep2.already_v2, 1);
}

#[test]
fn p2a2_ast_v2_version_compatibility_enforced_before_durable_write_and_on_read() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(&tmp);
    let repo = tmp.path().join("repo_ver");
    let sha = init_git_repo(&repo);
    let resolver = UnifiedSymbolResolver::new();

    // 1. Reject incompatible AST-v2 version on import_shards_with_resolver before DB write
    let bad_shard = MemoryShard {
        id: "mem_badver".to_string(),
        store_key: "sk".to_string(),
        kind: ShardKind::HiddenInvariant,
        statement: "Incompatible AST-v2 epoch test".to_string(),
        scope: ShardScope::Repository,
        trust: TrustTier::Tentative,
        status: ShardStatus::Active,
        source_commit: Some(sha),
        recorded_branch: Some("main".to_string()),
        evidence_raw: "test".to_string(),
        evidence_meta: json!({}),
        corroboration_count: 1,
        version: 1,
        superseded_by: None,
        created_at: 1.0,
        updated_at: 1.0,
        anchors: vec![MemoryAnchor {
            anchor_id: "anc_badver".to_string(),
            file_path: "auth.py".to_string(),
            symbol_name: Some("verify_token".to_string()),
            canonical_key: Some("auth.py::verify_token#function".to_string()),
            signature_hash: None,
            fp_v1_legacy: None,
            fp_v2_ast: Some("ast-v2:python:1:99:00112233445566778899aabbccddeeff".to_string()),
            last_state: AnchorState::AnchorUnchanged,
        }],
        conflicts_with: vec![],
        supersedes_candidates: vec![],
        supersedes: vec![],
    };
    let err = import_shards_with_resolver(&storage, &repo, std::slice::from_ref(&bad_shard), &resolver)
        .unwrap_err();
    assert!(err.to_string().contains("incompatible AST-v2"));

    // 2. Verify read returns VerificationUnavailable for incompatible stored AST-v2 version
    let (st, _) = verify_shard_against_disk_with_resolver(&bad_shard, &repo, &resolver);
    assert_eq!(st, AnchorState::VerificationUnavailable);
}

#[test]
fn p2a2_doctor_relocation_uses_ast_v2_and_preserves_anchor_id_and_updates_canonical_key() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(&tmp);
    let repo = tmp.path().join("repo_reloc");
    let sha = init_git_repo(&repo);
    let resolver = UnifiedSymbolResolver::new();

    let saved = upsert_memory_shard_with_resolver(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "verify_token relocation preserves AnchorId".to_string(),
            anchors_raw: vec![("auth.py".to_string(), Some("verify_token".to_string()))],
            evidence: Some(format!("commit:{sha}")),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
        &resolver,
    )
    .unwrap();
    let orig_aid = saved.shard.anchors[0].anchor_id.clone();

    // Move auth.py -> pkg/auth.py AND change docstring/comments so v1 breaks while AST-v2 matches!
    fs::create_dir_all(repo.join("pkg")).unwrap();
    fs::remove_file(repo.join("auth.py")).unwrap();
    fs::write(
        repo.join("pkg/auth.py"),
        "# relocated file\ndef verify_token(tok: str) -> bool:\n    \"\"\"Relocated docstring.\"\"\"\n    if tok:\n        return True\n    return False\n",
    )
    .unwrap();

    let cands = doctor_relocations_with_resolver(&storage, &repo, &resolver).unwrap();
    assert!(
        cands
            .iter()
            .any(|c| c.missing_file == "auth.py" && c.candidate_files.contains(&"pkg/auth.py".to_string())),
        "expected AST-v2 relocation candidate pkg/auth.py, got {:?}",
        cands
    );

    assert!(relocate_anchor_file(&storage, &repo, &orig_aid, "pkg/auth.py").unwrap());
    let mut prim = HashMap::new();
    prim.insert("pkg/auth.py".to_string(), HashSet::new());
    let recalled = recall_shards_with_resolver(
        &storage,
        &RecallQuery {
            repo_root: repo.clone(),
            primary_files: prim,
            limit: 5,
            ..Default::default()
        },
        &resolver,
    )
    .unwrap();
    assert_eq!(recalled.len(), 1);
    assert_eq!(recalled[0].verification_state, AnchorState::AnchorUnchanged);

    let ctx = jev_core::git::resolve_store_context(&repo);
    let stored = jev_memory::store::load_store_shards(
        storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap().conn(),
        &ctx.store_key,
    )
    .unwrap();
    assert_eq!(stored[0].anchors[0].anchor_id, orig_aid);
    assert_eq!(
        stored[0].anchors[0].canonical_key.as_deref(),
        Some("pkg/auth.py::verify_token#function")
    );
}

#[test]
fn p2a2_anchor_pin_verification_and_hook_file_recall_use_unified_resolver() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(&tmp);
    let repo = tmp.path().join("repo_hook");
    let sha = init_git_repo(&repo);
    let snap = git_snapshot(&repo, false);
    let resolver = UnifiedSymbolResolver::new();

    // 1. Anchor pin verification with UnifiedSymbolResolver accepts valid Python pin & rejects missing
    let ok_payload = json!({
        "goal": "Verify Python pin via UnifiedSymbolResolver",
        "pinned_locations": ["auth.py:L1 — ::verify_token"],
        "next_steps": ["Proceed to verification"]
    });
    assert!(persist_validated_capsule_with_resolver(
        &storage,
        &repo,
        &snap,
        &ok_payload,
        Platform::Antigravity,
        None,
        None,
        None,
        false,
        true,
        true,
        "test",
        None,
        &resolver,
    )
    .is_ok());

    let bad_payload = json!({
        "goal": "Reject missing Python pin",
        "pinned_locations": ["auth.py:L1 — ::nonexistent_fn"],
        "next_steps": ["Should fail"]
    });
    assert!(persist_validated_capsule_with_resolver(
        &storage,
        &repo,
        &snap,
        &bad_payload,
        Platform::Antigravity,
        None,
        None,
        None,
        false,
        true,
        true,
        "test",
        None,
        &resolver,
    )
    .is_err());

    // 2. Hook file recall uses UnifiedSymbolResolver (reformatted Python stays [ANCHOR_UNCHANGED])
    upsert_memory_shard_with_resolver(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "verify_token hook recall invariant check".to_string(),
            anchors_raw: vec![("auth.py".to_string(), Some("verify_token".to_string()))],
            evidence: Some(format!("commit:{sha}")),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
        &resolver,
    )
    .unwrap();

    fs::write(
        repo.join("auth.py"),
        "def verify_token(tok: str) -> bool:\n    \"\"\"Changed docstring only.\"\"\"\n    if tok:\n        return True\n    return False\n",
    )
    .unwrap();

    let hook_in = json!({
        "hook_event_name": "PostToolUse",
        "session_id": "sess-p2a2",
        "cwd": repo,
        "tool_name": "Read",
        "tool_input": {"file_path": "auth.py"},
        "tool_response": {"stdout": "ok"}
    })
    .to_string();
    let prep = prepare_hook_response_with_resolver(&hook_in, &storage, &resolver);
    assert!(
        prep.stdout_json.contains("[ANCHOR_UNCHANGED]"),
        "expected AST-v2 [ANCHOR_UNCHANGED] in hook output, got: {}",
        prep.stdout_json
    );
}
