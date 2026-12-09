use priornoesis_anchor::store::persist_validated_capsule_with_resolver;
use priornoesis_core::git::git_snapshot;
use priornoesis_core::Platform;
use priornoesis_graph::UnifiedSymbolResolver;
use priornoesis_hooks::prepare_hook_response_with_resolver;
use priornoesis_memory::maintenance::{
    doctor_relocations_with_resolver, import_shards_with_resolver, relocate_anchor_file,
    upgrade_legacy_anchors,
};
use priornoesis_memory::recall::{recall_shards_with_resolver, verify_shard_against_disk_with_resolver, RecallQuery};
use priornoesis_memory::store::{upsert_memory_shard_with_resolver, UpsertRequest};
use priornoesis_memory::{MemoryAnchor, MemoryShard, ShardKind, ShardScope, ShardStatus, TrustTier};
use priornoesis_storage::{LockWaitBudget, StorageManager, StoragePaths};
use priornoesis_symbol::{
    AnchorResolver, AnchorState, AnchorVerification, AnchorVerifyInput, ResolveError,
    ResolvedAnchorSpec, ResolvedSymbol, SymbolKey, SymbolResolver,
};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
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
    let ext = priornoesis_graph::python::extract_python_file(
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
    let ext = priornoesis_graph::python::extract_python_file(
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
    fake_shard.anchors[0].fp_v1_legacy = priornoesis_symbol::legacy_v1::python_rust_symbol_fingerprint(
        &fs::read_to_string(repo.join("cond.py")).unwrap(),
        "open_fd",
    );
    let ctx = priornoesis_core::git::resolve_store_context(&repo);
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

    let ctx = priornoesis_core::git::resolve_store_context(&repo);
    let fp_auth_v1 = priornoesis_symbol::legacy_v1::python_rust_symbol_fingerprint(
        &fs::read_to_string(repo.join("auth.py")).unwrap(),
        "verify_token",
    )
    .unwrap();
    let fp_drifted_old =
        priornoesis_symbol::legacy_v1::python_rust_symbol_fingerprint("def drifted_fn():\n    return 1\n", "drifted_fn")
            .unwrap();
    let fp_broken_old = priornoesis_symbol::legacy_v1::python_rust_symbol_fingerprint(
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
    let shards = priornoesis_memory::store::load_store_shards(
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

    let ctx = priornoesis_core::git::resolve_store_context(&repo);
    let stored = priornoesis_memory::store::load_store_shards(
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

#[test]
fn p2a2_h1_rebind_rollback_restores_null_nonnull_and_legacy_journal() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(&tmp);
    let data_dir = storage.paths.data_dir.clone();
    let cache_dir = storage.paths.cache_dir.clone();
    let cfg_dir = storage.paths.config_dir.clone();
    let repo = tmp.path().join("repo_rebind_rb");
    init_git_repo(&repo);
    let ctx = priornoesis_core::git::resolve_store_context(&repo);

    let v1_mem = tmp.path().join("v1_mem");
    let v1_anc = tmp.path().join("v1_anc");
    let orphan_dir_name = "repo_deadbeefcafebabe";
    fs::create_dir_all(v1_mem.join(orphan_dir_name)).unwrap();
    fs::create_dir_all(&v1_anc).unwrap();

    let fp_auth_v1 = priornoesis_symbol::legacy_v1::python_rust_symbol_fingerprint(
        &fs::read_to_string(repo.join("auth.py")).unwrap(),
        "verify_token",
    )
    .unwrap();

    fs::write(
        v1_mem.join(orphan_dir_name).join("shards.jsonl"),
        format!(
            "{}\n",
            json!({
                "id": "mem_h1_rebind",
                "kind": "HIDDEN_INVARIANT",
                "statement": "verify_token rebind rollback must restore all metadata",
                "scope": "repository",
                "trust": "TENTATIVE",
                "status": "active",
                "anchors": [{"file": "auth.py", "symbol": "verify_token", "fingerprint": fp_auth_v1}],
                "created_at": 100.0,
                "updated_at": 100.0
            })
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_priornoesis");

    // Step 1: Migrate unmapped -> unmapped::v1::repo_deadbeefcafebabe, NULL AST-v2 metadata
    let mig_unmapped = Command::new(bin)
        .env("JEV_CONFIG_DIR", &cfg_dir)
        .env("JEV_DATA_DIR", &data_dir)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args([
            "migrate",
            "--from-v1",
            "--no-python-bridge",
            "--v1-memory-dir",
            &v1_mem.to_string_lossy(),
            "--v1-anchor-dir",
            &v1_anc.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(
        mig_unmapped.status.success(),
        "{}",
        String::from_utf8_lossy(&mig_unmapped.stderr)
    );

    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let (sk0, aid, ckey0, shash0, fp2_0, lstate0): (
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
    ) = sdb
        .conn()
        .query_row(
            "SELECT ms.store_key, ma.anchor_id, ma.canonical_key, ma.signature_hash, ma.fp_v2_ast, ma.last_state
             FROM memory_shards ms JOIN memory_anchors ma ON ma.shard_id = ms.id
             WHERE ms.id = 'mem_h1_rebind'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .unwrap();
    assert_eq!(sk0, format!("unmapped::v1::{orphan_dir_name}"));
    assert_eq!(ckey0, None);
    assert_eq!(shash0, None);
    assert_eq!(fp2_0, None);
    assert_eq!(lstate0, "VERIFICATION_UNAVAILABLE");
    drop(sdb);

    // Step 2 (Case A): Rebind with --map-store -> upgrades AST-v2 metadata, then rollback -> restores NULLs!
    let mig_rebind_a = Command::new(bin)
        .env("JEV_CONFIG_DIR", &cfg_dir)
        .env("JEV_DATA_DIR", &data_dir)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args([
            "migrate",
            "--from-v1",
            "--no-python-bridge",
            "--map-store",
            &format!("{orphan_dir_name}={}", repo.display()),
            "--v1-memory-dir",
            &v1_mem.to_string_lossy(),
            "--v1-anchor-dir",
            &v1_anc.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(
        mig_rebind_a.status.success(),
        "{}",
        String::from_utf8_lossy(&mig_rebind_a.stderr)
    );
    let rebind_a_val: serde_json::Value = serde_json::from_slice(&mig_rebind_a.stdout).unwrap();
    assert_eq!(rebind_a_val["summary"]["shards_rebound"], 1);
    let rebind_a_run = rebind_a_val["run_id"].as_str().unwrap().to_string();

    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let (sk1, ckey1, shash1, fp2_1, lstate1): (
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
    ) = sdb
        .conn()
        .query_row(
            "SELECT ms.store_key, ma.canonical_key, ma.signature_hash, ma.fp_v2_ast, ma.last_state
             FROM memory_shards ms JOIN memory_anchors ma ON ma.shard_id = ms.id
             WHERE ms.id = 'mem_h1_rebind'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    assert_eq!(sk1, ctx.store_key);
    assert_eq!(ckey1.as_deref(), Some("auth.py::verify_token#function"));
    assert_eq!(shash1, None);
    assert!(fp2_1.as_deref().is_some_and(|s| s.starts_with("ast-v2:python:1:1:")));
    assert_eq!(lstate1, "ANCHOR_UNCHANGED");
    drop(sdb);

    let rb_a = Command::new(bin)
        .env("JEV_CONFIG_DIR", &cfg_dir)
        .env("JEV_DATA_DIR", &data_dir)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args(["migrate", "--rollback", &rebind_a_run])
        .output()
        .unwrap();
    assert!(rb_a.status.success(), "{}", String::from_utf8_lossy(&rb_a.stderr));

    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let (sk_rb_a, ckey_rb_a, shash_rb_a, fp2_rb_a, lstate_rb_a): (
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
    ) = sdb
        .conn()
        .query_row(
            "SELECT ms.store_key, ma.canonical_key, ma.signature_hash, ma.fp_v2_ast, ma.last_state
             FROM memory_shards ms JOIN memory_anchors ma ON ma.shard_id = ms.id
             WHERE ms.id = 'mem_h1_rebind'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    assert_eq!(sk_rb_a, format!("unmapped::v1::{orphan_dir_name}"));
    assert_eq!(ckey_rb_a, None, "rollback must restore canonical_key to NULL");
    assert_eq!(shash_rb_a, None, "rollback must restore signature_hash to NULL");
    assert_eq!(fp2_rb_a, None, "rollback must restore fp_v2_ast to NULL");
    assert_eq!(lstate_rb_a, "VERIFICATION_UNAVAILABLE");

    // Step 3 (Case B): Seed pre-existing non-NULL metadata before rebind, rebind, then rollback -> restores exact non-NULL values!
    let prev_ckey = "auth.py::verify_token#function#11111111";
    let prev_shash = "11111111";
    let prev_fp2 = "ast-v2:python:1:1:00000000000000000000000000000000";
    sdb.conn()
        .execute(
            "UPDATE memory_anchors
             SET canonical_key = ?2, signature_hash = ?3, fp_v2_ast = ?4, last_state = 'CODE_MODIFIED_SINCE_SAVED'
             WHERE anchor_id = ?1",
            rusqlite::params![&aid, prev_ckey, prev_shash, prev_fp2],
        )
        .unwrap();
    drop(sdb);

    let mig_rebind_b = Command::new(bin)
        .env("JEV_CONFIG_DIR", &cfg_dir)
        .env("JEV_DATA_DIR", &data_dir)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args([
            "migrate",
            "--from-v1",
            "--no-python-bridge",
            "--map-store",
            &format!("{orphan_dir_name}={}", repo.display()),
            "--v1-memory-dir",
            &v1_mem.to_string_lossy(),
            "--v1-anchor-dir",
            &v1_anc.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(mig_rebind_b.status.success());
    let rebind_b_run = serde_json::from_slice::<serde_json::Value>(&mig_rebind_b.stdout).unwrap()
        ["run_id"]
        .as_str()
        .unwrap()
        .to_string();

    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let (ckey_b1, shash_b1, fp2_b1, lstate_b1): (
        Option<String>,
        Option<String>,
        Option<String>,
        String,
    ) = sdb
        .conn()
        .query_row(
            "SELECT canonical_key, signature_hash, fp_v2_ast, last_state
             FROM memory_anchors WHERE anchor_id = ?1",
            rusqlite::params![&aid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(ckey_b1.as_deref(), Some("auth.py::verify_token#function"));
    assert_eq!(shash_b1, None, "rebind upgrade must clear stale signature_hash");
    assert_ne!(fp2_b1.as_deref(), Some(prev_fp2));
    assert_eq!(lstate_b1, "ANCHOR_UNCHANGED");
    drop(sdb);

    let rb_b = Command::new(bin)
        .env("JEV_CONFIG_DIR", &cfg_dir)
        .env("JEV_DATA_DIR", &data_dir)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args(["migrate", "--rollback", &rebind_b_run])
        .output()
        .unwrap();
    assert!(rb_b.status.success(), "{}", String::from_utf8_lossy(&rb_b.stderr));

    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let (sk_rb_b, ckey_rb_b, shash_rb_b, fp2_rb_b, lstate_rb_b): (
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
    ) = sdb
        .conn()
        .query_row(
            "SELECT ms.store_key, ma.canonical_key, ma.signature_hash, ma.fp_v2_ast, ma.last_state
             FROM memory_shards ms JOIN memory_anchors ma ON ma.shard_id = ms.id
             WHERE ms.id = 'mem_h1_rebind'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    assert_eq!(sk_rb_b, format!("unmapped::v1::{orphan_dir_name}"));
    assert_eq!(ckey_rb_b.as_deref(), Some(prev_ckey));
    assert_eq!(shash_rb_b.as_deref(), Some(prev_shash));
    assert_eq!(fp2_rb_b.as_deref(), Some(prev_fp2));
    assert_eq!(lstate_rb_b, "CODE_MODIFIED_SINCE_SAVED");

    // Step 4 (Case C): Legacy Phase 1 journal lacking canonical_key/signature_hash/fp_v2_ast keys
    // MUST restore store_key & last_state WITHOUT guessing or nulling existing AST-v2 columns!
    sdb.conn()
        .execute(
            "UPDATE memory_shards SET store_key = ?1 WHERE id = 'mem_h1_rebind'",
            rusqlite::params![&ctx.store_key],
        )
        .unwrap();
    sdb.conn()
        .execute(
            "UPDATE memory_anchors SET last_state = 'ANCHOR_UNCHANGED' WHERE anchor_id = ?1",
            rusqlite::params![&aid],
        )
        .unwrap();
    let legacy_before = json!({
        "store_key": format!("unmapped::v1::{orphan_dir_name}"),
        "anchors": [{"anchor_id": aid, "last_state": "VERIFICATION_UNAVAILABLE"}]
    })
    .to_string();
    sdb.conn()
        .execute(
            "INSERT INTO migration_runs (run_id, source_version, backup_dir, status, summary_json, started_at, finished_at)
             VALUES ('mig_legacy_p1', 'v1.3.x', '/tmp/unused', 'completed', '{}', 9999999998.0, 9999999999.0)",
            [],
        )
        .unwrap();
    sdb.conn()
        .execute(
            "INSERT INTO migration_items (run_id, item_type, item_id, operation, store_key, before_state_json)
             VALUES ('mig_legacy_p1', 'shard', 'mem_h1_rebind', 'rebind', ?1, ?2)",
            rusqlite::params![&ctx.store_key, &legacy_before],
        )
        .unwrap();
    drop(sdb);

    let rb_c = Command::new(bin)
        .env("JEV_CONFIG_DIR", &cfg_dir)
        .env("JEV_DATA_DIR", &data_dir)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args(["migrate", "--rollback", "mig_legacy_p1"])
        .output()
        .unwrap();
    assert!(rb_c.status.success(), "{}", String::from_utf8_lossy(&rb_c.stderr));

    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let (sk_rb_c, ckey_rb_c, shash_rb_c, fp2_rb_c, lstate_rb_c): (
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
    ) = sdb
        .conn()
        .query_row(
            "SELECT ms.store_key, ma.canonical_key, ma.signature_hash, ma.fp_v2_ast, ma.last_state
             FROM memory_shards ms JOIN memory_anchors ma ON ma.shard_id = ms.id
             WHERE ms.id = 'mem_h1_rebind'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    assert_eq!(sk_rb_c, format!("unmapped::v1::{orphan_dir_name}"));
    assert_eq!(lstate_rb_c, "VERIFICATION_UNAVAILABLE");
    assert_eq!(ckey_rb_c.as_deref(), Some(prev_ckey));
    assert_eq!(shash_rb_c.as_deref(), Some(prev_shash));
    assert_eq!(fp2_rb_c.as_deref(), Some(prev_fp2));
}

#[test]
fn p2a2_h2_strict_canonical_identity_transitions_mismatch_malformed_and_contradictory_sig() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(&tmp);
    let repo = tmp.path().join("repo_h2");
    let sha = init_git_repo(&repo);
    let resolver = UnifiedSymbolResolver::new();

    // 1. Top-level -> Nested transition with identical function subtree MUST NOT be AnchorUnchanged!
    fs::write(
        repo.join("mod_t.py"),
        "def verify(x: int) -> bool:\n    return x > 0\n",
    )
    .unwrap();
    let top_saved = upsert_memory_shard_with_resolver(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "top-level verify must stay top-level".to_string(),
            anchors_raw: vec![("mod_t.py".to_string(), Some("verify".to_string()))],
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
    assert_eq!(
        top_saved.shard.anchors[0].canonical_key.as_deref(),
        Some("mod_t.py::verify#function")
    );

    fs::write(
        repo.join("mod_t.py"),
        "def outer():\n    def verify(x: int) -> bool:\n        return x > 0\n",
    )
    .unwrap();
    let (st_top_to_nested, _) =
        verify_shard_against_disk_with_resolver(&top_saved.shard, &repo, &resolver);
    assert_eq!(st_top_to_nested, AnchorState::CodeModifiedSinceSaved);

    // 2. Nested -> Top-level transition with identical function subtree MUST NOT be AnchorUnchanged!
    fs::write(
        repo.join("mod_n.py"),
        "def outer():\n    def inner(x: int) -> bool:\n        return x > 0\n",
    )
    .unwrap();
    let nested_saved = upsert_memory_shard_with_resolver(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "nested outer.inner must stay nested".to_string(),
            anchors_raw: vec![("mod_n.py".to_string(), Some("outer.inner".to_string()))],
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
    assert_eq!(
        nested_saved.shard.anchors[0].canonical_key.as_deref(),
        Some("mod_n.py::outer.inner#function")
    );

    fs::write(
        repo.join("mod_n.py"),
        "def inner(x: int) -> bool:\n    return x > 0\n",
    )
    .unwrap();
    let (st_nested_to_top, _) =
        verify_shard_against_disk_with_resolver(&nested_saved.shard, &repo, &resolver);
    assert_eq!(st_nested_to_top, AnchorState::CodeModifiedSinceSaved);

    // 3. Unique -> Ambiguous transition (overload added & conditional duplicate added) -> AmbiguousTarget
    fs::write(
        repo.join("mod_u.py"),
        "def parse(x: int) -> bool:\n    return x > 0\n",
    )
    .unwrap();
    let uniq_saved = upsert_memory_shard_with_resolver(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "unique parse becomes ambiguous when overloaded".to_string(),
            anchors_raw: vec![("mod_u.py".to_string(), Some("parse".to_string()))],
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
        repo.join("mod_u.py"),
        "from typing import overload\n\n@overload\ndef parse(x: int) -> bool: ...\n\n@overload\ndef parse(x: str) -> bool: ...\n",
    )
    .unwrap();
    let (st_amb_ov, _) =
        verify_shard_against_disk_with_resolver(&uniq_saved.shard, &repo, &resolver);
    assert_eq!(st_amb_ov, AnchorState::AmbiguousTarget);

    fs::write(
        repo.join("mod_u.py"),
        "if True:\n    def parse(x: int) -> bool:\n        return x > 0\nelse:\n    def parse(x: int) -> bool:\n        return x < 0\n",
    )
    .unwrap();
    let (st_amb_cond, _) =
        verify_shard_against_disk_with_resolver(&uniq_saved.shard, &repo, &resolver);
    assert_eq!(st_amb_cond, AnchorState::AmbiguousTarget);

    // 4. Canonical path mismatch, malformed canonical keys, and contradictory signature metadata
    //    must NEVER fall back to symbol_name!
    let auth_bytes = fs::read(repo.join("auth.py")).unwrap();
    let auth_spec = resolver
        .build_anchor_from_bytes("auth.py", &auth_bytes, Some("verify_token"))
        .unwrap();
    let auth_fp2 = auth_spec.fp_v2_ast.as_deref().unwrap();

    // Path mismatch
    let path_mismatch = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "auth.py",
            symbol_name: Some("verify_token"),
            canonical_key: Some("other.py::verify_token#function"),
            signature_hash: None,
            fp_v1_legacy: None,
            fp_v2_ast: Some(auth_fp2),
        },
        &auth_bytes,
    );
    assert_eq!(path_mismatch.state, AnchorState::VerificationUnavailable);

    // Malformed canonical keys
    for bad_ck in [
        "auth.py::verify_token",
        "auth.py::verify_token#",
        "not_a_canonical_key",
        "auth.py::.verify_token#function",
        "auth.py::verify_token#function#",
        "auth.py::verify_token#function#a#b",
        "",
    ] {
        let ver = resolver.verify_anchor_bytes(
            &AnchorVerifyInput {
                rel_path: "auth.py",
                symbol_name: Some("verify_token"),
                canonical_key: Some(bad_ck),
                signature_hash: None,
                fp_v1_legacy: None,
                fp_v2_ast: Some(auth_fp2),
            },
            &auth_bytes,
        );
        assert_eq!(
            ver.state,
            AnchorState::VerificationUnavailable,
            "malformed canonical key '{bad_ck}' must fail closed"
        );
    }

    // Contradictory signature metadata (all 3 mismatch directions)
    let ov_src = b"from typing import overload\n\n@overload\ndef parse(x: int) -> bool: ...\n\n@overload\ndef parse(x: str) -> bool: ...\n";
    let ov_ext = priornoesis_graph::python::extract_python_file("ov.py", ov_src);
    let ov_int = ov_ext
        .symbols
        .iter()
        .find(|s| s.param_specs[0].annotation.as_deref() == Some("int"))
        .unwrap();
    let ov_str = ov_ext
        .symbols
        .iter()
        .find(|s| s.param_specs[0].annotation.as_deref() == Some("str"))
        .unwrap();
    let ov_int_ck = ov_int.key.to_canonical_string();
    let ov_int_fp2 = ov_int.fingerprint.as_ref().unwrap().as_storage_string();

    // (a) canonical_key has no sig_hash, column has sig_hash
    let contra_a = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "auth.py",
            symbol_name: Some("verify_token"),
            canonical_key: Some("auth.py::verify_token#function"),
            signature_hash: Some("deadbeef"),
            fp_v1_legacy: None,
            fp_v2_ast: Some(auth_fp2),
        },
        &auth_bytes,
    );
    assert_eq!(contra_a.state, AnchorState::VerificationUnavailable);

    // (b) canonical_key has int sig_hash, column has str sig_hash
    let contra_b = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "ov.py",
            symbol_name: Some("parse"),
            canonical_key: Some(&ov_int_ck),
            signature_hash: ov_str.key.sig_hash.as_deref(),
            fp_v1_legacy: None,
            fp_v2_ast: Some(&ov_int_fp2),
        },
        ov_src,
    );
    assert_eq!(contra_b.state, AnchorState::VerificationUnavailable);

    // (c) canonical_key has int sig_hash, column is None
    let contra_c = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "ov.py",
            symbol_name: Some("parse"),
            canonical_key: Some(&ov_int_ck),
            signature_hash: None,
            fp_v1_legacy: None,
            fp_v2_ast: Some(&ov_int_fp2),
        },
        ov_src,
    );
    assert_eq!(contra_c.state, AnchorState::VerificationUnavailable);

    // 5. build_anchor_from_bytes rejects malformed or path-mismatched :: canonical input
    assert!(matches!(
        resolver.build_anchor_from_bytes("auth.py", &auth_bytes, Some("auth.py::verify_token")),
        Err(ResolveError::Unavailable(_))
    ));
    assert!(matches!(
        resolver.build_anchor_from_bytes(
            "auth.py",
            &auth_bytes,
            Some("other.py::verify_token#function")
        ),
        Err(ResolveError::Unavailable(_))
    ));
}

struct MutatingHookResolver<F: Fn(&AnchorVerifyInput<'_>) + Send + Sync> {
    inner: UnifiedSymbolResolver,
    hook: Mutex<F>,
}

impl<F: Fn(&AnchorVerifyInput<'_>) + Send + Sync> SymbolResolver for MutatingHookResolver<F> {
    fn resolve(&self, code_root: &Path, key: &SymbolKey) -> Result<ResolvedSymbol, ResolveError> {
        self.inner.resolve(code_root, key)
    }

    fn fingerprint(&self, key: &SymbolKey, source_bytes: &[u8]) -> Result<priornoesis_symbol::Fingerprint, ResolveError> {
        self.inner.fingerprint(key, source_bytes)
    }
}

impl<F: Fn(&AnchorVerifyInput<'_>) + Send + Sync> AnchorResolver for MutatingHookResolver<F> {
    fn build_anchor_from_bytes(
        &self,
        rel_path: &str,
        source_bytes: &[u8],
        symbol_hint: Option<&str>,
    ) -> Result<ResolvedAnchorSpec, ResolveError> {
        self.inner
            .build_anchor_from_bytes(rel_path, source_bytes, symbol_hint)
    }

    fn verify_anchor_bytes(
        &self,
        input: &AnchorVerifyInput<'_>,
        source_bytes: &[u8],
    ) -> AnchorVerification {
        let res = self.inner.verify_anchor_bytes(input, source_bytes);
        if let Ok(guard) = self.hook.lock() {
            guard(input);
        }
        res
    }

    fn is_ast_v2_compatible(&self, raw_fp_v2: &str) -> bool {
        self.inner.is_ast_v2_compatible(raw_fp_v2)
    }

    fn matches_relocation_candidate(
        &self,
        input: &AnchorVerifyInput<'_>,
        candidate_rel_path: &str,
        candidate_bytes: &[u8],
    ) -> Option<Option<String>> {
        self.inner
            .matches_relocation_candidate(input, candidate_rel_path, candidate_bytes)
    }
}

fn seed_legacy_shard(
    storage: &StorageManager,
    store_key: &str,
    shard_id: &str,
    anchor_id: &str,
    rel_path: &str,
    symbol_name: &str,
    fp_v1_legacy: &str,
) {
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
    sdb.conn()
        .execute(
            "INSERT INTO memory_shards (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json, corroboration_count, version, created_at, updated_at)
             VALUES (?1, ?2, 'HIDDEN_INVARIANT', 'CAS test invariant statement', 'repository', 'TENTATIVE', 'active', 'test', '{}', 1, 1, 1.0, 1.0)",
            rusqlite::params![shard_id, store_key],
        )
        .unwrap();
    sdb.conn()
        .execute(
            "INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, symbol_name, fp_v1_legacy, last_state)
             VALUES (?1, ?2, 0, ?3, ?4, ?5, 'ANCHOR_UNCHANGED')",
            rusqlite::params![anchor_id, shard_id, rel_path, symbol_name, fp_v1_legacy],
        )
        .unwrap();
}

fn read_store_revision(storage: &StorageManager, store_key: &str) -> i64 {
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    sdb.conn()
        .query_row(
            "SELECT revision FROM memory_store_revisions WHERE store_key = ?1",
            rusqlite::params![store_key],
            |r| r.get(0),
        )
        .unwrap_or(0)
}

#[test]
fn p2a2_h3_upgrade_legacy_anchors_row_level_cas_prevents_stale_overwrite() {
    let auth_src = "def verify_token(tok: str) -> bool:\n    return bool(tok)\n";
    let fp_auth =
        priornoesis_symbol::legacy_v1::python_rust_symbol_fingerprint(auth_src, "verify_token").unwrap();

    // 1. Concurrent file relocation -> skipped_stale_cas == 1, moved.py preserved, revision unchanged
    {
        let tmp = TempDir::new().unwrap();
        let storage = setup_storage(&tmp);
        let repo = tmp.path().join("repo_cas1");
        init_git_repo(&repo);
        fs::write(repo.join("auth.py"), auth_src).unwrap();
        let ctx = priornoesis_core::git::resolve_store_context(&repo);
        seed_legacy_shard(
            &storage,
            &ctx.store_key,
            "mem_cas_reloc",
            "anc_cas_reloc",
            "auth.py",
            "verify_token",
            &fp_auth,
        );

        let st_clone = setup_storage(&tmp);
        let repo_clone = repo.clone();
        let done = Arc::new(Mutex::new(false));
        let done_c = Arc::clone(&done);
        let rev_before = read_store_revision(&storage, &ctx.store_key);
        let resolver = MutatingHookResolver {
            inner: UnifiedSymbolResolver::new(),
            hook: Mutex::new(move |_input: &AnchorVerifyInput<'_>| {
                let mut d = done_c.lock().unwrap();
                if !*d {
                    *d = true;
                    assert!(relocate_anchor_file(
                        &st_clone,
                        &repo_clone,
                        "anc_cas_reloc",
                        "moved.py"
                    )
                    .unwrap());
                }
            }),
        };
        let rep = upgrade_legacy_anchors(&storage, &repo, &resolver).unwrap();
        assert_eq!(rep.upgraded, 0);
        assert_eq!(rep.skipped_stale_cas, 1);
        // relocate_anchor_file bumped revision once (+1); upgrade_legacy_anchors must NOT bump it further
        assert_eq!(read_store_revision(&storage, &ctx.store_key), rev_before + 1);
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let (fpath, fp2): (String, Option<String>) = sdb
            .conn()
            .query_row(
                "SELECT file_path, fp_v2_ast FROM memory_anchors WHERE anchor_id = 'anc_cas_reloc'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(fpath, "moved.py");
        assert_eq!(fp2, None);
    }

    // 2. Concurrent shard status -> forgotten -> skipped_stale_cas == 1, fp_v2_ast remains NULL
    {
        let tmp = TempDir::new().unwrap();
        let storage = setup_storage(&tmp);
        let repo = tmp.path().join("repo_cas2");
        init_git_repo(&repo);
        fs::write(repo.join("auth.py"), auth_src).unwrap();
        let ctx = priornoesis_core::git::resolve_store_context(&repo);
        seed_legacy_shard(
            &storage,
            &ctx.store_key,
            "mem_cas_forget",
            "anc_cas_forget",
            "auth.py",
            "verify_token",
            &fp_auth,
        );
        let rev_before = read_store_revision(&storage, &ctx.store_key);
        let st_clone = setup_storage(&tmp);
        let resolver = MutatingHookResolver {
            inner: UnifiedSymbolResolver::new(),
            hook: Mutex::new(move |_input: &AnchorVerifyInput<'_>| {
                let sdb = st_clone
                    .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
                    .unwrap();
                sdb.conn()
                    .execute(
                        "UPDATE memory_shards SET status = 'forgotten' WHERE id = 'mem_cas_forget'",
                        [],
                    )
                    .unwrap();
            }),
        };
        let rep = upgrade_legacy_anchors(&storage, &repo, &resolver).unwrap();
        assert_eq!(rep.upgraded, 0);
        assert_eq!(rep.skipped_stale_cas, 1);
        assert_eq!(read_store_revision(&storage, &ctx.store_key), rev_before);
    }

    // 3. Concurrent fp_v1_legacy / canonical_key / signature_hash edit -> skipped_stale_cas == 1
    {
        let tmp = TempDir::new().unwrap();
        let storage = setup_storage(&tmp);
        let repo = tmp.path().join("repo_cas3");
        init_git_repo(&repo);
        fs::write(repo.join("auth.py"), auth_src).unwrap();
        let ctx = priornoesis_core::git::resolve_store_context(&repo);
        seed_legacy_shard(
            &storage,
            &ctx.store_key,
            "mem_cas_meta",
            "anc_cas_meta",
            "auth.py",
            "verify_token",
            &fp_auth,
        );
        let rev_before = read_store_revision(&storage, &ctx.store_key);
        let st_clone = setup_storage(&tmp);
        let resolver = MutatingHookResolver {
            inner: UnifiedSymbolResolver::new(),
            hook: Mutex::new(move |_input: &AnchorVerifyInput<'_>| {
                let sdb = st_clone
                    .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
                    .unwrap();
                sdb.conn()
                    .execute(
                        "UPDATE memory_anchors SET fp_v1_legacy = 'py-v1-rust:concurrent' WHERE anchor_id = 'anc_cas_meta'",
                        [],
                    )
                    .unwrap();
            }),
        };
        let rep = upgrade_legacy_anchors(&storage, &repo, &resolver).unwrap();
        assert_eq!(rep.upgraded, 0);
        assert_eq!(rep.skipped_stale_cas, 1);
        assert_eq!(read_store_revision(&storage, &ctx.store_key), rev_before);
    }

    // 4. Partial race: 2 legacy anchors (A untouched, B concurrently modified) -> upgraded == 1, skipped_stale_cas == 1, revision +1
    {
        let tmp = TempDir::new().unwrap();
        let storage = setup_storage(&tmp);
        let repo = tmp.path().join("repo_cas4");
        init_git_repo(&repo);
        fs::write(repo.join("auth.py"), auth_src).unwrap();
        let other_src = "def other_fn(x: int) -> int:\n    return x\n";
        fs::write(repo.join("other.py"), other_src).unwrap();
        let fp_other =
            priornoesis_symbol::legacy_v1::python_rust_symbol_fingerprint(other_src, "other_fn").unwrap();
        let ctx = priornoesis_core::git::resolve_store_context(&repo);
        seed_legacy_shard(
            &storage,
            &ctx.store_key,
            "mem_cas_a",
            "anc_cas_a",
            "auth.py",
            "verify_token",
            &fp_auth,
        );
        seed_legacy_shard(
            &storage,
            &ctx.store_key,
            "mem_cas_b",
            "anc_cas_b",
            "other.py",
            "other_fn",
            &fp_other,
        );
        let rev_before = read_store_revision(&storage, &ctx.store_key);
        let st_clone = setup_storage(&tmp);
        let resolver = MutatingHookResolver {
            inner: UnifiedSymbolResolver::new(),
            hook: Mutex::new(move |input: &AnchorVerifyInput<'_>| {
                if input.rel_path == "other.py" {
                    let sdb = st_clone
                        .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
                        .unwrap();
                    sdb.conn()
                        .execute(
                            "UPDATE memory_anchors SET canonical_key = 'concurrent::key#function' WHERE anchor_id = 'anc_cas_b'",
                            [],
                        )
                        .unwrap();
                }
            }),
        };
        let rep = upgrade_legacy_anchors(&storage, &repo, &resolver).unwrap();
        assert_eq!(rep.upgraded, 1);
        assert_eq!(rep.skipped_stale_cas, 1);
        assert_eq!(read_store_revision(&storage, &ctx.store_key), rev_before + 1);

        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let fp2_a: Option<String> = sdb
            .conn()
            .query_row(
                "SELECT fp_v2_ast FROM memory_anchors WHERE anchor_id = 'anc_cas_a'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let (ck_b, fp2_b): (Option<String>, Option<String>) = sdb
            .conn()
            .query_row(
                "SELECT canonical_key, fp_v2_ast FROM memory_anchors WHERE anchor_id = 'anc_cas_b'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert!(fp2_a.as_deref().is_some_and(|s| s.starts_with("ast-v2:python:1:1:")));
        assert_eq!(ck_b.as_deref(), Some("concurrent::key#function"));
        assert_eq!(fp2_b, None);
    }
}

fn cpython_v133_symbol_fingerprint(source: &str, symbol: &str) -> String {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let memory_py = manifest_dir
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("jev-suite-installer/scripts/memory.py");
    let require_ext = std::env::var("JEV_REQUIRE_EXTERNAL_FIXTURES").as_deref() == Ok("1");
    if require_ext && !memory_py.is_file() {
        panic!(
            "JEV_REQUIRE_EXTERNAL_FIXTURES=1 but missing {}",
            memory_py.display()
        );
    }

    let script = if memory_py.is_file() {
        r#"
import importlib.util, sys
mod_path, sym = sys.argv[1], sys.argv[2]
src = sys.stdin.read()
spec = importlib.util.spec_from_file_location("jev_v133_memory", mod_path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
fp = mod._python_symbol_fingerprint(src, sym)
assert fp and fp.startswith("sha1:"), f"unexpected fp: {fp}"
print(fp)
"#
    } else {
        r#"
import ast, hashlib, sys
_unused, sym = sys.argv[1], sys.argv[2]
src = sys.stdin.read()
tree = ast.parse(src)
target_full = sym.lstrip(".")
target_leaf = target_full.split(".")[-1]
matched = None
for node in tree.body:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        if node.name in (target_full, target_leaf):
            matched = node
            if isinstance(node, ast.ClassDef) and "." in target_full:
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == target_leaf:
                        matched = item
                        break
            if matched is not None and (node.name == target_full or "." not in target_full):
                break
    if isinstance(node, ast.ClassDef):
        for item in node.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = f"{node.name}.{item.name}"
                if qual == target_full or (matched is None and item.name == target_leaf):
                    matched = item
                    if qual == target_full:
                        break
if matched is None:
    for sub in ast.walk(tree):
        if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and sub.name == target_leaf:
            matched = sub
            break
body = getattr(matched, "body", None)
if isinstance(body, list) and len(body) > 1 and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) and isinstance(body[0].value.value, str):
    matched.body = body[1:]
dumped = ast.dump(matched, annotate_fields=True, include_attributes=False)
print("sha1:" + hashlib.sha1(dumped.encode("utf-8")).hexdigest()[:16])
"#
    };

    let mut child = Command::new("python3")
        .arg("-c")
        .arg(script)
        .arg(&memory_py)
        .arg(symbol)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("python3 must be available for VG-2A2-01");
    use std::io::Write;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(source.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "python3 failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let fp = String::from_utf8_lossy(&out.stdout).trim().to_string();
    assert!(fp.starts_with("sha1:") && fp.len() == 21, "bad fp: {fp}");
    fp
}

#[test]
fn p2a2_h4_cpython_v133_legacy_migration_and_upgrade_e2e() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo_vg");
    init_git_repo(&repo);

    let auth_src = "def verify_token(tok: str) -> bool:\n    \"\"\"Initial docstring.\"\"\"\n    if tok:\n        return True\n    return False\n\nclass AuthService:\n    def check(self, tok: str) -> bool:\n        return verify_token(tok)\n";
    let drifted_old = "def drifted_fn():\n    return 1\n";
    let drifted_new = "def drifted_fn():\n    return 2\n";
    let broken_old = "def broken_fn():\n    return 1\n";
    let broken_new = "def broken_fn(:\n    return 1\n";
    let ambig_src = "if True:\n    def dup(x: int) -> int:\n        return x\nelse:\n    def dup(x: int) -> int:\n        return x + 1\n";

    fs::write(repo.join("auth.py"), auth_src).unwrap();
    fs::write(repo.join("drifted.py"), drifted_new).unwrap();
    fs::write(repo.join("broken.py"), broken_new).unwrap();
    fs::write(repo.join("ambig.py"), ambig_src).unwrap();

    let fp_verify = cpython_v133_symbol_fingerprint(auth_src, "verify_token");
    let fp_check = cpython_v133_symbol_fingerprint(auth_src, "AuthService.check");
    let fp_drifted = cpython_v133_symbol_fingerprint(drifted_old, "drifted_fn");
    let fp_broken = cpython_v133_symbol_fingerprint(broken_old, "broken_fn");
    let fp_ambig = cpython_v133_symbol_fingerprint(ambig_src, "dup");

    let ctx = priornoesis_core::git::resolve_store_context(&repo);
    let v1_mem = tmp.path().join("v1_mem");
    let v1_anc = tmp.path().join("v1_anc");
    let legacy_dir = v1_mem.join(format!("repo_{}", ctx.store_digest));
    fs::create_dir_all(&legacy_dir).unwrap();
    fs::create_dir_all(&v1_anc).unwrap();

    let shards_jsonl = [
        json!({"id": "mem_vg_1", "kind": "HIDDEN_INVARIANT", "statement": "verify_token v1.3.3 invariant", "scope": "repository", "trust": "TENTATIVE", "status": "active", "anchors": [{"file": "auth.py", "symbol": "verify_token", "fingerprint": fp_verify}], "created_at": 100.0, "updated_at": 100.0}),
        json!({"id": "mem_vg_2", "kind": "HIDDEN_INVARIANT", "statement": "AuthService.check v1.3.3 invariant", "scope": "repository", "trust": "TENTATIVE", "status": "active", "anchors": [{"file": "auth.py", "symbol": "AuthService.check", "fingerprint": fp_check}], "created_at": 101.0, "updated_at": 101.0}),
        json!({"id": "mem_vg_3", "kind": "HIDDEN_INVARIANT", "statement": "drifted_fn v1.3.3 mismatch test", "scope": "repository", "trust": "TENTATIVE", "status": "active", "anchors": [{"file": "drifted.py", "symbol": "drifted_fn", "fingerprint": fp_drifted}], "created_at": 102.0, "updated_at": 102.0}),
        json!({"id": "mem_vg_4", "kind": "HIDDEN_INVARIANT", "statement": "broken_fn v1.3.3 parse error test", "scope": "repository", "trust": "TENTATIVE", "status": "active", "anchors": [{"file": "broken.py", "symbol": "broken_fn", "fingerprint": fp_broken}], "created_at": 103.0, "updated_at": 103.0}),
        json!({"id": "mem_vg_5", "kind": "HIDDEN_INVARIANT", "statement": "dup v1.3.3 ordinal ambiguity test", "scope": "repository", "trust": "TENTATIVE", "status": "active", "anchors": [{"file": "ambig.py", "symbol": "dup", "fingerprint": fp_ambig}], "created_at": 104.0, "updated_at": 104.0}),
    ]
    .iter()
    .map(|v| v.to_string())
    .collect::<Vec<_>>()
    .join("\n")
        + "\n";
    fs::write(legacy_dir.join("shards.jsonl"), shards_jsonl).unwrap();

    let bin = env!("CARGO_BIN_EXE_priornoesis");

    // Flow 1: Migrate with --no-python-bridge -> upgrade disabled -> upgrade --allow-python-bridge -> idempotency
    let s1 = TempDir::new().unwrap();
    let st1 = setup_storage(&s1);
    let mig1 = Command::new(bin)
        .env("JEV_CONFIG_DIR", &st1.paths.config_dir)
        .env("JEV_DATA_DIR", &st1.paths.data_dir)
        .env("JEV_CACHE_DIR", &st1.paths.cache_dir)
        .args([
            "migrate",
            "--from-v1",
            "--no-python-bridge",
            "--repo",
            &repo.to_string_lossy(),
            "--v1-memory-dir",
            &v1_mem.to_string_lossy(),
            "--v1-anchor-dir",
            &v1_anc.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(mig1.status.success(), "{}", String::from_utf8_lossy(&mig1.stderr));
    let mig1_v: serde_json::Value = serde_json::from_slice(&mig1.stdout).unwrap();
    assert_eq!(mig1_v["summary"]["shards_migrated"], 5);
    assert_eq!(mig1_v["summary"]["anchors_unavailable"], 5);

    let orig_ids: HashMap<String, String> = {
        let sdb = st1.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let mut stmt = sdb
            .conn()
            .prepare("SELECT shard_id, anchor_id, fp_v1_legacy, fp_v2_ast, canonical_key, last_state FROM memory_anchors")
            .unwrap();
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, String>(5)?,
                ))
            })
            .unwrap();
        let mut m = HashMap::new();
        for row in rows {
            let (sid, aid, fp1, fp2, ck, lstate) = row.unwrap();
            assert!(fp1.as_deref().is_some_and(|s| s.starts_with("sha1:")));
            assert_eq!(fp2, None);
            assert_eq!(ck, None);
            assert_eq!(lstate, "VERIFICATION_UNAVAILABLE");
            m.insert(sid, aid);
        }
        m
    };

    // Bridge disabled -> 0 upgraded, 5 skipped_unavailable
    let up_off = Command::new(bin)
        .env("JEV_CONFIG_DIR", &st1.paths.config_dir)
        .env("JEV_DATA_DIR", &st1.paths.data_dir)
        .env("JEV_CACHE_DIR", &st1.paths.cache_dir)
        .args(["memory", "upgrade-anchors", "--repo", &repo.to_string_lossy()])
        .output()
        .unwrap();
    assert!(up_off.status.success());
    let up_off_v: serde_json::Value = serde_json::from_slice(&up_off.stdout).unwrap();
    assert_eq!(up_off_v["upgraded"], 0);
    assert_eq!(up_off_v["skipped_unavailable"], 5);
    assert_eq!(up_off_v["skipped_stale_cas"], 0);

    // Bridge enabled -> 2 upgraded, 1 modified, 1 unavailable, 1 ambiguous
    let up_on = Command::new(bin)
        .env("JEV_CONFIG_DIR", &st1.paths.config_dir)
        .env("JEV_DATA_DIR", &st1.paths.data_dir)
        .env("JEV_CACHE_DIR", &st1.paths.cache_dir)
        .args([
            "memory",
            "upgrade-anchors",
            "--repo",
            &repo.to_string_lossy(),
            "--allow-python-bridge",
        ])
        .output()
        .unwrap();
    assert!(up_on.status.success(), "{}", String::from_utf8_lossy(&up_on.stderr));
    let up_on_v: serde_json::Value = serde_json::from_slice(&up_on.stdout).unwrap();
    assert_eq!(up_on_v["upgraded"], 2);
    assert_eq!(up_on_v["skipped_modified"], 1);
    assert_eq!(up_on_v["skipped_unavailable"], 1);
    assert_eq!(up_on_v["skipped_ambiguous"], 1);
    assert_eq!(up_on_v["skipped_stale_cas"], 0);

    // Verify AnchorIds + fp_v1_legacy preserved and AST-v2 + canonical_key populated
    let shards = priornoesis_memory::store::load_store_shards(
        st1.open_state_db(LockWaitBudget::DEFAULT_RECALL)
            .unwrap()
            .conn(),
        &ctx.store_key,
    )
    .unwrap();
    for s in &shards {
        let a = &s.anchors[0];
        assert_eq!(a.anchor_id, orig_ids[&s.id]);
        assert!(a.fp_v1_legacy.as_deref().is_some_and(|v| v.starts_with("sha1:")));
        match s.id.as_str() {
            "mem_vg_1" => {
                assert_eq!(a.canonical_key.as_deref(), Some("auth.py::verify_token#function"));
                assert!(a.fp_v2_ast.as_deref().is_some_and(|v| v.starts_with("ast-v2:python:1:1:")));
            }
            "mem_vg_2" => {
                assert_eq!(a.canonical_key.as_deref(), Some("auth.py::AuthService.check#method"));
                assert!(a.fp_v2_ast.as_deref().is_some_and(|v| v.starts_with("ast-v2:python:1:1:")));
            }
            _ => {
                assert_eq!(a.canonical_key, None);
                assert_eq!(a.fp_v2_ast, None);
            }
        }
    }

    // Reformat auth.py docstring/comments -> default UnifiedSymbolResolver (bridge OFF!) verifies AnchorUnchanged via AST-v2!
    fs::write(
        repo.join("auth.py"),
        "# pure comment edit\ndef verify_token(\n    tok: str\n) -> bool:\n    \"\"\"Changed docstring.\"\"\"\n    if tok:\n        return True\n    return False\n\nclass AuthService:\n    def check(self, tok: str) -> bool:\n        \"\"\"Added docstring.\"\"\"\n        return verify_token(tok)\n",
    )
    .unwrap();
    let default_resolver = UnifiedSymbolResolver::new();
    for s in shards.iter().filter(|s| s.id == "mem_vg_1" || s.id == "mem_vg_2") {
        let (st, _) = verify_shard_against_disk_with_resolver(s, &repo, &default_resolver);
        assert_eq!(st, AnchorState::AnchorUnchanged);
    }

    // Idempotent second upgrade run -> upgraded == 0, already_v2 == 2, revision unchanged
    let rev_before = read_store_revision(&st1, &ctx.store_key);
    let up_idem = Command::new(bin)
        .env("JEV_CONFIG_DIR", &st1.paths.config_dir)
        .env("JEV_DATA_DIR", &st1.paths.data_dir)
        .env("JEV_CACHE_DIR", &st1.paths.cache_dir)
        .args([
            "memory",
            "upgrade-anchors",
            "--repo",
            &repo.to_string_lossy(),
            "--allow-python-bridge",
        ])
        .output()
        .unwrap();
    assert!(up_idem.status.success());
    let up_idem_v: serde_json::Value = serde_json::from_slice(&up_idem.stdout).unwrap();
    assert_eq!(up_idem_v["upgraded"], 0);
    assert_eq!(up_idem_v["already_v2"], 2);
    assert_eq!(up_idem_v["skipped_modified"], 1);
    assert_eq!(up_idem_v["skipped_unavailable"], 1);
    assert_eq!(up_idem_v["skipped_ambiguous"], 1);
    assert_eq!(read_store_revision(&st1, &ctx.store_key), rev_before);

    // Flow 2: Fresh storage with original auth.py, direct `priornoesis migrate --from-v1` (bridge ON) + idempotent re-run
    fs::write(repo.join("auth.py"), auth_src).unwrap();
    let s2 = TempDir::new().unwrap();
    let st2 = setup_storage(&s2);
    let mig2 = Command::new(bin)
        .env("JEV_CONFIG_DIR", &st2.paths.config_dir)
        .env("JEV_DATA_DIR", &st2.paths.data_dir)
        .env("JEV_CACHE_DIR", &st2.paths.cache_dir)
        .args([
            "migrate",
            "--from-v1",
            "--repo",
            &repo.to_string_lossy(),
            "--v1-memory-dir",
            &v1_mem.to_string_lossy(),
            "--v1-anchor-dir",
            &v1_anc.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(mig2.status.success(), "{}", String::from_utf8_lossy(&mig2.stderr));
    let mig2_v: serde_json::Value = serde_json::from_slice(&mig2.stdout).unwrap();
    assert_eq!(mig2_v["summary"]["shards_migrated"], 5);
    assert_eq!(mig2_v["summary"]["anchors_unavailable"], 1);

    let shards2 = priornoesis_memory::store::load_store_shards(
        st2.open_state_db(LockWaitBudget::DEFAULT_RECALL)
            .unwrap()
            .conn(),
        &ctx.store_key,
    )
    .unwrap();
    for s in &shards2 {
        let a = &s.anchors[0];
        match s.id.as_str() {
            "mem_vg_1" | "mem_vg_2" => {
                assert_eq!(a.last_state, AnchorState::AnchorUnchanged);
                assert!(a.fp_v2_ast.as_deref().is_some_and(|v| v.starts_with("ast-v2:python:1:1:")));
            }
            "mem_vg_3" => {
                assert_eq!(a.last_state, AnchorState::CodeModifiedSinceSaved);
                assert_eq!(a.fp_v2_ast, None);
            }
            "mem_vg_4" => {
                assert_eq!(a.last_state, AnchorState::VerificationUnavailable);
                assert_eq!(a.fp_v2_ast, None);
            }
            "mem_vg_5" => {
                assert_eq!(a.last_state, AnchorState::AmbiguousTarget);
                assert_eq!(a.fp_v2_ast, None);
            }
            other => panic!("unexpected shard {other}"),
        }
    }

    let mig2_idem = Command::new(bin)
        .env("JEV_CONFIG_DIR", &st2.paths.config_dir)
        .env("JEV_DATA_DIR", &st2.paths.data_dir)
        .env("JEV_CACHE_DIR", &st2.paths.cache_dir)
        .args([
            "migrate",
            "--from-v1",
            "--repo",
            &repo.to_string_lossy(),
            "--v1-memory-dir",
            &v1_mem.to_string_lossy(),
            "--v1-anchor-dir",
            &v1_anc.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(mig2_idem.status.success());
    let mig2_idem_v: serde_json::Value = serde_json::from_slice(&mig2_idem.stdout).unwrap();
    assert_eq!(mig2_idem_v["summary"]["shards_migrated"], 0);
    assert_eq!(mig2_idem_v["summary"]["shards_skipped"], 5);
    assert_eq!(mig2_idem_v["summary"]["shards_rebound"], 0);
}
