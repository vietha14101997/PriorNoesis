use priornoesis_core::git::resolve_store_context;
use priornoesis_core::{now_unix_secs, DeliveryScope, Platform};
use priornoesis_locate::{evaluate_freshness_and_open, FreshnessPolicy};
use priornoesis_memory::{upsert_memory_shard, ShardKind, ShardScope, UpsertRequest};
use priornoesis_storage::{LockWaitBudget, StorageManager, StoragePaths, LOCATE_ARTIFACT_TTL_SECS};
use rusqlite::params;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

fn jev_bin() -> &'static str {
    env!("CARGO_BIN_EXE_priornoesis")
}

#[cfg(unix)]
struct PermRestoreGuard {
    paths: Vec<(PathBuf, u32)>,
}

#[cfg(unix)]
impl Drop for PermRestoreGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        for (p, mode) in self.paths.iter().rev() {
            let _ = fs::set_permissions(p, fs::Permissions::from_mode(*mode));
        }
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
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

// ---------------------------------------------------------------------------
// Standalone pure-Rust BLAKE3-256 implementation for L5 legacy wire fixture
// (Strictly independent of candidate `priornoesis_core`/`priornoesis_locate`/`priornoesis_storage` serializers)
// ---------------------------------------------------------------------------
const B3_IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];
const B3_MSG_PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const B3_CHUNK_START: u32 = 1 << 0;
const B3_CHUNK_END: u32 = 1 << 1;
const B3_PARENT: u32 = 1 << 2;
const B3_ROOT: u32 = 1 << 3;

#[inline]
fn b3_g(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(mx);
    s[d] = (s[d] ^ s[a]).rotate_right(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(12);
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(my);
    s[d] = (s[d] ^ s[a]).rotate_right(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(7);
}

fn b3_round(s: &mut [u32; 16], m: &[u32; 16]) {
    b3_g(s, 0, 4, 8, 12, m[0], m[1]);
    b3_g(s, 1, 5, 9, 13, m[2], m[3]);
    b3_g(s, 2, 6, 10, 14, m[4], m[5]);
    b3_g(s, 3, 7, 11, 15, m[6], m[7]);
    b3_g(s, 0, 5, 10, 15, m[8], m[9]);
    b3_g(s, 1, 6, 11, 12, m[10], m[11]);
    b3_g(s, 2, 7, 8, 13, m[12], m[13]);
    b3_g(s, 3, 4, 9, 14, m[14], m[15]);
}

fn b3_compress(cv: &[u32; 8], block_words: &[u32; 16], counter: u64, block_len: u32, flags: u32) -> [u32; 16] {
    let mut state = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        B3_IV[0], B3_IV[1], B3_IV[2], B3_IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut m = *block_words;
    for r in 0..7 {
        b3_round(&mut state, &m);
        if r < 6 {
            let mut next = [0u32; 16];
            for (i, &idx) in B3_MSG_PERM.iter().enumerate() {
                next[i] = m[idx];
            }
            m = next;
        }
    }
    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
    }
    state
}

fn b3_words_from_le(block: &[u8]) -> [u32; 16] {
    let mut padded = [0u8; 64];
    padded[..block.len()].copy_from_slice(block);
    let mut words = [0u32; 16];
    for (i, w) in words.iter_mut().enumerate() {
        *w = u32::from_le_bytes([
            padded[i * 4],
            padded[i * 4 + 1],
            padded[i * 4 + 2],
            padded[i * 4 + 3],
        ]);
    }
    words
}

fn b3_chunk_cv_and_last(chunk: &[u8], chunk_counter: u64, is_root: bool) -> [u32; 8] {
    let mut cv = B3_IV;
    if chunk.is_empty() {
        let mut flags = B3_CHUNK_START | B3_CHUNK_END;
        if is_root {
            flags |= B3_ROOT;
        }
        let out = b3_compress(&cv, &[0u32; 16], chunk_counter, 0, flags);
        return out[..8].try_into().unwrap();
    }
    let blocks: Vec<&[u8]> = chunk.chunks(64).collect();
    for (idx, blk) in blocks.iter().enumerate() {
        let mut flags = 0u32;
        if idx == 0 {
            flags |= B3_CHUNK_START;
        }
        if idx + 1 == blocks.len() {
            flags |= B3_CHUNK_END;
            if is_root {
                flags |= B3_ROOT;
            }
        }
        let words = b3_words_from_le(blk);
        let out = b3_compress(&cv, &words, chunk_counter, blk.len() as u32, flags);
        cv = out[..8].try_into().unwrap();
    }
    cv
}

fn standalone_blake3_256(input: &[u8]) -> [u8; 32] {
    if input.len() <= 1024 {
        let cv = b3_chunk_cv_and_last(input, 0, true);
        let mut out = [0u8; 32];
        for (i, w) in cv.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
        return out;
    }

    let chunks: Vec<&[u8]> = input.chunks(1024).collect();
    let total_chunks = chunks.len();
    let mut stack: Vec<[u32; 8]> = Vec::new();
    for (idx, ch) in chunks.into_iter().enumerate() {
        let mut cv = b3_chunk_cv_and_last(ch, idx as u64, false);
        let mut total = (idx + 1) as u64;
        while total & 1 == 0 && idx + 1 < total_chunks {
            let left = stack.pop().unwrap();
            let mut m = [0u32; 16];
            m[..8].copy_from_slice(&left);
            m[8..].copy_from_slice(&cv);
            let out = b3_compress(&B3_IV, &m, 0, 64, B3_PARENT);
            cv = out[..8].try_into().unwrap();
            total >>= 1;
        }
        if idx + 1 == total_chunks {
            while stack.len() > 1 {
                let left = stack.pop().unwrap();
                let mut m = [0u32; 16];
                m[..8].copy_from_slice(&left);
                m[8..].copy_from_slice(&cv);
                let out = b3_compress(&B3_IV, &m, 0, 64, B3_PARENT);
                cv = out[..8].try_into().unwrap();
            }
            if let Some(left) = stack.pop() {
                let mut m = [0u32; 16];
                m[..8].copy_from_slice(&left);
                m[8..].copy_from_slice(&cv);
                let out = b3_compress(&B3_IV, &m, 0, 64, B3_PARENT | B3_ROOT);
                cv = out[..8].try_into().unwrap();
            }
        }
        stack.push(cv);
    }
    let root_cv = stack.pop().unwrap();
    let mut out = [0u8; 32];
    for (i, w) in root_cv.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn standalone_framed_blake3_hex(parts: &[(&[u8], &[u8])]) -> String {
    let mut framed = Vec::new();
    for &(tag, data) in parts {
        framed.extend_from_slice(&(tag.len() as u32).to_le_bytes());
        framed.extend_from_slice(tag);
        framed.extend_from_slice(&(data.len() as u64).to_le_bytes());
        framed.extend_from_slice(data);
    }
    hex_lower(&standalone_blake3_256(&framed))
}

struct V44Env {
    _tmp: TempDir,
    home: PathBuf,
    tmpdir: PathBuf,
    cfg: PathBuf,
    data: PathBuf,
    cache: PathBuf,
    repo: PathBuf,
    storage: StorageManager,
}

impl V44Env {
    fn new(name: &str) -> Self {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let tmpdir = tmp.path().join("tmp");
        let cfg = tmp.path().join("cfg");
        let data = tmp.path().join("data");
        let cache = tmp.path().join("cache");
        let repo = tmp.path().join(name);
        for d in [&home, &tmpdir, &cfg, &data, &cache] {
            fs::create_dir_all(d).unwrap();
        }
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::create_dir_all(repo.join("tests")).unwrap();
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
        run_git(&repo, &["config", "user.email", "v44@jev.local"]);
        run_git(&repo, &["config", "user.name", "JEV V44"]);
        fs::write(
            repo.join("src/retry_policy.rs"),
            "pub fn retry_backoff(attempt: u32) -> u64 { 1u64 << attempt.min(4) }\n",
        )
        .unwrap();
        fs::write(
            repo.join("src/cache_store.rs"),
            "use crate::retry_policy::retry_backoff;\npub fn warm_slot(a: u32) -> u64 { retry_backoff(a) }\n",
        )
        .unwrap();
        fs::write(
            repo.join("src/lib.rs"),
            "pub mod retry_policy;\npub mod cache_store;\n",
        )
        .unwrap();
        fs::write(
            repo.join("tests/retry_test.rs"),
            "use v44::retry_policy::retry_backoff;\npub fn test_retry_backoff() { let _ = retry_backoff(2); }\n",
        )
        .unwrap();
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "initial v44 repo"]);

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

    fn cmd(&self, args: &[&str]) -> Command {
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
        self.cmd(args).output().unwrap()
    }
}

fn seed_two_shards(env: &V44Env) -> [String; 2] {
    let s1 = upsert_memory_shard(
        &env.storage,
        &UpsertRequest {
            repo_root: env.repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Preserve retry_backoff exponential cap in src/retry_policy.rs".into(),
            anchors_raw: vec![],
            evidence: Some("user_explicit".into()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();
    let s2 = upsert_memory_shard(
        &env.storage,
        &UpsertRequest {
            repo_root: env.repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "cache_store warm_slot delegates directly to retry_backoff".into(),
            anchors_raw: vec![("src/cache_store.rs".into(), None)],
            evidence: Some("user_explicit".into()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();
    [s1.shard.id, s2.shard.id]
}

#[cfg(unix)]
fn expected_state_sigs_from_authoritative_shards(
    env: &V44Env,
    store_key: &str,
    candidate_files: &[String],
) -> BTreeMap<String, String> {
    use priornoesis_memory::{
        classify_l4_authority, compute_delivery_identity_v1, has_verified_l5_authority,
        load_recall_candidate_shards_bounded_readonly, BoundedReadOnlyMemoryBudgets,
        DeliveryAnchorIdentity, DeliveryIdentityInput, DELIVERY_IDENTITY_VERSION_PREFIX,
    };
    use priornoesis_storage::{ReadOnlyStateOpen, StateDb};
    use priornoesis_symbol::AnchorState;

    let db = match StateDb::open_coordinated_wal_reader(
        &env.storage.paths.state_db_file,
        LockWaitBudget::DEFAULT_RECALL,
    ) {
        ReadOnlyStateOpen::Opened(db) => db,
        ReadOnlyStateOpen::Absent => panic!("expected authoritative state.sqlite to exist"),
        ReadOnlyStateOpen::Unavailable { reason, detail } => {
            panic!("authoritative state.sqlite unavailable ({reason:?}): {detail}");
        }
    };
    let loaded = load_recall_candidate_shards_bounded_readonly(
        &db,
        store_key,
        candidate_files,
        true,
        &BoundedReadOnlyMemoryBudgets::default(),
    )
    .unwrap();

    let mut out = BTreeMap::new();
    for raw in loaded.shards {
        let authority = classify_l4_authority(
            &raw.trust_raw,
            &raw.shard.evidence_raw,
            &raw.evidence_meta_json,
        );
        let effective_trust = if has_verified_l5_authority(&raw.shard) {
            raw.trust_raw.as_str()
        } else {
            "TENTATIVE"
        };
        let partners: Vec<String> = raw
            .conflict_partner_summaries
            .iter()
            .map(|p| p.partner_id.clone())
            .collect();
        let anchors: Vec<DeliveryAnchorIdentity> = raw
            .shard
            .anchors
            .iter()
            .map(|a| DeliveryAnchorIdentity {
                file_path: a.file_path.clone(),
                symbol_name: a.symbol_name.clone().unwrap_or_default(),
                canonical_key: a.canonical_key.clone().unwrap_or_default(),
            })
            .collect();
        let expected = compute_delivery_identity_v1(&DeliveryIdentityInput {
            shard_id: &raw.shard.id,
            store_key: &raw.shard.store_key,
            kind: &raw.kind_raw,
            scope: &raw.scope_raw,
            statement: &raw.shard.statement,
            stored_trust: &raw.trust_raw,
            effective_trust,
            evidence_raw: &raw.shard.evidence_raw,
            technical_evidence: authority.technical_evidence,
            human_authority: authority.human_authority,
            malformed_metadata: authority.malformed_metadata || raw.evidence_meta_parse_error,
            anchor_state: if anchors.is_empty() {
                None
            } else {
                Some(AnchorState::AnchorUnchanged)
            },
            applicability: "APPLICABLE",
            conflict: !partners.is_empty(),
            conflict_partners: &partners,
            anchors: &anchors,
        });
        assert!(expected.starts_with(DELIVERY_IDENTITY_VERSION_PREFIX));
        assert_eq!(expected.len(), 40);
        assert!(
            out.insert(raw.shard.id, expected).is_none(),
            "duplicate shard id in authoritative shard load"
        );
    }
    out
}

#[cfg(unix)]
fn expected_state_sigs_from_sealed_artifact(
    env: &V44Env,
    store_key: &str,
    result_id: &str,
) -> BTreeMap<String, String> {
    use priornoesis_memory::DeliveredShardRef;

    let mut cdb = env
        .storage
        .open_cache_db(LockWaitBudget::DEFAULT_RECALL)
        .unwrap();
    let rec = cdb
        .load_locate_artifact_bounded(result_id, now_unix_secs())
        .unwrap();
    let payload: Value = serde_json::from_str(&rec.payload_json).unwrap();
    let refs: Vec<DeliveredShardRef> =
        serde_json::from_value(payload["delivery_refs"].clone()).unwrap();
    let mut out = BTreeMap::new();
    for r in refs {
        assert_eq!(r.store_key, store_key);
        assert!(
            out.insert(r.id, r.state_sig).is_none(),
            "duplicate shard id in sealed artifact delivery_refs"
        );
    }
    out
}

#[cfg(unix)]
fn snapshot_dir_tree(root: &Path) -> BTreeMap<String, (u64, u128, u64, Vec<u8>)> {
    use std::os::unix::fs::MetadataExt;
    use std::time::UNIX_EPOCH;
    let mut out = BTreeMap::new();
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<String, (u64, u128, u64, Vec<u8>)>) {
        for ent in fs::read_dir(cur).unwrap() {
            let p = ent.unwrap().path();
            let md = fs::symlink_metadata(&p).unwrap();
            if md.is_dir() {
                walk(base, &p, out);
            } else if md.is_file() {
                let rel = p.strip_prefix(base).unwrap().to_string_lossy().into_owned();
                let mtime_ns = md
                    .modified()
                    .unwrap()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos();
                out.insert(rel, (md.ino(), mtime_ns, md.len(), fs::read(&p).unwrap()));
            }
        }
    }
    walk(root, root, &mut out);
    out
}

#[test]
fn l6_a4_57_default_compact_never_hides_memory_shows_impact_counts_and_respects_no_memory() {
    let env = V44Env::new("compact_mem");
    let [id1, id2] = seed_two_shards(&env);
    let repo_s = env.repo.to_string_lossy().into_owned();

    // Default compact text (NO `--include-memory`) surfaces bounded Memory + impact_summary counts
    let text_out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff warm_slot",
        "--no-jev",
    ]);
    assert!(text_out.status.success(), "{}", String::from_utf8_lossy(&text_out.stderr));
    let txt = String::from_utf8_lossy(&text_out.stdout);
    assert!(txt.contains("impact_summary: seeds="), "missing compact impact counts line: {txt}");
    assert!(txt.contains("memory_advisories"), "compact text must show Memory header: {txt}");
    assert!(txt.contains(&id1) && txt.contains(&id2), "compact text must surface both shards: {txt}");

    // Default compact JSON exposes required keys
    let json_out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff warm_slot",
        "--no-jev",
        "--json",
    ]);
    assert!(json_out.status.success());
    let jv: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    for k in [
        "schema_version",
        "result_id",
        "detail",
        "shortlist",
        "memory",
        "impact_summary",
        "execution_metrics",
        "accounting",
        "warnings",
        "created_at",
        "expires_at",
    ] {
        assert!(jv.get(k).is_some(), "missing compact json key {k}");
    }
    assert_eq!(jv["detail"], "compact");
    assert_eq!(jv["memory"]["advisories"].as_array().unwrap().len(), 2);

    // `--no-memory` suppresses Memory cleanly
    let nm_out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff warm_slot",
        "--no-memory",
        "--no-jev",
        "--json",
    ]);
    assert!(nm_out.status.success());
    let nmv: Value = serde_json::from_slice(&nm_out.stdout).unwrap();
    assert_eq!(nmv["memory"]["advisories"].as_array().unwrap().len(), 0);

    // `--include-memory --no-memory` conflict -> exit 12 INVALID_FLAG_COMBINATION
    let cf_out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff",
        "--include-memory",
        "--no-memory",
        "--no-jev",
        "--json",
    ]);
    assert_eq!(cf_out.status.code(), Some(12));
    let cfv: Value = serde_json::from_slice(&cf_out.stdout).unwrap();
    assert_eq!(cfv["error_code"], "INVALID_FLAG_COMBINATION");
}

#[cfg(unix)]
#[test]
fn l6_a4_57_detail_impact_full_and_all_7_expand_sections_zero_network_zero_build() {
    use std::os::unix::fs::PermissionsExt;

    let env = V44Env::new("expand_zero_net_build");
    let _ = seed_two_shards(&env);
    let repo_s = env.repo.to_string_lossy().into_owned();

    // Verify `--detail impact` and `--detail full`
    let imp_out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff warm_slot test_retry_backoff",
        "--detail",
        "impact",
        "--no-jev",
        "--json",
    ]);
    assert!(imp_out.status.success());
    let iv: Value = serde_json::from_slice(&imp_out.stdout).unwrap();
    assert_eq!(iv["detail"], "impact");
    assert!(iv["impact"]["linked_tests"].is_array());
    assert!(iv["impact"]["community_peers"].is_array());
    assert!(iv["impact"]["rationale_provenance"].is_array());
    assert!(
        iv["impact_summary"]["seed_communities_count"]
            .as_u64()
            .unwrap()
            >= 1
    );
    let seed_comms = iv["impact"]["seed_communities"]
        .as_array()
        .expect("impact.seed_communities must be array");
    let clean_sc = seed_comms
        .iter()
        .find(|sc| sc["rel_path"] == "src/retry_policy.rs")
        .expect("src/retry_policy.rs must have seed_communities entry in clean impact JSON");
    assert_eq!(clean_sc["provenance"], "CurrentBaseSnapshot");
    let clean_cid = clean_sc["community_id"].as_u64().unwrap();
    assert!(clean_cid >= 1);
    let clean_cname = clean_sc["community_name"].clone();
    let rid = iv["result_id"].as_str().unwrap().to_string();

    let full_out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff warm_slot",
        "--detail",
        "full",
        "--no-jev",
        "--json",
    ]);
    assert!(full_out.status.success());
    let fv: Value = serde_json::from_slice(&full_out.stdout).unwrap();
    assert_eq!(fv["detail"], "full");
    assert!(fv["accounting"]["total_l4_dto_bytes"].as_u64().unwrap() > 0);

    // Prepare observable zero-network & zero-rebuild guards for Expand:
    // 1. Pre-create state.sqlite and cache.sqlite snapshots; verify jev_response_cache/circuit_breaker == 0
    drop(env.storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap());
    let state_before = fs::read(&env.storage.paths.state_db_file).unwrap();
    let graphs_before = snapshot_dir_tree(&env.storage.paths.graphs_dir);

    // 2. Flip policy.json to online, create chmod-0000 sentinel key, unreachable --base-url 127.0.0.1:9,
    //    trap PATH shims, and chmod 0500 graphs/ + its subdirs.
    fs::write(
        env.cfg.join("policy.json"),
        json!({
            "version": 1,
            "default_unconfigured_repo": "online",
            "network_ceiling": "online",
            "allow_repo_exceptions": true
        })
        .to_string(),
    )
    .unwrap();
    let sentinel_key = env.cfg.join("sentinel_0000.key");
    fs::write(&sentinel_key, "sk-or-dummy-never-read\n").unwrap();
    fs::set_permissions(&sentinel_key, fs::Permissions::from_mode(0o000)).unwrap();

    let trap_bin = env._tmp.path().join("trap_exp_bin");
    let marker_dir = env._tmp.path().join("trap_exp_markers");
    fs::create_dir_all(&trap_bin).unwrap();
    fs::create_dir_all(&marker_dir).unwrap();
    for tool in ["curl", "wget", "python", "python3", "uv", "graphify"] {
        let p = trap_bin.join(tool);
        fs::write(
            &p,
            format!("#!/bin/sh\necho hit > \"{}/{}.hit\"\nexit 99\n", marker_dir.display(), tool),
        )
        .unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let git_dir = Command::new("which").arg("git").output().unwrap();
    let git_parent = PathBuf::from(String::from_utf8_lossy(&git_dir.stdout).trim())
        .parent()
        .unwrap()
        .to_path_buf();
    let trap_path = format!("{}:{}", trap_bin.display(), git_parent.display());

    let mut restore_paths = Vec::new();
    for ent in fs::read_dir(&env.storage.paths.graphs_dir).unwrap() {
        let p = ent.unwrap().path();
        if p.is_dir() {
            restore_paths.push((p.clone(), 0o700));
            fs::set_permissions(&p, fs::Permissions::from_mode(0o500)).unwrap();
        }
    }
    restore_paths.push((env.storage.paths.graphs_dir.clone(), 0o700));
    restore_paths.push((sentinel_key.clone(), 0o600));
    fs::set_permissions(&env.storage.paths.graphs_dir, fs::Permissions::from_mode(0o500)).unwrap();
    let _guard = PermRestoreGuard {
        paths: restore_paths,
    };

    for sec in ["impact", "callers", "deps", "tests", "peers", "memory", "full"] {
        let exp = env
            .cmd(&[
                "--provider",
                "openrouter",
                "--base-url",
                "http://127.0.0.1:9",
                "--key-file",
                &sentinel_key.to_string_lossy(),
                "locate",
                "expand",
                &rid,
                "--repo",
                &repo_s,
                "--section",
                sec,
                "--json",
            ])
            .env("PATH", &trap_path)
            .output()
            .unwrap();
        assert!(
            exp.status.success(),
            "expand {sec} failed under read-only graphs + trap network: {}",
            String::from_utf8_lossy(&exp.stderr)
        );
        let ev: Value = serde_json::from_slice(&exp.stdout).unwrap();
        assert_eq!(ev["ok"], true);
        assert_eq!(ev["section"], sec);
        assert_eq!(ev["is_current"], true);
        if sec == "peers" {
            assert_eq!(ev["data"]["status"], "OK");
            let psc = ev["data"]["seed_communities"]
                .as_array()
                .expect("expand peers must deliver seed_communities");
            let entry = psc
                .iter()
                .find(|sc| sc["rel_path"] == "src/retry_policy.rs")
                .expect("expand peers seed_communities must contain src/retry_policy.rs");
            assert_eq!(entry["provenance"], "CurrentBaseSnapshot");
            assert_eq!(entry["community_id"], clean_cid);
        }
    }

    assert_eq!(fs::read_dir(&marker_dir).unwrap().count(), 0);
    assert_eq!(snapshot_dir_tree(&env.storage.paths.graphs_dir), graphs_before);
    assert_eq!(fs::read(&env.storage.paths.state_db_file).unwrap(), state_before);

    let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let rc_cnt: i64 = cdb
        .conn()
        .query_row("SELECT COUNT(*) FROM jev_response_cache", [], |r| r.get(0))
        .unwrap();
    let cb_cnt: i64 = cdb
        .conn()
        .query_row("SELECT COUNT(*) FROM jev_circuit_breaker", [], |r| r.get(0))
        .unwrap();
    assert_eq!((rc_cnt, cb_cnt), (0, 0));

    // Restore permissions before testing dirty-overlay CLI provenance delivery without rebuild
    drop(cdb);
    drop(_guard);

    let orig_retry = fs::read_to_string(env.repo.join("src/retry_policy.rs")).unwrap();
    fs::write(
        env.repo.join("src/retry_policy.rs"),
        format!("{orig_retry}pub fn dirty_retry_extra_probe(x: u32) -> u64 {{ retry_backoff(x) + 1 }}\n"),
    )
    .unwrap();

    let dirty_imp = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "dirty_retry_extra_probe retry_backoff",
        "--detail",
        "impact",
        "--no-build",
        "--no-jev",
        "--json",
    ]);
    assert!(
        dirty_imp.status.success(),
        "{}",
        String::from_utf8_lossy(&dirty_imp.stderr)
    );
    let dv: Value = serde_json::from_slice(&dirty_imp.stdout).unwrap();
    let dirty_sc = dv["impact"]["seed_communities"]
        .as_array()
        .expect("dirty impact.seed_communities must be array")
        .iter()
        .find(|sc| sc["rel_path"] == "src/retry_policy.rs")
        .expect("dirty src/retry_policy.rs must deliver inherited base community");
    assert_eq!(dirty_sc["provenance"], "InheritedBaseDirtyExistingFile");
    assert_eq!(dirty_sc["community_id"], clean_cid);
    assert_eq!(dirty_sc["community_name"], clean_cname);

    let dirty_rid = dv["result_id"].as_str().unwrap();
    let dirty_exp = env.run(&[
        "locate",
        "expand",
        dirty_rid,
        "--repo",
        &repo_s,
        "--section",
        "peers",
        "--json",
    ]);
    assert!(
        dirty_exp.status.success(),
        "{}",
        String::from_utf8_lossy(&dirty_exp.stderr)
    );
    let dev: Value = serde_json::from_slice(&dirty_exp.stdout).unwrap();
    assert_eq!(dev["data"]["status"], "OK");
    let exp_dirty_sc = dev["data"]["seed_communities"]
        .as_array()
        .expect("dirty expand peers must include seed_communities")
        .iter()
        .find(|sc| sc["rel_path"] == "src/retry_policy.rs")
        .expect("dirty expand peers seed_communities must include src/retry_policy.rs");
    assert_eq!(exp_dirty_sc["provenance"], "InheritedBaseDirtyExistingFile");
    assert_eq!(exp_dirty_sc["community_id"], clean_cid);
    assert_eq!(exp_dirty_sc["community_name"], clean_cname);
}

#[test]
fn l6_a4_57_legacy_l5_artifact_decodes_cleanly_with_explicit_missing_l6_field_marker() {
    // Self-check our standalone pure-Rust BLAKE3-256 function against known official empty vector
    assert_eq!(
        hex_lower(&standalone_blake3_256(b"")),
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    );

    let env = V44Env::new("legacy_l5_wire");
    let repo_s = env.repo.to_string_lossy().into_owned();

    // Publish initial graph via GraphPublisher and capture applicability via Stage 0 ONLY
    // (never invoking candidate `priornoesis locate` to construct our legacy fixture!)
    priornoesis_graph::GraphPublisher::publish_worktree(
        &env.repo,
        &env.storage.paths.graphs_dir,
        &priornoesis_graph::PublishOptions::default(),
    )
    .unwrap();
    let sess = evaluate_freshness_and_open(
        &env.repo,
        &env.storage.paths.graphs_dir,
        &FreshnessPolicy::default(),
    );
    let snap = sess.source_applicability_snapshot();

    let created_at = (now_unix_secs() - 30.0).floor();
    let expires_at = created_at + LOCATE_ARTIFACT_TTL_SECS;
    let goal = "retry_backoff";
    let detail = "compact";

    // Build exact L5 schema_version=2 JSON payload modeled on B3 live witness, deliberately OMITTING
    // L6 fields (`community_peers`, `linked_tests`, `rationale_provenance`).
    let payload_val = json!({
        "schema_version": 2,
        "options": {
            "goal": goal,
            "terms": [],
            "scope": Value::Null,
            "top": 6,
            "wide_limit": 40,
            "deep_limit": 10,
            "threshold": 0.32,
            "detail": detail,
            "no_jev": true,
            "include_memory": false
        },
        "applicability": {
            "worktree_root": snap.worktree_root,
            "worktree_id": snap.worktree_id,
            "branch": snap.branch,
            "head_commit": snap.head_commit,
            "dirty_files_digest": snap.dirty_files_digest,
            "captured_files_digest": snap.captured_files_digest,
            "view_generation_id": snap.view_generation_id,
            "payload_blake3": snap.payload_blake3,
            "lang_mask": snap.lang_mask
        },
        "shortlist": {
            "view_generation_id": snap.view_generation_id,
            "shortlist": [
                {
                    "rel_path": "src/retry_policy.rs",
                    "tier": "ExactOrStrong"
                }
            ]
        },
        "execution_metrics": Value::Null,
        "impact": {
            "seeds": [],
            "outgoing_relations": [],
            "incoming_relations": [],
            "historical_base_reports": Value::Null,
            "diagnostics": {
                "completeness_status": "ObservedRelationsCompleteInSupportedView",
                "notes": []
            }
        },
        "memory": { "advisories": [] },
        "accounting": { "total_l4_dto_bytes": 512 },
        "delivery_refs": [],
        "created_at": created_at,
        "expires_at": expires_at
    });
    let payload_json = serde_json::to_string(&payload_val).unwrap();
    let payload_b3 = standalone_framed_blake3_hex(&[(b"LOCATE_PAYLOAD", payload_json.as_bytes())]);

    // Compute exact 24-field result_id independently using standalone pure-Rust BLAKE3
    let schema_b = 2u32.to_le_bytes();
    let top_b = 6u64.to_le_bytes();
    let wide_b = 40u64.to_le_bytes();
    let deep_b = 10u64.to_le_bytes();
    let thresh_b = 0.32f64.to_bits().to_le_bytes();
    let mask_b = snap.lang_mask.to_le_bytes();
    let created_b = created_at.to_bits().to_le_bytes();
    let expires_b = expires_at.to_bits().to_le_bytes();
    let result_id = format!(
        "loc_{}",
        standalone_framed_blake3_hex(&[
            (b"DOMAIN", b"jev_locate_result_v2"),
            (b"SCHEMA_VER", &schema_b),
            (b"GOAL", goal.as_bytes()),
            (b"TERMS", b""),
            (b"SCOPE", b""),
            (b"TOP", &top_b),
            (b"WIDE_LIMIT", &wide_b),
            (b"DEEP_LIMIT", &deep_b),
            (b"THRESHOLD", &thresh_b),
            (b"DETAIL", detail.as_bytes()),
            (b"NO_JEV", &[1u8]),
            (b"INCLUDE_MEM", &[0u8]),
            (b"WORKTREE_ROOT", snap.worktree_root.as_bytes()),
            (b"WORKTREE_ID", snap.worktree_id.as_bytes()),
            (b"BRANCH", snap.branch.as_deref().unwrap_or("").as_bytes()),
            (b"HEAD_COMMIT", snap.head_commit.as_deref().unwrap_or("").as_bytes()),
            (b"DIRTY_DIGEST", snap.dirty_files_digest.as_bytes()),
            (b"CAPTURED_DIGEST", snap.captured_files_digest.as_bytes()),
            (b"VIEW_GEN_ID", snap.view_generation_id.as_bytes()),
            (b"GRAPH_PAYLOAD_B3", snap.payload_blake3.as_bytes()),
            (b"LANG_MASK", &mask_b),
            (b"CREATED_AT", &created_b),
            (b"EXPIRES_AT", &expires_b),
            (b"ARTIFACT_PAYLOAD_B3", payload_b3.as_bytes()),
        ])
    );

    let cdb = env
        .storage
        .open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
        .unwrap();
    cdb.conn()
        .execute(
            "INSERT INTO locate_artifacts (
                result_id, repo_root, payload_json, created_at, expires_at,
                schema_version, worktree_root, branch, head_commit,
                dirty_files_digest, captured_files_digest, view_generation_id, payload_blake3
             ) VALUES (?1, ?2, ?3, ?4, ?5, 2, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                &result_id,
                &repo_s,
                &payload_json,
                created_at,
                expires_at,
                &snap.worktree_root,
                &snap.branch,
                &snap.head_commit,
                &snap.dirty_files_digest,
                &snap.captured_files_digest,
                &snap.view_generation_id,
                &payload_b3,
            ],
        )
        .unwrap();
    drop(cdb);

    for sec in ["peers", "tests"] {
        let out = env.run(&[
            "locate",
            "expand",
            &result_id,
            "--repo",
            &repo_s,
            "--section",
            sec,
            "--json",
        ]);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["is_current"], true);
        assert_eq!(v["data"]["status"], "LEGACY_FIELD_ABSENT");
        assert_eq!(v["data"]["legacy_l5_artifact_missing_l6_field"], true);
    }
}

#[test]
fn l6_a4_57_expired_ttl_returns_result_expired_always_even_with_allow_stale() {
    let env = V44Env::new("ttl_prec_repo");
    let _ = seed_two_shards(&env);
    let repo_s = env.repo.to_string_lossy().into_owned();
    let loc = env.run(&["locate", "--repo", &repo_s, "--goal", "retry_backoff", "--no-jev", "--json"]);
    assert!(loc.status.success());
    let rid = serde_json::from_slice::<Value>(&loc.stdout).unwrap()["result_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Non-expired drift -> STALE_RESULT default exit 12; `--allow-stale` exit 0 is_current=false
    fs::write(
        env.repo.join("src/retry_policy.rs"),
        "pub fn retry_backoff(attempt: u32) -> u64 { 999 }\n",
    )
    .unwrap();
    let st_def = env.run(&["locate", "expand", &rid, "--repo", &repo_s, "--section", "impact", "--json"]);
    assert_eq!(st_def.status.code(), Some(12));
    assert_eq!(
        serde_json::from_slice::<Value>(&st_def.stdout).unwrap()["error_code"],
        "STALE_RESULT"
    );
    let st_allow = env.run(&[
        "locate",
        "expand",
        &rid,
        "--repo",
        &repo_s,
        "--section",
        "memory",
        "--allow-stale",
        "--delivery-session",
        "sess_exp_allow",
        "--delivery-platform",
        "codex",
        "--delivery-epoch",
        "1",
        "--json",
    ]);
    assert!(st_allow.status.success());
    let av: Value = serde_json::from_slice(&st_allow.stdout).unwrap();
    assert_eq!(av["status"], "STALE_RESULT");
    assert_eq!(av["is_current"], false);

    // Hard expired TTL (now_secs >= expires_at) -> RESULT_EXPIRED exit 12 ALWAYS even with `--allow-stale`
    let cdb = env
        .storage
        .open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
        .unwrap();
    let old_created = now_unix_secs() - 90_000.0;
    cdb.conn()
        .execute(
            "UPDATE locate_artifacts SET created_at = ?2, expires_at = ?3 WHERE result_id = ?1",
            params![&rid, old_created, old_created + LOCATE_ARTIFACT_TTL_SECS],
        )
        .unwrap();
    drop(cdb);

    let exp_blk = env.run(&[
        "locate",
        "expand",
        &rid,
        "--repo",
        &repo_s,
        "--section",
        "memory",
        "--allow-stale",
        "--json",
    ]);
    assert_eq!(exp_blk.status.code(), Some(12));
    assert_eq!(
        serde_json::from_slice::<Value>(&exp_blk.stdout).unwrap()["error_code"],
        "RESULT_EXPIRED"
    );

    // Corrupt artifact wins over RESULT_EXPIRED (`CORRUPT_ARTIFACT` > `RESULT_EXPIRED` > `STALE_RESULT`)
    let cdb2 = env
        .storage
        .open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
        .unwrap();
    cdb2.conn()
        .execute(
            "UPDATE locate_artifacts SET payload_blake3 = 'deadbeef' WHERE result_id = ?1",
            params![&rid],
        )
        .unwrap();
    drop(cdb2);
    let corr = env.run(&[
        "locate",
        "expand",
        &rid,
        "--repo",
        &repo_s,
        "--section",
        "impact",
        "--allow-stale",
        "--json",
    ]);
    assert_eq!(corr.status.code(), Some(12));
    assert_eq!(
        serde_json::from_slice::<Value>(&corr.stdout).unwrap()["error_code"],
        "CORRUPT_ARTIFACT"
    );
}

#[cfg(unix)]
#[test]
fn l6_a4_58_compact_text_locate_broken_pipe_vs_intact_receipt_delivery() {
    let env = V44Env::new("deliv_loc_text");
    let [id1, id2] = seed_two_shards(&env);
    let repo_s = env.repo.to_string_lossy().into_owned();
    let store_key = resolve_store_context(&fs::canonicalize(&env.repo).unwrap()).store_key;
    let scope_hash = DeliveryScope {
        platform: Platform::parse_lossy("codex"),
        store_key: store_key.clone(),
        session_id: "sess_loc_text".to_string(),
    }
    .scope_hash();

    let expected_sigs = expected_state_sigs_from_authoritative_shards(
        &env,
        &store_key,
        &["src/cache_store.rs".to_string()],
    );
    assert_eq!(expected_sigs.len(), 2);
    assert!(expected_sigs.contains_key(&id1) && expected_sigs.contains_key(&id2));
    assert_ne!(expected_sigs[&id1], expected_sigs[&id2]);

    // Seed initial graph first so broken-pipe locate reaches stdout write
    let _ = env.run(&["locate", "--repo", &repo_s, "--goal", "retry_backoff", "--no-jev"]);

    // 1. Compact text BrokenPipe -> exit 13 & ZERO rows for [id1, id2]
    let (rx, tx) = std::os::unix::net::UnixStream::pair().unwrap();
    rx.shutdown(std::net::Shutdown::Both).unwrap();
    drop(rx);
    let tx_fd = std::os::unix::io::OwnedFd::from(tx);
    let bp = env
        .cmd(&[
            "locate",
            "--repo",
            &repo_s,
            "--goal",
            "retry_backoff warm_slot",
            "--detail",
            "compact",
            "--delivery-session",
            "sess_loc_text",
            "--delivery-platform",
            "codex",
            "--delivery-epoch",
            "7",
            "--no-jev",
        ])
        .stdout(Stdio::from(tx_fd))
        .stderr(Stdio::piped())
        .status()
        .unwrap();
    assert_eq!(bp.code(), Some(13));
    let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    for sid in [&id1, &id2] {
        let cnt: i64 = cdb
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1 AND shard_id = ?2",
                params![&scope_hash, sid],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(cnt, 0);
    }
    drop(cdb);

    // 2. Intact compact text -> exit 0 & exact (scope_hash, shard_id, state_sig, channel="locate") rows for BOTH shards
    let ok = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff warm_slot",
        "--detail",
        "compact",
        "--delivery-session",
        "sess_loc_text",
        "--delivery-platform",
        "codex",
        "--delivery-epoch",
        "7",
        "--no-jev",
    ]);
    assert!(ok.status.success());
    let ok_txt = String::from_utf8_lossy(&ok.stdout);
    assert!(ok_txt.contains(&id1) && ok_txt.contains(&id2));
    let loc_rid = ok_txt
        .lines()
        .next()
        .and_then(|line| {
            line.split(" | ")
                .find_map(|part| part.strip_prefix("id="))
        })
        .expect("compact text header must include result_id")
        .trim()
        .to_string();
    assert_eq!(
        expected_state_sigs_from_sealed_artifact(&env, &store_key, &loc_rid),
        expected_sigs
    );
    let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let total_rows: i64 = cdb
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1",
            params![&scope_hash],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(total_rows, 2);
    for sid in [&id1, &id2] {
        let (got_scope, got_sid, ep, sig, ch): (String, String, i64, String, String) = cdb
            .conn()
            .query_row(
                "SELECT delivery_scope_hash, shard_id, compact_epoch, state_sig, channel FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1 AND shard_id = ?2",
                params![&scope_hash, sid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .unwrap();
        assert_eq!(got_scope, scope_hash);
        assert_eq!(got_sid, *sid);
        assert_eq!(ep, 7);
        assert_eq!(sig, expected_sigs[sid]);
        assert_eq!(ch, "locate");
    }
}

#[cfg(unix)]
#[test]
fn l6_a4_59_text_expand_broken_pipe_vs_allow_stale_and_intact_memory_receipt() {
    let env = V44Env::new("deliv_exp_text");
    let [id1, id2] = seed_two_shards(&env);
    let repo_s = env.repo.to_string_lossy().into_owned();
    let store_key = resolve_store_context(&fs::canonicalize(&env.repo).unwrap()).store_key;
    let scope_hash = DeliveryScope {
        platform: Platform::parse_lossy("codex"),
        store_key: store_key.clone(),
        session_id: "sess_exp_text".to_string(),
    }
    .scope_hash();

    let expected_sigs = expected_state_sigs_from_authoritative_shards(
        &env,
        &store_key,
        &["src/cache_store.rs".to_string()],
    );
    assert_eq!(expected_sigs.len(), 2);
    assert!(expected_sigs.contains_key(&id1) && expected_sigs.contains_key(&id2));
    assert_ne!(expected_sigs[&id1], expected_sigs[&id2]);

    let loc = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff warm_slot",
        "--no-jev",
        "--json",
    ]);
    assert!(loc.status.success());
    let rid = serde_json::from_slice::<Value>(&loc.stdout).unwrap()["result_id"]
        .as_str()
        .unwrap()
        .to_string();
    let artifact_sigs = expected_state_sigs_from_sealed_artifact(&env, &store_key, &rid);
    assert_eq!(artifact_sigs, expected_sigs);

    // 1. Text expand BrokenPipe -> exit 13 & ZERO receipts for [id1, id2]
    let (rx, tx) = std::os::unix::net::UnixStream::pair().unwrap();
    rx.shutdown(std::net::Shutdown::Both).unwrap();
    drop(rx);
    let tx_fd = std::os::unix::io::OwnedFd::from(tx);
    let bp = env
        .cmd(&[
            "locate",
            "expand",
            &rid,
            "--repo",
            &repo_s,
            "--section",
            "memory",
            "--delivery-session",
            "sess_exp_text",
            "--delivery-platform",
            "codex",
            "--delivery-epoch",
            "9",
        ])
        .stdout(Stdio::from(tx_fd))
        .stderr(Stdio::piped())
        .status()
        .unwrap();
    assert_eq!(bp.code(), Some(13));
    let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    for sid in [&id1, &id2] {
        let cnt: i64 = cdb
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1 AND shard_id = ?2",
                params![&scope_hash, sid],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(cnt, 0);
    }
    drop(cdb);

    // 2. Intact text expand `--section memory` -> exit 0 & exact (scope_hash, shard_id, state_sig, channel="locate_expand") rows for BOTH shards
    let ok = env.run(&[
        "locate",
        "expand",
        &rid,
        "--repo",
        &repo_s,
        "--section",
        "memory",
        "--delivery-session",
        "sess_exp_text",
        "--delivery-platform",
        "codex",
        "--delivery-epoch",
        "9",
    ]);
    assert!(ok.status.success());
    let ok_txt = String::from_utf8_lossy(&ok.stdout);
    assert!(ok_txt.contains(&id1) && ok_txt.contains(&id2));
    let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let total_rows: i64 = cdb
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1",
            params![&scope_hash],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(total_rows, 2);
    for sid in [&id1, &id2] {
        let (got_scope, got_sid, ep, sig, ch): (String, String, i64, String, String) = cdb
            .conn()
            .query_row(
                "SELECT delivery_scope_hash, shard_id, compact_epoch, state_sig, channel FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1 AND shard_id = ?2",
                params![&scope_hash, sid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .unwrap();
        assert_eq!(got_scope, scope_hash);
        assert_eq!(got_sid, *sid);
        assert_eq!(ep, 9);
        assert_eq!(sig, expected_sigs[sid]);
        assert_eq!(ch, "locate_expand");
    }
    drop(cdb);

    // 3. After drift, `--allow-stale` text expand records ZERO new receipts
    fs::write(
        env.repo.join("src/retry_policy.rs"),
        "pub fn retry_backoff(attempt: u32) -> u64 { 555 }\n",
    )
    .unwrap();
    let stale_exp = env.run(&[
        "locate",
        "expand",
        &rid,
        "--repo",
        &repo_s,
        "--section",
        "memory",
        "--allow-stale",
        "--delivery-session",
        "sess_exp_stale_only",
        "--delivery-platform",
        "codex",
        "--delivery-epoch",
        "9",
    ]);
    assert!(stale_exp.status.success());
    let scope_stale = DeliveryScope {
        platform: Platform::parse_lossy("codex"),
        store_key: resolve_store_context(&fs::canonicalize(&env.repo).unwrap()).store_key,
        session_id: "sess_exp_stale_only".to_string(),
    }
    .scope_hash();
    let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let cnt_stale: i64 = cdb
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1",
            params![&scope_stale],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(cnt_stale, 0);
}

#[test]
fn l6_a4_57_memory_unavailable_preserves_valid_ranking_and_impact_results() {
    let env = V44Env::new("mem_unavail_repo");
    let repo_s = env.repo.to_string_lossy().into_owned();

    // Corrupt state.sqlite on disk; `priornoesis locate --no-jev --detail impact` MUST degrade Memory gracefully
    // while preserving exit 0 valid shortlist & Stage-3 impact.
    fs::write(&env.storage.paths.state_db_file, b"NOT_A_VALID_SQLITE_HEADER").unwrap();
    let out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff warm_slot",
        "--detail",
        "impact",
        "--no-jev",
        "--json",
    ]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], true);
    assert!(!v["shortlist"]["shortlist"].as_array().unwrap().is_empty());
    assert!(v["impact"]["seeds"].is_array());
    assert_eq!(v["memory"]["advisories"].as_array().unwrap().len(), 0);
    assert_ne!(v["memory"]["diagnostics"]["status"], "available");
}

#[test]
fn memory_02a_cross_consumer_locate_recall_hook_and_docs_consistency() {
    let env = V44Env::new("m02a_e2e_repo");
    let repo_s = env.repo.to_string_lossy().into_owned();
    let store_key = resolve_store_context(&fs::canonicalize(&env.repo).unwrap()).store_key;

    // P6: ordinary commit-touching write & --owner-confirmed write remain TENTATIVE
    let head_sha = String::from_utf8_lossy(
        &Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&env.repo)
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();
    let wr_commit = env.run(&[
        "--offline",
        "memory",
        "remember",
        "--repo",
        &repo_s,
        "--kind",
        "costly_dead_end",
        "--file",
        "src/retry_policy.rs",
        "--evidence",
        &head_sha,
        "--statement",
        "Never exceed attempt 4 shift in retry_backoff helper",
    ]);
    assert!(wr_commit.status.success(), "{}", String::from_utf8_lossy(&wr_commit.stderr));
    let wr_v: Value = serde_json::from_slice(&wr_commit.stdout).unwrap();
    assert_eq!(wr_v["shard"]["trust"], "TENTATIVE");
    assert_eq!(
        wr_v["shard"]["evidence_meta"]["evidence_classification"],
        "weak_commit_file_association"
    );
    assert_eq!(wr_v["shard"]["evidence_meta"]["technical_verification"], false);

    // Seed a 60d legacy EVIDENCE_VERIFIED shard anchored to src/retry_policy.rs + a foreign store_key shard (P10)
    let old_ts = now_unix_secs() - (60.0 * 86_400.0);
    {
        let sdb = env
            .storage
            .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
            .unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO memory_shards
                 (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json,
                  corroboration_count, version, created_at, updated_at)
                 VALUES ('mem_m02a_ev', ?1, 'HIDDEN_INVARIANT',
                         'Legacy EVIDENCE_VERIFIED retry invariant for src/retry_policy.rs',
                         'repository', 'EVIDENCE_VERIFIED', 'active', 'test:retry_backoff_ok',
                         '{\"test_passed\":true}', 8, 1, ?2, ?2)",
                params![&store_key, old_ts],
            )
            .unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, last_state)
                 VALUES ('anc_m02a_ev', 'mem_m02a_ev', 0, 'src/retry_policy.rs', 'ANCHOR_UNCHANGED')",
                [],
            )
            .unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO memory_shards
                 (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json,
                  corroboration_count, version, created_at, updated_at)
                 VALUES ('mem_foreign_iso', 'git::/nonexistent/foreign/repo', 'HIDDEN_INVARIANT',
                         'Foreign repository shard that must remain isolated',
                         'repository', 'EVIDENCE_VERIFIED', 'active', 'test:foreign',
                         '{\"test_passed\":true}', 1, 1, ?1, ?1)",
                params![now_unix_secs()],
            )
            .unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, last_state)
                 VALUES ('anc_foreign_iso', 'mem_foreign_iso', 0, 'src/retry_policy.rs', 'ANCHOR_UNCHANGED')",
                [],
            )
            .unwrap();
    }

    // Snapshot raw DB row and raw state.sqlite bytes before Locate (P5 + P10 RO preservation)
    let state_bytes_before = fs::read(&env.storage.paths.state_db_file).unwrap();

    // P1, P3, P4, P9, P10: Locate compact text + JSON qualify unreplayed EVIDENCE_VERIFIED, enforce 14d decay & non-binding
    let loc_txt = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff",
        "--no-jev",
    ]);
    assert!(loc_txt.status.success(), "{}", String::from_utf8_lossy(&loc_txt.stderr));
    let txt_s = String::from_utf8_lossy(&loc_txt.stdout);
    assert!(
        txt_s.contains("mem_m02a_ev|EVIDENCE_VERIFIED|effective=TENTATIVE|StoredVerificationClaimUnreplayed|non_binding"),
        "Locate compact text must qualify unreplayed EVIDENCE_VERIFIED: {txt_s}"
    );
    assert!(!txt_s.contains("mem_foreign_iso"), "foreign store_key shard leaked");

    let loc_json = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff",
        "--no-jev",
        "--json",
    ]);
    assert!(loc_json.status.success());
    let jv: Value = serde_json::from_slice(&loc_json.stdout).unwrap();
    let adv = jv["memory"]["advisories"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["shard_id"] == "mem_m02a_ev")
        .expect("mem_m02a_ev advisory missing");
    assert_eq!(adv["trust_raw"], "EVIDENCE_VERIFIED");
    assert_eq!(adv["validation"]["technical_evidence"], "StoredVerificationClaimUnreplayed");
    assert_eq!(adv["validation"]["binding_authority_granted"], false);
    assert_eq!(adv["validation"]["may_override_graph"], false);
    assert_eq!(adv["validation"]["decay"]["below_threshold"], true);
    assert_eq!(adv["validation"]["influence_state"], "SuppressedStaleDecay");
    assert_eq!(fs::read(&env.storage.paths.state_db_file).unwrap(), state_bytes_before);

    // P3, P5, P9: Explicit CLI recall & Codex PostToolUse hook apply compatible non-verified interpretation
    let rec_json = env.run(&[
        "--offline",
        "memory",
        "recall",
        "--repo",
        &repo_s,
        "--file",
        "src/retry_policy.rs",
        "--json",
    ]);
    assert!(rec_json.status.success(), "{}", String::from_utf8_lossy(&rec_json.stderr));
    let rv: Value = serde_json::from_slice(&rec_json.stdout).unwrap();
    let rs = rv["shards"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == "mem_m02a_ev")
        .unwrap();
    assert_eq!(rs["trust"], "EVIDENCE_VERIFIED");
    assert_eq!(rs["effective_trust"], "TENTATIVE");
    assert_eq!(rs["verified_l5_authority"], false);
    assert!(rs["verification_tag"]
        .as_str()
        .unwrap()
        .contains("[stored_claim_unreplayed; effective_trust=TENTATIVE]"));

    let hook_in = json!({
        "hook_event_name": "PostToolUse",
        "session_id": "codex-m02a-sess",
        "cwd": env.repo,
        "tool_name": "read_file",
        "tool_input": {"Path": "src/retry_policy.rs"},
        "tool_response": {"stdout": "ok"}
    })
    .to_string();
    let mut hook_cmd = env.cmd(&["hook", "--platform", "codex"]);
    hook_cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = hook_cmd.spawn().unwrap();
    use std::io::Write;
    child.stdin.as_mut().unwrap().write_all(hook_in.as_bytes()).unwrap();
    let hook_out = child.wait_with_output().unwrap();
    assert!(hook_out.status.success());
    let hv: Value = serde_json::from_slice(&hook_out.stdout).unwrap();
    let hook_ctx = hv["hookSpecificOutput"]["additionalContext"].as_str().unwrap();
    assert!(hook_ctx.contains("[trust=EVIDENCE_VERIFIED] [stored_claim_unreplayed; effective_trust=TENTATIVE]"));

    // Verify raw DB trust and metadata preserved byte-for-byte
    {
        let sdb = env.storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let (tr, er, em, ua): (String, String, String, f64) = sdb
            .conn()
            .query_row(
                "SELECT trust, evidence_raw, evidence_meta_json, updated_at FROM memory_shards WHERE id = 'mem_m02a_ev'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(tr, "EVIDENCE_VERIFIED");
        assert_eq!(er, "test:retry_backoff_ok");
        assert_eq!(em, "{\"test_passed\":true}");
        assert_eq!(ua, old_ts);
    }

    // P11: CLI help & directly affected docs/skills match implemented semantics
    let help_mem = env.run(&["memory", "--help"]);
    let help_s = String::from_utf8_lossy(&help_mem.stdout);
    assert!(help_s.contains("ordinary writes store TENTATIVE"));
    assert!(help_s.contains("withholds unverified candidates"));

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let skill_md = fs::read_to_string(root.join("crates/priornoesis-cli/assets/skills/memory/SKILL.md")).unwrap();
    let wf_md = fs::read_to_string(root.join("crates/priornoesis-cli/assets/antigravity/workflows/memory.md")).unwrap();
    let contract_md = fs::read_to_string(root.join("docs/contracts/memory.md")).unwrap();
    assert!(!skill_md.contains("once committed for `REFERENCE_CONFIRMED`"));
    assert!(skill_md.contains("weak_commit_file_association"));
    assert!(wf_md.contains("weak_commit_file_association"));
    assert!(contract_md.contains("effective_trust = TENTATIVE"));
    assert!(contract_md.contains("weak_commit_file_association"));
    assert!(contract_md.contains("maintenance::prune_shards"));
}

#[test]
fn memory_02a_v2_unreplayed_evidence_verified_recall_text_brief_and_expand_projections() {
    let env = V44Env::new("m02a_v2_proj_repo");
    let repo_s = env.repo.to_string_lossy().into_owned();
    let store_key = resolve_store_context(&fs::canonicalize(&env.repo).unwrap()).store_key;

    let fresh_ts = now_unix_secs() - 60.0;
    {
        let sdb = env
            .storage
            .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
            .unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO memory_shards
                 (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json,
                  corroboration_count, version, created_at, updated_at)
                 VALUES ('mem_m02a_v2_ev', ?1, 'HIDDEN_INVARIANT',
                         'Legacy EVIDENCE_VERIFIED retry backoff projection check',
                         'repository', 'EVIDENCE_VERIFIED', 'active', 'test:retry_backoff_suite',
                         '{\"test_passed\":true}', 3, 1, ?2, ?2)",
                params![&store_key, fresh_ts],
            )
            .unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO memory_store_revisions (store_key, revision, updated_at)
                 VALUES (?1, 1, ?2)",
                params![&store_key, fresh_ts],
            )
            .unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, last_state)
                 VALUES ('anc_m02a_v2_ev', 'mem_m02a_v2_ev', 0, 'src/retry_policy.rs', 'ANCHOR_UNCHANGED')",
                [],
            )
            .unwrap();
    }

    // B1: Explicit `priornoesis memory recall` text mode (no --json)
    let rec_txt = env.run(&[
        "--offline",
        "memory",
        "recall",
        "--repo",
        &repo_s,
        "--file",
        "src/retry_policy.rs",
    ]);
    assert!(
        rec_txt.status.success(),
        "recall text failed: {}",
        String::from_utf8_lossy(&rec_txt.stderr)
    );
    let rec_s = String::from_utf8_lossy(&rec_txt.stdout);
    let rec_line = rec_s
        .lines()
        .find(|l| l.contains("[mem_m02a_v2_ev]"))
        .unwrap_or_else(|| panic!("recall text missing mem_m02a_v2_ev: {rec_s}"));
    assert!(rec_line.contains("`HIDDEN_INVARIANT`"), "line={rec_line}");
    assert!(rec_line.contains("[trust=EVIDENCE_VERIFIED]"), "line={rec_line}");
    assert!(
        rec_line.contains("[stored_claim_unreplayed; effective_trust=TENTATIVE]"),
        "line={rec_line}"
    );
    assert!(
        rec_line.contains("Legacy EVIDENCE_VERIFIED retry backoff projection check"),
        "line={rec_line}"
    );

    let state_bytes_before = fs::read(&env.storage.paths.state_db_file).unwrap();

    // B2: `priornoesis locate --detail brief --json`
    let brief_json = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff",
        "--detail",
        "brief",
        "--no-jev",
        "--json",
    ]);
    assert!(
        brief_json.status.success(),
        "brief json failed: {}",
        String::from_utf8_lossy(&brief_json.stderr)
    );
    let bv: Value = serde_json::from_slice(&brief_json.stdout).unwrap();
    assert_eq!(bv["cache_persisted"], true);
    assert_eq!(bv["memory"]["enabled"], true);
    assert!(bv["memory"]["advisory_count"].as_u64().unwrap() >= 1);
    let brief_id = bv["result_id"].as_str().unwrap().to_string();

    let adv_json = bv["memory"]["advisories"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["shard_id"] == "mem_m02a_v2_ev")
        .expect("brief JSON missing mem_m02a_v2_ev");
    assert_eq!(adv_json["trust_raw"], "EVIDENCE_VERIFIED");
    assert_eq!(adv_json["evidence_raw"], "test:retry_backoff_suite");
    assert_eq!(
        adv_json["validation"]["technical_evidence"],
        "StoredVerificationClaimUnreplayed"
    );
    assert_eq!(adv_json["validation"]["binding_authority_granted"], false);
    assert_eq!(adv_json["validation"]["may_override_graph"], false);
    assert_eq!(adv_json["validation"]["decay"]["below_threshold"], false);

    // B2: `priornoesis locate --detail brief` text mode
    let brief_txt = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff",
        "--detail",
        "brief",
        "--no-jev",
    ]);
    assert!(
        brief_txt.status.success(),
        "brief text failed: {}",
        String::from_utf8_lossy(&brief_txt.stderr)
    );
    let bt_s = String::from_utf8_lossy(&brief_txt.stdout);
    let adv_line = bt_s
        .lines()
        .find(|l| l.starts_with("  memory_advisory: ") && l.contains("\"mem_m02a_v2_ev\""))
        .unwrap_or_else(|| panic!("brief text missing memory_advisory line: {bt_s}"));
    let adv_txt_v: Value =
        serde_json::from_str(adv_line.trim_start_matches("  memory_advisory: ")).unwrap();
    assert_eq!(adv_txt_v["shard_id"], "mem_m02a_v2_ev");
    assert_eq!(adv_txt_v["trust_raw"], "EVIDENCE_VERIFIED");
    assert_eq!(
        adv_txt_v["validation"]["technical_evidence"],
        "StoredVerificationClaimUnreplayed"
    );
    assert_eq!(adv_txt_v["validation"]["binding_authority_granted"], false);
    assert_eq!(adv_txt_v["validation"]["may_override_graph"], false);

    // B3: `priornoesis locate expand <brief_id> --section memory --json`
    let exp_json = env.run(&[
        "locate",
        "expand",
        &brief_id,
        "--repo",
        &repo_s,
        "--section",
        "memory",
        "--json",
    ]);
    assert!(
        exp_json.status.success(),
        "expand --json failed: {}",
        String::from_utf8_lossy(&exp_json.stderr)
    );
    let ev: Value = serde_json::from_slice(&exp_json.stdout).unwrap();
    assert_eq!(ev["ok"], true);
    assert_eq!(ev["result_id"], brief_id);
    assert_eq!(ev["section"], "memory");
    assert_eq!(ev["status"], "OK");
    assert_eq!(ev["is_current"], true);
    let exp_adv = ev["data"]["advisories"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["shard_id"] == "mem_m02a_v2_ev")
        .expect("expand --section memory --json missing mem_m02a_v2_ev");
    assert_eq!(exp_adv["trust_raw"], "EVIDENCE_VERIFIED");
    assert_eq!(exp_adv["evidence_raw"], "test:retry_backoff_suite");
    assert_eq!(
        exp_adv["validation"]["technical_evidence"],
        "StoredVerificationClaimUnreplayed"
    );
    assert_eq!(exp_adv["validation"]["binding_authority_granted"], false);
    assert_eq!(exp_adv["validation"]["may_override_graph"], false);

    // B3: `priornoesis locate expand <brief_id> --section memory` text mode
    let exp_txt = env.run(&[
        "locate",
        "expand",
        &brief_id,
        "--repo",
        &repo_s,
        "--section",
        "memory",
    ]);
    assert!(
        exp_txt.status.success(),
        "expand text failed: {}",
        String::from_utf8_lossy(&exp_txt.stderr)
    );
    let et_s = String::from_utf8_lossy(&exp_txt.stdout);
    let (hdr, json_body) = et_s.split_once('\n').expect("expand text header");
    assert!(
        hdr.contains(&format!("EXPAND_OK | id={brief_id} | section=memory | is_current=true")),
        "hdr={hdr}"
    );
    let et_v: Value = serde_json::from_str(json_body).unwrap();
    let et_adv = et_v["advisories"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["shard_id"] == "mem_m02a_v2_ev")
        .expect("expand text missing mem_m02a_v2_ev");
    assert_eq!(et_adv["trust_raw"], "EVIDENCE_VERIFIED");
    assert_eq!(
        et_adv["validation"]["technical_evidence"],
        "StoredVerificationClaimUnreplayed"
    );
    assert_eq!(et_adv["validation"]["binding_authority_granted"], false);
    assert_eq!(et_adv["validation"]["may_override_graph"], false);

    // State DB preserved byte-for-byte
    assert_eq!(fs::read(&env.storage.paths.state_db_file).unwrap(), state_bytes_before);
    let sdb = env
        .storage
        .open_state_db(LockWaitBudget::DEFAULT_RECALL)
        .unwrap();
    let (tr, er, em, ua): (String, String, String, f64) = sdb
        .conn()
        .query_row(
            "SELECT trust, evidence_raw, evidence_meta_json, updated_at
             FROM memory_shards WHERE id = 'mem_m02a_v2_ev'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(tr, "EVIDENCE_VERIFIED");
    assert_eq!(er, "test:retry_backoff_suite");
    assert_eq!(em, "{\"test_passed\":true}");
    assert_eq!(ua, fresh_ts);
}

#[test]
fn memory_02b_cli_export_import_roundtrip_malformed_atomic_rejection_and_docs() {
    let env_src = V44Env::new("m02b_src_repo");
    let env_dst = V44Env::new("m02b_dst_repo");
    let src_s = env_src.repo.to_string_lossy().into_owned();
    let dst_s = env_dst.repo.to_string_lossy().into_owned();
    let dst_store_key = resolve_store_context(&fs::canonicalize(&env_dst.repo).unwrap()).store_key;

    let rem = env_src.run(&[
        "--offline",
        "memory",
        "remember",
        "--repo",
        &src_s,
        "--kind",
        "hidden_invariant",
        "--file",
        "src/retry_policy.rs",
        "--evidence",
        "user_explicit",
        "--statement",
        "Retry backoff must remain bounded inside retry_policy helper",
    ]);
    assert!(rem.status.success(), "{}", String::from_utf8_lossy(&rem.stderr));

    let exp_path = env_src._tmp.path().join("exported.jsonl");
    let exp = env_src.run(&[
        "--offline",
        "memory",
        "export",
        "--repo",
        &src_s,
        "--all",
        "--output",
        &exp_path.to_string_lossy(),
    ]);
    assert!(exp.status.success(), "{}", String::from_utf8_lossy(&exp.stderr));
    let valid_line = fs::read_to_string(&exp_path).unwrap().trim().to_string();
    assert!(!valid_line.is_empty());

    // 1. P3/P4: Mixed valid line 1 + malformed JSONL line 2 -> CLI exit 12, atomic 0 rows, secret redacted
    let malformed_jsonl = env_dst._tmp.path().join("malformed.jsonl");
    fs::write(
        &malformed_jsonl,
        format!("{valid_line}\n{{\"statement\":\"SECRET_TOKEN_CLI_M02B\", bad_json\n"),
    )
    .unwrap();
    let imp_mal = env_dst.run(&[
        "--offline",
        "memory",
        "import",
        "--repo",
        &dst_s,
        "--input",
        &malformed_jsonl.to_string_lossy(),
    ]);
    assert_eq!(imp_mal.status.code(), Some(12));
    let err_s = String::from_utf8_lossy(&imp_mal.stderr);
    let ev: Value = serde_json::from_str(err_s.trim()).unwrap();
    assert_eq!(ev["ok"], false);
    assert_eq!(ev["error_code"], "INVALID_IMPORT_INPUT");
    let emsg = ev["message"].as_str().unwrap();
    assert!(emsg.contains("line 2"), "emsg={emsg}");
    assert!(!emsg.contains("SECRET_TOKEN_CLI_M02B"), "leaked secret: {emsg}");

    // 2. P2/P4: Mixed valid line 1 + invalid short active line 2 -> exit 12, atomic 0 rows in DB
    let mut bad_active: Value = serde_json::from_str(&valid_line).unwrap();
    bad_active["id"] = json!("mem_02b_cli_too_short");
    bad_active["statement"] = json!("too short");
    let invalid_active_jsonl = env_dst._tmp.path().join("invalid_active.jsonl");
    fs::write(
        &invalid_active_jsonl,
        format!("{valid_line}\n{}\n", serde_json::to_string(&bad_active).unwrap()),
    )
    .unwrap();
    let imp_bad = env_dst.run(&[
        "--offline",
        "memory",
        "import",
        "--repo",
        &dst_s,
        "--input",
        &invalid_active_jsonl.to_string_lossy(),
    ]);
    assert_eq!(imp_bad.status.code(), Some(12));
    {
        let sdb = env_dst.storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let cnt: i64 = sdb
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memory_shards WHERE store_key = ?1",
                params![&dst_store_key],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(cnt, 0, "atomic rollback must leave 0 shards on validation failure");
    }

    // 3. P1/P5/P6/P7: Valid portable JSONL (exported shard + forged EVIDENCE_VERIFIED missing-file shard)
    let mut forged_port: Value = serde_json::from_str(&valid_line).unwrap();
    forged_port["id"] = json!("mem_02b_cli_port_ev");
    forged_port["trust"] = json!("EVIDENCE_VERIFIED");
    forged_port["evidence_raw"] = json!("test:remote_machine_green");
    forged_port["anchors"][0]["anchor_id"] = json!("");
    forged_port["anchors"][0]["file_path"] = json!("other_machine/missing.rs");
    let valid_bundle = env_dst._tmp.path().join("valid_portable.jsonl");
    fs::write(
        &valid_bundle,
        format!("{valid_line}\n{}\n", serde_json::to_string(&forged_port).unwrap()),
    )
    .unwrap();

    let imp_ok = env_dst.run(&[
        "--offline",
        "memory",
        "import",
        "--repo",
        &dst_s,
        "--input",
        &valid_bundle.to_string_lossy(),
    ]);
    assert!(imp_ok.status.success(), "{}", String::from_utf8_lossy(&imp_ok.stderr));
    let iv: Value = serde_json::from_slice(&imp_ok.stdout).unwrap();
    assert_eq!(iv["ok"], true);
    assert_eq!(iv["imported_new"], 2);
    assert_eq!(iv["skipped_duplicates"], 0);
    assert_eq!(iv["rejected"], 0);
    assert_eq!(iv["total"], 2);

    // Re-importing same bundle is idempotent
    let imp_dup = env_dst.run(&[
        "--offline",
        "memory",
        "import",
        "--repo",
        &dst_s,
        "--input",
        &valid_bundle.to_string_lossy(),
    ]);
    assert!(imp_dup.status.success());
    let dv: Value = serde_json::from_slice(&imp_dup.stdout).unwrap();
    assert_eq!(dv["ok"], true);
    assert_eq!(dv["imported_new"], 0);
    assert_eq!(dv["skipped_duplicates"], 2);
    assert_eq!(dv["total"], 2);

    // Verify stored TENTATIVE trust & honest TARGET_REMOVED state on missing-file portable record
    {
        let sdb = env_dst.storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let tr: String = sdb
            .conn()
            .query_row(
                "SELECT trust FROM memory_shards WHERE id = 'mem_02b_cli_port_ev'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(tr, "TENTATIVE");
        let ls: String = sdb
            .conn()
            .query_row(
                "SELECT last_state FROM memory_anchors WHERE shard_id = 'mem_02b_cli_port_ev'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ls, "TARGET_REMOVED");
    }

    // P11: Directly affected help & docs reflect MEMORY-02B import contract accurately
    let help_imp = env_dst.run(&["memory", "import", "--help"]);
    assert!(help_imp.status.success());
    assert!(String::from_utf8_lossy(&help_imp.stdout).contains("Atomically import"));

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let contract_md = fs::read_to_string(root.join("docs/contracts/memory.md")).unwrap();
    let arch_md = fs::read_to_string(
        root.join("crates/priornoesis-cli/assets/skills/memory/references/memory-architecture.md"),
    )
    .unwrap();
    assert!(contract_md.contains("INVALID_IMPORT_INPUT"));
    assert!(arch_md.contains("INVALID_IMPORT_INPUT"));
}

#[test]
fn memory_02b_cli_remember_and_distill_regression_unchanged() {
    let env = V44Env::new("m02b_reg_repo");
    let repo_s = env.repo.to_string_lossy().into_owned();

    // P9: remember retains exact length/ephemeral guards and stores TENTATIVE
    let bad_len = env.run(&[
        "--offline",
        "memory",
        "remember",
        "--repo",
        &repo_s,
        "--kind",
        "owner_preference",
        "--statement",
        "too short",
    ]);
    assert_eq!(bad_len.status.code(), Some(12));

    let bad_eph = env.run(&[
        "--offline",
        "memory",
        "remember",
        "--repo",
        &repo_s,
        "--kind",
        "owner_preference",
        "--statement",
        "todo: check this again after build finishes",
    ]);
    assert_eq!(bad_eph.status.code(), Some(12));

    let ok_rem = env.run(&[
        "--offline",
        "memory",
        "remember",
        "--repo",
        &repo_s,
        "--kind",
        "owner_preference",
        "--statement",
        "Always validate import batches atomically before commit",
    ]);
    assert!(ok_rem.status.success());
    let rv: Value = serde_json::from_slice(&ok_rem.stdout).unwrap();
    assert_eq!(rv["shard"]["trust"], "TENTATIVE");

    // P9: offline distill withholds automatically extracted candidates without fallback persistence
    let cap_payload = json!({
        "user_constraints": ["Always preserve existing storage schemas without automatic migration"],
        "pinned_locations": [],
        "dead_ends": []
    })
    .to_string();
    let cap_path = env._tmp.path().join("capsule.json");
    fs::write(&cap_path, &cap_payload).unwrap();
    let dis = env.run(&[
        "--offline",
        "memory",
        "distill",
        "--repo",
        &repo_s,
        "--input",
        &cap_path.to_string_lossy(),
        "--no-jev",
    ]);
    assert_eq!(dis.status.code(), Some(12), "{}", String::from_utf8_lossy(&dis.stderr));
    let dv: Value = serde_json::from_slice(&dis.stderr).unwrap();
    assert_eq!(dv["ok"], false);
    assert_eq!(dv["admitted"], false);
    assert_eq!(dv["error_code"], "DISTILL_WITHHELD_UNAVAILABLE");
    assert_eq!(dv["summary"]["saved"], 0);
    assert_eq!(dv["summary"]["withheld"], 1);
    assert_eq!(dv["summary"]["status"], "withheld_offline");
    assert_eq!(fs::read_to_string(&cap_path).unwrap(), cap_payload);

    let list_after = env.run(&["--offline", "memory", "list", "--repo", &repo_s, "--all", "--json"]);
    assert!(list_after.status.success());
    let lav: Value = serde_json::from_slice(&list_after.stdout).unwrap();
    assert_eq!(lav["shards"].as_array().unwrap().len(), 1);
}

#[test]
fn memory_02b_r1_cli_divergent_existing_symlink_containment_and_error_redaction() {
    let env_src = V44Env::new("m02b_r1_src");
    let env_dst = V44Env::new("m02b_r1_dst");
    let src_s = env_src.repo.to_string_lossy().into_owned();
    let dst_s = env_dst.repo.to_string_lossy().into_owned();
    let dst_store_key = resolve_store_context(&fs::canonicalize(&env_dst.repo).unwrap()).store_key;

    let rem = env_src.run(&[
        "--offline",
        "memory",
        "remember",
        "--repo",
        &src_s,
        "--kind",
        "hidden_invariant",
        "--file",
        "src/retry_policy.rs",
        "--evidence",
        "user_explicit",
        "--statement",
        "Retry backoff must remain bounded across R1 imports",
    ]);
    assert!(rem.status.success(), "{}", String::from_utf8_lossy(&rem.stderr));

    let exp_path = env_src._tmp.path().join("r1_export.jsonl");
    let exp = env_src.run(&[
        "--offline",
        "memory",
        "export",
        "--repo",
        &src_s,
        "--all",
        "--output",
        &exp_path.to_string_lossy(),
    ]);
    assert!(exp.status.success());
    let base_line = fs::read_to_string(&exp_path).unwrap().trim().to_string();
    let base_val: Value = serde_json::from_str(&base_line).unwrap();
    let base_id = base_val["id"].as_str().unwrap().to_string();

    // 1. Initial CLI import -> imported_new=1
    let f_first = env_dst._tmp.path().join("r1_first.jsonl");
    fs::write(&f_first, format!("{base_line}\n")).unwrap();
    let imp1 = env_dst.run(&[
        "--offline",
        "memory",
        "import",
        "--repo",
        &dst_s,
        "--input",
        &f_first.to_string_lossy(),
    ]);
    assert!(imp1.status.success(), "{}", String::from_utf8_lossy(&imp1.stderr));
    let v1: Value = serde_json::from_slice(&imp1.stdout).unwrap();
    assert_eq!(v1["imported_new"], 1);
    assert_eq!(v1["skipped_duplicates"], 0);
    assert_eq!(v1["skipped_divergent_existing"], 0);

    // 2. Divergent existing-ID import -> exit 0, skipped_divergent_existing=1, skipped_duplicates=0, DB unchanged
    let mut div_val = base_val.clone();
    div_val["source_commit"] = json!("feedface12345678");
    let f_div = env_dst._tmp.path().join("r1_div.jsonl");
    fs::write(&f_div, format!("{}\n", serde_json::to_string(&div_val).unwrap())).unwrap();
    let imp_div = env_dst.run(&[
        "--offline",
        "memory",
        "import",
        "--repo",
        &dst_s,
        "--input",
        &f_div.to_string_lossy(),
    ]);
    assert!(imp_div.status.success(), "{}", String::from_utf8_lossy(&imp_div.stderr));
    let vd: Value = serde_json::from_slice(&imp_div.stdout).unwrap();
    assert_eq!(vd["ok"], true);
    assert_eq!(vd["imported_new"], 0);
    assert_eq!(vd["skipped_duplicates"], 0);
    assert_eq!(vd["skipped_divergent_existing"], 1);
    assert_eq!(vd["divergent_existing_ids"], json!([base_id]));

    let re_exp = env_dst.run(&["--offline", "memory", "export", "--repo", &dst_s, "--all"]);
    assert!(re_exp.status.success());
    let stored_val: Value = serde_json::from_str(String::from_utf8_lossy(&re_exp.stdout).trim()).unwrap();
    assert_eq!(stored_val["source_commit"], base_val["source_commit"]);

    // 3. Structural error non-disclosure canary via CLI (exit 12, INVALID_IMPORT_INPUT, zero canary echo)
    let mut canary_val = base_val.clone();
    canary_val["id"] = json!("CANARY_CLI_R1_ID_SECRET");
    canary_val["anchors"][0]["fp_v2_ast"] = json!("ast-v2:python:1:99:CANARY_CLI_R1_FP_SECRET");
    let f_canary = env_dst._tmp.path().join("r1_canary.jsonl");
    fs::write(&f_canary, format!("{}\n", serde_json::to_string(&canary_val).unwrap())).unwrap();
    let imp_canary = env_dst.run(&[
        "--offline",
        "memory",
        "import",
        "--repo",
        &dst_s,
        "--input",
        &f_canary.to_string_lossy(),
    ]);
    assert_eq!(imp_canary.status.code(), Some(12));
    let ce: Value = serde_json::from_str(String::from_utf8_lossy(&imp_canary.stderr).trim()).unwrap();
    assert_eq!(ce["ok"], false);
    assert_eq!(ce["error_code"], "INVALID_IMPORT_INPUT");
    let cmsg = ce["message"].as_str().unwrap();
    assert!(cmsg.contains("record #1"), "cmsg={cmsg}");
    assert!(!cmsg.contains("CANARY_CLI_R1_ID_SECRET"), "leaked ID: {cmsg}");
    assert!(!cmsg.contains("CANARY_CLI_R1_FP_SECRET"), "leaked fp2: {cmsg}");

    // 4. Unix external symlink escape rejected atomically with exit 12 & 0 added rows
    #[cfg(unix)]
    {
        let outside = env_dst._tmp.path().join("outside_secret");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret_r1.rs"), "pub fn leaked_r1() {}\n").unwrap();
        std::os::unix::fs::symlink(
            outside.join("secret_r1.rs"),
            env_dst.repo.join("src/escape_r1.rs"),
        )
        .unwrap();

        let mut ok_new = base_val.clone();
        ok_new["id"] = json!("mem_r1_cli_rollback_canary");
        ok_new["anchors"][0]["anchor_id"] = json!("");
        let mut sym_new = base_val;
        sym_new["id"] = json!("mem_r1_cli_sym_escape");
        sym_new["anchors"][0]["anchor_id"] = json!("");
        sym_new["anchors"][0]["file_path"] = json!("src/escape_r1.rs");
        sym_new["anchors"][0]["canonical_key"] = Value::Null;
        sym_new["anchors"][0]["signature_hash"] = Value::Null;
        sym_new["anchors"][0]["fp_v2_ast"] = Value::Null;
        sym_new["anchors"][0]["fp_v1_legacy"] = Value::Null;

        let f_sym = env_dst._tmp.path().join("r1_sym.jsonl");
        fs::write(
            &f_sym,
            format!(
                "{}\n{}\n",
                serde_json::to_string(&ok_new).unwrap(),
                serde_json::to_string(&sym_new).unwrap()
            ),
        )
        .unwrap();
        let imp_sym = env_dst.run(&[
            "--offline",
            "memory",
            "import",
            "--repo",
            &dst_s,
            "--input",
            &f_sym.to_string_lossy(),
        ]);
        assert_eq!(imp_sym.status.code(), Some(12));
        let se: Value = serde_json::from_str(String::from_utf8_lossy(&imp_sym.stderr).trim()).unwrap();
        assert_eq!(se["error_code"], "INVALID_IMPORT_INPUT");
        let smsg = se["message"].as_str().unwrap();
        assert!(smsg.contains("containment check"), "smsg={smsg}");
        assert!(!smsg.contains("escape_r1"), "leaked symlink name: {smsg}");

        let sdb = env_dst.storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let cnt: i64 = sdb
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memory_shards WHERE store_key = ?1",
                params![&dst_store_key],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(cnt, 1, "rollback must leave only original 1 shard");
    }

    // 5. Updated R1 docs contract alignment
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let contract_md = fs::read_to_string(root.join("docs/contracts/memory.md")).unwrap();
    let arch_md = fs::read_to_string(
        root.join("crates/priornoesis-cli/assets/skills/memory/references/memory-architecture.md"),
    )
    .unwrap();
    assert!(contract_md.contains("skipped_divergent_existing"));
    assert!(contract_md.contains("open_contained_regular_file_nofollow"));
    assert!(arch_md.contains("skipped_divergent_existing"));
}

#[test]
fn memory_02c_r1_cli_anchor_clear_distill_decoupled_and_plain_clear_preserved() {
    let env = V44Env::new("m02c_r1_decouple");
    let repo_s = env.repo.to_string_lossy().into_owned();

    // Seed target & unrelated capsules plus an existing MemoryShard
    let save_target = env.run(&[
        "--offline",
        "anchor",
        "quick-save",
        "--repo",
        &repo_s,
        "--platform",
        "codex",
        "--session",
        "sess-decouple-target",
        "--goal",
        "Preserve capsule when clear --distill is rejected",
        "--constraint",
        "Always validate durable knowledge explicitly before admission.",
        "--pin",
        "src/retry_policy.rs:L1 — retry_backoff shifts max 4",
        "--next",
        "Verify plain clear works independently",
    ]);
    assert!(save_target.status.success(), "{}", String::from_utf8_lossy(&save_target.stderr));

    let save_other = env.run(&[
        "--offline",
        "anchor",
        "quick-save",
        "--repo",
        &repo_s,
        "--platform",
        "codex",
        "--session",
        "sess-decouple-other",
        "--goal",
        "Unrelated capsule must survive target clear",
        "--pin",
        "src/lib.rs:L1",
        "--next",
        "Stay intact",
    ]);
    assert!(save_other.status.success(), "{}", String::from_utf8_lossy(&save_other.stderr));

    let rem = env.run(&[
        "--offline",
        "memory",
        "remember",
        "--repo",
        &repo_s,
        "--kind",
        "owner_preference",
        "--statement",
        "Existing Memory shard must never be altered by anchor clear operations.",
    ]);
    assert!(rem.status.success());

    // Capture exact target capsule identity & generation and seed matching cache shadow state
    let before_show = env.run(&[
        "--offline",
        "anchor",
        "show",
        "--repo",
        &repo_s,
        "--platform",
        "codex",
        "--session",
        "sess-decouple-target",
        "--json",
    ]);
    assert!(before_show.status.success());
    let before_v: Value = serde_json::from_slice(&before_show.stdout).unwrap();
    let rec_before = &before_v["record"];
    let target_scope_key = rec_before["scope_key"].as_str().unwrap().to_string();
    let rev_before = rec_before["revision"].as_i64().unwrap();
    let nonce_before = rec_before["save_nonce"].as_str().unwrap().to_string();
    let ckpt_before = rec_before["checkpoint_id"].as_str().unwrap().to_string();
    let cap_before = rec_before["capsule"].clone();

    let git_state_key = rec_before["worktree_id"].as_str().unwrap_or("main").to_string();

    {
        let cdb = env
            .storage
            .open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
            .unwrap();
        cdb.conn()
            .execute(
                "INSERT OR REPLACE INTO anchor_shadow_state
                 (scope_key, git_state_key, shadow_json, needs_reinject, updated_at, shadow_gen, reinject_epoch)
                 VALUES (?1, ?2, '{\"goal\":\"shadow\"}', 1, 1700000000.0, 3, 1)",
                params![target_scope_key, git_state_key],
            )
            .unwrap();
    }

    // Break budget config intentionally so any accidental online client init during `--distill` fails loudly,
    // and invoke WITHOUT `--offline` to verify early dispatch guard skips client init & network!
    fs::write(env.cfg.join("budget.json"), "{not_valid_json").unwrap();
    let rej_online_shape = env.run(&[
        "anchor",
        "clear",
        "--repo",
        &repo_s,
        "--platform",
        "codex",
        "--session",
        "sess-decouple-target",
        "--distill",
        "--evidence",
        "deadbeef",
    ]);
    assert_eq!(
        rej_online_shape.status.code(),
        Some(12),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&rej_online_shape.stdout),
        String::from_utf8_lossy(&rej_online_shape.stderr)
    );
    let rej_v: Value = serde_json::from_slice(&rej_online_shape.stderr).unwrap();
    assert_eq!(rej_v["ok"], false);
    assert_eq!(rej_v["cleared"], false);
    assert_eq!(rej_v["error_code"], "DISTILL_CLEAR_DECOUPLED");
    let msg = rej_v["message"].as_str().unwrap();
    assert!(msg.contains("priornoesis memory remember"));
    assert!(msg.contains("priornoesis memory distill --input"));
    assert!(msg.contains("priornoesis anchor clear"));

    // Also verify `--offline --no-jev` shape rejects cleanly
    let rej_off = env.run(&[
        "--offline",
        "anchor",
        "clear",
        "--repo",
        &repo_s,
        "--platform",
        "codex",
        "--session",
        "sess-decouple-target",
        "--distill",
        "--no-jev",
    ]);
    assert_eq!(rej_off.status.code(), Some(12));
    let rej_off_v: Value = serde_json::from_slice(&rej_off.stderr).unwrap();
    assert_eq!(rej_off_v["error_code"], "DISTILL_CLEAR_DECOUPLED");

    // Verify target capsule, generation, shadow row, unrelated capsule, and Memory shard count are intact
    let after_rej_show = env.run(&[
        "--offline",
        "anchor",
        "show",
        "--repo",
        &repo_s,
        "--platform",
        "codex",
        "--session",
        "sess-decouple-target",
        "--json",
    ]);
    assert!(after_rej_show.status.success());
    let after_rej_v: Value = serde_json::from_slice(&after_rej_show.stdout).unwrap();
    assert_eq!(after_rej_v["active"], true);
    assert_eq!(after_rej_v["record"]["revision"], rev_before);
    assert_eq!(after_rej_v["record"]["save_nonce"], nonce_before);
    assert_eq!(after_rej_v["record"]["checkpoint_id"], ckpt_before);
    assert_eq!(after_rej_v["record"]["capsule"], cap_before);

    {
        let cdb = env
            .storage
            .open_cache_db(LockWaitBudget::DEFAULT_RECALL)
            .unwrap();
        let (shadow_cnt, sgen, sjson): (i64, i64, String) = cdb
            .conn()
            .query_row(
                "SELECT COUNT(*), COALESCE(MAX(shadow_gen), 0), COALESCE(MAX(shadow_json), '') FROM anchor_shadow_state WHERE scope_key = ?1",
                params![target_scope_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(shadow_cnt, 1, "shadow row must remain preserved on rejected clear --distill");
        assert_eq!(sgen, 3);
        assert_eq!(sjson, "{\"goal\":\"shadow\"}");
    }

    let mem_list_mid = env.run(&["--offline", "memory", "list", "--repo", &repo_s, "--all", "--json"]);
    assert!(mem_list_mid.status.success());
    let ml_mid: Value = serde_json::from_slice(&mem_list_mid.stdout).unwrap();
    assert_eq!(ml_mid["shards"].as_array().unwrap().len(), 1);

    // Plain `anchor clear` without `--distill` works normally and leaves unrelated capsule + Memory untouched
    let ok_clear = env.run(&[
        "--offline",
        "anchor",
        "clear",
        "--repo",
        &repo_s,
        "--platform",
        "codex",
        "--session",
        "sess-decouple-target",
    ]);
    assert!(ok_clear.status.success(), "{}", String::from_utf8_lossy(&ok_clear.stderr));
    let clear_v: Value = serde_json::from_slice(&ok_clear.stdout).unwrap();
    assert_eq!(clear_v["ok"], true);
    assert_eq!(clear_v["cleared"], true);

    let after_clear_show = env.run(&[
        "--offline",
        "anchor",
        "show",
        "--repo",
        &repo_s,
        "--platform",
        "codex",
        "--session",
        "sess-decouple-target",
        "--json",
    ]);
    let acs_v: Value = serde_json::from_slice(&after_clear_show.stdout).unwrap();
    assert_eq!(acs_v["active"], false);

    {
        let cdb = env
            .storage
            .open_cache_db(LockWaitBudget::DEFAULT_RECALL)
            .unwrap();
        let shadow_cnt: i64 = cdb
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM anchor_shadow_state WHERE scope_key = ?1",
                params![target_scope_key],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(shadow_cnt, 0, "plain clear deletes target shadow state");
    }

    let other_show = env.run(&[
        "--offline",
        "anchor",
        "show",
        "--repo",
        &repo_s,
        "--platform",
        "codex",
        "--session",
        "sess-decouple-other",
        "--json",
    ]);
    let os_v: Value = serde_json::from_slice(&other_show.stdout).unwrap();
    assert_eq!(os_v["active"], true);

    let mem_list_after = env.run(&["--offline", "memory", "list", "--repo", &repo_s, "--all", "--json"]);
    let ml_after: Value = serde_json::from_slice(&mem_list_after.stdout).unwrap();
    assert_eq!(ml_after["shards"].as_array().unwrap().len(), 1);
}

#[test]
fn memory_02c_r1_cli_distill_input_modes_withholding_and_docs_alignment() {
    let env = V44Env::new("m02c_r1_distill_cli");
    let repo_s = env.repo.to_string_lossy().into_owned();

    // 1. Empty file, malformed JSON, non-object JSON, non-object capsule field -> INVALID_DISTILL_INPUT exit 12
    for (fname, content) in [
        ("empty.txt", "   \n"),
        ("bad.json", "{not_json"),
        ("array.json", "[\"not_object\"]"),
        ("bad_cap.json", "{\"capsule\": 42}"),
    ] {
        let p = env._tmp.path().join(fname);
        fs::write(&p, content).unwrap();
        let out = env.run(&[
            "--offline",
            "memory",
            "distill",
            "--repo",
            &repo_s,
            "--input",
            &p.to_string_lossy(),
            "--no-jev",
        ]);
        assert_eq!(out.status.code(), Some(12), "fixture {fname}");
        let ev: Value = serde_json::from_slice(&out.stderr).unwrap();
        assert_eq!(ev["error_code"], "INVALID_DISTILL_INPUT");
    }

    // 2. Empty candidate capsule {} -> honest no-op exit 0 (JSON & compact)
    let empty_cap = env._tmp.path().join("empty_cap.json");
    fs::write(&empty_cap, "{}").unwrap();
    let out_empty = env.run(&[
        "--offline",
        "memory",
        "distill",
        "--repo",
        &repo_s,
        "--input",
        &empty_cap.to_string_lossy(),
        "--no-jev",
    ]);
    assert!(out_empty.status.success());
    let ev_empty: Value = serde_json::from_slice(&out_empty.stdout).unwrap();
    assert_eq!(ev_empty["ok"], true);
    assert_eq!(ev_empty["admitted"], false);
    assert_eq!(ev_empty["summary"]["status"], "empty");

    let out_empty_compact = env.run(&[
        "--offline",
        "memory",
        "distill",
        "--repo",
        &repo_s,
        "--input",
        &empty_cap.to_string_lossy(),
        "--no-jev",
        "--compact",
    ]);
    assert!(out_empty_compact.status.success());
    assert!(String::from_utf8_lossy(&out_empty_compact.stdout).contains("MEMORY_DISTILL_EMPTY"));

    // 3. Valid capsule offline -> exit 12 compact withholding + original file untouched + zero DB writes
    let cand_payload = json!({
        "capsule": {
            "user_constraints": [
                "Always preserve existing storage schemas without automatic migration.",
                "Never auto-admit unverified fallback candidates when JEV is offline."
            ]
        }
    })
    .to_string();
    let cand_path = env._tmp.path().join("cand_cap.json");
    fs::write(&cand_path, &cand_payload).unwrap();
    let out_compact = env.run(&[
        "--offline",
        "memory",
        "distill",
        "--repo",
        &repo_s,
        "--input",
        &cand_path.to_string_lossy(),
        "--no-jev",
        "--compact",
    ]);
    assert_eq!(out_compact.status.code(), Some(12));
    assert!(String::from_utf8_lossy(&out_compact.stderr).contains("MEMORY_DISTILL_WITHHELD"));
    assert_eq!(fs::read_to_string(&cand_path).unwrap(), cand_payload);

    let list_res = env.run(&["--offline", "memory", "list", "--repo", &repo_s, "--all", "--json"]);
    let lv: Value = serde_json::from_slice(&list_res.stdout).unwrap();
    assert_eq!(lv["shards"].as_array().unwrap().len(), 0);

    // 4. Directly affected docs/skills alignment
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let contract_md = fs::read_to_string(root.join("docs/contracts/memory.md")).unwrap();
    let mem_skill = fs::read_to_string(root.join("crates/priornoesis-cli/assets/skills/memory/SKILL.md")).unwrap();
    let mem_wf = fs::read_to_string(root.join("crates/priornoesis-cli/assets/antigravity/workflows/memory.md")).unwrap();
    let anc_skill = fs::read_to_string(root.join("crates/priornoesis-cli/assets/skills/anchor/SKILL.md")).unwrap();
    let anc_schema = fs::read_to_string(root.join("crates/priornoesis-cli/assets/skills/anchor/references/anchor-schema.md")).unwrap();
    assert!(contract_md.contains("DISTILL_CLEAR_DECOUPLED"));
    assert!(contract_md.contains("MEMORY-02C-R1"));
    assert!(!mem_skill.contains("anchor clear --repo . --distill"));
    assert!(mem_skill.contains("memory distill --repo . --input"));
    assert!(mem_wf.contains("anchor clear --distill` is retired"));
    assert!(!anc_skill.contains("anchor clear --repo . --distill"));
    assert!(anc_schema.contains("DISTILL_CLEAR_DECOUPLED"));
}

#[test]
fn memory_03a_cli_end_to_end_recall_list_status_and_locate_applicability_parity() {
    let env = V44Env::new("m03a_cli_parity");
    let repo_s = env.repo.to_string_lossy().into_owned();
    let py_file = env.repo.join("src/mod_app.py");
    fs::create_dir_all(py_file.parent().unwrap()).unwrap();
    fs::write(&py_file, "def helper(x: int) -> int:\n    return x + 1\n").unwrap();
    run_git(&env.repo, &["add", "."]);
    run_git(&env.repo, &["commit", "-m", "base"]);
    let base_sha = String::from_utf8_lossy(
        &Command::new("git")
            .args(["-C", &repo_s, "rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();

    // Create branch feat_a, save RevisionBound shard anchored to src/mod_app.py::helper
    run_git(&env.repo, &["checkout", "-b", "feat_a"]);
    fs::write(&py_file, "def helper(x: int) -> int:\n    return x * 10\n").unwrap();
    run_git(&env.repo, &["add", "."]);
    run_git(&env.repo, &["commit", "-m", "feat_a_helper"]);

    let rem_rev = env.run(&[
        "--offline",
        "memory",
        "remember",
        "--repo",
        &repo_s,
        "--kind",
        "hidden_invariant",
        "--statement",
        "helper multiplies by ten only on feat_a branch",
        "--file",
        "src/mod_app.py",
        "--symbol",
        "helper",
        "--scope",
        "revision_bound",
    ]);
    assert!(rem_rev.status.success(), "{}", String::from_utf8_lossy(&rem_rev.stderr));

    // Switch back to base_sha on main (feat_a is now non-ancestor AND code on disk differs from feat_a!)
    run_git(&env.repo, &["checkout", "-B", "main", &base_sha]);

    // 1. memory recall -> NOT_APPLICABLE filtered out
    let rec_out = env.run(&[
        "--offline",
        "memory",
        "recall",
        "--repo",
        &repo_s,
        "--file",
        "src/mod_app.py",
        "--json",
    ]);
    assert!(rec_out.status.success());
    let rec_v: Value = serde_json::from_slice(&rec_out.stdout).unwrap();
    assert_eq!(rec_v["shards"].as_array().unwrap().len(), 0);

    // 2. memory list --json -> reports NOT_APPLICABLE + CODE_MODIFIED_SINCE_SAVED
    let list_out = env.run(&["--offline", "memory", "list", "--repo", &repo_s, "--json"]);
    assert!(list_out.status.success());
    let list_v: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    let shards = list_v["shards"].as_array().unwrap();
    assert_eq!(shards.len(), 1);
    assert_eq!(shards[0]["applicability"], "NOT_APPLICABLE");
    assert_eq!(shards[0]["verification_state"], "CODE_MODIFIED_SINCE_SAVED");

    // 3. memory status -> not_applicable_shards == 1, code_modified_shards == 1
    let st_out = env.run(&["--offline", "memory", "status", "--repo", &repo_s]);
    assert!(st_out.status.success());
    let st_v: Value = serde_json::from_slice(&st_out.stdout).unwrap();
    assert_eq!(st_v["not_applicable_shards"], 1);
    assert_eq!(st_v["code_modified_shards"], 1);

    // 4. locate --detail brief --json -> reports git_ancestry=NON_ANCESTOR, applicability=NOT_APPLICABLE, influence_state=AdvisoryWithCaveat
    let loc_brief = env.run(&[
        "--offline",
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "helper",
        "--terms",
        "helper",
        "--no-jev",
        "--detail",
        "brief",
        "--json",
    ]);
    assert!(loc_brief.status.success(), "{}", String::from_utf8_lossy(&loc_brief.stderr));
    let lb_v: Value = serde_json::from_slice(&loc_brief.stdout).unwrap();
    assert_eq!(lb_v["memory"]["advisory_count"], 1);
    let adv = &lb_v["memory"]["advisories"][0];
    assert_eq!(adv["scope_raw"], "revision_bound");
    assert_eq!(adv["validation"]["anchor_state"], "CODE_MODIFIED_SINCE_SAVED");
    assert_eq!(adv["validation"]["git_ancestry"], "NON_ANCESTOR");
    assert_eq!(adv["validation"]["applicability"], "NOT_APPLICABLE");
    assert_eq!(adv["validation"]["influence_state"], "AdvisoryWithCaveat");

    // 5. locate --detail compact text -> displays state + applicability qualification
    let loc_compact = env.run(&[
        "--offline",
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "helper",
        "--terms",
        "helper",
        "--no-jev",
        "--detail",
        "compact",
    ]);
    assert!(loc_compact.status.success());
    let lc_txt = String::from_utf8_lossy(&loc_compact.stdout);
    assert!(
        lc_txt.contains("state=CodeModifiedSinceSaved|applicability=NOT_APPLICABLE"),
        "compact text missing currentness/applicability marker: {lc_txt}"
    );
}

fn init_sibling_repo(dir: &Path) {
    fs::create_dir_all(dir.join("src")).unwrap();
    run_git(dir, &["init", "-b", "main"]);
    run_git(dir, &["config", "user.email", "sib@jev.local"]);
    run_git(dir, &["config", "user.name", "JEV Sibling"]);
    fs::write(
        dir.join("src/retry_policy.rs"),
        "pub fn retry_backoff(attempt: u32) -> u64 { 1u64 << attempt.min(4) }\n",
    )
    .unwrap();
    run_git(dir, &["add", "."]);
    run_git(dir, &["commit", "-m", "sibling repo"]);
}

#[test]
fn memory_03b_cli_purge_explicit_scope_pre_storage_rejection_and_secure_isolation() {
    let env = V44Env::new("m03b_purge_a");
    let repo_a = env.repo.to_string_lossy().into_owned();
    let repo_b_dir = env._tmp.path().join("m03b_purge_b");
    init_sibling_repo(&repo_b_dir);
    let repo_b = repo_b_dir.to_string_lossy().into_owned();
    let state_db = env.data.join("state.sqlite");

    // 1. Rejection BEFORE storage / JevClient initialization (run WITHOUT --offline)
    assert!(!state_db.exists());
    let invalid_invocations: Vec<Vec<String>> = vec![
        vec!["memory".into(), "purge".into(), "--repo".into(), repo_a.clone()],
        vec!["memory".into(), "purge".into(), "--repo".into(), repo_a.clone(), "--secure".into()],
        vec!["memory".into(), "purge".into(), "--repo".into(), repo_a.clone(), "--id".into(), "".into()],
        vec!["memory".into(), "purge".into(), "--repo".into(), repo_a.clone(), "--id".into(), "   ".into()],
        vec!["memory".into(), "purge".into(), "--repo".into(), repo_a.clone(), "--id".into(), "mem_x".into(), "--all".into()],
    ];
    for args in &invalid_invocations {
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = env.run(&arg_refs);
        assert_eq!(out.status.code(), Some(12), "args={args:?} stderr={}", String::from_utf8_lossy(&out.stderr));
        let ev: Value = serde_json::from_slice(&out.stderr).unwrap();
        assert_eq!(ev["ok"], false);
        assert_eq!(ev["error_code"], "INVALID_PURGE_SCOPE");
        assert!(!state_db.exists(), "invalid purge {args:?} must reject before state.sqlite creation");
    }

    // 2. Seed two shards in Repo A and one shard in Repo B
    let [pref_a, inv_a] = seed_two_shards(&env);
    let b_seed = upsert_memory_shard(
        &env.storage,
        &UpsertRequest {
            repo_root: repo_b_dir.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Sibling Repo B shard must never be purged by Repo A".into(),
            anchors_raw: vec![("src/retry_policy.rs".into(), None)],
            evidence: Some("user_explicit".into()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();

    // Invalid invocations still delete 0 shards once state.sqlite exists
    for args in &invalid_invocations {
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = env.run(&arg_refs);
        assert_eq!(out.status.code(), Some(12));
    }
    assert_eq!(priornoesis_memory::export_shards(&env.storage, &env.repo, true).unwrap().len(), 2);
    assert_eq!(priornoesis_memory::export_shards(&env.storage, &repo_b_dir, true).unwrap().len(), 1);

    // 3. Explicit --id purge deletes only target shard in Repo A
    let single_out = env.run(&["memory", "purge", "--repo", &repo_a, "--id", &inv_a]);
    assert!(single_out.status.success(), "{}", String::from_utf8_lossy(&single_out.stderr));
    let sv: Value = serde_json::from_slice(&single_out.stdout).unwrap();
    assert_eq!(sv["ok"], true);
    assert_eq!(sv["scope"], "single_id");
    assert_eq!(sv["deleted_shards"], 1);
    let rem_a = priornoesis_memory::export_shards(&env.storage, &env.repo, true).unwrap();
    assert_eq!(rem_a.len(), 1);
    assert_eq!(rem_a[0].id, pref_a);
    assert_eq!(priornoesis_memory::export_shards(&env.storage, &repo_b_dir, true).unwrap().len(), 1);

    // 4. Explicit --all --secure deletes remaining Repo A shards with honest disclaimer, preserving Repo B
    let all_out = env.run(&["memory", "purge", "--repo", &repo_a, "--all", "--secure"]);
    assert!(all_out.status.success(), "{}", String::from_utf8_lossy(&all_out.stderr));
    let av: Value = serde_json::from_slice(&all_out.stdout).unwrap();
    assert_eq!(av["ok"], true);
    assert_eq!(av["scope"], "all_namespace");
    assert_eq!(av["deleted_shards"], 1);
    assert_eq!(av["secure"], true);
    let warn = av["warning"].as_str().unwrap();
    assert!(warn.contains("SSD wear-leveling"));
    assert!(warn.contains("cannot be forensically guaranteed"));
    assert_eq!(priornoesis_memory::export_shards(&env.storage, &env.repo, true).unwrap().len(), 0);

    let list_b = env.run(&["--offline", "memory", "list", "--repo", &repo_b, "--all", "--json"]);
    assert!(list_b.status.success());
    let lb: Value = serde_json::from_slice(&list_b.stdout).unwrap();
    let b_arr = lb["shards"].as_array().unwrap();
    assert_eq!(b_arr.len(), 1);
    assert_eq!(b_arr[0]["shard"]["id"], b_seed.shard.id);
    let sdb = env.storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    assert!(sdb.integrity_check().unwrap());
}

#[test]
fn memory_03b_cli_forget_outcomes_non_active_exclusion_and_expand_snapshot_contract() {
    let env = V44Env::new("m03b_forg_a");
    let repo_a = env.repo.to_string_lossy().into_owned();
    let repo_b_dir = env._tmp.path().join("m03b_forg_b");
    init_sibling_repo(&repo_b_dir);
    let state_db = env.data.join("state.sqlite");

    // 1. Blank ID rejected before storage initialization (run WITHOUT --offline)
    assert!(!state_db.exists());
    let blank_out = env.run(&["memory", "forget", "--repo", &repo_a, "--id", "   "]);
    assert_eq!(blank_out.status.code(), Some(12));
    let bev: Value = serde_json::from_slice(&blank_out.stderr).unwrap();
    assert_eq!(bev["error_code"], "INVALID_SHARD_ID");
    assert!(!state_db.exists(), "blank forget --id must reject before creating state.sqlite");

    // 2. Seed shards in Repo A and Repo B + capture pre-forget export & Locate result_id
    let [pref_a, inv_a] = seed_two_shards(&env);
    let b_seed = upsert_memory_shard(
        &env.storage,
        &UpsertRequest {
            repo_root: repo_b_dir.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Sibling B shard ID must reject from Repo A forget".into(),
            anchors_raw: vec![("src/retry_policy.rs".into(), None)],
            evidence: Some("user_explicit".into()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();

    let pre_export_path = env._tmp.path().join("pre_forget_a.jsonl");
    let exp_out = env.run(&[
        "--offline",
        "memory",
        "export",
        "--repo",
        &repo_a,
        "--output",
        pre_export_path.to_str().unwrap(),
    ]);
    assert!(exp_out.status.success());

    let pre_loc = env.run(&[
        "--offline",
        "locate",
        "--repo",
        &repo_a,
        "--goal",
        "warm_slot retry_backoff",
        "--terms",
        "warm_slot,retry_backoff",
        "--no-jev",
        "--detail",
        "brief",
        "--json",
    ]);
    assert!(pre_loc.status.success(), "{}", String::from_utf8_lossy(&pre_loc.stderr));
    let pre_loc_v: Value = serde_json::from_slice(&pre_loc.stdout).unwrap();
    let cached_result_id = pre_loc_v["result_id"].as_str().unwrap().to_string();
    assert!(pre_loc_v["memory"]["advisory_count"].as_u64().unwrap() >= 2);

    // 3. Missing & foreign IDs fail with exit 12 SHARD_NOT_FOUND without bumping revision
    let sk_a = resolve_store_context(&fs::canonicalize(&env.repo).unwrap()).store_key;
    let rev_before: i64 = {
        let sdb = env.storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        sdb.conn()
            .query_row(
                "SELECT revision FROM memory_store_revisions WHERE store_key = ?1",
                params![&sk_a],
                |r| r.get(0),
            )
            .unwrap()
    };
    for bad_id in ["mem_missing_03b", b_seed.shard.id.as_str()] {
        let nf = env.run(&["memory", "forget", "--repo", &repo_a, "--id", bad_id]);
        assert_eq!(nf.status.code(), Some(12));
        let nfv: Value = serde_json::from_slice(&nf.stderr).unwrap();
        assert_eq!(nfv["ok"], false);
        assert_eq!(nfv["error_code"], "SHARD_NOT_FOUND");
        assert_eq!(nfv["forgotten"], false);
        assert_eq!(nfv["outcome"], "not_found_in_namespace");
    }
    let rev_check: i64 = {
        let sdb = env.storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        sdb.conn()
            .query_row(
                "SELECT revision FROM memory_store_revisions WHERE store_key = ?1",
                params![&sk_a],
                |r| r.get(0),
            )
            .unwrap()
    };
    assert_eq!(rev_check, rev_before);
    assert_eq!(priornoesis_memory::export_shards(&env.storage, &repo_b_dir, true).unwrap()[0].status, priornoesis_memory::ShardStatus::Active);

    // 4. Forget both Repo A shards, then verify idempotent repeated forget
    for target in [&inv_a, &pref_a] {
        let f1 = env.run(&["memory", "forget", "--repo", &repo_a, "--id", target]);
        assert!(f1.status.success());
        let f1v: Value = serde_json::from_slice(&f1.stdout).unwrap();
        assert_eq!(f1v["ok"], true);
        assert_eq!(f1v["forgotten"], true);
        assert_eq!(f1v["outcome"], "forgotten");
        assert_eq!(f1v["previous_status"], "active");
        assert_eq!(f1v["current_status"], "forgotten");

        let f2 = env.run(&["memory", "forget", "--repo", &repo_a, "--id", target]);
        assert!(f2.status.success());
        let f2v: Value = serde_json::from_slice(&f2.stdout).unwrap();
        assert_eq!(f2v["ok"], true);
        assert_eq!(f2v["forgotten"], false);
        assert_eq!(f2v["outcome"], "already_forgotten");
        assert_eq!(f2v["current_status"], "forgotten");
    }

    // 5. Recall, Hooks (PreInvocation + PostToolUse), and fresh Locate exclude forgotten shards
    let rec = env.run(&[
        "--offline",
        "memory",
        "recall",
        "--repo",
        &repo_a,
        "--file",
        "src/cache_store.rs",
        "--include-preferences",
        "--json",
    ]);
    assert!(rec.status.success());
    let recv: Value = serde_json::from_slice(&rec.stdout).unwrap();
    assert_eq!(recv["shards"].as_array().unwrap().len(), 0);

    for (ev_name, extra_input) in [
        ("PreInvocation", json!({})),
        ("PostToolUse", json!({"Path": "src/cache_store.rs"})),
    ] {
        let h_in = json!({
            "hook_event_name": ev_name,
            "session_id": "codex-m03b-sess",
            "cwd": env.repo,
            "tool_name": "read_file",
            "tool_input": extra_input,
            "tool_response": {"stdout": "ok"}
        })
        .to_string();
        let mut hcmd = env.cmd(&["hook", "--platform", "codex"]);
        hcmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = hcmd.spawn().unwrap();
        use std::io::Write;
        child.stdin.as_mut().unwrap().write_all(h_in.as_bytes()).unwrap();
        let hout = child.wait_with_output().unwrap();
        assert!(hout.status.success());
        let hv: Value = serde_json::from_slice(&hout.stdout).unwrap();
        let ctx_str = hv["hookSpecificOutput"]["additionalContext"].as_str().unwrap_or("");
        assert!(!ctx_str.contains(&inv_a), "hook leaked forgotten {inv_a}: {ctx_str}");
        assert!(!ctx_str.contains(&pref_a), "hook leaked forgotten {pref_a}: {ctx_str}");
    }

    let post_loc = env.run(&[
        "--offline",
        "locate",
        "--repo",
        &repo_a,
        "--goal",
        "warm_slot retry_backoff",
        "--terms",
        "warm_slot,retry_backoff",
        "--no-jev",
        "--detail",
        "brief",
        "--json",
    ]);
    assert!(post_loc.status.success());
    let post_loc_v: Value = serde_json::from_slice(&post_loc.stdout).unwrap();
    assert_eq!(post_loc_v["memory"]["advisory_count"], 0);

    // Historical list --all, export --all, and status preserve forgotten records
    let list_all = env.run(&["--offline", "memory", "list", "--repo", &repo_a, "--all", "--json"]);
    assert!(list_all.status.success());
    let lav: Value = serde_json::from_slice(&list_all.stdout).unwrap();
    assert_eq!(lav["shards"].as_array().unwrap().len(), 2);
    let st = env.run(&["--offline", "memory", "status", "--repo", &repo_a]);
    assert!(st.status.success());
    let stv: Value = serde_json::from_slice(&st.stdout).unwrap();
    assert_eq!(stv["by_status"]["forgotten"], 2);

    // Under MEMORY-04A, post-forget locate expand rejects stale cached Memory with MEMORY_ARTIFACT_STALE (exit 12)
    // and zero stale advisory leakage, without mutating state.sqlite; graph-only sections stay independent.
    let exp_snap = env.run(&[
        "--offline",
        "locate",
        "expand",
        &cached_result_id,
        "--repo",
        &repo_a,
        "--section",
        "memory",
        "--json",
    ]);
    assert_eq!(exp_snap.status.code(), Some(12));
    let esv: Value = serde_json::from_slice(&exp_snap.stdout).unwrap();
    assert_eq!(esv["ok"], false);
    assert_eq!(esv["error_code"], "MEMORY_ARTIFACT_STALE");
    let exp_txt_combine = format!(
        "{}{}",
        String::from_utf8_lossy(&exp_snap.stdout),
        String::from_utf8_lossy(&exp_snap.stderr)
    );
    assert!(!exp_txt_combine.contains("Preserve retry_backoff exponential cap"));
    assert_eq!(
        priornoesis_memory::list_shards(&env.storage, &env.repo, false).unwrap().len(),
        0,
        "locate expand must never mutate state.sqlite or resurrect forgotten shards"
    );

    // 6. Re-importing pre-forget active export goes to skipped_divergent_existing (never resurrects)
    let imp = env.run(&[
        "--offline",
        "memory",
        "import",
        "--repo",
        &repo_a,
        "--input",
        pre_export_path.to_str().unwrap(),
    ]);
    assert!(imp.status.success(), "{}", String::from_utf8_lossy(&imp.stderr));
    let impv: Value = serde_json::from_slice(&imp.stdout).unwrap();
    assert_eq!(impv["imported_new"], 0);
    assert_eq!(impv["skipped_divergent_existing"], 2);

    // Explicit remember with same statement creates a NEW active TENTATIVE shard ID while forgotten rows stay forgotten
    let rem = env.run(&[
        "--offline",
        "memory",
        "remember",
        "--repo",
        &repo_a,
        "--kind",
        "HIDDEN_INVARIANT",
        "--file",
        "src/cache_store.rs",
        "--statement",
        "cache_store warm_slot delegates directly to retry_backoff",
    ]);
    assert!(rem.status.success());
    let remv: Value = serde_json::from_slice(&rem.stdout).unwrap();
    let new_id = remv["shard"]["id"].as_str().unwrap();
    assert_ne!(new_id, inv_a);
    let statuses: BTreeMap<String, String> = priornoesis_memory::export_shards(&env.storage, &env.repo, true)
        .unwrap()
        .into_iter()
        .map(|s| (s.id, s.status.as_str().to_string()))
        .collect();
    assert_eq!(statuses.get(&inv_a).map(String::as_str), Some("forgotten"));
    assert_eq!(statuses.get(&pref_a).map(String::as_str), Some("forgotten"));
    assert_eq!(statuses.get(new_id).map(String::as_str), Some("active"));
}

#[test]
fn memory_03b_cli_owner_preference_prune_retention_supersession_and_docs_alignment() {
    let env = V44Env::new("m03b_pref_cli");
    let repo_s = env.repo.to_string_lossy().into_owned();
    let sk = resolve_store_context(&fs::canonicalize(&env.repo).unwrap()).store_key;
    let old_ts = now_unix_secs() - 180.0 * 86_400.0;

    {
        let sdb = env.storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn()
            .execute_batch(&format!(
                "INSERT INTO memory_shards
                 (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json,
                  corroboration_count, version, created_at, updated_at)
                 VALUES
                 ('cli_pref_180d', '{sk}', 'OWNER_PREFERENCE', 'Always keep generated cache files outside repo working tree', 'repository', 'TENTATIVE', 'active', 'user_explicit', '{{}}', 1, 1, {old_ts}, {old_ts}),
                 ('cli_inv_180d', '{sk}', 'HIDDEN_INVARIANT', 'Aged retry invariant should archive under 0.12 prune curve', 'repository', 'TENTATIVE', 'active', 'user_explicit', '{{}}', 1, 1, {old_ts}, {old_ts});
                 INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, symbol_name, last_state)
                 VALUES ('anc_cli_inv', 'cli_inv_180d', 0, 'src/retry_policy.rs', 'retry_backoff', 'ANCHOR_UNCHANGED');",
            ))
            .unwrap();
    }

    // 1. Prune archives only cli_inv_180d and retains cli_pref_180d
    let pr_out = env.run(&["memory", "prune", "--repo", &repo_s]);
    assert!(pr_out.status.success(), "{}", String::from_utf8_lossy(&pr_out.stderr));
    let prv: Value = serde_json::from_slice(&pr_out.stdout).unwrap();
    assert_eq!(prv["archived_count"], 1);

    let list_act = env.run(&["--offline", "memory", "list", "--repo", &repo_s, "--json"]);
    assert!(list_act.status.success());
    let lav: Value = serde_json::from_slice(&list_act.stdout).unwrap();
    let act_arr = lav["shards"].as_array().unwrap();
    assert_eq!(act_arr.len(), 1);
    assert_eq!(act_arr[0]["shard"]["id"], "cli_pref_180d");
    assert_eq!(act_arr[0]["shard"]["status"], "active");

    // 2. Retained 180d OWNER_PREFERENCE is still suppressed by L4 consumer decay in Locate (retention != active eligibility)
    let loc_out = env.run(&[
        "--offline",
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff",
        "--terms",
        "retry_backoff",
        "--no-jev",
        "--detail",
        "brief",
        "--json",
    ]);
    assert!(loc_out.status.success());
    let lv: Value = serde_json::from_slice(&loc_out.stdout).unwrap();
    let pref_adv = lv["memory"]["advisories"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["shard_id"] == "cli_pref_180d")
        .unwrap();
    assert_eq!(pref_adv["validation"]["influence_state"], "SuppressedStaleDecay");

    // 3. Explicit supersession and explicit forget still work on retained OWNER_PREFERENCE
    let sup_out = env.run(&[
        "--offline",
        "memory",
        "remember",
        "--repo",
        &repo_s,
        "--kind",
        "OWNER_PREFERENCE",
        "--supersedes",
        "cli_pref_180d",
        "--statement",
        "Keep generated artifacts in XDG cache outside repository root",
    ]);
    assert!(sup_out.status.success(), "{}", String::from_utf8_lossy(&sup_out.stderr));
    let supv: Value = serde_json::from_slice(&sup_out.stdout).unwrap();
    let new_pref_id = supv["shard"]["id"].as_str().unwrap();

    let forg_out = env.run(&["memory", "forget", "--repo", &repo_s, "--id", new_pref_id]);
    assert!(forg_out.status.success());

    let statuses: BTreeMap<String, String> = priornoesis_memory::export_shards(&env.storage, &env.repo, true)
        .unwrap()
        .into_iter()
        .map(|s| (s.id, s.status.as_str().to_string()))
        .collect();
    assert_eq!(statuses.get("cli_inv_180d").map(String::as_str), Some("archived"));
    assert_eq!(statuses.get("cli_pref_180d").map(String::as_str), Some("superseded"));
    assert_eq!(statuses.get(new_pref_id).map(String::as_str), Some("forgotten"));

    // 4. Help output & directly affected docs/assets alignment
    let help_purge = env.run(&["memory", "purge", "--help"]);
    assert!(help_purge.status.success());
    let hp_txt = String::from_utf8_lossy(&help_purge.stdout);
    assert!(hp_txt.contains("--id"));
    assert!(hp_txt.contains("--all"));
    assert!(hp_txt.contains("--secure"));

    let help_forget = env.run(&["memory", "forget", "--help"]);
    assert!(help_forget.status.success());
    assert!(String::from_utf8_lossy(&help_forget.stdout).contains("resolved namespace"));

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let contract_md = fs::read_to_string(root.join("docs/contracts/memory.md")).unwrap();
    let cli_md = fs::read_to_string(root.join("docs/contracts/cli.md")).unwrap();
    let skill_md = fs::read_to_string(root.join("crates/priornoesis-cli/assets/skills/memory/SKILL.md")).unwrap();
    let arch_md = fs::read_to_string(
        root.join("crates/priornoesis-cli/assets/skills/memory/references/memory-architecture.md"),
    )
    .unwrap();
    assert!(contract_md.contains("INVALID_PURGE_SCOPE"));
    assert!(contract_md.contains("SHARD_NOT_FOUND"));
    assert!(contract_md.contains("MEMORY-03B"));
    assert!(cli_md.contains("purge (--id <ID> \\| --all) [--secure]"));
    assert!(skill_md.contains("memory purge --repo . --all [--secure]"));
    assert!(arch_md.contains("MEMORY-03B"));
}

#[test]
fn memory_04a_cli_freshness_lifecycle_forget_purge_noop_foreign_and_graph_independence() {
    let env = V44Env::new("m04a_fresh_a");
    let repo_a = env.repo.to_string_lossy().into_owned();
    let repo_b_dir = env._tmp.path().join("m04a_fresh_b");
    init_sibling_repo(&repo_b_dir);
    let repo_b = repo_b_dir.to_string_lossy().into_owned();
    let state_db = env.data.join("state.sqlite");

    // 1. P6 (StoreAbsent -> Foreign Store Init): Locate Repo A before state.sqlite exists
    assert!(!state_db.exists());
    let loc_empty = env.run(&[
        "--offline", "locate", "--repo", &repo_a, "--goal", "retry_backoff", "--no-jev", "--json",
    ]);
    assert!(loc_empty.status.success());
    let rid_empty = serde_json::from_slice::<Value>(&loc_empty.stdout).unwrap()["result_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Foreign Repo B writes to shared state.sqlite -> Repo A artifact MUST remain expandable!
    let rem_b = env.run(&[
        "--offline", "memory", "remember", "--repo", &repo_b, "--kind", "OWNER_PREFERENCE",
        "--statement", "FOREIGN_CANARY_RULE must never invalidate Repo A",
    ]);
    assert!(rem_b.status.success());
    let exp_empty_after_b = env.run(&[
        "locate", "expand", &rid_empty, "--repo", &repo_a, "--section", "memory", "--json",
    ]);
    assert!(
        exp_empty_after_b.status.success(),
        "foreign repo write must not invalidate Repo A empty-store artifact: {}",
        String::from_utf8_lossy(&exp_empty_after_b.stdout)
    );

    // 2. Seed distinct canary shards in Repo A and create Memory-bearing artifact
    let canary_pref_stmt = "CANARY_04A_PREF_STMT enforce bounded backoff in retry_policy";
    let canary_inv_stmt = "CANARY_04A_INV_STMT warm_slot calls retry_backoff with clamped shift";
    let r_pref = env.run(&[
        "--offline", "memory", "remember", "--repo", &repo_a, "--kind", "OWNER_PREFERENCE",
        "--statement", canary_pref_stmt,
    ]);
    assert!(r_pref.status.success());
    let id_pref = serde_json::from_slice::<Value>(&r_pref.stdout).unwrap()["shard"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let r_inv = env.run(&[
        "--offline", "memory", "remember", "--repo", &repo_a, "--kind", "HIDDEN_INVARIANT",
        "--file", "src/cache_store.rs", "--symbol", "warm_slot", "--statement", canary_inv_stmt,
    ]);
    assert!(r_inv.status.success());
    let id_inv = serde_json::from_slice::<Value>(&r_inv.stdout).unwrap()["shard"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let export_path = env._tmp.path().join("repo_a_04a_export.jsonl");
    assert!(env.run(&[
        "--offline", "memory", "export", "--repo", &repo_a, "--output", export_path.to_str().unwrap()
    ]).status.success());

    let run_fresh_locate = || -> String {
        let lo = env.run(&[
            "--offline", "locate", "--repo", &repo_a, "--goal", "warm_slot retry_backoff",
            "--terms", "warm_slot,retry_backoff", "--no-jev", "--detail", "brief", "--json",
        ]);
        assert!(lo.status.success());
        let lv: Value = serde_json::from_slice(&lo.stdout).unwrap();
        assert_eq!(lv["cache_persisted"], true);
        lv["result_id"].as_str().unwrap().to_string()
    };

    let rid_1 = run_fresh_locate();

    // P1: Unchanged artifact expands cleanly across memory & full (JSON & text)
    for (sec, as_json) in [
        ("memory", true),
        ("memory", false),
        ("full", true),
        ("full", false),
    ] {
        let mut argv = vec!["locate", "expand", &rid_1, "--repo", &repo_a, "--section", sec];
        if as_json {
            argv.push("--json");
        }
        let eo = env.run(&argv);
        assert!(eo.status.success(), "section={sec} json={as_json} failed");
    }

    // P5 & P6: Exact duplicate remember no-op, missing purge no-op, and foreign Repo B write preserve rid_1 freshness
    let dup_rem = env.run(&[
        "--offline", "memory", "remember", "--repo", &repo_a, "--kind", "OWNER_PREFERENCE",
        "--statement", canary_pref_stmt,
    ]);
    assert!(dup_rem.status.success());
    assert!(env.run(&["memory", "purge", "--repo", &repo_a, "--id", "mem_absent_04a"]).status.success());
    assert!(env.run(&[
        "--offline", "memory", "remember", "--repo", &repo_b, "--kind", "OWNER_PREFERENCE",
        "--statement", "FOREIGN_CANARY_RULE_2 must not touch Repo A rev",
    ]).status.success());
    assert!(env.run(&["locate", "expand", &rid_1, "--repo", &repo_a, "--section", "memory", "--json"]).status.success());

    // P2 & P9: Explicit forget invalidates rid_1 for memory & full (JSON & text, even with --allow-stale)
    // and emits ZERO stale canary statements; graph-only sections continue working!
    assert!(env.run(&["memory", "forget", "--repo", &repo_a, "--id", &id_inv]).status.success());
    // Idempotent repeat forget preserves revision, while rid_1 stays stale
    assert!(env.run(&["memory", "forget", "--repo", &repo_a, "--id", &id_inv]).status.success());

    for (sec, as_json, allow_stale) in [
        ("memory", true, false),
        ("memory", false, false),
        ("memory", true, true),
        ("full", true, false),
        ("full", false, false),
        ("full", true, true),
    ] {
        let mut argv = vec!["locate", "expand", &rid_1, "--repo", &repo_a, "--section", sec];
        if allow_stale {
            argv.push("--allow-stale");
        }
        if as_json {
            argv.push("--json");
        }
        let res = env.run(&argv);
        assert_eq!(res.status.code(), Some(12), "expected exit 12 for {sec} json={as_json} allow_stale={allow_stale}");
        let stdout_s = String::from_utf8_lossy(&res.stdout);
        let stderr_s = String::from_utf8_lossy(&res.stderr);
        if as_json {
            let v: Value = serde_json::from_slice(&res.stdout).unwrap();
            assert_eq!(v["ok"], false);
            assert_eq!(v["error_code"], "MEMORY_ARTIFACT_STALE");
        } else {
            assert!(stderr_s.contains("MEMORY_ARTIFACT_STALE"), "stderr={stderr_s}");
        }
        let combined = format!("{stdout_s}{stderr_s}");
        assert!(!combined.contains("CANARY_04A_INV_STMT"), "leaked stale body: {combined}");
        assert!(!combined.contains("CANARY_04A_PREF_STMT"), "leaked stale body: {combined}");
    }
    // Graph-only sections succeed cleanly on rid_1 without needing Memory
    for gsec in ["impact", "callers", "deps", "tests", "peers"] {
        let g = env.run(&["locate", "expand", &rid_1, "--repo", &repo_a, "--section", gsec, "--json"]);
        assert!(g.status.success(), "graph-only section {gsec} failed: {}", String::from_utf8_lossy(&g.stdout));
    }

    // Explicit fresh Locate yields rid_2 referencing remaining active shard (canary_pref_stmt); P5 repeat forget is no-op on rid_2
    let rid_2 = run_fresh_locate();
    assert!(env.run(&["memory", "forget", "--repo", &repo_a, "--id", &id_inv]).status.success());
    assert!(env.run(&["locate", "expand", &rid_2, "--repo", &repo_a, "--section", "memory", "--json"]).status.success());

    // P3: purge --id invalidates rid_2 -> MEMORY_ARTIFACT_STALE
    assert!(env.run(&["memory", "purge", "--repo", &repo_a, "--id", &id_inv]).status.success());
    let stale_p_id = env.run(&["locate", "expand", &rid_2, "--repo", &repo_a, "--section", "memory", "--json"]);
    assert_eq!(stale_p_id.status.code(), Some(12));
    assert_eq!(serde_json::from_slice::<Value>(&stale_p_id.stdout).unwrap()["error_code"], "MEMORY_ARTIFACT_STALE");
    assert!(!String::from_utf8_lossy(&stale_p_id.stdout).contains("CANARY_04A_PREF_STMT"));

    // P4: Import (new shard) -> fresh Locate rid_3 -> remember (new admission) invalidates rid_3
    let rid_3 = run_fresh_locate();
    let r_new = env.run(&[
        "--offline", "memory", "remember", "--repo", &repo_a, "--kind", "OWNER_PREFERENCE",
        "--statement", "CANARY_04A_SECOND_PREF second rule for revision progression",
    ]);
    assert!(r_new.status.success());
    let id_new = serde_json::from_slice::<Value>(&r_new.stdout).unwrap()["shard"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        serde_json::from_slice::<Value>(&env.run(&["locate", "expand", &rid_3, "--repo", &repo_a, "--section", "memory", "--json"]).stdout).unwrap()["error_code"],
        "MEMORY_ARTIFACT_STALE"
    );

    // P4: Supersession (--supersedes) invalidates rid_4
    let rid_4 = run_fresh_locate();
    assert!(env.run(&[
        "--offline", "memory", "remember", "--repo", &repo_a, "--kind", "OWNER_PREFERENCE",
        "--supersedes", &id_new, "--statement", "CANARY_04A_THIRD_PREF replaces second rule cleanly",
    ]).status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&env.run(&["locate", "expand", &rid_4, "--repo", &repo_a, "--section", "memory", "--json"]).stdout).unwrap()["error_code"],
        "MEMORY_ARTIFACT_STALE"
    );

    // P4: Import new shard invalidates rid_5 (purge first so export_path imports id_inv cleanly)
    let rid_5 = run_fresh_locate();
    assert!(env.run(&["--offline", "memory", "import", "--repo", &repo_a, "--input", export_path.to_str().unwrap()]).status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&env.run(&["locate", "expand", &rid_5, "--repo", &repo_a, "--section", "full", "--json"]).stdout).unwrap()["error_code"],
        "MEMORY_ARTIFACT_STALE"
    );

    // P4: Prune archival invalidates rid_6 (age imported id_inv 180d -> prune archives it -> rid_6 stale)
    let rid_6 = run_fresh_locate();
    {
        let old_ts = now_unix_secs() - 180.0 * 86_400.0;
        let sdb = env.storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn()
            .execute(
                "UPDATE memory_shards SET created_at = ?2, updated_at = ?2 WHERE id = ?1",
                params![&id_inv, old_ts],
            )
            .unwrap();
    }
    let pr = env.run(&["memory", "prune", "--repo", &repo_a]);
    assert!(pr.status.success());
    assert_eq!(serde_json::from_slice::<Value>(&pr.stdout).unwrap()["archived_count"], 1);
    assert_eq!(
        serde_json::from_slice::<Value>(&env.run(&["locate", "expand", &rid_6, "--repo", &repo_a, "--section", "memory", "--json"]).stdout).unwrap()["error_code"],
        "MEMORY_ARTIFACT_STALE"
    );

    // P3: purge --all invalidates rid_7 even when DB becomes empty for Repo A
    let rid_7 = run_fresh_locate();
    assert!(env.run(&["memory", "purge", "--repo", &repo_a, "--all", "--secure"]).status.success());
    let stale_all = env.run(&["locate", "expand", &rid_7, "--repo", &repo_a, "--section", "memory", "--json"]);
    assert_eq!(stale_all.status.code(), Some(12));
    assert_eq!(serde_json::from_slice::<Value>(&stale_all.stdout).unwrap()["error_code"], "MEMORY_ARTIFACT_STALE");
    let _ = id_pref;
}

#[test]
fn memory_04a_cli_legacy_malformed_unavailable_unversioned_and_readonly_fail_closed() {
    let env = V44Env::new("m04a_fail_closed");
    let repo_s = env.repo.to_string_lossy().into_owned();
    let canary_stmt = "CANARY_LEGACY_SECRET_04A never emit without established freshness";
    assert!(env.run(&[
        "--offline", "memory", "remember", "--repo", &repo_s, "--kind", "OWNER_PREFERENCE",
        "--statement", canary_stmt,
    ]).status.success());

    let loc = env.run(&[
        "--offline", "locate", "--repo", &repo_s, "--goal", "retry_backoff", "--no-jev", "--json",
    ]);
    assert!(loc.status.success());
    let rid = serde_json::from_slice::<Value>(&loc.stdout).unwrap()["result_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Helper to rewrite cached artifact payload_json + payload_blake3 legitimately in cache.sqlite
    let rewrite_cached_payload = |transform: &dyn Fn(&mut Value)| {
        let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        let raw: String = cdb
            .conn()
            .query_row("SELECT payload_json FROM locate_artifacts WHERE result_id = ?1", params![&rid], |r| r.get(0))
            .unwrap();
        let mut pv: Value = serde_json::from_str(&raw).unwrap();
        transform(&mut pv);
        let new_json = serde_json::to_string(&pv).unwrap();
        let new_b3 = priornoesis_storage::compute_locate_payload_blake3(&new_json);
        cdb.conn()
            .execute(
                "UPDATE locate_artifacts SET payload_json = ?2, payload_blake3 = ?3 WHERE result_id = ?1",
                params![&rid, &new_json, &new_b3],
            )
            .unwrap();
    };

    // Capture original clean payload so we can restore it between checks
    let orig_payload: Value = {
        let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let raw: String = cdb
            .conn()
            .query_row("SELECT payload_json FROM locate_artifacts WHERE result_id = ?1", params![&rid], |r| r.get(0))
            .unwrap();
        serde_json::from_str(&raw).unwrap()
    };

    // 1. P7: Legacy artifact without memory_freshness fails closed (MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE) for memory & full,
    //    even with --allow-stale, with zero canary leakage, while graph-only impact succeeds
    rewrite_cached_payload(&|pv| {
        pv.as_object_mut().unwrap().remove("memory_freshness");
    });
    for (sec, allow_stale) in [("memory", false), ("memory", true), ("full", false), ("full", true)] {
        let mut argv = vec!["locate", "expand", &rid, "--repo", &repo_s, "--section", sec, "--json"];
        if allow_stale {
            argv.push("--allow-stale");
        }
        let out = env.run(&argv);
        assert_eq!(out.status.code(), Some(12));
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["error_code"], "MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE");
        assert!(!String::from_utf8_lossy(&out.stdout).contains(canary_stmt));
    }
    assert!(env.run(&["locate", "expand", &rid, "--repo", &repo_s, "--section", "impact", "--json"]).status.success());

    // Legacy --no-memory artifact with 0 advisories & 0 delivery_refs remains expandable
    let loc_nomem = env.run(&[
        "--offline", "locate", "--repo", &repo_s, "--goal", "retry_backoff", "--no-jev", "--no-memory", "--json",
    ]);
    assert!(loc_nomem.status.success());
    let rid_nomem = serde_json::from_slice::<Value>(&loc_nomem.stdout).unwrap()["result_id"]
        .as_str()
        .unwrap()
        .to_string();
    {
        let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        let raw: String = cdb
            .conn()
            .query_row("SELECT payload_json FROM locate_artifacts WHERE result_id = ?1", params![&rid_nomem], |r| r.get(0))
            .unwrap();
        let mut pv: Value = serde_json::from_str(&raw).unwrap();
        pv.as_object_mut().unwrap().remove("memory_freshness");
        let new_json = serde_json::to_string(&pv).unwrap();
        let new_b3 = priornoesis_storage::compute_locate_payload_blake3(&new_json);
        cdb.conn()
            .execute(
                "UPDATE locate_artifacts SET payload_json = ?2, payload_blake3 = ?3 WHERE result_id = ?1",
                params![&rid_nomem, &new_json, &new_b3],
            )
            .unwrap();
    }
    assert!(env.run(&["locate", "expand", &rid_nomem, "--repo", &repo_s, "--section", "memory", "--json"]).status.success());

    // 2. P8: Malformed memory_freshness binding (version 99, wrong store_key, inconsistent memory_enabled=false)
    for mutator in [
        Box::new(|pv: &mut Value| {
            pv["memory_freshness"]["binding_version"] = json!(99);
        }) as Box<dyn Fn(&mut Value)>,
        Box::new(|pv: &mut Value| {
            pv["memory_freshness"]["store_key"] = json!("git::/wrong/namespace");
        }),
        Box::new(|pv: &mut Value| {
            pv["memory_freshness"]["memory_enabled"] = json!(false);
        }),
    ] {
        rewrite_cached_payload(&|pv| {
            *pv = orig_payload.clone();
            mutator(pv);
        });
        let out = env.run(&["locate", "expand", &rid, "--repo", &repo_s, "--section", "memory", "--json"]);
        assert_eq!(out.status.code(), Some(12));
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stdout).unwrap()["error_code"],
            "MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE"
        );
        assert!(!String::from_utf8_lossy(&out.stdout).contains(canary_stmt));
    }

    // Restore valid original payload for DB-state P8 tests
    rewrite_cached_payload(&|pv| {
        *pv = orig_payload.clone();
    });

    // 3. P11: Code drift + fresh Memory -> STALE_RESULT default (12) vs `--allow-stale` (0)
    let orig_retry_rs = fs::read_to_string(env.repo.join("src/retry_policy.rs")).unwrap();
    fs::write(env.repo.join("src/retry_policy.rs"), "pub fn retry_backoff(attempt: u32) -> u64 { 77 }\n").unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&env.run(&["locate", "expand", &rid, "--repo", &repo_s, "--section", "memory", "--json"]).stdout).unwrap()["error_code"],
        "STALE_RESULT"
    );
    let allow_st_ok = env.run(&["locate", "expand", &rid, "--repo", &repo_s, "--section", "memory", "--allow-stale", "--json"]);
    assert!(allow_st_ok.status.success());
    assert_eq!(serde_json::from_slice::<Value>(&allow_st_ok.stdout).unwrap()["is_current"], false);
    fs::write(env.repo.join("src/retry_policy.rs"), orig_retry_rs).unwrap();

    // 4. P8: Orphan -wal without -shm fails closed without creating -shm or mutating DB
    let wal_p = env.data.join("state.sqlite-wal");
    let shm_p = env.data.join("state.sqlite-shm");
    let bak_state = env._tmp.path().join("state.sqlite.bak");
    fs::copy(&env.data.join("state.sqlite"), &bak_state).unwrap();
    fs::write(&wal_p, vec![0xBBu8; 4096]).unwrap();
    let _ = fs::remove_file(&shm_p);
    let unavail = env.run(&["locate", "expand", &rid, "--repo", &repo_s, "--section", "memory", "--allow-stale", "--json"]);
    assert_eq!(unavail.status.code(), Some(12));
    assert_eq!(
        serde_json::from_slice::<Value>(&unavail.stdout).unwrap()["error_code"],
        "MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE"
    );
    assert!(!shm_p.exists(), "expand must never create -shm during read-only unavailability");
    let _ = fs::remove_file(&wal_p);

    // 5. P8: Deleted state.sqlite -> MEMORY_ARTIFACT_STALE and MUST NOT recreate state.sqlite!
    fs::remove_file(env.data.join("state.sqlite")).unwrap();
    let missing_db = env.run(&["locate", "expand", &rid, "--repo", &repo_s, "--section", "memory", "--allow-stale", "--json"]);
    assert_eq!(missing_db.status.code(), Some(12));
    assert_eq!(
        serde_json::from_slice::<Value>(&missing_db.stdout).unwrap()["error_code"],
        "MEMORY_ARTIFACT_STALE"
    );
    assert!(!env.data.join("state.sqlite").exists(), "expand must never create state.sqlite");

    // 6. P11: Docs, skills, and help text alignment
    let help_exp = env.run(&["locate", "expand", "--help"]);
    assert!(help_exp.status.success());
    assert!(String::from_utf8_lossy(&help_exp.stdout).contains("Memory freshness failures"));

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let loc_contract = fs::read_to_string(root.join("docs/contracts/locate.md")).unwrap();
    let mem_contract = fs::read_to_string(root.join("docs/contracts/memory.md")).unwrap();
    let loc_arch = fs::read_to_string(
        root.join("crates/priornoesis-cli/assets/skills/locate/references/locate-architecture.md"),
    )
    .unwrap();
    let mem_arch = fs::read_to_string(
        root.join("crates/priornoesis-cli/assets/skills/memory/references/memory-architecture.md"),
    )
    .unwrap();
    assert!(loc_contract.contains("MEMORY_ARTIFACT_STALE"));
    assert!(loc_contract.contains("MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE"));
    assert!(mem_contract.contains("MEMORY-04A"));
    assert!(loc_arch.contains("MEMORY_ARTIFACT_STALE"));
    assert!(mem_arch.contains("MEMORY-04A"));
}

#[test]
fn memory_04b_cross_channel_locate_expand_and_hook_dedup_scopes_and_epochs() {
    let env = V44Env::new("m04b_cross_chan");
    let [id_pref, id_inv] = seed_two_shards(&env);
    let repo_s = env.repo.to_string_lossy().into_owned();
    let sib_dir = env._tmp.path().join("m04b_sib");
    init_sibling_repo(&sib_dir);
    let sib_s = sib_dir.to_string_lossy().into_owned();
    let store_key = resolve_store_context(&fs::canonicalize(&env.repo).unwrap()).store_key;

    let run_hook = |platform: &str, payload: Value| -> Output {
        use std::io::Write;
        let mut child = env
            .cmd(&["hook", "--platform", platform])
            .env_remove("CLAUDE_CODE_SESSION_ID")
            .env_remove("CODEX_THREAD_ID")
            .env_remove("ANTIGRAVITY_CONVERSATION_ID")
            .env_remove("DEVIN_SESSION_ID")
            .env_remove("JEV_SESSION_ID")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(payload.to_string().as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };

    // 1. Tracked Claude session `sess_loc_to_hook` begins lifecycle (`SessionStart` sees empty DB first, sets lifecycle_tracked=1)
    let init_hook = run_hook(
        "claude",
        json!({
            "hook_event_name": "SessionStart",
            "session_id": "sess_loc_to_hook",
            "cwd": sib_s,
            "source": "startup"
        }),
    );
    assert!(init_hook.status.success());

    // Pre-mark lifecycle_tracked=1 in cache.sqlite for `claude|sess_loc_to_hook` and `claude|sess_expand_to_hook`
    {
        let cdb = env
            .storage
            .open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
            .unwrap();
        cdb.conn()
            .execute(
                "INSERT OR REPLACE INTO anchor_meters (host_session_key, platform, session_id, compact_epoch, lifecycle_tracked, last_compact_ts, meter_json, updated_at)
                 VALUES ('claude|sess_loc_to_hook', 'claude', 'sess_loc_to_hook', 0, 1, 0.0, '{}', 1.0),
                        ('claude|sess_expand_to_hook', 'claude', 'sess_expand_to_hook', 0, 1, 0.0, '{}', 1.0)",
                [],
            )
            .unwrap();
    }

    // P1 & P2: Locate Brief (without --delivery-epoch!) commits live-epoch canonical `dsig-v1:` receipts
    // and suppresses repeat SessionStart + PostToolUse hook emission on the SAME repo/platform/session/epoch!
    let loc_brief = env.run(&[
        "--offline",
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "warm_slot retry_backoff",
        "--terms",
        "warm_slot,retry_backoff",
        "--detail",
        "brief",
        "--delivery-session",
        "sess_loc_to_hook",
        "--delivery-platform",
        "claude",
        "--no-jev",
        "--json",
    ]);
    assert!(loc_brief.status.success());
    let lv: Value = serde_json::from_slice(&loc_brief.stdout).unwrap();
    let rid = lv["result_id"].as_str().unwrap().to_string();

    let scope_a = DeliveryScope {
        platform: Platform::Claude,
        store_key: store_key.clone(),
        session_id: "sess_loc_to_hook".to_string(),
    }
    .scope_hash();
    {
        let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        for sid in [&id_pref, &id_inv] {
            let (ep, sig, ch): (i64, String, String) = cdb
                .conn()
                .query_row(
                    "SELECT compact_epoch, state_sig, channel FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1 AND shard_id = ?2",
                    params![&scope_a, sid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap();
            assert_eq!(ep, 0);
            assert!(sig.starts_with("dsig-v1:"), "got {sig}");
            assert_eq!(ch, "locate");
        }
    }

    let hook_ss_sup = run_hook(
        "claude",
        json!({
            "hook_event_name": "SessionStart",
            "session_id": "sess_loc_to_hook",
            "cwd": repo_s,
            "source": "startup"
        }),
    );
    assert_eq!(
        String::from_utf8_lossy(&hook_ss_sup.stdout).trim(),
        "{}",
        "Locate emission must suppress identical SessionStart hook recall in same scope & epoch"
    );

    let hook_file_sup = run_hook(
        "claude",
        json!({
            "hook_event_name": "PostToolUse",
            "session_id": "sess_loc_to_hook",
            "cwd": repo_s,
            "tool_name": "Read",
            "tool_input": {"file_path": env.repo.join("src/cache_store.rs").to_string_lossy()}
        }),
    );
    assert_eq!(
        String::from_utf8_lossy(&hook_file_sup.stdout).trim(),
        "{}",
        "Locate emission must suppress identical PostToolUse hook_file recall in same scope & epoch"
    );

    // P2 via Locate Expand (`--section memory`): fresh session `sess_expand_to_hook` receives expand then suppresses hook
    let exp_mem = env.run(&[
        "locate",
        "expand",
        &rid,
        "--repo",
        &repo_s,
        "--section",
        "memory",
        "--delivery-session",
        "sess_expand_to_hook",
        "--delivery-platform",
        "claude",
        "--json",
    ]);
    assert!(exp_mem.status.success());
    let hook_after_exp = run_hook(
        "claude",
        json!({
            "hook_event_name": "PostToolUse",
            "session_id": "sess_expand_to_hook",
            "cwd": repo_s,
            "tool_name": "Read",
            "tool_input": {"file_path": env.repo.join("src/cache_store.rs").to_string_lossy()}
        }),
    );
    assert_eq!(String::from_utf8_lossy(&hook_after_exp.stdout).trim(), "{}");

    // P5: Insignificant age decay (5 days) still suppressed in same epoch!
    {
        let sdb = env
            .storage
            .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
            .unwrap();
        let five_days = priornoesis_core::now_unix_secs() - 5.0 * 86_400.0;
        sdb.conn()
            .execute(
                "UPDATE memory_shards SET created_at = ?1, updated_at = ?1",
                params![five_days],
            )
            .unwrap();
    }
    let hook_aged_sup = run_hook(
        "claude",
        json!({
            "hook_event_name": "PostToolUse",
            "session_id": "sess_loc_to_hook",
            "cwd": repo_s,
            "tool_name": "Read",
            "tool_input": {"file_path": env.repo.join("src/cache_store.rs").to_string_lossy()}
        }),
    );
    assert_eq!(String::from_utf8_lossy(&hook_aged_sup.stdout).trim(), "{}");

    // P6 & P8: Explicit `priornoesis memory recall`, `priornoesis locate`, AND different session / platform still emit!
    let mem_recall = env.run(&[
        "memory",
        "recall",
        "--repo",
        &repo_s,
        "--file",
        "src/cache_store.rs",
        "--include-preferences",
        "--json",
    ]);
    assert!(mem_recall.status.success());
    let rec_v: Value = serde_json::from_slice(&mem_recall.stdout).unwrap();
    assert_eq!(rec_v["shards"].as_array().unwrap().len(), 2);

    // P3: Hook emission in `codex|sess_hook_first` (epoch 0) emits via hook AND does NOT suppress Locate or `memory recall`!
    {
        let cdb = env
            .storage
            .open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
            .unwrap();
        cdb.conn()
            .execute(
                "INSERT OR REPLACE INTO anchor_meters (host_session_key, platform, session_id, compact_epoch, lifecycle_tracked, last_compact_ts, meter_json, updated_at)
                 VALUES ('codex|sess_hook_first', 'codex', 'sess_hook_first', 0, 1, 0.0, '{}', 1.0)",
                [],
            )
            .unwrap();
    }
    let hook_codex = run_hook(
        "codex",
        json!({
            "hook_event_name": "SessionStart",
            "session_id": "sess_hook_first",
            "cwd": repo_s,
            "source": "startup"
        }),
    );
    let hook_codex_s = String::from_utf8_lossy(&hook_codex.stdout);
    assert!(hook_codex_s.contains("Preserve retry_backoff exponential cap"));

    let loc_after_hook = env.run(&[
        "--offline",
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "warm_slot retry_backoff",
        "--delivery-session",
        "sess_hook_first",
        "--delivery-platform",
        "codex",
        "--no-jev",
        "--json",
    ]);
    assert!(loc_after_hook.status.success());
    let loc_ah_v: Value = serde_json::from_slice(&loc_after_hook.stdout).unwrap();
    assert_eq!(loc_ah_v["memory"]["advisories"].as_array().unwrap().len(), 2);

    // After Locate wrote canonical `dsig-v1:` receipts in `codex|sess_hook_first`, PostToolUse suppresses cached invariant
    let hook_codex_file_sup = run_hook(
        "codex",
        json!({
            "hook_event_name": "PostToolUse",
            "session_id": "sess_hook_first",
            "cwd": repo_s,
            "tool_use_id": "tu_sup_1",
            "tool_name": "Read",
            "tool_input": {"file_path": env.repo.join("src/cache_store.rs").to_string_lossy()}
        }),
    );
    assert_eq!(
        String::from_utf8_lossy(&hook_codex_file_sup.stdout).trim(),
        "{}"
    );

    // P6: PreCompact bumps compact_epoch -> PostToolUse re-emits after compaction!
    let pre_compact = run_hook(
        "codex",
        json!({
            "hook_event_name": "PreCompact",
            "session_id": "sess_hook_first",
            "cwd": repo_s
        }),
    );
    assert!(pre_compact.status.success());
    let hook_post_compact = run_hook(
        "codex",
        json!({
            "hook_event_name": "PostToolUse",
            "session_id": "sess_hook_first",
            "cwd": repo_s,
            "tool_use_id": "tu_post_cmp_2",
            "tool_name": "Read",
            "tool_input": {"file_path": env.repo.join("src/cache_store.rs").to_string_lossy()}
        }),
    );
    assert!(
        String::from_utf8_lossy(&hook_post_compact.stdout).contains(&id_inv)
            || String::from_utf8_lossy(&hook_post_compact.stdout).contains("warm_slot delegates"),
        "expected re-emission in new compact_epoch, got {}",
        String::from_utf8_lossy(&hook_post_compact.stdout)
    );

    // P4: Material change (code modification on src/cache_store.rs -> CODE_MODIFIED_SINCE_SAVED) in SAME epoch re-emits immediately!
    let hook_same_ep_sup = run_hook(
        "codex",
        json!({
            "hook_event_name": "PostToolUse",
            "session_id": "sess_hook_first",
            "cwd": repo_s,
            "tool_use_id": "tu_same_ep_3",
            "tool_name": "Read",
            "tool_input": {"file_path": env.repo.join("src/cache_store.rs").to_string_lossy()}
        }),
    );
    assert_eq!(String::from_utf8_lossy(&hook_same_ep_sup.stdout).trim(), "{}");

    fs::write(
        env.repo.join("src/cache_store.rs"),
        "use crate::retry_policy::retry_backoff;\npub fn warm_slot(a: u32) -> u64 { retry_backoff(a) + 42 }\n",
    )
    .unwrap();
    let hook_mat_mod = run_hook(
        "codex",
        json!({
            "hook_event_name": "PostToolUse",
            "session_id": "sess_hook_first",
            "cwd": repo_s,
            "tool_use_id": "tu_mat_mod_4",
            "tool_name": "Read",
            "tool_input": {"file_path": env.repo.join("src/cache_store.rs").to_string_lossy()}
        }),
    );
    let mod_out = String::from_utf8_lossy(&hook_mat_mod.stdout);
    assert!(mod_out.contains("warm_slot delegates"), "got {mod_out}");
    assert!(mod_out.contains("CODE_MODIFIED_SINCE_SAVED"), "got {mod_out}");

    // P4: Conflict polarity change adds partner & alters dsig-v1: without epoch bump
    let c_rep = env.run(&[
        "--offline",
        "memory",
        "remember",
        "--repo",
        &repo_s,
        "--kind",
        "HIDDEN_INVARIANT",
        "--file",
        "src/cache_store.rs",
        "--statement",
        "Never use cache_store warm_slot delegates directly to retry_backoff",
    ]);
    assert!(c_rep.status.success());
    let hook_conflict_new = run_hook(
        "codex",
        json!({
            "hook_event_name": "PostToolUse",
            "session_id": "sess_hook_first",
            "cwd": repo_s,
            "tool_use_id": "tu_conflict_5",
            "tool_name": "Read",
            "tool_input": {"file_path": env.repo.join("src/cache_store.rs").to_string_lossy()}
        }),
    );
    let conf_out = String::from_utf8_lossy(&hook_conflict_new.stdout);
    assert!(conf_out.contains("UNRESOLVED_CONFLICT"), "got {conf_out}");
}

#[test]
fn memory_04b_fail_closed_session_conflict_legacy_receipts_and_receipt_correctness() {
    let env = V44Env::new("m04b_receipts");
    let [_id_pref, id_inv] = seed_two_shards(&env);
    let repo_s = env.repo.to_string_lossy().into_owned();
    let store_key = resolve_store_context(&fs::canonicalize(&env.repo).unwrap()).store_key;

    // 1. P7: Ambient CLAUDE_CODE_SESSION_ID MUST NOT cause suppression when hook payload lacks session_id or passes "default",
    // nor when payload vs ambient env conflicts!
    {
        let cdb = env
            .storage
            .open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
            .unwrap();
        cdb.conn()
            .execute(
                "INSERT OR REPLACE INTO anchor_meters (host_session_key, platform, session_id, compact_epoch, lifecycle_tracked, last_compact_ts, meter_json, updated_at)
                 VALUES ('claude|env_s1', 'claude', 'env_s1', 0, 1, 0.0, '{}', 1.0)",
                [],
            )
            .unwrap();
    }
    // Emit receipt for claude|env_s1 via Locate
    assert!(env
        .run(&[
            "--offline",
            "locate",
            "--repo",
            &repo_s,
            "--goal",
            "warm_slot retry_backoff",
            "--delivery-session",
            "env_s1",
            "--delivery-platform",
            "claude",
            "--no-jev",
            "--json",
        ])
        .status
        .success());

    // Hook with explicit `"default"` session_id + ambient CLAUDE_CODE_SESSION_ID=env_s1 MUST fail open & emit without suppressing
    {
        use std::io::Write;
        let mut ch = env
            .cmd(&["hook", "--platform", "claude"])
            .env_remove("CODEX_THREAD_ID")
            .env_remove("ANTIGRAVITY_CONVERSATION_ID")
            .env_remove("DEVIN_SESSION_ID")
            .env_remove("JEV_SESSION_ID")
            .env("CLAUDE_CODE_SESSION_ID", "env_s1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        ch.stdin
            .as_mut()
            .unwrap()
            .write_all(
                json!({
                    "hook_event_name": "PostToolUse",
                    "session_id": "default",
                    "cwd": repo_s,
                    "tool_use_id": "tu_default_sess",
                    "tool_name": "Read",
                    "tool_input": {"file_path": env.repo.join("src/cache_store.rs").to_string_lossy()}
                })
                .to_string()
                .as_bytes(),
            )
            .unwrap();
        let out = ch.wait_with_output().unwrap();
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stdout).contains("warm_slot delegates"));
    }

    // Hook with conflicting payload session_id vs ambient CLAUDE_CODE_SESSION_ID MUST NOT suppress
    {
        use std::io::Write;
        let mut ch = env
            .cmd(&["hook", "--platform", "claude"])
            .env_remove("CODEX_THREAD_ID")
            .env_remove("ANTIGRAVITY_CONVERSATION_ID")
            .env_remove("DEVIN_SESSION_ID")
            .env_remove("JEV_SESSION_ID")
            .env("CLAUDE_CODE_SESSION_ID", "env_s1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        ch.stdin
            .as_mut()
            .unwrap()
            .write_all(
                json!({
                    "hook_event_name": "PostToolUse",
                    "session_id": "other_payload_s2",
                    "cwd": repo_s,
                    "tool_use_id": "tu_conflict_sess",
                    "tool_name": "Read",
                    "tool_input": {"file_path": env.repo.join("src/cache_store.rs").to_string_lossy()}
                })
                .to_string()
                .as_bytes(),
            )
            .unwrap();
        let out = ch.wait_with_output().unwrap();
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stdout).contains("warm_slot delegates"));
    }

    // 2. P9: Broken-pipe hook writer NEVER commits memory_seen_deliveries receipts or consumes pending items
    {
        struct FailFlushWriter;
        impl std::io::Write for FailFlushWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "simulated broken pipe",
                ))
            }
        }
        let cdb = env
            .storage
            .open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
            .unwrap();
        cdb.conn()
            .execute(
                "INSERT OR REPLACE INTO anchor_meters (host_session_key, platform, session_id, compact_epoch, lifecycle_tracked, last_compact_ts, meter_json, updated_at)
                 VALUES ('codex|sess_broken_hook', 'codex', 'sess_broken_hook', 0, 1, 0.0, '{}', 1.0)",
                [],
            )
            .unwrap();
        drop(cdb);

        let resolver = priornoesis_graph::UnifiedSymbolResolver::new();
        let mut writer = FailFlushWriter;
        let outcome = priornoesis_hooks::dispatch_hook_to_writer_with_platform(
            &json!({
                "hook_event_name": "SessionStart",
                "session_id": "sess_broken_hook",
                "cwd": repo_s,
                "source": "startup"
            })
            .to_string(),
            &env.storage,
            &resolver,
            Some("codex"),
            &mut writer,
        );
        assert!(matches!(outcome, priornoesis_hooks::HookEmitOutcome::FlushFailed(_)));

        let bh_scope = DeliveryScope {
            platform: Platform::Codex,
            store_key: store_key.clone(),
            session_id: "sess_broken_hook".to_string(),
        }
        .scope_hash();
        let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let bh_cnt: i64 = cdb
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1",
                params![&bh_scope],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(bh_cnt, 0, "failed hook flush must record 0 delivery receipts");
    }

    // 3. P9: SuppressedStaleDecay shard (>60d) excluded from Locate delivery_refs & receipts
    {
        let sdb = env
            .storage
            .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
            .unwrap();
        let old_ts = priornoesis_core::now_unix_secs() - 60.0 * 86_400.0;
        sdb.conn()
            .execute(
                "UPDATE memory_shards SET created_at = ?2, updated_at = ?2 WHERE id = ?1",
                params![&id_inv, old_ts],
            )
            .unwrap();
    }
    let loc_sup = env.run(&[
        "--offline",
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "warm_slot retry_backoff",
        "--delivery-session",
        "sess_suppressed_check",
        "--delivery-platform",
        "codex",
        "--delivery-epoch",
        "0",
        "--no-jev",
        "--json",
    ]);
    assert!(loc_sup.status.success());
    let sup_rid = serde_json::from_slice::<Value>(&loc_sup.stdout).unwrap()["result_id"]
        .as_str()
        .unwrap()
        .to_string();
    let sup_scope = DeliveryScope {
        platform: Platform::Codex,
        store_key: store_key.clone(),
        session_id: "sess_suppressed_check".to_string(),
    }
    .scope_hash();
    {
        let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let inv_cnt: i64 = cdb
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1 AND shard_id = ?2",
                params![&sup_scope, &id_inv],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(inv_cnt, 0, "SuppressedStaleDecay advisory must produce 0 receipts");
    }

    // 4. P9 & P10: Graph-only expand (`--section impact`) & MEMORY-04A rejected expand write 0 receipts!
    assert!(env
        .run(&[
            "locate",
            "expand",
            &sup_rid,
            "--repo",
            &repo_s,
            "--section",
            "impact",
            "--delivery-session",
            "sess_graph_only_04b",
            "--delivery-platform",
            "codex",
            "--delivery-epoch",
            "0",
            "--json",
        ])
        .status
        .success());
    let g_scope = DeliveryScope {
        platform: Platform::Codex,
        store_key: store_key.clone(),
        session_id: "sess_graph_only_04b".to_string(),
    }
    .scope_hash();
    assert!(env
        .run(&["memory", "forget", "--repo", &repo_s, "--id", &id_inv])
        .status
        .success());
    let stale_mem = env.run(&[
        "locate",
        "expand",
        &sup_rid,
        "--repo",
        &repo_s,
        "--section",
        "memory",
        "--delivery-session",
        "sess_stale_04b",
        "--delivery-platform",
        "codex",
        "--delivery-epoch",
        "0",
        "--json",
    ]);
    assert_eq!(stale_mem.status.code(), Some(12));
    assert_eq!(
        serde_json::from_slice::<Value>(&stale_mem.stdout).unwrap()["error_code"],
        "MEMORY_ARTIFACT_STALE"
    );
    let st_scope = DeliveryScope {
        platform: Platform::Codex,
        store_key: store_key.clone(),
        session_id: "sess_stale_04b".to_string(),
    }
    .scope_hash();
    {
        let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        for sc in [&g_scope, &st_scope] {
            let cnt: i64 = cdb
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1",
                    params![sc],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(cnt, 0);
        }
    }

    // 5. Antigravity pending queue: PostToolUse queues in epoch 0 -> PreCompact -> PreInvocation commits at live epoch >= 1!
    let agy_env = V44Env::new("m04b_agy_q");
    let agy_repo_s = agy_env.repo.to_string_lossy().into_owned();
    let agy_sk = resolve_store_context(&fs::canonicalize(&agy_env.repo).unwrap()).store_key;
    let [_, agy_inv_id] = seed_two_shards(&agy_env);
    {
        let cdb = agy_env
            .storage
            .open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
            .unwrap();
        cdb.conn()
            .execute(
                "INSERT OR REPLACE INTO anchor_meters (host_session_key, platform, session_id, compact_epoch, lifecycle_tracked, last_compact_ts, meter_json, updated_at)
                 VALUES ('antigravity|agy_conv_1', 'antigravity', 'agy_conv_1', 0, 1, 0.0, '{}', 1.0)",
                [],
            )
            .unwrap();
    }
    let resolver = priornoesis_graph::UnifiedSymbolResolver::new();
    let prep_post = priornoesis_hooks::prepare_hook_response_with_platform(
        &json!({
            "hookEventName": "PostToolUse",
            "conversationId": "agy_conv_1",
            "workspacePaths": [agy_repo_s],
            "toolCall": {
                "name": "read_file",
                "args": {"path": agy_env.repo.join("src/cache_store.rs").to_string_lossy()}
            }
        })
        .to_string(),
        &agy_env.storage,
        &resolver,
        Some("antigravity"),
    );
    assert_eq!(prep_post.stdout_json, "{}");
    priornoesis_hooks::commit_emitted(&agy_env.storage, prep_post.commit_plan.as_ref().unwrap());

    // Compaction occurs while pending item waits
    let prep_cmp = priornoesis_hooks::prepare_hook_response_with_platform(
        &json!({
            "hookEventName": "PreCompact",
            "conversationId": "agy_conv_1",
            "workspacePaths": [agy_repo_s]
        })
        .to_string(),
        &agy_env.storage,
        &resolver,
        Some("antigravity"),
    );
    priornoesis_hooks::commit_emitted(&agy_env.storage, prep_cmp.commit_plan.as_ref().unwrap());

    // PreInvocation pops & emits -> committed receipt MUST carry live epoch=1
    let mut emitted_buf = Vec::new();
    let emit_res = priornoesis_hooks::dispatch_hook_to_writer_with_platform(
        &json!({
            "hookEventName": "PreInvocation",
            "conversationId": "agy_conv_1",
            "workspacePaths": [agy_repo_s]
        })
        .to_string(),
        &agy_env.storage,
        &resolver,
        Some("antigravity"),
        &mut emitted_buf,
    );
    assert_eq!(emit_res, priornoesis_hooks::HookEmitOutcome::EmittedAndCommitted);
    assert!(String::from_utf8_lossy(&emitted_buf).contains("warm_slot delegates"));
    let agy_scope = DeliveryScope {
        platform: Platform::Antigravity,
        store_key: agy_sk,
        session_id: "agy_conv_1".to_string(),
    }
    .scope_hash();
    {
        let cdb = agy_env
            .storage
            .open_cache_db(LockWaitBudget::DEFAULT_RECALL)
            .unwrap();
        let rec_ep: i64 = cdb
            .conn()
            .query_row(
                "SELECT compact_epoch FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1 AND shard_id = ?2",
                params![&agy_scope, &agy_inv_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(rec_ep, 1, "queued Antigravity recall must commit at live emission epoch=1");
    }

    // 6. P11: Docs, skills, and help text alignment
    let help_loc = env.run(&["locate", "--help"]);
    assert!(help_loc.status.success());
    assert!(String::from_utf8_lossy(&help_loc.stdout).contains("does not prove host uptake"));
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let loc_contract = fs::read_to_string(root.join("docs/contracts/locate.md")).unwrap();
    let mem_contract = fs::read_to_string(root.join("docs/contracts/memory.md")).unwrap();
    let loc_arch = fs::read_to_string(
        root.join("crates/priornoesis-cli/assets/skills/locate/references/locate-architecture.md"),
    )
    .unwrap();
    let mem_arch = fs::read_to_string(
        root.join("crates/priornoesis-cli/assets/skills/memory/references/memory-architecture.md"),
    )
    .unwrap();
    assert!(loc_contract.contains("MEMORY-04B"));
    assert!(loc_contract.contains("dsig-v1:"));
    assert!(mem_contract.contains("MEMORY-04B"));
    assert!(mem_contract.contains("dsig-v1:"));
    assert!(loc_arch.contains("MEMORY-04B"));
    assert!(mem_arch.contains("MEMORY-04B"));
}

#[test]
fn memory_04b_r1_queued_memory_temporal_eligibility_and_epoch_binding_controls() {
    use rusqlite::params;
    use std::io::Write;

    let env = V44Env::new("m04b_r1_temp");
    let repo_s = env.repo.to_string_lossy().into_owned();
    let sk = resolve_store_context(&fs::canonicalize(&env.repo).unwrap()).store_key;
    let resolver = priornoesis_graph::UnifiedSymbolResolver::new();
    let [id_pref, id_inv] = seed_two_shards(&env);

    // Helper: mark Antigravity lifecycle_tracked=1 at epoch 0 for given sessions
    let track_agy = |sid: &str| {
        let cdb = env
            .storage
            .open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
            .unwrap();
        cdb.conn()
            .execute(
                "INSERT OR REPLACE INTO anchor_meters (host_session_key, platform, session_id, compact_epoch, lifecycle_tracked, last_compact_ts, meter_json, updated_at)
                 VALUES (?1, 'antigravity', ?2, 0, 1, 0.0, '{}', 1.0)",
                params![format!("antigravity|{sid}"), sid],
            )
            .unwrap();
    };
    let enqueue_agy_file_and_nudge = |sid: &str| {
        let p_file = priornoesis_hooks::prepare_hook_response_with_platform(
            &json!({
                "hookEventName": "PostToolUse",
                "conversationId": sid,
                "workspacePaths": [repo_s],
                "toolCall": {
                    "name": "read_file",
                    "args": {"path": env.repo.join("src/cache_store.rs").to_string_lossy()}
                }
            })
            .to_string(),
            &env.storage,
            &resolver,
            Some("antigravity"),
        );
        assert_eq!(p_file.stdout_json, "{}");
        priornoesis_hooks::commit_emitted(&env.storage, p_file.commit_plan.as_ref().unwrap());

        let p_nudge = priornoesis_hooks::prepare_hook_response_with_platform(
            &json!({
                "hookEventName": "PostToolUse",
                "conversationId": sid,
                "workspacePaths": [repo_s],
                "toolCall": {
                    "name": "run_command",
                    "args": {"command": "echo hi"}
                },
                "tool_response": {"stdout": "x".repeat(45_000)}
            })
            .to_string(),
            &env.storage,
            &resolver,
            Some("antigravity"),
        );
        assert_eq!(p_nudge.stdout_json, "{}");
        priornoesis_hooks::commit_emitted(&env.storage, p_nudge.commit_plan.as_ref().unwrap());
    };
    let agy_pre_invocation = |sid: &str| -> (priornoesis_hooks::HookEmitOutcome, String) {
        let mut buf = Vec::new();
        let out = priornoesis_hooks::dispatch_hook_to_writer_with_platform(
            &json!({
                "hookEventName": "PreInvocation",
                "conversationId": sid,
                "workspacePaths": [repo_s]
            })
            .to_string(),
            &env.storage,
            &resolver,
            Some("antigravity"),
            &mut buf,
        );
        (out, String::from_utf8_lossy(&buf).into_owned())
    };
    let agy_scope = |sid: &str| {
        DeliveryScope {
            platform: Platform::Antigravity,
            store_key: sk.clone(),
            session_id: sid.to_string(),
        }
        .scope_hash()
    };

    // 1. Valid unchanged queued Memory still emits AND across PreCompact gets bound epoch=1 receipt
    track_agy("agy_valid_cmp");
    enqueue_agy_file_and_nudge("agy_valid_cmp");
    let prep_cmp = priornoesis_hooks::prepare_hook_response_with_platform(
        &json!({
            "hookEventName": "PreCompact",
            "conversationId": "agy_valid_cmp",
            "workspacePaths": [repo_s]
        })
        .to_string(),
        &env.storage,
        &resolver,
        Some("antigravity"),
    );
    priornoesis_hooks::commit_emitted(&env.storage, prep_cmp.commit_plan.as_ref().unwrap());
    let (res_ok, body_ok) = agy_pre_invocation("agy_valid_cmp");
    assert_eq!(res_ok, priornoesis_hooks::HookEmitOutcome::EmittedAndCommitted);
    assert!(body_ok.contains("warm_slot delegates"));
    {
        let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let ep: i64 = cdb
            .conn()
            .query_row(
                "SELECT compact_epoch FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1 AND shard_id = ?2",
                params![agy_scope("agy_valid_cmp"), &id_inv],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ep, 1);
    }

    // 2. Queued Memory + unrelated Anchor Firewall nudge: failed stdout flush preserves BOTH queue items and commits 0 receipts
    track_agy("agy_fail_flush");
    enqueue_agy_file_and_nudge("agy_fail_flush");
    {
        struct BadFlushWriter;
        impl Write for BadFlushWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "broken"))
            }
        }
        let mut bw = BadFlushWriter;
        let out = priornoesis_hooks::dispatch_hook_to_writer_with_platform(
            &json!({
                "hookEventName": "PreInvocation",
                "conversationId": "agy_fail_flush",
                "workspacePaths": [repo_s]
            })
            .to_string(),
            &env.storage,
            &resolver,
            Some("antigravity"),
            &mut bw,
        );
        assert!(matches!(out, priornoesis_hooks::HookEmitOutcome::FlushFailed(_)));
        let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let q_cnt: i64 = cdb
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM hook_pending_queue WHERE host_session_key = 'antigravity|agy_fail_flush'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(q_cnt, 2, "failed stdout flush must preserve both Anchor & Memory queued items");
        let rec_cnt: i64 = cdb
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1",
                params![agy_scope("agy_fail_flush")],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(rec_cnt, 0);
    }

    // 3. Identical Locate delivery occurring while Memory item waits suppresses the now-redundant queued automatic emission
    track_agy("agy_locate_suppress");
    enqueue_agy_file_and_nudge("agy_locate_suppress");
    let loc_sup = env.run(&[
        "--offline",
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "warm_slot",
        "--terms",
        "warm_slot",
        "--detail",
        "brief",
        "--delivery-session",
        "agy_locate_suppress",
        "--delivery-platform",
        "antigravity",
        "--no-jev",
        "--json",
    ]);
    assert!(loc_sup.status.success());
    let (res_dup, body_dup) = agy_pre_invocation("agy_locate_suppress");
    assert_eq!(res_dup, priornoesis_hooks::HookEmitOutcome::EmittedAndCommitted);
    assert!(!body_dup.contains("warm_slot delegates"), "redundant queued Memory must be suppressed after identical Locate");
    assert!(body_dup.contains("Anchor Firewall"), "unrelated Anchor nudge must still be preserved");

    // 4. Queue multiple sessions at epoch=0 BEFORE mutating/retiring id_inv, then check Forget, Archive, Supersede, Purge, Disk Edit, and Orphan-WAL!
    track_agy("agy_forget");
    enqueue_agy_file_and_nudge("agy_forget");
    track_agy("agy_archive");
    enqueue_agy_file_and_nudge("agy_archive");
    track_agy("agy_superseded");
    enqueue_agy_file_and_nudge("agy_superseded");
    track_agy("agy_purge");
    enqueue_agy_file_and_nudge("agy_purge");

    // 4a. Forget id_inv -> omitted, 0 receipts for id_inv, Anchor Firewall nudge preserved
    assert!(env.run(&["memory", "forget", "--repo", &repo_s, "--id", &id_inv]).status.success());
    let (_, b_forg) = agy_pre_invocation("agy_forget");
    assert!(!b_forg.contains("warm_slot delegates"));
    assert!(b_forg.contains("Anchor Firewall"));
    {
        let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let cnt: i64 = cdb
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1 AND shard_id = ?2",
                params![agy_scope("agy_forget"), &id_inv],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(cnt, 0);
    }

    // 4b. Archived & Superseded -> omitted, 0 receipts
    {
        let sdb = env.storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn().execute("UPDATE memory_shards SET status = 'archived' WHERE id = ?1", params![&id_inv]).unwrap();
    }
    let (_, b_arch) = agy_pre_invocation("agy_archive");
    assert!(!b_arch.contains("warm_slot delegates"));
    assert!(b_arch.contains("Anchor Firewall"));

    {
        let sdb = env.storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn().execute("UPDATE memory_shards SET status = 'superseded' WHERE id = ?1", params![&id_inv]).unwrap();
    }
    let (_, b_sup) = agy_pre_invocation("agy_superseded");
    assert!(!b_sup.contains("warm_slot delegates"));
    assert!(b_sup.contains("Anchor Firewall"));

    // 4c. Purge -> omitted, 0 receipts
    assert!(env.run(&["memory", "purge", "--repo", &repo_s, "--id", &id_inv]).status.success());
    let (_, b_purge) = agy_pre_invocation("agy_purge");
    assert!(!b_purge.contains("warm_slot delegates"));
    assert!(b_purge.contains("Anchor Firewall"));
    {
        let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let cnt: i64 = cdb
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1 AND shard_id = ?2",
                params![agy_scope("agy_purge"), &id_inv],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(cnt, 0);
    }

    // Explicit recall for id_pref remains available after all above lifecycle operations
    let rec_out = env.run(&["--offline", "memory", "recall", "--repo", &repo_s, "--include-preferences", "--json"]);
    assert!(rec_out.status.success());
    assert!(String::from_utf8_lossy(&rec_out.stdout).contains(&id_pref));

    // 5. Re-seed anchored invariant for disk-edit omission & orphan-WAL omission
    let inv2_out = env.run(&[
        "--offline",
        "memory",
        "remember",
        "--repo",
        &repo_s,
        "--kind",
        "HIDDEN_INVARIANT",
        "--file",
        "src/cache_store.rs",
        "--symbol",
        "warm_slot",
        "--statement",
        "R1 queued disk edit sensitivity must omit stale banner",
    ]);
    assert!(inv2_out.status.success());
    let inv2_id = serde_json::from_slice::<Value>(&inv2_out.stdout).unwrap()["shard"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    track_agy("agy_disk_edit");
    enqueue_agy_file_and_nudge("agy_disk_edit");
    track_agy("agy_wal_unavail");
    enqueue_agy_file_and_nudge("agy_wal_unavail");

    // 5a. Materially edit src/cache_store.rs while agy_disk_edit waits -> stale pre-rendered banner MUST be omitted & zero receipt!
    fs::write(
        env.repo.join("src/cache_store.rs"),
        "pub fn warm_slot() -> usize { 999 }\n",
    )
    .unwrap();
    let (_, b_edit) = agy_pre_invocation("agy_disk_edit");
    assert!(!b_edit.contains("R1 queued disk edit sensitivity"));
    assert!(b_edit.contains("Anchor Firewall"));
    {
        let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let cnt: i64 = cdb
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1 AND shard_id = ?2",
                params![agy_scope("agy_disk_edit"), &inv2_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(cnt, 0);
    }

    // 5b. Orphan -wal without -shm while agy_wal_unavail waits -> conservatively omit Memory, keep Anchor Firewall, zero -shm created
    let wal_p = env._tmp.path().join("data/state.sqlite-wal");
    let shm_p = env._tmp.path().join("data/state.sqlite-shm");
    fs::write(&wal_p, vec![0xBBu8; 4096]).unwrap();
    if shm_p.exists() {
        let _ = fs::remove_file(&shm_p);
    }
    let (_, b_wal) = agy_pre_invocation("agy_wal_unavail");
    assert!(!b_wal.contains("R1 queued disk edit sensitivity"));
    assert!(b_wal.contains("Anchor Firewall"));
    assert!(!shm_p.exists(), "queued revalidation must not create -shm on orphan WAL");
    let _ = fs::remove_file(&wal_p);

    // 6. Hook prepare-at-epoch-0 -> PreCompact -> commit_emitted MUST NOT create misleading epoch-1 receipt
    //    AND untracked Antigravity PostToolUse must remain fail-open (compact_epoch=None)!
    {
        let p_untracked = priornoesis_hooks::prepare_hook_response_with_platform(
            &json!({
                "hookEventName": "PostToolUse",
                "conversationId": "agy_untracked",
                "workspacePaths": [repo_s],
                "toolCall": {
                    "name": "read_file",
                    "args": {"path": env.repo.join("src/cache_store.rs").to_string_lossy()}
                }
            })
            .to_string(),
            &env.storage,
            &resolver,
            Some("antigravity"),
        );
        let plan_u = p_untracked.commit_plan.as_ref().unwrap();
        priornoesis_hooks::commit_emitted(&env.storage, plan_u);
        let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let cnt: i64 = cdb
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1",
                params![agy_scope("agy_untracked")],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(cnt, 0, "untracked Antigravity session must stay fail-open");
    }

    // Track Claude session `claude_race_hook` at epoch 0, prepare SessionStart at epoch 0, advance to 1 BEFORE commit_emitted
    {
        let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        cdb.conn()
            .execute(
                "INSERT OR REPLACE INTO anchor_meters (host_session_key, platform, session_id, compact_epoch, lifecycle_tracked, last_compact_ts, meter_json, updated_at)
                 VALUES ('claude|claude_race_hook', 'claude', 'claude_race_hook', 0, 1, 0.0, '{}', 1.0)",
                [],
            )
            .unwrap();
    }
    let prep_race = priornoesis_hooks::prepare_hook_response_with_platform(
        &json!({
            "hook_event_name": "SessionStart",
            "session_id": "claude_race_hook",
            "cwd": repo_s,
            "source": "startup"
        })
        .to_string(),
        &env.storage,
        &resolver,
        Some("claude"),
    );
    assert!(prep_race.stdout_json.contains("Preserve retry_backoff exponential cap"));
    {
        let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        cdb.conn()
            .execute(
                "UPDATE anchor_meters SET compact_epoch = 1 WHERE host_session_key = 'claude|claude_race_hook'",
                [],
            )
            .unwrap();
    }
    priornoesis_hooks::commit_emitted(&env.storage, prep_race.commit_plan.as_ref().unwrap());
    let claude_race_scope = DeliveryScope {
        platform: Platform::Claude,
        store_key: sk,
        session_id: "claude_race_hook".to_string(),
    }
    .scope_hash();
    {
        let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let cnt: i64 = cdb
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1",
                params![&claude_race_scope],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(cnt, 0, "hook prepared at epoch 0 must not record epoch-1 receipt when epoch advances before commit");
    }
    let live_ep1 = priornoesis_hooks::prepare_hook_response_with_platform(
        &json!({
            "hook_event_name": "SessionStart",
            "session_id": "claude_race_hook",
            "cwd": repo_s,
            "source": "compact"
        })
        .to_string(),
        &env.storage,
        &resolver,
        Some("claude"),
    );
    assert_ne!(live_ep1.stdout_json, "{}", "epoch-1 SessionStart must NOT be suppressed by aborted epoch-0 commit");
}

#[test]
fn memory_05b_cli_a1_a7_aba_restore_legacy_v1_and_c1_c7_distill_replay() {
    use rusqlite::{params, Connection};

    let env = V44Env::new("m05b_cli_aba_c");
    let repo_s = env.repo.to_string_lossy().into_owned();
    let foreign_repo = env._tmp.path().join("repo_foreign_05b");
    init_sibling_repo(&foreign_repo);
    let foreign_s = foreign_repo.to_string_lossy().into_owned();

    let canary_a = "CANARY_05B_GEN1_INV Never drop bounded guard in retry_policy";
    let r_a = env.run(&[
        "--offline", "memory", "remember", "--repo", &repo_s, "--kind", "HIDDEN_INVARIANT",
        "--file", "src/cache_store.rs", "--symbol", "warm_slot", "--statement", canary_a,
    ]);
    assert!(r_a.status.success(), "{}", String::from_utf8_lossy(&r_a.stderr));

    // Locate against Gen 1 (`revision = 1`) -> captures binding_version=2 & nsfp-v1:...
    let loc1 = env.run(&[
        "--offline", "locate", "--repo", &repo_s, "--goal", "warm_slot",
        "--terms", "warm_slot,retry_policy", "--no-jev", "--json",
    ]);
    assert!(loc1.status.success(), "{}", String::from_utf8_lossy(&loc1.stderr));
    let lv1: Value = serde_json::from_slice(&loc1.stdout).unwrap();
    let rid1 = lv1["result_id"].as_str().unwrap().to_string();
    // A1: Same unchanged snapshot expands cleanly across memory and full, carrying binding_version=2 & nsfp-v1:...
    assert!(env.run(&["locate", "expand", &rid1, "--repo", &repo_s, "--section", "memory", "--json"]).status.success());
    let exp_full_1 = env.run(&["locate", "expand", &rid1, "--repo", &repo_s, "--section", "full", "--json"]);
    assert!(exp_full_1.status.success(), "{}", String::from_utf8_lossy(&exp_full_1.stderr));
    let ev1: Value = serde_json::from_slice(&exp_full_1.stdout).unwrap();
    assert_eq!(ev1["data"]["memory_freshness"]["binding_version"], 2);
    assert_eq!(ev1["data"]["memory_freshness"]["observed_revision"]["state"], "present");
    assert_eq!(ev1["data"]["memory_freshness"]["observed_revision"]["revision"], 1);
    let fp1 = ev1["data"]["memory_freshness"]["state_fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(fp1.starts_with("nsfp-v1:") && fp1.len() == 72);

    // A6: Foreign repo mutation preserves target artifact freshness
    assert!(env.run(&[
        "--offline", "memory", "remember", "--repo", &foreign_s, "--kind", "OWNER_PREFERENCE",
        "--statement", "FOREIGN_CANARY_05B isolate store keys",
    ]).status.success());
    assert!(env.run(&["locate", "expand", &rid1, "--repo", &repo_s, "--section", "memory", "--json"]).status.success());

    // Snapshot Gen 1 state.sqlite via online_backup for A4 restore check
    let bak_gen1 = env._tmp.path().join("gen1_online_backup.sqlite");
    {
        let sdb = env.storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.online_backup(&bak_gen1).unwrap();
    }

    // A5: Mutating rid1 temporarily into a legacy binding_version=1 payload fails closed with MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE
    let (orig_payload_json, orig_payload_b3): (String, String) = {
        let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        let (raw_payload, orig_b3): (String, String) = cdb
            .conn()
            .query_row(
                "SELECT payload_json, payload_blake3 FROM locate_artifacts WHERE result_id = ?1",
                params![&rid1],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let mut legacy_v1: Value = serde_json::from_str(&raw_payload).unwrap();
        legacy_v1["memory_freshness"]["binding_version"] = json!(1);
        legacy_v1["memory_freshness"].as_object_mut().unwrap().remove("state_fingerprint");
        let legacy_s = serde_json::to_string(&legacy_v1).unwrap();
        let legacy_b3 = priornoesis_storage::compute_locate_payload_blake3(&legacy_s);
        cdb.conn()
            .execute(
                "UPDATE locate_artifacts SET payload_json = ?2, payload_blake3 = ?3 WHERE result_id = ?1",
                params![&rid1, &legacy_s, &legacy_b3],
            )
            .unwrap();
        (raw_payload, orig_b3)
    };
    let exp_v1 = env.run(&["locate", "expand", &rid1, "--repo", &repo_s, "--section", "memory", "--allow-stale", "--json"]);
    assert_eq!(exp_v1.status.code(), Some(12));
    assert_eq!(
        serde_json::from_slice::<Value>(&exp_v1.stdout).unwrap()["error_code"],
        "MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE"
    );
    assert!(!String::from_utf8_lossy(&exp_v1.stdout).contains(canary_a));
    {
        let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        cdb.conn()
            .execute(
                "UPDATE locate_artifacts SET payload_json = ?2, payload_blake3 = ?3 WHERE result_id = ?1",
                params![&rid1, &orig_payload_json, &orig_payload_b3],
            )
            .unwrap();
    }

    // A2: Ordinary revision 2 write in target repo rejects rid1 cleanly with MEMORY_ARTIFACT_STALE & zero leak
    assert!(env.run(&[
        "--offline", "memory", "remember", "--repo", &repo_s, "--kind", "COSTLY_DEAD_END",
        "--file", "src/cache_store.rs", "--symbol", "warm_slot",
        "--statement", "CANARY_05B_REV2_DE Do not retry indefinitely without jitter",
    ]).status.success());
    let exp_rev2_old = env.run(&["locate", "expand", &rid1, "--repo", &repo_s, "--section", "memory", "--allow-stale", "--json"]);
    assert_eq!(exp_rev2_old.status.code(), Some(12));
    assert_eq!(
        serde_json::from_slice::<Value>(&exp_rev2_old.stdout).unwrap()["error_code"],
        "MEMORY_ARTIFACT_STALE"
    );
    assert!(!String::from_utf8_lossy(&exp_rev2_old.stdout).contains(canary_a));

    let loc2 = env.run(&[
        "--offline", "locate", "--repo", &repo_s, "--goal", "warm_slot",
        "--terms", "warm_slot,retry_policy", "--no-jev", "--json",
    ]);
    assert!(loc2.status.success());
    let rid2 = serde_json::from_slice::<Value>(&loc2.stdout).unwrap()["result_id"]
        .as_str()
        .unwrap()
        .to_string();

    // A3: Replace state.sqlite with a fresh DB generated with the EXACT same repo at revision = 1
    // (different statement & ID) -> old `rid1` (also captured at revision = 1!) MUST reject as MEMORY_ARTIFACT_STALE!
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let _ = fs::remove_file(format!("{}{suffix}", env.data.join("state.sqlite").display()));
    }
    let canary_b = "CANARY_05B_GEN2_INV Totally incompatible DB generation 2 invariant";
    let r_b = env.run(&[
        "--offline", "memory", "remember", "--repo", &repo_s, "--kind", "HIDDEN_INVARIANT",
        "--file", "src/cache_store.rs", "--symbol", "warm_slot", "--statement", canary_b,
    ]);
    assert!(r_b.status.success());
    {
        let c = Connection::open(env.data.join("state.sqlite")).unwrap();
        let sk = priornoesis_core::git::resolve_store_context(&fs::canonicalize(&env.repo).unwrap()).store_key;
        let rev_g2: i64 = c
            .query_row("SELECT revision FROM memory_store_revisions WHERE store_key = ?1", params![&sk], |r| r.get(0))
            .unwrap();
        assert_eq!(rev_g2, 1, "Both Gen 1 and Gen 2 sit at integer revision == 1");
    }
    let exp_aba = env.run(&["locate", "expand", &rid1, "--repo", &repo_s, "--section", "memory", "--allow-stale", "--json"]);
    assert_eq!(exp_aba.status.code(), Some(12));
    assert_eq!(
        serde_json::from_slice::<Value>(&exp_aba.stdout).unwrap()["error_code"],
        "MEMORY_ARTIFACT_STALE"
    );
    assert!(!String::from_utf8_lossy(&exp_aba.stdout).contains(canary_a));

    // A7: While Memory artifact is stale/rejected, graph-only expand --section impact and explicit recall still work!
    assert!(env.run(&["locate", "expand", &rid1, "--repo", &repo_s, "--section", "impact", "--json"]).status.success());
    let rec_ok = env.run(&["--offline", "memory", "recall", "--repo", &repo_s, "--file", "src/cache_store.rs", "--json"]);
    assert!(rec_ok.status.success());
    assert!(String::from_utf8_lossy(&rec_ok.stdout).contains(canary_b));

    // A4: Restore Gen 1 online_backup -> later `rid2` (rev=2) rejects as MEMORY_ARTIFACT_STALE,
    // while `locate` against restored DB produces fresh expandable artifact!
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let _ = fs::remove_file(format!("{}{suffix}", env.data.join("state.sqlite").display()));
    }
    fs::copy(&bak_gen1, env.data.join("state.sqlite")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(env.data.join("state.sqlite"), fs::Permissions::from_mode(0o600)).unwrap();
    }
    let exp_rid2_after_restore = env.run(&["locate", "expand", &rid2, "--repo", &repo_s, "--section", "memory", "--json"]);
    assert_eq!(exp_rid2_after_restore.status.code(), Some(12));
    assert_eq!(
        serde_json::from_slice::<Value>(&exp_rid2_after_restore.stdout).unwrap()["error_code"],
        "MEMORY_ARTIFACT_STALE"
    );
    let loc_restored = env.run(&[
        "--offline", "locate", "--repo", &repo_s, "--goal", "warm_slot",
        "--terms", "warm_slot", "--no-jev", "--json",
    ]);
    assert!(loc_restored.status.success());
    let rid_restored = serde_json::from_slice::<Value>(&loc_restored.stdout).unwrap()["result_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(env.run(&["locate", "expand", &rid_restored, "--repo", &repo_s, "--section", "memory", "--json"]).status.success());

    // C7 CLI withheld boundary: `memory distill --no-jev` returns fail-closed exit 12 and writes zero shards
    let cap_file = env._tmp.path().join("distill_wrap_c7.json");
    fs::write(
        &cap_file,
        json!({
            "checkpoint_id": "chk_cli_01",
            "save_nonce": "nonce_cli_01",
            "capsule": {
                "dead_ends": ["src/cache_store.rs:warm_slot — Do not skip warm_slot check"]
            }
        })
        .to_string(),
    )
    .unwrap();
    let d_cli = env.run(&[
        "--offline", "memory", "distill", "--repo", &repo_s,
        "--input", &cap_file.to_string_lossy(), "--evidence", "manual_distill",
    ]);
    assert_eq!(d_cli.status.code(), Some(12), "stderr={}", String::from_utf8_lossy(&d_cli.stderr));
    let dv: Value = serde_json::from_slice(&d_cli.stderr).unwrap();
    assert_eq!(dv["error_code"], "DISTILL_WITHHELD_UNAVAILABLE");
    assert_eq!(dv["admitted"], false);

    // C6 CLI export -> forget -> import non-resurrection
    let exp_file = env._tmp.path().join("c6_export.jsonl");
    assert!(env.run(&["--offline", "memory", "export", "--repo", &repo_s, "--output", &exp_file.to_string_lossy()]).status.success());
    let orig_sh_id = priornoesis_memory::export_shards(&env.storage, &env.repo, true)
        .unwrap()
        .into_iter()
        .find(|s| s.statement == canary_a)
        .unwrap()
        .id;
    assert!(env.run(&["memory", "forget", "--repo", &repo_s, "--id", &orig_sh_id]).status.success());
    let imp_after_forget = env.run(&[
        "--offline", "memory", "import", "--repo", &repo_s, "--input", &exp_file.to_string_lossy(),
    ]);
    assert!(imp_after_forget.status.success());
    assert_eq!(
        priornoesis_memory::export_shards(&env.storage, &env.repo, true)
            .unwrap()
            .into_iter()
            .find(|s| s.id == orig_sh_id)
            .unwrap()
            .status,
        priornoesis_memory::ShardStatus::Forgotten
    );
}

#[test]
fn memory_05b_r1_cli_a5_a6_b2_b6_locate_expand_fingerprint_isolation_and_oversize_fail_closed() {
    use rusqlite::{params, Connection};

    let env = V44Env::new("m05b_r1_cli_b");
    let repo_s = env.repo.to_string_lossy().into_owned();
    let canary_ok = "CANARY_05B_R1_OK keep snapshot work isolated";
    assert!(env.run(&[
        "--offline", "memory", "remember", "--repo", &repo_s, "--kind", "HIDDEN_INVARIANT",
        "--file", "src/cache_store.rs", "--symbol", "warm_slot", "--statement", canary_ok,
    ]).status.success());

    // A5 / B6: Locate computes consistent binding_version=2 + nsfp-v1:...; expand succeeds
    let loc_ok = env.run(&[
        "--offline", "locate", "--repo", &repo_s, "--goal", "warm_slot", "--terms", "warm_slot", "--no-jev", "--json",
    ]);
    assert!(loc_ok.status.success());
    let rid_ok = serde_json::from_slice::<Value>(&loc_ok.stdout).unwrap()["result_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(env.run(&["locate", "expand", &rid_ok, "--repo", &repo_s, "--section", "memory", "--json"]).status.success());

    // B2: Insert an unrelated shard carrying an oversized (> 65536B) evidence_meta_json field directly in state.sqlite.
    // `locate expand --section memory|full` fails closed as MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE (exit 12, zero Memory leak)
    // while graph-only `--section impact` remains functional!
    {
        let c = Connection::open(env.data.join("state.sqlite")).unwrap();
        let sk = priornoesis_core::git::resolve_store_context(&fs::canonicalize(&env.repo).unwrap()).store_key;
        let oversized_meta = format!("{{\"pad\":\"{}\"}}", "w".repeat(70_000));
        c.execute(
            "INSERT INTO memory_shards (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json, corroboration_count, version, created_at, updated_at)
             VALUES ('sh_oversize_cli', ?1, 'HIDDEN_INVARIANT', 'oversized unrelated', 'repository', 'TENTATIVE', 'active', 'manual', ?2, 1, 1, 100.0, 100.0)",
            params![&sk, &oversized_meta],
        ).unwrap();
    }
    for sec in ["memory", "full"] {
        let exp_fail = env.run(&["locate", "expand", &rid_ok, "--repo", &repo_s, "--section", sec, "--allow-stale", "--json"]);
        assert_eq!(exp_fail.status.code(), Some(12), "section={sec}");
        let ej: Value = serde_json::from_slice(&exp_fail.stdout).unwrap();
        assert_eq!(ej["error_code"], "MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE");
        assert!(!String::from_utf8_lossy(&exp_fail.stdout).contains(canary_ok));
    }
    assert!(env.run(&["locate", "expand", &rid_ok, "--repo", &repo_s, "--section", "impact", "--json"]).status.success());

    // A6: Replacing state.sqlite with fresh DB at revision=1 rejects old `rid_ok` as MEMORY_ARTIFACT_STALE
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let _ = fs::remove_file(format!("{}{suffix}", env.data.join("state.sqlite").display()));
    }
    assert!(env.run(&[
        "--offline", "memory", "remember", "--repo", &repo_s, "--kind", "HIDDEN_INVARIANT",
        "--file", "src/cache_store.rs", "--symbol", "warm_slot", "--statement", "CANARY_05B_R1_REPL replaced db rev 1",
    ]).status.success());
    let exp_repl = env.run(&["locate", "expand", &rid_ok, "--repo", &repo_s, "--section", "memory", "--json"]);
    assert_eq!(exp_repl.status.code(), Some(12));
    assert_eq!(
        serde_json::from_slice::<Value>(&exp_repl.stdout).unwrap()["error_code"],
        "MEMORY_ARTIFACT_STALE"
    );
}


