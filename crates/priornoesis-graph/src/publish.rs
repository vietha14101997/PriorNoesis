use crate::csr::{
    compile_graph_ir_to_csr_with_communities, serialize_framed_snapshot_to_seekable_writer, CsrBuildError,
    CsrGraphSnapshot, CsrHeaderMetadata, OwnedCsrView, SnapshotValidationError, CURRENT_ABI_FLAGS,
    CURRENT_BUILDER_SEMANTICS_VER, JEVIDX_FORMAT_VERSION, MAX_SNAPSHOT_BYTES,
};
use crate::ir::IrInvariantError;
use crate::ir_cache::{
    CacheLoadOutcome, CachePolicy, CacheWriteStatus, IrCache, IrCacheCompatKey, PublishCacheStats,
};
use crate::leiden::{
    decide_or_recompute_communities, CommunityCacheState, CommunityPolicy, LeidenConfig, LeidenError,
};
use crate::mmap_view::GraphOpenError;
use crate::scanner::{
    scan_workspace_worktree_digest_only, scan_workspace_worktree_with_options, ScanHooks,
    ScanOptions, SnapshotScanError, WorkspaceSourceSnapshot, WorktreeSnapshotDigest,
};
use crate::workspace_ir::WorkspaceGraphBuilder;
use priornoesis_core::git::derive_worktree_id;
use priornoesis_core::now_unix_secs;
use priornoesis_storage::graph_store::AnchoredWorktreeLayout;
use priornoesis_storage::{
    cleanup_stale_tmp_under_lock, commit_manifest_tmp, confirm_dir_sync, create_private_tmp_file,
    finalize_readonly_file, gc_old_generations, max_on_disk_generation_including_tmp,
    open_nofollow_regular_readonly, prepare_manifest_tmp, sync_dir, DurabilityStatus, GcReport,
    GraphManifest, GraphWorktreeLayout, IrCacheLimits, StorageError, WorktreeCacheBuildGuard,
    WorktreeCacheBuildLock,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use thiserror::Error;

pub const DEFAULT_KEEP_RECENT_GENERATIONS: usize = 2;
pub const DEFAULT_MAX_CONSISTENCY_RETRIES: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishOptions {
    pub keep_recent_generations: usize,
    pub max_consistency_retries: usize,
}

impl Default for PublishOptions {
    fn default() -> Self {
        Self {
            keep_recent_generations: DEFAULT_KEEP_RECENT_GENERATIONS,
            max_consistency_retries: DEFAULT_MAX_CONSISTENCY_RETRIES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublishOutcome {
    Published {
        generation_id: u64,
        manifest: GraphManifest,
    },
    ReusedExisting {
        generation_id: u64,
        manifest: GraphManifest,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishResult {
    pub outcome: PublishOutcome,
    pub durability: DurabilityStatus,
    pub gc_report: GcReport,
    pub cache_stats: PublishCacheStats,
}

#[derive(Debug, Error)]
pub enum PublishError {
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("worktree scan failed: {0}")]
    Scan(#[from] SnapshotScanError),
    #[error("Graph IR invariant failed: {0}")]
    IrInvariant(#[from] IrInvariantError),
    #[error("Leiden community detection failed: {0}")]
    Leiden(#[from] LeidenError),
    #[error("CSR build failed: {0}")]
    CsrBuild(#[from] CsrBuildError),
    #[error("resource budget rejection: {0}")]
    ResourceBudget(#[from] crate::resource::ResourceBudgetError),
    #[error("CSR self-validation failed: {0}")]
    SelfValidation(#[from] SnapshotValidationError),
    #[error("worktree mutated during build across {attempts} attempts; prior generation preserved")]
    WorktreeMutatedDuringBuild { attempts: usize },
    #[error("injected pre-commit fault at '{stage}'")]
    InjectedPreCommitFault { stage: &'static str },
    #[error("generation ID overflow (reached u64::MAX)")]
    GenerationIdOverflow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishStageHook {
    AfterTmpWriteBeforeRename,
    AfterJevRenameBeforeManifest,
    AfterManifestCommitBeforeDirSync,
    BeforePostBuildDigestCheck,
    BeforeIrCacheWrite,
    BeforePostLockGc,
}

pub type PostLockGcHook<'a> = &'a mut dyn FnMut(&GraphWorktreeLayout, u64, usize) -> GcReport;
pub type StageHook<'a> = &'a mut dyn FnMut(PublishStageHook) -> Result<(), &'static str>;
pub type FinalizeTmpHook<'a> = &'a mut dyn FnMut(&std::fs::File) -> Result<(), StorageError>;

#[derive(Default)]
pub struct PublishHooks<'a> {
    pub on_stage: Option<StageHook<'a>>,
    pub on_post_commit_dir_sync_override: Option<DurabilityStatus>,
    pub on_post_lock_gc_override: Option<PostLockGcHook<'a>>,
    /// Narrow fault-injection seam for pre-commit read-only finalize/fsync failure controls.
    /// Production behavior is unchanged when the hook is absent.
    pub on_finalize_tmp_override: Option<FinalizeTmpHook<'a>>,
}

pub struct GraphPublisher;

enum PublicationSources {
    Legacy(WorkspaceSourceSnapshot),
    #[cfg(any(feature = "lang-java", feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
    Inventory(crate::scanner::WorktreeInventory),
}

impl PublicationSources {
    fn capture(
        root: &Path,
        scan_opts: ScanOptions,
        cache_policy: CachePolicy,
    ) -> Result<Self, SnapshotScanError> {
        #[cfg(any(feature = "lang-java", feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
        if cache_policy == CachePolicy::Bypass {
            return crate::scanner::scan_workspace_inventory_with_options(
                root, &ScanHooks::default(), scan_opts,
            ).map(Self::Inventory);
        }
        let _ = cache_policy;
        scan_workspace_worktree_with_options(root, &ScanHooks::default(), scan_opts).map(Self::Legacy)
    }

    fn digest(&self) -> &WorktreeSnapshotDigest {
        match self {
            Self::Legacy(snapshot) => &snapshot.digest,
            #[cfg(any(feature = "lang-java", feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
            Self::Inventory(inventory) => &inventory.digest,
        }
    }
}

enum PublicationSnapshot {
    Legacy(CsrGraphSnapshot),
    #[cfg(any(feature = "lang-java", feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
    Compact(crate::csr::compact_csr::CompactCsrCompilation),
}

impl PublicationSnapshot {
    fn snapshot(&self) -> &CsrGraphSnapshot {
        match self {
            Self::Legacy(snapshot) => snapshot,
            #[cfg(any(feature = "lang-java", feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
            Self::Compact(compilation) => compilation.snapshot(),
        }
    }
}

struct LegacyCacheSource {
    builder: WorkspaceGraphBuilder,
    communities: CommunityCacheState,
}

#[allow(clippy::too_many_arguments)]
fn compile_legacy_publication(
    pre_snap: WorkspaceSourceSnapshot,
    layout: &GraphWorktreeLayout,
    guard: &WorktreeCacheBuildGuard<'_>,
    compat_key: &IrCacheCompatKey,
    cache_policy: CachePolicy,
    cache_limits: IrCacheLimits,
    scan_opts: ScanOptions,
    community_policy: CommunityPolicy,
    attempts: usize,
    meta: CsrHeaderMetadata,
    cache_stats: &mut PublishCacheStats,
) -> Result<(CsrGraphSnapshot, LegacyCacheSource), PublishError> {
    let enabled_c_rejected_headers: BTreeSet<String> = if cfg!(feature = "lang-c")
        && (scan_opts.enabled_langs_mask & crate::scanner::LANG_MASK_C) != 0
    {
        pre_snap.c_rejected_header_paths.clone()
    } else {
        BTreeSet::new()
    };
    let enabled_cpp_rejected_headers: BTreeSet<String> = if cfg!(feature = "lang-cpp")
        && (scan_opts.enabled_langs_mask & crate::scanner::LANG_MASK_CPP) != 0
    {
        pre_snap.cpp_rejected_header_paths.clone()
    } else {
        BTreeSet::new()
    };
    let enabled_kotlin_inventory: crate::scanner::KotlinPhysicalInventory =
        if cfg!(feature = "lang-kotlin")
            && (scan_opts.enabled_langs_mask & crate::scanner::LANG_MASK_KOTLIN) != 0
        {
            pre_snap.kotlin_inventory.clone()
        } else {
            crate::scanner::KotlinPhysicalInventory::default()
        };
    let enabled_swift_inventory: crate::scanner::SwiftPhysicalInventory =
        if cfg!(feature = "lang-swift")
            && (scan_opts.enabled_langs_mask & crate::scanner::LANG_MASK_SWIFT) != 0
        {
            pre_snap.swift_inventory.clone()
        } else {
            crate::scanner::SwiftPhysicalInventory::default()
        };

    let mut effective_cached_comm = None;
    let builder = if attempts == 1 {
        let (hydrated_opt, cached_comm_opt, load_outcome, reset_cnt) =
            IrCache::load_and_hydrate(
                layout,
                guard,
                compat_key,
                cache_limits,
                cache_policy,
            )?;
        cache_stats.load_outcome = load_outcome;
        cache_stats.reset_count = reset_cnt;

        if let Some(mut hydrated) = hydrated_opt {
            let cached_digests = hydrated.cached_file_digests();
            let enabled_sources =
                filter_enabled_sources(&pre_snap.sources, scan_opts.enabled_langs_mask);
            let enabled_source_keys: BTreeSet<&str> =
                enabled_sources.iter().map(|(rel, _)| *rel).collect();
            let mut upd_src = BTreeMap::new();
            let mut rem_src = BTreeSet::new();
            let mut hits = 0u64;
            let mut misses = 0u64;

            for &(rel, bytes) in &enabled_sources {
                let cur_b3 = hex::encode(blake3::hash(bytes).as_bytes());
                if cached_digests.get(rel) == Some(&cur_b3) {
                    hits += 1;
                } else {
                    misses += 1;
                    upd_src.insert(rel.to_string(), bytes.to_vec());
                }
            }
            for cached_rel in cached_digests.keys() {
                if !enabled_source_keys.contains(cached_rel.as_str()) {
                    rem_src.insert(cached_rel.clone());
                }
            }

            let cached_man = hydrated.cached_manifests().clone();
            let mut upd_man = BTreeMap::new();
            let mut rem_man = BTreeSet::new();
            for (mp, mbytes) in &pre_snap.manifests {
                if cached_man.get(mp) != Some(mbytes) {
                    upd_man.insert(mp.clone(), mbytes.clone());
                }
            }
            for cached_mp in cached_man.keys() {
                if !pre_snap.manifests.contains_key(cached_mp) {
                    rem_man.insert(cached_mp.clone());
                }
            }

            match hydrated.apply_changes_with_all_inventories(
                &upd_src,
                &rem_src,
                &upd_man,
                &rem_man,
                Some(&enabled_c_rejected_headers),
                Some(&enabled_cpp_rejected_headers),
                Some(&enabled_kotlin_inventory),
                Some(&enabled_swift_inventory),
            ) {
                Ok(rep) => {
                    cache_stats.cache_hits = hits;
                    cache_stats.cache_misses = misses;
                    cache_stats.files_reparsed = rep.parsed_file_count;
                    cache_stats.files_reresolved = rep.resolved_file_count;
                    effective_cached_comm = cached_comm_opt;
                    hydrated
                }
                Err(_) => {
                    let b = WorkspaceGraphBuilder::build_full_from_map_with_manifests_and_all_inventories(
                        &pre_snap.sources,
                        &pre_snap.manifests,
                        &enabled_c_rejected_headers,
                        &enabled_cpp_rejected_headers,
                        &enabled_kotlin_inventory,
                        &enabled_swift_inventory,
                    )?;
                    let n = b.graph().files.len() as u64;
                    cache_stats.load_outcome = CacheLoadOutcome::CorruptReset;
                    cache_stats.cache_hits = 0;
                    cache_stats.cache_misses = n;
                    cache_stats.files_reparsed = n;
                    cache_stats.files_reresolved = n;
                    b
                }
            }
        } else {
            let b = WorkspaceGraphBuilder::build_full_from_map_with_manifests_and_all_inventories(
                &pre_snap.sources,
                &pre_snap.manifests,
                &enabled_c_rejected_headers,
                &enabled_cpp_rejected_headers,
                &enabled_kotlin_inventory,
                &enabled_swift_inventory,
            )?;
            let n = b.graph().files.len() as u64;
            cache_stats.cache_hits = 0;
            cache_stats.cache_misses = n;
            cache_stats.files_reparsed = n;
            cache_stats.files_reresolved = n;
            b
        }
    } else {
        let b = WorkspaceGraphBuilder::build_full_from_map_with_manifests_and_all_inventories(
            &pre_snap.sources,
            &pre_snap.manifests,
            &enabled_c_rejected_headers,
            &enabled_cpp_rejected_headers,
            &enabled_kotlin_inventory,
            &enabled_swift_inventory,
        )?;
        let n = b.graph().files.len() as u64;
        cache_stats.load_outcome = CacheLoadOutcome::Bypassed;
        cache_stats.cache_hits = 0;
        cache_stats.cache_misses = n;
        cache_stats.files_reparsed = n;
        cache_stats.files_reresolved = n;
        b
    };

    // The legacy builder retains any state needed for the cache.
    drop(pre_snap);

    let ir = builder.graph();
    let comm_decision = decide_or_recompute_communities(
        ir,
        effective_cached_comm.as_ref(),
        community_policy,
        &LeidenConfig::default(),
    )?;
    cache_stats.community_count = comm_decision.assignment.community_count;
    cache_stats.community_recomputed = comm_decision.recomputed;
    cache_stats.community_edge_delta = comm_decision.edge_delta;
    cache_stats.community_baseline_edges = comm_decision.baseline_edges;

    let snapshot = compile_graph_ir_to_csr_with_communities(
        ir,
        CsrHeaderMetadata { built_at_unix: now_unix_secs() as u64, ..meta },
        Some(&comm_decision.assignment),
    )?;
    let cache_source = LegacyCacheSource {
        builder,
        communities: comm_decision.cache_state,
    };
    Ok((snapshot, cache_source))
}

#[cfg(feature = "compact-test-support")]
type PublicationObservation = (&'static str, crate::resource::ResourceLedgerSnapshot);

#[cfg(feature = "compact-test-support")]
thread_local! {
    static PUBLICATION_OBSERVATIONS: std::cell::RefCell<Option<Vec<PublicationObservation>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(feature = "compact-test-support")]
#[doc(hidden)]
pub fn observe_compact_publication_for_test<T>(
    run: impl FnOnce() -> T,
) -> (T, Vec<PublicationObservation>) {
    struct ClearObservation;

    impl Drop for ClearObservation {
        fn drop(&mut self) {
            PUBLICATION_OBSERVATIONS.with_borrow_mut(|trace| { trace.take(); });
        }
    }

    PUBLICATION_OBSERVATIONS.with_borrow_mut(|trace| {
        assert!(trace.is_none(), "publication observation is already active");
        *trace = Some(Vec::new());
    });
    let _clear = ClearObservation;
    let result = run();
    let trace = PUBLICATION_OBSERVATIONS.with_borrow_mut(|trace| trace.take().unwrap());
    (result, trace)
}

#[cfg(any(feature = "lang-java", feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
fn sample_compact_publication(
    governor: &mut crate::resource::ResourceGovernor,
    phase: &'static str,
) -> Result<(), crate::resource::ResourceBudgetError> {
    #[cfg(target_os = "macos")]
    governor.sample_process_memory(phase)?;
    #[cfg(feature = "compact-test-support")]
    PUBLICATION_OBSERVATIONS.with_borrow_mut(|trace| {
        if let Some(trace) = trace {
            trace.push((phase, governor.ledger_snapshot()));
        }
    });
    #[cfg(not(any(target_os = "macos", feature = "compact-test-support")))]
    let _ = (governor, phase);
    Ok(())
}

#[cfg(any(feature = "lang-java", feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
fn compile_bounded_publication(
    root: &Path,
    inventory: crate::scanner::WorktreeInventory,
    scan_opts: ScanOptions,
    meta: CsrHeaderMetadata,
    cache_stats: &mut PublishCacheStats,
) -> Result<PublicationSnapshot, PublishError> {
    use crate::csr::compact_csr::{compile_compact_store_for_publication, CompactCsrFailure};
    use crate::leiden::{
        detect_communities_compact_with_projection, project_compact_graph, CompactLeidenError,
    };
    use crate::resource::{ResourceBudgetConfig, ResourceGovernor};

    let leiden_error = |error| match error {
        CompactLeidenError::Leiden(error) => PublishError::Leiden(error),
        CompactLeidenError::Resource(error) => PublishError::ResourceBudget(error),
        other => PublishError::Leiden(LeidenError::InvalidInput(other.to_string())),
    };
    let mut governor = ResourceGovernor::new(ResourceBudgetConfig::default());
    sample_compact_publication(&mut governor, "compact-publication-start")?;
    let store = WorkspaceGraphBuilder::build_compact_for_publish(
        root, &inventory, scan_opts.enabled_langs_mask, &mut governor,
    )?;
    drop(inventory);
    sample_compact_publication(&mut governor, "compact-publication-built")?;

    let projection = project_compact_graph(&store, &mut governor).map_err(leiden_error)?;
    // A bypassed cache has no previous community baseline.
    let assignment = detect_communities_compact_with_projection(
        &store, &mut governor, &LeidenConfig::default(), &projection,
    ).map_err(leiden_error)?;
    let baseline_edges = projection.semantic_edges.len() as u64;
    let handoff = projection.into_handoff(&store);
    sample_compact_publication(&mut governor, "compact-publication-communities")?;
    let compilation = compile_compact_store_for_publication(
        &store,
        CsrHeaderMetadata { built_at_unix: now_unix_secs() as u64, ..meta },
        &assignment,
        &handoff,
        &mut governor,
    ).map_err(|error| match error {
        CompactCsrFailure::Build(error) => PublishError::CsrBuild(error),
        CompactCsrFailure::Resource(error) => PublishError::ResourceBudget(error),
    })?;
    cache_stats.load_outcome = CacheLoadOutcome::Bypassed;
    cache_stats.cache_misses = store.files.len() as u64;
    cache_stats.files_reparsed = store.files.len() as u64;
    cache_stats.files_reresolved = store.files.len() as u64;
    cache_stats.community_count = assignment.community_count();
    cache_stats.community_recomputed = true;
    cache_stats.community_baseline_edges = baseline_edges;
    cache_stats.community_edge_delta = baseline_edges;
    drop(assignment);
    drop(handoff);
    drop(store);
    sample_compact_publication(&mut governor, "compact-publication-csr")?;
    Ok(PublicationSnapshot::Compact(compilation))
}

impl GraphPublisher {
    pub fn layout_for_worktree(
        worktree_root: &Path,
        graphs_dir: &Path,
    ) -> Result<GraphWorktreeLayout, PublishError> {
        let wt_id = derive_worktree_id(worktree_root)?;
        Ok(GraphWorktreeLayout::new(graphs_dir, wt_id)?)
    }

    pub fn publish_worktree(
        worktree_root: &Path,
        graphs_dir: &Path,
        opts: &PublishOptions,
    ) -> Result<PublishResult, PublishError> {
        Self::publish_worktree_with_hooks(worktree_root, graphs_dir, opts, &mut PublishHooks::default())
    }

    pub fn publish_worktree_with_hooks(
        worktree_root: &Path,
        graphs_dir: &Path,
        opts: &PublishOptions,
        hooks: &mut PublishHooks<'_>,
    ) -> Result<PublishResult, PublishError> {
        Self::publish_worktree_with_scan_options(
            worktree_root,
            graphs_dir,
            opts,
            hooks,
            ScanOptions::default(),
        )
    }

    pub fn publish_worktree_with_scan_options(
        worktree_root: &Path,
        graphs_dir: &Path,
        opts: &PublishOptions,
        hooks: &mut PublishHooks<'_>,
        scan_opts: ScanOptions,
    ) -> Result<PublishResult, PublishError> {
        Self::publish_worktree_with_cache_options(
            worktree_root,
            graphs_dir,
            opts,
            hooks,
            scan_opts,
            CachePolicy::Enabled,
            IrCacheLimits::default(),
        )
    }

    pub fn publish_worktree_with_cache_policy(
        worktree_root: &Path,
        graphs_dir: &Path,
        opts: &PublishOptions,
        cache_policy: CachePolicy,
    ) -> Result<PublishResult, PublishError> {
        Self::publish_worktree_with_cache_options(
            worktree_root,
            graphs_dir,
            opts,
            &mut PublishHooks::default(),
            ScanOptions::default(),
            cache_policy,
            IrCacheLimits::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn publish_worktree_with_cache_options(
        worktree_root: &Path,
        graphs_dir: &Path,
        opts: &PublishOptions,
        hooks: &mut PublishHooks<'_>,
        scan_opts: ScanOptions,
        cache_policy: CachePolicy,
        cache_limits: IrCacheLimits,
    ) -> Result<PublishResult, PublishError> {
        Self::publish_worktree_with_full_options(
            worktree_root,
            graphs_dir,
            opts,
            hooks,
            scan_opts,
            cache_policy,
            cache_limits,
            CommunityPolicy::default(),
        )
    }

    pub fn publish_worktree_with_community_policy(
        worktree_root: &Path,
        graphs_dir: &Path,
        opts: &PublishOptions,
        community_policy: CommunityPolicy,
    ) -> Result<PublishResult, PublishError> {
        Self::publish_worktree_with_full_options(
            worktree_root,
            graphs_dir,
            opts,
            &mut PublishHooks::default(),
            ScanOptions::default(),
            CachePolicy::Enabled,
            IrCacheLimits::default(),
            community_policy,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn publish_worktree_with_full_options(
        worktree_root: &Path,
        graphs_dir: &Path,
        opts: &PublishOptions,
        hooks: &mut PublishHooks<'_>,
        scan_opts: ScanOptions,
        cache_policy: CachePolicy,
        cache_limits: IrCacheLimits,
        community_policy: CommunityPolicy,
    ) -> Result<PublishResult, PublishError> {
        let layout = Self::layout_for_worktree(worktree_root, graphs_dir)?;
        let anchored: AnchoredWorktreeLayout = layout.ensure_dirs_anchored()?;
        let compat_key = IrCacheCompatKey::current_for_worktree(
            layout.worktree_id.clone(),
            scan_opts.enabled_langs_mask,
            scan_opts.resolution_profile_id,
        );

        // Step 1: Acquire per-worktree Single-Builder `build.lock` (bound to anchored worktree dev/ino)
        let mut lock_handle = WorktreeCacheBuildLock::open_anchored(&anchored)?;
        let (outcome, durability, published_gen_for_gc, cache_stats) = {
            let _guard = lock_handle.acquire()?;

            // Step 2: Re-read manifest.json (corrupt JSON/schema triggers rebuild; UnsafePath/Io fails closed)
            let existing_manifest = match anchored.read_manifest() {
                Ok(opt) => opt,
                Err(StorageError::Json(_)) | Err(StorageError::InvalidInput(_)) => None,
                Err(e) => return Err(PublishError::Storage(e)),
            };

            let mut attempts = 0usize;
            let max_attempts = opts.max_consistency_retries.max(1);
            let final_tuple = loop {
                attempts += 1;

                // Step 3: Safe no-follow worktree scan + Pre-Snapshot Digest
                let sources = match PublicationSources::capture(worktree_root, scan_opts, cache_policy) {
                    Ok(s) => s,
                    Err(SnapshotScanError::ConcurrentMutation { .. })
                        if attempts < max_attempts =>
                    {
                        continue;
                    }
                    Err(SnapshotScanError::ConcurrentMutation { .. }) => {
                        return Err(PublishError::WorktreeMutatedDuringBuild { attempts });
                    }
                    Err(e) => return Err(PublishError::Scan(e)),
                };

                // Fast-exit ONLY if manifest valid + ABI/semantics match + digest match + live 6-stage validation OK (P0-PUB-2A4-01)
                if attempts == 1 && community_policy != CommunityPolicy::ForceRecompute {
                    if let Some(ref em) = existing_manifest {
                        if manifest_matches_for_reuse(em, sources.digest())
                            && OwnedCsrView::open_for_manifest_anchored(&anchored, em).is_ok()
                        {
                            return Ok(PublishResult {
                                outcome: PublishOutcome::ReusedExisting {
                                    generation_id: em.generation_id,
                                    manifest: em.clone(),
                                },
                                durability: DurabilityStatus::UnconfirmedReuse {
                                    reason: "reused existing manifest without new dir_sync"
                                        .to_string(),
                                },
                                gc_report: GcReport::default(),
                                cache_stats: PublishCacheStats {
                                    load_outcome: CacheLoadOutcome::Bypassed,
                                    write_status: CacheWriteStatus::Bypassed,
                                    ..Default::default()
                                },
                            });
                        }
                    }
                }

                // Step 4: Allocate monotonic generation ID (including pre-cleanup .tmp max), clean stale .tmp under lock
                let max_on_disk = max_on_disk_generation_including_tmp(&layout)?;
                let valid_manifest_gen = existing_manifest.as_ref().map_or(0, |m| m.generation_id);
                let next_gen = valid_manifest_gen
                    .max(max_on_disk)
                    .checked_add(1)
                    .ok_or(PublishError::GenerationIdOverflow)?;
                let _ = cleanup_stale_tmp_under_lock(&layout)?;

                let pre_digest = sources.digest().clone();
                let meta = CsrHeaderMetadata {
                    generation_id: next_gen,
                    git_oid_len: pre_digest.git_oid_len,
                    git_head_oid: pre_digest.git_head_oid,
                    dirty_sig: pre_digest.dirty_sig,
                    built_at_unix: 0,
                };
                let mut cache_stats = PublishCacheStats::default();
                let (snapshot, cache_source) = match sources {
                    #[cfg(any(feature = "lang-java", feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
                    PublicationSources::Inventory(inventory) => {
                        let snapshot = match compile_bounded_publication(
                            worktree_root, inventory, scan_opts, meta, &mut cache_stats,
                        ) {
                            Err(PublishError::Scan(SnapshotScanError::ConcurrentMutation { .. }))
                                if attempts < max_attempts => continue,
                            Err(PublishError::Scan(SnapshotScanError::ConcurrentMutation { .. })) => {
                                return Err(PublishError::WorktreeMutatedDuringBuild { attempts });
                            }
                            result => result?,
                        };
                        (snapshot, None)
                    }
                    PublicationSources::Legacy(pre_snap) => {
                        let (snapshot, cache_source) = compile_legacy_publication(
                            pre_snap, &layout, &_guard, &compat_key, cache_policy, cache_limits,
                            scan_opts, community_policy, attempts, meta, &mut cache_stats,
                        )?;
                        (PublicationSnapshot::Legacy(snapshot), Some(cache_source))
                    }
                };
                let snapshot_file_count = snapshot.snapshot().files.len() as u32;
                let snapshot_node_count = snapshot.snapshot().nodes.len() as u32;
                let snapshot_edge_count = snapshot.snapshot().out_edges.len() as u32;

                let tmp_path = layout.snapshot_tmp_path(next_gen);
                let mut tmp_file = create_private_tmp_file(&tmp_path)?;
                let hdr = match serialize_framed_snapshot_to_seekable_writer(snapshot.snapshot(), &mut tmp_file)
                {
                    Ok(hdr) => hdr,
                    Err(crate::csr::FramedSnapshotWriteError::Build(e)) => {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(PublishError::CsrBuild(e));
                    }
                    Err(crate::csr::FramedSnapshotWriteError::Io(e)) => {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(PublishError::Io(e));
                    }
                };
                // Serialization is complete before validation; drop the owned CSR representation
                // so the only full snapshot bytes are those read back from the tmp file.
                drop(snapshot);
                let finalize_result = if let Some(cb) = hooks.on_finalize_tmp_override.as_mut() {
                    cb(&tmp_file)
                } else {
                    finalize_readonly_file(&tmp_file)
                };
                if let Err(e) = finalize_result {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(PublishError::Storage(e));
                }
                #[cfg(unix)]
                let expected_tmp_dev_ino = {
                    use std::os::unix::fs::MetadataExt;
                    let m = tmp_file.metadata()?;
                    (m.dev(), m.ino())
                };
                drop(tmp_file);

                if let Some(cb) = hooks.on_stage.as_mut() {
                    if let Err(stage) = cb(PublishStageHook::AfterTmpWriteBeforeRename) {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(PublishError::InjectedPreCommitFault { stage });
                    }
                }

                // Self-validate .tmp bytes via descriptor-anchored no-follow open + 6-stage bounded reader (D4)
                let read_file = match open_nofollow_regular_readonly(&tmp_path) {
                    Ok(f) => f,
                    Err(e) => {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(PublishError::Storage(e));
                    }
                };
                let read_meta = match read_file.metadata() {
                    Ok(m) => m,
                    Err(e) => {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(PublishError::Io(e));
                    }
                };
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if (read_meta.dev(), read_meta.ino()) != expected_tmp_dev_ino
                        || (read_meta.mode() & 0o777) != 0o400
                    {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(PublishError::Storage(StorageError::UnsafePath(format!(
                            "snapshot .tmp {} inode or mode changed before self-validation",
                            tmp_path.display()
                        ))));
                    }
                }
                if let Err(e) = OwnedCsrView::from_reader_bounded(
                    read_file,
                    Some(read_meta.len()),
                    MAX_SNAPSHOT_BYTES,
                    None,
                ) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(match e {
                        GraphOpenError::Validation(ve) => PublishError::SelfValidation(ve),
                        GraphOpenError::Storage(se) => PublishError::Storage(se),
                        GraphOpenError::Io(ie) => PublishError::Io(ie),
                        other => PublishError::Io(std::io::Error::other(other.to_string())),
                    });
                }

                // Step 5: Post-Snapshot Consistency Check
                if let Some(cb) = hooks.on_stage.as_mut() {
                    if let Err(stage) = cb(PublishStageHook::BeforePostBuildDigestCheck) {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(PublishError::InjectedPreCommitFault { stage });
                    }
                }
                let post_digest = match scan_workspace_worktree_digest_only(
                    worktree_root,
                    &ScanHooks::default(),
                    scan_opts,
                ) {
                    Ok(d) => d,
                    Err(SnapshotScanError::ConcurrentMutation { .. }) => {
                        let _ = fs::remove_file(&tmp_path);
                        if attempts < max_attempts {
                            continue;
                        }
                        return Err(PublishError::WorktreeMutatedDuringBuild { attempts });
                    }
                    Err(e) => {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(PublishError::Scan(e));
                    }
                };
                if post_digest != pre_digest {
                    let _ = fs::remove_file(&tmp_path);
                    if attempts < max_attempts {
                        continue;
                    }
                    return Err(PublishError::WorktreeMutatedDuringBuild { attempts });
                }

                // Step 6 (Pre-Commit): Rename .tmp -> .jev + sync_dir(snapshots/) + prepare manifest.tmp
                let jev_path = layout.snapshot_path(next_gen);
                fs::rename(&tmp_path, &jev_path)?;
                sync_dir(&layout.snapshots_dir)?;

                if let Some(cb) = hooks.on_stage.as_mut() {
                    if let Err(stage) = cb(PublishStageHook::AfterJevRenameBeforeManifest) {
                        return Err(PublishError::InjectedPreCommitFault { stage });
                    }
                }

                let git_head_oid_hex = if hdr.git_oid_len == 0 {
                    String::new()
                } else {
                    hex::encode(&hdr.git_head_oid[..hdr.git_oid_len as usize])
                };
                let manifest = GraphManifest {
                    schema_version: 1,
                    generation_id: next_gen,
                    snapshot_file: format!("snapshots/gen-{next_gen:06}.jev"),
                    format_version: JEVIDX_FORMAT_VERSION,
                    abi_flags: CURRENT_ABI_FLAGS,
                    builder_semantics_ver: CURRENT_BUILDER_SEMANTICS_VER,
                    payload_blake3: hex::encode(hdr.payload_blake3),
                    git_oid_len: hdr.git_oid_len,
                    git_head_oid_hex,
                    dirty_sig_hex: hex::encode(hdr.dirty_sig),
                    built_at_unix: hdr.built_at_unix,
                    file_count: snapshot_file_count,
                    node_count: snapshot_node_count,
                    edge_count: snapshot_edge_count,
                    ast_coverage_bps: hdr.ast_coverage_bps,
                };
                let manifest_bytes = manifest.to_bounded_json_bytes()?;
                let manifest_tmp = prepare_manifest_tmp(&layout.worktree_dir, &manifest_bytes)?;

                // ATOMIC VISIBILITY COMMIT POINT: replace manifest.json
                commit_manifest_tmp(manifest_tmp, &layout.manifest_file)?;

                // Post-commit: NEVER roll back after commit_manifest_tmp succeeds!
                let durability = if let Some(override_dur) = hooks.on_post_commit_dir_sync_override.clone() {
                    override_dur
                } else if let Some(cb) = hooks.on_stage.as_mut() {
                    match cb(PublishStageHook::AfterManifestCommitBeforeDirSync) {
                        Ok(()) => confirm_dir_sync(&layout.worktree_dir),
                        Err(msg) => DurabilityStatus::DirSyncFailed {
                            message: msg.to_string(),
                        },
                    }
                } else {
                    confirm_dir_sync(&layout.worktree_dir)
                };

                // Post-commit IR cache persistence (still under build.lock; only after Confirmed durability; failure NEVER fails publish)
                if matches!(durability, DurabilityStatus::Confirmed) {
                    let hook_skip_reason = if let Some(cb) = hooks.on_stage.as_mut() {
                        cb(PublishStageHook::BeforeIrCacheWrite).err()
                    } else {
                        None
                    };
                    if let Some(reason) = hook_skip_reason {
                        cache_stats.write_status = CacheWriteStatus::FailedSkipped {
                            reason: reason.to_string(),
                        };
                    } else if let Some(cache_source) = cache_source {
                        match IrCache::persist_snapshot(
                            &layout,
                            &_guard,
                            &compat_key,
                            &cache_source.builder,
                            next_gen,
                            &manifest.dirty_sig_hex,
                            Some(&cache_source.communities),
                            cache_limits,
                            cache_policy,
                            cache_stats.reset_count > 0,
                        ) {
                            Ok(ws) => cache_stats.write_status = ws,
                            Err(e) => {
                                cache_stats.write_status = CacheWriteStatus::FailedSkipped {
                                    reason: e.to_string(),
                                };
                            }
                        }
                    } else {
                        cache_stats.write_status = CacheWriteStatus::Bypassed;
                    }
                } else {
                    cache_stats.write_status = if cache_policy == CachePolicy::Bypass {
                        CacheWriteStatus::Bypassed
                    } else {
                        CacheWriteStatus::FailedSkipped {
                            reason: "skipped IR cache write: publication durability unconfirmed"
                                .to_string(),
                        }
                    };
                }

                break (
                    PublishOutcome::Published {
                        generation_id: next_gen,
                        manifest,
                    },
                    durability,
                    next_gen,
                    cache_stats,
                );
            };
            final_tuple
        }; // <-- Step 7a: Release `build.lock` BEFORE running Safe GC!
        drop(anchored);

        // Step 7b: Post-lock Safe GC (P1-GC-2A4-01 + P0-PUB-2A4-02-R1)
        // Run GC ONLY after confirmed publication durability.
        let gc_report = if matches!(durability, DurabilityStatus::Confirmed) {
            if let Some(cb) = hooks.on_stage.as_mut() {
                let _ = cb(PublishStageHook::BeforePostLockGc);
            }
            if let Some(gc_fn) = hooks.on_post_lock_gc_override.as_mut() {
                gc_fn(&layout, published_gen_for_gc, opts.keep_recent_generations)
            } else {
                gc_old_generations(&layout, published_gen_for_gc, opts.keep_recent_generations)
            }
        } else {
            GcReport::default()
        };

        Ok(PublishResult {
            outcome,
            durability,
            gc_report,
            cache_stats,
        })
    }
}

fn filter_enabled_sources<'a>(
    sources: &'a BTreeMap<String, Vec<u8>>,
    enabled_langs_mask: u32,
) -> Vec<(&'a str, &'a [u8])> {
    let mut out = Vec::new();
    for (rel, bytes) in sources {
        let is_ts_js = {
            #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
            {
                crate::ts_js::TsJsDialect::from_rel_path(rel)
                    .and_then(|d| d.tree_sitter_language())
                    .is_some()
            }
            #[cfg(not(any(feature = "lang-typescript", feature = "lang-javascript")))]
            {
                false
            }
        };
        let keep = (cfg!(feature = "lang-python")
            && (enabled_langs_mask & crate::scanner::LANG_MASK_PYTHON) != 0
            && (rel.ends_with(".py") || rel.ends_with(".pyi")))
            || (cfg!(feature = "lang-rust")
                && (enabled_langs_mask & crate::scanner::LANG_MASK_RUST) != 0
                && rel.ends_with(".rs"))
            || (cfg!(feature = "lang-go")
                && (enabled_langs_mask & crate::scanner::LANG_MASK_GO) != 0
                && rel.ends_with(".go"))
            || (cfg!(feature = "lang-java")
                && (enabled_langs_mask & crate::scanner::LANG_MASK_JAVA) != 0
                && rel.ends_with(".java"))
            || (cfg!(feature = "lang-csharp")
                && (enabled_langs_mask & crate::scanner::LANG_MASK_CSHARP) != 0
                && rel.ends_with(".cs"))
            || (cfg!(feature = "lang-c")
                && (enabled_langs_mask & crate::scanner::LANG_MASK_C) != 0
                && crate::scanner::is_c_source_admitted(rel, bytes))
            || (cfg!(feature = "lang-cpp")
                && (enabled_langs_mask & crate::scanner::LANG_MASK_CPP) != 0
                && crate::scanner::is_cpp_source_admitted(rel, bytes))
            || (cfg!(feature = "lang-bash")
                && (enabled_langs_mask & crate::scanner::LANG_MASK_BASH) != 0
                && crate::scanner::is_bash_source_admitted(rel, bytes))
            || (cfg!(feature = "lang-kotlin")
                && (enabled_langs_mask & crate::scanner::LANG_MASK_KOTLIN) != 0
                && crate::scanner::is_kotlin_source_admitted(rel, bytes))
            || (cfg!(feature = "lang-swift")
                && (enabled_langs_mask & crate::scanner::LANG_MASK_SWIFT) != 0
                && crate::scanner::is_swift_source_admitted(rel, bytes))
            || (is_ts_js
                && ((enabled_langs_mask
                    & (crate::scanner::LANG_MASK_TYPESCRIPT | crate::scanner::LANG_MASK_JAVASCRIPT))
                    != 0));
        if keep {
            out.push((rel.as_str(), bytes.as_slice()));
        }
    }
    out
}

fn manifest_matches_for_reuse(m: &GraphManifest, digest: &WorktreeSnapshotDigest) -> bool {
    let expected_oid_hex = if digest.git_oid_len == 0 {
        String::new()
    } else {
        hex::encode(&digest.git_head_oid[..digest.git_oid_len as usize])
    };
    m.schema_version == 1
        && m.format_version == JEVIDX_FORMAT_VERSION
        && m.abi_flags == CURRENT_ABI_FLAGS
        && m.builder_semantics_ver == CURRENT_BUILDER_SEMANTICS_VER
        && m.git_oid_len == digest.git_oid_len
        && m.git_head_oid_hex == expected_oid_hex
        && m.dirty_sig_hex == hex::encode(digest.dirty_sig)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[cfg(feature = "lang-rust")]
    use crate::GraphIndexView;
    use std::os::unix::fs::symlink;

    #[test]
    #[cfg(feature = "lang-java")]
    fn compact_publication_source_failure_preserves_existing_generation() {
        use crate::resource::{with_test_exact_allocation_failure, ResourceBudgetError};

        let workspace = tempfile::tempdir().unwrap();
        let graphs = tempfile::tempdir().unwrap();
        let source = workspace.path().join("src/main/java/fixture/Example.java");
        fs::create_dir_all(source.parent().unwrap()).unwrap();
        fs::write(&source, "package fixture; class Example {}\n").unwrap();
        let options = PublishOptions::default();
        GraphPublisher::publish_worktree(workspace.path(), graphs.path(), &options).unwrap();
        let layout = GraphPublisher::layout_for_worktree(workspace.path(), graphs.path()).unwrap();
        let before = fs::read(&layout.manifest_file).unwrap();
        fs::write(&source, "package fixture; class Example { int value() { return 1; } }\n").unwrap();

        let result = with_test_exact_allocation_failure("compact-builder", "source-batch", || {
            GraphPublisher::publish_worktree_with_cache_policy(
                workspace.path(), graphs.path(), &options, CachePolicy::Bypass,
            )
        });
        assert!(matches!(result, Err(PublishError::ResourceBudget(
            ResourceBudgetError::AllocatorReserveFailed {
                phase: "compact-builder", resource: "source-batch", ..
            }
        ))));
        assert_eq!(fs::read(&layout.manifest_file).unwrap(), before);
        assert!(layout.snapshot_path(1).is_file());
        assert!(!layout.snapshot_path(2).exists());
        assert!(!layout.snapshot_tmp_path(2).exists());
    }

    #[test]
    fn anchored_publish_cold_warm_reuse_and_symlink_rejection() {
        let wt = tempfile::tempdir().unwrap();
        let graphs = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(wt.path().join("src")).unwrap();
        std::fs::write(
            wt.path().join("src/lib.rs"),
            "pub fn alpha() -> i32 { 1 }\n",
        )
        .unwrap();

        let r1 = GraphPublisher::publish_worktree(
            wt.path(),
            graphs.path(),
            &PublishOptions::default(),
        )
        .unwrap();
        assert!(matches!(r1.outcome, PublishOutcome::Published { generation_id: 1, .. }));

        let r2 = GraphPublisher::publish_worktree(
            wt.path(),
            graphs.path(),
            &PublishOptions::default(),
        )
        .unwrap();
        assert!(matches!(r2.outcome, PublishOutcome::ReusedExisting { generation_id: 1, .. }));

        // Symlinked snapshot triggers UnsafePath during reuse/publish
        let layout = GraphPublisher::layout_for_worktree(wt.path(), graphs.path()).unwrap();
        let snap1 = layout.snapshot_path(1);
        let outside = graphs.path().join("outside.jev");
        std::fs::write(&outside, b"bad").unwrap();
        std::fs::remove_file(&snap1).unwrap();
        symlink(&outside, &snap1).unwrap();
        let r3 = GraphPublisher::publish_worktree(
            wt.path(),
            graphs.path(),
            &PublishOptions::default(),
        )
        .unwrap();
        assert!(matches!(r3.outcome, PublishOutcome::Published { generation_id: 2, .. }));

        let outside_m = graphs.path().join("outside_manifest.json");
        std::fs::write(&outside_m, b"{}").unwrap();
        std::fs::remove_file(&layout.manifest_file).unwrap();
        symlink(&outside_m, &layout.manifest_file).unwrap();
        let r4 = GraphPublisher::publish_worktree(
            wt.path(),
            graphs.path(),
            &PublishOptions::default(),
        );
        assert!(matches!(r4, Err(PublishError::Storage(StorageError::UnsafePath(_)))));
    }

    #[cfg(feature = "lang-rust")]
    #[test]
    fn ws4_a2_v04_publisher_parallel_panic_preserves_prior_gen_and_lock() {
        use std::sync::atomic::Ordering;

        if let (Ok(wt_arg), Ok(g_arg), Ok(exp_gen_s), Ok(exp_load_s)) = (
            std::env::var("JEV_V04_CHILD_WT"),
            std::env::var("JEV_V04_CHILD_GRAPHS"),
            std::env::var("JEV_V04_CHILD_EXPECT_GEN"),
            std::env::var("JEV_V04_CHILD_EXPECT_LOAD"),
        ) {
            let exp_gen: u64 = exp_gen_s.parse().unwrap();
            let res = GraphPublisher::publish_worktree(
                Path::new(&wt_arg),
                Path::new(&g_arg),
                &PublishOptions::default(),
            )
            .unwrap();
            assert!(
                matches!(res.outcome, PublishOutcome::Published { generation_id, .. } if generation_id == exp_gen),
                "expected Published(gen={exp_gen}), got {:?}",
                res.outcome
            );
            let exp_load = match exp_load_s.as_str() {
                "Hit" => crate::CacheLoadOutcome::Hit,
                "ColdMiss" => crate::CacheLoadOutcome::ColdMiss,
                other => panic!("unexpected JEV_V04_CHILD_EXPECT_LOAD: {other}"),
            };
            assert_eq!(res.cache_stats.load_outcome, exp_load);
            assert_eq!(res.cache_stats.reset_count, 0);
            assert_eq!(
                res.cache_stats.write_status,
                crate::CacheWriteStatus::Written
            );
            return;
        }

        let run_child_publish = |wt: &Path, graphs: &Path, exp_gen: u64, exp_load: &str| {
            let exe = std::env::current_exe().unwrap();
            let out = std::process::Command::new(exe)
                .args([
                    "--exact",
                    "publish::tests::ws4_a2_v04_publisher_parallel_panic_preserves_prior_gen_and_lock",
                    "--nocapture",
                ])
                .env("JEV_V04_CHILD_WT", wt)
                .env("JEV_V04_CHILD_GRAPHS", graphs)
                .env("JEV_V04_CHILD_EXPECT_GEN", exp_gen.to_string())
                .env("JEV_V04_CHILD_EXPECT_LOAD", exp_load)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "child publish failed: stdout={}\nstderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        };

        let core_src = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("crates/priornoesis-core");
        let wt_tmp = tempfile::tempdir().unwrap();
        let graphs_tmp = tempfile::tempdir().unwrap();
        fs::create_dir_all(wt_tmp.path().join("src")).unwrap();
        fs::copy(core_src.join("Cargo.toml"), wt_tmp.path().join("Cargo.toml")).unwrap();
        for ent in fs::read_dir(core_src.join("src")).unwrap() {
            let p = ent.unwrap().path();
            if p.extension().is_some_and(|e| e == "rs") {
                fs::copy(&p, wt_tmp.path().join("src").join(p.file_name().unwrap())).unwrap();
            }
        }

        // 1) Cold gen-1 publish (Enabled cache)
        let r1 = GraphPublisher::publish_worktree(
            wt_tmp.path(),
            graphs_tmp.path(),
            &PublishOptions::default(),
        )
        .unwrap();
        assert!(matches!(r1.outcome, PublishOutcome::Published { generation_id: 1, .. }));

        let layout = GraphPublisher::layout_for_worktree(wt_tmp.path(), graphs_tmp.path()).unwrap();
        let gen1_manifest_bytes = fs::read(&layout.manifest_file).unwrap();
        let gen1_snap_bytes = fs::read(layout.snapshot_path(1)).unwrap();
        let gen1_cache_bytes = fs::read(&layout.ir_cache_file).unwrap();

        // 2) Sub-case A: Changed source + CachePolicy::Bypass -> enters parallel full extraction & panics
        let mut sess = fs::read(wt_tmp.path().join("src/session.rs")).unwrap();
        sess.extend_from_slice(b"\npub fn ws4_a2_v04_bypass_edit() -> i32 { 1 }\n");
        fs::write(wt_tmp.path().join("src/session.rs"), &sess).unwrap();

        let guard_a = crate::rust_ir::arm_scoped_parallel_panic(0, Some(3));
        let panic_a = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            GraphPublisher::publish_worktree_with_cache_options(
                wt_tmp.path(),
                graphs_tmp.path(),
                &PublishOptions::default(),
                &mut PublishHooks::default(),
                ScanOptions::default(),
                CachePolicy::Bypass,
                IrCacheLimits::default(),
            )
        }));
        assert!(panic_a.is_err());
        assert!(guard_a.entered_parallel.load(Ordering::SeqCst));
        assert_eq!(guard_a.spawned_workers.load(Ordering::SeqCst), 3);
        assert_eq!(guard_a.completed_sibling_workers.load(Ordering::SeqCst), 2);
        drop(guard_a);

        // Prior valid gen-1 manifest, snapshot, and healthy cache bytes preserved; no gen-2 created
        assert_eq!(fs::read(&layout.manifest_file).unwrap(), gen1_manifest_bytes);
        assert_eq!(fs::read(layout.snapshot_path(1)).unwrap(), gen1_snap_bytes);
        assert_eq!(fs::read(&layout.ir_cache_file).unwrap(), gen1_cache_bytes);
        assert!(!layout.snapshot_path(2).exists());
        assert_eq!(OwnedCsrView::open_latest(&layout).unwrap().generation_id(), "gen-000001");

        // Same-process subsequent publish must fail closed due to poisoned worktree mutex
        // and preserve gen-1 artifacts without creating gen-2.
        let same_proc_a = GraphPublisher::publish_worktree(
            wt_tmp.path(),
            graphs_tmp.path(),
            &PublishOptions::default(),
        );
        assert!(
            matches!(
                same_proc_a,
                Err(PublishError::Storage(priornoesis_storage::StorageError::InvalidInput(ref msg)))
                    if msg.contains("worktree mutex poisoned")
            ),
            "expected same-process fail-closed worktree mutex poisoned, got {same_proc_a:?}"
        );
        assert_eq!(fs::read(&layout.manifest_file).unwrap(), gen1_manifest_bytes);
        assert_eq!(fs::read(layout.snapshot_path(1)).unwrap(), gen1_snap_bytes);
        assert_eq!(fs::read(&layout.ir_cache_file).unwrap(), gen1_cache_bytes);
        assert!(!layout.snapshot_path(2).exists());

        // OS build.lock was released on unwind; unarmed child publish succeeds to gen-2 with Hit
        run_child_publish(wt_tmp.path(), graphs_tmp.path(), 2, "Hit");

        // 3) Sub-case B: Corrupt pre-existing ir_cache.sqlite recovery before parallel extraction panic
        // Use a fresh TempDir so Sub-case A's in-process Mutex poison on wt_tmp does not short-circuit Step 1.
        let wt_b = tempfile::tempdir().unwrap();
        let graphs_b = tempfile::tempdir().unwrap();
        fs::create_dir_all(wt_b.path().join("src")).unwrap();
        fs::copy(core_src.join("Cargo.toml"), wt_b.path().join("Cargo.toml")).unwrap();
        for ent in fs::read_dir(core_src.join("src")).unwrap() {
            let p = ent.unwrap().path();
            if p.extension().is_some_and(|e| e == "rs") {
                fs::copy(&p, wt_b.path().join("src").join(p.file_name().unwrap())).unwrap();
            }
        }
        let rb1 = GraphPublisher::publish_worktree(
            wt_b.path(),
            graphs_b.path(),
            &PublishOptions::default(),
        )
        .unwrap();
        assert!(matches!(rb1.outcome, PublishOutcome::Published { generation_id: 1, .. }));
        let layout_b = GraphPublisher::layout_for_worktree(wt_b.path(), graphs_b.path()).unwrap();
        let gen1b_manifest_bytes = fs::read(&layout_b.manifest_file).unwrap();
        let gen1b_snap_bytes = fs::read(layout_b.snapshot_path(1)).unwrap();

        fs::write(&layout_b.ir_cache_file, b"corrupt-sqlite-header-bytes").unwrap();
        let mut sess_b = fs::read(wt_b.path().join("src/session.rs")).unwrap();
        sess_b.extend_from_slice(b"\npub fn ws4_a2_v04_corrupt_edit() -> i32 { 2 }\n");
        fs::write(wt_b.path().join("src/session.rs"), &sess_b).unwrap();

        let guard_b = crate::rust_ir::arm_scoped_parallel_panic(0, Some(3));
        let panic_b = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            GraphPublisher::publish_worktree(
                wt_b.path(),
                graphs_b.path(),
                &PublishOptions::default(),
            )
        }));
        assert!(panic_b.is_err());
        assert!(guard_b.entered_parallel.load(Ordering::SeqCst));
        assert_eq!(guard_b.spawned_workers.load(Ordering::SeqCst), 3);
        assert_eq!(guard_b.completed_sibling_workers.load(Ordering::SeqCst), 2);
        drop(guard_b);

        // Prior valid gen-1 manifest and snapshot preserved; no gen-2 created.
        // Corrupt ir_cache.sqlite (and WAL/SHM) were unlinked during authorized pre-extraction reset
        // and no partial post-panic cache was persisted.
        assert_eq!(fs::read(&layout_b.manifest_file).unwrap(), gen1b_manifest_bytes);
        assert_eq!(fs::read(layout_b.snapshot_path(1)).unwrap(), gen1b_snap_bytes);
        assert!(!layout_b.snapshot_path(2).exists());
        assert!(!layout_b.ir_cache_file.exists());
        assert!(!layout_b.worktree_dir.join("ir_cache.sqlite-wal").exists());
        assert!(!layout_b.worktree_dir.join("ir_cache.sqlite-shm").exists());
        assert_eq!(OwnedCsrView::open_latest(&layout_b).unwrap().generation_id(), "gen-000001");

        // Same-process subsequent publish on wt_b also fails closed on poisoned mutex
        let same_proc_b = GraphPublisher::publish_worktree(
            wt_b.path(),
            graphs_b.path(),
            &PublishOptions::default(),
        );
        assert!(
            matches!(
                same_proc_b,
                Err(PublishError::Storage(priornoesis_storage::StorageError::InvalidInput(ref msg)))
                    if msg.contains("worktree mutex poisoned")
            ),
            "expected same-process fail-closed worktree mutex poisoned, got {same_proc_b:?}"
        );

        // Subsequent unarmed child publish recovers cleanly to gen-2 via ColdMiss and writes a fresh cache
        run_child_publish(wt_b.path(), graphs_b.path(), 2, "ColdMiss");
        assert!(layout_b.ir_cache_file.exists());

        // Mutate wt_b and verify a 2nd child hydrates cleanly from the recovered cache (Hit -> gen-3)
        let mut paths_b = fs::read(wt_b.path().join("src/paths.rs")).unwrap();
        paths_b.extend_from_slice(b"\npub fn ws4_a2_v05_post_recovery_hit() -> i32 { 3 }\n");
        fs::write(wt_b.path().join("src/paths.rs"), &paths_b).unwrap();
        run_child_publish(wt_b.path(), graphs_b.path(), 3, "Hit");
    }
}
