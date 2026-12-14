use crate::csr::{
    serialize_framed_snapshot_to_seekable_writer, CsrBuildError,
    CsrHeaderMetadata, SnapshotValidationError, CURRENT_ABI_FLAGS,
    CURRENT_BUILDER_SEMANTICS_VER, JEVIDX_FORMAT_VERSION, MAX_SNAPSHOT_BYTES,
};
use crate::ir::IrInvariantError;
use crate::ir_cache::{
    CacheLoadOutcome, CachePolicy, CacheWriteStatus, IrCache, IrCacheCompatKey, PublishCacheStats,
};
use crate::leiden::{
    CommunityCacheState, CommunityPolicy, LeidenConfig, LeidenError,
};
use crate::mmap_view::GraphOpenError;
use crate::scanner::{
    scan_workspace_worktree_digest_only, ScanHooks, ScanOptions, SnapshotScanError, WorktreeSnapshotDigest,
};
use crate::workspace_ir::build_compact_for_worktree;
use priornoesis_core::git::derive_worktree_id;
use priornoesis_core::now_unix_secs;
use priornoesis_storage::graph_store::AnchoredWorktreeLayout;
use priornoesis_storage::{
    cleanup_stale_tmp_under_lock, commit_manifest_tmp, confirm_dir_sync, create_private_tmp_file,
    finalize_readonly_file, gc_old_generations, max_on_disk_generation_including_tmp,
    open_nofollow_regular_readonly, prepare_manifest_tmp, sync_dir, DurabilityStatus, GcReport,
    GraphManifest, GraphWorktreeLayout, IrCacheLimits, StorageError, WorktreeCacheBuildLock,
};
use std::collections::BTreeMap;
#[cfg(test)]
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use thiserror::Error;

pub const DEFAULT_KEEP_RECENT_GENERATIONS: usize = 1;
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

type PublicationSnapshot = crate::csr::compact_csr::CompactCsrCompilation;

#[derive(Debug, Clone, PartialEq, Eq)]
enum CacheStagingSkip {
    QuotaExceeded(String),
    Failed(String),
}

impl CacheStagingSkip {
    fn into_write_status(self) -> CacheWriteStatus {
        match self {
            Self::QuotaExceeded(reason) => CacheWriteStatus::QuotaExceededSkipped { reason },
            Self::Failed(reason) => CacheWriteStatus::FailedSkipped { reason },
        }
    }
}

struct StagedV2Rows {
    files: crate::resource::BudgetedVec<crate::ir_cache::ExportedPartitionFile>,
    retained: crate::resource::AdmissionGuard,
    raw_blob_bytes: usize,
    blob_bytes: usize,
    file_deps: usize,
    waiters: usize,
}

impl StagedV2Rows {
    const PHASE: &'static str = "compact-publication";
    const ROWS: &'static str = "v2-cache-rows";
    // Retain the production staging ceiling even when the current read uses
    // a smaller hydration limit. A bypass may still refresh the disk cache.
    const MAX_STAGED_PAYLOAD_BYTES: usize = priornoesis_storage::MAX_TOTAL_HYDRATED_BYTES;

    fn new(gov: &mut crate::resource::ResourceGovernor) -> Result<Self, CacheStagingSkip> {
        use crate::resource::CapacityClass::PersistentGraph;
        Ok(Self {
            files: gov
                .budgeted_vec(PersistentGraph, Self::PHASE, Self::ROWS)
                .map_err(|error| CacheStagingSkip::Failed(error.to_string()))?,
            retained: gov
                .try_admit_guard(PersistentGraph, Self::PHASE, Self::ROWS, 0)
                .map_err(|error| CacheStagingSkip::Failed(error.to_string()))?,
            raw_blob_bytes: 0,
            blob_bytes: 0,
            file_deps: 0,
            waiters: 0,
        })
    }

    fn push(
        &mut self, mut row: crate::ir_cache::ExportedPartitionFile, limits: IrCacheLimits,
        gov: &mut crate::resource::ResourceGovernor,
    ) -> Result<(), CacheStagingSkip> {
        use crate::ir_cache::{
            maybe_compress_cache_blob_guarded, stored_uncompressed_len, IrCacheError,
            IR_CACHE_LZ4_FILE_MIN_BYTES,
        };
        use crate::partition_driver::{add_work, mul_work};
        use crate::resource::CapacityClass::PersistentGraph;
        const MEMBERSHIP_ROW: usize = 12 * (std::mem::size_of::<String>() + std::mem::size_of::<usize>()) + 128;
        let add = |a, b| add_work(a, b, Self::ROWS).map_err(|error| CacheStagingSkip::Failed(error.to_string()));
        let map_cache_err = |err: IrCacheError| match err {
            IrCacheError::CapExceeded(reason) => CacheStagingSkip::QuotaExceeded(reason),
            other => CacheStagingSkip::Failed(other.to_string()),
        };
        let raw_parsed_len = stored_uncompressed_len(&row.parsed_payload);
        let raw_resolved_len = stored_uncompressed_len(&row.resolved_payload);
        let raw_blobs = add(raw_parsed_len, raw_resolved_len)?;
        let raw_blob_bytes = add(self.raw_blob_bytes, raw_blobs)?;
        let file_deps = add(self.file_deps, row.forward_file_deps.len())?;
        let waiters = add(self.waiters, row.unresolved_waiter_keys.len())?;
        if limits.max_db_bytes < 4096
            || self.files.len() >= limits.max_cached_files
            || raw_parsed_len.max(raw_resolved_len) > limits.max_blob_bytes
            || raw_blob_bytes > Self::MAX_STAGED_PAYLOAD_BYTES
            || file_deps > limits.max_file_deps
            || waiters > limits.max_unresolved_waiters
        {
            return Err(CacheStagingSkip::QuotaExceeded(
                "V2 cache staging exceeds configured cache limits".to_owned(),
            ));
        }
        // Compressed buffers keep their transient admission until the
        // persistent row hold below covers them.
        let (parsed_payload, _parsed_out) = maybe_compress_cache_blob_guarded(
            row.parsed_payload,
            IR_CACHE_LZ4_FILE_MIN_BYTES,
            Some(gov),
        )
        .map_err(map_cache_err)?;
        row.parsed_payload = parsed_payload;
        let (resolved_payload, _resolved_out) = maybe_compress_cache_blob_guarded(
            row.resolved_payload,
            IR_CACHE_LZ4_FILE_MIN_BYTES,
            Some(gov),
        )
        .map_err(map_cache_err)?;
        row.resolved_payload = resolved_payload;
        let blobs = add(row.parsed_payload.len(), row.resolved_payload.len())?;
        let blob_bytes = add(self.blob_bytes, blobs)?;
        if (blob_bytes as u64) > limits.max_db_bytes {
            return Err(CacheStagingSkip::QuotaExceeded(
                "V2 cache staging exceeds configured max_db_bytes".to_owned(),
            ));
        }
        let group_strings = row.dep_group.as_ref().map_or(0usize, |g| {
            g.rel_path
                .capacity()
                .saturating_add(g.group_kind.capacity())
                .saturating_add(g.group_key.capacity())
                .saturating_add(g.role.capacity())
                .saturating_add(std::mem::size_of::<priornoesis_storage::CachedDepGroupRow>())
        });
        let strings = [
            &row.rel_path, &row.content_blake3, &row.body_fp, &row.file_resolution_fp,
            &row.resolution_fp, &row.parse_status,
        ].into_iter().chain(&row.forward_file_deps).chain(&row.unresolved_waiter_keys);
        let membership_count = add(row.forward_file_deps.len(), row.unresolved_waiter_keys.len())?;
        let membership_bytes = mul_work(membership_count, MEMBERSHIP_ROW, Self::ROWS)
            .map_err(|error| CacheStagingSkip::Failed(error.to_string()))?;
        let bytes = add(row.parsed_payload.capacity(), row.resolved_payload.capacity())?;
        let bytes = add(bytes, group_strings)?;
        let bytes = strings.map(String::capacity).try_fold(add(bytes, membership_bytes)?, add)?;
        let hold = gov.try_admit_guard(PersistentGraph, Self::PHASE, Self::ROWS, bytes as u64)
            .map_err(|error| CacheStagingSkip::Failed(error.to_string()))?;
        self.files
            .try_push(row)
            .map_err(|error| CacheStagingSkip::Failed(error.to_string()))?;
        self.retained.absorb(hold);
        self.raw_blob_bytes = raw_blob_bytes;
        self.blob_bytes = blob_bytes;
        self.file_deps = file_deps;
        self.waiters = waiters;
        Ok(())
    }
}

struct CompactCacheSource {
    rows: StagedV2Rows,
    manifests: BTreeMap<String, Vec<u8>>,
    communities: CommunityCacheState,
    _community_reservation: crate::resource::AdmissionGuard,
}

type PublicationCacheSource = Result<CompactCacheSource, CacheStagingSkip>;

fn collect_v2_manifests(
    root: &Path,
    inventory: &crate::scanner::WorktreeInventory,
    rows: &mut StagedV2Rows,
    limits: IrCacheLimits,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<Result<BTreeMap<String, Vec<u8>>, CacheStagingSkip>, PublishError> {
    use crate::partition_driver::{add_work, mul_work};
    use crate::resource::{allocate_admitted_vec, CapacityClass};
    const RESOURCE: &str = "v2-cache-manifests";
    let mut manifests = BTreeMap::new();
    let reader = crate::scanner::InventorySourceReader::open(root)?;
    let mut total = rows.blob_bytes;
    for entry in &inventory.manifest_entries {
        if crate::workspace_ir::partition_name_for_manifest(&entry.rel_path).is_none() {
            continue;
        }
        let size = usize::try_from(entry.size_bytes).unwrap_or(usize::MAX);
        if limits.max_db_bytes < 4096
            || manifests.len() >= limits.max_cached_manifests
            || size > limits.max_blob_bytes
            || total
                .checked_add(size)
                .is_none_or(|sum| sum > StagedV2Rows::MAX_STAGED_PAYLOAD_BYTES || (sum as u64) > limits.max_db_bytes)
        {
            return Ok(Err(CacheStagingSkip::QuotaExceeded(
                "V2 cache manifests exceed configured limits".to_owned(),
            )));
        }
        total += size;
        let capacity = add_work(size, entry.rel_path.len(), RESOURCE)
            .and_then(|bytes| {
                let table = mul_work(12, std::mem::size_of::<(String, Vec<u8>, usize)>(), RESOURCE)?;
                add_work(bytes, table + 128, RESOURCE)
            });
        let hold = match capacity.and_then(|capacity| gov.try_admit_guard(
            CapacityClass::PersistentGraph, StagedV2Rows::PHASE, RESOURCE, capacity as u64,
        )) {
            Ok(hold) => hold,
            Err(error) => return Ok(Err(CacheStagingSkip::Failed(error.to_string()))),
        };
        let path = match allocate_admitted_vec(entry.rel_path.len(), StagedV2Rows::PHASE, RESOURCE) {
            Ok(mut path) => {
                path.extend_from_slice(entry.rel_path.as_bytes());
                String::from_utf8(path).expect("inventory paths are UTF-8")
            }
            Err(error) => return Ok(Err(CacheStagingSkip::Failed(error.to_string()))),
        };
        let mut bytes = match allocate_admitted_vec(size, StagedV2Rows::PHASE, RESOURCE) {
            Ok(bytes) => bytes,
            Err(error) => return Ok(Err(CacheStagingSkip::Failed(error.to_string()))),
        };
        bytes.resize(size, 0);
        reader.read(entry, &mut bytes)?;
        manifests.insert(path, bytes);
        rows.retained.absorb(hold);
    }
    Ok(Ok(manifests))
}

#[cfg(feature = "compact-test-support")]
type PublicationObservation = (&'static str, crate::resource::ResourceLedgerSnapshot);

/// Count of observed publication phase samples, so allocator-level probes can
/// attribute measurements to the segment between two observed phases.
#[cfg(feature = "compact-test-support")]
static PUBLICATION_PHASE_SEQ_FOR_TEST: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(feature = "compact-test-support")]
#[doc(hidden)]
pub fn publication_phase_seq_for_test() -> usize {
    PUBLICATION_PHASE_SEQ_FOR_TEST.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(feature = "compact-test-support")]
thread_local! {
    static PUBLICATION_OBSERVATIONS: std::cell::RefCell<Option<Vec<PublicationObservation>>> =
        const { std::cell::RefCell::new(None) };
    static HARD_FOOTPRINT_OVERRIDE_FOR_TEST: std::cell::Cell<Option<u64>> =
        const { std::cell::Cell::new(None) };
    static WORKING_LIMIT_OVERRIDE_FOR_TEST: std::cell::Cell<Option<u64>> =
        const { std::cell::Cell::new(None) };
}

fn publication_budget_config() -> crate::resource::ResourceBudgetConfig {
    let mut cfg = crate::resource::ResourceBudgetConfig::default();
    #[cfg(feature = "compact-test-support")]
    HARD_FOOTPRINT_OVERRIDE_FOR_TEST.with(|override_bytes| {
        if let Some(limit) = override_bytes.get() {
            cfg.hard_process_footprint_bytes = limit;
        }
    });
    #[cfg(feature = "compact-test-support")]
    WORKING_LIMIT_OVERRIDE_FOR_TEST.with(|override_bytes| {
        if let Some(limit) = override_bytes.get() {
            cfg.max_working_buffer_bytes = limit;
        }
    });
    cfg
}

/// Runs `run` with a lowered transient working limit for publication
/// governors, so insufficient-budget controls can be exercised on small
/// fixtures. Test-support builds only.
#[cfg(feature = "compact-test-support")]
#[doc(hidden)]
pub fn run_with_working_limit_for_test<T>(working_limit_bytes: u64, run: impl FnOnce() -> T) -> T {
    struct ResetWorking(Option<u64>);
    impl Drop for ResetWorking {
        fn drop(&mut self) {
            WORKING_LIMIT_OVERRIDE_FOR_TEST.with(|cell| cell.set(self.0));
        }
    }
    let prev = WORKING_LIMIT_OVERRIDE_FOR_TEST.with(|cell| cell.replace(Some(working_limit_bytes)));
    let _reset = ResetWorking(prev);
    run()
}

#[cfg(feature = "compact-test-support")]
#[doc(hidden)]
pub fn run_with_hard_process_footprint_limit_for_test<T>(
    hard_limit_bytes: u64,
    run: impl FnOnce() -> T,
) -> T {
    struct ResetFootprint(Option<u64>);
    impl Drop for ResetFootprint {
        fn drop(&mut self) {
            HARD_FOOTPRINT_OVERRIDE_FOR_TEST.with(|cell| cell.set(self.0));
        }
    }
    let prev = HARD_FOOTPRINT_OVERRIDE_FOR_TEST.with(|cell| cell.replace(Some(hard_limit_bytes)));
    let _reset = ResetFootprint(prev);
    run()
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
            PUBLICATION_PHASE_SEQ_FOR_TEST.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    });
    #[cfg(not(any(target_os = "macos", feature = "compact-test-support")))]
    let _ = (governor, phase);
    Ok(())
}

fn compile_bounded_publication(
    root: &Path,
    inventory: crate::scanner::WorktreeInventory,
    scan_opts: ScanOptions,
    meta: CsrHeaderMetadata,
    cache_limits: Option<IrCacheLimits>,
    community_policy: CommunityPolicy,
    cache_stats: &mut PublishCacheStats,
) -> Result<(PublicationSnapshot, Option<PublicationCacheSource>), PublishError> {
    use crate::resource::ResourceGovernor;
    let mut governor = ResourceGovernor::new(publication_budget_config());
    sample_compact_publication(&mut governor, "compact-publication-start")?;

    let mut staging_governor = governor.for_dirty_overlay();
    let mut staged = cache_limits.map(|_| StagedV2Rows::new(&mut staging_governor));
    let store = if let Some(limits) = cache_limits.filter(|_| matches!(staged, Some(Ok(_)))) {
        let mut accept_row = |file: Result<crate::ir_cache::AdmittedCacheRow, crate::ir_cache::IrCacheError>| {
            if let Some(Ok(ref mut rows)) = staged {
                let added = file
                    .map_err(|error| match error {
                        crate::ir_cache::IrCacheError::CapExceeded(reason) => {
                            CacheStagingSkip::QuotaExceeded(reason)
                        }
                        other => CacheStagingSkip::Failed(other.to_string()),
                    })
                    .and_then(|file| {
                        let (file, transient) = file.into_parts();
                        let pushed = rows.push(file, limits, &mut staging_governor);
                        drop(transient);
                        pushed
                    });
                if let Err(skip) = added {
                    staged = Some(Err(skip));
                }
            }
            matches!(staged, Some(Ok(_)))
        };
        build_compact_for_worktree(
            root, &inventory, scan_opts.enabled_langs_mask, &mut governor, Some(&mut accept_row),
        )?
    } else {
        build_compact_for_worktree(root, &inventory, scan_opts.enabled_langs_mask, &mut governor, None)?
    };
    let staged = match (staged, cache_limits) {
        (Some(Ok(mut rows)), Some(limits)) => Some(
            collect_v2_manifests(root, &inventory, &mut rows, limits, &mut staging_governor)?
                .map(|manifests| (rows, manifests)),
        ),
        (Some(Err(skip)), _) => Some(Err(skip)),
        _ => None,
    };
    drop(inventory);
    sample_compact_publication(&mut governor, "compact-publication-built")?;

    cache_stats.cache_misses = store.files.len() as u64;
    cache_stats.files_reparsed = store.files.len() as u64;
    cache_stats.files_reresolved = store.files.len() as u64;
    lower_compact_publication(store, &mut governor, meta, staged, None, community_policy, cache_stats)
}

type CompactV2Staging = Option<Result<(StagedV2Rows, BTreeMap<String, Vec<u8>>), CacheStagingSkip>>;

fn lower_compact_publication(
    store: crate::compact_ir::CompactGraphStore,
    governor: &mut crate::resource::ResourceGovernor,
    meta: CsrHeaderMetadata,
    staged: CompactV2Staging,
    cached: Option<(CommunityCacheState, Option<crate::resource::AdmissionGuard>)>,
    community_policy: CommunityPolicy,
    cache_stats: &mut PublishCacheStats,
) -> Result<(PublicationSnapshot, Option<PublicationCacheSource>), PublishError> {
    use crate::csr::compact_csr::{compile_compact_store_for_publication, CompactCsrFailure};
    use crate::leiden::{
        detect_communities_compact_with_projection,
        project_compact_graph, CompactLeidenError,
    };

    let leiden_error = |error| match error {
        CompactLeidenError::Leiden(error) => PublishError::Leiden(error),
        CompactLeidenError::Resource(error) => PublishError::ResourceBudget(error),
        other => PublishError::Leiden(LeidenError::InvalidInput(other.to_string())),
    };
    let projection = project_compact_graph(&store, governor).map_err(leiden_error)?;
    let (assigned, decision) = if matches!(staged, Some(Ok(_))) || cached.is_some() {
        (None, Some(crate::leiden::decide_or_recompute_compact_cached(
            &store, governor, cached.map(|(state, guard)| (std::borrow::Cow::Owned(state), guard)),
            community_policy, &LeidenConfig::default(), &projection,
        ).map_err(leiden_error)?))
    } else {
        (Some(detect_communities_compact_with_projection(
            &store, governor, &LeidenConfig::default(), &projection,
        ).map_err(leiden_error)?), None)
    };
    let assignment = decision.as_ref().map(|decision| decision.assignment())
        .or(assigned.as_ref()).expect("the compact graph has communities");
    let baseline_edges = projection.semantic_edges.len() as u64;
    let handoff = projection.into_handoff(&store);
    sample_compact_publication(governor, "compact-publication-communities")?;
    let compilation = compile_compact_store_for_publication(
        &store,
        CsrHeaderMetadata { built_at_unix: now_unix_secs() as u64, ..meta },
        assignment,
        &handoff,
        governor,
    ).map_err(|error| match error {
        CompactCsrFailure::Build(error) => PublishError::CsrBuild(error),
        CompactCsrFailure::Resource(error) => PublishError::ResourceBudget(error),
    })?;
    cache_stats.community_count = assignment.community_count();
    cache_stats.community_recomputed = decision.as_ref().is_none_or(|value| value.recomputed());
    cache_stats.community_baseline_edges = decision.as_ref().map_or(baseline_edges, |value| value.baseline_edges());
    cache_stats.community_edge_delta = decision.as_ref().map_or(baseline_edges, |value| value.edge_delta());
    drop(assigned);
    drop(handoff);
    drop(store);
    let cache = staged.map(|result| result.map(|(rows, manifests)| {
        let (communities, reservation) = decision.expect("cache staging requires a community state")
            .into_cache_state();
        CompactCacheSource { rows, manifests, communities, _community_reservation: reservation }
    }));
    sample_compact_publication(governor, "compact-publication-csr")?;
    Ok((compilation, cache))
}

fn assemble_cached_v2_graph(
    partitions: &[Vec<crate::ir_cache::HydratedPartitionFile>; crate::workspace_ir::PARTITION_SLOTS],
    limits: &[IrCacheLimits; crate::workspace_ir::PARTITION_SLOTS],
    _fingerprints: &[String; crate::workspace_ir::PARTITION_SLOTS],
    governor: &mut crate::resource::ResourceGovernor,
) -> Result<crate::compact_ir::CompactGraphStore, crate::ir_cache::CompactCacheLoadError> {
    use crate::compact_ir::{CompactGraphSink, CompactValidationError};
    use crate::ir_cache::CompactCacheLoadError;
    use crate::partition_driver::{compact_error, DependencySink};
    use crate::workspace_ir::PartitionKind;

    let mut sink = CompactGraphSink::new(governor).map_err(compact_error)?;
    let mut deps = DependencySink::new(governor)?;
    #[cfg(feature = "lang-python")]
    let (python_rows, python_limits) = (
        &partitions[PartitionKind::Python.slot_idx()], limits[PartitionKind::Python.slot_idx()],
    );
    #[cfg(feature = "lang-swift")]
    let swift_rows = &partitions[PartitionKind::Swift.slot_idx()];
    #[cfg(feature = "lang-python")]
    crate::python_ir::emit_cached_python_nodes(python_rows, python_limits, &mut sink, governor)?;
    #[cfg(feature = "lang-swift")]
    crate::swift_ir::emit_cached_swift_nodes(swift_rows, limits[PartitionKind::Swift.slot_idx()], &mut sink, governor)?;
    #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
    crate::ts_js_ir::emit_cached_ts_js(
        &partitions[PartitionKind::TsJs.slot_idx()], &_fingerprints[PartitionKind::TsJs.slot_idx()],
        limits[PartitionKind::TsJs.slot_idx()], &mut sink, None, governor,
    )?;
    #[cfg(feature = "lang-rust")]
    crate::rust_ir::emit_cached_rust(
        &partitions[PartitionKind::Rust.slot_idx()], &_fingerprints[PartitionKind::Rust.slot_idx()],
        limits[PartitionKind::Rust.slot_idx()], &mut sink, None, governor,
    )?;
    #[cfg(feature = "lang-bash")]
    crate::bash_ir::emit_cached_bash(
        &partitions[PartitionKind::Bash.slot_idx()], limits[PartitionKind::Bash.slot_idx()], &mut sink, None, governor,
    )?;
    #[cfg(feature = "lang-java")]
    let java_groups = crate::java_ir::emit_cached_java_nodes(
        &partitions[PartitionKind::Java.slot_idx()], limits[PartitionKind::Java.slot_idx()], &mut sink, governor,
    )?;
    #[cfg(feature = "lang-csharp")]
    crate::csharp_ir::emit_cached_csharp(
        &partitions[PartitionKind::CSharp.slot_idx()], limits[PartitionKind::CSharp.slot_idx()], &mut sink, None, governor,
    )?;
    #[cfg(feature = "lang-c")]
    crate::c_ir::emit_cached_c(
        &partitions[PartitionKind::C.slot_idx()], limits[PartitionKind::C.slot_idx()], &mut sink, None, governor,
    )?;
    #[cfg(feature = "lang-cpp")]
    crate::cpp_ir::emit_cached_cpp(
        &partitions[PartitionKind::Cpp.slot_idx()], limits[PartitionKind::Cpp.slot_idx()], &mut sink, None, governor,
    )?;
    #[cfg(feature = "lang-kotlin")]
    crate::kotlin_ir::emit_cached_kotlin(
        &partitions[PartitionKind::Kotlin.slot_idx()], limits[PartitionKind::Kotlin.slot_idx()], &mut sink, None, governor,
    )?;
    #[cfg(feature = "lang-go")]
    let go_groups = crate::go_ir::emit_cached_go_nodes(
        &partitions[PartitionKind::Go.slot_idx()], limits[PartitionKind::Go.slot_idx()], &mut sink, governor,
    )?;
    sink.finalize_nodes(governor).map_err(compact_error)?;
    #[cfg(feature = "lang-python")]
    crate::python_ir::emit_cached_python_relationships(
        python_rows, python_limits, &mut sink, &mut deps, governor,
    )?;
    #[cfg(feature = "lang-swift")]
    crate::swift_ir::emit_cached_swift_relationships(swift_rows, limits[PartitionKind::Swift.slot_idx()], &mut sink, governor)?;
    #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
    crate::ts_js_ir::emit_cached_ts_js(
        &partitions[PartitionKind::TsJs.slot_idx()], &_fingerprints[PartitionKind::TsJs.slot_idx()],
        limits[PartitionKind::TsJs.slot_idx()], &mut sink, Some(&mut deps), governor,
    )?;
    #[cfg(feature = "lang-rust")]
    crate::rust_ir::emit_cached_rust(
        &partitions[PartitionKind::Rust.slot_idx()], &_fingerprints[PartitionKind::Rust.slot_idx()],
        limits[PartitionKind::Rust.slot_idx()], &mut sink, Some(&mut deps), governor,
    )?;
    #[cfg(feature = "lang-bash")]
    crate::bash_ir::emit_cached_bash(
        &partitions[PartitionKind::Bash.slot_idx()], limits[PartitionKind::Bash.slot_idx()], &mut sink, Some(&mut deps), governor,
    )?;
    #[cfg(feature = "lang-java")]
    crate::java_ir::emit_cached_java_relationships(
        &partitions[PartitionKind::Java.slot_idx()], java_groups, limits[PartitionKind::Java.slot_idx()],
        &mut sink, &mut deps, governor,
    )?;
    #[cfg(feature = "lang-csharp")]
    crate::csharp_ir::emit_cached_csharp(
        &partitions[PartitionKind::CSharp.slot_idx()], limits[PartitionKind::CSharp.slot_idx()], &mut sink, Some(&mut deps), governor,
    )?;
    #[cfg(feature = "lang-c")]
    crate::c_ir::emit_cached_c(
        &partitions[PartitionKind::C.slot_idx()], limits[PartitionKind::C.slot_idx()], &mut sink, Some(&mut deps), governor,
    )?;
    #[cfg(feature = "lang-cpp")]
    crate::cpp_ir::emit_cached_cpp(
        &partitions[PartitionKind::Cpp.slot_idx()], limits[PartitionKind::Cpp.slot_idx()], &mut sink, Some(&mut deps), governor,
    )?;
    #[cfg(feature = "lang-kotlin")]
    crate::kotlin_ir::emit_cached_kotlin(
        &partitions[PartitionKind::Kotlin.slot_idx()], limits[PartitionKind::Kotlin.slot_idx()], &mut sink, Some(&mut deps), governor,
    )?;
    #[cfg(feature = "lang-go")]
    crate::go_ir::emit_cached_go_relationships(
        &partitions[PartitionKind::Go.slot_idx()], go_groups, limits[PartitionKind::Go.slot_idx()],
        &mut sink, &mut deps, governor,
    )?;
    let store = deps.finish(sink)?;
    store.validate_invariants_direct(governor).map_err(|error| match error {
        CompactValidationError::Legacy(error) => CompactCacheLoadError::Cache(error.into()),
        CompactValidationError::Resource(error) => CompactCacheLoadError::Resource(error),
        CompactValidationError::InvalidReference => crate::ir_cache::IrCacheError::Integrity("invalid cached compact relationship".into()).into(),
    })?;
    Ok(store)
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn compile_compact_warm_v2(
    mut verified: crate::ir_cache::VerifiedV2Cache,
    inventory: &crate::scanner::WorktreeInventory,
    root: &Path,
    enabled_mask: u32,
    layout: &GraphWorktreeLayout,
    guard: &priornoesis_storage::WorktreeCacheBuildGuard<'_>,
    limits: IrCacheLimits,
    meta: CsrHeaderMetadata,
    community_policy: CommunityPolicy,
    mut governor: crate::resource::ResourceGovernor,
    cache_stats: &mut PublishCacheStats,
) -> Result<Option<(PublicationSnapshot, Option<PublicationCacheSource>)>, PublishError> {
    use crate::ir_cache::CompactCacheLoadError;
    sample_compact_publication(&mut governor, "compact-publication-start")?;
    let manifests_changed = verified.manifests_changed(inventory, |_| true);
    let bind_legacy_community = verified.has_legacy_community_state(limits);
    let build = (|| {
        #[cfg(any(feature = "lang-python", feature = "lang-swift", feature = "lang-typescript",
            feature = "lang-javascript", feature = "lang-rust", feature = "lang-bash", feature = "lang-kotlin", feature = "lang-java", feature = "lang-cpp", feature = "lang-c", feature = "lang-go", feature = "lang-csharp"))]
        use crate::partition_driver::SourceBatches;
        use crate::workspace_ir::PartitionKind;

        #[cfg(any(feature = "lang-python", feature = "lang-swift", feature = "lang-typescript",
            feature = "lang-javascript", feature = "lang-rust", feature = "lang-bash", feature = "lang-kotlin", feature = "lang-java", feature = "lang-cpp", feature = "lang-c", feature = "lang-go", feature = "lang-csharp"))]
        let fresh_rows = IrCacheLimits {
            max_blob_bytes: usize::MAX, max_total_hydrated_bytes: usize::MAX, ..limits
        };
        #[cfg(feature = "lang-python")]
        let python_changed = verified.partition_edits(inventory, enabled_mask, PartitionKind::Python, "python");
        #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
        let ts_js_changed = verified.partition_edits(inventory, enabled_mask, PartitionKind::TsJs, "ts_js")
            || (manifests_changed && verified.manifests_changed(inventory, |path| PartitionKind::for_manifest(path) == Some(PartitionKind::TsJs)));
        #[cfg(feature = "lang-rust")]
        let rust_changed = verified.partition_edits(inventory, enabled_mask, PartitionKind::Rust, "rust")
            || (manifests_changed && verified.manifests_changed(inventory, |path| PartitionKind::for_manifest(path) == Some(PartitionKind::Rust)));
        #[cfg(feature = "lang-bash")]
        let bash_changed = verified.partition_edits(inventory, enabled_mask, PartitionKind::Bash, "bash");
        #[cfg(feature = "lang-kotlin")]
        let kotlin_sources_changed = verified.partition_edits(inventory, enabled_mask, PartitionKind::Kotlin, "kotlin");
        #[cfg(feature = "lang-java")]
        let java_changed = verified.partition_edits(inventory, enabled_mask, PartitionKind::Java, "java");
        #[cfg(feature = "lang-cpp")]
        let cpp_sources_changed = verified.partition_edits(inventory, enabled_mask, PartitionKind::Cpp, "cpp");
        #[cfg(feature = "lang-c")]
        let c_sources_changed = verified.partition_edits(inventory, enabled_mask, PartitionKind::C, "c");
        #[cfg(feature = "lang-go")]
        let go_sources_changed = verified.partition_edits(inventory, enabled_mask, PartitionKind::Go, "go");
        #[cfg(feature = "lang-go")]
        let go_manifests_changed = manifests_changed && verified.manifests_changed(inventory, |path| {
            PartitionKind::for_manifest(path) == Some(PartitionKind::Go)
        });
        #[cfg(feature = "lang-csharp")]
        let csharp_sources_changed = verified.partition_edits(inventory, enabled_mask, PartitionKind::CSharp, "csharp");
        #[cfg(feature = "lang-csharp")]
        let csharp_manifests_changed = manifests_changed && verified.manifests_changed(inventory, |path| {
            PartitionKind::for_manifest(path) == Some(PartitionKind::CSharp)
        });
        // Rows move from the verified spine into exact per-partition spines;
        // each spine keeps its own reservation until the rows are regathered.
        const ROW: usize = std::mem::size_of::<crate::ir_cache::HydratedPartitionFile>();
        let (files, files_spine) = verified.take_files();
        let mut counts = [0usize; crate::workspace_ir::PARTITION_SLOTS];
        for row in &files {
            let kind = PartitionKind::from_cache_name(&row.partition)
                .filter(|kind| kind.is_compiled())
                .ok_or_else(|| crate::ir_cache::IrCacheError::Integrity(format!(
                    "unknown or disabled cached partition '{}'", row.partition,
                )))?;
            counts[kind.slot_idx()] += 1;
        }
        let mut spines: [Option<crate::resource::AdmissionGuard>; crate::workspace_ir::PARTITION_SLOTS] = Default::default();
        for (spine, &count) in spines.iter_mut().zip(&counts) {
            *spine = Some(crate::ir_cache::admit_cache_working_set(&mut governor, "warm-partition-spine", &[(count, ROW)])?);
        }
        let mut partitions: [Vec<crate::ir_cache::HydratedPartitionFile>; crate::workspace_ir::PARTITION_SLOTS] =
            std::array::from_fn(|slot| Vec::with_capacity(counts[slot]));
        for row in files {
            let slot = PartitionKind::from_cache_name(&row.partition).expect("classified cached partition").slot_idx();
            partitions[slot].push(row);
        }
        drop(files_spine);
        #[allow(unused_macros)]
        macro_rules! edit_spine {
            ($batches:expr, $gov:expr, $kind:expr) => {
                crate::ir_cache::admit_cache_working_set($gov, "warm-partition-spine", &[(
                    crate::ir_cache::partition_row_capacity($batches, $kind), ROW,
                )])?
            };
        }
        #[allow(unused_mut)]
        let mut fingerprints: [String; crate::workspace_ir::PARTITION_SLOTS] = Default::default();
        #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
        {
            fingerprints[PartitionKind::TsJs.slot_idx()] =
                crate::ts_js_ir::compute_effective_ts_js_manifest_fp(verified.manifests());
        }
        #[cfg(feature = "lang-rust")]
        {
            fingerprints[PartitionKind::Rust.slot_idx()] =
                crate::rust_ir::compute_effective_rust_manifest_fp(verified.manifests());
        }
        #[allow(unused_mut)]
        let mut row_limits = [limits; crate::workspace_ir::PARTITION_SLOTS];
        let cached = if bind_legacy_community {
            let previous = assemble_cached_v2_graph(
                &partitions, &row_limits, &fingerprints, &mut governor,
            )?;
            let projection = crate::leiden::project_compact_graph(&previous, &mut governor).map_err(|error| {
                match error {
                    crate::leiden::CompactLeidenError::Resource(error) => CompactCacheLoadError::Resource(error),
                    other => crate::ir_cache::IrCacheError::Integrity(other.to_string()).into(),
                }
            })?;
            verified.community_state(limits, Some(&mut governor), |keys| {
                projection.matches_node_keys(&previous, keys).then(|| projection.struct_edges_blake3())
            })
        } else {
            // Current-format community state is decoded after the partition
            // build, so its admission does not overlap re-resolution.
            None
        };
        #[cfg(feature = "lang-python")]
        let python_rows = &mut partitions[PartitionKind::Python.slot_idx()];
        #[cfg(any(feature = "lang-python", feature = "lang-swift", feature = "lang-typescript",
            feature = "lang-javascript", feature = "lang-rust", feature = "lang-bash", feature = "lang-kotlin", feature = "lang-java", feature = "lang-cpp", feature = "lang-c", feature = "lang-go", feature = "lang-csharp"))]
        let batches = SourceBatches::open(root, inventory, enabled_mask)?;
        #[allow(unused_mut)]
        let (mut parsed, mut resolved) = (0, 0);

        #[cfg(feature = "lang-python")]
        if python_changed {
            let previous = crate::python_ir::hydrate_cached_python(python_rows, limits, &mut governor)?;
            let next_spine = edit_spine!(&batches, &mut governor, PartitionKind::Python);
            let (p, r) = crate::python_ir::resolve_cached_edits(
                python_rows, &batches, &previous.dependencies, limits, &mut governor,
            )?;
            spines[PartitionKind::Python.slot_idx()] = Some(next_spine);
            if partitions[PartitionKind::Python.slot_idx()].capacity() > crate::ir_cache::partition_row_capacity(&batches, PartitionKind::Python) {
                return Err(crate::ir_cache::IrCacheError::Integrity("warm Python row spine grew beyond its admission".into()).into());
            }
            parsed += p;
            resolved += r;
            row_limits[PartitionKind::Python.slot_idx()] = fresh_rows;
        }
        #[cfg(feature = "lang-swift")]
        {
            let swift_rows = &mut partitions[PartitionKind::Swift.slot_idx()];
            let previous = crate::swift_ir::hydrate_cached_swift(swift_rows, limits, &mut governor)?;
            drop(previous);
            let next_spine = edit_spine!(&batches, &mut governor, PartitionKind::Swift);
            let p = crate::swift_ir::resolve_cached_swift_edits(swift_rows, &batches, &mut governor)?;
            spines[PartitionKind::Swift.slot_idx()] = Some(next_spine);
            if partitions[PartitionKind::Swift.slot_idx()].capacity() > crate::ir_cache::partition_row_capacity(&batches, PartitionKind::Swift) {
                return Err(crate::ir_cache::IrCacheError::Integrity("warm Swift row spine grew beyond its admission".into()).into());
            }
            parsed += p;
            resolved += p;
            row_limits[PartitionKind::Swift.slot_idx()] = fresh_rows;
        }

        #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
        if ts_js_changed {
            let next_spine = edit_spine!(&batches, &mut governor, PartitionKind::TsJs);
            let (p, r, fingerprint) = crate::ts_js_ir::resolve_cached_ts_js_edits(
                &mut partitions[PartitionKind::TsJs.slot_idx()], &batches, verified.manifests(),
                limits, &mut governor,
            )?;
            spines[PartitionKind::TsJs.slot_idx()] = Some(next_spine);
            if partitions[PartitionKind::TsJs.slot_idx()].capacity() > crate::ir_cache::partition_row_capacity(&batches, PartitionKind::TsJs) {
                return Err(crate::ir_cache::IrCacheError::Integrity("warm TsJs row spine grew beyond its admission".into()).into());
            }
            parsed += p;
            resolved += r;
            fingerprints[PartitionKind::TsJs.slot_idx()] = fingerprint;
            row_limits[PartitionKind::TsJs.slot_idx()] = fresh_rows;
        }

        #[cfg(feature = "lang-rust")]
        if rust_changed {
            let next_spine = edit_spine!(&batches, &mut governor, PartitionKind::Rust);
            let (p, r, fingerprint) = crate::rust_ir::resolve_cached_rust_edits(
                &mut partitions[PartitionKind::Rust.slot_idx()], &batches, verified.manifests(),
                limits, &mut governor,
            )?;
            spines[PartitionKind::Rust.slot_idx()] = Some(next_spine);
            if partitions[PartitionKind::Rust.slot_idx()].capacity() > crate::ir_cache::partition_row_capacity(&batches, PartitionKind::Rust) {
                return Err(crate::ir_cache::IrCacheError::Integrity("warm Rust row spine grew beyond its admission".into()).into());
            }
            parsed += p;
            resolved += r;
            fingerprints[PartitionKind::Rust.slot_idx()] = fingerprint;
            row_limits[PartitionKind::Rust.slot_idx()] = fresh_rows;
        }

        #[cfg(feature = "lang-bash")]
        if bash_changed {
            let next_spine = edit_spine!(&batches, &mut governor, PartitionKind::Bash);
            let (p, r) = crate::bash_ir::resolve_cached_bash_edits(
                &mut partitions[PartitionKind::Bash.slot_idx()], &batches, limits, &mut governor,
            )?;
            spines[PartitionKind::Bash.slot_idx()] = Some(next_spine);
            if partitions[PartitionKind::Bash.slot_idx()].capacity() > crate::ir_cache::partition_row_capacity(&batches, PartitionKind::Bash) {
                return Err(crate::ir_cache::IrCacheError::Integrity("warm Bash row spine grew beyond its admission".into()).into());
            }
            parsed += p;
            resolved += r;
            row_limits[PartitionKind::Bash.slot_idx()] = fresh_rows;
        }
        #[cfg(feature = "lang-kotlin")]
        {
            let kotlin = &mut partitions[PartitionKind::Kotlin.slot_idx()];
            let inventory_changed = if let Some(first) = kotlin.first() {
                !crate::kotlin_ir::cached_kotlin_inventory_matches(first, &inventory.kotlin_inventory, &mut governor)?
            } else {
                false
            };
            if kotlin_sources_changed || inventory_changed {
                let next_spine = edit_spine!(&batches, &mut governor, PartitionKind::Kotlin);
                let (p, r) = crate::kotlin_ir::resolve_cached_kotlin_edits(kotlin, &batches, limits, &mut governor)?;
                spines[PartitionKind::Kotlin.slot_idx()] = Some(next_spine);
                if partitions[PartitionKind::Kotlin.slot_idx()].capacity() > crate::ir_cache::partition_row_capacity(&batches, PartitionKind::Kotlin) {
                    return Err(crate::ir_cache::IrCacheError::Integrity("warm Kotlin row spine grew beyond its admission".into()).into());
                }
                parsed += p;
                resolved += r;
                row_limits[PartitionKind::Kotlin.slot_idx()] = fresh_rows;
            }
        }
        #[cfg(feature = "lang-java")]
        if java_changed {
            let next_spine = edit_spine!(&batches, &mut governor, PartitionKind::Java);
            let (p, r) = crate::java_ir::resolve_cached_java_edits(
                &mut partitions[PartitionKind::Java.slot_idx()], &batches, limits, &mut governor,
            )?;
            spines[PartitionKind::Java.slot_idx()] = Some(next_spine);
            if partitions[PartitionKind::Java.slot_idx()].capacity() > crate::ir_cache::partition_row_capacity(&batches, PartitionKind::Java) {
                return Err(crate::ir_cache::IrCacheError::Integrity("warm Java row spine grew beyond its admission".into()).into());
            }
            parsed += p;
            resolved += r;
            row_limits[PartitionKind::Java.slot_idx()] = fresh_rows;
        }
        #[cfg(feature = "lang-cpp")]
        {
            let cpp = &mut partitions[PartitionKind::Cpp.slot_idx()];
            let inventory_changed = if let Some(first) = cpp.first() {
                !crate::cpp_ir::cached_cpp_inventory_matches(first, &inventory.cpp_rejected_header_paths, &mut governor)?
            } else {
                false
            };
            if cpp_sources_changed || inventory_changed {
                let next_spine = edit_spine!(&batches, &mut governor, PartitionKind::Cpp);
                let (p, r) = crate::cpp_ir::resolve_cached_cpp_edits(cpp, &batches, limits, &mut governor)?;
                spines[PartitionKind::Cpp.slot_idx()] = Some(next_spine);
                if partitions[PartitionKind::Cpp.slot_idx()].capacity() > crate::ir_cache::partition_row_capacity(&batches, PartitionKind::Cpp) {
                    return Err(crate::ir_cache::IrCacheError::Integrity("warm Cpp row spine grew beyond its admission".into()).into());
                }
                parsed += p;
                resolved += r;
                row_limits[PartitionKind::Cpp.slot_idx()] = fresh_rows;
            }
        }
        #[cfg(feature = "lang-c")]
        {
            let c = &mut partitions[PartitionKind::C.slot_idx()];
            let inventory_changed = if let Some(first) = c.first() {
                !crate::c_ir::cached_c_inventory_matches(first, &inventory.c_rejected_header_paths, &mut governor)?
            } else {
                false
            };
            if c_sources_changed || inventory_changed {
                let next_spine = edit_spine!(&batches, &mut governor, PartitionKind::C);
                let (p, r) = crate::c_ir::resolve_cached_c_edits(c, &batches, limits, &mut governor)?;
                spines[PartitionKind::C.slot_idx()] = Some(next_spine);
                if partitions[PartitionKind::C.slot_idx()].capacity() > crate::ir_cache::partition_row_capacity(&batches, PartitionKind::C) {
                    return Err(crate::ir_cache::IrCacheError::Integrity("warm C row spine grew beyond its admission".into()).into());
                }
                parsed += p;
                resolved += r;
                row_limits[PartitionKind::C.slot_idx()] = fresh_rows;
            }
        }
        #[cfg(feature = "lang-go")]
        if go_sources_changed || (go_manifests_changed && !partitions[PartitionKind::Go.slot_idx()].is_empty()) {
            let next_spine = edit_spine!(&batches, &mut governor, PartitionKind::Go);
            let (p, r) = crate::go_ir::resolve_cached_go_edits(
                &mut partitions[PartitionKind::Go.slot_idx()], &batches, go_manifests_changed, limits, &mut governor,
            )?;
            spines[PartitionKind::Go.slot_idx()] = Some(next_spine);
            if partitions[PartitionKind::Go.slot_idx()].capacity() > crate::ir_cache::partition_row_capacity(&batches, PartitionKind::Go) {
                return Err(crate::ir_cache::IrCacheError::Integrity("warm Go row spine grew beyond its admission".into()).into());
            }
            parsed += p;
            resolved += r;
            row_limits[PartitionKind::Go.slot_idx()] = fresh_rows;
        }
        #[cfg(feature = "lang-csharp")]
        if csharp_sources_changed || (csharp_manifests_changed && !partitions[PartitionKind::CSharp.slot_idx()].is_empty()) {
            let next_spine = edit_spine!(&batches, &mut governor, PartitionKind::CSharp);
            let (p, r) = crate::csharp_ir::resolve_cached_csharp_edits(
                &mut partitions[PartitionKind::CSharp.slot_idx()], &batches, csharp_manifests_changed,
                verified.manifests(), limits, &mut governor,
            )?;
            spines[PartitionKind::CSharp.slot_idx()] = Some(next_spine);
            if partitions[PartitionKind::CSharp.slot_idx()].capacity() > crate::ir_cache::partition_row_capacity(&batches, PartitionKind::CSharp) {
                return Err(crate::ir_cache::IrCacheError::Integrity("warm CSharp row spine grew beyond its admission".into()).into());
            }
            parsed += p;
            resolved += r;
            row_limits[PartitionKind::CSharp.slot_idx()] = fresh_rows;
        }
        let store = assemble_cached_v2_graph(
            &partitions, &row_limits, &fingerprints, &mut governor,
        )?;
        let total = partitions.iter().map(Vec::len).sum::<usize>();
        let regathered = crate::ir_cache::admit_cache_working_set(&mut governor, "warm-partition-spine", &[(total, ROW)])?;
        let mut files = Vec::with_capacity(total);
        for partition in partitions {
            files.extend(partition);
        }
        drop(spines);
        verified.restore_files(files, regathered);
        Ok((store, parsed, resolved, cached))
    })();
    let (store, parsed, resolved, cached_with_guard) = match build {
        Ok(result) => result,
        Err(CompactCacheLoadError::Scan(error)) => return Err(error.into()),
        Err(CompactCacheLoadError::Resource(error)) => {
            let single_admissible = matches!(
                &error,
                crate::resource::ResourceBudgetError::WorkingBudgetExceeded {
                    requested_bytes,
                    limit_bytes,
                    ..
                } if *requested_bytes <= *limit_bytes
            );
            if single_admissible {
                let (outcome, resets) = IrCache::reject_verified_compact_cache(
                    verified,
                    layout,
                    guard,
                    limits,
                    crate::ir_cache::IrCacheError::CapExceeded(error.to_string()),
                )?;
                cache_stats.load_outcome = outcome;
                cache_stats.reset_count = resets;
                return Ok(None);
            }
            return Err(error.into());
        }
        Err(CompactCacheLoadError::Cache(error)) => {
            let (outcome, resets) = IrCache::reject_verified_compact_cache(verified, layout, guard, limits, error)?;
            cache_stats.load_outcome = outcome;
            cache_stats.reset_count = resets;
            return Ok(None);
        }
    };
    let cached_with_guard = match cached_with_guard {
        Some(cached) => Some(cached),
        None if !bind_legacy_community => verified.community_state(limits, Some(&mut governor), |_| None),
        None => None,
    };
    let (manifests, files, verified_guard) = verified.into_exported_rows();
    let staged = match StagedV2Rows::new(&mut governor) {
        Ok(mut rows) => match files.into_iter().try_for_each(|(file, row_guard)| {
            let res = rows.push(file, limits, &mut governor);
            drop(row_guard);
            res
        }) {
            Ok(()) if manifests_changed => {
                drop(manifests);
                collect_v2_manifests(root, inventory, &mut rows, limits, &mut governor)?
                    .map(|manifests| (rows, manifests))
            }
            Ok(()) => Ok((rows, manifests)),
            Err(skip) => Err(skip),
        },
        Err(skip) => Err(skip),
    };
    drop(verified_guard);
    sample_compact_publication(&mut governor, "compact-publication-built")?;
    cache_stats.cache_hits = store.files.len().saturating_sub(parsed) as u64;
    cache_stats.cache_misses = parsed as u64;
    cache_stats.files_reparsed = parsed as u64;
    cache_stats.files_reresolved = resolved as u64;
    // The decoded community state travels with its hydration admission; a
    // reusing decision takes both instead of cloning the state.
    lower_compact_publication(
        store, &mut governor, meta, Some(staged), cached_with_guard, community_policy, cache_stats,
    ).map(Some)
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
                let inventory = match crate::scanner::scan_workspace_inventory_with_options(
                    worktree_root, &ScanHooks::default(), scan_opts,
                ) {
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
                        if manifest_matches_for_reuse(em, &inventory.digest)
                            // SAFETY: published snapshots are immutable `0400` files in the
                            // private managed layout and the build lock is held; the mapping
                            // lives only for the duration of validation.
                            && unsafe { crate::mmap_view::validate_manifest_snapshot_anchored(&anchored, em) }.is_ok()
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

                let pre_digest = inventory.digest.clone();
                let meta = CsrHeaderMetadata {
                    generation_id: next_gen,
                    git_oid_len: pre_digest.git_oid_len,
                    git_head_oid: pre_digest.git_head_oid,
                    dirty_sig: pre_digest.dirty_sig,
                    built_at_unix: 0,
                };
                let mut cache_stats = PublishCacheStats::default();
                let mut warm_governor =
                    crate::resource::ResourceGovernor::new(publication_budget_config()).for_dirty_overlay();
                let (verified, load_outcome, reset_count) =
                    if attempts == 1 && cache_policy == CachePolicy::Enabled {
                        IrCache::load_verified_v2(
                            &layout, &_guard, &compat_key, cache_limits, cache_policy, Some(&mut warm_governor),
                        )?
                    } else {
                        (None, CacheLoadOutcome::Bypassed, 0)
                    };
                cache_stats.load_outcome = load_outcome;
                cache_stats.reset_count = reset_count;

                let compact_warm = match verified {
                    Some(cache) => compile_compact_warm_v2(
                        cache, &inventory, worktree_root, scan_opts.enabled_langs_mask, &layout, &_guard,
                        cache_limits, meta, community_policy, warm_governor, &mut cache_stats,
                    ),
                    None => {
                        drop(warm_governor);
                        Ok(None)
                    }
                };
                let compiled = match compact_warm {
                    Ok(Some(compiled)) => Ok(compiled),
                    Ok(None) => compile_bounded_publication(
                        worktree_root, inventory, scan_opts, meta,
                        (cache_policy == CachePolicy::Enabled).then_some(cache_limits),
                        community_policy, &mut cache_stats,
                    ),
                    Err(error) => Err(error),
                };
                let (snapshot, cache_source) = match compiled {
                    Err(PublishError::Scan(SnapshotScanError::ConcurrentMutation { .. }))
                        if attempts < max_attempts => continue,
                    Err(PublishError::Scan(SnapshotScanError::ConcurrentMutation { .. })) => {
                        return Err(PublishError::WorktreeMutatedDuringBuild { attempts });
                    }
                    result => result?,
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
                // Mapped validation of the anchored descriptor: no owned snapshot copy.
                // SAFETY: the `.tmp` was written by this publisher, is `0400`, its inode was
                // re-verified above, it lives in the private managed layout, and the worktree
                // build lock is held until rename; the mapping ends with this call.
                let validated = unsafe {
                    crate::mmap_view::validate_snapshot_file_mapped(&read_file, read_meta.len(), MAX_SNAPSHOT_BYTES, None)
                };
                drop(read_file);
                if let Err(e) = validated {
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
                        match cache_source {
                            Ok(mut source) => {
                                let mut persist_gov =
                                    crate::resource::ResourceGovernor::new(publication_budget_config())
                                        .for_dirty_overlay();
                                match IrCache::persist_v2_rows_with_stats(
                                    &layout,
                                    &_guard,
                                    &compat_key,
                                    std::iter::from_fn(|| source.rows.files.pop()),
                                    &source.manifests,
                                    next_gen,
                                    &manifest.dirty_sig_hex,
                                    Some(&source.communities),
                                    cache_limits,
                                    cache_stats.reset_count > 0,
                                    Some(&mut persist_gov),
                                ) {
                                Ok((write_status, delta_stats)) => {
                                    cache_stats.write_status = write_status;
                                    if let Some(st) = delta_stats {
                                        cache_stats.wal_checkpoint_busy = st.wal_checkpoint_busy;
                                        cache_stats.wal_checkpoint_log = st.wal_checkpoint_log;
                                        cache_stats.wal_checkpoint_checkpointed =
                                            st.wal_checkpoint_checkpointed;
                                        cache_stats.wal_checkpoint_error = st.wal_checkpoint_error;
                                    }
                                }
                                Err(error) => {
                                    cache_stats.write_status = CacheWriteStatus::FailedSkipped {
                                        reason: error.to_string(),
                                    };
                                }
                            }
                            }
                            Err(skip) => {
                                cache_stats.write_status = skip.into_write_status();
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
    use crate::csr::OwnedCsrView;
    use crate::csr::CsrGraphSnapshot;
    #[cfg(any(feature = "lang-rust", feature = "lang-java"))]
    use crate::GraphIndexView;
    use std::os::unix::fs::symlink;

    #[cfg(all(feature = "lang-python", feature = "compact-test-support"))]
    #[test]
    fn unchanged_python_v2_rebuild_uses_compact_resolved_records() {
        let root = tempfile::tempdir().unwrap();
        let graphs = tempfile::tempdir().unwrap();
        fs::write(root.path().join("provider.py"), "def ready():\n    return 1\n").unwrap();
        fs::write(root.path().join("consumer.py"), "from provider import ready\nimport absent\nready()\n").unwrap();
        let publish = || GraphPublisher::publish_worktree_with_community_policy(
            root.path(), graphs.path(), &PublishOptions::default(), CommunityPolicy::ForceRecompute,
        ).unwrap();
        let snapshot = |result: PublishResult| {
            let PublishOutcome::Published { manifest, .. } = result.outcome else {
                panic!("force recompute must publish a generation");
            };
            let layout = GraphPublisher::layout_for_worktree(root.path(), graphs.path()).unwrap();
            let bytes = fs::read(layout.worktree_dir.join(manifest.snapshot_file)).unwrap();
            let view = OwnedCsrView::from_bytes(&bytes).unwrap();
            let mut snap = rkyv::deserialize::<CsrGraphSnapshot, rkyv::rancor::Error>(view.archived()).unwrap();
            snap.header.generation_id = 0;
            snap.header.built_at_unix = 0;
            snap.header.header_checksum = [0; 8];
            snap.header.payload_blake3 = [0; 32];
            snap
        };
        let cold = publish();
        assert_eq!(cold.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
        assert_eq!(cold.cache_stats.write_status, CacheWriteStatus::Written);
        let cold = snapshot(cold);
        let (warm, observations) = observe_compact_publication_for_test(publish);
        assert!(observations.iter().any(|(phase, _)| *phase == "compact-publication-built"));
        assert_eq!(warm.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(warm.cache_stats.cache_hits, 2);
        assert_eq!(warm.cache_stats.files_reparsed, 0);
        assert_eq!(warm.cache_stats.files_reresolved, 0);
        assert_eq!(warm.cache_stats.write_status, CacheWriteStatus::Written);
        assert_eq!(cold, snapshot(warm));

        fs::write(root.path().join("provider.py"), "def ready():\n    return 2\n").unwrap();
        let (edited, observations) = observe_compact_publication_for_test(publish);
        assert!(observations.iter().any(|(phase, _)| *phase == "compact-publication-built"));
        assert_eq!(edited.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(edited.cache_stats.cache_hits, 1);
        assert_eq!(edited.cache_stats.cache_misses, 1);
        assert_eq!(edited.cache_stats.files_reparsed, 1);
        assert_eq!(edited.cache_stats.files_reresolved, 2);
        assert_eq!(edited.cache_stats.write_status, CacheWriteStatus::Written);
    }

    #[cfg(all(feature = "lang-python", feature = "compact-test-support"))]
    #[test]
    fn compact_v2_cache_row_cap_skips_only_the_cache_write() {
        let root = tempfile::tempdir().unwrap();
        let graphs = tempfile::tempdir().unwrap();
        fs::write(root.path().join("a.py"), "def a():\n    return 1\n").unwrap();
        fs::write(root.path().join("b.py"), "from a import a\na()\n").unwrap();
        let limits = IrCacheLimits { max_cached_files: 1, ..Default::default() };
        let publish = GraphPublisher::publish_worktree_with_cache_options(
            root.path(), graphs.path(), &PublishOptions::default(), &mut PublishHooks::default(),
            ScanOptions::default(), CachePolicy::Enabled, limits,
        ).unwrap();
        assert!(matches!(publish.cache_stats.write_status, CacheWriteStatus::QuotaExceededSkipped { .. }));
        let PublishOutcome::Published { manifest, .. } = publish.outcome else {
            panic!("cache cap should preserve graph publication");
        };
        assert_eq!(manifest.file_count, 2);
        assert_eq!(publish.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
        let layout = GraphPublisher::layout_for_worktree(root.path(), graphs.path()).unwrap();
        assert!(!layout.ir_cache_file.exists());
        let bytes = fs::read(layout.worktree_dir.join(manifest.snapshot_file)).unwrap();
        OwnedCsrView::from_bytes(&bytes).unwrap();
    }

    #[cfg(all(feature = "lang-swift", feature = "compact-test-support"))]
    #[test]
    fn swift_v2_warm_publication_reuses_unchanged_file_resolution() {
        let root = tempfile::tempdir().unwrap();
        let graphs = tempfile::tempdir().unwrap();
        fs::write(root.path().join("A.swift"), "func alpha() -> Int { 1 }\n").unwrap();
        fs::write(root.path().join("B.swift"), "func beta() -> Int { 2 }\n").unwrap();
        let publish = || GraphPublisher::publish_worktree(
            root.path(), graphs.path(), &PublishOptions::default(),
        ).unwrap();
        let cold = publish();
        assert_eq!(cold.cache_stats.write_status, CacheWriteStatus::Written);
        fs::write(root.path().join("A.swift"), "func alpha() -> Int { 3 }\n").unwrap();
        let (warm, observations) = observe_compact_publication_for_test(publish);
        assert!(observations.iter().any(|(phase, _)| *phase == "compact-publication-built"));
        assert_eq!(warm.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(warm.cache_stats.cache_hits, 1);
        assert_eq!(warm.cache_stats.files_reparsed, 1);
        assert_eq!(warm.cache_stats.files_reresolved, 1);
        assert_eq!(warm.cache_stats.write_status, CacheWriteStatus::Written);
    }

    #[cfg(all(feature = "lang-python", feature = "lang-swift", feature = "compact-test-support"))]
    #[test]
    fn compact_v2_reuses_mixed_python_swift_cache_after_provider_move() {
        let root = tempfile::tempdir().unwrap();
        let graphs = tempfile::tempdir().unwrap();
        fs::write(root.path().join("provider.py"), "def ready():\n    return 1\n").unwrap();
        fs::write(root.path().join("consumer.py"), "from provider import ready\nready()\n").unwrap();
        fs::write(root.path().join("App.swift"), "func alpha() -> Int { 1 }\n").unwrap();
        let publish = || GraphPublisher::publish_worktree(
            root.path(), graphs.path(), &PublishOptions::default(),
        ).unwrap();
        assert_eq!(publish().cache_stats.write_status, CacheWriteStatus::Written);
        fs::create_dir(root.path().join("src")).unwrap();
        fs::rename(root.path().join("provider.py"), root.path().join("src/provider.py")).unwrap();
        let (warm, trace) = observe_compact_publication_for_test(publish);
        assert!(trace.iter().any(|(phase, _)| *phase == "compact-publication-built"));
        assert_eq!(warm.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(warm.cache_stats.cache_hits, 2);
        assert_eq!(warm.cache_stats.files_reparsed, 1);
        assert_eq!(warm.cache_stats.files_reresolved, 2);
        assert_eq!(warm.cache_stats.write_status, CacheWriteStatus::Written);
    }

    #[cfg(all(feature = "lang-typescript", feature = "lang-rust", feature = "compact-test-support"))]
    #[test]
    fn unchanged_ts_rust_v2_rebuild_reuses_cached_resolution_with_manifests() {
        let root = tempfile::tempdir().unwrap();
        let graphs = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("src")).unwrap();
        for (path, source) in [
            ("tsconfig.json", r#"{"compilerOptions":{"baseUrl":"."}}"#),
            ("Cargo.toml", "[package]\nname = \"warm_fixture\"\nversion = \"0.1.0\"\n"),
            ("src/lib.rs", "pub mod provider;\npub fn run() -> i32 { provider::value() }\n"),
            ("src/provider.rs", "pub fn value() -> i32 { 1 }\n"),
            ("src/app.ts", "import { value } from './provider';\nexport const run = () => value();\n"),
            ("src/provider.ts", "export function value(): number { return 1; }\n"),
        ] {
            fs::write(root.path().join(path), source).unwrap();
        }
        let publish = || GraphPublisher::publish_worktree_with_community_policy(
            root.path(), graphs.path(), &PublishOptions::default(), CommunityPolicy::ForceRecompute,
        ).unwrap();
        let snapshot = |result: PublishResult| {
            let PublishOutcome::Published { manifest, .. } = result.outcome else {
                panic!("force recompute must publish a generation");
            };
            let layout = GraphPublisher::layout_for_worktree(root.path(), graphs.path()).unwrap();
            let bytes = fs::read(layout.worktree_dir.join(manifest.snapshot_file)).unwrap();
            let view = OwnedCsrView::from_bytes(&bytes).unwrap();
            let mut snapshot = rkyv::deserialize::<CsrGraphSnapshot, rkyv::rancor::Error>(view.archived()).unwrap();
            snapshot.header.generation_id = 0;
            snapshot.header.built_at_unix = 0;
            snapshot
        };
        let cold = publish();
        assert_eq!(cold.cache_stats.write_status, CacheWriteStatus::Written);
        let cold = snapshot(cold);
        let (warm, trace) = observe_compact_publication_for_test(publish);
        assert!(trace.iter().any(|(phase, _)| *phase == "compact-publication-built"));
        assert_eq!(warm.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(warm.cache_stats.cache_hits, 4);
        assert_eq!(warm.cache_stats.files_reparsed, 0);
        assert_eq!(warm.cache_stats.files_reresolved, 0);
        assert_eq!(warm.cache_stats.write_status, CacheWriteStatus::Written);
        assert_eq!(cold, snapshot(warm));
    }

    #[cfg(all(feature = "lang-typescript", feature = "compact-test-support"))]
    #[test]
    fn ts_js_v2_provider_move_resolves_only_the_affected_closure() {
        let root = tempfile::tempdir().unwrap();
        let graphs = tempfile::tempdir().unwrap();
        for (path, source) in [
            ("consumer.ts", "import { ready } from './provider';\nexport function run() { return ready(); }"),
            ("provider.ts", "export function ready(): number { return 1; }"),
            ("unrelated.ts", "export function other(): number { return 2; }"),
        ] {
            fs::write(root.path().join(path), source).unwrap();
        }
        let publish = |graphs: &Path| GraphPublisher::publish_worktree_with_community_policy(
            root.path(), graphs, &PublishOptions::default(), CommunityPolicy::ForceRecompute,
        ).unwrap();
        assert_eq!(publish(graphs.path()).cache_stats.write_status, CacheWriteStatus::Written);
        fs::create_dir(root.path().join("provider")).unwrap();
        fs::rename(root.path().join("provider.ts"), root.path().join("provider/index.ts")).unwrap();
        let (warm, trace) = observe_compact_publication_for_test(|| publish(graphs.path()));
        assert!(trace.iter().any(|(phase, _)| *phase == "compact-publication-built"));
        assert_eq!(warm.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(warm.cache_stats.cache_hits, 2);
        assert_eq!(warm.cache_stats.files_reparsed, 1);
        assert_eq!(warm.cache_stats.files_reresolved, 2);
        assert_eq!(warm.cache_stats.write_status, CacheWriteStatus::Written);

        let snapshot = |result: PublishResult, graphs: &Path| {
            let PublishOutcome::Published { manifest, .. } = result.outcome else {
                panic!("force recompute must publish a generation");
            };
            let layout = GraphPublisher::layout_for_worktree(root.path(), graphs).unwrap();
            let bytes = fs::read(layout.worktree_dir.join(manifest.snapshot_file)).unwrap();
            let view = OwnedCsrView::from_bytes(&bytes).unwrap();
            let mut graph = rkyv::deserialize::<CsrGraphSnapshot, rkyv::rancor::Error>(view.archived()).unwrap();
            graph.header.generation_id = 0;
            graph.header.built_at_unix = 0;
            graph
        };
        let cold_graphs = tempfile::tempdir().unwrap();
        assert_eq!(snapshot(warm, graphs.path()), snapshot(publish(cold_graphs.path()), cold_graphs.path()));
    }

    #[cfg(all(feature = "lang-bash", feature = "compact-test-support"))]
    #[test]
    fn unchanged_bash_v2_rebuild_reuses_cached_source_dependencies() {
        let root = tempfile::tempdir().unwrap();
        let graphs = tempfile::tempdir().unwrap();
        fs::write(root.path().join("entry.sh"), r#"#!/bin/bash
source "./helper.sh"
answer
"#).unwrap();
        fs::write(root.path().join("helper.sh"), "#!/bin/bash\nanswer() { echo yes; }\n").unwrap();
        let publish = || GraphPublisher::publish_worktree_with_community_policy(
            root.path(), graphs.path(), &PublishOptions::default(), CommunityPolicy::ForceRecompute,
        ).unwrap();
        let snapshot = |result: PublishResult| {
            let PublishOutcome::Published { manifest, .. } = result.outcome else {
                panic!("force recompute must publish a generation");
            };
            let layout = GraphPublisher::layout_for_worktree(root.path(), graphs.path()).unwrap();
            let bytes = fs::read(layout.worktree_dir.join(manifest.snapshot_file)).unwrap();
            let view = OwnedCsrView::from_bytes(&bytes).unwrap();
            let mut graph = rkyv::deserialize::<CsrGraphSnapshot, rkyv::rancor::Error>(view.archived()).unwrap();
            graph.header.generation_id = 0;
            graph.header.built_at_unix = 0;
            graph
        };
        let cold = publish();
        assert_eq!(cold.cache_stats.write_status, CacheWriteStatus::Written);
        let cold = snapshot(cold);
        let (warm, trace) = observe_compact_publication_for_test(publish);
        assert!(trace.iter().any(|(phase, _)| *phase == "compact-publication-built"));
        assert_eq!(warm.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(warm.cache_stats.cache_hits, 2);
        assert_eq!(warm.cache_stats.files_reparsed, 0);
        assert_eq!(warm.cache_stats.files_reresolved, 0);
        assert_eq!(warm.cache_stats.write_status, CacheWriteStatus::Written);
        assert_eq!(cold, snapshot(warm));
    }

    #[cfg(all(feature = "lang-bash", feature = "compact-test-support"))]
    #[test]
    fn bash_v2_provider_appearance_and_removal_match_legacy_invalidation() {
        use crate::bash_ir::BashGraphBuilder;

        let root = tempfile::tempdir().unwrap();
        let graphs = tempfile::tempdir().unwrap();
        let sources = BTreeMap::from([
            ("entry.bash".to_owned(), br#"source "$(dirname "${BASH_SOURCE[0]}")/helper.bash"
answer
"#.to_vec()),
            ("unrelated.bash".to_owned(), b"other() { echo other; }\n".to_vec()),
        ]);
        for (path, bytes) in &sources {
            fs::write(root.path().join(path), bytes).unwrap();
        }
        let mut legacy = BashGraphBuilder::build_from_sources(&sources);
        let publish = |dir: &Path| GraphPublisher::publish_worktree_with_community_policy(
            root.path(), dir, &PublishOptions::default(), CommunityPolicy::ForceRecompute,
        ).unwrap();
        let snapshot = |result: PublishResult, dir: &Path| {
            let PublishOutcome::Published { manifest, .. } = result.outcome else {
                panic!("force recompute must publish a generation");
            };
            let layout = GraphPublisher::layout_for_worktree(root.path(), dir).unwrap();
            let bytes = fs::read(layout.worktree_dir.join(manifest.snapshot_file)).unwrap();
            let view = OwnedCsrView::from_bytes(&bytes).unwrap();
            let mut graph = rkyv::deserialize::<CsrGraphSnapshot, rkyv::rancor::Error>(view.archived()).unwrap();
            graph.header.generation_id = 0;
            graph.header.built_at_unix = 0;
            graph
        };
        assert_eq!(publish(graphs.path()).cache_stats.write_status, CacheWriteStatus::Written);
        let provider = root.path().join("helper.bash");
        let body = b"answer() { echo ready; }\n";
        for added in [true, false] {
            let mut updates = BTreeMap::new();
            let mut removed = BTreeSet::new();
            if added {
                fs::write(&provider, body).unwrap();
                updates.insert("helper.bash".to_owned(), body.to_vec());
            } else {
                fs::remove_file(&provider).unwrap();
                removed.insert("helper.bash".to_owned());
            }
            let report = legacy.apply_changes(&updates, &removed).unwrap();
            assert!(report.reresolved_files.contains("entry.bash"));
            assert!(!report.reresolved_files.contains("unrelated.bash"));
            let (warm, trace) = observe_compact_publication_for_test(|| publish(graphs.path()));
            assert!(trace.iter().any(|(phase, _)| *phase == "compact-publication-built"));
            assert_eq!(warm.cache_stats.load_outcome, CacheLoadOutcome::Hit);
            assert_eq!(warm.cache_stats.files_reparsed, report.parsed_file_count);
            assert_eq!(warm.cache_stats.files_reresolved, report.resolved_file_count);
            assert_eq!(warm.cache_stats.write_status, CacheWriteStatus::Written);
            let cold = tempfile::tempdir().unwrap();
            assert_eq!(snapshot(warm, graphs.path()), snapshot(publish(cold.path()), cold.path()));
        }
    }

    #[cfg(all(feature = "lang-kotlin", feature = "compact-test-support"))]
    #[test]
    fn kotlin_v2_root_inventory_changes_reuse_parsed_records() {
        use crate::kotlin_ir::KotlinGraphBuilder;
        use crate::scanner::{scan_workspace_inventory_with_options, LANG_MASK_KOTLIN};

        let root = tempfile::tempdir().unwrap();
        let sources = BTreeMap::from([
            ("src/main/kotlin/p/Caller.kt".to_owned(), b"package p\nfun call() = ready()\n".to_vec()),
            ("src/main/kotlin/p/Provider.kt".to_owned(), b"package p\nfun ready() = 1\n".to_vec()),
            ("unrelated/src/main/kotlin/q/Other.kt".to_owned(), b"package q\nfun other() = 2\n".to_vec()),
        ]);
        for (path, bytes) in &sources {
            let path = root.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, bytes).unwrap();
        }
        let scan = ScanOptions { enabled_langs_mask: LANG_MASK_KOTLIN, ..Default::default() };
        let publish = |graphs: &Path| GraphPublisher::publish_worktree_with_full_options(
            root.path(), graphs, &PublishOptions::default(), &mut PublishHooks::default(), scan,
            CachePolicy::Enabled, IrCacheLimits::default(), CommunityPolicy::ForceRecompute,
        ).unwrap();
        let normalize = |result: PublishResult, graphs: &Path| {
            let PublishOutcome::Published { manifest, .. } = result.outcome else {
                panic!("expected a new generation");
            };
            let layout = GraphPublisher::layout_for_worktree(root.path(), graphs).unwrap();
            let bytes = fs::read(layout.worktree_dir.join(manifest.snapshot_file)).unwrap();
            let view = OwnedCsrView::from_bytes(&bytes).unwrap();
            let mut graph = rkyv::deserialize::<CsrGraphSnapshot, rkyv::rancor::Error>(view.archived()).unwrap();
            graph.header.generation_id = 0;
            graph.header.built_at_unix = 0;
            graph
        };
        let previous = tempfile::tempdir().unwrap();
        assert_eq!(publish(previous.path()).cache_stats.write_status, CacheWriteStatus::Written);
        let mut legacy = KotlinGraphBuilder::build_from_sources(&sources);
        let marker = root.path().join("src/main/java/p/Peer.java");
        fs::create_dir_all(marker.parent().unwrap()).unwrap();
        fs::write(&marker, b"package p; class Peer {}\n").unwrap();
        let inventory = scan_workspace_inventory_with_options(root.path(), &ScanHooks::default(), scan)
            .unwrap().kotlin_inventory;
        assert!(inventory.colocated_java_paths.contains("src/main/java/p/Peer.java"));
        let report = legacy.apply_changes_with_inventory(
            &BTreeMap::new(), &BTreeSet::new(), Some(&inventory), |_, _| Ok(()),
        ).unwrap();
        assert_eq!(report.parsed_file_count, 0);
        assert!(report.reresolved_files.contains("src/main/kotlin/p/Caller.kt"));
        assert!(!report.reresolved_files.contains("unrelated/src/main/kotlin/q/Other.kt"));
        let (warm, trace) = observe_compact_publication_for_test(|| publish(previous.path()));
        assert!(trace.iter().any(|(phase, _)| *phase == "compact-publication-built"));
        assert_eq!(warm.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(warm.cache_stats.cache_hits, 3);
        assert_eq!(warm.cache_stats.files_reparsed, report.parsed_file_count);
        assert_eq!(warm.cache_stats.files_reresolved, report.resolved_file_count);
        assert_eq!(warm.cache_stats.write_status, CacheWriteStatus::Written);
        let cold = tempfile::tempdir().unwrap();
        assert_eq!(normalize(warm, previous.path()), normalize(publish(cold.path()), cold.path()));
    }

    #[cfg(all(feature = "lang-java", feature = "compact-test-support"))]
    #[test]
    fn java_v2_edit_uses_grouped_legacy_invalidation_scope() {
        use crate::java_ir::JavaGraphBuilder;

        let root = tempfile::tempdir().unwrap();
        let previous = tempfile::tempdir().unwrap();
        let provider = "src/main/java/p/Provider.java";
        let sources = BTreeMap::from([
            ("src/main/java/p/Caller.java".to_owned(), b"package p; public class Caller { int call() { return new Provider().ready(); } }".to_vec()),
            (provider.to_owned(), b"package p; public class Provider { public int ready() { return 1; } }".to_vec()),
            ("src/main/java/q/Other.java".to_owned(), b"package q; public class Other {}".to_vec()),
        ]);
        for (path, bytes) in &sources {
            let path = root.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, bytes).unwrap();
        }
        let mut legacy = JavaGraphBuilder::build_full_from_map(&sources).unwrap();
        let publish = |graphs: &Path| GraphPublisher::publish_worktree_with_community_policy(
            root.path(), graphs, &PublishOptions::default(), CommunityPolicy::ForceRecompute,
        ).unwrap();
        let normalize = |result: PublishResult, graphs: &Path| {
            let PublishOutcome::Published { manifest, .. } = result.outcome else { panic!("expected a new generation"); };
            let layout = GraphPublisher::layout_for_worktree(root.path(), graphs).unwrap();
            let bytes = fs::read(layout.worktree_dir.join(manifest.snapshot_file)).unwrap();
            let view = OwnedCsrView::from_bytes(&bytes).unwrap();
            let mut graph = rkyv::deserialize::<CsrGraphSnapshot, rkyv::rancor::Error>(view.archived()).unwrap();
            graph.header.generation_id = 0;
            graph.header.built_at_unix = 0;
            graph
        };
        assert_eq!(publish(previous.path()).cache_stats.write_status, CacheWriteStatus::Written);
        for (edit, expected_resolutions) in [
            ("package p; public class Provider { public int ready() { return 2; } }", 1),
            ("package p; public class Provider { public int replacement() { return 2; } }", 2),
        ] {
            fs::write(root.path().join(provider), edit).unwrap();
            let report = legacy.apply_changes(
                &BTreeMap::from([(provider.to_owned(), edit.as_bytes().to_vec())]),
                &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new(),
            ).unwrap();
            assert_eq!(report.resolved_file_count, expected_resolutions);
            let (warm, trace) = observe_compact_publication_for_test(|| publish(previous.path()));
            assert!(trace.iter().any(|(phase, _)| *phase == "compact-publication-built"));
            assert_eq!(warm.cache_stats.load_outcome, CacheLoadOutcome::Hit);
            assert_eq!(warm.cache_stats.files_reparsed, report.parsed_file_count);
            assert_eq!(warm.cache_stats.files_reresolved, report.resolved_file_count);
            assert_eq!(warm.cache_stats.write_status, CacheWriteStatus::Written);
            let cold = tempfile::tempdir().unwrap();
            assert_eq!(normalize(warm, previous.path()), normalize(publish(cold.path()), cold.path()));
        }
    }

    #[cfg(all(feature = "lang-c", feature = "lang-cpp", feature = "compact-test-support"))]
    #[test]
    fn c_and_cpp_v2_header_edits_reuse_unchanged_parsed_records() {
        let root = tempfile::tempdir().unwrap();
        let previous = tempfile::tempdir().unwrap();
        let sources = [
            ("c/value.h", "#pragma once\nstatic int value(void) { return 1; }\n"),
            ("c/main.c", "#include \"value.h\"\nint use(void) { return value(); }\n"),
            ("cpp/value.hpp", "#pragma once\ninline int value() { return 1; }\n"),
            ("cpp/main.cpp", "#include \"value.hpp\"\nint use() { return value(); }\n"),
        ];
        for (path, contents) in sources {
            let path = root.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, contents).unwrap();
        }
        let publish = |graphs: &Path| GraphPublisher::publish_worktree_with_community_policy(
            root.path(), graphs, &PublishOptions::default(), CommunityPolicy::ForceRecompute,
        ).unwrap();
        let normalize = |result: PublishResult, graphs: &Path| {
            let PublishOutcome::Published { manifest, .. } = result.outcome else { panic!("expected a new generation"); };
            let layout = GraphPublisher::layout_for_worktree(root.path(), graphs).unwrap();
            let bytes = fs::read(layout.worktree_dir.join(manifest.snapshot_file)).unwrap();
            let view = OwnedCsrView::from_bytes(&bytes).unwrap();
            let mut graph = rkyv::deserialize::<CsrGraphSnapshot, rkyv::rancor::Error>(view.archived()).unwrap();
            graph.header.generation_id = 0;
            graph.header.built_at_unix = 0;
            graph
        };
        assert_eq!(publish(previous.path()).cache_stats.write_status, CacheWriteStatus::Written);
        fs::write(root.path().join("c/value.h"), "#pragma once\nstatic int value(void) { return 2; }\n").unwrap();
        fs::write(root.path().join("cpp/value.hpp"), "#pragma once\ninline int value() { return 2; }\n").unwrap();
        let (warm, trace) = observe_compact_publication_for_test(|| publish(previous.path()));
        assert!(trace.iter().any(|(phase, _)| *phase == "compact-publication-built"));
        assert_eq!(warm.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(warm.cache_stats.files_reparsed, 2);
        assert_eq!(warm.cache_stats.files_reresolved, 4);
        assert_eq!(warm.cache_stats.write_status, CacheWriteStatus::Written);
        let cold = tempfile::tempdir().unwrap();
        assert_eq!(normalize(warm, previous.path()), normalize(publish(cold.path()), cold.path()));
    }

    #[cfg(all(feature = "lang-go", feature = "compact-test-support"))]
    #[test]
    fn go_v2_waiter_wakes_on_provider_move_and_reuses_parses_on_manifest_edit() {
        use crate::go_ir::GoGraphBuilder;

        let root = tempfile::tempdir().unwrap();
        let previous = tempfile::tempdir().unwrap();
        let provider = b"package wanted\nfunc Ready() int { return 7 }\n";
        let sources = BTreeMap::from([
            ("other/provider.go".to_owned(), provider.to_vec()),
            ("entry.go".to_owned(), b"package demo\nimport \"example.test/m/wanted\"\nfunc Check() int { return wanted.Ready() }\n".to_vec()),
            ("unrelated/other.go".to_owned(), b"package unrelated\nfunc Other() int { return 2 }\n".to_vec()),
        ]);
        let manifests = BTreeMap::from([("go.mod".to_owned(), b"module example.test/m\n\ngo 1.22\n".to_vec())]);
        for (path, bytes) in sources.iter().chain(&manifests) {
            let path = root.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, bytes).unwrap();
        }
        let mut legacy = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
        let publish = |graphs: &Path| GraphPublisher::publish_worktree_with_community_policy(
            root.path(), graphs, &PublishOptions::default(), CommunityPolicy::ForceRecompute,
        ).unwrap();
        let normalize = |result: PublishResult, graphs: &Path| {
            let PublishOutcome::Published { manifest, .. } = result.outcome else { panic!("expected a new generation"); };
            let layout = GraphPublisher::layout_for_worktree(root.path(), graphs).unwrap();
            let bytes = fs::read(layout.worktree_dir.join(manifest.snapshot_file)).unwrap();
            let view = OwnedCsrView::from_bytes(&bytes).unwrap();
            let mut graph = rkyv::deserialize::<CsrGraphSnapshot, rkyv::rancor::Error>(view.archived()).unwrap();
            graph.header.generation_id = 0;
            graph.header.built_at_unix = 0;
            graph
        };
        assert_eq!(publish(previous.path()).cache_stats.write_status, CacheWriteStatus::Written);
        fs::create_dir(root.path().join("wanted")).unwrap();
        fs::rename(root.path().join("other/provider.go"), root.path().join("wanted/provider.go")).unwrap();
        let check = |report: crate::ir::IncrementalUpdateReport| {
            let (warm, trace) = observe_compact_publication_for_test(|| publish(previous.path()));
            assert!(trace.iter().any(|(phase, _)| *phase == "compact-publication-built"));
            assert_eq!(warm.cache_stats.load_outcome, CacheLoadOutcome::Hit);
            assert_eq!(warm.cache_stats.files_reparsed, report.parsed_file_count);
            assert_eq!(warm.cache_stats.files_reresolved, report.resolved_file_count);
            assert_eq!(warm.cache_stats.write_status, CacheWriteStatus::Written);
            let cold = tempfile::tempdir().unwrap();
            assert_eq!(normalize(warm, previous.path()), normalize(publish(cold.path()), cold.path()));
        };
        let report = legacy.apply_changes(
            &BTreeMap::from([("wanted/provider.go".to_owned(), provider.to_vec())]),
            &BTreeSet::from(["other/provider.go".to_owned()]), &BTreeMap::new(), &BTreeSet::new(),
        ).unwrap();
        assert!(report.reresolved_files.contains("entry.go"));
        assert!(!report.reresolved_files.contains("unrelated/other.go"));
        check(report);

        let manifest = b"module example.test/renamed\n\ngo 1.22\n";
        fs::write(root.path().join("go.mod"), manifest).unwrap();
        let report = legacy.apply_changes(
            &BTreeMap::new(), &BTreeSet::new(),
            &BTreeMap::from([("go.mod".to_owned(), manifest.to_vec())]), &BTreeSet::new(),
        ).unwrap();
        assert_eq!(report.parsed_file_count, 0);
        assert_eq!(report.resolved_file_count, 3);
        check(report);
    }

    #[cfg(all(feature = "lang-csharp", feature = "compact-test-support"))]
    #[test]
    fn csharp_v2_project_edits_preserve_exact_invalidation_and_csr() {
        use crate::csharp_ir::CSharpGraphBuilder;

        let root = tempfile::tempdir().unwrap();
        let prior = tempfile::tempdir().unwrap();
        let provider = "lib/Api.cs";
        let project = "app/App.csproj";
        let sources = BTreeMap::from([
            (provider.to_owned(), b"namespace Lib; public class Api { public static int Ready() => 1; }".to_vec()),
            ("app/Caller.cs".to_owned(), b"using Lib; public class Caller { public static int Go() => Api.Ready(); }".to_vec()),
            ("other/Other.cs".to_owned(), b"public class Other {}".to_vec()),
        ]);
        let project_file = br#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><ProjectReference Include="../lib/Lib.csproj" /></ItemGroup></Project>"#;
        let plain_project = br#"<Project Sdk="Microsoft.NET.Sdk" />"#;
        let manifests = BTreeMap::from([
            (project.to_owned(), project_file.to_vec()),
            ("lib/Lib.csproj".to_owned(), plain_project.to_vec()),
            ("other/Other.csproj".to_owned(), plain_project.to_vec()),
        ]);
        for (path, bytes) in sources.iter().chain(&manifests) {
            let path = root.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, bytes).unwrap();
        }
        let mut legacy = CSharpGraphBuilder::build_from_sources_and_manifests(&sources, &manifests);
        let publish = |graphs: &Path| GraphPublisher::publish_worktree_with_community_policy(
            root.path(), graphs, &PublishOptions::default(), CommunityPolicy::ForceRecompute,
        ).unwrap();
        let normalize = |result: PublishResult, graphs: &Path| {
            let PublishOutcome::Published { manifest, .. } = result.outcome else { panic!("expected a new generation"); };
            let layout = GraphPublisher::layout_for_worktree(root.path(), graphs).unwrap();
            let bytes = fs::read(layout.worktree_dir.join(manifest.snapshot_file)).unwrap();
            let view = OwnedCsrView::from_bytes(&bytes).unwrap();
            let mut graph = rkyv::deserialize::<CsrGraphSnapshot, rkyv::rancor::Error>(view.archived()).unwrap();
            graph.header.generation_id = 0;
            graph.header.built_at_unix = 0;
            graph
        };
        assert_eq!(publish(prior.path()).cache_stats.write_status, CacheWriteStatus::Written);
        let check = |report: crate::ir::IncrementalUpdateReport| {
            let (warm, trace) = observe_compact_publication_for_test(|| publish(prior.path()));
            assert!(trace.iter().any(|(phase, _)| *phase == "compact-publication-built"));
            assert_eq!(warm.cache_stats.load_outcome, CacheLoadOutcome::Hit);
            assert_eq!(warm.cache_stats.files_reparsed, report.parsed_file_count);
            assert_eq!(warm.cache_stats.files_reresolved, report.resolved_file_count);
            assert_eq!(warm.cache_stats.write_status, CacheWriteStatus::Written);
            let cold = tempfile::tempdir().unwrap();
            assert_eq!(normalize(warm, prior.path()), normalize(publish(cold.path()), cold.path()));
        };
        let edit = b"namespace Lib; public class Api { public static int Ready() => 2; }";
        fs::write(root.path().join(provider), edit).unwrap();
        let report = legacy.apply_changes(
            &BTreeMap::from([(provider.to_owned(), edit.to_vec())]),
            &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new(),
        ).unwrap();
        assert_eq!(report.parsed_file_count, 1);
        assert_eq!(report.resolved_file_count, 1);
        check(report);

        fs::write(root.path().join(project), plain_project).unwrap();
        let report = legacy.apply_changes(
            &BTreeMap::new(), &BTreeSet::new(),
            &BTreeMap::from([(project.to_owned(), plain_project.to_vec())]), &BTreeSet::new(),
        ).unwrap();
        assert_eq!(report.parsed_file_count, 0);
        assert_eq!(report.resolved_file_count, 3);
        check(report);
    }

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

    #[cfg(all(unix, feature = "lang-rust"))]
    fn s4_validation_fixture() -> (tempfile::TempDir, tempfile::TempDir, priornoesis_storage::GraphWorktreeLayout) {
        let wt = tempfile::tempdir().unwrap();
        let graphs = tempfile::tempdir().unwrap();
        fs::create_dir_all(wt.path().join("src")).unwrap();
        fs::write(wt.path().join("src/lib.rs"), "pub fn alpha() -> i32 { 1 }\npub fn beta() -> i32 { alpha() }\n").unwrap();
        let r1 = GraphPublisher::publish_worktree(wt.path(), graphs.path(), &PublishOptions::default()).unwrap();
        assert!(matches!(r1.outcome, PublishOutcome::Published { generation_id: 1, .. }));
        let layout = GraphPublisher::layout_for_worktree(wt.path(), graphs.path()).unwrap();
        (wt, graphs, layout)
    }

    /// Rewrites a `0400` snapshot in place (same inode) and restores the mode.
    #[cfg(all(unix, feature = "lang-rust"))]
    fn s4_mutate_in_place(path: &Path, mutate: impl FnOnce(&mut Vec<u8>)) {
        use std::os::unix::fs::PermissionsExt;
        let mut bytes = fs::read(path).unwrap();
        mutate(&mut bytes);
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        let file = fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_len(bytes.len() as u64).unwrap();
        std::io::Write::write_all(&mut &file, &bytes).unwrap();
        drop(file);
        fs::set_permissions(path, fs::Permissions::from_mode(0o400)).unwrap();
    }

    #[cfg(all(unix, feature = "lang-rust"))]
    #[test]
    fn s4_mapped_tmp_validation_rejects_corrupt_and_truncated_tmp_and_preserves_prior() {
        let (wt, graphs, layout) = s4_validation_fixture();
        let before = fs::read(&layout.manifest_file).unwrap();
        for (label, mutate) in [
            ("payload-checksum", Box::new(|b: &mut Vec<u8>| { let i = b.len() / 2; b[i] ^= 0x5a; }) as Box<dyn Fn(&mut Vec<u8>)>),
            ("truncated", Box::new(|b: &mut Vec<u8>| { b.truncate(b.len() - 97); })),
            ("preamble-magic", Box::new(|b: &mut Vec<u8>| { b[0] ^= 0xff; })),
        ] {
            fs::write(wt.path().join("src/lib.rs"), format!("pub fn alpha() -> i32 {{ 1 }}\npub fn {}() {{}}\n", label.replace('-', "_"))).unwrap();
            let tmp = layout.snapshot_tmp_path(2);
            let mut hook = |stage: PublishStageHook| {
                if stage == PublishStageHook::AfterTmpWriteBeforeRename {
                    s4_mutate_in_place(&tmp, |bytes| mutate(bytes));
                }
                Ok(())
            };
            let mut hooks = PublishHooks { on_stage: Some(&mut hook), ..PublishHooks::default() };
            let err = GraphPublisher::publish_worktree_with_hooks(wt.path(), graphs.path(), &PublishOptions::default(), &mut hooks)
                .unwrap_err();
            assert!(matches!(err, PublishError::SelfValidation(_)), "{label}: {err:?}");
            assert!(!layout.snapshot_tmp_path(2).exists(), "{label}: .tmp removed");
            assert!(!layout.snapshot_path(2).exists(), "{label}: no partial generation");
            assert_eq!(fs::read(&layout.manifest_file).unwrap(), before, "{label}: prior manifest preserved");
        }
        let recovered = GraphPublisher::publish_worktree(wt.path(), graphs.path(), &PublishOptions::default()).unwrap();
        assert!(matches!(recovered.outcome, PublishOutcome::Published { generation_id: 2, .. }));
    }

    #[cfg(all(unix, feature = "lang-rust"))]
    #[test]
    fn s4_mapped_reuse_validation_rejects_tamper_truncation_and_manifest_mismatch() {
        // Tampered published snapshot bytes: reuse is refused and a new generation is published.
        let (wt, graphs, layout) = s4_validation_fixture();
        s4_mutate_in_place(&layout.snapshot_path(1), |b| { let i = b.len() / 2; b[i] ^= 0x33; });
        let r = GraphPublisher::publish_worktree(wt.path(), graphs.path(), &PublishOptions::default()).unwrap();
        assert!(matches!(r.outcome, PublishOutcome::Published { generation_id: 2, .. }));

        // Truncated published snapshot.
        let (wt, graphs, layout) = s4_validation_fixture();
        s4_mutate_in_place(&layout.snapshot_path(1), |b| b.truncate(b.len() / 2));
        let r = GraphPublisher::publish_worktree(wt.path(), graphs.path(), &PublishOptions::default()).unwrap();
        assert!(matches!(r.outcome, PublishOutcome::Published { generation_id: 2, .. }));

        // Manifest/snapshot identity mismatch (node count) with a valid snapshot.
        let (wt, graphs, layout) = s4_validation_fixture();
        let manifest = fs::read_to_string(&layout.manifest_file).unwrap();
        let mut json: serde_json::Value = serde_json::from_str(&manifest).unwrap();
        let nodes = json["node_count"].as_u64().unwrap();
        json["node_count"] = serde_json::json!(nodes + 1);
        fs::write(&layout.manifest_file, serde_json::to_vec(&json).unwrap()).unwrap();
        let r = GraphPublisher::publish_worktree(wt.path(), graphs.path(), &PublishOptions::default()).unwrap();
        assert!(matches!(r.outcome, PublishOutcome::Published { .. }), "{:?}", r.outcome);

        // Untouched: reuse validates through the mapped descriptor and the query-side Owned view still opens.
        let (wt, graphs, layout) = s4_validation_fixture();
        let r = GraphPublisher::publish_worktree(wt.path(), graphs.path(), &PublishOptions::default()).unwrap();
        assert!(matches!(r.outcome, PublishOutcome::ReusedExisting { generation_id: 1, .. }));
        assert_eq!(OwnedCsrView::open_latest(&layout).unwrap().generation_id(), "gen-000001");
    }

    #[cfg(feature = "lang-rust")]
    #[test]
    fn ws4_a2_v04_publisher_batch_panic_preserves_prior_gen_and_lock() {
        use crate::rust_ir::{with_test_rust_batch_panic, COMPACT_BATCH_PANIC};

        let check_panic = |result: std::thread::Result<Result<PublishResult, PublishError>>| {
            let panic = result.expect_err("compact Rust batch should panic");
            assert_eq!(panic.downcast_ref::<&str>().copied(), Some(COMPACT_BATCH_PANIC));
        };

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
                    "publish::tests::ws4_a2_v04_publisher_batch_panic_preserves_prior_gen_and_lock",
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

        // 2) Sub-case A: Changed source + CachePolicy::Bypass -> panics in compact Rust extraction
        let mut sess = fs::read(wt_tmp.path().join("src/session.rs")).unwrap();
        sess.extend_from_slice(b"\npub fn ws4_a2_v04_bypass_edit() -> i32 { 1 }\n");
        fs::write(wt_tmp.path().join("src/session.rs"), &sess).unwrap();

        let panic_a = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            with_test_rust_batch_panic(|| {
                GraphPublisher::publish_worktree_with_cache_options(
                    wt_tmp.path(),
                    graphs_tmp.path(),
                    &PublishOptions::default(),
                    &mut PublishHooks::default(),
                    ScanOptions::default(),
                    CachePolicy::Bypass,
                    IrCacheLimits::default(),
                )
            })
        }));
        check_panic(panic_a);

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

        // 3) Sub-case B: Corrupt pre-existing ir_cache.sqlite recovery before compact extraction panic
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

        let panic_b = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            with_test_rust_batch_panic(|| {
                GraphPublisher::publish_worktree(
                    wt_b.path(),
                    graphs_b.path(),
                    &PublishOptions::default(),
                )
            })
        }));
        check_panic(panic_b);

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

    #[cfg(all(target_os = "macos", feature = "compact-test-support"))]
    #[test]
    fn s4_neg_res_03_process_footprint_watchdog_aborts_fail_closed() {
        let root = tempfile::tempdir().unwrap();
        let graphs = tempfile::tempdir().unwrap();
        fs::write(root.path().join("lib.py"), "def ok():\n    return 1\n").unwrap();
        let res = super::run_with_hard_process_footprint_limit_for_test(1, || {
            GraphPublisher::publish_worktree(root.path(), graphs.path(), &PublishOptions::default())
        });
        assert!(
            matches!(
                res,
                Err(PublishError::ResourceBudget(
                    crate::resource::ResourceBudgetError::PhysicalFootprintCeilingExceeded { .. }
                ))
            ),
            "expected PhysicalFootprintCeilingExceeded abort on NEG-RES-03 injection, got {res:?}"
        );
        let layout = GraphPublisher::layout_for_worktree(root.path(), graphs.path()).unwrap();
        assert!(!layout.manifest_file.exists());
        assert!(!layout.snapshot_path(1).exists());
        assert!(!layout.snapshot_tmp_path(1).exists());
        assert!(!layout.ir_cache_file.exists());
    }

    #[cfg(all(feature = "lang-python", feature = "compact-test-support"))]
    #[test]
    fn s4_r3_keep_recent_generations_defaults_to_1_and_quota_1024_skips_cleanly() {
        assert_eq!(super::DEFAULT_KEEP_RECENT_GENERATIONS, 1);
        let root = tempfile::tempdir().unwrap();
        let graphs = tempfile::tempdir().unwrap();
        fs::write(root.path().join("a.py"), "def a():\n    return 1\n").unwrap();

        let limits_1024 = IrCacheLimits { max_db_bytes: 1024, ..Default::default() };
        let r1 = GraphPublisher::publish_worktree_with_cache_options(
            root.path(), graphs.path(), &PublishOptions::default(), &mut PublishHooks::default(),
            ScanOptions::default(), CachePolicy::Enabled, limits_1024,
        ).unwrap();
        assert!(matches!(r1.cache_stats.write_status, CacheWriteStatus::QuotaExceededSkipped { .. }));
        let layout = GraphPublisher::layout_for_worktree(root.path(), graphs.path()).unwrap();
        assert!(!layout.ir_cache_file.exists(), "quota 1024 must leave zero SQLite file");

        fs::write(root.path().join("a.py"), "def a():\n    return 2\n").unwrap();
        let r2 = GraphPublisher::publish_worktree(
            root.path(), graphs.path(), &PublishOptions::default(),
        ).unwrap();
        assert_eq!(r2.cache_stats.write_status, CacheWriteStatus::Written);
        assert!(!layout.snapshot_path(1).exists(), "R-3 keep-recent=1 must prune gen-1");
        assert!(layout.snapshot_path(2).exists(), "R-3 keep-recent=1 must retain latest gen-2");
    }

    #[cfg(all(feature = "lang-java", feature = "compact-test-support"))]
    #[test]
    fn s4_java_compact_group_persistence_and_role_flip_delta_parity() {
        let root = tempfile::tempdir().unwrap();
        let graphs = tempfile::tempdir().unwrap();
        let pkg_dir = root.path().join("src/main/java/p");
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::write(pkg_dir.join("A.java"), "package p; public class A { int v() { return new B().v(); } }").unwrap();
        fs::write(pkg_dir.join("B.java"), "package p; public class B { int v() { return 1; } }").unwrap();
        fs::write(pkg_dir.join("C.java"), "package p; public class C { }").unwrap();

        let cold = GraphPublisher::publish_worktree(root.path(), graphs.path(), &PublishOptions::default()).unwrap();
        assert_eq!(cold.cache_stats.write_status, CacheWriteStatus::Written);
        let layout = GraphPublisher::layout_for_worktree(root.path(), graphs.path()).unwrap();
        {
            let mut lock = priornoesis_storage::WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = priornoesis_storage::IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard).unwrap().unwrap();
            let snap = db.load_snapshot_v3().unwrap().unwrap();
            assert!(snap.file_deps.is_empty(), "same-package peers must NOT expand into file_deps");
            assert_eq!(snap.dep_groups.len(), 3, "every Java file gets 1 compact dep_group row");
        }

        // Flip C.java role (remove class body -> consumer -> then add class back -> provider)
        fs::write(pkg_dir.join("C.java"), "package p;").unwrap();
        let edited = GraphPublisher::publish_worktree(root.path(), graphs.path(), &PublishOptions::default()).unwrap();
        assert_eq!(edited.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(edited.cache_stats.cache_hits, 2);
        assert_eq!(edited.cache_stats.files_reparsed, 1);
        assert_eq!(edited.cache_stats.write_status, CacheWriteStatus::Written);

        let bypass_root = tempfile::tempdir().unwrap();
        let bypass = GraphPublisher::publish_worktree_with_cache_policy(
            root.path(), bypass_root.path(), &PublishOptions::default(), CachePolicy::Bypass,
        ).unwrap();
        let PublishOutcome::Published { generation_id: g_ed, .. } = edited.outcome else { panic!() };
        let PublishOutcome::Published { generation_id: g_bp, .. } = bypass.outcome else { panic!() };
        let l_bp = GraphPublisher::layout_for_worktree(root.path(), bypass_root.path()).unwrap();
        let v_ed = OwnedCsrView::from_bytes(&fs::read(layout.snapshot_path(g_ed)).unwrap()).unwrap();
        let v_bp = OwnedCsrView::from_bytes(&fs::read(l_bp.snapshot_path(g_bp)).unwrap()).unwrap();
        assert_eq!(v_ed.node_count(), v_bp.node_count());
        assert_eq!(v_ed.edge_count(), v_bp.edge_count());
    }

    #[cfg(all(feature = "lang-python", feature = "compact-test-support"))]
    #[test]
    fn s4_wal_quota_publisher_active_reader_16384_vs_32768_and_existing_1024_db_cap() {
        use std::io::{BufRead, BufReader, Write};
        use std::process::{Command, Stdio};

        let root = tempfile::tempdir().unwrap();
        let graphs = tempfile::tempdir().unwrap();
        for i in 0..5 {
            let body = format!("def fn_{i:02}_a():\n    return {i}\ndef fn_{i:02}_b():\n    return {i} + 1\n");
            fs::write(root.path().join(format!("m_{i:02}.py")), body).unwrap();
        }

        // Seed valid cache through gen 3 (cleanly checkpointed to WAL = 0).
        for rev in 1..=3 {
            fs::write(
                root.path().join("m_00.py"),
                format!("def fn_00_a():\n    return {}\n", 100 + rev),
            )
            .unwrap();
            let pub_res = GraphPublisher::publish_worktree(
                root.path(),
                graphs.path(),
                &PublishOptions::default(),
            )
            .unwrap();
            assert_eq!(pub_res.cache_stats.write_status, CacheWriteStatus::Written);
        }

        let layout = GraphPublisher::layout_for_worktree(root.path(), graphs.path()).unwrap();
        let wal_path = layout.worktree_dir.join("ir_cache.sqlite-wal");
        let shm_path = layout.worktree_dir.join("ir_cache.sqlite-shm");
        assert_eq!(fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0), 0);

        let py_read_new_gen_and_ic = |db_path: &Path| -> (i64, String) {
            let out = Command::new("python3")
                .args([
                    "-c",
                    "import sqlite3, sys; c = sqlite3.connect(sys.argv[1], timeout=5, isolation_level=None); g = c.execute('SELECT last_generation_id FROM cache_meta WHERE id=1').fetchone()[0]; ic = c.execute('PRAGMA integrity_check;').fetchone()[0]; c.close(); print(f'{g}:{ic}')",
                ])
                .arg(db_path)
                .output()
                .unwrap();
            assert!(out.status.success(), "python3 reader failed: {}", String::from_utf8_lossy(&out.stderr));
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let (g, ic) = s.split_once(':').unwrap();
            (g.parse::<i64>().unwrap(), ic.to_string())
        };

        // Pin external OS process reader at cache gen 3 via SQLite transaction.
        let mut reader_child = Command::new("python3")
            .args([
                "-c",
                "import sqlite3, sys
c = sqlite3.connect(sys.argv[1], timeout=5, isolation_level=None)
c.execute('BEGIN;')
g = c.execute('SELECT last_generation_id FROM cache_meta WHERE id=1').fetchone()[0]
print(f'PIN:{g}', flush=True)
for line in sys.stdin:
    cmd = line.strip()
    if cmd == 'CHECK':
        g2 = c.execute('SELECT last_generation_id FROM cache_meta WHERE id=1').fetchone()[0]
        ic = c.execute('PRAGMA integrity_check;').fetchone()[0]
        print(f'OLD:{g2}:{ic}', flush=True)
    elif cmd == 'RELEASE':
        c.execute('COMMIT;')
        c.close()
        print('RELEASED', flush=True)
        break
",
            ])
            .arg(&layout.ir_cache_file)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut r_stdin = reader_child.stdin.take().unwrap();
        let mut r_stdout = BufReader::new(reader_child.stdout.take().unwrap());
        let mut line = String::new();
        r_stdout.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "PIN:3");

        let check_old_reader = |stdin: &mut std::process::ChildStdin,
                                stdout: &mut BufReader<std::process::ChildStdout>|
         -> (i64, String) {
            writeln!(stdin, "CHECK").unwrap();
            stdin.flush().unwrap();
            let mut l = String::new();
            stdout.read_line(&mut l).unwrap();
            let rest = l.trim().strip_prefix("OLD:").unwrap();
            let (g, ic) = rest.split_once(':').unwrap();
            (g.parse::<i64>().unwrap(), ic.to_string())
        };

        // Edit 2 files cleanly so the single delta needs ~5-6 WAL frames (> 16,384, <= 32,768).
        for i in 0..2 {
            let body = format!("def fn_{i:02}_a():\n    return {}\ndef fn_{i:02}_b():\n    return {}\n", 200 + i, 300 + i);
            fs::write(root.path().join(format!("m_{i:02}.py")), body).unwrap();
        }

        // 1. Failing-candidate discriminator: max_wal_bytes = 16384.
        let lim_16k = IrCacheLimits {
            max_wal_bytes: 16_384,
            ..Default::default()
        };
        let r_deny = GraphPublisher::publish_worktree_with_cache_options(
            root.path(),
            graphs.path(),
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            ScanOptions::default(),
            CachePolicy::Enabled,
            lim_16k,
        )
        .unwrap();
        assert!(matches!(r_deny.outcome, PublishOutcome::Published { generation_id: 4, .. }));
        assert_eq!(r_deny.durability, DurabilityStatus::Confirmed);
        assert!(crate::csr::validate_framed_snapshot(&fs::read(layout.snapshot_path(4)).unwrap(), None).is_ok());
        assert!(
            matches!(
                r_deny.cache_stats.write_status,
                CacheWriteStatus::QuotaExceededSkipped { ref reason }
                    if reason.contains("IR cache WAL quota exceeded during transaction: attempted end")
            ),
            "expected VFS QuotaExceededSkipped, got {:?}",
            r_deny.cache_stats.write_status
        );
        assert!(r_deny.cache_stats.wal_checkpoint_error.is_none());
        assert!(!r_deny.cache_stats.wal_checkpoint_completed());
        let wal_after_deny = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        eprintln!("[S4_WAL_CONTROL] deny_16384 write_status={:?} wal_bytes={wal_after_deny}", r_deny.cache_stats.write_status);
        assert!(
            wal_after_deny <= 16_384,
            "WAL bytes {wal_after_deny} exceeded 16384 cap"
        );
        assert_eq!(check_old_reader(&mut r_stdin, &mut r_stdout), (3, "ok".to_string()));
        assert_eq!(py_read_new_gen_and_ic(&layout.ir_cache_file), (3, "ok".to_string()));
        assert!(shm_path.exists());

        // 2. Positive control: same workload + same active reader + max_wal_bytes = 32768.
        fs::write(
            root.path().join("m_00.py"),
            "def fn_00_a():\n    return 299\ndef fn_00_b():\n    return 399\n",
        )
        .unwrap();
        let lim_32k = IrCacheLimits {
            max_wal_bytes: 32_768,
            ..Default::default()
        };
        let r_admit = GraphPublisher::publish_worktree_with_cache_options(
            root.path(),
            graphs.path(),
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            ScanOptions::default(),
            CachePolicy::Enabled,
            lim_32k,
        )
        .unwrap();
        assert!(matches!(r_admit.outcome, PublishOutcome::Published { generation_id: 5, .. }));
        assert_eq!(r_admit.durability, DurabilityStatus::Confirmed);
        assert_eq!(r_admit.cache_stats.write_status, CacheWriteStatus::Written);
        assert_eq!(r_admit.cache_stats.wal_checkpoint_busy, 1);
        assert!(r_admit.cache_stats.wal_checkpoint_error.is_none());
        assert!(!r_admit.cache_stats.wal_checkpoint_completed());
        let wal_after_admit = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        eprintln!("[S4_WAL_CONTROL] admit_32768 write_status={:?} wal_bytes={wal_after_admit}", r_admit.cache_stats.write_status);
        assert!(
            wal_after_admit > 16_384 && wal_after_admit <= 32_768,
            "expected WAL in (16384, 32768], got {wal_after_admit}"
        );
        assert_eq!(check_old_reader(&mut r_stdin, &mut r_stdout), (3, "ok".to_string()));
        assert_eq!(py_read_new_gen_and_ic(&layout.ir_cache_file), (5, "ok".to_string()));

        // 3. max_db_bytes = 1024 on existing valid cache preserves gen 5 cleanly.
        fs::write(root.path().join("m_04.py"), "def fn_04_a():\n    return 999\ndef fn_04_b():\n    return 1000\n").unwrap();
        let r_1024 = GraphPublisher::publish_worktree_with_cache_options(
            root.path(),
            graphs.path(),
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            ScanOptions::default(),
            CachePolicy::Enabled,
            IrCacheLimits { max_db_bytes: 1024, ..Default::default() },
        )
        .unwrap();
        assert!(matches!(r_1024.outcome, PublishOutcome::Published { generation_id: 6, .. }));
        assert!(matches!(r_1024.cache_stats.write_status, CacheWriteStatus::QuotaExceededSkipped { .. }));
        assert_eq!(py_read_new_gen_and_ic(&layout.ir_cache_file), (5, "ok".to_string()));

        // 4. Close reader -> quiescent write commits cleanly and truncates WAL to 0 bytes.
        writeln!(r_stdin, "RELEASE").unwrap();
        r_stdin.flush().unwrap();
        line.clear();
        r_stdout.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "RELEASED");
        assert!(reader_child.wait().unwrap().success());

        fs::write(
            root.path().join("m_04.py"),
            "def fn_04_a():\n    return 1001\ndef fn_04_b():\n    return 1002\n",
        )
        .unwrap();
        let r_quiescent = GraphPublisher::publish_worktree_with_cache_options(
            root.path(),
            graphs.path(),
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            ScanOptions::default(),
            CachePolicy::Enabled,
            lim_32k,
        )
        .unwrap();
        assert!(matches!(r_quiescent.outcome, PublishOutcome::Published { generation_id: 7, .. }));
        assert_eq!(r_quiescent.cache_stats.write_status, CacheWriteStatus::Written);
        assert_eq!(r_quiescent.cache_stats.wal_checkpoint_busy, 0);
        assert!(r_quiescent.cache_stats.wal_checkpoint_error.is_none());
        assert!(r_quiescent.cache_stats.wal_checkpoint_completed());
        assert_eq!(fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0), 0);
        assert_eq!(py_read_new_gen_and_ic(&layout.ir_cache_file), (7, "ok".to_string()));
    }

    #[cfg(all(feature = "lang-java", feature = "compact-test-support"))]
    #[test]
    fn s4_wal_quota_publisher_java_single_package_16384_vs_32768_and_close_reopen_recovery() {
        use std::io::{BufRead, BufReader, Write};
        use std::process::{Command, Stdio};

        let build_java_pkg = |root: &Path, count: usize| {
            let pkg_dir = root.join("src/main/java/p");
            fs::create_dir_all(&pkg_dir).unwrap();
            fs::write(
                pkg_dir.join("C0000.java"),
                "package p;\npublic class C0000 {\n  public int value() { return 1; }\n}\n",
            )
            .unwrap();
            for i in 1..count {
                fs::write(
                    pkg_dir.join(format!("C{i:04}.java")),
                    format!(
                        "package p;\npublic class C{i:04} {{\n  public int call() {{ return new C0000().value(); }}\n}}\n"
                    ),
                )
                .unwrap();
            }
        };

        let py_read_state = |db_path: &Path| -> (i64, String, usize, String) {
            let out = Command::new("python3")
                .args([
                    "-c",
                    "import hashlib, sqlite3, sys
c = sqlite3.connect(sys.argv[1], timeout=5, isolation_level=None)
row = c.execute('SELECT last_generation_id, length(community_state_blob), community_state_blob FROM cache_meta WHERE id=1').fetchone()
ic = c.execute('PRAGMA integrity_check;').fetchone()[0]
c.close()
blob = row[2] or b''
print(f'{row[0]}:{ic}:{row[1] or 0}:{hashlib.sha256(blob).hexdigest()}')",
                ])
                .arg(db_path)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "python3 reader failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let parts: Vec<&str> = s.split(':').collect();
            assert_eq!(parts.len(), 4, "unexpected python3 output: {s}");
            (
                parts[0].parse().unwrap(),
                parts[1].to_string(),
                parts[2].parse().unwrap(),
                parts[3].to_string(),
            )
        };

        let root = tempfile::tempdir().unwrap();
        let graphs = tempfile::tempdir().unwrap();
        build_java_pkg(root.path(), 160);
        let victim = root.path().join("src/main/java/p/C0080.java");

        // Seed valid Java single-package cache through gen 3 (WAL truncated to 0).
        for rev in 1..=3 {
            if rev > 1 {
                fs::write(
                    &victim,
                    format!(
                        "package p;\npublic class C0080 {{\n  public int call() {{ int v = new C0000().value(); return v + {rev}; }}\n}}\n"
                    ),
                )
                .unwrap();
            }
            let r = GraphPublisher::publish_worktree(
                root.path(),
                graphs.path(),
                &PublishOptions::default(),
            )
            .unwrap();
            assert_eq!(r.cache_stats.write_status, CacheWriteStatus::Written);
        }
        let layout = GraphPublisher::layout_for_worktree(root.path(), graphs.path()).unwrap();
        let wal_path = layout.worktree_dir.join("ir_cache.sqlite-wal");
        let shm_path = layout.worktree_dir.join("ir_cache.sqlite-shm");
        assert_eq!(fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0), 0);

        let (gen0, ic0, comm_len, comm_sha) = py_read_state(&layout.ir_cache_file);
        assert_eq!((gen0, ic0.as_str()), (3, "ok"));
        eprintln!("[S4_JAVA_WAL_CONTROL] seeded gen=3 community_state_blob_bytes={comm_len} sha256={comm_sha}");
        assert!(
            comm_len > 32_768,
            "expected >32 KiB unchanged community_state_blob in Java single-package fixture, got {comm_len}"
        );

        // Pin external OS process SQLite reader at gen 3.
        let mut reader_child = Command::new("python3")
            .args([
                "-c",
                "import sqlite3, sys
c = sqlite3.connect(sys.argv[1], timeout=5, isolation_level=None)
c.execute('BEGIN;')
g = c.execute('SELECT last_generation_id FROM cache_meta WHERE id=1').fetchone()[0]
print(f'PIN:{g}', flush=True)
for line in sys.stdin:
    cmd = line.strip()
    if cmd == 'CHECK':
        g2 = c.execute('SELECT last_generation_id FROM cache_meta WHERE id=1').fetchone()[0]
        ic = c.execute('PRAGMA integrity_check;').fetchone()[0]
        print(f'OLD:{g2}:{ic}', flush=True)
    elif cmd == 'RELEASE':
        c.execute('COMMIT;')
        c.close()
        print('RELEASED', flush=True)
        break
",
            ])
            .arg(&layout.ir_cache_file)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut r_stdin = reader_child.stdin.take().unwrap();
        let mut r_stdout = BufReader::new(reader_child.stdout.take().unwrap());
        let mut line = String::new();
        r_stdout.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "PIN:3");

        let check_old_reader = |stdin: &mut std::process::ChildStdin,
                                stdout: &mut BufReader<std::process::ChildStdout>|
         -> (i64, String) {
            writeln!(stdin, "CHECK").unwrap();
            stdin.flush().unwrap();
            let mut l = String::new();
            stdout.read_line(&mut l).unwrap();
            let rest = l.trim().strip_prefix("OLD:").unwrap();
            let (g, ic) = rest.split_once(':').unwrap();
            (g.parse::<i64>().unwrap(), ic.to_string())
        };

        // Mutate 1 file within same package (matching java-single 1-file edit shape) -> unchanged community_state_blob.
        fs::write(
            &victim,
            "package p;\npublic class C0080 {\n  public int call() { int v = new C0000().value(); return v + 40; }\n}\n",
        )
        .unwrap();
        let lim_16k = IrCacheLimits {
            max_wal_bytes: 16_384,
            ..Default::default()
        };
        let r_deny = GraphPublisher::publish_worktree_with_cache_options(
            root.path(),
            graphs.path(),
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            ScanOptions::default(),
            CachePolicy::Enabled,
            lim_16k,
        )
        .unwrap();
        assert!(matches!(r_deny.outcome, PublishOutcome::Published { generation_id: 4, .. }));
        assert_eq!(r_deny.durability, DurabilityStatus::Confirmed);
        assert!(crate::csr::validate_framed_snapshot(&fs::read(layout.snapshot_path(4)).unwrap(), None).is_ok());
        assert!(
            matches!(
                r_deny.cache_stats.write_status,
                CacheWriteStatus::QuotaExceededSkipped { ref reason }
                    if reason.contains("IR cache WAL quota exceeded during transaction: attempted end")
            ),
            "expected VFS QuotaExceededSkipped, got {:?}",
            r_deny.cache_stats.write_status
        );
        assert!(r_deny.cache_stats.wal_checkpoint_error.is_none());
        assert!(!r_deny.cache_stats.wal_checkpoint_completed());
        let wal_deny = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        eprintln!("[S4_JAVA_WAL_CONTROL] deny_16384 wal_bytes={wal_deny} comm_len={comm_len}");
        assert!(wal_deny > 0 && wal_deny <= 16_384);
        assert!(shm_path.exists());
        assert_eq!(check_old_reader(&mut r_stdin, &mut r_stdout), (3, "ok".to_string()));
        assert_eq!(py_read_state(&layout.ir_cache_file), (3, "ok".to_string(), comm_len, comm_sha.clone()));

        // Positive control: SAME active pinned reader + 1-file body edit + max_wal_bytes = 32768 -> commits gen 5!
        fs::write(
            &victim,
            "package p;\npublic class C0080 {\n  public int call() { int v = new C0000().value(); return v + 41; }\n}\n",
        )
        .unwrap();
        let lim_32k = IrCacheLimits {
            max_wal_bytes: 32_768,
            ..Default::default()
        };
        let r_admit = GraphPublisher::publish_worktree_with_cache_options(
            root.path(),
            graphs.path(),
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            ScanOptions::default(),
            CachePolicy::Enabled,
            lim_32k,
        )
        .unwrap();
        assert!(matches!(r_admit.outcome, PublishOutcome::Published { generation_id: 5, .. }));
        assert_eq!(r_admit.durability, DurabilityStatus::Confirmed);
        assert!(crate::csr::validate_framed_snapshot(&fs::read(layout.snapshot_path(5)).unwrap(), None).is_ok());
        assert_eq!(r_admit.cache_stats.write_status, CacheWriteStatus::Written);
        assert_eq!(r_admit.cache_stats.wal_checkpoint_busy, 1);
        assert!(r_admit.cache_stats.wal_checkpoint_error.is_none());
        assert!(!r_admit.cache_stats.wal_checkpoint_completed());
        let wal_admit = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        eprintln!("[S4_JAVA_WAL_CONTROL] admit_32768 wal_bytes={wal_admit} comm_len={comm_len}");
        assert!(wal_admit > 16_384 && wal_admit <= 32_768);
        assert_eq!(check_old_reader(&mut r_stdin, &mut r_stdout), (3, "ok".to_string()));
        assert_eq!(py_read_state(&layout.ir_cache_file), (5, "ok".to_string(), comm_len, comm_sha.clone()));

        // Release pinned reader -> quiescent write truncates WAL to 0 bytes cleanly.
        writeln!(r_stdin, "RELEASE").unwrap();
        r_stdin.flush().unwrap();
        line.clear();
        r_stdout.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "RELEASED");
        assert!(reader_child.wait().unwrap().success());

        fs::write(
            &victim,
            "package p;\npublic class C0080 {\n  public int call() { int v = new C0000().value(); return v + 50; }\n}\n",
        )
        .unwrap();
        let r_quiescent = GraphPublisher::publish_worktree_with_cache_options(
            root.path(),
            graphs.path(),
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            ScanOptions::default(),
            CachePolicy::Enabled,
            lim_32k,
        )
        .unwrap();
        assert_eq!(r_quiescent.cache_stats.write_status, CacheWriteStatus::Written);
        assert_eq!(r_quiescent.cache_stats.wal_checkpoint_busy, 0);
        assert!(r_quiescent.cache_stats.wal_checkpoint_error.is_none());
        assert!(r_quiescent.cache_stats.wal_checkpoint_completed());
        assert_eq!(fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0), 0);

        // Close/reopen recovery branch starting from clean WAL = 0:
        // pin gen 6, trigger 16,384 VFS denial (uncommitted frames <= 16,384 B in WAL),
        // close ALL connections, verify fresh reader recovers gen 6 cleanly, then commit under 32,768.
        let mut pin2 = Command::new("python3")
            .args([
                "-c",
                "import sqlite3, sys
c = sqlite3.connect(sys.argv[1], timeout=5, isolation_level=None)
c.execute('BEGIN;')
g = c.execute('SELECT last_generation_id FROM cache_meta WHERE id=1').fetchone()[0]
print(f'PIN:{g}', flush=True)
sys.stdin.readline()
c.execute('COMMIT;')
c.close()
print('RELEASED', flush=True)",
            ])
            .arg(&layout.ir_cache_file)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut pin2_in = pin2.stdin.take().unwrap();
        let mut pin2_out = BufReader::new(pin2.stdout.take().unwrap());
        line.clear();
        pin2_out.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "PIN:6");

        fs::write(
            &victim,
            "package p;\npublic class C0080 {\n  public int call() { int v = new C0000().value(); return v + 60; }\n}\n",
        )
        .unwrap();
        let r_deny2 = GraphPublisher::publish_worktree_with_cache_options(
            root.path(),
            graphs.path(),
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            ScanOptions::default(),
            CachePolicy::Enabled,
            lim_16k,
        )
        .unwrap();
        assert!(
            matches!(
                r_deny2.cache_stats.write_status,
                CacheWriteStatus::QuotaExceededSkipped { ref reason }
                    if reason.contains("IR cache WAL quota exceeded during transaction: attempted end")
            ),
            "expected VFS QuotaExceededSkipped on close/reopen setup, got {:?}",
            r_deny2.cache_stats.write_status
        );
        let wal_deny2 = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        eprintln!("[S4_JAVA_WAL_CONTROL] deny2_for_reopen wal_bytes={wal_deny2}");
        assert!(wal_deny2 > 0 && wal_deny2 <= 16_384);

        writeln!(pin2_in, "RELEASE").unwrap();
        pin2_in.flush().unwrap();
        line.clear();
        pin2_out.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "RELEASED");
        assert!(pin2.wait().unwrap().success());

        // Zero active SQLite handles remain; fresh reader triggers WAL recovery and sees gen 6 cleanly.
        assert_eq!(py_read_state(&layout.ir_cache_file), (6, "ok".to_string(), comm_len, comm_sha.clone()));

        fs::write(
            &victim,
            "package p;\npublic class C0080 {\n  public int call() { int v = new C0000().value(); return v + 61; }\n}\n",
        )
        .unwrap();
        let r_rec = GraphPublisher::publish_worktree_with_cache_options(
            root.path(),
            graphs.path(),
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            ScanOptions::default(),
            CachePolicy::Enabled,
            lim_32k,
        )
        .unwrap();
        assert_eq!(r_rec.cache_stats.write_status, CacheWriteStatus::Written);
        assert_eq!(fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0), 0);
        assert_eq!(py_read_state(&layout.ir_cache_file), (8, "ok".to_string(), comm_len, comm_sha));
    }

    #[cfg(all(feature = "lang-java", feature = "compact-test-support"))]
    #[test]
    fn s4_post_commit_checkpoint_rlimit_fsize_java800_reports_written_and_recovers() {
        use std::process::Command;

        if let (Ok(wt_arg), Ok(graphs_arg), Ok(fsize_s)) = (
            std::env::var("S4_POST_COMMIT_PUB_WT"),
            std::env::var("S4_POST_COMMIT_PUB_GRAPHS"),
            std::env::var("S4_POST_COMMIT_PUB_FSIZE"),
        ) {
            let fsize: u64 = fsize_s.parse().unwrap();
            let wt = Path::new(&wt_arg);
            let graphs = Path::new(&graphs_arg);
            let layout = GraphPublisher::layout_for_worktree(wt, graphs).unwrap();
            let lim = IrCacheLimits {
                max_wal_bytes: 1_048_576,
                ..Default::default()
            };

            unsafe {
                libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
                let rl = libc::rlimit {
                    rlim_cur: fsize as libc::rlim_t,
                    rlim_max: fsize as libc::rlim_t,
                };
                assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &rl), 0);
            }

            let res = GraphPublisher::publish_worktree_with_cache_options(
                wt,
                graphs,
                &PublishOptions::default(),
                &mut PublishHooks::default(),
                ScanOptions::default(),
                CachePolicy::Enabled,
                lim,
            )
            .unwrap();
            assert!(
                matches!(res.outcome, PublishOutcome::Published { generation_id: 2, .. }),
                "expected Published(gen=2), got {:?}",
                res.outcome
            );
            assert_eq!(res.durability, DurabilityStatus::Confirmed);
            assert!(
                crate::csr::validate_framed_snapshot(
                    &fs::read(layout.snapshot_path(2)).unwrap(),
                    None
                )
                .is_ok()
            );
            assert_eq!(
                res.cache_stats.write_status,
                CacheWriteStatus::Written,
                "committed WAL update must NOT be reported as FailedSkipped or QuotaExceededSkipped"
            );
            assert_eq!(res.cache_stats.wal_checkpoint_busy, 1);
            assert_eq!(res.cache_stats.wal_checkpoint_log, -1);
            assert_eq!(res.cache_stats.wal_checkpoint_checkpointed, -1);
            assert!(!res.cache_stats.wal_checkpoint_completed());
            let ckpt_err = res
                .cache_stats
                .wal_checkpoint_error
                .as_deref()
                .expect("post-COMMIT checkpoint failure must retain error diagnostic");
            let wal_bytes = fs::metadata(layout.worktree_dir.join("ir_cache.sqlite-wal"))
                .map(|m| m.len())
                .unwrap_or(0);
            let db_bytes = fs::metadata(&layout.ir_cache_file).unwrap().len();
            eprintln!(
                "[S4_PUB_RLIMIT_FSIZE] write_status={:?} busy={} log={} ckpt={} err={ckpt_err:?} wal_bytes={wal_bytes} db_bytes={db_bytes}",
                res.cache_stats.write_status,
                res.cache_stats.wal_checkpoint_busy,
                res.cache_stats.wal_checkpoint_log,
                res.cache_stats.wal_checkpoint_checkpointed,
            );
            assert!(wal_bytes > 0 && wal_bytes <= 1_048_576);
            assert!(db_bytes <= fsize);
            return;
        }

        // A. Normal java-single-800 cold publication (package fixture.p0, C0000..C0799).
        let root = tempfile::tempdir().unwrap();
        let graphs = tempfile::tempdir().unwrap();
        let pkg_dir = root.path().join("app/src/main/java/fixture/p0");
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::write(
            pkg_dir.join("C0000.java"),
            "package fixture.p0;\npublic class C0000 { public int value() { return 1; } }\n",
        )
        .unwrap();
        for i in 1..800 {
            fs::write(
                pkg_dir.join(format!("C{i:04}.java")),
                format!(
                    "package fixture.p0;\npublic class C{i:04} extends C0000 {{ public int value() {{ return new C0000().value(); }} }}\n"
                ),
            )
            .unwrap();
        }

        let r1 = GraphPublisher::publish_worktree(
            root.path(),
            graphs.path(),
            &PublishOptions::default(),
        )
        .unwrap();
        let PublishOutcome::Published { generation_id: 1, .. } = r1.outcome else {
            panic!("expected gen 1 publish, got {:?}", r1.outcome);
        };
        assert_eq!(r1.durability, DurabilityStatus::Confirmed);
        assert_eq!(r1.cache_stats.write_status, CacheWriteStatus::Written);
        assert_eq!(r1.cache_stats.wal_checkpoint_busy, 0);
        assert!(r1.cache_stats.wal_checkpoint_error.is_none());
        assert!(r1.cache_stats.wal_checkpoint_completed());

        let layout = GraphPublisher::layout_for_worktree(root.path(), graphs.path()).unwrap();
        let wal_path = layout.worktree_dir.join("ir_cache.sqlite-wal");
        assert_eq!(fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0), 0);
        let db_size_gen1 = fs::metadata(&layout.ir_cache_file).unwrap().len();
        eprintln!("[S4_PUB_RLIMIT_FSIZE] gen1 db_bytes={db_size_gen1}");

        // B. One-file body edit in child with RLIMIT_FSIZE = db_size_gen1.
        let victim = pkg_dir.join("C0400.java");
        fs::write(
            &victim,
            "package fixture.p0;\npublic class C0400 extends C0000 { public int value() { int v = new C0000().value(); return v + 1; } }\n",
        )
        .unwrap();

        let exe = std::env::current_exe().unwrap();
        let child = Command::new(exe)
            .args([
                "--exact",
                "publish::tests::s4_post_commit_checkpoint_rlimit_fsize_java800_reports_written_and_recovers",
                "--nocapture",
            ])
            .env("S4_POST_COMMIT_PUB_WT", root.path())
            .env("S4_POST_COMMIT_PUB_GRAPHS", graphs.path())
            .env("S4_POST_COMMIT_PUB_FSIZE", db_size_gen1.to_string())
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "child failed: stdout={}\nstderr={}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        let wal_after_fault = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        let db_after_fault = fs::metadata(&layout.ir_cache_file).unwrap().len();
        assert!(wal_after_fault > 0 && wal_after_fault <= 1_048_576);
        assert!(db_after_fault <= db_size_gen1);

        let manifest2 = priornoesis_storage::GraphManifest::from_validated_json_bytes(
            &fs::read(&layout.manifest_file).unwrap(),
        )
        .unwrap();
        let py_out = Command::new("python3")
            .args([
                "-c",
                "import sqlite3, sys
c = sqlite3.connect(sys.argv[1], timeout=5, isolation_level=None)
g, sig = c.execute('SELECT last_generation_id, last_dirty_sig_hex FROM cache_meta WHERE id=1').fetchone()
ic = c.execute('PRAGMA integrity_check;').fetchone()[0]
c.close()
print(f'{g}:{sig}:{ic}')",
            ])
            .arg(&layout.ir_cache_file)
            .output()
            .unwrap();
        assert!(py_out.status.success());
        let py_s = String::from_utf8_lossy(&py_out.stdout).trim().to_string();
        assert_eq!(py_s, format!("2:{}:ok", manifest2.dirty_sig_hex));

        // C. Recovery without RLIMIT_FSIZE: reuse unchanged gen 2 cleanly, then edit again -> checkpoint completes.
        let r_reuse = GraphPublisher::publish_worktree(
            root.path(),
            graphs.path(),
            &PublishOptions::default(),
        )
        .unwrap();
        assert!(matches!(r_reuse.outcome, PublishOutcome::ReusedExisting { generation_id: 2, .. }));

        fs::write(
            &victim,
            "package fixture.p0;\npublic class C0400 extends C0000 { public int value() { int v = new C0000().value(); return v + 2; } }\n",
        )
        .unwrap();
        let r3 = GraphPublisher::publish_worktree(
            root.path(),
            graphs.path(),
            &PublishOptions::default(),
        )
        .unwrap();
        assert!(matches!(r3.outcome, PublishOutcome::Published { generation_id: 3, .. }));
        assert_eq!(r3.durability, DurabilityStatus::Confirmed);
        assert_eq!(r3.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(r3.cache_stats.cache_hits, 799);
        assert_eq!(r3.cache_stats.files_reparsed, 1);
        assert_eq!(r3.cache_stats.write_status, CacheWriteStatus::Written);
        assert_eq!(r3.cache_stats.wal_checkpoint_busy, 0);
        assert!(r3.cache_stats.wal_checkpoint_error.is_none());
        assert!(r3.cache_stats.wal_checkpoint_completed());
        assert_eq!(fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0), 0);
        assert!(fs::metadata(&layout.ir_cache_file).unwrap().len() > db_size_gen1);

        let py_out3 = Command::new("python3")
            .args([
                "-c",
                "import sqlite3, sys
c = sqlite3.connect(sys.argv[1], timeout=5, isolation_level=None)
g = c.execute('SELECT last_generation_id FROM cache_meta WHERE id=1').fetchone()[0]
ic = c.execute('PRAGMA integrity_check;').fetchone()[0]
c.close()
print(f'{g}:{ic}')",
            ])
            .arg(&layout.ir_cache_file)
            .output()
            .unwrap();
        assert!(py_out3.status.success());
        assert_eq!(String::from_utf8_lossy(&py_out3.stdout).trim(), "3:ok");
    }

    #[cfg(all(feature = "lang-java", feature = "compact-test-support"))]
    #[test]
    fn s4_t1_role_change_waiters_and_old_new_dep_closure() {
        let root = tempfile::tempdir().unwrap();
        let graphs = tempfile::tempdir().unwrap();
        let p0 = root.path().join("src/p0");
        let p1 = root.path().join("src/p1");
        fs::create_dir_all(&p0).unwrap();
        fs::create_dir_all(&p1).unwrap();

        // State 1: Consumer.java in p1 depends on Provider (p0) + waits on unresolved WaiterTarget (p0).
        fs::write(p0.join("Provider.java"), "package p0;\npublic class Provider { public int val() { return 1; } }\n").unwrap();
        fs::write(
            p1.join("Consumer.java"),
            "package p1;\nimport p0.Provider;\nimport p0.WaiterTarget;\npublic class Consumer { public int run() { return new Provider().val() + new WaiterTarget().k(); } }\n",
        )
        .unwrap();

        let opts = PublishOptions::default();
        let scan = ScanOptions {
            enabled_langs_mask: crate::scanner::LANG_MASK_JAVA,
            ..ScanOptions::default()
        };
        let p_1 = GraphPublisher::publish_worktree_with_cache_options(
            root.path(), graphs.path(), &opts, &mut PublishHooks::default(), scan, CachePolicy::Enabled, IrCacheLimits::default(),
        )
        .unwrap();
        assert_eq!(p_1.cache_stats.write_status, CacheWriteStatus::Written);

        // State 2: Add WaiterTarget.java (waiter wakeup) + move/role-change Helper into p0.
        fs::write(
            p0.join("WaiterTarget.java"),
            "package p0;\npublic class WaiterTarget { public int k() { return 2; } }\n",
        )
        .unwrap();
        let p_2 = GraphPublisher::publish_worktree_with_cache_options(
            root.path(), graphs.path(), &opts, &mut PublishHooks::default(), scan, CachePolicy::Enabled, IrCacheLimits::default(),
        )
        .unwrap();
        assert_eq!(p_2.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert!(p_2.cache_stats.files_reresolved >= 2);
        let fresh_graphs_2 = tempfile::tempdir().unwrap();
        GraphPublisher::publish_worktree_with_cache_options(
            root.path(), fresh_graphs_2.path(), &opts, &mut PublishHooks::default(), scan, CachePolicy::Bypass, IrCacheLimits::default(),
        )
        .unwrap();
        let csr_inc_2 = OwnedCsrView::open_latest(&GraphPublisher::layout_for_worktree(root.path(), graphs.path()).unwrap()).unwrap();
        let csr_fresh_2 = OwnedCsrView::open_latest(&GraphPublisher::layout_for_worktree(root.path(), fresh_graphs_2.path()).unwrap()).unwrap();
        assert_eq!(csr_inc_2.archived().files.len(), csr_fresh_2.archived().files.len());
        assert_eq!(csr_inc_2.archived().nodes.len(), csr_fresh_2.archived().nodes.len());
        assert_eq!(csr_inc_2.archived().out_edges.len(), csr_fresh_2.archived().out_edges.len());

        // State 3: Delete WaiterTarget.java (old/new dependency closure back to unresolved waiter).
        fs::remove_file(p0.join("WaiterTarget.java")).unwrap();
        let p_3 = GraphPublisher::publish_worktree_with_cache_options(
            root.path(), graphs.path(), &opts, &mut PublishHooks::default(), scan, CachePolicy::Enabled, IrCacheLimits::default(),
        )
        .unwrap();
        assert_eq!(p_3.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        let fresh_graphs_3 = tempfile::tempdir().unwrap();
        GraphPublisher::publish_worktree_with_cache_options(
            root.path(), fresh_graphs_3.path(), &opts, &mut PublishHooks::default(), scan, CachePolicy::Bypass, IrCacheLimits::default(),
        )
        .unwrap();
        let csr_inc_3 = OwnedCsrView::open_latest(&GraphPublisher::layout_for_worktree(root.path(), graphs.path()).unwrap()).unwrap();
        let csr_fresh_3 = OwnedCsrView::open_latest(&GraphPublisher::layout_for_worktree(root.path(), fresh_graphs_3.path()).unwrap()).unwrap();
        assert_eq!(csr_inc_3.archived().files.len(), csr_fresh_3.archived().files.len());
        assert_eq!(csr_inc_3.archived().nodes.len(), csr_fresh_3.archived().nodes.len());
        assert_eq!(csr_inc_3.archived().out_edges.len(), csr_fresh_3.archived().out_edges.len());
    }

    #[cfg(all(feature = "lang-python", feature = "lang-java"))]
    #[test]
    fn s4_t1_supersession_failed_publish_and_feature_mask_freshness() {
        let root = tempfile::tempdir().unwrap();
        let graphs = tempfile::tempdir().unwrap();
        fs::write(root.path().join("mod.py"), b"def alpha():\n    return 1\n").unwrap();
        fs::write(root.path().join("J.java"), b"public class J { int x() { return 1; } }\n").unwrap();

        let py_scan = ScanOptions {
            enabled_langs_mask: crate::scanner::LANG_MASK_PYTHON,
            ..ScanOptions::default()
        };
        let both_scan = ScanOptions {
            enabled_langs_mask: crate::scanner::LANG_MASK_PYTHON | crate::scanner::LANG_MASK_JAVA,
            ..ScanOptions::default()
        };

        // Gen 1 (Python only) -> Gen 2 supersession after edit.
        let r1 = GraphPublisher::publish_worktree_with_cache_options(
            root.path(), graphs.path(), &PublishOptions::default(), &mut PublishHooks::default(), py_scan, CachePolicy::Enabled, IrCacheLimits::default(),
        )
        .unwrap();
        assert!(matches!(r1.outcome, PublishOutcome::Published { generation_id: 1, .. }));

        fs::write(root.path().join("mod.py"), b"def alpha():\n    return 2\n").unwrap();
        let r2 = GraphPublisher::publish_worktree_with_cache_options(
            root.path(), graphs.path(), &PublishOptions::default(), &mut PublishHooks::default(), py_scan, CachePolicy::Enabled, IrCacheLimits::default(),
        )
        .unwrap();
        assert!(matches!(r2.outcome, PublishOutcome::Published { generation_id: 2, .. }));
        assert_eq!(r2.cache_stats.load_outcome, CacheLoadOutcome::Hit);

        // Failed pre-commit publish must NOT advance CURRENT beyond generation 2.
        fs::write(root.path().join("mod.py"), b"def alpha():\n    return 3\n").unwrap();
        let mut abort_hook = |stage: PublishStageHook| {
            if stage == PublishStageHook::AfterTmpWriteBeforeRename {
                Err("injected fault")
            } else {
                Ok(())
            }
        };
        let mut hooks = PublishHooks {
            on_stage: Some(&mut abort_hook),
            ..PublishHooks::default()
        };
        let err = GraphPublisher::publish_worktree_with_cache_options(
            root.path(), graphs.path(), &PublishOptions::default(), &mut hooks, py_scan, CachePolicy::Enabled, IrCacheLimits::default(),
        )
        .unwrap_err();
        assert!(matches!(err, PublishError::InjectedPreCommitFault { .. }));
        let layout = GraphPublisher::layout_for_worktree(root.path(), graphs.path()).unwrap();
        let manifest_after_fail = priornoesis_storage::GraphManifest::from_validated_json_bytes(
            &fs::read(&layout.manifest_file).unwrap(),
        )
        .unwrap();
        assert_eq!(manifest_after_fail.generation_id, 2);

        // Changing enabled_langs_mask (Python -> Python|Java) triggers IncompatibleReset and clean rebuild.
        let r_mask = GraphPublisher::publish_worktree_with_cache_options(
            root.path(), graphs.path(), &PublishOptions::default(), &mut PublishHooks::default(), both_scan, CachePolicy::Enabled, IrCacheLimits::default(),
        )
        .unwrap();
        assert!(matches!(r_mask.outcome, PublishOutcome::Published { .. }));
        assert_eq!(r_mask.cache_stats.load_outcome, CacheLoadOutcome::IncompatibleReset);
        assert_eq!(r_mask.cache_stats.write_status, CacheWriteStatus::Written);
    }
}
