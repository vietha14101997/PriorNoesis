use crate::csr::{CURRENT_BUILDER_SEMANTICS_VER, JEVIDX_FORMAT_VERSION};
use crate::ir::{
    EdgeProvenanceKind, FileIrSummary, IrIdentityStability,
    IrInvariantError, IrResolutionCompleteness, NodeIdentityKind, ProbeOutcome,
    ProbedTarget, UnresolvedRefKind, UnresolvedRefReason, UnresolvedReference,
};
#[cfg(any(test, feature = "compact-test-support"))]
use crate::ir::{EdgeProvenance, IrEdge, IrNode};
use crate::scanner::{enabled_implemented_langs_mask, enabled_tier1a_langs_mask, RESOLUTION_PROFILE_ID_V1};
use crate::{Confidence, FileCapability, RelationKind};
#[cfg(any(
    feature = "lang-python",
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java",
    feature = "lang-csharp",
    feature = "lang-c",
    feature = "lang-cpp",
    feature = "lang-bash",
    feature = "lang-kotlin",
    feature = "lang-swift"
))]
use priornoesis_storage::{
    ir_cache_exists_nofollow, CachedFileRow, CachedManifestRow, IrCacheDb, IrCacheDbError,
    IrCacheLimits, IrCacheResetOutcome, IrCacheSnapshotV3, IrCacheSnapshotV3Row, StorageError,
    WorktreeCacheBuildGuard,
};
use priornoesis_storage::{
    compute_grammar_epochs_blake3, encode_canonical_grammar_epochs, CachedDepGroupRow,
    GraphWorktreeLayout, IrCacheMetaRow, IrCacheMetaV2,
};
use priornoesis_symbol::{Fingerprint, SymbolKey};
use rkyv::rancor::{self, Source};
use rkyv::ser::Positional;
use rkyv::util::AlignedVec;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::mem::MaybeUninit;
use thiserror::Error;

pub const IR_CODEC_VERSION: u32 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CachePolicy {
    #[default]
    Enabled,
    Bypass,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CacheLoadOutcome {
    Hit,
    #[default]
    ColdMiss,
    IncompatibleReset,
    CorruptReset,
    BusyFallback,
    CapExceededBypass,
    UnsafeResetBypass,
    Bypassed,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum CacheWriteStatus {
    Written,
    BusySkipped,
    QuotaExceededSkipped { reason: String },
    FailedSkipped { reason: String },
    #[default]
    Bypassed,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PublishCacheStats {
    pub load_outcome: CacheLoadOutcome,
    pub write_status: CacheWriteStatus,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub files_reparsed: u64,
    pub files_reresolved: u64,
    pub reset_count: u64,
    pub community_count: u32,
    pub community_recomputed: bool,
    pub community_edge_delta: u64,
    pub community_baseline_edges: u64,
    pub wal_checkpoint_busy: i64,
    pub wal_checkpoint_log: i64,
    pub wal_checkpoint_checkpointed: i64,
    pub wal_checkpoint_error: Option<String>,
}

impl PublishCacheStats {
    pub fn wal_checkpoint_completed(&self) -> bool {
        self.write_status == CacheWriteStatus::Written
            && self.wal_checkpoint_busy == 0
            && self.wal_checkpoint_error.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrCacheCompatKey {
    pub worktree_id: String,
    pub builder_semantics_ver: u32,
    pub ir_codec_version: u32,
    pub normalizer_ver: u16,
    pub py_grammar_epoch: u32,
    pub ts_grammar_epoch: u32,
    pub js_grammar_epoch: u32,
    pub rs_grammar_epoch: u32,
    pub grammar_epochs: BTreeMap<String, u32>,
    pub grammar_epochs_json: String,
    pub grammar_epochs_blake3: String,
    pub enabled_langs_mask: u32,
    pub resolution_profile_id: u32,
}

impl IrCacheCompatKey {
    pub fn current_for_worktree(
        worktree_id: impl Into<String>,
        enabled_langs_mask: u32,
        resolution_profile_id: u32,
    ) -> Self {
        let wt_id = worktree_id.into();
        #[cfg(any(
            feature = "lang-python",
            feature = "lang-typescript",
            feature = "lang-javascript",
            feature = "lang-rust",
            feature = "lang-go",
            feature = "lang-java",
            feature = "lang-csharp",
            feature = "lang-c",
            feature = "lang-cpp",
            feature = "lang-bash",
            feature = "lang-kotlin",
            feature = "lang-swift"
        ))]
        let (norm, py, ts, js, rs) = (
            crate::ast_v2::AST_V2_NORMALIZER_VER,
            crate::ast_v2::PYTHON_GRAMMAR_EPOCH,
            crate::ast_v2::TYPESCRIPT_GRAMMAR_EPOCH,
            crate::ast_v2::JAVASCRIPT_GRAMMAR_EPOCH,
            crate::ast_v2::RUST_GRAMMAR_EPOCH,
        );
        #[cfg(not(any(
            feature = "lang-python",
            feature = "lang-typescript",
            feature = "lang-javascript",
            feature = "lang-rust",
            feature = "lang-go",
            feature = "lang-java",
            feature = "lang-csharp",
            feature = "lang-c",
            feature = "lang-cpp",
            feature = "lang-bash",
            feature = "lang-kotlin",
            feature = "lang-swift"
        )))]
        let (norm, py, ts, js, rs) = (1u16, 1u32, 1u32, 1u32, 1u32);

        let grammar_epochs = crate::lang_registry::implemented_grammar_epochs();
        let grammar_epochs_json =
            encode_canonical_grammar_epochs(&grammar_epochs).unwrap_or_else(|_| "{}".to_string());
        let grammar_epochs_blake3 =
            compute_grammar_epochs_blake3(&wt_id, &grammar_epochs_json);

        let _ = (JEVIDX_FORMAT_VERSION, enabled_tier1a_langs_mask);
        Self {
            worktree_id: wt_id,
            builder_semantics_ver: CURRENT_BUILDER_SEMANTICS_VER,
            ir_codec_version: IR_CODEC_VERSION,
            normalizer_ver: norm,
            py_grammar_epoch: py,
            ts_grammar_epoch: ts,
            js_grammar_epoch: js,
            rs_grammar_epoch: rs,
            grammar_epochs,
            grammar_epochs_json,
            grammar_epochs_blake3,
            enabled_langs_mask,
            resolution_profile_id,
        }
    }

    pub fn current_default_for_layout(layout: &GraphWorktreeLayout) -> Self {
        Self::current_for_worktree(
            layout.worktree_id.clone(),
            enabled_implemented_langs_mask(),
            RESOLUTION_PROFILE_ID_V1,
        )
    }

    pub fn matches_meta(&self, meta: &IrCacheMetaRow) -> bool {
        meta.worktree_id == self.worktree_id
            && meta.builder_semantics_ver == self.builder_semantics_ver
            && meta.ir_codec_version == self.ir_codec_version
            && meta.normalizer_ver == self.normalizer_ver
            && meta.py_grammar_epoch == self.py_grammar_epoch
            && meta.ts_grammar_epoch == self.ts_grammar_epoch
            && meta.js_grammar_epoch == self.js_grammar_epoch
            && meta.rs_grammar_epoch == self.rs_grammar_epoch
            && meta.enabled_langs_mask == self.enabled_langs_mask
            && meta.resolution_profile_id == self.resolution_profile_id
    }

    pub fn matches_meta_v2(&self, meta: &IrCacheMetaV2) -> bool {
        self.matches_meta(&meta.legacy)
            && meta.grammar_epochs == self.grammar_epochs
            && meta.grammar_epochs_json == self.grammar_epochs_json
            && meta.grammar_epochs_blake3 == self.grammar_epochs_blake3
    }
}

#[derive(Debug, Error)]
pub enum IrCacheError {
    #[error("rkyv codec error: {0}")]
    Codec(String),
    #[error("IR cache integrity mismatch: {0}")]
    Integrity(String),
    #[error("incompatible cached partition payload: {0}")]
    IncompatiblePartition(String),
    #[error("IR cache cap exceeded: {0}")]
    CapExceeded(String),
    #[error("IR invariant error after hydration: {0}")]
    Invariant(#[from] IrInvariantError),
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
#[derive(Debug, Error)]
pub(crate) enum CompactCacheLoadError {
    #[error(transparent)]
    Cache(#[from] IrCacheError),
    #[error(transparent)]
    Resource(#[from] crate::resource::ResourceBudgetError),
    #[error(transparent)]
    Scan(#[from] crate::scanner::SnapshotScanError),
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
impl From<crate::publish::PublishError> for CompactCacheLoadError {
    fn from(error: crate::publish::PublishError) -> Self {
        match error {
            crate::publish::PublishError::ResourceBudget(error) => Self::Resource(error),
            crate::publish::PublishError::Scan(error) => Self::Scan(error),
            other => Self::Cache(IrCacheError::Integrity(other.to_string())),
        }
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
pub(crate) fn admit_cache_working_set(
    governor: &mut crate::resource::ResourceGovernor,
    resource: &'static str,
    items: &[(usize, usize)],
) -> Result<crate::resource::AdmissionGuard, CompactCacheLoadError> {
    crate::partition_driver::admit_working_set(governor, resource, items).map_err(|err| match err {
        crate::resource::ResourceBudgetError::WorkingBudgetExceeded { .. } => {
            CompactCacheLoadError::Cache(IrCacheError::CapExceeded(err.to_string()))
        }
        other => CompactCacheLoadError::Resource(other),
    })
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
pub(crate) struct AdmittedPayload<'a> {
    bytes: Cow<'a, [u8]>,
    _guard: Option<crate::resource::AdmissionGuard>,
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
impl std::fmt::Debug for AdmittedPayload<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdmittedPayload")
            .field("len", &self.bytes.len())
            .finish()
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
impl<'a> std::ops::Deref for AdmittedPayload<'a> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.bytes.as_ref()
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
impl<'a> AdmittedPayload<'a> {
    #[allow(dead_code)]
    pub(crate) fn as_slice(&self) -> &[u8] {
        self.bytes.as_ref()
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
pub(crate) fn admit_stored_payload<'a>(
    stored: &'a [u8],
    limits: IrCacheLimits,
    governor: &mut crate::resource::ResourceGovernor,
) -> Result<AdmittedPayload<'a>, CompactCacheLoadError> {
    let mut single_acc = 0usize;
    let expected_len = validate_stored_cache_blob_bounds(
        stored,
        limits.max_blob_bytes,
        limits.max_total_hydrated_bytes,
        &mut single_acc,
    )?;
    if !stored.starts_with(IR_CACHE_LZ4_MAGIC) {
        return Ok(AdmittedPayload {
            bytes: Cow::Borrowed(stored),
            _guard: None,
        });
    }
    let guard = admit_cache_working_set(governor, "lz4-decompress", &[(1, expected_len)])?;
    let raw = lz4_block_decompress_exact(&stored[IR_CACHE_LZ4_HEADER_LEN..], expected_len)?;
    Ok(AdmittedPayload {
        bytes: Cow::Owned(raw),
        _guard: Some(guard),
    })
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
#[allow(dead_code)]
pub(crate) fn with_checked_cache_archive<T, O>(
    bytes: &[u8],
    governor: &mut crate::resource::ResourceGovernor,
    resource: &'static str,
    use_archive: impl FnOnce(&T::Archived) -> Result<O, IrCacheError>,
) -> Result<O, CompactCacheLoadError>
where
    T: rkyv::Archive,
    for<'a> T::Archived: rkyv::bytecheck::CheckBytes<rkyv::api::high::HighValidator<'a, rancor::Error>>,
{
    with_checked_cache_archive_gov::<T, O>(bytes, governor, resource, |archive, _| {
        use_archive(archive).map_err(CompactCacheLoadError::from)
    })
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
pub(crate) fn with_checked_cache_archive_gov<T, O>(
    bytes: &[u8],
    governor: &mut crate::resource::ResourceGovernor,
    resource: &'static str,
    use_archive: impl FnOnce(&T::Archived, &mut crate::resource::ResourceGovernor) -> Result<O, CompactCacheLoadError>,
) -> Result<O, CompactCacheLoadError>
where
    T: rkyv::Archive,
    for<'a> T::Archived: rkyv::bytecheck::CheckBytes<rkyv::api::high::HighValidator<'a, rancor::Error>>,
{
    with_checked_archive_admitting::<T, O>(bytes, governor, resource, admit_cache_decode, use_archive)
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
/// Admission of cache decoding: a working-budget denial is a cache-specific
/// capacity failure that permits the bounded fallback.
fn admit_cache_decode(
    governor: &mut crate::resource::ResourceGovernor, resource: &'static str, bytes: usize,
) -> Result<crate::resource::AdmissionGuard, CompactCacheLoadError> {
    admit_cache_working_set(governor, resource, &[(1, bytes)])
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
/// Admission of decoding inside a source build (cold replay of payloads the
/// same build just encoded): a denial is a genuine budget failure.
fn admit_source_decode(
    governor: &mut crate::resource::ResourceGovernor, resource: &'static str, bytes: usize,
) -> Result<crate::resource::AdmissionGuard, CompactCacheLoadError> {
    crate::partition_driver::admit_working_set(governor, resource, &[(1, bytes)]).map_err(CompactCacheLoadError::Resource)
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
/// Admits a decode working set: cache-specific capacity failure for stored
/// rows, genuine budget failure for payloads the running build encoded.
#[allow(dead_code)]
pub(crate) fn admit_decode(
    governor: &mut crate::resource::ResourceGovernor, resource: &'static str, bytes: usize, source: bool,
) -> Result<crate::resource::AdmissionGuard, CompactCacheLoadError> {
    if source { admit_source_decode(governor, resource, bytes) } else { admit_cache_decode(governor, resource, bytes) }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
type DecodeAdmission = fn(&mut crate::resource::ResourceGovernor, &'static str, usize)
    -> Result<crate::resource::AdmissionGuard, CompactCacheLoadError>;

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
fn with_checked_archive_admitting<T, O>(
    bytes: &[u8],
    governor: &mut crate::resource::ResourceGovernor,
    resource: &'static str,
    admit: DecodeAdmission,
    use_archive: impl FnOnce(&T::Archived, &mut crate::resource::ResourceGovernor) -> Result<O, CompactCacheLoadError>,
) -> Result<O, CompactCacheLoadError>
where
    T: rkyv::Archive,
    for<'a> T::Archived: rkyv::bytecheck::CheckBytes<rkyv::api::high::HighValidator<'a, rancor::Error>>,
{
    #[repr(C, align(16))]
    #[derive(Clone, Copy)]
    struct AlignedBlock([u8; 16]);

    let blocks = bytes.len().div_ceil(16);
    let _scratch = admit(governor, resource, blocks.checked_mul(16).ok_or_else(|| {
        IrCacheError::CapExceeded(format!("{resource} archive length overflows"))
    })?)?;
    let mut buf = crate::resource::allocate_admitted_vec(blocks, "compact-builder", resource)?;
    buf.resize(blocks, AlignedBlock([0; 16]));
    for (block, source) in buf.iter_mut().zip(bytes.chunks(16)) {
        block.0[..source.len()].copy_from_slice(source);
    }
    // The initialized, contiguous blocks have size and alignment 16 and
    // outlive archive access. The slice excludes any last-block padding.
    let aligned = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), bytes.len()) };
    let archive = rkyv::access::<T::Archived, rancor::Error>(aligned)
        .map_err(|error| IrCacheError::Codec(format!("{resource} bytecheck failed: {error}")))?;
    use_archive(archive, governor)
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
/// Decodes a checked archive into owned state under one reservation made
/// from the validated archive before any owned allocation: the deserialized
/// heap ([`DecodeHeap`]) plus the caller's bound for converting the decoded
/// value (`conversion`). The aligned archive copy keeps its own reservation
/// until conversion finishes; the returned guard covers the converted state
/// and must outlive it. A working-budget denial is cache-specific.
#[allow(dead_code)]
pub(crate) fn decode_archive_admitted<T, O, E>(
    bytes: &[u8],
    governor: &mut crate::resource::ResourceGovernor,
    resource: &'static str,
    conversion: impl FnOnce(&T::Archived, &mut DecodeBytes) -> Result<(), E>,
    convert: impl FnOnce(T) -> Result<O, IrCacheError>,
) -> Result<(O, crate::resource::AdmissionGuard), CompactCacheLoadError>
where
    E: Into<CompactCacheLoadError>,
    T: DecodeHeap,
    for<'a> T::Archived: rkyv::bytecheck::CheckBytes<rkyv::api::high::HighValidator<'a, rancor::Error>>
        + rkyv::Deserialize<T, rkyv::api::high::HighDeserializer<rancor::Error>>,
{
    decode_archive_admitting(bytes, governor, resource, admit_cache_decode, conversion, convert)
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
/// [`decode_archive_admitted`] inside a source build, where a working-budget
/// denial is a genuine budget failure rather than a cache fallback.
#[allow(dead_code)]
pub(crate) fn decode_archive_admitted_source<T, O, E>(
    bytes: &[u8],
    governor: &mut crate::resource::ResourceGovernor,
    resource: &'static str,
    conversion: impl FnOnce(&T::Archived, &mut DecodeBytes) -> Result<(), E>,
    convert: impl FnOnce(T) -> Result<O, IrCacheError>,
) -> Result<(O, crate::resource::AdmissionGuard), CompactCacheLoadError>
where
    E: Into<CompactCacheLoadError>,
    T: DecodeHeap,
    for<'a> T::Archived: rkyv::bytecheck::CheckBytes<rkyv::api::high::HighValidator<'a, rancor::Error>>
        + rkyv::Deserialize<T, rkyv::api::high::HighDeserializer<rancor::Error>>,
{
    decode_archive_admitting(bytes, governor, resource, admit_source_decode, conversion, convert)
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
/// Governed counterpart of [`decode_rkyv`]: the same blob and aggregate
/// hydration caps, then [`decode_archive_admitted`] (`source == false`) or
/// [`decode_archive_admitted_source`] (`source == true`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn decode_rkyv_admitted<T, O, E>(
    bytes: &[u8],
    max_blob_bytes: usize,
    max_total_bytes: usize,
    decoded_acc: &mut usize,
    governor: &mut crate::resource::ResourceGovernor,
    resource: &'static str,
    source: bool,
    conversion: impl FnOnce(&T::Archived, &mut DecodeBytes) -> Result<(), E>,
    convert: impl FnOnce(T) -> Result<O, IrCacheError>,
) -> Result<(O, crate::resource::AdmissionGuard), CompactCacheLoadError>
where
    E: Into<CompactCacheLoadError>,
    T: DecodeHeap,
    for<'a> T::Archived: rkyv::bytecheck::CheckBytes<rkyv::api::high::HighValidator<'a, rancor::Error>>
        + rkyv::Deserialize<T, rkyv::api::high::HighDeserializer<rancor::Error>>,
{
    if bytes.len() > max_blob_bytes {
        return Err(IrCacheError::CapExceeded(format!(
            "blob len {} exceeds max_blob_bytes {}",
            bytes.len(),
            max_blob_bytes
        )).into());
    }
    let next_acc = decoded_acc.saturating_add(bytes.len());
    if next_acc > max_total_bytes {
        return Err(IrCacheError::CapExceeded(format!(
            "total decoded bytes {next_acc} exceeds max_total_hydrated_bytes {max_total_bytes}"
        )).into());
    }
    *decoded_acc = next_acc;
    let admit: DecodeAdmission = if source { admit_source_decode } else { admit_cache_decode };
    decode_archive_admitting(bytes, governor, resource, admit, conversion, convert)
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
fn decode_archive_admitting<T, O, E>(
    bytes: &[u8],
    governor: &mut crate::resource::ResourceGovernor,
    resource: &'static str,
    admit: DecodeAdmission,
    conversion: impl FnOnce(&T::Archived, &mut DecodeBytes) -> Result<(), E>,
    convert: impl FnOnce(T) -> Result<O, IrCacheError>,
) -> Result<(O, crate::resource::AdmissionGuard), CompactCacheLoadError>
where
    E: Into<CompactCacheLoadError>,
    T: DecodeHeap,
    for<'a> T::Archived: rkyv::bytecheck::CheckBytes<rkyv::api::high::HighValidator<'a, rancor::Error>>
        + rkyv::Deserialize<T, rkyv::api::high::HighDeserializer<rancor::Error>>,
{
    with_checked_archive_admitting::<T, _>(bytes, governor, resource, admit, |archived, gov| {
        let mut acc = DecodeBytes::default();
        T::decode_heap(archived, &mut acc).map_err(CompactCacheLoadError::Resource)?;
        conversion(archived, &mut acc).map_err(Into::into)?;
        let guard = admit(gov, resource, acc.bytes())?;
        let value = rkyv::deserialize::<T, rancor::Error>(archived)
            .map_err(|error| IrCacheError::Codec(format!("{resource} decode failed: {error}")))?;
        Ok((convert(value)?, guard))
    })
}

#[cfg(any(feature = "lang-rust", feature = "lang-typescript", feature = "lang-javascript"))]
pub(crate) struct CachedEditClosure {
    previous: crate::dep_store::DependencyStore,
    paths: crate::dep_store::GenerationFileReconciliation,
    surviving: crate::dep_store::FileBitSet,
    seeds: BTreeSet<u32>,
    approximate: BTreeSet<u32>,
    scheduled: BTreeSet<usize>,
    additions: BTreeSet<usize>,
}

#[cfg(any(feature = "lang-rust", feature = "lang-typescript", feature = "lang-javascript"))]
impl CachedEditClosure {
    pub(crate) fn new(
        previous: &[HydratedPartitionFile], old_paths: &[&str], new_paths: &[&str],
        gov: &crate::resource::ResourceGovernor,
    ) -> Result<Self, CompactCacheLoadError> {
        use crate::dep_store::GenerationFileReconciliation;
        let paths = GenerationFileReconciliation::from_sorted_canonical_paths(old_paths, new_paths, gov)
            .map_err(cache_reconcile_error)?;
        let surviving = paths.surviving_new_file_bitset(gov).map_err(cache_reconcile_error)?;
        let previous = cached_explicit_dependencies(old_paths,
            previous.iter().enumerate().map(|(index, row)| (index, &row.expected_file_deps)), gov)?;
        Ok(Self {
            previous, paths, surviving, seeds: BTreeSet::new(), approximate: BTreeSet::new(),
            scheduled: BTreeSet::new(), additions: BTreeSet::new(),
        })
    }

    pub(crate) fn previous_file(&mut self, index: usize, probe_changed: bool, approximate: bool) {
        use crate::dep_store::CompactFileId;
        let shared = self.paths.old_to_shared(CompactFileId(index as u32)).expect("bound previous path");
        match self.paths.shared_to_new(shared) {
            Some(current) if probe_changed => {
                self.scheduled.insert(current.0 as usize);
                self.seeds.insert(shared);
            }
            None => {
                self.seeds.insert(shared);
                if approximate {
                    self.approximate.insert(shared);
                }
            }
            Some(_) => {}
        }
    }

    fn current_shared(&self, index: usize) -> u32 {
        self.paths.new_to_shared(crate::dep_store::CompactFileId(index as u32)).expect("bound current path")
    }

    pub(crate) fn dirty_file(&mut self, index: usize, propagate: bool, approximate: bool) {
        let shared = self.current_shared(index);
        self.scheduled.insert(index);
        if propagate || approximate {
            self.seeds.insert(shared);
        }
        if approximate {
            self.approximate.insert(shared);
        }
    }

    pub(crate) fn added_file(&mut self, index: usize) {
        self.scheduled.insert(index);
        self.additions.insert(index);
    }

    fn expand(
        &self, current: &crate::dep_store::DependencyStore, seeds: &BTreeSet<u32>,
    ) -> Result<BTreeSet<usize>, CompactCacheLoadError> {
        let seeds: Vec<_> = seeds.iter().copied().collect();
        let found = crate::dep_store::DependencyStore::expand_transitive_dependents_union(
            &self.previous, current, &self.paths, &seeds, &self.surviving, self.paths.shared_count(),
        ).map_err(cache_reconcile_error)?;
        Ok(found.iter().map(|&shared| {
            self.paths.shared_to_new(shared).expect("closure contains surviving paths").0 as usize
        }).collect())
    }

    pub(crate) fn resolve(
        mut self, paths: &[&str], rows: &mut [HydratedPartitionFile], mut force: bool,
        gov: &mut crate::resource::ResourceGovernor,
        mut resolve_row: impl FnMut(usize, &HydratedPartitionFile, &mut crate::resource::ResourceGovernor)
            -> Result<HydratedPartitionFile, CompactCacheLoadError>,
    ) -> Result<usize, CompactCacheLoadError> {
        if !force {
            let empty = cached_explicit_dependencies(paths, std::iter::empty(), gov)?;
            self.scheduled.extend(self.expand(&empty, &self.seeds)?);
        }
        let mut resolved = BTreeSet::new();
        let max_waves = rows.len().min(64) + 1;
        for step in 0..=max_waves {
            let mut wave: BTreeSet<_> = self.scheduled.difference(&resolved).copied().collect();
            if step == max_waves && !wave.is_empty() {
                force = true;
            }
            if force {
                wave.extend(0..rows.len());
            }
            if wave.is_empty() {
                break;
            }
            let mut active = BTreeSet::new();
            for &index in &wave {
                let next = resolve_row(index, &rows[index], gov)?;
                let shared = self.current_shared(index);
                if next.resolution_completeness == "conservative_approximate"
                    && (self.additions.contains(&index) || self.seeds.contains(&shared))
                {
                    self.approximate.insert(shared);
                }
                if self.seeds.contains(&shared) || self.approximate.contains(&shared) {
                    active.insert(shared);
                }
                rows[index] = next;
            }
            resolved.extend(&wave);
            if force {
                break;
            }
            if !active.is_empty() {
                let current = cached_explicit_dependencies(paths,
                    wave.iter().map(|&index| (index, &rows[index].expected_file_deps)), gov)?;
                self.scheduled.extend(self.expand(&current, &active)?);
            }
        }
        if !self.approximate.is_empty() {
            let current = cached_explicit_dependencies(paths,
                rows.iter().enumerate().map(|(index, row)| (index, &row.expected_file_deps)), gov)?;
            if !self.expand(&current, &self.approximate)?.is_subset(&resolved) {
                return Err(IrCacheError::Integrity("cached incremental invalidation closure was incomplete".into()).into());
            }
        }
        Ok(resolved.len())
    }
}

#[cfg(any(feature = "lang-rust", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-bash", feature = "lang-csharp"))]
pub(crate) fn cached_explicit_dependencies<'a>(
    paths: &[&str],
    rows: impl IntoIterator<Item = (usize, &'a BTreeSet<String>)>,
    gov: &crate::resource::ResourceGovernor,
) -> Result<crate::dep_store::DependencyStore, CompactCacheLoadError> {
    use crate::dep_store::{CompactFileId, DependencyStore};
    use crate::resource::CapacityClass::TransientWorking;

    let mut deps = DependencyStore::new_for_canonical_paths(paths.iter().copied(), gov)
        .map_err(cache_reconcile_error)?;
    let mut forward = gov.budgeted_vec(TransientWorking, "cache-edit-closure", "forward")?;
    let mut reverse = gov.budgeted_vec(TransientWorking, "cache-edit-closure", "reverse")?;
    for (index, targets) in rows {
        let source = CompactFileId(index as u32);
        for target in targets {
            let target = paths.binary_search(&target.as_str()).map_err(|_| {
                IrCacheError::Integrity(format!("unknown cached dependency target '{target}'"))
            })?;
            let target = CompactFileId(target as u32);
            forward.try_push((source, target))?;
            reverse.try_push((target, source))?;
        }
    }
    forward.sort_unstable_by(Ord::cmp);
    reverse.sort_unstable_by(Ord::cmp);
    deps.replace_explicit(forward.as_slice(), reverse.as_slice(), &[], &[])?;
    Ok(deps)
}

#[cfg(any(feature = "lang-rust", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-bash", feature = "lang-java", feature = "lang-go", feature = "lang-csharp"))]
pub(crate) fn cache_reconcile_error(
    error: crate::dep_store::GenerationReconcileError,
) -> CompactCacheLoadError {
    match error {
        crate::dep_store::GenerationReconcileError::Resource(error) => error.into(),
        other => IrCacheError::Integrity(other.to_string()).into(),
    }
}

// ---------------------------------------------------------------------------
// Checked rkyv 0.8.18 encode / decode & BLAKE3-256 framing
// ---------------------------------------------------------------------------

#[allow(dead_code)]
pub(crate) fn encode_rkyv<T>(value: &T) -> Result<Vec<u8>, IrCacheError>
where
    T: for<'a> rkyv::Serialize<
        rkyv::api::high::HighSerializer<
            AlignedVec,
            rkyv::ser::allocator::ArenaHandle<'a>,
            rancor::Error,
        >,
    >,
{
    let aligned = rkyv::to_bytes::<rancor::Error>(value)
        .map_err(|e| IrCacheError::Codec(e.to_string()))?;
    Ok(aligned.into_vec())
}

// ---------------------------------------------------------------------------
// Budgeted zero-copy rkyv serializer & pure-Rust LZ4 block blob framing
// ---------------------------------------------------------------------------

#[derive(Debug, Error)]
#[error("{0}")]
struct BudgetedRkyvWriterError(String);

pub(crate) struct BudgetedRkyvWriter<'g> {
    buf: Vec<u8>,
    prefix_len: usize,
    max_payload_bytes: usize,
    gov: Option<&'g mut crate::resource::ResourceGovernor>,
    buf_guard: Option<crate::resource::AdmissionGuard>,
    cap_exceeded: Option<String>,
}

impl<'g> BudgetedRkyvWriter<'g> {
    fn new(
        prefix: &[u8],
        max_payload_bytes: usize,
        initial_payload_hint: usize,
        mut gov: Option<&'g mut crate::resource::ResourceGovernor>,
    ) -> Result<Self, IrCacheError> {
        let max_total = prefix.len().saturating_add(max_payload_bytes);
        let initial_cap = prefix
            .len()
            .saturating_add(initial_payload_hint.min(max_payload_bytes))
            .clamp(prefix.len(), max_total.max(prefix.len()));
        let buf_guard = if let Some(g) = gov.as_deref_mut() {
            Some(
                g.try_admit_guard(
                    crate::resource::CapacityClass::TransientWorking,
                    "ir-cache-encode",
                    "rkyv-writer-buf",
                    initial_cap as u64,
                )
                .map_err(|e| match e {
                    crate::resource::ResourceBudgetError::WorkingBudgetExceeded { .. } => {
                        IrCacheError::CapExceeded(e.to_string())
                    }
                    other => IrCacheError::Codec(other.to_string()),
                })?,
            )
        } else {
            None
        };
        let mut buf = Vec::new();
        if initial_cap > 0 {
            buf.try_reserve_exact(initial_cap).map_err(|_| {
                IrCacheError::CapExceeded(format!(
                    "rkyv writer initial reservation failed ({initial_cap} bytes)"
                ))
            })?;
        }
        buf.extend_from_slice(prefix);
        Ok(Self {
            buf,
            prefix_len: prefix.len(),
            max_payload_bytes,
            gov,
            buf_guard,
            cap_exceeded: None,
        })
    }
}

impl rkyv::ser::Positional for BudgetedRkyvWriter<'_> {
    #[inline]
    fn pos(&self) -> usize {
        self.buf.len() - self.prefix_len
    }
}

impl rkyv::ser::Writer<rancor::Error> for BudgetedRkyvWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> Result<(), rancor::Error> {
        let Some(next_payload) = self.pos().checked_add(bytes.len()) else {
            let msg = "rkyv writer payload length overflow".to_owned();
            self.cap_exceeded = Some(msg.clone());
            return Err(rancor::Error::new(BudgetedRkyvWriterError(msg)));
        };
        if next_payload > self.max_payload_bytes {
            let msg = format!(
                "rkyv encoded payload {next_payload} bytes exceeds max_blob_bytes {}",
                self.max_payload_bytes
            );
            self.cap_exceeded = Some(msg.clone());
            return Err(rancor::Error::new(BudgetedRkyvWriterError(msg)));
        }
        let needed_len = self.buf.len() + bytes.len();
        if needed_len > self.buf.capacity() {
            let max_total = self.prefix_len.saturating_add(self.max_payload_bytes);
            let target_cap = needed_len
                .checked_next_power_of_two()
                .unwrap_or(max_total)
                .clamp(needed_len, max_total);
            let old_cap = self.buf.capacity();
            let delta = target_cap.saturating_sub(old_cap);
            let mut overlap_guard = None;
            if let Some(gov) = self.gov.as_deref_mut() {
                if old_cap > 0 {
                    match gov.try_admit_guard(
                        crate::resource::CapacityClass::TransientWorking,
                        "ir-cache-encode",
                        "rkyv-writer-overlap",
                        old_cap as u64,
                    ) {
                        Ok(guard) => overlap_guard = Some(guard),
                        Err(err) => {
                            let msg = err.to_string();
                            self.cap_exceeded = Some(msg.clone());
                            return Err(rancor::Error::new(BudgetedRkyvWriterError(msg)));
                        }
                    }
                }
                if delta > 0 {
                    match gov.try_admit_guard(
                        crate::resource::CapacityClass::TransientWorking,
                        "ir-cache-encode",
                        "rkyv-writer-buf",
                        delta as u64,
                    ) {
                        Ok(guard) => {
                            if let Some(existing) = self.buf_guard.as_mut() {
                                existing.absorb(guard);
                            } else {
                                self.buf_guard = Some(guard);
                            }
                        }
                        Err(err) => {
                            drop(overlap_guard);
                            let msg = err.to_string();
                            self.cap_exceeded = Some(msg.clone());
                            return Err(rancor::Error::new(BudgetedRkyvWriterError(msg)));
                        }
                    }
                }
            }
            if let Err(_e) = self.buf.try_reserve_exact(target_cap.saturating_sub(self.buf.len())) {
                drop(overlap_guard);
                let msg = format!(
                    "rkyv writer buffer reserve failed ({target_cap} bytes)"
                );
                self.cap_exceeded = Some(msg.clone());
                return Err(rancor::Error::new(BudgetedRkyvWriterError(msg)));
            }
            drop(overlap_guard);
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }
}

#[allow(dead_code)]
fn encode_rkyv_with_prefix_core<T>(
    value: &T,
    prefix: &[u8],
    max_blob_bytes: usize,
    initial_payload_hint: usize,
    initial_scratch_bytes: usize,
    mut gov: Option<&mut crate::resource::ResourceGovernor>,
) -> Result<(Vec<u8>, Option<crate::resource::AdmissionGuard>), IrCacheError>
where
    T: for<'a, 'g> rkyv::Serialize<
        rkyv::rancor::Strategy<
            rkyv::ser::Serializer<
                BudgetedRkyvWriter<'g>,
                rkyv::ser::allocator::SubAllocator<'a>,
                rkyv::ser::sharing::Unshare,
            >,
            rancor::Error,
        >,
    >,
{
    let max_payload = max_blob_bytes.saturating_sub(prefix.len());
    if max_blob_bytes < prefix.len() || initial_payload_hint > max_payload {
        return Err(IrCacheError::CapExceeded(format!(
            "encoded blob lower bound {} exceeds max_blob_bytes {}",
            prefix.len().saturating_add(initial_payload_hint),
            max_blob_bytes
        )));
    }
    const MAX_SCRATCH_CAP: usize = 64 * 1024 * 1024;
    let scratch_ceiling = max_blob_bytes.clamp(64 * 1024, MAX_SCRATCH_CAP);
    let mut scratch_cap = initial_scratch_bytes.clamp(8 * 1024, scratch_ceiling);

    loop {
        let mut scratch_guard = if let Some(g) = gov.as_deref_mut() {
            Some(
                g.try_admit_guard(
                    crate::resource::CapacityClass::TransientWorking,
                    "ir-cache-encode",
                    "rkyv-scratch",
                    scratch_cap as u64,
                )
                .map_err(|e| match e {
                    crate::resource::ResourceBudgetError::WorkingBudgetExceeded { .. } => {
                        IrCacheError::CapExceeded(e.to_string())
                    }
                    other => IrCacheError::Codec(other.to_string()),
                })?,
            )
        } else {
            None
        };
        let mut scratch_buf: Vec<MaybeUninit<u8>> = Vec::new();
        scratch_buf.try_reserve_exact(scratch_cap).map_err(|_| {
            IrCacheError::CapExceeded(format!(
                "rkyv scratch reservation failed ({scratch_cap} bytes)"
            ))
        })?;
        scratch_buf.resize_with(scratch_cap, MaybeUninit::uninit);

        let writer = BudgetedRkyvWriter::new(
            prefix,
            max_payload,
            initial_payload_hint,
            gov.as_deref_mut(),
        )?;
        let res = {
            let sub_alloc = rkyv::ser::allocator::SubAllocator::new(&mut scratch_buf);
            let mut serializer = rkyv::ser::Serializer::new(
                writer,
                sub_alloc,
                rkyv::ser::sharing::Unshare,
            );
            let ser_res = rkyv::api::serialize_using::<_, rancor::Error>(value, &mut serializer);
            let (writer, _, _) = serializer.into_raw_parts();
            ser_res.map(|_| (writer.buf, writer.buf_guard)).map_err(|e| {
                if let Some(msg) = writer.cap_exceeded {
                    (true, msg)
                } else {
                    (false, e.to_string())
                }
            })
        };
        drop(scratch_buf);
        let _ = scratch_guard.take();
        match res {
            Ok((buf, buf_guard)) => return Ok((buf, buf_guard)),
            Err((true, msg)) => return Err(IrCacheError::CapExceeded(msg)),
            Err((false, msg)) => {
                // In release builds without rancor/alloc, rancor::Error omits the
                // SubAllocator error text, so retry on any non-writer failure until
                // scratch_cap reaches scratch_ceiling (governor-admitted each step).
                if scratch_cap < scratch_ceiling {
                    scratch_cap = scratch_cap.saturating_mul(2).min(scratch_ceiling);
                    continue;
                }
                return Err(IrCacheError::Codec(msg));
            }
        }
    }
}

#[allow(dead_code)]
pub(crate) fn encode_rkyv_admitted_with_prefix_guarded<T>(
    value: &T,
    prefix: &[u8],
    max_blob_bytes: usize,
    initial_payload_hint: usize,
    initial_scratch_bytes: usize,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<(Vec<u8>, crate::resource::AdmissionGuard), IrCacheError>
where
    T: for<'a, 'g> rkyv::Serialize<
        rkyv::rancor::Strategy<
            rkyv::ser::Serializer<
                BudgetedRkyvWriter<'g>,
                rkyv::ser::allocator::SubAllocator<'a>,
                rkyv::ser::sharing::Unshare,
            >,
            rancor::Error,
        >,
    >,
{
    let (buf, guard) = encode_rkyv_with_prefix_core(
        value,
        prefix,
        max_blob_bytes,
        initial_payload_hint,
        initial_scratch_bytes,
        Some(gov),
    )?;
    Ok((
        buf,
        guard.expect("governor-admitted rkyv writer always returns an admission guard"),
    ))
}

#[allow(dead_code)]
pub(crate) fn encode_rkyv_admitted_with_prefix<T>(
    value: &T,
    prefix: &[u8],
    max_blob_bytes: usize,
    initial_payload_hint: usize,
    initial_scratch_bytes: usize,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<Vec<u8>, IrCacheError>
where
    T: for<'a, 'g> rkyv::Serialize<
        rkyv::rancor::Strategy<
            rkyv::ser::Serializer<
                BudgetedRkyvWriter<'g>,
                rkyv::ser::allocator::SubAllocator<'a>,
                rkyv::ser::sharing::Unshare,
            >,
            rancor::Error,
        >,
    >,
{
    encode_rkyv_admitted_with_prefix_guarded(
        value,
        prefix,
        max_blob_bytes,
        initial_payload_hint,
        initial_scratch_bytes,
        gov,
    )
    .map(|(buf, _guard)| buf)
}

#[allow(dead_code)]
pub(crate) fn encode_rkyv_with_prefix<T>(
    value: &T,
    prefix: &[u8],
    max_blob_bytes: usize,
) -> Result<Vec<u8>, IrCacheError>
where
    T: for<'a, 'g> rkyv::Serialize<
        rkyv::rancor::Strategy<
            rkyv::ser::Serializer<
                BudgetedRkyvWriter<'g>,
                rkyv::ser::allocator::SubAllocator<'a>,
                rkyv::ser::sharing::Unshare,
            >,
            rancor::Error,
        >,
    >,
{
    encode_rkyv_with_prefix_core(value, prefix, max_blob_bytes, 0, 64 * 1024, None)
        .map(|(buf, _)| buf)
}

pub(crate) const IR_CACHE_LZ4_MAGIC: &[u8; 8] = b"PNLZ4V1\0";
pub(crate) const IR_CACHE_LZ4_HEADER_LEN: usize = 16;
pub(crate) const IR_CACHE_LZ4_FILE_MIN_BYTES: usize = 24_576;
pub(crate) const IR_CACHE_LZ4_COMMUNITY_MIN_BYTES: usize = 524_288;

fn lz4_hash4(src: &[u8], pos: usize) -> usize {
    let v = u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]]);
    (v.wrapping_mul(2_654_435_761) >> 20) as usize
}

fn lz4_write_ext_len(out: &mut Vec<u8>, mut rem: usize) {
    while rem >= 255 {
        out.push(255);
        rem -= 255;
    }
    out.push(rem as u8);
}

fn lz4_block_compress_into(src: &[u8], out: &mut Vec<u8>, max_out: usize) -> bool {
    const MINMATCH: usize = 4;
    const MFLIMIT: usize = 12;
    const LASTLITERALS: usize = 5;
    const MAX_DISTANCE: usize = 65_535;
    const SKIP_STRENGTH: usize = 6;

    if src.len() <= MFLIMIT {
        let lit_ext = if src.len() >= 15 {
            (src.len() - 15) / 255 + 1
        } else {
            0
        };
        if out
            .len()
            .saturating_add(1)
            .saturating_add(lit_ext)
            .saturating_add(src.len())
            >= max_out
        {
            return false;
        }
        out.push(((src.len().min(15)) as u8) << 4);
        if src.len() >= 15 {
            lz4_write_ext_len(out, src.len() - 15);
        }
        out.extend_from_slice(src);
        return out.len() < max_out;
    }

    let mut hash_table = [u32::MAX; 4096];
    let limit = src.len() - MFLIMIT;
    let match_limit = src.len() - LASTLITERALS;

    hash_table[lz4_hash4(src, 0)] = 0;
    let mut ip = 1usize;
    let mut anchor = 0usize;

    while ip < limit {
        let mut forward = ip;
        let mut step = 1usize;
        let mut search_match_nb = 1usize << SKIP_STRENGTH;
        let mut found_ref = None;

        loop {
            let cur = forward;
            forward = cur + step;
            step = search_match_nb >> SKIP_STRENGTH;
            search_match_nb += 1;
            if forward > limit {
                break;
            }
            let h = lz4_hash4(src, cur);
            let ref_idx = hash_table[h];
            hash_table[h] = cur as u32;
            if ref_idx != u32::MAX {
                let r = ref_idx as usize;
                if cur - r <= MAX_DISTANCE && src[r..r + 4] == src[cur..cur + 4] {
                    ip = cur;
                    found_ref = Some(r);
                    break;
                }
            }
        }

        let Some(mut r) = found_ref else {
            break;
        };

        while ip > anchor && r > 0 && src[ip - 1] == src[r - 1] {
            ip -= 1;
            r -= 1;
        }

        let lit_len = ip - anchor;
        let lit_ext = if lit_len >= 15 {
            (lit_len - 15) / 255 + 1
        } else {
            0
        };
        if out
            .len()
            .saturating_add(1)
            .saturating_add(lit_ext)
            .saturating_add(lit_len)
            .saturating_add(2)
            >= max_out
        {
            return false;
        }
        let tok_idx = out.len();
        out.push(((lit_len.min(15)) as u8) << 4);
        if lit_len >= 15 {
            lz4_write_ext_len(out, lit_len - 15);
        }
        out.extend_from_slice(&src[anchor..ip]);

        let mut ml = MINMATCH;
        while ip + ml < match_limit && src[ip + ml] == src[r + ml] {
            ml += 1;
        }

        let offset = (ip - r) as u16;
        out.extend_from_slice(&offset.to_le_bytes());

        let m_ext = ml - MINMATCH;
        if m_ext >= 15 {
            let m_ext_bytes = (m_ext - 15) / 255 + 1;
            if out.len().saturating_add(m_ext_bytes) >= max_out {
                return false;
            }
            out[tok_idx] |= 15;
            lz4_write_ext_len(out, m_ext - 15);
        } else {
            out[tok_idx] |= m_ext as u8;
        }

        ip += ml;
        anchor = ip;
        if ip >= 2 && ip < limit {
            hash_table[lz4_hash4(src, ip - 2)] = (ip - 2) as u32;
        }
    }

    let last_lit = src.len() - anchor;
    let est_ext = if last_lit >= 15 {
        (last_lit - 15) / 255 + 1
    } else {
        0
    };
    if out.len().saturating_add(1).saturating_add(est_ext).saturating_add(last_lit) >= max_out {
        return false;
    }
    out.push(((last_lit.min(15)) as u8) << 4);
    if last_lit >= 15 {
        lz4_write_ext_len(out, last_lit - 15);
    }
    out.extend_from_slice(&src[anchor..]);
    out.len() < max_out
}

fn lz4_block_decompress_exact(src: &[u8], expected_len: usize) -> Result<Vec<u8>, IrCacheError> {
    let mut out = Vec::new();
    out.try_reserve_exact(expected_len).map_err(|_| {
        IrCacheError::CapExceeded(format!(
            "LZ4 decompress target {expected_len} bytes could not be reserved"
        ))
    })?;
    let mut pos = 0usize;
    while pos < src.len() {
        let token = src[pos];
        pos += 1;
        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                if pos >= src.len() {
                    return Err(IrCacheError::Codec("truncated LZ4 literal length".to_owned()));
                }
                let b = src[pos];
                pos += 1;
                lit_len = lit_len
                    .checked_add(b as usize)
                    .ok_or_else(|| IrCacheError::Codec("LZ4 literal length overflow".to_owned()))?;
                if b != 255 {
                    break;
                }
            }
        }
        let lit_end = pos
            .checked_add(lit_len)
            .filter(|&end| end <= src.len())
            .ok_or_else(|| IrCacheError::Codec("LZ4 literal exceeds input slice".to_owned()))?;
        if out.len().checked_add(lit_len).is_none_or(|n| n > expected_len) {
            return Err(IrCacheError::Codec(
                "LZ4 literals exceed declared uncompressed_len".to_owned(),
            ));
        }
        out.extend_from_slice(&src[pos..lit_end]);
        pos = lit_end;
        if pos == src.len() {
            break;
        }
        if pos + 2 > src.len() {
            return Err(IrCacheError::Codec("truncated LZ4 match offset".to_owned()));
        }
        let offset = u16::from_le_bytes([src[pos], src[pos + 1]]) as usize;
        pos += 2;
        if offset == 0 || offset > out.len() {
            return Err(IrCacheError::Codec(format!(
                "invalid LZ4 match offset {offset} at out_len {}",
                out.len()
            )));
        }
        let mut match_len = ((token & 0x0f) as usize) + 4;
        if (token & 0x0f) == 15 {
            loop {
                if pos >= src.len() {
                    return Err(IrCacheError::Codec("truncated LZ4 match length".to_owned()));
                }
                let b = src[pos];
                pos += 1;
                match_len = match_len
                    .checked_add(b as usize)
                    .ok_or_else(|| IrCacheError::Codec("LZ4 match length overflow".to_owned()))?;
                if b != 255 {
                    break;
                }
            }
        }
        if out.len().checked_add(match_len).is_none_or(|n| n > expected_len) {
            return Err(IrCacheError::Codec(
                "LZ4 match exceeds declared uncompressed_len".to_owned(),
            ));
        }
        let match_start = out.len() - offset;
        if offset >= match_len {
            out.extend_from_within(match_start..match_start + match_len);
        } else if offset == 1 {
            let byte = out[match_start];
            out.resize(out.len() + match_len, byte);
        } else {
            let mut rem = match_len;
            while rem > 0 {
                let avail = out.len() - match_start;
                let step = rem.min(avail);
                out.extend_from_within(match_start..match_start + step);
                rem -= step;
            }
        }
    }
    if pos != src.len() || out.len() != expected_len {
        return Err(IrCacheError::Codec(format!(
            "LZ4 decoded {} bytes, expected {}",
            out.len(),
            expected_len
        )));
    }
    Ok(out)
}

#[allow(dead_code)]
pub(crate) fn maybe_compress_cache_blob(
    raw: Vec<u8>,
    min_threshold: usize,
    gov: Option<&mut crate::resource::ResourceGovernor>,
) -> Result<Vec<u8>, IrCacheError> {
    maybe_compress_cache_blob_guarded(raw, min_threshold, gov).map(|(out, _guard)| out)
}

/// Like [`maybe_compress_cache_blob`], but returns the guard that admitted the
/// compressed output so the caller can keep it until a new owner holds its own
/// reservation. `None` means `raw` was returned unchanged under its existing
/// reservation (or no governor was supplied).
pub(crate) fn maybe_compress_cache_blob_guarded(
    raw: Vec<u8>,
    min_threshold: usize,
    mut gov: Option<&mut crate::resource::ResourceGovernor>,
) -> Result<(Vec<u8>, Option<crate::resource::AdmissionGuard>), IrCacheError> {
    if raw.starts_with(IR_CACHE_LZ4_MAGIC)
        || raw.len() < min_threshold
        || raw.len() > u32::MAX as usize
    {
        return Ok((raw, None));
    }
    let _scratch_guard = if let Some(g) = gov.as_deref_mut() {
        Some(
            g.try_admit_guard(
                crate::resource::CapacityClass::TransientWorking,
                "ir-cache-encode",
                "lz4-compress-scratch",
                raw.len().saturating_add(16_384) as u64,
            )
            .map_err(|e| match e {
                crate::resource::ResourceBudgetError::WorkingBudgetExceeded { .. } => {
                    IrCacheError::CapExceeded(e.to_string())
                }
                other => IrCacheError::Codec(other.to_string()),
            })?,
        )
    } else {
        None
    };

    let mut scratch = Vec::new();
    scratch.try_reserve_exact(raw.len()).map_err(|_| {
        IrCacheError::CapExceeded(format!(
            "LZ4 compression scratch reserve failed ({} bytes)",
            raw.len()
        ))
    })?;
    scratch.extend_from_slice(IR_CACHE_LZ4_MAGIC);
    scratch.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    scratch.extend_from_slice(&0u32.to_le_bytes());
    let compressed = lz4_block_compress_into(&raw, &mut scratch, raw.len());
    if !compressed || scratch.len() >= raw.len() {
        return Ok((raw, None));
    }
    let comp_len = (scratch.len() - IR_CACHE_LZ4_HEADER_LEN) as u32;
    scratch[12..16].copy_from_slice(&comp_len.to_le_bytes());
    let out_len = scratch.len();
    let out_guard = if let Some(g) = gov.as_deref_mut() {
        Some(
            g.try_admit_guard(
                crate::resource::CapacityClass::TransientWorking,
                "ir-cache-encode",
                "lz4-compress-out",
                out_len as u64,
            )
            .map_err(|e| match e {
                crate::resource::ResourceBudgetError::WorkingBudgetExceeded { .. } => {
                    IrCacheError::CapExceeded(e.to_string())
                }
                other => IrCacheError::Codec(other.to_string()),
            })?,
        )
    } else {
        None
    };
    drop(raw);
    let mut out = Vec::new();
    out.try_reserve_exact(out_len).map_err(|_| {
        IrCacheError::CapExceeded(format!("LZ4 exact output reserve failed ({out_len} bytes)"))
    })?;
    out.extend_from_slice(&scratch);
    Ok((out, out_guard))
}

#[allow(dead_code)]
pub(crate) fn stored_uncompressed_len(stored: &[u8]) -> usize {
    if stored.starts_with(IR_CACHE_LZ4_MAGIC) && stored.len() >= IR_CACHE_LZ4_HEADER_LEN {
        u32::from_le_bytes(stored[8..12].try_into().expect("4 bytes")) as usize
    } else {
        stored.len()
    }
}

pub(crate) fn validate_stored_cache_blob_bounds(
    stored: &[u8],
    max_blob_bytes: usize,
    max_total_hydrated_bytes: usize,
    hydrated_acc: &mut usize,
) -> Result<usize, IrCacheError> {
    if !stored.starts_with(IR_CACHE_LZ4_MAGIC) {
        if stored.len() > max_blob_bytes {
            return Err(IrCacheError::CapExceeded(format!(
                "blob len {} exceeds max_blob_bytes {}",
                stored.len(),
                max_blob_bytes
            )));
        }
        let next = hydrated_acc.checked_add(stored.len()).ok_or_else(|| {
            IrCacheError::CapExceeded("hydrated byte counter overflow".to_owned())
        })?;
        if next > max_total_hydrated_bytes {
            return Err(IrCacheError::CapExceeded(format!(
                "total hydrated bytes {next} exceeds max_total_hydrated_bytes {max_total_hydrated_bytes}"
            )));
        }
        *hydrated_acc = next;
        return Ok(stored.len());
    }

    if stored.len() < IR_CACHE_LZ4_HEADER_LEN {
        return Err(IrCacheError::Codec(
            "truncated PNLZ4V1 cache blob header".to_owned(),
        ));
    }
    let uncompressed_len =
        u32::from_le_bytes(stored[8..12].try_into().expect("4 bytes")) as usize;
    let compressed_len =
        u32::from_le_bytes(stored[12..16].try_into().expect("4 bytes")) as usize;
    if IR_CACHE_LZ4_HEADER_LEN.checked_add(compressed_len) != Some(stored.len()) {
        return Err(IrCacheError::Codec(format!(
            "PNLZ4V1 length mismatch: header {} vs actual {}",
            IR_CACHE_LZ4_HEADER_LEN.saturating_add(compressed_len),
            stored.len()
        )));
    }
    if uncompressed_len > max_blob_bytes {
        return Err(IrCacheError::CapExceeded(format!(
            "LZ4 uncompressed_len {uncompressed_len} exceeds max_blob_bytes {max_blob_bytes}"
        )));
    }
    let next = hydrated_acc.checked_add(uncompressed_len).ok_or_else(|| {
        IrCacheError::CapExceeded("hydrated byte counter overflow".to_owned())
    })?;
    if next > max_total_hydrated_bytes {
        return Err(IrCacheError::CapExceeded(format!(
            "total hydrated bytes {next} exceeds max_total_hydrated_bytes {max_total_hydrated_bytes}"
        )));
    }
    *hydrated_acc = next;
    Ok(uncompressed_len)
}

#[allow(dead_code)]
pub(crate) fn maybe_decompress_cache_slice<'a>(
    stored: &'a [u8],
    max_blob_bytes: usize,
    max_total_hydrated_bytes: usize,
    hydrated_acc: &mut usize,
) -> Result<Cow<'a, [u8]>, IrCacheError> {
    let expected_len = validate_stored_cache_blob_bounds(
        stored,
        max_blob_bytes,
        max_total_hydrated_bytes,
        hydrated_acc,
    )?;
    if !stored.starts_with(IR_CACHE_LZ4_MAGIC) {
        return Ok(Cow::Borrowed(stored));
    }
    let decompressed =
        lz4_block_decompress_exact(&stored[IR_CACHE_LZ4_HEADER_LEN..], expected_len)?;
    Ok(Cow::Owned(decompressed))
}

#[allow(dead_code)]
pub(crate) fn maybe_decompress_cache_blob(
    stored: Vec<u8>,
    max_blob_bytes: usize,
    max_total_hydrated_bytes: usize,
    hydrated_acc: &mut usize,
) -> Result<Vec<u8>, IrCacheError> {
    match maybe_decompress_cache_slice(
        &stored,
        max_blob_bytes,
        max_total_hydrated_bytes,
        hydrated_acc,
    )? {
        Cow::Borrowed(_) => Ok(stored),
        Cow::Owned(decompressed) => Ok(decompressed),
    }
}

#[allow(dead_code)]
#[cfg(any(test, feature = "compact-test-support"))]
pub(crate) fn decode_rkyv<T>(
    bytes: &[u8],
    max_blob_bytes: usize,
    max_total_bytes: usize,
    decoded_acc: &mut usize,
) -> Result<T, IrCacheError>
where
    T: rkyv::Archive,
    for<'a> T::Archived: rkyv::bytecheck::CheckBytes<
            rkyv::api::high::HighValidator<'a, rancor::Error>,
        > + rkyv::Deserialize<T, rkyv::api::high::HighDeserializer<rancor::Error>>,
{
    if bytes.len() > max_blob_bytes {
        return Err(IrCacheError::CapExceeded(format!(
            "blob len {} exceeds max_blob_bytes {}",
            bytes.len(),
            max_blob_bytes
        )));
    }
    let next_acc = decoded_acc.saturating_add(bytes.len());
    if next_acc > max_total_bytes {
        return Err(IrCacheError::CapExceeded(format!(
            "total decoded bytes {next_acc} exceeds max_total_hydrated_bytes {max_total_bytes}"
        )));
    }
    *decoded_acc = next_acc;

    let mut aligned = AlignedVec::<16>::with_capacity(bytes.len());
    aligned.extend_from_slice(bytes);
    let archived = rkyv::access::<T::Archived, rancor::Error>(&aligned)
        .map_err(|e| IrCacheError::Codec(format!("rkyv::access failed: {e}")))?;
    rkyv::deserialize::<T, rancor::Error>(archived)
        .map_err(|e| IrCacheError::Codec(format!("rkyv::deserialize failed: {e}")))
}

fn frame_part(h: &mut blake3::Hasher, tag: &[u8], data: &[u8]) {
    h.update(&(tag.len() as u32).to_le_bytes());
    h.update(tag);
    h.update(&(data.len() as u64).to_le_bytes());
    h.update(data);
}

#[allow(dead_code, clippy::too_many_arguments)]
pub(crate) fn compute_framed_blob_blake3(
    kind_tag: &[u8],
    rel_path: &str,
    partition: &str,
    content_blake3: &str,
    body_fp: &str,
    file_resolution_fp: &str,
    resolution_fp: &str,
    parse_status: &str,
    completeness: &str,
    payload: &[u8],
) -> String {
    let mut h = blake3::Hasher::new();
    frame_part(&mut h, b"KIND", kind_tag);
    frame_part(&mut h, b"PATH", rel_path.as_bytes());
    frame_part(&mut h, b"PART", partition.as_bytes());
    frame_part(&mut h, b"CBLK", content_blake3.as_bytes());
    frame_part(&mut h, b"BFP", body_fp.as_bytes());
    frame_part(&mut h, b"FRFP", file_resolution_fp.as_bytes());
    frame_part(&mut h, b"RFP", resolution_fp.as_bytes());
    frame_part(&mut h, b"PSTS", parse_status.as_bytes());
    frame_part(&mut h, b"COMP", completeness.as_bytes());
    frame_part(&mut h, b"DATA", payload);
    hex::encode(h.finalize().as_bytes())
}

#[allow(dead_code)]
pub(crate) fn compute_community_state_blake3(worktree_id: &str, payload: &[u8]) -> String {
    let mut h = blake3::Hasher::new();
    frame_part(&mut h, b"KIND", b"COMM_STATE_V1");
    frame_part(&mut h, b"WT", worktree_id.as_bytes());
    frame_part(&mut h, b"DATA", payload);
    hex::encode(h.finalize().as_bytes())
}

#[allow(dead_code)]
const COMM_STATE_BLOB_MAGIC: &[u8; 8] = b"JEVCMST\0";
#[allow(dead_code)]
const COMM_STATE_BLOB_HEADER_LEN: usize = 12;
#[allow(dead_code)]
const COMM_STATE_FORMAT_VER_V2: u32 = 2;

#[allow(dead_code)]
#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct CommunityCacheStateV1LegacyDto {
    baseline_node_keys: Vec<String>,
    baseline_semantic_edges: Vec<(u32, u32)>,
    baseline_node_communities: Vec<u32>,
}

#[allow(dead_code)]
fn frame_community_state_v2(raw_rkyv: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(COMM_STATE_BLOB_HEADER_LEN + raw_rkyv.len());
    out.extend_from_slice(COMM_STATE_BLOB_MAGIC);
    out.extend_from_slice(&COMM_STATE_FORMAT_VER_V2.to_le_bytes());
    out.extend_from_slice(&raw_rkyv);
    out
}

// ---------------------------------------------------------------------------
// Shared rkyv DTOs for IR & Extraction types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub(crate) struct SymbolKeyDto {
    pub rel_path: String,
    pub container: Option<String>,
    pub name: String,
    pub kind: String,
    pub sig_hash: Option<String>,
}

impl From<&SymbolKey> for SymbolKeyDto {
    fn from(k: &SymbolKey) -> Self {
        Self {
            rel_path: k.rel_path.clone(),
            container: k.container.clone(),
            name: k.name.clone(),
            kind: k.kind.clone(),
            sig_hash: k.sig_hash.clone(),
        }
    }
}

impl From<SymbolKey> for SymbolKeyDto {
    fn from(k: SymbolKey) -> Self {
        Self {
            rel_path: k.rel_path,
            container: k.container,
            name: k.name,
            kind: k.kind,
            sig_hash: k.sig_hash,
        }
    }
}

impl From<SymbolKeyDto> for SymbolKey {
    fn from(d: SymbolKeyDto) -> Self {
        Self {
            rel_path: d.rel_path,
            container: d.container,
            name: d.name,
            kind: d.kind,
            sig_hash: d.sig_hash,
        }
    }
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub(crate) enum FingerprintDto {
    LegacyV1(String),
    AstV2 {
        lang: String,
        normalizer_ver: u16,
        grammar_epoch: u32,
        blake3_128: [u8; 16],
    },
}

impl From<&Fingerprint> for FingerprintDto {
    fn from(fp: &Fingerprint) -> Self {
        match fp {
            Fingerprint::LegacyV1(s) => Self::LegacyV1(s.clone()),
            Fingerprint::AstV2 {
                lang,
                normalizer_ver,
                grammar_epoch,
                blake3_128,
            } => Self::AstV2 {
                lang: lang.clone(),
                normalizer_ver: *normalizer_ver,
                grammar_epoch: *grammar_epoch,
                blake3_128: *blake3_128,
            },
        }
    }
}

impl From<Fingerprint> for FingerprintDto {
    fn from(fp: Fingerprint) -> Self {
        match fp {
            Fingerprint::LegacyV1(s) => Self::LegacyV1(s),
            Fingerprint::AstV2 {
                lang,
                normalizer_ver,
                grammar_epoch,
                blake3_128,
            } => Self::AstV2 {
                lang,
                normalizer_ver,
                grammar_epoch,
                blake3_128,
            },
        }
    }
}

impl From<FingerprintDto> for Fingerprint {
    fn from(d: FingerprintDto) -> Self {
        match d {
            FingerprintDto::LegacyV1(s) => Self::LegacyV1(s),
            FingerprintDto::AstV2 {
                lang,
                normalizer_ver,
                grammar_epoch,
                blake3_128,
            } => Self::AstV2 {
                lang,
                normalizer_ver,
                grammar_epoch,
                blake3_128,
            },
        }
    }
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub(crate) struct FileCapabilityDto {
    pub language: String,
    pub analysis_tier: u8,
    pub parse_status: String,
    pub symbol_resolution: String,
    pub call_graph: String,
    pub unresolved_references: u32,
}

impl From<&FileCapability> for FileCapabilityDto {
    fn from(c: &FileCapability) -> Self {
        Self {
            language: c.language.clone(),
            analysis_tier: c.analysis_tier,
            parse_status: c.parse_status.clone(),
            symbol_resolution: c.symbol_resolution.clone(),
            call_graph: c.call_graph.clone(),
            unresolved_references: c.unresolved_references,
        }
    }
}

impl From<FileCapability> for FileCapabilityDto {
    fn from(c: FileCapability) -> Self {
        Self {
            language: c.language,
            analysis_tier: c.analysis_tier,
            parse_status: c.parse_status,
            symbol_resolution: c.symbol_resolution,
            call_graph: c.call_graph,
            unresolved_references: c.unresolved_references,
        }
    }
}

impl From<FileCapabilityDto> for FileCapability {
    fn from(d: FileCapabilityDto) -> Self {
        Self {
            language: d.language,
            analysis_tier: d.analysis_tier,
            parse_status: d.parse_status,
            symbol_resolution: d.symbol_resolution,
            call_graph: d.call_graph,
            unresolved_references: d.unresolved_references,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Copy, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub(crate) enum NodeIdentityKindDto {
    Module,
    Symbol,
}

impl From<NodeIdentityKind> for NodeIdentityKindDto {
    fn from(v: NodeIdentityKind) -> Self {
        match v {
            NodeIdentityKind::Module => Self::Module,
            NodeIdentityKind::Symbol => Self::Symbol,
        }
    }
}

impl From<NodeIdentityKindDto> for NodeIdentityKind {
    fn from(v: NodeIdentityKindDto) -> Self {
        match v {
            NodeIdentityKindDto::Module => Self::Module,
            NodeIdentityKindDto::Symbol => Self::Symbol,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Copy, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub(crate) enum IrIdentityStabilityDto {
    DurableCanonical,
    SnapshotOrdinalOnly,
}

impl From<IrIdentityStability> for IrIdentityStabilityDto {
    fn from(v: IrIdentityStability) -> Self {
        match v {
            IrIdentityStability::DurableCanonical => Self::DurableCanonical,
            IrIdentityStability::SnapshotOrdinalOnly => Self::SnapshotOrdinalOnly,
        }
    }
}

impl From<IrIdentityStabilityDto> for IrIdentityStability {
    fn from(v: IrIdentityStabilityDto) -> Self {
        match v {
            IrIdentityStabilityDto::DurableCanonical => Self::DurableCanonical,
            IrIdentityStabilityDto::SnapshotOrdinalOnly => Self::SnapshotOrdinalOnly,
        }
    }
}

#[derive(Debug, Clone, Copy, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub(crate) enum IrResolutionCompletenessDto {
    ConservativeApproximate,
    Complete,
}

impl From<IrResolutionCompleteness> for IrResolutionCompletenessDto {
    fn from(v: IrResolutionCompleteness) -> Self {
        match v {
            IrResolutionCompleteness::ConservativeApproximate => Self::ConservativeApproximate,
            IrResolutionCompleteness::Complete => Self::Complete,
        }
    }
}

impl From<IrResolutionCompletenessDto> for IrResolutionCompleteness {
    fn from(v: IrResolutionCompletenessDto) -> Self {
        match v {
            IrResolutionCompletenessDto::ConservativeApproximate => Self::ConservativeApproximate,
            IrResolutionCompletenessDto::Complete => Self::Complete,
        }
    }
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub(crate) struct FileIrSummaryDto {
    pub rel_path: String,
    pub module_name: String,
    pub content_blake3: String,
    pub body_fp: String,
    pub resolution_fp: String,
    pub resolution_completeness: IrResolutionCompletenessDto,
    pub has_wildcard_import: bool,
    pub parse_error_count: u32,
    pub capability: FileCapabilityDto,
}

impl From<&FileIrSummary> for FileIrSummaryDto {
    fn from(s: &FileIrSummary) -> Self {
        Self {
            rel_path: s.rel_path.clone(),
            module_name: s.module_name.clone(),
            content_blake3: s.content_blake3.clone(),
            body_fp: s.body_fp.clone(),
            resolution_fp: s.resolution_fp.clone(),
            resolution_completeness: s.resolution_completeness.into(),
            has_wildcard_import: s.has_wildcard_import,
            parse_error_count: s.parse_error_count,
            capability: (&s.capability).into(),
        }
    }
}

impl From<FileIrSummary> for FileIrSummaryDto {
    fn from(s: FileIrSummary) -> Self {
        Self {
            rel_path: s.rel_path,
            module_name: s.module_name,
            content_blake3: s.content_blake3,
            body_fp: s.body_fp,
            resolution_fp: s.resolution_fp,
            resolution_completeness: s.resolution_completeness.into(),
            has_wildcard_import: s.has_wildcard_import,
            parse_error_count: s.parse_error_count,
            capability: s.capability.into(),
        }
    }
}

impl From<FileIrSummaryDto> for FileIrSummary {
    fn from(d: FileIrSummaryDto) -> Self {
        Self {
            rel_path: d.rel_path,
            module_name: d.module_name,
            content_blake3: d.content_blake3,
            body_fp: d.body_fp,
            resolution_fp: d.resolution_fp,
            resolution_completeness: d.resolution_completeness.into(),
            has_wildcard_import: d.has_wildcard_import,
            parse_error_count: d.parse_error_count,
            capability: d.capability.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub(crate) struct IrNodeDto {
    pub canonical_key: String,
    pub file_path: String,
    pub module_name: String,
    pub container: Option<String>,
    pub name: String,
    pub qualified_name: String,
    pub kind: String,
    pub start_line: u32,
    pub end_line: u32,
    pub identity_kind: NodeIdentityKindDto,
    pub identity_stability: IrIdentityStabilityDto,
    pub has_parse_error: bool,
    pub ast_v2_fp: Option<String>,
    pub resolution_fp: String,
    pub docstring: Option<String>,
}

#[cfg(any(
    feature = "lang-python", feature = "lang-rust",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-go",
))]
impl IrNodeDto {
    pub(crate) fn from_compact_fields(file: &str, node: crate::compact_ir::CompactNodeFields<'_>) -> Self {
        Self {
            canonical_key: node.canonical_key.to_owned(),
            file_path: file.to_owned(),
            module_name: node.module_name.to_owned(),
            container: node.container.map(str::to_owned),
            name: node.name.to_owned(),
            qualified_name: node.qualified_name.to_owned(),
            kind: node.kind.to_owned(),
            start_line: node.start_line,
            end_line: node.end_line,
            identity_kind: node.identity_kind.into(),
            identity_stability: node.identity_stability.into(),
            has_parse_error: node.has_parse_error,
            ast_v2_fp: node.ast_v2_fp.map(str::to_owned),
            resolution_fp: node.resolution_fp.to_owned(),
            docstring: node.docstring.map(str::to_owned),
        }
    }

    pub(crate) fn compact_fields(&self) -> crate::compact_ir::CompactNodeFields<'_> {
        crate::compact_ir::CompactNodeFields {
            canonical_key: &self.canonical_key,
            module_name: &self.module_name,
            container: self.container.as_deref(),
            name: &self.name,
            qualified_name: &self.qualified_name,
            kind: &self.kind,
            start_line: self.start_line,
            end_line: self.end_line,
            identity_kind: self.identity_kind.into(),
            identity_stability: self.identity_stability.into(),
            has_parse_error: self.has_parse_error,
            ast_v2_fp: self.ast_v2_fp.as_deref(),
            resolution_fp: &self.resolution_fp,
            docstring: self.docstring.as_deref(),
        }
    }
}

#[cfg(any(test, feature = "compact-test-support"))]
impl From<&IrNode> for IrNodeDto {
    fn from(n: &IrNode) -> Self {
        Self {
            canonical_key: n.canonical_key.clone(),
            file_path: n.file_path.clone(),
            module_name: n.module_name.clone(),
            container: n.container.clone(),
            name: n.name.clone(),
            qualified_name: n.qualified_name.clone(),
            kind: n.kind.clone(),
            start_line: n.start_line,
            end_line: n.end_line,
            identity_kind: n.identity_kind.into(),
            identity_stability: n.identity_stability.into(),
            has_parse_error: n.has_parse_error,
            ast_v2_fp: n.ast_v2_fp.clone(),
            resolution_fp: n.resolution_fp.clone(),
            docstring: n.docstring.clone(),
        }
    }
}

#[cfg(any(test, feature = "compact-test-support"))]
impl From<IrNodeDto> for IrNode {
    fn from(d: IrNodeDto) -> Self {
        Self {
            canonical_key: d.canonical_key,
            file_path: d.file_path,
            module_name: d.module_name,
            container: d.container,
            name: d.name,
            qualified_name: d.qualified_name,
            kind: d.kind,
            start_line: d.start_line,
            end_line: d.end_line,
            identity_kind: d.identity_kind.into(),
            identity_stability: d.identity_stability.into(),
            has_parse_error: d.has_parse_error,
            ast_v2_fp: d.ast_v2_fp,
            resolution_fp: d.resolution_fp,
            docstring: d.docstring,
        }
    }
}

#[derive(Debug, Clone, Copy, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub(crate) enum EdgeProvenanceKindDto {
    ExplicitImportModule,
    ExplicitFromImportSymbol,
    RelativeImportModule,
    RelativeFromImportSymbol,
    LexicalDirectCall,
    ImportedDirectCall,
    ModuleQualifiedCall,
    SelfDirectMethodCall,
    ExplicitClassBase,
    LexicalSymbolReference,
    ImportedSymbolReference,
    DecoratorReference,
    TypeAnnotationReference,
    DocstringRationale,
    ReExportChainImport,
    WildcardImportResolution,
    ConstructorBindingMethodDispatch,
    TypeAnnotationMethodDispatch,
    ReturnTypeMethodDispatch,
    InferredReturnCalleeMethodDispatch,
    InheritedMethodDispatch,
    SuperMethodDispatch,
    LocalCallableAlias,
    OverloadImplementationDispatch,
    EsNamedImport,
    EsDefaultImport,
    EsNamespaceImport,
    EsSideEffectImport,
    CommonJsStaticRequire,
    TypeOnlyImport,
    ImplementsInterface,
    InterfaceExtends,
    RustModDeclaration,
    RustUseImport,
    RustTraitImpl,
    RustPathCall,
    TsJsReExportChain,
    TsJsWildcardImport,
    RustPubUseReExport,
    RustGlobUseImport,
    RustTraitMethodDispatch,
    RustTraitInterfaceDispatch,
    RustMacroArgumentCall,
}

impl From<EdgeProvenanceKind> for EdgeProvenanceKindDto {
    fn from(k: EdgeProvenanceKind) -> Self {
        match k {
            EdgeProvenanceKind::ExplicitImportModule => Self::ExplicitImportModule,
            EdgeProvenanceKind::ExplicitFromImportSymbol => Self::ExplicitFromImportSymbol,
            EdgeProvenanceKind::RelativeImportModule => Self::RelativeImportModule,
            EdgeProvenanceKind::RelativeFromImportSymbol => Self::RelativeFromImportSymbol,
            EdgeProvenanceKind::LexicalDirectCall => Self::LexicalDirectCall,
            EdgeProvenanceKind::ImportedDirectCall => Self::ImportedDirectCall,
            EdgeProvenanceKind::ModuleQualifiedCall => Self::ModuleQualifiedCall,
            EdgeProvenanceKind::SelfDirectMethodCall => Self::SelfDirectMethodCall,
            EdgeProvenanceKind::ExplicitClassBase => Self::ExplicitClassBase,
            EdgeProvenanceKind::LexicalSymbolReference => Self::LexicalSymbolReference,
            EdgeProvenanceKind::ImportedSymbolReference => Self::ImportedSymbolReference,
            EdgeProvenanceKind::DecoratorReference => Self::DecoratorReference,
            EdgeProvenanceKind::TypeAnnotationReference => Self::TypeAnnotationReference,
            EdgeProvenanceKind::DocstringRationale => Self::DocstringRationale,
            EdgeProvenanceKind::ReExportChainImport => Self::ReExportChainImport,
            EdgeProvenanceKind::WildcardImportResolution => Self::WildcardImportResolution,
            EdgeProvenanceKind::ConstructorBindingMethodDispatch => {
                Self::ConstructorBindingMethodDispatch
            }
            EdgeProvenanceKind::TypeAnnotationMethodDispatch => Self::TypeAnnotationMethodDispatch,
            EdgeProvenanceKind::ReturnTypeMethodDispatch => Self::ReturnTypeMethodDispatch,
            EdgeProvenanceKind::InferredReturnCalleeMethodDispatch => {
                Self::InferredReturnCalleeMethodDispatch
            }
            EdgeProvenanceKind::InheritedMethodDispatch => Self::InheritedMethodDispatch,
            EdgeProvenanceKind::SuperMethodDispatch => Self::SuperMethodDispatch,
            EdgeProvenanceKind::LocalCallableAlias => Self::LocalCallableAlias,
            EdgeProvenanceKind::OverloadImplementationDispatch => {
                Self::OverloadImplementationDispatch
            }
            EdgeProvenanceKind::EsNamedImport => Self::EsNamedImport,
            EdgeProvenanceKind::EsDefaultImport => Self::EsDefaultImport,
            EdgeProvenanceKind::EsNamespaceImport => Self::EsNamespaceImport,
            EdgeProvenanceKind::EsSideEffectImport => Self::EsSideEffectImport,
            EdgeProvenanceKind::CommonJsStaticRequire => Self::CommonJsStaticRequire,
            EdgeProvenanceKind::TypeOnlyImport => Self::TypeOnlyImport,
            EdgeProvenanceKind::ImplementsInterface => Self::ImplementsInterface,
            EdgeProvenanceKind::InterfaceExtends => Self::InterfaceExtends,
            EdgeProvenanceKind::RustModDeclaration => Self::RustModDeclaration,
            EdgeProvenanceKind::RustUseImport => Self::RustUseImport,
            EdgeProvenanceKind::RustTraitImpl => Self::RustTraitImpl,
            EdgeProvenanceKind::RustPathCall => Self::RustPathCall,
            EdgeProvenanceKind::TsJsReExportChain => Self::TsJsReExportChain,
            EdgeProvenanceKind::TsJsWildcardImport => Self::TsJsWildcardImport,
            EdgeProvenanceKind::RustPubUseReExport => Self::RustPubUseReExport,
            EdgeProvenanceKind::RustGlobUseImport => Self::RustGlobUseImport,
            EdgeProvenanceKind::RustTraitMethodDispatch => Self::RustTraitMethodDispatch,
            EdgeProvenanceKind::RustTraitInterfaceDispatch => Self::RustTraitInterfaceDispatch,
            EdgeProvenanceKind::RustMacroArgumentCall => Self::RustMacroArgumentCall,
        }
    }
}

impl From<EdgeProvenanceKindDto> for EdgeProvenanceKind {
    fn from(k: EdgeProvenanceKindDto) -> Self {
        match k {
            EdgeProvenanceKindDto::ExplicitImportModule => Self::ExplicitImportModule,
            EdgeProvenanceKindDto::ExplicitFromImportSymbol => Self::ExplicitFromImportSymbol,
            EdgeProvenanceKindDto::RelativeImportModule => Self::RelativeImportModule,
            EdgeProvenanceKindDto::RelativeFromImportSymbol => Self::RelativeFromImportSymbol,
            EdgeProvenanceKindDto::LexicalDirectCall => Self::LexicalDirectCall,
            EdgeProvenanceKindDto::ImportedDirectCall => Self::ImportedDirectCall,
            EdgeProvenanceKindDto::ModuleQualifiedCall => Self::ModuleQualifiedCall,
            EdgeProvenanceKindDto::SelfDirectMethodCall => Self::SelfDirectMethodCall,
            EdgeProvenanceKindDto::ExplicitClassBase => Self::ExplicitClassBase,
            EdgeProvenanceKindDto::LexicalSymbolReference => Self::LexicalSymbolReference,
            EdgeProvenanceKindDto::ImportedSymbolReference => Self::ImportedSymbolReference,
            EdgeProvenanceKindDto::DecoratorReference => Self::DecoratorReference,
            EdgeProvenanceKindDto::TypeAnnotationReference => Self::TypeAnnotationReference,
            EdgeProvenanceKindDto::DocstringRationale => Self::DocstringRationale,
            EdgeProvenanceKindDto::ReExportChainImport => Self::ReExportChainImport,
            EdgeProvenanceKindDto::WildcardImportResolution => Self::WildcardImportResolution,
            EdgeProvenanceKindDto::ConstructorBindingMethodDispatch => {
                Self::ConstructorBindingMethodDispatch
            }
            EdgeProvenanceKindDto::TypeAnnotationMethodDispatch => {
                Self::TypeAnnotationMethodDispatch
            }
            EdgeProvenanceKindDto::ReturnTypeMethodDispatch => Self::ReturnTypeMethodDispatch,
            EdgeProvenanceKindDto::InferredReturnCalleeMethodDispatch => {
                Self::InferredReturnCalleeMethodDispatch
            }
            EdgeProvenanceKindDto::InheritedMethodDispatch => Self::InheritedMethodDispatch,
            EdgeProvenanceKindDto::SuperMethodDispatch => Self::SuperMethodDispatch,
            EdgeProvenanceKindDto::LocalCallableAlias => Self::LocalCallableAlias,
            EdgeProvenanceKindDto::OverloadImplementationDispatch => {
                Self::OverloadImplementationDispatch
            }
            EdgeProvenanceKindDto::EsNamedImport => Self::EsNamedImport,
            EdgeProvenanceKindDto::EsDefaultImport => Self::EsDefaultImport,
            EdgeProvenanceKindDto::EsNamespaceImport => Self::EsNamespaceImport,
            EdgeProvenanceKindDto::EsSideEffectImport => Self::EsSideEffectImport,
            EdgeProvenanceKindDto::CommonJsStaticRequire => Self::CommonJsStaticRequire,
            EdgeProvenanceKindDto::TypeOnlyImport => Self::TypeOnlyImport,
            EdgeProvenanceKindDto::ImplementsInterface => Self::ImplementsInterface,
            EdgeProvenanceKindDto::InterfaceExtends => Self::InterfaceExtends,
            EdgeProvenanceKindDto::RustModDeclaration => Self::RustModDeclaration,
            EdgeProvenanceKindDto::RustUseImport => Self::RustUseImport,
            EdgeProvenanceKindDto::RustTraitImpl => Self::RustTraitImpl,
            EdgeProvenanceKindDto::RustPathCall => Self::RustPathCall,
            EdgeProvenanceKindDto::TsJsReExportChain => Self::TsJsReExportChain,
            EdgeProvenanceKindDto::TsJsWildcardImport => Self::TsJsWildcardImport,
            EdgeProvenanceKindDto::RustPubUseReExport => Self::RustPubUseReExport,
            EdgeProvenanceKindDto::RustGlobUseImport => Self::RustGlobUseImport,
            EdgeProvenanceKindDto::RustTraitMethodDispatch => Self::RustTraitMethodDispatch,
            EdgeProvenanceKindDto::RustTraitInterfaceDispatch => Self::RustTraitInterfaceDispatch,
            EdgeProvenanceKindDto::RustMacroArgumentCall => Self::RustMacroArgumentCall,
        }
    }
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub(crate) struct IrEdgeDto {
    pub src: String,
    pub dst: String,
    pub relation: RelationKind,
    pub confidence: Confidence,
    pub prov_kind: EdgeProvenanceKindDto,
    pub prov_site_file: String,
    pub prov_site_line: u32,
    pub prov_evidence: Vec<String>,
}

#[cfg(any(
    feature = "lang-python", feature = "lang-rust",
    feature = "lang-typescript", feature = "lang-javascript",
    feature = "lang-swift", feature = "lang-kotlin", feature = "lang-go", feature = "lang-java",
))]
impl IrEdgeDto {
    pub(crate) fn from_partition_edge(edge: &crate::compact_ir::PartitionEdge) -> Self {
        let fields = edge.fields();
        Self {
            src: fields.src.to_owned(),
            dst: fields.dst.to_owned(),
            relation: fields.relation,
            confidence: fields.confidence,
            prov_kind: fields.kind.into(),
            prov_site_file: fields.site_file.to_owned(),
            prov_site_line: fields.site_line,
            prov_evidence: fields.evidence.to_vec(),
        }
    }

    pub(crate) fn from_owned_partition_edge(edge: crate::compact_ir::PartitionEdge) -> Self {
        let fields = edge.fields();
        let relation = fields.relation;
        let confidence = fields.confidence;
        let kind = fields.kind.into();
        Self {
            src: edge.src,
            dst: edge.dst,
            relation,
            confidence,
            prov_kind: kind,
            prov_site_file: edge.site_file,
            prov_site_line: edge.site_line,
            prov_evidence: edge.evidence,
        }
    }

    pub(crate) fn into_partition_edge(self) -> crate::compact_ir::PartitionEdge {
        crate::compact_ir::PartitionEdge::new(
            self.src, self.dst, self.relation, self.prov_kind.into(),
            self.prov_site_file, self.prov_site_line, self.prov_evidence,
        ).with_confidence(self.confidence)
    }

    #[cfg(feature = "lang-python")]
    pub(crate) fn compact_fields(&self) -> crate::compact_ir::CompactEdgeFields<'_> {
        crate::compact_ir::CompactEdgeFields {
            src: &self.src,
            dst: &self.dst,
            relation: self.relation,
            confidence: self.confidence,
            kind: self.prov_kind.into(),
            site_file: &self.prov_site_file,
            site_line: self.prov_site_line,
            evidence: &self.prov_evidence,
        }
    }
}

#[cfg(any(test, feature = "compact-test-support"))]
impl From<&IrEdge> for IrEdgeDto {
    fn from(e: &IrEdge) -> Self {
        Self {
            src: e.src.clone(),
            dst: e.dst.clone(),
            relation: e.relation,
            confidence: e.confidence,
            prov_kind: e.provenance.kind.into(),
            prov_site_file: e.provenance.site_file.clone(),
            prov_site_line: e.provenance.site_line,
            prov_evidence: e.provenance.evidence.clone(),
        }
    }
}

#[cfg(any(test, feature = "compact-test-support"))]
impl From<IrEdgeDto> for IrEdge {
    fn from(d: IrEdgeDto) -> Self {
        Self {
            src: d.src,
            dst: d.dst,
            relation: d.relation,
            confidence: d.confidence,
            provenance: EdgeProvenance {
                kind: d.prov_kind.into(),
                site_file: d.prov_site_file,
                site_line: d.prov_site_line,
                evidence: d.prov_evidence,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub(crate) enum UnresolvedRefKindDto {
    Import,
    Call,
    Inheritance,
    Reference,
}

impl From<UnresolvedRefKind> for UnresolvedRefKindDto {
    fn from(k: UnresolvedRefKind) -> Self {
        match k {
            UnresolvedRefKind::Import => Self::Import,
            UnresolvedRefKind::Call => Self::Call,
            UnresolvedRefKind::Inheritance => Self::Inheritance,
            UnresolvedRefKind::Reference => Self::Reference,
        }
    }
}

impl From<UnresolvedRefKindDto> for UnresolvedRefKind {
    fn from(k: UnresolvedRefKindDto) -> Self {
        match k {
            UnresolvedRefKindDto::Import => Self::Import,
            UnresolvedRefKindDto::Call => Self::Call,
            UnresolvedRefKindDto::Inheritance => Self::Inheritance,
            UnresolvedRefKindDto::Reference => Self::Reference,
        }
    }
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub(crate) enum UnresolvedRefReasonDto {
    ExternalOrMissingModule,
    SymbolNotFoundInModule,
    UnboundName,
    DynamicReceiver,
    DynamicCallee,
    AmbiguousTarget { candidates: Vec<String> },
    SnapshotOrdinalOnlyTarget { candidates: Vec<String> },
    ParseErrorInSite,
    WildcardSourceUnavailable,
    ReExportCycle,
    DynamicImportOrRequire,
    UnsupportedBuildConfig { detail: String },
    MacroOrCfgUnsupported,
    UnrepresentableSymbolName,
}

impl From<&UnresolvedRefReason> for UnresolvedRefReasonDto {
    fn from(r: &UnresolvedRefReason) -> Self {
        match r {
            UnresolvedRefReason::ExternalOrMissingModule => Self::ExternalOrMissingModule,
            UnresolvedRefReason::SymbolNotFoundInModule => Self::SymbolNotFoundInModule,
            UnresolvedRefReason::UnboundName => Self::UnboundName,
            UnresolvedRefReason::DynamicReceiver => Self::DynamicReceiver,
            UnresolvedRefReason::DynamicCallee => Self::DynamicCallee,
            UnresolvedRefReason::AmbiguousTarget { candidates } => Self::AmbiguousTarget {
                candidates: candidates.clone(),
            },
            UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates } => {
                Self::SnapshotOrdinalOnlyTarget {
                    candidates: candidates.clone(),
                }
            }
            UnresolvedRefReason::ParseErrorInSite => Self::ParseErrorInSite,
            UnresolvedRefReason::WildcardSourceUnavailable => Self::WildcardSourceUnavailable,
            UnresolvedRefReason::ReExportCycle => Self::ReExportCycle,
            UnresolvedRefReason::DynamicImportOrRequire => Self::DynamicImportOrRequire,
            UnresolvedRefReason::UnsupportedBuildConfig { detail } => Self::UnsupportedBuildConfig {
                detail: detail.clone(),
            },
            UnresolvedRefReason::MacroOrCfgUnsupported => Self::MacroOrCfgUnsupported,
            UnresolvedRefReason::UnrepresentableSymbolName => Self::UnrepresentableSymbolName,
        }
    }
}

impl From<UnresolvedRefReason> for UnresolvedRefReasonDto {
    fn from(r: UnresolvedRefReason) -> Self {
        match r {
            UnresolvedRefReason::ExternalOrMissingModule => Self::ExternalOrMissingModule,
            UnresolvedRefReason::SymbolNotFoundInModule => Self::SymbolNotFoundInModule,
            UnresolvedRefReason::UnboundName => Self::UnboundName,
            UnresolvedRefReason::DynamicReceiver => Self::DynamicReceiver,
            UnresolvedRefReason::DynamicCallee => Self::DynamicCallee,
            UnresolvedRefReason::AmbiguousTarget { candidates } => {
                Self::AmbiguousTarget { candidates }
            }
            UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates } => {
                Self::SnapshotOrdinalOnlyTarget { candidates }
            }
            UnresolvedRefReason::ParseErrorInSite => Self::ParseErrorInSite,
            UnresolvedRefReason::WildcardSourceUnavailable => Self::WildcardSourceUnavailable,
            UnresolvedRefReason::ReExportCycle => Self::ReExportCycle,
            UnresolvedRefReason::DynamicImportOrRequire => Self::DynamicImportOrRequire,
            UnresolvedRefReason::UnsupportedBuildConfig { detail } => {
                Self::UnsupportedBuildConfig { detail }
            }
            UnresolvedRefReason::MacroOrCfgUnsupported => Self::MacroOrCfgUnsupported,
            UnresolvedRefReason::UnrepresentableSymbolName => Self::UnrepresentableSymbolName,
        }
    }
}

impl From<UnresolvedRefReasonDto> for UnresolvedRefReason {
    fn from(r: UnresolvedRefReasonDto) -> Self {
        match r {
            UnresolvedRefReasonDto::ExternalOrMissingModule => Self::ExternalOrMissingModule,
            UnresolvedRefReasonDto::SymbolNotFoundInModule => Self::SymbolNotFoundInModule,
            UnresolvedRefReasonDto::UnboundName => Self::UnboundName,
            UnresolvedRefReasonDto::DynamicReceiver => Self::DynamicReceiver,
            UnresolvedRefReasonDto::DynamicCallee => Self::DynamicCallee,
            UnresolvedRefReasonDto::AmbiguousTarget { candidates } => {
                Self::AmbiguousTarget { candidates }
            }
            UnresolvedRefReasonDto::SnapshotOrdinalOnlyTarget { candidates } => {
                Self::SnapshotOrdinalOnlyTarget { candidates }
            }
            UnresolvedRefReasonDto::ParseErrorInSite => Self::ParseErrorInSite,
            UnresolvedRefReasonDto::WildcardSourceUnavailable => Self::WildcardSourceUnavailable,
            UnresolvedRefReasonDto::ReExportCycle => Self::ReExportCycle,
            UnresolvedRefReasonDto::DynamicImportOrRequire => Self::DynamicImportOrRequire,
            UnresolvedRefReasonDto::UnsupportedBuildConfig { detail } => {
                Self::UnsupportedBuildConfig { detail }
            }
            UnresolvedRefReasonDto::MacroOrCfgUnsupported => Self::MacroOrCfgUnsupported,
            UnresolvedRefReasonDto::UnrepresentableSymbolName => Self::UnrepresentableSymbolName,
        }
    }
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub(crate) struct UnresolvedReferenceDto {
    pub file: String,
    pub enclosing_symbol: Option<String>,
    pub line: u32,
    pub kind: UnresolvedRefKindDto,
    pub raw_target: String,
    pub reason: UnresolvedRefReasonDto,
}

impl From<&UnresolvedReference> for UnresolvedReferenceDto {
    fn from(u: &UnresolvedReference) -> Self {
        Self {
            file: u.file.clone(),
            enclosing_symbol: u.enclosing_symbol.clone(),
            line: u.line,
            kind: u.kind.into(),
            raw_target: u.raw_target.clone(),
            reason: (&u.reason).into(),
        }
    }
}

impl From<UnresolvedReference> for UnresolvedReferenceDto {
    fn from(u: UnresolvedReference) -> Self {
        Self {
            file: u.file,
            enclosing_symbol: u.enclosing_symbol,
            line: u.line,
            kind: u.kind.into(),
            raw_target: u.raw_target,
            reason: u.reason.into(),
        }
    }
}

impl From<UnresolvedReferenceDto> for UnresolvedReference {
    fn from(d: UnresolvedReferenceDto) -> Self {
        Self {
            file: d.file,
            enclosing_symbol: d.enclosing_symbol,
            line: d.line,
            kind: d.kind.into(),
            raw_target: d.raw_target,
            reason: d.reason.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub(crate) enum ProbeOutcomeDto {
    Positive,
    Negative,
    Rejected,
}

impl From<ProbeOutcome> for ProbeOutcomeDto {
    fn from(o: ProbeOutcome) -> Self {
        match o {
            ProbeOutcome::Positive => Self::Positive,
            ProbeOutcome::Negative => Self::Negative,
            ProbeOutcome::Rejected => Self::Rejected,
        }
    }
}

impl From<ProbeOutcomeDto> for ProbeOutcome {
    fn from(d: ProbeOutcomeDto) -> Self {
        match d {
            ProbeOutcomeDto::Positive => Self::Positive,
            ProbeOutcomeDto::Negative => Self::Negative,
            ProbeOutcomeDto::Rejected => Self::Rejected,
        }
    }
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub(crate) struct ProbedTargetDto {
    pub specifier: String,
    pub probed_rel_path: String,
    pub outcome: ProbeOutcomeDto,
}

impl From<&ProbedTarget> for ProbedTargetDto {
    fn from(p: &ProbedTarget) -> Self {
        Self {
            specifier: p.specifier.clone(),
            probed_rel_path: p.probed_rel_path.clone(),
            outcome: p.outcome.into(),
        }
    }
}

impl From<ProbedTarget> for ProbedTargetDto {
    fn from(p: ProbedTarget) -> Self {
        Self {
            specifier: p.specifier,
            probed_rel_path: p.probed_rel_path,
            outcome: p.outcome.into(),
        }
    }
}

impl From<ProbedTargetDto> for ProbedTarget {
    fn from(d: ProbedTargetDto) -> Self {
        Self {
            specifier: d.specifier,
            probed_rel_path: d.probed_rel_path,
            outcome: d.outcome.into(),
        }
    }
}

// ---------------------------------------------------------------------------
// Encapsulated Partition Export / Hydration Exchange Types
// ---------------------------------------------------------------------------

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExportedPartitionFile {
    pub rel_path: String,
    pub partition: &'static str,
    pub content_blake3: String,
    pub body_fp: String,
    pub file_resolution_fp: String,
    pub resolution_fp: String,
    pub resolution_completeness: &'static str,
    pub parse_status: String,
    pub parse_error_count: u32,
    pub has_wildcard_import: bool,
    pub parsed_payload: Vec<u8>,
    pub resolved_payload: Vec<u8>,
    pub forward_file_deps: BTreeSet<String>,
    pub dep_group: Option<CachedDepGroupRow>,
    pub unresolved_waiter_keys: BTreeSet<String>,
}

#[cfg(any(feature = "lang-python", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust", feature = "lang-bash", feature = "lang-swift", feature = "lang-c", feature = "lang-cpp", feature = "lang-csharp", feature = "lang-java", feature = "lang-kotlin", feature = "lang-go"))]
/// Cold capture callback. Rows arrive with the guards that admitted their
/// allocations; the receiver drops those guards only after it holds its own.
pub(crate) type CacheRowVisitor<'a> = &'a mut dyn FnMut(Result<AdmittedCacheRow, IrCacheError>) -> bool;

#[allow(dead_code)]
#[derive(Debug)]
pub(crate) struct HydratedPartitionFile {
    pub rel_path: String,
    pub partition: String,
    pub content_blake3: String,
    pub body_fp: String,
    pub file_resolution_fp: String,
    pub resolution_fp: String,
    pub resolution_completeness: String,
    pub parse_status: String,
    pub parse_error_count: u32,
    pub has_wildcard_import: bool,
    pub parsed_payload: Vec<u8>,
    pub resolved_payload: Vec<u8>,
    pub expected_file_deps: BTreeSet<String>,
    pub expected_dep_group: Option<CachedDepGroupRow>,
    pub expected_waiter_keys: BTreeSet<String>,
    pub(crate) row_guard: Option<crate::resource::AdmissionGuard>,
}

/// Builder controls for hydration decode admission: every allocation instant
/// of a decode, and of holding and dropping its result, must be covered by
/// bytes the thread admitted beforehand; denial must precede owned
/// materialization; all reservations must be released afterwards.
#[cfg(all(test, feature = "compact-test-support", any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
)))]
pub(crate) mod decode_admission_controls {
    /// The pinned toolchain's stable sort and B-tree construction stay within
    /// the bounds `DecodeBytes::sort_scratch`, `collect_tree` and
    /// `btree_insert_bytes` charge, at and around every threshold.
    #[test]
    fn s4_hydration_sort_and_btree_bounds_cover_std_allocations() {
        use crate::resource::heap_meter;
        use std::collections::BTreeSet;
        for len in (0..=130).chain([200, 513, 1000]) {
            let keys: Vec<String> = (0..len).rev().map(|i| format!("k{i:05}")).collect();
            let mut sorted = keys.clone();
            let mut acc = super::DecodeBytes::default();
            acc.sort_scratch::<String>(len).unwrap();
            let (_, reading) = heap_meter::measure(|| sorted.sort());
            assert!(reading.peak_live <= acc.bytes() as i64, "sort of {len}: {reading:?} > {}", acc.bytes());
            let mut acc = super::DecodeBytes::default();
            acc.collect_tree::<String, ()>(len).unwrap();
            let source = keys.clone();
            let (set, reading) = heap_meter::measure(|| source.into_iter().collect::<BTreeSet<String>>());
            assert!(reading.peak_live <= acc.bytes() as i64, "collect of {len}: {reading:?} > {}", acc.bytes());
            drop(set);
            let admitted: usize = (0..len).map(super::btree_insert_bytes::<String, ()>).sum();
            let (inserted, reading) = heap_meter::measure(|| {
                let mut inserted = BTreeSet::new();
                for key in keys { inserted.insert(key); }
                inserted
            });
            assert!(reading.peak_live <= admitted as i64, "insert of {len}: {reading:?} > {admitted}");
            drop(inserted);
        }
    }

    use super::{CompactCacheLoadError, ExportedPartitionFile, HydratedPartitionFile, IrCacheError};
    use crate::resource::{heap_meter, ResourceBudgetConfig, ResourceGovernor};

    pub(crate) fn rows(entries: Vec<ExportedPartitionFile>) -> Vec<HydratedPartitionFile> {
        entries.into_iter().map(|e| HydratedPartitionFile {
            rel_path: e.rel_path, partition: e.partition.to_string(), content_blake3: e.content_blake3,
            body_fp: e.body_fp, file_resolution_fp: e.file_resolution_fp, resolution_fp: e.resolution_fp,
            resolution_completeness: e.resolution_completeness.to_string(), parse_status: e.parse_status,
            parse_error_count: e.parse_error_count, has_wildcard_import: e.has_wildcard_import,
            parsed_payload: e.parsed_payload, resolved_payload: e.resolved_payload,
            expected_file_deps: e.forward_file_deps, expected_dep_group: e.dep_group,
            expected_waiter_keys: e.unresolved_waiter_keys, row_guard: None,
        }).collect()
    }

    /// A governor whose ledger is already instantiated, so that its one-time
    /// bookkeeping allocation is not attributed to the decode under test.
    pub(crate) fn governor(limit: Option<u64>) -> ResourceGovernor {
        let mut config = ResourceBudgetConfig::default();
        if let Some(limit) = limit {
            config.max_working_buffer_bytes = limit;
        }
        let mut gov = ResourceGovernor::new(config);
        drop(crate::partition_driver::admit_working_set(&mut gov, "warm-up", &[(1, 1)]).unwrap());
        gov
    }

    #[derive(Debug, Clone, Copy)]
    pub(crate) struct Control { pub(crate) peak_live: i64, pub(crate) peak_transient: u64 }

    /// Runs `decode` (which returns the decoded state with every guard that
    /// covers it), holds the result, drops it, and checks coverage and release.
    pub(crate) fn covered<T>(
        label: &str, limit: Option<u64>,
        decode: impl FnOnce(&mut ResourceGovernor) -> Result<T, CompactCacheLoadError>,
    ) -> Result<Control, CompactCacheLoadError> {
        let mut gov = governor(limit);
        let (out, reading) = heap_meter::measure(|| decode(&mut gov).map(drop));
        let snap = gov.ledger_snapshot();
        assert!(reading.max_uncovered <= 0,
            "{label}: {} live bytes were not admitted beforehand ({reading:?})", reading.max_uncovered);
        if out.is_ok() {
            assert!(reading.live_after <= 0, "{label}: decode retained {} bytes ({reading:?})", reading.live_after);
        }
        assert_eq!(snap.transient_working_bytes, 0, "{label}: reservations must be released");
        out.map(|()| Control { peak_live: reading.peak_live, peak_transient: snap.peak_transient_working_bytes })
    }

    /// Positive control, then the same decode one byte below its observed
    /// working peak: denied as a cache capacity failure before owned state
    /// is materialized, leaving nothing reserved.
    pub(crate) fn covered_and_denied<T>(
        label: &str, mut decode: impl FnMut(&mut ResourceGovernor) -> Result<T, CompactCacheLoadError>,
    ) -> Control {
        let positive = covered(label, None, &mut decode).unwrap_or_else(|e| panic!("{label}: {e}"));
        let tight = positive.peak_transient.checked_sub(1).expect("decode admits bytes");
        let denied = covered(&format!("{label} (tight)"), Some(tight), &mut decode);
        assert!(matches!(denied, Err(CompactCacheLoadError::Cache(IrCacheError::CapExceeded(_)))),
            "{label}: tight decode must be denied as cache capacity, got {denied:?}");
        positive
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
/// Rows a warm partition holds after its edit pass: one per live source of
/// the partition. The warm publisher admits this spine before the pass.
pub(crate) fn partition_row_capacity(
    batches: &crate::partition_driver::SourceBatches<'_>, kind: crate::workspace_ir::PartitionKind,
) -> usize {
    batches.entries(kind).count()
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
/// Starts a warm edit pass: returns the previous rows and leaves `rows` an
/// empty spine of exactly [`partition_row_capacity`] rows, so the pass never
/// grows it beyond what the publisher admitted.
pub(crate) fn rebuild_partition_rows(
    rows: &mut Vec<HydratedPartitionFile>, batches: &crate::partition_driver::SourceBatches<'_>,
    kind: crate::workspace_ir::PartitionKind,
) -> Vec<HydratedPartitionFile> {
    std::mem::replace(rows, Vec::with_capacity(partition_row_capacity(batches, kind)))
}

#[cfg(test)]
impl HydratedPartitionFile {
    pub(crate) fn clone_unguarded_for_test(&self) -> Self {
        Self {
            rel_path: self.rel_path.clone(),
            partition: self.partition.clone(),
            content_blake3: self.content_blake3.clone(),
            body_fp: self.body_fp.clone(),
            file_resolution_fp: self.file_resolution_fp.clone(),
            resolution_fp: self.resolution_fp.clone(),
            resolution_completeness: self.resolution_completeness.clone(),
            parse_status: self.parse_status.clone(),
            parse_error_count: self.parse_error_count,
            has_wildcard_import: self.has_wildcard_import,
            parsed_payload: self.parsed_payload.clone(),
            resolved_payload: self.resolved_payload.clone(),
            expected_file_deps: self.expected_file_deps.clone(),
            expected_dep_group: self.expected_dep_group.clone(),
            expected_waiter_keys: self.expected_waiter_keys.clone(),
            row_guard: None,
        }
    }
}

#[cfg(any(feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust", feature = "lang-bash", feature = "lang-java", feature = "lang-go"))]
impl HydratedPartitionFile {
    pub(crate) fn pending(rel_path: String, kind: crate::workspace_ir::PartitionKind) -> Self {
        Self {
            rel_path,
            partition: kind.cache_name().into(),
            content_blake3: String::new(),
            body_fp: String::new(),
            file_resolution_fp: String::new(),
            resolution_fp: String::new(),
            resolution_completeness: String::new(),
            parse_status: String::new(),
            parse_error_count: 0,
            has_wildcard_import: false,
            parsed_payload: Vec::new(),
            resolved_payload: Vec::new(),
            expected_file_deps: BTreeSet::new(),
            expected_dep_group: None,
            expected_waiter_keys: BTreeSet::new(),
            row_guard: None,
        }
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
fn ensure_guard_covers(
    existing: Option<crate::resource::AdmissionGuard>,
    needed: usize,
    gov: &mut crate::resource::ResourceGovernor,
    resource: &'static str,
) -> Result<crate::resource::AdmissionGuard, CompactCacheLoadError> {
    let needed_u64 = needed as u64;
    if let Some(mut g) = existing {
        if g.bytes() >= needed_u64 {
            return Ok(g);
        }
        let extra = needed_u64 - g.bytes();
        let topup = admit_cache_working_set(gov, resource, &[(1, extra as usize)])?;
        g.absorb(topup);
        Ok(g)
    } else {
        admit_cache_working_set(gov, resource, &[(1, needed)])
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
pub(crate) fn compress_admitted_cache_blob(
    raw: Vec<u8>,
    raw_guard: Option<crate::resource::AdmissionGuard>,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<(Vec<u8>, crate::resource::AdmissionGuard), CompactCacheLoadError> {
    if raw.starts_with(IR_CACHE_LZ4_MAGIC) || raw.len() < IR_CACHE_LZ4_FILE_MIN_BYTES {
        let cap = raw.capacity();
        let guard = ensure_guard_covers(raw_guard, cap, gov, "hydrated-cache-blob")?;
        return Ok((raw, guard));
    }
    let (out, out_guard) = maybe_compress_cache_blob_guarded(raw, IR_CACHE_LZ4_FILE_MIN_BYTES, Some(gov))
        .map_err(CompactCacheLoadError::Cache)?;
    if let Some(out_guard) = out_guard {
        drop(raw_guard);
        Ok((out, out_guard))
    } else {
        let cap = out.capacity();
        let guard = ensure_guard_covers(raw_guard, cap, gov, "hydrated-cache-blob")?;
        Ok((out, guard))
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
pub(crate) const CACHE_ENCODE_PHASE: &str = "ir-cache-encode";

/// Upper bound of one node of a std B-tree map of `(K, V)`: the internal
/// node layout (parent link, index and length, 11 keys and values, 12 child
/// edges), with every field padded to pointer alignment.
#[allow(dead_code)]
pub(crate) const fn btree_node_bytes<K, V>() -> usize {
    let word = std::mem::size_of::<usize>();
    let leaf = word + 2 * 2 + 11 * std::mem::size_of::<K>() + 11 * std::mem::size_of::<V>();
    leaf.div_ceil(word) * word + 12 * word
}

/// Node bytes an insertion into a B-tree currently holding `len` entries may
/// need. Insert-only std B-trees keep at least five entries in every
/// non-root node, so `n` entries occupy at most `ceil(n / 5)` nodes; charging
/// one node whenever `len` is a multiple of five admits that many.
#[allow(dead_code)]
pub(crate) const fn btree_insert_bytes<K, V>(len: usize) -> usize {
    if len % 5 == 0 { btree_node_bytes::<K, V>() } else { 0 }
}

/// Bytes charged for one B-tree entry built during cache encoding: a full node
/// of keys, values and child slots plus node header slack per inserted entry.
/// This also covers the temporary sorted buffer used by bulk construction.
#[allow(dead_code)]
pub(crate) const fn cache_tree_row<K, V>() -> usize {
    12 * (std::mem::size_of::<(K, V)>() + std::mem::size_of::<usize>()) + 128
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
fn cache_budget_error(error: crate::resource::ResourceBudgetError) -> CompactCacheLoadError {
    match error {
        crate::resource::ResourceBudgetError::WorkingBudgetExceeded { .. } => {
            CompactCacheLoadError::Cache(IrCacheError::CapExceeded(error.to_string()))
        }
        other => CompactCacheLoadError::Resource(other),
    }
}

/// Shared pre-admission ledger for building one cache-row payload or its row
/// metadata.
///
/// Invariant: every owned allocation made while building cache DTOs, row
/// metadata and encoded payloads is admitted through this budget (or through
/// the budgeted rkyv writer it delegates to) *before* the allocation is made.
/// The accumulated guard is returned to the caller and must outlive the
/// allocations it covers; a post-allocation top-up never satisfies admission.
#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
pub(crate) struct CacheEncodeBudget<'g> {
    gov: &'g mut crate::resource::ResourceGovernor,
    guard: crate::resource::AdmissionGuard,
    resource: &'static str,
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
#[allow(dead_code)]
impl<'g> CacheEncodeBudget<'g> {
    pub(crate) fn new(
        gov: &'g mut crate::resource::ResourceGovernor,
        resource: &'static str,
    ) -> Result<Self, CompactCacheLoadError> {
        let guard = gov
            .try_admit_guard(crate::resource::CapacityClass::TransientWorking, CACHE_ENCODE_PHASE, resource, 0)
            .map_err(cache_budget_error)?;
        Ok(Self { gov, guard, resource })
    }

    pub(crate) fn admit(&mut self, bytes: usize) -> Result<(), CompactCacheLoadError> {
        if bytes == 0 {
            return Ok(());
        }
        let more = self
            .gov
            .try_admit_guard(
                crate::resource::CapacityClass::TransientWorking,
                CACHE_ENCODE_PHASE,
                self.resource,
                bytes as u64,
            )
            .map_err(cache_budget_error)?;
        self.guard.absorb(more);
        Ok(())
    }

    fn checked(&self, left: usize, right: usize) -> Result<usize, CompactCacheLoadError> {
        left.checked_mul(right).ok_or(CompactCacheLoadError::Resource(
            crate::resource::ResourceBudgetError::CapacityArithmeticOverflow {
                phase: CACHE_ENCODE_PHASE,
                resource: self.resource,
            },
        ))
    }

    /// `str::to_owned` allocates exactly `len` bytes.
    pub(crate) fn string(&mut self, text: &str) -> Result<String, CompactCacheLoadError> {
        self.admit(text.len())?;
        Ok(text.to_owned())
    }

    pub(crate) fn opt_string(&mut self, text: Option<&str>) -> Result<Option<String>, CompactCacheLoadError> {
        text.map(|text| self.string(text)).transpose()
    }

    /// `[&str]::concat` sizes its single allocation to the exact total length.
    pub(crate) fn concat(&mut self, parts: &[&str]) -> Result<String, CompactCacheLoadError> {
        let len = parts.iter().try_fold(0usize, |acc, part| acc.checked_add(part.len())).ok_or(
            CompactCacheLoadError::Resource(crate::resource::ResourceBudgetError::CapacityArithmeticOverflow {
                phase: CACHE_ENCODE_PHASE,
                resource: self.resource,
            }),
        )?;
        self.admit(len)?;
        Ok(parts.concat())
    }

    pub(crate) fn strings<S: AsRef<str>>(&mut self, items: &[S]) -> Result<Vec<String>, CompactCacheLoadError> {
        self.vec(items.iter(), |budget, item| budget.string(item.as_ref()))
    }

    /// Admits the exact spine (`len * size_of::<U>()`) before reserving it, then
    /// lets `map` admit each element's owned heap before building the element.
    pub(crate) fn vec<I: ExactSizeIterator, U>(
        &mut self,
        iter: I,
        mut map: impl FnMut(&mut Self, I::Item) -> Result<U, CompactCacheLoadError>,
    ) -> Result<Vec<U>, CompactCacheLoadError> {
        let len = iter.len();
        let spine = self.checked(len, std::mem::size_of::<U>())?;
        self.admit(spine)?;
        let mut out = Vec::new();
        if len > 0 {
            out.try_reserve_exact(len).map_err(|_| {
                CompactCacheLoadError::Resource(crate::resource::ResourceBudgetError::AllocatorReserveFailed {
                    phase: CACHE_ENCODE_PHASE,
                    resource: self.resource,
                    requested_bytes: spine as u64,
                })
            })?;
        }
        for item in iter {
            out.push(map(self, item)?);
        }
        Ok(out)
    }

    /// `vec` for iterators that only expose their length through a separate
    /// count; the iterator must yield exactly `len` items.
    pub(crate) fn vec_counted<I: Iterator, U>(
        &mut self,
        len: usize,
        iter: I,
        map: impl FnMut(&mut Self, I::Item) -> Result<U, CompactCacheLoadError>,
    ) -> Result<Vec<U>, CompactCacheLoadError> {
        struct Exact<I>(I, usize);
        impl<I: Iterator> Iterator for Exact<I> {
            type Item = I::Item;
            fn next(&mut self) -> Option<I::Item> {
                if self.1 == 0 {
                    return None;
                }
                self.1 -= 1;
                self.0.next()
            }
            fn size_hint(&self) -> (usize, Option<usize>) {
                (self.1, Some(self.1))
            }
        }
        impl<I: Iterator> ExactSizeIterator for Exact<I> {}
        let mut iter = iter;
        let out = self.vec(Exact(&mut iter, len), map)?;
        if out.len() != len || iter.next().is_some() {
            return Err(IrCacheError::Integrity("cache encode row count changed during encoding".into()).into());
        }
        Ok(out)
    }

    pub(crate) fn tree_set<'s>(
        &mut self,
        items: impl Iterator<Item = &'s str>,
    ) -> Result<BTreeSet<String>, CompactCacheLoadError> {
        let mut out = BTreeSet::new();
        for item in items {
            self.admit(cache_tree_row::<String, ()>())?;
            out.insert(self.string(item)?);
        }
        Ok(out)
    }

    pub(crate) fn tree_map<T, K: Ord, V>(
        &mut self,
        items: impl Iterator<Item = T>,
        mut map: impl FnMut(&mut Self, T) -> Result<(K, V), CompactCacheLoadError>,
    ) -> Result<BTreeMap<K, V>, CompactCacheLoadError> {
        let mut out = BTreeMap::new();
        for item in items {
            self.admit(cache_tree_row::<K, V>())?;
            let (key, value) = map(self, item)?;
            out.insert(key, value);
        }
        Ok(out)
    }

    /// Serializes through the governed rkyv writer. The writer admits its
    /// buffer, growth overlap and scratch before allocating and returns the
    /// encoded payload with the guard that covers its capacity.
    pub(crate) fn encode<T>(
        &mut self,
        value: &T,
        prefix: &[u8],
    ) -> Result<(Vec<u8>, crate::resource::AdmissionGuard), CompactCacheLoadError>
    where
        T: for<'a, 'w> rkyv::Serialize<
            rkyv::rancor::Strategy<
                rkyv::ser::Serializer<
                    BudgetedRkyvWriter<'w>,
                    rkyv::ser::allocator::SubAllocator<'a>,
                    rkyv::ser::sharing::Unshare,
                >,
                rancor::Error,
            >,
        >,
    {
        let (grown, grown_guard) = encode_rkyv_admitted_with_prefix_guarded(
            value,
            prefix,
            priornoesis_storage::MAX_BLOB_BYTES,
            0,
            64 * 1024,
            self.gov,
        )
        .map_err(CompactCacheLoadError::Cache)?;
        if grown.capacity() == grown.len() {
            return Ok((grown, grown_guard));
        }
        // The writer grows geometrically; retained payloads are copied into an
        // exact buffer whose admission precedes it, then the grown buffer and
        // its admission are released together.
        let exact_guard = self
            .gov
            .try_admit_guard(
                crate::resource::CapacityClass::TransientWorking,
                CACHE_ENCODE_PHASE,
                "rkyv-exact-payload",
                grown.len() as u64,
            )
            .map_err(cache_budget_error)?;
        let mut exact = Vec::new();
        exact.try_reserve_exact(grown.len()).map_err(|_| {
            CompactCacheLoadError::Resource(crate::resource::ResourceBudgetError::AllocatorReserveFailed {
                phase: CACHE_ENCODE_PHASE,
                resource: "rkyv-exact-payload",
                requested_bytes: grown.len() as u64,
            })
        })?;
        exact.extend_from_slice(&grown);
        drop(grown);
        drop(grown_guard);
        Ok((exact, exact_guard))
    }

    /// `Debug` text built in one exact allocation: its length is measured with
    /// a non-allocating writer and admitted before the string is reserved.
    pub(crate) fn debug_string(&mut self, value: &dyn std::fmt::Debug) -> Result<String, CompactCacheLoadError> {
        struct Count(usize);
        impl std::fmt::Write for Count {
            fn write_str(&mut self, s: &str) -> std::fmt::Result {
                self.0 += s.len();
                Ok(())
            }
        }
        let mut count = Count(0);
        std::fmt::write(&mut count, format_args!("{value:?}")).expect("Debug formatting is infallible");
        self.admit(count.0)?;
        let mut text = String::new();
        text.try_reserve_exact(count.0)
            .map_err(|_| IrCacheError::CapExceeded("cache encode text reserve failed".into()))?;
        std::fmt::write(&mut text, format_args!("{value:?}")).expect("Debug formatting is infallible");
        Ok(text)
    }

    /// Releases admission for a temporary that has already been dropped.
    pub(crate) fn release(&mut self, bytes: usize) {
        let bytes = (bytes as u64).min(self.guard.bytes());
        if bytes > 0 {
            self.guard.release_part(bytes);
        }
    }

    /// Storage spelling of a fingerprint, built without formatting buffers:
    /// the digits and hex are written to stack arrays and joined by `concat`.
    pub(crate) fn fingerprint_storage(&mut self, fp: &Fingerprint) -> Result<String, CompactCacheLoadError> {
        use std::io::Write;
        match fp {
            Fingerprint::LegacyV1(s) => self.string(s),
            Fingerprint::AstV2 { lang, normalizer_ver, grammar_epoch, blake3_128 } => {
                let mut digits = [0u8; 32];
                let mut cursor = std::io::Cursor::new(&mut digits[..]);
                write!(cursor, ":{normalizer_ver}:{grammar_epoch}:").expect("u16/u32 digits fit");
                let used = cursor.position() as usize;
                let mut hex_buf = [0u8; 32];
                hex::encode_to_slice(blake3_128, &mut hex_buf).expect("16 bytes encode to 32 hex digits");
                let digits = std::str::from_utf8(&digits[..used]).expect("ASCII digits");
                let hex_text = std::str::from_utf8(&hex_buf).expect("ASCII hex");
                self.concat(&["ast-v2:", lang, digits, hex_text])
            }
        }
    }

    pub(crate) fn governor(&mut self) -> &mut crate::resource::ResourceGovernor {
        self.gov
    }

    pub(crate) fn admitted_bytes(&self) -> u64 {
        self.guard.bytes()
    }

    pub(crate) fn into_guard(self) -> crate::resource::AdmissionGuard {
        self.guard
    }
}

/// A cache row whose payload and metadata allocations were admitted before
/// they were made. Guards travel with the row until a retained owner
/// (`HydratedPartitionFile::row_guard` or staged persistent rows) takes over.
#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
#[derive(Debug)]
pub(crate) struct AdmittedCacheRow {
    row: ExportedPartitionFile,
    parsed_guard: crate::resource::AdmissionGuard,
    resolved_guard: crate::resource::AdmissionGuard,
    meta_guard: crate::resource::AdmissionGuard,
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
impl AdmittedCacheRow {
    /// Binds the guards to the row and verifies that each guard covers the
    /// capacity it owns. Coverage that is missing here was never admitted
    /// before allocation, so it is rejected rather than topped up.
    pub(crate) fn new(
        row: ExportedPartitionFile,
        parsed_guard: crate::resource::AdmissionGuard,
        resolved_guard: crate::resource::AdmissionGuard,
        meta_guard: crate::resource::AdmissionGuard,
    ) -> Result<Self, CompactCacheLoadError> {
        let uncovered = [
            ("parsed payload", row.parsed_payload.capacity() as u64, parsed_guard.bytes()),
            ("resolved payload", row.resolved_payload.capacity() as u64, resolved_guard.bytes()),
            ("row metadata", exported_metadata_allocated_bytes(&row) as u64, meta_guard.bytes()),
        ]
        .into_iter()
        .find(|(_, owned, admitted)| owned > admitted);
        if let Some((what, owned, admitted)) = uncovered {
            return Err(IrCacheError::Integrity(format!(
                "{} cache row {what} owns {owned} bytes but only {admitted} bytes were admitted before allocation",
                row.rel_path
            ))
            .into());
        }
        Ok(Self { row, parsed_guard, resolved_guard, meta_guard })
    }

    /// Hands the row to a new owner. The returned guards must be dropped only
    /// after that owner holds its own reservation for the row's allocations.
    pub(crate) fn into_parts(self) -> (ExportedPartitionFile, [crate::resource::AdmissionGuard; 3]) {
        let Self { row, parsed_guard, resolved_guard, meta_guard } = self;
        (row, [parsed_guard, resolved_guard, meta_guard])
    }

    /// Converts into a retained row. Payloads at or above the LZ4 threshold are
    /// compressed under governed admission; the compressed buffer's guard
    /// replaces the raw guard only after the compressed buffer exists.
    pub(crate) fn into_hydrated(
        self,
        gov: &mut crate::resource::ResourceGovernor,
    ) -> Result<HydratedPartitionFile, CompactCacheLoadError> {
        let Self { row, parsed_guard, resolved_guard, meta_guard } = self;
        // Admits the owned partition/completeness strings before `into()` makes them.
        let mut row_guard = ensure_guard_covers(
            Some(meta_guard),
            exported_metadata_owned_bytes(&row),
            gov,
            "hydrated-cache-row-meta",
        )?;
        let (parsed_payload, p_guard) = compress_admitted_cache_blob(row.parsed_payload, Some(parsed_guard), gov)?;
        row_guard.absorb(p_guard);
        let (resolved_payload, r_guard) =
            compress_admitted_cache_blob(row.resolved_payload, Some(resolved_guard), gov)?;
        row_guard.absorb(r_guard);
        Ok(HydratedPartitionFile {
            rel_path: row.rel_path,
            partition: row.partition.into(),
            content_blake3: row.content_blake3,
            body_fp: row.body_fp,
            file_resolution_fp: row.file_resolution_fp,
            resolution_fp: row.resolution_fp,
            resolution_completeness: row.resolution_completeness.into(),
            parse_status: row.parse_status,
            parse_error_count: row.parse_error_count,
            has_wildcard_import: row.has_wildcard_import,
            parsed_payload,
            resolved_payload,
            expected_file_deps: row.forward_file_deps,
            expected_dep_group: row.dep_group,
            expected_waiter_keys: row.unresolved_waiter_keys,
            row_guard: Some(row_guard),
        })
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
#[allow(dead_code)]
impl CacheEncodeBudget<'_> {
    pub(crate) fn symbol_key(&mut self, k: &SymbolKey) -> Result<SymbolKeyDto, CompactCacheLoadError> {
        Ok(SymbolKeyDto {
            rel_path: self.string(&k.rel_path)?,
            container: self.opt_string(k.container.as_deref())?,
            name: self.string(&k.name)?,
            kind: self.string(&k.kind)?,
            sig_hash: self.opt_string(k.sig_hash.as_deref())?,
        })
    }

    pub(crate) fn fingerprint(&mut self, fp: &Fingerprint) -> Result<FingerprintDto, CompactCacheLoadError> {
        Ok(match fp {
            Fingerprint::LegacyV1(s) => FingerprintDto::LegacyV1(self.string(s)?),
            Fingerprint::AstV2 { lang, normalizer_ver, grammar_epoch, blake3_128 } => FingerprintDto::AstV2 {
                lang: self.string(lang)?,
                normalizer_ver: *normalizer_ver,
                grammar_epoch: *grammar_epoch,
                blake3_128: *blake3_128,
            },
        })
    }

    pub(crate) fn capability(&mut self, c: &FileCapability) -> Result<FileCapabilityDto, CompactCacheLoadError> {
        Ok(FileCapabilityDto {
            language: self.string(&c.language)?,
            analysis_tier: c.analysis_tier,
            parse_status: self.string(&c.parse_status)?,
            symbol_resolution: self.string(&c.symbol_resolution)?,
            call_graph: self.string(&c.call_graph)?,
            unresolved_references: c.unresolved_references,
        })
    }

    pub(crate) fn summary(&mut self, s: &FileIrSummary) -> Result<FileIrSummaryDto, CompactCacheLoadError> {
        Ok(FileIrSummaryDto {
            rel_path: self.string(&s.rel_path)?,
            module_name: self.string(&s.module_name)?,
            content_blake3: self.string(&s.content_blake3)?,
            body_fp: self.string(&s.body_fp)?,
            resolution_fp: self.string(&s.resolution_fp)?,
            resolution_completeness: s.resolution_completeness.into(),
            has_wildcard_import: s.has_wildcard_import,
            parse_error_count: s.parse_error_count,
            capability: self.capability(&s.capability)?,
        })
    }

    pub(crate) fn node_fields(
        &mut self,
        file: &str,
        node: crate::compact_ir::CompactNodeFields<'_>,
    ) -> Result<IrNodeDto, CompactCacheLoadError> {
        Ok(IrNodeDto {
            canonical_key: self.string(node.canonical_key)?,
            file_path: self.string(file)?,
            module_name: self.string(node.module_name)?,
            container: self.opt_string(node.container)?,
            name: self.string(node.name)?,
            qualified_name: self.string(node.qualified_name)?,
            kind: self.string(node.kind)?,
            start_line: node.start_line,
            end_line: node.end_line,
            identity_kind: node.identity_kind.into(),
            identity_stability: node.identity_stability.into(),
            has_parse_error: node.has_parse_error,
            ast_v2_fp: self.opt_string(node.ast_v2_fp)?,
            resolution_fp: self.string(node.resolution_fp)?,
            docstring: self.opt_string(node.docstring)?,
        })
    }

    pub(crate) fn edge(&mut self, edge: &crate::compact_ir::PartitionEdge) -> Result<IrEdgeDto, CompactCacheLoadError> {
        let fields = edge.fields();
        Ok(IrEdgeDto {
            src: self.string(fields.src)?,
            dst: self.string(fields.dst)?,
            relation: fields.relation,
            confidence: fields.confidence,
            prov_kind: fields.kind.into(),
            prov_site_file: self.string(fields.site_file)?,
            prov_site_line: fields.site_line,
            prov_evidence: self.strings(fields.evidence)?,
        })
    }

    pub(crate) fn unresolved_reason(
        &mut self,
        r: &UnresolvedRefReason,
    ) -> Result<UnresolvedRefReasonDto, CompactCacheLoadError> {
        Ok(match r {
            UnresolvedRefReason::AmbiguousTarget { candidates } => {
                UnresolvedRefReasonDto::AmbiguousTarget { candidates: self.strings(candidates)? }
            }
            UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates } => {
                UnresolvedRefReasonDto::SnapshotOrdinalOnlyTarget { candidates: self.strings(candidates)? }
            }
            UnresolvedRefReason::UnsupportedBuildConfig { detail } => {
                UnresolvedRefReasonDto::UnsupportedBuildConfig { detail: self.string(detail)? }
            }
            // The remaining variants carry no owned data.
            other => other.into(),
        })
    }

    pub(crate) fn unresolved(
        &mut self,
        u: &UnresolvedReference,
    ) -> Result<UnresolvedReferenceDto, CompactCacheLoadError> {
        Ok(UnresolvedReferenceDto {
            file: self.string(&u.file)?,
            enclosing_symbol: self.opt_string(u.enclosing_symbol.as_deref())?,
            line: u.line,
            kind: u.kind.into(),
            raw_target: self.string(&u.raw_target)?,
            reason: self.unresolved_reason(&u.reason)?,
        })
    }

    pub(crate) fn probed_target(&mut self, p: &ProbedTarget) -> Result<ProbedTargetDto, CompactCacheLoadError> {
        Ok(ProbedTargetDto {
            specifier: self.string(&p.specifier)?,
            probed_rel_path: self.string(&p.probed_rel_path)?,
            outcome: p.outcome.into(),
        })
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
/// Deep clone whose every owned allocation is admitted through the budget
/// before it is made. `Vec` clones reserve exactly `len` elements and `String`
/// clones exactly `len` bytes, matching the admitted amounts.
pub(crate) trait BudgetClone: Sized {
    fn budget_clone(&self, b: &mut CacheEncodeBudget<'_>) -> Result<Self, CompactCacheLoadError>;
}

/// Implements [`BudgetClone`] for types without owned heap data.
#[allow(unused_macros)]
macro_rules! budget_clone_copy {
    ($($ty:ty),* $(,)?) => {
        $(impl crate::ir_cache::BudgetClone for $ty {
            fn budget_clone(
                &self,
                _: &mut crate::ir_cache::CacheEncodeBudget<'_>,
            ) -> Result<Self, crate::ir_cache::CompactCacheLoadError> {
                Ok(*self)
            }
        })*
    };
}

/// Implements [`BudgetClone`] for a struct by cloning every named field; a
/// field missing from the list is a compile error, so the clone cannot drift.
#[allow(unused_macros)]
macro_rules! budget_clone_struct {
    ($ty:ident { $($field:ident),* $(,)? }) => {
        impl crate::ir_cache::BudgetClone for $ty {
            fn budget_clone(
                &self,
                b: &mut crate::ir_cache::CacheEncodeBudget<'_>,
            ) -> Result<Self, crate::ir_cache::CompactCacheLoadError> {
                Ok(Self { $($field: crate::ir_cache::BudgetClone::budget_clone(&self.$field, b)?),* })
            }
        }
    };
}

#[allow(unused_imports)]
pub(crate) use {budget_clone_copy, budget_clone_struct};

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
budget_clone_copy!(bool, u8, u16, u32, u64, usize, i32, i64);

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
/// Heap bytes that `rkyv::deserialize` allocates while materializing an
/// archived value, computed from the validated archive before deserializing.
/// Exact for rkyv 0.8: a `String` is allocated with capacity equal to its
/// archived length, a `Vec<T>` with exactly `len * size_of::<T>()` bytes, a
/// `Box<T>` with `size_of::<T>()`; options, tuples, arrays and scalars are
/// inline. B-tree collections are bounded by one node per entry.
pub(crate) trait DecodeHeap: rkyv::Archive {
    fn decode_heap(archived: &Self::Archived, acc: &mut DecodeBytes) -> Result<(), crate::resource::ResourceBudgetError>;
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
/// Checked accumulator for [`DecodeHeap`] and conversion bounds.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct DecodeBytes(usize);

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
#[allow(dead_code)]
impl DecodeBytes {
    pub(crate) fn bytes(&self) -> usize { self.0 }

    pub(crate) fn add(&mut self, bytes: usize) -> Result<(), crate::resource::ResourceBudgetError> {
        self.0 = crate::partition_driver::add_work(self.0, bytes, "cache-decode")?;
        Ok(())
    }

    /// `len` elements of `T` in one exact-capacity buffer.
    pub(crate) fn rows<T>(&mut self, len: usize) -> Result<(), crate::resource::ResourceBudgetError> {
        self.add(crate::partition_driver::mul_work(len, std::mem::size_of::<T>(), "cache-decode")?)
    }

    /// A new owned copy of archived text.
    pub(crate) fn text(&mut self, s: &rkyv::string::ArchivedString) -> Result<(), crate::resource::ResourceBudgetError> {
        self.add(s.len())
    }

    pub(crate) fn opt_text(&mut self, s: &rkyv::option::ArchivedOption<rkyv::string::ArchivedString>) -> Result<(), crate::resource::ResourceBudgetError> {
        s.as_ref().map_or(Ok(()), |s| self.text(s))
    }

    /// An `Arc<str>` copy of `len` bytes: the two reference counts and the
    /// text, padded to pointer alignment.
    pub(crate) fn arc_text(&mut self, len: usize) -> Result<(), crate::resource::ResourceBudgetError> {
        let word = std::mem::size_of::<usize>();
        let raw = crate::partition_driver::add_work(len, 2 * word, "cache-decode")?;
        self.add(crate::partition_driver::mul_work(raw.div_ceil(word), word, "cache-decode")?)
    }

    /// A `String` of final length `len` built by appending (`format!`,
    /// `push_str`): amortized growth ends below `2 * max(len, 8)` capacity,
    /// and the last moving reallocation briefly holds the previous buffer.
    pub(crate) fn grown_text(&mut self, len: usize) -> Result<(), crate::resource::ResourceBudgetError> {
        self.add(crate::partition_driver::mul_work(len.max(8), 3, "cache-decode")?)
    }

    /// A `Vec<T>` of final length `len` grown by pushes: amortized growth
    /// ends below `2 * max(len, 8)` elements and the last moving
    /// reallocation briefly holds the previous buffer.
    pub(crate) fn grown_rows<T>(&mut self, len: usize) -> Result<(), crate::resource::ResourceBudgetError> {
        self.rows::<T>(crate::partition_driver::mul_work(len.max(8), 3, "cache-decode")?)
    }

    /// `len` separate `Arc<T>` allocations: two reference counts and `T`,
    /// padded to the allocation's alignment.
    pub(crate) fn arcs<T>(&mut self, len: usize) -> Result<(), crate::resource::ResourceBudgetError> {
        let inner = std::alloc::Layout::new::<[usize; 2]>()
            .extend(std::alloc::Layout::new::<T>()).map(|(layout, _)| layout.pad_to_align().size())
            .unwrap_or(usize::MAX);
        self.add(crate::partition_driver::mul_work(len, inner, "cache-decode")?)
    }

    /// `len` B-tree entries of `(K, V)`, one node per entry at most.
    pub(crate) fn tree<K, V>(&mut self, len: usize) -> Result<(), crate::resource::ResourceBudgetError> {
        self.add(crate::partition_driver::mul_work(len, cache_tree_row::<K, V>(), "cache-decode")?)
    }

    /// Heap scratch of a stable `sort` over `len` elements of `T` (pinned
    /// toolchain driftsort): none up to 20 elements (insertion sort),
    /// otherwise at most `max(len, 48)` elements.
    pub(crate) fn sort_scratch<T>(&mut self, len: usize) -> Result<(), crate::resource::ResourceBudgetError> {
        if len > 20 { self.rows::<T>(len.max(48)) } else { Ok(()) }
    }

    /// Collecting `len` owned keys into a `BTreeSet<K>` (or `BTreeMap<K, _>`
    /// rows of `(K, V)`): the collected vector, its stable sort and one
    /// node per entry at most.
    pub(crate) fn collect_tree<K, V>(&mut self, len: usize) -> Result<(), crate::resource::ResourceBudgetError> {
        self.rows::<(K, V)>(len)?;
        self.sort_scratch::<(K, V)>(len)?;
        self.tree::<K, V>(len)
    }

    /// The deserialized heap of `archived`.
    pub(crate) fn decoded<T: DecodeHeap>(&mut self, archived: &T::Archived) -> Result<(), crate::resource::ResourceBudgetError> {
        T::decode_heap(archived, self)
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
/// Length of `value`'s `Debug` spelling, measured without allocating.
#[allow(dead_code)]
pub(crate) fn debug_len(value: &impl std::fmt::Debug) -> usize {
    struct Count(usize);
    impl std::fmt::Write for Count {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            self.0 = self.0.saturating_add(s.len());
            Ok(())
        }
    }
    let mut count = Count(0);
    let _ = std::fmt::Write::write_fmt(&mut count, format_args!("{value:?}"));
    count.0
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
/// Field step of [`decode_heap_struct`]: the owner projection fixes the
/// owned field type, so the archived field is measured as that type.
#[inline]
pub(crate) fn decode_field_heap<O, T: DecodeHeap>(
    _owner: fn(&O) -> &T, archived: &T::Archived, acc: &mut DecodeBytes,
) -> Result<(), crate::resource::ResourceBudgetError> {
    T::decode_heap(archived, acc)
}

/// Implements [`DecodeHeap`] for scalar types without owned heap data.
#[allow(unused_macros)]
macro_rules! decode_heap_inline {
    ($($ty:ty),* $(,)?) => {
        $(impl crate::ir_cache::DecodeHeap for $ty {
            #[inline]
            fn decode_heap(
                _: &Self::Archived, _: &mut crate::ir_cache::DecodeBytes,
            ) -> Result<(), crate::resource::ResourceBudgetError> {
                Ok(())
            }
        })*
    };
}

/// Implements [`DecodeHeap`] for structs by destructuring the archived value
/// exhaustively; a field missing from the list is a compile error.
#[allow(unused_macros)]
macro_rules! decode_heap_struct {
    ($($ty:ident => $arch:ident { $($field:ident),* $(,)? });+ $(;)?) => {$(
        impl crate::ir_cache::DecodeHeap for $ty {
            #[allow(unused_variables)]
            fn decode_heap(
                archived: &$arch, acc: &mut crate::ir_cache::DecodeBytes,
            ) -> Result<(), crate::resource::ResourceBudgetError> {
                let $arch { $($field),* } = archived;
                $(crate::ir_cache::decode_field_heap(|owner: &$ty| &owner.$field, $field, acc)?;)*
                Ok(())
            }
        }
    )+};
}

/// Implements [`DecodeHeap`] for enums by matching every archived variant;
/// variant fields carry their owned types, which must archive to the bound
/// field types.
#[allow(unused_macros)]
macro_rules! decode_heap_enum {
    ($ty:ident => $arch:ident {
        $($var:ident $(( $($tf:ident : $tt:ty),* $(,)? ))? $({ $($sf:ident : $st:ty),* $(,)? })?),* $(,)?
    }) => {
        impl crate::ir_cache::DecodeHeap for $ty {
            #[allow(unused_variables)]
            fn decode_heap(
                archived: &$arch, acc: &mut crate::ir_cache::DecodeBytes,
            ) -> Result<(), crate::resource::ResourceBudgetError> {
                match archived {
                    $($arch::$var $(( $($tf),* ))? $({ $($sf),* })? => {
                        $($(<$tt as crate::ir_cache::DecodeHeap>::decode_heap($tf, acc)?;)*)?
                        $($(<$st as crate::ir_cache::DecodeHeap>::decode_heap($sf, acc)?;)*)?
                    })*
                }
                Ok(())
            }
        }
    };
}

#[allow(unused_imports)]
pub(crate) use {decode_heap_enum, decode_heap_inline, decode_heap_struct};

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
decode_heap_inline!(bool, u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize, f32, f64, char, ());

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
impl DecodeHeap for String {
    fn decode_heap(archived: &rkyv::string::ArchivedString, acc: &mut DecodeBytes) -> Result<(), crate::resource::ResourceBudgetError> {
        acc.text(archived)
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
impl<T: DecodeHeap> DecodeHeap for Vec<T> {
    fn decode_heap(archived: &rkyv::vec::ArchivedVec<T::Archived>, acc: &mut DecodeBytes) -> Result<(), crate::resource::ResourceBudgetError> {
        acc.rows::<T>(archived.len())?;
        archived.iter().try_for_each(|item| T::decode_heap(item, acc))
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
impl<T: DecodeHeap> DecodeHeap for Option<T> {
    fn decode_heap(archived: &rkyv::option::ArchivedOption<T::Archived>, acc: &mut DecodeBytes) -> Result<(), crate::resource::ResourceBudgetError> {
        archived.as_ref().map_or(Ok(()), |item| T::decode_heap(item, acc))
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
impl<T: DecodeHeap> DecodeHeap for Box<T> {
    fn decode_heap(archived: &rkyv::boxed::ArchivedBox<T::Archived>, acc: &mut DecodeBytes) -> Result<(), crate::resource::ResourceBudgetError> {
        acc.rows::<T>(1)?;
        T::decode_heap(archived.get(), acc)
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
impl<T: DecodeHeap, const N: usize> DecodeHeap for [T; N] {
    fn decode_heap(archived: &[T::Archived; N], acc: &mut DecodeBytes) -> Result<(), crate::resource::ResourceBudgetError> {
        archived.iter().try_for_each(|item| T::decode_heap(item, acc))
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
impl<K: DecodeHeap + Ord> DecodeHeap for BTreeSet<K>
where K::Archived: Ord,
{
    fn decode_heap(archived: &rkyv::collections::btree_set::ArchivedBTreeSet<K::Archived>, acc: &mut DecodeBytes) -> Result<(), crate::resource::ResourceBudgetError> {
        acc.tree::<K, ()>(archived.len())?;
        match archived.visit(|key| match K::decode_heap(key, acc) {
            Ok(()) => std::ops::ControlFlow::Continue(()),
            Err(error) => std::ops::ControlFlow::Break(error),
        }) {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
impl<K: DecodeHeap + Ord, V: DecodeHeap> DecodeHeap for BTreeMap<K, V>
where K::Archived: Ord,
{
    fn decode_heap(archived: &rkyv::collections::btree_map::ArchivedBTreeMap<K::Archived, V::Archived>, acc: &mut DecodeBytes) -> Result<(), crate::resource::ResourceBudgetError> {
        acc.tree::<K, V>(archived.len())?;
        match archived.visit(|key, value| match K::decode_heap(key, acc).and_then(|()| V::decode_heap(value, acc)) {
            Ok(()) => std::ops::ControlFlow::Continue(()),
            Err(error) => std::ops::ControlFlow::Break(error),
        }) {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

macro_rules! decode_heap_tuple {
    ($name:ident, $($t:ident $i:tt),+) => {
        #[cfg(any(
            feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
            feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
            feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
        ))]
        impl<$($t: DecodeHeap),+> DecodeHeap for ($($t,)+) {
            fn decode_heap(archived: &rkyv::tuple::$name<$($t::Archived),+>, acc: &mut DecodeBytes) -> Result<(), crate::resource::ResourceBudgetError> {
                $($t::decode_heap(&archived.$i, acc)?;)+
                Ok(())
            }
        }
    };
}
decode_heap_tuple!(ArchivedTuple2, A 0, B 1);
decode_heap_tuple!(ArchivedTuple3, A 0, B 1, C 2);
decode_heap_tuple!(ArchivedTuple4, A 0, B 1, C 2, D 3);
decode_heap_tuple!(ArchivedTuple5, A 0, B 1, C 2, D 3, E 4);
decode_heap_tuple!(ArchivedTuple6, A 0, B 1, C 2, D 3, E 4, F 5);
decode_heap_tuple!(ArchivedTuple7, A 0, B 1, C 2, D 3, E 4, F 5, G 6);
decode_heap_tuple!(ArchivedTuple8, A 0, B 1, C 2, D 3, E 4, F 5, G 6, H 7);

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
mod shared_dto_decode_heap {
    use super::*;
    use crate::{Confidence, RelationKind};

    decode_heap_inline!(
        NodeIdentityKindDto, IrIdentityStabilityDto, IrResolutionCompletenessDto, EdgeProvenanceKindDto,
        UnresolvedRefKindDto, ProbeOutcomeDto, RelationKind, Confidence,
    );
    decode_heap_struct! {
        CommunityCacheStateV1LegacyDto => ArchivedCommunityCacheStateV1LegacyDto {
            baseline_node_keys, baseline_semantic_edges, baseline_node_communities,
        };
        SymbolKeyDto => ArchivedSymbolKeyDto { rel_path, container, name, kind, sig_hash };
        FileCapabilityDto => ArchivedFileCapabilityDto {
            language, analysis_tier, parse_status, symbol_resolution, call_graph, unresolved_references,
        };
        FileIrSummaryDto => ArchivedFileIrSummaryDto {
            rel_path, module_name, content_blake3, body_fp, resolution_fp, resolution_completeness,
            has_wildcard_import, parse_error_count, capability,
        };
        IrNodeDto => ArchivedIrNodeDto {
            canonical_key, file_path, module_name, container, name, qualified_name, kind, start_line, end_line,
            identity_kind, identity_stability, has_parse_error, ast_v2_fp, resolution_fp, docstring,
        };
        IrEdgeDto => ArchivedIrEdgeDto {
            src, dst, relation, confidence, prov_kind, prov_site_file, prov_site_line, prov_evidence,
        };
        UnresolvedReferenceDto => ArchivedUnresolvedReferenceDto { file, enclosing_symbol, line, kind, raw_target, reason };
        ProbedTargetDto => ArchivedProbedTargetDto { specifier, probed_rel_path, outcome };
    }
    decode_heap_enum! {
        FingerprintDto => ArchivedFingerprintDto {
            LegacyV1(raw: String),
            AstV2 { lang: String, normalizer_ver: u16, grammar_epoch: u32, blake3_128: [u8; 16] },
        }
    }
    decode_heap_enum! {
        UnresolvedRefReasonDto => ArchivedUnresolvedRefReasonDto {
            ExternalOrMissingModule, SymbolNotFoundInModule, UnboundName, DynamicReceiver, DynamicCallee,
            AmbiguousTarget { candidates: Vec<String> }, SnapshotOrdinalOnlyTarget { candidates: Vec<String> },
            ParseErrorInSite, WildcardSourceUnavailable, ReExportCycle, DynamicImportOrRequire,
            UnsupportedBuildConfig { detail: String }, MacroOrCfgUnsupported, UnrepresentableSymbolName,
        }
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
impl BudgetClone for String {
    fn budget_clone(&self, b: &mut CacheEncodeBudget<'_>) -> Result<Self, CompactCacheLoadError> {
        b.string(self)
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
impl<T: BudgetClone> BudgetClone for Option<T> {
    fn budget_clone(&self, b: &mut CacheEncodeBudget<'_>) -> Result<Self, CompactCacheLoadError> {
        self.as_ref().map(|value| value.budget_clone(b)).transpose()
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
impl<T: BudgetClone> BudgetClone for Vec<T> {
    fn budget_clone(&self, b: &mut CacheEncodeBudget<'_>) -> Result<Self, CompactCacheLoadError> {
        b.vec(self.iter(), |b, value| value.budget_clone(b))
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
impl<A: BudgetClone, B: BudgetClone> BudgetClone for (A, B) {
    fn budget_clone(&self, b: &mut CacheEncodeBudget<'_>) -> Result<Self, CompactCacheLoadError> {
        Ok((self.0.budget_clone(b)?, self.1.budget_clone(b)?))
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
impl<A: BudgetClone, B: BudgetClone, C: BudgetClone> BudgetClone for (A, B, C) {
    fn budget_clone(&self, b: &mut CacheEncodeBudget<'_>) -> Result<Self, CompactCacheLoadError> {
        Ok((self.0.budget_clone(b)?, self.1.budget_clone(b)?, self.2.budget_clone(b)?))
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
impl<A: BudgetClone, B: BudgetClone, C: BudgetClone, D: BudgetClone> BudgetClone for (A, B, C, D) {
    fn budget_clone(&self, b: &mut CacheEncodeBudget<'_>) -> Result<Self, CompactCacheLoadError> {
        Ok((self.0.budget_clone(b)?, self.1.budget_clone(b)?, self.2.budget_clone(b)?, self.3.budget_clone(b)?))
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
impl<T: BudgetClone> BudgetClone for Box<T> {
    fn budget_clone(&self, b: &mut CacheEncodeBudget<'_>) -> Result<Self, CompactCacheLoadError> {
        let inner = (**self).budget_clone(b)?;
        b.admit(std::mem::size_of::<T>())?;
        Ok(Box::new(inner))
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
impl<K: BudgetClone + Ord, V: BudgetClone> BudgetClone for BTreeMap<K, V> {
    fn budget_clone(&self, b: &mut CacheEncodeBudget<'_>) -> Result<Self, CompactCacheLoadError> {
        b.tree_map(self.iter(), |b, (k, v)| Ok((k.budget_clone(b)?, v.budget_clone(b)?)))
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
impl<T: BudgetClone + Ord> BudgetClone for BTreeSet<T> {
    fn budget_clone(&self, b: &mut CacheEncodeBudget<'_>) -> Result<Self, CompactCacheLoadError> {
        let mut out = BTreeSet::new();
        for value in self {
            b.admit(cache_tree_row::<T, ()>())?;
            out.insert(value.budget_clone(b)?);
        }
        Ok(out)
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
/// Budgeted counterpart of `From<&T>` for cache DTOs: the conversion admits
/// each owned allocation before making it.
pub(crate) trait BudgetFrom<T: ?Sized>: Sized {
    fn budget_from(b: &mut CacheEncodeBudget<'_>, value: &T) -> Result<Self, CompactCacheLoadError>;
}

macro_rules! budget_from_method {
    ($($dto:ty => $src:ty, $method:ident;)*) => {
        $(
            #[cfg(any(
                feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
                feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
                feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
            ))]
            impl BudgetFrom<$src> for $dto {
                fn budget_from(b: &mut CacheEncodeBudget<'_>, value: &$src) -> Result<Self, CompactCacheLoadError> {
                    b.$method(value)
                }
            }
        )*
    };
}

budget_from_method! {
    SymbolKeyDto => SymbolKey, symbol_key;
    FingerprintDto => Fingerprint, fingerprint;
    FileCapabilityDto => FileCapability, capability;
    FileIrSummaryDto => FileIrSummary, summary;
    IrEdgeDto => crate::compact_ir::PartitionEdge, edge;
    UnresolvedReferenceDto => UnresolvedReference, unresolved;
    ProbedTargetDto => ProbedTarget, probed_target;
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
/// Delivers one cold-path encoding result to the capture callback. Cache
/// admission or codec failures only stop cache capture; non-cache resource
/// failures remain fail-closed for the source build. Returns whether capture
/// should continue.
pub(crate) fn deliver_cache_row(
    capture: &mut dyn FnMut(Result<AdmittedCacheRow, IrCacheError>) -> bool,
    row: Result<AdmittedCacheRow, CompactCacheLoadError>,
) -> Result<bool, crate::publish::PublishError> {
    match row {
        Ok(row) => Ok(capture(Ok(row))),
        Err(CompactCacheLoadError::Cache(error)) => Ok(capture(Err(error))),
        Err(CompactCacheLoadError::Resource(error)) => Err(error.into()),
        Err(CompactCacheLoadError::Scan(error)) => Err(error.into()),
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
/// Metadata already allocated by an exported row; the static partition and
/// completeness names are only materialized when the row is retained.
fn exported_metadata_allocated_bytes(e: &ExportedPartitionFile) -> usize {
    exported_metadata_owned_bytes(e)
        .saturating_sub(e.partition.len())
        .saturating_sub(e.resolution_completeness.len())
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
fn exported_metadata_owned_bytes(e: &ExportedPartitionFile) -> usize {
    let mut bytes = e
        .rel_path
        .capacity()
        .saturating_add(e.partition.len())
        .saturating_add(e.resolution_completeness.len())
        .saturating_add(e.content_blake3.capacity())
        .saturating_add(e.body_fp.capacity())
        .saturating_add(e.file_resolution_fp.capacity())
        .saturating_add(e.resolution_fp.capacity())
        .saturating_add(e.parse_status.capacity());
    for d in &e.forward_file_deps {
        bytes = bytes.saturating_add(d.capacity()).saturating_add(48);
    }
    if let Some(grp) = &e.dep_group {
        bytes = bytes
            .saturating_add(std::mem::size_of::<CachedDepGroupRow>())
            .saturating_add(grp.rel_path.capacity())
            .saturating_add(grp.group_kind.capacity())
            .saturating_add(grp.group_key.capacity())
            .saturating_add(grp.role.capacity());
    }
    for w in &e.unresolved_waiter_keys {
        bytes = bytes.saturating_add(w.capacity()).saturating_add(48);
    }
    bytes
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
impl ExportedPartitionFile {
    #[cfg(test)]
    pub(crate) fn into_hydrated(self) -> HydratedPartitionFile {
        HydratedPartitionFile {
            rel_path: self.rel_path,
            partition: self.partition.into(),
            content_blake3: self.content_blake3,
            body_fp: self.body_fp,
            file_resolution_fp: self.file_resolution_fp,
            resolution_fp: self.resolution_fp,
            resolution_completeness: self.resolution_completeness.into(),
            parse_status: self.parse_status,
            parse_error_count: self.parse_error_count,
            has_wildcard_import: self.has_wildcard_import,
            parsed_payload: self.parsed_payload,
            resolved_payload: self.resolved_payload,
            expected_file_deps: self.forward_file_deps,
            expected_dep_group: self.dep_group,
            expected_waiter_keys: self.unresolved_waiter_keys,
            row_guard: None,
        }
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-typescript", feature = "lang-javascript",
    feature = "lang-rust", feature = "lang-go", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-c", feature = "lang-cpp", feature = "lang-bash", feature = "lang-kotlin",
    feature = "lang-swift"
))]
impl HydratedPartitionFile {
    /// Moves the stored parsed payload out of this row together with the part
    /// of the row reservation that covers its capacity. A row without a
    /// retained reservation admits the existing buffer before handing it on.
    #[allow(dead_code)]
    pub(crate) fn take_parsed_payload_admitted(
        &mut self,
        gov: &mut crate::resource::ResourceGovernor,
    ) -> Result<(Vec<u8>, crate::resource::AdmissionGuard), CompactCacheLoadError> {
        let capacity = self.parsed_payload.capacity();
        let guard = match self.row_guard.as_mut() {
            Some(guard) if guard.bytes() >= capacity as u64 => guard.split_off(capacity as u64),
            _ => admit_cache_working_set(gov, "hydrated-cache-blob", &[(1, capacity)])?,
        };
        Ok((std::mem::take(&mut self.parsed_payload), guard))
    }

    pub(crate) fn parsed_payload_admitted(
        &self,
        limits: IrCacheLimits,
        gov: &mut crate::resource::ResourceGovernor,
    ) -> Result<AdmittedPayload<'_>, CompactCacheLoadError> {
        admit_stored_payload(&self.parsed_payload, limits, gov)
    }

    pub(crate) fn resolved_payload_admitted(
        &self,
        limits: IrCacheLimits,
        gov: &mut crate::resource::ResourceGovernor,
    ) -> Result<AdmittedPayload<'_>, CompactCacheLoadError> {
        admit_stored_payload(&self.resolved_payload, limits, gov)
    }

    #[cfg(any(feature = "lang-kotlin", feature = "lang-swift"))]
    pub(crate) fn refresh_resolved_payload_admitted(
        &mut self,
        new_resolved: Vec<u8>,
        new_guard: Option<crate::resource::AdmissionGuard>,
        gov: &mut crate::resource::ResourceGovernor,
    ) -> Result<(), CompactCacheLoadError> {
        let old_cap = self.resolved_payload.capacity();
        let (compressed, comp_guard) = compress_admitted_cache_blob(new_resolved, new_guard, gov)?;
        self.resolved_payload = compressed;
        if let Some(existing) = self.row_guard.as_mut() {
            let release = (old_cap as u64).min(existing.bytes());
            if release > 0 {
                existing.release_part(release);
            }
            existing.absorb(comp_guard);
        } else {
            self.row_guard = Some(comp_guard);
        }
        Ok(())
    }
}

struct ValidatedCacheRows {
    manifests: BTreeMap<String, Vec<u8>>,
    files: Vec<HydratedPartitionFile>,
    orphan_membership: bool,
    retained_guard: Option<crate::resource::AdmissionGuard>,
}

#[cfg(any(
    feature = "lang-python", feature = "lang-typescript", feature = "lang-javascript",
    feature = "lang-rust", feature = "lang-go", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-c", feature = "lang-cpp", feature = "lang-bash", feature = "lang-kotlin",
    feature = "lang-swift"
))]
pub(crate) struct VerifiedV2Cache {
    rows: ValidatedCacheRows,
    metadata: IrCacheMetaRow,
    dev_ino: Option<(u64, u64)>,
}

#[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
impl VerifiedV2Cache {
    pub(crate) fn partition_edits(
        &self, inventory: &crate::scanner::WorktreeInventory, enabled_mask: u32,
        kind: crate::workspace_ir::PartitionKind, cache_partition: &str,
    ) -> bool {
        let live = inventory.source_entries.iter().filter(|entry| {
            crate::scanner::is_enabled_source_rel_path_for_mask(&entry.rel_path, enabled_mask)
                && crate::workspace_ir::PartitionKind::for_source(&entry.rel_path) == Some(kind)
        });
        let mut live = live.peekable();
        let mut changed = false;
        for row in self.rows.files.iter().filter(|file| file.partition == cache_partition) {
            let Some(entry) = live.next() else { return true };
            let mut digest = [0; 32];
            if row.rel_path != entry.rel_path || hex::decode_to_slice(&row.content_blake3, &mut digest).is_err() {
                return true;
            }
            changed |= digest != entry.content_blake3;
        }
        changed || live.peek().is_some()
    }

    /// Moves the verified row spine out together with the part of the
    /// retained verification reservation that covers its buffer.
    pub(crate) fn take_files(&mut self) -> (Vec<HydratedPartitionFile>, Option<crate::resource::AdmissionGuard>) {
        let files = std::mem::take(&mut self.rows.files);
        let spine = (files.capacity() as u64).saturating_mul(std::mem::size_of::<HydratedPartitionFile>() as u64);
        let guard = self.rows.retained_guard.as_mut()
            .map(|retained| retained.split_off(spine.min(retained.bytes())));
        (files, guard)
    }

    /// Reinstalls a row spine with the reservation covering its buffer.
    pub(crate) fn restore_files(&mut self, files: Vec<HydratedPartitionFile>, spine: crate::resource::AdmissionGuard) {
        self.rows.files = files;
        match self.rows.retained_guard.as_mut() {
            Some(retained) => retained.absorb(spine),
            None => self.rows.retained_guard = Some(spine),
        }
    }

    pub(crate) fn manifests_changed(
        &self, inventory: &crate::scanner::WorktreeInventory,
        includes: impl Fn(&str) -> bool,
    ) -> bool {
        let mut live = inventory.manifest_entries.iter().filter(|item| includes(&item.rel_path));
        for (path, bytes) in self.rows.manifests.iter().filter(|(path, _)| includes(path)) {
            let Some(entry) = live.next() else { return true };
            if path != &entry.rel_path || blake3::hash(bytes).as_bytes() != &entry.content_blake3 {
                return true;
            }
        }
        live.next().is_some()
    }

    #[cfg(any(feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust", feature = "lang-csharp"))]
    pub(crate) fn manifests(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.rows.manifests
    }

    pub(crate) fn has_legacy_community_state(&self, limits: IrCacheLimits) -> bool {
        self.metadata.community_state_blob.as_deref().is_some_and(|blob| {
            !blob.starts_with(COMM_STATE_BLOB_MAGIC)
                && !blob.starts_with(IR_CACHE_LZ4_MAGIC)
                && blob.len() <= limits.max_blob_bytes.min(limits.max_total_hydrated_bytes)
                && compute_community_state_blake3(&self.metadata.worktree_id, blob)
                    == self.metadata.community_state_blake3
        }) && !self.rows.files.iter().any(|row| row.partition == "go")
    }

    pub(crate) fn community_state(
        &self,
        limits: IrCacheLimits,
        gov: Option<&mut crate::resource::ResourceGovernor>,
        bind_legacy: impl FnOnce(&[String]) -> Option<[u8; 32]>,
    ) -> Option<(crate::leiden::CommunityCacheState, Option<crate::resource::AdmissionGuard>)> {
        IrCache::decode_cached_communities(
            &self.metadata.worktree_id, &self.metadata.community_state_blake3,
            self.metadata.community_state_blob.as_deref(), limits, gov,
            |blob, gov| IrCache::decode_legacy_communities(blob, limits, gov, bind_legacy),
        )
    }

    pub(crate) fn into_exported_rows(
        self,
    ) -> (
        BTreeMap<String, Vec<u8>>,
        impl Iterator<Item = (ExportedPartitionFile, Option<crate::resource::AdmissionGuard>)>,
        Option<crate::resource::AdmissionGuard>,
    ) {
        let retained_guard = self.rows.retained_guard;
        let rows = self.rows.files.into_iter().map(|row| {
            let guard = row.row_guard;
            let exported = ExportedPartitionFile {
                rel_path: row.rel_path,
                partition: crate::workspace_ir::PartitionKind::from_cache_name(&row.partition)
                    .expect("validated compact cache partition").cache_name(),
                content_blake3: row.content_blake3,
                body_fp: row.body_fp,
                file_resolution_fp: row.file_resolution_fp,
                resolution_fp: row.resolution_fp,
                resolution_completeness: if row.resolution_completeness == "complete" {
                    "complete"
                } else {
                    "conservative_approximate"
                },
                parse_status: row.parse_status,
                parse_error_count: row.parse_error_count,
                has_wildcard_import: row.has_wildcard_import,
                parsed_payload: row.parsed_payload,
                resolved_payload: row.resolved_payload,
                forward_file_deps: row.expected_file_deps,
                dep_group: row.expected_dep_group,
                unresolved_waiter_keys: row.expected_waiter_keys,
            };
            (exported, guard)
        });
        (self.rows.manifests, rows, retained_guard)
    }
}

#[allow(dead_code)]
pub(crate) fn completeness_str(c: IrResolutionCompleteness) -> &'static str {
    match c {
        IrResolutionCompleteness::Complete => "complete",
        IrResolutionCompleteness::ConservativeApproximate => "conservative_approximate",
    }
}

// ---------------------------------------------------------------------------
// Top-Level IrCache Orchestration
// ---------------------------------------------------------------------------

pub struct IrCache;

#[cfg(any(
    feature = "lang-python",
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java",
    feature = "lang-csharp",
    feature = "lang-c",
    feature = "lang-cpp",
    feature = "lang-bash",
    feature = "lang-kotlin",
    feature = "lang-swift"
))]
impl IrCache {
    #[allow(clippy::type_complexity)]
    #[cfg(any(test, feature = "compact-test-support"))]
    pub(crate) fn load_and_hydrate(
        layout: &GraphWorktreeLayout,
        guard: &WorktreeCacheBuildGuard<'_>,
        compat_key: &IrCacheCompatKey,
        limits: IrCacheLimits,
        policy: CachePolicy,
    ) -> Result<
        (
            Option<crate::workspace_ir::WorkspaceGraphBuilder>,
            Option<crate::leiden::CommunityCacheState>,
            CacheLoadOutcome,
            u64,
        ),
        StorageError,
    > {
        let (verified, outcome, resets) = Self::load_verified_v2(layout, guard, compat_key, limits, policy, None)?;
        match verified {
            Some(verified) => Self::hydrate_v2_legacy(verified, layout, guard, limits),
            None => Ok((None, None, outcome, resets)),
        }
    }

    pub(crate) fn load_verified_v2(
        layout: &GraphWorktreeLayout,
        guard: &WorktreeCacheBuildGuard<'_>,
        compat_key: &IrCacheCompatKey,
        limits: IrCacheLimits,
        policy: CachePolicy,
        gov: Option<&mut crate::resource::ResourceGovernor>,
    ) -> Result<(Option<VerifiedV2Cache>, CacheLoadOutcome, u64), StorageError> {
        if policy == CachePolicy::Bypass {
            return Ok((None, CacheLoadOutcome::Bypassed, 0));
        }

        let db = match IrCacheDb::open_existing(layout, limits, guard) {
            Ok(Some(db)) => db,
            Ok(None) => return Ok((None, CacheLoadOutcome::ColdMiss, 0)),
            Err(e) if e.is_unsafe_path() || matches!(e, IrCacheDbError::UnsupportedPlatform(_)) => {
                return Err(e.into_storage_error());
            }
            Err(e) if e.is_busy() => return Ok((None, CacheLoadOutcome::BusyFallback, 0)),
            Err(IrCacheDbError::CapExceeded(_)) => {
                return Ok((None, CacheLoadOutcome::CapExceededBypass, 0));
            }
            Err(IrCacheDbError::TransientIo(_)) => {
                return Ok((None, CacheLoadOutcome::BusyFallback, 0));
            }
            Err(e) if e.is_corrupt_or_incompatible() => {
                let outcome = match e {
                    IrCacheDbError::SchemaVersionMismatch { .. }
                    | IrCacheDbError::InvalidMetadata(_) => CacheLoadOutcome::IncompatibleReset,
                    _ => CacheLoadOutcome::CorruptReset,
                };
                return Self::reset_failed_v2_read(layout, guard, None, limits, outcome);
            }
            Err(_) => {
                return Self::reset_failed_v2_read(
                    layout,
                    guard,
                    None,
                    limits,
                    CacheLoadOutcome::CorruptReset,
                );
            }
        };

        let db_dev_ino = db.db_dev_ino();
        let snap_res = Self::read_verified_cache_rows(&db, compat_key, limits, gov);
        // Close IrCacheDb BEFORE any potential reset (so lifecycle active_handles == 0).
        drop(db);

        let Some((meta, rows)) = (match snap_res {
            Ok(opt) => opt,
            Err(e) if e.is_unsafe_path() || matches!(e, IrCacheDbError::UnsupportedPlatform(_)) => {
                return Err(e.into_storage_error());
            }
            Err(e) if e.is_busy() => return Ok((None, CacheLoadOutcome::BusyFallback, 0)),
            Err(IrCacheDbError::CapExceeded(_)) => {
                return Ok((None, CacheLoadOutcome::CapExceededBypass, 0));
            }
            Err(IrCacheDbError::TransientIo(_)) => {
                return Ok((None, CacheLoadOutcome::BusyFallback, 0));
            }
            Err(IrCacheDbError::InvalidMetadata(_))
            | Err(IrCacheDbError::SchemaVersionMismatch { .. }) => {
                return Self::reset_failed_v2_read(
                    layout,
                    guard,
                    db_dev_ino,
                    limits,
                    CacheLoadOutcome::IncompatibleReset,
                );
            }
            Err(_) => {
                return Self::reset_failed_v2_read(
                    layout,
                    guard,
                    db_dev_ino,
                    limits,
                    CacheLoadOutcome::CorruptReset,
                );
            }
        }) else {
            return Ok((None, CacheLoadOutcome::ColdMiss, 0));
        };

        if !compat_key.matches_meta_v2(&meta) {
            return Self::reset_failed_v2_read(
                layout,
                guard,
                db_dev_ino,
                limits,
                CacheLoadOutcome::IncompatibleReset,
            );
        }

        let rows = match rows.expect("compatible metadata admits a row collection") {
            Ok(rows) => rows,
            Err(IrCacheError::CapExceeded(_)) => {
                return Ok((None, CacheLoadOutcome::CapExceededBypass, 0));
            }
            Err(_) => return Self::reset_failed_v2_read(
                layout, guard, db_dev_ino, limits, CacheLoadOutcome::CorruptReset,
            ),
        };
        Ok((Some(VerifiedV2Cache { rows, metadata: meta.legacy, dev_ino: db_dev_ino }), CacheLoadOutcome::Hit, 0))
    }

    #[allow(clippy::type_complexity)]
    #[cfg(any(test, feature = "compact-test-support"))]
    pub(crate) fn hydrate_v2_legacy(
        verified: VerifiedV2Cache,
        layout: &GraphWorktreeLayout,
        guard: &WorktreeCacheBuildGuard<'_>,
        limits: IrCacheLimits,
    ) -> Result<(
        Option<crate::workspace_ir::WorkspaceGraphBuilder>,
        Option<crate::leiden::CommunityCacheState>,
        CacheLoadOutcome,
        u64,
    ), StorageError> {
        let VerifiedV2Cache { mut rows, metadata: community, dev_ino: db_dev_ino } = verified;
        let mut decomp_acc = 0usize;
        let decomp_res = (|| -> Result<(), IrCacheError> {
            for f in &mut rows.files {
                f.parsed_payload = maybe_decompress_cache_blob(
                    std::mem::take(&mut f.parsed_payload),
                    limits.max_blob_bytes,
                    limits.max_total_hydrated_bytes,
                    &mut decomp_acc,
                )?;
                f.resolved_payload = maybe_decompress_cache_blob(
                    std::mem::take(&mut f.resolved_payload),
                    limits.max_blob_bytes,
                    limits.max_total_hydrated_bytes,
                    &mut decomp_acc,
                )?;
            }
            Ok(())
        })();
        match decomp_res.and_then(|()| Self::hydrate_verified_cache_rows(rows, limits)) {
            Ok(builder) => {
                let cached_comm = Self::decode_cached_communities(
                    &community.worktree_id, &community.community_state_blake3,
                    community.community_state_blob.as_deref(), limits, None, |blob, _| {
                        // Historical V1 has no structural fingerprint and
                        // never reuses community state on a Go worktree.
                        let graph = builder.graph();
                        let has_go = graph.files.values().any(|f| f.capability.language == "go")
                            || !graph.go_file_ownership_meta.is_empty();
                        if has_go {
                            return None;
                        }
                        Self::decode_legacy_communities(blob, limits, None, |keys| {
                            let ((baseline_keys, _, _), fingerprint) =
                                crate::leiden::project_graph_ir_with_struct_fp(graph).ok()?;
                            (baseline_keys == keys).then_some(fingerprint)
                        })
                    },
                ).map(|(state, _)| state);
                Ok((Some(builder), cached_comm, CacheLoadOutcome::Hit, 0))
            }
            Err(IrCacheError::CapExceeded(_)) => {
                Ok((None, None, CacheLoadOutcome::CapExceededBypass, 0))
            }
            Err(error) => {
                let outcome = if matches!(error, IrCacheError::IncompatiblePartition(_)) {
                    CacheLoadOutcome::IncompatibleReset
                } else {
                    CacheLoadOutcome::CorruptReset
                };
                let (outcome, resets) =
                    Self::reset_after_failure(layout, guard, db_dev_ino, limits, outcome)?;
                Ok((None, None, outcome, resets))
            }
        }
    }

    // Community corruption discards just the community state. The validated
    // file rows remain reusable. Legacy V1 needs the consumer's structural
    // fingerprint; current framed state already includes it.
    fn decode_cached_communities(
        worktree_id: &str,
        digest: &str,
        blob: Option<&[u8]>,
        limits: IrCacheLimits,
        mut gov: Option<&mut crate::resource::ResourceGovernor>,
        legacy_state: impl FnOnce(
            &[u8], Option<&mut crate::resource::ResourceGovernor>,
        ) -> Option<(crate::leiden::CommunityCacheState, Option<crate::resource::AdmissionGuard>)>,
    ) -> Option<(crate::leiden::CommunityCacheState, Option<crate::resource::AdmissionGuard>)> {
        let blob = blob?;
        if digest.is_empty() || compute_community_state_blake3(worktree_id, blob) != digest {
            return None;
        }
        let mut comm_acc = 0usize;
        let expected_len = validate_stored_cache_blob_bounds(
            blob,
            limits.max_blob_bytes,
            limits.max_total_hydrated_bytes,
            &mut comm_acc,
        )
        .ok()?;
        let _comm_guard = if blob.starts_with(IR_CACHE_LZ4_MAGIC) {
            if let Some(g) = gov.as_deref_mut() {
                Some(
                    g.try_admit_guard(
                        crate::resource::CapacityClass::TransientWorking,
                        "ir-cache-hydrate",
                        "community-state-lz4",
                        expected_len as u64,
                    )
                    .ok()?,
                )
            } else {
                None
            }
        } else {
            None
        };
        let mut slice_acc = 0usize;
        let unwrapped = maybe_decompress_cache_slice(
            blob,
            limits.max_blob_bytes,
            limits.max_total_hydrated_bytes,
            &mut slice_acc,
        )
        .ok()?;
        if unwrapped.starts_with(COMM_STATE_BLOB_MAGIC) {
            let (header, body) = unwrapped.split_at_checked(COMM_STATE_BLOB_HEADER_LEN)?;
            if unwrapped.len() > limits.max_blob_bytes
                || header.len() > limits.max_total_hydrated_bytes
                || u32::from_le_bytes(header[8..12].try_into().ok()?) != COMM_STATE_FORMAT_VER_V2
            {
                return None;
            }
            #[cfg_attr(not(any(test, feature = "compact-test-support")), allow(unused_mut))]
            let mut decoded = header.len();
            let (state, guard) = match gov {
                // The aligned archive copy is admitted by the checked-archive
                // helper; the owned state is admitted from the validated
                // archive before deserialization and its guard is retained
                // with the state.
                Some(gov) => {
                    if body.len() > limits.max_blob_bytes
                        || header.len().saturating_add(body.len()) > limits.max_total_hydrated_bytes
                    {
                        return None;
                    }
                    with_checked_cache_archive_gov::<crate::leiden::CommunityCacheState, _>(
                        body, gov, "community-state-archive", |archived, gov| {
                            let keys = archived.baseline_node_keys.len() as u64;
                            let mut bytes: u64 = 96;
                            for key in archived.baseline_node_keys.iter() {
                                bytes = bytes.saturating_add(key.len() as u64 + 24);
                            }
                            bytes = bytes
                                .saturating_add(archived.baseline_semantic_edges.len() as u64 * 8)
                                .saturating_add(archived.baseline_node_communities.len() as u64 * 4);
                            let guard = admit_cache_working_set(gov, "community-cache-state", &[(1, bytes as usize)])?;
                            let state = rkyv::deserialize::<crate::leiden::CommunityCacheState, rancor::Error>(archived)
                                .map_err(|error| IrCacheError::Codec(error.to_string()))?;
                            debug_assert_eq!(state.baseline_node_keys.len() as u64, keys);
                            Ok((state, Some(guard)))
                        },
                    ).ok()?
                }
                #[cfg(any(test, feature = "compact-test-support"))]
                None => (
                    decode_rkyv::<crate::leiden::CommunityCacheState>(
                        body, limits.max_blob_bytes, limits.max_total_hydrated_bytes, &mut decoded,
                    ).ok()?,
                    None,
                ),
                #[cfg(not(any(test, feature = "compact-test-support")))]
                None => {
                    let _ = decoded;
                    return None;
                }
            };
            return (state.baseline_node_keys.len() == state.baseline_node_communities.len())
                .then_some((state, guard));
        }
        legacy_state(&unwrapped, gov)
    }

    /// Historical V1 community state. With a governor the owned state is
    /// admitted from the validated archive before deserialization and the
    /// guard travels with the state; ungoverned decoding is test-support only.
    fn decode_legacy_communities(
        blob: &[u8],
        limits: IrCacheLimits,
        gov: Option<&mut crate::resource::ResourceGovernor>,
        fingerprint: impl FnOnce(&[String]) -> Option<[u8; 32]>,
    ) -> Option<(crate::leiden::CommunityCacheState, Option<crate::resource::AdmissionGuard>)> {
        let mut decoded = 0;
        let (state, guard) = match gov {
            Some(gov) => {
                let (state, guard) = decode_rkyv_admitted::<CommunityCacheStateV1LegacyDto, _, _>(
                    blob, limits.max_blob_bytes, limits.max_total_hydrated_bytes, &mut decoded, gov,
                    "community-cache-state", false, |_, _| Ok::<_, crate::resource::ResourceBudgetError>(()), Ok,
                ).ok()?;
                (state, Some(guard))
            }
            #[cfg(any(test, feature = "compact-test-support"))]
            None => (decode_rkyv::<CommunityCacheStateV1LegacyDto>(
                blob, limits.max_blob_bytes, limits.max_total_hydrated_bytes, &mut decoded,
            ).ok()?, None),
            #[cfg(not(any(test, feature = "compact-test-support")))]
            None => return None,
        };
        if state.baseline_node_keys.len() != state.baseline_node_communities.len() {
            return None;
        }
        let fingerprint = fingerprint(&state.baseline_node_keys)?;
        Some((crate::leiden::CommunityCacheState {
            baseline_node_keys: state.baseline_node_keys,
            baseline_semantic_edges: state.baseline_semantic_edges,
            baseline_node_communities: state.baseline_node_communities,
            baseline_struct_edges_blake3: fingerprint,
        }, guard))
    }

    fn reset_failed_v2_read<T>(
        layout: &GraphWorktreeLayout,
        guard: &WorktreeCacheBuildGuard<'_>,
        dev_ino: Option<(u64, u64)>,
        limits: IrCacheLimits,
        outcome: CacheLoadOutcome,
    ) -> Result<(Option<T>, CacheLoadOutcome, u64), StorageError> {
        let (outcome, resets) = Self::reset_after_failure(layout, guard, dev_ino, limits, outcome)?;
        Ok((None, outcome, resets))
    }

    #[cfg(any(
    feature = "lang-python", feature = "lang-swift", feature = "lang-rust",
    feature = "lang-bash", feature = "lang-java", feature = "lang-csharp",
    feature = "lang-typescript", feature = "lang-javascript", feature = "lang-c", feature = "lang-cpp", feature = "lang-kotlin", feature = "lang-go",
))]
    pub(crate) fn reject_verified_compact_cache(
        verified: VerifiedV2Cache,
        layout: &GraphWorktreeLayout,
        guard: &WorktreeCacheBuildGuard<'_>,
        limits: IrCacheLimits,
        error: IrCacheError,
    ) -> Result<(CacheLoadOutcome, u64), StorageError> {
        match error {
            IrCacheError::CapExceeded(_) => Ok((CacheLoadOutcome::CapExceededBypass, 0)),
            error => {
                let expected = verified.dev_ino;
                drop(verified);
                let outcome = if matches!(error, IrCacheError::IncompatiblePartition(_)) {
                    CacheLoadOutcome::IncompatibleReset
                } else {
                    CacheLoadOutcome::CorruptReset
                };
                Self::reset_after_failure(layout, guard, expected, limits, outcome)
            }
        }
    }

    fn reset_after_failure(
        layout: &GraphWorktreeLayout,
        guard: &WorktreeCacheBuildGuard<'_>,
        expected_db_dev_ino: Option<(u64, u64)>,
        limits: IrCacheLimits,
        intended_outcome: CacheLoadOutcome,
    ) -> Result<(CacheLoadOutcome, u64), StorageError> {
        match IrCacheDb::try_safe_reset_under_lock(layout, guard, expected_db_dev_ino, limits) {
            Ok(IrCacheResetOutcome::Reset) => Ok((intended_outcome, 1)),
            Ok(IrCacheResetOutcome::Bypassed { .. }) => {
                Ok((CacheLoadOutcome::UnsafeResetBypass, 0))
            }
            Err(e) if e.is_unsafe_path() || matches!(e, IrCacheDbError::UnsupportedPlatform(_)) => {
                Err(e.into_storage_error())
            }
            Err(_) => Ok((CacheLoadOutcome::UnsafeResetBypass, 0)),
        }
    }

    fn admit_stored_chunk(
        retained: &mut Option<crate::resource::AdmissionGuard>,
        gov: &mut Option<&mut crate::resource::ResourceGovernor>,
        resource: &'static str,
        bytes: usize,
    ) -> Result<(), IrCacheError> {
        Self::absorb_pre_or_admit(retained, None, gov, resource, bytes)
    }

    fn absorb_pre_or_admit(
        retained: &mut Option<crate::resource::AdmissionGuard>,
        pre_guard: Option<crate::resource::AdmissionGuard>,
        gov: &mut Option<&mut crate::resource::ResourceGovernor>,
        resource: &'static str,
        actual_bytes: usize,
    ) -> Result<(), IrCacheError> {
        let actual_u64 = actual_bytes as u64;
        if let Some(pre) = pre_guard {
            if pre.bytes() < actual_u64 {
                let extra = actual_u64 - pre.bytes();
                if let Some(g) = gov.as_deref_mut() {
                    let topup = g
                        .try_admit_guard(
                            crate::resource::CapacityClass::TransientWorking,
                            "ir-cache-verify",
                            resource,
                            extra,
                        )
                        .map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
                    if let Some(existing) = retained.as_mut() {
                        existing.absorb(pre);
                        existing.absorb(topup);
                    } else {
                        let mut combined = pre;
                        combined.absorb(topup);
                        *retained = Some(combined);
                    }
                    return Ok(());
                }
            }
            if let Some(existing) = retained.as_mut() {
                existing.absorb(pre);
            } else {
                *retained = Some(pre);
            }
            return Ok(());
        }
        if let Some(g) = gov.as_deref_mut() {
            let guard = g
                .try_admit_guard(
                    crate::resource::CapacityClass::TransientWorking,
                    "ir-cache-verify",
                    resource,
                    actual_u64,
                )
                .map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
            if let Some(existing) = retained.as_mut() {
                existing.absorb(guard);
            } else {
                *retained = Some(guard);
            }
        }
        Ok(())
    }

    #[allow(clippy::type_complexity)]
    fn read_verified_cache_rows(
        db: &IrCacheDb,
        compat_key: &IrCacheCompatKey,
        limits: IrCacheLimits,
        gov: Option<&mut crate::resource::ResourceGovernor>,
    ) -> Result<Option<(IrCacheMetaV2, Option<Result<ValidatedCacheRows, IrCacheError>>)>, IrCacheDbError> {
        use std::cell::RefCell;

        struct StreamState<'g> {
            gov: Option<&'g mut crate::resource::ResourceGovernor>,
            pending: Option<crate::resource::AdmissionGuard>,
            staged: Option<(IrCacheMetaV2, Option<Result<ValidatedCacheRows, IrCacheError>>)>,
            hydrated_acc: usize,
        }

        let state = RefCell::new(StreamState {
            gov,
            pending: None,
            staged: None,
            hydrated_acc: 0,
        });

        db.visit_snapshot_v3_with_admission(
            |resource, bytes| {
                let mut st = state.borrow_mut();
                st.pending = None;
                if let Some(g) = st.gov.as_deref_mut() {
                    let guard = g
                        .try_admit_guard(
                            crate::resource::CapacityClass::TransientWorking,
                            "ir-cache-verify",
                            resource,
                            bytes as u64,
                        )
                        .map_err(|e| IrCacheDbError::CapExceeded(e.to_string()))?;
                    st.pending = Some(guard);
                }
                Ok(())
            },
            |event| {
                let mut st = state.borrow_mut();
                let pre_guard = st.pending.take();
                if let IrCacheSnapshotV3Row::Metadata(meta, counts) = event {
                    // An incompatible cache still completes the checked read so
                    // storage errors keep their existing precedence over graph checks.
                    let rows = compat_key.matches_meta_v2(&meta).then(|| {
                        let mut retained_guard = None;
                        let meta_actual = meta
                            .legacy
                            .community_state_blob
                            .as_ref()
                            .map_or(0, Vec::capacity)
                            .saturating_add(meta.legacy.last_dirty_sig_hex.capacity())
                            .saturating_add(meta.legacy.community_state_blake3.capacity());
                        if let Err(err) = Self::absorb_pre_or_admit(
                            &mut retained_guard,
                            pre_guard,
                            &mut st.gov,
                            "verified-cache-meta",
                            meta_actual,
                        ) {
                            return Err(err);
                        }
                        let spine_bytes =
                            counts.files.saturating_mul(std::mem::size_of::<HydratedPartitionFile>());
                        if let Err(err) = Self::admit_stored_chunk(
                            &mut retained_guard,
                            &mut st.gov,
                            "verified-cache-spine",
                            spine_bytes,
                        ) {
                            return Err(err);
                        }
                        let mut files = Vec::new();
                        if files.try_reserve_exact(counts.files).is_err() {
                            return Err(IrCacheError::CapExceeded(format!(
                                "verified cache file spine reservation failed ({} rows)",
                                counts.files
                            )));
                        }
                        Ok(ValidatedCacheRows {
                            manifests: BTreeMap::new(),
                            files,
                            orphan_membership: false,
                            retained_guard,
                        })
                    });
                    st.staged = Some((meta, rows));
                } else {
                    let StreamState { gov, staged, hydrated_acc, .. } = &mut *st;
                    if let Some((_, Some(Ok(rows)))) = staged {
                        if let Err(error) = Self::accept_cache_row(rows, event, limits, hydrated_acc, gov, pre_guard) {
                            staged.as_mut().expect("metadata precedes rows").1 = Some(Err(error));
                        }
                    }
                }
                Ok(())
            },
        )?;
        Ok(state.into_inner().staged.map(|(meta, rows)| {
            let rows = rows.map(|rows| rows.and_then(Self::finish_cache_rows));
            (meta, rows)
        }))
    }

    #[cfg(test)]
    fn validate_and_hydrate_snapshot(
        mut snap: IrCacheSnapshotV3,
        limits: IrCacheLimits,
    ) -> Result<crate::workspace_ir::WorkspaceGraphBuilder, IrCacheError> {
        let mut rows = ValidatedCacheRows {
            manifests: BTreeMap::new(),
            files: Vec::with_capacity(snap.files.len()),
            orphan_membership: false,
            retained_guard: None,
        };
        let mut hydrated_acc = 0usize;
        let mut no_gov = None;
        snap.files.sort_unstable_by(|a, b| a.rel_path.cmp(&b.rel_path));
        for event in snap.manifests.into_iter().map(IrCacheSnapshotV3Row::Manifest)
            .chain(snap.files.into_iter().map(IrCacheSnapshotV3Row::File))
            .chain(snap.file_deps.into_iter().map(|(s, d)| IrCacheSnapshotV3Row::Dependency(s, d)))
            .chain(snap.dep_groups.into_iter().map(IrCacheSnapshotV3Row::DepGroup))
            .chain(snap.unresolved_waiters.into_iter().map(|(k, f)| IrCacheSnapshotV3Row::Waiter(k, f)))
        {
            Self::accept_cache_row(&mut rows, event, limits, &mut hydrated_acc, &mut no_gov, None)?;
        }
        let mut decomp_acc = 0usize;
        for f in &mut rows.files {
            f.parsed_payload = maybe_decompress_cache_blob(
                std::mem::take(&mut f.parsed_payload),
                limits.max_blob_bytes,
                limits.max_total_hydrated_bytes,
                &mut decomp_acc,
            )?;
            f.resolved_payload = maybe_decompress_cache_blob(
                std::mem::take(&mut f.resolved_payload),
                limits.max_blob_bytes,
                limits.max_total_hydrated_bytes,
                &mut decomp_acc,
            )?;
        }
        Self::hydrate_verified_cache_rows(Self::finish_cache_rows(rows)?, limits)
    }

    #[cfg(any(test, feature = "compact-test-support"))]
    fn hydrate_verified_cache_rows(
        rows: ValidatedCacheRows, limits: IrCacheLimits,
    ) -> Result<crate::workspace_ir::WorkspaceGraphBuilder, IrCacheError> {
        crate::workspace_ir::WorkspaceGraphBuilder::from_hydrated_snapshot(
            &rows.files,
            &rows.manifests,
            limits.max_blob_bytes,
            limits.max_total_hydrated_bytes,
        )
    }

    fn accept_cache_row(
        rows: &mut ValidatedCacheRows,
        event: IrCacheSnapshotV3Row,
        limits: IrCacheLimits,
        hydrated_acc: &mut usize,
        gov: &mut Option<&mut crate::resource::ResourceGovernor>,
        pre_guard: Option<crate::resource::AdmissionGuard>,
    ) -> Result<(), IrCacheError> {
        match event {
            IrCacheSnapshotV3Row::Metadata(..) => unreachable!("cache metadata is consumed first"),
            IrCacheSnapshotV3Row::Manifest(m) => {
                let actual_b3 = hex::encode(blake3::hash(&m.raw_bytes).as_bytes());
                if actual_b3 != m.content_blake3 {
                    return Err(IrCacheError::Integrity(format!(
                        "manifest '{}' content_blake3 mismatch", m.rel_path,
                    )));
                }
                let bytes = m
                    .raw_bytes
                    .capacity()
                    .saturating_add(m.rel_path.capacity())
                    .saturating_add(btree_insert_bytes::<String, Vec<u8>>(rows.manifests.len()));
                Self::absorb_pre_or_admit(
                    &mut rows.retained_guard,
                    pre_guard,
                    gov,
                    "verified-cache-manifest",
                    bytes,
                )?;
                rows.manifests.insert(m.rel_path, m.raw_bytes);
            }
            IrCacheSnapshotV3Row::File(file) => {
                let mut verified = Self::verify_file_row(file, limits, hydrated_acc)?;
                let row_bytes = verified
                    .parsed_payload
                    .capacity()
                    .saturating_add(verified.resolved_payload.capacity())
                    .saturating_add(verified.rel_path.capacity())
                    .saturating_add(verified.partition.capacity())
                    .saturating_add(verified.content_blake3.capacity())
                    .saturating_add(verified.body_fp.capacity())
                    .saturating_add(verified.file_resolution_fp.capacity())
                    .saturating_add(verified.resolution_fp.capacity())
                    .saturating_add(verified.resolution_completeness.capacity())
                    .saturating_add(verified.parse_status.capacity());
                Self::absorb_pre_or_admit(
                    &mut verified.row_guard,
                    pre_guard,
                    gov,
                    "verified-cache-row",
                    row_bytes,
                )?;
                rows.files.push(verified);
            }
            IrCacheSnapshotV3Row::Dependency(src, dst) => {
                if let Some(file) = Self::cache_file_row(&rows.files, &src) {
                    let bytes = dst.capacity()
                        .saturating_add(btree_insert_bytes::<String, ()>(rows.files[file].expected_file_deps.len()));
                    Self::absorb_pre_or_admit(
                        &mut rows.files[file].row_guard,
                        pre_guard,
                        gov,
                        "verified-cache-dep",
                        bytes,
                    )?;
                    rows.files[file].expected_file_deps.insert(dst);
                } else {
                    rows.orphan_membership = true;
                }
            }
            IrCacheSnapshotV3Row::DepGroup(grp) => {
                if let Some(file) = Self::cache_file_row(&rows.files, &grp.rel_path) {
                    if rows.files[file].expected_dep_group.is_some() {
                        rows.orphan_membership = true;
                    } else {
                        let bytes = std::mem::size_of::<CachedDepGroupRow>()
                            .saturating_add(grp.rel_path.capacity())
                            .saturating_add(grp.group_kind.capacity())
                            .saturating_add(grp.group_key.capacity())
                            .saturating_add(grp.role.capacity());
                        Self::absorb_pre_or_admit(
                            &mut rows.files[file].row_guard,
                            pre_guard,
                            gov,
                            "verified-cache-dep-group",
                            bytes,
                        )?;
                        rows.files[file].expected_dep_group = Some(grp);
                    }
                } else {
                    rows.orphan_membership = true;
                }
            }
            IrCacheSnapshotV3Row::Waiter(key, path) => {
                if let Some(file) = Self::cache_file_row(&rows.files, &path) {
                    let bytes = key.capacity()
                        .saturating_add(btree_insert_bytes::<String, ()>(rows.files[file].expected_waiter_keys.len()));
                    Self::absorb_pre_or_admit(
                        &mut rows.files[file].row_guard,
                        pre_guard,
                        gov,
                        "verified-cache-waiter",
                        bytes,
                    )?;
                    rows.files[file].expected_waiter_keys.insert(key);
                } else {
                    rows.orphan_membership = true;
                }
            }
        }
        Ok(())
    }

    fn cache_file_row(files: &[HydratedPartitionFile], path: &str) -> Option<usize> {
        files.binary_search_by(|file| file.rel_path.as_str().cmp(path)).ok()
    }

    fn verify_file_row(
        f: CachedFileRow,
        limits: IrCacheLimits,
        hydrated_acc: &mut usize,
    ) -> Result<HydratedPartitionFile, IrCacheError> {
        let expected_parsed_b3 = compute_framed_blob_blake3(
            b"PARSED",
            &f.rel_path,
            &f.partition,
            &f.content_blake3,
            &f.body_fp,
            &f.file_resolution_fp,
            &f.resolution_fp,
            &f.parse_status,
            &f.resolution_completeness,
            &f.parsed_payload,
        );
        if expected_parsed_b3 != f.parsed_payload_blake3 {
            return Err(IrCacheError::Integrity(format!(
                "parsed_payload BLAKE3 mismatch for '{}'",
                f.rel_path
            )));
        }
        let expected_resolved_b3 = compute_framed_blob_blake3(
            b"RESOLVED",
            &f.rel_path,
            &f.partition,
            &f.content_blake3,
            &f.body_fp,
            &f.file_resolution_fp,
            &f.resolution_fp,
            &f.parse_status,
            &f.resolution_completeness,
            &f.resolved_payload,
        );
        if expected_resolved_b3 != f.resolved_payload_blake3 {
            return Err(IrCacheError::Integrity(format!(
                "resolved_payload BLAKE3 mismatch for '{}'",
                f.rel_path
            )));
        }
        validate_stored_cache_blob_bounds(
            &f.parsed_payload,
            limits.max_blob_bytes,
            limits.max_total_hydrated_bytes,
            hydrated_acc,
        )?;
        validate_stored_cache_blob_bounds(
            &f.resolved_payload,
            limits.max_blob_bytes,
            limits.max_total_hydrated_bytes,
            hydrated_acc,
        )?;

        Ok(HydratedPartitionFile {
            rel_path: f.rel_path,
            partition: f.partition,
            content_blake3: f.content_blake3,
            body_fp: f.body_fp,
            file_resolution_fp: f.file_resolution_fp,
            resolution_fp: f.resolution_fp,
            resolution_completeness: f.resolution_completeness,
            parse_status: f.parse_status,
            parse_error_count: f.parse_error_count,
            has_wildcard_import: f.has_wildcard_import,
            parsed_payload: f.parsed_payload,
            resolved_payload: f.resolved_payload,
            expected_file_deps: BTreeSet::new(),
            expected_dep_group: None,
            expected_waiter_keys: BTreeSet::new(),
            row_guard: None,
        })
    }

    fn finish_cache_rows(rows: ValidatedCacheRows) -> Result<ValidatedCacheRows, IrCacheError> {
        if rows.orphan_membership {
            return Err(IrCacheError::Integrity(
                "orphan file_deps or unresolved_waiters rows referencing missing cached_files"
                    .to_string(),
            ));
        }
        for file in &rows.files {
            for dst in &file.expected_file_deps {
                if Self::cache_file_row(&rows.files, dst).is_none() {
                    return Err(IrCacheError::Integrity(format!(
                        "file_deps references missing dst '{}'", dst,
                    )));
                }
            }
        }
        Ok(rows)
    }

    #[allow(clippy::too_many_arguments)]
    #[cfg(any(test, feature = "compact-test-support"))]
    pub(crate) fn persist_snapshot(
        layout: &GraphWorktreeLayout,
        guard: &WorktreeCacheBuildGuard<'_>,
        compat_key: &IrCacheCompatKey,
        builder: &crate::workspace_ir::WorkspaceGraphBuilder,
        generation_id: u64,
        dirty_sig_hex: &str,
        community_state: Option<&crate::leiden::CommunityCacheState>,
        limits: IrCacheLimits,
        policy: CachePolicy,
        already_reset: bool,
    ) -> Result<CacheWriteStatus, StorageError> {
        if policy == CachePolicy::Bypass {
            return Ok(CacheWriteStatus::Bypassed);
        }

        let exported = match builder.export_cache_snapshot() {
            Ok(v) => v,
            Err(e) => {
                return Ok(CacheWriteStatus::FailedSkipped {
                    reason: e.to_string(),
                });
            }
        };

        Self::persist_v2_rows(
            layout, guard, compat_key, exported, builder.cached_manifests(), generation_id,
            dirty_sig_hex, community_state, limits, already_reset, None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn persist_v2_rows(
        layout: &GraphWorktreeLayout,
        guard: &WorktreeCacheBuildGuard<'_>,
        compat_key: &IrCacheCompatKey,
        exported: impl IntoIterator<Item = ExportedPartitionFile>,
        manifest_inputs: &BTreeMap<String, Vec<u8>>,
        generation_id: u64,
        dirty_sig_hex: &str,
        community_state: Option<&crate::leiden::CommunityCacheState>,
        limits: IrCacheLimits,
        already_reset: bool,
        gov: Option<&mut crate::resource::ResourceGovernor>,
    ) -> Result<CacheWriteStatus, StorageError> {
        Self::persist_v2_rows_with_stats(
            layout,
            guard,
            compat_key,
            exported,
            manifest_inputs,
            generation_id,
            dirty_sig_hex,
            community_state,
            limits,
            already_reset,
            gov,
        )
        .map(|(status, _)| status)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn persist_v2_rows_with_stats(
        layout: &GraphWorktreeLayout,
        guard: &WorktreeCacheBuildGuard<'_>,
        compat_key: &IrCacheCompatKey,
        exported: impl IntoIterator<Item = ExportedPartitionFile>,
        manifest_inputs: &BTreeMap<String, Vec<u8>>,
        generation_id: u64,
        dirty_sig_hex: &str,
        community_state: Option<&crate::leiden::CommunityCacheState>,
        limits: IrCacheLimits,
        already_reset: bool,
        mut gov: Option<&mut crate::resource::ResourceGovernor>,
    ) -> Result<(CacheWriteStatus, Option<priornoesis_storage::IrCacheDeltaWriteStats>), StorageError> {
        if limits.max_db_bytes < 4096 {
            return Ok((
                CacheWriteStatus::QuotaExceededSkipped {
                    reason: format!(
                        "ir_cache.sqlite minimum SQLite page size 4096 exceeds max_db_bytes {}",
                        limits.max_db_bytes
                    ),
                },
                None,
            ));
        }
        let existed_before = ir_cache_exists_nofollow(layout).unwrap_or(false);

        let mut manifests = Vec::new();
        for (rel_path, raw_bytes) in manifest_inputs {
            let Some(partition) = crate::workspace_ir::partition_name_for_manifest(rel_path) else {
                continue;
            };
            manifests.push(CachedManifestRow {
                rel_path: rel_path.clone(),
                partition: partition.to_string(),
                content_blake3: hex::encode(blake3::hash(raw_bytes).as_bytes()),
                raw_bytes: raw_bytes.clone(),
            });
        }

        let exported = exported.into_iter();
        let mut files = Vec::with_capacity(exported.size_hint().0);
        let mut file_deps = Vec::new();
        let mut dep_groups = Vec::new();
        let mut unresolved_waiters = Vec::new();
        for ef in exported {
            for dst in ef.forward_file_deps {
                file_deps.push((ef.rel_path.clone(), dst));
            }
            if let Some(grp) = ef.dep_group {
                dep_groups.push(grp);
            }
            for wk in ef.unresolved_waiter_keys {
                unresolved_waiters.push((wk, ef.rel_path.clone()));
            }
            let parsed_payload = match maybe_compress_cache_blob(
                ef.parsed_payload,
                IR_CACHE_LZ4_FILE_MIN_BYTES,
                gov.as_deref_mut(),
            ) {
                Ok(v) => v,
                Err(IrCacheError::CapExceeded(reason)) => {
                    return Ok((CacheWriteStatus::QuotaExceededSkipped { reason }, None));
                }
                Err(e) => {
                    return Ok((
                        CacheWriteStatus::FailedSkipped {
                            reason: e.to_string(),
                        },
                        None,
                    ));
                }
            };
            let resolved_payload = match maybe_compress_cache_blob(
                ef.resolved_payload,
                IR_CACHE_LZ4_FILE_MIN_BYTES,
                gov.as_deref_mut(),
            ) {
                Ok(v) => v,
                Err(IrCacheError::CapExceeded(reason)) => {
                    return Ok((CacheWriteStatus::QuotaExceededSkipped { reason }, None));
                }
                Err(e) => {
                    return Ok((
                        CacheWriteStatus::FailedSkipped {
                            reason: e.to_string(),
                        },
                        None,
                    ));
                }
            };
            let parsed_payload_blake3 = compute_framed_blob_blake3(
                b"PARSED",
                &ef.rel_path,
                ef.partition,
                &ef.content_blake3,
                &ef.body_fp,
                &ef.file_resolution_fp,
                &ef.resolution_fp,
                &ef.parse_status,
                ef.resolution_completeness,
                &parsed_payload,
            );
            let resolved_payload_blake3 = compute_framed_blob_blake3(
                b"RESOLVED",
                &ef.rel_path,
                ef.partition,
                &ef.content_blake3,
                &ef.body_fp,
                &ef.file_resolution_fp,
                &ef.resolution_fp,
                &ef.parse_status,
                ef.resolution_completeness,
                &resolved_payload,
            );
            files.push(CachedFileRow {
                rel_path: ef.rel_path,
                partition: ef.partition.to_string(),
                content_blake3: ef.content_blake3,
                body_fp: ef.body_fp,
                file_resolution_fp: ef.file_resolution_fp,
                resolution_fp: ef.resolution_fp,
                resolution_completeness: ef.resolution_completeness.to_string(),
                parse_status: ef.parse_status,
                parse_error_count: ef.parse_error_count,
                has_wildcard_import: ef.has_wildcard_import,
                parsed_payload_blake3,
                parsed_payload,
                resolved_payload_blake3,
                resolved_payload,
                updated_at_unix: 0,
            });
        }

        let (community_state_blake3, community_state_blob) = if let Some(cs) = community_state {
            let mut comm_prefix = [0u8; COMM_STATE_BLOB_HEADER_LEN];
            comm_prefix[..8].copy_from_slice(COMM_STATE_BLOB_MAGIC);
            comm_prefix[8..12].copy_from_slice(&COMM_STATE_FORMAT_VER_V2.to_le_bytes());
            let comm_wire_lb = COMM_STATE_BLOB_HEADER_LEN
                .saturating_add(
                    cs.baseline_node_keys
                        .iter()
                        .map(|k| k.len().saturating_add(8))
                        .sum::<usize>(),
                )
                .saturating_add(cs.baseline_semantic_edges.len().saturating_mul(16))
                .saturating_add(cs.baseline_node_communities.len().saturating_mul(4));
            let encoded = if let Some(g) = gov.as_deref_mut() {
                encode_rkyv_admitted_with_prefix_guarded(
                    cs,
                    &comm_prefix,
                    limits.max_blob_bytes,
                    comm_wire_lb,
                    (comm_wire_lb / 4).clamp(64 * 1024, limits.max_blob_bytes.max(64 * 1024)),
                    g,
                )
                .and_then(|(bytes, _comm_guard)| {
                    maybe_compress_cache_blob(bytes, IR_CACHE_LZ4_COMMUNITY_MIN_BYTES, Some(g))
                })
            } else {
                encode_rkyv_with_prefix(cs, &comm_prefix, limits.max_blob_bytes).and_then(|bytes| {
                    maybe_compress_cache_blob(bytes, IR_CACHE_LZ4_COMMUNITY_MIN_BYTES, None)
                })
            };
            match encoded {
                Ok(bytes) => {
                    let b3 = compute_community_state_blake3(&compat_key.worktree_id, &bytes);
                    (b3, Some(bytes))
                }
                _ => (String::new(), None),
            }
        } else {
            (String::new(), None)
        };

        let snap = IrCacheSnapshotV3 {
            meta: IrCacheMetaV2 {
                legacy: IrCacheMetaRow {
                    worktree_id: compat_key.worktree_id.clone(),
                    builder_semantics_ver: compat_key.builder_semantics_ver,
                    ir_codec_version: compat_key.ir_codec_version,
                    normalizer_ver: compat_key.normalizer_ver,
                    py_grammar_epoch: compat_key.py_grammar_epoch,
                    ts_grammar_epoch: compat_key.ts_grammar_epoch,
                    js_grammar_epoch: compat_key.js_grammar_epoch,
                    rs_grammar_epoch: compat_key.rs_grammar_epoch,
                    enabled_langs_mask: compat_key.enabled_langs_mask,
                    resolution_profile_id: compat_key.resolution_profile_id,
                    last_generation_id: generation_id,
                    last_dirty_sig_hex: dirty_sig_hex.to_string(),
                    community_state_blake3,
                    community_state_blob,
                    updated_at_unix: 0,
                },
                grammar_epochs: compat_key.grammar_epochs.clone(),
                grammar_epochs_json: compat_key.grammar_epochs_json.clone(),
                grammar_epochs_blake3: compat_key.grammar_epochs_blake3.clone(),
            },
            manifests,
            files,
            file_deps,
            dep_groups,
            unresolved_waiters,
        };

        let mut db = match IrCacheDb::open_or_create(layout, limits, guard) {
            Ok(db) => db,
            Err(e) if e.is_unsafe_path() || matches!(e, IrCacheDbError::UnsupportedPlatform(_)) => {
                return Err(e.into_storage_error());
            }
            Err(e) if e.is_busy() => return Ok((CacheWriteStatus::BusySkipped, None)),
            Err(IrCacheDbError::CapExceeded(reason)) => {
                return Ok((CacheWriteStatus::QuotaExceededSkipped { reason }, None));
            }
            Err(e) if e.is_corrupt_or_incompatible() && !already_reset => {
                match IrCacheDb::try_safe_reset_under_lock(layout, guard, None, limits) {
                    Ok(IrCacheResetOutcome::Reset) => match IrCacheDb::open_or_create(layout, limits, guard) {
                        Ok(db2) => db2,
                        Err(e2) if e2.is_busy() => return Ok((CacheWriteStatus::BusySkipped, None)),
                        Err(IrCacheDbError::CapExceeded(reason)) => {
                            return Ok((CacheWriteStatus::QuotaExceededSkipped { reason }, None));
                        }
                        Err(e2) => {
                            return Ok((
                                CacheWriteStatus::FailedSkipped {
                                    reason: e2.to_string(),
                                },
                                None,
                            ));
                        }
                    },
                    Ok(IrCacheResetOutcome::Bypassed { reason }) => {
                        return Ok((CacheWriteStatus::FailedSkipped { reason }, None));
                    }
                    Err(e2) if e2.is_unsafe_path() => return Err(e2.into_storage_error()),
                    Err(e2) => {
                        return Ok((
                            CacheWriteStatus::FailedSkipped {
                                reason: e2.to_string(),
                            },
                            None,
                        ));
                    }
                }
            }
            Err(e) => {
                return Ok((
                    CacheWriteStatus::FailedSkipped {
                        reason: e.to_string(),
                    },
                    None,
                ));
            }
        };

        match db.write_snapshot_v3_with_stats(&snap, guard) {
            Ok(stats) => Ok((CacheWriteStatus::Written, Some(stats))),
            Err(e) if e.is_unsafe_path() => Err(e.into_storage_error()),
            Err(e) if e.is_busy() => Ok((CacheWriteStatus::BusySkipped, None)),
            Err(IrCacheDbError::CapExceeded(reason)) => {
                drop(db);
                if !existed_before {
                    let cleanup_limits = IrCacheLimits {
                        max_db_bytes: u64::MAX,
                        max_wal_bytes: u64::MAX,
                        max_shm_bytes: u64::MAX,
                        ..limits
                    };
                    let _ = IrCacheDb::try_safe_reset_under_lock(layout, guard, None, cleanup_limits);
                }
                Ok((CacheWriteStatus::QuotaExceededSkipped { reason }, None))
            }
            Err(e) => Ok((
                CacheWriteStatus::FailedSkipped {
                    reason: e.to_string(),
                },
                None,
            )),
        }
    }

    /// Documented test-harness wrapper (`#[doc(hidden)]`) for Phase 2C.1 Level 1
    /// Mode 3/Mode 4 SQLite persistence verification. Calls `layout.ensure_dirs_anchored()`,
    /// acquires `WorktreeCacheBuildLock::open(layout)`, and delegates directly to
    /// production `IrCache::persist_snapshot(...)` without bypassing any production path.
    #[doc(hidden)]
    #[cfg(any(test, feature = "compact-test-support"))]
    pub fn persist_workspace_snapshot_for_test(
        layout: &GraphWorktreeLayout,
        compat_key: &IrCacheCompatKey,
        builder: &crate::workspace_ir::WorkspaceGraphBuilder,
        generation_id: u64,
        dirty_sig_hex: &str,
        limits: IrCacheLimits,
    ) -> Result<CacheWriteStatus, StorageError> {
        let _anchored = layout.ensure_dirs_anchored()?;
        let mut lock = priornoesis_storage::WorktreeCacheBuildLock::open(layout)?;
        let guard = lock.acquire()?;
        Self::persist_snapshot(
            layout,
            &guard,
            compat_key,
            builder,
            generation_id,
            dirty_sig_hex,
            None,
            limits,
            CachePolicy::Enabled,
            false,
        )
    }

    /// Documented test-harness wrapper (`#[doc(hidden)]`) for Phase 2C.1 Level 1
    /// Mode 3/Mode 4 SQLite rehydration verification. Acquires `WorktreeCacheBuildLock::open(layout)`
    /// and delegates directly to production `IrCache::load_and_hydrate(...)` with `CachePolicy::Enabled`.
    #[doc(hidden)]
    #[cfg(any(test, feature = "compact-test-support"))]
    pub fn load_and_hydrate_workspace_for_test(
        layout: &GraphWorktreeLayout,
        compat_key: &IrCacheCompatKey,
        limits: IrCacheLimits,
    ) -> Result<
        (
            Option<crate::workspace_ir::WorkspaceGraphBuilder>,
            CacheLoadOutcome,
            u64,
        ),
        StorageError,
    > {
        let mut lock = priornoesis_storage::WorktreeCacheBuildLock::open(layout)?;
        let guard = lock.acquire()?;
        let (builder_opt, _comm_opt, outcome, reset_cnt) =
            Self::load_and_hydrate(layout, &guard, compat_key, limits, CachePolicy::Enabled)?;
        Ok((builder_opt, outcome, reset_cnt))
    }
}

#[cfg(all(
    test,
    feature = "lang-python",
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust"
))]
mod w2_bench_tests {
    use super::*;
    use crate::csr::compile_graph_ir_to_csr_with_communities;
    use crate::leiden::detect_communities;
    use crate::publish::{GraphPublisher, PublishOptions};
    use crate::scanner::{enabled_tier1a_langs_mask, RESOLUTION_PROFILE_ID_V1};
    use crate::workspace_ir::WorkspaceGraphBuilder;
    use crate::LeidenConfig;
    use priornoesis_storage::WorktreeCacheBuildLock;
    use std::fs;
    use std::path::Path;
    use std::time::Instant;
    use tempfile::TempDir;

    fn round3(v: f64) -> f64 {
        (v * 1000.0).round() / 1000.0
    }

    fn summarize_ns(samples_ns: &[u64]) -> serde_json::Value {
        let mut s = samples_ns.to_vec();
        s.sort_unstable();
        let n = s.len();
        let min_ns = s[0];
        let max_ns = s[n - 1];
        let median_ns = if n.is_multiple_of(2) {
            (s[n / 2 - 1] + s[n / 2]) as f64 / 2.0
        } else {
            s[n / 2] as f64
        };
        let p95_idx = ((0.95 * (n as f64)).ceil() as usize)
            .saturating_sub(1)
            .min(n - 1);
        let p95_ns = s[p95_idx];
        serde_json::json!({
            "runs": n,
            "min_ns": min_ns,
            "median_ns": median_ns,
            "p95_ns": p95_ns,
            "max_ns": max_ns,
            "raw_samples_ns": s,
            "min_ms": round3(min_ns as f64 / 1_000_000.0),
            "median_ms": round3(median_ns / 1_000_000.0),
            "p95_ms": round3(p95_ns as f64 / 1_000_000.0),
            "max_ms": round3(max_ns as f64 / 1_000_000.0),
            "raw_samples_ms": s.iter().map(|v| round3(*v as f64 / 1_000_000.0)).collect::<Vec<_>>()
        })
    }

    fn build_syn150(dir: &Path) {
        let per_lang = 50usize;
        fs::create_dir_all(dir.join("py")).unwrap();
        fs::create_dir_all(dir.join("ts")).unwrap();
        fs::create_dir_all(dir.join("rs/src")).unwrap();

        fs::write(
            dir.join("py/core.py"),
            "def py_base(x):\n    return x + 1\n\nclass PyBase:\n    def work(self):\n        return py_base(1)\n",
        )
        .unwrap();
        for i in 1..per_lang {
            fs::write(
                dir.join(format!("py/mod_{i:03}.py")),
                format!(
                    "from py.core import PyBase, py_base\n\nclass PyMod{i}(PyBase):\n    def run(self):\n        return py_base({i})\n"
                ),
            )
            .unwrap();
        }
        fs::write(
            dir.join("tsconfig.json"),
            r#"{ "compilerOptions": { "moduleResolution": "bundler" } }"#,
        )
        .unwrap();
        fs::write(
            dir.join("ts/base.ts"),
            "export class TsBase {\n  ping(): number { return 1; }\n}\nexport function tsHelper(x: number): number { return x + 1; }\n",
        )
        .unwrap();
        for i in 1..per_lang {
            fs::write(
                dir.join(format!("ts/mod_{i:03}.ts")),
                format!(
                    "import {{ TsBase, tsHelper }} from './base';\nexport function run_{i}(): number {{ const b = new TsBase(); return b.ping() + tsHelper({i}); }}\n"
                ),
            )
            .unwrap();
        }
        fs::write(
            dir.join("rs/Cargo.toml"),
            "[package]\nname = \"poly_rs\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        let mut lib_rs = String::from("pub fn rs_core() -> i32 { 1 }\n");
        for i in 1..per_lang {
            lib_rs.push_str(&format!("mod mod_{i:03};\n"));
            fs::write(
                dir.join(format!("rs/src/mod_{i:03}.rs")),
                format!("use crate::rs_core;\npub fn rs_fn_{i}() -> i32 {{ rs_core() + {i} }}\n"),
            )
            .unwrap();
        }
        fs::write(dir.join("rs/src/lib.rs"), lib_rs).unwrap();
    }

    #[test]
    #[ignore]
    fn w2_isolated_hydrate_compute_bench() {
        let _ = (compile_graph_ir_to_csr_with_communities, detect_communities, LeidenConfig::default());
        let runs: usize = std::env::var("JEV_W2_BENCH_RUNS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(20);
        let warmup: usize = std::env::var("JEV_W2_BENCH_WARMUP")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(3);

        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("syn150");
        let graphs = tmp.path().join("graphs");
        build_syn150(&ws);

        let pub_res =
            GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        assert!(matches!(
            pub_res.outcome,
            crate::PublishOutcome::Published { .. }
        ));
        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
        let compat = IrCacheCompatKey::current_for_worktree(
            layout.worktree_id.clone(),
            enabled_tier1a_langs_mask(),
            RESOLUTION_PROFILE_ID_V1,
        );
        let mut lock_handle = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock_handle.acquire().unwrap();
        let limits = IrCacheLimits::default();

        let mut cold_samples = Vec::with_capacity(runs);
        for i in 0..(warmup + runs) {
            let t0 = Instant::now();
            let b = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
            let ns = t0.elapsed().as_nanos() as u64;
            assert_eq!(b.graph().files.len(), 150);
            if i >= warmup {
                cold_samples.push(ns);
            }
        }

        let mut hydrate_only_samples = Vec::with_capacity(runs);
        for i in 0..(warmup + runs) {
            let t0 = Instant::now();
            let (b_opt, _c_opt, outcome, _) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                limits,
                CachePolicy::Enabled,
            )
            .unwrap();
            let ns = t0.elapsed().as_nanos() as u64;
            assert_eq!(outcome, CacheLoadOutcome::Hit);
            assert!(b_opt.is_some());
            if i >= warmup {
                hydrate_only_samples.push(ns);
            }
        }

        let ts_orig = fs::read_to_string(ws.join("ts/mod_001.ts")).unwrap();
        let rs_orig = fs::read_to_string(ws.join("rs/src/mod_001.rs")).unwrap();

        let mut w2_ts_samples = Vec::with_capacity(runs);
        for i in 0..(warmup + runs) {
            let mut upd = BTreeMap::new();
            upd.insert(
                "ts/mod_001.ts".to_string(),
                ts_orig
                    .replace("tsHelper(1)", &format!("tsHelper({})", i + 20))
                    .into_bytes(),
            );
            let t0 = Instant::now();
            let (b_opt, _c_opt, outcome, _) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                limits,
                CachePolicy::Enabled,
            )
            .unwrap();
            let mut b = b_opt.expect("hydrated builder");
            let rep = b
                .apply_changes(&upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
                .unwrap();
            let ns = t0.elapsed().as_nanos() as u64;
            assert_eq!(outcome, CacheLoadOutcome::Hit);
            assert_eq!(rep.parsed_file_count, 1);
            assert_eq!(rep.resolved_file_count, 1);
            if i >= warmup {
                w2_ts_samples.push(ns);
            }
        }

        let mut w2_rs_samples = Vec::with_capacity(runs);
        for i in 0..(warmup + runs) {
            let mut upd = BTreeMap::new();
            upd.insert(
                "rs/src/mod_001.rs".to_string(),
                rs_orig
                    .replace("rs_core() + 1", &format!("rs_core() + {}", i + 20))
                    .into_bytes(),
            );
            let t0 = Instant::now();
            let (b_opt, _c_opt, outcome, _) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                limits,
                CachePolicy::Enabled,
            )
            .unwrap();
            let mut b = b_opt.expect("hydrated builder");
            let rep = b
                .apply_changes(&upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
                .unwrap();
            let ns = t0.elapsed().as_nanos() as u64;
            assert_eq!(outcome, CacheLoadOutcome::Hit);
            assert_eq!(rep.parsed_file_count, 1);
            assert_eq!(rep.resolved_file_count, 1);
            if i >= warmup {
                w2_rs_samples.push(ns);
            }
        }

        let cold_sum = summarize_ns(&cold_samples);
        let hydrate_sum = summarize_ns(&hydrate_only_samples);
        let w2_ts_sum = summarize_ns(&w2_ts_samples);
        let w2_rs_sum = summarize_ns(&w2_rs_samples);

        let cold_med = cold_sum["median_ns"].as_f64().unwrap();
        let w2_ts_med = w2_ts_sum["median_ns"].as_f64().unwrap();
        let w2_rs_med = w2_rs_sum["median_ns"].as_f64().unwrap();
        let ts_ratio_exact = w2_ts_med / cold_med;
        let rs_ratio_exact = w2_rs_med / cold_med;
        let worst_ratio_exact = ts_ratio_exact.max(rs_ratio_exact);
        let ts_ratio = round3(ts_ratio_exact);
        let rs_ratio = round3(rs_ratio_exact);
        let worst_ratio = round3(worst_ratio_exact);

        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let git_out = |arg: &str| -> String {
            let out = std::process::Command::new("git")
                .arg("-C")
                .arg(root)
                .args(["rev-parse", arg])
                .output()
                .expect("git rev-parse");
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        let payload = serde_json::json!({
            "schema_version": 1,
            "corpus": "synthetic_150_polyglot",
            "code_sha": git_out("HEAD"),
            "code_tree_sha": git_out("HEAD^{tree}"),
            "warmup_runs": warmup,
            "measured_runs": runs,
            "cold_parse_and_ir_build": cold_sum,
            "w2_hydrate_only": hydrate_sum,
            "w2_hydrate_plus_1file_ts_apply": w2_ts_sum,
            "w2_hydrate_plus_1file_rs_apply": w2_rs_sum,
            "ts_compute_ratio": ts_ratio,
            "rs_compute_ratio": rs_ratio,
            "worst_compute_ratio": worst_ratio,
            "threshold_ratio": 0.50,
            "passed": worst_ratio_exact <= 0.50,
        });

        if let Ok(out_path) = std::env::var("JEV_W2_BENCH_OUT") {
            let p = Path::new(&out_path);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(
                p,
                format!("{}\n", serde_json::to_string_pretty(&payload).unwrap()),
            )
            .unwrap();
        }
        println!("{}", serde_json::to_string(&payload).unwrap());
    }
}

#[cfg(test)]
mod grammar_digest_tests {
    use super::*;

    #[test]
    fn grammar_epochs_digest_matches_legacy_framing_and_fixed_vector() {
        let wt_id = "wt_vec_01";
        let canonical_json = r#"{"javascript":1,"python":1,"rust":1,"typescript":1}"#;

        let mut h = blake3::Hasher::new();
        frame_part(&mut h, b"KIND", b"GRAMMAR_EPOCHS_V2");
        frame_part(&mut h, b"WT", wt_id.as_bytes());
        frame_part(&mut h, b"DATA", canonical_json.as_bytes());
        let legacy_framed = hex::encode(h.finalize().as_bytes());

        let shared = compute_grammar_epochs_blake3(wt_id, canonical_json);
        assert_eq!(shared, legacy_framed);
        assert_eq!(
            shared,
            "9efb7195c62c22616bee96b40f0d50564570b7ab4957acf66ce4397023ff2e74"
        );
    }
}

#[cfg(all(
    test,
    unix,
    feature = "lang-python",
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust"
))]
mod schema_v2_hydration_tests {
    use super::*;
    use crate::publish::{GraphPublisher, PublishOptions};
    use crate::workspace_ir::WorkspaceGraphBuilder;
    use priornoesis_storage::WorktreeCacheBuildLock;
    use std::fs;
    use tempfile::TempDir;

    fn seed_small_polyglot(ws: &std::path::Path) {
        fs::create_dir_all(ws.join("py")).unwrap();
        fs::create_dir_all(ws.join("ts")).unwrap();
        fs::create_dir_all(ws.join("rs/src")).unwrap();
        fs::write(ws.join("py/core.py"), "def py_base(x):\n    return x + 1\n").unwrap();
        fs::write(
            ws.join("py/app.py"),
            "from py.core import py_base\n\ndef run():\n    return py_base(1)\n",
        )
        .unwrap();
        fs::write(
            ws.join("tsconfig.json"),
            br#"{"compilerOptions":{"moduleResolution":"bundler"}}"#,
        )
        .unwrap();
        fs::write(
            ws.join("ts/app.ts"),
            "export function ts_run(x: number): number { return x + 1; }\n",
        )
        .unwrap();
        fs::write(
            ws.join("rs/Cargo.toml"),
            "[package]\nname = \"v2_hyd\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(ws.join("rs/src/lib.rs"), "pub fn rs_run() -> i32 { 1 }\n").unwrap();
    }

    #[test]
    fn valid_storage_metadata_with_outdated_runtime_epoch_fails_graph_compat_not_corruption() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        seed_small_polyglot(&ws);

        GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();

        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        {
            let mut db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
                .unwrap()
                .unwrap();
            let mut snap = db.load_snapshot_v3().unwrap().unwrap();
            snap.meta.legacy.py_grammar_epoch = 99;
            snap.meta.grammar_epochs.insert("python".to_string(), 99);
            snap.meta.grammar_epochs_json =
                encode_canonical_grammar_epochs(&snap.meta.grammar_epochs).unwrap();
            snap.meta.grammar_epochs_blake3 = compute_grammar_epochs_blake3(
                &layout.worktree_id,
                &snap.meta.grammar_epochs_json,
            );
            db.write_snapshot_v3_with_stats(&snap, &guard).unwrap();

            // Must pass storage integrity validation cleanly.
            let reloaded = db.load_snapshot_v3().unwrap().unwrap();
            let compat = IrCacheCompatKey::current_default_for_layout(&layout);
            assert!(!compat.matches_meta_v2(&reloaded.meta));
        }

        let compat = IrCacheCompatKey::current_default_for_layout(&layout);
        let (builder_opt, _comm_opt, outcome, reset_count) = IrCache::load_and_hydrate(
            &layout,
            &guard,
            &compat,
            IrCacheLimits::default(),
            CachePolicy::Enabled,
        )
        .unwrap();
        assert!(builder_opt.is_none());
        assert_eq!(outcome, CacheLoadOutcome::IncompatibleReset);
        assert_eq!(reset_count, 1);
    }

    #[test]
    fn hydrated_schema_v2_builder_incremental_graph_ir_equals_cold_build() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        seed_small_polyglot(&ws);

        GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
        let compat = IrCacheCompatKey::current_default_for_layout(&layout);

        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        let (builder_opt, _comm_opt, outcome, reset_count) = IrCache::load_and_hydrate(
            &layout,
            &guard,
            &compat,
            IrCacheLimits::default(),
            CachePolicy::Enabled,
        )
        .unwrap();
        assert_eq!(outcome, CacheLoadOutcome::Hit);
        assert_eq!(reset_count, 0);
        let mut hydrated = builder_opt.expect("hydrated WorkspaceGraphBuilder");

        let new_core = b"def py_base(x):\n    return x + 42\n".to_vec();
        fs::write(ws.join("py/core.py"), &new_core).unwrap();
        let mut upd = BTreeMap::new();
        upd.insert("py/core.py".to_string(), new_core);
        hydrated
            .apply_changes(&upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();

        let cold = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert_eq!(hydrated.graph(), cold.graph());
        assert!(hydrated.graph().validate_invariants().is_ok());
    }
}

#[cfg(all(test, feature = "lang-go"))]
mod go_hydrated_observation_tests {
    use super::*;
    use crate::leiden::{
        decide_or_recompute_communities, detect_communities, CommunityAssignment,
        CommunityCacheState, CommunityPolicy, LeidenConfig,
    };
    use crate::publish::{GraphPublisher, PublishHooks, PublishOptions, PublishOutcome};
    use crate::scanner::{
        enabled_tier1a_langs_mask, scan_workspace_worktree_with_options, ScanHooks, ScanOptions,
        LANG_MASK_GO, RESOLUTION_PROFILE_ID_V1,
    };
    use crate::workspace_ir::WorkspaceGraphBuilder;
    use priornoesis_storage::WorktreeCacheBuildLock;
    use serde::Deserialize;
    use serde_json::{json, Value};
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::{Path, PathBuf};
    use tempfile::TempDir;

    fn comm_state_to_json(st: &CommunityCacheState) -> Value {
        json!({
            "baseline_node_keys": st.baseline_node_keys,
            "baseline_semantic_edges": st.baseline_semantic_edges,
            "baseline_node_communities": st.baseline_node_communities,
            "baseline_struct_edges_blake3": hex::encode(st.baseline_struct_edges_blake3),
        })
    }

    fn comm_assignment_to_json(a: &CommunityAssignment) -> Value {
        json!({
            "community_count": a.community_count,
            "community_names": a.community_names,
            "node_communities": a.node_communities,
            "file_communities": a.file_communities,
        })
    }

    fn ensure_private_wt_dir(dir: &Path) {
        fs::create_dir_all(dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    fn compute_source_inv_digest(
        sources: &BTreeMap<String, Vec<u8>>,
        manifests: &BTreeMap<String, Vec<u8>>,
    ) -> String {
        let mut h = blake3::Hasher::new();
        h.update(b"jev-source-inventory-v1\0");
        for (rel, bytes) in sources {
            let norm = rel.trim().replace('\\', "/");
            let norm = norm.strip_prefix("./").unwrap_or(&norm);
            h.update(b"S\0");
            h.update(norm.as_bytes());
            h.update(b"\0");
            h.update(blake3::hash(bytes).as_bytes());
        }
        for (rel, bytes) in manifests {
            let norm = rel.trim().replace('\\', "/");
            let norm = norm.strip_prefix("./").unwrap_or(&norm);
            h.update(b"M\0");
            h.update(norm.as_bytes());
            h.update(b"\0");
            h.update(blake3::hash(bytes).as_bytes());
        }
        hex::encode(h.finalize().as_bytes())
    }

    fn wal_aware_file_stat(path: &Path) -> Value {
        match fs::metadata(path) {
            Ok(m) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    json!({
                        "path": path.file_name().and_then(|n| n.to_str()).unwrap_or(""),
                        "exists": true,
                        "dev": m.dev(),
                        "ino": m.ino(),
                        "size_bytes": m.len(),
                    })
                }
                #[cfg(not(unix))]
                {
                    json!({
                        "path": path.file_name().and_then(|n| n.to_str()).unwrap_or(""),
                        "exists": true,
                        "size_bytes": m.len(),
                    })
                }
            }
            Err(_) => json!({
                "path": path.file_name().and_then(|n| n.to_str()).unwrap_or(""),
                "exists": false,
            }),
        }
    }

    fn inspect_logical_cache_snapshot(
        layout: &GraphWorktreeLayout,
        guard: &WorktreeCacheBuildGuard<'_>,
    ) -> Option<(String, Value)> {
        let wal_path = layout.ir_cache_file.with_file_name("ir_cache.sqlite-wal");
        let shm_path = layout.ir_cache_file.with_file_name("ir_cache.sqlite-shm");
        let physical = json!([
            wal_aware_file_stat(&layout.ir_cache_file),
            wal_aware_file_stat(&wal_path),
            wal_aware_file_stat(&shm_path),
        ]);
        let db = IrCacheDb::open_existing(layout, IrCacheLimits::default(), guard)
            .ok()
            .flatten()?;
        let snap = db.load_snapshot_v3().ok().flatten()?;
        drop(db);

        let mut h = blake3::Hasher::new();
        h.update(b"jev-logical-cache-snap-v1\0");
        h.update(snap.meta.legacy.worktree_id.as_bytes());
        h.update(&snap.meta.legacy.builder_semantics_ver.to_le_bytes());
        h.update(&snap.meta.legacy.ir_codec_version.to_le_bytes());
        h.update(&snap.meta.legacy.normalizer_ver.to_le_bytes());
        h.update(snap.meta.grammar_epochs_blake3.as_bytes());
        h.update(&snap.meta.legacy.enabled_langs_mask.to_le_bytes());
        h.update(&snap.meta.legacy.last_generation_id.to_le_bytes());
        h.update(snap.meta.legacy.last_dirty_sig_hex.as_bytes());
        h.update(snap.meta.legacy.community_state_blake3.as_bytes());

        let mut manifests = snap.manifests;
        manifests.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        for m in &manifests {
            h.update(b"M\0");
            h.update(m.rel_path.as_bytes());
            h.update(m.content_blake3.as_bytes());
        }
        let mut files = snap.files;
        files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        for f in &files {
            h.update(b"F\0");
            h.update(f.rel_path.as_bytes());
            h.update(f.partition.as_bytes());
            h.update(f.content_blake3.as_bytes());
            h.update(f.body_fp.as_bytes());
            h.update(f.file_resolution_fp.as_bytes());
            h.update(f.resolution_fp.as_bytes());
            h.update(f.parsed_payload_blake3.as_bytes());
            h.update(f.resolved_payload_blake3.as_bytes());
        }
        let mut deps = snap.file_deps;
        deps.sort();
        for (s, d) in &deps {
            h.update(b"D\0");
            h.update(s.as_bytes());
            h.update(b"->");
            h.update(d.as_bytes());
        }
        let mut waiters = snap.unresolved_waiters;
        waiters.sort();
        for (wk, wf) in &waiters {
            h.update(b"W\0");
            h.update(wk.as_bytes());
            h.update(b"->");
            h.update(wf.as_bytes());
        }

        Some((hex::encode(h.finalize().as_bytes()), physical))
    }

    fn extract_builder_file_deps(builder: &WorkspaceGraphBuilder) -> Value {
        let entries = builder.export_cache_snapshot().expect("export_cache_snapshot");
        let mut forward_deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut waiters: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for ef in entries {
            forward_deps.insert(
                ef.rel_path.clone(),
                ef.forward_file_deps.iter().cloned().collect(),
            );
            waiters.insert(
                ef.rel_path,
                ef.unresolved_waiter_keys.iter().cloned().collect(),
            );
        }
        json!({
            "forward_file_deps": forward_deps,
            "unresolved_waiter_keys": waiters,
        })
    }

    #[derive(Debug, Deserialize, Default)]
    struct HydratedObsMutationSpec {
        #[serde(default)]
        updated_files: BTreeMap<String, String>,
        #[serde(default)]
        removed_files: BTreeSet<String>,
        #[serde(default)]
        updated_manifests: BTreeMap<String, String>,
        #[serde(default)]
        removed_manifests: BTreeSet<String>,
    }

    /// Generic, oracle-independent crate-internal hydrated observation entrypoint.
    #[test]
    #[ignore]
    fn ckpt2b1a_hydrated_go_observation_cli() {
        let ws_dir = priornoesis_core::envcompat::var_os("JEV_HYDRATED_OBS_WORKSPACE_DIR")
            .map(PathBuf::from)
            .expect("JEV_HYDRATED_OBS_WORKSPACE_DIR must be set");
        let graphs_dir = priornoesis_core::envcompat::var_os("JEV_HYDRATED_OBS_GRAPHS_DIR")
            .map(PathBuf::from)
            .expect("JEV_HYDRATED_OBS_GRAPHS_DIR must be set");
        let out_dir = priornoesis_core::envcompat::var_os("JEV_HYDRATED_OBS_OUT_DIR")
            .map(PathBuf::from)
            .expect("JEV_HYDRATED_OBS_OUT_DIR must be set");
        fs::create_dir_all(&out_dir).expect("create out_dir");

        let action = priornoesis_core::envcompat::var("JEV_HYDRATED_OBS_ACTION")
            .unwrap_or_else(|_| "hydrate_and_update".to_string());
        let lang_mask: u32 = match priornoesis_core::envcompat::var("JEV_HYDRATED_OBS_LANG_MASK")
            .unwrap_or_else(|_| "go".to_string())
            .as_str()
        {
            "go" => LANG_MASK_GO,
            "tier1a+go" => enabled_tier1a_langs_mask() | LANG_MASK_GO,
            other => other.parse().expect("valid u32 lang mask"),
        };
        let comm_policy = match priornoesis_core::envcompat::var("JEV_HYDRATED_OBS_COMMUNITY_POLICY")
            .unwrap_or_else(|_| "incremental_hysteresis".to_string())
            .as_str()
        {
            "incremental_hysteresis" => CommunityPolicy::default(),
            "force_recompute" => CommunityPolicy::ForceRecompute,
            other => panic!("unsupported JEV_HYDRATED_OBS_COMMUNITY_POLICY: {other}"),
        };
        let persist = priornoesis_core::envcompat::var("JEV_HYDRATED_OBS_PERSIST").unwrap_or_else(|_| "0".to_string()) == "1";

        let scan_opts = ScanOptions {
            enabled_langs_mask: lang_mask,
            ..ScanOptions::default()
        };

        if action == "seed_persist" {
            let seed_via = priornoesis_core::envcompat::var("JEV_HYDRATED_OBS_SEED_VIA")
                .unwrap_or_else(|_| "direct_ir_cache_persist".to_string());
            if seed_via == "graph_publisher" {
                let pub_res = GraphPublisher::publish_worktree_with_full_options(
                    &ws_dir,
                    &graphs_dir,
                    &PublishOptions::default(),
                    &mut PublishHooks::default(),
                    scan_opts,
                    CachePolicy::Enabled,
                    IrCacheLimits::default(),
                    comm_policy,
                )
                .expect("seed_persist publish");
                let layout = GraphPublisher::layout_for_worktree(&ws_dir, &graphs_dir).unwrap();
                let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
                let guard = lock.acquire().unwrap();
                let snap_info = inspect_logical_cache_snapshot(&layout, &guard);
                let (logical_b3, physical_stats) = match snap_info {
                    Some((b3, phys)) => (json!(b3), phys),
                    None => (Value::Null, json!([])),
                };
                let manifest_json = json!({
                    "schema_version": 2,
                    "path_kind": "public_graph_publisher_seed",
                    "action": action,
                    "seed_mechanism": seed_via,
                    "enabled_langs_mask": lang_mask,
                    "community_policy": format!("{comm_policy:?}"),
                    "producer_logical_snapshot_blake3": logical_b3,
                    "physical_cache_artifacts_wal_aware": physical_stats,
                    "load_outcome": format!("{:?}", pub_res.cache_stats.load_outcome),
                    "write_status": format!("{:?}", pub_res.cache_stats.write_status),
                    "reset_count": pub_res.cache_stats.reset_count,
                    "publish_generation_id": match &pub_res.outcome {
                        PublishOutcome::Published { generation_id, .. }
                        | PublishOutcome::ReusedExisting { generation_id, .. } => *generation_id,
                    },
                    "cache_hits": pub_res.cache_stats.cache_hits,
                    "cache_misses": pub_res.cache_stats.cache_misses,
                    "files_reparsed": pub_res.cache_stats.files_reparsed,
                    "files_reresolved": pub_res.cache_stats.files_reresolved,
                    "community_count": pub_res.cache_stats.community_count,
                    "community_recomputed": pub_res.cache_stats.community_recomputed,
                    "community_edge_delta": pub_res.cache_stats.community_edge_delta,
                    "community_baseline_edges": pub_res.cache_stats.community_baseline_edges,
                });
                fs::write(
                    out_dir.join("hydrated_observation_manifest.json"),
                    serde_json::to_vec_pretty(&manifest_json).unwrap(),
                )
                .unwrap();
                return;
            }

            let snap = scan_workspace_worktree_with_options(&ws_dir, &ScanHooks::default(), scan_opts)
                .expect("scan producer workspace");
            let inv_digest = compute_source_inv_digest(&snap.sources, &snap.manifests);
            let dirty_hex = hex::encode(snap.digest.dirty_sig);
            let builder = WorkspaceGraphBuilder::build_full_from_map_with_manifests(
                &snap.sources,
                &snap.manifests,
            )
            .expect("build producer WorkspaceGraphBuilder");
            let comm_dec = decide_or_recompute_communities(
                builder.graph(),
                None,
                comm_policy,
                &LeidenConfig::default(),
            )
            .expect("producer decide_or_recompute_communities");
            let deps_json = extract_builder_file_deps(&builder);

            let layout = GraphPublisher::layout_for_worktree(&ws_dir, &graphs_dir).unwrap();
            ensure_private_wt_dir(&layout.worktree_dir);
            let compat_key = IrCacheCompatKey::current_for_worktree(
                &layout.worktree_id,
                lang_mask,
                RESOLUTION_PROFILE_ID_V1,
            );
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let write_status = IrCache::persist_snapshot(
                &layout,
                &guard,
                &compat_key,
                &builder,
                1,
                &dirty_hex,
                Some(&comm_dec.cache_state),
                IrCacheLimits::default(),
                CachePolicy::Enabled,
                false,
            )
            .expect("direct IrCache::persist_snapshot");
            assert_eq!(write_status, CacheWriteStatus::Written);

            let snap_info = inspect_logical_cache_snapshot(&layout, &guard);
            let (logical_b3, physical_stats) = match snap_info {
                Some((b3, phys)) => (json!(b3), phys),
                None => (Value::Null, json!([])),
            };
            let prod_exec_id = hex::encode(
                &blake3::hash(
                    format!("producer:{}:{}:{:?}:{inv_digest}", layout.worktree_id, lang_mask, comm_policy)
                        .as_bytes(),
                )
                .as_bytes()[..16],
            );

            fs::write(
                out_dir.join("hydrated_observation_manifest.json"),
                serde_json::to_vec_pretty(&json!({
                    "schema_version": 2,
                    "execution_identity": {
                        "execution_id": prod_exec_id,
                        "observation_mode": "cache_producer_direct",
                        "graph_origin": "workspace_full_build_direct_persist",
                        "source_inventory_digest_blake3": inv_digest,
                        "dirty_sig_hex": dirty_hex,
                        "enabled_langs_mask": lang_mask,
                        "cache_policy": "Enabled",
                        "community_policy": format!("{comm_policy:?}"),
                    },
                    "path_kind": "crate_internal_ir_cache_direct_producer",
                    "action": action,
                    "seed_mechanism": "direct_ir_cache_persist",
                    "producer_source_inventory_digest_blake3": inv_digest,
                    "producer_dirty_sig_hex": dirty_hex,
                    "producer_logical_snapshot_blake3": logical_b3,
                    "physical_cache_artifacts_wal_aware": physical_stats,
                }))
                .unwrap(),
            )
            .unwrap();
            fs::write(
                out_dir.join("producer_graph_ir.json"),
                serde_json::to_vec_pretty(&json!({
                    "schema_version": 2,
                    "availability": "available",
                    "graph_ir": builder.graph(),
                }))
                .unwrap(),
            )
            .unwrap();
            fs::write(
                out_dir.join("producer_community_state.json"),
                serde_json::to_vec_pretty(&json!({
                    "schema_version": 2,
                    "availability": "available",
                    "recomputed": comm_dec.recomputed,
                    "edge_delta": comm_dec.edge_delta,
                    "baseline_edges": comm_dec.baseline_edges,
                    "assignment": comm_assignment_to_json(&comm_dec.assignment),
                    "cache_state": comm_state_to_json(&comm_dec.cache_state),
                }))
                .unwrap(),
            )
            .unwrap();
            fs::write(
                out_dir.join("producer_file_deps.json"),
                serde_json::to_vec_pretty(&json!({
                    "schema_version": 2,
                    "availability": "available",
                    "deps": deps_json,
                }))
                .unwrap(),
            )
            .unwrap();
            fs::write(
                out_dir.join("producer_telemetry.json"),
                serde_json::to_vec_pretty(&json!({
                    "schema_version": 2,
                    "availability": "available",
                    "write_status": format!("{write_status:?}"),
                    "files_indexed": builder.graph().files.len(),
                    "producer_logical_snapshot_blake3": logical_b3,
                }))
                .unwrap(),
            )
            .unwrap();
            return;
        }

        let layout = GraphPublisher::layout_for_worktree(&ws_dir, &graphs_dir).unwrap();
        let compat_key = IrCacheCompatKey::current_for_worktree(
            &layout.worktree_id,
            lang_mask,
            RESOLUTION_PROFILE_ID_V1,
        );
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        let pre_snap_info = inspect_logical_cache_snapshot(&layout, &guard);

        let (builder_opt, comm_state_opt, load_outcome, reset_count) = IrCache::load_and_hydrate(
            &layout,
            &guard,
            &compat_key,
            IrCacheLimits::default(),
            CachePolicy::Enabled,
        )
        .expect("load_and_hydrate");

        let mut hydrated = builder_opt.expect("expected hydrated WorkspaceGraphBuilder on cache hit");
        let ir_before = hydrated.graph().clone();
        let deps_before = extract_builder_file_deps(&hydrated);

        let (upd_src, rem_src, upd_man, rem_man, hits, misses, mut_seq) =
            if let Some(mut_path) = priornoesis_core::envcompat::var_os("JEV_HYDRATED_OBS_MUTATION_JSON") {
                let raw = fs::read_to_string(mut_path).expect("read JEV_HYDRATED_OBS_MUTATION_JSON");
                let spec: HydratedObsMutationSpec = serde_json::from_str(&raw).expect("parse mutation json");
                let mut us = BTreeMap::new();
                for (k, v) in spec.updated_files {
                    us.insert(k, v.into_bytes());
                }
                let mut um = BTreeMap::new();
                for (k, v) in spec.updated_manifests {
                    um.insert(k, v.into_bytes());
                }
                let cached_digests = hydrated.cached_file_digests();
                let mut h = 0u64;
                for rel in cached_digests.keys() {
                    if !us.contains_key(rel) && !spec.removed_files.contains(rel) {
                        h += 1;
                    }
                }
                let m = (us.len() + spec.removed_files.len()) as u64;
                (us, spec.removed_files, um, spec.removed_manifests, h, m, vec!["explicit_mutation_json".to_string()])
            } else if action == "hydrate_only" {
                let h = hydrated.cached_file_digests().len() as u64;
                (BTreeMap::new(), BTreeSet::new(), BTreeMap::new(), BTreeSet::new(), h, 0, vec!["hydrate_only".to_string()])
            } else {
                let scan = scan_workspace_worktree_with_options(&ws_dir, &ScanHooks::default(), scan_opts)
                    .expect("scan workspace for diff");
                let cached_digests = hydrated.cached_file_digests();
                let mut us = BTreeMap::new();
                let mut rs = BTreeSet::new();
                let mut h = 0u64;
                let mut m = 0u64;
                for (rel, bytes) in &scan.sources {
                    let cur_b3 = hex::encode(blake3::hash(bytes).as_bytes());
                    if cached_digests.get(rel) == Some(&cur_b3) {
                        h += 1;
                    } else {
                        m += 1;
                        us.insert(rel.clone(), bytes.clone());
                    }
                }
                for crel in cached_digests.keys() {
                    if !scan.sources.contains_key(crel) {
                        rs.insert(crel.clone());
                    }
                }
                let cached_man = hydrated.cached_manifests().clone();
                let mut um = BTreeMap::new();
                let mut rm = BTreeSet::new();
                for (mp, mb) in &scan.manifests {
                    if cached_man.get(mp) != Some(mb) {
                        um.insert(mp.clone(), mb.clone());
                    }
                }
                for cmp in cached_man.keys() {
                    if !scan.manifests.contains_key(cmp) {
                        rm.insert(cmp.clone());
                    }
                }
                (us, rs, um, rm, h, m, vec!["worktree_diff_update".to_string()])
            };

        let (inc_report_json, ir_after_json, deps_after_json, comm_decision_opt) =
            if action == "hydrate_only" {
                let dec = decide_or_recompute_communities(
                    hydrated.graph(),
                    comm_state_opt.as_ref(),
                    comm_policy,
                    &LeidenConfig::default(),
                )
                .unwrap();
                (
                    json!({"availability": "not_applicable_hydrate_only"}),
                    json!({"availability": "not_applicable_hydrate_only"}),
                    json!({"availability": "not_applicable_hydrate_only"}),
                    Some(dec),
                )
            } else {
                let rep = hydrated
                    .apply_changes(&upd_src, &rem_src, &upd_man, &rem_man)
                    .expect("hydrated apply_changes");
                let dec = decide_or_recompute_communities(
                    hydrated.graph(),
                    comm_state_opt.as_ref(),
                    comm_policy,
                    &LeidenConfig::default(),
                )
                .unwrap();
                let da = extract_builder_file_deps(&hydrated);
                (
                    json!({"availability": "available", "report": rep}),
                    json!({"availability": "available", "graph_ir": hydrated.graph()}),
                    json!({"availability": "available", "deps": da}),
                    Some(dec),
                )
            };

        let write_status_val = if persist {
            let scan_post = scan_workspace_worktree_with_options(&ws_dir, &ScanHooks::default(), scan_opts)
                .expect("scan post");
            let ws = IrCache::persist_snapshot(
                &layout,
                &guard,
                &compat_key,
                &hydrated,
                1,
                &hex::encode(scan_post.digest.dirty_sig),
                comm_decision_opt.as_ref().map(|d| &d.cache_state),
                IrCacheLimits::default(),
                CachePolicy::Enabled,
                reset_count > 0,
            )
            .expect("persist_snapshot");
            json!(format!("{ws:?}"))
        } else {
            json!("not_requested")
        };

        let post_snap_info = inspect_logical_cache_snapshot(&layout, &guard);
        let exec_id_str = hex::encode(
            &blake3::hash(format!("hydrated:{}:{}:{:?}:{action}", layout.worktree_id, lang_mask, comm_policy).as_bytes()).as_bytes()[..16],
        );
        let (pre_b3, pre_phys) = match pre_snap_info {
            Some((b, p)) => (json!(b), p),
            None => (Value::Null, json!([])),
        };
        let (post_b3, post_phys) = match post_snap_info {
            Some((b, p)) => (json!(b), p),
            None => (Value::Null, json!([])),
        };

        let post_scan = scan_workspace_worktree_with_options(&ws_dir, &ScanHooks::default(), scan_opts).ok();
        let consumer_inv = post_scan
            .as_ref()
            .map(|s| compute_source_inv_digest(&s.sources, &s.manifests));

        fs::write(
            out_dir.join("hydrated_observation_manifest.json"),
            serde_json::to_vec_pretty(&json!({
                "schema_version": 2,
                "execution_identity": {
                    "execution_id": exec_id_str,
                    "observation_mode": "hydrated_in_memory",
                    "graph_origin": "ir_cache_hydrate",
                    "source_inventory_digest_blake3": consumer_inv,
                    "enabled_langs_mask": lang_mask,
                    "cache_policy": "Enabled",
                    "community_policy": format!("{comm_policy:?}"),
                    "mutation_sequence": mut_seq,
                },
                "path_kind": "crate_internal_ir_cache_consumer",
                "action": action,
                "consumer_source_inventory_digest_blake3": consumer_inv,
                "consumer_pre_logical_snapshot_blake3": pre_b3,
                "consumer_post_logical_snapshot_blake3": post_b3,
                "pre_physical_cache_artifacts_wal_aware": pre_phys,
                "post_physical_cache_artifacts_wal_aware": post_phys,
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            out_dir.join("hydrated_graph_ir_before.json"),
            serde_json::to_vec_pretty(&json!({"schema_version": 2, "availability": "available", "graph_ir": ir_before})).unwrap(),
        )
        .unwrap();
        fs::write(
            out_dir.join("hydrated_graph_ir_after.json"),
            serde_json::to_vec_pretty(&ir_after_json).unwrap(),
        )
        .unwrap();
        fs::write(
            out_dir.join("hydrated_community_state.json"),
            serde_json::to_vec_pretty(&json!({
                "schema_version": 2,
                "hydrated_community_cache_state_before": comm_state_opt.as_ref().map(comm_state_to_json),
                "community_decision_after": comm_decision_opt.as_ref().map(|d| json!({
                    "recomputed": d.recomputed,
                    "edge_delta": d.edge_delta,
                    "baseline_edges": d.baseline_edges,
                    "assignment": comm_assignment_to_json(&d.assignment),
                    "cache_state": comm_state_to_json(&d.cache_state),
                })),
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            out_dir.join("hydrated_file_deps_before_after.json"),
            serde_json::to_vec_pretty(&json!({
                "schema_version": 2,
                "before": deps_before,
                "after": deps_after_json,
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            out_dir.join("hydrated_incremental_and_cache_telemetry.json"),
            serde_json::to_vec_pretty(&json!({
                "schema_version": 2,
                "load_outcome": format!("{load_outcome:?}"),
                "reset_count": reset_count,
                "cache_hits": hits,
                "cache_misses": misses,
                "write_status": write_status_val,
                "incremental_report": inc_report_json,
            }))
            .unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn ckpt2b1a_go_v02_hydrated_graph_ir_and_community_state_equivalence() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        fs::create_dir_all(ws.join("pkg")).unwrap();
        fs::create_dir_all(ws.join("cmd")).unwrap();
        fs::write(ws.join("go.mod"), b"module example.com/hyd\n\ngo 1.22\n").unwrap();

        let s1_pkg = b"package pkg\nfunc Alpha() int { return 1 }\n".to_vec();
        let s1_main = b"package main\nimport \"example.com/hyd/pkg\"\nfunc main() { _ = pkg.Alpha() }\n".to_vec();
        fs::write(ws.join("pkg/a.go"), &s1_pkg).unwrap();
        fs::write(ws.join("cmd/main.go"), &s1_main).unwrap();

        let scan_opts = ScanOptions {
            enabled_langs_mask: LANG_MASK_GO,
            ..ScanOptions::default()
        };

        // Independent hysteresis-retaining reference S1
        let mut ref_s1 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        let ref_s1_dec = decide_or_recompute_communities(
            ref_s1.graph(),
            None,
            CommunityPolicy::default(),
            &LeidenConfig::default(),
        )
        .unwrap();

        // Publish S1 (ColdMiss)
        let p1 = GraphPublisher::publish_worktree_with_full_options(
            &ws,
            &graphs,
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            scan_opts,
            CachePolicy::Enabled,
            IrCacheLimits::default(),
            CommunityPolicy::default(),
        )
        .unwrap();
        assert_eq!(p1.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
        assert_eq!(p1.cache_stats.write_status, CacheWriteStatus::Written);

        // S2: add pkg/b.go
        let s2_b = b"package pkg\nfunc Beta() int { return Alpha() }\n".to_vec();
        fs::write(ws.join("pkg/b.go"), &s2_b).unwrap();
        let p2 = GraphPublisher::publish_worktree_with_full_options(
            &ws,
            &graphs,
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            scan_opts,
            CachePolicy::Enabled,
            IrCacheLimits::default(),
            CommunityPolicy::default(),
        )
        .unwrap();
        assert_eq!(p2.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(p2.cache_stats.reset_count, 0);
        assert_eq!(p2.cache_stats.write_status, CacheWriteStatus::Written);

        let ref_s2 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        let ref_s2_dec = decide_or_recompute_communities(
            ref_s2.graph(),
            Some(&ref_s1_dec.cache_state),
            CommunityPolicy::default(),
            &LeidenConfig::default(),
        )
        .unwrap();

        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
        let compat = IrCacheCompatKey::current_for_worktree(
            &layout.worktree_id,
            LANG_MASK_GO,
            RESOLUTION_PROFILE_ID_V1,
        );
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        let (producer_s2_b3, _) = inspect_logical_cache_snapshot(&layout, &guard).unwrap();

        // Hydrate at S2 -> immediate pre-mutation GraphIr & CommunityCacheState equality
        let (hyd_opt, hyd_comm_opt, outcome, reset_cnt) = IrCache::load_and_hydrate(
            &layout,
            &guard,
            &compat,
            IrCacheLimits::default(),
            CachePolicy::Enabled,
        )
        .unwrap();
        assert_eq!(outcome, CacheLoadOutcome::Hit);
        assert_eq!(reset_cnt, 0);
        let (consumer_s2_b3, _) = inspect_logical_cache_snapshot(&layout, &guard).unwrap();
        assert_eq!(producer_s2_b3, consumer_s2_b3);

        let mut hydrated = hyd_opt.expect("hydrated builder at S2");
        assert_eq!(hydrated.graph(), ref_s2.graph());
        let hyd_comm = hyd_comm_opt.expect("hydrated CommunityCacheState at S2");
        assert_eq!(hyd_comm, ref_s2_dec.cache_state);

        // S2 -> S3: below-threshold body edit (zero semantic edge changes)
        let s3_pkg = b"package pkg\nfunc Alpha() int { return 99 }\n".to_vec();
        fs::write(ws.join("pkg/a.go"), &s3_pkg).unwrap();
        let mut upd_s3 = BTreeMap::new();
        upd_s3.insert("pkg/a.go".to_string(), s3_pkg);
        let rep_s3 = hydrated
            .apply_changes(&upd_s3, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        assert_eq!(rep_s3.parsed_file_count, 1);

        let ref_s3 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert_eq!(hydrated.graph(), ref_s3.graph());
        let hyd_s3_dec = decide_or_recompute_communities(
            hydrated.graph(),
            Some(&hyd_comm),
            CommunityPolicy::default(),
            &LeidenConfig::default(),
        )
        .unwrap();
        let ref_s3_dec = decide_or_recompute_communities(
            ref_s3.graph(),
            Some(&ref_s2_dec.cache_state),
            CommunityPolicy::default(),
            &LeidenConfig::default(),
        )
        .unwrap();
        assert!(!hyd_s3_dec.recomputed);
        assert_eq!(hyd_s3_dec.edge_delta, 0);
        assert_eq!(hyd_s3_dec.assignment, ref_s3_dec.assignment);

        // Persist S3 -> re-hydrate -> verify producer==consumer logical digest -> S3->S4 above-threshold edit
        let scan_s3 = scan_workspace_worktree_with_options(&ws, &ScanHooks::default(), scan_opts).unwrap();
        let ws_s3 = IrCache::persist_snapshot(
            &layout,
            &guard,
            &compat,
            &hydrated,
            3,
            &hex::encode(scan_s3.digest.dirty_sig),
            Some(&hyd_s3_dec.cache_state),
            IrCacheLimits::default(),
            CachePolicy::Enabled,
            false,
        )
        .unwrap();
        assert_eq!(ws_s3, CacheWriteStatus::Written);
        let (producer_s3_b3, _) = inspect_logical_cache_snapshot(&layout, &guard).unwrap();

        let (hyd_s3_opt, hyd_s3_comm_opt, outcome_s3, reset_s3) = IrCache::load_and_hydrate(
            &layout,
            &guard,
            &compat,
            IrCacheLimits::default(),
            CachePolicy::Enabled,
        )
        .unwrap();
        assert_eq!(outcome_s3, CacheLoadOutcome::Hit);
        assert_eq!(reset_s3, 0);
        let (consumer_s3_b3, _) = inspect_logical_cache_snapshot(&layout, &guard).unwrap();
        assert_eq!(producer_s3_b3, consumer_s3_b3);

        let mut hydrated_s4 = hyd_s3_opt.unwrap();
        let s4_main = b"package main\nimport \"example.com/hyd/pkg\"\nfunc extra1() { _ = pkg.Beta() }\nfunc extra2() { _ = pkg.Beta() }\nfunc main() { _ = pkg.Alpha(); extra1(); extra2() }\n".to_vec();
        fs::write(ws.join("cmd/main.go"), &s4_main).unwrap();
        let mut upd_s4 = BTreeMap::new();
        upd_s4.insert("cmd/main.go".to_string(), s4_main);
        hydrated_s4
            .apply_changes(&upd_s4, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();

        let ref_s4 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert_eq!(hydrated_s4.graph(), ref_s4.graph());
        let hyd_s4_dec = decide_or_recompute_communities(
            hydrated_s4.graph(),
            hyd_s3_comm_opt.as_ref(),
            CommunityPolicy::default(),
            &LeidenConfig::default(),
        )
        .unwrap();
        assert!(hyd_s4_dec.recomputed);
        let fresh_s4 = detect_communities(ref_s4.graph(), &LeidenConfig::default()).unwrap();
        assert_eq!(hyd_s4_dec.assignment, fresh_s4);
        let _ = &mut ref_s1;
    }

    #[test]
    fn ckpt2b1a_go_direct_producer_to_hydrate_only_and_hydrate_update_controls() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        fs::create_dir_all(ws.join("pkg")).unwrap();
        fs::write(ws.join("go.mod"), b"module example.com/prod\n\ngo 1.22\n").unwrap();
        fs::write(ws.join("pkg/a.go"), b"package pkg\nfunc Alpha() int { return 1 }\n").unwrap();
        fs::write(ws.join("main.go"), b"package main\nimport \"example.com/prod/pkg\"\nfunc main() { _ = pkg.Alpha() }\n").unwrap();

        let scan_opts = ScanOptions { enabled_langs_mask: LANG_MASK_GO, ..ScanOptions::default() };
        let snap = scan_workspace_worktree_with_options(&ws, &ScanHooks::default(), scan_opts).unwrap();
        let prod_builder = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&snap.sources, &snap.manifests).unwrap();
        let prod_dec = decide_or_recompute_communities(prod_builder.graph(), None, CommunityPolicy::default(), &LeidenConfig::default()).unwrap();

        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
        ensure_private_wt_dir(&layout.worktree_dir);
        let compat = IrCacheCompatKey::current_for_worktree(&layout.worktree_id, LANG_MASK_GO, RESOLUTION_PROFILE_ID_V1);
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        let ws_res = IrCache::persist_snapshot(
            &layout,
            &guard,
            &compat,
            &prod_builder,
            1,
            &hex::encode(snap.digest.dirty_sig),
            Some(&prod_dec.cache_state),
            IrCacheLimits::default(),
            CachePolicy::Enabled,
            false,
        ).unwrap();
        assert_eq!(ws_res, CacheWriteStatus::Written);
        let (prod_b3, _) = inspect_logical_cache_snapshot(&layout, &guard).unwrap();

        // A: Producer -> hydrate_only
        let (con_b3_a, _) = inspect_logical_cache_snapshot(&layout, &guard).unwrap();
        assert_eq!(prod_b3, con_b3_a);
        let (hyd_a_opt, hyd_a_comm, out_a, rst_a) = IrCache::load_and_hydrate(&layout, &guard, &compat, IrCacheLimits::default(), CachePolicy::Enabled).unwrap();
        assert_eq!(out_a, CacheLoadOutcome::Hit);
        assert_eq!(rst_a, 0);
        let hyd_a = hyd_a_opt.unwrap();
        assert_eq!(hyd_a.graph(), prod_builder.graph());
        assert_eq!(hyd_a_comm.as_ref(), Some(&prod_dec.cache_state));

        // B: Producer -> hydrate_and_update
        let (hyd_b_opt, hyd_b_comm, out_b, rst_b) = IrCache::load_and_hydrate(&layout, &guard, &compat, IrCacheLimits::default(), CachePolicy::Enabled).unwrap();
        assert_eq!(out_b, CacheLoadOutcome::Hit);
        assert_eq!(rst_b, 0);
        let mut hyd_b = hyd_b_opt.unwrap();
        assert_eq!(hyd_b.graph(), prod_builder.graph());
        let new_a = b"package pkg\nfunc Alpha() int { return 77 }\n".to_vec();
        fs::write(ws.join("pkg/a.go"), &new_a).unwrap();
        let rep = hyd_b.apply_changes(&BTreeMap::from([("pkg/a.go".to_string(), new_a)]), &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert_eq!(rep.parsed_file_count, 1);
        let ref_after = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert_eq!(hyd_b.graph(), ref_after.graph());
        let dec_after = decide_or_recompute_communities(hyd_b.graph(), hyd_b_comm.as_ref(), CommunityPolicy::default(), &LeidenConfig::default()).unwrap();
        assert!(!dec_after.recomputed);
        let scan_after = scan_workspace_worktree_with_options(&ws, &ScanHooks::default(), scan_opts).unwrap();
        let ws_after = IrCache::persist_snapshot(
            &layout,
            &guard,
            &compat,
            &hyd_b,
            2,
            &hex::encode(scan_after.digest.dirty_sig),
            Some(&dec_after.cache_state),
            IrCacheLimits::default(),
            CachePolicy::Enabled,
            false,
        ).unwrap();
        assert_eq!(ws_after, CacheWriteStatus::Written);
        let (post_b3, _) = inspect_logical_cache_snapshot(&layout, &guard).unwrap();
        assert_ne!(post_b3, prod_b3);
    }

    #[test]
    fn ckpt2b1_cons_go_v2_to_v3_checked_legacy_corrupt_cap_and_hydration_controls() {
        use crate::go_ir::go_native_config_observation_tests::{
            test_build_v4_invalid_package_span_parsed_payload,
            test_build_v4_unbalanced_marker_parsed_payload,
        };
        use crate::go_lang::{extract_go_file, GoBodyEvent, GoParseStatus};

        // Standalone historical c65ab2f (v1) and 1cb4002 (v2) wire DTOs — independent of go_ir.rs decoder DTOs.
        #[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
        struct HistBuildMeta {
            is_test_file: bool,
            is_external_test_pkg: bool,
            build_constraints: Vec<String>,
            filename_tags: Vec<String>,
            has_build_constraint: bool,
        }
        #[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
        struct HistImportSpec {
            path: String,
            alias: Option<String>,
            is_dot: bool,
            is_blank: bool,
            line: u32,
        }
        #[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
        struct HistSymbol {
            key_canonical: String,
            name: String,
            container: Option<String>,
            qualified_name: String,
            kind: String,
            start_line: u32,
            end_line: u32,
            header_start_byte: u64,
            decl_start_byte: u64,
            decl_end_byte: u64,
            name_start_byte: u64,
            name_end_byte: u64,
            identity_stability: u8,
            has_parse_error: bool,
            fingerprint_raw: Option<String>,
            docstring: Option<String>,
            exported: bool,
            receiver_base_type: Option<String>,
            receiver_is_pointer: bool,
            return_type: Option<String>,
            has_build_constraint: bool,
        }
        #[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
        struct HistEmbedSpec {
            owner_name: String,
            owner_kind: String,
            embedded_type_expr: String,
            line: u32,
        }
        #[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
        struct HistStructField {
            struct_name: String,
            field_name: String,
            type_expr: String,
            line: u32,
        }
        // Exact 3-field historical wire layout shared by c65ab2f (v1) and 1cb4002 (v2)
        #[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
        struct HistIfaceAssertionV1V2 {
            iface_expr: String,
            impl_expr: String,
            line: u32,
        }
        #[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
        struct HistTypeRef {
            enclosing_symbol: Option<String>,
            type_expr: String,
            line: u32,
        }
        #[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
        struct HistCapability {
            language: String,
            analysis_tier: u8,
            parse_status: String,
            symbol_resolution: String,
            call_graph: String,
            unresolved_references: u32,
        }
        #[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
        enum HistBodyEventV1 {
            ScopeEnter,
            ScopeExit,
            LocalBind {
                name: String,
                explicit_type: Option<String>,
                inferred_type: Option<String>,
                is_func_literal: bool,
            },
            CallSite {
                callee_expr: String,
                line: u32,
            },
            ValueRef {
                ident_expr: String,
                line: u32,
            },
            TypeRef {
                type_expr: String,
                line: u32,
            },
        }
        #[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
        struct HistFnBodyEventsV1 {
            enclosing_key: String,
            receiver_var: Option<String>,
            receiver_base_type: Option<String>,
            params: Vec<(String, String)>,
            events: Vec<HistBodyEventV1>,
        }
        #[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
        struct HistParsedFileV1 {
            rel_path: String,
            package_name: String,
            module_name: String,
            build_meta: HistBuildMeta,
            parse_status: u8,
            parse_error_count: u32,
            imports: Vec<HistImportSpec>,
            symbols: Vec<HistSymbol>,
            embeds: Vec<HistEmbedSpec>,
            struct_fields: Vec<HistStructField>,
            interface_assertions: Vec<HistIfaceAssertionV1V2>,
            type_refs: Vec<HistTypeRef>,
            body_events: Vec<HistFnBodyEventsV1>,
            capability: HistCapability,
            content_blake3: String,
            body_fp: String,
            file_resolution_fp: String,
            effective_manifest_fp: String,
        }
        #[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
        enum HistBodyEventV2 {
            ScopeEnter,
            ScopeExit,
            LocalBind {
                name: String,
                explicit_type: Option<String>,
                inferred_type: Option<String>,
                is_func_literal: bool,
            },
            LocalTypeBind {
                name: String,
            },
            CallSite {
                callee_expr: String,
                line: u32,
            },
            ValueRef {
                ident_expr: String,
                line: u32,
            },
            TypeRef {
                type_expr: String,
                line: u32,
            },
        }
        #[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
        struct HistFnBodyEventsV2 {
            enclosing_key: String,
            receiver_var: Option<String>,
            receiver_base_type: Option<String>,
            params: Vec<(String, String)>,
            type_params: Vec<String>,
            events: Vec<HistBodyEventV2>,
        }
        #[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
        struct HistIfaceAssertionV3 {
            iface_expr: String,
            impl_expr: String,
            impl_from_new_builtin: bool,
            impl_type_refs: Vec<String>,
            line: u32,
        }
        #[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
        enum HistBodyEventV3 {
            ScopeEnter,
            ScopeExit,
            LocalBind {
                name: String,
                explicit_type: Option<String>,
                inferred_type: Option<String>,
                is_func_literal: bool,
            },
            LocalTypeBind {
                name: String,
            },
            CallSite {
                callee_expr: String,
                line: u32,
            },
            ValueRef {
                ident_expr: String,
                line: u32,
            },
            TypeRef {
                type_expr: String,
                line: u32,
            },
            BuiltinArgTypeBranchBegin {
                builtin: String,
            },
            BuiltinArgExprBranchBegin,
            BuiltinArgBranchEnd,
            CallTypeArgsTypeBranchBegin {
                callee_expr: String,
            },
            CallTypeArgsExprBranchBegin,
            CallTypeArgsBranchEnd,
            DirectReturnMethodCall {
                callee_fn_expr: String,
                method_name: String,
                raw_target: String,
                line: u32,
            },
            BranchExpansionBoundHit {
                raw_target: String,
                line: u32,
            },
        }
        #[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
        struct HistFnBodyEventsV3 {
            enclosing_key: String,
            receiver_var: Option<String>,
            receiver_base_type: Option<String>,
            params: Vec<(String, String)>,
            type_params: Vec<String>,
            events: Vec<HistBodyEventV3>,
        }
        #[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
        struct HistParsedFileV3 {
            rel_path: String,
            package_name: String,
            module_name: String,
            build_meta: HistBuildMeta,
            parse_status: u8,
            parse_error_count: u32,
            imports: Vec<HistImportSpec>,
            symbols: Vec<HistSymbol>,
            embeds: Vec<HistEmbedSpec>,
            struct_fields: Vec<HistStructField>,
            interface_assertions: Vec<HistIfaceAssertionV3>,
            type_refs: Vec<HistTypeRef>,
            body_events: Vec<HistFnBodyEventsV3>,
            decl_type_params: Vec<(String, Vec<String>)>,
            capability: HistCapability,
            content_blake3: String,
            body_fp: String,
            file_resolution_fp: String,
            effective_manifest_fp: String,
        }
        #[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
        struct HistParsedFileV2 {
            rel_path: String,
            package_name: String,
            module_name: String,
            build_meta: HistBuildMeta,
            parse_status: u8,
            parse_error_count: u32,
            imports: Vec<HistImportSpec>,
            symbols: Vec<HistSymbol>,
            embeds: Vec<HistEmbedSpec>,
            struct_fields: Vec<HistStructField>,
            interface_assertions: Vec<HistIfaceAssertionV1V2>,
            type_refs: Vec<HistTypeRef>,
            body_events: Vec<HistFnBodyEventsV2>,
            decl_type_params: Vec<(String, Vec<String>)>,
            capability: HistCapability,
            content_blake3: String,
            body_fp: String,
            file_resolution_fp: String,
            effective_manifest_fp: String,
        }

        let to_hist_common = |f: &CachedFileRow, src_bytes: &[u8]| {
            let ext = extract_go_file(&f.rel_path, src_bytes);
            let ps_u8 = match ext.parse_status {
                GoParseStatus::Ok => 0u8,
                GoParseStatus::PartialError => 1u8,
                GoParseStatus::Failed => 2u8,
            };
            let bm = HistBuildMeta {
                is_test_file: ext.build_meta.is_test_file,
                is_external_test_pkg: ext.build_meta.is_external_test_pkg,
                build_constraints: ext.build_meta.build_constraints.clone(),
                filename_tags: ext.build_meta.filename_tags.clone(),
                has_build_constraint: ext.build_meta.has_build_constraint,
            };
            let imps: Vec<HistImportSpec> = ext
                .imports
                .iter()
                .map(|i| HistImportSpec {
                    path: i.path.clone(),
                    alias: i.alias.clone(),
                    is_dot: i.is_dot,
                    is_blank: i.is_blank,
                    line: i.line,
                })
                .collect();
            let syms: Vec<HistSymbol> = ext
                .symbols
                .iter()
                .map(|s| HistSymbol {
                    key_canonical: s.key.to_canonical_string(),
                    name: s.name.clone(),
                    container: s.container.clone(),
                    qualified_name: s.qualified_name.clone(),
                    kind: s.kind.clone(),
                    start_line: s.start_line,
                    end_line: s.end_line,
                    header_start_byte: s.header_start_byte as u64,
                    decl_start_byte: s.decl_start_byte as u64,
                    decl_end_byte: s.decl_end_byte as u64,
                    name_start_byte: s.name_start_byte as u64,
                    name_end_byte: s.name_end_byte as u64,
                    identity_stability: match s.identity_stability {
                        IrIdentityStability::DurableCanonical => 0,
                        IrIdentityStability::SnapshotOrdinalOnly => 1,
                    },
                    has_parse_error: s.has_parse_error,
                    fingerprint_raw: s.fingerprint.as_ref().map(|fp| fp.as_storage_string()),
                    docstring: s.docstring.clone(),
                    exported: s.exported,
                    receiver_base_type: s.receiver_base_type.clone(),
                    receiver_is_pointer: s.receiver_is_pointer,
                    return_type: s.return_type.clone(),
                    has_build_constraint: s.has_build_constraint,
                })
                .collect();
            let embs: Vec<HistEmbedSpec> = ext
                .embeds
                .iter()
                .map(|e| HistEmbedSpec {
                    owner_name: e.owner_name.clone(),
                    owner_kind: e.owner_kind.clone(),
                    embedded_type_expr: e.embedded_type_expr.clone(),
                    line: e.line,
                })
                .collect();
            let sfs: Vec<HistStructField> = ext
                .struct_fields
                .iter()
                .map(|sf| HistStructField {
                    struct_name: sf.struct_name.clone(),
                    field_name: sf.field_name.clone(),
                    type_expr: sf.type_expr.clone(),
                    line: sf.line,
                })
                .collect();
            let asrts: Vec<HistIfaceAssertionV1V2> = ext
                .interface_assertions
                .iter()
                .map(|a| HistIfaceAssertionV1V2 {
                    iface_expr: a.iface_expr.clone(),
                    impl_expr: a.impl_expr.clone(),
                    line: a.line,
                })
                .collect();
            let trefs: Vec<HistTypeRef> = ext
                .type_refs
                .iter()
                .map(|tr| HistTypeRef {
                    enclosing_symbol: tr.enclosing_symbol.clone(),
                    type_expr: tr.type_expr.clone(),
                    line: tr.line,
                })
                .collect();
            let cap = HistCapability {
                language: ext.capability.language.clone(),
                analysis_tier: ext.capability.analysis_tier,
                parse_status: ext.capability.parse_status.clone(),
                symbol_resolution: ext.capability.symbol_resolution.clone(),
                call_graph: ext.capability.call_graph.clone(),
                unresolved_references: ext.capability.unresolved_references,
            };
            (ext, ps_u8, bm, imps, syms, embs, sfs, asrts, trefs, cap)
        };

        let encode_hist_v1_unframed = |f: &CachedFileRow, src_bytes: &[u8]| -> (Vec<u8>, usize) {
            let (ext, ps_u8, bm, imps, syms, embs, sfs, asrts, trefs, cap) = to_hist_common(f, src_bytes);
            let asrt_len = asrts.len();
            let v1 = HistParsedFileV1 {
                rel_path: f.rel_path.clone(),
                package_name: ext.package_name,
                module_name: ext.module_name,
                build_meta: bm,
                parse_status: ps_u8,
                parse_error_count: ext.parse_error_count,
                imports: imps,
                symbols: syms,
                embeds: embs,
                struct_fields: sfs,
                interface_assertions: asrts,
                type_refs: trefs,
                body_events: ext
                    .body_events
                    .into_iter()
                    .map(|b| HistFnBodyEventsV1 {
                        enclosing_key: b.enclosing_key,
                        receiver_var: b.receiver_var,
                        receiver_base_type: b.receiver_base_type,
                        params: b.params,
                        events: Vec::new(),
                    })
                    .collect(),
                capability: cap,
                content_blake3: f.content_blake3.clone(),
                body_fp: f.body_fp.clone(),
                file_resolution_fp: f.file_resolution_fp.clone(),
                effective_manifest_fp: String::new(),
            };
            (encode_rkyv(&v1).unwrap(), asrt_len)
        };

        let encode_hist_v2_framed = |f: &CachedFileRow, src_bytes: &[u8], override_rel: Option<&str>| -> (Vec<u8>, usize) {
            let (ext, ps_u8, bm, imps, syms, embs, sfs, asrts, trefs, cap) = to_hist_common(f, src_bytes);
            let asrt_len = asrts.len();
            let v2 = HistParsedFileV2 {
                rel_path: override_rel.unwrap_or(&f.rel_path).to_string(),
                package_name: ext.package_name,
                module_name: ext.module_name,
                build_meta: bm,
                parse_status: ps_u8,
                parse_error_count: ext.parse_error_count,
                imports: imps,
                symbols: syms,
                embeds: embs,
                struct_fields: sfs,
                interface_assertions: asrts,
                type_refs: trefs,
                body_events: ext
                    .body_events
                    .into_iter()
                    .map(|b| HistFnBodyEventsV2 {
                        enclosing_key: b.enclosing_key,
                        receiver_var: b.receiver_var,
                        receiver_base_type: b.receiver_base_type,
                        params: b.params,
                        type_params: b.type_params,
                        events: Vec::new(),
                    })
                    .collect(),
                decl_type_params: ext.decl_type_params.into_iter().collect(),
                capability: cap,
                content_blake3: f.content_blake3.clone(),
                body_fp: f.body_fp.clone(),
                file_resolution_fp: f.file_resolution_fp.clone(),
                effective_manifest_fp: String::new(),
            };
            let raw = encode_rkyv(&v2).unwrap();
            let mut framed = Vec::with_capacity(12 + raw.len());
            framed.extend_from_slice(b"GOIRV\0\0\0");
            framed.extend_from_slice(&2u32.to_le_bytes());
            framed.extend_from_slice(&raw);
            (framed, asrt_len)
        };

        let encode_hist_v3_framed = |f: &CachedFileRow,
                                     src_bytes: &[u8],
                                     override_rel: Option<&str>,
                                     unbalanced_marker: bool|
         -> (Vec<u8>, usize, usize) {
            let (ext, ps_u8, bm, imps, syms, embs, sfs, _asrts_v1v2, trefs, cap) =
                to_hist_common(f, src_bytes);
            let asrts_v3: Vec<HistIfaceAssertionV3> = ext
                .interface_assertions
                .iter()
                .map(|a| HistIfaceAssertionV3 {
                    iface_expr: a.iface_expr.clone(),
                    impl_expr: a.impl_expr.clone(),
                    impl_from_new_builtin: a.impl_from_new_builtin,
                    impl_type_refs: a.impl_type_refs.clone(),
                    line: a.line,
                })
                .collect();
            let asrt_len = asrts_v3.len();
            let mut bound_hit_cnt = 0usize;
            let mut body_events_v3: Vec<HistFnBodyEventsV3> = ext
                .body_events
                .into_iter()
                .map(|b| {
                    let events = b
                        .events
                        .into_iter()
                        .map(|ev| match ev {
                            GoBodyEvent::ScopeEnter => HistBodyEventV3::ScopeEnter,
                            GoBodyEvent::ScopeExit => HistBodyEventV3::ScopeExit,
                            GoBodyEvent::LocalBind {
                                name,
                                explicit_type,
                                inferred_type,
                                is_func_literal,
                            } => HistBodyEventV3::LocalBind {
                                name,
                                explicit_type,
                                inferred_type,
                                is_func_literal,
                            },
                            GoBodyEvent::LocalTypeBind { name } => {
                                HistBodyEventV3::LocalTypeBind { name }
                            }
                            GoBodyEvent::CallSite { callee_expr, line } => {
                                HistBodyEventV3::CallSite { callee_expr, line }
                            }
                            GoBodyEvent::ValueRef { ident_expr, line } => {
                                HistBodyEventV3::ValueRef { ident_expr, line }
                            }
                            GoBodyEvent::TypeRef { type_expr, line } => {
                                HistBodyEventV3::TypeRef { type_expr, line }
                            }
                            GoBodyEvent::BuiltinArgTypeBranchBegin { builtin } => {
                                HistBodyEventV3::BuiltinArgTypeBranchBegin { builtin }
                            }
                            GoBodyEvent::BuiltinArgExprBranchBegin => {
                                HistBodyEventV3::BuiltinArgExprBranchBegin
                            }
                            GoBodyEvent::BuiltinArgBranchEnd => {
                                HistBodyEventV3::BuiltinArgBranchEnd
                            }
                            GoBodyEvent::CallTypeArgsTypeBranchBegin { callee_expr } => {
                                HistBodyEventV3::CallTypeArgsTypeBranchBegin { callee_expr }
                            }
                            GoBodyEvent::CallTypeArgsExprBranchBegin => {
                                HistBodyEventV3::CallTypeArgsExprBranchBegin
                            }
                            GoBodyEvent::CallTypeArgsBranchEnd => {
                                HistBodyEventV3::CallTypeArgsBranchEnd
                            }
                            GoBodyEvent::DirectReturnMethodCall {
                                callee_fn_expr,
                                method_name,
                                raw_target,
                                line,
                            } => HistBodyEventV3::DirectReturnMethodCall {
                                callee_fn_expr,
                                method_name,
                                raw_target,
                                line,
                            },
                            GoBodyEvent::BranchExpansionBoundHit { raw_target, line } => {
                                bound_hit_cnt += 1;
                                HistBodyEventV3::BranchExpansionBoundHit { raw_target, line }
                            }
                        })
                        .collect();
                    HistFnBodyEventsV3 {
                        enclosing_key: b.enclosing_key,
                        receiver_var: b.receiver_var,
                        receiver_base_type: b.receiver_base_type,
                        params: b.params,
                        type_params: b.type_params,
                        events,
                    }
                })
                .collect();
            if unbalanced_marker {
                if let Some(fbe) = body_events_v3.first_mut() {
                    fbe.events.push(HistBodyEventV3::BuiltinArgTypeBranchBegin {
                        builtin: "new".to_string(),
                    });
                }
            }
            let v3 = HistParsedFileV3 {
                rel_path: override_rel.unwrap_or(&f.rel_path).to_string(),
                package_name: ext.package_name,
                module_name: ext.module_name,
                build_meta: bm,
                parse_status: ps_u8,
                parse_error_count: ext.parse_error_count,
                imports: imps,
                symbols: syms,
                embeds: embs,
                struct_fields: sfs,
                interface_assertions: asrts_v3,
                type_refs: trefs,
                body_events: body_events_v3,
                decl_type_params: ext.decl_type_params.into_iter().collect(),
                capability: cap,
                content_blake3: f.content_blake3.clone(),
                body_fp: f.body_fp.clone(),
                file_resolution_fp: f.file_resolution_fp.clone(),
                effective_manifest_fp: String::new(),
            };
            let raw = encode_rkyv(&v3).unwrap();
            let mut framed = Vec::with_capacity(12 + raw.len());
            framed.extend_from_slice(b"GOIRV\0\0\0");
            framed.extend_from_slice(&3u32.to_le_bytes());
            framed.extend_from_slice(&raw);
            (framed, asrt_len, bound_hit_cnt)
        };

        let rewrite_db_with_recomputed_b3 =
            |layout: &GraphWorktreeLayout,
             guard: &WorktreeCacheBuildGuard<'_>,
             mut snap: IrCacheSnapshotV3| {
                for f in &mut snap.files {
                    f.parsed_payload_blake3 = compute_framed_blob_blake3(
                        b"PARSED",
                        &f.rel_path,
                        &f.partition,
                        &f.content_blake3,
                        &f.body_fp,
                        &f.file_resolution_fp,
                        &f.resolution_fp,
                        &f.parse_status,
                        &f.resolution_completeness,
                        &f.parsed_payload,
                    );
                    f.resolved_payload_blake3 = compute_framed_blob_blake3(
                        b"RESOLVED",
                        &f.rel_path,
                        &f.partition,
                        &f.content_blake3,
                        &f.body_fp,
                        &f.file_resolution_fp,
                        &f.resolution_fp,
                        &f.parse_status,
                        &f.resolution_completeness,
                        &f.resolved_payload,
                    );
                }
                let mut db = IrCacheDb::open_or_create(layout, IrCacheLimits::default(), guard).unwrap();
                db.write_snapshot_v3_with_stats(&snap, guard).unwrap();
            };

        let setup_v4 = |ws: &Path, graphs: &Path| {
            fs::create_dir_all(ws.join("pkg")).unwrap();
            fs::write(ws.join("go.mod"), b"module example.com/v2v3\n\ngo 1.22\n").unwrap();
            fs::write(ws.join("pkg/item.go"), b"package pkg\ntype Item struct{}\n").unwrap();
            fs::write(
                ws.join("main.go"),
                b"// leading comment\n// another comment\n\npackage main\nimport \"example.com/v2v3/pkg\"\ntype Store interface { Put() }\ntype MemStore struct{}\nfunc (MemStore) Put() {}\nvar _ Store = new(MemStore)\nvar a, b, c, d = []int{0}, []int{0}, []int{0}, []int{0}\nfunc main() {\n\t_ = new(pkg.Item)\n\t_ = new(a[[new(b[[new(c[[new(d[[new(pkg.Item)]int])]int])]int])]int])\n}\n",
            )
            .unwrap();
            let scan_opts = ScanOptions {
                enabled_langs_mask: LANG_MASK_GO,
                ..ScanOptions::default()
            };
            let snap = scan_workspace_worktree_with_options(ws, &ScanHooks::default(), scan_opts).unwrap();
            let p1 = GraphPublisher::publish_worktree_with_full_options(
                ws,
                graphs,
                &PublishOptions::default(),
                &mut PublishHooks::default(),
                scan_opts,
                CachePolicy::Enabled,
                IrCacheLimits::default(),
                CommunityPolicy::default(),
            )
            .unwrap();
            assert_eq!(p1.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
            assert_eq!(p1.cache_stats.write_status, CacheWriteStatus::Written);
            let layout = GraphPublisher::layout_for_worktree(ws, graphs).unwrap();
            let compat = IrCacheCompatKey::current_for_worktree(
                &layout.worktree_id,
                LANG_MASK_GO,
                RESOLUTION_PROFILE_ID_V1,
            );
            (snap, layout, compat)
        };

        // 1. Valid historical unframed v1 payload with non-empty interface_assertions -> IncompatibleReset(1)
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            let (scan, layout, compat) = setup_v4(&ws, &graphs);
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard).unwrap().unwrap();
            let mut snap = db.load_snapshot_v3().unwrap().unwrap();
            drop(db);
            let mut total_assertions = 0usize;
            for f in &mut snap.files {
                let (blob, cnt) = encode_hist_v1_unframed(f, &scan.sources[&f.rel_path]);
                total_assertions += cnt;
                f.parsed_payload = blob;
                f.resolved_payload = f.resolved_payload[12..].to_vec();
            }
            assert!(total_assertions > 0, "historical v1 fixture must carry non-empty interface_assertions");
            rewrite_db_with_recomputed_b3(&layout, &guard, snap);
            let (_, _, out, rst) = IrCache::load_and_hydrate(
                &layout, &guard, &compat, IrCacheLimits::default(), CachePolicy::Enabled,
            ).unwrap();
            assert_eq!(out, CacheLoadOutcome::IncompatibleReset);
            assert_eq!(rst, 1);
        }

        // 2. Valid historical framed (2, 2) v2 payload with non-empty interface_assertions -> IncompatibleReset(1)
        //    -> rebuild/persist (4, 4) -> Hit(0) + P07 span + hydrated update == cold build
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            let (scan, layout, compat) = setup_v4(&ws, &graphs);
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard).unwrap().unwrap();
            let mut snap = db.load_snapshot_v3().unwrap().unwrap();
            drop(db);

            let mut total_assertions = 0usize;
            for f in &mut snap.files {
                let (blob, cnt) = encode_hist_v2_framed(f, &scan.sources[&f.rel_path], None);
                total_assertions += cnt;
                f.parsed_payload = blob;
                f.resolved_payload[8..12].copy_from_slice(&2u32.to_le_bytes());
            }
            assert!(total_assertions > 0, "historical v2 fixture must carry non-empty interface_assertions");
            rewrite_db_with_recomputed_b3(&layout, &guard, snap);

            let (b_opt, _, out, rst) = IrCache::load_and_hydrate(
                &layout, &guard, &compat, IrCacheLimits::default(), CachePolicy::Enabled,
            ).unwrap();
            assert!(b_opt.is_none());
            assert_eq!(out, CacheLoadOutcome::IncompatibleReset);
            assert_eq!(rst, 1);

            drop(guard);
            drop(lock);
            fs::write(ws.join("pkg/item.go"), b"package pkg\n// rebuild v4\ntype Item struct{}\n").unwrap();
            let scan_opts = ScanOptions { enabled_langs_mask: LANG_MASK_GO, ..ScanOptions::default() };
            let p2 = GraphPublisher::publish_worktree_with_full_options(
                &ws, &graphs, &PublishOptions::default(), &mut PublishHooks::default(),
                scan_opts, CachePolicy::Enabled, IrCacheLimits::default(), CommunityPolicy::default(),
            ).unwrap();
            assert_eq!(p2.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
            assert_eq!(p2.cache_stats.write_status, CacheWriteStatus::Written);

            let mut lock2 = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard2 = lock2.acquire().unwrap();
            let (hyd_opt, _, hit_out, hit_rst) = IrCache::load_and_hydrate(
                &layout, &guard2, &compat, IrCacheLimits::default(), CachePolicy::Enabled,
            ).unwrap();
            assert_eq!(hit_out, CacheLoadOutcome::Hit);
            assert_eq!(hit_rst, 0);
            let mut hyd = hyd_opt.unwrap();
            let main_mod = hyd
                .graph()
                .nodes
                .get("main.go::<module>#module")
                .unwrap();
            assert_eq!(main_mod.start_line, 4);
            assert_eq!(main_mod.end_line, 4);
            let new_main = b"package main\nimport \"example.com/v2v3/pkg\"\nfunc new(x int) int { return x }\nfunc main() { _ = new(1); _ = pkg.Item{} }\n".to_vec();
            fs::write(ws.join("main.go"), &new_main).unwrap();
            hyd.apply_changes(
                &BTreeMap::from([("main.go".to_string(), new_main)]),
                &BTreeSet::new(),
                &BTreeMap::new(),
                &BTreeSet::new(),
            ).unwrap();
            let cold = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
            assert_eq!(hyd.graph(), cold.graph());
        }

        // 2b. Valid historical framed (3, 3) v3 payload (with 5-field assertions & BranchExpansionBoundHit) -> IncompatibleReset(1)
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            let (scan, layout, compat) = setup_v4(&ws, &graphs);
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard).unwrap().unwrap();
            let mut snap = db.load_snapshot_v3().unwrap().unwrap();
            drop(db);

            let mut total_assertions = 0usize;
            let mut total_bound_hits = 0usize;
            for f in &mut snap.files {
                let (blob, cnt, hits) = encode_hist_v3_framed(f, &scan.sources[&f.rel_path], None, false);
                total_assertions += cnt;
                total_bound_hits += hits;
                f.parsed_payload = blob;
                f.resolved_payload[8..12].copy_from_slice(&3u32.to_le_bytes());
            }
            assert!(total_assertions > 0, "historical v3 fixture must carry non-empty interface_assertions");
            assert!(total_bound_hits > 0, "historical v3 fixture must carry BranchExpansionBoundHit");
            rewrite_db_with_recomputed_b3(&layout, &guard, snap);

            let (b_opt, _, out, rst) = IrCache::load_and_hydrate(
                &layout, &guard, &compat, IrCacheLimits::default(), CachePolicy::Enabled,
            ).unwrap();
            assert!(b_opt.is_none());
            assert_eq!(out, CacheLoadOutcome::IncompatibleReset);
            assert_eq!(rst, 1);
        }

        // 3. Corrupted v1 unframed payload -> CorruptReset(1)
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            let (scan, layout, compat) = setup_v4(&ws, &graphs);
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard).unwrap().unwrap();
            let mut snap = db.load_snapshot_v3().unwrap().unwrap();
            drop(db);
            for (idx, f) in snap.files.iter_mut().enumerate() {
                let (mut blob, _) = encode_hist_v1_unframed(f, &scan.sources[&f.rel_path]);
                if idx == 0 {
                    blob.truncate(20);
                }
                f.parsed_payload = blob;
                f.resolved_payload = f.resolved_payload[12..].to_vec();
            }
            rewrite_db_with_recomputed_b3(&layout, &guard, snap);
            let (_, _, out, rst) = IrCache::load_and_hydrate(
                &layout, &guard, &compat, IrCacheLimits::default(), CachePolicy::Enabled,
            ).unwrap();
            assert_eq!(out, CacheLoadOutcome::CorruptReset);
            assert_eq!(rst, 1);
        }

        // 4. Corrupt v2 rkyv body (valid (2, 2) header + recomputed SQLite BLAKE3) -> CorruptReset(1)
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            let (scan, layout, compat) = setup_v4(&ws, &graphs);
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard).unwrap().unwrap();
            let mut snap = db.load_snapshot_v3().unwrap().unwrap();
            drop(db);
            let f = &mut snap.files[0];
            let (mut blob, _) = encode_hist_v2_framed(f, &scan.sources[&f.rel_path], None);
            blob.truncate(20);
            f.parsed_payload = blob;
            f.resolved_payload[8..12].copy_from_slice(&2u32.to_le_bytes());
            rewrite_db_with_recomputed_b3(&layout, &guard, snap);
            let (_, _, out, rst) = IrCache::load_and_hydrate(
                &layout, &guard, &compat, IrCacheLimits::default(), CachePolicy::Enabled,
            ).unwrap();
            assert_eq!(out, CacheLoadOutcome::CorruptReset);
            assert_eq!(rst, 1);
        }

        // 5. Mismatched internal v2 metadata (rel_path mismatch + recomputed BLAKE3) -> CorruptReset(1)
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            let (scan, layout, compat) = setup_v4(&ws, &graphs);
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard).unwrap().unwrap();
            let mut snap = db.load_snapshot_v3().unwrap().unwrap();
            drop(db);
            let f = &mut snap.files[0];
            let (blob, _) = encode_hist_v2_framed(f, &scan.sources[&f.rel_path], Some("tampered/other.go"));
            f.parsed_payload = blob;
            f.resolved_payload[8..12].copy_from_slice(&2u32.to_le_bytes());
            rewrite_db_with_recomputed_b3(&layout, &guard, snap);
            let (_, _, out, rst) = IrCache::load_and_hydrate(
                &layout, &guard, &compat, IrCacheLimits::default(), CachePolicy::Enabled,
            ).unwrap();
            assert_eq!(out, CacheLoadOutcome::CorruptReset);
            assert_eq!(rst, 1);
        }

        // 5b. Corrupt v3 rkyv body, mismatched v3 metadata, and unbalanced v3 markers -> CorruptReset(1)
        for mode in ["corrupt_body", "mismatch_rel", "unbalanced_marker", "mixed_3_4"] {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            let (scan, layout, compat) = setup_v4(&ws, &graphs);
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard).unwrap().unwrap();
            let mut snap = db.load_snapshot_v3().unwrap().unwrap();
            drop(db);
            for f in &mut snap.files {
                if f.rel_path == "main.go" {
                    let (mut blob, _, _) = encode_hist_v3_framed(
                        f,
                        &scan.sources[&f.rel_path],
                        if mode == "mismatch_rel" { Some("tampered/other.go") } else { None },
                        mode == "unbalanced_marker",
                    );
                    if mode == "corrupt_body" {
                        blob.truncate(20);
                    }
                    f.parsed_payload = blob;
                    if mode != "mixed_3_4" {
                        f.resolved_payload[8..12].copy_from_slice(&3u32.to_le_bytes());
                    }
                }
            }
            rewrite_db_with_recomputed_b3(&layout, &guard, snap);
            let (_, _, out, rst) = IrCache::load_and_hydrate(
                &layout, &guard, &compat, IrCacheLimits::default(), CachePolicy::Enabled,
            ).unwrap();
            assert_eq!(out, CacheLoadOutcome::CorruptReset, "v3 mode {mode}");
            assert_eq!(rst, 1, "v3 mode {mode}");
        }

        // 6. Mixed (2, 4) headers -> CorruptReset(1)
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            let (scan, layout, compat) = setup_v4(&ws, &graphs);
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard).unwrap().unwrap();
            let mut snap = db.load_snapshot_v3().unwrap().unwrap();
            drop(db);
            let f = &mut snap.files[0];
            let (blob, _) = encode_hist_v2_framed(f, &scan.sources[&f.rel_path], None);
            f.parsed_payload = blob;
            rewrite_db_with_recomputed_b3(&layout, &guard, snap);
            let (_, _, out, rst) = IrCache::load_and_hydrate(
                &layout, &guard, &compat, IrCacheLimits::default(), CachePolicy::Enabled,
            ).unwrap();
            assert_eq!(out, CacheLoadOutcome::CorruptReset);
            assert_eq!(rst, 1);
        }

        // 7. Over-cap framed payload -> CapExceededBypass(0)
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            let (_, layout, compat) = setup_v4(&ws, &graphs);
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let tiny_limits = IrCacheLimits {
                max_blob_bytes: 64,
                max_total_hydrated_bytes: 128,
                ..IrCacheLimits::default()
            };
            let (_, _, out, rst) = IrCache::load_and_hydrate(
                &layout, &guard, &compat, tiny_limits, CachePolicy::Enabled,
            ).unwrap();
            assert_eq!(out, CacheLoadOutcome::CapExceededBypass);
            assert_eq!(rst, 0);
        }

        // 8. Crafted valid-rkyv v4 payload with unbalanced branch markers -> CorruptReset(1)
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            let (scan, layout, compat) = setup_v4(&ws, &graphs);
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard).unwrap().unwrap();
            let mut snap = db.load_snapshot_v3().unwrap().unwrap();
            drop(db);
            for f in &mut snap.files {
                if f.rel_path == "main.go" {
                    f.parsed_payload = test_build_v4_unbalanced_marker_parsed_payload(
                        &scan.sources,
                        &scan.manifests,
                        &f.rel_path,
                    );
                }
            }
            rewrite_db_with_recomputed_b3(&layout, &guard, snap);
            let (_, _, out, rst) = IrCache::load_and_hydrate(
                &layout, &guard, &compat, IrCacheLimits::default(), CachePolicy::Enabled,
            ).unwrap();
            assert_eq!(out, CacheLoadOutcome::CorruptReset);
            assert_eq!(rst, 1);
        }

        // 9. Crafted valid-rkyv v4 payload with invalid package_line_span -> CorruptReset(1)
        for bad_span in [Some((0, 0)), Some((5, 2))] {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            let (scan, layout, compat) = setup_v4(&ws, &graphs);
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard).unwrap().unwrap();
            let mut snap = db.load_snapshot_v3().unwrap().unwrap();
            drop(db);
            for f in &mut snap.files {
                if f.rel_path == "main.go" {
                    f.parsed_payload = test_build_v4_invalid_package_span_parsed_payload(
                        &scan.sources,
                        &scan.manifests,
                        &f.rel_path,
                        bad_span,
                    );
                }
            }
            rewrite_db_with_recomputed_b3(&layout, &guard, snap);
            let (_, _, out, rst) = IrCache::load_and_hydrate(
                &layout, &guard, &compat, IrCacheLimits::default(), CachePolicy::Enabled,
            ).unwrap();
            assert_eq!(out, CacheLoadOutcome::CorruptReset);
            assert_eq!(rst, 1);
        }
    }

    #[test]
    fn ckpt2b1_p09_final_hydrated_manifest_and_provider_transitions() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        let mut mans = BTreeMap::from([
            ("go.work".to_string(), b"go 1.22\nuse ./mod_a\nuse ./shared_orig\nreplace example.com/shared => ./shared_a\n".to_vec()),
            ("mod_a/go.mod".to_string(), b"module example.com/mod_a\n".to_vec()),
            ("shared_orig/go.mod".to_string(), b"module example.com/shared\n".to_vec()),
            ("shared_a/go.mod".to_string(), b"module example.com/shared\n".to_vec()),
            ("shared_a/nested_sub/go.mod".to_string(), b"module example.com/nested\n".to_vec()),
        ]);
        let mut srcs = BTreeMap::from([
            ("mod_a/a.go".to_string(), b"package a\nimport \"example.com/shared/nested_sub\"\nfunc A() { nested_sub.N() }\n".to_vec()),
            ("shared_orig/nested_sub/o.go".to_string(), b"package nested_sub\nfunc N() {}\n".to_vec()),
            ("shared_a/nested_sub/n.go".to_string(), b"package nested_sub\nfunc N() {}\n".to_vec()),
        ]);
        for (rel, bytes) in srcs.iter().chain(mans.iter()) {
            let p = ws.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, bytes).unwrap();
        }
        let scan_opts = ScanOptions { enabled_langs_mask: LANG_MASK_GO, ..ScanOptions::default() };
        let p1 = GraphPublisher::publish_worktree_with_full_options(
            &ws, &graphs, &PublishOptions::default(), &mut PublishHooks::default(),
            scan_opts, CachePolicy::Enabled, IrCacheLimits::default(), CommunityPolicy::default(),
        ).unwrap();
        assert_eq!(p1.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);

        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
        let compat = IrCacheCompatKey::current_for_worktree(&layout.worktree_id, LANG_MASK_GO, RESOLUTION_PROFILE_ID_V1);
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        let (hyd_opt, _, out, _) = IrCache::load_and_hydrate(
            &layout, &guard, &compat, IrCacheLimits::default(), CachePolicy::Enabled,
        ).unwrap();
        assert_eq!(out, CacheLoadOutcome::Hit);
        let mut hyd = hyd_opt.unwrap();

        // 1. Delete nested go.mod on hydrated builder -> shared_a/nested_sub/n.go becomes owned & resolves
        mans.remove("shared_a/nested_sub/go.mod");
        hyd.apply_changes(
            &BTreeMap::new(),
            &BTreeSet::new(),
            &BTreeMap::new(),
            &BTreeSet::from(["shared_a/nested_sub/go.mod".to_string()]),
        ).unwrap();
        assert_eq!(hyd.graph(), WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &mans).unwrap().graph());

        // 2. Remove replace in go.work -> resolves to shared_orig/nested_sub/o.go
        let next_work = b"go 1.22\nuse ./mod_a\nuse ./shared_orig\n".to_vec();
        mans.insert("go.work".to_string(), next_work.clone());
        hyd.apply_changes(
            &BTreeMap::new(),
            &BTreeSet::new(),
            &BTreeMap::from([("go.work".to_string(), next_work)]),
            &BTreeSet::new(),
        ).unwrap();
        assert_eq!(hyd.graph(), WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &mans).unwrap().graph());

        // 3. Remove provider shared_orig/nested_sub/o.go -> ExternalOrMissing
        srcs.remove("shared_orig/nested_sub/o.go");
        hyd.apply_changes(
            &BTreeMap::new(),
            &BTreeSet::from(["shared_orig/nested_sub/o.go".to_string()]),
            &BTreeMap::new(),
            &BTreeSet::new(),
        ).unwrap();
        assert_eq!(hyd.graph(), WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &mans).unwrap().graph());
    }

    #[test]
    fn ckpt2b1_p02_go_v4_v5_and_community_state_compat_controls() {
        use crate::go_ir::go_native_config_observation_tests::{
            test_build_v5_invalid_package_span_parsed_payload,
            test_build_v5_unbalanced_marker_parsed_payload,
        };
        use crate::leiden::{project_graph_ir, W_SEM, W_STRUCT};

        let rewrite_db_b3 =
            |layout: &GraphWorktreeLayout,
             guard: &WorktreeCacheBuildLock,
             mut snap: IrCacheSnapshotV3| {
                let _ = guard;
                let g = WorktreeCacheBuildLock::open(layout).unwrap();
                drop(g);
                for f in &mut snap.files {
                    f.parsed_payload_blake3 = compute_framed_blob_blake3(
                        b"PARSED",
                        &f.rel_path,
                        &f.partition,
                        &f.content_blake3,
                        &f.body_fp,
                        &f.file_resolution_fp,
                        &f.resolution_fp,
                        &f.parse_status,
                        &f.resolution_completeness,
                        &f.parsed_payload,
                    );
                    f.resolved_payload_blake3 = compute_framed_blob_blake3(
                        b"RESOLVED",
                        &f.rel_path,
                        &f.partition,
                        &f.content_blake3,
                        &f.body_fp,
                        &f.file_resolution_fp,
                        &f.resolution_fp,
                        &f.parse_status,
                        &f.resolution_completeness,
                        &f.resolved_payload,
                    );
                }
                let mut l2 = WorktreeCacheBuildLock::open(layout).unwrap();
                let g2 = l2.acquire().unwrap();
                let mut db = IrCacheDb::open_or_create(layout, IrCacheLimits::default(), &g2).unwrap();
                db.write_snapshot_v3_with_stats(&snap, &g2).unwrap();
            };
        let _ = rewrite_db_b3;

        // 1. Valid framed Go v4 (4, 4) -> IncompatibleReset(1); corrupt v4 & v5 -> CorruptReset(1)
        let setup_v5_go = |ws: &Path, graphs: &Path| {
            fs::create_dir_all(ws.join("pkg")).unwrap();
            fs::write(ws.join("go.mod"), b"module example.com/v5\n\ngo 1.22\n").unwrap();
            fs::write(ws.join("pkg/types.go"), b"package pkg\ntype Engine struct { Id int }\n").unwrap();
            fs::write(ws.join("pkg/methods.go"), b"package pkg\nfunc (e *Engine) Run() int { return e.Id }\n").unwrap();
            let scan_opts = ScanOptions {
                enabled_langs_mask: LANG_MASK_GO,
                ..ScanOptions::default()
            };
            let snap = scan_workspace_worktree_with_options(ws, &ScanHooks::default(), scan_opts).unwrap();
            let p1 = GraphPublisher::publish_worktree_with_full_options(
                ws,
                graphs,
                &PublishOptions::default(),
                &mut PublishHooks::default(),
                scan_opts,
                CachePolicy::Enabled,
                IrCacheLimits::default(),
                CommunityPolicy::default(),
            )
            .unwrap();
            assert_eq!(p1.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
            let layout = GraphPublisher::layout_for_worktree(ws, graphs).unwrap();
            let compat = IrCacheCompatKey::current_for_worktree(
                &layout.worktree_id,
                LANG_MASK_GO,
                RESOLUTION_PROFILE_ID_V1,
            );
            (snap, layout, compat)
        };

        // Valid v4 (re-tagged from v5 since inner DTO layout is identical) -> IncompatibleReset(1)
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            let (_scan, layout, compat) = setup_v5_go(&ws, &graphs);
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard).unwrap().unwrap();
            let mut snap = db.load_snapshot_v3().unwrap().unwrap();
            drop(db);
            for f in &mut snap.files {
                f.parsed_payload[8..12].copy_from_slice(&4u32.to_le_bytes());
                f.resolved_payload[8..12].copy_from_slice(&4u32.to_le_bytes());
                f.parsed_payload_blake3 = compute_framed_blob_blake3(
                    b"PARSED", &f.rel_path, &f.partition, &f.content_blake3, &f.body_fp,
                    &f.file_resolution_fp, &f.resolution_fp, &f.parse_status, &f.resolution_completeness, &f.parsed_payload,
                );
                f.resolved_payload_blake3 = compute_framed_blob_blake3(
                    b"RESOLVED", &f.rel_path, &f.partition, &f.content_blake3, &f.body_fp,
                    &f.file_resolution_fp, &f.resolution_fp, &f.parse_status, &f.resolution_completeness, &f.resolved_payload,
                );
            }
            let mut db2 = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db2.write_snapshot_v3_with_stats(&snap, &guard).unwrap();
            drop(db2);
            let (b_opt, _, out, rst) = IrCache::load_and_hydrate(
                &layout, &guard, &compat, IrCacheLimits::default(), CachePolicy::Enabled,
            ).unwrap();
            assert!(b_opt.is_none());
            assert_eq!(out, CacheLoadOutcome::IncompatibleReset);
            assert_eq!(rst, 1);
        }

        // Mixed (4, 5) header, v5 unbalanced marker, v5 invalid package span -> CorruptReset(1)
        for mode in ["mixed_4_5", "v5_unbalanced", "v5_bad_span"] {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            let (scan, layout, compat) = setup_v5_go(&ws, &graphs);
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard).unwrap().unwrap();
            let mut snap = db.load_snapshot_v3().unwrap().unwrap();
            drop(db);
            for f in &mut snap.files {
                if f.rel_path == "pkg/methods.go" {
                    if mode == "mixed_4_5" {
                        f.parsed_payload[8..12].copy_from_slice(&4u32.to_le_bytes());
                    } else if mode == "v5_unbalanced" {
                        f.parsed_payload = test_build_v5_unbalanced_marker_parsed_payload(
                            &scan.sources, &scan.manifests, &f.rel_path,
                        );
                    } else {
                        f.parsed_payload = test_build_v5_invalid_package_span_parsed_payload(
                            &scan.sources, &scan.manifests, &f.rel_path, Some((0, 0)),
                        );
                    }
                    f.parsed_payload_blake3 = compute_framed_blob_blake3(
                        b"PARSED", &f.rel_path, &f.partition, &f.content_blake3, &f.body_fp,
                        &f.file_resolution_fp, &f.resolution_fp, &f.parse_status, &f.resolution_completeness, &f.parsed_payload,
                    );
                }
            }
            let mut db2 = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db2.write_snapshot_v3_with_stats(&snap, &guard).unwrap();
            drop(db2);
            let (_, _, out, rst) = IrCache::load_and_hydrate(
                &layout, &guard, &compat, IrCacheLimits::default(), CachePolicy::Enabled,
            ).unwrap();
            assert_eq!(out, CacheLoadOutcome::CorruptReset, "mode {mode}");
            assert_eq!(rst, 1, "mode {mode}");
        }

        // 2. Genuine v5 hydration + community state version discrimination + unframed V1 rejection on Go
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            let (_scan, layout, compat) = setup_v5_go(&ws, &graphs);
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let (hyd_opt, comm_opt, out, rst) = IrCache::load_and_hydrate(
                &layout, &guard, &compat, IrCacheLimits::default(), CachePolicy::Enabled,
            ).unwrap();
            assert_eq!(out, CacheLoadOutcome::Hit);
            assert_eq!(rst, 0);
            let hyd = hyd_opt.unwrap();
            let comm = comm_opt.expect("genuine v5 community state must hydrate");
            let cold = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
            assert_eq!(hyd.graph(), cold.graph());
            assert_eq!(project_graph_ir(hyd.graph()).unwrap(), project_graph_ir(cold.graph()).unwrap());
            assert_eq!(
                detect_communities(hyd.graph(), &LeidenConfig::default()).unwrap(),
                detect_communities(cold.graph(), &LeidenConfig::default()).unwrap()
            );

            // Check reparenting edge exists in hydrated graph projection
            let (keys, g, _) = project_graph_ir(hyd.graph()).unwrap();
            let idx: BTreeMap<&str, usize> = keys.iter().enumerate().map(|(i, k)| (k.as_str(), i)).collect();
            let eng = idx["pkg/types.go::Engine#struct"];
            let run = idx["pkg/methods.go::Engine.Run#method"];
            assert!(g.edges_undirected.contains(&(eng.min(run), eng.max(run), W_STRUCT)));

            // Rewrite community_state_blob with (a) unknown framed version 99, (b) unframed V1 DTO on Go
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard).unwrap().unwrap();
            let mut snap = db.load_snapshot_v3().unwrap().unwrap();
            drop(db);

            // (a) Unknown framed community version 99 -> IR Hit, comm None
            let mut bad_ver_blob = snap.meta.legacy.community_state_blob.clone().unwrap();
            bad_ver_blob[8..12].copy_from_slice(&99u32.to_le_bytes());
            snap.meta.legacy.community_state_blake3 =
                compute_community_state_blake3(&compat.worktree_id, &bad_ver_blob);
            snap.meta.legacy.community_state_blob = Some(bad_ver_blob);
            let mut db2 = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db2.write_snapshot_v3_with_stats(&snap, &guard).unwrap();
            drop(db2);
            let (h2, c2, o2, _) = IrCache::load_and_hydrate(
                &layout, &guard, &compat, IrCacheLimits::default(), CachePolicy::Enabled,
            ).unwrap();
            assert!(h2.is_some());
            assert_eq!(o2, CacheLoadOutcome::Hit);
            assert!(c2.is_none(), "unknown framed community version must be discarded");

            // (b) Unframed historical V1 community state on Go worktree -> IR Hit, comm None
            let v1_go = CommunityCacheStateV1LegacyDto {
                baseline_node_keys: comm.baseline_node_keys,
                baseline_semantic_edges: comm.baseline_semantic_edges,
                baseline_node_communities: comm.baseline_node_communities,
            };
            let v1_bytes = encode_rkyv(&v1_go).unwrap();
            snap.meta.legacy.community_state_blake3 =
                compute_community_state_blake3(&compat.worktree_id, &v1_bytes);
            snap.meta.legacy.community_state_blob = Some(v1_bytes);
            let mut db3 = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db3.write_snapshot_v3_with_stats(&snap, &guard).unwrap();
            drop(db3);
            let (h3, c3, o3, _) = IrCache::load_and_hydrate(
                &layout, &guard, &compat, IrCacheLimits::default(), CachePolicy::Enabled,
            ).unwrap();
            assert!(h3.is_some());
            assert_eq!(o3, CacheLoadOutcome::Hit);
            assert!(c3.is_none(), "unframed historical V1 community state must NOT be reused for Go");
        }

        // 3. Go-free historical unframed V1 community_state_blob -> Hit + valid reuse + hysteresis preserved!
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws_py");
            let graphs = tmp.path().join("graphs_py");
            fs::create_dir_all(&ws).unwrap();
            fs::write(ws.join("a.py"), b"def f1():\n    return 1\ndef f2():\n    return f1()\n").unwrap();
            fs::write(ws.join("b.py"), b"from a import f1\ndef g():\n    return f1()\n").unwrap();
            let scan_opts = ScanOptions {
                enabled_langs_mask: enabled_tier1a_langs_mask(),
                ..ScanOptions::default()
            };
            let p1 = GraphPublisher::publish_worktree_with_full_options(
                &ws, &graphs, &PublishOptions::default(), &mut PublishHooks::default(),
                scan_opts, CachePolicy::Enabled, IrCacheLimits::default(), CommunityPolicy::default(),
            ).unwrap();
            assert_eq!(p1.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);

            let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
            let compat = IrCacheCompatKey::current_for_worktree(
                &layout.worktree_id, enabled_tier1a_langs_mask(), RESOLUTION_PROFILE_ID_V1,
            );
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard).unwrap().unwrap();
            let mut snap = db.load_snapshot_v3().unwrap().unwrap();
            drop(db);

            // Convert current V2 community state to unframed V1 legacy DTO
            let (_h, cur_comm, _, _) = IrCache::load_and_hydrate(
                &layout, &guard, &compat, IrCacheLimits::default(), CachePolicy::Enabled,
            ).unwrap();
            let cur_comm = cur_comm.unwrap();
            let v1_py = CommunityCacheStateV1LegacyDto {
                baseline_node_keys: cur_comm.baseline_node_keys,
                baseline_semantic_edges: cur_comm.baseline_semantic_edges,
                baseline_node_communities: cur_comm.baseline_node_communities,
            };
            let v1_bytes = encode_rkyv(&v1_py).unwrap();
            snap.meta.legacy.community_state_blake3 =
                compute_community_state_blake3(&compat.worktree_id, &v1_bytes);
            snap.meta.legacy.community_state_blob = Some(v1_bytes);
            let mut db2 = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db2.write_snapshot_v3_with_stats(&snap, &guard).unwrap();
            drop(db2);

            let (hyd_py, comm_py, out_py, rst_py) = IrCache::load_and_hydrate(
                &layout, &guard, &compat, IrCacheLimits::default(), CachePolicy::Enabled,
            ).unwrap();
            assert_eq!(out_py, CacheLoadOutcome::Hit);
            assert_eq!(rst_py, 0);
            let hyd_py = hyd_py.unwrap();
            let comm_py = comm_py.expect("Go-free unframed V1 community state must be reused");
            let dec = decide_or_recompute_communities(
                hyd_py.graph(), Some(&comm_py), CommunityPolicy::default(), &LeidenConfig::default(),
            ).unwrap();
            assert!(!dec.recomputed, "Go-free V1 community state must satisfy hysteresis reuse");
            // The warm publication below edits and republishes a Python file.
            #[cfg(all(feature = "compact-test-support", feature = "lang-python"))]
            {
                drop(guard);
                fs::write(ws.join("a.py"), b"def f1():\n    return 2\ndef f2():\n    return f1()\n").unwrap();
                let (result, trace) = crate::publish::observe_compact_publication_for_test(|| {
                    GraphPublisher::publish_worktree_with_full_options(
                        &ws, &graphs, &PublishOptions::default(), &mut PublishHooks::default(),
                        scan_opts, CachePolicy::Enabled, IrCacheLimits::default(), CommunityPolicy::default(),
                    ).unwrap()
                });
                assert!(trace.iter().any(|(phase, _)| *phase == "compact-publication-built"));
                assert_eq!(result.cache_stats.load_outcome, CacheLoadOutcome::Hit);
                assert_eq!(result.cache_stats.reset_count, 0);
                assert!(!result.cache_stats.community_recomputed);
                assert_eq!(result.cache_stats.write_status, crate::CacheWriteStatus::Written);
            }
            let _ = W_SEM;
        }
    }

    #[cfg(feature = "lang-java")]
    #[test]
    fn java_partition_hydration_mutation_incompatible_and_corrupt_reset() {
        let setup_java = |ws: &Path, graphs: &Path| {
            fs::create_dir_all(ws.join("src/main/java/app")).unwrap();
            fs::write(
                ws.join("src/main/java/app/Lib.java"),
                b"package app;\npublic class Lib { public void ping() {} }\n",
            )
            .unwrap();
            fs::write(
                ws.join("src/main/java/app/Main.java"),
                b"package app;\npublic class Main { public void run() { new Lib().ping(); } }\n",
            )
            .unwrap();
            let p1 = GraphPublisher::publish_worktree_with_full_options(
                ws,
                graphs,
                &PublishOptions::default(),
                &mut PublishHooks::default(),
                ScanOptions {
                    enabled_langs_mask: crate::scanner::LANG_MASK_JAVA,
                    ..ScanOptions::default()
                },
                CachePolicy::Enabled,
                IrCacheLimits::default(),
                CommunityPolicy::default(),
            )
            .unwrap();
            assert_eq!(p1.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
            let layout = GraphPublisher::layout_for_worktree(ws, graphs).unwrap();
            let compat = IrCacheCompatKey::current_for_worktree(
                &layout.worktree_id,
                crate::scanner::LANG_MASK_JAVA,
                RESOLUTION_PROFILE_ID_V1,
            );
            (layout, compat)
        };

        // 1. Hydrated builder + provider mutation == cold builder GraphIr
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            let (layout, compat) = setup_java(&ws, &graphs);
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let (hyd_opt, _, out, rst) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert_eq!(out, CacheLoadOutcome::Hit);
            assert_eq!(rst, 0);
            let mut hyd = hyd_opt.unwrap();

            let mutated_lib = b"package app;\npublic class Lib { private void ping() {} }\n";
            fs::write(ws.join("src/main/java/app/Lib.java"), mutated_lib).unwrap();
            let mut upd = BTreeMap::new();
            upd.insert("src/main/java/app/Lib.java".to_string(), mutated_lib.to_vec());
            let rep = hyd
                .apply_changes(&upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
                .unwrap();
            assert!(rep.reresolved_files.contains("src/main/java/app/Main.java"));

            let cold = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
            assert_eq!(hyd.graph(), cold.graph());
        }

        // 2. Incompatible JAVAIRV version (99) -> IncompatibleReset(1)
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            let (layout, compat) = setup_java(&ws, &graphs);
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
                .unwrap()
                .unwrap();
            let mut snap = db.load_snapshot_v3().unwrap().unwrap();
            drop(db);
            for f in &mut snap.files {
                f.parsed_payload[8..12].copy_from_slice(&99u32.to_le_bytes());
                f.resolved_payload[8..12].copy_from_slice(&99u32.to_le_bytes());
                f.parsed_payload_blake3 = compute_framed_blob_blake3(
                    b"PARSED",
                    &f.rel_path,
                    &f.partition,
                    &f.content_blake3,
                    &f.body_fp,
                    &f.file_resolution_fp,
                    &f.resolution_fp,
                    &f.parse_status,
                    &f.resolution_completeness,
                    &f.parsed_payload,
                );
                f.resolved_payload_blake3 = compute_framed_blob_blake3(
                    b"RESOLVED",
                    &f.rel_path,
                    &f.partition,
                    &f.content_blake3,
                    &f.body_fp,
                    &f.file_resolution_fp,
                    &f.resolution_fp,
                    &f.parse_status,
                    &f.resolution_completeness,
                    &f.resolved_payload,
                );
            }
            let mut db2 = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db2.write_snapshot_v3_with_stats(&snap, &guard).unwrap();
            drop(db2);
            let (b_opt, _, out, rst) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert!(b_opt.is_none());
            assert_eq!(out, CacheLoadOutcome::IncompatibleReset);
            assert_eq!(rst, 1);
        }

        // 3. Corrupt inner rkyv bytes with valid JAVAIRV header -> CorruptReset(1)
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            let (layout, compat) = setup_java(&ws, &graphs);
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
                .unwrap()
                .unwrap();
            let mut snap = db.load_snapshot_v3().unwrap().unwrap();
            drop(db);
            if let Some(f) = snap.files.first_mut() {
                for b in &mut f.parsed_payload[12..] {
                    *b ^= 0xff;
                }
                f.parsed_payload_blake3 = compute_framed_blob_blake3(
                    b"PARSED",
                    &f.rel_path,
                    &f.partition,
                    &f.content_blake3,
                    &f.body_fp,
                    &f.file_resolution_fp,
                    &f.resolution_fp,
                    &f.parse_status,
                    &f.resolution_completeness,
                    &f.parsed_payload,
                );
            }
            let mut db2 = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db2.write_snapshot_v3_with_stats(&snap, &guard).unwrap();
            drop(db2);
            let (b_opt, _, out, rst) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert!(b_opt.is_none());
            assert_eq!(out, CacheLoadOutcome::CorruptReset);
            assert_eq!(rst, 1);
        }
    }

    #[cfg(feature = "lang-csharp")]
    #[test]
    fn csharp_partition_hydration_mutation_incompatible_and_corrupt_reset() {
        let setup_cs = |ws: &Path, graphs: &Path| {
            fs::write(
                ws.join("App.csproj"),
                b"<Project Sdk=\"Microsoft.NET.Sdk\">\n  <PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>\n</Project>\n",
            )
            .unwrap();
            fs::write(
                ws.join("Lib.cs"),
                br#"namespace App;
public class BaseT<T> {}
public class Lib {
    static Lib() {}
    public Lib() {}
    public void Ping() {}
    public void Pick(int x) {}
    public void Pick(long x) {}
}
public interface IAct { void Act(); }
public class Impl : IAct { void IAct.Act() {} }
public partial class Box<T> { public void A() { B(); } }
public partial class Box<U> { public void B() {} }
public partial class Coll { public void M(ref int x) {} }
public partial class Coll { public void M(out int x) { x = 0; } }
"#,
            )
            .unwrap();
            fs::write(
                ws.join("Types.cs"),
                b"namespace A { public class Item {} }\nnamespace B { public class Item {} }\nnamespace App { public class Callee { public void Take(A.Item x) {} } }\n",
            )
            .unwrap();
            fs::write(
                ws.join("Main.cs"),
                br#"using A;
using B;
namespace App;
public class Main {
    public void Run(Callee c, B.Item bi, Impl imp, Coll co) {
        new Lib().Ping();
        new Lib().Pick(1L);
        c.Take(bi);
        int k = 1;
        co.M(ref k);
    }
}
"#,
            )
            .unwrap();
            let p1 = GraphPublisher::publish_worktree_with_full_options(
                ws,
                graphs,
                &PublishOptions::default(),
                &mut PublishHooks::default(),
                ScanOptions {
                    enabled_langs_mask: crate::scanner::LANG_MASK_CSHARP,
                    ..ScanOptions::default()
                },
                CachePolicy::Enabled,
                IrCacheLimits::default(),
                CommunityPolicy::default(),
            )
            .unwrap();
            assert_eq!(p1.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
            let layout = GraphPublisher::layout_for_worktree(ws, graphs).unwrap();
            let compat = IrCacheCompatKey::current_for_worktree(
                &layout.worktree_id,
                crate::scanner::LANG_MASK_CSHARP,
                RESOLUTION_PROFILE_ID_V1,
            );
            (layout, compat)
        };

        // 1. Hydrated builder executes EXACT 0 C# parses + 5-way equality + post-hydration R02-R04 controls
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            fs::create_dir_all(&ws).unwrap();
            let (layout, compat) = setup_cs(&ws, &graphs);

            let cold_before = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();

            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            crate::csharp_lang::reset_csharp_thread_parse_stats();
            let (hyd_opt, _, out, rst) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert_eq!(
                crate::csharp_lang::csharp_thread_parse_stats().file_parse_calls,
                0,
                "CSIRV v2 hydration must execute 0 C# tree-sitter parses"
            );
            assert_eq!(out, CacheLoadOutcome::Hit);
            assert_eq!(rst, 0);
            let mut hyd = hyd_opt.unwrap();
            assert_eq!(hyd.graph(), cold_before.graph(), "Cold == Cache-Hydrated");

            // Mutate Lib.cs: make Ping private so hydrated resolver re-resolves Main.cs using preserved metadata!
            let mutated_lib = br#"namespace App;
public class BaseT<T> {}
public class Lib {
    static Lib() {}
    public Lib() {}
    private void Ping() {}
    public void Pick(int x) {}
    public void Pick(long x) {}
}
public interface IAct { void Act(); }
public class Impl : IAct { void IAct.Act() {} }
public partial class Box<T> { public void A() { B(); } }
public partial class Box<U> { public void B() {} }
public partial class Coll { public void M(ref int x) {} }
public partial class Coll { public void M(out int x) { x = 0; } }
"#;
            fs::write(ws.join("Lib.cs"), mutated_lib).unwrap();
            let mut upd = BTreeMap::new();
            upd.insert("Lib.cs".to_string(), mutated_lib.to_vec());
            let rep = hyd
                .apply_changes(&upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
                .unwrap();
            assert!(rep.reresolved_files.contains("Main.cs"));

            let mut inc_from_cold = cold_before;
            inc_from_cold
                .apply_changes(&upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
                .unwrap();
            let fresh_cold = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();

            assert_eq!(hyd.graph(), fresh_cold.graph(), "Hydrated+Mutation == Fresh Cold");
            assert_eq!(inc_from_cold.graph(), fresh_cold.graph(), "Incremental == Fresh Cold");
            // Post-hydration R03-A/B/R04 assertions with exact canonical keys:
            // Pick(1L) -> Lib.Pick(long) (line 8), never Lib.Pick(int) (line 7); c.Take(bi), Coll.M(ref k), Box.B blocked.
            let hyd_ir = hyd.graph();
            let main_run = hyd_ir
                .nodes
                .keys()
                .find(|k| k.starts_with("Main.cs::App.Main.Run#method#"))
                .unwrap();
            let pick_long = hyd_ir
                .nodes
                .iter()
                .find(|(k, n)| k.starts_with("Lib.cs::App.Lib.Pick#method#") && n.start_line == 8)
                .map(|(k, _)| k.clone())
                .unwrap();
            let pick_int = hyd_ir
                .nodes
                .iter()
                .find(|(k, n)| k.starts_with("Lib.cs::App.Lib.Pick#method#") && n.start_line == 7)
                .map(|(k, _)| k.clone())
                .unwrap();
            assert!(hyd_ir.edges.iter().any(|e| {
                e.relation == crate::RelationKind::Calls && e.src == *main_run && e.dst == pick_long
            }));
            assert!(!hyd_ir.edges.iter().any(|e| {
                e.relation == crate::RelationKind::Calls && e.src == *main_run && e.dst == pick_int
            }));
            assert!(!hyd_ir.edges.iter().any(|e| {
                e.relation == crate::RelationKind::Calls
                    && (e.dst.starts_with("Types.cs::App.Callee.Take#")
                        || e.dst.starts_with("Lib.cs::App.Coll.M#")
                        || e.dst.starts_with("Lib.cs::App.Box`1.B#"))
            }));
        }

        // 2. Legacy CSIRV v1 payload (ver=1, arbitrary legacy bytes) -> IncompatibleReset(1) BEFORE rkyv decode
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            fs::create_dir_all(&ws).unwrap();
            let (layout, compat) = setup_cs(&ws, &graphs);
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
                .unwrap()
                .unwrap();
            let mut snap = db.load_snapshot_v3().unwrap().unwrap();
            drop(db);
            for f in &mut snap.files {
                let mut v1_p = b"CSIRV\0\0\0".to_vec();
                v1_p.extend_from_slice(&1u32.to_le_bytes());
                v1_p.extend_from_slice(b"legacy-v1-non-rkyv-bytes");
                let mut v1_r = b"CSIRV\0\0\0".to_vec();
                v1_r.extend_from_slice(&1u32.to_le_bytes());
                v1_r.extend_from_slice(b"legacy-v1-non-rkyv-bytes");
                f.parsed_payload = v1_p;
                f.resolved_payload = v1_r;
                f.parsed_payload_blake3 = compute_framed_blob_blake3(
                    b"PARSED",
                    &f.rel_path,
                    &f.partition,
                    &f.content_blake3,
                    &f.body_fp,
                    &f.file_resolution_fp,
                    &f.resolution_fp,
                    &f.parse_status,
                    &f.resolution_completeness,
                    &f.parsed_payload,
                );
                f.resolved_payload_blake3 = compute_framed_blob_blake3(
                    b"RESOLVED",
                    &f.rel_path,
                    &f.partition,
                    &f.content_blake3,
                    &f.body_fp,
                    &f.file_resolution_fp,
                    &f.resolution_fp,
                    &f.parse_status,
                    &f.resolution_completeness,
                    &f.resolved_payload,
                );
            }
            let mut db2 = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db2.write_snapshot_v3_with_stats(&snap, &guard).unwrap();
            drop(db2);
            let (b_opt, _, out, rst) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert!(b_opt.is_none());
            assert_eq!(out, CacheLoadOutcome::IncompatibleReset);
            assert_eq!(rst, 1);
        }

        // 3. Future CSIRV version (99) -> IncompatibleReset(1)
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            fs::create_dir_all(&ws).unwrap();
            let (layout, compat) = setup_cs(&ws, &graphs);
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
                .unwrap()
                .unwrap();
            let mut snap = db.load_snapshot_v3().unwrap().unwrap();
            drop(db);
            for f in &mut snap.files {
                f.parsed_payload[8..12].copy_from_slice(&99u32.to_le_bytes());
                f.resolved_payload[8..12].copy_from_slice(&99u32.to_le_bytes());
                f.parsed_payload_blake3 = compute_framed_blob_blake3(
                    b"PARSED",
                    &f.rel_path,
                    &f.partition,
                    &f.content_blake3,
                    &f.body_fp,
                    &f.file_resolution_fp,
                    &f.resolution_fp,
                    &f.parse_status,
                    &f.resolution_completeness,
                    &f.parsed_payload,
                );
                f.resolved_payload_blake3 = compute_framed_blob_blake3(
                    b"RESOLVED",
                    &f.rel_path,
                    &f.partition,
                    &f.content_blake3,
                    &f.body_fp,
                    &f.file_resolution_fp,
                    &f.resolution_fp,
                    &f.parse_status,
                    &f.resolution_completeness,
                    &f.resolved_payload,
                );
            }
            let mut db2 = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db2.write_snapshot_v3_with_stats(&snap, &guard).unwrap();
            drop(db2);
            let (b_opt, _, out, rst) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert!(b_opt.is_none());
            assert_eq!(out, CacheLoadOutcome::IncompatibleReset);
            assert_eq!(rst, 1);
        }

        // 4. Mixed CSIRV (v1 parsed, v2 resolved) -> CorruptReset(1)
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            fs::create_dir_all(&ws).unwrap();
            let (layout, compat) = setup_cs(&ws, &graphs);
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
                .unwrap()
                .unwrap();
            let mut snap = db.load_snapshot_v3().unwrap().unwrap();
            drop(db);
            if let Some(f) = snap.files.first_mut() {
                f.parsed_payload[8..12].copy_from_slice(&1u32.to_le_bytes());
                f.parsed_payload_blake3 = compute_framed_blob_blake3(
                    b"PARSED",
                    &f.rel_path,
                    &f.partition,
                    &f.content_blake3,
                    &f.body_fp,
                    &f.file_resolution_fp,
                    &f.resolution_fp,
                    &f.parse_status,
                    &f.resolution_completeness,
                    &f.parsed_payload,
                );
            }
            let mut db2 = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db2.write_snapshot_v3_with_stats(&snap, &guard).unwrap();
            drop(db2);
            let (b_opt, _, out, rst) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert!(b_opt.is_none());
            assert_eq!(out, CacheLoadOutcome::CorruptReset);
            assert_eq!(rst, 1);
        }

        // 5. Corrupt CSIRV v2 payload -> CorruptReset(1)
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            fs::create_dir_all(&ws).unwrap();
            let (layout, compat) = setup_cs(&ws, &graphs);
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
                .unwrap()
                .unwrap();
            let mut snap = db.load_snapshot_v3().unwrap().unwrap();
            drop(db);
            if let Some(f) = snap.files.first_mut() {
                for b in &mut f.parsed_payload[12..] {
                    *b ^= 0xff;
                }
                f.parsed_payload_blake3 = compute_framed_blob_blake3(
                    b"PARSED",
                    &f.rel_path,
                    &f.partition,
                    &f.content_blake3,
                    &f.body_fp,
                    &f.file_resolution_fp,
                    &f.resolution_fp,
                    &f.parse_status,
                    &f.resolution_completeness,
                    &f.parsed_payload,
                );
            }
            let mut db2 = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db2.write_snapshot_v3_with_stats(&snap, &guard).unwrap();
            drop(db2);
            let (b_opt, _, out, rst) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert!(b_opt.is_none());
            assert_eq!(out, CacheLoadOutcome::CorruptReset);
            assert_eq!(rst, 1);
        }

        // 6. Bad CSIRV magic bytes -> CorruptReset(1)
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            fs::create_dir_all(&ws).unwrap();
            let (layout, compat) = setup_cs(&ws, &graphs);
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
                .unwrap()
                .unwrap();
            let mut snap = db.load_snapshot_v3().unwrap().unwrap();
            drop(db);
            if let Some(f) = snap.files.first_mut() {
                f.parsed_payload[0..5].copy_from_slice(b"BADMG");
                f.parsed_payload_blake3 = compute_framed_blob_blake3(
                    b"PARSED",
                    &f.rel_path,
                    &f.partition,
                    &f.content_blake3,
                    &f.body_fp,
                    &f.file_resolution_fp,
                    &f.resolution_fp,
                    &f.parse_status,
                    &f.resolution_completeness,
                    &f.parsed_payload,
                );
            }
            let mut db2 = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db2.write_snapshot_v3_with_stats(&snap, &guard).unwrap();
            drop(db2);
            let (b_opt, _, out, rst) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert!(b_opt.is_none());
            assert_eq!(out, CacheLoadOutcome::CorruptReset);
            assert_eq!(rst, 1);
        }
    }

    #[cfg(feature = "lang-csharp")]
    #[test]
    fn csharp_residual_r02_r03_post_hydration_five_way_equality() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        fs::create_dir_all(ws.join("A")).unwrap();
        fs::create_dir_all(ws.join("B")).unwrap();
        fs::create_dir_all(ws.join("C")).unwrap();

        fs::write(
            ws.join("A/A.csproj"),
            b"<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><ProjectReference Include=\"../B/B.csproj\" /><ProjectReference Include=\"../C/C.csproj\" /></ItemGroup></Project>\n",
        )
        .unwrap();
        fs::write(ws.join("B/B.csproj"), b"<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n").unwrap();
        fs::write(ws.join("C/C.csproj"), b"<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n").unwrap();

        fs::write(
            ws.join("B/B.cs"),
            b"namespace N { public class Helper { public static void Go() {} } }\n",
        )
        .unwrap();
        fs::write(
            ws.join("C/C.cs"),
            b"namespace Other { public class Dummy {} }\n",
        )
        .unwrap();
        fs::write(
            ws.join("A/A.cs"),
            br#"using N;
namespace App;
public class BaseConv {
    public void PickC(char x) {}
    public void PickU(ulong x) {}
    public void LongU(long x) {}
    public void Neg(long x) {}
}
public class DerConv : BaseConv {
    public void PickC(int x) {}
    public void PickU(long x) {}
    public void LongU(ulong x) {}
    public void Neg(int x) {}
    public void Run(char ch, long lv) {
        Helper.Go();
        PickC(ch);
        PickU(4294967296U);
        LongU(lv);
        Neg(-2147483648);
        Neg(-1U);
    }
}
public class RelBlocked {
    public void Run() { MissingRel(); }
}
"#,
        )
        .unwrap();
        fs::write(
            ws.join("A/RelNs.cs"),
            b"namespace P {\n    using N;\n    public class Rel { public void Run() { Helper.Go(); } }\n}\n",
        )
        .unwrap();
        fs::write(
            ws.join("A/RelFs.cs"),
            b"namespace P;\nusing N;\npublic class RelFs { public void Run() { Helper.Go(); } }\n",
        )
        .unwrap();
        fs::write(
            ws.join("A/GlobFs.cs"),
            b"namespace P;\nusing global::N;\npublic class GlobFs { public void Run() { Helper.Go(); } }\n",
        )
        .unwrap();

        let p1 = GraphPublisher::publish_worktree_with_full_options(
            &ws,
            &graphs,
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            ScanOptions {
                enabled_langs_mask: crate::scanner::LANG_MASK_CSHARP,
                ..ScanOptions::default()
            },
            CachePolicy::Enabled,
            IrCacheLimits::default(),
            CommunityPolicy::default(),
        )
        .unwrap();
        assert_eq!(p1.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);

        let cold_before = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
        let compat = IrCacheCompatKey::current_for_worktree(
            &layout.worktree_id,
            crate::scanner::LANG_MASK_CSHARP,
            RESOLUTION_PROFILE_ID_V1,
        );
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        crate::csharp_lang::reset_csharp_thread_parse_stats();
        let (hyd_opt, _, out, rst) = IrCache::load_and_hydrate(
            &layout,
            &guard,
            &compat,
            IrCacheLimits::default(),
            CachePolicy::Enabled,
        )
        .unwrap();
        assert_eq!(out, CacheLoadOutcome::Hit);
        assert_eq!(rst, 0);
        assert_eq!(crate::csharp_lang::csharp_thread_parse_stats().file_parse_calls, 0);
        let mut hyd = hyd_opt.unwrap();
        assert_eq!(hyd.graph(), cold_before.graph(), "Cold == Cache-Hydrated");

        // Verify post-hydration R02 & R03 residual controls with exact physical canonical keys
        let ir0 = hyd.graph();
        let b_go = ir0.nodes.keys().find(|k| k.starts_with("B/B.cs::N.Helper.Go#method#")).unwrap().clone();
        let der_run = ir0.nodes.keys().find(|k| k.starts_with("A/A.cs::App.DerConv.Run#method#")).unwrap().clone();
        let der_pick_c = ir0.nodes.keys().find(|k| k.starts_with("A/A.cs::App.DerConv.PickC#method#")).unwrap().clone();
        let base_pick_u = ir0.nodes.keys().find(|k| k.starts_with("A/A.cs::App.BaseConv.PickU#method#")).unwrap().clone();
        let der_neg = ir0.nodes.keys().find(|k| k.starts_with("A/A.cs::App.DerConv.Neg#method#")).unwrap().clone();
        let base_long_u = ir0.nodes.keys().find(|k| k.starts_with("A/A.cs::App.BaseConv.LongU#method#")).unwrap().clone();
        let glob_run = ir0.nodes.keys().find(|k| k.starts_with("A/GlobFs.cs::P.GlobFs.Run#method#")).unwrap().clone();
        let rel_ns_run = ir0.nodes.keys().find(|k| k.starts_with("A/RelNs.cs::P.Rel.Run#method#")).unwrap().clone();
        let rel_fs_run = ir0.nodes.keys().find(|k| k.starts_with("A/RelFs.cs::P.RelFs.Run#method#")).unwrap().clone();

        assert!(ir0.edges.iter().any(|e| {
            e.relation == crate::RelationKind::Calls
                && e.src == der_run
                && e.dst == b_go
                && e.confidence == crate::Confidence::Extracted
                && e.provenance.site_line == 15
        }));
        assert!(ir0.edges.iter().any(|e| e.relation == crate::RelationKind::Calls && e.src == der_run && e.dst == der_pick_c));
        assert!(ir0.edges.iter().any(|e| e.relation == crate::RelationKind::Calls && e.src == der_run && e.dst == base_pick_u));
        assert!(ir0.edges.iter().any(|e| e.relation == crate::RelationKind::Calls && e.src == der_run && e.dst == der_neg));
        assert!(!ir0.edges.iter().any(|e| e.relation == crate::RelationKind::Calls && e.src == der_run && e.dst == base_long_u));
        assert!(ir0.edges.iter().any(|e| {
            e.relation == crate::RelationKind::Calls
                && e.src == glob_run
                && e.dst == b_go
                && e.confidence == crate::Confidence::Extracted
                && e.provenance.site_line == 3
        }));
        assert!(!ir0.edges.iter().any(|e| e.relation == crate::RelationKind::Calls && (e.src == rel_ns_run || e.src == rel_fs_run)));

        // Mutation 1: C adds competing N.Helper -> AmbiguousTarget, edge removed, 5-way equality
        let mut inc = cold_before;
        let c_competing = b"namespace N { public class Helper { public static void Go() {} } }\n";
        fs::write(ws.join("C/C.cs"), c_competing).unwrap();
        let upd1 = BTreeMap::from([("C/C.cs".to_string(), c_competing.to_vec())]);
        hyd.apply_changes(&upd1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        inc.apply_changes(&upd1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        let fresh1 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert_eq!(hyd.graph(), fresh1.graph(), "Hydrated+Mutation1 == Fresh Cold1");
        assert_eq!(inc.graph(), fresh1.graph(), "Incremental1 == Fresh Cold1");
        assert!(!hyd.graph().edges.iter().any(|e| e.relation == crate::RelationKind::Calls && e.dst == b_go));
        for uf in ["A/A.cs", "A/GlobFs.cs"] {
            assert!(hyd.graph().unresolved_references.iter().any(|u| {
                u.file == uf
                    && matches!(&u.reason, crate::ir::UnresolvedRefReason::AmbiguousTarget { candidates }
                        if candidates.len() == 2
                            && candidates.iter().any(|c| c.starts_with("B/B.cs::N.Helper#class"))
                            && candidates.iter().any(|c| c.starts_with("C/C.cs::N.Helper#class")))
            }), "expected AmbiguousTarget with B and C candidates on {uf}");
        }

        // Mutation 2: C removes competing N.Helper -> exact B.Helper.Go restored, 5-way equality
        let c_orig = b"namespace Other { public class Dummy {} }\n";
        fs::write(ws.join("C/C.cs"), c_orig).unwrap();
        let upd2 = BTreeMap::from([("C/C.cs".to_string(), c_orig.to_vec())]);
        hyd.apply_changes(&upd2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        inc.apply_changes(&upd2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        let fresh2 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert_eq!(hyd.graph(), fresh2.graph(), "Hydrated+Restore == Fresh Cold2");
        assert_eq!(inc.graph(), fresh2.graph(), "Incremental+Restore == Fresh Cold2");
        assert!(hyd.graph().edges.iter().any(|e| e.relation == crate::RelationKind::Calls && e.src == der_run && e.dst == b_go));
        assert!(hyd.graph().edges.iter().any(|e| e.relation == crate::RelationKind::Calls && e.src == glob_run && e.dst == b_go));
    }
}

#[cfg(all(test, feature = "lang-bash"))]
mod bash_hydrated_observation_tests {
    use super::*;
    use crate::scanner::ScanOptions;
    use priornoesis_storage::WorktreeCacheBuildLock;
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn bash_partition_hydration_mutation_incompatible_and_corrupt_reset() {
        use crate::publish::GraphPublisher;
        use crate::scanner::RESOLUTION_PROFILE_ID_V1;
        use crate::workspace_ir::WorkspaceGraphBuilder;
        use crate::CommunityPolicy;

        let setup_bash = |ws: &std::path::Path, graphs: &std::path::Path| {
            fs::create_dir_all(ws.join("lib")).unwrap();
            fs::write(
                ws.join("lib/helpers.bash"),
                "helper() {\n  echo hi\n}\nanother_helper() {\n  echo bye\n}\n",
            )
            .unwrap();
            fs::write(
                ws.join("run.sh"),
                "#!/usr/bin/env bash\nsource \"$(dirname \"${BASH_SOURCE[0]}\")/lib/helpers.bash\"\nmain_run() {\n  helper\n  another_helper\n}\nmain_run\n",
            )
            .unwrap();
            let p = GraphPublisher::publish_worktree_with_full_options(
                ws,
                graphs,
                &crate::publish::PublishOptions::default(),
                &mut crate::publish::PublishHooks::default(),
                ScanOptions {
                    enabled_langs_mask: crate::scanner::LANG_MASK_BASH,
                    ..ScanOptions::default()
                },
                CachePolicy::Enabled,
                IrCacheLimits::default(),
                CommunityPolicy::default(),
            )
            .unwrap();
            assert_eq!(p.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
            let layout = GraphPublisher::layout_for_worktree(ws, graphs).unwrap();
            let compat = IrCacheCompatKey::current_for_worktree(
                &layout.worktree_id,
                crate::scanner::LANG_MASK_BASH,
                RESOLUTION_PROFILE_ID_V1,
            );
            (layout, compat)
        };

        // 1. Warm Hit with 0 parses + 5-way GraphIr equality across:
        //    (a) harmless body edit (0 dependent reresolves)
        //    (b) body-only mutation adding `unset -f another_helper` (invalidates affected call)
        //    (c) provider add/remove + shebang flip (#!/bin/sh <-> #!/usr/bin/env bash)
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            let (layout, compat) = setup_bash(&ws, &graphs);
            let cold_before = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();

            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            crate::bash_lang::reset_bash_thread_parse_stats();
            let (hyd_opt, _, out, rst) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert_eq!(out, CacheLoadOutcome::Hit);
            assert_eq!(rst, 0);
            assert_eq!(
                crate::bash_lang::bash_thread_parse_stats().file_parse_calls,
                0
            );
            let mut hyd = hyd_opt.unwrap();
            let mut inc = cold_before.clone();
            assert_eq!(hyd.graph(), cold_before.graph(), "Cold == Cache-Hydrated");

            // (a) Harmless body edit in helpers.bash -> 0 dependent reresolves, 5-way equality
            let helpers_harmless = b"helper() {\n  echo hi_v2\n}\nanother_helper() {\n  echo bye\n}\n";
            fs::write(ws.join("lib/helpers.bash"), helpers_harmless).unwrap();
            let upd_a = BTreeMap::from([("lib/helpers.bash".to_string(), helpers_harmless.to_vec())]);
            let r_hyd_a = hyd
                .apply_changes(&upd_a, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
                .unwrap();
            let r_inc_a = inc
                .apply_changes(&upd_a, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
                .unwrap();
            assert!(!r_hyd_a.reresolved_files.contains("run.sh"));
            assert!(!r_inc_a.reresolved_files.contains("run.sh"));
            let fresh_a = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
            assert_eq!(hyd.graph(), fresh_a.graph());
            assert_eq!(inc.graph(), fresh_a.graph());

            // (b) Body-only mutation adding `unset -f another_helper` -> invalidates run.sh!
            let helpers_unset = b"helper() {\n  unset -f another_helper\n  echo hi_v2\n}\nanother_helper() {\n  echo bye\n}\n";
            fs::write(ws.join("lib/helpers.bash"), helpers_unset).unwrap();
            let upd_b = BTreeMap::from([("lib/helpers.bash".to_string(), helpers_unset.to_vec())]);
            let r_hyd_b = hyd
                .apply_changes(&upd_b, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
                .unwrap();
            let r_inc_b = inc
                .apply_changes(&upd_b, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
                .unwrap();
            assert!(r_hyd_b.reresolved_files.contains("run.sh"));
            assert!(r_inc_b.reresolved_files.contains("run.sh"));
            let fresh_b = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
            assert_eq!(hyd.graph(), fresh_b.graph());
            assert_eq!(inc.graph(), fresh_b.graph());
            assert!(!hyd.graph().edges.iter().any(|e| {
                e.relation == crate::RelationKind::Calls
                    && e.dst == "lib/helpers.bash::another_helper#function"
            }));

            // (c) Shebang flip #!/usr/bin/env bash -> #!/bin/sh removes run.sh cleanly, then flip back restores
            let run_sh_posix = b"#!/bin/sh\nsource \"$(dirname \"${BASH_SOURCE[0]}\")/lib/helpers.bash\"\nmain_run() {\n  helper\n}\nmain_run\n";
            fs::write(ws.join("run.sh"), run_sh_posix).unwrap();
            let upd_c1 = BTreeMap::from([("run.sh".to_string(), run_sh_posix.to_vec())]);
            hyd.apply_changes(&upd_c1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
                .unwrap();
            inc.apply_changes(&upd_c1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
                .unwrap();
            let fresh_c1 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
            assert_eq!(hyd.graph(), fresh_c1.graph());
            assert_eq!(inc.graph(), fresh_c1.graph());
            assert!(!hyd.graph().files.contains_key("run.sh"));

            let run_sh_bash = b"#!/usr/bin/env bash\nsource \"$(dirname \"${BASH_SOURCE[0]}\")/lib/helpers.bash\"\nmain_run() {\n  helper\n}\nmain_run\n";
            fs::write(ws.join("run.sh"), run_sh_bash).unwrap();
            let upd_c2 = BTreeMap::from([("run.sh".to_string(), run_sh_bash.to_vec())]);
            hyd.apply_changes(&upd_c2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
                .unwrap();
            inc.apply_changes(&upd_c2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
                .unwrap();
            let fresh_c2 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
            assert_eq!(hyd.graph(), fresh_c2.graph());
            assert_eq!(inc.graph(), fresh_c2.graph());
            assert!(hyd.graph().files.contains_key("run.sh"));
        }

        // 2. BASHIRV v2 and v99 -> IncompatibleReset(1)
        for bad_ver in [2u32, 99u32] {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            let (layout, compat) = setup_bash(&ws, &graphs);
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
                .unwrap()
                .unwrap();
            let mut snap = db.load_snapshot_v3().unwrap().unwrap();
            drop(db);
            for f in &mut snap.files {
                f.parsed_payload[8..12].copy_from_slice(&bad_ver.to_le_bytes());
                f.resolved_payload[8..12].copy_from_slice(&bad_ver.to_le_bytes());
                f.parsed_payload_blake3 = compute_framed_blob_blake3(
                    b"PARSED",
                    &f.rel_path,
                    &f.partition,
                    &f.content_blake3,
                    &f.body_fp,
                    &f.file_resolution_fp,
                    &f.resolution_fp,
                    &f.parse_status,
                    &f.resolution_completeness,
                    &f.parsed_payload,
                );
                f.resolved_payload_blake3 = compute_framed_blob_blake3(
                    b"RESOLVED",
                    &f.rel_path,
                    &f.partition,
                    &f.content_blake3,
                    &f.body_fp,
                    &f.file_resolution_fp,
                    &f.resolution_fp,
                    &f.parse_status,
                    &f.resolution_completeness,
                    &f.resolved_payload,
                );
            }
            let mut db2 = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db2.write_snapshot_v3_with_stats(&snap, &guard).unwrap();
            drop(db2);
            let (b_opt, _, out, rst) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert!(b_opt.is_none());
            assert_eq!(out, CacheLoadOutcome::IncompatibleReset);
            assert_eq!(rst, 1);
        }

        // 3. Bad magic / mixed headers / corrupt rkyv payload -> CorruptReset(1)
        for case_idx in 0..3 {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            let (layout, compat) = setup_bash(&ws, &graphs);
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
                .unwrap()
                .unwrap();
            let mut snap = db.load_snapshot_v3().unwrap().unwrap();
            drop(db);
            for f in &mut snap.files {
                match case_idx {
                    0 => f.parsed_payload[0..8].copy_from_slice(b"BADMAGIC"),
                    1 => f.resolved_payload[0..8].copy_from_slice(b"CSIRV\0\0\0"),
                    _ => {
                        let last = f.parsed_payload.len() - 1;
                        f.parsed_payload[last] ^= 0xFF;
                    }
                }
                f.parsed_payload_blake3 = compute_framed_blob_blake3(
                    b"PARSED",
                    &f.rel_path,
                    &f.partition,
                    &f.content_blake3,
                    &f.body_fp,
                    &f.file_resolution_fp,
                    &f.resolution_fp,
                    &f.parse_status,
                    &f.resolution_completeness,
                    &f.parsed_payload,
                );
                f.resolved_payload_blake3 = compute_framed_blob_blake3(
                    b"RESOLVED",
                    &f.rel_path,
                    &f.partition,
                    &f.content_blake3,
                    &f.body_fp,
                    &f.file_resolution_fp,
                    &f.resolution_fp,
                    &f.parse_status,
                    &f.resolution_completeness,
                    &f.resolved_payload,
                );
            }
            let mut db2 = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db2.write_snapshot_v3_with_stats(&snap, &guard).unwrap();
            drop(db2);
            let (b_opt, _, out, rst) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert!(b_opt.is_none());
            assert_eq!(out, CacheLoadOutcome::CorruptReset);
            assert_eq!(rst, 1);
        }
    }

    #[test]
    fn bash_residual_r01_r02_lifecycle_and_b6bf70a_cache_compatibility() {
        use crate::publish::GraphPublisher;
        use crate::scanner::RESOLUTION_PROFILE_ID_V1;
        use crate::workspace_ir::WorkspaceGraphBuilder;
        use crate::{CommunityPolicy, RelationKind};

        // 1. Exact 5-way GraphIr equality across positive -> negative -> positive transitions:
        //    (A) local source() shadow add/remove
        //    (B) earlier provider source() shadow add/remove
        //    (C) top-level dynamic execution add/remove
        //    (D) provider function-body introducing unsupported dynamic command + restore
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        fs::create_dir_all(&ws).unwrap();
        let lib_orig = b"helper() {\n  :\n}\n";
        let prov_orig = b"prov_fn() {\n  :\n}\n";
        let main_orig = br#"source "$(dirname "${BASH_SOURCE[0]}")/prov.bash"
source "$(dirname "${BASH_SOURCE[0]}")/lib.bash"
helper
"#;
        fs::write(ws.join("lib.bash"), lib_orig).unwrap();
        fs::write(ws.join("prov.bash"), prov_orig).unwrap();
        fs::write(ws.join("main.bash"), main_orig).unwrap();

        let p = GraphPublisher::publish_worktree_with_full_options(
            &ws,
            &graphs,
            &crate::publish::PublishOptions::default(),
            &mut crate::publish::PublishHooks::default(),
            ScanOptions {
                enabled_langs_mask: crate::scanner::LANG_MASK_BASH,
                ..ScanOptions::default()
            },
            CachePolicy::Enabled,
            IrCacheLimits::default(),
            CommunityPolicy::default(),
        )
        .unwrap();
        assert_eq!(p.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);

        let cold0 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
        let compat = IrCacheCompatKey::current_for_worktree(
            &layout.worktree_id,
            crate::scanner::LANG_MASK_BASH,
            RESOLUTION_PROFILE_ID_V1,
        );
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        crate::bash_lang::reset_bash_thread_parse_stats();
        let (hyd_opt, _, out, rst) = IrCache::load_and_hydrate(
            &layout,
            &guard,
            &compat,
            IrCacheLimits::default(),
            CachePolicy::Enabled,
        )
        .unwrap();
        assert_eq!(out, CacheLoadOutcome::Hit);
        assert_eq!(rst, 0);
        assert_eq!(
            crate::bash_lang::bash_thread_parse_stats().file_parse_calls,
            0
        );
        let mut hyd = hyd_opt.unwrap();
        let mut inc = cold0.clone();
        assert_eq!(hyd.graph(), cold0.graph());
        assert!(hyd.graph().edges.iter().any(|e| {
            e.relation == RelationKind::Calls
                && e.src == "main.bash::<module>#module"
                && e.dst == "lib.bash::helper#function"
        }));

        // (D) Provider function body introduces unsupported dynamic execution -> drops Calls, then restores
        let prov_dyn = b"prov_fn() {\n  \"$cmd\" -f helper\n}\n";
        fs::write(ws.join("prov.bash"), prov_dyn).unwrap();
        let upd_d1 = BTreeMap::from([("prov.bash".to_string(), prov_dyn.to_vec())]);
        let r_hyd_d1 = hyd
            .apply_changes(&upd_d1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        let r_inc_d1 = inc
            .apply_changes(&upd_d1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        assert!(r_hyd_d1.reresolved_files.contains("main.bash"));
        assert!(r_inc_d1.reresolved_files.contains("main.bash"));
        let fresh_d1 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert_eq!(hyd.graph(), fresh_d1.graph());
        assert_eq!(inc.graph(), fresh_d1.graph());
        assert!(!hyd.graph().edges.iter().any(|e| {
            e.relation == RelationKind::Calls && e.provenance.site_file == "main.bash"
        }));

        fs::write(ws.join("prov.bash"), prov_orig).unwrap();
        let upd_d2 = BTreeMap::from([("prov.bash".to_string(), prov_orig.to_vec())]);
        hyd.apply_changes(&upd_d2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        inc.apply_changes(&upd_d2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        let fresh_d2 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert_eq!(hyd.graph(), fresh_d2.graph());
        assert_eq!(inc.graph(), fresh_d2.graph());
        assert!(hyd.graph().edges.iter().any(|e| {
            e.relation == RelationKind::Calls
                && e.src == "main.bash::<module>#module"
                && e.dst == "lib.bash::helper#function"
        }));

        // (B) Earlier provider introduces `source() { :; }` shadow -> blocks lib.bash import & helper, then restores
        let prov_shadow = b"prov_fn() {\n  :\n}\nsource() {\n  :\n}\n";
        fs::write(ws.join("prov.bash"), prov_shadow).unwrap();
        let upd_b1 = BTreeMap::from([("prov.bash".to_string(), prov_shadow.to_vec())]);
        hyd.apply_changes(&upd_b1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        inc.apply_changes(&upd_b1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        let fresh_b1 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert_eq!(hyd.graph(), fresh_b1.graph());
        assert_eq!(inc.graph(), fresh_b1.graph());
        assert!(!hyd.graph().edges.iter().any(|e| {
            e.relation == RelationKind::ImportsFrom && e.dst == "lib.bash::<module>#module"
        }));

        fs::write(ws.join("prov.bash"), prov_orig).unwrap();
        hyd.apply_changes(&upd_d2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        inc.apply_changes(&upd_d2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        let fresh_b2 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert_eq!(hyd.graph(), fresh_b2.graph());
        assert_eq!(inc.graph(), fresh_b2.graph());
        assert!(hyd.graph().edges.iter().any(|e| {
            e.relation == RelationKind::Calls
                && e.src == "main.bash::<module>#module"
                && e.dst == "lib.bash::helper#function"
        }));

        // (A) Local `source() { :; }` shadow add/remove in main.bash
        let main_shadow = br#"source() {
  :
}
source "$(dirname "${BASH_SOURCE[0]}")/prov.bash"
source "$(dirname "${BASH_SOURCE[0]}")/lib.bash"
helper
"#;
        fs::write(ws.join("main.bash"), main_shadow).unwrap();
        let upd_a1 = BTreeMap::from([("main.bash".to_string(), main_shadow.to_vec())]);
        hyd.apply_changes(&upd_a1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        inc.apply_changes(&upd_a1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        let fresh_a1 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert_eq!(hyd.graph(), fresh_a1.graph());
        assert_eq!(inc.graph(), fresh_a1.graph());
        assert!(!hyd.graph().edges.iter().any(|e| {
            e.relation == RelationKind::ImportsFrom && e.provenance.site_file == "main.bash"
        }));

        // Explicit (A) restoration: remove local `source()` shadow -> ImportsFrom & Calls restored
        fs::write(ws.join("main.bash"), main_orig).unwrap();
        let upd_a2 = BTreeMap::from([("main.bash".to_string(), main_orig.to_vec())]);
        hyd.apply_changes(&upd_a2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        inc.apply_changes(&upd_a2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        let fresh_a2 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert_eq!(hyd.graph(), fresh_a2.graph());
        assert_eq!(inc.graph(), fresh_a2.graph());
        assert!(hyd.graph().edges.iter().any(|e| {
            e.relation == RelationKind::ImportsFrom
                && e.src == "main.bash::<module>#module"
                && e.dst == "lib.bash::<module>#module"
        }));
        assert!(hyd.graph().edges.iter().any(|e| {
            e.relation == RelationKind::Calls
                && e.src == "main.bash::<module>#module"
                && e.dst == "lib.bash::helper#function"
        }));

        // (C) Local dynamic command add/remove in main.bash
        let main_dyn = br#"source "$(dirname "${BASH_SOURCE[0]}")/prov.bash"
source "$(dirname "${BASH_SOURCE[0]}")/lib.bash"
"$cmd" -f helper
helper
"#;
        fs::write(ws.join("main.bash"), main_dyn).unwrap();
        let upd_c1 = BTreeMap::from([("main.bash".to_string(), main_dyn.to_vec())]);
        hyd.apply_changes(&upd_c1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        inc.apply_changes(&upd_c1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        let fresh_c1 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert_eq!(hyd.graph(), fresh_c1.graph());
        assert_eq!(inc.graph(), fresh_c1.graph());
        assert!(!hyd.graph().edges.iter().any(|e| {
            e.relation == RelationKind::Calls && e.provenance.site_file == "main.bash"
        }));

        fs::write(ws.join("main.bash"), main_orig).unwrap();
        let upd_c2 = BTreeMap::from([("main.bash".to_string(), main_orig.to_vec())]);
        hyd.apply_changes(&upd_c2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        inc.apply_changes(&upd_c2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        let fresh_c2 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert_eq!(hyd.graph(), fresh_c2.graph());
        assert_eq!(inc.graph(), fresh_c2.graph());
        // Explicit (C) restoration assertions: ImportsFrom & Calls restored
        assert!(hyd.graph().edges.iter().any(|e| {
            e.relation == RelationKind::ImportsFrom
                && e.src == "main.bash::<module>#module"
                && e.dst == "lib.bash::<module>#module"
        }));
        assert!(hyd.graph().edges.iter().any(|e| {
            e.relation == RelationKind::Calls
                && e.src == "main.bash::<module>#module"
                && e.dst == "lib.bash::helper#function"
        }));

        // 2. Synthetic mismatched-fingerprint rejection control (not an executable b6bf70a payload):
        //    stale provider_fp must be rejected with IncompatibleReset (rst == 1), zero bypass.
        let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
            .unwrap()
            .unwrap();
        let mut snap = db.load_snapshot_v3().unwrap().unwrap();
        drop(db);
        for f in &mut snap.files {
            if f.rel_path == "prov.bash" {
                let mut ext = crate::bash_ir::decode_bash_parsed_dto_for_test(&f.parsed_payload);
                ext.provider_fp = "legacy-b6bf70a-prov-fp-v1".to_string();
                f.file_resolution_fp = ext.provider_fp.clone();
                f.parsed_payload = crate::bash_ir::encode_bash_parsed_dto_for_test(&ext);
                f.parsed_payload_blake3 = compute_framed_blob_blake3(
                    b"PARSED",
                    &f.rel_path,
                    &f.partition,
                    &f.content_blake3,
                    &f.body_fp,
                    &f.file_resolution_fp,
                    &f.resolution_fp,
                    &f.parse_status,
                    &f.resolution_completeness,
                    &f.parsed_payload,
                );
                f.resolved_payload_blake3 = compute_framed_blob_blake3(
                    b"RESOLVED",
                    &f.rel_path,
                    &f.partition,
                    &f.content_blake3,
                    &f.body_fp,
                    &f.file_resolution_fp,
                    &f.resolution_fp,
                    &f.parse_status,
                    &f.resolution_completeness,
                    &f.resolved_payload,
                );
            }
        }
        let mut db2 = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
        db2.write_snapshot_v3_with_stats(&snap, &guard).unwrap();
        drop(db2);
        let (b_opt, _, out_legacy, rst_legacy) = IrCache::load_and_hydrate(
            &layout,
            &guard,
            &compat,
            IrCacheLimits::default(),
            CachePolicy::Enabled,
        )
        .unwrap();
        assert!(b_opt.is_none());
        assert_eq!(out_legacy, CacheLoadOutcome::IncompatibleReset);
        assert_eq!(rst_legacy, 1);
    }

    #[test]
    fn bash_final_source_prop_and_subshell_vs_pipeline_lifecycle_equality() {
        use crate::publish::GraphPublisher;
        use crate::scanner::RESOLUTION_PROFILE_ID_V1;
        use crate::workspace_ir::WorkspaceGraphBuilder;
        use crate::{CommunityPolicy, RelationKind};

        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        fs::create_dir_all(&ws).unwrap();

        let b_clean = b"b_fn() {\n  :\n}\n";
        let c_clean = b"c_fn() {\n  :\n}\n";
        let d_clean = b"d_helper() {\n  :\n}\n";
        let main_nested = br#"source "$(dirname "${BASH_SOURCE[0]}")/b.bash"
source "$(dirname "${BASH_SOURCE[0]}")/d.bash"
d_helper
"#;
        let sub_vs_pipe_iso = br#"outer_fn() {
  :
}
(
  unset -f outer_fn
  outer_fn
)
outer_fn
"#;
        fs::write(ws.join("b.bash"), b_clean).unwrap();
        fs::write(ws.join("c.bash"), c_clean).unwrap();
        fs::write(ws.join("d.bash"), d_clean).unwrap();
        fs::write(ws.join("main.bash"), main_nested).unwrap();
        fs::write(ws.join("subpipe.bash"), sub_vs_pipe_iso).unwrap();

        let p = GraphPublisher::publish_worktree_with_full_options(
            &ws,
            &graphs,
            &crate::publish::PublishOptions::default(),
            &mut crate::publish::PublishHooks::default(),
            ScanOptions {
                enabled_langs_mask: crate::scanner::LANG_MASK_BASH,
                ..ScanOptions::default()
            },
            CachePolicy::Enabled,
            IrCacheLimits::default(),
            CommunityPolicy::default(),
        )
        .unwrap();
        assert_eq!(p.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);

        let cold0 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
        let compat = IrCacheCompatKey::current_for_worktree(
            &layout.worktree_id,
            crate::scanner::LANG_MASK_BASH,
            RESOLUTION_PROFILE_ID_V1,
        );
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        crate::bash_lang::reset_bash_thread_parse_stats();
        let (hyd_opt, _, out, rst) = IrCache::load_and_hydrate(
            &layout,
            &guard,
            &compat,
            IrCacheLimits::default(),
            CachePolicy::Enabled,
        )
        .unwrap();
        assert_eq!(out, CacheLoadOutcome::Hit);
        assert_eq!(rst, 0);
        assert_eq!(
            crate::bash_lang::bash_thread_parse_stats().file_parse_calls,
            0
        );
        let mut hyd = hyd_opt.unwrap();
        let mut inc = cold0.clone();
        assert_eq!(hyd.graph(), cold0.graph());
        assert!(hyd.graph().edges.iter().any(|e| {
            e.relation == RelationKind::Calls
                && e.src == "main.bash::<module>#module"
                && e.dst == "d.bash::d_helper#function"
        }));

        // (i) Earlier provider completeness mutation: B adds `source c.bash` (Resolved -> Unresolved),
        //     preserving `main -> b` ImportsFrom while blocking `main -> d` ImportsFrom & `d_helper` Calls,
        //     then restores `b_clean` (Unresolved -> Resolved).
        let b_incomplete = b"source \"$(dirname \"${BASH_SOURCE[0]}\")/c.bash\"\nb_fn() {\n  :\n}\n";
        fs::write(ws.join("b.bash"), b_incomplete).unwrap();
        let upd_b1 = BTreeMap::from([("b.bash".to_string(), b_incomplete.to_vec())]);
        hyd.apply_changes(&upd_b1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        inc.apply_changes(&upd_b1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        let fresh_b1 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert_eq!(hyd.graph(), fresh_b1.graph());
        assert_eq!(inc.graph(), fresh_b1.graph());
        assert!(hyd.graph().edges.iter().any(|e| {
            e.relation == RelationKind::ImportsFrom
                && e.src == "main.bash::<module>#module"
                && e.dst == "b.bash::<module>#module"
        }));
        assert!(!hyd.graph().edges.iter().any(|e| {
            e.relation == RelationKind::ImportsFrom
                && e.src == "main.bash::<module>#module"
                && e.dst == "d.bash::<module>#module"
        }));
        assert!(!hyd.graph().edges.iter().any(|e| {
            e.relation == RelationKind::Calls && e.provenance.site_file == "main.bash"
        }));

        fs::write(ws.join("b.bash"), b_clean).unwrap();
        let upd_b2 = BTreeMap::from([("b.bash".to_string(), b_clean.to_vec())]);
        hyd.apply_changes(&upd_b2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        inc.apply_changes(&upd_b2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        let fresh_b2 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert_eq!(hyd.graph(), fresh_b2.graph());
        assert_eq!(inc.graph(), fresh_b2.graph());
        assert!(hyd.graph().edges.iter().any(|e| {
            e.relation == RelationKind::Calls
                && e.src == "main.bash::<module>#module"
                && e.dst == "d.bash::d_helper#function"
        }));

        // (ii) Missing earlier source waiter wakeup: remove `b.bash` -> `main -> d` blocked,
        //      re-add `b.bash` -> wakes waiter and restores `main -> d` and `d_helper` Calls.
        fs::remove_file(ws.join("b.bash")).unwrap();
        let rem_b = BTreeSet::from(["b.bash".to_string()]);
        hyd.apply_changes(&BTreeMap::new(), &rem_b, &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        inc.apply_changes(&BTreeMap::new(), &rem_b, &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        let fresh_rem = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert_eq!(hyd.graph(), fresh_rem.graph());
        assert_eq!(inc.graph(), fresh_rem.graph());
        assert!(!hyd.graph().edges.iter().any(|e| {
            e.relation == RelationKind::ImportsFrom
                && e.src == "main.bash::<module>#module"
                && e.dst == "d.bash::<module>#module"
        }));

        fs::write(ws.join("b.bash"), b_clean).unwrap();
        hyd.apply_changes(&upd_b2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        inc.apply_changes(&upd_b2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        let fresh_readd = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert_eq!(hyd.graph(), fresh_readd.graph());
        assert_eq!(inc.graph(), fresh_readd.graph());
        assert!(hyd.graph().edges.iter().any(|e| {
            e.relation == RelationKind::Calls
                && e.src == "main.bash::<module>#module"
                && e.dst == "d.bash::d_helper#function"
        }));

        // (iii) Lifecycle control E: isolated subshell (`outer_fn` preserved at L8) ->
        //       unsupported pipeline (`echo x | unset -f outer_fn`, `outer_fn` blocked) -> restore.
        let sub_vs_pipe_pipe = br#"outer_fn() {
  :
}
echo x | unset -f outer_fn
outer_fn
"#;
        fs::write(ws.join("subpipe.bash"), sub_vs_pipe_pipe).unwrap();
        let upd_e1 = BTreeMap::from([("subpipe.bash".to_string(), sub_vs_pipe_pipe.to_vec())]);
        hyd.apply_changes(&upd_e1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        inc.apply_changes(&upd_e1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        let fresh_e1 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert_eq!(hyd.graph(), fresh_e1.graph());
        assert_eq!(inc.graph(), fresh_e1.graph());
        assert!(!hyd.graph().edges.iter().any(|e| {
            e.relation == RelationKind::Calls && e.provenance.site_file == "subpipe.bash"
        }));

        fs::write(ws.join("subpipe.bash"), sub_vs_pipe_iso).unwrap();
        let upd_e2 = BTreeMap::from([("subpipe.bash".to_string(), sub_vs_pipe_iso.to_vec())]);
        hyd.apply_changes(&upd_e2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        inc.apply_changes(&upd_e2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        let fresh_e2 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert_eq!(hyd.graph(), fresh_e2.graph());
        assert_eq!(inc.graph(), fresh_e2.graph());
        assert!(hyd.graph().edges.iter().any(|e| {
            e.relation == RelationKind::Calls
                && e.src == "subpipe.bash::<module>#module"
                && e.dst == "subpipe.bash::outer_fn#function"
                && e.provenance.site_line == 8
        }));

        // (iv) Synthetic mismatched resolution_fp rejection control (simulating aaea30c resolution_fp
        //      with matching provider_fp) -> IncompatibleReset(1) with 0 parses.
        let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
            .unwrap()
            .unwrap();
        let mut snap = db.load_snapshot_v3().unwrap().unwrap();
        drop(db);
        for f in &mut snap.files {
            if f.rel_path == "main.bash" {
                let mut ext = crate::bash_ir::decode_bash_parsed_dto_for_test(&f.parsed_payload);
                ext.resolution_fp = "synthetic-aaea30c-res-fp-v2".to_string();
                f.resolution_fp = ext.resolution_fp.clone();
                f.parsed_payload = crate::bash_ir::encode_bash_parsed_dto_for_test(&ext);
                f.parsed_payload_blake3 = compute_framed_blob_blake3(
                    b"PARSED",
                    &f.rel_path,
                    &f.partition,
                    &f.content_blake3,
                    &f.body_fp,
                    &f.file_resolution_fp,
                    &f.resolution_fp,
                    &f.parse_status,
                    &f.resolution_completeness,
                    &f.parsed_payload,
                );
                f.resolved_payload_blake3 = compute_framed_blob_blake3(
                    b"RESOLVED",
                    &f.rel_path,
                    &f.partition,
                    &f.content_blake3,
                    &f.body_fp,
                    &f.file_resolution_fp,
                    &f.resolution_fp,
                    &f.parse_status,
                    &f.resolution_completeness,
                    &f.resolved_payload,
                );
            }
        }
        let mut db2 = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
        db2.write_snapshot_v3_with_stats(&snap, &guard).unwrap();
        drop(db2);
        crate::bash_lang::reset_bash_thread_parse_stats();
        let (b_opt, _, out_res, rst_res) = IrCache::load_and_hydrate(
            &layout,
            &guard,
            &compat,
            IrCacheLimits::default(),
            CachePolicy::Enabled,
        )
        .unwrap();
        assert!(b_opt.is_none());
        assert_eq!(out_res, CacheLoadOutcome::IncompatibleReset);
        assert_eq!(rst_res, 1);
        assert_eq!(
            crate::bash_lang::bash_thread_parse_stats().file_parse_calls,
            0
        );
    }
}

#[cfg(all(test, feature = "lang-c"))]
mod c_cache_tests {
    use super::*;
    use crate::leiden::CommunityPolicy;
    use crate::publish::{GraphPublisher, PublishHooks, PublishOptions};
    use crate::scanner::{ScanOptions, LANG_MASK_C, RESOLUTION_PROFILE_ID_V1};
    use crate::workspace_ir::WorkspaceGraphBuilder;
    use priornoesis_storage::{IrCacheDb, IrCacheLimits, WorktreeCacheBuildLock};
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn p2b5_c_cirv_cache_hydration_zero_parses_corrupt_and_version_reset() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        fs::create_dir_all(&ws).unwrap();

        let api_h = b"#ifndef API_H\n#define API_H\nint add(int a, int b);\n#endif\n";
        let prov_c = b"#include \"api.h\"\nint add(int x, int y) { return x + y; }\n";
        let main_c = b"#include \"api.h\"\nint run(void) { return add(1, 2); }\n";
        fs::write(ws.join("api.h"), api_h).unwrap();
        fs::write(ws.join("provider.c"), prov_c).unwrap();
        fs::write(ws.join("main.c"), main_c).unwrap();

        let pub_res = GraphPublisher::publish_worktree_with_full_options(
            &ws,
            &graphs,
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            ScanOptions {
                enabled_langs_mask: LANG_MASK_C,
                ..ScanOptions::default()
            },
            CachePolicy::Enabled,
            IrCacheLimits::default(),
            CommunityPolicy::default(),
        )
        .unwrap();
        assert_eq!(pub_res.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);

        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
        let compat = IrCacheCompatKey::current_for_worktree(
            layout.worktree_id.clone(),
            LANG_MASK_C,
            RESOLUTION_PROFILE_ID_V1,
        );
        let cold = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();

        // Valid hydration: 0 C parses!
        crate::c_lang::reset_c_thread_parse_stats();
        let (hyd_opt, _, out_hit, rst_hit) = {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap()
        };
        assert_eq!(out_hit, CacheLoadOutcome::Hit);
        assert_eq!(rst_hit, 0);
        assert_eq!(crate::c_lang::c_thread_parse_stats().file_parse_calls, 0);
        let mut hyd = hyd_opt.unwrap();
        assert_eq!(hyd.graph(), cold.graph());

        // Hydrated + mutation == Fresh Cold
        let prov_c2 = b"#include \"api.h\"\nstatic int add(int x, int y) { return x + y; }\n";
        fs::write(ws.join("provider.c"), prov_c2).unwrap();
        let upd = BTreeMap::from([("provider.c".to_string(), prov_c2.to_vec())]);
        hyd.apply_changes(&upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        let fresh2 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert_eq!(hyd.graph(), fresh2.graph());

        // Real captured 3cf1b60 legacy CIRV v1 payload -> IncompatibleReset(1) with 0 parses
        let orig_snap = {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
                .unwrap()
                .unwrap();
            db.load_snapshot_v3().unwrap().unwrap()
        };
        {
            let legacy_api_parsed = hex::decode(
                "4349525600000000010000000700000000000000f8ffffffffffffff00000000000000000500000000000000737663ffffffffffffffffffffffffff000000000000000000000000000000000700000000000000b8ffffffffffffff0000000000000000a8ffffffffffffff010000000000000000000000000000000000000001000000040000000000000000000000000000003735613832393434393731313665363932396263323366366538373836636366333836323133646663393562663234616239646662323066333634313435316135613534393638356630313162363536306563346362323232346663343536393436346333373837613839316639386565623663666136643166616464623132376639306632396162363136613531633861353832656333333565333766313361623031363664666365333933656663306333363335303133383964656335636170692e68ffffffffffffffffffffff617069ffffffffffffffffffffffffff0100000001010000000000000000000000000000000000000000000000000000000000000000000070feffffffffffff000000000000000060feffffffffffff000000000000000068feffffffffffff0100000000000000c8feffffffffffff00000000000000008001000000000000b8feffffffffffff8001000000000000e8feffffffffffff800100000000000018ffffffffffffff",
            )
            .unwrap();
            let legacy_api_resolved = hex::decode(
                "4349525600000000010000006170692e683a3a3c6d6f64756c653e236d6f64756c653766393066323961623631366135316338613538326563333335653337663133616230313636646663653339336566633063333633353031333839646563356300009600000000000000a8ffffffffffffff6170692e68ffffffffffffffffffffff617069ffffffffffffffffffffffffff3c6d6f64756c653effffffffffffffff3c6d6f64756c653effffffffffffffff6d6f64756c65ffffffffffffffffffff01000000010000000101000000000000000000000000000000000000000000000000000000000000800100000000000036ffffffffffffff373561383239343439373131366536393239626332336636653837383663636633383632313364666339356266323461623964666232306633363431343531613735613832393434393731313665363932396263323366366538373836636366333836323133646663393562663234616239646662323066333634313435316137663930663239616236313661353163386135383265633333356533376631336162303136366466636533393365666330633336333530313338396465633563a8feffffffffffff010000000000000030ffffffffffffff000000000000000020ffffffffffffff00000000000000006170692e68ffffffffffffffffffffff617069ffffffffffffffffffffffffff8001000000000000f0feffffffffffff800100000000000020ffffffffffffff800100000000000050ffffffffffffff01000000000000006f6bffffffffffffffffffffffffffff000000000000000060ffffffffffffff000000000000000050ffffffffffffff0000000000000000",
            )
            .unwrap();
            let legacy_main_parsed = hex::decode(
                "4349525600000000010000006d61696e2e633a3a7376632366756e6374696f6e6173742d76323a633a313a313a37396465623239623339346539623931646662303030323562323563643461346d61696e2e633a3a72756e2366756e6374696f6e6173742d76323a633a313a313a3764343932393366623638633261353563613636356637303337643533633036000000000000940000000000000078ffffffffffffff737663ffffffffffffffffffffffffff737663ffffffffffffffffffffffffff66756e6374696f6effffffffffffffff0200000002000000110000000000000011000000000000001f000000000000002d000000000000001500000000000000180000000000000001000000000000000100000000000000ad0000000000000004ffffffffffffff0000000000000000940000000000000019ffffffffffffff72756effffffffffffffffffffffffff72756effffffffffffffffffffffffff66756e6374696f6effffffffffffffff03000000030000002e000000000000002e000000000000003b000000000000004e000000000000003200000000000000350000000000000001000000000000000100000000000000ad00000000000000a5feffffffffffff00000000000000000700000000000000f8ffffffffffffff00000000000000000000000000000000737663ffffffffffffffffffffffffff000000000000000000000000000000000700000000000000b8ffffffffffffff0000000000000000a8ffffffffffffff01000000000000000000000000000000000000000000000011000000000000002d000000000000000200000000000000010000000000000072756effffffffffffffffffffffffff00000000000000000000000000000000070000000000000058ffffffffffffff000000000000000048ffffffffffffff0000000000000000000000000000000000000000000000002e000000000000004e000000000000000300000000000000000000000000000000000000000000006170692e68ffffffffffffffffffffff01000000000000006170692e68ffffffffffffffffffffff01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000600000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000006000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000001000000000000000000000000000000737663ffffffffffffffffffffffffff737663ffffffffffffffffffffffffff0100000000000000030000000000000045000000000000000000000000000000a8ffffffffffffff00000000000000003661663966353938393236393461656139373639383163316134626263626339326164316132643466653837336630643235623965353838333137623661303231343132646137366264396161306437663939333036626138646536303734336361346366396164623864666535323038343663646538353433613365666566333836343366663734366635373831343030323361663538633937383962623530306131653039613563353434326238303164636232643966333035636131386d61696e2e63ffffffffffffffffffff6d61696effffffffffffffffffffffff01000000000100000000000000000000000000000000000000000000000000000000000000000000f8faffffffffffff020000000000000040fcffffffffffff020000000000000020fdffffffffffff030000000000000060feffffffffffff01000000000000008001000000000000b8feffffffffffff8001000000000000e8feffffffffffff800100000000000018ffffffffffffff",
            )
            .unwrap();
            let legacy_main_resolved = hex::decode(
                "4349525600000000010000006d61696e2e633a3a3c6d6f64756c653e236d6f64756c65333836343366663734366635373831343030323361663538633937383962623530306131653039613563353434326238303164636232643966333035636131386d61696e2e633a3a72756e2366756e6374696f6e6173742d76323a633a313a313a3764343932393366623638633261353563613636356637303337643533633036333836343366663734366635373831343030323361663538633937383962623530306131653039613563353434326238303164636232643966333035636131386d61696e2e633a3a7376632366756e6374696f6e6173742d76323a633a313a313a373964656232396233393465396239316466623030303235623235636434613433383634336666373436663537383134303032336166353863393738396262353030613165303961356335343432623830316463623264396633303563613138000000000000009700000000000000a0feffffffffffff6d61696e2e63ffffffffffffffffffff6d61696effffffffffffffffffffffff3c6d6f64756c653effffffffffffffff3c6d6f64756c653effffffffffffffff6d6f64756c65ffffffffffffffffffff0100000001000000010100000000000000000000000000000000000000000000000000000000000080010000000000002ffeffffffffffff94000000000000005ffeffffffffffff6d61696e2e63ffffffffffffffffffff6d61696effffffffffffffffffffffff72756effffffffffffffffffffffffff72756effffffffffffffffffffffffff66756e6374696f6effffffffffffffff030000000300000000010000000000000100000000000000ad00000000000000fbfdffffffffffff800100000000000018feffffffffffff940000000000000048feffffffffffff6d61696e2e63ffffffffffffffffffff6d61696effffffffffffffffffffffff737663ffffffffffffffffffffffffff737663ffffffffffffffffffffffffff66756e6374696f6effffffffffffffff020000000200000000010000000000000100000000000000ad00000000000000e4fdffffffffffff800100000000000001feffffffffffff6d61696e2e633a3a3c6d6f64756c653e236d6f64756c656170692e683a3a3c6d6f64756c653e236d6f64756c6500000023696e636c75646520226170692e68226d61696e2e633a3a72756e2366756e6374696f6e6d61696e2e633a3a7376632366756e6374696f6e7376632829ffffffffffffffffffffff970000000000000088ffffffffffffff96000000000000008fffffffffffffff01000000000000006d61696e2e63ffffffffffffffffffff010000000000000078ffffffffffffff0100000000000000940000000000000078ffffffffffffff94000000000000007cffffffffffffff00000100000000006d61696e2e63ffffffffffffffffffff030000000000000060ffffffffffffff01000000000000003661663966353938393236393461656139373639383163316134626263626339326164316132643466653837336630643235623965353838333137623661303236616639663539383932363934616561393736393831633161346262636263393261643161326434666538373366306432356239653538383331376236613032333836343366663734366635373831343030323361663538633937383962623530306131653039613563353434326238303164636232643966333035636131386170692e68ffffffffffffffffffffff50fcffffffffffff030000000000000080feffffffffffff020000000000000010ffffffffffffff00000000000000006d61696e2e63ffffffffffffffffffff6d61696effffffffffffffffffffffff8001000000000000e0feffffffffffff800100000000000010ffffffffffffff800100000000000040ffffffffffffff01000000000000006f6bffffffffffffffffffffffffffff000000000000000050ffffffffffffff010000000000000050ffffffffffffff0000000000000000",
            )
            .unwrap();
            let mut legacy_v1_snap = orig_snap.clone();
            legacy_v1_snap.files.retain(|f| f.rel_path == "api.h" || f.rel_path == "main.c");
            legacy_v1_snap.file_deps.retain(|d| d.0 != "provider.c" && d.1 != "provider.c");
            legacy_v1_snap.unresolved_waiters.retain(|w| w.0 != "provider.c");
            for f in &mut legacy_v1_snap.files {
                if f.rel_path == "api.h" {
                    f.content_blake3 = "75a8294497116e6929bc23f6e8786ccf386213dfc95bf24ab9dfb20f3641451a".to_string();
                    f.body_fp = f.content_blake3.clone();
                    f.file_resolution_fp = "5a549685f011b6560ec4cb2224fc4569464c3787a891f98eeb6cfa6d1faddb12".to_string();
                    f.resolution_fp = "7f90f29ab616a51c8a582ec335e37f13ab0166dfce393efc0c363501389dec5c".to_string();
                    f.parsed_payload = legacy_api_parsed.clone();
                    f.resolved_payload = legacy_api_resolved.clone();
                } else {
                    f.content_blake3 = "6af9f59892694aea976981c1a4bbcbc92ad1a2d4fe873f0d25b9e588317b6a02".to_string();
                    f.body_fp = f.content_blake3.clone();
                    f.file_resolution_fp = "1412da76bd9aa0d7f99306ba8de60743ca4cf9adb8dfe520846cde8543a3efef".to_string();
                    f.resolution_fp = "38643ff746f578140023af58c9789bb500a1e09a5c5442b801dcb2d9f305ca18".to_string();
                    f.parsed_payload = legacy_main_parsed.clone();
                    f.resolved_payload = legacy_main_resolved.clone();
                }
                f.parsed_payload_blake3 = compute_framed_blob_blake3(
                    b"PARSED",
                    &f.rel_path,
                    &f.partition,
                    &f.content_blake3,
                    &f.body_fp,
                    &f.file_resolution_fp,
                    &f.resolution_fp,
                    &f.parse_status,
                    &f.resolution_completeness,
                    &f.parsed_payload,
                );
                f.resolved_payload_blake3 = compute_framed_blob_blake3(
                    b"RESOLVED",
                    &f.rel_path,
                    &f.partition,
                    &f.content_blake3,
                    &f.body_fp,
                    &f.file_resolution_fp,
                    &f.resolution_fp,
                    &f.parse_status,
                    &f.resolution_completeness,
                    &f.resolved_payload,
                );
            }
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let mut db2 =
                IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db2.write_snapshot_v3_with_stats(&legacy_v1_snap, &guard).unwrap();
        }
        crate::c_lang::reset_c_thread_parse_stats();
        let (b_v1, _, out_v1, rst_v1) = {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap()
        };
        assert!(b_v1.is_none());
        assert_eq!(out_v1, CacheLoadOutcome::IncompatibleReset);
        assert_eq!(rst_v1, 1);
        assert_eq!(crate::c_lang::c_thread_parse_stats().file_parse_calls, 0);

        // Actual captured 2f5b073 legacy CIRV v2 payload (with guard.h false Calls edge) -> IncompatibleReset(1) with 0 parses
        {
            let legacy_v2_guard_parsed = hex::decode(
                "43495256000000000200000036613031636232333166373236306333643564316537623631306564353433373139393633356330393335646266656665663236313862666335633135376534353265303538313464613464636462373430303237333337343030393364336636653062663634363563343033373664643232356137373932316235346637363761346464646263353430646230323861303931326264373536343330353865376630353037666162653330373536333332643138623963333835323830313367756172642e68ffffffffffffffffff6775617264ffffffffffffffffffffff01000000010100000000000000000000010000000000000068656c706572fffffffffffffffffffff8feffffffffffff0000000000000000e8feffffffffffff0000000000000000d8feffffffffffff0000000000000000c8feffffffffffff00000000000000008001000000000000b8feffffffffffff8001000000000000e8feffffffffffff800100000000000018ffffffffffffff",
            ).unwrap();
            let legacy_v2_guard_resolved = hex::decode(
                "43495256000000000200000067756172642e683a3a3c6d6f64756c653e236d6f64756c65376134646464626335343064623032386130393132626437353634333035386537663035303766616265333037353633333264313862396333383532383031339800000000000000a8ffffffffffffff67756172642e68ffffffffffffffffff6775617264ffffffffffffffffffffff3c6d6f64756c653effffffffffffffff3c6d6f64756c653effffffffffffffff6d6f64756c65ffffffffffffffffffff01000000010000000101000000000000000000000000000000000000000000000000000000000000800100000000000038ffffffffffffff366130316362323331663732363063336435643165376236313065643534333731393936333563303933356462666566656632363138626663356331353765343661303163623233316637323630633364356431653762363130656435343337313939363335633039333564626665666566323631386266633563313537653437613464646462633534306462303238613039313262643735363433303538653766303530376661626533303735363333326431386239633338353238303133a8feffffffffffff010000000000000030ffffffffffffff000000000000000020ffffffffffffff000000000000000067756172642e68ffffffffffffffffff6775617264ffffffffffffffffffffff8001000000000000f0feffffffffffff800100000000000020ffffffffffffff800100000000000050ffffffffffffff01000000000000006f6bffffffffffffffffffffffffffff000000000000000060ffffffffffffff000000000000000050ffffffffffffff000000000000000040ffffffffffffff0000000000000000",
            ).unwrap();
            let legacy_v2_main_parsed = hex::decode(
                "4349525600000000020000006d61696e2e633a3a68656c7065722366756e6374696f6e6173742d76323a633a313a313a33306232393563636537353461393936393731363832633836303039666235386d61696e2e633a3a72756e2366756e6374696f6e6173742d76323a633a313a313a3831613538663638626233333737623537363530323336343735633135393336000000970000000000000078ffffffffffffff68656c706572ffffffffffffffffffff68656c706572ffffffffffffffffffff66756e6374696f6effffffffffffffff01000000010000000000000000000000000000000000000018000000000000002a000000000000000b00000000000000110000000000000001000000000000000100000000000000ad0000000000000007ffffffffffffff000000000000000094000000000000001cffffffffffffff72756effffffffffffffffffffffffff72756effffffffffffffffffffffffff66756e6374696f6effffffffffffffff03000000030000003e000000000000003e000000000000004b0000000000000061000000000000004200000000000000450000000000000001000000000000000100000000000000ad00000000000000a8feffffffffffff00000000000000000700000000000000f8ffffffffffffff0000000000000000000000000000000068656c706572ffffffffffffffffffff010000000000000000000000000000000700000000000000b8ffffffffffffff0000000000000000a8ffffffffffffff01000000000000000000000000000000000000000000000000000000000000002a000000000000000100000000000000010000000000000072756effffffffffffffffffffffffff00000000000000000000000000000000070000000000000058ffffffffffffff000000000000000048ffffffffffffff0000000000000000000000000000000000000000000000003e0000000000000061000000000000000300000000000000060000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000067756172642e68ffffffffffffffffff010000000000000067756172642e68ffffffffffffffffff02000000000000002b00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000600000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000700000000000000f0ffffffffffffff000000000000000001000000000000000100000000000000000000000000000068656c706572ffffffffffffffffffff68656c706572ffffffffffffffffffff0100000000000000a0ffffffffffffff010000000000000003000000000000005500000000000000000000000000000098ffffffffffffff00000000000000003131393564666238396635613331346231333839623234633533383661356231643163336532326635313237633665623135373735323535386231653062623735316364653933386561356239313135623162643234663030613439633735376430393238366639323735373831313565616362336237303964623066613962346137316161343063313864396331323931353262386330323162346138343165396130366137646135653836646231353834333563646534633664303063376d61696e2e63ffffffffffffffffffff6d61696effffffffffffffffffffffff01000000000100000000000000000000000000000000000000000000000000000000000000000000c8faffffffffffff020000000000000010fcffffffffffff0200000000000000f0fcffffffffffff030000000000000050feffffffffffff01000000000000008001000000000000b8feffffffffffff8001000000000000e8feffffffffffff800100000000000018ffffffffffffff",
            ).unwrap();
            let legacy_v2_main_resolved = hex::decode(
                "4349525600000000020000006d61696e2e633a3a3c6d6f64756c653e236d6f64756c65346137316161343063313864396331323931353262386330323162346138343165396130366137646135653836646231353834333563646534633664303063376d61696e2e633a3a68656c7065722366756e6374696f6e6173742d76323a633a313a313a3330623239356363653735346139393639373136383263383630303966623538346137316161343063313864396331323931353262386330323162346138343165396130366137646135653836646231353834333563646534633664303063376d61696e2e633a3a72756e2366756e6374696f6e6173742d76323a633a313a313a383161353866363862623333373762353736353032333634373563313539333634613731616134306331386439633132393135326238633032316234613834316539613036613764613565383664623135383433356364653463366430306337000000009700000000000000a0feffffffffffff6d61696e2e63ffffffffffffffffffff6d61696effffffffffffffffffffffff3c6d6f64756c653effffffffffffffff3c6d6f64756c653effffffffffffffff6d6f64756c65ffffffffffffffffffff0100000001000000010100000000000000000000000000000000000000000000000000000000000080010000000000002ffeffffffffffff97000000000000005ffeffffffffffff6d61696e2e63ffffffffffffffffffff6d61696effffffffffffffffffffffff68656c706572ffffffffffffffffffff68656c706572ffffffffffffffffffff66756e6374696f6effffffffffffffff010000000100000000010000000000000100000000000000ad00000000000000fefdffffffffffff80010000000000001bfeffffffffffff94000000000000004bfeffffffffffff6d61696e2e63ffffffffffffffffffff6d61696effffffffffffffffffffffff72756effffffffffffffffffffffffff72756effffffffffffffffffffffffff66756e6374696f6effffffffffffffff030000000300000000010000000000000100000000000000ad00000000000000e7fdffffffffffff800100000000000004feffffffffffff6d61696e2e633a3a3c6d6f64756c653e236d6f64756c6567756172642e683a3a3c6d6f64756c653e236d6f64756c6523696e636c756465202267756172642e6822000000000000009200000000000000e7ffffffffffffff6d61696e2e633a3a72756e2366756e6374696f6e6d61696e2e633a3a68656c7065722366756e6374696f6e000000000068656c7065722829ffffffffffffffff970000000000000068ffffffffffffff98000000000000006fffffffffffffff01000000000000006d61696e2e63ffffffffffffffffffff020000000000000070ffffffffffffff0100000000000000940000000000000070ffffffffffffff970000000000000074ffffffffffffff00000100000000006d61696e2e63ffffffffffffffffffff030000000000000060ffffffffffffff010000000000000031313935646662383966356133313462313338396232346335333836613562316431633365323266353132376336656231353737353235353862316530626237313139356466623839663561333134623133383962323463353338366135623164316333653232663531323763366562313537373532353538623165306262373461373161613430633138643963313239313532623863303231623461383431653961303661376461356538366462313538343335636465346336643030633767756172642e68ffffffffffffffffff30fcffffffffffff030000000000000080feffffffffffff020000000000000010ffffffffffffff00000000000000006d61696e2e63ffffffffffffffffffff6d61696effffffffffffffffffffffff8001000000000000e0feffffffffffff800100000000000010ffffffffffffff800100000000000040ffffffffffffff01000000000000006f6bffffffffffffffffffffffffffff000000000000000050ffffffffffffff010000000000000050ffffffffffffff000000000000000040ffffffffffffff0000000000000000",
            ).unwrap();
            let mut legacy_v2_snap = orig_snap.clone();
            legacy_v2_snap.files.retain(|f| f.rel_path == "api.h" || f.rel_path == "main.c");
            legacy_v2_snap.file_deps.retain(|d| d.0 != "provider.c" && d.1 != "provider.c");
            legacy_v2_snap.unresolved_waiters.retain(|w| w.0 != "provider.c");
            for f in &mut legacy_v2_snap.files {
                if f.rel_path == "api.h" {
                    f.rel_path = "guard.h".to_string();
                    f.content_blake3 = "6a01cb231f7260c3d5d1e7b610ed5437199635c0935dbfefef2618bfc5c157e4".to_string();
                    f.body_fp = f.content_blake3.clone();
                    f.file_resolution_fp = "52e05814da4dcdb74002733740093d3f6e0bf6465c40376dd225a77921b54f76".to_string();
                    f.resolution_fp = "7a4dddbc540db028a0912bd75643058e7f0507fabe30756332d18b9c38528013".to_string();
                    f.parsed_payload = legacy_v2_guard_parsed.clone();
                    f.resolved_payload = legacy_v2_guard_resolved.clone();
                } else {
                    f.content_blake3 = "1195dfb89f5a314b1389b24c5386a5b1d1c3e22f5127c6eb157752558b1e0bb7".to_string();
                    f.body_fp = f.content_blake3.clone();
                    f.file_resolution_fp = "51cde938ea5b9115b1bd24f00a49c757d09286f927578115eacb3b709db0fa9b".to_string();
                    f.resolution_fp = "4a71aa40c18d9c129152b8c021b4a841e9a06a7da5e86db158435cde4c6d00c7".to_string();
                    f.parsed_payload = legacy_v2_main_parsed.clone();
                    f.resolved_payload = legacy_v2_main_resolved.clone();
                }
                f.parsed_payload_blake3 = compute_framed_blob_blake3(
                    b"PARSED",
                    &f.rel_path,
                    &f.partition,
                    &f.content_blake3,
                    &f.body_fp,
                    &f.file_resolution_fp,
                    &f.resolution_fp,
                    &f.parse_status,
                    &f.resolution_completeness,
                    &f.parsed_payload,
                );
                f.resolved_payload_blake3 = compute_framed_blob_blake3(
                    b"RESOLVED",
                    &f.rel_path,
                    &f.partition,
                    &f.content_blake3,
                    &f.body_fp,
                    &f.file_resolution_fp,
                    &f.resolution_fp,
                    &f.parse_status,
                    &f.resolution_completeness,
                    &f.resolved_payload,
                );
            }
            for d in &mut legacy_v2_snap.file_deps {
                if d.0 == "api.h" { d.0 = "guard.h".to_string(); }
                if d.1 == "api.h" { d.1 = "guard.h".to_string(); }
            }
            for w in &mut legacy_v2_snap.unresolved_waiters {
                if w.0 == "api.h" { w.0 = "guard.h".to_string(); }
            }
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let mut db2 = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db2.write_snapshot_v3_with_stats(&legacy_v2_snap, &guard).unwrap();
        }
        crate::c_lang::reset_c_thread_parse_stats();
        let (b_v2_leg, _, out_v2_leg, rst_v2_leg) = {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap()
        };
        assert!(b_v2_leg.is_none());
        assert_eq!(out_v2_leg, CacheLoadOutcome::IncompatibleReset);
        assert_eq!(rst_v2_leg, 1);
        assert_eq!(crate::c_lang::c_thread_parse_stats().file_parse_calls, 0);

        // Unsupported future CIRV v4 -> IncompatibleReset(1) with 0 parses
        {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let mut bad_v4 = orig_snap.clone();
            for f in &mut bad_v4.files {
                f.parsed_payload[8..12].copy_from_slice(&4u32.to_le_bytes());
                f.resolved_payload[8..12].copy_from_slice(&4u32.to_le_bytes());
                f.parsed_payload_blake3 = compute_framed_blob_blake3(
                    b"PARSED",
                    &f.rel_path,
                    &f.partition,
                    &f.content_blake3,
                    &f.body_fp,
                    &f.file_resolution_fp,
                    &f.resolution_fp,
                    &f.parse_status,
                    &f.resolution_completeness,
                    &f.parsed_payload,
                );
                f.resolved_payload_blake3 = compute_framed_blob_blake3(
                    b"RESOLVED",
                    &f.rel_path,
                    &f.partition,
                    &f.content_blake3,
                    &f.body_fp,
                    &f.file_resolution_fp,
                    &f.resolution_fp,
                    &f.parse_status,
                    &f.resolution_completeness,
                    &f.resolved_payload,
                );
            }
            let mut db2 =
                IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db2.write_snapshot_v3_with_stats(&bad_v4, &guard).unwrap();
        }
        crate::c_lang::reset_c_thread_parse_stats();
        let (b_v4, _, out_v4, rst_v4) = {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap()
        };
        assert!(b_v4.is_none());
        assert_eq!(out_v4, CacheLoadOutcome::IncompatibleReset);
        assert_eq!(rst_v4, 1);
        assert_eq!(crate::c_lang::c_thread_parse_stats().file_parse_calls, 0);

        // Mixed CIRV framing (v3 parsed + v2 resolved on one file) -> CorruptReset(1) with 0 parses
        {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let mut mixed = orig_snap.clone();
            if let Some(f) = mixed.files.iter_mut().find(|f| f.rel_path == "main.c") {
                f.resolved_payload[8..12].copy_from_slice(&2u32.to_le_bytes());
                f.resolved_payload_blake3 = compute_framed_blob_blake3(
                    b"RESOLVED",
                    &f.rel_path,
                    &f.partition,
                    &f.content_blake3,
                    &f.body_fp,
                    &f.file_resolution_fp,
                    &f.resolution_fp,
                    &f.parse_status,
                    &f.resolution_completeness,
                    &f.resolved_payload,
                );
            }
            let mut db2 =
                IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db2.write_snapshot_v3_with_stats(&mixed, &guard).unwrap();
        }
        crate::c_lang::reset_c_thread_parse_stats();
        let (b_mix, _, out_mix, rst_mix) = {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap()
        };
        assert!(b_mix.is_none());
        assert_eq!(out_mix, CacheLoadOutcome::CorruptReset);
        assert_eq!(rst_mix, 1);
        assert_eq!(crate::c_lang::c_thread_parse_stats().file_parse_calls, 0);

        // Cross-file mixed CIRV framing (api.h v3 + main.c v2) -> CorruptReset(1) with 0 parses
        {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let mut cross_mix = orig_snap.clone();
            if let Some(f) = cross_mix.files.iter_mut().find(|f| f.rel_path == "main.c") {
                f.parsed_payload[8..12].copy_from_slice(&2u32.to_le_bytes());
                f.resolved_payload[8..12].copy_from_slice(&2u32.to_le_bytes());
                f.parsed_payload_blake3 = compute_framed_blob_blake3(
                    b"PARSED",
                    &f.rel_path,
                    &f.partition,
                    &f.content_blake3,
                    &f.body_fp,
                    &f.file_resolution_fp,
                    &f.resolution_fp,
                    &f.parse_status,
                    &f.resolution_completeness,
                    &f.parsed_payload,
                );
                f.resolved_payload_blake3 = compute_framed_blob_blake3(
                    b"RESOLVED",
                    &f.rel_path,
                    &f.partition,
                    &f.content_blake3,
                    &f.body_fp,
                    &f.file_resolution_fp,
                    &f.resolution_fp,
                    &f.parse_status,
                    &f.resolution_completeness,
                    &f.resolved_payload,
                );
            }
            let mut db2 =
                IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db2.write_snapshot_v3_with_stats(&cross_mix, &guard).unwrap();
        }
        crate::c_lang::reset_c_thread_parse_stats();
        let (b_cmix, _, out_cmix, rst_cmix) = {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap()
        };
        assert!(b_cmix.is_none());
        assert_eq!(out_cmix, CacheLoadOutcome::CorruptReset);
        assert_eq!(rst_cmix, 1);
        assert_eq!(crate::c_lang::c_thread_parse_stats().file_parse_calls, 0);

        // Corrupt parsed_payload digest -> CorruptReset(1) with 0 parses
        {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let mut db =
                IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            let mut bad_corrupt = orig_snap.clone();
            bad_corrupt.files[0].parsed_payload[12] ^= 0xFF;
            db.write_snapshot_v3_with_stats(&bad_corrupt, &guard).unwrap();
        }
        crate::c_lang::reset_c_thread_parse_stats();
        let (b_cor, _, out_cor, rst_cor) = {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap()
        };
        assert!(b_cor.is_none());
        assert_eq!(out_cor, CacheLoadOutcome::CorruptReset);
        assert_eq!(rst_cor, 1);
        assert_eq!(crate::c_lang::c_thread_parse_stats().file_parse_calls, 0);

        // Synthetic admission_rule_ver=99 and resolution_fp tamper -> IncompatibleReset(1) with 0 parses
        for tamper_kind in [0u8, 1u8] {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let mut db =
                IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            let mut bad = orig_snap.clone();
            for f in &mut bad.files {
                if f.rel_path == "main.c" {
                    let mut dto = crate::c_ir::CGraphBuilder::decode_c_parsed_dto_for_test(&f.parsed_payload);
                    if tamper_kind == 0 {
                        dto.admission_rule_ver = 99;
                    } else {
                        dto.resolution_fp = "synthetic-tampered-res-fp".to_string();
                        f.resolution_fp = dto.resolution_fp.clone();
                    }
                    f.parsed_payload = crate::c_ir::CGraphBuilder::encode_c_parsed_dto_for_test(&dto);
                    f.parsed_payload_blake3 = compute_framed_blob_blake3(
                        b"PARSED",
                        &f.rel_path,
                        &f.partition,
                        &f.content_blake3,
                        &f.body_fp,
                        &f.file_resolution_fp,
                        &f.resolution_fp,
                        &f.parse_status,
                        &f.resolution_completeness,
                        &f.parsed_payload,
                    );
                    f.resolved_payload_blake3 = compute_framed_blob_blake3(
                        b"RESOLVED",
                        &f.rel_path,
                        &f.partition,
                        &f.content_blake3,
                        &f.body_fp,
                        &f.file_resolution_fp,
                        &f.resolution_fp,
                        &f.parse_status,
                        &f.resolution_completeness,
                        &f.resolved_payload,
                    );
                }
            }
            db.write_snapshot_v3_with_stats(&bad, &guard).unwrap();
            drop(db);
            crate::c_lang::reset_c_thread_parse_stats();
            let (b_tamp, _, out_tamp, rst_tamp) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert!(b_tamp.is_none());
            assert_eq!(out_tamp, CacheLoadOutcome::IncompatibleReset);
            assert_eq!(rst_tamp, 1);
            assert_eq!(crate::c_lang::c_thread_parse_stats().file_parse_calls, 0);
        }
    }

    #[test]
    fn p2b5_c_cc20_five_way_exact_equality_all_nine_transitions() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        fs::create_dir_all(&ws).unwrap();

        let api_h = b"#ifndef API_H\n#define API_H\nint svc(int x);\n#endif\n".to_vec();
        let prov_c = b"#include \"api.h\"\nint svc(int x) { return x + 1; }\n".to_vec();
        let main_c = b"#include \"api.h\"\nint run(void) { return svc(1); }\n".to_vec();

        fs::write(ws.join("api.h"), &api_h).unwrap();
        fs::write(ws.join("prov.c"), &prov_c).unwrap();
        fs::write(ws.join("main.c"), &main_c).unwrap();

        type CTransition<'a> = (&'a str, BTreeMap<String, Vec<u8>>, BTreeSet<String>);
        let transitions: Vec<CTransition<'_>> = vec![
            // 1. Header removal -> unresolved, then 2. Header addition -> resolved
            ("remove_header", BTreeMap::new(), BTreeSet::from(["api.h".to_string()])),
            ("add_header", BTreeMap::from([("api.h".to_string(), api_h.clone())]), BTreeSet::new()),
            // 3. .h dialect flip (C++ marker -> excluded) then restore
            ("dialect_cpp_h", BTreeMap::from([("api.h".to_string(), b"class X {};\nint svc(int x);\n".to_vec())]), BTreeSet::new()),
            ("dialect_c_h", BTreeMap::from([("api.h".to_string(), api_h.clone())]), BTreeSet::new()),
            // 4. Proto/def type compatibility change then restore
            ("type_mismatch", BTreeMap::from([("prov.c".to_string(), b"#include \"api.h\"\ndouble svc(double x) { return x; }\n".to_vec())]), BTreeSet::new()),
            ("type_match", BTreeMap::from([("prov.c".to_string(), prov_c.clone())]), BTreeSet::new()),
            // 5. Effective linkage flip (static) then restore
            ("linkage_static", BTreeMap::from([("prov.c".to_string(), b"#include \"api.h\"\nstatic int svc(int x) { return x; }\n".to_vec())]), BTreeSet::new()),
            ("linkage_ext", BTreeMap::from([("prov.c".to_string(), prov_c.clone())]), BTreeSet::new()),
            // 6. Competing provider add/remove
            ("comp_add", BTreeMap::from([("comp.c".to_string(), b"#include \"api.h\"\nint svc(int x) { return x + 2; }\n".to_vec())]), BTreeSet::new()),
            ("comp_rem", BTreeMap::new(), BTreeSet::from(["comp.c".to_string()])),
            // 7. Include ordering/visibility flip (call before #include) then restore
            ("order_bad", BTreeMap::from([("main.c".to_string(), b"int run(void) { return svc(1); }\n#include \"api.h\"\n".to_vec())]), BTreeSet::new()),
            ("order_ok", BTreeMap::from([("main.c".to_string(), main_c.clone())]), BTreeSet::new()),
            // 8. Guard collision add/remove
            ("guard_collide", BTreeMap::from([
                ("dup.h".to_string(), b"#ifndef API_H\n#define API_H\nint other(int x);\n#endif\n".to_vec()),
                ("main.c".to_string(), b"#include \"api.h\"\n#include \"dup.h\"\nint run(void) { return svc(1); }\n".to_vec()),
            ]), BTreeSet::new()),
            ("guard_clean", BTreeMap::from([("main.c".to_string(), main_c.clone())]), BTreeSet::from(["dup.h".to_string()])),
            // 9. Macro/conditional uncertainty + restore + provider completeness + restore
            ("macro_taint", BTreeMap::from([("main.c".to_string(), b"#define K 1\n#include \"api.h\"\nint run(void) { return svc(1); }\n".to_vec())]), BTreeSet::new()),
            ("macro_clean", BTreeMap::from([("main.c".to_string(), main_c.clone())]), BTreeSet::new()),
            ("prov_incomplete", BTreeMap::from([
                ("prov.c".to_string(), b"#include <stdio.h>\n#include \"api.h\"\nint svc(int x) { return x; }\n".to_vec()),
            ]), BTreeSet::new()),
            ("restore_all", BTreeMap::from([("prov.c".to_string(), prov_c)]), BTreeSet::new()),
        ];

        let assert_svc_call = |g: &crate::ir::GraphIr, expected: bool, label: &str| {
            let edge_opt = g.edges.iter().find(|e| {
                e.src == "main.c::run#function"
                    && e.dst == "prov.c::svc#function"
                    && e.relation == RelationKind::Calls
            });
            if expected {
                let e = edge_opt.unwrap_or_else(|| panic!("expected Calls edge at {label}"));
                assert_eq!(e.confidence, Confidence::Extracted, "at {label}");
                assert_eq!(e.provenance.site_file, "main.c", "at {label}");
                assert_eq!(e.provenance.site_line, 2, "at {label}");
            } else {
                assert!(edge_opt.is_none(), "prohibited Calls edge at {label}");
            }
        };

        for (label, upd, rem) in transitions {
            let _ = fs::remove_dir_all(&graphs);
            let cold_before = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
            let mut inc = cold_before.clone();
            let pub1 = GraphPublisher::publish_worktree_with_full_options(
                &ws,
                &graphs,
                &PublishOptions::default(),
                &mut PublishHooks::default(),
                ScanOptions {
                    enabled_langs_mask: LANG_MASK_C,
                    ..ScanOptions::default()
                },
                CachePolicy::Enabled,
                IrCacheLimits::default(),
                CommunityPolicy::default(),
            )
            .unwrap();
            assert_eq!(pub1.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);

            let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
            let compat = IrCacheCompatKey::current_for_worktree(
                layout.worktree_id.clone(),
                LANG_MASK_C,
                RESOLUTION_PROFILE_ID_V1,
            );
            crate::c_lang::reset_c_thread_parse_stats();
            let mut hyd = {
                let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
                let guard = lock.acquire().unwrap();
                let (b_opt, _, out, _) = IrCache::load_and_hydrate(
                    &layout,
                    &guard,
                    &compat,
                    IrCacheLimits::default(),
                    CachePolicy::Enabled,
                )
                .unwrap();
                assert_eq!(out, CacheLoadOutcome::Hit);
                assert_eq!(crate::c_lang::c_thread_parse_stats().file_parse_calls, 0);
                b_opt.unwrap()
            };
            assert_eq!(hyd.graph(), cold_before.graph());

            for r in &rem {
                let _ = fs::remove_file(ws.join(r));
            }
            for (k, v) in &upd {
                fs::write(ws.join(k), v).unwrap();
            }

            inc.apply_changes(&upd, &rem, &BTreeMap::new(), &BTreeSet::new())
                .unwrap();
            hyd.apply_changes(&upd, &rem, &BTreeMap::new(), &BTreeSet::new())
                .unwrap();
            let fresh_cold = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
            assert_eq!(inc.graph(), fresh_cold.graph());
            assert_eq!(hyd.graph(), fresh_cold.graph());

            let g = fresh_cold.graph();
            match label {
                "add_header" | "dialect_c_h" | "type_match" | "linkage_ext" | "comp_rem"
                | "order_ok" | "guard_clean" | "macro_clean" | "restore_all" => {
                    assert_svc_call(g, true, label);
                    assert!(g.edges.iter().any(|e| {
                        e.src == "main.c::<module>#module"
                            && e.dst == "api.h::<module>#module"
                            && e.relation == RelationKind::ImportsFrom
                            && e.confidence == Confidence::Extracted
                    }), "missing ImportsFrom at {label}");
                }
                "remove_header" => {
                    assert_svc_call(g, false, label);
                    assert!(g.unresolved_references.iter().any(|u| {
                        u.file == "main.c"
                            && u.kind == crate::ir::UnresolvedRefKind::Import
                            && u.reason == crate::ir::UnresolvedRefReason::ExternalOrMissingModule
                    }), "expected ExternalOrMissingModule import at {label}");
                }
                "dialect_cpp_h" => {
                    assert_svc_call(g, false, label);
                    assert!(!g.files.contains_key("api.h"));
                    assert!(g.unresolved_references.iter().any(|u| {
                        u.file == "main.c"
                            && u.kind == crate::ir::UnresolvedRefKind::Import
                            && matches!(u.reason, crate::ir::UnresolvedRefReason::UnsupportedBuildConfig { .. })
                    }), "expected UnsupportedBuildConfig import at {label}");
                }
                "type_mismatch" | "linkage_static" => {
                    assert_svc_call(g, false, label);
                    assert!(g.unresolved_references.iter().any(|u| {
                        u.file == "main.c"
                            && u.kind == crate::ir::UnresolvedRefKind::Call
                            && u.raw_target == "svc"
                            && matches!(
                                u.reason,
                                crate::ir::UnresolvedRefReason::SymbolNotFoundInModule
                                    | crate::ir::UnresolvedRefReason::ExternalOrMissingModule
                                    | crate::ir::UnresolvedRefReason::UnsupportedBuildConfig { .. }
                            )
                    }), "expected unresolved call at {label}");
                }
                "comp_add" => {
                    assert_svc_call(g, false, label);
                    assert!(!g.edges.iter().any(|e| e.dst == "comp.c::svc#function" && e.relation == RelationKind::Calls));
                    assert!(g.unresolved_references.iter().any(|u| {
                        u.file == "main.c"
                            && u.kind == crate::ir::UnresolvedRefKind::Call
                            && u.raw_target == "svc"
                            && matches!(u.reason, crate::ir::UnresolvedRefReason::AmbiguousTarget { ref candidates } if candidates.len() == 2)
                    }), "expected AmbiguousTarget at {label}");
                }
                "order_bad" => {
                    assert_svc_call(g, false, label);
                    assert!(g.unresolved_references.iter().any(|u| {
                        u.file == "main.c"
                            && u.kind == crate::ir::UnresolvedRefKind::Call
                            && u.raw_target == "svc"
                            && u.reason == crate::ir::UnresolvedRefReason::UnboundName
                    }), "expected UnboundName at {label}");
                }
                "guard_collide" | "macro_taint" | "prov_incomplete" => {
                    assert_svc_call(g, false, label);
                    assert!(g.unresolved_references.iter().any(|u| {
                        u.file == "main.c"
                            && u.kind == crate::ir::UnresolvedRefKind::Call
                            && u.raw_target == "svc"
                            && matches!(
                                u.reason,
                                crate::ir::UnresolvedRefReason::MacroOrCfgUnsupported
                                    | crate::ir::UnresolvedRefReason::ExternalOrMissingModule
                            )
                    }), "expected MacroOrCfgUnsupported/ExternalOrMissingModule at {label}");
                }
                other => panic!("unhandled label {other}"),
            }
        }
    }

    #[test]
    fn p2b5_c_r01_r04_five_way_semantic_and_rejected_inventory_transitions() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        fs::create_dir_all(&ws).unwrap();

        let api_h = b"int svc(int x);\n";
        let prov_c = b"#include \"api.h\"\nint svc(int x) { return x + 1; }\n";
        let main_c = b"#include \"api.h\"\nint run(void) { return svc(1); }\n";
        fs::write(ws.join("api.h"), api_h).unwrap();
        fs::write(ws.join("prov.c"), prov_c).unwrap();
        fs::write(ws.join("main.c"), main_c).unwrap();

        let assert_5way_step = |ws_dir: &std::path::Path,
                                graphs_dir: &std::path::Path,
                                expected_call: bool,
                                expected_unres: Option<crate::ir::UnresolvedRefReason>,
                                expected_zero_reparses: bool| {
            let cold_before = WorkspaceGraphBuilder::build_full_from_dir(ws_dir).unwrap();
            let _ = fs::remove_dir_all(graphs_dir);
            let pub1 = GraphPublisher::publish_worktree_with_full_options(
                ws_dir,
                graphs_dir,
                &PublishOptions::default(),
                &mut PublishHooks::default(),
                ScanOptions {
                    enabled_langs_mask: LANG_MASK_C,
                    ..ScanOptions::default()
                },
                CachePolicy::Enabled,
                IrCacheLimits::default(),
                CommunityPolicy::default(),
            )
            .unwrap();
            assert_eq!(pub1.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
            let layout = GraphPublisher::layout_for_worktree(ws_dir, graphs_dir).unwrap();
            let compat = IrCacheCompatKey::current_for_worktree(
                layout.worktree_id.clone(),
                LANG_MASK_C,
                RESOLUTION_PROFILE_ID_V1,
            );
            crate::c_lang::reset_c_thread_parse_stats();
            let hyd = {
                let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
                let guard = lock.acquire().unwrap();
                let (b_opt, _, out, _) = IrCache::load_and_hydrate(
                    &layout,
                    &guard,
                    &compat,
                    IrCacheLimits::default(),
                    CachePolicy::Enabled,
                )
                .unwrap();
                assert_eq!(out, CacheLoadOutcome::Hit);
                assert_eq!(crate::c_lang::c_thread_parse_stats().file_parse_calls, 0);
                b_opt.unwrap()
            };
            assert_eq!(hyd.graph(), cold_before.graph());
            let g = cold_before.graph();
            let has_edge = g.edges.iter().any(|e| {
                e.src == "main.c::run#function"
                    && e.dst == "prov.c::svc#function"
                    && e.relation == RelationKind::Calls
                    && e.confidence == Confidence::Extracted
            });
            assert_eq!(has_edge, expected_call);
            if let Some(reason) = expected_unres {
                assert!(
                    g.unresolved_references.iter().any(|u| u.reason == reason),
                    "missing expected unresolved reason {reason:?}"
                );
            }
            if expected_zero_reparses {
                assert_eq!(crate::c_lang::c_thread_parse_stats().file_parse_calls, 0);
            }
        };

        // Initial positive state
        assert_5way_step(&ws, &graphs, true, None, true);

        // D-CR04C inventory-only transitions with hydrated -> mutation -> fresh cold:
        // 1. Add competing dialect-rejected sub/api.h (admitted sources unchanged!)
        fs::create_dir_all(ws.join("sub")).unwrap();
        fs::write(ws.join("sub/api.h"), b"class CppOnly {};\n").unwrap();
        let snap_rej = crate::scanner::scan_workspace_worktree_with_options(
            &ws,
            &crate::scanner::ScanHooks::default(),
            ScanOptions { enabled_langs_mask: LANG_MASK_C, ..ScanOptions::default() },
        ).unwrap();
        assert!(snap_rej.c_rejected_header_paths.contains("sub/api.h"));
        assert!(!snap_rej.sources.contains_key("sub/api.h"));
        let pub_rej = GraphPublisher::publish_worktree_with_full_options(
            &ws,
            &graphs,
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            ScanOptions { enabled_langs_mask: LANG_MASK_C, ..ScanOptions::default() },
            CachePolicy::Enabled,
            IrCacheLimits::default(),
            CommunityPolicy::default(),
        ).unwrap();
        assert_eq!(pub_rej.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(pub_rej.cache_stats.files_reparsed, 0);
        assert_5way_step(
            &ws,
            &graphs,
            false,
            Some(crate::ir::UnresolvedRefReason::AmbiguousTarget {
                candidates: vec!["api.h".to_string(), "sub/api.h".to_string()],
            }),
            true,
        );

        // 2. Rename rejected header sub/api.h -> sub/alt_api.h (ambiguity cleared with 0 reparses!)
        fs::rename(ws.join("sub/api.h"), ws.join("sub/alt_api.h")).unwrap();
        let pub_ren = GraphPublisher::publish_worktree_with_full_options(
            &ws,
            &graphs,
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            ScanOptions { enabled_langs_mask: LANG_MASK_C, ..ScanOptions::default() },
            CachePolicy::Enabled,
            IrCacheLimits::default(),
            CommunityPolicy::default(),
        ).unwrap();
        assert_eq!(pub_ren.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(pub_ren.cache_stats.files_reparsed, 0);
        assert_5way_step(&ws, &graphs, true, None, true);

        // 3. Remove rejected header + 4. Rejected->Admitted->Rejected flip on sub/api.h
        fs::remove_file(ws.join("sub/alt_api.h")).unwrap();
        fs::write(ws.join("sub/api.h"), b"int unrelated(void);\n").unwrap();
        assert_5way_step(
            &ws,
            &graphs,
            false,
            Some(crate::ir::UnresolvedRefReason::AmbiguousTarget {
                candidates: vec!["api.h".to_string(), "sub/api.h".to_string()],
            }),
            true,
        );
        fs::write(ws.join("sub/api.h"), b"class CppFlip {};\n").unwrap();
        assert_5way_step(
            &ws,
            &graphs,
            false,
            Some(crate::ir::UnresolvedRefReason::AmbiguousTarget {
                candidates: vec!["api.h".to_string(), "sub/api.h".to_string()],
            }),
            true,
        );
        fs::remove_file(ws.join("sub/api.h")).unwrap();
        assert_5way_step(&ws, &graphs, true, None, true);

        // 5. C-R03 body preprocessor taint -> restore
        fs::write(ws.join("main.c"), b"#include \"api.h\"\nvoid cfg(void) {\n#define svc other\n}\nint run(void) { return svc(1); }\n").unwrap();
        assert_5way_step(&ws, &graphs, false, Some(crate::ir::UnresolvedRefReason::MacroOrCfgUnsupported), true);
        fs::write(ws.join("main.c"), main_c).unwrap();
        assert_5way_step(&ws, &graphs, true, None, true);

        // 6. C-R01 incompatible arg -> restore
        fs::write(ws.join("main.c"), b"#include \"api.h\"\nint run(void) { double v = 1.0; return svc(v); }\n").unwrap();
        assert_5way_step(
            &ws,
            &graphs,
            false,
            Some(crate::ir::UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "call-site argument type compatibility not positively established".to_string(),
            }),
            true,
        );
        fs::write(ws.join("main.c"), main_c).unwrap();
        assert_5way_step(&ws, &graphs, true, None, true);

        // 7. C-R02 declarator order positive -> negative -> positive
        let r02_pos = b"#include \"api.h\"\nstatic int helper(void) { return 1; }\nstatic int other(void) { return 2; }\nint run(void) { return helper() + svc(1); }\n";
        let r02_neg = b"#include \"api.h\"\nstatic int helper(void) { return 1; }\nstatic int other(void) { return 2; }\nint run(void) { int (*helper)(void) = other, result = helper(); return result + svc(1); }\n";
        fs::write(ws.join("main.c"), r02_pos).unwrap();
        assert_5way_step(&ws, &graphs, true, None, true);
        let g_r02_pos = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap().into_graph();
        assert!(g_r02_pos.edges.iter().any(|e| {
            e.src == "main.c::run#function" && e.dst == "main.c::helper#function" && e.relation == RelationKind::Calls
        }));
        fs::write(ws.join("main.c"), r02_neg).unwrap();
        assert_5way_step(&ws, &graphs, true, Some(crate::ir::UnresolvedRefReason::DynamicCallee), true);
        let g_r02_neg = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap().into_graph();
        assert!(!g_r02_neg.edges.iter().any(|e| {
            e.src == "main.c::run#function" && e.dst == "main.c::helper#function" && e.relation == RelationKind::Calls
        }));
        fs::write(ws.join("main.c"), main_c).unwrap();
        assert_5way_step(&ws, &graphs, true, None, true);

        // 8. C-R04-A unincluded unused.h -> ExternalOrMissingModule, then restore prov.c
        fs::remove_file(ws.join("prov.c")).unwrap();
        fs::write(ws.join("unused.h"), b"int svc(int x) { return x + 9; }\n").unwrap();
        assert_5way_step(
            &ws,
            &graphs,
            false,
            Some(crate::ir::UnresolvedRefReason::ExternalOrMissingModule),
            true,
        );
        let g_r04a = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap().into_graph();
        assert!(g_r04a.nodes.contains_key("unused.h::svc#function"));
        assert!(!g_r04a.edges.iter().any(|e| e.dst == "unused.h::svc#function" && e.relation == RelationKind::Calls));
        fs::remove_file(ws.join("unused.h")).unwrap();
        fs::write(ws.join("prov.c"), prov_c).unwrap();
        assert_5way_step(&ws, &graphs, true, None, true);

        // 9. C-R04-B transitive guard collision + competing internal defs (5-way)
        fs::write(ws.join("leaf.h"), b"#ifndef SHARED_G\n#define SHARED_G\nstatic int leaf(void) { return 1; }\n#endif\n").unwrap();
        fs::write(ws.join("wrapper.h"), b"#include \"leaf.h\"\nstatic int wrap(void) { return leaf(); }\n").unwrap();
        fs::write(ws.join("main.c"), b"#include \"api.h\"\n#include \"wrapper.h\"\nint run(void) { return wrap() + svc(1); }\n").unwrap();
        assert_5way_step(&ws, &graphs, true, None, true);
        let g_wrap_ok = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap().into_graph();
        assert!(g_wrap_ok.edges.iter().any(|e| {
            e.src == "wrapper.h::wrap#function" && e.dst == "leaf.h::leaf#function" && e.relation == RelationKind::Calls
        }));
        fs::write(ws.join("first.h"), b"#ifndef SHARED_G\n#define SHARED_G\n#endif\n").unwrap();
        fs::write(ws.join("main.c"), b"#include \"api.h\"\n#include \"first.h\"\n#include \"wrapper.h\"\nint run(void) { return wrap() + svc(1); }\n").unwrap();
        assert_5way_step(&ws, &graphs, false, Some(crate::ir::UnresolvedRefReason::MacroOrCfgUnsupported), true);
        let g_wrap_bad = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap().into_graph();
        assert!(!g_wrap_bad.edges.iter().any(|e| {
            e.src == "wrapper.h::wrap#function" && e.dst == "leaf.h::leaf#function" && e.relation == RelationKind::Calls
        }));
        fs::remove_file(ws.join("first.h")).unwrap();
        fs::remove_file(ws.join("wrapper.h")).unwrap();
        fs::remove_file(ws.join("leaf.h")).unwrap();

        // Competing internal defs h1.h + h2.h
        fs::write(ws.join("h1.h"), b"static int dup(void) { return 1; }\n").unwrap();
        fs::write(ws.join("main.c"), b"#include \"api.h\"\n#include \"h1.h\"\nint run(void) { return dup() + svc(1); }\n").unwrap();
        assert_5way_step(&ws, &graphs, true, None, true);
        fs::write(ws.join("h2.h"), b"static int dup(void) { return 2; }\n").unwrap();
        fs::write(ws.join("main.c"), b"#include \"api.h\"\n#include \"h1.h\"\n#include \"h2.h\"\nint run(void) { return dup() + svc(1); }\n").unwrap();
        assert_5way_step(
            &ws,
            &graphs,
            true,
            Some(crate::ir::UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "conflicting or unsupported declaration linkage/attributes".to_string(),
            }),
            true,
        );
        let g_comp_int = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap().into_graph();
        assert!(!g_comp_int.edges.iter().any(|e| e.dst == "h2.h::dup#function" && e.relation == RelationKind::Calls));
        fs::remove_file(ws.join("h1.h")).unwrap();
        fs::remove_file(ws.join("h2.h")).unwrap();
        fs::write(ws.join("main.c"), main_c).unwrap();
        assert_5way_step(&ws, &graphs, true, None, true);

        // 10. D-CR04C last admitted C input removal leaving only rejected sub/api.h on disk
        fs::create_dir_all(ws.join("sub")).unwrap();
        fs::write(ws.join("sub/api.h"), b"class OnlyRejected {};\n").unwrap();
        let mut hyd_last = {
            let _ = fs::remove_dir_all(&graphs);
            GraphPublisher::publish_worktree_with_full_options(
                &ws,
                &graphs,
                &PublishOptions::default(),
                &mut PublishHooks::default(),
                ScanOptions { enabled_langs_mask: LANG_MASK_C, ..ScanOptions::default() },
                CachePolicy::Enabled,
                IrCacheLimits::default(),
                CommunityPolicy::default(),
            ).unwrap();
            let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
            let compat = IrCacheCompatKey::current_for_worktree(
                layout.worktree_id.clone(),
                LANG_MASK_C,
                RESOLUTION_PROFILE_ID_V1,
            );
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            IrCache::load_and_hydrate(&layout, &guard, &compat, IrCacheLimits::default(), CachePolicy::Enabled)
                .unwrap()
                .0
                .unwrap()
        };
        let rem_all = BTreeSet::from(["api.h".to_string(), "prov.c".to_string(), "main.c".to_string()]);
        for r in &rem_all {
            fs::remove_file(ws.join(r)).unwrap();
        }
        hyd_last.apply_changes(&BTreeMap::new(), &rem_all, &BTreeMap::new(), &BTreeSet::new()).unwrap();
        let fresh_empty = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert_eq!(hyd_last.graph(), fresh_empty.graph());
        assert!(fresh_empty.graph().files.is_empty());
    }

    #[test]
    fn p2b5_c_res_guard_and_empty_partition_five_way_transitions() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        fs::create_dir_all(&ws).unwrap();

        // Part 1: C-R03-R 5-way guard macro collision -> non-colliding -> collision -> clean
        let clean_guard = b"#ifndef GUARD_H\n#define GUARD_H\n#endif\n";
        let collide_guard = b"#ifndef helper\n#define helper\n#endif\n";
        let main_c = b"static int helper(int x) { return x + 1; }\n#include \"guard.h\"\nint run(void) { return helper(1); }\n";
        fs::write(ws.join("guard.h"), clean_guard).unwrap();
        fs::write(ws.join("main.c"), main_c).unwrap();

        let pub1 = GraphPublisher::publish_worktree_with_full_options(
            &ws,
            &graphs,
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            ScanOptions { enabled_langs_mask: LANG_MASK_C, ..ScanOptions::default() },
            CachePolicy::Enabled,
            IrCacheLimits::default(),
            CommunityPolicy::default(),
        ).unwrap();
        assert_eq!(pub1.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);

        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
        let compat = IrCacheCompatKey::current_for_worktree(
            layout.worktree_id.clone(),
            LANG_MASK_C,
            RESOLUTION_PROFILE_ID_V1,
        );
        crate::c_lang::reset_c_thread_parse_stats();
        let mut hyd = {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let (b, _, out, _) = IrCache::load_and_hydrate(&layout, &guard, &compat, IrCacheLimits::default(), CachePolicy::Enabled).unwrap();
            assert_eq!(out, CacheLoadOutcome::Hit);
            assert_eq!(crate::c_lang::c_thread_parse_stats().file_parse_calls, 0);
            b.unwrap()
        };
        let mut inc = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert_eq!(hyd.graph(), inc.graph());
        assert!(inc.graph().edges.iter().any(|e| {
            e.src == "main.c::run#function" && e.dst == "main.c::helper#function" && e.relation == RelationKind::Calls
        }));

        // Flip guard.h -> #ifndef helper / #define helper / #endif
        fs::write(ws.join("guard.h"), collide_guard).unwrap();
        let upd_col = BTreeMap::from([("guard.h".to_string(), collide_guard.to_vec())]);
        inc.apply_changes(&upd_col, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        hyd.apply_changes(&upd_col, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        let cold_col = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert_eq!(inc.graph(), cold_col.graph());
        assert_eq!(hyd.graph(), cold_col.graph());
        assert!(!cold_col.graph().edges.iter().any(|e| {
            e.src == "main.c::run#function" && e.dst == "main.c::helper#function" && e.relation == RelationKind::Calls
        }));
        assert!(cold_col.graph().edges.iter().any(|e| {
            e.src == "main.c::<module>#module" && e.dst == "guard.h::<module>#module" && e.relation == RelationKind::ImportsFrom
        }));
        assert!(cold_col.graph().unresolved_references.iter().any(|u| {
            u.file == "main.c" && u.raw_target == "helper" && u.reason == crate::ir::UnresolvedRefReason::MacroOrCfgUnsupported
        }));

        // Flip guard.h back to non-colliding GUARD_H -> Calls restored
        fs::write(ws.join("guard.h"), clean_guard).unwrap();
        let upd_cln = BTreeMap::from([("guard.h".to_string(), clean_guard.to_vec())]);
        inc.apply_changes(&upd_cln, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        hyd.apply_changes(&upd_cln, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        let cold_cln = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert_eq!(inc.graph(), cold_cln.graph());
        assert_eq!(hyd.graph(), cold_cln.graph());
        assert!(cold_cln.graph().edges.iter().any(|e| {
            e.src == "main.c::run#function" && e.dst == "main.c::helper#function" && e.relation == RelationKind::Calls
        }));

        // Part 2: C-R04-C-R GraphPublisher scan/hydration followed by complete C partition removal & recreation
        let ws2 = tmp.path().join("ws2");
        let graphs2 = tmp.path().join("graphs2");
        fs::create_dir_all(ws2.join("sub")).unwrap();
        let api_h = b"int svc(int x);\n";
        let sub_api_h = b"class CppOnly {};\n";
        let svc_c = b"#include \"api.h\"\nint svc(int x) { return x; }\nint run(void) { return svc(1); }\n";
        fs::write(ws2.join("api.h"), api_h).unwrap();
        fs::write(ws2.join("sub/api.h"), sub_api_h).unwrap();
        fs::write(ws2.join("main.c"), svc_c).unwrap();

        let p_init = GraphPublisher::publish_worktree_with_full_options(
            &ws2,
            &graphs2,
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            ScanOptions { enabled_langs_mask: LANG_MASK_C, ..ScanOptions::default() },
            CachePolicy::Enabled,
            IrCacheLimits::default(),
            CommunityPolicy::default(),
        ).unwrap();
        assert_eq!(p_init.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);

        // Mutation 1: Remove main.c and api.h while sub/api.h remains unchanged -> empty graph & 0 cache rows
        fs::remove_file(ws2.join("main.c")).unwrap();
        fs::remove_file(ws2.join("api.h")).unwrap();
        let p_empty = GraphPublisher::publish_worktree_with_full_options(
            &ws2,
            &graphs2,
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            ScanOptions { enabled_langs_mask: LANG_MASK_C, ..ScanOptions::default() },
            CachePolicy::Enabled,
            IrCacheLimits::default(),
            CommunityPolicy::default(),
        ).unwrap();
        assert_eq!(p_empty.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        let layout2 = GraphPublisher::layout_for_worktree(&ws2, &graphs2).unwrap();
        let compat2 = IrCacheCompatKey::current_for_worktree(
            layout2.worktree_id.clone(),
            LANG_MASK_C,
            RESOLUTION_PROFILE_ID_V1,
        );
        // Empty-partition hydration fail-closed contract: hydrating 0 C rows yields c_rejected_inventory_known=false,
        // so delta-only apply_changes admitting a C file without authoritative inventory must fail closed.
        let mut hyd_empty = {
            let mut lock = WorktreeCacheBuildLock::open(&layout2).unwrap();
            let guard = lock.acquire().unwrap();
            let (b, _, out, _) = IrCache::load_and_hydrate(&layout2, &guard, &compat2, IrCacheLimits::default(), CachePolicy::Enabled).unwrap();
            assert_eq!(out, CacheLoadOutcome::Hit);
            let b = b.unwrap();
            assert!(b.graph().files.is_empty());
            assert!(b.graph().nodes.is_empty());
            assert!(b.graph().edges.is_empty());
            let db = IrCacheDb::open_existing(&layout2, IrCacheLimits::default(), &guard).unwrap().unwrap();
            assert!(db.load_snapshot_v3().unwrap().unwrap().files.is_empty());
            b
        };
        let err = hyd_empty
            .apply_changes(
                &BTreeMap::from([("main.c".to_string(), svc_c.to_vec())]),
                &BTreeSet::new(),
                &BTreeMap::new(),
                &BTreeSet::new(),
            )
            .unwrap_err();
        assert!(matches!(err, crate::ir::IrInvariantError::DanglingEdgeSource { .. }));

        // Mutation 2: Restore main.c and api.h via GraphPublisher (supplies authoritative scanner inventory!)
        fs::write(ws2.join("api.h"), api_h).unwrap();
        fs::write(ws2.join("main.c"), svc_c).unwrap();
        let p_rest = GraphPublisher::publish_worktree_with_full_options(
            &ws2,
            &graphs2,
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            ScanOptions { enabled_langs_mask: LANG_MASK_C, ..ScanOptions::default() },
            CachePolicy::Enabled,
            IrCacheLimits::default(),
            CommunityPolicy::default(),
        ).unwrap();
        assert_eq!(p_rest.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        let cold_rest = WorkspaceGraphBuilder::build_full_from_dir(&ws2).unwrap();
        assert!(!cold_rest.graph().edges.iter().any(|e| e.relation == RelationKind::Calls));
        assert!(cold_rest.graph().unresolved_references.iter().any(|u| {
            u.file == "main.c" && matches!(u.reason, crate::ir::UnresolvedRefReason::AmbiguousTarget { .. })
        }));

        // Mutation 3: Remove sub/api.h -> unique bindings restored
        fs::remove_file(ws2.join("sub/api.h")).unwrap();
        let p_uniq = GraphPublisher::publish_worktree_with_full_options(
            &ws2,
            &graphs2,
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            ScanOptions { enabled_langs_mask: LANG_MASK_C, ..ScanOptions::default() },
            CachePolicy::Enabled,
            IrCacheLimits::default(),
            CommunityPolicy::default(),
        ).unwrap();
        assert_eq!(p_uniq.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        let cold_uniq = WorkspaceGraphBuilder::build_full_from_dir(&ws2).unwrap();
        assert!(cold_uniq.graph().edges.iter().any(|e| {
            e.src == "main.c::run#function" && e.dst == "main.c::svc#function" && e.relation == RelationKind::Calls
        }));
    }
}

#[cfg(all(test, feature = "lang-cpp"))]
mod cpp_cache_tests {
    use super::*;
    use crate::cpp_lang::{cpp_thread_parse_stats, reset_cpp_thread_parse_stats};
    use crate::csr::OwnedCsrView;
    use crate::publish::{GraphPublisher, PublishHooks, PublishOptions};
    use crate::scanner::{ScanOptions, LANG_MASK_CPP};
    use crate::workspace_ir::WorkspaceGraphBuilder;
    use crate::{CommunityPolicy, GraphIndexView, MmapCsrView, RelationKind};
    use priornoesis_storage::{CachedFileRow, WorktreeCacheBuildLock};
    use std::fs;
    use std::path::Path;
    use tempfile::TempDir;

    fn rehash_cpp_file_entry(f: &mut CachedFileRow) {
        f.parsed_payload_blake3 = compute_framed_blob_blake3(
            b"PARSED",
            &f.rel_path,
            &f.partition,
            &f.content_blake3,
            &f.body_fp,
            &f.file_resolution_fp,
            &f.resolution_fp,
            &f.parse_status,
            &f.resolution_completeness,
            &f.parsed_payload,
        );
        f.resolved_payload_blake3 = compute_framed_blob_blake3(
            b"RESOLVED",
            &f.rel_path,
            &f.partition,
            &f.content_blake3,
            &f.body_fp,
            &f.file_resolution_fp,
            &f.resolution_fp,
            &f.parse_status,
            &f.resolution_completeness,
            &f.resolved_payload,
        );
    }

    fn decode_hex_bytes(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    fn project_csr_edges_and_nodes<V: GraphIndexView>(
        view: &V,
        expected_graph: &crate::ir::GraphIr,
    ) -> BTreeSet<(String, String, RelationKind, crate::Confidence)> {
        assert_eq!(view.node_count(), expected_graph.nodes.len());
        assert_eq!(view.edge_count(), expected_graph.edges.len());

        let mut id_to_ck: std::collections::BTreeMap<u32, String> =
            std::collections::BTreeMap::new();
        for (ck, expected_node) in &expected_graph.nodes {
            let nr = view
                .lookup_symbol(ck)
                .unwrap_or_else(|| panic!("missing node '{ck}' in CSR view"));
            assert_eq!(nr.canonical_key, expected_node.canonical_key);
            assert_eq!(nr.name, expected_node.name);
            assert_eq!(nr.kind, expected_node.kind);
            assert_eq!(nr.start_line, expected_node.start_line);
            assert_eq!(nr.end_line, expected_node.end_line);
            id_to_ck.insert(nr.id.0, ck.clone());
        }

        let mut edges = BTreeSet::new();
        for (&nid, src_ck) in &id_to_ck {
            for e in view.outgoing_edges(priornoesis_symbol::NodeId(nid)) {
                let dst_ck = id_to_ck
                    .get(&e.dst.0)
                    .unwrap_or_else(|| panic!("dangling CSR target {:?}", e.dst))
                    .clone();
                edges.insert((src_ck.clone(), dst_ck, e.relation, e.confidence));
            }
        }
        edges
    }

    fn assert_owned_and_mmap_csr_match(
        layout: &priornoesis_storage::GraphWorktreeLayout,
        expected_gen: u64,
        expected_dirty_sig: &str,
        expected_graph: &crate::ir::GraphIr,
        expect_calls: bool,
    ) {
        let anchored = layout.ensure_dirs_anchored().unwrap();
        let manifest = anchored.read_manifest().unwrap().unwrap();
        assert_eq!(manifest.generation_id, expected_gen);
        assert_eq!(manifest.dirty_sig_hex, expected_dirty_sig);
        assert!(!manifest.payload_blake3.is_empty());
        let snap_bytes = fs::read(layout.worktree_dir.join(&manifest.snapshot_file)).unwrap();
        assert_eq!(
            &snap_bytes[24..56],
            hex::decode(&manifest.payload_blake3).unwrap().as_slice()
        );
        // Verify actual CSR payload BLAKE3 from the same generation (&snap_bytes[PREAMBLE_SIZE..])
        let computed_payload_b3 =
            hex::encode(blake3::hash(&snap_bytes[crate::csr::PREAMBLE_SIZE..]).as_bytes());
        assert_eq!(manifest.payload_blake3, computed_payload_b3);

        // Bind SQLite cache meta generation & dirty_sig to the exact same publication generation
        {
            let mut lock = WorktreeCacheBuildLock::open(layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(layout, IrCacheLimits::default(), &guard)
                .unwrap()
                .unwrap();
            let snap = db.load_snapshot_v3().unwrap().unwrap();
            assert_eq!(snap.meta.legacy.last_generation_id, manifest.generation_id);
            assert_eq!(snap.meta.legacy.last_dirty_sig_hex, manifest.dirty_sig_hex);
        }
        assert_eq!(manifest.file_count, expected_graph.files.len() as u32);
        assert_eq!(manifest.node_count, expected_graph.nodes.len() as u32);
        assert_eq!(manifest.edge_count, expected_graph.edges.len() as u32);

        let expected_edges: BTreeSet<(String, String, RelationKind, crate::Confidence)> =
            expected_graph
                .edges
                .iter()
                .map(|e| (e.src.clone(), e.dst.clone(), e.relation, e.confidence))
                .collect();

        let owned = OwnedCsrView::open_for_manifest_anchored(&anchored, &manifest).unwrap();
        let mmap = unsafe { MmapCsrView::open_latest(layout) }.unwrap();
        assert_eq!(owned.generation_id(), format!("gen-{expected_gen:06}"));
        assert_eq!(mmap.generation_id(), format!("gen-{expected_gen:06}"));
        assert_eq!(owned.file_capability("main.cpp"), mmap.file_capability("main.cpp"));
        assert_eq!(owned.file_capability("api.hpp"), mmap.file_capability("api.hpp"));

        let owned_edges = project_csr_edges_and_nodes(&owned, expected_graph);
        let mmap_edges = project_csr_edges_and_nodes(&mmap, expected_graph);
        assert_eq!(owned_edges, expected_edges);
        assert_eq!(mmap_edges, expected_edges);

        let has_call = owned_edges
            .iter()
            .any(|(_, dst, rel, _)| dst == "main.cpp::svc#function" && *rel == RelationKind::Calls);
        assert_eq!(has_call, expect_calls);
    }

    #[test]
    fn cpp_c15_cppirv_v2_cache_integrity_zero_parse_and_resets() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("api.hpp"), b"int svc(int x);\n").unwrap();
        fs::write(
            ws.join("main.cpp"),
            b"#include \"api.hpp\"\nint svc(int x) { return x + 1; }\nint run() { return svc(1); }\n",
        )
        .unwrap();

        let p1 = GraphPublisher::publish_worktree_with_full_options(
            &ws,
            &graphs,
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            ScanOptions {
                enabled_langs_mask: LANG_MASK_CPP,
                ..ScanOptions::default()
            },
            CachePolicy::Enabled,
            IrCacheLimits::default(),
            CommunityPolicy::default(),
        )
        .unwrap();
        assert_eq!(p1.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);

        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
        let compat = IrCacheCompatKey::current_for_worktree(
            layout.worktree_id.clone(),
            LANG_MASK_CPP,
            RESOLUTION_PROFILE_ID_V1,
        );

        let cold = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        reset_cpp_thread_parse_stats();
        let orig_snap = {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let (hyd, _, out, _) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert_eq!(out, CacheLoadOutcome::Hit);
            assert_eq!(cpp_thread_parse_stats().file_parse_calls, 0);
            assert_eq!(hyd.unwrap().graph(), cold.graph());

            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
                .unwrap()
                .unwrap();
            let snap = db.load_snapshot_v3().unwrap().unwrap();
            assert_eq!(snap.files.len(), 2);
            for f in &snap.files {
                assert_eq!(&f.parsed_payload[0..8], b"CPPIRV\0\0");
                assert_eq!(
                    u32::from_le_bytes(f.parsed_payload[8..12].try_into().unwrap()),
                    2
                );
                assert_eq!(&f.resolved_payload[0..8], b"CPPIRV\0\0");
                assert_eq!(
                    u32::from_le_bytes(f.resolved_payload[8..12].try_into().unwrap()),
                    2
                );
            }
            let mut dto = crate::cpp_ir::CppGraphBuilder::decode_cpp_parsed_dto_for_test(
                &snap.files[0].parsed_payload,
            );
            dto.rel_path = snap.files[0].rel_path.clone();
            let reencoded = crate::cpp_ir::CppGraphBuilder::encode_cpp_parsed_dto_for_test(&dto);
            assert_eq!(reencoded, snap.files[0].parsed_payload);
            snap
        };

        // 0. ACTUAL CAPTURED `af35bbe` `CPPIRV` v1 payloads (containing prohibited R01-C + R04 edges) -> IncompatibleReset with 0 C++ parses
        {
            let ws_v1 = tmp.path().join("ws_v1_cap");
            let graphs_v1 = tmp.path().join("graphs_v1_cap");
            fs::create_dir_all(&ws_v1).unwrap();
            let v1_api_hpp = b"namespace N { inline int f(int x) { return x; } inline int run() { return f(1); } }\n";
            let v1_main_cpp = b"#include \"api.hpp\"\nint helper(int x) { return x; }\nint other(int x) { return x; }\nvoid configure() {\n#define helper other\n}\nint caller() { return helper(1); }\n";
            fs::write(ws_v1.join("api.hpp"), v1_api_hpp).unwrap();
            fs::write(ws_v1.join("main.cpp"), v1_main_cpp).unwrap();

            let _ = GraphPublisher::publish_worktree_with_full_options(
                &ws_v1,
                &graphs_v1,
                &PublishOptions::default(),
                &mut PublishHooks::default(),
                ScanOptions {
                    enabled_langs_mask: LANG_MASK_CPP,
                    ..ScanOptions::default()
                },
                CachePolicy::Enabled,
                IrCacheLimits::default(),
                CommunityPolicy::default(),
            )
            .unwrap();
            let layout_v1 = GraphPublisher::layout_for_worktree(&ws_v1, &graphs_v1).unwrap();
            let compat_v1 = IrCacheCompatKey::current_for_worktree(
                layout_v1.worktree_id.clone(),
                LANG_MASK_CPP,
                RESOLUTION_PROFILE_ID_V1,
            );

            // Actual captured `af35bbe` CPPIRV v1 SQLite rows (NOT synthetic)
            const CAPTURED_AF35BBE_API_PARSED_HEX: &str = "435050495256000001000000376366623932623263666665616438366463613363623136346338313831643064343731643432303864353362636666393361643462343536383630313832363763666239326232636666656164383664636133636231363463383138316430643437316434323038643533626366663933616434623435363836303138323663343736343865303439666239393937346535393731313331323066656163323337303132633335396464643333316230623335393662396332396531663239313165336366636661666365326638383666643866366431386563336135623935383339663963306336616337626239623136623364323366366536653035644effffffffffffffffffffffffffffff66ffffffffffffffffffffffffffffff72756effffffffffffffffffffffffff78ffffffffffffffffffffffffffffff4effffffffffffffffffffffffffffff6170692e6870703a3a4e2e662366756e6374696f6e0106000108000000000000f8ffffffffffffff03000000000000004effffffffffffffffffffffffffffff6170692e6870703a3a4e2e72756e2366756e6374696f6e010600000000000000040000000000000088ffffffffffffff010000000000000088ffffffffffffff000000000000000066ffffffffffffffffffffffffffffff0000000000000000000000000000000000000000000000000100000000000000950000000000000048ffffffffffffffffffffffffffffffffffffffffffffff0800000000000000120000000000000034000000000000000200000000000000010000000000000001000000000000000dffffffffffffff030000000000000008ffffffffffffff01000000000000000000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffd8feffffffffffff0000000000000000c8feffffffffffff0000000000000000b8feffffffffffff0000000000000000a8feffffffffffff000000000000000098feffffffffffff0000000000000000040000000000000080feffffffffffff010000000000000080feffffffffffff000000000000000072756effffffffffffffffffffffffff0000000000000000000000000000000000000000000000000100000000000000970000000000000040feffffffffffffffffffffffffffffffffffffffffffff080000000000000039000000000000005b0000000000000003000000000000000100000000000000010000000000000007feffffffffffff030000000000000000feffffffffffff00000000000000000000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffc0fdffffffffffff0000000000000000b0fdffffffffffff0000000000000000a0fdffffffffffff000000000000000090fdffffffffffff000000000000000080fdffffffffffff00000000000000006170692e6870703a3a4e2e72756e2366756e6374696f6e004effffffffffffffffffffffffffffff0008000000000000ffffffffffffffffffffffffffffffffe8ffffffffffffff000000000000000001000000000000009700000000000000a8ffffffffffffffb0ffffffffffffff0100000000000000b0ffffffffffffff0000000000000000000000000000000066ffffffffffffffffffffffffffffff88ffffffffffffff0000000000000000010000000000000066ffffffffffffffffffffffffffffff60ffffffffffffff0100000000000000030000000000000053000000000000006170692e6870703a3a4e2e662366756e6374696f6e6173742d76323a6370703a313a313a33353865373837613664313365623465313238613835326663623132643463326170692e6870703a3a4e2e72756e2366756e6374696f6e6173742d76323a6370703a313a313a3737613132666231333734313134656662366131656664326337343834393966000000000000950000000000000070ffffffffffffff66ffffffffffffffffffffffffffffff01000000000000004effffffffffffffffffffffffffffff4e2e66ffffffffffffffffffffffffff66756e6374696f6effffffffffffffff020000000200000000000100000000000100000000000000af0000000000000015ffffffffffffff970000000000000034ffffffffffffff72756effffffffffffffffffffffffff01000000000000004effffffffffffffffffffffffffffff4e2e72756effffffffffffffffffffff66756e6374696f6effffffffffffffff030000000300000000000100000000000100000000000000af00000000000000dbfeffffffffffff6170692e687070ffffffffffffffffff617069ffffffffffffffffffffffffff0100000001010000800100000000000020f9ffffffffffff800100000000000050f9ffffffffffff800100000000000080f9ffffffffffff8001000000000000b0f9ffffffffffff000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000b0f9ffffffffffff0000000000000000a0f9ffffffffffff000000000000000090f9ffffffffffff0400000000000000c0f9ffffffffffff0000000000000000b0f9ffffffffffff000000000000000010faffffffffffff0200000000000000e0fcffffffffffff0100000000000000f8fdffffffffffff0200000000000000";
            const CAPTURED_AF35BBE_API_RESOLVED_HEX: &str = "4350504952560000010000006170692e6870703a3a3c6d6f64756c653e236d6f64756c65313165336366636661666365326638383666643866366431386563336135623935383339663963306336616337626239623136623364323366366536653035646170692e6870703a3a4e2e662366756e6374696f6e6173742d76323a6370703a313a313a3335386537383761366431336562346531323861383532666362313264346332313165336366636661666365326638383666643866366431386563336135623935383339663963306336616337626239623136623364323366366536653035646170692e6870703a3a4e2e72756e2366756e6374696f6e6173742d76323a6370703a313a313a373761313266623133373431313465666236613165666432633734383439396631316533636663666166636532663838366664386636643138656333613562393538333966396330633661633762623962313662336432336636653665303564000000000000980000000000000098feffffffffffff6170692e687070ffffffffffffffffff617069ffffffffffffffffffffffffff0000000000000000000000000000000000000000000000003c6d6f64756c653effffffffffffffff617069ffffffffffffffffffffffffff6d6f64756c65ffffffffffffffffffff01000000010000000100010000000000000000000000000000000000000000000000000000000000800100000000000010feffffffffffff950000000000000040feffffffffffff6170692e687070ffffffffffffffffff617069ffffffffffffffffffffffffff01000000000000004effffffffffffffffffffffffffffff66ffffffffffffffffffffffffffffff4e2e66ffffffffffffffffffffffffff66756e6374696f6effffffffffffffff020000000200000000000100000000000100000000000000af00000000000000c5fdffffffffffff8001000000000000e4fdffffffffffff970000000000000014feffffffffffff6170692e687070ffffffffffffffffff617069ffffffffffffffffffffffffff01000000000000004effffffffffffffffffffffffffffff72756effffffffffffffffffffffffff4e2e72756effffffffffffffffffffff66756e6374696f6effffffffffffffff030000000300000000000100000000000100000000000000af000000000000009bfdffffffffffff8001000000000000bafdffffffffffff6170692e6870703a3a4e2e72756e2366756e6374696f6e6170692e6870703a3a4e2e662366756e6374696f6e00000000662829ffffffffffffffffffffffffff9700000000000000c0ffffffffffffff9500000000000000c7ffffffffffffff00000100000000006170692e687070ffffffffffffffffff0300000000000000b0ffffffffffffff0100000000000000376366623932623263666665616438366463613363623136346338313831643064343731643432303864353362636666393361643462343536383630313832363763666239326232636666656164383664636133636231363463383138316430643437316434323038643533626366663933616434623435363836303138323631316533636663666166636532663838366664386636643138656333613562393538333966396330633661633762623962313662336432336636653665303564a0fcffffffffffff0300000000000000e0feffffffffffff010000000000000020ffffffffffffff00000000000000006170692e687070ffffffffffffffffff617069ffffffffffffffffffffffffff8001000000000000f0feffffffffffff800100000000000020ffffffffffffff800100000000000050ffffffffffffff01000000000000006f6bffffffffffffffffffffffffffff000000000000000060ffffffffffffff000000000000000050ffffffffffffff000000000000000040ffffffffffffff0000000000000000";
            const CAPTURED_AF35BBE_MAIN_PARSED_HEX: &str = "435050495256000001000000623936343335623037336436303264636435333263326564643166343638656139643935383232333562366266643130356331663963363666396538613937316239363433356230373364363032646364353332633265646431663436386561396439353832323335623662666431303563316639633636663965386139373132323834393333346331343432383733353233333261356532643866383537326264613162303135653663656463633262343333363331666434333439323262393231306562373238313134636532313237666333303561633639623362376232353033346361313463653161613565633961333637323834626230626262624effffffffffffffffffffffffffffff63616c6c6572ffffffffffffffffffff636f6e666967757265ffffffffffffff66ffffffffffffffffffffffffffffff68656c706572ffffffffffffffffffff6f74686572ffffffffffffffffffffff00000000000000006170692e687070ffffffffffffffffff0400000000000000200000000000000000000000000000004effffffffffffffffffffffffffffff0106000106000000fbffffffffffffff03000000000000006d61696e2e6370703a3a68656c7065722366756e6374696f6e010600000000006d61696e2e6370703a3a6f746865722366756e6374696f6e01060000000000006d61696e2e6370703a3a636f6e6669677572652366756e6374696f6e000000006d61696e2e6370703a3a63616c6c65722366756e6374696f6e01060000000000030000000000000050ffffffffffffff010000000000000050ffffffffffffff000000000000000066ffffffffffffffffffffffffffffff000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffff000000000000000012000000000000000000000000000000020000000000000001000000000000000100000000000000c0feffffffffffff0300000000000000b8feffffffffffff01000000000000000000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffff88feffffffffffff000000000000000078feffffffffffff000000000000000068feffffffffffff000000000000000058feffffffffffff000000000000000048feffffffffffff0000000000000000000000000000000030feffffffffffff000000000000000020feffffffffffff0000000000000000ffffffffffffffffffffffffffffffff0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000006170692e687070ffffffffffffffffff000000000000000020000000000000000000000000000000040000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000040fdffffffffffff000000000000000030fdffffffffffff000000000000000020fdffffffffffff000000000000000010fdffffffffffff000000000000000000fdffffffffffff00000000000000000400000000000000e8fcffffffffffff0000000000000000d8fcffffffffffff000000000000000068656c706572ffffffffffffffffffff0000000000000000000000000000000000000000000000000100000000000000990000000000000098fcffffffffffffffffffffffffffffffffffffffffffff04020000000000003300000000000000540000000000000005000000000000000100000000000000010000000000000061fcffffffffffff030000000000000058fcffffffffffff00000000000000000000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffff18fcffffffffffff000000000000000008fcffffffffffff0000000000000000f8fbffffffffffff0000000000000000e8fbffffffffffff0000000000000000d8fbffffffffffff00000000000000000400000000000000c0fbffffffffffff0000000000000000b0fbffffffffffff00000000000000006f74686572ffffffffffffffffffffff0000000000000000000000000000000000000000000000000100000000000000980000000000000070fbffffffffffffffffffffffffffffffffffffffffffff04020000000000005500000000000000750000000000000006000000000000000100000000000000010000000000000038fbffffffffffff030000000000000030fbffffffffffff00000000000000000000000000000000000000000000000000000000000000000000000000000000fffffffffffffffffffffffffffffffff0faffffffffffff0000000000000000e0faffffffffffff0000000000000000d0faffffffffffff0000000000000000c0faffffffffffff0000000000000000b0faffffffffffff0000000000000000040000000000000098faffffffffffff000000000000000088faffffffffffff0000000000000000636f6e666967757265ffffffffffffff00000000000000000000000000000000000000000000000001000000000000009c0000000000000048faffffffffffffffffffffffffffffffffffffffffffff000000000000000076000000000000009f0000000000000007000000000000000100000000000000010000000000000014faffffffffffff010000000000000008faffffffffffff00000000000000000000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffc8f9ffffffffffff0000000000000000b8f9ffffffffffff0000000000000000a8f9ffffffffffff000000000000000098f9ffffffffffff000000000000000088f9ffffffffffff0000000000000000040000000000000070f9ffffffffffff000000000000000060f9ffffffffffff000000000000000063616c6c6572ffffffffffffffffffff0000000000000000000000000000000000000000000000000100000000000000990000000000000020f9ffffffffffffffffffffffffffffffffffffffffffff0000000000000000a000000000000000c1000000000000000a0000000000000001000000000000000100000000000000e9f8ffffffffffff0300000000000000e0f8ffffffffffff00000000000000000000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffa0f8ffffffffffff000000000000000090f8ffffffffffff000000000000000080f8ffffffffffff000000000000000070f8ffffffffffff000000000000000060f8ffffffffffff00000000000000006d61696e2e6370703a3a63616c6c65722366756e6374696f6e0000000000000001000000000000009900000000000000d8ffffffffffffffe8ffffffffffffff0000000000000000d8ffffffffffffff0000000000000000000000000000000068656c706572ffffffffffffffffffffb0ffffffffffffff0000000000000000010000000000000068656c706572ffffffffffffffffffff88ffffffffffffff00000000000000000a00000000000000b6000000000000006d61696e2e6370703a3a68656c7065722366756e6374696f6e6173742d76323a6370703a313a313a34393065653339303332383939313766346430383038626662336230343861326d61696e2e6370703a3a6f746865722366756e6374696f6e6173742d76323a6370703a313a313a32393665306136373239353239633462333733386662356263396237613835306d61696e2e6370703a3a636f6e6669677572652366756e6374696f6e6173742d76323a6370703a313a313a34376131653862633261343937373637613136383663373533666234386139326d61696e2e6370703a3a63616c6c65722366756e6374696f6e6173742d76323a6370703a313a313a34366465316632616366393235306261363333626463336639633235313033380000000000009900000000000000d8feffffffffffff68656c706572ffffffffffffffffffff00000000000000000000000000000000000000000000000068656c706572ffffffffffffffffffff66756e6374696f6effffffffffffffff050000000500000000000100000000000100000000000000af0000000000000081feffffffffffff9800000000000000a0feffffffffffff6f74686572ffffffffffffffffffffff0000000000000000000000000000000000000000000000006f74686572ffffffffffffffffffffff66756e6374696f6effffffffffffffff060000000600000000000100000000000100000000000000af0000000000000048feffffffffffff9c0000000000000067feffffffffffff636f6e666967757265ffffffffffffff000000000000000000000000000000000000000000000000636f6e666967757265ffffffffffffff66756e6374696f6effffffffffffffff070000000900000000000100000000000100000000000000af0000000000000013feffffffffffff990000000000000032feffffffffffff63616c6c6572ffffffffffffffffffff00000000000000000000000000000000000000000000000063616c6c6572ffffffffffffffffffff66756e6374696f6effffffffffffffff0a0000000a00000000000100000000000100000000000000af00000000000000dbfdffffffffffff6d61696e2e637070ffffffffffffffff6d61696effffffffffffffffffffffff0100000001000000800100000000000010f2ffffffffffff800100000000000040f2ffffffffffff800100000000000070f2ffffffffffff8001000000000000a0f2ffffffffffff000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000a0f2ffffffffffff000000000000000090f2ffffffffffff000000000000000080f2ffffffffffff0600000000000000d0f2ffffffffffff0000000000000000c0f2ffffffffffff010000000000000088f3ffffffffffff060000000000000048fbffffffffffff0100000000000000f8fcffffffffffff0400000000000000";
            const CAPTURED_AF35BBE_MAIN_RESOLVED_HEX: &str = "4350504952560000010000006d61696e2e6370703a3a3c6d6f64756c653e236d6f64756c65393231306562373238313134636532313237666333303561633639623362376232353033346361313463653161613565633961333637323834626230626262626d61696e2e6370703a3a68656c7065722366756e6374696f6e6173742d76323a6370703a313a313a3439306565333930333238393931376634643038303862666233623034386132393231306562373238313134636532313237666333303561633639623362376232353033346361313463653161613565633961333637323834626230626262626d61696e2e6370703a3a6f746865722366756e6374696f6e6173742d76323a6370703a313a313a3239366530613637323935323963346233373338666235626339623761383530393231306562373238313134636532313237666333303561633639623362376232353033346361313463653161613565633961333637323834626230626262626d61696e2e6370703a3a636f6e6669677572652366756e6374696f6e6173742d76323a6370703a313a313a3437613165386263326134393737363761313638366337353366623438613932393231306562373238313134636532313237666333303561633639623362376232353033346361313463653161613565633961333637323834626230626262626d61696e2e6370703a3a63616c6c65722366756e6374696f6e6173742d76323a6370703a313a313a3436646531663261636639323530626136333362646333663963323531303338393231306562373238313134636532313237666333303561633639623362376232353033346361313463653161613565633961333637323834626230626262620000000000990000000000000080fdffffffffffff6d61696e2e637070ffffffffffffffff6d61696effffffffffffffffffffffff0000000000000000000000000000000000000000000000003c6d6f64756c653effffffffffffffff6d61696effffffffffffffffffffffff6d6f64756c65ffffffffffffffffffff010000000100000001000100000000000000000000000000000000000000000000000000000000008001000000000000f9fcffffffffffff990000000000000029fdffffffffffff6d61696e2e637070ffffffffffffffff6d61696effffffffffffffffffffffff00000000000000000000000000000000000000000000000068656c706572ffffffffffffffffffff68656c706572ffffffffffffffffffff66756e6374696f6effffffffffffffff050000000500000000000100000000000100000000000000af00000000000000b2fcffffffffffff8001000000000000d1fcffffffffffff980000000000000001fdffffffffffff6d61696e2e637070ffffffffffffffff6d61696effffffffffffffffffffffff0000000000000000000000000000000000000000000000006f74686572ffffffffffffffffffffff6f74686572ffffffffffffffffffffff66756e6374696f6effffffffffffffff060000000600000000000100000000000100000000000000af0000000000000089fcffffffffffff8001000000000000a8fcffffffffffff9c00000000000000d8fcffffffffffff6d61696e2e637070ffffffffffffffff6d61696effffffffffffffffffffffff000000000000000000000000000000000000000000000000636f6e666967757265ffffffffffffff636f6e666967757265ffffffffffffff66756e6374696f6effffffffffffffff070000000900000000000100000000000100000000000000af0000000000000064fcffffffffffff800100000000000083fcffffffffffff9900000000000000b3fcffffffffffff6d61696e2e637070ffffffffffffffff6d61696effffffffffffffffffffffff00000000000000000000000000000000000000000000000063616c6c6572ffffffffffffffffffff63616c6c6572ffffffffffffffffffff66756e6374696f6effffffffffffffff0a0000000a00000000000100000000000100000000000000af000000000000003cfcffffffffffff80010000000000005bfcffffffffffff6d61696e2e6370703a3a3c6d6f64756c653e236d6f64756c656170692e6870703a3a3c6d6f64756c653e236d6f64756c6523696e636c75646520226170692e6870702200000000009200000000000000e9ffffffffffffff6d61696e2e6370703a3a63616c6c65722366756e6374696f6e6d61696e2e6370703a3a68656c7065722366756e6374696f6e00000000000068656c7065722829ffffffffffffffff990000000000000060ffffffffffffff980000000000000069ffffffffffffff01000000000000006d61696e2e637070ffffffffffffffff040000000000000068ffffffffffffff0100000000000000990000000000000068ffffffffffffff990000000000000071ffffffffffffff00000100000000006d61696e2e637070ffffffffffffffff0a0000000000000060ffffffffffffff01000000000000006239363433356230373364363032646364353332633265646431663436386561396439353832323335623662666431303563316639633636663965386139373162393634333562303733643630326463643533326332656464316634363865613964393538323233356236626664313035633166396336366639653861393731393231306562373238313134636532313237666333303561633639623362376232353033346361313463653161613565633961333637323834626230626262626170692e687070ffffffffffffffffff80faffffffffffff050000000000000080feffffffffffff020000000000000010ffffffffffffff00000000000000006d61696e2e637070ffffffffffffffff6d61696effffffffffffffffffffffff8001000000000000e0feffffffffffff800100000000000010ffffffffffffff800100000000000040ffffffffffffff01000000000000006f6bffffffffffffffffffffffffffff000000000000000050ffffffffffffff010000000000000050ffffffffffffff000000000000000040ffffffffffffff0000000000000000";

            {
                let mut lock = WorktreeCacheBuildLock::open(&layout_v1).unwrap();
                let guard = lock.acquire().unwrap();
                let mut db =
                    IrCacheDb::open_or_create(&layout_v1, IrCacheLimits::default(), &guard).unwrap();
                let mut v1_snap = db.load_snapshot_v3().unwrap().unwrap();
                v1_snap.file_deps = vec![("main.cpp".to_string(), "api.hpp".to_string())];
                v1_snap.unresolved_waiters.clear();
                v1_snap.files = vec![
                    CachedFileRow {
                        rel_path: "api.hpp".to_string(),
                        partition: "cpp".to_string(),
                        content_blake3: "7cfb92b2cffead86dca3cb164c8181d0d471d4208d53bcff93ad4b4568601826".to_string(),
                        body_fp: "7cfb92b2cffead86dca3cb164c8181d0d471d4208d53bcff93ad4b4568601826".to_string(),
                        file_resolution_fp: "c47648e049fb99974e597113120feac237012c359ddd331b0b3596b9c29e1f29".to_string(),
                        resolution_fp: "11e3cfcfafce2f886fd8f6d18ec3a5b95839f9c0c6ac7bb9b16b3d23f6e6e05d".to_string(),
                        resolution_completeness: "complete".to_string(),
                        parse_status: "ok".to_string(),
                        parse_error_count: 0,
                        has_wildcard_import: false,
                        parsed_payload_blake3: "13fc9dce8174e65021cc26e006a07cc4ab5fef8e689701d8792da6a011653cde".to_string(),
                        parsed_payload: decode_hex_bytes(CAPTURED_AF35BBE_API_PARSED_HEX),
                        resolved_payload_blake3: "10d6186e5e54db0100fe302549a2418f31c0d0c52a0b44e69945044684834e44".to_string(),
                        resolved_payload: decode_hex_bytes(CAPTURED_AF35BBE_API_RESOLVED_HEX),
                        updated_at_unix: 0,
                    },
                    CachedFileRow {
                        rel_path: "main.cpp".to_string(),
                        partition: "cpp".to_string(),
                        content_blake3: "b96435b073d602dcd532c2edd1f468ea9d9582235b6bfd105c1f9c66f9e8a971".to_string(),
                        body_fp: "b96435b073d602dcd532c2edd1f468ea9d9582235b6bfd105c1f9c66f9e8a971".to_string(),
                        file_resolution_fp: "22849334c144287352332a5e2d8f8572bda1b015e6cedcc2b433631fd434922b".to_string(),
                        resolution_fp: "9210eb728114ce2127fc305ac69b3b7b25034ca14ce1aa5ec9a367284bb0bbbb".to_string(),
                        resolution_completeness: "complete".to_string(),
                        parse_status: "ok".to_string(),
                        parse_error_count: 0,
                        has_wildcard_import: false,
                        parsed_payload_blake3: "17dabf06f08185ada196773ad785ca146369027bbb177380d7de0111a3ff9cac".to_string(),
                        parsed_payload: decode_hex_bytes(CAPTURED_AF35BBE_MAIN_PARSED_HEX),
                        resolved_payload_blake3: "6e80277fef954068f8217872b84bda02ed8c91b3a6a31149b85b50b502f01641".to_string(),
                        resolved_payload: decode_hex_bytes(CAPTURED_AF35BBE_MAIN_RESOLVED_HEX),
                        updated_at_unix: 0,
                    },
                ];
                db.write_snapshot_v3_with_stats(&v1_snap, &guard).unwrap();
            }

            reset_cpp_thread_parse_stats();
            {
                let mut lock = WorktreeCacheBuildLock::open(&layout_v1).unwrap();
                let guard = lock.acquire().unwrap();
                let db_chk = IrCacheDb::open_existing(&layout_v1, IrCacheLimits::default(), &guard)
                    .unwrap()
                    .unwrap();
                let snap_chk = db_chk.load_snapshot_v3().unwrap().unwrap();
                let err_chk = IrCache::validate_and_hydrate_snapshot(snap_chk, IrCacheLimits::default())
                    .expect_err("expected v1 hydration error");
                assert!(
                    matches!(err_chk, IrCacheError::IncompatiblePartition(_)),
                    "unexpected v1 hydration error: {err_chk:?}"
                );
                drop(db_chk);
                let (hyd_v1, _, out_v1, rst_v1) = IrCache::load_and_hydrate(
                    &layout_v1,
                    &guard,
                    &compat_v1,
                    IrCacheLimits::default(),
                    CachePolicy::Enabled,
                )
                .unwrap();
                assert_eq!(out_v1, CacheLoadOutcome::IncompatibleReset);
                assert_eq!(rst_v1, 1);
                assert!(hyd_v1.is_none());
                assert_eq!(cpp_thread_parse_stats().file_parse_calls, 0);
            }

            // Republish under v2 (with a benign comment change to trigger cache write) and verify legacy prohibited R01-C + R04 edges are NOT present
            let mut v2_main = v1_main_cpp.to_vec();
            v2_main.extend_from_slice(b"// v2\n");
            fs::write(ws_v1.join("main.cpp"), &v2_main).unwrap();
            let p_rebuilt = GraphPublisher::publish_worktree_with_full_options(
                &ws_v1,
                &graphs_v1,
                &PublishOptions::default(),
                &mut PublishHooks::default(),
                ScanOptions {
                    enabled_langs_mask: LANG_MASK_CPP,
                    ..ScanOptions::default()
                },
                CachePolicy::Enabled,
                IrCacheLimits::default(),
                CommunityPolicy::default(),
            )
            .unwrap();
            assert_eq!(p_rebuilt.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
            reset_cpp_thread_parse_stats();
            let mut lock = WorktreeCacheBuildLock::open(&layout_v1).unwrap();
            let guard = lock.acquire().unwrap();
            let (hyd_v2, _, out_v2, _) = IrCache::load_and_hydrate(
                &layout_v1,
                &guard,
                &compat_v1,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert_eq!(out_v2, CacheLoadOutcome::Hit);
            assert_eq!(cpp_thread_parse_stats().file_parse_calls, 0);
            let g_v2 = hyd_v2.unwrap();
            assert!(!g_v2.graph().edges.iter().any(|e| e.relation == RelationKind::Calls));
        }

        // 0b. ACTUAL CAPTURED `a4b8556` `CPPIRV` v2 payloads (v2 fingerprints, containing prohibited R02-R1 & R02-R2 edges) -> IncompatibleReset with 0 C++ parses
        {
            let ws_a4 = tmp.path().join("ws_a4b8556_cap");
            let graphs_a4 = tmp.path().join("graphs_a4b8556_cap");
            fs::create_dir_all(&ws_a4).unwrap();
            let a4_alias_cpp = b"namespace A {\n    int f(int x) { return x; }\n}\nnamespace N {\n    namespace X = A;\n    namespace A {\n        int f(int x) { return x + 1; }\n    }\n    int run() { return X::f(1); }\n}\n";
            let a4_static_cpp = b"int helper(int x) { return x; }\nstruct Service {\n    static int helper(int x) { return x + 1; }\n    static int run() {\n        return helper(1);\n    }\n};\n";
            fs::write(ws_a4.join("alias.cpp"), a4_alias_cpp).unwrap();
            fs::write(ws_a4.join("static_mem.cpp"), a4_static_cpp).unwrap();

            let _ = GraphPublisher::publish_worktree_with_full_options(
                &ws_a4,
                &graphs_a4,
                &PublishOptions::default(),
                &mut PublishHooks::default(),
                ScanOptions {
                    enabled_langs_mask: LANG_MASK_CPP,
                    ..ScanOptions::default()
                },
                CachePolicy::Enabled,
                IrCacheLimits::default(),
                CommunityPolicy::default(),
            )
            .unwrap();
            let layout_a4 = GraphPublisher::layout_for_worktree(&ws_a4, &graphs_a4).unwrap();
            let compat_a4 = IrCacheCompatKey::current_for_worktree(
                layout_a4.worktree_id.clone(),
                LANG_MASK_CPP,
                RESOLUTION_PROFILE_ID_V1,
            );

            // Actual captured `a4b8556` CPPIRV v2 SQLite rows (v2 fingerprints, NOT synthetic)
            const CAPTURED_A4B8556_ALIAS_PARSED_HEX: &str = "4350504952560000020000003433666662336535363562363730383838346131653063616236353139663934316463623938346537396532313465393638333439303430646633646635363434336666623365353635623637303838383461316530636162363531396639343164636239383465373965323134653936383334393034306466336466353634633031633631643538303666393764646631346533656230333434633731303336353065306332626633616136633932363963623034303034343135353837636138663237643536363634616631333734633535353130656339313030626439663332353734636633616466313338633038623632646637613663316335663141ffffffffffffffffffffffffffffff4effffffffffffffffffffffffffffff58ffffffffffffffffffffffffffffff66ffffffffffffffffffffffffffffff696e74ffffffffffffffffffffffffff6e616d657370616365ffffffffffffff72657475726effffffffffffffffffff72756effffffffffffffffffffffffff78ffffffffffffffffffffffffffffff41ffffffffffffffffffffffffffffff616c6961732e6370703a3a412e662366756e6374696f6e010600010600000000faffffffffffffff03000000000000004effffffffffffffffffffffffffffff4effffffffffffffffffffffffffffff4effffffffffffffffffffffffffffff41ffffffffffffffffffffffffffffff616c6961732e6370703a3a4e2e412e662366756e6374696f6e01060001060000fcffffffffffffff03000000000000004effffffffffffffffffffffffffffff616c6961732e6370703a3a4e2e72756e2366756e6374696f6e010600000000000b0000000000000018ffffffffffffff000000000000000008ffffffffffffff000000000000000041ffffffffffffffffffffffffffffff000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffff000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000028feffffffffffff000000000000000018feffffffffffff000000000000000008feffffffffffff0000000000000000f8fdffffffffffff0000000000000000e8fdffffffffffff00000000000000000400000000000000d0fdffffffffffff0100000000000000d0fdffffffffffff000000000000000066ffffffffffffffffffffffffffffff0000000000000000000000000000000000000000000000000100000000000000970000000000000090fdffffffffffffffffffffffffffffffffffffffffffff000000000000000012000000000000002c0000000000000002000000000000000100000000000000010000000000000057fdffffffffffff030000000000000050fdffffffffffff01000000000000000000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffff20fdffffffffffff000000000000000010fdffffffffffff000000000000000000fdffffffffffff0000000000000000f0fcffffffffffff0000000000000000e0fcffffffffffff00000000000000000b00000000000000c8fcffffffffffff0000000000000000b8fcffffffffffff00000000000000004effffffffffffffffffffffffffffff000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffff00000000000000002f0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000d8fbffffffffffff0000000000000000c8fbffffffffffff0000000000000000b8fbffffffffffff0000000000000000a8fbffffffffffff000000000000000098fbffffffffffff0000000000000000070000000000000080fbffffffffffff010000000000000080fbffffffffffff000000000000000058ffffffffffffffffffffffffffffff00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000041ffffffffffffffffffffffffffffff0000000000000000410000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000a0faffffffffffff000000000000000090faffffffffffff000000000000000080faffffffffffff000000000000000070faffffffffffff000000000000000060faffffffffffff00000000000000000b0000000000000048faffffffffffff010000000000000048faffffffffffff000000000000000041ffffffffffffffffffffffffffffff000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffff000000000000000056000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000068f9ffffffffffff000000000000000058f9ffffffffffff000000000000000048f9ffffffffffff000000000000000038f9ffffffffffff000000000000000028f9ffffffffffff0000000000000000040000000000000010f9ffffffffffff020000000000000020f9ffffffffffff000000000000000066ffffffffffffffffffffffffffffff00000000000000000000000000000000000000000000000001000000000000009900000000000000e0f8ffffffffffffffffffffffffffffffffffffffffffff00000000000000006c000000000000008a00000000000000070000000000000001000000000000000100000000000000a9f8ffffffffffff0300000000000000a0f8ffffffffffff01000000000000000000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffff70f8ffffffffffff000000000000000060f8ffffffffffff000000000000000050f8ffffffffffff000000000000000040f8ffffffffffff000000000000000030f8ffffffffffff0000000000000000040000000000000018f8ffffffffffff010000000000000018f8ffffffffffff000000000000000072756effffffffffffffffffffffffff00000000000000000000000000000000000000000000000001000000000000009900000000000000d8f7ffffffffffffffffffffffffffffffffffffffffffff00000000000000009500000000000000b200000000000000090000000000000001000000000000000100000000000000a1f7ffffffffffff030000000000000098f7ffffffffffff00000000000000000000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffff58f7ffffffffffff000000000000000048f7ffffffffffff000000000000000038f7ffffffffffff000000000000000028f7ffffffffffff000000000000000018f7ffffffffffff0000000000000000616c6961732e6370703a3a4e2e72756e2366756e6374696f6e000000000000004effffffffffffffffffffffffffffff58ffffffffffffffffffffffffffffff0006000000000000ffffffffffffffffffffffffffffffffe8ffffffffffffff00000000000000000100000000000000990000000000000090ffffffffffffffa0ffffffffffffff0100000000000000a0ffffffffffffff00000000000000000000010000000000583a3a66ffffffffffffffffffffffff78ffffffffffffff0100000000000000010000000000000066ffffffffffffffffffffffffffffff60ffffffffffffff010000000000000078ffffffffffffff00000000000000000900000000000000a800000000000000616c6961732e6370703a3a412e662366756e6374696f6e6173742d76323a6370703a313a313a3563336132363063383064373434353337346539663661383738663164613836616c6961732e6370703a3a4e2e412e662366756e6374696f6e6173742d76323a6370703a313a313a3333333737663230383637666230353236313132616638653832623865316539616c6961732e6370703a3a4e2e72756e2366756e6374696f6e6173742d76323a6370703a313a313a38356461623533633630353331663537326539653736326465656662306134640000970000000000000028ffffffffffffff66ffffffffffffffffffffffffffffff010000000000000041ffffffffffffffffffffffffffffff412e66ffffffffffffffffffffffffff66756e6374696f6effffffffffffffff020000000200000000000100000000000100000000000000af00000000000000cffeffffffffffff9900000000000000eefeffffffffffff66ffffffffffffffffffffffffffffff01000000000000004e2e41ffffffffffffffffffffffffff4e2e412e66ffffffffffffffffffffff66756e6374696f6effffffffffffffff070000000700000000000100000000000100000000000000af0000000000000097feffffffffffff9900000000000000b6feffffffffffff72756effffffffffffffffffffffffff01000000000000004effffffffffffffffffffffffffffff4e2e72756effffffffffffffffffffff66756e6374696f6effffffffffffffff090000000900000000000100000000000100000000000000af000000000000005ffeffffffffffff616c6961732e637070ffffffffffffff616c696173ffffffffffffffffffffff0100000001000000800100000000000008f1ffffffffffff800100000000000038f1ffffffffffff800100000000000068f1ffffffffffff800100000000000098f1ffffffffffff00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000098f1ffffffffffff000000000000000088f1ffffffffffff000000000000000078f1ffffffffffff0900000000000000f8f1ffffffffffff0000000000000000e8f1ffffffffffff0000000000000000b8f2ffffffffffff070000000000000008fcffffffffffff010000000000000078fdffffffffffff0300000000000000";
            const CAPTURED_A4B8556_ALIAS_RESOLVED_HEX: &str = "435050495256000002000000616c6961732e6370703a3a3c6d6f64756c653e236d6f64756c6561386632376435363636346166313337346335353531306563393130306264396633323537346366336164663133386330386236326466376136633163356631616c6961732e6370703a3a412e662366756e6374696f6e6173742d76323a6370703a313a313a356333613236306338306437343435333734653966366138373866316461383661386632376435363636346166313337346335353531306563393130306264396633323537346366336164663133386330386236326466376136633163356631616c6961732e6370703a3a4e2e412e662366756e6374696f6e6173742d76323a6370703a313a313a333333373766323038363766623035323631313261663865383262386531653961386632376435363636346166313337346335353531306563393130306264396633323537346366336164663133386330386236326466376136633163356631616c6961732e6370703a3a4e2e72756e2366756e6374696f6e6173742d76323a6370703a313a313a3835646162353363363035333166353732653965373632646565666230613464613866323764353636363461663133373463353535313065633931303062643966333235373463663361646631333863303862363264663761366331633566319a0000000000000010feffffffffffff616c6961732e637070ffffffffffffff616c696173ffffffffffffffffffffff0000000000000000000000000000000000000000000000003c6d6f64756c653effffffffffffffff616c696173ffffffffffffffffffffff6d6f64756c65ffffffffffffffffffff0100000001000000010001000000000000000000000000000000000000000000000000000000000080010000000000008afdffffffffffff9700000000000000bafdffffffffffff616c6961732e637070ffffffffffffff616c696173ffffffffffffffffffffff010000000000000041ffffffffffffffffffffffffffffff66ffffffffffffffffffffffffffffff412e66ffffffffffffffffffffffffff66756e6374696f6effffffffffffffff020000000200000000000100000000000100000000000000af0000000000000041fdffffffffffff800100000000000060fdffffffffffff990000000000000090fdffffffffffff616c6961732e637070ffffffffffffff616c696173ffffffffffffffffffffff01000000000000004e2e41ffffffffffffffffffffffffff66ffffffffffffffffffffffffffffff4e2e412e66ffffffffffffffffffffff66756e6374696f6effffffffffffffff070000000700000000000100000000000100000000000000af0000000000000019fdffffffffffff800100000000000038fdffffffffffff990000000000000068fdffffffffffff616c6961732e637070ffffffffffffff616c696173ffffffffffffffffffffff01000000000000004effffffffffffffffffffffffffffff72756effffffffffffffffffffffffff4e2e72756effffffffffffffffffffff66756e6374696f6effffffffffffffff090000000900000000000100000000000100000000000000af00000000000000f1fcffffffffffff800100000000000010fdffffffffffff616c6961732e6370703a3a4e2e72756e2366756e6374696f6e616c6961732e6370703a3a4e2e412e662366756e6374696f6e000000000000583a3a662829ffffffffffffffffffff9900000000000000b8ffffffffffffff9900000000000000c1ffffffffffffff0000030000000000616c6961732e637070ffffffffffffff0900000000000000b0ffffffffffffff0100000000000000343366666233653536356236373038383834613165306361623635313966393431646362393834653739653231346539363833343930343064663364663536343433666662336535363562363730383838346131653063616236353139663934316463623938346537396532313465393638333439303430646633646635363461386632376435363636346166313337346335353531306563393130306264396633323537346366336164663133386330386236326466376136633163356631e8fbffffffffffff0400000000000000e0feffffffffffff010000000000000020ffffffffffffff0000000000000000616c6961732e637070ffffffffffffff616c696173ffffffffffffffffffffff8001000000000000f0feffffffffffff800100000000000020ffffffffffffff800100000000000050ffffffffffffff01000000000000006f6bffffffffffffffffffffffffffff000000000000000060ffffffffffffff000000000000000050ffffffffffffff000000000000000040ffffffffffffff0000000000000000";
            const CAPTURED_A4B8556_STATIC_PARSED_HEX: &str = "4350504952560000020000003563303765323565316138663630313766306563666632653031623061356662623264343439343730333330616264313264633330663235356636343932393135633037653235653161386636303137663065636666326530316230613566626232643434393437303333306162643132646333306632353566363439323931356563383463336234616134653839623164646632616532336131633430646238313861646432393566326361613666316230333563613634363634646261306133313039346231313362623064373832633764656265333832323231383564393462653030373636636164393739376238303961303737326531376162616153657276696365ffffffffffffffffff68656c706572ffffffffffffffffffff696e74ffffffffffffffffffffffffff72657475726effffffffffffffffffff72756effffffffffffffffffffffffff737461746963ffffffffffffffffffff737472756374ffffffffffffffffffff78ffffffffffffffffffffffffffffff7374617469635f6d656d2e6370703a3a68656c7065722366756e6374696f6e010600010600000000faffffffffffffff03000000000000007374617469635f6d656d2e6370703a3a5365727669636523737472756374000053657276696365ffffffffffffffffff7374617469635f6d656d2e6370703a3a536572766963652e68656c706572236d6574686f640106000106000000000000f8ffffffffffffff030000000000000053657276696365ffffffffffffffffff7374617469635f6d656d2e6370703a3a536572766963652e72756e236d6574686f64010600000000040000000000000018ffffffffffffff000000000000000008ffffffffffffff000000000000000068656c706572ffffffffffffffffffff00000000000000000000000000000000000000000000000001000000000000009f00000000000000c8feffffffffffffffffffffffffffffffffffffffffffff000000000000000000000000000000001f0000000000000001000000000000000100000000000000010000000000000097feffffffffffff030000000000000090feffffffffffff01000000000000000000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffff60feffffffffffff000000000000000050feffffffffffff000000000000000040feffffffffffff000000000000000030feffffffffffff000000000000000020feffffffffffff0000000000000000010000000000000008feffffffffffff0000000000000000f8fdffffffffffff000000000000000053657276696365ffffffffffffffffff00000000000000000000000000000000000000000000000001000000000000009e00000000000000b8fdffffffffffffffffffffffffffffffffffffffffffff050000000000000020000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000038fdffffffffffff000000000000000028fdffffffffffff000000000000000018fdffffffffffff000000000000000008fdffffffffffff0000000000000000f8fcffffffffffff00000000000000000400000000000000e0fcffffffffffff0000000000000000d0fcffffffffffff010000000000000068656c706572ffffffffffffffffffff0000000000000000000000000000000000000000000000000100000000000000a500000000000000a0fcffffffffffffffffffffffffffffffffffffffffffff0d0000000000000035000000000000005f0000000000000003000000000000000100000000000000010000000000000075fcffffffffffff030000000000000070fcffffffffffff01000000000000000000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffff40fcffffffffffff000000000000000030fcffffffffffff000000000000000020fcffffffffffff000000000000000010fcffffffffffff000000000000000000fcffffffffffff00000000000000000400000000000000e8fbffffffffffff0000000000000000d8fbffffffffffff010000000000000072756effffffffffffffffffffffffff0000000000000000000000000000000000000000000000000100000000000000a200000000000000a8fbffffffffffffffffffffffffffffffffffffffffffff0d00000000000000640000000000000096000000000000000400000000000000010000000000000001000000000000007afbffffffffffff030000000000000070fbffffffffffff00000000000000000000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffff30fbffffffffffff000000000000000020fbffffffffffff000000000000000010fbffffffffffff000000000000000000fbffffffffffff0000000000000000f0faffffffffffff00000000000000007374617469635f6d656d2e6370703a3a536572766963652e72756e236d6574686f6400000000000053657276696365ffffffffffffffffff0006000000000000ffffffffffffffffffffffffffffffffe8ffffffffffffff00000000000000000100000000000000a20000000000000098ffffffffffffffb0ffffffffffffff0000000000000000a0ffffffffffffff0100000000000000020000000000000068656c706572ffffffffffffffffffff88ffffffffffffff0000000000000000010000000000000068656c706572ffffffffffffffffffff60ffffffffffffff010000000000000078ffffffffffffff0000000000000000050000000000000086000000000000007374617469635f6d656d2e6370703a3a68656c7065722366756e6374696f6e6173742d76323a6370703a313a313a33353432633564323862616162666636643835623133636538356132363661397374617469635f6d656d2e6370703a3a53657276696365237374727563746173742d76323a6370703a313a313a61666539613734636366346530396164356163383434646363313839666363367374617469635f6d656d2e6370703a3a536572766963652e68656c706572236d6574686f646173742d76323a6370703a313a313a64653262653839323136393236373739383237633832356234313966306239387374617469635f6d656d2e6370703a3a536572766963652e72756e236d6574686f646173742d76323a6370703a313a313a66653636666464353537383537666634343537376532663635366138666633349f00000000000000c0feffffffffffff68656c706572ffffffffffffffffffff00000000000000000000000000000000000000000000000068656c706572ffffffffffffffffffff66756e6374696f6effffffffffffffff010000000100000000000100000000000100000000000000af000000000000006ffeffffffffffff9e000000000000008efeffffffffffff53657276696365ffffffffffffffffff00000000000000000000000000000000000000000000000053657276696365ffffffffffffffffff737472756374ffffffffffffffffffff020000000700000000000100000000000100000000000000af000000000000003cfeffffffffffffa5000000000000005bfeffffffffffff68656c706572ffffffffffffffffffff010000000000000053657276696365ffffffffffffffffff536572766963652e68656c706572ffff6d6574686f64ffffffffffffffffffff030000000300000000000100000000000100000000000000af0000000000000010feffffffffffffa2000000000000002ffeffffffffffff72756effffffffffffffffffffffffff010000000000000053657276696365ffffffffffffffffff536572766963652e72756effffffffff6d6574686f64ffffffffffffffffffff040000000600000000000100000000000100000000000000af00000000000000e1fdffffffffffff7374617469635f6d656d2e637070ffff7374617469635f6d656dffffffffffff0100000001000000800100000000000010f4ffffffffffff800100000000000040f4ffffffffffff800100000000000070f4ffffffffffff8001000000000000a0f4ffffffffffff000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000a0f4ffffffffffff000000000000000090f4ffffffffffff000000000000000080f4ffffffffffff0800000000000000f0f4ffffffffffff0000000000000000e0f4ffffffffffff0000000000000000b0f5ffffffffffff040000000000000020fbffffffffffff0100000000000000f8fcffffffffffff0400000000000000";
            const CAPTURED_A4B8556_STATIC_RESOLVED_HEX: &str = "4350504952560000020000007374617469635f6d656d2e6370703a3a3c6d6f64756c653e236d6f64756c65613331303934623131336262306437383263376465626533383232323138356439346265303037363663616439373937623830396130373732653137616261617374617469635f6d656d2e6370703a3a68656c7065722366756e6374696f6e6173742d76323a6370703a313a313a3335343263356432386261616266663664383562313363653835613236366139613331303934623131336262306437383263376465626533383232323138356439346265303037363663616439373937623830396130373732653137616261617374617469635f6d656d2e6370703a3a53657276696365237374727563746173742d76323a6370703a313a313a6166653961373463636634653039616435616338343464636331383966636336613331303934623131336262306437383263376465626533383232323138356439346265303037363663616439373937623830396130373732653137616261617374617469635f6d656d2e6370703a3a536572766963652e68656c706572236d6574686f646173742d76323a6370703a313a313a6465326265383932313639323637373938323763383235623431396630623938613331303934623131336262306437383263376465626533383232323138356439346265303037363663616439373937623830396130373732653137616261617374617469635f6d656d2e6370703a3a536572766963652e72756e236d6574686f646173742d76323a6370703a313a313a666536366664643535373835376666343435373765326636353661386666333461333130393462313133626230643738326337646562653338323232313835643934626530303736366361643937393762383039613037373265313761626161009f0000000000000060fdffffffffffff7374617469635f6d656d2e637070ffff7374617469635f6d656dffffffffffff0000000000000000000000000000000000000000000000003c6d6f64756c653effffffffffffffff7374617469635f6d656dffffffffffff6d6f64756c65ffffffffffffffffffff010000000100000001000100000000000000000000000000000000000000000000000000000000008001000000000000dffcffffffffffff9f000000000000000ffdffffffffffff7374617469635f6d656d2e637070ffff7374617469635f6d656dffffffffffff00000000000000000000000000000000000000000000000068656c706572ffffffffffffffffffff68656c706572ffffffffffffffffffff66756e6374696f6effffffffffffffff010000000100000000000100000000000100000000000000af000000000000009efcffffffffffff8001000000000000bdfcffffffffffff9e00000000000000edfcffffffffffff7374617469635f6d656d2e637070ffff7374617469635f6d656dffffffffffff00000000000000000000000000000000000000000000000053657276696365ffffffffffffffffff53657276696365ffffffffffffffffff737472756374ffffffffffffffffffff020000000700000000000100000000000100000000000000af000000000000007bfcffffffffffff80010000000000009afcffffffffffffa500000000000000cafcffffffffffff7374617469635f6d656d2e637070ffff7374617469635f6d656dffffffffffff010000000000000053657276696365ffffffffffffffffff68656c706572ffffffffffffffffffff536572766963652e68656c706572ffff6d6574686f64ffffffffffffffffffff030000000300000000000100000000000100000000000000af000000000000005ffcffffffffffff80010000000000007efcffffffffffffa200000000000000aefcffffffffffff7374617469635f6d656d2e637070ffff7374617469635f6d656dffffffffffff010000000000000053657276696365ffffffffffffffffff72756effffffffffffffffffffffffff536572766963652e72756effffffffff6d6574686f64ffffffffffffffffffff040000000600000000000100000000000100000000000000af0000000000000040fcffffffffffff80010000000000005ffcffffffffffff7374617469635f6d656d2e6370703a3a536572766963652e72756e236d6574686f647374617469635f6d656d2e6370703a3a68656c7065722366756e6374696f6e0000000000000068656c7065722829ffffffffffffffffa200000000000000a8ffffffffffffff9f00000000000000baffffffffffffff00000100000000007374617469635f6d656d2e637070ffff0500000000000000b0ffffffffffffff010000000000000035633037653235653161386636303137663065636666326530316230613566626232643434393437303333306162643132646333306632353566363439323931356330376532356531613866363031376630656366663265303162306135666262326434343934373033333061626431326463333066323535663634393239316133313039346231313362623064373832633764656265333832323231383564393462653030373636636164393739376238303961303737326531376162616128fbffffffffffff0500000000000000e0feffffffffffff010000000000000020ffffffffffffff00000000000000007374617469635f6d656d2e637070ffff7374617469635f6d656dffffffffffff8001000000000000f0feffffffffffff800100000000000020ffffffffffffff800100000000000050ffffffffffffff01000000000000006f6bffffffffffffffffffffffffffff000000000000000060ffffffffffffff000000000000000050ffffffffffffff000000000000000040ffffffffffffff0000000000000000";

            {
                let mut lock = WorktreeCacheBuildLock::open(&layout_a4).unwrap();
                let guard = lock.acquire().unwrap();
                let mut db =
                    IrCacheDb::open_or_create(&layout_a4, IrCacheLimits::default(), &guard).unwrap();
                let mut a4_snap = db.load_snapshot_v3().unwrap().unwrap();
                a4_snap.file_deps.clear();
                a4_snap.unresolved_waiters.clear();
                a4_snap.files = vec![
                    CachedFileRow {
                        rel_path: "alias.cpp".to_string(),
                        partition: "cpp".to_string(),
                        content_blake3: "43ffb3e565b6708884a1e0cab6519f941dcb984e79e214e968349040df3df564".to_string(),
                        body_fp: "43ffb3e565b6708884a1e0cab6519f941dcb984e79e214e968349040df3df564".to_string(),
                        file_resolution_fp: "c01c61d5806f97ddf14e3eb0344c7103650e0c2bf3aa6c9269cb04004415587c".to_string(),
                        resolution_fp: "a8f27d56664af1374c55510ec9100bd9f32574cf3adf138c08b62df7a6c1c5f1".to_string(),
                        resolution_completeness: "complete".to_string(),
                        parse_status: "ok".to_string(),
                        parse_error_count: 0,
                        has_wildcard_import: false,
                        parsed_payload_blake3: "7f390a28affdd6971f9e23858c62a96594f55b1a97e575db06a5523c1d74ff4a".to_string(),
                        parsed_payload: decode_hex_bytes(CAPTURED_A4B8556_ALIAS_PARSED_HEX),
                        resolved_payload_blake3: "c0f4887e10a2359b863e242950e39543a0a22f9c01b88979e555af521e7b787d".to_string(),
                        resolved_payload: decode_hex_bytes(CAPTURED_A4B8556_ALIAS_RESOLVED_HEX),
                        updated_at_unix: 0,
                    },
                    CachedFileRow {
                        rel_path: "static_mem.cpp".to_string(),
                        partition: "cpp".to_string(),
                        content_blake3: "5c07e25e1a8f6017f0ecff2e01b0a5fbb2d449470330abd12dc30f255f649291".to_string(),
                        body_fp: "5c07e25e1a8f6017f0ecff2e01b0a5fbb2d449470330abd12dc30f255f649291".to_string(),
                        file_resolution_fp: "5ec84c3b4aa4e89b1ddf2ae23a1c40db818add295f2caa6f1b035ca64664dba0".to_string(),
                        resolution_fp: "a31094b113bb0d782c7debe38222185d94be00766cad9797b809a0772e17abaa".to_string(),
                        resolution_completeness: "complete".to_string(),
                        parse_status: "ok".to_string(),
                        parse_error_count: 0,
                        has_wildcard_import: false,
                        parsed_payload_blake3: "35159257d2ee1f99dd0075737cfd70a09bf5c1d5b80173cc0e0915f73e857478".to_string(),
                        parsed_payload: decode_hex_bytes(CAPTURED_A4B8556_STATIC_PARSED_HEX),
                        resolved_payload_blake3: "bc5d712ade987eb24f7877ff5b2dd0c264ac0c6ab226c8f479b63df0b4d389cb".to_string(),
                        resolved_payload: decode_hex_bytes(CAPTURED_A4B8556_STATIC_RESOLVED_HEX),
                        updated_at_unix: 0,
                    },
                ];
                db.write_snapshot_v3_with_stats(&a4_snap, &guard).unwrap();
            }

            reset_cpp_thread_parse_stats();
            {
                let mut lock = WorktreeCacheBuildLock::open(&layout_a4).unwrap();
                let guard = lock.acquire().unwrap();
                let (hyd_a4, _, out_a4, rst_a4) = IrCache::load_and_hydrate(
                    &layout_a4,
                    &guard,
                    &compat_a4,
                    IrCacheLimits::default(),
                    CachePolicy::Enabled,
                )
                .unwrap();
                assert_eq!(out_a4, CacheLoadOutcome::IncompatibleReset);
                assert_eq!(rst_a4, 1);
                assert!(hyd_a4.is_none());
                assert_eq!(cpp_thread_parse_stats().file_parse_calls, 0);
            }

            let _ = fs::remove_file(layout_a4.worktree_dir.join("manifest.json"));
            let p_a4_v3 = GraphPublisher::publish_worktree_with_full_options(
                &ws_a4,
                &graphs_a4,
                &PublishOptions::default(),
                &mut PublishHooks::default(),
                ScanOptions {
                    enabled_langs_mask: LANG_MASK_CPP,
                    ..ScanOptions::default()
                },
                CachePolicy::Enabled,
                IrCacheLimits::default(),
                CommunityPolicy::default(),
            )
            .unwrap();
            assert_eq!(p_a4_v3.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);

            reset_cpp_thread_parse_stats();
            let mut lock = WorktreeCacheBuildLock::open(&layout_a4).unwrap();
            let guard = lock.acquire().unwrap();
            let (hyd_v3, _, out_v3, _) = IrCache::load_and_hydrate(
                &layout_a4,
                &guard,
                &compat_a4,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert_eq!(out_v3, CacheLoadOutcome::Hit);
            assert_eq!(cpp_thread_parse_stats().file_parse_calls, 0);
            let g_v3 = hyd_v3.unwrap();
            assert!(g_v3.graph().edges.iter().any(|e| {
                e.src == "alias.cpp::N.run#function"
                    && e.dst == "alias.cpp::A.f#function"
                    && e.relation == RelationKind::Calls
            }));
            assert!(!g_v3.graph().edges.iter().any(|e| {
                e.src == "alias.cpp::N.run#function" && e.dst == "alias.cpp::N.A.f#function"
            }));
            assert!(g_v3.graph().edges.iter().any(|e| {
                e.src == "static_mem.cpp::Service.run#method"
                    && e.dst == "static_mem.cpp::Service.helper#method"
                    && e.relation == RelationKind::Calls
            }));
            assert!(!g_v3.graph().edges.iter().any(|e| {
                e.src == "static_mem.cpp::Service.run#method"
                    && e.dst == "static_mem.cpp::helper#function"
            }));
        }

        // 1. Corrupt CPPIRV v2 payload (digest mismatch AND validly rehashed truncated rkyv body) -> CorruptReset with 0 C++ parses
        {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let mut db =
                IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            let mut bad_corrupt = orig_snap.clone();
            bad_corrupt.files[0].parsed_payload[12] ^= 0xFF;
            db.write_snapshot_v3_with_stats(&bad_corrupt, &guard).unwrap();
        }
        reset_cpp_thread_parse_stats();
        {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let (hyd_corrupt, _, out_corrupt, rst_corrupt) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert_eq!(out_corrupt, CacheLoadOutcome::CorruptReset);
            assert_eq!(rst_corrupt, 1);
            assert!(hyd_corrupt.is_none());
            assert_eq!(cpp_thread_parse_stats().file_parse_calls, 0);
        }
        {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let mut db =
                IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            let mut bad_trunc = orig_snap.clone();
            bad_trunc.files[0].parsed_payload.truncate(20);
            rehash_cpp_file_entry(&mut bad_trunc.files[0]);
            db.write_snapshot_v3_with_stats(&bad_trunc, &guard).unwrap();
        }
        reset_cpp_thread_parse_stats();
        {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let (hyd_trunc, _, out_trunc, rst_trunc) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert_eq!(out_trunc, CacheLoadOutcome::CorruptReset);
            assert_eq!(rst_trunc, 1);
            assert!(hyd_trunc.is_none());
            assert_eq!(cpp_thread_parse_stats().file_parse_calls, 0);
        }

        // 2. Synthetic old (0, 1) and future (3, 99) CPPIRV format_ver -> IncompatibleReset with 0 C++ parses
        for bad_ver in [0u32, 1u32, 3u32, 99u32] {
            {
                let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
                let guard = lock.acquire().unwrap();
                let mut db =
                    IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
                let mut bad = orig_snap.clone();
                for f in &mut bad.files {
                    f.parsed_payload[8..12].copy_from_slice(&bad_ver.to_le_bytes());
                    f.resolved_payload[8..12].copy_from_slice(&bad_ver.to_le_bytes());
                    rehash_cpp_file_entry(f);
                }
                db.write_snapshot_v3_with_stats(&bad, &guard).unwrap();
            }
            reset_cpp_thread_parse_stats();
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let (hyd_bad, _, out_bad, rst_bad) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert_eq!(out_bad, CacheLoadOutcome::IncompatibleReset);
            assert_eq!(rst_bad, 1);
            assert!(hyd_bad.is_none());
            assert_eq!(cpp_thread_parse_stats().file_parse_calls, 0);
        }

        // 3a. Cross-file mixed CPPIRV version rows (v1 + v2) -> strictly CorruptReset with 0 C++ parses
        {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let mut db =
                IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            let mut mixed = orig_snap.clone();
            mixed.files[0].parsed_payload[8..12].copy_from_slice(&1u32.to_le_bytes());
            mixed.files[0].resolved_payload[8..12].copy_from_slice(&1u32.to_le_bytes());
            rehash_cpp_file_entry(&mut mixed.files[0]);
            db.write_snapshot_v3_with_stats(&mixed, &guard).unwrap();
        }
        reset_cpp_thread_parse_stats();
        {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let (hyd_mix, _, out_mix, rst_mix) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert_eq!(out_mix, CacheLoadOutcome::CorruptReset);
            assert_eq!(rst_mix, 1);
            assert!(hyd_mix.is_none());
            assert_eq!(cpp_thread_parse_stats().file_parse_calls, 0);
        }

        // 3b. Same-file mixed CPPIRV version (parsed v1, resolved v2) -> strictly CorruptReset with 0 C++ parses
        {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let mut db =
                IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            let mut mixed = orig_snap.clone();
            mixed.files[0].parsed_payload[8..12].copy_from_slice(&1u32.to_le_bytes());
            rehash_cpp_file_entry(&mut mixed.files[0]);
            db.write_snapshot_v3_with_stats(&mixed, &guard).unwrap();
        }
        reset_cpp_thread_parse_stats();
        {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let (hyd_mix2, _, out_mix2, rst_mix2) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert_eq!(out_mix2, CacheLoadOutcome::CorruptReset);
            assert_eq!(rst_mix2, 1);
            assert!(hyd_mix2.is_none());
            assert_eq!(cpp_thread_parse_stats().file_parse_calls, 0);
        }

        #[cfg(feature = "lang-c")]
        {
            let ws_mix = tmp.path().join("ws_mix");
            let graphs_mix = tmp.path().join("graphs_mix");
            fs::create_dir_all(&ws_mix).unwrap();
            fs::write(ws_mix.join("c_api.h"), b"int c_fn(int x);\n").unwrap();
            fs::write(
                ws_mix.join("c_main.c"),
                b"#include \"c_api.h\"\nint c_fn(int x) { return x; }\nint c_run(void) { return c_fn(1); }\n",
            )
            .unwrap();
            fs::write(ws_mix.join("cpp_api.hpp"), b"int cpp_fn(int x);\n").unwrap();
            fs::write(
                ws_mix.join("cpp_main.cpp"),
                b"#include \"cpp_api.hpp\"\nint cpp_fn(int x) { return x; }\nint cpp_run() { return cpp_fn(1); }\n",
            )
            .unwrap();
            let pm1 = GraphPublisher::publish_worktree_with_full_options(
                &ws_mix,
                &graphs_mix,
                &PublishOptions::default(),
                &mut PublishHooks::default(),
                ScanOptions {
                    enabled_langs_mask: crate::scanner::LANG_MASK_C | LANG_MASK_CPP,
                    ..ScanOptions::default()
                },
                CachePolicy::Enabled,
                IrCacheLimits::default(),
                CommunityPolicy::default(),
            )
            .unwrap();
            assert_eq!(pm1.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
            let layout_mix = GraphPublisher::layout_for_worktree(&ws_mix, &graphs_mix).unwrap();
            let compat_mix = IrCacheCompatKey::current_for_worktree(
                layout_mix.worktree_id.clone(),
                crate::scanner::LANG_MASK_C | LANG_MASK_CPP,
                RESOLUTION_PROFILE_ID_V1,
            );
            let mut lock = WorktreeCacheBuildLock::open(&layout_mix).unwrap();
            let guard = lock.acquire().unwrap();
            let (hyd_mix, _, out_mix, _) = IrCache::load_and_hydrate(
                &layout_mix,
                &guard,
                &compat_mix,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert_eq!(out_mix, CacheLoadOutcome::Hit);
            let db_mix = IrCacheDb::open_existing(&layout_mix, IrCacheLimits::default(), &guard)
                .unwrap()
                .unwrap();
            let snap_mix = db_mix.load_snapshot_v3().unwrap().unwrap();
            let c_rows: Vec<_> = snap_mix.files.iter().filter(|f| f.partition == "c").collect();
            let cpp_rows: Vec<_> = snap_mix.files.iter().filter(|f| f.partition == "cpp").collect();
            assert_eq!(c_rows.len(), 2);
            assert_eq!(cpp_rows.len(), 2);
            for r in c_rows {
                assert_eq!(&r.parsed_payload[0..8], b"CIRV\0\0\0\0");
                assert_eq!(u32::from_le_bytes(r.parsed_payload[8..12].try_into().unwrap()), 3);
            }
            for r in cpp_rows {
                assert_eq!(&r.parsed_payload[0..8], b"CPPIRV\0\0");
                assert_eq!(u32::from_le_bytes(r.parsed_payload[8..12].try_into().unwrap()), 2);
            }
            let cold_mix = WorkspaceGraphBuilder::build_full_from_dir(&ws_mix).unwrap();
            assert_eq!(hyd_mix.unwrap().graph(), cold_mix.graph());
        }
    }

    #[test]
    fn cpp_c14_five_way_equivalence_all_seven_families() {
        let assert_transition = |label: &str,
                                 ws_dir: &Path,
                                 graphs_dir: &Path,
                                 inc_builder: &mut WorkspaceGraphBuilder,
                                 updated: &BTreeMap<String, Vec<u8>>,
                                 removed: &BTreeSet<String>| {
            // Hydrate a fresh pre-mutation builder directly from the pre-mutation SQLite cache
            let layout = GraphPublisher::layout_for_worktree(ws_dir, graphs_dir).unwrap();
            let compat = IrCacheCompatKey::current_for_worktree(
                layout.worktree_id.clone(),
                LANG_MASK_CPP,
                RESOLUTION_PROFILE_ID_V1,
            );
            reset_cpp_thread_parse_stats();
            let mut fresh_pre_hyd = {
                let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
                let guard = lock.acquire().unwrap();
                let (h, _, out, _) = IrCache::load_and_hydrate(
                    &layout,
                    &guard,
                    &compat,
                    IrCacheLimits::default(),
                    CachePolicy::Enabled,
                )
                .unwrap();
                assert_eq!(out, CacheLoadOutcome::Hit, "{label}: pre-mutation hydrate");
                assert_eq!(cpp_thread_parse_stats().file_parse_calls, 0);
                h.unwrap()
            };

            let cold = WorkspaceGraphBuilder::build_full_from_dir(ws_dir).unwrap();
            inc_builder
                .apply_changes(updated, removed, &BTreeMap::new(), &BTreeSet::new())
                .unwrap();
            fresh_pre_hyd
                .apply_changes(updated, removed, &BTreeMap::new(), &BTreeSet::new())
                .unwrap();
            assert_eq!(inc_builder.graph(), cold.graph(), "{label}: Incremental != Cold");
            assert_eq!(
                fresh_pre_hyd.graph(),
                cold.graph(),
                "{label}: FreshPreHydrated+Delta != Cold"
            );

            let pub_rep = GraphPublisher::publish_worktree_with_full_options(
                ws_dir,
                graphs_dir,
                &PublishOptions::default(),
                &mut PublishHooks::default(),
                ScanOptions {
                    enabled_langs_mask: LANG_MASK_CPP,
                    ..ScanOptions::default()
                },
                CachePolicy::Enabled,
                IrCacheLimits::default(),
                CommunityPolicy::default(),
            )
            .unwrap();
            let pub_manifest = match &pub_rep.outcome {
                crate::publish::PublishOutcome::Published { manifest, .. } => manifest,
                other => panic!("{label}: expected Published, got {other:?}"),
            };
            let snap_bytes = fs::read(layout.worktree_dir.join(&pub_manifest.snapshot_file)).unwrap();
            let computed_b3 =
                hex::encode(blake3::hash(&snap_bytes[crate::csr::PREAMBLE_SIZE..]).as_bytes());
            assert_eq!(pub_manifest.payload_blake3, computed_b3, "{label}: CSR payload BLAKE3");
            assert_eq!(pub_manifest.file_count, cold.graph().files.len() as u32, "{label}: file_count");
            assert_eq!(pub_manifest.node_count, cold.graph().nodes.len() as u32, "{label}: node_count");
            assert_eq!(pub_manifest.edge_count, cold.graph().edges.len() as u32, "{label}: edge_count");
            let expected_edges: BTreeSet<(String, String, RelationKind, crate::Confidence)> = cold
                .graph()
                .edges
                .iter()
                .map(|e| (e.src.clone(), e.dst.clone(), e.relation, e.confidence))
                .collect();
            let anchored = layout.ensure_dirs_anchored().unwrap();
            let owned = OwnedCsrView::open_for_manifest_anchored(&anchored, pub_manifest).unwrap();
            let mmap = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
            assert_eq!(project_csr_edges_and_nodes(&owned, cold.graph()), expected_edges, "{label}: OwnedCsrView != Cold");
            assert_eq!(project_csr_edges_and_nodes(&mmap, cold.graph()), expected_edges, "{label}: MmapCsrView != Cold");

            reset_cpp_thread_parse_stats();
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let (hyd_opt, _, out, _) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert_eq!(out, CacheLoadOutcome::Hit, "{label}: post-mutation hydrate");
            assert_eq!(cpp_thread_parse_stats().file_parse_calls, 0);
            assert_eq!(
                hyd_opt.unwrap().graph(),
                cold.graph(),
                "{label}: RepublishedHydrated != Cold"
            );
        };

        let init_family = |base: &Path, name: &str, files: &[(&str, &[u8])]| {
            let ws = base.join(format!("ws_{name}"));
            let graphs = base.join(format!("graphs_{name}"));
            fs::create_dir_all(&ws).unwrap();
            for (p, bytes) in files {
                let full = ws.join(p);
                if let Some(parent) = full.parent() {
                    fs::create_dir_all(parent).unwrap();
                }
                fs::write(full, bytes).unwrap();
            }
            let p1 = GraphPublisher::publish_worktree_with_full_options(
                &ws,
                &graphs,
                &PublishOptions::default(),
                &mut PublishHooks::default(),
                ScanOptions {
                    enabled_langs_mask: LANG_MASK_CPP,
                    ..ScanOptions::default()
                },
                CachePolicy::Enabled,
                IrCacheLimits::default(),
                CommunityPolicy::default(),
            )
            .unwrap();
            assert_eq!(p1.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
            let inc = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
            (ws, graphs, inc)
        };

        let assert_edge = |g: &crate::ir::GraphIr,
                           src: &str,
                           dst: &str,
                           rel: RelationKind,
                           prov: crate::ir::EdgeProvenanceKind,
                           site_file: &str,
                           site_line: u32| {
            assert!(
                g.edges.iter().any(|e| {
                    e.src == src
                        && e.dst == dst
                        && e.relation == rel
                        && e.confidence == crate::Confidence::Extracted
                        && e.provenance.kind == prov
                        && e.provenance.site_file == site_file
                        && e.provenance.site_line == site_line
                }),
                "missing expected edge {src} -> {dst} ({rel:?}/{prov:?} @ {site_file}:{site_line})"
            );
        };

        let tmp = TempDir::new().unwrap();

        // Family 1: Header addition / removal
        {
            let api = b"int svc(int x);\n";
            let main = b"#include \"api.hpp\"\nint svc(int x) { return x; }\nint run() { return svc(1); }\n";
            let (ws, graphs, mut inc) = init_family(tmp.path(), "f1", &[("api.hpp", api), ("main.cpp", main)]);
            assert_edge(inc.graph(), "main.cpp::<module>#module", "api.hpp::<module>#module", RelationKind::ImportsFrom, crate::ir::EdgeProvenanceKind::RelativeImportModule, "main.cpp", 1);
            assert_edge(inc.graph(), "main.cpp::run#function", "main.cpp::svc#function", RelationKind::Calls, crate::ir::EdgeProvenanceKind::LexicalDirectCall, "main.cpp", 3);

            fs::remove_file(ws.join("api.hpp")).unwrap();
            assert_transition("f1_remove_hdr", &ws, &graphs, &mut inc, &BTreeMap::new(), &BTreeSet::from(["api.hpp".to_string()]));
            assert!(!inc.graph().edges.iter().any(|e| e.relation == RelationKind::ImportsFrom));
            assert!(inc.graph().unresolved_references.iter().any(|u| u.file == "main.cpp" && u.reason == crate::ir::UnresolvedRefReason::ExternalOrMissingModule));

            fs::write(ws.join("api.hpp"), api).unwrap();
            assert_transition("f1_restore_hdr", &ws, &graphs, &mut inc, &BTreeMap::from([("api.hpp".to_string(), api.to_vec())]), &BTreeSet::new());
            assert_edge(inc.graph(), "main.cpp::<module>#module", "api.hpp::<module>#module", RelationKind::ImportsFrom, crate::ir::EdgeProvenanceKind::RelativeImportModule, "main.cpp", 1);
            assert_edge(inc.graph(), "main.cpp::run#function", "main.cpp::svc#function", RelationKind::Calls, crate::ir::EdgeProvenanceKind::LexicalDirectCall, "main.cpp", 3);
        }

        // Family 2: Declaration / definition compatibility
        {
            let api = b"int svc(int x);\n";
            let prov_ok = b"#include \"api.hpp\"\nint svc(int x) { return x + 1; }\n";
            let prov_bad = b"#include \"api.hpp\"\ndouble svc(double x) { return x; }\n";
            let main = b"#include \"api.hpp\"\nint run() { return svc(1); }\n";
            let (ws, graphs, mut inc) = init_family(tmp.path(), "f2", &[("api.hpp", api), ("prov.cpp", prov_ok), ("main.cpp", main)]);
            assert_edge(inc.graph(), "main.cpp::run#function", "prov.cpp::svc#function", RelationKind::Calls, crate::ir::EdgeProvenanceKind::ImportedDirectCall, "main.cpp", 2);

            fs::write(ws.join("prov.cpp"), prov_bad).unwrap();
            assert_transition("f2_sig_mismatch", &ws, &graphs, &mut inc, &BTreeMap::from([("prov.cpp".to_string(), prov_bad.to_vec())]), &BTreeSet::new());
            assert!(!inc.graph().edges.iter().any(|e| e.relation == RelationKind::Calls));
            assert!(inc.graph().unresolved_references.iter().any(|u| u.file == "main.cpp" && u.reason == crate::ir::UnresolvedRefReason::MacroOrCfgUnsupported));

            fs::write(ws.join("prov.cpp"), prov_ok).unwrap();
            assert_transition("f2_restore", &ws, &graphs, &mut inc, &BTreeMap::from([("prov.cpp".to_string(), prov_ok.to_vec())]), &BTreeSet::new());
            assert_edge(inc.graph(), "main.cpp::run#function", "prov.cpp::svc#function", RelationKind::Calls, crate::ir::EdgeProvenanceKind::ImportedDirectCall, "main.cpp", 2);
        }

        // Family 3: O2 overload addition / removal
        {
            let main_ok = b"int svc(int x) { return x; }\nint run() { return svc(1); }\n";
            let main_ov = b"int svc(int x) { return x; }\nint svc(int x, int y) { return x + y; }\nint run() { return svc(1); }\n";
            let (ws, graphs, mut inc) = init_family(tmp.path(), "f3", &[("main.cpp", main_ok)]);
            assert_edge(inc.graph(), "main.cpp::run#function", "main.cpp::svc#function", RelationKind::Calls, crate::ir::EdgeProvenanceKind::LexicalDirectCall, "main.cpp", 2);

            fs::write(ws.join("main.cpp"), main_ov).unwrap();
            assert_transition("f3_add_overload", &ws, &graphs, &mut inc, &BTreeMap::from([("main.cpp".to_string(), main_ov.to_vec())]), &BTreeSet::new());
            assert!(!inc.graph().edges.iter().any(|e| e.relation == RelationKind::Calls));
            assert!(inc.graph().unresolved_references.iter().any(|u| u.file == "main.cpp" && matches!(u.reason, crate::ir::UnresolvedRefReason::AmbiguousTarget { .. })));

            fs::write(ws.join("main.cpp"), main_ok).unwrap();
            assert_transition("f3_restore", &ws, &graphs, &mut inc, &BTreeMap::from([("main.cpp".to_string(), main_ok.to_vec())]), &BTreeSet::new());
            assert_edge(inc.graph(), "main.cpp::run#function", "main.cpp::svc#function", RelationKind::Calls, crate::ir::EdgeProvenanceKind::LexicalDirectCall, "main.cpp", 2);
        }

        // Family 4: Anonymous namespace linkage
        {
            let api = b"int svc(int x);\n";
            let prov_ext = b"#include \"api.hpp\"\nint svc(int x) { return x; }\n";
            let prov_anon = b"#include \"api.hpp\"\nnamespace { int svc(int x) { return x; } }\n";
            let main = b"#include \"api.hpp\"\nint run() { return svc(1); }\n";
            let (ws, graphs, mut inc) = init_family(tmp.path(), "f4", &[("api.hpp", api), ("prov.cpp", prov_ext), ("main.cpp", main)]);
            assert_edge(inc.graph(), "main.cpp::run#function", "prov.cpp::svc#function", RelationKind::Calls, crate::ir::EdgeProvenanceKind::ImportedDirectCall, "main.cpp", 2);

            fs::write(ws.join("prov.cpp"), prov_anon).unwrap();
            assert_transition("f4_anon_ns", &ws, &graphs, &mut inc, &BTreeMap::from([("prov.cpp".to_string(), prov_anon.to_vec())]), &BTreeSet::new());
            assert!(!inc.graph().edges.iter().any(|e| e.relation == RelationKind::Calls));
            assert!(inc.graph().unresolved_references.iter().any(|u| u.file == "main.cpp" && u.reason == crate::ir::UnresolvedRefReason::SymbolNotFoundInModule));

            fs::write(ws.join("prov.cpp"), prov_ext).unwrap();
            assert_transition("f4_restore", &ws, &graphs, &mut inc, &BTreeMap::from([("prov.cpp".to_string(), prov_ext.to_vec())]), &BTreeSet::new());
            assert_edge(inc.graph(), "main.cpp::run#function", "prov.cpp::svc#function", RelationKind::Calls, crate::ir::EdgeProvenanceKind::ImportedDirectCall, "main.cpp", 2);
        }

        // Family 5: Virtuality / constness
        {
            let main_ok = b"struct S {\n    int leaf(int x) { return x; }\n    int run() { return leaf(1); }\n};\n";
            let main_virt = b"struct S {\n    virtual int leaf(int x) { return x; }\n    int run() { return leaf(1); }\n};\n";
            let main_const = b"struct S {\n    int leaf(int x) { return x; }\n    int run() const { return leaf(1); }\n};\n";
            let (ws, graphs, mut inc) = init_family(tmp.path(), "f5", &[("main.cpp", main_ok)]);
            assert_edge(inc.graph(), "main.cpp::S.run#method", "main.cpp::S.leaf#method", RelationKind::Calls, crate::ir::EdgeProvenanceKind::SelfDirectMethodCall, "main.cpp", 3);

            fs::write(ws.join("main.cpp"), main_virt).unwrap();
            assert_transition("f5_virtual", &ws, &graphs, &mut inc, &BTreeMap::from([("main.cpp".to_string(), main_virt.to_vec())]), &BTreeSet::new());
            assert!(!inc.graph().edges.iter().any(|e| e.relation == RelationKind::Calls));
            assert!(inc.graph().unresolved_references.iter().any(|u| u.file == "main.cpp" && u.reason == crate::ir::UnresolvedRefReason::DynamicReceiver));

            fs::write(ws.join("main.cpp"), main_const).unwrap();
            assert_transition("f5_const", &ws, &graphs, &mut inc, &BTreeMap::from([("main.cpp".to_string(), main_const.to_vec())]), &BTreeSet::new());
            assert!(!inc.graph().edges.iter().any(|e| e.relation == RelationKind::Calls));
            assert!(inc.graph().unresolved_references.iter().any(|u| u.file == "main.cpp" && u.reason == crate::ir::UnresolvedRefReason::DynamicReceiver));

            fs::write(ws.join("main.cpp"), main_ok).unwrap();
            assert_transition("f5_restore", &ws, &graphs, &mut inc, &BTreeMap::from([("main.cpp".to_string(), main_ok.to_vec())]), &BTreeSet::new());
            assert_edge(inc.graph(), "main.cpp::S.run#method", "main.cpp::S.leaf#method", RelationKind::Calls, crate::ir::EdgeProvenanceKind::SelfDirectMethodCall, "main.cpp", 3);
        }

        // Family 6: Guard collision
        {
            let hdr_ok = b"#ifndef SAFE_G_HPP\n#define SAFE_G_HPP\nint svc(int x);\n#endif\n";
            let hdr_col = b"#ifndef return\n#define return\nint svc(int x);\n#endif\n";
            let main = b"#include \"api.hpp\"\nint svc(int x) { return x; }\nint run() { return svc(1); }\n";
            let (ws, graphs, mut inc) = init_family(tmp.path(), "f6", &[("api.hpp", hdr_ok), ("main.cpp", main)]);
            assert_edge(inc.graph(), "main.cpp::run#function", "main.cpp::svc#function", RelationKind::Calls, crate::ir::EdgeProvenanceKind::LexicalDirectCall, "main.cpp", 3);

            fs::write(ws.join("api.hpp"), hdr_col).unwrap();
            assert_transition("f6_guard_col", &ws, &graphs, &mut inc, &BTreeMap::from([("api.hpp".to_string(), hdr_col.to_vec())]), &BTreeSet::new());
            assert!(!inc.graph().edges.iter().any(|e| e.relation == RelationKind::Calls));
            assert!(inc.graph().unresolved_references.iter().any(|u| u.file == "main.cpp" && u.reason == crate::ir::UnresolvedRefReason::MacroOrCfgUnsupported));

            fs::write(ws.join("api.hpp"), hdr_ok).unwrap();
            assert_transition("f6_restore", &ws, &graphs, &mut inc, &BTreeMap::from([("api.hpp".to_string(), hdr_ok.to_vec())]), &BTreeSet::new());
            assert_edge(inc.graph(), "main.cpp::run#function", "main.cpp::svc#function", RelationKind::Calls, crate::ir::EdgeProvenanceKind::LexicalDirectCall, "main.cpp", 3);
        }

        // Family 7: Rejected-header inventory
        {
            let api = b"int svc(int x);\n";
            let main = b"#include \"api.hpp\"\nint svc(int x) { return x; }\nint run() { return svc(1); }\n";
            let rej = b"\xEF\xBB\xBFint bad(int x);\n";
            let (ws, graphs, mut inc) = init_family(tmp.path(), "f7", &[("api.hpp", api), ("main.cpp", main)]);
            assert_edge(inc.graph(), "main.cpp::run#function", "main.cpp::svc#function", RelationKind::Calls, crate::ir::EdgeProvenanceKind::LexicalDirectCall, "main.cpp", 3);

            fs::create_dir_all(ws.join("sub")).unwrap();
            fs::write(ws.join("sub/api.hpp"), rej).unwrap();
            assert_transition("f7_add_rej", &ws, &graphs, &mut inc, &BTreeMap::from([("sub/api.hpp".to_string(), rej.to_vec())]), &BTreeSet::new());
            assert!(!inc.graph().edges.iter().any(|e| e.relation == RelationKind::Calls));
            assert!(inc.graph().unresolved_references.iter().any(|u| u.file == "main.cpp" && matches!(u.reason, crate::ir::UnresolvedRefReason::AmbiguousTarget { ref candidates } if candidates == &vec!["api.hpp".to_string(), "sub/api.hpp".to_string()])));

            fs::remove_file(ws.join("sub/api.hpp")).unwrap();
            assert_transition("f7_remove_rej", &ws, &graphs, &mut inc, &BTreeMap::new(), &BTreeSet::from(["sub/api.hpp".to_string()]));
            assert_edge(inc.graph(), "main.cpp::run#function", "main.cpp::svc#function", RelationKind::Calls, crate::ir::EdgeProvenanceKind::LexicalDirectCall, "main.cpp", 3);
        }
    }

    #[test]
    fn cpp_c16_publisher_abcd_cache_hydration_csr_equality_and_empty_fail_closed() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws_abcd");
        let graphs = tmp.path().join("graphs_abcd");
        fs::create_dir_all(ws.join("sub")).unwrap();

        let api_hpp = b"int svc(int x);\n";
        let sub_api_bom = b"\xEF\xBB\xBFint other(int x);\n";
        let main_cpp =
            b"#include \"api.hpp\"\nint svc(int x) { return x; }\nint run() { return svc(1); }\n";

        // State A: main.cpp + api.hpp + rejected competing sub/api.hpp
        fs::write(ws.join("api.hpp"), api_hpp).unwrap();
        fs::write(ws.join("sub/api.hpp"), sub_api_bom).unwrap();
        fs::write(ws.join("main.cpp"), main_cpp).unwrap();

        let p_a = GraphPublisher::publish_worktree_with_full_options(
            &ws,
            &graphs,
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            ScanOptions {
                enabled_langs_mask: LANG_MASK_CPP,
                ..ScanOptions::default()
            },
            CachePolicy::Enabled,
            IrCacheLimits::default(),
            CommunityPolicy::default(),
        )
        .unwrap();
        assert_eq!(p_a.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
        let gen_a = match p_a.outcome {
            crate::publish::PublishOutcome::Published { generation_id, .. } => generation_id,
            other => panic!("expected Published in State A, got {other:?}"),
        };
        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
        let compat = IrCacheCompatKey::current_for_worktree(
            layout.worktree_id.clone(),
            LANG_MASK_CPP,
            RESOLUTION_PROFILE_ID_V1,
        );
        let cold_a = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert!(!cold_a.graph().edges.iter().any(|e| e.relation == RelationKind::Calls));
        assert!(cold_a.graph().unresolved_references.iter().any(|u| {
            u.file == "main.cpp"
                && matches!(
                    u.reason,
                    crate::ir::UnresolvedRefReason::AmbiguousTarget { ref candidates }
                        if candidates == &vec!["api.hpp".to_string(), "sub/api.hpp".to_string()]
                )
        }));
        reset_cpp_thread_parse_stats();
        {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let (hyd_a, _, out_a, _) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert_eq!(out_a, CacheLoadOutcome::Hit);
            assert_eq!(cpp_thread_parse_stats().file_parse_calls, 0);
            assert_eq!(hyd_a.unwrap().graph(), cold_a.graph());
        }
        let scan_a = crate::scanner::scan_workspace_worktree_with_options(
            &ws,
            &Default::default(),
            ScanOptions {
                enabled_langs_mask: LANG_MASK_CPP,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert_owned_and_mmap_csr_match(
            &layout,
            gen_a,
            &hex::encode(scan_a.digest.dirty_sig),
            cold_a.graph(),
            false,
        );

        // State B: Remove main.cpp and api.hpp while rejected sub/api.hpp remains -> empty partition + 0 cache rows + fail-closed apply_changes
        fs::remove_file(ws.join("main.cpp")).unwrap();
        fs::remove_file(ws.join("api.hpp")).unwrap();
        let p_b = GraphPublisher::publish_worktree_with_full_options(
            &ws,
            &graphs,
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            ScanOptions {
                enabled_langs_mask: LANG_MASK_CPP,
                ..ScanOptions::default()
            },
            CachePolicy::Enabled,
            IrCacheLimits::default(),
            CommunityPolicy::default(),
        )
        .unwrap();
        assert_eq!(p_b.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        let gen_b = match p_b.outcome {
            crate::publish::PublishOutcome::Published { generation_id, .. } => generation_id,
            other => panic!("expected Published in State B, got {other:?}"),
        };
        let cold_b = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert!(cold_b.graph().files.is_empty());
        let scan_b = crate::scanner::scan_workspace_worktree_with_options(
            &ws,
            &Default::default(),
            ScanOptions {
                enabled_langs_mask: LANG_MASK_CPP,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert_owned_and_mmap_csr_match(
            &layout,
            gen_b,
            &hex::encode(scan_b.digest.dirty_sig),
            cold_b.graph(),
            false,
        );
        reset_cpp_thread_parse_stats();
        let mut hyd_b = {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let (b, _, out_b, _) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert_eq!(out_b, CacheLoadOutcome::Hit);
            assert_eq!(cpp_thread_parse_stats().file_parse_calls, 0);
            let b = b.unwrap();
            assert_eq!(b.graph(), cold_b.graph());
            assert!(b.graph().files.is_empty());
            assert!(b.graph().nodes.is_empty());
            assert!(b.graph().edges.is_empty());
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
                .unwrap()
                .unwrap();
            assert!(db.load_snapshot_v3().unwrap().unwrap().files.is_empty());
            b
        };
        let err = hyd_b
            .apply_changes(
                &BTreeMap::from([("main.cpp".to_string(), main_cpp.to_vec())]),
                &BTreeSet::new(),
                &BTreeMap::new(),
                &BTreeSet::new(),
            )
            .unwrap_err();
        assert!(matches!(err, crate::ir::IrInvariantError::DanglingEdgeSource { .. }));

        // State C: Recreate main.cpp & api.hpp with rejected sub/api.hpp still present -> ambiguity restored
        fs::write(ws.join("api.hpp"), api_hpp).unwrap();
        fs::write(ws.join("main.cpp"), main_cpp).unwrap();
        let p_c = GraphPublisher::publish_worktree_with_full_options(
            &ws,
            &graphs,
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            ScanOptions {
                enabled_langs_mask: LANG_MASK_CPP,
                ..ScanOptions::default()
            },
            CachePolicy::Enabled,
            IrCacheLimits::default(),
            CommunityPolicy::default(),
        )
        .unwrap();
        assert_eq!(p_c.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        let gen_c = match p_c.outcome {
            crate::publish::PublishOutcome::Published { generation_id, .. } => generation_id,
            other => panic!("expected Published in State C, got {other:?}"),
        };
        let cold_c = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert_eq!(cold_c.graph(), cold_a.graph());
        reset_cpp_thread_parse_stats();
        {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let (hyd_c, _, out_c, _) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert_eq!(out_c, CacheLoadOutcome::Hit);
            assert_eq!(cpp_thread_parse_stats().file_parse_calls, 0);
            assert_eq!(hyd_c.unwrap().graph(), cold_c.graph());
        }
        let scan_c = crate::scanner::scan_workspace_worktree_with_options(
            &ws,
            &Default::default(),
            ScanOptions {
                enabled_langs_mask: LANG_MASK_CPP,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert_owned_and_mmap_csr_match(
            &layout,
            gen_c,
            &hex::encode(scan_c.digest.dirty_sig),
            cold_c.graph(),
            false,
        );

        // State D: Delete sub/api.hpp -> ImportsFrom & Calls resolve, dirty_sig changes
        fs::remove_file(ws.join("sub/api.hpp")).unwrap();
        let p_d = GraphPublisher::publish_worktree_with_full_options(
            &ws,
            &graphs,
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            ScanOptions {
                enabled_langs_mask: LANG_MASK_CPP,
                ..ScanOptions::default()
            },
            CachePolicy::Enabled,
            IrCacheLimits::default(),
            CommunityPolicy::default(),
        )
        .unwrap();
        assert_eq!(p_d.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        let gen_d = match p_d.outcome {
            crate::publish::PublishOutcome::Published { generation_id, .. } => generation_id,
            other => panic!("expected Published in State D, got {other:?}"),
        };
        let cold_d = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        assert!(cold_d.graph().edges.iter().any(|e| {
            e.src == "main.cpp::run#function"
                && e.dst == "main.cpp::svc#function"
                && e.relation == RelationKind::Calls
        }));
        reset_cpp_thread_parse_stats();
        {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let (hyd_d, _, out_d, _) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert_eq!(out_d, CacheLoadOutcome::Hit);
            assert_eq!(cpp_thread_parse_stats().file_parse_calls, 0);
            assert_eq!(hyd_d.unwrap().graph(), cold_d.graph());
        }
        let scan_d = crate::scanner::scan_workspace_worktree_with_options(
            &ws,
            &Default::default(),
            ScanOptions {
                enabled_langs_mask: LANG_MASK_CPP,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert_ne!(scan_d.digest.dirty_sig, scan_c.digest.dirty_sig);
        assert_owned_and_mmap_csr_match(
            &layout,
            gen_d,
            &hex::encode(scan_d.digest.dirty_sig),
            cold_d.graph(),
            true,
        );
    }
}

#[cfg(all(test, feature = "lang-python"))]
mod s4_cache_pipeline_unit_tests {
    use super::*;
    use crate::resource::{ResourceBudgetConfig, ResourceGovernor};
    use priornoesis_storage::{MAX_BLOB_BYTES, MAX_TOTAL_HYDRATED_BYTES};

    #[test]
    fn s4_lz4_block_roundtrip_thresholds_and_edge_cases() {
        // Below threshold (< 24_576 B) stays raw byte-for-byte.
        let small = vec![0x42u8; 24_575];
        let small_out = maybe_compress_cache_blob(small.clone(), IR_CACHE_LZ4_FILE_MIN_BYTES, None).unwrap();
        assert_eq!(small_out, small);
        assert!(!small_out.starts_with(IR_CACHE_LZ4_MAGIC));

        // Exactly at threshold (24_576 B) compresses cleanly and roundtrips.
        let at_thresh = vec![0x42u8; 24_576];
        let comp = maybe_compress_cache_blob(at_thresh.clone(), IR_CACHE_LZ4_FILE_MIN_BYTES, None).unwrap();
        assert!(comp.starts_with(IR_CACHE_LZ4_MAGIC));
        assert!(comp.len() < at_thresh.len());
        let mut acc = 0;
        let round = maybe_decompress_cache_blob(comp.clone(), MAX_BLOB_BYTES, MAX_TOTAL_HYDRATED_BYTES, &mut acc).unwrap();
        assert_eq!(round, at_thresh);
        assert_eq!(acc, 24_576);

        // Idempotent when already PNLZ4V1-framed.
        let again = maybe_compress_cache_blob(comp.clone(), IR_CACHE_LZ4_FILE_MIN_BYTES, None).unwrap();
        assert_eq!(again, comp);

        // Multi-pattern payload crossing 64 KiB match distance + literals.
        let mut pattern = Vec::with_capacity(262_144);
        for i in 0..8192u32 {
            pattern.extend_from_slice(&format!("pkg/mod_{:02}/Sym_{:04}#method;", i % 37, i % 97).into_bytes());
        }
        let mut gov = ResourceGovernor::new(ResourceBudgetConfig::default());
        let comp_pat = maybe_compress_cache_blob(pattern.clone(), IR_CACHE_LZ4_FILE_MIN_BYTES, Some(&mut gov)).unwrap();
        assert!(comp_pat.starts_with(IR_CACHE_LZ4_MAGIC));
        assert!(comp_pat.len() < pattern.len() / 2);
        assert_eq!(gov.ledger_snapshot().managed_total_bytes, 0);
        let mut acc2 = 0;
        let decomp_pat = maybe_decompress_cache_blob(comp_pat, MAX_BLOB_BYTES, MAX_TOTAL_HYDRATED_BYTES, &mut acc2).unwrap();
        assert_eq!(decomp_pat, pattern);
        assert_eq!(acc2, pattern.len());

        // Incompressible pseudo-random payload above threshold falls back to raw (< raw.len() guard).
        let mut incomp = Vec::with_capacity(24_576);
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..24_576 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            incomp.push((state >> 56) as u8);
        }
        let out_incomp = maybe_compress_cache_blob(incomp.clone(), IR_CACHE_LZ4_FILE_MIN_BYTES, None).unwrap();
        assert_eq!(out_incomp, incomp);
    }

    #[test]
    fn s4_lz4_zip_bomb_cap_exceeded_bypass_and_corrupt_reset() {
        let dir = tempfile::tempdir().unwrap();
        let layout = GraphWorktreeLayout::new(dir.path(), "wt_lz4_bomb").unwrap();
        layout.ensure_dirs().unwrap();
        let compat = IrCacheCompatKey::current_default_for_layout(&layout);

        let raw_payload = vec![b'A'; 65_536];
        let comp = maybe_compress_cache_blob(raw_payload, IR_CACHE_LZ4_FILE_MIN_BYTES, None).unwrap();
        assert!(comp.starts_with(IR_CACHE_LZ4_MAGIC));

        let build_row = |parsed: Vec<u8>| -> IrCacheSnapshotV3 {
            let resolved = vec![0u8; 32];
            IrCacheSnapshotV3 {
                meta: IrCacheMetaV2 {
                    legacy: IrCacheMetaRow {
                        worktree_id: compat.worktree_id.clone(),
                        builder_semantics_ver: compat.builder_semantics_ver,
                        ir_codec_version: compat.ir_codec_version,
                        normalizer_ver: compat.normalizer_ver,
                        py_grammar_epoch: compat.py_grammar_epoch,
                        ts_grammar_epoch: compat.ts_grammar_epoch,
                        js_grammar_epoch: compat.js_grammar_epoch,
                        rs_grammar_epoch: compat.rs_grammar_epoch,
                        enabled_langs_mask: compat.enabled_langs_mask,
                        resolution_profile_id: compat.resolution_profile_id,
                        last_generation_id: 1,
                        last_dirty_sig_hex: "00".repeat(16),
                        community_state_blake3: String::new(),
                        community_state_blob: None,
                        updated_at_unix: 0,
                    },
                    grammar_epochs: compat.grammar_epochs.clone(),
                    grammar_epochs_json: compat.grammar_epochs_json.clone(),
                    grammar_epochs_blake3: compat.grammar_epochs_blake3.clone(),
                },
                manifests: Vec::new(),
                files: vec![CachedFileRow {
                    rel_path: "a.py".into(),
                    partition: "python".into(),
                    content_blake3: "11".repeat(32),
                    body_fp: "fp".into(),
                    file_resolution_fp: "frfp".into(),
                    resolution_fp: "rfp".into(),
                    resolution_completeness: "complete".into(),
                    parse_status: "ok".into(),
                    parse_error_count: 0,
                    has_wildcard_import: false,
                    parsed_payload_blake3: compute_framed_blob_blake3(
                        b"PARSED", "a.py", "python", &"11".repeat(32), "fp", "frfp", "rfp", "ok", "complete", &parsed,
                    ),
                    parsed_payload: parsed,
                    resolved_payload_blake3: compute_framed_blob_blake3(
                        b"RESOLVED", "a.py", "python", &"11".repeat(32), "fp", "frfp", "rfp", "ok", "complete", &resolved,
                    ),
                    resolved_payload: resolved,
                    updated_at_unix: 0,
                }],
                file_deps: Vec::new(),
                dep_groups: Vec::new(),
                unresolved_waiters: Vec::new(),
            }
        };

        // Case A: Compressed payload fits stored limit (32 KiB) cleanly, but declared uncompressed_len (65_536) > max_blob_bytes (32_768) -> CapExceededBypass (NO reset!).
        {
            let mut lock = priornoesis_storage::WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let mut db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db.write_snapshot_v3_with_stats(&build_row(comp.clone()), &guard).unwrap();
            drop(db);

            let (loaded, outcome, resets) = IrCache::load_verified_v2(
                &layout,
                &guard,
                &compat,
                IrCacheLimits {
                    max_blob_bytes: 32_768,
                    max_total_hydrated_bytes: 128 * 1024,
                    ..IrCacheLimits::default()
                },
                CachePolicy::Enabled,
                None,
            )
            .unwrap();
            assert!(loaded.is_none());
            assert_eq!(outcome, CacheLoadOutcome::CapExceededBypass);
            assert_eq!(resets, 0);
            assert!(layout.ir_cache_file.exists());
        }

        // Case B: Declared compressed blob has corrupt LZ4 stream (even with valid BLAKE3) -> Codec on read & CorruptReset on hydrate.
        {
            let mut bad_lz4 = comp.clone();
            let last = bad_lz4.len() - 1;
            bad_lz4[last] ^= 0xff;
            // Corrupt match offset to 0 / truncate stream inside valid length header:
            let mut truncated_token = Vec::from(&IR_CACHE_LZ4_MAGIC[..]);
            truncated_token.extend_from_slice(&4096u32.to_le_bytes());
            truncated_token.extend_from_slice(&3u32.to_le_bytes());
            truncated_token.extend_from_slice(&[0x0f, 0x00, 0x00]); // literal=0, offset=0 -> Codec error
            let mut gov = ResourceGovernor::new(ResourceBudgetConfig::default());
            let mut lock = priornoesis_storage::WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let mut db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db.write_snapshot_v3_with_stats(&build_row(truncated_token.clone()), &guard).unwrap();
            drop(db);

            // Header-valid corrupt stream defers decompression until row read (governor-admitted).
            let err = admit_stored_payload(&truncated_token, IrCacheLimits::default(), &mut gov).unwrap_err();
            assert!(matches!(err, CompactCacheLoadError::Cache(IrCacheError::Codec(_))));

            // Corrupt Reset occurs on full hydrate (and rejects cleanly).
            let (_, _, outcome, resets) = IrCache::load_and_hydrate(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
            )
            .unwrap();
            assert_eq!(outcome, CacheLoadOutcome::CorruptReset);
            assert_eq!(resets, 1);
            assert!(!layout.ir_cache_file.exists());

            // Declared compressed_len mismatch in header is rejected immediately at load_verified_v2.
            let mut bad_len = Vec::from(&IR_CACHE_LZ4_MAGIC[..]);
            bad_len.extend_from_slice(&4096u32.to_le_bytes());
            bad_len.extend_from_slice(&99u32.to_le_bytes());
            bad_len.extend_from_slice(&[0x00, 0x00]);
            let mut db2 = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db2.write_snapshot_v3_with_stats(&build_row(bad_len), &guard).unwrap();
            drop(db2);

            let (loaded2, outcome2, resets2) = IrCache::load_verified_v2(
                &layout,
                &guard,
                &compat,
                IrCacheLimits::default(),
                CachePolicy::Enabled,
                None,
            )
            .unwrap();
            assert!(loaded2.is_none());
            assert_eq!(outcome2, CacheLoadOutcome::CorruptReset);
            assert_eq!(resets2, 1);
            assert!(!layout.ir_cache_file.exists());
        }
    }

    #[test]
    fn s4_budgeted_rkyv_writer_denies_before_oversized_alloc() {
        let large = vec!["A".repeat(4096); 32];
        let mut gov = ResourceGovernor::new(ResourceBudgetConfig::default());
        // Reject when encoded size exceeds max_blob_bytes during streaming write.
        let err_cap = encode_rkyv_admitted_with_prefix(&large, &[], 16_384, 0, 8192, &mut gov).unwrap_err();
        assert!(matches!(err_cap, IrCacheError::CapExceeded(_)));
        assert_eq!(gov.ledger_snapshot().managed_total_bytes, 0);

        // Reject when working budget is too tight for writer/scratch buffer.
        let mut tight_gov = ResourceGovernor::new(ResourceBudgetConfig {
            max_working_buffer_bytes: 4096,
            ..ResourceBudgetConfig::default()
        });
        let err_budget = encode_rkyv_admitted_with_prefix(&large, &[], MAX_BLOB_BYTES, 0, 8192, &mut tight_gov).unwrap_err();
        assert!(matches!(err_budget, IrCacheError::CapExceeded(_)));
        assert_eq!(tight_gov.ledger_snapshot().managed_total_bytes, 0);

        // Prefixed encode preserves alignment relative to payload byte 0.
        let small = vec!["alpha".to_string(), "beta".to_string()];
        let prefix = b"PREF01234567";
        let (prefixed, guard) =
            encode_rkyv_admitted_with_prefix_guarded(&small, prefix, MAX_BLOB_BYTES, 0, 8192, &mut gov).unwrap();
        assert_eq!(&prefixed[..prefix.len()], prefix);
        let unprefixed = encode_rkyv(&small).unwrap();
        assert_eq!(&prefixed[prefix.len()..], unprefixed.as_slice());
        drop(guard);
        assert_eq!(gov.ledger_snapshot().managed_total_bytes, 0);
    }

    #[cfg(feature = "lang-typescript")]
    #[test]
    fn s4_fail1_ts_warm_n1_n6_hit_tight_hydration_bypass_and_recovery() {
        use crate::publish::{GraphPublisher, PublishHooks, PublishOptions, PublishOutcome};
        let long_ty = "C".repeat(16_384);
        let calls_2000 = "  x0.m();\n".repeat(2_000);
        let mk_ts = |i: usize| {
            format!("export interface Base {{ m(): void; }}\nexport type {long_ty} = Base;\nexport function f{i}(x0: {long_ty}) {{\n{calls_2000}}}\n")
        };

        // N=1 compressed cold -> warm hit (previously failed at ~166 MiB via phantom 4x charge).
        {
            let src = tempfile::tempdir().unwrap();
            let graphs = tempfile::tempdir().unwrap();
            std::fs::write(src.path().join("f0.ts"), mk_ts(0).as_bytes()).unwrap();
            std::fs::write(src.path().join("small.ts"), b"export const v = 1;\n").unwrap();
            let c = GraphPublisher::publish_worktree_with_cache_options(
                src.path(), graphs.path(), &PublishOptions::default(), &mut PublishHooks::default(),
                crate::scanner::ScanOptions::default(), CachePolicy::Enabled, IrCacheLimits::default(),
            ).unwrap();
            assert_eq!(c.cache_stats.write_status, CacheWriteStatus::Written);

            std::fs::write(src.path().join("small.ts"), b"export const v = 2;\n").unwrap();
            let w = GraphPublisher::publish_worktree_with_cache_options(
                src.path(), graphs.path(), &PublishOptions::default(), &mut PublishHooks::default(),
                crate::scanner::ScanOptions::default(), CachePolicy::Enabled, IrCacheLimits::default(),
            ).unwrap();
            assert_eq!(w.cache_stats.load_outcome, CacheLoadOutcome::Hit);
            assert_eq!(w.cache_stats.write_status, CacheWriteStatus::Written);
            assert!(w.cache_stats.cache_hits >= 1);
            assert_eq!(w.cache_stats.files_reparsed, 1);
        }

        // N=6 compressed warm hit + 64 MiB CapExceededBypass + repeat default recovery.
        let src = tempfile::tempdir().unwrap();
        let graphs = tempfile::tempdir().unwrap();
        for i in 0..6 {
            std::fs::write(src.path().join(format!("f{i}.ts")), mk_ts(i).as_bytes()).unwrap();
        }
        std::fs::write(src.path().join("small.ts"), b"export const v = 1;\n").unwrap();
        let cold = GraphPublisher::publish_worktree_with_cache_options(
            src.path(), graphs.path(), &PublishOptions::default(), &mut PublishHooks::default(),
            crate::scanner::ScanOptions::default(), CachePolicy::Enabled, IrCacheLimits::default(),
        ).unwrap();
        assert_eq!(cold.cache_stats.write_status, CacheWriteStatus::Written);

        std::fs::write(src.path().join("small.ts"), b"export const v = 2;\n").unwrap();
        let warm = GraphPublisher::publish_worktree_with_cache_options(
            src.path(), graphs.path(), &PublishOptions::default(), &mut PublishHooks::default(),
            crate::scanner::ScanOptions::default(), CachePolicy::Enabled, IrCacheLimits::default(),
        ).unwrap();
        assert_eq!(warm.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(warm.cache_stats.write_status, CacheWriteStatus::Written);
        assert_eq!(warm.cache_stats.files_reparsed, 1);

        // Tight 64 MiB hydration limit triggers CapExceededBypass rather than failing publish.
        std::fs::write(src.path().join("small.ts"), b"export const v = 3;\n").unwrap();
        let tight = IrCacheLimits {
            max_total_hydrated_bytes: 64 * 1024 * 1024,
            ..IrCacheLimits::default()
        };
        let bypass = GraphPublisher::publish_worktree_with_cache_options(
            src.path(), graphs.path(), &PublishOptions::default(), &mut PublishHooks::default(),
            crate::scanner::ScanOptions::default(), CachePolicy::Enabled, tight,
        ).unwrap();
        assert!(matches!(bypass.outcome, PublishOutcome::Published { .. }));
        assert_eq!(bypass.cache_stats.load_outcome, CacheLoadOutcome::CapExceededBypass);

        // Repeat default Enabled edit recovers cleanly to Hit without a persistent warm loop.
        std::fs::write(src.path().join("small.ts"), b"export const v = 4;\n").unwrap();
        let recovered = GraphPublisher::publish_worktree_with_cache_options(
            src.path(), graphs.path(), &PublishOptions::default(), &mut PublishHooks::default(),
            crate::scanner::ScanOptions::default(), CachePolicy::Enabled, IrCacheLimits::default(),
        ).unwrap();
        assert_eq!(recovered.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(recovered.cache_stats.write_status, CacheWriteStatus::Written);
    }

    #[test]
    fn s4_fail1_raw_and_compressed_roundtrip_and_admit_bounds() {
        let mut payload = Vec::with_capacity(32_768);
        for i in 0..8192u32 {
            payload.extend_from_slice(&(i % 64).to_le_bytes());
        }
        let mut gov = ResourceGovernor::new(ResourceBudgetConfig::default());
        let comp = maybe_compress_cache_blob(payload.clone(), 4096, Some(&mut gov)).unwrap();
        assert!(comp.starts_with(IR_CACHE_LZ4_MAGIC));
        assert_eq!(stored_uncompressed_len(&payload), payload.len());
        assert_eq!(stored_uncompressed_len(&comp), payload.len());

        let admitted_raw = admit_stored_payload(&payload, IrCacheLimits::default(), &mut gov).unwrap();
        assert_eq!(admitted_raw.as_slice(), payload.as_slice());
        drop(admitted_raw);
        let admitted_comp = admit_stored_payload(&comp, IrCacheLimits::default(), &mut gov).unwrap();
        assert_eq!(admitted_comp.as_slice(), payload.as_slice());
        drop(admitted_comp);
        assert_eq!(gov.ledger_snapshot().managed_total_bytes, 0);

        // Tight working budget denies decompression before allocation.
        let mut tight = ResourceGovernor::new(ResourceBudgetConfig {
            max_working_buffer_bytes: 1024,
            ..ResourceBudgetConfig::default()
        });
        let err = admit_stored_payload(&comp, IrCacheLimits::default(), &mut tight).err().unwrap();
        assert!(matches!(err, CompactCacheLoadError::Cache(IrCacheError::CapExceeded(_))));
        assert_eq!(tight.ledger_snapshot().managed_total_bytes, 0);
    }

    #[cfg(all(feature = "lang-typescript", feature = "lang-rust"))]
    #[test]
    fn s4_fail5_warm_20_file_ts_and_rust_add_retains_admission_and_parity() {
        use crate::publish::{GraphPublisher, PublishHooks, PublishOptions, PublishOutcome};

        // TS 20-file warm add: 60 nested 100-byte namespaces + 100 functions per file
        let ts_src = tempfile::tempdir().unwrap();
        let ts_g = tempfile::tempdir().unwrap();
        let ts_byp_g = tempfile::tempdir().unwrap();
        std::fs::write(ts_src.path().join("seed.ts"), b"export const seed = 1;\n").unwrap();
        let cold_ts = GraphPublisher::publish_worktree_with_cache_options(
            ts_src.path(), ts_g.path(), &PublishOptions::default(), &mut PublishHooks::default(),
            crate::scanner::ScanOptions::default(), CachePolicy::Enabled, IrCacheLimits::default(),
        ).unwrap();
        assert_eq!(cold_ts.cache_stats.write_status, CacheWriteStatus::Written);

        let mut ns_prefix = String::new();
        let mut ns_suffix = String::new();
        for depth in 0..60usize {
            let name = format!("N_{depth:02}_{}", "X".repeat(95));
            ns_prefix.push_str(&format!("export namespace {name} {{\n"));
            ns_suffix.push_str("}\n");
        }
        let fns: String = (0..100).map(|j| format!("export function fn_{j}(): number {{ return {j}; }}\n")).collect();
        let added_ts = format!("{ns_prefix}{fns}{ns_suffix}");
        for i in 0..20 {
            std::fs::write(ts_src.path().join(format!("mod_{i:02}.ts")), added_ts.as_bytes()).unwrap();
        }

        let warm_ts = GraphPublisher::publish_worktree_with_cache_options(
            ts_src.path(), ts_g.path(), &PublishOptions::default(), &mut PublishHooks::default(),
            crate::scanner::ScanOptions::default(), CachePolicy::Enabled, IrCacheLimits::default(),
        ).unwrap();
        assert!(matches!(warm_ts.outcome, PublishOutcome::Published { .. }));
        assert_eq!(warm_ts.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(warm_ts.cache_stats.write_status, CacheWriteStatus::Written);
        assert_eq!(warm_ts.cache_stats.files_reparsed, 20);
        assert_eq!(warm_ts.cache_stats.files_reresolved, 20);

        let byp_ts = GraphPublisher::publish_worktree_with_cache_options(
            ts_src.path(), ts_byp_g.path(), &PublishOptions::default(), &mut PublishHooks::default(),
            crate::scanner::ScanOptions::default(), CachePolicy::Bypass, IrCacheLimits::default(),
        ).unwrap();
        if let (PublishOutcome::Published { manifest: wm, .. }, PublishOutcome::Published { manifest: bm, .. }) =
            (&warm_ts.outcome, &byp_ts.outcome)
        {
            assert_eq!(wm.node_count, bm.node_count);
            assert_eq!(wm.edge_count, bm.edge_count);
        } else {
            panic!("expected published TS outcomes");
        }

        // Rust 20-file twin
        let rs_src = tempfile::tempdir().unwrap();
        let rs_g = tempfile::tempdir().unwrap();
        let rs_byp_g = tempfile::tempdir().unwrap();
        std::fs::write(rs_src.path().join("Cargo.toml"), b"[package]\nname = \"f5r\"\nversion = \"0.1.0\"\n").unwrap();
        std::fs::create_dir_all(rs_src.path().join("src")).unwrap();
        std::fs::write(rs_src.path().join("src/lib.rs"), b"pub fn seed() -> u32 { 1 }\n").unwrap();
        let cold_rs = GraphPublisher::publish_worktree_with_cache_options(
            rs_src.path(), rs_g.path(), &PublishOptions::default(), &mut PublishHooks::default(),
            crate::scanner::ScanOptions::default(), CachePolicy::Enabled, IrCacheLimits::default(),
        ).unwrap();
        assert_eq!(cold_rs.cache_stats.write_status, CacheWriteStatus::Written);

        let mut mod_pre = String::new();
        let mut mod_suf = String::new();
        for depth in 0..60usize {
            let name = format!("n_{depth:02}_{}", "x".repeat(95));
            mod_pre.push_str(&format!("pub mod {name} {{\n"));
            mod_suf.push_str("}\n");
        }
        let rs_fns: String = (0..100).map(|j| format!("pub fn fn_{j}() -> u32 {{ {j} }}\n")).collect();
        let added_rs = format!("{mod_pre}{rs_fns}{mod_suf}");
        let mut lib_rs = String::from("pub fn seed() -> u32 { 1 }\n");
        for i in 0..20 {
            lib_rs.push_str(&format!("pub mod m{i:02};\n"));
            std::fs::write(rs_src.path().join(format!("src/m{i:02}.rs")), added_rs.as_bytes()).unwrap();
        }
        std::fs::write(rs_src.path().join("src/lib.rs"), lib_rs.as_bytes()).unwrap();

        let warm_rs = GraphPublisher::publish_worktree_with_cache_options(
            rs_src.path(), rs_g.path(), &PublishOptions::default(), &mut PublishHooks::default(),
            crate::scanner::ScanOptions::default(), CachePolicy::Enabled, IrCacheLimits::default(),
        ).unwrap();
        assert_eq!(warm_rs.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(warm_rs.cache_stats.write_status, CacheWriteStatus::Written);
        assert_eq!(warm_rs.cache_stats.files_reparsed, 21);

        let byp_rs = GraphPublisher::publish_worktree_with_cache_options(
            rs_src.path(), rs_byp_g.path(), &PublishOptions::default(), &mut PublishHooks::default(),
            crate::scanner::ScanOptions::default(), CachePolicy::Bypass, IrCacheLimits::default(),
        ).unwrap();
        if let (PublishOutcome::Published { manifest: wm, .. }, PublishOutcome::Published { manifest: bm, .. }) =
            (&warm_rs.outcome, &byp_rs.outcome)
        {
            assert_eq!(wm.node_count, bm.node_count);
            assert_eq!(wm.edge_count, bm.edge_count);
        } else {
            panic!("expected published Rust outcomes");
        }
    }

    #[cfg(feature = "lang-typescript")]
    #[test]
    fn s4_obs_a_and_b_pre_allocation_denial_and_cleanup() {
        use crate::publish::{GraphPublisher, PublishHooks, PublishOptions, PublishOutcome};

        let dir = tempfile::tempdir().unwrap();
        let graphs = tempfile::tempdir().unwrap();
        let layout = GraphPublisher::layout_for_worktree(dir.path(), graphs.path()).unwrap();
        let long_export = "E".repeat(32_768);
        std::fs::write(dir.path().join("a.ts"), format!("export const {long_export} = 1;\n").as_bytes()).unwrap();
        let cold = GraphPublisher::publish_worktree_with_cache_options(
            dir.path(), graphs.path(), &PublishOptions::default(), &mut PublishHooks::default(),
            crate::scanner::ScanOptions::default(), CachePolicy::Enabled, IrCacheLimits::default(),
        ).unwrap();
        assert!(matches!(cold.outcome, PublishOutcome::Published { .. }));
        assert_eq!(cold.cache_stats.write_status, CacheWriteStatus::Written);

        // Observation B: tight TransientWorking denies SQLite row read before Vec allocation -> CapExceededBypass & zero leak.
        let mut lock = priornoesis_storage::WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        let compat = IrCacheCompatKey::current_default_for_layout(&layout);
        let mut tight_gov = ResourceGovernor::new(ResourceBudgetConfig {
            max_working_buffer_bytes: 16 * 1024,
            ..ResourceBudgetConfig::default()
        });
        let (_, load_out, _) = IrCache::load_verified_v2(
            &layout, &guard, &compat, IrCacheLimits::default(), CachePolicy::Enabled, Some(&mut tight_gov),
        ).unwrap();
        assert_eq!(load_out, CacheLoadOutcome::CapExceededBypass);
        assert_eq!(tight_gov.ledger_snapshot().managed_total_bytes, 0);

        // Full load succeeds, then Observation A pre-deserialization TS provider summary check denies under tight budget.
        let mut full_gov = ResourceGovernor::new(ResourceBudgetConfig::default());
        let (verified_opt, load_ok, _) = IrCache::load_verified_v2(
            &layout, &guard, &compat, IrCacheLimits::default(), CachePolicy::Enabled, Some(&mut full_gov),
        ).unwrap();
        assert_eq!(load_ok, CacheLoadOutcome::Hit);
        let verified = verified_opt.unwrap();
        let row = &verified.rows.files[0];
        let mut sum_gov = ResourceGovernor::new(ResourceBudgetConfig {
            max_working_buffer_bytes: 16 * 1024,
            ..ResourceBudgetConfig::default()
        });
        let admitted = row.parsed_payload_admitted(IrCacheLimits::default(), &mut sum_gov);
        if let Ok(bytes) = admitted {
            // Even if compressed slice < 16 KiB, full archived string bytes > 32 KiB must deny pre-deserialization.
            let res = crate::ts_js_ir::s4_test_read_provider_summary_bytes(&bytes, &mut sum_gov);
            assert!(res.is_err());
        }
        assert_eq!(sum_gov.ledger_snapshot().managed_total_bytes, 0);
        drop(verified);
        assert_eq!(full_gov.ledger_snapshot().managed_total_bytes, 0);
    }
}


#[cfg(all(test, feature = "lang-python"))]
mod s4_cross_partition_admission_tests {
    use super::*;
    use crate::resource::{ResourceBudgetConfig, ResourceGovernor};

    fn governor(limit: u64) -> ResourceGovernor {
        ResourceGovernor::new(ResourceBudgetConfig { max_working_buffer_bytes: limit, ..ResourceBudgetConfig::default() })
    }

    fn row(parsed: Vec<u8>, resolved: Vec<u8>) -> ExportedPartitionFile {
        ExportedPartitionFile {
            rel_path: "pkg/a.py".into(),
            partition: "python",
            content_blake3: "c".into(),
            body_fp: "b".into(),
            file_resolution_fp: "f".into(),
            resolution_fp: "r".into(),
            resolution_completeness: "complete",
            parse_status: "ok".into(),
            parse_error_count: 0,
            has_wildcard_import: false,
            parsed_payload: parsed,
            resolved_payload: resolved,
            forward_file_deps: BTreeSet::new(),
            dep_group: None,
            unresolved_waiter_keys: BTreeSet::new(),
        }
    }

    #[test]
    fn s4_xp_budget_denies_before_allocation_and_releases_on_drop() {
        let mut gov = governor(1_000);
        {
            let mut budget = CacheEncodeBudget::new(&mut gov, "xp-test").unwrap();
            let first = budget.string(&"a".repeat(600)).unwrap();
            assert_eq!(first.capacity(), 600);
            assert_eq!(budget.admitted_bytes(), 600);
            let denied = budget.string(&"b".repeat(600));
            assert!(matches!(denied, Err(CompactCacheLoadError::Cache(IrCacheError::CapExceeded(_)))));
            assert_eq!(budget.admitted_bytes(), 600, "a denied request admits nothing");
            drop(first);
        }
        assert_eq!(gov.ledger_snapshot().transient_working_bytes, 0);
    }

    #[test]
    fn s4_xp_budget_admissions_cover_exact_capacities() {
        let mut gov = governor(1 << 20);
        let mut budget = CacheEncodeBudget::new(&mut gov, "xp-test").unwrap();
        let source = vec!["alpha".to_owned(), String::new(), "omega-long-name".to_owned()];
        let cloned = source.budget_clone(&mut budget).unwrap();
        let heap = cloned.capacity() * std::mem::size_of::<String>()
            + cloned.iter().map(String::capacity).sum::<usize>();
        assert_eq!(budget.admitted_bytes() as usize, heap);
        let key = budget.concat(&["pkg/a.py", "::", "A", "#", "class"]).unwrap();
        assert_eq!(key.capacity(), key.len());
        assert_eq!(budget.admitted_bytes() as usize, heap + key.len());
        let fp = Fingerprint::AstV2 { lang: "python".into(), normalizer_ver: 2, grammar_epoch: 7, blake3_128: [0xab; 16] };
        let before = budget.admitted_bytes() as usize;
        let storage = budget.fingerprint_storage(&fp).unwrap();
        assert_eq!(storage, fp.as_storage_string());
        assert_eq!(storage.capacity(), storage.len());
        assert_eq!(budget.admitted_bytes() as usize, before + storage.len());
    }

    #[test]
    fn s4_xp_encode_returns_exact_payload_under_its_guard() {
        let mut gov = governor(1 << 24);
        let value: Vec<String> = (0..2_000).map(|i| format!("symbol-{i:05}-{}", "x".repeat(40))).collect();
        let (payload, guard) = {
            let mut budget = CacheEncodeBudget::new(&mut gov, "xp-test").unwrap();
            budget.encode(&value, b"PREFIX__").unwrap()
        };
        assert_eq!(payload.capacity(), payload.len());
        assert_eq!(guard.bytes() as usize, payload.len());
        assert_eq!(gov.ledger_snapshot().transient_working_bytes, guard.bytes(), "writer scratch and growth are released");
        let mut plain = b"PREFIX__".to_vec();
        plain.extend_from_slice(&encode_rkyv(&value).unwrap());
        assert_eq!(payload, plain, "governed encoding is byte-identical to the ungoverned encoder");
        drop(payload);
        drop(guard);
        assert_eq!(gov.ledger_snapshot().transient_working_bytes, 0);
    }

    #[test]
    fn s4_xp_admitted_row_rejects_uncovered_allocations_and_transfers_guards() {
        let mut gov = governor(1 << 24);
        let small = |gov: &mut ResourceGovernor, bytes| admit_cache_working_set(gov, "xp-test", &[(1, bytes)]).unwrap();
        let (p, r, m) = (small(&mut gov, 4), small(&mut gov, 4), small(&mut gov, 1_000));
        let uncovered = AdmittedCacheRow::new(row(vec![1; 100], vec![2; 4]), p, r, m);
        assert!(matches!(uncovered, Err(CompactCacheLoadError::Cache(IrCacheError::Integrity(_)))));
        assert_eq!(gov.ledger_snapshot().transient_working_bytes, 0, "rejected guards are released");

        let (p, r, m) = (small(&mut gov, 100), small(&mut gov, 4), small(&mut gov, 4));
        let meta_short = AdmittedCacheRow::new(row(vec![1; 100], vec![2; 4]), p, r, m);
        assert!(matches!(meta_short, Err(CompactCacheLoadError::Cache(IrCacheError::Integrity(_)))));

        let (p, r, m) = (small(&mut gov, 100), small(&mut gov, 4), small(&mut gov, 1_000));
        let admitted = AdmittedCacheRow::new(row(vec![1; 100], vec![2; 4]), p, r, m).unwrap();
        let held = gov.ledger_snapshot().transient_working_bytes;
        let hydrated = admitted.into_hydrated(&mut gov).unwrap();
        let retained = hydrated.row_guard.as_ref().unwrap().bytes();
        assert!(retained >= 104);
        assert_eq!(gov.ledger_snapshot().transient_working_bytes, retained);
        assert!(retained <= held + (hydrated.partition.len() + hydrated.resolution_completeness.len()) as u64);
        drop(hydrated);
        assert_eq!(gov.ledger_snapshot().transient_working_bytes, 0);
    }

    #[test]
    fn s4_xp_taken_stored_payload_moves_with_its_reservation() {
        let mut gov = governor(1 << 24);
        let (p, r, m) = (
            admit_cache_working_set(&mut gov, "xp-test", &[(1, 64)]).unwrap(),
            admit_cache_working_set(&mut gov, "xp-test", &[(1, 8)]).unwrap(),
            admit_cache_working_set(&mut gov, "xp-test", &[(1, 1_000)]).unwrap(),
        );
        let mut hydrated = AdmittedCacheRow::new(row(vec![7; 64], vec![8; 8]), p, r, m).unwrap().into_hydrated(&mut gov).unwrap();
        let total = gov.ledger_snapshot().transient_working_bytes;
        let (payload, guard) = hydrated.take_parsed_payload_admitted(&mut gov).unwrap();
        assert_eq!(payload, vec![7; 64]);
        assert_eq!(guard.bytes(), 64);
        assert_eq!(gov.ledger_snapshot().transient_working_bytes, total, "ownership transfer does not double-charge");
        drop(hydrated);
        assert_eq!(gov.ledger_snapshot().transient_working_bytes, 64);
        drop((payload, guard));
        assert_eq!(gov.ledger_snapshot().transient_working_bytes, 0);
    }
}
