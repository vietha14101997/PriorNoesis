#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
use priornoesis_core::git::derive_worktree_id;
use priornoesis_core::git::{find_nearest_git_root, git_snapshot, read_git_head_oid_bytes, GitHeadOidResult};
#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
use priornoesis_graph::compile_dirty_overlay;
#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
use priornoesis_graph::scanner::{
    classify_workspace_entry_bytes, compute_dirty_sig_v2_with_borrowed_inputs,
    is_manifest_file_name_for_mask, is_path_excluded_by_scanner_dirs,
    scan_workspace_worktree_digest_only_with_limits, scan_workspace_worktree_with_limits,
    ScanHooks, ScanLimits, ScanOptions, ScannerEntryClassification, SnapshotScanError,
    WorktreeSigV2BorrowedInputs, RESOLUTION_PROFILE_ID_V1,
};
use priornoesis_graph::scanner::enabled_implemented_langs_mask;
use priornoesis_graph::{
    compute_external_view_content_binding, compute_source_content_blake3, BasePlusDeltaView,
    DeltaViewProvenance, GraphIndexView, MmapCsrView, OwnedCsrView, TopologyCompleteness,
};
#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
use priornoesis_graph::{CURRENT_ABI_FLAGS, CURRENT_BUILDER_SEMANTICS_VER, JEVIDX_FORMAT_VERSION};
#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
use priornoesis_graph::{DirtyChangeSet, DirtyFileChange, GraphOpenError};
use priornoesis_graph::OverlayBudgets;
#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
use priornoesis_storage::{GraphManifest, GraphWorktreeLayout, WorktreeDirHandle};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
use std::fs;
#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
use std::io::Read;
use std::path::{Path, PathBuf};
#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
use std::process::{Command, Stdio};

pub const DEFAULT_MAX_OBSERVED_WORKTREE_FILES: usize = 50_000;
pub const HARD_MAX_OBSERVED_WORKTREE_FILES: usize = 100_000;
pub const DEFAULT_MAX_OBSERVED_SOURCE_BYTES: usize = 256 * 1024 * 1024;
pub const HARD_MAX_OBSERVED_SOURCE_BYTES: usize = 512 * 1024 * 1024;
pub const DEFAULT_MAX_REVALIDATION_RETRIES: usize = 2;
pub const HARD_MAX_REVALIDATION_RETRIES: usize = 8;
pub const MIN_OBSERVED_CAPTURE_DIGEST_METADATA_BYTES: usize = 4_096;
pub const DEFAULT_MAX_OBSERVED_CAPTURE_DIGEST_METADATA_BYTES: usize = 8_388_608;
pub const HARD_MAX_OBSERVED_CAPTURE_DIGEST_METADATA_BYTES: usize = 16_777_216;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenViewMode {
    Owned,
    Mmap,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreshnessPolicy {
    pub open_mode: OpenViewMode,
    pub allow_dirty_overlay: bool,
    pub overlay_budgets: OverlayBudgets,
    pub max_observed_worktree_files: usize,
    pub max_observed_source_bytes: usize,
    pub max_revalidation_retries: usize,
    pub max_observed_capture_digest_metadata_bytes: usize,
}

impl Default for FreshnessPolicy {
    fn default() -> Self {
        Self {
            open_mode: OpenViewMode::Mmap,
            allow_dirty_overlay: true,
            overlay_budgets: OverlayBudgets::default(),
            max_observed_worktree_files: DEFAULT_MAX_OBSERVED_WORKTREE_FILES,
            max_observed_source_bytes: DEFAULT_MAX_OBSERVED_SOURCE_BYTES,
            max_revalidation_retries: DEFAULT_MAX_REVALIDATION_RETRIES,
            max_observed_capture_digest_metadata_bytes:
                DEFAULT_MAX_OBSERVED_CAPTURE_DIGEST_METADATA_BYTES,
        }
    }
}

impl FreshnessPolicy {
    /// Enforce non-bypassable hard upper ceilings before Stage 0 worktree capture (`S03`).
    pub fn validate(&self) -> Result<(), UnavailableReason> {
        if self.max_observed_worktree_files > HARD_MAX_OBSERVED_WORKTREE_FILES {
            return Err(UnavailableReason::ObservationBudgetExceeded {
                resource: "max_observed_worktree_files".to_string(),
                actual: self.max_observed_worktree_files,
                limit: HARD_MAX_OBSERVED_WORKTREE_FILES,
            });
        }
        if self.max_observed_source_bytes > HARD_MAX_OBSERVED_SOURCE_BYTES {
            return Err(UnavailableReason::ObservationBudgetExceeded {
                resource: "max_observed_source_bytes".to_string(),
                actual: self.max_observed_source_bytes,
                limit: HARD_MAX_OBSERVED_SOURCE_BYTES,
            });
        }
        if self.max_revalidation_retries > HARD_MAX_REVALIDATION_RETRIES {
            return Err(UnavailableReason::ObservationBudgetExceeded {
                resource: "max_revalidation_retries".to_string(),
                actual: self.max_revalidation_retries,
                limit: HARD_MAX_REVALIDATION_RETRIES,
            });
        }
        if self.max_observed_capture_digest_metadata_bytes
            < MIN_OBSERVED_CAPTURE_DIGEST_METADATA_BYTES
            || self.max_observed_capture_digest_metadata_bytes
                > HARD_MAX_OBSERVED_CAPTURE_DIGEST_METADATA_BYTES
        {
            return Err(UnavailableReason::ObservationBudgetExceeded {
                resource: "max_observed_capture_digest_metadata_bytes".to_string(),
                actual: self.max_observed_capture_digest_metadata_bytes,
                limit: if self.max_observed_capture_digest_metadata_bytes
                    < MIN_OBSERVED_CAPTURE_DIGEST_METADATA_BYTES
                {
                    MIN_OBSERVED_CAPTURE_DIGEST_METADATA_BYTES
                } else {
                    HARD_MAX_OBSERVED_CAPTURE_DIGEST_METADATA_BYTES
                },
            });
        }
        if let Err(e) = self.overlay_budgets.validate() {
            match e {
                priornoesis_graph::DeltaViewError::BudgetExceeded {
                    resource,
                    actual,
                    limit,
                } => {
                    return Err(UnavailableReason::ObservationBudgetExceeded {
                        resource: resource.to_string(),
                        actual,
                        limit,
                    });
                }
                other => {
                    return Err(UnavailableReason::OverlayBuildFailed(other.to_string()));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceApplicabilitySnapshot {
    pub worktree_root: String,
    pub worktree_id: String,
    pub branch: Option<String>,
    pub head_commit: Option<String>,
    pub dirty_files_digest: String,
    pub captured_files_digest: String,
    pub view_generation_id: String,
    pub payload_blake3: String,
    pub lang_mask: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotIdentity {
    pub worktree_id: String,
    pub generation_id: u64,
    pub git_oid_len: u8,
    pub git_head_oid_hex: String,
    pub dirty_sig_hex: String,
    pub payload_blake3_hex: String,
    pub enabled_langs_mask: u32,
    pub resolution_profile_id: u32,
    pub format_version: u32,
    pub abi_flags: u32,
    pub builder_semantics_ver: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum MissingReason {
    ManifestAbsent,
    SnapshotFileAbsent { snapshot_file: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum StaleReason {
    RevisionChanged {
        base_head_hex: String,
        live_head_hex: String,
    },
    ManifestFileChanged {
        rel_path: String,
    },
    DirtyDeltaExceedsOverlayBound {
        actual: usize,
        limit: usize,
        detail: String,
    },
    BaseNotCleanHeadOrConfigMismatch,
    NonGitWorktreeModified,
    UnbornHeadWorktreeModified,
    UnmergedWorktreeConflict {
        rel_path: String,
    },
    SubmoduleBoundaryChanged {
        rel_path: String,
    },
    TypeChangeRequiresFullSync {
        rel_path: String,
    },
    OverlayPolicyDisabled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum IncompatibleReason {
    ManifestSchemaMismatch { found: u32, expected: u32 },
    FormatOrAbiMismatch { format_version: u32, abi_flags: u32 },
    BuilderSemanticsMismatch { found: u32, expected: u32 },
    MalformedManifest(String),
    SnapshotValidationFailed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum UnsupportedReason {
    NoEnabledLanguageAdapters,
    UnsupportedPlatformScanner,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum UnavailableReason {
    WorktreeIdFailed(String),
    GitHeadLookupFailed(String),
    GitStatusFailed(String),
    WorktreeScanFailed(String),
    ObservationBudgetExceeded {
        resource: String,
        actual: usize,
        limit: usize,
    },
    SnapshotGcRaceExhausted(String),
    ConcurrentWorktreeChange(String),
    OverlayBuildFailed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FreshnessStateKind {
    UsableFresh,
    UsableWithDirtyOverlay,
    Stale,
    Missing,
    Incompatible,
    Unsupported,
    FreshnessUnavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum GraphFreshnessState {
    UsableFresh {
        exact_live_state_match: bool,
        git_worktree_clean: Option<bool>,
    },
    UsableWithDirtyOverlay {
        admitted_delta_paths: BTreeSet<String>,
        shadowed_base_paths: BTreeSet<String>,
        unsupported_or_rejected_dirty_paths: BTreeSet<String>,
        dirty_change_set_digest_hex: String,
    },
    Stale(StaleReason),
    Missing(MissingReason),
    Incompatible(IncompatibleReason),
    Unsupported(UnsupportedReason),
    FreshnessUnavailable(UnavailableReason),
}

impl GraphFreshnessState {
    pub fn kind(&self) -> FreshnessStateKind {
        match self {
            Self::UsableFresh { .. } => FreshnessStateKind::UsableFresh,
            Self::UsableWithDirtyOverlay { .. } => FreshnessStateKind::UsableWithDirtyOverlay,
            Self::Stale(_) => FreshnessStateKind::Stale,
            Self::Missing(_) => FreshnessStateKind::Missing,
            Self::Incompatible(_) => FreshnessStateKind::Incompatible,
            Self::Unsupported(_) => FreshnessStateKind::Unsupported,
            Self::FreshnessUnavailable(_) => FreshnessStateKind::FreshnessUnavailable,
        }
    }
}

/// Explicit three-tier provenance authority classification (`S02`):
/// only `VerifiedStage0Session` establishes live worktree freshness (`UsableFresh` or `UsableWithDirtyOverlay`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HarvestProvenanceAuthority {
    VerifiedStage0Session,
    ValidatedImmutableSnapshot,
    UnverifiedExternalView,
}

/// Read-only `Serialize`-only provenance summary (`S02`): never derives `Deserialize` and cannot re-enter Stage 1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HarvestProvenanceSummary {
    pub authority: HarvestProvenanceAuthority,
    pub freshness_state_kind: Option<FreshnessStateKind>,
    pub effective_view_generation_id: String,
    pub base_snapshot_generation_id: String,
    pub base_payload_binding_hex: String,
    pub delta_payload_binding_hex: Option<String>,
    pub dirty_change_set_digest_hex: String,
    pub admitted_delta_paths: BTreeSet<String>,
    pub shadowed_base_paths: BTreeSet<String>,
    pub unsupported_or_rejected_dirty_paths: BTreeSet<String>,
    pub topology_completeness: TopologyCompleteness,
}

/// Structurally bound view + non-forgable provenance handle consumed by Stage 1 (`S02` / `ADJ-L2-02`).
/// Strictly private fields, no `Deserialize`, no `Clone`, no `Copy`.
pub struct HarvestViewHandle<'a> {
    view: &'a dyn GraphIndexView,
    summary: HarvestProvenanceSummary,
}

impl<'a> HarvestViewHandle<'a> {
    pub fn summary(&self) -> &HarvestProvenanceSummary {
        &self.summary
    }

    pub(crate) fn view(&self) -> &dyn GraphIndexView {
        self.view
    }

    /// Validated immutable `OwnedCsrView`: binds actual 32-byte `payload_blake3`, never claims live freshness.
    pub fn for_immutable_owned(view: &'a OwnedCsrView) -> Self {
        let gen_id = view.generation_id().to_string();
        let payload_hex = hex_encode_slice(&view.header().payload_blake3);
        Self {
            view,
            summary: HarvestProvenanceSummary {
                authority: HarvestProvenanceAuthority::ValidatedImmutableSnapshot,
                freshness_state_kind: None,
                effective_view_generation_id: gen_id.clone(),
                base_snapshot_generation_id: gen_id,
                base_payload_binding_hex: payload_hex,
                delta_payload_binding_hex: None,
                dirty_change_set_digest_hex: String::new(),
                admitted_delta_paths: BTreeSet::new(),
                shadowed_base_paths: BTreeSet::new(),
                unsupported_or_rejected_dirty_paths: BTreeSet::new(),
                topology_completeness: TopologyCompleteness::CompleteCleanSnapshot,
            },
        }
    }

    /// Validated immutable `MmapCsrView`: binds actual 32-byte `payload_blake3`, never claims live freshness.
    pub fn for_immutable_mmap(view: &'a MmapCsrView) -> Self {
        let gen_id = view.generation_id().to_string();
        let payload_hex = hex_encode_slice(&view.header().payload_blake3);
        Self {
            view,
            summary: HarvestProvenanceSummary {
                authority: HarvestProvenanceAuthority::ValidatedImmutableSnapshot,
                freshness_state_kind: None,
                effective_view_generation_id: gen_id.clone(),
                base_snapshot_generation_id: gen_id,
                base_payload_binding_hex: payload_hex,
                delta_payload_binding_hex: None,
                dirty_change_set_digest_hex: String::new(),
                admitted_delta_paths: BTreeSet::new(),
                shadowed_base_paths: BTreeSet::new(),
                unsupported_or_rejected_dirty_paths: BTreeSet::new(),
                topology_completeness: TopologyCompleteness::CompleteCleanSnapshot,
            },
        }
    }

    /// Directly borrows `&BasePlusDeltaView<B, D>` so view & dual-payload provenance cannot be decoupled.
    /// Native CSR views yield `ValidatedImmutableSnapshot`; external views yield `UnverifiedExternalView`
    /// with `freshness_state_kind = None` and no fabricated dirty attribution (`S02`).
    pub fn for_composed_view<B: GraphIndexView + 'static, D: GraphIndexView + 'static>(
        view: &'a BasePlusDeltaView<B, D>,
    ) -> Self {
        let DeltaViewProvenance {
            effective_generation_id,
            base_generation_id,
            base_payload_binding_hex,
            delta_payload_binding_hex,
            dirty_change_set_digest_hex,
            admitted_delta_paths,
            shadowed_base_paths,
            unsupported_or_rejected_dirty_paths,
            topology_completeness,
        } = view.provenance();
        let (authority, admitted, shadowed, unsup, topo) = if view.is_native_csr_backed() {
            (
                HarvestProvenanceAuthority::ValidatedImmutableSnapshot,
                admitted_delta_paths,
                shadowed_base_paths,
                unsupported_or_rejected_dirty_paths,
                topology_completeness,
            )
        } else {
            (
                HarvestProvenanceAuthority::UnverifiedExternalView,
                BTreeSet::new(),
                BTreeSet::new(),
                BTreeSet::new(),
                TopologyCompleteness::UnverifiedExternalView,
            )
        };
        Self {
            view,
            summary: HarvestProvenanceSummary {
                authority,
                freshness_state_kind: None,
                effective_view_generation_id: effective_generation_id,
                base_snapshot_generation_id: base_generation_id,
                base_payload_binding_hex,
                delta_payload_binding_hex: Some(delta_payload_binding_hex),
                dirty_change_set_digest_hex,
                admitted_delta_paths: admitted,
                shadowed_base_paths: shadowed,
                unsupported_or_rejected_dirty_paths: unsup,
                topology_completeness: topo,
            },
        }
    }

    /// Restricted entry point for unverified external `GraphIndexView` doubles (`S02`):
    /// runtime-rejects `+delta:` composed names as clean and sets `UnverifiedExternalView` + `freshness_state_kind: None`.
    /// Note: rejecting `+delta:` never attests real worktree freshness.
    pub fn for_unverified_external_view(
        view: &'a dyn GraphIndexView,
    ) -> Result<Self, crate::harvest::HarvestError> {
        let gen_id = view.generation_id();
        if gen_id.contains("+delta:") {
            return Err(crate::harvest::HarvestError::ComposedDirtyViewRejectedAsClean {
                generation_id: gen_id.to_string(),
            });
        }
        let payload_hex = compute_external_view_content_binding(view);
        Ok(Self {
            view,
            summary: HarvestProvenanceSummary {
                authority: HarvestProvenanceAuthority::UnverifiedExternalView,
                freshness_state_kind: None,
                effective_view_generation_id: gen_id.to_string(),
                base_snapshot_generation_id: gen_id.to_string(),
                base_payload_binding_hex: payload_hex,
                delta_payload_binding_hex: None,
                dirty_change_set_digest_hex: String::new(),
                admitted_delta_paths: BTreeSet::new(),
                shadowed_base_paths: BTreeSet::new(),
                unsupported_or_rejected_dirty_paths: BTreeSet::new(),
                topology_completeness: TopologyCompleteness::UnverifiedExternalView,
            },
        })
    }
}

fn hex_encode_slice(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Active immutable or dirty-overlay graph handle returned coherently by Stage 0.
pub enum Stage0ActiveView {
    BaseMmap(MmapCsrView),
    BaseOwned(OwnedCsrView),
    OverlayMmap(BasePlusDeltaView<MmapCsrView, OwnedCsrView>),
    OverlayOwned(BasePlusDeltaView<OwnedCsrView, OwnedCsrView>),
}

impl Stage0ActiveView {
    pub fn as_view(&self) -> &dyn GraphIndexView {
        match self {
            Self::BaseMmap(v) => v,
            Self::BaseOwned(v) => v,
            Self::OverlayMmap(v) => v,
            Self::OverlayOwned(v) => v,
        }
    }
}

pub fn build_captured_file_blake3_map(
    sources: &BTreeMap<String, Vec<u8>>,
    max_observed_capture_digest_metadata_bytes: usize,
) -> Result<BTreeMap<String, ([u8; 32], usize)>, UnavailableReason> {
    if !(MIN_OBSERVED_CAPTURE_DIGEST_METADATA_BYTES
        ..=HARD_MAX_OBSERVED_CAPTURE_DIGEST_METADATA_BYTES)
        .contains(&max_observed_capture_digest_metadata_bytes)
    {
        return Err(UnavailableReason::ObservationBudgetExceeded {
            resource: "max_observed_capture_digest_metadata_bytes".to_string(),
            actual: max_observed_capture_digest_metadata_bytes,
            limit: if max_observed_capture_digest_metadata_bytes
                < MIN_OBSERVED_CAPTURE_DIGEST_METADATA_BYTES
            {
                MIN_OBSERVED_CAPTURE_DIGEST_METADATA_BYTES
            } else {
                HARD_MAX_OBSERVED_CAPTURE_DIGEST_METADATA_BYTES
            },
        });
    }
    if sources.len() > HARD_MAX_OBSERVED_WORKTREE_FILES {
        return Err(UnavailableReason::ObservationBudgetExceeded {
            resource: "max_observed_worktree_files".to_string(),
            actual: sources.len(),
            limit: HARD_MAX_OBSERVED_WORKTREE_FILES,
        });
    }
    let mut map = BTreeMap::new();
    let mut used_bytes: usize = 0;
    for (rel_path, bytes) in sources {
        let entry_bytes = rel_path.len().checked_add(32 + 24).ok_or(
            UnavailableReason::ObservationBudgetExceeded {
                resource: "max_observed_capture_digest_metadata_bytes".to_string(),
                actual: usize::MAX,
                limit: max_observed_capture_digest_metadata_bytes,
            },
        )?;
        used_bytes = used_bytes.checked_add(entry_bytes).ok_or(
            UnavailableReason::ObservationBudgetExceeded {
                resource: "max_observed_capture_digest_metadata_bytes".to_string(),
                actual: usize::MAX,
                limit: max_observed_capture_digest_metadata_bytes,
            },
        )?;
        if used_bytes > max_observed_capture_digest_metadata_bytes {
            return Err(UnavailableReason::ObservationBudgetExceeded {
                resource: "max_observed_capture_digest_metadata_bytes".to_string(),
                actual: used_bytes,
                limit: max_observed_capture_digest_metadata_bytes,
            });
        }
        map.insert(
            rel_path.clone(),
            (compute_source_content_blake3(bytes), bytes.len()),
        );
    }
    Ok(map)
}

/// Owned, thread-safe identity validator bound to a verified `Stage0Session` capture (`RC-L5-CAND-01`).
///
/// Constructible ONLY via [`Stage0Session::live_identity_validator`]; fields are strictly private
/// so callers cannot forge or substitute arbitrary repository roots.
#[derive(Debug, Clone)]
pub struct LiveSessionIdentityValidator {
    canonical_worktree_root: PathBuf,
    live_git_head: Option<String>,
    captured_file_blake3: BTreeMap<String, ([u8; 32], usize)>,
    _private: (),
}

impl LiveSessionIdentityValidator {
    pub fn canonical_worktree_root(&self) -> &Path {
        &self.canonical_worktree_root
    }

    pub fn revalidate(&self) -> Result<(), String> {
        revalidate_live_identity_fields(
            &self.canonical_worktree_root,
            self.live_git_head.as_deref(),
            &self.captured_file_blake3,
        )
    }
}

fn revalidate_live_identity_fields(
    worktree_root: &Path,
    live_git_head: Option<&str>,
    captured_file_blake3: &BTreeMap<String, ([u8; 32], usize)>,
) -> Result<(), String> {
    let canon = std::fs::canonicalize(worktree_root)
        .map_err(|e| format!("Stage0Session worktree_root canonicalization failed: {e}"))?;
    if !canon.is_dir() {
        return Err("Stage0Session worktree_root is not a directory".to_string());
    }
    if let Some(expected_head) = live_git_head {
        let live_oid = read_git_head_oid_bytes(&canon)
            .map_err(|e| format!("Failed re-reading live git HEAD: {e:?}"))?;
        let live_hex = match live_oid {
            GitHeadOidResult::Sha1(b) => hex_encode_slice(&b),
            GitHeadOidResult::Sha256(b) => hex_encode_slice(&b),
            other => return Err(format!("Live git HEAD drifted to non-commit state: {other:?}")),
        };
        if live_hex != expected_head {
            return Err(format!(
                "Live git HEAD drifted ({live_hex} != {expected_head})"
            ));
        }
    }
    for (rel_path, (expected_hash, expected_len)) in captured_file_blake3 {
        let fp = canon.join(rel_path);
        let meta = std::fs::symlink_metadata(&fp)
            .map_err(|e| format!("Captured source '{rel_path}' missing or unreadable: {e}"))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(format!(
                "Captured source '{rel_path}' replaced with non-regular file"
            ));
        }
        if meta.len() as usize != *expected_len {
            return Err(format!(
                "Captured source '{rel_path}' length drifted ({} != {})",
                meta.len(),
                expected_len
            ));
        }
        let bytes = std::fs::read(&fp)
            .map_err(|e| format!("Captured source '{rel_path}' read error: {e}"))?;
        let digest = compute_source_content_blake3(&bytes);
        if &digest != expected_hash {
            return Err(format!(
                "Captured source '{rel_path}' content drifted after Stage0 capture"
            ));
        }
    }
    Ok(())
}

pub struct Stage0Session {
    pub state: GraphFreshnessState,
    pub worktree_id: String,
    pub base_identity: Option<SnapshotIdentity>,
    pub live_git_head: Option<String>,
    active_view: Option<Stage0ActiveView>,
    provenance_summary: Option<HarvestProvenanceSummary>,
    worktree_root: Option<PathBuf>,
    captured_file_blake3: BTreeMap<String, ([u8; 32], usize)>,
    captured_dirty_overlay_sources: BTreeMap<String, Vec<u8>>,
}

impl Stage0Session {
    pub fn active_view(&self) -> Option<&dyn GraphIndexView> {
        self.active_view.as_ref().map(Stage0ActiveView::as_view)
    }

    pub(crate) fn active_view_enum(&self) -> Option<&Stage0ActiveView> {
        self.active_view.as_ref()
    }

    pub fn provenance_summary(&self) -> Option<&HarvestProvenanceSummary> {
        self.provenance_summary.as_ref()
    }

    pub fn worktree_root(&self) -> Option<&Path> {
        self.worktree_root.as_deref()
    }

    pub fn captured_file_blake3(&self, rel_path: &str) -> Option<([u8; 32], usize)> {
        self.captured_file_blake3.get(rel_path).copied()
    }

    pub fn captured_file_blake3_count(&self) -> usize {
        self.captured_file_blake3.len()
    }

    pub(crate) fn captured_dirty_overlay_source(&self, rel_path: &str) -> Option<&[u8]> {
        self.captured_dirty_overlay_sources
            .get(rel_path)
            .map(Vec::as_slice)
    }

    /// Deterministic source applicability snapshot bound into L5 Locate result IDs & `expand` checks.
    pub fn source_applicability_snapshot(&self) -> SourceApplicabilitySnapshot {
        let root_str = self
            .worktree_root
            .as_deref()
            .and_then(|p| std::fs::canonicalize(p).ok().or_else(|| Some(p.to_path_buf())))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let branch = self.worktree_root.as_deref().and_then(|r| {
            find_nearest_git_root(r).map(|_| git_snapshot(r, false).branch)
        });
        let head_commit = self.live_git_head.clone().or_else(|| {
            self.base_identity
                .as_ref()
                .map(|b| b.git_head_oid_hex.clone())
        });
        let dirty_base = self
            .provenance_summary
            .as_ref()
            .map(|p| p.dirty_change_set_digest_hex.as_str())
            .or_else(|| self.base_identity.as_ref().map(|b| b.dirty_sig_hex.as_str()))
            .unwrap_or("");
        let mut dirty_parts: Vec<(Vec<u8>, Vec<u8>)> = vec![
            (b"DOMAIN".to_vec(), b"jev_locate_dirty_v1".to_vec()),
            (b"BASE_DIRTY".to_vec(), dirty_base.as_bytes().to_vec()),
        ];
        for (p, bytes) in &self.captured_dirty_overlay_sources {
            dirty_parts.push((p.as_bytes().to_vec(), compute_source_content_blake3(bytes).to_vec()));
        }
        let dirty_refs: Vec<(&[u8], &[u8])> = dirty_parts
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_slice()))
            .collect();
        let dirty_files_digest = priornoesis_core::framed_blake3_hex(&dirty_refs);

        let mut cap_parts: Vec<(Vec<u8>, Vec<u8>)> =
            vec![(b"DOMAIN".to_vec(), b"jev_locate_captured_v1".to_vec())];
        for (p, (digest, len)) in &self.captured_file_blake3 {
            let mut val = Vec::with_capacity(40);
            val.extend_from_slice(digest);
            val.extend_from_slice(&(*len as u64).to_le_bytes());
            cap_parts.push((p.as_bytes().to_vec(), val));
        }
        let cap_refs: Vec<(&[u8], &[u8])> = cap_parts
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_slice()))
            .collect();
        let captured_files_digest = priornoesis_core::framed_blake3_hex(&cap_refs);

        let view_generation_id = self
            .provenance_summary
            .as_ref()
            .map(|p| p.effective_view_generation_id.clone())
            .unwrap_or_default();
        let payload_blake3 = self
            .base_identity
            .as_ref()
            .map(|b| b.payload_blake3_hex.clone())
            .or_else(|| {
                self.provenance_summary
                    .as_ref()
                    .map(|p| p.base_payload_binding_hex.clone())
            })
            .unwrap_or_default();

        SourceApplicabilitySnapshot {
            worktree_root: root_str,
            worktree_id: self.worktree_id.clone(),
            branch,
            head_commit,
            dirty_files_digest,
            captured_files_digest,
            view_generation_id,
            payload_blake3,
            lang_mask: enabled_implemented_langs_mask() as u64,
        }
    }

    /// Derive an owned `Send + Sync` live identity validator for retry-attempt hooks (`RC-L5-CAND-01`).
    pub fn live_identity_validator(&self) -> Result<LiveSessionIdentityValidator, String> {
        if !matches!(
            self.state,
            GraphFreshnessState::UsableFresh { .. } | GraphFreshnessState::UsableWithDirtyOverlay { .. }
        ) {
            return Err(format!("Stage0Session is not usable: {:?}", self.state.kind()));
        }
        let Some(ref root) = self.worktree_root else {
            return Err("Stage0Session has no bound worktree_root".to_string());
        };
        let canon = std::fs::canonicalize(root)
            .map_err(|e| format!("Stage0Session worktree_root canonicalization failed: {e}"))?;
        if !canon.is_dir() {
            return Err("Stage0Session worktree_root is not a directory".to_string());
        }
        Ok(LiveSessionIdentityValidator {
            canonical_worktree_root: canon,
            live_git_head: self.live_git_head.clone(),
            captured_file_blake3: self.captured_file_blake3.clone(),
            _private: (),
        })
    }

    /// Revalidate live filesystem & git identity against Stage 0 session capture before outbound dispatch/retry.
    pub fn revalidate_live_identity(&self) -> Result<(), String> {
        if !matches!(
            self.state,
            GraphFreshnessState::UsableFresh { .. } | GraphFreshnessState::UsableWithDirtyOverlay { .. }
        ) {
            return Err(format!("Stage0Session is not usable: {:?}", self.state.kind()));
        }
        let Some(ref root) = self.worktree_root else {
            return Err("Stage0Session has no bound worktree_root".to_string());
        };
        revalidate_live_identity_fields(
            root,
            self.live_git_head.as_deref(),
            &self.captured_file_blake3,
        )
    }

    /// Production session-bound Stage 1 handle: pairs the verified view & Stage 0 provenance atomically.
    pub fn harvest_handle(&self) -> Result<HarvestViewHandle<'_>, crate::harvest::HarvestError> {
        match (&self.active_view, &self.provenance_summary) {
            (Some(v), Some(summary))
                if matches!(
                    self.state,
                    GraphFreshnessState::UsableFresh { .. }
                        | GraphFreshnessState::UsableWithDirtyOverlay { .. }
                ) =>
            {
                Ok(HarvestViewHandle {
                    view: v.as_view(),
                    summary: summary.clone(),
                })
            }
            _ => Err(crate::harvest::HarvestError::SessionNotUsable(
                self.state.kind(),
            )),
        }
    }
}

fn non_usable_session(
    state: GraphFreshnessState,
    worktree_id: String,
    base_identity: Option<SnapshotIdentity>,
    live_git_head: Option<String>,
) -> Stage0Session {
    Stage0Session {
        state,
        worktree_id,
        base_identity,
        live_git_head,
        active_view: None,
        provenance_summary: None,
        worktree_root: None,
        captured_file_blake3: BTreeMap::new(),
        captured_dirty_overlay_sources: BTreeMap::new(),
    }
}

/// Read-only Stage 0 freshness evaluator & coherent snapshot/overlay opener (OD-L2-STALE-BEHAVIOR / RC-L2-01).
pub fn evaluate_freshness_and_open(
    root: &Path,
    graphs_root: &Path,
    policy: &FreshnessPolicy,
) -> Stage0Session {
    evaluate_freshness_and_open_with_hook(root, graphs_root, policy, |_| {})
}

/// Deterministic Stage 0 test hook enabling concurrent mutation injection immediately before post-capture revalidation (`ADJ-L2-04`).
#[doc(hidden)]
pub fn evaluate_freshness_and_open_with_hook<F: FnMut(usize)>(
    root: &Path,
    graphs_root: &Path,
    policy: &FreshnessPolicy,
    on_before_revalidate: F,
) -> Stage0Session {
    // 1. Precedence 1: Unsupported (runtime language mask == 0 or non-Unix O_NOFOLLOW)
    let langs_mask = enabled_implemented_langs_mask();
    if langs_mask == 0 {
        return non_usable_session(
            GraphFreshnessState::Unsupported(UnsupportedReason::NoEnabledLanguageAdapters),
            String::new(),
            None,
            None,
        );
    }
    if !cfg!(unix) {
        return non_usable_session(
            GraphFreshnessState::Unsupported(UnsupportedReason::UnsupportedPlatformScanner),
            String::new(),
            None,
            None,
        );
    }
    if let Err(budget_reason) = policy.validate() {
        return non_usable_session(
            GraphFreshnessState::FreshnessUnavailable(budget_reason),
            String::new(),
            None,
            None,
        );
    }

    evaluate_unix_with_adapters(root, graphs_root, policy, langs_mask, on_before_revalidate)
}

#[cfg(not(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
)))]
fn evaluate_unix_with_adapters<F: FnMut(usize)>(
    _root: &Path,
    _graphs_root: &Path,
    _policy: &FreshnessPolicy,
    _langs_mask: u32,
    _on_before_revalidate: F,
) -> Stage0Session {
    non_usable_session(
        GraphFreshnessState::Unsupported(UnsupportedReason::NoEnabledLanguageAdapters),
        String::new(),
        None,
        None,
    )
}

#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
#[allow(clippy::too_many_arguments)]
fn revalidate_observation<F: FnMut(usize)>(
    root: &Path,
    wt_handle: &WorktreeDirHandle,
    scan_opts: ScanOptions,
    scan_limits: &ScanLimits,
    live_digest: &priornoesis_graph::scanner::WorktreeSnapshotDigest,
    live_git_oid_len: u8,
    live_git_head_oid: &[u8; 32],
    manifest: &GraphManifest,
    opened_payload_blake3_hex: &str,
    attempt: usize,
    on_before_revalidate: &mut F,
) -> Result<bool, UnavailableReason> {
    on_before_revalidate(attempt);
    let post_digest = match scan_workspace_worktree_digest_only_with_limits(
        root,
        &ScanHooks::default(),
        scan_opts,
        scan_limits,
    ) {
        Ok(d) => d,
        Err(SnapshotScanError::BudgetExceeded {
            resource,
            actual,
            limit,
        }) => {
            return Err(UnavailableReason::ObservationBudgetExceeded {
                resource: resource.to_string(),
                actual,
                limit,
            });
        }
        Err(e) => return Err(UnavailableReason::WorktreeScanFailed(e.to_string())),
    };
    let post_head_ok = read_git_head_oid_bytes(root)
        .map(|g| g.to_header_fields() == (live_git_oid_len, *live_git_head_oid))
        .unwrap_or(false);
    let post_manifest_ok = wt_handle
        .read_manifest()
        .ok()
        .flatten()
        .is_some_and(|m| {
            m.generation_id == manifest.generation_id
                && m.payload_blake3 == opened_payload_blake3_hex
                && m.dirty_sig_hex == manifest.dirty_sig_hex
        });
    Ok(post_digest == *live_digest && post_head_ok && post_manifest_ok)
}

#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
fn evaluate_unix_with_adapters<F: FnMut(usize)>(
    root: &Path,
    graphs_root: &Path,
    policy: &FreshnessPolicy,
    langs_mask: u32,
    mut on_before_revalidate: F,
) -> Stage0Session {
    let worktree_id = match derive_worktree_id(root) {
        Ok(id) => id,
        Err(e) => {
            return non_usable_session(
                GraphFreshnessState::FreshnessUnavailable(UnavailableReason::WorktreeIdFailed(
                    e.to_string(),
                )),
                String::new(),
                None,
                None,
            );
        }
    };

    let scan_opts = ScanOptions {
        enabled_langs_mask: langs_mask,
        resolution_profile_id: RESOLUTION_PROFILE_ID_V1,
    };
    let scan_limits = ScanLimits {
        max_source_files: policy.max_observed_worktree_files,
        max_total_source_bytes: policy.max_observed_source_bytes,
        max_total_manifest_bytes: policy.overlay_budgets.max_total_manifest_bytes,
    };

    for attempt in 0..=policy.max_revalidation_retries {
        let git_oid = match read_git_head_oid_bytes(root) {
            Ok(ok) => ok,
            Err(e) => {
                return non_usable_session(
                    GraphFreshnessState::FreshnessUnavailable(UnavailableReason::GitHeadLookupFailed(
                        e.to_string(),
                    )),
                    worktree_id,
                    None,
                    None,
                );
            }
        };
        let (live_git_oid_len, live_git_head_oid) = git_oid.to_header_fields();
        let live_head_hex = if live_git_oid_len == 0 {
            None
        } else {
            Some(hex_encode_slice(&live_git_head_oid[..live_git_oid_len as usize]))
        };

        let live_snap = match scan_workspace_worktree_with_limits(
            root,
            &ScanHooks::default(),
            scan_opts,
            &scan_limits,
        ) {
            Ok(s) => s,
            Err(SnapshotScanError::BudgetExceeded {
                resource,
                actual,
                limit,
            }) => {
                return non_usable_session(
                    GraphFreshnessState::FreshnessUnavailable(
                        UnavailableReason::ObservationBudgetExceeded {
                            resource: resource.to_string(),
                            actual,
                            limit,
                        },
                    ),
                    worktree_id,
                    None,
                    live_head_hex,
                );
            }
            Err(SnapshotScanError::ConcurrentMutation { path }) => {
                if attempt == policy.max_revalidation_retries {
                    return non_usable_session(
                        GraphFreshnessState::FreshnessUnavailable(
                            UnavailableReason::ConcurrentWorktreeChange(format!(
                                "worktree entry '{path}' mutated during capture"
                            )),
                        ),
                        worktree_id,
                        None,
                        live_head_hex,
                    );
                }
                continue;
            }
            Err(e) => {
                return non_usable_session(
                    GraphFreshnessState::FreshnessUnavailable(UnavailableReason::WorktreeScanFailed(
                        e.to_string(),
                    )),
                    worktree_id,
                    None,
                    live_head_hex,
                );
            }
        };

        if live_snap.digest.git_oid_len != live_git_oid_len
            || live_snap.digest.git_head_oid != live_git_head_oid
        {
            if attempt == policy.max_revalidation_retries {
                return non_usable_session(
                    GraphFreshnessState::FreshnessUnavailable(
                        UnavailableReason::ConcurrentWorktreeChange(
                            "git HEAD mutated during initial capture".to_string(),
                        ),
                    ),
                    worktree_id,
                    None,
                    live_head_hex,
                );
            }
            continue;
        }

        let (layout, wt_handle) = match open_worktree_handle(graphs_root, &worktree_id) {
            Ok(pair) => pair,
            Err(sess) => return *sess,
        };

        let (manifest, opened_base) = match open_manifest_and_snapshot_coherently(
            &layout,
            &wt_handle,
            policy.open_mode,
            &worktree_id,
            &live_head_hex,
            langs_mask,
        ) {
            Ok(pair) => pair,
            Err(OpenCoherenceError::ConcurrentMismatch) => {
                if attempt == policy.max_revalidation_retries {
                    return non_usable_session(
                        GraphFreshnessState::FreshnessUnavailable(
                            UnavailableReason::ConcurrentWorktreeChange(
                                "manifest vs opened snapshot payload/generation mismatch".to_string(),
                            ),
                        ),
                        worktree_id,
                        None,
                        live_head_hex,
                    );
                }
                continue;
            }
            Err(OpenCoherenceError::Session(sess)) => return *sess,
        };
        let opened_payload_blake3_hex = opened_base.payload_blake3_hex();

        let base_ident = SnapshotIdentity {
            worktree_id: worktree_id.clone(),
            generation_id: manifest.generation_id,
            git_oid_len: manifest.git_oid_len,
            git_head_oid_hex: manifest.git_head_oid_hex.clone(),
            dirty_sig_hex: manifest.dirty_sig_hex.clone(),
            payload_blake3_hex: opened_payload_blake3_hex.clone(),
            enabled_langs_mask: langs_mask,
            resolution_profile_id: RESOLUTION_PROFILE_ID_V1,
            format_version: manifest.format_version,
            abi_flags: manifest.abi_flags,
            builder_semantics_ver: manifest.builder_semantics_ver,
        };

        let live_dirty_sig_hex = hex_encode_slice(&live_snap.digest.dirty_sig);
        let live_head_cmp = live_head_hex.as_deref().unwrap_or("");

        // Precedence 5: UsableFresh (exact live-state equality + unified post-capture revalidation!)
        if live_snap.digest.git_oid_len == manifest.git_oid_len
            && live_head_cmp == manifest.git_head_oid_hex
            && live_dirty_sig_hex == manifest.dirty_sig_hex
        {
            let git_clean = match &git_oid {
                GitHeadOidResult::Sha1(_) | GitHeadOidResult::Sha256(_) => {
                    let entries = match read_porcelain_z(root) {
                        Ok(v) => v,
                        Err(e) => {
                            return non_usable_session(
                                GraphFreshnessState::FreshnessUnavailable(UnavailableReason::GitStatusFailed(e)),
                                worktree_id,
                                Some(base_ident),
                                live_head_hex,
                            );
                        }
                    };
                    if !entries.is_empty() {
                        if let Err(hazard_state) =
                            check_dirty_boundary_hazards(root, &entries, &live_snap, langs_mask, &policy.overlay_budgets)
                        {
                            return non_usable_session(
                                hazard_state,
                                worktree_id,
                                Some(base_ident),
                                live_head_hex,
                            );
                        }
                    }
                    Some(entries.is_empty())
                }
                _ => None,
            };

            match revalidate_observation(
                root,
                &wt_handle,
                scan_opts,
                &scan_limits,
                &live_snap.digest,
                live_git_oid_len,
                &live_git_head_oid,
                &manifest,
                &opened_payload_blake3_hex,
                attempt,
                &mut on_before_revalidate,
            ) {
                Ok(true) => {}
                Ok(false) => {
                    if attempt == policy.max_revalidation_retries {
                        return non_usable_session(
                            GraphFreshnessState::FreshnessUnavailable(
                                UnavailableReason::ConcurrentWorktreeChange(
                                    "worktree or published snapshot/payload mutated during UsableFresh evaluation"
                                        .to_string(),
                                ),
                            ),
                            worktree_id,
                            Some(base_ident),
                            live_head_hex,
                        );
                    }
                    continue;
                }
                Err(reason) => {
                    return non_usable_session(
                        GraphFreshnessState::FreshnessUnavailable(reason),
                        worktree_id,
                        Some(base_ident),
                        live_head_hex,
                    );
                }
            }

            let captured_file_blake3 = match build_captured_file_blake3_map(
                &live_snap.sources,
                policy.max_observed_capture_digest_metadata_bytes,
            ) {
                Ok(m) => m,
                Err(reason) => {
                    return non_usable_session(
                        GraphFreshnessState::FreshnessUnavailable(reason),
                        worktree_id,
                        Some(base_ident),
                        live_head_hex,
                    );
                }
            };

            let state = GraphFreshnessState::UsableFresh {
                exact_live_state_match: true,
                git_worktree_clean: git_clean,
            };
            let (active, summary) = match opened_base {
                OpenedBase::Mmap(m) => {
                    let gen_id = m.generation_id().to_string();
                    let payload_hex = hex_encode_slice(&m.header().payload_blake3);
                    let s = HarvestProvenanceSummary {
                        authority: HarvestProvenanceAuthority::VerifiedStage0Session,
                        freshness_state_kind: Some(state.kind()),
                        effective_view_generation_id: gen_id.clone(),
                        base_snapshot_generation_id: gen_id,
                        base_payload_binding_hex: payload_hex,
                        delta_payload_binding_hex: None,
                        dirty_change_set_digest_hex: String::new(),
                        admitted_delta_paths: BTreeSet::new(),
                        shadowed_base_paths: BTreeSet::new(),
                        unsupported_or_rejected_dirty_paths: BTreeSet::new(),
                        topology_completeness: TopologyCompleteness::CompleteCleanSnapshot,
                    };
                    (Stage0ActiveView::BaseMmap(m), s)
                }
                OpenedBase::Owned(o) => {
                    let gen_id = o.generation_id().to_string();
                    let payload_hex = hex_encode_slice(&o.header().payload_blake3);
                    let s = HarvestProvenanceSummary {
                        authority: HarvestProvenanceAuthority::VerifiedStage0Session,
                        freshness_state_kind: Some(state.kind()),
                        effective_view_generation_id: gen_id.clone(),
                        base_snapshot_generation_id: gen_id,
                        base_payload_binding_hex: payload_hex,
                        delta_payload_binding_hex: None,
                        dirty_change_set_digest_hex: String::new(),
                        admitted_delta_paths: BTreeSet::new(),
                        shadowed_base_paths: BTreeSet::new(),
                        unsupported_or_rejected_dirty_paths: BTreeSet::new(),
                        topology_completeness: TopologyCompleteness::CompleteCleanSnapshot,
                    };
                    (Stage0ActiveView::BaseOwned(o), s)
                }
            };
            return Stage0Session {
                state,
                worktree_id,
                base_identity: Some(base_ident),
                live_git_head: live_head_hex,
                active_view: Some(active),
                provenance_summary: Some(summary),
                worktree_root: Some(root.to_path_buf()),
                captured_file_blake3,
                captured_dirty_overlay_sources: BTreeMap::new(),
            };
        }

        // Check Git vs Non-Git / Unborn / RevisionChanged before overlay reconstruction
        match &git_oid {
            GitHeadOidResult::NotGitRepo => {
                return non_usable_session(
                    GraphFreshnessState::Stale(StaleReason::NonGitWorktreeModified),
                    worktree_id,
                    Some(base_ident),
                    live_head_hex,
                );
            }
            GitHeadOidResult::UnbornHead => {
                return non_usable_session(
                    GraphFreshnessState::Stale(StaleReason::UnbornHeadWorktreeModified),
                    worktree_id,
                    Some(base_ident),
                    live_head_hex,
                );
            }
            GitHeadOidResult::Sha1(_) | GitHeadOidResult::Sha256(_) => {
                if live_head_cmp != manifest.git_head_oid_hex || manifest.git_oid_len != live_git_oid_len {
                    return non_usable_session(
                        GraphFreshnessState::Stale(StaleReason::RevisionChanged {
                            base_head_hex: manifest.git_head_oid_hex,
                            live_head_hex: live_head_cmp.to_string(),
                        }),
                        worktree_id,
                        Some(base_ident),
                        live_head_hex,
                    );
                }
            }
        }

        // Committed Git repo at matching HEAD: inspect dirty entries & reconstruct clean HEAD signature
        let status_entries = match read_porcelain_z(root) {
            Ok(v) => v,
            Err(e) => {
                return non_usable_session(
                    GraphFreshnessState::FreshnessUnavailable(UnavailableReason::GitStatusFailed(e)),
                    worktree_id,
                    Some(base_ident),
                    live_head_hex,
                );
            }
        };

        let overlay_eval = evaluate_dirty_overlay_inputs(
            root,
            &status_entries,
            &live_snap,
            langs_mask,
            &manifest.dirty_sig_hex,
            live_git_oid_len,
            &live_git_head_oid,
            policy,
        );

        match overlay_eval {
            Err(early_state) => {
                return non_usable_session(early_state, worktree_id, Some(base_ident), live_head_hex);
            }
            Ok(DirtyPlan {
                dirty_changes,
                admitted_delta_paths,
                unsupported_or_rejected_dirty_paths,
                captured_manifests,
            }) => {
                if !policy.allow_dirty_overlay {
                    return non_usable_session(
                        GraphFreshnessState::Stale(StaleReason::OverlayPolicyDisabled),
                        worktree_id,
                        Some(base_ident),
                        live_head_hex,
                    );
                }
                let delta_view = match compile_dirty_overlay(&dirty_changes, &captured_manifests, &policy.overlay_budgets) {
                    Ok(dv) => dv,
                    Err(e) => {
                        return non_usable_session(
                            GraphFreshnessState::FreshnessUnavailable(UnavailableReason::OverlayBuildFailed(e.to_string())),
                            worktree_id,
                            Some(base_ident),
                            live_head_hex,
                        );
                    }
                };

                // Bounded post-check revalidation binding generation + payload_blake3 + dirty_sig (ADJ-L2-04)
                match revalidate_observation(
                    root,
                    &wt_handle,
                    scan_opts,
                    &scan_limits,
                    &live_snap.digest,
                    live_git_oid_len,
                    &live_git_head_oid,
                    &manifest,
                    &opened_payload_blake3_hex,
                    attempt,
                    &mut on_before_revalidate,
                ) {
                    Ok(true) => {}
                    Ok(false) => {
                        if attempt == policy.max_revalidation_retries {
                            return non_usable_session(
                                GraphFreshnessState::FreshnessUnavailable(
                                    UnavailableReason::ConcurrentWorktreeChange(
                                        "worktree or published generation/payload mutated during freshness evaluation".to_string(),
                                    ),
                                ),
                                worktree_id,
                                Some(base_ident),
                                live_head_hex,
                            );
                        }
                        continue;
                    }
                    Err(reason) => {
                        return non_usable_session(
                            GraphFreshnessState::FreshnessUnavailable(reason),
                            worktree_id,
                            Some(base_ident),
                            live_head_hex,
                        );
                    }
                }

                let captured_file_blake3 = match build_captured_file_blake3_map(
                    &live_snap.sources,
                    policy.max_observed_capture_digest_metadata_bytes,
                ) {
                    Ok(m) => m,
                    Err(reason) => {
                        return non_usable_session(
                            GraphFreshnessState::FreshnessUnavailable(reason),
                            worktree_id,
                            Some(base_ident),
                            live_head_hex,
                        );
                    }
                };
                let captured_dirty_overlay_sources = dirty_changes.upserted_sources();
                let shadowed = dirty_changes.shadowed_paths().clone();
                let digest_hex = dirty_changes.change_set_digest_hex().to_string();
                let state = GraphFreshnessState::UsableWithDirtyOverlay {
                    admitted_delta_paths: admitted_delta_paths.clone(),
                    shadowed_base_paths: shadowed.clone(),
                    unsupported_or_rejected_dirty_paths: unsupported_or_rejected_dirty_paths.clone(),
                    dirty_change_set_digest_hex: digest_hex.clone(),
                };
                let state_kind = state.kind();
                let (active, summary) = match opened_base {
                    OpenedBase::Mmap(m) => {
                        let composed = match BasePlusDeltaView::from_mmap_base(
                            m,
                            delta_view,
                            shadowed,
                            unsupported_or_rejected_dirty_paths,
                            digest_hex,
                            langs_mask,
                            RESOLUTION_PROFILE_ID_V1,
                        ) {
                            Ok(v) => v,
                            Err(e) => {
                                return non_usable_session(
                                    GraphFreshnessState::FreshnessUnavailable(UnavailableReason::OverlayBuildFailed(e.to_string())),
                                    worktree_id,
                                    Some(base_ident),
                                    live_head_hex,
                                );
                            }
                        };
                        let dp = composed.provenance();
                        let s = HarvestProvenanceSummary {
                            authority: HarvestProvenanceAuthority::VerifiedStage0Session,
                            freshness_state_kind: Some(state_kind),
                            effective_view_generation_id: dp.effective_generation_id,
                            base_snapshot_generation_id: dp.base_generation_id,
                            base_payload_binding_hex: dp.base_payload_binding_hex,
                            delta_payload_binding_hex: Some(dp.delta_payload_binding_hex),
                            dirty_change_set_digest_hex: dp.dirty_change_set_digest_hex,
                            admitted_delta_paths,
                            shadowed_base_paths: dp.shadowed_base_paths,
                            unsupported_or_rejected_dirty_paths: dp.unsupported_or_rejected_dirty_paths,
                            topology_completeness: dp.topology_completeness,
                        };
                        (Stage0ActiveView::OverlayMmap(composed), s)
                    }
                    OpenedBase::Owned(o) => {
                        let composed = match BasePlusDeltaView::from_owned_base(
                            o,
                            delta_view,
                            shadowed,
                            unsupported_or_rejected_dirty_paths,
                            digest_hex,
                            langs_mask,
                            RESOLUTION_PROFILE_ID_V1,
                        ) {
                            Ok(v) => v,
                            Err(e) => {
                                return non_usable_session(
                                    GraphFreshnessState::FreshnessUnavailable(UnavailableReason::OverlayBuildFailed(e.to_string())),
                                    worktree_id,
                                    Some(base_ident),
                                    live_head_hex,
                                );
                            }
                        };
                        let dp = composed.provenance();
                        let s = HarvestProvenanceSummary {
                            authority: HarvestProvenanceAuthority::VerifiedStage0Session,
                            freshness_state_kind: Some(state_kind),
                            effective_view_generation_id: dp.effective_generation_id,
                            base_snapshot_generation_id: dp.base_generation_id,
                            base_payload_binding_hex: dp.base_payload_binding_hex,
                            delta_payload_binding_hex: Some(dp.delta_payload_binding_hex),
                            dirty_change_set_digest_hex: dp.dirty_change_set_digest_hex,
                            admitted_delta_paths,
                            shadowed_base_paths: dp.shadowed_base_paths,
                            unsupported_or_rejected_dirty_paths: dp.unsupported_or_rejected_dirty_paths,
                            topology_completeness: dp.topology_completeness,
                        };
                        (Stage0ActiveView::OverlayOwned(composed), s)
                    }
                };
                return Stage0Session {
                    state,
                    worktree_id,
                    base_identity: Some(base_ident),
                    live_git_head: live_head_hex,
                    active_view: Some(active),
                    provenance_summary: Some(summary),
                    worktree_root: Some(root.to_path_buf()),
                    captured_file_blake3,
                    captured_dirty_overlay_sources,
                };
            }
        }
    }

    unreachable!("loop always returns before exhausting max_revalidation_retries + 1")
}

#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
enum OpenedBase {
    Mmap(MmapCsrView),
    Owned(OwnedCsrView),
}

#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
impl OpenedBase {
    fn payload_blake3_hex(&self) -> String {
        match self {
            Self::Mmap(m) => hex_encode_slice(&m.header().payload_blake3),
            Self::Owned(o) => hex_encode_slice(&o.header().payload_blake3),
        }
    }

    fn header_generation_id(&self) -> u64 {
        match self {
            Self::Mmap(m) => m.header().generation_id,
            Self::Owned(o) => o.header().generation_id,
        }
    }
}

#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
enum OpenCoherenceError {
    ConcurrentMismatch,
    Session(Box<Stage0Session>),
}

#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
fn open_worktree_handle(
    graphs_root: &Path,
    worktree_id: &str,
) -> Result<(GraphWorktreeLayout, WorktreeDirHandle), Box<Stage0Session>> {
    let layout = match GraphWorktreeLayout::new(graphs_root, worktree_id) {
        Ok(l) => l,
        Err(e) => {
            return Err(Box::new(non_usable_session(
                GraphFreshnessState::FreshnessUnavailable(UnavailableReason::WorktreeIdFailed(
                    e.to_string(),
                )),
                worktree_id.to_string(),
                None,
                None,
            )));
        }
    };
    if !layout.worktree_dir.exists() {
        return Err(Box::new(non_usable_session(
            GraphFreshnessState::Missing(MissingReason::ManifestAbsent),
            worktree_id.to_string(),
            None,
            None,
        )));
    }
    match WorktreeDirHandle::open(&layout.worktree_dir) {
        Ok(h) => Ok((layout, h)),
        Err(priornoesis_storage::StorageError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(Box::new(non_usable_session(
                GraphFreshnessState::Missing(MissingReason::ManifestAbsent),
                worktree_id.to_string(),
                None,
                None,
            )))
        }
        Err(e) => Err(Box::new(non_usable_session(
            GraphFreshnessState::Incompatible(IncompatibleReason::MalformedManifest(e.to_string())),
            worktree_id.to_string(),
            None,
            None,
        ))),
    }
}

#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
fn open_manifest_and_snapshot_coherently(
    layout: &GraphWorktreeLayout,
    wt_handle: &WorktreeDirHandle,
    mode: OpenViewMode,
    worktree_id: &str,
    live_head_hex: &Option<String>,
    langs_mask: u32,
) -> Result<(GraphManifest, OpenedBase), OpenCoherenceError> {
    let manifest = match wt_handle.read_manifest() {
        Ok(Some(m)) => m,
        Ok(None) => {
            return Err(OpenCoherenceError::Session(Box::new(non_usable_session(
                GraphFreshnessState::Missing(MissingReason::ManifestAbsent),
                worktree_id.to_string(),
                None,
                live_head_hex.clone(),
            ))));
        }
        Err(e) => {
            return Err(OpenCoherenceError::Session(Box::new(non_usable_session(
                GraphFreshnessState::Incompatible(IncompatibleReason::MalformedManifest(e.to_string())),
                worktree_id.to_string(),
                None,
                live_head_hex.clone(),
            ))));
        }
    };

    let base_ident = SnapshotIdentity {
        worktree_id: worktree_id.to_string(),
        generation_id: manifest.generation_id,
        git_oid_len: manifest.git_oid_len,
        git_head_oid_hex: manifest.git_head_oid_hex.clone(),
        dirty_sig_hex: manifest.dirty_sig_hex.clone(),
        payload_blake3_hex: manifest.payload_blake3.clone(),
        enabled_langs_mask: langs_mask,
        resolution_profile_id: RESOLUTION_PROFILE_ID_V1,
        format_version: manifest.format_version,
        abi_flags: manifest.abi_flags,
        builder_semantics_ver: manifest.builder_semantics_ver,
    };

    if manifest.schema_version != 1 {
        return Err(OpenCoherenceError::Session(Box::new(non_usable_session(
            GraphFreshnessState::Incompatible(IncompatibleReason::ManifestSchemaMismatch {
                found: manifest.schema_version,
                expected: 1,
            }),
            worktree_id.to_string(),
            Some(base_ident),
            live_head_hex.clone(),
        ))));
    }
    if manifest.format_version != JEVIDX_FORMAT_VERSION || manifest.abi_flags != CURRENT_ABI_FLAGS {
        return Err(OpenCoherenceError::Session(Box::new(non_usable_session(
            GraphFreshnessState::Incompatible(IncompatibleReason::FormatOrAbiMismatch {
                format_version: manifest.format_version,
                abi_flags: manifest.abi_flags,
            }),
            worktree_id.to_string(),
            Some(base_ident),
            live_head_hex.clone(),
        ))));
    }
    if manifest.builder_semantics_ver != CURRENT_BUILDER_SEMANTICS_VER {
        return Err(OpenCoherenceError::Session(Box::new(non_usable_session(
            GraphFreshnessState::Incompatible(IncompatibleReason::BuilderSemanticsMismatch {
                found: manifest.builder_semantics_ver,
                expected: CURRENT_BUILDER_SEMANTICS_VER,
            }),
            worktree_id.to_string(),
            Some(base_ident),
            live_head_hex.clone(),
        ))));
    }

    let snap_res = match mode {
        OpenViewMode::Owned => OwnedCsrView::open_latest(layout).map(OpenedBase::Owned),
        OpenViewMode::Mmap => unsafe { MmapCsrView::open_latest(layout) }.map(OpenedBase::Mmap),
    };
    match snap_res {
        Ok(view) => {
            if view.header_generation_id() != manifest.generation_id
                || view.payload_blake3_hex() != manifest.payload_blake3
            {
                return Err(OpenCoherenceError::ConcurrentMismatch);
            }
            Ok((manifest, view))
        }
        Err(GraphOpenError::NotPublished) => Err(OpenCoherenceError::Session(Box::new(non_usable_session(
            GraphFreshnessState::Missing(MissingReason::ManifestAbsent),
            worktree_id.to_string(),
            None,
            live_head_hex.clone(),
        )))),
        Err(GraphOpenError::GcRaceExhausted { last_path }) => Err(OpenCoherenceError::Session(Box::new(non_usable_session(
            GraphFreshnessState::FreshnessUnavailable(UnavailableReason::SnapshotGcRaceExhausted(last_path)),
            worktree_id.to_string(),
            Some(base_ident),
            live_head_hex.clone(),
        )))),
        Err(GraphOpenError::Storage(priornoesis_storage::StorageError::Io(e)))
            if e.kind() == std::io::ErrorKind::NotFound =>
        {
            Err(OpenCoherenceError::Session(Box::new(non_usable_session(
                GraphFreshnessState::Missing(MissingReason::SnapshotFileAbsent {
                    snapshot_file: manifest.snapshot_file,
                }),
                worktree_id.to_string(),
                Some(base_ident),
                live_head_hex.clone(),
            ))))
        }
        Err(e) => Err(OpenCoherenceError::Session(Box::new(non_usable_session(
            GraphFreshnessState::Incompatible(IncompatibleReason::SnapshotValidationFailed(e.to_string())),
            worktree_id.to_string(),
            Some(base_ident),
            live_head_hex.clone(),
        )))),
    }
}

#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
struct PorcelainEntry {
    x: char,
    y: char,
    path: String,
    rename_from: Option<String>,
}

#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
fn read_porcelain_z(root: &Path) -> Result<Vec<PorcelainEntry>, String> {
    let out = Command::new("git")
        .args([
            "-C",
            &root.to_string_lossy(),
            "-c",
            "core.quotepath=false",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "status.relativePaths=false",
            "-c",
            "status.submoduleSummary=false",
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--ignore-submodules=none",
        ])
        .output()
        .map_err(|e| format!("failed to spawn git status: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git status exited {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }

    let raw = out.stdout;
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let parts: Vec<&[u8]> = raw.split(|&b| b == 0).collect();
    if parts.last() != Some(&&[][..]) {
        return Err("git status -z output not NUL-terminated".to_string());
    }
    let tokens = &parts[..parts.len() - 1];
    let mut entries = Vec::new();
    let mut i = 0usize;
    while i < tokens.len() {
        let s = std::str::from_utf8(tokens[i])
            .map_err(|_| "non-UTF-8 path in git status -z output".to_string())?;
        if s.len() < 4 || s.as_bytes()[2] != b' ' {
            return Err(format!("malformed porcelain-v1 -z token '{s}'"));
        }
        let mut chars = s.chars();
        let x = chars.next().unwrap_or(' ');
        let y = chars.next().unwrap_or(' ');
        let path = normalize_git_rel_path(&s[3..])?;
        i += 1;
        let rename_from = if x == 'R' || y == 'R' || x == 'C' || y == 'C' {
            if i >= tokens.len() {
                return Err("truncated rename/copy source path in git status -z".to_string());
            }
            let src = std::str::from_utf8(tokens[i])
                .map_err(|_| "non-UTF-8 rename source path in git status -z".to_string())?;
            i += 1;
            Some(normalize_git_rel_path(src)?)
        } else {
            None
        };
        entries.push(PorcelainEntry {
            x,
            y,
            path,
            rename_from,
        });
    }
    Ok(entries)
}

#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
fn normalize_git_rel_path(p: &str) -> Result<String, String> {
    let norm = p.replace('\\', "/").trim_start_matches("./").to_string();
    if norm.is_empty() || norm.contains("..") || norm.starts_with('/') {
        return Err(format!("unsafe relative path '{p}'"));
    }
    Ok(norm)
}

#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
fn is_context_or_manifest_path(rel_path: &str, langs_mask: u32) -> bool {
    let fname = rel_path.rsplit('/').next().unwrap_or(rel_path);
    if is_manifest_file_name_for_mask(fname, langs_mask) {
        return true;
    }
    fname == "Package.swift"
        || (fname.starts_with("Package@swift-") && fname.ends_with(".swift"))
        || fname == "modules.txt"
}

#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
struct HeadEntryMeta {
    mode: String,
    kind: String,
    oid: String,
}

#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
type HeadTreeAndIndexModes = (BTreeMap<String, HeadEntryMeta>, BTreeMap<String, String>);

#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
fn read_head_tree_and_index_modes(
    root: &Path,
    paths: &BTreeSet<String>,
) -> Result<HeadTreeAndIndexModes, String> {
    if paths.is_empty() {
        return Ok((BTreeMap::new(), BTreeMap::new()));
    }
    let mut ls_args = vec![
        "-C".to_string(),
        root.to_string_lossy().into_owned(),
        "ls-tree".to_string(),
        "-z".to_string(),
        "HEAD".to_string(),
        "--".to_string(),
    ];
    for p in paths {
        ls_args.push(p.clone());
    }
    let out = Command::new("git")
        .args(&ls_args)
        .output()
        .map_err(|e| format!("git ls-tree failed: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git ls-tree failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let mut head_map = BTreeMap::new();
    for rec in out.stdout.split(|&b| b == 0).filter(|r| !r.is_empty()) {
        let s = std::str::from_utf8(rec).map_err(|_| "non-UTF-8 ls-tree output".to_string())?;
        let Some((left, fpath)) = s.split_once('\t') else {
            return Err(format!("malformed ls-tree record '{s}'"));
        };
        let mut ws = left.split_whitespace();
        let mode = ws.next().unwrap_or("").to_string();
        let kind = ws.next().unwrap_or("").to_string();
        let oid = ws.next().unwrap_or("").to_string();
        head_map.insert(
            normalize_git_rel_path(fpath)?,
            HeadEntryMeta { mode, kind, oid },
        );
    }

    let mut idx_args = vec![
        "-C".to_string(),
        root.to_string_lossy().into_owned(),
        "ls-files".to_string(),
        "-s".to_string(),
        "-z".to_string(),
        "--".to_string(),
    ];
    for p in paths {
        idx_args.push(p.clone());
    }
    let idx_out = Command::new("git")
        .args(&idx_args)
        .output()
        .map_err(|e| format!("git ls-files failed: {e}"))?;
    if !idx_out.status.success() {
        return Err(format!(
            "git ls-files failed: {}",
            String::from_utf8_lossy(&idx_out.stderr)
        ));
    }
    let mut idx_modes = BTreeMap::new();
    for rec in idx_out.stdout.split(|&b| b == 0).filter(|r| !r.is_empty()) {
        let s = std::str::from_utf8(rec).map_err(|_| "non-UTF-8 ls-files output".to_string())?;
        let Some((left, fpath)) = s.split_once('\t') else {
            return Err(format!("malformed ls-files record '{s}'"));
        };
        let mode = left.split_whitespace().next().unwrap_or("").to_string();
        idx_modes.insert(normalize_git_rel_path(fpath)?, mode);
    }
    Ok((head_map, idx_modes))
}

#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
fn read_git_blob_by_oid_bounded(
    root: &Path,
    oid: &str,
    max_single_bytes: usize,
    max_remaining_agg_bytes: usize,
) -> Result<Vec<u8>, GraphFreshnessState> {
    let mut child = Command::new("git")
        .args(["-C", &root.to_string_lossy(), "cat-file", "blob", oid])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            GraphFreshnessState::FreshnessUnavailable(UnavailableReason::GitStatusFailed(format!(
                "git cat-file spawn failed: {e}"
            )))
        })?;
    let mut stdout = child.stdout.take().ok_or_else(|| {
        GraphFreshnessState::FreshnessUnavailable(UnavailableReason::GitStatusFailed(
            "git cat-file missing stdout pipe".to_string(),
        ))
    })?;
    let cap = max_single_bytes.min(max_remaining_agg_bytes);
    let mut buf = Vec::new();
    let read_res = (&mut stdout)
        .take((cap as u64).saturating_add(1))
        .read_to_end(&mut buf);
    if buf.len() > cap {
        let _ = child.kill();
        let _ = child.wait();
        let (resource, limit) = if max_single_bytes <= max_remaining_agg_bytes {
            ("max_single_file_bytes", max_single_bytes)
        } else {
            ("max_aggregate_delta_source_bytes", max_remaining_agg_bytes)
        };
        return Err(GraphFreshnessState::Stale(
            StaleReason::DirtyDeltaExceedsOverlayBound {
                actual: buf.len(),
                limit,
                detail: resource.to_string(),
            },
        ));
    }
    let status = child.wait().map_err(|e| {
        GraphFreshnessState::FreshnessUnavailable(UnavailableReason::GitStatusFailed(format!(
            "git cat-file wait failed: {e}"
        )))
    })?;
    if let Err(e) = read_res {
        return Err(GraphFreshnessState::FreshnessUnavailable(
            UnavailableReason::GitStatusFailed(format!("git cat-file read failed: {e}")),
        ));
    }
    if !status.success() {
        let mut err_buf = Vec::new();
        if let Some(mut se) = child.stderr {
            let _ = (&mut se).take(4096).read_to_end(&mut err_buf);
        }
        return Err(GraphFreshnessState::FreshnessUnavailable(
            UnavailableReason::GitStatusFailed(format!(
                "git cat-file blob {oid} failed: {}",
                String::from_utf8_lossy(&err_buf)
            )),
        ));
    }
    Ok(buf)
}

#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
struct DirtyPlan {
    dirty_changes: DirtyChangeSet,
    admitted_delta_paths: BTreeSet<String>,
    unsupported_or_rejected_dirty_paths: BTreeSet<String>,
    captured_manifests: BTreeMap<String, Vec<u8>>,
}

#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
struct BoundaryCheckResult {
    dirty_paths: BTreeSet<String>,
    rename_pairs: BTreeMap<String, String>,
    head_meta: BTreeMap<String, HeadEntryMeta>,
}

#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
fn check_dirty_boundary_hazards(
    root: &Path,
    status_entries: &[PorcelainEntry],
    live_snap: &priornoesis_graph::scanner::WorkspaceSourceSnapshot,
    langs_mask: u32,
    overlay_budgets: &OverlayBudgets,
) -> Result<BoundaryCheckResult, GraphFreshnessState> {
    let mut dirty_paths = BTreeSet::new();
    let mut rename_pairs: BTreeMap<String, String> = BTreeMap::new(); // new -> old

    for ent in status_entries {
        let is_unmerged = ent.x == 'U'
            || ent.y == 'U'
            || (ent.x == 'A' && ent.y == 'A')
            || (ent.x == 'D' && ent.y == 'D');
        if is_unmerged {
            return Err(GraphFreshnessState::Stale(
                StaleReason::UnmergedWorktreeConflict {
                    rel_path: ent.path.clone(),
                },
            ));
        }
        if ent.x == 'T' || ent.y == 'T' {
            return Err(GraphFreshnessState::Stale(
                StaleReason::TypeChangeRequiresFullSync {
                    rel_path: ent.path.clone(),
                },
            ));
        }
        if is_path_excluded_by_scanner_dirs(&ent.path) {
            continue;
        }
        if ent.x == '?' && ent.y == '?' {
            let trimmed = ent.path.trim_end_matches('/');
            if !trimmed.is_empty() {
                let mut inside_nested_repo = false;
                let mut cur_anc = root.to_path_buf();
                let parts: Vec<&str> = trimmed.split('/').collect();
                for comp in parts.iter().take(parts.len().saturating_sub(1)) {
                    cur_anc.push(comp);
                    match fs::symlink_metadata(cur_anc.join(".git")) {
                        Ok(_) => {
                            inside_nested_repo = true;
                            break;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => {
                            return Err(GraphFreshnessState::FreshnessUnavailable(
                                UnavailableReason::WorktreeScanFailed(format!(
                                    "ancestor boundary marker inspection failed for '{trimmed}': {e}"
                                )),
                            ));
                        }
                    }
                }
                if inside_nested_repo {
                    continue;
                }
                let dp = root.join(trimmed);
                match fs::symlink_metadata(&dp) {
                    Ok(md) if md.is_dir() => {
                        match fs::symlink_metadata(dp.join(".git")) {
                            Ok(_) => continue,
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                            Err(e) => {
                                return Err(GraphFreshnessState::FreshnessUnavailable(
                                    UnavailableReason::WorktreeScanFailed(format!(
                                        "boundary marker inspection failed for '{trimmed}/.git': {e}"
                                    )),
                                ));
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(GraphFreshnessState::FreshnessUnavailable(
                            UnavailableReason::WorktreeScanFailed(format!(
                                "dirty boundary metadata inspection failed for '{trimmed}': {e}"
                            )),
                        ));
                    }
                }
            }
        }
        if is_context_or_manifest_path(&ent.path, langs_mask) {
            return Err(GraphFreshnessState::Stale(
                StaleReason::ManifestFileChanged {
                    rel_path: ent.path.clone(),
                },
            ));
        }
        dirty_paths.insert(ent.path.clone());
        if let Some(ref old_p) = ent.rename_from {
            if is_context_or_manifest_path(old_p, langs_mask) {
                return Err(GraphFreshnessState::Stale(
                    StaleReason::ManifestFileChanged {
                        rel_path: old_p.clone(),
                    },
                ));
            }
            if !is_path_excluded_by_scanner_dirs(old_p) {
                dirty_paths.insert(old_p.clone());
                rename_pairs.insert(ent.path.clone(), old_p.clone());
            }
        }
    }

    for sp in &live_snap.skipped_symlinks {
        if dirty_paths.contains(sp) {
            return Err(GraphFreshnessState::Stale(
                StaleReason::TypeChangeRequiresFullSync {
                    rel_path: sp.clone(),
                },
            ));
        }
    }

    if dirty_paths.len() > overlay_budgets.max_dirty_ops {
        return Err(GraphFreshnessState::Stale(
            StaleReason::DirtyDeltaExceedsOverlayBound {
                actual: dirty_paths.len(),
                limit: overlay_budgets.max_dirty_ops,
                detail: "max_dirty_ops".to_string(),
            },
        ));
    }

    let (head_meta, idx_modes) = read_head_tree_and_index_modes(root, &dirty_paths)
        .map_err(|e| GraphFreshnessState::FreshnessUnavailable(UnavailableReason::GitStatusFailed(e)))?;

    for (p, mode) in &idx_modes {
        if mode == "160000" {
            return Err(GraphFreshnessState::Stale(
                StaleReason::SubmoduleBoundaryChanged {
                    rel_path: p.clone(),
                },
            ));
        }
        if mode == "120000" {
            return Err(GraphFreshnessState::Stale(
                StaleReason::TypeChangeRequiresFullSync {
                    rel_path: p.clone(),
                },
            ));
        }
    }
    for (p, hm) in &head_meta {
        if hm.mode == "160000" || hm.kind == "commit" {
            return Err(GraphFreshnessState::Stale(
                StaleReason::SubmoduleBoundaryChanged {
                    rel_path: p.clone(),
                },
            ));
        }
        if hm.mode == "120000" {
            return Err(GraphFreshnessState::Stale(
                StaleReason::TypeChangeRequiresFullSync {
                    rel_path: p.clone(),
                },
            ));
        }
    }
    for p in &dirty_paths {
        // Verify ancestor directories under `root` do not harbor unreadable or nested `.git` boundaries.
        let mut cur_anc = root.to_path_buf();
        let parts: Vec<&str> = p.split('/').collect();
        for comp in parts.iter().take(parts.len().saturating_sub(1)) {
            cur_anc.push(comp);
            match fs::symlink_metadata(cur_anc.join(".git")) {
                Ok(_) => {
                    return Err(GraphFreshnessState::Stale(
                        StaleReason::SubmoduleBoundaryChanged {
                            rel_path: p.clone(),
                        },
                    ));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(GraphFreshnessState::FreshnessUnavailable(
                        UnavailableReason::WorktreeScanFailed(format!(
                            "ancestor boundary marker inspection failed for '{p}': {e}"
                        )),
                    ));
                }
            }
        }
        let disk_path = root.join(p);
        match fs::symlink_metadata(&disk_path) {
            Ok(md) => {
                if md.file_type().is_symlink() {
                    return Err(GraphFreshnessState::Stale(
                        StaleReason::TypeChangeRequiresFullSync {
                            rel_path: p.clone(),
                        },
                    ));
                }
                if md.is_dir() {
                    match fs::symlink_metadata(disk_path.join(".git")) {
                        Ok(_) => {
                            return Err(GraphFreshnessState::Stale(
                                StaleReason::SubmoduleBoundaryChanged {
                                    rel_path: p.clone(),
                                },
                            ));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => {
                            return Err(GraphFreshnessState::FreshnessUnavailable(
                                UnavailableReason::WorktreeScanFailed(format!(
                                    "boundary marker inspection failed for '{p}/.git': {e}"
                                )),
                            ));
                        }
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(GraphFreshnessState::FreshnessUnavailable(
                    UnavailableReason::WorktreeScanFailed(format!(
                        "dirty boundary metadata inspection failed for '{p}': {e}"
                    )),
                ));
            }
        }
    }

    Ok(BoundaryCheckResult {
        dirty_paths,
        rename_pairs,
        head_meta,
    })
}

#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
#[allow(clippy::too_many_arguments)]
fn evaluate_dirty_overlay_inputs(
    root: &Path,
    status_entries: &[PorcelainEntry],
    live_snap: &priornoesis_graph::scanner::WorkspaceSourceSnapshot,
    langs_mask: u32,
    manifest_dirty_sig_hex: &str,
    live_git_oid_len: u8,
    live_git_head_oid: &[u8; 32],
    policy: &FreshnessPolicy,
) -> Result<DirtyPlan, GraphFreshnessState> {
    // 1. Check conflicts, type changes, symlinks, submodules, manifest edits, and max_dirty_ops FIRST.
    let BoundaryCheckResult {
        dirty_paths,
        rename_pairs,
        head_meta,
    } = check_dirty_boundary_hazards(root, status_entries, live_snap, langs_mask, &policy.overlay_budgets)?;

    // 2. Bounded zero-clone W_head reconstruction over borrowed &[u8] references (S03).
    // Only dirty_paths HEAD blobs are allocated (<= max_dirty_ops, bounded by max_single_file_bytes & max_aggregate_delta_source_bytes).
    let mut head_blobs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut agg_head_bytes: usize = 0;
    let mut c_rej = live_snap.c_rejected_header_paths.clone();
    let mut cpp_rej = live_snap.cpp_rejected_header_paths.clone();
    let mut kt_rej = live_snap.kotlin_inventory.rejected_kt_paths.clone();
    let mut kt_java = live_snap.kotlin_inventory.colocated_java_paths.clone();
    let mut sw_rej = live_snap.swift_inventory.rejected_swift_paths.clone();

    for p in &dirty_paths {
        c_rej.remove(p);
        cpp_rej.remove(p);
        kt_rej.remove(p);
        kt_java.remove(p);
        sw_rej.remove(p);

        if let Some(hm) = head_meta.get(p) {
            if hm.kind != "blob" {
                continue;
            }
            let rem_agg = policy
                .overlay_budgets
                .max_aggregate_delta_source_bytes
                .saturating_sub(agg_head_bytes);
            let blob = read_git_blob_by_oid_bounded(
                root,
                &hm.oid,
                policy.overlay_budgets.max_single_file_bytes,
                rem_agg,
            )?;
            agg_head_bytes = agg_head_bytes.saturating_add(blob.len());
            if (langs_mask & priornoesis_graph::scanner::LANG_MASK_KOTLIN) != 0 && p.ends_with(".java") {
                kt_java.insert(p.clone());
            }
            match classify_workspace_entry_bytes(p, &blob, langs_mask) {
                ScannerEntryClassification::AdmittedSource => {
                    head_blobs.insert(p.clone(), blob);
                }
                ScannerEntryClassification::RejectedCHeader => {
                    c_rej.insert(p.clone());
                }
                ScannerEntryClassification::RejectedCppHeader => {
                    cpp_rej.insert(p.clone());
                }
                ScannerEntryClassification::RejectedKotlinSource => {
                    kt_rej.insert(p.clone());
                }
                ScannerEntryClassification::RejectedSwiftSource => {
                    sw_rej.insert(p.clone());
                }
                _ => {}
            }
        }
    }

    let mut head_sources_borrowed: BTreeMap<&str, &[u8]> = live_snap
        .sources
        .iter()
        .filter(|(k, _)| !dirty_paths.contains(k.as_str()))
        .map(|(k, v)| (k.as_str(), v.as_slice()))
        .collect();
    for (p, blob) in &head_blobs {
        head_sources_borrowed.insert(p.as_str(), blob.as_slice());
    }

    let w_head_sig = compute_dirty_sig_v2_with_borrowed_inputs(&WorktreeSigV2BorrowedInputs {
        enabled_langs_mask: langs_mask,
        resolution_profile_id: RESOLUTION_PROFILE_ID_V1,
        git_oid_len: live_git_oid_len,
        git_head_oid: live_git_head_oid,
        manifests: &live_snap.manifests,
        sources: &head_sources_borrowed,
        c_rejected_header_paths: &c_rej,
        cpp_rejected_header_paths: &cpp_rej,
        kt_rejected_paths: &kt_rej,
        kt_colocated_java_paths: &kt_java,
        swift_rejected_paths: &sw_rej,
    });
    drop(head_sources_borrowed);
    drop(head_blobs);
    let w_head_sig_hex = hex_encode_slice(&w_head_sig);
    if w_head_sig_hex != manifest_dirty_sig_hex {
        return Err(GraphFreshnessState::Stale(
            StaleReason::BaseNotCleanHeadOrConfigMismatch,
        ));
    }

    // 3. Two-phase dirty overlay admission strictly from captured live_snap.sources (`RC-FINAL-02`, ZERO post-decision disk reads):
    // Phase 3a validates op counts, per-file sizes, and aggregate bytes on borrowed `&[u8]` slices BEFORE cloning any `Vec<u8>`.
    enum PlannedDirtyOp<'a> {
        Renamed { old_rel: &'a str, new_rel: &'a str, new_bytes: &'a [u8] },
        Modified { rel: &'a str, new_bytes: &'a [u8] },
        Added { rel: &'a str, new_bytes: &'a [u8] },
        Deleted { rel: &'a str },
    }

    struct BorrowedDirtyPlanner<'a> {
        budgets: &'a OverlayBudgets,
        op_paths: BTreeSet<&'a str>,
        upsert_count: usize,
        agg_bytes: usize,
    }

    impl<'a> BorrowedDirtyPlanner<'a> {
        fn record_upsert(&mut self, rel: &'a str, bytes: &'a [u8]) -> Result<(), GraphFreshnessState> {
            if bytes.len() > self.budgets.max_single_file_bytes {
                return Err(GraphFreshnessState::Stale(
                    StaleReason::DirtyDeltaExceedsOverlayBound {
                        actual: bytes.len(),
                        limit: self.budgets.max_single_file_bytes,
                        detail: "max_single_file_bytes".to_string(),
                    },
                ));
            }
            self.op_paths.insert(rel);
            if self.op_paths.len() > self.budgets.max_dirty_ops {
                return Err(GraphFreshnessState::Stale(
                    StaleReason::DirtyDeltaExceedsOverlayBound {
                        actual: self.op_paths.len(),
                        limit: self.budgets.max_dirty_ops,
                        detail: "max_dirty_ops".to_string(),
                    },
                ));
            }
            self.upsert_count = self.upsert_count.saturating_add(1);
            if self.upsert_count > self.budgets.max_overlay_files
                || self.op_paths.len() > self.budgets.max_overlay_files * 2
            {
                return Err(GraphFreshnessState::Stale(
                    StaleReason::DirtyDeltaExceedsOverlayBound {
                        actual: self.upsert_count.max(self.op_paths.len()),
                        limit: self.budgets.max_overlay_files,
                        detail: "max_overlay_files".to_string(),
                    },
                ));
            }
            self.agg_bytes = self.agg_bytes.saturating_add(bytes.len());
            if self.agg_bytes > self.budgets.max_aggregate_delta_source_bytes {
                return Err(GraphFreshnessState::Stale(
                    StaleReason::DirtyDeltaExceedsOverlayBound {
                        actual: self.agg_bytes,
                        limit: self.budgets.max_aggregate_delta_source_bytes,
                        detail: "max_aggregate_delta_source_bytes".to_string(),
                    },
                ));
            }
            Ok(())
        }

        fn record_delete(&mut self, rel: &'a str) -> Result<(), GraphFreshnessState> {
            self.op_paths.insert(rel);
            if self.op_paths.len() > self.budgets.max_dirty_ops {
                return Err(GraphFreshnessState::Stale(
                    StaleReason::DirtyDeltaExceedsOverlayBound {
                        actual: self.op_paths.len(),
                        limit: self.budgets.max_dirty_ops,
                        detail: "max_dirty_ops".to_string(),
                    },
                ));
            }
            if self.op_paths.len() > self.budgets.max_overlay_files * 2 {
                return Err(GraphFreshnessState::Stale(
                    StaleReason::DirtyDeltaExceedsOverlayBound {
                        actual: self.op_paths.len(),
                        limit: self.budgets.max_overlay_files,
                        detail: "max_overlay_files".to_string(),
                    },
                ));
            }
            Ok(())
        }
    }

    let mut planned: Vec<PlannedDirtyOp<'_>> = Vec::new();
    let mut planner = BorrowedDirtyPlanner {
        budgets: &policy.overlay_budgets,
        op_paths: BTreeSet::new(),
        upsert_count: 0,
        agg_bytes: 0,
    };
    let mut admitted_delta_paths = BTreeSet::new();
    let mut unsupported_or_rejected = BTreeSet::new();
    let mut handled_rename_olds = BTreeSet::new();

    for (new_p, old_p) in &rename_pairs {
        handled_rename_olds.insert(old_p.as_str());
        match live_snap.sources.get(new_p) {
            Some(bytes) if std::str::from_utf8(bytes).is_ok() => {
                planner.record_delete(old_p.as_str())?;
                planner.record_upsert(new_p.as_str(), bytes.as_slice())?;
                admitted_delta_paths.insert(new_p.clone());
                planned.push(PlannedDirtyOp::Renamed {
                    old_rel: old_p.as_str(),
                    new_rel: new_p.as_str(),
                    new_bytes: bytes.as_slice(),
                });
            }
            _ => {
                unsupported_or_rejected.insert(new_p.clone());
                planner.record_delete(old_p.as_str())?;
                planner.record_delete(new_p.as_str())?;
                planned.push(PlannedDirtyOp::Deleted { rel: old_p.as_str() });
                planned.push(PlannedDirtyOp::Deleted { rel: new_p.as_str() });
            }
        }
    }

    for p in &dirty_paths {
        if handled_rename_olds.contains(p.as_str()) || rename_pairs.contains_key(p) {
            continue;
        }
        let in_head = head_meta.contains_key(p);
        match live_snap.sources.get(p) {
            Some(bytes) if std::str::from_utf8(bytes).is_ok() => {
                planner.record_upsert(p.as_str(), bytes.as_slice())?;
                admitted_delta_paths.insert(p.clone());
                if in_head {
                    planned.push(PlannedDirtyOp::Modified {
                        rel: p.as_str(),
                        new_bytes: bytes.as_slice(),
                    });
                } else {
                    planned.push(PlannedDirtyOp::Added {
                        rel: p.as_str(),
                        new_bytes: bytes.as_slice(),
                    });
                }
            }
            _ => {
                // File was deleted OR turned invalid UTF-8 / unsupported / rejected on disk: shadow in base!
                if root.join(p).exists() {
                    unsupported_or_rejected.insert(p.clone());
                }
                if in_head {
                    planner.record_delete(p.as_str())?;
                    planned.push(PlannedDirtyOp::Deleted { rel: p.as_str() });
                }
            }
        }
    }

    // Phase 3b: Budget checks passed on borrowed slices; now allocate DirtyFileChange buffers.
    let mut changes = Vec::with_capacity(planned.len());
    for op in planned {
        match op {
            PlannedDirtyOp::Renamed {
                old_rel,
                new_rel,
                new_bytes,
            } => changes.push(DirtyFileChange::Renamed {
                old_rel_path: old_rel.to_string(),
                new_rel_path: new_rel.to_string(),
                new_bytes: new_bytes.to_vec(),
            }),
            PlannedDirtyOp::Modified { rel, new_bytes } => changes.push(DirtyFileChange::Modified {
                rel_path: rel.to_string(),
                new_bytes: new_bytes.to_vec(),
            }),
            PlannedDirtyOp::Added { rel, new_bytes } => changes.push(DirtyFileChange::Added {
                rel_path: rel.to_string(),
                new_bytes: new_bytes.to_vec(),
            }),
            PlannedDirtyOp::Deleted { rel } => changes.push(DirtyFileChange::Deleted {
                rel_path: rel.to_string(),
            }),
        }
    }

    let dirty_changes = DirtyChangeSet::from_changes(changes, &policy.overlay_budgets).map_err(|e| {
        match e {
            priornoesis_graph::DeltaViewError::BudgetExceeded {
                resource,
                actual,
                limit,
            } => GraphFreshnessState::Stale(StaleReason::DirtyDeltaExceedsOverlayBound {
                actual,
                limit,
                detail: resource.to_string(),
            }),
            other => GraphFreshnessState::FreshnessUnavailable(
                UnavailableReason::OverlayBuildFailed(other.to_string()),
            ),
        }
    })?;

    Ok(DirtyPlan {
        dirty_changes,
        admitted_delta_paths,
        unsupported_or_rejected_dirty_paths: unsupported_or_rejected,
        captured_manifests: live_snap.manifests.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::{FreshnessPolicy, OpenViewMode};

    #[test]
    fn r4_freshness_policy_defaults_to_mmap_while_preserving_owned() {
        let default_policy = FreshnessPolicy::default();
        assert_eq!(default_policy.open_mode, OpenViewMode::Mmap);
        default_policy.validate().unwrap();

        let owned_policy = FreshnessPolicy {
            open_mode: OpenViewMode::Owned,
            ..Default::default()
        };
        assert_eq!(owned_policy.open_mode, OpenViewMode::Owned);
        owned_policy.validate().unwrap();
    }
}
