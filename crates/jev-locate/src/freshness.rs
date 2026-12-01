#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
use jev_core::git::{derive_worktree_id, read_git_head_oid_bytes, GitHeadOidResult};
#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
use jev_graph::compile_dirty_overlay;
#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
use jev_graph::scanner::{
    classify_workspace_entry_bytes, compute_dirty_sig_v2_from_inputs, is_manifest_file_name_for_mask,
    is_path_excluded_by_scanner_dirs, scan_workspace_worktree_digest_only,
    scan_workspace_worktree_with_options, ScanHooks, ScanOptions, ScannerEntryClassification,
    WorktreeSigV2Inputs, RESOLUTION_PROFILE_ID_V1,
};
use jev_graph::scanner::enabled_implemented_langs_mask;
use jev_graph::{
    compute_external_base_content_binding, compute_provenance_seal_hex, BasePlusDeltaView,
    DeltaViewProvenance, GraphIndexView, MmapCsrView, OwnedCsrView, TopologyCompleteness,
};
#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
use jev_graph::{CURRENT_ABI_FLAGS, CURRENT_BUILDER_SEMANTICS_VER, JEVIDX_FORMAT_VERSION};
#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
use jev_graph::{DirtyChangeSet, DirtyFileChange, GraphOpenError};
use jev_graph::OverlayBudgets;
#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
use jev_storage::{GraphManifest, GraphWorktreeLayout, WorktreeDirHandle};
use serde::{Deserialize, Serialize};
#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
use std::collections::{BTreeMap, BTreeSet};
#[cfg(not(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
)))]
use std::collections::BTreeSet;
#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
use std::fs;
use std::path::Path;
#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
use std::process::Command;
use thiserror::Error;

pub const DEFAULT_MAX_OBSERVED_WORKTREE_FILES: usize = 50_000;
pub const DEFAULT_MAX_OBSERVED_SOURCE_BYTES: usize = 256 * 1024 * 1024;
pub const DEFAULT_MAX_REVALIDATION_RETRIES: usize = 2;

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
}

impl Default for FreshnessPolicy {
    fn default() -> Self {
        Self {
            open_mode: OpenViewMode::Owned,
            allow_dirty_overlay: true,
            overlay_budgets: OverlayBudgets::default(),
            max_observed_worktree_files: DEFAULT_MAX_OBSERVED_WORKTREE_FILES,
            max_observed_source_bytes: DEFAULT_MAX_OBSERVED_SOURCE_BYTES,
            max_revalidation_retries: DEFAULT_MAX_REVALIDATION_RETRIES,
        }
    }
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

/// View-bound cryptographic provenance context produced by Stage 0 or verified view constructors (ER-L2-03).
/// Fields are strictly private so callers cannot fabricate dirty attribution or cross-view claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarvestProvenanceContext {
    effective_view_generation_id: String,
    base_snapshot_generation_id: String,
    base_payload_binding_hex: String,
    dirty_change_set_digest_hex: String,
    admitted_delta_paths: BTreeSet<String>,
    shadowed_base_paths: BTreeSet<String>,
    unsupported_or_rejected_dirty_paths: BTreeSet<String>,
    topology_completeness: TopologyCompleteness,
    freshness_state_kind: FreshnessStateKind,
    provenance_seal_hex: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProvenanceBindingError {
    #[error("provenance cryptographic seal verification failed (tampered context)")]
    IntegrityViolation,
    #[error("provenance view generation '{prov_gen}' != active view generation '{view_gen}'")]
    GenerationMismatch { prov_gen: String, view_gen: String },
    #[error("provenance path sets are inconsistent: {0}")]
    InconsistentPathSets(String),
}

impl HarvestProvenanceContext {
    fn freshness_tag(kind: FreshnessStateKind) -> &'static str {
        match kind {
            FreshnessStateKind::UsableFresh => "usable_fresh",
            FreshnessStateKind::UsableWithDirtyOverlay => "usable_with_dirty_overlay",
            FreshnessStateKind::Stale => "stale",
            FreshnessStateKind::Missing => "missing",
            FreshnessStateKind::Incompatible => "incompatible",
            FreshnessStateKind::Unsupported => "unsupported",
            FreshnessStateKind::FreshnessUnavailable => "freshness_unavailable",
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_sealed(
        effective_view_generation_id: String,
        base_snapshot_generation_id: String,
        base_payload_binding_hex: String,
        dirty_change_set_digest_hex: String,
        admitted_delta_paths: BTreeSet<String>,
        shadowed_base_paths: BTreeSet<String>,
        unsupported_or_rejected_dirty_paths: BTreeSet<String>,
        topology_completeness: TopologyCompleteness,
        freshness_state_kind: FreshnessStateKind,
    ) -> Self {
        let seal = compute_provenance_seal_hex(
            &effective_view_generation_id,
            &base_snapshot_generation_id,
            &base_payload_binding_hex,
            &dirty_change_set_digest_hex,
            &admitted_delta_paths,
            &shadowed_base_paths,
            &unsupported_or_rejected_dirty_paths,
            Self::freshness_tag(freshness_state_kind),
        );
        Self {
            effective_view_generation_id,
            base_snapshot_generation_id,
            base_payload_binding_hex,
            dirty_change_set_digest_hex,
            admitted_delta_paths,
            shadowed_base_paths,
            unsupported_or_rejected_dirty_paths,
            topology_completeness,
            freshness_state_kind,
            provenance_seal_hex: seal,
        }
    }

    pub fn for_base_plus_delta<B: GraphIndexView, D: GraphIndexView>(
        view: &BasePlusDeltaView<B, D>,
        freshness_state_kind: FreshnessStateKind,
    ) -> Self {
        let DeltaViewProvenance {
            effective_generation_id,
            base_generation_id,
            base_payload_binding_hex,
            dirty_change_set_digest_hex,
            admitted_delta_paths,
            shadowed_base_paths,
            unsupported_or_rejected_dirty_paths,
            topology_completeness,
        } = view.provenance();
        Self::build_sealed(
            effective_generation_id,
            base_generation_id,
            base_payload_binding_hex,
            dirty_change_set_digest_hex,
            admitted_delta_paths,
            shadowed_base_paths,
            unsupported_or_rejected_dirty_paths,
            topology_completeness,
            freshness_state_kind,
        )
    }

    pub fn for_clean_mmap(view: &MmapCsrView) -> Self {
        let gen_id = view.generation_id().to_string();
        let payload_hex = hex_encode_slice(&view.header().payload_blake3);
        Self::build_sealed(
            gen_id.clone(),
            gen_id,
            payload_hex,
            String::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            TopologyCompleteness::CompleteCleanSnapshot,
            FreshnessStateKind::UsableFresh,
        )
    }

    pub fn for_clean_owned(view: &OwnedCsrView) -> Self {
        let gen_id = view.generation_id().to_string();
        let payload_hex = hex_encode_slice(&view.header().payload_blake3);
        Self::build_sealed(
            gen_id.clone(),
            gen_id,
            payload_hex,
            String::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            TopologyCompleteness::CompleteCleanSnapshot,
            FreshnessStateKind::UsableFresh,
        )
    }

    /// Controlled constructor for clean external `GraphIndexView` instances (never permits forged dirty paths).
    pub fn for_clean_external_view(view: &dyn GraphIndexView) -> Self {
        let gen_id = view.generation_id().to_string();
        let payload_hex = compute_external_base_content_binding(view);
        Self::build_sealed(
            gen_id.clone(),
            gen_id,
            payload_hex,
            String::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            TopologyCompleteness::CompleteCleanSnapshot,
            FreshnessStateKind::UsableFresh,
        )
    }

    pub fn verify_binding(&self, view: &dyn GraphIndexView) -> Result<(), ProvenanceBindingError> {
        let expected_seal = compute_provenance_seal_hex(
            &self.effective_view_generation_id,
            &self.base_snapshot_generation_id,
            &self.base_payload_binding_hex,
            &self.dirty_change_set_digest_hex,
            &self.admitted_delta_paths,
            &self.shadowed_base_paths,
            &self.unsupported_or_rejected_dirty_paths,
            Self::freshness_tag(self.freshness_state_kind),
        );
        if self.provenance_seal_hex != expected_seal {
            return Err(ProvenanceBindingError::IntegrityViolation);
        }
        if self.effective_view_generation_id != view.generation_id() {
            return Err(ProvenanceBindingError::GenerationMismatch {
                prov_gen: self.effective_view_generation_id.clone(),
                view_gen: view.generation_id().to_string(),
            });
        }
        if !self
            .admitted_delta_paths
            .is_disjoint(&self.unsupported_or_rejected_dirty_paths)
        {
            return Err(ProvenanceBindingError::InconsistentPathSets(
                "admitted_delta_paths overlaps unsupported_or_rejected_dirty_paths".to_string(),
            ));
        }
        if !self.admitted_delta_paths.is_subset(&self.shadowed_base_paths) {
            return Err(ProvenanceBindingError::InconsistentPathSets(
                "admitted_delta_paths must be subset of shadowed_base_paths".to_string(),
            ));
        }
        Ok(())
    }

    pub fn effective_view_generation_id(&self) -> &str {
        &self.effective_view_generation_id
    }

    pub fn base_snapshot_generation_id(&self) -> &str {
        &self.base_snapshot_generation_id
    }

    pub fn base_payload_binding_hex(&self) -> &str {
        &self.base_payload_binding_hex
    }

    pub fn dirty_change_set_digest_hex(&self) -> &str {
        &self.dirty_change_set_digest_hex
    }

    pub fn admitted_delta_paths(&self) -> &BTreeSet<String> {
        &self.admitted_delta_paths
    }

    pub fn shadowed_base_paths(&self) -> &BTreeSet<String> {
        &self.shadowed_base_paths
    }

    pub fn unsupported_or_rejected_dirty_paths(&self) -> &BTreeSet<String> {
        &self.unsupported_or_rejected_dirty_paths
    }

    pub fn topology_completeness(&self) -> &TopologyCompleteness {
        &self.topology_completeness
    }

    pub fn freshness_state_kind(&self) -> FreshnessStateKind {
        self.freshness_state_kind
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

pub struct Stage0Session {
    pub state: GraphFreshnessState,
    pub worktree_id: String,
    pub base_identity: Option<SnapshotIdentity>,
    pub live_git_head: Option<String>,
    active_view: Option<Stage0ActiveView>,
    provenance: Option<HarvestProvenanceContext>,
}

impl Stage0Session {
    pub fn active_view(&self) -> Option<&dyn GraphIndexView> {
        self.active_view.as_ref().map(Stage0ActiveView::as_view)
    }

    pub fn provenance(&self) -> Option<&HarvestProvenanceContext> {
        self.provenance.as_ref()
    }

    pub fn view_and_provenance(&self) -> Option<(&dyn GraphIndexView, &HarvestProvenanceContext)> {
        match (&self.active_view, &self.provenance) {
            (Some(v), Some(p)) => Some((v.as_view(), p)),
            _ => None,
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
        provenance: None,
    }
}

/// Read-only Stage 0 freshness evaluator & coherent snapshot/overlay opener (OD-L2-STALE-BEHAVIOR / RC-L2-01).
pub fn evaluate_freshness_and_open(
    root: &Path,
    graphs_root: &Path,
    policy: &FreshnessPolicy,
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

    evaluate_unix_with_adapters(root, graphs_root, policy, langs_mask)
}

#[cfg(not(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
)))]
fn evaluate_unix_with_adapters(
    _root: &Path,
    _graphs_root: &Path,
    _policy: &FreshnessPolicy,
    _langs_mask: u32,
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
fn evaluate_unix_with_adapters(
    root: &Path,
    graphs_root: &Path,
    policy: &FreshnessPolicy,
    langs_mask: u32,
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

    let scan_opts = ScanOptions {
        enabled_langs_mask: langs_mask,
        resolution_profile_id: RESOLUTION_PROFILE_ID_V1,
    };

    for attempt in 0..=policy.max_revalidation_retries {
        let live_snap = match scan_workspace_worktree_with_options(root, &ScanHooks::default(), scan_opts) {
            Ok(s) => s,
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

        if live_snap.sources.len() > policy.max_observed_worktree_files {
            return non_usable_session(
                GraphFreshnessState::FreshnessUnavailable(UnavailableReason::ObservationBudgetExceeded {
                    resource: "max_observed_worktree_files".to_string(),
                    actual: live_snap.sources.len(),
                    limit: policy.max_observed_worktree_files,
                }),
                worktree_id,
                None,
                live_head_hex,
            );
        }
        let total_src_bytes: usize = live_snap.sources.values().map(Vec::len).sum();
        if total_src_bytes > policy.max_observed_source_bytes {
            return non_usable_session(
                GraphFreshnessState::FreshnessUnavailable(UnavailableReason::ObservationBudgetExceeded {
                    resource: "max_observed_source_bytes".to_string(),
                    actual: total_src_bytes,
                    limit: policy.max_observed_source_bytes,
                }),
                worktree_id,
                None,
                live_head_hex,
            );
        }

        let (layout, wt_handle) = match open_worktree_handle(graphs_root, &worktree_id) {
            Ok(pair) => pair,
            Err(sess) => return *sess,
        };

        let (manifest, opened_base) =
            match open_manifest_and_snapshot_coherently(&layout, &wt_handle, policy.open_mode, &worktree_id, &live_head_hex, langs_mask) {
                Ok(pair) => pair,
                Err(sess) => return *sess,
            };

        let base_ident = SnapshotIdentity {
            worktree_id: worktree_id.clone(),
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

        let live_dirty_sig_hex = hex_encode_slice(&live_snap.digest.dirty_sig);
        let live_head_cmp = live_head_hex.as_deref().unwrap_or("");

        // Precedence 5: UsableFresh (exact live-state equality!)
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
                            check_dirty_boundary_hazards(root, &entries, &live_snap, langs_mask)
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
            let (active, prov) = match opened_base {
                OpenedBase::Mmap(m) => {
                    let p = HarvestProvenanceContext::for_clean_mmap(&m);
                    (Stage0ActiveView::BaseMmap(m), p)
                }
                OpenedBase::Owned(o) => {
                    let p = HarvestProvenanceContext::for_clean_owned(&o);
                    (Stage0ActiveView::BaseOwned(o), p)
                }
            };
            return Stage0Session {
                state: GraphFreshnessState::UsableFresh {
                    exact_live_state_match: true,
                    git_worktree_clean: git_clean,
                },
                worktree_id,
                base_identity: Some(base_ident),
                live_git_head: live_head_hex,
                active_view: Some(active),
                provenance: Some(prov),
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

                // Bounded post-check revalidation (RC-L2-01)
                let post_digest = match scan_workspace_worktree_digest_only(root, &ScanHooks::default(), scan_opts) {
                    Ok(d) => d,
                    Err(e) => {
                        return non_usable_session(
                            GraphFreshnessState::FreshnessUnavailable(UnavailableReason::WorktreeScanFailed(e.to_string())),
                            worktree_id,
                            Some(base_ident),
                            live_head_hex,
                        );
                    }
                };
                let post_head_ok = read_git_head_oid_bytes(root)
                    .map(|g| g.to_header_fields() == (live_git_oid_len, live_git_head_oid))
                    .unwrap_or(false);
                let post_gen_ok = wt_handle
                    .read_manifest()
                    .ok()
                    .flatten()
                    .is_some_and(|m| m.generation_id == manifest.generation_id);

                if post_digest != live_snap.digest || !post_head_ok || !post_gen_ok {
                    if attempt == policy.max_revalidation_retries {
                        return non_usable_session(
                            GraphFreshnessState::FreshnessUnavailable(
                                UnavailableReason::ConcurrentWorktreeChange(
                                    "worktree or published generation mutated during freshness evaluation".to_string(),
                                ),
                            ),
                            worktree_id,
                            Some(base_ident),
                            live_head_hex,
                        );
                    }
                    continue;
                }

                let shadowed = dirty_changes.shadowed_paths().clone();
                let digest_hex = dirty_changes.change_set_digest_hex().to_string();
                let state = GraphFreshnessState::UsableWithDirtyOverlay {
                    admitted_delta_paths: admitted_delta_paths.clone(),
                    shadowed_base_paths: shadowed.clone(),
                    unsupported_or_rejected_dirty_paths: unsupported_or_rejected_dirty_paths.clone(),
                    dirty_change_set_digest_hex: digest_hex.clone(),
                };
                let (active, prov) = match opened_base {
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
                        let p = HarvestProvenanceContext::for_base_plus_delta(&composed, state.kind());
                        (Stage0ActiveView::OverlayMmap(composed), p)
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
                        let p = HarvestProvenanceContext::for_base_plus_delta(&composed, state.kind());
                        (Stage0ActiveView::OverlayOwned(composed), p)
                    }
                };
                return Stage0Session {
                    state,
                    worktree_id,
                    base_identity: Some(base_ident),
                    live_git_head: live_head_hex,
                    active_view: Some(active),
                    provenance: Some(prov),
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
        Err(jev_storage::StorageError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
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
) -> Result<(GraphManifest, OpenedBase), Box<Stage0Session>> {
    let manifest = match wt_handle.read_manifest() {
        Ok(Some(m)) => m,
        Ok(None) => {
            return Err(Box::new(non_usable_session(
                GraphFreshnessState::Missing(MissingReason::ManifestAbsent),
                worktree_id.to_string(),
                None,
                live_head_hex.clone(),
            )));
        }
        Err(e) => {
            return Err(Box::new(non_usable_session(
                GraphFreshnessState::Incompatible(IncompatibleReason::MalformedManifest(e.to_string())),
                worktree_id.to_string(),
                None,
                live_head_hex.clone(),
            )));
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
        return Err(Box::new(non_usable_session(
            GraphFreshnessState::Incompatible(IncompatibleReason::ManifestSchemaMismatch {
                found: manifest.schema_version,
                expected: 1,
            }),
            worktree_id.to_string(),
            Some(base_ident),
            live_head_hex.clone(),
        )));
    }
    if manifest.format_version != JEVIDX_FORMAT_VERSION || manifest.abi_flags != CURRENT_ABI_FLAGS {
        return Err(Box::new(non_usable_session(
            GraphFreshnessState::Incompatible(IncompatibleReason::FormatOrAbiMismatch {
                format_version: manifest.format_version,
                abi_flags: manifest.abi_flags,
            }),
            worktree_id.to_string(),
            Some(base_ident),
            live_head_hex.clone(),
        )));
    }
    if manifest.builder_semantics_ver != CURRENT_BUILDER_SEMANTICS_VER {
        return Err(Box::new(non_usable_session(
            GraphFreshnessState::Incompatible(IncompatibleReason::BuilderSemanticsMismatch {
                found: manifest.builder_semantics_ver,
                expected: CURRENT_BUILDER_SEMANTICS_VER,
            }),
            worktree_id.to_string(),
            Some(base_ident),
            live_head_hex.clone(),
        )));
    }

    let snap_res = match mode {
        OpenViewMode::Owned => OwnedCsrView::open_latest(layout).map(OpenedBase::Owned),
        OpenViewMode::Mmap => unsafe { MmapCsrView::open_latest(layout) }.map(OpenedBase::Mmap),
    };
    match snap_res {
        Ok(view) => Ok((manifest, view)),
        Err(GraphOpenError::NotPublished) => Err(Box::new(non_usable_session(
            GraphFreshnessState::Missing(MissingReason::ManifestAbsent),
            worktree_id.to_string(),
            None,
            live_head_hex.clone(),
        ))),
        Err(GraphOpenError::GcRaceExhausted { last_path }) => Err(Box::new(non_usable_session(
            GraphFreshnessState::FreshnessUnavailable(UnavailableReason::SnapshotGcRaceExhausted(last_path)),
            worktree_id.to_string(),
            Some(base_ident),
            live_head_hex.clone(),
        ))),
        Err(GraphOpenError::Storage(jev_storage::StorageError::Io(e)))
            if e.kind() == std::io::ErrorKind::NotFound =>
        {
            Err(Box::new(non_usable_session(
                GraphFreshnessState::Missing(MissingReason::SnapshotFileAbsent {
                    snapshot_file: manifest.snapshot_file,
                }),
                worktree_id.to_string(),
                Some(base_ident),
                live_head_hex.clone(),
            )))
        }
        Err(e) => Err(Box::new(non_usable_session(
            GraphFreshnessState::Incompatible(IncompatibleReason::SnapshotValidationFailed(e.to_string())),
            worktree_id.to_string(),
            Some(base_ident),
            live_head_hex.clone(),
        ))),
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
fn read_git_blob_by_oid(root: &Path, oid: &str) -> Result<Vec<u8>, String> {
    let out = Command::new("git")
        .args(["-C", &root.to_string_lossy(), "cat-file", "blob", oid])
        .output()
        .map_err(|e| format!("git cat-file failed: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git cat-file blob {oid} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(out.stdout)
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
    live_snap: &jev_graph::scanner::WorkspaceSourceSnapshot,
    langs_mask: u32,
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
        let disk_path = root.join(p);
        if let Ok(md) = fs::symlink_metadata(&disk_path) {
            if md.file_type().is_symlink() {
                return Err(GraphFreshnessState::Stale(
                    StaleReason::TypeChangeRequiresFullSync {
                        rel_path: p.clone(),
                    },
                ));
            }
            if md.is_dir() && disk_path.join(".git").exists() {
                return Err(GraphFreshnessState::Stale(
                    StaleReason::SubmoduleBoundaryChanged {
                        rel_path: p.clone(),
                    },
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
    live_snap: &jev_graph::scanner::WorkspaceSourceSnapshot,
    langs_mask: u32,
    manifest_dirty_sig_hex: &str,
    live_git_oid_len: u8,
    live_git_head_oid: &[u8; 32],
    policy: &FreshnessPolicy,
) -> Result<DirtyPlan, GraphFreshnessState> {
    // 1. Check conflicts, type changes, symlinks, submodules, and manifest edits FIRST.
    let BoundaryCheckResult {
        dirty_paths,
        rename_pairs,
        head_meta,
    } = check_dirty_boundary_hazards(root, status_entries, live_snap, langs_mask)?;

    // 2. Reconstruct W_head from live_snap + HEAD blobs over dirty_paths
    let mut head_sources = live_snap.sources.clone();
    let head_manifests = live_snap.manifests.clone();
    let mut c_rej = live_snap.c_rejected_header_paths.clone();
    let mut cpp_rej = live_snap.cpp_rejected_header_paths.clone();
    let mut kt_rej = live_snap.kotlin_inventory.rejected_kt_paths.clone();
    let mut kt_java = live_snap.kotlin_inventory.colocated_java_paths.clone();
    let mut sw_rej = live_snap.swift_inventory.rejected_swift_paths.clone();

    for p in &dirty_paths {
        head_sources.remove(p);
        c_rej.remove(p);
        cpp_rej.remove(p);
        kt_rej.remove(p);
        kt_java.remove(p);
        sw_rej.remove(p);

        if let Some(hm) = head_meta.get(p) {
            if hm.kind != "blob" {
                continue;
            }
            let blob = read_git_blob_by_oid(root, &hm.oid).map_err(|e| {
                GraphFreshnessState::FreshnessUnavailable(UnavailableReason::GitStatusFailed(e))
            })?;
            if (langs_mask & jev_graph::scanner::LANG_MASK_KOTLIN) != 0 && p.ends_with(".java") {
                kt_java.insert(p.clone());
            }
            match classify_workspace_entry_bytes(p, &blob, langs_mask) {
                ScannerEntryClassification::AdmittedSource => {
                    head_sources.insert(p.clone(), blob);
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

    let w_head_sig = compute_dirty_sig_v2_from_inputs(&WorktreeSigV2Inputs {
        enabled_langs_mask: langs_mask,
        resolution_profile_id: RESOLUTION_PROFILE_ID_V1,
        git_oid_len: live_git_oid_len,
        git_head_oid: live_git_head_oid,
        manifests: &head_manifests,
        sources: &head_sources,
        c_rejected_header_paths: &c_rej,
        cpp_rejected_header_paths: &cpp_rej,
        kt_rejected_paths: &kt_rej,
        kt_colocated_java_paths: &kt_java,
        swift_rejected_paths: &sw_rej,
    });
    let w_head_sig_hex = hex_encode_slice(&w_head_sig);
    if w_head_sig_hex != manifest_dirty_sig_hex {
        return Err(GraphFreshnessState::Stale(
            StaleReason::BaseNotCleanHeadOrConfigMismatch,
        ));
    }

    // 3. Build DirtyChangeSet strictly from captured live_snap.sources (ZERO post-decision disk reads!)
    let mut changes = Vec::new();
    let mut admitted_delta_paths = BTreeSet::new();
    let mut unsupported_or_rejected = BTreeSet::new();
    let mut handled_rename_olds = BTreeSet::new();

    for (new_p, old_p) in &rename_pairs {
        handled_rename_olds.insert(old_p.clone());
        match live_snap.sources.get(new_p) {
            Some(bytes) if std::str::from_utf8(bytes).is_ok() => {
                admitted_delta_paths.insert(new_p.clone());
                changes.push(DirtyFileChange::Renamed {
                    old_rel_path: old_p.clone(),
                    new_rel_path: new_p.clone(),
                    new_bytes: bytes.clone(),
                });
            }
            _ => {
                unsupported_or_rejected.insert(new_p.clone());
                changes.push(DirtyFileChange::Deleted {
                    rel_path: old_p.clone(),
                });
                changes.push(DirtyFileChange::Deleted {
                    rel_path: new_p.clone(),
                });
            }
        }
    }

    for p in &dirty_paths {
        if handled_rename_olds.contains(p) || rename_pairs.contains_key(p) {
            continue;
        }
        let in_head = head_meta.contains_key(p);
        match live_snap.sources.get(p) {
            Some(bytes) if std::str::from_utf8(bytes).is_ok() => {
                admitted_delta_paths.insert(p.clone());
                if in_head {
                    changes.push(DirtyFileChange::Modified {
                        rel_path: p.clone(),
                        new_bytes: bytes.clone(),
                    });
                } else {
                    changes.push(DirtyFileChange::Added {
                        rel_path: p.clone(),
                        new_bytes: bytes.clone(),
                    });
                }
            }
            _ => {
                // File was deleted OR turned invalid UTF-8 / unsupported / rejected on disk: shadow in base!
                if root.join(p).exists() {
                    unsupported_or_rejected.insert(p.clone());
                }
                if in_head {
                    changes.push(DirtyFileChange::Deleted { rel_path: p.clone() });
                }
            }
        }
    }

    let dirty_changes = DirtyChangeSet::from_changes(changes, &policy.overlay_budgets).map_err(|e| {
        match e {
            jev_graph::DeltaViewError::BudgetExceeded {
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
