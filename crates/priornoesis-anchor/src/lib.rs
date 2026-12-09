pub mod capsule;
pub mod meter;
pub mod shadow;
pub mod store;
pub mod transcript;

pub use capsule::{
    audit_capsule, format_drift_banner, format_drift_banner_checked,
    format_drift_banner_with_knowledge, infer_default_pins, render_capsule_markdown,
    render_capsule_markdown_with_knowledge, validate_and_render_capsule, verify_pins,
    AnchorCapsule, AuditFieldKnowledge, AuditResult, RenderProvenance, SnapshotFieldKnowledge,
    CURRENT_RENDER_VERSION,
};
pub use meter::{
    evaluate_pre_invocation_nudge, next_nudge_delta, AdaptiveMeterState, NudgeDecision,
};
pub use shadow::{
    extract_accessed_file_paths, extract_tool_name_and_args, extract_tool_output_chars,
    has_shadow_state, has_shadow_state_for_scope, render_shadow_capsule,
    render_shadow_capsule_checked, update_shadow_and_check_milestone, ShadowState,
};
pub use store::{
    authorize_record_read, claim_capsule_into_scope, claim_capsule_into_scope_v2,
    clear_capsule_and_shadow, commit_capsule_emitted_cas, commit_shadow_emitted_cas,
    decode_audit_compat, decode_git_snapshot_compat, list_capsules, list_capsules_authorized,
    list_capsules_authorized_with_diagnostics, load_capsule_by_id_authorized,
    load_capsule_by_id_or_key, load_capsule_by_scope_checked, load_meter, load_shadow_state,
    mark_capsule_needs_reinject, mark_shadow_needs_reinject_atomic, persist_validated_capsule,
    persist_validated_capsule_v2, persist_validated_capsule_with_resolver, resolve_anchor_lookup,
    resolve_effective_capsule, save_meter, save_shadow_state, update_meter_atomic,
    update_shadow_observations_atomic, AnchorLoadError, AnchorLookupResult, CallerBoundary,
    CapsuleListResult, ClaimOptions, ClaimOutcome, ClaimResult, PersistOptions, ResolveMeta,
    StoredCapsuleRecord, UnreadableCapsuleEntry,
};
pub use transcript::{
    anchor_meter_to_observation, detect_live_transcript_bytes,
    evaluate_generic_transcript_measurement, measure_transcript_for_meter,
    measure_transcript_for_meter_detailed, observe_live_transcript, scan_antigravity_transcript,
    select_transcript_parser, transcript_delta_bytes, transcript_delta_tokens,
    transcript_delta_tokens_checked, TranscriptAvailability, TranscriptMeasureReport,
    TranscriptMeasurementState, TranscriptObservation, TranscriptParserKind, TranscriptScanResult,
};

use thiserror::Error;

pub const MAX_CAPSULE_CHARS: usize = 2200;
pub const MAX_EVICTED_ITEM_CHARS: usize = 160;
pub const AUTO_EXPIRE_SECONDS: u64 = 18 * 3600;
pub const AUDIT_THRESHOLDS: (f64, f64, f64) = (0.35, 0.35, 0.30);
pub const SOFT_BLOAT_TOKEN_BUDGET: i64 = 38_000;
pub const SINGLE_TOOL_FLOOD_TOKENS: i64 = 8_000;
pub const NUDGE_COOLDOWN_SECONDS: f64 = 90.0;

#[derive(Debug, Error)]
pub enum AnchorError {
    #[error("{0}")]
    InvalidSchema(String),
    #[error("{0}")]
    PinVerificationFailed(String),
    #[error("{0}")]
    QualityRejected(String),
    #[error("anchor scope collision: {0}")]
    ScopeCollision(String),
    #[error("anchor checkpoint not found: {0}")]
    NotFound(String),
    #[error("anchor lookup ambiguous: {0}")]
    Ambiguous(String),
    #[error("anchor storage unavailable: {0}")]
    Unavailable(String),
    #[error("anchor access denied: {0}")]
    Unauthorized(String),
    #[error("anchor destination already exists: {0}")]
    DestinationExists(String),
    #[error("anchor generation mismatch: {0}")]
    GenerationMismatch(String),
    #[error("legacy recovery restricted to unbound CLI inspection: {0}")]
    LegacyRecoveryRestricted(String),
    #[error("storage error: {0}")]
    Storage(#[from] priornoesis_storage::StorageError),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}
