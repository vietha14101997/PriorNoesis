pub mod capsule;
pub mod meter;
pub mod shadow;
pub mod store;
pub mod transcript;

pub use capsule::{
    audit_capsule, format_drift_banner, infer_default_pins, validate_and_render_capsule,
    verify_pins, AnchorCapsule, AuditResult,
};
pub use meter::{
    evaluate_pre_invocation_nudge, next_nudge_delta, AdaptiveMeterState, NudgeDecision,
};
pub use shadow::{
    extract_accessed_file_paths, extract_tool_name_and_args, extract_tool_output_chars,
    has_shadow_state, render_shadow_capsule, update_shadow_and_check_milestone, ShadowState,
};
pub use store::{
    clear_capsule_and_shadow, load_meter, persist_validated_capsule, resolve_effective_capsule,
    save_meter, save_shadow_state, load_shadow_state, StoredCapsuleRecord,
};
pub use transcript::{detect_live_transcript_bytes, scan_antigravity_transcript, TranscriptScanResult};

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
    #[error("storage error: {0}")]
    Storage(#[from] jev_storage::StorageError),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}
