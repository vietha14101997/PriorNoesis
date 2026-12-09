pub mod linter;
pub mod readers;

pub use linter::{lint_questions, LintIssue, LintReport};
pub use readers::{
    extract_questions_map, find_refusals, format_decide_compact, noul_band, read_box,
    read_choice, read_choice_validated, read_noul, read_score, read_score_validated,
    validate_and_sanitize_response, validate_response, BoxAnswer, ChoiceAnswer,
    ResponseValidationError, SanitizedResponse, ScoreAnswer,
};

use priornoesis_core::ExitCode;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrimitiveKind {
    Noul,
    Choice,
    Score,
    Box,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NoulBand {
    Yes,
    No,
    Unsure,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationMode {
    Strict,
    Warn,
    Off,
}

#[derive(Debug, Error)]
pub enum JudgmentError {
    #[error("{0}")]
    KeyMissing(String),
    #[error("{0}")]
    KeyUnavailable(String),
    #[error("{0}")]
    RateLimited(String),
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    TransientError(String),
    #[error("{0}")]
    PolicyBlocked(String),
}

impl JudgmentError {
    pub fn exit_code(&self) -> ExitCode {
        match self {
            Self::KeyMissing(_) => ExitCode::KeyMissing,
            Self::KeyUnavailable(_) => ExitCode::KeyUnavailable,
            Self::RateLimited(_) => ExitCode::RateLimited,
            Self::BadRequest(_) => ExitCode::BadRequest,
            Self::TransientError(_) => ExitCode::TransientError,
            Self::PolicyBlocked(_) => ExitCode::PolicyBlocked,
        }
    }

    pub fn error_code(&self) -> &'static str {
        match self {
            Self::KeyMissing(_) => "KEY_MISSING",
            Self::KeyUnavailable(_) => "KEY_UNAVAILABLE",
            Self::RateLimited(_) => "RATE_LIMITED",
            Self::BadRequest(_) => "BAD_REQUEST",
            Self::TransientError(_) => "TRANSIENT_ERROR",
            Self::PolicyBlocked(_) => "POLICY_BLOCKED",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionRequest {
    pub state: Value,
    pub questions: Map<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assets: Option<Value>,
    #[serde(default)]
    pub long_context: bool,
    #[serde(default)]
    pub repo_paths: Vec<std::path::PathBuf>,
    #[serde(default)]
    pub data_classes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionResponse {
    pub raw: Value,
}

impl DecisionResponse {
    pub fn from_value(raw: Value) -> Self {
        Self { raw }
    }

    pub fn as_value(&self) -> &Value {
        &self.raw
    }
}

/// Telemetry and accounting metrics captured per logical `DecisionBackend::decide` call (`L5-RC05`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionExecutionMetrics {
    pub logical_backend_calls: u64,
    pub cache_hit: bool,
    pub http_attempts_executed: u32,
    pub retries_executed: u32,
    pub per_attempt_timeout_ms: u64,
    pub aggregate_deadline_ms: u64,
    pub deadline_exceeded: bool,
    pub cumulative_outbound_bytes: u64,
    pub cumulative_response_bytes: u64,
    pub cumulative_input_tokens: u64,
    pub cumulative_output_tokens: u64,
    pub cumulative_cost_nano_usd: i64,
    pub held_unknown_nano_usd: i64,
    pub has_unknown_billing_holdback: bool,
}

/// Shared trait decoupling `jev-memory`, `jev-anchor`, `jev-locate` from `jev-client` (ADR-006).
pub trait DecisionBackend: Send + Sync {
    fn decide(&self, req: &DecisionRequest) -> Result<DecisionResponse, JudgmentError>;

    /// Execute a judgment call with a caller-supplied pre-attempt hook invoked before dispatch
    /// and before every retry attempt.
    fn decide_with_attempt_hook(
        &self,
        req: &DecisionRequest,
        pre_attempt: &dyn Fn(usize) -> Result<(), JudgmentError>,
    ) -> Result<DecisionResponse, JudgmentError> {
        pre_attempt(0)?;
        self.decide(req)
    }

    /// Whether this backend can perform real network/HTTP dispatch.
    fn is_network_capable(&self) -> bool {
        false
    }

    /// Optional per-call execution/billing metrics from the most recent `decide` invocation.
    fn last_execution_metrics(&self) -> Option<DecisionExecutionMetrics> {
        None
    }
}

/// Zero-network offline backend that always fails closed with `PolicyBlocked`.
pub struct OfflineBackend;

impl DecisionBackend for OfflineBackend {
    fn decide(&self, _req: &DecisionRequest) -> Result<DecisionResponse, JudgmentError> {
        Err(JudgmentError::PolicyBlocked(
            "JEV network calls disabled in offline mode.".to_string(),
        ))
    }
}
