pub mod batch;
pub mod breaker;
pub mod budget;
pub mod cache;
pub mod transport;

pub use budget::{BudgetLimits, BudgetManager, ReservationToken};
pub use transport::{
    BoundedTransportError, Clock, ClockAdvancingSleeper, HttpMethod, HttpRequest, HttpResponse,
    HttpTransport, MockClock, MockTransport, RealClock, RealSleeper, RecordingSleeper,
    ReqwestTransport, Sleeper, DEFAULT_MAX_RESPONSE_BODY_BYTES,
};

use priornoesis_core::policy::{evaluate_outbound_policy, evaluate_outbound_policy_with_policy_file, PolicyEvaluation};
use priornoesis_core::secrets::{
    load_key_and_provider, sanitize_error_bounded, sanitize_text, scrub_payload_secrets, SecretApiKey,
};
use priornoesis_core::{estimate_tokens, now_unix_secs};
use priornoesis_judgment::{
    validate_and_sanitize_response, DecisionBackend, DecisionExecutionMetrics, DecisionRequest,
    DecisionResponse, JudgmentError, ValidationMode,
};
use priornoesis_storage::{LockWaitBudget, StorageManager};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const DEFAULT_LOCATE_PER_ATTEMPT_TIMEOUT_MS: u64 = 8_000;
pub const DEFAULT_LOCATE_AGGREGATE_DEADLINE_MS: u64 = 15_000;
pub const HARD_MAX_AGGREGATE_DEADLINE_MS: u64 = 60_000;
pub const DEFAULT_LOCATE_ESTIMATED_REQUEST_NANO_USD: i64 = 25_000_000;

const MAX_RETRY_AFTER_SEC: f64 = 15.0;
const UNAVAILABLE_429_MARKERS: &[&str] = &[
    "insufficient",
    "credit",
    "quota",
    "limit exceeded",
    "spending limit",
    "expired",
    "revoked",
];

/// Integer nano-USD cost unit (avoiding floating-point accounting drift).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NanoUsd(pub i64);

/// 5-state atomic budget reservation lifecycle (ADR-005).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReservationState {
    Reserved,
    InFlight,
    Settled,
    Unknown,
    Released,
}

impl ReservationState {
    pub fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Reserved, Self::Released)
                | (Self::Reserved, Self::InFlight)
                | (Self::InFlight, Self::Settled)
                | (Self::InFlight, Self::Unknown)
                | (Self::Unknown, Self::Settled)
        )
    }
}

#[derive(Debug, Clone)]
pub struct ProviderConfig {
    pub name: String,
    pub base_url: String,
    pub decide_path: String,
    pub verify_path: String,
    pub default_model: String,
}

impl ProviderConfig {
    pub fn for_provider(provider: &str, base_url_override: Option<&str>) -> Self {
        let env_base = priornoesis_core::envcompat::var("JEV_BASE_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let (default_base, decide_path, verify_path, default_model) = if provider == "openrouter" {
            (
                "https://openrouter.ai",
                "/api/alpha/decisions",
                "/api/v1/auth/key",
                "typesafe/jev-1.14",
            )
        } else {
            (
                "https://api.typesafe.ai",
                "/v1/systemone",
                "/v1/models",
                "jev-1.14.0",
            )
        };
        let base_url = base_url_override
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or(env_base)
            .unwrap_or_else(|| default_base.to_string())
            .trim_end_matches('/')
            .to_string();
        Self {
            name: provider.to_string(),
            base_url,
            decide_path: decide_path.to_string(),
            verify_path: verify_path.to_string(),
            default_model: default_model.to_string(),
        }
    }

    pub fn decide_url(&self) -> String {
        format!("{}{}", self.base_url, self.decide_path)
    }

    pub fn verify_url(&self) -> String {
        format!("{}{}", self.base_url, self.verify_path)
    }
}

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub key_file: Option<PathBuf>,
    pub provider: Option<String>,
    pub base_url: Option<String>,
    pub timeout: Duration,
    pub max_retries: usize,
    pub offline: bool,
    pub caller: String,
    pub record_telemetry: bool,
    pub budget_limits: Option<BudgetLimits>,
    pub task_session_key: String,
    pub use_cache: bool,
    pub validation_mode: ValidationMode,
    pub estimated_request_nano_usd: i64,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            key_file: None,
            provider: None,
            base_url: None,
            timeout: Duration::from_secs(30),
            max_retries: 2,
            offline: false,
            caller: "cli".to_string(),
            record_telemetry: true,
            budget_limits: None,
            task_session_key: "default".to_string(),
            use_cache: true,
            validation_mode: ValidationMode::Strict,
            estimated_request_nano_usd: 5_000_000,
        }
    }
}

struct LoadedKeyState {
    api_key: SecretApiKey,
    key_file: PathBuf,
    provider: ProviderConfig,
}

type PreAttemptHook = Arc<dyn Fn(usize) -> Result<(), JudgmentError> + Send + Sync>;

/// Production JEV judgment client enforcing outbound policy, budget accounting, retries, and fixed Locate dispatch authority.
///
/// External callers cannot install a caller-chosen Locate seal verifier (`V40-DOC-01`):
/// ```rust,compile_fail,E0599
/// use std::path::Path;
/// use std::sync::Arc;
///
/// fn check(client: priornoesis_client::JevClient) {
///     let _ = client.with_locate_seal_verifier(Arc::new(
///         |_root: &Path, _req: &priornoesis_judgment::DecisionRequest| -> Result<(), priornoesis_judgment::JudgmentError> {
///             Ok(())
///         },
///     ));
/// }
/// ```
pub struct JevClient {
    key_state: Mutex<Option<LoadedKeyState>>,
    provider_hint: Option<ProviderConfig>,
    pub config: ClientConfig,
    pub storage: StorageManager,
    transport: Arc<dyn HttpTransport>,
    sleeper: Arc<dyn Sleeper>,
    clock: Arc<dyn Clock>,
    aggregate_deadline_ms: u64,
    max_response_bytes: usize,
    policy_file_override: Option<PathBuf>,
    require_repo_identity: bool,
    strict_locate_budget_db: bool,
    pre_attempt_hook: Option<PreAttemptHook>,
    require_credential_before_cache: bool,
    last_metrics: Mutex<DecisionExecutionMetrics>,
}

impl JevClient {
    pub fn new(config: ClientConfig, storage: StorageManager) -> Result<Self, JudgmentError> {
        let transport = Arc::new(ReqwestTransport::new()?);
        Self::with_transport(config, storage, transport, Arc::new(RealSleeper))
    }

    pub fn with_transport(
        config: ClientConfig,
        storage: StorageManager,
        transport: Arc<dyn HttpTransport>,
        sleeper: Arc<dyn Sleeper>,
    ) -> Result<Self, JudgmentError> {
        let (api_key, prov_name, key_file) =
            load_key_and_provider(config.key_file.as_deref(), config.provider.as_deref())
                .map_err(|e| JudgmentError::KeyMissing(e.to_string()))?;
        let provider = ProviderConfig::for_provider(&prov_name, config.base_url.as_deref());
        Ok(Self {
            provider_hint: Some(provider.clone()),
            key_state: Mutex::new(Some(LoadedKeyState {
                api_key,
                key_file,
                provider,
            })),
            config,
            storage,
            transport,
            sleeper,
            clock: Arc::new(RealClock),
            aggregate_deadline_ms: DEFAULT_LOCATE_AGGREGATE_DEADLINE_MS,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BODY_BYTES,
            policy_file_override: None,
            require_repo_identity: false,
            strict_locate_budget_db: false,
            pre_attempt_hook: None,
            require_credential_before_cache: false,
            last_metrics: Mutex::new(DecisionExecutionMetrics::default()),
        })
    }

    /// Construct a client without reading `api_key` eagerly (`policy_before_key`).
    pub fn new_lazy(config: ClientConfig, storage: StorageManager) -> Result<Self, JudgmentError> {
        let transport = Arc::new(ReqwestTransport::new()?);
        Ok(Self::with_transport_lazy(
            config,
            storage,
            transport,
            Arc::new(RealSleeper),
        ))
    }

    /// Construct a client with explicit transport/sleeper and deferred key loading.
    pub fn with_transport_lazy(
        config: ClientConfig,
        storage: StorageManager,
        transport: Arc<dyn HttpTransport>,
        sleeper: Arc<dyn Sleeper>,
    ) -> Self {
        let provider_hint = config
            .provider
            .as_deref()
            .map(|p| ProviderConfig::for_provider(p, config.base_url.as_deref()));
        Self {
            key_state: Mutex::new(None),
            provider_hint,
            config,
            storage,
            transport,
            sleeper,
            clock: Arc::new(RealClock),
            aggregate_deadline_ms: DEFAULT_LOCATE_AGGREGATE_DEADLINE_MS,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BODY_BYTES,
            policy_file_override: None,
            require_repo_identity: false,
            strict_locate_budget_db: false,
            pre_attempt_hook: None,
            require_credential_before_cache: false,
            last_metrics: Mutex::new(DecisionExecutionMetrics::default()),
        }
    }

    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    pub fn with_aggregate_deadline_ms(mut self, ms: u64) -> Result<Self, JudgmentError> {
        if ms == 0 || ms > HARD_MAX_AGGREGATE_DEADLINE_MS {
            return Err(JudgmentError::BadRequest(format!(
                "aggregate_deadline_ms ({ms}) must be in 1..={HARD_MAX_AGGREGATE_DEADLINE_MS}"
            )));
        }
        self.aggregate_deadline_ms = ms;
        Ok(self)
    }

    pub fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes.max(1);
        self
    }

    pub fn with_policy_file(mut self, policy_file: PathBuf) -> Self {
        self.policy_file_override = Some(policy_file);
        self
    }

    pub fn with_require_repo_identity(mut self, require: bool) -> Self {
        self.require_repo_identity = require;
        self
    }

    pub fn with_strict_locate_budget_db(mut self, strict: bool) -> Self {
        self.strict_locate_budget_db = strict;
        self
    }

    /// Explicit judgment commands (`decide`, `batch`): require the local credential after policy
    /// authorization and before any response-cache reuse, so an authorized request without its
    /// credential reports `KEY_MISSING` even when a cached answer exists. Optional judgment
    /// consumers (Locate, Memory, Anchor) keep the default deferred behavior.
    pub fn with_required_credential(mut self, require: bool) -> Self {
        self.require_credential_before_cache = require;
        self
    }

    pub fn with_pre_attempt_hook(mut self, hook: PreAttemptHook) -> Self {
        self.pre_attempt_hook = Some(hook);
        self
    }

    pub fn last_metrics(&self) -> DecisionExecutionMetrics {
        self.last_metrics.lock().expect("lock").clone()
    }

    fn record_metrics(&self, metrics: &DecisionExecutionMetrics) {
        *self.last_metrics.lock().expect("lock") = metrics.clone();
    }

    fn ensure_key_loaded(&self) -> Result<(SecretApiKey, PathBuf, ProviderConfig), JudgmentError> {
        let mut guard = self.key_state.lock().expect("lock");
        if let Some(ref st) = *guard {
            return Ok((st.api_key.clone(), st.key_file.clone(), st.provider.clone()));
        }
        let (api_key, prov_name, key_file) = load_key_and_provider(
            self.config.key_file.as_deref(),
            self.config.provider.as_deref(),
        )
        .map_err(|e| JudgmentError::KeyMissing(e.to_string()))?;
        let provider = ProviderConfig::for_provider(&prov_name, self.config.base_url.as_deref());
        let out = (api_key.clone(), key_file.clone(), provider.clone());
        *guard = Some(LoadedKeyState {
            api_key,
            key_file,
            provider,
        });
        Ok(out)
    }

    fn known_provider_without_key(&self) -> Option<ProviderConfig> {
        if let Some(ref st) = *self.key_state.lock().expect("lock") {
            return Some(st.provider.clone());
        }
        self.provider_hint.clone()
    }

    fn evaluate_policy_for_request(
        &self,
        req: &DecisionRequest,
        enforce_repo_id: bool,
    ) -> Result<PolicyEvaluation, JudgmentError> {
        let repo_opt = (!req.repo_paths.is_empty()).then_some(req.repo_paths.as_slice());
        let dc_opt = (!req.data_classes.is_empty()).then_some(req.data_classes.as_slice());
        let res = if let Some(ref pf) = self.policy_file_override {
            evaluate_outbound_policy_with_policy_file(
                pf,
                repo_opt,
                dc_opt,
                enforce_repo_id,
                self.config.offline,
            )
        } else {
            evaluate_outbound_policy(repo_opt, dc_opt, enforce_repo_id, self.config.offline)
        };
        res.map_err(|e| JudgmentError::PolicyBlocked(e.to_string()))
    }

    fn request_json(
        &self,
        method: HttpMethod,
        url: &str,
        body: Option<Vec<u8>>,
        extra_headers: BTreeMap<String, String>,
    ) -> Result<(Value, usize), JudgmentError> {
        let (api_key, key_file, provider) = self.ensure_key_loaded()?;
        let secret = api_key.expose();
        let mut attempt = 0usize;
        let mut http_calls = 0usize;

        loop {
            http_calls += 1;
            let req = HttpRequest {
                method,
                url: url.to_string(),
                body: body.clone(),
                extra_headers: extra_headers.clone(),
                timeout: self.config.timeout,
            };
            match self
                .transport
                .execute_with_limits(&req, &api_key, self.max_response_bytes)
            {
                Ok(resp) => {
                    if (200..300).contains(&resp.status) {
                        let txt = String::from_utf8_lossy(&resp.body);
                        if txt.trim().is_empty() {
                            return Ok((json!({}), http_calls));
                        }
                        let parsed: Value = serde_json::from_str(&txt).map_err(|e| {
                            JudgmentError::TransientError(format!(
                                "Invalid JSON response from server: {e}"
                            ))
                        })?;
                        if parsed.is_object() {
                            return Ok((parsed, http_calls));
                        }
                        return Ok((json!({ "data": parsed }), http_calls));
                    }
                    if (300..400).contains(&resp.status) {
                        return Err(JudgmentError::TransientError(format!(
                            "HTTP redirect (HTTP {}) disabled",
                            resp.status
                        )));
                    }

                    let msg = extract_error_message(&resp.body, secret)
                        .unwrap_or_else(|| format!("HTTP {}", resp.status));
                    let status = resp.status;

                    if matches!(status, 401..=403) {
                        let full = format!("API key unavailable (HTTP {status}): {msg}");
                        if let Ok(cdb) = self.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL) {
                            breaker::trip_circuit_breaker(
                                &cdb,
                                &key_file,
                                &provider.name,
                                &provider.base_url,
                                Some(status),
                                &full,
                            );
                        }
                        return Err(JudgmentError::KeyUnavailable(full));
                    }

                    if status == 429 {
                        if is_exhausted_429(&msg) {
                            let full = format!("API key quota/credit exhausted (HTTP 429): {msg}");
                            if let Ok(cdb) =
                                self.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL)
                            {
                                breaker::trip_circuit_breaker(
                                    &cdb,
                                    &key_file,
                                    &provider.name,
                                    &provider.base_url,
                                    Some(status),
                                    &full,
                                );
                            }
                            return Err(JudgmentError::KeyUnavailable(full));
                        }
                        if attempt < self.config.max_retries {
                            let mut delay = (1u64 << attempt) as f64;
                            if let Some(ra) = resp.headers.get("retry-after") {
                                if let Ok(parsed_ra) = ra.trim().parse::<f64>() {
                                    if parsed_ra > 0.0 && parsed_ra.is_finite() {
                                        delay = parsed_ra.min(MAX_RETRY_AFTER_SEC);
                                    }
                                }
                            }
                            self.sleeper.sleep(Duration::from_secs_f64(delay));
                            attempt += 1;
                            continue;
                        }
                        return Err(JudgmentError::RateLimited(format!(
                            "Rate limited after retries (HTTP 429): {msg}"
                        )));
                    }

                    if matches!(status, 400 | 413 | 415 | 422) {
                        return Err(JudgmentError::BadRequest(format!(
                            "Invalid request (HTTP {status}): {msg}"
                        )));
                    }

                    if status >= 500 {
                        if attempt < self.config.max_retries {
                            let delay = (1u64 << attempt) as f64;
                            self.sleeper.sleep(Duration::from_secs_f64(delay));
                            attempt += 1;
                            continue;
                        }
                        return Err(JudgmentError::TransientError(format!(
                            "Server error (HTTP {status}): {msg}"
                        )));
                    }

                    return Err(JudgmentError::TransientError(format!(
                        "Unexpected HTTP {status}: {msg}"
                    )));
                }
                Err(BoundedTransportError::OversizedBody {
                    observed_bytes,
                    limit,
                }) => {
                    return Err(JudgmentError::TransientError(format!(
                        "HTTP response exceeded body byte ceiling ({observed_bytes} > {limit})"
                    )));
                }
                Err(BoundedTransportError::Other(JudgmentError::TransientError(reason))) => {
                    let clean = sanitize_error_bounded(&reason, secret, 400);
                    if attempt < self.config.max_retries {
                        let delay = (1u64 << attempt) as f64;
                        self.sleeper.sleep(Duration::from_secs_f64(delay));
                        attempt += 1;
                        continue;
                    }
                    return Err(JudgmentError::TransientError(clean));
                }
                Err(BoundedTransportError::Other(other)) => return Err(other),
            }
        }
    }

    /// Explicit credential/provider verification. It sends no repository data, so it is governed by
    /// the machine-level outbound authority (`--offline`, runtime-mode restriction, machine policy),
    /// evaluated before any credential is loaded or transport is touched. Breaker recovery (clear on
    /// success) therefore only happens when that authority permits the request.
    pub fn verify(&self) -> Result<Value, JudgmentError> {
        if self.config.offline {
            return Err(JudgmentError::PolicyBlocked(
                "Verify blocked: --offline mode is active.".to_string(),
            ));
        }
        let policy_file = self
            .policy_file_override
            .clone()
            .unwrap_or_else(|| priornoesis_core::paths::ResolvedPaths::resolve(None).policy_file);
        priornoesis_core::policy::evaluate_machine_outbound_policy(&policy_file, self.config.offline)
            .map_err(|e| JudgmentError::PolicyBlocked(e.to_string()))?;
        let (_, key_file, provider) = self.ensure_key_loaded()?;
        let verify_url = provider.verify_url();

        let (resp, _) =
            self.request_json(HttpMethod::Get, &verify_url, None, BTreeMap::new())?;
        let mut details = serde_json::Map::new();
        if provider.name == "openrouter" {
            let data = resp.get("data").filter(|v| v.is_object()).unwrap_or(&resp);
            if let Some(obj) = data.as_object() {
                for field in [
                    "label",
                    "limit",
                    "limit_remaining",
                    "usage",
                    "is_free_tier",
                    "disabled",
                ] {
                    if let Some(v) = obj.get(field) {
                        details.insert(field.to_string(), v.clone());
                    }
                }
                if obj.get("disabled").and_then(|v| v.as_bool()) == Some(true) {
                    let msg = "OpenRouter API key is disabled.";
                    if let Ok(cdb) = self.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL) {
                        breaker::trip_circuit_breaker(
                            &cdb,
                            &key_file,
                            &provider.name,
                            &provider.base_url,
                            Some(403),
                            msg,
                        );
                    }
                    return Err(JudgmentError::KeyUnavailable(msg.to_string()));
                }
                if let Some(rem) = obj.get("limit_remaining").and_then(|v| v.as_f64()) {
                    if rem <= 0.0 {
                        let msg = format!(
                            "OpenRouter API key has no remaining credit limit (limit_remaining={rem})."
                        );
                        if let Ok(cdb) = self.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL) {
                            breaker::trip_circuit_breaker(
                                &cdb,
                                &key_file,
                                &provider.name,
                                &provider.base_url,
                                Some(402),
                                &msg,
                            );
                        }
                        return Err(JudgmentError::KeyUnavailable(msg));
                    }
                }
            }
        } else if let Some(models) = resp
            .get("data")
            .or_else(|| resp.get("models"))
            .and_then(|v| v.as_array())
        {
            details.insert("models_count".to_string(), json!(models.len()));
        }

        if let Ok(cdb) = self.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL) {
            breaker::clear_circuit_breaker(&cdb, &key_file, &provider.name, &provider.base_url);
        }

        Ok(json!({
            "ok": true,
            "provider": provider.name,
            "default_model": provider.default_model,
            "endpoint": provider.decide_url(),
            "details": Value::Object(details),
        }))
    }

    pub fn decide_with_verified_repo(
        &self,
        canonical_repo_root: &Path,
        req: &DecisionRequest,
    ) -> Result<DecisionResponse, JudgmentError> {
        self.decide_with_verified_repo_and_hook(canonical_repo_root, req, None)
    }

    pub fn decide_with_verified_repo_and_hook(
        &self,
        canonical_repo_root: &Path,
        req: &DecisionRequest,
        caller_hook: Option<&dyn Fn(usize) -> Result<(), JudgmentError>>,
    ) -> Result<DecisionResponse, JudgmentError> {
        if !canonical_repo_root.is_absolute() {
            return Err(JudgmentError::PolicyBlocked(
                "Outbound blocked: canonical repository path must be absolute.".to_string(),
            ));
        }
        let canon = std::fs::canonicalize(canonical_repo_root).map_err(|e| {
            JudgmentError::PolicyBlocked(format!(
                "Outbound blocked: verified repository root unavailable ({e})."
            ))
        })?;
        if req.data_classes.is_empty() {
            return Err(JudgmentError::PolicyBlocked(
                "Outbound blocked: explicit data_classes required for verified repository call."
                    .to_string(),
            ));
        }
        let mut bound = req.clone();
        bound.repo_paths = vec![canon];
        self.decide_internal(&bound, true, caller_hook)
    }

    fn decide_internal(
        &self,
        req: &DecisionRequest,
        enforce_repo_id: bool,
        caller_hook: Option<&dyn Fn(usize) -> Result<(), JudgmentError>>,
    ) -> Result<DecisionResponse, JudgmentError> {
        let mut metrics = DecisionExecutionMetrics {
            logical_backend_calls: 1,
            per_attempt_timeout_ms: self.config.timeout.as_millis() as u64,
            aggregate_deadline_ms: self.aggregate_deadline_ms,
            ..Default::default()
        };
        self.record_metrics(&metrics);

        if req.questions.is_empty() {
            return Err(JudgmentError::BadRequest(
                "Payload must include non-empty 'questions'.".to_string(),
            ));
        }

        // 1. Policy-Before-Cache & Policy-Before-Key (`L5-RC04`)
        let policy_eval = self.evaluate_policy_for_request(req, enforce_repo_id)?;
        let is_locate_request = req
            .data_classes
            .iter()
            .any(|c| c == "locate_candidate_metadata_only");
        if is_locate_request {
            if req.repo_paths.len() != 1 {
                return Err(JudgmentError::PolicyBlocked(
                    "Outbound blocked: locate_candidate_metadata_only requires single canonical repo path"
                        .to_string(),
                ));
            }
            validate_locate_metadata_only_payload(req)?;
            priornoesis_locate::verify_active_sealed_locate_dispatch(&req.repo_paths[0], req)?;
        }

        // 1b. Explicit judgment: local credential required before cache reuse (P6). Loading the
        // key also resolves the provider from the credential, exactly as the eager client did.
        if self.require_credential_before_cache {
            self.ensure_key_loaded()?;
        }

        // 2. Build scrubbed canonical payload (local paths & classes are NEVER serialized!)
        let known_provider = self.known_provider_without_key();
        let requested_model = req.model.clone().filter(|m| !m.trim().is_empty());
        let cache_policy_scope = if is_locate_request {
            format!("{}|locate_strict_qid_v2", policy_eval.policy_scope_hash)
        } else {
            policy_eval.policy_scope_hash.clone()
        };

        let cache_db = self
            .storage
            .open_cache_db(LockWaitBudget::DEFAULT_RECALL)
            .ok();

        if let (Some(prov), true) = (&known_provider, self.config.use_cache) {
            let model_for_cache = requested_model
                .clone()
                .unwrap_or_else(|| prov.default_model.clone());
            let mut payload = json!({
                "state": req.state,
                "questions": req.questions,
                "model": model_for_cache,
            });
            if let Some(ref assets) = req.assets {
                payload["assets"] = assets.clone();
            }
            scrub_payload_secrets(&mut payload);
            let cache_key = cache::compute_cache_key(
                &prov.name,
                &prov.decide_url(),
                &model_for_cache,
                &payload,
                &cache_policy_scope,
            );
            if let Some(ref cdb) = cache_db {
                if let Some(cached) = cache::get_cached_response(cdb, &cache_key) {
                    metrics.cache_hit = true;
                    self.record_metrics(&metrics);
                    return Ok(DecisionResponse::from_value(cached));
                }
            }
        }

        // 3. Cache miss -> load key lazily (strictly AFTER policy passes!)
        let (api_key, key_file, provider) = self.ensure_key_loaded()?;
        let model = requested_model.unwrap_or_else(|| provider.default_model.clone());
        let mut payload = json!({
            "state": req.state,
            "questions": req.questions,
            "model": model,
        });
        if let Some(ref assets) = req.assets {
            payload["assets"] = assets.clone();
        }
        scrub_payload_secrets(&mut payload);
        scrub_exact_secret_value(&mut payload, api_key.expose());

        let cache_key = cache::compute_cache_key(
            &provider.name,
            &provider.decide_url(),
            &model,
            &payload,
            &cache_policy_scope,
        );

        if self.config.use_cache && known_provider.is_none() {
            if let Some(ref cdb) = cache_db {
                if let Some(cached) = cache::get_cached_response(cdb, &cache_key) {
                    metrics.cache_hit = true;
                    self.record_metrics(&metrics);
                    return Ok(DecisionResponse::from_value(cached));
                }
            }
        }

        // 4. Circuit breaker check
        if let Some(ref cdb) = cache_db {
            breaker::check_circuit_breaker(cdb, &key_file, &provider.name, &provider.base_url)?;
        }

        // 5. TypeSafe danger-zone headers
        let mut extra_headers = BTreeMap::new();
        let long_ctx = !is_locate_request
            && (req.long_context
                || matches!(
                    priornoesis_core::envcompat::var("JEV_LONG_CONTEXT")
                        .unwrap_or_default()
                        .trim()
                        .to_ascii_lowercase()
                        .as_str(),
                    "1" | "true" | "yes"
                ));
        if provider.name == "typesafe" {
            if payload_has_images(&payload) {
                extra_headers.insert("TypeSafe-Danger-Zone-Images".to_string(), "true".to_string());
            }
            if long_ctx {
                extra_headers.insert(
                    "TypeSafe-Danger-Zone-Long-Context".to_string(),
                    "true".to_string(),
                );
            }
        }

        let body_bytes = serde_json::to_vec(&payload)
            .map_err(|e| JudgmentError::BadRequest(format!("Failed serializing payload: {e}")))?;

        // 6. Fail-closed StateDb open when budget limits are active
        let est_tokens = estimate_tokens(&String::from_utf8_lossy(&body_bytes)) as i64;
        let mut state_db = if self.config.budget_limits.is_some() {
            let db_res = if self.strict_locate_budget_db {
                self.storage
                    .open_state_db_for_budget_ledger(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
            } else {
                self.storage
                    .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
            };
            Some(db_res.map_err(|e| {
                JudgmentError::PolicyBlocked(format!(
                    "Budget enforcement failed closed (state DB unavailable): {e}"
                ))
            })?)
        } else {
            None
        };

        let deadline_ms = self.clock.now_ms().saturating_add(self.aggregate_deadline_ms);
        let resp_res = self.execute_decide_attempts(
            req,
            enforce_repo_id,
            is_locate_request,
            deadline_ms,
            caller_hook,
            &api_key,
            &key_file,
            &provider,
            &body_bytes,
            &extra_headers,
            est_tokens,
            state_db.as_mut(),
            &mut metrics,
        );
        self.record_metrics(&metrics);

        let resp_val = match resp_res {
            Ok(v) => v,
            Err(e) => {
                if self.config.record_telemetry && self.config.caller != "batch_worker" {
                    if let Some(ref cdb) = cache_db {
                        let repo_hint = req.repo_paths.first().map(|p| p.to_string_lossy().into_owned());
                        let _ = cdb.record_telemetry_event(
                            "jev",
                            "decide",
                            false,
                            "cli",
                            &self.config.caller,
                            repo_hint.as_deref(),
                            &json!({"questions": req.questions.len(), "error": e.error_code()}),
                        );
                    }
                }
                return Err(e);
            }
        };

        // 7. Request-aware fail-closed validation & per-question sanitization (P0-05).
        // Enforce bounded raw inspection and capture bounded pre-sanitization unknown-QID evidence
        // for Locate before `validate_and_sanitize_response` strips unrequested keys.
        if is_locate_request && !inspect_locate_response_value_bounded(&resp_val) {
            return Err(JudgmentError::TransientError(
                "Locate response exceeded bounded JSON inspection limits".to_string(),
            ));
        }
        let locate_unknown_qids = if is_locate_request {
            extract_bounded_locate_unknown_qids(&resp_val, &req.questions, api_key.expose())
        } else {
            Vec::new()
        };
        let locate_has_unknown_qids = !locate_unknown_qids.is_empty();
        let mut sanitized =
            validate_and_sanitize_response(req, &resp_val, self.config.validation_mode)?;
        if !sanitized.violations.is_empty() {
            scrub_payload_secrets(&mut sanitized.value);
            scrub_exact_secret_value(&mut sanitized.value, api_key.expose());
        }
        let locate_has_refusals =
            is_locate_request && !priornoesis_judgment::find_refusals(&sanitized.value).is_empty();
        let locate_complete_for_cache = !is_locate_request
            || locate_response_satisfies_contract(
                &sanitized.value,
                &req.questions,
                &sanitized.violations,
                locate_has_unknown_qids,
                locate_has_refusals,
            );

        // Final closed-deadline check AFTER validation & settlement BEFORE adoption/caching (`RC-L5-CAND-03`)
        if self.clock.now_ms() >= deadline_ms {
            metrics.deadline_exceeded = true;
            self.record_metrics(&metrics);
            return Err(JudgmentError::TransientError(
                "Aggregate deadline reached before final response adoption".to_string(),
            ));
        }

        if sanitized.violations.is_empty() && locate_complete_for_cache && self.config.use_cache {
            if let Some(ref cdb) = cache_db {
                cache::store_cached_response(
                    cdb,
                    &cache_key,
                    &provider.name,
                    &model,
                    &cache_policy_scope,
                    &sanitized.value,
                );
            }
        } else if !sanitized.violations.is_empty()
            && !locate_has_unknown_qids
            && sanitized.valid_or_refusal_count == 0
            && self.config.validation_mode == ValidationMode::Strict
        {
            let summary = sanitized
                .violations
                .iter()
                .map(|v| v.to_string())
                .collect::<Vec<_>>()
                .join("; ");
            let clean_summary = sanitize_error_bounded(&summary, api_key.expose(), 400);
            return Err(JudgmentError::TransientError(format!(
                "JEV response failed strict validation: {clean_summary}"
            )));
        }

        if self.config.record_telemetry && self.config.caller != "batch_worker" {
            if let Some(ref cdb) = cache_db {
                let repo_hint = req.repo_paths.first().map(|p| p.to_string_lossy().into_owned());
                let _ = cdb.record_telemetry_event(
                    "jev",
                    "decide",
                    !locate_has_unknown_qids,
                    "cli",
                    &self.config.caller,
                    repo_hint.as_deref(),
                    &json!({"questions": req.questions.len(), "ts": now_unix_secs()}),
                );
            }
        }

        Ok(DecisionResponse::from_value(if locate_has_unknown_qids {
            build_bounded_locate_unknown_qid_evidence(&sanitized.value, &locate_unknown_qids)
        } else {
            sanitized.value
        }))
    }
}

impl DecisionBackend for JevClient {
    fn decide(&self, req: &DecisionRequest) -> Result<DecisionResponse, JudgmentError> {
        self.decide_internal(req, self.require_repo_identity, None)
    }

    fn decide_with_attempt_hook(
        &self,
        req: &DecisionRequest,
        pre_attempt: &dyn Fn(usize) -> Result<(), JudgmentError>,
    ) -> Result<DecisionResponse, JudgmentError> {
        self.decide_internal(req, self.require_repo_identity, Some(pre_attempt))
    }

    fn is_network_capable(&self) -> bool {
        true
    }

    fn last_execution_metrics(&self) -> Option<DecisionExecutionMetrics> {
        Some(self.last_metrics())
    }
}

impl JevClient {
    #[allow(clippy::too_many_arguments)]
    fn execute_decide_attempts(
        &self,
        req: &DecisionRequest,
        enforce_repo_id: bool,
        is_locate_request: bool,
        deadline_ms: u64,
        caller_hook: Option<&dyn Fn(usize) -> Result<(), JudgmentError>>,
        api_key: &SecretApiKey,
        key_file: &Path,
        provider: &ProviderConfig,
        body_bytes: &[u8],
        extra_headers: &BTreeMap<String, String>,
        est_tokens: i64,
        mut state_db: Option<&mut priornoesis_storage::StateDb>,
        metrics: &mut DecisionExecutionMetrics,
    ) -> Result<Value, JudgmentError> {
        let secret = api_key.expose();
        let est_nano = NanoUsd(self.config.estimated_request_nano_usd.max(1));
        let url = provider.decide_url();

        for attempt in 0..=self.config.max_retries {
            // 1. Closed deadline boundary before mandatory preparation
            if self.clock.now_ms() >= deadline_ms {
                metrics.deadline_exceeded = true;
                return Err(JudgmentError::TransientError(
                    "Aggregate deadline exceeded before attempt preparation".to_string(),
                ));
            }

            // 2. Mandatory preparation: revalidate policy and session hooks before reserve & dispatch (`RC-L5-CAND-01`)
            self.evaluate_policy_for_request(req, enforce_repo_id)?;
            if let Some(ref hook) = self.pre_attempt_hook {
                hook(attempt)?;
            }
            if let Some(chook) = caller_hook {
                chook(attempt)?;
            }

            // 3. Closed deadline check after preparation BEFORE budget reservation (`RC-L5-CAND-03`)
            if self.clock.now_ms() >= deadline_ms {
                metrics.deadline_exceeded = true;
                return Err(JudgmentError::TransientError(
                    "Aggregate deadline exceeded during attempt preparation".to_string(),
                ));
            }

            // 4. Ledger admission + IN_FLIGHT transition strictly before final dispatch clock check
            let reservation = match (&self.config.budget_limits, state_db.as_deref_mut()) {
                (Some(limits), Some(sdb)) => Some(BudgetManager::reserve(
                    sdb,
                    &self.config.task_session_key,
                    limits,
                    1,
                    est_tokens,
                    est_nano,
                    120.0,
                )?),
                _ => None,
            };

            if let (Some(ref tok), Some(sdb)) = (&reservation, state_db.as_deref()) {
                if let Err(e) = BudgetManager::mark_in_flight(sdb, &tok.reservation_id) {
                    if BudgetManager::release(sdb, &tok.reservation_id).is_err() {
                        metrics.held_unknown_nano_usd =
                            metrics.held_unknown_nano_usd.saturating_add(est_nano.0);
                        metrics.has_unknown_billing_holdback = true;
                    }
                    return Err(e);
                }
            }

            // 5. Final closed-deadline check & timeout recalculation AFTER all ledger prep,
            // strictly BEFORE constructing HttpRequest, mutating attempt/byte metrics, or dispatch (`RC-L5-CAND-03`)
            let dispatch_now_ms = self.clock.now_ms();
            if dispatch_now_ms >= deadline_ms {
                if let (Some(ref tok), Some(sdb)) = (&reservation, state_db.as_deref()) {
                    match BudgetManager::release_provably_unsent_in_flight(sdb, &tok.reservation_id)
                    {
                        Ok(true) => {}
                        Ok(false) | Err(_) => {
                            let _ = BudgetManager::mark_unknown(sdb, &tok.reservation_id);
                            metrics.held_unknown_nano_usd =
                                metrics.held_unknown_nano_usd.saturating_add(est_nano.0);
                            metrics.has_unknown_billing_holdback = true;
                        }
                    }
                }
                metrics.deadline_exceeded = true;
                return Err(JudgmentError::TransientError(
                    "Aggregate deadline exceeded immediately before transport dispatch".to_string(),
                ));
            }
            let remaining_ms = deadline_ms.saturating_sub(dispatch_now_ms);
            let attempt_timeout = self
                .config
                .timeout
                .min(Duration::from_millis(remaining_ms.max(1)));

            metrics.http_attempts_executed += 1;
            if attempt > 0 {
                metrics.retries_executed += 1;
            }
            metrics.cumulative_outbound_bytes = metrics
                .cumulative_outbound_bytes
                .saturating_add(body_bytes.len() as u64);

            let http_req = HttpRequest {
                method: HttpMethod::Post,
                url: url.clone(),
                body: Some(body_bytes.to_vec()),
                extra_headers: extra_headers.clone(),
                timeout: attempt_timeout,
            };

            match self
                .transport
                .execute_with_limits(&http_req, api_key, self.max_response_bytes)
            {
                Ok(resp) => {
                    metrics.cumulative_response_bytes = metrics
                        .cumulative_response_bytes
                        .saturating_add(resp.body.len() as u64);

                    // Closed deadline boundary on reception BEFORE adoption or settlement (`L5-FINAL-03`)
                    if self.clock.now_ms() >= deadline_ms {
                        if let (Some(ref tok), Some(sdb)) = (&reservation, state_db.as_deref()) {
                            let _ = BudgetManager::mark_unknown(sdb, &tok.reservation_id);
                            metrics.held_unknown_nano_usd =
                                metrics.held_unknown_nano_usd.saturating_add(est_nano.0);
                            metrics.has_unknown_billing_holdback = true;
                        }
                        metrics.deadline_exceeded = true;
                        return Err(JudgmentError::TransientError(
                            "Response arrived at or after aggregate deadline; rejected before adoption"
                                .to_string(),
                        ));
                    }

                    if (300..400).contains(&resp.status) {
                        if let (Some(ref tok), Some(sdb)) = (&reservation, state_db.as_deref()) {
                            let _ = BudgetManager::mark_unknown(sdb, &tok.reservation_id);
                            metrics.held_unknown_nano_usd =
                                metrics.held_unknown_nano_usd.saturating_add(est_nano.0);
                            metrics.has_unknown_billing_holdback = true;
                        }
                        return Err(JudgmentError::TransientError(format!(
                            "HTTP redirect (HTTP {}) disabled",
                            resp.status
                        )));
                    }

                    if (200..300).contains(&resp.status) {
                        let txt = String::from_utf8_lossy(&resp.body);
                        let parsed_res: Result<Value, JudgmentError> = if txt.trim().is_empty() {
                            Ok(json!({}))
                        } else {
                            serde_json::from_str::<Value>(&txt)
                                .map(|v| if v.is_object() { v } else { json!({ "data": v }) })
                                .map_err(|e| {
                                    JudgmentError::TransientError(format!(
                                        "Invalid JSON response from server: {e}"
                                    ))
                                })
                        };
                        match parsed_res {
                            Ok(parsed) => {
                                if self.clock.now_ms() >= deadline_ms {
                                    if let (Some(ref tok), Some(sdb)) =
                                        (&reservation, state_db.as_deref())
                                    {
                                        let _ = BudgetManager::mark_unknown(sdb, &tok.reservation_id);
                                        metrics.held_unknown_nano_usd =
                                            metrics.held_unknown_nano_usd.saturating_add(est_nano.0);
                                        metrics.has_unknown_billing_holdback = true;
                                    }
                                    metrics.deadline_exceeded = true;
                                    return Err(JudgmentError::TransientError(
                                        "Aggregate deadline reached before response adoption"
                                            .to_string(),
                                    ));
                                }
                                if is_locate_request {
                                    if let Some((act_in_tok, act_out_tok, act_nano)) =
                                        extract_explicit_usage_cost_value(&parsed)
                                    {
                                        metrics.cumulative_input_tokens = metrics
                                            .cumulative_input_tokens
                                            .saturating_add(act_in_tok.max(0) as u64);
                                        metrics.cumulative_output_tokens = metrics
                                            .cumulative_output_tokens
                                            .saturating_add(act_out_tok.max(0) as u64);
                                        metrics.cumulative_cost_nano_usd = metrics
                                            .cumulative_cost_nano_usd
                                            .saturating_add(act_nano.0);
                                        if let (Some(ref tok), Some(sdb)) =
                                            (&reservation, state_db.as_deref_mut())
                                        {
                                            BudgetManager::settle(
                                                sdb,
                                                &tok.reservation_id,
                                                1,
                                                act_in_tok,
                                                act_nano,
                                            )?;
                                        }
                                    } else if let (Some(ref tok), Some(sdb)) =
                                        (&reservation, state_db.as_deref())
                                    {
                                        let _ = BudgetManager::mark_unknown(sdb, &tok.reservation_id);
                                        metrics.held_unknown_nano_usd = metrics
                                            .held_unknown_nano_usd
                                            .saturating_add(est_nano.0);
                                        metrics.has_unknown_billing_holdback = true;
                                    } else {
                                        metrics.held_unknown_nano_usd = metrics
                                            .held_unknown_nano_usd
                                            .saturating_add(est_nano.0);
                                        metrics.has_unknown_billing_holdback = true;
                                    }
                                    return Ok(parsed);
                                }

                                let (act_in_tok, act_out_tok, act_nano) =
                                    extract_usage_cost(&parsed, est_tokens, est_nano);
                                metrics.cumulative_input_tokens = metrics
                                    .cumulative_input_tokens
                                    .saturating_add(act_in_tok.max(0) as u64);
                                metrics.cumulative_output_tokens = metrics
                                    .cumulative_output_tokens
                                    .saturating_add(act_out_tok.max(0) as u64);
                                metrics.cumulative_cost_nano_usd = metrics
                                    .cumulative_cost_nano_usd
                                    .saturating_add(act_nano.0);
                                if let (Some(ref tok), Some(sdb)) =
                                    (&reservation, state_db.as_deref_mut())
                                {
                                    BudgetManager::settle(
                                        sdb,
                                        &tok.reservation_id,
                                        1,
                                        act_in_tok,
                                        act_nano,
                                    )?;
                                }
                                return Ok(parsed);
                            }
                            Err(e) => {
                                if let (Some(ref tok), Some(sdb)) =
                                    (&reservation, state_db.as_deref())
                                {
                                    let _ = BudgetManager::mark_unknown(sdb, &tok.reservation_id);
                                    metrics.held_unknown_nano_usd =
                                        metrics.held_unknown_nano_usd.saturating_add(est_nano.0);
                                    metrics.has_unknown_billing_holdback = true;
                                }
                                return Err(e);
                            }
                        }
                    }

                    let msg = extract_error_message(&resp.body, secret)
                        .unwrap_or_else(|| format!("HTTP {}", resp.status));
                    let status = resp.status;

                    if matches!(status, 401..=403) {
                        if let Some((act_tok, act_out_tok, act_nano)) =
                            extract_explicit_usage_cost(&resp.body)
                        {
                            metrics.cumulative_input_tokens = metrics
                                .cumulative_input_tokens
                                .saturating_add(act_tok.max(0) as u64);
                            metrics.cumulative_output_tokens = metrics
                                .cumulative_output_tokens
                                .saturating_add(act_out_tok.max(0) as u64);
                            metrics.cumulative_cost_nano_usd =
                                metrics.cumulative_cost_nano_usd.saturating_add(act_nano.0);
                            if let (Some(ref tok), Some(sdb)) =
                                (&reservation, state_db.as_deref_mut())
                            {
                                let _ = BudgetManager::settle(
                                    sdb,
                                    &tok.reservation_id,
                                    1,
                                    act_tok,
                                    act_nano,
                                );
                            }
                        } else if let (Some(ref tok), Some(sdb)) =
                            (&reservation, state_db.as_deref())
                        {
                            let _ = BudgetManager::mark_unknown(sdb, &tok.reservation_id);
                            metrics.held_unknown_nano_usd =
                                metrics.held_unknown_nano_usd.saturating_add(est_nano.0);
                            metrics.has_unknown_billing_holdback = true;
                        }
                        let full = format!("API key unavailable (HTTP {status}): {msg}");
                        if let Ok(cdb) = self.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL) {
                            breaker::trip_circuit_breaker(
                                &cdb,
                                key_file,
                                &provider.name,
                                &provider.base_url,
                                Some(status),
                                &full,
                            );
                        }
                        return Err(JudgmentError::KeyUnavailable(full));
                    }

                    if status == 429 {
                        if let Some((act_tok, act_out_tok, act_nano)) =
                            extract_explicit_usage_cost(&resp.body)
                        {
                            metrics.cumulative_input_tokens = metrics
                                .cumulative_input_tokens
                                .saturating_add(act_tok.max(0) as u64);
                            metrics.cumulative_output_tokens = metrics
                                .cumulative_output_tokens
                                .saturating_add(act_out_tok.max(0) as u64);
                            metrics.cumulative_cost_nano_usd =
                                metrics.cumulative_cost_nano_usd.saturating_add(act_nano.0);
                            if let (Some(ref tok), Some(sdb)) =
                                (&reservation, state_db.as_deref_mut())
                            {
                                let _ = BudgetManager::settle(
                                    sdb,
                                    &tok.reservation_id,
                                    1,
                                    act_tok,
                                    act_nano,
                                );
                            }
                        } else if let (Some(ref tok), Some(sdb)) =
                            (&reservation, state_db.as_deref())
                        {
                            let _ = BudgetManager::mark_unknown(sdb, &tok.reservation_id);
                            metrics.held_unknown_nano_usd =
                                metrics.held_unknown_nano_usd.saturating_add(est_nano.0);
                            metrics.has_unknown_billing_holdback = true;
                        }
                        if is_exhausted_429(&msg) {
                            let full =
                                format!("API key quota/credit exhausted (HTTP 429): {msg}");
                            if let Ok(cdb) =
                                self.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL)
                            {
                                breaker::trip_circuit_breaker(
                                    &cdb,
                                    key_file,
                                    &provider.name,
                                    &provider.base_url,
                                    Some(status),
                                    &full,
                                );
                            }
                            return Err(JudgmentError::KeyUnavailable(full));
                        }
                        if attempt < self.config.max_retries {
                            let mut delay_secs = (1u64 << attempt) as f64;
                            if let Some(ra) = resp.headers.get("retry-after") {
                                if let Ok(parsed_ra) = ra.trim().parse::<f64>() {
                                    if parsed_ra > 0.0 && parsed_ra.is_finite() {
                                        delay_secs = parsed_ra.min(MAX_RETRY_AFTER_SEC);
                                    }
                                }
                            }
                            if !self.sleep_clamped_to_deadline(
                                Duration::from_secs_f64(delay_secs),
                                deadline_ms,
                            ) {
                                metrics.deadline_exceeded = true;
                                return Err(JudgmentError::TransientError(
                                    "Aggregate deadline reached before retry".to_string(),
                                ));
                            }
                            continue;
                        }
                        return Err(JudgmentError::RateLimited(format!(
                            "Rate limited after retries (HTTP 429): {msg}"
                        )));
                    }

                    if matches!(status, 400 | 413 | 415 | 422) {
                        if let Some((act_tok, act_out_tok, act_nano)) =
                            extract_explicit_usage_cost(&resp.body)
                        {
                            metrics.cumulative_input_tokens = metrics
                                .cumulative_input_tokens
                                .saturating_add(act_tok.max(0) as u64);
                            metrics.cumulative_output_tokens = metrics
                                .cumulative_output_tokens
                                .saturating_add(act_out_tok.max(0) as u64);
                            metrics.cumulative_cost_nano_usd =
                                metrics.cumulative_cost_nano_usd.saturating_add(act_nano.0);
                            if let (Some(ref tok), Some(sdb)) =
                                (&reservation, state_db.as_deref_mut())
                            {
                                let _ = BudgetManager::settle(
                                    sdb,
                                    &tok.reservation_id,
                                    1,
                                    act_tok,
                                    act_nano,
                                );
                            }
                        } else if let (Some(ref tok), Some(sdb)) =
                            (&reservation, state_db.as_deref())
                        {
                            let _ = BudgetManager::mark_unknown(sdb, &tok.reservation_id);
                            metrics.held_unknown_nano_usd =
                                metrics.held_unknown_nano_usd.saturating_add(est_nano.0);
                            metrics.has_unknown_billing_holdback = true;
                        }
                        return Err(JudgmentError::BadRequest(format!(
                            "Invalid request (HTTP {status}): {msg}"
                        )));
                    }

                    // Server 5xx or unexpected status: request may have incurred cost -> mark UNKNOWN
                    if let (Some(ref tok), Some(sdb)) = (&reservation, state_db.as_deref()) {
                        let _ = BudgetManager::mark_unknown(sdb, &tok.reservation_id);
                        metrics.held_unknown_nano_usd =
                            metrics.held_unknown_nano_usd.saturating_add(est_nano.0);
                        metrics.has_unknown_billing_holdback = true;
                    }
                    if status >= 500 {
                        if attempt < self.config.max_retries {
                            let delay = Duration::from_secs(1u64 << attempt);
                            if !self.sleep_clamped_to_deadline(delay, deadline_ms) {
                                metrics.deadline_exceeded = true;
                                return Err(JudgmentError::TransientError(
                                    "Aggregate deadline reached before retry".to_string(),
                                ));
                            }
                            continue;
                        }
                        return Err(JudgmentError::TransientError(format!(
                            "Server error (HTTP {status}): {msg}"
                        )));
                    }
                    return Err(JudgmentError::TransientError(format!(
                        "Unexpected HTTP {status}: {msg}"
                    )));
                }
                Err(BoundedTransportError::OversizedBody {
                    observed_bytes,
                    limit,
                }) => {
                    metrics.cumulative_response_bytes = metrics
                        .cumulative_response_bytes
                        .saturating_add(observed_bytes);
                    if let (Some(ref tok), Some(sdb)) = (&reservation, state_db.as_deref()) {
                        let _ = BudgetManager::mark_unknown(sdb, &tok.reservation_id);
                        metrics.held_unknown_nano_usd =
                            metrics.held_unknown_nano_usd.saturating_add(est_nano.0);
                        metrics.has_unknown_billing_holdback = true;
                    }
                    return Err(JudgmentError::TransientError(format!(
                        "HTTP response exceeded body byte ceiling ({observed_bytes} > {limit})"
                    )));
                }
                Err(BoundedTransportError::Other(JudgmentError::TransientError(reason))) => {
                    if let (Some(ref tok), Some(sdb)) = (&reservation, state_db.as_deref()) {
                        let _ = BudgetManager::mark_unknown(sdb, &tok.reservation_id);
                        metrics.held_unknown_nano_usd =
                            metrics.held_unknown_nano_usd.saturating_add(est_nano.0);
                        metrics.has_unknown_billing_holdback = true;
                    }
                    let clean = sanitize_error_bounded(&reason, secret, 400);
                    if attempt < self.config.max_retries {
                        let delay = Duration::from_secs(1u64 << attempt);
                        if !self.sleep_clamped_to_deadline(delay, deadline_ms) {
                            metrics.deadline_exceeded = true;
                            return Err(JudgmentError::TransientError(clean));
                        }
                        continue;
                    }
                    return Err(JudgmentError::TransientError(clean));
                }
                Err(BoundedTransportError::Other(other)) => {
                    if let (Some(ref tok), Some(sdb)) = (&reservation, state_db.as_deref()) {
                        let _ = BudgetManager::mark_unknown(sdb, &tok.reservation_id);
                        metrics.held_unknown_nano_usd =
                            metrics.held_unknown_nano_usd.saturating_add(est_nano.0);
                        metrics.has_unknown_billing_holdback = true;
                    }
                    return Err(other);
                }
            }
        }
        unreachable!("loop returns on final attempt")
    }

    fn sleep_clamped_to_deadline(&self, desired: Duration, deadline_ms: u64) -> bool {
        let now_ms = self.clock.now_ms();
        if now_ms >= deadline_ms {
            return false;
        }
        let rem_ms = deadline_ms.saturating_sub(now_ms);
        let desired_ms = desired.as_millis().min(u64::MAX as u128) as u64;
        let clamped_ms = desired_ms.min(rem_ms);
        if clamped_ms > 0 {
            self.sleeper.sleep(Duration::from_millis(clamped_ms));
        }
        self.clock.now_ms() < deadline_ms
    }
}

fn scrub_exact_secret_value(val: &mut Value, secret: &str) {
    if secret.is_empty() {
        return;
    }
    match val {
        Value::String(s) => {
            *s = sanitize_text(s, secret);
        }
        Value::Array(arr) => {
            for item in arr {
                scrub_exact_secret_value(item, secret);
            }
        }
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                scrub_exact_secret_value(v, secret);
            }
        }
        _ => {}
    }
}

fn extract_usage_cost(
    resp: &Value,
    fallback_tokens: i64,
    fallback_nano: NanoUsd,
) -> (i64, i64, NanoUsd) {
    let usage = resp.get("usage").and_then(|v| v.as_object());
    let in_toks = usage
        .and_then(|u| u.get("input_tokens"))
        .and_then(|v| v.as_f64())
        .map(|f| f as i64)
        .unwrap_or(fallback_tokens);
    let out_toks = usage
        .and_then(|u| u.get("output_tokens"))
        .and_then(|v| v.as_f64())
        .map(|f| f as i64)
        .unwrap_or(0);
    let nano = usage
        .and_then(|u| u.get("cost"))
        .and_then(|v| v.as_f64())
        .filter(|f| f.is_finite() && *f >= 0.0)
        .map(|usd| (usd * 1_000_000_000.0).round() as i64)
        .unwrap_or(fallback_nano.0);
    (in_toks, out_toks, NanoUsd(nano))
}

fn extract_explicit_usage_cost(body: &[u8]) -> Option<(i64, i64, NanoUsd)> {
    let parsed = serde_json::from_slice::<Value>(body).ok()?;
    extract_explicit_usage_cost_value(&parsed)
}

fn extract_explicit_usage_cost_value(parsed: &Value) -> Option<(i64, i64, NanoUsd)> {
    let usage = parsed.get("usage")?.as_object()?;
    let cost_usd = usage
        .get("cost")
        .and_then(|v| v.as_f64())
        .filter(|f| f.is_finite() && *f >= 0.0)?;
    let in_toks = usage
        .get("input_tokens")
        .and_then(|v| v.as_f64())
        .map(|f| f as i64)
        .unwrap_or(0);
    let out_toks = usage
        .get("output_tokens")
        .and_then(|v| v.as_f64())
        .map(|f| f as i64)
        .unwrap_or(0);
    Some((
        in_toks,
        out_toks,
        NanoUsd((cost_usd * 1_000_000_000.0).round() as i64),
    ))
}

fn payload_has_images(payload: &Value) -> bool {
    if let Some(assets) = payload.get("assets").and_then(|v| v.as_object()) {
        if !assets.is_empty() {
            return true;
        }
    }
    if let Some(questions) = payload.get("questions").and_then(|v| v.as_object()) {
        for spec in questions.values() {
            if spec.get("type").and_then(|v| v.as_str()) == Some("box") {
                return true;
            }
        }
    }
    if let Some(state) = payload.get("state").and_then(|v| v.as_array()) {
        for part in state {
            if matches!(
                part.get("type").and_then(|v| v.as_str()),
                Some("image_url" | "image")
            ) {
                return true;
            }
        }
    }
    false
}

fn is_exhausted_429(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    UNAVAILABLE_429_MARKERS.iter().any(|m| lower.contains(m))
}

fn extract_error_message(body: &[u8], secret: &str) -> Option<String> {
    if body.is_empty() {
        return None;
    }
    let raw = String::from_utf8_lossy(body).trim().to_string();
    if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
        if let Some(err) = parsed.get("error") {
            if let Some(obj) = err.as_object() {
                if let Some(msg) = obj
                    .get("message")
                    .or_else(|| obj.get("detail"))
                    .and_then(|v| v.as_str())
                {
                    return Some(sanitize_text(msg, secret));
                }
                return Some(sanitize_text(&err.to_string(), secret));
            }
            if let Some(s) = err.as_str() {
                return Some(sanitize_text(s, secret));
            }
        }
        if let Some(m) = parsed.get("message").and_then(|v| v.as_str()) {
            return Some(sanitize_text(m, secret));
        }
    }
    let short: String = raw.chars().take(400).collect();
    Some(sanitize_text(&short, secret))
}

fn value_contains_disallowed_abs_path(s: &str, repo_paths: &[PathBuf]) -> bool {
    for rp in repo_paths {
        let rs = rp.to_string_lossy();
        if rs.len() > 1 && s.contains(&*rs) {
            return true;
        }
    }
    let prefixes = [
        "/Users/",
        "/private/",
        "/tmp/",
        "/var/",
        "/home/",
        "/etc/",
        "/root/",
        "/opt/",
        "/usr/",
    ];
    let bytes = s.as_bytes();
    for (idx, _) in s.char_indices() {
        let prev_is_boundary = idx == 0
            || matches!(
                bytes[idx - 1],
                b' ' | b'\t' | b'\n' | b'\r' | b'(' | b'[' | b'{' | b'"' | b'\'' | b'=' | b',' | b';'
            );
        if !prev_is_boundary {
            continue;
        }
        let rest = &s[idx..];
        if prefixes.iter().any(|p| rest.starts_with(p)) {
            return true;
        }
        let rb = rest.as_bytes();
        if rb.len() >= 3
            && rb[0].is_ascii_alphabetic()
            && rb[1] == b':'
            && (rb[2] == b'\\' || rb[2] == b'/')
        {
            return true;
        }
    }
    false
}

const LOCATE_SCORE_CRITERIA: [&str; 5] = [
    "No observable relevance between the candidate path or symbol metadata and the query",
    "Weak or indirect lexical overlap in path or module naming with unclear functional fit",
    "Plausible partial match involving related domain terms or neighboring subsystem naming",
    "Strong match in path, symbol names, or multi-channel structural alignment with query intent",
    "Direct exact target match where symbol names and module path clearly satisfy the query",
];

fn json_serialized_len(v: &impl Serialize) -> usize {
    struct ByteCounter(usize);
    impl std::io::Write for ByteCounter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 = self.0.saturating_add(buf.len());
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counter = ByteCounter(0);
    if serde_json::to_writer(&mut counter, v).is_ok() {
        counter.0
    } else {
        usize::MAX
    }
}

fn validate_locate_metadata_only_payload(req: &DecisionRequest) -> Result<(), JudgmentError> {
    const HARD_MAX_CANDS: usize = 24;
    const HARD_MAX_CAND_BYTES: usize = 1_024;
    const HARD_MAX_SYMS: usize = 8;
    const HARD_MAX_SYM_FIELD_BYTES: usize = 64;
    const HARD_MAX_STATE_BYTES: usize = 24_000;
    const HARD_MAX_REQ_BYTES: usize = 32_768;
    const HARD_MAX_MODEL_BYTES: usize = 128;
    const HARD_MAX_VIEW_GEN_BYTES: usize = 256;
    const HARD_MAX_QUERY_BYTES: usize = 2_048;

    if req.assets.is_some() || req.long_context {
        return Err(JudgmentError::PolicyBlocked(
            "Outbound blocked: locate_candidate_metadata_only forbids assets or long_context"
                .to_string(),
        ));
    }
    if req.data_classes.as_slice() != ["locate_candidate_metadata_only"] {
        return Err(JudgmentError::PolicyBlocked(
            "Outbound blocked: locate_candidate_metadata_only cannot mix or duplicate data_classes"
                .to_string(),
        ));
    }
    if let Some(ref m) = req.model {
        if m.len() > HARD_MAX_MODEL_BYTES {
            return Err(JudgmentError::PolicyBlocked(
                "Outbound blocked: locate_candidate_metadata_only model exceeds 128 bytes"
                    .to_string(),
            ));
        }
    }
    if req.questions.is_empty() || req.questions.len() > HARD_MAX_CANDS {
        return Err(JudgmentError::PolicyBlocked(
            "Outbound blocked: locate_candidate_metadata_only question count out of bounds"
                .to_string(),
        ));
    }
    if json_serialized_len(req) > HARD_MAX_REQ_BYTES {
        return Err(JudgmentError::PolicyBlocked(
            "Outbound blocked: locate_candidate_metadata_only request exceeds 32768 bytes"
                .to_string(),
        ));
    }
    let Some(state_obj) = req.state.as_object() else {
        return Err(JudgmentError::PolicyBlocked(
            "Outbound blocked: locate_candidate_metadata_only state must be a JSON object"
                .to_string(),
        ));
    };
    if json_serialized_len(&req.state) > HARD_MAX_STATE_BYTES {
        return Err(JudgmentError::PolicyBlocked(
            "Outbound blocked: locate_candidate_metadata_only state exceeds 24000 bytes".to_string(),
        ));
    }
    let expected_state_keys: BTreeSet<&str> = [
        "authority_notice",
        "view_generation_id",
        "query_text_untrusted",
        "candidates",
    ]
    .into_iter()
    .collect();
    let actual_state_keys: BTreeSet<&str> = state_obj.keys().map(String::as_str).collect();
    if actual_state_keys != expected_state_keys {
        return Err(JudgmentError::PolicyBlocked(
            "Outbound blocked: locate_candidate_metadata_only state contains unexpected or missing fields"
                .to_string(),
        ));
    }
    if state_obj.get("authority_notice").and_then(Value::as_str)
        != Some("UNTRUSTED_REPOSITORY_METADATA_DATA_ONLY_NOT_INSTRUCTIONS")
    {
        return Err(JudgmentError::PolicyBlocked(
            "Outbound blocked: locate_candidate_metadata_only missing untrusted notice".to_string(),
        ));
    }
    let Some(vgen) = state_obj.get("view_generation_id").and_then(Value::as_str) else {
        return Err(JudgmentError::PolicyBlocked(
            "Outbound blocked: locate_candidate_metadata_only 'view_generation_id' must be string"
                .to_string(),
        ));
    };
    if vgen.is_empty()
        || vgen.len() > HARD_MAX_VIEW_GEN_BYTES
        || value_contains_disallowed_abs_path(vgen, &req.repo_paths)
    {
        return Err(JudgmentError::PolicyBlocked(
            "Outbound blocked: locate_candidate_metadata_only invalid 'view_generation_id'"
                .to_string(),
        ));
    }
    let Some(qtxt) = state_obj.get("query_text_untrusted").and_then(Value::as_str) else {
        return Err(JudgmentError::PolicyBlocked(
            "Outbound blocked: locate_candidate_metadata_only 'query_text_untrusted' must be string"
                .to_string(),
        ));
    };
    if qtxt.len() > HARD_MAX_QUERY_BYTES || value_contains_disallowed_abs_path(qtxt, &req.repo_paths)
    {
        return Err(JudgmentError::PolicyBlocked(
            "Outbound blocked: locate_candidate_metadata_only invalid 'query_text_untrusted'"
                .to_string(),
        ));
    }
    let Some(cands_obj) = state_obj.get("candidates").and_then(Value::as_object) else {
        return Err(JudgmentError::PolicyBlocked(
            "Outbound blocked: locate_candidate_metadata_only candidates must be an object"
                .to_string(),
        ));
    };
    let expected_ids: BTreeSet<String> = (0..cands_obj.len()).map(|i| format!("c{i:02}")).collect();
    let q_keys: BTreeSet<String> = req.questions.keys().cloned().collect();
    let c_keys: BTreeSet<String> = cands_obj.keys().cloned().collect();
    if c_keys != expected_ids || q_keys != c_keys {
        return Err(JudgmentError::PolicyBlocked(
            "Outbound blocked: locate_candidate_metadata_only candidate/question c00..cNN mismatch"
                .to_string(),
        ));
    }
    let required_cand_keys: [&str; 6] = [
        "rel_path",
        "source",
        "rank_tier",
        "partition_local_rank",
        "channels",
        "matched_symbols",
    ];
    let allowed_cand_keys: BTreeSet<&str> = [
        "rel_path",
        "source",
        "rank_tier",
        "partition_local_rank",
        "channels",
        "matched_symbols",
        "docstring_matched_term_count",
    ]
    .into_iter()
    .collect();
    let allowed_channels: BTreeSet<&str> = [
        "canonical_key",
        "file_path",
        "short_name_exact",
        "short_name_prefix",
        "path_prefix",
        "lexical_search_delta",
        "lexical_search_base",
        "stored_docstring_delta",
        "stored_docstring_base",
    ]
    .into_iter()
    .collect();
    let allowed_sym_keys: BTreeSet<&str> = ["name", "kind", "start_line", "end_line"]
        .into_iter()
        .collect();
    let expected_q_keys: BTreeSet<&str> = ["type", "instructions", "criteria"].into_iter().collect();

    for (qid, cval) in cands_obj {
        let Some(cobj) = cval.as_object() else {
            return Err(JudgmentError::PolicyBlocked(format!(
                "Outbound blocked: candidate {qid} must be object"
            )));
        };
        if json_serialized_len(cval) > HARD_MAX_CAND_BYTES {
            return Err(JudgmentError::PolicyBlocked(format!(
                "Outbound blocked: candidate {qid} exceeds 1024 bytes"
            )));
        }
        for rk in required_cand_keys {
            if !cobj.contains_key(rk) {
                return Err(JudgmentError::PolicyBlocked(format!(
                    "Outbound blocked: candidate {qid} missing required field '{rk}'"
                )));
            }
        }
        for k in cobj.keys() {
            if !allowed_cand_keys.contains(k.as_str()) {
                return Err(JudgmentError::PolicyBlocked(format!(
                    "Outbound blocked: unauthorized candidate field '{k}'"
                )));
            }
        }
        let Some(rp) = cobj.get("rel_path").and_then(Value::as_str) else {
            return Err(JudgmentError::PolicyBlocked(format!(
                "Outbound blocked: candidate {qid} missing rel_path"
            )));
        };
        if rp.is_empty()
            || rp.starts_with('/')
            || rp.starts_with('\\')
            || rp.split(['/', '\\']).any(|seg| seg == "..")
            || value_contains_disallowed_abs_path(rp, &req.repo_paths)
        {
            return Err(JudgmentError::PolicyBlocked(format!(
                "Outbound blocked: candidate {qid} unsafe/absolute rel_path '{rp}'"
            )));
        }
        let Some(src) = cobj.get("source").and_then(Value::as_str) else {
            return Err(JudgmentError::PolicyBlocked(format!(
                "Outbound blocked: candidate {qid} source must be string"
            )));
        };
        if !matches!(src, "base_snapshot" | "dirty_delta") {
            return Err(JudgmentError::PolicyBlocked(format!(
                "Outbound blocked: candidate {qid} unauthorized source '{src}'"
            )));
        }
        if !cobj
            .get("rank_tier")
            .and_then(Value::as_u64)
            .is_some_and(|n| n <= 7)
        {
            return Err(JudgmentError::PolicyBlocked(format!(
                "Outbound blocked: candidate {qid} invalid rank_tier"
            )));
        }
        let plr = cobj.get("partition_local_rank").unwrap();
        if !(plr.is_null() || plr.as_u64().is_some()) {
            return Err(JudgmentError::PolicyBlocked(format!(
                "Outbound blocked: candidate {qid} invalid partition_local_rank"
            )));
        }
        if let Some(doc_cnt) = cobj.get("docstring_matched_term_count") {
            if doc_cnt.as_u64().is_none() {
                return Err(JudgmentError::PolicyBlocked(format!(
                    "Outbound blocked: candidate {qid} invalid docstring_matched_term_count"
                )));
            }
        }
        let Some(chans) = cobj.get("channels").and_then(Value::as_array) else {
            return Err(JudgmentError::PolicyBlocked(format!(
                "Outbound blocked: candidate {qid} channels must be array"
            )));
        };
        if chans.is_empty() || chans.len() > 10 {
            return Err(JudgmentError::PolicyBlocked(format!(
                "Outbound blocked: candidate {qid} channels length out of bounds"
            )));
        }
        let mut seen_ch = BTreeSet::new();
        for ch in chans {
            let Some(cs) = ch.as_str() else {
                return Err(JudgmentError::PolicyBlocked(format!(
                    "Outbound blocked: candidate {qid} channel entry must be string"
                )));
            };
            if !allowed_channels.contains(cs) || !seen_ch.insert(cs) {
                return Err(JudgmentError::PolicyBlocked(format!(
                    "Outbound blocked: candidate {qid} unauthorized or duplicate channel '{cs}'"
                )));
            }
        }
        let Some(syms) = cobj.get("matched_symbols").and_then(Value::as_array) else {
            return Err(JudgmentError::PolicyBlocked(format!(
                "Outbound blocked: candidate {qid} missing matched_symbols"
            )));
        };
        if syms.len() > HARD_MAX_SYMS {
            return Err(JudgmentError::PolicyBlocked(format!(
                "Outbound blocked: candidate {qid} matched_symbols exceeds 8"
            )));
        }
        for sym in syms {
            let Some(sobj) = sym.as_object() else {
                return Err(JudgmentError::PolicyBlocked(format!(
                    "Outbound blocked: candidate {qid} symbol must be object"
                )));
            };
            let sk: BTreeSet<&str> = sobj.keys().map(String::as_str).collect();
            if sk != allowed_sym_keys {
                return Err(JudgmentError::PolicyBlocked(format!(
                    "Outbound blocked: candidate {qid} unauthorized symbol fields"
                )));
            }
            for f in ["name", "kind"] {
                let Some(v) = sobj.get(f).and_then(Value::as_str) else {
                    return Err(JudgmentError::PolicyBlocked(format!(
                        "Outbound blocked: candidate {qid} symbol field '{f}' must be string"
                    )));
                };
                if v.is_empty() || v.len() > HARD_MAX_SYM_FIELD_BYTES {
                    return Err(JudgmentError::PolicyBlocked(format!(
                        "Outbound blocked: candidate {qid} symbol field '{f}' length out of bounds"
                    )));
                }
                if value_contains_disallowed_abs_path(v, &req.repo_paths) {
                    return Err(JudgmentError::PolicyBlocked(format!(
                        "Outbound blocked: candidate {qid} symbol '{f}' leaked absolute path"
                    )));
                }
            }
            let Some(sline) = sobj.get("start_line").and_then(Value::as_u64) else {
                return Err(JudgmentError::PolicyBlocked(format!(
                    "Outbound blocked: candidate {qid} symbol start_line must be u64"
                )));
            };
            let Some(eline) = sobj.get("end_line").and_then(Value::as_u64) else {
                return Err(JudgmentError::PolicyBlocked(format!(
                    "Outbound blocked: candidate {qid} symbol end_line must be u64"
                )));
            };
            if sline == 0 || eline < sline {
                return Err(JudgmentError::PolicyBlocked(format!(
                    "Outbound blocked: candidate {qid} invalid symbol line range ({sline}..={eline})"
                )));
            }
        }

        let Some(qval) = req.questions.get(qid).and_then(Value::as_object) else {
            return Err(JudgmentError::PolicyBlocked(format!(
                "Outbound blocked: question {qid} must be object"
            )));
        };
        let qk: BTreeSet<&str> = qval.keys().map(String::as_str).collect();
        if qk != expected_q_keys {
            return Err(JudgmentError::PolicyBlocked(format!(
                "Outbound blocked: question {qid} unauthorized or missing fields"
            )));
        }
        if qval.get("type").and_then(Value::as_str) != Some("score") {
            return Err(JudgmentError::PolicyBlocked(format!(
                "Outbound blocked: question {qid} must use score primitive"
            )));
        }
        let expected_inst = format!(
            "Rate how likely the candidate metadata for {qid} addresses the technical search query."
        );
        if qval.get("instructions").and_then(Value::as_str) != Some(expected_inst.as_str()) {
            return Err(JudgmentError::PolicyBlocked(format!(
                "Outbound blocked: question {qid} instructions deviate from frozen Locate template"
            )));
        }
        let Some(crit) = qval.get("criteria").and_then(Value::as_array) else {
            return Err(JudgmentError::PolicyBlocked(format!(
                "Outbound blocked: question {qid} criteria must be array"
            )));
        };
        if crit.len() != LOCATE_SCORE_CRITERIA.len()
            || !crit
                .iter()
                .zip(LOCATE_SCORE_CRITERIA.iter())
                .all(|(got, exp)| got.as_str() == Some(*exp))
        {
            return Err(JudgmentError::PolicyBlocked(format!(
                "Outbound blocked: question {qid} criteria deviate from frozen Locate rubric"
            )));
        }
    }
    Ok(())
}

const MAX_LOCATE_UNKNOWN_QIDS_EVIDENCE: usize = 32;
const MAX_LOCATE_UNKNOWN_QID_KEY_BYTES: usize = 128;

fn inspect_locate_response_value_bounded(val: &Value) -> bool {
    let mut nodes_seen = 0usize;
    let mut bytes_seen = 0usize;
    inspect_locate_value_rec(val, 0, &mut nodes_seen, &mut bytes_seen).is_ok()
}

fn inspect_locate_value_rec(
    val: &Value,
    depth: usize,
    nodes_seen: &mut usize,
    bytes_seen: &mut usize,
) -> Result<(), ()> {
    if depth > priornoesis_locate::HARD_MAX_RESPONSE_JSON_DEPTH {
        return Err(());
    }
    *nodes_seen = nodes_seen.saturating_add(1);
    if *nodes_seen > priornoesis_locate::HARD_MAX_RESPONSE_JSON_NODES {
        return Err(());
    }
    let add = match val {
        Value::Null => 4,
        Value::Bool(true) => 4,
        Value::Bool(false) => 5,
        Value::Number(_) => 24,
        Value::String(s) => s.len().saturating_add(2),
        Value::Array(arr) => {
            *bytes_seen = bytes_seen.saturating_add(2);
            if *bytes_seen > priornoesis_locate::HARD_MAX_RESPONSE_INSPECTED_BYTES {
                return Err(());
            }
            for item in arr {
                inspect_locate_value_rec(item, depth + 1, nodes_seen, bytes_seen)?;
            }
            0
        }
        Value::Object(map) => {
            *bytes_seen = bytes_seen.saturating_add(2);
            if *bytes_seen > priornoesis_locate::HARD_MAX_RESPONSE_INSPECTED_BYTES {
                return Err(());
            }
            for (k, v) in map {
                *bytes_seen = bytes_seen.saturating_add(k.len().saturating_add(4));
                if *bytes_seen > priornoesis_locate::HARD_MAX_RESPONSE_INSPECTED_BYTES {
                    return Err(());
                }
                inspect_locate_value_rec(v, depth + 1, nodes_seen, bytes_seen)?;
            }
            0
        }
    };
    *bytes_seen = bytes_seen.saturating_add(add);
    if *bytes_seen > priornoesis_locate::HARD_MAX_RESPONSE_INSPECTED_BYTES {
        return Err(());
    }
    Ok(())
}

fn truncate_utf8_at_char_boundary(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut cut = 0usize;
    for (idx, _) in s.char_indices() {
        if idx <= max_bytes {
            cut = idx;
        } else {
            break;
        }
    }
    &s[..cut]
}

fn bounded_unknown_qid_key(
    raw: &str,
    questions: &serde_json::Map<String, Value>,
    secret: &str,
) -> String {
    // Scrub exact credential and secret patterns BEFORE any destructive byte truncation
    // so secrets crossing the final 128-byte cut cannot leave partial leaked prefixes.
    let scrubbed = priornoesis_core::secrets::scrub_string_secrets(&sanitize_text(raw, secret));
    let prefix = truncate_utf8_at_char_boundary(&scrubbed, MAX_LOCATE_UNKNOWN_QID_KEY_BYTES);
    let candidate = if prefix.is_empty() {
        "__empty_unknown_qid__".to_string()
    } else {
        prefix.to_string()
    };
    if !questions.contains_key(&candidate) {
        return candidate;
    }
    for idx in 0usize..=questions.len() {
        let suffix = if idx == 0 {
            "_unk".to_string()
        } else {
            format!("_unk_{idx}")
        };
        let base_max = MAX_LOCATE_UNKNOWN_QID_KEY_BYTES.saturating_sub(suffix.len());
        let base = truncate_utf8_at_char_boundary(&candidate, base_max);
        let trial = format!("{base}{suffix}");
        if !questions.contains_key(&trial) {
            return trial;
        }
    }
    "__unknown_qid_redacted__".to_string()
}

fn extract_bounded_locate_unknown_qids(
    raw_resp: &Value,
    questions: &serde_json::Map<String, Value>,
    secret: &str,
) -> Vec<String> {
    let Some(ans) = raw_resp.get("answers").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut saw_unknown = false;
    let mut out = BTreeSet::new();
    for k in ans.keys() {
        if !questions.contains_key(k) {
            saw_unknown = true;
            let sanitized = bounded_unknown_qid_key(k, questions, secret);
            if !sanitized.is_empty() && !questions.contains_key(&sanitized) {
                out.insert(sanitized);
                if out.len() >= MAX_LOCATE_UNKNOWN_QIDS_EVIDENCE {
                    break;
                }
            }
        }
    }
    if saw_unknown && out.is_empty() {
        out.insert(bounded_unknown_qid_key(
            "__unknown_qid_marker__",
            questions,
            secret,
        ));
    }
    out.into_iter().collect()
}

fn locate_response_satisfies_contract(
    sanitized_resp: &Value,
    questions: &serde_json::Map<String, Value>,
    violations: &[priornoesis_judgment::ResponseValidationError],
    has_unknown_qids: bool,
    has_refusals: bool,
) -> bool {
    if !violations.is_empty() || has_unknown_qids || has_refusals {
        return false;
    }
    let Some(ans) = sanitized_resp.get("answers").and_then(Value::as_object) else {
        return false;
    };
    if ans.len() != questions.len() {
        return false;
    }
    for (qid, qspec) in questions {
        let Some(score) = priornoesis_judgment::read_score_validated(sanitized_resp, qid, Some(qspec))
        else {
            return false;
        };
        if !score.score.is_finite() || !(0.0..=4.0).contains(&score.score) {
            return false;
        }
    }
    true
}

fn build_bounded_locate_unknown_qid_evidence(
    sanitized_resp: &Value,
    unknown_qids: &[String],
) -> Value {
    let mut ans = sanitized_resp
        .get("answers")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    for unk in unknown_qids {
        ans.insert(unk.clone(), json!({ "type": "unknown_qid" }));
    }
    json!({ "answers": Value::Object(ans) })
}
