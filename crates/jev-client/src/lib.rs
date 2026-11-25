pub mod batch;
pub mod breaker;
pub mod budget;
pub mod cache;
pub mod transport;

pub use budget::{BudgetLimits, BudgetManager, ReservationToken};
pub use transport::{
    HttpMethod, HttpRequest, HttpResponse, HttpTransport, MockTransport, RealSleeper,
    RecordingSleeper, ReqwestTransport, Sleeper,
};

use jev_core::policy::evaluate_outbound_policy;
use jev_core::secrets::{load_key_and_provider, sanitize_text, scrub_payload_secrets, SecretApiKey};
use jev_core::{estimate_tokens, now_unix_secs};
use jev_judgment::{
    validate_and_sanitize_response, DecisionBackend, DecisionRequest, DecisionResponse,
    JudgmentError, ValidationMode,
};
use jev_storage::{LockWaitBudget, StorageManager};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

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
        let env_base = std::env::var("JEV_BASE_URL")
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

pub struct JevClient {
    api_key: SecretApiKey,
    pub key_file: PathBuf,
    pub provider: ProviderConfig,
    pub config: ClientConfig,
    pub storage: StorageManager,
    transport: Arc<dyn HttpTransport>,
    sleeper: Arc<dyn Sleeper>,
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
            api_key,
            key_file,
            provider,
            config,
            storage,
            transport,
            sleeper,
        })
    }

    fn request_json(
        &self,
        method: HttpMethod,
        url: &str,
        body: Option<Vec<u8>>,
        extra_headers: BTreeMap<String, String>,
    ) -> Result<(Value, usize), JudgmentError> {
        let secret = self.api_key.expose();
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
            match self.transport.execute(&req, &self.api_key) {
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

                    let msg = extract_error_message(&resp.body, secret)
                        .unwrap_or_else(|| format!("HTTP {}", resp.status));
                    let status = resp.status;

                    if matches!(status, 401..=403) {
                        let full = format!("API key unavailable (HTTP {status}): {msg}");
                        if let Ok(cdb) = self.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL) {
                            breaker::trip_circuit_breaker(
                                &cdb,
                                &self.key_file,
                                &self.provider.name,
                                &self.provider.base_url,
                                Some(status),
                                &full,
                            );
                        }
                        return Err(JudgmentError::KeyUnavailable(full));
                    }

                    if status == 429 {
                        if is_exhausted_429(&msg) {
                            let full =
                                format!("API key quota/credit exhausted (HTTP 429): {msg}");
                            if let Ok(cdb) =
                                self.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL)
                            {
                                breaker::trip_circuit_breaker(
                                    &cdb,
                                    &self.key_file,
                                    &self.provider.name,
                                    &self.provider.base_url,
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
                Err(JudgmentError::TransientError(reason)) => {
                    let clean = sanitize_text(&reason, secret);
                    if attempt < self.config.max_retries {
                        let delay = (1u64 << attempt) as f64;
                        self.sleeper.sleep(Duration::from_secs_f64(delay));
                        attempt += 1;
                        continue;
                    }
                    return Err(JudgmentError::TransientError(clean));
                }
                Err(other) => return Err(other),
            }
        }
    }

    pub fn verify(&self) -> Result<Value, JudgmentError> {
        if self.config.offline {
            return Err(JudgmentError::PolicyBlocked(
                "Verify blocked: --offline mode is active.".to_string(),
            ));
        }
        let (resp, _) = self.request_json(
            HttpMethod::Get,
            &self.provider.verify_url(),
            None,
            BTreeMap::new(),
        )?;
        let mut details = serde_json::Map::new();
        if self.provider.name == "openrouter" {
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
                            &self.key_file,
                            &self.provider.name,
                            &self.provider.base_url,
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
                                &self.key_file,
                                &self.provider.name,
                                &self.provider.base_url,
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
            breaker::clear_circuit_breaker(
                &cdb,
                &self.key_file,
                &self.provider.name,
                &self.provider.base_url,
            );
        }

        Ok(json!({
            "ok": true,
            "provider": self.provider.name,
            "default_model": self.provider.default_model,
            "endpoint": self.provider.decide_url(),
            "details": Value::Object(details),
        }))
    }
}

impl DecisionBackend for JevClient {
    fn decide(&self, req: &DecisionRequest) -> Result<DecisionResponse, JudgmentError> {
        if req.questions.is_empty() {
            return Err(JudgmentError::BadRequest(
                "Payload must include non-empty 'questions'.".to_string(),
            ));
        }

        // 1. Policy-Before-Cache (ADR-006): NEVER read cache or touch HTTP if policy blocks!
        let repo_opt = (!req.repo_paths.is_empty()).then_some(req.repo_paths.as_slice());
        let dc_opt = (!req.data_classes.is_empty()).then_some(req.data_classes.as_slice());
        let policy_eval = evaluate_outbound_policy(repo_opt, dc_opt, false, self.config.offline)
            .map_err(|e| JudgmentError::PolicyBlocked(e.to_string()))?;

        // 2. Build scrubbed canonical payload
        let model = req
            .model
            .clone()
            .filter(|m| !m.trim().is_empty())
            .unwrap_or_else(|| self.provider.default_model.clone());
        let mut payload = json!({
            "state": req.state,
            "questions": req.questions,
            "model": model,
        });
        if let Some(ref assets) = req.assets {
            payload["assets"] = assets.clone();
        }
        scrub_payload_secrets(&mut payload);

        let cache_key = cache::compute_cache_key(
            &self.provider.name,
            &self.provider.decide_url(),
            &model,
            &payload,
            &policy_eval.policy_scope_hash,
        );

        let cache_db = self
            .storage
            .open_cache_db(LockWaitBudget::DEFAULT_RECALL)
            .ok();

        // 3. Check validated response cache
        if self.config.use_cache {
            if let Some(ref cdb) = cache_db {
                if let Some(cached) = cache::get_cached_response(cdb, &cache_key) {
                    return Ok(DecisionResponse::from_value(cached));
                }
            }
        }

        // 4. Circuit breaker check
        if let Some(ref cdb) = cache_db {
            breaker::check_circuit_breaker(
                cdb,
                &self.key_file,
                &self.provider.name,
                &self.provider.base_url,
            )?;
        }

        // 5. TypeSafe danger-zone headers
        let mut extra_headers = BTreeMap::new();
        let long_ctx = req.long_context
            || matches!(
                std::env::var("JEV_LONG_CONTEXT")
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase()
                    .as_str(),
                "1" | "true" | "yes"
            );
        if self.provider.name == "typesafe" {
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

        // 6. Fail-closed StateDb open when budget limits are active (P0-04)
        let est_tokens = estimate_tokens(&String::from_utf8_lossy(&body_bytes)) as i64;
        let mut state_db = if self.config.budget_limits.is_some() {
            Some(
                self.storage
                    .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
                    .map_err(|e| {
                        JudgmentError::PolicyBlocked(format!(
                            "Budget enforcement failed closed (state DB unavailable): {e}"
                        ))
                    })?,
            )
        } else {
            None
        };

        let resp_val = match self.execute_decide_attempts(
            &self.provider.decide_url(),
            &body_bytes,
            &extra_headers,
            est_tokens,
            state_db.as_mut(),
        ) {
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

        // 7. Request-aware fail-closed validation & per-question sanitization (P0-05)
        let sanitized =
            validate_and_sanitize_response(req, &resp_val, self.config.validation_mode)?;
        if sanitized.violations.is_empty() && self.config.use_cache {
            if let Some(ref cdb) = cache_db {
                cache::store_cached_response(
                    cdb,
                    &cache_key,
                    &self.provider.name,
                    &model,
                    &policy_eval.policy_scope_hash,
                    &sanitized.value,
                );
            }
        } else if !sanitized.violations.is_empty()
            && sanitized.valid_or_refusal_count == 0
            && self.config.validation_mode == ValidationMode::Strict
        {
            let summary = sanitized
                .violations
                .iter()
                .map(|v| v.to_string())
                .collect::<Vec<_>>()
                .join("; ");
            return Err(JudgmentError::TransientError(format!(
                "JEV response failed strict validation: {summary}"
            )));
        }

        if self.config.record_telemetry && self.config.caller != "batch_worker" {
            if let Some(ref cdb) = cache_db {
                let repo_hint = req.repo_paths.first().map(|p| p.to_string_lossy().into_owned());
                let _ = cdb.record_telemetry_event(
                    "jev",
                    "decide",
                    true,
                    "cli",
                    &self.config.caller,
                    repo_hint.as_deref(),
                    &json!({"questions": req.questions.len(), "ts": now_unix_secs()}),
                );
            }
        }

        Ok(DecisionResponse::from_value(sanitized.value))
    }
}

impl JevClient {
    fn execute_decide_attempts(
        &self,
        url: &str,
        body_bytes: &[u8],
        extra_headers: &BTreeMap<String, String>,
        est_tokens: i64,
        mut state_db: Option<&mut jev_storage::StateDb>,
    ) -> Result<Value, JudgmentError> {
        let secret = self.api_key.expose();
        let est_nano = NanoUsd(self.config.estimated_request_nano_usd.max(1));

        for attempt in 0..=self.config.max_retries {
            let reservation = match (&self.config.budget_limits, state_db.as_deref_mut()) {
                (Some(limits), Some(sdb)) => {
                    let tok = BudgetManager::reserve(
                        sdb,
                        &self.config.task_session_key,
                        limits,
                        1,
                        est_tokens,
                        est_nano,
                        120.0,
                    )?;
                    BudgetManager::mark_in_flight(sdb, &tok.reservation_id)?;
                    Some(tok)
                }
                _ => None,
            };

            let http_req = HttpRequest {
                method: HttpMethod::Post,
                url: url.to_string(),
                body: Some(body_bytes.to_vec()),
                extra_headers: extra_headers.clone(),
                timeout: self.config.timeout,
            };

            match self.transport.execute(&http_req, &self.api_key) {
                Ok(resp) => {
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
                                if let (Some(ref tok), Some(sdb)) =
                                    (&reservation, state_db.as_deref_mut())
                                {
                                    let (act_tok, act_nano) =
                                        extract_usage_cost(&parsed, est_tokens, est_nano);
                                    BudgetManager::settle(
                                        sdb,
                                        &tok.reservation_id,
                                        1,
                                        act_tok,
                                        act_nano,
                                    )?;
                                }
                                return Ok(parsed);
                            }
                            Err(e) => {
                                // Server returned 2xx with unreadable body -> cost uncertain -> UNKNOWN
                                if let (Some(ref tok), Some(sdb)) =
                                    (&reservation, state_db.as_deref())
                                {
                                    let _ = BudgetManager::mark_unknown(sdb, &tok.reservation_id);
                                }
                                return Err(e);
                            }
                        }
                    }

                    let msg = extract_error_message(&resp.body, secret)
                        .unwrap_or_else(|| format!("HTTP {}", resp.status));
                    let status = resp.status;

                    if matches!(status, 401..=403) {
                        if let (Some(ref tok), Some(sdb)) = (&reservation, state_db.as_deref_mut())
                        {
                            let (act_tok, act_nano) =
                                extract_explicit_usage_cost(&resp.body).unwrap_or((0, NanoUsd(0)));
                            let _ = BudgetManager::settle(
                                sdb,
                                &tok.reservation_id,
                                1,
                                act_tok,
                                act_nano,
                            );
                        }
                        let full = format!("API key unavailable (HTTP {status}): {msg}");
                        if let Ok(cdb) = self.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL) {
                            breaker::trip_circuit_breaker(
                                &cdb,
                                &self.key_file,
                                &self.provider.name,
                                &self.provider.base_url,
                                Some(status),
                                &full,
                            );
                        }
                        return Err(JudgmentError::KeyUnavailable(full));
                    }

                    if status == 429 {
                        if is_exhausted_429(&msg) {
                            if let (Some(ref tok), Some(sdb)) =
                                (&reservation, state_db.as_deref_mut())
                            {
                                let (act_tok, act_nano) = extract_explicit_usage_cost(&resp.body)
                                    .unwrap_or((0, NanoUsd(0)));
                                let _ = BudgetManager::settle(
                                    sdb,
                                    &tok.reservation_id,
                                    1,
                                    act_tok,
                                    act_nano,
                                );
                            }
                            let full =
                                format!("API key quota/credit exhausted (HTTP 429): {msg}");
                            if let Ok(cdb) =
                                self.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL)
                            {
                                breaker::trip_circuit_breaker(
                                    &cdb,
                                    &self.key_file,
                                    &self.provider.name,
                                    &self.provider.base_url,
                                    Some(status),
                                    &full,
                                );
                            }
                            return Err(JudgmentError::KeyUnavailable(full));
                        }
                        if let (Some(ref tok), Some(sdb)) = (&reservation, state_db.as_deref_mut())
                        {
                            let (act_tok, act_nano) =
                                extract_explicit_usage_cost(&resp.body).unwrap_or((0, NanoUsd(0)));
                            let _ = BudgetManager::settle(
                                sdb,
                                &tok.reservation_id,
                                1,
                                act_tok,
                                act_nano,
                            );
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
                            continue;
                        }
                        return Err(JudgmentError::RateLimited(format!(
                            "Rate limited after retries (HTTP 429): {msg}"
                        )));
                    }

                    if matches!(status, 400 | 413 | 415 | 422) {
                        if let (Some(ref tok), Some(sdb)) = (&reservation, state_db.as_deref_mut())
                        {
                            if let Some((act_tok, act_nano)) =
                                extract_explicit_usage_cost(&resp.body)
                            {
                                let _ = BudgetManager::settle(
                                    sdb,
                                    &tok.reservation_id,
                                    1,
                                    act_tok,
                                    act_nano,
                                );
                            } else {
                                // Billing unconfirmed by provider on 4xx -> hold conservative reservation as UNKNOWN
                                let _ = BudgetManager::mark_unknown(sdb, &tok.reservation_id);
                            }
                        }
                        return Err(JudgmentError::BadRequest(format!(
                            "Invalid request (HTTP {status}): {msg}"
                        )));
                    }

                    // Server 5xx or unexpected status: request may have incurred cost -> mark UNKNOWN
                    if let (Some(ref tok), Some(sdb)) = (&reservation, state_db.as_deref()) {
                        let _ = BudgetManager::mark_unknown(sdb, &tok.reservation_id);
                    }
                    if status >= 500 {
                        if attempt < self.config.max_retries {
                            let delay = (1u64 << attempt) as f64;
                            self.sleeper.sleep(Duration::from_secs_f64(delay));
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
                Err(JudgmentError::TransientError(reason)) => {
                    // Timeout / network error after send -> hold reservation as UNKNOWN (ADR-005)!
                    if let (Some(ref tok), Some(sdb)) = (&reservation, state_db.as_deref()) {
                        let _ = BudgetManager::mark_unknown(sdb, &tok.reservation_id);
                    }
                    let clean = sanitize_text(&reason, secret);
                    if attempt < self.config.max_retries {
                        let delay = (1u64 << attempt) as f64;
                        self.sleeper.sleep(Duration::from_secs_f64(delay));
                        continue;
                    }
                    return Err(JudgmentError::TransientError(clean));
                }
                Err(other) => {
                    if let (Some(ref tok), Some(sdb)) = (&reservation, state_db.as_deref()) {
                        let _ = BudgetManager::release(sdb, &tok.reservation_id);
                    }
                    return Err(other);
                }
            }
        }
        unreachable!("loop returns on final attempt")
    }
}

fn extract_usage_cost(resp: &Value, fallback_tokens: i64, fallback_nano: NanoUsd) -> (i64, NanoUsd) {
    let usage = resp.get("usage").and_then(|v| v.as_object());
    let toks = usage
        .and_then(|u| u.get("input_tokens"))
        .and_then(|v| v.as_f64())
        .map(|f| f as i64)
        .unwrap_or(fallback_tokens);
    let nano = usage
        .and_then(|u| u.get("cost"))
        .and_then(|v| v.as_f64())
        .filter(|f| f.is_finite() && *f >= 0.0)
        .map(|usd| (usd * 1_000_000_000.0).round() as i64)
        .unwrap_or(fallback_nano.0);
    (toks, NanoUsd(nano))
}

fn extract_explicit_usage_cost(body: &[u8]) -> Option<(i64, NanoUsd)> {
    let parsed = serde_json::from_slice::<Value>(body).ok()?;
    let usage = parsed.get("usage")?.as_object()?;
    let cost_usd = usage
        .get("cost")
        .and_then(|v| v.as_f64())
        .filter(|f| f.is_finite() && *f >= 0.0)?;
    let toks = usage
        .get("input_tokens")
        .and_then(|v| v.as_f64())
        .map(|f| f as i64)
        .unwrap_or(0);
    Some((toks, NanoUsd((cost_usd * 1_000_000_000.0).round() as i64)))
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
