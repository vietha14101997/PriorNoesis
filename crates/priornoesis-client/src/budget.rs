use crate::NanoUsd;
use priornoesis_core::now_unix_secs;
use priornoesis_judgment::JudgmentError;
use priornoesis_storage::StateDb;
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_RES_SEQ: AtomicU64 = AtomicU64::new(1);

/// Pre-call budget limits. `max_cost_nano_usd` acts as an estimated reservation guard
/// until actual provider `usage.cost` is settled (not a hard cap if a single call's actual
/// cost exceeds the per-request estimate).
#[derive(Debug, Clone, Default)]
pub struct BudgetLimits {
    pub max_requests: Option<i64>,
    pub max_input_tokens: Option<i64>,
    pub max_cost_nano_usd: Option<NanoUsd>,
}

impl BudgetLimits {
    /// Load optional budget limits from `config_dir/config.toml` `[budget]` + env overrides.
    pub fn load_from_env_and_config(config_dir: &Path) -> Result<Option<Self>, JudgmentError> {
        let mut limits = Self::default();
        let cfg_path = config_dir.join("config.toml");
        if cfg_path.is_file() {
            let raw = std::fs::read_to_string(&cfg_path).map_err(|e| {
                JudgmentError::BadRequest(format!(
                    "Failed reading budget config {}: {e}",
                    cfg_path.display()
                ))
            })?;
            let mut in_budget = false;
            for (idx, line) in raw.lines().enumerate() {
                let no_comment = line.split('#').next().unwrap_or("").trim();
                if no_comment.is_empty() {
                    continue;
                }
                if no_comment.starts_with('[') && no_comment.ends_with(']') {
                    in_budget = no_comment.eq_ignore_ascii_case("[budget]");
                    continue;
                }
                if !in_budget {
                    continue;
                }
                let Some((k, v)) = no_comment.split_once('=') else {
                    return Err(JudgmentError::BadRequest(format!(
                        "Malformed [budget] line {} in {}",
                        idx + 1,
                        cfg_path.display()
                    )));
                };
                let key = k.trim();
                let val = v.trim().trim_matches('"').trim_matches('\'');
                match key {
                    "max_requests" => {
                        let parsed = val.parse::<i64>().map_err(|_| {
                            JudgmentError::BadRequest(format!(
                                "Invalid budget.max_requests '{val}' in {}",
                                cfg_path.display()
                            ))
                        })?;
                        if parsed < 0 {
                            return Err(JudgmentError::BadRequest(
                                "budget.max_requests cannot be negative".to_string(),
                            ));
                        }
                        limits.max_requests = Some(parsed);
                    }
                    "max_input_tokens" => {
                        let parsed = val.parse::<i64>().map_err(|_| {
                            JudgmentError::BadRequest(format!(
                                "Invalid budget.max_input_tokens '{val}' in {}",
                                cfg_path.display()
                            ))
                        })?;
                        if parsed < 0 {
                            return Err(JudgmentError::BadRequest(
                                "budget.max_input_tokens cannot be negative".to_string(),
                            ));
                        }
                        limits.max_input_tokens = Some(parsed);
                    }
                    "max_cost_usd" => {
                        let parsed = val.parse::<f64>().map_err(|_| {
                            JudgmentError::BadRequest(format!(
                                "Invalid budget.max_cost_usd '{val}' in {}",
                                cfg_path.display()
                            ))
                        })?;
                        if !parsed.is_finite() || parsed < 0.0 {
                            return Err(JudgmentError::BadRequest(
                                "budget.max_cost_usd must be a non-negative finite number".to_string(),
                            ));
                        }
                        limits.max_cost_nano_usd =
                            Some(NanoUsd((parsed * 1_000_000_000.0).round() as i64));
                    }
                    _ => {}
                }
            }
        }

        if let Ok(raw) = priornoesis_core::envcompat::var("JEV_MAX_REQUESTS") {
            let val = raw.trim();
            if !val.is_empty() {
                let parsed = val.parse::<i64>().map_err(|_| {
                    JudgmentError::BadRequest(format!("Invalid JEV_MAX_REQUESTS '{val}'"))
                })?;
                if parsed < 0 {
                    return Err(JudgmentError::BadRequest(
                        "JEV_MAX_REQUESTS cannot be negative".to_string(),
                    ));
                }
                limits.max_requests = Some(parsed);
            }
        }
        if let Ok(raw) = priornoesis_core::envcompat::var("JEV_MAX_INPUT_TOKENS") {
            let val = raw.trim();
            if !val.is_empty() {
                let parsed = val.parse::<i64>().map_err(|_| {
                    JudgmentError::BadRequest(format!("Invalid JEV_MAX_INPUT_TOKENS '{val}'"))
                })?;
                if parsed < 0 {
                    return Err(JudgmentError::BadRequest(
                        "JEV_MAX_INPUT_TOKENS cannot be negative".to_string(),
                    ));
                }
                limits.max_input_tokens = Some(parsed);
            }
        }
        if let Ok(raw) = priornoesis_core::envcompat::var("JEV_MAX_COST_USD") {
            let val = raw.trim();
            if !val.is_empty() {
                let parsed = val.parse::<f64>().map_err(|_| {
                    JudgmentError::BadRequest(format!("Invalid JEV_MAX_COST_USD '{val}'"))
                })?;
                if !parsed.is_finite() || parsed < 0.0 {
                    return Err(JudgmentError::BadRequest(
                        "JEV_MAX_COST_USD must be a non-negative finite number".to_string(),
                    ));
                }
                limits.max_cost_nano_usd =
                    Some(NanoUsd((parsed * 1_000_000_000.0).round() as i64));
            }
        }

        if limits.max_requests.is_none()
            && limits.max_input_tokens.is_none()
            && limits.max_cost_nano_usd.is_none()
        {
            Ok(None)
        } else {
            Ok(Some(limits))
        }
    }
}

#[derive(Debug, Clone)]
pub struct ReservationToken {
    pub reservation_id: String,
    pub task_session_key: String,
    pub reserved_nano_usd: NanoUsd,
}

/// Atomic Budget Reservation State Machine backed by `state.sqlite` (ADR-005).
///
/// External callers cannot invoke crate-internal pre-dispatch unsent release (`V40-DOC-02`):
/// ```rust,compile_fail,E0624
/// fn check(state_db: &priornoesis_storage::StateDb) {
///     let _ = priornoesis_client::BudgetManager::release_provably_unsent_in_flight(state_db, "res-1");
/// }
/// ```
pub struct BudgetManager;

impl BudgetManager {
    /// Sweep expired reservations: ONLY `RESERVED` -> `RELEASED`; `IN_FLIGHT` -> `UNKNOWN` (held!).
    pub fn sweep_expired(state_db: &mut StateDb, now: f64) -> Result<(), JudgmentError> {
        let tx = state_db
            .conn_mut()
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| JudgmentError::TransientError(e.to_string()))?;
        tx.execute(
            "UPDATE jev_budget_reservations SET state = 'RELEASED', settled_at = ?1
             WHERE state = 'RESERVED' AND expires_at <= ?1",
            params![now],
        )
        .map_err(|e| JudgmentError::TransientError(e.to_string()))?;
        tx.execute(
            "UPDATE jev_budget_reservations SET state = 'UNKNOWN'
             WHERE state = 'IN_FLIGHT' AND expires_at <= ?1",
            params![now],
        )
        .map_err(|e| JudgmentError::TransientError(e.to_string()))?;
        tx.commit()
            .map_err(|e| JudgmentError::TransientError(e.to_string()))?;
        Ok(())
    }

    pub fn reserve(
        state_db: &mut StateDb,
        task_session_key: &str,
        limits: &BudgetLimits,
        est_requests: i64,
        est_tokens: i64,
        est_nano_usd: NanoUsd,
        ttl_secs: f64,
    ) -> Result<ReservationToken, JudgmentError> {
        let now = now_unix_secs();
        let tx = state_db
            .conn_mut()
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| JudgmentError::TransientError(e.to_string()))?;

        // Sweep expired inside same immediate transaction
        tx.execute(
            "UPDATE jev_budget_reservations SET state = 'RELEASED', settled_at = ?1
             WHERE state = 'RESERVED' AND expires_at <= ?1",
            params![now],
        )
        .map_err(|e| JudgmentError::TransientError(e.to_string()))?;
        tx.execute(
            "UPDATE jev_budget_reservations SET state = 'UNKNOWN'
             WHERE state = 'IN_FLIGHT' AND expires_at <= ?1",
            params![now],
        )
        .map_err(|e| JudgmentError::TransientError(e.to_string()))?;

        let (used_reqs, used_toks, used_nano): (i64, i64, i64) = tx
            .query_row(
                "SELECT COALESCE(requests_used, 0), COALESCE(input_tokens_used, 0), COALESCE(cost_nano_usd_used, 0)
                 FROM jev_budget_ledger WHERE task_session_key = ?1",
                params![task_session_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| JudgmentError::PolicyBlocked(format!("Budget ledger query failed closed: {e}")))?
            .unwrap_or((0, 0, 0));

        let (held_reqs, held_toks, held_nano): (i64, i64, i64) = tx
            .query_row(
                "SELECT COALESCE(SUM(reserved_requests), 0), COALESCE(SUM(reserved_tokens), 0), COALESCE(SUM(reserved_nano_usd), 0)
                 FROM jev_budget_reservations
                 WHERE task_session_key = ?1 AND state IN ('RESERVED', 'IN_FLIGHT', 'UNKNOWN')",
                params![task_session_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(|e| {
                JudgmentError::PolicyBlocked(format!("Budget reservation query failed closed: {e}"))
            })?;

        if let Some(max_r) = limits.max_requests {
            if used_reqs + held_reqs + est_requests > max_r {
                return Err(JudgmentError::PolicyBlocked(format!(
                    "Budget limit reached: requests ({used_reqs}+{held_reqs}+{est_requests} > {max_r})"
                )));
            }
        }
        if let Some(max_t) = limits.max_input_tokens {
            if used_toks + held_toks + est_tokens > max_t {
                return Err(JudgmentError::PolicyBlocked(format!(
                    "Budget limit reached: input_tokens ({used_toks}+{held_toks}+{est_tokens} > {max_t})"
                )));
            }
        }
        if let Some(max_c) = limits.max_cost_nano_usd {
            if used_nano + held_nano + est_nano_usd.0 > max_c.0 {
                return Err(JudgmentError::PolicyBlocked(format!(
                    "Budget limit reached: cost_nano_usd ({used_nano}+{held_nano}+{} > {})",
                    est_nano_usd.0, max_c.0
                )));
            }
        }

        let seq = NEXT_RES_SEQ.fetch_add(1, Ordering::Relaxed);
        let seed = format!("{task_session_key}|{}|{}|{seq}", now, std::process::id());
        let res_id = format!("res_{}", hex::encode(&blake3::hash(seed.as_bytes()).as_bytes()[..8]));

        tx.execute(
            "INSERT INTO jev_budget_reservations
             (reservation_id, task_session_key, state, reserved_requests, reserved_tokens, reserved_nano_usd, created_at, expires_at)
             VALUES (?1, ?2, 'RESERVED', ?3, ?4, ?5, ?6, ?7)",
            params![
                &res_id,
                task_session_key,
                est_requests,
                est_tokens,
                est_nano_usd.0,
                now,
                now + ttl_secs,
            ],
        )
        .map_err(|e| JudgmentError::TransientError(e.to_string()))?;

        tx.commit()
            .map_err(|e| JudgmentError::TransientError(e.to_string()))?;

        Ok(ReservationToken {
            reservation_id: res_id,
            task_session_key: task_session_key.to_string(),
            reserved_nano_usd: est_nano_usd,
        })
    }

    pub fn mark_in_flight(state_db: &StateDb, reservation_id: &str) -> Result<(), JudgmentError> {
        let changed = state_db
            .conn()
            .execute(
                "UPDATE jev_budget_reservations SET state = 'IN_FLIGHT'
                 WHERE reservation_id = ?1 AND state = 'RESERVED'",
                params![reservation_id],
            )
            .map_err(|e| JudgmentError::TransientError(e.to_string()))?;
        if changed == 0 {
            return Err(JudgmentError::TransientError(format!(
                "Cannot transition reservation {reservation_id} to IN_FLIGHT"
            )));
        }
        Ok(())
    }

    pub fn mark_unknown(state_db: &StateDb, reservation_id: &str) -> Result<(), JudgmentError> {
        let changed = state_db
            .conn()
            .execute(
                "UPDATE jev_budget_reservations SET state = 'UNKNOWN'
                 WHERE reservation_id = ?1 AND state = 'IN_FLIGHT'",
                params![reservation_id],
            )
            .map_err(|e| JudgmentError::TransientError(e.to_string()))?;
        if changed == 0 {
            return Err(JudgmentError::TransientError(format!(
                "Cannot transition reservation {reservation_id} to UNKNOWN"
            )));
        }
        Ok(())
    }

    pub fn release(state_db: &StateDb, reservation_id: &str) -> Result<(), JudgmentError> {
        state_db
            .conn()
            .execute(
                "UPDATE jev_budget_reservations SET state = 'RELEASED', settled_at = ?2
                 WHERE reservation_id = ?1 AND state = 'RESERVED'",
                params![reservation_id, now_unix_secs()],
            )
            .map_err(|e| JudgmentError::TransientError(e.to_string()))?;
        Ok(())
    }

    /// Release an `IN_FLIGHT` reservation ONLY when proved unsent strictly before
    /// `HttpTransport::execute_with_limits` is invoked (`RC-L5-CAND-03`).
    pub(crate) fn release_provably_unsent_in_flight(
        state_db: &StateDb,
        reservation_id: &str,
    ) -> Result<bool, JudgmentError> {
        let changed = state_db
            .conn()
            .execute(
                "UPDATE jev_budget_reservations SET state = 'RELEASED', settled_at = ?2
                 WHERE reservation_id = ?1 AND state = 'IN_FLIGHT'",
                params![reservation_id, now_unix_secs()],
            )
            .map_err(|e| JudgmentError::TransientError(e.to_string()))?;
        Ok(changed == 1)
    }

    /// Idempotent settlement: `IN_FLIGHT | UNKNOWN -> SETTLED`, updating `jev_budget_ledger` at most once.
    pub fn settle(
        state_db: &mut StateDb,
        reservation_id: &str,
        actual_requests: i64,
        actual_tokens: i64,
        actual_nano_usd: NanoUsd,
    ) -> Result<bool, JudgmentError> {
        let now = now_unix_secs();
        let tx = state_db
            .conn_mut()
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| JudgmentError::TransientError(e.to_string()))?;

        let row: Option<(String, String)> = tx
            .query_row(
                "SELECT task_session_key, state FROM jev_budget_reservations WHERE reservation_id = ?1",
                params![reservation_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| JudgmentError::TransientError(e.to_string()))?;
        let Some((task_key, state)) = row else {
            return Ok(false);
        };
        if state != "IN_FLIGHT" && state != "UNKNOWN" {
            // Idempotent: already SETTLED or RELEASED
            return Ok(false);
        }

        let updated = tx
            .execute(
                "UPDATE jev_budget_reservations
                 SET state = 'SETTLED', actual_nano_usd = ?2, settled_at = ?3
                 WHERE reservation_id = ?1 AND state IN ('IN_FLIGHT', 'UNKNOWN')",
                params![reservation_id, actual_nano_usd.0, now],
            )
            .map_err(|e| JudgmentError::TransientError(e.to_string()))?;
        if updated == 0 {
            return Ok(false);
        }

        tx.execute(
            "INSERT INTO jev_budget_ledger (task_session_key, requests_used, input_tokens_used, cost_nano_usd_used, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(task_session_key) DO UPDATE SET
               requests_used = requests_used + excluded.requests_used,
               input_tokens_used = input_tokens_used + excluded.input_tokens_used,
               cost_nano_usd_used = cost_nano_usd_used + excluded.cost_nano_usd_used,
               updated_at = excluded.updated_at",
            params![task_key, actual_requests, actual_tokens, actual_nano_usd.0, now],
        )
        .map_err(|e| JudgmentError::TransientError(e.to_string()))?;

        tx.commit()
            .map_err(|e| JudgmentError::TransientError(e.to_string()))?;
        Ok(true)
    }

    pub fn ledger_totals(state_db: &StateDb, task_session_key: &str) -> (i64, i64, i64) {
        state_db
            .conn()
            .query_row(
                "SELECT COALESCE(requests_used, 0), COALESCE(input_tokens_used, 0), COALESCE(cost_nano_usd_used, 0)
                 FROM jev_budget_ledger WHERE task_session_key = ?1",
                params![task_session_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap_or((0, 0, 0))
    }

    pub fn held_totals(state_db: &StateDb, task_session_key: &str) -> (i64, i64, i64) {
        state_db
            .conn()
            .query_row(
                "SELECT COALESCE(SUM(reserved_requests), 0), COALESCE(SUM(reserved_tokens), 0), COALESCE(SUM(reserved_nano_usd), 0)
                 FROM jev_budget_reservations
                 WHERE task_session_key = ?1 AND state IN ('RESERVED', 'IN_FLIGHT', 'UNKNOWN')",
                params![task_session_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap_or((0, 0, 0))
    }

    pub fn unknown_held_totals(state_db: &StateDb, task_session_key: &str) -> (i64, i64, i64) {
        state_db
            .conn()
            .query_row(
                "SELECT COALESCE(SUM(reserved_requests), 0), COALESCE(SUM(reserved_tokens), 0), COALESCE(SUM(reserved_nano_usd), 0)
                 FROM jev_budget_reservations
                 WHERE task_session_key = ?1 AND state = 'UNKNOWN'",
                params![task_session_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap_or((0, 0, 0))
    }

    pub fn total_accounted_nano_usd(state_db: &StateDb, task_session_key: &str) -> i64 {
        let (_, _, committed) = Self::ledger_totals(state_db, task_session_key);
        let (_, _, held) = Self::held_totals(state_db, task_session_key);
        committed.saturating_add(held)
    }
}
