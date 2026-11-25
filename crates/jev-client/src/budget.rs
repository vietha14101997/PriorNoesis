use crate::NanoUsd;
use jev_core::now_unix_secs;
use jev_judgment::JudgmentError;
use jev_storage::StateDb;
use rusqlite::{params, TransactionBehavior};

#[derive(Debug, Clone, Default)]
pub struct BudgetLimits {
    pub max_requests: Option<i64>,
    pub max_input_tokens: Option<i64>,
    pub max_cost_nano_usd: Option<NanoUsd>,
}

#[derive(Debug, Clone)]
pub struct ReservationToken {
    pub reservation_id: String,
    pub task_session_key: String,
    pub reserved_nano_usd: NanoUsd,
}

/// Atomic Budget Reservation State Machine backed by `state.sqlite` (ADR-005).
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
            .unwrap_or((0, 0, 0));

        let (held_reqs, held_toks, held_nano): (i64, i64, i64) = tx
            .query_row(
                "SELECT COALESCE(SUM(reserved_requests), 0), COALESCE(SUM(reserved_tokens), 0), COALESCE(SUM(reserved_nano_usd), 0)
                 FROM jev_budget_reservations
                 WHERE task_session_key = ?1 AND state IN ('RESERVED', 'IN_FLIGHT', 'UNKNOWN')",
                params![task_session_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap_or((0, 0, 0));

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

        let seed = format!("{task_session_key}|{}|{}", now, std::process::id());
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
            .ok();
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
}
