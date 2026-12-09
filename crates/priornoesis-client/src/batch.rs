use crate::JevClient;
use priornoesis_core::ExitCode;
use priornoesis_judgment::{find_refusals, DecisionBackend, DecisionRequest, JudgmentError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct BatchRow {
    pub idx: usize,
    pub id: Value,
    pub request: DecisionRequest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchStats {
    pub processed: usize,
    pub total: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub refusals: usize,
    pub input_tokens: i64,
    pub total_cost: f64,
    pub elapsed_sec: f64,
}

#[derive(Debug, Clone)]
pub struct BatchOutcome {
    pub records: Vec<Value>,
    pub stats: BatchStats,
    pub abort_error: Option<(ExitCode, String, Option<String>)>,
    pub exit_code: ExitCode,
}

pub fn run_batch(
    client: Arc<JevClient>,
    rows: Vec<BatchRow>,
    workers: usize,
    fail_on_error: bool,
) -> BatchOutcome {
    let t0 = Instant::now();
    let total = rows.len();
    let workers = workers.clamp(1, 32);

    type AbortInfo = (ExitCode, String, Option<String>);
    let abort = Arc::new(AtomicBool::new(false));
    let abort_err: Arc<Mutex<Option<AbortInfo>>> = Arc::new(Mutex::new(None));
    let results: Arc<Mutex<BTreeMap<usize, Value>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let queue: Arc<Mutex<std::collections::VecDeque<BatchRow>>> =
        Arc::new(Mutex::new(rows.into_iter().collect()));

    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let client_c = Arc::clone(&client);
        let abort_c = Arc::clone(&abort);
        let abort_err_c = Arc::clone(&abort_err);
        let results_c = Arc::clone(&results);
        let queue_c = Arc::clone(&queue);
        handles.push(std::thread::spawn(move || loop {
            if abort_c.load(Ordering::Acquire) {
                break;
            }
            let row = {
                let mut q = queue_c.lock().expect("lock");
                q.pop_front()
            };
            let Some(item) = row else {
                break;
            };
            match client_c.decide(&item.request) {
                Ok(resp) => {
                    results_c.lock().expect("lock").insert(
                        item.idx,
                        json!({
                            "id": item.id,
                            "ok": true,
                            "response": resp.raw,
                        }),
                    );
                }
                Err(e @ (JudgmentError::KeyUnavailable(_) | JudgmentError::PolicyBlocked(_))) => {
                    abort_c.store(true, Ordering::Release);
                    let mut guard = abort_err_c.lock().expect("lock");
                    if guard.is_none() {
                        *guard = Some((e.exit_code(), e.error_code().to_string(), Some(e.to_string())));
                    }
                    break;
                }
                Err(e) => {
                    results_c.lock().expect("lock").insert(
                        item.idx,
                        json!({
                            "id": item.id,
                            "ok": false,
                            "error_code": e.error_code(),
                            "http_status": Value::Null,
                            "message": e.to_string(),
                        }),
                    );
                }
            }
        }));
    }

    for h in handles {
        let _ = h.join();
    }

    let map = results.lock().expect("lock");
    let ordered: Vec<Value> = map.values().cloned().collect();
    let mut succeeded = 0usize;
    let mut failed = 0usize;
    let mut refusals = 0usize;
    let mut input_tokens = 0i64;
    let mut total_cost = 0.0f64;

    for rec in &ordered {
        if rec.get("ok").and_then(|v| v.as_bool()) == Some(true) {
            succeeded += 1;
            if let Some(resp) = rec.get("response") {
                refusals += find_refusals(resp).len();
                if let Some(usage) = resp.get("usage").and_then(|v| v.as_object()) {
                    if let Some(it) = usage.get("input_tokens").and_then(|v| v.as_f64()) {
                        input_tokens += it as i64;
                    }
                    if let Some(c) = usage.get("cost").and_then(|v| v.as_f64()) {
                        total_cost += c;
                    }
                }
            }
        } else {
            failed += 1;
        }
    }

    let elapsed_sec = ((t0.elapsed().as_secs_f64()) * 1000.0).round() / 1000.0;
    let stats = BatchStats {
        processed: ordered.len(),
        total,
        succeeded,
        failed,
        refusals,
        input_tokens,
        total_cost: (total_cost * 1e8).round() / 1e8,
        elapsed_sec,
    };

    let abort_info = abort_err.lock().expect("lock").clone();
    let exit_code = if let Some((code, _, _)) = abort_info {
        code
    } else if total > 0 && (succeeded == 0 || (fail_on_error && failed > 0)) {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for rec in &ordered {
            if rec.get("ok").and_then(|v| v.as_bool()) != Some(true) {
                let ec = rec
                    .get("error_code")
                    .and_then(|v| v.as_str())
                    .unwrap_or("TRANSIENT_ERROR")
                    .to_string();
                *counts.entry(ec).or_insert(0) += 1;
            }
        }
        let dominant = counts
            .into_iter()
            .max_by_key(|(_, c)| *c)
            .map(|(k, _)| k)
            .unwrap_or_else(|| "TRANSIENT_ERROR".to_string());
        match dominant.as_str() {
            "KEY_MISSING" => ExitCode::KeyMissing,
            "KEY_UNAVAILABLE" => ExitCode::KeyUnavailable,
            "POLICY_BLOCKED" => ExitCode::PolicyBlocked,
            "RATE_LIMITED" => ExitCode::RateLimited,
            "BAD_REQUEST" => ExitCode::BadRequest,
            _ => ExitCode::TransientError,
        }
    } else {
        ExitCode::Ok
    };

    BatchOutcome {
        records: ordered,
        stats,
        abort_error: abort_info,
        exit_code,
    }
}
