use priornoesis_core::now_unix_secs;
use priornoesis_core::secrets::key_stat_signature;
use priornoesis_judgment::JudgmentError;
use priornoesis_storage::CacheDb;
use rusqlite::params;
use std::path::Path;

pub const DEFAULT_CIRCUIT_BREAKER_TTL_SEC: f64 = 900.0;

pub fn circuit_breaker_ttl() -> f64 {
    priornoesis_core::envcompat::var("JEV_CIRCUIT_BREAKER_TTL_SEC")
        .ok()
        .and_then(|s| s.trim().parse::<f64>().ok())
        .map(|v| v.max(0.0))
        .unwrap_or(DEFAULT_CIRCUIT_BREAKER_TTL_SEC)
}

pub fn breaker_key(key_file: &Path, provider: &str, base_url: &str) -> String {
    format!("{}|{provider}|{base_url}", key_stat_signature(key_file))
}

pub fn check_circuit_breaker(
    cache_db: &CacheDb,
    key_file: &Path,
    provider: &str,
    base_url: &str,
) -> Result<(), JudgmentError> {
    let ttl = circuit_breaker_ttl();
    if ttl <= 0.0 {
        return Ok(());
    }
    let sig = breaker_key(key_file, provider, base_url);
    let row: Option<(f64, Option<i64>, String)> = cache_db
        .conn()
        .query_row(
            "SELECT tripped_at, http_status, message FROM jev_circuit_breaker WHERE breaker_key = ?1",
            params![&sig],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .ok();
    let Some((tripped_at, _status, msg)) = row else {
        return Ok(());
    };
    let elapsed = now_unix_secs() - tripped_at;
    if elapsed >= 0.0 && elapsed < ttl {
        let rem = (ttl - elapsed).round().max(1.0) as i64;
        return Err(JudgmentError::KeyUnavailable(format!(
            "Circuit breaker active ({rem}s remaining): {msg}"
        )));
    }
    Ok(())
}

pub fn trip_circuit_breaker(
    cache_db: &CacheDb,
    key_file: &Path,
    provider: &str,
    base_url: &str,
    http_status: Option<u16>,
    message: &str,
) {
    let ttl = circuit_breaker_ttl();
    if ttl <= 0.0 {
        return;
    }
    let now = now_unix_secs();
    let sig = breaker_key(key_file, provider, base_url);
    let short_msg: String = message.chars().take(240).collect();
    let _ = cache_db.conn().execute(
        "DELETE FROM jev_circuit_breaker WHERE (?1 - tripped_at) >= ?2",
        params![now, ttl],
    );
    let _ = cache_db.conn().execute(
        "INSERT INTO jev_circuit_breaker (breaker_key, tripped_at, http_status, message)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(breaker_key) DO UPDATE SET
           tripped_at = excluded.tripped_at,
           http_status = excluded.http_status,
           message = excluded.message",
        params![sig, now, http_status.map(|s| s as i64), short_msg],
    );
}

pub fn clear_circuit_breaker(cache_db: &CacheDb, key_file: &Path, provider: &str, base_url: &str) {
    let sig = breaker_key(key_file, provider, base_url);
    let _ = cache_db.conn().execute(
        "DELETE FROM jev_circuit_breaker WHERE breaker_key = ?1",
        params![sig],
    );
}
