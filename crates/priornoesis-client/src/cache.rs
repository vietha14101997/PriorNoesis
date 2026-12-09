use priornoesis_core::now_unix_secs;
use priornoesis_storage::CacheDb;
use rusqlite::params;
use serde_json::{json, Value};

const PROTOCOL_VERSION: &str = "2";
const VALIDATOR_VERSION: &str = "1";
const DEFAULT_CACHE_TTL_SECS: f64 = 3600.0;

pub fn compute_cache_key(
    provider: &str,
    endpoint: &str,
    model: &str,
    canonical_request: &Value,
    policy_scope: &str,
) -> String {
    let canonical = canonicalize_json(canonical_request);
    let envelope = json!({
        "provider": provider,
        "endpoint": endpoint,
        "model": model,
        "protocol_version": PROTOCOL_VERSION,
        "validator_version": VALIDATOR_VERSION,
        "policy_scope": policy_scope,
        "request": canonical,
    });
    let bytes = serde_json::to_vec(&envelope).unwrap_or_default();
    blake3::hash(&bytes).to_hex().to_string()
}

pub fn canonicalize_json(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = serde_json::Map::new();
            for k in keys {
                out.insert(k.clone(), canonicalize_json(&map[k]));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

pub fn get_cached_response(cache_db: &CacheDb, cache_key: &str) -> Option<Value> {
    let now = now_unix_secs();
    let row: Option<(String, f64)> = cache_db
        .conn()
        .query_row(
            "SELECT response_json, expires_at FROM jev_response_cache WHERE cache_key = ?1",
            params![cache_key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok();
    let (resp_str, expires_at) = row?;
    if expires_at <= now {
        return None;
    }
    serde_json::from_str(&resp_str).ok()
}

pub fn store_cached_response(
    cache_db: &CacheDb,
    cache_key: &str,
    provider: &str,
    model: &str,
    policy_scope: &str,
    response: &Value,
) {
    let now = now_unix_secs();
    let Ok(resp_str) = serde_json::to_string(response) else {
        return;
    };
    let _ = cache_db.conn().execute(
        "INSERT INTO jev_response_cache (cache_key, provider, model, policy_scope, response_json, created_at, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(cache_key) DO UPDATE SET
           response_json = excluded.response_json,
           created_at = excluded.created_at,
           expires_at = excluded.expires_at",
        params![
            cache_key,
            provider,
            model,
            policy_scope,
            resp_str,
            now,
            now + DEFAULT_CACHE_TTL_SECS,
        ],
    );
}
