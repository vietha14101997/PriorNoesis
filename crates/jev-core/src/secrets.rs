use crate::paths::ResolvedPaths;
use crate::ExitCode;
use regex::Regex;
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SecretError {
    #[error("API key file not found at {0}")]
    KeyMissing(PathBuf),
    #[error("Cannot read API key file at {path}: {reason}")]
    KeyUnreadable { path: PathBuf, reason: String },
    #[error("API key file is empty at {0}")]
    KeyEmpty(PathBuf),
}

impl SecretError {
    pub fn exit_code(&self) -> ExitCode {
        ExitCode::KeyMissing
    }
}

/// Wrapper around `secrecy::SecretString` ensuring zeroize on drop and no accidental Debug leak.
pub struct SecretApiKey(pub SecretString);

impl Clone for SecretApiKey {
    fn clone(&self) -> Self {
        Self(SecretString::from(self.expose().to_string()))
    }
}

impl SecretApiKey {
    pub fn expose(&self) -> &str {
        self.0.expose_secret()
    }
}

pub fn load_key_and_provider(
    key_file_override: Option<&Path>,
    provider_override: Option<&str>,
) -> Result<(SecretApiKey, String, PathBuf), SecretError> {
    let resolved = ResolvedPaths::resolve(None);
    let path = key_file_override
        .map(|p| p.to_path_buf())
        .unwrap_or(resolved.api_key_file);

    if !path.is_file() {
        return Err(SecretError::KeyMissing(path));
    }
    let raw = fs::read_to_string(&path).map_err(|e| SecretError::KeyUnreadable {
        path: path.clone(),
        reason: e.to_string(),
    })?;
    let api_key = raw.trim().to_string();
    if api_key.is_empty() {
        return Err(SecretError::KeyEmpty(path));
    }

    let mut provider = provider_override
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("JEV_PROVIDER")
                .ok()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_default();

    if provider.is_empty() {
        if let Some(parent) = path.parent() {
            let pfile = parent.join("provider");
            if pfile.is_file() {
                if let Ok(ptxt) = fs::read_to_string(&pfile) {
                    provider = ptxt.trim().to_ascii_lowercase();
                }
            }
        }
    }

    if provider != "openrouter" && provider != "typesafe" {
        provider = if api_key.starts_with("sk-or-") {
            "openrouter".to_string()
        } else {
            "typesafe".to_string()
        };
    }

    Ok((SecretApiKey(SecretString::from(api_key)), provider, path))
}

/// Deterministic stat signature (`<canonical>:<mtime_ns>:<size>`) for circuit breaker auto-reset on key change.
pub fn key_stat_signature(key_file: &Path) -> String {
    match fs::metadata(key_file) {
        Ok(meta) => {
            let canon = fs::canonicalize(key_file).unwrap_or_else(|_| key_file.to_path_buf());
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            format!("{}:{}:{}", canon.display(), mtime_ns, meta.len())
        }
        Err(_) => format!("{}:missing", key_file.display()),
    }
}

pub fn sanitize_text(text: &str, secret: &str) -> String {
    if !secret.is_empty() && text.contains(secret) {
        text.replace(secret, "[REDACTED]")
    } else {
        text.to_string()
    }
}

/// Scrub explicit secrets + common key/token patterns cleanly within a bounded char budget.
/// Note: regex + exact-key scrubbing mitigates common credential leaks and intentionally
/// does not claim universal detection of arbitrary secrets inside repository identifiers.
pub fn sanitize_error_bounded(text: &str, secret: &str, max_chars: usize) -> String {
    let clean = scrub_string_secrets(&sanitize_text(text, secret));
    clean.chars().take(max_chars).collect()
}

static RE_PRIVATE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
        .expect("valid regex")
});
static RE_BEARER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(Bearer\s+)[A-Za-z0-9._\-]{20,}").expect("valid regex")
});
static RE_SK_OR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bsk-or-v1-[A-Za-z0-9_-]{16,}\b").expect("valid regex"));
static RE_SK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bsk-[A-Za-z0-9_-]{20,}\b").expect("valid regex"));

pub fn scrub_string_secrets(s: &str) -> String {
    let s1 = RE_PRIVATE_KEY.replace_all(s, "[REDACTED_PRIVATE_KEY]");
    let s2 = RE_BEARER.replace_all(&s1, "${1}[REDACTED_TOKEN]");
    let s3 = RE_SK_OR.replace_all(&s2, "[REDACTED_API_KEY]");
    RE_SK.replace_all(&s3, "[REDACTED_API_KEY]").into_owned()
}

pub fn scrub_payload_secrets(val: &mut Value) {
    match val {
        Value::String(s) => {
            *s = scrub_string_secrets(s);
        }
        Value::Array(arr) => {
            for item in arr {
                scrub_payload_secrets(item);
            }
        }
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                scrub_payload_secrets(v);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn scrubs_api_keys_and_bearer_tokens() {
        let mut payload = json!({
            "state": {
                "a": "sk-or-v1-secret-12345678901234567890",
                "b": "Bearer abcdefghijklmnopqrstuvwxyz1234"
            }
        });
        scrub_payload_secrets(&mut payload);
        let serialized = payload.to_string();
        assert!(!serialized.contains("sk-or-v1-secret"));
        assert!(!serialized.contains("abcdefghijklmnopqrstuvwxyz"));
        assert!(serialized.contains("[REDACTED_API_KEY]"));
        assert!(serialized.contains("Bearer [REDACTED_TOKEN]"));
    }
}
