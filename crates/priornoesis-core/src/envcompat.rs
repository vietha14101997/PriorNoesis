//! Public environment namespace: `PRIORNOESIS_*`, with `JEV_*` (JEV Suite <= 2.0.0-alpha.0) kept
//! as a compatibility alias.
//!
//! Precedence is deterministic: a non-empty `PRIORNOESIS_<X>` wins over `JEV_<X>`. For variables
//! that select storage roots, credentials, policy, binaries or session identity, supplying both
//! names with different values is a conflict ([`identity_conflicts`]); the CLI fails closed before
//! any storage is resolved, so two knowledge stores are never combined silently.

use std::ffi::OsString;

pub const PREFIX: &str = "PRIORNOESIS_";
pub const LEGACY_PREFIX: &str = "JEV_";

/// Legacy variables whose two spellings must agree when both are supplied.
pub const IDENTITY_VARS: [&str; 8] = [
    "JEV_CONFIG_DIR",
    "JEV_DATA_DIR",
    "JEV_CACHE_DIR",
    "JEV_API_KEY_FILE",
    "JEV_POLICY_FILE",
    "JEV_BIN_DIR",
    "JEV_SESSION_ID",
    "JEV_PLATFORM",
];

/// `JEV_<X>` -> `PRIORNOESIS_<X>`; any other name is returned unchanged.
pub fn modern_name(legacy: &str) -> String {
    match legacy.strip_prefix(LEGACY_PREFIX) {
        Some(rest) => format!("{PREFIX}{rest}"),
        None => legacy.to_string(),
    }
}

/// Read a variable by its legacy name, preferring the non-empty `PRIORNOESIS_*` spelling.
pub fn var(legacy: &str) -> Result<String, std::env::VarError> {
    let modern = modern_name(legacy);
    if modern != legacy {
        if let Ok(v) = std::env::var(&modern) {
            if !v.trim().is_empty() {
                return Ok(v);
            }
        }
    }
    std::env::var(legacy)
}

/// `OsString` variant of [`var`].
pub fn var_os(legacy: &str) -> Option<OsString> {
    let modern = modern_name(legacy);
    if modern != legacy {
        if let Some(v) = std::env::var_os(&modern) {
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    std::env::var_os(legacy)
}

/// Identity variables supplied under both spellings with different (trimmed) values:
/// `(modern name, legacy name)`.
pub fn identity_conflicts() -> Vec<(String, String)> {
    IDENTITY_VARS
        .iter()
        .filter_map(|legacy| {
            let modern = modern_name(legacy);
            let a = std::env::var(&modern).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())?;
            let b = std::env::var(legacy).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())?;
            (a != b).then(|| (modern, (*legacy).to_string()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modern_name_maps_only_legacy_prefix() {
        assert_eq!(modern_name("JEV_DATA_DIR"), "PRIORNOESIS_DATA_DIR");
        assert_eq!(modern_name("HOME"), "HOME");
    }
}
