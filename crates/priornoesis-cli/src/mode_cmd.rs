//! `priornoesis mode online|offline|status [--json]` — configured vs effective runtime mode.
//!
//! The configured mode is a persistent preference that can only narrow outbound authorization
//! (`policy::load_runtime_mode`). Status is computed locally and never contacts a provider.

use clap::{Args, Subcommand};
use priornoesis_core::paths::ResolvedPaths;
use priornoesis_core::policy::{
    load_machine_policy_strict, resolve_runtime_mode, write_runtime_mode, PolicyLoadStatus, RuntimeModeStatus,
};
use priornoesis_core::secrets::inspect_key_status;
use priornoesis_core::ExitCode;
use serde_json::json;

#[derive(Args)]
pub struct ModeArgs {
    #[command(subcommand)]
    pub cmd: ModeCommands,
}

#[derive(Subcommand)]
pub enum ModeCommands {
    /// Prefer online enrichment (never overrides machine or repository policy)
    Online {
        #[arg(long)]
        json: bool,
    },
    /// Run offline: block every outbound request; native capabilities are unaffected
    Offline {
        #[arg(long)]
        json: bool,
    },
    /// Show configured mode, effective mode and fallback reason (local; no network)
    Status {
        #[arg(long)]
        json: bool,
    },
}

pub fn handle_mode(args: ModeArgs, offline_flag: bool, key_file: Option<&std::path::Path>, provider: Option<&str>, base_url: Option<&str>) -> ExitCode {
    let paths = ResolvedPaths::resolve(None);
    match args.cmd {
        ModeCommands::Online { json: as_json } => {
            if !cfg!(feature = "online") {
                emit(as_json, &json!({"ok": false, "error_code": "POLICY_BLOCKED", "message": "This is the zero-network build (priornoesis-offline); online mode is not available. Install the standard `priornoesis` runtime to use online enrichment."}));
                return ExitCode::PolicyBlocked;
            }
            set_mode(&paths, true, as_json, offline_flag, key_file, provider, base_url)
        }
        ModeCommands::Offline { json: as_json } => set_mode(&paths, false, as_json, offline_flag, key_file, provider, base_url),
        ModeCommands::Status { json: as_json } => {
            let st = status(&paths, offline_flag, key_file, provider, base_url);
            emit(as_json, &st);
            ExitCode::Ok
        }
    }
}

fn set_mode(paths: &ResolvedPaths, online: bool, as_json: bool, offline_flag: bool, key_file: Option<&std::path::Path>, provider: Option<&str>, base_url: Option<&str>) -> ExitCode {
    match write_runtime_mode(&paths.config_dir, online) {
        Ok(_) => {
            let st = status(paths, offline_flag, key_file, provider, base_url);
            emit(as_json, &st);
            ExitCode::Ok
        }
        Err(e) => {
            emit(as_json, &json!({"ok": false, "error_code": "BAD_REQUEST", "message": format!("Failed writing runtime mode: {e}")}));
            ExitCode::BadRequest
        }
    }
}

/// Deterministic precedence (first restriction wins): compile-time capability > `--offline` >
/// configured mode > machine policy > credential > circuit breaker. Repository policy is
/// evaluated per operation and is reported as `per_operation`. Provider availability is unknown
/// locally and is never probed.
pub fn status(paths: &ResolvedPaths, offline_flag: bool, key_file: Option<&std::path::Path>, provider: Option<&str>, base_url: Option<&str>) -> serde_json::Value {
    let compiled = cfg!(feature = "online");
    let resolution = resolve_runtime_mode(&paths.policy_file);
    let configured = resolution.configured.clone();
    let policy = match load_machine_policy_strict(&paths.policy_file) {
        PolicyLoadStatus::Missing => ("missing", None),
        PolicyLoadStatus::Invalid(_) => ("invalid", None),
        PolicyLoadStatus::Valid(p) => ("configured", Some(p)),
    };
    let key = inspect_key_status(key_file, provider);
    let breaker = breaker_state(paths, &key, base_url);
    let reason: Option<&str> = if !compiled {
        Some("zero_network_build")
    } else if offline_flag {
        Some("offline_flag")
    } else if let Some(r) = resolution.restriction.as_ref() {
        Some(match (&r.status, r.policy_adjacent) {
            (RuntimeModeStatus::Invalid(_), _) => "invalid_runtime_mode_file",
            (_, false) => "configured_offline",
            (_, true) => "policy_adjacent_runtime_offline",
        })
    } else if policy.0 != "configured" {
        Some(if policy.0 == "missing" { "machine_policy_missing" } else { "machine_policy_invalid" })
    } else if policy.1.as_ref().is_some_and(|p| p.network_ceiling == "offline") {
        Some("machine_policy_offline")
    } else if !key.present {
        Some("credential_missing")
    } else if breaker == "open" {
        Some("circuit_breaker_open")
    } else {
        None
    };
    json!({
        "ok": true,
        "compiled_network_capability": compiled,
        "configured_mode": configured.as_str(),
        "effective_mode": if reason.is_none() { "online" } else { "offline" },
        "fallback_reason": reason,
        "machine_policy": policy.0,
        "network_ceiling": policy.1.as_ref().map(|p| p.network_ceiling.clone()),
        "runtime_restriction": resolution.restriction.as_ref().map(|r| json!({"mode": r.status.as_str(), "dir": r.dir, "policy_adjacent": r.policy_adjacent})),
        "repository_policy": "per_operation",
        "credential_present": key.present,
        "provider": key.provider,
        "circuit_breaker": breaker,
        "provider_availability": "unknown",
        "note": "Local status only; no provider request was made. Online is optional enrichment; native capabilities work offline.",
    })
}

/// Circuit-breaker state for exactly the identity the judgment client uses: the resolved key file,
/// provider name and the provider *base URL* from `ProviderConfig::for_provider` (CLI `--base-url`
/// > `PRIORNOESIS_BASE_URL`/`JEV_BASE_URL` > provider default). Read-only; no provider request.
#[cfg(feature = "online")]
fn breaker_state(paths: &ResolvedPaths, key: &priornoesis_core::secrets::KeyStatusInfo, base_url: Option<&str>) -> &'static str {
    let Some(prov) = key.provider.as_deref() else { return "n/a" };
    if !paths.cache_db_file.exists() {
        return "closed";
    }
    let cfg = priornoesis_client::ProviderConfig::for_provider(prov, base_url);
    let storage = priornoesis_storage::StorageManager::new(None);
    match storage.open_cache_db(priornoesis_storage::LockWaitBudget::DEFAULT_RECALL) {
        Ok(db) => match priornoesis_client::breaker::check_circuit_breaker(&db, &key.key_file, &cfg.name, &cfg.base_url) {
            Ok(()) => "closed",
            Err(_) => "open",
        },
        Err(_) => "unknown",
    }
}

#[cfg(not(feature = "online"))]
fn breaker_state(_: &ResolvedPaths, _: &priornoesis_core::secrets::KeyStatusInfo, _: Option<&str>) -> &'static str {
    "n/a"
}

fn emit(as_json: bool, v: &serde_json::Value) {
    if as_json {
        println!("{v}");
    } else if v["ok"] == true {
        println!(
            "configured: {} | effective: {}{} | credential: {} | provider availability: unknown (not probed)",
            v["configured_mode"].as_str().unwrap_or("?"),
            v["effective_mode"].as_str().unwrap_or("?"),
            v["fallback_reason"].as_str().map(|r| format!(" ({r})")).unwrap_or_default(),
            if v["credential_present"] == true { "present" } else { "absent" }
        );
    } else {
        eprintln!("{v}");
    }
}
