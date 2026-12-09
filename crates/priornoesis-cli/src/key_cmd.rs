use clap::{Args, Subcommand};
use priornoesis_core::paths::ResolvedPaths;
use priornoesis_core::policy::{load_machine_policy_strict, PolicyLoadStatus};
use priornoesis_core::secrets::{inspect_key_status, store_key_and_provider};
use priornoesis_core::ExitCode;
use serde_json::json;
use std::io::Read;
use std::path::PathBuf;

const MAX_KEY_STDIN_BYTES: usize = 8192;

#[derive(Args)]
pub struct KeyArgs {
    #[command(subcommand)]
    pub cmd: KeyCommands,
}

#[derive(Subcommand)]
pub enum KeyCommands {
    /// Inspect local API key presence, permissions, provider, and policy status (offline only)
    Status {
        #[arg(long, help = "Emit structured JSON output")]
        json: bool,
    },
    /// Store private API key from stdin (`0600`) without modifying outbound policy
    Set {
        #[arg(long, required = true, help = "Read API key from stdin (never pass secrets as CLI args)")]
        stdin: bool,
        #[arg(long, help = "Optional provider override (openrouter|typesafe)")]
        provider: Option<String>,
        #[arg(long, help = "Emit structured JSON output")]
        json: bool,
    },
}

pub fn handle_key(
    args: KeyArgs,
    key_file_override: Option<PathBuf>,
    provider_override: Option<String>,
) -> ExitCode {
    match args.cmd {
        KeyCommands::Status { json: as_json } => {
            cmd_key_status(key_file_override.as_deref(), provider_override.as_deref(), as_json)
        }
        KeyCommands::Set {
            stdin,
            provider,
            json: as_json,
        } => {
            if !stdin {
                eprintln!(
                    "{}",
                    json!({
                        "ok": false,
                        "error_code": "BAD_REQUEST",
                        "message": "Pass --stdin to read the API key from standard input."
                    })
                );
                return ExitCode::BadRequest;
            }
            let effective_provider = provider.as_deref().or(provider_override.as_deref());
            cmd_key_set(key_file_override.as_deref(), effective_provider, as_json)
        }
    }
}

fn cmd_key_status(
    key_file_override: Option<&std::path::Path>,
    provider_override: Option<&str>,
    as_json: bool,
) -> ExitCode {
    let status = inspect_key_status(key_file_override, provider_override);
    let paths = ResolvedPaths::resolve(None);
    let (policy_status, policy_default, policy_ceiling, allow_repo_exceptions) =
        match load_machine_policy_strict(&paths.policy_file) {
            PolicyLoadStatus::Missing => ("missing", None, None, None),
            PolicyLoadStatus::Invalid(_) => ("invalid", None, None, None),
            PolicyLoadStatus::Valid(cfg) => (
                "configured",
                Some(cfg.default_unconfigured_repo),
                Some(cfg.network_ceiling),
                Some(cfg.allow_repo_exceptions),
            ),
        };

    if as_json {
        let out = json!({
            "ok": status.present,
            "status": if status.present { "PRESENT" } else { "MISSING" },
            "key_file": status.key_file,
            "provider": status.provider,
            "endpoint": status.endpoint,
            "default_model": status.default_model,
            "perms": status.perms,
            "perms_ok": status.perms_ok,
            "policy_file": paths.policy_file,
            "policy_status": policy_status,
            "policy_default": policy_default,
            "policy_ceiling": policy_ceiling,
            "allow_repo_exceptions": allow_repo_exceptions,
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else if !status.present {
        println!("STATUS=MISSING");
        println!("KEY_FILE={}", status.key_file.display());
        println!("SETUP_CMD=priornoesis key set --stdin");
        println!("POLICY_STATUS={}", policy_status.to_ascii_uppercase());
    } else {
        println!("STATUS=PRESENT");
        if let Some(ref p) = status.provider {
            println!("PROVIDER={p}");
        }
        if let Some(ref ep) = status.endpoint {
            println!("ENDPOINT={ep}");
        }
        if let Some(ref m) = status.default_model {
            println!("DEFAULT_MODEL={m}");
        }
        println!("KEY_FILE={}", status.key_file.display());
        println!("PERMS={}", status.perms);
        if !status.perms_ok {
            println!("PERMS_WARNING=run_chmod_600");
        }
        println!("POLICY_STATUS={}", policy_status.to_ascii_uppercase());
        if let Some(ref d) = policy_default {
            println!("POLICY_DEFAULT={d}");
        }
        if let Some(ref c) = policy_ceiling {
            println!("POLICY_CEILING={c}");
        }
    }

    if status.present {
        ExitCode::Ok
    } else {
        ExitCode::KeyMissing
    }
}

fn cmd_key_set(
    key_file_override: Option<&std::path::Path>,
    provider_override: Option<&str>,
    as_json: bool,
) -> ExitCode {
    let mut raw = String::new();
    let mut handle = std::io::stdin().take((MAX_KEY_STDIN_BYTES + 1) as u64);
    if let Err(e) = handle.read_to_string(&mut raw) {
        let msg = format!("Failed reading API key from stdin: {e}");
        emit_key_error(as_json, "BAD_REQUEST", &msg);
        return ExitCode::BadRequest;
    }
    if raw.len() > MAX_KEY_STDIN_BYTES {
        emit_key_error(
            as_json,
            "BAD_REQUEST",
            "API key input exceeds maximum allowed size.",
        );
        return ExitCode::BadRequest;
    }

    match store_key_and_provider(raw, provider_override, key_file_override) {
        Ok((provider, key_path, provider_path)) => {
            if as_json {
                let out = json!({
                    "ok": true,
                    "provider": provider,
                    "key_file": key_path,
                    "provider_file": provider_path,
                    "perms": "0600",
                    "policy_modified": false,
                });
                println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
            } else {
                println!(
                    "KEY_SAVED | provider={provider} | key_file={} | perms=0600",
                    key_path.display()
                );
            }
            ExitCode::Ok
        }
        Err(e) => {
            emit_key_error(as_json, "BAD_REQUEST", &e.to_string());
            ExitCode::BadRequest
        }
    }
}

fn emit_key_error(as_json: bool, code: &str, message: &str) {
    if as_json {
        eprintln!(
            "{}",
            json!({
                "ok": false,
                "error_code": code,
                "message": message,
            })
        );
    } else {
        eprintln!("{code}: {message}");
    }
}
