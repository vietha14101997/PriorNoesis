mod anchor_cmd;
mod install;
mod key_cmd;
mod locate_cmd;
mod memory_cmd;
mod migrate;
mod mode_cmd;
mod update_cmd;
mod prepare_cmd;

use clap::{Args, Parser, Subcommand, ValueEnum};
use priornoesis_core::paths::ResolvedPaths;
use priornoesis_core::policy::{
    discover_repo_policy_files, evaluate_outbound_policy, load_machine_policy_strict,
    load_repo_policy_strict, write_machine_policy, PolicyLoadStatus, RepoPolicyInspection,
};
use priornoesis_core::secrets::inspect_key_status;
use priornoesis_core::ExitCode;
use priornoesis_judgment::lint_questions;
use serde_json::json;
use std::io::Read;
use std::path::PathBuf;
use std::process;

#[derive(Parser)]
#[command(name = "priornoesis", version, about = "PriorNoesis — The Cognitive Layer for AI Agents (knowledge before reasoning)")]
struct Cli {
    #[arg(long, global = true, help = "Disable all network operations")]
    offline: bool,
    #[arg(long, global = true, help = "Override private API key file path")]
    key_file: Option<PathBuf>,
    #[arg(long, global = true, help = "Override provider (openrouter|typesafe)")]
    provider: Option<String>,
    #[arg(long, global = true, help = "Override API base URL")]
    base_url: Option<String>,
    #[arg(long, global = true, default_value_t = 30.0, help = "HTTP timeout in seconds")]
    timeout: f64,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Inspect runtime capabilities and build mode
    Doctor,
    /// Verify API key validity and credit
    Verify,
    /// Offline check of questions/payload for schema errors & anti-patterns
    Lint(LintArgs),
    /// Send a single decision payload (JSON file or stdin)
    Decide(DecideArgs),
    /// Process JSONL items concurrently with fail-fast
    Batch(BatchArgs),
    /// Inspect or configure machine-level outbound data policy
    Policy(PolicyArgs),
    /// Code-anchored long-term Memory Sidecar (`/memory`)
    Memory(memory_cmd::MemoryArgs),
    /// Working memory Anchor Capsule & bloat meter (`/anchor`)
    Anchor(anchor_cmd::AnchorArgs),
    /// Internal lifecycle hook handler (stdin JSON, always exits 0)
    Hook(HookArgs),
    /// Migrate v1.3.x data to v2.0 SQLite or roll back safely
    Migrate(migrate::MigrateArgs),
    /// Bounded structural Locate & Expand pipeline
    Locate(locate_cmd::LocateArgs),
    /// Install native PriorNoesis skills, rules, workflows, and host lifecycle hooks
    Install(install::InstallArgs),
    /// Remove native PriorNoesis managed integrations while preserving user data
    Uninstall(install::UninstallArgs),
    /// Inspect or configure private JEV API credentials locally (zero network calls)
    Key(key_cmd::KeyArgs),
    /// Check for, verify and apply PriorNoesis releases (explicit; no API key needed)
    Update(update_cmd::UpdateArgs),
    /// Runtime mode: `online` / `offline` preference and local `status` (configured vs effective)
    Mode(mode_cmd::ModeArgs),
    /// One-call pre-deliberative preparation: normalized request on stdin -> bounded advisory frame (0 network)
    Prepare(prepare_cmd::PrepareArgs),
}

#[derive(Args)]
struct HookArgs {
    #[arg(long, help = "Declared host platform provenance from generated hook command")]
    platform: Option<String>,
}

#[derive(Args)]
struct LintArgs {
    #[arg(short = 'i', long = "input", help = "Path to payload or questions JSON file (default: stdin)")]
    input: Option<PathBuf>,
    #[arg(long, help = "Exit 12 on design warnings as well as schema errors")]
    strict: bool,
}

#[derive(Args)]
struct DecideArgs {
    #[arg(short = 'i', long = "input", help = "Path to JSON payload file (default: stdin)")]
    input: Option<PathBuf>,
    #[arg(long, help = "Source repository path for outbound policy check")]
    repo: Option<PathBuf>,
    #[arg(long = "data-class", help = "Payload data class(es) for policy check")]
    data_class: Vec<String>,
    #[arg(long = "long-context", help = "Enable 262k long context on TypeSafe provider")]
    long_context: bool,
    #[arg(long, help = "Emit concise agent-facing summary instead of full JSON")]
    compact: bool,
}

#[derive(Args)]
struct BatchArgs {
    #[arg(short = 'i', long = "input", help = "Path to input JSONL file")]
    input: PathBuf,
    #[arg(short = 'q', long = "questions", help = "Path to shared questions JSON file")]
    questions: Option<PathBuf>,
    #[arg(short = 'm', long = "model", help = "Override model for rows without explicit model")]
    model: Option<String>,
    #[arg(short = 'o', long = "output", help = "Path to output JSONL file (default: stdout)")]
    output: Option<PathBuf>,
    #[arg(short = 'w', long = "workers", default_value_t = 8, help = "Concurrent workers (1..32)")]
    workers: usize,
    #[arg(long, help = "Source repository path for outbound policy check")]
    repo: Option<PathBuf>,
    #[arg(long = "data-class", help = "Payload data class(es) for policy check")]
    data_class: Vec<String>,
    #[arg(long = "long-context", help = "Enable 262k long context on TypeSafe provider")]
    long_context: bool,
    #[arg(long = "fail-on-error", help = "Exit non-zero if any row fails")]
    fail_on_error: bool,
    #[arg(long, help = "Emit concise 1-line summary to stderr")]
    compact: bool,
}

#[derive(Args)]
struct PolicyArgs {
    #[command(subcommand)]
    cmd: PolicyCommands,
}

#[derive(Subcommand)]
enum PolicyCommands {
    /// Show effective machine + repo outbound policy
    Show {
        #[arg(short = 'r', long = "repo")]
        repo: Option<PathBuf>,
        #[arg(long = "data-class")]
        data_class: Vec<String>,
    },
    /// Set machine-level outbound data policy
    Set {
        #[arg(long, value_enum)]
        default: PolicyNetArg,
        #[arg(long, value_enum, default_value_t = PolicyNetArg::Online)]
        ceiling: PolicyNetArg,
        #[arg(long = "no-repo-exceptions")]
        no_repo_exceptions: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum PolicyNetArg {
    Online,
    Offline,
}

impl PolicyNetArg {
    fn as_str(self) -> &'static str {
        match self {
            Self::Online => "online",
            Self::Offline => "offline",
        }
    }
}

fn main() {
    let cli = Cli::parse();
    // Fail closed before any storage/identity resolution when PRIORNOESIS_* and legacy JEV_*
    // name different storage roots, credentials, binaries or session identities.
    let conflicts = priornoesis_core::envcompat::identity_conflicts();
    if !conflicts.is_empty() {
        if matches!(cli.command, Commands::Hook(_)) {
            println!("{{}}");
            process::exit(ExitCode::Ok.as_i32());
        }
        let names: Vec<String> = conflicts.iter().map(|(m, l)| format!("{m} != {l}")).collect();
        eprintln!(
            "{}",
            json!({
                "ok": false,
                "error_code": "ENV_NAMESPACE_CONFLICT",
                "message": format!("Conflicting environment values: {}. Set only PRIORNOESIS_* (preferred) or make both equal.", names.join(", ")),
            })
        );
        process::exit(ExitCode::BadRequest.as_i32());
    }
    let code = run(cli);
    process::exit(code.as_i32());
}

/// Optional update notice after a successful human-interactive command (stderr only).
fn notice_after(human: bool, offline_flag: bool, code: ExitCode) -> ExitCode {
    if human && code == ExitCode::Ok {
        update_cmd::maybe_notice(offline_flag);
    }
    code
}

fn run(cli: Cli) -> ExitCode {
    let online_compiled = cfg!(feature = "online");
    let offline_flag = cli.offline;
    let key_file = cli.key_file.clone();
    let provider = cli.provider.clone();
    let base_url = cli.base_url.clone();
    let timeout = cli.timeout;

    match cli.command {
        Commands::Doctor => {
            let paths = ResolvedPaths::resolve(None);
            let key_info = inspect_key_status(key_file.as_deref(), provider.as_deref());
            let policy_status = match load_machine_policy_strict(&paths.policy_file) {
                PolicyLoadStatus::Missing => "missing",
                PolicyLoadStatus::Valid(_) => "configured",
                PolicyLoadStatus::Invalid(_) => "invalid",
            };
            let out = json!({
                "ok": true,
                "version": env!("CARGO_PKG_VERSION"),
                "binary_identity": install::assets::BinaryIdentity::current().as_str(),
                "online_compiled": online_compiled,
                "offline_flag": offline_flag,
                "judgment_available": true,
                "key_status": {
                    "present": key_info.present,
                    "provider": key_info.provider,
                    "perms": key_info.perms,
                    "perms_ok": key_info.perms_ok,
                },
                "policy_status": policy_status,
                "paths": {
                    "config_dir": paths.config_dir,
                    "data_dir": paths.data_dir,
                    "cache_dir": paths.cache_dir,
                }
            });
            println!("{out}");
            ExitCode::Ok
        }
        Commands::Lint(args) => cmd_lint(args),
        Commands::Policy(args) => cmd_policy(args, offline_flag),
        Commands::Memory(args) => dispatch_memory(args, offline_flag, key_file, provider, base_url, timeout),
        Commands::Anchor(args) => dispatch_anchor(args, offline_flag, key_file, provider, base_url, timeout),
        Commands::Hook(a) => cmd_hook(a),
        Commands::Migrate(args) => migrate::handle_migrate(args),
        Commands::Locate(args) => locate_cmd::handle_locate(
            args,
            locate_cmd::LocateRuntimeOpts {
                offline: offline_flag,
                key_file,
                provider,
                base_url,
                timeout_secs: timeout,
            },
        ),
        Commands::Install(args) => notice_after(!args.json && !args.dry_run, offline_flag, install::handle_install(args)),
        Commands::Uninstall(args) => notice_after(!args.json && !args.dry_run, offline_flag, install::handle_uninstall(args)),
        Commands::Key(args) => key_cmd::handle_key(args, key_file, provider),
        Commands::Update(args) => update_cmd::handle_update(args, offline_flag),
        Commands::Mode(args) => mode_cmd::handle_mode(args, offline_flag, key_file.as_deref(), provider.as_deref(), base_url.as_deref()),
        Commands::Prepare(args) => prepare_cmd::handle_prepare(args),
        Commands::Verify => dispatch_verify(offline_flag, key_file, provider, base_url, timeout),
        Commands::Decide(args) => dispatch_decide(args, offline_flag, key_file, provider, base_url, timeout),
        Commands::Batch(args) => dispatch_batch(args, offline_flag, key_file, provider, base_url, timeout),
    }
}

#[cfg(feature = "online")]
fn dispatch_memory(
    args: memory_cmd::MemoryArgs,
    offline: bool,
    key_file: Option<PathBuf>,
    provider: Option<String>,
    base_url: Option<String>,
    timeout: f64,
) -> ExitCode {
    let needs_semantic_backend = !offline
        && matches!(
            &args.cmd,
            memory_cmd::MemoryCommands::Remember { no_jev: false, .. }
                | memory_cmd::MemoryCommands::Distill { no_jev: false, .. }
        );
    if !needs_semantic_backend {
        memory_cmd::handle_memory(args, None)
    } else {
        let storage = priornoesis_storage::StorageManager::new(None);
        let cfg = match make_client_cfg(offline, key_file, provider, base_url, timeout, "memory", None) {
            Ok(c) => c,
            Err(e) => return print_judgment_err(&e),
        };
        let client = priornoesis_client::JevClient::new(cfg, storage).ok();
        let backend_ref = client.as_ref().map(|c| c as &dyn priornoesis_judgment::DecisionBackend);
        memory_cmd::handle_memory(args, backend_ref)
    }
}

#[cfg(not(feature = "online"))]
fn dispatch_memory(
    args: memory_cmd::MemoryArgs,
    _offline: bool,
    _key_file: Option<PathBuf>,
    _provider: Option<String>,
    _base_url: Option<String>,
    _timeout: f64,
) -> ExitCode {
    memory_cmd::handle_memory(args, None)
}

#[cfg(feature = "online")]
fn dispatch_anchor(
    args: anchor_cmd::AnchorArgs,
    offline: bool,
    key_file: Option<PathBuf>,
    provider: Option<String>,
    base_url: Option<String>,
    timeout: f64,
) -> ExitCode {
    if offline || anchor_cmd::is_decoupled_clear_distill(&args) {
        anchor_cmd::handle_anchor(args, None)
    } else {
        let storage = priornoesis_storage::StorageManager::new(None);
        let cfg = match make_client_cfg(offline, key_file, provider, base_url, timeout, "anchor", None) {
            Ok(c) => c,
            Err(e) => return print_judgment_err(&e),
        };
        let client = priornoesis_client::JevClient::new(cfg, storage).ok();
        let backend_ref = client.as_ref().map(|c| c as &dyn priornoesis_judgment::DecisionBackend);
        anchor_cmd::handle_anchor(args, backend_ref)
    }
}

#[cfg(not(feature = "online"))]
fn dispatch_anchor(
    args: anchor_cmd::AnchorArgs,
    _offline: bool,
    _key_file: Option<PathBuf>,
    _provider: Option<String>,
    _base_url: Option<String>,
    _timeout: f64,
) -> ExitCode {
    anchor_cmd::handle_anchor(args, None)
}

#[cfg(feature = "online")]
fn dispatch_verify(
    offline: bool,
    key_file: Option<PathBuf>,
    provider: Option<String>,
    base_url: Option<String>,
    timeout: f64,
) -> ExitCode {
    cmd_verify_online(offline, key_file, provider, base_url, timeout)
}

#[cfg(not(feature = "online"))]
fn dispatch_verify(
    _offline: bool,
    _key_file: Option<PathBuf>,
    _provider: Option<String>,
    _base_url: Option<String>,
    _timeout: f64,
) -> ExitCode {
    emit_offline_blocked("verify")
}

#[cfg(feature = "online")]
fn dispatch_decide(
    args: DecideArgs,
    offline: bool,
    key_file: Option<PathBuf>,
    provider: Option<String>,
    base_url: Option<String>,
    timeout: f64,
) -> ExitCode {
    cmd_decide_online(args, offline, key_file, provider, base_url, timeout)
}

#[cfg(not(feature = "online"))]
fn dispatch_decide(
    _args: DecideArgs,
    _offline: bool,
    _key_file: Option<PathBuf>,
    _provider: Option<String>,
    _base_url: Option<String>,
    _timeout: f64,
) -> ExitCode {
    emit_offline_blocked("decide")
}

#[cfg(feature = "online")]
fn dispatch_batch(
    args: BatchArgs,
    offline: bool,
    key_file: Option<PathBuf>,
    provider: Option<String>,
    base_url: Option<String>,
    timeout: f64,
) -> ExitCode {
    cmd_batch_online(args, offline, key_file, provider, base_url, timeout)
}

#[cfg(not(feature = "online"))]
fn dispatch_batch(
    _args: BatchArgs,
    _offline: bool,
    _key_file: Option<PathBuf>,
    _provider: Option<String>,
    _base_url: Option<String>,
    _timeout: f64,
) -> ExitCode {
    emit_offline_blocked("batch")
}

fn cmd_hook(args: HookArgs) -> ExitCode {
    use std::io::Read;
    let validated_platform = if let Some(ref raw) = args.platform {
        let low = raw.trim().to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "antigravity" | "claude" | "codex" | "devin" | "cli"
        ) {
            Some(low)
        } else {
            // Fail closed without invoking fallback env inference on invalid explicit hook provenance
            println!("{{}}");
            return ExitCode::Ok;
        }
    } else {
        None
    };

    let mut raw_stdin = String::new();
    if std::io::stdin().read_to_string(&mut raw_stdin).is_err() {
        println!("{{}}");
        return ExitCode::Ok;
    }
    let storage = priornoesis_storage::StorageManager::new(None);
    let resolver = priornoesis_graph::UnifiedSymbolResolver::new();
    let null_sink = !priornoesis_storage::output_sink::classify_stdout().qualifies_memory_emission();
    let mut out = std::io::stdout().lock();
    let _ = priornoesis_hooks::dispatch_hook_to_writer_with_platform_and_sink(
        &raw_stdin,
        &storage,
        &resolver,
        validated_platform.as_deref(),
        &mut out,
        null_sink,
    );
    ExitCode::Ok
}

#[cfg(not(feature = "online"))]
fn emit_offline_blocked(cmd: &str) -> ExitCode {
    eprintln!(
        "{}",
        json!({
            "ok": false,
            "error_code": "POLICY_BLOCKED",
            "http_status": serde_json::Value::Null,
            "message": format!("Command '{cmd}' is disabled in priornoesis-offline (zero-network build)."),
        })
    );
    ExitCode::PolicyBlocked
}

fn read_json_input(path: Option<&PathBuf>) -> Result<serde_json::Value, String> {
    let raw = match path {
        Some(p) => std::fs::read_to_string(p).map_err(|e| e.to_string())?,
        None => {
            let mut buf = String::new();
            std::io::stdin()
                .read_to_string(&mut buf)
                .map_err(|e| e.to_string())?;
            buf
        }
    };
    serde_json::from_str(&raw).map_err(|e| e.to_string())
}

fn cmd_lint(args: LintArgs) -> ExitCode {
    let target = match read_json_input(args.input.as_ref()) {
        Ok(v) => v,
        Err(e) => {
            eprintln!(
                "{}",
                json!({
                    "ok": false,
                    "error_code": "BAD_REQUEST",
                    "http_status": serde_json::Value::Null,
                    "message": format!("Failed to read JSON for lint: {e}"),
                })
            );
            return ExitCode::BadRequest;
        }
    };
    let report = lint_questions(&target);
    println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
    if !report.ok || (args.strict && !report.warnings.is_empty()) {
        ExitCode::BadRequest
    } else {
        ExitCode::Ok
    }
}

fn cmd_policy(args: PolicyArgs, offline_flag: bool) -> ExitCode {
    match args.cmd {
        PolicyCommands::Show { repo, data_class } => {
            let paths = ResolvedPaths::resolve(repo.as_deref());
            let (m_status, m_cfg, m_err) = match load_machine_policy_strict(&paths.policy_file) {
                PolicyLoadStatus::Missing => ("missing", None, None),
                PolicyLoadStatus::Valid(c) => ("valid", Some(c), None),
                PolicyLoadStatus::Invalid(e) => ("invalid", None, Some(e)),
            };
            let repo_path = repo
                .as_deref()
                .and_then(|p| std::fs::canonicalize(p).ok())
                .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
            let rfiles = discover_repo_policy_files(&repo_path);
            let mut repo_entries = Vec::new();
            for rf in rfiles {
                let (rs, rc, re_msg) = match load_repo_policy_strict(&rf) {
                    PolicyLoadStatus::Missing => ("missing", None, None),
                    PolicyLoadStatus::Valid(c) => ("valid", Some(c), None),
                    PolicyLoadStatus::Invalid(e) => ("invalid", None, Some(e)),
                };
                repo_entries.push(RepoPolicyInspection {
                    path: rf.to_string_lossy().into_owned(),
                    status: rs.to_string(),
                    config: rc,
                    error: re_msg,
                });
            }
            let dc_opt = (!data_class.is_empty()).then_some(data_class.as_slice());
            let (effective_allowed, block_reason, eval_res) =
                match evaluate_outbound_policy(Some(std::slice::from_ref(&repo_path)), dc_opt, false, offline_flag) {
                    Ok(ev) => (true, None, Some(ev)),
                    Err(e) => (false, Some(e.to_string()), None),
                };
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "machine_policy_file": paths.policy_file,
                    "machine_status": m_status,
                    "machine_config": m_cfg,
                    "machine_error": m_err,
                    "repo_path": repo_path,
                    "repo_policies": repo_entries,
                    "effective_outbound_allowed": effective_allowed,
                    "block_reason": block_reason,
                    "evaluation": eval_res,
                }))
                .unwrap_or_default()
            );
            ExitCode::Ok
        }
        PolicyCommands::Set {
            default,
            ceiling,
            no_repo_exceptions,
        } => {
            let allow_exc = !no_repo_exceptions;
            match write_machine_policy(default.as_str(), ceiling.as_str(), allow_exc, None) {
                Ok(written) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": true,
                            "policy_file": written,
                            "default_unconfigured_repo": default.as_str(),
                            "network_ceiling": ceiling.as_str(),
                            "allow_repo_exceptions": allow_exc,
                        }))
                        .unwrap_or_default()
                    );
                    ExitCode::Ok
                }
                Err(e) => {
                    eprintln!("{}", json!({"ok": false, "error_code": "BAD_REQUEST", "message": e.to_string()}));
                    ExitCode::BadRequest
                }
            }
        }
    }
}

#[cfg(feature = "online")]
fn make_client_cfg(
    offline: bool,
    key_file: Option<PathBuf>,
    provider: Option<String>,
    base_url: Option<String>,
    timeout: f64,
    caller: &str,
    repo_hint: Option<&std::path::Path>,
) -> Result<priornoesis_client::ClientConfig, priornoesis_judgment::JudgmentError> {
    let paths = ResolvedPaths::resolve(repo_hint);
    let budget_limits = priornoesis_client::BudgetLimits::load_from_env_and_config(&paths.config_dir)?;
    let ident = priornoesis_core::session::resolve_session_identity(None, None, None, None, None, repo_hint);
    let task_session_key = match ident.task_id {
        Some(tid) => format!("{}|{tid}", ident.platform.as_str()),
        None => match ident.session_id {
            Some(sid) => format!("{}|{sid}", ident.platform.as_str()),
            None => format!("{}|ws:{}", ident.platform.as_str(), ident.workspace_id),
        },
    };
    Ok(priornoesis_client::ClientConfig {
        key_file,
        provider,
        base_url,
        timeout: std::time::Duration::from_secs_f64(timeout.max(0.1)),
        offline,
        caller: caller.to_string(),
        budget_limits,
        task_session_key,
        ..Default::default()
    })
}

#[cfg(feature = "online")]
fn print_judgment_err(err: &priornoesis_judgment::JudgmentError) -> ExitCode {
    eprintln!(
        "{}",
        json!({
            "ok": false,
            "error_code": err.error_code(),
            "http_status": serde_json::Value::Null,
            "message": err.to_string(),
        })
    );
    err.exit_code()
}

#[cfg(feature = "online")]
fn cmd_verify_online(
    offline: bool,
    key_file: Option<PathBuf>,
    provider: Option<String>,
    base_url: Option<String>,
    timeout: f64,
) -> ExitCode {
    if let Some(code) = machine_outbound_precheck(offline) {
        return code;
    }
    let storage = priornoesis_storage::StorageManager::new(None);
    let cfg = match make_client_cfg(offline, key_file, provider, base_url, timeout, "cli", None) {
        Ok(c) => c,
        Err(e) => return print_judgment_err(&e),
    };
    let client = match priornoesis_client::JevClient::new(cfg, storage) {
        Ok(c) => c,
        Err(e) => return print_judgment_err(&e),
    };
    match client.verify() {
        Ok(res) => {
            println!("{res}");
            ExitCode::Ok
        }
        Err(e) => print_judgment_err(&e),
    }
}

/// Machine-level outbound refusal before the eagerly-keyed client is constructed, so a policy
/// refusal is reported as POLICY_BLOCKED (exit 14) rather than masked by a missing-key error.
#[cfg(feature = "online")]
fn machine_outbound_precheck(offline: bool) -> Option<ExitCode> {
    let pf = ResolvedPaths::resolve(None).policy_file;
    priornoesis_core::policy::evaluate_machine_outbound_policy(&pf, offline)
        .err()
        .map(|e| print_judgment_err(&priornoesis_judgment::JudgmentError::PolicyBlocked(e.to_string())))
}

#[cfg(feature = "online")]
fn cmd_decide_online(
    args: DecideArgs,
    offline: bool,
    key_file: Option<PathBuf>,
    provider: Option<String>,
    base_url: Option<String>,
    timeout: f64,
) -> ExitCode {
    if let Some(code) = machine_outbound_precheck(offline) {
        return code;
    }
    use priornoesis_judgment::{find_refusals, format_decide_compact, DecisionBackend, DecisionRequest};
    let payload = match read_json_input(args.input.as_ref()) {
        Ok(v) => v,
        Err(e) => {
            eprintln!(
                "{}",
                json!({"ok": false, "error_code": "BAD_REQUEST", "message": format!("Failed to read JSON payload: {e}")})
            );
            return ExitCode::BadRequest;
        }
    };
    let Some(obj) = payload.as_object() else {
        eprintln!(
            "{}",
            json!({"ok": false, "error_code": "BAD_REQUEST", "message": "Payload must be a JSON object."})
        );
        return ExitCode::BadRequest;
    };
    let Some(state) = obj.get("state").cloned() else {
        eprintln!(
            "{}",
            json!({"ok": false, "error_code": "BAD_REQUEST", "message": "Payload must include 'state' and 'questions'."})
        );
        return ExitCode::BadRequest;
    };
    let Some(questions) = obj.get("questions").and_then(|v| v.as_object()).cloned() else {
        eprintln!(
            "{}",
            json!({"ok": false, "error_code": "BAD_REQUEST", "message": "Payload must include 'state' and 'questions'."})
        );
        return ExitCode::BadRequest;
    };

    let storage = priornoesis_storage::StorageManager::new(args.repo.as_deref());
    let cfg = match make_client_cfg(
        offline,
        key_file,
        provider,
        base_url,
        timeout,
        "cli",
        args.repo.as_deref(),
    ) {
        Ok(c) => c,
        Err(e) => return print_judgment_err(&e),
    };
    // P5: deferred key loading so the client's repository-aware policy evaluation (machine +
    // repository + data classes) precedes credential loading (`policy_before_key`).
    let client = match priornoesis_client::JevClient::new_lazy(cfg, storage).map(|c| c.with_required_credential(true)) {
        Ok(c) => c,
        Err(e) => return print_judgment_err(&e),
    };
    let req = DecisionRequest {
        state,
        questions: questions.clone(),
        model: obj.get("model").and_then(|v| v.as_str()).map(|s| s.to_string()),
        assets: obj.get("assets").cloned(),
        long_context: args.long_context
            || obj.get("long_context").and_then(|v| v.as_bool()).unwrap_or(false),
        repo_paths: args.repo.into_iter().collect(),
        data_classes: args.data_class,
    };

    match client.decide(&req) {
        Ok(resp) => {
            let refusals = find_refusals(&resp.raw);
            if !refusals.is_empty() {
                eprintln!(
                    "{}",
                    json!({"warning": "refusal_detected", "questions": refusals})
                );
            }
            if args.compact {
                println!("{}", format_decide_compact(&resp.raw, Some(&questions)));
            } else {
                println!("{}", serde_json::to_string(&resp.raw).unwrap_or_default());
            }
            ExitCode::Ok
        }
        Err(e) => print_judgment_err(&e),
    }
}

#[cfg(feature = "online")]
fn cmd_batch_online(
    args: BatchArgs,
    offline: bool,
    key_file: Option<PathBuf>,
    provider: Option<String>,
    base_url: Option<String>,
    timeout: f64,
) -> ExitCode {
    if let Some(code) = machine_outbound_precheck(offline) {
        return code;
    }
    use priornoesis_client::batch::{run_batch, BatchRow};
    use priornoesis_judgment::{extract_questions_map, DecisionRequest};
    use std::sync::Arc;

    let (shared_q, shared_model) = if let Some(ref qpath) = args.questions {
        let qraw = match read_json_input(Some(qpath)) {
            Ok(v) => v,
            Err(e) => {
                eprintln!(
                    "{}",
                    json!({"ok": false, "error_code": "BAD_REQUEST", "message": format!("Invalid --questions file: {e}")})
                );
                return ExitCode::BadRequest;
            }
        };
        match extract_questions_map(&qraw) {
            Some((qm, m)) if !qm.is_empty() => (Some(qm), m),
            _ => {
                eprintln!(
                    "{}",
                    json!({"ok": false, "error_code": "BAD_REQUEST", "message": "Questions file must contain a non-empty questions object."})
                );
                return ExitCode::BadRequest;
            }
        }
    } else {
        (None, None)
    };

    let effective_model = args.model.or(shared_model);
    let raw_lines = match std::fs::read_to_string(&args.input) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "{}",
                json!({"ok": false, "error_code": "BAD_REQUEST", "message": format!("Invalid JSONL input: {e}")})
            );
            return ExitCode::BadRequest;
        }
    };

    let mut rows = Vec::new();
    for (idx, line) in raw_lines.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            eprintln!(
                "{}",
                json!({"ok": false, "error_code": "BAD_REQUEST", "message": format!("Invalid JSON on line {}", idx + 1)})
            );
            return ExitCode::BadRequest;
        };
        let Some(obj) = val.as_object() else {
            eprintln!(
                "{}",
                json!({"ok": false, "error_code": "BAD_REQUEST", "message": format!("Line {} must be a JSON object", idx + 1)})
            );
            return ExitCode::BadRequest;
        };
        let Some(state) = obj.get("state").cloned() else {
            eprintln!(
                "{}",
                json!({"ok": false, "error_code": "BAD_REQUEST", "message": format!("Line {} missing 'state'", idx + 1)})
            );
            return ExitCode::BadRequest;
        };
        let questions = match obj.get("questions").and_then(|v| v.as_object()).cloned() {
            Some(q) => q,
            None => match shared_q.clone() {
                Some(sq) => sq,
                None => {
                    eprintln!(
                        "{}",
                        json!({"ok": false, "error_code": "BAD_REQUEST", "message": format!("Line {} missing 'questions'", idx + 1)})
                    );
                    return ExitCode::BadRequest;
                }
            },
        };
        let row_id = obj.get("id").cloned().unwrap_or_else(|| json!(idx));
        rows.push(BatchRow {
            idx,
            id: row_id,
            request: DecisionRequest {
                state,
                questions,
                model: obj
                    .get("model")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .or_else(|| effective_model.clone()),
                assets: obj.get("assets").cloned(),
                long_context: args.long_context
                    || obj.get("long_context").and_then(|v| v.as_bool()).unwrap_or(false),
                repo_paths: args.repo.clone().into_iter().collect(),
                data_classes: args.data_class.clone(),
            },
        });
    }

    let storage = priornoesis_storage::StorageManager::new(args.repo.as_deref());
    let cfg = match make_client_cfg(
        offline,
        key_file,
        provider,
        base_url,
        timeout,
        "batch_worker",
        args.repo.as_deref(),
    ) {
        Ok(c) => c,
        Err(e) => return print_judgment_err(&e),
    };
    // P5: deferred key loading; each row's repository-aware policy evaluation precedes credentials.
    let client = match priornoesis_client::JevClient::new_lazy(cfg, storage).map(|c| c.with_required_credential(true)) {
        Ok(c) => Arc::new(c),
        Err(e) => return print_judgment_err(&e),
    };

    let outcome = run_batch(client, rows, args.workers, args.fail_on_error);
    let mut out_text = String::new();
    for rec in &outcome.records {
        out_text.push_str(&serde_json::to_string(rec).unwrap_or_default());
        out_text.push('\n');
    }
    if let Some(ref opath) = args.output {
        if let Err(e) = std::fs::write(opath, &out_text) {
            eprintln!("{}", json!({"ok": false, "error_code": "BAD_REQUEST", "message": e.to_string()}));
            return ExitCode::BadRequest;
        }
    } else if !out_text.is_empty() {
        print!("{out_text}");
    }

    if let Some((_, ref ec, Some(ref msg))) = outcome.abort_error {
        eprintln!("{}", json!({"ok": false, "error_code": ec, "message": msg}));
    }
    if args.compact {
        let tag = if outcome.stats.failed > 0 || outcome.stats.refusals > 0 || outcome.abort_error.is_some() {
            "JEV_BATCH WARN"
        } else {
            "JEV_BATCH OK"
        };
        let out_hint = args
            .output
            .as_ref()
            .map(|p| format!(" | out={}", p.display()))
            .unwrap_or_default();
        eprintln!(
            "{tag} | ok={}/{} failed={} refusals={} cost=${:.6} ({}s){out_hint}",
            outcome.stats.succeeded,
            outcome.stats.total,
            outcome.stats.failed,
            outcome.stats.refusals,
            outcome.stats.total_cost,
            outcome.stats.elapsed_sec
        );
    } else {
        eprintln!("{}", json!({ "stats": outcome.stats }));
    }

    outcome.exit_code
}
