use clap::{Args, Parser, Subcommand, ValueEnum};
use jev_core::paths::ResolvedPaths;
use jev_core::policy::{
    discover_repo_policy_files, evaluate_outbound_policy, load_machine_policy_strict,
    load_repo_policy_strict, write_machine_policy, PolicyLoadStatus, RepoPolicyInspection,
};
use jev_core::ExitCode;
use jev_judgment::lint_questions;
use serde_json::json;
use std::io::Read;
use std::path::PathBuf;
use std::process;

#[derive(Parser)]
#[command(name = "jev", version, about = "JEV Suite v2.0 Native Rust Cognitive Runtime")]
struct Cli {
    #[arg(long, global = true, help = "Disable all network operations")]
    offline: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Inspect runtime capabilities and build mode
    Doctor,
    /// Offline check of questions/payload for schema errors & anti-patterns
    Lint(LintArgs),
    /// Inspect or configure machine-level outbound data policy
    Policy(PolicyArgs),
}

#[derive(Args)]
struct LintArgs {
    #[arg(short = 'i', long = "input", help = "Path to payload or questions JSON file (default: stdin)")]
    input: Option<PathBuf>,
    #[arg(long, help = "Exit 12 on design warnings as well as schema errors")]
    strict: bool,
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
    let code = run(cli);
    process::exit(code.as_i32());
}

fn run(cli: Cli) -> ExitCode {
    let online_compiled = cfg!(feature = "online");
    match cli.command {
        Commands::Doctor => {
            let paths = ResolvedPaths::resolve(None);
            let out = json!({
                "ok": true,
                "version": env!("CARGO_PKG_VERSION"),
                "online_compiled": online_compiled,
                "offline_flag": cli.offline,
                "judgment_available": true,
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
        Commands::Policy(args) => cmd_policy(args, cli.offline),
    }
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
