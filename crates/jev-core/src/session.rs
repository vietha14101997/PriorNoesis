use crate::clean_scope_token;
use crate::git::nearest_git_or_cwd;
use crate::Platform;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveMode {
    Cli,
    HookPayload,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionIdentity {
    pub platform: Platform,
    pub workspace_id: String,
    pub session_id: Option<String>,
    pub session_source: String,
    pub task_id: Option<String>,
    pub role: Option<String>,
    #[serde(default)]
    pub identity_conflict: bool,
}

fn env_clean(var: &str) -> Option<String> {
    let v = std::env::var(var).ok()?;
    clean_scope_token(Some(&v))
}

fn env_nonempty(var: &str) -> bool {
    std::env::var(var)
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
}

/// Detect active host platform while avoiding stale inherited `CLAUDECODE` shadowing Codex/Devin/Antigravity.
pub fn detect_active_platform(explicit_host: Option<&str>) -> Platform {
    if let Some(h) = explicit_host {
        let low = h.trim().to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "antigravity" | "claude" | "codex" | "devin" | "cli"
        ) {
            return Platform::parse_lossy(&low);
        }
    }
    if let Ok(env_p) = std::env::var("JEV_PLATFORM") {
        let t = env_p.trim();
        if !t.is_empty() {
            return Platform::parse_lossy(t);
        }
    }
    if env_nonempty("DEVIN_SESSION_ID") || env_nonempty("DEVIN_PROJECT_DIR") {
        return Platform::Devin;
    }
    if env_nonempty("CODEX_SANDBOX") || env_nonempty("CODEX_PROJECT_DIR") {
        return Platform::Codex;
    }
    if env_nonempty("ANTIGRAVITY_CONVERSATION_ID")
        || env_nonempty("ANTIGRAVITY_CLI")
        || env_nonempty("GEMINI_CLI")
        || std::env::vars().any(|(k, v)| k.starts_with("ANTIGRAVITY_") && !v.trim().is_empty())
    {
        return Platform::Antigravity;
    }
    if env_nonempty("CLAUDE_PROJECT_DIR") || env_nonempty("CLAUDECODE") {
        return Platform::Claude;
    }
    Platform::Cli
}

fn native_env_session_for_platform(platform: Platform) -> Option<(String, &'static str)> {
    match platform {
        Platform::Antigravity => {
            env_clean("ANTIGRAVITY_CONVERSATION_ID").map(|s| (s, "native:antigravity"))
        }
        Platform::Devin => env_clean("DEVIN_SESSION_ID").map(|s| (s, "native:devin")),
        Platform::Claude | Platform::Codex => None,
        Platform::Cli => env_clean("ANTIGRAVITY_CONVERSATION_ID")
            .map(|s| (s, "native:antigravity"))
            .or_else(|| env_clean("DEVIN_SESSION_ID").map(|s| (s, "native:devin"))),
    }
}

/// Unified Session Identity Resolver shared across Locate, Anchor, Memory, and Telemetry (CE06).
pub fn resolve_session_identity(
    explicit_session: Option<&str>,
    explicit_task: Option<&str>,
    explicit_role: Option<&str>,
    explicit_platform: Option<&str>,
    payload: Option<&Value>,
    workspace: Option<&Path>,
) -> SessionIdentity {
    resolve_session_identity_with_mode(
        explicit_session,
        explicit_task,
        explicit_role,
        explicit_platform,
        payload,
        workspace,
        ResolveMode::Cli,
    )
}

/// Mode-aware Session Identity Resolver (`HookPayload` prefers payload-reported host identity over ambient `JEV_SESSION_ID`).
pub fn resolve_session_identity_with_mode(
    explicit_session: Option<&str>,
    explicit_task: Option<&str>,
    explicit_role: Option<&str>,
    explicit_platform: Option<&str>,
    payload: Option<&Value>,
    workspace: Option<&Path>,
    mode: ResolveMode,
) -> SessionIdentity {
    let platform = if explicit_platform.is_some() {
        detect_active_platform(explicit_platform)
    } else if let Some(Value::Object(map)) = payload {
        if map.contains_key("hookEventName")
            || map.contains_key("conversationId")
            || map.contains_key("workspacePaths")
        {
            Platform::Antigravity
        } else {
            detect_active_platform(None)
        }
    } else {
        detect_active_platform(None)
    };

    let mut session_id: Option<String> = None;
    let mut session_source = "none".to_string();
    let mut identity_conflict = false;

    match mode {
        ResolveMode::HookPayload => {
            if let Some(cand) = clean_scope_token(explicit_session) {
                session_id = Some(cand);
                session_source = "explicit".to_string();
            } else if let Some(Value::Object(map)) = payload {
                let conv_raw = map.get("conversationId").and_then(|v| v.as_str());
                let sess_raw = map.get("session_id").and_then(|v| v.as_str());
                let conv_clean = clean_scope_token(conv_raw);
                let sess_clean = clean_scope_token(sess_raw);
                match (conv_clean, sess_clean) {
                    (Some(c), Some(s)) if c != s => {
                        identity_conflict = true;
                        session_id = None;
                        session_source = "conflict:payload".to_string();
                    }
                    (Some(c), _) => {
                        session_id = Some(c);
                        session_source = "hook_payload".to_string();
                    }
                    (None, Some(s)) => {
                        session_id = Some(s);
                        session_source = "hook_payload".to_string();
                    }
                    (None, None) => {
                        if map.contains_key("conversationId") || map.contains_key("session_id") {
                            // Explicit empty / "default" / null key in hook payload must fail closed cleanly.
                            session_id = None;
                            session_source = "none".to_string();
                        } else if let Some((ns, src)) = native_env_session_for_platform(platform) {
                            session_id = Some(ns);
                            session_source = src.to_string();
                        }
                    }
                }
            } else if let Some((ns, src)) = native_env_session_for_platform(platform) {
                session_id = Some(ns);
                session_source = src.to_string();
            }
        }
        ResolveMode::Cli => {
            if let Some(cand) = clean_scope_token(explicit_session) {
                session_id = Some(cand);
                session_source = "explicit".to_string();
            } else if let Some(cand) = env_clean("JEV_SESSION_ID") {
                session_id = Some(cand);
                session_source = "env:JEV_SESSION_ID".to_string();
            } else if let Some(Value::Object(map)) = payload {
                let raw_payload_sid = map
                    .get("conversationId")
                    .or_else(|| map.get("session_id"))
                    .and_then(|v| v.as_str());
                if let Some(cand) = clean_scope_token(raw_payload_sid) {
                    session_id = Some(cand);
                    session_source = "hook_payload".to_string();
                }
            }

            if session_id.is_none() {
                if let Some((ns, src)) = native_env_session_for_platform(platform) {
                    session_id = Some(ns);
                    session_source = src.to_string();
                }
            }
        }
    }

    let task_id = clean_scope_token(explicit_task).or_else(|| env_clean("JEV_ANCHOR_TASK_ID"));
    let role = clean_scope_token(explicit_role).or_else(|| env_clean("JEV_ANCHOR_AGENT_ROLE"));

    let workspace_id = match workspace {
        Some(ws) if !ws.as_os_str().is_empty() => std::fs::canonicalize(ws)
            .unwrap_or_else(|_| ws.to_path_buf())
            .to_string_lossy()
            .into_owned(),
        _ => nearest_git_or_cwd(None),
    };

    SessionIdentity {
        platform,
        workspace_id,
        session_id,
        session_source,
        task_id,
        role,
        identity_conflict,
    }
}
