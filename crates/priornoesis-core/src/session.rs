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

#[derive(Debug, Clone, PartialEq, Eq)]
enum NativeToken {
    Absent,
    Valid(String),
    Malformed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum NativeEnvSession {
    Absent,
    Valid(String, &'static str),
    Malformed(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PayloadField {
    Absent,
    ExplicitEmpty,
    Valid(String),
    Malformed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PayloadSession {
    Absent,
    ExplicitEmptyOrDefault,
    Valid(String),
    Malformed(&'static str),
    Conflict(&'static str),
}

fn env_clean(var: &str) -> Option<String> {
    let v = crate::envcompat::var(var).ok()?;
    clean_scope_token(Some(&v))
}

fn env_nonempty(var: &str) -> bool {
    crate::envcompat::var(var)
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
}

fn parse_strict_platform_token(raw: &str) -> Option<Platform> {
    let low = raw.trim().to_ascii_lowercase();
    match low.as_str() {
        "antigravity" | "claude" | "codex" | "devin" | "cli" => Some(Platform::parse_lossy(&low)),
        _ => None,
    }
}

fn parse_strict_session_str(raw: &str) -> NativeToken {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return NativeToken::Absent;
    }
    if trimmed.len() > 128
        || trimmed == "."
        || trimmed.contains("..")
        || trimmed.eq_ignore_ascii_case("default")
        || trimmed.eq_ignore_ascii_case("null")
        || trimmed.eq_ignore_ascii_case("none")
        || trimmed.eq_ignore_ascii_case("undefined")
        || trimmed.eq_ignore_ascii_case("__absent__")
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
    {
        return NativeToken::Malformed;
    }
    NativeToken::Valid(trimmed.to_string())
}

fn parse_native_session_token(var: &str) -> NativeToken {
    let Ok(raw) = crate::envcompat::var(var) else {
        return NativeToken::Absent;
    };
    parse_strict_session_str(&raw)
}

fn parse_payload_field(opt: Option<&Value>) -> PayloadField {
    match opt {
        None => PayloadField::Absent,
        Some(Value::Null) => PayloadField::ExplicitEmpty,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("default") {
                PayloadField::ExplicitEmpty
            } else {
                match parse_strict_session_str(trimmed) {
                    NativeToken::Valid(v) => PayloadField::Valid(v),
                    NativeToken::Absent => PayloadField::ExplicitEmpty,
                    NativeToken::Malformed => PayloadField::Malformed,
                }
            }
        }
        Some(_) => PayloadField::Malformed,
    }
}

fn parse_hook_payload_session(payload: &Value) -> PayloadSession {
    let Some(map) = payload.as_object() else {
        return PayloadSession::Malformed("invalid:hook_payload");
    };
    let conv = parse_payload_field(map.get("conversationId"));
    let sess = parse_payload_field(map.get("session_id"));
    match (conv, sess) {
        (PayloadField::Malformed, _) | (_, PayloadField::Malformed) => {
            PayloadSession::Malformed("invalid:hook_payload_session")
        }
        (PayloadField::Valid(c), PayloadField::Valid(s)) if c != s => {
            PayloadSession::Conflict("conflict:payload")
        }
        (PayloadField::Valid(c), _) => PayloadSession::Valid(c),
        (_, PayloadField::Valid(s)) => PayloadSession::Valid(s),
        (PayloadField::ExplicitEmpty, _) | (_, PayloadField::ExplicitEmpty) => {
            PayloadSession::ExplicitEmptyOrDefault
        }
        (PayloadField::Absent, PayloadField::Absent) => PayloadSession::Absent,
    }
}

fn platform_has_native_shell_session(platform: Platform) -> bool {
    matches!(
        platform,
        Platform::Codex | Platform::Antigravity | Platform::Devin | Platform::Claude
    )
}

fn native_session_env_platform_conflict(target: Platform) -> bool {
    (target != Platform::Codex && env_nonempty("CODEX_THREAD_ID"))
        || (target != Platform::Antigravity && env_nonempty("ANTIGRAVITY_CONVERSATION_ID"))
        || (target != Platform::Devin && env_nonempty("DEVIN_SESSION_ID"))
        || (target != Platform::Claude && env_nonempty("CLAUDE_CODE_SESSION_ID"))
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
    if let Ok(env_p) = crate::envcompat::var("JEV_PLATFORM") {
        let t = env_p.trim();
        if !t.is_empty() {
            return Platform::parse_lossy(t);
        }
    }
    if env_nonempty("DEVIN_SESSION_ID") || env_nonempty("DEVIN_PROJECT_DIR") {
        return Platform::Devin;
    }
    if env_nonempty("CODEX_THREAD_ID")
        || env_nonempty("CODEX_SANDBOX")
        || env_nonempty("CODEX_PROJECT_DIR")
    {
        return Platform::Codex;
    }
    if env_nonempty("ANTIGRAVITY_CONVERSATION_ID")
        || env_nonempty("ANTIGRAVITY_CLI")
        || env_nonempty("GEMINI_CLI")
        || std::env::vars().any(|(k, v)| k.starts_with("ANTIGRAVITY_") && !v.trim().is_empty())
    {
        return Platform::Antigravity;
    }
    if env_nonempty("CLAUDE_CODE_SESSION_ID")
        || env_nonempty("CLAUDE_PROJECT_DIR")
        || env_nonempty("CLAUDECODE")
    {
        return Platform::Claude;
    }
    Platform::Cli
}

fn has_nested_host_conflict() -> bool {
    let has_devin = env_nonempty("DEVIN_SESSION_ID") || env_nonempty("DEVIN_PROJECT_DIR");
    let has_codex = env_nonempty("CODEX_THREAD_ID")
        || env_nonempty("CODEX_SANDBOX")
        || env_nonempty("CODEX_PROJECT_DIR");
    let has_agy = env_nonempty("ANTIGRAVITY_CONVERSATION_ID")
        || env_nonempty("ANTIGRAVITY_CLI")
        || env_nonempty("GEMINI_CLI")
        || std::env::vars().any(|(k, v)| k.starts_with("ANTIGRAVITY_") && !v.trim().is_empty());
    // Bare `CLAUDECODE` is excluded because nested shells/IDEs commonly inherit stale `CLAUDECODE=1`.
    let has_claude_active =
        env_nonempty("CLAUDE_PROJECT_DIR") || env_nonempty("CLAUDE_CODE_SESSION_ID");

    let count = usize::from(has_devin)
        + usize::from(has_codex)
        + usize::from(has_agy)
        + usize::from(has_claude_active);
    count >= 2
}

fn native_env_session_for_platform(platform: Platform) -> NativeEnvSession {
    match platform {
        Platform::Antigravity => match parse_native_session_token("ANTIGRAVITY_CONVERSATION_ID") {
            NativeToken::Valid(s) => NativeEnvSession::Valid(s, "native:antigravity"),
            NativeToken::Malformed => NativeEnvSession::Malformed("invalid:native_antigravity"),
            NativeToken::Absent => NativeEnvSession::Absent,
        },
        Platform::Devin => match parse_native_session_token("DEVIN_SESSION_ID") {
            NativeToken::Valid(s) => NativeEnvSession::Valid(s, "native:devin"),
            NativeToken::Malformed => NativeEnvSession::Malformed("invalid:native_devin"),
            NativeToken::Absent => NativeEnvSession::Absent,
        },
        Platform::Codex => match parse_native_session_token("CODEX_THREAD_ID") {
            NativeToken::Valid(s) => NativeEnvSession::Valid(s, "native:codex"),
            NativeToken::Malformed => NativeEnvSession::Malformed("invalid:native_codex"),
            NativeToken::Absent => NativeEnvSession::Absent,
        },
        Platform::Claude => match parse_native_session_token("CLAUDE_CODE_SESSION_ID") {
            NativeToken::Valid(s) => NativeEnvSession::Valid(s, "native:claude"),
            NativeToken::Malformed => NativeEnvSession::Malformed("invalid:native_claude"),
            NativeToken::Absent => NativeEnvSession::Absent,
        },
        Platform::Cli => NativeEnvSession::Absent,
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
    let is_agy_payload = payload
        .and_then(|v| v.as_object())
        .is_some_and(|map| {
            map.contains_key("hookEventName")
                || map.contains_key("conversationId")
                || map.contains_key("workspacePaths")
        });
    let is_std_hook_payload = payload.and_then(|v| v.as_object()).is_some_and(|map| {
        !is_agy_payload && (map.contains_key("hook_event_name") || map.contains_key("session_id"))
    });

    let mut session_id: Option<String> = None;
    let mut session_source = "none".to_string();
    let mut identity_conflict = false;
    let mut platform_from_explicit = false;
    let mut platform_from_env = false;

    let explicit_platform_raw = explicit_platform.map(str::trim).filter(|s| !s.is_empty());
    let env_platform_raw = crate::envcompat::var("JEV_PLATFORM")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let platform = if let Some(raw) = explicit_platform_raw {
        platform_from_explicit = true;
        if let Some(p) = parse_strict_platform_token(raw) {
            p
        } else {
            identity_conflict = true;
            session_source = "invalid:explicit_platform".to_string();
            Platform::Cli
        }
    } else if let Some(ref env_raw) = env_platform_raw {
        platform_from_env = true;
        if let Some(p) = parse_strict_platform_token(env_raw) {
            p
        } else {
            identity_conflict = true;
            session_source = "invalid:env_jev_platform".to_string();
            Platform::Cli
        }
    } else if is_agy_payload {
        Platform::Antigravity
    } else {
        detect_active_platform(None)
    };

    if !identity_conflict && (platform_from_explicit || platform_from_env) {
        if (is_agy_payload && platform != Platform::Antigravity)
            || (is_std_hook_payload && platform == Platform::Antigravity)
        {
            identity_conflict = true;
            session_source = "conflict:platform_vs_payload_schema".to_string();
        }
    }

    if !identity_conflict
        && !(platform_from_explicit || platform_from_env)
        && !is_agy_payload
        && has_nested_host_conflict()
    {
        identity_conflict = true;
        session_source = "conflict:nested_host_env".to_string();
    }

    if !identity_conflict
        && mode == ResolveMode::Cli
        && !platform_from_explicit
        && platform_from_env
        && explicit_session.is_none()
        && native_session_env_platform_conflict(platform)
    {
        identity_conflict = true;
        session_source = "conflict:env_platform_vs_native_host".to_string();
    }

    if !identity_conflict {
        match mode {
            ResolveMode::HookPayload => {
                if let Some(exp_raw) = explicit_session {
                    match parse_strict_session_str(exp_raw) {
                        NativeToken::Valid(cand) => {
                            if let Some(p_val) = payload {
                                match parse_hook_payload_session(p_val) {
                                    PayloadSession::Conflict(src) | PayloadSession::Malformed(src) => {
                                        identity_conflict = true;
                                        session_source = src.to_string();
                                    }
                                    PayloadSession::Valid(ps) if ps != cand => {
                                        identity_conflict = true;
                                        session_source = "conflict:explicit_vs_payload".to_string();
                                    }
                                    PayloadSession::Valid(_)
                                    | PayloadSession::Absent
                                    | PayloadSession::ExplicitEmptyOrDefault => {
                                        session_id = Some(cand);
                                        session_source = "explicit".to_string();
                                    }
                                }
                            } else {
                                session_id = Some(cand);
                                session_source = "explicit".to_string();
                            }
                        }
                        NativeToken::Absent | NativeToken::Malformed => {
                            identity_conflict = true;
                            session_source = "invalid:explicit_session".to_string();
                        }
                    }
                } else if let Some(p_val) = payload {
                    match parse_hook_payload_session(p_val) {
                        PayloadSession::Valid(s) => match native_env_session_for_platform(platform) {
                            NativeEnvSession::Valid(nat_sid, _) if nat_sid != s => {
                                identity_conflict = true;
                                session_source = "conflict:payload_vs_native".to_string();
                            }
                            NativeEnvSession::Malformed(src) => {
                                identity_conflict = true;
                                session_source = src.to_string();
                            }
                            _ => {
                                session_id = Some(s);
                                session_source = "hook_payload".to_string();
                            }
                        },
                        PayloadSession::Conflict(src) | PayloadSession::Malformed(src) => {
                            identity_conflict = true;
                            session_source = src.to_string();
                        }
                        PayloadSession::ExplicitEmptyOrDefault => {
                            // Explicit empty / "default" / null key in hook payload must fail closed cleanly.
                            session_id = None;
                            session_source = "none".to_string();
                        }
                        PayloadSession::Absent => {
                            match native_env_session_for_platform(platform) {
                                NativeEnvSession::Valid(ns, src) => {
                                    session_id = Some(ns);
                                    session_source = src.to_string();
                                }
                                NativeEnvSession::Malformed(src) => {
                                    identity_conflict = true;
                                    session_source = src.to_string();
                                }
                                NativeEnvSession::Absent => {}
                            }
                        }
                    }
                } else {
                    match native_env_session_for_platform(platform) {
                        NativeEnvSession::Valid(ns, src) => {
                            session_id = Some(ns);
                            session_source = src.to_string();
                        }
                        NativeEnvSession::Malformed(src) => {
                            identity_conflict = true;
                            session_source = src.to_string();
                        }
                        NativeEnvSession::Absent => {}
                    }
                }
            }
            ResolveMode::Cli => {
                if let Some(exp_raw) = explicit_session {
                    match parse_strict_session_str(exp_raw) {
                        NativeToken::Valid(cand) => {
                            session_id = Some(cand);
                            session_source = "explicit".to_string();
                        }
                        NativeToken::Absent | NativeToken::Malformed => {
                            identity_conflict = true;
                            session_source = "invalid:explicit_session".to_string();
                        }
                    }
                } else if env_nonempty("JEV_SESSION_ID") {
                    match parse_native_session_token("JEV_SESSION_ID") {
                        NativeToken::Valid(jev_sid) => {
                            match native_env_session_for_platform(platform) {
                                NativeEnvSession::Valid(nat_sid, src) if nat_sid == jev_sid => {
                                    session_id = Some(nat_sid);
                                    session_source = src.to_string();
                                }
                                NativeEnvSession::Valid(_, _) => {
                                    identity_conflict = true;
                                    session_source = "conflict:jev_env_vs_native".to_string();
                                }
                                NativeEnvSession::Malformed(src) => {
                                    identity_conflict = true;
                                    session_source = src.to_string();
                                }
                                NativeEnvSession::Absent => {
                                    if platform_has_native_shell_session(platform) {
                                        identity_conflict = true;
                                        session_source =
                                            "conflict:stale_jev_env_without_native".to_string();
                                    } else {
                                        session_id = Some(jev_sid);
                                        session_source = "env:JEV_SESSION_ID".to_string();
                                    }
                                }
                            }
                        }
                        NativeToken::Absent | NativeToken::Malformed => {
                            identity_conflict = true;
                            session_source = "invalid:env_jev_session_id".to_string();
                        }
                    }
                } else if let Some(p_val) = payload {
                    match parse_hook_payload_session(p_val) {
                        PayloadSession::Valid(cand) => {
                            match native_env_session_for_platform(platform) {
                                NativeEnvSession::Valid(nat_sid, _) if nat_sid != cand => {
                                    identity_conflict = true;
                                    session_source = "conflict:payload_vs_native".to_string();
                                }
                                NativeEnvSession::Malformed(src) => {
                                    identity_conflict = true;
                                    session_source = src.to_string();
                                }
                                _ => {
                                    session_id = Some(cand);
                                    session_source = "hook_payload".to_string();
                                }
                            }
                        }
                        PayloadSession::Conflict(src) | PayloadSession::Malformed(src) => {
                            identity_conflict = true;
                            session_source = src.to_string();
                        }
                        PayloadSession::ExplicitEmptyOrDefault | PayloadSession::Absent => {}
                    }
                }

                if session_id.is_none() && !identity_conflict {
                    match native_env_session_for_platform(platform) {
                        NativeEnvSession::Valid(ns, src) => {
                            session_id = Some(ns);
                            session_source = src.to_string();
                        }
                        NativeEnvSession::Malformed(src) => {
                            identity_conflict = true;
                            session_source = src.to_string();
                        }
                        NativeEnvSession::Absent => {}
                    }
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
