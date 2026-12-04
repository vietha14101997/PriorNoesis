use jev_core::session::{detect_active_platform, resolve_session_identity_with_mode, ResolveMode};
use jev_core::{clean_scope_token, AnchorScopeV2, Platform};
use serde_json::json;
use std::sync::Mutex;

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn clear_session_env() {
    let agy_keys: Vec<String> = std::env::vars()
        .map(|(k, _)| k)
        .filter(|k| k.starts_with("ANTIGRAVITY_"))
        .collect();
    for k in agy_keys {
        std::env::remove_var(k);
    }
    for k in [
        "JEV_PLATFORM",
        "JEV_SESSION_ID",
        "JEV_ANCHOR_TASK_ID",
        "JEV_ANCHOR_AGENT_ROLE",
        "CLAUDECODE",
        "CLAUDE_PROJECT_DIR",
        "CODEX_PROJECT_DIR",
        "CODEX_SANDBOX",
        "DEVIN_SESSION_ID",
        "DEVIN_PROJECT_DIR",
        "GEMINI_CLI",
    ] {
        std::env::remove_var(k);
    }
}

#[test]
fn anchor_scope_v2_domain_separation_and_collision_resistance() {
    let s_claude = AnchorScopeV2::session_private(
        Platform::Claude,
        "/repo",
        "/repo::main",
        Some("main"),
        "sess-1",
        Some("T1"),
        Some("R1"),
    )
    .unwrap();
    let s_codex = AnchorScopeV2::session_private(
        Platform::Codex,
        "/repo",
        "/repo::main",
        Some("main"),
        "sess-1",
        Some("T1"),
        Some("R1"),
    )
    .unwrap();
    assert_ne!(s_claude.scope_hash(), s_codex.scope_hash());
    assert_ne!(s_claude.boundary_digest(), s_codex.boundary_digest());

    // `::` and `|` delimiters inside fields cannot collide
    let s_split_a = AnchorScopeV2::session_private(
        Platform::Claude,
        "/repo",
        "/repo::main",
        Some("main"),
        "s::task:foo",
        None,
        None,
    )
    .unwrap();
    let s_split_b = AnchorScopeV2::session_private(
        Platform::Claude,
        "/repo",
        "/repo::main",
        Some("main"),
        "s",
        Some("foo"),
        None,
    )
    .unwrap();
    assert_ne!(s_split_a.scope_hash(), s_split_b.scope_hash());

    // `"DEFAULT"` and empty session tokens rejected uniformly
    assert!(AnchorScopeV2::session_private(
        Platform::Claude,
        "/repo",
        "/repo::main",
        Some("main"),
        "DEFAULT",
        None,
        None,
    )
    .is_none());
    assert!(clean_scope_token(Some("  default  ")).is_none());
    assert_eq!(clean_scope_token(Some(" sess-x ")).as_deref(), Some("sess-x"));

    // Different scope_kind with otherwise identical metadata stays domain-separated
    let manual = AnchorScopeV2::manual_unbound(
        Platform::Cli,
        "/repo",
        "/repo::main",
        Some("main"),
        None,
        None,
    );
    let targeted = AnchorScopeV2::targeted_handoff(
        Platform::Cli,
        "/repo",
        "/repo::main",
        Some("main"),
        None,
        None,
        None,
        Platform::Claude,
        "sess-1",
    )
    .unwrap();
    assert_ne!(manual.scope_hash(), targeted.scope_hash());
}

#[test]
fn hook_payload_prefers_payload_over_env_and_detects_self_conflict() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_session_env();
    std::env::set_var("JEV_SESSION_ID", "stale-env-sess");
    let payload = json!({
        "hook_event_name": "SessionStart",
        "session_id": "real-host-sess",
    });
    let id = resolve_session_identity_with_mode(
        None,
        None,
        None,
        None,
        Some(&payload),
        None,
        ResolveMode::HookPayload,
    );
    assert_eq!(id.session_id.as_deref(), Some("real-host-sess"));
    assert_eq!(id.session_source, "hook_payload");
    assert!(!id.identity_conflict);

    // Explicit payload conflict sets identity_conflict=true and drops session_id
    let conflict_payload = json!({
        "hook_event_name": "SessionStart",
        "conversationId": "conv-a",
        "session_id": "sess-b",
    });
    let id_c = resolve_session_identity_with_mode(
        None,
        None,
        None,
        None,
        Some(&conflict_payload),
        None,
        ResolveMode::HookPayload,
    );
    assert!(id_c.identity_conflict);
    assert!(id_c.session_id.is_none());

    // Explicit "DEFAULT" key in hook payload stays None rather than falling back to JEV_SESSION_ID
    let def_payload = json!({
        "hook_event_name": "SessionStart",
        "session_id": "DEFAULT",
    });
    let id_d = resolve_session_identity_with_mode(
        None,
        None,
        None,
        None,
        Some(&def_payload),
        None,
        ResolveMode::HookPayload,
    );
    assert!(!id_d.identity_conflict);
    assert!(id_d.session_id.is_none());
    clear_session_env();
}

#[test]
fn stale_claudecode_does_not_shadow_codex_or_devin() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_session_env();
    std::env::set_var("CLAUDECODE", "1");
    std::env::set_var("CODEX_SANDBOX", "seatbelt");
    assert_eq!(detect_active_platform(None), Platform::Codex);

    std::env::remove_var("CODEX_SANDBOX");
    std::env::set_var("DEVIN_SESSION_ID", "dev-77");
    assert_eq!(detect_active_platform(None), Platform::Devin);
    clear_session_env();
}
