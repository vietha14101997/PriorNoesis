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
        "CODEX_THREAD_ID",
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

#[test]
fn codex_thread_id_binds_cli_without_manual_flags_and_preserves_namespace() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_session_env();

    std::env::set_var("CODEX_THREAD_ID", "01a24a6d-357f-7650-935e-7048e68c23fb");
    let id = resolve_session_identity_with_mode(None, None, None, None, None, None, ResolveMode::Cli);
    assert_eq!(id.platform, Platform::Codex);
    assert_eq!(
        id.session_id.as_deref(),
        Some("01a24a6d-357f-7650-935e-7048e68c23fb")
    );
    assert_eq!(id.session_source, "native:codex");
    assert!(!id.identity_conflict);

    // Stale inherited CLAUDECODE=1 must NOT trigger nested conflict against Codex
    std::env::set_var("CLAUDECODE", "1");
    let id_stale_claude =
        resolve_session_identity_with_mode(None, None, None, None, None, None, ResolveMode::Cli);
    assert_eq!(id_stale_claude.platform, Platform::Codex);
    assert_eq!(
        id_stale_claude.session_id.as_deref(),
        Some("01a24a6d-357f-7650-935e-7048e68c23fb")
    );
    assert!(!id_stale_claude.identity_conflict);
    std::env::remove_var("CLAUDECODE");

    // Platform mismatch: explicit `--platform claude` or `cli` must NOT bleed CODEX_THREAD_ID
    let id_claude = resolve_session_identity_with_mode(
        None,
        None,
        None,
        Some("claude"),
        None,
        None,
        ResolveMode::Cli,
    );
    assert_eq!(id_claude.platform, Platform::Claude);
    assert!(id_claude.session_id.is_none());
    assert!(!id_claude.identity_conflict);

    let id_cli = resolve_session_identity_with_mode(
        None,
        None,
        None,
        Some("cli"),
        None,
        None,
        ResolveMode::Cli,
    );
    assert_eq!(id_cli.platform, Platform::Cli);
    assert!(id_cli.session_id.is_none());
    assert!(!id_cli.identity_conflict);

    clear_session_env();
}

#[test]
fn codex_hook_absent_shell_env_binds_payload_and_checks_conflicts() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_session_env();

    // Hook subprocess has JEV_PLATFORM=codex and NO CODEX_THREAD_ID in env
    std::env::set_var("JEV_PLATFORM", "codex");
    let hook_payload = json!({
        "hook_event_name": "SessionStart",
        "source": "compact",
        "session_id": "01a24a6d-357f-7650-935e-7048e68c23fb",
    });
    let hid = resolve_session_identity_with_mode(
        None,
        None,
        None,
        None,
        Some(&hook_payload),
        None,
        ResolveMode::HookPayload,
    );
    assert_eq!(hid.platform, Platform::Codex);
    assert_eq!(
        hid.session_id.as_deref(),
        Some("01a24a6d-357f-7650-935e-7048e68c23fb")
    );
    assert_eq!(hid.session_source, "hook_payload");
    assert!(!hid.identity_conflict);

    // Explicit CLI session selection preserves handoff / explicit caller contract
    std::env::set_var("CODEX_THREAD_ID", "codex-native-a");
    let exp_id = resolve_session_identity_with_mode(
        Some("explicit-override"),
        None,
        None,
        None,
        None,
        None,
        ResolveMode::Cli,
    );
    assert_eq!(exp_id.session_id.as_deref(), Some("explicit-override"));
    assert_eq!(exp_id.session_source, "explicit");
    assert!(!exp_id.identity_conflict);

    // Ambient JEV_SESSION_ID conflicting with native CODEX_THREAD_ID fails closed
    std::env::set_var("JEV_SESSION_ID", "other-session");
    let jev_conf =
        resolve_session_identity_with_mode(None, None, None, None, None, None, ResolveMode::Cli);
    assert!(jev_conf.identity_conflict);
    assert!(jev_conf.session_id.is_none());
    assert_eq!(jev_conf.session_source, "conflict:jev_env_vs_native");

    // Matching JEV_SESSION_ID agrees cleanly
    std::env::set_var("JEV_SESSION_ID", "codex-native-a");
    let jev_ok =
        resolve_session_identity_with_mode(None, None, None, None, None, None, ResolveMode::Cli);
    assert!(!jev_ok.identity_conflict);
    assert_eq!(jev_ok.session_id.as_deref(), Some("codex-native-a"));

    clear_session_env();
}

#[test]
fn malformed_native_and_nested_host_envs_fail_closed() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_session_env();

    // Malformed CODEX_THREAD_ID variants fail closed (never silently bind or downgrade)
    for bad in ["default", "NULL", "__ABSENT__", "../escape", "bad/slash", "has space"] {
        std::env::set_var("CODEX_THREAD_ID", bad);
        let res =
            resolve_session_identity_with_mode(None, None, None, None, None, None, ResolveMode::Cli);
        assert!(res.identity_conflict, "expected conflict for {bad}");
        assert!(res.session_id.is_none());
        assert_eq!(res.session_source, "invalid:native_codex");
    }
    std::env::remove_var("CODEX_THREAD_ID");

    // Nested host conflicts without explicit platform disambiguation fail closed
    std::env::set_var("CODEX_THREAD_ID", "codex-1");
    std::env::set_var("ANTIGRAVITY_CONVERSATION_ID", "agy-1");
    let nested_agy =
        resolve_session_identity_with_mode(None, None, None, None, None, None, ResolveMode::Cli);
    assert!(nested_agy.identity_conflict);
    assert!(nested_agy.session_id.is_none());
    assert_eq!(nested_agy.session_source, "conflict:nested_host_env");
    std::env::remove_var("ANTIGRAVITY_CONVERSATION_ID");

    std::env::set_var("CLAUDE_PROJECT_DIR", "/tmp/claude_proj");
    let nested_claude =
        resolve_session_identity_with_mode(None, None, None, None, None, None, ResolveMode::Cli);
    assert!(nested_claude.identity_conflict);
    assert!(nested_claude.session_id.is_none());
    assert_eq!(nested_claude.session_source, "conflict:nested_host_env");

    clear_session_env();
}
