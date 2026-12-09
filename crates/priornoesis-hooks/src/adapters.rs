use crate::NormalizedEventType;
use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookHost {
    Antigravity,
    StandardHook,
}

impl HookHost {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Antigravity => "antigravity",
            Self::StandardHook => "standard_hook",
        }
    }
}

pub fn detect_hook_host(payload: &Value) -> HookHost {
    if let Some(obj) = payload.as_object() {
        if obj.contains_key("hookEventName")
            || obj.contains_key("conversationId")
            || obj.contains_key("workspacePaths")
        {
            return HookHost::Antigravity;
        }
    }
    HookHost::StandardHook
}

pub fn normalize_lifecycle_event(event_name: &str, payload: &Value) -> NormalizedEventType {
    match event_name {
        "PreCompact" => NormalizedEventType::CompactBefore,
        "PostCompaction" | "PostCompact" => NormalizedEventType::CompactAfter,
        "SessionStart" => {
            let src = payload
                .get("source")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if src == "compact" || src == "resume" {
                NormalizedEventType::SessionResume
            } else {
                NormalizedEventType::SessionStart
            }
        }
        "PreInvocation" | "UserPromptSubmit" => NormalizedEventType::PreInvocation,
        "PostToolUse" | "AfterTool" => NormalizedEventType::ToolCompleted,
        _ => NormalizedEventType::Unknown,
    }
}

/// Format host-specific stdout JSON. Returns `(json_string, did_emit_content)`.
pub fn format_hook_response(host: HookHost, event_name: &str, messages: &[String]) -> (String, bool) {
    let joined: String = messages
        .iter()
        .map(|m| m.trim())
        .filter(|m| !m.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n");
    if joined.is_empty() {
        return ("{}".to_string(), false);
    }

    match host {
        HookHost::Antigravity => {
            if matches!(
                event_name,
                "SessionStart" | "PreInvocation" | "PostInvocation"
            ) {
                let out = json!({
                    "injectSteps": [
                        {
                            "systemMessage": {
                                "systemMessage": joined
                            }
                        }
                    ]
                });
                (out.to_string(), true)
            } else {
                // Antigravity PostToolUse strictly expects `{}` on stdout
                ("{}".to_string(), false)
            }
        }
        HookHost::StandardHook => {
            if matches!(event_name, "SessionStart" | "UserPromptSubmit" | "PostToolUse") {
                let out = json!({
                    "hookSpecificOutput": {
                        "hookEventName": event_name,
                        "additionalContext": joined
                    }
                });
                (out.to_string(), true)
            } else {
                ("{}".to_string(), false)
            }
        }
    }
}
