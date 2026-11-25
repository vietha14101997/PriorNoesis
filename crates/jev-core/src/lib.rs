use serde::{Deserialize, Serialize};

/// Deterministic process exit codes preserved from JEV Suite v1.3.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ExitCode {
    Ok = 0,
    KeyMissing = 2,
    KeyUnavailable = 10,
    RateLimited = 11,
    BadRequest = 12,
    TransientError = 13,
    PolicyBlocked = 14,
}

/// Supported Coding Agent host platforms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Antigravity,
    Claude,
    Codex,
    Devin,
    Cli,
}

/// Storage classification tier per ADR-002.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageTier {
    Config,
    DurableData,
    RebuildableCache,
}

/// Scopes `anchor_meters` and `hook_pending_queue` across sub-repos in one conversation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HostSessionKey {
    pub platform: Platform,
    pub session_id: String,
}

/// Scopes `anchor_capsules` and `anchor_shadow_state` to a specific worktree/branch/task/role.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WorktreeSessionScope {
    pub platform: Platform,
    pub repo_root: String,
    pub worktree_id: String,
    pub branch: Option<String>,
    pub session_id: Option<String>,
    pub task_id: Option<String>,
    pub role: Option<String>,
}

/// Scopes `memory_seen_deliveries` per host, store, and session.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeliveryScope {
    pub platform: Platform,
    pub store_key: String,
    pub session_id: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_match_v133_contract() {
        assert_eq!(ExitCode::Ok as i32, 0);
        assert_eq!(ExitCode::KeyMissing as i32, 2);
        assert_eq!(ExitCode::KeyUnavailable as i32, 10);
        assert_eq!(ExitCode::RateLimited as i32, 11);
        assert_eq!(ExitCode::BadRequest as i32, 12);
        assert_eq!(ExitCode::TransientError as i32, 13);
        assert_eq!(ExitCode::PolicyBlocked as i32, 14);
    }
}
