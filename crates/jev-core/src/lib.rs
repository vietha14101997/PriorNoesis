pub mod git;
pub mod paths;
pub mod policy;
pub mod secrets;
pub mod session;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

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

impl ExitCode {
    pub fn as_i32(self) -> i32 {
        self as i32
    }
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

impl Platform {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Antigravity => "antigravity",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Devin => "devin",
            Self::Cli => "cli",
        }
    }

    pub fn parse_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "antigravity" => Self::Antigravity,
            "claude" => Self::Claude,
            "codex" => Self::Codex,
            "devin" => Self::Devin,
            _ => Self::Cli,
        }
    }
}

impl std::fmt::Display for Platform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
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

impl HostSessionKey {
    pub fn new(platform: Platform, session_id: impl Into<String>) -> Self {
        Self {
            platform,
            session_id: session_id.into(),
        }
    }

    pub fn storage_key(&self) -> String {
        format!("{}|{}", self.platform.as_str(), self.session_id)
    }

    pub fn scope_hash(&self) -> String {
        short_sha256_16(&self.storage_key())
    }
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

impl WorktreeSessionScope {
    pub fn canonical_key(&self) -> String {
        let mut parts = vec![format!(
            "{}::{}::{}",
            self.repo_root,
            self.branch.as_deref().unwrap_or("default"),
            self.worktree_id
        )];
        if let Some(t) = self.task_id.as_deref().filter(|s| !s.is_empty()) {
            parts.push(format!("task:{t}"));
        }
        if let Some(r) = self.role.as_deref().filter(|s| !s.is_empty()) {
            parts.push(format!("role:{r}"));
        }
        if let Some(s) = self
            .session_id
            .as_deref()
            .filter(|s| !s.is_empty() && *s != "default")
        {
            parts.push(format!("session:{s}"));
        }
        parts.join("::")
    }

    pub fn scope_hash(&self) -> String {
        short_sha256_16(&self.canonical_key())
    }
}

/// Scopes `memory_seen_deliveries` per host, store, and session.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeliveryScope {
    pub platform: Platform,
    pub store_key: String,
    pub session_id: String,
}

impl DeliveryScope {
    pub fn canonical_key(&self) -> String {
        format!("{}|{}|{}", self.platform.as_str(), self.store_key, self.session_id)
    }

    pub fn scope_hash(&self) -> String {
        short_sha256_16(&self.canonical_key())
    }
}

/// Estimate token count consistently across JEV Suite without external tokenizers.
pub fn estimate_tokens(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    ((text.len() as f64) / 3.8).round().max(1.0) as usize
}

/// Current UTC Unix timestamp in seconds with sub-second precision.
pub fn now_unix_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Compute 16-hex-char SHA-256 prefix for deterministic scope/store keys.
pub fn short_sha256_16(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    hex::encode(&digest[..8])
}

/// Compute lowercase 64-char BLAKE3-256 hex digest over length-prefixed `(tag, data)` parts:
/// `u32_le(tag.len()) || tag || u64_le(data.len()) || data` for each part.
pub fn framed_blake3_hex(parts: &[(&[u8], &[u8])]) -> String {
    let mut h = blake3::Hasher::new();
    for &(tag, data) in parts {
        h.update(&(tag.len() as u32).to_le_bytes());
        h.update(tag);
        h.update(&(data.len() as u64).to_le_bytes());
        h.update(data);
    }
    hex::encode(h.finalize().as_bytes())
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

    #[test]
    fn estimate_tokens_matches_v133() {
        assert_eq!(estimate_tokens(""), 0);
        assert_eq!(estimate_tokens("hi"), 1);
        assert_eq!(estimate_tokens("a".repeat(38).as_str()), 10);
    }

    #[test]
    fn framed_blake3_hex_fixed_vector_and_domain_separation() -> Result<(), &'static str> {
        let v = framed_blake3_hex(&[
            (b"KIND", b"GRAMMAR_EPOCHS_V2"),
            (b"WT", b"wt_vec_01"),
            (
                b"DATA",
                br#"{"javascript":1,"python":1,"rust":1,"typescript":1}"#,
            ),
        ]);
        if v != "9efb7195c62c22616bee96b40f0d50564570b7ab4957acf66ce4397023ff2e74" {
            return Err("fixed vector mismatch");
        }
        if v.len() != 64 {
            return Err("digest len != 64");
        }
        for b in v.bytes() {
            if !(b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
                return Err("digest not lowercase hex");
            }
        }
        if framed_blake3_hex(&[(b"AB", b"C")]) == framed_blake3_hex(&[(b"A", b"BC")]) {
            return Err("length-prefix boundary collision");
        }
        if framed_blake3_hex(&[(b"K", b"V1")]) == framed_blake3_hex(&[(b"K", b"V2")]) {
            return Err("value domain collision");
        }
        Ok(())
    }
}
