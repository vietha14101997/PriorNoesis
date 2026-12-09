/// Public environment namespace: `PRIORNOESIS_*`, with `JEV_*` (JEV Suite <= 2.0.0-alpha.0) kept
/// as a compatibility alias.
///
/// Precedence is deterministic: a non-empty `PRIORNOESIS_<X>` wins over `JEV_<X>`. For variables
/// that select storage roots, credentials, policy, binaries or session identity, supplying both
/// names with different values is a conflict ([`identity_conflicts`]); the CLI fails closed before
/// any storage is resolved, so two knowledge stores are never combined silently.
pub mod envcompat {

    use std::ffi::OsString;

    pub const PREFIX: &str = "PRIORNOESIS_";
    pub const LEGACY_PREFIX: &str = "JEV_";

    /// Legacy variables whose two spellings must agree when both are supplied.
    pub const IDENTITY_VARS: [&str; 8] = [
        "JEV_CONFIG_DIR",
        "JEV_DATA_DIR",
        "JEV_CACHE_DIR",
        "JEV_API_KEY_FILE",
        "JEV_POLICY_FILE",
        "JEV_BIN_DIR",
        "JEV_SESSION_ID",
        "JEV_PLATFORM",
    ];

    /// `JEV_<X>` -> `PRIORNOESIS_<X>`; any other name is returned unchanged.
    pub fn modern_name(legacy: &str) -> String {
        match legacy.strip_prefix(LEGACY_PREFIX) {
            Some(rest) => format!("{PREFIX}{rest}"),
            None => legacy.to_string(),
        }
    }

    /// Read a variable by its legacy name, preferring the non-empty `PRIORNOESIS_*` spelling.
    pub fn var(legacy: &str) -> Result<String, std::env::VarError> {
        let modern = modern_name(legacy);
        if modern != legacy {
            if let Ok(v) = std::env::var(&modern) {
                if !v.trim().is_empty() {
                    return Ok(v);
                }
            }
        }
        std::env::var(legacy)
    }

    /// `OsString` variant of [`var`].
    pub fn var_os(legacy: &str) -> Option<OsString> {
        let modern = modern_name(legacy);
        if modern != legacy {
            if let Some(v) = std::env::var_os(&modern) {
                if !v.is_empty() {
                    return Some(v);
                }
            }
        }
        std::env::var_os(legacy)
    }

    /// Identity variables supplied under both spellings with different (trimmed) values:
    /// `(modern name, legacy name)`.
    pub fn identity_conflicts() -> Vec<(String, String)> {
        IDENTITY_VARS
            .iter()
            .filter_map(|legacy| {
                let modern = modern_name(legacy);
                let a = std::env::var(&modern).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())?;
                let b = std::env::var(legacy).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())?;
                (a != b).then(|| (modern, (*legacy).to_string()))
            })
            .collect()
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn modern_name_maps_only_legacy_prefix() {
            assert_eq!(modern_name("JEV_DATA_DIR"), "PRIORNOESIS_DATA_DIR");
            assert_eq!(modern_name("HOME"), "HOME");
        }
    }
}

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

/// Normalize an optional identity scope token (trimming whitespace and dropping empty / case-insensitive `"default"`).
pub fn clean_scope_token(val: Option<&str>) -> Option<String> {
    let s = val?.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("default") {
        None
    } else {
        Some(s.to_string())
    }
}

fn clean_opt_nonempty(val: Option<&str>) -> Option<String> {
    let s = val?.trim();
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

/// Classification of an Anchor capsule's disclosure and continuity boundary (`ANCHOR-02A/B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnchorScopeKind {
    SessionPrivate,
    ManualUnbound,
    TargetedHandoff,
    LegacyUnresolved,
}

impl AnchorScopeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SessionPrivate => "session_private",
            Self::ManualUnbound => "manual_unbound",
            Self::TargetedHandoff => "targeted_handoff",
            Self::LegacyUnresolved => "legacy_unresolved",
        }
    }

    pub fn parse_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "session_private" => Self::SessionPrivate,
            "manual_unbound" => Self::ManualUnbound,
            "targeted_handoff" => Self::TargetedHandoff,
            _ => Self::LegacyUnresolved,
        }
    }
}

/// Collision-safe canonical scope for `anchor_capsules` and `anchor_shadow_state` using framed BLAKE3-256.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AnchorScopeV2 {
    pub scope_kind: AnchorScopeKind,
    pub platform: Platform,
    pub repo_root: String,
    pub worktree_id: String,
    pub branch: Option<String>,
    pub session_id: Option<String>,
    pub task_id: Option<String>,
    pub role: Option<String>,
    pub target_platform: Option<Platform>,
    pub target_session_id: Option<String>,
}

impl AnchorScopeV2 {
    /// Construct a `SessionPrivate` scope. Returns `None` if `session_id` is empty or `"default"`.
    pub fn session_private(
        platform: Platform,
        repo_root: impl Into<String>,
        worktree_id: impl Into<String>,
        branch: Option<&str>,
        session_id: &str,
        task_id: Option<&str>,
        role: Option<&str>,
    ) -> Option<Self> {
        let clean_sid = clean_scope_token(Some(session_id))?;
        Some(Self {
            scope_kind: AnchorScopeKind::SessionPrivate,
            platform,
            repo_root: repo_root.into(),
            worktree_id: worktree_id.into(),
            branch: clean_opt_nonempty(branch),
            session_id: Some(clean_sid),
            task_id: clean_scope_token(task_id),
            role: clean_scope_token(role),
            target_platform: None,
            target_session_id: None,
        })
    }

    /// Construct a `ManualUnbound` scope for explicit sessionless CLI checkpoints (never auto-restored by hooks).
    pub fn manual_unbound(
        platform: Platform,
        repo_root: impl Into<String>,
        worktree_id: impl Into<String>,
        branch: Option<&str>,
        task_id: Option<&str>,
        role: Option<&str>,
    ) -> Self {
        Self {
            scope_kind: AnchorScopeKind::ManualUnbound,
            platform,
            repo_root: repo_root.into(),
            worktree_id: worktree_id.into(),
            branch: clean_opt_nonempty(branch),
            session_id: None,
            task_id: clean_scope_token(task_id),
            role: clean_scope_token(role),
            target_platform: None,
            target_session_id: None,
        }
    }

    /// Construct a `TargetedHandoff` scope. Returns `None` if `target_session_id` is empty or `"default"`.
    #[allow(clippy::too_many_arguments)]
    pub fn targeted_handoff(
        platform: Platform,
        repo_root: impl Into<String>,
        worktree_id: impl Into<String>,
        branch: Option<&str>,
        sender_session_id: Option<&str>,
        task_id: Option<&str>,
        role: Option<&str>,
        target_platform: Platform,
        target_session_id: &str,
    ) -> Option<Self> {
        let clean_target_sid = clean_scope_token(Some(target_session_id))?;
        Some(Self {
            scope_kind: AnchorScopeKind::TargetedHandoff,
            platform,
            repo_root: repo_root.into(),
            worktree_id: worktree_id.into(),
            branch: clean_opt_nonempty(branch),
            session_id: clean_scope_token(sender_session_id),
            task_id: clean_scope_token(task_id),
            role: clean_scope_token(role),
            target_platform: Some(target_platform),
            target_session_id: Some(clean_target_sid),
        })
    }

    /// Unambiguous 64-hex BLAKE3-256 scope key encoding presence/absence tags for all optional fields.
    pub fn scope_hash(&self) -> String {
        let br = self.branch.as_deref();
        let sess = self.session_id.as_deref();
        let task = self.task_id.as_deref();
        let role = self.role.as_deref();
        let tplat = self.target_platform.map(|p| p.as_str());
        let tsess = self.target_session_id.as_deref();
        framed_blake3_hex(&[
            (b"DOMAIN", b"ANCHOR_SCOPE_V2"),
            (b"KIND", self.scope_kind.as_str().as_bytes()),
            (b"PLAT", self.platform.as_str().as_bytes()),
            (b"REPO", self.repo_root.as_bytes()),
            (b"WT", self.worktree_id.as_bytes()),
            (b"BR_P", if br.is_some() { b"1" } else { b"0" }),
            (b"BR", br.unwrap_or("").as_bytes()),
            (b"SESS_P", if sess.is_some() { b"1" } else { b"0" }),
            (b"SESS", sess.unwrap_or("").as_bytes()),
            (b"TASK_P", if task.is_some() { b"1" } else { b"0" }),
            (b"TASK", task.unwrap_or("").as_bytes()),
            (b"ROLE_P", if role.is_some() { b"1" } else { b"0" }),
            (b"ROLE", role.unwrap_or("").as_bytes()),
            (b"TPLAT_P", if tplat.is_some() { b"1" } else { b"0" }),
            (b"TPLAT", tplat.unwrap_or("").as_bytes()),
            (b"TSESS_P", if tsess.is_some() { b"1" } else { b"0" }),
            (b"TSESS", tsess.unwrap_or("").as_bytes()),
        ])
    }

    /// Unambiguous 64-hex BLAKE3-256 execution boundary digest for `hook_pending_queue` scoping.
    pub fn boundary_digest(&self) -> String {
        let br = self.branch.as_deref();
        let sess = self.session_id.as_deref();
        let task = self.task_id.as_deref();
        let role = self.role.as_deref();
        framed_blake3_hex(&[
            (b"DOMAIN", b"ANCHOR_BOUNDARY_V2"),
            (b"PLAT", self.platform.as_str().as_bytes()),
            (b"SESS_P", if sess.is_some() { b"1" } else { b"0" }),
            (b"SESS", sess.unwrap_or("").as_bytes()),
            (b"REPO", self.repo_root.as_bytes()),
            (b"WT", self.worktree_id.as_bytes()),
            (b"BR_P", if br.is_some() { b"1" } else { b"0" }),
            (b"BR", br.unwrap_or("").as_bytes()),
            (b"TASK_P", if task.is_some() { b"1" } else { b"0" }),
            (b"TASK", task.unwrap_or("").as_bytes()),
            (b"ROLE_P", if role.is_some() { b"1" } else { b"0" }),
            (b"ROLE", role.unwrap_or("").as_bytes()),
        ])
    }
}

/// Legacy v1/v2.0 compatibility scope helper (preserved for legacy compatibility tests).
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

/// Estimate token count consistently across PriorNoesis without external tokenizers.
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
