pub mod legacy_v1;

pub use legacy_v1::{clean_symbol_name, LegacyV1Resolver, ResolutionKind};

use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;

/// Ephemeral integer node address inside one CSR graph generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NodeId(pub u32);

/// Logical symbol address in the current codebase (`<rel_path>::<container>.<name>#<kind>[#<sig_hash>]`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SymbolKey {
    pub rel_path: String,
    pub container: Option<String>,
    pub name: String,
    pub kind: String,
    pub sig_hash: Option<String>,
}

impl SymbolKey {
    pub fn to_canonical_string(&self) -> String {
        let sym_part = match &self.container {
            Some(c) if !c.is_empty() => format!("{c}.{}", self.name),
            _ => self.name.clone(),
        };
        let mut out = format!("{}::{}#{}", self.rel_path, sym_part, self.kind);
        if let Some(sh) = &self.sig_hash {
            if !sh.is_empty() {
                out.push('#');
                out.push_str(sh);
            }
        }
        out
    }

    pub fn from_canonical_string(raw: &str) -> Option<Self> {
        let (rel_path, rest) = raw.split_once("::")?;
        let mut hash_parts = rest.splitn(3, '#');
        let sym_part = hash_parts.next()?;
        let kind = hash_parts.next()?.to_string();
        let sig_hash = hash_parts.next().map(|s| s.to_string()).filter(|s| !s.is_empty());
        let (container, name) = match sym_part.rsplit_once('.') {
            Some((c, n)) => (Some(c.to_string()), n.to_string()),
            None => (None, sym_part.to_string()),
        };
        Some(Self {
            rel_path: rel_path.to_string(),
            container,
            name,
            kind,
            sig_hash,
        })
    }
}

/// Durable identity of a Memory Anchor (`anc_<blake3>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AnchorId(pub String);

impl AnchorId {
    pub fn generate(
        shard_id: &str,
        store_key: &str,
        rel_path: &str,
        symbol: Option<&str>,
        anchor_idx: usize,
    ) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(shard_id.as_bytes());
        hasher.update(b"|");
        hasher.update(store_key.as_bytes());
        hasher.update(b"|");
        hasher.update(rel_path.as_bytes());
        hasher.update(b"|");
        hasher.update(symbol.unwrap_or("").as_bytes());
        hasher.update(b"|");
        hasher.update(anchor_idx.to_string().as_bytes());
        let hash = hasher.finalize();
        Self(format!("anc_{}", hex::encode(&hash.as_bytes()[..8])))
    }
}

/// Classification of stored fingerprint strings to prevent cross-family comparisons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FingerprintKind {
    LegacySha1,
    LegacyFileSha1,
    TemporaryPythonIndentV1,
    AstV2,
    Unknown,
}

/// Versioned structural fingerprint contract (v1 legacy vs AST-v2 128-bit).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Fingerprint {
    LegacyV1(String),
    AstV2 {
        lang: String,
        normalizer_ver: u16,
        grammar_epoch: u32,
        blake3_128: [u8; 16],
    },
}

impl Fingerprint {
    pub fn classify_raw(raw: &str) -> FingerprintKind {
        let trimmed = raw.trim();
        if trimmed.starts_with("sha1:") {
            FingerprintKind::LegacySha1
        } else if trimmed.starts_with("file_sha1:") {
            FingerprintKind::LegacyFileSha1
        } else if trimmed.starts_with("py-v1-rust:") {
            FingerprintKind::TemporaryPythonIndentV1
        } else if trimmed.starts_with("ast-v2:") {
            FingerprintKind::AstV2
        } else {
            FingerprintKind::Unknown
        }
    }

    pub fn family_compatible(saved: &str, current: &str) -> bool {
        let k1 = Self::classify_raw(saved);
        let k2 = Self::classify_raw(current);
        k1 != FingerprintKind::Unknown && k1 == k2
    }

    pub fn as_storage_string(&self) -> String {
        match self {
            Self::LegacyV1(s) => s.clone(),
            Self::AstV2 {
                lang,
                normalizer_ver,
                grammar_epoch,
                blake3_128,
            } => format!(
                "ast-v2:{lang}:{normalizer_ver}:{grammar_epoch}:{}",
                hex::encode(blake3_128)
            ),
        }
    }
}

/// All 7 anchor verification states defined in ADR-004.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AnchorState {
    AnchorUnchanged,
    CodeModifiedSinceSaved,
    PartialAnchorRemoved,
    TargetRemoved,
    RelocationCandidate,
    AmbiguousTarget,
    VerificationUnavailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSymbol {
    pub key: SymbolKey,
    pub start_line: u32,
    pub end_line: u32,
}

#[derive(Debug, Error)]
pub enum ResolveError {
    #[error("symbol target not found: {0}")]
    NotFound(String),
    #[error("ambiguous symbol target '{target}' ({} candidates)", candidates.len())]
    Ambiguous {
        target: String,
        candidates: Vec<String>,
    },
    #[error("verification unavailable: {0}")]
    Unavailable(String),
}

/// Shared contract implemented by LegacyV1Resolver (Phase 1) and Native AST Resolver (Phase 2+).
pub trait SymbolResolver {
    fn resolve(&self, code_root: &Path, key: &SymbolKey) -> Result<ResolvedSymbol, ResolveError>;
    fn fingerprint(&self, key: &SymbolKey, source_bytes: &[u8]) -> Result<Fingerprint, ResolveError>;
}
