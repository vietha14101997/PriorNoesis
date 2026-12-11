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

/// A validated canonical key borrowed from an existing string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SymbolKeyRef<'a> {
    pub rel_path: &'a str,
    pub container: Option<&'a str>,
    pub name: &'a str,
    pub kind: &'a str,
    pub sig_hash: Option<&'a str>,
}

impl SymbolKey {
    pub fn to_canonical_string(&self) -> String {
        self.canonical_parts().concat()
    }

    /// Canonical spelling as borrowed fragments, including delimiter bytes.
    pub fn canonical_parts(&self) -> [&str; 9] {
        let container = self.container.as_deref().unwrap_or("");
        let signature = self.sig_hash.as_deref().unwrap_or("");
        [
            self.rel_path.as_str(), "::", container,
            if container.is_empty() { "" } else { "." },
            self.name.as_str(), "#", self.kind.as_str(),
            if signature.is_empty() { "" } else { "#" }, signature,
        ]
    }

    pub fn from_canonical_string(raw: &str) -> Option<Self> {
        let key = SymbolKeyRef::from_canonical_string(raw)?;
        Some(Self {
            rel_path: key.rel_path.to_owned(),
            container: key.container.map(str::to_owned),
            name: key.name.to_owned(),
            kind: key.kind.to_owned(),
            sig_hash: key.sig_hash.map(str::to_owned),
        })
    }

    /// Returns `true` if `sig_hash` carries a snapshot-local ordinal suffix (`<hash>_<idx>`).
    pub fn is_ordinal_sig_hash(sig_hash: &str) -> bool {
        sig_hash.trim().contains('_')
    }

    /// Returns `true` if this key relies on a snapshot-local ordinal discriminator.
    pub fn has_ordinal_discriminator(&self) -> bool {
        self.sig_hash.as_deref().is_some_and(Self::is_ordinal_sig_hash)
    }
}

impl<'a> SymbolKeyRef<'a> {
    pub fn from_canonical_string(raw: &'a str) -> Option<Self> {
        let trimmed = raw.trim();
        let (rel_path, rest) = trimmed.split_once("::")?;
        if rel_path.is_empty()
            || rel_path.chars().any(|c| c.is_control())
            || rest.contains("::")
        {
            return None;
        }
        let mut hash_parts = rest.split('#');
        let sym_part = hash_parts.next()?;
        let kind = hash_parts.next()?;
        let sig_hash_opt = hash_parts.next();
        if hash_parts.next().is_some() {
            return None;
        }
        if sym_part.is_empty()
            || kind.is_empty()
            || sym_part.chars().any(char::is_whitespace)
            || kind.chars().any(char::is_whitespace)
        {
            return None;
        }
        if let Some(sh) = sig_hash_opt {
            if sh.is_empty() || sh.chars().any(char::is_whitespace) {
                return None;
            }
        }
        if !sym_part.split('.').all(|seg| !seg.is_empty()) {
            return None;
        }
        let (container, name) = sym_part.rsplit_once('.')
            .map_or((None, sym_part), |(container, name)| (Some(container), name));
        Some(Self {
            rel_path,
            container,
            name,
            kind,
            sig_hash: sig_hash_opt,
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

/// Parsed AST-v2 version metadata (`ast-v2:<lang>:<normalizer_ver>:<grammar_epoch>:<32hex>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AstV2Meta {
    pub lang: String,
    pub normalizer_ver: u16,
    pub grammar_epoch: u32,
    pub hash_hex: String,
}

impl Fingerprint {
    pub fn parse_ast_v2(raw: &str) -> Option<AstV2Meta> {
        let trimmed = raw.trim();
        let mut parts = trimmed.split(':');
        let Some("ast-v2") = parts.next() else {
            return None;
        };
        let lang = parts.next()?.to_string();
        let normalizer_ver = parts.next()?.parse::<u16>().ok()?;
        let grammar_epoch = parts.next()?.parse::<u32>().ok()?;
        let hash_hex = parts.next()?;
        if parts.next().is_some()
            || hash_hex.len() != 32
            || !hash_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return None;
        }
        Some(AstV2Meta {
            lang,
            normalizer_ver,
            grammar_epoch,
            hash_hex: hash_hex.to_string(),
        })
    }

    pub fn ast_v2_compatible(
        saved: &str,
        expected_lang: &str,
        expected_norm: u16,
        expected_epoch: u32,
    ) -> bool {
        Self::parse_ast_v2(saved).is_some_and(|m| {
            m.lang == expected_lang
                && m.normalizer_ver == expected_norm
                && m.grammar_epoch == expected_epoch
        })
    }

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

/// Inputs required to verify an existing MemoryAnchor against an in-memory source buffer.
#[derive(Debug, Clone, Copy)]
pub struct AnchorVerifyInput<'a> {
    pub rel_path: &'a str,
    pub symbol_name: Option<&'a str>,
    pub canonical_key: Option<&'a str>,
    pub signature_hash: Option<&'a str>,
    pub fp_v1_legacy: Option<&'a str>,
    pub fp_v2_ast: Option<&'a str>,
}

/// Anchor metadata extracted from a single verified source buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAnchorSpec {
    pub symbol_name: Option<String>,
    pub canonical_key: Option<String>,
    pub signature_hash: Option<String>,
    pub fp_v1_legacy: Option<String>,
    pub fp_v2_ast: Option<String>,
}

/// Durable AST-v2 upgrade metadata produced ONLY when legacy verification succeeds on the same buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorUpgrade {
    pub canonical_key: String,
    pub signature_hash: Option<String>,
    pub fp_v2_ast: String,
}

/// Result of verifying an anchor against `source_bytes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorVerification {
    pub state: AnchorState,
    pub upgrade: Option<AnchorUpgrade>,
}

/// Unified anchor verification & build contract (ADR-004) without `tree-sitter` in `jev-symbol`.
pub trait AnchorResolver: SymbolResolver + Send + Sync {
    fn build_anchor_from_bytes(
        &self,
        rel_path: &str,
        source_bytes: &[u8],
        symbol_hint: Option<&str>,
    ) -> Result<ResolvedAnchorSpec, ResolveError>;

    fn verify_anchor_bytes(
        &self,
        input: &AnchorVerifyInput<'_>,
        source_bytes: &[u8],
    ) -> AnchorVerification;

    fn is_ast_v2_compatible(&self, raw_fp_v2: &str) -> bool;

    /// Returns `Some(updated_canonical_key)` when `candidate_bytes` at `candidate_rel_path`
    /// matches the missing anchor's identity/fingerprint.
    fn matches_relocation_candidate(
        &self,
        input: &AnchorVerifyInput<'_>,
        candidate_rel_path: &str,
        candidate_bytes: &[u8],
    ) -> Option<Option<String>>;
}
