use serde::{Deserialize, Serialize};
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

/// Durable identity of a Memory Anchor (`anc_<blake3>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AnchorId(pub String);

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
    #[error("verification unavailable: {0}")]
    Unavailable(String),
}

/// Shared contract implemented by LegacyV1Resolver (Phase 1) and Native AST Resolver (Phase 2+).
pub trait SymbolResolver {
    fn resolve(&self, key: &SymbolKey) -> Result<ResolvedSymbol, ResolveError>;
    fn fingerprint(&self, key: &SymbolKey, source_bytes: &[u8]) -> Result<Fingerprint, ResolveError>;
}
