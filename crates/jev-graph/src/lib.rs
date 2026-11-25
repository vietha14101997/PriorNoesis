use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum RelationKind {
    Calls = 0,
    ImportsFrom = 1,
    Inherits = 2,
    References = 3,
    IndirectCall = 4,
    RationaleFor = 5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum Confidence {
    Extracted = 0,
    Inferred = 1,
}

/// Per-file analysis capability metadata returned in Locate outputs (ADR-008).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCapability {
    pub language: String,
    pub analysis_tier: u8,
    pub parse_status: String,
    pub symbol_resolution: String,
    pub call_graph: String,
    pub unresolved_references: u32,
}

/// Abstraction over graph snapshot views (`MmapCsrView` in v2.0; extensible to `BasePlusDeltaView`).
pub trait GraphIndexView {
    fn node_count(&self) -> usize;
    fn edge_count(&self) -> usize;
}
