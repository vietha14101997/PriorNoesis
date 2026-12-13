pub mod compact_csr;

#[cfg(any(test, feature = "compact-test-support"))]
use crate::ir::GraphIr;
use crate::ir::{IrInvariantError, NodeIdentityKind};
use crate::{
    allocate_two_way_partition_hits, docstring_hit_estimated_bytes,
    normalize_docstring_query_terms, AggregateImpactBudgetState, BoundedEdgeEntry,
    BoundedEdgeQueryBudgets, BoundedEdgesResult, BoundedSymbolsResult, CapabilitySupport,
    CommunityPeerEntry, CommunityPeerScope, CommunityPeerStatus, CommunityPeersResult,
    CommunityProvenance, Confidence, DocstringLimitHit, DocstringMatchedSymbol, DocstringPartition,
    DocstringScanStatus, DocstringSearchError, DocstringSearchHit, DocstringSearchLimits,
    DocstringSearchResult, EdgeDirection, FileCapability, FileId, FileUnresolvedItems,
    GraphEdgeRef, GraphIndexView, GraphNodeRef, GraphViewCapabilities, ImpactCompletenessStatus,
    LexicalPartition, NodeAstFp, OrderingScope, PartitionCoverage, PartitionedSearchError,
    PartitionedSearchQuota, PartitionedSearchResult, PeerTruncationReason, RationaleProvenanceEntry,
    RationaleProvenanceKind, RelationKind, ScopedSearchHitItem, SearchHit,
    TwoWayPartitionAllocInput, UnresolvedItemsUnavailableReason,
};
use priornoesis_symbol::{Fingerprint, NodeId, SymbolKey, SymbolKeyRef};
use rkyv::rancor;
use rkyv::util::AlignedVec;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};
use thiserror::Error;

pub const JEVIDX_MAGIC: [u8; 8] = *b"JEVIDX02";
pub const JEVIDX_FORMAT_VERSION: u32 = 2;
pub const PREAMBLE_SIZE: usize = 128;
pub const MAX_POSTING_SCORE_Q16: u16 = 65_520;
pub const CURRENT_BUILDER_SEMANTICS_VER: u32 = 9;
pub const MAX_SNAPSHOT_BYTES: u64 = (u32::MAX as u64) + 128 * 1024 * 1024;
pub const MAX_TERM_IDF_Q16: u32 = 1_427_062;
pub const MIN_INDEX_TERM_BYTES: usize = 2;
pub const MAX_INDEX_TERM_BYTES: usize = 64;
/// Logical allocation budget for inverted-index construction (NOT a hard RSS ceiling).
/// Owner-adjustable.
pub const MAX_INDEX_BUILD_BYTES: u64 = 1024 * 1024 * 1024;
pub const MAX_INDEX_TOKENS_TOTAL: u64 = 1u64 << 40;
pub const MAX_DOC_TOKENS: u32 = u32::MAX;
pub const PHASE_2A4_ABI_SCHEMA_VER_1: u32 = 1 << 8;

const ABI_LITTLE_ENDIAN: u32 = 0;
const ABI_PTR_WIDTH_64: u32 = 2 << 1;
const ABI_SCHEMA_VER: u32 = 2 << 8;

pub const CURRENT_ABI_FLAGS: u32 = ABI_LITTLE_ENDIAN
    | ABI_PTR_WIDTH_64
    | ((std::mem::align_of::<ArchivedCsrGraphSnapshot>().trailing_zeros()) << 3)
    | ABI_SCHEMA_VER;

const _: () =
    assert!(PREAMBLE_SIZE.is_multiple_of(std::mem::align_of::<ArchivedCsrGraphSnapshot>()));

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FileKind {
    Unknown = 0,
    Python = 1,
    PythonStub = 2,
    TypeScript = 3,
    TypeScriptTsx = 4,
    TypeScriptDecl = 5,
    JavaScript = 6,
    JavaScriptJsx = 7,
    Rust = 8,
    Go = 9,
    Java = 10,
    CSharp = 11,
    Bash = 12,
    C = 13,
    CHeader = 14,
    Cpp = 15,
    CppHeader = 16,
    Kotlin = 17,
    Swift = 18,
}

impl FileKind {
    pub fn from_rel_path(rel_path: &str) -> Self {
        if rel_path.ends_with(".d.ts")
            || rel_path.ends_with(".d.mts")
            || rel_path.ends_with(".d.cts")
        {
            Self::TypeScriptDecl
        } else if rel_path.ends_with(".py") {
            Self::Python
        } else if rel_path.ends_with(".pyi") {
            Self::PythonStub
        } else if rel_path.ends_with(".tsx") {
            Self::TypeScriptTsx
        } else if rel_path.ends_with(".ts")
            || rel_path.ends_with(".mts")
            || rel_path.ends_with(".cts")
        {
            Self::TypeScript
        } else if rel_path.ends_with(".jsx") {
            Self::JavaScriptJsx
        } else if rel_path.ends_with(".js")
            || rel_path.ends_with(".mjs")
            || rel_path.ends_with(".cjs")
        {
            Self::JavaScript
        } else if rel_path.ends_with(".rs") {
            Self::Rust
        } else if rel_path.ends_with(".go") {
            Self::Go
        } else if rel_path.ends_with(".java") {
            Self::Java
        } else if rel_path.ends_with(".cs") {
            Self::CSharp
        } else if crate::scanner::is_bash_candidate_path(rel_path) {
            Self::Bash
        } else if crate::scanner::is_c_header_path(rel_path) {
            Self::CHeader
        } else if crate::scanner::is_c_candidate_path(rel_path) {
            Self::C
        } else if crate::scanner::is_cpp_header_path(rel_path) {
            Self::CppHeader
        } else if crate::scanner::is_cpp_candidate_path(rel_path) {
            Self::Cpp
        } else if crate::scanner::is_kotlin_candidate_path(rel_path) {
            Self::Kotlin
        } else if crate::scanner::is_swift_candidate_path(rel_path) {
            Self::Swift
        } else {
            Self::Unknown
        }
    }

    pub const fn expected_language_code(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Python | Self::PythonStub => 1,
            Self::TypeScript | Self::TypeScriptTsx | Self::TypeScriptDecl => 2,
            Self::JavaScript | Self::JavaScriptJsx => 3,
            Self::Rust => 4,
            Self::Go => 5,
            Self::Java => 6,
            Self::CSharp => 7,
            Self::Bash => 8,
            Self::C | Self::CHeader => 9,
            Self::Cpp | Self::CppHeader => 10,
            Self::Kotlin => 11,
            Self::Swift => 12,
        }
    }

    pub const fn is_tier1a_code(self) -> bool {
        !matches!(self, Self::Unknown)
    }

    pub const fn is_call_graph_code_allowed(self, call_graph: u8) -> bool {
        match self {
            Self::Unknown => call_graph == 0,
            Self::Python | Self::PythonStub => matches!(call_graph, 0..=2),
            Self::TypeScript | Self::TypeScriptTsx | Self::TypeScriptDecl => {
                matches!(call_graph, 0 | 3)
            }
            Self::JavaScript | Self::JavaScriptJsx => matches!(call_graph, 0 | 4),
            Self::Rust => matches!(call_graph, 0 | 5),
            Self::Go => matches!(call_graph, 0 | 6),
            Self::Java => matches!(call_graph, 0 | 7),
            Self::CSharp => matches!(call_graph, 0 | 8),
            Self::Bash => matches!(call_graph, 0 | 9),
            Self::C | Self::CHeader => matches!(call_graph, 0 | 10),
            Self::Cpp | Self::CppHeader => matches!(call_graph, 0 | 11),
            Self::Kotlin => matches!(call_graph, 0 | 12),
            Self::Swift => matches!(call_graph, 0 | 13),
        }
    }
}

#[derive(
    rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Debug, Clone, Copy, PartialEq, Eq,
)]
#[repr(C)]
pub struct IndexHeader {
    pub magic: [u8; 8],
    pub format_version: u32,
    pub abi_flags: u32,
    pub header_checksum: [u8; 8],
    pub payload_blake3: [u8; 32],
    pub generation_id: u64,
    pub git_oid_len: u8,
    pub git_head_oid: [u8; 32],
    pub dirty_sig: [u8; 16],
    pub built_at_unix: u64,
    pub ast_coverage_bps: u16,
}

#[derive(
    rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Debug, Clone, Copy, PartialEq, Eq,
)]
pub struct CompactEdge {
    pub target_node: u32,
    pub relation: RelationKind,
    pub confidence: Confidence,
    pub source_line: u32,
}

#[derive(
    rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Debug, Clone, Copy, PartialEq, Eq,
)]
pub struct NodeRecord {
    pub file_id: u32,
    pub canonical_key_off: u32,
    pub canonical_key_len: u16,
    pub label_off: u32,
    pub label_len: u16,
    pub rationale_off: u32,
    pub rationale_len: u16,
    pub start_line: u32,
    pub end_line: u32,
    pub community_id: u32,
    pub ast_fp: [u8; 8],
    pub is_file_node: bool,
}

#[derive(
    rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Debug, Clone, Copy, PartialEq, Eq,
)]
pub struct FileRecord {
    pub path_off: u32,
    pub path_len: u16,
    pub kind: u8,
    pub community_id: u32,
    pub node_range: (u32, u32),
}

#[derive(
    rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Debug, Clone, Copy, PartialEq, Eq,
)]
pub struct CompactFileCapability {
    pub language: u8,
    pub analysis_tier: u8,
    pub parse_status: u8,
    pub symbol_resolution: u8,
    pub call_graph: u8,
    pub unresolved_references: u32,
}

impl CompactFileCapability {
    pub(crate) fn from_capability_fields(
        language_str: &str,
        analysis_tier: u8,
        parse_status_str: &str,
        symbol_resolution_str: &str,
        call_graph_str: &str,
        unresolved_references: u32,
    ) -> Result<Self, CsrBuildError> {
        let language = match language_str {
            "unknown" => 0,
            "python" => 1,
            "typescript" => 2,
            "javascript" => 3,
            "rust" => 4,
            "go" => 5,
            "java" => 6,
            "csharp" => 7,
            "bash" => 8,
            "c" => 9,
            "cpp" => 10,
            "kotlin" => 11,
            "swift" => 12,
            other => {
                return Err(CsrBuildError::UnsupportedCapabilityValue {
                    field: "language",
                    value: other.to_string(),
                })
            }
        };
        if !(1..=3).contains(&analysis_tier) {
            return Err(CsrBuildError::UnsupportedCapabilityValue {
                field: "analysis_tier",
                value: analysis_tier.to_string(),
            });
        }
        let parse_status = match parse_status_str {
            "ok" => 0,
            "partial_error" => 1,
            "failed" => 2,
            other => {
                return Err(CsrBuildError::UnsupportedCapabilityValue {
                    field: "parse_status",
                    value: other.to_string(),
                })
            }
        };
        let symbol_resolution = match symbol_resolution_str {
            "unavailable" => 0,
            "ast_v2_local" => 1,
            other => {
                return Err(CsrBuildError::UnsupportedCapabilityValue {
                    field: "symbol_resolution",
                    value: other.to_string(),
                })
            }
        };
        let call_graph = match call_graph_str {
            "unavailable" => 0,
            "pending_2a3" => 1,
            "python_ast_v2_cross_file" => 2,
            "typescript_ast_v2_cross_file" => 3,
            "javascript_ast_v2_cross_file" => 4,
            "rust_ast_v2_cross_file" => 5,
            "go_ast_v2_cross_file" => 6,
            "java_ast_v2_cross_file" => 7,
            "csharp_ast_v2_cross_file" => 8,
            "bash_ast_v2_cross_file" => 9,
            "c_ast_v2_cross_file" => 10,
            "cpp_ast_v2_cross_file" => 11,
            "kotlin_ast_v2_cross_file" => 12,
            "swift_ast_v2_same_file" => 13,
            other => {
                return Err(CsrBuildError::UnsupportedCapabilityValue {
                    field: "call_graph",
                    value: other.to_string(),
                })
            }
        };
        Ok(Self {
            language,
            analysis_tier,
            parse_status,
            symbol_resolution,
            call_graph,
            unresolved_references,
        })
    }

    pub fn from_file_capability(cap: &FileCapability) -> Result<Self, CsrBuildError> {
        Self::from_capability_fields(
            cap.language.as_str(),
            cap.analysis_tier,
            cap.parse_status.as_str(),
            cap.symbol_resolution.as_str(),
            cap.call_graph.as_str(),
            cap.unresolved_references,
        )
    }

    pub fn to_file_capability(&self) -> Result<FileCapability, SnapshotValidationError> {
        let [language, parse_status, symbol_resolution, call_graph] = self.capability_names()?;
        Ok(FileCapability {
            language: language.to_string(),
            analysis_tier: self.analysis_tier,
            parse_status: parse_status.to_string(),
            symbol_resolution: symbol_resolution.to_string(),
            call_graph: call_graph.to_string(),
            unresolved_references: self.unresolved_references,
        })
    }

    fn capability_names(&self) -> Result<[&'static str; 4], SnapshotValidationError> {
        let language = match self.language {
            0 => "unknown",
            1 => "python",
            2 => "typescript",
            3 => "javascript",
            4 => "rust",
            5 => "go",
            6 => "java",
            7 => "csharp",
            8 => "bash",
            9 => "c",
            10 => "cpp",
            11 => "kotlin",
            12 => "swift",
            v => {
                return Err(SnapshotValidationError::InvalidCapabilityCode {
                    field: "language",
                    code: v,
                })
            }
        };
        if !(1..=3).contains(&self.analysis_tier) {
            return Err(SnapshotValidationError::InvalidCapabilityCode {
                field: "analysis_tier",
                code: self.analysis_tier,
            });
        }
        let parse_status = match self.parse_status {
            0 => "ok",
            1 => "partial_error",
            2 => "failed",
            v => {
                return Err(SnapshotValidationError::InvalidCapabilityCode {
                    field: "parse_status",
                    code: v,
                })
            }
        };
        let symbol_resolution = match self.symbol_resolution {
            0 => "unavailable",
            1 => "ast_v2_local",
            v => {
                return Err(SnapshotValidationError::InvalidCapabilityCode {
                    field: "symbol_resolution",
                    code: v,
                })
            }
        };
        let call_graph = match self.call_graph {
            0 => "unavailable",
            1 => "pending_2a3",
            2 => "python_ast_v2_cross_file",
            3 => "typescript_ast_v2_cross_file",
            4 => "javascript_ast_v2_cross_file",
            5 => "rust_ast_v2_cross_file",
            6 => "go_ast_v2_cross_file",
            7 => "java_ast_v2_cross_file",
            8 => "csharp_ast_v2_cross_file",
            9 => "bash_ast_v2_cross_file",
            10 => "c_ast_v2_cross_file",
            11 => "cpp_ast_v2_cross_file",
            12 => "kotlin_ast_v2_cross_file",
            13 => "swift_ast_v2_same_file",
            v => {
                return Err(SnapshotValidationError::InvalidCapabilityCode {
                    field: "call_graph",
                    code: v,
                })
            }
        };
        Ok([language, parse_status, symbol_resolution, call_graph])
    }
}

#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct CsrGraphSnapshot {
    pub header: IndexHeader,
    pub string_arena: Vec<u8>,
    pub files: Vec<FileRecord>,
    pub file_capabilities: Vec<CompactFileCapability>,
    pub nodes: Vec<NodeRecord>,
    pub out_offsets: Vec<u32>,
    pub out_edges: Vec<CompactEdge>,
    pub in_offsets: Vec<u32>,
    pub in_edges: Vec<CompactEdge>,
    pub terms: Vec<(u32, u16)>,
    pub term_idf_q16: Vec<u32>,
    pub posting_offsets: Vec<u32>,
    pub posting_file_ids: Vec<u32>,
    pub posting_scores_q16: Vec<u16>,
    pub community_names: Vec<(u32, u16)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CsrHeaderMetadata {
    pub generation_id: u64,
    pub git_oid_len: u8,
    pub git_head_oid: [u8; 32],
    pub dirty_sig: [u8; 16],
    pub built_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestExpectation {
    pub generation_id: u64,
    pub format_version: u32,
    pub abi_flags: u32,
    pub payload_blake3: [u8; 32],
    pub git_oid_len: u8,
    pub git_head_oid: [u8; 32],
    pub dirty_sig: [u8; 16],
    pub built_at_unix: u64,
    pub file_count: u32,
    pub node_count: u32,
    pub edge_count: u32,
    pub ast_coverage_bps: u16,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CsrBuildError {
    #[error("IR invariant check failed before CSR lowering: {0}")]
    IrInvariant(#[from] IrInvariantError),
    #[error("{code}: field '{field}' actual={actual} exceeds limit={limit}")]
    IndexLimitExceeded {
        code: &'static str,
        field: &'static str,
        actual: u64,
        limit: u64,
    },
    #[error("unsupported FileCapability.{field} value '{value}'")]
    UnsupportedCapabilityValue {
        field: &'static str,
        value: String,
    },
    #[error("missing node key '{0}' during CSR lowering")]
    MissingNodeKey(String),
    #[error("invalid community assignment: {0}")]
    InvalidCommunityAssignment(String),
    #[error("invalid direct compact CSR input: {0}")]
    InvalidCompactInput(String),
    #[error("certified IDF rounding undecided for n={n}, df={df}")]
    IdfRoundingUndecided { n: u32, df: u32 },
    #[error("rkyv serialization failed: {0}")]
    SerializationFailed(String),
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SnapshotValidationError {
    #[error("snapshot too small ({actual} < {min}) or exceeds max ({max})")]
    InvalidFileSize { actual: u64, min: u64, max: u64 },
    #[error("invalid magic bytes")]
    InvalidMagic,
    #[error("unsupported format_version {0}")]
    InvalidFormatVersion(u32),
    #[error("incompatible abi_flags 0x{actual:08x} != expected 0x{expected:08x}")]
    IncompatibleAbiFlags { actual: u32, expected: u32 },
    #[error("non-zero reserved bytes in preamble")]
    NonZeroPreambleReserved,
    #[error("header_checksum mismatch")]
    HeaderChecksumMismatch,
    #[error("invalid git_oid_len {0} or non-zero trailing git_head_oid bytes")]
    InvalidGitOid(u8),
    #[error("ast_coverage_bps {0} > 10000")]
    InvalidAstCoverage(u16),
    #[error("manifest-vs-preamble mismatch on '{0}'")]
    ManifestPreambleMismatch(&'static str),
    #[error("payload_blake3 mismatch")]
    PayloadBlake3Mismatch,
    #[error("rkyv bytecheck failed: {0}")]
    RkyvBytecheck(String),
    #[error("archived header checksum fields must be zero (P0-FMT-2A4-01)")]
    ArchivedChecksumsNonZero,
    #[error("archived header metadata mismatches preamble on '{0}'")]
    ArchivedHeaderMismatch(&'static str),
    #[error("manifest-vs-validated-root count mismatch on '{0}'")]
    ManifestRootCountMismatch(&'static str),
    #[error("invalid offset array '{array}': {reason}")]
    InvalidOffsets {
        array: &'static str,
        reason: String,
    },
    #[error("string slice ({off}, {len}) out of bounds or overflow for arena len {arena_len}")]
    StringSliceOutOfBounds {
        off: u32,
        len: u16,
        arena_len: usize,
    },
    #[error("invalid UTF-8 string in arena at ({off}, {len})")]
    InvalidUtf8 { off: u32, len: u16 },
    #[error("invalid normalized file path '{0}'")]
    InvalidFilePath(String),
    #[error("file paths are not strictly sorted & unique at index {0}")]
    UnsortedOrDuplicateFile(usize),
    #[error("file_capabilities length {actual} != files length {expected}")]
    CapabilityLengthMismatch { actual: usize, expected: usize },
    #[error("invalid FileKind {0}")]
    InvalidFileKind(u8),
    #[error("file {file_id} ('{path}') has inconsistent kind={file_kind} (expected {expected_kind}) / capability language={capability_language} (expected {expected_language})")]
    FileKindCapabilityMismatch {
        file_id: usize,
        path: String,
        file_kind: u8,
        expected_kind: u8,
        capability_language: u8,
        expected_language: u8,
    },
    #[error("invalid FileCapability.{field} code {code}")]
    InvalidCapabilityCode { field: &'static str, code: u8 },
    #[error("invalid FileRecord.node_range for file {file_id}: {reason}")]
    InvalidFileNodeRange { file_id: usize, reason: String },
    #[error("node {node} invalid: {reason}")]
    InvalidNode { node: usize, reason: String },
    #[error("invalid canonical_key '{0}'")]
    InvalidCanonicalKey(String),
    #[error("invalid module node {node}: {reason}")]
    InvalidModuleNode { node: usize, reason: String },
    #[error("community_id {community_id} out of bounds (community_names={community_count})")]
    CommunityIdOutOfBounds {
        community_id: u32,
        community_count: usize,
    },
    #[error("edge at '{array}'[{index}] invalid: {reason}")]
    InvalidEdge {
        array: &'static str,
        index: usize,
        reason: String,
    },
    #[error("outgoing and incoming edge 5-tuple multisets do not match")]
    EdgeMultisetMismatch,
    #[error("invalid posting/term structure: {0}")]
    InvalidPostings(String),
    #[error("posting_scores_q16[{index}]={score} > {MAX_POSTING_SCORE_Q16}")]
    PostingScoreOutOfRange { index: usize, score: u16 },
    #[error("duplicate or unsorted posting file_id {file_id} in term {term_idx}")]
    DuplicatePostingFileId { term_idx: usize, file_id: u32 },
}

pub fn quantize_posting_score_q16(score: f64) -> u16 {
    if score.is_nan() {
        return 0;
    }
    (score.clamp(0.0, 16.0) * 4095.0).round() as u16
}

pub fn truncate_utf8_max_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn limit_err(field: &'static str, actual: u64, limit: u64) -> CsrBuildError {
    CsrBuildError::IndexLimitExceeded {
        code: "INDEX_LIMIT_EXCEEDED",
        field,
        actual,
        limit,
    }
}

fn checked_u32(val: usize, field: &'static str) -> Result<u32, CsrBuildError> {
    u32::try_from(val).map_err(|_| limit_err(field, val as u64, u32::MAX as u64))
}

pub fn checked_arena_add(off: u32, len: u16) -> Result<u32, CsrBuildError> {
    off.checked_add(len as u32)
        .ok_or_else(|| limit_err("string_arena", off as u64 + len as u64, u32::MAX as u64))
}

fn append_string_checked(
    arena: &mut Vec<u8>,
    s: &str,
    field: &'static str,
) -> Result<(u32, u16), CsrBuildError> {
    let bytes = s.as_bytes();
    let len_u16 = u16::try_from(bytes.len())
        .map_err(|_| limit_err(field, bytes.len() as u64, u16::MAX as u64))?;
    let off = checked_u32(arena.len(), "string_arena")?;
    let _new_len = checked_arena_add(off, len_u16)?;
    arena.extend_from_slice(bytes);
    Ok((off, len_u16))
}

fn append_rationale_truncated(
    arena: &mut Vec<u8>,
    s: &str,
) -> Result<(u32, u16), CsrBuildError> {
    let truncated = truncate_utf8_max_bytes(s, u16::MAX as usize);
    append_string_checked(arena, truncated, "rationale")
}

fn extract_ast_fp_prefix(ast_v2_fp: Option<&str>, has_parse_error: bool, is_module: bool) -> [u8; 8] {
    if has_parse_error || is_module {
        return [0u8; 8];
    }
    let Some(raw) = ast_v2_fp else {
        return [0u8; 8];
    };
    let Some(meta) = Fingerprint::parse_ast_v2(raw) else {
        return [0u8; 8];
    };
    let Ok(bytes) = hex::decode(&meta.hash_hex) else {
        return [0u8; 8];
    };
    if bytes.len() < 8 {
        return [0u8; 8];
    }
    let mut out = [0u8; 8];
    out.copy_from_slice(&bytes[..8]);
    out
}

/// Compile a validated `GraphIr` into a deterministic `CsrGraphSnapshot` without communities.
#[cfg(any(test, feature = "compact-test-support"))]
pub fn compile_graph_ir_to_csr(
    ir: &GraphIr,
    meta: CsrHeaderMetadata,
) -> Result<CsrGraphSnapshot, CsrBuildError> {
    compile_graph_ir_to_csr_with_communities(ir, meta, None)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IndexBuildLimits {
    pub max_doc_tokens: u32,
    pub max_total_tokens: u64,
    pub max_vocab: u64,
    pub max_postings: u64,
    pub max_index_build_bytes: u64,
}

impl Default for IndexBuildLimits {
    fn default() -> Self {
        Self {
            max_doc_tokens: MAX_DOC_TOKENS,
            max_total_tokens: MAX_INDEX_TOKENS_TOTAL,
            max_vocab: (u32::MAX as u64) - 1,
            max_postings: u32::MAX as u64,
            max_index_build_bytes: MAX_INDEX_BUILD_BYTES,
        }
    }
}

#[cfg(test)]
thread_local! {
    static TEST_INDEX_BUILD_LIMITS: std::cell::Cell<Option<IndexBuildLimits>> =
        const { std::cell::Cell::new(None) };
}

fn current_index_build_limits() -> IndexBuildLimits {
    #[cfg(test)]
    {
        TEST_INDEX_BUILD_LIMITS.with(|cell| cell.get()).unwrap_or_default()
    }
    #[cfg(not(test))]
    {
        IndexBuildLimits::default()
    }
}

const ATANH_K_192: u64 = 66;
const ATANH_K_512: u64 = 166;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Fixed<const N: usize> {
    limbs: [u64; N],
}

impl<const N: usize> Fixed<N> {
    const ZERO: Self = Self { limbs: [0u64; N] };

    fn from_u64(v: u64) -> Self {
        let mut out = Self::ZERO;
        out.limbs[N - 1] = v;
        out
    }

    fn add(&self, other: &Self) -> Self {
        let mut out = Self::ZERO;
        let mut carry: u128 = 0;
        for i in 0..N {
            let sum = (self.limbs[i] as u128) + (other.limbs[i] as u128) + carry;
            out.limbs[i] = sum as u64;
            carry = sum >> 64;
        }
        assert!(carry == 0, "Fixed::add overflow");
        out
    }

    fn add_ulp(&self) -> Self {
        let mut out = *self;
        let mut carry: u128 = 1;
        for limb in &mut out.limbs {
            let sum = (*limb as u128) + carry;
            *limb = sum as u64;
            carry = sum >> 64;
            if carry == 0 {
                break;
            }
        }
        assert!(carry == 0, "Fixed::add_ulp overflow");
        out
    }

    fn mul_u64(&self, k: u64) -> Self {
        let mut out = Self::ZERO;
        let mut carry: u128 = 0;
        let k128 = k as u128;
        for i in 0..N {
            let prod = (self.limbs[i] as u128) * k128 + carry;
            out.limbs[i] = prod as u64;
            carry = prod >> 64;
        }
        assert!(carry == 0, "Fixed::mul_u64 overflow");
        out
    }

    fn div_u64_rem(&self, d: u64) -> (Self, u128) {
        assert!(d > 0, "Fixed::div_u64_rem division by zero");
        let mut out = Self::ZERO;
        let mut rem: u128 = 0;
        let d128 = d as u128;
        for i in (0..N).rev() {
            let cur = (rem << 64) | (self.limbs[i] as u128);
            let q = cur / d128;
            rem = cur % d128;
            out.limbs[i] = u64::try_from(q).expect("Fixed::div_u64_rem top limb overflow");
        }
        (out, rem)
    }

    fn div_u64_floor(&self, d: u64) -> Self {
        self.div_u64_rem(d).0
    }

    fn div_u64_ceil(&self, d: u64) -> Self {
        let (q, rem) = self.div_u64_rem(d);
        if rem != 0 {
            q.add_ulp()
        } else {
            q
        }
    }
}

fn atanh2_enclosure<const N: usize>(a: u64, b: u64, k_terms: u64) -> (Fixed<N>, Fixed<N>) {
    assert!(a < b && b > 0);
    if a == 0 {
        return (Fixed::ZERO, Fixed::ZERO);
    }
    let two_a = a.checked_mul(2).expect("atanh2_enclosure 2*a overflow");
    let mut t_lo = Fixed::<N>::from_u64(two_a).div_u64_floor(b);
    let mut t_hi = Fixed::<N>::from_u64(two_a).div_u64_ceil(b);
    let mut sum_lo = Fixed::<N>::ZERO;
    let mut sum_hi = Fixed::<N>::ZERO;

    for k in 0..k_terms {
        let denom = 2 * k + 1;
        sum_lo = sum_lo.add(&t_lo.div_u64_floor(denom));
        sum_hi = sum_hi.add(&t_hi.div_u64_ceil(denom));
        t_lo = t_lo
            .mul_u64(a)
            .div_u64_floor(b)
            .mul_u64(a)
            .div_u64_floor(b);
        t_hi = t_hi
            .mul_u64(a)
            .div_u64_ceil(b)
            .mul_u64(a)
            .div_u64_ceil(b);
    }

    // Explicit series remainder upper bound: R_K <= t_K / ((2K + 1) * (1 - u^2))
    // where u = a / b, so 1 / (1 - u^2) = (b / (b - a)) * (b / (b + a)).
    let r1 = t_hi.mul_u64(b).div_u64_ceil(b - a);
    let r2 = r1.mul_u64(b).div_u64_ceil(b + a);
    let rem_hi = r2.div_u64_ceil(2 * k_terms + 1);
    sum_hi = sum_hi.add(&rem_hi);
    (sum_lo, sum_hi)
}

fn ln_rational_enclosure<const N: usize>(
    num: u64,
    den: u64,
    k_terms: u64,
    ln2: &(Fixed<N>, Fixed<N>),
) -> (Fixed<N>, Fixed<N>) {
    assert!(den > 0 && num > den);
    let mut m = 0u64;
    let mut scaled_den = den;
    while scaled_den <= num / 2 {
        scaled_den <<= 1;
        m += 1;
    }
    let a = num - scaled_den;
    let b = num + scaled_den;
    let (alo, ahi) = atanh2_enclosure::<N>(a, b, k_terms);
    (alo.add(&ln2.0.mul_u64(m)), ahi.add(&ln2.1.mul_u64(m)))
}

fn round_half_up_q16<const N: usize>(x: &Fixed<N>) -> u64 {
    // Scaled by 2^64 in the top two limbs; any residual fraction in limbs[..N-2] is in [0, 1)
    // and cannot change floor((M + eps) / 2^48) when M is an integer.
    let scaled = ((x.limbs[N - 1] as u128) << 64) | (x.limbs[N - 2] as u128);
    ((scaled + (1u128 << 47)) >> 48) as u64
}

fn decide_idf_from_enclosures<const N1: usize, const N2: usize>(
    n: u32,
    df: u32,
    p192: (Fixed<N1>, Fixed<N1>),
    p512: impl FnOnce() -> (Fixed<N2>, Fixed<N2>),
) -> Result<(u32, u16), CsrBuildError> {
    let a = round_half_up_q16(&p192.0);
    let b = round_half_up_q16(&p192.1);
    if a == b {
        let q = u32::try_from(a)
            .map_err(|_| limit_err("term_idf_q16", a, u64::from(MAX_TERM_IDF_Q16)))?;
        if q > MAX_TERM_IDF_Q16 {
            return Err(limit_err(
                "term_idf_q16",
                u64::from(q),
                u64::from(MAX_TERM_IDF_Q16),
            ));
        }
        return Ok((q, 192));
    }

    let e512 = p512();
    let a2 = round_half_up_q16(&e512.0);
    let b2 = round_half_up_q16(&e512.1);
    if a2 == b2 {
        let q = u32::try_from(a2)
            .map_err(|_| limit_err("term_idf_q16", a2, u64::from(MAX_TERM_IDF_Q16)))?;
        if q > MAX_TERM_IDF_Q16 {
            return Err(limit_err(
                "term_idf_q16",
                u64::from(q),
                u64::from(MAX_TERM_IDF_Q16),
            ));
        }
        return Ok((q, 512));
    }

    Err(CsrBuildError::IdfRoundingUndecided { n, df })
}

fn compute_idf_q16_with_ln2(
    n: u32,
    df: u32,
    ln2_192: &(Fixed<4>, Fixed<4>),
) -> Result<(u32, u16), CsrBuildError> {
    if df == 0 || df > n {
        return Err(limit_err("idf_df", u64::from(df), u64::from(n)));
    }
    let num = 2u64 * u64::from(n) + 2;
    let den = 2u64 * u64::from(df) + 1;
    let p192 = ln_rational_enclosure::<4>(num, den, ATANH_K_192, ln2_192);
    decide_idf_from_enclosures(n, df, p192, || {
        let ln2_512 = atanh2_enclosure::<9>(1, 3, ATANH_K_512);
        ln_rational_enclosure::<9>(num, den, ATANH_K_512, &ln2_512)
    })
}

fn compute_posting_score_q16_u128(
    n: u128,
    t_total: u128,
    dl: u128,
    tf: u128,
) -> Result<u16, CsrBuildError> {
    let t_tf = t_total
        .checked_mul(tf)
        .ok_or_else(|| limit_err("posting_score_t_tf", u64::MAX, u64::MAX))?;
    let dl_n = dl
        .checked_mul(n)
        .ok_or_else(|| limit_err("posting_score_dl_n", u64::MAX, u64::MAX))?;
    let term1 = t_tf
        .checked_mul(10)
        .ok_or_else(|| limit_err("posting_score_den", u64::MAX, u64::MAX))?;
    let term2 = t_total
        .checked_mul(3)
        .ok_or_else(|| limit_err("posting_score_den", u64::MAX, u64::MAX))?;
    let term3 = dl_n
        .checked_mul(9)
        .ok_or_else(|| limit_err("posting_score_den", u64::MAX, u64::MAX))?;
    let den = term1
        .checked_add(term2)
        .and_then(|v| v.checked_add(term3))
        .ok_or_else(|| limit_err("posting_score_den", u64::MAX, u64::MAX))?;
    if den == 0 {
        return Err(limit_err("posting_score_den", 0, 1));
    }
    let num_scaled = t_tf
        .checked_mul(180_180)
        .and_then(|v| v.checked_add(den))
        .ok_or_else(|| limit_err("posting_score_num", u64::MAX, u64::MAX))?;
    let two_den = den
        .checked_mul(2)
        .ok_or_else(|| limit_err("posting_score_two_den", u64::MAX, u64::MAX))?;
    let q = num_scaled / two_den;
    if q > u128::from(MAX_POSTING_SCORE_Q16) {
        return Err(limit_err(
            "posting_score_q16",
            u64::try_from(q).unwrap_or(u64::MAX),
            u64::from(MAX_POSTING_SCORE_Q16),
        ));
    }
    Ok(q as u16)
}

fn compute_posting_score_q16(
    n: u32,
    t_total: u64,
    dl: u32,
    tf: u32,
) -> Result<u16, CsrBuildError> {
    compute_posting_score_q16_u128(
        u128::from(n),
        u128::from(t_total),
        u128::from(dl),
        u128::from(tf),
    )
}

fn emit_folded_if_in_bounds(
    slice: &str,
    emit: &mut impl FnMut(&str) -> Result<(), CsrBuildError>,
) -> Result<(), CsrBuildError> {
    if !(MIN_INDEX_TERM_BYTES..=MAX_INDEX_TERM_BYTES).contains(&slice.len()) {
        return Ok(());
    }
    let mut buf = [0u8; MAX_INDEX_TERM_BYTES];
    for (idx, &b) in slice.as_bytes().iter().enumerate() {
        buf[idx] = b.to_ascii_lowercase();
    }
    let folded = std::str::from_utf8(&buf[..slice.len()])
        .expect("ASCII lowercasing preserves UTF-8 validity and byte length");
    emit(folded)
}

fn tokenize_field_with_scratch(
    s: &str,
    chars_in_run: &mut Vec<(usize, char)>,
    mut emit: impl FnMut(&str) -> Result<(), CsrBuildError>,
) -> Result<(), CsrBuildError> {
    chars_in_run.clear();
    let mut run_start: Option<usize> = None;

    let flush_run = |run: &str,
                     chars: &[(usize, char)],
                     emit: &mut dyn FnMut(&str) -> Result<(), CsrBuildError>|
     -> Result<(), CsrBuildError> {
        if chars.is_empty() {
            return Ok(());
        }
        let mut part_start_rel = 0usize;
        let mut part_count = 0usize;
        let base_off = chars[0].0;
        for i in 1..chars.len() {
            let cur = chars[i].1;
            let prev = chars[i - 1].1;
            let next_is_lower = chars.get(i + 1).is_some_and(|(_, c)| c.is_ascii_lowercase());
            let should_break = cur.is_ascii_uppercase()
                && (prev.is_ascii_lowercase() || (prev.is_ascii_uppercase() && next_is_lower));
            if should_break {
                let break_rel = chars[i].0 - base_off;
                let part = &run[part_start_rel..break_rel];
                emit_folded_if_in_bounds(part, &mut |t| emit(t))?;
                part_start_rel = break_rel;
                part_count += 1;
            }
        }
        let last_part = &run[part_start_rel..];
        emit_folded_if_in_bounds(last_part, &mut |t| emit(t))?;
        part_count += 1;
        if part_count > 1 {
            emit_folded_if_in_bounds(run, &mut |t| emit(t))?;
        }
        Ok(())
    };

    for (idx, ch) in s.char_indices() {
        if ch.is_alphanumeric() {
            if run_start.is_none() {
                run_start = Some(idx);
            }
            chars_in_run.push((idx, ch));
        } else if let Some(start) = run_start.take() {
            flush_run(&s[start..idx], &chars_in_run, &mut emit)?;
            chars_in_run.clear();
        }
    }
    if let Some(start) = run_start {
        flush_run(&s[start..], &chars_in_run, &mut emit)?;
    }
    chars_in_run.clear();
    Ok(())
}

fn tokenize_field(
    s: &str,
    emit: impl FnMut(&str) -> Result<(), CsrBuildError>,
) -> Result<(), CsrBuildError> {
    let mut chars_in_run: Vec<(usize, char)> = Vec::new();
    tokenize_field_with_scratch(s, &mut chars_in_run, emit)
}

/// Deterministic L0 token extractor shared between CSR indexing and L2 Stage-1 queries.
pub fn tokenize_index_terms(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let _ = tokenize_field(s, |tok| {
        out.push(tok.to_string());
        Ok(())
    });
    out
}

/// Zero-allocation bounded L0 streaming tokenizer for stored-docstring matching (`OD-L3-LEX-RESOLVE`).
/// Returns `(tokens_inspected, truncated_by_token_limit)`.
pub(crate) fn tokenize_field_streaming(
    s: &str,
    max_tokens: usize,
    mut on_token: impl FnMut(&str),
) -> (usize, bool) {
    let mut chars_in_run: Vec<(usize, char)> = Vec::new();
    let mut run_start: Option<usize> = None;
    let mut emitted = 0usize;
    let mut truncated = false;

    let mut try_emit = |slice: &str| -> bool {
        if !(MIN_INDEX_TERM_BYTES..=MAX_INDEX_TERM_BYTES).contains(&slice.len()) {
            return true;
        }
        if emitted >= max_tokens {
            truncated = true;
            return false;
        }
        let mut buf = [0u8; MAX_INDEX_TERM_BYTES];
        for (idx, &b) in slice.as_bytes().iter().enumerate() {
            buf[idx] = b.to_ascii_lowercase();
        }
        let folded = std::str::from_utf8(&buf[..slice.len()])
            .expect("ASCII lowercasing preserves UTF-8 validity and byte length");
        emitted += 1;
        on_token(folded);
        true
    };

    let flush_run = |run: &str,
                     chars: &[(usize, char)],
                     emit_cb: &mut dyn FnMut(&str) -> bool|
     -> bool {
        if chars.is_empty() {
            return true;
        }
        let mut part_start_rel = 0usize;
        let mut part_count = 0usize;
        let base_off = chars[0].0;
        for i in 1..chars.len() {
            let cur = chars[i].1;
            let prev = chars[i - 1].1;
            let next_is_lower = chars.get(i + 1).is_some_and(|(_, c)| c.is_ascii_lowercase());
            let should_break = cur.is_ascii_uppercase()
                && (prev.is_ascii_lowercase() || (prev.is_ascii_uppercase() && next_is_lower));
            if should_break {
                let break_rel = chars[i].0 - base_off;
                let part = &run[part_start_rel..break_rel];
                if !emit_cb(part) {
                    return false;
                }
                part_start_rel = break_rel;
                part_count += 1;
            }
        }
        let last_part = &run[part_start_rel..];
        if !emit_cb(last_part) {
            return false;
        }
        part_count += 1;
        !(part_count > 1 && !emit_cb(run))
    };

    for (idx, ch) in s.char_indices() {
        if ch.is_alphanumeric() {
            if run_start.is_none() {
                run_start = Some(idx);
            }
            chars_in_run.push((idx, ch));
        } else if let Some(start) = run_start.take() {
            if !flush_run(&s[start..idx], &chars_in_run, &mut try_emit) {
                return (emitted, truncated);
            }
            chars_in_run.clear();
        }
    }
    if let Some(start) = run_start {
        let _ = flush_run(&s[start..], &chars_in_run, &mut try_emit);
    }
    (emitted, truncated)
}

#[cfg(any(test, feature = "compact-test-support"))]
fn file_has_valid_module_node(
    rel_path: &str,
    file_nodes: Option<&Vec<&crate::ir::IrNode>>,
) -> bool {
    let Some(nodes) = file_nodes else {
        return false;
    };
    let expected_module_ck = format!("{rel_path}::<module>#module");
    let mut mod_count = 0usize;
    for node in nodes {
        if node.identity_kind == NodeIdentityKind::Module {
            if node.kind != "module"
                || node.name != "<module>"
                || node.canonical_key != expected_module_ck
            {
                return false;
            }
            mod_count += 1;
        }
    }
    mod_count == 1
}

/// Conservative logical allocation budget estimate for inverted-index build.
/// Note (RC1/RC3): this is a logical allocation budget (not a hard RSS ceiling);
/// `BTreeMap` allocation failures are infallible and not claimed recoverable, and
/// `Vec::try_reserve` / `try_reserve_exact` cover only the vectors they are applied to.
#[allow(clippy::too_many_arguments)]
fn estimate_index_build_bytes(
    file_count: u64,
    doc_unique_terms: u64,
    doc_term_bytes: u64,
    vocab_count: u64,
    vocab_bytes: u64,
    posting_count: u64,
    posting_cap_total: u64,
    arena_growth_bytes: u64,
) -> Option<u64> {
    let dl_bytes = file_count.checked_mul(std::mem::size_of::<u32>() as u64)?;
    let doc_map_bytes = doc_unique_terms
        .checked_mul(64)?
        .checked_add(doc_term_bytes)?;
    let global_terms_bytes = vocab_count.checked_mul(64)?.checked_add(vocab_bytes)?;
    let posting_vec_bytes = posting_cap_total
        .max(posting_count)
        .checked_mul(std::mem::size_of::<(u32, u32)>() as u64)?;
    let per_term_output_size = (std::mem::size_of::<(u32, u16)>()
        + std::mem::size_of::<u32>()
        + std::mem::size_of::<u32>()) as u64;
    let output_term_bytes = vocab_count
        .checked_mul(per_term_output_size)?
        .checked_add(std::mem::size_of::<u32>() as u64)?;
    let per_posting_output_size =
        (std::mem::size_of::<u32>() + std::mem::size_of::<u16>()) as u64;
    let output_posting_bytes = posting_count.checked_mul(per_posting_output_size)?;
    dl_bytes
        .checked_add(doc_map_bytes)?
        .checked_add(global_terms_bytes)?
        .checked_add(posting_vec_bytes)?
        .checked_add(output_term_bytes)?
        .checked_add(output_posting_bytes)?
        .checked_add(arena_growth_bytes)
}

#[allow(clippy::too_many_arguments)]
fn check_index_budget(
    limits: IndexBuildLimits,
    file_count: u64,
    doc_unique_terms: u64,
    doc_term_bytes: u64,
    vocab_count: u64,
    vocab_bytes: u64,
    posting_count: u64,
    posting_cap_total: u64,
    arena_growth_bytes: u64,
) -> Result<(), CsrBuildError> {
    let est = estimate_index_build_bytes(
        file_count,
        doc_unique_terms,
        doc_term_bytes,
        vocab_count,
        vocab_bytes,
        posting_count,
        posting_cap_total,
        arena_growth_bytes,
    )
    .ok_or_else(|| limit_err("index_build_bytes", u64::MAX, limits.max_index_build_bytes))?;
    if est > limits.max_index_build_bytes {
        return Err(limit_err(
            "index_build_bytes",
            est,
            limits.max_index_build_bytes,
        ));
    }
    Ok(())
}

type BuiltInvertedIndex = (
    Vec<(u32, u16)>,
    Vec<u32>,
    Vec<u32>,
    Vec<u32>,
    Vec<u16>,
);

#[cfg(any(test, feature = "compact-test-support"))]
fn build_inverted_index(
    ir: &GraphIr,
    nodes_by_file: &BTreeMap<&str, Vec<&crate::ir::IrNode>>,
    string_arena: &mut Vec<u8>,
    limits: IndexBuildLimits,
) -> Result<BuiltInvertedIndex, CsrBuildError> {
    if ir.files.is_empty() {
        return Ok((Vec::new(), Vec::new(), vec![0], Vec::new(), Vec::new()));
    }

    let file_count = ir.files.len() as u64;
    check_index_budget(limits, file_count, 0, 0, 0, 0, 0, 0, 0)?;

    let mut dl_by_fid: Vec<u32> = Vec::new();
    dl_by_fid
        .try_reserve_exact(ir.files.len())
        .map_err(|_| limit_err("index_build_bytes", file_count * 4, limits.max_index_build_bytes))?;
    dl_by_fid.resize(ir.files.len(), 0);

    let mut global_terms: BTreeMap<Box<str>, Vec<(u32, u32)>> = BTreeMap::new();
    let mut doc_count: u32 = 0;
    let mut t_total: u64 = 0;
    let mut vocab_count: u64 = 0;
    let mut vocab_bytes: u64 = 0;
    let mut posting_count: u64 = 0;
    let mut posting_cap_total: u64 = 0;

    for (file_idx, (rel_path, _)) in ir.files.iter().enumerate() {
        let fid = checked_u32(file_idx, "files")?;
        let file_nodes = nodes_by_file.get(rel_path.as_str());
        if !file_has_valid_module_node(rel_path, file_nodes) {
            continue;
        }
        doc_count = doc_count
            .checked_add(1)
            .ok_or_else(|| limit_err("documents", u64::from(doc_count) + 1, u64::from(u32::MAX)))?;

        let mut doc_tf: BTreeMap<Box<str>, u32> = BTreeMap::new();
        let mut doc_dl: u32 = 0;
        let mut doc_unique_terms: u64 = 0;
        let mut doc_term_bytes: u64 = 0;

        {
            let mut record_token = |tok: &str| -> Result<(), CsrBuildError> {
                if doc_dl >= limits.max_doc_tokens {
                    return Err(limit_err(
                        "doc_tokens",
                        u64::from(doc_dl) + 1,
                        u64::from(limits.max_doc_tokens),
                    ));
                }
                if t_total >= limits.max_total_tokens {
                    return Err(limit_err(
                        "total_tokens",
                        t_total + 1,
                        limits.max_total_tokens,
                    ));
                }
                if let Some(cnt) = doc_tf.get_mut(tok) {
                    *cnt = cnt.checked_add(1).ok_or_else(|| {
                        limit_err("doc_tokens", u64::from(*cnt) + 1, u64::from(u32::MAX))
                    })?;
                } else {
                    let next_du = doc_unique_terms + 1;
                    let next_db = doc_term_bytes
                        .checked_add(tok.len() as u64)
                        .ok_or_else(|| limit_err("index_build_bytes", u64::MAX, limits.max_index_build_bytes))?;
                    check_index_budget(
                        limits,
                        file_count,
                        next_du,
                        next_db,
                        vocab_count,
                        vocab_bytes,
                        posting_count,
                        posting_cap_total,
                        vocab_bytes,
                    )?;
                    doc_tf.insert(Box::<str>::from(tok), 1);
                    doc_unique_terms = next_du;
                    doc_term_bytes = next_db;
                }
                doc_dl += 1;
                t_total += 1;
                Ok(())
            };

            tokenize_field(rel_path, &mut record_token)?;
            if let Some(nodes) = file_nodes {
                for ir_node in nodes {
                    if ir_node.identity_kind == NodeIdentityKind::Module {
                        continue;
                    }
                    tokenize_field(&ir_node.name, &mut record_token)?;
                    if let Some(ref container) = ir_node.container {
                        tokenize_field(container, &mut record_token)?;
                    }
                }
            }
        }

        dl_by_fid[file_idx] = doc_dl;

        for (term, tf) in doc_tf {
            if posting_count >= limits.max_postings {
                return Err(limit_err("postings", posting_count + 1, limits.max_postings));
            }
            if let Some(postings) = global_terms.get_mut(term.as_ref()) {
                let old_cap = postings.capacity() as u64;
                let len = postings.len() as u64;
                let prospective_cap_total = if len == old_cap {
                    let grow_to = old_cap.max(4).max(old_cap.saturating_mul(2));
                    posting_cap_total
                        .saturating_sub(old_cap)
                        .saturating_add(grow_to)
                } else {
                    posting_cap_total
                };
                check_index_budget(
                    limits,
                    file_count,
                    doc_unique_terms,
                    doc_term_bytes,
                    vocab_count,
                    vocab_bytes,
                    posting_count + 1,
                    prospective_cap_total,
                    vocab_bytes,
                )?;
                if len == old_cap {
                    postings
                        .try_reserve(1)
                        .map_err(|_| limit_err("index_build_bytes", prospective_cap_total, limits.max_index_build_bytes))?;
                }
                postings.push((fid, tf));
                let new_cap = postings.capacity() as u64;
                posting_cap_total = posting_cap_total
                    .saturating_sub(old_cap)
                    .saturating_add(new_cap);
                posting_count += 1;
                check_index_budget(
                    limits,
                    file_count,
                    doc_unique_terms,
                    doc_term_bytes,
                    vocab_count,
                    vocab_bytes,
                    posting_count,
                    posting_cap_total,
                    vocab_bytes,
                )?;
            } else {
                if vocab_count >= limits.max_vocab {
                    return Err(limit_err("vocab", vocab_count + 1, limits.max_vocab));
                }
                let next_v = vocab_count + 1;
                let next_vb = vocab_bytes
                    .checked_add(term.len() as u64)
                    .ok_or_else(|| limit_err("index_build_bytes", u64::MAX, limits.max_index_build_bytes))?;
                let next_p = posting_count + 1;
                let prospective_cap_total = posting_cap_total
                    .checked_add(4)
                    .ok_or_else(|| limit_err("index_build_bytes", u64::MAX, limits.max_index_build_bytes))?;
                check_index_budget(
                    limits,
                    file_count,
                    doc_unique_terms,
                    doc_term_bytes,
                    next_v,
                    next_vb,
                    next_p,
                    prospective_cap_total,
                    next_vb,
                )?;
                let mut postings: Vec<(u32, u32)> = Vec::new();
                postings
                    .try_reserve(1)
                    .map_err(|_| limit_err("index_build_bytes", prospective_cap_total, limits.max_index_build_bytes))?;
                postings.push((fid, tf));
                let new_cap = postings.capacity() as u64;
                global_terms.insert(term, postings);
                vocab_count = next_v;
                vocab_bytes = next_vb;
                posting_count = next_p;
                posting_cap_total = posting_cap_total.saturating_add(new_cap);
                check_index_budget(
                    limits,
                    file_count,
                    doc_unique_terms,
                    doc_term_bytes,
                    vocab_count,
                    vocab_bytes,
                    posting_count,
                    posting_cap_total,
                    vocab_bytes,
                )?;
            }
        }
    }

    if t_total == 0 || global_terms.is_empty() {
        return Ok((Vec::new(), Vec::new(), vec![0], Vec::new(), Vec::new()));
    }

    // Check output allocation + string_arena growth before reserving output vectors.
    check_index_budget(
        limits,
        file_count,
        0,
        0,
        vocab_count,
        vocab_bytes,
        posting_count,
        posting_cap_total,
        vocab_bytes,
    )?;

    let arena_end = (string_arena.len() as u64)
        .checked_add(vocab_bytes)
        .ok_or_else(|| limit_err("string_arena", u64::MAX, u64::from(u32::MAX)))?;
    if arena_end > u64::from(u32::MAX) {
        return Err(limit_err("string_arena", arena_end, u64::from(u32::MAX)));
    }

    let v_usize = usize::try_from(vocab_count)
        .map_err(|_| limit_err("vocab", vocab_count, u64::from(u32::MAX)))?;
    let p_usize = usize::try_from(posting_count)
        .map_err(|_| limit_err("postings", posting_count, u64::from(u32::MAX)))?;
    let offsets_usize = v_usize
        .checked_add(1)
        .ok_or_else(|| limit_err("posting_offsets", vocab_count + 1, u64::from(u32::MAX)))?;
    let vb_usize = usize::try_from(vocab_bytes)
        .map_err(|_| limit_err("string_arena", vocab_bytes, u64::from(u32::MAX)))?;

    let mut terms: Vec<(u32, u16)> = Vec::new();
    let mut term_idf_q16: Vec<u32> = Vec::new();
    let mut posting_offsets: Vec<u32> = Vec::new();
    let mut posting_file_ids: Vec<u32> = Vec::new();
    let mut posting_scores_q16: Vec<u16> = Vec::new();

    terms
        .try_reserve_exact(v_usize)
        .map_err(|_| limit_err("index_build_bytes", vocab_bytes, limits.max_index_build_bytes))?;
    term_idf_q16
        .try_reserve_exact(v_usize)
        .map_err(|_| limit_err("index_build_bytes", vocab_bytes, limits.max_index_build_bytes))?;
    posting_offsets
        .try_reserve_exact(offsets_usize)
        .map_err(|_| limit_err("index_build_bytes", vocab_bytes, limits.max_index_build_bytes))?;
    posting_file_ids
        .try_reserve_exact(p_usize)
        .map_err(|_| limit_err("index_build_bytes", posting_count, limits.max_index_build_bytes))?;
    posting_scores_q16
        .try_reserve_exact(p_usize)
        .map_err(|_| limit_err("index_build_bytes", posting_count, limits.max_index_build_bytes))?;
    string_arena
        .try_reserve_exact(vb_usize)
        .map_err(|_| limit_err("index_build_bytes", vocab_bytes, limits.max_index_build_bytes))?;

    let ln2_192 = atanh2_enclosure::<4>(1, 3, ATANH_K_192);
    let mut cur_offset: u32 = 0;
    posting_offsets.push(0);

    for (term, postings) in global_terms {
        let df = checked_u32(postings.len(), "postings")?;
        let (term_off, term_len) = append_string_checked(string_arena, &term, "term")?;
        let (idf_q16, _) = compute_idf_q16_with_ln2(doc_count, df, &ln2_192)?;
        terms.push((term_off, term_len));
        term_idf_q16.push(idf_q16);

        for (fid, tf) in postings {
            let dl = dl_by_fid[fid as usize];
            let q = compute_posting_score_q16(doc_count, t_total, dl, tf)?;
            posting_file_ids.push(fid);
            posting_scores_q16.push(q);
            cur_offset = cur_offset
                .checked_add(1)
                .ok_or_else(|| limit_err("postings", u64::from(cur_offset) + 1, u64::from(u32::MAX)))?;
        }
        posting_offsets.push(cur_offset);
    }

    Ok((
        terms,
        term_idf_q16,
        posting_offsets,
        posting_file_ids,
        posting_scores_q16,
    ))
}

/// Compile a validated `GraphIr` into a deterministic `CsrGraphSnapshot` with optional Leiden communities.
#[cfg(any(test, feature = "compact-test-support"))]
pub fn compile_graph_ir_to_csr_with_communities(
    ir: &GraphIr,
    meta: CsrHeaderMetadata,
    communities: Option<&crate::leiden::CommunityAssignment>,
) -> Result<CsrGraphSnapshot, CsrBuildError> {
    compile_graph_ir_to_csr_with_communities_and_limits(
        ir,
        meta,
        communities,
        current_index_build_limits(),
    )
}


/// Narrow test-support legacy compilation with explicit index limits. This is
/// used only by differential controls so compact failure payloads are compared
/// against the authoritative legacy implementation rather than duplicated
/// expectations.
#[cfg(feature = "compact-test-support")]
pub fn compile_graph_ir_to_csr_with_communities_and_index_limits_for_test(
    ir: &GraphIr,
    meta: CsrHeaderMetadata,
    communities: Option<&crate::leiden::CommunityAssignment>,
    limits: (u32, u64, u64, u64, u64),
) -> Result<CsrGraphSnapshot, CsrBuildError> {
    compile_graph_ir_to_csr_with_communities_and_limits(
        ir,
        meta,
        communities,
        IndexBuildLimits {
            max_doc_tokens: limits.0,
            max_total_tokens: limits.1,
            max_vocab: limits.2,
            max_postings: limits.3,
            max_index_build_bytes: limits.4,
        },
    )
}

#[cfg(any(test, feature = "compact-test-support"))]
pub(crate) fn compile_graph_ir_to_csr_with_communities_and_limits(
    ir: &GraphIr,
    meta: CsrHeaderMetadata,
    communities: Option<&crate::leiden::CommunityAssignment>,
    index_limits: IndexBuildLimits,
) -> Result<CsrGraphSnapshot, CsrBuildError> {
    ir.validate_invariants()?;
    if !matches!(meta.git_oid_len, 0 | 20 | 32)
        || meta.git_head_oid[meta.git_oid_len as usize..]
            .iter()
            .any(|&b| b != 0)
    {
        return Err(CsrBuildError::UnsupportedCapabilityValue {
            field: "git_oid_len",
            value: meta.git_oid_len.to_string(),
        });
    }

    let mut string_arena: Vec<u8> = Vec::new();
    let mut community_names: Vec<(u32, u16)> = Vec::new();
    let expected_comm_count = if let Some(ca) = communities {
        if ca.community_names.len() != ca.community_count as usize {
            return Err(CsrBuildError::InvalidCommunityAssignment(format!(
                "community_names len {} != community_count {}",
                ca.community_names.len(),
                ca.community_count
            )));
        }
        if ir.nodes.is_empty() && ca.community_count != 0 {
            return Err(CsrBuildError::InvalidCommunityAssignment(
                "empty GraphIr cannot declare non-zero community_count".to_string(),
            ));
        }
        if !ir.nodes.is_empty() && ca.community_count == 0 {
            return Err(CsrBuildError::InvalidCommunityAssignment(
                "non-empty GraphIr cannot have community_count == 0".to_string(),
            ));
        }
        if ca.node_communities.len() != ir.nodes.len() {
            return Err(CsrBuildError::InvalidCommunityAssignment(format!(
                "node_communities len {} != ir.nodes len {}",
                ca.node_communities.len(),
                ir.nodes.len()
            )));
        }
        for rel_path in ca.file_communities.keys() {
            if !ir.files.contains_key(rel_path) {
                return Err(CsrBuildError::InvalidCommunityAssignment(format!(
                    "file_communities contains unknown file '{}'",
                    rel_path
                )));
            }
        }
        for (idx, cname) in ca.community_names.iter().enumerate() {
            if cname.is_empty() {
                return Err(CsrBuildError::InvalidCommunityAssignment(format!(
                    "empty community name at index {idx}"
                )));
            }
            community_names.push(append_string_checked(
                &mut string_arena,
                cname,
                "community_name",
            )?);
        }
        ca.community_count
    } else {
        0
    };

    let mut files: Vec<FileRecord> = Vec::with_capacity(ir.files.len());
    let mut file_capabilities: Vec<CompactFileCapability> = Vec::with_capacity(ir.files.len());
    let mut nodes: Vec<NodeRecord> = Vec::with_capacity(ir.nodes.len());
    let mut key_to_node_id: BTreeMap<&str, u32> = BTreeMap::new();
    let mut comm_member_counts: Vec<usize> = vec![0usize; expected_comm_count as usize];
    let mut lowered_node_cids: Vec<u32> = Vec::with_capacity(if communities.is_some() { ir.nodes.len() } else { 0 });
    let mut ast_adj: Vec<Vec<u32>> = if communities.is_some() {
        vec![Vec::new(); ir.nodes.len()]
    } else {
        Vec::new()
    };

    // Group nodes by file_path (BTreeMap ensures sorted canonical_key order within each file).
    let mut nodes_by_file: BTreeMap<&str, Vec<&crate::ir::IrNode>> = BTreeMap::new();
    for node in ir.nodes.values() {
        nodes_by_file
            .entry(node.file_path.as_str())
            .or_default()
            .push(node);
    }

    let mut clean_ast_files = 0u64;
    for (file_idx, (rel_path, summary)) in ir.files.iter().enumerate() {
        let fid = checked_u32(file_idx, "files")?;
        if summary.parse_error_count == 0 && summary.capability.parse_status == "ok" {
            clean_ast_files += 1;
        }
        let (path_off, path_len) = append_string_checked(&mut string_arena, rel_path, "file_path")?;
        let cap = CompactFileCapability::from_file_capability(&summary.capability)?;
        file_capabilities.push(cap);

        let start_node = checked_u32(nodes.len(), "nodes")?;
        let mut vote_module_cid: Option<u32> = None;
        let mut vote_counts: BTreeMap<u32, usize> = BTreeMap::new();

        if let Some(file_nodes) = nodes_by_file.get(rel_path.as_str()) {
            for ir_node in file_nodes {
                let nid = checked_u32(nodes.len(), "nodes")?;
                let (ck_off, ck_len) = append_string_checked(
                    &mut string_arena,
                    &ir_node.canonical_key,
                    "canonical_key",
                )?;
                let (lbl_off, lbl_len) =
                    append_string_checked(&mut string_arena, &ir_node.name, "label")?;
                let (rat_off, rat_len) = match ir_node.docstring.as_deref() {
                    Some(doc) if !doc.is_empty() => {
                        append_rationale_truncated(&mut string_arena, doc)?
                    }
                    _ => (0, 0),
                };
                let is_file_node = ir_node.identity_kind == NodeIdentityKind::Module;
                let ast_fp = extract_ast_fp_prefix(
                    ir_node.ast_v2_fp.as_deref(),
                    ir_node.has_parse_error,
                    is_file_node,
                );
                let node_cid = if let Some(ca) = communities {
                    let cid = ca
                        .node_communities
                        .get(&ir_node.canonical_key)
                        .copied()
                        .ok_or_else(|| {
                            CsrBuildError::InvalidCommunityAssignment(format!(
                                "missing community_id for node '{}'",
                                ir_node.canonical_key
                            ))
                        })?;
                    if cid == 0 || cid > expected_comm_count {
                        return Err(CsrBuildError::InvalidCommunityAssignment(format!(
                            "node '{}' community_id {} out of 1..={}",
                            ir_node.canonical_key, cid, expected_comm_count
                        )));
                    }
                    comm_member_counts[(cid - 1) as usize] += 1;
                    lowered_node_cids.push(cid);
                    if is_file_node {
                        vote_module_cid = Some(cid);
                    } else {
                        *vote_counts.entry(cid).or_insert(0) += 1;
                    }
                    cid
                } else {
                    0
                };
                nodes.push(NodeRecord {
                    file_id: fid,
                    canonical_key_off: ck_off,
                    canonical_key_len: ck_len,
                    label_off: lbl_off,
                    label_len: lbl_len,
                    rationale_off: rat_off,
                    rationale_len: rat_len,
                    start_line: ir_node.start_line,
                    end_line: ir_node.end_line,
                    community_id: node_cid,
                    ast_fp,
                    is_file_node,
                });
                key_to_node_id.insert(ir_node.canonical_key.as_str(), nid);
            }
        }
        let end_node = checked_u32(nodes.len(), "nodes")?;
        let file_cid = if let Some(ca) = communities {
            if start_node == end_node {
                let actual = ca.file_communities.get(rel_path).copied().unwrap_or(0);
                if actual != 0 {
                    return Err(CsrBuildError::InvalidCommunityAssignment(format!(
                        "empty file '{}' community_id {} != expected majority-vote 0",
                        rel_path, actual
                    )));
                }
                0
            } else {
                let cid = ca.file_communities.get(rel_path).copied().ok_or_else(|| {
                    CsrBuildError::InvalidCommunityAssignment(format!(
                        "missing community_id for file '{}'",
                        rel_path
                    ))
                })?;
                if cid == 0 || cid > expected_comm_count {
                    return Err(CsrBuildError::InvalidCommunityAssignment(format!(
                        "file '{}' community_id {} out of 1..={}",
                        rel_path, cid, expected_comm_count
                    )));
                }
                let expected_cid = if vote_counts.is_empty() {
                    vote_module_cid.unwrap_or(0)
                } else {
                    let mut best_cid = 0u32;
                    let mut best_cnt = 0usize;
                    for (&vcid, &cnt) in &vote_counts {
                        let is_better = if cnt != best_cnt {
                            cnt > best_cnt
                        } else if Some(vcid) == vote_module_cid {
                            true
                        } else if Some(best_cid) == vote_module_cid {
                            false
                        } else {
                            vcid < best_cid
                        };
                        if is_better {
                            best_cid = vcid;
                            best_cnt = cnt;
                        }
                    }
                    best_cid
                };
                if cid != expected_cid {
                    return Err(CsrBuildError::InvalidCommunityAssignment(format!(
                        "file '{}' community_id {} != expected majority-vote {}",
                        rel_path, cid, expected_cid
                    )));
                }
                cid
            }
        } else {
            0
        };
        files.push(FileRecord {
            path_off,
            path_len,
            kind: FileKind::from_rel_path(rel_path) as u8,
            community_id: file_cid,
            node_range: (start_node, end_node),
        });
    }

    if communities.is_some() {
        for (idx, &cnt) in comm_member_counts.iter().enumerate() {
            if cnt == 0 {
                return Err(CsrBuildError::InvalidCommunityAssignment(format!(
                    "declared community {} has zero assigned nodes",
                    idx + 1
                )));
            }
        }
    }

    let node_count = nodes.len();
    let mut out_buckets: Vec<BTreeSet<(u32, u8, u8, u32)>> = vec![BTreeSet::new(); node_count];
    let mut in_buckets: Vec<BTreeSet<(u32, u8, u8, u32)>> = vec![BTreeSet::new(); node_count];

    for edge in &ir.edges {
        let Some(&src_id) = key_to_node_id.get(edge.src.as_str()) else {
            return Err(CsrBuildError::MissingNodeKey(edge.src.clone()));
        };
        let Some(&dst_id) = key_to_node_id.get(edge.dst.as_str()) else {
            return Err(CsrBuildError::MissingNodeKey(edge.dst.clone()));
        };
        let rel_u8 = edge.relation as u8;
        let conf_u8 = edge.confidence as u8;
        let line = edge.provenance.site_line;
        out_buckets[src_id as usize].insert((dst_id, rel_u8, conf_u8, line));
        in_buckets[dst_id as usize].insert((src_id, rel_u8, conf_u8, line));
    }

    if communities.is_some() && !nodes.is_empty() {
        let (struct_keys, struct_pairs) = crate::leiden::project_graph_ir_structural_pairs(ir);
        if struct_keys.len() != node_count {
            return Err(CsrBuildError::InvalidCommunityAssignment(format!(
                "structural projection node count {} != CSR node count {node_count}",
                struct_keys.len()
            )));
        }
        for (expected_idx, key) in struct_keys.iter().enumerate() {
            if key_to_node_id.get(key.as_str()) != Some(&(expected_idx as u32)) {
                return Err(CsrBuildError::InvalidCommunityAssignment(format!(
                    "structural projection node-order mismatch at index {expected_idx} for '{key}'"
                )));
            }
        }
        for (u, v) in struct_pairs {
            if u >= node_count || v >= node_count {
                return Err(CsrBuildError::InvalidCommunityAssignment(format!(
                    "structural projection edge ({u}, {v}) out of bounds for node_count={node_count}"
                )));
            }
            ast_adj[u].push(v as u32);
            ast_adj[v].push(u as u32);
        }

        let mut comm_members: Vec<Vec<u32>> = vec![Vec::new(); expected_comm_count as usize];
        for (u, &cid) in lowered_node_cids.iter().enumerate() {
            comm_members[(cid - 1) as usize].push(u as u32);
        }
        let mut visited = vec![false; node_count];
        let mut queue = VecDeque::new();
        for members in &comm_members {
            if members.len() <= 1 {
                continue;
            }
            let start = members[0];
            let target_cid = lowered_node_cids[start as usize];
            visited[start as usize] = true;
            queue.push_back(start);
            let mut seen = 1usize;
            while let Some(u) = queue.pop_front() {
                for &v in &ast_adj[u as usize] {
                    if lowered_node_cids[v as usize] == target_cid && !visited[v as usize] {
                        visited[v as usize] = true;
                        seen += 1;
                        queue.push_back(v);
                    }
                }
                for &(v, _, _, _) in &out_buckets[u as usize] {
                    if lowered_node_cids[v as usize] == target_cid && !visited[v as usize] {
                        visited[v as usize] = true;
                        seen += 1;
                        queue.push_back(v);
                    }
                }
                for &(v, _, _, _) in &in_buckets[u as usize] {
                    if lowered_node_cids[v as usize] == target_cid && !visited[v as usize] {
                        visited[v as usize] = true;
                        seen += 1;
                        queue.push_back(v);
                    }
                }
            }
            if seen != members.len() {
                return Err(CsrBuildError::InvalidCommunityAssignment(
                    "community assignment contains a disconnected community".to_string(),
                ));
            }
        }
    }

    let mut out_offsets = Vec::with_capacity(node_count + 1);
    let mut out_edges = Vec::new();
    let mut cur_out: u32 = 0;
    out_offsets.push(0);
    for bucket in out_buckets {
        for (target_node, rel_u8, conf_u8, source_line) in bucket {
            out_edges.push(CompactEdge {
                target_node,
                relation: u8_to_relation(rel_u8),
                confidence: u8_to_confidence(conf_u8),
                source_line,
            });
            cur_out = cur_out
                .checked_add(1)
                .ok_or_else(|| limit_err("out_edges", cur_out as u64 + 1, u32::MAX as u64))?;
        }
        out_offsets.push(cur_out);
    }

    let mut in_offsets = Vec::with_capacity(node_count + 1);
    let mut in_edges = Vec::new();
    let mut cur_in: u32 = 0;
    in_offsets.push(0);
    for bucket in in_buckets {
        for (src_node, rel_u8, conf_u8, source_line) in bucket {
            in_edges.push(CompactEdge {
                target_node: src_node,
                relation: u8_to_relation(rel_u8),
                confidence: u8_to_confidence(conf_u8),
                source_line,
            });
            cur_in = cur_in
                .checked_add(1)
                .ok_or_else(|| limit_err("in_edges", cur_in as u64 + 1, u32::MAX as u64))?;
        }
        in_offsets.push(cur_in);
    }

    let (terms, term_idf_q16, posting_offsets, posting_file_ids, posting_scores_q16) =
        build_inverted_index(ir, &nodes_by_file, &mut string_arena, index_limits)?;

    let ast_coverage_bps = if files.is_empty() {
        0
    } else {
        ((clean_ast_files * 10_000) / (files.len() as u64)) as u16
    };

    let header = IndexHeader {
        magic: JEVIDX_MAGIC,
        format_version: JEVIDX_FORMAT_VERSION,
        abi_flags: CURRENT_ABI_FLAGS,
        header_checksum: [0u8; 8],
        payload_blake3: [0u8; 32],
        generation_id: meta.generation_id,
        git_oid_len: meta.git_oid_len,
        git_head_oid: meta.git_head_oid,
        dirty_sig: meta.dirty_sig,
        built_at_unix: meta.built_at_unix,
        ast_coverage_bps,
    };

    Ok(CsrGraphSnapshot {
        header,
        string_arena,
        files,
        file_capabilities,
        nodes,
        out_offsets,
        out_edges,
        in_offsets,
        in_edges,
        terms,
        term_idf_q16,
        posting_offsets,
        posting_file_ids,
        posting_scores_q16,
        community_names,
    })
}

fn u8_to_relation(v: u8) -> RelationKind {
    match v {
        0 => RelationKind::Calls,
        1 => RelationKind::ImportsFrom,
        2 => RelationKind::Inherits,
        3 => RelationKind::References,
        4 => RelationKind::IndirectCall,
        _ => RelationKind::RationaleFor,
    }
}

fn u8_to_confidence(v: u8) -> Confidence {
    if v == 0 {
        Confidence::Extracted
    } else {
        Confidence::Inferred
    }
}

pub fn encode_preamble(header: &IndexHeader) -> [u8; PREAMBLE_SIZE] {
    let mut buf = [0u8; PREAMBLE_SIZE];
    buf[0..8].copy_from_slice(&header.magic);
    buf[8..12].copy_from_slice(&header.format_version.to_le_bytes());
    buf[12..16].copy_from_slice(&header.abi_flags.to_le_bytes());
    // [16..24] left zeroed while computing header_checksum
    buf[24..56].copy_from_slice(&header.payload_blake3);
    buf[56..64].copy_from_slice(&header.generation_id.to_le_bytes());
    buf[64] = header.git_oid_len;
    buf[65..97].copy_from_slice(&header.git_head_oid);
    buf[97..113].copy_from_slice(&header.dirty_sig);
    buf[113..121].copy_from_slice(&header.built_at_unix.to_le_bytes());
    buf[121..123].copy_from_slice(&header.ast_coverage_bps.to_le_bytes());
    // [123..128] reserved zero
    let csum = blake3::hash(&buf);
    buf[16..24].copy_from_slice(&csum.as_bytes()[..8]);
    buf
}

pub fn decode_preamble(bytes: &[u8]) -> Result<IndexHeader, SnapshotValidationError> {
    let min_size = (PREAMBLE_SIZE + std::mem::size_of::<ArchivedCsrGraphSnapshot>()) as u64;
    if (bytes.len() as u64) < min_size || (bytes.len() as u64) > MAX_SNAPSHOT_BYTES {
        return Err(SnapshotValidationError::InvalidFileSize {
            actual: bytes.len() as u64,
            min: min_size,
            max: MAX_SNAPSHOT_BYTES,
        });
    }
    let pre = &bytes[..PREAMBLE_SIZE];
    let mut magic = [0u8; 8];
    magic.copy_from_slice(&pre[0..8]);
    if magic != JEVIDX_MAGIC {
        return Err(SnapshotValidationError::InvalidMagic);
    }
    let format_version = u32::from_le_bytes(pre[8..12].try_into().unwrap());
    if format_version != JEVIDX_FORMAT_VERSION {
        return Err(SnapshotValidationError::InvalidFormatVersion(format_version));
    }
    let abi_flags = u32::from_le_bytes(pre[12..16].try_into().unwrap());
    if abi_flags != CURRENT_ABI_FLAGS {
        return Err(SnapshotValidationError::IncompatibleAbiFlags {
            actual: abi_flags,
            expected: CURRENT_ABI_FLAGS,
        });
    }
    if pre[123..128].iter().any(|&b| b != 0) {
        return Err(SnapshotValidationError::NonZeroPreambleReserved);
    }
    let mut expected_csum = [0u8; 8];
    expected_csum.copy_from_slice(&pre[16..24]);
    let mut zeroed = [0u8; PREAMBLE_SIZE];
    zeroed.copy_from_slice(pre);
    zeroed[16..24].fill(0);
    let actual_csum = blake3::hash(&zeroed);
    if actual_csum.as_bytes()[..8] != expected_csum {
        return Err(SnapshotValidationError::HeaderChecksumMismatch);
    }

    let mut payload_blake3 = [0u8; 32];
    payload_blake3.copy_from_slice(&pre[24..56]);
    let generation_id = u64::from_le_bytes(pre[56..64].try_into().unwrap());
    let git_oid_len = pre[64];
    let mut git_head_oid = [0u8; 32];
    git_head_oid.copy_from_slice(&pre[65..97]);
    if !matches!(git_oid_len, 0 | 20 | 32)
        || git_head_oid[git_oid_len as usize..].iter().any(|&b| b != 0)
    {
        return Err(SnapshotValidationError::InvalidGitOid(git_oid_len));
    }
    let mut dirty_sig = [0u8; 16];
    dirty_sig.copy_from_slice(&pre[97..113]);
    let built_at_unix = u64::from_le_bytes(pre[113..121].try_into().unwrap());
    let ast_coverage_bps = u16::from_le_bytes(pre[121..123].try_into().unwrap());
    if ast_coverage_bps > 10_000 {
        return Err(SnapshotValidationError::InvalidAstCoverage(ast_coverage_bps));
    }

    Ok(IndexHeader {
        magic,
        format_version,
        abi_flags,
        header_checksum: expected_csum,
        payload_blake3,
        generation_id,
        git_oid_len,
        git_head_oid,
        dirty_sig,
        built_at_unix,
        ast_coverage_bps,
    })
}

/// Serialized JEVIDX02 frame split into its stable byte sections.
///
/// Keeping the preamble and rkyv payload separate lets publication stream both sections
/// directly to the output file without first materializing a second full-frame `Vec`.
pub struct FramedSnapshotParts {
    pub preamble: [u8; PREAMBLE_SIZE],
    pub payload_bytes: rkyv::util::AlignedVec,
    pub header: IndexHeader,
}

/// Serialize `CsrGraphSnapshot` into non-circular 128B preamble + `rkyv 0.8` payload (P0-FMT-2A4-01),
/// returning frame sections without a whole-frame copy.
pub fn serialize_framed_snapshot_parts(
    snapshot: &CsrGraphSnapshot,
) -> Result<FramedSnapshotParts, CsrBuildError> {
    // CSR construction already archives zero checksum placeholders, so the production path
    // does not need the historical whole-snapshot clone. Clone only for non-canonical callers.
    let canonical_placeholders = snapshot.header.header_checksum == [0u8; 8]
        && snapshot.header.payload_blake3 == [0u8; 32];
    let mut normalized_owned;
    let payload_snap = if canonical_placeholders {
        snapshot
    } else {
        normalized_owned = snapshot.clone();
        normalized_owned.header.header_checksum = [0u8; 8];
        normalized_owned.header.payload_blake3 = [0u8; 32];
        &normalized_owned
    };

    let payload_bytes = rkyv::to_bytes::<rancor::Error>(payload_snap)
        .map_err(|e| CsrBuildError::SerializationFailed(e.to_string()))?;
    let payload_blake3 = *blake3::hash(payload_bytes.as_slice()).as_bytes();
    let (preamble, pre_hdr) = frame_header_for_payload(
        payload_snap.header,
        payload_bytes.len() as u64,
        payload_blake3,
    )?;

    Ok(FramedSnapshotParts {
        preamble,
        payload_bytes,
        header: pre_hdr,
    })
}

#[derive(Debug)]
pub(crate) enum OverlaySerializationError {
    Build(CsrBuildError),
    Resource(crate::resource::ResourceBudgetError),
    NonCanonicalChecksums,
    ExceededBuffer,
}

pub(crate) struct OverlayFramedSnapshotParts {
    pub(crate) preamble: [u8; PREAMBLE_SIZE],
    pub(crate) payload_bytes: Vec<u8>,
}

struct OverlayPayloadWriter(Vec<u8>);

impl rkyv::ser::Positional for OverlayPayloadWriter {
    fn pos(&self) -> usize {
        self.0.len()
    }
}

impl rkyv::ser::Writer<rancor::Failure> for OverlayPayloadWriter {
    fn write(&mut self, bytes: &[u8]) -> Result<(), rancor::Failure> {
        if bytes.len() > self.0.capacity() - self.0.len() {
            return Err(rancor::Failure);
        }
        self.0.extend_from_slice(bytes);
        Ok(())
    }
}

/// Serialize into two fallibly allocated, fixed-capacity buffers covered by
/// the caller's admission. The per-invocation resolver arena drops before
/// the caller creates the frame copy.
pub(crate) fn serialize_framed_snapshot_parts_with_owned_arena(
    snapshot: &CsrGraphSnapshot,
    payload_capacity_upper: usize,
    arena_capacity: usize,
) -> Result<OverlayFramedSnapshotParts, OverlaySerializationError> {
    use crate::resource::allocate_admitted_vec;
    use rkyv::ser::allocator::SubAllocator;

    if snapshot.header.header_checksum != [0; 8] || snapshot.header.payload_blake3 != [0; 32] {
        return Err(OverlaySerializationError::NonCanonicalChecksums);
    }

    let mut arena = allocate_admitted_vec(arena_capacity, "dirty-overlay", "serializer-arena")
        .map_err(OverlaySerializationError::Resource)?;
    arena.resize_with(arena_capacity, std::mem::MaybeUninit::uninit);
    let writer = OverlayPayloadWriter(
        allocate_admitted_vec(payload_capacity_upper, "dirty-overlay", "serializer-payload")
            .map_err(OverlaySerializationError::Resource)?,
    );
    let OverlayPayloadWriter(payload_bytes) =
        rkyv::api::high::to_bytes_in_with_alloc::<_, _, rancor::Failure>(
            snapshot,
            writer,
            SubAllocator::new(&mut arena),
        )
        .map_err(|_| OverlaySerializationError::ExceededBuffer)?;
    drop(arena);
    let payload_blake3 = *blake3::hash(payload_bytes.as_slice()).as_bytes();
    let (preamble, _) = frame_header_for_payload(
        snapshot.header,
        payload_bytes.len() as u64,
        payload_blake3,
    )
    .map_err(OverlaySerializationError::Build)?;

    Ok(OverlayFramedSnapshotParts { preamble, payload_bytes })
}

#[derive(Debug)]
pub(crate) enum FramedSnapshotWriteError {
    Build(CsrBuildError),
    Io(std::io::Error),
}

type StreamingWriterErrorState = std::sync::Arc<std::sync::Mutex<Option<(std::io::ErrorKind, String)>>>;
type StreamingWriterLimitState = std::sync::Arc<std::sync::atomic::AtomicBool>;

struct StreamingPayloadWriter<'a, W: std::io::Write> {
    inner: &'a mut W,
    hasher: blake3::Hasher,
    len: u64,
    io_error: StreamingWriterErrorState,
    limit_exceeded: StreamingWriterLimitState,
}

impl<'a, W: std::io::Write> StreamingPayloadWriter<'a, W> {
    fn new(
        inner: &'a mut W,
        io_error: StreamingWriterErrorState,
        limit_exceeded: StreamingWriterLimitState,
    ) -> Self {
        Self {
            inner,
            hasher: blake3::Hasher::new(),
            len: 0,
            io_error,
            limit_exceeded,
        }
    }
}

impl<W: std::io::Write> std::io::Write for StreamingPayloadWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let max_payload = MAX_SNAPSHOT_BYTES.saturating_sub(PREAMBLE_SIZE as u64);
        let projected = self.len.saturating_add(bytes.len() as u64);
        if projected > max_payload {
            self.limit_exceeded
                .store(true, std::sync::atomic::Ordering::SeqCst);
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "streaming snapshot payload exceeds MAX_SNAPSHOT_BYTES",
            ));
        }
        match self.inner.write(bytes) {
            Ok(n) => {
                self.hasher.update(&bytes[..n]);
                self.len = self.len.saturating_add(n as u64);
                Ok(n)
            }
            Err(e) => {
                if let Ok(mut slot) = self.io_error.lock() {
                    *slot = Some((e.kind(), e.to_string()));
                }
                Err(e)
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self.inner.flush() {
            Ok(()) => Ok(()),
            Err(e) => {
                if let Ok(mut slot) = self.io_error.lock() {
                    *slot = Some((e.kind(), e.to_string()));
                }
                Err(e)
            }
        }
    }
}

fn zeroed_archive_snapshot<'a>(
    snapshot: &'a CsrGraphSnapshot,
    normalized_owned: &'a mut Option<CsrGraphSnapshot>,
) -> &'a CsrGraphSnapshot {
    if snapshot.header.header_checksum == [0u8; 8] && snapshot.header.payload_blake3 == [0u8; 32] {
        snapshot
    } else {
        let mut cloned = snapshot.clone();
        cloned.header.header_checksum = [0u8; 8];
        cloned.header.payload_blake3 = [0u8; 32];
        *normalized_owned = Some(cloned);
        normalized_owned.as_ref().expect("normalized snapshot")
    }
}

fn frame_header_for_payload(
    archived_header: IndexHeader,
    payload_len: u64,
    payload_blake3: [u8; 32],
) -> Result<([u8; PREAMBLE_SIZE], IndexHeader), CsrBuildError> {
    let total_bytes = (PREAMBLE_SIZE as u64).saturating_add(payload_len);
    if total_bytes > MAX_SNAPSHOT_BYTES {
        return Err(limit_err("snapshot_bytes", total_bytes, MAX_SNAPSHOT_BYTES));
    }
    let mut pre_hdr = archived_header;
    pre_hdr.payload_blake3 = payload_blake3;
    let preamble = encode_preamble(&pre_hdr);
    pre_hdr.header_checksum.copy_from_slice(&preamble[16..24]);
    Ok((preamble, pre_hdr))
}

/// Serialize the exact JEVIDX02 frame into a seekable writer without materializing the rkyv
/// payload as a second in-memory byte string. The payload is streamed at offset 128 while being
/// hashed, then the derived preamble is backfilled. The temporary output is never visible before
/// publication rename, so this backfill does not alter atomic crash-recovery semantics.
pub(crate) fn serialize_framed_snapshot_to_seekable_writer<W>(
    snapshot: &CsrGraphSnapshot,
    output: &mut W,
) -> Result<IndexHeader, FramedSnapshotWriteError>
where
    W: std::io::Write + std::io::Seek,
{
    use std::io::SeekFrom;

    let mut normalized_owned = None;
    let payload_snap = zeroed_archive_snapshot(snapshot, &mut normalized_owned);
    output
        .seek(SeekFrom::Start(PREAMBLE_SIZE as u64))
        .map_err(FramedSnapshotWriteError::Io)?;
    let writer_errors: StreamingWriterErrorState = std::sync::Arc::new(std::sync::Mutex::new(None));
    let writer_limit = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let payload_writer = StreamingPayloadWriter::new(
        output,
        std::sync::Arc::clone(&writer_errors),
        std::sync::Arc::clone(&writer_limit),
    );
    let io_writer = rkyv::ser::writer::IoWriter::new(payload_writer);
    let serialized = rkyv::api::high::to_bytes_in::<_, rancor::Error>(payload_snap, io_writer);
    let io_writer = match serialized {
        Ok(writer) => writer,
        Err(e) => {
            if writer_limit.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(FramedSnapshotWriteError::Build(limit_err(
                    "snapshot_bytes",
                    MAX_SNAPSHOT_BYTES + 1,
                    MAX_SNAPSHOT_BYTES,
                )));
            }
            if let Some((kind, msg)) = writer_errors.lock().ok().and_then(|mut slot| slot.take()) {
                return Err(FramedSnapshotWriteError::Io(std::io::Error::new(kind, msg)));
            }
            return Err(FramedSnapshotWriteError::Build(
                CsrBuildError::SerializationFailed(e.to_string()),
            ));
        }
    };
    let payload_writer = io_writer.into_inner();
    if payload_writer
        .limit_exceeded
        .load(std::sync::atomic::Ordering::SeqCst)
    {
        return Err(FramedSnapshotWriteError::Build(limit_err(
            "snapshot_bytes",
            MAX_SNAPSHOT_BYTES + 1,
            MAX_SNAPSHOT_BYTES,
        )));
    }
    let payload_len = payload_writer.len;
    let payload_blake3 = *payload_writer.hasher.finalize().as_bytes();
    drop(payload_writer);
    if let Some((kind, msg)) = writer_errors.lock().ok().and_then(|mut slot| slot.take()) {
        return Err(FramedSnapshotWriteError::Io(std::io::Error::new(kind, msg)));
    }
    let (preamble, hdr) = frame_header_for_payload(payload_snap.header, payload_len, payload_blake3)
        .map_err(FramedSnapshotWriteError::Build)?;
    output
        .seek(SeekFrom::Start(0))
        .map_err(FramedSnapshotWriteError::Io)?;
    output
        .write_all(&preamble)
        .map_err(FramedSnapshotWriteError::Io)?;
    output
        .seek(SeekFrom::Start((PREAMBLE_SIZE as u64).saturating_add(payload_len)))
        .map_err(FramedSnapshotWriteError::Io)?;
    Ok(hdr)
}

/// Serialize `CsrGraphSnapshot` into non-circular 128B preamble + `rkyv 0.8` payload (P0-FMT-2A4-01).
pub fn serialize_framed_snapshot(
    snapshot: &CsrGraphSnapshot,
) -> Result<(Vec<u8>, IndexHeader), CsrBuildError> {
    let parts = serialize_framed_snapshot_parts(snapshot)?;
    let mut out = Vec::with_capacity(PREAMBLE_SIZE + parts.payload_bytes.len());
    out.extend_from_slice(&parts.preamble);
    out.extend_from_slice(parts.payload_bytes.as_slice());
    Ok((out, parts.header))
}


/// Narrow test-support access to the accepted streaming writer. This avoids
/// expanding the ordinary runtime API while allowing controlled S2C differential
/// measurement executables and integration controls to exercise the exact writer.
#[cfg(feature = "compact-test-support")]
pub fn serialize_framed_snapshot_to_seekable_writer_for_test<W>(
    snapshot: &CsrGraphSnapshot,
    output: &mut W,
) -> Result<IndexHeader, CsrBuildError>
where
    W: std::io::Write + std::io::Seek,
{
    serialize_framed_snapshot_to_seekable_writer(snapshot, output).map_err(|e| match e {
        FramedSnapshotWriteError::Build(err) => err,
        FramedSnapshotWriteError::Io(err) => {
            CsrBuildError::SerializationFailed(format!("streaming I/O failure: {err}"))
        }
    })
}

fn read_arena_str(arena: &[u8], off: u32, len: u16) -> Result<&str, SnapshotValidationError> {
    let end = off
        .checked_add(len as u32)
        .ok_or(SnapshotValidationError::StringSliceOutOfBounds {
            off,
            len,
            arena_len: arena.len(),
        })?;
    if (end as usize) > arena.len() {
        return Err(SnapshotValidationError::StringSliceOutOfBounds {
            off,
            len,
            arena_len: arena.len(),
        });
    }
    std::str::from_utf8(&arena[off as usize..end as usize])
        .map_err(|_| SnapshotValidationError::InvalidUtf8 { off, len })
}

/// Validation constructs at most one diagnostic. Its intermediate text and
/// the final compatibility string coexist until the public error takes over.
pub(crate) struct ValidationDiagnostics<'a> {
    governor: Option<&'a crate::resource::ResourceGovernor>,
    intermediate: std::cell::RefCell<Option<crate::resource::AdmissionGuard>>,
}

impl<'a> ValidationDiagnostics<'a> {
    pub(crate) fn new(governor: &'a crate::resource::ResourceGovernor) -> Self {
        Self { governor: Some(governor), intermediate: Default::default() }
    }

    fn legacy() -> Self {
        Self { governor: None, intermediate: Default::default() }
    }

    pub(crate) fn text(&self, args: std::fmt::Arguments<'_>) -> Result<String, crate::resource::ResourceBudgetError> {
        use crate::resource::{allocate_admitted_vec, CapacityClass, ResourceBudgetError};
        use std::fmt::{self, Write};

        let Some(governor) = self.governor else { return Ok(fmt::format(args)); };
        const PHASE: &str = "dirty-overlay";
        const RESOURCE: &str = "validation-diagnostic";

        struct TextLength(usize);

        impl Write for TextLength {
            fn write_str(&mut self, text: &str) -> fmt::Result {
                self.0 = self.0.checked_add(text.len()).ok_or(fmt::Error)?;
                Ok(())
            }
        }

        let mut len = TextLength(0);
        let overflow = || ResourceBudgetError::CapacityArithmeticOverflow { phase: PHASE, resource: RESOURCE };
        len.write_fmt(args).map_err(|_| overflow())?;
        let guard = governor.clone().try_admit_guard(
            CapacityClass::TransientWorking, PHASE, RESOURCE, len.0 as u64,
        )?;
        let bytes = allocate_admitted_vec(len.0, PHASE, RESOURCE)?;
        let mut text = String::from_utf8(bytes).expect("empty diagnostic buffer");
        text.write_fmt(args).expect("repeatable diagnostic formatting");
        debug_assert_eq!(text.len(), len.0);
        let mut intermediate = self.intermediate.borrow_mut();
        match &mut *intermediate {
            Some(held) => held.absorb(guard),
            None => *intermediate = Some(guard),
        }
        Ok(text)
    }

    fn check_payload<'b>(
        &self, payload: &'b [u8],
    ) -> Result<&'b ArchivedCsrGraphSnapshot, OverlayOwnedViewError> {
        if self.governor.is_none() {
            return rkyv::access::<ArchivedCsrGraphSnapshot, rancor::Error>(payload)
                .map_err(|error| SnapshotValidationError::RkyvBytecheck(error.to_string()).into());
        }
        // The archived schema contains no shared pointers. rkyv validation
        // otherwise needs only archive ranges and its finite error values.
        match rkyv::access::<ArchivedCsrGraphSnapshot, OverlayBytecheckError>(payload) {
            Ok(archived) => Ok(archived),
            Err(error) => {
                let message = error.message()?;
                Err(SnapshotValidationError::RkyvBytecheck(self.text(format_args!("{message}"))?).into())
            }
        }
    }
}

// rancor::Error boxes sources and traces in debug builds. The pinned
// rkyv/bytecheck sources for this schema format literals and numeric fields;
// non-alternate Display omits the trace. Capture that Display on the stack.
#[derive(Debug)]
struct OverlayBytecheckError {
    #[cfg(debug_assertions)]
    bytes: [u8; 512],
    #[cfg(debug_assertions)]
    len: usize,
    #[cfg(debug_assertions)]
    exceeded: bool,
}

impl OverlayBytecheckError {
    fn message(&self) -> Result<&str, crate::resource::ResourceBudgetError> {
        #[cfg(debug_assertions)]
        {
            if self.exceeded {
                return Err(crate::resource::ResourceBudgetError::CapacityExhausted {
                    kind: "validation-bytecheck-diagnostic", actual: 513, max: 512,
                });
            }
            Ok(std::str::from_utf8(&self.bytes[..self.len]).expect("formatted UTF-8"))
        }
        #[cfg(not(debug_assertions))]
        {
            Ok("failed without error information; enable debug assertions and the \
                `alloc` feature in rancor for error information")
        }
    }
}

impl std::fmt::Display for OverlayBytecheckError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.message() {
            Ok(message) => out.write_str(message),
            Err(error) => std::fmt::Display::fmt(&error, out),
        }
    }
}

impl std::error::Error for OverlayBytecheckError {}

#[cfg(debug_assertions)]
impl std::fmt::Write for OverlayBytecheckError {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        if text.len() > self.bytes.len() - self.len {
            return Err(std::fmt::Error);
        }
        let end = self.len + text.len();
        self.bytes[self.len..end].copy_from_slice(text.as_bytes());
        self.len = end;
        Ok(())
    }
}

impl rancor::Trace for OverlayBytecheckError {
    fn trace<T: std::fmt::Debug + std::fmt::Display + Send + Sync + 'static>(self, _: T) -> Self {
        self
    }
}

impl rancor::Source for OverlayBytecheckError {
    fn new<T: std::error::Error + Send + Sync + 'static>(_error: T) -> Self {
        #[cfg(debug_assertions)]
        {
            use std::fmt::Write;
            let mut message = Self { bytes: [0; 512], len: 0, exceeded: false };
            message.exceeded = write!(&mut message, "{_error}").is_err();
            message
        }
        #[cfg(not(debug_assertions))]
        {
            Self {}
        }
    }
}

macro_rules! invalid {
    ($error:expr) => {
        Err(OverlayOwnedViewError::Validation($error))
    };
}

fn validate_normalized_rel_path(
    p: &str, diagnostics: &ValidationDiagnostics<'_>,
) -> Result<(), OverlayOwnedViewError> {
    if p.is_empty()
        || p.starts_with('/')
        || p.ends_with('/')
        || p.contains('\\')
        || p.contains("//")
        || p.chars().any(|c| c.is_control())
    {
        return invalid!(SnapshotValidationError::InvalidFilePath(diagnostics.text(format_args!("{}", p))?));
    }
    if p.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..") {
        return invalid!(SnapshotValidationError::InvalidFilePath(diagnostics.text(format_args!("{}", p))?));
    }
    Ok(())
}

fn validate_archived_offsets(
    array: &'static str,
    offsets: &[rkyv::rend::u32_le],
    expected_len: usize,
    edge_count: usize,
    diagnostics: &ValidationDiagnostics<'_>,
) -> Result<(), OverlayOwnedViewError> {
    if offsets.len() != expected_len {
        return invalid!(SnapshotValidationError::InvalidOffsets {
            array,
            reason: diagnostics.text(format_args!("len {} != expected {}", offsets.len(), expected_len))?,
        });
    }
    if offsets[0].to_native() != 0 {
        return invalid!(SnapshotValidationError::InvalidOffsets {
            array,
            reason: diagnostics.text(format_args!("start offset {} != 0", offsets[0].to_native()))?,
        });
    }
    for i in 0..offsets.len() - 1 {
        let cur = offsets[i].to_native();
        let nxt = offsets[i + 1].to_native();
        if cur > nxt {
            return invalid!(SnapshotValidationError::InvalidOffsets {
                array,
                reason: diagnostics.text(format_args!("non-monotonic at {i}: {cur} > {nxt}"))?,
            });
        }
    }
    let last = offsets[offsets.len() - 1].to_native();
    if (last as usize) != edge_count {
        return invalid!(SnapshotValidationError::InvalidOffsets {
            array,
            reason: diagnostics.text(format_args!("final offset {last} != target len {edge_count}"))?,
        });
    }
    Ok(())
}

/// Full 6-stage validator for framed CSR snapshots (used by both Writer self-check and Reader open).
pub fn validate_framed_snapshot<'a>(
    bytes: &'a [u8],
    manifest: Option<&ManifestExpectation>,
) -> Result<(IndexHeader, &'a ArchivedCsrGraphSnapshot), SnapshotValidationError> {
    match validate_framed_snapshot_with_flags(bytes, manifest, None, &ValidationDiagnostics::legacy()) {
        Ok(result) => Ok(result),
        Err(OverlayOwnedViewError::Validation(error)) => Err(error),
        Err(OverlayOwnedViewError::Resource(_)) => unreachable!("legacy validation has no admission"),
    }
}

fn validate_framed_snapshot_with_flags<'a>(
    bytes: &'a [u8],
    manifest: Option<&ManifestExpectation>,
    overlay_file_flags: Option<Vec<bool>>,
    diagnostics: &ValidationDiagnostics<'_>,
) -> Result<(IndexHeader, &'a ArchivedCsrGraphSnapshot), OverlayOwnedViewError> {
    // Stage 1: Preamble & Header (O(1))
    let hdr = decode_preamble(bytes)?;

    // Stage 2: Manifest-vs-Preamble (O(1))
    if let Some(m) = manifest {
        if hdr.generation_id != m.generation_id {
            return invalid!(SnapshotValidationError::ManifestPreambleMismatch("generation_id"));
        }
        if hdr.format_version != m.format_version {
            return invalid!(SnapshotValidationError::ManifestPreambleMismatch("format_version"));
        }
        if hdr.abi_flags != m.abi_flags {
            return invalid!(SnapshotValidationError::ManifestPreambleMismatch("abi_flags"));
        }
        if hdr.payload_blake3 != m.payload_blake3 {
            return invalid!(SnapshotValidationError::ManifestPreambleMismatch("payload_blake3"));
        }
        if hdr.git_oid_len != m.git_oid_len {
            return invalid!(SnapshotValidationError::ManifestPreambleMismatch("git_oid_len"));
        }
        if hdr.git_head_oid != m.git_head_oid {
            return invalid!(SnapshotValidationError::ManifestPreambleMismatch("git_head_oid"));
        }
        if hdr.dirty_sig != m.dirty_sig {
            return invalid!(SnapshotValidationError::ManifestPreambleMismatch("dirty_sig"));
        }
        if hdr.built_at_unix != m.built_at_unix {
            return invalid!(SnapshotValidationError::ManifestPreambleMismatch("built_at_unix"));
        }
        if hdr.ast_coverage_bps != m.ast_coverage_bps {
            return invalid!(SnapshotValidationError::ManifestPreambleMismatch("ast_coverage_bps"));
        }
    }

    // Stage 3: Payload BLAKE3 (O(file_size))
    let payload = &bytes[PREAMBLE_SIZE..];
    let actual_blake3 = blake3::hash(payload);
    if actual_blake3.as_bytes() != &hdr.payload_blake3 {
        return invalid!(SnapshotValidationError::PayloadBlake3Mismatch);
    }

    // Stage 4: rkyv 0.8 bytecheck + non-circular archived header check (P0-FMT-2A4-01)
    let archived = diagnostics.check_payload(payload)?;

    if archived.header.header_checksum != [0u8; 8] || archived.header.payload_blake3 != [0u8; 32] {
        return invalid!(SnapshotValidationError::ArchivedChecksumsNonZero);
    }
    if archived.header.magic != hdr.magic {
        return invalid!(SnapshotValidationError::ArchivedHeaderMismatch("magic"));
    }
    if archived.header.format_version.to_native() != hdr.format_version {
        return invalid!(SnapshotValidationError::ArchivedHeaderMismatch("format_version"));
    }
    if archived.header.abi_flags.to_native() != hdr.abi_flags {
        return invalid!(SnapshotValidationError::ArchivedHeaderMismatch("abi_flags"));
    }
    if archived.header.generation_id.to_native() != hdr.generation_id {
        return invalid!(SnapshotValidationError::ArchivedHeaderMismatch("generation_id"));
    }
    if archived.header.git_oid_len != hdr.git_oid_len {
        return invalid!(SnapshotValidationError::ArchivedHeaderMismatch("git_oid_len"));
    }
    if archived.header.git_head_oid != hdr.git_head_oid {
        return invalid!(SnapshotValidationError::ArchivedHeaderMismatch("git_head_oid"));
    }
    if archived.header.dirty_sig != hdr.dirty_sig {
        return invalid!(SnapshotValidationError::ArchivedHeaderMismatch("dirty_sig"));
    }
    if archived.header.built_at_unix.to_native() != hdr.built_at_unix {
        return invalid!(SnapshotValidationError::ArchivedHeaderMismatch("built_at_unix"));
    }
    if archived.header.ast_coverage_bps.to_native() != hdr.ast_coverage_bps {
        return invalid!(SnapshotValidationError::ArchivedHeaderMismatch("ast_coverage_bps"));
    }

    // Stage 5: Manifest-vs-Validated-Root (O(1))
    if let Some(m) = manifest {
        if archived.files.len() != m.file_count as usize {
            return invalid!(SnapshotValidationError::ManifestRootCountMismatch("file_count"));
        }
        if archived.nodes.len() != m.node_count as usize {
            return invalid!(SnapshotValidationError::ManifestRootCountMismatch("node_count"));
        }
        if archived.out_edges.len() != m.edge_count as usize {
            return invalid!(SnapshotValidationError::ManifestRootCountMismatch("edge_count"));
        }
    }

    // Stage 6: Full structural & semantic invariants
    let arena = archived.string_arena.as_slice();
    let file_count = archived.files.len();
    let node_count = archived.nodes.len();
    let edge_count = archived.out_edges.len();
    let community_count = archived.community_names.len();

    if archived.file_capabilities.len() != file_count {
        return invalid!(SnapshotValidationError::CapabilityLengthMismatch {
            actual: archived.file_capabilities.len(),
            expected: file_count,
        });
    }
    if archived.in_edges.len() != edge_count {
        return invalid!(SnapshotValidationError::EdgeMultisetMismatch);
    }
    validate_archived_offsets("out_offsets", &archived.out_offsets, node_count + 1, edge_count, diagnostics)?;
    validate_archived_offsets("in_offsets", &archived.in_offsets, node_count + 1, edge_count, diagnostics)?;

    for cname in archived.community_names.iter() {
        let s = read_arena_str(arena, cname.0.to_native(), cname.1.to_native())?;
        if s.is_empty() {
            return invalid!(SnapshotValidationError::InvalidPostings(
                diagnostics.text(format_args!("{}", "empty community name"))?,
            ));
        }
    }

    // Validate files, capabilities, paths, and contiguous partition of 0..node_count
    let mut prev_path: Option<&str> = None;
    let mut expected_node_start: u32 = 0;
    for (fid, f) in archived.files.iter().enumerate() {
        let path_str = read_arena_str(arena, f.path_off.to_native(), f.path_len.to_native())?;
        validate_normalized_rel_path(path_str, diagnostics)?;
        if let Some(prev) = prev_path {
            if path_str <= prev {
                return invalid!(SnapshotValidationError::UnsortedOrDuplicateFile(fid));
            }
        }
        prev_path = Some(path_str);

        if f.kind > 18 {
            return invalid!(SnapshotValidationError::InvalidFileKind(f.kind));
        }
        let cid = f.community_id.to_native();
        let has_nodes = f.node_range.0.to_native() < f.node_range.1.to_native();
        if (community_count == 0 && cid != 0)
            || (community_count > 0
                && ((has_nodes && (cid == 0 || (cid as usize) > community_count))
                    || (!has_nodes && (cid as usize) > community_count)))
        {
            return invalid!(SnapshotValidationError::CommunityIdOutOfBounds {
                community_id: cid,
                community_count,
            });
        }

        let cap = &archived.file_capabilities[fid];
        let owned_cap = CompactFileCapability {
            language: cap.language,
            analysis_tier: cap.analysis_tier,
            parse_status: cap.parse_status,
            symbol_resolution: cap.symbol_resolution,
            call_graph: cap.call_graph,
            unresolved_references: cap.unresolved_references.to_native(),
        };
        owned_cap.capability_names()?;
        let expected_kind_enum = FileKind::from_rel_path(path_str);
        let expected_kind = expected_kind_enum as u8;
        let expected_language = expected_kind_enum.expected_language_code();
        if f.kind != expected_kind
            || owned_cap.language != expected_language
            || !expected_kind_enum.is_call_graph_code_allowed(owned_cap.call_graph)
        {
            return invalid!(SnapshotValidationError::FileKindCapabilityMismatch {
                file_id: fid,
                path: diagnostics.text(format_args!("{}", path_str))?,
                file_kind: f.kind,
                expected_kind,
                capability_language: owned_cap.language,
                expected_language,
            });
        }

        let ns = f.node_range.0.to_native();
        let ne = f.node_range.1.to_native();
        if ns != expected_node_start || ns > ne || (ne as usize) > node_count {
            return invalid!(SnapshotValidationError::InvalidFileNodeRange {
                file_id: fid,
                reason: diagnostics.text(format_args!("range ({ns}, {ne}) invalid for expected_start={expected_node_start}, node_count={node_count}"))?,
            });
        }
        expected_node_start = ne;
    }
    if expected_node_start as usize != node_count {
        return invalid!(SnapshotValidationError::InvalidFileNodeRange {
            file_id: file_count.saturating_sub(1),
            reason: diagnostics.text(format_args!("final node_range end {expected_node_start} != node_count {node_count}"))?,
        });
    }

    // Validate nodes inside each file's partition
    let mut file_has_module_node = match overlay_file_flags {
        Some(flags) if flags.len() == file_count => flags,
        Some(_) => return invalid!(SnapshotValidationError::ManifestRootCountMismatch("file_count")),
        None => vec![false; file_count],
    };
    for (fid, f) in archived.files.iter().enumerate() {
        let ns = f.node_range.0.to_native() as usize;
        let ne = f.node_range.1.to_native() as usize;
        let fpath = read_arena_str(arena, f.path_off.to_native(), f.path_len.to_native())?;
        let is_tier1a_file = FileKind::from_rel_path(fpath).is_tier1a_code();
        let mut prev_ck: Option<&str> = None;
        let mut file_node_count = 0usize;

        for (nid, n) in archived.nodes[ns..ne].iter().enumerate() {
            let global_nid = ns + nid;
            if n.file_id.to_native() as usize != fid {
                return invalid!(SnapshotValidationError::InvalidNode {
                    node: global_nid,
                    reason: diagnostics.text(format_args!("file_id {} != partition fid {fid}", n.file_id.to_native()))?,
                });
            }
            let ck = read_arena_str(
                arena,
                n.canonical_key_off.to_native(),
                n.canonical_key_len.to_native(),
            )?;
            let Some(sym_key) = SymbolKeyRef::from_canonical_string(ck) else {
                return invalid!(SnapshotValidationError::InvalidCanonicalKey(
                    diagnostics.text(format_args!("{ck}"))?,
                ));
            };
            if sym_key.rel_path != fpath {
                return invalid!(SnapshotValidationError::InvalidNode {
                    node: global_nid,
                    reason: diagnostics.text(format_args!("canonical_key rel_path '{}' != file '{}'", sym_key.rel_path, fpath))?,
                });
            }
            if let Some(prev) = prev_ck {
                if ck <= prev {
                    return invalid!(SnapshotValidationError::InvalidNode {
                        node: global_nid,
                        reason: diagnostics.text(format_args!("unsorted or duplicate canonical_key '{ck}'"))?,
                    });
                }
            }
            prev_ck = Some(ck);

            let lbl = read_arena_str(arena, n.label_off.to_native(), n.label_len.to_native())?;
            if lbl.is_empty() {
                return invalid!(SnapshotValidationError::InvalidNode {
                    node: global_nid,
                    reason: diagnostics.text(format_args!("{}", "empty label"))?,
                });
            }
            let _ = read_arena_str(
                arena,
                n.rationale_off.to_native(),
                n.rationale_len.to_native(),
            )?;

            if n.start_line.to_native() > n.end_line.to_native() {
                return invalid!(SnapshotValidationError::InvalidNode {
                    node: global_nid,
                    reason: diagnostics.text(format_args!(
                        "start_line {} > end_line {}",
                        n.start_line.to_native(),
                        n.end_line.to_native()
                    ))?,
                });
            }
            let ncid = n.community_id.to_native();
            if (community_count == 0 && ncid != 0)
                || (community_count > 0 && (ncid == 0 || (ncid as usize) > community_count))
            {
                return invalid!(SnapshotValidationError::CommunityIdOutOfBounds {
                    community_id: ncid,
                    community_count,
                });
            }
            if (sym_key.kind == "module" || sym_key.name == "<module>" || lbl == "<module>")
                && !n.is_file_node
            {
                return invalid!(SnapshotValidationError::InvalidModuleNode {
                    node: global_nid,
                    reason: diagnostics.text(format_args!("spoofed module node '{ck}' with is_file_node=false"))?,
                });
            }
            if n.is_file_node {
                file_node_count += 1;
                if file_node_count > 1 {
                    return invalid!(SnapshotValidationError::InvalidModuleNode {
                        node: global_nid,
                        reason: diagnostics.text(format_args!("multiple is_file_node entries in file '{fpath}'"))?,
                    });
                }
                if sym_key.kind != "module"
                    || sym_key.name != "<module>"
                    || lbl != "<module>"
                    || ck.strip_prefix(fpath) != Some("::<module>#module")
                {
                    return invalid!(SnapshotValidationError::InvalidModuleNode {
                        node: global_nid,
                        reason: diagnostics.text(format_args!(
                            "module node '{ck}' has unexpected kind/name/label (expected '{fpath}::<module>#module')"
                        ))?,
                    });
                }
                if n.ast_fp != [0u8; 8] {
                    return invalid!(SnapshotValidationError::InvalidModuleNode {
                        node: global_nid,
                        reason: diagnostics.text(format_args!("{}", "module node must have ast_fp = [0; 8]"))?,
                    });
                }
            }
        }

        if is_tier1a_file && file_node_count != 1 {
            return invalid!(SnapshotValidationError::InvalidModuleNode {
                node: ns,
                reason: diagnostics.text(format_args!(
                    "Tier 1A file '{fpath}' has {file_node_count} module nodes (expected exactly 1)"
                ))?,
            });
        }
        file_has_module_node[fid] = file_node_count == 1;
    }

    // Validate out_edges & in_edges per-node strict sorting + full 5-tuple multiset symmetry
    for src in 0..node_count {
        let s = archived.out_offsets[src].to_native() as usize;
        let e = archived.out_offsets[src + 1].to_native() as usize;
        let mut prev: Option<(u32, u8, u8, u32)> = None;
        for (idx, edge) in archived.out_edges[s..e].iter().enumerate() {
            let dst = edge.target_node.to_native();
            if (dst as usize) >= node_count {
                return invalid!(SnapshotValidationError::InvalidEdge {
                    array: "out_edges",
                    index: s + idx,
                    reason: diagnostics.text(format_args!("target_node {dst} >= node_count {node_count}"))?,
                });
            }
            let tup = (
                dst,
                edge.relation as u8,
                edge.confidence as u8,
                edge.source_line.to_native(),
            );
            if let Some(p) = prev {
                if tup <= p {
                    return invalid!(SnapshotValidationError::InvalidEdge {
                        array: "out_edges",
                        index: s + idx,
                        reason: diagnostics.text(format_args!("{}", "unsorted or duplicate edge 5-tuple"))?,
                    });
                }
            }
            prev = Some(tup);
        }
    }

    for dst in 0..node_count {
        let s = archived.in_offsets[dst].to_native() as usize;
        let e = archived.in_offsets[dst + 1].to_native() as usize;
        let mut prev: Option<(u32, u8, u8, u32)> = None;
        for (idx, edge) in archived.in_edges[s..e].iter().enumerate() {
            let src = edge.target_node.to_native();
            if (src as usize) >= node_count {
                return invalid!(SnapshotValidationError::InvalidEdge {
                    array: "in_edges",
                    index: s + idx,
                    reason: diagnostics.text(format_args!("source_node {src} >= node_count {node_count}"))?,
                });
            }
            let tup = (
                src,
                edge.relation as u8,
                edge.confidence as u8,
                edge.source_line.to_native(),
            );
            if let Some(p) = prev {
                if tup <= p {
                    return invalid!(SnapshotValidationError::InvalidEdge {
                        array: "in_edges",
                        index: s + idx,
                        reason: diagnostics.text(format_args!("{}", "unsorted or duplicate edge 5-tuple"))?,
                    });
                }
            }
            prev = Some(tup);
        }
    }
    // The two arrays have equal lengths. The full passes above checked that each
    // direction contains unique tuples. Checking every outgoing tuple in the
    // sorted incoming slices now proves equality without building either map.
    for src in 0..node_count {
        let start = archived.out_offsets[src].to_native() as usize;
        let end = archived.out_offsets[src + 1].to_native() as usize;
        for edge in &archived.out_edges[start..end] {
            let dst = edge.target_node.to_native() as usize;
            let start = archived.in_offsets[dst].to_native() as usize;
            let end = archived.in_offsets[dst + 1].to_native() as usize;
            let sought = (src as u32, edge.relation as u8, edge.confidence as u8, edge.source_line.to_native());
            if archived.in_edges[start..end].binary_search_by_key(&sought, |incoming| {
                (incoming.target_node.to_native(), incoming.relation as u8,
                    incoming.confidence as u8, incoming.source_line.to_native())
            }).is_err() {
                return invalid!(SnapshotValidationError::EdgeMultisetMismatch);
            }
        }
    }

    // Validate inverted index & posting lists
    let term_count = archived.terms.len();
    if archived.term_idf_q16.len() != term_count {
        return invalid!(SnapshotValidationError::InvalidPostings(diagnostics.text(format_args!(
            "term_idf_q16 len {} != terms len {term_count}",
            archived.term_idf_q16.len()
        ))?));
    }
    if archived.posting_file_ids.len() != archived.posting_scores_q16.len() {
        return invalid!(SnapshotValidationError::InvalidPostings(diagnostics.text(format_args!(
            "posting_file_ids len {} != posting_scores_q16 len {}",
            archived.posting_file_ids.len(),
            archived.posting_scores_q16.len()
        ))?));
    }
    validate_archived_offsets(
        "posting_offsets",
        &archived.posting_offsets,
        term_count + 1,
        archived.posting_file_ids.len(),
        diagnostics,
    )?;

    let mut prev_term: Option<&str> = None;
    for (t_idx, term_pair) in archived.terms.iter().enumerate() {
        let term = read_arena_str(arena, term_pair.0.to_native(), term_pair.1.to_native())?;
        if term.is_empty() {
            return invalid!(SnapshotValidationError::InvalidPostings(
                diagnostics.text(format_args!("{}", "empty term"))?,
            ));
        }
        if !(MIN_INDEX_TERM_BYTES..=MAX_INDEX_TERM_BYTES).contains(&term.len()) {
            return invalid!(SnapshotValidationError::InvalidPostings(diagnostics.text(format_args!(
                "term '{term}' byte length {} outside [{MIN_INDEX_TERM_BYTES}, {MAX_INDEX_TERM_BYTES}]",
                term.len()
            ))?));
        }
        if let Some(pt) = prev_term {
            if term <= pt {
                return invalid!(SnapshotValidationError::InvalidPostings(diagnostics.text(format_args!(
                    "unsorted or duplicate term '{term}' at {t_idx}"
                ))?));
            }
        }
        prev_term = Some(term);

        let idf_q16 = archived.term_idf_q16[t_idx].to_native();
        if idf_q16 > MAX_TERM_IDF_Q16 {
            return invalid!(SnapshotValidationError::InvalidPostings(diagnostics.text(format_args!(
                "term_idf_q16[{t_idx}]={idf_q16} > {MAX_TERM_IDF_Q16}"
            ))?));
        }

        let ps = archived.posting_offsets[t_idx].to_native() as usize;
        let pe = archived.posting_offsets[t_idx + 1].to_native() as usize;
        if ps == pe {
            return invalid!(SnapshotValidationError::InvalidPostings(diagnostics.text(format_args!(
                "term '{term}' at index {t_idx} has zero postings"
            ))?));
        }
        let mut prev_fid: Option<u32> = None;
        for pidx in ps..pe {
            let fid = archived.posting_file_ids[pidx].to_native();
            if (fid as usize) >= file_count {
                return invalid!(SnapshotValidationError::InvalidPostings(diagnostics.text(format_args!(
                    "posting file_id {fid} >= file_count {file_count}"
                ))?));
            }
            if !file_has_module_node[fid as usize] {
                return invalid!(SnapshotValidationError::InvalidPostings(diagnostics.text(format_args!(
                    "posting file_id {fid} has no valid module node"
                ))?));
            }
            if let Some(pf) = prev_fid {
                if fid <= pf {
                    return invalid!(SnapshotValidationError::DuplicatePostingFileId {
                        term_idx: t_idx,
                        file_id: fid,
                    });
                }
            }
            prev_fid = Some(fid);
            let score = archived.posting_scores_q16[pidx].to_native();
            if score > MAX_POSTING_SCORE_Q16 {
                return invalid!(SnapshotValidationError::PostingScoreOutOfRange { index: pidx, score });
            }
        }
    }

    Ok((hdr, archived))
}

/// Shared query helpers over a validated `&ArchivedCsrGraphSnapshot` (reused by `OwnedCsrView` and `MmapCsrView`).
pub(crate) const OWNED_GENERATION_ID_CAPACITY: usize = 24;

pub(crate) fn archived_source_revision(hdr: &IndexHeader) -> Option<String> {
    if hdr.git_oid_len == 0 {
        None
    } else {
        Some(hex::encode(&hdr.git_head_oid[..hdr.git_oid_len as usize]))
    }
}

pub(crate) fn archived_arena_str(
    archived: &ArchivedCsrGraphSnapshot,
    off: u32,
    len: u16,
) -> &str {
    let start = off as usize;
    let end = start + (len as usize);
    std::str::from_utf8(&archived.string_arena[start..end]).unwrap_or("")
}

pub(crate) fn archived_node_ref(
    archived: &ArchivedCsrGraphSnapshot,
    nid: u32,
) -> GraphNodeRef {
    let n = &archived.nodes[nid as usize];
    let ck = archived_arena_str(
        archived,
        n.canonical_key_off.to_native(),
        n.canonical_key_len.to_native(),
    );
    let kind = SymbolKey::from_canonical_string(ck)
        .map(|s| s.kind)
        .unwrap_or_else(|| "unknown".to_string());
    let name = archived_arena_str(archived, n.label_off.to_native(), n.label_len.to_native())
        .to_string();
    GraphNodeRef {
        id: NodeId(nid),
        file_id: FileId(n.file_id.to_native()),
        canonical_key: ck.to_string(),
        name,
        kind,
        start_line: n.start_line.to_native(),
        end_line: n.end_line.to_native(),
    }
}

pub(crate) fn archived_find_file_id(
    archived: &ArchivedCsrGraphSnapshot,
    rel_path: &str,
) -> Option<usize> {
    archived
        .files
        .binary_search_by(|f| {
            let p = archived_arena_str(archived, f.path_off.to_native(), f.path_len.to_native());
            p.cmp(rel_path)
        })
        .ok()
}

pub(crate) fn archived_lookup_symbol(
    archived: &ArchivedCsrGraphSnapshot,
    canonical_key: &str,
) -> Option<GraphNodeRef> {
    let (file_part, _) = canonical_key.split_once("::")?;
    let fid = archived_find_file_id(archived, file_part)?;
    let f = &archived.files[fid];
    let ns = f.node_range.0.to_native() as usize;
    let ne = f.node_range.1.to_native() as usize;
    let rel_idx = archived.nodes[ns..ne]
        .binary_search_by(|n| {
            let ck = archived_arena_str(
                archived,
                n.canonical_key_off.to_native(),
                n.canonical_key_len.to_native(),
            );
            ck.cmp(canonical_key)
        })
        .ok()?;
    Some(archived_node_ref(archived, (ns + rel_idx) as u32))
}

pub(crate) fn archived_symbols_in_file(
    archived: &ArchivedCsrGraphSnapshot,
    rel_path: &str,
) -> Vec<GraphNodeRef> {
    let Some(fid) = archived_find_file_id(archived, rel_path) else {
        return Vec::new();
    };
    let f = &archived.files[fid];
    let ns = f.node_range.0.to_native();
    let ne = f.node_range.1.to_native();
    (ns..ne)
        .map(|nid| archived_node_ref(archived, nid))
        .collect()
}

fn canonical_key_is_module_kind(raw: &str) -> bool {
    let trimmed = raw.trim();
    let Some((rel_path, rest)) = trimmed.split_once("::") else {
        return false;
    };
    if rel_path.is_empty()
        || rel_path.chars().any(char::is_control)
        || rest.contains("::")
    {
        return false;
    }
    let mut hash_parts = rest.split('#');
    let Some(sym_part) = hash_parts.next() else {
        return false;
    };
    let Some(kind) = hash_parts.next() else {
        return false;
    };
    let sig_hash_opt = hash_parts.next();
    if hash_parts.next().is_some()
        || sym_part.is_empty()
        || kind.is_empty()
        || sym_part.chars().any(char::is_whitespace)
        || kind.chars().any(char::is_whitespace)
    {
        return false;
    }
    if let Some(sh) = sig_hash_opt {
        if sh.is_empty() || sh.chars().any(char::is_whitespace) {
            return false;
        }
    }
    kind == "module"
}

pub(crate) fn archived_file_id(
    archived: &ArchivedCsrGraphSnapshot,
    rel_path: &str,
) -> Option<FileId> {
    archived_find_file_id(archived, rel_path).map(|fid| FileId(fid as u32))
}

pub(crate) fn archived_representative_symbol_in_file(
    archived: &ArchivedCsrGraphSnapshot,
    rel_path: &str,
) -> Option<GraphNodeRef> {
    let fid = archived_find_file_id(archived, rel_path)?;
    let f = &archived.files[fid];
    let ns = f.node_range.0.to_native();
    let ne = f.node_range.1.to_native();
    for nid in ns..ne {
        let n = &archived.nodes[nid as usize];
        let ck = archived_arena_str(
            archived,
            n.canonical_key_off.to_native(),
            n.canonical_key_len.to_native(),
        );
        if !canonical_key_is_module_kind(ck) {
            return Some(archived_node_ref(archived, nid));
        }
    }
    None
}

pub(crate) fn archived_outgoing_edges(
    archived: &ArchivedCsrGraphSnapshot,
    node: NodeId,
) -> Vec<GraphEdgeRef> {
    let idx = node.0 as usize;
    if idx >= archived.nodes.len() {
        return Vec::new();
    }
    let s = archived.out_offsets[idx].to_native() as usize;
    let e = archived.out_offsets[idx + 1].to_native() as usize;
    archived.out_edges[s..e]
        .iter()
        .map(|edge| GraphEdgeRef {
            src: node,
            dst: NodeId(edge.target_node.to_native()),
            relation: u8_to_relation(edge.relation as u8),
            confidence: u8_to_confidence(edge.confidence as u8),
        })
        .collect()
}

pub(crate) fn archived_incoming_edges(
    archived: &ArchivedCsrGraphSnapshot,
    node: NodeId,
) -> Vec<GraphEdgeRef> {
    let idx = node.0 as usize;
    if idx >= archived.nodes.len() {
        return Vec::new();
    }
    let s = archived.in_offsets[idx].to_native() as usize;
    let e = archived.in_offsets[idx + 1].to_native() as usize;
    archived.in_edges[s..e]
        .iter()
        .map(|edge| GraphEdgeRef {
            src: NodeId(edge.target_node.to_native()),
            dst: node,
            relation: u8_to_relation(edge.relation as u8),
            confidence: u8_to_confidence(edge.confidence as u8),
        })
        .collect()
}

pub(crate) fn archived_outgoing_compact_edges(
    archived: &ArchivedCsrGraphSnapshot,
    node: NodeId,
) -> Vec<CompactEdge> {
    let idx = node.0 as usize;
    if idx >= archived.nodes.len() {
        return Vec::new();
    }
    let s = archived.out_offsets[idx].to_native() as usize;
    let e = archived.out_offsets[idx + 1].to_native() as usize;
    archived.out_edges[s..e]
        .iter()
        .map(|edge| CompactEdge {
            target_node: edge.target_node.to_native(),
            relation: u8_to_relation(edge.relation as u8),
            confidence: u8_to_confidence(edge.confidence as u8),
            source_line: edge.source_line.to_native(),
        })
        .collect()
}

pub(crate) fn archived_incoming_compact_edges(
    archived: &ArchivedCsrGraphSnapshot,
    node: NodeId,
) -> Vec<CompactEdge> {
    let idx = node.0 as usize;
    if idx >= archived.nodes.len() {
        return Vec::new();
    }
    let s = archived.in_offsets[idx].to_native() as usize;
    let e = archived.in_offsets[idx + 1].to_native() as usize;
    archived.in_edges[s..e]
        .iter()
        .map(|edge| CompactEdge {
            target_node: edge.target_node.to_native(),
            relation: u8_to_relation(edge.relation as u8),
            confidence: u8_to_confidence(edge.confidence as u8),
            source_line: edge.source_line.to_native(),
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn archived_edges_bounded_excluding<F>(
    archived: &ArchivedCsrGraphSnapshot,
    node: NodeId,
    direction: EdgeDirection,
    budgets: &BoundedEdgeQueryBudgets,
    aggregate: &mut AggregateImpactBudgetState,
    excluded_fids: &[bool],
    is_partial_dirty_overlay: bool,
    encode_id: F,
) -> BoundedEdgesResult
where
    F: Fn(u32) -> u32,
{
    let idx = node.0 as usize;
    if idx >= archived.nodes.len() {
        return BoundedEdgesResult {
            capability_support: CapabilitySupport::Supported,
            edges: Vec::new(),
            raw_records_inspected: 0,
            unique_edges_observed_before_limit: 0,
            truncated_by_raw_budget: false,
            truncated_by_edge_limit: false,
            ordering_scope: OrderingScope::CompleteObservedOrder,
            completeness_status: if is_partial_dirty_overlay {
                ImpactCompletenessStatus::PartialDirtyTopology
            } else {
                ImpactCompletenessStatus::ObservedRelationsCompleteInSupportedView
            },
            shadowed_records_filtered: 0,
        };
    }

    let raw_slice = match direction {
        EdgeDirection::Outgoing => {
            let s = archived.out_offsets[idx].to_native() as usize;
            let e = archived.out_offsets[idx + 1].to_native() as usize;
            &archived.out_edges[s..e]
        }
        EdgeDirection::Incoming => {
            let s = archived.in_offsets[idx].to_native() as usize;
            let e = archived.in_offsets[idx + 1].to_native() as usize;
            &archived.in_edges[s..e]
        }
    };

    if raw_slice.is_empty() {
        return BoundedEdgesResult {
            capability_support: CapabilitySupport::Supported,
            edges: Vec::new(),
            raw_records_inspected: 0,
            unique_edges_observed_before_limit: 0,
            truncated_by_raw_budget: false,
            truncated_by_edge_limit: false,
            ordering_scope: OrderingScope::CompleteObservedOrder,
            completeness_status: if is_partial_dirty_overlay {
                ImpactCompletenessStatus::PartialDirtyTopology
            } else {
                ImpactCompletenessStatus::ObservedRelationsCompleteInSupportedView
            },
            shadowed_records_filtered: 0,
        };
    }

    let eff_raw_cap = budgets
        .max_raw_edge_records_inspected
        .min(aggregate.remaining());
    if eff_raw_cap == 0 || budgets.max_edges_returned == 0 {
        let truncated_by_raw = eff_raw_cap == 0;
        let truncated_by_edge = !truncated_by_raw && budgets.max_edges_returned == 0;
        return BoundedEdgesResult {
            capability_support: CapabilitySupport::Supported,
            edges: Vec::new(),
            raw_records_inspected: 0,
            unique_edges_observed_before_limit: 0,
            truncated_by_raw_budget: truncated_by_raw,
            truncated_by_edge_limit: truncated_by_edge,
            ordering_scope: OrderingScope::BoundedObservedSubsetOnly,
            completeness_status: if is_partial_dirty_overlay {
                ImpactCompletenessStatus::PartialDirtyAndBudgetLimited
            } else {
                ImpactCompletenessStatus::BudgetLimitedEnumeration
            },
            shadowed_records_filtered: 0,
        };
    }

    let mut raw_inspected = 0usize;
    let mut shadowed_records_filtered = 0usize;
    let mut dedup: BTreeMap<(u32, RelationKind, Confidence), (u32, usize)> = BTreeMap::new();

    for edge in raw_slice.iter().take(eff_raw_cap) {
        raw_inspected += 1;
        aggregate.consume(1);
        let peer_raw = edge.target_node.to_native();
        let peer_fid = archived
            .nodes
            .get(peer_raw as usize)
            .map(|n| n.file_id.to_native() as usize);
        let is_shadowed = peer_fid.is_none_or(|fid| excluded_fids.get(fid).copied().unwrap_or(false));
        if is_shadowed {
            shadowed_records_filtered += 1;
            continue;
        }
        let rel = u8_to_relation(edge.relation as u8);
        let conf = u8_to_confidence(edge.confidence as u8);
        let sline = edge.source_line.to_native();
        dedup
            .entry((peer_raw, rel, conf))
            .and_modify(|(best_line, cnt)| {
                *best_line = (*best_line).min(sline);
                *cnt = cnt.saturating_add(1);
            })
            .or_insert((sline, 1));
    }

    let truncated_by_raw_budget = raw_slice.len() > eff_raw_cap;
    let mut entries: Vec<(u32, RelationKind, Confidence, u32, usize)> = dedup
        .into_iter()
        .map(|((peer_raw, rel, conf), (sline, cnt))| (peer_raw, rel, conf, sline, cnt))
        .collect();

    entries.sort_by(|a, b| {
        let a_ck = archived_arena_str(
            archived,
            archived.nodes[a.0 as usize].canonical_key_off.to_native(),
            archived.nodes[a.0 as usize].canonical_key_len.to_native(),
        );
        let b_ck = archived_arena_str(
            archived,
            archived.nodes[b.0 as usize].canonical_key_off.to_native(),
            archived.nodes[b.0 as usize].canonical_key_len.to_native(),
        );
        a.2.cmp(&b.2)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a_ck.cmp(b_ck))
            .then_with(|| a.3.cmp(&b.3))
            .then_with(|| a.0.cmp(&b.0))
    });

    let unique_edges_observed_before_limit = entries.len();
    let truncated_by_edge_limit = unique_edges_observed_before_limit > budgets.max_edges_returned;
    if truncated_by_edge_limit {
        entries.truncate(budgets.max_edges_returned);
    }

    let encoded_node = NodeId(encode_id(node.0));
    let edges = entries
        .into_iter()
        .map(|(peer_raw, rel, conf, sline, cnt)| {
            let encoded_peer = NodeId(encode_id(peer_raw));
            let (src, dst) = match direction {
                EdgeDirection::Outgoing => (encoded_node, encoded_peer),
                EdgeDirection::Incoming => (encoded_peer, encoded_node),
            };
            BoundedEdgeEntry {
                src,
                dst,
                relation: rel,
                confidence: conf,
                source_line: sline,
                site_count: cnt,
            }
        })
        .collect();

    let ordering_scope = if truncated_by_raw_budget {
        OrderingScope::BoundedObservedSubsetOnly
    } else {
        OrderingScope::CompleteObservedOrder
    };
    let any_truncated = truncated_by_raw_budget || truncated_by_edge_limit;
    let completeness_status = match (is_partial_dirty_overlay, any_truncated) {
        (true, true) => ImpactCompletenessStatus::PartialDirtyAndBudgetLimited,
        (false, true) => ImpactCompletenessStatus::BudgetLimitedEnumeration,
        (true, false) => ImpactCompletenessStatus::PartialDirtyTopology,
        (false, false) => ImpactCompletenessStatus::ObservedRelationsCompleteInSupportedView,
    };

    BoundedEdgesResult {
        capability_support: CapabilitySupport::Supported,
        edges,
        raw_records_inspected: raw_inspected,
        unique_edges_observed_before_limit,
        truncated_by_raw_budget,
        truncated_by_edge_limit,
        ordering_scope,
        completeness_status,
        shadowed_records_filtered,
    }
}

pub(crate) fn archived_symbols_in_file_bounded<F>(
    archived: &ArchivedCsrGraphSnapshot,
    rel_path: &str,
    max_symbols: usize,
    encode_id: F,
) -> BoundedSymbolsResult
where
    F: Fn(u32) -> u32,
{
    let Some(fid) = archived_find_file_id(archived, rel_path) else {
        return BoundedSymbolsResult {
            capability_support: CapabilitySupport::Supported,
            symbols: Vec::new(),
            total_symbols_in_file: Some(0),
            truncated: false,
        };
    };
    let f = &archived.files[fid];
    let ns = f.node_range.0.to_native();
    let ne = f.node_range.1.to_native();
    let total = ne.saturating_sub(ns) as usize;
    let take_n = total.min(max_symbols);
    let symbols = (ns..ns.saturating_add(take_n as u32))
        .map(|nid| {
            let mut r = archived_node_ref(archived, nid);
            r.id = NodeId(encode_id(r.id.0));
            r.file_id = FileId(encode_id(r.file_id.0));
            r
        })
        .collect();
    BoundedSymbolsResult {
        capability_support: CapabilitySupport::Supported,
        symbols,
        total_symbols_in_file: Some(total),
        truncated: total > max_symbols,
    }
}

pub(crate) fn archived_search_terms(
    archived: &ArchivedCsrGraphSnapshot,
    terms: &[String],
    limit: usize,
) -> Vec<SearchHit> {
    archived_search_terms_excluding(archived, terms, limit, &[])
}

pub(crate) fn archived_search_terms_excluding(
    archived: &ArchivedCsrGraphSnapshot,
    terms: &[String],
    limit: usize,
    excluded_fids: &[bool],
) -> Vec<SearchHit> {
    if terms.is_empty() || limit == 0 || archived.terms.is_empty() {
        return Vec::new();
    }
    let unique_terms: BTreeSet<&str> = terms.iter().map(String::as_str).collect();
    // Intermediate `file_scores` scales up to min(matching_unshadowed_files, archived.files.len());
    // `BasePlusDeltaView` enforces `HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY` at admission (S03).
    let mut file_scores: BTreeMap<u32, f64> = BTreeMap::new();
    for qt in unique_terms {
        let Ok(t_idx) = archived.terms.binary_search_by(|pair| {
            let t = archived_arena_str(archived, pair.0.to_native(), pair.1.to_native());
            t.cmp(qt)
        }) else {
            continue;
        };
        let idf = archived.term_idf_q16[t_idx].to_native() as f64 / 65536.0;
        let ps = archived.posting_offsets[t_idx].to_native() as usize;
        let pe = archived.posting_offsets[t_idx + 1].to_native() as usize;
        for pidx in ps..pe {
            let fid = archived.posting_file_ids[pidx].to_native();
            if excluded_fids.get(fid as usize).copied().unwrap_or(false) {
                continue;
            }
            let tf_score = archived.posting_scores_q16[pidx].to_native() as f64 / 4095.0;
            *file_scores.entry(fid).or_insert(0.0) += idf * tf_score;
        }
    }

    #[derive(Clone, Copy)]
    struct TopHit {
        node_id: NodeId,
        score: f64,
    }
    impl PartialEq for TopHit {
        fn eq(&self, other: &Self) -> bool {
            self.node_id == other.node_id && self.score.to_bits() == other.score.to_bits()
        }
    }
    impl Eq for TopHit {}
    impl Ord for TopHit {
        fn cmp(&self, other: &Self) -> std::cmp::Ordering {
            other
                .score
                .total_cmp(&self.score)
                .then_with(|| self.node_id.0.cmp(&other.node_id.0))
        }
    }
    impl PartialOrd for TopHit {
        fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
            Some(self.cmp(other))
        }
    }

    let eff_limit = limit.min(file_scores.len().max(1));
    let mut heap: BinaryHeap<TopHit> = BinaryHeap::new();
    for (fid, score) in file_scores {
        let f = &archived.files[fid as usize];
        let ns = f.node_range.0.to_native();
        let ne = f.node_range.1.to_native();
        if ns == ne {
            continue;
        }
        if let Some(target_nid) = (ns..ne).find(|&nid| archived.nodes[nid as usize].is_file_node) {
            let cand = TopHit {
                node_id: NodeId(target_nid),
                score,
            };
            if heap.len() < eff_limit {
                heap.push(cand);
            } else if let Some(&worst) = heap.peek() {
                if cand < worst {
                    heap.pop();
                    heap.push(cand);
                }
            }
        }
    }

    heap.into_sorted_vec()
        .into_iter()
        .map(|h| SearchHit {
            node_id: h.node_id,
            score: h.score as f32,
        })
        .collect()
}

pub(crate) type ArchivedScopedSearchResult = (Vec<(SearchHit, FileId, String)>, usize);

/// Partitioned scoped lexical search (`ER-L3-02`) filtering shadowed/out-of-scope files pre-selection
/// and failing closed on non-finite or negative posting/file scores.
pub(crate) fn archived_search_terms_excluding_scoped(
    archived: &ArchivedCsrGraphSnapshot,
    terms: &[String],
    limit: usize,
    excluded_fids: &[bool],
    scope_prefix: Option<&str>,
    partition: LexicalPartition,
) -> Result<ArchivedScopedSearchResult, PartitionedSearchError> {
    let scope = scope_prefix.filter(|s| !s.is_empty());
    if terms.is_empty() || limit == 0 || archived.terms.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let unique_terms: BTreeSet<&str> = terms.iter().map(String::as_str).collect();
    let mut file_scores: BTreeMap<u32, f64> = BTreeMap::new();
    for qt in unique_terms {
        let Ok(t_idx) = archived.terms.binary_search_by(|pair| {
            let t = archived_arena_str(archived, pair.0.to_native(), pair.1.to_native());
            t.cmp(qt)
        }) else {
            continue;
        };
        let idf = archived.term_idf_q16[t_idx].to_native() as f64 / 65536.0;
        let ps = archived.posting_offsets[t_idx].to_native() as usize;
        let pe = archived.posting_offsets[t_idx + 1].to_native() as usize;
        for pidx in ps..pe {
            let fid = archived.posting_file_ids[pidx].to_native();
            if excluded_fids.get(fid as usize).copied().unwrap_or(false) {
                continue;
            }
            let f = &archived.files[fid as usize];
            let rp = archived_arena_str(archived, f.path_off.to_native(), f.path_len.to_native());
            if let Some(pfx) = scope {
                if !rp.starts_with(pfx) {
                    continue;
                }
            }
            let tf_score = archived.posting_scores_q16[pidx].to_native() as f64 / 4095.0;
            let contrib = idf * tf_score;
            if !contrib.is_finite() || contrib < 0.0 {
                return Err(PartitionedSearchError::InvalidLexicalScore {
                    partition,
                    rel_path: rp.to_string(),
                    bits: (contrib as f32).to_bits(),
                });
            }
            *file_scores.entry(fid).or_insert(0.0) += contrib;
        }
    }

    struct TopScopedHit<'a> {
        node_id: NodeId,
        file_id: FileId,
        rel_path: &'a str,
        score_f32: f32,
    }
    impl<'a> PartialEq for TopScopedHit<'a> {
        fn eq(&self, other: &Self) -> bool {
            self.node_id == other.node_id
                && self.file_id == other.file_id
                && self.score_f32.to_bits() == other.score_f32.to_bits()
                && self.rel_path == other.rel_path
        }
    }
    impl<'a> Eq for TopScopedHit<'a> {}
    impl<'a> Ord for TopScopedHit<'a> {
        fn cmp(&self, other: &Self) -> std::cmp::Ordering {
            other
                .score_f32
                .total_cmp(&self.score_f32)
                .then_with(|| self.rel_path.cmp(other.rel_path))
                .then_with(|| self.node_id.0.cmp(&other.node_id.0))
        }
    }
    impl<'a> PartialOrd for TopScopedHit<'a> {
        fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
            Some(self.cmp(other))
        }
    }

    let eff_limit = limit.min(file_scores.len().max(1));
    let mut heap: BinaryHeap<TopScopedHit<'_>> = BinaryHeap::new();
    let mut eligible_total = 0usize;
    for (fid, score) in file_scores {
        let f = &archived.files[fid as usize];
        let rp = archived_arena_str(archived, f.path_off.to_native(), f.path_len.to_native());
        let score_f32 = score as f32;
        if !score.is_finite() || score < 0.0 || !score_f32.is_finite() || score_f32 < 0.0 {
            return Err(PartitionedSearchError::InvalidLexicalScore {
                partition,
                rel_path: rp.to_string(),
                bits: score_f32.to_bits(),
            });
        }
        let ns = f.node_range.0.to_native();
        let ne = f.node_range.1.to_native();
        if ns == ne {
            continue;
        }
        if let Some(target_nid) = (ns..ne).find(|&nid| archived.nodes[nid as usize].is_file_node) {
            eligible_total += 1;
            let cand = TopScopedHit {
                node_id: NodeId(target_nid),
                file_id: FileId(fid),
                rel_path: rp,
                score_f32,
            };
            if heap.len() < eff_limit {
                heap.push(cand);
            } else if let Some(worst) = heap.peek() {
                if &cand < worst {
                    heap.pop();
                    heap.push(cand);
                }
            }
        }
    }

    let hits = heap
        .into_sorted_vec()
        .into_iter()
        .map(|h| {
            (
                SearchHit {
                    node_id: h.node_id,
                    score: h.score_f32,
                },
                h.file_id,
                h.rel_path.to_string(),
            )
        })
        .collect();
    Ok((hits, eligible_total))
}

pub(crate) fn archived_search_terms_partitioned_single_base(
    archived: &ArchivedCsrGraphSnapshot,
    terms: &[String],
    scope_prefix: Option<&str>,
    quota: &PartitionedSearchQuota,
) -> Result<PartitionedSearchResult, PartitionedSearchError> {
    quota.validate()?;
    if terms.is_empty() {
        return Ok(PartitionedSearchResult {
            hits: Vec::new(),
            delta_coverage: PartitionCoverage::unexecuted(
                LexicalPartition::Delta,
                quota.min_delta_quota,
            ),
            base_coverage: PartitionCoverage::unexecuted(
                LexicalPartition::Base,
                quota.min_base_quota,
            ),
            external_coverage: None,
            unverified_external: false,
            upstream_truncated: false,
            upstream_saturated_or_truncated: false,
            scope_filter_applied_post_fetch: false,
        });
    }
    if archived.files.len() > quota.max_corpus_files_scanned {
        return Err(PartitionedSearchError::CorpusBoundExceeded {
            partition: LexicalPartition::Base,
            file_count: archived.files.len(),
            limit: quota.max_corpus_files_scanned,
        });
    }
    let eff_fetch = quota.per_partition_raw_limit.min(quota.total_limit);
    if eff_fetch == 0 {
        let raw_zero = quota.per_partition_raw_limit == 0 && quota.total_limit > 0;
        let floor_lim = quota.min_base_quota > 0;
        return Ok(PartitionedSearchResult {
            hits: Vec::new(),
            delta_coverage: PartitionCoverage::unexecuted(
                LexicalPartition::Delta,
                quota.min_delta_quota,
            ),
            base_coverage: PartitionCoverage {
                partition: LexicalPartition::Base,
                executed: false,
                floor_requested: quota.min_base_quota,
                floor_satisfied: 0,
                allocated_slots: 0,
                raw_eligible_returned: 0,
                exact_eligible_total: None,
                fetch_limit: 0,
                proven_truncated_at_fetch: false,
                hit_cap_possibly_saturated: true,
                raw_fetch_limit_zero: raw_zero,
                floor_limited_by_raw_fetch: floor_lim,
                scope_filter_applied_post_fetch: false,
            },
            external_coverage: None,
            unverified_external: false,
            upstream_truncated: quota.total_limit == 0,
            upstream_saturated_or_truncated: true,
            scope_filter_applied_post_fetch: false,
        });
    }

    let (b_raw, b_eligible_total) = archived_search_terms_excluding_scoped(
        archived,
        terms,
        eff_fetch,
        &[],
        scope_prefix,
        LexicalPartition::Base,
    )?;
    let b_cand: Vec<ScopedSearchHitItem> = b_raw
        .into_iter()
        .map(|(h, fid, rp)| (h, Some(fid), rp))
        .collect();
    allocate_two_way_partition_hits(TwoWayPartitionAllocInput {
        d_cand: Vec::new(),
        b_cand,
        d_eligible_total: Some(0),
        b_eligible_total: Some(b_eligible_total),
        d_executed: false,
        b_executed: true,
        scope_post_fetch: false,
        quota,
        eff_fetch,
        terms_empty: false,
    })
}

#[derive(Clone, Copy)]
struct PendingBorrowedSymbol<'a> {
    node_id: NodeId,
    canonical_key: &'a str,
    name: &'a str,
    kind: &'a str,
    start_line: u32,
    end_line: u32,
}

fn borrowed_symbol_kind(raw: &str) -> &str {
    let trimmed = raw.trim();
    let Some((rel_path, rest)) = trimmed.split_once("::") else {
        return "unknown";
    };
    if rel_path.is_empty()
        || rel_path.chars().any(char::is_control)
        || rest.contains("::")
    {
        return "unknown";
    }
    let mut hash_parts = rest.split('#');
    let Some(sym_part) = hash_parts.next() else {
        return "unknown";
    };
    let Some(kind) = hash_parts.next() else {
        return "unknown";
    };
    let sig_hash_opt = hash_parts.next();
    if hash_parts.next().is_some()
        || sym_part.is_empty()
        || kind.is_empty()
        || sym_part.chars().any(char::is_whitespace)
        || kind.chars().any(char::is_whitespace)
    {
        return "unknown";
    }
    if let Some(sh) = sig_hash_opt {
        if sh.is_empty() || sh.chars().any(char::is_whitespace) {
            return "unknown";
        }
    }
    if !sym_part.split('.').all(|seg| !seg.is_empty()) {
        return "unknown";
    }
    kind
}

fn pending_docstring_hit_bytes(
    rel_path: &str,
    matched_term_indices: &BTreeSet<usize>,
    query_terms: &[String],
    matched_symbols: &[PendingBorrowedSymbol<'_>],
) -> usize {
    let term_bytes: usize = matched_term_indices
        .iter()
        .map(|&idx| 16 + query_terms[idx].len())
        .sum();
    let sym_bytes: usize = matched_symbols
        .iter()
        .map(|s| 48 + s.canonical_key.len() + s.name.len() + s.kind.len())
        .sum();
    96 + rel_path.len() + term_bytes + sym_bytes
}

#[derive(Clone, Eq, PartialEq)]
struct BoundedDocstringHit {
    hit: DocstringSearchHit,
    bytes: usize,
}

impl Ord for BoundedDocstringHit {
    /// Max-heap ordering puts the WORST candidate at `.peek()` for eviction:
    /// lowest `matched_term_count`, then lowest `matched_node_count`, then greatest `rel_path`.
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        other
            .hit
            .matched_term_count
            .cmp(&self.hit.matched_term_count)
            .then_with(|| other.hit.matched_node_count.cmp(&self.hit.matched_node_count))
            .then_with(|| self.hit.rel_path.cmp(&other.hit.rel_path))
    }
}

impl PartialOrd for BoundedDocstringHit {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

pub(crate) struct DocstringScanState {
    limits: DocstringSearchLimits,
    query_terms: Vec<String>,
    nodes_inspected: usize,
    non_empty_docstrings_inspected: usize,
    docstring_bytes_inspected: usize,
    per_node_truncations: usize,
    raw_matches_observed: usize,
    matching_files_observed: usize,
    retained_bytes: usize,
    heap: BinaryHeap<BoundedDocstringHit>,
    stopped_by_scan_limit: Option<DocstringLimitHit>,
    saw_per_node_limit: Option<DocstringLimitHit>,
}

impl DocstringScanState {
    pub(crate) fn new(limits: DocstringSearchLimits, query_terms: BTreeSet<String>) -> Self {
        Self {
            limits,
            query_terms: query_terms.into_iter().collect(),
            nodes_inspected: 0,
            non_empty_docstrings_inspected: 0,
            docstring_bytes_inspected: 0,
            per_node_truncations: 0,
            raw_matches_observed: 0,
            matching_files_observed: 0,
            retained_bytes: 0,
            heap: BinaryHeap::new(),
            stopped_by_scan_limit: None,
            saw_per_node_limit: None,
        }
    }

    pub(crate) fn stopped(&self) -> bool {
        self.stopped_by_scan_limit.is_some()
    }

    fn is_better_than_worst(
        worst: &BoundedDocstringHit,
        matched_term_count: usize,
        matched_node_count: usize,
        rel_path: &str,
    ) -> bool {
        worst
            .hit
            .matched_term_count
            .cmp(&matched_term_count)
            .then_with(|| worst.hit.matched_node_count.cmp(&matched_node_count))
            .then_with(|| rel_path.cmp(&worst.hit.rel_path))
            == std::cmp::Ordering::Less
    }

    #[allow(clippy::too_many_arguments)]
    fn admit_borrowed_file_hit(
        &mut self,
        file_id: FileId,
        rel_path: &str,
        partition: DocstringPartition,
        matched_term_indices: &BTreeSet<usize>,
        matched_node_count: usize,
        matched_symbols: &mut [PendingBorrowedSymbol<'_>],
    ) -> Result<(), DocstringSearchError> {
        // RC-L3-CAND-02: compute borrowed pending hit charge and enforce simultaneous retention
        // alongside existing heap contents BEFORE any eviction check or owned materialization.
        let pending_bytes = pending_docstring_hit_bytes(
            rel_path,
            matched_term_indices,
            &self.query_terms,
            matched_symbols,
        );
        let simultaneous = self.retained_bytes.saturating_add(pending_bytes);
        if simultaneous > self.limits.max_intermediate_retained_bytes {
            return Err(DocstringSearchError::BudgetExceeded {
                resource: "max_intermediate_retained_bytes",
                actual: simultaneous,
                limit: self.limits.max_intermediate_retained_bytes,
            });
        }

        self.matching_files_observed += 1;
        let cap = self.limits.max_file_candidates;
        if cap == 0 {
            return Ok(());
        }

        let need_replace = if self.heap.len() < cap {
            false
        } else if let Some(worst) = self.heap.peek() {
            if !Self::is_better_than_worst(
                worst,
                matched_term_indices.len(),
                matched_node_count,
                rel_path,
            ) {
                return Ok(());
            }
            true
        } else {
            return Ok(());
        };

        matched_symbols.sort_by(|a, b| a.canonical_key.cmp(b.canonical_key));
        let owned_symbols = matched_symbols
            .iter()
            .map(|s| DocstringMatchedSymbol {
                node_id: s.node_id,
                canonical_key: s.canonical_key.to_string(),
                name: s.name.to_string(),
                kind: s.kind.to_string(),
                start_line: s.start_line,
                end_line: s.end_line,
            })
            .collect();
        let owned_terms = matched_term_indices
            .iter()
            .map(|&idx| self.query_terms[idx].clone())
            .collect();
        let hit = DocstringSearchHit {
            file_id,
            rel_path: rel_path.to_string(),
            partition,
            matched_term_count: matched_term_indices.len(),
            matched_node_count,
            matched_terms: owned_terms,
            matched_symbols: owned_symbols,
        };
        let bytes = docstring_hit_estimated_bytes(&hit);
        debug_assert_eq!(bytes, pending_bytes);

        if need_replace {
            let popped = self.heap.pop().expect("non-empty heap");
            self.retained_bytes = self
                .retained_bytes
                .saturating_sub(popped.bytes)
                .saturating_add(bytes);
        } else {
            self.retained_bytes = self.retained_bytes.saturating_add(bytes);
        }
        self.heap.push(BoundedDocstringHit { hit, bytes });
        Ok(())
    }

    pub(crate) fn scan_partition<FE>(
        &mut self,
        archived: &ArchivedCsrGraphSnapshot,
        excluded_fids: &[bool],
        scope_prefix: Option<&str>,
        partition: DocstringPartition,
        encode_id: FE,
    ) -> Result<(), DocstringSearchError>
    where
        FE: Fn(u32) -> u32,
    {
        if self.stopped() || self.query_terms.is_empty() || self.limits.max_file_candidates == 0 {
            return Ok(());
        }
        let scope = scope_prefix.filter(|s| !s.is_empty());
        let start_fid = if let Some(pfx) = scope {
            archived.files.partition_point(|f| {
                let p = archived_arena_str(archived, f.path_off.to_native(), f.path_len.to_native());
                p < pfx
            })
        } else {
            0
        };

        for (fid, f) in archived.files.iter().enumerate().skip(start_fid) {
            let rel_path =
                archived_arena_str(archived, f.path_off.to_native(), f.path_len.to_native());
            if let Some(pfx) = scope {
                if !rel_path.starts_with(pfx) {
                    break;
                }
            }
            if excluded_fids.get(fid).copied().unwrap_or(false) {
                continue;
            }

            let ns = f.node_range.0.to_native();
            let ne = f.node_range.1.to_native();
            let mut file_matched_term_indices: BTreeSet<usize> = BTreeSet::new();
            let mut file_matched_nodes = 0usize;
            let mut file_matched_symbols: Vec<PendingBorrowedSymbol<'_>> = Vec::new();

            for nid in ns..ne {
                if self.nodes_inspected >= self.limits.max_nodes_inspected {
                    self.stopped_by_scan_limit = Some(DocstringLimitHit::MaxNodesInspected);
                    break;
                }
                self.nodes_inspected += 1;

                let n = &archived.nodes[nid as usize];
                let raw_len = n.rationale_len.to_native();
                if raw_len == 0 {
                    continue;
                }
                let raw_doc = archived_arena_str(archived, n.rationale_off.to_native(), raw_len);
                if raw_doc.is_empty() {
                    continue;
                }
                let doc_slice =
                    truncate_utf8_max_bytes(raw_doc, self.limits.max_bytes_per_node_docstring);
                let slice_len = doc_slice.len();
                let next_total_bytes = self.docstring_bytes_inspected.saturating_add(slice_len);
                if (self.limits.max_docstring_bytes_inspected == 0 && slice_len > 0)
                    || next_total_bytes > self.limits.max_docstring_bytes_inspected
                {
                    self.stopped_by_scan_limit =
                        Some(DocstringLimitHit::MaxDocstringBytesInspected);
                    break;
                }

                let per_node_byte_trunc = raw_doc.len() > self.limits.max_bytes_per_node_docstring;
                self.non_empty_docstrings_inspected += 1;
                self.docstring_bytes_inspected = next_total_bytes;

                let mut node_term_indices: BTreeSet<usize> = BTreeSet::new();
                let query_terms_slice = &self.query_terms;
                let (_, per_node_tok_trunc) = tokenize_field_streaming(
                    doc_slice,
                    self.limits.max_tokens_per_node_docstring,
                    |tok| {
                        if let Ok(idx) =
                            query_terms_slice.binary_search_by(|qt| qt.as_str().cmp(tok))
                        {
                            node_term_indices.insert(idx);
                        }
                    },
                );

                if per_node_byte_trunc {
                    self.per_node_truncations += 1;
                    self.saw_per_node_limit
                        .get_or_insert(DocstringLimitHit::MaxBytesPerNodeDocstring);
                } else if per_node_tok_trunc {
                    self.per_node_truncations += 1;
                    self.saw_per_node_limit
                        .get_or_insert(DocstringLimitHit::MaxTokensPerNodeDocstring);
                }

                if !node_term_indices.is_empty() {
                    if self.raw_matches_observed >= self.limits.max_raw_matches {
                        self.stopped_by_scan_limit = Some(DocstringLimitHit::MaxRawMatches);
                        break;
                    }
                    self.raw_matches_observed += 1;
                    file_matched_nodes += 1;
                    file_matched_term_indices.extend(node_term_indices);
                    if file_matched_symbols.len() < self.limits.max_matched_symbols_per_file {
                        let ck = archived_arena_str(
                            archived,
                            n.canonical_key_off.to_native(),
                            n.canonical_key_len.to_native(),
                        );
                        let name = archived_arena_str(
                            archived,
                            n.label_off.to_native(),
                            n.label_len.to_native(),
                        );
                        let kind = borrowed_symbol_kind(ck);
                        file_matched_symbols.push(PendingBorrowedSymbol {
                            node_id: NodeId(encode_id(nid)),
                            canonical_key: ck,
                            name,
                            kind,
                            start_line: n.start_line.to_native(),
                            end_line: n.end_line.to_native(),
                        });
                    }
                }
            }

            if file_matched_nodes > 0 {
                self.admit_borrowed_file_hit(
                    FileId(encode_id(fid as u32)),
                    rel_path,
                    partition,
                    &file_matched_term_indices,
                    file_matched_nodes,
                    &mut file_matched_symbols,
                )?;
            }

            if self.stopped() {
                break;
            }
        }
        Ok(())
    }

    pub(crate) fn finalize(self) -> Result<DocstringSearchResult, DocstringSearchError> {
        let mut hits: Vec<DocstringSearchHit> = self.heap.into_iter().map(|b| b.hit).collect();
        hits.sort_by(|a, b| {
            b.matched_term_count
                .cmp(&a.matched_term_count)
                .then_with(|| b.matched_node_count.cmp(&a.matched_node_count))
                .then_with(|| a.rel_path.cmp(&b.rel_path))
        });

        let estimated_returned_bytes: usize =
            hits.iter().map(docstring_hit_estimated_bytes).sum();
        if estimated_returned_bytes > self.limits.max_returned_evidence_bytes {
            return Err(DocstringSearchError::BudgetExceeded {
                resource: "max_returned_evidence_bytes",
                actual: estimated_returned_bytes,
                limit: self.limits.max_returned_evidence_bytes,
            });
        }

        let truncated_file_candidates = self.matching_files_observed.saturating_sub(hits.len());
        let (status, limit_hit) = if let Some(lim) = self.stopped_by_scan_limit {
            (DocstringScanStatus::BudgetLimited, Some(lim))
        } else if truncated_file_candidates > 0 {
            (
                DocstringScanStatus::BudgetLimited,
                Some(DocstringLimitHit::MaxFileCandidates),
            )
        } else if let Some(lim) = self.saw_per_node_limit {
            (DocstringScanStatus::BudgetLimited, Some(lim))
        } else if (self.limits.max_raw_matches > 0
            && self.raw_matches_observed == self.limits.max_raw_matches)
            || (self.limits.max_file_candidates > 0
                && self.matching_files_observed == self.limits.max_file_candidates)
        {
            (DocstringScanStatus::PossiblySaturated, None)
        } else {
            (DocstringScanStatus::CompleteScan, None)
        };

        Ok(DocstringSearchResult {
            capability_support: CapabilitySupport::Supported,
            status,
            hits,
            limit_hit,
            nodes_inspected: self.nodes_inspected,
            non_empty_docstrings_inspected: self.non_empty_docstrings_inspected,
            docstring_bytes_inspected: self.docstring_bytes_inspected,
            per_node_truncations: self.per_node_truncations,
            raw_matches_observed: self.raw_matches_observed,
            matching_files_observed: self.matching_files_observed,
            truncated_file_candidates,
            estimated_returned_bytes,
        })
    }
}

pub(crate) fn archived_search_stored_docstrings_single_base(
    archived: &ArchivedCsrGraphSnapshot,
    terms: &[String],
    scope_prefix: Option<&str>,
    limits: &DocstringSearchLimits,
) -> Result<DocstringSearchResult, DocstringSearchError> {
    let query_terms = normalize_docstring_query_terms(terms, scope_prefix, limits)?;
    if query_terms.is_empty() {
        return Ok(DocstringSearchResult {
            capability_support: CapabilitySupport::Supported,
            status: DocstringScanStatus::CompleteScan,
            hits: Vec::new(),
            limit_hit: None,
            nodes_inspected: 0,
            non_empty_docstrings_inspected: 0,
            docstring_bytes_inspected: 0,
            per_node_truncations: 0,
            raw_matches_observed: 0,
            matching_files_observed: 0,
            truncated_file_candidates: 0,
            estimated_returned_bytes: 0,
        });
    }
    if limits.max_file_candidates == 0 {
        return Ok(DocstringSearchResult {
            capability_support: CapabilitySupport::Supported,
            status: DocstringScanStatus::BudgetLimited,
            hits: Vec::new(),
            limit_hit: Some(DocstringLimitHit::MaxFileCandidates),
            nodes_inspected: 0,
            non_empty_docstrings_inspected: 0,
            docstring_bytes_inspected: 0,
            per_node_truncations: 0,
            raw_matches_observed: 0,
            matching_files_observed: 0,
            truncated_file_candidates: 0,
            estimated_returned_bytes: 0,
        });
    }
    let mut state = DocstringScanState::new(*limits, query_terms);
    state.scan_partition(
        archived,
        &[],
        scope_prefix,
        DocstringPartition::Base,
        |raw| raw,
    )?;
    state.finalize()
}

pub(crate) fn archived_file_capability(
    archived: &ArchivedCsrGraphSnapshot,
    rel_path: &str,
) -> Option<FileCapability> {
    let fid = archived_find_file_id(archived, rel_path)?;
    let cap = &archived.file_capabilities[fid];
    CompactFileCapability {
        language: cap.language,
        analysis_tier: cap.analysis_tier,
        parse_status: cap.parse_status,
        symbol_resolution: cap.symbol_resolution,
        call_graph: cap.call_graph,
        unresolved_references: cap.unresolved_references.to_native(),
    }
    .to_file_capability()
    .ok()
}

pub(crate) fn archived_community_names(archived: &ArchivedCsrGraphSnapshot) -> Vec<String> {
    archived
        .community_names
        .iter()
        .map(|p| archived_arena_str(archived, p.0.to_native(), p.1.to_native()).to_string())
        .collect()
}

pub(crate) fn archived_node_community_id(
    archived: &ArchivedCsrGraphSnapshot,
    node: NodeId,
) -> Option<u32> {
    archived
        .nodes
        .get(node.0 as usize)
        .map(|n| n.community_id.to_native())
}

pub(crate) fn archived_file_community_id(
    archived: &ArchivedCsrGraphSnapshot,
    rel_path: &str,
) -> Option<u32> {
    let fid = archived_find_file_id(archived, rel_path)?;
    Some(archived.files[fid].community_id.to_native())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn archived_community_peers_bounded<FE, FP>(
    archived: &ArchivedCsrGraphSnapshot,
    rel_path: &str,
    excluded_fids: &[bool],
    allow_shadowed_seed: bool,
    scope: &CommunityPeerScope,
    max_peers: usize,
    max_file_records_inspected: usize,
    encode_fid: FE,
    provenance_fn: FP,
) -> CommunityPeersResult
where
    FE: Fn(u32) -> u32,
    FP: Fn(&str) -> CommunityProvenance,
{
    let bounded_max_peers = max_peers.min(crate::HARD_MAX_COMMUNITY_PEERS_PER_SEED);
    let bounded_max_inspected =
        max_file_records_inspected.min(crate::HARD_MAX_COMMUNITY_FILE_RECORDS_INSPECTED);
    if archived.community_names.is_empty() {
        return CommunityPeersResult {
            seed_rel_path: rel_path.to_string(),
            community_id: None,
            community_name: None,
            status: CommunityPeerStatus::Unsupported,
            peers: Vec::new(),
            file_records_inspected: 0,
            truncated: false,
            truncation_reason: None,
        };
    }
    let Some(seed_fid) = archived_find_file_id(archived, rel_path) else {
        return CommunityPeersResult {
            seed_rel_path: rel_path.to_string(),
            community_id: None,
            community_name: None,
            status: CommunityPeerStatus::Unknown,
            peers: Vec::new(),
            file_records_inspected: 0,
            truncated: false,
            truncation_reason: None,
        };
    };
    if !allow_shadowed_seed && excluded_fids.get(seed_fid).copied().unwrap_or(false) {
        return CommunityPeersResult {
            seed_rel_path: rel_path.to_string(),
            community_id: None,
            community_name: None,
            status: CommunityPeerStatus::Unknown,
            peers: Vec::new(),
            file_records_inspected: 0,
            truncated: false,
            truncation_reason: None,
        };
    }
    let target_cid = archived.files[seed_fid].community_id.to_native();
    if target_cid == 0 {
        return CommunityPeersResult {
            seed_rel_path: rel_path.to_string(),
            community_id: None,
            community_name: None,
            status: CommunityPeerStatus::Unknown,
            peers: Vec::new(),
            file_records_inspected: 0,
            truncated: false,
            truncation_reason: None,
        };
    }
    let community_name = (target_cid as usize)
        .checked_sub(1)
        .and_then(|i| archived.community_names.get(i))
        .map(|p| archived_arena_str(archived, p.0.to_native(), p.1.to_native()).to_string());

    let mut peers: Vec<CommunityPeerEntry> =
        Vec::with_capacity(bounded_max_peers.min(crate::HARD_MAX_COMMUNITY_PEERS_PER_SEED));
    let mut inspected: usize = 0;
    let mut truncated = false;
    let mut truncation_reason: Option<PeerTruncationReason> = None;

    for (idx, f) in archived.files.iter().enumerate() {
        if inspected >= bounded_max_inspected {
            truncated = true;
            truncation_reason = Some(PeerTruncationReason::MaxFileRecordsInspected);
            break;
        }
        inspected += 1;
        if idx == seed_fid || excluded_fids.get(idx).copied().unwrap_or(false) {
            continue;
        }
        if f.community_id.to_native() != target_cid {
            continue;
        }
        let cand_path = archived_arena_str(archived, f.path_off.to_native(), f.path_len.to_native());
        let matches_scope = match scope {
            CommunityPeerScope::SameCommunityAll => true,
            CommunityPeerScope::SameDirectoryPrefix(pref) => cand_path.starts_with(pref.as_str()),
            CommunityPeerScope::SameLanguage(lang) => archived_file_capability(archived, cand_path)
                .is_some_and(|c| c.language.eq_ignore_ascii_case(lang)),
        };
        if !matches_scope {
            continue;
        }
        if peers.len() >= bounded_max_peers {
            truncated = true;
            truncation_reason = Some(PeerTruncationReason::MaxPeers);
            break;
        }
        peers.push(CommunityPeerEntry {
            file_id: FileId(encode_fid(idx as u32)),
            rel_path: cand_path.to_string(),
            community_id: target_cid,
            provenance: provenance_fn(cand_path),
        });
    }

    peers.sort_by(|a, b| a.rel_path.cmp(&b.rel_path).then_with(|| a.file_id.0.cmp(&b.file_id.0)));
    let status = if truncated {
        CommunityPeerStatus::Truncated
    } else if peers.is_empty() {
        CommunityPeerStatus::Empty
    } else {
        CommunityPeerStatus::Supported
    };

    CommunityPeersResult {
        seed_rel_path: rel_path.to_string(),
        community_id: Some(target_cid),
        community_name,
        status,
        peers,
        file_records_inspected: inspected,
        truncated,
        truncation_reason,
    }
}

pub(crate) fn archived_file_rationale_entries(
    archived: &ArchivedCsrGraphSnapshot,
    rel_path: &str,
) -> Vec<RationaleProvenanceEntry> {
    let Some(fid) = archived_find_file_id(archived, rel_path) else {
        return Vec::new();
    };
    let f = &archived.files[fid];
    let ns = f.node_range.0.to_native();
    let ne = f.node_range.1.to_native();
    let mut out = Vec::new();
    for nid in ns..ne {
        let Some(n) = archived.nodes.get(nid as usize) else {
            break;
        };
        let rlen = n.rationale_len.to_native();
        if rlen == 0 {
            continue;
        }
        let roff = n.rationale_off.to_native();
        let text = archived_arena_str(archived, roff, rlen);
        if text.is_empty() {
            continue;
        }
        let nr = archived_node_ref(archived, nid);
        out.push(RationaleProvenanceEntry {
            rel_path: rel_path.to_string(),
            canonical_key: nr.canonical_key,
            symbol_name: nr.name,
            symbol_kind: nr.kind,
            rationale_text: text.to_string(),
            provenance: RationaleProvenanceKind::CurrentVerifiedUnchangedContent,
            is_current: true,
        });
    }
    out
}

pub(crate) fn archived_capabilities(archived: &ArchivedCsrGraphSnapshot) -> GraphViewCapabilities {
    let communities = if archived.community_names.is_empty() {
        CapabilitySupport::Unsupported
    } else {
        CapabilitySupport::Supported
    };
    let source_revision = if archived.header.git_oid_len == 0 {
        CapabilitySupport::Unsupported
    } else {
        CapabilitySupport::Supported
    };
    GraphViewCapabilities {
        node_by_id: CapabilitySupport::Supported,
        file_enumeration: CapabilitySupport::Supported,
        short_name_lookup: CapabilitySupport::Supported,
        prefix_lookup: CapabilitySupport::Supported,
        ast_fp_prefilter: CapabilitySupport::Supported,
        unresolved_items: CapabilitySupport::Unsupported,
        communities,
        source_revision,
    }
}

pub(crate) fn archived_file_count(archived: &ArchivedCsrGraphSnapshot) -> usize {
    archived.files.len()
}

pub(crate) fn archived_file_path(
    archived: &ArchivedCsrGraphSnapshot,
    file_id: FileId,
) -> Option<String> {
    let f = archived.files.get(file_id.0 as usize)?;
    Some(archived_arena_str(archived, f.path_off.to_native(), f.path_len.to_native()).to_string())
}

pub(crate) fn archived_files(archived: &ArchivedCsrGraphSnapshot) -> Vec<String> {
    archived
        .files
        .iter()
        .map(|f| archived_arena_str(archived, f.path_off.to_native(), f.path_len.to_native()).to_string())
        .collect()
}

pub(crate) fn archived_files_with_prefix(
    archived: &ArchivedCsrGraphSnapshot,
    prefix: &str,
    limit: usize,
) -> Vec<String> {
    if limit == 0 || archived.files.is_empty() {
        return Vec::new();
    }
    let start = if prefix.is_empty() {
        0
    } else {
        archived.files.partition_point(|f| {
            let p = archived_arena_str(archived, f.path_off.to_native(), f.path_len.to_native());
            p < prefix
        })
    };
    // Bounded incremental collection: never pre-allocate from untrusted `limit` (E04).
    let mut out = Vec::new();
    for f in &archived.files[start..] {
        let p = archived_arena_str(archived, f.path_off.to_native(), f.path_len.to_native());
        if !prefix.is_empty() && !p.starts_with(prefix) {
            break;
        }
        out.push(p.to_string());
        if out.len() >= limit {
            break;
        }
    }
    out
}

pub(crate) fn archived_node_by_id(
    archived: &ArchivedCsrGraphSnapshot,
    node: NodeId,
) -> Option<GraphNodeRef> {
    let idx = node.0 as usize;
    if idx >= archived.nodes.len() {
        return None;
    }
    Some(archived_node_ref(archived, node.0))
}

pub(crate) fn archived_lookup_symbols_by_name(
    archived: &ArchivedCsrGraphSnapshot,
    name: &str,
    limit: usize,
) -> Vec<GraphNodeRef> {
    archived_lookup_symbols_by_name_excluding(archived, name, limit, &[])
}

pub(crate) fn archived_lookup_symbols_by_name_excluding(
    archived: &ArchivedCsrGraphSnapshot,
    name: &str,
    limit: usize,
    excluded_fids: &[bool],
) -> Vec<GraphNodeRef> {
    if name.is_empty() || limit == 0 || archived.nodes.is_empty() {
        return Vec::new();
    }
    // Bounded incremental collection: never pre-allocate from untrusted `limit` (E04)
    // and never materialize shadowed records (ER-L2-04).
    let mut out = Vec::new();
    for (idx, n) in archived.nodes.iter().enumerate() {
        if n.is_file_node {
            continue;
        }
        if excluded_fids
            .get(n.file_id.to_native() as usize)
            .copied()
            .unwrap_or(false)
        {
            continue;
        }
        let lbl = archived_arena_str(archived, n.label_off.to_native(), n.label_len.to_native());
        if lbl == name {
            out.push(archived_node_ref(archived, idx as u32));
            if out.len() >= limit {
                break;
            }
        }
    }
    out
}

pub(crate) fn archived_lookup_symbols_by_prefix(
    archived: &ArchivedCsrGraphSnapshot,
    prefix: &str,
    limit: usize,
) -> Vec<GraphNodeRef> {
    archived_lookup_symbols_by_prefix_excluding(archived, prefix, limit, &[])
}

pub(crate) fn archived_lookup_symbols_by_prefix_excluding(
    archived: &ArchivedCsrGraphSnapshot,
    prefix: &str,
    limit: usize,
    excluded_fids: &[bool],
) -> Vec<GraphNodeRef> {
    if prefix.is_empty() || limit == 0 || archived.nodes.is_empty() {
        return Vec::new();
    }
    // Bounded max-heap of borrowed `(&str, u32)` sized <= min(unshadowed_matches, limit) (ER-L2-04).
    let mut heap: BinaryHeap<(&str, u32)> = BinaryHeap::new();
    for (idx, n) in archived.nodes.iter().enumerate() {
        if n.is_file_node {
            continue;
        }
        if excluded_fids
            .get(n.file_id.to_native() as usize)
            .copied()
            .unwrap_or(false)
        {
            continue;
        }
        let lbl = archived_arena_str(archived, n.label_off.to_native(), n.label_len.to_native());
        if !lbl.starts_with(prefix) {
            continue;
        }
        let cand = (lbl, idx as u32);
        if heap.len() < limit {
            heap.push(cand);
        } else if let Some(&worst) = heap.peek() {
            if cand < worst {
                heap.pop();
                heap.push(cand);
            }
        }
    }
    heap.into_sorted_vec()
        .into_iter()
        .map(|(_, nid)| archived_node_ref(archived, nid))
        .collect()
}

pub(crate) fn archived_node_ast_fp(
    archived: &ArchivedCsrGraphSnapshot,
    node: NodeId,
) -> NodeAstFp {
    let Some(n) = archived.nodes.get(node.0 as usize) else {
        return NodeAstFp::NodeNotFound;
    };
    if n.is_file_node {
        return NodeAstFp::NotApplicableModuleNode;
    }
    if n.ast_fp == [0u8; 8] {
        NodeAstFp::AbsentOrSuppressed
    } else {
        NodeAstFp::Prefix64PreFilterOnly { prefix: n.ast_fp }
    }
}

pub(crate) fn archived_unresolved_items_in_file(
    archived: &ArchivedCsrGraphSnapshot,
    rel_path: &str,
) -> FileUnresolvedItems {
    let Some(fid) = archived_find_file_id(archived, rel_path) else {
        return FileUnresolvedItems::Unavailable {
            known_count: None,
            reason: UnresolvedItemsUnavailableReason::FileNotIndexed,
        };
    };
    let count = archived.file_capabilities[fid]
        .unresolved_references
        .to_native();
    FileUnresolvedItems::Unavailable {
        known_count: Some(count),
        reason: UnresolvedItemsUnavailableReason::NotPersistedInSnapshotFormat {
            format_version: archived.header.format_version.to_native(),
        },
    }
}

#[repr(C, align(16))]
#[derive(Clone)]
struct OverlayFrameBlock([u8; 16]);

const _: () = {
    assert!(std::mem::size_of::<OverlayFrameBlock>() == 16);
    assert!(std::mem::align_of::<OverlayFrameBlock>() == 16);
};

enum OwnedCsrBuffer {
    Legacy(AlignedVec<16>),
    Overlay { blocks: Vec<OverlayFrameBlock>, len: usize },
}

impl OwnedCsrBuffer {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Legacy(bytes) => bytes.as_slice(),
            Self::Overlay { blocks, len } => {
                // SAFETY: these repr(C) blocks contain exactly 16 initialized
                // bytes each. The initialized prefix is at most blocks.len()*16.
                unsafe { std::slice::from_raw_parts(blocks.as_ptr().cast::<u8>(), *len) }
            }
        }
    }
}

pub(crate) fn overlay_aligned_frame_capacity(len: u64) -> Option<u64> {
    len.checked_next_multiple_of(16)
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum OverlayOwnedViewError {
    #[error(transparent)]
    Validation(#[from] SnapshotValidationError),
    #[error(transparent)]
    Resource(#[from] crate::resource::ResourceBudgetError),
}

/// Safe, non-`mmap`, aligned byte-buffer view for unit/corruption testing and offline inspection.
pub struct OwnedCsrView {
    buf: OwnedCsrBuffer,
    header: IndexHeader,
    generation_id: String,
    source_revision: Option<String>,
    _retained_reservation: Option<crate::resource::AdmissionGuard>,
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<OwnedCsrView>();
};

impl OwnedCsrView {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SnapshotValidationError> {
        Self::from_bytes_with_expectation(bytes, None)
    }

    pub fn from_bytes_with_expectation(
        bytes: &[u8],
        expectation: Option<&ManifestExpectation>,
    ) -> Result<Self, SnapshotValidationError> {
        if (bytes.len() as u64) > MAX_SNAPSHOT_BYTES {
            return Err(SnapshotValidationError::InvalidFileSize {
                actual: bytes.len() as u64,
                min: PREAMBLE_SIZE as u64,
                max: MAX_SNAPSHOT_BYTES,
            });
        }
        let mut aligned = AlignedVec::<16>::with_capacity(bytes.len());
        aligned.extend_from_slice(bytes);
        Self::from_aligned_bytes(aligned, expectation)
    }

    pub fn from_aligned_bytes(
        aligned: AlignedVec<16>,
        expectation: Option<&ManifestExpectation>,
    ) -> Result<Self, SnapshotValidationError> {
        let (header, _) = validate_framed_snapshot(&aligned, expectation)?;
        let generation_id = Self::generation_string(
            header.generation_id, String::with_capacity(OWNED_GENERATION_ID_CAPACITY),
        );
        let source_revision = archived_source_revision(&header);
        Ok(Self {
            buf: OwnedCsrBuffer::Legacy(aligned),
            header,
            generation_id,
            source_revision,
            _retained_reservation: None,
        })
    }

    #[allow(dead_code)] // The dirty-overlay entry point requires a language feature.
    pub(crate) fn from_dirty_overlay_bytes(
        bytes: &[u8],
        file_count: usize,
        governor: &mut crate::resource::ResourceGovernor,
        diagnostics: &ValidationDiagnostics<'_>,
    ) -> Result<Self, OverlayOwnedViewError> {
        use crate::resource::{allocate_admitted_vec, CapacityClass, ResourceBudgetError};
        const PHASE: &str = "dirty-overlay";
        const RESOURCE: &str = "retained-aligned-view";
        if bytes.len() as u64 > MAX_SNAPSHOT_BYTES {
            return Err(SnapshotValidationError::InvalidFileSize {
                actual: bytes.len() as u64,
                min: PREAMBLE_SIZE as u64,
                max: MAX_SNAPSHOT_BYTES,
            }.into());
        }
        let retained = overlay_aligned_frame_capacity(bytes.len() as u64)
            .and_then(|frame| frame.checked_add(OWNED_GENERATION_ID_CAPACITY as u64))
            .ok_or(ResourceBudgetError::CapacityArithmeticOverflow {
                phase: PHASE, resource: RESOURCE,
            })?;
        let reservation = governor.try_admit_guard(
            CapacityClass::PersistentGraph, PHASE, RESOURCE, retained,
        )?;
        let block_count = bytes.len().div_ceil(16);
        let mut blocks = allocate_admitted_vec(block_count, PHASE, RESOURCE)?;
        blocks.resize(block_count, OverlayFrameBlock([0; 16]));
        for (block, source) in blocks.iter_mut().zip(bytes.chunks(16)) {
            block.0[..source.len()].copy_from_slice(source);
        }
        let buf = OwnedCsrBuffer::Overlay { blocks, len: bytes.len() };
        let mut flags = allocate_admitted_vec(file_count, PHASE, "validation-module-flags")?;
        flags.resize(file_count, false);
        let (header, _) = validate_framed_snapshot_with_flags(buf.as_slice(), None, Some(flags), diagnostics)?;
        // The overlay compiler supplies the fixed zero-revision header.
        if header.git_oid_len != 0 {
            return Err(SnapshotValidationError::ManifestPreambleMismatch("overlay_git_oid_len").into());
        }
        let metadata = allocate_admitted_vec(OWNED_GENERATION_ID_CAPACITY, PHASE, "retained-generation-id")?;
        let empty = String::from_utf8(metadata).expect("empty generation buffer");
        let generation_id = Self::generation_string(header.generation_id, empty);
        Ok(Self { buf, header, generation_id, source_revision: None, _retained_reservation: Some(reservation) })
    }

    fn generation_string(generation: u64, mut out: String) -> String {
        use std::fmt::Write as _;
        // Four prefix bytes and at most twenty decimal digits for any u64.
        write!(out, "gen-{generation:06}").expect("writing to String cannot fail");
        out
    }

    #[cfg(feature = "compact-test-support")]
    pub fn retained_reservation_bytes_for_test(&self) -> u64 {
        self._retained_reservation.as_ref().map_or(0, |g| g.bytes())
    }

    pub fn header(&self) -> &IndexHeader {
        &self.header
    }

    pub(crate) fn archived(&self) -> &ArchivedCsrGraphSnapshot {
        // SAFETY: both owners yield slices aligned to 16 bytes, the preamble
        // is a multiple of 16, and construction validated this immutable payload.
        unsafe { rkyv::access_unchecked::<ArchivedCsrGraphSnapshot>(&self.buf.as_slice()[PREAMBLE_SIZE..]) }
    }

    pub fn outgoing_compact_edges(&self, node: NodeId) -> Vec<CompactEdge> {
        archived_outgoing_compact_edges(self.archived(), node)
    }

    pub fn incoming_compact_edges(&self, node: NodeId) -> Vec<CompactEdge> {
        archived_incoming_compact_edges(self.archived(), node)
    }

    pub fn community_names(&self) -> Vec<String> {
        archived_community_names(self.archived())
    }

    pub fn node_community_id(&self, node: NodeId) -> Option<u32> {
        archived_node_community_id(self.archived(), node)
    }

    pub fn file_community_id(&self, rel_path: &str) -> Option<u32> {
        archived_file_community_id(self.archived(), rel_path)
    }
}

impl GraphIndexView for OwnedCsrView {
    fn generation_id(&self) -> &str {
        &self.generation_id
    }

    fn source_revision(&self) -> Option<&str> {
        self.source_revision.as_deref()
    }

    fn node_count(&self) -> usize {
        self.archived().nodes.len()
    }

    fn edge_count(&self) -> usize {
        self.archived().out_edges.len()
    }

    fn lookup_symbol(&self, canonical_key: &str) -> Option<GraphNodeRef> {
        archived_lookup_symbol(self.archived(), canonical_key)
    }

    fn symbols_in_file(&self, rel_path: &str) -> Vec<GraphNodeRef> {
        archived_symbols_in_file(self.archived(), rel_path)
    }

    fn file_id(&self, rel_path: &str) -> Option<FileId> {
        archived_file_id(self.archived(), rel_path)
    }

    fn representative_symbol_in_file(&self, rel_path: &str) -> Option<GraphNodeRef> {
        archived_representative_symbol_in_file(self.archived(), rel_path)
    }

    fn incoming_edges(&self, node: NodeId) -> Vec<GraphEdgeRef> {
        archived_incoming_edges(self.archived(), node)
    }

    fn outgoing_edges(&self, node: NodeId) -> Vec<GraphEdgeRef> {
        archived_outgoing_edges(self.archived(), node)
    }

    fn search_terms(&self, terms: &[String], limit: usize) -> Vec<SearchHit> {
        archived_search_terms(self.archived(), terms, limit)
    }

    fn search_terms_partitioned(
        &self,
        terms: &[String],
        scope_prefix: Option<&str>,
        quota: &PartitionedSearchQuota,
    ) -> Result<PartitionedSearchResult, PartitionedSearchError> {
        archived_search_terms_partitioned_single_base(self.archived(), terms, scope_prefix, quota)
    }

    fn stored_docstring_capability(&self) -> CapabilitySupport {
        CapabilitySupport::Supported
    }

    fn search_stored_docstrings(
        &self,
        terms: &[String],
        scope_prefix: Option<&str>,
        limits: &DocstringSearchLimits,
    ) -> Result<DocstringSearchResult, DocstringSearchError> {
        archived_search_stored_docstrings_single_base(self.archived(), terms, scope_prefix, limits)
    }

    fn file_capability(&self, rel_path: &str) -> Option<FileCapability> {
        archived_file_capability(self.archived(), rel_path)
    }

    fn capabilities(&self) -> GraphViewCapabilities {
        archived_capabilities(self.archived())
    }

    fn file_count(&self) -> usize {
        archived_file_count(self.archived())
    }

    fn file_path(&self, file_id: FileId) -> Option<String> {
        archived_file_path(self.archived(), file_id)
    }

    fn files(&self) -> Vec<String> {
        archived_files(self.archived())
    }

    fn files_with_prefix(&self, prefix: &str, limit: usize) -> Vec<String> {
        archived_files_with_prefix(self.archived(), prefix, limit)
    }

    fn node_by_id(&self, node: NodeId) -> Option<GraphNodeRef> {
        archived_node_by_id(self.archived(), node)
    }

    fn lookup_symbols_by_name(&self, name: &str, limit: usize) -> Vec<GraphNodeRef> {
        archived_lookup_symbols_by_name(self.archived(), name, limit)
    }

    fn lookup_symbols_by_prefix(&self, prefix: &str, limit: usize) -> Vec<GraphNodeRef> {
        archived_lookup_symbols_by_prefix(self.archived(), prefix, limit)
    }

    fn community_names(&self) -> Vec<String> {
        archived_community_names(self.archived())
    }

    fn node_community_id(&self, node: NodeId) -> Option<u32> {
        archived_node_community_id(self.archived(), node)
    }

    fn file_community_id(&self, rel_path: &str) -> Option<u32> {
        archived_file_community_id(self.archived(), rel_path)
    }

    fn node_ast_fp(&self, node: NodeId) -> NodeAstFp {
        archived_node_ast_fp(self.archived(), node)
    }

    fn unresolved_items_in_file(&self, rel_path: &str) -> FileUnresolvedItems {
        archived_unresolved_items_in_file(self.archived(), rel_path)
    }

    fn bounded_adjacency_capability(&self) -> CapabilitySupport {
        CapabilitySupport::Supported
    }

    fn edges_bounded(
        &self,
        node: NodeId,
        direction: EdgeDirection,
        budgets: &BoundedEdgeQueryBudgets,
        aggregate: &mut AggregateImpactBudgetState,
    ) -> BoundedEdgesResult {
        archived_edges_bounded_excluding(
            self.archived(),
            node,
            direction,
            budgets,
            aggregate,
            &[],
            false,
            |raw| raw,
        )
    }

    fn symbols_in_file_bounded(&self, rel_path: &str, max_symbols: usize) -> BoundedSymbolsResult {
        archived_symbols_in_file_bounded(self.archived(), rel_path, max_symbols, |raw| raw)
    }

    fn community_peers_bounded(
        &self,
        rel_path: &str,
        scope: &CommunityPeerScope,
        max_peers: usize,
        max_file_records_inspected: usize,
    ) -> CommunityPeersResult {
        archived_community_peers_bounded(
            self.archived(),
            rel_path,
            &[],
            false,
            scope,
            max_peers,
            max_file_records_inspected,
            |raw| raw,
            |_| CommunityProvenance::CurrentBaseSnapshot,
        )
    }

    fn file_rationale_with_provenance(&self, rel_path: &str) -> Vec<RationaleProvenanceEntry> {
        archived_file_rationale_entries(self.archived(), rel_path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{FileIrSummary, IrIdentityStability, IrNode, IrResolutionCompleteness};

    #[test]
    fn admitted_aligned_view_cleans_up_corruption_and_allocation_failure() {
        use crate::resource::{CapacityClass, ResourceBudgetConfig, ResourceBudgetError, ResourceGovernor};
        let snapshot = compile_graph_ir_to_csr(&GraphIr::default(), sample_unit_meta(0)).unwrap();
        let (mut frame, _) = serialize_framed_snapshot(&snapshot).unwrap();
        let whole = overlay_aligned_frame_capacity(frame.len() as u64).unwrap()
            + OWNED_GENERATION_ID_CAPACITY as u64;
        let mut governor = ResourceGovernor::new(ResourceBudgetConfig {
            max_managed_allocation_bytes: whole,
            ..ResourceBudgetConfig::default()
        });

        let diagnostics_governor = governor.clone();
        let diagnostics = ValidationDiagnostics::new(&diagnostics_governor);
        let view = OwnedCsrView::from_dirty_overlay_bytes(&frame, 0, &mut governor, &diagnostics).unwrap();
        assert_eq!(governor.ledger_snapshot().persistent_graph_bytes, whole);
        assert_eq!(view.node_count(), 0);
        drop(view);
        assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);

        for site in ["retained-aligned-view", "retained-generation-id"] {
            let result = crate::resource::with_test_exact_allocation_failure("dirty-overlay", site, || {
                OwnedCsrView::from_dirty_overlay_bytes(&frame, 0, &mut governor, &diagnostics)
            });
            assert!(matches!(result, Err(OverlayOwnedViewError::Resource(
                ResourceBudgetError::AllocatorReserveFailed { resource, .. },
            )) if resource == site));
            assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
        }

        let blocker = governor.try_admit_guard(
            CapacityClass::TransientWorking, "test", "retain-short-by-one", 1,
        ).unwrap();
        assert!(matches!(OwnedCsrView::from_dirty_overlay_bytes(&frame, 0, &mut governor, &diagnostics),
            Err(OverlayOwnedViewError::Resource(ResourceBudgetError::ManagedBudgetExceeded {
                resource: "retained-aligned-view", ..
            }))));
        assert_eq!(governor.ledger_snapshot().managed_total_bytes, 1);
        drop(blocker);

        frame[PREAMBLE_SIZE] ^= 1;
        let ordinary = OwnedCsrView::from_bytes(&frame).err().unwrap();
        assert_eq!(ordinary, SnapshotValidationError::PayloadBlake3Mismatch);
        assert!(matches!(OwnedCsrView::from_dirty_overlay_bytes(&frame, 0, &mut governor, &diagnostics),
            Err(OverlayOwnedViewError::Validation(error)) if error == ordinary));
        assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
    }

    #[test]
    fn overlay_validation_diagnostics_preserve_errors_and_release_on_denial() {
        use crate::resource::{ResourceBudgetConfig, ResourceBudgetError, ResourceGovernor};

        let mut snapshot = compile_graph_ir_to_csr(&GraphIr::default(), sample_unit_meta(0)).unwrap();
        snapshot.out_offsets.clear();
        let malformed_structure = serialize_framed_snapshot(&snapshot).unwrap().0;
        let mut malformed_archive = malformed_structure.clone();
        let payload_len = malformed_archive.len() - PREAMBLE_SIZE;
        let root = malformed_archive.len() - std::mem::size_of::<ArchivedCsrGraphSnapshot>();
        let out_offsets = root + std::mem::offset_of!(ArchivedCsrGraphSnapshot, out_offsets);
        // Force the archived Vec's relative pointer far outside the payload.
        malformed_archive[out_offsets..out_offsets + 8].copy_from_slice(&(1i64 << 40).to_le_bytes());
        let checksum = *blake3::hash(&malformed_archive[PREAMBLE_SIZE..]).as_bytes();
        let (preamble, _) = frame_header_for_payload(snapshot.header, payload_len as u64, checksum).unwrap();
        malformed_archive[..PREAMBLE_SIZE].copy_from_slice(&preamble);

        for (frame, bytecheck) in [(malformed_structure, false), (malformed_archive, true)] {
            let ordinary = OwnedCsrView::from_bytes(&frame).err().unwrap();
            assert_eq!(matches!(ordinary, SnapshotValidationError::RkyvBytecheck(_)), bytecheck);
            assert!(bytecheck || matches!(ordinary, SnapshotValidationError::InvalidOffsets { .. }));
            let retained = overlay_aligned_frame_capacity(frame.len() as u64).unwrap()
                + OWNED_GENERATION_ID_CAPACITY as u64;
            let mut governor = ResourceGovernor::new(ResourceBudgetConfig {
                max_managed_allocation_bytes: retained + 4096,
                ..ResourceBudgetConfig::default()
            });
            let diagnostics_governor = governor.clone();
            let diagnostics = ValidationDiagnostics::new(&diagnostics_governor);
            let actual = OwnedCsrView::from_dirty_overlay_bytes(&frame, 0, &mut governor, &diagnostics);
            if bytecheck {
                assert!(matches!(actual, Err(OverlayOwnedViewError::Validation(SnapshotValidationError::RkyvBytecheck(_)))));
                let mut aligned = AlignedVec::<16>::new();
                aligned.extend_from_slice(&frame);
                let payload = &aligned[PREAMBLE_SIZE..];
                let expected = rkyv::access::<ArchivedCsrGraphSnapshot, rancor::Error>(payload)
                    .err().unwrap().to_string();
                let measured = diagnostics.check_payload(payload).err().unwrap();
                assert!(matches!(measured, OverlayOwnedViewError::Validation(SnapshotValidationError::RkyvBytecheck(error)) if error == expected));
            } else {
                assert!(matches!(actual, Err(OverlayOwnedViewError::Validation(error)) if error == ordinary));
            }
            assert!(governor.ledger_snapshot().transient_working_bytes > 0);
            assert_eq!(governor.ledger_snapshot().persistent_graph_bytes, 0);
            drop(diagnostics);
            assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);

            let diagnostics = ValidationDiagnostics::new(&diagnostics_governor);
            let observed = crate::resource::with_test_exact_allocation_failure(
                "dirty-overlay", "validation-diagnostic",
                || OwnedCsrView::from_dirty_overlay_bytes(&frame, 0, &mut governor, &diagnostics),
            );
            assert!(matches!(observed, Err(OverlayOwnedViewError::Resource(
                ResourceBudgetError::AllocatorReserveFailed { resource: "validation-diagnostic", .. },
            ))));
            assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
        }
    }

    #[test]
    fn p2a4_t03_csr_no_default_features_roundtrip() {
        let mut ir = GraphIr::default();
        let cap = FileCapability {
            language: "python".to_string(),
            analysis_tier: 1,
            parse_status: "ok".to_string(),
            symbol_resolution: "ast_v2_local".to_string(),
            call_graph: "python_ast_v2_cross_file".to_string(),
            unresolved_references: 0,
        };
        ir.files.insert(
            "a.py".to_string(),
            FileIrSummary {
                rel_path: "a.py".to_string(),
                module_name: "a".to_string(),
                content_blake3: "0".repeat(64),
                body_fp: "b".to_string(),
                resolution_fp: "r".to_string(),
                resolution_completeness: IrResolutionCompleteness::Complete,
                has_wildcard_import: false,
                parse_error_count: 0,
                capability: cap.clone(),
            },
        );
        ir.nodes.insert(
            "a.py::<module>#module".to_string(),
            IrNode {
                canonical_key: "a.py::<module>#module".to_string(),
                file_path: "a.py".to_string(),
                module_name: "a".to_string(),
                container: None,
                name: "<module>".to_string(),
                qualified_name: "a".to_string(),
                kind: "module".to_string(),
                start_line: 1,
                end_line: 1,
                identity_kind: NodeIdentityKind::Module,
                identity_stability: IrIdentityStability::DurableCanonical,
                has_parse_error: false,
                ast_v2_fp: None,
                resolution_fp: "r".to_string(),
                docstring: None,
            }.into(),
        );
        let meta = CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_764_096_000,
        };
        let snap = compile_graph_ir_to_csr(&ir, meta).unwrap();
        let (bytes, _) = serialize_framed_snapshot(&snap).unwrap();
        let view = OwnedCsrView::from_bytes(&bytes).unwrap();
        assert_eq!(view.node_count(), 1);
        assert_eq!(view.file_capability("a.py"), Some(cap));
    }

    #[test]
    fn p2a5_t01_t25_t26_t27_csr_no_default_features_multilang_and_rejections() {
        let mut ir = GraphIr::default();
        let files = [
            ("a.py", "a", "python", "python_ast_v2_cross_file"),
            ("b.pyi", "b", "python", "python_ast_v2_cross_file"),
            ("c.ts", "c", "typescript", "typescript_ast_v2_cross_file"),
            ("d.tsx", "d", "typescript", "typescript_ast_v2_cross_file"),
            ("e.d.ts", "e", "typescript", "typescript_ast_v2_cross_file"),
            ("f.js", "f", "javascript", "javascript_ast_v2_cross_file"),
            ("g.jsx", "g", "javascript", "javascript_ast_v2_cross_file"),
            ("h.rs", "h", "rust", "rust_ast_v2_cross_file"),
        ];
        for (rel, mod_name, lang, cg) in files {
            let cap = FileCapability {
                language: lang.to_string(),
                analysis_tier: 1,
                parse_status: "ok".to_string(),
                symbol_resolution: "ast_v2_local".to_string(),
                call_graph: cg.to_string(),
                unresolved_references: 0,
            };
            ir.files.insert(
                rel.to_string(),
                FileIrSummary {
                    rel_path: rel.to_string(),
                    module_name: mod_name.to_string(),
                    content_blake3: "0".repeat(64),
                    body_fp: "b".to_string(),
                    resolution_fp: "r".to_string(),
                    resolution_completeness: IrResolutionCompleteness::Complete,
                    has_wildcard_import: false,
                    parse_error_count: 0,
                    capability: cap,
                },
            );
            let ck = format!("{rel}::<module>#module");
            ir.nodes.insert(
                ck.clone(),
                IrNode {
                    canonical_key: ck,
                    file_path: rel.to_string(),
                    module_name: mod_name.to_string(),
                    container: None,
                    name: "<module>".to_string(),
                    qualified_name: mod_name.to_string(),
                    kind: "module".to_string(),
                    start_line: 1,
                    end_line: 1,
                    identity_kind: NodeIdentityKind::Module,
                    identity_stability: IrIdentityStability::DurableCanonical,
                    has_parse_error: false,
                    ast_v2_fp: None,
                    resolution_fp: "r".to_string(),
                    docstring: None,
                }.into(),
            );
        }
        let meta = CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_764_096_000,
        };
        let snap = compile_graph_ir_to_csr(&ir, meta).unwrap();
        let (bytes, _) = serialize_framed_snapshot(&snap).unwrap();
        let view = OwnedCsrView::from_bytes(&bytes).unwrap();
        assert_eq!(view.node_count(), 8);
        assert_eq!(
            view.file_capability("c.ts").unwrap().call_graph,
            "typescript_ast_v2_cross_file"
        );
        assert_eq!(
            view.file_capability("h.rs").unwrap().language,
            "rust"
        );

        // T27: ABI_SCHEMA_VER = 1 rejected fail-closed
        let mut v1_snap = snap.clone();
        v1_snap.header.abi_flags = (CURRENT_ABI_FLAGS & !(0xFF << 8)) | PHASE_2A4_ABI_SCHEMA_VER_1;
        let (v1_bytes, _) = serialize_framed_snapshot(&v1_snap).unwrap();
        assert!(matches!(
            OwnedCsrView::from_bytes(&v1_bytes),
            Err(SnapshotValidationError::IncompatibleAbiFlags { .. })
        ));

        // T26: Cross-check corruption matrix (valid outer checksums, empty postings)
        // 1) .ts with FileKind::Unknown
        let mut bad_kind = snap.clone();
        bad_kind.files[2].kind = FileKind::Unknown as u8;
        let (bad_bytes, _) = serialize_framed_snapshot(&bad_kind).unwrap();
        assert!(matches!(
            OwnedCsrView::from_bytes(&bad_bytes),
            Err(SnapshotValidationError::FileKindCapabilityMismatch { .. })
        ));

        // 2) .rs with language = python
        let mut bad_lang = snap.clone();
        bad_lang.file_capabilities[7].language = 1;
        let (bad_bytes, _) = serialize_framed_snapshot(&bad_lang).unwrap();
        assert!(matches!(
            OwnedCsrView::from_bytes(&bad_bytes),
            Err(SnapshotValidationError::FileKindCapabilityMismatch { .. })
        ));

        // 3) .py with call_graph = rust_ast_v2_cross_file (5)
        let mut bad_cg = snap.clone();
        bad_cg.file_capabilities[0].call_graph = 5;
        let (bad_bytes, _) = serialize_framed_snapshot(&bad_cg).unwrap();
        assert!(matches!(
            OwnedCsrView::from_bytes(&bad_bytes),
            Err(SnapshotValidationError::FileKindCapabilityMismatch { .. })
        ));
    }

    #[test]
    fn existing_csr_file_kind_and_capability_codes_remain_locked() {
        assert_eq!(FileKind::Unknown as u8, 0);
        assert_eq!(FileKind::Python as u8, 1);
        assert_eq!(FileKind::PythonStub as u8, 2);
        assert_eq!(FileKind::TypeScript as u8, 3);
        assert_eq!(FileKind::TypeScriptTsx as u8, 4);
        assert_eq!(FileKind::TypeScriptDecl as u8, 5);
        assert_eq!(FileKind::JavaScript as u8, 6);
        assert_eq!(FileKind::JavaScriptJsx as u8, 7);
        assert_eq!(FileKind::Rust as u8, 8);

        for (lang, expected_code) in [
            ("unknown", 0u8),
            ("python", 1),
            ("typescript", 2),
            ("javascript", 3),
            ("rust", 4),
        ] {
            let cap = CompactFileCapability::from_file_capability(&FileCapability {
                language: lang.to_string(),
                analysis_tier: 1,
                parse_status: "ok".to_string(),
                symbol_resolution: "ast_v2_local".to_string(),
                call_graph: "unavailable".to_string(),
                unresolved_references: 0,
            })
            .unwrap();
            assert_eq!(cap.language, expected_code);
            assert_eq!(cap.to_file_capability().unwrap().language, lang);
        }

        for (cg, expected_code) in [
            ("unavailable", 0u8),
            ("pending_2a3", 1),
            ("python_ast_v2_cross_file", 2),
            ("typescript_ast_v2_cross_file", 3),
            ("javascript_ast_v2_cross_file", 4),
            ("rust_ast_v2_cross_file", 5),
        ] {
            let cap = CompactFileCapability::from_file_capability(&FileCapability {
                language: "python".to_string(),
                analysis_tier: 1,
                parse_status: "ok".to_string(),
                symbol_resolution: "ast_v2_local".to_string(),
                call_graph: cg.to_string(),
                unresolved_references: 0,
            })
            .unwrap();
            assert_eq!(cap.call_graph, expected_code);
            assert_eq!(cap.to_file_capability().unwrap().call_graph, cg);
        }
    }

    #[cfg(feature = "lang-python")]
    struct ScopedTestIndexBuildLimits {
        prev: Option<IndexBuildLimits>,
    }

    #[cfg(feature = "lang-python")]
    impl ScopedTestIndexBuildLimits {
        fn new(limits: IndexBuildLimits) -> Self {
            let prev = TEST_INDEX_BUILD_LIMITS.with(|cell| {
                let old = cell.get();
                cell.set(Some(limits));
                old
            });
            Self { prev }
        }
    }

    #[cfg(feature = "lang-python")]
    impl Drop for ScopedTestIndexBuildLimits {
        fn drop(&mut self) {
            TEST_INDEX_BUILD_LIMITS.with(|cell| cell.set(self.prev));
        }
    }

    type SyntheticDocSpec<'a> = (&'a str, &'a [(&'a str, Option<&'a str>)]);

    fn make_synthetic_doc_ir(docs: &[SyntheticDocSpec<'_>]) -> GraphIr {
        let mut ir = GraphIr::default();
        let cap = FileCapability {
            language: "python".to_string(),
            analysis_tier: 1,
            parse_status: "ok".to_string(),
            symbol_resolution: "ast_v2_local".to_string(),
            call_graph: "python_ast_v2_cross_file".to_string(),
            unresolved_references: 0,
        };
        for &(rel_path, syms) in docs {
            let mod_name = rel_path.trim_end_matches(".py").replace('/', ".");
            ir.files.insert(
                rel_path.to_string(),
                FileIrSummary {
                    rel_path: rel_path.to_string(),
                    module_name: mod_name.clone(),
                    content_blake3: "0".repeat(64),
                    body_fp: "b".to_string(),
                    resolution_fp: "r".to_string(),
                    resolution_completeness: IrResolutionCompleteness::Complete,
                    has_wildcard_import: false,
                    parse_error_count: 0,
                    capability: cap.clone(),
                },
            );
            let mod_ck = format!("{rel_path}::<module>#module");
            ir.nodes.insert(
                mod_ck.clone(),
                IrNode {
                    canonical_key: mod_ck,
                    file_path: rel_path.to_string(),
                    module_name: mod_name.clone(),
                    container: None,
                    name: "<module>".to_string(),
                    qualified_name: mod_name.clone(),
                    kind: "module".to_string(),
                    start_line: 1,
                    end_line: 1,
                    identity_kind: NodeIdentityKind::Module,
                    identity_stability: IrIdentityStability::DurableCanonical,
                    has_parse_error: false,
                    ast_v2_fp: None,
                    resolution_fp: "r".to_string(),
                    docstring: None,
                }.into(),
            );
            for (idx, &(name, container)) in syms.iter().enumerate() {
                let ck = format!("{rel_path}::{name}#function#{idx}");
                ir.nodes.insert(
                    ck.clone(),
                    IrNode {
                        canonical_key: ck,
                        file_path: rel_path.to_string(),
                        module_name: mod_name.clone(),
                        container: container.map(str::to_string),
                        name: name.to_string(),
                        qualified_name: name.to_string(),
                        kind: "function".to_string(),
                        start_line: (idx as u32) + 2,
                        end_line: (idx as u32) + 2,
                        identity_kind: NodeIdentityKind::Symbol,
                        identity_stability: IrIdentityStability::DurableCanonical,
                        has_parse_error: false,
                        ast_v2_fp: None,
                        resolution_fp: "r".to_string(),
                        docstring: None,
                    }.into(),
                );
            }
        }
        ir
    }

    fn sample_unit_meta(generation_id: u64) -> CsrHeaderMetadata {
        CsrHeaderMetadata {
            generation_id,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0x11; 16],
            built_at_unix: 1_764_096_000,
        }
    }

    #[test]
    fn l0_ln_certified_controls() {
        let ln2 = atanh2_enclosure::<4>(1, 3, ATANH_K_192);
        let controls: &[(u32, u32, u32)] = &[
            (65_535, 65_535, 1),
            (65_536, 65_536, 0),
            (100_000, 100_000, 0),
            (u32::MAX, u32::MAX, 0),
            (u32::MAX, 1, 1_427_062),
            (3, 1, 64_280),
            (3, 2, 30_802),
            (3, 3, 8_751),
            (1, 1, 18_854),
        ];
        for &(n, df, expected_q16) in controls {
            let (q16, prec) = compute_idf_q16_with_ln2(n, df, &ln2)
                .expect("certified IDF must decide");
            assert_eq!(q16, expected_q16, "mismatch for n={n}, df={df}");
            assert_eq!(prec, 192, "expected P=192 decision for n={n}, df={df}");
        }
    }

    #[test]
    fn l0_ln_zero_idf_legal() {
        let ln2 = atanh2_enclosure::<4>(1, 3, ATANH_K_192);
        for n in [65_536u32, u32::MAX] {
            let (q16, prec) = compute_idf_q16_with_ln2(n, n, &ln2).unwrap();
            assert_eq!(q16, 0);
            assert_eq!(prec, 192);
        }

        let ir = make_synthetic_doc_ir(&[("a.py", &[("common_sym", None)])]);
        let mut snap = compile_graph_ir_to_csr(&ir, sample_unit_meta(1)).unwrap();
        let term_off = snap.string_arena.len() as u32;
        snap.string_arena.extend_from_slice(b"zz_zero_idf");
        snap.terms = vec![(term_off, 11)];
        snap.term_idf_q16 = vec![0];
        snap.posting_offsets = vec![0, 1];
        snap.posting_file_ids = vec![0];
        snap.posting_scores_q16 = vec![4095];

        let (bytes, _) = serialize_framed_snapshot(&snap).unwrap();
        let (_, archived) = validate_framed_snapshot(&bytes, None).expect("idf_q16 == 0 must be valid");
        assert_eq!(archived.terms.len(), 1);
        assert_eq!(archived.term_idf_q16[0].to_native(), 0);
        let view = OwnedCsrView::from_bytes(&bytes).unwrap();
        let hits = view.search_terms(&["zz_zero_idf".to_string()], 5);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].score, 0.0);
    }

    #[test]
    fn l0_idf_rounding_undecided_fail_closed() {
        // Construct enclosures spanning exactly 0.5 at Q16.16 (0.5 / 2^16 = 2^-17 = 1 << 47 in limbs[N-2]).
        let lo_192 = Fixed::<4> {
            limbs: [0, 0, (1u64 << 47) - 1, 0],
        };
        let hi_192 = Fixed::<4> {
            limbs: [0, 0, 1u64 << 47, 0],
        };
        let lo_512 = Fixed::<9> {
            limbs: [0, 0, 0, 0, 0, 0, 0, (1u64 << 47) - 1, 0],
        };
        let hi_512 = Fixed::<9> {
            limbs: [0, 0, 0, 0, 0, 0, 0, 1u64 << 47, 0],
        };
        let err = decide_idf_from_enclosures(123, 45, (lo_192, hi_192), || (lo_512, hi_512))
            .unwrap_err();
        assert_eq!(err, CsrBuildError::IdfRoundingUndecided { n: 123, df: 45 });

        // Verify P=192 undecided escalates to P=512 and decides when P=512 resolves the tie.
        let resolved_512 = Fixed::<9> {
            limbs: [0, 0, 0, 0, 0, 0, 0, 1u64 << 47, 0],
        };
        let (val, prec) =
            decide_idf_from_enclosures(123, 45, (lo_192, hi_192), || (resolved_512, resolved_512))
                .unwrap();
        assert_eq!(val, 1);
        assert_eq!(prec, 512);
    }

    #[test]
    fn l0_index_limits_fail_closed() {
        let meta = sample_unit_meta(1);

        // RC4a: single oversized document rejected on max_doc_tokens and transient per-doc byte budget.
        let single_doc = make_synthetic_doc_ir(&[(
            "big_single.py",
            &[
                ("alpha_one", None),
                ("beta_two", None),
                ("gamma_three", None),
                ("delta_four", None),
                ("epsilon_five", None),
            ],
        )]);
        let err_doc_tokens = compile_graph_ir_to_csr_with_communities_and_limits(
            &single_doc,
            meta,
            None,
            IndexBuildLimits {
                max_doc_tokens: 4,
                ..IndexBuildLimits::default()
            },
        )
        .unwrap_err();
        assert!(matches!(
            err_doc_tokens,
            CsrBuildError::IndexLimitExceeded {
                field: "doc_tokens",
                ..
            }
        ));

        let err_doc_bytes = compile_graph_ir_to_csr_with_communities_and_limits(
            &single_doc,
            meta,
            None,
            IndexBuildLimits {
                max_index_build_bytes: 200,
                ..IndexBuildLimits::default()
            },
        )
        .unwrap_err();
        assert!(matches!(
            err_doc_bytes,
            CsrBuildError::IndexLimitExceeded {
                field: "index_build_bytes",
                ..
            }
        ));

        // RC4b: cumulative multi-document growth across 6 small documents where each single
        // document fits comfortably on its own, but the cumulative corpus exceeds limits.
        let multi_docs = make_synthetic_doc_ir(&[
            ("d1.py", &[("shared", None), ("uniq_a1", None), ("uniq_a2", None)]),
            ("d2.py", &[("shared", None), ("uniq_b1", None), ("uniq_b2", None)]),
            ("d3.py", &[("shared", None), ("uniq_c1", None), ("uniq_c2", None)]),
            ("d4.py", &[("shared", None), ("uniq_d1", None), ("uniq_d2", None)]),
            ("d5.py", &[("shared", None), ("uniq_e1", None), ("uniq_e2", None)]),
            ("d6.py", &[("shared", None), ("uniq_f1", None), ("uniq_f2", None)]),
        ]);
        let single_small = make_synthetic_doc_ir(&[(
            "d1.py",
            &[("shared", None), ("uniq_a1", None), ("uniq_a2", None)],
        )]);
        let cumulative_byte_budget = 1_500u64;
        assert!(compile_graph_ir_to_csr_with_communities_and_limits(
            &single_small,
            meta,
            None,
            IndexBuildLimits {
                max_index_build_bytes: cumulative_byte_budget,
                ..IndexBuildLimits::default()
            },
        )
        .is_ok());

        for (field, lim) in [
            (
                "total_tokens",
                IndexBuildLimits {
                    max_total_tokens: 20,
                    ..IndexBuildLimits::default()
                },
            ),
            (
                "vocab",
                IndexBuildLimits {
                    max_vocab: 8,
                    ..IndexBuildLimits::default()
                },
            ),
            (
                "postings",
                IndexBuildLimits {
                    max_postings: 12,
                    ..IndexBuildLimits::default()
                },
            ),
            (
                "index_build_bytes",
                IndexBuildLimits {
                    max_index_build_bytes: cumulative_byte_budget,
                    ..IndexBuildLimits::default()
                },
            ),
        ] {
            let err = compile_graph_ir_to_csr_with_communities_and_limits(
                &multi_docs,
                meta,
                None,
                lim,
            )
            .unwrap_err();
            match err {
                CsrBuildError::IndexLimitExceeded { field: got, .. } => assert_eq!(got, field),
                other => panic!("expected IndexLimitExceeded({field}), got {other:?}"),
            }
        }

        // RC5: On controlled resource-limit rejection, publication fails closed and preserves
        // prior published generation (manifest.json + snapshots/gen-000001.jev) unchanged.
        #[cfg(feature = "lang-python")]
        {
            use crate::publish::{GraphPublisher, PublishError, PublishOptions, PublishOutcome};
            use std::fs;
            #[cfg(unix)]
            use std::os::unix::fs::MetadataExt;
            use tempfile::TempDir;

            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            fs::create_dir_all(&ws).unwrap();
            fs::write(ws.join("alpha.py"), "def hello():\n    return 1\n").unwrap();

            let r1 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default())
                .unwrap();
            assert!(matches!(
                r1.outcome,
                PublishOutcome::Published {
                    generation_id: 1,
                    ..
                }
            ));

            let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
            let manifest_before = fs::read(&layout.manifest_file).unwrap();
            let snap1_path = layout.snapshot_path(1);
            let snap1_bytes_before = fs::read(&snap1_path).unwrap();
            #[cfg(unix)]
            let snap1_id_before = {
                let m = fs::metadata(&snap1_path).unwrap();
                (m.dev(), m.ino())
            };

            // Modify workspace so fast-exit is bypassed, then trigger RC4a and RC4b rejections.
            fs::write(
                ws.join("alpha.py"),
                "def hello():\n    return 1\n\ndef extra_one():\n    return 2\n",
            )
            .unwrap();
            fs::write(
                ws.join("beta.py"),
                "def extra_two():\n    return 3\n\ndef extra_three():\n    return 4\n",
            )
            .unwrap();

            {
                let _guard = ScopedTestIndexBuildLimits::new(IndexBuildLimits {
                    max_doc_tokens: 2,
                    ..IndexBuildLimits::default()
                });
                let err = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default())
                    .unwrap_err();
                assert!(matches!(
                    err,
                    PublishError::CsrBuild(CsrBuildError::IndexLimitExceeded {
                        field: "doc_tokens",
                        ..
                    })
                ));
            }
            assert_eq!(fs::read(&layout.manifest_file).unwrap(), manifest_before);
            assert_eq!(fs::read(&snap1_path).unwrap(), snap1_bytes_before);
            #[cfg(unix)]
            {
                let m = fs::metadata(&snap1_path).unwrap();
                assert_eq!((m.dev(), m.ino()), snap1_id_before);
            }
            assert!(!layout.snapshot_path(2).exists());
            assert!(!layout.snapshot_tmp_path(2).exists());

            {
                let _guard = ScopedTestIndexBuildLimits::new(IndexBuildLimits {
                    max_index_build_bytes: 512,
                    ..IndexBuildLimits::default()
                });
                let err = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default())
                    .unwrap_err();
                assert!(matches!(
                    err,
                    PublishError::CsrBuild(CsrBuildError::IndexLimitExceeded {
                        field: "index_build_bytes",
                        ..
                    })
                ));
            }
            assert_eq!(fs::read(&layout.manifest_file).unwrap(), manifest_before);
            assert_eq!(fs::read(&snap1_path).unwrap(), snap1_bytes_before);
            assert!(!layout.snapshot_path(2).exists());
            let view = OwnedCsrView::open_latest(&layout).unwrap();
            assert_eq!(view.generation_id(), "gen-000001");
        }
    }

    #[test]
    fn l0_posting_score_boundaries() {
        // tf=1 with huge dl can quantize to q=0 and must be accepted by builder & validator.
        let q_zero = compute_posting_score_q16(
            u32::MAX,
            u64::from(u32::MAX),
            u32::MAX,
            1,
        )
        .unwrap();
        assert_eq!(q_zero, 0);

        let ir = make_synthetic_doc_ir(&[("a.py", &[("boundary_term", None)])]);
        let mut snap = compile_graph_ir_to_csr(&ir, sample_unit_meta(1)).unwrap();
        snap.posting_scores_q16.fill(0);
        let (bytes, _) = serialize_framed_snapshot(&snap).unwrap();
        assert!(validate_framed_snapshot(&bytes, None).is_ok());

        // Upper bound: s < 2.2 -> q <= 9009 <= MAX_POSTING_SCORE_Q16.
        let q_max = compute_posting_score_q16(1, 1_000_000_000, 1, 1_000_000_000).unwrap();
        assert_eq!(q_max, 9_009);
        assert!(q_max <= MAX_POSTING_SCORE_Q16);

        // Exact FX-A spot checks.
        assert_eq!(compute_posting_score_q16(3, 22, 13, 3).unwrap(), 5_521);
        assert_eq!(compute_posting_score_q16(3, 22, 5, 2).unwrap(), 6_184);

        // Checked u128 overflow and zero-denominator fail-closed guards.
        assert!(matches!(
            compute_posting_score_q16_u128(1, u128::MAX, 1, 2),
            Err(CsrBuildError::IndexLimitExceeded { .. })
        ));
        assert!(matches!(
            compute_posting_score_q16_u128(0, 0, 0, 0),
            Err(CsrBuildError::IndexLimitExceeded { .. })
        ));
    }
    #[test]
    fn streaming_seekable_frame_serialization_is_byte_identical_and_valid() {
        let ir = make_synthetic_doc_ir(&[("a.py", &[("streamed_term", None)])]);
        let snap = compile_graph_ir_to_csr(&ir, sample_unit_meta(1)).unwrap();
        let (expected, expected_hdr) = serialize_framed_snapshot(&snap).unwrap();
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let mut file = tmp.reopen().unwrap();
        let streamed_hdr = serialize_framed_snapshot_to_seekable_writer(&snap, &mut file).unwrap();
        drop(file);
        let actual = std::fs::read(tmp.path()).unwrap();
        assert_eq!(actual, expected);
        assert_eq!(streamed_hdr, expected_hdr);
        assert!(validate_framed_snapshot(&actual, None).is_ok());
    }


    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum StreamingFaultMode {
        InitialSeek,
        PayloadWrite,
        FinalSeek,
        ShortThenPayloadWrite,
    }

    struct FaultySeekWriter {
        mode: StreamingFaultMode,
        pos: u64,
        writes: usize,
        seeks: usize,
        payload_writes_seen: usize,
    }

    impl FaultySeekWriter {
        fn new(mode: StreamingFaultMode) -> Self {
            Self { mode, pos: 0, writes: 0, seeks: 0, payload_writes_seen: 0 }
        }
    }

    impl std::io::Write for FaultySeekWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.writes += 1;
            if self.pos >= PREAMBLE_SIZE as u64 {
                self.payload_writes_seen += 1;
                if matches!(self.mode, StreamingFaultMode::PayloadWrite) {
                    return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "injected payload write failure"));
                }
                if matches!(self.mode, StreamingFaultMode::ShortThenPayloadWrite) {
                    if self.payload_writes_seen == 1 {
                        let n = (buf.len() / 2).max(1);
                        self.pos += n as u64;
                        return Ok(n);
                    }
                    return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "injected post-short-write failure"));
                }
            }
            self.pos += buf.len() as u64;
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
    }

    impl std::io::Seek for FaultySeekWriter {
        fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
            self.seeks += 1;
            let next = match pos {
                std::io::SeekFrom::Start(n) => n,
                std::io::SeekFrom::End(_n) => return Err(std::io::Error::other("end unsupported")),
                std::io::SeekFrom::Current(n) => self.pos.saturating_add_signed(n),
            };
            if matches!(self.mode, StreamingFaultMode::InitialSeek) && self.seeks == 1 {
                return Err(std::io::Error::new(std::io::ErrorKind::NotSeekable, "injected initial seek failure"));
            }
            if matches!(self.mode, StreamingFaultMode::FinalSeek) && next == 0 {
                return Err(std::io::Error::new(std::io::ErrorKind::NotSeekable, "injected final framing seek failure"));
            }
            self.pos = next;
            Ok(next)
        }
    }

    fn streaming_fault_result(mode: StreamingFaultMode) -> FramedSnapshotWriteError {
        let ir = make_synthetic_doc_ir(&[("a.py", &[("streamed_term", None)])]);
        let snap = compile_graph_ir_to_csr(&ir, sample_unit_meta(1)).unwrap();
        let mut writer = FaultySeekWriter::new(mode);
        serialize_framed_snapshot_to_seekable_writer(&snap, &mut writer).unwrap_err()
    }

    #[test]
    fn streaming_serialization_payload_and_short_write_errors_are_typed_io() {
        for mode in [StreamingFaultMode::PayloadWrite, StreamingFaultMode::ShortThenPayloadWrite] {
            let err = streaming_fault_result(mode);
            assert!(matches!(err, FramedSnapshotWriteError::Io(_)), "unexpected error classification: {err:?}");
        }
    }

    #[test]
    fn streaming_serialization_initial_and_final_seek_errors_are_typed_io() {
        for mode in [StreamingFaultMode::InitialSeek, StreamingFaultMode::FinalSeek] {
            let err = streaming_fault_result(mode);
            assert!(matches!(err, FramedSnapshotWriteError::Io(_)), "unexpected error classification: {err:?}");
        }
    }

}
