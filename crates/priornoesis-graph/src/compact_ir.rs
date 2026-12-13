use crate::arena::{CompactInternIndex, StringId, TextBlobArena};
use crate::dep_store::{CompactFileId, DependencyStore};
use crate::ir::{
    FileIrSummary, UnresolvedReference, EdgeProvenanceKind, IrIdentityStability, IrInvariantError, IrResolutionCompleteness,
    NodeIdentityKind, UnresolvedRefKind, UnresolvedRefReason,
};
#[cfg(feature = "compact-test-support")]
use crate::ir::{GoFileOwnershipMeta, GraphIr};
#[cfg(any(test, feature = "compact-test-support"))]
use crate::ir::{IrEdge, IrNode};
use crate::resource::{BudgetedVec, CapacityClass, ResourceBudgetError, ResourceGovernor};
#[cfg(feature = "compact-test-support")]
use crate::FileCapability;
use crate::{Confidence, RelationKind};
#[cfg(feature = "compact-test-support")]
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CompactIrError {
    #[error(transparent)]
    Resource(#[from] ResourceBudgetError),
    #[error("node key not represented in compact store: {0}")]
    MissingNode(String),
    #[error("file path not represented in compact store: {0}")]
    MissingFile(String),
    #[error("kind vocabulary exhausted")]
    KindVocabularyExhausted,
    #[error("invalid compact reference")]
    InvalidReference,
}

/// Error type of the direct compact validator (`validate_invariants_direct`).
/// `Legacy` carries the accepted `GraphIr` validator's exact error (identity and
/// fields) for every invalid state representable in a completed compact store.
/// `InvalidReference` is reserved for compact-specific structural faults that have
/// no legacy counterpart (out-of-bounds numeric references, undecodable packed
/// tags, malformed dependency representation, duplicate physical records); such
/// states are rejected during `from_legacy_graph_ir` conversion or are only
/// reachable by mutating a completed store, never by converting a legacy graph.
#[derive(Debug, Error)]
pub enum CompactValidationError {
    #[error(transparent)]
    Legacy(#[from] IrInvariantError),
    #[error(transparent)]
    Resource(#[from] ResourceBudgetError),
    #[error("invalid compact reference")]
    InvalidReference,
}

pub const NODE_FLAG_MODULE: u16 = 1 << 0;
pub const NODE_FLAG_ORDINAL: u16 = 1 << 1;
pub const NODE_FLAG_PARSE_ERROR: u16 = 1 << 2;
pub const NODE_FLAG_NON_PREFIX_KEY: u16 = 1 << 3;
pub const NODE_FLAG_CANONICAL_MISMATCH: u16 = 1 << 4;

#[derive(Debug, Clone, Copy)]
pub struct FileAuxRec {
    pub content_blake3: Option<StringId>,
    pub body_fp: Option<StringId>,
    pub resolution_fp: Option<StringId>,
}

#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct FileCompactRec {
    pub path: StringId,
    pub module_name: StringId,
    pub content_blake3: [u8; 32],
    pub body_fp: [u8; 16],
    pub resolution_fp: [u8; 16],
    pub completeness: u8,
    pub has_wildcard_import: u8,
    pub analysis_tier: u8,
    pub fingerprint_flags: u8,
    pub parse_error_count: u32,
    pub unresolved_references: u32,
    pub cap_language: StringId,
    pub parse_status: StringId,
    pub symbol_resolution: StringId,
    pub call_graph: StringId,
    pub node_range: (u32, u32),
    pub aux_index: u32,
}

#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct CompactNodeRec {
    pub file_id: u32,
    pub key_suffix: StringId,
    pub name: StringId,
    pub container: Option<StringId>,
    pub qname_override: Option<StringId>,
    pub module_override: Option<StringId>,
    pub kind_id: u16,
    pub flags: u16,
    pub start_line: u32,
    pub end_line: u32,
    pub ast_fp: Option<StringId>,
    pub resolution_fp: StringId,
    pub docstring: Option<StringId>,
    pub canonical_override: Option<StringId>,
}

#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct CompactEdgeRec {
    pub src: u32,
    pub dst: u32,
    pub meta_packed: u32,
    pub site_file_id: u32,
    pub site_line: u32,
    pub evidence_aux: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct EdgeAuxRec {
    pub start: u32,
    pub len: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct CompactUnresolvedRec {
    pub file_id: u32,
    pub enclosing_symbol_idx: u32,
    pub line: u32,
    pub kind: u8,
    pub reason_tag: u8,
    pub raw_target: StringId,
    pub extra_start: u32,
    pub extra_len: u32,
    pub detail: Option<StringId>,
}

#[derive(Debug, Clone, Copy)]
pub struct GoOwnershipRec {
    pub file_id: u32,
    pub declared_package: StringId,
    pub is_test_file: u8,
    pub has_build_constraint: u8,
}

pub struct CompactGraphStore {
    pub interner: CompactInternIndex,
    pub blobs: TextBlobArena,
    pub files: BudgetedVec<FileCompactRec>,
    pub file_aux: BudgetedVec<FileAuxRec>,
    pub nodes: BudgetedVec<CompactNodeRec>,
    pub edges: BudgetedVec<CompactEdgeRec>,
    pub edge_aux: BudgetedVec<EdgeAuxRec>,
    pub edge_evidence: BudgetedVec<StringId>,
    pub unresolved: BudgetedVec<CompactUnresolvedRec>,
    pub unresolved_candidates: BudgetedVec<StringId>,
    pub go_ownership: BudgetedVec<GoOwnershipRec>,
    pub kind_vocab: BudgetedVec<StringId>,
    pub dependencies: DependencyStore,
}

fn decode_hex_exact<const N: usize>(raw: &str) -> Option<[u8; N]> {
    if raw.len() != N * 2 || !raw.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    let mut out = [0u8; N];
    for (idx, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&raw[idx * 2..idx * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn relation_tag(v: RelationKind) -> u8 {
    match v {
        RelationKind::Calls => 0,
        RelationKind::ImportsFrom => 1,
        RelationKind::Inherits => 2,
        RelationKind::References => 3,
        RelationKind::IndirectCall => 4,
        RelationKind::RationaleFor => 5,
    }
}

fn relation_from_tag(tag: u8) -> Option<RelationKind> {
    Some(match tag {
        0 => RelationKind::Calls,
        1 => RelationKind::ImportsFrom,
        2 => RelationKind::Inherits,
        3 => RelationKind::References,
        4 => RelationKind::IndirectCall,
        5 => RelationKind::RationaleFor,
        _ => return None,
    })
}

pub fn provenance_tag(v: EdgeProvenanceKind) -> u8 {
    use EdgeProvenanceKind::*;
    match v {
        ExplicitImportModule => 0, ExplicitFromImportSymbol => 1, RelativeImportModule => 2,
        RelativeFromImportSymbol => 3, LexicalDirectCall => 4, ImportedDirectCall => 5,
        ModuleQualifiedCall => 6, SelfDirectMethodCall => 7, ExplicitClassBase => 8,
        LexicalSymbolReference => 9, ImportedSymbolReference => 10, DecoratorReference => 11,
        TypeAnnotationReference => 12, DocstringRationale => 13, ReExportChainImport => 14,
        WildcardImportResolution => 15, ConstructorBindingMethodDispatch => 16,
        TypeAnnotationMethodDispatch => 17, ReturnTypeMethodDispatch => 18,
        InferredReturnCalleeMethodDispatch => 19, InheritedMethodDispatch => 20,
        SuperMethodDispatch => 21, LocalCallableAlias => 22, OverloadImplementationDispatch => 23,
        EsNamedImport => 24, EsDefaultImport => 25, EsNamespaceImport => 26,
        EsSideEffectImport => 27, CommonJsStaticRequire => 28, TypeOnlyImport => 29,
        ImplementsInterface => 30, InterfaceExtends => 31, RustModDeclaration => 32,
        RustUseImport => 33, RustTraitImpl => 34, RustPathCall => 35,
        TsJsReExportChain => 36, TsJsWildcardImport => 37, RustPubUseReExport => 38,
        RustGlobUseImport => 39, RustTraitMethodDispatch => 40, RustTraitInterfaceDispatch => 41,
        RustMacroArgumentCall => 42,
    }
}

fn provenance_from_tag(tag: u8) -> Option<EdgeProvenanceKind> {
    use EdgeProvenanceKind::*;
    Some(match tag {
        0 => ExplicitImportModule, 1 => ExplicitFromImportSymbol, 2 => RelativeImportModule,
        3 => RelativeFromImportSymbol, 4 => LexicalDirectCall, 5 => ImportedDirectCall,
        6 => ModuleQualifiedCall, 7 => SelfDirectMethodCall, 8 => ExplicitClassBase,
        9 => LexicalSymbolReference, 10 => ImportedSymbolReference, 11 => DecoratorReference,
        12 => TypeAnnotationReference, 13 => DocstringRationale, 14 => ReExportChainImport,
        15 => WildcardImportResolution, 16 => ConstructorBindingMethodDispatch,
        17 => TypeAnnotationMethodDispatch, 18 => ReturnTypeMethodDispatch,
        19 => InferredReturnCalleeMethodDispatch, 20 => InheritedMethodDispatch,
        21 => SuperMethodDispatch, 22 => LocalCallableAlias, 23 => OverloadImplementationDispatch,
        24 => EsNamedImport, 25 => EsDefaultImport, 26 => EsNamespaceImport,
        27 => EsSideEffectImport, 28 => CommonJsStaticRequire, 29 => TypeOnlyImport,
        30 => ImplementsInterface, 31 => InterfaceExtends, 32 => RustModDeclaration,
        33 => RustUseImport, 34 => RustTraitImpl, 35 => RustPathCall,
        36 => TsJsReExportChain, 37 => TsJsWildcardImport, 38 => RustPubUseReExport,
        39 => RustGlobUseImport, 40 => RustTraitMethodDispatch, 41 => RustTraitInterfaceDispatch,
        42 => RustMacroArgumentCall,
        _ => return None,
    })
}

fn unresolved_kind_tag(v: UnresolvedRefKind) -> u8 {
    match v {
        UnresolvedRefKind::Import => 0,
        UnresolvedRefKind::Call => 1,
        UnresolvedRefKind::Inheritance => 2,
        UnresolvedRefKind::Reference => 3,
    }
}

#[cfg(feature = "compact-test-support")]
fn unresolved_kind_from_tag(tag: u8) -> Option<UnresolvedRefKind> {
    Some(match tag {
        0 => UnresolvedRefKind::Import,
        1 => UnresolvedRefKind::Call,
        2 => UnresolvedRefKind::Inheritance,
        3 => UnresolvedRefKind::Reference,
        _ => return None,
    })
}

fn unresolved_reason_tag(reason: &UnresolvedRefReason) -> u8 {
    match reason {
        UnresolvedRefReason::ExternalOrMissingModule => 0,
        UnresolvedRefReason::SymbolNotFoundInModule => 1,
        UnresolvedRefReason::UnboundName => 2,
        UnresolvedRefReason::DynamicReceiver => 3,
        UnresolvedRefReason::DynamicCallee => 4,
        UnresolvedRefReason::AmbiguousTarget { .. } => 5,
        UnresolvedRefReason::SnapshotOrdinalOnlyTarget { .. } => 6,
        UnresolvedRefReason::ParseErrorInSite => 7,
        UnresolvedRefReason::WildcardSourceUnavailable => 8,
        UnresolvedRefReason::ReExportCycle => 9,
        UnresolvedRefReason::DynamicImportOrRequire => 10,
        UnresolvedRefReason::UnsupportedBuildConfig { .. } => 11,
        UnresolvedRefReason::MacroOrCfgUnsupported => 12,
        UnresolvedRefReason::UnrepresentableSymbolName => 13,
    }
}

pub const COMPACT_ADAPTER_MAX_TEMP_ITEMS: usize = 1_000_000;

/// Conservative upper-bound accounting for ordinary Vec temporaries used only by the
/// test-support conversion adapter. Rust growth can transiently hold old and replacement
/// allocations; a factor of three per logical item conservatively covers final overcapacity
/// plus reallocation overlap for these bounded vectors. Allocator-internal fragmentation and
/// non-heap inline/container overhead are explicitly outside this managed reservation.
fn adapter_temporary_policy(
    fwd_pair_count: usize,
    rev_pair_count: usize,
    empty_fwd_count: usize,
    empty_rev_count: usize,
    waiter_key_count: usize,
    waiter_file_count: usize,
) -> Result<u64, ResourceBudgetError> {
    let max_count = fwd_pair_count
        .max(rev_pair_count)
        .max(waiter_file_count)
        .max(empty_fwd_count)
        .max(empty_rev_count);
    if max_count > COMPACT_ADAPTER_MAX_TEMP_ITEMS {
        return Err(ResourceBudgetError::CapacityExhausted {
            kind: "compact-test-adapter-input-bound",
            actual: max_count as u64,
            max: COMPACT_ADAPTER_MAX_TEMP_ITEMS as u64,
        });
    }
    let add = |acc: u64, items: usize, bytes: usize| -> Result<u64, ResourceBudgetError> {
        let items =
            u64::try_from(items).map_err(|_| ResourceBudgetError::CapacityArithmeticOverflow {
                phase: "compact-ir",
                resource: "adapter-temp-estimate",
            })?;
        let bytes =
            u64::try_from(bytes).map_err(|_| ResourceBudgetError::CapacityArithmeticOverflow {
                phase: "compact-ir",
                resource: "adapter-temp-estimate",
            })?;
        let item_bytes = items
            .checked_mul(bytes)
            .and_then(|v| v.checked_mul(3))
            .ok_or(ResourceBudgetError::CapacityArithmeticOverflow {
                phase: "compact-ir",
                resource: "adapter-temp-estimate",
            })?;
        acc.checked_add(item_bytes)
            .ok_or(ResourceBudgetError::CapacityArithmeticOverflow {
                phase: "compact-ir",
                resource: "adapter-temp-estimate",
            })
    };
    let pair = std::mem::size_of::<(CompactFileId, CompactFileId)>();
    let fid = std::mem::size_of::<CompactFileId>();
    let row = std::mem::size_of::<(StringId, Vec<CompactFileId>)>();
    let mut total = 0u64;
    total = add(total, fwd_pair_count, pair)?;
    total = add(total, rev_pair_count, pair)?;
    total = add(total, empty_fwd_count, fid)?;
    total = add(total, empty_rev_count, fid)?;
    total = add(total, waiter_key_count, row)?;
    total = add(total, waiter_file_count, fid)?;
    Ok(total)
}

pub fn pack_edge_meta(
    relation: RelationKind,
    confidence: Confidence,
    provenance: EdgeProvenanceKind,
    has_evidence: bool,
) -> u32 {
    let relation = relation_tag(relation) as u32;
    let confidence = match confidence { Confidence::Extracted => 0u32, Confidence::Inferred => 1u32 };
    let prov = provenance_tag(provenance) as u32;
    relation | (confidence << 8) | (prov << 10) | (u32::from(has_evidence) << 18)
}

impl CompactGraphStore {
    pub fn type_layout_report() -> String {
        format!(
            "FileCompactRec size={} align={}; CompactNodeRec size={} align={}; CompactEdgeRec size={} align={}; CompactUnresolvedRec size={} align={}; GoOwnershipRec size={} align={}",
            std::mem::size_of::<FileCompactRec>(), std::mem::align_of::<FileCompactRec>(),
            std::mem::size_of::<CompactNodeRec>(), std::mem::align_of::<CompactNodeRec>(),
            std::mem::size_of::<CompactEdgeRec>(), std::mem::align_of::<CompactEdgeRec>(),
            std::mem::size_of::<CompactUnresolvedRec>(), std::mem::align_of::<CompactUnresolvedRec>(),
            std::mem::size_of::<GoOwnershipRec>(), std::mem::align_of::<GoOwnershipRec>(),
        )
    }

    pub(crate) fn interner_str(&self, id: StringId) -> Option<&str> {
        self.interner.get_str(id)
    }

    pub(crate) fn blob_str(&self, id: StringId) -> Option<&str> {
        self.blobs.get_str(id)
    }

    pub(crate) fn file_path(&self, file_id: u32) -> Option<&str> {
        self.files
            .get(file_id as usize)
            .and_then(|f| self.interner_str(f.path))
    }

    pub(crate) fn canonical_key_for(&self, idx: u32) -> Option<String> {
        let rec = self.nodes.get(idx as usize)?;
        let suffix = self.interner_str(rec.key_suffix)?;
        if rec.flags & NODE_FLAG_NON_PREFIX_KEY != 0 {
            return Some(suffix.to_string());
        }
        let path = self.file_path(rec.file_id)?;
        Some(format!("{path}::{suffix}"))
    }

    fn validation_file_path(&self, file_id: u32) -> Result<String, CompactValidationError> {
        self.file_path(file_id)
            .map(str::to_string)
            .ok_or(CompactValidationError::InvalidReference)
    }

    fn validation_map_key(&self, idx: u32) -> Result<String, CompactValidationError> {
        self.canonical_key_for(idx)
            .ok_or(CompactValidationError::InvalidReference)
    }

    pub(crate) fn validation_map_key_segments(&self, idx: u32) -> Option<([&str; 3], usize)> {
        let rec = self.nodes.get(idx as usize)?;
        let suffix = self.interner_str(rec.key_suffix)?;
        if rec.flags & NODE_FLAG_NON_PREFIX_KEY != 0 {
            return Some(([suffix, "", ""], 1));
        }
        let path = self.file_path(rec.file_id)?;
        Some(([path, "::", suffix], 3))
    }

    pub(crate) fn validation_canonical_segments(
        &self,
        idx: u32,
    ) -> Option<([&str; 3], usize)> {
        let rec = self.nodes.get(idx as usize)?;
        if let Some(override_id) = rec.canonical_override {
            return Some(([self.interner_str(override_id)?, "", ""], 1));
        }
        self.validation_map_key_segments(idx)
    }

    /// Lexicographic comparison of two logical map keys by streaming over their
    /// segments, without materialising either key string.
    pub(crate) fn cmp_validation_map_keys(
        &self,
        a: u32,
        b: u32,
    ) -> Option<std::cmp::Ordering> {
        let (a_segs, a_len) = self.validation_map_key_segments(a)?;
        let (b_segs, b_len) = self.validation_map_key_segments(b)?;
        Some(Self::cmp_validation_segments(
            &a_segs, a_len, &b_segs, b_len,
        ))
    }

    /// Lexicographic comparison of two logical canonical keys (override when
    /// present, otherwise the map key) by streaming segments.
    pub(crate) fn cmp_validation_canonical_keys(
        &self,
        a: u32,
        b: u32,
    ) -> Option<std::cmp::Ordering> {
        let (a_segs, a_len) = self.validation_canonical_segments(a)?;
        let (b_segs, b_len) = self.validation_canonical_segments(b)?;
        Some(Self::cmp_validation_segments(
            &a_segs, a_len, &b_segs, b_len,
        ))
    }

    pub(crate) fn cmp_validation_segments(
        a_segs: &[&str; 3],
        a_len: usize,
        b_segs: &[&str; 3],
        b_len: usize,
    ) -> std::cmp::Ordering {
        let (mut ai, mut apos) = (0usize, 0usize);
        let (mut bi, mut bpos) = (0usize, 0usize);
        loop {
            while ai < a_len && apos >= a_segs[ai].len() {
                ai += 1;
                apos = 0;
            }
            while bi < b_len && bpos >= b_segs[bi].len() {
                bi += 1;
                bpos = 0;
            }
            match (ai < a_len, bi < b_len) {
                (false, false) => return std::cmp::Ordering::Equal,
                (false, true) => return std::cmp::Ordering::Less,
                (true, false) => return std::cmp::Ordering::Greater,
                (true, true) => {}
            }
            // Byte-slice comparison: a byte length is not necessarily a UTF-8
            // char boundary in either segment, so slicing `&str` here can panic
            // on multibyte paths. Rust `str` ordering is byte lexicographic, so
            // comparing the underlying bytes preserves exact legacy ordering
            // without any boundary assumption or normalization.
            let a_seg = a_segs[ai][apos..].as_bytes();
            let b_seg = b_segs[bi][bpos..].as_bytes();
            let n = a_seg.len().min(b_seg.len());
            match a_seg[..n].cmp(&b_seg[..n]) {
                std::cmp::Ordering::Equal => {
                    apos += n;
                    bpos += n;
                }
                other => return other,
            }
        }
    }

    /// Direct invariant validation over this compact store, without reconstructing a
    /// legacy `GraphIr`. This is the S2A consumer entrypoint; no production caller
    /// supplies a `CompactGraphStore` yet (that integration is S3, when language
    /// builders emit compact records directly), so the ordinary production path is
    /// unchanged.
    ///
    /// Semantics mirror `GraphIr::validate_invariants` phase-for-phase, in the same
    /// order, returning the same `IrInvariantError` values for every invalid state
    /// representable in a completed store. Traversal is order-independent:
    /// files are validated strictly sorted by path; the node phase traverses in
    /// legacy map-key string order, the edge phases in legacy logical edge
    /// order, and the Go phase in path order — each via one admitted index
    /// vector sorted by a streaming comparator, never by physical stored order
    /// and never by numeric node-id order.
    ///
    /// Resource ownership: scratch is limited to one governor-admitted
    /// `BudgetedVec<u32>` at a time (per-file unresolved counters, then one
    /// duplicate-check index vector per record family), each dropped/released
    /// before the next phase. No dense dependency group is expanded: group
    /// relations are symmetric by their role definitions once
    /// `DependencyStore::validate_structure` passes, and explicit pairs are
    /// checked against logical union membership by binary search.
    ///
    /// A file belonging to both a Java and a Go dependency group is a structural
    /// fault here: production group installation is language-partitioned, and
    /// the bounded union iterators' two group slices cannot represent both
    /// memberships at once without losing pairs.
    ///
    /// States that conversion rejects earlier (`MissingFile`/`MissingNode` for
    /// dangling file/node references) and compact-only structural faults
    /// (out-of-bounds numeric ids, undecodable packed tags, malformed dependency
    /// representation, duplicate physical records) return
    /// `CompactValidationError::InvalidReference` instead of fabricating a legacy
    /// error whose string fields cannot be represented.
    pub fn validate_invariants_direct(
        &self,
        gov: &mut ResourceGovernor,
    ) -> Result<(), CompactValidationError> {
        // Phase 1 (legacy): edge endpoints, confidence/provenance, ordinal targets.
        // Traversal is in legacy logical edge order via one admitted index
        // vector sorted by the full legacy comparator, so first-error identity
        // is independent of physical stored edge order. Decodability is proven
        // for every record first (see `validation_precheck_edge_decodable`).
        for rec in self.edges.as_slice() {
            self.validation_precheck_edge_decodable(rec)?;
        }
        {
            let mut edge_order = Self::validation_index_vec(
                gov,
                self.edges.len(),
                "validation-edge-order",
            )?;
            edge_order.sort_unstable_by(|&a, &b| {
                self.cmp_validation_edges(a, b)
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            for &edge_idx in edge_order.as_slice() {
                let rec = &self.edges.as_slice()[edge_idx as usize];
            if rec.src as usize >= self.nodes.len() || rec.dst as usize >= self.nodes.len() {
                return Err(CompactValidationError::InvalidReference);
            }
            let relation_tag = (rec.meta_packed & 0xff) as u8;
            if relation_from_tag(relation_tag).is_none() {
                return Err(CompactValidationError::InvalidReference);
            }
            let provenance_tag = ((rec.meta_packed >> 10) & 0xff) as u8;
            let Some(kind) = provenance_from_tag(provenance_tag) else {
                return Err(CompactValidationError::InvalidReference);
            };
            let confidence = if (rec.meta_packed >> 8) & 1 == 0 {
                Confidence::Extracted
            } else {
                Confidence::Inferred
            };
            let expected = kind.expected_confidence();
            if confidence != expected {
                return Err(IrInvariantError::ConfidenceProvenanceMismatch {
                    src: self.validation_map_key(rec.src)?,
                    dst: self.validation_map_key(rec.dst)?,
                    actual: confidence,
                    expected,
                    provenance: kind,
                }
                .into());
            }
            if confidence == Confidence::Extracted {
                let dst_rec = self.nodes.as_slice()[rec.dst as usize];
                if dst_rec.flags & NODE_FLAG_ORDINAL != 0 {
                    return Err(IrInvariantError::ExtractedEdgeToOrdinalTarget {
                        src: self.validation_map_key(rec.src)?,
                        dst: self.validation_map_key(rec.dst)?,
                    }
                    .into());
                }
            }
        }

        } // edge_order scratch dropped here, before dependency-phase scratch

        // Dependency representation must be well-formed before any logical
        // dependency traversal is meaningful. This is a compact-specific
        // structural precondition at the dependency phase; conversion-built
        // stores always satisfy it, so legacy parity is unaffected.
        if self.dependencies.file_count as usize != self.files.len() {
            return Err(CompactValidationError::InvalidReference);
        }
        for pair in self.files.as_slice().windows(2) {
            let prev = self
                .interner_str(pair[0].path)
                .ok_or(CompactValidationError::InvalidReference)?;
            let cur = self
                .interner_str(pair[1].path)
                .ok_or(CompactValidationError::InvalidReference)?;
            if prev >= cur {
                return Err(CompactValidationError::InvalidReference);
            }
        }
        if self.files.as_slice().last().is_some_and(|f| self.interner_str(f.path).is_none()) {
            return Err(CompactValidationError::InvalidReference);
        }
        self.dependencies
            .validate_structure()
            .map_err(|_| CompactValidationError::InvalidReference)?;
        for fid in 0..self.dependencies.file_count as usize {
            let in_java = self
                .dependencies
                .file_to_java_group
                .get(fid)
                .is_some_and(|(group, _)| *group != 0);
            let in_go = self
                .dependencies
                .file_to_go_group
                .get(fid)
                .is_some_and(|(group, _)| *group != 0);
            if in_java && in_go {
                return Err(CompactValidationError::InvalidReference);
            }
        }

        // Phase 2 (legacy): forward dependencies, in file order, explicit targets
        // in CSR order. Group-originated pairs are symmetric by construction once
        // structure validates (see `DependencyStore::validate_structure` and the
        // role definitions in `for_each_forward_dep_bounded`), so only explicit
        // pairs can introduce asymmetry against the logical union relation.
        for fid in 0..self.dependencies.file_count {
            let file = crate::dep_store::CompactFileId(fid);
            for dep in self.dependencies.explicit_forward_deps(file) {
                if dep.0 == fid {
                    let path = self.validation_file_path(fid)?;
                    return Err(IrInvariantError::ReverseDepMismatch {
                        file: path.clone(),
                        target: path,
                    }
                    .into());
                }
                if !self.dependencies.logical_reverse_contains(*dep, file) {
                    return Err(IrInvariantError::ReverseDepMismatch {
                        file: self.validation_file_path(fid)?,
                        target: self.validation_file_path(dep.0)?,
                    }
                    .into());
                }
            }
        }
        // Phase 3 (legacy): reverse dependencies, explicit sources in CSR order.
        for target in 0..self.dependencies.file_count {
            let target_id = crate::dep_store::CompactFileId(target);
            for src in self.dependencies.explicit_reverse_deps(target_id) {
                if !self.dependencies.logical_forward_contains(*src, target_id) {
                    return Err(IrInvariantError::ReverseDepMismatch {
                        file: self.validation_file_path(src.0)?,
                        target: self.validation_file_path(target)?,
                    }
                    .into());
                }
            }
        }

        // Phase 4 (legacy): per-file unresolved-reference counts, file order.
        // Out-of-bounds file ids count toward no file (legacy counts them under
        // their missing path key, which is never compared); they are rejected
        // structurally in phase 7 below.
        {
            let mut counts = gov.budgeted_vec_with_capacity(
                self.files.len(),
                CapacityClass::TransientWorking,
                "compact-ir",
                "validation-unresolved-counts",
            )?;
            counts.try_resize(self.files.len(), 0u32)?;
            for rec in self.unresolved.as_slice() {
                if let Some(slot) = counts.as_mut_slice().get_mut(rec.file_id as usize) {
                    *slot = slot
                        .checked_add(1)
                        .ok_or(CompactValidationError::InvalidReference)?;
                }
            }
            for (fid, file_rec) in self.files.as_slice().iter().enumerate() {
                let actual = counts.as_slice()[fid] as usize;
                if file_rec.unresolved_references as usize != actual {
                    return Err(IrInvariantError::UnresolvedCountMismatch {
                        file: self.validation_file_path(fid as u32)?,
                        capability_count: file_rec.unresolved_references,
                        actual_count: actual,
                    }
                    .into());
                }
            }
        }

        // Phase 5 (legacy): per-node key/file/line/prefix checks, in legacy
        // map-key string order. Stored (file, suffix) tuple order can differ
        // from concatenated map-key order for unusual paths, so traversal uses
        // one admitted index vector sorted by streaming segment comparison
        // (no key strings materialised). Equal adjacent map keys are duplicate
        // logical nodes, which a legacy map cannot represent: structural fault.
        {
            // Decodability precheck: every map-key segment must resolve before
            // sorting, so the comparator is a valid total order on accepted
            // records (undecodable records are compact-only structural faults).
            for (idx, rec) in self.nodes.as_slice().iter().enumerate() {
                if rec.file_id as usize >= self.files.len()
                    || self.validation_map_key_segments(idx as u32).is_none()
                {
                    return Err(CompactValidationError::InvalidReference);
                }
            }
            let mut node_order = Self::validation_index_vec(
                gov,
                self.nodes.len(),
                "validation-node-order",
            )?;
            node_order.sort_unstable_by(|&a, &b| {
                self.cmp_validation_map_keys(a, b)
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            for pair in node_order.as_slice().windows(2) {
                if pair[0] != pair[1]
                    && self.cmp_validation_map_keys(pair[0], pair[1])
                        == Some(std::cmp::Ordering::Equal)
                {
                    return Err(CompactValidationError::InvalidReference);
                }
            }
            for &idx in node_order.as_slice() {
                let rec = &self.nodes.as_slice()[idx as usize];
                let idx = idx as usize;
            let file_rec = self
                .files
                .get(rec.file_id as usize)
                .ok_or(CompactValidationError::InvalidReference)?;
            let path = self
                .interner_str(file_rec.path)
                .ok_or(CompactValidationError::InvalidReference)?;
            let suffix = self
                .interner_str(rec.key_suffix)
                .ok_or(CompactValidationError::InvalidReference)?;
            let non_prefix = rec.flags & NODE_FLAG_NON_PREFIX_KEY != 0;
            // Legacy per-node order: key mismatch, file identity (bounds here:
            // structural), line range, canonical prefix. The node's logical
            // canonical key is its override when present, else its map key.
            let canonical_override = match rec.canonical_override {
                Some(id) => Some(
                    self.interner_str(id)
                        .ok_or(CompactValidationError::InvalidReference)?,
                ),
                None => None,
            };
            if let Some(ov) = canonical_override {
                let equals_map = if non_prefix {
                    ov == suffix
                } else {
                    ov.strip_prefix(path)
                        .is_some_and(|rest| rest.strip_prefix("::") == Some(suffix))
                };
                if !equals_map {
                    return Err(IrInvariantError::NodeKeyMismatch {
                        map_key: self.validation_map_key(idx as u32)?,
                        node_key: ov.to_string(),
                    }
                    .into());
                }
            }
            if rec.start_line > rec.end_line {
                let canonical_key = match canonical_override {
                    Some(ov) => ov.to_string(),
                    None => self.validation_map_key(idx as u32)?,
                };
                return Err(IrInvariantError::InvalidLineRange {
                    canonical_key,
                    start_line: rec.start_line,
                    end_line: rec.end_line,
                }
                .into());
            }
            let canonical_ref: &str = match canonical_override {
                Some(ov) => ov,
                None => suffix,
            };
            let has_prefix = if canonical_override.is_some() {
                canonical_ref
                    .strip_prefix(path)
                    .is_some_and(|rest| rest.starts_with("::"))
            } else if non_prefix {
                canonical_ref
                    .strip_prefix(path)
                    .is_some_and(|rest| rest.starts_with("::"))
            } else {
                true
            };
            if !has_prefix {
                let canonical_key = match canonical_override {
                    Some(ov) => ov.to_string(),
                    None => self.validation_map_key(idx as u32)?,
                };
                return Err(IrInvariantError::NodeKeyFilePrefixMismatch {
                    canonical_key,
                    file_path: path.to_string(),
                }
                .into());
            }
        }

        } // node_order scratch dropped here, before any later-phase scratch

        // Phase 6 (legacy): edge site-file identity, in the same legacy logical
        // edge order as phase 1 (re-sorted with a fresh admitted index vector;
        // decodability was proven at phase 1 entry).
        {
            let mut edge_order = Self::validation_index_vec(
                gov,
                self.edges.len(),
                "validation-edge-order",
            )?;
            edge_order.sort_unstable_by(|&a, &b| {
                self.cmp_validation_edges(a, b)
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            for &edge_idx in edge_order.as_slice() {
                let rec = &self.edges.as_slice()[edge_idx as usize];
                if rec.site_file_id as usize >= self.files.len() {
                    return Err(CompactValidationError::InvalidReference);
                }
            }
        }
        // Phase 7 (legacy): unresolved-reference file identity.
        for rec in self.unresolved.as_slice() {
            if rec.file_id as usize >= self.files.len() {
                return Err(CompactValidationError::InvalidReference);
            }
        }
        // Phase 8 (legacy): dependency and waiter file identity. Structure
        // validation has already bounded every id by the (equal) file count;
        // re-checking here keeps this phase's precedence explicit and local.
        for fid in 0..self.dependencies.file_count {
            let file = crate::dep_store::CompactFileId(fid);
            for dep in self.dependencies.explicit_forward_deps(file) {
                if dep.0 as usize >= self.files.len() {
                    return Err(CompactValidationError::InvalidReference);
                }
            }
        }
        for file in self.dependencies.waiting_files.as_slice() {
            if file.0 as usize >= self.files.len() {
                return Err(CompactValidationError::InvalidReference);
            }
        }

        // Phase 9 (legacy): Go ownership metadata identity and language, in
        // legacy BTreeMap path order. Files were validated strictly sorted by
        // path at the dependency phase, so file_id order is path order and
        // sorting admitted indexes by file_id reproduces it regardless of
        // physical stored ownership record order.
        {
            let mut go_order = Self::validation_index_vec(
                gov,
                self.go_ownership.len(),
                "validation-go-order",
            )?;
            let go_recs = self.go_ownership.as_slice();
            go_order.sort_unstable_by(|&a, &b| {
                go_recs[a as usize].file_id.cmp(&go_recs[b as usize].file_id)
            });
            for &go_idx in go_order.as_slice() {
                let rec = &self.go_ownership.as_slice()[go_idx as usize];
            let file_rec = self
                .files
                .get(rec.file_id as usize)
                .ok_or(CompactValidationError::InvalidReference)?;
            let language = self
                .interner_str(file_rec.cap_language)
                .ok_or(CompactValidationError::InvalidReference)?;
            if language != "go" {
                return Err(IrInvariantError::OwnershipMetaLanguageMismatch {
                    file: self.validation_file_path(rec.file_id)?,
                    language: language.to_string(),
                }
                .into());
            }
        }

        } // go_order scratch dropped here

        // Trailing compact-specific integrity: duplicate physical records that a
        // legacy BTreeMap/BTreeSet projection would silently collapse. Checked
        // last so every legacy-category fault keeps its established precedence.
        self.validation_no_duplicate_edges(gov)?;
        self.validation_no_duplicate_unresolved(gov)?;
        self.validation_no_duplicate_waiter_keys(gov)?;
        Ok(())
    }

    pub(crate) fn validation_index_vec(
        gov: &mut ResourceGovernor,
        len: usize,
        resource: &'static str,
    ) -> Result<BudgetedVec<u32>, CompactValidationError> {
        let mut idx = gov.budgeted_vec_with_capacity(
            len,
            CapacityClass::TransientWorking,
            "compact-ir",
            resource,
        )?;
        idx.try_resize(len, 0u32)?;
        for (pos, slot) in idx.as_mut_slice().iter_mut().enumerate() {
            *slot = u32::try_from(pos).map_err(|_| {
                CompactValidationError::Resource(ResourceBudgetError::CapacityArithmeticOverflow {
                    phase: "compact-ir",
                    resource,
                })
            })?;
        }
        Ok(idx)
    }

    fn validation_no_duplicate_edges(
        &self,
        gov: &mut ResourceGovernor,
    ) -> Result<(), CompactValidationError> {
        fn key(rec: &CompactEdgeRec) -> (u32, u32, u32, u32, u32, u32) {
            (
                rec.src,
                rec.dst,
                rec.meta_packed,
                rec.site_file_id,
                rec.site_line,
                rec.evidence_aux,
            )
        }
        let mut idx = Self::validation_index_vec(gov, self.edges.len(), "validation-edge-duplicates")?;
        let edges = self.edges.as_slice();
        idx.sort_unstable_by(|&a, &b| key(&edges[a as usize]).cmp(&key(&edges[b as usize])));
        if idx
            .as_slice()
            .windows(2)
            .any(|w| key(&edges[w[0] as usize]) == key(&edges[w[1] as usize]))
        {
            return Err(CompactValidationError::InvalidReference);
        }
        Ok(())
    }

    fn validation_no_duplicate_unresolved(
        &self,
        gov: &mut ResourceGovernor,
    ) -> Result<(), CompactValidationError> {
        fn key(rec: &CompactUnresolvedRec) -> (u32, u32, u32, u8, u8, StringId, u32, u32, Option<StringId>) {
            (
                rec.file_id,
                rec.enclosing_symbol_idx,
                rec.line,
                rec.kind,
                rec.reason_tag,
                rec.raw_target,
                rec.extra_start,
                rec.extra_len,
                rec.detail,
            )
        }
        let mut idx = Self::validation_index_vec(
            gov,
            self.unresolved.len(),
            "validation-unresolved-duplicates",
        )?;
        let recs = self.unresolved.as_slice();
        idx.sort_unstable_by(|&a, &b| key(&recs[a as usize]).cmp(&key(&recs[b as usize])));
        if idx
            .as_slice()
            .windows(2)
            .any(|w| key(&recs[w[0] as usize]) == key(&recs[w[1] as usize]))
        {
            return Err(CompactValidationError::InvalidReference);
        }
        Ok(())
    }

    fn validation_no_duplicate_waiter_keys(
        &self,
        gov: &mut ResourceGovernor,
    ) -> Result<(), CompactValidationError> {
        let keys = self.dependencies.waiter_keys.as_slice();
        let mut idx = Self::validation_index_vec(
            gov,
            keys.len(),
            "validation-waiter-key-duplicates",
        )?;
        idx.sort_unstable_by(|&a, &b| keys[a as usize].cmp(&keys[b as usize]));
        if idx
            .as_slice()
            .windows(2)
            .any(|w| keys[w[0] as usize] == keys[w[1] as usize])
        {
            return Err(CompactValidationError::InvalidReference);
        }
        Ok(())
    }

    pub(crate) fn validation_evidence_ids(&self, rec: &CompactEdgeRec) -> Option<&[StringId]> {
        if rec.evidence_aux == 0 {
            return Some(&[]);
        }
        let aux = self.edge_aux.get((rec.evidence_aux - 1) as usize)?;
        let start = aux.start as usize;
        let end = start.checked_add(aux.len as usize)?;
        self.edge_evidence.as_slice().get(start..end)
    }

    /// Decodability precheck for edge sorting: every component of the legacy
    /// edge comparator must resolve for every record before an index sort, so
    /// the comparator is a valid total order on accepted records and never
    /// has to classify an undecodable comparison. Records failing this are
    /// compact-only malformed states (no legacy string form exists for them);
    /// checking them at the edge phase entry is the documented structural
    /// precedence for such states.
    fn validation_precheck_edge_decodable(
        &self,
        rec: &CompactEdgeRec,
    ) -> Result<(), CompactValidationError> {
        if rec.src as usize >= self.nodes.len()
            || rec.dst as usize >= self.nodes.len()
            || rec.site_file_id as usize >= self.files.len()
        {
            return Err(CompactValidationError::InvalidReference);
        }
        self.validation_map_key_segments(rec.src)
            .ok_or(CompactValidationError::InvalidReference)?;
        self.validation_map_key_segments(rec.dst)
            .ok_or(CompactValidationError::InvalidReference)?;
        self.file_path(rec.site_file_id)
            .ok_or(CompactValidationError::InvalidReference)?;
        if relation_from_tag((rec.meta_packed & 0xff) as u8).is_none()
            || provenance_from_tag(((rec.meta_packed >> 10) & 0xff) as u8).is_none()
        {
            return Err(CompactValidationError::InvalidReference);
        }
        let evidence = self
            .validation_evidence_ids(rec)
            .ok_or(CompactValidationError::InvalidReference)?;
        for id in evidence {
            self.blob_str(*id)
                .ok_or(CompactValidationError::InvalidReference)?;
        }
        Ok(())
    }

    /// Legacy `IrEdge` ordering (derived `Ord` over `IrEdge` then
    /// `EdgeProvenance`): src, dst, relation variant, confidence variant,
    /// provenance kind variant, site_file, site_line, evidence strings.
    /// Enum components compare by decoded variant discriminant — the actual
    /// legacy enum ordering — never by packed tag or auxiliary id values.
    /// Returns `None` only for records the decodability precheck rejects.
    fn cmp_validation_edges(&self, a: u32, b: u32) -> Option<std::cmp::Ordering> {
        let ea = &self.edges.as_slice()[a as usize];
        let eb = &self.edges.as_slice()[b as usize];
        for (x, y) in [(ea.src, eb.src), (ea.dst, eb.dst)] {
            match self.cmp_validation_map_keys(x, y)? {
                std::cmp::Ordering::Equal => {}
                other => return Some(other),
            }
        }
        let relation_a = relation_from_tag((ea.meta_packed & 0xff) as u8)? as usize;
        let relation_b = relation_from_tag((eb.meta_packed & 0xff) as u8)? as usize;
        match relation_a.cmp(&relation_b) {
            std::cmp::Ordering::Equal => {}
            other => return Some(other),
        }
        let confidence_a = if (ea.meta_packed >> 8) & 1 == 0 {
            Confidence::Extracted as usize
        } else {
            Confidence::Inferred as usize
        };
        let confidence_b = if (eb.meta_packed >> 8) & 1 == 0 {
            Confidence::Extracted as usize
        } else {
            Confidence::Inferred as usize
        };
        match confidence_a.cmp(&confidence_b) {
            std::cmp::Ordering::Equal => {}
            other => return Some(other),
        }
        let kind_a = provenance_from_tag(((ea.meta_packed >> 10) & 0xff) as u8)? as usize;
        let kind_b = provenance_from_tag(((eb.meta_packed >> 10) & 0xff) as u8)? as usize;
        match kind_a.cmp(&kind_b) {
            std::cmp::Ordering::Equal => {}
            other => return Some(other),
        }
        match self.file_path(ea.site_file_id)?.cmp(self.file_path(eb.site_file_id)?) {
            std::cmp::Ordering::Equal => {}
            other => return Some(other),
        }
        match ea.site_line.cmp(&eb.site_line) {
            std::cmp::Ordering::Equal => {}
            other => return Some(other),
        }
        let evidence_a = self.validation_evidence_ids(ea)?;
        let evidence_b = self.validation_evidence_ids(eb)?;
        for (x, y) in evidence_a.iter().zip(evidence_b.iter()) {
            match self.blob_str(*x)?.cmp(self.blob_str(*y)?) {
                std::cmp::Ordering::Equal => {}
                other => return Some(other),
            }
        }
        Some(evidence_a.len().cmp(&evidence_b.len()))
    }

    fn kind_id(
        kind_vocab: &mut BudgetedVec<StringId>,
        interner: &mut CompactInternIndex,
        kind: &str,
        gov: &mut ResourceGovernor,
    ) -> Result<u16, CompactIrError> {
        for (idx, id) in kind_vocab.as_slice().iter().enumerate() {
            if interner.get_str(*id) == Some(kind) {
                return Ok(idx as u16);
            }
        }
        if kind_vocab.len() >= u16::MAX as usize {
            return Err(CompactIrError::KindVocabularyExhausted);
        }
        let id = interner.intern_str(kind, gov)?;
        kind_vocab.try_push(id)?;
        Ok((kind_vocab.len() - 1) as u16)
    }

    #[cfg(feature = "compact-test-support")]
    pub fn from_legacy_graph_ir(
        ir: &GraphIr,
        gov: &mut ResourceGovernor,
    ) -> Result<Self, CompactIrError> {
        Self::from_legacy_graph_ir_impl(ir, gov)
    }

    #[cfg(feature = "compact-test-support")]
    fn copy_legacy_waiters(
        ir: &GraphIr,
        interner: &mut CompactInternIndex,
        dependencies: &mut DependencyStore,
        gov: &mut ResourceGovernor,
    ) -> Result<(), CompactIrError> {
        let mut waiter_rows = Vec::new();
        for (key, fileset) in &ir.dependencies.unresolved_module_waiters {
            let key_id = interner.intern_str(key, gov)?;
            let mut ids = Vec::new();
            for file in fileset {
                let Some(id) = file_index_in_ir(ir, file) else { return Err(CompactIrError::MissingFile(file.clone())); };
                ids.push(CompactFileId(id));
            }
            waiter_rows.push((key_id, ids));
        }
        Ok(dependencies.replace_waiters(&waiter_rows)?)
    }

    #[cfg(feature = "compact-test-support")]
    fn from_legacy_graph_ir_impl(
        ir: &GraphIr,
        gov: &mut ResourceGovernor,
    ) -> Result<Self, CompactIrError> {
        let mut interner = CompactInternIndex::new(gov)?;
        let blobs = TextBlobArena::new(gov)?;
        let mut files = gov.budgeted_vec(CapacityClass::PersistentGraph, "compact-ir", "files")?;
        let mut file_aux = gov.budgeted_vec(CapacityClass::PersistentGraph, "compact-ir", "file-aux")?;
        let _file_count = u32::try_from(ir.files.len()).map_err(|_| ResourceBudgetError::CapacityExhausted {
            kind: "compact-file-count",
            actual: ir.files.len() as u64,
            max: u64::from(u32::MAX),
        })?;
        for (path, summary) in &ir.files {
            let path_id = interner.intern_str(path, gov)?;
            let module_id = interner.intern_str(&summary.module_name, gov)?;
            let cap_language = interner.intern_str(&summary.capability.language, gov)?;
            let parse_status = interner.intern_str(&summary.capability.parse_status, gov)?;
            let symbol_resolution = interner.intern_str(&summary.capability.symbol_resolution, gov)?;
            let call_graph = interner.intern_str(&summary.capability.call_graph, gov)?;
            let mut flags = 0u8;
            let mut aux_index = u32::MAX;
            let content = decode_hex_exact::<32>(&summary.content_blake3);
            let body = decode_hex_exact::<16>(&summary.body_fp);
            let resolution = decode_hex_exact::<16>(&summary.resolution_fp);
            let mut aux = FileAuxRec { content_blake3: None, body_fp: None, resolution_fp: None };
            if content.is_none() {
                flags |= 1;
                aux.content_blake3 = Some(interner.intern_str(&summary.content_blake3, gov)?);
            }
            if body.is_none() {
                flags |= 2;
                aux.body_fp = Some(interner.intern_str(&summary.body_fp, gov)?);
            }
            if resolution.is_none() {
                flags |= 4;
                aux.resolution_fp = Some(interner.intern_str(&summary.resolution_fp, gov)?);
            }
            if flags != 0 {
                aux_index = file_aux.len() as u32;
                file_aux.try_push(aux)?;
            }
            files.try_push(FileCompactRec {
                path: path_id,
                module_name: module_id,
                content_blake3: content.unwrap_or([0; 32]),
                body_fp: body.unwrap_or([0; 16]),
                resolution_fp: resolution.unwrap_or([0; 16]),
                completeness: match summary.resolution_completeness {
                    IrResolutionCompleteness::ConservativeApproximate => 0,
                    IrResolutionCompleteness::Complete => 1,
                },
                has_wildcard_import: u8::from(summary.has_wildcard_import),
                analysis_tier: summary.capability.analysis_tier,
                fingerprint_flags: flags,
                parse_error_count: summary.parse_error_count,
                unresolved_references: summary.capability.unresolved_references,
                cap_language,
                parse_status,
                symbol_resolution,
                call_graph,
                node_range: (0, 0),
                aux_index,
            })?;
        }

        let mut nodes = gov.budgeted_vec(CapacityClass::PersistentGraph, "compact-ir", "nodes")?;
        let mut kind_vocab = gov.budgeted_vec(CapacityClass::PersistentGraph, "compact-ir", "kind-vocab")?;
        let mut blob_store = blobs;
        for (map_key, node_arc) in &ir.nodes {
            let node = node_arc.as_ref();
            let file_id = ir.files.keys().position(|p| p == &node.file_path).ok_or_else(|| CompactIrError::MissingFile(node.file_path.clone()))? as u32;
            let file_rec = files.as_slice()[file_id as usize];
            let file_path = interner.get_str(file_rec.path).unwrap_or("");
            let prefix = format!("{file_path}::");
            let (suffix_raw, non_prefix) = match map_key.strip_prefix(&prefix) {
                Some(rest) => (rest, false),
                None => (map_key.as_str(), true),
            };
            let key_suffix = interner.intern_str(suffix_raw, gov)?;
            let name = interner.intern_str(&node.name, gov)?;
            let container = match &node.container {
                Some(v) => Some(interner.intern_str(v, gov)?),
                None => None,
            };
            let derived_qname = match &node.container {
                Some(c) if !c.is_empty() => format!("{c}.{}", node.name),
                _ => node.name.clone(),
            };
            let qname_override = if node.qualified_name == derived_qname {
                None
            } else {
                Some(interner.intern_str(&node.qualified_name, gov)?)
            };
            let module_override = if node.module_name == summary_module_name(ir, &node.file_path).unwrap_or_default() {
                None
            } else {
                Some(interner.intern_str(&node.module_name, gov)?)
            };
            let kind_id = Self::kind_id(&mut kind_vocab, &mut interner, &node.kind, gov)?;
            let ast_fp = match &node.ast_v2_fp {
                Some(v) => Some(interner.intern_str(v, gov)?),
                None => None,
            };
            let resolution_fp = interner.intern_str(&node.resolution_fp, gov)?;
            let docstring = match &node.docstring {
                Some(v) => Some(blob_store.append(v.as_bytes(), gov)?),
                None => None,
            };
            let canonical_override = if node.canonical_key != *map_key {
                Some(interner.intern_str(&node.canonical_key, gov)?)
            } else {
                None
            };
            let mut flags = 0u16;
            if node.identity_kind == NodeIdentityKind::Module { flags |= NODE_FLAG_MODULE; }
            if node.identity_stability == IrIdentityStability::SnapshotOrdinalOnly { flags |= NODE_FLAG_ORDINAL; }
            if node.has_parse_error { flags |= NODE_FLAG_PARSE_ERROR; }
            if non_prefix { flags |= NODE_FLAG_NON_PREFIX_KEY; }
            if canonical_override.is_some() { flags |= NODE_FLAG_CANONICAL_MISMATCH; }
            nodes.try_push(CompactNodeRec {
                file_id,
                key_suffix,
                name,
                container,
                qname_override,
                module_override,
                kind_id,
                flags,
                start_line: node.start_line,
                end_line: node.end_line,
                ast_fp,
                resolution_fp,
                docstring,
                canonical_override,
            })?;
        }
        nodes.sort_unstable_by(|a, b| {
            a.file_id.cmp(&b.file_id).then_with(|| {
                let asuf = interner.get_str(a.key_suffix).unwrap_or("");
                let bsuf = interner.get_str(b.key_suffix).unwrap_or("");
                asuf.cmp(bsuf)
            })
        });
        for word in 0..files.len() {
            if let Some(f) = files.get_mut(word) {
                f.node_range = (u32::MAX, 0);
            }
        }
        for (idx, rec) in nodes.as_slice().iter().enumerate() {
            let fid = rec.file_id as usize;
            if let Some(f) = files.get_mut(fid) {
                if f.node_range.0 == u32::MAX {
                    f.node_range.0 = idx as u32;
                }
                f.node_range.1 = idx as u32 + 1;
            }
        }

        let mut lookup_paths = gov.budgeted_vec_with_capacity(
            files.len(),
            CapacityClass::TransientWorking,
            "compact-ir",
            "endpoint-lookup-paths",
        )?;
        for (file_idx, f) in files.as_slice().iter().enumerate() {
            let path_len = interner
                .get_str(f.path)
                .ok_or(CompactIrError::InvalidReference)?
                .len();
            lookup_paths.try_push((file_idx as u32, f.path, path_len))?;
        }
        lookup_paths.as_mut_slice().sort_by(|a, b| b.2.cmp(&a.2));
        let mut edge_aux = gov.budgeted_vec(CapacityClass::PersistentGraph, "compact-ir", "edge-aux")?;
        let mut edge_evidence = gov.budgeted_vec(CapacityClass::PersistentGraph, "compact-ir", "edge-evidence")?;
        let mut edges = gov.budgeted_vec(CapacityClass::PersistentGraph, "compact-ir", "edges")?;
        for edge_arc in &ir.edges {
            let edge = edge_arc.as_ref();
            let src = compact_lookup_after_sort(&interner, &files, &nodes, lookup_paths.as_slice(), &edge.src)
                .ok_or_else(|| CompactIrError::MissingNode(edge.src.clone()))?;
            let dst = compact_lookup_after_sort(&interner, &files, &nodes, lookup_paths.as_slice(), &edge.dst)
                .ok_or_else(|| CompactIrError::MissingNode(edge.dst.clone()))?;
            let site_file_id = ir.files.keys().position(|p| p == &edge.provenance.site_file)
                .ok_or_else(|| CompactIrError::MissingFile(edge.provenance.site_file.clone()))? as u32;
            let mut evidence_handle = 0u32;
            if !edge.provenance.evidence.is_empty() {
                let start = edge_evidence.len() as u32;
                for ev in &edge.provenance.evidence {
                    edge_evidence.try_push(blob_store.append(ev.as_bytes(), gov)?)?;
                }
                evidence_handle = edge_aux.len() as u32 + 1;
                edge_aux.try_push(EdgeAuxRec { start, len: edge.provenance.evidence.len() as u32 })?;
            }
            let meta = pack_edge_meta(edge.relation, edge.confidence, edge.provenance.kind, !edge.provenance.evidence.is_empty());
            edges.try_push(CompactEdgeRec {
                src,
                dst,
                meta_packed: meta,
                site_file_id,
                site_line: edge.provenance.site_line,
                evidence_aux: evidence_handle,
            })?;
        }

        let mut unresolved = gov.budgeted_vec(CapacityClass::PersistentGraph, "compact-ir", "unresolved")?;
        let mut unresolved_candidates = gov.budgeted_vec(CapacityClass::PersistentGraph, "compact-ir", "unresolved-candidates")?;
        for u_arc in &ir.unresolved_references {
            let u = u_arc.as_ref();
            let file_id = ir.files.keys().position(|p| p == &u.file)
                .ok_or_else(|| CompactIrError::MissingFile(u.file.clone()))? as u32;
            let enclosing = match &u.enclosing_symbol {
                Some(key) => compact_lookup_after_sort(&interner, &files, &nodes, lookup_paths.as_slice(), key)
                    .ok_or_else(|| CompactIrError::MissingNode(key.clone()))?,
                None => u32::MAX,
            };
            let raw_target = interner.intern_str(&u.raw_target, gov)?;
            let start = unresolved_candidates.len() as u32;
            let mut detail = None;
            match &u.reason {
                UnresolvedRefReason::AmbiguousTarget { candidates }
                | UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates } => {
                    for c in candidates {
                        unresolved_candidates.try_push(blob_store.append(c.as_bytes(), gov)?)?;
                    }
                }
                UnresolvedRefReason::UnsupportedBuildConfig { detail: d } => {
                    detail = Some(blob_store.append(d.as_bytes(), gov)?);
                }
                _ => {}
            }
            let len = unresolved_candidates.len() as u32 - start;
            unresolved.try_push(CompactUnresolvedRec {
                file_id,
                enclosing_symbol_idx: enclosing,
                line: u.line,
                kind: unresolved_kind_tag(u.kind),
                reason_tag: unresolved_reason_tag(&u.reason),
                raw_target,
                extra_start: start,
                extra_len: len,
                detail,
            })?;
        }

        let mut go_ownership = gov.budgeted_vec(CapacityClass::PersistentGraph, "compact-ir", "go-ownership")?;
        for (path, meta) in &ir.go_file_ownership_meta {
            let file_id = ir.files.keys().position(|p| p == path)
                .ok_or_else(|| CompactIrError::MissingFile(path.clone()))? as u32;
            go_ownership.try_push(GoOwnershipRec {
                file_id,
                declared_package: interner.intern_str(&meta.declared_package, gov)?,
                is_test_file: u8::from(meta.is_test_file),
                has_build_constraint: u8::from(meta.has_build_constraint),
            })?;
        }

        let mut dependencies = DependencyStore::new_for_canonical_paths(ir.files.keys().map(String::as_str), gov)
            .map_err(|e| match e {
                crate::dep_store::GenerationReconcileError::Resource(r) => CompactIrError::Resource(r),
                _ => CompactIrError::InvalidReference,
            })?;
        let fwd_pair_count: usize = ir.dependencies.forward_deps.values().map(|v| v.len()).sum();
        let rev_pair_count: usize = ir.dependencies.reverse_deps.values().map(|v| v.len()).sum();
        let empty_fwd_count: usize = ir
            .dependencies
            .forward_deps
            .values()
            .filter(|v| v.is_empty())
            .count();
        let empty_rev_count: usize = ir
            .dependencies
            .reverse_deps
            .values()
            .filter(|v| v.is_empty())
            .count();
        let waiter_key_count = ir.dependencies.unresolved_module_waiters.len();
        let waiter_file_count: usize = ir
            .dependencies
            .unresolved_module_waiters
            .values()
            .map(|v| v.len())
            .sum();
        // The conversion adapter's unavoidable ordinary Vec temporaries are explicitly
        // input-bounded and separately pre-admitted as transient capacity rather than
        // described as fully managed allocation. Crate-internal production use is limited
        // to the temporary S2D dirty-overlay adapter; public availability remains test-only.
        let conservative_temp_bytes = adapter_temporary_policy(
            fwd_pair_count,
            rev_pair_count,
            empty_fwd_count,
            empty_rev_count,
            waiter_key_count,
            waiter_file_count,
        )?;
        let adapter_temp_reservation = gov.try_admit_guard(
            CapacityClass::TransientWorking,
            "compact-ir",
            "adapter-conversion-temporaries",
            conservative_temp_bytes,
        )?;
        let mut fwd_pairs = Vec::new();
        let mut rev_pairs = Vec::new();
        let mut empty_fwd = Vec::new();
        let mut empty_rev = Vec::new();
        let mut missing_dep = None;
        for (file, depset) in &ir.dependencies.forward_deps {
            let Some(src) = file_index_in_ir(ir, file) else { missing_dep = Some(file.clone()); break };
            if depset.is_empty() { empty_fwd.push(CompactFileId(src)); }
            for dep in depset {
                let Some(dst) = file_index_in_ir(ir, dep) else { missing_dep = Some(dep.clone()); break };
                fwd_pairs.push((CompactFileId(src), CompactFileId(dst)));
            }
            if missing_dep.is_some() { break; }
        }
        if let Some(missing) = missing_dep { return Err(CompactIrError::MissingFile(missing)); }
        for (target, sources) in &ir.dependencies.reverse_deps {
            let Some(dst) = file_index_in_ir(ir, target) else { return Err(CompactIrError::MissingFile(target.clone())); };
            if sources.is_empty() { empty_rev.push(CompactFileId(dst)); }
            for source in sources {
                let Some(src) = file_index_in_ir(ir, source) else { return Err(CompactIrError::MissingFile(source.clone())); };
                rev_pairs.push((CompactFileId(dst), CompactFileId(src)));
            }
        }
        dependencies.replace_explicit(&fwd_pairs, &rev_pairs, &empty_fwd, &empty_rev)?;
        Self::copy_legacy_waiters(ir, &mut interner, &mut dependencies, gov)?;
        drop(fwd_pairs);
        drop(rev_pairs);
        drop(empty_fwd);
        drop(empty_rev);
        drop(adapter_temp_reservation);

        Ok(Self {
            interner,
            blobs: blob_store,
            files,
            file_aux,
            nodes,
            edges,
            edge_aux,
            edge_evidence,
            unresolved,
            unresolved_candidates,
            go_ownership,
            kind_vocab,
            dependencies,
        })
    }

    /// Test-support invariant validation used by parity controls. It detects exact duplicate
    /// compact semantic records even when lossy projection into BTreeMap/BTreeSet would collapse
    /// them, and validates dependency-store compression invariants.
    #[cfg(feature = "compact-test-support")]
    pub fn validate_test_invariants(&self) -> Result<(), CompactIrError> {
        let mut node_keys = std::collections::BTreeSet::new();
        for idx in 0..self.nodes.len() {
            let key = self.canonical_key_for(idx as u32).ok_or(CompactIrError::InvalidReference)?;
            if !node_keys.insert(key) {
                return Err(CompactIrError::InvalidReference);
            }
        }
        let mut edge_keys = std::collections::BTreeSet::new();
        for rec in self.edges.as_slice() {
            let key = (rec.src, rec.dst, rec.meta_packed, rec.site_file_id, rec.site_line, rec.evidence_aux);
            if !edge_keys.insert(key) {
                return Err(CompactIrError::InvalidReference);
            }
        }
        let mut unresolved_keys = std::collections::BTreeSet::new();
        for rec in self.unresolved.as_slice() {
            let key = (rec.file_id, rec.enclosing_symbol_idx, rec.line, rec.kind, rec.reason_tag, rec.raw_target, rec.extra_start, rec.extra_len, rec.detail);
            if !unresolved_keys.insert(key) {
                return Err(CompactIrError::InvalidReference);
            }
        }
        let mut waiter_keys = std::collections::BTreeSet::new();
        for key in self.dependencies.waiter_keys.as_slice() {
            if !waiter_keys.insert(*key) {
                return Err(CompactIrError::InvalidReference);
            }
        }
        self.dependencies.validate_symmetry().map_err(|_| CompactIrError::InvalidReference)?;
        Ok(())
    }

    #[cfg(feature = "compact-test-support")]
    pub fn to_legacy_graph_ir_for_test(&self) -> Result<GraphIr, CompactIrError> {
        let mut out = GraphIr::default();
        for f in self.files.as_slice() {
            let path = self.interner_str(f.path).ok_or(CompactIrError::InvalidReference)?.to_string();
            let module_name = self.interner_str(f.module_name).ok_or(CompactIrError::InvalidReference)?.to_string();
            let aux = if f.aux_index != u32::MAX { self.file_aux.get(f.aux_index as usize).copied() } else { None };
            let fp_string = |bytes: &[u8], aux_id: Option<StringId>, exceptional: bool| -> Result<String, CompactIrError> {
                if exceptional {
                    let id = aux_id.ok_or(CompactIrError::InvalidReference)?;
                    Ok(self.interner_str(id).ok_or(CompactIrError::InvalidReference)?.to_string())
                } else {
                    Ok(hex::encode(bytes))
                }
            };
            let content_blake3 = fp_string(&f.content_blake3, aux.and_then(|a| a.content_blake3), f.fingerprint_flags & 1 != 0)?;
            let body_fp = fp_string(&f.body_fp, aux.and_then(|a| a.body_fp), f.fingerprint_flags & 2 != 0)?;
            let resolution_fp = fp_string(&f.resolution_fp, aux.and_then(|a| a.resolution_fp), f.fingerprint_flags & 4 != 0)?;
            out.files.insert(path, crate::ir::FileIrSummary {
                rel_path: self.interner_str(f.path).ok_or(CompactIrError::InvalidReference)?.to_string(),
                module_name,
                content_blake3,
                body_fp,
                resolution_fp,
                resolution_completeness: match f.completeness {
                    0 => IrResolutionCompleteness::ConservativeApproximate,
                    _ => IrResolutionCompleteness::Complete,
                },
                has_wildcard_import: f.has_wildcard_import != 0,
                parse_error_count: f.parse_error_count,
                capability: FileCapability {
                    language: self.interner_str(f.cap_language).ok_or(CompactIrError::InvalidReference)?.to_string(),
                    analysis_tier: f.analysis_tier,
                    parse_status: self.interner_str(f.parse_status).ok_or(CompactIrError::InvalidReference)?.to_string(),
                    symbol_resolution: self.interner_str(f.symbol_resolution).ok_or(CompactIrError::InvalidReference)?.to_string(),
                    call_graph: self.interner_str(f.call_graph).ok_or(CompactIrError::InvalidReference)?.to_string(),
                    unresolved_references: f.unresolved_references,
                },
            });
        }
        for (idx, rec) in self.nodes.as_slice().iter().enumerate() {
            let map_key = self.canonical_key_for(idx as u32).ok_or(CompactIrError::InvalidReference)?;
            let file_path = self.file_path(rec.file_id).ok_or(CompactIrError::InvalidReference)?.to_string();
            let file_rec = self.files.get(rec.file_id as usize).ok_or(CompactIrError::InvalidReference)?;
            let name = self.interner_str(rec.name).ok_or(CompactIrError::InvalidReference)?.to_string();
            let container = match rec.container {
                Some(id) => Some(self.interner_str(id).ok_or(CompactIrError::InvalidReference)?.to_string()),
                None => None,
            };
            let qualified_name = match rec.qname_override {
                Some(id) => self.interner_str(id).ok_or(CompactIrError::InvalidReference)?.to_string(),
                None => match &container {
                    Some(c) if !c.is_empty() => format!("{c}.{name}"),
                    _ => name.clone(),
                },
            };
            let module_name = match rec.module_override {
                Some(id) => self.interner_str(id).ok_or(CompactIrError::InvalidReference)?.to_string(),
                None => self.interner_str(file_rec.module_name).ok_or(CompactIrError::InvalidReference)?.to_string(),
            };
            let canonical_key = match rec.canonical_override {
                Some(id) => self.interner_str(id).ok_or(CompactIrError::InvalidReference)?.to_string(),
                None => map_key.clone(),
            };
            let kind_id = self.kind_vocab.get(rec.kind_id as usize).copied().ok_or(CompactIrError::InvalidReference)?;
            let docstring = match rec.docstring {
                Some(id) => Some(self.blob_str(id).ok_or(CompactIrError::InvalidReference)?.to_string()),
                None => None,
            };
            let ast_v2_fp = match rec.ast_fp {
                Some(id) => Some(self.interner_str(id).ok_or(CompactIrError::InvalidReference)?.to_string()),
                None => None,
            };
            out.nodes.insert(map_key, Arc::new(IrNode {
                canonical_key,
                file_path,
                module_name,
                container,
                name,
                qualified_name,
                kind: self.interner_str(kind_id).ok_or(CompactIrError::InvalidReference)?.to_string(),
                start_line: rec.start_line,
                end_line: rec.end_line,
                identity_kind: if rec.flags & NODE_FLAG_MODULE != 0 { NodeIdentityKind::Module } else { NodeIdentityKind::Symbol },
                identity_stability: if rec.flags & NODE_FLAG_ORDINAL != 0 { IrIdentityStability::SnapshotOrdinalOnly } else { IrIdentityStability::DurableCanonical },
                has_parse_error: rec.flags & NODE_FLAG_PARSE_ERROR != 0,
                ast_v2_fp,
                resolution_fp: self.interner_str(rec.resolution_fp).ok_or(CompactIrError::InvalidReference)?.to_string(),
                docstring,
            }));
        }
        for rec in self.edges.as_slice() {
            let src_key = self.canonical_key_for(rec.src).ok_or(CompactIrError::InvalidReference)?;
            let dst_key = self.canonical_key_for(rec.dst).ok_or(CompactIrError::InvalidReference)?;
            let site_file = self.file_path(rec.site_file_id).ok_or(CompactIrError::InvalidReference)?.to_string();
            let relation = relation_from_tag((rec.meta_packed & 0xff) as u8).ok_or(CompactIrError::InvalidReference)?;
            let confidence = if (rec.meta_packed >> 8) & 1 == 0 { Confidence::Extracted } else { Confidence::Inferred };
            let prov_kind = provenance_from_tag(((rec.meta_packed >> 10) & 0xff) as u8).ok_or(CompactIrError::InvalidReference)?;
            let mut evidence = Vec::new();
            if rec.evidence_aux != 0 {
                let aux = self.edge_aux.get((rec.evidence_aux - 1) as usize).ok_or(CompactIrError::InvalidReference)?;
                for idx in aux.start..aux.start + aux.len {
                    let id = self.edge_evidence.get(idx as usize).copied().ok_or(CompactIrError::InvalidReference)?;
                    evidence.push(self.blob_str(id).ok_or(CompactIrError::InvalidReference)?.to_string());
                }
            }
            out.edges.insert(Arc::new(crate::ir::IrEdge {
                src: src_key,
                dst: dst_key,
                relation,
                confidence,
                provenance: crate::ir::EdgeProvenance { kind: prov_kind, site_file, site_line: rec.site_line, evidence },
            }));
        }
        for rec in self.unresolved.as_slice() {
            let file = self.file_path(rec.file_id).ok_or(CompactIrError::InvalidReference)?.to_string();
            let enclosing_symbol = if rec.enclosing_symbol_idx == u32::MAX {
                None
            } else {
                Some(self.canonical_key_for(rec.enclosing_symbol_idx).ok_or(CompactIrError::InvalidReference)?)
            };
            let kind = unresolved_kind_from_tag(rec.kind).ok_or(CompactIrError::InvalidReference)?;
            let mut candidates = Vec::new();
            for idx in rec.extra_start..rec.extra_start + rec.extra_len {
                let id = self.unresolved_candidates.get(idx as usize).copied().ok_or(CompactIrError::InvalidReference)?;
                candidates.push(self.blob_str(id).ok_or(CompactIrError::InvalidReference)?.to_string());
            }
            let raw_target = self.interner_str(rec.raw_target).ok_or(CompactIrError::InvalidReference)?.to_string();
            let reason = match rec.reason_tag {
                0 => UnresolvedRefReason::ExternalOrMissingModule,
                1 => UnresolvedRefReason::SymbolNotFoundInModule,
                2 => UnresolvedRefReason::UnboundName,
                3 => UnresolvedRefReason::DynamicReceiver,
                4 => UnresolvedRefReason::DynamicCallee,
                5 => UnresolvedRefReason::AmbiguousTarget { candidates },
                6 => UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates },
                7 => UnresolvedRefReason::ParseErrorInSite,
                8 => UnresolvedRefReason::WildcardSourceUnavailable,
                9 => UnresolvedRefReason::ReExportCycle,
                10 => UnresolvedRefReason::DynamicImportOrRequire,
                11 => UnresolvedRefReason::UnsupportedBuildConfig {
                    detail: self.blob_str(rec.detail.ok_or(CompactIrError::InvalidReference)?).ok_or(CompactIrError::InvalidReference)?.to_string(),
                },
                12 => UnresolvedRefReason::MacroOrCfgUnsupported,
                13 => UnresolvedRefReason::UnrepresentableSymbolName,
                _ => return Err(CompactIrError::InvalidReference),
            };
            out.unresolved_references.insert(Arc::new(crate::ir::UnresolvedReference {
                file,
                enclosing_symbol,
                line: rec.line,
                kind,
                raw_target,
                reason,
            }));
        }
        for file_idx in 0..self.dependencies.file_count {
            let fid = CompactFileId(file_idx);
            let path = self.file_path(file_idx).ok_or(CompactIrError::InvalidReference)?.to_string();
            let mut deps = std::collections::BTreeSet::new();
            self.dependencies.for_each_forward_dep_bounded(fid, usize::MAX, |dep| {
                if let Some(p) = self.file_path(dep.0) {
                    deps.insert(p.to_string());
                }
                true
            });
            if !deps.is_empty() || self.dependencies.has_explicit_empty_forward(fid) {
                out.dependencies.forward_deps.insert(path.clone(), deps);
            }
            let mut revs = std::collections::BTreeSet::new();
            self.dependencies.for_each_reverse_dep_bounded(fid, usize::MAX, |src| {
                if let Some(p) = self.file_path(src.0) {
                    revs.insert(p.to_string());
                }
                true
            });
            if !revs.is_empty() || self.dependencies.has_explicit_empty_reverse(fid) {
                out.dependencies.reverse_deps.insert(path, revs);
            }
        }
        for idx in 0..self.dependencies.waiter_keys.len() {
            let key = self.interner_str(self.dependencies.waiter_keys.as_slice()[idx]).ok_or(CompactIrError::InvalidReference)?.to_string();
            let files = self.dependencies.waiters_for_key(self.dependencies.waiter_keys.as_slice()[idx]);
            let mut set = std::collections::BTreeSet::new();
            for fid in files {
                set.insert(self.file_path(fid.0).ok_or(CompactIrError::InvalidReference)?.to_string());
            }
            out.dependencies.unresolved_module_waiters.insert(key, set);
        }
        for rec in self.go_ownership.as_slice() {
            let file = self.file_path(rec.file_id).ok_or(CompactIrError::InvalidReference)?.to_string();
            out.go_file_ownership_meta.insert(file, GoFileOwnershipMeta {
                declared_package: self.interner_str(rec.declared_package).ok_or(CompactIrError::InvalidReference)?.to_string(),
                is_test_file: rec.is_test_file != 0,
                has_build_constraint: rec.has_build_constraint != 0,
            });
        }
        Ok(out)
    }
}

/// Borrowed declaration fields consumed by the compact sink. The sink's
/// file ID identifies the owner; a separate source path copy is unnecessary.
pub(crate) struct CompactNodeFields<'a> {
    pub(crate) canonical_key: &'a str,
    pub(crate) module_name: &'a str,
    pub(crate) container: Option<&'a str>,
    pub(crate) name: &'a str,
    pub(crate) qualified_name: &'a str,
    pub(crate) kind: &'a str,
    pub(crate) start_line: u32,
    pub(crate) end_line: u32,
    pub(crate) identity_kind: NodeIdentityKind,
    pub(crate) identity_stability: IrIdentityStability,
    pub(crate) has_parse_error: bool,
    pub(crate) ast_v2_fp: Option<&'a str>,
    pub(crate) resolution_fp: &'a str,
    pub(crate) docstring: Option<&'a str>,
}

#[cfg(all(any(test, feature = "compact-test-support"), any(
    feature = "lang-swift", feature = "lang-kotlin", feature = "lang-java",
    feature = "lang-c", feature = "lang-cpp", feature = "lang-bash", feature = "lang-csharp",
)))]
impl CompactNodeFields<'_> {
    pub(crate) fn to_legacy_node(self, file_path: &str) -> IrNode {
        IrNode {
            canonical_key: self.canonical_key.to_owned(),
            file_path: file_path.to_owned(),
            module_name: self.module_name.to_owned(),
            container: self.container.map(str::to_owned),
            name: self.name.to_owned(),
            qualified_name: self.qualified_name.to_owned(),
            kind: self.kind.to_owned(),
            start_line: self.start_line,
            end_line: self.end_line,
            identity_kind: self.identity_kind,
            identity_stability: self.identity_stability,
            has_parse_error: self.has_parse_error,
            ast_v2_fp: self.ast_v2_fp.map(str::to_owned),
            resolution_fp: self.resolution_fp.to_owned(),
            docstring: self.docstring.map(str::to_owned),
        }
    }
}

#[cfg(test)]
impl<'a> From<&'a IrNode> for CompactNodeFields<'a> {
    fn from(node: &'a IrNode) -> Self {
        Self {
            canonical_key: &node.canonical_key,
            module_name: &node.module_name,
            container: node.container.as_deref(),
            name: &node.name,
            qualified_name: &node.qualified_name,
            kind: &node.kind,
            start_line: node.start_line,
            end_line: node.end_line,
            identity_kind: node.identity_kind,
            identity_stability: node.identity_stability,
            has_parse_error: node.has_parse_error,
            ast_v2_fp: node.ast_v2_fp.as_deref(),
            resolution_fp: &node.resolution_fp,
            docstring: node.docstring.as_deref(),
        }
    }
}

pub(crate) struct CompactEdgeFields<'a> {
    pub(crate) src: &'a str,
    pub(crate) dst: &'a str,
    pub(crate) relation: RelationKind,
    pub(crate) confidence: Confidence,
    pub(crate) kind: EdgeProvenanceKind,
    pub(crate) site_file: &'a str,
    pub(crate) site_line: u32,
    pub(crate) evidence: &'a [String],
}

/// A resolved edge whose endpoints have not been lowered to workspace node
/// IDs. The compact metadata word can be carried unchanged into the sink.
#[cfg(any(
    feature = "lang-python", feature = "lang-rust",
    feature = "lang-typescript", feature = "lang-javascript",
    feature = "lang-swift", feature = "lang-kotlin", feature = "lang-go", feature = "lang-java",
    feature = "lang-bash", feature = "lang-c", feature = "lang-cpp", feature = "lang-csharp",
))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PartitionEdge {
    pub(crate) src: String,
    pub(crate) dst: String,
    metadata: u32,
    pub(crate) site_file: String,
    pub(crate) site_line: u32,
    pub(crate) evidence: Vec<String>,
}

#[cfg(any(
    feature = "lang-python", feature = "lang-rust",
    feature = "lang-typescript", feature = "lang-javascript",
    feature = "lang-swift", feature = "lang-kotlin", feature = "lang-go", feature = "lang-java",
    feature = "lang-bash", feature = "lang-c", feature = "lang-cpp", feature = "lang-csharp",
))]
impl PartitionEdge {
    pub(crate) fn new(
        src: impl Into<String>, dst: impl Into<String>, relation: RelationKind, kind: EdgeProvenanceKind,
        site_file: impl Into<String>, site_line: u32, evidence: Vec<String>,
    ) -> Self {
        let metadata = pack_edge_meta(relation, kind.expected_confidence(), kind, !evidence.is_empty());
        Self { src: src.into(), dst: dst.into(), metadata, site_file: site_file.into(), site_line, evidence }
    }

    pub(crate) fn fields(&self) -> CompactEdgeFields<'_> {
        CompactEdgeFields {
            src: &self.src,
            dst: &self.dst,
            relation: relation_from_tag(self.metadata as u8).expect("packed edge relation"),
            confidence: if self.metadata & (1 << 8) == 0 { Confidence::Extracted } else { Confidence::Inferred },
            kind: provenance_from_tag((self.metadata >> 10 & 0xff) as u8).expect("packed edge provenance"),
            site_file: &self.site_file,
            site_line: self.site_line,
            evidence: &self.evidence,
        }
    }

    pub(crate) fn with_confidence(mut self, confidence: Confidence) -> Self {
        self.metadata = (self.metadata & !(1 << 8)) | (u32::from(confidence == Confidence::Inferred) << 8);
        self
    }

    #[cfg(all(test, feature = "lang-rust"))]
    pub(crate) fn set_classification(
        &mut self, relation: RelationKind, kind: EdgeProvenanceKind, confidence: Confidence,
    ) {
        self.metadata = pack_edge_meta(relation, confidence, kind, !self.evidence.is_empty());
    }

    #[cfg(any(test, feature = "compact-test-support"))]
    pub(crate) fn to_legacy_edge(&self) -> IrEdge {
        let fields = self.fields();
        IrEdge {
            src: self.src.clone(),
            dst: self.dst.clone(),
            relation: fields.relation,
            confidence: fields.confidence,
            provenance: crate::ir::EdgeProvenance {
                kind: fields.kind,
                site_file: self.site_file.clone(),
                site_line: self.site_line,
                evidence: self.evidence.clone(),
            },
        }
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-rust",
    feature = "lang-typescript", feature = "lang-javascript",
    feature = "lang-swift", feature = "lang-kotlin", feature = "lang-go", feature = "lang-java",
    feature = "lang-bash", feature = "lang-c", feature = "lang-cpp", feature = "lang-csharp",
))]
impl Ord for PartitionEdge {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let left = self.fields();
        let right = other.fields();
        // V2 preserves the order of the legacy relation and provenance fields.
        (left.src, left.dst, left.relation, left.confidence, left.kind, left.site_file, left.site_line, left.evidence)
            .cmp(&(right.src, right.dst, right.relation, right.confidence, right.kind, right.site_file, right.site_line, right.evidence))
    }
}

#[cfg(any(
    feature = "lang-python", feature = "lang-rust",
    feature = "lang-typescript", feature = "lang-javascript",
    feature = "lang-swift", feature = "lang-kotlin", feature = "lang-go", feature = "lang-java",
    feature = "lang-bash", feature = "lang-c", feature = "lang-cpp", feature = "lang-csharp",
))]
impl PartialOrd for PartitionEdge {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Direct construction for the staged language drivers. File IDs and endpoint
/// IDs become stable when declaration extraction is complete.
pub(crate) struct CompactGraphSink {
    store: CompactGraphStore,
    exceptional_node_keys: BudgetedVec<(StringId, u32)>,
}

impl CompactGraphSink {
    pub(crate) fn new(gov: &mut ResourceGovernor) -> Result<Self, CompactIrError> {
        macro_rules! records {
            ($label:literal) => {
                gov.budgeted_vec(CapacityClass::PersistentGraph, "compact-builder", $label)?
            };
        }
        Ok(Self {
            store: CompactGraphStore {
                interner: CompactInternIndex::new(gov)?,
                blobs: TextBlobArena::new(gov)?,
                files: records!("files"),
                file_aux: records!("file-aux"),
                nodes: records!("nodes"),
                edges: records!("edges"),
                edge_aux: records!("edge-aux"),
                edge_evidence: records!("edge-evidence"),
                unresolved: records!("unresolved"),
                unresolved_candidates: records!("unresolved-candidates"),
                go_ownership: records!("go-ownership"),
                kind_vocab: records!("kind-vocab"),
                dependencies: DependencyStore::new(0, gov)?,
            },
            exceptional_node_keys: gov.budgeted_vec(
                CapacityClass::TransientWorking, "compact-builder", "exceptional-node-keys",
            )?,
        })
    }

    fn checked_index(index: usize, kind: &'static str) -> Result<u32, CompactIrError> {
        u32::try_from(index).ok().filter(|&i| i != u32::MAX).ok_or_else(|| {
            ResourceBudgetError::CapacityExhausted {
                kind, actual: index as u64, max: u64::from(u32::MAX - 1),
            }.into()
        })
    }

    pub(crate) fn emit_file(
        &mut self,
        summary: &FileIrSummary,
        gov: &mut ResourceGovernor,
    ) -> Result<u32, CompactIrError> {
        let id = Self::checked_index(self.store.files.len(), "compact-file-count")?;
        let CompactGraphStore { interner, files, file_aux, .. } = &mut self.store;
        let path = summary.rel_path.as_str();
        let path_id = interner.intern_str(path, gov)?;
        let module_id = interner.intern_str(&summary.module_name, gov)?;
        let cap_language = interner.intern_str(&summary.capability.language, gov)?;
        let parse_status = interner.intern_str(&summary.capability.parse_status, gov)?;
        let symbol_resolution = interner.intern_str(&summary.capability.symbol_resolution, gov)?;
        let call_graph = interner.intern_str(&summary.capability.call_graph, gov)?;
        let mut flags = 0u8;
        let mut aux_index = u32::MAX;
        let content = decode_hex_exact::<32>(&summary.content_blake3);
        let body = decode_hex_exact::<16>(&summary.body_fp);
        let resolution = decode_hex_exact::<16>(&summary.resolution_fp);
        let mut aux = FileAuxRec { content_blake3: None, body_fp: None, resolution_fp: None };
        if content.is_none() {
            flags |= 1;
            aux.content_blake3 = Some(interner.intern_str(&summary.content_blake3, gov)?);
        }
        if body.is_none() {
            flags |= 2;
            aux.body_fp = Some(interner.intern_str(&summary.body_fp, gov)?);
        }
        if resolution.is_none() {
            flags |= 4;
            aux.resolution_fp = Some(interner.intern_str(&summary.resolution_fp, gov)?);
        }
        if flags != 0 {
            aux_index = file_aux.len() as u32;
            file_aux.try_push(aux)?;
        }
        files.try_push(FileCompactRec {
            path: path_id,
            module_name: module_id,
            content_blake3: content.unwrap_or([0; 32]),
            body_fp: body.unwrap_or([0; 16]),
            resolution_fp: resolution.unwrap_or([0; 16]),
            completeness: match summary.resolution_completeness {
                IrResolutionCompleteness::ConservativeApproximate => 0,
                IrResolutionCompleteness::Complete => 1,
            },
            has_wildcard_import: u8::from(summary.has_wildcard_import),
            analysis_tier: summary.capability.analysis_tier,
            fingerprint_flags: flags,
            parse_error_count: summary.parse_error_count,
            unresolved_references: summary.capability.unresolved_references,
            cap_language,
            parse_status,
            symbol_resolution,
            call_graph,
            node_range: (0, 0),
            aux_index,
        })?;
        Ok(id)
    }

    #[cfg(test)]
    pub(crate) fn emit_node(
        &mut self,
        file_id: u32,
        map_key: &str,
        node: &IrNode,
        gov: &mut ResourceGovernor,
    ) -> Result<(), CompactIrError> {
        self.emit_node_fields(file_id, map_key, node.into(), gov)
    }

    pub(crate) fn emit_node_fields(
        &mut self,
        file_id: u32,
        map_key: &str,
        node: CompactNodeFields<'_>,
        gov: &mut ResourceGovernor,
    ) -> Result<(), CompactIrError> {
        Self::checked_index(self.store.nodes.len(), "compact-node-count")?;
        let CompactGraphStore {
            files, nodes, interner, kind_vocab, blobs: blob_store, ..
        } = &mut self.store;
        let file_rec = files.as_slice()[file_id as usize];
        let file_path = interner.get_str(file_rec.path).unwrap_or("");
        let prefixed = map_key.strip_prefix(file_path).and_then(|rest| rest.strip_prefix("::"));
        let (suffix_raw, non_prefix) = match prefixed {
            Some(rest) => (rest, false),
            None => (map_key, true),
        };
        let key_suffix = interner.intern_str(suffix_raw, gov)?;
        let name = interner.intern_str(node.name, gov)?;
        let container = match node.container {
            Some(v) => Some(interner.intern_str(v, gov)?),
            None => None,
        };
        let matches_derived_qname = match node.container.filter(|name| !name.is_empty()) {
            Some(container) => node.qualified_name.strip_prefix(container)
                .and_then(|suffix| suffix.strip_prefix('.')) == Some(node.name),
            None => node.qualified_name == node.name,
        };
        let qname_override = if matches_derived_qname {
            None
        } else {
            Some(interner.intern_str(node.qualified_name, gov)?)
        };
        let module_override = if node.module_name == interner.get_str(file_rec.module_name).unwrap_or("") {
            None
        } else {
            Some(interner.intern_str(node.module_name, gov)?)
        };
        let kind_id = CompactGraphStore::kind_id(kind_vocab, interner, node.kind, gov)?;
        let ast_fp = match node.ast_v2_fp {
            Some(v) => Some(interner.intern_str(v, gov)?),
            None => None,
        };
        let resolution_fp = interner.intern_str(node.resolution_fp, gov)?;
        let docstring = match node.docstring {
            Some(v) => Some(blob_store.append(v.as_bytes(), gov)?),
            None => None,
        };
        let canonical_override = if node.canonical_key != map_key {
            Some(interner.intern_str(node.canonical_key, gov)?)
        } else {
            None
        };
        let mut flags = 0u16;
        if node.identity_kind == NodeIdentityKind::Module { flags |= NODE_FLAG_MODULE; }
        if node.identity_stability == IrIdentityStability::SnapshotOrdinalOnly { flags |= NODE_FLAG_ORDINAL; }
        if node.has_parse_error { flags |= NODE_FLAG_PARSE_ERROR; }
        if non_prefix { flags |= NODE_FLAG_NON_PREFIX_KEY; }
        if canonical_override.is_some() { flags |= NODE_FLAG_CANONICAL_MISMATCH; }
        nodes.try_push(CompactNodeRec {
            file_id,
            key_suffix,
            name,
            container,
            qname_override,
            module_override,
            kind_id,
            flags,
            start_line: node.start_line,
            end_line: node.end_line,
            ast_fp,
            resolution_fp,
            docstring,
            canonical_override,
        })?;
        Ok(())
    }

    pub(crate) fn finalize_nodes(&mut self, gov: &ResourceGovernor) -> Result<(), CompactIrError> {
        let CompactGraphStore { interner, files, nodes, go_ownership, .. } = &mut self.store;
        let mut ids = gov.budgeted_vec_with_capacity(
            files.len(), CapacityClass::TransientWorking, "compact-builder", "file-permutation",
        )?;
        for (i, f) in files.iter().enumerate() {
            ids.try_push((f.path, i as u32))?;
        }
        ids.sort_unstable_by(|a, b| interner.get_str(a.0).cmp(&interner.get_str(b.0)));
        let mut remap = gov.budgeted_vec_with_capacity(
            files.len(), CapacityClass::TransientWorking, "compact-builder", "file-remap",
        )?;
        remap.try_resize(files.len(), 0u32)?;
        for (id, &(_, old)) in ids.iter().enumerate() {
            remap.as_mut_slice()[old as usize] = id as u32;
        }
        files.sort_unstable_by(|a, b| interner.get_str(a.path).cmp(&interner.get_str(b.path)));
        for node in nodes.as_mut_slice() {
            node.file_id = remap.as_slice()[node.file_id as usize];
        }
        for record in go_ownership.as_mut_slice() {
            record.file_id = remap.as_slice()[record.file_id as usize];
        }
        go_ownership.sort_unstable_by(|a, b| a.file_id.cmp(&b.file_id));
        nodes.sort_unstable_by(|a, b| {
            a.file_id.cmp(&b.file_id).then_with(|| {
                interner.get_str(a.key_suffix).cmp(&interner.get_str(b.key_suffix))
            })
        });
        for f in files.as_mut_slice() {
            f.node_range = (u32::MAX, 0);
        }
        for (idx, node) in nodes.iter().enumerate() {
            let f = &mut files.as_mut_slice()[node.file_id as usize];
            if f.node_range.0 == u32::MAX {
                f.node_range.0 = idx as u32;
            }
            f.node_range.1 = idx as u32 + 1;
            if node.flags & NODE_FLAG_NON_PREFIX_KEY != 0 {
                self.exceptional_node_keys.try_push((node.key_suffix, idx as u32))?;
            }
        }
        self.exceptional_node_keys.sort_unstable_by(|a, b| {
            interner.get_str(a.0).cmp(&interner.get_str(b.0))
        });
        self.store.dependencies = DependencyStore::new_for_canonical_paths(
            files.iter().map(|file| interner.get_str(file.path).expect("interned path")), gov,
        ).map_err(|e| match e {
            crate::dep_store::GenerationReconcileError::Resource(e) => CompactIrError::Resource(e),
            _ => CompactIrError::InvalidReference,
        })?;
        Ok(())
    }

    /// Resolve a canonical endpoint by looking up each possible file prefix,
    /// longest first, and searching just that file's sorted node range.
    fn node_id(&self, key: &str) -> Result<u32, CompactIrError> {
        for (split, _) in key.char_indices().rev().filter(|&(i, _)| key[i..].starts_with("::")) {
            let Some(file) = self.find_file_id(&key[..split]) else { continue };
            let (start, end) = self.store.files.as_slice()[file.0 as usize].node_range;
            if start >= end {
                continue;
            }
            let suffix = &key[split + 2..];
            let range = &self.store.nodes.as_slice()[start as usize..end as usize];
            if let Ok(i) = range.binary_search_by(|node| {
                self.store.interner_str(node.key_suffix).unwrap_or("").cmp(suffix)
            }) {
                if range[i].flags & NODE_FLAG_NON_PREFIX_KEY == 0 {
                    return Ok(start + i as u32);
                }
            }
        }
        let keys = self.exceptional_node_keys.as_slice();
        keys.binary_search_by(|&(id, _)| self.store.interner_str(id).unwrap_or("").cmp(key))
            .map(|i| keys[i].1)
            .map_err(|_| CompactIrError::MissingNode(key.to_owned()))
    }

    fn find_file_id(&self, path: &str) -> Option<CompactFileId> {
        self.store.files.as_slice().binary_search_by(|file| {
            self.store.interner_str(file.path).unwrap_or("").cmp(path)
        }).ok().map(|i| CompactFileId(i as u32))
    }

    pub(crate) fn file_id(&self, path: &str) -> Result<CompactFileId, CompactIrError> {
        self.find_file_id(path).ok_or_else(|| CompactIrError::MissingFile(path.to_owned()))
    }

    pub(crate) fn update_file(
        &mut self, summary: &FileIrSummary, gov: &mut ResourceGovernor,
    ) -> Result<(), CompactIrError> {
        let id = self.file_id(&summary.rel_path)?.0 as usize;
        let old = self.store.files.as_slice()[id];
        self.emit_file(summary, gov)?;
        let mut entry = self.store.files.pop().ok_or(CompactIrError::InvalidReference)?;
        entry.node_range = old.node_range;
        self.store.files.as_mut_slice()[id] = entry;
        Ok(())
    }

    #[cfg(feature = "lang-python")]
    pub(crate) fn emit_edge_fields(
        &mut self, edge: CompactEdgeFields<'_>, gov: &mut ResourceGovernor,
    ) -> Result<(), CompactIrError> {
        let src = self.node_id(edge.src)?;
        let dst = self.node_id(edge.dst)?;
        let site_file_id = self.file_id(edge.site_file)?.0;
        self.encode_edge(edge, src, dst, site_file_id, gov)
    }

    #[cfg(any(
        feature = "lang-python", feature = "lang-rust",
        feature = "lang-typescript", feature = "lang-javascript",
        feature = "lang-swift", feature = "lang-kotlin", feature = "lang-go", feature = "lang-java",
        feature = "lang-bash", feature = "lang-c", feature = "lang-cpp", feature = "lang-csharp",
    ))]
    pub(crate) fn emit_partition_edge(
        &mut self, edge: &PartitionEdge, gov: &mut ResourceGovernor,
    ) -> Result<(), CompactIrError> {
        let src = self.node_id(&edge.src)?;
        let dst = self.node_id(&edge.dst)?;
        let file = self.file_id(&edge.site_file)?.0;
        self.append_edge(src, dst, file, edge.site_line, edge.metadata, &edge.evidence, gov)
    }

    #[cfg(feature = "lang-python")]
    fn encode_edge(
        &mut self, edge: CompactEdgeFields<'_>, src: u32, dst: u32, site_file_id: u32,
        gov: &mut ResourceGovernor,
    ) -> Result<(), CompactIrError> {
        let metadata = pack_edge_meta(edge.relation, edge.confidence, edge.kind, !edge.evidence.is_empty());
        self.append_edge(src, dst, site_file_id, edge.site_line, metadata, edge.evidence, gov)
    }

    fn append_edge(
        &mut self, src: u32, dst: u32, site_file_id: u32, site_line: u32,
        meta_packed: u32, evidence: &[String], gov: &mut ResourceGovernor,
    ) -> Result<(), CompactIrError> {
        let CompactGraphStore { blobs: blob_store, edge_aux, edge_evidence, edges, .. } =
            &mut self.store;
        let mut evidence_handle = 0u32;
        if !evidence.is_empty() {
            let start = edge_evidence.len() as u32;
            for text in evidence {
                edge_evidence.try_push(blob_store.append(text.as_bytes(), gov)?)?;
            }
            evidence_handle = edge_aux.len() as u32 + 1;
            edge_aux.try_push(EdgeAuxRec { start, len: evidence.len() as u32 })?;
        }
        edges.try_push(CompactEdgeRec {
            src, dst, meta_packed, site_file_id, site_line, evidence_aux: evidence_handle,
        })?;
        Ok(())
    }

    pub(crate) fn emit_unresolved(
        &mut self, u: &UnresolvedReference, gov: &mut ResourceGovernor,
    ) -> Result<(), CompactIrError> {
        let file_id = self.file_id(&u.file)?.0;
        let enclosing = match &u.enclosing_symbol {
            Some(key) => self.node_id(key)?,
            None => u32::MAX,
        };
        self.encode_unresolved(u, file_id, enclosing, gov)
    }

    fn encode_unresolved(
        &mut self, u: &UnresolvedReference, file_id: u32, enclosing: u32,
        gov: &mut ResourceGovernor,
    ) -> Result<(), CompactIrError> {
        let CompactGraphStore {
            unresolved, unresolved_candidates, interner, blobs: blob_store, ..
        } = &mut self.store;
        let raw_target = interner.intern_str(&u.raw_target, gov)?;
        let start = unresolved_candidates.len() as u32;
        let mut detail = None;
        match &u.reason {
            UnresolvedRefReason::AmbiguousTarget { candidates }
            | UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates } => {
                for c in candidates {
                    unresolved_candidates.try_push(blob_store.append(c.as_bytes(), gov)?)?;
                }
            }
            UnresolvedRefReason::UnsupportedBuildConfig { detail: d } => {
                detail = Some(blob_store.append(d.as_bytes(), gov)?);
            }
            _ => {}
        }
        let len = unresolved_candidates.len() as u32 - start;
        unresolved.try_push(CompactUnresolvedRec {
            file_id,
            enclosing_symbol_idx: enclosing,
            line: u.line,
            kind: unresolved_kind_tag(u.kind),
            reason_tag: unresolved_reason_tag(&u.reason),
            raw_target,
            extra_start: start,
            extra_len: len,
            detail,
        })?;
        Ok(())
    }

    pub(crate) fn emit_go_ownership(
        &mut self, file_id: u32, meta: &crate::ir::GoFileOwnershipMeta,
        gov: &mut ResourceGovernor,
    ) -> Result<(), CompactIrError> {
        self.store.go_ownership.try_push(GoOwnershipRec {
            file_id,
            declared_package: self.store.interner.intern_str(&meta.declared_package, gov)?,
            is_test_file: u8::from(meta.is_test_file),
            has_build_constraint: u8::from(meta.has_build_constraint),
        })?;
        Ok(())
    }

    pub(crate) fn install_java_group(
        &mut self, root: &str, package: &str, providers: &[CompactFileId],
        consumers: &[CompactFileId], gov: &mut ResourceGovernor,
    ) -> Result<(), CompactIrError> {
        let root = self.store.interner.intern_str(root, gov)?;
        let package = self.store.interner.intern_str(package, gov)?;
        self.store.dependencies.install_java_group(root, package, providers, consumers)?;
        Ok(())
    }

    #[cfg(feature = "lang-go")]
    pub(crate) fn install_go_group(
        &mut self,
        dir: &str,
        package: &str,
        non_test: &[CompactFileId],
        white_box: &[CompactFileId],
        black_box: &[CompactFileId],
        gov: &mut ResourceGovernor,
    ) -> Result<(), CompactIrError> {
        let dir = self.store.interner.intern_str(dir, gov)?;
        let package = self.store.interner.intern_str(package, gov)?;
        self.store.dependencies.install_go_group(dir, package, non_test, white_box, black_box)?;
        Ok(())
    }

    pub(crate) fn intern(
        &mut self, text: &str, gov: &mut ResourceGovernor,
    ) -> Result<StringId, CompactIrError> {
        Ok(self.store.interner.intern_str(text, gov)?)
    }

    pub(crate) fn finish(self) -> CompactGraphStore {
        self.store
    }
}

#[cfg(feature = "compact-test-support")]
fn summary_module_name(ir: &GraphIr, path: &str) -> Option<String> {
    ir.files.get(path).map(|f| f.module_name.clone())
}

#[cfg(feature = "compact-test-support")]
fn file_index_in_ir(ir: &GraphIr, path: &str) -> Option<u32> {
    ir.files.keys().position(|p| p == path).map(|v| v as u32)
}

fn compact_lookup_after_sort(
    interner: &CompactInternIndex,
    _files: &BudgetedVec<FileCompactRec>,
    nodes: &BudgetedVec<CompactNodeRec>,
    lookup_paths: &[(u32, StringId, usize)],
    key: &str,
) -> Option<u32> {
    // File paths may themselves contain `::`. Try represented file-path
    // prefixes in precomputed descending length order; then use the physical
    // node ordering `(file_id, key_suffix)` for the bounded binary search.
    // No per-endpoint allocation or re-sorting occurs here.
    for &(file_id, path_id, _) in lookup_paths {
        let path = interner.get_str(path_id)?;
        let Some(suffix) = key.strip_prefix(path).and_then(|rest| rest.strip_prefix("::")) else {
            continue;
        };
        let mut lo = 0usize;
        let mut hi = nodes.len();
        while lo < hi {
            let mid = (lo + hi) / 2;
            let rec = nodes.as_slice()[mid];
            let keysuf = interner.get_str(rec.key_suffix).unwrap_or("");
            let cmp = rec.file_id.cmp(&file_id).then_with(|| keysuf.cmp(suffix));
            if cmp == std::cmp::Ordering::Less { lo = mid + 1; } else { hi = mid; }
        }
        if let Some(rec) = nodes.get(lo) {
            if rec.file_id == file_id
                && interner.get_str(rec.key_suffix) == Some(suffix)
                && rec.flags & NODE_FLAG_NON_PREFIX_KEY == 0
            {
                return Some(lo as u32);
            }
        }
    }
    for (idx, rec) in nodes.as_slice().iter().enumerate() {
        if rec.flags & NODE_FLAG_NON_PREFIX_KEY != 0 && interner.get_str(rec.key_suffix) == Some(key) {
            return Some(idx as u32);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::*;
    use crate::resource::ResourceBudgetConfig;
    use std::collections::BTreeSet;

    fn gov() -> ResourceGovernor {
        ResourceGovernor::new(ResourceBudgetConfig::default())
    }

    fn synthetic_graph() -> GraphIr {
        let mut ir = GraphIr::default();
        ir.files.insert("a.py".into(), FileIrSummary {
            rel_path: "a.py".into(), module_name: "a".into(),
            content_blake3: "00".repeat(32), body_fp: "11".repeat(16), resolution_fp: "22".repeat(16),
            resolution_completeness: IrResolutionCompleteness::Complete,
            has_wildcard_import: false, parse_error_count: 0,
            capability: FileCapability { language: "python".into(), analysis_tier: 1, parse_status: "ok".into(), symbol_resolution: "complete".into(), call_graph: "complete".into(), unresolved_references: 1 },
        });
        let key = "a.py::f#function".to_string();
        ir.nodes.insert(key.clone(), Arc::new(IrNode {
            canonical_key: key.clone(), file_path: "a.py".into(), module_name: "a".into(),
            container: None, name: "f".into(), qualified_name: "f".into(), kind: "function".into(),
            start_line: 1, end_line: 2, identity_kind: NodeIdentityKind::Symbol,
            identity_stability: IrIdentityStability::DurableCanonical, has_parse_error: false,
            ast_v2_fp: Some("not-hex".into()), resolution_fp: "22".repeat(16), docstring: Some("doc".into()),
        }));
        ir.edges.insert(Arc::new(IrEdge::new(key.clone(), key.clone(), RelationKind::Calls, EdgeProvenanceKind::LexicalDirectCall, "a.py", 1, vec!["ev".into()])));
        ir.unresolved_references.insert(Arc::new(UnresolvedReference {
            file: "a.py".into(), enclosing_symbol: Some(key), line: 1, kind: UnresolvedRefKind::Import,
            raw_target: "missing".into(), reason: UnresolvedRefReason::AmbiguousTarget { candidates: vec!["x".into(), "y".into()] },
        }));
        let mut deps = BTreeSet::new(); deps.insert("a.py".to_string());
        ir.dependencies.forward_deps.insert("a.py".into(), deps);
        ir.dependencies.rebuild_from_forward();
        ir
    }

    #[test]
    fn synthetic_roundtrip_preserves_logical_records() {
        let mut gov = gov();
        let mut ir = synthetic_graph();
        ir.edges.clear();
        ir.dependencies.forward_deps.clear();
        ir.dependencies.reverse_deps.clear();
        let compact = CompactGraphStore::from_legacy_graph_ir(&ir, &mut gov).unwrap();
        let roundtrip = compact.to_legacy_graph_ir_for_test().unwrap();
        assert_eq!(roundtrip, ir);
    }

    #[test]
    fn adapter_temporary_policy_covers_all_temporary_families_and_enforces_bound() {
        let covered = adapter_temporary_policy(2, 3, 1, 1, 2, 4).unwrap();
        assert!(covered > 0);
        let omitted_empty = adapter_temporary_policy(2, 3, 0, 0, 2, 4).unwrap();
        assert!(covered > omitted_empty, "empty-key vectors must be included in conservative accounting");
        assert!(adapter_temporary_policy(COMPACT_ADAPTER_MAX_TEMP_ITEMS + 1, 0, 0, 0, 0, 0).is_err());
        assert!(adapter_temporary_policy(0, 0, 0, 0, 0, COMPACT_ADAPTER_MAX_TEMP_ITEMS + 1).is_err());
    }

}
