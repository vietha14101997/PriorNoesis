//! Direct compact-store CSR compilation (S2C). This module consumes
//! `CompactGraphStore` records directly; it never reconstructs `GraphIr`,
//! `IrNode`, or `IrEdge` collections as a compatibility bridge.

use super::{
    ATANH_K_192, CURRENT_ABI_FLAGS, CompactEdge, CompactFileCapability, CsrBuildError,
    CsrGraphSnapshot, CsrHeaderMetadata, FileKind, FileRecord, IndexBuildLimits, IndexHeader,
    JEVIDX_FORMAT_VERSION, JEVIDX_MAGIC, MAX_INDEX_TERM_BYTES, NodeRecord, append_string_checked,
    atanh2_enclosure, check_index_budget, checked_u32, compute_idf_q16_with_ln2,
    compute_posting_score_q16, extract_ast_fp_prefix, limit_err, tokenize_field_with_scratch,
    u8_to_confidence, u8_to_relation,
};
use crate::compact_ir::{CompactGraphStore, NODE_FLAG_MODULE, NODE_FLAG_PARSE_ERROR};
use crate::leiden::{CompactCommunityAssignment, CompactLeidenHandoff, OverlayZeroCommunityAssignment};

fn invalid_input(msg: impl Into<String>) -> CsrBuildError {
    CsrBuildError::InvalidCompactInput(msg.into())
}

fn compact_err() -> CsrBuildError {
    CsrBuildError::InvalidCompactInput("invalid compact reference".to_string())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CommunityCompilationMode {
    Production,
    GovernedPublication,
    OverlayZeroCommunity,
}

fn controlled_vec_with_capacity<T>(
    capacity: usize,
    resource: &'static str,
) -> Result<Vec<T>, CsrBuildError> {
    let bytes = (capacity as u64)
        .checked_mul(std::mem::size_of::<T>() as u64)
        .ok_or_else(|| limit_err(resource, u64::MAX, u64::MAX))?;
    let mut v = Vec::new();
    v.try_reserve_exact(capacity)
        .map_err(|_| limit_err(resource, bytes, u64::MAX))?;
    Ok(v)
}

fn controlled_clone_slice<T: Clone>(
    slice: &[T],
    resource: &'static str,
) -> Result<Vec<T>, CsrBuildError> {
    let mut out = controlled_vec_with_capacity(slice.len(), resource)?;
    out.extend_from_slice(slice);
    Ok(out)
}

fn append_string_bounded(
    arena: &mut Vec<u8>,
    value: &str,
    field: &'static str,
) -> Result<(u32, u16), CsrBuildError> {
    let end = arena
        .len()
        .checked_add(value.len())
        .ok_or_else(|| limit_err("string_arena", u64::MAX, arena.capacity() as u64))?;
    if end > arena.capacity() {
        return Err(limit_err(
            "string_arena",
            end as u64,
            arena.capacity() as u64,
        ));
    }
    append_string_checked(arena, value, field)
}

fn canonical_key_len(store: &CompactGraphStore, idx: u32) -> Result<u64, CsrBuildError> {
    let (segs, len) = store
        .validation_canonical_segments(idx)
        .ok_or_else(compact_err)?;
    let mut total = 0u64;
    for part in segs.iter().take(len) {
        total = total
            .checked_add(part.len() as u64)
            .ok_or_else(|| limit_err("canonical_key", u64::MAX, u64::from(u32::MAX)))?;
    }
    Ok(total)
}

fn append_canonical_key_checked(
    arena: &mut Vec<u8>,
    store: &CompactGraphStore,
    idx: u32,
) -> Result<(u32, u16), CsrBuildError> {
    let (segs, count) = store
        .validation_canonical_segments(idx)
        .ok_or_else(compact_err)?;
    let total = canonical_key_len(store, idx)?;
    let len_u16 =
        u16::try_from(total).map_err(|_| limit_err("canonical_key", total, u16::MAX as u64))?;
    let off = checked_u32(arena.len(), "string_arena")?;
    let end = (off as u64)
        .checked_add(total)
        .ok_or_else(|| limit_err("string_arena", u64::MAX, u64::from(u32::MAX)))?;
    if end > u64::from(u32::MAX) {
        return Err(limit_err("string_arena", end, u64::from(u32::MAX)));
    }
    for part in segs.iter().take(count) {
        arena.extend_from_slice(part.as_bytes());
    }
    Ok((off, len_u16))
}

fn node_module_valid(store: &CompactGraphStore, store_idx: u32) -> Result<bool, CsrBuildError> {
    let rec = store
        .nodes
        .as_slice()
        .get(store_idx as usize)
        .ok_or_else(compact_err)?;
    if rec.flags & NODE_FLAG_MODULE == 0 {
        return Ok(false);
    }
    let name = store.interner_str(rec.name).ok_or_else(compact_err)?;
    let kind_id = store
        .kind_vocab
        .as_slice()
        .get(rec.kind_id as usize)
        .ok_or_else(compact_err)?;
    let kind = store.interner_str(*kind_id).ok_or_else(compact_err)?;
    let path = store.file_path(rec.file_id).ok_or_else(compact_err)?;
    if kind != "module" || name != "<module>" {
        return Ok(false);
    }
    let (actual, actual_len) = store
        .validation_canonical_segments(store_idx)
        .ok_or_else(compact_err)?;
    let expected = [path, "::", "<module>#module"];
    Ok(
        CompactGraphStore::cmp_validation_segments(&actual, actual_len, &expected, 3)
            == std::cmp::Ordering::Equal,
    )
}

fn admit_empty_posting_offsets(
    gov: &mut crate::resource::ResourceGovernor,
    output_reservation: &mut crate::resource::AdmissionGuard,
    output_upper_bytes: &mut u64,
    typed_admission: bool,
) -> Result<Vec<u32>, CompactCsrFailure> {
    let offset_bytes = std::mem::size_of::<u32>() as u64;
    let guard = gov
        .try_admit_guard(
            crate::resource::CapacityClass::PersistentGraph,
            "direct-compact-csr",
            "retained-csr-index-offsets",
            offset_bytes,
        )
        .map_err(|e| map_resource_failure(e, typed_admission, "retained-output"))?;
    output_reservation.absorb(guard);
    *output_upper_bytes = output_upper_bytes
        .checked_add(offset_bytes)
        .ok_or_else(|| limit_err("csr_retained_output", u64::MAX, u64::MAX))?;
    let mut offsets = controlled_vec_with_capacity(1, "index_posting_offsets")?;
    offsets.push(0);
    Ok(offsets)
}

#[derive(Clone, Copy)]
struct DocTermEntry {
    off: u32,
    len: u8,
    tf: u32,
}

#[derive(Clone, Copy)]
struct VocabSpan {
    off: u32,
    len: u8,
}

#[derive(Clone, Copy)]
struct CompactPosting {
    term_id: u32,
    fid: u32,
    tf: u32,
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn map_resource_failure(
    err: crate::resource::ResourceBudgetError,
    typed_admission: bool,
    what: &str,
) -> CompactCsrFailure {
    if typed_admission {
        CompactCsrFailure::Resource(err)
    } else {
        invalid_input(format!("CSR {what} admission failed before allocation: {err}")).into()
    }
}

fn try_reserve_amortized<T>(
    buf: &mut crate::resource::BudgetedVec<T>,
    needed_cap: usize,
    min_cap: usize,
    resource: &'static str,
) -> Result<(), crate::resource::ResourceBudgetError> {
    if needed_cap <= buf.capacity() {
        return Ok(());
    }
    let mut cap = buf.capacity().max(min_cap);
    while cap < needed_cap {
        cap = cap.checked_mul(2).ok_or(
            crate::resource::ResourceBudgetError::CapacityArithmeticOverflow {
                phase: "direct-compact-csr",
                resource,
            },
        )?;
    }
    let additional = cap - buf.len();
    buf.try_reserve_exact(additional)
}

fn try_extend_amortized(
    buf: &mut crate::resource::BudgetedVec<u8>,
    bytes: &[u8],
    resource: &'static str,
) -> Result<(), crate::resource::ResourceBudgetError> {
    let needed = buf.len().checked_add(bytes.len()).ok_or(
        crate::resource::ResourceBudgetError::CapacityArithmeticOverflow {
            phase: "direct-compact-csr",
            resource,
        },
    )?;
    try_reserve_amortized(buf, needed, 256, resource)?;
    buf.try_extend_from_slice(bytes)
}

fn update_transient_peak(
    peak: &mut u64,
    gov: &crate::resource::ResourceGovernor,
    baseline_transient: u64,
) {
    let cur = gov
        .ledger_snapshot()
        .transient_working_bytes
        .saturating_sub(baseline_transient);
    if cur > *peak {
        *peak = cur;
    }
}

fn file_has_valid_module_node(
    store: &CompactGraphStore,
    canonical_order: &[u32],
    node_range: (u32, u32),
) -> Result<bool, CsrBuildError> {
    let mut count = 0usize;
    for pos in node_range.0..node_range.1 {
        let store_idx = canonical_order[pos as usize];
        let rec = &store.nodes.as_slice()[store_idx as usize];
        if rec.flags & NODE_FLAG_MODULE != 0 {
            if !node_module_valid(store, store_idx)? {
                return Ok(false);
            }
            count += 1;
        }
    }
    Ok(count == 1)
}

fn lookup_doc_slot(
    doc_slots: &[u32],
    doc_terms: &[DocTermEntry],
    doc_arena: &[u8],
    tok: &[u8],
) -> (usize, Option<u32>) {
    let mask = doc_slots.len() - 1;
    let mut slot = (fnv1a64(tok) as usize) & mask;
    loop {
        let val = doc_slots[slot];
        if val == 0 {
            return (slot, None);
        }
        let idx = val - 1;
        let entry = doc_terms[idx as usize];
        let start = entry.off as usize;
        if &doc_arena[start..start + entry.len as usize] == tok {
            return (slot, Some(idx));
        }
        slot = (slot + 1) & mask;
    }
}

fn lookup_vocab_slot(
    vocab_slots: &[u32],
    vocab_spans: &[VocabSpan],
    vocab_arena: &[u8],
    tok: &[u8],
) -> (usize, Option<u32>) {
    let mask = vocab_slots.len() - 1;
    let mut slot = (fnv1a64(tok) as usize) & mask;
    loop {
        let val = vocab_slots[slot];
        if val == 0 {
            return (slot, None);
        }
        let tid = val - 1;
        let span = vocab_spans[tid as usize];
        let start = span.off as usize;
        if &vocab_arena[start..start + span.len as usize] == tok {
            return (slot, Some(tid));
        }
        slot = (slot + 1) & mask;
    }
}

fn posting_capacity_for_len(len: u64) -> u64 {
    if len == 0 {
        0
    } else {
        len.checked_next_power_of_two().unwrap_or(u64::MAX).max(4)
    }
}

/// Compact-input counterpart of the accepted inverted-index builder. It uses a
/// single streaming pass over documents with reusable per-doc hash scratch and
/// governed `BudgetedVec` tables instead of materializing corpus-wide token arrays.
/// Token occurrence order, per-document lexicographic term merge order, global
/// vocabulary identity/order, posting order, scoring arithmetic, and the exact
/// incremental limit/error precedence of the legacy builder are preserved.
#[allow(clippy::too_many_arguments)]
fn build_inverted_index_compact(
    store: &CompactGraphStore,
    files: &[FileRecord],
    canonical_order: &[u32],
    max_field_bytes: usize,
    string_arena: &mut Vec<u8>,
    limits: IndexBuildLimits,
    gov: &mut crate::resource::ResourceGovernor,
    output_reservation: &mut crate::resource::AdmissionGuard,
    output_upper_bytes: &mut u64,
    baseline_transient: u64,
    peak_scratch_upper_bytes: &mut u64,
    typed_admission: bool,
) -> Result<(Vec<(u32, u16)>, Vec<u32>, Vec<u32>, Vec<u32>, Vec<u16>), CompactCsrFailure> {
    use crate::resource::{BudgetedVec, CapacityClass, ResourceBudgetError};
    const PHASE: &str = "direct-compact-csr";

    if files.is_empty() {
        let posting_offsets = admit_empty_posting_offsets(
            gov,
            output_reservation,
            output_upper_bytes,
            typed_admission,
        )?;
        return Ok((Vec::new(), Vec::new(), posting_offsets, Vec::new(), Vec::new()));
    }
    let file_count = files.len() as u64;
    check_index_budget(limits, file_count, 0, 0, 0, 0, 0, 0, 0)?;

    let scratch_elem_bytes = (max_field_bytes as u64)
        .checked_mul(std::mem::size_of::<(usize, char)>() as u64)
        .ok_or_else(|| limit_err("index_tokenizer_scratch", u64::MAX, u64::MAX))?;
    let token_scratch_guard = gov
        .try_admit_guard(
            CapacityClass::TransientWorking,
            PHASE,
            "index-tokenizer-scratch",
            scratch_elem_bytes,
        )
        .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
    let mut token_scratch =
        controlled_vec_with_capacity::<(usize, char)>(max_field_bytes, "index_tokenizer_scratch")?;

    let mut dl_by_fid: BudgetedVec<u32> = gov
        .budgeted_vec_with_capacity(files.len(), CapacityClass::TransientWorking, PHASE, "index-document-lengths")
        .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
    dl_by_fid
        .try_resize(files.len(), 0u32)
        .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;

    let mut doc_arena: BudgetedVec<u8> = gov
        .budgeted_vec(CapacityClass::TransientWorking, PHASE, "index-doc-arena")
        .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
    let mut doc_terms: BudgetedVec<DocTermEntry> = gov
        .budgeted_vec(CapacityClass::TransientWorking, PHASE, "index-doc-terms")
        .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
    let mut doc_slots: BudgetedVec<u32> = gov
        .budgeted_vec_with_capacity(64, CapacityClass::TransientWorking, PHASE, "index-doc-slots")
        .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
    doc_slots
        .try_resize(64, 0u32)
        .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
    let mut doc_touched: BudgetedVec<u32> = gov
        .budgeted_vec(CapacityClass::TransientWorking, PHASE, "index-doc-touched")
        .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
    let mut doc_order: BudgetedVec<u32> = gov
        .budgeted_vec(CapacityClass::TransientWorking, PHASE, "index-doc-order")
        .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;

    let mut vocab_arena: BudgetedVec<u8> = gov
        .budgeted_vec(CapacityClass::TransientWorking, PHASE, "index-vocab-arena")
        .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
    let mut vocab_spans: BudgetedVec<VocabSpan> = gov
        .budgeted_vec(CapacityClass::TransientWorking, PHASE, "index-vocab-spans")
        .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
    let mut vocab_slots: BudgetedVec<u32> = gov
        .budgeted_vec_with_capacity(256, CapacityClass::TransientWorking, PHASE, "index-vocab-slots")
        .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
    vocab_slots
        .try_resize(256, 0u32)
        .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
    let mut term_len: BudgetedVec<u64> = gov
        .budgeted_vec(CapacityClass::TransientWorking, PHASE, "index-term-lengths")
        .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
    let mut term_cap: BudgetedVec<u64> = gov
        .budgeted_vec(CapacityClass::TransientWorking, PHASE, "index-term-capacities")
        .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
    let mut postings: BudgetedVec<CompactPosting> = gov
        .budgeted_vec(CapacityClass::TransientWorking, PHASE, "index-postings")
        .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;

    let mut doc_count: u32 = 0;
    let mut t_total: u64 = 0;
    let mut vocab_count: u64 = 0;
    let mut vocab_bytes: u64 = 0;
    let mut posting_count: u64 = 0;
    let mut posting_cap_total: u64 = 0;

    for (file_idx, file_rec) in files.iter().enumerate() {
        if !file_has_valid_module_node(store, canonical_order, file_rec.node_range)? {
            continue;
        }
        let fid = checked_u32(file_idx, "files")?;
        doc_count = doc_count
            .checked_add(1)
            .ok_or_else(|| limit_err("documents", u64::from(doc_count) + 1, u64::from(u32::MAX)))?;
        let mut doc_dl: u32 = 0;
        let mut doc_unique_terms: u64 = 0;
        let mut doc_term_bytes: u64 = 0;
        let mut resource_err: Option<ResourceBudgetError> = None;

        let mut ingest_doc_token = |tok: &str| -> Result<(), CsrBuildError> {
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
            let tok_bytes = tok.as_bytes();
            let (slot, existing) = lookup_doc_slot(
                doc_slots.as_slice(),
                doc_terms.as_slice(),
                doc_arena.as_slice(),
                tok_bytes,
            );
            if let Some(entry_idx) = existing {
                let entry = &mut doc_terms.as_mut_slice()[entry_idx as usize];
                entry.tf = entry.tf.checked_add(1).ok_or_else(|| {
                    limit_err("doc_tokens", u64::from(entry.tf) + 1, u64::from(u32::MAX))
                })?;
            } else {
                let tok_len = tok_bytes.len() as u64;
                let next_du = doc_unique_terms + 1;
                let next_db = doc_term_bytes.checked_add(tok_len).ok_or_else(|| {
                    limit_err("index_build_bytes", u64::MAX, limits.max_index_build_bytes)
                })?;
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
                let res = (|| -> Result<(), ResourceBudgetError> {
                    let entry_idx = checked_u32(doc_terms.len(), "doc_terms")
                        .map_err(|_| ResourceBudgetError::CapacityExhausted { kind: "doc-terms", actual: doc_terms.len() as u64, max: u64::from(u32::MAX) })?;
                    let off = checked_u32(doc_arena.len(), "doc_arena")
                        .map_err(|_| ResourceBudgetError::CapacityExhausted { kind: "doc-arena", actual: doc_arena.len() as u64, max: u64::from(u32::MAX) })?;
                    let len = u8::try_from(tok_bytes.len())
                        .map_err(|_| ResourceBudgetError::CapacityExhausted { kind: "doc-term-bytes", actual: tok_bytes.len() as u64, max: u64::from(u8::MAX) })?;
                    try_extend_amortized(&mut doc_arena, tok_bytes, "index-doc-arena")?;
                    doc_terms.try_push(DocTermEntry { off, len, tf: 1 })?;
                    doc_slots.as_mut_slice()[slot] = entry_idx + 1;
                    doc_touched.try_push(slot as u32)?;
                    let doubled_terms = doc_terms.len().checked_mul(2).ok_or(
                        ResourceBudgetError::CapacityArithmeticOverflow {
                            phase: PHASE,
                            resource: "index-doc-slots",
                        },
                    )?;
                    if doubled_terms > doc_slots.len() {
                        let new_cap = doc_slots.len().checked_mul(2).ok_or(
                            ResourceBudgetError::CapacityArithmeticOverflow {
                                phase: PHASE,
                                resource: "index-doc-slots",
                            },
                        )?;
                        doc_slots.clear();
                        doc_slots.try_resize(new_cap, 0)?;
                        doc_touched.clear();
                        let mask = new_cap - 1;
                        for (idx, item) in doc_terms.as_slice().iter().enumerate() {
                            let bytes =
                                &doc_arena.as_slice()[item.off as usize..item.off as usize + item.len as usize];
                            let mut s = (fnv1a64(bytes) as usize) & mask;
                            while doc_slots.as_slice()[s] != 0 {
                                s = (s + 1) & mask;
                            }
                            doc_slots.as_mut_slice()[s] = (idx as u32) + 1;
                            doc_touched.try_push(s as u32)?;
                        }
                    }
                    Ok(())
                })();
                if let Err(e) = res {
                    resource_err = Some(e);
                    return Err(limit_err("csr_transient_working", 0, 0));
                }
                doc_unique_terms = next_du;
                doc_term_bytes = next_db;
            }
            doc_dl = doc_dl
                .checked_add(1)
                .ok_or_else(|| limit_err("doc_tokens", u64::MAX, u64::from(u32::MAX)))?;
            t_total = t_total
                .checked_add(1)
                .ok_or_else(|| limit_err("total_tokens", u64::MAX, limits.max_total_tokens))?;
            Ok(())
        };

        let rel_path = store.file_path(file_idx as u32).ok_or_else(compact_err)?;
        let tok_res = (|| -> Result<(), CsrBuildError> {
            tokenize_field_with_scratch(rel_path, &mut token_scratch, &mut ingest_doc_token)?;
            for pos in file_rec.node_range.0..file_rec.node_range.1 {
                let store_idx = canonical_order[pos as usize];
                let rec = &store.nodes.as_slice()[store_idx as usize];
                if rec.flags & NODE_FLAG_MODULE != 0 {
                    continue;
                }
                let name = store.interner_str(rec.name).ok_or_else(compact_err)?;
                tokenize_field_with_scratch(name, &mut token_scratch, &mut ingest_doc_token)?;
                if let Some(container_id) = rec.container {
                    let container = store.interner_str(container_id).ok_or_else(compact_err)?;
                    tokenize_field_with_scratch(container, &mut token_scratch, &mut ingest_doc_token)?;
                }
            }
            Ok(())
        })();
        if let Some(e) = resource_err.take() {
            return Err(map_resource_failure(e, typed_admission, "scratch"));
        }
        tok_res?;

        dl_by_fid.as_mut_slice()[file_idx] = doc_dl;

        doc_order.clear();
        try_reserve_amortized(&mut doc_order, doc_terms.len(), 64, "index-doc-order")
            .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
        for idx in 0..doc_terms.len() {
            doc_order
                .try_push(idx as u32)
                .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
        }
        {
            let terms_slice = doc_terms.as_slice();
            let arena_slice = doc_arena.as_slice();
            doc_order.sort_unstable_by(|&a, &b| {
                let ea = terms_slice[a as usize];
                let eb = terms_slice[b as usize];
                let sa = &arena_slice[ea.off as usize..ea.off as usize + ea.len as usize];
                let sb = &arena_slice[eb.off as usize..eb.off as usize + eb.len as usize];
                sa.cmp(sb)
            });
        }

        for &entry_idx in doc_order.as_slice() {
            let entry = doc_terms.as_slice()[entry_idx as usize];
            let tok_bytes =
                &doc_arena.as_slice()[entry.off as usize..entry.off as usize + entry.len as usize];
            if posting_count >= limits.max_postings {
                return Err(limit_err("postings", posting_count + 1, limits.max_postings).into());
            }
            let (vslot, existing_tid) = lookup_vocab_slot(
                vocab_slots.as_slice(),
                vocab_spans.as_slice(),
                vocab_arena.as_slice(),
                tok_bytes,
            );
            let tid_u32 = if let Some(tid) = existing_tid {
                let tid_usize = tid as usize;
                let old_cap = term_cap.as_slice()[tid_usize];
                let len = term_len.as_slice()[tid_usize];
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
                let new_len = len + 1;
                let new_cap = posting_capacity_for_len(new_len).max(old_cap);
                term_len.as_mut_slice()[tid_usize] = new_len;
                term_cap.as_mut_slice()[tid_usize] = new_cap;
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
                tid
            } else {
                if vocab_count >= limits.max_vocab {
                    return Err(limit_err("vocab", vocab_count + 1, limits.max_vocab).into());
                }
                let next_v = vocab_count + 1;
                let next_vb = vocab_bytes
                    .checked_add(tok_bytes.len() as u64)
                    .ok_or_else(|| {
                        limit_err("index_build_bytes", u64::MAX, limits.max_index_build_bytes)
                    })?;
                let next_p = posting_count + 1;
                let prospective_cap_total = posting_cap_total.checked_add(4).ok_or_else(|| {
                    limit_err("index_build_bytes", u64::MAX, limits.max_index_build_bytes)
                })?;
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
                let new_tid = checked_u32(vocab_spans.len(), "vocab")?;
                let voff = checked_u32(vocab_arena.len(), "vocab")?;
                let vlen = u8::try_from(tok_bytes.len())
                    .map_err(|_| limit_err("vocab", tok_bytes.len() as u64, MAX_INDEX_TERM_BYTES as u64))?;
                try_extend_amortized(&mut vocab_arena, tok_bytes, "index-vocab-arena")
                    .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
                vocab_spans
                    .try_push(VocabSpan { off: voff, len: vlen })
                    .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
                vocab_slots.as_mut_slice()[vslot] = new_tid + 1;
                let doubled_vocab = vocab_spans.len().checked_mul(2).ok_or_else(|| {
                    map_resource_failure(
                        ResourceBudgetError::CapacityArithmeticOverflow {
                            phase: PHASE,
                            resource: "index-vocab-slots",
                        },
                        typed_admission,
                        "scratch",
                    )
                })?;
                if doubled_vocab > vocab_slots.len() {
                    let new_cap = vocab_slots.len().checked_mul(2).ok_or_else(|| {
                        map_resource_failure(
                            ResourceBudgetError::CapacityArithmeticOverflow {
                                phase: PHASE,
                                resource: "index-vocab-slots",
                            },
                            typed_admission,
                            "scratch",
                        )
                    })?;
                    vocab_slots.clear();
                    vocab_slots
                        .try_resize(new_cap, 0)
                        .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
                    update_transient_peak(peak_scratch_upper_bytes, gov, baseline_transient);
                    let mask = new_cap - 1;
                    for (idx, span) in vocab_spans.as_slice().iter().enumerate() {
                        let bytes = &vocab_arena.as_slice()
                            [span.off as usize..span.off as usize + span.len as usize];
                        let mut s = (fnv1a64(bytes) as usize) & mask;
                        while vocab_slots.as_slice()[s] != 0 {
                            s = (s + 1) & mask;
                        }
                        vocab_slots.as_mut_slice()[s] = (idx as u32) + 1;
                    }
                }
                term_len
                    .try_push(1)
                    .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
                term_cap
                    .try_push(4)
                    .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
                vocab_count = next_v;
                vocab_bytes = next_vb;
                posting_count = next_p;
                posting_cap_total = prospective_cap_total;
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
                new_tid
            };
            postings
                .try_push(CompactPosting {
                    term_id: tid_u32,
                    fid,
                    tf: entry.tf,
                })
                .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
        }

        for &slot_idx in doc_touched.as_slice() {
            doc_slots.as_mut_slice()[slot_idx as usize] = 0;
        }
        doc_touched.clear();
        doc_terms.clear();
        doc_arena.clear();
        doc_order.clear();
        update_transient_peak(peak_scratch_upper_bytes, gov, baseline_transient);
    }

    drop(doc_order);
    drop(doc_touched);
    drop(doc_slots);
    drop(doc_terms);
    drop(doc_arena);
    drop(token_scratch);
    drop(token_scratch_guard);
    drop(vocab_slots);
    drop(term_len);
    drop(term_cap);

    if t_total == 0 || vocab_count == 0 || posting_count == 0 {
        let posting_offsets = admit_empty_posting_offsets(
            gov,
            output_reservation,
            output_upper_bytes,
            typed_admission,
        )?;
        return Ok((Vec::new(), Vec::new(), posting_offsets, Vec::new(), Vec::new()));
    }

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
        return Err(limit_err("string_arena", arena_end, u64::from(u32::MAX)).into());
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

    let mut vocab_order: BudgetedVec<u32> = gov
        .budgeted_vec_with_capacity(v_usize, CapacityClass::TransientWorking, PHASE, "index-vocab-order")
        .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
    for tid in 0..v_usize {
        vocab_order
            .try_push(tid as u32)
            .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
    }
    {
        let spans = vocab_spans.as_slice();
        let varena = vocab_arena.as_slice();
        vocab_order.sort_unstable_by(|&a, &b| {
            let sa = spans[a as usize];
            let sb = spans[b as usize];
            let ta = &varena[sa.off as usize..sa.off as usize + sa.len as usize];
            let tb = &varena[sb.off as usize..sb.off as usize + sb.len as usize];
            ta.cmp(tb)
        });
    }
    let mut rank_by_raw_tid: BudgetedVec<u32> = gov
        .budgeted_vec_with_capacity(v_usize, CapacityClass::TransientWorking, PHASE, "index-vocab-ranks")
        .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
    rank_by_raw_tid
        .try_resize(v_usize, 0u32)
        .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
    for (rank, &raw_tid) in vocab_order.as_slice().iter().enumerate() {
        rank_by_raw_tid.as_mut_slice()[raw_tid as usize] = rank as u32;
    }
    update_transient_peak(peak_scratch_upper_bytes, gov, baseline_transient);

    for p in postings.as_mut_slice() {
        p.term_id = rank_by_raw_tid.as_slice()[p.term_id as usize];
    }
    drop(rank_by_raw_tid);
    postings.sort_unstable_by(|a, b| (a.term_id, a.fid).cmp(&(b.term_id, b.fid)));

    let old_arena_cap = string_arena.capacity();
    let needed_arena_cap = string_arena
        .len()
        .checked_add(vb_usize)
        .ok_or_else(|| limit_err("string_arena", u64::MAX, u64::from(u32::MAX)))?;
    if needed_arena_cap > old_arena_cap {
        let delta_bytes = (needed_arena_cap - old_arena_cap) as u64;
        let guard = gov
            .try_admit_guard(
                CapacityClass::PersistentGraph,
                PHASE,
                "retained-csr-arena-terms",
                delta_bytes,
            )
            .map_err(|e| map_resource_failure(e, typed_admission, "retained-output"))?;
        output_reservation.absorb(guard);
        *output_upper_bytes = output_upper_bytes
            .checked_add(delta_bytes)
            .ok_or_else(|| limit_err("csr_retained_output", u64::MAX, u64::MAX))?;

        let overlap_guard = if old_arena_cap > 0 {
            Some(
                gov.try_admit_guard(
                    CapacityClass::TransientWorking,
                    PHASE,
                    "string-arena-realloc-overlap",
                    old_arena_cap as u64,
                )
                .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?,
            )
        } else {
            None
        };
        update_transient_peak(peak_scratch_upper_bytes, gov, baseline_transient);
        string_arena.try_reserve_exact(vb_usize).map_err(|_| {
            limit_err(
                "index_build_bytes",
                vocab_bytes,
                limits.max_index_build_bytes,
            )
        })?;
        drop(overlap_guard);

        let actual_arena_cap = string_arena.capacity();
        if actual_arena_cap > needed_arena_cap {
            let slack_bytes = (actual_arena_cap - needed_arena_cap) as u64;
            let slack_guard = gov
                .try_admit_guard(
                    CapacityClass::PersistentGraph,
                    PHASE,
                    "retained-csr-arena-slack",
                    slack_bytes,
                )
                .map_err(|e| map_resource_failure(e, typed_admission, "retained-output"))?;
            output_reservation.absorb(slack_guard);
            *output_upper_bytes = output_upper_bytes
                .checked_add(slack_bytes)
                .ok_or_else(|| limit_err("csr_retained_output", u64::MAX, u64::MAX))?;
        }
    }

    let index_out_bytes = (v_usize as u64)
        .checked_mul(std::mem::size_of::<(u32, u16)>() as u64 + std::mem::size_of::<u32>() as u64)
        .and_then(|v| {
            v.checked_add(
                (offsets_usize as u64)
                    .checked_mul(std::mem::size_of::<u32>() as u64)?
                    .checked_add((p_usize as u64).checked_mul(
                        std::mem::size_of::<u32>() as u64 + std::mem::size_of::<u16>() as u64,
                    )?)?,
            )
        })
        .ok_or_else(|| limit_err("csr_retained_output", u64::MAX, u64::MAX))?;
    let index_guard = gov
        .try_admit_guard(
            CapacityClass::PersistentGraph,
            PHASE,
            "retained-csr-index-arrays",
            index_out_bytes,
        )
        .map_err(|e| map_resource_failure(e, typed_admission, "retained-output"))?;
    output_reservation.absorb(index_guard);
    *output_upper_bytes = output_upper_bytes
        .checked_add(index_out_bytes)
        .ok_or_else(|| limit_err("csr_retained_output", u64::MAX, u64::MAX))?;

    let mut terms = controlled_vec_with_capacity(v_usize, "index_terms")?;
    let mut term_idf_q16 = controlled_vec_with_capacity(v_usize, "index_term_idf")?;
    let mut posting_offsets = controlled_vec_with_capacity(offsets_usize, "index_posting_offsets")?;
    let mut posting_file_ids = controlled_vec_with_capacity(p_usize, "index_posting_file_ids")?;
    let mut posting_scores_q16 = controlled_vec_with_capacity(p_usize, "index_posting_scores")?;

    let ln2_192 = atanh2_enclosure::<4>(1, 3, ATANH_K_192);
    let mut cur_offset = 0u32;
    posting_offsets.push(0);
    let postings_slice = postings.as_slice();
    let vorder_slice = vocab_order.as_slice();
    let vspans_slice = vocab_spans.as_slice();
    let varena_slice = vocab_arena.as_slice();
    let dl_slice = dl_by_fid.as_slice();
    let mut idx = 0usize;
    while idx < postings_slice.len() {
        let term_id = postings_slice[idx].term_id;
        let start = idx;
        while idx < postings_slice.len() && postings_slice[idx].term_id == term_id {
            idx += 1;
        }
        let raw_tid = vorder_slice[term_id as usize];
        let span = vspans_slice[raw_tid as usize];
        let term_bytes = &varena_slice[span.off as usize..span.off as usize + span.len as usize];
        let term_str = std::str::from_utf8(term_bytes)
            .expect("index terms originate from valid UTF-8 after byte-preserving ASCII folding");
        let df = checked_u32(idx - start, "postings")?;
        let (term_off, term_len_u16) = append_string_checked(string_arena, term_str, "term")?;
        let (idf_q16, _) = compute_idf_q16_with_ln2(doc_count, df, &ln2_192)?;
        terms.push((term_off, term_len_u16));
        term_idf_q16.push(idf_q16);
        for rec in &postings_slice[start..idx] {
            let dl = dl_slice[rec.fid as usize];
            let q = compute_posting_score_q16(doc_count, t_total, dl, rec.tf)?;
            posting_file_ids.push(rec.fid);
            posting_scores_q16.push(q);
            cur_offset = cur_offset.checked_add(1).ok_or_else(|| {
                limit_err("postings", u64::from(cur_offset) + 1, u64::from(u32::MAX))
            })?;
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

#[derive(Clone, Copy, Debug)]
struct LoweredEdge {
    src: u32,
    dst: u32,
    rel: u8,
    conf: u8,
    line: u32,
}

fn build_flat_adjacency(
    edges: &mut [LoweredEdge],
    node_count: usize,
    forward: bool,
) -> Result<(Vec<u32>, Vec<CompactEdge>), CsrBuildError> {
    if forward {
        edges.sort_unstable_by_key(|e| (e.src, e.dst, e.rel, e.conf, e.line));
    } else {
        edges.sort_unstable_by_key(|e| (e.dst, e.src, e.rel, e.conf, e.line));
    }
    let mut counts = controlled_vec_with_capacity(node_count, "adjacency_counts")?;
    counts.resize(node_count, 0u32);
    let mut prev: Option<LoweredEdge> = None;
    for e in edges.iter() {
        let key = *e;
        let duplicate = prev.is_some_and(|p| {
            if forward {
                (p.src, p.dst, p.rel, p.conf, p.line)
                    == (key.src, key.dst, key.rel, key.conf, key.line)
            } else {
                (p.dst, p.src, p.rel, p.conf, p.line)
                    == (key.dst, key.src, key.rel, key.conf, key.line)
            }
        });
        if !duplicate {
            let owner = if forward { e.src } else { e.dst } as usize;
            counts[owner] = counts[owner]
                .checked_add(1)
                .ok_or_else(|| limit_err("adjacency", node_count as u64, u32::MAX as u64))?;
        }
        prev = Some(key);
    }
    let offsets_capacity = node_count
        .checked_add(1)
        .ok_or_else(|| limit_err("adjacency_offsets", u64::MAX, u64::MAX))?;
    let mut offsets = controlled_vec_with_capacity(offsets_capacity, "adjacency_offsets")?;
    offsets.push(0);
    let mut total = 0u32;
    for count in counts {
        total = total
            .checked_add(count)
            .ok_or_else(|| limit_err("adjacency", total as u64 + 1, u32::MAX as u64))?;
        offsets.push(total);
    }
    let mut out = controlled_vec_with_capacity(total as usize, "adjacency_edges")?;
    prev = None;
    for e in edges.iter().copied() {
        let duplicate = prev.is_some_and(|p| {
            if forward {
                (p.src, p.dst, p.rel, p.conf, p.line) == (e.src, e.dst, e.rel, e.conf, e.line)
            } else {
                (p.dst, p.src, p.rel, p.conf, p.line) == (e.dst, e.src, e.rel, e.conf, e.line)
            }
        });
        if duplicate {
            continue;
        }
        let target = if forward { e.dst } else { e.src };
        out.push(CompactEdge {
            target_node: target,
            relation: u8_to_relation(e.rel),
            confidence: u8_to_confidence(e.conf),
            source_line: e.line,
        });
        prev = Some(e);
    }
    Ok((offsets, out))
}

fn packed_pair(a: u32, b: u32) -> u64 {
    let (x, y) = if a < b { (a, b) } else { (b, a) };
    ((x as u64) << 32) | y as u64
}

fn build_flat_undirected_adjacency(
    mut pairs: Vec<u64>,
    node_count: usize,
) -> Result<(Vec<u32>, Vec<u32>), CsrBuildError> {
    pairs.sort_unstable();
    pairs.dedup();
    let mut counts = controlled_vec_with_capacity(node_count, "connectivity_counts")?;
    counts.resize(node_count, 0u32);
    for &p in &pairs {
        let u = (p >> 32) as usize;
        let v = (p & 0xffff_ffff) as usize;
        if u >= node_count || v >= node_count {
            return Err(invalid_input("structural/connectivity pair out of bounds"));
        }
        counts[u] = counts[u]
            .checked_add(1)
            .ok_or_else(|| limit_err("connectivity_adjacency", u as u64 + 1, u32::MAX as u64))?;
        counts[v] = counts[v]
            .checked_add(1)
            .ok_or_else(|| limit_err("connectivity_adjacency", v as u64 + 1, u32::MAX as u64))?;
    }
    let offsets_capacity = node_count
        .checked_add(1)
        .ok_or_else(|| limit_err("connectivity_offsets", u64::MAX, u64::MAX))?;
    let mut offsets = controlled_vec_with_capacity(offsets_capacity, "connectivity_offsets")?;
    offsets.push(0);
    let mut total = 0u32;
    for count in counts {
        total = total.checked_add(count).ok_or_else(|| {
            limit_err("connectivity_adjacency", total as u64 + 1, u32::MAX as u64)
        })?;
        offsets.push(total);
    }
    let mut neighbors = controlled_vec_with_capacity(total as usize, "connectivity_neighbors")?;
    neighbors.resize(total as usize, 0u32);
    let mut cursor = controlled_clone_slice(&offsets, "connectivity_cursor")?;
    for &p in &pairs {
        let u = (p >> 32) as u32;
        let v = (p & 0xffff_ffff) as u32;
        let ui = u as usize;
        let vi = v as usize;
        neighbors[cursor[ui] as usize] = v;
        cursor[ui] += 1;
        neighbors[cursor[vi] as usize] = u;
        cursor[vi] += 1;
    }
    Ok((offsets, neighbors))
}

fn build_community_members(
    lowered_node_cids: &[u32],
    community_count: u32,
) -> Result<(Vec<u32>, Vec<u32>), CsrBuildError> {
    let mut counts = controlled_vec_with_capacity(community_count as usize, "community_counts")?;
    counts.resize(community_count as usize, 0u32);
    for &cid in lowered_node_cids {
        if cid == 0 || cid > community_count {
            return Err(invalid_input(
                "node community id out of range while building member index",
            ));
        }
        let idx = (cid - 1) as usize;
        counts[idx] = counts[idx]
            .checked_add(1)
            .ok_or_else(|| limit_err("community_members", idx as u64 + 1, u32::MAX as u64))?;
    }
    let offsets_capacity = (community_count as usize)
        .checked_add(1)
        .ok_or_else(|| limit_err("community_member_offsets", u64::MAX, u64::MAX))?;
    let mut offsets = controlled_vec_with_capacity(offsets_capacity, "community_member_offsets")?;
    offsets.push(0);
    let mut total = 0u32;
    for count in counts {
        total = total
            .checked_add(count)
            .ok_or_else(|| limit_err("community_members", total as u64 + 1, u32::MAX as u64))?;
        offsets.push(total);
    }
    let mut members = controlled_vec_with_capacity(total as usize, "community_members")?;
    members.resize(total as usize, 0u32);
    let mut cursor = controlled_clone_slice(&offsets, "community_member_cursor")?;
    for (node, &cid) in lowered_node_cids.iter().enumerate() {
        let c = (cid - 1) as usize;
        members[cursor[c] as usize] = node as u32;
        cursor[c] += 1;
    }
    Ok((offsets, members))
}

/// Retained output of direct compact CSR compilation. The snapshot remains
/// generation-agnostic data, but the compilation object owns the governor
/// reservation for the retained output until serialization/validation and
/// final output ownership transfer are complete.
pub struct CompactCsrCompilation {
    snapshot: CsrGraphSnapshot,
    retained_output_bytes: u64,
    output_upper_bytes: u64,
    construction_scratch_upper_bytes: u64,
    output_reservation: crate::resource::AdmissionGuard,
}

impl std::fmt::Debug for CompactCsrCompilation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompactCsrCompilation")
            .field("snapshot", &self.snapshot)
            .finish_non_exhaustive()
    }
}

impl CompactCsrCompilation {
    pub fn snapshot(&self) -> &CsrGraphSnapshot {
        &self.snapshot
    }

    /// Transfer the retained snapshot and its output reservation to the caller.
    /// The byte count is the exact governed retained capacity reconciled by the
    /// compiler; callers that transfer the reservation to another retained
    /// object must reconcile the target size before release or attachment.
    pub(crate) fn into_snapshot_and_reservation(
        self,
    ) -> (CsrGraphSnapshot, u64, u64, u64, crate::resource::AdmissionGuard) {
        (
            self.snapshot,
            self.retained_output_bytes,
            self.output_upper_bytes,
            self.construction_scratch_upper_bytes,
            self.output_reservation,
        )
    }
}

fn retained_output_bytes(snapshot: &CsrGraphSnapshot) -> Result<u64, CsrBuildError> {
    fn vecbytes<T>(v: &Vec<T>) -> Result<u64, CsrBuildError> {
        (v.capacity() as u64)
            .checked_mul(std::mem::size_of::<T>() as u64)
            .ok_or_else(|| limit_err("csr_retained_output", u64::MAX, u64::MAX))
    }
    fn add(total: &mut u64, n: u64) -> Result<(), CsrBuildError> {
        *total = total
            .checked_add(n)
            .ok_or_else(|| limit_err("csr_retained_output", u64::MAX, u64::MAX))?;
        Ok(())
    }
    let mut total = 0u64;
    add(&mut total, vecbytes(&snapshot.string_arena)?)?;
    add(&mut total, vecbytes(&snapshot.files)?)?;
    add(&mut total, vecbytes(&snapshot.file_capabilities)?)?;
    add(&mut total, vecbytes(&snapshot.nodes)?)?;
    add(&mut total, vecbytes(&snapshot.out_offsets)?)?;
    add(&mut total, vecbytes(&snapshot.out_edges)?)?;
    add(&mut total, vecbytes(&snapshot.in_offsets)?)?;
    add(&mut total, vecbytes(&snapshot.in_edges)?)?;
    add(&mut total, vecbytes(&snapshot.terms)?)?;
    add(&mut total, vecbytes(&snapshot.term_idf_q16)?)?;
    add(&mut total, vecbytes(&snapshot.posting_offsets)?)?;
    add(&mut total, vecbytes(&snapshot.posting_file_ids)?)?;
    add(&mut total, vecbytes(&snapshot.posting_scores_q16)?)?;
    add(&mut total, vecbytes(&snapshot.community_names)?)?;
    Ok(total)
}

struct FixedOutputBounds {
    max_token_field_bytes: usize,
    fixed_arena_bytes: u64,
    fixed_output_bytes: u64,
}

fn fixed_output_bounds(
    store: &CompactGraphStore,
    assignment: &CompactCommunityAssignment,
) -> Result<FixedOutputBounds, CsrBuildError> {
    let mut fixed_arena = 0u64;
    let mut max_field = 0usize;
    let add_arena = |acc: &mut u64, n: usize| -> Result<(), CsrBuildError> {
        *acc = acc
            .checked_add(n as u64)
            .ok_or_else(|| limit_err("string_arena", u64::MAX, u64::from(u32::MAX)))?;
        Ok(())
    };
    for name in assignment.community_names() {
        add_arena(&mut fixed_arena, name.len())?;
    }
    for file in store.files.as_slice() {
        let path = store.interner_str(file.path).ok_or_else(compact_err)?;
        add_arena(&mut fixed_arena, path.len())?;
        max_field = max_field.max(path.len());
    }
    let mut canonical_bytes = 0u64;
    for idx in 0..store.nodes.len() as u32 {
        canonical_bytes = canonical_bytes
            .checked_add(canonical_key_len(store, idx)?)
            .ok_or_else(|| limit_err("string_arena", u64::MAX, u64::from(u32::MAX)))?;
    }
    fixed_arena = fixed_arena
        .checked_add(canonical_bytes)
        .ok_or_else(|| limit_err("string_arena", u64::MAX, u64::from(u32::MAX)))?;
    for rec in store.nodes.as_slice() {
        let name = store.interner_str(rec.name).ok_or_else(compact_err)?;
        add_arena(&mut fixed_arena, name.len())?;
        if let Some(doc_id) = rec.docstring {
            let doc = store.blob_str(doc_id).ok_or_else(compact_err)?;
            if !doc.is_empty() {
                add_arena(
                    &mut fixed_arena,
                    super::truncate_utf8_max_bytes(doc, u16::MAX as usize).len(),
                )?;
            }
        }
        if rec.flags & NODE_FLAG_MODULE == 0 {
            max_field = max_field.max(name.len());
            if let Some(container_id) = rec.container {
                let container = store.interner_str(container_id).ok_or_else(compact_err)?;
                max_field = max_field.max(container.len());
            }
        }
    }

    let nodes = store.nodes.len() as u64;
    let files = store.files.len() as u64;
    let edges = store.edges.len() as u64;
    let comms = assignment.community_count() as u64;
    let mul = |n: u64, size: usize| -> Result<u64, CsrBuildError> {
        n.checked_mul(size as u64)
            .ok_or_else(|| limit_err("csr_construction_envelope", u64::MAX, u64::MAX))
    };
    let mut output = fixed_arena;
    let terms = [
        mul(files, std::mem::size_of::<FileRecord>())?,
        mul(files, std::mem::size_of::<CompactFileCapability>())?,
        mul(nodes, std::mem::size_of::<NodeRecord>())?,
        mul(comms, std::mem::size_of::<(u32, u16)>())?,
        mul(nodes + 1, std::mem::size_of::<u32>())?,
        mul(nodes + 1, std::mem::size_of::<u32>())?,
        mul(edges, std::mem::size_of::<CompactEdge>())?,
        mul(edges, std::mem::size_of::<CompactEdge>())?,
    ];
    for t in terms {
        output = output
            .checked_add(t)
            .ok_or_else(|| limit_err("csr_construction_envelope", u64::MAX, u64::MAX))?;
    }
    Ok(FixedOutputBounds {
        max_token_field_bytes: max_field,
        fixed_arena_bytes: fixed_arena,
        fixed_output_bytes: output,
    })
}

/// Compile a validated compact store directly into a deterministic CSR snapshot.
///
/// The handoff and assignment must belong to the exact store generation. Node
/// emission order is the handoff's canonical CSR order (file grouped, canonical
/// byte order inside each file), never compact insertion or numeric record order.
#[derive(Debug, thiserror::Error)]
pub(crate) enum CompactCsrFailure {
    #[error(transparent)]
    Build(#[from] CsrBuildError),
    #[error(transparent)]
    Resource(#[from] crate::resource::ResourceBudgetError),
}

impl CompactCsrFailure {
    fn into_public_error(self) -> CsrBuildError {
        match self {
            Self::Build(error) => error,
            Self::Resource(_) => unreachable!("production CSR uses the original build error contract"),
        }
    }
}

fn compile_compact_store_to_csr_with_handoff_impl(
    store: &CompactGraphStore,
    meta: CsrHeaderMetadata,
    assignment: &CompactCommunityAssignment,
    handoff: &CompactLeidenHandoff,
    gov: &mut crate::resource::ResourceGovernor,
    index_limits: IndexBuildLimits,
    mode: CommunityCompilationMode,
) -> Result<CompactCsrCompilation, CompactCsrFailure> {
    let zero_community_mode = mode == CommunityCompilationMode::OverlayZeroCommunity;
    let typed_admission = mode != CommunityCompilationMode::Production;
    store
        .validate_invariants_direct(gov)
        .map_err(|e| match e {
            crate::compact_ir::CompactValidationError::Resource(error) if typed_admission => {
                CompactCsrFailure::Resource(error)
            }
            other => invalid_input(format!("compact direct validation failed: {other}")).into(),
        })?;
    handoff
        .verify_generation(store)
        .map_err(|e| invalid_input(format!("handoff generation verification failed: {e}")))?;
    assignment
        .verify_generation(store)
        .map_err(|e| invalid_input(format!("assignment generation verification failed: {e}")))?;
    if handoff.node_count() as usize != store.nodes.len()
        || handoff.file_count() as usize != store.files.len()
    {
        return Err(invalid_input("handoff node/file count mismatch").into());
    }
    if assignment.node_count() as usize != store.nodes.len()
        || assignment.node_communities().len() != store.nodes.len()
        || assignment.file_communities().len() != store.files.len()
    {
        return Err(invalid_input("assignment cardinality mismatch").into());
    }
    if !matches!(meta.git_oid_len, 0 | 20 | 32)
        || meta.git_head_oid[meta.git_oid_len as usize..]
            .iter()
            .any(|&b| b != 0)
    {
        return Err(CsrBuildError::UnsupportedCapabilityValue {
            field: "git_oid_len",
            value: meta.git_oid_len.to_string(),
        }.into());
    }

    let expected_comm_count = assignment.community_count();
    if assignment.community_names().len() != expected_comm_count as usize {
        return Err(invalid_input(format!(
            "community_names len {} != community_count {}",
            assignment.community_names().len(),
            expected_comm_count
        )).into());
    }
    if zero_community_mode && expected_comm_count != 0 {
        return Err(invalid_input(
            "overlay zero-community mode requires community_count == 0",
        ).into());
    }
    if store.nodes.is_empty() && expected_comm_count != 0 {
        return Err(invalid_input(
            "empty compact store cannot declare non-zero community_count",
        ).into());
    }
    if !zero_community_mode && !store.nodes.is_empty() && expected_comm_count == 0 {
        return Err(invalid_input(
            "non-empty compact store cannot have community_count == 0",
        ).into());
    }
    let input_bounds = fixed_output_bounds(store, assignment)?;
    let mut output_upper_bytes = input_bounds.fixed_output_bytes;
    let mut output_reservation = gov
        .try_admit_guard(
            crate::resource::CapacityClass::PersistentGraph,
            "direct-compact-csr",
            "retained-csr-output-upper",
            output_upper_bytes,
        )
        .map_err(|e| map_resource_failure(e, typed_admission, "retained-output"))?;

    let node_count = store.nodes.len();
    let file_count = store.files.len();
    if handoff.canonical_order().len() != node_count {
        return Err(invalid_input("handoff canonical order length mismatch").into());
    }
    let baseline_transient = gov.ledger_snapshot().transient_working_bytes;
    let mut peak_scratch_upper_bytes = 0u64;

    let mul_u64 = |n: usize, size: usize| -> Result<u64, CsrBuildError> {
        (n as u64)
            .checked_mul(size as u64)
            .ok_or_else(|| limit_err("csr_construction_envelope", u64::MAX, u64::MAX))
    };
    let add_u64 = |total: &mut u64, v: u64| -> Result<(), CsrBuildError> {
        *total = total
            .checked_add(v)
            .ok_or_else(|| limit_err("csr_construction_envelope", u64::MAX, u64::MAX))?;
        Ok(())
    };

    // Disjoint Stage 1: canonical node remap, vote tally scratch, and emitted node/file tables.
    let inverse_bytes = mul_u64(node_count, std::mem::size_of::<u32>())?;
    let lowered_cids_bytes = if node_count != 0 && !zero_community_mode {
        mul_u64(node_count, std::mem::size_of::<u32>())?
    } else {
        0
    };
    let mut stage1_bytes = 0u64;
    add_u64(&mut stage1_bytes, mul_u64(file_count, std::mem::size_of::<(u32, u32)>())?)?;
    add_u64(&mut stage1_bytes, mul_u64(expected_comm_count as usize, std::mem::size_of::<usize>())?)?;
    add_u64(&mut stage1_bytes, mul_u64(expected_comm_count as usize, std::mem::size_of::<usize>())?)?;
    add_u64(&mut stage1_bytes, mul_u64(node_count, std::mem::size_of::<u32>())?)?;

    let inverse_guard = gov
        .try_admit_guard(
            crate::resource::CapacityClass::TransientWorking,
            "direct-compact-csr",
            "stage1-canonical-inverse",
            inverse_bytes,
        )
        .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
    let lowered_cids_guard = if lowered_cids_bytes > 0 {
        Some(
            gov.try_admit_guard(
                crate::resource::CapacityClass::TransientWorking,
                "direct-compact-csr",
                "lowered-node-cids",
                lowered_cids_bytes,
            )
            .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?,
        )
    } else {
        None
    };
    let stage1_guard = gov
        .try_admit_guard(
            crate::resource::CapacityClass::TransientWorking,
            "direct-compact-csr",
            "stage1-node-vote-scratch",
            stage1_bytes,
        )
        .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
    update_transient_peak(&mut peak_scratch_upper_bytes, gov, baseline_transient);

    let fixed_arena_usize = usize::try_from(input_bounds.fixed_arena_bytes).map_err(|_| {
        limit_err(
            "string_arena",
            input_bounds.fixed_arena_bytes,
            usize::MAX as u64,
        )
    })?;
    let mut string_arena = controlled_vec_with_capacity::<u8>(fixed_arena_usize, "string_arena")?;
    let mut community_names =
        controlled_vec_with_capacity(assignment.community_names().len(), "community_names")?;
    for (idx, cname) in assignment.community_names().iter().enumerate() {
        if cname.is_empty() {
            return Err(invalid_input(format!(
                "empty community name at index {idx}"
            )).into());
        }
        community_names.push(append_string_bounded(
            &mut string_arena,
            cname,
            "community_name",
        )?);
    }

    let mut inverse = controlled_vec_with_capacity(node_count, "canonical_inverse")?;
    inverse.resize(node_count, u32::MAX);
    let mut file_node_ranges: Vec<(u32, u32)> =
        controlled_vec_with_capacity(file_count, "file_node_ranges")?;
    file_node_ranges.resize(file_count, (u32::MAX, 0));
    let mut previous_file: Option<u32> = None;
    let mut previous_node_in_file: Option<u32> = None;
    for (pos, &store_idx) in handoff.canonical_order().iter().enumerate() {
        if store_idx as usize >= node_count {
            return Err(invalid_input(
                "handoff canonical order contains out-of-range node",
            ).into());
        }
        if inverse[store_idx as usize] != u32::MAX {
            return Err(invalid_input(
                "handoff canonical order contains duplicate node",
            ).into());
        }
        inverse[store_idx as usize] = pos as u32;
        let rec = &store.nodes.as_slice()[store_idx as usize];
        if let Some(prev_fid) = previous_file {
            if rec.file_id < prev_fid {
                return Err(invalid_input("handoff canonical order interleaves files").into());
            }
        }
        if previous_file == Some(rec.file_id) {
            if let Some(prev_idx) = previous_node_in_file {
                match store.cmp_validation_canonical_keys(prev_idx, store_idx) {
                    Some(std::cmp::Ordering::Less) => {}
                    _ => {
                        return Err(invalid_input(
                            "handoff canonical order is not canonical within file",
                        ).into());
                    }
                }
            }
        }
        previous_file = Some(rec.file_id);
        previous_node_in_file = Some(store_idx);
        let entry = &mut file_node_ranges[rec.file_id as usize];
        if entry.0 == u32::MAX {
            entry.0 = pos as u32;
        }
        entry.1 = pos as u32 + 1;
    }
    if inverse.iter().any(|&v| v == u32::MAX) {
        return Err(invalid_input("handoff canonical order omits a store node").into());
    }

    let mut files: Vec<FileRecord> = controlled_vec_with_capacity(file_count, "files")?;
    let mut file_capabilities: Vec<CompactFileCapability> =
        controlled_vec_with_capacity(file_count, "file_capabilities")?;
    let mut nodes: Vec<NodeRecord> = controlled_vec_with_capacity(node_count, "nodes")?;
    let mut lowered_node_cids: Vec<u32> = if lowered_cids_bytes > 0 {
        controlled_vec_with_capacity(node_count, "lowered_node_cids")?
    } else {
        Vec::new()
    };
    let mut comm_member_counts =
        controlled_vec_with_capacity(expected_comm_count as usize, "community_member_counts")?;
    comm_member_counts.resize(expected_comm_count as usize, 0usize);
    let mut vote_tally = controlled_vec_with_capacity(expected_comm_count as usize, "vote_tally")?;
    vote_tally.resize(expected_comm_count as usize, 0usize);
    let mut vote_touched: Vec<u32> = controlled_vec_with_capacity(node_count, "vote_touched")?;
    let mut clean_ast_files = 0u64;

    for (file_idx, file_rec) in store.files.as_slice().iter().enumerate() {
        let rel_path = store.file_path(file_idx as u32).ok_or_else(compact_err)?;
        let parse_status = store
            .interner_str(file_rec.parse_status)
            .ok_or_else(compact_err)?;
        if file_rec.parse_error_count == 0 && parse_status == "ok" {
            clean_ast_files += 1;
        }
        file_capabilities.push(CompactFileCapability::from_capability_fields(
            store
                .interner_str(file_rec.cap_language)
                .ok_or_else(compact_err)?,
            file_rec.analysis_tier,
            parse_status,
            store
                .interner_str(file_rec.symbol_resolution)
                .ok_or_else(compact_err)?,
            store
                .interner_str(file_rec.call_graph)
                .ok_or_else(compact_err)?,
            file_rec.unresolved_references,
        )?);
        let (path_off, path_len) = append_string_bounded(&mut string_arena, rel_path, "file_path")?;
        let start_node = checked_u32(nodes.len(), "nodes")?;
        let mut vote_module_cid: Option<u32> = None;
        for touched in vote_touched.drain(..) {
            vote_tally[(touched - 1) as usize] = 0;
        }

        let (range_start, range_end) = file_node_ranges[file_idx];
        let canonical_range = if range_start == u32::MAX {
            0..0
        } else {
            range_start..range_end
        };
        for canonical_pos in canonical_range {
            let store_idx = handoff.canonical_order()[canonical_pos as usize];
            if canonical_pos as usize != nodes.len() {
                return Err(invalid_input(
                    "handoff canonical positions are not contiguous CSR order",
                ).into());
            }
            let rec = &store.nodes.as_slice()[store_idx as usize];
            let name = store.interner_str(rec.name).ok_or_else(compact_err)?;
            let is_module = rec.flags & NODE_FLAG_MODULE != 0;
            let nid = checked_u32(nodes.len(), "nodes")?;
            let projected_ck_end = string_arena
                .len()
                .checked_add(canonical_key_len(store, store_idx)? as usize)
                .ok_or_else(|| {
                    limit_err("string_arena", u64::MAX, string_arena.capacity() as u64)
                })?;
            if projected_ck_end > string_arena.capacity() {
                return Err(limit_err(
                    "string_arena",
                    projected_ck_end as u64,
                    string_arena.capacity() as u64,
                ).into());
            }
            let (ck_off, ck_len) =
                append_canonical_key_checked(&mut string_arena, store, store_idx)?;
            let (lbl_off, lbl_len) = append_string_bounded(&mut string_arena, name, "label")?;
            let doc = match rec.docstring {
                Some(id) => Some(store.blob_str(id).ok_or_else(compact_err)?),
                None => None,
            };
            let (rat_off, rat_len) = match doc {
                Some(doc) if !doc.is_empty() => append_string_bounded(
                    &mut string_arena,
                    super::truncate_utf8_max_bytes(doc, u16::MAX as usize),
                    "rationale",
                )?,
                _ => (0, 0),
            };
            let ast_raw = match rec.ast_fp {
                Some(id) => Some(store.interner_str(id).ok_or_else(compact_err)?),
                None => None,
            };
            let ast_fp =
                extract_ast_fp_prefix(ast_raw, rec.flags & NODE_FLAG_PARSE_ERROR != 0, is_module);
            let cid = assignment
                .node_communities()
                .get(store_idx as usize)
                .copied()
                .ok_or_else(|| invalid_input("missing compact node community"))?;
            if zero_community_mode {
                if cid != 0 {
                    return Err(invalid_input(format!(
                        "node '{}' community_id {} violates overlay zero-community mode",
                        store
                            .canonical_key_for(store_idx)
                            .unwrap_or_else(|| "<invalid>".to_string()),
                        cid
                    )).into());
                }
            } else {
                if cid == 0 || cid > expected_comm_count {
                    return Err(invalid_input(format!(
                        "node '{}' community_id {} out of 1..={}",
                        store
                            .canonical_key_for(store_idx)
                            .unwrap_or_else(|| "<invalid>".to_string()),
                        cid,
                        expected_comm_count
                    )).into());
                }
                comm_member_counts[(cid - 1) as usize] += 1;
                lowered_node_cids.push(cid);
                if is_module {
                    vote_module_cid = Some(cid);
                } else {
                    let slot = (cid - 1) as usize;
                    if vote_tally[slot] == 0 {
                        vote_touched.push(cid);
                    }
                    vote_tally[slot] += 1;
                }
            }
            nodes.push(NodeRecord {
                file_id: file_idx as u32,
                canonical_key_off: ck_off,
                canonical_key_len: ck_len,
                label_off: lbl_off,
                label_len: lbl_len,
                rationale_off: rat_off,
                rationale_len: rat_len,
                start_line: rec.start_line,
                end_line: rec.end_line,
                community_id: cid,
                ast_fp,
                is_file_node: is_module,
            });
            if nid != canonical_pos {
                return Err(invalid_input("internal CSR node position mismatch").into());
            }
        }
        let end_node = checked_u32(nodes.len(), "nodes")?;
        let assigned_file_cid = assignment
            .file_communities()
            .get(file_idx)
            .copied()
            .ok_or_else(|| invalid_input("missing compact file community"))?;
        let file_cid = if zero_community_mode {
            if assigned_file_cid != 0 {
                return Err(invalid_input(format!(
                    "file '{}' community_id {} violates overlay zero-community mode",
                    rel_path, assigned_file_cid
                )).into());
            }
            0
        } else if start_node == end_node {
            if assigned_file_cid != 0 {
                return Err(invalid_input(format!(
                    "empty file '{}' community_id {} != expected majority-vote 0",
                    rel_path, assigned_file_cid
                )).into());
            }
            0
        } else {
            if assigned_file_cid == 0 || assigned_file_cid > expected_comm_count {
                return Err(invalid_input(format!(
                    "file '{}' community_id {} out of 1..={}",
                    rel_path, assigned_file_cid, expected_comm_count
                )).into());
            }
            let expected_cid = if vote_touched.is_empty() {
                vote_module_cid.unwrap_or(0)
            } else {
                vote_touched.sort_unstable();
                let mut best_cid = 0u32;
                let mut best_cnt = 0usize;
                for &vcid in &vote_touched {
                    let cnt = vote_tally[(vcid - 1) as usize];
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
            if assigned_file_cid != expected_cid {
                return Err(invalid_input(format!(
                    "file '{}' community_id {} != expected majority-vote {}",
                    rel_path, assigned_file_cid, expected_cid
                )).into());
            }
            assigned_file_cid
        };
        files.push(FileRecord {
            path_off,
            path_len,
            kind: FileKind::from_rel_path(rel_path) as u8,
            community_id: file_cid,
            node_range: (start_node, end_node),
        });
    }

    for (idx, &count) in comm_member_counts.iter().enumerate() {
        if count == 0 {
            return Err(invalid_input(format!(
                "declared community {} has zero assigned nodes",
                idx + 1
            )).into());
        }
    }
    drop(vote_touched);
    drop(vote_tally);
    drop(comm_member_counts);
    drop(file_node_ranges);
    drop(stage1_guard);

    // Disjoint Stage 2: edge lowering + in-place forward/reverse adjacency build.
    let lowered_edges_bytes = mul_u64(store.edges.len(), std::mem::size_of::<LoweredEdge>())?;
    let lowered_edges_guard = gov
        .try_admit_guard(
            crate::resource::CapacityClass::TransientWorking,
            "direct-compact-csr",
            "stage2-lowered-edges",
            lowered_edges_bytes,
        )
        .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
    update_transient_peak(&mut peak_scratch_upper_bytes, gov, baseline_transient);

    let mut lowered_edges = controlled_vec_with_capacity(store.edges.len(), "lowered_edges")?;
    for rec in store.edges.as_slice() {
        if rec.src as usize >= node_count || rec.dst as usize >= node_count {
            return Err(compact_err().into());
        }
        lowered_edges.push(LoweredEdge {
            src: inverse[rec.src as usize],
            dst: inverse[rec.dst as usize],
            rel: (rec.meta_packed & 0xff) as u8,
            conf: ((rec.meta_packed >> 8) & 1) as u8,
            line: rec.site_line,
        });
    }
    drop(inverse);
    drop(inverse_guard);

    let counts_bytes = mul_u64(node_count, std::mem::size_of::<u32>())?;
    let counts_guard = gov
        .try_admit_guard(
            crate::resource::CapacityClass::TransientWorking,
            "direct-compact-csr",
            "stage2-adjacency-counts",
            counts_bytes,
        )
        .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
    update_transient_peak(&mut peak_scratch_upper_bytes, gov, baseline_transient);
    let (out_offsets, out_edges) = build_flat_adjacency(&mut lowered_edges, node_count, true)?;
    let (in_offsets, in_edges) = build_flat_adjacency(&mut lowered_edges, node_count, false)?;
    drop(counts_guard);

    // Disjoint Stage 3: community connectivity verification.
    if node_count != 0 && !zero_community_mode {
        let pair_upper = handoff
            .struct_pairs()
            .len()
            .checked_add(lowered_edges.len())
            .ok_or_else(|| limit_err("csr_construction_envelope", u64::MAX, u64::MAX))?;
        let pairs_guard = gov
            .try_admit_guard(
                crate::resource::CapacityClass::TransientWorking,
                "direct-compact-csr",
                "stage3-connectivity-pairs",
                mul_u64(pair_upper, std::mem::size_of::<u64>())?,
            )
            .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
        update_transient_peak(&mut peak_scratch_upper_bytes, gov, baseline_transient);

        let mut connectivity_pairs =
            controlled_vec_with_capacity(pair_upper, "connectivity_pairs")?;
        connectivity_pairs.extend_from_slice(handoff.struct_pairs());
        for edge in &lowered_edges {
            if edge.src != edge.dst {
                connectivity_pairs.push(packed_pair(edge.src, edge.dst));
            }
        }
        drop(lowered_edges);
        drop(lowered_edges_guard);

        let pair_doubled = pair_upper
            .checked_mul(2)
            .ok_or_else(|| limit_err("csr_construction_envelope", u64::MAX, u64::MAX))?;
        let node_offsets_len = node_count
            .checked_add(1)
            .ok_or_else(|| limit_err("csr_construction_envelope", u64::MAX, u64::MAX))?;
        let comm_offsets_len = (expected_comm_count as usize)
            .checked_add(1)
            .ok_or_else(|| limit_err("csr_construction_envelope", u64::MAX, u64::MAX))?;
        let retained_adj_bytes = mul_u64(node_offsets_len, std::mem::size_of::<u32>())?
            .checked_add(mul_u64(pair_doubled, std::mem::size_of::<u32>())?)
            .ok_or_else(|| limit_err("csr_construction_envelope", u64::MAX, u64::MAX))?;
        let part_a_extra = mul_u64(node_count, std::mem::size_of::<u32>())?
            .checked_add(mul_u64(node_offsets_len, std::mem::size_of::<u32>())?)
            .ok_or_else(|| limit_err("csr_construction_envelope", u64::MAX, u64::MAX))?;
        let part_b_extra = [
            mul_u64(comm_offsets_len, std::mem::size_of::<u32>())?,
            mul_u64(comm_offsets_len, std::mem::size_of::<u32>())?,
            mul_u64(node_count, std::mem::size_of::<u32>())?,
            mul_u64(node_count, 1)?,
            mul_u64(node_count, std::mem::size_of::<u32>())?,
        ]
        .into_iter()
        .try_fold(0u64, |acc, v| {
            acc.checked_add(v)
                .ok_or_else(|| limit_err("csr_construction_envelope", u64::MAX, u64::MAX))
        })?;
        let adj_guard = gov
            .try_admit_guard(
                crate::resource::CapacityClass::TransientWorking,
                "direct-compact-csr",
                "stage3-connectivity-adj",
                retained_adj_bytes,
            )
            .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
        let part_a_guard = gov
            .try_admit_guard(
                crate::resource::CapacityClass::TransientWorking,
                "direct-compact-csr",
                "stage3-connectivity-build",
                part_a_extra,
            )
            .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
        update_transient_peak(&mut peak_scratch_upper_bytes, gov, baseline_transient);

        let (adj_offsets, adj_neighbors) =
            build_flat_undirected_adjacency(connectivity_pairs, node_count)?;
        drop(part_a_guard);
        drop(pairs_guard);

        let part_b_guard = gov
            .try_admit_guard(
                crate::resource::CapacityClass::TransientWorking,
                "direct-compact-csr",
                "stage3-connectivity-bfs",
                part_b_extra,
            )
            .map_err(|e| map_resource_failure(e, typed_admission, "scratch"))?;
        update_transient_peak(&mut peak_scratch_upper_bytes, gov, baseline_transient);

        let (member_offsets, members) =
            build_community_members(&lowered_node_cids, expected_comm_count)?;
        let mut visited = controlled_vec_with_capacity(node_count, "connectivity_visited")?;
        visited.resize(node_count, false);
        let mut queue: Vec<u32> =
            controlled_vec_with_capacity(node_count, "connectivity_bfs_queue")?;
        let mut queue_head: usize;
        for cid in 1..=expected_comm_count {
            let c = (cid - 1) as usize;
            let start = member_offsets[c] as usize;
            let end = member_offsets[c + 1] as usize;
            if end - start <= 1 {
                continue;
            }
            for item in &mut visited {
                *item = false;
            }
            let first = members[start];
            visited[first as usize] = true;
            queue.clear();
            queue_head = 0;
            queue.push(first);
            let mut seen = 1usize;
            while queue_head < queue.len() {
                let u = queue[queue_head];
                queue_head += 1;
                let ui = u as usize;
                for slot in adj_offsets[ui] as usize..adj_offsets[ui + 1] as usize {
                    let v = adj_neighbors[slot];
                    if lowered_node_cids[v as usize] == cid && !visited[v as usize] {
                        visited[v as usize] = true;
                        seen += 1;
                        queue.push(v);
                    }
                }
            }
            if seen != end - start {
                return Err(invalid_input(
                    "community assignment contains a disconnected community",
                ).into());
            }
        }
        drop(queue);
        drop(visited);
        drop(members);
        drop(member_offsets);
        drop(adj_neighbors);
        drop(adj_offsets);
        drop(part_b_guard);
        drop(adj_guard);
    } else {
        drop(lowered_edges);
        drop(lowered_edges_guard);
    }
    drop(lowered_node_cids);
    drop(lowered_cids_guard);

    // Disjoint Stage 4: single-pass governed compact inverted index construction.
    let (terms, term_idf_q16, posting_offsets, posting_file_ids, posting_scores_q16) =
        build_inverted_index_compact(
            store,
            &files,
            handoff.canonical_order(),
            input_bounds.max_token_field_bytes,
            &mut string_arena,
            index_limits,
            gov,
            &mut output_reservation,
            &mut output_upper_bytes,
            baseline_transient,
            &mut peak_scratch_upper_bytes,
            typed_admission,
        )?;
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
    let snapshot = CsrGraphSnapshot {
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
    };
    let output_bytes = retained_output_bytes(&snapshot)?;
    if output_bytes > output_upper_bytes {
        return Err(invalid_input(format!(
            "CSR retained-output envelope {} was smaller than actual retained capacity {}; envelope proof is incomplete",
            output_upper_bytes, output_bytes
        )).into());
    }
    output_reservation.release_part(output_upper_bytes - output_bytes);
    Ok(CompactCsrCompilation {
        snapshot,
        retained_output_bytes: output_bytes,
        output_upper_bytes,
        construction_scratch_upper_bytes: peak_scratch_upper_bytes,
        output_reservation,
    })
}

/// Compile using the production default inverted-index limits.
pub fn compile_compact_store_to_csr_with_handoff(
    store: &CompactGraphStore,
    meta: CsrHeaderMetadata,
    assignment: &CompactCommunityAssignment,
    handoff: &CompactLeidenHandoff,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<CompactCsrCompilation, CsrBuildError> {
    compile_compact_store_to_csr_with_handoff_impl(
        store,
        meta,
        assignment,
        handoff,
        gov,
        super::current_index_build_limits(),
        CommunityCompilationMode::Production,
    ).map_err(CompactCsrFailure::into_public_error)
}

/// The compact publisher preserves typed admission failures at its boundary.
#[cfg(any(feature = "lang-python", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust", feature = "lang-java", feature = "lang-kotlin", feature = "lang-swift", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
pub(crate) fn compile_compact_store_for_publication(
    store: &CompactGraphStore,
    meta: CsrHeaderMetadata,
    assignment: &CompactCommunityAssignment,
    handoff: &CompactLeidenHandoff,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<CompactCsrCompilation, CompactCsrFailure> {
    compile_compact_store_to_csr_with_handoff_impl(
        store, meta, assignment, handoff, gov, super::current_index_build_limits(),
        CommunityCompilationMode::GovernedPublication,
    )
}

/// Overlay-only compilation using an explicit zero-community assignment.
/// This entrypoint is crate-private: callers outside the dirty-overlay
/// boundary cannot opt out of the production non-empty-community invariant.
pub(crate) fn compile_compact_store_to_csr_overlay_zero_community(
    store: &CompactGraphStore,
    meta: CsrHeaderMetadata,
    assignment: &OverlayZeroCommunityAssignment,
    handoff: &CompactLeidenHandoff,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<CompactCsrCompilation, CompactCsrFailure> {
    compile_compact_store_to_csr_with_handoff_impl(
        store,
        meta,
        assignment.assignment(),
        handoff,
        gov,
        super::current_index_build_limits(),
        CommunityCompilationMode::OverlayZeroCommunity,
    )
}

/// Test-support entrypoint for deterministic inverted-index boundary controls.
/// This symbol is unavailable in ordinary release feature configurations.
#[cfg(feature = "compact-test-support")]
pub fn compile_compact_store_to_csr_with_handoff_and_index_limits_for_test(
    store: &CompactGraphStore,
    meta: CsrHeaderMetadata,
    assignment: &CompactCommunityAssignment,
    handoff: &CompactLeidenHandoff,
    gov: &mut crate::resource::ResourceGovernor,
    index_limits: (u32, u64, u64, u64, u64),
) -> Result<CompactCsrCompilation, CsrBuildError> {
    let limits = IndexBuildLimits {
        max_doc_tokens: index_limits.0,
        max_total_tokens: index_limits.1,
        max_vocab: index_limits.2,
        max_postings: index_limits.3,
        max_index_build_bytes: index_limits.4,
    };
    compile_compact_store_to_csr_with_handoff_impl(
        store,
        meta,
        assignment,
        handoff,
        gov,
        limits,
        CommunityCompilationMode::Production,
    ).map_err(CompactCsrFailure::into_public_error)
}

#[cfg(all(test, feature = "lang-python"))]
mod s4_csr_ownership_tests {
    use super::*;
    use crate::resource::{ResourceBudgetConfig, ResourceBudgetError, ResourceGovernor};
    use std::collections::BTreeMap;

    #[test]
    fn s4_csr_stage1_flat_ranges_handles_unpopulated_node_range_and_denies_tight_budget() {
        let sources = BTreeMap::from([
            ("a.py".to_string(), b"def alpha():\n    return beta()\n".to_vec()),
            ("b.py".to_string(), b"def beta():\n    return 1\n".to_vec()),
        ]);
        let ir = crate::PythonGraphBuilder::build_full_from_map(&sources).unwrap().into_graph();
        let mut conv_gov = ResourceGovernor::new(ResourceBudgetConfig::default());
        let mut store = CompactGraphStore::from_legacy_graph_ir(&ir, &mut conv_gov).unwrap();
        // Reset file node_range metadata to exercise Stage 1's canonical_order-derived flat ranges.
        for file in store.files.as_mut_slice() {
            file.node_range = (0, 0);
        }
        let meta = CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0; 32],
            dirty_sig: [0; 16],
            built_at_unix: 1_700_000_000,
        };
        let mut gov = ResourceGovernor::new(ResourceBudgetConfig::default());
        let proj = crate::leiden::project_compact_graph(&store, &mut gov).unwrap();
        let ca = crate::leiden::detect_communities_compact_with_projection(
            &store, &mut gov, &crate::LeidenConfig::default(), &proj,
        ).unwrap();
        let handoff = proj.into_handoff(&store);
        let ok_csr = compile_compact_store_for_publication(&store, meta, &ca, &handoff, &mut gov).unwrap();
        assert_eq!(ok_csr.snapshot().nodes.len(), ir.nodes.len());
        drop(ok_csr);

        let mut tight_gov = ResourceGovernor::new(ResourceBudgetConfig {
            max_working_buffer_bytes: 16,
            ..ResourceBudgetConfig::default()
        });
        let err = compile_compact_store_for_publication(&store, meta, &ca, &handoff, &mut tight_gov)
            .unwrap_err();
        assert!(matches!(err, CompactCsrFailure::Resource(ResourceBudgetError::WorkingBudgetExceeded { .. })));
        assert_eq!(tight_gov.ledger_snapshot().transient_working_bytes, 0);
        assert_eq!(tight_gov.ledger_snapshot().persistent_graph_bytes, 0);
    }

    #[test]
    fn s4_t2_csr_multistage_denial_and_cleanup() {
        let mut sources = BTreeMap::new();
        let mut main_src = String::from("def entry():\n");
        for i in 0..64 {
            let fname = format!("m_{i}.py");
            main_src.push_str(&format!("    from m_{i} import f_{i}\n    f_{i}()\n"));
            sources.insert(fname, format!("def f_{i}():\n    return {i}\n").into_bytes());
        }
        sources.insert("main.py".to_string(), main_src.into_bytes());
        let ir = crate::PythonGraphBuilder::build_full_from_map(&sources).unwrap().into_graph();
        let mut conv_gov = ResourceGovernor::new(ResourceBudgetConfig::default());
        let store = CompactGraphStore::from_legacy_graph_ir(&ir, &mut conv_gov).unwrap();
        let meta = CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0; 32],
            dirty_sig: [0; 16],
            built_at_unix: 1_700_000_000,
        };
        let proj = crate::leiden::project_compact_graph(&store, &mut conv_gov).unwrap();
        let ca = crate::leiden::detect_communities_compact_with_projection(
            &store, &mut conv_gov, &crate::LeidenConfig::default(), &proj,
        )
        .unwrap();
        let handoff = proj.into_handoff(&store);
        let mut csr_gov = ResourceGovernor::new(ResourceBudgetConfig::default());
        let ok_csr = compile_compact_store_for_publication(&store, meta, &ca, &handoff, &mut csr_gov).unwrap();
        let ok_peak = csr_gov.ledger_snapshot().peak_transient_working_bytes;
        drop(ok_csr);

        // Tight budget strictly inside multi-stage CSR peak denies mid-stage without leaking any allocation.
        let budget = (ok_peak / 2).max(256);
        let mut mid_gov = ResourceGovernor::new(ResourceBudgetConfig {
            max_working_buffer_bytes: budget,
            ..ResourceBudgetConfig::default()
        });
        let err = compile_compact_store_for_publication(&store, meta, &ca, &handoff, &mut mid_gov)
            .unwrap_err();
        assert!(matches!(err, CompactCsrFailure::Resource(ResourceBudgetError::WorkingBudgetExceeded { .. })));
        assert_eq!(mid_gov.ledger_snapshot().transient_working_bytes, 0);
        assert_eq!(mid_gov.ledger_snapshot().persistent_graph_bytes, 0);
    }
}
