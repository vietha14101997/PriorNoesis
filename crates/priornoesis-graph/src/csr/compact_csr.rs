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

#[derive(Clone, Copy)]
struct CompactIndexNode<'a> {
    module_valid: bool,
    is_module: bool,
    name: &'a str,
    container: Option<&'a str>,
}

fn compact_file_has_valid_module_node(nodes: &[CompactIndexNode<'_>]) -> bool {
    let mut count = 0usize;
    for n in nodes {
        if n.is_module {
            if !n.module_valid {
                return false;
            }
            count += 1;
        }
    }
    count == 1
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct IndexTerm {
    len: u8,
    bytes: [u8; MAX_INDEX_TERM_BYTES],
}

impl IndexTerm {
    fn new(s: &str) -> Self {
        debug_assert!(s.len() <= MAX_INDEX_TERM_BYTES);
        let mut bytes = [0u8; MAX_INDEX_TERM_BYTES];
        bytes[..s.len()].copy_from_slice(s.as_bytes());
        Self {
            len: s.len() as u8,
            bytes,
        }
    }
    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }
    fn as_str(&self) -> &str {
        std::str::from_utf8(self.as_bytes())
            .expect("index terms originate from valid UTF-8 after byte-preserving ASCII folding")
    }
}

impl PartialOrd for IndexTerm {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for IndexTerm {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

#[derive(Clone, Copy)]
struct FlatDocTerm {
    term: IndexTerm,
    fid: u32,
    tf: u32,
    seq: u32,
}

fn posting_capacity_for_len(len: u64) -> u64 {
    if len == 0 {
        0
    } else {
        len.checked_next_power_of_two().unwrap_or(u64::MAX).max(4)
    }
}

/// Compact-input counterpart of the accepted inverted-index builder. It uses
/// flat, admission-covered arrays instead of ungoverned BTreeMap allocations.
/// Token occurrence order, per-document lexicographic term merge order, global
/// vocabulary identity/order, posting order, scoring arithmetic, and the exact
/// incremental limit/error precedence of the legacy builder are preserved.
fn build_inverted_index_compact<'a>(
    file_rows: &[(&'a str, Vec<CompactIndexNode<'a>>)],
    string_arena: &mut Vec<u8>,
    limits: IndexBuildLimits,
) -> Result<(Vec<(u32, u16)>, Vec<u32>, Vec<u32>, Vec<u32>, Vec<u16>), CsrBuildError> {
    if file_rows.is_empty() {
        return Ok((Vec::new(), Vec::new(), vec![0], Vec::new(), Vec::new()));
    }
    let file_count = file_rows.len() as u64;
    check_index_budget(limits, file_count, 0, 0, 0, 0, 0, 0, 0)?;

    let mut max_field_bytes = 0usize;
    for (path, nodes) in file_rows {
        max_field_bytes = max_field_bytes.max(path.len());
        for node in nodes {
            max_field_bytes = max_field_bytes.max(node.name.len());
            if let Some(container) = node.container {
                max_field_bytes = max_field_bytes.max(container.len());
            }
        }
    }
    let mut token_scratch =
        controlled_vec_with_capacity(max_field_bytes, "index_tokenizer_scratch")?;
    let mut dl_by_fid = controlled_vec_with_capacity(file_rows.len(), "index_document_lengths")?;
    dl_by_fid.resize(file_rows.len(), 0u32);

    // First pass: exact token cardinality without applying budget failures. The
    // authoritative failures are replayed below in legacy document/merge order;
    // counting all tokens here is semantic-neutral scratch sizing work.
    let mut total_token_count = 0u64;
    for (rel_path, nodes) in file_rows.iter() {
        if !compact_file_has_valid_module_node(nodes) {
            continue;
        }
        let mut count_token = |_tok: &str| -> Result<(), CsrBuildError> {
            total_token_count = total_token_count
                .checked_add(1)
                .ok_or_else(|| limit_err("total_tokens", u64::MAX, limits.max_total_tokens))?;
            Ok(())
        };
        tokenize_field_with_scratch(rel_path, &mut token_scratch, &mut count_token)?;
        for node in nodes {
            if node.is_module {
                continue;
            }
            tokenize_field_with_scratch(node.name, &mut token_scratch, &mut count_token)?;
            if let Some(container) = node.container {
                tokenize_field_with_scratch(container, &mut token_scratch, &mut count_token)?;
            }
        }
    }
    if total_token_count == 0 {
        return Ok((Vec::new(), Vec::new(), vec![0], Vec::new(), Vec::new()));
    }
    let occurrence_len = usize::try_from(total_token_count)
        .map_err(|_| limit_err("total_tokens", total_token_count, usize::MAX as u64))?;

    // Second pass: retain exact fixed-size occurrences in original token order.
    let mut occurrences: Vec<FlatDocTerm> =
        controlled_vec_with_capacity(occurrence_len, "index_token_occurrences")?;
    let mut doc_ranges: Vec<(usize, usize)> =
        controlled_vec_with_capacity(file_rows.len(), "index_document_ranges")?;
    doc_ranges.resize(file_rows.len(), (0usize, 0usize));
    for (file_idx, (rel_path, nodes)) in file_rows.iter().enumerate() {
        if !compact_file_has_valid_module_node(nodes) {
            continue;
        }
        let fid = checked_u32(file_idx, "files")?;
        let start = occurrences.len();
        let mut record_flat = |tok: &str| -> Result<(), CsrBuildError> {
            let seq = checked_u32(occurrences.len(), "total_tokens")?;
            occurrences.push(FlatDocTerm {
                term: IndexTerm::new(tok),
                fid,
                tf: 0,
                seq,
            });
            Ok(())
        };
        tokenize_field_with_scratch(rel_path, &mut token_scratch, &mut record_flat)?;
        for node in nodes {
            if node.is_module {
                continue;
            }
            tokenize_field_with_scratch(node.name, &mut token_scratch, &mut record_flat)?;
            if let Some(container) = node.container {
                tokenize_field_with_scratch(container, &mut token_scratch, &mut record_flat)?;
            }
        }
        doc_ranges[file_idx] = (start, occurrences.len());
    }
    drop(token_scratch);
    debug_assert_eq!(occurrences.len(), occurrence_len);

    // Frequency-compact a controlled copy in (file, term) order. This reproduces
    // the lexicographic iteration order of the legacy per-document BTreeMap
    // without using a map. first_unique marks the original token position at
    // which each document-local term first appeared.
    let mut ordered: Vec<FlatDocTerm> =
        controlled_vec_with_capacity(occurrences.len(), "index_ordered_occurrences")?;
    ordered.extend_from_slice(&occurrences);
    ordered.sort_unstable_by(|a, b| (a.fid, a.term, a.seq).cmp(&(b.fid, b.term, b.seq)));
    let mut first_unique =
        controlled_vec_with_capacity(occurrences.len(), "index_first_unique_flags")?;
    first_unique.resize(occurrences.len(), false);
    let mut unique: Vec<FlatDocTerm> =
        controlled_vec_with_capacity(ordered.len(), "index_unique_postings")?;
    let mut unique_ranges: Vec<(usize, usize)> =
        controlled_vec_with_capacity(file_rows.len(), "index_unique_ranges")?;
    unique_ranges.resize(file_rows.len(), (0usize, 0usize));
    let mut read = 0usize;
    while read < ordered.len() {
        let fid = ordered[read].fid;
        let term = ordered[read].term;
        let first_seq = ordered[read].seq;
        let mut count = 1u32;
        read += 1;
        while read < ordered.len() && ordered[read].fid == fid && ordered[read].term == term {
            count = count.checked_add(1).ok_or_else(|| {
                limit_err("doc_tokens", u64::from(count) + 1, u64::from(u32::MAX))
            })?;
            read += 1;
        }
        first_unique[first_seq as usize] = true;
        let pos = unique.len();
        unique.push(FlatDocTerm {
            term,
            fid,
            tf: count,
            seq: first_seq,
        });
        let (start, end) = unique_ranges[fid as usize];
        unique_ranges[fid as usize] = (if end == 0 { pos } else { start }, pos + 1);
    }
    drop(ordered);

    // Establish global vocabulary order once from immutable input. The replay
    // below uses these IDs only to simulate per-term posting vector state; it
    // does not alter the legacy error ordering.
    let mut order: Vec<usize> =
        controlled_vec_with_capacity(unique.len(), "index_vocabulary_order")?;
    order.extend(0..unique.len());
    order.sort_unstable_by(|&a, &b| unique[a].term.cmp(&unique[b].term));
    let mut term_id_by_unique = controlled_vec_with_capacity(unique.len(), "index_term_ids")?;
    term_id_by_unique.resize(unique.len(), 0u32);
    let mut vocabulary: Vec<IndexTerm> =
        controlled_vec_with_capacity(unique.len(), "index_vocabulary_scratch")?;
    let mut vocab_bytes_total = 0u64;
    for unique_idx in order.iter().copied() {
        let term = unique[unique_idx].term;
        let id = if vocabulary.last().is_some_and(|&last| last == term) {
            vocabulary.len() - 1
        } else {
            vocabulary.push(term);
            vocab_bytes_total = vocab_bytes_total
                .checked_add(term.as_bytes().len() as u64)
                .ok_or_else(|| {
                    limit_err("index_build_bytes", u64::MAX, limits.max_index_build_bytes)
                })?;
            vocabulary.len() - 1
        };
        term_id_by_unique[unique_idx] = checked_u32(id, "vocab")?;
    }
    let vocab_capacity = vocabulary.len();
    let mut term_len = controlled_vec_with_capacity(vocab_capacity, "index_term_posting_lengths")?;
    term_len.resize(vocab_capacity, 0u64);
    let mut term_cap =
        controlled_vec_with_capacity(vocab_capacity, "index_term_posting_capacities")?;
    term_cap.resize(vocab_capacity, 0u64);

    // Exact logical replay of the legacy builder. Token failures are evaluated
    // while scanning each document; vocabulary/posting/capacity failures are
    // evaluated only after that document's token map is complete, in the same
    // lexicographic term order and global document order as the authority.
    let mut doc_count: u32 = 0;
    let mut t_total: u64 = 0;
    let mut vocab_count: u64 = 0;
    let mut vocab_bytes: u64 = 0;
    let mut posting_count: u64 = 0;
    let mut posting_cap_total: u64 = 0;
    for (file_idx, (_rel_path, nodes)) in file_rows.iter().enumerate() {
        if !compact_file_has_valid_module_node(nodes) {
            continue;
        }
        doc_count = doc_count
            .checked_add(1)
            .ok_or_else(|| limit_err("documents", u64::from(doc_count) + 1, u64::from(u32::MAX)))?;
        let mut doc_dl: u32 = 0;
        let mut doc_unique_terms: u64 = 0;
        let mut doc_term_bytes: u64 = 0;
        let (doc_start, doc_end) = doc_ranges[file_idx];
        for pos in doc_start..doc_end {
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
            if first_unique[pos] {
                let tok_len = occurrences[pos].term.as_bytes().len() as u64;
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
                doc_unique_terms = next_du;
                doc_term_bytes = next_db;
            }
            doc_dl = doc_dl
                .checked_add(1)
                .ok_or_else(|| limit_err("doc_tokens", u64::MAX, u64::from(u32::MAX)))?;
            t_total = t_total
                .checked_add(1)
                .ok_or_else(|| limit_err("total_tokens", u64::MAX, limits.max_total_tokens))?;
        }
        dl_by_fid[file_idx] = doc_dl;

        let (ustart, uend) = unique_ranges[file_idx];
        for uidx in ustart..uend {
            let rec = unique[uidx];
            if posting_count >= limits.max_postings {
                return Err(limit_err(
                    "postings",
                    posting_count + 1,
                    limits.max_postings,
                ));
            }
            let tid = term_id_by_unique[uidx] as usize;
            if term_len[tid] > 0 {
                let old_cap = term_cap[tid];
                let len = term_len[tid];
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
                term_len[tid] = new_len;
                term_cap[tid] = new_cap;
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
                    .checked_add(rec.term.as_bytes().len() as u64)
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
                term_len[tid] = 1;
                term_cap[tid] = 4;
                vocab_count = next_v;
                vocab_bytes = next_vb;
                posting_count = next_p;
                posting_cap_total = posting_cap_total.saturating_add(4);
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

    if t_total == 0 || vocab_count == 0 || posting_count == 0 {
        return Ok((Vec::new(), Vec::new(), vec![0], Vec::new(), Vec::new()));
    }
    debug_assert_eq!(vocab_bytes, vocab_bytes_total);

    // Final output uses global vocabulary order and per-term file-ascending
    // posting order, exactly as the legacy BTreeMap population order produces.
    unique.sort_unstable_by(|a, b| (a.term, a.fid).cmp(&(b.term, b.fid)));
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
    let mut terms = controlled_vec_with_capacity(v_usize, "index_terms")?;
    let mut term_idf_q16 = controlled_vec_with_capacity(v_usize, "index_term_idf")?;
    let mut posting_offsets = controlled_vec_with_capacity(offsets_usize, "index_posting_offsets")?;
    let mut posting_file_ids = controlled_vec_with_capacity(p_usize, "index_posting_file_ids")?;
    let mut posting_scores_q16 = controlled_vec_with_capacity(p_usize, "index_posting_scores")?;
    string_arena.try_reserve_exact(vb_usize).map_err(|_| {
        limit_err(
            "index_build_bytes",
            vocab_bytes,
            limits.max_index_build_bytes,
        )
    })?;
    let ln2_192 = atanh2_enclosure::<4>(1, 3, ATANH_K_192);
    let mut cur_offset = 0u32;
    posting_offsets.push(0);
    let mut idx = 0usize;
    while idx < unique.len() {
        let term = unique[idx].term;
        let start = idx;
        while idx < unique.len() && unique[idx].term == term {
            idx += 1;
        }
        let df = checked_u32(idx - start, "postings")?;
        let (term_off, term_len) = append_string_checked(string_arena, term.as_str(), "term")?;
        let (idf_q16, _) = compute_idf_q16_with_ln2(doc_count, df, &ln2_192)?;
        terms.push((term_off, term_len));
        term_idf_q16.push(idf_q16);
        for rec in &unique[start..idx] {
            let dl = dl_by_fid[rec.fid as usize];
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
    mut edges: Vec<LoweredEdge>,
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
    for e in &edges {
        let key = LoweredEdge {
            src: e.src,
            dst: e.dst,
            rel: e.rel,
            conf: e.conf,
            line: e.line,
        };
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
    for e in edges {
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

struct CompileInputBounds {
    max_token_field_bytes: u64,
    fixed_arena_bytes: u64,
    arena_upper_bytes: u64,
    token_count_upper: u64,
}

fn compile_input_bounds(
    store: &CompactGraphStore,
    assignment: &CompactCommunityAssignment,
) -> Result<CompileInputBounds, CsrBuildError> {
    let mut fixed_arena = 0u64;
    let mut token_input = 0u64;
    let mut max_field = 0u64;
    let add = |acc: &mut u64, n: usize, what: &'static str| -> Result<(), CsrBuildError> {
        *acc = acc
            .checked_add(n as u64)
            .ok_or_else(|| limit_err(what, u64::MAX, u64::from(u32::MAX)))?;
        Ok(())
    };
    for name in assignment.community_names() {
        add(&mut fixed_arena, name.len(), "string_arena")?;
    }
    for file in store.files.as_slice() {
        let path = store.interner_str(file.path).ok_or_else(compact_err)?;
        add(&mut fixed_arena, path.len(), "string_arena")?;
        add(&mut token_input, path.len(), "index_input")?;
        max_field = max_field.max(path.len() as u64);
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
        add(&mut fixed_arena, name.len(), "string_arena")?;
        if let Some(doc_id) = rec.docstring {
            let doc = store.blob_str(doc_id).ok_or_else(compact_err)?;
            if !doc.is_empty() {
                add(
                    &mut fixed_arena,
                    super::truncate_utf8_max_bytes(doc, u16::MAX as usize).len(),
                    "string_arena",
                )?;
            }
        }
        if rec.flags & NODE_FLAG_MODULE == 0 {
            add(&mut token_input, name.len(), "index_input")?;
            max_field = max_field.max(name.len() as u64);
            if let Some(container_id) = rec.container {
                let container = store.interner_str(container_id).ok_or_else(compact_err)?;
                add(&mut token_input, container.len(), "index_input")?;
                max_field = max_field.max(container.len() as u64);
            }
        }
    }
    // Tokenization emits the pieces of each alphanumeric run and, when a run is
    // camel-broken, the complete run once more. Every emitted token is a byte
    // slice of the input after ASCII-only case folding, so both token count and
    // emitted token bytes are conservatively bounded by twice the input bytes.
    let token_bytes_upper = token_input
        .checked_mul(2)
        .ok_or_else(|| limit_err("index_input", u64::MAX, u64::MAX))?;
    let token_count_upper = token_bytes_upper;
    let arena_upper_bytes = fixed_arena
        .checked_add(token_bytes_upper)
        .ok_or_else(|| limit_err("string_arena", u64::MAX, u64::from(u32::MAX)))?;
    Ok(CompileInputBounds {
        max_token_field_bytes: max_field,
        fixed_arena_bytes: fixed_arena,
        arena_upper_bytes,
        token_count_upper,
    })
}

struct ConstructionEnvelopes {
    output_upper_bytes: u64,
    scratch_upper_bytes: u64,
}

fn construction_envelopes(
    store: &CompactGraphStore,
    handoff: &CompactLeidenHandoff,
    assignment: &CompactCommunityAssignment,
    bounds: &CompileInputBounds,
) -> Result<ConstructionEnvelopes, CsrBuildError> {
    fn add(total: &mut u64, n: u64) -> Result<(), CsrBuildError> {
        *total = total
            .checked_add(n)
            .ok_or_else(|| limit_err("csr_construction_envelope", u64::MAX, u64::MAX))?;
        Ok(())
    }
    fn mul(n: u64, size: usize) -> Result<u64, CsrBuildError> {
        n.checked_mul(size as u64)
            .ok_or_else(|| limit_err("csr_construction_envelope", u64::MAX, u64::MAX))
    }
    let nodes = store.nodes.len() as u64;
    let files = store.files.len() as u64;
    let edges = store.edges.len() as u64;
    let comms = assignment.community_count() as u64;
    let pairs = (handoff.struct_pairs().len() as u64)
        .checked_add(edges)
        .ok_or_else(|| limit_err("csr_construction_envelope", u64::MAX, u64::MAX))?;
    let p = bounds.token_count_upper;
    let mut output = 0u64;
    let mut scratch = 0u64;

    // Retained output upper bounds. Record cardinalities are exact; token-derived
    // index cardinalities and vocabulary bytes use the demonstrated input-bound.
    add(&mut output, mul(files, std::mem::size_of::<FileRecord>())?)?;
    add(
        &mut output,
        mul(files, std::mem::size_of::<CompactFileCapability>())?,
    )?;
    add(&mut output, mul(nodes, std::mem::size_of::<NodeRecord>())?)?;
    add(&mut output, mul(comms, std::mem::size_of::<(u32, u16)>())?)?;
    add(&mut output, mul(nodes + 1, std::mem::size_of::<u32>())?)?;
    add(&mut output, mul(nodes + 1, std::mem::size_of::<u32>())?)?;
    add(&mut output, mul(edges, std::mem::size_of::<CompactEdge>())?)?;
    add(&mut output, mul(edges, std::mem::size_of::<CompactEdge>())?)?;
    add(&mut output, mul(p, std::mem::size_of::<(u32, u16)>())?)?;
    add(&mut output, mul(p, std::mem::size_of::<u32>())?)?;
    add(&mut output, mul(p + 1, std::mem::size_of::<u32>())?)?;
    add(&mut output, mul(p, std::mem::size_of::<u32>())?)?;
    add(&mut output, mul(p, std::mem::size_of::<u16>())?)?;
    add(&mut output, mul(bounds.arena_upper_bytes, 2)?)?;

    // Canonical remap, per-file rows, vote scratch, lowered edges, counting,
    // connectivity and BFS scratch. Factors are explicit worst-case simultaneous
    // lifetimes, not merely final retained lengths.
    add(&mut scratch, mul(nodes, std::mem::size_of::<u32>())?)?; // inverse
    add(
        &mut scratch,
        mul(files, std::mem::size_of::<Vec<(u32, u32)>>())?,
    )?;
    add(&mut scratch, mul(nodes, std::mem::size_of::<(u32, u32)>())?)?;
    add(&mut scratch, mul(nodes, std::mem::size_of::<u32>())?)?; // lowered cids
    add(
        &mut scratch,
        mul(
            files,
            std::mem::size_of::<(&str, Vec<CompactIndexNode<'_>>)>(),
        )?,
    )?;
    add(
        &mut scratch,
        mul(nodes, std::mem::size_of::<CompactIndexNode<'_>>())?,
    )?;
    add(&mut scratch, mul(comms, std::mem::size_of::<usize>())?)?; // member counts
    add(&mut scratch, mul(comms, std::mem::size_of::<usize>())?)?; // vote tally scratch
    add(&mut scratch, mul(nodes, std::mem::size_of::<u32>())?)?; // touched vote scratch
    let double_edges = edges
        .checked_mul(2)
        .ok_or_else(|| limit_err("csr_construction_envelope", u64::MAX, u64::MAX))?;
    add(
        &mut scratch,
        mul(double_edges, std::mem::size_of::<LoweredEdge>())?,
    )?; // logical + working copy
    add(&mut scratch, mul(nodes, std::mem::size_of::<u32>())?)?; // adjacency counts
    add(&mut scratch, mul(pairs, std::mem::size_of::<u64>())?)?; // packed connectivity pairs
    add(&mut scratch, mul(nodes + 1, std::mem::size_of::<u32>())?)?; // connectivity offsets
    let double_pairs = pairs
        .checked_mul(2)
        .ok_or_else(|| limit_err("csr_construction_envelope", u64::MAX, u64::MAX))?;
    add(&mut scratch, mul(double_pairs, std::mem::size_of::<u32>())?)?; // undirected neighbors
    let double_nodes = nodes
        .checked_mul(2)
        .ok_or_else(|| limit_err("csr_construction_envelope", u64::MAX, u64::MAX))?;
    add(&mut scratch, mul(double_nodes, std::mem::size_of::<u32>())?)?; // connectivity cursor + BFS queue
    add(&mut scratch, mul(comms + 1, std::mem::size_of::<u32>())?)?; // member offsets
    add(&mut scratch, mul(nodes, std::mem::size_of::<u32>())?)?; // members
    add(&mut scratch, mul(comms, std::mem::size_of::<u32>())?)?; // member cursor
    add(&mut scratch, nodes)?; // visited bytes

    // Inverted-index construction uses exact flat token occurrences, per-file
    // accounting arrays, and reusable tokenizer scratch. Capacity is bounded by
    // the demonstrated token-count input bound before any allocation.
    add(&mut scratch, mul(files, std::mem::size_of::<u32>())?)?; // document lengths
    let triple_p = p
        .checked_mul(3)
        .ok_or_else(|| limit_err("csr_construction_envelope", u64::MAX, u64::MAX))?;
    add(
        &mut scratch,
        mul(triple_p, std::mem::size_of::<FlatDocTerm>())?,
    )?; // original, ordered-copy and unique token rows
    add(
        &mut scratch,
        mul(
            p,
            std::mem::size_of::<bool>()
                + std::mem::size_of::<usize>()
                + std::mem::size_of::<u32>()
                + std::mem::size_of::<IndexTerm>()
                + 16,
        )?,
    )?; // first-token flags, vocabulary order/IDs, term state
    let range_pair_bytes = std::mem::size_of::<(usize, usize)>()
        .checked_mul(2)
        .ok_or_else(|| limit_err("csr_construction_envelope", u64::MAX, u64::MAX))?;
    add(&mut scratch, mul(files, range_pair_bytes)?)?; // occurrence and unique ranges per file
    let six_files = files
        .checked_mul(6)
        .ok_or_else(|| limit_err("csr_construction_envelope", u64::MAX, u64::MAX))?;
    add(&mut scratch, mul(six_files, std::mem::size_of::<u64>())?)?; // per-file index accounting arrays
    add(
        &mut scratch,
        mul(
            bounds.max_token_field_bytes,
            std::mem::size_of::<(usize, char)>(),
        )?,
    )?; // reusable tokenizer run scratch

    // String-arena growth old/new reallocation overlap beyond final retained
    // capacity. Three additional final-upper copies cover the conservative
    // doubling sequence while the output guard covers one final-upper copy.
    add(&mut scratch, mul(bounds.arena_upper_bytes, 3)?)?;
    Ok(ConstructionEnvelopes {
        output_upper_bytes: output,
        scratch_upper_bytes: scratch,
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
    let input_bounds = compile_input_bounds(store, assignment)?;
    let envelopes = construction_envelopes(store, handoff, assignment, &input_bounds)?;
    let mut output_reservation = gov
        .try_admit_guard(
            crate::resource::CapacityClass::PersistentGraph,
            "direct-compact-csr",
            "retained-csr-output-upper",
            envelopes.output_upper_bytes,
        )
        .map_err(|e| {
            if typed_admission {
                return CompactCsrFailure::Resource(e);
            }
            invalid_input(format!(
                "CSR retained-output admission failed before allocation: {e}"
            )).into()
        })?;
    let construction_reservation = gov
        .try_admit_guard(
            crate::resource::CapacityClass::TransientWorking,
            "direct-compact-csr",
            "construction-scratch-envelope",
            envelopes.scratch_upper_bytes,
        )
        .map_err(|e| {
            if typed_admission {
                return CompactCsrFailure::Resource(e);
            }
            invalid_input(format!(
                "CSR scratch admission failed before allocation: {e}"
            )).into()
        })?;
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

    let node_count = store.nodes.len();
    let file_count = store.files.len();
    if handoff.canonical_order().len() != node_count {
        return Err(invalid_input("handoff canonical order length mismatch").into());
    }
    let mut inverse = controlled_vec_with_capacity(node_count, "canonical_inverse")?;
    inverse.resize(node_count, u32::MAX);
    let mut positions_by_file: Vec<Vec<(u32, u32)>> =
        controlled_vec_with_capacity(file_count, "positions_by_file")?;
    for file in store.files.as_slice() {
        let len = file.node_range.1.saturating_sub(file.node_range.0) as usize;
        positions_by_file.push(controlled_vec_with_capacity(len, "positions_by_file_rows")?);
    }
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
        positions_by_file[rec.file_id as usize].push((pos as u32, store_idx));
    }
    if inverse.iter().any(|&v| v == u32::MAX) {
        return Err(invalid_input("handoff canonical order omits a store node").into());
    }

    let mut files: Vec<FileRecord> = controlled_vec_with_capacity(file_count, "files")?;
    let mut file_capabilities: Vec<CompactFileCapability> =
        controlled_vec_with_capacity(file_count, "file_capabilities")?;
    let mut nodes: Vec<NodeRecord> = controlled_vec_with_capacity(node_count, "nodes")?;
    let mut lowered_node_cids: Vec<u32> =
        controlled_vec_with_capacity(node_count, "lowered_node_cids")?;
    let mut comm_member_counts =
        controlled_vec_with_capacity(expected_comm_count as usize, "community_member_counts")?;
    comm_member_counts.resize(expected_comm_count as usize, 0usize);
    let mut vote_tally = controlled_vec_with_capacity(expected_comm_count as usize, "vote_tally")?;
    vote_tally.resize(expected_comm_count as usize, 0usize);
    let mut vote_touched: Vec<u32> = controlled_vec_with_capacity(node_count, "vote_touched")?;
    let mut index_rows: Vec<(&str, Vec<CompactIndexNode<'_>>)> =
        controlled_vec_with_capacity(file_count, "index_rows")?;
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
        let mut index_nodes =
            controlled_vec_with_capacity(positions_by_file[file_idx].len(), "index_file_nodes")?;

        for &(canonical_pos, store_idx) in &positions_by_file[file_idx] {
            if canonical_pos as usize != nodes.len() {
                return Err(invalid_input(
                    "handoff canonical positions are not contiguous CSR order",
                ).into());
            }
            let rec = &store.nodes.as_slice()[store_idx as usize];
            let name = store.interner_str(rec.name).ok_or_else(compact_err)?;
            let is_module = rec.flags & NODE_FLAG_MODULE != 0;
            let module_valid = node_module_valid(store, store_idx)?;
            let container = match rec.container {
                Some(id) => Some(store.interner_str(id).ok_or_else(compact_err)?),
                None => None,
            };
            index_nodes.push(CompactIndexNode {
                module_valid,
                is_module,
                name,
                container,
            });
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
                lowered_node_cids.push(0);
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
        index_rows.push((rel_path, index_nodes));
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
    let forward_edges = controlled_clone_slice(&lowered_edges, "forward_edge_scratch")?;
    let (out_offsets, out_edges) = build_flat_adjacency(forward_edges, node_count, true)?;
    let reverse_edges = controlled_clone_slice(&lowered_edges, "reverse_edge_scratch")?;
    let (in_offsets, in_edges) = build_flat_adjacency(reverse_edges, node_count, false)?;

    if node_count != 0 && !zero_community_mode {
        let mut connectivity_pairs = controlled_vec_with_capacity(
            handoff.struct_pairs().len() + lowered_edges.len(),
            "connectivity_pairs",
        )?;
        connectivity_pairs.extend_from_slice(handoff.struct_pairs());
        for edge in &lowered_edges {
            if edge.src != edge.dst {
                connectivity_pairs.push(packed_pair(edge.src, edge.dst));
            }
        }
        let (adj_offsets, adj_neighbors) =
            build_flat_undirected_adjacency(connectivity_pairs, node_count)?;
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
    }

    drop(vote_touched);
    drop(vote_tally);
    drop(positions_by_file);
    drop(inverse);
    let (terms, term_idf_q16, posting_offsets, posting_file_ids, posting_scores_q16) =
        build_inverted_index_compact(&index_rows, &mut string_arena, index_limits)?;
    drop(index_rows);
    drop(lowered_node_cids);
    drop(lowered_edges);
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
    if output_bytes > envelopes.output_upper_bytes {
        return Err(invalid_input(format!(
            "CSR retained-output envelope {} was smaller than actual retained capacity {}; envelope proof is incomplete",
            envelopes.output_upper_bytes, output_bytes
        )).into());
    }
    drop(construction_reservation);
    output_reservation.release_part(envelopes.output_upper_bytes - output_bytes);
    Ok(CompactCsrCompilation {
        snapshot,
        retained_output_bytes: output_bytes,
        output_upper_bytes: envelopes.output_upper_bytes,
        construction_scratch_upper_bytes: envelopes.scratch_upper_bytes,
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
