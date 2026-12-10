//! Direct compact-store CSR compilation (S2C). This module consumes
//! `CompactGraphStore` records directly; it never reconstructs `GraphIr`,
//! `IrNode`, or `IrEdge` collections as a compatibility bridge.

use super::{
    append_rationale_truncated, append_string_checked, checked_u32, check_index_budget,
    compute_idf_q16_with_ln2, compute_posting_score_q16, atanh2_enclosure, ATANH_K_192,
    extract_ast_fp_prefix, limit_err, tokenize_field, u8_to_confidence, u8_to_relation,
    CompactEdge, CompactFileCapability, CsrBuildError, CsrGraphSnapshot, CsrHeaderMetadata,
    FileKind, FileRecord, IndexBuildLimits, IndexHeader, NodeRecord, CURRENT_ABI_FLAGS,
    JEVIDX_FORMAT_VERSION, JEVIDX_MAGIC,
};
use crate::compact_ir::{CompactGraphStore, NODE_FLAG_MODULE, NODE_FLAG_PARSE_ERROR};
use crate::leiden::{CompactCommunityAssignment, CompactLeidenHandoff};
use crate::FileCapability;
use std::collections::{BTreeMap, VecDeque};

fn invalid_input(msg: impl Into<String>) -> CsrBuildError {
    CsrBuildError::InvalidCompactInput(msg.into())
}

fn compact_err() -> CsrBuildError {
    CsrBuildError::InvalidCompactInput("invalid compact reference".to_string())
}

fn canonical_key(store: &CompactGraphStore, idx: u32) -> Result<String, CsrBuildError> {
    let (segs, len) = store
        .validation_canonical_segments(idx)
        .ok_or_else(compact_err)?;
    let mut out = String::new();
    for s in segs.iter().take(len) {
        out.push_str(s);
    }
    Ok(out)
}

fn node_module_valid(store: &CompactGraphStore, store_idx: u32, canonical: &str) -> Result<bool, CsrBuildError> {
    let rec = store.nodes.as_slice().get(store_idx as usize).ok_or_else(compact_err)?;
    if rec.flags & NODE_FLAG_MODULE == 0 {
        return Ok(false);
    }
    let name = store.interner_str(rec.name).ok_or_else(compact_err)?;
    let kind_id = store.kind_vocab.as_slice().get(rec.kind_id as usize).ok_or_else(compact_err)?;
    let kind = store.interner_str(*kind_id).ok_or_else(compact_err)?;
    let path = store.file_path(rec.file_id).ok_or_else(compact_err)?;
    Ok(kind == "module" && name == "<module>" && canonical == format!("{path}::<module>#module"))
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

/// Compact-input counterpart of the accepted inverted-index builder. The token
/// stream, ordering, scoring, limits, and output layout are intentionally the
/// same; only the input accessor representation differs.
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
    let mut dl_by_fid: Vec<u32> = Vec::new();
    dl_by_fid.try_reserve_exact(file_rows.len()).map_err(|_| limit_err("index_build_bytes", file_count * 4, limits.max_index_build_bytes))?;
    dl_by_fid.resize(file_rows.len(), 0);
    let mut global_terms: BTreeMap<Box<str>, Vec<(u32, u32)>> = BTreeMap::new();
    let mut doc_count = 0u32;
    let mut t_total = 0u64;
    let mut vocab_count = 0u64;
    let mut vocab_bytes = 0u64;
    let mut posting_count = 0u64;
    let mut posting_cap_total = 0u64;

    for (file_idx, (rel_path, nodes)) in file_rows.iter().enumerate() {
        let fid = checked_u32(file_idx, "files")?;
        if !compact_file_has_valid_module_node(nodes) {
            continue;
        }
        doc_count = doc_count.checked_add(1).ok_or_else(|| limit_err("documents", u64::from(doc_count) + 1, u64::from(u32::MAX)))?;
        let mut doc_tf: BTreeMap<Box<str>, u32> = BTreeMap::new();
        let mut doc_dl = 0u32;
        let mut doc_unique_terms = 0u64;
        let mut doc_term_bytes = 0u64;
        {
            let mut record_token = |tok: &str| -> Result<(), CsrBuildError> {
                if doc_dl >= limits.max_doc_tokens {
                    return Err(limit_err("doc_tokens", u64::from(doc_dl) + 1, u64::from(limits.max_doc_tokens)));
                }
                if t_total >= limits.max_total_tokens {
                    return Err(limit_err("total_tokens", t_total + 1, limits.max_total_tokens));
                }
                if let Some(cnt) = doc_tf.get_mut(tok) {
                    *cnt = cnt.checked_add(1).ok_or_else(|| limit_err("doc_tokens", u64::from(*cnt) + 1, u64::from(u32::MAX)))?;
                } else {
                    let next_du = doc_unique_terms + 1;
                    let next_db = doc_term_bytes.checked_add(tok.len() as u64).ok_or_else(|| limit_err("index_build_bytes", u64::MAX, limits.max_index_build_bytes))?;
                    check_index_budget(limits, file_count, next_du, next_db, vocab_count, vocab_bytes, posting_count, posting_cap_total, vocab_bytes)?;
                    doc_tf.insert(Box::<str>::from(tok), 1);
                    doc_unique_terms = next_du;
                    doc_term_bytes = next_db;
                }
                doc_dl += 1;
                t_total += 1;
                Ok(())
            };
            tokenize_field(rel_path, &mut record_token)?;
            for node in nodes {
                if node.is_module {
                    continue;
                }
                tokenize_field(node.name, &mut record_token)?;
                if let Some(container) = node.container {
                    tokenize_field(container, &mut record_token)?;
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
                    posting_cap_total.saturating_sub(old_cap).saturating_add(grow_to)
                } else { posting_cap_total };
                check_index_budget(limits, file_count, doc_unique_terms, doc_term_bytes, vocab_count, vocab_bytes, posting_count + 1, prospective_cap_total, vocab_bytes)?;
                if len == old_cap {
                    postings.try_reserve(1).map_err(|_| limit_err("index_build_bytes", prospective_cap_total, limits.max_index_build_bytes))?;
                }
                postings.push((fid, tf));
                let new_cap = postings.capacity() as u64;
                posting_cap_total = posting_cap_total.saturating_sub(old_cap).saturating_add(new_cap);
                posting_count += 1;
                check_index_budget(limits, file_count, doc_unique_terms, doc_term_bytes, vocab_count, vocab_bytes, posting_count, posting_cap_total, vocab_bytes)?;
            } else {
                if vocab_count >= limits.max_vocab {
                    return Err(limit_err("vocab", vocab_count + 1, limits.max_vocab));
                }
                let next_v = vocab_count + 1;
                let next_vb = vocab_bytes.checked_add(term.len() as u64).ok_or_else(|| limit_err("index_build_bytes", u64::MAX, limits.max_index_build_bytes))?;
                let next_p = posting_count + 1;
                let prospective_cap_total = posting_cap_total.checked_add(4).ok_or_else(|| limit_err("index_build_bytes", u64::MAX, limits.max_index_build_bytes))?;
                check_index_budget(limits, file_count, doc_unique_terms, doc_term_bytes, next_v, next_vb, next_p, prospective_cap_total, next_vb)?;
                let mut postings: Vec<(u32, u32)> = Vec::new();
                postings.try_reserve(1).map_err(|_| limit_err("index_build_bytes", prospective_cap_total, limits.max_index_build_bytes))?;
                postings.push((fid, tf));
                let new_cap = postings.capacity() as u64;
                global_terms.insert(term, postings);
                vocab_count = next_v;
                vocab_bytes = next_vb;
                posting_count = next_p;
                posting_cap_total = posting_cap_total.saturating_add(new_cap);
                check_index_budget(limits, file_count, doc_unique_terms, doc_term_bytes, vocab_count, vocab_bytes, posting_count, posting_cap_total, vocab_bytes)?;
            }
        }
    }

    if t_total == 0 || global_terms.is_empty() {
        return Ok((Vec::new(), Vec::new(), vec![0], Vec::new(), Vec::new()));
    }
    check_index_budget(limits, file_count, 0, 0, vocab_count, vocab_bytes, posting_count, posting_cap_total, vocab_bytes)?;
    let arena_end = (string_arena.len() as u64).checked_add(vocab_bytes).ok_or_else(|| limit_err("string_arena", u64::MAX, u64::from(u32::MAX)))?;
    if arena_end > u64::from(u32::MAX) {
        return Err(limit_err("string_arena", arena_end, u64::from(u32::MAX)));
    }
    let v_usize = usize::try_from(vocab_count).map_err(|_| limit_err("vocab", vocab_count, u64::from(u32::MAX)))?;
    let p_usize = usize::try_from(posting_count).map_err(|_| limit_err("postings", posting_count, u64::from(u32::MAX)))?;
    let offsets_usize = v_usize.checked_add(1).ok_or_else(|| limit_err("posting_offsets", vocab_count + 1, u64::from(u32::MAX)))?;
    let vb_usize = usize::try_from(vocab_bytes).map_err(|_| limit_err("string_arena", vocab_bytes, u64::from(u32::MAX)))?;
    let mut terms = Vec::new();
    let mut term_idf_q16 = Vec::new();
    let mut posting_offsets = Vec::new();
    let mut posting_file_ids = Vec::new();
    let mut posting_scores_q16 = Vec::new();
    terms.try_reserve_exact(v_usize).map_err(|_| limit_err("index_build_bytes", vocab_bytes, limits.max_index_build_bytes))?;
    term_idf_q16.try_reserve_exact(v_usize).map_err(|_| limit_err("index_build_bytes", vocab_bytes, limits.max_index_build_bytes))?;
    posting_offsets.try_reserve_exact(offsets_usize).map_err(|_| limit_err("index_build_bytes", vocab_bytes, limits.max_index_build_bytes))?;
    posting_file_ids.try_reserve_exact(p_usize).map_err(|_| limit_err("index_build_bytes", posting_count, limits.max_index_build_bytes))?;
    posting_scores_q16.try_reserve_exact(p_usize).map_err(|_| limit_err("index_build_bytes", posting_count, limits.max_index_build_bytes))?;
    string_arena.try_reserve_exact(vb_usize).map_err(|_| limit_err("index_build_bytes", vocab_bytes, limits.max_index_build_bytes))?;
    let ln2_192 = atanh2_enclosure::<4>(1, 3, ATANH_K_192);
    let mut cur_offset = 0u32;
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
            cur_offset = cur_offset.checked_add(1).ok_or_else(|| limit_err("postings", u64::from(cur_offset) + 1, u64::from(u32::MAX)))?;
        }
        posting_offsets.push(cur_offset);
    }
    Ok((terms, term_idf_q16, posting_offsets, posting_file_ids, posting_scores_q16))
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
    let mut counts = vec![0u32; node_count];
    let mut prev: Option<LoweredEdge> = None;
    for e in &edges {
        let key = LoweredEdge { src: e.src, dst: e.dst, rel: e.rel, conf: e.conf, line: e.line };
        let duplicate = prev.is_some_and(|p| {
            if forward {
                (p.src, p.dst, p.rel, p.conf, p.line) == (key.src, key.dst, key.rel, key.conf, key.line)
            } else {
                (p.dst, p.src, p.rel, p.conf, p.line) == (key.dst, key.src, key.rel, key.conf, key.line)
            }
        });
        if !duplicate {
            let owner = if forward { e.src } else { e.dst } as usize;
            counts[owner] = counts[owner].checked_add(1).ok_or_else(|| limit_err("adjacency", node_count as u64, u32::MAX as u64))?;
        }
        prev = Some(key);
    }
    let mut offsets = Vec::with_capacity(node_count + 1);
    offsets.push(0);
    let mut total = 0u32;
    for count in counts {
        total = total.checked_add(count).ok_or_else(|| limit_err("adjacency", total as u64 + 1, u32::MAX as u64))?;
        offsets.push(total);
    }
    let mut out = Vec::with_capacity(total as usize);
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
    let mut counts = vec![0u32; node_count];
    for &p in &pairs {
        let u = (p >> 32) as usize;
        let v = (p & 0xffff_ffff) as usize;
        if u >= node_count || v >= node_count {
            return Err(invalid_input("structural/connectivity pair out of bounds"));
        }
        counts[u] = counts[u].checked_add(1).ok_or_else(|| limit_err("connectivity_adjacency", u as u64 + 1, u32::MAX as u64))?;
        counts[v] = counts[v].checked_add(1).ok_or_else(|| limit_err("connectivity_adjacency", v as u64 + 1, u32::MAX as u64))?;
    }
    let mut offsets = Vec::with_capacity(node_count + 1);
    offsets.push(0);
    let mut total = 0u32;
    for count in counts {
        total = total.checked_add(count).ok_or_else(|| limit_err("connectivity_adjacency", total as u64 + 1, u32::MAX as u64))?;
        offsets.push(total);
    }
    let mut neighbors = vec![0u32; total as usize];
    let mut cursor = offsets.clone();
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
    let mut counts = vec![0u32; community_count as usize];
    for &cid in lowered_node_cids {
        if cid == 0 || cid > community_count {
            return Err(invalid_input("node community id out of range while building member index"));
        }
        let idx = (cid - 1) as usize;
        counts[idx] = counts[idx].checked_add(1).ok_or_else(|| limit_err("community_members", idx as u64 + 1, u32::MAX as u64))?;
    }
    let mut offsets = Vec::with_capacity(community_count as usize + 1);
    offsets.push(0);
    let mut total = 0u32;
    for count in counts {
        total = total.checked_add(count).ok_or_else(|| limit_err("community_members", total as u64 + 1, u32::MAX as u64))?;
        offsets.push(total);
    }
    let mut members = vec![0u32; total as usize];
    let mut cursor = offsets.clone();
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
    _output_reservation: crate::resource::AdmissionGuard,
}

impl std::fmt::Debug for CompactCsrCompilation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompactCsrCompilation").field("snapshot", &self.snapshot).finish_non_exhaustive()
    }
}

impl CompactCsrCompilation {
    pub fn snapshot(&self) -> &CsrGraphSnapshot {
        &self.snapshot
    }
}

fn retained_output_bytes(snapshot: &CsrGraphSnapshot) -> Result<u64, CsrBuildError> {
    fn vecbytes<T>(v: &Vec<T>) -> u64 {
        (v.capacity() as u64).saturating_mul(std::mem::size_of::<T>() as u64)
    }
    let total = vecbytes(&snapshot.string_arena)
        .saturating_add(vecbytes(&snapshot.files))
        .saturating_add(vecbytes(&snapshot.file_capabilities))
        .saturating_add(vecbytes(&snapshot.nodes))
        .saturating_add(vecbytes(&snapshot.out_offsets))
        .saturating_add(vecbytes(&snapshot.out_edges))
        .saturating_add(vecbytes(&snapshot.in_offsets))
        .saturating_add(vecbytes(&snapshot.in_edges))
        .saturating_add(vecbytes(&snapshot.terms))
        .saturating_add(vecbytes(&snapshot.term_idf_q16))
        .saturating_add(vecbytes(&snapshot.posting_offsets))
        .saturating_add(vecbytes(&snapshot.posting_file_ids))
        .saturating_add(vecbytes(&snapshot.posting_scores_q16))
        .saturating_add(vecbytes(&snapshot.community_names));
    if total == u64::MAX {
        return Err(limit_err("csr_retained_output", u64::MAX, u64::MAX));
    }
    Ok(total)
}

/// Compile a validated compact store directly into a deterministic CSR snapshot.
///
/// The handoff and assignment must belong to the exact store generation. Node
/// emission order is the handoff's canonical CSR order (file grouped, canonical
/// byte order inside each file), never compact insertion or numeric record order.
pub fn compile_compact_store_to_csr_with_handoff(
    store: &CompactGraphStore,
    meta: CsrHeaderMetadata,
    assignment: &CompactCommunityAssignment,
    handoff: &CompactLeidenHandoff,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<CompactCsrCompilation, CsrBuildError> {
    store.validate_invariants_direct(gov).map_err(|e| invalid_input(format!("compact direct validation failed: {e}")))?;
    handoff.verify_generation(store).map_err(|e| invalid_input(format!("handoff generation verification failed: {e}")))?;
    assignment.verify_generation(store).map_err(|e| invalid_input(format!("assignment generation verification failed: {e}")))?;
    if handoff.node_count() as usize != store.nodes.len() || handoff.file_count() as usize != store.files.len() {
        return Err(invalid_input("handoff node/file count mismatch"));
    }
    if assignment.node_count() as usize != store.nodes.len() || assignment.node_communities().len() != store.nodes.len() || assignment.file_communities().len() != store.files.len() {
        return Err(invalid_input("assignment cardinality mismatch"));
    }
    if !matches!(meta.git_oid_len, 0 | 20 | 32) || meta.git_head_oid[meta.git_oid_len as usize..].iter().any(|&b| b != 0) {
        return Err(CsrBuildError::UnsupportedCapabilityValue { field: "git_oid_len", value: meta.git_oid_len.to_string() });
    }

    let expected_comm_count = assignment.community_count();
    if assignment.community_names().len() != expected_comm_count as usize {
        return Err(invalid_input(format!("community_names len {} != community_count {}", assignment.community_names().len(), expected_comm_count)));
    }
    if store.nodes.is_empty() && expected_comm_count != 0 {
        return Err(invalid_input("empty compact store cannot declare non-zero community_count"));
    }
    if !store.nodes.is_empty() && expected_comm_count == 0 {
        return Err(invalid_input("non-empty compact store cannot have community_count == 0"));
    }
    let mut string_arena: Vec<u8> = Vec::new();
    let mut community_names = Vec::with_capacity(assignment.community_names().len());
    for (idx, cname) in assignment.community_names().iter().enumerate() {
        if cname.is_empty() {
            return Err(invalid_input(format!("empty community name at index {idx}")));
        }
        community_names.push(append_string_checked(&mut string_arena, cname, "community_name")?);
    }

    let node_count = store.nodes.len();
    let file_count = store.files.len();
    if handoff.canonical_order().len() != node_count {
        return Err(invalid_input("handoff canonical order length mismatch"));
    }
    let mut inverse = vec![u32::MAX; node_count];
    let mut positions_by_file: Vec<Vec<(u32, u32)>> = (0..file_count).map(|_| Vec::new()).collect();
    let mut previous_file: Option<u32> = None;
    let mut previous_node_in_file: Option<u32> = None;
    for (pos, &store_idx) in handoff.canonical_order().iter().enumerate() {
        if store_idx as usize >= node_count {
            return Err(invalid_input("handoff canonical order contains out-of-range node"));
        }
        if inverse[store_idx as usize] != u32::MAX {
            return Err(invalid_input("handoff canonical order contains duplicate node"));
        }
        inverse[store_idx as usize] = pos as u32;
        let rec = &store.nodes.as_slice()[store_idx as usize];
        if let Some(prev_fid) = previous_file {
            if rec.file_id < prev_fid {
                return Err(invalid_input("handoff canonical order interleaves files"));
            }
        }
        if previous_file == Some(rec.file_id) {
            if let Some(prev_idx) = previous_node_in_file {
                match store.cmp_validation_canonical_keys(prev_idx, store_idx) {
                    Some(std::cmp::Ordering::Less) => {}
                    _ => return Err(invalid_input("handoff canonical order is not canonical within file")),
                }
            }
        }
        previous_file = Some(rec.file_id);
        previous_node_in_file = Some(store_idx);
        positions_by_file[rec.file_id as usize].push((pos as u32, store_idx));
    }
    if inverse.iter().any(|&v| v == u32::MAX) {
        return Err(invalid_input("handoff canonical order omits a store node"));
    }

    let mut files: Vec<FileRecord> = Vec::with_capacity(file_count);
    let mut file_capabilities: Vec<CompactFileCapability> = Vec::with_capacity(file_count);
    let mut nodes: Vec<NodeRecord> = Vec::with_capacity(node_count);
    let mut lowered_node_cids: Vec<u32> = Vec::with_capacity(node_count);
    let mut comm_member_counts = vec![0usize; expected_comm_count as usize];
    let mut index_rows: Vec<(&str, Vec<CompactIndexNode<'_>>)> = Vec::with_capacity(file_count);
    let mut clean_ast_files = 0u64;

    for (file_idx, file_rec) in store.files.as_slice().iter().enumerate() {
        let rel_path = store.file_path(file_idx as u32).ok_or_else(compact_err)?;
        let parse_status = store.interner_str(file_rec.parse_status).ok_or_else(compact_err)?;
        if file_rec.parse_error_count == 0 && parse_status == "ok" {
            clean_ast_files += 1;
        }
        let capability = FileCapability {
            language: store.interner_str(file_rec.cap_language).ok_or_else(compact_err)?.to_string(),
            analysis_tier: file_rec.analysis_tier,
            parse_status: parse_status.to_string(),
            symbol_resolution: store.interner_str(file_rec.symbol_resolution).ok_or_else(compact_err)?.to_string(),
            call_graph: store.interner_str(file_rec.call_graph).ok_or_else(compact_err)?.to_string(),
            unresolved_references: file_rec.unresolved_references,
        };
        file_capabilities.push(CompactFileCapability::from_file_capability(&capability)?);
        let (path_off, path_len) = append_string_checked(&mut string_arena, rel_path, "file_path")?;
        let start_node = checked_u32(nodes.len(), "nodes")?;
        let mut vote_module_cid: Option<u32> = None;
        let mut vote_counts: BTreeMap<u32, usize> = BTreeMap::new();
        let mut index_nodes = Vec::new();

        for &(canonical_pos, store_idx) in &positions_by_file[file_idx] {
            if canonical_pos as usize != nodes.len() {
                return Err(invalid_input("handoff canonical positions are not contiguous CSR order"));
            }
            let rec = &store.nodes.as_slice()[store_idx as usize];
            let ck = canonical_key(store, store_idx)?;
            let name = store.interner_str(rec.name).ok_or_else(compact_err)?;
            let kind_id = store.kind_vocab.as_slice().get(rec.kind_id as usize).ok_or_else(compact_err)?;
            let kind = store.interner_str(*kind_id).ok_or_else(compact_err)?;
            let is_module = rec.flags & NODE_FLAG_MODULE != 0;
            let module_valid = node_module_valid(store, store_idx, &ck)?;
            let container = match rec.container {
                Some(id) => Some(store.interner_str(id).ok_or_else(compact_err)?),
                None => None,
            };
            index_nodes.push(CompactIndexNode { module_valid, is_module, name, container });
            let nid = checked_u32(nodes.len(), "nodes")?;
            let (ck_off, ck_len) = append_string_checked(&mut string_arena, &ck, "canonical_key")?;
            let (lbl_off, lbl_len) = append_string_checked(&mut string_arena, name, "label")?;
            let doc = match rec.docstring {
                Some(id) => Some(store.blob_str(id).ok_or_else(compact_err)?),
                None => None,
            };
            let (rat_off, rat_len) = match doc {
                Some(doc) if !doc.is_empty() => append_rationale_truncated(&mut string_arena, doc)?,
                _ => (0, 0),
            };
            let ast_raw = match rec.ast_fp {
                Some(id) => Some(store.interner_str(id).ok_or_else(compact_err)?),
                None => None,
            };
            let ast_fp = extract_ast_fp_prefix(ast_raw, rec.flags & NODE_FLAG_PARSE_ERROR != 0, is_module);
            let cid = assignment.node_communities().get(store_idx as usize).copied().ok_or_else(|| invalid_input("missing compact node community"))?;
            if cid == 0 || cid > expected_comm_count {
                return Err(invalid_input(format!("node '{}' community_id {} out of 1..={}", ck, cid, expected_comm_count)));
            }
            comm_member_counts[(cid - 1) as usize] += 1;
            lowered_node_cids.push(cid);
            if is_module {
                vote_module_cid = Some(cid);
            } else {
                *vote_counts.entry(cid).or_insert(0) += 1;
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
            let _ = kind;
            if nid != canonical_pos {
                return Err(invalid_input("internal CSR node position mismatch"));
            }
        }
        index_rows.push((rel_path, index_nodes));
        let end_node = checked_u32(nodes.len(), "nodes")?;
        let assigned_file_cid = assignment.file_communities().get(file_idx).copied().ok_or_else(|| invalid_input("missing compact file community"))?;
        let file_cid = if start_node == end_node {
            if assigned_file_cid != 0 {
                return Err(invalid_input(format!("empty file '{}' community_id {} != expected majority-vote 0", rel_path, assigned_file_cid)));
            }
            0
        } else {
            if assigned_file_cid == 0 || assigned_file_cid > expected_comm_count {
                return Err(invalid_input(format!("file '{}' community_id {} out of 1..={}", rel_path, assigned_file_cid, expected_comm_count)));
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
            if assigned_file_cid != expected_cid {
                return Err(invalid_input(format!("file '{}' community_id {} != expected majority-vote {}", rel_path, assigned_file_cid, expected_cid)));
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
            return Err(invalid_input(format!("declared community {} has zero assigned nodes", idx + 1)));
        }
    }

    let mut lowered_edges = Vec::with_capacity(store.edges.len());
    for rec in store.edges.as_slice() {
        if rec.src as usize >= node_count || rec.dst as usize >= node_count {
            return Err(compact_err());
        }
        lowered_edges.push(LoweredEdge {
            src: inverse[rec.src as usize],
            dst: inverse[rec.dst as usize],
            rel: (rec.meta_packed & 0xff) as u8,
            conf: ((rec.meta_packed >> 8) & 1) as u8,
            line: rec.site_line,
        });
    }
    let (out_offsets, out_edges) = build_flat_adjacency(lowered_edges.clone(), node_count, true)?;
    let (in_offsets, in_edges) = build_flat_adjacency(lowered_edges.clone(), node_count, false)?;

    if node_count != 0 {
        let mut connectivity_pairs = Vec::with_capacity(handoff.struct_pairs().len() + lowered_edges.len());
        connectivity_pairs.extend_from_slice(handoff.struct_pairs());
        for edge in &lowered_edges {
            if edge.src != edge.dst {
                connectivity_pairs.push(packed_pair(edge.src, edge.dst));
            }
        }
        let (adj_offsets, adj_neighbors) = build_flat_undirected_adjacency(connectivity_pairs, node_count)?;
        let (member_offsets, members) = build_community_members(&lowered_node_cids, expected_comm_count)?;
        let mut visited = vec![false; node_count];
        let mut queue = VecDeque::new();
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
            queue.push_back(first);
            let mut seen = 1usize;
            while let Some(u) = queue.pop_front() {
                let ui = u as usize;
                for slot in adj_offsets[ui] as usize..adj_offsets[ui + 1] as usize {
                    let v = adj_neighbors[slot];
                    if lowered_node_cids[v as usize] == cid && !visited[v as usize] {
                        visited[v as usize] = true;
                        seen += 1;
                        queue.push_back(v);
                    }
                }
            }
            queue.clear();
            if seen != end - start {
                return Err(invalid_input("community assignment contains a disconnected community"));
            }
        }
    }

    let (terms, term_idf_q16, posting_offsets, posting_file_ids, posting_scores_q16) =
        build_inverted_index_compact(&index_rows, &mut string_arena, super::current_index_build_limits())?;
    let ast_coverage_bps = if files.is_empty() { 0 } else { ((clean_ast_files * 10_000) / (files.len() as u64)) as u16 };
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
    let reservation = gov
        .try_admit_guard(
            crate::resource::CapacityClass::PersistentGraph,
            "direct-compact-csr",
            "retained-csr-output",
            output_bytes,
        )
        .map_err(|e| invalid_input(format!("retained CSR output admission failed: {e}")))?;
    Ok(CompactCsrCompilation {
        snapshot,
        _output_reservation: reservation,
    })
}
