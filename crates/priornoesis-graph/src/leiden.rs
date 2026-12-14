use crate::compact_ir::{
    CompactGraphStore, CompactNodeRec, CompactValidationError, NODE_FLAG_MODULE,
    NODE_FLAG_NON_PREFIX_KEY, NODE_FLAG_ORDINAL, NODE_FLAG_PARSE_ERROR,
};
use crate::csr::truncate_utf8_max_bytes;
use crate::dep_store::CanonicalPathBinding;
#[cfg(any(test, feature = "compact-test-support"))]
use crate::ir::GraphIr;
use crate::ir::{IrIdentityStability, NodeIdentityKind};
use crate::resource::{
    AdmissionGuard, BudgetedVec, CapacityClass, ResourceBudgetError, ResourceGovernor,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use thiserror::Error;

pub const W_STRUCT: i128 = 1_000;
pub const W_SEM: i128 = 1_000;
pub const DEFAULT_GAMMA_NUM: i128 = 1;
pub const DEFAULT_GAMMA_DEN: i128 = 1;
pub const SPLIT_GAMMA_NUM: i128 = 3;
pub const SPLIT_GAMMA_DEN: i128 = 2;
pub const MAX_AGGREGATION_LEVELS: usize = 16;
pub const MAX_PASSES_PER_LEVEL: usize = 64;
pub const MAX_SPLIT_DEPTH: usize = 2;
pub const DEFAULT_HYSTERESIS_THRESHOLD_BPS: u32 = 500;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum LeidenError {
    #[error("invalid Leiden resolution gamma={gamma_num}/{gamma_den}")]
    InvalidResolution { gamma_num: i128, gamma_den: i128 },
    #[error("checked i128 arithmetic overflow in {0}")]
    ArithmeticOverflow(&'static str),
    #[error("invalid Leiden input: {0}")]
    InvalidInput(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeidenConfig {
    pub gamma_num: i128,
    pub gamma_den: i128,
    pub split_gamma_num: i128,
    pub split_gamma_den: i128,
    pub enable_oversized_split: bool,
    pub max_levels: usize,
    pub max_split_depth: usize,
    pub max_passes_per_level: usize,
}

impl Default for LeidenConfig {
    fn default() -> Self {
        Self {
            gamma_num: DEFAULT_GAMMA_NUM,
            gamma_den: DEFAULT_GAMMA_DEN,
            split_gamma_num: SPLIT_GAMMA_NUM,
            split_gamma_den: SPLIT_GAMMA_DEN,
            enable_oversized_split: true,
            max_levels: MAX_AGGREGATION_LEVELS,
            max_split_depth: MAX_SPLIT_DEPTH,
            max_passes_per_level: MAX_PASSES_PER_LEVEL,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommunityPolicy {
    IncrementalHysteresis { threshold_bps: u32 },
    ForceRecompute,
}

impl Default for CommunityPolicy {
    fn default() -> Self {
        Self::IncrementalHysteresis {
            threshold_bps: DEFAULT_HYSTERESIS_THRESHOLD_BPS,
        }
    }
}

/// Flat CSR adjacency: contiguous neighbor storage indexed by row offsets.
/// Row neighbor order matches the legacy `Vec<Vec<..>>` construction from
/// sorted unique pairs (ascending neighbor ids), preserving every
/// downstream iteration/tie-breaking behavior of the proven core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlatAdj {
    offsets: Vec<u32>,
    neighbors: Vec<(usize, i128)>,
}

impl FlatAdj {
    pub fn from_sorted_pairs(
        node_count: usize,
        pairs: &[(usize, usize, i128)],
    ) -> Result<Self, LeidenError> {
        let mut offsets = vec![0u32; node_count + 1];
        for &(a, b, _) in pairs {
            for endpoint in [a, b] {
                offsets[endpoint + 1] = offsets[endpoint + 1]
                    .checked_add(1)
                    .ok_or(LeidenError::ArithmeticOverflow("flat adjacency degree"))?;
            }
        }
        let mut total: u32 = 0;
        for off in offsets.iter_mut().skip(1) {
            total = total
                .checked_add(*off)
                .ok_or(LeidenError::ArithmeticOverflow("flat adjacency total"))?;
            *off = total;
        }
        let mut neighbors = vec![(0usize, 0i128); total as usize];
        let mut cursors: Vec<u32> = offsets[..node_count].to_vec();
        for &(a, b, w) in pairs {
            neighbors[cursors[a] as usize] = (b, w);
            cursors[a] += 1;
            neighbors[cursors[b] as usize] = (a, w);
            cursors[b] += 1;
        }
        Ok(Self {
            offsets,
            neighbors,
        })
    }

    pub fn row(&self, u: usize) -> &[(usize, i128)] {
        &self.neighbors[self.offsets[u] as usize..self.offsets[u + 1] as usize]
    }

    pub fn len(&self) -> usize {
        self.offsets.len().saturating_sub(1)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn iter(&self) -> impl Iterator<Item = &[(usize, i128)]> + '_ {
        self.offsets
            .windows(2)
            .map(|w| &self.neighbors[w[0] as usize..w[1] as usize])
    }
}

impl std::ops::Index<usize> for FlatAdj {
    type Output = [(usize, i128)];

    fn index(&self, u: usize) -> &Self::Output {
        self.row(u)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeidenGraph {
    pub node_count: usize,
    pub self_loops: Vec<i128>,
    pub adj: FlatAdj,
    pub edges_undirected: Vec<(usize, usize, i128)>,
}

impl LeidenGraph {
    pub fn from_undirected_edges(
        node_count: usize,
        edges: &[(usize, usize, i128)],
        self_loops: Vec<i128>,
    ) -> Result<Self, LeidenError> {
        if self_loops.len() != node_count {
            return Err(LeidenError::InvalidInput(format!(
                "self_loops len {} != node_count {node_count}",
                self_loops.len()
            )));
        }
        for (i, &w) in self_loops.iter().enumerate() {
            if w < 0 {
                return Err(LeidenError::InvalidInput(format!(
                    "negative self-loop weight {w} at node {i}"
                )));
            }
        }
        let mut pair_weights: BTreeMap<(usize, usize), i128> = BTreeMap::new();
        let mut total_self = self_loops;
        for &(u, v, w) in edges {
            if u >= node_count || v >= node_count {
                return Err(LeidenError::InvalidInput(format!(
                    "edge ({u}, {v}) out of bounds for node_count={node_count}"
                )));
            }
            if w < 0 {
                return Err(LeidenError::InvalidInput(format!(
                    "negative edge weight {w} on ({u}, {v})"
                )));
            }
            if w == 0 {
                continue;
            }
            if u == v {
                total_self[u] = total_self[u]
                    .checked_add(w)
                    .ok_or(LeidenError::ArithmeticOverflow("self-loop accumulation"))?;
            } else {
                let (a, b) = if u < v { (u, v) } else { (v, u) };
                let entry = pair_weights.entry((a, b)).or_insert(0);
                *entry = entry
                    .checked_add(w)
                    .ok_or(LeidenError::ArithmeticOverflow("edge weight accumulation"))?;
            }
        }

        let mut edges_undirected = Vec::with_capacity(pair_weights.len());
        for ((a, b), w) in pair_weights {
            if w > 0 {
                edges_undirected.push((a, b, w));
            }
        }
        let adj = FlatAdj::from_sorted_pairs(node_count, &edges_undirected)?;
        Ok(Self {
            node_count,
            self_loops: total_self,
            adj,
            edges_undirected,
        })
    }

    pub fn node_degrees(&self) -> Result<Vec<i128>, LeidenError> {
        let mut deg = Vec::with_capacity(self.node_count);
        for i in 0..self.node_count {
            let mut d = self.self_loops[i]
                .checked_mul(2)
                .ok_or(LeidenError::ArithmeticOverflow("2 * self_loop"))?;
            for &(_, w) in &self.adj[i] {
                d = d
                    .checked_add(w)
                    .ok_or(LeidenError::ArithmeticOverflow("node degree sum"))?;
            }
            deg.push(d);
        }
        Ok(deg)
    }

    pub fn total_weight_m(&self) -> Result<i128, LeidenError> {
        let deg = self.node_degrees()?;
        let mut m = 0i128;
        for d in deg {
            m = m
                .checked_add(d)
                .ok_or(LeidenError::ArithmeticOverflow("total weight M"))?;
        }
        Ok(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommunityAssignment {
    pub community_count: u32,
    pub community_names: Vec<String>,
    pub node_communities: BTreeMap<String, u32>,
    pub file_communities: BTreeMap<String, u32>,
    pub node_communities_vec: Vec<u32>,
    pub canonical_node_keys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub struct CommunityCacheState {
    pub baseline_node_keys: Vec<String>,
    pub baseline_semantic_edges: Vec<(u32, u32)>,
    pub baseline_node_communities: Vec<u32>,
    pub baseline_struct_edges_blake3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommunityDecision {
    pub assignment: CommunityAssignment,
    pub cache_state: CommunityCacheState,
    pub recomputed: bool,
    pub edge_delta: u64,
    pub baseline_edges: u64,
}

fn check_overflow_bound(m: i128, g_num: i128, g_den: i128) -> Result<(), LeidenError> {
    if g_num <= 0 || g_den <= 0 {
        return Err(LeidenError::InvalidResolution {
            gamma_num: g_num,
            gamma_den: g_den,
        });
    }
    if m == 0 {
        return Ok(());
    }
    let max_g = g_num.max(g_den);
    let two_g = max_g
        .checked_mul(2)
        .ok_or(LeidenError::ArithmeticOverflow("2 * max(gamma)"))?;
    let m2 = m
        .checked_mul(m)
        .ok_or(LeidenError::ArithmeticOverflow("M * M"))?;
    let _ = two_g
        .checked_mul(m2)
        .ok_or(LeidenError::ArithmeticOverflow(
            "2 * max(gamma_num, gamma_den) * M^2",
        ))?;
    Ok(())
}

/// Exact integer modularity numerator: sum_c (g_den * M * 2*E_in(c) - g_num * Sigma_c^2).
pub fn compute_modularity_num_i128(
    graph: &LeidenGraph,
    partition: &[usize],
    g_num: i128,
    g_den: i128,
) -> Result<i128, LeidenError> {
    if partition.len() != graph.node_count {
        return Err(LeidenError::InvalidInput(format!(
            "partition len {} != node_count {}",
            partition.len(),
            graph.node_count
        )));
    }
    let deg = graph.node_degrees()?;
    let mut m = 0i128;
    for &d in &deg {
        m = m
            .checked_add(d)
            .ok_or(LeidenError::ArithmeticOverflow("M sum"))?;
    }
    check_overflow_bound(m, g_num, g_den)?;
    if m == 0 || graph.node_count == 0 {
        return Ok(0);
    }

    let mut sigma: BTreeMap<usize, i128> = BTreeMap::new();
    let mut two_ein: BTreeMap<usize, i128> = BTreeMap::new();
    for i in 0..graph.node_count {
        let c = partition[i];
        let s_entry = sigma.entry(c).or_insert(0);
        *s_entry = s_entry
            .checked_add(deg[i])
            .ok_or(LeidenError::ArithmeticOverflow("sigma sum"))?;
        let e_entry = two_ein.entry(c).or_insert(0);
        let two_self = graph.self_loops[i]
            .checked_mul(2)
            .ok_or(LeidenError::ArithmeticOverflow("2 * self_loop"))?;
        *e_entry = e_entry
            .checked_add(two_self)
            .ok_or(LeidenError::ArithmeticOverflow("two_ein self"))?;
    }
    for &(u, v, w) in &graph.edges_undirected {
        if partition[u] == partition[v] {
            let e_entry = two_ein.entry(partition[u]).or_insert(0);
            let two_w = w
                .checked_mul(2)
                .ok_or(LeidenError::ArithmeticOverflow("2 * w"))?;
            *e_entry = e_entry
                .checked_add(two_w)
                .ok_or(LeidenError::ArithmeticOverflow("two_ein edge"))?;
        }
    }

    let mut total = 0i128;
    for (c, sig_c) in sigma {
        let ein_c = two_ein.get(&c).copied().unwrap_or(0);
        let term1 = g_den
            .checked_mul(m)
            .and_then(|v| v.checked_mul(ein_c))
            .ok_or(LeidenError::ArithmeticOverflow("g_den * M * 2*E_in"))?;
        let sig2 = sig_c
            .checked_mul(sig_c)
            .ok_or(LeidenError::ArithmeticOverflow("Sigma_c^2"))?;
        let term2 = g_num
            .checked_mul(sig2)
            .ok_or(LeidenError::ArithmeticOverflow("g_num * Sigma_c^2"))?;
        let diff = term1
            .checked_sub(term2)
            .ok_or(LeidenError::ArithmeticOverflow("modularity term diff"))?;
        total = total
            .checked_add(diff)
            .ok_or(LeidenError::ArithmeticOverflow("modularity total sum"))?;
    }
    Ok(total)
}

fn eval_gain_i128(
    g_den: i128,
    m: i128,
    k_uc: i128,
    g_num: i128,
    k_u: i128,
    sigma_c: i128,
) -> Result<i128, LeidenError> {
    let lhs = g_den
        .checked_mul(m)
        .and_then(|v| v.checked_mul(k_uc))
        .ok_or(LeidenError::ArithmeticOverflow("g_den * M * k_uc"))?;
    let rhs = g_num
        .checked_mul(k_u)
        .and_then(|v| v.checked_mul(sigma_c))
        .ok_or(LeidenError::ArithmeticOverflow("g_num * k_u * sigma_c"))?;
    lhs.checked_sub(rhs)
        .ok_or(LeidenError::ArithmeticOverflow("gain lhs - rhs"))
}

fn check_well_connected_i128(
    g_den: i128,
    m: i128,
    cut_weight: i128,
    g_num: i128,
    vol_s: i128,
    vol_rest: i128,
) -> Result<bool, LeidenError> {
    let lhs = g_den
        .checked_mul(m)
        .and_then(|v| v.checked_mul(cut_weight))
        .ok_or(LeidenError::ArithmeticOverflow("g_den * M * cut"))?;
    let rhs = g_num
        .checked_mul(vol_s)
        .and_then(|v| v.checked_mul(vol_rest))
        .ok_or(LeidenError::ArithmeticOverflow("g_num * vol_s * vol_rest"))?;
    Ok(lhs >= rhs)
}

/// Core deterministic single-threaded Traag et al. (2019) Leiden using checked `i128` arithmetic.
pub fn run_leiden_core(graph: &LeidenGraph, cfg: &LeidenConfig) -> Result<Vec<usize>, LeidenError> {
    let n = graph.node_count;
    if n == 0 {
        return Ok(Vec::new());
    }
    let m_total = graph.total_weight_m()?;
    check_overflow_bound(m_total, cfg.gamma_num, cfg.gamma_den)?;
    if m_total == 0 {
        return Ok((0..n).collect());
    }

    let g_num = cfg.gamma_num;
    let g_den = cfg.gamma_den;

    let mut cur_n = n;
    let mut cur_self = graph.self_loops.clone();
    let mut cur_adj = graph.adj.clone();
    let mut orig_to_cur: Vec<usize> = (0..n).collect();
    let mut cur_part: Vec<usize> = (0..cur_n).collect();

    for _level in 0..cfg.max_levels.max(1) {
        let mut deg = Vec::with_capacity(cur_n);
        let mut m = 0i128;
        for i in 0..cur_n {
            let mut d = cur_self[i]
                .checked_mul(2)
                .ok_or(LeidenError::ArithmeticOverflow("level 2 * self"))?;
            for &(_, w) in &cur_adj[i] {
                d = d
                    .checked_add(w)
                    .ok_or(LeidenError::ArithmeticOverflow("level deg"))?;
            }
            deg.push(d);
            m = m
                .checked_add(d)
                .ok_or(LeidenError::ArithmeticOverflow("level M"))?;
        }
        check_overflow_bound(m, g_num, g_den)?;

        // Phase 1: Fast Local Moving (deterministic FIFO queue, dense Vecs)
        let mut comm = cur_part.clone();
        let mut max_comm_id = comm.iter().copied().max().unwrap_or(0);
        let init_cap = max_comm_id + 1;
        let mut sigma: Vec<i128> = vec![0i128; init_cap];
        let mut comm_members: Vec<Vec<usize>> = vec![Vec::new(); init_cap];
        let mut comm_min: Vec<usize> = vec![usize::MAX; init_cap];
        for i in 0..cur_n {
            let c = comm[i];
            sigma[c] = sigma[c]
                .checked_add(deg[i])
                .ok_or(LeidenError::ArithmeticOverflow("init sigma"))?;
            comm_members[c].push(i);
            comm_min[c] = comm_min[c].min(i);
        }

        let mut in_queue = vec![true; cur_n];
        let mut queue: VecDeque<usize> = (0..cur_n).collect();
        let max_visits = cfg.max_passes_per_level.saturating_mul(cur_n.max(1));
        let mut visits = 0usize;

        let mut k_to_val: Vec<i128> = vec![0i128; init_cap];
        let mut k_to_stamp: Vec<u32> = vec![0u32; init_cap];
        let mut k_to_touched: Vec<usize> = Vec::with_capacity(16);
        let mut visit_stamp: u32 = 0;

        while let Some(u) = queue.pop_front() {
            if visits >= max_visits {
                break;
            }
            in_queue[u] = false;
            visits += 1;

            visit_stamp = visit_stamp.wrapping_add(1);
            if visit_stamp == 0 {
                k_to_stamp.fill(0);
                visit_stamp = 1;
            }
            k_to_touched.clear();

            let c_old = comm[u];
            let k_u = deg[u];

            k_to_stamp[c_old] = visit_stamp;
            k_to_val[c_old] = 0;
            k_to_touched.push(c_old);

            for &(v, w) in &cur_adj[u] {
                let cv = comm[v];
                if k_to_stamp[cv] != visit_stamp {
                    k_to_stamp[cv] = visit_stamp;
                    k_to_val[cv] = w;
                    k_to_touched.push(cv);
                } else {
                    k_to_val[cv] = k_to_val[cv]
                        .checked_add(w)
                        .ok_or(LeidenError::ArithmeticOverflow("k_to sum"))?;
                }
            }

            let sigma_old = sigma[c_old];
            let sigma_old_excl = sigma_old
                .checked_sub(k_u)
                .ok_or(LeidenError::ArithmeticOverflow("sigma_old - k_u"))?;
            let old_score = eval_gain_i128(g_den, m, k_to_val[c_old], g_num, k_u, sigma_old_excl)?;

            let mut best_c = c_old;
            let mut best_score = old_score;
            let mut best_min = comm_min[c_old];

            for &c_cand in &k_to_touched {
                if c_cand == c_old {
                    continue;
                }
                let sc = eval_gain_i128(g_den, m, k_to_val[c_cand], g_num, k_u, sigma[c_cand])?;
                let c_min = comm_min[c_cand];
                if sc > best_score || (sc == best_score && best_c != c_old && c_min < best_min) {
                    best_score = sc;
                    best_c = c_cand;
                    best_min = c_min;
                }
            }

            // Moving to a new empty singleton community has score 0.
            if comm_members[c_old].len() > 1 && 0 > best_score {
                max_comm_id += 1;
                best_score = 0;
                best_c = max_comm_id;
                sigma.push(0);
                comm_members.push(Vec::new());
                comm_min.push(usize::MAX);
                k_to_val.push(0);
                k_to_stamp.push(0);
            }

            if best_c != c_old && best_score > old_score {
                let old_sig_new = sigma[c_old]
                    .checked_sub(k_u)
                    .ok_or(LeidenError::ArithmeticOverflow("remove u sigma"))?;
                if let Some(pos) = comm_members[c_old].iter().position(|&x| x == u) {
                    comm_members[c_old].swap_remove(pos);
                }
                if comm_members[c_old].is_empty() {
                    sigma[c_old] = 0;
                    comm_min[c_old] = usize::MAX;
                } else {
                    sigma[c_old] = old_sig_new;
                    if u == comm_min[c_old] {
                        comm_min[c_old] =
                            comm_members[c_old].iter().copied().min().unwrap_or(usize::MAX);
                    }
                }
                comm[u] = best_c;
                sigma[best_c] = sigma[best_c]
                    .checked_add(k_u)
                    .ok_or(LeidenError::ArithmeticOverflow("add u sigma"))?;
                comm_members[best_c].push(u);
                comm_min[best_c] = comm_min[best_c].min(u);

                for &(v, _) in &cur_adj[u] {
                    if comm[v] != best_c && !in_queue[v] {
                        in_queue[v] = true;
                        queue.push_back(v);
                    }
                }
            }
        }

        // Canonicalize Phase-1 partition
        let mut p1_by_id: Vec<Vec<usize>> = vec![Vec::new(); sigma.len()];
        for (i, &cid) in comm.iter().enumerate() {
            p1_by_id[cid].push(i);
        }
        let mut p1_sorted: Vec<Vec<usize>> =
            p1_by_id.into_iter().filter(|g| !g.is_empty()).collect();
        p1_sorted.sort_by_key(|g| g[0]);

        if p1_sorted.len() == cur_n {
            cur_part = vec![0; cur_n];
            for (cid, members) in p1_sorted.iter().enumerate() {
                for &u in members {
                    cur_part[u] = cid;
                }
            }
            break;
        }

        // Phase 2: Refinement within each Phase-1 community P (deterministic theta -> 0+, dense Vecs)
        let mut ref_comm: Vec<usize> = (0..cur_n).collect();
        let mut ref_size: Vec<usize> = vec![1usize; cur_n];
        let mut ref_sigma: Vec<i128> = deg.clone();
        let mut ref_min: Vec<usize> = (0..cur_n).collect();
        let mut in_p_stamp: Vec<u32> = vec![0u32; cur_n];
        let mut p_stamp: u32 = 0;
        let mut e_in_p: Vec<i128> = vec![0i128; cur_n];
        let mut cut_in_p: Vec<i128> = vec![0i128; cur_n];
        let mut k_ut_val: Vec<i128> = vec![0i128; cur_n];
        let mut k_ut_stamp: Vec<u32> = vec![0u32; cur_n];
        let mut k_ut_touched: Vec<usize> = Vec::with_capacity(16);
        let mut ut_stamp: u32 = 0;

        for members in &p1_sorted {
            if members.len() <= 1 {
                continue;
            }
            p_stamp = p_stamp.wrapping_add(1);
            if p_stamp == 0 {
                in_p_stamp.fill(0);
                p_stamp = 1;
            }
            for &u in members {
                in_p_stamp[u] = p_stamp;
            }

            let mut sigma_p = 0i128;
            for &u in members {
                sigma_p = sigma_p
                    .checked_add(deg[u])
                    .ok_or(LeidenError::ArithmeticOverflow("sigma_P"))?;
                let mut eu = 0i128;
                for &(v, w) in &cur_adj[u] {
                    if in_p_stamp[v] == p_stamp {
                        eu = eu
                            .checked_add(w)
                            .ok_or(LeidenError::ArithmeticOverflow("E(u, P)"))?;
                    }
                }
                e_in_p[u] = eu;
                cut_in_p[u] = eu;
            }

            for &u in members {
                let su = ref_comm[u];
                if ref_size[su] != 1 {
                    continue;
                }
                let rest_u = sigma_p
                    .checked_sub(deg[u])
                    .ok_or(LeidenError::ArithmeticOverflow("sigma_P - deg[u]"))?;
                if !check_well_connected_i128(g_den, m, e_in_p[u], g_num, deg[u], rest_u)? {
                    continue;
                }

                ut_stamp = ut_stamp.wrapping_add(1);
                if ut_stamp == 0 {
                    k_ut_stamp.fill(0);
                    ut_stamp = 1;
                }
                k_ut_touched.clear();

                for &(v, w) in &cur_adj[u] {
                    if in_p_stamp[v] == p_stamp {
                        let tv = ref_comm[v];
                        if tv != su {
                            if k_ut_stamp[tv] != ut_stamp {
                                k_ut_stamp[tv] = ut_stamp;
                                k_ut_val[tv] = w;
                                k_ut_touched.push(tv);
                            } else {
                                k_ut_val[tv] = k_ut_val[tv]
                                    .checked_add(w)
                                    .ok_or(LeidenError::ArithmeticOverflow("k(u, T)"))?;
                            }
                        }
                    }
                }

                let mut best_t: Option<usize> = None;
                let mut best_gain: i128 = 0;
                let mut best_tmin: usize = usize::MAX;

                for &t in &k_ut_touched {
                    let w_ut = k_ut_val[t];
                    if w_ut <= 0 {
                        continue;
                    }
                    let sig_t = ref_sigma[t];
                    let rest_t = sigma_p
                        .checked_sub(sig_t)
                        .ok_or(LeidenError::ArithmeticOverflow("sigma_P - sigma_T"))?;
                    if !check_well_connected_i128(g_den, m, cut_in_p[t], g_num, sig_t, rest_t)? {
                        continue;
                    }
                    let gain = eval_gain_i128(g_den, m, w_ut, g_num, deg[u], sig_t)?;
                    if gain > 0 {
                        let tmin = ref_min[t];
                        if best_t.is_none()
                            || gain > best_gain
                            || (gain == best_gain && tmin < best_tmin)
                        {
                            best_gain = gain;
                            best_t = Some(t);
                            best_tmin = tmin;
                        }
                    }
                }

                if let Some(bt) = best_t {
                    let w_ut = k_ut_val[bt];
                    let two_w_ut = w_ut
                        .checked_mul(2)
                        .ok_or(LeidenError::ArithmeticOverflow("2 * w_ut"))?;
                    let new_cut = cut_in_p[bt]
                        .checked_add(e_in_p[u])
                        .and_then(|v| v.checked_sub(two_w_ut))
                        .ok_or(LeidenError::ArithmeticOverflow("cut_in_P update"))?;
                    cut_in_p[bt] = new_cut;

                    ref_comm[u] = bt;
                    ref_size[bt] += 1;
                    ref_size[su] = 0;
                    ref_sigma[bt] = ref_sigma[bt]
                        .checked_add(deg[u])
                        .ok_or(LeidenError::ArithmeticOverflow("ref_sigma update"))?;
                    ref_min[bt] = ref_min[bt].min(u);
                }
            }
        }

        let mut ref_by_id: Vec<Vec<usize>> = vec![Vec::new(); cur_n];
        for (i, &cid) in ref_comm.iter().enumerate() {
            ref_by_id[cid].push(i);
        }
        let mut ref_sorted: Vec<Vec<usize>> =
            ref_by_id.into_iter().filter(|g| !g.is_empty()).collect();
        ref_sorted.sort_by_key(|g| g[0]);
        let next_n = ref_sorted.len();

        if next_n >= cur_n {
            cur_part = vec![0; cur_n];
            for (cid, members) in p1_sorted.iter().enumerate() {
                for &u in members {
                    cur_part[u] = cid;
                }
            }
            break;
        }

        // Phase 3: Aggregation (preserving Phase-1 parent communities & exact level-l self-loops)
        let mut p1_id_map: BTreeMap<usize, usize> = BTreeMap::new();
        for (idx, g) in p1_sorted.iter().enumerate() {
            p1_id_map.insert(comm[g[0]], idx);
        }

        let mut node_to_super = vec![0usize; cur_n];
        let mut next_part = vec![0usize; next_n];
        let mut next_self = vec![0i128; next_n];

        for (sid, members) in ref_sorted.iter().enumerate() {
            for &u in members {
                node_to_super[u] = sid;
            }
            next_part[sid] = p1_id_map[&comm[members[0]]];
        }

        let mut super_edge_w: BTreeMap<(usize, usize), i128> = BTreeMap::new();
        for u in 0..cur_n {
            let su = node_to_super[u];
            next_self[su] = next_self[su]
                .checked_add(cur_self[u])
                .ok_or(LeidenError::ArithmeticOverflow("agg self-loop"))?;
            for &(v, w) in &cur_adj[u] {
                if u < v {
                    let sv = node_to_super[v];
                    if su == sv {
                        next_self[su] = next_self[su]
                            .checked_add(w)
                            .ok_or(LeidenError::ArithmeticOverflow("agg internal edge"))?;
                    } else {
                        let (a, b) = if su < sv { (su, sv) } else { (sv, su) };
                        let entry = super_edge_w.entry((a, b)).or_insert(0);
                        *entry = entry
                            .checked_add(w)
                            .ok_or(LeidenError::ArithmeticOverflow("agg inter-super edge"))?;
                    }
                }
            }
        }

        for mapped in &mut orig_to_cur {
            *mapped = node_to_super[*mapped];
        }
        cur_n = next_n;
        cur_self = next_self;
        let super_pairs: Vec<(usize, usize, i128)> = super_edge_w
            .into_iter()
            .filter(|(_, w)| *w > 0)
            .map(|((a, b), w)| (a, b, w))
            .collect();
        cur_adj = FlatAdj::from_sorted_pairs(cur_n, &super_pairs)?;
        cur_part = next_part;
    }

    let raw_part: Vec<usize> = orig_to_cur.into_iter().map(|c| cur_part[c]).collect();
    let mut connected_part = enforce_connected_communities(graph, &raw_part);

    if cfg.enable_oversized_split {
        connected_part = split_oversized_communities(graph, connected_part, cfg, 0)?;
    }
    Ok(connected_part)
}

fn community_modularity_contrib_i128(
    graph: &LeidenGraph,
    deg: &[i128],
    m: i128,
    members: &[usize],
    g_num: i128,
    g_den: i128,
) -> Result<i128, LeidenError> {
    let member_set: BTreeSet<usize> = members.iter().copied().collect();
    let mut sigma = 0i128;
    let mut two_ein = 0i128;
    for &u in members {
        sigma = sigma
            .checked_add(deg[u])
            .ok_or(LeidenError::ArithmeticOverflow("split_contrib sigma"))?;
        let self_two = graph.self_loops[u]
            .checked_mul(2)
            .ok_or(LeidenError::ArithmeticOverflow("split_contrib 2*self"))?;
        two_ein = two_ein
            .checked_add(self_two)
            .ok_or(LeidenError::ArithmeticOverflow("split_contrib self_ein"))?;
        for &(v, w) in &graph.adj[u] {
            if member_set.contains(&v) {
                two_ein = two_ein
                    .checked_add(w)
                    .ok_or(LeidenError::ArithmeticOverflow("split_contrib ein"))?;
            }
        }
    }
    let t1 = g_den
        .checked_mul(m)
        .and_then(|v| v.checked_mul(two_ein))
        .ok_or(LeidenError::ArithmeticOverflow("split_contrib t1"))?;
    let sig2 = sigma
        .checked_mul(sigma)
        .ok_or(LeidenError::ArithmeticOverflow("split_contrib sigma^2"))?;
    let t2 = g_num
        .checked_mul(sig2)
        .ok_or(LeidenError::ArithmeticOverflow("split_contrib t2"))?;
    t1.checked_sub(t2)
        .ok_or(LeidenError::ArithmeticOverflow("split_contrib sub"))
}

fn split_oversized_communities(
    graph: &LeidenGraph,
    mut partition: Vec<usize>,
    cfg: &LeidenConfig,
    depth: usize,
) -> Result<Vec<usize>, LeidenError> {
    if depth >= cfg.max_split_depth || graph.node_count == 0 {
        return Ok(partition);
    }
    let deg = graph.node_degrees()?;
    let mut m = 0i128;
    for &d in &deg {
        m = m
            .checked_add(d)
            .ok_or(LeidenError::ArithmeticOverflow("split_oversized M"))?;
    }
    check_overflow_bound(m, cfg.gamma_num, cfg.gamma_den)?;
    if m == 0 {
        return Ok(partition);
    }
    let limit = 10usize.max(graph.node_count / 4);
    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (u, &c) in partition.iter().enumerate() {
        groups.entry(c).or_default().push(u);
    }

    let mut next_cid = 0usize;
    let mut updated = vec![0usize; graph.node_count];
    let mut any_split = false;

    for (_old_c, members) in groups {
        if members.len() <= limit {
            for &u in &members {
                updated[u] = next_cid;
            }
            next_cid += 1;
            continue;
        }

        // Build induced subgraph
        let mut local_idx: BTreeMap<usize, usize> = BTreeMap::new();
        for (idx, &u) in members.iter().enumerate() {
            local_idx.insert(u, idx);
        }
        let sub_n = members.len();
        let sub_self: Vec<i128> = members.iter().map(|&u| graph.self_loops[u]).collect();
        let mut sub_edges = Vec::new();
        for &u in &members {
            let lu = local_idx[&u];
            for &(v, w) in &graph.adj[u] {
                if u < v {
                    if let Some(&lv) = local_idx.get(&v) {
                        sub_edges.push((lu, lv, w));
                    }
                }
            }
        }
        let sub_graph = LeidenGraph::from_undirected_edges(sub_n, &sub_edges, sub_self)?;
        let sub_cfg = LeidenConfig {
            gamma_num: cfg.split_gamma_num,
            gamma_den: cfg.split_gamma_den,
            enable_oversized_split: false,
            ..*cfg
        };
        let sub_part = run_leiden_core(&sub_graph, &sub_cfg)?;

        let mut sub_groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (lu, &sc) in sub_part.iter().enumerate() {
            sub_groups.entry(sc).or_default().push(members[lu]);
        }
        if sub_groups.len() <= 1 {
            for &u in &members {
                updated[u] = next_cid;
            }
            next_cid += 1;
        } else {
            let base_contrib = community_modularity_contrib_i128(
                graph,
                &deg,
                m,
                &members,
                cfg.gamma_num,
                cfg.gamma_den,
            )?;
            let mut split_contrib = 0i128;
            for sg in sub_groups.values() {
                let c = community_modularity_contrib_i128(
                    graph,
                    &deg,
                    m,
                    sg,
                    cfg.gamma_num,
                    cfg.gamma_den,
                )?;
                split_contrib = split_contrib
                    .checked_add(c)
                    .ok_or(LeidenError::ArithmeticOverflow("split_contrib sum"))?;
            }
            if split_contrib > base_contrib {
                any_split = true;
                for sg in sub_groups.into_values() {
                    for u in sg {
                        updated[u] = next_cid;
                    }
                    next_cid += 1;
                }
            } else {
                for &u in &members {
                    updated[u] = next_cid;
                }
                next_cid += 1;
            }
        }
    }

    partition = enforce_connected_communities(graph, &updated);
    if any_split {
        split_oversized_communities(graph, partition, cfg, depth + 1)
    } else {
        Ok(partition)
    }
}

/// Returns `true` iff every non-empty community in `partition` induces a connected subgraph in `graph`.
pub fn verify_connected_communities<T: Ord + Copy>(graph: &LeidenGraph, partition: &[T]) -> bool {
    if partition.len() != graph.node_count {
        return false;
    }
    let mut groups: BTreeMap<T, Vec<usize>> = BTreeMap::new();
    for (u, &c) in partition.iter().enumerate() {
        groups.entry(c).or_default().push(u);
    }
    for members in groups.values() {
        if members.len() <= 1 {
            continue;
        }
        let member_set: BTreeSet<usize> = members.iter().copied().collect();
        let mut visited: BTreeSet<usize> = BTreeSet::new();
        let mut queue = VecDeque::new();
        visited.insert(members[0]);
        queue.push_back(members[0]);
        while let Some(u) = queue.pop_front() {
            for &(v, w) in &graph.adj[u] {
                if w > 0 && member_set.contains(&v) && visited.insert(v) {
                    queue.push_back(v);
                }
            }
        }
        if visited.len() != members.len() {
            return false;
        }
    }
    true
}

/// Splits any disconnected community into its canonical connected components.
pub fn enforce_connected_communities(graph: &LeidenGraph, partition: &[usize]) -> Vec<usize> {
    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (u, &c) in partition.iter().enumerate() {
        groups.entry(c).or_default().push(u);
    }
    let mut components: Vec<Vec<usize>> = Vec::new();
    for members in groups.into_values() {
        let member_set: BTreeSet<usize> = members.iter().copied().collect();
        let mut visited: BTreeSet<usize> = BTreeSet::new();
        for &start in &members {
            if !visited.insert(start) {
                continue;
            }
            let mut comp = Vec::new();
            let mut queue = VecDeque::new();
            queue.push_back(start);
            while let Some(u) = queue.pop_front() {
                comp.push(u);
                for &(v, w) in &graph.adj[u] {
                    if w > 0 && member_set.contains(&v) && visited.insert(v) {
                        queue.push_back(v);
                    }
                }
            }
            comp.sort_unstable();
            components.push(comp);
        }
    }
    components.sort_by_key(|c| c[0]);
    let mut out = vec![0usize; graph.node_count];
    for (cid, comp) in components.into_iter().enumerate() {
        for u in comp {
            out[u] = cid;
        }
    }
    out
}

pub type ProjectedLeidenGraph = (Vec<String>, LeidenGraph, Vec<(u32, u32)>);

pub fn compute_struct_edges_blake3(struct_pairs: &BTreeSet<(usize, usize)>) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"JEV_LEIDEN_STRUCT_EDGES_V1\0");
    h.update(&(struct_pairs.len() as u64).to_le_bytes());
    for &(u, v) in struct_pairs {
        h.update(&(u as u32).to_le_bytes());
        h.update(&(v as u32).to_le_bytes());
    }
    *h.finalize().as_bytes()
}

fn rel_dir_of(rel: &str) -> &str {
    rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("")
}

type StructuralProjectionWithIndex<'a> = (Vec<String>, BTreeMap<&'a str, usize>, BTreeSet<(usize, usize)>);
type GoPkgTopLevelDecls<'a> = BTreeMap<(&'a str, &'a str, &'a str), Vec<(usize, bool)>>;

#[cfg(any(test, feature = "compact-test-support"))]
fn project_graph_ir_structural_pairs_with_index<'a>(
    ir: &'a GraphIr,
) -> StructuralProjectionWithIndex<'a> {
    let mut nodes_by_file: BTreeMap<&str, Vec<&crate::ir::IrNode>> = BTreeMap::new();
    for node in ir.nodes.values() {
        nodes_by_file
            .entry(node.file_path.as_str())
            .or_default()
            .push(node);
    }

    let mut canonical_node_keys: Vec<String> = Vec::with_capacity(ir.nodes.len());
    let mut key_to_id: BTreeMap<&'a str, usize> = BTreeMap::new();
    let mut file_node_ranges: BTreeMap<&str, (usize, usize)> = BTreeMap::new();

    for rel_path in ir.files.keys() {
        let start = canonical_node_keys.len();
        if let Some(file_nodes) = nodes_by_file.get(rel_path.as_str()) {
            for ir_node in file_nodes {
                let nid = canonical_node_keys.len();
                canonical_node_keys.push(ir_node.canonical_key.clone());
                key_to_id.insert(ir_node.canonical_key.as_str(), nid);
            }
        }
        let end = canonical_node_keys.len();
        file_node_ranges.insert(rel_path.as_str(), (start, end));
    }

    // Indexed Go cross-file receiver-owner lookup (built once in O(|V| log |V|) only when Go ownership metadata is present).
    let use_go_cross_file = !ir.go_file_ownership_meta.is_empty();
    let mut dirs_with_missing_go_meta: BTreeSet<&str> = BTreeSet::new();
    let mut go_pkg_top_level_decls: GoPkgTopLevelDecls<'_> = BTreeMap::new();
    if use_go_cross_file {
        for (rel_path, summary) in &ir.files {
            if summary.capability.language == "go"
                && !ir.go_file_ownership_meta.contains_key(rel_path.as_str())
            {
                dirs_with_missing_go_meta.insert(rel_dir_of(rel_path));
            }
        }
        for (rel_path, &(ns, ne)) in &file_node_ranges {
            let Some(summary) = ir.files.get(*rel_path) else {
                continue;
            };
            if summary.capability.language != "go" {
                continue;
            }
            let Some(meta) = ir.go_file_ownership_meta.get(*rel_path) else {
                continue;
            };
            if meta.declared_package.is_empty() {
                continue;
            }
            let dir = rel_dir_of(rel_path);
            for (nid, ck) in canonical_node_keys.iter().enumerate().take(ne).skip(ns) {
                let Some(ir_node) = ir.nodes.get(ck) else {
                    continue;
                };
                if ir_node.identity_kind == NodeIdentityKind::Symbol && ir_node.container.is_none()
                {
                    go_pkg_top_level_decls
                        .entry((dir, meta.declared_package.as_str(), ir_node.name.as_str()))
                        .or_default()
                        .push((nid, meta.is_test_file));
                }
            }
        }
    }

    // Virtual AST containment edges (W_STRUCT = 1000, unique unordered pairs)
    let mut struct_pairs: BTreeSet<(usize, usize)> = BTreeSet::new();
    for (rel_path, &(ns, ne)) in &file_node_ranges {
        let mut module_nid: Option<usize> = None;
        let mut by_qname: BTreeMap<&str, usize> = BTreeMap::new();
        let mut by_name: BTreeMap<&str, usize> = BTreeMap::new();

        for (nid, ck) in canonical_node_keys.iter().enumerate().take(ne).skip(ns) {
            if let Some(ir_node) = ir.nodes.get(ck) {
                if ir_node.identity_kind == NodeIdentityKind::Module {
                    module_nid = Some(nid);
                } else {
                    by_qname.insert(ir_node.qualified_name.as_str(), nid);
                    by_name.entry(ir_node.name.as_str()).or_insert(nid);
                }
            }
        }

        for (nid, ck) in canonical_node_keys.iter().enumerate().take(ne).skip(ns) {
            let Some(ir_node) = ir.nodes.get(ck) else {
                continue;
            };
            if ir_node.identity_kind == NodeIdentityKind::Module {
                continue;
            }
            let same_file_parent = ir_node
                .container
                .as_deref()
                .and_then(|c| by_qname.get(c).copied().or_else(|| by_name.get(c).copied()));
            let cross_file_go_owner = if same_file_parent.is_none()
                && use_go_cross_file
                && ir_node.kind == "method"
                && ir_node.identity_stability == IrIdentityStability::DurableCanonical
                && !ir_node.has_parse_error
            {
                ir_node.container.as_deref().and_then(|recv_name| {
                    let summary_m = ir.files.get(*rel_path)?;
                    if summary_m.capability.language != "go"
                        || summary_m.capability.parse_status != "ok"
                        || summary_m.parse_error_count != 0
                    {
                        return None;
                    }
                    let meta_m = ir.go_file_ownership_meta.get(*rel_path)?;
                    if meta_m.declared_package.is_empty() || meta_m.has_build_constraint {
                        return None;
                    }
                    let dir_m = rel_dir_of(rel_path);
                    if dirs_with_missing_go_meta.contains(dir_m) {
                        return None;
                    }
                    let cands = go_pkg_top_level_decls.get(&(
                        dir_m,
                        meta_m.declared_package.as_str(),
                        recv_name,
                    ))?;
                    // Check uniqueness across ALL visible top-level package-block declarations BEFORE eligibility filtering.
                    let mut unique_owner_nid: Option<usize> = None;
                    for &(cand_nid, cand_is_test) in cands {
                        if cand_is_test && !meta_m.is_test_file {
                            continue;
                        }
                        if unique_owner_nid.is_some() {
                            return None;
                        }
                        unique_owner_nid = Some(cand_nid);
                    }
                    let owner_nid = unique_owner_nid?;
                    let owner_node = ir.nodes.get(&canonical_node_keys[owner_nid])?;
                    if owner_node.file_path == ir_node.file_path
                        || !matches!(owner_node.kind.as_str(), "struct" | "type")
                        || owner_node.identity_stability != IrIdentityStability::DurableCanonical
                        || owner_node.has_parse_error
                    {
                        return None;
                    }
                    let owner_summary = ir.files.get(&owner_node.file_path)?;
                    if owner_summary.capability.language != "go"
                        || owner_summary.capability.parse_status != "ok"
                        || owner_summary.parse_error_count != 0
                    {
                        return None;
                    }
                    let owner_meta = ir.go_file_ownership_meta.get(&owner_node.file_path)?;
                    if owner_meta.has_build_constraint {
                        return None;
                    }
                    Some(owner_nid)
                })
            } else {
                None
            };
            let parent_nid = same_file_parent.or(cross_file_go_owner).or(module_nid);
            if let Some(p) = parent_nid {
                if p != nid {
                    let pair = if p < nid { (p, nid) } else { (nid, p) };
                    struct_pairs.insert(pair);
                }
            }
        }
    }

    (canonical_node_keys, key_to_id, struct_pairs)
}

/// Shared structural-pair projection for CSR connectivity validation (avoids Leiden graph construction).
#[cfg(any(test, feature = "compact-test-support"))]
pub(crate) fn project_graph_ir_structural_pairs(
    ir: &GraphIr,
) -> (Vec<String>, BTreeSet<(usize, usize)>) {
    let (canonical_node_keys, _, struct_pairs) = project_graph_ir_structural_pairs_with_index(ir);
    (canonical_node_keys, struct_pairs)
}

/// Project `GraphIr` into canonical CSR node order + Leiden undirected weighted graph + sorted semantic edges,
/// together with a deterministic BLAKE3 digest of the projected structural edges.
#[cfg(any(test, feature = "compact-test-support"))]
pub(crate) fn project_graph_ir_with_struct_fp(
    ir: &GraphIr,
) -> Result<(ProjectedLeidenGraph, [u8; 32]), LeidenError> {
    let (canonical_node_keys, key_to_id, struct_pairs) =
        project_graph_ir_structural_pairs_with_index(ir);

    // Semantic edges from ir.edges (W_SEM = 1000, unique unordered pairs excluding self-loops)
    let mut semantic_pairs: BTreeSet<(usize, usize)> = BTreeSet::new();
    for edge in &ir.edges {
        let Some(&u) = key_to_id.get(edge.src.as_str()) else {
            return Err(LeidenError::InvalidInput(format!(
                "missing src node '{}' in GraphIr",
                edge.src
            )));
        };
        let Some(&v) = key_to_id.get(edge.dst.as_str()) else {
            return Err(LeidenError::InvalidInput(format!(
                "missing dst node '{}' in GraphIr",
                edge.dst
            )));
        };
        if u != v {
            let pair = if u < v { (u, v) } else { (v, u) };
            semantic_pairs.insert(pair);
        }
    }

    let struct_edges_blake3 = compute_struct_edges_blake3(&struct_pairs);
    let mut all_edges: Vec<(usize, usize, i128)> =
        Vec::with_capacity(struct_pairs.len() + semantic_pairs.len());
    for &(u, v) in &struct_pairs {
        all_edges.push((u, v, W_STRUCT));
    }
    for &(u, v) in &semantic_pairs {
        all_edges.push((u, v, W_SEM));
    }

    let n = canonical_node_keys.len();
    let graph = LeidenGraph::from_undirected_edges(n, &all_edges, vec![0; n])?;
    let semantic_edges: Vec<(u32, u32)> = semantic_pairs
        .into_iter()
        .map(|(u, v)| (u as u32, v as u32))
        .collect();

    Ok(((canonical_node_keys, graph, semantic_edges), struct_edges_blake3))
}

/// Project `GraphIr` into canonical CSR node order + Leiden undirected weighted graph + sorted semantic edges.
#[cfg(any(test, feature = "compact-test-support"))]
pub fn project_graph_ir(ir: &GraphIr) -> Result<ProjectedLeidenGraph, LeidenError> {
    Ok(project_graph_ir_with_struct_fp(ir)?.0)
}

/// Compute canonical `FileRecord.community_id` majority vote for every file in `ir.files`.
/// Majority of non-module symbols; ties break toward `<module>` node's community, then smallest `cid`.
/// Files with 0 non-module symbols use `<module>`'s community, or `0` if the file has no nodes.
#[cfg(any(test, feature = "compact-test-support"))]
pub(crate) fn compute_file_communities_majority_vote(
    ir: &GraphIr,
    canonical_node_keys: &[String],
    node_communities_vec: &[u32],
) -> BTreeMap<String, u32> {
    let mut by_file: BTreeMap<&str, (Option<u32>, BTreeMap<u32, usize>)> = BTreeMap::new();
    for (u, ck) in canonical_node_keys.iter().enumerate() {
        let Some(ir_node) = ir.nodes.get(ck) else {
            continue;
        };
        let entry = by_file
            .entry(ir_node.file_path.as_str())
            .or_insert_with(|| (None, BTreeMap::new()));
        let cid = node_communities_vec[u];
        if ir_node.identity_kind == NodeIdentityKind::Module {
            entry.0 = Some(cid);
        } else {
            *entry.1.entry(cid).or_insert(0) += 1;
        }
    }

    let mut file_communities = BTreeMap::new();
    for rel_path in ir.files.keys() {
        let file_cid = match by_file.get(rel_path.as_str()) {
            None => 0,
            Some((module_cid, counts)) if counts.is_empty() => module_cid.unwrap_or(0),
            Some((module_cid, counts)) => {
                let mut best_cid = 0u32;
                let mut best_cnt = 0usize;
                for (&cid, &cnt) in counts {
                    let is_better = if cnt != best_cnt {
                        cnt > best_cnt
                    } else if Some(cid) == *module_cid {
                        true
                    } else if Some(best_cid) == *module_cid {
                        false
                    } else {
                        cid < best_cid
                    };
                    if is_better {
                        best_cid = cid;
                        best_cnt = cnt;
                    }
                }
                best_cid
            }
        };
        file_communities.insert(rel_path.clone(), file_cid);
    }
    file_communities
}

/// Materialize canonical 1-based community IDs, hub names, and FileRecord majority-vote IDs.
#[cfg(any(test, feature = "compact-test-support"))]
pub fn materialize_community_assignment(
    ir: &GraphIr,
    canonical_node_keys: &[String],
    graph: &LeidenGraph,
    raw_partition: &[usize],
) -> Result<CommunityAssignment, LeidenError> {
    let n = canonical_node_keys.len();
    if raw_partition.len() != n || graph.node_count != n {
        return Err(LeidenError::InvalidInput(
            "partition length mismatch in materialize_community_assignment".to_string(),
        ));
    }
    if n == 0 {
        let mut file_communities = BTreeMap::new();
        for f in ir.files.keys() {
            file_communities.insert(f.clone(), 0);
        }
        return Ok(CommunityAssignment {
            community_count: 0,
            community_names: Vec::new(),
            node_communities: BTreeMap::new(),
            file_communities,
            node_communities_vec: Vec::new(),
            canonical_node_keys: Vec::new(),
        });
    }

    let deg = graph.node_degrees()?;
    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (u, &c) in raw_partition.iter().enumerate() {
        groups.entry(c).or_default().push(u);
    }

    let mut sorted_groups: Vec<Vec<usize>> = groups.into_values().collect();
    sorted_groups.sort_by(|a, b| {
        b.len()
            .cmp(&a.len())
            .then_with(|| canonical_node_keys[a[0]].cmp(&canonical_node_keys[b[0]]))
    });

    let k_count = u32::try_from(sorted_groups.len())
        .map_err(|_| LeidenError::ArithmeticOverflow("community_count u32"))?;

    let mut node_communities_vec = vec![0u32; n];
    let mut node_communities = BTreeMap::new();
    let mut community_names = Vec::with_capacity(sorted_groups.len());

    for (idx, members) in sorted_groups.iter().enumerate() {
        let cid = (idx as u32) + 1;
        let mut best_hub = members[0];
        let mut best_deg = deg[best_hub];
        for &u in members {
            node_communities_vec[u] = cid;
            node_communities.insert(canonical_node_keys[u].clone(), cid);
            let du = deg[u];
            if du > best_deg
                || (du == best_deg && canonical_node_keys[u] < canonical_node_keys[best_hub])
            {
                best_hub = u;
                best_deg = du;
            }
        }

        let hub_key = &canonical_node_keys[best_hub];
        let raw_label = if let Some(ir_node) = ir.nodes.get(hub_key) {
            if ir_node.identity_kind == NodeIdentityKind::Module {
                ir_node.file_path.as_str().to_string()
            } else if let Some(ref c) = ir_node.container {
                format!("{c}.{}", ir_node.name)
            } else {
                ir_node.name.clone()
            }
        } else {
            format!("Community {cid}")
        };
        let trimmed = truncate_utf8_max_bytes(raw_label.trim(), u16::MAX as usize);
        let final_name = if trimmed.is_empty() {
            format!("Community {cid}")
        } else {
            trimmed.to_string()
        };
        community_names.push(final_name);
    }

    // FileRecord.community_id: majority vote of non-module symbols (tie-break: module node community, then smallest cid).
    let file_communities =
        compute_file_communities_majority_vote(ir, canonical_node_keys, &node_communities_vec);

    Ok(CommunityAssignment {
        community_count: k_count,
        community_names,
        node_communities,
        file_communities,
        node_communities_vec,
        canonical_node_keys: canonical_node_keys.to_vec(),
    })
}

#[cfg(any(test, feature = "compact-test-support"))]
pub fn detect_communities(
    ir: &GraphIr,
    cfg: &LeidenConfig,
) -> Result<CommunityAssignment, LeidenError> {
    let (canonical_keys, graph, _) = project_graph_ir(ir)?;
    let raw_part = run_leiden_core(&graph, cfg)?;
    materialize_community_assignment(ir, &canonical_keys, &graph, &raw_part)
}

fn symmetric_edge_delta(a: &[(u32, u32)], b: &[(u32, u32)]) -> u64 {
    let mut i = 0usize;
    let mut j = 0usize;
    let mut delta = 0u64;
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Equal => {
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => {
                delta += 1;
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                delta += 1;
                j += 1;
            }
        }
    }
    delta += (a.len() - i) as u64;
    delta += (b.len() - j) as u64;
    delta
}

/// Decide whether to reuse cached communities (`<= threshold_bps` cumulative symmetric edge delta
/// vs baseline Leiden run + identical node set + intact connectivity) or recompute Pure-Rust Leiden.
#[cfg(any(test, feature = "compact-test-support"))]
pub fn decide_or_recompute_communities(
    ir: &GraphIr,
    cached: Option<&CommunityCacheState>,
    policy: CommunityPolicy,
    cfg: &LeidenConfig,
) -> Result<CommunityDecision, LeidenError> {
    let ((canonical_keys, graph, semantic_edges), struct_edges_blake3) =
        project_graph_ir_with_struct_fp(ir)?;
    let has_go = ir
        .files
        .values()
        .any(|f| f.capability.language == "go")
        || !ir.go_file_ownership_meta.is_empty();

    if let (
        CommunityPolicy::IncrementalHysteresis { threshold_bps },
        Some(prev),
    ) = (policy, cached)
    {
        if prev.baseline_node_keys == canonical_keys
            && prev.baseline_node_communities.len() == canonical_keys.len()
            && (!has_go || prev.baseline_struct_edges_blake3 == struct_edges_blake3)
        {
            let baseline_edges = prev.baseline_semantic_edges.len() as u64;
            let delta = symmetric_edge_delta(&prev.baseline_semantic_edges, &semantic_edges);
            let within_threshold = if baseline_edges == 0 {
                delta == 0
            } else {
                (delta as u128) * 10_000 <= (threshold_bps as u128) * (baseline_edges as u128)
            };
            if within_threshold {
                let reused_part: Vec<usize> = prev
                    .baseline_node_communities
                    .iter()
                    .map(|&c| c as usize)
                    .collect();
                if verify_connected_communities(&graph, &reused_part) {
                    let assignment =
                        materialize_community_assignment(ir, &canonical_keys, &graph, &reused_part)?;
                    return Ok(CommunityDecision {
                        assignment,
                        cache_state: prev.clone(),
                        recomputed: false,
                        edge_delta: delta,
                        baseline_edges,
                    });
                }
            }
        }
    }

    let raw_part = run_leiden_core(&graph, cfg)?;
    let assignment = materialize_community_assignment(ir, &canonical_keys, &graph, &raw_part)?;
    let cache_state = CommunityCacheState {
        baseline_node_keys: canonical_keys,
        baseline_semantic_edges: semantic_edges,
        baseline_node_communities: raw_part.iter().map(|&c| c as u32).collect(),
        baseline_struct_edges_blake3: struct_edges_blake3,
    };
    let baseline_edges = cache_state.baseline_semantic_edges.len() as u64;
    let delta = cached
        .map(|prev| symmetric_edge_delta(&prev.baseline_semantic_edges, &cache_state.baseline_semantic_edges))
        .unwrap_or(baseline_edges);

    Ok(CommunityDecision {
        assignment,
        cache_state,
        recomputed: true,
        edge_delta: delta,
        baseline_edges,
    })
}

/// Error type of the direct compact Leiden consumers.
#[derive(Debug, Error)]
pub enum CompactLeidenError {
    #[error(transparent)]
    Leiden(#[from] LeidenError),
    #[error(transparent)]
    Resource(#[from] ResourceBudgetError),
    #[error("invalid compact reference")]
    InvalidReference,
    #[error("compact community assignment generation binding mismatch")]
    GenerationMismatch,
}

/// Streaming digest binding a compact Leiden output to the exact
/// Leiden-relevant interpretation of one store at computation time: file
/// paths/languages/parse status, node identity fields in store order, edge
/// endpoints and packed metadata, evidence strings, and Go ownership
/// records. Recomputed and compared at reuse; any mutation of those inputs
/// (permuted ids, changed identity/topology/parents/Go eligibility) changes
/// the digest. Undecodable covered references are structural faults.
fn compact_generation_digest(
    store: &CompactGraphStore,
) -> Result<[u8; 32], CompactLeidenError> {
    fn put_str(h: &mut blake3::Hasher, s: &str) {
        h.update(&(s.len() as u64).to_le_bytes());
        h.update(s.as_bytes());
    }
    fn put_opt_str(
        h: &mut blake3::Hasher,
        s: Option<&str>,
    ) -> Result<(), CompactLeidenError> {
        match s {
            Some(s) => {
                h.update(&[1u8]);
                put_str(h, s);
                Ok(())
            }
            None => {
                h.update(&[0u8]);
                Ok(())
            }
        }
    }
    let invalid = || CompactLeidenError::InvalidReference;
    let mut h = blake3::Hasher::new();
    h.update(b"prioronoesis-compact-leiden-generation-v1");
    h.update(&(store.files.len() as u64).to_le_bytes());
    for frec in store.files.as_slice() {
        put_str(&mut h, store.interner_str(frec.path).ok_or_else(invalid)?);
        put_str(&mut h, store.interner_str(frec.cap_language).ok_or_else(invalid)?);
        put_str(&mut h, store.interner_str(frec.parse_status).ok_or_else(invalid)?);
        h.update(&frec.parse_error_count.to_le_bytes());
    }
    h.update(&(store.nodes.len() as u64).to_le_bytes());
    for rec in store.nodes.as_slice() {
        h.update(&rec.file_id.to_le_bytes());
        put_str(&mut h, store.interner_str(rec.key_suffix).ok_or_else(invalid)?);
        put_opt_str(
            &mut h,
            match rec.canonical_override {
                Some(id) => Some(store.interner_str(id).ok_or_else(invalid)?),
                None => None,
            },
        )?;
        put_str(&mut h, store.interner_str(rec.name).ok_or_else(invalid)?);
        put_opt_str(
            &mut h,
            match rec.container {
                Some(id) => Some(store.interner_str(id).ok_or_else(invalid)?),
                None => None,
            },
        )?;
        put_opt_str(
            &mut h,
            match rec.qname_override {
                Some(id) => Some(store.interner_str(id).ok_or_else(invalid)?),
                None => None,
            },
        )?;
        let kind_id = store
            .kind_vocab
            .get(rec.kind_id as usize)
            .copied()
            .ok_or_else(invalid)?;
        put_str(&mut h, store.interner_str(kind_id).ok_or_else(invalid)?);
        h.update(&rec.flags.to_le_bytes());
    }
    h.update(&(store.edges.len() as u64).to_le_bytes());
    for edge in store.edges.as_slice() {
        h.update(&edge.src.to_le_bytes());
        h.update(&edge.dst.to_le_bytes());
        h.update(&edge.meta_packed.to_le_bytes());
        h.update(&edge.site_file_id.to_le_bytes());
        h.update(&edge.site_line.to_le_bytes());
        // Evidence strings are covered via the store's own helper.
        let evidence = store
            .validation_evidence_ids(edge)
            .ok_or_else(invalid)?;
        h.update(&(evidence.len() as u64).to_le_bytes());
        for id in evidence {
            put_str(&mut h, store.blob_str(*id).ok_or_else(invalid)?);
        }
    }
    h.update(&(store.go_ownership.len() as u64).to_le_bytes());
    for go in store.go_ownership.as_slice() {
        h.update(&go.file_id.to_le_bytes());
        put_str(
            &mut h,
            store.interner_str(go.declared_package).ok_or_else(invalid)?,
        );
        h.update(&[go.is_test_file, go.has_build_constraint]);
    }
    Ok(*h.finalize().as_bytes())
}

/// Community assignment produced directly over a `CompactGraphStore`.
/// Node communities are indexed by store node id (the record's position in
/// `store.nodes`), file communities by store file id. Fields are private:
/// outputs cannot be tampered after creation, and reuse against a different
/// or mutated store is rejected by `verify_generation`, which recomputes
/// the streaming generation digest over the presented store.
pub struct CompactCommunityAssignment {
    generation_digest: [u8; 32],
    generation_binding: Option<CanonicalPathBinding>,
    node_count: u32,
    community_count: u32,
    community_names: Vec<String>,
    node_communities: BudgetedVec<u32>,
    file_communities: BudgetedVec<u32>,
    _names_guard: AdmissionGuard,
}

impl std::fmt::Debug for CompactCommunityAssignment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompactCommunityAssignment")
            .field("generation_digest", &self.generation_digest)
            .field("generation_binding", &self.generation_binding)
            .field("node_count", &self.node_count)
            .field("community_count", &self.community_count)
            .field("community_names", &self.community_names)
            .field("node_communities", &self.node_communities)
            .field("file_communities", &self.file_communities)
            .finish_non_exhaustive()
    }
}

impl CompactCommunityAssignment {
    pub fn generation_digest(&self) -> [u8; 32] {
        self.generation_digest
    }

    pub fn generation_binding(&self) -> Option<CanonicalPathBinding> {
        self.generation_binding
    }

    pub fn node_count(&self) -> u32 {
        self.node_count
    }

    pub fn community_count(&self) -> u32 {
        self.community_count
    }

    pub fn community_names(&self) -> &[String] {
        &self.community_names
    }

    pub fn node_communities(&self) -> &[u32] {
        self.node_communities.as_slice()
    }

    pub fn file_communities(&self) -> &[u32] {
        self.file_communities.as_slice()
    }

    pub fn verify_generation(
        &self,
        store: &CompactGraphStore,
    ) -> Result<(), CompactLeidenError> {
        if compact_generation_digest(store)? != self.generation_digest
            || self.file_communities.len() != store.files.len()
            || self.node_communities.len() != store.nodes.len()
        {
            return Err(CompactLeidenError::GenerationMismatch);
        }
        Ok(())
    }
}

/// Explicit zero-community assignment used only by the overlay-only
/// compilation entrypoint. Constructing this type does not synthesize a
/// community: every node and file community remains exactly zero, matching
/// the legacy no-community overlay output. The type is crate-private so the
/// production non-empty-community compiler path cannot receive it by accident.
pub(crate) struct OverlayZeroCommunityAssignment {
    inner: CompactCommunityAssignment,
}

impl OverlayZeroCommunityAssignment {
    pub(crate) fn new(
        store: &CompactGraphStore,
        gov: &mut ResourceGovernor,
    ) -> Result<Self, CompactLeidenError> {
        let generation_digest = compact_generation_digest(store)?;
        let node_len = store.nodes.len();
        let file_len = store.files.len();
        let node_count = u32::try_from(node_len).map_err(|_| {
            CompactLeidenError::Resource(ResourceBudgetError::CapacityArithmeticOverflow {
                phase: "compact-leiden",
                resource: "overlay-zero-node-count",
            })
        })?;
        let node_communities =
            compact_budgeted_vec_u32(gov, node_len, "overlay-zero-node-communities")?;
        let file_communities =
            compact_budgeted_vec_u32(gov, file_len, "overlay-zero-file-communities")?;
        Ok(Self {
            inner: CompactCommunityAssignment {
                generation_digest,
                generation_binding: store.dependencies.generation_binding(),
                node_count,
                community_count: 0,
                community_names: Vec::new(),
                node_communities,
                file_communities,
                _names_guard: gov.try_admit_guard(
                    CapacityClass::TransientWorking,
                    "compact-leiden",
                    "overlay-zero-community-names",
                    0,
                )?,
            },
        })
    }

    pub(crate) fn assignment(&self) -> &CompactCommunityAssignment {
        &self.inner
    }

    #[cfg(feature = "compact-test-support")]
    pub(crate) fn into_inner(self) -> CompactCommunityAssignment {
        self.inner
    }
}

/// Test-support exposure used only to prove that the ordinary production
/// compiler rejects a zero-community assignment. It does not expose the
/// overlay-only compilation entrypoint.
#[cfg(feature = "compact-test-support")]
pub fn overlay_zero_community_assignment_for_test(
    store: &CompactGraphStore,
    gov: &mut ResourceGovernor,
) -> Result<CompactCommunityAssignment, CompactLeidenError> {
    Ok(OverlayZeroCommunityAssignment::new(store, gov)?.into_inner())
}

/// Decision returned by `decide_or_recompute_compact`, mirroring the legacy
/// hysteresis decision while carrying the compact-native assignment. The
/// cache state keeps the exact legacy persisted format/semantics.
pub struct CompactCommunityDecision {
    assignment: CompactCommunityAssignment,
    cache_state: CommunityCacheState,
    recomputed: bool,
    edge_delta: u64,
    baseline_edges: u64,
    _cache_guard: AdmissionGuard,
}

impl std::fmt::Debug for CompactCommunityDecision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompactCommunityDecision")
            .field("assignment", &self.assignment)
            .field("cache_state", &self.cache_state)
            .field("recomputed", &self.recomputed)
            .field("edge_delta", &self.edge_delta)
            .field("baseline_edges", &self.baseline_edges)
            .finish_non_exhaustive()
    }
}

impl CompactCommunityDecision {
    pub fn assignment(&self) -> &CompactCommunityAssignment {
        &self.assignment
    }

    pub fn cache_state(&self) -> &CommunityCacheState {
        &self.cache_state
    }

    pub fn recomputed(&self) -> bool {
        self.recomputed
    }

    pub fn edge_delta(&self) -> u64 {
        self.edge_delta
    }

    pub fn baseline_edges(&self) -> u64 {
        self.baseline_edges
    }

    pub(crate) fn into_cache_state(self) -> (CommunityCacheState, AdmissionGuard) {
        (self.cache_state, self._cache_guard)
    }
}

/// Direct Leiden projection over a `CompactGraphStore`: canonical node order,
/// structural/semantic pairs in canonical positions (packed `(min,max)` u64),
/// structural fingerprint, and the proven-core input graph. Owned by the
/// caller; the governor admission guard for graph construction is held until
/// this projection is dropped. Pair vectors are the S2C-reusable output:
/// CSR connectivity validation can consume them without recomputing pair
/// construction, after verifying the generation binding and node count
/// against its store. Last required use inside S2B is community computation
/// (plus hysteresis fingerprint/delta checks in `decide_or_recompute_compact`).
pub struct CompactLeidenProjection {
    generation_digest: [u8; 32],
    generation_binding: Option<CanonicalPathBinding>,
    canonical_order: BudgetedVec<u32>,
    struct_pairs: BudgetedVec<u64>,
    semantic_pairs: BudgetedVec<u64>,
    struct_edges_blake3: [u8; 32],
    graph: LeidenGraph,
    pub(crate) semantic_edges: Vec<(u32, u32)>,
    pub(crate) _guard: AdmissionGuard,
}

impl CompactLeidenProjection {
    pub fn generation_digest(&self) -> [u8; 32] {
        self.generation_digest
    }

    pub fn generation_binding(&self) -> Option<CanonicalPathBinding> {
        self.generation_binding
    }

    pub fn canonical_order(&self) -> &[u32] {
        self.canonical_order.as_slice()
    }

    pub fn struct_edges_blake3(&self) -> [u8; 32] {
        self.struct_edges_blake3
    }

    pub(crate) fn matches_node_keys(&self, store: &CompactGraphStore, keys: &[String]) -> bool {
        keys.len() == self.canonical_order.len() && self.canonical_order.as_slice().iter()
            .zip(keys).all(|(&index, key)| {
                let Some((segments, len)) = store.validation_canonical_segments(index) else {
                    return false;
                };
                CompactGraphStore::cmp_validation_segments(&segments, len, &[key.as_str(), "", ""], 1)
                    == std::cmp::Ordering::Equal
            })
    }

    pub fn graph(&self) -> &LeidenGraph {
        &self.graph
    }

    pub fn verify_generation(
        &self,
        store: &CompactGraphStore,
    ) -> Result<(), CompactLeidenError> {
        if compact_generation_digest(store)? != self.generation_digest
            || self.canonical_order.len() != store.nodes.len()
        {
            return Err(CompactLeidenError::GenerationMismatch);
        }
        Ok(())
    }

    pub fn struct_pairs_iter(&self) -> impl Iterator<Item = (usize, usize)> + '_ {
        self.struct_pairs
            .as_slice()
            .iter()
            .map(|&p| ((p >> 32) as usize, (p & 0xffff_ffff) as usize))
    }

    pub fn semantic_pairs_iter(&self) -> impl Iterator<Item = (usize, usize)> + '_ {
        self.semantic_pairs
            .as_slice()
            .iter()
            .map(|&p| ((p >> 32) as usize, (p & 0xffff_ffff) as usize))
    }
}

/// Resource-safe S2C handoff: the minimal retained records for CSR
/// consumption after community computation — canonical remap, structural
/// pairs, structural fingerprint, counts, and generation bindings. The
/// computational graph, semantic pairs/vectors, and graph-construction
/// guard are released by `CompactLeidenProjection::into_handoff`; packed
/// pair/remap allocations remain governor-accounted in their BudgetedVecs.
#[derive(Debug)]
pub struct CompactLeidenHandoff {
    generation_digest: [u8; 32],
    generation_binding: Option<CanonicalPathBinding>,
    canonical_order: BudgetedVec<u32>,
    struct_pairs: BudgetedVec<u64>,
    struct_edges_blake3: [u8; 32],
    node_count: u32,
    file_count: u32,
}

impl CompactLeidenHandoff {
    pub fn generation_digest(&self) -> [u8; 32] {
        self.generation_digest
    }

    pub fn generation_binding(&self) -> Option<CanonicalPathBinding> {
        self.generation_binding
    }

    pub fn canonical_order(&self) -> &[u32] {
        self.canonical_order.as_slice()
    }

    pub fn struct_pairs(&self) -> &[u64] {
        self.struct_pairs.as_slice()
    }

    pub fn struct_edges_blake3(&self) -> [u8; 32] {
        self.struct_edges_blake3
    }

    pub fn node_count(&self) -> u32 {
        self.node_count
    }

    pub fn file_count(&self) -> u32 {
        self.file_count
    }

    pub fn struct_pairs_iter(&self) -> impl Iterator<Item = (usize, usize)> + '_ {
        self.struct_pairs
            .as_slice()
            .iter()
            .map(|&p| ((p >> 32) as usize, (p & 0xffff_ffff) as usize))
    }

    /// Canonical-order-only handoff for the overlay-only zero-community mode.
    /// No Leiden projection, artificial structural community edge, or semantic
    /// community inference is synthesized. Structural pair retention is empty;
    /// generation and exact canonical ordering remain fully bound.
    pub(crate) fn overlay_zero_community_handoff(
        store: &CompactGraphStore,
        gov: &mut ResourceGovernor,
    ) -> Result<Self, CompactLeidenError> {
        let generation_digest = compact_generation_digest(store)?;
        let canonical_order = compact_canonical_order(store, gov)?;
        let struct_pairs = gov.budgeted_vec_with_capacity(
            0,
            CapacityClass::TransientWorking,
            "compact-leiden",
            "overlay-zero-struct-pairs",
        )?;
        let empty_pairs: BTreeSet<(usize, usize)> = BTreeSet::new();
        let node_count = u32::try_from(store.nodes.len()).map_err(|_| {
            CompactLeidenError::Resource(ResourceBudgetError::CapacityArithmeticOverflow {
                phase: "compact-leiden",
                resource: "overlay-zero-node-count",
            })
        })?;
        let file_count = u32::try_from(store.files.len()).map_err(|_| {
            CompactLeidenError::Resource(ResourceBudgetError::CapacityArithmeticOverflow {
                phase: "compact-leiden",
                resource: "overlay-zero-file-count",
            })
        })?;
        Ok(Self {
            generation_digest,
            generation_binding: store.dependencies.generation_binding(),
            canonical_order,
            struct_pairs,
            struct_edges_blake3: compute_struct_edges_blake3(&empty_pairs),
            node_count,
            file_count,
        })
    }

    pub fn verify_generation(
        &self,
        store: &CompactGraphStore,
    ) -> Result<(), CompactLeidenError> {
        if compact_generation_digest(store)? != self.generation_digest
            || self.canonical_order.len() != store.nodes.len()
        {
            return Err(CompactLeidenError::GenerationMismatch);
        }
        Ok(())
    }
}

impl CompactLeidenProjection {
    /// Consume this projection into the minimal S2C handoff, releasing the
    /// computational graph, semantic pairs/vectors, and the
    /// graph-construction guard reservation. Retained BudgetedVec
    /// allocations keep their exact ledger accounting.
    pub fn into_handoff(self, store: &CompactGraphStore) -> CompactLeidenHandoff {
        let node_count = self.canonical_order.len() as u32;
        let file_count = store.files.len() as u32;
        let CompactLeidenProjection {
            generation_digest,
            generation_binding,
            canonical_order,
            struct_pairs,
            struct_edges_blake3,
            ..
        } = self;
        CompactLeidenHandoff {
            generation_digest,
            generation_binding,
            canonical_order,
            struct_pairs,
            struct_edges_blake3,
            node_count,
            file_count,
        }
    }
}

fn compact_index_vec(
    gov: &mut ResourceGovernor,
    len: usize,
    resource: &'static str,
) -> Result<BudgetedVec<u32>, CompactLeidenError> {
    match CompactGraphStore::validation_index_vec(gov, len, resource) {
        Ok(v) => Ok(v),
        Err(CompactValidationError::Resource(e)) => Err(CompactLeidenError::Resource(e)),
        Err(_) => Err(CompactLeidenError::InvalidReference),
    }
}

fn compact_budgeted_vec_u32(
    gov: &mut ResourceGovernor,
    len: usize,
    resource: &'static str,
) -> Result<BudgetedVec<u32>, CompactLeidenError> {
    let mut v = gov.budgeted_vec_with_capacity(
        len,
        CapacityClass::TransientWorking,
        "compact-leiden",
        resource,
    )?;
    v.try_resize(len, 0u32)?;
    Ok(v)
}

fn compact_canonical_order(
    store: &CompactGraphStore,
    gov: &mut ResourceGovernor,
) -> Result<BudgetedVec<u32>, CompactLeidenError> {
    // Decodability precheck: the comparator must be a total order on accepted
    // records, so every map/canonical segment and file path must resolve
    // before sorting (undecodable records are compact-only structural faults).
    for (idx, rec) in store.nodes.as_slice().iter().enumerate() {
        let idx_u32 = u32::try_from(idx)
            .map_err(|_| CompactLeidenError::InvalidReference)?;
        if rec.file_id as usize >= store.files.len()
            || store.validation_canonical_segments(idx_u32).is_none()
            || store.file_path(rec.file_id).is_none()
        {
            return Err(CompactLeidenError::InvalidReference);
        }
    }
    let mut order = compact_index_vec(gov, store.nodes.len(), "leiden-node-order")?;
    order.sort_unstable_by(|&a, &b| {
        let (ra, rb) = (
            &store.nodes.as_slice()[a as usize],
            &store.nodes.as_slice()[b as usize],
        );
        match store.file_path(ra.file_id).cmp(&store.file_path(rb.file_id)) {
            std::cmp::Ordering::Equal => store
                .cmp_validation_canonical_keys(a, b)
                .unwrap_or(std::cmp::Ordering::Equal),
            other => other,
        }
    });
    for pair in order.as_slice().windows(2) {
        if pair[0] != pair[1]
            && store.cmp_validation_canonical_keys(pair[0], pair[1])
                == Some(std::cmp::Ordering::Equal)
        {
            return Err(CompactLeidenError::InvalidReference);
        }
    }
    Ok(order)
}

fn compact_inverse_order(
    gov: &mut ResourceGovernor,
    order: &[u32],
    resource: &'static str,
) -> Result<BudgetedVec<u32>, CompactLeidenError> {
    let mut inv = compact_budgeted_vec_u32(gov, order.len(), resource)?;
    for (pos, &store_idx) in order.iter().enumerate() {
        let pos_u32 = u32::try_from(pos).map_err(|_| {
            CompactLeidenError::Resource(ResourceBudgetError::CapacityArithmeticOverflow {
                phase: "compact-leiden",
                resource,
            })
        })?;
        inv.as_mut_slice()[store_idx as usize] = pos_u32;
    }
    Ok(inv)
}

fn compact_kind_str<'a>(
    store: &'a CompactGraphStore,
    rec: &CompactNodeRec,
) -> Option<&'a str> {
    store.interner_str(store.kind_vocab.get(rec.kind_id as usize).copied()?)
}

fn compact_file_language<'a>(store: &'a CompactGraphStore, file_id: u32) -> Option<&'a str> {
    let rec = store.files.get(file_id as usize)?;
    store.interner_str(rec.cap_language)
}

fn compact_structural_pairs(
    store: &CompactGraphStore,
    canonical_order: &[u32],
) -> Result<BTreeSet<(usize, usize)>, CompactLeidenError> {
    // Positions grouped by file path, in canonical order within each path
    // (mirrors the legacy nodes_by_file grouping).
    let mut by_path: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (pos, &store_idx) in canonical_order.iter().enumerate() {
        let rec = &store.nodes.as_slice()[store_idx as usize];
        let path = store
            .file_path(rec.file_id)
            .ok_or(CompactLeidenError::InvalidReference)?;
        by_path.entry(path).or_default().push(pos);
    }
    let go_meta_by_fid: BTreeMap<u32, &crate::compact_ir::GoOwnershipRec> = store
        .go_ownership
        .as_slice()
        .iter()
        .map(|m| (m.file_id, m))
        .collect();

    let use_go_cross_file = !store.go_ownership.is_empty();
    let mut dirs_with_missing_go_meta: BTreeSet<&str> = BTreeSet::new();
    let mut go_pkg_top_level_decls: BTreeMap<(&str, &str, &str), Vec<(usize, bool)>> =
        BTreeMap::new();
    if use_go_cross_file {
        for (fid, frec) in store.files.as_slice().iter().enumerate() {
            if compact_file_language(store, fid as u32) == Some("go")
                && !go_meta_by_fid.contains_key(&(fid as u32))
            {
                let path = store
                    .file_path(fid as u32)
                    .ok_or(CompactLeidenError::InvalidReference)?;
                dirs_with_missing_go_meta.insert(rel_dir_of(path));
            }
            let _ = frec;
        }
        for (path, positions) in &by_path {
            let Some(&first_pos) = positions.first() else {
                continue;
            };
            let first_rec = &store.nodes.as_slice()[canonical_order[first_pos] as usize];
            let fid = first_rec.file_id;
            if compact_file_language(store, fid) != Some("go") {
                continue;
            }
            let Some(meta) = go_meta_by_fid.get(&fid) else {
                continue;
            };
            let package = store
                .interner_str(meta.declared_package)
                .ok_or(CompactLeidenError::InvalidReference)?;
            if package.is_empty() {
                continue;
            }
            let dir = rel_dir_of(path);
            for &pos in positions {
                let rec = &store.nodes.as_slice()[canonical_order[pos] as usize];
                if rec.flags & NODE_FLAG_MODULE == 0 && rec.container.is_none() {
                    let name = store
                        .interner_str(rec.name)
                        .ok_or(CompactLeidenError::InvalidReference)?;
                    go_pkg_top_level_decls
                        .entry((dir, package, name))
                        .or_default()
                        .push((pos, meta.is_test_file != 0));
                }
            }
        }
    }

    let mut struct_pairs: BTreeSet<(usize, usize)> = BTreeSet::new();
    for (path, positions) in &by_path {
        let mut module_pos: Option<usize> = None;
        let mut by_qname: BTreeMap<String, usize> = BTreeMap::new();
        let mut by_name: BTreeMap<&str, usize> = BTreeMap::new();
        for &pos in positions {
            let rec = &store.nodes.as_slice()[canonical_order[pos] as usize];
            if rec.flags & NODE_FLAG_MODULE != 0 {
                module_pos = Some(pos);
            } else {
                let name = store
                    .interner_str(rec.name)
                    .ok_or(CompactLeidenError::InvalidReference)?;
                let qname = match rec.qname_override {
                    Some(id) => store
                        .interner_str(id)
                        .ok_or(CompactLeidenError::InvalidReference)?
                        .to_string(),
                    None => match rec.container {
                        Some(cid) => {
                            let container = store
                                .interner_str(cid)
                                .ok_or(CompactLeidenError::InvalidReference)?;
                            format!("{container}.{name}")
                        }
                        None => name.to_string(),
                    },
                };
                by_qname.insert(qname, pos);
                by_name.entry(name).or_insert(pos);
            }
        }

        for &pos in positions {
            let rec = &store.nodes.as_slice()[canonical_order[pos] as usize];
            if rec.flags & NODE_FLAG_MODULE != 0 {
                continue;
            }
            let container_str = match rec.container {
                Some(cid) => Some(
                    store
                        .interner_str(cid)
                        .ok_or(CompactLeidenError::InvalidReference)?,
                ),
                None => None,
            };
            let same_file_parent = container_str
                .and_then(|c| by_qname.get(c).copied().or_else(|| by_name.get(c).copied()));
            let cross_file_go_owner = if same_file_parent.is_none()
                && use_go_cross_file
                && compact_kind_str(store, rec).is_some_and(|k| k == "method")
                && rec.flags & NODE_FLAG_ORDINAL == 0
                && rec.flags & NODE_FLAG_PARSE_ERROR == 0
            {
                // Mirrors the legacy closure exactly, returning None on any
                // missing precondition record (undecodable strings needed for
                // an actual lookup are structural faults).
                (|| -> Result<Option<usize>, CompactLeidenError> {
                    let Some(recv_name) = container_str else {
                        return Ok(None);
                    };
                    let summary_m = store
                        .files
                        .get(rec.file_id as usize)
                        .ok_or(CompactLeidenError::InvalidReference)?;
                    if compact_file_language(store, rec.file_id) != Some("go")
                        || store.interner_str(summary_m.parse_status) != Some("ok")
                        || summary_m.parse_error_count != 0
                    {
                        return Ok(None);
                    }
                    let Some(meta_m) = go_meta_by_fid.get(&rec.file_id) else {
                        return Ok(None);
                    };
                    let package_m = store
                        .interner_str(meta_m.declared_package)
                        .ok_or(CompactLeidenError::InvalidReference)?;
                    if package_m.is_empty() || meta_m.has_build_constraint != 0 {
                        return Ok(None);
                    }
                    let dir_m = rel_dir_of(path);
                    if dirs_with_missing_go_meta.contains(dir_m) {
                        return Ok(None);
                    }
                    let Some(cands) =
                        go_pkg_top_level_decls.get(&(dir_m, package_m, recv_name))
                    else {
                        return Ok(None);
                    };
                    // Uniqueness across all visible candidates before eligibility
                    // filtering (test-file candidates skipped for non-test files
                    // in the legacy loop order).
                    let mut unique_owner: Option<usize> = None;
                    for &(cand_pos, cand_is_test) in cands {
                        if cand_is_test && meta_m.is_test_file == 0 {
                            continue;
                        }
                        if unique_owner.is_some() {
                            return Ok(None);
                        }
                        unique_owner = Some(cand_pos);
                    }
                    let Some(owner_pos) = unique_owner else {
                        return Ok(None);
                    };
                    let owner_rec =
                        &store.nodes.as_slice()[canonical_order[owner_pos] as usize];
                    let owner_path = store
                        .file_path(owner_rec.file_id)
                        .ok_or(CompactLeidenError::InvalidReference)?;
                    let owner_kind = compact_kind_str(store, owner_rec)
                        .ok_or(CompactLeidenError::InvalidReference)?;
                    if owner_path == *path
                        || !matches!(owner_kind, "struct" | "type")
                        || owner_rec.flags & NODE_FLAG_ORDINAL != 0
                        || owner_rec.flags & NODE_FLAG_PARSE_ERROR != 0
                    {
                        return Ok(None);
                    }
                    let owner_summary = store
                        .files
                        .get(owner_rec.file_id as usize)
                        .ok_or(CompactLeidenError::InvalidReference)?;
                    if compact_file_language(store, owner_rec.file_id) != Some("go")
                        || store.interner_str(owner_summary.parse_status) != Some("ok")
                        || owner_summary.parse_error_count != 0
                    {
                        return Ok(None);
                    }
                    let Some(owner_meta) = go_meta_by_fid.get(&owner_rec.file_id) else {
                        return Ok(None);
                    };
                    if owner_meta.has_build_constraint != 0 {
                        return Ok(None);
                    }
                    Ok(Some(owner_pos))
                })()?
            } else {
                None
            };
            let parent = same_file_parent.or(cross_file_go_owner).or(module_pos);
            if let Some(p) = parent {
                if p != pos {
                    let pair = if p < pos { (p, pos) } else { (pos, p) };
                    struct_pairs.insert(pair);
                }
            }
        }
    }
    Ok(struct_pairs)
}

/// Project a `CompactGraphStore` into canonical order, structural/semantic
/// pairs, and the proven-core Leiden graph. The store must already satisfy
/// S2A direct validation semantics for decodable identity strings;
/// undecodable references are rejected as `InvalidReference`.
pub fn project_compact_graph(
    store: &CompactGraphStore,
    gov: &mut ResourceGovernor,
) -> Result<CompactLeidenProjection, CompactLeidenError> {
    let _node_count = u32::try_from(store.nodes.len()).map_err(|_| {
        CompactLeidenError::Resource(ResourceBudgetError::CapacityArithmeticOverflow {
            phase: "compact-leiden",
            resource: "node-count",
        })
    })?;
    let generation_digest = compact_generation_digest(store)?;
    let canonical_order = compact_canonical_order(store, gov)?;

    // Admission guard BEFORE any ordinary (unmanaged) pair/graph allocation.
    // Upper bounds: structural pairs ≤ nodes (one parent per node), semantic
    // pairs ≤ edges. Itemized conservative bound (bytes):
    //   per pair ≈ set entry 48 + all_edges 24 + pair_weights entry 56 +
    //     flat neighbors 48 (2×24) + edges_undirected 24 + cloned adjacency
    //     neighbors 48 + super-edge map entry 56 + packed pairs 16  ≈ 320,
    //     rounded up to 512 for allocator overhead/fragmentation;
    //   per node ≈ grouping/qname maps 96 + flat offsets 8 + self loops 16 +
    //     core level vectors (deg/sigma/members/stamps) ≤256, rounded to 512;
    //   + actual variable-length string bounds (qname/cache-key/label sums
    //     below) + 56/file + 1024 fixed metadata/slack.
    // Managed BudgetedVec allocations (canonical/inverse/packed/result) are
    // admitted separately at creation and are not double-counted here. The
    // guard is held by the projection for its full lifetime.
    let pairs_upper = store.nodes.len().checked_add(store.edges.len()).ok_or(
        CompactLeidenError::Resource(ResourceBudgetError::CapacityArithmeticOverflow {
            phase: "compact-leiden",
            resource: "graph-construction-estimate",
        }),
    )?;
    let est_pairs = u64::try_from(pairs_upper).map_err(|_| {
        CompactLeidenError::Resource(ResourceBudgetError::CapacityArithmeticOverflow {
            phase: "compact-leiden",
            resource: "graph-construction-estimate",
        })
    })?;
    let est_nodes = u64::try_from(store.nodes.len()).map_err(|_| {
        CompactLeidenError::Resource(ResourceBudgetError::CapacityArithmeticOverflow {
            phase: "compact-leiden",
            resource: "graph-construction-estimate",
        })
    })?;
    // Variable-length owned-string bound from actual relevant string lengths
    // (all decodability already proven by the generation digest above):
    // per node, live-at-once supersets of the transient qname map entries
    // (qname_len + 72), materialized canonical cache keys (canonical_len + 24),
    // and community-name labels (label_len + 24). Summing over all nodes is a
    // conservative superset of every per-file/per-community live set.
    let mut var_bytes: u64 = 0;
    for rec in store.nodes.as_slice() {
        let name = store
            .interner_str(rec.name)
            .ok_or(CompactLeidenError::InvalidReference)?;
        let (container_len, has_container) = match rec.container {
            Some(cid) => (
                store
                    .interner_str(cid)
                    .ok_or(CompactLeidenError::InvalidReference)?
                    .len(),
                true,
            ),
            None => (0, false),
        };
        let qname_len = match rec.qname_override {
            Some(id) => store
                .interner_str(id)
                .ok_or(CompactLeidenError::InvalidReference)?
                .len(),
            None => {
                if has_container {
                    container_len + 1 + name.len()
                } else {
                    name.len()
                }
            }
        };
        let path = store
            .file_path(rec.file_id)
            .ok_or(CompactLeidenError::InvalidReference)?;
        let suffix = store
            .interner_str(rec.key_suffix)
            .ok_or(CompactLeidenError::InvalidReference)?;
        let canonical_len = match rec.canonical_override {
            Some(id) => store
                .interner_str(id)
                .ok_or(CompactLeidenError::InvalidReference)?
                .len(),
            None => {
                if rec.flags & NODE_FLAG_NON_PREFIX_KEY != 0 {
                    suffix.len()
                } else {
                    path.len() + 2 + suffix.len()
                }
            }
        };
        let label_len = if rec.flags & NODE_FLAG_MODULE != 0 {
            path.len()
        } else if has_container {
            container_len + 1 + name.len()
        } else {
            name.len()
        };
        var_bytes = var_bytes
            .checked_add(qname_len as u64 + 72)
            .and_then(|v| v.checked_add(canonical_len as u64 + 24))
            .and_then(|v| v.checked_add(label_len as u64 + 24))
            .ok_or(CompactLeidenError::Resource(
                ResourceBudgetError::CapacityArithmeticOverflow {
                    phase: "compact-leiden",
                    resource: "graph-construction-estimate",
                },
            ))?;
    }
    let file_bytes = u64::try_from(store.files.len())
        .ok()
        .and_then(|f| f.checked_mul(56))
        .ok_or(CompactLeidenError::Resource(
            ResourceBudgetError::CapacityArithmeticOverflow {
                phase: "compact-leiden",
                resource: "graph-construction-estimate",
            },
        ))?;
    let estimate = est_pairs
        .checked_mul(512)
        .and_then(|v| v.checked_add(est_nodes.checked_mul(512)?))
        .and_then(|v| v.checked_add(var_bytes))
        .and_then(|v| v.checked_add(file_bytes))
        .and_then(|v| v.checked_add(1024))
        .ok_or(CompactLeidenError::Resource(
            ResourceBudgetError::CapacityArithmeticOverflow {
                phase: "compact-leiden",
                resource: "graph-construction-estimate",
            },
        ))?;
    let guard = gov.try_admit_guard(
        CapacityClass::TransientWorking,
        "compact-leiden",
        "graph-construction",
        estimate,
    )?;

    let semantic_set = {
        let pos_of = compact_inverse_order(gov, canonical_order.as_slice(), "leiden-inverse-order")?;
        let mut semantic_set: BTreeSet<(usize, usize)> = BTreeSet::new();
        for edge in store.edges.as_slice() {
            if edge.src as usize >= store.nodes.len() || edge.dst as usize >= store.nodes.len() {
                return Err(CompactLeidenError::InvalidReference);
            }
            let u = pos_of.as_slice()[edge.src as usize] as usize;
            let v = pos_of.as_slice()[edge.dst as usize] as usize;
            if u != v {
                let pair = if u < v { (u, v) } else { (v, u) };
                semantic_set.insert(pair);
            }
        }
        semantic_set
    };
    let struct_set = compact_structural_pairs(store, canonical_order.as_slice())?;
    let struct_edges_blake3 = compute_struct_edges_blake3(&struct_set);
    let pairs_upper = struct_set.len().checked_add(semantic_set.len()).ok_or(
        CompactLeidenError::Resource(ResourceBudgetError::CapacityArithmeticOverflow {
            phase: "compact-leiden",
            resource: "graph-construction-estimate",
        }),
    )?;

    let mut all_edges: Vec<(usize, usize, i128)> =
        Vec::with_capacity(pairs_upper);
    for &(u, v) in &struct_set {
        all_edges.push((u, v, W_STRUCT));
    }
    for &(u, v) in &semantic_set {
        all_edges.push((u, v, W_SEM));
    }
    let graph = LeidenGraph::from_undirected_edges(store.nodes.len(), &all_edges, vec![0; store.nodes.len()])?;
    let semantic_edges: Vec<(u32, u32)> = semantic_set
        .iter()
        .map(|&(u, v)| {
            Ok((
                u32::try_from(u).map_err(|_| LeidenError::ArithmeticOverflow("semantic edge u32"))?,
                u32::try_from(v).map_err(|_| LeidenError::ArithmeticOverflow("semantic edge u32"))?,
            ))
        })
        .collect::<Result<Vec<(u32, u32)>, LeidenError>>()?;

    let pack = |set: &BTreeSet<(usize, usize)>,
                resource: &'static str|
     -> Result<BudgetedVec<u64>, CompactLeidenError> {
        let mut packed = gov.budgeted_vec_with_capacity(
            set.len(),
            CapacityClass::TransientWorking,
            "compact-leiden",
            resource,
        )?;
        packed.try_resize(set.len(), 0u64)?;
        for (slot, &(u, v)) in packed.as_mut_slice().iter_mut().zip(set.iter()) {
            *slot = ((u as u64) << 32) | (v as u64);
        }
        Ok(packed)
    };
    let struct_pairs = pack(&struct_set, "struct-pairs")?;
    let semantic_pairs = pack(&semantic_set, "semantic-pairs")?;

    Ok(CompactLeidenProjection {
        generation_digest,
        generation_binding: store.dependencies.generation_binding(),
        canonical_order,
        struct_pairs,
        semantic_pairs,
        struct_edges_blake3,
        graph,
        semantic_edges,
        _guard: guard,
    })
}

fn compact_canonical_string(store: &CompactGraphStore, idx: u32) -> Option<String> {
    let rec = store.nodes.get(idx as usize)?;
    if let Some(override_id) = rec.canonical_override {
        return Some(store.interner_str(override_id)?.to_string());
    }
    store.canonical_key_for(idx)
}

fn materialize_compact_assignment(
    store: &CompactGraphStore,
    canonical_order: &[u32],
    graph: &LeidenGraph,
    raw_partition: &[usize],
    gov: &mut ResourceGovernor,
    generation_digest: [u8; 32],
) -> Result<CompactCommunityAssignment, CompactLeidenError> {
    let n = canonical_order.len();
    if raw_partition.len() != n || graph.node_count != n {
        return Err(LeidenError::InvalidInput(
            "partition length mismatch in materialize_compact_assignment".to_string(),
        )
        .into());
    }
    let generation_binding = store.dependencies.generation_binding();
    if n == 0 {
        let mut file_communities =
            compact_budgeted_vec_u32(gov, store.files.len(), "file-communities")?;
        file_communities.try_resize(store.files.len(), 0u32)?;
        return Ok(CompactCommunityAssignment {
            generation_digest,
            generation_binding,
            node_count: 0,
            community_count: 0,
            community_names: Vec::new(),
            node_communities: compact_budgeted_vec_u32(gov, 0, "node-communities")?,
            file_communities,
            _names_guard: gov.try_admit_guard(
                CapacityClass::TransientWorking,
                "compact-leiden",
                "community-names",
                0,
            )?,
        });
    }

    let deg = graph.node_degrees()?;
    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (u, &c) in raw_partition.iter().enumerate() {
        groups.entry(c).or_default().push(u);
    }
    let mut sorted_groups: Vec<Vec<usize>> = groups.into_values().collect();
    sorted_groups.sort_by(|a, b| {
        b.len().cmp(&a.len()).then_with(|| {
            store
                .cmp_validation_canonical_keys(
                    canonical_order[a[0]],
                    canonical_order[b[0]],
                )
                .unwrap_or(std::cmp::Ordering::Equal)
        })
    });
    let k_count = u32::try_from(sorted_groups.len())
        .map_err(|_| LeidenError::ArithmeticOverflow("community_count u32"))?;

    // Retained-output reservation for community names: admitted before any
    // name string is built, held by the assignment for its full lifetime.
    // Bound is the actual label-length sum over all nodes (a superset of the
    // per-community hub labels actually materialized) + 24/node + 96 fixed.
    let mut label_bytes: u64 = 96;
    for rec in store.nodes.as_slice() {
        let name = store
            .interner_str(rec.name)
            .ok_or(CompactLeidenError::InvalidReference)?;
        let label_len = if rec.flags & NODE_FLAG_MODULE != 0 {
            store
                .file_path(rec.file_id)
                .ok_or(CompactLeidenError::InvalidReference)?
                .len()
        } else if let Some(cid) = rec.container {
            store
                .interner_str(cid)
                .ok_or(CompactLeidenError::InvalidReference)?
                .len()
                + 1
                + name.len()
        } else {
            name.len()
        };
        label_bytes = label_bytes
            .checked_add(label_len as u64 + 24)
            .ok_or(CompactLeidenError::Resource(
                ResourceBudgetError::CapacityArithmeticOverflow {
                    phase: "compact-leiden",
                    resource: "community-names",
                },
            ))?;
    }
    let names_guard = gov.try_admit_guard(
        CapacityClass::TransientWorking,
        "compact-leiden",
        "community-names",
        label_bytes,
    )?;

    let mut cid_by_pos = compact_budgeted_vec_u32(gov, n, "node-communities-by-pos")?;
    let mut community_names: Vec<String> = Vec::with_capacity(sorted_groups.len());
    for (idx, members) in sorted_groups.iter().enumerate() {
        let cid = (idx as u32) + 1;
        let mut best_hub = members[0];
        let mut best_deg = deg[best_hub];
        for &u in members {
            cid_by_pos.as_mut_slice()[u] = cid;
            let du = deg[u];
            if du > best_deg
                || (du == best_deg
                    && matches!(
                        store.cmp_validation_canonical_keys(
                            canonical_order[u],
                            canonical_order[best_hub],
                        ),
                        Some(std::cmp::Ordering::Less)
                    ))
            {
                best_hub = u;
                best_deg = du;
            }
        }
        let hub_rec = &store.nodes.as_slice()[canonical_order[best_hub] as usize];
        let raw_label = if hub_rec.flags & NODE_FLAG_MODULE != 0 {
            store
                .file_path(hub_rec.file_id)
                .ok_or(CompactLeidenError::InvalidReference)?
                .to_string()
        } else if let Some(cid) = hub_rec.container {
            let container = store
                .interner_str(cid)
                .ok_or(CompactLeidenError::InvalidReference)?;
            let name = store
                .interner_str(hub_rec.name)
                .ok_or(CompactLeidenError::InvalidReference)?;
            format!("{container}.{name}")
        } else {
            store
                .interner_str(hub_rec.name)
                .ok_or(CompactLeidenError::InvalidReference)?
                .to_string()
        };
        let trimmed = truncate_utf8_max_bytes(raw_label.trim(), u16::MAX as usize);
        let final_name = if trimmed.is_empty() {
            format!("Community {cid}")
        } else {
            trimmed.to_string()
        };
        community_names.push(final_name);
    }

    // Compact result indexed by store node id.
    let mut node_communities = compact_budgeted_vec_u32(gov, n, "node-communities")?;
    for (pos, &store_idx) in canonical_order.iter().enumerate() {
        node_communities.as_mut_slice()[store_idx as usize] = cid_by_pos.as_slice()[pos];
    }

    // File majority vote, mirroring the legacy logic over canonical positions.
    let mut by_file: BTreeMap<u32, (Option<u32>, BTreeMap<u32, usize>)> = BTreeMap::new();
    for (pos, &store_idx) in canonical_order.iter().enumerate() {
        let rec = &store.nodes.as_slice()[store_idx as usize];
        let entry = by_file.entry(rec.file_id).or_insert_with(|| (None, BTreeMap::new()));
        let cid = cid_by_pos.as_slice()[pos];
        if rec.flags & NODE_FLAG_MODULE != 0 {
            entry.0 = Some(cid);
        } else {
            *entry.1.entry(cid).or_insert(0) += 1;
        }
    }
    let mut file_communities =
        compact_budgeted_vec_u32(gov, store.files.len(), "file-communities")?;
    for fid in 0..store.files.len() {
        let file_cid = match by_file.get(&(fid as u32)) {
            None => 0,
            Some((module_cid, counts)) if counts.is_empty() => module_cid.unwrap_or(0),
            Some((module_cid, counts)) => {
                let mut best_cid = 0u32;
                let mut best_cnt = 0usize;
                for (&cid, &cnt) in counts {
                    let is_better = if cnt != best_cnt {
                        cnt > best_cnt
                    } else if Some(cid) == *module_cid {
                        true
                    } else if Some(best_cid) == *module_cid {
                        false
                    } else {
                        cid < best_cid
                    };
                    if is_better {
                        best_cid = cid;
                        best_cnt = cnt;
                    }
                }
                best_cid
            }
        };
        file_communities.as_mut_slice()[fid] = file_cid;
    }

    Ok(CompactCommunityAssignment {
        generation_digest,
        generation_binding,
        node_count: u32::try_from(n).map_err(|_| {
            CompactLeidenError::Resource(ResourceBudgetError::CapacityArithmeticOverflow {
                phase: "compact-leiden",
                resource: "node-count",
            })
        })?,
        community_count: k_count,
        community_names,
        node_communities,
        file_communities,
        _names_guard: names_guard,
    })
}

/// Direct community detection over a `CompactGraphStore`, preserving exact
/// legacy community identifiers for identical logical graphs.
pub fn detect_communities_compact(
    store: &CompactGraphStore,
    gov: &mut ResourceGovernor,
    cfg: &LeidenConfig,
) -> Result<CompactCommunityAssignment, CompactLeidenError> {
    let projection = project_compact_graph(store, gov)?;
    detect_communities_compact_with_projection(store, gov, cfg, &projection)
}

/// Detection over an already-built projection (the S2C handoff): verifies the
/// projection's generation digest against `store` before running the core, so
/// retained structural/semantic pairs and the assignment provably describe
/// the same store interpretation.
pub fn detect_communities_compact_with_projection(
    store: &CompactGraphStore,
    gov: &mut ResourceGovernor,
    cfg: &LeidenConfig,
    projection: &CompactLeidenProjection,
) -> Result<CompactCommunityAssignment, CompactLeidenError> {
    projection.verify_generation(store)?;
    let raw_part = run_leiden_core(&projection.graph, cfg)?;
    materialize_compact_assignment(
        store,
        projection.canonical_order.as_slice(),
        &projection.graph,
        &raw_part,
        gov,
        projection.generation_digest,
    )
}

/// Hysteresis-aware direct community decision over a `CompactGraphStore`,
/// mirroring `decide_or_recompute_communities` eligibility and decisions
/// while producing the compact assignment representation.
pub fn decide_or_recompute_compact(
    store: &CompactGraphStore,
    gov: &mut ResourceGovernor,
    cached: Option<&CommunityCacheState>,
    policy: CommunityPolicy,
    cfg: &LeidenConfig,
) -> Result<CompactCommunityDecision, CompactLeidenError> {
    let projection = project_compact_graph(store, gov)?;
    decide_or_recompute_compact_with_projection(store, gov, cached, policy, cfg, &projection)
}

/// Hysteresis decision over an already-built projection (S2C handoff);
/// verifies the projection generation digest against `store` first.
pub fn decide_or_recompute_compact_with_projection(
    store: &CompactGraphStore,
    gov: &mut ResourceGovernor,
    cached: Option<&CommunityCacheState>,
    policy: CommunityPolicy,
    cfg: &LeidenConfig,
    projection: &CompactLeidenProjection,
) -> Result<CompactCommunityDecision, CompactLeidenError> {
    decide_or_recompute_compact_cached(
        store, gov, cached.map(|state| (std::borrow::Cow::Borrowed(state), None)), policy, cfg, projection,
    )
}

/// As [`decide_or_recompute_compact_with_projection`], but an owned cached
/// state with its hydration admission moves into a reusing decision instead
/// of being cloned under a second admission.
pub(crate) fn decide_or_recompute_compact_cached(
    store: &CompactGraphStore,
    gov: &mut ResourceGovernor,
    cached: Option<(std::borrow::Cow<'_, CommunityCacheState>, Option<AdmissionGuard>)>,
    policy: CommunityPolicy,
    cfg: &LeidenConfig,
    projection: &CompactLeidenProjection,
) -> Result<CompactCommunityDecision, CompactLeidenError> {
    projection.verify_generation(store)?;
    let has_go = store
        .files
        .as_slice()
        .iter()
        .any(|f| store.interner_str(f.cap_language) == Some("go"))
        || !store.go_ownership.is_empty();

    let mut cached = cached;
    if let (CommunityPolicy::IncrementalHysteresis { threshold_bps }, Some((prev, _))) =
        (policy, cached.as_ref())
    {
        let keys_equal = projection.matches_node_keys(store, &prev.baseline_node_keys);
        if keys_equal
            && prev.baseline_node_communities.len() == projection.canonical_order.len()
            && (!has_go || prev.baseline_struct_edges_blake3 == projection.struct_edges_blake3)
        {
            let baseline_edges = prev.baseline_semantic_edges.len() as u64;
            let delta = symmetric_edge_delta(
                &prev.baseline_semantic_edges,
                &projection.semantic_edges,
            );
            let within_threshold = if baseline_edges == 0 {
                delta == 0
            } else {
                (delta as u128) * 10_000 <= (threshold_bps as u128) * (baseline_edges as u128)
            };
            if within_threshold {
                let reused_part: Vec<usize> = prev
                    .baseline_node_communities
                    .iter()
                    .map(|&c| c as usize)
                    .collect();
                if verify_connected_communities(&projection.graph, &reused_part) {
                    let assignment = materialize_compact_assignment(
                        store,
                        projection.canonical_order.as_slice(),
                        &projection.graph,
                        &reused_part,
                        gov,
                        projection.generation_digest,
                    )?;
                    // Retained-output reservation for the cloned cache state,
                    // admitted before cloning and held by the decision.
                    let mut cache_bytes: u64 = 96;
                    for key in &prev.baseline_node_keys {
                        cache_bytes = cache_bytes
                            .checked_add(key.len() as u64 + 24)
                            .ok_or(CompactLeidenError::Resource(
                                ResourceBudgetError::CapacityArithmeticOverflow {
                                    phase: "compact-leiden",
                                    resource: "community-cache-state",
                                },
                            ))?;
                    }
                    cache_bytes = cache_bytes
                        .checked_add((prev.baseline_semantic_edges.len() as u64) * 8)
                        .and_then(|v| {
                            v.checked_add((prev.baseline_node_communities.len() as u64) * 4)
                        })
                        .ok_or(CompactLeidenError::Resource(
                            ResourceBudgetError::CapacityArithmeticOverflow {
                                phase: "compact-leiden",
                                resource: "community-cache-state",
                            },
                        ))?;
                    let (prev, prev_guard) = cached.take().expect("reused community state is present");
                    let cache_guard = match prev_guard {
                        Some(guard) if matches!(prev, std::borrow::Cow::Owned(_)) && guard.bytes() >= cache_bytes => guard,
                        _ => gov.try_admit_guard(
                            CapacityClass::TransientWorking,
                            "compact-leiden",
                            "community-cache-state",
                            cache_bytes,
                        )?,
                    };
                    return Ok(CompactCommunityDecision {
                        assignment,
                        cache_state: prev.into_owned(),
                        recomputed: false,
                        edge_delta: delta,
                        baseline_edges,
                        _cache_guard: cache_guard,
                    });
                }
            }
        }
    }

    // Recomputation only needs the edge delta against the previous state; the
    // new state's edges are a copy of the projection's semantic edges. The
    // delta is taken first so the cached state and its reservation are
    // released before the new state is built.
    let previous_delta = cached
        .as_ref()
        .map(|(prev, _)| symmetric_edge_delta(&prev.baseline_semantic_edges, &projection.semantic_edges));
    drop(cached);

    let raw_part = run_leiden_core(&projection.graph, cfg)?;
    let assignment = materialize_compact_assignment(
        store,
        projection.canonical_order.as_slice(),
        &projection.graph,
        &raw_part,
        gov,
        projection.generation_digest,
    )?;
    // Retained-output reservation for the recomputed cache state, admitted
    // before any key string is built and held by the decision.
    let mut cache_bytes: u64 = 96;
    for &store_idx in projection.canonical_order.as_slice() {
        let (segs, len) = store
            .validation_canonical_segments(store_idx)
            .ok_or(CompactLeidenError::InvalidReference)?;
        let key_len: usize = segs[..len].iter().map(|s| s.len()).sum();
        cache_bytes = cache_bytes
            .checked_add(key_len as u64 + 24)
            .ok_or(CompactLeidenError::Resource(
                ResourceBudgetError::CapacityArithmeticOverflow {
                    phase: "compact-leiden",
                    resource: "community-cache-state",
                },
            ))?;
    }
    cache_bytes = cache_bytes
        .checked_add((projection.semantic_edges.len() as u64) * 8)
        .and_then(|v| v.checked_add((raw_part.len() as u64) * 4))
        .ok_or(CompactLeidenError::Resource(
            ResourceBudgetError::CapacityArithmeticOverflow {
                phase: "compact-leiden",
                resource: "community-cache-state",
            },
        ))?;
    let cache_guard = gov.try_admit_guard(
        CapacityClass::TransientWorking,
        "compact-leiden",
        "community-cache-state",
        cache_bytes,
    )?;
    let mut baseline_node_keys: Vec<String> =
        Vec::with_capacity(projection.canonical_order.len());
    for &store_idx in projection.canonical_order.as_slice() {
        baseline_node_keys.push(
            compact_canonical_string(store, store_idx)
                .ok_or(CompactLeidenError::InvalidReference)?,
        );
    }
    let cache_state = CommunityCacheState {
        baseline_node_keys,
        baseline_semantic_edges: projection.semantic_edges.clone(),
        baseline_node_communities: raw_part
            .iter()
            .map(|&c| {
                u32::try_from(c).map_err(|_| {
                    CompactLeidenError::Leiden(LeidenError::ArithmeticOverflow(
                        "baseline_node_communities u32",
                    ))
                })
            })
            .collect::<Result<Vec<u32>, CompactLeidenError>>()?,
        baseline_struct_edges_blake3: projection.struct_edges_blake3,
    };
    let baseline_edges = cache_state.baseline_semantic_edges.len() as u64;
    let delta = previous_delta.unwrap_or(baseline_edges);

    Ok(CompactCommunityDecision {
        assignment,
        cache_state,
        recomputed: true,
        edge_delta: delta,
        baseline_edges,
        _cache_guard: cache_guard,
    })
}

/// Independent exact brute-force modularity oracle for small graphs (`node_count <= 9`).
pub fn exact_brute_force_modularity_oracle(
    graph: &LeidenGraph,
    g_num: i128,
    g_den: i128,
) -> Result<(i128, Vec<usize>), LeidenError> {
    let n = graph.node_count;
    if n > 9 {
        return Err(LeidenError::InvalidInput(format!(
            "exact_brute_force_modularity_oracle supports node_count <= 9 (got {n})"
        )));
    }
    if n == 0 {
        return Ok((0, Vec::new()));
    }
    let mut part = vec![0usize; n];
    struct OracleCtx<'a> {
        graph: &'a LeidenGraph,
        g_num: i128,
        g_den: i128,
        best_q: Option<i128>,
        best_part: Vec<usize>,
    }

    fn enumerate(
        idx: usize,
        max_c: usize,
        part: &mut [usize],
        ctx: &mut OracleCtx<'_>,
    ) -> Result<(), LeidenError> {
        if idx == part.len() {
            let q = compute_modularity_num_i128(ctx.graph, part, ctx.g_num, ctx.g_den)?;
            if ctx.best_q.is_none_or(|bq| q > bq) {
                ctx.best_q = Some(q);
                ctx.best_part = part.to_vec();
            }
            return Ok(());
        }
        for c in 0..=max_c {
            part[idx] = c;
            enumerate(idx + 1, max_c, part, ctx)?;
        }
        part[idx] = max_c + 1;
        enumerate(idx + 1, max_c + 1, part, ctx)
    }

    let mut ctx = OracleCtx {
        graph,
        g_num,
        g_den,
        best_q: None,
        best_part: vec![0usize; n],
    };
    part[0] = 0;
    enumerate(1, 0, &mut part, &mut ctx)?;
    Ok((ctx.best_q.unwrap_or(0), ctx.best_part))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_i128_overflow_fails_closed() {
        let g = LeidenGraph::from_undirected_edges(2, &[(0, 1, 100_000_000_000_000_000_000)], vec![0, 0])
            .unwrap();
        let err = run_leiden_core(&g, &LeidenConfig::default()).unwrap_err();
        assert!(matches!(err, LeidenError::ArithmeticOverflow(_)), "got {err:?}");
    }

    #[test]
    fn small_graph_matches_exact_brute_force_oracle() {
        // Two triangles joined by a single bridge edge (6 nodes)
        let edges = vec![
            (0, 1, W_SEM),
            (1, 2, W_SEM),
            (0, 2, W_SEM),
            (3, 4, W_SEM),
            (4, 5, W_SEM),
            (3, 5, W_SEM),
            (2, 3, W_SEM),
        ];
        let g = LeidenGraph::from_undirected_edges(6, &edges, vec![0; 6]).unwrap();
        let (opt_q, _opt_p) = exact_brute_force_modularity_oracle(&g, 1, 1).unwrap();
        let part = run_leiden_core(&g, &LeidenConfig::default()).unwrap();
        let q = compute_modularity_num_i128(&g, &part, 1, 1).unwrap();
        assert_eq!(q, opt_q);
        assert!(verify_connected_communities(&g, &part));
    }

    #[test]
    fn traag_fig2_bridge_graph_remains_connected() {
        let mut edges = Vec::new();
        for base in [0usize, 4, 9] {
            for i in base..(base + 4) {
                for j in (i + 1)..(base + 4) {
                    edges.push((i, j, W_SEM));
                }
            }
        }
        edges.extend([
            (3, 8, W_SEM),
            (4, 8, W_SEM),
            (8, 9, W_SEM),
            (8, 10, W_SEM),
            (8, 11, W_SEM),
            (8, 12, W_SEM),
        ]);
        let g = LeidenGraph::from_undirected_edges(13, &edges, vec![0; 13]).unwrap();
        let part = run_leiden_core(&g, &LeidenConfig::default()).unwrap();
        assert!(verify_connected_communities(&g, &part));
        let unique: BTreeSet<usize> = part.iter().copied().collect();
        assert_eq!(unique.len(), 3);
    }

    #[test]
    fn empty_singleton_and_disconnected_topologies() {
        let empty = LeidenGraph::from_undirected_edges(0, &[], vec![]).unwrap();
        assert!(run_leiden_core(&empty, &LeidenConfig::default()).unwrap().is_empty());

        let single = LeidenGraph::from_undirected_edges(1, &[], vec![0]).unwrap();
        assert_eq!(run_leiden_core(&single, &LeidenConfig::default()).unwrap(), vec![0]);

        let iso = LeidenGraph::from_undirected_edges(5, &[], vec![0; 5]).unwrap();
        let p_iso = run_leiden_core(&iso, &LeidenConfig::default()).unwrap();
        assert_eq!(p_iso, vec![0, 1, 2, 3, 4]);
        assert!(verify_connected_communities(&iso, &p_iso));
    }

    #[test]
    fn community_modularity_contrib_delta_matches_full_modularity() {
        let mut edges = Vec::new();
        for base in [0usize, 6] {
            for i in base..(base + 6) {
                for j in (i + 1)..(base + 6) {
                    edges.push((i, j, W_SEM));
                }
            }
        }
        edges.push((5, 6, W_SEM));
        let g = LeidenGraph::from_undirected_edges(12, &edges, vec![0; 12]).unwrap();
        let deg = g.node_degrees().unwrap();
        let m = g.total_weight_m().unwrap();

        let p_merged = vec![0usize; 12];
        let p_split = vec![0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1];
        let q_merged = compute_modularity_num_i128(&g, &p_merged, 1, 1).unwrap();
        let q_split = compute_modularity_num_i128(&g, &p_split, 1, 1).unwrap();

        let c_merged = community_modularity_contrib_i128(
            &g,
            &deg,
            m,
            &(0..12).collect::<Vec<_>>(),
            1,
            1,
        )
        .unwrap();
        let c_left =
            community_modularity_contrib_i128(&g, &deg, m, &(0..6).collect::<Vec<_>>(), 1, 1)
                .unwrap();
        let c_right =
            community_modularity_contrib_i128(&g, &deg, m, &(6..12).collect::<Vec<_>>(), 1, 1)
                .unwrap();
        assert_eq!(c_merged, q_merged);
        assert_eq!(c_left + c_right, q_split);
        assert_eq!((c_left + c_right) - c_merged, q_split - q_merged);
    }

    #[test]
    fn split_oversized_admits_barbell_and_rejects_clique_and_star() {
        let cfg = LeidenConfig::default();

        // 1. Pre-merged 12-node barbell (2xK6 + 1 bridge) -> split strictly improves Q_orig -> ADMIT
        let mut bb_edges = Vec::new();
        for base in [0usize, 6] {
            for i in base..(base + 6) {
                for j in (i + 1)..(base + 6) {
                    bb_edges.push((i, j, W_SEM));
                }
            }
        }
        bb_edges.push((5, 6, W_SEM));
        let bb = LeidenGraph::from_undirected_edges(12, &bb_edges, vec![0; 12]).unwrap();
        let bb_part = split_oversized_communities(&bb, vec![0; 12], &cfg, 0).unwrap();
        assert_eq!(bb_part.iter().collect::<BTreeSet<_>>().len(), 2);
        assert!(verify_connected_communities(&bb, &bb_part));
        assert!(
            compute_modularity_num_i128(&bb, &bb_part, 1, 1).unwrap()
                > compute_modularity_num_i128(&bb, &[0; 12], 1, 1).unwrap()
        );

        // 2. Dense K12 clique -> split lowers Q_orig -> REJECT (remains 1 community)
        let mut k12_edges = Vec::new();
        for i in 0..12 {
            for j in (i + 1)..12 {
                k12_edges.push((i, j, W_SEM));
            }
        }
        let k12 = LeidenGraph::from_undirected_edges(12, &k12_edges, vec![0; 12]).unwrap();
        let k12_part = split_oversized_communities(&k12, vec![0; 12], &cfg, 0).unwrap();
        assert_eq!(k12_part.iter().collect::<BTreeSet<_>>().len(), 1);
        assert!(verify_connected_communities(&k12, &k12_part));

        // 3. 14-node star S14 -> split lowers Q_orig -> REJECT (remains 1 connected community)
        let star_edges: Vec<_> = (1..14).map(|i| (0, i, W_SEM)).collect();
        let star = LeidenGraph::from_undirected_edges(14, &star_edges, vec![0; 14]).unwrap();
        let star_part = split_oversized_communities(&star, vec![0; 14], &cfg, 0).unwrap();
        assert_eq!(star_part.iter().collect::<BTreeSet<_>>().len(), 1);
        assert!(verify_connected_communities(&star, &star_part));
    }

    /// Independent reference Leiden implementation using ordered `BTreeMap`/`BTreeSet`
    /// structures (no dense stamp arrays) for differential equivalence verification.
    fn run_leiden_core_reference_btreemap(
        graph: &LeidenGraph,
        cfg: &LeidenConfig,
    ) -> Result<Vec<usize>, LeidenError> {
        let n = graph.node_count;
        if n == 0 {
            return Ok(Vec::new());
        }
        let g_num = cfg.gamma_num;
        let g_den = cfg.gamma_den;
        if g_den <= 0 {
            return Err(LeidenError::InvalidInput("gamma_den must be > 0".into()));
        }
        let mut cur_n = n;
        let mut cur_adj: Vec<BTreeMap<usize, i128>> = vec![BTreeMap::new(); n];
        for (u, nbrs) in graph.adj.iter().enumerate() {
            for &(v, w) in nbrs {
                if w > 0 {
                    *cur_adj[u].entry(v).or_insert(0) += w;
                }
            }
        }
        let mut cur_self = graph.self_loops.clone();
        let mut node_to_orig: Vec<Vec<usize>> = (0..n).map(|i| vec![i]).collect();
        let mut cur_part: Vec<usize> = (0..n).collect();

        for _level in 0..cfg.max_levels.max(1) {
            let mut deg = vec![0i128; cur_n];
            let mut m = 0i128;
            for u in 0..cur_n {
                let mut du = cur_self[u].checked_mul(2).ok_or(LeidenError::ArithmeticOverflow("2*self"))?;
                for &w in cur_adj[u].values() {
                    du = du.checked_add(w).ok_or(LeidenError::ArithmeticOverflow("deg"))?;
                }
                deg[u] = du;
                m = m.checked_add(du).ok_or(LeidenError::ArithmeticOverflow("2m"))?;
            }
            if m == 0 {
                break;
            }

            // Phase 1: Local Moving (BTreeMap-based)
            let mut comm: Vec<usize> = (0..cur_n).collect();
            let mut comm_members: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
            let mut sigma: BTreeMap<usize, i128> = BTreeMap::new();
            for (u, &du) in deg.iter().enumerate().take(cur_n) {
                let mut s = BTreeSet::new();
                s.insert(u);
                comm_members.insert(u, s);
                sigma.insert(u, du);
            }
            let mut active = vec![true; cur_n];
            let mut queue: VecDeque<usize> = (0..cur_n).collect();
            let max_visits = cfg.max_passes_per_level.saturating_mul(cur_n.max(1));
            let mut visits = 0usize;
            while let Some(u) = queue.pop_front() {
                if visits >= max_visits {
                    break;
                }
                visits += 1;
                active[u] = false;
                let c_old = comm[u];
                let mut k_to: BTreeMap<usize, i128> = BTreeMap::new();
                for (&v, &w) in &cur_adj[u] {
                    *k_to.entry(comm[v]).or_insert(0) += w;
                }
                let k_u_old = *k_to.get(&c_old).unwrap_or(&0);
                let sigma_old_wo = sigma[&c_old] - deg[u];

                let mut best_c = c_old;
                let mut best_gain = 0i128;
                let mut best_cmin = *comm_members[&c_old].iter().next().unwrap();

                for (&c_cand, &k_u_cand) in &k_to {
                    if c_cand == c_old || k_u_cand <= 0 {
                        continue;
                    }
                    let sigma_cand = sigma[&c_cand];
                    let lhs = m * g_den * (k_u_cand - k_u_old);
                    let rhs = g_num * deg[u] * (sigma_cand - sigma_old_wo);
                    let gain = lhs - rhs;
                    let c_min = *comm_members[&c_cand].iter().next().unwrap();
                    if gain > best_gain || (gain == best_gain && gain > 0 && c_min < best_cmin) {
                        best_gain = gain;
                        best_c = c_cand;
                        best_cmin = c_min;
                    }
                }
                if best_c != c_old && best_gain > 0 {
                    comm_members.get_mut(&c_old).unwrap().remove(&u);
                    if comm_members[&c_old].is_empty() {
                        comm_members.remove(&c_old);
                        sigma.remove(&c_old);
                    } else {
                        *sigma.get_mut(&c_old).unwrap() -= deg[u];
                    }
                    comm_members.entry(best_c).or_default().insert(u);
                    *sigma.entry(best_c).or_insert(0) += deg[u];
                    comm[u] = best_c;
                    for &v in cur_adj[u].keys() {
                        if comm[v] != best_c && !active[v] {
                            active[v] = true;
                            queue.push_back(v);
                        }
                    }
                }
            }

            let mut p1_sorted: Vec<Vec<usize>> = comm_members
                .into_values()
                .map(|s| s.into_iter().collect())
                .collect();
            p1_sorted.sort_by_key(|g| g[0]);
            if p1_sorted.len() == cur_n {
                cur_part = vec![0; cur_n];
                for (cid, members) in p1_sorted.iter().enumerate() {
                    for &u in members {
                        cur_part[u] = cid;
                    }
                }
                break;
            }

            // Phase 2: Refinement within each Phase-1 community P (BTreeMap-based)
            let mut ref_comm: Vec<usize> = (0..cur_n).collect();
            let mut ref_members: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
            let mut ref_sigma: BTreeMap<usize, i128> = BTreeMap::new();
            for (u, &du) in deg.iter().enumerate().take(cur_n) {
                let mut s = BTreeSet::new();
                s.insert(u);
                ref_members.insert(u, s);
                ref_sigma.insert(u, du);
            }

            for members in &p1_sorted {
                if members.len() <= 1 {
                    continue;
                }
                let p_set: BTreeSet<usize> = members.iter().copied().collect();
                let sigma_p: i128 = members.iter().map(|&u| deg[u]).sum();
                let mut e_in_p: BTreeMap<usize, i128> = BTreeMap::new();
                for &u in members {
                    let eu: i128 = cur_adj[u]
                        .iter()
                        .filter(|(v, _)| p_set.contains(v))
                        .map(|(_, &w)| w)
                        .sum();
                    e_in_p.insert(u, eu);
                }
                let mut cut_in_p = e_in_p.clone();

                for &u in members {
                    let su = ref_comm[u];
                    if ref_members[&su].len() != 1 {
                        continue;
                    }
                    if !check_well_connected_i128(g_den, m, e_in_p[&u], g_num, deg[u], sigma_p - deg[u])? {
                        continue;
                    }
                    let mut k_ut: BTreeMap<usize, i128> = BTreeMap::new();
                    for (&v, &w) in &cur_adj[u] {
                        if p_set.contains(&v) && ref_comm[v] != su {
                            *k_ut.entry(ref_comm[v]).or_insert(0) += w;
                        }
                    }
                    let mut best_t: Option<usize> = None;
                    let mut best_gain = 0i128;
                    let mut best_tmin = usize::MAX;
                    for (&t, &w_ut) in &k_ut {
                        if w_ut <= 0 {
                            continue;
                        }
                        let st = ref_sigma[&t];
                        if !check_well_connected_i128(g_den, m, cut_in_p[&t], g_num, st, sigma_p - st)? {
                            continue;
                        }
                        let gain = m * g_den * w_ut - g_num * deg[u] * st;
                        let tmin = *ref_members[&t].iter().next().unwrap();
                        if gain > best_gain || (gain == best_gain && gain > 0 && tmin < best_tmin) {
                            best_gain = gain;
                            best_t = Some(t);
                            best_tmin = tmin;
                        }
                    }
                    if let Some(t) = best_t {
                        let new_cut = cut_in_p[&t] + e_in_p[&u] - 2i128 * k_ut[&t];
                        cut_in_p.insert(t, new_cut);
                        ref_members.remove(&su);
                        ref_sigma.remove(&su);
                        ref_members.get_mut(&t).unwrap().insert(u);
                        *ref_sigma.get_mut(&t).unwrap() += deg[u];
                        ref_comm[u] = t;
                    }
                }
            }

            let mut ref_sorted: Vec<Vec<usize>> = ref_members
                .into_values()
                .map(|s| s.into_iter().collect())
                .collect();
            ref_sorted.sort_by_key(|g| g[0]);
            if ref_sorted.len() == cur_n {
                cur_part = vec![0; cur_n];
                for (cid, members) in p1_sorted.iter().enumerate() {
                    for &u in members {
                        cur_part[u] = cid;
                    }
                }
                break;
            }

            // Coarse aggregation (BTreeMap-based)
            let next_n = ref_sorted.len();
            let mut next_node_to_orig = vec![Vec::new(); next_n];
            let mut u_to_new = vec![0usize; cur_n];
            let mut next_self = vec![0i128; next_n];
            for (nid, grp) in ref_sorted.iter().enumerate() {
                for &u in grp {
                    u_to_new[u] = nid;
                    next_self[nid] += cur_self[u];
                    next_node_to_orig[nid].extend_from_slice(&node_to_orig[u]);
                }
            }
            let mut next_adj: Vec<BTreeMap<usize, i128>> = vec![BTreeMap::new(); next_n];
            for u in 0..cur_n {
                let nu = u_to_new[u];
                for (&v, &w) in &cur_adj[u] {
                    let nv = u_to_new[v];
                    if nu == nv {
                        if u < v {
                            next_self[nu] += w;
                        }
                    } else {
                        *next_adj[nu].entry(nv).or_insert(0) += w;
                    }
                }
            }
            cur_n = next_n;
            cur_adj = next_adj;
            cur_self = next_self;
            node_to_orig = next_node_to_orig;
            cur_part = (0..cur_n).collect();
        }

        let mut out = vec![0usize; n];
        for (cid, origs) in node_to_orig.iter().enumerate() {
            let assigned = cur_part[cid];
            for &o in origs {
                out[o] = assigned;
            }
        }
        Ok(out)
    }

    fn compute_file_communities_majority_vote_reference(
        ir: &GraphIr,
        canonical_node_keys: &[String],
        node_communities_vec: &[u32],
    ) -> BTreeMap<String, u32> {
        let mut out = BTreeMap::new();
        for rel_path in ir.files.keys() {
            let mut module_cid: Option<u32> = None;
            let mut counts: BTreeMap<u32, usize> = BTreeMap::new();
            for (u, ck) in canonical_node_keys.iter().enumerate() {
                let Some(node) = ir.nodes.get(ck) else {
                    continue;
                };
                if node.file_path != *rel_path {
                    continue;
                }
                let cid = node_communities_vec[u];
                if node.identity_kind == NodeIdentityKind::Module {
                    module_cid = Some(cid);
                } else {
                    *counts.entry(cid).or_insert(0) += 1;
                }
            }
            let best = if counts.is_empty() {
                module_cid.unwrap_or(0)
            } else {
                counts
                    .into_iter()
                    .max_by(|(c1, n1), (c2, n2)| {
                        n1.cmp(n2)
                            .then_with(|| (Some(*c1) == module_cid).cmp(&(Some(*c2) == module_cid)))
                            .then_with(|| c2.cmp(c1))
                    })
                    .map(|(c, _)| c)
                    .unwrap_or(0)
            };
            out.insert(rel_path.clone(), best);
        }
        out
    }

    #[test]
    fn dense_vec_leiden_matches_btreemap_reference_across_edge_cases() {
        let cfg = LeidenConfig::default();

        // 1. Equal-gain tie-breaking (symmetric 4-node diamond/bowtie)
        let g_tie = LeidenGraph::from_undirected_edges(
            4,
            &[(0, 1, W_SEM), (0, 2, W_SEM), (1, 3, W_SEM), (2, 3, W_SEM)],
            vec![0; 4],
        )
        .unwrap();
        assert_eq!(
            run_leiden_core(&g_tie, &cfg).unwrap(),
            run_leiden_core_reference_btreemap(&g_tie, &cfg).unwrap()
        );

        // 2. Self-loops + multi-edges + multi-level aggregation (two dense cliques + weak bridge + self-loops)
        let mut multi_edges = Vec::new();
        for base in [0usize, 5] {
            for i in base..(base + 5) {
                for j in (i + 1)..(base + 5) {
                    multi_edges.push((i, j, W_SEM));
                    multi_edges.push((i, j, W_STRUCT));
                }
            }
        }
        multi_edges.push((4, 5, W_SEM));
        let g_multi = LeidenGraph::from_undirected_edges(
            10,
            &multi_edges,
            vec![W_SEM, 0, W_STRUCT, 0, 0, 0, W_SEM, 0, 0, W_STRUCT],
        )
        .unwrap();
        assert_eq!(
            run_leiden_core(&g_multi, &cfg).unwrap(),
            run_leiden_core_reference_btreemap(&g_multi, &cfg).unwrap()
        );

        // 3. Traag et al. 2019 Fig. 2 refinement case (bridge node inside Phase-1 community)
        let fig2_edges = vec![
            (0, 1, W_SEM), (0, 2, W_SEM), (1, 2, W_SEM),
            (2, 3, W_SEM),
            (3, 4, W_SEM), (3, 5, W_SEM), (4, 5, W_SEM),
            (0, 6, W_SEM), (5, 7, W_SEM),
        ];
        let g_fig2 = LeidenGraph::from_undirected_edges(8, &fig2_edges, vec![0; 8]).unwrap();
        assert_eq!(
            run_leiden_core(&g_fig2, &cfg).unwrap(),
            run_leiden_core_reference_btreemap(&g_fig2, &cfg).unwrap()
        );

        // 4. Max-level / max-pass bounded execution
        let cfg_bounded = LeidenConfig {
            max_levels: 1,
            max_passes_per_level: 2,
            ..LeidenConfig::default()
        };
        assert_eq!(
            run_leiden_core(&g_multi, &cfg_bounded).unwrap(),
            run_leiden_core_reference_btreemap(&g_multi, &cfg_bounded).unwrap()
        );

        // 5. Majority vote equivalence on synthetic GraphIr (feature-independent) + real Python IR
        {
            use crate::ir::{
                FileIrSummary, GraphIr, IrIdentityStability, IrNode, IrResolutionCompleteness,
            };
            use crate::FileCapability;
            let mut syn_ir = GraphIr::default();
            for (rel, mod_name) in [("a.x", "a"), ("b.x", "b")] {
                syn_ir.files.insert(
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
                        capability: FileCapability {
                            language: "unknown".to_string(),
                            analysis_tier: 0,
                            parse_status: "ok".to_string(),
                            symbol_resolution: "none".to_string(),
                            call_graph: "none".to_string(),
                            unresolved_references: 0,
                        },
                    },
                );
            }
            for (ck, fp, mod_name, id_kind, kind, name) in [
                ("a.x::<module>", "a.x", "a", NodeIdentityKind::Module, "module", "<module>"),
                ("a.x::f1#function", "a.x", "a", NodeIdentityKind::Symbol, "function", "f1"),
                ("a.x::f2#function", "a.x", "a", NodeIdentityKind::Symbol, "function", "f2"),
                ("b.x::<module>", "b.x", "b", NodeIdentityKind::Module, "module", "<module>"),
                ("b.x::g#function", "b.x", "b", NodeIdentityKind::Symbol, "function", "g"),
            ] {
                syn_ir.nodes.insert(
                    ck.to_string(),
                    IrNode {
                        canonical_key: ck.to_string(),
                        file_path: fp.to_string(),
                        module_name: mod_name.to_string(),
                        container: None,
                        name: name.to_string(),
                        qualified_name: name.to_string(),
                        kind: kind.to_string(),
                        start_line: 1,
                        end_line: 1,
                        identity_kind: id_kind,
                        identity_stability: IrIdentityStability::DurableCanonical,
                        has_parse_error: false,
                        ast_v2_fp: None,
                        resolution_fp: "r".to_string(),
                        docstring: None,
                    }.into(),
                );
            }
            let (keys, _, _) = project_graph_ir(&syn_ir).unwrap();
            let ca = detect_communities(&syn_ir, &cfg).unwrap();
            assert_eq!(
                compute_file_communities_majority_vote(&syn_ir, &keys, &ca.node_communities_vec),
                compute_file_communities_majority_vote_reference(&syn_ir, &keys, &ca.node_communities_vec)
            );
        }

        #[cfg(feature = "lang-python")]
        {
            let mut srcs = BTreeMap::new();
            srcs.insert("a.py".to_string(), b"def f1():\n    return 1\ndef f2():\n    return f1()\n".to_vec());
            srcs.insert("b.py".to_string(), b"from a import f1\ndef g():\n    return f1()\n".to_vec());
            let ws = crate::WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new()).unwrap();
            let (keys, _, _) = project_graph_ir(ws.graph()).unwrap();
            let ca = detect_communities(ws.graph(), &cfg).unwrap();
            assert_eq!(
                compute_file_communities_majority_vote(ws.graph(), &keys, &ca.node_communities_vec),
                compute_file_communities_majority_vote_reference(ws.graph(), &keys, &ca.node_communities_vec)
            );
        }
    }

    #[test]
    fn p02_reparenting_namespace_collision_missing_meta_and_struct_binding() {
        use crate::ir::{
            EdgeProvenance, EdgeProvenanceKind, FileIrSummary, GoFileOwnershipMeta, IrEdge,
            IrInvariantError, IrNode, IrResolutionCompleteness,
        };
        use crate::{Confidence, FileCapability, RelationKind};

        let make_go_summary = |rel: &str, mod_name: &str| FileIrSummary {
            rel_path: rel.to_string(),
            module_name: mod_name.to_string(),
            content_blake3: "00".to_string(),
            body_fp: "00".to_string(),
            resolution_fp: "00".to_string(),
            resolution_completeness: IrResolutionCompleteness::Complete,
            has_wildcard_import: false,
            parse_error_count: 0,
            capability: FileCapability {
                language: "go".to_string(),
                analysis_tier: 1,
                parse_status: "ok".to_string(),
                symbol_resolution: "ast_v2_local".to_string(),
                call_graph: "go_ast_v2_cross_file".to_string(),
                unresolved_references: 0,
            },
        };
        let make_node = |ck: &str,
                         fp: &str,
                         mod_name: &str,
                         container: Option<&str>,
                         name: &str,
                         qname: &str,
                         kind: &str,
                         id_kind: NodeIdentityKind| IrNode {
            canonical_key: ck.to_string(),
            file_path: fp.to_string(),
            module_name: mod_name.to_string(),
            container: container.map(ToString::to_string),
            name: name.to_string(),
            qualified_name: qname.to_string(),
            kind: kind.to_string(),
            start_line: 1,
            end_line: 1,
            identity_kind: id_kind,
            identity_stability: IrIdentityStability::DurableCanonical,
            has_parse_error: false,
            ast_v2_fp: None,
            resolution_fp: "r".to_string(),
            docstring: None,
        };

        // 1. Invariant errors for OwnershipMetaFileMissing and OwnershipMetaLanguageMismatch
        let mut bad_missing = GraphIr::default();
        bad_missing.go_file_ownership_meta.insert(
            "ghost.go".to_string(),
            GoFileOwnershipMeta {
                declared_package: "p".to_string(),
                is_test_file: false,
                has_build_constraint: false,
            },
        );
        assert!(matches!(
            bad_missing.validate_invariants(),
            Err(IrInvariantError::OwnershipMetaFileMissing { .. })
        ));

        let mut bad_lang = GraphIr::default();
        let mut py_sum = make_go_summary("a.py", "a");
        py_sum.capability.language = "python".to_string();
        bad_lang.files.insert("a.py".to_string(), py_sum);
        bad_lang.go_file_ownership_meta.insert(
            "a.py".to_string(),
            GoFileOwnershipMeta {
                declared_package: "a".to_string(),
                is_test_file: false,
                has_build_constraint: false,
            },
        );
        assert!(matches!(
            bad_lang.validate_invariants(),
            Err(IrInvariantError::OwnershipMetaLanguageMismatch { .. })
        ));

        // 2. Top-level namespace collision (type Foo + func Foo) fails closed
        let mut ir_col = GraphIr::default();
        ir_col
            .files
            .insert("p/a.go".to_string(), make_go_summary("p/a.go", "p"));
        ir_col
            .files
            .insert("p/b.go".to_string(), make_go_summary("p/b.go", "p"));
        ir_col
            .files
            .insert("p/m.go".to_string(), make_go_summary("p/m.go", "p"));
        for f in ["p/a.go", "p/b.go", "p/m.go"] {
            ir_col.go_file_ownership_meta.insert(
                f.to_string(),
                GoFileOwnershipMeta {
                    declared_package: "p".to_string(),
                    is_test_file: false,
                    has_build_constraint: false,
                },
            );
            ir_col.nodes.insert(
                format!("{f}::<module>#module"),
                make_node(
                    &format!("{f}::<module>#module"),
                    f,
                    "p",
                    None,
                    "<module>",
                    "<module>",
                    "module",
                    NodeIdentityKind::Module,
                ).into(),
            );
        }
        ir_col.nodes.insert(
            "p/a.go::Foo#struct".to_string(),
            make_node(
                "p/a.go::Foo#struct",
                "p/a.go",
                "p",
                None,
                "Foo",
                "Foo",
                "struct",
                NodeIdentityKind::Symbol,
            ).into(),
        );
        ir_col.nodes.insert(
            "p/b.go::Foo#function".to_string(),
            make_node(
                "p/b.go::Foo#function",
                "p/b.go",
                "p",
                None,
                "Foo",
                "Foo",
                "function",
                NodeIdentityKind::Symbol,
            ).into(),
        );
        ir_col.nodes.insert(
            "p/m.go::Foo.Run#method".to_string(),
            make_node(
                "p/m.go::Foo.Run#method",
                "p/m.go",
                "p",
                Some("Foo"),
                "Run",
                "Foo.Run",
                "method",
                NodeIdentityKind::Symbol,
            ).into(),
        );
        ir_col.validate_invariants().unwrap();
        let (keys_col, g_col, _) = project_graph_ir(&ir_col).unwrap();
        let id_col: BTreeMap<&str, usize> = keys_col
            .iter()
            .enumerate()
            .map(|(i, k)| (k.as_str(), i))
            .collect();
        let m_id = id_col["p/m.go::Foo.Run#method"];
        let mod_m_id = id_col["p/m.go::<module>#module"];
        let foo_id = id_col["p/a.go::Foo#struct"];
        assert!(
            g_col.edges_undirected.contains(&(m_id.min(mod_m_id), m_id.max(mod_m_id), W_STRUCT)),
            "namespace collision must fail closed to p/m.go::<module>"
        );
        assert!(
            !g_col.edges_undirected.contains(&(m_id.min(foo_id), m_id.max(foo_id), W_STRUCT)),
            "namespace collision must NOT link Foo.Run to Foo"
        );

        // 3. Missing sibling metadata in same directory fails closed; restoring it triggers structural recompute
        let mut ir_clean = ir_col.clone();
        ir_clean.files.remove("p/b.go");
        ir_clean.go_file_ownership_meta.remove("p/b.go");
        ir_clean.nodes.remove("p/b.go::<module>#module");
        ir_clean.nodes.remove("p/b.go::Foo#function");
        // Add a semantic edge so baseline_semantic_edges is non-empty
        ir_clean.edges.insert(IrEdge {
            src: "p/m.go::Foo.Run#method".to_string(),
            dst: "p/a.go::Foo#struct".to_string(),
            relation: RelationKind::References,
            confidence: Confidence::Extracted,
            provenance: EdgeProvenance {
                kind: EdgeProvenanceKind::TypeAnnotationReference,
                site_file: "p/m.go".to_string(),
                site_line: 1,
                evidence: Vec::new(),
            },
        }.into());
        let mut ir_bc = ir_clean.clone();
        ir_bc
            .go_file_ownership_meta
            .get_mut("p/m.go")
            .unwrap()
            .has_build_constraint = true;

        let cfg = LeidenConfig::default();
        let d_bc = decide_or_recompute_communities(&ir_bc, None, CommunityPolicy::default(), &cfg)
            .unwrap();
        // Removing build constraint changes ONLY structural edges (canonical_keys & semantic_edges unchanged!)
        let d_recomp = decide_or_recompute_communities(
            &ir_clean,
            Some(&d_bc.cache_state),
            CommunityPolicy::default(),
            &cfg,
        )
        .unwrap();
        assert!(d_recomp.recomputed, "structural-only change must force recompute");
        assert_eq!(d_recomp.edge_delta, 0);
        let d_force =
            decide_or_recompute_communities(&ir_clean, None, CommunityPolicy::ForceRecompute, &cfg)
                .unwrap();
        assert_eq!(d_recomp.assignment, d_force.assignment);

        // Unchanged structural projection + 0 semantic delta -> hysteresis reuse
        let d_reuse = decide_or_recompute_communities(
            &ir_clean,
            Some(&d_recomp.cache_state),
            CommunityPolicy::default(),
            &cfg,
        )
        .unwrap();
        assert!(!d_reuse.recomputed);

        // Missing metadata on p/m.go -> fails closed (recomputes back to module containment)
        let mut ir_missing_meta = ir_clean.clone();
        ir_missing_meta.go_file_ownership_meta.remove("p/m.go");
        let d_missing = decide_or_recompute_communities(
            &ir_missing_meta,
            Some(&d_recomp.cache_state),
            CommunityPolicy::default(),
            &cfg,
        )
        .unwrap();
        assert!(d_missing.recomputed);
    }

    #[test]
    fn r08_non_go_preserves_historical_reuse_while_go_recomputes_on_struct_change() {
        use crate::ir::{
            EdgeProvenance, EdgeProvenanceKind, FileIrSummary, IrEdge, IrNode,
            IrResolutionCompleteness,
        };
        use crate::{Confidence, FileCapability, RelationKind};

        let make_ir = |lang: &str, rel: &str, mod_name: &str, f_container: Option<&str>| {
            let mut ir = GraphIr::default();
            ir.files.insert(
                rel.to_string(),
                FileIrSummary {
                    rel_path: rel.to_string(),
                    module_name: mod_name.to_string(),
                    content_blake3: "00".to_string(),
                    body_fp: "00".to_string(),
                    resolution_fp: "00".to_string(),
                    resolution_completeness: IrResolutionCompleteness::Complete,
                    has_wildcard_import: false,
                    parse_error_count: 0,
                    capability: FileCapability {
                        language: lang.to_string(),
                        analysis_tier: 1,
                        parse_status: "ok".to_string(),
                        symbol_resolution: "ok".to_string(),
                        call_graph: "ok".to_string(),
                        unresolved_references: 0,
                    },
                },
            );
            let mk_node = |ck: &str, container: Option<&str>, name: &str, qname: &str, kind: &str, id_kind: NodeIdentityKind| IrNode {
                canonical_key: ck.to_string(),
                file_path: rel.to_string(),
                module_name: mod_name.to_string(),
                container: container.map(ToString::to_string),
                name: name.to_string(),
                qualified_name: qname.to_string(),
                kind: kind.to_string(),
                start_line: 1,
                end_line: 1,
                identity_kind: id_kind,
                identity_stability: IrIdentityStability::DurableCanonical,
                has_parse_error: false,
                ast_v2_fp: None,
                resolution_fp: "r".to_string(),
                docstring: None,
            };
            let mod_ck = format!("{rel}::<module>");
            let cls_ck = format!("{rel}::C#class");
            let fn_ck = format!("{rel}::f#function");
            ir.nodes.insert(mod_ck.clone(), std::sync::Arc::new(mk_node(&mod_ck, None, "<module>", "<module>", "module", NodeIdentityKind::Module)
    ));
            ir.nodes.insert(cls_ck.clone(), std::sync::Arc::new(mk_node(&cls_ck, None, "C", "C", "class", NodeIdentityKind::Symbol)
    ));
            ir.nodes.insert(fn_ck.clone(), std::sync::Arc::new(mk_node(&fn_ck, f_container, "f", "f", "function", NodeIdentityKind::Symbol)
    ));
            ir.edges.insert(IrEdge {
                src: fn_ck,
                dst: cls_ck,
                relation: RelationKind::References,
                confidence: Confidence::Extracted,
                provenance: EdgeProvenance {
                    kind: EdgeProvenanceKind::LexicalSymbolReference,
                    site_file: rel.to_string(),
                    site_line: 1,
                    evidence: Vec::new(),
                },
            }.into());
            ir.validate_invariants().unwrap();
            ir
        };

        let cfg = LeidenConfig::default();

        // 1. Go-free (python): structural-only change with identical keys, 0 semantic delta, and connected partition REUSES cached communities
        let py1 = make_ir("python", "a.py", "a", None);
        let py2 = make_ir("python", "a.py", "a", Some("C"));
        let (_, fp_py1) = project_graph_ir_with_struct_fp(&py1).unwrap();
        let (_, fp_py2) = project_graph_ir_with_struct_fp(&py2).unwrap();
        assert_ne!(fp_py1, fp_py2, "structural projection fingerprint must differ");
        let d_py1 = decide_or_recompute_communities(&py1, None, CommunityPolicy::default(), &cfg).unwrap();
        let d_py2 = decide_or_recompute_communities(&py2, Some(&d_py1.cache_state), CommunityPolicy::default(), &cfg).unwrap();
        assert!(!d_py2.recomputed, "Go-free graph must preserve historical reuse when keys/sem-edges unchanged and partition connected");
        assert_eq!(d_py2.edge_delta, 0);
        let d_py_force = decide_or_recompute_communities(&py2, Some(&d_py1.cache_state), CommunityPolicy::ForceRecompute, &cfg).unwrap();
        assert!(d_py_force.recomputed);

        // 2. Equivalent Go-containing graph: structural-only change MUST recompute
        let go1 = make_ir("go", "a.go", "a", None);
        let go2 = make_ir("go", "a.go", "a", Some("C"));
        let d_go1 = decide_or_recompute_communities(&go1, None, CommunityPolicy::default(), &cfg).unwrap();
        let d_go2 = decide_or_recompute_communities(&go2, Some(&d_go1.cache_state), CommunityPolicy::default(), &cfg).unwrap();
        assert!(d_go2.recomputed, "Go-containing graph must recompute on structural-only change");
    }
}
