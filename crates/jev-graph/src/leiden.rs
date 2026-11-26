use crate::csr::truncate_utf8_max_bytes;
use crate::ir::{GraphIr, NodeIdentityKind};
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeidenGraph {
    pub node_count: usize,
    pub self_loops: Vec<i128>,
    pub adj: Vec<Vec<(usize, i128)>>,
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

        let mut adj = vec![Vec::new(); node_count];
        let mut edges_undirected = Vec::with_capacity(pair_weights.len());
        for ((a, b), w) in pair_weights {
            if w > 0 {
                adj[a].push((b, w));
                adj[b].push((a, w));
                edges_undirected.push((a, b, w));
            }
        }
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

        // Phase 1: Fast Local Moving (deterministic FIFO queue)
        let mut comm = cur_part.clone();
        let mut sigma: BTreeMap<usize, i128> = BTreeMap::new();
        let mut comm_members: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
        let mut max_comm_id = 0usize;
        for i in 0..cur_n {
            let c = comm[i];
            max_comm_id = max_comm_id.max(c);
            let s = sigma.entry(c).or_insert(0);
            *s = s
                .checked_add(deg[i])
                .ok_or(LeidenError::ArithmeticOverflow("init sigma"))?;
            comm_members.entry(c).or_default().insert(i);
        }

        let mut in_queue = vec![true; cur_n];
        let mut queue: VecDeque<usize> = (0..cur_n).collect();
        let max_visits = cfg.max_passes_per_level.saturating_mul(cur_n.max(1));
        let mut visits = 0usize;

        while let Some(u) = queue.pop_front() {
            if visits >= max_visits {
                break;
            }
            in_queue[u] = false;
            visits += 1;

            let c_old = comm[u];
            let k_u = deg[u];

            let mut k_to: BTreeMap<usize, i128> = BTreeMap::new();
            k_to.insert(c_old, 0);
            for &(v, w) in &cur_adj[u] {
                let cv = comm[v];
                let entry = k_to.entry(cv).or_insert(0);
                *entry = entry
                    .checked_add(w)
                    .ok_or(LeidenError::ArithmeticOverflow("k_to sum"))?;
            }

            let sigma_old = sigma[&c_old];
            let sigma_old_excl = sigma_old
                .checked_sub(k_u)
                .ok_or(LeidenError::ArithmeticOverflow("sigma_old - k_u"))?;
            let old_score = eval_gain_i128(g_den, m, k_to[&c_old], g_num, k_u, sigma_old_excl)?;

            let mut best_c = c_old;
            let mut best_score = old_score;
            let mut best_min = *comm_members[&c_old].iter().next().unwrap_or(&u);

            for (&c_cand, &k_uc) in &k_to {
                if c_cand == c_old {
                    continue;
                }
                let sc = eval_gain_i128(g_den, m, k_uc, g_num, k_u, sigma[&c_cand])?;
                let c_min = *comm_members[&c_cand].iter().next().unwrap_or(&usize::MAX);
                if sc > best_score || (sc == best_score && best_c != c_old && c_min < best_min) {
                    best_score = sc;
                    best_c = c_cand;
                    best_min = c_min;
                }
            }

            // Moving to a new empty singleton community has score 0.
            if comm_members[&c_old].len() > 1 && 0 > best_score {
                max_comm_id += 1;
                best_score = 0;
                best_c = max_comm_id;
            }

            if best_c != c_old && best_score > old_score {
                let old_sig_new = sigma[&c_old]
                    .checked_sub(k_u)
                    .ok_or(LeidenError::ArithmeticOverflow("remove u sigma"))?;
                if let Some(mset) = comm_members.get_mut(&c_old) {
                    mset.remove(&u);
                    if mset.is_empty() {
                        comm_members.remove(&c_old);
                        sigma.remove(&c_old);
                    } else {
                        sigma.insert(c_old, old_sig_new);
                    }
                }
                comm[u] = best_c;
                let new_sig = sigma
                    .get(&best_c)
                    .copied()
                    .unwrap_or(0)
                    .checked_add(k_u)
                    .ok_or(LeidenError::ArithmeticOverflow("add u sigma"))?;
                sigma.insert(best_c, new_sig);
                comm_members.entry(best_c).or_default().insert(u);

                for &(v, _) in &cur_adj[u] {
                    if comm[v] != best_c && !in_queue[v] {
                        in_queue[v] = true;
                        queue.push_back(v);
                    }
                }
            }
        }

        // Canonicalize Phase-1 partition
        let mut p1_by_id: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (i, &cid) in comm.iter().enumerate() {
            p1_by_id.entry(cid).or_default().push(i);
        }
        let mut p1_sorted: Vec<Vec<usize>> = p1_by_id.into_values().collect();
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

        // Phase 2: Refinement within each Phase-1 community P (deterministic theta -> 0+)
        let mut ref_comm: Vec<usize> = (0..cur_n).collect();
        let mut ref_members: BTreeMap<usize, BTreeSet<usize>> =
            (0..cur_n).map(|i| (i, BTreeSet::from([i]))).collect();
        let mut ref_sigma: BTreeMap<usize, i128> =
            (0..cur_n).map(|i| (i, deg[i])).collect();
        let mut ref_min: BTreeMap<usize, usize> = (0..cur_n).map(|i| (i, i)).collect();

        for members in &p1_sorted {
            if members.len() <= 1 {
                continue;
            }
            let member_set: BTreeSet<usize> = members.iter().copied().collect();
            let mut sigma_p = 0i128;
            let mut e_in_p: BTreeMap<usize, i128> = BTreeMap::new();
            let mut cut_in_p: BTreeMap<usize, i128> = BTreeMap::new();

            for &u in members {
                sigma_p = sigma_p
                    .checked_add(deg[u])
                    .ok_or(LeidenError::ArithmeticOverflow("sigma_P"))?;
                let mut eu = 0i128;
                for &(v, w) in &cur_adj[u] {
                    if member_set.contains(&v) {
                        eu = eu
                            .checked_add(w)
                            .ok_or(LeidenError::ArithmeticOverflow("E(u, P)"))?;
                    }
                }
                e_in_p.insert(u, eu);
                cut_in_p.insert(u, eu);
            }

            for &u in members {
                let su = ref_comm[u];
                if ref_members.get(&su).map_or(0, BTreeSet::len) != 1 {
                    continue;
                }
                let rest_u = sigma_p
                    .checked_sub(deg[u])
                    .ok_or(LeidenError::ArithmeticOverflow("sigma_P - deg[u]"))?;
                if !check_well_connected_i128(g_den, m, e_in_p[&u], g_num, deg[u], rest_u)? {
                    continue;
                }

                let mut k_u_t: BTreeMap<usize, i128> = BTreeMap::new();
                for &(v, w) in &cur_adj[u] {
                    if member_set.contains(&v) {
                        let tv = ref_comm[v];
                        if tv != su {
                            let entry = k_u_t.entry(tv).or_insert(0);
                            *entry = entry
                                .checked_add(w)
                                .ok_or(LeidenError::ArithmeticOverflow("k(u, T)"))?;
                        }
                    }
                }

                let mut best_t: Option<usize> = None;
                let mut best_gain: i128 = 0;
                let mut best_tmin: usize = usize::MAX;

                for (&t, &w_ut) in &k_u_t {
                    if w_ut <= 0 {
                        continue;
                    }
                    let sig_t = ref_sigma[&t];
                    let rest_t = sigma_p
                        .checked_sub(sig_t)
                        .ok_or(LeidenError::ArithmeticOverflow("sigma_P - sigma_T"))?;
                    if !check_well_connected_i128(g_den, m, cut_in_p[&t], g_num, sig_t, rest_t)? {
                        continue;
                    }
                    let gain = eval_gain_i128(g_den, m, w_ut, g_num, deg[u], sig_t)?;
                    if gain > 0 {
                        let tmin = ref_min[&t];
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
                    let w_ut = k_u_t[&bt];
                    let two_w_ut = w_ut
                        .checked_mul(2)
                        .ok_or(LeidenError::ArithmeticOverflow("2 * w_ut"))?;
                    let new_cut = cut_in_p[&bt]
                        .checked_add(e_in_p[&u])
                        .and_then(|v| v.checked_sub(two_w_ut))
                        .ok_or(LeidenError::ArithmeticOverflow("cut_in_P update"))?;
                    cut_in_p.insert(bt, new_cut);
                    cut_in_p.remove(&su);

                    ref_comm[u] = bt;
                    if let Some(mset) = ref_members.get_mut(&bt) {
                        mset.insert(u);
                    }
                    ref_members.remove(&su);
                    let new_sig = ref_sigma[&bt]
                        .checked_add(deg[u])
                        .ok_or(LeidenError::ArithmeticOverflow("ref_sigma update"))?;
                    ref_sigma.insert(bt, new_sig);
                    ref_sigma.remove(&su);
                    let new_min = ref_min[&bt].min(u);
                    ref_min.insert(bt, new_min);
                    ref_min.remove(&su);
                }
            }
        }

        let mut ref_by_id: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (i, &cid) in ref_comm.iter().enumerate() {
            ref_by_id.entry(cid).or_default().push(i);
        }
        let mut ref_sorted: Vec<Vec<usize>> = ref_by_id.into_values().collect();
        ref_sorted.sort_by_key(|g| g[0]);
        let next_n = ref_sorted.len();

        if next_n >= cur_n {
            cur_part = vec![0; cur_n];
            for (cid, members) in ref_sorted.iter().enumerate() {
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
        cur_adj = vec![Vec::new(); cur_n];
        for ((a, b), w) in super_edge_w {
            if w > 0 {
                cur_adj[a].push((b, w));
                cur_adj[b].push((a, w));
            }
        }
        cur_part = next_part;
    }

    let raw_part: Vec<usize> = orig_to_cur.into_iter().map(|c| cur_part[c]).collect();
    let mut connected_part = enforce_connected_communities(graph, &raw_part);

    if cfg.enable_oversized_split {
        connected_part = split_oversized_communities(graph, connected_part, cfg, 0)?;
    }
    Ok(connected_part)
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
            any_split = true;
            for sg in sub_groups.into_values() {
                for u in sg {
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

/// Project `GraphIr` into canonical CSR node order + Leiden undirected weighted graph + sorted semantic edges.
pub fn project_graph_ir(ir: &GraphIr) -> Result<ProjectedLeidenGraph, LeidenError> {
    let mut nodes_by_file: BTreeMap<&str, Vec<&crate::ir::IrNode>> = BTreeMap::new();
    for node in ir.nodes.values() {
        nodes_by_file
            .entry(node.file_path.as_str())
            .or_default()
            .push(node);
    }

    let mut canonical_node_keys: Vec<String> = Vec::with_capacity(ir.nodes.len());
    let mut key_to_id: BTreeMap<&str, usize> = BTreeMap::new();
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

    // Virtual AST containment edges (W_STRUCT = 1000, unique unordered pairs)
    let mut struct_pairs: BTreeSet<(usize, usize)> = BTreeSet::new();
    for (rel_path, &(ns, ne)) in &file_node_ranges {
        let _ = rel_path;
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
            let parent_nid = ir_node
                .container
                .as_deref()
                .and_then(|c| by_qname.get(c).copied().or_else(|| by_name.get(c).copied()))
                .or(module_nid);
            if let Some(p) = parent_nid {
                if p != nid {
                    let pair = if p < nid { (p, nid) } else { (nid, p) };
                    struct_pairs.insert(pair);
                }
            }
        }
    }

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

    Ok((canonical_node_keys, graph, semantic_edges))
}

/// Compute canonical `FileRecord.community_id` majority vote for every file in `ir.files`.
/// Majority of non-module symbols; ties break toward `<module>` node's community, then smallest `cid`.
/// Files with 0 non-module symbols use `<module>`'s community, or `0` if the file has no nodes.
pub(crate) fn compute_file_communities_majority_vote(
    ir: &GraphIr,
    canonical_node_keys: &[String],
    node_communities_vec: &[u32],
) -> BTreeMap<String, u32> {
    let mut file_communities = BTreeMap::new();
    for rel_path in ir.files.keys() {
        let mut counts: BTreeMap<u32, usize> = BTreeMap::new();
        let mut module_cid: Option<u32> = None;

        for (u, ck) in canonical_node_keys.iter().enumerate() {
            let Some(ir_node) = ir.nodes.get(ck) else {
                continue;
            };
            if ir_node.file_path != *rel_path {
                continue;
            }
            let cid = node_communities_vec[u];
            if ir_node.identity_kind == NodeIdentityKind::Module {
                module_cid = Some(cid);
            } else {
                *counts.entry(cid).or_insert(0) += 1;
            }
        }

        let file_cid = if counts.is_empty() {
            module_cid.unwrap_or(0)
        } else {
            let mut best_cid = 0u32;
            let mut best_cnt = 0usize;
            for (&cid, &cnt) in &counts {
                let is_better = if cnt != best_cnt {
                    cnt > best_cnt
                } else if Some(cid) == module_cid {
                    true
                } else if Some(best_cid) == module_cid {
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
        };
        file_communities.insert(rel_path.clone(), file_cid);
    }
    file_communities
}

/// Materialize canonical 1-based community IDs, hub names, and FileRecord majority-vote IDs.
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
pub fn decide_or_recompute_communities(
    ir: &GraphIr,
    cached: Option<&CommunityCacheState>,
    policy: CommunityPolicy,
    cfg: &LeidenConfig,
) -> Result<CommunityDecision, LeidenError> {
    let (canonical_keys, graph, semantic_edges) = project_graph_ir(ir)?;

    if let (
        CommunityPolicy::IncrementalHysteresis { threshold_bps },
        Some(prev),
    ) = (policy, cached)
    {
        if prev.baseline_node_keys == canonical_keys
            && prev.baseline_node_communities.len() == canonical_keys.len()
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
}
