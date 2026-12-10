//! Phase 2D-D3 bounded community stabilization controls:
//! R10 terminal refinement partition correctness, P02 Engineering Stage P/O/M diagnostics,
//! and the builder-semantics v7 community compatibility transition.

use priornoesis_graph::leiden::{
    compute_modularity_num_i128, enforce_connected_communities,
    exact_brute_force_modularity_oracle, run_leiden_core, verify_connected_communities,
};
use priornoesis_graph::{LeidenConfig, LeidenGraph};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

type Edge = (usize, usize, i128);

fn graph(n: usize, edges: &[Edge], self_loops: &[i128]) -> LeidenGraph {
    LeidenGraph::from_undirected_edges(n, edges, self_loops.to_vec()).unwrap()
}

fn run_cfg(n: usize, edges: &[Edge], self_loops: &[i128], cfg: &LeidenConfig) -> Vec<usize> {
    run_leiden_core(&graph(n, edges, self_loops), cfg).unwrap()
}

fn run_default(n: usize, edges: &[Edge], self_loops: &[i128]) -> Vec<usize> {
    run_cfg(n, edges, self_loops, &LeidenConfig::default())
}

/// Independent exact modularity numerator at gamma = 1:
/// sum_c (M * 2E_in(c) - Sigma_c^2) with M = total weighted degree, self-loops counted twice.
fn q_ind(n: usize, edges: &[Edge], self_loops: &[i128], part: &[usize]) -> i128 {
    assert_eq!(part.len(), n);
    let mut deg: Vec<i128> = self_loops.iter().map(|&s| 2 * s).collect();
    for &(u, v, w) in edges {
        deg[u] += w;
        deg[v] += w;
    }
    let m: i128 = deg.iter().sum();
    let mut sigma: BTreeMap<usize, i128> = BTreeMap::new();
    let mut two_ein: BTreeMap<usize, i128> = BTreeMap::new();
    for (i, &c) in part.iter().enumerate() {
        *sigma.entry(c).or_default() += deg[i];
        *two_ein.entry(c).or_default() += 2 * self_loops[i];
    }
    for &(u, v, w) in edges {
        if part[u] == part[v] {
            *two_ein.entry(part[u]).or_default() += 2 * w;
        }
    }
    sigma.iter().map(|(c, &s)| m * two_ein[c] - s * s).sum()
}

/// Independent BFS connectivity check over the raw edge list.
fn connected_ind(n: usize, edges: &[Edge], part: &[usize]) -> bool {
    let mut adj = vec![Vec::new(); n];
    for &(u, v, w) in edges {
        if w > 0 && u != v {
            adj[u].push(v);
            adj[v].push(u);
        }
    }
    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (u, &c) in part.iter().enumerate() {
        groups.entry(c).or_default().push(u);
    }
    groups.values().all(|members| {
        let set: BTreeSet<usize> = members.iter().copied().collect();
        let mut seen = BTreeSet::from([members[0]]);
        let mut q = VecDeque::from([members[0]]);
        while let Some(u) = q.pop_front() {
            for &v in &adj[u] {
                if set.contains(&v) && seen.insert(v) {
                    q.push_back(v);
                }
            }
        }
        seen.len() == members.len()
    })
}

/// Labels are dense and assigned in first-occurrence (smallest member) order.
fn canonical_labels(part: &[usize]) -> bool {
    let mut next = 0usize;
    let mut seen = BTreeMap::new();
    for &c in part {
        let e = seen.entry(c).or_insert_with(|| {
            next += 1;
            next - 1
        });
        if *e != c {
            return false;
        }
    }
    true
}

fn assert_partition_invariants(n: usize, edges: &[Edge], self_loops: &[i128], part: &[usize]) {
    assert_eq!(part.len(), n, "every original vertex appears exactly once");
    assert!(canonical_labels(part), "canonical dense labels: {part:?}");
    assert!(connected_ind(n, edges, part), "independent connectivity: {part:?}");
    let g = graph(n, edges, self_loops);
    assert!(verify_connected_communities(&g, part));
    assert_eq!(
        compute_modularity_num_i128(&g, part, 1, 1).unwrap(),
        q_ind(n, edges, self_loops, part),
        "production objective must equal independent objective"
    );
}

/// All set partitions of 0..n as restricted-growth strings.
fn all_set_partitions(n: usize) -> Vec<Vec<usize>> {
    fn rec(i: usize, n: usize, maxc: usize, cur: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
        if i == n {
            out.push(cur.clone());
            return;
        }
        for c in 0..=maxc + 1 {
            cur.push(c);
            rec(i + 1, n, maxc.max(c), cur, out);
            cur.pop();
        }
    }
    if n == 0 {
        return vec![Vec::new()];
    }
    let mut out = Vec::new();
    let mut cur = vec![0usize];
    rec(1, n, 0, &mut cur, &mut out);
    out
}

fn is_strict_coarsening(fine: &[usize], coarse: &[usize]) -> bool {
    let mut map: BTreeMap<usize, usize> = BTreeMap::new();
    for (i, &f) in fine.iter().enumerate() {
        if *map.entry(f).or_insert(coarse[i]) != coarse[i] {
            return false;
        }
    }
    let nf: BTreeSet<_> = fine.iter().collect();
    let nc: BTreeSet<_> = coarse.iter().collect();
    nc.len() < nf.len()
}

// W1: path A-B-D-C with weights 1, 2, 1 (A=0, B=1, C=2, D=3), no self-loops.
const W1_N: usize = 4;
const W1_EDGES: &[Edge] = &[(0, 1, 1), (1, 3, 2), (2, 3, 1)];
const W1_SELF: &[i128] = &[0, 0, 0, 0];

// Contract witness candidate (A=0, B=1, C=2, D=3).
const CW_EDGES: &[Edge] = &[(0, 1, 28), (0, 2, 12), (0, 3, 24), (1, 2, 30), (1, 3, 14), (2, 3, 36)];
const CW_SELF: &[i128] = &[8, 4, 1, 3];

// W2: three-level lifting witness.
const W2_N: usize = 6;
const W2_EDGES: &[Edge] = &[
    (0, 1, 2),
    (0, 2, 1),
    (0, 3, 2),
    (0, 4, 3),
    (0, 5, 2),
    (1, 2, 3),
    (1, 4, 1),
    (1, 5, 1),
    (2, 3, 5),
    (2, 4, 1),
    (3, 4, 2),
    (3, 5, 3),
    (4, 5, 5),
];
const W2_SELF: &[i128] = &[2, 0, 1, 4, 0, 0];

// Two triangles joined by one bridge.
const TT_EDGES: &[Edge] = &[(0, 1, 1), (1, 2, 1), (0, 2, 1), (3, 4, 1), (4, 5, 1), (3, 5, 1), (2, 3, 1)];

fn w1_twice() -> Vec<Edge> {
    let mut e = W1_EDGES.to_vec();
    e.extend(W1_EDGES.iter().map(|&(a, b, w)| (a + 4, b + 4, w)));
    e
}

#[test]
fn d3_r10_01_w1_terminal_refinement_preserves_phase1_parent() {
    let part = run_default(W1_N, W1_EDGES, W1_SELF);
    assert_eq!(
        part,
        vec![0, 0, 0, 0],
        "Phase-1 parent {{A,B,C,D}} must survive terminal refinement without further aggregation"
    );
    assert_partition_invariants(W1_N, W1_EDGES, W1_SELF, &part);
    assert_eq!(q_ind(W1_N, W1_EDGES, W1_SELF, &[0, 0, 0, 0]), 0);
    assert_eq!(q_ind(W1_N, W1_EDGES, W1_SELF, &[0, 0, 1, 1]), 0);
    assert_eq!(q_ind(W1_N, W1_EDGES, W1_SELF, &[0, 1, 2, 3]), -20);
    let g = graph(W1_N, W1_EDGES, W1_SELF);
    assert_eq!(g.node_degrees().unwrap(), vec![1, 3, 1, 3]);
    assert_eq!(g.total_weight_m().unwrap(), 8);
}

#[test]
fn d3_r10_02_contract_candidate_zero_gain_boundary() {
    let g = graph(4, CW_EDGES, CW_SELF);
    assert_eq!(g.node_degrees().unwrap(), vec![80, 80, 80, 80]);
    assert_eq!(g.total_weight_m().unwrap(), 320);
    let part = run_default(4, CW_EDGES, CW_SELF);
    assert_eq!(part, vec![0, 0, 1, 1], "X={{A,B}}, Y={{C,D}} live in different Phase-1 parents");
    assert_partition_invariants(4, CW_EDGES, CW_SELF, &part);
    // Merging X and Y is exactly zero-gain at gamma = 1: 320 * 80 - 160 * 160 = 0.
    assert_eq!(320 * 80 - 160 * 160, 0);
    assert_eq!(q_ind(4, CW_EDGES, CW_SELF, &[0, 0, 0, 0]), 0);
    assert_eq!(q_ind(4, CW_EDGES, CW_SELF, &[0, 0, 1, 1]), 0);
}

#[test]
fn d3_r10_03_positive_gain_merge_and_negative_gain_separation() {
    // Negative gain at level 1: 14 * 1 - 7 * 7 < 0 keeps the two triangles apart.
    let part = run_default(6, TT_EDGES, &[0; 6]);
    assert_eq!(part, vec![0, 0, 0, 1, 1, 1]);
    assert_partition_invariants(6, TT_EDGES, &[0; 6], &part);
    assert_eq!(q_ind(6, TT_EDGES, &[0; 6], &part), 70);
    assert_eq!(q_ind(6, TT_EDGES, &[0; 6], &[0; 6]), 0);

    // Strictly positive level-1 gain: two disjoint W1 copies (M = 16, gain 16*2 - 4*4 = 16 > 0).
    let e = w1_twice();
    let part2 = run_default(8, &e, &[0; 8]);
    assert_eq!(part2, vec![0, 0, 0, 0, 1, 1, 1, 1]);
    assert_partition_invariants(8, &e, &[0; 8], &part2);
}

#[test]
fn d3_r10_04_w2_three_level_lifting() {
    let part = run_default(W2_N, W2_EDGES, W2_SELF);
    let baseline_singleton_aggregates = vec![0, 1, 1, 2, 0, 0];
    assert_eq!(part, vec![0, 1, 1, 1, 0, 0]);
    assert!(is_strict_coarsening(&baseline_singleton_aggregates, &part));
    assert_partition_invariants(W2_N, W2_EDGES, W2_SELF, &part);
    assert_eq!(q_ind(W2_N, W2_EDGES, W2_SELF, &part), 910);
    assert_eq!(q_ind(W2_N, W2_EDGES, W2_SELF, &baseline_singleton_aggregates), 910);
}

#[test]
fn d3_r10_05_max_levels_boundaries_are_consistent() {
    for max_levels in [0usize, 1, 2, 3, 16] {
        for split in [true, false] {
            let cfg = LeidenConfig {
                max_levels,
                enable_oversized_split: split,
                ..LeidenConfig::default()
            };
            assert_eq!(
                run_cfg(W1_N, W1_EDGES, W1_SELF, &cfg),
                vec![0, 0, 0, 0],
                "max_levels={max_levels} split={split}"
            );
        }
    }
    let bounded = LeidenConfig {
        max_passes_per_level: 1,
        ..LeidenConfig::default()
    };
    let p = run_cfg(W2_N, W2_EDGES, W2_SELF, &bounded);
    assert_partition_invariants(W2_N, W2_EDGES, W2_SELF, &p);
}

#[test]
fn d3_r10_06_connectivity_split_never_decreases_objective() {
    // Two components {0,1,2} and {3,4,5} (+ isolated 6): exhaustive over all 877 set partitions.
    let edges: &[Edge] = &[(0, 1, 3), (1, 2, 1), (3, 4, 2), (4, 5, 5), (3, 5, 1)];
    let sl: &[i128] = &[0, 1, 0, 2, 0, 0, 0];
    let g = graph(7, edges, sl);
    for p in all_set_partitions(7) {
        let c = enforce_connected_communities(&g, &p);
        assert!(connected_ind(7, edges, &c));
        assert!(canonical_labels(&c));
        assert!(q_ind(7, edges, sl, &c) >= q_ind(7, edges, sl, &p), "{p:?} -> {c:?}");
        for i in 0..7 {
            for j in 0..7 {
                if c[i] == c[j] {
                    assert_eq!(p[i], p[j], "connectivity split must refine the input partition");
                }
            }
        }
    }
    assert_eq!(enforce_connected_communities(&g, &[0; 7]), vec![0, 0, 0, 1, 1, 1, 2]);
}

#[test]
fn d3_r10_07_disconnected_zero_degree_and_degenerate_inputs() {
    let part = run_default(5, W1_EDGES, &[0; 5]);
    assert_eq!(part, vec![0, 0, 0, 0, 1], "zero-degree vertex stays alone; W1 parent preserved");
    assert_partition_invariants(5, W1_EDGES, &[0; 5], &part);

    let p_self = run_default(3, &[(1, 2, 1)], &[5, 0, 0]);
    assert_eq!(p_self, vec![0, 1, 1]);

    assert!(run_default(0, &[], &[]).is_empty());
    assert_eq!(run_default(1, &[], &[0]), vec![0]);
    assert_eq!(run_default(3, &[], &[0; 3]), vec![0, 1, 2]);
    assert_eq!(run_default(2, &[(0, 1, 0)], &[0, 0]), vec![0, 1]);
}

#[test]
fn d3_r10_08_repeated_and_input_order_determinism() {
    let cases: Vec<(usize, Vec<Edge>, Vec<i128>)> = vec![
        (W1_N, W1_EDGES.to_vec(), W1_SELF.to_vec()),
        (4, CW_EDGES.to_vec(), CW_SELF.to_vec()),
        (W2_N, W2_EDGES.to_vec(), W2_SELF.to_vec()),
        (6, TT_EDGES.to_vec(), vec![0; 6]),
        (8, w1_twice(), vec![0; 8]),
    ];
    for (n, edges, sl) in cases {
        let first = run_default(n, &edges, &sl);
        for _ in 0..3 {
            assert_eq!(run_default(n, &edges, &sl), first);
        }
        let mut permuted: Vec<Edge> = edges.iter().rev().map(|&(u, v, w)| (v, u, w)).collect();
        // Split each weight into two parallel contributions (accumulated by the constructor).
        permuted = permuted
            .into_iter()
            .flat_map(|(u, v, w)| {
                let h = w / 2;
                [(u, v, w - h), (v, u, h)]
            })
            .collect();
        assert_eq!(run_default(n, &permuted, &sl), first);
    }
}

#[test]
fn d3_r10_09_small_graph_objective_matches_independent_enumeration() {
    let cases: Vec<(&str, usize, Vec<Edge>, Vec<i128>)> = vec![
        ("W1", W1_N, W1_EDGES.to_vec(), W1_SELF.to_vec()),
        ("contract", 4, CW_EDGES.to_vec(), CW_SELF.to_vec()),
        ("W2", W2_N, W2_EDGES.to_vec(), W2_SELF.to_vec()),
        ("two_triangles", 6, TT_EDGES.to_vec(), vec![0; 6]),
        ("W1_isolated", 5, W1_EDGES.to_vec(), vec![0; 5]),
        ("W1_twice", 8, w1_twice(), vec![0; 8]),
    ];
    for (name, n, edges, sl) in cases {
        let g = graph(n, &edges, &sl);
        let mut best = i128::MIN;
        for p in all_set_partitions(n) {
            let q = q_ind(n, &edges, &sl, &p);
            assert_eq!(compute_modularity_num_i128(&g, &p, 1, 1).unwrap(), q, "{name} {p:?}");
            best = best.max(q);
        }
        let (oracle_q, _) = exact_brute_force_modularity_oracle(&g, 1, 1).unwrap();
        assert_eq!(oracle_q, best, "{name}");
        let part = run_default(n, &edges, &sl);
        assert_partition_invariants(n, &edges, &sl, &part);
        println!(
            "D3_R10_09 {name}: heuristic_q={} enumerated_max_q={best} attains_max={} part={part:?}",
            q_ind(n, &edges, &sl, &part),
            q_ind(n, &edges, &sl, &part) == best
        );
    }
}

#[cfg(feature = "lang-go")]
#[path = "common/d3_go_fixture.rs"]
mod d3_go_fixture;

#[cfg(feature = "lang-go")]
mod p02 {
    use super::d3_go_fixture::{assert_csr_matches, fixture, fixture_with_pkg_dir, write_ws};
    use super::*;
    use priornoesis_graph::ir::{
        FileIrSummary, GraphIr, IrEdge, IrIdentityStability, IrNode, IrResolutionCompleteness,
        NodeIdentityKind,
    };
    use priornoesis_graph::leiden::{
        decide_or_recompute_communities, detect_communities, materialize_community_assignment,
        project_graph_ir, CommunityPolicy,
    };
    use priornoesis_graph::{
        CacheLoadOutcome, EdgeProvenanceKind, FileCapability, GraphPublisher, PublishOptions,
        PublishOutcome, RelationKind, WorkspaceGraphBuilder, W_SEM, W_STRUCT,
    };
    use std::fs;
    use tempfile::TempDir;

    const EXPECTED_KEYS: [&str; 14] = [
        "app/extra.go::<module>#module",
        "app/extra.go::Extra#function",
        "app/main.go::<module>#module",
        "app/main.go::Run#function",
        "shapes/methods.go::<module>#module",
        "shapes/methods.go::Box.Area#method",
        "shapes/types.go::<module>#module",
        "shapes/types.go::Box#struct",
        "shapes/types.go::Box.Clone#method",
        "shapes/types.go::NewBox#function",
        "shapes/util.go::<module>#module",
        "shapes/util.go::helper#function",
        "shapes/zplat.go::<module>#module",
        "shapes/zplat.go::Box.Scale#method",
    ];

    fn edges_of(g: &LeidenGraph) -> Vec<Edge> {
        g.edges_undirected.clone()
    }

    fn build(s: &BTreeMap<String, Vec<u8>>, m: &BTreeMap<String, Vec<u8>>) -> WorkspaceGraphBuilder {
        WorkspaceGraphBuilder::build_full_from_map_with_manifests(s, m).unwrap()
    }

    #[test]
    fn d3_p02_p_01_go_projection_exact_pairs_weights_and_ownership() {
        assert_eq!(W_STRUCT, 1000);
        assert_eq!(W_SEM, 1000);
        let (s, m) = fixture();
        let ws = build(&s, &m);
        let (keys, g, sem) = project_graph_ir(ws.graph()).unwrap();
        assert_eq!(keys, EXPECTED_KEYS.iter().map(|k| k.to_string()).collect::<Vec<_>>());
        let ix = |k: &str| keys.iter().position(|x| x == k).unwrap();
        let pair = |a: &str, b: &str| {
            let (x, y) = (ix(a), ix(b));
            (x.min(y), x.max(y))
        };
        let structural: BTreeSet<(usize, usize)> = [
            ("app/extra.go::<module>#module", "app/extra.go::Extra#function"),
            ("app/main.go::<module>#module", "app/main.go::Run#function"),
            // Cross-file receiver ownership: Area (methods.go) -> unique top-level Box (types.go).
            ("shapes/types.go::Box#struct", "shapes/methods.go::Box.Area#method"),
            ("shapes/types.go::<module>#module", "shapes/types.go::Box#struct"),
            // Same-file receiver container.
            ("shapes/types.go::Box#struct", "shapes/types.go::Box.Clone#method"),
            ("shapes/types.go::<module>#module", "shapes/types.go::NewBox#function"),
            ("shapes/util.go::<module>#module", "shapes/util.go::helper#function"),
            // Build-constrained file: no cross-file reparenting, module fallback.
            ("shapes/zplat.go::<module>#module", "shapes/zplat.go::Box.Scale#method"),
        ]
        .iter()
        .map(|(a, b)| pair(a, b))
        .collect();
        let semantic: BTreeSet<(usize, usize)> = [
            ("app/extra.go::<module>#module", "shapes/methods.go::<module>#module"),
            ("app/extra.go::Extra#function", "app/main.go::Run#function"),
            ("app/extra.go::Extra#function", "shapes/types.go::NewBox#function"),
            ("app/main.go::<module>#module", "shapes/methods.go::<module>#module"),
            ("app/main.go::Run#function", "shapes/methods.go::Box.Area#method"),
            ("app/main.go::Run#function", "shapes/types.go::NewBox#function"),
            ("shapes/methods.go::Box.Area#method", "shapes/util.go::helper#function"),
            ("shapes/types.go::Box.Clone#method", "shapes/types.go::Box#struct"),
            ("shapes/types.go::NewBox#function", "shapes/types.go::Box#struct"),
        ]
        .iter()
        .map(|(a, b)| pair(a, b))
        .collect();

        // Independent semantic oracle: unique unordered non-self pairs over ir.edges.
        let sem_oracle: BTreeSet<(usize, usize)> = ws
            .graph()
            .edges
            .iter()
            .filter(|e| e.src != e.dst)
            .map(|e| pair(&e.src, &e.dst))
            .collect();
        assert_eq!(sem_oracle, semantic);
        assert_eq!(sem, semantic.iter().map(|&(a, b)| (a as u32, b as u32)).collect::<Vec<_>>());

        let mut expected: Vec<Edge> = structural
            .union(&semantic)
            .map(|&(a, b)| {
                let w = if structural.contains(&(a, b)) { W_STRUCT } else { 0 }
                    + if semantic.contains(&(a, b)) { W_SEM } else { 0 };
                (a, b, w)
            })
            .collect();
        expected.sort();
        assert_eq!(edges_of(&g), expected);
        assert!(g.self_loops.iter().all(|&s| s == 0));
        // Overlap: same-file receiver containment + Clone -> Box reference sums to 2000.
        let ov = pair("shapes/types.go::Box#struct", "shapes/types.go::Box.Clone#method");
        assert!(g.edges_undirected.contains(&(ov.0, ov.1, 2000)));
        // Negative ownership controls.
        let pairs: BTreeSet<(usize, usize)> = g.edges_undirected.iter().map(|&(a, b, _)| (a, b)).collect();
        assert!(!pairs.contains(&pair("shapes/methods.go::<module>#module", "shapes/methods.go::Box.Area#method")));
        assert!(!pairs.contains(&pair("shapes/types.go::Box#struct", "shapes/zplat.go::Box.Scale#method")));
        assert!(!pairs.contains(&pair("shapes/types.go::<module>#module", "shapes/types.go::Box.Clone#method")));
    }

    fn syn_file(rel: &str) -> FileIrSummary {
        FileIrSummary {
            rel_path: rel.to_string(),
            module_name: rel.trim_end_matches(".x").to_string(),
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
        }
    }

    fn syn_node(ck: &str, file: &str, module: bool, name: &str) -> IrNode {
        IrNode {
            canonical_key: ck.to_string(),
            file_path: file.to_string(),
            module_name: file.trim_end_matches(".x").to_string(),
            container: None,
            name: name.to_string(),
            qualified_name: name.to_string(),
            kind: if module { "module" } else { "function" }.to_string(),
            start_line: 1,
            end_line: 1,
            identity_kind: if module { NodeIdentityKind::Module } else { NodeIdentityKind::Symbol },
            identity_stability: IrIdentityStability::DurableCanonical,
            has_parse_error: false,
            ast_v2_fp: None,
            resolution_fp: "r".to_string(),
            docstring: None,
        }
    }

    fn syn_edge(src: &str, dst: &str, rel: RelationKind, kind: EdgeProvenanceKind) -> IrEdge {
        IrEdge::new(src, dst, rel, kind, "a.x", 1, Vec::new())
    }

    /// a.x: <module>, f, g; b.x: <module> only; c.x: no nodes; d.x: h1, h2 without a module node.
    fn synthetic_ir() -> GraphIr {
        let mut ir = GraphIr::default();
        for f in ["a.x", "b.x", "c.x", "d.x"] {
            ir.files.insert(f.to_string(), syn_file(f));
        }
        for (ck, f, module, name) in [
            ("a.x::<module>", "a.x", true, "<module>"),
            ("a.x::f#function", "a.x", false, "f"),
            ("a.x::g#function", "a.x", false, "g"),
            ("b.x::<module>", "b.x", true, "<module>"),
            ("d.x::h1#function", "d.x", false, "h1"),
            ("d.x::h2#function", "d.x", false, "h2"),
        ] {
            ir.nodes.insert(ck.to_string(), syn_node(ck, f, module, name).into());
        }
        for e in [
            syn_edge("a.x::f#function", "a.x::g#function", RelationKind::Calls, EdgeProvenanceKind::LexicalDirectCall),
            syn_edge("a.x::f#function", "a.x::g#function", RelationKind::References, EdgeProvenanceKind::TypeAnnotationReference),
            syn_edge("a.x::g#function", "a.x::f#function", RelationKind::Calls, EdgeProvenanceKind::LexicalDirectCall),
            syn_edge("a.x::<module>", "a.x::f#function", RelationKind::Calls, EdgeProvenanceKind::LexicalDirectCall),
            syn_edge("a.x::f#function", "a.x::f#function", RelationKind::Calls, EdgeProvenanceKind::LexicalDirectCall),
            syn_edge("a.x::<module>", "b.x::<module>", RelationKind::ImportsFrom, EdgeProvenanceKind::ExplicitImportModule),
        ] {
            ir.edges.insert(e.into());
        }
        ir
    }

    #[test]
    fn d3_p02_p_02_synthetic_overlap_dedup_self_edge_and_fail_closed() {
        let ir = synthetic_ir();
        let (keys, g, sem) = project_graph_ir(&ir).unwrap();
        assert_eq!(
            keys,
            vec!["a.x::<module>", "a.x::f#function", "a.x::g#function", "b.x::<module>", "d.x::h1#function", "d.x::h2#function"]
        );
        // (0,1): containment + module->f semantic = 2000; (1,2): Calls+References+reverse Calls dedup = 1000;
        // f->f self edge ignored; h1/h2 have no module node and no semantic edges.
        assert_eq!(g.edges_undirected, vec![(0, 1, 2000), (0, 2, 1000), (0, 3, 1000), (1, 2, 1000)]);
        assert_eq!(sem, vec![(0, 1), (0, 3), (1, 2)]);
        assert!(g.self_loops.iter().all(|&s| s == 0));

        let mut bad = ir.clone();
        bad.edges.insert(syn_edge("a.x::f#function", "zz::missing", RelationKind::Calls, EdgeProvenanceKind::LexicalDirectCall).into());
        assert!(project_graph_ir(&bad).is_err(), "dangling semantic endpoint must fail closed");
    }

    #[test]
    fn d3_p02_p_03_import_file_dependencies_and_multi_importer_edges() {
        let (mut s, m) = fixture();
        let ws = build(&s, &m);
        let ir = ws.graph();
        let pkg: BTreeSet<String> = ["shapes/methods.go", "shapes/types.go", "shapes/util.go", "shapes/zplat.go"]
            .iter()
            .map(|x| x.to_string())
            .collect();
        for importer in ["app/main.go", "app/extra.go"] {
            let fwd = &ir.dependencies.forward_deps[importer];
            assert!(pkg.is_subset(fwd), "{importer} must depend on every participating package file: {fwd:?}");
        }
        let imports: Vec<(String, String)> = ir
            .edges
            .iter()
            .filter(|e| e.relation == RelationKind::ImportsFrom)
            .map(|e| (e.src.clone(), e.dst.clone()))
            .collect();
        assert_eq!(
            imports,
            vec![
                ("app/extra.go::<module>#module".to_string(), "shapes/methods.go::<module>#module".to_string()),
                ("app/main.go::<module>#module".to_string(), "shapes/methods.go::<module>#module".to_string()),
            ],
            "each importing file emits its own edge to the representative (first) package file"
        );

        // Edit ONLY non-representative package files: move NewBox from types.go to util.go.
        let mut inc = build(&s, &m);
        let mut upd = BTreeMap::new();
        upd.insert(
            "shapes/types.go".to_string(),
            b"package shapes\n\ntype Box struct {\n\tW int\n}\n\nfunc (b *Box) Clone() *Box { return &Box{W: b.W} }\n".to_vec(),
        );
        upd.insert(
            "shapes/util.go".to_string(),
            b"package shapes\n\nfunc helper() int { return 2 }\n\nfunc NewBox() *Box { return &Box{W: 1} }\n".to_vec(),
        );
        s.extend(upd.clone());
        inc.apply_changes(&upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        let cold = build(&s, &m);
        assert_eq!(inc.graph(), cold.graph(), "live incremental graph must equal cold rebuild");
        assert_eq!(project_graph_ir(inc.graph()).unwrap(), project_graph_ir(cold.graph()).unwrap());
        let calls: BTreeSet<(String, String)> = inc
            .graph()
            .edges
            .iter()
            .filter(|e| e.relation == RelationKind::Calls)
            .map(|e| (e.src.clone(), e.dst.clone()))
            .collect();
        for caller in ["app/main.go::Run#function", "app/extra.go::Extra#function"] {
            assert!(calls.contains(&(caller.to_string(), "shapes/util.go::NewBox#function".to_string())));
            assert!(!calls.contains(&(caller.to_string(), "shapes/types.go::NewBox#function".to_string())));
        }
    }

    #[test]
    fn d3_p02_p_04_order_preserving_rename_is_projection_isomorphic() {
        let (s1, m1) = fixture_with_pkg_dir("shapes");
        let (s2, m2) = fixture_with_pkg_dir("geom");
        let (k1, g1, e1) = project_graph_ir(build(&s1, &m1).graph()).unwrap();
        let (k2, g2, e2) = project_graph_ir(build(&s2, &m2).graph()).unwrap();
        let mapped: Vec<String> = k1.iter().map(|k| k.replacen("shapes/", "geom/", 1)).collect();
        assert_eq!(mapped, k2);
        assert_eq!(g1, g2);
        assert_eq!(e1, e2);
        let cfg = LeidenConfig::default();
        assert_eq!(run_leiden_core(&g1, &cfg).unwrap(), run_leiden_core(&g2, &cfg).unwrap());
    }

    #[test]
    fn d3_p02_o_01_fixed_projection_objective_partition_and_connectivity() {
        let (s, m) = fixture();
        let ws = build(&s, &m);
        let (keys, g, _) = project_graph_ir(ws.graph()).unwrap();
        let n = keys.len();
        let edges = edges_of(&g);
        let sl = vec![0i128; n];
        let cfg = LeidenConfig::default();
        let part = run_leiden_core(&g, &cfg).unwrap();
        for _ in 0..3 {
            assert_eq!(run_leiden_core(&g, &cfg).unwrap(), part);
        }
        assert_partition_invariants(n, &edges, &sl, &part);
        let no_split = LeidenConfig { enable_oversized_split: false, ..cfg };
        let part_ns = run_leiden_core(&g, &no_split).unwrap();
        assert_partition_invariants(n, &edges, &sl, &part_ns);
        // zplat component {12, 13} is disconnected from the rest of the graph.
        for (u, &c) in part.iter().enumerate() {
            if u < 12 {
                assert_ne!(c, part[12]);
            }
        }
        let by_file: Vec<usize> = {
            let mut ids: BTreeMap<&str, usize> = BTreeMap::new();
            keys.iter()
                .map(|k| {
                    let f = k.split("::").next().unwrap();
                    let next = ids.len();
                    *ids.entry(f).or_insert(next)
                })
                .collect()
        };
        let by_pkg: Vec<usize> = keys.iter().map(|k| usize::from(k.starts_with("shapes/"))).collect();
        println!(
            "D3_P02_O_01 part={part:?} q={} no_split={part_ns:?} q_no_split={} q_by_file={} q_by_pkg={} q_singletons={} q_all={}",
            q_ind(n, &edges, &sl, &part),
            q_ind(n, &edges, &sl, &part_ns),
            q_ind(n, &edges, &sl, &by_file),
            q_ind(n, &edges, &sl, &by_pkg),
            q_ind(n, &edges, &sl, &(0..n).collect::<Vec<_>>()),
            q_ind(n, &edges, &sl, &vec![0; n]),
        );
    }

    #[test]
    fn d3_p02_o_02_synthetic_projection_objective_vs_enumeration() {
        let ir = synthetic_ir();
        let (keys, g, _) = project_graph_ir(&ir).unwrap();
        let n = keys.len();
        let edges = edges_of(&g);
        let sl = vec![0i128; n];
        let mut best = i128::MIN;
        for p in all_set_partitions(n) {
            let q = q_ind(n, &edges, &sl, &p);
            assert_eq!(compute_modularity_num_i128(&g, &p, 1, 1).unwrap(), q);
            best = best.max(q);
        }
        let part = run_leiden_core(&g, &LeidenConfig::default()).unwrap();
        assert_partition_invariants(n, &edges, &sl, &part);
        println!("D3_P02_O_02 part={part:?} q={} enumerated_max={best}", q_ind(n, &edges, &sl, &part));
    }

    #[test]
    fn d3_p02_m_01_fixed_partition_materialization_go_fixture() {
        let (s, m) = fixture();
        let ws = build(&s, &m);
        let (keys, g, _) = project_graph_ir(ws.graph()).unwrap();
        let raw = vec![5, 5, 5, 5, 9, 2, 2, 2, 2, 2, 0, 0, 7, 7];
        let ca = materialize_community_assignment(ws.graph(), &keys, &g, &raw).unwrap();
        assert_eq!(ca.community_count, 5);
        assert_eq!(ca.community_names, vec!["Box", "Run", "helper", "shapes/zplat.go", "shapes/methods.go"]);
        assert_eq!(ca.node_communities_vec, vec![2, 2, 2, 2, 5, 1, 1, 1, 1, 1, 3, 3, 4, 4]);
        let expected_files: BTreeMap<String, u32> = [
            ("app/extra.go", 2),
            ("app/main.go", 2),
            ("shapes/methods.go", 1),
            ("shapes/types.go", 1),
            ("shapes/util.go", 3),
            ("shapes/zplat.go", 4),
        ]
        .iter()
        .map(|(f, c)| (f.to_string(), *c))
        .collect();
        assert_eq!(ca.file_communities, expected_files);
        for (i, k) in keys.iter().enumerate() {
            assert_eq!(ca.node_communities[k], ca.node_communities_vec[i]);
        }
        // Raw label values are irrelevant; only membership matters.
        let relabeled: Vec<usize> = raw.iter().map(|&c| 100 - c).collect();
        assert_eq!(materialize_community_assignment(ws.graph(), &keys, &g, &relabeled).unwrap(), ca);
    }

    #[test]
    fn d3_p02_m_02_file_vote_ties_module_only_and_empty_files() {
        let ir = synthetic_ir();
        let (keys, g, _) = project_graph_ir(&ir).unwrap();
        // {a.<module>, g}, {f}, {b.<module>}, {h1}, {h2}
        let raw = vec![0, 1, 0, 2, 3, 4];
        let ca = materialize_community_assignment(&ir, &keys, &g, &raw).unwrap();
        assert_eq!(ca.community_names, vec!["a.x", "f", "b.x", "h1", "h2"]);
        assert_eq!(ca.node_communities_vec, vec![1, 2, 1, 3, 4, 5]);
        let files: Vec<(&str, u32)> = ca.file_communities.iter().map(|(f, &c)| (f.as_str(), c)).collect();
        assert_eq!(files, vec![("a.x", 1), ("b.x", 3), ("c.x", 0), ("d.x", 4)]);
    }

    #[test]
    fn d3_p02_m_03_hysteresis_reuse_force_recompute_and_stale_rejection() {
        let (s, m) = fixture();
        let ws = build(&s, &m);
        let ir = ws.graph();
        let cfg = LeidenConfig::default();
        let d0 = decide_or_recompute_communities(ir, None, CommunityPolicy::default(), &cfg).unwrap();
        assert!(d0.recomputed);
        assert_eq!(d0.assignment, detect_communities(ir, &cfg).unwrap());
        let d1 = decide_or_recompute_communities(ir, Some(&d0.cache_state), CommunityPolicy::default(), &cfg).unwrap();
        assert!(!d1.recomputed);
        assert_eq!(d1.edge_delta, 0);
        assert_eq!(d1.assignment, d0.assignment);
        assert_eq!(d1.cache_state, d0.cache_state);
        let d2 = decide_or_recompute_communities(ir, Some(&d0.cache_state), CommunityPolicy::ForceRecompute, &cfg).unwrap();
        assert!(d2.recomputed);
        assert_eq!(d2.assignment, d0.assignment);

        let mut st = d0.cache_state.clone();
        st.baseline_struct_edges_blake3[0] ^= 0xff;
        assert!(decide_or_recompute_communities(ir, Some(&st), CommunityPolicy::default(), &cfg).unwrap().recomputed,
            "Go structural digest mismatch must recompute");
        let mut st = d0.cache_state.clone();
        st.baseline_node_keys[1].push('x');
        assert!(decide_or_recompute_communities(ir, Some(&st), CommunityPolicy::default(), &cfg).unwrap().recomputed);
        let mut st = d0.cache_state.clone();
        st.baseline_node_communities[12] = st.baseline_node_communities[0];
        st.baseline_node_communities[13] = st.baseline_node_communities[0];
        assert!(decide_or_recompute_communities(ir, Some(&st), CommunityPolicy::default(), &cfg).unwrap().recomputed,
            "disconnected cached partition must be rejected");

        // A connected, structurally matching but semantically stale partition IS reused by design:
        // hysteresis cannot detect algorithm-generation staleness; only compatibility versioning can.
        let mut st = d0.cache_state.clone();
        st.baseline_node_communities = (0..st.baseline_node_keys.len() as u32).collect();
        let d3 = decide_or_recompute_communities(ir, Some(&st), CommunityPolicy::default(), &cfg).unwrap();
        assert!(!d3.recomputed);
        assert_eq!(d3.assignment.community_count as usize, st.baseline_node_keys.len());

        // Non-Go IR keeps historical reuse despite a structural digest mismatch.
        let syn = synthetic_ir();
        let ds = decide_or_recompute_communities(&syn, None, CommunityPolicy::default(), &cfg).unwrap();
        let mut sst = ds.cache_state.clone();
        sst.baseline_struct_edges_blake3[0] ^= 0xff;
        assert!(!decide_or_recompute_communities(&syn, Some(&sst), CommunityPolicy::default(), &cfg).unwrap().recomputed);
    }

    #[test]
    fn d3_p02_m_04_publish_reopen_hydrate_and_subsequent_edits() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        let (s, m) = fixture();
        write_ws(&ws, &s, &m);
        let cfg = LeidenConfig::default();
        let opts = PublishOptions::default();

        let r1 = GraphPublisher::publish_worktree(&ws, &graphs, &opts).unwrap();
        assert!(matches!(r1.outcome, PublishOutcome::Published { generation_id: 1, .. }));
        assert_eq!(r1.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
        assert!(r1.cache_stats.community_recomputed);
        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
        let cold1 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        let exp1 = decide_or_recompute_communities(cold1.graph(), None, CommunityPolicy::default(), &cfg).unwrap();
        assert_csr_matches(&layout, &exp1.assignment);

        let r2 = GraphPublisher::publish_worktree(&ws, &graphs, &opts).unwrap();
        assert!(matches!(r2.outcome, PublishOutcome::ReusedExisting { generation_id: 1, .. }));

        // Body-only edit: hydrated IR (cache Hit), identical structure -> hysteresis reuse.
        fs::write(ws.join("shapes/util.go"), "package shapes\n\nfunc helper() int { return 3 }\n").unwrap();
        let r3 = GraphPublisher::publish_worktree(&ws, &graphs, &opts).unwrap();
        assert!(matches!(r3.outcome, PublishOutcome::Published { generation_id: 2, .. }));
        assert_eq!(r3.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(r3.cache_stats.files_reparsed, 1);
        let cold2 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        let exp3 = decide_or_recompute_communities(cold2.graph(), Some(&exp1.cache_state), CommunityPolicy::default(), &cfg).unwrap();
        assert_eq!(r3.cache_stats.community_recomputed, exp3.recomputed);
        assert_csr_matches(&layout, &exp3.assignment);

        // Structural edit after hydration: new symbol -> recompute; hydrated == cold replay == cold detect.
        fs::write(
            ws.join("shapes/util.go"),
            "package shapes\n\nfunc helper() int { return 3 }\n\nfunc Twice() int { return helper() * 2 }\n",
        )
        .unwrap();
        let r4 = GraphPublisher::publish_worktree(&ws, &graphs, &opts).unwrap();
        assert!(matches!(r4.outcome, PublishOutcome::Published { generation_id: 3, .. }));
        assert_eq!(r4.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert!(r4.cache_stats.community_recomputed);
        let cold3 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        let exp4 = decide_or_recompute_communities(cold3.graph(), Some(&exp3.cache_state), CommunityPolicy::default(), &cfg).unwrap();
        assert!(exp4.recomputed);
        assert_eq!(exp4.assignment, detect_communities(cold3.graph(), &cfg).unwrap());
        assert_csr_matches(&layout, &exp4.assignment);

        // ForceRecompute publication on unchanged source bypasses fast-exit and recomputes identically.
        let r5 = GraphPublisher::publish_worktree_with_community_policy(&ws, &graphs, &opts, CommunityPolicy::ForceRecompute).unwrap();
        assert!(matches!(r5.outcome, PublishOutcome::Published { generation_id: 4, .. }));
        assert!(r5.cache_stats.community_recomputed);
        assert_csr_matches(&layout, &exp4.assignment);
    }
}
