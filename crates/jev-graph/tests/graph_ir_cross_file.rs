use jev_graph::{
    Confidence, EdgeProvenanceKind, GraphIr, InvalidationReason, IrEdge, IrInvariantError,
    PythonGraphBuilder, RelationKind, UnresolvedRefKind, UnresolvedRefReason,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn require_external_fixtures() -> bool {
    std::env::var("JEV_REQUIRE_EXTERNAL_FIXTURES").as_deref() == Ok("1")
}

#[test]
fn p2a3_python_auth_golden_ground_truth_and_provenance() {
    let fixture_dir = repo_root().join("tests/golden_fixtures/sample_repos/python_auth");
    let gt: Value =
        serde_json::from_str(&fs::read_to_string(fixture_dir.join("ground_truth.json")).unwrap())
            .unwrap();

    let builder = PythonGraphBuilder::build_full_from_dir(&fixture_dir).unwrap();
    let ir = builder.graph();
    ir.validate_invariants().unwrap();

    // 1. 7/7 ground-truth symbols present
    for sym in gt["symbols"].as_array().unwrap() {
        let f = sym["file"].as_str().unwrap();
        let n = sym["name"].as_str().unwrap();
        assert!(
            ir.nodes
                .values()
                .any(|node| node.file_path == f && node.qualified_name == n),
            "missing ground-truth symbol {f}::{n}"
        );
    }

    // 2. 4/4 ground-truth calls edges present with exact Extracted vs Inferred provenance
    for edge in gt["edges"].as_array().unwrap() {
        let src_prefix = edge["source"].as_str().unwrap();
        let dst_prefix = edge["target"].as_str().unwrap();
        let found = ir.edges.iter().find(|e| {
            e.relation == RelationKind::Calls
                && e.src.starts_with(src_prefix)
                && e.dst.starts_with(dst_prefix)
        });
        assert!(
            found.is_some(),
            "missing ground-truth call edge {src_prefix} -> {dst_prefix}"
        );
    }

    let validate_edge = ir
        .edges
        .iter()
        .find(|e| {
            e.relation == RelationKind::Calls
                && e.src.contains("AuthService.authenticate")
                && e.dst.contains("validate_token")
        })
        .unwrap();
    assert_eq!(validate_edge.confidence, Confidence::Extracted);
    assert_eq!(
        validate_edge.provenance.kind,
        EdgeProvenanceKind::ImportedDirectCall
    );

    let process_edge = ir
        .edges
        .iter()
        .find(|e| {
            e.relation == RelationKind::Calls
                && e.src.contains("validate_token")
                && e.dst.contains("JsonHandler.process")
        })
        .unwrap();
    assert_eq!(process_edge.confidence, Confidence::Inferred);
    assert_eq!(
        process_edge.provenance.kind,
        EdgeProvenanceKind::ReturnTypeMethodDispatch
    );

    let test_auth_edge = ir
        .edges
        .iter()
        .find(|e| {
            e.relation == RelationKind::Calls
                && e.src.contains("test_authenticate_valid")
                && e.dst.contains("AuthService.authenticate")
        })
        .unwrap();
    assert_eq!(test_auth_edge.confidence, Confidence::Inferred);
    assert_eq!(
        test_auth_edge.provenance.kind,
        EdgeProvenanceKind::ConstructorBindingMethodDispatch
    );

    // 3. Zero unresolved references on clean python_auth fixture
    assert!(
        ir.unresolved_references.is_empty(),
        "unexpected unresolved refs: {:?}",
        ir.unresolved_references
    );

    // 4. Direct & transitive reverse dependencies
    assert_eq!(
        ir.dependencies.direct_dependents("handlers.py"),
        BTreeSet::from(["auth.py".to_string()])
    );
    assert_eq!(
        ir.dependencies.transitive_dependents("handlers.py"),
        BTreeSet::from(["auth.py".to_string(), "tests/test_auth.py".to_string()])
    );
}

#[test]
fn p2a3_imports_relative_aliases_reexports_wildcards_and_cycles() {
    let mut sources = BTreeMap::new();
    sources.insert(
        "pkg/__init__.py".to_string(),
        b"from .core import helper as core_helper\nfrom .star_src import *\nfrom .cyc_a import cyc_sym\n"
            .to_vec(),
    );
    sources.insert(
        "pkg/core.py".to_string(),
        b"def helper() -> int:\n    return 1\n".to_vec(),
    );
    sources.insert(
        "pkg/star_src.py".to_string(),
        b"__all__ = ['pub_fn']\n\ndef pub_fn() -> int:\n    return 2\n\ndef hidden_fn() -> int:\n    return 3\n"
            .to_vec(),
    );
    sources.insert(
        "pkg/sub/user.py".to_string(),
        b"from .. import core_helper\nfrom ..core import helper as direct_h\nfrom ..star_src import *\nfrom .. import pub_fn\n\ndef run():\n    core_helper()\n    direct_h()\n    pub_fn()\n"
            .to_vec(),
    );
    // Conflicting wildcard imports -> AmbiguousTarget fail-closed
    sources.insert(
        "w1.py".to_string(),
        b"def clash() -> int:\n    return 1\n".to_vec(),
    );
    sources.insert(
        "w2.py".to_string(),
        b"def clash() -> int:\n    return 2\n".to_vec(),
    );
    sources.insert(
        "w_consumer.py".to_string(),
        b"from w1 import *\nfrom w2 import *\n\ndef use_clash():\n    clash()\n".to_vec(),
    );
    // Re-export cycle -> terminates cleanly with ReExportCycle
    sources.insert(
        "pkg/cyc_a.py".to_string(),
        b"from .cyc_b import cyc_sym\n".to_vec(),
    );
    sources.insert(
        "pkg/cyc_b.py".to_string(),
        b"from .cyc_a import cyc_sym\n".to_vec(),
    );

    let builder = PythonGraphBuilder::build_full_from_map(&sources).unwrap();
    let ir = builder.graph();
    ir.validate_invariants().unwrap();

    // Multi-hop re-export (`pkg/sub/user.py` -> `pkg/core.py::helper`) is Inferred / ReExportChainImport
    let reexport_call = ir
        .edges
        .iter()
        .find(|e| {
            e.relation == RelationKind::Calls
                && e.src == "pkg/sub/user.py::run#function"
                && e.dst == "pkg/core.py::helper#function"
                && e.provenance.kind == EdgeProvenanceKind::ReExportChainImport
        })
        .unwrap();
    assert_eq!(reexport_call.confidence, Confidence::Inferred);

    // Direct relative import call is Extracted / ImportedDirectCall
    let direct_call = ir
        .edges
        .iter()
        .find(|e| {
            e.relation == RelationKind::Calls
                && e.src == "pkg/sub/user.py::run#function"
                && e.dst == "pkg/core.py::helper#function"
                && e.provenance.kind == EdgeProvenanceKind::ImportedDirectCall
        })
        .unwrap();
    assert_eq!(direct_call.confidence, Confidence::Extracted);

    // Wildcard import respecting __all__
    assert!(ir.edges.iter().any(|e| {
        e.relation == RelationKind::Calls
            && e.src == "pkg/sub/user.py::run#function"
            && e.dst == "pkg/star_src.py::pub_fn#function"
            && e.confidence == Confidence::Inferred
            && e.provenance.kind == EdgeProvenanceKind::WildcardImportResolution
    }));
    assert!(!ir.edges.iter().any(|e| {
        e.provenance.site_file == "pkg/sub/user.py" && e.dst.contains("hidden_fn")
    }));

    // Conflicting wildcard fails closed into unresolved_references
    assert!(ir.unresolved_references.iter().any(|u| {
        u.file == "w_consumer.py"
            && u.kind == UnresolvedRefKind::Call
            && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
    }));
    assert!(!ir.edges.iter().any(|e| {
        e.src == "w_consumer.py::use_clash#function" && e.relation == RelationKind::Calls
    }));

    // Re-export cycle terminates cleanly and records ReExportCycle
    assert!(ir.unresolved_references.iter().any(|u| {
        u.file == "pkg/__init__.py" && u.reason == UnresolvedRefReason::ReExportCycle
    }));
}

#[test]
fn p2a3_inheritance_mro_super_self_and_overloads() {
    let mut sources = BTreeMap::new();
    sources.insert(
        "models.py".to_string(),
        b"from typing import Generic, TypeVar, overload\n\nT = TypeVar('T')\n\nclass User:\n    pass\n\nclass Repo(Generic[T]):\n    def base_save(self):\n        pass\n\nclass BaseAuth:\n    def audit(self):\n        pass\n\nclass ChildAuth(BaseAuth, Repo[User]):\n    def own(self):\n        pass\n\n    def check(self):\n        self.own()\n        self.audit()\n        self.base_save()\n        super().audit()\n\n@overload\ndef parse(x: int) -> bool: ...\n\n@overload\ndef parse(x: str) -> bool: ...\n\ndef parse(x):\n    return bool(x)\n\ndef use_child():\n    c = ChildAuth()\n    c.audit()\n    parse(1)\n"
            .to_vec(),
    );
    sources.insert(
        "cyc.py".to_string(),
        b"class A(B):\n    pass\n\nclass B(A):\n    def m(self):\n        self.missing()\n"
            .to_vec(),
    );

    let builder = PythonGraphBuilder::build_full_from_map(&sources).unwrap();
    let ir = builder.graph();
    ir.validate_invariants().unwrap();

    // Generic[T] stripped -> Inherits Repo, References User
    assert!(ir.edges.iter().any(|e| {
        e.relation == RelationKind::Inherits
            && e.src == "models.py::ChildAuth#class"
            && e.dst == "models.py::Repo#class"
            && e.confidence == Confidence::Extracted
    }));
    assert!(ir.edges.iter().any(|e| {
        e.relation == RelationKind::References
            && e.src == "models.py::ChildAuth#class"
            && e.dst == "models.py::User#class"
            && e.provenance.kind == EdgeProvenanceKind::TypeAnnotationReference
    }));

    // self.own() -> Extracted, self.audit() / self.base_save() / super().audit() -> Inferred
    assert!(ir.edges.iter().any(|e| {
        e.src == "models.py::ChildAuth.check#method"
            && e.dst == "models.py::ChildAuth.own#method"
            && e.confidence == Confidence::Extracted
            && e.provenance.kind == EdgeProvenanceKind::SelfDirectMethodCall
    }));
    assert!(ir.edges.iter().any(|e| {
        e.src == "models.py::ChildAuth.check#method"
            && e.dst == "models.py::BaseAuth.audit#method"
            && e.confidence == Confidence::Inferred
            && e.provenance.kind == EdgeProvenanceKind::InheritedMethodDispatch
    }));
    assert!(ir.edges.iter().any(|e| {
        e.src == "models.py::ChildAuth.check#method"
            && e.dst == "models.py::BaseAuth.audit#method"
            && e.confidence == Confidence::Inferred
            && e.provenance.kind == EdgeProvenanceKind::SuperMethodDispatch
    }));

    // Overload concrete implementation dispatch -> Inferred
    assert!(ir.edges.iter().any(|e| {
        e.src == "models.py::use_child#function"
            && e.dst.starts_with("models.py::parse#function#")
            && e.confidence == Confidence::Inferred
            && e.provenance.kind == EdgeProvenanceKind::OverloadImplementationDispatch
    }));

    // Cyclic inheritance terminates cleanly and records missing method as unresolved
    assert!(ir.unresolved_references.iter().any(|u| {
        u.file == "cyc.py" && u.kind == UnresolvedRefKind::Call && u.raw_target == "self.missing"
    }));
}

#[test]
fn p2a3_epistemic_honesty_invariants_and_dynamic_fail_closed() {
    let mut sources = BTreeMap::new();
    sources.insert(
        "ep.py".to_string(),
        b"class Svc:\n    def run(self):\n        pass\n\ndef make_unannotated():\n    s = Svc()\n    return s\n\ndef helper():\n    pass\n\ndef caller(typed_svc: Svc, dyn_obj, dispatch):\n    c = Svc()\n    c.run()\n    typed_svc.run()\n    u = make_unannotated()\n    u.run()\n    fn_alias = helper\n    fn_alias()\n    dyn_obj.run()\n    dispatch['k']()\n\ndef cond_ambig(flag: bool):\n    if flag:\n        f = helper\n    else:\n        f = make_unannotated\n    f()\n"
            .to_vec(),
    );

    let builder = PythonGraphBuilder::build_full_from_map(&sources).unwrap();
    let ir = builder.graph();
    ir.validate_invariants().unwrap();

    // Callable alias -> IndirectCall + Inferred
    assert!(ir.edges.iter().any(|e| {
        e.src == "ep.py::caller#function"
            && e.dst == "ep.py::helper#function"
            && e.relation == RelationKind::IndirectCall
            && e.confidence == Confidence::Inferred
            && e.provenance.kind == EdgeProvenanceKind::LocalCallableAlias
    }));

    // All static-inference call dispatches carry Confidence::Inferred
    for kind in [
        EdgeProvenanceKind::ConstructorBindingMethodDispatch,
        EdgeProvenanceKind::TypeAnnotationMethodDispatch,
        EdgeProvenanceKind::InferredReturnCalleeMethodDispatch,
    ] {
        assert!(
            ir.edges
                .iter()
                .any(|e| e.provenance.kind == kind && e.confidence == Confidence::Inferred),
            "expected Inferred edge with provenance {kind:?}"
        );
    }

    // Dynamic receiver, dynamic callee, and ambiguous conditional binding fail closed
    assert!(ir.unresolved_references.iter().any(|u| {
        u.raw_target == "dyn_obj.run" && u.reason == UnresolvedRefReason::DynamicReceiver
    }));
    assert!(ir.unresolved_references.iter().any(|u| {
        u.raw_target == "dispatch['k']" && u.reason == UnresolvedRefReason::DynamicCallee
    }));
    assert!(ir.unresolved_references.iter().any(|u| {
        u.raw_target == "f" && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
    }));

    // Negative invariant tests on GraphIr::validate_invariants()
    let mut bad_conf: GraphIr = ir.clone();
    bad_conf.edges.insert(IrEdge {
        src: "ep.py::caller#function".to_string(),
        dst: "ep.py::helper#function".to_string(),
        relation: RelationKind::IndirectCall,
        confidence: Confidence::Extracted, // mismatch!
        provenance: jev_graph::EdgeProvenance {
            kind: EdgeProvenanceKind::LocalCallableAlias,
            site_file: "ep.py".to_string(),
            site_line: 1,
            evidence: vec![],
        },
    });
    assert!(matches!(
        bad_conf.validate_invariants(),
        Err(IrInvariantError::ConfidenceProvenanceMismatch { .. })
    ));

    let mut bad_dangling: GraphIr = ir.clone();
    bad_dangling.edges.insert(IrEdge::new(
        "ep.py::caller#function",
        "missing.py::ghost#function",
        RelationKind::Calls,
        EdgeProvenanceKind::ImportedDirectCall,
        "ep.py",
        1,
        vec![],
    ));
    assert!(matches!(
        bad_dangling.validate_invariants(),
        Err(IrInvariantError::DanglingEdgeTarget { .. })
    ));

    let mut bad_rev: GraphIr = ir.clone();
    bad_rev
        .dependencies
        .forward_deps
        .insert("ep.py".to_string(), BTreeSet::from(["other.py".to_string()]));
    assert!(matches!(
        bad_rev.validate_invariants(),
        Err(IrInvariantError::ReverseDepMismatch { .. })
    ));
}

#[test]
fn p2a3_p1_ir_01_conservative_invalidation_and_mutation_tests() {
    // Mutation A: unannotated local-var return change (`ImplA` -> `ImplB`)
    // Mutation B: module-level alias change (`ACTIVE = ServiceA` -> `ACTIVE = ServiceB`)
    // Mutation C: pure ordinary comment edit (unchanged importer reused)
    let mut sources = BTreeMap::new();
    sources.insert(
        "provider.py".to_string(),
        b"class ImplA:\n    def run(self):\n        pass\n\nclass ImplB:\n    def run(self):\n        pass\n\ndef make_handler():\n    h = ImplA()\n    return h\n\nACTIVE = ImplA\n"
            .to_vec(),
    );
    sources.insert(
        "consumer.py".to_string(),
        b"from provider import make_handler, ACTIVE\n\ndef exec_flow():\n    h = make_handler()\n    h.run()\n    a = ACTIVE()\n    a.run()\n"
            .to_vec(),
    );

    let mut inc = PythonGraphBuilder::build_full_from_map(&sources).unwrap();
    assert!(inc.graph().edges.iter().any(|e| {
        e.src == "consumer.py::exec_flow#function" && e.dst == "provider.py::ImplA.run#method"
    }));

    // Mutation A + B in provider.py
    let mut updated = BTreeMap::new();
    let new_provider = b"class ImplA:\n    def run(self):\n        pass\n\nclass ImplB:\n    def run(self):\n        pass\n\ndef make_handler():\n    h = ImplB()\n    return h\n\nACTIVE = ImplB\n"
        .to_vec();
    updated.insert("provider.py".to_string(), new_provider.clone());
    let report = inc.apply_changes(&updated, &BTreeSet::new()).unwrap();

    assert!(report.conservative_fallback_triggered);
    assert!(report.reresolved_files.contains("consumer.py"));
    assert!(report.invalidations.iter().any(|rec| {
        rec.file == "provider.py"
            && rec
                .reasons
                .contains(&InvalidationReason::ConservativeApproximateMetadata)
    }));

    sources.insert("provider.py".to_string(), new_provider);
    let full = PythonGraphBuilder::build_full_from_map(&sources).unwrap();
    assert_eq!(inc.graph(), full.graph());
    assert!(inc.graph().edges.iter().any(|e| {
        e.src == "consumer.py::exec_flow#function" && e.dst == "provider.py::ImplB.run#method"
    }));
    assert!(!inc.graph().edges.iter().any(|e| {
        e.src == "consumer.py::exec_flow#function" && e.dst == "provider.py::ImplA.run#method"
    }));

    // Mutation C: pure ordinary comment edit in provider.py -> consumer.py reused!
    let commented_provider = b"# pure comment edit\nclass ImplA:\n    def run(self):\n        pass\n\nclass ImplB:\n    def run(self):\n        pass\n\ndef make_handler():\n    h = ImplB()\n    return h\n\nACTIVE = ImplB\n"
        .to_vec();
    let mut updated_c = BTreeMap::new();
    updated_c.insert("provider.py".to_string(), commented_provider.clone());
    let rep_c = inc.apply_changes(&updated_c, &BTreeSet::new()).unwrap();
    assert!(!rep_c.conservative_fallback_triggered);
    assert!(rep_c.unchanged_reused_files.contains("consumer.py"));
    sources.insert("provider.py".to_string(), commented_provider);
    let full_c = PythonGraphBuilder::build_full_from_map(&sources).unwrap();
    assert_eq!(inc.graph(), full_c.graph());
}

#[test]
fn p2a3_incremental_vs_full_rebuild_equivalence_full_lifecycle() {
    let mut sources = BTreeMap::new();
    sources.insert(
        "a.py".to_string(),
        b"class X:\n    def op(self):\n        pass\n\nclass Y:\n    def op(self):\n        pass\n\ndef get_val() -> X:\n    return X()\n"
            .to_vec(),
    );
    sources.insert(
        "b.py".to_string(),
        b"from a import get_val\n\ndef mid():\n    return get_val()\n"
            .to_vec(),
    );
    sources.insert(
        "c.py".to_string(),
        b"from b import mid\nfrom missing_mod import later_fn\n\ndef leaf():\n    v = mid()\n    v.op()\n    later_fn()\n"
            .to_vec(),
    );

    let mut inc = PythonGraphBuilder::build_full_from_map(&sources).unwrap();
    let assert_equiv = |inc_b: &PythonGraphBuilder, map: &BTreeMap<String, Vec<u8>>| {
        let full = PythonGraphBuilder::build_full_from_map(map).unwrap();
        assert_eq!(inc_b.graph(), full.graph());
        inc_b.graph().validate_invariants().unwrap();
    };
    assert_equiv(&inc, &sources);

    // Step 1: 3-hop return-type change in a.py (`X` -> `Y`)
    sources.insert(
        "a.py".to_string(),
        b"class X:\n    def op(self):\n        pass\n\nclass Y:\n    def op(self):\n        pass\n\ndef get_val() -> Y:\n    return Y()\n"
            .to_vec(),
    );
    inc.apply_changes(
        &BTreeMap::from([("a.py".to_string(), sources["a.py"].clone())]),
        &BTreeSet::new(),
    )
    .unwrap();
    assert_equiv(&inc, &sources);

    // Step 2: Add previously missing module `missing_mod.py` -> waiter `c.py` wakes up!
    sources.insert(
        "missing_mod.py".to_string(),
        b"def later_fn():\n    return 1\n".to_vec(),
    );
    let add_rep = inc
        .apply_changes(
            &BTreeMap::from([(
                "missing_mod.py".to_string(),
                sources["missing_mod.py"].clone(),
            )]),
            &BTreeSet::new(),
        )
        .unwrap();
    assert!(add_rep.reresolved_files.contains("c.py"));
    assert_equiv(&inc, &sources);

    // Step 3: Introduce syntax error in `b.py`
    sources.insert(
        "b.py".to_string(),
        b"from a import get_val\n\ndef mid(:\n    return get_val()\n".to_vec(),
    );
    inc.apply_changes(
        &BTreeMap::from([("b.py".to_string(), sources["b.py"].clone())]),
        &BTreeSet::new(),
    )
    .unwrap();
    assert_equiv(&inc, &sources);

    // Step 4: Repair syntax error in `b.py`
    sources.insert(
        "b.py".to_string(),
        b"from a import get_val\n\ndef mid():\n    return get_val()\n".to_vec(),
    );
    inc.apply_changes(
        &BTreeMap::from([("b.py".to_string(), sources["b.py"].clone())]),
        &BTreeSet::new(),
    )
    .unwrap();
    assert_equiv(&inc, &sources);

    // Step 5: Turn unique `later_fn` into SnapshotOrdinalOnly conditional duplicate -> fail-closed
    sources.insert(
        "missing_mod.py".to_string(),
        b"if True:\n    def later_fn():\n        return 1\nelse:\n    def later_fn():\n        return 2\n"
            .to_vec(),
    );
    inc.apply_changes(
        &BTreeMap::from([(
            "missing_mod.py".to_string(),
            sources["missing_mod.py"].clone(),
        )]),
        &BTreeSet::new(),
    )
    .unwrap();
    assert_equiv(&inc, &sources);
    assert!(!inc.graph().edges.iter().any(|e| {
        e.src == "c.py::leaf#function"
            && e.dst.contains("later_fn")
            && e.confidence == Confidence::Extracted
    }));

    // Step 6: Rename/delete intermediate module `b.py` -> `b2.py`
    let b_bytes = sources.remove("b.py").unwrap();
    sources.insert("b2.py".to_string(), b_bytes);
    inc.apply_changes(
        &BTreeMap::from([("b2.py".to_string(), sources["b2.py"].clone())]),
        &BTreeSet::from(["b.py".to_string()]),
    )
    .unwrap();
    assert_equiv(&inc, &sources);
}

#[test]
fn p2a3_determinism_across_file_ordering() {
    let entries = [
        ("z_mod.py", b"from a_mod import alpha\n\ndef zeta():\n    alpha()\n".as_slice()),
        ("a_mod.py", b"def alpha():\n    return 1\n".as_slice()),
        ("m_mod.py", b"from z_mod import zeta\n\ndef mu():\n    zeta()\n".as_slice()),
    ];

    let fwd: BTreeMap<String, Vec<u8>> = entries
        .iter()
        .map(|(k, v)| ((*k).to_string(), v.to_vec()))
        .collect();
    let rev: BTreeMap<String, Vec<u8>> = entries
        .iter()
        .rev()
        .map(|(k, v)| ((*k).to_string(), v.to_vec()))
        .collect();

    let g1 = PythonGraphBuilder::build_full_from_map(&fwd)
        .unwrap()
        .into_graph();
    let g2 = PythonGraphBuilder::build_full_from_map(&rev)
        .unwrap()
        .into_graph();
    assert_eq!(g1, g2);
    assert_eq!(
        serde_json::to_string(&g1).unwrap(),
        serde_json::to_string(&g2).unwrap()
    );
}

#[test]
fn p2a3_real_corpus_jev_suite_installer_scripts_and_incremental_equivalence() {
    let scripts_dir = repo_root().parent().unwrap().join("jev-suite-installer/scripts");
    if !scripts_dir.is_dir() {
        if require_external_fixtures() {
            panic!(
                "JEV_REQUIRE_EXTERNAL_FIXTURES=1 but missing {}",
                scripts_dir.display()
            );
        }
        eprintln!(
            "SKIPPED_EXTERNAL_FIXTURE: missing {}",
            scripts_dir.display()
        );
        return;
    }

    let mut sources = jev_graph::python_ir::collect_python_sources(&scripts_dir);
    assert!(sources.len() >= 4, "expected >= 4 python files");

    let mut inc = PythonGraphBuilder::build_full_from_map(&sources).unwrap();
    let ir = inc.graph();
    ir.validate_invariants().unwrap();
    assert!(
        ir.nodes.len() >= 100,
        "expected >= 100 nodes in jev-suite-installer/scripts, got {}",
        ir.nodes.len()
    );
    assert!(
        ir.edges.iter().any(|e| e.relation == RelationKind::Calls),
        "expected Calls edges in jev-suite-installer/scripts"
    );

    // Simulate in-memory incremental edit to a shared module (`jev_client.py` or first .py file)
    let target_file = sources
        .keys()
        .find(|k| k.ends_with("jev_client.py"))
        .or_else(|| sources.keys().next())
        .unwrap()
        .clone();
    let mut edited = sources[&target_file].clone();
    edited.extend_from_slice(b"\ndef __phase2a3_probe_fn():\n    return 42\n");
    sources.insert(target_file.clone(), edited.clone());

    inc.apply_changes(
        &BTreeMap::from([(target_file, edited)]),
        &BTreeSet::new(),
    )
    .unwrap();
    let full = PythonGraphBuilder::build_full_from_map(&sources).unwrap();
    assert_eq!(inc.graph(), full.graph());
    inc.graph().validate_invariants().unwrap();
}
