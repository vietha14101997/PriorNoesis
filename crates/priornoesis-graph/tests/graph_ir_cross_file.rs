#![cfg(feature = "lang-python")]

use priornoesis_graph::{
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
        provenance: priornoesis_graph::EdgeProvenance {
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

    let mut sources = priornoesis_graph::python_ir::collect_python_sources(&scripts_dir);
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

    // Simulate in-memory incremental edit to a shared module (`priornoesis_client.py` or first .py file)
    let target_file = sources
        .keys()
        .find(|k| k.ends_with("priornoesis_client.py"))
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

fn assert_inc_eq_full(inc: &PythonGraphBuilder, sources: &BTreeMap<String, Vec<u8>>) {
    let full = PythonGraphBuilder::build_full_from_map(sources).unwrap();
    assert_eq!(inc.graph(), full.graph());
    inc.graph().validate_invariants().unwrap();
}

#[test]
fn p2a3_h1_module_precedence_invalidation_bidirectional_and_reexports() {
    // (a) .pyi -> add .py -> delete .py (bidirectional)
    let mut sources = BTreeMap::from([
        (
            "service.pyi".to_string(),
            b"def ping() -> int: ...\n".to_vec(),
        ),
        (
            "consumer.py".to_string(),
            b"from service import ping\n\ndef run():\n    ping()\n".to_vec(),
        ),
    ]);
    let mut inc = PythonGraphBuilder::build_full_from_map(&sources).unwrap();
    assert!(inc.graph().edges.iter().any(|e| {
        e.src == "consumer.py::run#function" && e.dst == "service.pyi::ping#function"
    }));

    sources.insert(
        "service.py".to_string(),
        b"def ping() -> int:\n    return 1\n".to_vec(),
    );
    let rep_add_py = inc
        .apply_changes(
            &BTreeMap::from([("service.py".to_string(), sources["service.py"].clone())]),
            &BTreeSet::new(),
        )
        .unwrap();
    assert!(rep_add_py.reresolved_files.contains("consumer.py"));
    assert!(rep_add_py.invalidations.iter().any(|r| {
        r.file == "consumer.py"
            && r.reasons
                .contains(&InvalidationReason::ModuleResolutionPrecedenceChanged)
    }));
    assert!(inc.graph().edges.iter().any(|e| {
        e.src == "consumer.py::run#function" && e.dst == "service.py::ping#function"
    }));
    assert!(!inc.graph().edges.iter().any(|e| {
        e.src == "consumer.py::run#function" && e.dst.starts_with("service.pyi::")
    }));
    assert_inc_eq_full(&inc, &sources);

    sources.remove("service.py");
    inc.apply_changes(&BTreeMap::new(), &BTreeSet::from(["service.py".to_string()]))
        .unwrap();
    assert!(inc.graph().edges.iter().any(|e| {
        e.src == "consumer.py::run#function" && e.dst == "service.pyi::ping#function"
    }));
    assert_inc_eq_full(&inc, &sources);

    // (b) src/pkg/mod.py -> add pkg/mod.py -> delete pkg/mod.py (bidirectional)
    let mut src_sources = BTreeMap::from([
        (
            "src/pkg/mod.py".to_string(),
            b"def op() -> int:\n    return 1\n".to_vec(),
        ),
        (
            "app.py".to_string(),
            b"from pkg.mod import op\n\ndef main():\n    op()\n".to_vec(),
        ),
    ]);
    let mut src_inc = PythonGraphBuilder::build_full_from_map(&src_sources).unwrap();
    assert!(src_inc.graph().edges.iter().any(|e| {
        e.src == "app.py::main#function" && e.dst == "src/pkg/mod.py::op#function"
    }));
    src_sources.insert(
        "pkg/mod.py".to_string(),
        b"def op() -> int:\n    return 2\n".to_vec(),
    );
    src_inc
        .apply_changes(
            &BTreeMap::from([("pkg/mod.py".to_string(), src_sources["pkg/mod.py"].clone())]),
            &BTreeSet::new(),
        )
        .unwrap();
    assert!(src_inc.graph().edges.iter().any(|e| {
        e.src == "app.py::main#function" && e.dst == "pkg/mod.py::op#function"
    }));
    assert!(!src_inc.graph().edges.iter().any(|e| {
        e.src == "app.py::main#function" && e.dst.starts_with("src/pkg/mod.py::")
    }));
    assert_inc_eq_full(&src_inc, &src_sources);

    src_sources.remove("pkg/mod.py");
    src_inc
        .apply_changes(&BTreeMap::new(), &BTreeSet::from(["pkg/mod.py".to_string()]))
        .unwrap();
    assert!(src_inc.graph().edges.iter().any(|e| {
        e.src == "app.py::main#function" && e.dst == "src/pkg/mod.py::op#function"
    }));
    assert_inc_eq_full(&src_inc, &src_sources);

    // (c) pkg/__init__.py symbol shadowed by adding pkg/sub.py, then restored by deleting pkg/sub.py
    let mut pkg_sources = BTreeMap::from([
        (
            "pkg/__init__.py".to_string(),
            b"def sub() -> int:\n    return 1\n".to_vec(),
        ),
        (
            "use_pkg.py".to_string(),
            b"from pkg import sub\n".to_vec(),
        ),
    ]);
    let mut pkg_inc = PythonGraphBuilder::build_full_from_map(&pkg_sources).unwrap();
    assert!(pkg_inc.graph().edges.iter().any(|e| {
        e.src == "use_pkg.py::<module>#module" && e.dst == "pkg/__init__.py::sub#function"
    }));
    pkg_sources.insert("pkg/sub.py".to_string(), b"def helper():\n    pass\n".to_vec());
    pkg_inc
        .apply_changes(
            &BTreeMap::from([("pkg/sub.py".to_string(), pkg_sources["pkg/sub.py"].clone())]),
            &BTreeSet::new(),
        )
        .unwrap();
    assert!(pkg_inc.graph().edges.iter().any(|e| {
        e.src == "use_pkg.py::<module>#module" && e.dst == "pkg/sub.py::<module>#module"
    }));
    assert_inc_eq_full(&pkg_inc, &pkg_sources);

    pkg_sources.remove("pkg/sub.py");
    pkg_inc
        .apply_changes(&BTreeMap::new(), &BTreeSet::from(["pkg/sub.py".to_string()]))
        .unwrap();
    assert!(pkg_inc.graph().edges.iter().any(|e| {
        e.src == "use_pkg.py::<module>#module" && e.dst == "pkg/__init__.py::sub#function"
    }));
    assert_inc_eq_full(&pkg_inc, &pkg_sources);

    // (d) & (e) Re-export chain precedence (.pyi -> .py) AND missing module appearing via re-export
    let mut re_sources = BTreeMap::from([
        (
            "svc.pyi".to_string(),
            b"def check() -> int: ...\n".to_vec(),
        ),
        (
            "reexporter.py".to_string(),
            b"from svc import check\nfrom later_mod import later_fn\n".to_vec(),
        ),
        (
            "caller.py".to_string(),
            b"from reexporter import check, later_fn\n\ndef go():\n    check()\n    later_fn()\n"
                .to_vec(),
        ),
    ]);
    let mut re_inc = PythonGraphBuilder::build_full_from_map(&re_sources).unwrap();
    re_sources.insert("svc.py".to_string(), b"def check() -> int:\n    return 1\n".to_vec());
    re_sources.insert(
        "later_mod.py".to_string(),
        b"def later_fn() -> int:\n    return 2\n".to_vec(),
    );
    re_inc
        .apply_changes(
            &BTreeMap::from([
                ("svc.py".to_string(), re_sources["svc.py"].clone()),
                ("later_mod.py".to_string(), re_sources["later_mod.py"].clone()),
            ]),
            &BTreeSet::new(),
        )
        .unwrap();
    assert!(re_inc.graph().edges.iter().any(|e| {
        e.src == "caller.py::go#function" && e.dst == "svc.py::check#function"
    }));
    assert!(re_inc.graph().edges.iter().any(|e| {
        e.src == "caller.py::go#function" && e.dst == "later_mod.py::later_fn#function"
    }));
    assert_inc_eq_full(&re_inc, &re_sources);
}

#[test]
fn p2a3_h2_scoped_import_binding_identity_lexical_rules_and_export_isolation() {
    let sources = BTreeMap::from([
        ("mod_a.py".to_string(), b"def run():\n    return 1\n".to_vec()),
        ("mod_b.py".to_string(), b"def run():\n    return 2\n".to_vec()),
        ("mod_star.py".to_string(), b"def star_fn():\n    return 3\n".to_vec()),
        (
            "mod_hidden.py".to_string(),
            b"def hidden():\n    from mod_a import run as secret\n    return secret()\n"
                .to_vec(),
        ),
        (
            "test_scopes.py".to_string(),
            b"from mod_star import *\n\ndef f1():\n    from mod_a import run\n    run()\n\ndef f2():\n    from mod_b import run\n    run()\n\ndef rebind_seq():\n    from mod_a import run\n    run()\n    from mod_b import run\n    run()\n\ndef cond_ambig(flag: bool):\n    if flag:\n        from mod_a import run\n    else:\n        from mod_b import run\n    run()\n\ndef partial_unres(flag: bool):\n    if flag:\n        from mod_a import run\n    else:\n        from missing_mod import run\n    run()\n\ndef shadow_local():\n    from mod_a import run\n    def inner():\n        def run():\n            pass\n        run()\n\ndef unbound_before_def():\n    run()\n    from mod_a import run\n\ndef star_unbound_before_def():\n    star_fn()\n    star_fn = 1\n\ndef closure_owner():\n    from mod_a import run\n    def nested():\n        run()\n\ndef missing_global():\n    global no_such_global\n    no_such_global()\n"
                .to_vec(),
        ),
        (
            "leak_check.py".to_string(),
            b"from mod_hidden import secret\nfrom mod_hidden import *\n\ndef use_leak():\n    secret()\n"
                .to_vec(),
        ),
    ]);

    let builder = PythonGraphBuilder::build_full_from_map(&sources).unwrap();
    let ir = builder.graph();
    ir.validate_invariants().unwrap();

    // Same alias in different functions -> distinct targets
    assert!(ir.edges.iter().any(|e| {
        e.src == "test_scopes.py::f1#function"
            && e.dst == "mod_a.py::run#function"
            && e.relation == RelationKind::Calls
    }));
    assert!(!ir.edges.iter().any(|e| {
        e.src == "test_scopes.py::f1#function" && e.dst == "mod_b.py::run#function"
    }));
    assert!(ir.edges.iter().any(|e| {
        e.src == "test_scopes.py::f2#function"
            && e.dst == "mod_b.py::run#function"
            && e.relation == RelationKind::Calls
    }));

    // Byte-position rebinding within one scope
    assert!(ir.edges.iter().any(|e| {
        e.src == "test_scopes.py::rebind_seq#function"
            && e.dst == "mod_a.py::run#function"
            && e.provenance.site_line == 13
    }));
    assert!(ir.edges.iter().any(|e| {
        e.src == "test_scopes.py::rebind_seq#function"
            && e.dst == "mod_b.py::run#function"
            && e.provenance.site_line == 15
    }));

    // Conditional ambiguity & partial unresolved candidates MUST fail closed (0 Calls edges)
    for fn_name in ["cond_ambig", "partial_unres"] {
        let src_k = format!("test_scopes.py::{fn_name}#function");
        assert!(!ir.edges.iter().any(|e| e.src == src_k && e.relation == RelationKind::Calls));
        assert!(ir.unresolved_references.iter().any(|u| {
            u.enclosing_symbol.as_deref() == Some(src_k.as_str())
                && u.kind == UnresolvedRefKind::Call
                && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
        }));
    }

    // Lexical shadowing -> local inner.run
    assert!(ir.edges.iter().any(|e| {
        e.src == "test_scopes.py::shadow_local.inner#function"
            && e.dst == "test_scopes.py::shadow_local.inner.run#function"
    }));

    // UnboundBeforeDefinition & DeclaredGlobalNotFound -> fail closed (never leak wildcard!)
    for fn_name in [
        "unbound_before_def",
        "star_unbound_before_def",
        "missing_global",
    ] {
        let src_k = format!("test_scopes.py::{fn_name}#function");
        assert!(!ir.edges.iter().any(|e| e.src == src_k && e.relation == RelationKind::Calls));
        assert!(ir.unresolved_references.iter().any(|u| {
            u.enclosing_symbol.as_deref() == Some(src_k.as_str())
                && u.kind == UnresolvedRefKind::Call
                && u.reason == UnresolvedRefReason::UnboundName
        }));
    }

    // Closure ownership -> resolves outer function's import binding
    assert!(ir.edges.iter().any(|e| {
        e.src == "test_scopes.py::closure_owner.nested#function"
            && e.dst == "mod_a.py::run#function"
    }));

    // Function-local import MUST NOT leak through direct or wildcard module export
    assert!(!ir.edges.iter().any(|e| {
        e.provenance.site_file == "leak_check.py" && e.dst == "mod_a.py::run#function"
    }));
    assert!(ir.unresolved_references.iter().any(|u| {
        u.file == "leak_check.py"
            && u.kind == UnresolvedRefKind::Import
            && u.reason == UnresolvedRefReason::SymbolNotFoundInModule
    }));
}

#[test]
fn p2a3_h3_c3_mro_antishadowing_super_and_hierarchy_invalidation() {
    // 1. BFS-vs-C3: D(B, C) where B(A) and A.run, C.run -> C3 selects A.run (BFS would pick C.run!)
    let mut sources = BTreeMap::from([
        (
            "hier.py".to_string(),
            b"class A:\n    def run(self):\n        pass\n\nclass B(A):\n    pass\n\nclass C:\n    def run(self):\n        pass\n\nclass D(B, C):\n    def go(self):\n        self.run()\n        super().run()\n\nclass Base:\n    def m(self):\n        pass\n\nclass Left(Base):\n    pass\n\nclass Right(Base):\n    def m(self):\n        pass\n\nclass Bottom(Left, Right):\n    def call_m(self):\n        self.m()\n\nclass X(A, B):\n    pass\n"
                .to_vec(),
        ),
        (
            "bad_mro.py".to_string(),
            b"class P:\n    pass\nclass Q:\n    pass\nclass R1(P, Q):\n    def f(self):\n        pass\nclass R2(Q, P):\n    pass\nclass Inconsistent(R1, R2):\n    def test(self):\n        self.f()\n"
                .to_vec(),
        ),
        (
            "unres_base.py".to_string(),
            b"class KnownBase:\n    def run(self):\n        pass\n\nclass Child(UnknownBase, KnownBase):\n    def own(self):\n        pass\n    def test(self):\n        self.own()\n        self.run()\n"
                .to_vec(),
        ),
        (
            "shadow.py".to_string(),
            b"class Generic:\n    def run(self):\n        pass\n\nclass Sub(Generic):\n    def test(self):\n        self.run()\n"
                .to_vec(),
        ),
    ]);

    let mut inc = PythonGraphBuilder::build_full_from_map(&sources).unwrap();
    let ir = inc.graph();
    ir.validate_invariants().unwrap();

    // C3 selects A.run for D(B, C)
    assert!(ir.edges.iter().any(|e| {
        e.src == "hier.py::D.go#method"
            && e.dst == "hier.py::A.run#method"
            && e.confidence == Confidence::Inferred
            && e.provenance.kind == EdgeProvenanceKind::InheritedMethodDispatch
    }));
    assert!(ir.edges.iter().any(|e| {
        e.src == "hier.py::D.go#method"
            && e.dst == "hier.py::A.run#method"
            && e.confidence == Confidence::Inferred
            && e.provenance.kind == EdgeProvenanceKind::SuperMethodDispatch
    }));
    assert!(!ir.edges.iter().any(|e| {
        e.src == "hier.py::D.go#method" && e.dst == "hier.py::C.run#method"
    }));

    // Diamond selects Right.m for Bottom(Left, Right)
    assert!(ir.edges.iter().any(|e| {
        e.src == "hier.py::Bottom.call_m#method"
            && e.dst == "hier.py::Right.m#method"
            && e.confidence == Confidence::Inferred
    }));

    // Inconsistent C3 hierarchy fails closed on inherited lookup
    assert!(!ir.edges.iter().any(|e| {
        e.src == "bad_mro.py::Inconsistent.test#method" && e.relation == RelationKind::Calls
    }));
    assert!(ir.unresolved_references.iter().any(|u| {
        u.enclosing_symbol.as_deref() == Some("bad_mro.py::Inconsistent.test#method")
            && u.reason == UnresolvedRefReason::DynamicReceiver
    }));

    // Unresolved direct base does NOT silently skip to KnownBase, while Child.own still resolves
    assert!(ir.edges.iter().any(|e| {
        e.src == "unres_base.py::Child.test#method"
            && e.dst == "unres_base.py::Child.own#method"
    }));
    assert!(!ir.edges.iter().any(|e| {
        e.src == "unres_base.py::Child.test#method"
            && e.dst == "unres_base.py::KnownBase.run#method"
    }));

    // Anti-shadowing: repo `class Generic` is NOT skipped!
    assert!(ir.edges.iter().any(|e| {
        e.src == "shadow.py::Sub.test#method" && e.dst == "shadow.py::Generic.run#method"
    }));

    // Base-order mutation D(B, C) -> D(C, B) switches to C.run and incremental == full
    let updated_hier = String::from_utf8(sources["hier.py"].clone())
        .unwrap()
        .replace("class D(B, C):", "class D(C, B):")
        .into_bytes();
    sources.insert("hier.py".to_string(), updated_hier.clone());
    inc.apply_changes(
        &BTreeMap::from([("hier.py".to_string(), updated_hier)]),
        &BTreeSet::new(),
    )
    .unwrap();
    assert!(inc.graph().edges.iter().any(|e| {
        e.src == "hier.py::D.go#method" && e.dst == "hier.py::C.run#method"
    }));
    assert_inc_eq_full(&inc, &sources);
}

#[test]
fn p2a3_h4_module_body_fp_p0_ast_01_r1_normalization_and_conservative_invalidation() {
    let literal_pairs: [(&str, &str, &str); 6] = [
        (
            "str_ws",
            "def tok() -> str:\n    return \" \"\n",
            "def tok() -> str:\n    return \"  \"\n",
        ),
        (
            "bytes_ws",
            "def tok() -> bytes:\n    return b\" \"\n",
            "def tok() -> bytes:\n    return b\"  \"\n",
        ),
        (
            "multiline",
            "def tok() -> str:\n    return \"\"\" \n\"\"\"\n",
            "def tok() -> str:\n    return \"\"\"  \n\"\"\"\n",
        ),
        (
            "escape_bearing",
            "def tok() -> str:\n    return \"a\\t b\"\n",
            "def tok() -> str:\n    return \"a\\t  b\"\n",
        ),
        (
            "fstring_lit",
            "def tok(x: int) -> str:\n    return f\" {x} \"\n",
            "def tok(x: int) -> str:\n    return f\"  {x} \"\n",
        ),
        (
            "fstring_fmt",
            "def tok(x: int) -> str:\n    return f\"{x: >5}\"\n",
            "def tok(x: int) -> str:\n    return f\"{x:  >5}\"\n",
        ),
    ];

    for (label, src_a, src_b) in literal_pairs {
        let mut sources = BTreeMap::from([
            ("lit.py".to_string(), src_a.as_bytes().to_vec()),
            (
                "user.py".to_string(),
                b"from lit import tok\n\ndef run():\n    tok()\n".to_vec(),
            ),
        ]);
        let mut inc = PythonGraphBuilder::build_full_from_map(&sources).unwrap();
        let fp_a = inc.graph().files["lit.py"].body_fp.clone();

        sources.insert("lit.py".to_string(), src_b.as_bytes().to_vec());
        let rep = inc
            .apply_changes(
                &BTreeMap::from([("lit.py".to_string(), src_b.as_bytes().to_vec())]),
                &BTreeSet::new(),
            )
            .unwrap();
        let fp_b = inc.graph().files["lit.py"].body_fp.clone();

        assert_ne!(
            fp_a, fp_b,
            "P0-AST-01-R1 collision in module body_fp for {label}"
        );
        assert!(
            rep.conservative_fallback_triggered && rep.reresolved_files.contains("user.py"),
            "expected conservative invalidation of user.py for {label}"
        );
        assert_inc_eq_full(&inc, &sources);
    }

    // Formatting/comment invariance vs # type: pragma sensitivity
    let mut sources = BTreeMap::from([
        (
            "lit.py".to_string(),
            b"def tok(x):\n    return x\n".to_vec(),
        ),
        (
            "user.py".to_string(),
            b"from lit import tok\n\ndef run():\n    tok(1)\n".to_vec(),
        ),
    ]);
    let mut inc = PythonGraphBuilder::build_full_from_map(&sources).unwrap();
    let fp0 = inc.graph().files["lit.py"].body_fp.clone();

    let commented = b"# ordinary comment\ndef tok(x):\n\n    return x\n".to_vec();
    sources.insert("lit.py".to_string(), commented.clone());
    let rep_c = inc
        .apply_changes(
            &BTreeMap::from([("lit.py".to_string(), commented)]),
            &BTreeSet::new(),
        )
        .unwrap();
    assert_eq!(inc.graph().files["lit.py"].body_fp, fp0);
    assert!(!rep_c.conservative_fallback_triggered);
    assert!(rep_c.unchanged_reused_files.contains("user.py"));
    assert_inc_eq_full(&inc, &sources);

    let pragma = b"# type: ignore\ndef tok(x):\n    return x\n".to_vec();
    sources.insert("lit.py".to_string(), pragma.clone());
    let rep_p = inc
        .apply_changes(
            &BTreeMap::from([("lit.py".to_string(), pragma)]),
            &BTreeSet::new(),
        )
        .unwrap();
    assert_ne!(inc.graph().files["lit.py"].body_fp, fp0);
    assert!(rep_p.conservative_fallback_triggered);
    assert!(rep_p.reresolved_files.contains("user.py"));
    assert_inc_eq_full(&inc, &sources);
}

#[test]
fn p2a3_h5_conditional_reexport_and_wildcard_fail_closed() {
    let mut sources = BTreeMap::from([
        ("a.py".to_string(), b"def run():\n    return 1\n".to_vec()),
        ("b.py".to_string(), b"def run():\n    return 2\n".to_vec()),
        (
            "shared.py".to_string(),
            b"def run():\n    return 3\n".to_vec(),
        ),
        (
            "sub1.py".to_string(),
            b"from shared import run\n".to_vec(),
        ),
        (
            "sub2.py".to_string(),
            b"from shared import run\n".to_vec(),
        ),
        (
            "config.py".to_string(),
            b"FLAG = True\nOTHER_FLAG = False\n".to_vec(),
        ),
        // Case 1: Conditional wildcard with 2 distinct targets
        (
            "fac_wc_ab.py".to_string(),
            b"from config import FLAG\nif FLAG:\n    from a import *\nelse:\n    from b import *\n"
                .to_vec(),
        ),
        (
            "cons_wc_ab.py".to_string(),
            b"from fac_wc_ab import run\ndef execute():\n    return run()\n".to_vec(),
        ),
        // Case 2a & 2b: Conditional wildcard with partial unresolved candidate (both branch orders)
        (
            "fac_wc_unres1.py".to_string(),
            b"from config import FLAG\nif FLAG:\n    from a import *\nelse:\n    from missing_mod import *\n"
                .to_vec(),
        ),
        (
            "cons_wc_unres1.py".to_string(),
            b"from fac_wc_unres1 import run\ndef execute():\n    return run()\n".to_vec(),
        ),
        (
            "fac_wc_unres2.py".to_string(),
            b"from config import FLAG\nif FLAG:\n    from missing_mod import *\nelse:\n    from a import *\n"
                .to_vec(),
        ),
        (
            "cons_wc_unres2.py".to_string(),
            b"from fac_wc_unres2 import run\ndef execute():\n    return run()\n".to_vec(),
        ),
        // Case 3: Singleton conditional explicit, singleton conditional wildcard, multi-branch conditional same target
        (
            "fac_sing_exp.py".to_string(),
            b"from config import FLAG\nif FLAG:\n    from a import run\n".to_vec(),
        ),
        (
            "cons_sing_exp.py".to_string(),
            b"from fac_sing_exp import run\ndef execute():\n    return run()\n".to_vec(),
        ),
        (
            "fac_sing_wc.py".to_string(),
            b"from config import FLAG\nif FLAG:\n    from a import *\n".to_vec(),
        ),
        (
            "cons_sing_wc.py".to_string(),
            b"from fac_sing_wc import run\ndef execute():\n    return run()\n".to_vec(),
        ),
        (
            "fac_multi_cond_same.py".to_string(),
            b"from config import FLAG, OTHER_FLAG\nif FLAG:\n    from a import run\nelif OTHER_FLAG:\n    from a import run\n"
                .to_vec(),
        ),
        (
            "cons_multi_cond_same.py".to_string(),
            b"from fac_multi_cond_same import run\ndef execute():\n    return run()\n".to_vec(),
        ),
        // Case 4: GPT required ordering reproducer (conditional explicit AFTER conditional wildcard MUST NOT clear)
        (
            "fac_cond_order.py".to_string(),
            b"from config import FLAG, OTHER_FLAG\nfrom a import run\nif FLAG:\n    from b import *\nif OTHER_FLAG:\n    from a import run\n"
                .to_vec(),
        ),
        (
            "cons_cond_order.py".to_string(),
            b"from fac_cond_order import run\ndef execute():\n    return run()\n".to_vec(),
        ),
        (
            "fac_cond_order_unres.py".to_string(),
            b"from config import FLAG, OTHER_FLAG\nfrom a import run\nif FLAG:\n    from missing_mod import *\nif OTHER_FLAG:\n    from a import run\n"
                .to_vec(),
        ),
        (
            "cons_cond_order_unres.py".to_string(),
            b"from fac_cond_order_unres import run\ndef execute():\n    return run()\n".to_vec(),
        ),
        // Case 5: Diamond conditional re-export (must report AmbiguousTarget, NOT false ReExportCycle)
        (
            "fac_diamond.py".to_string(),
            b"from config import FLAG\nif FLAG:\n    from sub1 import *\nelse:\n    from sub2 import *\n"
                .to_vec(),
        ),
        (
            "cons_diamond.py".to_string(),
            b"from fac_diamond import run\ndef execute():\n    return run()\n".to_vec(),
        ),
        // Case 6: Positive controls (unconditional overwrite & unconditional + conditional diamond same target)
        (
            "fac_uncond_override.py".to_string(),
            b"from config import FLAG\nif FLAG:\n    from a import run\nfrom b import run\n".to_vec(),
        ),
        (
            "cons_uncond_override.py".to_string(),
            b"from fac_uncond_override import run\ndef execute():\n    return run()\n".to_vec(),
        ),
        (
            "fac_uncond_diamond.py".to_string(),
            b"from config import FLAG\nfrom shared import run\nif FLAG:\n    from sub1 import *\n"
                .to_vec(),
        ),
        (
            "cons_uncond_diamond.py".to_string(),
            b"from fac_uncond_diamond import run\ndef execute():\n    return run()\n".to_vec(),
        ),
    ]);

    let mut inc = PythonGraphBuilder::build_full_from_map(&sources).unwrap();
    let ir = inc.graph();
    ir.validate_invariants().unwrap();

    let fail_closed_consumers = [
        ("cons_wc_ab.py", "fac_wc_ab.py"),
        ("cons_wc_unres1.py", "fac_wc_unres1.py"),
        ("cons_wc_unres2.py", "fac_wc_unres2.py"),
        ("cons_sing_exp.py", "fac_sing_exp.py"),
        ("cons_sing_wc.py", "fac_sing_wc.py"),
        ("cons_multi_cond_same.py", "fac_multi_cond_same.py"),
        ("cons_cond_order.py", "fac_cond_order.py"),
        ("cons_cond_order_unres.py", "fac_cond_order_unres.py"),
        ("cons_diamond.py", "fac_diamond.py"),
    ];

    for (cons_file, fac_file) in fail_closed_consumers {
        let exec_key = format!("{cons_file}::execute#function");
        let mod_key = format!("{cons_file}::<module>#module");
        let fac_mod_key = format!("{fac_file}::<module>#module");

        // Negative: zero Calls edges (Extracted or Inferred)
        assert!(
            !ir.edges
                .iter()
                .any(|e| e.src == exec_key && e.relation == RelationKind::Calls),
            "unexpected Calls edge for fail-closed consumer {cons_file}"
        );
        // Negative: zero symbol-level ImportsFrom edges (only module-level import to facade is allowed)
        assert!(
            !ir.edges.iter().any(|e| {
                e.src == mod_key
                    && e.relation == RelationKind::ImportsFrom
                    && e.dst != fac_mod_key
            }),
            "unexpected symbol-level ImportsFrom edge in {cons_file}"
        );
        // Must record AmbiguousTarget (never ReExportCycle!) at both Import and Call sites
        assert!(
            ir.unresolved_references.iter().any(|u| {
                u.file == cons_file
                    && u.kind == UnresolvedRefKind::Import
                    && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
            }),
            "expected Import AmbiguousTarget in {cons_file}"
        );
        assert!(
            ir.unresolved_references.iter().any(|u| {
                u.file == cons_file
                    && u.kind == UnresolvedRefKind::Call
                    && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
            }),
            "expected Call AmbiguousTarget in {cons_file}"
        );
        assert!(
            !ir.unresolved_references.iter().any(|u| {
                u.file == cons_file && matches!(u.reason, UnresolvedRefReason::ReExportCycle)
            }),
            "unexpected false ReExportCycle in {cons_file}"
        );
    }

    // Positive controls must still resolve
    assert!(ir.edges.iter().any(|e| {
        e.src == "cons_uncond_override.py::execute#function"
            && e.dst == "b.py::run#function"
            && e.relation == RelationKind::Calls
    }));
    assert!(ir.edges.iter().any(|e| {
        e.src == "cons_uncond_diamond.py::execute#function"
            && e.dst == "shared.py::run#function"
            && e.relation == RelationKind::Calls
    }));

    // Incremental equivalence check across re-export target changes
    let new_b = b"def other():\n    return 0\n".to_vec();
    let missing_mod = b"def run():\n    return 99\n".to_vec();
    sources.insert("b.py".to_string(), new_b.clone());
    sources.insert("missing_mod.py".to_string(), missing_mod.clone());
    inc.apply_changes(
        &BTreeMap::from([
            ("b.py".to_string(), new_b),
            ("missing_mod.py".to_string(), missing_mod),
        ]),
        &BTreeSet::new(),
    )
    .unwrap();
    assert_inc_eq_full(&inc, &sources);
}

#[test]
fn p2a3_h6_sentinel_base_c3_constraints_and_cycle_regression() {
    let sources = BTreeMap::from([
        (
            "obj_cases.py".to_string(),
            b"class A:\n    def run(self):\n        return 1\n\nclass DBadObj(object, A):\n    def execute(self):\n        return self.run()\n    def sup(self):\n        return super().run()\n\nclass DGoodObj(A, object):\n    def execute(self):\n        return self.run()\n    def sup(self):\n        return super().run()\n\nclass DupObj(object, object):\n    def execute(self):\n        return self.missing()\n\nclass DupA(A, A):\n    def execute(self):\n        return self.run()\n"
                .to_vec(),
        ),
        (
            "stdlib_cases.py".to_string(),
            b"from abc import ABC\nfrom typing import Generic, Protocol, TypeVar\n\nT = TypeVar('T')\n\nclass AbcA(ABC):\n    def run(self):\n        return 1\n\nclass DBadAbc(ABC, AbcA):\n    def execute(self):\n        return self.run()\n\nclass DGoodAbc(AbcA, ABC):\n    def execute(self):\n        return self.run()\n\nclass ProtoA(Protocol):\n    def run(self):\n        return 1\n\nclass DBadProto(Protocol, ProtoA):\n    def execute(self):\n        return self.run()\n\nclass DBadGenProto(Generic, ProtoA):\n    def execute(self):\n        return self.run()\n\nclass PlainB:\n    def run(self):\n        return 1\n    def __init_subclass__(cls):\n        pass\n    def _priv(self):\n        return 2\n\nclass GoodAbcMixin(ABC, PlainB):\n    def pub(self):\n        return self.run()\n    def dunder(self):\n        return self.__init_subclass__()\n    def priv(self):\n        return self._priv()\n\nclass DupAbc(ABC, ABC):\n    def execute(self):\n        return self.missing()\n"
                .to_vec(),
        ),
        (
            "unres_wc_obj.py".to_string(),
            b"from missing_wc import *\n\nclass BaseA:\n    def run(self):\n        return 1\n\nclass Sub(BaseA, object):\n    def execute(self):\n        return self.run()\n"
                .to_vec(),
        ),
        (
            "repo_obj.py".to_string(),
            b"class object:\n    def run(self):\n        return 1\n\nclass Sub(object):\n    def execute(self):\n        return self.run()\n"
                .to_vec(),
        ),
        (
            "cyc_a.py".to_string(),
            b"from cyc_b import CycB\n\nclass CycA(CycB):\n    def execute(self):\n        return self.helper()\n    def sup(self):\n        return super().helper()\n"
                .to_vec(),
        ),
        (
            "cyc_b.py".to_string(),
            b"from cyc_a import CycA\n\nclass CycB(CycA):\n    def helper(self):\n        return 1\n"
                .to_vec(),
        ),
    ]);

    let inc = PythonGraphBuilder::build_full_from_map(&sources).unwrap();
    let ir = inc.graph();
    ir.validate_invariants().unwrap();

    // No fake sentinel nodes/edges/dependency endpoints in Graph IR
    assert!(!ir
        .nodes
        .keys()
        .any(|k| k.contains("<builtin>:") || k.contains("<stdlib>:")));
    assert!(!ir.edges.iter().any(|e| {
        e.src.contains("<builtin>:")
            || e.dst.contains("<builtin>:")
            || e.src.contains("<stdlib>:")
            || e.dst.contains("<stdlib>:")
    }));

    // Fail-closed C3 conflicts & duplicates
    let fail_closed_methods = [
        "obj_cases.py::DBadObj.execute#method",
        "obj_cases.py::DBadObj.sup#method",
        "obj_cases.py::DupObj.execute#method",
        "obj_cases.py::DupA.execute#method",
        "stdlib_cases.py::DBadAbc.execute#method",
        "stdlib_cases.py::DBadProto.execute#method",
        "stdlib_cases.py::DBadGenProto.execute#method",
        "stdlib_cases.py::GoodAbcMixin.dunder#method",
        "stdlib_cases.py::GoodAbcMixin.priv#method",
        "stdlib_cases.py::DupAbc.execute#method",
        "unres_wc_obj.py::Sub.execute#method",
        "cyc_a.py::CycA.execute#method",
        "cyc_a.py::CycA.sup#method",
    ];
    for m in fail_closed_methods {
        assert!(
            !ir.edges
                .iter()
                .any(|e| e.src == m && e.relation == RelationKind::Calls),
            "unexpected Calls edge from fail-closed method {m}"
        );
        assert!(
            ir.unresolved_references.iter().any(|u| {
                u.enclosing_symbol.as_deref() == Some(m)
                    && u.reason == UnresolvedRefReason::DynamicReceiver
            }),
            "expected DynamicReceiver unresolved for {m}"
        );
    }

    // Valid controls
    assert!(ir.edges.iter().any(|e| {
        e.src == "obj_cases.py::DGoodObj.execute#method"
            && e.dst == "obj_cases.py::A.run#method"
            && e.provenance.kind == EdgeProvenanceKind::InheritedMethodDispatch
    }));
    assert!(ir.edges.iter().any(|e| {
        e.src == "obj_cases.py::DGoodObj.sup#method"
            && e.dst == "obj_cases.py::A.run#method"
            && e.provenance.kind == EdgeProvenanceKind::SuperMethodDispatch
    }));
    assert!(ir.edges.iter().any(|e| {
        e.src == "stdlib_cases.py::DGoodAbc.execute#method"
            && e.dst == "stdlib_cases.py::AbcA.run#method"
            && e.provenance.kind == EdgeProvenanceKind::InheritedMethodDispatch
    }));
    assert!(ir.edges.iter().any(|e| {
        e.src == "stdlib_cases.py::GoodAbcMixin.pub#method"
            && e.dst == "stdlib_cases.py::PlainB.run#method"
            && e.provenance.kind == EdgeProvenanceKind::InheritedMethodDispatch
    }));
    assert!(ir.edges.iter().any(|e| {
        e.src == "repo_obj.py::Sub.execute#method"
            && e.dst == "repo_obj.py::object.run#method"
            && e.provenance.kind == EdgeProvenanceKind::InheritedMethodDispatch
    }));

    // Cross-file cycle must actually resolve both Inherits edges (exercising cyclic MRO, not lexical forward-ref)
    assert!(ir.edges.iter().any(|e| {
        e.src == "cyc_a.py::CycA#class"
            && e.dst == "cyc_b.py::CycB#class"
            && e.relation == RelationKind::Inherits
    }));
    assert!(ir.edges.iter().any(|e| {
        e.src == "cyc_b.py::CycB#class"
            && e.dst == "cyc_a.py::CycA#class"
            && e.relation == RelationKind::Inherits
    }));
    assert_inc_eq_full(&inc, &sources);
}

#[test]
fn p2a3_h7_recursive_unresolved_wildcard_and_direct_wildcard_closure() {
    let base_sources = BTreeMap::from([
        ("a.py".to_string(), b"def run():\n    return 'a'\n".to_vec()),
        ("b.py".to_string(), b"def run():\n    return 'b'\n".to_vec()),
        (
            "mid.py".to_string(),
            b"from external_mod import *\n".to_vec(),
        ),
        ("mid2.py".to_string(), b"from mid import *\n".to_vec()),
        (
            "mid_clean.py".to_string(),
            b"def other():\n    return 0\n".to_vec(),
        ),
        (
            "mid_all_excl.py".to_string(),
            b"__all__ = ['other']\nfrom external_mod import *\n".to_vec(),
        ),
        (
            "mid_all_incl.py".to_string(),
            b"__all__ = ['run']\nfrom external_mod import *\n".to_vec(),
        ),
        // Scenario A: GPT exact 1-hop recursive unresolved wildcard reproducer
        (
            "fac_1hop.py".to_string(),
            b"from a import run\nfrom mid import *\n".to_vec(),
        ),
        (
            "cons_1hop.py".to_string(),
            b"from fac_1hop import run\ndef execute():\n    return run()\n".to_vec(),
        ),
        // Scenario B: 2-hop recursive unresolved wildcard (mid2 -> mid -> external_mod)
        (
            "fac_2hop.py".to_string(),
            b"from a import run\nfrom mid2 import *\n".to_vec(),
        ),
        (
            "cons_2hop.py".to_string(),
            b"from fac_2hop import run\ndef execute():\n    return run()\n".to_vec(),
        ),
        // Scenario C: static __all__ includes `run` from unknown wildcard
        (
            "fac_all_incl.py".to_string(),
            b"from a import run\nfrom mid_all_incl import *\n".to_vec(),
        ),
        (
            "cons_all_incl.py".to_string(),
            b"from fac_all_incl import run\ndef execute():\n    return run()\n".to_vec(),
        ),
        // Scenario D: Proven-absent controls
        (
            "fac_clean.py".to_string(),
            b"from a import run\nfrom mid_clean import *\n".to_vec(),
        ),
        (
            "cons_clean.py".to_string(),
            b"from fac_clean import run\ndef execute():\n    return run()\n".to_vec(),
        ),
        (
            "fac_all_excl.py".to_string(),
            b"from a import run\nfrom mid_all_excl import *\n".to_vec(),
        ),
        (
            "cons_all_excl.py".to_string(),
            b"from fac_all_excl import run\ndef execute():\n    return run()\n".to_vec(),
        ),
        // Scenario E: Unconditional overwrite after recursive unknown wildcard
        (
            "fac_overwrite.py".to_string(),
            b"from mid import *\nfrom b import run\n".to_vec(),
        ),
        (
            "cons_overwrite.py".to_string(),
            b"from fac_overwrite import run\ndef execute():\n    return run()\n".to_vec(),
        ),
        // Scenario F: Direct-wildcard consumers
        (
            "dir_cons.py".to_string(),
            b"from a import *\nfrom mid import *\ndef execute():\n    return run()\n".to_vec(),
        ),
        (
            "dir_cons_all_excl.py".to_string(),
            b"from a import *\nfrom mid_all_excl import *\ndef execute():\n    return run()\n"
                .to_vec(),
        ),
        (
            "dir_cons_all_incl.py".to_string(),
            b"from a import *\nfrom mid_all_incl import *\ndef execute():\n    return run()\n"
                .to_vec(),
        ),
    ]);

    let ir = PythonGraphBuilder::build_full_from_map(&base_sources)
        .unwrap()
        .into_graph();
    ir.validate_invariants().unwrap();

    // Scenarios A, B, C must fail closed (no false Calls or symbol-level ImportsFrom)
    for (cons_file, fac_file) in [
        ("cons_1hop.py", "fac_1hop.py"),
        ("cons_2hop.py", "fac_2hop.py"),
        ("cons_all_incl.py", "fac_all_incl.py"),
    ] {
        let exec_key = format!("{cons_file}::execute#function");
        let mod_key = format!("{cons_file}::<module>#module");
        let fac_mod_key = format!("{fac_file}::<module>#module");
        assert!(
            !ir.edges
                .iter()
                .any(|e| e.src == exec_key && e.relation == RelationKind::Calls),
            "unexpected Calls edge for fail-closed consumer {cons_file}"
        );
        assert!(
            !ir.edges.iter().any(|e| {
                e.src == mod_key
                    && e.relation == RelationKind::ImportsFrom
                    && e.dst != fac_mod_key
            }),
            "unexpected symbol-level ImportsFrom edge in {cons_file}"
        );
        assert!(
            ir.unresolved_references.iter().any(|u| {
                u.file == cons_file
                    && u.kind == UnresolvedRefKind::Import
                    && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
            }),
            "expected Import AmbiguousTarget in {cons_file}"
        );
        assert!(
            ir.unresolved_references.iter().any(|u| {
                u.file == cons_file
                    && u.kind == UnresolvedRefKind::Call
                    && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
            }),
            "expected Call AmbiguousTarget in {cons_file}"
        );
    }

    // Scenarios D & E: proven-absent controls and unconditional overwrite resolve cleanly
    for (cons_file, expected_dst) in [
        ("cons_clean.py", "a.py::run#function"),
        ("cons_all_excl.py", "a.py::run#function"),
        ("cons_overwrite.py", "b.py::run#function"),
    ] {
        let exec_key = format!("{cons_file}::execute#function");
        assert!(
            ir.edges.iter().any(|e| {
                e.src == exec_key && e.dst == expected_dst && e.relation == RelationKind::Calls
            }),
            "expected {exec_key} -> {expected_dst}"
        );
    }

    // Scenario F: Direct-wildcard consumers
    for dir_file in ["dir_cons.py", "dir_cons_all_incl.py"] {
        let exec_key = format!("{dir_file}::execute#function");
        assert!(
            !ir.edges
                .iter()
                .any(|e| e.src == exec_key && e.relation == RelationKind::Calls),
            "unexpected Calls edge in direct-wildcard fail-closed {dir_file}"
        );
        assert!(
            ir.unresolved_references.iter().any(|u| {
                u.file == dir_file
                    && u.kind == UnresolvedRefKind::Call
                    && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
            }),
            "expected Call AmbiguousTarget in {dir_file}"
        );
    }
    assert!(ir.edges.iter().any(|e| {
        e.src == "dir_cons_all_excl.py::execute#function"
            && e.dst == "a.py::run#function"
            && e.relation == RelationKind::Calls
    }));

    // Scenario G1 (Independent builder 1): external_mod.py appears WITH `def run()`
    let mut sources_with_run = base_sources.clone();
    let mut inc_with_run = PythonGraphBuilder::build_full_from_map(&sources_with_run).unwrap();
    let ext_with_run = b"def run():\n    return 'external'\n".to_vec();
    sources_with_run.insert("external_mod.py".to_string(), ext_with_run.clone());
    inc_with_run
        .apply_changes(
            &BTreeMap::from([("external_mod.py".to_string(), ext_with_run)]),
            &BTreeSet::new(),
        )
        .unwrap();
    let ir_with_run = inc_with_run.graph();
    ir_with_run.validate_invariants().unwrap();

    for cons_file in ["cons_1hop.py", "cons_2hop.py", "cons_all_incl.py"] {
        let exec_key = format!("{cons_file}::execute#function");
        assert!(
            ir_with_run.edges.iter().any(|e| {
                e.src == exec_key
                    && e.dst == "external_mod.py::run#function"
                    && e.relation == RelationKind::Calls
            }),
            "expected {exec_key} -> external_mod.py::run#function after external_mod appears"
        );
    }
    // Direct-wildcard consumer must NEVER falsely retain a.py::run#function
    assert!(!ir_with_run.edges.iter().any(|e| {
        e.src == "dir_cons.py::execute#function"
            && e.dst == "a.py::run#function"
            && e.relation == RelationKind::Calls
    }));
    assert_inc_eq_full(&inc_with_run, &sources_with_run);

    // Scenario G2 (Independent builder 2): external_mod.py appears WITHOUT `run`
    let mut sources_without_run = base_sources;
    let mut inc_without_run = PythonGraphBuilder::build_full_from_map(&sources_without_run).unwrap();
    let ext_without_run = b"def unrelated():\n    return 42\n".to_vec();
    sources_without_run.insert("external_mod.py".to_string(), ext_without_run.clone());
    inc_without_run
        .apply_changes(
            &BTreeMap::from([("external_mod.py".to_string(), ext_without_run)]),
            &BTreeSet::new(),
        )
        .unwrap();
    let ir_without_run = inc_without_run.graph();
    ir_without_run.validate_invariants().unwrap();

    for cons_file in ["cons_1hop.py", "cons_2hop.py", "dir_cons.py"] {
        let exec_key = format!("{cons_file}::execute#function");
        assert!(
            ir_without_run.edges.iter().any(|e| {
                e.src == exec_key
                    && e.dst == "a.py::run#function"
                    && e.relation == RelationKind::Calls
            }),
            "expected {exec_key} -> a.py::run#function when external_mod lacks run"
        );
    }
    assert_inc_eq_full(&inc_without_run, &sources_without_run);
}
