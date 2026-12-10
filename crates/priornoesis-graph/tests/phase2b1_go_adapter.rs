#![cfg(feature = "lang-go")]

#[path = "common/go_eval_harness.rs"]
mod go_eval_harness;

use priornoesis_graph::ast_v2::{AST_V2_NORMALIZER_VER, GO_GRAMMAR_EPOCH};
use priornoesis_graph::csr::{
    compile_graph_ir_to_csr_with_communities, serialize_framed_snapshot,
    CsrHeaderMetadata, FileKind, OwnedCsrView, SnapshotValidationError,
};
use priornoesis_graph::go_ir::GoGraphBuilder;
use priornoesis_graph::go_lang::{extract_go_file, is_go_exported, GoParseStatus};
use priornoesis_graph::ir::{
    EdgeProvenanceKind, GraphIr, IncrementalUpdateReport, InvalidationReason,
    IrIdentityStability, IrInvariantError, IrResolutionCompleteness,
    UnresolvedRefKind, UnresolvedRefReason,
};
use priornoesis_graph::ir_cache::{CacheLoadOutcome, CachePolicy, CacheWriteStatus};
use priornoesis_graph::lang_registry::{descriptor_for, LanguageSupportStatus};
use priornoesis_graph::leiden::{detect_communities, CommunityAssignment, CommunityPolicy};
use priornoesis_graph::mmap_view::MmapCsrView;
use priornoesis_graph::publish::{GraphPublisher, PublishHooks, PublishOptions, PublishOutcome};
use priornoesis_graph::scanner::{
    enabled_tier1a_langs_mask, scan_workspace_worktree_digest_only,
    scan_workspace_worktree_with_options, ScanHooks, ScanOptions, GO_SEMANTICS_COMPAT_VER,
    LANG_MASK_GO, LANG_MASK_PYTHON,
};
use priornoesis_graph::unified::UnifiedSymbolResolver;
use priornoesis_graph::{
    Confidence, GraphIndexView, LanguageId, LeidenConfig, RelationKind, WorkspaceGraphBuilder,
};
use priornoesis_symbol::{
    AnchorResolver, AnchorState, AnchorVerifyInput, Fingerprint, SymbolKey, SymbolResolver,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn export_graph_ir(
    ir: &GraphIr,
    ca: Option<&CommunityAssignment>,
    include_modules: bool,
) -> Value {
    go_eval_harness::project_track2_candidate(
        ir,
        ca,
        include_modules,
        &go_eval_harness::InitOrderEvidence::VerifiedLexicalSigHashOrdinals,
    )
}

fn run_evaluator(
    cand: &Value,
    ref_path: &Path,
    mode: &str,
    corpus: &str,
    out_json: Option<&Path>,
    ground_truth: Option<&Path>,
) -> Value {
    let script = repo_root().join("benchmarks/differential/evaluate_tier1a_parity.py");
    let tmp = tempfile::NamedTempFile::new().unwrap();
    fs::write(tmp.path(), serde_json::to_vec_pretty(cand).unwrap()).unwrap();

    let mut cmd = Command::new("python3");
    cmd.arg(&script)
        .arg("--candidate")
        .arg(tmp.path())
        .arg("--reference")
        .arg(ref_path)
        .arg("--mode")
        .arg(mode)
        .arg("--corpus")
        .arg(corpus);
    if let Some(gt) = ground_truth {
        cmd.arg("--ground-truth").arg(gt);
    }
    let fallback_out = tempfile::NamedTempFile::new().unwrap();
    let out_target = out_json.unwrap_or_else(|| fallback_out.path());
    cmd.arg("--out").arg(out_target);

    let output = cmd.output().expect("spawn evaluate_tier1a_parity.py");
    assert!(
        output.status.success(),
        "evaluate_tier1a_parity.py failed for {corpus}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stdout.len() + output.stderr.len() <= 4096,
        "W7 stdout+stderr exceeded 4096 bytes for {corpus}"
    );
    serde_json::from_slice(&fs::read(out_target).unwrap()).unwrap()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let output = Command::new("shasum")
        .arg("-a")
        .arg("256")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child.stdin.as_mut().unwrap().write_all(bytes)?;
            child.wait_with_output()
        })
        .expect("shasum -a 256");
    assert!(output.status.success());
    String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .next()
        .unwrap()
        .to_string()
}

fn go_parity_out_path(name: &str) -> Option<PathBuf> {
    std::env::var_os("JEV_GO_PARITY_OUT_DIR").map(|d| PathBuf::from(d).join(name))
}

fn assert_registry_go_implemented() {
    let go_desc = descriptor_for(LanguageId::Go);
    assert_eq!(go_desc.support_status, LanguageSupportStatus::Implemented);
    assert_eq!(go_desc.grammar_epoch, Some(GO_GRAMMAR_EPOCH));
}

#[test]
fn ckpt2b1_go_extraction_unicode_lu_init_and_unified_resolver() {
    assert_registry_go_implemented();

    // Unicode Lu vs Other_Uppercase / Lt / Ll
    assert!(is_go_exported("Exported"));
    assert!(is_go_exported("ΩmegaTag"));
    assert!(!is_go_exported("ǅedInternal")); // U+01C5 Lt titlecase
    assert!(!is_go_exported("λlocal"));
    assert!(!is_go_exported("Ⅰbad")); // U+2160 Nl Other_Uppercase
    assert!(!is_go_exported("Ⓐcircled")); // U+24B6 So Other_Uppercase

    let src = r#"package sample

// Doc on Exported
func ΩmegaTag() int { return 1 }
func ǅedInternal() int { return 2 }
func λlocal() int { return 3 }
func Ⅰbad() int { return 4 }

func init() {}
func init() {}

type Service struct{}

func (s *Service) Run(x int) int { return x + 1 }
"#
    .as_bytes();
    let ext = extract_go_file("pkg/sample.go", src);
    assert_eq!(ext.parse_status, GoParseStatus::Ok);
    assert_eq!(ext.package_name, "sample");

    let omega = ext.symbols.iter().find(|s| s.name == "ΩmegaTag").unwrap();
    assert!(omega.exported);
    assert_eq!(omega.identity_stability, IrIdentityStability::DurableCanonical);
    let fp_str = omega.fingerprint.as_ref().unwrap().as_storage_string();
    assert!(fp_str.starts_with(&format!("ast-v2:go:{AST_V2_NORMALIZER_VER}:{GO_GRAMMAR_EPOCH}:")));

    for unexp in ["ǅedInternal", "λlocal", "Ⅰbad"] {
        let sym = ext.symbols.iter().find(|s| s.name == unexp).unwrap();
        assert!(!sym.exported, "{unexp} must NOT be exported");
    }

    let inits: Vec<_> = ext.symbols.iter().filter(|s| s.name == "init").collect();
    assert_eq!(inits.len(), 2);
    for i in &inits {
        assert_eq!(i.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
        assert!(i.key.has_ordinal_discriminator());
    }

    let run = ext.symbols.iter().find(|s| s.name == "Run").unwrap();
    assert_eq!(run.container.as_deref(), Some("Service"));
    assert!(run.receiver_is_pointer);

    // UnifiedSymbolResolver dual-fingerprint & R1 upgrade
    let ws = TempDir::new().unwrap();
    fs::create_dir_all(ws.path().join("pkg")).unwrap();
    fs::write(ws.path().join("pkg/sample.go"), src).unwrap();

    let resolver = UnifiedSymbolResolver::new();
    let v1_fp = Fingerprint::LegacyV1("sha1:0123456789abcdef0123456789abcdef01234567".to_string());
    let run_key = run.key.to_canonical_string();

    let resolved = resolver
        .resolve(ws.path(), &run.key)
        .expect("resolve Go method");
    assert_eq!(resolved.key.name, "Run");

    let verify = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "pkg/sample.go",
            canonical_key: Some(&run_key),
            symbol_name: Some("Service.Run"),
            signature_hash: None,
            fp_v2_ast: Some(&run.fingerprint.as_ref().unwrap().as_storage_string()),
            fp_v1_legacy: Some(&v1_fp.as_storage_string()),
        },
        src,
    );
    assert_eq!(verify.state, AnchorState::AnchorUnchanged);

    // Syntax-error degradation: partial Go file extracts surviving symbols without panicking
    let broken_src = b"package sample\nfunc ValidBefore() int { return 1 }\nfunc Broken( {\n";
    let broken_ext = extract_go_file("pkg/broken.go", broken_src);
    assert_eq!(broken_ext.parse_status, GoParseStatus::PartialError);
    assert!(broken_ext.symbols.iter().any(|s| s.name == "ValidBefore"));

    // Duplicate init() must be rejected as durable canonical anchor
    let init_key = SymbolKey::from_canonical_string(&inits[0].key.to_canonical_string()).unwrap();
    assert!(resolver.resolve(ws.path(), &init_key).is_err());
}

#[test]
fn ckpt2b1_go_r03_11_resolution_safeguards() {
    let mut manifests = BTreeMap::new();
    manifests.insert(
        "go.mod".to_string(),
        b"module example.com/app\n\ngo 1.22\n".to_vec(),
    );

    let mut sources = BTreeMap::new();
    sources.insert(
        "pkg/svc.go".to_string(),
        br#"package svc

type Repo interface {
    Save(id string) error
}

type MemRepo struct{}
func (m *MemRepo) Save(id string) error { return nil }

var _ Repo = (*MemRepo)(nil)

type Left struct{}
func (l *Left) Dup() {}

type Right struct{}
func (r *Right) Dup() {}

type Diamond struct {
    Left
    Right
}

func Helper() int { return 1 }
"#
        .to_vec(),
    );
    sources.insert(
        "other/svc.go".to_string(),
        br#"package other
func Conflict() {}
"#
        .to_vec(),
    );
    sources.insert(
        "alt/svc.go".to_string(),
        br#"package alt
func Conflict() {}
"#
        .to_vec(),
    );
    sources.insert(
        "app/main.go".to_string(),
        br#"package main

import (
    "example.com/app/pkg"
    . "example.com/app/other"
    . "example.com/app/alt"
)

func UseScopeShadowing() {
    // 1. Lexical scope timing: RHS `svc` resolves to import BEFORE local `svc := ...` shadows it
    svc := svc.Helper()
    _ = svc
    // 2. Now local `svc` shadows import; `svc.Unknown()` must NOT resolve to package `svc`
    svc2 := svc
    _ = svc2
    // 3. Colliding dot-import `Conflict()` must be AmbiguousTarget
    Conflict()
    // 4. Diamond embedding ambiguity: `d.Dup()` must be AmbiguousTarget, NOT silently picked
    var d svc.Diamond
    d.Dup()
    // 5. Dynamic/interface call without concrete binding
    var r svc.Repo
    r.Save("x")
}
"#
        .to_vec(),
    );
    // White-box vs black-box _test.go isolation
    sources.insert(
        "pkg/white_test.go".to_string(),
        br#"package svc
func TestWhiteBox() {
    _ = Helper()
}
"#
        .to_vec(),
    );
    sources.insert(
        "pkg/black_test.go".to_string(),
        br#"package svc_test
import "example.com/app/pkg"
func TestBlackBox() {
    _ = svc.Helper()
}
"#
        .to_vec(),
    );
    // Build-variant conservatism
    sources.insert(
        "pkg/plat_linux.go".to_string(),
        br#"//go:build linux
package svc
func PlatOnly() {}
"#
        .to_vec(),
    );
    sources.insert(
        "pkg/plat_darwin.go".to_string(),
        br#"//go:build darwin
package svc
func PlatOnly() {}
"#
        .to_vec(),
    );
    sources.insert(
        "app/plat_caller.go".to_string(),
        br#"package main
import "example.com/app/pkg"
func CallPlat() {
    svc.PlatOnly()
}
"#
        .to_vec(),
    );

    let builder = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
    let ir = builder.graph();

    // Explicit `var _ Repo = (*MemRepo)(nil)` yields Inherits edge from MemRepo -> Repo
    assert!(
        ir.edges.iter().any(|e| {
            e.relation == RelationKind::Inherits
                && e.src.contains("MemRepo")
                && e.dst.contains("Repo")
        }),
        "expected explicit interface assertion Inherits edge"
    );

    // Lexical scope timing: `svc.Helper()` on RHS of `svc := svc.Helper()` resolved to pkg/svc.go::Helper
    assert!(
        ir.edges.iter().any(|e| {
            e.relation == RelationKind::Calls
                && e.src.contains("UseScopeShadowing")
                && e.dst.contains("pkg/svc.go::Helper")
        }),
        "expected RHS svc.Helper() to resolve before local shadow"
    );

    // Colliding dot-import `Conflict()` -> AmbiguousTarget
    assert!(
        ir.unresolved_references.iter().any(|u| {
            u.file == "app/main.go"
                && u.raw_target.contains("Conflict")
                && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
        }),
        "expected AmbiguousTarget for colliding dot-import Conflict()"
    );

    // Diamond embedding `d.Dup()` -> AmbiguousTarget
    assert!(
        ir.unresolved_references.iter().any(|u| {
            u.file == "app/main.go"
                && u.raw_target.contains("Dup")
                && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
        }),
        "expected AmbiguousTarget for diamond embedded Dup()"
    );

    // Build-variant `svc.PlatOnly()` -> UnsupportedBuildConfig (D01: unknown build context with multiple variants)
    assert!(
        ir.unresolved_references.iter().any(|u| {
            u.file == "app/plat_caller.go"
                && u.raw_target.contains("PlatOnly")
                && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })
        }),
        "expected UnsupportedBuildConfig for multi-build-tag PlatOnly()"
    );
    assert!(
        ir.unresolved_references.iter().any(|u| {
            u.file == "app/main.go"
                && u.raw_target.contains("Save")
                && matches!(u.reason, UnresolvedRefReason::DynamicReceiver)
        }),
        "expected DynamicReceiver for interface call r.Save(\"x\")"
    );
    assert!(!ir.edges.iter().any(|e| {
        e.relation == RelationKind::Calls
            && e.src.contains("UseScopeShadowing")
            && e.dst.contains("MemRepo.Save")
    }));
    assert_eq!(
        ir.files["app/plat_caller.go"].resolution_completeness,
        IrResolutionCompleteness::ConservativeApproximate
    );

    // White-box test resolves same-package Helper; black-box test imports pkg and resolves Helper
    assert!(ir.edges.iter().any(|e| {
        e.src.contains("white_test.go::TestWhiteBox") && e.dst.contains("pkg/svc.go::Helper")
    }));
    assert!(ir.edges.iter().any(|e| {
        e.src.contains("black_test.go::TestBlackBox") && e.dst.contains("pkg/svc.go::Helper")
    }));

    // Malformed / path-traversal `go.mod` replace `../outside` rejected safely
    let mut bad_manifests = BTreeMap::new();
    bad_manifests.insert(
        "go.mod".to_string(),
        b"module example.com/app\nreplace example.com/ext => ../../outside\n".to_vec(),
    );
    let mut bad_sources = BTreeMap::new();
    bad_sources.insert(
        "main.go".to_string(),
        b"package main\nimport \"example.com/ext\"\nfunc main() { ext.Run() }\n".to_vec(),
    );
    let bad_b =
        GoGraphBuilder::build_full_from_map_with_manifests(&bad_sources, &bad_manifests).unwrap();
    assert!(
        bad_b
            .graph()
            .unresolved_references
            .iter()
            .any(|u| matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })),
        "expected UnsupportedBuildConfig for path-escaping replace directive"
    );
}

#[test]
fn ckpt2b1_go_r01_8rule_p1_ir_01_matrix_and_rollback() {
    let mut manifests = BTreeMap::new();
    manifests.insert(
        "go.mod".to_string(),
        b"module example.com/inc\n\ngo 1.22\n".to_vec(),
    );

    let mut sources = BTreeMap::new();
    sources.insert(
        "lib/lib.go".to_string(),
        b"package lib\nfunc Compute(x int) int {\n    return x + 1\n}\n".to_vec(),
    );
    sources.insert(
        "app/main.go".to_string(),
        b"package main\nimport \"example.com/inc/lib\"\nfunc Run() int {\n    return lib.Compute(1)\n}\n"
            .to_vec(),
    );
    sources.insert(
        "other/other.go".to_string(),
        b"package other\nfunc Unrelated() int { return 42 }\n".to_vec(),
    );

    let mut inc =
        GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();

    // Rule 1: Body-only edit in lib/lib.go -> NO reverse-dependent re-resolution of app/main.go
    let mut upd1 = BTreeMap::new();
    upd1.insert(
        "lib/lib.go".to_string(),
        b"package lib\nfunc Compute(x int) int {\n    // comment\n    return x * 2\n}\n".to_vec(),
    );
    sources.extend(upd1.clone());
    let r1: IncrementalUpdateReport = inc
        .apply_changes(&upd1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert_eq!(r1.reparsed_files, BTreeSet::from(["lib/lib.go".to_string()]));
    assert!(
        !r1.reresolved_files.contains("app/main.go"),
        "body-only edit must NOT reresolve reverse dependent app/main.go"
    );
    let full1 = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
    assert_eq!(inc.graph(), full1.graph());
    inc.graph().validate_invariants().unwrap();

    // Rule 2: Signature / exported symbol edit in lib/lib.go -> invalidates app/main.go, NOT other/other.go
    let mut upd2 = BTreeMap::new();
    upd2.insert(
        "lib/lib.go".to_string(),
        b"package lib\nfunc Compute(x int, y int) bool {\n    return x == y\n}\n".to_vec(),
    );
    sources.extend(upd2.clone());
    let r2 = inc
        .apply_changes(&upd2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert!(r2.reresolved_files.contains("app/main.go"));
    assert!(!r2.reresolved_files.contains("other/other.go"));
    let full2 = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
    assert_eq!(inc.graph(), full2.graph());

    // Rule 3: New file added resolving waiter
    let mut upd3a = BTreeMap::new();
    upd3a.insert(
        "app/uses_late.go".to_string(),
        b"package main\nimport \"example.com/inc/late\"\nfunc CallLate() { late.Ready() }\n"
            .to_vec(),
    );
    sources.extend(upd3a.clone());
    inc.apply_changes(&upd3a, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    let mut upd3b = BTreeMap::new();
    upd3b.insert(
        "late/late.go".to_string(),
        b"package late\nfunc Ready() {}\n".to_vec(),
    );
    sources.extend(upd3b.clone());
    let r3 = inc
        .apply_changes(&upd3b, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert!(r3.reresolved_files.contains("app/uses_late.go"));
    let full3 = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
    assert_eq!(inc.graph(), full3.graph());

    // Rule 4: File deletion invalidates dependent
    sources.remove("late/late.go");
    let del4 = BTreeSet::from(["late/late.go".to_string()]);
    let r4 = inc
        .apply_changes(&BTreeMap::new(), &del4, &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert!(r4.reresolved_files.contains("app/uses_late.go"));
    let full4 = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
    assert_eq!(inc.graph(), full4.graph());

    // Rule 5 & 6: Syntax error / dot-import conservative fallback
    let mut upd5 = BTreeMap::new();
    upd5.insert(
        "lib/lib.go".to_string(),
        b"package lib\nfunc Compute(x int { broken\n".to_vec(),
    );
    sources.extend(upd5.clone());
    let r5 = inc
        .apply_changes(&upd5, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert!(r5.conservative_fallback_triggered);
    let full5 = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
    assert_eq!(inc.graph(), full5.graph());

    // Recover syntax error + Rule 7: Manifest change invalidates affected files
    let mut upd7_src = BTreeMap::new();
    upd7_src.insert(
        "lib/lib.go".to_string(),
        b"package lib\nfunc Compute(x int, y int) int { return x + y }\n".to_vec(),
    );
    sources.extend(upd7_src.clone());
    let mut upd7_man = BTreeMap::new();
    upd7_man.insert(
        "go.mod".to_string(),
        b"module example.com/inc\n\ngo 1.23\n".to_vec(),
    );
    manifests.extend(upd7_man.clone());
    let r7 = inc
        .apply_changes(&upd7_src, &BTreeSet::new(), &upd7_man, &BTreeSet::new())
        .unwrap();
    assert!(r7
        .invalidations
        .iter()
        .any(|rec| rec.reasons.contains(&InvalidationReason::BuildManifestChanged)));
    let full7 = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
    assert_eq!(inc.graph(), full7.graph());
    inc.graph().validate_invariants().unwrap();

    // Rollback on failed staged check preserves exact prior GraphIr
    let snap_before = inc.graph().clone();
    let mut bad_upd = BTreeMap::new();
    bad_upd.insert(
        "lib/lib.go".to_string(),
        b"package lib\nfunc Compute(x int) int { return x }\n".to_vec(),
    );
    let fail_res = inc.apply_changes_with_staged_check(
        &bad_upd,
        &BTreeSet::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
        |_, _| {
            Err(IrInvariantError::DanglingEdgeSource {
                src: "synthetic_rollback".to_string(),
            })
        },
    );
    assert!(fail_res.is_err());
    assert_eq!(inc.graph(), &snap_before);
}

#[test]
fn ckpt2b1_go_schema_v2_cache_csr_compat_and_contextual_vendor() {
    let ws = TempDir::new().unwrap();
    let graphs = TempDir::new().unwrap();

    fs::create_dir_all(ws.path().join("pkg")).unwrap();
    fs::create_dir_all(ws.path().join("vendor/ext")).unwrap();
    fs::write(
        ws.path().join("go.mod"),
        "module example.com/cached\n\ngo 1.22\n",
    )
    .unwrap();
    fs::write(
        ws.path().join("pkg/a.go"),
        "package pkg\nfunc Alpha() int { return 1 }\n",
    )
    .unwrap();
    fs::write(
        ws.path().join("main.go"),
        "package main\nimport \"example.com/cached/pkg\"\nfunc main() { _ = pkg.Alpha() }\n",
    )
    .unwrap();
    // Contextual Go vendor directory (go.mod + vendor/modules.txt) -> excluded for Go
    fs::write(ws.path().join("vendor/modules.txt"), "# external v1.0.0\n").unwrap();
    fs::write(
        ws.path().join("vendor/ext/ext.go"),
        "package ext\nfunc Vendored() {}\n",
    )
    .unwrap();
    // If polyglot Python sits inside vendor/, it MUST NOT be suppressed by Go vendor rule
    fs::write(
        ws.path().join("vendor/ext/helper.py"),
        "def keep_py():\n    return 1\n",
    )
    .unwrap();

    let scan = scan_workspace_worktree_with_options(
        ws.path(),
        &ScanHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_GO | LANG_MASK_PYTHON,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    assert!(!scan.sources.contains_key("vendor/ext/ext.go"));
    if cfg!(feature = "lang-python") {
        assert!(
            scan.sources.contains_key("vendor/ext/helper.py"),
            "polyglot Python inside Go vendor/ must remain visible"
        );
    }

    // Cold publish -> ColdMiss, Written
    let p1 = GraphPublisher::publish_worktree_with_scan_options(
        ws.path(),
        graphs.path(),
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_GO,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    assert!(matches!(p1.outcome, PublishOutcome::Published { generation_id: 1, .. }));
    assert_eq!(p1.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
    assert_eq!(p1.cache_stats.write_status, CacheWriteStatus::Written);

    // Edit 1 Go file -> Warm Hit, files_reparsed == 1, reset_count == 0
    fs::write(
        ws.path().join("pkg/a.go"),
        "package pkg\nfunc Alpha() int { return 2 }\n",
    )
    .unwrap();
    let p2 = GraphPublisher::publish_worktree_with_scan_options(
        ws.path(),
        graphs.path(),
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_GO,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    assert!(matches!(p2.outcome, PublishOutcome::Published { generation_id: 2, .. }));
    assert_eq!(p2.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    assert_eq!(p2.cache_stats.files_reparsed, 1);
    assert_eq!(p2.cache_stats.reset_count, 0);

    // GO-R02: Check CSR capability & FileKind::Go = 9
    let layout = GraphPublisher::layout_for_worktree(ws.path(), graphs.path()).unwrap();
    let m2 = match &p2.outcome {
        PublishOutcome::Published { manifest, .. } => manifest,
        _ => panic!("expected Published"),
    };
    let owned = OwnedCsrView::open_for_manifest(&layout, m2).unwrap();
    let mmap = unsafe { MmapCsrView::open_for_manifest(&layout, m2) }.unwrap();
    let cap = owned.file_capability("pkg/a.go").unwrap();
    assert_eq!(cap.language, "go");
    assert_eq!(cap.call_graph, "go_ast_v2_cross_file");
    assert_eq!(mmap.file_capability("pkg/a.go").unwrap(), cap);

    // GO-V02: Complete normalized CSR semantic equivalence (ArchivedCsrGraphSnapshot + symmetric OwnedCsrView/MmapCsrView)
    // across genuinely matched histories:
    // 1) Matched IncrementalHysteresis S1->S2->S3 (below-threshold edit, community_recomputed == false)
    //    vs independent hysteresis-retaining reference (no SQLite cache).
    // 2) Matched IncrementalHysteresis S3->S4 (above-threshold edit, community_recomputed == true)
    //    vs both independent hysteresis-retaining reference AND CachePolicy::Bypass.
    // 3) Matched ForceRecompute S4->S5 warm vs independent ColdMiss AND CachePolicy::Bypass.
    let search_tokens = ["Alpha", "Extra", "main"];

    // Build independent S1->S2 hysteresis-retaining reference matching `ws` S1 (return 1) -> S2 (return 2)
    let mut ref_s1_srcs = BTreeMap::new();
    ref_s1_srcs.insert(
        "pkg/a.go".to_string(),
        b"package pkg\nfunc Alpha() int { return 1 }\n".to_vec(),
    );
    ref_s1_srcs.insert(
        "main.go".to_string(),
        b"package main\nimport \"example.com/cached/pkg\"\nfunc main() { _ = pkg.Alpha() }\n".to_vec(),
    );
    let mut ref_mans = BTreeMap::new();
    ref_mans.insert(
        "go.mod".to_string(),
        b"module example.com/cached\n\ngo 1.22\n".to_vec(),
    );
    let ref_s1 = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&ref_s1_srcs, &ref_mans).unwrap();
    let ref_s1_dec = priornoesis_graph::leiden::decide_or_recompute_communities(
        ref_s1.graph(),
        None,
        CommunityPolicy::default(),
        &LeidenConfig::default(),
    )
    .unwrap();

    let mut ref_s2_srcs = ref_s1_srcs.clone();
    ref_s2_srcs.insert(
        "pkg/a.go".to_string(),
        b"package pkg\nfunc Alpha() int { return 2 }\n".to_vec(),
    );
    let ref_s2 = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&ref_s2_srcs, &ref_mans).unwrap();
    let ref_s2_dec = priornoesis_graph::leiden::decide_or_recompute_communities(
        ref_s2.graph(),
        Some(&ref_s1_dec.cache_state),
        CommunityPolicy::default(),
        &LeidenConfig::default(),
    )
    .unwrap();

    // S2 -> S3: below-threshold body edit (zero semantic edge change)
    let s3_pkg = b"package pkg\nfunc Alpha() int { return 10 }\n".to_vec();
    fs::write(ws.path().join("pkg/a.go"), &s3_pkg).unwrap();
    let p_warm_inc_s3 = GraphPublisher::publish_worktree_with_full_options(
        ws.path(),
        graphs.path(),
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_GO,
            ..ScanOptions::default()
        },
        CachePolicy::Enabled,
        Default::default(),
        CommunityPolicy::default(),
    )
    .unwrap();
    assert!(matches!(p_warm_inc_s3.outcome, PublishOutcome::Published { generation_id: 3, .. }));
    assert_eq!(p_warm_inc_s3.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    assert_eq!(p_warm_inc_s3.cache_stats.reset_count, 0);
    assert_eq!(p_warm_inc_s3.cache_stats.cache_hits, 1);
    assert_eq!(p_warm_inc_s3.cache_stats.cache_misses, 1);
    assert_eq!(p_warm_inc_s3.cache_stats.files_reparsed, 1);
    assert_eq!(p_warm_inc_s3.cache_stats.files_reresolved, 1);
    assert_eq!(p_warm_inc_s3.cache_stats.write_status, CacheWriteStatus::Written);
    assert!(!p_warm_inc_s3.cache_stats.community_recomputed);
    assert_eq!(p_warm_inc_s3.cache_stats.community_edge_delta, 0);

    let mut ref_s3_srcs = ref_s2_srcs.clone();
    ref_s3_srcs.insert("pkg/a.go".to_string(), s3_pkg);
    let ref_s3 = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&ref_s3_srcs, &ref_mans).unwrap();
    let ref_s3_dec = priornoesis_graph::leiden::decide_or_recompute_communities(
        ref_s3.graph(),
        Some(&ref_s2_dec.cache_state),
        CommunityPolicy::default(),
        &LeidenConfig::default(),
    )
    .unwrap();
    assert!(!ref_s3_dec.recomputed);
    let d_s3 = scan_workspace_worktree_digest_only(
        ws.path(),
        &ScanHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_GO,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    let ref_s3_snap = compile_graph_ir_to_csr_with_communities(
        ref_s3.graph(),
        CsrHeaderMetadata {
            generation_id: 99,
            git_oid_len: d_s3.git_oid_len,
            git_head_oid: d_s3.git_head_oid,
            dirty_sig: d_s3.dirty_sig,
            built_at_unix: 1,
        },
        Some(&ref_s3_dec.assignment),
    )
    .unwrap();
    let (ref_s3_bytes, _) = serialize_framed_snapshot(&ref_s3_snap).unwrap();
    let man_s3: priornoesis_storage::GraphManifest =
        serde_json::from_str(&fs::read_to_string(&layout.manifest_file).unwrap()).unwrap();
    let warm_s3_bytes = fs::read(layout.worktree_dir.join(&man_s3.snapshot_file)).unwrap();
    go_eval_harness::assert_complete_normalized_csr_equivalent(
        &warm_s3_bytes,
        Some((&layout, &man_s3)),
        &ref_s3_bytes,
        None,
        &search_tokens,
    );

    // S3 -> S4: above-threshold edit adding semantic call edge -> community_recomputed == true
    let s4_pkg = b"package pkg\nfunc Alpha() int { return 10 }\nfunc Extra() int { return Alpha() }\n".to_vec();
    fs::write(ws.path().join("pkg/a.go"), &s4_pkg).unwrap();
    let p_warm_inc_s4 = GraphPublisher::publish_worktree_with_full_options(
        ws.path(),
        graphs.path(),
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_GO,
            ..ScanOptions::default()
        },
        CachePolicy::Enabled,
        Default::default(),
        CommunityPolicy::default(),
    )
    .unwrap();
    assert!(matches!(p_warm_inc_s4.outcome, PublishOutcome::Published { generation_id: 4, .. }));
    assert_eq!(p_warm_inc_s4.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    assert_eq!(p_warm_inc_s4.cache_stats.reset_count, 0);
    assert_eq!(p_warm_inc_s4.cache_stats.files_reparsed, 1);
    assert_eq!(p_warm_inc_s4.cache_stats.write_status, CacheWriteStatus::Written);
    assert!(p_warm_inc_s4.cache_stats.community_recomputed);

    let graphs_bypass = TempDir::new().unwrap();
    let p_bypass_s4 = GraphPublisher::publish_worktree_with_full_options(
        ws.path(),
        graphs_bypass.path(),
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_GO,
            ..ScanOptions::default()
        },
        CachePolicy::Bypass,
        Default::default(),
        CommunityPolicy::default(),
    )
    .unwrap();
    assert_eq!(p_bypass_s4.cache_stats.load_outcome, CacheLoadOutcome::Bypassed);
    let layout_bypass =
        GraphPublisher::layout_for_worktree(ws.path(), graphs_bypass.path()).unwrap();
    go_eval_harness::assert_complete_normalized_csr_layouts_equivalent(
        &layout,
        &layout_bypass,
        &search_tokens,
    );

    // S4 -> S5: Matched ForceRecompute warm vs fresh cold build AND Bypass build
    fs::write(
        ws.path().join("pkg/a.go"),
        b"package pkg\nfunc Alpha() int { return 20 }\nfunc Extra() int { return Alpha() }\n",
    )
    .unwrap();
    let p_warm_fc = GraphPublisher::publish_worktree_with_full_options(
        ws.path(),
        graphs.path(),
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_GO,
            ..ScanOptions::default()
        },
        CachePolicy::Enabled,
        Default::default(),
        CommunityPolicy::ForceRecompute,
    )
    .unwrap();
    assert!(matches!(p_warm_fc.outcome, PublishOutcome::Published { generation_id: 5, .. }));
    assert_eq!(p_warm_fc.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    assert_eq!(p_warm_fc.cache_stats.reset_count, 0);
    assert_eq!(p_warm_fc.cache_stats.cache_hits, 1);
    assert_eq!(p_warm_fc.cache_stats.cache_misses, 1);
    assert_eq!(p_warm_fc.cache_stats.files_reparsed, 1);
    assert_eq!(p_warm_fc.cache_stats.write_status, CacheWriteStatus::Written);
    assert!(p_warm_fc.cache_stats.community_recomputed);

    let graphs_cold = TempDir::new().unwrap();
    let p_cold = GraphPublisher::publish_worktree_with_full_options(
        ws.path(),
        graphs_cold.path(),
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_GO,
            ..ScanOptions::default()
        },
        CachePolicy::Enabled,
        Default::default(),
        CommunityPolicy::ForceRecompute,
    )
    .unwrap();
    assert_eq!(p_cold.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
    let layout_cold =
        GraphPublisher::layout_for_worktree(ws.path(), graphs_cold.path()).unwrap();
    go_eval_harness::assert_complete_normalized_csr_layouts_equivalent(
        &layout,
        &layout_cold,
        &search_tokens,
    );

    let p_bypass_s5 = GraphPublisher::publish_worktree_with_full_options(
        ws.path(),
        graphs_bypass.path(),
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_GO,
            ..ScanOptions::default()
        },
        CachePolicy::Bypass,
        Default::default(),
        CommunityPolicy::ForceRecompute,
    )
    .unwrap();
    assert_eq!(p_bypass_s5.cache_stats.load_outcome, CacheLoadOutcome::Bypassed);
    go_eval_harness::assert_complete_normalized_csr_layouts_equivalent(
        &layout,
        &layout_bypass,
        &search_tokens,
    );

    // GO-R02: enabled_langs_mask change flips dirty_sig_hex and triggers IncompatibleReset (no false ReusedExisting)
    let d_go = scan_workspace_worktree_digest_only(
        ws.path(),
        &ScanHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_GO,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    let d_none = scan_workspace_worktree_digest_only(
        ws.path(),
        &ScanHooks::default(),
        ScanOptions {
            enabled_langs_mask: 0,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    assert_ne!(d_go.dirty_sig, d_none.dirty_sig);

    let p_mask_switch = GraphPublisher::publish_worktree_with_scan_options(
        ws.path(),
        graphs.path(),
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions {
            enabled_langs_mask: enabled_tier1a_langs_mask() | LANG_MASK_GO,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    if cfg!(feature = "lang-python") {
        assert!(
            matches!(p_mask_switch.outcome, PublishOutcome::Published { .. }),
            "mask switch from Go-only to Tier1A+Go must NOT ReusedExisting"
        );
        assert_eq!(p_mask_switch.cache_stats.reset_count, 1);
    }

    // Invalid FileKind 10 and FileKindCapabilityMismatch rejection checks on CSR binary framing
    let mut go_srcs = BTreeMap::new();
    go_srcs.insert("a.go".to_string(), b"package main\nfunc F() {}\n".to_vec());
    let go_builder = GoGraphBuilder::build_full_from_map(&go_srcs).unwrap();
    let go_ir = go_builder.graph();
    let ca = detect_communities(go_ir, &LeidenConfig::default()).unwrap();
    let mut snap = compile_graph_ir_to_csr_with_communities(
        go_ir,
        CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0; 32],
            dirty_sig: [0; 16],
            built_at_unix: 0,
        },
        Some(&ca),
    )
    .unwrap();
    let (bytes, _) = serialize_framed_snapshot(&snap).unwrap();
    let view = OwnedCsrView::from_bytes(&bytes).unwrap();
    assert_eq!(view.file_capability("a.go").unwrap().language, "go");
    assert_eq!(snap.files[0].kind, FileKind::Go as u8);

    // Mutate capability language to mismatch FileKind::Go
    snap.file_capabilities[0].language = 1;
    let (bad_cap_bytes, _) = serialize_framed_snapshot(&snap).unwrap();
    assert!(matches!(
        OwnedCsrView::from_bytes(&bad_cap_bytes),
        Err(SnapshotValidationError::FileKindCapabilityMismatch { .. })
    ));

    // Mutate FileKind to 18 (invalid)
    snap.files[0].kind = 19;
    let (bad_kind_bytes, _) = serialize_framed_snapshot(&snap).unwrap();
    assert!(matches!(
        OwnedCsrView::from_bytes(&bad_kind_bytes),
        Err(SnapshotValidationError::InvalidFileKind(19))
    ));
}

#[test]
fn ckpt2b1_go_r05_frozen_track2_fixtures_and_controls() {
    let root = repo_root();
    let corpora = [
        ("go_single_module", &["calls", "imports_from", "inherits", "references"][..]),
        ("go_workspace_multi_mod", &["calls", "imports_from"][..]),
        ("go_polyglot_tier1a", &["calls", "imports_from"][..]),
    ];

    for (name, required_rels) in corpora {
        // Polyglot fixture requires Tier 1A langs enabled to evaluate all languages together
        if name == "go_polyglot_tier1a"
            && !(cfg!(feature = "lang-python")
                && cfg!(feature = "lang-typescript")
                && cfg!(feature = "lang-javascript")
                && cfg!(feature = "lang-rust"))
        {
            continue;
        }

        let ws = root.join("tests/golden_fixtures/phase2b").join(name);
        let manifest: Value =
            serde_json::from_str(&fs::read_to_string(ws.join("manifest.json")).unwrap()).unwrap();
        let gt_bytes = fs::read(ws.join("ground_truth.json")).unwrap();
        assert_eq!(
            sha256_hex(&gt_bytes),
            manifest["ground_truth_sha256"].as_str().unwrap(),
            "{name}: ground_truth.json sha256 mismatch"
        );
        for (rel_file, expected_sha) in manifest["source_files"].as_object().unwrap() {
            let actual = sha256_hex(&fs::read(ws.join(rel_file)).unwrap());
            assert_eq!(
                actual,
                expected_sha.as_str().unwrap(),
                "{name}/{rel_file} sha256 mismatch"
            );
        }

        let gt_json: Value = serde_json::from_slice(&gt_bytes).unwrap();
        assert_eq!(gt_json["exhaustive"].as_bool(), Some(true));
        assert_eq!(
            gt_json["frozen_before_eval"].as_bool(),
            Some(false),
            "{name}: non-independent development fixtures must record frozen_before_eval=false"
        );
        assert_eq!(
            gt_json["provenance"]["classification"].as_str(),
            Some("non_independent_development_regression_fixture")
        );

        let builder = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        let ir = builder.graph();
        let ca = detect_communities(ir, &LeidenConfig::default()).unwrap();
        let cand = export_graph_ir(ir, Some(&ca), true);

        let out_p = go_parity_out_path(&format!("track2_{name}.json"));
        let report = run_evaluator(
            &cand,
            &ws.join("ground_truth.json"),
            "track2",
            name,
            out_p.as_deref(),
            None,
        );

        assert_eq!(
            report["verdict"].as_str(),
            Some("PASS"),
            "{name} Track 2 failed: {}",
            report["failed_checks"]
        );
        let comm = &report["community_agreement"];
        assert!(
            comm["ari"].as_f64().unwrap() >= 0.85,
            "{name} ARI={} < 0.85",
            comm["ari"]
        );
        assert!(
            comm["pairwise_f1"].as_f64().unwrap() >= 0.90,
            "{name} PF1={} < 0.90",
            comm["pairwise_f1"]
        );
        assert!(
            comm["matched_symbol_coverage"].as_f64().unwrap() >= 0.98,
            "{name} coverage={} < 0.98",
            comm["matched_symbol_coverage"]
        );

        for rel in required_rels {
            let rm = &report["edges_cross_by_relation"][*rel];
            assert!(
                rm["gold"].as_u64().unwrap_or(0) > 0,
                "{name} {rel} gold == 0"
            );
            let er = rm["recall"].as_f64().unwrap();
            let ep = rm["precision"].as_f64().unwrap();
            assert!(er >= 0.95, "{name} {rel} recall={er} < 0.95");
            assert!(ep >= 0.95, "{name} {rel} prec={ep} < 0.95");
        }

        // Diagnostic Track 1 comparison vs frozen Graphify 0.9.112
        let diag_p = go_parity_out_path(&format!("track1_diag_{name}.json"));
        let _diag = run_evaluator(
            &cand,
            &ws.join("reference.graph.json"),
            "track1",
            name,
            diag_p.as_deref(),
            Some(&ws.join("ground_truth.json")),
        );

        // Per-relation ground-truth-based mutation controls on `go_single_module`
        // k_min = floor(0.05 * N_gold_rel) + 1 (adjusted if baseline TP < N_gold_rel)
        if name == "go_single_module" {
            let gold_edges = gt_json["edges"].as_array().unwrap();
            for rel in required_rels {
                let mut gold_cross_pairs: BTreeSet<(String, String)> = BTreeSet::new();
                for ge in gold_edges {
                    if ge["relation"].as_str() == Some(*rel) && ge["cross_file"].as_bool() == Some(true)
                    {
                        let s = ge["source"].as_str().unwrap().to_string();
                        let t = ge["target"].as_str().unwrap().to_string();
                        gold_cross_pairs.insert((s, t));
                    }
                }
                let n_gold = gold_cross_pairs.len();
                assert!(n_gold > 0, "{name} {rel}: n_gold must be positive");
                let base_rec = report["edges_cross_by_relation"][*rel]["recall"]
                    .as_f64()
                    .unwrap();
                assert!(base_rec >= 0.95, "{name} {rel}: baseline must pass >= 0.95");
                let base_tp = report["edges_cross_by_relation"][*rel]["tp"]
                    .as_u64()
                    .unwrap() as usize;
                let k_min = strict_breach_k_min(n_gold, base_tp);
                assert!(k_min >= 1, "{name} {rel}: k_min must be >= 1");

                // Map node id -> `<source_file>::<label>` to match distinct ground-truth edges
                let mut id_to_pair_endpoint: BTreeMap<String, String> = BTreeMap::new();
                for n in cand["nodes"].as_array().unwrap() {
                    let id = n["id"].as_str().unwrap().to_string();
                    let sf = n["source_file"].as_str().unwrap();
                    let lbl = n["label"].as_str().unwrap();
                    id_to_pair_endpoint.insert(id, format!("{sf}::{lbl}"));
                }

                let mut mutated = cand.clone();
                let links = mutated["links"].as_array_mut().unwrap();
                let mut removed = 0usize;
                links.retain(|l| {
                    if removed < k_min
                        && l["relation"].as_str() == Some(*rel)
                        && l["cross_file"].as_bool() == Some(true)
                    {
                        let s = &id_to_pair_endpoint[l["source"].as_str().unwrap()];
                        let t = &id_to_pair_endpoint[l["target"].as_str().unwrap()];
                        if gold_cross_pairs.contains(&(s.clone(), t.clone())) {
                            removed += 1;
                            return false;
                        }
                    }
                    true
                });
                assert_eq!(removed, k_min, "{name} {rel}: failed to remove {k_min} matched gold edges");

                let mut_out = go_parity_out_path(&format!("mutation_{name}_{rel}.json"));
                let mut_rep = run_evaluator(
                    &mutated,
                    &ws.join("ground_truth.json"),
                    "track2",
                    &format!("{name}_mut_{rel}"),
                    mut_out.as_deref(),
                    None,
                );
                assert_ne!(mut_rep["verdict"].as_str(), Some("PASS"));
                let mut_rec = mut_rep["edges_cross_by_relation"][*rel]["recall"]
                    .as_f64()
                    .unwrap();
                assert!(
                    mut_rec < 0.95,
                    "{name} {rel} mutation did not breach recall < 0.95 (got {mut_rec})"
                );
            }

            // Degenerate single-community control -> ARI FAIL
            let mut single_comm = cand.clone();
            for n in single_comm["nodes"].as_array_mut().unwrap() {
                if n["is_module"].as_bool() != Some(true) {
                    n["community"] = json!(0);
                }
            }
            let sc_out = go_parity_out_path("mutation_go_single_comm_ctrl.json");
            let sc_rep = run_evaluator(
                &single_comm,
                &ws.join("ground_truth.json"),
                "track2",
                "go_single_comm_ctrl",
                sc_out.as_deref(),
                None,
            );
            assert_ne!(sc_rep["verdict"].as_str(), Some("PASS"));

            // Degenerate all-singleton community control -> ARI FAIL
            let mut singleton_comm = cand.clone();
            for (idx, n) in singleton_comm["nodes"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .enumerate()
            {
                if n["is_module"].as_bool() != Some(true) {
                    n["community"] = json!(idx + 1000);
                }
            }
            let sg_out = go_parity_out_path("mutation_go_all_singleton_ctrl.json");
            let sg_rep = run_evaluator(
                &singleton_comm,
                &ws.join("ground_truth.json"),
                "track2",
                "go_all_singleton_ctrl",
                sg_out.as_deref(),
                None,
            );
            assert_ne!(sg_rep["verdict"].as_str(), Some("PASS"));
        }
    }

    let _ = enabled_tier1a_langs_mask();
}


#[test]
fn ckpt2b1a_go_v04_invalidation_and_waiter_closure() {
    let mut manifests = BTreeMap::new();
    manifests.insert(
        "go.mod".to_string(),
        b"module example.com/app\n\nreplace example.com/aliaslib => ./pkg/lib\n\ngo 1.22\n"
            .to_vec(),
    );

    let mut sources = BTreeMap::new();
    sources.insert(
        "pkg/lib/a.go".to_string(),
        b"package lib\nfunc Existing() {}\n".to_vec(),
    );
    sources.insert(
        "pkg/app/main.go".to_string(),
        b"package app\nimport . \"example.com/app/pkg/lib\"\nimport alias \"example.com/aliaslib\"\nfunc Run() { Later(); Existing(); alias.Later() }\n".to_vec(),
    );
    sources.insert(
        "cmd/entry/entry.go".to_string(),
        b"package main\nimport \"example.com/app/pkg/app\"\nfunc main() { app.Run() }\n".to_vec(),
    );

    let mut inc = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
    assert!(inc
        .graph()
        .unresolved_references
        .iter()
        .any(|u| u.file == "pkg/app/main.go" && u.raw_target == "Later" && u.reason == UnresolvedRefReason::UnboundName));

    // 1. FileAdded resolves previously unresolved dot-import AND replace-aliased call
    let upd1 = BTreeMap::from([(
        "pkg/lib/b.go".to_string(),
        b"package lib\nfunc Later() {}\n".to_vec(),
    )]);
    sources.extend(upd1.clone());
    let r1 = inc
        .apply_changes(&upd1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert!(r1.reresolved_files.contains("pkg/app/main.go"));
    let full1 = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
    assert_eq!(inc.graph(), full1.graph());
    assert!(inc.graph().edges.iter().any(|e| {
        e.src == "pkg/app/main.go::Run#function"
            && e.dst == "pkg/lib/b.go::Later#function"
            && e.relation == RelationKind::Calls
    }));

    // Check truthful distinct reasons: pkg/lib/a.go is same-pkg ResolutionSurfaceChanged, NOT TransitiveReverseDependent
    let a_reasons = r1
        .invalidations
        .iter()
        .find(|rec| rec.file == "pkg/lib/a.go")
        .map(|rec| &rec.reasons)
        .expect("a.go invalidation record");
    assert!(a_reasons.contains(&InvalidationReason::ResolutionSurfaceChanged));
    assert!(!a_reasons.contains(&InvalidationReason::TransitiveReverseDependent));

    // 2. FileAdded introduces ambiguity on already-resolved `Existing()`
    let upd2 = BTreeMap::from([(
        "pkg/lib/c.go".to_string(),
        b"package lib\nfunc Existing() {}\n".to_vec(),
    )]);
    sources.extend(upd2.clone());
    let r2 = inc
        .apply_changes(&upd2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert!(r2.reresolved_files.contains("pkg/app/main.go"));
    let full2 = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
    assert_eq!(inc.graph(), full2.graph());
    assert!(inc.graph().unresolved_references.iter().any(|u| {
        u.file == "pkg/app/main.go"
            && u.raw_target == "Existing"
            && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
    }));

    // 3. FileAdded shifts canonical ImportsFrom representative lexicographically (`00.go` < `a.go`)
    let upd3 = BTreeMap::from([(
        "pkg/lib/00.go".to_string(),
        b"package lib\nfunc First() {}\n".to_vec(),
    )]);
    sources.extend(upd3.clone());
    let r3 = inc
        .apply_changes(&upd3, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert!(r3.reresolved_files.contains("pkg/app/main.go"));
    let full3 = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
    assert_eq!(inc.graph(), full3.graph());
    assert!(inc.graph().edges.iter().any(|e| {
        e.src == "pkg/app/main.go::<module>#module"
            && e.dst == "pkg/lib/00.go::<module>#module"
            && e.relation == RelationKind::ImportsFrom
    }));

    // 4. Build-constrained FileAdded triggers conservative_fallback_triggered & transitive closure
    let upd4 = BTreeMap::from([(
        "pkg/lib/plat_linux.go".to_string(),
        b"//go:build linux\npackage lib\nfunc Plat() {}\n".to_vec(),
    )]);
    sources.extend(upd4.clone());
    let r4 = inc
        .apply_changes(&upd4, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert!(r4.conservative_fallback_triggered);
    assert!(r4.reresolved_files.contains("pkg/app/main.go"));
    assert!(r4.reresolved_files.contains("cmd/entry/entry.go"));
    let entry_reasons = r4
        .invalidations
        .iter()
        .find(|rec| rec.file == "cmd/entry/entry.go")
        .map(|rec| &rec.reasons)
        .expect("entry.go invalidation record");
    assert!(entry_reasons.contains(&InvalidationReason::TransitiveReverseDependent));
    let full4 = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
    assert_eq!(inc.graph(), full4.graph());

    // 5. Standalone Complete -> ConservativeApproximate -> Complete (without manifest change)
    let upd5_err = BTreeMap::from([(
        "pkg/lib/a0.go".to_string(),
        b"package lib\nfunc First( { broken\n".to_vec(),
    )]);
    sources.extend(upd5_err.clone());
    let r5 = inc
        .apply_changes(&upd5_err, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert!(r5.conservative_fallback_triggered);
    assert!(r5.reresolved_files.contains("pkg/app/main.go"));
    assert!(r5.reresolved_files.contains("cmd/entry/entry.go"));
    assert_eq!(
        inc.graph().files["pkg/lib/a0.go"].resolution_completeness,
        IrResolutionCompleteness::ConservativeApproximate
    );
    let full5 = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
    assert_eq!(inc.graph(), full5.graph());

    let upd6_ok = BTreeMap::from([(
        "pkg/lib/a0.go".to_string(),
        b"package lib\nfunc First() {}\n".to_vec(),
    )]);
    sources.extend(upd6_ok.clone());
    let r6 = inc
        .apply_changes(&upd6_ok, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert!(r6.conservative_fallback_triggered); // transitioning FROM approx still propagates
    assert!(r6.reresolved_files.contains("cmd/entry/entry.go"));
    assert_eq!(
        inc.graph().files["pkg/lib/a0.go"].resolution_completeness,
        IrResolutionCompleteness::Complete
    );
    let full6 = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
    assert_eq!(inc.graph(), full6.graph());

    // 6. File deletion & package change
    sources.remove("pkg/lib/c.go");
    let del_set = BTreeSet::from(["pkg/lib/c.go".to_string()]);
    let r7 = inc
        .apply_changes(&BTreeMap::new(), &del_set, &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert!(r7.reresolved_files.contains("pkg/app/main.go"));
    let full7 = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
    assert_eq!(inc.graph(), full7.graph());
}

#[test]
fn ckpt2b1a_go_v05_resolution_epistemic_and_shadowing() {
    // 1. N01-B: 3-tier replace precedence & version-qualified fail-closed
    //    N01-C: multi-package dir ambiguity
    //    N09-C: malformed go.mod fail-closed without simultaneous ImportsFrom
    let mut manifests = BTreeMap::new();
    manifests.insert(
        "go.work".to_string(),
        b"go 1.22\nuse (\n\t./mod_a\n\t./mod_b\n)\nreplace example.com/shared => ./mod_a/v2\n"
            .to_vec(),
    );
    manifests.insert(
        "mod_a/go.mod".to_string(),
        b"module example.com/mod_a\nreplace example.com/shared => ./v1\nreplace example.com/vermod v1.2.3 => ./v1\n".to_vec(),
    );
    manifests.insert(
        "mod_b/go.mod".to_string(),
        b"module example.com/mod_b\n".to_vec(),
    );

    let mut sources = BTreeMap::new();
    sources.insert(
        "mod_a/v1/lib.go".to_string(),
        b"package v1\nfunc Which() int { return 1 }\n".to_vec(),
    );
    sources.insert(
        "mod_a/v2/lib.go".to_string(),
        b"package v2\nfunc Which() int { return 2 }\n".to_vec(),
    );
    sources.insert(
        "mod_a/mixed/a.go".to_string(),
        b"package alpha\nfunc A() {}\n".to_vec(),
    );
    sources.insert(
        "mod_a/mixed/b.go".to_string(),
        b"package beta\nfunc B() {}\n".to_vec(),
    );
    sources.insert(
        "mod_a/consumer.go".to_string(),
        br#"package moda
import (
    sh "example.com/shared"
    vm "example.com/vermod"
    mx "example.com/mod_a/mixed"
)
func Use() {
    _ = sh.Which()
    _ = vm.Nope()
    _ = mx.A()
}
"#
        .to_vec(),
    );

    let g = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests)
        .unwrap()
        .into_graph();
    // go.work replace overrides mod_a/go.mod replace -> mod_a/v2/lib.go
    assert!(g.edges.iter().any(|e| {
        e.src == "mod_a/consumer.go::Use#function"
            && e.dst == "mod_a/v2/lib.go::Which#function"
            && e.relation == RelationKind::Calls
    }));
    // version-qualified replace fails closed with UnsupportedBuildConfig
    assert!(g.unresolved_references.iter().any(|u| {
        u.file == "mod_a/consumer.go"
            && u.raw_target == "example.com/vermod"
            && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })
    }));
    // multi-package dir fails closed with AmbiguousTarget and emits no ImportsFrom
    assert!(g.unresolved_references.iter().any(|u| {
        u.file == "mod_a/consumer.go"
            && u.raw_target == "example.com/mod_a/mixed"
            && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
    }));
    assert!(!g.edges.iter().any(|e| {
        e.src == "mod_a/consumer.go::<module>#module" && e.dst.starts_with("mod_a/mixed/")
    }));

    // Malformed go.mod fails closed without simultaneous ImportsFrom
    let bad_man = BTreeMap::from([("go.mod".to_string(), b"not a valid go mod\n".to_vec())]);
    let bad_src = BTreeMap::from([(
        "a.go".to_string(),
        b"package main\nimport \"example.com/x\"\nfunc F() {}\n".to_vec(),
    )]);
    let bg = GoGraphBuilder::build_full_from_map_with_manifests(&bad_src, &bad_man)
        .unwrap()
        .into_graph();
    assert_eq!(
        bg.unresolved_references
            .iter()
            .filter(|u| u.raw_target == "example.com/x")
            .count(),
        1
    );
    assert!(bg.unresolved_references.iter().any(|u| {
        u.raw_target == "example.com/x"
            && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })
    }));

    // 2. N05-B, N06-A, N06-B, N08-B, N09-A, N09-B, N09-D, N11-A + 4 lexical shadowing safeguards + bounded composite/generic types
    let mut man2 = BTreeMap::from([("go.mod".to_string(), b"module example.com/ep\ngo 1.22\n".to_vec())]);
    let _ = &mut man2;
    let src2 = BTreeMap::from([
        (
            "dot/dot.go".to_string(),
            b"package dot\nfunc DotFn() {}\n".to_vec(),
        ),
        (
            "types/types.go".to_string(),
            b"package types\ntype Item struct{}\ntype Key string\ntype Val int\ntype ChanMsg struct{}\ntype Box[T any] struct{}\nconst Magic = 42\nvar GlobalFn = func() {}\n"
                .to_vec(),
        ),
        (
            "app/app.go".to_string(),
            br#"//go:build linux
package app
import (
    . "example.com/ep/dot"
    "example.com/ep/types"
)
type Base struct{}
func (b *Base) Promoted() {}
type Sub struct { Base }
func (s *Sub) Own(types.Item) (named *Sub) {
    s.Promoted()
    return named
}
func UseAll(
    _ types.Item,
    m map[types.Key]types.Val,
    ch chan types.ChanMsg,
    bx types.Box[types.Item],
    missing MissingLocalType,
    missingExt types.MissingType,
) (res *types.Item, err error) {
    DotFn()
    _ = types.Magic
    _ = types.GlobalFn
    types.GlobalFn()
    _ = types.Key("k")
    // Lexical shadowing 1: local const shadows package/import name `types`
    const types = 1
    _ = types
    // Lexical shadowing 2: local type shadows outer `Base`
    type Base struct{}
    var _ Base
    // Lexical shadowing 3: range var shadows `dot`
    for dot := range []int{1} {
        _ = dot
    }
    // Lexical shadowing 4: type switch alias shadows `m`
    var x any
    switch m := x.(type) {
    case types.Item:
        _ = m
    }
    // Lexical shadowing 4b: select receive shadows `ch`
    select {
    case v := <-ch:
        _ = v
    default:
    }
    return nil, nil
}
"#
            .to_vec(),
        ),
        (
            "broken/fail.go".to_string(),
            b"{{{{ invalid go syntax".to_vec(),
        ),
    ]);

    let g2 = GoGraphBuilder::build_full_from_map_with_manifests(&src2, &man2)
        .unwrap()
        .into_graph();

    // N09-D: build-constrained file is ConservativeApproximate on initial build
    assert_eq!(
        g2.files["app/app.go"].resolution_completeness,
        IrResolutionCompleteness::ConservativeApproximate
    );
    // N11-A: failed parse reports unavailable capability
    assert_eq!(g2.files["broken/fail.go"].capability.parse_status, "failed");
    assert_eq!(g2.files["broken/fail.go"].capability.symbol_resolution, "unavailable");
    assert_eq!(g2.files["broken/fail.go"].capability.call_graph, "unavailable");

    // N09-A: dot-import call has WildcardImportResolution (Inferred)
    assert!(g2.edges.iter().any(|e| {
        e.src == "app/app.go::UseAll#function"
            && e.dst == "dot/dot.go::DotFn#function"
            && e.relation == RelationKind::Calls
            && e.confidence == Confidence::Inferred
            && e.provenance.kind == EdgeProvenanceKind::WildcardImportResolution
    }));
    // N09-B: promoted method on `s` has InheritedMethodDispatch (Inferred), NOT SelfDirectMethodCall
    assert!(g2.edges.iter().any(|e| {
        e.src == "app/app.go::Sub.Own#method"
            && e.dst == "app/app.go::Base.Promoted#method"
            && e.relation == RelationKind::Calls
            && e.confidence == Confidence::Inferred
            && e.provenance.kind == EdgeProvenanceKind::InheritedMethodDispatch
    }));
    // N05-B & bounded composite/generic types: unnamed param, map[K]V, chan T, Box[Item], tuple return
    for expected_dst in [
        "types/types.go::Item#struct",
        "types/types.go::Key#type",
        "types/types.go::Val#type",
        "types/types.go::ChanMsg#struct",
        "types/types.go::Box#struct",
        "types/types.go::Magic#const",
        "types/types.go::GlobalFn#var",
    ] {
        assert!(
            g2.edges.iter().any(|e| {
                e.src == "app/app.go::UseAll#function"
                    && e.dst == expected_dst
                    && e.relation == RelationKind::References
            }),
            "missing References edge to {expected_dst}"
        );
    }
    // N06-B: types.Key("k") emits References (not Calls); types.GlobalFn() emits DynamicCallee (not Calls)
    assert!(!g2.edges.iter().any(|e| {
        e.dst == "types/types.go::Key#type" && e.relation == RelationKind::Calls
    }));
    assert!(!g2.edges.iter().any(|e| {
        e.dst == "types/types.go::GlobalFn#var" && e.relation == RelationKind::Calls
    }));
    assert!(g2.unresolved_references.iter().any(|u| {
        u.raw_target == "types.GlobalFn" && u.reason == UnresolvedRefReason::DynamicCallee
    }));
    // N08-B: missing named types emit UnboundName / SymbolNotFoundInModule
    assert!(g2.unresolved_references.iter().any(|u| {
        u.kind == UnresolvedRefKind::Reference
            && u.raw_target == "MissingLocalType"
            && u.reason == UnresolvedRefReason::UnboundName
    }));
    assert!(g2.unresolved_references.iter().any(|u| {
        u.kind == UnresolvedRefKind::Reference
            && u.raw_target == "types.MissingType"
            && u.reason == UnresolvedRefReason::SymbolNotFoundInModule
    }));
}

#[test]
fn ckpt2b1a_go_v06_directives_and_init_ordinal_and_exporter() {
    // 1. GO-V06: directive preservation vs ordinary comments, payload whitespace, blank-line detachment, parse-error isolation
    let src_a = br#"package dirtest

import _ "embed"

// Ordinary doc comment
// go:embed spaced_ignored.txt
//go:embed  "a  b.txt"
var Asset string

//go:noinline
func Hot(x int) int {
    // ordinary inline comment
    return x + 1
}

var (
    //go:embed "c.txt"
    GroupedOne string
    GroupedTwo string
)

//go:noinline

func Detached() int { return 2 }

func init() {}
"#;

    let src_same_sem = br#"package dirtest

import _ "embed"

// Changed ordinary doc comment!
// go:embed changed_spaced.txt
//go:embed  "a  b.txt"
var Asset string

//go:noinline
func Hot(x int) int {
    // changed inline comment
    return x + 1
}

var (
    //go:embed "c.txt"
    GroupedOne string
    GroupedTwo string
)

//go:noinline

func Detached() int { return 2 }

func init() {}
"#;

    let src_changed_payload = br#"package dirtest

import _ "embed"

//go:embed  "a b.txt"
var Asset string

//go:noinline
func Hot(x int) int { return x + 1 }

var (
    //go:embed "c.txt"
    GroupedOne string
    GroupedTwo string
)

//go:noinline
func Detached() int { return 2 }

func init() {}
"#;

    let ext_a = extract_go_file("pkg/d.go", src_a);
    let ext_same = extract_go_file("pkg/d.go", src_same_sem);
    let ext_chg = extract_go_file("pkg/d.go", src_changed_payload);

    let fp_of = |ext: &priornoesis_graph::go_lang::GoFileExtraction, name: &str| {
        ext.symbols
            .iter()
            .find(|s| s.name == name)
            .and_then(|s| s.fingerprint.as_ref())
            .map(|f| f.as_storage_string())
    };
    assert_eq!(fp_of(&ext_a, "Asset"), fp_of(&ext_same, "Asset"));
    assert_eq!(fp_of(&ext_a, "Hot"), fp_of(&ext_same, "Hot"));
    assert_eq!(fp_of(&ext_a, "GroupedOne"), fp_of(&ext_same, "GroupedOne"));
    assert_ne!(
        fp_of(&ext_a, "Asset"),
        fp_of(&ext_chg, "Asset"),
        "meaningful whitespace inside //go:embed payload MUST change ast_v2_fp"
    );
    // Blank line detached `//go:noinline` from `Detached` in src_a, whereas attached in src_changed_payload
    assert_ne!(fp_of(&ext_a, "Detached"), fp_of(&ext_chg, "Detached"));

    // Parse-error isolation: broken sibling declaration does NOT poison intact sibling
    let src_err = b"package p\n//go:embed \"ok.txt\"\nvar Good string\nvar Bad = \n";
    let ext_err = extract_go_file("pkg/err.go", src_err);
    assert!(fp_of(&ext_err, "Good").is_some());

    // 2. Section 4: lone init() MUST be SnapshotOrdinalOnly with ordinal sig_hash & rejected as durable anchor
    let lone_init = ext_a.symbols.iter().find(|s| s.name == "init").unwrap();
    assert_eq!(lone_init.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
    assert!(lone_init.key.has_ordinal_discriminator());
    let ws = TempDir::new().unwrap();
    fs::create_dir_all(ws.path().join("pkg")).unwrap();
    fs::write(ws.path().join("go.mod"), b"module example.com/d\n").unwrap();
    fs::write(ws.path().join("pkg/d.go"), src_a).unwrap();
    let resolver = UnifiedSymbolResolver::new();
    assert!(resolver.resolve(ws.path(), &lone_init.key).is_err());

    // 3. Same-line + 11-initializer init@N regression & 5-mode neutral exporter validation
    let ws_init = TempDir::new().unwrap();
    fs::create_dir_all(ws_init.path().join("pkg")).unwrap();
    fs::write(ws_init.path().join("go.mod"), b"module example.com/init11\n\ngo 1.22\n").unwrap();
    let src_11_init = concat!(
        "package pkg\n",
        "func init() { _ = 1 }; func init() { _ = 2 }\n",
        "func init() { _ = 3 }\n",
        "func init() { _ = 4 }\n",
        "func init() { _ = 5 }\n",
        "func init() { _ = 6 }\n",
        "func init() { _ = 7 }\n",
        "func init() { _ = 8 }\n",
        "func init() { _ = 9 }\n",
        "func init() { _ = 10 }\n",
        "func init() { _ = 11 }\n",
        "func Target() int { return 42 }\n",
    );
    fs::write(ws_init.path().join("pkg/init11.go"), src_11_init.as_bytes()).unwrap();

    // Verify InitOrderEvidence::Unavailable refuses to guess
    let b_init = GoGraphBuilder::build_full_from_map(&BTreeMap::from([(
        "pkg/init11.go".to_string(),
        src_11_init.as_bytes().to_vec(),
    )]))
    .unwrap();
    let t2_unavail = go_eval_harness::project_track2_candidate(
        b_init.graph(),
        None,
        true,
        &go_eval_harness::InitOrderEvidence::Unavailable,
    );
    assert_eq!(
        t2_unavail["init_projection_availability"].as_str(),
        Some("partial_or_unavailable_missing_lexical_order")
    );

    // Mode 1: static_full_build -> verifies init@1..init@11 in true lexical order (incl. same-line & >=10)
    let out_m1 = TempDir::new().unwrap();
    let sum_m1 = go_eval_harness::export_static_full_build(
        ws_init.path(),
        out_m1.path(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_GO,
            ..ScanOptions::default()
        },
        Some("test_m1"),
    );
    assert_eq!(sum_m1.files_written.len(), 6);
    let t2_m1: Value =
        serde_json::from_slice(&fs::read(out_m1.path().join("track2_candidate.json")).unwrap())
            .unwrap();
    assert_eq!(t2_m1["init_projection_availability"].as_str(), Some("available"));
    let mut init_pairs: Vec<(String, u64, String)> = t2_m1["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["label"].as_str().is_some_and(|l| l.starts_with("init@")))
        .map(|n| {
            assert_eq!(n["sig_hash"], Value::Null);
            assert_eq!(n["language"].as_str(), Some("go"));
            (
                n["label"].as_str().unwrap().to_string(),
                n["start_line"].as_u64().unwrap(),
                n["canonical_key"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(init_pairs.len(), 11);
    init_pairs.sort_by_key(|(lbl, _, _)| lbl.strip_prefix("init@").unwrap().parse::<u64>().unwrap());
    assert_eq!(init_pairs[0].0, "init@1");
    assert_eq!(init_pairs[0].1, 2);
    assert_eq!(init_pairs[1].0, "init@2");
    assert_eq!(init_pairs[1].1, 2);
    assert_eq!(init_pairs[9].0, "init@10");
    assert_eq!(init_pairs[10].0, "init@11");
    let tel_m1: Value = serde_json::from_slice(
        &fs::read(out_m1.path().join("incremental_and_cache_telemetry.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        tel_m1["availability"].as_str(),
        Some("not_applicable_static_full_build")
    );
    assert_eq!(tel_m1["present"], json!(false));

    // Mode 2: incremental_in_memory
    let mut inc_srcs = BTreeMap::from([(
        "pkg/init11.go".to_string(),
        src_11_init.as_bytes().to_vec(),
    )]);
    let inc_mans = BTreeMap::from([(
        "go.mod".to_string(),
        b"module example.com/init11\n\ngo 1.22\n".to_vec(),
    )]);
    let mut ws_b = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&inc_srcs, &inc_mans).unwrap();
    let d0 = priornoesis_graph::leiden::decide_or_recompute_communities(
        ws_b.graph(),
        None,
        CommunityPolicy::default(),
        &LeidenConfig::default(),
    )
    .unwrap();
    let pred_m2 = go_eval_harness::capture_incremental_predecessor(
        &ws_b,
        &inc_srcs,
        &inc_mans,
        CommunityPolicy::default(),
    );
    let added = b"package pkg\nfunc Extra() int { return Target() }\n".to_vec();
    inc_srcs.insert("pkg/extra.go".to_string(), added.clone());
    let inc_rep = ws_b
        .apply_changes(
            &BTreeMap::from([("pkg/extra.go".to_string(), added)]),
            &BTreeSet::new(),
            &BTreeMap::new(),
            &BTreeSet::new(),
        )
        .unwrap();
    let d1 = priornoesis_graph::leiden::decide_or_recompute_communities(
        ws_b.graph(),
        Some(&d0.cache_state),
        CommunityPolicy::default(),
        &LeidenConfig::default(),
    )
    .unwrap();
    let out_m2 = TempDir::new().unwrap();
    let sum_m2 = go_eval_harness::export_incremental_observation(
        &pred_m2,
        &ws_b,
        &inc_rep,
        &d1,
        CommunityPolicy::default(),
        Some((&inc_srcs, &inc_mans)),
        LANG_MASK_GO,
        vec!["add_pkg_extra".to_string()],
        out_m2.path(),
        Some("test_m2"),
    );
    assert_eq!(sum_m2.files_written.len(), 8);
    let pre_ir_m2: Value =
        serde_json::from_slice(&fs::read(out_m2.path().join("pre_update_graph_ir.json")).unwrap())
            .unwrap();
    assert_eq!(pre_ir_m2["graph_ir"], serde_json::to_value(&pred_m2.pre_graph_ir).unwrap());
    let tel_m2: Value = serde_json::from_slice(
        &fs::read(out_m2.path().join("incremental_and_cache_telemetry.json")).unwrap(),
    )
    .unwrap();
    assert_ne!(
        tel_m2["pre_source_inventory_digest_blake3"],
        tel_m2["post_source_inventory_digest_blake3"]
    );

    // Mode 3 (external boundary): hydrated_external_unavailable
    let out_m3 = TempDir::new().unwrap();
    go_eval_harness::export_hydrated_observation_external_unavailable(
        out_m3.path(),
        LANG_MASK_GO,
        Some("test_m3"),
    );
    let raw_m3: Value =
        serde_json::from_slice(&fs::read(out_m3.path().join("raw_graph_ir.json")).unwrap()).unwrap();
    assert_eq!(raw_m3["availability"].as_str(), Some("unavailable_pub_crate_api"));

    // Mode 4: published_csr + Mode 5: independent_reference
    let graphs_m4 = TempDir::new().unwrap();
    let pub_res = GraphPublisher::publish_worktree_with_full_options(
        ws_init.path(),
        graphs_m4.path(),
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_GO,
            ..ScanOptions::default()
        },
        CachePolicy::Enabled,
        Default::default(),
        CommunityPolicy::default(),
    )
    .unwrap();
    let lay_m4 = GraphPublisher::layout_for_worktree(ws_init.path(), graphs_m4.path()).unwrap();
    let out_m4 = TempDir::new().unwrap();
    let sum_m4 = go_eval_harness::export_published_csr_observation(
        ws_init.path(),
        &lay_m4,
        &pub_res,
        ScanOptions {
            enabled_langs_mask: LANG_MASK_GO,
            ..ScanOptions::default()
        },
        "Enabled",
        CommunityPolicy::default(),
        vec!["cold_publish".to_string()],
        out_m4.path(),
        Some("test_m4"),
    );
    let raw_m4: Value =
        serde_json::from_slice(&fs::read(out_m4.path().join("raw_graph_ir.json")).unwrap()).unwrap();
    assert_eq!(raw_m4["availability"].as_str(), Some("not_exposed_by_publish_api"));

    let out_m5 = TempDir::new().unwrap();
    go_eval_harness::export_independent_reference_static(
        ws_init.path(),
        out_m5.path(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_GO,
            ..ScanOptions::default()
        },
        &sum_m4.execution_id,
        Some("test_m5"),
    );
    let _ = GO_SEMANTICS_COMPAT_VER;
}

#[test]
fn ckpt2b1a_go_tier1a_scan_invariance_and_cache_safety_controls() {
    // 1. Tier 1A-only scanning invariance when Go sources, go.mod, and go.work are present
    let tmp = TempDir::new().unwrap();
    let ws_a = tmp.path().join("ws_a");
    let ws_b = tmp.path().join("ws_b");
    fs::create_dir_all(ws_a.join("py")).unwrap();
    fs::create_dir_all(ws_b.join("py")).unwrap();
    fs::write(ws_a.join("py/a.py"), b"def f():\n    return 1\n").unwrap();
    fs::write(ws_b.join("py/a.py"), b"def f():\n    return 1\n").unwrap();
    fs::write(ws_b.join("go.mod"), b"module example.com/g\n").unwrap();
    fs::write(ws_b.join("go.work"), b"go 1.22\nuse .\n").unwrap();
    fs::write(ws_b.join("main.go"), b"package main\nfunc main() {}\n").unwrap();

    let t1a_opts = ScanOptions {
        enabled_langs_mask: enabled_tier1a_langs_mask(),
        ..ScanOptions::default()
    };
    let sa = scan_workspace_worktree_with_options(&ws_a, &ScanHooks::default(), t1a_opts).unwrap();
    let sb = scan_workspace_worktree_with_options(&ws_b, &ScanHooks::default(), t1a_opts).unwrap();
    assert_eq!(sa.sources, sb.sources);
    assert_eq!(sa.manifests, sb.manifests);
    assert_eq!(sa.digest.dirty_sig, sb.digest.dirty_sig);

    // 2. Cache safety & corruption controls on framed Go ir_cache.sqlite
    let graphs = TempDir::new().unwrap();
    let ws_go = tmp.path().join("ws_go");
    fs::create_dir_all(&ws_go).unwrap();
    fs::write(ws_go.join("go.mod"), b"module example.com/c\n").unwrap();
    fs::write(ws_go.join("a.go"), b"package c\nfunc F() {}\n").unwrap();
    let r1 = GraphPublisher::publish_worktree_with_scan_options(
        &ws_go,
        graphs.path(),
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_GO,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    assert!(matches!(r1.outcome, PublishOutcome::Published { .. }));
    let layout = GraphPublisher::layout_for_worktree(&ws_go, graphs.path()).unwrap();

    // Reuse works on unchanged Go worktree
    let r_reuse = GraphPublisher::publish_worktree_with_scan_options(
        &ws_go,
        graphs.path(),
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_GO,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    assert!(matches!(r_reuse.outcome, PublishOutcome::ReusedExisting { .. }));

    // Corrupt checksum in cached_files -> CorruptReset (via CommunityPolicy::ForceRecompute to bypass reuse)
    let corrupt_script = r#"
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute("UPDATE cached_files SET parsed_payload_blake3 = '0000' WHERE rel_path = 'a.go'")
c.commit()
c.close()
"#;
    let st = Command::new("python3")
        .arg("-c")
        .arg(corrupt_script)
        .arg(&layout.ir_cache_file)
        .status()
        .unwrap();
    assert!(st.success());
    let r_corrupt = GraphPublisher::publish_worktree_with_full_options(
        &ws_go,
        graphs.path(),
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_GO,
            ..ScanOptions::default()
        },
        CachePolicy::Enabled,
        Default::default(),
        CommunityPolicy::ForceRecompute,
    )
    .unwrap();
    assert_eq!(r_corrupt.cache_stats.load_outcome, CacheLoadOutcome::CorruptReset);
    assert_eq!(r_corrupt.cache_stats.reset_count, 1);

    // CapExceededBypass when max_blob_bytes is tiny (accounting 12-byte header)
    let r_cap = GraphPublisher::publish_worktree_with_full_options(
        &ws_go,
        graphs.path(),
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_GO,
            ..ScanOptions::default()
        },
        CachePolicy::Enabled,
        priornoesis_storage::IrCacheLimits {
            max_blob_bytes: 8,
            ..Default::default()
        },
        CommunityPolicy::ForceRecompute,
    )
    .unwrap();
    assert_eq!(r_cap.cache_stats.load_outcome, CacheLoadOutcome::CapExceededBypass);
    assert_eq!(r_cap.cache_stats.reset_count, 0);
}

fn strict_breach_k_min(n_gold: usize, base_tp: usize) -> usize {
    assert!(n_gold > 0, "n_gold must be positive");
    let max_failing_tp = (19u128.checked_mul(n_gold as u128).unwrap() - 1) / 20;
    let k_min = (base_tp as u128).saturating_sub(max_failing_tp).max(1) as usize;
    assert!(
        base_tp >= k_min && 20u128 * ((base_tp - k_min) as u128) < 19u128 * (n_gold as u128),
        "k_min={k_min} failed to breach 0.95 for n_gold={n_gold}, base_tp={base_tp}"
    );
    k_min
}

#[test]
fn ckpt2b1a_mutation_arithmetic_boundary_controls() {
    for (n_gold, base_tp, expected_k) in [
        (1usize, 1usize, 1usize),
        (19, 19, 1),
        (20, 20, 2),
        (21, 21, 2),
        (40, 40, 3),
        (100, 100, 6),
    ] {
        assert_eq!(strict_breach_k_min(n_gold, base_tp), expected_k);
    }
}

#[test]
#[ignore]
fn ckpt2b1a_neutral_go_eval_export_cli() {
    let corpus = std::env::var_os("JEV_GO_EVAL_CORPUS_DIR")
        .map(PathBuf::from)
        .expect("JEV_GO_EVAL_CORPUS_DIR must be set");
    let out_dir = std::env::var_os("JEV_GO_EVAL_OUT_DIR")
        .map(PathBuf::from)
        .expect("JEV_GO_EVAL_OUT_DIR must be set");
    let mode = std::env::var("JEV_GO_EVAL_MODE").unwrap_or_else(|_| "static".to_string());
    let lang_mask: u32 = match std::env::var("JEV_GO_EVAL_LANG_MASK")
        .unwrap_or_else(|_| "default".to_string())
        .as_str()
    {
        "default" => ScanOptions::default().enabled_langs_mask,
        "go" => LANG_MASK_GO,
        "tier1a+go" => enabled_tier1a_langs_mask() | LANG_MASK_GO,
        other => other.parse().expect("valid u32 JEV_GO_EVAL_LANG_MASK"),
    };
    let scan_opts = ScanOptions {
        enabled_langs_mask: lang_mask,
        ..ScanOptions::default()
    };

    let summary = match mode.as_str() {
        "static" => go_eval_harness::export_static_full_build(&corpus, &out_dir, scan_opts, None),
        "incremental" => {
            let mut snap = priornoesis_graph::scanner::scan_workspace_worktree_with_options(
                &corpus,
                &ScanHooks::default(),
                scan_opts,
            )
            .expect("scan corpus");
            let mut builder = WorkspaceGraphBuilder::build_full_from_map_with_manifests(
                &snap.sources,
                &snap.manifests,
            )
            .expect("build initial");
            let pred = go_eval_harness::capture_incremental_predecessor(
                &builder,
                &snap.sources,
                &snap.manifests,
                CommunityPolicy::default(),
            );
            let mut upd = BTreeMap::new();
            let mut rem = BTreeSet::new();
            let mut mut_seq = Vec::new();
            if let Some(mpath) = std::env::var_os("JEV_GO_EVAL_MUTATION_JSON") {
                let raw: Value = serde_json::from_slice(&fs::read(mpath).unwrap()).unwrap();
                if let Some(obj) = raw["updated_files"].as_object() {
                    for (k, v) in obj {
                        let bytes = v.as_str().unwrap().as_bytes().to_vec();
                        snap.sources.insert(k.clone(), bytes.clone());
                        upd.insert(k.clone(), bytes);
                    }
                }
                if let Some(arr) = raw["removed_files"].as_array() {
                    for v in arr {
                        let k = v.as_str().unwrap().to_string();
                        snap.sources.remove(&k);
                        rem.insert(k);
                    }
                }
                mut_seq.push("explicit_mutation_json".to_string());
            }
            let rep = builder
                .apply_changes(&upd, &rem, &BTreeMap::new(), &BTreeSet::new())
                .unwrap();
            let d1 = priornoesis_graph::leiden::decide_or_recompute_communities(
                builder.graph(),
                Some(&pred.pre_community_decision.cache_state),
                CommunityPolicy::default(),
                &LeidenConfig::default(),
            )
            .unwrap();
            go_eval_harness::export_incremental_observation(
                &pred,
                &builder,
                &rep,
                &d1,
                CommunityPolicy::default(),
                Some((&snap.sources, &snap.manifests)),
                lang_mask,
                mut_seq,
                &out_dir,
                None,
            )
        }
        "hydrated_external_unavailable" => {
            go_eval_harness::export_hydrated_observation_external_unavailable(
                &out_dir,
                lang_mask,
                None,
            )
        }
        "published_csr" => {
            let graphs_dir = std::env::var_os("JEV_GO_EVAL_GRAPHS_DIR")
                .map(PathBuf::from)
                .expect("JEV_GO_EVAL_GRAPHS_DIR must be set for published_csr mode");
            let pub_res = GraphPublisher::publish_worktree_with_full_options(
                &corpus,
                &graphs_dir,
                &PublishOptions::default(),
                &mut PublishHooks::default(),
                scan_opts,
                CachePolicy::Enabled,
                Default::default(),
                CommunityPolicy::default(),
            )
            .unwrap();
            let layout = GraphPublisher::layout_for_worktree(&corpus, &graphs_dir).unwrap();
            go_eval_harness::export_published_csr_observation(
                &corpus,
                &layout,
                &pub_res,
                scan_opts,
                "Enabled",
                CommunityPolicy::default(),
                vec!["publish".to_string()],
                &out_dir,
                None,
            )
        }
        "independent_reference" => {
            let ref_for = std::env::var("JEV_GO_EVAL_REF_FOR")
                .expect("JEV_GO_EVAL_REF_FOR must be set for independent_reference mode");
            go_eval_harness::export_independent_reference_static(
                &corpus,
                &out_dir,
                scan_opts,
                &ref_for,
                None,
            )
        }
        "fingerprint_verify" => {
            let spec_path = std::env::var_os("JEV_GO_VERIFY_SPEC_JSON")
                .map(PathBuf::from)
                .expect("JEV_GO_VERIFY_SPEC_JSON must be set for fingerprint_verify mode");
            let raw: Value = serde_json::from_slice(&fs::read(spec_path).unwrap()).unwrap();
            let cases: Vec<go_eval_harness::FingerprintVerifyCase> = raw
                .as_array()
                .expect("verify spec must be JSON array")
                .iter()
                .map(|item| go_eval_harness::FingerprintVerifyCase {
                    case_id: item["case_id"].as_str().unwrap().to_string(),
                    rel_path: item["rel_path"].as_str().unwrap().to_string(),
                    symbol_hint: item["symbol_hint"].as_str().unwrap().to_string(),
                    before_bytes: item["before_source"].as_str().unwrap().as_bytes().to_vec(),
                    after_bytes: item["after_source"].as_str().unwrap().as_bytes().to_vec(),
                    extra_before_files: BTreeMap::new(),
                    extra_after_files: BTreeMap::new(),
                })
                .collect();
            let sum = go_eval_harness::export_fingerprint_and_anchor_verification(
                &cases,
                &out_dir,
                None,
            );
            assert_eq!(sum.files_written.len(), 1);
            return;
        }
        other => panic!("unsupported JEV_GO_EVAL_MODE: {other}"),
    };
    let expected_count = if mode == "incremental" { 8 } else { 6 };
    assert_eq!(summary.files_written.len(), expected_count);
}

#[test]
fn ckpt2b1a_go_fingerprint_and_anchor_verification_controls() {
    let cases = vec![
        go_eval_harness::FingerprintVerifyCase {
            case_id: "comment_and_formatting".to_string(),
            rel_path: "pkg/a.go".to_string(),
            symbol_hint: "Compute".to_string(),
            before_bytes: b"package pkg\nfunc Compute(x int) int {\n\treturn x + 1\n}\n".to_vec(),
            after_bytes: b"package pkg\n// irrelevant comment\nfunc Compute(  x int ) int {\n\treturn x + 1 // trailing\n}\n".to_vec(),
            extra_before_files: BTreeMap::new(),
            extra_after_files: BTreeMap::new(),
        },
        go_eval_harness::FingerprintVerifyCase {
            case_id: "meaningful_ast_change".to_string(),
            rel_path: "pkg/a.go".to_string(),
            symbol_hint: "Compute".to_string(),
            before_bytes: b"package pkg\nfunc Compute(x int) int { return x + 1 }\n".to_vec(),
            after_bytes: b"package pkg\nfunc Compute(x int) int { return x + 2 }\n".to_vec(),
            extra_before_files: BTreeMap::new(),
            extra_after_files: BTreeMap::new(),
        },
        go_eval_harness::FingerprintVerifyCase {
            case_id: "symbol_directive_change".to_string(),
            rel_path: "pkg/d.go".to_string(),
            symbol_hint: "Hot".to_string(),
            before_bytes: b"package pkg\n//go:noinline\nfunc Hot() int { return 1 }\n".to_vec(),
            after_bytes: b"package pkg\n//go:nosplit\nfunc Hot() int { return 1 }\n".to_vec(),
            extra_before_files: BTreeMap::new(),
            extra_after_files: BTreeMap::new(),
        },
        go_eval_harness::FingerprintVerifyCase {
            case_id: "file_build_constraint_change".to_string(),
            rel_path: "pkg/b.go".to_string(),
            symbol_hint: "Plat".to_string(),
            before_bytes: b"//go:build linux\npackage pkg\nfunc Plat() int { return 1 }\n".to_vec(),
            after_bytes: b"//go:build darwin\npackage pkg\nfunc Plat() int { return 1 }\n".to_vec(),
            extra_before_files: BTreeMap::new(),
            extra_after_files: BTreeMap::new(),
        },
        go_eval_harness::FingerprintVerifyCase {
            case_id: "parse_error_intact_sibling".to_string(),
            rel_path: "pkg/p.go".to_string(),
            symbol_hint: "Ok".to_string(),
            before_bytes: b"package pkg\nfunc Ok() int { return 1 }\n".to_vec(),
            after_bytes: b"package pkg\nfunc Ok() int { return 1 }\nfunc Broken( {\n".to_vec(),
            extra_before_files: BTreeMap::new(),
            extra_after_files: BTreeMap::new(),
        },
        go_eval_harness::FingerprintVerifyCase {
            case_id: "parse_error_in_target".to_string(),
            rel_path: "pkg/p2.go".to_string(),
            symbol_hint: "Ok".to_string(),
            before_bytes: b"package pkg\nfunc Ok() int { return 1 }\n".to_vec(),
            after_bytes: b"package pkg\nfunc Ok() int { return \n".to_vec(),
            extra_before_files: BTreeMap::new(),
            extra_after_files: BTreeMap::new(),
        },
        go_eval_harness::FingerprintVerifyCase {
            case_id: "snapshot_ordinal_only_init".to_string(),
            rel_path: "pkg/i.go".to_string(),
            symbol_hint: "init".to_string(),
            before_bytes: b"package pkg\nfunc init() {}\n".to_vec(),
            after_bytes: b"package pkg\nfunc init() {}\n".to_vec(),
            extra_before_files: BTreeMap::new(),
            extra_after_files: BTreeMap::new(),
        },
    ];
    let out = TempDir::new().unwrap();
    let sum = go_eval_harness::export_fingerprint_and_anchor_verification(
        &cases,
        out.path(),
        Some("verify_ctrl"),
    );
    assert_eq!(sum.files_written, vec!["fingerprint_and_anchor_verification.json"]);
    let doc: Value = serde_json::from_slice(
        &fs::read(out.path().join("fingerprint_and_anchor_verification.json")).unwrap(),
    )
    .unwrap();
    let arr = doc["cases"].as_array().unwrap();
    assert_eq!(arr[0]["anchor_verify_against_after"]["anchor_state"], json!("ANCHOR_UNCHANGED"));
    assert_ne!(arr[0]["before_native_state"]["body_fp"], arr[0]["after_native_state"]["body_fp"]);
    assert_eq!(arr[1]["anchor_verify_against_after"]["anchor_state"], json!("CODE_MODIFIED_SINCE_SAVED"));
    assert_eq!(arr[2]["anchor_verify_against_after"]["anchor_state"], json!("CODE_MODIFIED_SINCE_SAVED"));
    assert_eq!(arr[3]["anchor_verify_against_after"]["anchor_state"], json!("ANCHOR_UNCHANGED"));
    assert_ne!(
        arr[3]["before_native_state"]["file_resolution_fp"],
        arr[3]["after_native_state"]["file_resolution_fp"]
    );
    assert_eq!(arr[4]["anchor_verify_against_after"]["anchor_state"], json!("ANCHOR_UNCHANGED"));
    assert_eq!(arr[5]["anchor_verify_against_after"]["anchor_state"], json!("VERIFICATION_UNAVAILABLE"));
    assert_eq!(arr[6]["anchor_build_from_before"]["status"], json!("error"));
    assert_eq!(arr[6]["anchor_verify_against_after"]["anchor_state"], json!("AMBIGUOUS_TARGET"));
    assert!(arr[6]["before_native_state"]["ast_v2_fp"].is_string());
}

#[test]
fn ckpt2b1a_structured_unresolved_multiplicity_and_mode_schemas() {
    let mut ir = GraphIr::default();
    ir.unresolved_references.insert(priornoesis_graph::UnresolvedReference {
        file: "pkg/a.go".to_string(),
        enclosing_symbol: Some("pkg/a.go::F#function".to_string()),
        line: 10,
        kind: UnresolvedRefKind::Call,
        raw_target: "X".to_string(),
        reason: UnresolvedRefReason::AmbiguousTarget {
            candidates: vec!["a::X".to_string(), "b::X".to_string()],
        },
    }.into());
    ir.unresolved_references.insert(priornoesis_graph::UnresolvedReference {
        file: "pkg/a.go".to_string(),
        enclosing_symbol: Some("pkg/a.go::F#function".to_string()),
        line: 10,
        kind: UnresolvedRefKind::Call,
        raw_target: "X".to_string(),
        reason: UnresolvedRefReason::AmbiguousTarget {
            candidates: vec!["c::X".to_string(), "d::X".to_string()],
        },
    }.into());
    assert_eq!(ir.unresolved_references.len(), 2);
    let sidecar = go_eval_harness::build_semantic_sidecar(&ir);
    let unres = sidecar["unresolved"].as_array().unwrap();
    assert_eq!(unres.len(), 2);
    assert_ne!(unres[0]["reason_raw"], unres[1]["reason_raw"]);
    assert_ne!(unres[0]["candidates"], unres[1]["candidates"]);
}

#[test]
fn ckpt2b1_cons_p01_type_args_builtins_and_generics() {
    let mut manifests = BTreeMap::new();
    manifests.insert("go.mod".to_string(), b"module example.com/p01\n\ngo 1.22\n".to_vec());

    let pkg_src = br#"package pkg
type Item struct{}
type K struct{}
type V struct{}
const MyConst = 42
func Foo[T any](x T) T { return x }
"#;
    let ints_src = br#"package ints
type Dummy struct{}
"#;
    let main_src = br#"package main
import (
    "example.com/p01/pkg"
    int "example.com/p01/ints"
)

type Item struct{}
type Box[T any] struct{}
type PairBox[A any, B any] struct{}
type MySlice []Item
type error struct{}

const Capacity = 8

func computeCap() int { return 4 }
func Foo[T any](x T) T { return x }

var pkgFns = []func(int){}
const idx = 0

func UseTypesAndGenerics(e error) {
    _ = make(map[int]Item)
    _ = make([]*pkg.Item, 0)
    _ = make(chan pkg.Item, 1)
    _ = make(map[pkg.K]Box[pkg.V])
    _ = new(Item)
    _ = new(pkg.Item)
    _ = new(*Item)
    _ = new(Box[Item])
    _ = new(PairBox[pkg.K, pkg.V])
    _ = make(MySlice, computeCap())
    _ = Foo[Item](Item{})
    _ = pkg.Foo[[]pkg.Item](nil)
    pkgFns[idx](1)
    fns := []func(int){}
    fns[idx](2)
    _ = new([Capacity]Item)
    var buf [Capacity]Item
    _ = buf
    _ = new(error)
    _ = new(int)
    _ = new(string)
    _ = new(new(new(new(new(Item)))))
}
"#;
    let non_type_shadow_src = br#"package main
func UseErrFn() {
    _ = new(error)
}
"#;
    let sources = BTreeMap::from([
        ("pkg/pkg.go".to_string(), pkg_src.to_vec()),
        ("ints/ints.go".to_string(), ints_src.to_vec()),
        ("main.go".to_string(), main_src.to_vec()),
    ]);

    let builder = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
    let ir = builder.graph();

    let has_edge = |src_substr: &str, dst_substr: &str, rel: RelationKind| -> bool {
        ir.edges.iter().any(|e| {
            e.src.contains(src_substr) && e.dst.contains(dst_substr) && e.relation == rel
        })
    };

    // 1. make/new composite & generic type args
    assert!(has_edge("UseTypesAndGenerics#function", "main.go::Item#struct", RelationKind::References));
    assert!(has_edge("UseTypesAndGenerics#function", "pkg/pkg.go::Item#struct", RelationKind::References));
    assert!(has_edge("UseTypesAndGenerics#function", "pkg/pkg.go::K#struct", RelationKind::References));
    assert!(has_edge("UseTypesAndGenerics#function", "pkg/pkg.go::V#struct", RelationKind::References));
    assert!(has_edge("UseTypesAndGenerics#function", "main.go::Box#struct", RelationKind::References));
    assert!(has_edge("UseTypesAndGenerics#function", "main.go::PairBox#struct", RelationKind::References));
    assert!(has_edge("UseTypesAndGenerics#function", "main.go::MySlice#type", RelationKind::References));
    assert!(has_edge("UseTypesAndGenerics#function", "main.go::computeCap#function", RelationKind::Calls));

    // 2. Generic calls vs index calls
    assert!(has_edge("UseTypesAndGenerics#function", "main.go::Foo#function", RelationKind::Calls));
    assert!(has_edge("UseTypesAndGenerics#function", "pkg/pkg.go::Foo#function", RelationKind::Calls));
    assert!(has_edge("UseTypesAndGenerics#function", "main.go::idx#const", RelationKind::References));
    assert!(!has_edge("UseTypesAndGenerics#function", "idx", RelationKind::Calls));
    assert!(ir.unresolved_references.iter().any(|u| {
        u.file == "main.go" && u.reason == UnresolvedRefReason::DynamicCallee
    }));

    // 3. Expression-bearing type position `[Capacity]Item`
    assert!(has_edge("UseTypesAndGenerics#function", "main.go::Capacity#const", RelationKind::References));

    // 4. Predeclared shadowing: user `type error struct{}` resolves, `import int` shadows `int` -> UnboundName,
    //    unshadowed `string` produces no error.
    assert!(has_edge("UseTypesAndGenerics#function", "main.go::error#struct", RelationKind::References));
    assert!(ir.unresolved_references.iter().any(|u| {
        u.file == "main.go" && u.raw_target == "int" && u.reason == UnresolvedRefReason::UnboundName
    }));
    assert!(!ir.unresolved_references.iter().any(|u| u.raw_target == "string"));

    // 5. Dedup on References edges per (src, dst)
    let mut ref_pairs = BTreeSet::new();
    for e in &ir.edges {
        if e.relation == RelationKind::References {
            assert!(ref_pairs.insert((e.src.clone(), e.dst.clone())), "duplicate References edge: {:?}", e);
        }
    }

    // 6. Non-type shadowing of `error` in separate package without `type error struct{}`
    let mut s_non_type = BTreeMap::from([(
        "nt/nt.go".to_string(),
        b"package nt\nfunc error() {}\nfunc Run() { _ = new(error) }\n".to_vec(),
    )]);
    let _ = non_type_shadow_src;
    let b_nt = GoGraphBuilder::build_full_from_map_with_manifests(&s_non_type, &manifests).unwrap();
    assert!(!b_nt.graph().edges.iter().any(|e| e.relation == RelationKind::References && e.dst.contains("error#function")));
    assert!(b_nt.graph().unresolved_references.iter().any(|u| u.raw_target == "error" && u.reason == UnresolvedRefReason::UnboundName));
    s_non_type.clear();

    // 7. Consistent R01 builtin shadowing + incremental add/remove + local `new := fn`
    let mut inc_srcs = BTreeMap::from([
        ("pkg/pkg.go".to_string(), pkg_src.to_vec()),
        ("use/u.go".to_string(), b"package u\nimport \"example.com/p01/pkg\"\ntype Item struct{}\nvar arr = []int{1}\nconst idx = 0\nfunc Run() {\n    _ = new(Item)\n}\nfunc LocalShadow(fn func(any)) {\n    new := fn\n    new(pkg.MyConst)\n    new(arr[idx])\n}\n".to_vec()),
    ]);
    let mut inc = GoGraphBuilder::build_full_from_map_with_manifests(&inc_srcs, &manifests).unwrap();
    assert!(inc.graph().edges.iter().any(|e| e.src.contains("Run#function") && e.dst.contains("Item#struct") && e.relation == RelationKind::References));
    assert!(inc.graph().edges.iter().any(|e| e.src.contains("LocalShadow#function") && e.dst.contains("pkg/pkg.go::MyConst#const") && e.relation == RelationKind::References));
    assert!(inc.graph().edges.iter().any(|e| e.src.contains("LocalShadow#function") && e.dst.contains("use/u.go::idx#const") && e.relation == RelationKind::References));

    // Add package-level `func new` in sibling file -> Run() switches from TypeRef(Item) to Calls(new#function)
    let sib_new = b"package u\nfunc new(v any) int { return 0 }\n".to_vec();
    inc_srcs.insert("use/shadow.go".to_string(), sib_new.clone());
    inc.apply_changes(&BTreeMap::from([("use/shadow.go".to_string(), sib_new)]), &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
    let cold_shadow = GoGraphBuilder::build_full_from_map_with_manifests(&inc_srcs, &manifests).unwrap();
    assert_eq!(inc.graph(), cold_shadow.graph());
    assert!(inc.graph().edges.iter().any(|e| e.src.contains("Run#function") && e.dst.contains("use/shadow.go::new#function") && e.relation == RelationKind::Calls));
    assert!(!inc.graph().edges.iter().any(|e| e.src.contains("Run#function") && e.dst.contains("Item#struct") && e.relation == RelationKind::References));

    // Remove `use/shadow.go` -> reverts to TypeRef(Item)
    inc_srcs.remove("use/shadow.go");
    inc.apply_changes(&BTreeMap::new(), &BTreeSet::from(["use/shadow.go".to_string()]), &BTreeMap::new(), &BTreeSet::new()).unwrap();
    let cold_unshadow = GoGraphBuilder::build_full_from_map_with_manifests(&inc_srcs, &manifests).unwrap();
    assert_eq!(inc.graph(), cold_unshadow.graph());
    assert!(inc.graph().edges.iter().any(|e| e.src.contains("Run#function") && e.dst.contains("Item#struct") && e.relation == RelationKind::References));
}

#[test]
fn ckpt2b1_cons_d01_to_d07_workspace_availability_and_adjacent() {
    // D01 & D02: Workspace replace propagation, override, contradictory replaces, populated vs empty,
    //            two populated providers -> AmbiguousTarget, standalone non-member isolation, incremental wake.
    {
        let mut manifests = BTreeMap::from([
            ("go.work".to_string(), b"go 1.22\nuse (\n    ./mod_a\n    ./mod_b\n)\n".to_vec()),
            ("mod_a/go.mod".to_string(), b"module example.com/a\n\ngo 1.22\n".to_vec()),
            ("mod_b/go.mod".to_string(), b"module example.com/b\n\nreplace example.com/shared => ../shared_impl\n".to_vec()),
            ("standalone/go.mod".to_string(), b"module example.com/standalone\n\ngo 1.22\n".to_vec()),
        ]);
        let mut sources = BTreeMap::from([
            ("shared_impl/s.go".to_string(), b"package shared\nfunc Ping() {}\n".to_vec()),
            ("mod_a/a.go".to_string(), b"package a\nimport \"example.com/shared\"\nfunc Run() { shared.Ping() }\n".to_vec()),
            ("mod_b/b.go".to_string(), b"package b\nfunc B() {}\n".to_vec()),
            ("standalone/st.go".to_string(), b"package st\nimport \"example.com/shared\"\nfunc St() {}\n".to_vec()),
        ]);
        let b = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
        // Sibling replace from mod_b takes effect in mod_a
        assert!(b.graph().edges.iter().any(|e| e.src.contains("mod_a/a.go::Run") && e.dst.contains("shared_impl/s.go::Ping") && e.relation == RelationKind::Calls));
        // Non-member standalone module does NOT see go.work or mod_b's replace
        assert!(b.graph().unresolved_references.iter().any(|u| u.file == "standalone/st.go" && u.reason == UnresolvedRefReason::ExternalOrMissingModule));

        // Contradictory replaces -> UnsupportedBuildConfig
        manifests.insert("mod_a/go.mod".to_string(), b"module example.com/a\nreplace example.com/shared => ../other_impl\n".to_vec());
        sources.insert("other_impl/o.go".to_string(), b"package shared\nfunc Ping() {}\n".to_vec());
        let b_conf = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
        assert!(b_conf.graph().unresolved_references.iter().any(|u| {
            u.file == "mod_a/a.go" && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })
        }));
        // Standalone remains isolated (ExternalOrMissingModule, NOT UnsupportedBuildConfig!)
        assert!(!b_conf.graph().unresolved_references.iter().any(|u| {
            u.file == "standalone/st.go" && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })
        }));

        // Explicit go.work replace overrides conflicting module replaces
        manifests.insert("go.work".to_string(), b"go 1.22\nuse (\n    ./mod_a\n    ./mod_b\n)\nreplace example.com/shared => ./shared_impl\n".to_vec());
        let b_ovr = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
        assert!(b_ovr.graph().edges.iter().any(|e| e.src.contains("mod_a/a.go::Run") && e.dst.contains("shared_impl/s.go::Ping")));
    }

    // D01: Populated provider wins over empty prefix dir, and incremental addition to competing dir -> AmbiguousTarget
    {
        let manifests = BTreeMap::from([
            ("go.work".to_string(), b"go 1.22\nuse (\n    ./m1\n    ./m2\n)\n".to_vec()),
            ("m1/go.mod".to_string(), b"module example.com/ns\n".to_vec()),
            ("m2/go.mod".to_string(), b"module example.com/ns/sub\n".to_vec()),
        ]);
        let mut sources = BTreeMap::from([
            ("m2/f.go".to_string(), b"package sub\nfunc Call() {}\n".to_vec()),
            ("m1/app.go".to_string(), b"package app\nimport \"example.com/ns/sub\"\nfunc App() { sub.Call() }\n".to_vec()),
        ]);
        let mut inc = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
        assert!(inc.graph().edges.iter().any(|e| e.src.contains("m1/app.go::App") && e.dst.contains("m2/f.go::Call")));

        // Add competing file under m1/sub/f.go (m2 is nested go.mod, m1 is parent; wait: submodule boundary excludes m1/sub? No, m2 is at m2/, m1/sub is owned by m1!)
        let comp = b"package sub\nfunc Call() {}\n".to_vec();
        sources.insert("m1/sub/f.go".to_string(), comp.clone());
        inc.apply_changes(&BTreeMap::from([("m1/sub/f.go".to_string(), comp)]), &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        let cold = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
        assert_eq!(inc.graph(), cold.graph());
        assert!(inc.graph().unresolved_references.iter().any(|u| {
            u.file == "m1/app.go" && u.kind == UnresolvedRefKind::Import && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
        }));
        assert!(inc.graph().unresolved_references.iter().any(|u| {
            u.file == "m1/app.go" && u.kind == UnresolvedRefKind::Call && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
        }));
    }

    // D03: Availability checks + unfiltered symbol indexing + all-constrained ImportsFrom + tag removal
    {
        let manifests = BTreeMap::from([("go.mod".to_string(), b"module example.com/d03\n".to_vec())]);
        let mut sources = BTreeMap::from([
            ("plat/p.go".to_string(), b"//go:build linux\npackage plat\ntype Svc struct{}\nfunc Run() {}\n".to_vec()),
            ("main.go".to_string(), b"package main\nimport \"example.com/d03/plat\"\nfunc Main(s plat.Svc) { plat.Run() }\n".to_vec()),
        ]);
        let mut inc = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
        // Symbol remains indexed
        assert!(inc.graph().nodes.contains_key("plat/p.go::Run#function"));
        // N01 ImportsFrom retained even though all files in plat/ are build-constrained
        assert!(inc.graph().edges.iter().any(|e| e.src == "main.go::<module>#module" && e.dst == "plat/p.go::<module>#module" && e.relation == RelationKind::ImportsFrom));
        // Calls & References withheld with UnsupportedBuildConfig
        assert!(!inc.graph().edges.iter().any(|e| e.dst == "plat/p.go::Run#function"));
        assert!(inc.graph().unresolved_references.iter().any(|u| u.raw_target == "plat.Run" && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })));
        assert!(inc.graph().unresolved_references.iter().any(|u| u.raw_target == "plat.Svc" && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })));
        // forward_file_deps preserved
        assert!(inc.graph().dependencies.forward_deps["main.go"].contains("plat/p.go"));

        // Removing build tag resolves edges and matches cold build
        let unconstrained = b"package plat\ntype Svc struct{}\nfunc Run() {}\n".to_vec();
        sources.insert("plat/p.go".to_string(), unconstrained.clone());
        inc.apply_changes(&BTreeMap::from([("plat/p.go".to_string(), unconstrained)]), &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        let cold = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
        assert_eq!(inc.graph(), cold.graph());
        assert!(inc.graph().edges.iter().any(|e| e.dst == "plat/p.go::Run#function" && e.relation == RelationKind::Calls));
    }

    // D04, D05, D06, D07: assertions, <module> refs, generic receiver, interface type-sets & aliases,
    //                     promoted methods, explicit embeds, cycles, and LocalTypeState
    {
        let manifests = BTreeMap::from([("go.mod".to_string(), b"module example.com/d4567\n".to_vec())]);
        let sources = BTreeMap::from([
            ("base/base.go".to_string(), b"package base\ntype hidden struct{}\nfunc (hidden) ExportedPromoted() {}\nfunc (hidden) unexportedHidden() {}\ntype Left struct{}\nfunc (Left) Dup() {}\ntype Right struct{}\nfunc (Right) Dup() {}\n".to_vec()),
            ("mid/mid.go".to_string(), b"package mid\nimport \"example.com/d4567/base\"\ntype Holder struct { base.hidden }\ntype Diamond struct { base.Left; base.Right }\n".to_vec()),
            ("main.go".to_string(), br#"package main
import (
    "example.com/d4567/mid"
    "example.com/ext"
)

type Store interface { Put() }
type MemStore struct{}
func (MemStore) Put() {}
type Item struct{}
type Repo[T any] interface { Get() T }
type MemRepo[T any] struct{}
func (MemRepo[T]) Get() T { var z T; return z }
type StandaloneType struct{}

var _ Store = new(MemStore)
var _ Repo[Item] = (*MemRepo[Item])(nil)
var _ StandaloneType

type Reader interface { Read() }
type IfaceAlias = Reader
type MyInt int
type StructAlias = MemStore
type TypeSetIface interface {
    Reader
    IfaceAlias
    StructAlias
    ~MyInt | StandaloneType
}

type Box[T any, U any] struct{}
func (b *Box[T, U]) Get(x T) U { var u U; return u }

type CycA struct { CycB }
type CycB struct { CycA }

func UsePromotedAndD07(h mid.Holder, d mid.Diamond, c ext.Client, a CycA) {
    h.ExportedPromoted()
    h.unexportedHidden()
    d.Left.Dup()
    d.Dup()
    c.Send()
    ec := ext.NewClient()
    ec.Send()
    a.Missing()
}
"#.to_vec()),
        ]);
        let b = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
        let ir = b.graph();

        // D04: var _ Store = new(MemStore), var _ Repo[Item] = (*MemRepo[Item])(nil), var _ StandaloneType
        assert!(ir.edges.iter().any(|e| e.src == "main.go::MemStore#struct" && e.dst == "main.go::Store#interface" && e.relation == RelationKind::Inherits));
        assert!(ir.edges.iter().any(|e| e.src == "main.go::<module>#module" && e.dst == "main.go::MemStore#struct" && e.relation == RelationKind::References));
        assert!(ir.edges.iter().any(|e| e.src == "main.go::MemRepo#struct" && e.dst == "main.go::Repo#interface" && e.relation == RelationKind::Inherits));
        assert!(ir.edges.iter().any(|e| e.src == "main.go::<module>#module" && e.dst == "main.go::Item#struct" && e.relation == RelationKind::References));
        assert!(ir.edges.iter().any(|e| e.src == "main.go::<module>#module" && e.dst == "main.go::StandaloneType#struct" && e.relation == RelationKind::References));

        // D05: TypeSetIface embeds Reader & IfaceAlias (Inherits), StructAlias & MyInt & StandaloneType (References)
        assert!(ir.edges.iter().any(|e| e.src == "main.go::TypeSetIface#interface" && e.dst == "main.go::Reader#interface" && e.relation == RelationKind::Inherits));
        assert!(ir.edges.iter().any(|e| e.src == "main.go::TypeSetIface#interface" && e.dst == "main.go::IfaceAlias#type_alias" && e.relation == RelationKind::Inherits));
        assert!(ir.edges.iter().any(|e| e.src == "main.go::TypeSetIface#interface" && e.dst == "main.go::StructAlias#type_alias" && e.relation == RelationKind::References));
        assert!(!ir.edges.iter().any(|e| e.src == "main.go::TypeSetIface#interface" && e.dst == "main.go::StructAlias#type_alias" && e.relation == RelationKind::Inherits));
        assert!(ir.edges.iter().any(|e| e.src == "main.go::TypeSetIface#interface" && e.dst == "main.go::MyInt#type" && e.relation == RelationKind::References));

        // D06: exported method promoted through unexported embedded type resolves; unexported does not; d.Left.Dup() resolves; d.Dup() ambiguous
        assert!(ir.edges.iter().any(|e| e.src.contains("UsePromotedAndD07") && e.dst == "base/base.go::hidden.ExportedPromoted#method" && e.relation == RelationKind::Calls));
        assert!(!ir.edges.iter().any(|e| e.dst == "base/base.go::hidden.unexportedHidden#method"));
        assert!(ir.edges.iter().any(|e| e.src.contains("UsePromotedAndD07") && e.dst == "base/base.go::Left.Dup#method" && e.relation == RelationKind::Calls));
        assert!(ir.unresolved_references.iter().any(|u| u.raw_target == "d.Dup" && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })));

        // D07: written external receiver -> ExternalOrMissingModule, unknown external call return -> DynamicReceiver
        assert!(ir.unresolved_references.iter().any(|u| u.raw_target == "c.Send" && u.reason == UnresolvedRefReason::ExternalOrMissingModule));
        assert!(ir.unresolved_references.iter().any(|u| u.raw_target == "ec.Send" && u.reason == UnresolvedRefReason::DynamicReceiver));
        assert!(ir.unresolved_references.iter().any(|u| u.raw_target == "a.Missing" && u.reason == UnresolvedRefReason::DynamicReceiver));
    }
}

#[test]
fn ckpt2b1_cons_completeness_and_conservative_invalidation() {
    let manifests = BTreeMap::from([("go.mod".to_string(), b"module example.com/comp\n".to_vec())]);

    // 1. Clean //go:build linux file reports Complete (build constraints alone do NOT mark incomplete)
    let clean_tag = BTreeMap::from([(
        "tag.go".to_string(),
        b"//go:build linux\npackage tag\nfunc Ok() int { return 1 }\n".to_vec(),
    )]);
    let b_tag = GoGraphBuilder::build_full_from_map_with_manifests(&clean_tag, &manifests).unwrap();
    assert_eq!(b_tag.graph().files["tag.go"].resolution_completeness, IrResolutionCompleteness::Complete);
    assert!(b_tag.graph().unresolved_references.is_empty());

    // 2. Malformed go.mod -> ConservativeApproximate even with 0 UnresolvedReference rows
    let bad_mans = BTreeMap::from([("go.mod".to_string(), b"go 1.22\n".to_vec())]);
    let b_bad = GoGraphBuilder::build_full_from_map_with_manifests(&clean_tag, &bad_mans).unwrap();
    assert!(b_bad.graph().unresolved_references.is_empty());
    assert_eq!(b_bad.graph().files["tag.go"].resolution_completeness, IrResolutionCompleteness::ConservativeApproximate);

    // 3. Independent invalidation coverage across Complete->Complete (negative), Complete->Approx, Approx->Approx, Approx->Complete
    let mut srcs = BTreeMap::from([
        ("lib/l.go".to_string(), b"package lib\nfunc Leaf() int { return 1 }\n".to_vec()),
        ("mid/m.go".to_string(), b"package mid\nimport \"example.com/comp/lib\"\nfunc Mid() int { return lib.Leaf() }\n".to_vec()),
        ("top/t.go".to_string(), b"package top\nimport \"example.com/comp/mid\"\nfunc Top() int { return mid.Mid() }\n".to_vec()),
    ]);
    let mut inc = GoGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();

    // Negative control: Complete -> Complete body-only edit
    let leaf_v2 = b"package lib\nfunc Leaf() int { return 2 }\n".to_vec();
    srcs.insert("lib/l.go".to_string(), leaf_v2.clone());
    let rep_neg = inc.apply_changes(&BTreeMap::from([("lib/l.go".to_string(), leaf_v2)]), &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
    assert!(!rep_neg.conservative_fallback_triggered);
    assert!(!rep_neg.reresolved_files.contains("mid/m.go"));
    assert!(!rep_neg.reresolved_files.contains("top/t.go"));
    assert_eq!(inc.graph(), GoGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap().graph());

    // Complete -> ConservativeApproximate body-only edit (introducing DynamicReceiver)
    let leaf_approx = b"package lib\nfunc Leaf() int { var x any; x.Call(); return 3 }\n".to_vec();
    srcs.insert("lib/l.go".to_string(), leaf_approx.clone());
    let rep_ca = inc.apply_changes(&BTreeMap::from([("lib/l.go".to_string(), leaf_approx)]), &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
    assert!(rep_ca.conservative_fallback_triggered);
    assert!(rep_ca.reresolved_files.contains("mid/m.go"));
    assert!(rep_ca.reresolved_files.contains("top/t.go"));
    assert_eq!(inc.graph().files["lib/l.go"].capability.parse_status, "ok");
    assert_eq!(inc.graph().files["lib/l.go"].resolution_completeness, IrResolutionCompleteness::ConservativeApproximate);
    assert!(rep_ca.invalidations.iter().any(|r| r.file == "top/t.go" && r.reasons.contains(&InvalidationReason::ConservativeApproximateMetadata) && r.reasons.contains(&InvalidationReason::TransitiveReverseDependent)));
    assert_eq!(inc.graph(), GoGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap().graph());

    // ConservativeApproximate -> ConservativeApproximate body-only edit
    let leaf_approx2 = b"package lib\nfunc Leaf() int { var x any; x.Call(); return 4 }\n".to_vec();
    srcs.insert("lib/l.go".to_string(), leaf_approx2.clone());
    let rep_aa = inc.apply_changes(&BTreeMap::from([("lib/l.go".to_string(), leaf_approx2)]), &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
    assert!(rep_aa.conservative_fallback_triggered);
    assert!(rep_aa.reresolved_files.contains("mid/m.go"));
    assert!(rep_aa.reresolved_files.contains("top/t.go"));
    assert_eq!(inc.graph(), GoGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap().graph());

    // ConservativeApproximate -> Complete body-only edit
    let leaf_clean = b"package lib\nfunc Leaf() int { return 5 }\n".to_vec();
    srcs.insert("lib/l.go".to_string(), leaf_clean.clone());
    let rep_ac = inc.apply_changes(&BTreeMap::from([("lib/l.go".to_string(), leaf_clean)]), &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
    assert!(rep_ac.conservative_fallback_triggered);
    assert!(rep_ac.reresolved_files.contains("mid/m.go"));
    assert!(rep_ac.reresolved_files.contains("top/t.go"));
    assert_eq!(inc.graph().files["lib/l.go"].resolution_completeness, IrResolutionCompleteness::Complete);
    assert_eq!(inc.graph(), GoGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap().graph());
}

#[test]
fn ckpt2b1_cons_option2_direct_return_method_dispatch() {
    let manifests = BTreeMap::from([("go.mod".to_string(), b"module example.com/opt2\n".to_vec())]);
    let pkg_src = br#"package pkg
type Remote struct{}
func (r *Remote) Exported(x int) {}
func (r *Remote) unexported() {}
func NewRemote(v int) *Remote { return &Remote{} }
"#;
    let mut sources = BTreeMap::from([
        ("pkg/r.go".to_string(), pkg_src.to_vec()),
        ("store/s.go".to_string(), br#"package main
type Base struct{}
func (Base) ValBase() {}
func (*Base) PtrBase() {}

type Store struct { Base }
func (s *Store) Load(id int) {}
func (s Store) ValOnPtr() {}
func NewStore() *Store { return &Store{} }

type ValStoreValEmbed struct { Base }
func (ValStoreValEmbed) ValMethod() {}
func (*ValStoreValEmbed) PtrMethod() {}
func NewValStoreValEmbed() ValStoreValEmbed { return ValStoreValEmbed{} }

type ValStorePtrEmbed struct { *Base }
func NewValStorePtrEmbed() ValStorePtrEmbed { return ValStorePtrEmbed{} }

type Repo interface { Save() }
func NewRepo() Repo { return nil }
func NewWithErr() (*Store, error) { return nil, nil }
"#.to_vec()),
        ("store/use.go".to_string(), br#"package main
import (
    "example.com/opt2/pkg"
    "example.com/ext"
)

type Arg struct { WithDot int }
func (s *Store) Sub() *Store { return s }
func (s *Store) Make() *Store { return s }

func UseOption2(a Arg, s *Store) {
    NewStore().Load(1)
    NewStore().ValOnPtr()
    NewStore().PtrBase()
    NewValStoreValEmbed().ValMethod()
    NewValStoreValEmbed().PtrMethod()
    NewValStoreValEmbed().PtrBase()
    NewValStorePtrEmbed().PtrBase()
    pkg.NewRemote(a.WithDot).Exported(1)
    pkg.NewRemote(a.WithDot).unexported()
    NewStore().Sub().Load(2)
    s.Make().Load(3)
    NewWithErr().Load(4)
    ext.New().Load(5)
    NewRepo().Save()
}
"#.to_vec()),
    ]);

    let mut inc = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
    let ir = inc.graph();

    let find_edge = |src_s: &str, dst_s: &str| {
        ir.edges.iter().find(|e| e.src.contains(src_s) && e.dst.contains(dst_s) && e.relation == RelationKind::Calls)
    };

    // Positive: *Store -> ptr method, val method, ptr method on embedded value Base (has_ptr propagation!)
    let e_load = find_edge("UseOption2", "store/s.go::Store.Load#method").expect("NewStore().Load");
    assert_eq!(e_load.provenance.kind, EdgeProvenanceKind::ReturnTypeMethodDispatch);
    assert_eq!(e_load.confidence, Confidence::Inferred);
    assert!(find_edge("UseOption2", "store/s.go::NewStore#function").is_some());
    assert!(find_edge("UseOption2", "store/s.go::Store.ValOnPtr#method").is_some());
    assert!(find_edge("UseOption2", "store/s.go::Base.PtrBase#method").is_some());

    // Value return: ValMethod allowed, PtrMethod rejected, embedded *Base PtrBase allowed, embedded Base PtrBase rejected
    assert!(find_edge("UseOption2", "store/s.go::ValStoreValEmbed.ValMethod#method").is_some());
    assert!(find_edge("UseOption2", "store/s.go::ValStoreValEmbed.PtrMethod#method").is_none());
    assert!(ir.unresolved_references.iter().any(|u| u.raw_target == "NewValStoreValEmbed().PtrMethod" && u.reason == UnresolvedRefReason::DynamicReceiver));
    assert!(ir.unresolved_references.iter().any(|u| u.raw_target == "NewValStoreValEmbed().PtrBase" && u.reason == UnresolvedRefReason::DynamicReceiver));

    // Cross-pkg with dotted arg: Exported allowed, unexported blocked
    assert!(find_edge("UseOption2", "pkg/r.go::Remote.Exported#method").is_some());
    assert!(find_edge("UseOption2", "pkg/r.go::Remote.unexported#method").is_none());

    // Negative controls: chained 2nd hop, method-return receiver, tuple, external, interface
    assert!(find_edge("UseOption2", "store/use.go::Store.Sub#method").is_some());
    assert!(ir.unresolved_references.iter().any(|u| u.raw_target == "s.Make().Load" && u.reason == UnresolvedRefReason::DynamicReceiver));
    assert!(ir.unresolved_references.iter().any(|u| u.raw_target == "NewWithErr().Load" && u.reason == UnresolvedRefReason::DynamicReceiver));
    assert!(ir.unresolved_references.iter().any(|u| u.raw_target == "ext.New().Load" && u.reason == UnresolvedRefReason::DynamicReceiver));
    assert!(ir.unresolved_references.iter().any(|u| u.raw_target == "NewRepo().Save" && u.reason == UnresolvedRefReason::DynamicReceiver));

    // Incremental return-type edit (*Store -> Store) invalidates caller and drops NewStore().Load()
    let updated_s = String::from_utf8(sources["store/s.go"].clone())
        .unwrap()
        .replace("func NewStore() *Store", "func NewStore() Store")
        .into_bytes();
    sources.insert("store/s.go".to_string(), updated_s.clone());
    inc.apply_changes(&BTreeMap::from([("store/s.go".to_string(), updated_s)]), &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
    let cold = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
    assert_eq!(inc.graph(), cold.graph());
    assert!(!inc.graph().edges.iter().any(|e| e.src.contains("UseOption2") && e.dst == "store/s.go::Store.Load#method"));
}

#[test]
fn ckpt2b1_cons_r07_branch_expansion_boundary_controls() {
    let manifests = BTreeMap::from([("go.mod".to_string(), b"module example.com/r07\n\ngo 1.22\n".to_vec())]);

    // 1. Ordinary indexing at boundary (depth 4) vs depth 1, and ambiguous IdxType at depth 4
    {
        let sources = BTreeMap::from([(
            "idx/main.go".to_string(),
            br#"package main
type IdxType struct{}
var a, b, c, d = []int{0}, []int{0}, []int{0}, []int{0}
var fns = []func(int) int{}
const idx = 0
func new(v any) int { return 0 }

func AtDepth1() {
    _ = new(a[fns[idx](0)])
}

func AtDepth4Index() {
    _ = new(a[[new(b[[new(c[[new(d[[fns[idx](0)]int])]int])]int])]int])
    _ = new(a[[new(b[[new(c[[new(d[[fns[IdxType](0)]int])]int])]int])]int])
}
"#.to_vec(),
        )]);
        let b = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
        let ir = b.graph();
        assert!(ir.edges.iter().any(|e| {
            e.src.contains("AtDepth1#function") && e.dst == "idx/main.go::idx#const" && e.relation == RelationKind::References
        }));
        assert!(!ir.edges.iter().any(|e| {
            e.src.contains("AtDepth4Index#function") && e.dst == "idx/main.go::idx#const"
        }));
        assert!(!ir.edges.iter().any(|e| {
            e.src.contains("AtDepth4Index#function") && e.dst == "idx/main.go::IdxType#struct"
        }));
        assert_eq!(ir.files["idx/main.go"].resolution_completeness, IrResolutionCompleteness::ConservativeApproximate);
    }

    // 2. Generic type arguments at boundary (both type_conversion_expression and call_expression)
    //    vs unambiguous multi-arg generic at depth 4
    {
        let sources = BTreeMap::from([(
            "gen/main.go".to_string(),
            br#"package main
type Item struct{}
type Other struct{}
var a, b, c, d = []int{0}, []int{0}, []int{0}, []int{0}
func new(v any) int { return 0 }
func Foo1[T any](x int) int { return x }
func Foo2[T any](x, y int) int { return x }
func PairFn[A any, B any](x, y int) int { return x }

func AtDepth4Generics() {
    _ = new(a[[new(b[[new(c[[new(d[[Foo1[Item](0)]int])]int])]int])]int])
    _ = new(a[[new(b[[new(c[[new(d[[Foo2[Item](0, 1)]int])]int])]int])]int])
    _ = new(a[[new(b[[new(c[[new(d[[PairFn[Item, Other](0, 1)]int])]int])]int])]int])
}
"#.to_vec(),
        )]);
        let b = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
        let ir = b.graph();
        assert_eq!(ir.files["gen/main.go"].parse_error_count, 0);
        // Direct calls resolve
        assert!(ir.edges.iter().any(|e| e.src.contains("AtDepth4Generics") && e.dst == "gen/main.go::Foo1#function" && e.relation == RelationKind::Calls));
        assert!(ir.edges.iter().any(|e| e.src.contains("AtDepth4Generics") && e.dst == "gen/main.go::Foo2#function" && e.relation == RelationKind::Calls));
        // Unambiguous multi-arg generic at depth 4 STILL emits References -> Other
        assert!(ir.edges.iter().any(|e| e.src.contains("AtDepth4Generics") && e.dst == "gen/main.go::Other#struct" && e.relation == RelationKind::References));
        assert_eq!(ir.files["gen/main.go"].resolution_completeness, IrResolutionCompleteness::ConservativeApproximate);

        // Separate file with ONLY ambiguous Foo1[Item] and Foo2[Item] at depth 4 -> ZERO fabricated Item TypeRef
        let sources_only_amb = BTreeMap::from([(
            "gen/only_amb.go".to_string(),
            br#"package main
type Item struct{}
var a, b, c, d = []int{0}, []int{0}, []int{0}, []int{0}
func new(v any) int { return 0 }
func Foo1[T any](x int) int { return x }
func Foo2[T any](x, y int) int { return x }
func OnlyAmb() {
    _ = new(a[[new(b[[new(c[[new(d[[Foo1[Item](0)]int])]int])]int])]int])
    _ = new(a[[new(b[[new(c[[new(d[[Foo2[Item](0, 1)]int])]int])]int])]int])
}
"#.to_vec(),
        )]);
        let b_amb = GoGraphBuilder::build_full_from_map_with_manifests(&sources_only_amb, &manifests).unwrap();
        let ir_amb = b_amb.graph();
        assert_eq!(ir_amb.files["gen/only_amb.go"].parse_error_count, 0);
        assert!(!ir_amb.edges.iter().any(|e| e.dst == "gen/only_amb.go::Item#struct"));
        assert_eq!(ir_amb.files["gen/only_amb.go"].resolution_completeness, IrResolutionCompleteness::ConservativeApproximate);
    }

    // 3. Nested type-shaped make/new arguments at boundary (unshadowed & shadowed) vs unambiguous composite
    {
        let pkg_c = b"package pkg\nconst MyConst = 7\n".to_vec();
        let unshadowed = BTreeMap::from([(
            "mnew/unsh.go".to_string(),
            br#"package main
type Item struct{}
var a, b, c, d = []int{0}, []int{0}, []int{0}, []int{0}
func AtDepth4Unshadowed() {
    _ = new(a[[new(b[[new(c[[new(d[[new(Item)]int])]int])]int])]int])
}
"#.to_vec(),
        )]);
        let b_un = GoGraphBuilder::build_full_from_map_with_manifests(&unshadowed, &manifests).unwrap();
        assert_eq!(b_un.graph().files["mnew/unsh.go"].parse_error_count, 0);
        assert!(!b_un.graph().edges.iter().any(|e| e.dst == "mnew/unsh.go::Item#struct"));
        assert_eq!(b_un.graph().files["mnew/unsh.go"].resolution_completeness, IrResolutionCompleteness::ConservativeApproximate);

        let shadowed = BTreeMap::from([
            ("pkg/c.go".to_string(), pkg_c),
            ("mnew/sh.go".to_string(), br#"package main
import "example.com/r07/pkg"
type Item struct{}
var a, b, c, d = []int{0}, []int{0}, []int{0}, []int{0}
func new(v any) int { return 0 }
func AtDepth4Shadowed() {
    _ = new(a[[new(b[[new(c[[new(d[[new(pkg.MyConst)]int])]int])]int])]int])
    _ = new(a[[new(b[[new(c[[new(d[[new(Item)]int])]int])]int])]int])
    _ = make([]Item, 0)
}
"#.to_vec()),
        ]);
        let b_sh = GoGraphBuilder::build_full_from_map_with_manifests(&shadowed, &manifests).unwrap();
        assert_eq!(b_sh.graph().files["mnew/sh.go"].parse_error_count, 0);
        // No fabricated pkg.MyConst ValueRef from depth 4; unambiguous make([]Item, 0) still resolves Item
        assert!(!b_sh.graph().edges.iter().any(|e| e.dst == "pkg/c.go::MyConst#const"));
        assert!(b_sh.graph().edges.iter().any(|e| e.dst == "mnew/sh.go::Item#struct" && e.relation == RelationKind::References));
        assert_eq!(b_sh.graph().files["mnew/sh.go"].resolution_completeness, IrResolutionCompleteness::ConservativeApproximate);
    }

    // 4. Inactive branch isolation at boundary + incremental unshadowing
    {
        let mut sources = BTreeMap::from([
            ("iso/shadow.go".to_string(), b"package main\nfunc new(v any) int { return 0 }\n".to_vec()),
            ("iso/use.go".to_string(), br#"package main
type Outer[T any] struct{}
type Elem struct{}
type Item struct{}
var a, b, c = []int{0}, []int{0}, []int{0}
func UseIso() {
    _ = new(Outer[[1][new(a[[new(b[[new(c[[new(Item)]int])]int])]int])]Elem])
}
"#.to_vec()),
        ]);
        let mut inc = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
        // Type branch is INACTIVE (contains depth-4 BranchExpansionBoundHit), Expr branch is ACTIVE (`1` only) -> Complete!
        assert!(inc.graph().unresolved_references.is_empty());
        assert_eq!(inc.graph().files["iso/use.go"].resolution_completeness, IrResolutionCompleteness::Complete);
        assert!(!inc.graph().edges.iter().any(|e| e.src.contains("UseIso") && e.relation == RelationKind::References));

        // Remove shadow.go -> Type branch becomes ACTIVE -> depth-4 new(Item) hits boundary
        sources.remove("iso/shadow.go");
        let rep = inc.apply_changes(&BTreeMap::new(), &BTreeSet::from(["iso/shadow.go".to_string()]), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert!(rep.conservative_fallback_triggered);
        let cold = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
        assert_eq!(inc.graph(), cold.graph());
        assert_eq!(inc.graph().files["iso/use.go"].resolution_completeness, IrResolutionCompleteness::ConservativeApproximate);
        assert!(inc.graph().edges.iter().any(|e| e.src.contains("UseIso") && e.dst == "iso/use.go::Outer#struct" && e.relation == RelationKind::References));
        assert!(inc.graph().edges.iter().any(|e| e.src.contains("UseIso") && e.dst == "iso/use.go::Elem#struct" && e.relation == RelationKind::References));
        assert!(!inc.graph().edges.iter().any(|e| e.dst == "iso/use.go::Item#struct"));
    }
}

#[test]
fn ckpt2b1_p07_file_module_source_attribution_and_invalidation_controls() {
    let manifests = BTreeMap::from([(
        "go.mod".to_string(),
        b"module example.com/p07\n\ngo 1.22\n".to_vec(),
    )]);
    let mut sources = BTreeMap::from([
        (
            "lib/lib.go".to_string(),
            b"// Copyright header\n//go:build linux || !linux\n\npackage lib\n\nfunc Helper() int { return 1 }\n".to_vec(),
        ),
        (
            "app/app.go".to_string(),
            b"package /* multiline */\napp\n\nimport \"example.com/p07/lib\"\n\nfunc Run() int { return lib.Helper() }\n".to_vec(),
        ),
        (
            "partial/p.go".to_string(),
            b"// leading\n\n// comment\npackage partial\n\nfunc Broken( {\n".to_vec(),
        ),
        (
            "bad/fail.go".to_string(),
            b"{{{{ invalid go syntax".to_vec(),
        ),
        (
            "approx/a.go".to_string(),
            b"// leading\npackage approx\nimport \"example.com/p07/missing\"\nfunc ApproxFn() {}\n".to_vec(),
        ),
        (
            "approx_use/u.go".to_string(),
            b"package approx_use\nimport \"example.com/p07/approx\"\nfunc Use() { approx.ApproxFn() }\n".to_vec(),
        ),
    ]);

    let mut inc = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
    let g = inc.graph();
    let node = |k: &str| g.nodes.get(k).unwrap();

    assert_eq!(node("lib/lib.go::<module>#module").start_line, 4);
    assert_eq!(node("lib/lib.go::<module>#module").end_line, 4);
    assert_eq!(node("lib/lib.go::<module>#module").module_name, "lib");
    assert!(node("lib/lib.go::<module>#module").ast_v2_fp.is_none());

    assert_eq!(node("app/app.go::<module>#module").start_line, 1);
    assert_eq!(node("app/app.go::<module>#module").end_line, 2);

    assert_eq!(node("partial/p.go::<module>#module").start_line, 4);
    assert_eq!(node("partial/p.go::<module>#module").end_line, 4);

    assert_eq!(node("bad/fail.go::<module>#module").start_line, 1);
    assert_eq!(node("bad/fail.go::<module>#module").end_line, 1);

    // Complete-file negative control: shifting package line in Complete lib/lib.go does NOT re-resolve app/app.go
    let updated_lib = b"// Copyright header\n// extra comment\n\n//go:build linux || !linux\n\npackage lib\n\nfunc Helper() int { return 1 }\n".to_vec();
    sources.insert("lib/lib.go".to_string(), updated_lib.clone());
    let rep_complete = inc
        .apply_changes(
            &BTreeMap::from([("lib/lib.go".to_string(), updated_lib)]),
            &BTreeSet::new(),
            &BTreeMap::new(),
            &BTreeSet::new(),
        )
        .unwrap();
    assert!(!rep_complete.reresolved_files.contains("app/app.go"));
    assert_eq!(
        inc.graph()
            .nodes
            .get("lib/lib.go::<module>#module")
            .unwrap()
            .start_line,
        6
    );
    assert_eq!(
        inc.graph(),
        GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests)
            .unwrap()
            .graph()
    );

    // P06 approximate-file preservation: shifting package line in ConservativeApproximate approx/a.go DOES invalidate approx_use/u.go
    let updated_approx = b"// leading\n// shifted\n\npackage approx\nimport \"example.com/p07/missing\"\nfunc ApproxFn() {}\n".to_vec();
    sources.insert("approx/a.go".to_string(), updated_approx.clone());
    let rep_approx = inc
        .apply_changes(
            &BTreeMap::from([("approx/a.go".to_string(), updated_approx)]),
            &BTreeSet::new(),
            &BTreeMap::new(),
            &BTreeSet::new(),
        )
        .unwrap();
    assert!(rep_approx.conservative_fallback_triggered);
    assert!(rep_approx.reresolved_files.contains("approx_use/u.go"));
    assert_eq!(
        inc.graph(),
        GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests)
            .unwrap()
            .graph()
    );
}

#[test]
fn ckpt2b1_p08_go_provenance_classification_controls() {
    let manifests = BTreeMap::from([(
        "go.mod".to_string(),
        b"module example.com/p08\n\ngo 1.22\n".to_vec(),
    )]);
    let sources = BTreeMap::from([
        ("dot/dot.go".to_string(), b"package dot\nfunc DotFn() {}\n".to_vec()),
        (
            "app/app.go".to_string(),
            br#"package app
import . "example.com/p08/dot"

type Base struct{}
func (Base) Promoted() {}

type Other struct{}
func (Other) OtherMethod() {}

type Svc struct { Base }
func NewSvc() Svc { return Svc{} }
func (Svc) Direct() {}

func (s Svc) Run() {
    DotFn()
    s.Direct()
    s.Promoted()
    NewSvc().Direct()
    if true {
        s := Other{}
        s.OtherMethod()
    }
}
"#.to_vec(),
        ),
    ]);

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    for (rel, bytes) in &sources {
        let p = ws.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, bytes).unwrap();
    }
    for (rel, bytes) in &manifests {
        fs::write(ws.join(rel), bytes).unwrap();
    }

    let cold = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
    let g = cold.graph();

    // Dot-import ImportsFrom has ExplicitImportModule (Extracted)
    assert!(g.edges.iter().any(|e| {
        e.src == "app/app.go::<module>#module"
            && e.dst == "dot/dot.go::<module>#module"
            && e.relation == RelationKind::ImportsFrom
            && e.confidence == Confidence::Extracted
            && e.provenance.kind == EdgeProvenanceKind::ExplicitImportModule
    }));
    // Dot-imported symbol call keeps WildcardImportResolution (Inferred) & file stays approximate
    assert!(g.edges.iter().any(|e| {
        e.src == "app/app.go::Svc.Run#method"
            && e.dst == "dot/dot.go::DotFn#function"
            && e.relation == RelationKind::Calls
            && e.confidence == Confidence::Inferred
            && e.provenance.kind == EdgeProvenanceKind::WildcardImportResolution
    }));
    assert!(g.files["app/app.go"].has_wildcard_import);
    assert_eq!(g.files["app/app.go"].resolution_completeness, IrResolutionCompleteness::ConservativeApproximate);

    // Self-receiver direct call & shadowed local receiver call -> TypeAnnotationMethodDispatch (Inferred)
    for dst in ["app/app.go::Svc.Direct#method", "app/app.go::Other.OtherMethod#method"] {
        assert!(g.edges.iter().any(|e| {
            e.src == "app/app.go::Svc.Run#method"
                && e.dst == dst
                && e.relation == RelationKind::Calls
                && e.confidence == Confidence::Inferred
                && e.provenance.kind == EdgeProvenanceKind::TypeAnnotationMethodDispatch
        }));
    }
    // Promoted & direct-return dispatch preserved
    assert!(g.edges.iter().any(|e| {
        e.src == "app/app.go::Svc.Run#method"
            && e.dst == "app/app.go::Base.Promoted#method"
            && e.provenance.kind == EdgeProvenanceKind::InheritedMethodDispatch
            && e.confidence == Confidence::Inferred
    }));
    assert!(g.edges.iter().any(|e| {
        e.src == "app/app.go::Svc.Run#method"
            && e.dst == "app/app.go::Svc.Direct#method"
            && e.provenance.kind == EdgeProvenanceKind::ReturnTypeMethodDispatch
            && e.confidence == Confidence::Inferred
    }));
    assert!(!g.edges.iter().any(|e| e.provenance.kind == EdgeProvenanceKind::SelfDirectMethodCall));

    // Hydrated publish + CSR view equivalence
    let scan_opts = ScanOptions { enabled_langs_mask: LANG_MASK_GO, ..ScanOptions::default() };
    let pub1 = GraphPublisher::publish_worktree_with_full_options(
        &ws, &graphs, &PublishOptions::default(), &mut PublishHooks::default(),
        scan_opts, CachePolicy::Enabled, priornoesis_storage::IrCacheLimits::default(), CommunityPolicy::default(),
    ).unwrap();
    assert_eq!(pub1.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
    assert_eq!(pub1.cache_stats.write_status, CacheWriteStatus::Written);
    fs::write(ws.join("dot/dot.go"), b"package dot\n// trigger incremental cache hit\nfunc DotFn() {}\n").unwrap();
    let pub2 = GraphPublisher::publish_worktree_with_full_options(
        &ws, &graphs, &PublishOptions::default(), &mut PublishHooks::default(),
        scan_opts, CachePolicy::Enabled, priornoesis_storage::IrCacheLimits::default(), CommunityPolicy::default(),
    ).unwrap();
    assert_eq!(pub2.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let m2 = match &pub2.outcome {
        PublishOutcome::Published { manifest, .. } => manifest,
        _ => panic!("expected Published"),
    };
    let view = OwnedCsrView::open_for_manifest(&layout, m2).unwrap();
    let run_n = view.lookup_symbol("app/app.go::Svc.Run#method").unwrap();
    let direct_n = view.lookup_symbol("app/app.go::Svc.Direct#method").unwrap();
    assert!(view
        .outgoing_edges(run_n.id)
        .iter()
        .any(|e| e.dst == direct_n.id && e.relation == RelationKind::Calls));
}

#[test]
fn ckpt2b1_p09_workspace_config_completeness_and_isolation_controls() {
    // 1. Duplicate enrolled main-module roots + standalone & unrelated workspace isolation
    let manifests = BTreeMap::from([
        ("ws/go.work".to_string(), b"go 1.22\nuse ./dup_a\nuse ./dup_b\nuse ./member_c\n".to_vec()),
        ("ws/dup_a/go.mod".to_string(), b"module example.com/dup\n".to_vec()),
        ("ws/dup_b/go.mod".to_string(), b"module example.com/dup\n".to_vec()),
        ("ws/member_c/go.mod".to_string(), b"module example.com/member_c\n".to_vec()),
        ("standalone/go.mod".to_string(), b"module example.com/standalone\n".to_vec()),
        ("ws2/go.work".to_string(), b"go 1.22\nuse ./ok\n".to_vec()),
        ("ws2/ok/go.mod".to_string(), b"module example.com/ok\n".to_vec()),
    ]);
    let sources = BTreeMap::from([
        ("ws/dup_a/pkg/a.go".to_string(), b"package pkg\nfunc A() {}\n".to_vec()),
        ("ws/dup_b/pkg/b.go".to_string(), b"package pkg\nfunc B() {}\n".to_vec()),
        // Non-importing enrolled member must still be ConservativeApproximate
        ("ws/member_c/c.go".to_string(), b"package member_c\nimport \"example.com/dup/pkg\"\nfunc C() { pkg.A() }\n".to_vec()),
        ("ws/dup_a/noimp.go".to_string(), b"package dup_a\nfunc NoImp() {}\n".to_vec()),
        ("standalone/st.go".to_string(), b"package standalone\nfunc St() {}\n".to_vec()),
        ("ws2/ok/ok.go".to_string(), b"package ok\nfunc Ok() {}\n".to_vec()),
    ]);
    let b = GoGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
    let g = b.graph();
    assert_eq!(g.files["ws/dup_a/noimp.go"].resolution_completeness, IrResolutionCompleteness::ConservativeApproximate);
    assert_eq!(g.files["ws/dup_b/pkg/b.go"].resolution_completeness, IrResolutionCompleteness::ConservativeApproximate);
    assert_eq!(g.files["ws/member_c/c.go"].resolution_completeness, IrResolutionCompleteness::ConservativeApproximate);
    assert_eq!(g.files["standalone/st.go"].resolution_completeness, IrResolutionCompleteness::Complete);
    assert_eq!(g.files["ws2/ok/ok.go"].resolution_completeness, IrResolutionCompleteness::Complete);
    assert!(g.unresolved_references.iter().any(|u| {
        u.file == "ws/member_c/c.go"
            && u.raw_target == "example.com/dup/pkg"
            && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })
    }));
    assert!(!g.unresolved_references.iter().any(|u| {
        u.file == "ws/member_c/c.go"
            && u.raw_target == "example.com/dup/pkg"
            && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
    }));

    // 2. Publish cache hit + go.work override resolving contradictory replace conflict
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws_cfg");
    let graphs = tmp.path().join("graphs");
    let cfg_mans = BTreeMap::from([
        ("go.work".to_string(), b"go 1.22\nuse ./mod_a\nuse ./mod_b\n".to_vec()),
        ("mod_a/go.mod".to_string(), b"module example.com/mod_a\nreplace example.com/shared => ../shared_a\n".to_vec()),
        ("mod_b/go.mod".to_string(), b"module example.com/mod_b\nreplace example.com/shared => ../shared_b\n".to_vec()),
        ("shared_a/go.mod".to_string(), b"module example.com/shared\n".to_vec()),
        ("shared_b/go.mod".to_string(), b"module example.com/shared\n".to_vec()),
    ]);
    let cfg_srcs = BTreeMap::from([
        ("mod_a/a.go".to_string(), b"package a\nimport \"example.com/shared\"\nfunc A() { _ = shared.Val }\n".to_vec()),
        ("mod_b/b.go".to_string(), b"package b\nfunc B() {}\n".to_vec()),
        ("shared_a/s.go".to_string(), b"package shared\nconst Val = 1\n".to_vec()),
        ("shared_b/s.go".to_string(), b"package shared\nconst Val = 2\n".to_vec()),
    ]);
    for (rel, bytes) in cfg_srcs.iter().chain(cfg_mans.iter()) {
        let p = ws.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, bytes).unwrap();
    }
    let scan_opts = ScanOptions { enabled_langs_mask: LANG_MASK_GO, ..ScanOptions::default() };
    let p1 = GraphPublisher::publish_worktree_with_full_options(
        &ws, &graphs, &PublishOptions::default(), &mut PublishHooks::default(),
        scan_opts, CachePolicy::Enabled, priornoesis_storage::IrCacheLimits::default(), CommunityPolicy::default(),
    ).unwrap();
    assert_eq!(p1.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
    assert_eq!(p1.cache_stats.write_status, CacheWriteStatus::Written);

    let resolved_work = b"go 1.22\nuse ./mod_a\nuse ./mod_b\nreplace example.com/shared => ./shared_a\n".to_vec();
    fs::write(ws.join("go.work"), &resolved_work).unwrap();
    let p3 = GraphPublisher::publish_worktree_with_full_options(
        &ws, &graphs, &PublishOptions::default(), &mut PublishHooks::default(),
        scan_opts, CachePolicy::Enabled, priornoesis_storage::IrCacheLimits::default(), CommunityPolicy::default(),
    ).unwrap();
    assert_eq!(p3.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let m3 = match &p3.outcome {
        PublishOutcome::Published { manifest, .. } => manifest,
        _ => panic!("expected Published"),
    };
    let view = OwnedCsrView::open_for_manifest(&layout, m3).unwrap();
    let a_n = view.lookup_symbol("mod_a/a.go::A#function").unwrap();
    let val_n = view.lookup_symbol("shared_a/s.go::Val#const").unwrap();
    assert!(view
        .outgoing_edges(a_n.id)
        .iter()
        .any(|e| e.dst == val_n.id && e.relation == RelationKind::References));
}

#[test]
fn ckpt2b1_p09_final_provider_eligibility_and_manifest_transitions_controls() {
    let mut mans = BTreeMap::from([
        ("go.work".to_string(), b"go 1.22\nuse ./mod_a\nuse ./shared_orig\nreplace example.com/shared => ./shared_a\n".to_vec()),
        ("mod_a/go.mod".to_string(), b"module example.com/mod_a\n".to_vec()),
        ("shared_orig/go.mod".to_string(), b"module example.com/shared\n".to_vec()),
        ("shared_a/go.mod".to_string(), b"module example.com/shared\n".to_vec()),
        ("shared_a/nested_sub/go.mod".to_string(), b"module example.com/nested\n".to_vec()),
    ]);
    let srcs = BTreeMap::from([
        ("mod_a/a.go".to_string(), b"package a\nimport \"example.com/shared/nested_sub\"\nfunc A() { nested_sub.N() }\n".to_vec()),
        ("shared_orig/nested_sub/o.go".to_string(), b"package nested_sub\nfunc N() {}\n".to_vec()),
        ("shared_a/nested_sub/n.go".to_string(), b"package nested_sub\nfunc N() {}\n".to_vec()),
    ]);

    let mut inc = GoGraphBuilder::build_full_from_map_with_manifests(&srcs, &mans).unwrap();
    // Valid replace => ./shared_a must NOT cross shared_a/nested_sub/go.mod
    assert!(inc.graph().unresolved_references.iter().any(|u| {
        u.file == "mod_a/a.go"
            && u.raw_target == "example.com/shared/nested_sub"
            && u.reason == UnresolvedRefReason::ExternalOrMissingModule
    }));

    // Delete shared_a/nested_sub/go.mod -> invalidates mod_a/a.go and resolves to shared_a/nested_sub/n.go
    mans.remove("shared_a/nested_sub/go.mod");
    let rep1 = inc
        .apply_changes(
            &BTreeMap::new(),
            &BTreeSet::new(),
            &BTreeMap::new(),
            &BTreeSet::from(["shared_a/nested_sub/go.mod".to_string()]),
        )
        .unwrap();
    assert!(rep1.reresolved_files.contains("mod_a/a.go"));
    assert_eq!(inc.graph(), GoGraphBuilder::build_full_from_map_with_manifests(&srcs, &mans).unwrap().graph());
    assert!(inc.graph().edges.iter().any(|e| {
        e.src == "mod_a/a.go::A#function"
            && e.dst == "shared_a/nested_sub/n.go::N#function"
            && e.relation == RelationKind::Calls
    }));

    // Remove replace from go.work -> resolves to previously superseded shared_orig/nested_sub/o.go
    let clean_work = b"go 1.22\nuse ./mod_a\nuse ./shared_orig\n".to_vec();
    mans.insert("go.work".to_string(), clean_work.clone());
    let rep2 = inc
        .apply_changes(
            &BTreeMap::new(),
            &BTreeSet::new(),
            &BTreeMap::from([("go.work".to_string(), clean_work)]),
            &BTreeSet::new(),
        )
        .unwrap();
    assert!(rep2.reresolved_files.contains("mod_a/a.go"));
    assert_eq!(inc.graph(), GoGraphBuilder::build_full_from_map_with_manifests(&srcs, &mans).unwrap().graph());
    assert!(inc.graph().edges.iter().any(|e| {
        e.src == "mod_a/a.go::A#function"
            && e.dst == "shared_orig/nested_sub/o.go::N#function"
            && e.relation == RelationKind::Calls
    }));
}

#[test]
fn ckpt2b1_p02_reparenting_exact_reproduction_and_controls() {
    use priornoesis_graph::leiden::{
        compute_modularity_num_i128, decide_or_recompute_communities, detect_communities,
        project_graph_ir, run_leiden_core, verify_connected_communities, CommunityAssignment,
        CommunityPolicy, LeidenConfig, LeidenGraph, W_SEM, W_STRUCT,
    };

    let cfg = LeidenConfig::default();

    let weighted_key_edges = |keys: &[String], g: &LeidenGraph| -> BTreeSet<(String, String, i128)> {
        g.edges_undirected
            .iter()
            .map(|&(u, v, w)| {
                let a = &keys[u];
                let b = &keys[v];
                if a <= b {
                    (a.clone(), b.clone(), w)
                } else {
                    (b.clone(), a.clone(), w)
                }
            })
            .collect()
    };
    let canonical_partition_sets = |ca: &CommunityAssignment| -> BTreeSet<BTreeSet<String>> {
        let mut by_cid: BTreeMap<u32, BTreeSet<String>> = BTreeMap::new();
        for (k, &cid) in &ca.node_communities {
            by_cid.entry(cid).or_default().insert(k.clone());
        }
        by_cid.into_values().collect()
    };
    let edge_pair = |a: &str, b: &str, w: i128| -> (String, String, i128) {
        if a <= b {
            (a.to_string(), b.to_string(), w)
        } else {
            (b.to_string(), a.to_string(), w)
        }
    };

    // 1. Exact production reproduction of F1_e1_split_pkg (48 nodes, exact 52 weighted edges, M=104000, Q_num=6400000000, exact 10 partition sets)
    {
        let mans = BTreeMap::from([("go.mod".to_string(), b"module example.com/e1\n\ngo 1.22\n".to_vec())]);
        let mut srcs = BTreeMap::new();
        for (pkg, next_pkg) in [("auth", "billing"), ("billing", "notify"), ("notify", "")] {
            srcs.insert(
                format!("{pkg}/types.go"),
                format!("package {pkg}\ntype Engine struct {{ Id int }}\ntype Record struct {{ Name string }}\nfunc NewEngine() *Engine {{ return &Engine{{Id: 1}} }}\n").into_bytes(),
            );
            srcs.insert(
                format!("{pkg}/methods_a.go"),
                format!("package {pkg}\nfunc (e *Engine) Start() int {{ return e.Id }}\nfunc (e *Engine) Stop() int {{ return e.Id }}\nfunc (e *Engine) Reset() int {{ return e.Id }}\n").into_bytes(),
            );
            srcs.insert(
                format!("{pkg}/methods_b.go"),
                format!("package {pkg}\nfunc (e *Engine) Check() int {{ return Normalize(e.Id) }}\nfunc (e *Engine) Apply() int {{ return Validate(e.Id) }}\nfunc (e *Engine) Flush() int {{ return Format(e.Id) }}\n").into_bytes(),
            );
            let imp = if next_pkg.is_empty() { String::new() } else { format!("import \"example.com/e1/{next_pkg}\"\n") };
            let cross = if next_pkg.is_empty() { "return x + 2".to_string() } else { format!("_ = {next_pkg}.NewEngine()\n\treturn x + 2") };
            srcs.insert(
                format!("{pkg}/helpers.go"),
                format!("package {pkg}\n{imp}func Normalize(x int) int {{ return x }}\nfunc Validate(x int) int {{ return x + 1 }}\nfunc Format(x int) int {{\n\t{cross}\n}}\n").into_bytes(),
            );
        }
        let b = GoGraphBuilder::build_full_from_map_with_manifests(&srcs, &mans).unwrap();
        let (keys, g, _) = project_graph_ir(b.graph()).unwrap();
        assert_eq!(keys.len(), 48);
        assert_eq!(g.edges_undirected.len(), 52);
        assert_eq!(g.total_weight_m().unwrap(), 104_000);

        let mut expected_f1_edges: BTreeSet<(String, String, i128)> = BTreeSet::new();
        for pkg in ["auth", "billing", "notify"] {
            let eng = format!("{pkg}/types.go::Engine#struct");
            let rec = format!("{pkg}/types.go::Record#struct");
            let new_eng = format!("{pkg}/types.go::NewEngine#function");
            let t_mod = format!("{pkg}/types.go::<module>#module");
            let h_mod = format!("{pkg}/helpers.go::<module>#module");
            let norm = format!("{pkg}/helpers.go::Normalize#function");
            let val = format!("{pkg}/helpers.go::Validate#function");
            let fmt_fn = format!("{pkg}/helpers.go::Format#function");
            // Same-file structural
            for s in [&eng, &rec, &new_eng] {
                expected_f1_edges.insert(edge_pair(&t_mod, s, W_STRUCT));
            }
            for s in [&norm, &val, &fmt_fn] {
                expected_f1_edges.insert(edge_pair(&h_mod, s, W_STRUCT));
            }
            // Semantic within pkg
            expected_f1_edges.insert(edge_pair(&new_eng, &eng, W_SEM));
            // Reparented cross-file structural + semantic calls
            for m in ["Start", "Stop", "Reset"] {
                expected_f1_edges.insert(edge_pair(&eng, &format!("{pkg}/methods_a.go::Engine.{m}#method"), W_STRUCT));
            }
            for (m, callee) in [("Check", &norm), ("Apply", &val), ("Flush", &fmt_fn)] {
                let mk = format!("{pkg}/methods_b.go::Engine.{m}#method");
                expected_f1_edges.insert(edge_pair(&eng, &mk, W_STRUCT));
                expected_f1_edges.insert(edge_pair(&mk, callee, W_SEM));
            }
        }
        // Cross-package semantic edges (imports_from targets lexicographically first file helpers.go::<module>)
        for (src_pkg, dst_pkg) in [("auth", "billing"), ("billing", "notify")] {
            expected_f1_edges.insert(edge_pair(
                &format!("{src_pkg}/helpers.go::<module>#module"),
                &format!("{dst_pkg}/helpers.go::<module>#module"),
                W_SEM,
            ));
            expected_f1_edges.insert(edge_pair(
                &format!("{src_pkg}/helpers.go::Format#function"),
                &format!("{dst_pkg}/types.go::NewEngine#function"),
                W_SEM,
            ));
        }
        assert_eq!(weighted_key_edges(&keys, &g), expected_f1_edges);

        let raw_part = run_leiden_core(&g, &cfg).unwrap();
        assert_eq!(
            compute_modularity_num_i128(&g, &raw_part, cfg.gamma_num, cfg.gamma_den).unwrap(),
            6_400_000_000
        );
        let ca = detect_communities(b.graph(), &cfg).unwrap();
        assert_eq!(ca.community_count, 10);

        let mut expected_f1_parts: BTreeSet<BTreeSet<String>> = BTreeSet::new();
        for pkg in ["auth", "notify"] {
            let mut s = BTreeSet::new();
            for item in [
                "helpers.go::<module>#module",
                "helpers.go::Format#function",
                "helpers.go::Normalize#function",
                "helpers.go::Validate#function",
                "methods_a.go::Engine.Reset#method",
                "methods_a.go::Engine.Start#method",
                "methods_a.go::Engine.Stop#method",
                "methods_b.go::Engine.Apply#method",
                "methods_b.go::Engine.Check#method",
                "methods_b.go::Engine.Flush#method",
                "types.go::<module>#module",
                "types.go::Engine#struct",
                "types.go::NewEngine#function",
                "types.go::Record#struct",
            ] {
                s.insert(format!("{pkg}/{item}"));
            }
            expected_f1_parts.insert(s);
        }
        expected_f1_parts.insert(
            [
                "billing/helpers.go::<module>#module",
                "billing/helpers.go::Format#function",
                "billing/helpers.go::Normalize#function",
                "billing/helpers.go::Validate#function",
                "billing/methods_b.go::Engine.Apply#method",
                "billing/methods_b.go::Engine.Check#method",
                "billing/methods_b.go::Engine.Flush#method",
            ]
            .into_iter()
            .map(ToString::to_string)
            .collect(),
        );
        expected_f1_parts.insert(
            [
                "billing/methods_a.go::Engine.Reset#method",
                "billing/methods_a.go::Engine.Start#method",
                "billing/methods_a.go::Engine.Stop#method",
                "billing/types.go::<module>#module",
                "billing/types.go::Engine#struct",
                "billing/types.go::NewEngine#function",
                "billing/types.go::Record#struct",
            ]
            .into_iter()
            .map(ToString::to_string)
            .collect(),
        );
        for pkg in ["auth", "billing", "notify"] {
            for f in ["methods_a.go", "methods_b.go"] {
                expected_f1_parts.insert(BTreeSet::from([format!("{pkg}/{f}::<module>#module")]));
            }
        }
        assert_eq!(canonical_partition_sets(&ca), expected_f1_parts);
    }

    // 2. Mixed-file unrelated receivers: exact F3 (two mixed files) and F3b (single mixed file)
    {
        let mans = BTreeMap::from([("go.mod".to_string(), b"module example.com/mix\n\ngo 1.22\n".to_vec())]);
        let srcs = BTreeMap::from([
            ("pkg/mix/alpha.go".to_string(), b"package mix\ntype Alpha struct { A int }\nfunc NewAlpha() *Alpha { return &Alpha{A: 1} }\n".to_vec()),
            ("pkg/mix/beta.go".to_string(), b"package mix\ntype Beta struct { B int }\nfunc NewBeta() *Beta { return &Beta{B: 2} }\n".to_vec()),
            ("pkg/mix/mixed_a.go".to_string(), b"package mix\nfunc (a *Alpha) AlphaA1() int { return a.A }\nfunc (a *Alpha) AlphaA2() int { return a.A + 1 }\nfunc (b *Beta) BetaA1() int { return b.B }\nfunc (b *Beta) BetaA2() int { return b.B + 1 }\n".to_vec()),
            ("pkg/mix/mixed_b.go".to_string(), b"package mix\nfunc (a *Alpha) AlphaB1() int { return a.A + 2 }\nfunc (a *Alpha) AlphaB2() int { return a.A + 3 }\nfunc (b *Beta) BetaB1() int { return b.B + 2 }\nfunc (b *Beta) BetaB2() int { return b.B + 3 }\n".to_vec()),
        ]);
        let b = GoGraphBuilder::build_full_from_map_with_manifests(&srcs, &mans).unwrap();
        let (keys, g, _) = project_graph_ir(b.graph()).unwrap();
        assert_eq!(keys.len(), 16);
        assert_eq!(g.edges_undirected.len(), 14);
        assert_eq!(g.total_weight_m().unwrap(), 28_000);
        let expected_f3_edges: BTreeSet<(String, String, i128)> = [
            edge_pair("pkg/mix/alpha.go::<module>#module", "pkg/mix/alpha.go::Alpha#struct", W_STRUCT),
            edge_pair("pkg/mix/alpha.go::<module>#module", "pkg/mix/alpha.go::NewAlpha#function", W_STRUCT),
            edge_pair("pkg/mix/alpha.go::NewAlpha#function", "pkg/mix/alpha.go::Alpha#struct", W_SEM),
            edge_pair("pkg/mix/beta.go::<module>#module", "pkg/mix/beta.go::Beta#struct", W_STRUCT),
            edge_pair("pkg/mix/beta.go::<module>#module", "pkg/mix/beta.go::NewBeta#function", W_STRUCT),
            edge_pair("pkg/mix/beta.go::NewBeta#function", "pkg/mix/beta.go::Beta#struct", W_SEM),
            edge_pair("pkg/mix/alpha.go::Alpha#struct", "pkg/mix/mixed_a.go::Alpha.AlphaA1#method", W_STRUCT),
            edge_pair("pkg/mix/alpha.go::Alpha#struct", "pkg/mix/mixed_a.go::Alpha.AlphaA2#method", W_STRUCT),
            edge_pair("pkg/mix/alpha.go::Alpha#struct", "pkg/mix/mixed_b.go::Alpha.AlphaB1#method", W_STRUCT),
            edge_pair("pkg/mix/alpha.go::Alpha#struct", "pkg/mix/mixed_b.go::Alpha.AlphaB2#method", W_STRUCT),
            edge_pair("pkg/mix/beta.go::Beta#struct", "pkg/mix/mixed_a.go::Beta.BetaA1#method", W_STRUCT),
            edge_pair("pkg/mix/beta.go::Beta#struct", "pkg/mix/mixed_a.go::Beta.BetaA2#method", W_STRUCT),
            edge_pair("pkg/mix/beta.go::Beta#struct", "pkg/mix/mixed_b.go::Beta.BetaB1#method", W_STRUCT),
            edge_pair("pkg/mix/beta.go::Beta#struct", "pkg/mix/mixed_b.go::Beta.BetaB2#method", W_STRUCT),
        ]
        .into_iter()
        .collect();
        assert_eq!(weighted_key_edges(&keys, &g), expected_f3_edges);
        let raw = run_leiden_core(&g, &cfg).unwrap();
        assert_eq!(compute_modularity_num_i128(&g, &raw, cfg.gamma_num, cfg.gamma_den).unwrap(), 392_000_000);
        let ca = detect_communities(b.graph(), &cfg).unwrap();
        let expected_f3_parts: BTreeSet<BTreeSet<String>> = [
            [
                "pkg/mix/alpha.go::<module>#module",
                "pkg/mix/alpha.go::Alpha#struct",
                "pkg/mix/alpha.go::NewAlpha#function",
                "pkg/mix/mixed_a.go::Alpha.AlphaA1#method",
                "pkg/mix/mixed_a.go::Alpha.AlphaA2#method",
                "pkg/mix/mixed_b.go::Alpha.AlphaB1#method",
                "pkg/mix/mixed_b.go::Alpha.AlphaB2#method",
            ].into_iter().map(ToString::to_string).collect(),
            [
                "pkg/mix/beta.go::<module>#module",
                "pkg/mix/beta.go::Beta#struct",
                "pkg/mix/beta.go::NewBeta#function",
                "pkg/mix/mixed_a.go::Beta.BetaA1#method",
                "pkg/mix/mixed_a.go::Beta.BetaA2#method",
                "pkg/mix/mixed_b.go::Beta.BetaB1#method",
                "pkg/mix/mixed_b.go::Beta.BetaB2#method",
            ].into_iter().map(ToString::to_string).collect(),
            BTreeSet::from(["pkg/mix/mixed_a.go::<module>#module".to_string()]),
            BTreeSet::from(["pkg/mix/mixed_b.go::<module>#module".to_string()]),
        ]
        .into_iter()
        .collect();
        assert_eq!(canonical_partition_sets(&ca), expected_f3_parts);
    }

    // 2b. F3b_unrelated_mixed_single_file (13 nodes, 12 edges, M=24000, Q_num=288000000, 3 partition sets)
    {
        let mans = BTreeMap::from([("go.mod".to_string(), b"module example.com/mix1\n\ngo 1.22\n".to_vec())]);
        let srcs = BTreeMap::from([
            ("pkg/mix1/alpha.go".to_string(), b"package mix1\ntype Alpha struct { A int }\nfunc NewAlpha() *Alpha { return &Alpha{A: 1} }\n".to_vec()),
            ("pkg/mix1/beta.go".to_string(), b"package mix1\ntype Beta struct { B int }\nfunc NewBeta() *Beta { return &Beta{B: 2} }\n".to_vec()),
            ("pkg/mix1/mixed.go".to_string(), b"package mix1\nfunc (a *Alpha) A1() int { return a.A }\nfunc (a *Alpha) A2() int { return a.A + 1 }\nfunc (a *Alpha) A3() int { return a.A + 2 }\nfunc (b *Beta) B1() int { return b.B }\nfunc (b *Beta) B2() int { return b.B + 1 }\nfunc (b *Beta) B3() int { return b.B + 2 }\n".to_vec()),
        ]);
        let b = GoGraphBuilder::build_full_from_map_with_manifests(&srcs, &mans).unwrap();
        let (keys, g, _) = project_graph_ir(b.graph()).unwrap();
        assert_eq!(keys.len(), 13);
        assert_eq!(g.edges_undirected.len(), 12);
        assert_eq!(g.total_weight_m().unwrap(), 24_000);
        let expected_f3b_edges: BTreeSet<(String, String, i128)> = [
            edge_pair("pkg/mix1/alpha.go::<module>#module", "pkg/mix1/alpha.go::Alpha#struct", W_STRUCT),
            edge_pair("pkg/mix1/alpha.go::<module>#module", "pkg/mix1/alpha.go::NewAlpha#function", W_STRUCT),
            edge_pair("pkg/mix1/alpha.go::NewAlpha#function", "pkg/mix1/alpha.go::Alpha#struct", W_SEM),
            edge_pair("pkg/mix1/beta.go::<module>#module", "pkg/mix1/beta.go::Beta#struct", W_STRUCT),
            edge_pair("pkg/mix1/beta.go::<module>#module", "pkg/mix1/beta.go::NewBeta#function", W_STRUCT),
            edge_pair("pkg/mix1/beta.go::NewBeta#function", "pkg/mix1/beta.go::Beta#struct", W_SEM),
            edge_pair("pkg/mix1/alpha.go::Alpha#struct", "pkg/mix1/mixed.go::Alpha.A1#method", W_STRUCT),
            edge_pair("pkg/mix1/alpha.go::Alpha#struct", "pkg/mix1/mixed.go::Alpha.A2#method", W_STRUCT),
            edge_pair("pkg/mix1/alpha.go::Alpha#struct", "pkg/mix1/mixed.go::Alpha.A3#method", W_STRUCT),
            edge_pair("pkg/mix1/beta.go::Beta#struct", "pkg/mix1/mixed.go::Beta.B1#method", W_STRUCT),
            edge_pair("pkg/mix1/beta.go::Beta#struct", "pkg/mix1/mixed.go::Beta.B2#method", W_STRUCT),
            edge_pair("pkg/mix1/beta.go::Beta#struct", "pkg/mix1/mixed.go::Beta.B3#method", W_STRUCT),
        ]
        .into_iter()
        .collect();
        assert_eq!(weighted_key_edges(&keys, &g), expected_f3b_edges);
        let raw = run_leiden_core(&g, &cfg).unwrap();
        assert_eq!(compute_modularity_num_i128(&g, &raw, cfg.gamma_num, cfg.gamma_den).unwrap(), 288_000_000);
        let ca = detect_communities(b.graph(), &cfg).unwrap();
        let expected_f3b_parts: BTreeSet<BTreeSet<String>> = [
            [
                "pkg/mix1/alpha.go::<module>#module",
                "pkg/mix1/alpha.go::Alpha#struct",
                "pkg/mix1/alpha.go::NewAlpha#function",
                "pkg/mix1/mixed.go::Alpha.A1#method",
                "pkg/mix1/mixed.go::Alpha.A2#method",
                "pkg/mix1/mixed.go::Alpha.A3#method",
            ].into_iter().map(ToString::to_string).collect(),
            [
                "pkg/mix1/beta.go::<module>#module",
                "pkg/mix1/beta.go::Beta#struct",
                "pkg/mix1/beta.go::NewBeta#function",
                "pkg/mix1/mixed.go::Beta.B1#method",
                "pkg/mix1/mixed.go::Beta.B2#method",
                "pkg/mix1/mixed.go::Beta.B3#method",
            ].into_iter().map(ToString::to_string).collect(),
            BTreeSet::from(["pkg/mix1/mixed.go::<module>#module".to_string()]),
        ]
        .into_iter()
        .collect();
        assert_eq!(canonical_partition_sets(&ca), expected_f3b_parts);
    }

    // 3. Conservative eligibility, test visibility, metadata-only transitions, structural-only recompute, & rollback
    {
        let mans = BTreeMap::from([("go.mod".to_string(), b"module example.com/elig\n\ngo 1.22\n".to_vec())]);
        let mut srcs = BTreeMap::from([
            ("pkg/elig/svc.go".to_string(), b"package elig\ntype Svc struct { N int }\n".to_vec()),
            ("pkg/elig/svc_test.go".to_string(), b"package elig\nfunc (s *Svc) testReset() { s.N = 0 }\n".to_vec()),
            ("pkg/elig/svc_ext_test.go".to_string(), b"package elig_test\ntype LocalMock struct { X int }\nfunc (s *Svc) ExtNoLink() {}\n".to_vec()),
            ("pkg/elig/svc_ext_m_test.go".to_string(), b"package elig_test\nfunc (m *LocalMock) Ping() int { return m.X }\n".to_vec()),
            ("pkg/elig/plain_tagged.go".to_string(), b"//go:build linux\n\npackage elig\ntype PlainTagged struct { V int }\n".to_vec()),
            ("pkg/elig/plain_methods.go".to_string(), b"package elig\nfunc (p *PlainTagged) Run() int { return p.V }\n".to_vec()),
            ("pkg/elig/alias_iface.go".to_string(), b"package elig\ntype MyAlias = Svc\ntype MyIface interface { Do() }\n".to_vec()),
            ("pkg/elig/alias_iface_m.go".to_string(), b"package elig\nfunc (a *MyAlias) M1() {}\nfunc (i *MyIface) M2() {}\n".to_vec()),
            ("pkg/my_test/core.go".to_string(), b"package my_test\ntype Widget struct { K int }\n".to_vec()),
            ("pkg/my_test/ops.go".to_string(), b"package my_test\nfunc (w *Widget) Op() int { return w.K }\n".to_vec()),
        ]);

        let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &mans).unwrap();
        let (keys, g, _) = project_graph_ir(ws.graph()).unwrap();
        let idx: BTreeMap<&str, usize> = keys.iter().enumerate().map(|(i, k)| (k.as_str(), i)).collect();
        let has_edge = |a: &str, b: &str| {
            let (u, v) = (idx[a], idx[b]);
            g.edges_undirected.contains(&(u.min(v), u.max(v), W_STRUCT))
        };

        // White-box internal test method links to production Svc
        assert!(has_edge("pkg/elig/svc_test.go::Svc.testReset#method", "pkg/elig/svc.go::Svc#struct"));
        // External test method does NOT link to production Svc, but links to same-pkg LocalMock
        assert!(!has_edge("pkg/elig/svc_ext_test.go::Svc.ExtNoLink#method", "pkg/elig/svc.go::Svc#struct"));
        assert!(has_edge("pkg/elig/svc_ext_m_test.go::LocalMock.Ping#method", "pkg/elig/svc_ext_test.go::LocalMock#struct"));
        // Plain-named //go:build file fails closed
        assert!(!has_edge("pkg/elig/plain_methods.go::PlainTagged.Run#method", "pkg/elig/plain_tagged.go::PlainTagged#struct"));
        assert!(has_edge("pkg/elig/plain_methods.go::PlainTagged.Run#method", "pkg/elig/plain_methods.go::<module>#module"));
        // Alias and interface do NOT link
        assert!(!has_edge("pkg/elig/alias_iface_m.go::MyAlias.M1#method", "pkg/elig/alias_iface.go::MyAlias#type_alias"));
        assert!(!has_edge("pkg/elig/alias_iface_m.go::MyIface.M2#method", "pkg/elig/alias_iface.go::MyIface#interface"));
        // Literal package my_test links
        assert!(has_edge("pkg/my_test/ops.go::Widget.Op#method", "pkg/my_test/core.go::Widget#struct"));

        let d1 = decide_or_recompute_communities(ws.graph(), None, CommunityPolicy::default(), &cfg).unwrap();

        // Transactional rollback preserves go_file_ownership_meta exactly
        let untagged = b"package elig\ntype PlainTagged struct { V int }\n".to_vec();
        let before_graph = ws.graph().clone();
        let rb = ws.apply_changes_with_post_check(
            &BTreeMap::from([("pkg/elig/plain_tagged.go".to_string(), untagged.clone())]),
            &BTreeSet::new(),
            &BTreeMap::new(),
            &BTreeSet::new(),
            |_| Err(IrInvariantError::InvalidLineRange {
                canonical_key: "test".to_string(),
                start_line: 2,
                end_line: 1,
            }),
        );
        assert!(rb.is_err());
        assert_eq!(ws.graph(), &before_graph, "rollback must restore exact go_file_ownership_meta");

        // Metadata-only transition (removing //go:build linux) -> structural-only recompute!
        srcs.insert("pkg/elig/plain_tagged.go".to_string(), untagged.clone());
        ws.apply_changes(
            &BTreeMap::from([("pkg/elig/plain_tagged.go".to_string(), untagged)]),
            &BTreeSet::new(),
            &BTreeMap::new(),
            &BTreeSet::new(),
        ).unwrap();
        let cold_untagged = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &mans).unwrap();
        assert_eq!(ws.graph(), cold_untagged.graph());
        let d2 = decide_or_recompute_communities(ws.graph(), Some(&d1.cache_state), CommunityPolicy::default(), &cfg).unwrap();
        assert!(d2.recomputed, "structural-only change must invalidate cached communities");
        assert_eq!(d2.edge_delta, 0);
        let d2_force = decide_or_recompute_communities(ws.graph(), None, CommunityPolicy::ForceRecompute, &cfg).unwrap();
        assert_eq!(d2.assignment, d2_force.assignment);

        // Unchanged structural projection + 0 semantic delta -> reuse
        let d3 = decide_or_recompute_communities(ws.graph(), Some(&d2.cache_state), CommunityPolicy::default(), &cfg).unwrap();
        assert!(!d3.recomputed);
        let (_, g_after, _) = project_graph_ir(ws.graph()).unwrap();
        assert!(verify_connected_communities(&g_after, &d2.assignment.node_communities_vec.iter().map(|&c| c as usize).collect::<Vec<_>>()));

        // File removal cleans go_file_ownership_meta cleanly
        srcs.remove("pkg/elig/plain_methods.go");
        ws.apply_changes(
            &BTreeMap::new(),
            &BTreeSet::from(["pkg/elig/plain_methods.go".to_string()]),
            &BTreeMap::new(),
            &BTreeSet::new(),
        ).unwrap();
        assert!(!ws.graph().go_file_ownership_meta.contains_key("pkg/elig/plain_methods.go"));
        assert_eq!(
            ws.graph(),
            WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &mans).unwrap().graph()
        );
    }

    // 4. Polyglot Tier 1A zero-diff control on go_polyglot_tier1a
    #[cfg(all(
        feature = "lang-python",
        feature = "lang-typescript",
        feature = "lang-rust"
    ))]
    {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/golden_fixtures/phase2b/go_polyglot_tier1a");
        let ws = WorkspaceGraphBuilder::build_full_from_dir(&root).unwrap();
        let ca = detect_communities(ws.graph(), &cfg).unwrap();
        assert_eq!(ca.community_count, 4);
        assert_eq!(
            ca.node_communities["py/app.py::py_run#function"],
            ca.node_communities["py/core.py::py_base#function"]
        );
        assert_eq!(
            ca.node_communities["ts/app.ts::tsRun#function"],
            ca.node_communities["ts/app.ts::tsHelper#function"]
        );
        assert_eq!(
            ca.node_communities["rs/src/lib.rs::rs_run#function"],
            ca.node_communities["rs/src/lib.rs::rs_helper#function"]
        );
    }
}

#[test]
fn ckpt2b1_p02_reparenting_projection_overhead_control() {
    use priornoesis_graph::leiden::project_graph_ir;

    let mans = BTreeMap::from([("go.mod".to_string(), b"module example.com/perf\n\ngo 1.22\n".to_vec())]);
    let mut srcs = BTreeMap::new();
    srcs.insert(
        "pkg/perf/types.go".to_string(),
        b"package perf\ntype S0 struct { X int }\ntype S1 struct { X int }\ntype S2 struct { X int }\ntype S3 struct { X int }\n".to_vec(),
    );
    for i in 0..100 {
        let recv = format!("S{}", i % 4);
        srcs.insert(
            format!("pkg/perf/m_{i:03}.go"),
            format!(
                "package perf\nfunc (s *{recv}) M{i}_0() int {{ return s.X }}\nfunc (s *{recv}) M{i}_1() int {{ return s.X }}\nfunc (s *{recv}) M{i}_2() int {{ return s.X }}\nfunc (s *{recv}) M{i}_3() int {{ return s.X }}\n"
            ).into_bytes(),
        );
    }
    let b = GoGraphBuilder::build_full_from_map_with_manifests(&srcs, &mans).unwrap();
    let ir_with_meta = b.graph();
    let mut ir_no_meta = ir_with_meta.clone();
    ir_no_meta.go_file_ownership_meta.clear();

    let t0 = std::time::Instant::now();
    let (_k0, g0, _) = project_graph_ir(&ir_no_meta).unwrap();
    let d_no_meta = t0.elapsed();

    let t1 = std::time::Instant::now();
    let (k1, g1, _) = project_graph_ir(ir_with_meta).unwrap();
    let d_with_meta = t1.elapsed();

    assert_eq!(k1.len(), 505);
    assert_eq!(g0.edges_undirected.len(), 404);
    assert_eq!(g1.edges_undirected.len(), 404);
    println!(
        "P02_PROJECTION_OVERHEAD nodes=505 edges=404 baseline_us={} indexed_reparent_us={}",
        d_no_meta.as_micros(),
        d_with_meta.as_micros()
    );
}

#[test]
fn ckpt2b1_p02_csr_reparented_connectivity_acceptance_and_forged_rejection() {
    use priornoesis_graph::csr::{
        compile_graph_ir_to_csr, compile_graph_ir_to_csr_with_communities, CsrBuildError,
        CsrHeaderMetadata,
    };
    use priornoesis_graph::leiden::{detect_communities, CommunityAssignment, LeidenConfig};

    let mans = BTreeMap::from([("go.mod".to_string(), b"module example.com/csr\n\ngo 1.22\n".to_vec())]);
    let srcs = BTreeMap::from([
        ("pkg/types.go".to_string(), b"package pkg\ntype Engine struct { Id int }\n".to_vec()),
        ("pkg/methods.go".to_string(), b"package pkg\nfunc (e *Engine) Run() int { return e.Id }\n".to_vec()),
    ]);
    let b = GoGraphBuilder::build_full_from_map_with_manifests(&srcs, &mans).unwrap();
    let ir = b.graph();
    // Connectivity between Engine and Engine.Run depends exclusively on cross-file structural ownership.
    assert!(ir.edges.is_empty(), "expected 0 semantic edges in ir.edges");

    let meta = CsrHeaderMetadata {
        generation_id: 1,
        git_oid_len: 0,
        git_head_oid: [0u8; 32],
        dirty_sig: [0u8; 16],
        built_at_unix: 1_700_000_000,
    };

    // Fast path without communities succeeds
    assert!(compile_graph_ir_to_csr(ir, meta).is_ok());

    // 1. Valid reparented Go community accepted by CSR connectivity validator
    let ca = detect_communities(ir, &LeidenConfig::default()).unwrap();
    assert_eq!(
        ca.node_communities["pkg/types.go::Engine#struct"],
        ca.node_communities["pkg/methods.go::Engine.Run#method"]
    );
    assert_ne!(
        ca.node_communities["pkg/methods.go::<module>#module"],
        ca.node_communities["pkg/methods.go::Engine.Run#method"]
    );
    compile_graph_ir_to_csr_with_communities(ir, meta, Some(&ca)).unwrap();

    // 2 & 3. Forged assignment merging Engine.Run with its detached pkg/methods.go::<module>
    // satisfies IDs 1..=2, non-zero counts, and file majority-vote, so rejection proves connectivity enforcement.
    let mut forged_nodes = BTreeMap::new();
    forged_nodes.insert("pkg/types.go::<module>#module".to_string(), 1u32);
    forged_nodes.insert("pkg/types.go::Engine#struct".to_string(), 1u32);
    forged_nodes.insert("pkg/methods.go::<module>#module".to_string(), 2u32);
    forged_nodes.insert("pkg/methods.go::Engine.Run#method".to_string(), 2u32);
    let mut forged_files = BTreeMap::new();
    forged_files.insert("pkg/types.go".to_string(), 1u32);
    forged_files.insert("pkg/methods.go".to_string(), 2u32);
    let forged = CommunityAssignment {
        community_count: 2,
        community_names: vec!["c1".to_string(), "c2".to_string()],
        node_communities: forged_nodes,
        file_communities: forged_files,
        node_communities_vec: Vec::new(),
        canonical_node_keys: Vec::new(),
    };
    let err = compile_graph_ir_to_csr_with_communities(ir, meta, Some(&forged)).unwrap_err();
    assert!(
        matches!(err, CsrBuildError::InvalidCommunityAssignment(ref m) if m.contains("disconnected")),
        "expected disconnected community error, got {err:?}"
    );
}
