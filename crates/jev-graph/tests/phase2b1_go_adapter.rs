#![cfg(feature = "lang-go")]

#[path = "common/go_eval_harness.rs"]
mod go_eval_harness;

use jev_graph::ast_v2::{AST_V2_NORMALIZER_VER, GO_GRAMMAR_EPOCH};
use jev_graph::csr::{
    compile_graph_ir_to_csr_with_communities, serialize_framed_snapshot, validate_framed_snapshot,
    CsrHeaderMetadata, FileKind, OwnedCsrView, SnapshotValidationError,
};
use jev_graph::go_ir::GoGraphBuilder;
use jev_graph::go_lang::{extract_go_file, is_go_exported, GoParseStatus};
use jev_graph::ir::{
    EdgeProvenanceKind, GraphIr, IncrementalUpdateReport, InvalidationReason,
    IrIdentityStability, IrInvariantError, IrResolutionCompleteness,
    UnresolvedRefKind, UnresolvedRefReason,
};
use jev_graph::ir_cache::{CacheLoadOutcome, CachePolicy, CacheWriteStatus};
use jev_graph::lang_registry::{descriptor_for, LanguageSupportStatus};
use jev_graph::leiden::{detect_communities, CommunityAssignment, CommunityPolicy};
use jev_graph::mmap_view::MmapCsrView;
use jev_graph::publish::{GraphPublisher, PublishHooks, PublishOptions, PublishOutcome};
use jev_graph::scanner::{
    enabled_tier1a_langs_mask, scan_workspace_worktree_digest_only,
    scan_workspace_worktree_with_options, ScanHooks, ScanOptions, GO_SEMANTICS_COMPAT_VER,
    LANG_MASK_GO, LANG_MASK_PYTHON,
};
use jev_graph::unified::UnifiedSymbolResolver;
use jev_graph::{
    Confidence, GraphIndexView, LanguageId, LeidenConfig, RelationKind, WorkspaceGraphBuilder,
};
use jev_symbol::{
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
    go_eval_harness::project_track2_candidate(ir, ca, include_modules)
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

    // Build-variant `svc.PlatOnly()` -> AmbiguousTarget or ConservativeApproximate
    assert!(
        ir.unresolved_references.iter().any(|u| {
            u.file == "app/plat_caller.go"
                && u.raw_target.contains("PlatOnly")
                && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
        }),
        "expected AmbiguousTarget for multi-build-tag PlatOnly()"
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

    // GO-V02: Full normalized CSR semantic equivalence (OwnedCsrView + MmapCsrView)
    // across matched IncrementalHysteresis (vs independent CachePolicy::Bypass reference)
    // and matched ForceRecompute (warm vs cold).
    let read_latest = |lay: &jev_storage::GraphWorktreeLayout| -> Vec<u8> {
        let m_raw = fs::read_to_string(&lay.manifest_file).unwrap();
        let man: jev_storage::GraphManifest = serde_json::from_str(&m_raw).unwrap();
        fs::read(lay.worktree_dir.join(&man.snapshot_file)).unwrap()
    };
    let assert_full_csr_equiv = |lay_a: &jev_storage::GraphWorktreeLayout,
                                 lay_b: &jev_storage::GraphWorktreeLayout,
                                 files: &[&str]| {
        let ba = read_latest(lay_a);
        let bb = read_latest(lay_b);
        let (ha, _) = validate_framed_snapshot(&ba, None).unwrap();
        let (hb, _) = validate_framed_snapshot(&bb, None).unwrap();
        assert_eq!(ha.format_version, hb.format_version);
        assert_eq!(ha.abi_flags, hb.abi_flags);
        assert_eq!(ha.dirty_sig, hb.dirty_sig);
        assert_eq!(ha.ast_coverage_bps, hb.ast_coverage_bps);

        let oa = OwnedCsrView::from_bytes(&ba).unwrap();
        let ob = OwnedCsrView::from_bytes(&bb).unwrap();
        let ma = unsafe { MmapCsrView::open_latest(lay_a) }.unwrap();
        let mb = unsafe { MmapCsrView::open_latest(lay_b) }.unwrap();

        assert_eq!(oa.node_count(), ob.node_count());
        assert_eq!(oa.edge_count(), ob.edge_count());
        assert_eq!(oa.community_names(), ob.community_names());
        assert_eq!(ma.node_count(), mb.node_count());
        assert_eq!(ma.edge_count(), mb.edge_count());
        assert_eq!(ma.community_names(), mb.community_names());

        let mut id_a = BTreeMap::new();
        let mut id_b = BTreeMap::new();
        for f in files {
            assert_eq!(oa.file_capability(f), ob.file_capability(f));
            assert_eq!(ma.file_capability(f), mb.file_capability(f));
            assert_eq!(oa.file_community_id(f), ob.file_community_id(f));
            assert_eq!(ma.file_community_id(f), mb.file_community_id(f));
            let sa = oa.symbols_in_file(f);
            let sb = ob.symbols_in_file(f);
            assert_eq!(sa.len(), sb.len());
            for (na, nb) in sa.iter().zip(sb.iter()) {
                assert_eq!(na.canonical_key, nb.canonical_key);
                assert_eq!(na.name, nb.name);
                assert_eq!(na.kind, nb.kind);
                assert_eq!(na.start_line, nb.start_line);
                assert_eq!(na.end_line, nb.end_line);
                assert_eq!(oa.node_community_id(na.id), ob.node_community_id(nb.id));
                assert_eq!(ma.node_community_id(na.id), mb.node_community_id(nb.id));
                id_a.insert(na.id.0, na.canonical_key.clone());
                id_b.insert(nb.id.0, nb.canonical_key.clone());
            }
        }
        for f in files {
            for (na, nb) in oa.symbols_in_file(f).iter().zip(ob.symbols_in_file(f).iter()) {
                let mut out_a: Vec<_> = oa
                    .outgoing_compact_edges(na.id)
                    .into_iter()
                    .map(|e| (id_a[&e.target_node].clone(), e.relation as u8, e.confidence as u8, e.source_line))
                    .collect();
                let mut out_b: Vec<_> = ob
                    .outgoing_compact_edges(nb.id)
                    .into_iter()
                    .map(|e| (id_b[&e.target_node].clone(), e.relation as u8, e.confidence as u8, e.source_line))
                    .collect();
                out_a.sort();
                out_b.sort();
                assert_eq!(out_a, out_b);

                let mut in_a: Vec<_> = oa
                    .incoming_compact_edges(na.id)
                    .into_iter()
                    .map(|e| (id_a[&e.target_node].clone(), e.relation as u8, e.confidence as u8, e.source_line))
                    .collect();
                let mut in_b: Vec<_> = ob
                    .incoming_compact_edges(nb.id)
                    .into_iter()
                    .map(|e| (id_b[&e.target_node].clone(), e.relation as u8, e.confidence as u8, e.source_line))
                    .collect();
                in_a.sort();
                in_b.sort();
                assert_eq!(in_a, in_b);
            }
        }
    };

    // Matched IncrementalHysteresis: warm S2->S3 edit vs independent CachePolicy::Bypass S1->S2->S3 history
    let graphs_bypass = TempDir::new().unwrap();
    // Bring graphs_bypass through S1 -> S2 (current ws) with CachePolicy::Bypass
    let mut ws_s1_src = BTreeMap::new();
    ws_s1_src.insert(
        "pkg/a.go".to_string(),
        b"package pkg\nfunc Alpha() int { return 1 }\n".to_vec(),
    );
    let _ = ws_s1_src;
    let p_bypass_s2 = GraphPublisher::publish_worktree_with_full_options(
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
    assert_eq!(p_bypass_s2.cache_stats.load_outcome, CacheLoadOutcome::Bypassed);

    // Edit pkg/a.go (S2 -> S3) and publish warm IncrementalHysteresis vs Bypass
    fs::write(
        ws.path().join("pkg/a.go"),
        b"package pkg\nfunc Alpha() int { return 10 }\nfunc Extra() int { return Alpha() }\n",
    )
    .unwrap();
    let p_warm_inc = GraphPublisher::publish_worktree_with_full_options(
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
    assert!(matches!(p_warm_inc.outcome, PublishOutcome::Published { .. }));
    assert_eq!(p_warm_inc.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    assert_eq!(p_warm_inc.cache_stats.reset_count, 0);
    assert_eq!(p_warm_inc.cache_stats.files_reparsed, 1);
    assert!(p_warm_inc.cache_stats.cache_hits >= 1);
    assert_eq!(p_warm_inc.cache_stats.write_status, CacheWriteStatus::Written);

    let p_bypass_s3 = GraphPublisher::publish_worktree_with_full_options(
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
    assert_eq!(p_bypass_s3.cache_stats.load_outcome, CacheLoadOutcome::Bypassed);
    let layout_bypass = GraphPublisher::layout_for_worktree(ws.path(), graphs_bypass.path()).unwrap();
    let tracked_files = ["pkg/a.go", "main.go"];
    assert_full_csr_equiv(&layout, &layout_bypass, &tracked_files);

    // Matched ForceRecompute (S3 -> S4 edit): warm hydration vs fresh cold build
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
    assert!(matches!(p_warm_fc.outcome, PublishOutcome::Published { .. }));
    assert_eq!(p_warm_fc.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    assert_eq!(p_warm_fc.cache_stats.reset_count, 0);
    assert_eq!(p_warm_fc.cache_stats.files_reparsed, 1);
    assert!(p_warm_fc.cache_stats.cache_hits >= 1);
    assert_eq!(p_warm_fc.cache_stats.write_status, CacheWriteStatus::Written);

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
    assert_full_csr_equiv(&layout, &layout_cold, &tracked_files);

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

    // Mutate FileKind to 10 (invalid)
    snap.files[0].kind = 10;
    let (bad_kind_bytes, _) = serialize_framed_snapshot(&snap).unwrap();
    assert!(matches!(
        OwnedCsrView::from_bytes(&bad_kind_bytes),
        Err(SnapshotValidationError::InvalidFileKind(10))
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
            &ws.join("graphify_0_9_112.graph.json"),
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
                let base_tp = report["edges_cross_by_relation"][*rel]["tp"]
                    .as_u64()
                    .unwrap() as usize;
                let max_allowed_tp = ((0.95 * n_gold as f64).floor() as usize).min(n_gold.saturating_sub(1));
                let k_min = if base_tp > max_allowed_tp {
                    base_tp - max_allowed_tp
                } else {
                    (n_gold as f64 * 0.05).floor() as usize + 1
                };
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

    let fp_of = |ext: &jev_graph::go_lang::GoFileExtraction, name: &str| {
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

    // 3. Neutral exporter validation: verify all 6 JSON artifacts + `init@1` projection (`sig_hash: null`)
    let out_dir = TempDir::new().unwrap();
    let summary = go_eval_harness::export_neutral_go_eval_bundle(
        ws.path(),
        out_dir.path(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_GO,
            ..ScanOptions::default()
        },
        None,
    );
    assert_eq!(summary.files_written.len(), 6);
    let t2: Value =
        serde_json::from_slice(&fs::read(out_dir.path().join("track2_candidate.json")).unwrap())
            .unwrap();
    let init_node = t2["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["label"].as_str() == Some("init@1"))
        .expect("neutral Track 2 projection must emit init@1");
    assert_eq!(init_node["sig_hash"], Value::Null);
    assert_eq!(init_node["language"].as_str(), Some("go"));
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
        jev_storage::IrCacheLimits {
            max_blob_bytes: 8,
            ..Default::default()
        },
        CommunityPolicy::ForceRecompute,
    )
    .unwrap();
    assert_eq!(r_cap.cache_stats.load_outcome, CacheLoadOutcome::CapExceededBypass);
    assert_eq!(r_cap.cache_stats.reset_count, 0);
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
    let summary = go_eval_harness::export_neutral_go_eval_bundle(
        &corpus,
        &out_dir,
        ScanOptions::default(),
        None,
    );
    assert_eq!(summary.files_written.len(), 6);
}
