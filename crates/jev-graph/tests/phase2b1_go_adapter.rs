#![cfg(feature = "lang-go")]

use jev_graph::ast_v2::{AST_V2_NORMALIZER_VER, GO_GRAMMAR_EPOCH};
use jev_graph::csr::{
    compile_graph_ir_to_csr_with_communities, serialize_framed_snapshot, CsrHeaderMetadata,
    FileKind, OwnedCsrView, SnapshotValidationError,
};
use jev_graph::go_ir::GoGraphBuilder;
use jev_graph::go_lang::{extract_go_file, is_go_exported, GoParseStatus};
use jev_graph::ir::{
    GraphIr, IncrementalUpdateReport, InvalidationReason, IrIdentityStability, IrInvariantError,
    IrResolutionCompleteness, NodeIdentityKind, UnresolvedRefReason,
};
use jev_graph::ir_cache::{CacheLoadOutcome, CacheWriteStatus};
use jev_graph::lang_registry::{descriptor_for, LanguageSupportStatus};
use jev_graph::leiden::{detect_communities, CommunityAssignment, CommunityPolicy};
use jev_graph::mmap_view::MmapCsrView;
use jev_graph::publish::{GraphPublisher, PublishHooks, PublishOptions, PublishOutcome};
use jev_graph::scanner::{
    enabled_tier1a_langs_mask, scan_workspace_worktree_digest_only,
    scan_workspace_worktree_with_options, ScanHooks, ScanOptions, LANG_MASK_GO, LANG_MASK_PYTHON,
};
use jev_graph::unified::UnifiedSymbolResolver;
use jev_graph::{
    GraphIndexView, LanguageId, LeidenConfig, RelationKind, WorkspaceGraphBuilder,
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

fn lang_for_path(rel_path: &str) -> &'static str {
    if rel_path.ends_with(".go") {
        "go"
    } else if rel_path.ends_with(".py") || rel_path.ends_with(".pyi") {
        "python"
    } else if rel_path.ends_with(".ts")
        || rel_path.ends_with(".tsx")
        || rel_path.ends_with(".mts")
        || rel_path.ends_with(".cts")
        || rel_path.ends_with(".d.ts")
        || rel_path.ends_with(".d.mts")
        || rel_path.ends_with(".d.cts")
    {
        "typescript"
    } else if rel_path.ends_with(".js")
        || rel_path.ends_with(".jsx")
        || rel_path.ends_with(".mjs")
        || rel_path.ends_with(".cjs")
    {
        "javascript"
    } else if rel_path.ends_with(".rs") {
        "rust"
    } else {
        "unknown"
    }
}

fn export_graph_ir(
    ir: &GraphIr,
    ca: Option<&CommunityAssignment>,
    include_modules: bool,
) -> Value {
    let mut nodes = Vec::new();
    for (ck, n) in &ir.nodes {
        let is_mod = n.identity_kind == NodeIdentityKind::Module;
        if is_mod && !include_modules {
            continue;
        }
        let lang = lang_for_path(&n.file_path);
        let label = if is_mod {
            "<module>".to_string()
        } else if lang == "rust" {
            n.qualified_name.replace('.', "::")
        } else {
            n.qualified_name.clone()
        };
        let community = ca.and_then(|c| c.node_communities.get(ck).copied());
        let sig_hash = if is_mod {
            None
        } else {
            ck.split('#').nth(2).map(|s| s.to_string())
        };
        nodes.push(json!({
            "id": ck,
            "canonical_key": ck,
            "sig_hash": sig_hash,
            "source_file": n.file_path,
            "start_line": n.start_line,
            "label": label,
            "language": lang,
            "is_module": is_mod,
            "community": community
        }));
    }

    let mut links = Vec::new();
    for e in &ir.edges {
        let Some(sn) = ir.nodes.get(&e.src) else {
            continue;
        };
        let Some(tn) = ir.nodes.get(&e.dst) else {
            continue;
        };
        if !include_modules
            && (sn.identity_kind == NodeIdentityKind::Module
                || tn.identity_kind == NodeIdentityKind::Module)
        {
            continue;
        }
        let rel = match e.relation {
            RelationKind::Calls => "calls",
            RelationKind::ImportsFrom => "imports_from",
            RelationKind::Inherits => "inherits",
            RelationKind::References => "references",
            RelationKind::IndirectCall => "indirect_call",
            RelationKind::RationaleFor => "rationale_for",
        };
        links.push(json!({
            "source": e.src,
            "target": e.dst,
            "relation": rel,
            "site_line": e.provenance.site_line,
            "cross_file": sn.file_path != tn.file_path,
            "language": lang_for_path(&sn.file_path)
        }));
    }

    let unresolved_references: Vec<Value> = ir
        .unresolved_references
        .iter()
        .map(|u| {
            let kind_val = serde_json::to_value(u.kind).unwrap_or(json!("unknown"));
            let reason_val = match &u.reason {
                UnresolvedRefReason::ExternalOrMissingModule => json!("external_or_missing_module"),
                UnresolvedRefReason::SymbolNotFoundInModule => json!("symbol_not_found_in_module"),
                UnresolvedRefReason::UnboundName => json!("unbound_name"),
                UnresolvedRefReason::DynamicReceiver => json!("dynamic_receiver"),
                UnresolvedRefReason::DynamicCallee => json!("dynamic_callee"),
                UnresolvedRefReason::AmbiguousTarget { .. } => json!("ambiguous_target"),
                UnresolvedRefReason::SnapshotOrdinalOnlyTarget { .. } => {
                    json!("snapshot_ordinal_only_target")
                }
                UnresolvedRefReason::ParseErrorInSite => json!("parse_error_in_site"),
                UnresolvedRefReason::WildcardSourceUnavailable => {
                    json!("wildcard_source_unavailable")
                }
                UnresolvedRefReason::ReExportCycle => json!("re_export_cycle"),
                UnresolvedRefReason::DynamicImportOrRequire => json!("dynamic_import_or_require"),
                UnresolvedRefReason::UnsupportedBuildConfig { .. } => {
                    json!("unsupported_build_config")
                }
                UnresolvedRefReason::MacroOrCfgUnsupported => json!("macro_or_cfg_unsupported"),
                UnresolvedRefReason::UnrepresentableSymbolName => {
                    json!("unrepresentable_symbol_name")
                }
            };
            json!({
                "file": u.file,
                "enclosing_symbol": u.enclosing_symbol,
                "line": u.line,
                "kind": kind_val,
                "raw_target": u.raw_target,
                "reason": reason_val,
            })
        })
        .collect();

    json!({
        "nodes": nodes,
        "links": links,
        "unresolved_references": unresolved_references
    })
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

    // Warm vs cold normalized CSR equivalence under ForceRecompute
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
        Default::default(),
        Default::default(),
        CommunityPolicy::ForceRecompute,
    )
    .unwrap();
    let m_cold = match &p_cold.outcome {
        PublishOutcome::Published { manifest, .. } => manifest,
        _ => panic!("expected Published"),
    };
    let p_warm_fc = GraphPublisher::publish_worktree_with_full_options(
        ws.path(),
        graphs.path(),
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_GO,
            ..ScanOptions::default()
        },
        Default::default(),
        Default::default(),
        CommunityPolicy::ForceRecompute,
    )
    .unwrap();
    let m_warm_fc = match &p_warm_fc.outcome {
        PublishOutcome::Published { manifest, .. } => manifest,
        _ => panic!("expected Published"),
    };
    let layout_cold =
        GraphPublisher::layout_for_worktree(ws.path(), graphs_cold.path()).unwrap();
    let v_cold = OwnedCsrView::open_for_manifest(&layout_cold, m_cold).unwrap();
    let v_warm = OwnedCsrView::open_for_manifest(&layout, m_warm_fc).unwrap();
    assert_eq!(v_cold.node_count(), v_warm.node_count());
    assert_eq!(v_cold.edge_count(), v_warm.edge_count());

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
        assert_eq!(gt_json["frozen_before_eval"].as_bool(), Some(true));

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

        // Computed k_min edge-removal mutation control on `go_single_module`
        if name == "go_single_module" {
            let mut mutated = cand.clone();
            let links = mutated["links"].as_array_mut().unwrap();
            let cross_total = links
                .iter()
                .filter(|l| l["cross_file"].as_bool() == Some(true))
                .count();
            let k_min = (cross_total as f64 * 0.10).ceil() as usize + 1;
            let mut removed = 0;
            links.retain(|l| {
                if removed < k_min && l["cross_file"].as_bool() == Some(true) {
                    removed += 1;
                    false
                } else {
                    true
                }
            });
            let mut_rep = run_evaluator(
                &mutated,
                &ws.join("ground_truth.json"),
                "track2",
                "go_single_module_mut",
                None,
                None,
            );
            assert_ne!(mut_rep["verdict"].as_str(), Some("PASS"));

            // Degenerate single-community control -> ARI FAIL
            let mut single_comm = cand.clone();
            for n in single_comm["nodes"].as_array_mut().unwrap() {
                if n["is_module"].as_bool() != Some(true) {
                    n["community"] = json!(0);
                }
            }
            let sc_rep = run_evaluator(
                &single_comm,
                &ws.join("ground_truth.json"),
                "track2",
                "go_single_comm_ctrl",
                None,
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
            let sg_rep = run_evaluator(
                &singleton_comm,
                &ws.join("ground_truth.json"),
                "track2",
                "go_all_singleton_ctrl",
                None,
                None,
            );
            assert_ne!(sg_rep["verdict"].as_str(), Some("PASS"));
        }
    }

    let _ = enabled_tier1a_langs_mask();
}
