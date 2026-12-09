#![cfg(feature = "lang-java")]

use priornoesis_graph::ast_v2::{compute_java_ast_v2, JavaAstContext};
use priornoesis_graph::csr::{
    compile_graph_ir_to_csr_with_communities, serialize_framed_snapshot, CsrHeaderMetadata,
    FileKind, OwnedCsrView, SnapshotValidationError,
};
use priornoesis_graph::ir_cache::CacheLoadOutcome;
use priornoesis_graph::java_lang::{extract_java_file, JavaParseStatus};
use priornoesis_graph::leiden::detect_communities;
use priornoesis_graph::scanner::{scan_workspace_worktree_with_options, ScanOptions, LANG_MASK_JAVA};
use priornoesis_graph::{
    descriptor_for, Confidence, GraphIndexView, GraphPublisher, IrIdentityStability,
    JavaGraphBuilder, LanguageId, LanguageSupportStatus, LeidenConfig, MmapCsrView,
    PublishOptions, PublishOutcome, RelationKind, UnresolvedRefKind, UnresolvedRefReason,
    WorkspaceGraphBuilder, UnifiedSymbolResolver,
};
use priornoesis_symbol::{AnchorResolver, AnchorState, AnchorVerifyInput, ResolveError, SymbolKey, SymbolResolver};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn sha256_hex_file(path: &Path) -> String {
    let out = Command::new("shasum")
        .args(["-a", "256"])
        .arg(path)
        .output()
        .expect("shasum -a 256");
    assert!(out.status.success(), "shasum failed for {}", path.display());
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .next()
        .unwrap()
        .to_string()
}

#[test]
fn p2b2_ja_frozen_fixture_manifests_and_ground_truth_match() {
    let root = workspace_root().join("tests/golden_fixtures/phase2b");
    for fixture_dir in [
        "java_core_overloads",
        "java_imports_and_generics",
        "java_multimodule_jpms",
    ] {
        let dir = root.join(fixture_dir);
        let manifest_bytes = std::fs::read(dir.join("manifest.json")).unwrap();
        let manifest: Value = serde_json::from_slice(&manifest_bytes).unwrap();
        let gt_path = dir.join("ground_truth.json");
        let gt_bytes = std::fs::read(&gt_path).unwrap();
        assert_eq!(
            sha256_hex_file(&gt_path),
            manifest["ground_truth_sha256"].as_str().unwrap(),
            "ground_truth.json sha256 mismatch in {fixture_dir}"
        );
        let src_map = manifest["source_files"].as_object().unwrap();
        for (rel, expected_sha) in src_map {
            let p = dir.join(rel);
            assert_eq!(
                sha256_hex_file(&p),
                expected_sha.as_str().unwrap(),
                "source sha256 mismatch for {fixture_dir}/{rel}"
            );
        }

        let gt: Value = serde_json::from_slice(&gt_bytes).unwrap();
        let mut by_file: BTreeMap<String, _> = BTreeMap::new();
        for rel in src_map.keys() {
            let bytes = std::fs::read(dir.join(rel)).unwrap();
            let ext = extract_java_file(rel, &bytes);
            if rel.ends_with("PartialError.java") {
                assert_eq!(ext.parse_status, JavaParseStatus::PartialError, "expected PartialError for {rel}");
            } else {
                assert_eq!(ext.parse_status, JavaParseStatus::Ok, "expected Ok parse_status for {fixture_dir}/{rel}");
            }
            by_file.insert(rel.clone(), ext);
        }

        if let Some(expected_syms) = gt["checkpoint_ja_symbols"].as_array() {
            let mut expected_by_file: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
            for rel in src_map.keys() {
                expected_by_file.insert(rel.as_str(), BTreeSet::new());
            }
            for exp in expected_syms {
                let ckey = exp["canonical_key"].as_str().unwrap();
                let rel = ckey.split("::").next().unwrap();
                expected_by_file.entry(rel).or_default().insert(ckey.to_string());
                let ext = by_file.get(rel).unwrap();
                let found = ext
                    .symbols
                    .iter()
                    .find(|s| s.key.to_canonical_string() == ckey)
                    .unwrap_or_else(|| {
                        panic!(
                            "missing expected symbol {ckey} in {fixture_dir}/{rel}; got: {:?}",
                            ext.symbols
                                .iter()
                                .map(|s| s.key.to_canonical_string())
                                .collect::<Vec<_>>()
                        )
                    });
                let exp_stab = match exp["identity_stability"].as_str().unwrap() {
                    "durable_canonical" => IrIdentityStability::DurableCanonical,
                    "snapshot_ordinal_only" => IrIdentityStability::SnapshotOrdinalOnly,
                    other => panic!("unexpected stability {other}"),
                };
                assert_eq!(found.identity_stability, exp_stab, "stability for {ckey}");
                assert_eq!(
                    found.erased_collision_detected,
                    exp["erased_collision_detected"].as_bool().unwrap(),
                    "erased_collision_detected for {ckey}"
                );
                assert_eq!(
                    found.has_parse_error,
                    exp["has_parse_error"].as_bool().unwrap(),
                    "has_parse_error for {ckey}"
                );
                if let Some(c) = &found.callable {
                    assert_eq!(
                        c.is_varargs,
                        exp["is_varargs"].as_bool().unwrap(),
                        "is_varargs for {ckey}"
                    );
                    assert_eq!(
                        c.normalized_full_sig,
                        exp["full_sig"].as_str().unwrap(),
                        "full_sig for {ckey}"
                    );
                }
            }

            // Exact supported symbol inventory check across every file in the fixture (no missing or spurious symbols)
            for (rel, ext) in &by_file {
                if rel == "src/main/java/com/acme/core/Overloads.java" {
                    let got_overloads: BTreeSet<(String, String, Option<String>)> = ext
                        .symbols
                        .iter()
                        .map(|s| {
                            (
                                s.qualified_name.clone(),
                                s.kind.clone(),
                                s.callable.as_ref().map(|c| c.normalized_full_sig.clone()),
                            )
                        })
                        .collect();
                    let mut exp_overloads: BTreeSet<(String, String, Option<String>)> = expected_syms
                        .iter()
                        .filter(|e| e["canonical_key"].as_str().unwrap().starts_with(rel.as_str()))
                        .map(|e| {
                            let ck = e["canonical_key"].as_str().unwrap();
                            let sym_part = ck.split("::").nth(1).unwrap();
                            let qn = sym_part.split('#').next().unwrap().to_string();
                            let kind = e["kind"].as_str().unwrap().to_string();
                            let sig = e["full_sig"].as_str().map(|s| s.to_string());
                            (qn, kind, sig)
                        })
                        .collect();
                    for (qn, kind, sig) in [
                        ("Overloads.VarargsFixedControl", "class", None),
                        ("Overloads.VarargsFixedControl.accept", "method", Some("params:(int)")),
                        ("Overloads.VarargsFixedControl.accept", "method", Some("params:(String[])")),
                        ("Overloads.VarargsFixedControl.pick", "method", Some("params:(String[])")),
                        ("Overloads.VarargsFixedControl.pick", "method", Some("params:(Object[])")),
                        ("Overloads.VarargsFixedControl.exercise", "method", Some("params:()")),
                        ("Overloads.ArrayCovControl", "class", None),
                        ("Overloads.ArrayCovControl.Base", "class", None),
                        ("Overloads.ArrayCovControl.Sub", "class", None),
                        ("Overloads.ArrayCovControl.sink", "method", Some("params:(Object)")),
                        ("Overloads.ArrayCovControl.sink", "method", Some("params:(String[])")),
                        ("Overloads.ArrayCovControl.cov", "method", Some("params:(Base[])")),
                        ("Overloads.ArrayCovControl.cov", "method", Some("params:(int)")),
                        ("Overloads.ArrayCovControl.exercise", "method", Some("params:()")),
                        ("Overloads.SubExt", "class", None),
                        ("Overloads.SubExt.target", "method", Some("params:(String)")),
                        ("Overloads.SubExt.exercise", "method", Some("params:()")),
                        ("Overloads.OuterShadow", "class", None),
                        ("Overloads.OuterShadow.shadow", "method", Some("params:(String)")),
                        ("Overloads.OuterShadow.secret", "method", Some("params:()")),
                        ("Overloads.OuterShadow.InnerShadow", "class", None),
                        ("Overloads.OuterShadow.InnerShadow.shadow", "method", Some("params:(int)")),
                        ("Overloads.OuterShadow.InnerShadow.exercise", "method", Some("params:()")),
                        ("Overloads.BarrierControl", "class", None),
                        ("Overloads.BarrierControl.noop", "method", Some("params:()")),
                        ("Overloads.BarrierControl.exercise", "method", Some("params:()")),
                    ] {
                        exp_overloads.insert((
                            qn.to_string(),
                            kind.to_string(),
                            sig.map(|s| s.to_string()),
                        ));
                    }
                    assert_eq!(got_overloads, exp_overloads, "exact symbol inventory for {rel}");
                } else {
                    let got_keys: BTreeSet<String> = ext
                        .symbols
                        .iter()
                        .map(|s| s.key.to_canonical_string())
                        .collect();
                    let exp_keys = expected_by_file.get(rel.as_str()).unwrap();
                    assert_eq!(&got_keys, exp_keys, "exact symbol inventory for {fixture_dir}/{rel}");
                }
            }
        }

        if let Some(absents) = gt["absent_symbols"].as_array() {
            for ab in absents {
                let rel = ab["file"].as_str().unwrap();
                let qn = ab["qualified_name"].as_str().unwrap();
                let kind = ab["kind"].as_str().unwrap();
                let ext = by_file.get(rel).unwrap();
                assert!(
                    !ext.symbols
                        .iter()
                        .any(|s| s.qualified_name == qn && s.kind == kind),
                    "absent symbol {qn}#{kind} should not be emitted in {rel}"
                );
            }
        }

        if let Some(mods) = gt["checkpoint_ja_modules"].as_array() {
            for m in mods {
                let rel = m["file"].as_str().unwrap();
                let ext = by_file.get(rel).unwrap();
                assert!(ext.is_module_info);
                let jm = ext.jpms_module.as_ref().unwrap();
                assert_eq!(jm.module_name, m["module_name"].as_str().unwrap());
                let exp_exports: Vec<String> = m["exports"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect();
                let got_exports: Vec<String> =
                    jm.exports.iter().map(|e| e.package_name.clone()).collect();
                assert_eq!(got_exports, exp_exports);
                let exp_reqs: Vec<String> = m["requires"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect();
                let got_reqs: Vec<String> =
                    jm.requires.iter().map(|r| r.module_name.clone()).collect();
                assert_eq!(got_reqs, exp_reqs);
            }
        }

        if let Some(exp_imps) = gt["consumer_imports"].as_array() {
            let ext = by_file
                .get("src/main/java/com/acme/use/Consumer.java")
                .unwrap();
            assert_eq!(ext.imports.len(), exp_imps.len());
            for (got, exp) in ext.imports.iter().zip(exp_imps.iter()) {
                assert_eq!(got.raw_path, exp["raw_path"].as_str().unwrap());
                assert_eq!(got.is_static, exp["is_static"].as_bool().unwrap());
                assert_eq!(got.is_wildcard, exp["is_wildcard"].as_bool().unwrap());
            }
        }
    }
}

#[test]
fn p2b2_ja_overload_addition_preserves_existing_identity_and_anchor() {
    let resolver = UnifiedSymbolResolver::new();
    let v1 = b"package p;\npublic class Calc {\n  public int compute(int x) { return x + 1; }\n}\n";
    let v2 = b"package p;\npublic class Calc {\n  public int compute(int x) { return x + 1; }\n  public int compute(String s) { return s.length(); }\n  public int compute(double d) { return (int) d; }\n}\n";

    let spec = resolver
        .build_anchor_from_bytes("Calc.java", v1, Some("Calc.compute"))
        .expect("lone compute(int) durable");
    let ck = spec.canonical_key.as_deref().unwrap();
    let fp_v2 = spec.fp_v2_ast.as_deref().unwrap();

    let ext2 = extract_java_file("Calc.java", v2);
    let kept = ext2
        .symbols
        .iter()
        .find(|s| s.key.to_canonical_string() == ck)
        .expect("compute(int) identity unchanged after adding non-conflicting overloads");
    assert_eq!(kept.fingerprint.as_ref().unwrap().as_storage_string(), fp_v2);

    let ver = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "Calc.java",
            symbol_name: Some("Calc.compute"),
            canonical_key: Some(ck),
            signature_hash: spec.signature_hash.as_deref(),
            fp_v1_legacy: spec.fp_v1_legacy.as_deref(),
            fp_v2_ast: Some(fp_v2),
        },
        v2,
    );
    assert_eq!(ver.state, AnchorState::AnchorUnchanged);
}

#[test]
fn p2b2_ja_varargs_array_equivalence_and_collision_downgrade() {
    let resolver = UnifiedSymbolResolver::new();
    let var_src = b"package p;\npublic class V { public void log(String... xs) {} }\n";
    let arr_src = b"package p;\npublic class V { public void log(String[] xs) {} }\n";
    let both_src = b"package p;\npublic class V { public void log(String... xs) {} public void log(String[] xs) {} }\n";

    let spec_var = resolver
        .build_anchor_from_bytes("V.java", var_src, Some("V.log"))
        .unwrap();
    let spec_arr = resolver
        .build_anchor_from_bytes("V.java", arr_src, Some("V.log"))
        .unwrap();

    assert_eq!(spec_var.canonical_key, spec_arr.canonical_key);
    assert_eq!(spec_var.signature_hash, spec_arr.signature_hash);
    assert_ne!(spec_var.fp_v2_ast, spec_arr.fp_v2_ast);

    let ver = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "V.java",
            symbol_name: Some("V.log"),
            canonical_key: spec_var.canonical_key.as_deref(),
            signature_hash: spec_var.signature_hash.as_deref(),
            fp_v1_legacy: spec_var.fp_v1_legacy.as_deref(),
            fp_v2_ast: spec_var.fp_v2_ast.as_deref(),
        },
        both_src,
    );
    assert_eq!(ver.state, AnchorState::AmbiguousTarget);
}

#[test]
fn p2b2_ja_compact_record_constructor_tracks_components() {
    let s1 = b"package p;\npublic record Pt(int x, String... tags) {\n  public Pt { if (x < 0) throw new IllegalArgumentException(); }\n}\n";
    let s2 = b"package p;\npublic record Pt(int x, int y, String... tags) {\n  public Pt { if (x < 0) throw new IllegalArgumentException(); }\n}\n";

    let e1 = extract_java_file("Pt.java", s1);
    let e2 = extract_java_file("Pt.java", s2);

    let c1 = e1.symbols.iter().find(|s| s.kind == "constructor").unwrap();
    let c2 = e2.symbols.iter().find(|s| s.kind == "constructor").unwrap();

    assert!(c1.callable.as_ref().unwrap().is_compact_record_constructor);
    assert!(c1.callable.as_ref().unwrap().is_varargs);
    assert_eq!(
        c1.callable.as_ref().unwrap().normalized_full_sig,
        "params:(int,String[])"
    );
    assert_eq!(
        c2.callable.as_ref().unwrap().normalized_full_sig,
        "params:(int,int,String[])"
    );
    assert_ne!(c1.key, c2.key);
    assert_ne!(c1.fingerprint, c2.fingerprint);
}

#[test]
fn p2b2_ja_erased_collisions_fail_closed_and_transition_anchored_generic() {
    let root = workspace_root();
    let col_bytes = std::fs::read(
        root.join("tests/golden_fixtures/phase2b/java_core_overloads/src/main/java/com/acme/core/Collisions.java"),
    )
    .unwrap();
    let resolver = UnifiedSymbolResolver::new();
    let ext = extract_java_file("Collisions.java", &col_bytes);

    for sym in &ext.symbols {
        if sym.identity_stability == IrIdentityStability::SnapshotOrdinalOnly {
            assert!(sym.key.has_ordinal_discriminator());
            let ck = sym.key.to_canonical_string();
            assert!(resolver
                .build_anchor_from_bytes("Collisions.java", &col_bytes, Some(&ck))
                .is_err());
            let parsed_ck = SymbolKey::from_canonical_string(&ck).unwrap();
            assert!(matches!(
                resolver.fingerprint(&parsed_ck, &col_bytes),
                Err(ResolveError::Ambiguous { .. })
            ));
        }
    }

    // Adding List<Integer> alongside anchored List<String> transitions to AmbiguousTarget
    let solo = b"import java.util.List;\npublic class G { public void f(List<String> xs) {} }\n";
    let both = b"import java.util.List;\npublic class G { public void f(List<String> xs) {} public void f(List<Integer> xs) {} }\n";
    let spec = resolver
        .build_anchor_from_bytes("G.java", solo, Some("G.f"))
        .unwrap();
    let ver = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "G.java",
            symbol_name: Some("G.f"),
            canonical_key: spec.canonical_key.as_deref(),
            signature_hash: spec.signature_hash.as_deref(),
            fp_v1_legacy: spec.fp_v1_legacy.as_deref(),
            fp_v2_ast: spec.fp_v2_ast.as_deref(),
        },
        both,
    );
    assert_eq!(ver.state, AnchorState::AmbiguousTarget);
}

#[test]
fn p2b2_ja_parse_error_isolation_and_resolver_lifecycle() {
    let resolver = UnifiedSymbolResolver::new();
    let err_src = b"package p;\npublic class Healthy { public int ok(int x) { return x + 1; } }\npublic class Mixed { public int good(int x) { return x + 2; } public int bad(int x) { int y = ; } }\n";
    let ext = extract_java_file("Partial.java", err_src);
    assert_eq!(ext.parse_status, JavaParseStatus::PartialError);

    let spec_ok = resolver
        .build_anchor_from_bytes("Partial.java", err_src, Some("Healthy.ok"))
        .unwrap();
    let ver_ok = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "Partial.java",
            symbol_name: Some("Healthy.ok"),
            canonical_key: spec_ok.canonical_key.as_deref(),
            signature_hash: spec_ok.signature_hash.as_deref(),
            fp_v1_legacy: spec_ok.fp_v1_legacy.as_deref(),
            fp_v2_ast: spec_ok.fp_v2_ast.as_deref(),
        },
        err_src,
    );
    assert_eq!(ver_ok.state, AnchorState::AnchorUnchanged);

    // Broken method fails closed
    let bad_sym = ext.symbols.iter().find(|s| s.name == "bad").unwrap();
    assert!(bad_sym.has_parse_error);
    assert!(bad_sym.fingerprint.is_none());
    assert!(matches!(
        resolver.build_anchor_from_bytes("Partial.java", err_src, Some("Mixed.bad")),
        Err(ResolveError::Unavailable(_))
    ));

    // Comment invariance, modification detection, and relocation
    let clean_v1 = b"package p;\npublic class Movable {\n  public int run(int x) {\n    return x * 2;\n  }\n}\n";
    let clean_comment = b"package p;\npublic class Movable {\n  // added comment\n  public int run(int x) {\n    /* block */ return x * 2;\n  }\n}\n";
    let clean_mod = b"package p;\npublic class Movable {\n  public int run(int x) {\n    return x * 3;\n  }\n}\n";

    let mspec = resolver
        .build_anchor_from_bytes("src/A.java", clean_v1, Some("Movable.run"))
        .unwrap();
    let v_comment = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "src/A.java",
            symbol_name: Some("Movable.run"),
            canonical_key: mspec.canonical_key.as_deref(),
            signature_hash: mspec.signature_hash.as_deref(),
            fp_v1_legacy: mspec.fp_v1_legacy.as_deref(),
            fp_v2_ast: mspec.fp_v2_ast.as_deref(),
        },
        clean_comment,
    );
    assert_eq!(v_comment.state, AnchorState::AnchorUnchanged);

    let v_mod = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "src/A.java",
            symbol_name: Some("Movable.run"),
            canonical_key: mspec.canonical_key.as_deref(),
            signature_hash: mspec.signature_hash.as_deref(),
            fp_v1_legacy: mspec.fp_v1_legacy.as_deref(),
            fp_v2_ast: mspec.fp_v2_ast.as_deref(),
        },
        clean_mod,
    );
    assert_eq!(v_mod.state, AnchorState::CodeModifiedSinceSaved);

    let reloc = resolver.matches_relocation_candidate(
        &AnchorVerifyInput {
            rel_path: "src/A.java",
            symbol_name: Some("Movable.run"),
            canonical_key: mspec.canonical_key.as_deref(),
            signature_hash: mspec.signature_hash.as_deref(),
            fp_v1_legacy: mspec.fp_v1_legacy.as_deref(),
            fp_v2_ast: mspec.fp_v2_ast.as_deref(),
        },
        "src/B.java",
        clean_comment,
    );
    let expected_new_ck = mspec
        .canonical_key
        .as_deref()
        .unwrap()
        .replacen("src/A.java", "src/B.java", 1);
    assert_eq!(reloc, Some(Some(expected_new_ck)));

    // Cross-language ast-v2 rejected
    let cross = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "src/A.java",
            symbol_name: Some("Movable.run"),
            canonical_key: mspec.canonical_key.as_deref(),
            signature_hash: mspec.signature_hash.as_deref(),
            fp_v1_legacy: None,
            fp_v2_ast: Some("ast-v2:go:1:1:00000000000000000000000000000000"),
        },
        clean_v1,
    );
    assert_eq!(cross.state, AnchorState::VerificationUnavailable);

    // Unused import check for compute_java_ast_v2 direct visibility
    let _ = (compute_java_ast_v2, JavaAstContext::default);
}

#[test]
fn p2b2_ja_r01_dimensions_ignore_comment_and_annotation_brackets() {
    let cases = [
        ("comment_1", "package p; class D { void f(String /* [ ] [ */ [] xs) {} }\n", "params:(String[])", false),
        ("comment_2", "package p; class D { void f(String [] /* [ ] */ [] xs) {} }\n", "params:(String[][])", false),
        ("annot_1", "package p; class D { void f(String @Tag(\"[0][1]\") [] xs) {} }\n", "params:(String[])", false),
        ("annot_2", "package p; class D { void f(String @Tag(\"[a]\") [] @Tag(\"[b]\") [] xs) {} }\n", "params:(String[][])", false),
        ("decl_arr", "package p; class D { void f(String xs /* [ */ []) {} }\n", "params:(String[])", false),
        ("decl_annot", "package p; class D { void f(String xs @Tag(\"[0]\") []) {} }\n", "params:(String[])", false),
        ("varargs_annot", "package p; class D { void f(String ... @Tag(\"[0]\") xs) {} }\n", "params:(String[])", true),
    ];
    let plain_ext = extract_java_file("D.java", b"package p; class D { void f(String[] xs) {} }\n");
    let plain_f = plain_ext.symbols.iter().find(|s| s.name == "f").unwrap();

    for (label, src, exp_sig, exp_varargs) in cases {
        let ext = extract_java_file("D.java", src.as_bytes());
        assert_eq!(ext.parse_status, JavaParseStatus::Ok, "{label}");
        let f = ext.symbols.iter().find(|s| s.name == "f").unwrap();
        let c = f.callable.as_ref().unwrap();
        assert_eq!(c.normalized_full_sig, exp_sig, "{label}");
        assert_eq!(c.is_varargs, exp_varargs, "{label}");
        if exp_sig == "params:(String[])" {
            assert_eq!(f.key, plain_f.key, "{label} canonical key");
        }
    }
}

#[test]
fn p2b2_jb_registry_activated_and_csr_file_kind() {
    let desc = descriptor_for(LanguageId::Java);
    assert_eq!(desc.support_status, LanguageSupportStatus::Implemented);
    assert!(desc.is_active_implemented());
    assert_eq!(desc.grammar_epoch, Some(1));
    assert_eq!(
        UnifiedSymbolResolver::expected_ast_v2_lang_for_path("App.java"),
        Some("java")
    );

    let mut srcs = BTreeMap::new();
    srcs.insert("App.java".to_string(), b"public class App { void ok() {} }\n".to_vec());
    let builder = JavaGraphBuilder::build_full_from_map(&srcs).unwrap();
    let ir = builder.graph();
    let ca = detect_communities(ir, &LeidenConfig::default()).unwrap();
    let mut snap = compile_graph_ir_to_csr_with_communities(
        ir,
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
    assert_eq!(snap.files[0].kind, FileKind::Java as u8);
    assert_eq!(FileKind::Java as u8, 10);
    let (bytes, _) = serialize_framed_snapshot(&snap).unwrap();
    let view = OwnedCsrView::from_bytes(&bytes).unwrap();
    assert_eq!(view.file_capability("App.java").unwrap().language, "java");

    snap.files[0].kind = 19;
    let (bad_bytes, _) = serialize_framed_snapshot(&snap).unwrap();
    assert!(matches!(
        OwnedCsrView::from_bytes(&bad_bytes),
        Err(SnapshotValidationError::InvalidFileKind(19))
    ));
}

#[test]
fn p2b2_jb_frozen_controls_jc01_to_jc04_d2_d4_and_jpms() {
    let root = workspace_root().join("tests/golden_fixtures/phase2b");

    // 1. java_core_overloads controls
    let g_core = JavaGraphBuilder::build_full_from_dir(&root.join("java_core_overloads"))
        .unwrap()
        .into_graph();
    assert!(
        !g_core
            .edges
            .iter()
            .any(|e| e.relation == RelationKind::Calls && e.dst.contains("PlainNoCtor#class")),
        "D2: must never emit Calls targeting type node"
    );
    assert!(
        g_core.edges.iter().any(|e| {
            e.src.contains("VarargsFixedControl.exercise#method")
                && e.dst.contains("VarargsFixedControl.accept#method")
                && e.relation == RelationKind::Calls
        }),
        "J-C01: fixed-invocation phase must include accept(String...)"
    );
    assert!(
        g_core.edges.iter().any(|e| {
            e.src.contains("VarargsFixedControl.exercise#method")
                && e.dst.contains("VarargsFixedControl.pick#method#28f1544c192627a2")
                && e.relation == RelationKind::Calls
        }),
        "J-C01: fixed-arity pick(String[]) must win before expanded pick(Object...)"
    );
    assert!(
        g_core.edges.iter().any(|e| {
            e.src.contains("ArrayCovControl.exercise#method")
                && e.dst.contains("ArrayCovControl.cov#method")
                && e.relation == RelationKind::Calls
                && e.confidence == Confidence::Inferred
        }),
        "J-C02: cov(Sub[]) -> cov(Base[]) preserved as PotentiallyApplicable"
    );
    assert!(
        !g_core.edges.iter().any(|e| {
            e.src.contains("ArrayCovControl.exercise#method")
                && e.dst.contains("ArrayCovControl.sink#method")
                && e.relation == RelationKind::Calls
        }),
        "J-C02: sink(Object) vs sink(String...) remains ambiguous"
    );
    assert!(
        !g_core.edges.iter().any(|e| {
            e.src.contains("SubExt.exercise#method")
                && e.dst.contains("SubExt.target#method")
                && e.relation == RelationKind::Calls
        }),
        "J-C03: incomplete discovery must fail closed (no direct-decl bypass)"
    );
    assert!(
        !g_core.edges.iter().any(|e| {
            e.src.contains("OuterShadow.InnerShadow.exercise#method")
                && e.dst.contains("OuterShadow.shadow#method")
                && e.relation == RelationKind::Calls
        }),
        "J-C04: lexical method-name shadowing blocks fallthrough to outer shadow(String)"
    );
    assert!(
        g_core.edges.iter().any(|e| {
            e.src.contains("OuterShadow.InnerShadow.exercise#method")
                && e.dst.contains("OuterShadow.secret#method")
                && e.relation == RelationKind::Calls
        }),
        "J-C04: private access allowed within same enclosing top-level type"
    );
    assert!(
        g_core.edges.iter().any(|e| {
            e.src.contains("BarrierControl.exercise#method")
                && e.dst.contains("BarrierControl.noop#method")
                && e.relation == RelationKind::References
        }) && !g_core.edges.iter().any(|e| {
            e.src.contains("BarrierControl.exercise#method")
                && e.dst.contains("BarrierControl.noop#method")
                && e.relation == RelationKind::Calls
        }),
        "method reference emits References only, never Calls; scope barriers block inner Calls"
    );

    // Fixed-arity vs varargs counterexample: inapplicable fixed-arity f(int, int) must NOT block applicable f(String...)
    let mut fv_srcs = BTreeMap::new();
    fv_srcs.insert(
        "FV.java".to_string(),
        b"public class FV {\n  void f(int a, int b) {}\n  void f(String... xs) {}\n  void go() { f(\"a\", \"b\"); }\n}\n".to_vec(),
    );
    let g_fv = JavaGraphBuilder::build_full_from_map(&fv_srcs).unwrap().into_graph();
    assert!(g_fv.edges.iter().any(|e| {
        e.src.contains("FV.go#method")
            && e.dst.contains("FV.f#method#")
            && e.relation == RelationKind::Calls
    }));

    // 2. java_imports_and_generics controls
    let g_imp = JavaGraphBuilder::build_full_from_dir(&root.join("java_imports_and_generics"))
        .unwrap()
        .into_graph();
    assert!(g_imp.unresolved_references.iter().any(|u| {
        u.file == "src/main/java/com/acme/use/Consumer.java"
            && u.raw_target == "String"
            && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
    }));
    assert!(g_imp.unresolved_references.iter().any(|u| {
        u.file == "src/main/java/com/acme/use/Consumer.java"
            && u.raw_target == "UnknownType"
            && u.reason == UnresolvedRefReason::WildcardSourceUnavailable
    }));
    assert!(
        g_imp.unresolved_references.iter().any(|u| {
            u.file == "src/main/java/com/acme/use/Consumer.java"
                && u.raw_target == "helper"
                && u.kind == UnresolvedRefKind::Call
                && u.reason == UnresolvedRefReason::ExternalOrMissingModule
        }),
        "J-C03: Consumer extends missing BaseType / AutoCloseable so implicit helper(1) fails closed with ExternalOrMissingModule"
    );

    // Clean J-C04 static wildcard conflict (without missing supertype): UtilA.* vs UtilB.* -> AmbiguousTarget
    let mut sw_srcs = BTreeMap::new();
    sw_srcs.insert(
        "p/UtilA.java".to_string(),
        b"package p; public class UtilA { public static int helper(int x) { return x; } }\n".to_vec(),
    );
    sw_srcs.insert(
        "p/UtilB.java".to_string(),
        b"package p; public class UtilB { public static int helper(int x) { return x + 1; } }\n".to_vec(),
    );
    sw_srcs.insert(
        "u/Use.java".to_string(),
        b"package u; import static p.UtilA.*; import static p.UtilB.*; public class Use { int go() { return helper(1); } }\n".to_vec(),
    );
    let g_sw = JavaGraphBuilder::build_full_from_map(&sw_srcs).unwrap().into_graph();
    assert!(g_sw.unresolved_references.iter().any(|u| {
        u.file == "u/Use.java"
            && u.raw_target == "helper"
            && u.kind == UnresolvedRefKind::Call
            && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
    }));

    // 3. java_multimodule_jpms controls
    let g_jpms = JavaGraphBuilder::build_full_from_dir(&root.join("java_multimodule_jpms"))
        .unwrap()
        .into_graph();
    assert!(g_jpms.edges.iter().any(|e| {
        e.src == "mod-b/src/main/java/module-info.java::<module>#module"
            && e.dst == "mod-a/src/main/java/module-info.java::<module>#module"
            && e.relation == RelationKind::ImportsFrom
    }));
    assert!(g_jpms.edges.iter().any(|e| {
        e.src.contains("App.run#method")
            && e.dst.contains("PublicApi.ping#method")
            && e.relation == RelationKind::Calls
    }));
    assert!(g_jpms.edges.iter().any(|e| {
        e.src.contains("PublicApiTest.testPing#method")
            && e.dst.contains("PublicApi.ping#method")
            && e.relation == RelationKind::Calls
    }));
    assert!(g_jpms.unresolved_references.iter().any(|u| {
        u.file == "mod-b/src/main/java/com/acme/modb/App.java"
            && u.raw_target.contains("HiddenImpl")
            && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })
    }));
    assert!(g_jpms.unresolved_references.iter().any(|u| {
        u.file == "mod-c/src/main/java/com/acme/modc/Unlinked.java"
            && u.raw_target.contains("PublicApi")
            && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })
    }));
}

#[test]
fn p2b2_jb_r01_provider_mutation_resolution_fp_and_incremental_equality() {
    let base_prov = "package com.acme;\npublic class Prov {\n  public void op(String... xs) {}\n}\n";
    let base_cons = "package com.other;\nimport com.acme.Prov;\npublic class Cons {\n  public void run(Prov p) { p.op(\"a\"); }\n}\n";

    let mutations: &[(&str, &str, bool)] = &[
        ("vis_pkg_private", "package com.acme;\npublic class Prov {\n  void op(String... xs) {}\n}\n", true),
        ("vis_private", "package com.acme;\npublic class Prov {\n  private void op(String... xs) {}\n}\n", true),
        ("static_mod", "package com.acme;\npublic class Prov {\n  public static void op(String... xs) {}\n}\n", true),
        ("final_mod", "package com.acme;\npublic class Prov {\n  public final void op(String... xs) {}\n}\n", true),
        ("varargs_to_array", "package com.acme;\npublic class Prov {\n  public void op(String[] xs) {}\n}\n", true),
        ("return_type", "package com.acme;\npublic class Prov {\n  public int op(String... xs) { return 1; }\n}\n", true),
        ("generic_bound", "package com.acme;\npublic class Prov<T extends Number> {\n  public void op(String... xs) {}\n}\n", true),
        ("heritage", "package com.acme;\npublic class Prov implements Runnable {\n  public void op(String... xs) {}\n  public void run() {}\n}\n", true),
        ("parse_degrad", "package com.acme;\npublic class Prov {\n  public void op(String... xs) { int bad = ; }\n}\n", true),
        ("body_only", "package com.acme;\npublic class Prov {\n  public void op(String... xs) { int x = 42; }\n}\n", false),
    ];

    let base_fp = extract_java_file("src/main/java/com/acme/Prov.java", base_prov.as_bytes()).resolution_fp;
    for (label, mutated_prov, expect_res_fp_change) in mutations {
        let new_fp = extract_java_file("src/main/java/com/acme/Prov.java", mutated_prov.as_bytes()).resolution_fp;
        if *expect_res_fp_change {
            assert_ne!(new_fp, base_fp, "J-B-R01 {label} must change resolution_fp");
        } else {
            assert_eq!(new_fp, base_fp, "body_only must preserve resolution_fp");
        }

        let mut init_srcs = BTreeMap::new();
        init_srcs.insert("src/main/java/com/acme/Prov.java".to_string(), base_prov.as_bytes().to_vec());
        init_srcs.insert("src/main/java/com/other/Cons.java".to_string(), base_cons.as_bytes().to_vec());
        let mut inc = JavaGraphBuilder::build_full_from_map(&init_srcs).unwrap();

        let mut upd = BTreeMap::new();
        upd.insert("src/main/java/com/acme/Prov.java".to_string(), mutated_prov.as_bytes().to_vec());
        let rep = inc
            .apply_changes(&upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        if *expect_res_fp_change {
            assert!(
                rep.reresolved_files.contains("src/main/java/com/other/Cons.java"),
                "J-B-R01 {label} must invalidate consumer"
            );
        } else {
            assert!(
                !rep.reresolved_files.contains("src/main/java/com/other/Cons.java"),
                "body_only must NOT invalidate consumer"
            );
        }

        let mut cold_srcs = BTreeMap::new();
        cold_srcs.insert("src/main/java/com/acme/Prov.java".to_string(), mutated_prov.as_bytes().to_vec());
        cold_srcs.insert("src/main/java/com/other/Cons.java".to_string(), base_cons.as_bytes().to_vec());
        let cold = JavaGraphBuilder::build_full_from_map(&cold_srcs).unwrap();
        assert_eq!(inc.graph(), cold.graph(), "incremental == cold for {label}");
    }
}

#[test]
fn p2b2_jb_cache_publication_mmap_and_polyglot_gradle_isolation() {
    let wt = TempDir::new().unwrap();
    let graphs = TempDir::new().unwrap();

    std::fs::create_dir_all(wt.path().join("src/main/java/app")).unwrap();
    std::fs::create_dir_all(wt.path().join(".gradle/generated")).unwrap();
    std::fs::create_dir_all(wt.path().join(".gradle/scripts")).unwrap();
    std::fs::create_dir_all(wt.path().join("py")).unwrap();

    std::fs::write(
        wt.path().join("src/main/java/app/Lib.java"),
        "package app;\npublic class Lib { public int val() { return 1; } }\n",
    )
    .unwrap();
    std::fs::write(
        wt.path().join("src/main/java/app/Main.java"),
        "package app;\npublic class Main { public int run() { return new Lib().val(); } }\n",
    )
    .unwrap();
    // Mixed .gradle directory: Java must be excluded, Python must be included
    std::fs::write(
        wt.path().join(".gradle/generated/Gen.java"),
        "package gen; public class Gen {}\n",
    )
    .unwrap();
    std::fs::write(
        wt.path().join(".gradle/scripts/helper.py"),
        "def gradle_py():\n    return 42\n",
    )
    .unwrap();
    // Polyglot Python file
    std::fs::write(wt.path().join("py/mod_a.py"), "def py_ok():\n    return 1\n").unwrap();

    let scan = scan_workspace_worktree_with_options(
        wt.path(),
        &Default::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_JAVA | priornoesis_graph::scanner::LANG_MASK_PYTHON,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    assert!(!scan.sources.contains_key(".gradle/generated/Gen.java"));
    assert!(scan.sources.contains_key("src/main/java/app/Main.java"));
    if cfg!(feature = "lang-python") {
        assert!(scan.sources.contains_key("py/mod_a.py"));
        assert!(
            scan.sources.contains_key(".gradle/scripts/helper.py"),
            ".gradle exclusion must only mask Java, preserving Python sources"
        );
    }

    // Cold publish -> SQLite cache populate
    let r1 = GraphPublisher::publish_worktree(wt.path(), graphs.path(), &PublishOptions::default()).unwrap();
    assert!(matches!(r1.outcome, PublishOutcome::Published { .. }));
    assert_eq!(r1.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);

    // Warm publish -> ReusedExisting
    let r2 = GraphPublisher::publish_worktree(wt.path(), graphs.path(), &PublishOptions::default()).unwrap();
    assert!(matches!(r2.outcome, PublishOutcome::ReusedExisting { .. }));

    // Edit Java file -> cache Hit + incremental publish
    std::fs::write(
        wt.path().join("src/main/java/app/Lib.java"),
        "package app;\npublic class Lib { public int val() { return 2; } }\n",
    )
    .unwrap();
    let r3 = GraphPublisher::publish_worktree(wt.path(), graphs.path(), &PublishOptions::default()).unwrap();
    assert!(matches!(r3.outcome, PublishOutcome::Published { .. }));
    assert_eq!(r3.cache_stats.load_outcome, CacheLoadOutcome::Hit);

    // Compare published MmapCsrView / OwnedCsrView vs cold WorkspaceGraphBuilder
    let layout = GraphPublisher::layout_for_worktree(wt.path(), graphs.path()).unwrap();
    let mmap_view = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
    let owned_view = OwnedCsrView::open_latest(&layout).unwrap();
    assert_eq!(
        mmap_view.file_capability("src/main/java/app/Main.java").unwrap().call_graph,
        "java_ast_v2_cross_file"
    );
    if cfg!(feature = "lang-python") {
        assert_eq!(
            owned_view.file_capability("py/mod_a.py").unwrap().call_graph,
            "python_ast_v2_cross_file"
        );
    }
    let cold_ws = WorkspaceGraphBuilder::build_full_from_dir(wt.path()).unwrap();
    let cold_ca = detect_communities(cold_ws.graph(), &LeidenConfig::default()).unwrap();
    let cold_csr = compile_graph_ir_to_csr_with_communities(
        cold_ws.graph(),
        CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0; 32],
            dirty_sig: [0; 16],
            built_at_unix: 0,
        },
        Some(&cold_ca),
    )
    .unwrap();
    assert_eq!(mmap_view.node_count(), cold_csr.nodes.len());
    assert_eq!(mmap_view.edge_count(), cold_csr.out_edges.len());

    // Hydrated cache + provider signature mutation (requires hydrated body_events on Main.java!)
    std::fs::write(
        wt.path().join("src/main/java/app/Lib.java"),
        "package app;\npublic class Lib { private int val() { return 2; } }\n",
    )
    .unwrap();
    let r4 = GraphPublisher::publish_worktree(wt.path(), graphs.path(), &PublishOptions::default()).unwrap();
    assert!(matches!(r4.outcome, PublishOutcome::Published { .. }));
    assert_eq!(r4.cache_stats.load_outcome, CacheLoadOutcome::Hit);

    let cold_ws2 = WorkspaceGraphBuilder::build_full_from_dir(wt.path()).unwrap();
    let cold_ca2 = detect_communities(cold_ws2.graph(), &LeidenConfig::default()).unwrap();
    let cold_csr2 = compile_graph_ir_to_csr_with_communities(
        cold_ws2.graph(),
        CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0; 32],
            dirty_sig: [0; 16],
            built_at_unix: 0,
        },
        Some(&cold_ca2),
    )
    .unwrap();
    let mmap_view2 = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
    let owned_view2 = OwnedCsrView::open_latest(&layout).unwrap();
    let (cold_bytes2, _) = serialize_framed_snapshot(&cold_csr2).unwrap();
    let cold_view2 = OwnedCsrView::from_bytes(&cold_bytes2).unwrap();
    assert_eq!(mmap_view2.node_count(), cold_csr2.nodes.len());
    assert_eq!(mmap_view2.edge_count(), cold_csr2.out_edges.len());

    let collect_view_edges = |v: &dyn GraphIndexView| -> BTreeSet<(String, u32, RelationKind, Confidence)> {
        let mut out = BTreeSet::new();
        for f in ["src/main/java/app/Lib.java", "src/main/java/app/Main.java", "py/mod_a.py", ".gradle/scripts/helper.py"] {
            for s in v.symbols_in_file(f) {
                for e in v.outgoing_edges(s.id) {
                    out.insert((s.canonical_key.to_string(), e.dst.0, e.relation, e.confidence));
                }
            }
        }
        out
    };
    let mmap_edges = collect_view_edges(&mmap_view2);
    let owned_edges = collect_view_edges(&owned_view2);
    let cold_edges = collect_view_edges(&cold_view2);
    assert_eq!(mmap_edges, cold_edges, "hydrated mmap publication edges must match cold build");
    assert_eq!(owned_edges, cold_edges, "hydrated owned publication edges must match cold build");
    if cfg!(feature = "lang-python") {
        assert!(mmap_view2.file_capability(".gradle/scripts/helper.py").is_some());
    }
    assert!(mmap_view2.file_capability(".gradle/generated/Gen.java").is_none());
    assert!(
        !cold_ws2.graph().edges.iter().any(|e| {
            e.src.contains("Main.run#method")
                && e.dst.contains("Lib.val#method")
                && e.relation == RelationKind::Calls
        }),
        "mutating Lib.val() to private must invalidate hydrated Main.java and remove Calls edge"
    );
}

#[test]
fn p2b2_jb_r01_record_default_jpms_import_controls() {
    // (a) Record component mutation + consumer invalidation + reverse restoration
    let rec_v1 = "package com.acme;\npublic record Rec(int x) { public Rec { } }\n";
    let rec_v2 = "package com.acme;\npublic record Rec(String x) { public Rec { } }\n";
    let rec_use = "package com.acme;\npublic class RecUse { public Rec make() { return new Rec(1); } }\n";
    assert_ne!(
        extract_java_file("src/main/java/com/acme/Rec.java", rec_v1.as_bytes()).resolution_fp,
        extract_java_file("src/main/java/com/acme/Rec.java", rec_v2.as_bytes()).resolution_fp,
        "J-B-R01: record component type change must mutate resolution_fp"
    );
    let mut rec_srcs = BTreeMap::new();
    rec_srcs.insert("src/main/java/com/acme/Rec.java".to_string(), rec_v1.as_bytes().to_vec());
    rec_srcs.insert("src/main/java/com/acme/RecUse.java".to_string(), rec_use.as_bytes().to_vec());
    let mut rec_inc = JavaGraphBuilder::build_full_from_map(&rec_srcs).unwrap();
    assert!(rec_inc.graph().edges.iter().any(|e| {
        e.src.contains("RecUse.make#method")
            && e.dst.contains("Rec.Rec#constructor")
            && e.relation == RelationKind::Calls
    }));
    let mut rec_upd = BTreeMap::new();
    rec_upd.insert("src/main/java/com/acme/Rec.java".to_string(), rec_v2.as_bytes().to_vec());
    let rec_rep = rec_inc
        .apply_changes(&rec_upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert!(rec_rep.reresolved_files.contains("src/main/java/com/acme/RecUse.java"));
    assert!(!rec_inc.graph().edges.iter().any(|e| {
        e.src.contains("RecUse.make#method")
            && e.dst.contains("Rec.Rec#constructor")
            && e.relation == RelationKind::Calls
    }));
    let mut rec_cold_srcs = rec_srcs.clone();
    rec_cold_srcs.insert("src/main/java/com/acme/Rec.java".to_string(), rec_v2.as_bytes().to_vec());
    assert_eq!(rec_inc.graph(), JavaGraphBuilder::build_full_from_map(&rec_cold_srcs).unwrap().graph());
    // Reverse restoration back to Rec(int x)
    rec_upd.insert("src/main/java/com/acme/Rec.java".to_string(), rec_v1.as_bytes().to_vec());
    let rec_rev = rec_inc
        .apply_changes(&rec_upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert!(rec_rev.reresolved_files.contains("src/main/java/com/acme/RecUse.java"));
    assert_eq!(rec_inc.graph(), JavaGraphBuilder::build_full_from_map(&rec_srcs).unwrap().graph());

    // (b) Interface default/abstract modifier mutation
    let iface_v1 = "package com.acme;\npublic interface Iface { default void ping() {} }\n";
    let iface_v2 = "package com.acme;\npublic interface Iface { void ping(); }\n";
    assert_ne!(
        extract_java_file("src/main/java/com/acme/Iface.java", iface_v1.as_bytes()).resolution_fp,
        extract_java_file("src/main/java/com/acme/Iface.java", iface_v2.as_bytes()).resolution_fp,
        "J-B-R01: interface default modifier change must mutate resolution_fp"
    );

    // (c) JPMS module-info exports mutation invalidating cross-module consumer
    let mut srcs = BTreeMap::new();
    srcs.insert(
        "mod-a/src/main/java/module-info.java".to_string(),
        b"module mod.a {\n}\n".to_vec(),
    );
    srcs.insert(
        "mod-a/src/main/java/com/acme/moda/Api.java".to_string(),
        b"package com.acme.moda;\npublic class Api { public static void ping() {} }\n".to_vec(),
    );
    srcs.insert(
        "mod-b/src/main/java/module-info.java".to_string(),
        b"module mod.b {\n  requires mod.a;\n}\n".to_vec(),
    );
    srcs.insert(
        "mod-b/src/main/java/com/acme/modb/Use.java".to_string(),
        b"package com.acme.modb;\nimport com.acme.moda.Api;\npublic class Use { public void go() { Api.ping(); } }\n".to_vec(),
    );
    let mut inc = JavaGraphBuilder::build_full_from_map(&srcs).unwrap();
    assert!(!inc.graph().edges.iter().any(|e| {
        e.src.contains("Use.go#method") && e.dst.contains("Api.ping#method")
    }));

    let mut upd = BTreeMap::new();
    let exported_mod_a = b"module mod.a {\n  exports com.acme.moda;\n}\n".to_vec();
    upd.insert("mod-a/src/main/java/module-info.java".to_string(), exported_mod_a.clone());
    let rep = inc
        .apply_changes(&upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert!(rep.reresolved_files.contains("mod-b/src/main/java/com/acme/modb/Use.java"));
    let mut cold_srcs = srcs.clone();
    cold_srcs.insert("mod-a/src/main/java/module-info.java".to_string(), exported_mod_a);
    let cold = JavaGraphBuilder::build_full_from_map(&cold_srcs).unwrap();
    assert_eq!(inc.graph(), cold.graph());
    assert!(inc.graph().edges.iter().any(|e| {
        e.src.contains("Use.go#method")
            && e.dst.contains("Api.ping#method")
            && e.relation == RelationKind::Calls
    }));
    // Reverse restoration of JPMS exports -> Calls removed again
    let mut upd_rev_exp = BTreeMap::new();
    upd_rev_exp.insert("mod-a/src/main/java/module-info.java".to_string(), b"module mod.a {\n}\n".to_vec());
    let rep_rev_exp = inc
        .apply_changes(&upd_rev_exp, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert!(rep_rev_exp.reresolved_files.contains("mod-b/src/main/java/com/acme/modb/Use.java"));
    assert_eq!(inc.graph(), JavaGraphBuilder::build_full_from_map(&srcs).unwrap().graph());

    // Re-export mod-a, then remove and restore `requires mod.a;` in mod-b
    let mut upd_re_exp = BTreeMap::new();
    upd_re_exp.insert(
        "mod-a/src/main/java/module-info.java".to_string(),
        b"module mod.a {\n  exports com.acme.moda;\n}\n".to_vec(),
    );
    inc.apply_changes(&upd_re_exp, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
    let mut upd_drop_req = BTreeMap::new();
    let mod_b_no_req = b"module mod.b {\n}\n".to_vec();
    upd_drop_req.insert("mod-b/src/main/java/module-info.java".to_string(), mod_b_no_req.clone());
    let rep_drop_req = inc
        .apply_changes(&upd_drop_req, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert!(rep_drop_req.reresolved_files.contains("mod-b/src/main/java/com/acme/modb/Use.java"));
    assert!(!inc.graph().edges.iter().any(|e| {
        e.src.contains("Use.go#method") && e.dst.contains("Api.ping#method")
    }));
    let mut cold_no_req = cold_srcs.clone();
    cold_no_req.insert("mod-b/src/main/java/module-info.java".to_string(), mod_b_no_req);
    assert_eq!(inc.graph(), JavaGraphBuilder::build_full_from_map(&cold_no_req).unwrap().graph());
    // Restore `requires mod.a;`
    let mut upd_rest_req = BTreeMap::new();
    upd_rest_req.insert("mod-b/src/main/java/module-info.java".to_string(), b"module mod.b {\n  requires mod.a;\n}\n".to_vec());
    let rep_rest_req = inc
        .apply_changes(&upd_rest_req, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert!(rep_rest_req.reresolved_files.contains("mod-b/src/main/java/com/acme/modb/Use.java"));
    assert_eq!(inc.graph(), cold.graph());

    // (d) Import / candidate availability mutation (adding colliding type in wildcard-imported package)
    let mut imp_srcs = BTreeMap::new();
    imp_srcs.insert(
        "src/main/java/p1/A.java".to_string(),
        b"package p1;\npublic class Dup {}\n".to_vec(),
    );
    imp_srcs.insert(
        "src/main/java/use/U.java".to_string(),
        b"package use;\nimport p1.*;\nimport p2.*;\npublic class U { Dup d; }\n".to_vec(),
    );
    let mut imp_inc = JavaGraphBuilder::build_full_from_map(&imp_srcs).unwrap();
    let mut imp_upd = BTreeMap::new();
    let p2_dup = b"package p2;\npublic class Dup {}\n".to_vec();
    imp_upd.insert("src/main/java/p2/B.java".to_string(), p2_dup.clone());
    let imp_rep = imp_inc
        .apply_changes(&imp_upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert!(imp_rep.reresolved_files.contains("src/main/java/use/U.java"));
    let mut imp_cold_srcs = imp_srcs;
    imp_cold_srcs.insert("src/main/java/p2/B.java".to_string(), p2_dup);
    let imp_cold = JavaGraphBuilder::build_full_from_map(&imp_cold_srcs).unwrap();
    assert_eq!(imp_inc.graph(), imp_cold.graph());
    assert!(imp_inc.graph().unresolved_references.iter().any(|u| {
        u.file == "src/main/java/use/U.java"
            && u.raw_target == "Dup"
            && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
    }));
}

#[test]
fn p2b2_jb_protected_override_super_and_static_import_controls() {
    let mut srcs = BTreeMap::new();
    srcs.insert(
        "src/main/java/p1/Base.java".to_string(),
        b"package p1;\npublic class Base {\n  protected void prot() {}\n  public int m(int x) { return x; }\n}\n".to_vec(),
    );
    srcs.insert(
        "src/main/java/p2/Sub.java".to_string(),
        b"package p2;\nimport p1.Base;\npublic class Sub extends Base {\n  @Override public int m(int x) { return super.m(x); }\n  public void go() { prot(); this.m(1); }\n}\n".to_vec(),
    );
    srcs.insert(
        "src/main/java/p2/Other.java".to_string(),
        b"package p2;\nimport p1.Base;\npublic class Other {\n  public void bad(Base b) { b.prot(); }\n}\n".to_vec(),
    );
    srcs.insert(
        "src/main/java/p1/S1.java".to_string(),
        b"package p1;\npublic class S1 { public static void helper() {} }\n".to_vec(),
    );
    srcs.insert(
        "src/main/java/p1/S2.java".to_string(),
        b"package p1;\npublic class S2 { public static void helper() {} }\n".to_vec(),
    );
    srcs.insert(
        "src/main/java/p2/StaticUse.java".to_string(),
        b"package p2;\nimport static p1.S1.helper;\nimport static p1.S2.*;\npublic class StaticUse { public void run() { helper(); } }\n".to_vec(),
    );

    let g = JavaGraphBuilder::build_full_from_map(&srcs).unwrap().into_graph();
    // Protected subclass access succeeds
    assert!(g.edges.iter().any(|e| {
        e.src.contains("Sub.go#method")
            && e.dst.contains("Base.prot#method")
            && e.relation == RelationKind::Calls
    }));
    // Protected non-subclass access fails closed
    assert!(!g.edges.iter().any(|e| {
        e.src.contains("Other.bad#method")
            && e.dst.contains("Base.prot#method")
            && e.relation == RelationKind::Calls
    }));
    // Override deduplication: Sub.go -> Sub.m(int), NOT AmbiguousTarget
    assert!(g.edges.iter().any(|e| {
        e.src.contains("Sub.go#method")
            && e.dst.contains("Sub.m#method")
            && e.relation == RelationKind::Calls
    }));
    // super.m(x) -> Base.m(int) with SuperMethodDispatch
    assert!(g.edges.iter().any(|e| {
        e.src.contains("Sub.m#method")
            && e.dst.contains("Base.m#method")
            && e.relation == RelationKind::Calls
            && e.provenance.kind == priornoesis_graph::ir::EdgeProvenanceKind::SuperMethodDispatch
    }));
    // Single-static import takes precedence over wildcard-static import
    assert!(g.edges.iter().any(|e| {
        e.src.contains("StaticUse.run#method")
            && e.dst.contains("S1.helper#method")
            && e.relation == RelationKind::Calls
    }));
}

#[test]
fn p2b2_jb_r02_applicability_and_no_potentially_only_calls() {
    let mut srcs = BTreeMap::new();
    srcs.insert(
        "App.java".to_string(),
        b"public class App {\n  App(String s) {}\n  void lone(int x) {}\n  int unknownExpr() { return 1; }\n  void objArr(Object[] xs) {}\n  void objArr(String... xs) {}\n  void run() {\n    lone(unknownExpr());\n    new App(unknownExpr() + \"\");\n    objArr(new String[]{\"a\"});\n  }\n}\n".to_vec(),
    );
    let g = JavaGraphBuilder::build_full_from_map(&srcs).unwrap().into_graph();
    assert!(
        !g.edges.iter().any(|e| e.src.contains("App.run#method") && e.dst.contains("App.lone#method") && e.relation == RelationKind::Calls),
        "J-B-R02: lone PotentiallyApplicable method must NOT emit Calls"
    );
    assert!(
        !g.edges.iter().any(|e| e.src.contains("App.run#method") && e.dst.contains("App.App#constructor") && e.relation == RelationKind::Calls),
        "J-B-R02: lone PotentiallyApplicable constructor must NOT emit Calls"
    );
    assert!(
        g.edges.iter().any(|e| {
            e.src.contains("App.run#method")
                && e.dst.contains("App.objArr#method#28f1544c192627a2")
                && e.relation == RelationKind::Calls
        }),
        "J-B-R02: objArr(Object[]) vs objArr(String...) resolves to objArr(String...) via sound specificity String[] <: Object[]"
    );
}

#[test]
fn p2b2_jb_r03_conversion_counterexample_shadowing_and_package_identity() {
    // 1. Frozen valid Java counterexample: process(java.io.Serializable) vs process(int...) on process(1)
    let mut ex_srcs = BTreeMap::new();
    ex_srcs.insert(
        "Example.java".to_string(),
        b"class Example {\n  void process(java.io.Serializable value) {}\n  void process(int... values) {}\n  void run() { process(1); }\n}\n".to_vec(),
    );
    let g_ex = JavaGraphBuilder::build_full_from_map(&ex_srcs).unwrap().into_graph();
    assert!(
        !g_ex.edges.iter().any(|e| {
            e.src.contains("Example.run#method")
                && e.dst.contains("Example.process#method")
                && e.relation == RelationKind::Calls
        }),
        "J-B-R03: Example.run() calling process(1) must NEVER select int... varargs"
    );

    // 2. User-defined String shadowing + same-simple-name distinct-package identity (scalar & array)
    let mut pkg_srcs = BTreeMap::new();
    pkg_srcs.insert("p1/String.java".to_string(), b"package p1; public class String {}\n".to_vec());
    pkg_srcs.insert("p1/Foo.java".to_string(), b"package p1; public class Foo {}\n".to_vec());
    pkg_srcs.insert("p2/Foo.java".to_string(), b"package p2; public class Foo {}\n".to_vec());
    pkg_srcs.insert(
        "p1/Provider.java".to_string(),
        b"package p1;\npublic class Provider {\n  public static void takeStr(String s) {}\n  public static void takeFoo(Foo f) {}\n  public static void takeFooArr(Foo[] fs) {}\n}\n".to_vec(),
    );
    pkg_srcs.insert(
        "p2/Other.java".to_string(),
        b"package p2;\npublic class Other {\n  public static void takeJavaStr(String s) {}\n}\n".to_vec(),
    );
    pkg_srcs.insert(
        "p1/ShadowUse.java".to_string(),
        b"package p1;\nimport p2.Other;\npublic class ShadowUse {\n  public void run(String localP1Str, p2.Foo f2) {\n    Provider.takeStr(\"hello\");\n    Provider.takeStr(localP1Str);\n    Other.takeJavaStr(localP1Str);\n    Provider.takeFoo(f2);\n    Provider.takeFooArr(new p2.Foo[0]);\n  }\n}\n".to_vec(),
    );
    pkg_srcs.insert(
        "p2/DirectUse.java".to_string(),
        b"package p2;\nimport p1.Provider;\npublic class DirectUse {\n  public void ok(p1.Foo f1) {\n    Provider.takeFoo(f1);\n    Provider.takeFooArr(new p1.Foo[0]);\n  }\n}\n".to_vec(),
    );
    let g_pkg = JavaGraphBuilder::build_full_from_map(&pkg_srcs).unwrap().into_graph();
    assert!(
        g_pkg.edges.iter().any(|e| {
            e.src.contains("ShadowUse.run#method")
                && e.dst.contains("Provider.takeStr#method")
                && e.relation == RelationKind::Calls
                && e.provenance.site_line == 6
        }) && !g_pkg.edges.iter().any(|e| {
            e.src.contains("ShadowUse.run#method")
                && e.dst.contains("Provider.takeStr#method")
                && e.relation == RelationKind::Calls
                && e.provenance.site_line == 5
        }),
        "J-B-R03: StringLit \"hello\" must not bind to p1.String, while local p1.String must"
    );
    assert!(
        !g_pkg.edges.iter().any(|e| {
            e.src.contains("ShadowUse.run#method")
                && (e.dst.contains("Other.takeJavaStr#method")
                    || e.dst.contains("Provider.takeFoo#method")
                    || e.dst.contains("Provider.takeFooArr#method"))
                && e.relation == RelationKind::Calls
        }),
        "J-B-R03: distinct-package p1.String / p2.Foo / p2.Foo[] must never match java.lang.String / p1.Foo / p1.Foo[]"
    );
    assert!(
        g_pkg.edges.iter().any(|e| e.src.contains("DirectUse.ok#method") && e.dst.contains("Provider.takeFoo#method") && e.relation == RelationKind::Calls)
            && g_pkg.edges.iter().any(|e| e.src.contains("DirectUse.ok#method") && e.dst.contains("Provider.takeFooArr#method") && e.relation == RelationKind::Calls),
        "J-B-R03: matching resolved p1.Foo / p1.Foo[] binds cleanly"
    );

    // 3. Array covariance negative control: Unrelated[] -> Base[] must fail closed
    let mut ac_srcs = BTreeMap::new();
    ac_srcs.insert(
        "AC.java".to_string(),
        b"public class AC {\n  static class Base {}\n  static class Unrelated {}\n  void cov(Base[] xs) {}\n  void run() { cov(new Unrelated[0]); }\n}\n".to_vec(),
    );
    let g_ac = JavaGraphBuilder::build_full_from_map(&ac_srcs).unwrap().into_graph();
    assert!(!g_ac.edges.iter().any(|e| {
        e.src.contains("AC.run#method") && e.dst.contains("AC.cov#method") && e.relation == RelationKind::Calls
    }));
}

#[test]
fn p2b2_jb_r04_static_import_competing_overloads_and_shadowing() {
    // 1. Frozen competing static-import overload control: A.process(long) + B.process(int) + process(1)
    let mut srcs = BTreeMap::new();
    srcs.insert(
        "p/A.java".to_string(),
        b"package p; public class A { public static void process(long x) {} }\n".to_vec(),
    );
    srcs.insert(
        "p/B.java".to_string(),
        b"package p; public class B { public static void process(int x) {} }\n".to_vec(),
    );
    srcs.insert(
        "u/U.java".to_string(),
        b"package u;\nimport static p.A.process;\nimport static p.B.*;\npublic class U {\n  void run() { process(1); }\n}\n".to_vec(),
    );
    let g = JavaGraphBuilder::build_full_from_map(&srcs).unwrap().into_graph();
    assert!(
        !g.edges.iter().any(|e| e.src.contains("U.run#method") && e.relation == RelationKind::Calls),
        "J-B-R04: must NOT resolve A.process(long) when wildcard B.process(int) also applies"
    );
    assert!(g.unresolved_references.iter().any(|u| {
        u.file == "u/U.java"
            && u.raw_target == "process"
            && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
    }));

    // 2. Single-static + unknown external wildcard-static must fail closed
    let mut unk_srcs = BTreeMap::new();
    unk_srcs.insert(
        "p/A.java".to_string(),
        b"package p; public class A { public static void process(long x) {} }\n".to_vec(),
    );
    unk_srcs.insert(
        "u/U2.java".to_string(),
        b"package u;\nimport static p.A.process;\nimport static ext.Unknown.*;\npublic class U2 {\n  void run() { process(1); }\n}\n".to_vec(),
    );
    let g_unk = JavaGraphBuilder::build_full_from_map(&unk_srcs).unwrap().into_graph();
    assert!(!g_unk.edges.iter().any(|e| e.src.contains("U2.run#method") && e.relation == RelationKind::Calls));
    assert!(g_unk.unresolved_references.iter().any(|u| {
        u.file == "u/U2.java"
            && u.raw_target == "process"
            && u.reason == UnresolvedRefReason::ExternalOrMissingModule
    }));
}

#[test]
fn p2b2_jb_r05_override_unrelated_interfaces_and_protected_jls662() {
    // 1. Unrelated same-signature interfaces vs concrete override
    let mut ov_srcs = BTreeMap::new();
    ov_srcs.insert(
        "Ov.java".to_string(),
        b"public class Ov {\n  interface I1 { default void ping() {} }\n  interface I2 { default void ping() {} }\n  static class C implements I1, I2 {}\n  static class D implements I1, I2 { public void ping() {} }\n  void bad(C c) { c.ping(); }\n  void ok(D d) { d.ping(); }\n}\n".to_vec(),
    );
    let g_ov = JavaGraphBuilder::build_full_from_map(&ov_srcs).unwrap().into_graph();
    assert!(
        !g_ov.edges.iter().any(|e| e.src.contains("Ov.bad#method") && e.relation == RelationKind::Calls),
        "J-B-R05: unrelated interfaces I1.ping() and I2.ping() must NOT be deduplicated"
    );
    assert!(g_ov.unresolved_references.iter().any(|u| {
        u.file == "Ov.java"
            && u.raw_target == "ping"
            && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
    }));
    assert!(
        g_ov.edges.iter().any(|e| {
            e.src.contains("Ov.ok#method")
                && e.dst.contains("Ov.D.ping#method")
                && e.relation == RelationKind::Calls
        }),
        "J-B-R05: concrete D.ping() overrides both I1.ping() and I2.ping()"
    );

    // 2. Cross-package protected accessibility (JLS 6.6.2)
    let mut pr_srcs = BTreeMap::new();
    pr_srcs.insert(
        "p1/Base.java".to_string(),
        b"package p1;\npublic class Base {\n  protected Base() {}\n  protected void prot() {}\n}\n".to_vec(),
    );
    pr_srcs.insert(
        "p2/OtherSub.java".to_string(),
        b"package p2;\nimport p1.Base;\npublic class OtherSub extends Base {}\n".to_vec(),
    );
    pr_srcs.insert(
        "p2/Sub.java".to_string(),
        b"package p2;\nimport p1.Base;\npublic class Sub extends Base {\n  public Sub() { super(); }\n  public void testAllowed(Sub s) {\n    prot();\n    this.prot();\n    super.prot();\n    s.prot();\n  }\n  public void testDenied(Base b, OtherSub os) {\n    b.prot();\n    os.prot();\n    new Base();\n  }\n}\n".to_vec(),
    );
    let g_pr = JavaGraphBuilder::build_full_from_map(&pr_srcs).unwrap().into_graph();
    let allowed_calls = g_pr
        .edges
        .iter()
        .filter(|e| {
            e.src.contains("Sub.testAllowed#method")
                && e.dst.contains("Base.prot#method")
                && e.relation == RelationKind::Calls
        })
        .count();
    assert_eq!(allowed_calls, 4, "all 4 allowed JLS 6.6.2 protected calls must resolve");
    assert!(
        !g_pr.edges.iter().any(|e| {
            e.src.contains("Sub.testDenied#method") && e.relation == RelationKind::Calls
        }),
        "J-B-R05: b.prot(), os.prot(), and cross-package new Base() must all fail closed"
    );
}

#[test]
fn p2b2_jb_r06_primitive_array_conversion_controls() {
    // 1. Exact frozen ArrayCase counterexample: pick(new int[1]) -> pick(int[]...) (params:(int[][])), NEVER pick(Object[])
    let mut srcs = BTreeMap::new();
    srcs.insert(
        "ArrayCase.java".to_string(),
        b"class ArrayCase {\n  void pick(Object[] xs) {}\n  void pick(int[]... xs) {}\n  void run() { pick(new int[1]); }\n}\n".to_vec(),
    );
    let g = JavaGraphBuilder::build_full_from_map(&srcs).unwrap().into_graph();
    let calls: Vec<_> = g
        .edges
        .iter()
        .filter(|e| e.src.contains("ArrayCase.run#method") && e.relation == RelationKind::Calls)
        .collect();
    assert_eq!(calls.len(), 1, "ArrayCase.run() must emit exactly 1 Calls edge");
    assert!(
        calls[0].dst.contains("ArrayCase.pick#method#"),
        "must call ArrayCase.pick"
    );
    let pick_varargs_key = g
        .nodes
        .iter()
        .find(|(k, n)| k.contains("ArrayCase.pick#method") && n.start_line == 3)
        .map(|(k, _)| k.clone())
        .unwrap();
    assert_eq!(
        calls[0].dst, pick_varargs_key,
        "R06: pick(new int[1]) must resolve to pick(int[]...) ([[I)V, NEVER pick(Object[])"
    );

    // 2. Multidimensional primitive arrays & Serializable[] vs Serializable(0-D)
    let mut multi_srcs = BTreeMap::new();
    multi_srcs.insert(
        "MultiPrim.java".to_string(),
        b"class MultiPrim {\n  void m1(Object[] xs) {}\n  void m1(int[][]... xs) {}\n  void m2(Object[][] xs) {}\n  void m2(int[][]... xs) {}\n  void m3(java.io.Serializable[] xs) {}\n  void m3(int[]... xs) {}\n  void m4(java.io.Serializable xs) {}\n  void m4(int[]... xs) {}\n  void run() {\n    m1(new int[1][1]);\n    m2(new int[1][1]);\n    m3(new int[1]);\n    m4(new int[1]);\n  }\n}\n".to_vec(),
    );
    let gm = JavaGraphBuilder::build_full_from_map(&multi_srcs).unwrap().into_graph();
    // m1: int[][] -> Object[] (src.dims > dst.dims) stays Potentially blocker -> no false Calls
    assert!(!gm.edges.iter().any(|e| {
        e.src.contains("MultiPrim.run#method") && e.dst.contains("MultiPrim.m1#method") && e.relation == RelationKind::Calls
    }));
    // m2: int[][] -> Object[][] is Inapplicable -> resolves to m2(int[][]...) (line 5)
    let m2_var_key = gm
        .nodes
        .iter()
        .find(|(k, n)| k.contains("MultiPrim.m2#method") && n.start_line == 5)
        .map(|(k, _)| k.clone())
        .unwrap();
    assert!(gm.edges.iter().any(|e| {
        e.src.contains("MultiPrim.run#method") && e.dst == m2_var_key && e.relation == RelationKind::Calls
    }));
    // m3: int[] -> Serializable[] is Inapplicable -> resolves to m3(int[]...) (line 7)
    let m3_var_key = gm
        .nodes
        .iter()
        .find(|(k, n)| k.contains("MultiPrim.m3#method") && n.start_line == 7)
        .map(|(k, _)| k.clone())
        .unwrap();
    assert!(gm.edges.iter().any(|e| {
        e.src.contains("MultiPrim.run#method") && e.dst == m3_var_key && e.relation == RelationKind::Calls
    }));
    // m4: int[] -> Serializable (0-D) remains Potentially blocker -> fails closed
    assert!(!gm.edges.iter().any(|e| {
        e.src.contains("MultiPrim.run#method") && e.dst.contains("MultiPrim.m4#method") && e.relation == RelationKind::Calls
    }));
}

#[test]
fn p2b2_jb_r07_provider_identity_two_module_and_incremental_controls() {
    // 1. Exact frozen two-module duplicate-FQN control
    let mut srcs = BTreeMap::new();
    srcs.insert(
        "mod-a/src/main/java/p/Service.java".to_string(),
        b"package p;\npublic class Service { public static void pick(long x) {} }\n".to_vec(),
    );
    srcs.insert(
        "mod-a/src/main/java/p/Consumer.java".to_string(),
        b"package p;\npublic class Consumer { void run() { Service.pick(1); } }\n".to_vec(),
    );
    srcs.insert(
        "mod-a/src/main/java/q/CrossConsumer.java".to_string(),
        b"package q;\nimport p.Service;\npublic class CrossConsumer { void run() { Service.pick(1); } }\n".to_vec(),
    );
    srcs.insert(
        "mod-b/src/main/java/p/Service.java".to_string(),
        b"package p;\npublic class Service { public static void pick(int x) {} }\n".to_vec(),
    );
    let g = JavaGraphBuilder::build_full_from_map(&srcs).unwrap().into_graph();
    assert!(
        g.edges.iter().any(|e| {
            e.src.contains("mod-a/src/main/java/p/Consumer.java::Consumer.run#method")
                && e.dst.starts_with("mod-a/src/main/java/p/Service.java::Service.pick#method#")
                && e.relation == RelationKind::Calls
        }),
        "R07: mod-a Consumer must resolve Service.pick(1) to mod-a p.Service.pick(long)"
    );
    assert!(
        !g.edges.iter().any(|e| e.dst.starts_with("mod-b/")),
        "R07: unlinked mod-b callable must NEVER enter mod-a candidate set"
    );

    // 2. Provider-context hierarchy traversal control (Mod A Sub extends Base; Mod B Sub extends Other; Mod A q.App has no import for Base)
    let mut h_srcs = BTreeMap::new();
    h_srcs.insert(
        "mod-a/src/main/java/b/Base.java".to_string(),
        b"package b;\npublic class Base { public void ping() {} }\n".to_vec(),
    );
    h_srcs.insert(
        "mod-a/src/main/java/p/Sub.java".to_string(),
        b"package p;\nimport b.Base;\npublic class Sub extends Base {}\n".to_vec(),
    );
    h_srcs.insert(
        "mod-a/src/main/java/q/App.java".to_string(),
        b"package q;\nimport p.Sub;\npublic class App { void run(Sub s) { s.ping(); } }\n".to_vec(),
    );
    h_srcs.insert(
        "mod-b/src/main/java/p/Sub.java".to_string(),
        b"package p;\npublic class Sub extends MissingOther {}\n".to_vec(),
    );
    let gh = JavaGraphBuilder::build_full_from_map(&h_srcs).unwrap().into_graph();
    assert!(
        gh.edges.iter().any(|e| {
            e.src.contains("App.run#method")
                && e.dst.starts_with("mod-a/src/main/java/b/Base.java::Base.ping#method")
                && e.relation == RelationKind::Calls
        }),
        "R07: hierarchy traversal must use resolved mod-a p.Sub provider context, not consumer or mod-b"
    );

    // 3. Incremental duplicate-FQN add/remove controls
    let mut base_srcs = BTreeMap::new();
    base_srcs.insert(
        "mod-a/src/main/java/p/Service.java".to_string(),
        b"package p;\npublic class Service { public static void pick(long x) {} }\n".to_vec(),
    );
    base_srcs.insert(
        "mod-a/src/main/java/p/Consumer.java".to_string(),
        b"package p;\npublic class Consumer { void run() { Service.pick(1); } }\n".to_vec(),
    );
    base_srcs.insert(
        "mod-a/src/main/java/q/CrossConsumer.java".to_string(),
        b"package q;\nimport p.Service;\npublic class CrossConsumer { void run() { Service.pick(1); } }\n".to_vec(),
    );
    let mut inc = JavaGraphBuilder::build_full_from_map(&base_srcs).unwrap();

    // Step A: add unlinked mod-b p.Service -> mod-a consumers keep resolving cleanly
    let mod_b_svc = b"package p;\npublic class Service { public static void pick(int x) {} }\n".to_vec();
    let mut upd_b = BTreeMap::new();
    upd_b.insert("mod-b/src/main/java/p/Service.java".to_string(), mod_b_svc.clone());
    inc.apply_changes(&upd_b, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
    let mut cold_b = base_srcs.clone();
    cold_b.insert("mod-b/src/main/java/p/Service.java".to_string(), mod_b_svc);
    assert_eq!(inc.graph(), JavaGraphBuilder::build_full_from_map(&cold_b).unwrap().graph());

    // Step B: add same-module duplicate mod-a ServiceDup -> BOTH same-pkg and cross-pkg consumers invalidate to AmbiguousTarget
    let dup_a = b"package p;\npublic class Service { public static void pick(int x) {} }\n".to_vec();
    let mut upd_dup = BTreeMap::new();
    upd_dup.insert("mod-a/src/main/java/p/ServiceDup.java".to_string(), dup_a.clone());
    let rep_dup = inc.apply_changes(&upd_dup, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
    assert!(rep_dup.reresolved_files.contains("mod-a/src/main/java/p/Consumer.java"));
    assert!(rep_dup.reresolved_files.contains("mod-a/src/main/java/q/CrossConsumer.java"));
    let mut cold_dup = cold_b.clone();
    cold_dup.insert("mod-a/src/main/java/p/ServiceDup.java".to_string(), dup_a);
    assert_eq!(inc.graph(), JavaGraphBuilder::build_full_from_map(&cold_dup).unwrap().graph());
    assert!(!inc.graph().edges.iter().any(|e| {
        (e.src.contains("Consumer.run#method") || e.src.contains("CrossConsumer.run#method"))
            && e.relation == RelationKind::Calls
    }));

    // Step C: remove mod-a ServiceDup -> BOTH consumers restore Calls to mod-a p.Service.pick(long)
    let mut rem = BTreeSet::new();
    rem.insert("mod-a/src/main/java/p/ServiceDup.java".to_string());
    let rep_rem = inc.apply_changes(&BTreeMap::new(), &rem, &BTreeMap::new(), &BTreeSet::new()).unwrap();
    assert!(rep_rem.reresolved_files.contains("mod-a/src/main/java/p/Consumer.java"));
    assert!(rep_rem.reresolved_files.contains("mod-a/src/main/java/q/CrossConsumer.java"));
    assert_eq!(inc.graph(), JavaGraphBuilder::build_full_from_map(&cold_b).unwrap().graph());
    assert!(inc.graph().edges.iter().any(|e| {
        e.src.contains("CrossConsumer.run#method")
            && e.dst.starts_with("mod-a/src/main/java/p/Service.java::Service.pick#method")
            && e.relation == RelationKind::Calls
    }));
}

#[test]
fn p2b2_jb_r08_inherited_static_candidate_completeness_controls() {
    // 1. Exact frozen StaticCase: Child.pick(1) -> Parent.pick(int), NEVER Child.pick(long)
    let mut srcs = BTreeMap::new();
    srcs.insert(
        "StaticCase.java".to_string(),
        b"class Parent {\n  static void pick(int n) {}\n  static void hide(int n) {}\n}\nclass Child extends Parent {\n  static void pick(long n) {}\n  static void hide(int n) {}\n}\nclass ChildExt extends ExternalUnknown {\n  static void pick(long n) {}\n}\nclass StaticCase {\n  void run() {\n    Child.pick(1);\n    Child.hide(1);\n    ChildExt.pick(1);\n  }\n}\n".to_vec(),
    );
    let g = JavaGraphBuilder::build_full_from_map(&srcs).unwrap().into_graph();
    assert!(
        g.edges.iter().any(|e| {
            e.src.contains("StaticCase.run#method")
                && e.dst.contains("Parent.pick#method")
                && e.relation == RelationKind::Calls
        }),
        "R08: Child.pick(1) must resolve to inherited Parent.pick(int)"
    );
    assert!(
        !g.edges.iter().any(|e| {
            e.src.contains("StaticCase.run#method")
                && e.dst.contains("Child.pick#method")
                && e.relation == RelationKind::Calls
        }),
        "R08: Child.pick(1) must NEVER select Child.pick(long)"
    );
    assert!(
        g.edges.iter().any(|e| {
            e.src.contains("StaticCase.run#method")
                && e.dst.contains("Child.hide#method")
                && e.relation == RelationKind::Calls
        }),
        "R08: same-signature Child.hide(int) hides Parent.hide(int)"
    );
    assert!(
        !g.edges.iter().any(|e| {
            e.src.contains("StaticCase.run#method")
                && e.dst.contains("ChildExt.pick#method")
                && e.relation == RelationKind::Calls
        }),
        "R08: incomplete superclass on ChildExt must fail closed (never select ChildExt.pick(long))"
    );

    // 2. Inherited static-import completeness (single-static & wildcard-static)
    let mut imp_srcs = BTreeMap::new();
    imp_srcs.insert(
        "p/Parent.java".to_string(),
        b"package p; public class Parent { public static void pick(int n) {} }\n".to_vec(),
    );
    imp_srcs.insert(
        "p/Child.java".to_string(),
        b"package p; public class Child extends Parent { public static void pick(long n) {} }\n".to_vec(),
    );
    imp_srcs.insert(
        "p/ChildExt.java".to_string(),
        b"package p; public class ChildExt extends ExternalUnknown { public static void pick(long n) {} }\n".to_vec(),
    );
    imp_srcs.insert(
        "u/UseSingle.java".to_string(),
        b"package u; import static p.Child.pick; public class UseSingle { void run() { pick(1); } }\n".to_vec(),
    );
    imp_srcs.insert(
        "u/UseWild.java".to_string(),
        b"package u; import static p.Child.*; public class UseWild { void run() { pick(1); } }\n".to_vec(),
    );
    imp_srcs.insert(
        "u/UseInc.java".to_string(),
        b"package u; import static p.ChildExt.pick; public class UseInc { void run() { pick(1); } }\n".to_vec(),
    );
    let gi = JavaGraphBuilder::build_full_from_map(&imp_srcs).unwrap().into_graph();
    assert!(
        gi.edges.iter().any(|e| {
            e.src.contains("UseSingle.run#method")
                && e.dst.contains("Parent.pick#method")
                && e.relation == RelationKind::Calls
        }),
        "R08: import static p.Child.pick; must discover inherited Parent.pick(int)"
    );
    assert!(
        gi.edges.iter().any(|e| {
            e.src.contains("UseWild.run#method")
                && e.dst.contains("Parent.pick#method")
                && e.relation == RelationKind::Calls
        }),
        "R08: import static p.Child.*; must discover inherited Parent.pick(int)"
    );
    assert!(
        !gi.edges.iter().any(|e| {
            e.src.contains("UseInc.run#method") && e.relation == RelationKind::Calls
        }),
        "R08: static import on ChildExt with incomplete superclass must fail closed"
    );
}

#[test]
fn p2b2_jb_r08_static_inheritance_eligibility_controls() {
    // R08-E1: Exact frozen control — package-private p.Parent.pick(int) is accessible to p.Use
    // but NOT inherited by q.Child; Child.pick(1) must resolve to q.Child.pick(long), NEVER Parent.pick(int).
    let mut e1_srcs = BTreeMap::new();
    e1_srcs.insert(
        "p/Parent.java".to_string(),
        b"package p;\npublic class Parent {\n    static void pick(int x) {}\n}\n".to_vec(),
    );
    e1_srcs.insert(
        "q/Child.java".to_string(),
        b"package q;\npublic class Child extends p.Parent {\n    public static void pick(long x) {}\n}\n".to_vec(),
    );
    e1_srcs.insert(
        "p/Use.java".to_string(),
        b"package p;\nimport q.Child;\npublic class Use {\n    void run() {\n        Child.pick(1);\n    }\n}\n".to_vec(),
    );
    e1_srcs.insert(
        "p/UseDirect.java".to_string(),
        b"package p;\npublic class UseDirect {\n    void run() {\n        Parent.pick(1);\n    }\n}\n".to_vec(),
    );
    let g_e1 = JavaGraphBuilder::build_full_from_map(&e1_srcs).unwrap().into_graph();
    assert!(
        g_e1.edges.iter().any(|e| {
            e.src.contains("p/Use.java::Use.run#method")
                && e.dst.starts_with("q/Child.java::Child.pick#method")
                && e.relation == RelationKind::Calls
        }),
        "R08-E1: Child.pick(1) must resolve to q/Child.java::Child.pick(long)"
    );
    assert!(
        !g_e1.edges.iter().any(|e| {
            e.src.contains("p/Use.java::Use.run#method")
                && e.dst.contains("Parent.pick#method")
                && e.relation == RelationKind::Calls
        }),
        "R08-E1: p.Use Child.pick(1) must NEVER emit Calls to non-inherited p.Parent.pick(int)"
    );
    assert!(
        g_e1.edges.iter().any(|e| {
            e.src.contains("p/UseDirect.java::UseDirect.run#method")
                && e.dst.starts_with("p/Parent.java::Parent.pick#method")
                && e.relation == RelationKind::Calls
        }),
        "R08-E1 positive: direct Parent.pick(1) from p.UseDirect still resolves to p.Parent.pick(int)"
    );

    // R08-E2: Transitive broken package-private chain: p.GrandChild extends q.Child extends p.Parent
    // Implicit lexical, this.pick(1), and GrandChild.pick(1) must all resolve to q.Child.pick(long).
    let mut e2_srcs = BTreeMap::new();
    e2_srcs.insert(
        "p/Parent.java".to_string(),
        b"package p;\npublic class Parent {\n    static void pick(int x) {}\n}\n".to_vec(),
    );
    e2_srcs.insert(
        "q/Child.java".to_string(),
        b"package q;\npublic class Child extends p.Parent {\n    public static void pick(long x) {}\n}\n".to_vec(),
    );
    e2_srcs.insert(
        "p/GrandChild.java".to_string(),
        b"package p;\nimport q.Child;\npublic class GrandChild extends Child {\n    void run() {\n        pick(1);\n        this.pick(1);\n        GrandChild.pick(1);\n    }\n}\n".to_vec(),
    );
    let g_e2 = JavaGraphBuilder::build_full_from_map(&e2_srcs).unwrap().into_graph();
    let e2_child_calls = g_e2
        .edges
        .iter()
        .filter(|e| {
            e.src.contains("p/GrandChild.java::GrandChild.run#method")
                && e.dst.starts_with("q/Child.java::Child.pick#method")
                && e.relation == RelationKind::Calls
        })
        .count();
    assert_eq!(
        e2_child_calls, 3,
        "R08-E2: all 3 calls in GrandChild.run() must resolve to q/Child.java::Child.pick(long)"
    );
    assert!(
        !g_e2.edges.iter().any(|e| {
            e.src.contains("p/GrandChild.java::GrandChild.run#method")
                && e.dst.contains("Parent.pick#method")
                && e.relation == RelationKind::Calls
        }),
        "R08-E2: broken package-private chain must NEVER inherit p.Parent.pick(int)"
    );

    // R08-E3: Single-static and wildcard-static imports of q.Child from package p
    let mut e3_srcs = BTreeMap::new();
    e3_srcs.insert(
        "p/Parent.java".to_string(),
        b"package p;\npublic class Parent {\n    static void pick(int x) {}\n}\n".to_vec(),
    );
    e3_srcs.insert(
        "q/Child.java".to_string(),
        b"package q;\npublic class Child extends p.Parent {\n    public static void pick(long x) {}\n}\n".to_vec(),
    );
    e3_srcs.insert(
        "p/UseSingle.java".to_string(),
        b"package p;\nimport static q.Child.pick;\npublic class UseSingle {\n    void run() {\n        pick(1);\n    }\n}\n".to_vec(),
    );
    e3_srcs.insert(
        "p/UseWild.java".to_string(),
        b"package p;\nimport static q.Child.*;\npublic class UseWild {\n    void run() {\n        pick(1);\n    }\n}\n".to_vec(),
    );
    let g_e3 = JavaGraphBuilder::build_full_from_map(&e3_srcs).unwrap().into_graph();
    for caller in ["p/UseSingle.java::UseSingle.run#method", "p/UseWild.java::UseWild.run#method"] {
        assert!(
            g_e3.edges.iter().any(|e| {
                e.src.contains(caller)
                    && e.dst.starts_with("q/Child.java::Child.pick#method")
                    && e.relation == RelationKind::Calls
            }),
            "R08-E3: {caller} must resolve to q/Child.java::Child.pick(long)"
        );
        assert!(
            !g_e3.edges.iter().any(|e| {
                e.src.contains(caller)
                    && e.dst.contains("Parent.pick#method")
                    && e.relation == RelationKind::Calls
            }),
            "R08-E3: {caller} must NEVER resolve to non-inherited p.Parent.pick(int)"
        );
    }

    // R08-E4: Private static non-inheritance in sibling nested class within same top-level Outer
    let mut e4_srcs = BTreeMap::new();
    e4_srcs.insert(
        "Outer.java".to_string(),
        b"public class Outer {\n    static class Parent {\n        private static void pick(int x) {}\n    }\n    static class Child extends Parent {\n        static void pick(long x) {}\n        void run() {\n            pick(1);\n            this.pick(1);\n            Child.pick(1);\n        }\n    }\n}\n".to_vec(),
    );
    let g_e4 = JavaGraphBuilder::build_full_from_map(&e4_srcs).unwrap().into_graph();
    assert!(
        g_e4.edges.iter().any(|e| {
            e.src.contains("Outer.Child.run#method")
                && e.dst.contains("Outer.Child.pick#method")
                && e.relation == RelationKind::Calls
        }),
        "R08-E4: Outer.Child.run() must resolve to Outer.Child.pick(long)"
    );
    assert!(
        !g_e4.edges.iter().any(|e| {
            e.src.contains("Outer.Child.run#method")
                && e.dst.contains("Outer.Parent.pick#method")
                && e.relation == RelationKind::Calls
        }),
        "R08-E4: Outer.Child must NEVER inherit private Outer.Parent.pick(int)"
    );

    // R08-E5: Protected static inherited cross-package: accessible in package p, inaccessible in package r
    let mut e5_srcs = BTreeMap::new();
    e5_srcs.insert(
        "p/Parent.java".to_string(),
        b"package p;\npublic class Parent {\n    protected static void pick(int x) {}\n}\n".to_vec(),
    );
    e5_srcs.insert(
        "q/Child.java".to_string(),
        b"package q;\npublic class Child extends p.Parent {\n    public static void pick(long x) {}\n}\n".to_vec(),
    );
    e5_srcs.insert(
        "p/Use.java".to_string(),
        b"package p;\nimport q.Child;\npublic class Use {\n    void run() {\n        Child.pick(1);\n    }\n}\n".to_vec(),
    );
    e5_srcs.insert(
        "r/Other.java".to_string(),
        b"package r;\nimport q.Child;\npublic class Other {\n    void run() {\n        Child.pick(1);\n    }\n}\n".to_vec(),
    );
    let g_e5 = JavaGraphBuilder::build_full_from_map(&e5_srcs).unwrap().into_graph();
    assert!(
        g_e5.edges.iter().any(|e| {
            e.src.contains("p/Use.java::Use.run#method")
                && e.dst.starts_with("p/Parent.java::Parent.pick#method")
                && e.relation == RelationKind::Calls
        }),
        "R08-E5: protected Parent.pick(int) is inherited by q.Child and accessible to p.Use"
    );
    assert!(
        g_e5.edges.iter().any(|e| {
            e.src.contains("r/Other.java::Other.run#method")
                && e.dst.starts_with("q/Child.java::Child.pick#method")
                && e.relation == RelationKind::Calls
        }),
        "R08-E5: r.Other cannot access protected p.Parent.pick(int), so it resolves to q.Child.pick(long)"
    );

    // R08-E6: Incremental visibility transition (p/Parent.java package-private -> public)
    let mut e6_v1 = BTreeMap::new();
    e6_v1.insert(
        "p/Parent.java".to_string(),
        b"package p;\npublic class Parent {\n    static void pick(int x) {}\n}\n".to_vec(),
    );
    e6_v1.insert(
        "q/Child.java".to_string(),
        b"package q;\npublic class Child extends p.Parent {\n    public static void pick(long x) {}\n}\n".to_vec(),
    );
    e6_v1.insert(
        "p/Use.java".to_string(),
        b"package p;\nimport q.Child;\npublic class Use {\n    void run() {\n        Child.pick(1);\n    }\n}\n".to_vec(),
    );
    let mut inc = JavaGraphBuilder::build_full_from_map(&e6_v1).unwrap();
    let public_parent =
        b"package p;\npublic class Parent {\n    public static void pick(int x) {}\n}\n".to_vec();
    let mut upd = BTreeMap::new();
    upd.insert("p/Parent.java".to_string(), public_parent.clone());
    let rep = inc
        .apply_changes(&upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert!(
        rep.reresolved_files.contains("p/Use.java"),
        "R08-E6: p/Use.java must depend on p/Parent.java and re-resolve on visibility change"
    );
    let mut e6_v2 = e6_v1;
    e6_v2.insert("p/Parent.java".to_string(), public_parent);
    let cold = JavaGraphBuilder::build_full_from_map(&e6_v2).unwrap();
    assert_eq!(inc.graph(), cold.graph());
    assert!(
        inc.graph().edges.iter().any(|e| {
            e.src.contains("p/Use.java::Use.run#method")
                && e.dst.starts_with("p/Parent.java::Parent.pick#method")
                && e.relation == RelationKind::Calls
        }),
        "R08-E6: public Parent.pick(int) becomes inherited by q.Child and wins Child.pick(1)"
    );
}
