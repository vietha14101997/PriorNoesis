#![cfg(feature = "lang-java")]

use jev_graph::ast_v2::{compute_java_ast_v2, JavaAstContext};
use jev_graph::java_lang::{extract_java_file, JavaParseStatus};
use jev_graph::{
    descriptor_for, IrIdentityStability, LanguageId, LanguageSupportStatus, UnifiedSymbolResolver,
};
use jev_symbol::{AnchorResolver, AnchorState, AnchorVerifyInput, ResolveError, SymbolKey, SymbolResolver};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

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
            for exp in expected_syms {
                let ckey = exp["canonical_key"].as_str().unwrap();
                let rel = ckey.split("::").next().unwrap();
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
fn p2b2_ja_registry_stays_pending_during_checkpoint_ja() {
    let desc = descriptor_for(LanguageId::Java);
    assert_eq!(
        desc.support_status,
        LanguageSupportStatus::GrammarRegisteredAdapterPending
    );
    assert!(!desc.is_active_implemented());
    assert_eq!(desc.grammar_epoch, None);
    assert_eq!(UnifiedSymbolResolver::expected_ast_v2_lang_for_path("App.java"), None);
}
