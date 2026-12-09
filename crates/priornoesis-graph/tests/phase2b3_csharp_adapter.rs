#![cfg(feature = "lang-csharp")]

use priornoesis_graph::csharp_lang::{
    extract_csharp_file, CSharpParseStatus, CsPassMode, CsTypeDeclConflict,
    CsTypeIdentityConfidence, CsTypeKind, CsVisibility,
};
use priornoesis_graph::ir::IrIdentityStability;
use priornoesis_graph::lang_registry::{descriptor_for, LanguageId, LanguageSupportStatus};
use priornoesis_graph::UnifiedSymbolResolver;
use priornoesis_symbol::{
    AnchorResolver, AnchorState, AnchorVerifyInput, Fingerprint, SymbolKey, SymbolResolver,
};
use std::collections::BTreeMap;
use std::path::PathBuf;

fn fixture_bytes(name: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/phase2b3_csa")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("failed to read fixture {}: {e}", p.display()))
}

fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let out = std::process::Command::new("shasum")
        .arg("-a")
        .arg("256")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write as _;
            child.stdin.as_mut().unwrap().write_all(bytes)?;
            child.wait_with_output()
        });
    if let Ok(o) = out {
        if o.status.success() {
            let s = String::from_utf8_lossy(&o.stdout);
            if let Some(hex_part) = s.split_whitespace().next() {
                return hex_part.to_string();
            }
        }
    }
    let mut s = String::new();
    let _ = write!(&mut s, "len:{}", bytes.len());
    s
}

#[test]
fn p2b3_csa_frozen_fixture_digests_and_inventory_match() {
    let expected_digests = BTreeMap::from([
        (
            "NamespacesAndTypes.cs",
            "73cfc08612f17755f6b1ba21b432655f10de3cb6fc5ba8d3aa6b42ae7b190416",
        ),
        (
            "BlockNamespaces.cs",
            "e535b64536dda4addea23ebddb0298be802c3a11743ac49f464f7a5951846d82",
        ),
        (
            "SignaturesAndCollisions.cs",
            "764f611a968348b8fd49356e4c63433e160a5b36e69a54f38750bc9065a5942a",
        ),
        (
            "ExplicitInterfacesAndBarriers.cs",
            "073e9b63a5b779b149e8d6b06a8df206adc1405b94a37164a41fa139aad2c4ef",
        ),
        (
            "TopLevel.cs",
            "33ac36b2b90f7217f5e962110dec7390d3d111ec921daf282da0a4d59c9dbfa3",
        ),
    ]);

    for (name, exp_sha) in expected_digests {
        let bytes = fixture_bytes(name);
        assert_eq!(sha256_hex(&bytes), exp_sha, "frozen fixture digest mismatch for {name}");
        let ext = extract_csharp_file(name, &bytes);
        assert_eq!(ext.parse_status, CSharpParseStatus::Ok, "{name} must parse cleanly");
        assert!(!ext.symbols.is_empty(), "{name} must extract symbols");
    }
}

#[test]
fn p2b3_csa_namespaces_and_generic_arity_and_binder_renaming() {
    let ns_bytes = fixture_bytes("NamespacesAndTypes.cs");
    let ext = extract_csharp_file("NamespacesAndTypes.cs", &ns_bytes);
    let keys: Vec<String> = ext.symbols.iter().map(|s| s.key.to_canonical_string()).collect();
    assert!(keys.contains(&"NamespacesAndTypes.cs::Acme.Core.IRepo#interface".to_string()));
    assert!(keys.contains(&"NamespacesAndTypes.cs::Acme.Core.Box#class".to_string()));
    assert!(keys.contains(&"NamespacesAndTypes.cs::Acme.Core.Box`1#class".to_string()));
    assert!(keys.contains(&"NamespacesAndTypes.cs::Acme.Core.Box`1.Inner`1#class".to_string()));
    assert!(keys.contains(&"NamespacesAndTypes.cs::Acme.Core.Box`2#class".to_string()));
    assert!(keys.contains(&"NamespacesAndTypes.cs::Acme.Core.Vec2#struct".to_string()));
    assert!(keys.contains(&"NamespacesAndTypes.cs::Acme.Core.Status#enum".to_string()));
    assert!(keys.contains(&"NamespacesAndTypes.cs::Acme.Core.Point#record".to_string()));
    assert!(keys.contains(&"NamespacesAndTypes.cs::Acme.Core.Metric#record".to_string()));
    assert!(keys.contains(&"NamespacesAndTypes.cs::Acme.Core.Notify#delegate".to_string()));

    let blk_bytes = fixture_bytes("BlockNamespaces.cs");
    let bext = extract_csharp_file("BlockNamespaces.cs", &blk_bytes);
    let bkeys: Vec<String> = bext.symbols.iter().map(|s| s.key.to_canonical_string()).collect();
    assert!(bkeys.contains(&"BlockNamespaces.cs::OuterNs.InnerNs.Widget#class".to_string()));
    assert!(bkeys.contains(&"BlockNamespaces.cs::SecondNs.Tag#struct".to_string()));
    assert!(bkeys.contains(&"BlockNamespaces.cs::GlobalWidget#class".to_string()));
    let gw = bext.symbols.iter().find(|s| s.name == "GlobalWidget").unwrap();
    assert_eq!(gw.namespace_name, None);

    // Generic binder renaming invariance (Box<T>.Map<U> == Box<A>.Map<B>)
    let g1 = extract_csharp_file(
        "G.cs",
        b"namespace N; public class Box<T> { public void Map<U>(T first, U second) {} }\n",
    );
    let g2 = extract_csharp_file(
        "G.cs",
        b"namespace N; public class Box<A> { public void Map<B>(A alpha, B beta) {} }\n",
    );
    let m1 = g1.symbols.iter().find(|s| s.name == "Map").unwrap();
    let m2 = g2.symbols.iter().find(|s| s.name == "Map").unwrap();
    assert_eq!(m1.key, m2.key);
    assert_eq!(m1.identity_stability, IrIdentityStability::DurableCanonical);
}

#[test]
fn p2b3_csa_overload_addition_and_params_array_equivalence() {
    let v1 = b"namespace P;\npublic class Calc {\n  public int Add(int a) => a;\n}\n";
    let v2 = b"namespace P;\npublic class Calc {\n  // added comment\n  public int Add(int a) => a;\n  public int Add(int a, int b) => a + b;\n}\n";
    let e1 = extract_csharp_file("Calc.cs", v1);
    let e2 = extract_csharp_file("Calc.cs", v2);
    let a1 = e1.symbols.iter().find(|s| s.name == "Add").unwrap();
    let a2 = e2
        .symbols
        .iter()
        .find(|s| s.name == "Add" && s.callable.as_ref().unwrap().params.len() == 1)
        .unwrap();
    assert_eq!(a1.key, a2.key);
    assert_eq!(a1.fingerprint, a2.fingerprint);

    let sigs_ext = extract_csharp_file("SignaturesAndCollisions.cs", &fixture_bytes("SignaturesAndCollisions.cs"));
    let grid = sigs_ext.symbols.iter().find(|s| s.name == "Grid").unwrap();
    let jagged = sigs_ext.symbols.iter().find(|s| s.name == "Jagged").unwrap();
    assert!(grid.callable.as_ref().unwrap().normalized_full_sig.contains("int[,]"));
    assert!(jagged.callable.as_ref().unwrap().normalized_full_sig.contains("int[][]"));
    assert_ne!(grid.key, jagged.key);

    let c_overloads: Vec<_> = sigs_ext
        .symbols
        .iter()
        .filter(|s| s.name == "Compute")
        .collect();
    assert_eq!(c_overloads.len(), 2);
    assert_ne!(c_overloads[0].key, c_overloads[1].key);
    assert_eq!(c_overloads[0].identity_stability, IrIdentityStability::DurableCanonical);
    assert_eq!(c_overloads[1].identity_stability, IrIdentityStability::DurableCanonical);
}

#[test]
fn p2b3_csa_semantic_collisions_ref_dynamic_nullable_and_aliases() {
    let bytes = fixture_bytes("SignaturesAndCollisions.cs");
    let ext = extract_csharp_file("SignaturesAndCollisions.cs", &bytes);
    let resolver = UnifiedSymbolResolver::new();

    let assert_all_ordinal = |container: &str, name: &str, expected_count: usize| {
        let items: Vec<_> = ext
            .symbols
            .iter()
            .filter(|s| s.container.as_deref() == Some(container) && s.name == name)
            .collect();
        assert_eq!(items.len(), expected_count, "unexpected count for {container}.{name}");
        for item in &items {
            assert_eq!(
                item.identity_stability,
                IrIdentityStability::SnapshotOrdinalOnly,
                "{container}.{name} must downgrade to SnapshotOrdinalOnly"
            );
            assert!(item.key.has_ordinal_discriminator());
            assert!(resolver.build_anchor_from_bytes("SignaturesAndCollisions.cs", &bytes, Some(&item.key.to_canonical_string())).is_err());
        }
    };

    let assert_all_durable = |container: &str, name: &str, expected_count: usize| {
        let items: Vec<_> = ext
            .symbols
            .iter()
            .filter(|s| s.container.as_deref() == Some(container) && s.name == name)
            .collect();
        assert_eq!(items.len(), expected_count, "unexpected count for {container}.{name}");
        for item in &items {
            assert_eq!(
                item.identity_stability,
                IrIdentityStability::DurableCanonical,
                "{container}.{name} must remain DurableCanonical"
            );
            assert!(!item.key.has_ordinal_discriminator());
        }
    };

    assert_all_ordinal("Acme.Sigs.AliasHost", "Prim", 2);
    assert_all_durable("Acme.Sigs.AliasDistinctHost", "Prim", 2);
    assert_all_durable("Acme.Sigs.NullableHost", "Val", 2);
    assert_all_ordinal("Acme.Sigs.NullableRefCollision", "Ref", 2);
    assert_all_ordinal("Acme.Sigs.DynamicCollision", "Dyn", 2);
    assert_all_durable("Acme.Sigs.RefModeValid", "M", 2);
    assert_all_ordinal("Acme.Sigs.RefModeCollision", "M", 2);
    assert_all_ordinal("Acme.Sigs.RefInCollision", "M", 2);
    assert_all_ordinal("Acme.Sigs.GenericBinderCollision`1", "Dup", 2);

    // Tuple element names stripped from canonical signature identity
    let t1 = extract_csharp_file("T.cs", b"public class T { public void F((int a, string b) x) {} }\n");
    let t2 = extract_csharp_file("T.cs", b"public class T { public void F((int y, string z) x) {} }\n");
    assert_eq!(
        t1.symbols.iter().find(|s| s.name == "F").unwrap().key,
        t2.symbols.iter().find(|s| s.name == "F").unwrap().key
    );

    // Unresolved Foo vs Foo? conservatively collides
    let u_ext = extract_csharp_file(
        "U.cs",
        b"public class U { public void F(Foo x) {} public void F(Foo? x) {} }\n",
    );
    for s in u_ext.symbols.iter().filter(|s| s.name == "F") {
        assert_eq!(s.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
    }

    // List<object> vs List<dynamic?> conservatively collides
    let ld_ext = extract_csharp_file(
        "LD.cs",
        b"public class LD { public void F(List<object> x) {} public void F(List<dynamic?> x) {} }\n",
    );
    for s in ld_ext.symbols.iter().filter(|s| s.name == "F") {
        assert_eq!(s.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
    }
}

#[test]
fn p2b3_csa_static_vs_instance_ctor_partial_file_local_and_explicit_interfaces() {
    let sig_ext = extract_csharp_file("SignaturesAndCollisions.cs", &fixture_bytes("SignaturesAndCollisions.cs"));
    let cctors: Vec<_> = sig_ext
        .symbols
        .iter()
        .filter(|s| s.kind == "static_constructor")
        .collect();
    let ictors: Vec<_> = sig_ext
        .symbols
        .iter()
        .filter(|s| s.kind == "constructor")
        .collect();
    assert_eq!(cctors.len(), 1);
    assert_eq!(ictors.len(), 2);
    assert!(cctors[0].callable.as_ref().unwrap().is_static_constructor);
    assert_ne!(cctors[0].key, ictors[0].key);

    // Primary constructors and records: NO synthetic ctors or synthesized record members
    let ns_ext = extract_csharp_file("NamespacesAndTypes.cs", &fixture_bytes("NamespacesAndTypes.cs"));
    assert!(ns_ext
        .symbols
        .iter()
        .all(|s| s.kind != "constructor" && s.kind != "static_constructor"));
    let svc = ns_ext.symbols.iter().find(|s| s.name == "Service").unwrap();
    let svc_meta = svc.type_meta.as_ref().unwrap();
    assert!(svc_meta.has_primary_constructor);
    assert_eq!(svc_meta.primary_constructor_params.len(), 1);
    assert_eq!(svc_meta.primary_constructor_params[0].name.as_deref(), Some("repo"));
    assert!(ns_ext
        .scope_barriers
        .iter()
        .any(|b| b.kind == "primary_constructor_params" && b.bound_names == vec!["repo".to_string()]));

    let fh = ns_ext.symbols.iter().find(|s| s.name == "FileHelper").unwrap();
    assert_eq!(fh.modifiers.visibility, CsVisibility::File);
    assert!(fh.type_meta.as_ref().unwrap().is_file_local);

    let sw = ns_ext.symbols.iter().find(|s| s.name == "SplitWidget").unwrap();
    assert!(sw.type_meta.as_ref().unwrap().is_partial);

    let pt = ns_ext.symbols.iter().find(|s| s.name == "Point").unwrap();
    assert_eq!(pt.type_meta.as_ref().unwrap().type_kind, CsTypeKind::RecordClass);
    let mt = ns_ext.symbols.iter().find(|s| s.name == "Metric").unwrap();
    assert_eq!(mt.type_meta.as_ref().unwrap().type_kind, CsTypeKind::RecordStruct);

    // Same-file duplicate partial declarations downgrade to SnapshotOrdinalOnly
    let dup_partial = extract_csharp_file(
        "DupPartial.cs",
        b"namespace P; public partial class W { public void A() {} } public partial class W { public void B() {} }\n",
    );
    let ws: Vec<_> = dup_partial.symbols.iter().filter(|s| s.name == "W").collect();
    assert_eq!(ws.len(), 2);
    assert_eq!(ws[0].identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
    assert_eq!(ws[1].identity_stability, IrIdentityStability::SnapshotOrdinalOnly);

    // Explicit interface implementations & SymbolKey roundtrip
    let exp_ext = extract_csharp_file(
        "ExplicitInterfacesAndBarriers.cs",
        &fixture_bytes("ExplicitInterfacesAndBarriers.cs"),
    );
    let exp_bars: Vec<_> = exp_ext
        .symbols
        .iter()
        .filter(|s| s.kind == "explicit_interface_method" && s.name == "Bar")
        .collect();
    assert_eq!(exp_bars.len(), 2);
    assert_ne!(exp_bars[0].key, exp_bars[1].key);
    assert_eq!(exp_bars[0].identity_stability, IrIdentityStability::DurableCanonical);
    let imp_bar = exp_ext
        .symbols
        .iter()
        .find(|s| s.kind == "method" && s.name == "Bar")
        .unwrap();
    assert_ne!(imp_bar.key, exp_bars[0].key);
    for s in &exp_ext.symbols {
        let ck = s.key.to_canonical_string();
        assert_eq!(
            SymbolKey::from_canonical_string(&ck).as_ref(),
            Some(&s.key),
            "SymbolKey roundtrip failed for {ck}"
        );
    }
}

#[test]
fn p2b3_csa_scope_barriers_conditional_compilation_and_parse_error_isolation() {
    let exp_ext = extract_csharp_file(
        "ExplicitInterfacesAndBarriers.cs",
        &fixture_bytes("ExplicitInterfacesAndBarriers.cs"),
    );
    assert!(exp_ext.has_conditional_compilation);
    assert!(exp_ext.symbols.iter().all(|s| s.name != "ConditionalOnly" && s.name != "ConditionalElse"));
    assert!(exp_ext
        .symbols
        .iter()
        .any(|s| s.name == "UnconditionalSibling" && s.identity_stability == IrIdentityStability::DurableCanonical));
    let impl_sym = exp_ext.symbols.iter().find(|s| s.name == "Impl").unwrap();
    assert!(impl_sym.type_meta.as_ref().unwrap().has_conditional_members);

    assert!(exp_ext.scope_barriers.iter().any(|b| b.kind == "local_function"));
    assert!(exp_ext.scope_barriers.iter().any(|b| b.kind == "lambda_expression"));
    assert!(exp_ext.scope_barriers.iter().any(|b| b.kind == "anonymous_method"));
    assert!(exp_ext.symbols.iter().all(|s| s.name != "LocalFn"));

    let top_ext = extract_csharp_file("TopLevel.cs", &fixture_bytes("TopLevel.cs"));
    assert!(top_ext.has_top_level_statements);
    assert!(top_ext.symbols.iter().all(|s| s.name != "Program"));
    assert!(top_ext
        .symbols
        .iter()
        .any(|s| s.name == "TopHelper" && s.identity_stability == IrIdentityStability::DurableCanonical));

    // Parse-error sibling isolation
    let err_src = b"namespace P; public class E { public int Ok() => 1; public int Bad() { int x = ; } }\n";
    let e_ext = extract_csharp_file("E.cs", err_src);
    assert_eq!(e_ext.parse_status, CSharpParseStatus::PartialError);
    let ok_s = e_ext.symbols.iter().find(|s| s.name == "Ok").unwrap();
    let bad_s = e_ext.symbols.iter().find(|s| s.name == "Bad").unwrap();
    assert!(!ok_s.has_parse_error && ok_s.fingerprint.is_some());
    assert!(bad_s.has_parse_error && bad_s.fingerprint.is_none());
}

#[test]
fn p2b3_csa_unified_resolver_anchor_lifecycle_and_registry_remains_pending() {
    assert_eq!(
        descriptor_for(LanguageId::CSharp).support_status,
        LanguageSupportStatus::Implemented
    );

    let resolver = UnifiedSymbolResolver::new();
    let src_v1 = b"namespace Acme;\npublic class Calc {\n  public int Add(int x) { return x + 1; }\n}\n";
    let src_fmt = b"namespace Acme;\npublic class Calc {\n  // formatting/comment edit\n  public int Add(int x) { return x + 1 ; }\n}\n";
    let src_mod = b"namespace Acme;\npublic class Calc {\n  public int Add(int x) { return x + 2; }\n}\n";

    let spec = resolver
        .build_anchor_from_bytes("src/Calc.cs", src_v1, Some("Acme.Calc.Add"))
        .unwrap();
    let fp_v2 = spec.fp_v2_ast.as_deref().unwrap();
    assert!(fp_v2.starts_with("ast-v2:csharp:1:1:"));

    // Verify unchanged & comment/whitespace invariant
    for buf in [src_v1.as_slice(), src_fmt.as_slice()] {
        let ver = resolver.verify_anchor_bytes(
            &AnchorVerifyInput {
                rel_path: "src/Calc.cs",
                symbol_name: Some("Acme.Calc.Add"),
                canonical_key: spec.canonical_key.as_deref(),
                signature_hash: spec.signature_hash.as_deref(),
                fp_v1_legacy: spec.fp_v1_legacy.as_deref(),
                fp_v2_ast: Some(fp_v2),
            },
            buf,
        );
        assert_eq!(ver.state, AnchorState::AnchorUnchanged);
    }

    // Verify modification detected
    let ver_mod = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "src/Calc.cs",
            symbol_name: Some("Acme.Calc.Add"),
            canonical_key: spec.canonical_key.as_deref(),
            signature_hash: spec.signature_hash.as_deref(),
            fp_v1_legacy: spec.fp_v1_legacy.as_deref(),
            fp_v2_ast: Some(fp_v2),
        },
        src_mod,
    );
    assert_eq!(ver_mod.state, AnchorState::CodeModifiedSinceSaved);

    // Relocate across file move
    let tmp = tempfile::tempdir().unwrap();
    let moved_path = tmp.path().join("src/MovedCalc.cs");
    std::fs::create_dir_all(moved_path.parent().unwrap()).unwrap();
    std::fs::write(&moved_path, src_v1).unwrap();
    let reloc = resolver.matches_relocation_candidate(
        &AnchorVerifyInput {
            rel_path: "src/Calc.cs",
            symbol_name: Some("Acme.Calc.Add"),
            canonical_key: spec.canonical_key.as_deref(),
            signature_hash: spec.signature_hash.as_deref(),
            fp_v1_legacy: spec.fp_v1_legacy.as_deref(),
            fp_v2_ast: Some(fp_v2),
        },
        "src/MovedCalc.cs",
        src_v1,
    );
    assert_eq!(
        reloc.flatten().as_deref(),
        spec.canonical_key.as_deref().map(|k| k.replacen("src/Calc.cs", "src/MovedCalc.cs", 1)).as_deref()
    );

    // Resolve via SymbolResolver on disk
    let key = SymbolKey::from_canonical_string(spec.canonical_key.as_deref().unwrap()).unwrap();
    let moved_key = SymbolKey {
        rel_path: "src/MovedCalc.cs".to_string(),
        ..key
    };
    let resolved = resolver.resolve(tmp.path(), &moved_key).unwrap();
    assert_eq!(resolved.key, moved_key);
    assert!(Fingerprint::parse_ast_v2(fp_v2).is_some());
}

#[test]
fn p2b3_csa_plan_review_remediation_controls() {
    // 1. Nested generic qualifier binders & dynamic normalization
    let q1 = extract_csharp_file(
        "Q.cs",
        b"public class Outer<T> { public class Inner<U> {} public void F(Outer<T>.Inner<int> a) {} }\n",
    );
    let q2 = extract_csharp_file(
        "Q.cs",
        b"public class Outer<A> { public class Inner<B> {} public void F(Outer<A>.Inner<int> a) {} }\n",
    );
    let qf1 = q1.symbols.iter().find(|s| s.name == "F").unwrap();
    let qf2 = q2.symbols.iter().find(|s| s.name == "F").unwrap();
    assert_eq!(qf1.key, qf2.key);
    assert!(qf1
        .callable
        .as_ref()
        .unwrap()
        .normalized_full_sig
        .contains("Outer<^T0:0>.Inner<int>"));

    let qdyn = extract_csharp_file(
        "QDyn.cs",
        b"public class C { public void F(Outer<object>.Inner a) {} public void F(Outer<dynamic>.Inner a) {} }\n",
    );
    let qdyn_fs: Vec<_> = qdyn.symbols.iter().filter(|s| s.name == "F").collect();
    assert_eq!(qdyn_fs.len(), 2);
    for s in qdyn_fs {
        assert_eq!(s.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
        assert!(s.semantic_collision_detected);
    }

    // 2. Local System shadowing vs global::System
    let sys_shadow = extract_csharp_file(
        "SysShadow.cs",
        b"public class System { public class Int32 {} }\n\
          public class Host { public void F(int x) {} public void F(System.Int32 x) {} }\n\
          public class Host2 { public void F(int x) {} public void F(global::System.Int32 x) {} }\n",
    );
    let host1_fs: Vec<_> = sys_shadow
        .symbols
        .iter()
        .filter(|s| s.container.as_deref() == Some("Host") && s.name == "F")
        .collect();
    assert_eq!(host1_fs.len(), 2);
    assert_ne!(host1_fs[0].key, host1_fs[1].key);
    for s in host1_fs {
        assert_eq!(s.identity_stability, IrIdentityStability::DurableCanonical);
        assert!(!s.semantic_collision_detected);
    }
    let host2_fs: Vec<_> = sys_shadow
        .symbols
        .iter()
        .filter(|s| s.container.as_deref() == Some("Host2") && s.name == "F")
        .collect();
    assert_eq!(host2_fs.len(), 2);
    for s in host2_fs {
        // Top-level `public class System` shadows `global::System` too!
        assert_eq!(s.identity_stability, IrIdentityStability::DurableCanonical);
        assert!(!s.semantic_collision_detected);
    }
    let ns_glob = extract_csharp_file(
        "NsGlob.cs",
        b"namespace A { public class System { public class Int32 {} } public class Host3 { public void F(int x) {} public void F(global::System.Int32 x) {} } }\n",
    );
    let host3_fs: Vec<_> = ns_glob
        .symbols
        .iter()
        .filter(|s| s.container.as_deref() == Some("A.Host3") && s.name == "F")
        .collect();
    assert_eq!(host3_fs.len(), 2);
    for s in host3_fs {
        assert_eq!(s.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
        assert!(s.semantic_collision_detected);
    }

    // 3. global::System.Nullable<int> proven equivalence & System.Nullable<int> physical preservation
    let n1 = extract_csharp_file("N1.cs", b"public class N { public void F(int? x) {} }\n");
    let n2 = extract_csharp_file("N1.cs", b"public class N { public void F(global::System.Nullable<int> x) {} }\n");
    let n3 = extract_csharp_file(
        "N1.cs",
        b"public class N { public void F(global::System.Nullable<global::System.Int32> x) {} }\n",
    );
    let nf1 = n1.symbols.iter().find(|s| s.name == "F").unwrap();
    let nf2 = n2.symbols.iter().find(|s| s.name == "F").unwrap();
    let nf3 = n3.symbols.iter().find(|s| s.name == "F").unwrap();
    assert_eq!(
        nf1.callable.as_ref().unwrap().normalized_full_sig,
        nf2.callable.as_ref().unwrap().normalized_full_sig
    );
    assert_eq!(
        nf2.callable.as_ref().unwrap().normalized_full_sig,
        nf3.callable.as_ref().unwrap().normalized_full_sig
    );
    assert_eq!(nf1.key, nf2.key);
    assert_eq!(nf2.key, nf3.key);

    let n_unqual = extract_csharp_file(
        "NU.cs",
        b"public class NU { public void F(int? x) {} public void F(System.Nullable<int> x) {} }\n",
    );
    let nufs: Vec<_> = n_unqual.symbols.iter().filter(|s| s.name == "F").collect();
    assert_eq!(nufs.len(), 2);
    assert_eq!(
        nufs[1].callable.as_ref().unwrap().params[0].ty.normalized_source,
        "System.Nullable<int>"
    );
    for s in nufs {
        assert_eq!(s.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
        assert!(s.semantic_collision_detected);
    }

    let n_distinct = extract_csharp_file(
        "ND.cs",
        b"public class ND { public void F(int x) {} public void F(System.Nullable<int> x) {} }\n",
    );
    for s in n_distinct.symbols.iter().filter(|s| s.name == "F") {
        assert_eq!(s.identity_stability, IrIdentityStability::DurableCanonical);
    }

    let ns_iso = extract_csharp_file(
        "NsIso.cs",
        b"namespace A { public struct Foo {} }\nnamespace B { public class C { public void F(Foo x) {} public void F(Foo? x) {} } }\n",
    );
    let bcf: Vec<_> = ns_iso
        .symbols
        .iter()
        .filter(|s| s.container.as_deref() == Some("B.C") && s.name == "F")
        .collect();
    assert_eq!(bcf.len(), 2);
    for s in bcf {
        assert_eq!(s.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
        assert!(s.semantic_collision_detected);
    }

    // 4. scoped ref collision & metadata
    let sc = extract_csharp_file(
        "Scoped.cs",
        b"public class S { public void M(ref int x) {} public void M(scoped ref int x) {} }\n",
    );
    let sms: Vec<_> = sc.symbols.iter().filter(|s| s.name == "M").collect();
    assert_eq!(sms.len(), 2);
    for s in &sms {
        assert_eq!(s.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
        assert!(s.semantic_collision_detected);
    }
    assert!(!sms[0].callable.as_ref().unwrap().params[0].is_scoped);
    assert!(sms[1].callable.as_ref().unwrap().params[0].is_scoped);

    // 5. params after regular parameter (int a, params string[] xs)
    let p_a = extract_csharp_file("P.cs", b"public class P { public void F(int a, params string[] xs) {} }\n");
    let p_b = extract_csharp_file("P.cs", b"public class P { public void F(int a, string[] xs) {} }\n");
    let pa_sym = p_a.symbols.iter().find(|s| s.name == "F").unwrap();
    let pb_sym = p_b.symbols.iter().find(|s| s.name == "F").unwrap();
    let pa_params = &pa_sym.callable.as_ref().unwrap().params;
    assert_eq!(pa_params.len(), 2);
    assert!(!pa_params[0].is_params);
    assert_eq!(pa_params[0].ty.normalized_source, "int");
    assert!(pa_params[1].is_params);
    assert_eq!(pa_params[1].ty.normalized_source, "string[]");
    assert_eq!(pa_sym.key, pb_sym.key);
    assert_ne!(pa_sym.fingerprint, pb_sym.fingerprint);
    assert_ne!(p_a.resolution_fp, p_b.resolution_fp);

    // 6. pass_mode, delegate, extension method, binder shadowing, explicit property/event
    let sig_ext = extract_csharp_file(
        "SignaturesAndCollisions.cs",
        &fixture_bytes("SignaturesAndCollisions.cs"),
    );
    let ref_in: Vec<_> = sig_ext
        .symbols
        .iter()
        .filter(|s| s.container.as_deref() == Some("Acme.Sigs.RefInCollision") && s.name == "M")
        .collect();
    assert_eq!(ref_in.len(), 2);
    assert_eq!(ref_in[0].callable.as_ref().unwrap().params[0].pass_mode, CsPassMode::In);
    assert_eq!(
        ref_in[1].callable.as_ref().unwrap().params[0].pass_mode,
        CsPassMode::RefReadonly
    );

    let ns_ext = extract_csharp_file("NamespacesAndTypes.cs", &fixture_bytes("NamespacesAndTypes.cs"));
    let notify = ns_ext.symbols.iter().find(|s| s.name == "Notify").unwrap();
    assert!(!notify.type_meta.as_ref().unwrap().has_primary_constructor);
    assert!(ns_ext
        .scope_barriers
        .iter()
        .all(|b| b.kind != "primary_constructor_params"
            || b.enclosing_symbol.as_deref() != Some(notify.key.to_canonical_string().as_str())));

    let ext_m = extract_csharp_file(
        "Ext.cs",
        b"public static class Ext { public static void Ping(this string s) {} }\n",
    );
    let ping = ext_m.symbols.iter().find(|s| s.name == "Ping").unwrap();
    let ping_call = ping.callable.as_ref().unwrap();
    assert!(ping_call.is_extension_method);
    assert!(ping_call.params[0].is_this_extension);

    let shad1 = extract_csharp_file(
        "Shadow.cs",
        b"public class Outer<T> { public class Inner<T> { public void F(T x) {} } }\n",
    );
    let sf1 = shad1.symbols.iter().find(|s| s.name == "F").unwrap();
    assert!(sf1.callable.as_ref().unwrap().normalized_full_sig.contains("val:^T1:0"));
    assert!(!sf1.callable.as_ref().unwrap().normalized_full_sig.contains("val:^T0:0"));

    let shad2 = extract_csharp_file(
        "ShadowM.cs",
        b"public class Box<T> { public void F<T>(T x) {} }\n",
    );
    let sf2 = shad2.symbols.iter().find(|s| s.name == "F").unwrap();
    assert!(sf2.callable.as_ref().unwrap().normalized_full_sig.contains("val:^M:0"));

    let exp_ext = extract_csharp_file(
        "ExplicitInterfacesAndBarriers.cs",
        &fixture_bytes("ExplicitInterfacesAndBarriers.cs"),
    );
    for (kind, name, iface) in [
        ("explicit_interface_property", "Count", "IA"),
        ("explicit_interface_event", "Changed", "IA"),
        ("explicit_interface_method", "Get", "IRead<int>"),
    ] {
        let sym = exp_ext
            .symbols
            .iter()
            .find(|s| s.kind == kind && s.name == name)
            .unwrap_or_else(|| panic!("missing {kind} {name}"));
        assert_eq!(sym.identity_stability, IrIdentityStability::DurableCanonical);
        assert_eq!(sym.explicit_interface.as_deref(), Some(iface));
    }
}

#[test]
fn p2b3_csa_r01_barrier_owner_finalized_identity() {
    let src = b"\
namespace Acme.R01;
public interface IFoo { int Prop { get; } event System.Action Ev; }
public class Host(int p0) : IFoo {
    public Host(int x) {
        int CtorLocal(int v) => v + x;
        _ = CtorLocal(1);
    }
    public void M(int a) {
        int L1() => a;
        _ = L1();
    }
    public void M(string a) {
        int L2() => a.Length;
        _ = L2();
    }
    public void Collide(ref int x) {
        int C1() => x;
        _ = C1();
    }
    public void Collide(out int x) {
        x = 0;
        int C2() => 1;
        _ = C2();
    }
    int IFoo.Prop {
        get {
            int PLocal() => 7;
            return PLocal();
        }
    }
    public event System.Action? EvField;
    event System.Action IFoo.Ev {
        add {
            void OnAdd() {}
            OnAdd();
        }
        remove {
            System.Action lam = () => {};
            lam();
        }
    }
}
public partial class Part(int a) {}
public partial class Part(int b) {}
";
    let ext = extract_csharp_file("R01.cs", src);

    // Every non-null barrier owner must resolve to its EXACT finalized physical symbol
    for b in &ext.scope_barriers {
        match b.owner_symbol_idx {
            Some(idx) => {
                let sym = &ext.symbols[idx];
                assert_eq!(
                    b.enclosing_symbol.as_deref(),
                    Some(sym.key.to_canonical_string().as_str()),
                    "barrier {:?} owner_symbol_idx={idx} must match finalized key",
                    b.kind
                );
                assert!(
                    sym.key.sig_hash.is_some()
                        || !matches!(
                            sym.kind.as_str(),
                            "method"
                                | "constructor"
                                | "explicit_interface_method"
                                | "explicit_interface_property"
                                | "explicit_interface_event"
                        ),
                    "hashed symbol must already carry sig_hash in barrier enclosing_symbol"
                );
            }
            None => assert!(b.enclosing_symbol.is_none()),
        }
    }

    // Two overloads with independent local-function barriers L1 and L2
    let ms: Vec<_> = ext.symbols.iter().enumerate().filter(|(_, s)| s.name == "M").collect();
    assert_eq!(ms.len(), 2);
    assert_ne!(ms[0].1.key, ms[1].1.key);
    let b_l1 = ext
        .scope_barriers
        .iter()
        .find(|b| b.bound_names == vec!["L1".to_string()])
        .unwrap();
    let b_l2 = ext
        .scope_barriers
        .iter()
        .find(|b| b.bound_names == vec!["L2".to_string()])
        .unwrap();
    assert_eq!(b_l1.owner_symbol_idx, Some(ms[0].0));
    assert_eq!(b_l2.owner_symbol_idx, Some(ms[1].0));

    // Constructor requiring sig_hash
    let (ctor_idx, ctor_sym) = ext
        .symbols
        .iter()
        .enumerate()
        .find(|(_, s)| s.kind == "constructor")
        .unwrap();
    assert!(ctor_sym.key.sig_hash.is_some());
    let b_ctor = ext
        .scope_barriers
        .iter()
        .find(|b| b.bound_names == vec!["CtorLocal".to_string()])
        .unwrap();
    assert_eq!(b_ctor.owner_symbol_idx, Some(ctor_idx));

    // Explicit-interface property requiring sig_hash
    let (prop_idx, prop_sym) = ext
        .symbols
        .iter()
        .enumerate()
        .find(|(_, s)| s.kind == "explicit_interface_property")
        .unwrap();
    assert!(prop_sym.key.sig_hash.is_some());
    let b_prop = ext
        .scope_barriers
        .iter()
        .find(|b| b.bound_names == vec!["PLocal".to_string()])
        .unwrap();
    assert_eq!(b_prop.owner_symbol_idx, Some(prop_idx));

    // Custom event accessor barriers (OnAdd local function + remove lambda)
    let (ev_idx, ev_sym) = ext
        .symbols
        .iter()
        .enumerate()
        .find(|(_, s)| s.kind == "explicit_interface_event")
        .unwrap();
    assert!(ev_sym.key.sig_hash.is_some());
    let b_ev_add = ext
        .scope_barriers
        .iter()
        .find(|b| b.bound_names == vec!["OnAdd".to_string()])
        .unwrap();
    assert_eq!(b_ev_add.owner_symbol_idx, Some(ev_idx));
    assert!(ext
        .scope_barriers
        .iter()
        .any(|b| b.kind == "lambda_expression" && b.owner_symbol_idx == Some(ev_idx)));

    // Collision-ordinalized callables (ref vs out)
    let colls: Vec<_> = ext
        .symbols
        .iter()
        .enumerate()
        .filter(|(_, s)| s.name == "Collide")
        .collect();
    assert_eq!(colls.len(), 2);
    assert!(colls[0].1.key.has_ordinal_discriminator());
    assert!(colls[1].1.key.has_ordinal_discriminator());
    let b_c1 = ext
        .scope_barriers
        .iter()
        .find(|b| b.bound_names == vec!["C1".to_string()])
        .unwrap();
    let b_c2 = ext
        .scope_barriers
        .iter()
        .find(|b| b.bound_names == vec!["C2".to_string()])
        .unwrap();
    assert_eq!(b_c1.owner_symbol_idx, Some(colls[0].0));
    assert_eq!(b_c2.owner_symbol_idx, Some(colls[1].0));

    // Primary-constructor parameter barriers on ordinalized partial parts
    let parts: Vec<_> = ext
        .symbols
        .iter()
        .enumerate()
        .filter(|(_, s)| s.name == "Part")
        .collect();
    assert_eq!(parts.len(), 2);
    assert!(parts[0].1.key.has_ordinal_discriminator());
    assert!(parts[1].1.key.has_ordinal_discriminator());
    let b_pa = ext
        .scope_barriers
        .iter()
        .find(|b| b.kind == "primary_constructor_params" && b.bound_names == vec!["a".to_string()])
        .unwrap();
    let b_pb = ext
        .scope_barriers
        .iter()
        .find(|b| b.kind == "primary_constructor_params" && b.bound_names == vec!["b".to_string()])
        .unwrap();
    assert_eq!(b_pa.owner_symbol_idx, Some(parts[0].0));
    assert_eq!(b_pb.owner_symbol_idx, Some(parts[1].0));

    // Ownerless top-level barriers remain None
    let top_ext = extract_csharp_file("TopLevel.cs", &fixture_bytes("TopLevel.cs"));
    assert!(top_ext
        .scope_barriers
        .iter()
        .any(|b| b.kind == "global_statement" && b.owner_symbol_idx.is_none() && b.enclosing_symbol.is_none()));
}

#[test]
fn p2b3_csa_r02_bounded_semantic_type_identity_and_conflicts() {
    let resolver = UnifiedSymbolResolver::new();

    // 1. Owner's exact control: using Number = System.Int32;
    let alias_coll = b"using Number = System.Int32;\nclass C {\n    void F(Number x) {}\n    void F(int x) {}\n}\n";
    let ext_ac = extract_csharp_file("AliasColl.cs", alias_coll);
    let ac_fs: Vec<_> = ext_ac.symbols.iter().filter(|s| s.name == "F").collect();
    assert_eq!(ac_fs.len(), 2);
    assert_eq!(
        ac_fs[0].callable.as_ref().unwrap().params[0].ty.normalized_source,
        "Number"
    );
    for s in ac_fs {
        assert_eq!(s.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
        assert!(s.semantic_collision_detected);
        assert!(s.key.has_ordinal_discriminator());
        assert!(resolver
            .build_anchor_from_bytes("AliasColl.cs", alias_coll, Some(&s.key.to_canonical_string()))
            .is_err());
    }

    // 2. Positive non-conflicting alias control
    let ext_ok = extract_csharp_file(
        "AliasOk.cs",
        b"using Number = System.Int32;\nclass C { void F(Number x) {} void F(string x) {} }\n",
    );
    for s in ext_ok.symbols.iter().filter(|s| s.name == "F") {
        assert_eq!(s.identity_stability, IrIdentityStability::DurableCanonical);
        assert!(!s.semantic_collision_detected);
    }

    // 3. `using System;` makes bare `Int32` vs `int` an unresolved potential conflict
    let ext_usys = extract_csharp_file(
        "UsingSys.cs",
        b"using System;\nclass C { void F(int x) {} void F(Int32 x) {} }\n",
    );
    let usys_fs: Vec<_> = ext_usys.symbols.iter().filter(|s| s.name == "F").collect();
    assert_eq!(usys_fs.len(), 2);
    assert_eq!(
        usys_fs[0].callable.as_ref().unwrap().params[0].ty.identity_confidence,
        CsTypeIdentityConfidence::Proven
    );
    assert_eq!(
        usys_fs[1].callable.as_ref().unwrap().params[0].ty.identity_confidence,
        CsTypeIdentityConfidence::UnresolvedContextual
    );
    for s in usys_fs {
        assert_eq!(s.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
        assert!(s.semantic_collision_detected);
    }

    // 4. Cross-namespace System shadowing isolation
    let ext_ns = extract_csharp_file(
        "NsShadow.cs",
        b"namespace A { public class System { public class Int32 {} } public class HA { public void F(int x) {} public void F(System.Int32 x) {} } }\n\
          namespace B { public class HB { public void F(int x) {} public void F(System.Int32 x) {} } }\n",
    );
    for s in ext_ns
        .symbols
        .iter()
        .filter(|s| s.container.as_deref() == Some("A.HA") && s.name == "F")
    {
        assert_eq!(s.identity_stability, IrIdentityStability::DurableCanonical);
    }
    for s in ext_ns
        .symbols
        .iter()
        .filter(|s| s.container.as_deref() == Some("B.HB") && s.name == "F")
    {
        assert_eq!(s.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
        assert!(s.semantic_collision_detected);
    }

    // 5. Proven global::System.Int32 vs unresolved System.Int32
    let ext_gs = extract_csharp_file(
        "GlobSys.cs",
        b"class C { public void G(global::System.Int32 x) {} public void U(System.Int32 x) {} }\n",
    );
    let g_ty = &ext_gs
        .symbols
        .iter()
        .find(|s| s.name == "G")
        .unwrap()
        .callable
        .as_ref()
        .unwrap()
        .params[0]
        .ty;
    let u_ty = &ext_gs
        .symbols
        .iter()
        .find(|s| s.name == "U")
        .unwrap()
        .callable
        .as_ref()
        .unwrap()
        .params[0]
        .ty;
    assert_eq!(g_ty.normalized_source, "int");
    assert_eq!(g_ty.identity_confidence, CsTypeIdentityConfidence::Proven);
    assert_eq!(u_ty.normalized_source, "System.Int32");
    assert_eq!(u_ty.identity_confidence, CsTypeIdentityConfidence::UnresolvedContextual);

    // 6. In-scope namespace qualification conflicts vs distinct namespaces
    let ext_nq = extract_csharp_file(
        "NsQual.cs",
        b"using Acme;\n\
          class C1 { void F(Acme.Foo x) {} void F(Foo x) {} }\n\
          class C2 { void F(global::Acme.Foo x) {} void F(Acme.Foo x) {} }\n\
          class C3 { void F(NsA.Foo x) {} void F(NsB.Foo x) {} }\n",
    );
    for (c, exp_stab) in [
        ("C1", IrIdentityStability::SnapshotOrdinalOnly),
        ("C2", IrIdentityStability::SnapshotOrdinalOnly),
        ("C3", IrIdentityStability::DurableCanonical),
    ] {
        for s in ext_nq
            .symbols
            .iter()
            .filter(|s| s.container.as_deref() == Some(c) && s.name == "F")
        {
            assert_eq!(s.identity_stability, exp_stab, "failed for {c}");
        }
    }

    // 7. Extern alias conflict vs distinct extern-aliased types
    let ext_ea = extract_csharp_file(
        "ExtAlias.cs",
        b"extern alias ExtA;\n\
          class C1 { void F(ExtA::Foo x) {} void F(Foo x) {} }\n\
          class C2 { void F(ExtA::Foo x) {} void F(ExtA::Bar x) {} }\n",
    );
    assert!(ext_ea.has_extern_alias);
    for s in ext_ea
        .symbols
        .iter()
        .filter(|s| s.container.as_deref() == Some("C1") && s.name == "F")
    {
        assert_eq!(s.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
    }
    for s in ext_ea
        .symbols
        .iter()
        .filter(|s| s.container.as_deref() == Some("C2") && s.name == "F")
    {
        assert_eq!(s.identity_stability, IrIdentityStability::DurableCanonical);
    }

    // 8. Scoped using alias does not leak across sibling namespaces
    let ext_sib = extract_csharp_file(
        "SibAlias.cs",
        b"namespace N1 { using Num = int; }\nnamespace N2 { class C { void F(Num x) {} void F(int x) {} } }\n",
    );
    for s in ext_sib
        .symbols
        .iter()
        .filter(|s| s.container.as_deref() == Some("N2.C") && s.name == "F")
    {
        assert_eq!(s.identity_stability, IrIdentityStability::DurableCanonical);
    }
}

#[test]
fn p2b3_csa_r03_explicit_interface_qualifier_collisions() {
    let resolver = UnifiedSymbolResolver::new();
    let src = b"\
extern alias ExtA;
extern alias ExtB;
using Number = System.Int32;
public class DistinctImpl : IA, IB, IRead<int>, IRead<string> {
    void IA.Bar() {}
    void IB.Bar() {}
    int IA.Count => 1;
    int IB.Count => 2;
    event System.Action IA.Changed { add {} remove {} }
    event System.Action IB.Changed { add {} remove {} }
    void IRead<int>.Get(int x) {}
    void IRead<string>.Get(string x) {}
}
public class DynIfaceImpl {
    void IRead<object>.Get(int x) {}
    void IRead<dynamic>.Get(int x) {}
    int IRead<object>.Val => 1;
    int IRead<dynamic>.Val => 2;
    event System.Action IRead<object>.Ev { add {} remove {} }
    event System.Action IRead<dynamic>.Ev { add {} remove {} }
}
public class AliasIfaceImpl {
    void IRead<int>.Get(int x) {}
    void IRead<global::System.Int32>.Get(int x) {}
    int IRead<Number>.Val => 1;
    int IRead<int>.Val => 2;
    event System.Action IRead<System.Int32>.Ev { add {} remove {} }
    event System.Action IRead<int>.Ev { add {} remove {} }
}
public class ExtAliasIfaceImpl {
    void ExtA::IA.Bar() {}
    void IA.Bar() {}
    int ExtA::IA.Count => 1;
    int ExtB::IA.Count => 2;
    event System.Action ExtA::IA.Ev { add {} remove {} }
    event System.Action IA.Ev { add {} remove {} }
}
";
    let ext = extract_csharp_file("R03.cs", src);

    // Distinct interfaces stay DurableCanonical
    for s in ext
        .symbols
        .iter()
        .filter(|s| s.container.as_deref() == Some("DistinctImpl"))
    {
        assert_eq!(s.identity_stability, IrIdentityStability::DurableCanonical);
        assert!(!s.semantic_collision_detected);
    }

    // All colliding explicit-interface methods, properties, and events must downgrade and reject anchors
    for cont in ["DynIfaceImpl", "AliasIfaceImpl", "ExtAliasIfaceImpl"] {
        let members: Vec<_> = ext
            .symbols
            .iter()
            .filter(|s| s.container.as_deref() == Some(cont))
            .collect();
        assert_eq!(members.len(), 6, "expected 6 members in {cont}");
        for m in members {
            assert_eq!(
                m.identity_stability,
                IrIdentityStability::SnapshotOrdinalOnly,
                "{cont}.{} ({}) must downgrade",
                m.name,
                m.kind
            );
            assert!(m.semantic_collision_detected);
            assert!(m.key.has_ordinal_discriminator());
            assert!(resolver
                .build_anchor_from_bytes("R03.cs", src, Some(&m.key.to_canonical_string()))
                .is_err());
        }
    }

    // Physical qualifier spelling preserved separately from semantic_collision_norm
    let num_val = ext
        .symbols
        .iter()
        .find(|s| {
            s.container.as_deref() == Some("AliasIfaceImpl")
                && s.name == "Val"
                && s.explicit_interface.as_deref() == Some("IRead<Number>")
        })
        .unwrap();
    assert_eq!(
        num_val
            .explicit_interface_spec
            .as_ref()
            .unwrap()
            .semantic_collision_norm,
        "IRead<int>"
    );
}

#[test]
fn p2b3_csa_r04_physical_declaration_ownership_and_conflicts() {
    let resolver = UnifiedSymbolResolver::new();

    // 1a. R08-ADJ-1: Original Partial.cs omits declarations for IA/IB -> UnresolvedPartialCompatibility
    let partial_src = b"\
namespace P;
public partial class W : IA {
    public void A() { int L1() => 1; _ = L1(); }
    public void Dup() {}
}
partial class W : IB {
    public void B() { int L2() => 2; _ = L2(); }
    public void Dup() {}
}
";
    let pext = extract_csharp_file("Partial.cs", partial_src);
    let w_parts: Vec<_> = pext
        .symbols
        .iter()
        .enumerate()
        .filter(|(_, s)| s.name == "W")
        .collect();
    assert_eq!(w_parts.len(), 2);
    let (p1_idx, p1) = w_parts[0];
    let (p2_idx, p2) = w_parts[1];
    assert_eq!(
        p1.type_meta.as_ref().unwrap().decl_conflict,
        CsTypeDeclConflict::UnresolvedPartialCompatibility
    );
    assert_eq!(
        p2.type_meta.as_ref().unwrap().decl_conflict,
        CsTypeDeclConflict::UnresolvedPartialCompatibility
    );
    for s in &pext.symbols {
        assert_eq!(s.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
        assert!(s.semantic_collision_detected);
        assert!(s.key.has_ordinal_discriminator());
        assert!(resolver
            .build_anchor_from_bytes("Partial.cs", partial_src, Some(&s.key.to_canonical_string()))
            .is_err());
    }
    assert_ne!(p1.key, p2.key);

    let (a_idx, a_sym) = pext.symbols.iter().enumerate().find(|(_, s)| s.name == "A").unwrap();
    let (b_idx, b_sym) = pext.symbols.iter().enumerate().find(|(_, s)| s.name == "B").unwrap();
    assert_eq!(a_sym.owner_type_symbol_idx, Some(p1_idx));
    assert_eq!(b_sym.owner_type_symbol_idx, Some(p2_idx));
    assert!(p1.decl_start_byte <= a_sym.decl_start_byte && a_sym.decl_end_byte <= p1.decl_end_byte);
    assert!(p2.decl_start_byte <= b_sym.decl_start_byte && b_sym.decl_end_byte <= p2.decl_end_byte);

    let dups: Vec<_> = pext.symbols.iter().filter(|s| s.name == "Dup").collect();
    assert_eq!(dups.len(), 2);
    assert_eq!(dups[0].owner_type_symbol_idx, Some(p1_idx));
    assert_eq!(dups[1].owner_type_symbol_idx, Some(p2_idx));

    assert_eq!(pext.heritage[0].owner_symbol_idx, p1_idx);
    assert_eq!(pext.heritage[0].owner_canonical_key, p1.key.to_canonical_string());
    assert_eq!(pext.heritage[1].owner_symbol_idx, p2_idx);
    assert_eq!(pext.heritage[1].owner_canonical_key, p2.key.to_canonical_string());

    let bl1 = pext
        .scope_barriers
        .iter()
        .find(|b| b.bound_names == vec!["L1".to_string()])
        .unwrap();
    let bl2 = pext
        .scope_barriers
        .iter()
        .find(|b| b.bound_names == vec!["L2".to_string()])
        .unwrap();
    assert_eq!(bl1.owner_symbol_idx, Some(a_idx));
    assert_eq!(bl2.owner_symbol_idx, Some(b_idx));

    // 1b. Companion witness with same-file declared interfaces IA and IB -> SameFileCompatiblePartial
    let partial_declared_src = b"\
namespace P;
public interface IA {}
public interface IB {}
public partial class W : IA {
    public void A() { int L1() => 1; _ = L1(); }
    public void Dup() {}
}
partial class W : IB {
    public void B() { int L2() => 2; _ = L2(); }
    public void Dup() {}
}
";
    let pdext = extract_csharp_file("PartialDeclaredInterfaces.cs", partial_declared_src);
    let pd_parts: Vec<_> = pdext
        .symbols
        .iter()
        .enumerate()
        .filter(|(_, s)| s.name == "W")
        .collect();
    assert_eq!(pd_parts.len(), 2);
    let (pd1_idx, pd1) = pd_parts[0];
    let (pd2_idx, pd2) = pd_parts[1];
    assert_eq!(
        pd1.type_meta.as_ref().unwrap().decl_conflict,
        CsTypeDeclConflict::SameFileCompatiblePartial
    );
    assert_eq!(
        pd2.type_meta.as_ref().unwrap().decl_conflict,
        CsTypeDeclConflict::SameFileCompatiblePartial
    );
    let pd_a = pdext.symbols.iter().find(|s| s.name == "A").unwrap();
    let pd_b = pdext.symbols.iter().find(|s| s.name == "B").unwrap();
    assert_eq!(pd_a.owner_type_symbol_idx, Some(pd1_idx));
    assert_eq!(pd_b.owner_type_symbol_idx, Some(pd2_idx));
    assert_eq!(pd_a.identity_stability, IrIdentityStability::DurableCanonical);
    assert_eq!(pd_b.identity_stability, IrIdentityStability::DurableCanonical);
    assert!(resolver
        .build_anchor_from_bytes(
            "PartialDeclaredInterfaces.cs",
            partial_declared_src,
            Some(&pd_a.key.to_canonical_string())
        )
        .is_ok());
    let pd_dups: Vec<_> = pdext.symbols.iter().filter(|s| s.name == "Dup").collect();
    assert_eq!(pd_dups.len(), 2);
    assert_eq!(pd_dups[0].identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
    assert_eq!(pd_dups[1].identity_stability, IrIdentityStability::SnapshotOrdinalOnly);

    // 2. Duplicate non-partial declarations downgrade both types AND their members
    let dup_non_partial = b"namespace P; public class W { public void A() {} } public class W { public void B() {} }\n";
    let dnp = extract_csharp_file("DupNP.cs", dup_non_partial);
    for s in &dnp.symbols {
        assert_eq!(s.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
        assert!(s.semantic_collision_detected);
        assert!(s.key.has_ordinal_discriminator());
        assert!(resolver
            .build_anchor_from_bytes("DupNP.cs", dup_non_partial, Some(&s.key.to_canonical_string()))
            .is_err());
    }
    for s in dnp.symbols.iter().filter(|s| s.name == "W") {
        assert_eq!(
            s.type_meta.as_ref().unwrap().decl_conflict,
            CsTypeDeclConflict::DuplicateNonPartial
        );
    }

    // 3. Incompatible declaration kinds and conflicting type metadata
    for (fname, code) in [
        ("KindMismatch.cs", b"public class W { public void A() {} } public struct W { public void B() {} }\n".as_slice()),
        ("RecMismatch.cs", b"public partial record class W { public void A() {} } public partial record struct W { public void B() {} }\n".as_slice()),
        ("FileMismatch.cs", b"file partial class W { public void A() {} } public partial class W { public void B() {} }\n".as_slice()),
        ("VisMismatch.cs", b"public partial class W { public void A() {} } internal partial class W { public void B() {} }\n".as_slice()),
    ] {
        let ext = extract_csharp_file(fname, code);
        for w in ext.symbols.iter().filter(|s| s.name == "W") {
            assert_eq!(
                w.type_meta.as_ref().unwrap().decl_conflict,
                CsTypeDeclConflict::IncompatibleDeclarationConflict,
                "expected IncompatibleDeclarationConflict in {fname}"
            );
        }
        for s in &ext.symbols {
            assert_eq!(
                s.identity_stability,
                IrIdentityStability::SnapshotOrdinalOnly,
                "{fname}::{} must downgrade",
                s.name
            );
            assert!(s.semantic_collision_detected);
            assert!(s.key.has_ordinal_discriminator());
            assert!(resolver
                .build_anchor_from_bytes(fname, code, Some(&s.key.to_canonical_string()))
                .is_err());
        }
    }
}

#[test]
fn p2b3_csa_fingerprint_completeness_controls() {
    let base = b"namespace P;\npublic class Svc(int alpha) {\n    public void Run(int x) {\n        int LocalA() => x;\n        _ = LocalA();\n    }\n    public event System.Action Ev { add { void OnA() {} OnA(); } remove {} }\n}\n";
    let with_comments = b"// leading comment\nnamespace P;\n\npublic class Svc(int alpha) {\n    // inside comment\n    public void Run(int x) {\n        int LocalA() => x;\n        _ = LocalA();\n    }\n    public event System.Action Ev { add { void OnA() {} OnA(); } remove {} }\n}\n";
    let pctor_renamed = b"namespace P;\npublic class Svc(int beta) {\n    public void Run(int x) {\n        int LocalA() => x;\n        _ = LocalA();\n    }\n    public event System.Action Ev { add { void OnA() {} OnA(); } remove {} }\n}\n";
    let param_renamed = b"namespace P;\npublic class Svc(int alpha) {\n    public void Run(int y) {\n        int LocalA() => y;\n        _ = LocalA();\n    }\n    public event System.Action Ev { add { void OnA() {} OnA(); } remove {} }\n}\n";
    let barrier_renamed = b"namespace P;\npublic class Svc(int alpha) {\n    public void Run(int x) {\n        int LocalB() => x;\n        _ = LocalB();\n    }\n    public event System.Action Ev { add { void OnA() {} OnA(); } remove {} }\n}\n";
    let event_barrier_renamed = b"namespace P;\npublic class Svc(int alpha) {\n    public void Run(int x) {\n        int LocalA() => x;\n        _ = LocalA();\n    }\n    public event System.Action Ev { add { void OnB() {} OnB(); } remove {} }\n}\n";

    let eb = extract_csharp_file("Svc.cs", base);
    let ec = extract_csharp_file("Svc.cs", with_comments);
    let ep = extract_csharp_file("Svc.cs", pctor_renamed);
    let em = extract_csharp_file("Svc.cs", param_renamed);
    let ebar = extract_csharp_file("Svc.cs", barrier_renamed);
    let eev = extract_csharp_file("Svc.cs", event_barrier_renamed);

    // Pure comment/blank-line edits keep both body_fp and resolution_fp invariant
    assert_eq!(eb.body_fp, ec.body_fp);
    assert_eq!(eb.resolution_fp, ec.resolution_fp);

    // Metadata changes invalidate resolution_fp
    assert_ne!(eb.resolution_fp, ep.resolution_fp);
    assert_ne!(eb.resolution_fp, em.resolution_fp);
    assert_ne!(eb.resolution_fp, ebar.resolution_fp);
    assert_ne!(eb.resolution_fp, eev.resolution_fp);

    // Barrier changes also invalidate body_fp
    assert_ne!(eb.body_fp, ebar.body_fp);
    assert_ne!(eb.body_fp, eev.body_fp);
}

#[test]
fn p2b3_csa_r05_nested_type_qualification_collisions() {
    let resolver = UnifiedSymbolResolver::new();

    // 1. Owner Control 1: class Host { class Item {} void F(Item x) {} void F(Host.Item x) {} }
    let src1 = b"\
class Host {
    class Item {}
    void F(Item x) {}
    void F(Host.Item x) {}
}
";
    let ext1 = extract_csharp_file("R05Host.cs", src1);
    let f1s: Vec<_> = ext1.symbols.iter().filter(|s| s.name == "F").collect();
    assert_eq!(f1s.len(), 2);
    assert_eq!(
        f1s[0].callable.as_ref().unwrap().params[0].ty.normalized_source,
        "Item"
    );
    assert_eq!(
        f1s[1].callable.as_ref().unwrap().params[0].ty.normalized_source,
        "Host.Item"
    );
    for s in f1s {
        assert_eq!(s.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
        assert!(s.semantic_collision_detected);
        assert!(s.key.has_ordinal_discriminator());
        assert!(resolver
            .build_anchor_from_bytes("R05Host.cs", src1, Some(&s.key.to_canonical_string()))
            .is_err());
    }

    // 2. Owner Control 2: explicit-interface method, property, and event with nested interface I vs Host.I
    let src2 = b"\
class Host {
    public interface I {
        void Run();
        int Val { get; }
        event System.Action Ev;
    }
    class Impl : I {
        void I.Run() {}
        void Host.I.Run() {}
        int I.Val => 1;
        int Host.I.Val => 2;
        event System.Action I.Ev { add {} remove {} }
        event System.Action Host.I.Ev { add {} remove {} }
    }
}
";
    let ext2 = extract_csharp_file("R05Iface.cs", src2);
    let impl_members: Vec<_> = ext2
        .symbols
        .iter()
        .filter(|s| s.container.as_deref() == Some("Host.Impl"))
        .collect();
    assert_eq!(impl_members.len(), 6);
    for m in impl_members {
        assert_eq!(
            m.identity_stability,
            IrIdentityStability::SnapshotOrdinalOnly,
            "Host.Impl.{} ({}) must downgrade",
            m.name,
            m.kind
        );
        assert!(m.semantic_collision_detected);
        assert!(m.key.has_ordinal_discriminator());
        assert!(resolver
            .build_anchor_from_bytes("R05Iface.cs", src2, Some(&m.key.to_canonical_string()))
            .is_err());
    }

    // 3. Nested generic qualification: Outer<T>.Item vs Item (collides) vs Outer<int>.Item (distinct)
    let src_gen = b"\
class Outer<T> {
    public class Item {}
    public interface I<U> {
        void Run();
        int Val { get; }
        event System.Action Ev;
    }
    public class Inner<U> : I<U> {
        void F(Item x) {}
        void F(Outer<T>.Item x) {}
        void G(Item x) {}
        void G(Outer<int>.Item x) {}
        void I<U>.Run() {}
        void Outer<T>.I<U>.Run() {}
        int I<object>.Val => 1;
        int Outer<T>.I<dynamic>.Val => 2;
        event System.Action I<object>.Ev { add {} remove {} }
        event System.Action Outer<T>.I<dynamic>.Ev { add {} remove {} }
    }
}
";
    let ext_gen = extract_csharp_file("R05Gen.cs", src_gen);
    for s in ext_gen
        .symbols
        .iter()
        .filter(|s| s.container.as_deref() == Some("Outer`1.Inner`1") && s.name == "F")
    {
        assert_eq!(s.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
        assert!(s.semantic_collision_detected);
    }
    for s in ext_gen
        .symbols
        .iter()
        .filter(|s| s.container.as_deref() == Some("Outer`1.Inner`1") && s.name == "G")
    {
        assert_eq!(s.identity_stability, IrIdentityStability::DurableCanonical);
        assert!(!s.semantic_collision_detected);
    }
    for s in ext_gen.symbols.iter().filter(|s| {
        s.container.as_deref() == Some("Outer`1.Inner`1")
            && matches!(
                s.kind.as_str(),
                "explicit_interface_method"
                    | "explicit_interface_property"
                    | "explicit_interface_event"
            )
    }) {
        assert_eq!(
            s.identity_stability,
            IrIdentityStability::SnapshotOrdinalOnly,
            "generic nested explicit interface {} must downgrade",
            s.name
        );
        assert!(s.semantic_collision_detected);
    }

    // 4. Multi-level & namespace nested qualification
    let ext_multi = extract_csharp_file(
        "R05Multi.cs",
        b"namespace Ns;\nclass Outer { class Mid { class Item {} class Sub {\n\
          void F(Item x) {}\nvoid F(Mid.Item x) {}\nvoid F(Outer.Mid.Item x) {}\nvoid F(Ns.Outer.Mid.Item x) {}\n\
          } } }\n",
    );
    let mfs: Vec<_> = ext_multi.symbols.iter().filter(|s| s.name == "F").collect();
    assert_eq!(mfs.len(), 4);
    for s in mfs {
        assert_eq!(s.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
        assert!(s.semantic_collision_detected);
    }

    // 5. Demonstrably distinct nested types remain DurableCanonical; Host.A.Item vs A.Item collides; inner shadowing isolates
    let ext_dist = extract_csharp_file(
        "R05Dist.cs",
        b"class Host {\n\
            class A { public class Item {} }\n\
            class B { public class Item {} }\n\
            class Item {}\n\
            void F(A.Item x) {}\n\
            void F(B.Item x) {}\n\
            void G(Item x) {}\n\
            void G(A.Item x) {}\n\
            void H(A.Item x) {}\n\
            void H(Host.A.Item x) {}\n\
            class Sub {\n\
                class Item {}\n\
                void K(Item x) {}\n\
                void K(Host.Item x) {}\n\
                void L(Item x) {}\n\
                void L(Sub.Item x) {}\n\
            }\n\
          }\n",
    );
    for name in ["F", "G", "K"] {
        for s in ext_dist.symbols.iter().filter(|s| s.name == name) {
            assert_eq!(
                s.identity_stability,
                IrIdentityStability::DurableCanonical,
                "{name} must stay DurableCanonical"
            );
        }
    }
    for name in ["H", "L"] {
        for s in ext_dist.symbols.iter().filter(|s| s.name == name) {
            assert_eq!(
                s.identity_stability,
                IrIdentityStability::SnapshotOrdinalOnly,
                "{name} must downgrade"
            );
        }
    }

    // 6. `using static` nested type qualification & mixed `global::System.Nullable<System.Int32>`
    let ext_us = extract_csharp_file(
        "R05UsingStatic.cs",
        b"class Host { public class Item {} }\nusing static Host;\nclass C {\n\
          void F(Item x) {}\nvoid F(Host.Item x) {}\n\
          void N(int? x) {}\nvoid N(global::System.Nullable<System.Int32> x) {}\n}\n",
    );
    for s in ext_us.symbols.iter().filter(|s| s.name == "F" || s.name == "N") {
        assert_eq!(s.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
        assert!(s.semantic_collision_detected);
    }
}

#[test]
fn p2b3_csa_r06_partial_declaration_compatibility() {
    let resolver = UnifiedSymbolResolver::new();

    // Incompatible partial controls (including all 3 Owner controls + variance + modifier conflicts)
    for (fname, code) in [
        (
            "R06TParamRename.cs",
            b"partial class Box<T> { public void A() {} }\npartial class Box<U> { public void B() {} }\n".as_slice(),
        ),
        (
            "R06ConstraintConflict.cs",
            b"partial class Box<T> where T : class { public void A() {} }\npartial class Box<T> where T : struct { public void B() {} }\n".as_slice(),
        ),
        (
            "R06TwoPrimaryCtors.cs",
            b"partial class Widget(int x) { public void A() {} }\npartial class Widget(string y) { public void B() {} }\n".as_slice(),
        ),
        (
            "R06TwoIdenticalPrimaryCtors.cs",
            b"partial class Widget(int x) { public void A() {} }\npartial class Widget(int x) { public void B() {} }\n".as_slice(),
        ),
        (
            "R06VarianceConflict.cs",
            b"partial interface IProd<out T> { T A(); }\npartial interface IProd<in T> { void B(T x); }\n".as_slice(),
        ),
        (
            "R06AbstractSealed.cs",
            b"abstract partial class C1 { public void A() {} }\nsealed partial class C1 { public void B() {} }\n".as_slice(),
        ),
        (
            "R06ReadonlyStruct.cs",
            b"readonly partial struct S1 { public void A() {} }\npartial struct S1 { public void B() {} }\n".as_slice(),
        ),
    ] {
        let ext = extract_csharp_file(fname, code);
        let types: Vec<_> = ext.symbols.iter().filter(|s| s.type_meta.is_some()).collect();
        assert_eq!(types.len(), 2, "expected 2 type parts in {fname}");
        for t in types {
            assert_eq!(
                t.type_meta.as_ref().unwrap().decl_conflict,
                CsTypeDeclConflict::IncompatibleDeclarationConflict,
                "expected IncompatibleDeclarationConflict in {fname}"
            );
        }
        for s in &ext.symbols {
            assert_eq!(
                s.identity_stability,
                IrIdentityStability::SnapshotOrdinalOnly,
                "{fname}::{} must downgrade",
                s.name
            );
            assert!(s.semantic_collision_detected);
            assert!(s.key.has_ordinal_discriminator());
            assert!(resolver
                .build_anchor_from_bytes(fname, code, Some(&s.key.to_canonical_string()))
                .is_err());
        }
    }

    // Valid compatible partial positive controls
    for (fname, code) in [
        (
            "R06ValidGen.cs",
            b"partial class Box<T> { public void A() {} }\npartial class Box<T> { public void B() {} }\n".as_slice(),
        ),
        (
            "R06ValidOmittedWhere.cs",
            b"partial class Box<T> where T : class { public void A() {} }\npartial class Box<T> { public void B() {} }\n".as_slice(),
        ),
        (
            "R06ValidReorderedWhere.cs",
            b"partial class Box<T> where T : class, new() { public void A() {} }\npartial class Box<T> where T : new(), class { public void B() {} }\n".as_slice(),
        ),
        (
            "R06ValidSinglePrimaryCtor.cs",
            b"partial class Widget(int x) { public void A() {} }\npartial class Widget { public void B() {} }\n".as_slice(),
        ),
    ] {
        let ext = extract_csharp_file(fname, code);
        let parts: Vec<_> = ext
            .symbols
            .iter()
            .enumerate()
            .filter(|(_, s)| s.type_meta.is_some())
            .collect();
        assert_eq!(parts.len(), 2, "expected 2 parts in {fname}");
        for (_, p) in &parts {
            assert_eq!(
                p.type_meta.as_ref().unwrap().decl_conflict,
                CsTypeDeclConflict::SameFileCompatiblePartial,
                "expected SameFileCompatiblePartial in {fname}"
            );
            assert_eq!(p.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
        }
        let a = ext.symbols.iter().find(|s| s.name == "A").unwrap();
        let b = ext.symbols.iter().find(|s| s.name == "B").unwrap();
        assert_eq!(a.owner_type_symbol_idx, Some(parts[0].0));
        assert_eq!(b.owner_type_symbol_idx, Some(parts[1].0));
        assert_eq!(a.identity_stability, IrIdentityStability::DurableCanonical);
        assert_eq!(b.identity_stability, IrIdentityStability::DurableCanonical);
    }
}

#[test]
fn p2b3_csa_r07_comparison_budget_exhaustion_fails_closed() {
    let resolver = UnifiedSymbolResolver::new();

    // 1. Deep 10-level generic nesting with object/dynamic leaf (methods + explicit-interface property)
    let deep_gen_src = b"\
class B<T> {}
interface I<T> { int Val { get; } }
class C : I<B<B<B<B<B<B<B<B<B<B<object>>>>>>>>>>> {
    void F(B<B<B<B<B<B<B<B<B<B<object>>>>>>>>>> x) {}
    void F(B<B<B<B<B<B<B<B<B<B<dynamic>>>>>>>>>> x) {}
    int I<B<B<B<B<B<B<B<B<B<B<object>>>>>>>>>>.Val => 1;
    int I<B<B<B<B<B<B<B<B<B<B<dynamic>>>>>>>>>>.Val => 2;
}
";
    let dg_ext = extract_csharp_file("R07DeepGen.cs", deep_gen_src);
    assert_eq!(dg_ext.symbols.len(), 8);
    for s in dg_ext
        .symbols
        .iter()
        .filter(|s| s.container.as_deref() == Some("C"))
    {
        assert_eq!(
            s.identity_stability,
            IrIdentityStability::SnapshotOrdinalOnly,
            "deep generic member {} must fail closed",
            s.name
        );
        if s.name == "F" {
            assert!(s.semantic_collision_detected);
        }
        assert!(s.key.has_ordinal_discriminator());
        assert!(resolver
            .build_anchor_from_bytes("R07DeepGen.cs", deep_gen_src, Some(&s.key.to_canonical_string()))
            .is_err());
    }

    // 2. Equivalent 10-level nested qualifications exceeding depth budget
    let deep_qual_src = b"\
class L1 { class L2 { class L3 { class L4 { class L5 { class L6 { class L7 { class L8 { class L9 { class L10 {
    public class Item {}
    public interface I { void Run(); int Val { get; } }
    class Impl : I {
        void F(Item x) {}
        void F(L1.L2.L3.L4.L5.L6.L7.L8.L9.L10.Item x) {}
        void I.Run() {}
        void L1.L2.L3.L4.L5.L6.L7.L8.L9.L10.I.Run() {}
        int I.Val => 1;
        int L1.L2.L3.L4.L5.L6.L7.L8.L9.L10.I.Val => 2;
    }
} } } } } } } } } }
";
    let dq_ext = extract_csharp_file("R07DeepQual.cs", deep_qual_src);
    assert_eq!(dq_ext.symbols.len(), 21);
    let impl_members: Vec<_> = dq_ext
        .symbols
        .iter()
        .filter(|s| s.container.as_deref() == Some("L1.L2.L3.L4.L5.L6.L7.L8.L9.L10.Impl"))
        .collect();
    assert_eq!(impl_members.len(), 6);
    for m in impl_members {
        assert_eq!(
            m.identity_stability,
            IrIdentityStability::SnapshotOrdinalOnly,
            "deep qualified {} ({}) must fail closed",
            m.name,
            m.kind
        );
        assert!(m.semantic_collision_detected);
        assert!(m.key.has_ordinal_discriminator());
        assert!(resolver
            .build_anchor_from_bytes("R07DeepQual.cs", deep_qual_src, Some(&m.key.to_canonical_string()))
            .is_err());
    }

    // 3. Deeply nested types WITH an independently proven distinguishing component stay DurableCanonical
    let dist_src = b"\
class B<T> {}
class Pair<A, C> {}
class L1 { class L2 { class L3 { class L4 { class L5 { class L6 { class L7 { class L8 { class L9 { class L10 {
    public class Item {}
    void F(B<B<B<B<B<B<B<B<B<B<object>>>>>>>>>> a, int b) {}
    void F(B<B<B<B<B<B<B<B<B<B<dynamic>>>>>>>>>> a, string b) {}
    void G(Pair<B<B<B<B<B<B<B<B<B<B<object>>>>>>>>>>, int> x) {}
    void G(Pair<B<B<B<B<B<B<B<B<B<B<dynamic>>>>>>>>>>, string> x) {}
    void H(L1.L2.L3.L4.L5.L6.L7.L8.L9.L10.Item a, int b) {}
    void H(Item a, string b) {}
} } } } } } } } } }
";
    let dist_ext = extract_csharp_file("R07Distinguishing.cs", dist_src);
    assert_eq!(dist_ext.symbols.len(), 19);
    for m in dist_ext
        .symbols
        .iter()
        .filter(|s| matches!(s.name.as_str(), "F" | "G" | "H"))
    {
        assert_eq!(
            m.identity_stability,
            IrIdentityStability::DurableCanonical,
            "proven distinct overload {} ({}) must remain DurableCanonical",
            m.name,
            m.callable.as_ref().unwrap().normalized_full_sig
        );
        assert!(!m.semantic_collision_detected);
        assert!(!m.key.has_ordinal_discriminator());
        assert!(resolver
            .build_anchor_from_bytes("R07Distinguishing.cs", dist_src, Some(&m.key.to_canonical_string()))
            .is_ok());
    }
}

#[test]
fn p2b3_csa_r08_partial_base_class_compatibility_and_reordered_interfaces() {
    let resolver = UnifiedSymbolResolver::new();

    // 1. Owner control: proven conflicting same-file base classes -> IncompatibleDeclarationConflict
    let owner_ctrl = b"\
class BaseA {}
class BaseB {}
partial class Widget : BaseA { public void A() {} }
partial class Widget : BaseB { public void B() {} }
";
    let oc_ext = extract_csharp_file("R08OwnerCtrl.cs", owner_ctrl);
    assert_eq!(oc_ext.symbols.len(), 6);
    assert_eq!(oc_ext.heritage.len(), 2);
    let oc_widgets: Vec<_> = oc_ext
        .symbols
        .iter()
        .enumerate()
        .filter(|(_, s)| s.name == "Widget")
        .collect();
    assert_eq!(oc_widgets.len(), 2);
    for (w_idx, w) in &oc_widgets {
        assert_eq!(
            w.type_meta.as_ref().unwrap().decl_conflict,
            CsTypeDeclConflict::IncompatibleDeclarationConflict
        );
        assert_eq!(w.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
        assert!(w.semantic_collision_detected);
        assert!(w.key.has_ordinal_discriminator());
        assert!(resolver
            .build_anchor_from_bytes("R08OwnerCtrl.cs", owner_ctrl, Some(&w.key.to_canonical_string()))
            .is_err());
        let h_idx = if *w_idx == oc_widgets[0].0 { 0 } else { 1 };
        assert_eq!(oc_ext.heritage[h_idx].owner_symbol_idx, *w_idx);
        assert_eq!(
            oc_ext.heritage[h_idx].owner_canonical_key,
            w.key.to_canonical_string()
        );
        assert_eq!(oc_ext.heritage[h_idx].base_list_index, 0);
    }
    for m_name in ["A", "B"] {
        let m = oc_ext.symbols.iter().find(|s| s.name == m_name).unwrap();
        assert_eq!(m.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
        assert!(m.semantic_collision_detected);
        assert!(m.key.has_ordinal_discriminator());
        assert!(resolver
            .build_anchor_from_bytes("R08OwnerCtrl.cs", owner_ctrl, Some(&m.key.to_canonical_string()))
            .is_err());
    }

    // 2. Conflicting generic base-class type arguments & conflicting record primary-ctor base
    for (fname, code) in [
        (
            "R08GenBaseConflict.cs",
            b"class Base<T> {}\npartial class Widget : Base<int> { public void A() {} }\npartial class Widget : Base<string> { public void B() {} }\n".as_slice(),
        ),
        (
            "R08RecordBaseConflict.cs",
            b"record BaseA(int X);\nrecord BaseB(int X);\npartial record W(int X) : BaseA(X) { public void A() {} }\npartial record W : BaseB { public void B() {} }\n".as_slice(),
        ),
    ] {
        let ext = extract_csharp_file(fname, code);
        for t in ext
            .symbols
            .iter()
            .filter(|s| matches!(s.name.as_str(), "Widget" | "W"))
        {
            assert_eq!(
                t.type_meta.as_ref().unwrap().decl_conflict,
                CsTypeDeclConflict::IncompatibleDeclarationConflict,
                "expected IncompatibleDeclarationConflict in {fname}"
            );
        }
        for m_name in ["A", "B"] {
            let m = ext.symbols.iter().find(|s| s.name == m_name).unwrap();
            assert_eq!(m.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
            assert!(m.semantic_collision_detected);
        }
    }

    // 3. Unresolved partial class base-list compatibility -> UnresolvedPartialCompatibility + member downgrade
    for (fname, code) in [
        (
            "R08UnresolvedBoth.cs",
            b"partial class Widget : UnknownA { public void A() {} }\npartial class Widget : UnknownB { public void B() {} }\n".as_slice(),
        ),
        (
            "R08KnownAndUnresolved.cs",
            b"class BaseA {}\npartial class Widget : BaseA { public void A() {} }\npartial class Widget : UnknownB { public void B() {} }\n".as_slice(),
        ),
        (
            "R08SameUnresolvedSameScope.cs",
            b"partial class Widget : ExtBase { public void A() {} }\npartial class Widget : ExtBase { public void B() {} }\n".as_slice(),
        ),
    ] {
        let ext = extract_csharp_file(fname, code);
        for t in ext.symbols.iter().filter(|s| s.name == "Widget") {
            assert_eq!(
                t.type_meta.as_ref().unwrap().decl_conflict,
                CsTypeDeclConflict::UnresolvedPartialCompatibility,
                "expected UnresolvedPartialCompatibility in {fname}"
            );
            assert_eq!(t.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
            assert!(t.semantic_collision_detected);
        }
        for m_name in ["A", "B"] {
            let m = ext.symbols.iter().find(|s| s.name == m_name).unwrap();
            assert_eq!(m.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
            assert!(m.semantic_collision_detected);
            assert!(resolver
                .build_anchor_from_bytes(fname, code, Some(&m.key.to_canonical_string()))
                .is_err());
        }
    }

    // 4. Compatible controls & valid reordered-interface-constraint witnesses -> SameFileCompatiblePartial + DurableCanonical members
    for (fname, code) in [
        (
            "R08SameBase.cs",
            b"namespace P;\nclass BaseA {}\npartial class Widget : BaseA { public void A() {} }\npartial class Widget : P.BaseA { public void B() {} }\n".as_slice(),
        ),
        (
            "R08SingleBaseEmptyOther.cs",
            b"class BaseA {}\npartial class Widget : BaseA { public void A() {} }\npartial class Widget { public void B() {} }\n".as_slice(),
        ),
        (
            "R08SingleBaseIfaceOther.cs",
            b"class BaseA {}\ninterface IB {}\npartial class Widget : BaseA { public void A() {} }\npartial class Widget : IB { public void B() {} }\n".as_slice(),
        ),
        (
            "R08SameBaseExtraIfaces.cs",
            b"class BaseA {}\npartial class Widget : BaseA, IExt1 { public void A() {} }\npartial class Widget : BaseA, IExt2 { public void B() {} }\n".as_slice(),
        ),
        (
            "R08SameFileIfaces.cs",
            b"interface IA {}\ninterface IB {}\npartial class Widget : IA { public void A() {} }\npartial class Widget : IB { public void B() {} }\n".as_slice(),
        ),
        (
            "R08PartialStructExtIfaces.cs",
            b"partial struct S : IExtA { public void A() {} }\npartial struct S : IExtB { public void B() {} }\n".as_slice(),
        ),
        (
            "R08PartialIfaceExtIfaces.cs",
            b"partial interface I : IExtA { void A(); }\npartial interface I : IExtB { void B(); }\n".as_slice(),
        ),
        (
            "R06CC1ValidReorderedIfaces.cs",
            b"interface IA {}\ninterface IB {}\npartial class Box<T> where T : IA, IB { public void A() {} }\npartial class Box<T> where T : IB, IA { public void B() {} }\n".as_slice(),
        ),
        (
            "R06CC1ValidPrimaryAndReorderedIfaces.cs",
            b"interface IA {}\ninterface IB {}\npartial class Box2<T> where T : class, IA, IB, new() { public void A() {} }\npartial class Box2<T> where T : class, IB, IA, new() { public void B() {} }\n".as_slice(),
        ),
    ] {
        let ext = extract_csharp_file(fname, code);
        let parts: Vec<_> = ext
            .symbols
            .iter()
            .filter(|s| matches!(s.name.as_str(), "Widget" | "S" | "I" | "Box`1" | "Box2`1"))
            .collect();
        assert_eq!(parts.len(), 2, "expected 2 partial parts in {fname}");
        for p in &parts {
            assert_eq!(
                p.type_meta.as_ref().unwrap().decl_conflict,
                CsTypeDeclConflict::SameFileCompatiblePartial,
                "expected SameFileCompatiblePartial in {fname}"
            );
            assert_eq!(p.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
            assert!(!p.semantic_collision_detected);
        }
        for m_name in ["A", "B"] {
            let m = ext.symbols.iter().find(|s| s.name == m_name).unwrap();
            assert_eq!(
                m.identity_stability,
                IrIdentityStability::DurableCanonical,
                "expected DurableCanonical for {fname}::{m_name}"
            );
            assert!(!m.semantic_collision_detected);
            assert!(resolver
                .build_anchor_from_bytes(fname, code, Some(&m.key.to_canonical_string()))
                .is_ok());
        }
    }
}

#[test]
fn p2b3_csa_r08_residual_constructed_base_lexical_binding_compatibility() {
    let resolver = UnifiedSymbolResolver::new();

    // 1. Exact Owner Counterexample + C2a/C2b/C3/C4 -> UnresolvedPartialCompatibility (or IncompatibleDeclarationConflict for C2a) + member downgrade
    for (fname, code, expected_conflict) in [
        (
            "R08Res_C1_OwnerCounterexample.cs",
            b"namespace A { public class Item {} }\nnamespace B { public class Item {} }\npublic class Base<T> {}\nnamespace P { using A; partial class Widget : Base<Item> { public void RunA() {} } }\nnamespace P { using B; partial class Widget : Base<Item> { public void RunB() {} } }\n".as_slice(),
            CsTypeDeclConflict::UnresolvedPartialCompatibility,
        ),
        (
            "R08Res_C2a_NonGenericUsing.cs",
            b"namespace A { public class Base {} }\nnamespace B { public class Base {} }\nnamespace P { using A; partial class Widget : Base { public void RunA() {} } }\nnamespace P { using B; partial class Widget : Base { public void RunB() {} } }\n".as_slice(),
            CsTypeDeclConflict::UnresolvedPartialCompatibility,
        ),
        (
            "R08Res_C2b_MixedUsingAndQual.cs",
            b"namespace A { public class Item {} }\npublic class Base<T> {}\nnamespace P { using A; partial class Widget : Base<Item> { public void RunA() {} } }\nnamespace P { partial class Widget : Base<A.Item> { public void RunB() {} } }\n".as_slice(),
            CsTypeDeclConflict::UnresolvedPartialCompatibility,
        ),
        (
            "R08Res_C3_ObjectVsDynamic.cs",
            b"public class Base<T> {}\npartial class Widget : Base<object> { public void RunA() {} }\npartial class Widget : Base<dynamic> { public void RunB() {} }\n".as_slice(),
            CsTypeDeclConflict::UnresolvedPartialCompatibility,
        ),
        (
            "R08Res_C4_UnresolvedUsing.cs",
            b"public class Base<T> {}\nnamespace P { using A; partial class Widget : Base<ExtT> { public void RunA() {} } }\nnamespace P { using B; partial class Widget : Base<ExtT> { public void RunB() {} } }\n".as_slice(),
            CsTypeDeclConflict::UnresolvedPartialCompatibility,
        ),
        (
            "R08Res_K1_DistinctQual.cs",
            b"namespace A { public class Item {} }\nnamespace B { public class Item {} }\npublic class Base<T> {}\nnamespace P { partial class Widget : Base<A.Item> { public void RunA() {} } partial class Widget : Base<B.Item> { public void RunB() {} } }\n".as_slice(),
            CsTypeDeclConflict::IncompatibleDeclarationConflict,
        ),
        (
            "R08Res_P1_SameUsing.cs",
            b"namespace A { public class Item {} }\npublic class Base<T> {}\nnamespace P { using A; partial class Widget : Base<Item> { public void RunA() {} } }\nnamespace P { using A; partial class Widget : Base<Item> { public void RunB() {} } }\n".as_slice(),
            CsTypeDeclConflict::UnresolvedPartialCompatibility,
        ),
    ] {
        let ext = extract_csharp_file(fname, code);
        let widgets: Vec<_> = ext
            .symbols
            .iter()
            .enumerate()
            .filter(|(_, s)| s.name == "Widget")
            .collect();
        assert_eq!(widgets.len(), 2, "expected 2 Widget parts in {fname}");
        assert_eq!(ext.heritage.len(), 2, "expected 2 heritage records in {fname}");

        for (i, (w_idx, w)) in widgets.iter().enumerate() {
            assert_eq!(
                w.type_meta.as_ref().unwrap().decl_conflict,
                expected_conflict,
                "unexpected decl_conflict in {fname}"
            );
            assert_eq!(w.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
            assert!(w.semantic_collision_detected);
            assert!(w.key.has_ordinal_discriminator());
            assert!(resolver
                .build_anchor_from_bytes(fname, code, Some(&w.key.to_canonical_string()))
                .is_err());
            assert_eq!(ext.heritage[i].owner_symbol_idx, *w_idx);
            assert_eq!(ext.heritage[i].owner_canonical_key, w.key.to_canonical_string());
            assert_eq!(ext.heritage[i].base_list_index, 0);
        }

        let run_a = ext.symbols.iter().find(|s| s.name == "RunA").unwrap();
        let run_b = ext.symbols.iter().find(|s| s.name == "RunB").unwrap();
        assert_eq!(run_a.owner_type_symbol_idx, Some(widgets[0].0));
        assert_eq!(run_b.owner_type_symbol_idx, Some(widgets[1].0));
        for m in [run_a, run_b] {
            assert_eq!(
                m.identity_stability,
                IrIdentityStability::SnapshotOrdinalOnly,
                "{fname}::{} must downgrade",
                m.name
            );
            assert!(m.semantic_collision_detected);
            assert!(m.key.has_ordinal_discriminator());
            assert!(resolver
                .build_anchor_from_bytes(fname, code, Some(&m.key.to_canonical_string()))
                .is_err());
        }
        println!(
            "FINAL_NEG {fname} conflict={:?} run_a={:?} run_b={:?}",
            widgets[0].1.type_meta.as_ref().unwrap().decl_conflict,
            run_a.identity_stability,
            run_b.identity_stability
        );
    }

    // 2. Demonstrably compatible companion controls -> SameFileCompatiblePartial + DurableCanonical members
    for (fname, code) in [
        (
            "R08Res_P2_DiffUsingExplicitQual.cs",
            b"namespace A { public class Item {} }\nnamespace B { public class Item {} }\npublic class Base<T> {}\nnamespace P { using A; partial class Widget : Base<A.Item> { public void RunA() {} } }\nnamespace P { using B; partial class Widget : Base<A.Item> { public void RunB() {} } }\n".as_slice(),
        ),
        (
            "R08Res_P3_QualAndUnqualSameNs.cs",
            b"namespace P { public class Item {} public class Base<T> {} partial class Widget : Base<Item> { public void RunA() {} } partial class Widget : P.Base<P.Item> { public void RunB() {} } }\n".as_slice(),
        ),
        (
            "R08Res_P4_TypeBinderDiffUsing.cs",
            b"public class Base<T> {}\nnamespace P { using A; partial class Widget<T> : Base<T> { public void RunA() {} } }\nnamespace P { using B; partial class Widget<T> : Base<T> { public void RunB() {} } }\n".as_slice(),
        ),
    ] {
        let ext = extract_csharp_file(fname, code);
        let widgets: Vec<_> = ext
            .symbols
            .iter()
            .enumerate()
            .filter(|(_, s)| s.name == "Widget" || s.name == "Widget`1")
            .collect();
        assert_eq!(widgets.len(), 2, "expected 2 Widget parts in {fname}");
        for (_, w) in &widgets {
            assert_eq!(
                w.type_meta.as_ref().unwrap().decl_conflict,
                CsTypeDeclConflict::SameFileCompatiblePartial,
                "expected SameFileCompatiblePartial in {fname}"
            );
            assert_eq!(w.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
            assert!(!w.semantic_collision_detected);
        }
        let run_a = ext.symbols.iter().find(|s| s.name == "RunA").unwrap();
        let run_b = ext.symbols.iter().find(|s| s.name == "RunB").unwrap();
        assert_eq!(run_a.owner_type_symbol_idx, Some(widgets[0].0));
        assert_eq!(run_b.owner_type_symbol_idx, Some(widgets[1].0));
        for m in [run_a, run_b] {
            assert_eq!(
                m.identity_stability,
                IrIdentityStability::DurableCanonical,
                "{fname}::{} must stay DurableCanonical",
                m.name
            );
            assert!(!m.semantic_collision_detected);
            assert!(resolver
                .build_anchor_from_bytes(fname, code, Some(&m.key.to_canonical_string()))
                .is_ok());
        }
        println!(
            "FINAL_POS {fname} conflict={:?} run_a={:?} run_b={:?}",
            widgets[0].1.type_meta.as_ref().unwrap().decl_conflict,
            run_a.identity_stability,
            run_b.identity_stability
        );
    }
}

#[test]
fn p2b3_csa_r08_conservative_admission_freeze() {
    let resolver = UnifiedSymbolResolver::new();

    for (fname, code) in [
        (
            "F1_GenericQualConflict.cs",
            b"class Outer<T> { public class Base {} }\npartial class Widget : Outer<int>.Base { public void A() {} }\npartial class Widget : Outer<string>.Base { public void B() {} }\n".as_slice(),
        ),
        (
            "F2_GenericQualSame.cs",
            b"class Outer<T> { public class Base {} }\npartial class Widget : Outer<int>.Base { public void A() {} }\npartial class Widget : Outer<int>.Base { public void B() {} }\n".as_slice(),
        ),
        (
            "F3_ContextualSystemInt32.cs",
            b"class Base<T> {}\npartial class Widget : Base<int> { public void A() {} }\npartial class Widget : Base<System.Int32> { public void B() {} }\n".as_slice(),
        ),
        (
            "F4_UsingSystemInt32.cs",
            b"using System;\nclass Base<T> {}\npartial class Widget : Base<int> { public void A() {} }\npartial class Widget : Base<Int32> { public void B() {} }\n".as_slice(),
        ),
        (
            "F5_ContextualSystemNullable.cs",
            b"class Base<T> {}\npartial class Widget : Base<int?> { public void A() {} }\npartial class Widget : Base<System.Nullable<int>> { public void B() {} }\n".as_slice(),
        ),
        (
            "F6_DynamicBoth.cs",
            b"class Base<T> {}\npartial class Widget : Base<dynamic> { public void A() {} }\npartial class Widget : Base<dynamic> { public void B() {} }\n".as_slice(),
        ),
        (
            "F7_BudgetExhausted.cs",
            b"class B<T> {}\npartial class Widget : B<B<B<B<B<B<B<B<B<B<int>>>>>>>>>> { public void A() {} }\npartial class Widget : B<B<B<B<B<B<B<B<B<B<int>>>>>>>>>> { public void B() {} }\n".as_slice(),
        ),
    ] {
        let ext = extract_csharp_file(fname, code);
        let widgets: Vec<_> = ext
            .symbols
            .iter()
            .enumerate()
            .filter(|(_, s)| s.name == "Widget")
            .collect();
        assert_eq!(widgets.len(), 2, "expected 2 Widget parts in {fname}");
        assert_eq!(ext.heritage.len(), 2, "expected 2 heritage records in {fname}");
        for (i, (w_idx, w)) in widgets.iter().enumerate() {
            assert_eq!(
                w.type_meta.as_ref().unwrap().decl_conflict,
                CsTypeDeclConflict::UnresolvedPartialCompatibility,
                "expected UnresolvedPartialCompatibility in {fname}"
            );
            assert_eq!(w.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
            assert!(w.semantic_collision_detected);
            assert!(w.key.has_ordinal_discriminator());
            assert!(resolver
                .build_anchor_from_bytes(fname, code, Some(&w.key.to_canonical_string()))
                .is_err());
            assert_eq!(ext.heritage[i].owner_symbol_idx, *w_idx);
            assert_eq!(ext.heritage[i].owner_canonical_key, w.key.to_canonical_string());
        }
        let a = ext.symbols.iter().find(|s| s.name == "A").unwrap();
        let b = ext.symbols.iter().find(|s| s.name == "B").unwrap();
        assert_eq!(a.owner_type_symbol_idx, Some(widgets[0].0));
        assert_eq!(b.owner_type_symbol_idx, Some(widgets[1].0));
        for m in [a, b] {
            assert_eq!(m.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
            assert!(m.semantic_collision_detected);
            assert!(m.key.has_ordinal_discriminator());
            assert!(resolver
                .build_anchor_from_bytes(fname, code, Some(&m.key.to_canonical_string()))
                .is_err());
        }
        println!(
            "FINAL_FREEZE_UNRES {fname} conflict={:?} a={:?} b={:?}",
            widgets[0].1.type_meta.as_ref().unwrap().decl_conflict,
            a.identity_stability,
            b.identity_stability
        );
    }

    for (fname, code) in [
        (
            "FP1_GlobalSystemInt32Direct.cs",
            b"class Base<T> {}\npartial class Widget : Base<int> { public void A() {} }\npartial class Widget : Base<global::System.Int32> { public void B() {} }\n".as_slice(),
        ),
        (
            "FP2_GlobalSystemNullableDirect.cs",
            b"class Base<T> {}\npartial class Widget : Base<int?> { public void A() {} }\npartial class Widget : Base<global::System.Nullable<int>> { public void B() {} }\n".as_slice(),
        ),
    ] {
        let ext = extract_csharp_file(fname, code);
        let widgets: Vec<_> = ext
            .symbols
            .iter()
            .enumerate()
            .filter(|(_, s)| s.name == "Widget")
            .collect();
        assert_eq!(widgets.len(), 2);
        for (_, w) in &widgets {
            assert_eq!(
                w.type_meta.as_ref().unwrap().decl_conflict,
                CsTypeDeclConflict::SameFileCompatiblePartial
            );
            assert!(!w.semantic_collision_detected);
        }
        let a = ext.symbols.iter().find(|s| s.name == "A").unwrap();
        let b = ext.symbols.iter().find(|s| s.name == "B").unwrap();
        for m in [a, b] {
            assert_eq!(m.identity_stability, IrIdentityStability::DurableCanonical);
            assert!(!m.semantic_collision_detected);
            assert!(resolver
                .build_anchor_from_bytes(fname, code, Some(&m.key.to_canonical_string()))
                .is_ok());
        }
        println!(
            "FINAL_FREEZE_COMPAT {fname} conflict={:?} a={:?} b={:?}",
            widgets[0].1.type_meta.as_ref().unwrap().decl_conflict,
            a.identity_stability,
            b.identity_stability
        );
    }
}

#[test]
fn p2b3_csb_single_parse_count_and_zero_reparse_on_hydration() {
    use priornoesis_graph::csharp_lang::{csharp_thread_parse_stats, reset_csharp_thread_parse_stats};
    use priornoesis_graph::CSharpGraphBuilder;
    use std::collections::{BTreeMap, BTreeSet};

    let mut manifests = BTreeMap::new();
    manifests.insert(
        "App.csproj".to_string(),
        b"<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>\n".to_vec(),
    );
    let mut sources = BTreeMap::new();
    sources.insert(
        "A.cs".to_string(),
        b"namespace App;\npublic class A { public int Val() => 1; }\n".to_vec(),
    );
    sources.insert(
        "B.cs".to_string(),
        b"namespace App;\npublic class B { public void Run(A a) { a.Val(); } }\n".to_vec(),
    );

    reset_csharp_thread_parse_stats();
    let mut builder = CSharpGraphBuilder::build_from_sources_and_manifests(&sources, &manifests);
    assert_eq!(
        csharp_thread_parse_stats().file_parse_calls,
        2,
        "must parse each .cs file exactly once on cold build (D-CS-B1)"
    );
    assert!(builder.graph().edges.iter().any(|e| {
        e.relation == priornoesis_graph::RelationKind::Calls
            && e.src == "B.cs::App.B.Run#method#596e8c8c5e3a5799"
            && e.dst == "A.cs::App.A.Val#method#63eb37c69147b32f"
    }) || builder.graph().edges.iter().any(|e| {
        e.relation == priornoesis_graph::RelationKind::Calls
            && e.src.starts_with("B.cs::App.B.Run#method#")
            && e.dst.starts_with("A.cs::App.A.Val#method#")
    }));

    reset_csharp_thread_parse_stats();
    let mut upd = BTreeMap::new();
    upd.insert(
        "A.cs".to_string(),
        b"namespace App;\npublic class A { public int Val() => 2; }\n".to_vec(),
    );
    let rep = builder
        .apply_changes(&upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert_eq!(rep.parse_call_count, 1);
    assert_eq!(csharp_thread_parse_stats().file_parse_calls, 1);
}

#[test]
fn p2b3_csb_c01_project_membership_unbounded_fallback_and_non_transitivity() {
    use priornoesis_graph::{CSharpGraphBuilder, RelationKind, UnresolvedRefReason};
    use priornoesis_graph::ir::IrResolutionCompleteness;
    use std::collections::BTreeMap;

    let sdk_proj = b"<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>\n";
    let sdk_ref_b = b"<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><ProjectReference Include=\"../B/B.csproj\" /></ItemGroup></Project>\n";
    let sdk_ref_c = b"<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><ProjectReference Include=\"../C/C.csproj\" /></ItemGroup></Project>\n";

    // 1. Direct vs transitive ProjectReference (A -> B -> C): A sees B, NOT C (D-CS-4)
    let mut manifests = BTreeMap::new();
    manifests.insert("A/A.csproj".to_string(), sdk_ref_b.to_vec());
    manifests.insert("B/B.csproj".to_string(), sdk_ref_c.to_vec());
    manifests.insert("C/C.csproj".to_string(), sdk_proj.to_vec());

    let mut sources = BTreeMap::new();
    sources.insert(
        "C/CType.cs".to_string(),
        b"namespace NsC;\npublic class CType { public void Ping() {} }\n".to_vec(),
    );
    sources.insert(
        "B/BType.cs".to_string(),
        b"namespace NsB;\nusing NsC;\npublic class BType { public void UseC(CType c) { c.Ping(); } }\n".to_vec(),
    );
    sources.insert(
        "A/AType.cs".to_string(),
        b"namespace NsA;\nusing NsB;\nusing NsC;\npublic class AType { public void UseBC(BType b, CType c) { b.Ping(); c.Ping(); } }\n".to_vec(),
    );
    // Orphan retains same-file resolution (D-CS-1)
    sources.insert(
        "Orphan/Orph.cs".to_string(),
        b"namespace Orph;\npublic class O { public void M() {} public void Go() { M(); } }\n".to_vec(),
    );

    let g = CSharpGraphBuilder::build_from_sources_and_manifests(&sources, &manifests);
    let ir = g.graph();
    // Owner Adjudication R02-ADJ-2: original B/BType.cs (`namespace NsB;\nusing NsC;`) has a relative
    // using inside a file-scoped namespace body, so under R02 Option 2 + Option A1 it is
    // conservatively unresolved (IncompleteScope).
    let b_use_c = ir
        .nodes
        .keys()
        .find(|k| k.starts_with("B/BType.cs::NsB.BType.UseC#method#"))
        .unwrap()
        .clone();
    let c_ping = ir
        .nodes
        .keys()
        .find(|k| k.starts_with("C/CType.cs::NsC.CType.Ping#method#"))
        .unwrap()
        .clone();
    assert!(
        !ir.edges
            .iter()
            .any(|e| e.relation == RelationKind::Calls && e.src == b_use_c && e.dst == c_ping),
        "R02-ADJ-2: relative using inside file-scoped namespace NsB must remain conservatively unresolved"
    );
    assert!(
        ir.unresolved_references.iter().any(|u| {
            u.file == "B/BType.cs"
                && u.enclosing_symbol.as_deref() == Some(b_use_c.as_str())
                && matches!(u.reason, UnresolvedRefReason::UnboundName)
        }),
        "R02-ADJ-2: BType.UseC must record IncompleteScope"
    );
    assert!(!ir.edges.iter().any(|e| {
        e.relation == RelationKind::Calls && e.src.contains("AType.UseBC") && e.dst.contains("CType.Ping")
    }), "D-CS-4: transitive ProjectReference A -> B -> C must NOT resolve");
    assert!(ir.edges.iter().any(|e| {
        e.relation == RelationKind::Calls && e.src.contains("O.Go") && e.dst.contains("O.M")
    }), "D-CS-1: orphan retains same-file resolution");

    // R02-ADJ-2 Positive Companions (both compilation-unit using and explicit global:: using):
    // B -> C resolves to exact CType.Ping canonical key while A -> B -> C remains non-transitive.
    for (label, b_src, a_src) in [
        (
            "compilation_unit_using",
            b"using NsC;\nnamespace NsB;\npublic class BType { public void UseC(CType c) { c.Ping(); } }\n".to_vec(),
            b"using NsB;\nusing NsC;\nnamespace NsA;\npublic class AType { public void UseBC(BType b, CType c) { b.Ping(); c.Ping(); } }\n".to_vec(),
        ),
        (
            "explicit_global_using",
            b"namespace NsB;\nusing global::NsC;\npublic class BType { public void UseC(CType c) { c.Ping(); } }\n".to_vec(),
            b"namespace NsA;\nusing global::NsB;\nusing global::NsC;\npublic class AType { public void UseBC(BType b, CType c) { b.Ping(); c.Ping(); } }\n".to_vec(),
        ),
    ] {
        let mut comp_sources = sources.clone();
        comp_sources.insert("B/BType.cs".to_string(), b_src);
        comp_sources.insert("A/AType.cs".to_string(), a_src);
        let g_comp = CSharpGraphBuilder::build_from_sources_and_manifests(&comp_sources, &manifests);
        let ir_comp = g_comp.graph();
        let comp_b_use_c = ir_comp
            .nodes
            .keys()
            .find(|k| k.starts_with("B/BType.cs::NsB.BType.UseC#method#"))
            .unwrap();
        let comp_c_ping = ir_comp
            .nodes
            .keys()
            .find(|k| k.starts_with("C/CType.cs::NsC.CType.Ping#method#"))
            .unwrap();
        let comp_a_use_bc = ir_comp
            .nodes
            .keys()
            .find(|k| k.starts_with("A/AType.cs::NsA.AType.UseBC#method#"))
            .unwrap();
        assert!(
            ir_comp.edges.iter().any(|e| {
                e.relation == RelationKind::Calls && e.src == *comp_b_use_c && e.dst == *comp_c_ping
            }),
            "R02-ADJ-2 companion ({label}) must resolve BType.UseC -> exact CType.Ping"
        );
        assert!(
            !ir_comp.edges.iter().any(|e| {
                e.relation == RelationKind::Calls && e.src == *comp_a_use_bc && e.dst == *comp_c_ping
            }),
            "R02-ADJ-2 companion ({label}) D-CS-4: A -> B -> C must NOT gain transitive visibility of C"
        );
    }

    // 2. Directory.Build.props fail-closed & conservative unbounded fallback (D-CS-B3 / CS-B-C01)
    let mut db_manifests = manifests.clone();
    db_manifests.insert("Directory.Build.props".to_string(), b"<Project></Project>\n".to_vec());
    let g_db = CSharpGraphBuilder::build_from_sources_and_manifests(&sources, &db_manifests);
    assert!(g_db.graph().unresolved_references.iter().any(|u| {
        matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })
    }));
    assert_eq!(
        g_db.graph().files["A/AType.cs"].resolution_completeness,
        IrResolutionCompleteness::ConservativeApproximate
    );

    // 3. Nested multi-.csproj overlap fails closed
    let mut nested_m = BTreeMap::new();
    nested_m.insert("Root.csproj".to_string(), sdk_proj.to_vec());
    nested_m.insert("Sub/Sub.csproj".to_string(), sdk_proj.to_vec());
    let mut nested_s = BTreeMap::new();
    nested_s.insert("Sub/Overlap.cs".to_string(), b"namespace S;\npublic class Overlap {}\n".to_vec());
    let g_nested = CSharpGraphBuilder::build_from_sources_and_manifests(&nested_s, &nested_m);
    assert!(g_nested.graph().unresolved_references.iter().any(|u| {
        u.file == "Sub/Overlap.cs" && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })
    }));
}

#[test]
fn p2b3_csb_c02_lexical_and_project_isolation() {
    use priornoesis_graph::{CSharpGraphBuilder, RelationKind};
    use std::collections::BTreeMap;

    let sdk_proj = b"<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>\n";
    let sdk_ref_b = b"<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><ProjectReference Include=\"../B/B.csproj\" /></ItemGroup></Project>\n";

    let mut manifests = BTreeMap::new();
    manifests.insert("A/A.csproj".to_string(), sdk_ref_b.to_vec());
    manifests.insert("B/B.csproj".to_string(), sdk_proj.to_vec());

    let mut sources = BTreeMap::new();
    // Provider B has a global using + an internal type + a file-local type
    sources.insert(
        "B/GlobalUsings.cs".to_string(),
        b"global using ProvOnlyNs;\nnamespace ProvOnlyNs;\npublic class ProvHelper { public static void Help() {} }\n".to_vec(),
    );
    sources.insert(
        "B/InternalType.cs".to_string(),
        b"namespace NsB;\ninternal class Secret { public static void S() {} }\nfile class FileOnly { public static void F() {} }\n".to_vec(),
    );
    // Consumer A does NOT have `using ProvOnlyNs;`, so B's `global using` MUST NOT propagate!
    sources.insert(
        "A/Consumer.cs".to_string(),
        b"namespace NsA;\npublic class Consumer { public void Test() { ProvHelper.Help(); Secret.S(); FileOnly.F(); } }\n".to_vec(),
    );

    let g = CSharpGraphBuilder::build_from_sources_and_manifests(&sources, &manifests);
    let ir = g.graph();
    assert!(!ir.edges.iter().any(|e| {
        e.relation == RelationKind::Calls && e.src.contains("Consumer.Test")
    }), "CS-B-C02: provider global using, internal type, and file-local type must not leak");
}

#[test]
fn p2b3_csb_c03_call_overload_barriers_and_no_synthetic_ctors() {
    use priornoesis_graph::{CSharpGraphBuilder, RelationKind, UnresolvedRefReason};
    use std::collections::BTreeMap;

    let mut manifests = BTreeMap::new();
    manifests.insert(
        "App.csproj".to_string(),
        b"<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n".to_vec(),
    );
    let mut sources = BTreeMap::new();
    sources.insert(
        "Overloads.cs".to_string(),
        br#"namespace App;
public class BaseLong { public void Pick(int x) {} }
public class DerivedLong : BaseLong {
    public new void Pick(long x) {}
    public void Go() { Pick(1); }
}
public class BaseStr { public void Pick(int x) {} }
public class DerivedStr : BaseStr {
    public void Pick(string x) {}
    public void Go() { Pick(1); }
}
public class NarrowBlockBase { public void Pick(int x) {} }
public class NarrowBlockDerived : NarrowBlockBase {
    public void Pick(byte x) {}
    public void Go(int constVal) { Pick(constVal); }
}
public class Ambig {
    public void Pick(int x, long y) {}
    public void Pick(long x, int y) {}
    public void Go() { Pick(1, 1); }
}
public class NoCtor {}
public class Caller {
    public void Make() { var n = new NoCtor(); }
}
"#
        .to_vec(),
    );

    let g = CSharpGraphBuilder::build_from_sources_and_manifests(&sources, &manifests);
    let ir = g.graph();

    // Derived Pick(long) vs Base Pick(int) on Pick(1) -> Derived.Pick(long)
    assert!(ir.edges.iter().any(|e| {
        e.relation == RelationKind::Calls
            && e.src.contains("DerivedLong.Go")
            && e.dst.contains("DerivedLong.Pick")
    }));
    // Derived Pick(string) vs Base Pick(int) on Pick(1) -> Base.Pick(int)
    assert!(ir.edges.iter().any(|e| {
        e.relation == RelationKind::Calls
            && e.src.contains("DerivedStr.Go")
            && e.dst.contains("BaseStr.Pick")
    }));
    // Constant-expression narrowing blocks unsafe fallthrough to Base.Pick(int)
    assert!(!ir.edges.iter().any(|e| {
        e.relation == RelationKind::Calls
            && e.src.contains("NarrowBlockDerived.Go")
            && e.dst.contains("NarrowBlockBase.Pick")
    }));
    // Ambiguity control Pick(1, 1) -> AmbiguousTarget
    assert!(!ir.edges.iter().any(|e| {
        e.relation == RelationKind::Calls && e.src.contains("Ambig.Go")
    }));
    assert!(ir.unresolved_references.iter().any(|u| {
        u.raw_target == "Pick" && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
    }));
    // D-CS-3: No synthetic constructors or Calls to type nodes
    assert!(!ir.edges.iter().any(|e| {
        e.relation == RelationKind::Calls && e.dst.contains("NoCtor#class")
    }));
}

#[test]
fn p2b3_csb_c04_logical_partial_types_and_cross_file_collisions() {
    use priornoesis_graph::{CSharpGraphBuilder, RelationKind, UnresolvedRefKind, UnresolvedRefReason};
    use std::collections::BTreeMap;

    let mut manifests = BTreeMap::new();
    manifests.insert(
        "App.csproj".to_string(),
        b"<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n".to_vec(),
    );
    let mut sources = BTreeMap::new();
    sources.insert(
        "Part1.cs".to_string(),
        b"namespace App;\npublic class BaseT {}\npublic partial class Widget : BaseT { public void M1() { M2(); Dup(); } public void Dup() {} }\n".to_vec(),
    );
    sources.insert(
        "Part2.cs".to_string(),
        b"namespace App;\npublic partial class Widget { public void M2() {} public void Dup() {} }\n".to_vec(),
    );
    sources.insert(
        "RefWidget.cs".to_string(),
        b"namespace App;\npublic class Holder { public Widget W; }\n".to_vec(),
    );

    let g = CSharpGraphBuilder::build_from_sources_and_manifests(&sources, &manifests);
    let ir = g.graph();

    // Unique member across partial parts resolves!
    assert!(ir.edges.iter().any(|e| {
        e.relation == RelationKind::Calls
            && e.src.contains("Widget.M1")
            && e.dst.contains("Part2.cs::App.Widget.M2")
    }));
    // Cross-file duplicate member collision fails closed!
    assert!(!ir.edges.iter().any(|e| {
        e.relation == RelationKind::Calls
            && e.src.contains("Widget.M1")
            && e.dst.contains("Dup")
    }));
    // D-CS-B4 Option 2A: multipart logical type NEVER receives physical type-level Inherits/References edges
    assert!(!ir.edges.iter().any(|e| {
        matches!(e.relation, RelationKind::Inherits | RelationKind::References)
            && e.dst.contains("Widget#class")
    }));
    assert!(ir.unresolved_references.iter().any(|u| {
        u.kind == UnresolvedRefKind::Reference
            && u.raw_target == "Widget"
            && matches!(u.reason, UnresolvedRefReason::SnapshotOrdinalOnlyTarget { .. })
    }));
}

#[test]
fn p2b3_csb_c05_fingerprints_waiters_and_cold_incremental_hydrated_equality() {
    use priornoesis_graph::{CSharpGraphBuilder, RelationKind};
    use std::collections::{BTreeMap, BTreeSet};

    let mut manifests = BTreeMap::new();
    manifests.insert(
        "App.csproj".to_string(),
        b"<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n".to_vec(),
    );
    let mut sources = BTreeMap::new();
    sources.insert(
        "A.cs".to_string(),
        b"namespace App;\npublic class A { public int Val() { int k = 1; return k; } }\n".to_vec(),
    );
    sources.insert(
        "B.cs".to_string(),
        b"namespace App;\npublic class B { public void Run(A a) { a.Val(); } }\n".to_vec(),
    );

    let mut inc = CSharpGraphBuilder::build_from_sources_and_manifests(&sources, &manifests);

    // 1. Body-only edit on A.cs triggers 0 dependent reresolves!
    let a_body_edit = b"namespace App;\npublic class A { public int Val() { int k = 42; return k + 1; } }\n".to_vec();
    let mut upd = BTreeMap::new();
    upd.insert("A.cs".to_string(), a_body_edit.clone());
    let rep_body = inc
        .apply_changes(&upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert_eq!(rep_body.reresolved_files, BTreeSet::from(["A.cs".to_string()]));
    sources.insert("A.cs".to_string(), a_body_edit);
    let cold_after_body = CSharpGraphBuilder::build_from_sources_and_manifests(&sources, &manifests);
    assert_eq!(inc.graph(), cold_after_body.graph());

    // 2. Provider addition wakes consumer waiter!
    let c_src = b"namespace App;\npublic class C { public void Ping() {} }\n".to_vec();
    let d_src = b"namespace App;\npublic class D { public void CallC(C c) { c.Ping(); } }\n".to_vec();
    sources.insert("D.cs".to_string(), d_src.clone());
    let mut inc2 = CSharpGraphBuilder::build_from_sources_and_manifests(&sources, &manifests);
    let mut add_c = BTreeMap::new();
    add_c.insert("C.cs".to_string(), c_src.clone());
    let rep_add = inc2
        .apply_changes(&add_c, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert!(rep_add.reresolved_files.contains("D.cs"));
    sources.insert("C.cs".to_string(), c_src);
    let cold_after_add = CSharpGraphBuilder::build_from_sources_and_manifests(&sources, &manifests);
    assert_eq!(inc2.graph(), cold_after_add.graph());
    assert!(inc2.graph().edges.iter().any(|e| {
        e.relation == RelationKind::Calls && e.src.contains("D.CallC") && e.dst.contains("C.Ping")
    }));
}

#[test]
fn p2b3_csb_c06_scanner_bin_obj_suppression_and_csr_roundtrip() {
    use priornoesis_graph::csr::{
        compile_graph_ir_to_csr_with_communities, serialize_framed_snapshot, CsrHeaderMetadata,
        FileKind, OwnedCsrView, SnapshotValidationError,
    };
    use priornoesis_graph::leiden::{detect_communities, LeidenConfig};
    use priornoesis_graph::scanner::{
        scan_workspace_worktree_with_options, ScanOptions, LANG_MASK_CSHARP, LANG_MASK_PYTHON,
    };
    use priornoesis_graph::{GraphIndexView, WorkspaceGraphBuilder};
    use std::fs;
    use tempfile::TempDir;

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path();
    fs::create_dir_all(ws.join("bin")).unwrap();
    fs::create_dir_all(ws.join("obj")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(
        ws.join("App.csproj"),
        "<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n",
    )
    .unwrap();
    fs::write(
        ws.join("src/App.cs"),
        "namespace App;\npublic class App { public void Run() {} }\n",
    )
    .unwrap();
    // Should be suppressed for C# ONLY; non-C# files in bin/ must be preserved!
    fs::write(ws.join("bin/Gen.cs"), "namespace Gen; public class G {}\n").unwrap();
    fs::write(ws.join("obj/Gen2.cs"), "namespace Gen; public class G2 {}\n").unwrap();
    fs::write(ws.join("bin/helper.py"), "def ok():\n    return 1\n").unwrap();

    let snap_scan = scan_workspace_worktree_with_options(
        ws,
        &Default::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_PYTHON | LANG_MASK_CSHARP,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    assert!(snap_scan.sources.contains_key("src/App.cs"));
    assert!(snap_scan.sources.contains_key("bin/helper.py"));
    assert!(!snap_scan.sources.contains_key("bin/Gen.cs"));
    assert!(!snap_scan.sources.contains_key("obj/Gen2.cs"));

    let ws_builder = WorkspaceGraphBuilder::build_full_from_dir(ws).unwrap();
    let ir = ws_builder.graph();
    assert!(ir.files.contains_key("src/App.cs"));
    assert!(!ir.files.contains_key("bin/Gen.cs"));
    assert!(!ir.files.contains_key("obj/Gen2.cs"));
    assert_eq!(ir.files["src/App.cs"].capability.analysis_tier, 1);

    let ca = detect_communities(ir, &LeidenConfig::default()).unwrap();
    let mut csr_snap = compile_graph_ir_to_csr_with_communities(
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
    let (bytes, _) = serialize_framed_snapshot(&csr_snap).unwrap();
    let view = OwnedCsrView::from_bytes(&bytes).unwrap();
    let cap = view.file_capability("src/App.cs").unwrap();
    assert_eq!(cap.language, "csharp");
    assert_eq!(cap.call_graph, "csharp_ast_v2_cross_file");
    assert_eq!(cap.analysis_tier, 1);
    assert_eq!(FileKind::CSharp as u8, 11);

    csr_snap.files[0].kind = 19;
    let (bad_bytes, _) = serialize_framed_snapshot(&csr_snap).unwrap();
    assert!(matches!(
        OwnedCsrView::from_bytes(&bad_bytes),
        Err(SnapshotValidationError::InvalidFileKind(19))
    ));

    // Actual MmapCsrView C# roundtrip via GraphPublisher
    let graphs_dir = tmp.path().join("graphs");
    let pub_res = priornoesis_graph::GraphPublisher::publish_worktree_with_full_options(
        ws,
        &graphs_dir,
        &priornoesis_graph::PublishOptions::default(),
        &mut priornoesis_graph::publish::PublishHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_PYTHON | LANG_MASK_CSHARP,
            ..ScanOptions::default()
        },
        priornoesis_graph::CachePolicy::Enabled,
        priornoesis_storage::ir_cache_db::IrCacheLimits::default(),
        priornoesis_graph::leiden::CommunityPolicy::default(),
    )
    .unwrap();
    assert!(matches!(pub_res.outcome, priornoesis_graph::PublishOutcome::Published { .. }));
    let layout = priornoesis_graph::GraphPublisher::layout_for_worktree(ws, &graphs_dir).unwrap();
    let mmap_view = unsafe { priornoesis_graph::MmapCsrView::open_latest(&layout) }.unwrap();
    let mmap_cap = mmap_view.file_capability("src/App.cs").unwrap();
    assert_eq!(mmap_cap.language, "csharp");
    assert_eq!(mmap_cap.call_graph, "csharp_ast_v2_cross_file");
    assert_eq!(mmap_cap.analysis_tier, 1);
    assert!(mmap_view.file_capability("bin/Gen.cs").is_none());
    if cfg!(feature = "lang-python") {
        assert!(mmap_view.file_capability("bin/helper.py").is_some());
    }
}

#[test]
fn p2b3_csb_expanded_soundness_controls_c01_to_c05() {
    use priornoesis_graph::ir::IrResolutionCompleteness;
    use priornoesis_graph::{CSharpGraphBuilder, RelationKind};
    use std::collections::{BTreeMap, BTreeSet};

    // 1. CS-B-C01: Conservative unbounded fallback blocks sibling project isolation
    let sdk_proj = b"<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n";
    let bad_proj = b"<Project Sdk=\"Microsoft.NET.Sdk\"><Import Project=\"extra.props\" /></Project>\n";
    let mut m_unbounded = BTreeMap::new();
    m_unbounded.insert("Good/Good.csproj".to_string(), sdk_proj.to_vec());
    m_unbounded.insert("Bad/Bad.csproj".to_string(), bad_proj.to_vec());
    let mut s_unbounded = BTreeMap::new();
    s_unbounded.insert("Good/A.cs".to_string(), b"namespace G; public class A {}\n".to_vec());
    s_unbounded.insert("Good/B.cs".to_string(), b"namespace G; public class B { public A Field; }\n".to_vec());
    let g_unbounded = CSharpGraphBuilder::build_from_sources_and_manifests(&s_unbounded, &m_unbounded);
    assert_eq!(
        g_unbounded.graph().files["Good/B.cs"].resolution_completeness,
        IrResolutionCompleteness::ConservativeApproximate
    );
    assert!(
        !g_unbounded.graph().edges.iter().any(|e| e.src.contains("B.Field")),
        "unbounded workspace must block sibling project cross-file edges"
    );

    // 2. CS-B-C02: Conditional #if using directive fails closed
    let mut m_app = BTreeMap::new();
    m_app.insert("App.csproj".to_string(), sdk_proj.to_vec());
    let mut s_cond = BTreeMap::new();
    s_cond.insert("Lib.cs".to_string(), b"namespace Ns; public class Helper { public static void H() {} }\n".to_vec());
    s_cond.insert(
        "Use.cs".to_string(),
        b"#if FOO\nusing Ns;\n#endif\nnamespace App;\npublic class Use { public void Go() { Helper.H(); } }\n".to_vec(),
    );
    let g_cond = CSharpGraphBuilder::build_from_sources_and_manifests(&s_cond, &m_app);
    assert!(!g_cond.graph().edges.iter().any(|e| {
        e.relation == RelationKind::Calls && e.src.contains("Use.Go")
    }), "conditional using must fail closed");

    // 3. CS-B-C03: params / optional / by-ref identity / primary-ctor barrier / field hiding
    let mut s_c03 = BTreeMap::new();
    s_c03.insert(
        "C03.cs".to_string(),
        br#"namespace App;
public class BaseP { public void Pick(int x) {} }
public class DerParams : BaseP {
    public void Pick(params int[] xs) {}
    public void Go() { Pick(1); }
}
public class DerOpt : BaseP {
    public void Pick(int x, int y = 0) {}
    public void Go() { Pick(1); }
}
public class RefTest {
    public void Take(ref int x) {}
    public void Go(long v) { Take(ref v); }
}
public class PrimBarrier(int Target) {
    public void Target() {}
    public void Go() { Target(); }
}
public class FieldHideBase { public void Item() {} }
public class FieldHideDer : FieldHideBase {
    public int Item;
    public void Go() { Item(); }
}
"#
        .to_vec(),
    );
    let g_c03 = CSharpGraphBuilder::build_from_sources_and_manifests(&s_c03, &m_app);
    assert!(!g_c03.graph().edges.iter().any(|e| {
        e.relation == RelationKind::Calls && e.dst.contains("BaseP.Pick")
    }), "params and optional params must block unsafe base fallthrough");
    assert!(!g_c03.graph().edges.iter().any(|e| {
        e.relation == RelationKind::Calls && e.src.contains("RefTest.Go")
    }), "by-ref must reject non-identical types");
    assert!(!g_c03.graph().edges.iter().any(|e| {
        e.relation == RelationKind::Calls && e.src.contains("PrimBarrier.Go")
    }), "D-CS-3: primary-ctor parameter barrier must shadow method");
    assert!(!g_c03.graph().edges.iter().any(|e| {
        e.relation == RelationKind::Calls && e.src.contains("FieldHideDer.Go")
    }), "non-method field hiding must block base method");

    // 4. CS-B-C04: Unresolved multipart partial heritage fails closed
    let mut s_c04 = BTreeMap::new();
    s_c04.insert("P1.cs".to_string(), b"namespace App;\npublic partial class MP : MissingBase { public void A() { B(); } }\n".to_vec());
    s_c04.insert("P2.cs".to_string(), b"namespace App;\npublic partial class MP { public void B() {} }\n".to_vec());
    let g_c04 = CSharpGraphBuilder::build_from_sources_and_manifests(&s_c04, &m_app);
    assert!(!g_c04.graph().edges.iter().any(|e| {
        e.relation == RelationKind::Calls && e.src.contains("MP.A") && e.dst.contains("MP.B")
    }), "multipart partial with unresolved base must fail closed");

    // 5. CS-B-C05: ProjectReference add/remove & Directory.Build.props add/remove Cold == Incremental
    let mut m_pr = BTreeMap::new();
    m_pr.insert("A/A.csproj".to_string(), sdk_proj.to_vec());
    m_pr.insert("B/B.csproj".to_string(), sdk_proj.to_vec());
    let mut s_pr = BTreeMap::new();
    s_pr.insert("B/B.cs".to_string(), b"namespace B; public class B { public void Ping() {} }\n".to_vec());
    s_pr.insert("A/A.cs".to_string(), b"namespace A; using B; public class A { public void Go(B b) { b.Ping(); } }\n".to_vec());
    let mut b_pr = CSharpGraphBuilder::build_from_sources_and_manifests(&s_pr, &m_pr);
    let a_pr_ref = b"<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><ProjectReference Include=\"../B/B.csproj\" /></ItemGroup></Project>\n".to_vec();
    let mut upd_m = BTreeMap::new();
    upd_m.insert("A/A.csproj".to_string(), a_pr_ref.clone());
    b_pr.apply_changes(&BTreeMap::new(), &BTreeSet::new(), &upd_m, &BTreeSet::new()).unwrap();
    m_pr.insert("A/A.csproj".to_string(), a_pr_ref);
    assert_eq!(b_pr.graph(), CSharpGraphBuilder::build_from_sources_and_manifests(&s_pr, &m_pr).graph());

    // R02-COMP-4: Positive compilation-unit companion for ProjectReference add/remove transition
    {
        let mut m_comp = BTreeMap::new();
        m_comp.insert("A/A.csproj".to_string(), sdk_proj.to_vec());
        m_comp.insert("B/B.csproj".to_string(), sdk_proj.to_vec());
        let mut s_comp = BTreeMap::new();
        s_comp.insert("B/B.cs".to_string(), b"namespace B; public class B { public void Ping() {} }\n".to_vec());
        s_comp.insert("A/A.cs".to_string(), b"using B;\nnamespace A; public class A { public void Go(B b) { b.Ping(); } }\n".to_vec());
        let mut inc_comp = CSharpGraphBuilder::build_from_sources_and_manifests(&s_comp, &m_comp);
        assert!(!inc_comp.graph().edges.iter().any(|e| e.relation == RelationKind::Calls));

        let a_ref_bytes = b"<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><ProjectReference Include=\"../B/B.csproj\" /></ItemGroup></Project>\n".to_vec();
        m_comp.insert("A/A.csproj".to_string(), a_ref_bytes.clone());
        inc_comp
            .apply_changes(&BTreeMap::new(), &BTreeSet::new(), &BTreeMap::from([("A/A.csproj".to_string(), a_ref_bytes)]), &BTreeSet::new())
            .unwrap();
        let cold_with_ref = CSharpGraphBuilder::build_from_sources_and_manifests(&s_comp, &m_comp);
        assert_eq!(inc_comp.graph(), cold_with_ref.graph());
        let a_go = inc_comp.graph().nodes.keys().find(|k| k.starts_with("A/A.cs::A.A.Go#method#")).unwrap().clone();
        let b_ping = inc_comp.graph().nodes.keys().find(|k| k.starts_with("B/B.cs::B.B.Ping#method#")).unwrap().clone();
        assert!(inc_comp.graph().edges.iter().any(|e| e.relation == RelationKind::Calls && e.src == a_go && e.dst == b_ping));

        m_comp.insert("A/A.csproj".to_string(), sdk_proj.to_vec());
        inc_comp
            .apply_changes(&BTreeMap::new(), &BTreeSet::new(), &BTreeMap::from([("A/A.csproj".to_string(), sdk_proj.to_vec())]), &BTreeSet::new())
            .unwrap();
        assert_eq!(inc_comp.graph(), CSharpGraphBuilder::build_from_sources_and_manifests(&s_comp, &m_comp).graph());
        assert!(!inc_comp.graph().edges.iter().any(|e| e.relation == RelationKind::Calls && e.src == a_go && e.dst == b_ping));
    }
}

#[test]
fn p2b3_csb_r01_strict_project_admission_and_utf8_safety() {
    use priornoesis_graph::scanner::{scan_workspace_worktree_with_options, ScanOptions, LANG_MASK_CSHARP};
    use priornoesis_graph::{CSharpGraphBuilder, RelationKind, UnresolvedRefReason, WorkspaceGraphBuilder};
    use std::collections::BTreeMap;
    use std::fs;
    use tempfile::TempDir;

    let sdk_ok = b"<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n";
    let b_src = b"namespace B; public class Lib { public static void Go() {} }\n".to_vec();
    let a_src = b"namespace A; using B; public class App { public void Run() { Lib.Go(); } }\n".to_vec();

    // 1. All negative manifest controls must fail closed as UnsupportedBuildConfig (never emit A -> B edge)
    let bad_manifests: &[(&str, &[u8])] = &[
        ("cond_ws", br#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup Condition = "'$(Configuration)' == 'Debug'"><ProjectReference Include="../B/B.csproj" /></ItemGroup></Project>"#),
        ("roa_attr", br#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><ProjectReference Include="../B/B.csproj" ReferenceOutputAssembly="false" /></ItemGroup></Project>"#),
        ("roa_child", br#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><ProjectReference Include="../B/B.csproj"><ReferenceOutputAssembly>false</ReferenceOutputAssembly></ProjectReference></ItemGroup></Project>"#),
        ("bad_sdk", br#"<Project Sdk="Microsoft.NET.Sdk.CustomBogus"><ItemGroup><ProjectReference Include="../B/B.csproj" /></ItemGroup></Project>"#),
        ("implicit_usings", br#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><ImplicitUsings>enable</ImplicitUsings></PropertyGroup><ItemGroup><ProjectReference Include="../B/B.csproj" /></ItemGroup></Project>"#),
        ("define_consts", br#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><DefineConstants>DEBUG</DefineConstants></PropertyGroup><ItemGroup><ProjectReference Include="../B/B.csproj" /></ItemGroup></Project>"#),
        ("pkg_ref", br#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Newtonsoft.Json" /></ItemGroup></Project>"#),
        ("malformed_unclosed", br#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><ProjectReference Include="../B/B.csproj" /></Project>"#),
        ("malformed_comment", br#"<Project Sdk="Microsoft.NET.Sdk"><!-- unclosed<ItemGroup><ProjectReference Include="../B/B.csproj" /></ItemGroup></Project>"#),
        ("compile_update", br#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><Compile Update="A.cs" /></ItemGroup></Project>"#),
        ("abs_posix", br#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><Compile Remove="/etc/Foo.cs" /></ItemGroup></Project>"#),
        ("win_drive", br#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><Compile Remove="C:/Foo.cs" /></ItemGroup></Project>"#),
        ("ext_parent", br#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><Compile Remove="../B/B.cs" /></ItemGroup></Project>"#),
    ];

    for (label, bad_xml) in bad_manifests {
        let mut m = BTreeMap::new();
        m.insert("A/A.csproj".to_string(), bad_xml.to_vec());
        m.insert("B/B.csproj".to_string(), sdk_ok.to_vec());
        let mut s = BTreeMap::new();
        s.insert("A/A.cs".to_string(), a_src.clone());
        s.insert("B/B.cs".to_string(), b_src.clone());
        let g = CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m);
        let ir = g.graph();
        assert!(
            !ir.edges.iter().any(|e| e.relation == RelationKind::Calls && e.dst.starts_with("B/B.cs::B.Lib.Go#method#")),
            "R01 negative control `{label}` must not admit cross-project edge"
        );
        assert!(
            ir.unresolved_references.iter().any(|u| {
                u.file == "A/A.cs" && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })
            }),
            "R01 negative control `{label}` must record UnsupportedBuildConfig on A/A.cs"
        );
    }

    // R02-COMP-5: Positive compilation-unit companion proving valid manifest admits exact A -> B edge
    // so negative manifest controls above do not pass vacuously.
    {
        let mut m_ok = BTreeMap::new();
        m_ok.insert("A/A.csproj".to_string(), b"<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><ProjectReference Include=\"../B/B.csproj\" /></ItemGroup></Project>\n".to_vec());
        m_ok.insert("B/B.csproj".to_string(), sdk_ok.to_vec());
        let mut s_ok = BTreeMap::new();
        s_ok.insert("A/A.cs".to_string(), b"using B;\nnamespace A; public class App { public void Run() { Lib.Go(); } }\n".to_vec());
        s_ok.insert("B/B.cs".to_string(), b_src.clone());
        let g_ok = CSharpGraphBuilder::build_from_sources_and_manifests(&s_ok, &m_ok);
        let ir_ok = g_ok.graph();
        let app_run = ir_ok.nodes.keys().find(|k| k.starts_with("A/A.cs::A.App.Run#method#")).unwrap();
        let lib_go = ir_ok.nodes.keys().find(|k| k.starts_with("B/B.cs::B.Lib.Go#method#")).unwrap();
        assert!(ir_ok.edges.iter().any(|e| e.relation == RelationKind::Calls && e.src == *app_run && e.dst == *lib_go));
    }

    // 2. Mode 1 (<Compile Remove>) & Mode 2 (<EnableDefaultCompileItems>false</EnableDefaultCompileItems> + <Compile Include>)
    {
        let mut m = BTreeMap::new();
        m.insert(
            "App.csproj".to_string(),
            br#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup><ItemGroup><Compile Include="Keep.cs" /><Compile Include="Caller.cs" /></ItemGroup></Project>"#.to_vec(),
        );
        let mut s = BTreeMap::new();
        s.insert("Keep.cs".to_string(), b"namespace App; public class K { public static void Ok() {} }\n".to_vec());
        s.insert("Excluded.cs".to_string(), b"namespace App; public class Ex { public static void No() {} }\n".to_vec());
        s.insert("Caller.cs".to_string(), b"namespace App; public class C { public void Go() { K.Ok(); Ex.No(); } }\n".to_vec());
        let g = CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m);
        let ir = g.graph();
        assert!(ir.edges.iter().any(|e| e.relation == RelationKind::Calls && e.dst.starts_with("Keep.cs::App.K.Ok#method#")));
        assert!(!ir.edges.iter().any(|e| e.relation == RelationKind::Calls && e.dst.starts_with("Excluded.cs::")));

        // Mode 1 <Compile Remove="Skip.cs" />
        let mut m_rem = BTreeMap::new();
        m_rem.insert(
            "App.csproj".to_string(),
            br#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><Compile Remove="Skip.cs" /></ItemGroup></Project>"#.to_vec(),
        );
        let mut s_rem = BTreeMap::new();
        s_rem.insert("Keep.cs".to_string(), b"namespace App; public class K { public static void Ok() {} }\n".to_vec());
        s_rem.insert("Skip.cs".to_string(), b"namespace App; public class Sk { public static void No() {} }\n".to_vec());
        s_rem.insert("Caller.cs".to_string(), b"namespace App; public class C { public void Go() { K.Ok(); Sk.No(); } }\n".to_vec());
        let g_rem = CSharpGraphBuilder::build_from_sources_and_manifests(&s_rem, &m_rem);
        assert!(g_rem.graph().edges.iter().any(|e| e.relation == RelationKind::Calls && e.dst.starts_with("Keep.cs::App.K.Ok#method#")));
        assert!(!g_rem.graph().edges.iter().any(|e| e.relation == RelationKind::Calls && e.dst.starts_with("Skip.cs::")));

        // Mode 2 missing Include & bin/ Include fail closed
        for bad_inc in ["Missing.cs", "bin/Gen.cs"] {
            let mut mb = BTreeMap::new();
            mb.insert(
                "App.csproj".to_string(),
                format!(r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup><ItemGroup><Compile Include="{bad_inc}" /></ItemGroup></Project>"#).into_bytes(),
            );
            let mut sb = BTreeMap::new();
            sb.insert("Keep.cs".to_string(), b"namespace App; public class K {}\n".to_vec());
            sb.insert("bin/Gen.cs".to_string(), b"namespace App; public class G {}\n".to_vec());
            let gb = CSharpGraphBuilder::build_from_sources_and_manifests(&sb, &mb);
            assert!(gb.graph().unresolved_references.iter().any(|u| {
                u.file == "Keep.cs" && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })
            }), "expected UnsupportedBuildConfig for Include=\"{bad_inc}\"");
        }
    }

    // 3. Decision 1: UTF-8 filenames across scanner.rs, workspace_ir.rs, and CSharpGraphBuilder
    {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path();
        fs::create_dir_all(ws.join("vn")).unwrap();
        fs::create_dir_all(ws.join("vn/bin")).unwrap();
        fs::create_dir_all(ws.join("ru")).unwrap();
        fs::create_dir_all(ws.join("cjk")).unwrap();
        fs::write(ws.join("vn/DựÁn.CsPrOj"), sdk_ok).unwrap();
        fs::write(ws.join("vn/TiếngViệt.cs"), b"namespace Vn; public class V { public static void Hi() {} }\n").unwrap();
        fs::write(ws.join("vn/bin/Ignored.cs"), b"namespace Vn; public class Ign {}\n").unwrap();
        fs::write(ws.join("ru/Проект.CSPROJ"), sdk_ok).unwrap();
        fs::write(ws.join("ru/абвгд.cs"), b"namespace Ru; public class R {}\n").unwrap();
        fs::write(ws.join("cjk/项目测试.csproj"), sdk_ok).unwrap();
        fs::write(ws.join("cjk/日本語テスト.cs"), b"namespace Cjk; public class J {}\n").unwrap();
        fs::write(ws.join("абвгд.txt"), b"not a csproj").unwrap();

        let snap = scan_workspace_worktree_with_options(
            ws,
            &Default::default(),
            ScanOptions {
                enabled_langs_mask: LANG_MASK_CSHARP,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert!(snap.manifests.contains_key("vn/DựÁn.CsPrOj"));
        assert!(snap.manifests.contains_key("ru/Проект.CSPROJ"));
        assert!(snap.manifests.contains_key("cjk/项目测试.csproj"));
        assert!(!snap.manifests.contains_key("абвгд.txt"));
        assert!(!snap.sources.contains_key("vn/bin/Ignored.cs"));

        let ws_g = WorkspaceGraphBuilder::build_full_from_dir(ws).unwrap();
        assert!(ws_g.graph().files.contains_key("vn/TiếngViệt.cs"));
        assert!(ws_g.graph().files.contains_key("ru/абвгд.cs"));
        assert!(ws_g.graph().files.contains_key("cjk/日本語テスト.cs"));
        assert!(!ws_g.graph().files.contains_key("vn/bin/Ignored.cs"));
    }
}

#[test]
fn p2b3_csb_r02_type_lookup_uniqueness_and_precedence() {
    use priornoesis_graph::{CSharpGraphBuilder, RelationKind, UnresolvedRefReason};
    use std::collections::BTreeMap;

    let mut m = BTreeMap::new();
    m.insert("App.csproj".to_string(), b"<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n".to_vec());

    // 1. Competing using A; using B; -> AmbiguousTarget with both keys
    {
        let mut s = BTreeMap::new();
        s.insert("Types.cs".to_string(), b"namespace A { public class Helper { public static void Execute() {} } }\nnamespace B { public class Helper { public static void Execute() {} } }\n".to_vec());
        s.insert("Consumer.cs".to_string(), b"using A;\nusing B;\nnamespace App { public class Consumer { public void Run() { Helper.Execute(); } } }\n".to_vec());
        let g = CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m);
        let ir = g.graph();
        assert!(!ir.edges.iter().any(|e| e.relation == RelationKind::Calls));
        assert!(ir.unresolved_references.iter().any(|u| {
            u.file == "Consumer.cs"
                && u.raw_target == "Helper.Execute"
                && matches!(&u.reason, UnresolvedRefReason::AmbiguousTarget { candidates } if candidates.len() == 2)
        }));
    }

    // 2. File using A; competing with project global using B; -> AmbiguousTarget
    {
        let mut s = BTreeMap::new();
        s.insert("Global.cs".to_string(), b"global using B;\n".to_vec());
        s.insert("Types.cs".to_string(), b"namespace A { public class Helper { public static void Execute() {} } }\nnamespace B { public class Helper { public static void Execute() {} } }\n".to_vec());
        s.insert("Consumer.cs".to_string(), b"using A;\nnamespace App { public class Consumer { public void Run() { Helper.Execute(); } } }\n".to_vec());
        let g = CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m);
        let ir = g.graph();
        assert!(!ir.edges.iter().any(|e| e.relation == RelationKind::Calls));
        assert!(ir.unresolved_references.iter().any(|u| {
            u.file == "Consumer.cs" && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
        }));
    }

    // 3. Owner Adjudication R02-ADJ-1: Original relative `namespace App { using B; ... }` preserved
    // byte-identically and reclassified to conservative unresolved (IncompleteScope); companion with
    // `using global::B;` resolves uniquely to exact Types.cs::B.Helper.Execute canonical key.
    {
        let types_cs = b"namespace A { public class Helper { public static void Execute() {} } }\nnamespace B { public class Helper { public static void Execute() {} } }\n".to_vec();
        let mut s = BTreeMap::new();
        s.insert("Types.cs".to_string(), types_cs.clone());
        s.insert("Consumer.cs".to_string(), b"using A;\nnamespace App {\n    using B;\n    public class Consumer { public void Run() { Helper.Execute(); } }\n}\n".to_vec());
        let g = CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m);
        let ir = g.graph();
        let cons_run = ir.nodes.keys().find(|k| k.starts_with("Consumer.cs::App.Consumer.Run#method#")).unwrap();
        assert!(!ir.edges.iter().any(|e| e.relation == RelationKind::Calls));
        assert!(ir.unresolved_references.iter().any(|u| {
            u.file == "Consumer.cs"
                && u.line == 4
                && u.enclosing_symbol.as_deref() == Some(cons_run.as_str())
                && u.raw_target == "Helper.Execute"
                && matches!(u.reason, UnresolvedRefReason::UnboundName)
        }));

        // Positive companion with explicit `using global::B;`
        let mut s_comp = BTreeMap::new();
        s_comp.insert("Types.cs".to_string(), types_cs);
        s_comp.insert("Consumer.cs".to_string(), b"using A;\nnamespace App {\n    using global::B;\n    public class Consumer { public void Run() { Helper.Execute(); } }\n}\n".to_vec());
        let g_comp = CSharpGraphBuilder::build_from_sources_and_manifests(&s_comp, &m);
        let ir_comp = g_comp.graph();
        let comp_run = ir_comp.nodes.keys().find(|k| k.starts_with("Consumer.cs::App.Consumer.Run#method#")).unwrap();
        let comp_b_exec = ir_comp.nodes.keys().find(|k| k.starts_with("Types.cs::B.Helper.Execute#method#")).unwrap();
        let comp_a_exec = ir_comp.nodes.keys().find(|k| k.starts_with("Types.cs::A.Helper.Execute#method#")).unwrap();
        assert!(ir_comp.edges.iter().any(|e| {
            e.relation == RelationKind::Calls && e.src == *comp_run && e.dst == *comp_b_exec
        }));
        assert!(!ir_comp.edges.iter().any(|e| {
            e.relation == RelationKind::Calls && e.dst == *comp_a_exec
        }));
    }

    // 4. using static, unresolved alias, and conditional global using in sibling fail closed
    {
        let mut s = BTreeMap::new();
        s.insert("Types.cs".to_string(), b"namespace A { public class Helper { public static void Execute() {} } }\n".to_vec());
        s.insert("BadAlias.cs".to_string(), b"using Helper = Missing.Helper;\nusing A;\npublic class C1 { public void Go() { Helper.Execute(); } }\n".to_vec());
        s.insert("UsingStatic.cs".to_string(), b"using static A.Helper;\nusing A;\npublic class C2 { public void Go() { Helper.Execute(); } }\n".to_vec());
        let g = CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m);
        assert!(!g.graph().edges.iter().any(|e| e.relation == RelationKind::Calls));

        let mut s2 = BTreeMap::new();
        s2.insert("Types.cs".to_string(), b"namespace A { public class Helper { public static void Execute() {} } }\n".to_vec());
        s2.insert("CondG.cs".to_string(), b"#if X\nglobal using A;\n#endif\n".to_vec());
        s2.insert("Sib.cs".to_string(), b"namespace App; public class Sib { public void Go() { Helper.Execute(); } }\n".to_vec());
        let g2 = CSharpGraphBuilder::build_from_sources_and_manifests(&s2, &m);
        assert!(!g2.graph().edges.iter().any(|e| e.relation == RelationKind::Calls));
    }
}

#[test]
fn p2b3_csb_r03_callable_literals_types_ctors_and_eligibility() {
    use priornoesis_graph::{CSharpGraphBuilder, RelationKind, UnresolvedRefKind, UnresolvedRefReason};
    use std::collections::BTreeMap;

    let mut m = BTreeMap::new();
    m.insert("App.csproj".to_string(), b"<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n".to_vec());

    // R03-A: Literal suffix identity
    {
        let mut s = BTreeMap::new();
        s.insert("Lit.cs".to_string(), br#"
public class C {
    public void Pick(int x) {}
    public void Pick(long x) {}
    public void Real(float x) {}
    public void Real(double x) {}
    public void Real(decimal x) {}
    public void OnlyInt(int x) {}
    public void Run() {
        Pick(1L);
        Real(1.0f);
        Real(1.0m);
        OnlyInt(1L);
        OnlyInt(0x1);
    }
}
"#.to_vec());
        let g = CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m);
        let ir = g.graph();
        let pick_long = ir
            .nodes
            .iter()
            .find(|(k, n)| k.starts_with("Lit.cs::C.Pick#method#") && n.start_line == 4)
            .map(|(k, _)| k.clone())
            .unwrap();
        let pick_int = ir
            .nodes
            .iter()
            .find(|(k, n)| k.starts_with("Lit.cs::C.Pick#method#") && n.start_line == 3)
            .map(|(k, _)| k.clone())
            .unwrap();
        assert!(ir.edges.iter().any(|e| e.relation == RelationKind::Calls && e.dst == pick_long));
        assert!(!ir.edges.iter().any(|e| e.relation == RelationKind::Calls && e.dst == pick_int));
        // Verify OnlyInt has 0 incoming Calls edges (1L and 0x1 must NOT resolve to OnlyInt(int))
        let only_int_key = ir.nodes.keys().find(|k| k.starts_with("Lit.cs::C.OnlyInt#method#")).unwrap();
        assert!(!ir.edges.iter().any(|e| e.dst == *only_int_key));
        // Real(1.0f) and Real(1.0m) resolve to 2 distinct overloads
        let real_targets: std::collections::BTreeSet<_> = ir.edges.iter().filter(|e| e.relation == RelationKind::Calls && e.dst.starts_with("Lit.cs::C.Real#method#")).map(|e| &e.dst).collect();
        assert_eq!(real_targets.len(), 2);
    }

    // R03-B: Nominal identity across files & contextual System.Int32
    {
        let mut s = BTreeMap::new();
        s.insert("Types.cs".to_string(), b"namespace A { public class Item {} }\nnamespace B { public class Item {} }\n".to_vec());
        s.insert("Callee.cs".to_string(), b"using A;\npublic class Callee {\n    public void Take(Item x) {}\n    public void Ctx(System.Int32 x) {}\n    public void Glob(global::System.Int32 x) {}\n}\npublic class DynBase { public void Dyn(int x) {} }\npublic class DynDer : DynBase { public void Dyn(dynamic x) {} }\n".to_vec());
        s.insert("Caller.cs".to_string(), b"using B;\npublic class Caller {\n    public void Bad(Callee c, Item bi, int k, DynDer dd) { c.Take(bi); c.Ctx(k); dd.Dyn(k); }\n    public void Good(Callee c, A.Item ai, int k) { c.Take(ai); c.Glob(k); }\n}\n".to_vec());
        let g = CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m);
        let ir = g.graph();
        let bad_key = ir.nodes.keys().find(|k| k.starts_with("Caller.cs::Caller.Bad#method#")).unwrap();
        let good_key = ir.nodes.keys().find(|k| k.starts_with("Caller.cs::Caller.Good#method#")).unwrap();
        assert!(!ir.edges.iter().any(|e| e.src == *bad_key && e.relation == RelationKind::Calls));
        assert_eq!(ir.edges.iter().filter(|e| e.src == *good_key && e.relation == RelationKind::Calls).count(), 2);
    }

    // R03-C & R03-D: Constructors, physical caller, protected receiver, explicit interface, barrier shadowing, base, interface
    {
        let mut s = BTreeMap::new();
        s.insert("Elig.cs".to_string(), br#"
public class OnlyStatic { static OnlyStatic() {} }
public class PrivCtor { private PrivCtor() {} }
public class GoodCtor { public GoodCtor(int x) {} }
public class BlockerCtor {
    public BlockerCtor(int x) {}
    public BlockerCtor(int x, int y = 0) {}
}
public class Base {
    protected void Prot() {}
    public virtual void Virt() {}
}
public class Der : Base {
    private void Priv() {}
    public override void Virt() {}
    public void SelfOk(Der d, Base b) { Prot(); this.Prot(); base.Prot(); d.Prot(); b.Prot(); base.Virt(); }
}
public class Other {
    public void Bad(Der d) {
        d.Priv();
        d.Prot();
        var s = new OnlyStatic();
        var p = new PrivCtor();
        var bl = new BlockerCtor(1);
        var g = new GoodCtor(1);
    }
}
public interface Iface { void Do(); }
public class Impl : Iface { void Iface.Do() {} }
public class Helper { public static void Run() {} }
public class Shadow {
    public static void StaticCaller() { Inst(); }
    public void Inst() {}
    public void Test(Impl imp, Iface ifc) {
        imp.Do();
        ifc.Do();
        var Helper = unknownFn();
        Helper.Run();
    }
    private object unknownFn() => null;
}
"#.to_vec());
        let g = CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m);
        let ir = g.graph();

        let other_bad = ir.nodes.keys().find(|k| k.starts_with("Elig.cs::Other.Bad#method#")).unwrap();
        let good_ctor = ir.nodes.keys().find(|k| k.starts_with("Elig.cs::GoodCtor.GoodCtor#constructor#")).unwrap();
        let bad_calls: Vec<_> = ir.edges.iter().filter(|e| e.src == *other_bad && e.relation == RelationKind::Calls).collect();
        assert_eq!(bad_calls.len(), 1);
        assert_eq!(bad_calls[0].dst, *good_ctor);
        assert!(ir.unresolved_references.iter().any(|u| {
            u.enclosing_symbol.as_deref() == Some(other_bad.as_str())
                && u.kind == UnresolvedRefKind::Call
                && u.raw_target == "OnlyStatic"
                && matches!(u.reason, UnresolvedRefReason::SymbolNotFoundInModule)
        }));

        let der_self = ir.nodes.keys().find(|k| k.starts_with("Elig.cs::Der.SelfOk#method#")).unwrap();
        let base_prot = ir.nodes.keys().find(|k| k.starts_with("Elig.cs::Base.Prot#method#")).unwrap();
        let base_virt = ir.nodes.keys().find(|k| k.starts_with("Elig.cs::Base.Virt#method#")).unwrap();
        // Prot(), this.Prot(), base.Prot(), d.Prot() -> 4 calls to Base.Prot; b.Prot() -> blocked! base.Virt() -> 1 call to Base.Virt
        assert_eq!(ir.edges.iter().filter(|e| e.src == *der_self && e.dst == *base_prot).count(), 4);
        assert_eq!(ir.edges.iter().filter(|e| e.src == *der_self && e.dst == *base_virt).count(), 1);

        let static_caller = ir.nodes.keys().find(|k| k.starts_with("Elig.cs::Shadow.StaticCaller#method#")).unwrap();
        assert!(!ir.edges.iter().any(|e| e.src == *static_caller && e.relation == RelationKind::Calls));

        let shadow_test = ir.nodes.keys().find(|k| k.starts_with("Elig.cs::Shadow.Test#method#")).unwrap();
        let iface_do = ir.nodes.keys().find(|k| k.starts_with("Elig.cs::Iface.Do#method#")).unwrap();
        let unknown_fn = ir.nodes.keys().find(|k| k.starts_with("Elig.cs::Shadow.unknownFn#method#")).unwrap();
        let test_targets: std::collections::BTreeSet<_> = ir
            .edges
            .iter()
            .filter(|e| e.src == *shadow_test && e.relation == RelationKind::Calls)
            .map(|e| e.dst.clone())
            .collect();
        assert_eq!(
            test_targets,
            std::collections::BTreeSet::from([iface_do.clone(), unknown_fn.clone()])
        );

        // Extension method, SnapshotOrdinalOnly duplicate method, and override non-hiding
        let mut s2 = BTreeMap::new();
        s2.insert("More.cs".to_string(), br#"
public class OvBase { public virtual void Ov(int x) {} }
public class OvDer : OvBase {
    public override void Ov(int x) {}
    public void Ov(object x) {}
    public void Go() { Ov(1); }
}
public class DupHost {
    public void Dup() {}
    public void Dup() {}
    public void Go() { Dup(); }
}
public static class ExtHost {
    public static void Ext(this OvBase b) {}
    public static void Go(OvBase b) { Ext(b); }
}
"#.to_vec());
        let g2 = CSharpGraphBuilder::build_from_sources_and_manifests(&s2, &m);
        let ir2 = g2.graph();
        let ov_go = ir2.nodes.keys().find(|k| k.starts_with("More.cs::OvDer.Go#method#")).unwrap();
        let ov_der_int = ir2
            .nodes
            .iter()
            .find(|(k, n)| k.starts_with("More.cs::OvDer.Ov#method#") && n.start_line == 4)
            .map(|(k, _)| k.clone())
            .unwrap();
        let ov_der_obj = ir2
            .nodes
            .iter()
            .find(|(k, n)| k.starts_with("More.cs::OvDer.Ov#method#") && n.start_line == 5)
            .map(|(k, _)| k.clone())
            .unwrap();
        assert!(ir2.edges.iter().any(|e| e.src == *ov_go && e.dst == ov_der_int && e.relation == RelationKind::Calls));
        assert!(!ir2.edges.iter().any(|e| e.src == *ov_go && e.dst == ov_der_obj && e.relation == RelationKind::Calls));
        let dup_go = ir2.nodes.keys().find(|k| k.starts_with("More.cs::DupHost.Go#method#")).unwrap();
        assert!(!ir2.edges.iter().any(|e| e.src == *dup_go && e.relation == RelationKind::Calls));
        let ext_go = ir2.nodes.keys().find(|k| k.starts_with("More.cs::ExtHost.Go#method#")).unwrap();
        assert!(!ir2.edges.iter().any(|e| e.src == *ext_go && e.relation == RelationKind::Calls));
    }
}

#[test]
fn p2b3_csb_r04_cross_file_partial_compatibility_ownership_and_collisions() {
    use priornoesis_graph::{CSharpGraphBuilder, RelationKind, UnresolvedRefReason};
    use std::collections::BTreeMap;

    let mut m = BTreeMap::new();
    m.insert("App.csproj".to_string(), b"<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n".to_vec());

    // 1. Box<T> vs Box<U>, IBox<out T> vs IBox<T>, constraint mismatch, Widget : Base<int> vs Base<string>
    {
        let mut s = BTreeMap::new();
        s.insert("P1.cs".to_string(), br#"
public class Base<T> {}
public partial class Box<T> { public void A() { B(); } }
public partial interface IBox<out T> { void A(); }
public partial class Con<T> where T : struct { public void A() { B(); } }
public partial class Widget : Base<int> { public void M1() { M2(); } }
"#.to_vec());
        s.insert("P2.cs".to_string(), br#"
public partial class Box<U> { public void B() {} }
public partial interface IBox<T> { void B(); }
public partial class Con<T> where T : class { public void B() {} }
public partial class Widget : Base<string> { public void M2() {} }
"#.to_vec());
        let g = CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m);
        assert!(!g.graph().edges.iter().any(|e| e.relation == RelationKind::Calls));
    }

    // 2. Cross-file semantic member collisions & partial-method pair fail closed
    {
        let mut s = BTreeMap::new();
        s.insert("Types.cs".to_string(), b"namespace A { public class Item {} }\n".to_vec());
        s.insert("Part1.cs".to_string(), br#"
using A;
public partial class Coll {
    public void RefOut(ref int x) {}
    public void DynObj(dynamic x) {}
    public void NullStr(string x) {}
    public void Nom(Item x) {}
    partial void PM();
    public void Ok1() { Ok2(); }
    public void CallBad(int v, object o, string s, Item i) {
        RefOut(ref v);
        DynObj(o);
        NullStr(s);
        Nom(i);
        PM();
    }
}
"#.to_vec());
        s.insert("Part2.cs".to_string(), br#"
public partial class Coll {
    public void RefOut(out int x) { x = 0; }
    public void DynObj(object x) {}
    public void NullStr(string? x) {}
    public void Nom(A.Item x) {}
    partial void PM() {}
    public void Ok2() {}
}
"#.to_vec());
        let g = CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m);
        let ir = g.graph();
        let ok1 = ir.nodes.keys().find(|k| k.starts_with("Part1.cs::Coll.Ok1#method#")).unwrap();
        let ok2 = ir.nodes.keys().find(|k| k.starts_with("Part2.cs::Coll.Ok2#method#")).unwrap();
        let call_bad = ir.nodes.keys().find(|k| k.starts_with("Part1.cs::Coll.CallBad#method#")).unwrap();

        assert!(ir.edges.iter().any(|e| e.src == *ok1 && e.dst == *ok2 && e.relation == RelationKind::Calls));
        assert!(!ir.edges.iter().any(|e| e.src == *call_bad && e.relation == RelationKind::Calls));
        for target in ["RefOut", "DynObj", "NullStr", "Nom", "PM"] {
            assert!(
                ir.unresolved_references.iter().any(|u| {
                    u.enclosing_symbol.as_deref() == Some(call_bad.as_str())
                        && u.raw_target == target
                        && matches!(&u.reason, UnresolvedRefReason::AmbiguousTarget { candidates } if candidates.len() == 2)
                }),
                "expected AmbiguousTarget with 2 candidates for {target}"
            );
        }
    }
}

#[test]
fn p2b3_csb_r05_incremental_invalidation_and_completeness() {
    use priornoesis_graph::{CSharpGraphBuilder, RelationKind, UnresolvedRefReason};
    use std::collections::{BTreeMap, BTreeSet};

    let sdk = b"<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n".to_vec();

    // 1. Owner Adjudication R02-ADJ-3: Original A/A.cs (`namespace App; using N;`) preserved
    // byte-identically as conservatively unresolved (IncompleteScope) with Incremental == Cold;
    // plus separate positive companions (compilation-unit `using N;` and explicit `using global::N;`)
    // verifying the 3-step lifecycle (B.Helper.Go -> AmbiguousTarget -> B.Helper.Go restored).
    {
        let mut m = BTreeMap::new();
        m.insert("A/A.csproj".to_string(), b"<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><ProjectReference Include=\"../B/B.csproj\" /><ProjectReference Include=\"../C/C.csproj\" /></ItemGroup></Project>".to_vec());
        m.insert("B/B.csproj".to_string(), sdk.clone());
        m.insert("C/C.csproj".to_string(), sdk.clone());
        let mut s = BTreeMap::new();
        s.insert("B/B.cs".to_string(), b"namespace N; public class Helper { public static void Go() {} }\n".to_vec());
        s.insert("C/C.cs".to_string(), b"namespace Other; public class Dummy {}\n".to_vec());
        s.insert("A/A.cs".to_string(), b"namespace App; using N; public class A { public void Run() { Helper.Go(); } }\n".to_vec());
        let mut inc = CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m);
        let a_run = inc.graph().nodes.keys().find(|k| k.starts_with("A/A.cs::App.A.Run#method#")).unwrap().clone();
        assert!(!inc.graph().edges.iter().any(|e| e.relation == RelationKind::Calls));
        assert!(inc.graph().unresolved_references.iter().any(|u| {
            u.file == "A/A.cs"
                && u.enclosing_symbol.as_deref() == Some(a_run.as_str())
                && matches!(u.reason, UnresolvedRefReason::UnboundName)
        }));

        let c_new = b"namespace N; public class Helper { public static void Go() {} }\n".to_vec();
        let mut upd = BTreeMap::new();
        upd.insert("C/C.cs".to_string(), c_new.clone());
        inc.apply_changes(&upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        s.insert("C/C.cs".to_string(), c_new.clone());
        let cold = CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m);
        assert_eq!(inc.graph(), cold.graph());
        assert!(!inc.graph().edges.iter().any(|e| e.relation == RelationKind::Calls));

        // Positive companions: compilation-unit `using N;` and explicit `using global::N;`
        for (label, a_src) in [
            (
                "compilation_unit_using",
                b"using N;\nnamespace App; public class A { public void Run() { Helper.Go(); } }\n".to_vec(),
            ),
            (
                "explicit_global_using",
                b"namespace App; using global::N; public class A { public void Run() { Helper.Go(); } }\n".to_vec(),
            ),
        ] {
            let mut cs = BTreeMap::new();
            let c_orig = b"namespace Other; public class Dummy {}\n".to_vec();
            cs.insert("B/B.cs".to_string(), b"namespace N; public class Helper { public static void Go() {} }\n".to_vec());
            cs.insert("C/C.cs".to_string(), c_orig.clone());
            cs.insert("A/A.cs".to_string(), a_src);
            let mut inc_c = CSharpGraphBuilder::build_from_sources_and_manifests(&cs, &m);
            let c_a_run = inc_c.graph().nodes.keys().find(|k| k.starts_with("A/A.cs::App.A.Run#method#")).unwrap().clone();
            let c_b_go = inc_c.graph().nodes.keys().find(|k| k.starts_with("B/B.cs::N.Helper.Go#method#")).unwrap().clone();
            assert!(
                inc_c.graph().edges.iter().any(|e| e.relation == RelationKind::Calls && e.src == c_a_run && e.dst == c_b_go),
                "R02-ADJ-3 ({label}) initial must resolve A.Run -> exact B.Helper.Go"
            );

            // Step 2: C adds competing N.Helper -> AmbiguousTarget & edge removed
            inc_c.apply_changes(&BTreeMap::from([("C/C.cs".to_string(), c_new.clone())]), &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
            cs.insert("C/C.cs".to_string(), c_new.clone());
            assert_eq!(inc_c.graph(), CSharpGraphBuilder::build_from_sources_and_manifests(&cs, &m).graph());
            assert!(!inc_c.graph().edges.iter().any(|e| e.relation == RelationKind::Calls && e.dst == c_b_go));
            assert!(inc_c.graph().unresolved_references.iter().any(|u| {
                u.file == "A/A.cs" && matches!(&u.reason, UnresolvedRefReason::AmbiguousTarget { candidates } if candidates.len() == 2)
            }));

            // Step 3: C removes competing N.Helper -> B.Helper.Go restored
            inc_c.apply_changes(&BTreeMap::from([("C/C.cs".to_string(), c_orig.clone())]), &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
            cs.insert("C/C.cs".to_string(), c_orig);
            assert_eq!(inc_c.graph(), CSharpGraphBuilder::build_from_sources_and_manifests(&cs, &m).graph());
            assert!(
                inc_c.graph().edges.iter().any(|e| e.relation == RelationKind::Calls && e.src == c_a_run && e.dst == c_b_go),
                "R02-ADJ-3 ({label}) restoration must restore A.Run -> exact B.Helper.Go"
            );
        }
    }

    // 2. GlobalUsings.cs add & delete; partial-part add & delete; ProjectReference add & remove; Directory.Build.props add & remove
    {
        let mut m = BTreeMap::new();
        m.insert("A/A.csproj".to_string(), sdk.clone());
        m.insert("B/B.csproj".to_string(), sdk.clone());
        let mut s = BTreeMap::new();
        s.insert("B/B.cs".to_string(), b"namespace N; public class H { public static void Go() {} }\n".to_vec());
        s.insert("A/Use.cs".to_string(), b"namespace App; public class Use { public void Run() { H.Go(); } }\n".to_vec());
        let mut inc = CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m);

        // Add ProjectReference A -> B
        let a_ref = b"<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><ProjectReference Include=\"../B/B.csproj\" /></ItemGroup></Project>".to_vec();
        m.insert("A/A.csproj".to_string(), a_ref.clone());
        inc.apply_changes(&BTreeMap::new(), &BTreeSet::new(), &BTreeMap::from([("A/A.csproj".to_string(), a_ref)]), &BTreeSet::new()).unwrap();
        assert_eq!(inc.graph(), CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m).graph());

        // Add GlobalUsings.cs
        let gu = b"global using N;\n".to_vec();
        s.insert("A/GlobalUsings.cs".to_string(), gu.clone());
        inc.apply_changes(&BTreeMap::from([("A/GlobalUsings.cs".to_string(), gu)]), &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert_eq!(inc.graph(), CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m).graph());
        assert!(inc.graph().edges.iter().any(|e| e.relation == RelationKind::Calls && e.dst.starts_with("B/B.cs::N.H.Go#method#")));

        // Delete GlobalUsings.cs
        s.remove("A/GlobalUsings.cs");
        inc.apply_changes(&BTreeMap::new(), &BTreeSet::from(["A/GlobalUsings.cs".to_string()]), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert_eq!(inc.graph(), CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m).graph());

        // Add Directory.Build.props
        m.insert("Directory.Build.props".to_string(), b"<Project></Project>".to_vec());
        inc.apply_changes(&BTreeMap::new(), &BTreeSet::new(), &BTreeMap::from([("Directory.Build.props".to_string(), b"<Project></Project>".to_vec())]), &BTreeSet::new()).unwrap();
        assert_eq!(inc.graph(), CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m).graph());

        // Remove Directory.Build.props
        m.remove("Directory.Build.props");
        inc.apply_changes(&BTreeMap::new(), &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::from(["Directory.Build.props".to_string()])).unwrap();
        assert_eq!(inc.graph(), CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m).graph());

        // Remove ProjectReference A -> B
        m.insert("A/A.csproj".to_string(), sdk.clone());
        inc.apply_changes(&BTreeMap::new(), &BTreeSet::new(), &BTreeMap::from([("A/A.csproj".to_string(), sdk)]), &BTreeSet::new()).unwrap();
        assert_eq!(inc.graph(), CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m).graph());

        // Partial-part add & delete
        let p2 = b"namespace App; public partial class P { public void M2() {} }\n".to_vec();
        let p1 = b"namespace App; public partial class P { public void M1() { M2(); } }\n".to_vec();
        s.insert("A/P1.cs".to_string(), p1.clone());
        inc.apply_changes(&BTreeMap::from([("A/P1.cs".to_string(), p1)]), &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert_eq!(inc.graph(), CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m).graph());
        s.insert("A/P2.cs".to_string(), p2.clone());
        inc.apply_changes(&BTreeMap::from([("A/P2.cs".to_string(), p2)]), &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert_eq!(inc.graph(), CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m).graph());
        s.remove("A/P2.cs");
        inc.apply_changes(&BTreeMap::new(), &BTreeSet::from(["A/P2.cs".to_string()]), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert_eq!(inc.graph(), CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m).graph());
    }
}

#[test]
fn p2b3_csb_r02_residual_ultra_conservative_using_admission() {
    use priornoesis_graph::{CSharpGraphBuilder, RelationKind, UnresolvedRefReason};
    use std::collections::BTreeMap;

    let mut m = BTreeMap::new();
    m.insert("App.csproj".to_string(), b"<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n".to_vec());

    // R02-RES-1: namespace A + namespace P { using A; namespace A { ... } } -> IncompleteScope (0 Calls edges)
    {
        let mut s = BTreeMap::new();
        s.insert("Types.cs".to_string(), b"namespace A { public class Helper { public static void Execute() {} } }\n".to_vec());
        s.insert("Consumer.cs".to_string(), b"namespace P {\n    using A;\n    namespace A { public class Helper { public static void Execute() {} } }\n    public class Consumer { public void Run() { Helper.Execute(); } }\n}\n".to_vec());
        let g = CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m);
        let ir = g.graph();
        let cons_run = ir.nodes.keys().find(|k| k.starts_with("Consumer.cs::P.Consumer.Run#method#")).unwrap();
        assert!(!ir.edges.iter().any(|e| e.relation == RelationKind::Calls));
        assert!(ir.unresolved_references.iter().any(|u| {
            u.file == "Consumer.cs"
                && u.line == 4
                && u.enclosing_symbol.as_deref() == Some(cons_run.as_str())
                && u.raw_target == "Helper.Execute"
                && matches!(u.reason, UnresolvedRefReason::UnboundName)
        }));
    }

    // R02-RES-2: Relative alias inside block & file-scoped namespace fails closed; global:: alias resolves uniquely
    {
        let types = b"namespace A { public class Helper { public static void Execute() {} } }\n".to_vec();
        for (label, cons) in [
            ("block_rel_alias", b"namespace P {\n    using H = A.Helper;\n    public class Consumer { public void Run() { H.Execute(); } }\n}\n".to_vec()),
            ("file_scoped_rel_alias", b"namespace P;\nusing H = A.Helper;\npublic class Consumer { public void Run() { H.Execute(); } }\n".to_vec()),
        ] {
            let mut s = BTreeMap::new();
            s.insert("Types.cs".to_string(), types.clone());
            s.insert("Consumer.cs".to_string(), cons);
            let ir = CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m).graph().clone();
            let cons_run = ir.nodes.keys().find(|k| k.starts_with("Consumer.cs::P.Consumer.Run#method#")).unwrap();
            assert!(!ir.edges.iter().any(|e| e.relation == RelationKind::Calls), "{label} must emit 0 Calls edges");
            assert!(ir.unresolved_references.iter().any(|u| {
                u.file == "Consumer.cs"
                    && u.enclosing_symbol.as_deref() == Some(cons_run.as_str())
                    && u.raw_target == "H.Execute"
                    && matches!(u.reason, UnresolvedRefReason::UnboundName)
            }), "{label} must record IncompleteScope");
        }
        for (label, cons) in [
            ("block_global_alias", b"namespace P {\n    using H = global::A.Helper;\n    public class Consumer { public void Run() { H.Execute(); } }\n}\n".to_vec()),
            ("file_scoped_global_alias", b"namespace P;\nusing H = global::A.Helper;\npublic class Consumer { public void Run() { H.Execute(); } }\n".to_vec()),
        ] {
            let mut s = BTreeMap::new();
            s.insert("Types.cs".to_string(), types.clone());
            s.insert("Consumer.cs".to_string(), cons);
            let ir = CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m).graph().clone();
            let cons_run = ir.nodes.keys().find(|k| k.starts_with("Consumer.cs::P.Consumer.Run#method#")).unwrap();
            let a_exec = ir.nodes.keys().find(|k| k.starts_with("Types.cs::A.Helper.Execute#method#")).unwrap();
            assert!(ir.edges.iter().any(|e| {
                e.relation == RelationKind::Calls && e.src == *cons_run && e.dst == *a_exec
            }), "{label} must resolve to exact A.Helper.Execute key");
        }
    }

    // R02-RES-3: Unsupported relative using inside namespace blocks competing using global::B;
    {
        let types = b"namespace A {}\nnamespace B { public class Helper { public static void Execute() {} } }\n".to_vec();
        for (label, cons) in [
            ("block_mixed_rel_and_global", b"namespace P {\n    using A;\n    using global::B;\n    public class Consumer { public void Run() { Helper.Execute(); } }\n}\n".to_vec()),
            ("file_scoped_mixed_rel_and_global", b"namespace P;\nusing A;\nusing global::B;\npublic class Consumer { public void Run() { Helper.Execute(); } }\n".to_vec()),
        ] {
            let mut s = BTreeMap::new();
            s.insert("Types.cs".to_string(), types.clone());
            s.insert("Consumer.cs".to_string(), cons);
            let ir = CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m).graph().clone();
            let cons_run = ir.nodes.keys().find(|k| k.starts_with("Consumer.cs::P.Consumer.Run#method#")).unwrap();
            assert!(!ir.edges.iter().any(|e| e.relation == RelationKind::Calls), "{label} must not ignore unsupported relative using to admit competing global::B");
            assert!(ir.unresolved_references.iter().any(|u| {
                u.file == "Consumer.cs"
                    && u.enclosing_symbol.as_deref() == Some(cons_run.as_str())
                    && matches!(u.reason, UnresolvedRefReason::UnboundName)
            }), "{label} must record IncompleteScope");
        }
    }

    // R02-RES-4: Uniform file-scoped namespace lexical position controls (byte 0, comments/whitespace, BOM,
    // compilation-unit using before namespace, relative vs global:: after namespace, nested & sibling blocks)
    {
        let types = b"namespace A { public class Helper { public static void Execute() {} } }\nnamespace B { public class OnlyB { public static void Go() {} } }\n".to_vec();

        // Negative file-scoped cases: all must fail closed (IncompleteScope, 0 Calls edges)
        let neg_cases: &[(&str, &[u8])] = &[
            ("fs_byte0_rel", b"namespace P;\nusing A;\npublic class C { public void Run() { Helper.Execute(); } }\n"),
            ("fs_comment_ws_rel", b"// header comment\n   \nnamespace P;\nusing A;\npublic class C { public void Run() { Helper.Execute(); } }\n"),
            ("fs_bom_rel", "\u{FEFF}namespace P;\nusing A;\npublic class C { public void Run() { Helper.Execute(); } }\n".as_bytes()),
            ("fs_top_using_then_rel_after_ns", b"using A;\nnamespace P;\nusing B;\npublic class C { public void Run() { Helper.Execute(); } }\n"),
            ("nested_block_outer_global_inner_rel", b"namespace Outer {\n    using global::A;\n    namespace Inner {\n        using B;\n        public class C { public void Run() { Helper.Execute(); } }\n    }\n}\n"),
            ("sibling_block_isolation", b"namespace P1 { using global::A; }\nnamespace P2 { public class C { public void Run() { Helper.Execute(); } } }\n"),
        ];
        for (label, src) in neg_cases {
            let mut s = BTreeMap::new();
            s.insert("Types.cs".to_string(), types.clone());
            s.insert("C.cs".to_string(), src.to_vec());
            let ir = CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m).graph().clone();
            assert!(!ir.edges.iter().any(|e| e.relation == RelationKind::Calls), "{label} must emit 0 Calls edges");
        }

        // Positive cases: compilation-unit using before namespace (with/without BOM/comments) and global:: after namespace
        let pos_cases: &[(&str, &[u8], &str, u32)] = &[
            ("cu_using_before_fs", b"using A;\nnamespace P;\npublic class C { public void Run() { Helper.Execute(); } }\n", "Types.cs::A.Helper.Execute#method#", 3),
            ("cu_bom_using_before_fs", "\u{FEFF}// header\nusing A;\nnamespace P;\npublic class C { public void Run() { Helper.Execute(); } }\n".as_bytes(), "Types.cs::A.Helper.Execute#method#", 4),
            ("fs_bom_global_after_ns", "\u{FEFF}namespace P;\nusing global::A;\npublic class C { public void Run() { Helper.Execute(); } }\n".as_bytes(), "Types.cs::A.Helper.Execute#method#", 3),
            ("cu_top_a_and_fs_global_b", b"using A;\nnamespace P;\nusing global::B;\npublic class C { public void Run() { OnlyB.Go(); } }\n", "Types.cs::B.OnlyB.Go#method#", 4),
            ("project_local_global_using_global_b", b"global using global::B;\nnamespace P;\npublic class C { public void Run() { OnlyB.Go(); } }\n", "Types.cs::B.OnlyB.Go#method#", 3),
        ];
        for &(label, src, dst_prefix, site_line) in pos_cases {
            let mut s = BTreeMap::new();
            s.insert("Types.cs".to_string(), types.clone());
            s.insert("C.cs".to_string(), src.to_vec());
            let ir = CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m).graph().clone();
            let c_run = ir.nodes.keys().find(|k| k.starts_with("C.cs::") && k.contains(".C.Run#method#")).unwrap();
            let dst = ir.nodes.keys().find(|k| k.starts_with(dst_prefix)).unwrap();
            assert!(ir.edges.iter().any(|e| {
                e.relation == RelationKind::Calls
                    && e.src == *c_run
                    && e.dst == *dst
                    && e.confidence == priornoesis_graph::Confidence::Extracted
                    && e.provenance.site_file == "C.cs"
                    && e.provenance.site_line == site_line
            }), "{label} must resolve exact {dst} at C.cs:{site_line}");
        }
    }
}

#[test]
fn p2b3_csb_r03_residual_closed_numeric_and_conversion_admission() {
    use priornoesis_graph::{CSharpGraphBuilder, RelationKind};
    use std::collections::BTreeMap;

    let mut m = BTreeMap::new();
    m.insert("App.csproj".to_string(), b"<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n".to_vec());

    // R03-RES-1: char -> int widening & full 8-target char widening set vs non-widenings
    {
        let mut s = BTreeMap::new();
        s.insert("CharWiden.cs".to_string(), br#"
public class Base {
    public void Pick(char x) {}
    public void W1(char x) {}
    public void W2(char x) {}
    public void W3(char x) {}
    public void W4(char x) {}
    public void W5(char x) {}
    public void W6(char x) {}
    public void W7(char x) {}
    public void NonW(char x) {}
    public void NonWSB(char x) {}
    public void NonWB(char x) {}
}
public class Derived : Base {
    public void Pick(int x) {}
    public void W1(ushort x) {}
    public void W2(uint x) {}
    public void W3(long x) {}
    public void W4(ulong x) {}
    public void W5(float x) {}
    public void W6(double x) {}
    public void W7(decimal x) {}
    public void NonW(short x) {}
    public void NonWSB(sbyte x) {}
    public void NonWB(byte x) {}
    public void Run(char x) {
        Pick(x);
        W1(x); W2(x); W3(x); W4(x); W5(x); W6(x); W7(x);
        NonW(x); NonWSB(x); NonWB(x);
    }
}
"#.to_vec());
        let g = CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m);
        let ir = g.graph();
        let run = ir.nodes.keys().find(|k| k.starts_with("CharWiden.cs::Derived.Run#method#")).unwrap();
        let base_pick = ir.nodes.keys().find(|k| k.starts_with("CharWiden.cs::Base.Pick#method#")).unwrap();
        let der_pick = ir.nodes.keys().find(|k| k.starts_with("CharWiden.cs::Derived.Pick#method#")).unwrap();
        assert!(ir.edges.iter().any(|e| {
            e.relation == RelationKind::Calls
                && e.src == *run
                && e.dst == *der_pick
                && e.confidence == priornoesis_graph::Confidence::Extracted
                && e.provenance.site_file == "CharWiden.cs"
        }));
        assert!(!ir.edges.iter().any(|e| e.relation == RelationKind::Calls && e.src == *run && e.dst == *base_pick));
        for w in ["W1", "W2", "W3", "W4", "W5", "W6", "W7"] {
            let der_w = ir.nodes.keys().find(|k| k.starts_with(&format!("CharWiden.cs::Derived.{w}#method#"))).unwrap();
            let base_w = ir.nodes.keys().find(|k| k.starts_with(&format!("CharWiden.cs::Base.{w}#method#"))).unwrap();
            assert!(ir.edges.iter().any(|e| e.relation == RelationKind::Calls && e.src == *run && e.dst == *der_w), "char -> {w} must hit Derived");
            assert!(!ir.edges.iter().any(|e| e.relation == RelationKind::Calls && e.src == *run && e.dst == *base_w), "char -> {w} must not hit Base");
        }
        for nw in ["NonW", "NonWSB", "NonWB"] {
            let base_nonw = ir.nodes.keys().find(|k| k.starts_with(&format!("CharWiden.cs::Base.{nw}#method#"))).unwrap();
            let der_nonw = ir.nodes.keys().find(|k| k.starts_with(&format!("CharWiden.cs::Derived.{nw}#method#"))).unwrap();
            assert!(ir.edges.iter().any(|e| e.relation == RelationKind::Calls && e.src == *run && e.dst == *base_nonw), "char does not widen to {nw}, so Base.{nw}(char) must win");
            assert!(!ir.edges.iter().any(|e| e.relation == RelationKind::Calls && e.src == *run && e.dst == *der_nonw));
        }
    }

    // R03-RES-2, R03-RES-3, R03-RES-4: Range-based integer literals, unary minus, overflow, const long->ulong, enum
    {
        let mut s = BTreeMap::new();
        s.insert("Ranges.cs".to_string(), br#"
public enum E { A = 0 }
public class Base {
    public void PickU(ulong x) {}
    public void BInt(int x) {}
    public void BUInt(uint x) {}
    public void BLong(long x) {}
    public void BULong(ulong x) {}
    public void NegInt(long x) {}
    public void NegLong(long x) {}
    public void NegBlock(int x) {}
    public void LongU(long x) {}
    public void EnumB(int x) {}
}
public class Derived : Base {
    public void PickU(long x) {}
    public void BInt(short x) {}
    public void BUInt(int x) {}
    public void BLong(uint x) {}
    public void BULong(long x) {}
    public void NegInt(int x) {}
    public void NegLong(int x) {}
    public void NegBlock(long x) {}
    public void LongU(ulong x) {}
    public void EnumB(E x) {}
    public void Run(long v) {
        PickU(4294967296U);
        BInt(2147483647);
        BUInt(2147483648);
        BUInt(4294967295);
        BLong(4294967296);
        BLong(9223372036854775807);
        BULong(9223372036854775808);
        BULong(9223372036854775808L);
        BULong(18446744073709551615);
        NegInt(-2147483648);
        NegLong(-2147483649);
        NegLong(-9223372036854775808);
        NegLong(-9223372036854775808L);
        NegBlock(-1U);
        NegBlock(-4294967296U);
        NegBlock(-1UL);
        NegBlock(-9223372036854775809);
        NegBlock(-(1));
        NegBlock(--1);
        NegBlock(+1);
        BULong(18446744073709551616);
        LongU(v);
        EnumB(0);
    }
}
"#.to_vec());
        let g = CSharpGraphBuilder::build_from_sources_and_manifests(&s, &m);
        let ir = g.graph();
        let run = ir.nodes.keys().find(|k| k.starts_with("Ranges.cs::Derived.Run#method#")).unwrap();

        let base_pick_u = ir.nodes.keys().find(|k| k.starts_with("Ranges.cs::Base.PickU#method#")).unwrap();
        let der_pick_u = ir.nodes.keys().find(|k| k.starts_with("Ranges.cs::Derived.PickU#method#")).unwrap();
        assert!(ir.edges.iter().any(|e| {
            e.relation == RelationKind::Calls
                && e.src == *run
                && e.dst == *base_pick_u
                && e.confidence == priornoesis_graph::Confidence::Extracted
                && e.provenance.site_file == "Ranges.cs"
        }), "4294967296U must resolve to Base.PickU(ulong)");
        assert!(!ir.edges.iter().any(|e| e.relation == RelationKind::Calls && e.src == *run && e.dst == *der_pick_u), "4294967296U must NOT resolve to Derived.PickU(long)");

        let base_bint = ir.nodes.keys().find(|k| k.starts_with("Ranges.cs::Base.BInt#method#")).unwrap();
        let base_buint = ir.nodes.keys().find(|k| k.starts_with("Ranges.cs::Base.BUInt#method#")).unwrap();
        let base_blong = ir.nodes.keys().find(|k| k.starts_with("Ranges.cs::Base.BLong#method#")).unwrap();
        let base_bulong = ir.nodes.keys().find(|k| k.starts_with("Ranges.cs::Base.BULong#method#")).unwrap();
        let der_neg_int = ir.nodes.keys().find(|k| k.starts_with("Ranges.cs::Derived.NegInt#method#")).unwrap();
        let base_neg_long = ir.nodes.keys().find(|k| k.starts_with("Ranges.cs::Base.NegLong#method#")).unwrap();
        assert!(ir.edges.iter().any(|e| e.relation == RelationKind::Calls && e.src == *run && e.dst == *base_bint));
        assert_eq!(ir.edges.iter().filter(|e| e.relation == RelationKind::Calls && e.src == *run && e.dst == *base_buint).count(), 2);
        assert_eq!(ir.edges.iter().filter(|e| e.relation == RelationKind::Calls && e.src == *run && e.dst == *base_blong).count(), 2);
        // 3 valid ulong calls (9223372036854775808, 9223372036854775808L, 18446744073709551615); overflow 18446744073709551616 blocked!
        assert_eq!(ir.edges.iter().filter(|e| e.relation == RelationKind::Calls && e.src == *run && e.dst == *base_bulong).count(), 3);
        assert!(ir.edges.iter().any(|e| e.relation == RelationKind::Calls && e.src == *run && e.dst == *der_neg_int));
        assert_eq!(ir.edges.iter().filter(|e| e.relation == RelationKind::Calls && e.src == *run && e.dst == *base_neg_long).count(), 3);

        // Blocked controls must have ZERO Calls edges (no unsafe Base fallthrough!) and UnresolvedReference recorded
        assert_eq!(ir.unresolved_references.iter().filter(|u| u.file == "Ranges.cs" && u.raw_target == "NegBlock").count(), 7);
        assert!(ir.unresolved_references.iter().any(|u| u.file == "Ranges.cs" && u.raw_target == "LongU"));
        assert!(ir.unresolved_references.iter().any(|u| u.file == "Ranges.cs" && u.raw_target == "EnumB"));

        // Blocked controls must have ZERO Calls edges (no unsafe Base fallthrough!)
        for blocked_prefix in [
            "Ranges.cs::Base.NegBlock#method#",
            "Ranges.cs::Derived.NegBlock#method#",
            "Ranges.cs::Base.LongU#method#",
            "Ranges.cs::Derived.LongU#method#",
            "Ranges.cs::Base.EnumB#method#",
            "Ranges.cs::Derived.EnumB#method#",
        ] {
            let k = ir.nodes.keys().find(|n| n.starts_with(blocked_prefix)).unwrap();
            assert!(!ir.edges.iter().any(|e| e.relation == RelationKind::Calls && e.dst == *k), "blocked control {blocked_prefix} must have 0 Calls edges");
        }
    }
}
