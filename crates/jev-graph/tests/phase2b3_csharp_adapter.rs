#![cfg(feature = "lang-csharp")]

use jev_graph::csharp_lang::{
    extract_csharp_file, CSharpParseStatus, CsPassMode, CsTypeKind, CsVisibility,
};
use jev_graph::ir::IrIdentityStability;
use jev_graph::lang_registry::{descriptor_for, LanguageId, LanguageSupportStatus};
use jev_graph::UnifiedSymbolResolver;
use jev_symbol::{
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
        LanguageSupportStatus::GrammarRegisteredAdapterPending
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
        assert_eq!(s.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
        assert!(s.semantic_collision_detected);
    }

    // 3. System.Nullable<int> & cross-namespace struct isolation
    let n1 = extract_csharp_file("N1.cs", b"public class N { public void F(int? x) {} }\n");
    let n2 = extract_csharp_file("N1.cs", b"public class N { public void F(System.Nullable<int> x) {} }\n");
    let n3 = extract_csharp_file(
        "N1.cs",
        b"public class N { public void F(global::System.Nullable<System.Int32> x) {} }\n",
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
