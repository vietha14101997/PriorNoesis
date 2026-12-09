#![allow(clippy::too_many_lines)]

#[cfg(not(feature = "lang-kotlin"))]
#[test]
fn p2c1_kotlin_c11d_disabled_feature_verification_unavailable() {
    use priornoesis_graph::scanner::{scan_workspace_worktree_with_options, ScanHooks, ScanOptions};
    use priornoesis_graph::unified::UnifiedSymbolResolver;
    use priornoesis_symbol::{AnchorResolver, AnchorState, AnchorVerifyInput};
    use std::fs;
    use tempfile::TempDir;

    let src = b"package app\nfun ok(x: Int): Int = x\n";
    let resolver = UnifiedSymbolResolver::new();
    let v = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "src/main/kotlin/app/Disabled.kt",
            symbol_name: Some("ok"),
            canonical_key: Some("src/main/kotlin/app/Disabled.kt::ok#function"),
            signature_hash: None,
            fp_v1_legacy: None,
            fp_v2_ast: Some("ast-v2:kotlin:1:1:0123456789abcdef0123456789abcdef"),
        },
        src,
    );
    assert_eq!(v.state, AnchorState::VerificationUnavailable);

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("src/main/kotlin/app")).unwrap();
    fs::write(ws.join("src/main/kotlin/app/Disabled.kt"), src).unwrap();
    let scan_zero = scan_workspace_worktree_with_options(
        &ws,
        &ScanHooks::default(),
        ScanOptions {
            enabled_langs_mask: 0,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    assert!(scan_zero.sources.is_empty());
    assert!(scan_zero.kotlin_inventory.rejected_kt_paths.is_empty());
    assert!(scan_zero.kotlin_inventory.colocated_java_paths.is_empty());
}

#[cfg(feature = "lang-kotlin")]
mod kt_enabled {
    use priornoesis_graph::ir::{EdgeProvenanceKind, IrInvariantError, NodeIdentityKind, UnresolvedRefKind, UnresolvedRefReason};
    use priornoesis_graph::ir_cache::{CacheLoadOutcome, CacheWriteStatus, IrCache, IrCacheCompatKey};
    use priornoesis_graph::kotlin_ir::KotlinGraphBuilder;
    use priornoesis_graph::kotlin_lang::{extract_kotlin_file, kotlin_thread_parse_stats, reset_kotlin_thread_parse_stats};
    use priornoesis_graph::publish::{PublishError, PublishHooks};
    use priornoesis_graph::scanner::{enabled_implemented_langs_mask, scan_workspace_worktree_with_options, KotlinPhysicalInventory, ScanHooks, ScanOptions, LANG_MASK_KOTLIN, RESOLUTION_PROFILE_ID_V1};
    #[cfg(all(feature = "tier1a-langs", feature = "tier1b-langs", feature = "tier2-langs"))]
    use priornoesis_graph::scanner::LANG_MASK_C;
    #[cfg(all(feature = "tier1a-langs", feature = "tier1b-langs", feature = "tier2-langs"))]
    use priornoesis_graph::FileKind;
    use priornoesis_graph::workspace_ir::WorkspaceGraphBuilder;
    use priornoesis_graph::{compile_graph_ir_to_csr, serialize_framed_snapshot, Confidence, CsrHeaderMetadata, GraphIndexView, GraphPublisher, MmapCsrView, OwnedCsrView, PublishOptions, PublishOutcome, RelationKind, SnapshotValidationError, PREAMBLE_SIZE};
    use priornoesis_storage::{IrCacheDb, IrCacheLimits, StorageError, WorktreeCacheBuildLock};
    use priornoesis_symbol::SymbolKey;
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::Path;
    use tempfile::TempDir;

    struct ExpSym {
        key: &'static str,
        rel_path: &'static str,
        container: Option<&'static str>,
        name: &'static str,
        kind: &'static str,
        identity_kind: &'static str,
        full_sig: Option<&'static str>,
        sig_hash: Option<&'static str>,
    }

    struct ExpEdge {
        src: &'static str,
        dst: &'static str,
        rel: &'static str,
        conf: &'static str,
        provenance: EdgeProvenanceKind,
        site_file: &'static str,
        line: u32,
    }

    struct ExpUnres {
        file: &'static str,
        enclosing_symbol: Option<&'static str>,
        line: u32,
        kind: &'static str,
        raw_target: &'static str,
        reason: &'static str,
        detail: Option<&'static str>,
        candidates: &'static [&'static str],
    }

    struct ProhibEdge {
        src: &'static str,
        dst: &'static str,
        rel: &'static str,
        site_line: Option<u32>,
    }

    fn write_disk_files(root: &Path, files: &BTreeMap<String, Vec<u8>>) {
        for (rel, bytes) in files {
            let p = root.join(rel);
            if let Some(par) = p.parent() {
                fs::create_dir_all(par).unwrap();
            }
            fs::write(p, bytes).unwrap();
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_graph_oracles(
        tag: &str,
        g: &priornoesis_graph::ir::GraphIr,
        exp_syms: &[ExpSym],
        enforce_full_symbol_set: bool,
        exp_edges: &[ExpEdge],
        exp_unres: &[ExpUnres],
        prohib_edges: &[ProhibEdge],
        prohib_syms: &[&'static str],
        synth_absent: &[&'static str],
        exp_admitted: Option<&[&'static str]>,
        exp_parse_status: &[(&'static str, &'static str)],
        failures: &mut Vec<String>,
    ) {
        if let Err(e) = g.validate_invariants() {
            failures.push(format!("{tag}: invariant error: {e}"));
        }

        if enforce_full_symbol_set && g.nodes.len() != exp_syms.len() {
            let actual_keys: Vec<_> = g.nodes.keys().collect();
            let exp_keys: Vec<_> = exp_syms.iter().map(|s| s.key).collect();
            failures.push(format!(
                "{tag}: complete symbol count mismatch: actual={} expected={}; actual={actual_keys:?}; exp={exp_keys:?}",
                g.nodes.len(),
                exp_syms.len()
            ));
        }

        for es in exp_syms {
            match g.nodes.get(es.key) {
                None => {
                    let keys: Vec<_> = g.nodes.keys().collect();
                    failures.push(format!("{tag}: missing expected symbol '{}'; actual={keys:?}", es.key));
                }
                Some(node) => {
                    if node.file_path != es.rel_path {
                        failures.push(format!("{tag}: file_path mismatch for {}: actual='{}' expected='{}'", es.key, node.file_path, es.rel_path));
                    }
                    if node.container.as_deref() != es.container {
                        failures.push(format!("{tag}: container mismatch for {}: actual={:?} expected={:?}", es.key, node.container, es.container));
                    }
                    if node.name != es.name {
                        failures.push(format!("{tag}: name mismatch for {}: actual='{}' expected='{}'", es.key, node.name, es.name));
                    }
                    if node.kind != es.kind {
                        failures.push(format!("{tag}: kind mismatch for {}: actual='{}' expected='{}'", es.key, node.kind, es.kind));
                    }
                    let id_str = match node.identity_kind {
                        NodeIdentityKind::Module => "Module",
                        NodeIdentityKind::Symbol => "Symbol",
                    };
                    if id_str != es.identity_kind {
                        failures.push(format!("{tag}: identity_kind mismatch for {}: actual='{id_str}' expected='{}'", es.key, es.identity_kind));
                    }
                    if let Some(exp_sh) = es.sig_hash {
                        match SymbolKey::from_canonical_string(es.key) {
                            Some(sk) => {
                                if sk.sig_hash.as_deref() != Some(exp_sh) {
                                    failures.push(format!("{tag}: sig_hash mismatch in SymbolKey for {}: actual={:?} expected={exp_sh}", es.key, sk.sig_hash));
                                }
                            }
                            None => failures.push(format!("{tag}: SymbolKey::from_canonical_string failed for {}", es.key)),
                        }
                    }
                }
            }
        }

        for ps in prohib_syms {
            if g.nodes.contains_key(*ps) {
                failures.push(format!("{tag}: prohibited symbol present: '{ps}'"));
            }
        }
        for sa in synth_absent {
            if g.nodes.contains_key(*sa) {
                failures.push(format!("{tag}: synthetic node should be absent: '{sa}'"));
            }
        }

        if let Some(adm) = exp_admitted {
            let actual_files: BTreeSet<&str> = g.files.keys().map(String::as_str).collect();
            let expected_files: BTreeSet<&str> = adm.iter().copied().collect();
            if actual_files != expected_files {
                failures.push(format!("{tag}: admitted files mismatch: actual={actual_files:?} expected={expected_files:?}"));
            }
        }
        for (rp, st) in exp_parse_status {
            match g.files.get(*rp) {
                None => failures.push(format!("{tag}: missing admitted file summary for parse_status check '{rp}'")),
                Some(sum) => {
                    if sum.capability.parse_status != *st {
                        failures.push(format!("{tag}: parse_status mismatch for '{rp}': actual='{}' expected='{st}'", sum.capability.parse_status));
                    }
                }
            }
        }

        if g.edges.len() != exp_edges.len() {
            failures.push(format!("{tag}: edge count mismatch: actual={} expected={}; actual={:?}; unres={:?}", g.edges.len(), exp_edges.len(), g.edges, g.unresolved_references));
        }
        for ee in exp_edges {
            let found = g.edges.iter().any(|e| {
                let rel_s = match e.relation {
                    RelationKind::Calls => "Calls",
                    RelationKind::Inherits => "Inherits",
                    _ => "Other",
                };
                let conf_s = match e.confidence {
                    Confidence::Extracted => "Extracted",
                    Confidence::Inferred => "Inferred",
                };
                e.src == ee.src
                    && e.dst == ee.dst
                    && rel_s == ee.rel
                    && conf_s == ee.conf
                    && e.provenance.kind == ee.provenance
                    && e.provenance.site_file == ee.site_file
                    && e.provenance.site_line == ee.line
            });
            if !found {
                failures.push(format!("{tag}: missing edge ({} -> {} {:?} @{}:L{}); actual={:?}", ee.src, ee.dst, ee.provenance, ee.site_file, ee.line, g.edges));
            }
        }

        for pe in prohib_edges {
            let hit = g.edges.iter().any(|e| {
                let rel_s = match e.relation {
                    RelationKind::Calls => "Calls",
                    RelationKind::Inherits => "Inherits",
                    _ => "Other",
                };
                e.src == pe.src
                    && e.dst == pe.dst
                    && rel_s == pe.rel
                    && pe.site_line.is_none_or(|l| e.provenance.site_line == l)
            });
            if hit {
                failures.push(format!("{tag}: prohibited edge present ({} -> {} {}); actual={:?}", pe.src, pe.dst, pe.rel, g.edges));
            }
        }

        if g.unresolved_references.len() != exp_unres.len() {
            failures.push(format!("{tag}: unresolved count mismatch: actual={} expected={}; actual={:?}", g.unresolved_references.len(), exp_unres.len(), g.unresolved_references));
        }
        for eu in exp_unres {
            let found = g.unresolved_references.iter().any(|u| {
                let k_s = match u.kind {
                    UnresolvedRefKind::Call => "Call",
                    UnresolvedRefKind::Inheritance => "Inheritance",
                    _ => "Other",
                };
                let (r_s, det_opt, cands_opt): (&str, Option<&str>, Option<&[String]>) = match &u.reason {
                    UnresolvedRefReason::ExternalOrMissingModule => ("ExternalOrMissingModule", None, None),
                    UnresolvedRefReason::SymbolNotFoundInModule => ("SymbolNotFoundInModule", None, None),
                    UnresolvedRefReason::DynamicReceiver => ("DynamicReceiver", None, None),
                    UnresolvedRefReason::DynamicCallee => ("DynamicCallee", None, None),
                    UnresolvedRefReason::AmbiguousTarget { candidates } => ("AmbiguousTarget", None, Some(candidates.as_slice())),
                    UnresolvedRefReason::WildcardSourceUnavailable => ("WildcardSourceUnavailable", None, None),
                    UnresolvedRefReason::UnsupportedBuildConfig { detail } => {
                        ("UnsupportedBuildConfig", Some(detail.as_str()), None)
                    }
                    _ => ("Other", None, None),
                };
                let cand_match = if eu.candidates.is_empty() {
                    cands_opt.is_none_or(|c| c.is_empty())
                } else {
                    cands_opt.is_some_and(|c| {
                        c.len() == eu.candidates.len()
                            && c.iter().map(String::as_str).eq(eu.candidates.iter().copied())
                    })
                };
                u.file == eu.file
                    && u.enclosing_symbol.as_deref() == eu.enclosing_symbol
                    && u.line == eu.line
                    && k_s == eu.kind
                    && u.raw_target == eu.raw_target
                    && r_s == eu.reason
                    && eu.detail.is_none_or(|d| det_opt == Some(d))
                    && cand_match
            });
            if !found {
                failures.push(format!("{tag}: missing unresolved ({}:L{} enc={:?} {} {:?} cands={:?}); actual={:?}", eu.file, eu.line, eu.enclosing_symbol, eu.raw_target, eu.reason, eu.candidates, g.unresolved_references));
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_fixture(
        fixture_id: &str,
        files: &[(&str, &[u8])],
        rej_kt: &[&str],
        col_java: &[&str],
        exp_syms: &[ExpSym],
        exp_edges: &[ExpEdge],
        exp_unres: &[ExpUnres],
        prohib_edges: &[ProhibEdge],
        prohib_syms: &[&'static str],
        synth_absent: &[&'static str],
        exp_admitted: &[&'static str],
        exp_parse_status: &[(&'static str, &'static str)],
        failures: &mut Vec<String>,
    ) {
        let mut sources = BTreeMap::new();
        for (p, b) in files {
            sources.insert((*p).to_string(), b.to_vec());
        }
        let mut inv = KotlinPhysicalInventory::default();
        for r in rej_kt {
            inv.rejected_kt_paths.insert((*r).to_string());
        }
        for j in col_java {
            inv.colocated_java_paths.insert((*j).to_string());
        }
        let b = KotlinGraphBuilder::build_from_sources_with_inventory(&sources, &inv);
        collect_graph_oracles(
            fixture_id,
            b.graph(),
            exp_syms,
            true,
            exp_edges,
            exp_unres,
            prohib_edges,
            prohib_syms,
            synth_absent,
            Some(exp_admitted),
            exp_parse_status,
            failures,
        );

        // Verify exact KotlinSymbol full_sig & sig_hash for admitted symbols via extract_kotlin_file
        let mut extracted_syms: BTreeMap<String, (Option<String>, Option<String>)> = BTreeMap::new();
        for rp in exp_admitted {
            if let Some(bytes) = sources.get(*rp) {
                let ext = extract_kotlin_file(rp, bytes);
                for sym in ext.symbols {
                    extracted_syms.insert(sym.key, (sym.full_sig, sym.sig_hash));
                }
            }
        }
        for es in exp_syms {
            if let Some((actual_full, actual_hash)) = extracted_syms.get(es.key) {
                if actual_full.as_deref() != es.full_sig {
                    failures.push(format!("{fixture_id}: full_sig mismatch for {}: actual={actual_full:?} expected={:?}", es.key, es.full_sig));
                }
                if actual_hash.as_deref() != es.sig_hash {
                    failures.push(format!("{fixture_id}: sig_hash mismatch for {}: actual={actual_hash:?} expected={:?}", es.key, es.sig_hash));
                }
            } else if !exp_admitted.is_empty() {
                failures.push(format!("{fixture_id}: extract_kotlin_file missing expected symbol '{}'", es.key));
            }
        }
    }

    #[test]
    fn p2c1_kotlin_55_concrete_fixtures() {
        let mut failures: Vec<String> = Vec::new();
        // KT-C01a: Clean src/main/kotlin admission vs Unclassified build/X.kt extraction-only (0 edges)
        check_fixture(
            "KT-C01a",
            &[
                ("src/main/kotlin/a/A.kt", "package a\nfun ok() {}\n".as_bytes()),
                ("build/X.kt", "package a\nprivate fun p() {}\nfun run() {\n    p()\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "build/X.kt::<module>#module", rel_path: "build/X.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "build/X.kt::p#function#4346a6c95410169c", rel_path: "build/X.kt", container: None, name: "p", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
                ExpSym { key: "build/X.kt::run#function#4346a6c95410169c", rel_path: "build/X.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
                ExpSym { key: "src/main/kotlin/a/A.kt::<module>#module", rel_path: "src/main/kotlin/a/A.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/a/A.kt::ok#function#4346a6c95410169c", rel_path: "src/main/kotlin/a/A.kt", container: None, name: "ok", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
            ],
            &[
            ],
            &[
                ExpUnres { file: "build/X.kt", enclosing_symbol: Some("build/X.kt::run#function#4346a6c95410169c"), line: 4, kind: "Call", raw_target: "p", reason: "UnsupportedBuildConfig", detail: Some("kotlin_unclassified_source_root"), candidates: &[] },
            ],
            &[
                ProhibEdge { src: "build/X.kt::run#function#4346a6c95410169c", dst: "build/X.kt::p#function#4346a6c95410169c", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["build/X.kt", "src/main/kotlin/a/A.kt"],
            &[("build/X.kt", "ok"), ("src/main/kotlin/a/A.kt", "ok")],
            &mut failures,
        );
        // KT-C01b: UTF-8 BOM, embedded NUL, invalid UTF-8 rejected into kt_rejected_paths; .kts and .KT excluded
        check_fixture(
            "KT-C01b",
            &[
                ("src/main/kotlin/a/Bom.kt", &[0xef, 0xbb, 0xbf, 0x70, 0x61, 0x63, 0x6b, 0x61, 0x67, 0x65, 0x20, 0x61, 0x0a, 0x66, 0x75, 0x6e, 0x20, 0x62, 0x6f, 0x6d, 0x28, 0x29, 0x20, 0x7b, 0x7d, 0x0a]),
                ("src/main/kotlin/a/Nul.kt", &[0x70, 0x61, 0x63, 0x6b, 0x61, 0x67, 0x65, 0x20, 0x61, 0x0a, 0x66, 0x75, 0x6e, 0x20, 0x6e, 0x75, 0x6c, 0x28, 0x29, 0x20, 0x7b, 0x7d, 0x00, 0x0a]),
                ("src/main/kotlin/a/BadUtf8.kt", &[0x70, 0x61, 0x63, 0x6b, 0x61, 0x67, 0x65, 0x20, 0x61, 0x0a, 0x2f, 0x2f, 0x20, 0xff, 0xfe, 0x0a]),
                ("build.gradle.kts", "plugins {}\n".as_bytes()),
                ("src/main/kotlin/a/Upper.KT", "package a\nfun up() {}\n".as_bytes()),
            ],
            &["src/main/kotlin/a/BadUtf8.kt", "src/main/kotlin/a/Bom.kt", "src/main/kotlin/a/Nul.kt"],
            &[],
            &[
            ],
            &[
            ],
            &[
            ],
            &[
            ],
            &[],
            &[],
            &[],
            &[],
            &mut failures,
        );
        // KT-C02a: M-CONV same-root public class/interface heritage and cross-file top-level call
        check_fixture(
            "KT-C02a",
            &[
                ("src/main/kotlin/app/Prov.kt", "package app\nopen class Base\ninterface Api\nfun pub() {}\n".as_bytes()),
                ("src/main/kotlin/app/Use.kt", "package app\nclass Sub : Base(), Api\nfun go() {\n    pub()\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/Prov.kt::Api#interface", rel_path: "src/main/kotlin/app/Prov.kt", container: None, name: "Api", kind: "interface", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Prov.kt::Base#class", rel_path: "src/main/kotlin/app/Prov.kt", container: None, name: "Base", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Prov.kt::<module>#module", rel_path: "src/main/kotlin/app/Prov.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Prov.kt::pub#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/Prov.kt", container: None, name: "pub", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
                ExpSym { key: "src/main/kotlin/app/Use.kt::Sub#class", rel_path: "src/main/kotlin/app/Use.kt", container: None, name: "Sub", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Use.kt::<module>#module", rel_path: "src/main/kotlin/app/Use.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Use.kt::go#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/Use.kt", container: None, name: "go", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
            ],
            &[
                ExpEdge { src: "src/main/kotlin/app/Use.kt::Sub#class", dst: "src/main/kotlin/app/Prov.kt::Base#class", rel: "Inherits", conf: "Extracted", provenance: EdgeProvenanceKind::ExplicitClassBase, site_file: "src/main/kotlin/app/Use.kt", line: 2 },
                ExpEdge { src: "src/main/kotlin/app/Use.kt::Sub#class", dst: "src/main/kotlin/app/Prov.kt::Api#interface", rel: "Inherits", conf: "Extracted", provenance: EdgeProvenanceKind::ImplementsInterface, site_file: "src/main/kotlin/app/Use.kt", line: 2 },
                ExpEdge { src: "src/main/kotlin/app/Use.kt::go#function#4346a6c95410169c", dst: "src/main/kotlin/app/Prov.kt::pub#function#4346a6c95410169c", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/app/Use.kt", line: 4 },
            ],
            &[
            ],
            &[
            ],
            &[],
            &[],
            &["src/main/kotlin/app/Prov.kt", "src/main/kotlin/app/Use.kt"],
            &[("src/main/kotlin/app/Prov.kt", "ok"), ("src/main/kotlin/app/Use.kt", "ok")],
            &mut failures,
        );
        // KT-C02b: Cross-file internal function blocked under M-CONV
        check_fixture(
            "KT-C02b",
            &[
                ("src/main/kotlin/app/Sec.kt", "package app\ninternal fun sec() {}\n".as_bytes()),
                ("src/main/kotlin/app/Use.kt", "package app\nfun go() {\n    sec()\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/Sec.kt::<module>#module", rel_path: "src/main/kotlin/app/Sec.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Sec.kt::sec#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/Sec.kt", container: None, name: "sec", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
                ExpSym { key: "src/main/kotlin/app/Use.kt::<module>#module", rel_path: "src/main/kotlin/app/Use.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Use.kt::go#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/Use.kt", container: None, name: "go", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
            ],
            &[
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/Use.kt", enclosing_symbol: Some("src/main/kotlin/app/Use.kt::go#function#4346a6c95410169c"), line: 3, kind: "Call", raw_target: "sec", reason: "UnsupportedBuildConfig", detail: Some("internal_visibility_unproven_module"), candidates: &[] },
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/Use.kt::go#function#4346a6c95410169c", dst: "src/main/kotlin/app/Sec.kt::sec#function#4346a6c95410169c", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/Sec.kt", "src/main/kotlin/app/Use.kt"],
            &[("src/main/kotlin/app/Sec.kt", "ok"), ("src/main/kotlin/app/Use.kt", "ok")],
            &mut failures,
        );
        // KT-C02c: Cross-file sealed class inheritance blocked under M-CONV
        check_fixture(
            "KT-C02c",
            &[
                ("src/main/kotlin/app/SBase.kt", "package app\nsealed class SBase\n".as_bytes()),
                ("src/main/kotlin/app/SSub.kt", "package app\nclass SSub : SBase()\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/SBase.kt::SBase#class", rel_path: "src/main/kotlin/app/SBase.kt", container: None, name: "SBase", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/SBase.kt::<module>#module", rel_path: "src/main/kotlin/app/SBase.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/SSub.kt::SSub#class", rel_path: "src/main/kotlin/app/SSub.kt", container: None, name: "SSub", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/SSub.kt::<module>#module", rel_path: "src/main/kotlin/app/SSub.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
            ],
            &[
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/SSub.kt", enclosing_symbol: Some("src/main/kotlin/app/SSub.kt::SSub#class"), line: 2, kind: "Inheritance", raw_target: "SBase", reason: "UnsupportedBuildConfig", detail: Some("sealed_inheritance_unproven_module"), candidates: &[] },
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/SSub.kt::SSub#class", dst: "src/main/kotlin/app/SBase.kt::SBase#class", rel: "Inherits", site_line: None },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/SBase.kt", "src/main/kotlin/app/SSub.kt"],
            &[("src/main/kotlin/app/SBase.kt", "ok"), ("src/main/kotlin/app/SSub.kt", "ok")],
            &mut failures,
        );
        // KT-C02d: Test -> Main cross-root call blocked under M-CONV
        check_fixture(
            "KT-C02d",
            &[
                ("src/main/kotlin/app/Prod.kt", "package app\nfun prod() {}\n".as_bytes()),
                ("src/test/kotlin/app/ProdTest.kt", "package app\nfun testProd() {\n    prod()\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/Prod.kt::<module>#module", rel_path: "src/main/kotlin/app/Prod.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Prod.kt::prod#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/Prod.kt", container: None, name: "prod", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
                ExpSym { key: "src/test/kotlin/app/ProdTest.kt::<module>#module", rel_path: "src/test/kotlin/app/ProdTest.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/test/kotlin/app/ProdTest.kt::testProd#function#4346a6c95410169c", rel_path: "src/test/kotlin/app/ProdTest.kt", container: None, name: "testProd", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
            ],
            &[
            ],
            &[
                ExpUnres { file: "src/test/kotlin/app/ProdTest.kt", enclosing_symbol: Some("src/test/kotlin/app/ProdTest.kt::testProd#function#4346a6c95410169c"), line: 3, kind: "Call", raw_target: "prod", reason: "UnsupportedBuildConfig", detail: Some("cross_source_root_blocked"), candidates: &[] },
            ],
            &[
                ProhibEdge { src: "src/test/kotlin/app/ProdTest.kt::testProd#function#4346a6c95410169c", dst: "src/main/kotlin/app/Prod.kt::prod#function#4346a6c95410169c", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/Prod.kt", "src/test/kotlin/app/ProdTest.kt"],
            &[("src/main/kotlin/app/Prod.kt", "ok"), ("src/test/kotlin/app/ProdTest.kt", "ok")],
            &mut failures,
        );
        // KT-C02e: Cross-module mod-a -> mod-b call blocked under M-CONV
        check_fixture(
            "KT-C02e",
            &[
                ("mod-a/src/main/kotlin/a/A.kt", "package a\nfun fnA() {}\n".as_bytes()),
                ("mod-b/src/main/kotlin/b/B.kt", "package b\nimport a.fnA\nfun fnB() {\n    fnA()\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "mod-a/src/main/kotlin/a/A.kt::<module>#module", rel_path: "mod-a/src/main/kotlin/a/A.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "mod-a/src/main/kotlin/a/A.kt::fnA#function#4346a6c95410169c", rel_path: "mod-a/src/main/kotlin/a/A.kt", container: None, name: "fnA", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
                ExpSym { key: "mod-b/src/main/kotlin/b/B.kt::<module>#module", rel_path: "mod-b/src/main/kotlin/b/B.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "mod-b/src/main/kotlin/b/B.kt::fnB#function#4346a6c95410169c", rel_path: "mod-b/src/main/kotlin/b/B.kt", container: None, name: "fnB", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
            ],
            &[
            ],
            &[
                ExpUnres { file: "mod-b/src/main/kotlin/b/B.kt", enclosing_symbol: Some("mod-b/src/main/kotlin/b/B.kt::fnB#function#4346a6c95410169c"), line: 4, kind: "Call", raw_target: "fnA", reason: "UnsupportedBuildConfig", detail: Some("cross_module_blocked"), candidates: &[] },
            ],
            &[
                ProhibEdge { src: "mod-b/src/main/kotlin/b/B.kt::fnB#function#4346a6c95410169c", dst: "mod-a/src/main/kotlin/a/A.kt::fnA#function#4346a6c95410169c", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["mod-a/src/main/kotlin/a/A.kt", "mod-b/src/main/kotlin/b/B.kt"],
            &[("mod-a/src/main/kotlin/a/A.kt", "ok"), ("mod-b/src/main/kotlin/b/B.kt", "ok")],
            &mut failures,
        );
        // KT-C02f: Imported/aliased class & interface inheritance plus InterfaceExtends
        check_fixture(
            "KT-C02f",
            &[
                ("src/main/kotlin/lib/BaseTypes.kt", "package lib\nopen class Base\ninterface Api\ninterface SubApi : Api\n".as_bytes()),
                ("src/main/kotlin/app/Derived.kt", "package app\nimport lib.Base as AliasBase\nimport lib.Api\nclass Impl : AliasBase(), Api\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/Derived.kt::Impl#class", rel_path: "src/main/kotlin/app/Derived.kt", container: None, name: "Impl", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Derived.kt::<module>#module", rel_path: "src/main/kotlin/app/Derived.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/lib/BaseTypes.kt::Api#interface", rel_path: "src/main/kotlin/lib/BaseTypes.kt", container: None, name: "Api", kind: "interface", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/lib/BaseTypes.kt::Base#class", rel_path: "src/main/kotlin/lib/BaseTypes.kt", container: None, name: "Base", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/lib/BaseTypes.kt::SubApi#interface", rel_path: "src/main/kotlin/lib/BaseTypes.kt", container: None, name: "SubApi", kind: "interface", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/lib/BaseTypes.kt::<module>#module", rel_path: "src/main/kotlin/lib/BaseTypes.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
            ],
            &[
                ExpEdge { src: "src/main/kotlin/lib/BaseTypes.kt::SubApi#interface", dst: "src/main/kotlin/lib/BaseTypes.kt::Api#interface", rel: "Inherits", conf: "Extracted", provenance: EdgeProvenanceKind::InterfaceExtends, site_file: "src/main/kotlin/lib/BaseTypes.kt", line: 4 },
                ExpEdge { src: "src/main/kotlin/app/Derived.kt::Impl#class", dst: "src/main/kotlin/lib/BaseTypes.kt::Base#class", rel: "Inherits", conf: "Extracted", provenance: EdgeProvenanceKind::ExplicitClassBase, site_file: "src/main/kotlin/app/Derived.kt", line: 4 },
                ExpEdge { src: "src/main/kotlin/app/Derived.kt::Impl#class", dst: "src/main/kotlin/lib/BaseTypes.kt::Api#interface", rel: "Inherits", conf: "Extracted", provenance: EdgeProvenanceKind::ImplementsInterface, site_file: "src/main/kotlin/app/Derived.kt", line: 4 },
            ],
            &[
            ],
            &[
            ],
            &[],
            &[],
            &["src/main/kotlin/app/Derived.kt", "src/main/kotlin/lib/BaseTypes.kt"],
            &[("src/main/kotlin/app/Derived.kt", "ok"), ("src/main/kotlin/lib/BaseTypes.kt", "ok")],
            &mut failures,
        );
        // KT-C03a: Explicit import tools.work beats same-file app.work
        check_fixture(
            "KT-C03a",
            &[
                ("src/main/kotlin/tools/Tools.kt", "package tools\nfun work(x: Int) {}\n".as_bytes()),
                ("src/main/kotlin/app/App.kt", "package app\nimport tools.work\nfun work(x: Int) {}\nfun run(x: Int) {\n    work(x)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/App.kt::<module>#module", rel_path: "src/main/kotlin/app/App.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/App.kt::run#function#ae627f7294681b60", rel_path: "src/main/kotlin/app/App.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/App.kt::work#function#ae627f7294681b60", rel_path: "src/main/kotlin/app/App.kt", container: None, name: "work", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/tools/Tools.kt::<module>#module", rel_path: "src/main/kotlin/tools/Tools.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/tools/Tools.kt::work#function#ae627f7294681b60", rel_path: "src/main/kotlin/tools/Tools.kt", container: None, name: "work", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
            ],
            &[
                ExpEdge { src: "src/main/kotlin/app/App.kt::run#function#ae627f7294681b60", dst: "src/main/kotlin/tools/Tools.kt::work#function#ae627f7294681b60", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::ImportedDirectCall, site_file: "src/main/kotlin/app/App.kt", line: 5 },
            ],
            &[
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/App.kt::run#function#ae627f7294681b60", dst: "src/main/kotlin/app/App.kt::work#function#ae627f7294681b60", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/App.kt", "src/main/kotlin/tools/Tools.kt"],
            &[("src/main/kotlin/app/App.kt", "ok"), ("src/main/kotlin/tools/Tools.kt", "ok")],
            &mut failures,
        );
        // KT-C03b: Inapplicable explicit import tools.work(String) falls through to L3b app.work(Int)
        check_fixture(
            "KT-C03b",
            &[
                ("src/main/kotlin/tools/Tools.kt", "package tools\nfun work(s: String) {}\n".as_bytes()),
                ("src/main/kotlin/app/App.kt", "package app\nimport tools.work\nfun work(x: Int) {}\nfun run(x: Int) {\n    work(x)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/App.kt::<module>#module", rel_path: "src/main/kotlin/app/App.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/App.kt::run#function#ae627f7294681b60", rel_path: "src/main/kotlin/app/App.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/App.kt::work#function#ae627f7294681b60", rel_path: "src/main/kotlin/app/App.kt", container: None, name: "work", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/tools/Tools.kt::<module>#module", rel_path: "src/main/kotlin/tools/Tools.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/tools/Tools.kt::work#function#bfd04f39c73dd4d0", rel_path: "src/main/kotlin/tools/Tools.kt", container: None, name: "work", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(String)"), sig_hash: Some("bfd04f39c73dd4d0") },
            ],
            &[
                ExpEdge { src: "src/main/kotlin/app/App.kt::run#function#ae627f7294681b60", dst: "src/main/kotlin/app/App.kt::work#function#ae627f7294681b60", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/app/App.kt", line: 5 },
            ],
            &[
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/App.kt::run#function#ae627f7294681b60", dst: "src/main/kotlin/tools/Tools.kt::work#function#bfd04f39c73dd4d0", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/App.kt", "src/main/kotlin/tools/Tools.kt"],
            &[("src/main/kotlin/app/App.kt", "ok"), ("src/main/kotlin/tools/Tools.kt", "ok")],
            &mut failures,
        );
        // KT-C03c: Unknown generic tools.work<T> in L3a blocks fallthrough to L3b app.work(Int)
        check_fixture(
            "KT-C03c",
            &[
                ("src/main/kotlin/tools/Tools.kt", "package tools\nfun <T> work(x: T) {}\n".as_bytes()),
                ("src/main/kotlin/app/App.kt", "package app\nimport tools.work\nfun work(x: Int) {}\nfun run(x: Int) {\n    work(x)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/App.kt::<module>#module", rel_path: "src/main/kotlin/app/App.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/App.kt::run#function#ae627f7294681b60", rel_path: "src/main/kotlin/app/App.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/App.kt::work#function#ae627f7294681b60", rel_path: "src/main/kotlin/app/App.kt", container: None, name: "work", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/tools/Tools.kt::<module>#module", rel_path: "src/main/kotlin/tools/Tools.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/tools/Tools.kt::work#function#656ffeadf9e6d5ff", rel_path: "src/main/kotlin/tools/Tools.kt", container: None, name: "work", kind: "function", identity_kind: "Symbol", full_sig: Some("tparams:1|params:(T)"), sig_hash: Some("656ffeadf9e6d5ff") },
            ],
            &[
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/App.kt", enclosing_symbol: Some("src/main/kotlin/app/App.kt::run#function#ae627f7294681b60"), line: 5, kind: "Call", raw_target: "work", reason: "DynamicCallee", detail: None, candidates: &[] },
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/App.kt::run#function#ae627f7294681b60", dst: "src/main/kotlin/tools/Tools.kt::work#function#656ffeadf9e6d5ff", rel: "Calls", site_line: None },
                ProhibEdge { src: "src/main/kotlin/app/App.kt::run#function#ae627f7294681b60", dst: "src/main/kotlin/app/App.kt::work#function#ae627f7294681b60", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/App.kt", "src/main/kotlin/tools/Tools.kt"],
            &[("src/main/kotlin/app/App.kt", "ok"), ("src/main/kotlin/tools/Tools.kt", "ok")],
            &mut failures,
        );
        // KT-C04a: Same-package peer uses LexicalDirectCall; explicit/alias import uses ImportedDirectCall
        check_fixture(
            "KT-C04a",
            &[
                ("src/main/kotlin/tools/Tools.kt", "package tools\nfun work(x: Int) {}\n".as_bytes()),
                ("src/main/kotlin/app/P1.kt", "package app\nfun fmt(x: Int) {}\n".as_bytes()),
                ("src/main/kotlin/app/P2.kt", "package app\nfun fmt(x: String) {}\n".as_bytes()),
                ("src/main/kotlin/app/Use.kt", "package app\nimport tools.work as runWork\nfun use() {\n    fmt(1)\n    runWork(1)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/P1.kt::<module>#module", rel_path: "src/main/kotlin/app/P1.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/P1.kt::fmt#function#ae627f7294681b60", rel_path: "src/main/kotlin/app/P1.kt", container: None, name: "fmt", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/P2.kt::<module>#module", rel_path: "src/main/kotlin/app/P2.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/P2.kt::fmt#function#bfd04f39c73dd4d0", rel_path: "src/main/kotlin/app/P2.kt", container: None, name: "fmt", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(String)"), sig_hash: Some("bfd04f39c73dd4d0") },
                ExpSym { key: "src/main/kotlin/app/Use.kt::<module>#module", rel_path: "src/main/kotlin/app/Use.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Use.kt::use#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/Use.kt", container: None, name: "use", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
                ExpSym { key: "src/main/kotlin/tools/Tools.kt::<module>#module", rel_path: "src/main/kotlin/tools/Tools.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/tools/Tools.kt::work#function#ae627f7294681b60", rel_path: "src/main/kotlin/tools/Tools.kt", container: None, name: "work", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
            ],
            &[
                ExpEdge { src: "src/main/kotlin/app/Use.kt::use#function#4346a6c95410169c", dst: "src/main/kotlin/app/P1.kt::fmt#function#ae627f7294681b60", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/app/Use.kt", line: 4 },
                ExpEdge { src: "src/main/kotlin/app/Use.kt::use#function#4346a6c95410169c", dst: "src/main/kotlin/tools/Tools.kt::work#function#ae627f7294681b60", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::ImportedDirectCall, site_file: "src/main/kotlin/app/Use.kt", line: 5 },
            ],
            &[
            ],
            &[
            ],
            &[],
            &[],
            &["src/main/kotlin/app/P1.kt", "src/main/kotlin/app/P2.kt", "src/main/kotlin/app/Use.kt", "src/main/kotlin/tools/Tools.kt"],
            &[("src/main/kotlin/app/P1.kt", "ok"), ("src/main/kotlin/app/P2.kt", "ok"), ("src/main/kotlin/app/Use.kt", "ok"), ("src/main/kotlin/tools/Tools.kt", "ok")],
            &mut failures,
        );
        // KT-C04b: Duplicate same-package peer fmt(Int) emits AmbiguousTarget with full sorted candidates
        check_fixture(
            "KT-C04b",
            &[
                ("src/main/kotlin/app/P1.kt", "package app\nfun fmt(x: Int) {}\n".as_bytes()),
                ("src/main/kotlin/app/P2.kt", "package app\nfun fmt(x: Int) {}\n".as_bytes()),
                ("src/main/kotlin/app/Use.kt", "package app\nfun use() {\n    fmt(1)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/P1.kt::<module>#module", rel_path: "src/main/kotlin/app/P1.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/P1.kt::fmt#function#ae627f7294681b60", rel_path: "src/main/kotlin/app/P1.kt", container: None, name: "fmt", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/P2.kt::<module>#module", rel_path: "src/main/kotlin/app/P2.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/P2.kt::fmt#function#ae627f7294681b60", rel_path: "src/main/kotlin/app/P2.kt", container: None, name: "fmt", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/Use.kt::<module>#module", rel_path: "src/main/kotlin/app/Use.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Use.kt::use#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/Use.kt", container: None, name: "use", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
            ],
            &[
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/Use.kt", enclosing_symbol: Some("src/main/kotlin/app/Use.kt::use#function#4346a6c95410169c"), line: 3, kind: "Call", raw_target: "fmt", reason: "AmbiguousTarget", detail: None, candidates: &["src/main/kotlin/app/P1.kt::fmt#function#ae627f7294681b60", "src/main/kotlin/app/P2.kt::fmt#function#ae627f7294681b60"] },
            ],
            &[
            ],
            &[],
            &[],
            &["src/main/kotlin/app/P1.kt", "src/main/kotlin/app/P2.kt", "src/main/kotlin/app/Use.kt"],
            &[("src/main/kotlin/app/P1.kt", "ok"), ("src/main/kotlin/app/P2.kt", "ok"), ("src/main/kotlin/app/Use.kt", "ok")],
            &mut failures,
        );
        // KT-C04c: Conflicting aliased imports emit AmbiguousTarget with full sorted candidates
        check_fixture(
            "KT-C04c",
            &[
                ("src/main/kotlin/a/A.kt", "package a\nfun f(x: Int) {}\n".as_bytes()),
                ("src/main/kotlin/b/B.kt", "package b\nfun f(x: Int) {}\n".as_bytes()),
                ("src/main/kotlin/app/Use.kt", "package app\nimport a.f as g\nimport b.f as g\nfun use() {\n    g(1)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/a/A.kt::<module>#module", rel_path: "src/main/kotlin/a/A.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/a/A.kt::f#function#ae627f7294681b60", rel_path: "src/main/kotlin/a/A.kt", container: None, name: "f", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/Use.kt::<module>#module", rel_path: "src/main/kotlin/app/Use.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Use.kt::use#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/Use.kt", container: None, name: "use", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
                ExpSym { key: "src/main/kotlin/b/B.kt::<module>#module", rel_path: "src/main/kotlin/b/B.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/b/B.kt::f#function#ae627f7294681b60", rel_path: "src/main/kotlin/b/B.kt", container: None, name: "f", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
            ],
            &[
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/Use.kt", enclosing_symbol: Some("src/main/kotlin/app/Use.kt::use#function#4346a6c95410169c"), line: 5, kind: "Call", raw_target: "g", reason: "AmbiguousTarget", detail: None, candidates: &["src/main/kotlin/a/A.kt::f#function#ae627f7294681b60", "src/main/kotlin/b/B.kt::f#function#ae627f7294681b60"] },
            ],
            &[
            ],
            &[],
            &[],
            &["src/main/kotlin/a/A.kt", "src/main/kotlin/app/Use.kt", "src/main/kotlin/b/B.kt"],
            &[("src/main/kotlin/a/A.kt", "ok"), ("src/main/kotlin/app/Use.kt", "ok"), ("src/main/kotlin/b/B.kt", "ok")],
            &mut failures,
        );
        // KT-C04d: Unresolved explicit import blocks fallthrough to same-package peer
        check_fixture(
            "KT-C04d",
            &[
                ("src/main/kotlin/app/Peer.kt", "package app\nfun work(x: Int) {}\n".as_bytes()),
                ("src/main/kotlin/app/Use.kt", "package app\nimport ext.work\nfun use() {\n    work(1)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/Peer.kt::<module>#module", rel_path: "src/main/kotlin/app/Peer.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Peer.kt::work#function#ae627f7294681b60", rel_path: "src/main/kotlin/app/Peer.kt", container: None, name: "work", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/Use.kt::<module>#module", rel_path: "src/main/kotlin/app/Use.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Use.kt::use#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/Use.kt", container: None, name: "use", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
            ],
            &[
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/Use.kt", enclosing_symbol: Some("src/main/kotlin/app/Use.kt::use#function#4346a6c95410169c"), line: 4, kind: "Call", raw_target: "work", reason: "ExternalOrMissingModule", detail: None, candidates: &[] },
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/Use.kt::use#function#4346a6c95410169c", dst: "src/main/kotlin/app/Peer.kt::work#function#ae627f7294681b60", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/Peer.kt", "src/main/kotlin/app/Use.kt"],
            &[("src/main/kotlin/app/Peer.kt", "ok"), ("src/main/kotlin/app/Use.kt", "ok")],
            &mut failures,
        );
        // KT-C04e: Package-qualified cross-file top-level call tools.work(1) -> ModuleQualifiedCall
        check_fixture(
            "KT-C04e",
            &[
                ("src/main/kotlin/tools/Tools.kt", "package tools\nfun work(x: Int) {}\n".as_bytes()),
                ("src/main/kotlin/app/App.kt", "package app\nfun run() {\n    tools.work(1)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/App.kt::<module>#module", rel_path: "src/main/kotlin/app/App.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/App.kt::run#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/App.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
                ExpSym { key: "src/main/kotlin/tools/Tools.kt::<module>#module", rel_path: "src/main/kotlin/tools/Tools.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/tools/Tools.kt::work#function#ae627f7294681b60", rel_path: "src/main/kotlin/tools/Tools.kt", container: None, name: "work", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
            ],
            &[
                ExpEdge { src: "src/main/kotlin/app/App.kt::run#function#4346a6c95410169c", dst: "src/main/kotlin/tools/Tools.kt::work#function#ae627f7294681b60", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::ModuleQualifiedCall, site_file: "src/main/kotlin/app/App.kt", line: 3 },
            ],
            &[
            ],
            &[
            ],
            &[],
            &[],
            &["src/main/kotlin/app/App.kt", "src/main/kotlin/tools/Tools.kt"],
            &[("src/main/kotlin/app/App.kt", "ok"), ("src/main/kotlin/tools/Tools.kt", "ok")],
            &mut failures,
        );
        // KT-C04f: Known-workspace-package wildcard import tools.* -> WildcardImportResolution (Inferred)
        check_fixture(
            "KT-C04f",
            &[
                ("src/main/kotlin/tools/Tools.kt", "package tools\nfun work(x: Int) {}\n".as_bytes()),
                ("src/main/kotlin/app/App.kt", "package app\nimport tools.*\nfun run() {\n    work(1)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/App.kt::<module>#module", rel_path: "src/main/kotlin/app/App.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/App.kt::run#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/App.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
                ExpSym { key: "src/main/kotlin/tools/Tools.kt::<module>#module", rel_path: "src/main/kotlin/tools/Tools.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/tools/Tools.kt::work#function#ae627f7294681b60", rel_path: "src/main/kotlin/tools/Tools.kt", container: None, name: "work", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
            ],
            &[
                ExpEdge { src: "src/main/kotlin/app/App.kt::run#function#4346a6c95410169c", dst: "src/main/kotlin/tools/Tools.kt::work#function#ae627f7294681b60", rel: "Calls", conf: "Inferred", provenance: EdgeProvenanceKind::WildcardImportResolution, site_file: "src/main/kotlin/app/App.kt", line: 4 },
            ],
            &[
            ],
            &[
            ],
            &[],
            &[],
            &["src/main/kotlin/app/App.kt", "src/main/kotlin/tools/Tools.kt"],
            &[("src/main/kotlin/app/App.kt", "ok"), ("src/main/kotlin/tools/Tools.kt", "ok")],
            &mut failures,
        );
        // KT-C04g: Unknown external wildcard import ext.* blocks L3c resolution -> WildcardSourceUnavailable
        check_fixture(
            "KT-C04g",
            &[
                ("src/main/kotlin/tools/Tools.kt", "package tools\nfun work(x: Int) {}\n".as_bytes()),
                ("src/main/kotlin/app/App.kt", "package app\nimport ext.*\nimport tools.*\nfun run() {\n    work(1)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/App.kt::<module>#module", rel_path: "src/main/kotlin/app/App.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/App.kt::run#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/App.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
                ExpSym { key: "src/main/kotlin/tools/Tools.kt::<module>#module", rel_path: "src/main/kotlin/tools/Tools.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/tools/Tools.kt::work#function#ae627f7294681b60", rel_path: "src/main/kotlin/tools/Tools.kt", container: None, name: "work", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
            ],
            &[
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/App.kt", enclosing_symbol: Some("src/main/kotlin/app/App.kt::run#function#4346a6c95410169c"), line: 5, kind: "Call", raw_target: "work", reason: "WildcardSourceUnavailable", detail: None, candidates: &[] },
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/App.kt::run#function#4346a6c95410169c", dst: "src/main/kotlin/tools/Tools.kt::work#function#ae627f7294681b60", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/App.kt", "src/main/kotlin/tools/Tools.kt"],
            &[("src/main/kotlin/app/App.kt", "ok"), ("src/main/kotlin/tools/Tools.kt", "ok")],
            &mut failures,
        );
        // KT-C05a: Call before local fun declaration resolves to top-level work(Int)
        check_fixture(
            "KT-C05a",
            &[
                ("src/main/kotlin/app/Loc.kt", "package app\nfun work(x: Int) {}\nfun run() {\n    work(1)\n    fun work(x: Int) {}\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/Loc.kt::<module>#module", rel_path: "src/main/kotlin/app/Loc.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Loc.kt::run#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/Loc.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
                ExpSym { key: "src/main/kotlin/app/Loc.kt::work#function#ae627f7294681b60", rel_path: "src/main/kotlin/app/Loc.kt", container: None, name: "work", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
            ],
            &[
                ExpEdge { src: "src/main/kotlin/app/Loc.kt::run#function#4346a6c95410169c", dst: "src/main/kotlin/app/Loc.kt::work#function#ae627f7294681b60", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/app/Loc.kt", line: 4 },
            ],
            &[
            ],
            &[
            ],
            &[],
            &[],
            &["src/main/kotlin/app/Loc.kt"],
            &[("src/main/kotlin/app/Loc.kt", "ok")],
            &mut failures,
        );
        // KT-C05b: Call after local fun declaration is blocked by local shadow (DynamicCallee)
        check_fixture(
            "KT-C05b",
            &[
                ("src/main/kotlin/app/LocAfter.kt", "package app\nfun work(x: Int) {}\nfun run() {\n    fun work(x: Int) {}\n    work(1)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/LocAfter.kt::<module>#module", rel_path: "src/main/kotlin/app/LocAfter.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/LocAfter.kt::run#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/LocAfter.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
                ExpSym { key: "src/main/kotlin/app/LocAfter.kt::work#function#ae627f7294681b60", rel_path: "src/main/kotlin/app/LocAfter.kt", container: None, name: "work", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
            ],
            &[
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/LocAfter.kt", enclosing_symbol: Some("src/main/kotlin/app/LocAfter.kt::run#function#4346a6c95410169c"), line: 5, kind: "Call", raw_target: "work", reason: "DynamicCallee", detail: None, candidates: &[] },
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/LocAfter.kt::run#function#4346a6c95410169c", dst: "src/main/kotlin/app/LocAfter.kt::work#function#ae627f7294681b60", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/LocAfter.kt"],
            &[("src/main/kotlin/app/LocAfter.kt", "ok")],
            &mut failures,
        );
        // KT-C05c: Local val shadows outer function via PropertyInvokeBlocker (DynamicCallee)
        check_fixture(
            "KT-C05c",
            &[
                ("src/main/kotlin/app/ValShadow.kt", "package app\nfun work(x: Int) {}\nfun run() {\n    val work = 1\n    work(1)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/ValShadow.kt::<module>#module", rel_path: "src/main/kotlin/app/ValShadow.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/ValShadow.kt::run#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/ValShadow.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
                ExpSym { key: "src/main/kotlin/app/ValShadow.kt::work#function#ae627f7294681b60", rel_path: "src/main/kotlin/app/ValShadow.kt", container: None, name: "work", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
            ],
            &[
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/ValShadow.kt", enclosing_symbol: Some("src/main/kotlin/app/ValShadow.kt::run#function#4346a6c95410169c"), line: 5, kind: "Call", raw_target: "work", reason: "DynamicCallee", detail: None, candidates: &[] },
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/ValShadow.kt::run#function#4346a6c95410169c", dst: "src/main/kotlin/app/ValShadow.kt::work#function#ae627f7294681b60", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/ValShadow.kt"],
            &[("src/main/kotlin/app/ValShadow.kt", "ok")],
            &mut failures,
        );
        // KT-C05d: Local val tools shadows package tools (DynamicReceiver); object tools shadows package tools (SymbolNotFoundInModule)
        check_fixture(
            "KT-C05d",
            &[
                ("src/main/kotlin/tools/Tools.kt", "package tools\nfun work(x: Int) {}\n".as_bytes()),
                ("src/main/kotlin/app/PkgShadow.kt", "package app\nobject tools\nfun r1() {\n    val tools = 1\n    tools.work(1)\n}\nfun r2() {\n    tools.work(1)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/PkgShadow.kt::<module>#module", rel_path: "src/main/kotlin/app/PkgShadow.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/PkgShadow.kt::r1#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/PkgShadow.kt", container: None, name: "r1", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
                ExpSym { key: "src/main/kotlin/app/PkgShadow.kt::r2#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/PkgShadow.kt", container: None, name: "r2", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
                ExpSym { key: "src/main/kotlin/app/PkgShadow.kt::tools#object", rel_path: "src/main/kotlin/app/PkgShadow.kt", container: None, name: "tools", kind: "object", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/tools/Tools.kt::<module>#module", rel_path: "src/main/kotlin/tools/Tools.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/tools/Tools.kt::work#function#ae627f7294681b60", rel_path: "src/main/kotlin/tools/Tools.kt", container: None, name: "work", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
            ],
            &[
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/PkgShadow.kt", enclosing_symbol: Some("src/main/kotlin/app/PkgShadow.kt::r1#function#4346a6c95410169c"), line: 5, kind: "Call", raw_target: "tools.work", reason: "DynamicReceiver", detail: None, candidates: &[] },
                ExpUnres { file: "src/main/kotlin/app/PkgShadow.kt", enclosing_symbol: Some("src/main/kotlin/app/PkgShadow.kt::r2#function#4346a6c95410169c"), line: 8, kind: "Call", raw_target: "tools.work", reason: "SymbolNotFoundInModule", detail: None, candidates: &[] },
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/PkgShadow.kt::r2#function#4346a6c95410169c", dst: "src/main/kotlin/tools/Tools.kt::work#function#ae627f7294681b60", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/PkgShadow.kt", "src/main/kotlin/tools/Tools.kt"],
            &[("src/main/kotlin/app/PkgShadow.kt", "ok"), ("src/main/kotlin/tools/Tools.kt", "ok")],
            &mut failures,
        );
        // KT-C05e: Parameter and lambda-parameter lexical barriers shadow outer function work(Int)
        check_fixture(
            "KT-C05e",
            &[
                ("src/main/kotlin/app/ParamLambda.kt", "package app\nfun work(x: Int) {}\nfun withParam(work: Int) {\n    work(1)\n}\nfun withCleanParam(other: Int) {\n    work(1)\n}\nfun withLambda() {\n    val fn = { work: Int -> work(1) }\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/ParamLambda.kt::<module>#module", rel_path: "src/main/kotlin/app/ParamLambda.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/ParamLambda.kt::withCleanParam#function#ae627f7294681b60", rel_path: "src/main/kotlin/app/ParamLambda.kt", container: None, name: "withCleanParam", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/ParamLambda.kt::withLambda#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/ParamLambda.kt", container: None, name: "withLambda", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
                ExpSym { key: "src/main/kotlin/app/ParamLambda.kt::withParam#function#ae627f7294681b60", rel_path: "src/main/kotlin/app/ParamLambda.kt", container: None, name: "withParam", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/ParamLambda.kt::work#function#ae627f7294681b60", rel_path: "src/main/kotlin/app/ParamLambda.kt", container: None, name: "work", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
            ],
            &[
                ExpEdge { src: "src/main/kotlin/app/ParamLambda.kt::withCleanParam#function#ae627f7294681b60", dst: "src/main/kotlin/app/ParamLambda.kt::work#function#ae627f7294681b60", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/app/ParamLambda.kt", line: 7 },
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/ParamLambda.kt", enclosing_symbol: Some("src/main/kotlin/app/ParamLambda.kt::withParam#function#ae627f7294681b60"), line: 4, kind: "Call", raw_target: "work", reason: "DynamicCallee", detail: None, candidates: &[] },
                ExpUnres { file: "src/main/kotlin/app/ParamLambda.kt", enclosing_symbol: Some("src/main/kotlin/app/ParamLambda.kt::withLambda#function#4346a6c95410169c"), line: 10, kind: "Call", raw_target: "work", reason: "DynamicCallee", detail: None, candidates: &[] },
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/ParamLambda.kt::withParam#function#ae627f7294681b60", dst: "src/main/kotlin/app/ParamLambda.kt::work#function#ae627f7294681b60", rel: "Calls", site_line: None },
                ProhibEdge { src: "src/main/kotlin/app/ParamLambda.kt::withLambda#function#4346a6c95410169c", dst: "src/main/kotlin/app/ParamLambda.kt::work#function#ae627f7294681b60", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/ParamLambda.kt"],
            &[("src/main/kotlin/app/ParamLambda.kt", "ok")],
            &mut failures,
        );
        // KT-C06a: ILT representability: consume(1)->Long, Int preference on take(1)/take(-128)/take(-2147483648), Long on 3_000_000_000 and 1L
        check_fixture(
            "KT-C06a",
            &[
                ("src/main/kotlin/app/Nums.kt", "package app\nfun consume(x: Long) {}\nfun take(x: Byte) {}\nfun take(x: Short) {}\nfun take(x: Int) {}\nfun take(x: Long) {}\nfun run() {\n    consume(1)\n    take(1)\n    take(-128)\n    take(-2147483648)\n    take(3_000_000_000)\n    take(1L)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/Nums.kt::<module>#module", rel_path: "src/main/kotlin/app/Nums.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Nums.kt::consume#function#1674f13f94cc0c7e", rel_path: "src/main/kotlin/app/Nums.kt", container: None, name: "consume", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Long)"), sig_hash: Some("1674f13f94cc0c7e") },
                ExpSym { key: "src/main/kotlin/app/Nums.kt::run#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/Nums.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
                ExpSym { key: "src/main/kotlin/app/Nums.kt::take#function#1674f13f94cc0c7e", rel_path: "src/main/kotlin/app/Nums.kt", container: None, name: "take", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Long)"), sig_hash: Some("1674f13f94cc0c7e") },
                ExpSym { key: "src/main/kotlin/app/Nums.kt::take#function#493932c07a7c042f", rel_path: "src/main/kotlin/app/Nums.kt", container: None, name: "take", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Short)"), sig_hash: Some("493932c07a7c042f") },
                ExpSym { key: "src/main/kotlin/app/Nums.kt::take#function#981adde75525ff80", rel_path: "src/main/kotlin/app/Nums.kt", container: None, name: "take", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Byte)"), sig_hash: Some("981adde75525ff80") },
                ExpSym { key: "src/main/kotlin/app/Nums.kt::take#function#ae627f7294681b60", rel_path: "src/main/kotlin/app/Nums.kt", container: None, name: "take", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
            ],
            &[
                ExpEdge { src: "src/main/kotlin/app/Nums.kt::run#function#4346a6c95410169c", dst: "src/main/kotlin/app/Nums.kt::consume#function#1674f13f94cc0c7e", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/app/Nums.kt", line: 8 },
                ExpEdge { src: "src/main/kotlin/app/Nums.kt::run#function#4346a6c95410169c", dst: "src/main/kotlin/app/Nums.kt::take#function#ae627f7294681b60", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/app/Nums.kt", line: 9 },
                ExpEdge { src: "src/main/kotlin/app/Nums.kt::run#function#4346a6c95410169c", dst: "src/main/kotlin/app/Nums.kt::take#function#ae627f7294681b60", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/app/Nums.kt", line: 10 },
                ExpEdge { src: "src/main/kotlin/app/Nums.kt::run#function#4346a6c95410169c", dst: "src/main/kotlin/app/Nums.kt::take#function#ae627f7294681b60", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/app/Nums.kt", line: 11 },
                ExpEdge { src: "src/main/kotlin/app/Nums.kt::run#function#4346a6c95410169c", dst: "src/main/kotlin/app/Nums.kt::take#function#1674f13f94cc0c7e", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/app/Nums.kt", line: 12 },
                ExpEdge { src: "src/main/kotlin/app/Nums.kt::run#function#4346a6c95410169c", dst: "src/main/kotlin/app/Nums.kt::take#function#1674f13f94cc0c7e", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/app/Nums.kt", line: 13 },
            ],
            &[
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/Nums.kt::run#function#4346a6c95410169c", dst: "src/main/kotlin/app/Nums.kt::take#function#981adde75525ff80", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/Nums.kt"],
            &[("src/main/kotlin/app/Nums.kt", "ok")],
            &mut failures,
        );
        // KT-C06b: Typed Int variable does NOT widen to Long
        check_fixture(
            "KT-C06b",
            &[
                ("src/main/kotlin/app/NoWiden.kt", "package app\nfun consume(x: Long) {}\nfun run(n: Int) {\n    consume(n)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/NoWiden.kt::<module>#module", rel_path: "src/main/kotlin/app/NoWiden.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/NoWiden.kt::consume#function#1674f13f94cc0c7e", rel_path: "src/main/kotlin/app/NoWiden.kt", container: None, name: "consume", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Long)"), sig_hash: Some("1674f13f94cc0c7e") },
                ExpSym { key: "src/main/kotlin/app/NoWiden.kt::run#function#ae627f7294681b60", rel_path: "src/main/kotlin/app/NoWiden.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
            ],
            &[
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/NoWiden.kt", enclosing_symbol: Some("src/main/kotlin/app/NoWiden.kt::run#function#ae627f7294681b60"), line: 4, kind: "Call", raw_target: "consume", reason: "DynamicCallee", detail: None, candidates: &[] },
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/NoWiden.kt::run#function#ae627f7294681b60", dst: "src/main/kotlin/app/NoWiden.kt::consume#function#1674f13f94cc0c7e", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/NoWiden.kt"],
            &[("src/main/kotlin/app/NoWiden.kt", "ok")],
            &mut failures,
        );
        // KT-C06c: Byte vs Short without Int is conservatively deferred (UnsupportedBuildConfig, NOT AmbiguousTarget)
        check_fixture(
            "KT-C06c",
            &[
                ("src/main/kotlin/app/Narrow.kt", "package app\nfun narrow(x: Byte) {}\nfun narrow(x: Short) {}\nfun run() {\n    narrow(1)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/Narrow.kt::<module>#module", rel_path: "src/main/kotlin/app/Narrow.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Narrow.kt::narrow#function#493932c07a7c042f", rel_path: "src/main/kotlin/app/Narrow.kt", container: None, name: "narrow", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Short)"), sig_hash: Some("493932c07a7c042f") },
                ExpSym { key: "src/main/kotlin/app/Narrow.kt::narrow#function#981adde75525ff80", rel_path: "src/main/kotlin/app/Narrow.kt", container: None, name: "narrow", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Byte)"), sig_hash: Some("981adde75525ff80") },
                ExpSym { key: "src/main/kotlin/app/Narrow.kt::run#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/Narrow.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
            ],
            &[
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/Narrow.kt", enclosing_symbol: Some("src/main/kotlin/app/Narrow.kt::run#function#4346a6c95410169c"), line: 5, kind: "Call", raw_target: "narrow", reason: "UnsupportedBuildConfig", detail: Some("kotlin_ilt_short_over_byte_specificity_deferred"), candidates: &[] },
            ],
            &[
            ],
            &[],
            &[],
            &["src/main/kotlin/app/Narrow.kt"],
            &[("src/main/kotlin/app/Narrow.kt", "ok")],
            &mut failures,
        );
        // KT-C06d: Whole-call multi-parameter incomparable (Int,Long) vs (Long,Int) on pair(1, 1) -> AmbiguousTarget
        check_fixture(
            "KT-C06d",
            &[
                ("src/main/kotlin/app/Pair.kt", "package app\nfun pair(a: Int, b: Long) {}\nfun pair(a: Long, b: Int) {}\nfun run() {\n    pair(1, 1)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/Pair.kt::<module>#module", rel_path: "src/main/kotlin/app/Pair.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Pair.kt::pair#function#1052f81fab2c132c", rel_path: "src/main/kotlin/app/Pair.kt", container: None, name: "pair", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Long,Int)"), sig_hash: Some("1052f81fab2c132c") },
                ExpSym { key: "src/main/kotlin/app/Pair.kt::pair#function#a283dd4bc5997174", rel_path: "src/main/kotlin/app/Pair.kt", container: None, name: "pair", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int,Long)"), sig_hash: Some("a283dd4bc5997174") },
                ExpSym { key: "src/main/kotlin/app/Pair.kt::run#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/Pair.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
            ],
            &[
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/Pair.kt", enclosing_symbol: Some("src/main/kotlin/app/Pair.kt::run#function#4346a6c95410169c"), line: 5, kind: "Call", raw_target: "pair", reason: "AmbiguousTarget", detail: None, candidates: &["src/main/kotlin/app/Pair.kt::pair#function#1052f81fab2c132c", "src/main/kotlin/app/Pair.kt::pair#function#a283dd4bc5997174"] },
            ],
            &[
            ],
            &[],
            &[],
            &["src/main/kotlin/app/Pair.kt"],
            &[("src/main/kotlin/app/Pair.kt", "ok")],
            &mut failures,
        );
        // KT-C06e: Unsupported competing Number/Any, unsigned 42u, parenthesized -(1), and user class Long shadow
        check_fixture(
            "KT-C06e",
            &[
                ("src/main/kotlin/app/UnsupLit.kt", "package app\nclass Long\nfun f(x: Int) {}\nfun f(x: Number) {}\nfun g(x: Int) {}\nfun h(x: Long) {}\nfun run() {\n    f(1)\n    g(42u)\n    g(-(1))\n    h(1)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/UnsupLit.kt::Long#class", rel_path: "src/main/kotlin/app/UnsupLit.kt", container: None, name: "Long", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/UnsupLit.kt::<module>#module", rel_path: "src/main/kotlin/app/UnsupLit.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/UnsupLit.kt::f#function#483520bfd86f6cf5", rel_path: "src/main/kotlin/app/UnsupLit.kt", container: None, name: "f", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Number)"), sig_hash: Some("483520bfd86f6cf5") },
                ExpSym { key: "src/main/kotlin/app/UnsupLit.kt::f#function#ae627f7294681b60", rel_path: "src/main/kotlin/app/UnsupLit.kt", container: None, name: "f", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/UnsupLit.kt::g#function#ae627f7294681b60", rel_path: "src/main/kotlin/app/UnsupLit.kt", container: None, name: "g", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/UnsupLit.kt::h#function#1674f13f94cc0c7e", rel_path: "src/main/kotlin/app/UnsupLit.kt", container: None, name: "h", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Long)"), sig_hash: Some("1674f13f94cc0c7e") },
                ExpSym { key: "src/main/kotlin/app/UnsupLit.kt::run#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/UnsupLit.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
            ],
            &[
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/UnsupLit.kt", enclosing_symbol: Some("src/main/kotlin/app/UnsupLit.kt::run#function#4346a6c95410169c"), line: 8, kind: "Call", raw_target: "f", reason: "DynamicCallee", detail: None, candidates: &[] },
                ExpUnres { file: "src/main/kotlin/app/UnsupLit.kt", enclosing_symbol: Some("src/main/kotlin/app/UnsupLit.kt::run#function#4346a6c95410169c"), line: 9, kind: "Call", raw_target: "g", reason: "DynamicCallee", detail: None, candidates: &[] },
                ExpUnres { file: "src/main/kotlin/app/UnsupLit.kt", enclosing_symbol: Some("src/main/kotlin/app/UnsupLit.kt::run#function#4346a6c95410169c"), line: 10, kind: "Call", raw_target: "g", reason: "DynamicCallee", detail: None, candidates: &[] },
                ExpUnres { file: "src/main/kotlin/app/UnsupLit.kt", enclosing_symbol: Some("src/main/kotlin/app/UnsupLit.kt::run#function#4346a6c95410169c"), line: 11, kind: "Call", raw_target: "h", reason: "DynamicCallee", detail: None, candidates: &[] },
            ],
            &[
            ],
            &[],
            &[],
            &["src/main/kotlin/app/UnsupLit.kt"],
            &[("src/main/kotlin/app/UnsupLit.kt", "ok")],
            &mut failures,
        );
        // KT-C07a: T beats T?, sole T? accepts ILT, sole String? accepts null
        check_fixture(
            "KT-C07a",
            &[
                ("src/main/kotlin/app/NullInt.kt", "package app\nfun opt(x: Int) {}\nfun opt(x: Int?) {}\nfun optNull(x: Int?) {}\nfun k(x: String?) {}\nfun run() {\n    opt(1)\n    optNull(1)\n    k(null)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/NullInt.kt::<module>#module", rel_path: "src/main/kotlin/app/NullInt.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/NullInt.kt::k#function#d91b6496da607973", rel_path: "src/main/kotlin/app/NullInt.kt", container: None, name: "k", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(String?)"), sig_hash: Some("d91b6496da607973") },
                ExpSym { key: "src/main/kotlin/app/NullInt.kt::opt#function#78682aa94939ddf3", rel_path: "src/main/kotlin/app/NullInt.kt", container: None, name: "opt", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int?)"), sig_hash: Some("78682aa94939ddf3") },
                ExpSym { key: "src/main/kotlin/app/NullInt.kt::opt#function#ae627f7294681b60", rel_path: "src/main/kotlin/app/NullInt.kt", container: None, name: "opt", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/NullInt.kt::optNull#function#78682aa94939ddf3", rel_path: "src/main/kotlin/app/NullInt.kt", container: None, name: "optNull", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int?)"), sig_hash: Some("78682aa94939ddf3") },
                ExpSym { key: "src/main/kotlin/app/NullInt.kt::run#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/NullInt.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
            ],
            &[
                ExpEdge { src: "src/main/kotlin/app/NullInt.kt::run#function#4346a6c95410169c", dst: "src/main/kotlin/app/NullInt.kt::opt#function#ae627f7294681b60", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/app/NullInt.kt", line: 7 },
                ExpEdge { src: "src/main/kotlin/app/NullInt.kt::run#function#4346a6c95410169c", dst: "src/main/kotlin/app/NullInt.kt::optNull#function#78682aa94939ddf3", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/app/NullInt.kt", line: 8 },
                ExpEdge { src: "src/main/kotlin/app/NullInt.kt::run#function#4346a6c95410169c", dst: "src/main/kotlin/app/NullInt.kt::k#function#d91b6496da607973", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/app/NullInt.kt", line: 9 },
            ],
            &[
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/NullInt.kt::run#function#4346a6c95410169c", dst: "src/main/kotlin/app/NullInt.kt::opt#function#78682aa94939ddf3", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/NullInt.kt"],
            &[("src/main/kotlin/app/NullInt.kt", "ok")],
            &mut failures,
        );
        // KT-C07b: null against k(Int?) + k(String?) -> AmbiguousTarget
        check_fixture(
            "KT-C07b",
            &[
                ("src/main/kotlin/app/NullAmb.kt", "package app\nfun k(x: Int?) {}\nfun k(x: String?) {}\nfun run() {\n    k(null)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/NullAmb.kt::<module>#module", rel_path: "src/main/kotlin/app/NullAmb.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/NullAmb.kt::k#function#78682aa94939ddf3", rel_path: "src/main/kotlin/app/NullAmb.kt", container: None, name: "k", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int?)"), sig_hash: Some("78682aa94939ddf3") },
                ExpSym { key: "src/main/kotlin/app/NullAmb.kt::k#function#d91b6496da607973", rel_path: "src/main/kotlin/app/NullAmb.kt", container: None, name: "k", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(String?)"), sig_hash: Some("d91b6496da607973") },
                ExpSym { key: "src/main/kotlin/app/NullAmb.kt::run#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/NullAmb.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
            ],
            &[
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/NullAmb.kt", enclosing_symbol: Some("src/main/kotlin/app/NullAmb.kt::run#function#4346a6c95410169c"), line: 5, kind: "Call", raw_target: "k", reason: "AmbiguousTarget", detail: None, candidates: &["src/main/kotlin/app/NullAmb.kt::k#function#78682aa94939ddf3", "src/main/kotlin/app/NullAmb.kt::k#function#d91b6496da607973"] },
            ],
            &[
            ],
            &[],
            &[],
            &["src/main/kotlin/app/NullAmb.kt"],
            &[("src/main/kotlin/app/NullAmb.kt", "ok")],
            &mut failures,
        );
        // KT-C07c: Nullable arg to non-null param, subtype widening, defaulted overload, named arg -> DynamicCallee (with I1 Sub -> Base)
        check_fixture(
            "KT-C07c",
            &[
                ("src/main/kotlin/app/DefSub.kt", "package app\nopen class Base\nclass Sub : Base()\nfun f(x: Base) {}\nfun g(x: Int, y: Int = 0) {}\nfun h(x: Int) {}\nfun run(s: Int?, sub: Sub) {\n    h(s)\n    f(sub)\n    g(1)\n    h(x = 1)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/DefSub.kt::Base#class", rel_path: "src/main/kotlin/app/DefSub.kt", container: None, name: "Base", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/DefSub.kt::Sub#class", rel_path: "src/main/kotlin/app/DefSub.kt", container: None, name: "Sub", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/DefSub.kt::<module>#module", rel_path: "src/main/kotlin/app/DefSub.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/DefSub.kt::f#function#c1655d7135d2b30b", rel_path: "src/main/kotlin/app/DefSub.kt", container: None, name: "f", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Base)"), sig_hash: Some("c1655d7135d2b30b") },
                ExpSym { key: "src/main/kotlin/app/DefSub.kt::g#function#397245b31f867ca8", rel_path: "src/main/kotlin/app/DefSub.kt", container: None, name: "g", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int,Int)"), sig_hash: Some("397245b31f867ca8") },
                ExpSym { key: "src/main/kotlin/app/DefSub.kt::h#function#ae627f7294681b60", rel_path: "src/main/kotlin/app/DefSub.kt", container: None, name: "h", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/DefSub.kt::run#function#32ba6ce3ec843bb0", rel_path: "src/main/kotlin/app/DefSub.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int?,Sub)"), sig_hash: Some("32ba6ce3ec843bb0") },
            ],
            &[
                ExpEdge { src: "src/main/kotlin/app/DefSub.kt::Sub#class", dst: "src/main/kotlin/app/DefSub.kt::Base#class", rel: "Inherits", conf: "Extracted", provenance: EdgeProvenanceKind::ExplicitClassBase, site_file: "src/main/kotlin/app/DefSub.kt", line: 3 },
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/DefSub.kt", enclosing_symbol: Some("src/main/kotlin/app/DefSub.kt::run#function#32ba6ce3ec843bb0"), line: 8, kind: "Call", raw_target: "h", reason: "DynamicCallee", detail: None, candidates: &[] },
                ExpUnres { file: "src/main/kotlin/app/DefSub.kt", enclosing_symbol: Some("src/main/kotlin/app/DefSub.kt::run#function#32ba6ce3ec843bb0"), line: 9, kind: "Call", raw_target: "f", reason: "DynamicCallee", detail: None, candidates: &[] },
                ExpUnres { file: "src/main/kotlin/app/DefSub.kt", enclosing_symbol: Some("src/main/kotlin/app/DefSub.kt::run#function#32ba6ce3ec843bb0"), line: 10, kind: "Call", raw_target: "g", reason: "DynamicCallee", detail: None, candidates: &[] },
                ExpUnres { file: "src/main/kotlin/app/DefSub.kt", enclosing_symbol: Some("src/main/kotlin/app/DefSub.kt::run#function#32ba6ce3ec843bb0"), line: 11, kind: "Call", raw_target: "h", reason: "DynamicCallee", detail: None, candidates: &[] },
            ],
            &[
            ],
            &[],
            &[],
            &["src/main/kotlin/app/DefSub.kt"],
            &[("src/main/kotlin/app/DefSub.kt", "ok")],
            &mut failures,
        );
        // KT-C07d: Competing defaulted overload blocks f(1) -> DynamicCallee
        check_fixture(
            "KT-C07d",
            &[
                ("src/main/kotlin/app/CompDef.kt", "package app\nfun f(x: Int) {}\nfun f(x: Int, y: Int = 0) {}\nfun run() {\n    f(1)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/CompDef.kt::<module>#module", rel_path: "src/main/kotlin/app/CompDef.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/CompDef.kt::f#function#397245b31f867ca8", rel_path: "src/main/kotlin/app/CompDef.kt", container: None, name: "f", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int,Int)"), sig_hash: Some("397245b31f867ca8") },
                ExpSym { key: "src/main/kotlin/app/CompDef.kt::f#function#ae627f7294681b60", rel_path: "src/main/kotlin/app/CompDef.kt", container: None, name: "f", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/CompDef.kt::run#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/CompDef.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
            ],
            &[
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/CompDef.kt", enclosing_symbol: Some("src/main/kotlin/app/CompDef.kt::run#function#4346a6c95410169c"), line: 5, kind: "Call", raw_target: "f", reason: "DynamicCallee", detail: None, candidates: &[] },
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/CompDef.kt::run#function#4346a6c95410169c", dst: "src/main/kotlin/app/CompDef.kt::f#function#ae627f7294681b60", rel: "Calls", site_line: None },
                ProhibEdge { src: "src/main/kotlin/app/CompDef.kt::run#function#4346a6c95410169c", dst: "src/main/kotlin/app/CompDef.kt::f#function#397245b31f867ca8", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/CompDef.kt"],
            &[("src/main/kotlin/app/CompDef.kt", "ok")],
            &mut failures,
        );
        // KT-C08a: Explicit object, companion object, and enclosing-class private companion call
        check_fixture(
            "KT-C08a",
            &[
                ("src/main/kotlin/lib/Reg.kt", "package lib\nobject Util {\n    fun run(x: Int) {}\n}\nclass Cls {\n    companion object {\n        fun make(x: Int) {}\n        private fun secret(x: Int) {}\n    }\n    fun ok() {\n        Cls.secret(1)\n    }\n}\n".as_bytes()),
                ("src/main/kotlin/app/UseReg.kt", "package app\nimport lib.Cls\nimport lib.Util\nfun go() {\n    Util.run(1)\n    Cls.make(1)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/UseReg.kt::<module>#module", rel_path: "src/main/kotlin/app/UseReg.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/UseReg.kt::go#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/UseReg.kt", container: None, name: "go", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
                ExpSym { key: "src/main/kotlin/lib/Reg.kt::Cls#class", rel_path: "src/main/kotlin/lib/Reg.kt", container: None, name: "Cls", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/lib/Reg.kt::Cls.Companion#companion_object", rel_path: "src/main/kotlin/lib/Reg.kt", container: Some("Cls"), name: "Companion", kind: "companion_object", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/lib/Reg.kt::Cls.Companion.make#method#ae627f7294681b60", rel_path: "src/main/kotlin/lib/Reg.kt", container: Some("Cls.Companion"), name: "make", kind: "method", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/lib/Reg.kt::Cls.Companion.secret#method#ae627f7294681b60", rel_path: "src/main/kotlin/lib/Reg.kt", container: Some("Cls.Companion"), name: "secret", kind: "method", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/lib/Reg.kt::Cls.ok#method#4346a6c95410169c", rel_path: "src/main/kotlin/lib/Reg.kt", container: Some("Cls"), name: "ok", kind: "method", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
                ExpSym { key: "src/main/kotlin/lib/Reg.kt::Util#object", rel_path: "src/main/kotlin/lib/Reg.kt", container: None, name: "Util", kind: "object", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/lib/Reg.kt::Util.run#method#ae627f7294681b60", rel_path: "src/main/kotlin/lib/Reg.kt", container: Some("Util"), name: "run", kind: "method", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/lib/Reg.kt::<module>#module", rel_path: "src/main/kotlin/lib/Reg.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
            ],
            &[
                ExpEdge { src: "src/main/kotlin/lib/Reg.kt::Cls.ok#method#4346a6c95410169c", dst: "src/main/kotlin/lib/Reg.kt::Cls.Companion.secret#method#ae627f7294681b60", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::ModuleQualifiedCall, site_file: "src/main/kotlin/lib/Reg.kt", line: 11 },
                ExpEdge { src: "src/main/kotlin/app/UseReg.kt::go#function#4346a6c95410169c", dst: "src/main/kotlin/lib/Reg.kt::Util.run#method#ae627f7294681b60", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::ModuleQualifiedCall, site_file: "src/main/kotlin/app/UseReg.kt", line: 5 },
                ExpEdge { src: "src/main/kotlin/app/UseReg.kt::go#function#4346a6c95410169c", dst: "src/main/kotlin/lib/Reg.kt::Cls.Companion.make#method#ae627f7294681b60", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::ModuleQualifiedCall, site_file: "src/main/kotlin/app/UseReg.kt", line: 6 },
            ],
            &[
            ],
            &[
            ],
            &[],
            &[],
            &["src/main/kotlin/app/UseReg.kt", "src/main/kotlin/lib/Reg.kt"],
            &[("src/main/kotlin/app/UseReg.kt", "ok"), ("src/main/kotlin/lib/Reg.kt", "ok")],
            &mut failures,
        );
        // KT-C08b: Same-file top-level private companion denial, ancestor private class denial, incomplete object closure + unresolved UnknownBase heritage
        check_fixture(
            "KT-C08b",
            &[
                ("src/main/kotlin/app/SecComp.kt", "package app\nclass Cls {\n    companion object {\n        private fun secret(x: Int) {}\n    }\n}\nprivate class Hidden {\n    companion object {\n        fun ok(x: Int) {}\n    }\n}\nfun caller() {\n    Cls.secret(1)\n}\n".as_bytes()),
                ("src/main/kotlin/app/UseHidden.kt", "package app\nobject Util : UnknownBase() {\n    fun run(x: Int) {}\n}\nfun go() {\n    Hidden.ok(1)\n    Util.run(1)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/SecComp.kt::Cls#class", rel_path: "src/main/kotlin/app/SecComp.kt", container: None, name: "Cls", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/SecComp.kt::Cls.Companion#companion_object", rel_path: "src/main/kotlin/app/SecComp.kt", container: Some("Cls"), name: "Companion", kind: "companion_object", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/SecComp.kt::Cls.Companion.secret#method#ae627f7294681b60", rel_path: "src/main/kotlin/app/SecComp.kt", container: Some("Cls.Companion"), name: "secret", kind: "method", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/SecComp.kt::Hidden#class", rel_path: "src/main/kotlin/app/SecComp.kt", container: None, name: "Hidden", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/SecComp.kt::Hidden.Companion#companion_object", rel_path: "src/main/kotlin/app/SecComp.kt", container: Some("Hidden"), name: "Companion", kind: "companion_object", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/SecComp.kt::Hidden.Companion.ok#method#ae627f7294681b60", rel_path: "src/main/kotlin/app/SecComp.kt", container: Some("Hidden.Companion"), name: "ok", kind: "method", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/SecComp.kt::<module>#module", rel_path: "src/main/kotlin/app/SecComp.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/SecComp.kt::caller#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/SecComp.kt", container: None, name: "caller", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
                ExpSym { key: "src/main/kotlin/app/UseHidden.kt::Util#object", rel_path: "src/main/kotlin/app/UseHidden.kt", container: None, name: "Util", kind: "object", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/UseHidden.kt::Util.run#method#ae627f7294681b60", rel_path: "src/main/kotlin/app/UseHidden.kt", container: Some("Util"), name: "run", kind: "method", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/UseHidden.kt::<module>#module", rel_path: "src/main/kotlin/app/UseHidden.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/UseHidden.kt::go#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/UseHidden.kt", container: None, name: "go", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
            ],
            &[
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/SecComp.kt", enclosing_symbol: Some("src/main/kotlin/app/SecComp.kt::caller#function#4346a6c95410169c"), line: 13, kind: "Call", raw_target: "Cls.secret", reason: "SymbolNotFoundInModule", detail: None, candidates: &[] },
                ExpUnres { file: "src/main/kotlin/app/UseHidden.kt", enclosing_symbol: Some("src/main/kotlin/app/UseHidden.kt::Util#object"), line: 2, kind: "Inheritance", raw_target: "UnknownBase", reason: "ExternalOrMissingModule", detail: None, candidates: &[] },
                ExpUnres { file: "src/main/kotlin/app/UseHidden.kt", enclosing_symbol: Some("src/main/kotlin/app/UseHidden.kt::go#function#4346a6c95410169c"), line: 6, kind: "Call", raw_target: "Hidden.ok", reason: "SymbolNotFoundInModule", detail: None, candidates: &[] },
                ExpUnres { file: "src/main/kotlin/app/UseHidden.kt", enclosing_symbol: Some("src/main/kotlin/app/UseHidden.kt::go#function#4346a6c95410169c"), line: 7, kind: "Call", raw_target: "Util.run", reason: "DynamicReceiver", detail: None, candidates: &[] },
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/SecComp.kt::caller#function#4346a6c95410169c", dst: "src/main/kotlin/app/SecComp.kt::Cls.Companion.secret#method#ae627f7294681b60", rel: "Calls", site_line: None },
                ProhibEdge { src: "src/main/kotlin/app/UseHidden.kt::go#function#4346a6c95410169c", dst: "src/main/kotlin/app/UseHidden.kt::Util.run#method#ae627f7294681b60", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/SecComp.kt", "src/main/kotlin/app/UseHidden.kt"],
            &[("src/main/kotlin/app/SecComp.kt", "ok"), ("src/main/kotlin/app/UseHidden.kt", "ok")],
            &mut failures,
        );
        // KT-C08c: Implicit companion receiver inside class body fails closed (kotlin_implicit_companion_receiver_deferred)
        check_fixture(
            "KT-C08c",
            &[
                ("src/main/kotlin/app/CompImpl.kt", "package app\nfun mk() {}\nclass Host {\n    companion object {\n        fun mk() {}\n    }\n    fun go() {\n        mk()\n    }\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/CompImpl.kt::Host#class", rel_path: "src/main/kotlin/app/CompImpl.kt", container: None, name: "Host", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/CompImpl.kt::Host.Companion#companion_object", rel_path: "src/main/kotlin/app/CompImpl.kt", container: Some("Host"), name: "Companion", kind: "companion_object", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/CompImpl.kt::Host.Companion.mk#method#4346a6c95410169c", rel_path: "src/main/kotlin/app/CompImpl.kt", container: Some("Host.Companion"), name: "mk", kind: "method", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
                ExpSym { key: "src/main/kotlin/app/CompImpl.kt::Host.go#method#4346a6c95410169c", rel_path: "src/main/kotlin/app/CompImpl.kt", container: Some("Host"), name: "go", kind: "method", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
                ExpSym { key: "src/main/kotlin/app/CompImpl.kt::<module>#module", rel_path: "src/main/kotlin/app/CompImpl.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/CompImpl.kt::mk#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/CompImpl.kt", container: None, name: "mk", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
            ],
            &[
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/CompImpl.kt", enclosing_symbol: Some("src/main/kotlin/app/CompImpl.kt::Host.go#method#4346a6c95410169c"), line: 8, kind: "Call", raw_target: "mk", reason: "UnsupportedBuildConfig", detail: Some("kotlin_implicit_companion_receiver_deferred"), candidates: &[] },
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/CompImpl.kt::Host.go#method#4346a6c95410169c", dst: "src/main/kotlin/app/CompImpl.kt::Host.Companion.mk#method#4346a6c95410169c", rel: "Calls", site_line: None },
                ProhibEdge { src: "src/main/kotlin/app/CompImpl.kt::Host.go#method#4346a6c95410169c", dst: "src/main/kotlin/app/CompImpl.kt::mk#function#4346a6c95410169c", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/CompImpl.kt"],
            &[("src/main/kotlin/app/CompImpl.kt", "ok")],
            &mut failures,
        );
        // KT-C09a: C4a final self-call (SelfDirectMethodCall) and C4b immediate direct superclass super.work(x) (SuperMethodDispatch)
        check_fixture(
            "KT-C09a",
            &[
                ("src/main/kotlin/app/SelfSuper.kt", "package app\nopen class OpenBase {\n    open fun work(x: Int) {}\n}\nclass Sub : OpenBase() {\n    private fun step(x: Int) {}\n    override fun work(x: Int) {\n        this.step(x)\n        super.work(x)\n    }\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/SelfSuper.kt::OpenBase#class", rel_path: "src/main/kotlin/app/SelfSuper.kt", container: None, name: "OpenBase", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/SelfSuper.kt::OpenBase.work#method#ae627f7294681b60", rel_path: "src/main/kotlin/app/SelfSuper.kt", container: Some("OpenBase"), name: "work", kind: "method", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/SelfSuper.kt::Sub#class", rel_path: "src/main/kotlin/app/SelfSuper.kt", container: None, name: "Sub", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/SelfSuper.kt::Sub.step#method#ae627f7294681b60", rel_path: "src/main/kotlin/app/SelfSuper.kt", container: Some("Sub"), name: "step", kind: "method", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/SelfSuper.kt::Sub.work#method#ae627f7294681b60", rel_path: "src/main/kotlin/app/SelfSuper.kt", container: Some("Sub"), name: "work", kind: "method", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/SelfSuper.kt::<module>#module", rel_path: "src/main/kotlin/app/SelfSuper.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
            ],
            &[
                ExpEdge { src: "src/main/kotlin/app/SelfSuper.kt::Sub#class", dst: "src/main/kotlin/app/SelfSuper.kt::OpenBase#class", rel: "Inherits", conf: "Extracted", provenance: EdgeProvenanceKind::ExplicitClassBase, site_file: "src/main/kotlin/app/SelfSuper.kt", line: 5 },
                ExpEdge { src: "src/main/kotlin/app/SelfSuper.kt::Sub.work#method#ae627f7294681b60", dst: "src/main/kotlin/app/SelfSuper.kt::Sub.step#method#ae627f7294681b60", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::SelfDirectMethodCall, site_file: "src/main/kotlin/app/SelfSuper.kt", line: 8 },
                ExpEdge { src: "src/main/kotlin/app/SelfSuper.kt::Sub.work#method#ae627f7294681b60", dst: "src/main/kotlin/app/SelfSuper.kt::OpenBase.work#method#ae627f7294681b60", rel: "Calls", conf: "Inferred", provenance: EdgeProvenanceKind::SuperMethodDispatch, site_file: "src/main/kotlin/app/SelfSuper.kt", line: 9 },
            ],
            &[
            ],
            &[
            ],
            &[],
            &[],
            &["src/main/kotlin/app/SelfSuper.kt"],
            &[("src/main/kotlin/app/SelfSuper.kt", "ok")],
            &mut failures,
        );
        // KT-C09b: Interface open this.m, open override this.m, re-abstracted super, diamond super AmbiguousTarget, and deferred super<T>
        check_fixture(
            "KT-C09b",
            &[
                ("src/main/kotlin/app/SuperBlock.kt", "package app\ninterface I {\n    fun m(x: Int) {}\n}\nopen class OpenBase {\n    open fun m(x: Int) {}\n}\nopen class OpenOv : OpenBase() {\n    override fun m(x: Int) {\n        this.m(x)\n    }\n}\nabstract class Mid : OpenBase() {\n    abstract override fun m(x: Int)\n}\nclass SubAbs : Mid() {\n    override fun m(x: Int) {\n        super.m(x)\n    }\n}\nclass Diamond : OpenBase(), I {\n    override fun m(x: Int) {\n        super.m(x)\n        super<OpenBase>.m(x)\n    }\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/SuperBlock.kt::Diamond#class", rel_path: "src/main/kotlin/app/SuperBlock.kt", container: None, name: "Diamond", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/SuperBlock.kt::Diamond.m#method#ae627f7294681b60", rel_path: "src/main/kotlin/app/SuperBlock.kt", container: Some("Diamond"), name: "m", kind: "method", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/SuperBlock.kt::I#interface", rel_path: "src/main/kotlin/app/SuperBlock.kt", container: None, name: "I", kind: "interface", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/SuperBlock.kt::I.m#method#ae627f7294681b60", rel_path: "src/main/kotlin/app/SuperBlock.kt", container: Some("I"), name: "m", kind: "method", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/SuperBlock.kt::Mid#class", rel_path: "src/main/kotlin/app/SuperBlock.kt", container: None, name: "Mid", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/SuperBlock.kt::Mid.m#method#ae627f7294681b60", rel_path: "src/main/kotlin/app/SuperBlock.kt", container: Some("Mid"), name: "m", kind: "method", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/SuperBlock.kt::OpenBase#class", rel_path: "src/main/kotlin/app/SuperBlock.kt", container: None, name: "OpenBase", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/SuperBlock.kt::OpenBase.m#method#ae627f7294681b60", rel_path: "src/main/kotlin/app/SuperBlock.kt", container: Some("OpenBase"), name: "m", kind: "method", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/SuperBlock.kt::OpenOv#class", rel_path: "src/main/kotlin/app/SuperBlock.kt", container: None, name: "OpenOv", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/SuperBlock.kt::OpenOv.m#method#ae627f7294681b60", rel_path: "src/main/kotlin/app/SuperBlock.kt", container: Some("OpenOv"), name: "m", kind: "method", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/SuperBlock.kt::SubAbs#class", rel_path: "src/main/kotlin/app/SuperBlock.kt", container: None, name: "SubAbs", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/SuperBlock.kt::SubAbs.m#method#ae627f7294681b60", rel_path: "src/main/kotlin/app/SuperBlock.kt", container: Some("SubAbs"), name: "m", kind: "method", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/SuperBlock.kt::<module>#module", rel_path: "src/main/kotlin/app/SuperBlock.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
            ],
            &[
                ExpEdge { src: "src/main/kotlin/app/SuperBlock.kt::OpenOv#class", dst: "src/main/kotlin/app/SuperBlock.kt::OpenBase#class", rel: "Inherits", conf: "Extracted", provenance: EdgeProvenanceKind::ExplicitClassBase, site_file: "src/main/kotlin/app/SuperBlock.kt", line: 8 },
                ExpEdge { src: "src/main/kotlin/app/SuperBlock.kt::Mid#class", dst: "src/main/kotlin/app/SuperBlock.kt::OpenBase#class", rel: "Inherits", conf: "Extracted", provenance: EdgeProvenanceKind::ExplicitClassBase, site_file: "src/main/kotlin/app/SuperBlock.kt", line: 13 },
                ExpEdge { src: "src/main/kotlin/app/SuperBlock.kt::SubAbs#class", dst: "src/main/kotlin/app/SuperBlock.kt::Mid#class", rel: "Inherits", conf: "Extracted", provenance: EdgeProvenanceKind::ExplicitClassBase, site_file: "src/main/kotlin/app/SuperBlock.kt", line: 16 },
                ExpEdge { src: "src/main/kotlin/app/SuperBlock.kt::Diamond#class", dst: "src/main/kotlin/app/SuperBlock.kt::OpenBase#class", rel: "Inherits", conf: "Extracted", provenance: EdgeProvenanceKind::ExplicitClassBase, site_file: "src/main/kotlin/app/SuperBlock.kt", line: 21 },
                ExpEdge { src: "src/main/kotlin/app/SuperBlock.kt::Diamond#class", dst: "src/main/kotlin/app/SuperBlock.kt::I#interface", rel: "Inherits", conf: "Extracted", provenance: EdgeProvenanceKind::ImplementsInterface, site_file: "src/main/kotlin/app/SuperBlock.kt", line: 21 },
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/SuperBlock.kt", enclosing_symbol: Some("src/main/kotlin/app/SuperBlock.kt::OpenOv.m#method#ae627f7294681b60"), line: 10, kind: "Call", raw_target: "this.m", reason: "DynamicReceiver", detail: None, candidates: &[] },
                ExpUnres { file: "src/main/kotlin/app/SuperBlock.kt", enclosing_symbol: Some("src/main/kotlin/app/SuperBlock.kt::SubAbs.m#method#ae627f7294681b60"), line: 18, kind: "Call", raw_target: "super.m", reason: "SymbolNotFoundInModule", detail: None, candidates: &[] },
                ExpUnres { file: "src/main/kotlin/app/SuperBlock.kt", enclosing_symbol: Some("src/main/kotlin/app/SuperBlock.kt::Diamond.m#method#ae627f7294681b60"), line: 23, kind: "Call", raw_target: "super.m", reason: "AmbiguousTarget", detail: None, candidates: &["src/main/kotlin/app/SuperBlock.kt::I.m#method#ae627f7294681b60", "src/main/kotlin/app/SuperBlock.kt::OpenBase.m#method#ae627f7294681b60"] },
                ExpUnres { file: "src/main/kotlin/app/SuperBlock.kt", enclosing_symbol: Some("src/main/kotlin/app/SuperBlock.kt::Diamond.m#method#ae627f7294681b60"), line: 24, kind: "Call", raw_target: "super<OpenBase>.m", reason: "UnsupportedBuildConfig", detail: Some("kotlin_qualified_super_deferred"), candidates: &[] },
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/SuperBlock.kt::Diamond.m#method#ae627f7294681b60", dst: "src/main/kotlin/app/SuperBlock.kt::OpenBase.m#method#ae627f7294681b60", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/SuperBlock.kt"],
            &[("src/main/kotlin/app/SuperBlock.kt", "ok")],
            &mut failures,
        );
        // KT-C09c: Interface this.step(x) and unqualified step(x) fail closed with DynamicReceiver
        check_fixture(
            "KT-C09c",
            &[
                ("src/main/kotlin/app/IfaceSelf.kt", "package app\ninterface Runner {\n    fun step(x: Int) {}\n    fun go(x: Int) {\n        this.step(x)\n        step(x)\n    }\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/IfaceSelf.kt::Runner#interface", rel_path: "src/main/kotlin/app/IfaceSelf.kt", container: None, name: "Runner", kind: "interface", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/IfaceSelf.kt::Runner.go#method#ae627f7294681b60", rel_path: "src/main/kotlin/app/IfaceSelf.kt", container: Some("Runner"), name: "go", kind: "method", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/IfaceSelf.kt::Runner.step#method#ae627f7294681b60", rel_path: "src/main/kotlin/app/IfaceSelf.kt", container: Some("Runner"), name: "step", kind: "method", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/IfaceSelf.kt::<module>#module", rel_path: "src/main/kotlin/app/IfaceSelf.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
            ],
            &[
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/IfaceSelf.kt", enclosing_symbol: Some("src/main/kotlin/app/IfaceSelf.kt::Runner.go#method#ae627f7294681b60"), line: 5, kind: "Call", raw_target: "this.step", reason: "DynamicReceiver", detail: None, candidates: &[] },
                ExpUnres { file: "src/main/kotlin/app/IfaceSelf.kt", enclosing_symbol: Some("src/main/kotlin/app/IfaceSelf.kt::Runner.go#method#ae627f7294681b60"), line: 6, kind: "Call", raw_target: "step", reason: "DynamicReceiver", detail: None, candidates: &[] },
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/IfaceSelf.kt::Runner.go#method#ae627f7294681b60", dst: "src/main/kotlin/app/IfaceSelf.kt::Runner.step#method#ae627f7294681b60", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/IfaceSelf.kt"],
            &[("src/main/kotlin/app/IfaceSelf.kt", "ok")],
            &mut failures,
        );
        // KT-C09d: override fun prot(x) without explicit modifier inherits protected visibility -> SymbolNotFoundInModule on external receiver
        check_fixture(
            "KT-C09d",
            &[
                ("src/main/kotlin/app/ProtVis.kt", "package app\nopen class OpenBase {\n    protected open fun prot(x: Int) {}\n}\nclass Child : OpenBase() {\n    override fun prot(x: Int) {}\n}\nfun ext(c: Child) {\n    c.prot(1)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/ProtVis.kt::Child#class", rel_path: "src/main/kotlin/app/ProtVis.kt", container: None, name: "Child", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/ProtVis.kt::Child.prot#method#ae627f7294681b60", rel_path: "src/main/kotlin/app/ProtVis.kt", container: Some("Child"), name: "prot", kind: "method", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/ProtVis.kt::OpenBase#class", rel_path: "src/main/kotlin/app/ProtVis.kt", container: None, name: "OpenBase", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/ProtVis.kt::OpenBase.prot#method#ae627f7294681b60", rel_path: "src/main/kotlin/app/ProtVis.kt", container: Some("OpenBase"), name: "prot", kind: "method", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/ProtVis.kt::<module>#module", rel_path: "src/main/kotlin/app/ProtVis.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/ProtVis.kt::ext#function#be90428b0ac137c6", rel_path: "src/main/kotlin/app/ProtVis.kt", container: None, name: "ext", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Child)"), sig_hash: Some("be90428b0ac137c6") },
            ],
            &[
                ExpEdge { src: "src/main/kotlin/app/ProtVis.kt::Child#class", dst: "src/main/kotlin/app/ProtVis.kt::OpenBase#class", rel: "Inherits", conf: "Extracted", provenance: EdgeProvenanceKind::ExplicitClassBase, site_file: "src/main/kotlin/app/ProtVis.kt", line: 5 },
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/ProtVis.kt", enclosing_symbol: Some("src/main/kotlin/app/ProtVis.kt::ext#function#be90428b0ac137c6"), line: 9, kind: "Call", raw_target: "c.prot", reason: "SymbolNotFoundInModule", detail: None, candidates: &[] },
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/ProtVis.kt::ext#function#be90428b0ac137c6", dst: "src/main/kotlin/app/ProtVis.kt::Child.prot#method#ae627f7294681b60", rel: "Calls", site_line: None },
                ProhibEdge { src: "src/main/kotlin/app/ProtVis.kt::ext#function#be90428b0ac137c6", dst: "src/main/kotlin/app/ProtVis.kt::OpenBase.prot#method#ae627f7294681b60", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/ProtVis.kt"],
            &[("src/main/kotlin/app/ProtVis.kt", "ok")],
            &mut failures,
        );
        // KT-C10a: Explicit primary constructor C5 + primary-ctor property FinalSvc.x + final concrete typed receiver C6
        check_fixture(
            "KT-C10a",
            &[
                ("src/main/kotlin/app/CtorRecv.kt", "package app\nclass FinalSvc(val x: Int) {\n    fun ping(n: Int) {}\n}\nfun make(s: FinalSvc) {\n    FinalSvc(1)\n    s.ping(1)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/CtorRecv.kt::FinalSvc#class", rel_path: "src/main/kotlin/app/CtorRecv.kt", container: None, name: "FinalSvc", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/CtorRecv.kt::FinalSvc.FinalSvc#constructor#ae627f7294681b60", rel_path: "src/main/kotlin/app/CtorRecv.kt", container: Some("FinalSvc"), name: "FinalSvc", kind: "constructor", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/CtorRecv.kt::FinalSvc.ping#method#ae627f7294681b60", rel_path: "src/main/kotlin/app/CtorRecv.kt", container: Some("FinalSvc"), name: "ping", kind: "method", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/CtorRecv.kt::FinalSvc.x#property", rel_path: "src/main/kotlin/app/CtorRecv.kt", container: Some("FinalSvc"), name: "x", kind: "property", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/CtorRecv.kt::<module>#module", rel_path: "src/main/kotlin/app/CtorRecv.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/CtorRecv.kt::make#function#5d2940f2dd2c9603", rel_path: "src/main/kotlin/app/CtorRecv.kt", container: None, name: "make", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(FinalSvc)"), sig_hash: Some("5d2940f2dd2c9603") },
            ],
            &[
                ExpEdge { src: "src/main/kotlin/app/CtorRecv.kt::make#function#5d2940f2dd2c9603", dst: "src/main/kotlin/app/CtorRecv.kt::FinalSvc.FinalSvc#constructor#ae627f7294681b60", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/app/CtorRecv.kt", line: 6 },
                ExpEdge { src: "src/main/kotlin/app/CtorRecv.kt::make#function#5d2940f2dd2c9603", dst: "src/main/kotlin/app/CtorRecv.kt::FinalSvc.ping#method#ae627f7294681b60", rel: "Calls", conf: "Inferred", provenance: EdgeProvenanceKind::TypeAnnotationMethodDispatch, site_file: "src/main/kotlin/app/CtorRecv.kt", line: 7 },
            ],
            &[
            ],
            &[
            ],
            &[],
            &[],
            &["src/main/kotlin/app/CtorRecv.kt"],
            &[("src/main/kotlin/app/CtorRecv.kt", "ok")],
            &mut failures,
        );
        // KT-C10b: Implicit default constructor unsupported: Plain#class exists, 0 synthetic ctor nodes, 0 Calls edges, SymbolNotFoundInModule
        check_fixture(
            "KT-C10b",
            &[
                ("src/main/kotlin/app/Plain.kt", "package app\nclass Plain\nfun run() {\n    Plain()\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/Plain.kt::Plain#class", rel_path: "src/main/kotlin/app/Plain.kt", container: None, name: "Plain", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Plain.kt::<module>#module", rel_path: "src/main/kotlin/app/Plain.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Plain.kt::run#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/Plain.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
            ],
            &[
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/Plain.kt", enclosing_symbol: Some("src/main/kotlin/app/Plain.kt::run#function#4346a6c95410169c"), line: 4, kind: "Call", raw_target: "Plain", reason: "SymbolNotFoundInModule", detail: None, candidates: &[] },
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/Plain.kt::run#function#4346a6c95410169c", dst: "src/main/kotlin/app/Plain.kt::Plain#class", rel: "Calls", site_line: None },
            ],
            &[],
            &["src/main/kotlin/app/Plain.kt::Plain.Plain#constructor#4346a6c95410169c"],
            &["src/main/kotlin/app/Plain.kt"],
            &[("src/main/kotlin/app/Plain.kt", "ok")],
            &mut failures,
        );
        // KT-C10c: Physical extraction of D.D#constructor, D.a#property, E.A#enum_entry; data copy() and enum values() fail closed with 0 synthetic nodes
        check_fixture(
            "KT-C10c",
            &[
                ("src/main/kotlin/app/Synth.kt", "package app\ndata class D(val a: Int)\nenum class E {\n    A\n}\nfun run(d: D) {\n    d.copy(1)\n    E.values()\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/Synth.kt::D#class", rel_path: "src/main/kotlin/app/Synth.kt", container: None, name: "D", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Synth.kt::D.D#constructor#ae627f7294681b60", rel_path: "src/main/kotlin/app/Synth.kt", container: Some("D"), name: "D", kind: "constructor", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/Synth.kt::D.a#property", rel_path: "src/main/kotlin/app/Synth.kt", container: Some("D"), name: "a", kind: "property", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Synth.kt::E#class", rel_path: "src/main/kotlin/app/Synth.kt", container: None, name: "E", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Synth.kt::E.A#enum_entry", rel_path: "src/main/kotlin/app/Synth.kt", container: Some("E"), name: "A", kind: "enum_entry", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Synth.kt::<module>#module", rel_path: "src/main/kotlin/app/Synth.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Synth.kt::run#function#8a63713eb1076a31", rel_path: "src/main/kotlin/app/Synth.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(D)"), sig_hash: Some("8a63713eb1076a31") },
            ],
            &[
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/Synth.kt", enclosing_symbol: Some("src/main/kotlin/app/Synth.kt::run#function#8a63713eb1076a31"), line: 7, kind: "Call", raw_target: "d.copy", reason: "DynamicCallee", detail: None, candidates: &[] },
                ExpUnres { file: "src/main/kotlin/app/Synth.kt", enclosing_symbol: Some("src/main/kotlin/app/Synth.kt::run#function#8a63713eb1076a31"), line: 8, kind: "Call", raw_target: "E.values", reason: "DynamicCallee", detail: None, candidates: &[] },
            ],
            &[
            ],
            &[],
            &["src/main/kotlin/app/Synth.kt::D.copy#method#ae627f7294681b60", "src/main/kotlin/app/Synth.kt::E.values#method#4346a6c95410169c"],
            &["src/main/kotlin/app/Synth.kt"],
            &[("src/main/kotlin/app/Synth.kt", "ok")],
            &mut failures,
        );
        // KT-C10d: Constructor vs same-named factory function collision -> conservative UnsupportedBuildConfig (NOT AmbiguousTarget)
        check_fixture(
            "KT-C10d",
            &[
                ("src/main/kotlin/app/Widget.kt", "package app\nclass Widget(val x: Int)\nfun Widget(x: Int) {}\nfun go() {\n    Widget(1)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/Widget.kt::Widget#class", rel_path: "src/main/kotlin/app/Widget.kt", container: None, name: "Widget", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Widget.kt::Widget#function#ae627f7294681b60", rel_path: "src/main/kotlin/app/Widget.kt", container: None, name: "Widget", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/Widget.kt::Widget.Widget#constructor#ae627f7294681b60", rel_path: "src/main/kotlin/app/Widget.kt", container: Some("Widget"), name: "Widget", kind: "constructor", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/Widget.kt::Widget.x#property", rel_path: "src/main/kotlin/app/Widget.kt", container: Some("Widget"), name: "x", kind: "property", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Widget.kt::<module>#module", rel_path: "src/main/kotlin/app/Widget.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Widget.kt::go#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/Widget.kt", container: None, name: "go", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
            ],
            &[
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/Widget.kt", enclosing_symbol: Some("src/main/kotlin/app/Widget.kt::go#function#4346a6c95410169c"), line: 5, kind: "Call", raw_target: "Widget", reason: "UnsupportedBuildConfig", detail: Some("kotlin_ctor_function_collision_blocker"), candidates: &[] },
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/Widget.kt::go#function#4346a6c95410169c", dst: "src/main/kotlin/app/Widget.kt::Widget.Widget#constructor#ae627f7294681b60", rel: "Calls", site_line: None },
                ProhibEdge { src: "src/main/kotlin/app/Widget.kt::go#function#4346a6c95410169c", dst: "src/main/kotlin/app/Widget.kt::Widget#function#ae627f7294681b60", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/Widget.kt"],
            &[("src/main/kotlin/app/Widget.kt", "ok")],
            &mut failures,
        );
        // KT-C10e: Safe call ?., delegated heritage (: I by i -> kotlin_delegated_supertype_unsupported), and explicit generic call Box<Int>(1) emit 0 Calls/Inherits edges
        check_fixture(
            "KT-C10e",
            &[
                ("src/main/kotlin/app/SafeDeleg.kt", "package app\ninterface I {\n    fun m()\n}\nclass FinalSvc {\n    fun ping(x: Int) {}\n}\nclass Deleg(i: I) : I by i\nclass GenBox<T>(val x: T)\nfun run(s: FinalSvc?, d: Deleg) {\n    s?.ping(1)\n    d.m()\n    GenBox<Int>(1)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/SafeDeleg.kt::Deleg#class", rel_path: "src/main/kotlin/app/SafeDeleg.kt", container: None, name: "Deleg", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/SafeDeleg.kt::Deleg.Deleg#constructor#a84c7bd366049034", rel_path: "src/main/kotlin/app/SafeDeleg.kt", container: Some("Deleg"), name: "Deleg", kind: "constructor", identity_kind: "Symbol", full_sig: Some("params:(I)"), sig_hash: Some("a84c7bd366049034") },
                ExpSym { key: "src/main/kotlin/app/SafeDeleg.kt::FinalSvc#class", rel_path: "src/main/kotlin/app/SafeDeleg.kt", container: None, name: "FinalSvc", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/SafeDeleg.kt::FinalSvc.ping#method#ae627f7294681b60", rel_path: "src/main/kotlin/app/SafeDeleg.kt", container: Some("FinalSvc"), name: "ping", kind: "method", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/SafeDeleg.kt::GenBox#class", rel_path: "src/main/kotlin/app/SafeDeleg.kt", container: None, name: "GenBox", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/SafeDeleg.kt::GenBox.GenBox#constructor#2dab26d7d095fe6c", rel_path: "src/main/kotlin/app/SafeDeleg.kt", container: Some("GenBox"), name: "GenBox", kind: "constructor", identity_kind: "Symbol", full_sig: Some("params:(T)"), sig_hash: Some("2dab26d7d095fe6c") },
                ExpSym { key: "src/main/kotlin/app/SafeDeleg.kt::GenBox.x#property", rel_path: "src/main/kotlin/app/SafeDeleg.kt", container: Some("GenBox"), name: "x", kind: "property", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/SafeDeleg.kt::I#interface", rel_path: "src/main/kotlin/app/SafeDeleg.kt", container: None, name: "I", kind: "interface", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/SafeDeleg.kt::I.m#method#4346a6c95410169c", rel_path: "src/main/kotlin/app/SafeDeleg.kt", container: Some("I"), name: "m", kind: "method", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
                ExpSym { key: "src/main/kotlin/app/SafeDeleg.kt::<module>#module", rel_path: "src/main/kotlin/app/SafeDeleg.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/SafeDeleg.kt::run#function#5a2cbdd24c10d05e", rel_path: "src/main/kotlin/app/SafeDeleg.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(FinalSvc?,Deleg)"), sig_hash: Some("5a2cbdd24c10d05e") },
            ],
            &[
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/SafeDeleg.kt", enclosing_symbol: Some("src/main/kotlin/app/SafeDeleg.kt::Deleg#class"), line: 8, kind: "Inheritance", raw_target: "I", reason: "UnsupportedBuildConfig", detail: Some("kotlin_delegated_supertype_unsupported"), candidates: &[] },
                ExpUnres { file: "src/main/kotlin/app/SafeDeleg.kt", enclosing_symbol: Some("src/main/kotlin/app/SafeDeleg.kt::run#function#5a2cbdd24c10d05e"), line: 11, kind: "Call", raw_target: "s?.ping", reason: "DynamicReceiver", detail: None, candidates: &[] },
                ExpUnres { file: "src/main/kotlin/app/SafeDeleg.kt", enclosing_symbol: Some("src/main/kotlin/app/SafeDeleg.kt::run#function#5a2cbdd24c10d05e"), line: 12, kind: "Call", raw_target: "d.m", reason: "DynamicReceiver", detail: None, candidates: &[] },
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/SafeDeleg.kt::Deleg#class", dst: "src/main/kotlin/app/SafeDeleg.kt::I#interface", rel: "Inherits", site_line: None },
                ProhibEdge { src: "src/main/kotlin/app/SafeDeleg.kt::run#function#5a2cbdd24c10d05e", dst: "src/main/kotlin/app/SafeDeleg.kt::FinalSvc.ping#method#ae627f7294681b60", rel: "Calls", site_line: None },
                ProhibEdge { src: "src/main/kotlin/app/SafeDeleg.kt::run#function#5a2cbdd24c10d05e", dst: "src/main/kotlin/app/SafeDeleg.kt::GenBox.GenBox#constructor#2dab26d7d095fe6c", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/SafeDeleg.kt"],
            &[("src/main/kotlin/app/SafeDeleg.kt", "ok")],
            &mut failures,
        );
        // KT-C10f: Explicit secondary constructor Box.Box(Int) called as Box(1)
        check_fixture(
            "KT-C10f",
            &[
                ("src/main/kotlin/app/SecCtor.kt", "package app\nclass Box {\n    constructor(x: Int)\n}\nfun make() {\n    Box(1)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/SecCtor.kt::Box#class", rel_path: "src/main/kotlin/app/SecCtor.kt", container: None, name: "Box", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/SecCtor.kt::Box.Box#constructor#ae627f7294681b60", rel_path: "src/main/kotlin/app/SecCtor.kt", container: Some("Box"), name: "Box", kind: "constructor", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/SecCtor.kt::<module>#module", rel_path: "src/main/kotlin/app/SecCtor.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/SecCtor.kt::make#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/SecCtor.kt", container: None, name: "make", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
            ],
            &[
                ExpEdge { src: "src/main/kotlin/app/SecCtor.kt::make#function#4346a6c95410169c", dst: "src/main/kotlin/app/SecCtor.kt::Box.Box#constructor#ae627f7294681b60", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/app/SecCtor.kt", line: 6 },
            ],
            &[
            ],
            &[
            ],
            &[],
            &[],
            &["src/main/kotlin/app/SecCtor.kt"],
            &[("src/main/kotlin/app/SecCtor.kt", "ok")],
            &mut failures,
        );
        // KT-C10g: Supported primary supertype Base(a), secondary this(a, 0), and secondary super(x) constructor delegation
        check_fixture(
            "KT-C10g",
            &[
                ("src/main/kotlin/app/CtorDeleg.kt", "package app\nopen class Base(val baseVal: Int)\nclass Child(val a: Int, val b: Int) : Base(a) {\n    constructor(a: Int) : this(a, 0)\n}\nclass SubSec : Base {\n    constructor(x: Int) : super(x)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/CtorDeleg.kt::Base#class", rel_path: "src/main/kotlin/app/CtorDeleg.kt", container: None, name: "Base", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/CtorDeleg.kt::Base.Base#constructor#ae627f7294681b60", rel_path: "src/main/kotlin/app/CtorDeleg.kt", container: Some("Base"), name: "Base", kind: "constructor", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/CtorDeleg.kt::Base.baseVal#property", rel_path: "src/main/kotlin/app/CtorDeleg.kt", container: Some("Base"), name: "baseVal", kind: "property", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/CtorDeleg.kt::Child#class", rel_path: "src/main/kotlin/app/CtorDeleg.kt", container: None, name: "Child", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/CtorDeleg.kt::Child.Child#constructor#397245b31f867ca8", rel_path: "src/main/kotlin/app/CtorDeleg.kt", container: Some("Child"), name: "Child", kind: "constructor", identity_kind: "Symbol", full_sig: Some("params:(Int,Int)"), sig_hash: Some("397245b31f867ca8") },
                ExpSym { key: "src/main/kotlin/app/CtorDeleg.kt::Child.Child#constructor#ae627f7294681b60", rel_path: "src/main/kotlin/app/CtorDeleg.kt", container: Some("Child"), name: "Child", kind: "constructor", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/CtorDeleg.kt::Child.a#property", rel_path: "src/main/kotlin/app/CtorDeleg.kt", container: Some("Child"), name: "a", kind: "property", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/CtorDeleg.kt::Child.b#property", rel_path: "src/main/kotlin/app/CtorDeleg.kt", container: Some("Child"), name: "b", kind: "property", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/CtorDeleg.kt::SubSec#class", rel_path: "src/main/kotlin/app/CtorDeleg.kt", container: None, name: "SubSec", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/CtorDeleg.kt::SubSec.SubSec#constructor#ae627f7294681b60", rel_path: "src/main/kotlin/app/CtorDeleg.kt", container: Some("SubSec"), name: "SubSec", kind: "constructor", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/CtorDeleg.kt::<module>#module", rel_path: "src/main/kotlin/app/CtorDeleg.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
            ],
            &[
                ExpEdge { src: "src/main/kotlin/app/CtorDeleg.kt::Child#class", dst: "src/main/kotlin/app/CtorDeleg.kt::Base#class", rel: "Inherits", conf: "Extracted", provenance: EdgeProvenanceKind::ExplicitClassBase, site_file: "src/main/kotlin/app/CtorDeleg.kt", line: 3 },
                ExpEdge { src: "src/main/kotlin/app/CtorDeleg.kt::Child.Child#constructor#397245b31f867ca8", dst: "src/main/kotlin/app/CtorDeleg.kt::Base.Base#constructor#ae627f7294681b60", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/app/CtorDeleg.kt", line: 3 },
                ExpEdge { src: "src/main/kotlin/app/CtorDeleg.kt::Child.Child#constructor#ae627f7294681b60", dst: "src/main/kotlin/app/CtorDeleg.kt::Child.Child#constructor#397245b31f867ca8", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/app/CtorDeleg.kt", line: 4 },
                ExpEdge { src: "src/main/kotlin/app/CtorDeleg.kt::SubSec#class", dst: "src/main/kotlin/app/CtorDeleg.kt::Base#class", rel: "Inherits", conf: "Extracted", provenance: EdgeProvenanceKind::ExplicitClassBase, site_file: "src/main/kotlin/app/CtorDeleg.kt", line: 6 },
                ExpEdge { src: "src/main/kotlin/app/CtorDeleg.kt::SubSec.SubSec#constructor#ae627f7294681b60", dst: "src/main/kotlin/app/CtorDeleg.kt::Base.Base#constructor#ae627f7294681b60", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/app/CtorDeleg.kt", line: 7 },
            ],
            &[
            ],
            &[
            ],
            &[],
            &[],
            &["src/main/kotlin/app/CtorDeleg.kt"],
            &[("src/main/kotlin/app/CtorDeleg.kt", "ok")],
            &mut failures,
        );
        // KT-C11a: Plain string "helper(1)" emits 0 calls; "${helper(1)}" interpolation emits C1
        check_fixture(
            "KT-C11a",
            &[
                ("src/main/kotlin/app/Interp.kt", "package app\nfun helper(x: Int) {}\nfun run() {\n    val a = \"helper(1)\"\n    val b = \"${helper(1)}\"\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/Interp.kt::<module>#module", rel_path: "src/main/kotlin/app/Interp.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Interp.kt::helper#function#ae627f7294681b60", rel_path: "src/main/kotlin/app/Interp.kt", container: None, name: "helper", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/Interp.kt::run#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/Interp.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
            ],
            &[
                ExpEdge { src: "src/main/kotlin/app/Interp.kt::run#function#4346a6c95410169c", dst: "src/main/kotlin/app/Interp.kt::helper#function#ae627f7294681b60", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/app/Interp.kt", line: 5 },
            ],
            &[
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/Interp.kt::run#function#4346a6c95410169c", dst: "src/main/kotlin/app/Interp.kt::helper#function#ae627f7294681b60", rel: "Calls", site_line: Some(4) },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/Interp.kt"],
            &[("src/main/kotlin/app/Interp.kt", "ok")],
            &mut failures,
        );
        // KT-C11b: Broken package header (package foo..bar -> universal <rel_path>::<module>#module with empty package metadata '', ERROR swallows afterBroken) and single-line body (MISSING _class_member_semi) fail closed to partial_error/VerificationUnavailable
        check_fixture(
            "KT-C11b",
            &[
                ("src/main/kotlin/app/BrokenHdr.kt", "package foo..bar\nfun afterBroken(): Int = 1\n".as_bytes()),
                ("src/main/kotlin/app/SingleLine.kt", "package app\ninterface A { fun m() {} }\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/BrokenHdr.kt::<module>#module", rel_path: "src/main/kotlin/app/BrokenHdr.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/SingleLine.kt::A#interface", rel_path: "src/main/kotlin/app/SingleLine.kt", container: None, name: "A", kind: "interface", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/SingleLine.kt::A.m#method#4346a6c95410169c", rel_path: "src/main/kotlin/app/SingleLine.kt", container: Some("A"), name: "m", kind: "method", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
                ExpSym { key: "src/main/kotlin/app/SingleLine.kt::<module>#module", rel_path: "src/main/kotlin/app/SingleLine.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
            ],
            &[
            ],
            &[
            ],
            &[
            ],
            &["src/main/kotlin/app/BrokenHdr.kt::foo..bar#module", "src/main/kotlin/app/BrokenHdr.kt::foo#module", "src/main/kotlin/app/BrokenHdr.kt::afterBroken#function#4346a6c95410169c"],
            &[],
            &["src/main/kotlin/app/BrokenHdr.kt", "src/main/kotlin/app/SingleLine.kt"],
            &[("src/main/kotlin/app/BrokenHdr.kt", "partial_error"), ("src/main/kotlin/app/SingleLine.kt", "partial_error")],
            &mut failures,
        );
        // KT-C11c: Comments/whitespace AST-v2 invariance, 16 KiB normalizer cap -> VerificationUnavailable, sibling parse-error isolation
        check_fixture(
            "KT-C11c",
            &[
                ("src/main/kotlin/app/VariantA.kt", "package app\nfun compute(x: Int): Int {\n    return x\n}\n".as_bytes()),
                ("src/main/kotlin/app/VariantB.kt", "package app\n/* outer /* inner */ outer */\n/** kdoc */\n// line comment\nfun compute(x: Int): Int {\n    return x // trailing\n}\n".as_bytes()),
                ("src/main/kotlin/app/CapBig.kt", "package app\nfun bigCap(): Int {\n    val v0 = 0\n    val v1 = 1\n    val v2 = 2\n    val v3 = 3\n    val v4 = 4\n    val v5 = 5\n    val v6 = 6\n    val v7 = 7\n    val v8 = 8\n    val v9 = 9\n    val v10 = 10\n    val v11 = 11\n    val v12 = 12\n    val v13 = 13\n    val v14 = 14\n    val v15 = 15\n    val v16 = 16\n    val v17 = 17\n    val v18 = 18\n    val v19 = 19\n    val v20 = 20\n    val v21 = 21\n    val v22 = 22\n    val v23 = 23\n    val v24 = 24\n    val v25 = 25\n    val v26 = 26\n    val v27 = 27\n    val v28 = 28\n    val v29 = 29\n    val v30 = 30\n    val v31 = 31\n    val v32 = 32\n    val v33 = 33\n    val v34 = 34\n    val v35 = 35\n    val v36 = 36\n    val v37 = 37\n    val v38 = 38\n    val v39 = 39\n    val v40 = 40\n    val v41 = 41\n    val v42 = 42\n    val v43 = 43\n    val v44 = 44\n    val v45 = 45\n    val v46 = 46\n    val v47 = 47\n    val v48 = 48\n    val v49 = 49\n    val v50 = 50\n    val v51 = 51\n    val v52 = 52\n    val v53 = 53\n    val v54 = 54\n    val v55 = 55\n    val v56 = 56\n    val v57 = 57\n    val v58 = 58\n    val v59 = 59\n    val v60 = 60\n    val v61 = 61\n    val v62 = 62\n    val v63 = 63\n    val v64 = 64\n    val v65 = 65\n    val v66 = 66\n    val v67 = 67\n    val v68 = 68\n    val v69 = 69\n    val v70 = 70\n    val v71 = 71\n    val v72 = 72\n    val v73 = 73\n    val v74 = 74\n    val v75 = 75\n    val v76 = 76\n    val v77 = 77\n    val v78 = 78\n    val v79 = 79\n    val v80 = 80\n    val v81 = 81\n    val v82 = 82\n    val v83 = 83\n    val v84 = 84\n    val v85 = 85\n    val v86 = 86\n    val v87 = 87\n    val v88 = 88\n    val v89 = 89\n    val v90 = 90\n    val v91 = 91\n    val v92 = 92\n    val v93 = 93\n    val v94 = 94\n    val v95 = 95\n    val v96 = 96\n    val v97 = 97\n    val v98 = 98\n    val v99 = 99\n    val v100 = 100\n    val v101 = 101\n    val v102 = 102\n    val v103 = 103\n    val v104 = 104\n    val v105 = 105\n    val v106 = 106\n    val v107 = 107\n    val v108 = 108\n    val v109 = 109\n    val v110 = 110\n    val v111 = 111\n    val v112 = 112\n    val v113 = 113\n    val v114 = 114\n    val v115 = 115\n    val v116 = 116\n    val v117 = 117\n    val v118 = 118\n    val v119 = 119\n    val v120 = 120\n    val v121 = 121\n    val v122 = 122\n    val v123 = 123\n    val v124 = 124\n    val v125 = 125\n    val v126 = 126\n    val v127 = 127\n    val v128 = 128\n    val v129 = 129\n    val v130 = 130\n    val v131 = 131\n    val v132 = 132\n    val v133 = 133\n    val v134 = 134\n    val v135 = 135\n    val v136 = 136\n    val v137 = 137\n    val v138 = 138\n    val v139 = 139\n    val v140 = 140\n    val v141 = 141\n    val v142 = 142\n    val v143 = 143\n    val v144 = 144\n    val v145 = 145\n    val v146 = 146\n    val v147 = 147\n    val v148 = 148\n    val v149 = 149\n    val v150 = 150\n    val v151 = 151\n    val v152 = 152\n    val v153 = 153\n    val v154 = 154\n    val v155 = 155\n    val v156 = 156\n    val v157 = 157\n    val v158 = 158\n    val v159 = 159\n    val v160 = 160\n    val v161 = 161\n    val v162 = 162\n    val v163 = 163\n    val v164 = 164\n    val v165 = 165\n    val v166 = 166\n    val v167 = 167\n    val v168 = 168\n    val v169 = 169\n    val v170 = 170\n    val v171 = 171\n    val v172 = 172\n    val v173 = 173\n    val v174 = 174\n    val v175 = 175\n    val v176 = 176\n    val v177 = 177\n    val v178 = 178\n    val v179 = 179\n    val v180 = 180\n    val v181 = 181\n    val v182 = 182\n    val v183 = 183\n    val v184 = 184\n    val v185 = 185\n    val v186 = 186\n    val v187 = 187\n    val v188 = 188\n    val v189 = 189\n    val v190 = 190\n    val v191 = 191\n    val v192 = 192\n    val v193 = 193\n    val v194 = 194\n    val v195 = 195\n    val v196 = 196\n    val v197 = 197\n    val v198 = 198\n    val v199 = 199\n    val v200 = 200\n    val v201 = 201\n    val v202 = 202\n    val v203 = 203\n    val v204 = 204\n    val v205 = 205\n    val v206 = 206\n    val v207 = 207\n    val v208 = 208\n    val v209 = 209\n    val v210 = 210\n    val v211 = 211\n    val v212 = 212\n    val v213 = 213\n    val v214 = 214\n    val v215 = 215\n    val v216 = 216\n    val v217 = 217\n    val v218 = 218\n    val v219 = 219\n    val v220 = 220\n    val v221 = 221\n    val v222 = 222\n    val v223 = 223\n    val v224 = 224\n    val v225 = 225\n    val v226 = 226\n    val v227 = 227\n    val v228 = 228\n    val v229 = 229\n    val v230 = 230\n    val v231 = 231\n    val v232 = 232\n    val v233 = 233\n    val v234 = 234\n    val v235 = 235\n    val v236 = 236\n    val v237 = 237\n    val v238 = 238\n    val v239 = 239\n    val v240 = 240\n    val v241 = 241\n    val v242 = 242\n    val v243 = 243\n    val v244 = 244\n    val v245 = 245\n    val v246 = 246\n    val v247 = 247\n    val v248 = 248\n    val v249 = 249\n    val v250 = 250\n    val v251 = 251\n    val v252 = 252\n    val v253 = 253\n    val v254 = 254\n    val v255 = 255\n    val v256 = 256\n    val v257 = 257\n    val v258 = 258\n    val v259 = 259\n    val v260 = 260\n    val v261 = 261\n    val v262 = 262\n    val v263 = 263\n    val v264 = 264\n    val v265 = 265\n    val v266 = 266\n    val v267 = 267\n    val v268 = 268\n    val v269 = 269\n    val v270 = 270\n    val v271 = 271\n    val v272 = 272\n    val v273 = 273\n    val v274 = 274\n    val v275 = 275\n    val v276 = 276\n    val v277 = 277\n    val v278 = 278\n    val v279 = 279\n    val v280 = 280\n    val v281 = 281\n    val v282 = 282\n    val v283 = 283\n    val v284 = 284\n    val v285 = 285\n    val v286 = 286\n    val v287 = 287\n    val v288 = 288\n    val v289 = 289\n    val v290 = 290\n    val v291 = 291\n    val v292 = 292\n    val v293 = 293\n    val v294 = 294\n    val v295 = 295\n    val v296 = 296\n    val v297 = 297\n    val v298 = 298\n    val v299 = 299\n    val v300 = 300\n    val v301 = 301\n    val v302 = 302\n    val v303 = 303\n    val v304 = 304\n    val v305 = 305\n    val v306 = 306\n    val v307 = 307\n    val v308 = 308\n    val v309 = 309\n    val v310 = 310\n    val v311 = 311\n    val v312 = 312\n    val v313 = 313\n    val v314 = 314\n    val v315 = 315\n    val v316 = 316\n    val v317 = 317\n    val v318 = 318\n    val v319 = 319\n    val v320 = 320\n    val v321 = 321\n    val v322 = 322\n    val v323 = 323\n    val v324 = 324\n    val v325 = 325\n    val v326 = 326\n    val v327 = 327\n    val v328 = 328\n    val v329 = 329\n    val v330 = 330\n    val v331 = 331\n    val v332 = 332\n    val v333 = 333\n    val v334 = 334\n    val v335 = 335\n    val v336 = 336\n    val v337 = 337\n    val v338 = 338\n    val v339 = 339\n    val v340 = 340\n    val v341 = 341\n    val v342 = 342\n    val v343 = 343\n    val v344 = 344\n    val v345 = 345\n    val v346 = 346\n    val v347 = 347\n    val v348 = 348\n    val v349 = 349\n    val v350 = 350\n    val v351 = 351\n    val v352 = 352\n    val v353 = 353\n    val v354 = 354\n    val v355 = 355\n    val v356 = 356\n    val v357 = 357\n    val v358 = 358\n    val v359 = 359\n    val v360 = 360\n    val v361 = 361\n    val v362 = 362\n    val v363 = 363\n    val v364 = 364\n    val v365 = 365\n    val v366 = 366\n    val v367 = 367\n    val v368 = 368\n    val v369 = 369\n    val v370 = 370\n    val v371 = 371\n    val v372 = 372\n    val v373 = 373\n    val v374 = 374\n    val v375 = 375\n    val v376 = 376\n    val v377 = 377\n    val v378 = 378\n    val v379 = 379\n    val v380 = 380\n    val v381 = 381\n    val v382 = 382\n    val v383 = 383\n    val v384 = 384\n    val v385 = 385\n    val v386 = 386\n    val v387 = 387\n    val v388 = 388\n    val v389 = 389\n    val v390 = 390\n    val v391 = 391\n    val v392 = 392\n    val v393 = 393\n    val v394 = 394\n    val v395 = 395\n    val v396 = 396\n    val v397 = 397\n    val v398 = 398\n    val v399 = 399\n    val v400 = 400\n    val v401 = 401\n    val v402 = 402\n    val v403 = 403\n    val v404 = 404\n    val v405 = 405\n    val v406 = 406\n    val v407 = 407\n    val v408 = 408\n    val v409 = 409\n    val v410 = 410\n    val v411 = 411\n    val v412 = 412\n    val v413 = 413\n    val v414 = 414\n    val v415 = 415\n    val v416 = 416\n    val v417 = 417\n    val v418 = 418\n    val v419 = 419\n    val v420 = 420\n    val v421 = 421\n    val v422 = 422\n    val v423 = 423\n    val v424 = 424\n    val v425 = 425\n    val v426 = 426\n    val v427 = 427\n    val v428 = 428\n    val v429 = 429\n    val v430 = 430\n    val v431 = 431\n    val v432 = 432\n    val v433 = 433\n    val v434 = 434\n    val v435 = 435\n    val v436 = 436\n    val v437 = 437\n    val v438 = 438\n    val v439 = 439\n    val v440 = 440\n    val v441 = 441\n    val v442 = 442\n    val v443 = 443\n    val v444 = 444\n    val v445 = 445\n    val v446 = 446\n    val v447 = 447\n    val v448 = 448\n    val v449 = 449\n    val v450 = 450\n    val v451 = 451\n    val v452 = 452\n    val v453 = 453\n    val v454 = 454\n    val v455 = 455\n    val v456 = 456\n    val v457 = 457\n    val v458 = 458\n    val v459 = 459\n    val v460 = 460\n    val v461 = 461\n    val v462 = 462\n    val v463 = 463\n    val v464 = 464\n    val v465 = 465\n    val v466 = 466\n    val v467 = 467\n    val v468 = 468\n    val v469 = 469\n    val v470 = 470\n    val v471 = 471\n    val v472 = 472\n    val v473 = 473\n    val v474 = 474\n    val v475 = 475\n    val v476 = 476\n    val v477 = 477\n    val v478 = 478\n    val v479 = 479\n    val v480 = 480\n    val v481 = 481\n    val v482 = 482\n    val v483 = 483\n    val v484 = 484\n    val v485 = 485\n    val v486 = 486\n    val v487 = 487\n    val v488 = 488\n    val v489 = 489\n    val v490 = 490\n    val v491 = 491\n    val v492 = 492\n    val v493 = 493\n    val v494 = 494\n    val v495 = 495\n    val v496 = 496\n    val v497 = 497\n    val v498 = 498\n    val v499 = 499\n    val v500 = 500\n    val v501 = 501\n    val v502 = 502\n    val v503 = 503\n    val v504 = 504\n    val v505 = 505\n    val v506 = 506\n    val v507 = 507\n    val v508 = 508\n    val v509 = 509\n    val v510 = 510\n    val v511 = 511\n    val v512 = 512\n    val v513 = 513\n    val v514 = 514\n    val v515 = 515\n    val v516 = 516\n    val v517 = 517\n    val v518 = 518\n    val v519 = 519\n    val v520 = 520\n    val v521 = 521\n    val v522 = 522\n    val v523 = 523\n    val v524 = 524\n    val v525 = 525\n    val v526 = 526\n    val v527 = 527\n    val v528 = 528\n    val v529 = 529\n    val v530 = 530\n    val v531 = 531\n    val v532 = 532\n    val v533 = 533\n    val v534 = 534\n    val v535 = 535\n    val v536 = 536\n    val v537 = 537\n    val v538 = 538\n    val v539 = 539\n    val v540 = 540\n    val v541 = 541\n    val v542 = 542\n    val v543 = 543\n    val v544 = 544\n    val v545 = 545\n    val v546 = 546\n    val v547 = 547\n    val v548 = 548\n    val v549 = 549\n    val v550 = 550\n    val v551 = 551\n    val v552 = 552\n    val v553 = 553\n    val v554 = 554\n    val v555 = 555\n    val v556 = 556\n    val v557 = 557\n    val v558 = 558\n    val v559 = 559\n    val v560 = 560\n    val v561 = 561\n    val v562 = 562\n    val v563 = 563\n    val v564 = 564\n    val v565 = 565\n    val v566 = 566\n    val v567 = 567\n    val v568 = 568\n    val v569 = 569\n    val v570 = 570\n    val v571 = 571\n    val v572 = 572\n    val v573 = 573\n    val v574 = 574\n    val v575 = 575\n    val v576 = 576\n    val v577 = 577\n    val v578 = 578\n    val v579 = 579\n    val v580 = 580\n    val v581 = 581\n    val v582 = 582\n    val v583 = 583\n    val v584 = 584\n    val v585 = 585\n    val v586 = 586\n    val v587 = 587\n    val v588 = 588\n    val v589 = 589\n    val v590 = 590\n    val v591 = 591\n    val v592 = 592\n    val v593 = 593\n    val v594 = 594\n    val v595 = 595\n    val v596 = 596\n    val v597 = 597\n    val v598 = 598\n    val v599 = 599\n    val v600 = 600\n    val v601 = 601\n    val v602 = 602\n    val v603 = 603\n    val v604 = 604\n    val v605 = 605\n    val v606 = 606\n    val v607 = 607\n    val v608 = 608\n    val v609 = 609\n    val v610 = 610\n    val v611 = 611\n    val v612 = 612\n    val v613 = 613\n    val v614 = 614\n    val v615 = 615\n    val v616 = 616\n    val v617 = 617\n    val v618 = 618\n    val v619 = 619\n    val v620 = 620\n    val v621 = 621\n    val v622 = 622\n    val v623 = 623\n    val v624 = 624\n    val v625 = 625\n    val v626 = 626\n    val v627 = 627\n    val v628 = 628\n    val v629 = 629\n    val v630 = 630\n    val v631 = 631\n    val v632 = 632\n    val v633 = 633\n    val v634 = 634\n    val v635 = 635\n    val v636 = 636\n    val v637 = 637\n    val v638 = 638\n    val v639 = 639\n    val v640 = 640\n    val v641 = 641\n    val v642 = 642\n    val v643 = 643\n    val v644 = 644\n    val v645 = 645\n    val v646 = 646\n    val v647 = 647\n    val v648 = 648\n    val v649 = 649\n    val v650 = 650\n    val v651 = 651\n    val v652 = 652\n    val v653 = 653\n    val v654 = 654\n    val v655 = 655\n    val v656 = 656\n    val v657 = 657\n    val v658 = 658\n    val v659 = 659\n    val v660 = 660\n    val v661 = 661\n    val v662 = 662\n    val v663 = 663\n    val v664 = 664\n    val v665 = 665\n    val v666 = 666\n    val v667 = 667\n    val v668 = 668\n    val v669 = 669\n    val v670 = 670\n    val v671 = 671\n    val v672 = 672\n    val v673 = 673\n    val v674 = 674\n    val v675 = 675\n    val v676 = 676\n    val v677 = 677\n    val v678 = 678\n    val v679 = 679\n    val v680 = 680\n    val v681 = 681\n    val v682 = 682\n    val v683 = 683\n    val v684 = 684\n    val v685 = 685\n    val v686 = 686\n    val v687 = 687\n    val v688 = 688\n    val v689 = 689\n    val v690 = 690\n    val v691 = 691\n    val v692 = 692\n    val v693 = 693\n    val v694 = 694\n    val v695 = 695\n    val v696 = 696\n    val v697 = 697\n    val v698 = 698\n    val v699 = 699\n    val v700 = 700\n    val v701 = 701\n    val v702 = 702\n    val v703 = 703\n    val v704 = 704\n    val v705 = 705\n    val v706 = 706\n    val v707 = 707\n    val v708 = 708\n    val v709 = 709\n    val v710 = 710\n    val v711 = 711\n    val v712 = 712\n    val v713 = 713\n    val v714 = 714\n    val v715 = 715\n    val v716 = 716\n    val v717 = 717\n    val v718 = 718\n    val v719 = 719\n    val v720 = 720\n    val v721 = 721\n    val v722 = 722\n    val v723 = 723\n    val v724 = 724\n    val v725 = 725\n    val v726 = 726\n    val v727 = 727\n    val v728 = 728\n    val v729 = 729\n    val v730 = 730\n    val v731 = 731\n    val v732 = 732\n    val v733 = 733\n    val v734 = 734\n    val v735 = 735\n    val v736 = 736\n    val v737 = 737\n    val v738 = 738\n    val v739 = 739\n    val v740 = 740\n    val v741 = 741\n    val v742 = 742\n    val v743 = 743\n    val v744 = 744\n    val v745 = 745\n    val v746 = 746\n    val v747 = 747\n    val v748 = 748\n    val v749 = 749\n    val v750 = 750\n    val v751 = 751\n    val v752 = 752\n    val v753 = 753\n    val v754 = 754\n    val v755 = 755\n    val v756 = 756\n    val v757 = 757\n    val v758 = 758\n    val v759 = 759\n    val v760 = 760\n    val v761 = 761\n    val v762 = 762\n    val v763 = 763\n    val v764 = 764\n    val v765 = 765\n    val v766 = 766\n    val v767 = 767\n    val v768 = 768\n    val v769 = 769\n    val v770 = 770\n    val v771 = 771\n    val v772 = 772\n    val v773 = 773\n    val v774 = 774\n    val v775 = 775\n    val v776 = 776\n    val v777 = 777\n    val v778 = 778\n    val v779 = 779\n    val v780 = 780\n    val v781 = 781\n    val v782 = 782\n    val v783 = 783\n    val v784 = 784\n    val v785 = 785\n    val v786 = 786\n    val v787 = 787\n    val v788 = 788\n    val v789 = 789\n    val v790 = 790\n    val v791 = 791\n    val v792 = 792\n    val v793 = 793\n    val v794 = 794\n    val v795 = 795\n    val v796 = 796\n    val v797 = 797\n    val v798 = 798\n    val v799 = 799\n    val v800 = 800\n    val v801 = 801\n    val v802 = 802\n    val v803 = 803\n    val v804 = 804\n    val v805 = 805\n    val v806 = 806\n    val v807 = 807\n    val v808 = 808\n    val v809 = 809\n    val v810 = 810\n    val v811 = 811\n    val v812 = 812\n    val v813 = 813\n    val v814 = 814\n    val v815 = 815\n    val v816 = 816\n    val v817 = 817\n    val v818 = 818\n    val v819 = 819\n    val v820 = 820\n    val v821 = 821\n    val v822 = 822\n    val v823 = 823\n    val v824 = 824\n    val v825 = 825\n    val v826 = 826\n    val v827 = 827\n    val v828 = 828\n    val v829 = 829\n    val v830 = 830\n    val v831 = 831\n    val v832 = 832\n    val v833 = 833\n    val v834 = 834\n    val v835 = 835\n    val v836 = 836\n    val v837 = 837\n    val v838 = 838\n    val v839 = 839\n    val v840 = 840\n    val v841 = 841\n    val v842 = 842\n    val v843 = 843\n    val v844 = 844\n    val v845 = 845\n    val v846 = 846\n    val v847 = 847\n    val v848 = 848\n    val v849 = 849\n    val v850 = 850\n    val v851 = 851\n    val v852 = 852\n    val v853 = 853\n    val v854 = 854\n    val v855 = 855\n    val v856 = 856\n    val v857 = 857\n    val v858 = 858\n    val v859 = 859\n    val v860 = 860\n    val v861 = 861\n    val v862 = 862\n    val v863 = 863\n    val v864 = 864\n    val v865 = 865\n    val v866 = 866\n    val v867 = 867\n    val v868 = 868\n    val v869 = 869\n    val v870 = 870\n    val v871 = 871\n    val v872 = 872\n    val v873 = 873\n    val v874 = 874\n    val v875 = 875\n    val v876 = 876\n    val v877 = 877\n    val v878 = 878\n    val v879 = 879\n    val v880 = 880\n    val v881 = 881\n    val v882 = 882\n    val v883 = 883\n    val v884 = 884\n    val v885 = 885\n    val v886 = 886\n    val v887 = 887\n    val v888 = 888\n    val v889 = 889\n    val v890 = 890\n    val v891 = 891\n    val v892 = 892\n    val v893 = 893\n    val v894 = 894\n    val v895 = 895\n    val v896 = 896\n    val v897 = 897\n    val v898 = 898\n    val v899 = 899\n    val v900 = 900\n    val v901 = 901\n    val v902 = 902\n    val v903 = 903\n    val v904 = 904\n    val v905 = 905\n    val v906 = 906\n    val v907 = 907\n    val v908 = 908\n    val v909 = 909\n    val v910 = 910\n    val v911 = 911\n    val v912 = 912\n    val v913 = 913\n    val v914 = 914\n    val v915 = 915\n    val v916 = 916\n    val v917 = 917\n    val v918 = 918\n    val v919 = 919\n    val v920 = 920\n    val v921 = 921\n    val v922 = 922\n    val v923 = 923\n    val v924 = 924\n    val v925 = 925\n    val v926 = 926\n    val v927 = 927\n    val v928 = 928\n    val v929 = 929\n    val v930 = 930\n    val v931 = 931\n    val v932 = 932\n    val v933 = 933\n    val v934 = 934\n    val v935 = 935\n    val v936 = 936\n    val v937 = 937\n    val v938 = 938\n    val v939 = 939\n    val v940 = 940\n    val v941 = 941\n    val v942 = 942\n    val v943 = 943\n    val v944 = 944\n    val v945 = 945\n    val v946 = 946\n    val v947 = 947\n    val v948 = 948\n    val v949 = 949\n    val v950 = 950\n    val v951 = 951\n    val v952 = 952\n    val v953 = 953\n    val v954 = 954\n    val v955 = 955\n    val v956 = 956\n    val v957 = 957\n    val v958 = 958\n    val v959 = 959\n    val v960 = 960\n    val v961 = 961\n    val v962 = 962\n    val v963 = 963\n    val v964 = 964\n    val v965 = 965\n    val v966 = 966\n    val v967 = 967\n    val v968 = 968\n    val v969 = 969\n    val v970 = 970\n    val v971 = 971\n    val v972 = 972\n    val v973 = 973\n    val v974 = 974\n    val v975 = 975\n    val v976 = 976\n    val v977 = 977\n    val v978 = 978\n    val v979 = 979\n    val v980 = 980\n    val v981 = 981\n    val v982 = 982\n    val v983 = 983\n    val v984 = 984\n    val v985 = 985\n    val v986 = 986\n    val v987 = 987\n    val v988 = 988\n    val v989 = 989\n    val v990 = 990\n    val v991 = 991\n    val v992 = 992\n    val v993 = 993\n    val v994 = 994\n    val v995 = 995\n    val v996 = 996\n    val v997 = 997\n    val v998 = 998\n    val v999 = 999\n    val v1000 = 1000\n    val v1001 = 1001\n    val v1002 = 1002\n    val v1003 = 1003\n    val v1004 = 1004\n    val v1005 = 1005\n    val v1006 = 1006\n    val v1007 = 1007\n    val v1008 = 1008\n    val v1009 = 1009\n    val v1010 = 1010\n    val v1011 = 1011\n    val v1012 = 1012\n    val v1013 = 1013\n    val v1014 = 1014\n    val v1015 = 1015\n    val v1016 = 1016\n    val v1017 = 1017\n    val v1018 = 1018\n    val v1019 = 1019\n    val v1020 = 1020\n    val v1021 = 1021\n    val v1022 = 1022\n    val v1023 = 1023\n    val v1024 = 1024\n    val v1025 = 1025\n    val v1026 = 1026\n    val v1027 = 1027\n    val v1028 = 1028\n    val v1029 = 1029\n    val v1030 = 1030\n    val v1031 = 1031\n    val v1032 = 1032\n    val v1033 = 1033\n    val v1034 = 1034\n    val v1035 = 1035\n    val v1036 = 1036\n    val v1037 = 1037\n    val v1038 = 1038\n    val v1039 = 1039\n    val v1040 = 1040\n    val v1041 = 1041\n    val v1042 = 1042\n    val v1043 = 1043\n    val v1044 = 1044\n    val v1045 = 1045\n    val v1046 = 1046\n    val v1047 = 1047\n    val v1048 = 1048\n    val v1049 = 1049\n    val v1050 = 1050\n    val v1051 = 1051\n    val v1052 = 1052\n    val v1053 = 1053\n    val v1054 = 1054\n    val v1055 = 1055\n    val v1056 = 1056\n    val v1057 = 1057\n    val v1058 = 1058\n    val v1059 = 1059\n    val v1060 = 1060\n    val v1061 = 1061\n    val v1062 = 1062\n    val v1063 = 1063\n    val v1064 = 1064\n    val v1065 = 1065\n    val v1066 = 1066\n    val v1067 = 1067\n    val v1068 = 1068\n    val v1069 = 1069\n    val v1070 = 1070\n    val v1071 = 1071\n    val v1072 = 1072\n    val v1073 = 1073\n    val v1074 = 1074\n    val v1075 = 1075\n    val v1076 = 1076\n    val v1077 = 1077\n    val v1078 = 1078\n    val v1079 = 1079\n    val v1080 = 1080\n    val v1081 = 1081\n    val v1082 = 1082\n    val v1083 = 1083\n    val v1084 = 1084\n    val v1085 = 1085\n    val v1086 = 1086\n    val v1087 = 1087\n    val v1088 = 1088\n    val v1089 = 1089\n    val v1090 = 1090\n    val v1091 = 1091\n    val v1092 = 1092\n    val v1093 = 1093\n    val v1094 = 1094\n    val v1095 = 1095\n    val v1096 = 1096\n    val v1097 = 1097\n    val v1098 = 1098\n    val v1099 = 1099\n    val v1100 = 1100\n    val v1101 = 1101\n    val v1102 = 1102\n    val v1103 = 1103\n    val v1104 = 1104\n    val v1105 = 1105\n    val v1106 = 1106\n    val v1107 = 1107\n    val v1108 = 1108\n    val v1109 = 1109\n    val v1110 = 1110\n    val v1111 = 1111\n    val v1112 = 1112\n    val v1113 = 1113\n    val v1114 = 1114\n    val v1115 = 1115\n    val v1116 = 1116\n    val v1117 = 1117\n    val v1118 = 1118\n    val v1119 = 1119\n    val v1120 = 1120\n    val v1121 = 1121\n    val v1122 = 1122\n    val v1123 = 1123\n    val v1124 = 1124\n    val v1125 = 1125\n    val v1126 = 1126\n    val v1127 = 1127\n    val v1128 = 1128\n    val v1129 = 1129\n    val v1130 = 1130\n    val v1131 = 1131\n    val v1132 = 1132\n    val v1133 = 1133\n    val v1134 = 1134\n    val v1135 = 1135\n    val v1136 = 1136\n    val v1137 = 1137\n    val v1138 = 1138\n    val v1139 = 1139\n    val v1140 = 1140\n    val v1141 = 1141\n    val v1142 = 1142\n    val v1143 = 1143\n    val v1144 = 1144\n    val v1145 = 1145\n    val v1146 = 1146\n    val v1147 = 1147\n    val v1148 = 1148\n    val v1149 = 1149\n    val v1150 = 1150\n    val v1151 = 1151\n    val v1152 = 1152\n    val v1153 = 1153\n    val v1154 = 1154\n    val v1155 = 1155\n    val v1156 = 1156\n    val v1157 = 1157\n    val v1158 = 1158\n    val v1159 = 1159\n    val v1160 = 1160\n    val v1161 = 1161\n    val v1162 = 1162\n    val v1163 = 1163\n    val v1164 = 1164\n    val v1165 = 1165\n    val v1166 = 1166\n    val v1167 = 1167\n    val v1168 = 1168\n    val v1169 = 1169\n    val v1170 = 1170\n    val v1171 = 1171\n    val v1172 = 1172\n    val v1173 = 1173\n    val v1174 = 1174\n    val v1175 = 1175\n    val v1176 = 1176\n    val v1177 = 1177\n    val v1178 = 1178\n    val v1179 = 1179\n    val v1180 = 1180\n    val v1181 = 1181\n    val v1182 = 1182\n    val v1183 = 1183\n    val v1184 = 1184\n    val v1185 = 1185\n    val v1186 = 1186\n    val v1187 = 1187\n    val v1188 = 1188\n    val v1189 = 1189\n    val v1190 = 1190\n    val v1191 = 1191\n    val v1192 = 1192\n    val v1193 = 1193\n    val v1194 = 1194\n    val v1195 = 1195\n    val v1196 = 1196\n    val v1197 = 1197\n    val v1198 = 1198\n    val v1199 = 1199\n    val v1200 = 1200\n    val v1201 = 1201\n    val v1202 = 1202\n    val v1203 = 1203\n    val v1204 = 1204\n    val v1205 = 1205\n    val v1206 = 1206\n    val v1207 = 1207\n    val v1208 = 1208\n    val v1209 = 1209\n    val v1210 = 1210\n    val v1211 = 1211\n    val v1212 = 1212\n    val v1213 = 1213\n    val v1214 = 1214\n    val v1215 = 1215\n    val v1216 = 1216\n    val v1217 = 1217\n    val v1218 = 1218\n    val v1219 = 1219\n    val v1220 = 1220\n    val v1221 = 1221\n    val v1222 = 1222\n    val v1223 = 1223\n    val v1224 = 1224\n    val v1225 = 1225\n    val v1226 = 1226\n    val v1227 = 1227\n    val v1228 = 1228\n    val v1229 = 1229\n    val v1230 = 1230\n    val v1231 = 1231\n    val v1232 = 1232\n    val v1233 = 1233\n    val v1234 = 1234\n    val v1235 = 1235\n    val v1236 = 1236\n    val v1237 = 1237\n    val v1238 = 1238\n    val v1239 = 1239\n    val v1240 = 1240\n    val v1241 = 1241\n    val v1242 = 1242\n    val v1243 = 1243\n    val v1244 = 1244\n    val v1245 = 1245\n    val v1246 = 1246\n    val v1247 = 1247\n    val v1248 = 1248\n    val v1249 = 1249\n    val v1250 = 1250\n    val v1251 = 1251\n    val v1252 = 1252\n    val v1253 = 1253\n    val v1254 = 1254\n    val v1255 = 1255\n    val v1256 = 1256\n    val v1257 = 1257\n    val v1258 = 1258\n    val v1259 = 1259\n    val v1260 = 1260\n    val v1261 = 1261\n    val v1262 = 1262\n    val v1263 = 1263\n    val v1264 = 1264\n    val v1265 = 1265\n    val v1266 = 1266\n    val v1267 = 1267\n    val v1268 = 1268\n    val v1269 = 1269\n    val v1270 = 1270\n    val v1271 = 1271\n    val v1272 = 1272\n    val v1273 = 1273\n    val v1274 = 1274\n    val v1275 = 1275\n    val v1276 = 1276\n    val v1277 = 1277\n    val v1278 = 1278\n    val v1279 = 1279\n    val v1280 = 1280\n    val v1281 = 1281\n    val v1282 = 1282\n    val v1283 = 1283\n    val v1284 = 1284\n    val v1285 = 1285\n    val v1286 = 1286\n    val v1287 = 1287\n    val v1288 = 1288\n    val v1289 = 1289\n    val v1290 = 1290\n    val v1291 = 1291\n    val v1292 = 1292\n    val v1293 = 1293\n    val v1294 = 1294\n    val v1295 = 1295\n    val v1296 = 1296\n    val v1297 = 1297\n    val v1298 = 1298\n    val v1299 = 1299\n    val v1300 = 1300\n    val v1301 = 1301\n    val v1302 = 1302\n    val v1303 = 1303\n    val v1304 = 1304\n    val v1305 = 1305\n    val v1306 = 1306\n    val v1307 = 1307\n    val v1308 = 1308\n    val v1309 = 1309\n    val v1310 = 1310\n    val v1311 = 1311\n    val v1312 = 1312\n    val v1313 = 1313\n    val v1314 = 1314\n    val v1315 = 1315\n    val v1316 = 1316\n    val v1317 = 1317\n    val v1318 = 1318\n    val v1319 = 1319\n    val v1320 = 1320\n    val v1321 = 1321\n    val v1322 = 1322\n    val v1323 = 1323\n    val v1324 = 1324\n    val v1325 = 1325\n    val v1326 = 1326\n    val v1327 = 1327\n    val v1328 = 1328\n    val v1329 = 1329\n    val v1330 = 1330\n    val v1331 = 1331\n    val v1332 = 1332\n    val v1333 = 1333\n    val v1334 = 1334\n    val v1335 = 1335\n    val v1336 = 1336\n    val v1337 = 1337\n    val v1338 = 1338\n    val v1339 = 1339\n    val v1340 = 1340\n    val v1341 = 1341\n    val v1342 = 1342\n    val v1343 = 1343\n    val v1344 = 1344\n    val v1345 = 1345\n    val v1346 = 1346\n    val v1347 = 1347\n    val v1348 = 1348\n    val v1349 = 1349\n    val v1350 = 1350\n    val v1351 = 1351\n    val v1352 = 1352\n    val v1353 = 1353\n    val v1354 = 1354\n    val v1355 = 1355\n    val v1356 = 1356\n    val v1357 = 1357\n    val v1358 = 1358\n    val v1359 = 1359\n    val v1360 = 1360\n    val v1361 = 1361\n    val v1362 = 1362\n    val v1363 = 1363\n    val v1364 = 1364\n    val v1365 = 1365\n    val v1366 = 1366\n    val v1367 = 1367\n    val v1368 = 1368\n    val v1369 = 1369\n    val v1370 = 1370\n    val v1371 = 1371\n    val v1372 = 1372\n    val v1373 = 1373\n    val v1374 = 1374\n    val v1375 = 1375\n    val v1376 = 1376\n    val v1377 = 1377\n    val v1378 = 1378\n    val v1379 = 1379\n    val v1380 = 1380\n    val v1381 = 1381\n    val v1382 = 1382\n    val v1383 = 1383\n    val v1384 = 1384\n    val v1385 = 1385\n    val v1386 = 1386\n    val v1387 = 1387\n    val v1388 = 1388\n    val v1389 = 1389\n    val v1390 = 1390\n    val v1391 = 1391\n    val v1392 = 1392\n    val v1393 = 1393\n    val v1394 = 1394\n    val v1395 = 1395\n    val v1396 = 1396\n    val v1397 = 1397\n    val v1398 = 1398\n    val v1399 = 1399\n    val v1400 = 1400\n    val v1401 = 1401\n    val v1402 = 1402\n    val v1403 = 1403\n    val v1404 = 1404\n    val v1405 = 1405\n    val v1406 = 1406\n    val v1407 = 1407\n    val v1408 = 1408\n    val v1409 = 1409\n    val v1410 = 1410\n    val v1411 = 1411\n    val v1412 = 1412\n    val v1413 = 1413\n    val v1414 = 1414\n    val v1415 = 1415\n    val v1416 = 1416\n    val v1417 = 1417\n    val v1418 = 1418\n    val v1419 = 1419\n    val v1420 = 1420\n    val v1421 = 1421\n    val v1422 = 1422\n    val v1423 = 1423\n    val v1424 = 1424\n    val v1425 = 1425\n    val v1426 = 1426\n    val v1427 = 1427\n    val v1428 = 1428\n    val v1429 = 1429\n    val v1430 = 1430\n    val v1431 = 1431\n    val v1432 = 1432\n    val v1433 = 1433\n    val v1434 = 1434\n    val v1435 = 1435\n    val v1436 = 1436\n    val v1437 = 1437\n    val v1438 = 1438\n    val v1439 = 1439\n    val v1440 = 1440\n    val v1441 = 1441\n    val v1442 = 1442\n    val v1443 = 1443\n    val v1444 = 1444\n    val v1445 = 1445\n    val v1446 = 1446\n    val v1447 = 1447\n    val v1448 = 1448\n    val v1449 = 1449\n    val v1450 = 1450\n    val v1451 = 1451\n    val v1452 = 1452\n    val v1453 = 1453\n    val v1454 = 1454\n    val v1455 = 1455\n    val v1456 = 1456\n    val v1457 = 1457\n    val v1458 = 1458\n    val v1459 = 1459\n    val v1460 = 1460\n    val v1461 = 1461\n    val v1462 = 1462\n    val v1463 = 1463\n    val v1464 = 1464\n    val v1465 = 1465\n    val v1466 = 1466\n    val v1467 = 1467\n    val v1468 = 1468\n    val v1469 = 1469\n    val v1470 = 1470\n    val v1471 = 1471\n    val v1472 = 1472\n    val v1473 = 1473\n    val v1474 = 1474\n    val v1475 = 1475\n    val v1476 = 1476\n    val v1477 = 1477\n    val v1478 = 1478\n    val v1479 = 1479\n    val v1480 = 1480\n    val v1481 = 1481\n    val v1482 = 1482\n    val v1483 = 1483\n    val v1484 = 1484\n    val v1485 = 1485\n    val v1486 = 1486\n    val v1487 = 1487\n    val v1488 = 1488\n    val v1489 = 1489\n    val v1490 = 1490\n    val v1491 = 1491\n    val v1492 = 1492\n    val v1493 = 1493\n    val v1494 = 1494\n    val v1495 = 1495\n    val v1496 = 1496\n    val v1497 = 1497\n    val v1498 = 1498\n    val v1499 = 1499\n    return v0\n}\n".as_bytes()),
                ("src/main/kotlin/app/SiblingErr.kt", "package app\nfun cleanPeer(): Int = 1\nfun broken(x: Int {\n    return x\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/CapBig.kt::<module>#module", rel_path: "src/main/kotlin/app/CapBig.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/CapBig.kt::bigCap#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/CapBig.kt", container: None, name: "bigCap", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
                ExpSym { key: "src/main/kotlin/app/SiblingErr.kt::<module>#module", rel_path: "src/main/kotlin/app/SiblingErr.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/SiblingErr.kt::cleanPeer#function#4346a6c95410169c", rel_path: "src/main/kotlin/app/SiblingErr.kt", container: None, name: "cleanPeer", kind: "function", identity_kind: "Symbol", full_sig: Some("params:()"), sig_hash: Some("4346a6c95410169c") },
                ExpSym { key: "src/main/kotlin/app/VariantA.kt::<module>#module", rel_path: "src/main/kotlin/app/VariantA.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/VariantA.kt::compute#function#ae627f7294681b60", rel_path: "src/main/kotlin/app/VariantA.kt", container: None, name: "compute", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
                ExpSym { key: "src/main/kotlin/app/VariantB.kt::<module>#module", rel_path: "src/main/kotlin/app/VariantB.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/VariantB.kt::compute#function#ae627f7294681b60", rel_path: "src/main/kotlin/app/VariantB.kt", container: None, name: "compute", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Int)"), sig_hash: Some("ae627f7294681b60") },
            ],
            &[
            ],
            &[
            ],
            &[
            ],
            &[],
            &[],
            &["src/main/kotlin/app/CapBig.kt", "src/main/kotlin/app/SiblingErr.kt", "src/main/kotlin/app/VariantA.kt", "src/main/kotlin/app/VariantB.kt"],
            &[("src/main/kotlin/app/CapBig.kt", "ok"), ("src/main/kotlin/app/SiblingErr.kt", "partial_error"), ("src/main/kotlin/app/VariantA.kt", "ok"), ("src/main/kotlin/app/VariantB.kt", "ok")],
            &mut failures,
        );
        // KT-C12a: Clean positive: non-final Base parameter passing P1-P4 resolves process(Base) + I1 Sub->Base
        check_fixture(
            "KT-C12a",
            &[
                ("src/main/kotlin/app/Sc.kt", "package app\nopen class Base\nclass Sub : Base()\nfun process(x: Base) {}\nfun process(x: Sub) {}\nfun verifyShape(x: Base) {}\nfun run(x: Base) {\n    process(x)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/Sc.kt::Base#class", rel_path: "src/main/kotlin/app/Sc.kt", container: None, name: "Base", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Sc.kt::Sub#class", rel_path: "src/main/kotlin/app/Sc.kt", container: None, name: "Sub", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Sc.kt::<module>#module", rel_path: "src/main/kotlin/app/Sc.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/Sc.kt::process#function#c1655d7135d2b30b", rel_path: "src/main/kotlin/app/Sc.kt", container: None, name: "process", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Base)"), sig_hash: Some("c1655d7135d2b30b") },
                ExpSym { key: "src/main/kotlin/app/Sc.kt::process#function#f5d909583f2ac733", rel_path: "src/main/kotlin/app/Sc.kt", container: None, name: "process", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Sub)"), sig_hash: Some("f5d909583f2ac733") },
                ExpSym { key: "src/main/kotlin/app/Sc.kt::run#function#c1655d7135d2b30b", rel_path: "src/main/kotlin/app/Sc.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Base)"), sig_hash: Some("c1655d7135d2b30b") },
                ExpSym { key: "src/main/kotlin/app/Sc.kt::verifyShape#function#c1655d7135d2b30b", rel_path: "src/main/kotlin/app/Sc.kt", container: None, name: "verifyShape", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Base)"), sig_hash: Some("c1655d7135d2b30b") },
            ],
            &[
                ExpEdge { src: "src/main/kotlin/app/Sc.kt::Sub#class", dst: "src/main/kotlin/app/Sc.kt::Base#class", rel: "Inherits", conf: "Extracted", provenance: EdgeProvenanceKind::ExplicitClassBase, site_file: "src/main/kotlin/app/Sc.kt", line: 3 },
                ExpEdge { src: "src/main/kotlin/app/Sc.kt::run#function#c1655d7135d2b30b", dst: "src/main/kotlin/app/Sc.kt::process#function#c1655d7135d2b30b", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/app/Sc.kt", line: 8 },
            ],
            &[
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/Sc.kt::run#function#c1655d7135d2b30b", dst: "src/main/kotlin/app/Sc.kt::process#function#f5d909583f2ac733", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/Sc.kt"],
            &[("src/main/kotlin/app/Sc.kt", "ok")],
            &mut failures,
        );
        // KT-C12b: Direct smart cast if (x is Sub) { process(x) } fails P2/P3 -> 0 process edges + I1 Sub->Base
        check_fixture(
            "KT-C12b",
            &[
                ("src/main/kotlin/app/ScDirect.kt", "package app\nopen class Base\nclass Sub : Base()\nfun process(x: Base) {}\nfun process(x: Sub) {}\nfun verifyShape(x: Base) {}\nfun run(x: Base) {\n    if (x is Sub) {\n        process(x)\n    }\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/ScDirect.kt::Base#class", rel_path: "src/main/kotlin/app/ScDirect.kt", container: None, name: "Base", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/ScDirect.kt::Sub#class", rel_path: "src/main/kotlin/app/ScDirect.kt", container: None, name: "Sub", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/ScDirect.kt::<module>#module", rel_path: "src/main/kotlin/app/ScDirect.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/ScDirect.kt::process#function#c1655d7135d2b30b", rel_path: "src/main/kotlin/app/ScDirect.kt", container: None, name: "process", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Base)"), sig_hash: Some("c1655d7135d2b30b") },
                ExpSym { key: "src/main/kotlin/app/ScDirect.kt::process#function#f5d909583f2ac733", rel_path: "src/main/kotlin/app/ScDirect.kt", container: None, name: "process", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Sub)"), sig_hash: Some("f5d909583f2ac733") },
                ExpSym { key: "src/main/kotlin/app/ScDirect.kt::run#function#c1655d7135d2b30b", rel_path: "src/main/kotlin/app/ScDirect.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Base)"), sig_hash: Some("c1655d7135d2b30b") },
                ExpSym { key: "src/main/kotlin/app/ScDirect.kt::verifyShape#function#c1655d7135d2b30b", rel_path: "src/main/kotlin/app/ScDirect.kt", container: None, name: "verifyShape", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Base)"), sig_hash: Some("c1655d7135d2b30b") },
            ],
            &[
                ExpEdge { src: "src/main/kotlin/app/ScDirect.kt::Sub#class", dst: "src/main/kotlin/app/ScDirect.kt::Base#class", rel: "Inherits", conf: "Extracted", provenance: EdgeProvenanceKind::ExplicitClassBase, site_file: "src/main/kotlin/app/ScDirect.kt", line: 3 },
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/ScDirect.kt", enclosing_symbol: Some("src/main/kotlin/app/ScDirect.kt::run#function#c1655d7135d2b30b"), line: 9, kind: "Call", raw_target: "process", reason: "UnsupportedBuildConfig", detail: Some("kotlin_smart_cast_eligibility_unproven"), candidates: &[] },
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/ScDirect.kt::run#function#c1655d7135d2b30b", dst: "src/main/kotlin/app/ScDirect.kt::process#function#c1655d7135d2b30b", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/ScDirect.kt"],
            &[("src/main/kotlin/app/ScDirect.kt", "ok")],
            &mut failures,
        );
        // KT-C12c: Alias-mediated smart cast fails P2/P3 -> 0 process edges + I1 Sub->Base
        check_fixture(
            "KT-C12c",
            &[
                ("src/main/kotlin/app/ScAlias.kt", "package app\nopen class Base\nclass Sub : Base()\nfun process(x: Base) {}\nfun process(x: Sub) {}\nfun verifyShape(x: Base) {}\nfun run(x: Base) {\n    val alias = x\n    if (alias is Sub) {\n        process(x)\n    }\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/ScAlias.kt::Base#class", rel_path: "src/main/kotlin/app/ScAlias.kt", container: None, name: "Base", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/ScAlias.kt::Sub#class", rel_path: "src/main/kotlin/app/ScAlias.kt", container: None, name: "Sub", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/ScAlias.kt::<module>#module", rel_path: "src/main/kotlin/app/ScAlias.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/ScAlias.kt::process#function#c1655d7135d2b30b", rel_path: "src/main/kotlin/app/ScAlias.kt", container: None, name: "process", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Base)"), sig_hash: Some("c1655d7135d2b30b") },
                ExpSym { key: "src/main/kotlin/app/ScAlias.kt::process#function#f5d909583f2ac733", rel_path: "src/main/kotlin/app/ScAlias.kt", container: None, name: "process", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Sub)"), sig_hash: Some("f5d909583f2ac733") },
                ExpSym { key: "src/main/kotlin/app/ScAlias.kt::run#function#c1655d7135d2b30b", rel_path: "src/main/kotlin/app/ScAlias.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Base)"), sig_hash: Some("c1655d7135d2b30b") },
                ExpSym { key: "src/main/kotlin/app/ScAlias.kt::verifyShape#function#c1655d7135d2b30b", rel_path: "src/main/kotlin/app/ScAlias.kt", container: None, name: "verifyShape", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Base)"), sig_hash: Some("c1655d7135d2b30b") },
            ],
            &[
                ExpEdge { src: "src/main/kotlin/app/ScAlias.kt::Sub#class", dst: "src/main/kotlin/app/ScAlias.kt::Base#class", rel: "Inherits", conf: "Extracted", provenance: EdgeProvenanceKind::ExplicitClassBase, site_file: "src/main/kotlin/app/ScAlias.kt", line: 3 },
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/ScAlias.kt", enclosing_symbol: Some("src/main/kotlin/app/ScAlias.kt::run#function#c1655d7135d2b30b"), line: 10, kind: "Call", raw_target: "process", reason: "UnsupportedBuildConfig", detail: Some("kotlin_smart_cast_eligibility_unproven"), candidates: &[] },
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/ScAlias.kt::run#function#c1655d7135d2b30b", dst: "src/main/kotlin/app/ScAlias.kt::process#function#c1655d7135d2b30b", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/ScAlias.kt"],
            &[("src/main/kotlin/app/ScAlias.kt", "ok")],
            &mut failures,
        );
        // KT-C12d: Unknown preceding contract verifyShape(x); process(x) fails P3 -> 0 edges to process(Base) + I1 Sub->Base
        check_fixture(
            "KT-C12d",
            &[
                ("src/main/kotlin/app/ScContract.kt", "package app\nopen class Base\nclass Sub : Base()\nfun process(x: Base) {}\nfun process(x: Sub) {}\nfun verifyShape(x: Base) {}\nfun run(x: Base) {\n    verifyShape(x)\n    process(x)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/ScContract.kt::Base#class", rel_path: "src/main/kotlin/app/ScContract.kt", container: None, name: "Base", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/ScContract.kt::Sub#class", rel_path: "src/main/kotlin/app/ScContract.kt", container: None, name: "Sub", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/ScContract.kt::<module>#module", rel_path: "src/main/kotlin/app/ScContract.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/ScContract.kt::process#function#c1655d7135d2b30b", rel_path: "src/main/kotlin/app/ScContract.kt", container: None, name: "process", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Base)"), sig_hash: Some("c1655d7135d2b30b") },
                ExpSym { key: "src/main/kotlin/app/ScContract.kt::process#function#f5d909583f2ac733", rel_path: "src/main/kotlin/app/ScContract.kt", container: None, name: "process", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Sub)"), sig_hash: Some("f5d909583f2ac733") },
                ExpSym { key: "src/main/kotlin/app/ScContract.kt::run#function#c1655d7135d2b30b", rel_path: "src/main/kotlin/app/ScContract.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Base)"), sig_hash: Some("c1655d7135d2b30b") },
                ExpSym { key: "src/main/kotlin/app/ScContract.kt::verifyShape#function#c1655d7135d2b30b", rel_path: "src/main/kotlin/app/ScContract.kt", container: None, name: "verifyShape", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Base)"), sig_hash: Some("c1655d7135d2b30b") },
            ],
            &[
                ExpEdge { src: "src/main/kotlin/app/ScContract.kt::Sub#class", dst: "src/main/kotlin/app/ScContract.kt::Base#class", rel: "Inherits", conf: "Extracted", provenance: EdgeProvenanceKind::ExplicitClassBase, site_file: "src/main/kotlin/app/ScContract.kt", line: 3 },
                ExpEdge { src: "src/main/kotlin/app/ScContract.kt::run#function#c1655d7135d2b30b", dst: "src/main/kotlin/app/ScContract.kt::verifyShape#function#c1655d7135d2b30b", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/app/ScContract.kt", line: 8 },
            ],
            &[
                ExpUnres { file: "src/main/kotlin/app/ScContract.kt", enclosing_symbol: Some("src/main/kotlin/app/ScContract.kt::run#function#c1655d7135d2b30b"), line: 9, kind: "Call", raw_target: "process", reason: "UnsupportedBuildConfig", detail: Some("kotlin_smart_cast_eligibility_unproven"), candidates: &[] },
            ],
            &[
                ProhibEdge { src: "src/main/kotlin/app/ScContract.kt::run#function#c1655d7135d2b30b", dst: "src/main/kotlin/app/ScContract.kt::process#function#c1655d7135d2b30b", rel: "Calls", site_line: None },
            ],
            &[],
            &[],
            &["src/main/kotlin/app/ScContract.kt"],
            &[("src/main/kotlin/app/ScContract.kt", "ok")],
            &mut failures,
        );
        // KT-C12e: Restoration to KT-C12a positive when guard/alias/contract removed + I1 Sub->Base
        check_fixture(
            "KT-C12e",
            &[
                ("src/main/kotlin/app/ScRestore.kt", "package app\nopen class Base\nclass Sub : Base()\nfun process(x: Base) {}\nfun process(x: Sub) {}\nfun verifyShape(x: Base) {}\nfun run(x: Base) {\n    process(x)\n}\n".as_bytes()),
            ],
            &[],
            &[],
            &[
                ExpSym { key: "src/main/kotlin/app/ScRestore.kt::Base#class", rel_path: "src/main/kotlin/app/ScRestore.kt", container: None, name: "Base", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/ScRestore.kt::Sub#class", rel_path: "src/main/kotlin/app/ScRestore.kt", container: None, name: "Sub", kind: "class", identity_kind: "Symbol", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/ScRestore.kt::<module>#module", rel_path: "src/main/kotlin/app/ScRestore.kt", container: None, name: "<module>", kind: "module", identity_kind: "Module", full_sig: None, sig_hash: None },
                ExpSym { key: "src/main/kotlin/app/ScRestore.kt::process#function#c1655d7135d2b30b", rel_path: "src/main/kotlin/app/ScRestore.kt", container: None, name: "process", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Base)"), sig_hash: Some("c1655d7135d2b30b") },
                ExpSym { key: "src/main/kotlin/app/ScRestore.kt::process#function#f5d909583f2ac733", rel_path: "src/main/kotlin/app/ScRestore.kt", container: None, name: "process", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Sub)"), sig_hash: Some("f5d909583f2ac733") },
                ExpSym { key: "src/main/kotlin/app/ScRestore.kt::run#function#c1655d7135d2b30b", rel_path: "src/main/kotlin/app/ScRestore.kt", container: None, name: "run", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Base)"), sig_hash: Some("c1655d7135d2b30b") },
                ExpSym { key: "src/main/kotlin/app/ScRestore.kt::verifyShape#function#c1655d7135d2b30b", rel_path: "src/main/kotlin/app/ScRestore.kt", container: None, name: "verifyShape", kind: "function", identity_kind: "Symbol", full_sig: Some("params:(Base)"), sig_hash: Some("c1655d7135d2b30b") },
            ],
            &[
                ExpEdge { src: "src/main/kotlin/app/ScRestore.kt::Sub#class", dst: "src/main/kotlin/app/ScRestore.kt::Base#class", rel: "Inherits", conf: "Extracted", provenance: EdgeProvenanceKind::ExplicitClassBase, site_file: "src/main/kotlin/app/ScRestore.kt", line: 3 },
                ExpEdge { src: "src/main/kotlin/app/ScRestore.kt::run#function#c1655d7135d2b30b", dst: "src/main/kotlin/app/ScRestore.kt::process#function#c1655d7135d2b30b", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/app/ScRestore.kt", line: 8 },
            ],
            &[
            ],
            &[
            ],
            &[],
            &[],
            &["src/main/kotlin/app/ScRestore.kt"],
            &[("src/main/kotlin/app/ScRestore.kt", "ok")],
            &mut failures,
        );
        assert!(failures.is_empty(), "KT-C 55 fixtures failed ({}):\n{}", failures.len(), failures.join("\n"));
    }

    #[test]
    fn p2c1_kotlin_scanner_targeted_and_negative_controls() {
        // KT-C01a filesystem scanner + build_full_from_dir + single parse + ast_v2 preserved on Unclassified
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("c01a");
            let mut disk = BTreeMap::new();
            disk.insert("src/main/kotlin/a/A.kt".to_string(), "package a\nfun ok() {}\n".as_bytes().to_vec());
            disk.insert("build/X.kt".to_string(), "package a\nprivate fun p() {}\nfun run() {\n    p()\n}\n".as_bytes().to_vec());
            write_disk_files(&ws, &disk);
            let kt_scan = ScanOptions { enabled_langs_mask: LANG_MASK_KOTLIN, ..ScanOptions::default() };
            let snap = scan_workspace_worktree_with_options(&ws, &ScanHooks::default(), kt_scan).unwrap();
            let keys: BTreeSet<&str> = snap.sources.keys().map(String::as_str).collect();
            assert_eq!(keys, BTreeSet::from(["build/X.kt", "src/main/kotlin/a/A.kt"]));
            assert!(snap.kotlin_inventory.rejected_kt_paths.is_empty());
            reset_kotlin_thread_parse_stats();
            let b = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
            assert_eq!(kotlin_thread_parse_stats().file_parse_calls, 2, "KT-C01a: single parse per admitted file");
            assert_eq!(b.graph().edges.len(), 0);
            assert!(b.graph().nodes.contains_key("build/X.kt::<module>#module"));
            assert!(b.graph().nodes["build/X.kt::p#function#4346a6c95410169c"].ast_v2_fp.as_ref().unwrap().starts_with("ast-v2:kotlin:1:1:"));
            assert!(b.graph().nodes["build/X.kt::run#function#4346a6c95410169c"].ast_v2_fp.as_ref().unwrap().starts_with("ast-v2:kotlin:1:1:"));
        }
        // KT-C01b filesystem scanner + BOM/NUL/InvalidUTF-8 rejection + .kts/.KT exclusion + build_full_from_dir
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("c01b");
            let mut disk = BTreeMap::new();
            disk.insert("src/main/kotlin/a/Bom.kt".to_string(), vec![0xef, 0xbb, 0xbf, 0x70, 0x61, 0x63, 0x6b, 0x61, 0x67, 0x65, 0x20, 0x61, 0x0a, 0x66, 0x75, 0x6e, 0x20, 0x62, 0x6f, 0x6d, 0x28, 0x29, 0x20, 0x7b, 0x7d, 0x0a]);
            disk.insert("src/main/kotlin/a/Nul.kt".to_string(), vec![0x70, 0x61, 0x63, 0x6b, 0x61, 0x67, 0x65, 0x20, 0x61, 0x0a, 0x66, 0x75, 0x6e, 0x20, 0x6e, 0x75, 0x6c, 0x28, 0x29, 0x20, 0x7b, 0x7d, 0x00, 0x0a]);
            disk.insert("src/main/kotlin/a/BadUtf8.kt".to_string(), vec![0x70, 0x61, 0x63, 0x6b, 0x61, 0x67, 0x65, 0x20, 0x61, 0x0a, 0x2f, 0x2f, 0x20, 0xff, 0xfe, 0x0a]);
            disk.insert("build.gradle.kts".to_string(), "plugins {}\n".as_bytes().to_vec());
            disk.insert("src/main/kotlin/a/Upper.KT".to_string(), "package a\nfun up() {}\n".as_bytes().to_vec());
            write_disk_files(&ws, &disk);
            let kt_scan = ScanOptions { enabled_langs_mask: LANG_MASK_KOTLIN, ..ScanOptions::default() };
            let snap = scan_workspace_worktree_with_options(&ws, &ScanHooks::default(), kt_scan).unwrap();
            assert!(snap.sources.is_empty(), "KT-C01b must admit 0 .kt files and exclude .kts/.KT");
            assert_eq!(snap.kotlin_inventory.rejected_kt_paths, BTreeSet::from(["src/main/kotlin/a/BadUtf8.kt".to_string(), "src/main/kotlin/a/Bom.kt".to_string(), "src/main/kotlin/a/Nul.kt".to_string()]));
            let b = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
            assert!(b.graph().nodes.is_empty());
            let (inv, known, has_part) = b.kotlin_inventory_state_for_test();
            assert!(known);
            assert!(!has_part);
            assert_eq!(inv.rejected_kt_paths, snap.kotlin_inventory.rejected_kt_paths);
        }
        // KT-C11b targeted assertions (header poisoned -> module_name == "" & ast_v2=None; SingleLine interface -> ast_v2=None)
        {
            let mut srcs = BTreeMap::new();
            srcs.insert("src/main/kotlin/app/BrokenHdr.kt".to_string(), "package foo..bar\nfun afterBroken(): Int = 1\n".as_bytes().to_vec());
            srcs.insert("src/main/kotlin/app/SingleLine.kt".to_string(), "package app\ninterface A { fun m() {} }\n".as_bytes().to_vec());
            let b = KotlinGraphBuilder::build_from_sources(&srcs);
            let g = b.graph();
            assert_eq!(g.files["src/main/kotlin/app/BrokenHdr.kt"].module_name, "");
            assert!(g.nodes["src/main/kotlin/app/BrokenHdr.kt::<module>#module"].ast_v2_fp.is_none());
            assert!(g.nodes["src/main/kotlin/app/SingleLine.kt::A#interface"].ast_v2_fp.is_none());
        }
        // KT-C11c targeted assertions using exact freeze fixture sources
        {
            let mut srcs = BTreeMap::new();
            srcs.insert("src/main/kotlin/app/VariantA.kt".to_string(), "package app\nfun compute(x: Int): Int {\n    return x\n}\n".as_bytes().to_vec());
            srcs.insert("src/main/kotlin/app/VariantB.kt".to_string(), "package app\n/* outer /* inner */ outer */\n/** kdoc */\n// line comment\nfun compute(x: Int): Int {\n    return x // trailing\n}\n".as_bytes().to_vec());
            srcs.insert("src/main/kotlin/app/CapBig.kt".to_string(), "package app\nfun bigCap(): Int {\n    val v0 = 0\n    val v1 = 1\n    val v2 = 2\n    val v3 = 3\n    val v4 = 4\n    val v5 = 5\n    val v6 = 6\n    val v7 = 7\n    val v8 = 8\n    val v9 = 9\n    val v10 = 10\n    val v11 = 11\n    val v12 = 12\n    val v13 = 13\n    val v14 = 14\n    val v15 = 15\n    val v16 = 16\n    val v17 = 17\n    val v18 = 18\n    val v19 = 19\n    val v20 = 20\n    val v21 = 21\n    val v22 = 22\n    val v23 = 23\n    val v24 = 24\n    val v25 = 25\n    val v26 = 26\n    val v27 = 27\n    val v28 = 28\n    val v29 = 29\n    val v30 = 30\n    val v31 = 31\n    val v32 = 32\n    val v33 = 33\n    val v34 = 34\n    val v35 = 35\n    val v36 = 36\n    val v37 = 37\n    val v38 = 38\n    val v39 = 39\n    val v40 = 40\n    val v41 = 41\n    val v42 = 42\n    val v43 = 43\n    val v44 = 44\n    val v45 = 45\n    val v46 = 46\n    val v47 = 47\n    val v48 = 48\n    val v49 = 49\n    val v50 = 50\n    val v51 = 51\n    val v52 = 52\n    val v53 = 53\n    val v54 = 54\n    val v55 = 55\n    val v56 = 56\n    val v57 = 57\n    val v58 = 58\n    val v59 = 59\n    val v60 = 60\n    val v61 = 61\n    val v62 = 62\n    val v63 = 63\n    val v64 = 64\n    val v65 = 65\n    val v66 = 66\n    val v67 = 67\n    val v68 = 68\n    val v69 = 69\n    val v70 = 70\n    val v71 = 71\n    val v72 = 72\n    val v73 = 73\n    val v74 = 74\n    val v75 = 75\n    val v76 = 76\n    val v77 = 77\n    val v78 = 78\n    val v79 = 79\n    val v80 = 80\n    val v81 = 81\n    val v82 = 82\n    val v83 = 83\n    val v84 = 84\n    val v85 = 85\n    val v86 = 86\n    val v87 = 87\n    val v88 = 88\n    val v89 = 89\n    val v90 = 90\n    val v91 = 91\n    val v92 = 92\n    val v93 = 93\n    val v94 = 94\n    val v95 = 95\n    val v96 = 96\n    val v97 = 97\n    val v98 = 98\n    val v99 = 99\n    val v100 = 100\n    val v101 = 101\n    val v102 = 102\n    val v103 = 103\n    val v104 = 104\n    val v105 = 105\n    val v106 = 106\n    val v107 = 107\n    val v108 = 108\n    val v109 = 109\n    val v110 = 110\n    val v111 = 111\n    val v112 = 112\n    val v113 = 113\n    val v114 = 114\n    val v115 = 115\n    val v116 = 116\n    val v117 = 117\n    val v118 = 118\n    val v119 = 119\n    val v120 = 120\n    val v121 = 121\n    val v122 = 122\n    val v123 = 123\n    val v124 = 124\n    val v125 = 125\n    val v126 = 126\n    val v127 = 127\n    val v128 = 128\n    val v129 = 129\n    val v130 = 130\n    val v131 = 131\n    val v132 = 132\n    val v133 = 133\n    val v134 = 134\n    val v135 = 135\n    val v136 = 136\n    val v137 = 137\n    val v138 = 138\n    val v139 = 139\n    val v140 = 140\n    val v141 = 141\n    val v142 = 142\n    val v143 = 143\n    val v144 = 144\n    val v145 = 145\n    val v146 = 146\n    val v147 = 147\n    val v148 = 148\n    val v149 = 149\n    val v150 = 150\n    val v151 = 151\n    val v152 = 152\n    val v153 = 153\n    val v154 = 154\n    val v155 = 155\n    val v156 = 156\n    val v157 = 157\n    val v158 = 158\n    val v159 = 159\n    val v160 = 160\n    val v161 = 161\n    val v162 = 162\n    val v163 = 163\n    val v164 = 164\n    val v165 = 165\n    val v166 = 166\n    val v167 = 167\n    val v168 = 168\n    val v169 = 169\n    val v170 = 170\n    val v171 = 171\n    val v172 = 172\n    val v173 = 173\n    val v174 = 174\n    val v175 = 175\n    val v176 = 176\n    val v177 = 177\n    val v178 = 178\n    val v179 = 179\n    val v180 = 180\n    val v181 = 181\n    val v182 = 182\n    val v183 = 183\n    val v184 = 184\n    val v185 = 185\n    val v186 = 186\n    val v187 = 187\n    val v188 = 188\n    val v189 = 189\n    val v190 = 190\n    val v191 = 191\n    val v192 = 192\n    val v193 = 193\n    val v194 = 194\n    val v195 = 195\n    val v196 = 196\n    val v197 = 197\n    val v198 = 198\n    val v199 = 199\n    val v200 = 200\n    val v201 = 201\n    val v202 = 202\n    val v203 = 203\n    val v204 = 204\n    val v205 = 205\n    val v206 = 206\n    val v207 = 207\n    val v208 = 208\n    val v209 = 209\n    val v210 = 210\n    val v211 = 211\n    val v212 = 212\n    val v213 = 213\n    val v214 = 214\n    val v215 = 215\n    val v216 = 216\n    val v217 = 217\n    val v218 = 218\n    val v219 = 219\n    val v220 = 220\n    val v221 = 221\n    val v222 = 222\n    val v223 = 223\n    val v224 = 224\n    val v225 = 225\n    val v226 = 226\n    val v227 = 227\n    val v228 = 228\n    val v229 = 229\n    val v230 = 230\n    val v231 = 231\n    val v232 = 232\n    val v233 = 233\n    val v234 = 234\n    val v235 = 235\n    val v236 = 236\n    val v237 = 237\n    val v238 = 238\n    val v239 = 239\n    val v240 = 240\n    val v241 = 241\n    val v242 = 242\n    val v243 = 243\n    val v244 = 244\n    val v245 = 245\n    val v246 = 246\n    val v247 = 247\n    val v248 = 248\n    val v249 = 249\n    val v250 = 250\n    val v251 = 251\n    val v252 = 252\n    val v253 = 253\n    val v254 = 254\n    val v255 = 255\n    val v256 = 256\n    val v257 = 257\n    val v258 = 258\n    val v259 = 259\n    val v260 = 260\n    val v261 = 261\n    val v262 = 262\n    val v263 = 263\n    val v264 = 264\n    val v265 = 265\n    val v266 = 266\n    val v267 = 267\n    val v268 = 268\n    val v269 = 269\n    val v270 = 270\n    val v271 = 271\n    val v272 = 272\n    val v273 = 273\n    val v274 = 274\n    val v275 = 275\n    val v276 = 276\n    val v277 = 277\n    val v278 = 278\n    val v279 = 279\n    val v280 = 280\n    val v281 = 281\n    val v282 = 282\n    val v283 = 283\n    val v284 = 284\n    val v285 = 285\n    val v286 = 286\n    val v287 = 287\n    val v288 = 288\n    val v289 = 289\n    val v290 = 290\n    val v291 = 291\n    val v292 = 292\n    val v293 = 293\n    val v294 = 294\n    val v295 = 295\n    val v296 = 296\n    val v297 = 297\n    val v298 = 298\n    val v299 = 299\n    val v300 = 300\n    val v301 = 301\n    val v302 = 302\n    val v303 = 303\n    val v304 = 304\n    val v305 = 305\n    val v306 = 306\n    val v307 = 307\n    val v308 = 308\n    val v309 = 309\n    val v310 = 310\n    val v311 = 311\n    val v312 = 312\n    val v313 = 313\n    val v314 = 314\n    val v315 = 315\n    val v316 = 316\n    val v317 = 317\n    val v318 = 318\n    val v319 = 319\n    val v320 = 320\n    val v321 = 321\n    val v322 = 322\n    val v323 = 323\n    val v324 = 324\n    val v325 = 325\n    val v326 = 326\n    val v327 = 327\n    val v328 = 328\n    val v329 = 329\n    val v330 = 330\n    val v331 = 331\n    val v332 = 332\n    val v333 = 333\n    val v334 = 334\n    val v335 = 335\n    val v336 = 336\n    val v337 = 337\n    val v338 = 338\n    val v339 = 339\n    val v340 = 340\n    val v341 = 341\n    val v342 = 342\n    val v343 = 343\n    val v344 = 344\n    val v345 = 345\n    val v346 = 346\n    val v347 = 347\n    val v348 = 348\n    val v349 = 349\n    val v350 = 350\n    val v351 = 351\n    val v352 = 352\n    val v353 = 353\n    val v354 = 354\n    val v355 = 355\n    val v356 = 356\n    val v357 = 357\n    val v358 = 358\n    val v359 = 359\n    val v360 = 360\n    val v361 = 361\n    val v362 = 362\n    val v363 = 363\n    val v364 = 364\n    val v365 = 365\n    val v366 = 366\n    val v367 = 367\n    val v368 = 368\n    val v369 = 369\n    val v370 = 370\n    val v371 = 371\n    val v372 = 372\n    val v373 = 373\n    val v374 = 374\n    val v375 = 375\n    val v376 = 376\n    val v377 = 377\n    val v378 = 378\n    val v379 = 379\n    val v380 = 380\n    val v381 = 381\n    val v382 = 382\n    val v383 = 383\n    val v384 = 384\n    val v385 = 385\n    val v386 = 386\n    val v387 = 387\n    val v388 = 388\n    val v389 = 389\n    val v390 = 390\n    val v391 = 391\n    val v392 = 392\n    val v393 = 393\n    val v394 = 394\n    val v395 = 395\n    val v396 = 396\n    val v397 = 397\n    val v398 = 398\n    val v399 = 399\n    val v400 = 400\n    val v401 = 401\n    val v402 = 402\n    val v403 = 403\n    val v404 = 404\n    val v405 = 405\n    val v406 = 406\n    val v407 = 407\n    val v408 = 408\n    val v409 = 409\n    val v410 = 410\n    val v411 = 411\n    val v412 = 412\n    val v413 = 413\n    val v414 = 414\n    val v415 = 415\n    val v416 = 416\n    val v417 = 417\n    val v418 = 418\n    val v419 = 419\n    val v420 = 420\n    val v421 = 421\n    val v422 = 422\n    val v423 = 423\n    val v424 = 424\n    val v425 = 425\n    val v426 = 426\n    val v427 = 427\n    val v428 = 428\n    val v429 = 429\n    val v430 = 430\n    val v431 = 431\n    val v432 = 432\n    val v433 = 433\n    val v434 = 434\n    val v435 = 435\n    val v436 = 436\n    val v437 = 437\n    val v438 = 438\n    val v439 = 439\n    val v440 = 440\n    val v441 = 441\n    val v442 = 442\n    val v443 = 443\n    val v444 = 444\n    val v445 = 445\n    val v446 = 446\n    val v447 = 447\n    val v448 = 448\n    val v449 = 449\n    val v450 = 450\n    val v451 = 451\n    val v452 = 452\n    val v453 = 453\n    val v454 = 454\n    val v455 = 455\n    val v456 = 456\n    val v457 = 457\n    val v458 = 458\n    val v459 = 459\n    val v460 = 460\n    val v461 = 461\n    val v462 = 462\n    val v463 = 463\n    val v464 = 464\n    val v465 = 465\n    val v466 = 466\n    val v467 = 467\n    val v468 = 468\n    val v469 = 469\n    val v470 = 470\n    val v471 = 471\n    val v472 = 472\n    val v473 = 473\n    val v474 = 474\n    val v475 = 475\n    val v476 = 476\n    val v477 = 477\n    val v478 = 478\n    val v479 = 479\n    val v480 = 480\n    val v481 = 481\n    val v482 = 482\n    val v483 = 483\n    val v484 = 484\n    val v485 = 485\n    val v486 = 486\n    val v487 = 487\n    val v488 = 488\n    val v489 = 489\n    val v490 = 490\n    val v491 = 491\n    val v492 = 492\n    val v493 = 493\n    val v494 = 494\n    val v495 = 495\n    val v496 = 496\n    val v497 = 497\n    val v498 = 498\n    val v499 = 499\n    val v500 = 500\n    val v501 = 501\n    val v502 = 502\n    val v503 = 503\n    val v504 = 504\n    val v505 = 505\n    val v506 = 506\n    val v507 = 507\n    val v508 = 508\n    val v509 = 509\n    val v510 = 510\n    val v511 = 511\n    val v512 = 512\n    val v513 = 513\n    val v514 = 514\n    val v515 = 515\n    val v516 = 516\n    val v517 = 517\n    val v518 = 518\n    val v519 = 519\n    val v520 = 520\n    val v521 = 521\n    val v522 = 522\n    val v523 = 523\n    val v524 = 524\n    val v525 = 525\n    val v526 = 526\n    val v527 = 527\n    val v528 = 528\n    val v529 = 529\n    val v530 = 530\n    val v531 = 531\n    val v532 = 532\n    val v533 = 533\n    val v534 = 534\n    val v535 = 535\n    val v536 = 536\n    val v537 = 537\n    val v538 = 538\n    val v539 = 539\n    val v540 = 540\n    val v541 = 541\n    val v542 = 542\n    val v543 = 543\n    val v544 = 544\n    val v545 = 545\n    val v546 = 546\n    val v547 = 547\n    val v548 = 548\n    val v549 = 549\n    val v550 = 550\n    val v551 = 551\n    val v552 = 552\n    val v553 = 553\n    val v554 = 554\n    val v555 = 555\n    val v556 = 556\n    val v557 = 557\n    val v558 = 558\n    val v559 = 559\n    val v560 = 560\n    val v561 = 561\n    val v562 = 562\n    val v563 = 563\n    val v564 = 564\n    val v565 = 565\n    val v566 = 566\n    val v567 = 567\n    val v568 = 568\n    val v569 = 569\n    val v570 = 570\n    val v571 = 571\n    val v572 = 572\n    val v573 = 573\n    val v574 = 574\n    val v575 = 575\n    val v576 = 576\n    val v577 = 577\n    val v578 = 578\n    val v579 = 579\n    val v580 = 580\n    val v581 = 581\n    val v582 = 582\n    val v583 = 583\n    val v584 = 584\n    val v585 = 585\n    val v586 = 586\n    val v587 = 587\n    val v588 = 588\n    val v589 = 589\n    val v590 = 590\n    val v591 = 591\n    val v592 = 592\n    val v593 = 593\n    val v594 = 594\n    val v595 = 595\n    val v596 = 596\n    val v597 = 597\n    val v598 = 598\n    val v599 = 599\n    val v600 = 600\n    val v601 = 601\n    val v602 = 602\n    val v603 = 603\n    val v604 = 604\n    val v605 = 605\n    val v606 = 606\n    val v607 = 607\n    val v608 = 608\n    val v609 = 609\n    val v610 = 610\n    val v611 = 611\n    val v612 = 612\n    val v613 = 613\n    val v614 = 614\n    val v615 = 615\n    val v616 = 616\n    val v617 = 617\n    val v618 = 618\n    val v619 = 619\n    val v620 = 620\n    val v621 = 621\n    val v622 = 622\n    val v623 = 623\n    val v624 = 624\n    val v625 = 625\n    val v626 = 626\n    val v627 = 627\n    val v628 = 628\n    val v629 = 629\n    val v630 = 630\n    val v631 = 631\n    val v632 = 632\n    val v633 = 633\n    val v634 = 634\n    val v635 = 635\n    val v636 = 636\n    val v637 = 637\n    val v638 = 638\n    val v639 = 639\n    val v640 = 640\n    val v641 = 641\n    val v642 = 642\n    val v643 = 643\n    val v644 = 644\n    val v645 = 645\n    val v646 = 646\n    val v647 = 647\n    val v648 = 648\n    val v649 = 649\n    val v650 = 650\n    val v651 = 651\n    val v652 = 652\n    val v653 = 653\n    val v654 = 654\n    val v655 = 655\n    val v656 = 656\n    val v657 = 657\n    val v658 = 658\n    val v659 = 659\n    val v660 = 660\n    val v661 = 661\n    val v662 = 662\n    val v663 = 663\n    val v664 = 664\n    val v665 = 665\n    val v666 = 666\n    val v667 = 667\n    val v668 = 668\n    val v669 = 669\n    val v670 = 670\n    val v671 = 671\n    val v672 = 672\n    val v673 = 673\n    val v674 = 674\n    val v675 = 675\n    val v676 = 676\n    val v677 = 677\n    val v678 = 678\n    val v679 = 679\n    val v680 = 680\n    val v681 = 681\n    val v682 = 682\n    val v683 = 683\n    val v684 = 684\n    val v685 = 685\n    val v686 = 686\n    val v687 = 687\n    val v688 = 688\n    val v689 = 689\n    val v690 = 690\n    val v691 = 691\n    val v692 = 692\n    val v693 = 693\n    val v694 = 694\n    val v695 = 695\n    val v696 = 696\n    val v697 = 697\n    val v698 = 698\n    val v699 = 699\n    val v700 = 700\n    val v701 = 701\n    val v702 = 702\n    val v703 = 703\n    val v704 = 704\n    val v705 = 705\n    val v706 = 706\n    val v707 = 707\n    val v708 = 708\n    val v709 = 709\n    val v710 = 710\n    val v711 = 711\n    val v712 = 712\n    val v713 = 713\n    val v714 = 714\n    val v715 = 715\n    val v716 = 716\n    val v717 = 717\n    val v718 = 718\n    val v719 = 719\n    val v720 = 720\n    val v721 = 721\n    val v722 = 722\n    val v723 = 723\n    val v724 = 724\n    val v725 = 725\n    val v726 = 726\n    val v727 = 727\n    val v728 = 728\n    val v729 = 729\n    val v730 = 730\n    val v731 = 731\n    val v732 = 732\n    val v733 = 733\n    val v734 = 734\n    val v735 = 735\n    val v736 = 736\n    val v737 = 737\n    val v738 = 738\n    val v739 = 739\n    val v740 = 740\n    val v741 = 741\n    val v742 = 742\n    val v743 = 743\n    val v744 = 744\n    val v745 = 745\n    val v746 = 746\n    val v747 = 747\n    val v748 = 748\n    val v749 = 749\n    val v750 = 750\n    val v751 = 751\n    val v752 = 752\n    val v753 = 753\n    val v754 = 754\n    val v755 = 755\n    val v756 = 756\n    val v757 = 757\n    val v758 = 758\n    val v759 = 759\n    val v760 = 760\n    val v761 = 761\n    val v762 = 762\n    val v763 = 763\n    val v764 = 764\n    val v765 = 765\n    val v766 = 766\n    val v767 = 767\n    val v768 = 768\n    val v769 = 769\n    val v770 = 770\n    val v771 = 771\n    val v772 = 772\n    val v773 = 773\n    val v774 = 774\n    val v775 = 775\n    val v776 = 776\n    val v777 = 777\n    val v778 = 778\n    val v779 = 779\n    val v780 = 780\n    val v781 = 781\n    val v782 = 782\n    val v783 = 783\n    val v784 = 784\n    val v785 = 785\n    val v786 = 786\n    val v787 = 787\n    val v788 = 788\n    val v789 = 789\n    val v790 = 790\n    val v791 = 791\n    val v792 = 792\n    val v793 = 793\n    val v794 = 794\n    val v795 = 795\n    val v796 = 796\n    val v797 = 797\n    val v798 = 798\n    val v799 = 799\n    val v800 = 800\n    val v801 = 801\n    val v802 = 802\n    val v803 = 803\n    val v804 = 804\n    val v805 = 805\n    val v806 = 806\n    val v807 = 807\n    val v808 = 808\n    val v809 = 809\n    val v810 = 810\n    val v811 = 811\n    val v812 = 812\n    val v813 = 813\n    val v814 = 814\n    val v815 = 815\n    val v816 = 816\n    val v817 = 817\n    val v818 = 818\n    val v819 = 819\n    val v820 = 820\n    val v821 = 821\n    val v822 = 822\n    val v823 = 823\n    val v824 = 824\n    val v825 = 825\n    val v826 = 826\n    val v827 = 827\n    val v828 = 828\n    val v829 = 829\n    val v830 = 830\n    val v831 = 831\n    val v832 = 832\n    val v833 = 833\n    val v834 = 834\n    val v835 = 835\n    val v836 = 836\n    val v837 = 837\n    val v838 = 838\n    val v839 = 839\n    val v840 = 840\n    val v841 = 841\n    val v842 = 842\n    val v843 = 843\n    val v844 = 844\n    val v845 = 845\n    val v846 = 846\n    val v847 = 847\n    val v848 = 848\n    val v849 = 849\n    val v850 = 850\n    val v851 = 851\n    val v852 = 852\n    val v853 = 853\n    val v854 = 854\n    val v855 = 855\n    val v856 = 856\n    val v857 = 857\n    val v858 = 858\n    val v859 = 859\n    val v860 = 860\n    val v861 = 861\n    val v862 = 862\n    val v863 = 863\n    val v864 = 864\n    val v865 = 865\n    val v866 = 866\n    val v867 = 867\n    val v868 = 868\n    val v869 = 869\n    val v870 = 870\n    val v871 = 871\n    val v872 = 872\n    val v873 = 873\n    val v874 = 874\n    val v875 = 875\n    val v876 = 876\n    val v877 = 877\n    val v878 = 878\n    val v879 = 879\n    val v880 = 880\n    val v881 = 881\n    val v882 = 882\n    val v883 = 883\n    val v884 = 884\n    val v885 = 885\n    val v886 = 886\n    val v887 = 887\n    val v888 = 888\n    val v889 = 889\n    val v890 = 890\n    val v891 = 891\n    val v892 = 892\n    val v893 = 893\n    val v894 = 894\n    val v895 = 895\n    val v896 = 896\n    val v897 = 897\n    val v898 = 898\n    val v899 = 899\n    val v900 = 900\n    val v901 = 901\n    val v902 = 902\n    val v903 = 903\n    val v904 = 904\n    val v905 = 905\n    val v906 = 906\n    val v907 = 907\n    val v908 = 908\n    val v909 = 909\n    val v910 = 910\n    val v911 = 911\n    val v912 = 912\n    val v913 = 913\n    val v914 = 914\n    val v915 = 915\n    val v916 = 916\n    val v917 = 917\n    val v918 = 918\n    val v919 = 919\n    val v920 = 920\n    val v921 = 921\n    val v922 = 922\n    val v923 = 923\n    val v924 = 924\n    val v925 = 925\n    val v926 = 926\n    val v927 = 927\n    val v928 = 928\n    val v929 = 929\n    val v930 = 930\n    val v931 = 931\n    val v932 = 932\n    val v933 = 933\n    val v934 = 934\n    val v935 = 935\n    val v936 = 936\n    val v937 = 937\n    val v938 = 938\n    val v939 = 939\n    val v940 = 940\n    val v941 = 941\n    val v942 = 942\n    val v943 = 943\n    val v944 = 944\n    val v945 = 945\n    val v946 = 946\n    val v947 = 947\n    val v948 = 948\n    val v949 = 949\n    val v950 = 950\n    val v951 = 951\n    val v952 = 952\n    val v953 = 953\n    val v954 = 954\n    val v955 = 955\n    val v956 = 956\n    val v957 = 957\n    val v958 = 958\n    val v959 = 959\n    val v960 = 960\n    val v961 = 961\n    val v962 = 962\n    val v963 = 963\n    val v964 = 964\n    val v965 = 965\n    val v966 = 966\n    val v967 = 967\n    val v968 = 968\n    val v969 = 969\n    val v970 = 970\n    val v971 = 971\n    val v972 = 972\n    val v973 = 973\n    val v974 = 974\n    val v975 = 975\n    val v976 = 976\n    val v977 = 977\n    val v978 = 978\n    val v979 = 979\n    val v980 = 980\n    val v981 = 981\n    val v982 = 982\n    val v983 = 983\n    val v984 = 984\n    val v985 = 985\n    val v986 = 986\n    val v987 = 987\n    val v988 = 988\n    val v989 = 989\n    val v990 = 990\n    val v991 = 991\n    val v992 = 992\n    val v993 = 993\n    val v994 = 994\n    val v995 = 995\n    val v996 = 996\n    val v997 = 997\n    val v998 = 998\n    val v999 = 999\n    val v1000 = 1000\n    val v1001 = 1001\n    val v1002 = 1002\n    val v1003 = 1003\n    val v1004 = 1004\n    val v1005 = 1005\n    val v1006 = 1006\n    val v1007 = 1007\n    val v1008 = 1008\n    val v1009 = 1009\n    val v1010 = 1010\n    val v1011 = 1011\n    val v1012 = 1012\n    val v1013 = 1013\n    val v1014 = 1014\n    val v1015 = 1015\n    val v1016 = 1016\n    val v1017 = 1017\n    val v1018 = 1018\n    val v1019 = 1019\n    val v1020 = 1020\n    val v1021 = 1021\n    val v1022 = 1022\n    val v1023 = 1023\n    val v1024 = 1024\n    val v1025 = 1025\n    val v1026 = 1026\n    val v1027 = 1027\n    val v1028 = 1028\n    val v1029 = 1029\n    val v1030 = 1030\n    val v1031 = 1031\n    val v1032 = 1032\n    val v1033 = 1033\n    val v1034 = 1034\n    val v1035 = 1035\n    val v1036 = 1036\n    val v1037 = 1037\n    val v1038 = 1038\n    val v1039 = 1039\n    val v1040 = 1040\n    val v1041 = 1041\n    val v1042 = 1042\n    val v1043 = 1043\n    val v1044 = 1044\n    val v1045 = 1045\n    val v1046 = 1046\n    val v1047 = 1047\n    val v1048 = 1048\n    val v1049 = 1049\n    val v1050 = 1050\n    val v1051 = 1051\n    val v1052 = 1052\n    val v1053 = 1053\n    val v1054 = 1054\n    val v1055 = 1055\n    val v1056 = 1056\n    val v1057 = 1057\n    val v1058 = 1058\n    val v1059 = 1059\n    val v1060 = 1060\n    val v1061 = 1061\n    val v1062 = 1062\n    val v1063 = 1063\n    val v1064 = 1064\n    val v1065 = 1065\n    val v1066 = 1066\n    val v1067 = 1067\n    val v1068 = 1068\n    val v1069 = 1069\n    val v1070 = 1070\n    val v1071 = 1071\n    val v1072 = 1072\n    val v1073 = 1073\n    val v1074 = 1074\n    val v1075 = 1075\n    val v1076 = 1076\n    val v1077 = 1077\n    val v1078 = 1078\n    val v1079 = 1079\n    val v1080 = 1080\n    val v1081 = 1081\n    val v1082 = 1082\n    val v1083 = 1083\n    val v1084 = 1084\n    val v1085 = 1085\n    val v1086 = 1086\n    val v1087 = 1087\n    val v1088 = 1088\n    val v1089 = 1089\n    val v1090 = 1090\n    val v1091 = 1091\n    val v1092 = 1092\n    val v1093 = 1093\n    val v1094 = 1094\n    val v1095 = 1095\n    val v1096 = 1096\n    val v1097 = 1097\n    val v1098 = 1098\n    val v1099 = 1099\n    val v1100 = 1100\n    val v1101 = 1101\n    val v1102 = 1102\n    val v1103 = 1103\n    val v1104 = 1104\n    val v1105 = 1105\n    val v1106 = 1106\n    val v1107 = 1107\n    val v1108 = 1108\n    val v1109 = 1109\n    val v1110 = 1110\n    val v1111 = 1111\n    val v1112 = 1112\n    val v1113 = 1113\n    val v1114 = 1114\n    val v1115 = 1115\n    val v1116 = 1116\n    val v1117 = 1117\n    val v1118 = 1118\n    val v1119 = 1119\n    val v1120 = 1120\n    val v1121 = 1121\n    val v1122 = 1122\n    val v1123 = 1123\n    val v1124 = 1124\n    val v1125 = 1125\n    val v1126 = 1126\n    val v1127 = 1127\n    val v1128 = 1128\n    val v1129 = 1129\n    val v1130 = 1130\n    val v1131 = 1131\n    val v1132 = 1132\n    val v1133 = 1133\n    val v1134 = 1134\n    val v1135 = 1135\n    val v1136 = 1136\n    val v1137 = 1137\n    val v1138 = 1138\n    val v1139 = 1139\n    val v1140 = 1140\n    val v1141 = 1141\n    val v1142 = 1142\n    val v1143 = 1143\n    val v1144 = 1144\n    val v1145 = 1145\n    val v1146 = 1146\n    val v1147 = 1147\n    val v1148 = 1148\n    val v1149 = 1149\n    val v1150 = 1150\n    val v1151 = 1151\n    val v1152 = 1152\n    val v1153 = 1153\n    val v1154 = 1154\n    val v1155 = 1155\n    val v1156 = 1156\n    val v1157 = 1157\n    val v1158 = 1158\n    val v1159 = 1159\n    val v1160 = 1160\n    val v1161 = 1161\n    val v1162 = 1162\n    val v1163 = 1163\n    val v1164 = 1164\n    val v1165 = 1165\n    val v1166 = 1166\n    val v1167 = 1167\n    val v1168 = 1168\n    val v1169 = 1169\n    val v1170 = 1170\n    val v1171 = 1171\n    val v1172 = 1172\n    val v1173 = 1173\n    val v1174 = 1174\n    val v1175 = 1175\n    val v1176 = 1176\n    val v1177 = 1177\n    val v1178 = 1178\n    val v1179 = 1179\n    val v1180 = 1180\n    val v1181 = 1181\n    val v1182 = 1182\n    val v1183 = 1183\n    val v1184 = 1184\n    val v1185 = 1185\n    val v1186 = 1186\n    val v1187 = 1187\n    val v1188 = 1188\n    val v1189 = 1189\n    val v1190 = 1190\n    val v1191 = 1191\n    val v1192 = 1192\n    val v1193 = 1193\n    val v1194 = 1194\n    val v1195 = 1195\n    val v1196 = 1196\n    val v1197 = 1197\n    val v1198 = 1198\n    val v1199 = 1199\n    val v1200 = 1200\n    val v1201 = 1201\n    val v1202 = 1202\n    val v1203 = 1203\n    val v1204 = 1204\n    val v1205 = 1205\n    val v1206 = 1206\n    val v1207 = 1207\n    val v1208 = 1208\n    val v1209 = 1209\n    val v1210 = 1210\n    val v1211 = 1211\n    val v1212 = 1212\n    val v1213 = 1213\n    val v1214 = 1214\n    val v1215 = 1215\n    val v1216 = 1216\n    val v1217 = 1217\n    val v1218 = 1218\n    val v1219 = 1219\n    val v1220 = 1220\n    val v1221 = 1221\n    val v1222 = 1222\n    val v1223 = 1223\n    val v1224 = 1224\n    val v1225 = 1225\n    val v1226 = 1226\n    val v1227 = 1227\n    val v1228 = 1228\n    val v1229 = 1229\n    val v1230 = 1230\n    val v1231 = 1231\n    val v1232 = 1232\n    val v1233 = 1233\n    val v1234 = 1234\n    val v1235 = 1235\n    val v1236 = 1236\n    val v1237 = 1237\n    val v1238 = 1238\n    val v1239 = 1239\n    val v1240 = 1240\n    val v1241 = 1241\n    val v1242 = 1242\n    val v1243 = 1243\n    val v1244 = 1244\n    val v1245 = 1245\n    val v1246 = 1246\n    val v1247 = 1247\n    val v1248 = 1248\n    val v1249 = 1249\n    val v1250 = 1250\n    val v1251 = 1251\n    val v1252 = 1252\n    val v1253 = 1253\n    val v1254 = 1254\n    val v1255 = 1255\n    val v1256 = 1256\n    val v1257 = 1257\n    val v1258 = 1258\n    val v1259 = 1259\n    val v1260 = 1260\n    val v1261 = 1261\n    val v1262 = 1262\n    val v1263 = 1263\n    val v1264 = 1264\n    val v1265 = 1265\n    val v1266 = 1266\n    val v1267 = 1267\n    val v1268 = 1268\n    val v1269 = 1269\n    val v1270 = 1270\n    val v1271 = 1271\n    val v1272 = 1272\n    val v1273 = 1273\n    val v1274 = 1274\n    val v1275 = 1275\n    val v1276 = 1276\n    val v1277 = 1277\n    val v1278 = 1278\n    val v1279 = 1279\n    val v1280 = 1280\n    val v1281 = 1281\n    val v1282 = 1282\n    val v1283 = 1283\n    val v1284 = 1284\n    val v1285 = 1285\n    val v1286 = 1286\n    val v1287 = 1287\n    val v1288 = 1288\n    val v1289 = 1289\n    val v1290 = 1290\n    val v1291 = 1291\n    val v1292 = 1292\n    val v1293 = 1293\n    val v1294 = 1294\n    val v1295 = 1295\n    val v1296 = 1296\n    val v1297 = 1297\n    val v1298 = 1298\n    val v1299 = 1299\n    val v1300 = 1300\n    val v1301 = 1301\n    val v1302 = 1302\n    val v1303 = 1303\n    val v1304 = 1304\n    val v1305 = 1305\n    val v1306 = 1306\n    val v1307 = 1307\n    val v1308 = 1308\n    val v1309 = 1309\n    val v1310 = 1310\n    val v1311 = 1311\n    val v1312 = 1312\n    val v1313 = 1313\n    val v1314 = 1314\n    val v1315 = 1315\n    val v1316 = 1316\n    val v1317 = 1317\n    val v1318 = 1318\n    val v1319 = 1319\n    val v1320 = 1320\n    val v1321 = 1321\n    val v1322 = 1322\n    val v1323 = 1323\n    val v1324 = 1324\n    val v1325 = 1325\n    val v1326 = 1326\n    val v1327 = 1327\n    val v1328 = 1328\n    val v1329 = 1329\n    val v1330 = 1330\n    val v1331 = 1331\n    val v1332 = 1332\n    val v1333 = 1333\n    val v1334 = 1334\n    val v1335 = 1335\n    val v1336 = 1336\n    val v1337 = 1337\n    val v1338 = 1338\n    val v1339 = 1339\n    val v1340 = 1340\n    val v1341 = 1341\n    val v1342 = 1342\n    val v1343 = 1343\n    val v1344 = 1344\n    val v1345 = 1345\n    val v1346 = 1346\n    val v1347 = 1347\n    val v1348 = 1348\n    val v1349 = 1349\n    val v1350 = 1350\n    val v1351 = 1351\n    val v1352 = 1352\n    val v1353 = 1353\n    val v1354 = 1354\n    val v1355 = 1355\n    val v1356 = 1356\n    val v1357 = 1357\n    val v1358 = 1358\n    val v1359 = 1359\n    val v1360 = 1360\n    val v1361 = 1361\n    val v1362 = 1362\n    val v1363 = 1363\n    val v1364 = 1364\n    val v1365 = 1365\n    val v1366 = 1366\n    val v1367 = 1367\n    val v1368 = 1368\n    val v1369 = 1369\n    val v1370 = 1370\n    val v1371 = 1371\n    val v1372 = 1372\n    val v1373 = 1373\n    val v1374 = 1374\n    val v1375 = 1375\n    val v1376 = 1376\n    val v1377 = 1377\n    val v1378 = 1378\n    val v1379 = 1379\n    val v1380 = 1380\n    val v1381 = 1381\n    val v1382 = 1382\n    val v1383 = 1383\n    val v1384 = 1384\n    val v1385 = 1385\n    val v1386 = 1386\n    val v1387 = 1387\n    val v1388 = 1388\n    val v1389 = 1389\n    val v1390 = 1390\n    val v1391 = 1391\n    val v1392 = 1392\n    val v1393 = 1393\n    val v1394 = 1394\n    val v1395 = 1395\n    val v1396 = 1396\n    val v1397 = 1397\n    val v1398 = 1398\n    val v1399 = 1399\n    val v1400 = 1400\n    val v1401 = 1401\n    val v1402 = 1402\n    val v1403 = 1403\n    val v1404 = 1404\n    val v1405 = 1405\n    val v1406 = 1406\n    val v1407 = 1407\n    val v1408 = 1408\n    val v1409 = 1409\n    val v1410 = 1410\n    val v1411 = 1411\n    val v1412 = 1412\n    val v1413 = 1413\n    val v1414 = 1414\n    val v1415 = 1415\n    val v1416 = 1416\n    val v1417 = 1417\n    val v1418 = 1418\n    val v1419 = 1419\n    val v1420 = 1420\n    val v1421 = 1421\n    val v1422 = 1422\n    val v1423 = 1423\n    val v1424 = 1424\n    val v1425 = 1425\n    val v1426 = 1426\n    val v1427 = 1427\n    val v1428 = 1428\n    val v1429 = 1429\n    val v1430 = 1430\n    val v1431 = 1431\n    val v1432 = 1432\n    val v1433 = 1433\n    val v1434 = 1434\n    val v1435 = 1435\n    val v1436 = 1436\n    val v1437 = 1437\n    val v1438 = 1438\n    val v1439 = 1439\n    val v1440 = 1440\n    val v1441 = 1441\n    val v1442 = 1442\n    val v1443 = 1443\n    val v1444 = 1444\n    val v1445 = 1445\n    val v1446 = 1446\n    val v1447 = 1447\n    val v1448 = 1448\n    val v1449 = 1449\n    val v1450 = 1450\n    val v1451 = 1451\n    val v1452 = 1452\n    val v1453 = 1453\n    val v1454 = 1454\n    val v1455 = 1455\n    val v1456 = 1456\n    val v1457 = 1457\n    val v1458 = 1458\n    val v1459 = 1459\n    val v1460 = 1460\n    val v1461 = 1461\n    val v1462 = 1462\n    val v1463 = 1463\n    val v1464 = 1464\n    val v1465 = 1465\n    val v1466 = 1466\n    val v1467 = 1467\n    val v1468 = 1468\n    val v1469 = 1469\n    val v1470 = 1470\n    val v1471 = 1471\n    val v1472 = 1472\n    val v1473 = 1473\n    val v1474 = 1474\n    val v1475 = 1475\n    val v1476 = 1476\n    val v1477 = 1477\n    val v1478 = 1478\n    val v1479 = 1479\n    val v1480 = 1480\n    val v1481 = 1481\n    val v1482 = 1482\n    val v1483 = 1483\n    val v1484 = 1484\n    val v1485 = 1485\n    val v1486 = 1486\n    val v1487 = 1487\n    val v1488 = 1488\n    val v1489 = 1489\n    val v1490 = 1490\n    val v1491 = 1491\n    val v1492 = 1492\n    val v1493 = 1493\n    val v1494 = 1494\n    val v1495 = 1495\n    val v1496 = 1496\n    val v1497 = 1497\n    val v1498 = 1498\n    val v1499 = 1499\n    return v0\n}\n".as_bytes().to_vec());
            srcs.insert("src/main/kotlin/app/SiblingErr.kt".to_string(), "package app\nfun cleanPeer(): Int = 1\nfun broken(x: Int {\n    return x\n}\n".as_bytes().to_vec());
            let b = KotlinGraphBuilder::build_from_sources(&srcs);
            let g = b.graph();
            let fp_a = g.nodes["src/main/kotlin/app/VariantA.kt::compute#function#ae627f7294681b60"].ast_v2_fp.as_ref().unwrap();
            let fp_b = g.nodes["src/main/kotlin/app/VariantB.kt::compute#function#ae627f7294681b60"].ast_v2_fp.as_ref().unwrap();
            assert!(fp_a.starts_with("ast-v2:kotlin:1:1:"));
            assert_eq!(fp_a, fp_b);
            assert!(g.nodes["src/main/kotlin/app/CapBig.kt::bigCap#function#4346a6c95410169c"].ast_v2_fp.is_none());
            assert!(g.nodes["src/main/kotlin/app/SiblingErr.kt::cleanPeer#function#4346a6c95410169c"].ast_v2_fp.as_ref().unwrap().starts_with("ast-v2:kotlin:1:1:"));
        }
        // KT-C11d runtime mask=0 control even when lang-kotlin is compiled
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("c11d_mask0");
            fs::create_dir_all(ws.join("src/main/kotlin/app")).unwrap();
            fs::write(ws.join("src/main/kotlin/app/Disabled.kt"), b"package app\nfun ok(x: Int): Int = x\n").unwrap();
            let snap = scan_workspace_worktree_with_options(&ws, &ScanHooks::default(), ScanOptions { enabled_langs_mask: 0, ..ScanOptions::default() }).unwrap();
            assert!(snap.sources.is_empty());
            assert!(snap.kotlin_inventory.rejected_kt_paths.is_empty());
            assert!(snap.kotlin_inventory.colocated_java_paths.is_empty());
        }
        // Negative harness self-controls (KT-C-R01): verify collect_graph_oracles rejects bad provenance, bad ambiguity candidates, and incomplete symbol sets
        {
            let mut srcs = BTreeMap::new();
            srcs.insert("src/main/kotlin/app/Prov.kt".to_string(), b"package app\nfun pub() {}\n".to_vec());
            srcs.insert("src/main/kotlin/app/Use.kt".to_string(), b"package app\nfun go() {\n    pub()\n}\n".to_vec());
            let b = KotlinGraphBuilder::build_from_sources(&srcs);
            let mut neg_prov = Vec::new();
            let bad_edge = [ExpEdge {
                src: "src/main/kotlin/app/Use.kt::go#function#4346a6c95410169c",
                dst: "src/main/kotlin/app/Prov.kt::pub#function#4346a6c95410169c",
                rel: "Calls",
                conf: "Extracted",
                provenance: EdgeProvenanceKind::ImportedDirectCall,
                site_file: "src/main/kotlin/app/Use.kt",
                line: 3,
            }];
            collect_graph_oracles("neg_prov", b.graph(), &[], false, &bad_edge, &[], &[], &[], &[], None, &[], &mut neg_prov);
            assert!(!neg_prov.is_empty(), "negative control must catch wrong provenance");

            let mut neg_incomplete = Vec::new();
            let subset_sym = [ExpSym {
                key: "src/main/kotlin/app/Prov.kt::<module>#module",
                rel_path: "src/main/kotlin/app/Prov.kt",
                container: None,
                name: "<module>",
                kind: "module",
                identity_kind: "Module",
                full_sig: None,
                sig_hash: None,
            }];
            collect_graph_oracles("neg_incomplete", b.graph(), &subset_sym, true, &[], &[], &[], &[], &[], None, &[], &mut neg_incomplete);
            assert!(!neg_incomplete.is_empty(), "negative control must catch incomplete expected_symbols");

            let mut amb_srcs = BTreeMap::new();
            amb_srcs.insert("src/main/kotlin/app/P1.kt".to_string(), b"package app\nfun fmt(x: Int) {}\n".to_vec());
            amb_srcs.insert("src/main/kotlin/app/P2.kt".to_string(), b"package app\nfun fmt(x: Int) {}\n".to_vec());
            amb_srcs.insert("src/main/kotlin/app/Use.kt".to_string(), b"package app\nfun use() {\n    fmt(1)\n}\n".to_vec());
            let amb_b = KotlinGraphBuilder::build_from_sources(&amb_srcs);
            let mut neg_amb = Vec::new();
            let wrong_cand = [ExpUnres {
                file: "src/main/kotlin/app/Use.kt",
                enclosing_symbol: Some("src/main/kotlin/app/Use.kt::use#function#4346a6c95410169c"),
                line: 3,
                kind: "Call",
                raw_target: "fmt",
                reason: "AmbiguousTarget",
                detail: None,
                candidates: &["src/main/kotlin/app/P1.kt::fmt#function#ae627f7294681b60"],
            }];
            collect_graph_oracles("neg_amb", amb_b.graph(), &[], false, &[], &wrong_cand, &[], &[], &[], None, &[], &mut neg_amb);
            assert!(!neg_amb.is_empty(), "negative control must catch wrong AmbiguousTarget candidates");
        }
    }

    #[derive(Clone, Copy)]
    enum M10StagedCheck {
        M10aProvUpdatedAndTainted,
        M10bKotlinPartitionCreated,
    }

    struct M10RollbackSpec<'a> {
        tag: &'static str,
        expect_fast_delta: bool,
        pre_disk: &'a BTreeMap<String, Vec<u8>>,
        pre_sources: &'a BTreeMap<String, Vec<u8>>,
        pre_inv: &'a KotlinPhysicalInventory,
        upd_sources: &'a BTreeMap<String, Vec<u8>>,
        next_inv: &'a KotlinPhysicalInventory,
        exp_pre_edges: &'a [ExpEdge],
        exp_pre_unres: &'a [ExpUnres],
        staged_check: M10StagedCheck,
    }

    fn per_file_resolution_fps(
        g: &priornoesis_graph::GraphIr,
    ) -> BTreeMap<String, (String, String, String, String)> {
        g.files
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    (
                        v.content_blake3.clone(),
                        v.body_fp.clone(),
                        v.resolution_fp.clone(),
                        format!("{:?}", v.resolution_completeness),
                    ),
                )
            })
            .collect()
    }

    fn assert_full_transactional_state_equal(
        label: &str,
        actual: &WorkspaceGraphBuilder,
        expected: &WorkspaceGraphBuilder,
        expected_inv_tuple: (&KotlinPhysicalInventory, bool, bool),
        failures: &mut Vec<String>,
    ) {
        if actual.graph() != expected.graph() {
            failures.push(format!("{label}: GraphIr mismatch after rollback"));
        }
        if actual.kotlin_inventory_state_for_test() != expected_inv_tuple {
            failures.push(format!(
                "{label}: kotlin_inventory_state mismatch: actual={:?} expected={expected_inv_tuple:?}",
                actual.kotlin_inventory_state_for_test()
            ));
        }
        if actual.cached_file_digests_for_test() != expected.cached_file_digests_for_test() {
            failures.push(format!("{label}: cached_file_digests mismatch after rollback"));
        }
        if actual.manifests_for_test() != expected.manifests_for_test() {
            failures.push(format!("{label}: manifests mismatch after rollback"));
        }
        if actual.graph().dependencies != expected.graph().dependencies {
            failures.push(format!("{label}: dependencies mismatch after rollback"));
        }
        if actual.graph().dependencies.unresolved_module_waiters
            != expected.graph().dependencies.unresolved_module_waiters
        {
            failures.push(format!("{label}: unresolved_module_waiters mismatch after rollback"));
        }
        if per_file_resolution_fps(actual.graph()) != per_file_resolution_fps(expected.graph()) {
            failures.push(format!("{label}: per-file resolution/body fingerprints mismatch after rollback"));
        }
    }

    fn verify_m10_rollback_5_modes(spec: &M10RollbackSpec<'_>, failures: &mut Vec<String>) {
        let tag = spec.tag;

        // Mode 1: Independent cold pre-state (Map + Dir equivalence)
        let ws_cold_pre = WorkspaceGraphBuilder::build_full_from_map_with_kotlin_inventory_for_test(
            spec.pre_sources,
            &BTreeMap::new(),
            spec.pre_inv,
        )
        .unwrap();
        let tmp_pre_dir = TempDir::new().unwrap();
        let ws_dir_pre_path = tmp_pre_dir.path().join("ws_pre");
        fs::create_dir_all(&ws_dir_pre_path).unwrap();
        write_disk_files(&ws_dir_pre_path, spec.pre_disk);
        let ws_dir_pre = WorkspaceGraphBuilder::build_full_from_dir(&ws_dir_pre_path).unwrap();
        assert_full_transactional_state_equal(
            &format!("{tag}/Mode1_Dir_vs_Map_pre"),
            &ws_dir_pre,
            &ws_cold_pre,
            (spec.pre_inv, true, spec.expect_fast_delta),
            failures,
        );
        collect_graph_oracles(
            tag,
            ws_cold_pre.graph(),
            &[],
            false,
            spec.exp_pre_edges,
            spec.exp_pre_unres,
            &[],
            &[],
            &[],
            None,
            &[],
            failures,
        );

        // Mode 5: Independent fresh-cold reconstruction of the unchanged pre-state (Map + Dir)
        let ws_cold_post = WorkspaceGraphBuilder::build_full_from_map_with_kotlin_inventory_for_test(
            spec.pre_sources,
            &BTreeMap::new(),
            spec.pre_inv,
        )
        .unwrap();
        let tmp_post_dir = TempDir::new().unwrap();
        let ws_dir_post_path = tmp_post_dir.path().join("ws_post");
        fs::create_dir_all(&ws_dir_post_path).unwrap();
        write_disk_files(&ws_dir_post_path, spec.pre_disk);
        let ws_dir_post = WorkspaceGraphBuilder::build_full_from_dir(&ws_dir_post_path).unwrap();
        assert_full_transactional_state_equal(
            &format!("{tag}/Mode5_Dir_vs_Map_post"),
            &ws_dir_post,
            &ws_cold_post,
            (spec.pre_inv, true, spec.expect_fast_delta),
            failures,
        );

        let check_staged = |merged: &priornoesis_graph::GraphIr| -> bool {
            match spec.staged_check {
                M10StagedCheck::M10aProvUpdatedAndTainted => {
                    let orig_b3 = ws_cold_pre
                        .graph()
                        .files
                        .get("src/main/kotlin/p/Prov.kt")
                        .map(|f| f.content_blake3.as_str());
                    let next_b3 = merged
                        .files
                        .get("src/main/kotlin/p/Prov.kt")
                        .map(|f| f.content_blake3.as_str());
                    orig_b3 != next_b3 && merged.edges.is_empty()
                }
                M10StagedCheck::M10bKotlinPartitionCreated => {
                    merged.files.contains_key("src/main/kotlin/p/App.kt")
                        && merged.files.contains_key("src/main/kotlin/p/Prov.kt")
                }
            }
        };

        // Mode 2: Live transactional rollback on freshly constructed builder (no clone substitution)
        let mut ws_live = WorkspaceGraphBuilder::build_full_from_map_with_kotlin_inventory_for_test(
            spec.pre_sources,
            &BTreeMap::new(),
            spec.pre_inv,
        )
        .unwrap();
        let mut live_saw_staged = false;
        reset_kotlin_thread_parse_stats();
        let live_err = ws_live
            .apply_changes_with_kotlin_inventory_and_post_check_for_test(
                spec.upd_sources,
                &BTreeSet::new(),
                &BTreeMap::new(),
                &BTreeSet::new(),
                Some(spec.next_inv),
                |merged| {
                    live_saw_staged = check_staged(merged);
                    Err(IrInvariantError::DanglingEdgeSource {
                        src: format!("{tag}_live_forced_rollback"),
                    })
                },
            )
            .unwrap_err();
        let live_parses = kotlin_thread_parse_stats().file_parse_calls;
        if !matches!(live_err, IrInvariantError::DanglingEdgeSource { .. }) {
            failures.push(format!("{tag}/Mode2: expected DanglingEdgeSource, got {live_err:?}"));
        }
        if !live_saw_staged {
            failures.push(format!("{tag}/Mode2: staged merged graph did not reflect attempted mutation"));
        }
        if ws_live.last_fast_delta_post_check_rollback_for_test() != spec.expect_fast_delta {
            failures.push(format!(
                "{tag}/Mode2: expected fast_delta_rollback={}, got {}",
                spec.expect_fast_delta,
                ws_live.last_fast_delta_post_check_rollback_for_test()
            ));
        }
        if spec.expect_fast_delta && live_parses != 1 {
            failures.push(format!("{tag}/Mode2: M10a expected 1 parse (0 consumer reparses), got {live_parses}"));
        }
        assert_full_transactional_state_equal(
            &format!("{tag}/Mode2_LiveRollback_vs_Mode5"),
            &ws_live,
            &ws_cold_post,
            (spec.pre_inv, true, spec.expect_fast_delta),
            failures,
        );

        // Mode 3: Persist actual SQLite pre-state, reopen & hydrate through production APIs (Hit & 0 parses)
        let tmp_db = TempDir::new().unwrap();
        let graphs_dir = tmp_db.path().join("graphs");
        let layout = GraphPublisher::layout_for_worktree(&ws_dir_pre_path, &graphs_dir).unwrap();
        let compat_key = IrCacheCompatKey::current_for_worktree(
            layout.worktree_id.clone(),
            enabled_implemented_langs_mask(),
            RESOLUTION_PROFILE_ID_V1,
        );
        let write_sts = IrCache::persist_workspace_snapshot_for_test(
            &layout,
            &compat_key,
            &ws_cold_pre,
            1,
            "00000000000000000000000000000000",
            IrCacheLimits::default(),
        )
        .unwrap();
        if write_sts != CacheWriteStatus::Written {
            failures.push(format!("{tag}/Mode3: expected CacheWriteStatus::Written, got {write_sts:?}"));
        }
        let snap_v2_before = {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
                .unwrap()
                .unwrap();
            db.load_snapshot_v2().unwrap().unwrap()
        };

        reset_kotlin_thread_parse_stats();
        let (hyd_opt, hyd_outcome, hyd_resets) = IrCache::load_and_hydrate_workspace_for_test(
            &layout,
            &compat_key,
            IrCacheLimits::default(),
        )
        .unwrap();
        let hyd_parses = kotlin_thread_parse_stats().file_parse_calls;
        if hyd_outcome != CacheLoadOutcome::Hit || hyd_resets != 0 || hyd_parses != 0 {
            failures.push(format!(
                "{tag}/Mode3: expected Hit, 0 resets, 0 parses; got {hyd_outcome:?}, resets={hyd_resets}, parses={hyd_parses}"
            ));
        }
        let mut ws_hyd = match hyd_opt {
            Some(b) => b,
            None => {
                failures.push(format!("{tag}/Mode3: load_and_hydrate returned None"));
                return;
            }
        };
        let empty_kt_inv = KotlinPhysicalInventory::default();
        let expected_hyd_inv_tuple: (&KotlinPhysicalInventory, bool, bool) = if spec.expect_fast_delta {
            (spec.pre_inv, true, true)
        } else {
            (&empty_kt_inv, false, false)
        };
        assert_full_transactional_state_equal(
            &format!("{tag}/Mode3_Hydrated_pre"),
            &ws_hyd,
            &ws_cold_pre,
            expected_hyd_inv_tuple,
            failures,
        );

        // Mode 4: Hydrated rollback on actual SQLite-hydrated builder
        if !expected_hyd_inv_tuple.1 {
            let err_unk = ws_hyd
                .apply_changes_with_kotlin_inventory_for_test(
                    spec.upd_sources,
                    &BTreeSet::new(),
                    &BTreeMap::new(),
                    &BTreeSet::new(),
                    None,
                )
                .unwrap_err();
            if !matches!(err_unk, IrInvariantError::DanglingEdgeSource { .. }) {
                failures.push(format!("{tag}/Mode4: unknown empty hydration expected fail-closed DanglingEdgeSource, got {err_unk:?}"));
            }
        }
        let mut hyd_saw_staged = false;
        reset_kotlin_thread_parse_stats();
        let hyd_err = ws_hyd
            .apply_changes_with_kotlin_inventory_and_post_check_for_test(
                spec.upd_sources,
                &BTreeSet::new(),
                &BTreeMap::new(),
                &BTreeSet::new(),
                Some(spec.next_inv),
                |merged| {
                    hyd_saw_staged = check_staged(merged);
                    Err(IrInvariantError::DanglingEdgeSource {
                        src: format!("{tag}_hydrated_forced_rollback"),
                    })
                },
            )
            .unwrap_err();
        let hyd_mut_parses = kotlin_thread_parse_stats().file_parse_calls;
        if !matches!(hyd_err, IrInvariantError::DanglingEdgeSource { .. }) {
            failures.push(format!("{tag}/Mode4: expected DanglingEdgeSource, got {hyd_err:?}"));
        }
        if !hyd_saw_staged {
            failures.push(format!("{tag}/Mode4: staged merged graph did not reflect attempted mutation"));
        }
        if ws_hyd.last_fast_delta_post_check_rollback_for_test() != spec.expect_fast_delta {
            failures.push(format!(
                "{tag}/Mode4: expected fast_delta_rollback={}, got {}",
                spec.expect_fast_delta,
                ws_hyd.last_fast_delta_post_check_rollback_for_test()
            ));
        }
        if spec.expect_fast_delta && hyd_mut_parses != 1 {
            failures.push(format!("{tag}/Mode4: M10a expected 1 parse (0 consumer reparses), got {hyd_mut_parses}"));
        }
        assert_full_transactional_state_equal(
            &format!("{tag}/Mode4_HydratedRollback_vs_Mode5"),
            &ws_hyd,
            &ws_cold_post,
            expected_hyd_inv_tuple,
            failures,
        );

        // Verify persisted SQLite snapshot state remains completely unchanged and re-hydrates Hit + 0 parses
        let snap_v2_after = {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
                .unwrap()
                .unwrap();
            db.load_snapshot_v2().unwrap().unwrap()
        };
        if snap_v2_after != snap_v2_before {
            failures.push(format!("{tag}/Mode4: persisted SQLite snapshot mutated after failed delta rollback"));
        }
        reset_kotlin_thread_parse_stats();
        let (rehyd_opt, rehyd_out, rehyd_resets) = IrCache::load_and_hydrate_workspace_for_test(
            &layout,
            &compat_key,
            IrCacheLimits::default(),
        )
        .unwrap();
        if rehyd_out != CacheLoadOutcome::Hit
            || rehyd_resets != 0
            || kotlin_thread_parse_stats().file_parse_calls != 0
            || rehyd_opt.as_ref().map(WorkspaceGraphBuilder::graph) != Some(ws_cold_post.graph())
        {
            failures.push(format!("{tag}/Mode4: SQLite rehydration after rollback failed: {rehyd_out:?} resets={rehyd_resets}"));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_5_mode_transition(
        tag: &str,
        pre_disk: &BTreeMap<String, Vec<u8>>,
        pre_sources: &BTreeMap<String, Vec<u8>>,
        pre_inv: &KotlinPhysicalInventory,
        post_disk: &BTreeMap<String, Vec<u8>>,
        post_sources: &BTreeMap<String, Vec<u8>>,
        post_inv: &KotlinPhysicalInventory,
        inventory_delta_is_none: bool,
        expect_zero_consumer_reparses: bool,
        expect_zero_total_reparses: bool,
        exp_post_edges: &[ExpEdge],
        exp_post_unres: &[ExpUnres],
        prohib_post_edges: &[ProhibEdge],
        mech_hint: &str,
        failures: &mut Vec<String>,
    ) {
        // Mode 1: Cold map & dir at pre_state
        let ws_cold_pre = WorkspaceGraphBuilder::build_full_from_map_with_kotlin_inventory_for_test(
            pre_sources,
            &BTreeMap::new(),
            pre_inv,
        )
        .unwrap();
        let tmp_pre_dir = TempDir::new().unwrap();
        let ws_dir_pre_path = tmp_pre_dir.path().join("ws_pre");
        fs::create_dir_all(&ws_dir_pre_path).unwrap();
        write_disk_files(&ws_dir_pre_path, pre_disk);
        let ws_dir_pre = WorkspaceGraphBuilder::build_full_from_dir(&ws_dir_pre_path).unwrap();
        if ws_dir_pre.graph() != ws_cold_pre.graph() {
            failures.push(format!("{tag}: Mode 1 Dir != Map at pre_state"));
        }

        // Mode 5: Cold map & dir at post_state
        let ws_cold_post = WorkspaceGraphBuilder::build_full_from_map_with_kotlin_inventory_for_test(
            post_sources,
            &BTreeMap::new(),
            post_inv,
        )
        .unwrap();
        let tmp_post_dir = TempDir::new().unwrap();
        let ws_dir_post_path = tmp_post_dir.path().join("ws_post");
        fs::create_dir_all(&ws_dir_post_path).unwrap();
        write_disk_files(&ws_dir_post_path, post_disk);
        let ws_dir_post = WorkspaceGraphBuilder::build_full_from_dir(&ws_dir_post_path).unwrap();
        if ws_dir_post.graph() != ws_cold_post.graph() {
            failures.push(format!("{tag}: Mode 5 Dir != Map at post_state"));
        }

        // Compute file delta
        let mut upd = BTreeMap::new();
        let mut rem = BTreeSet::new();
        for (k, v) in post_sources {
            if pre_sources.get(k) != Some(v) {
                upd.insert(k.clone(), v.clone());
            }
        }
        for k in pre_sources.keys() {
            if !post_sources.contains_key(k) {
                rem.insert(k.clone());
            }
        }
        let inv_arg = if inventory_delta_is_none {
            None
        } else {
            Some(post_inv)
        };

        // Mode 2: Live incremental delta on pre_state
        let mut ws_live = ws_cold_pre.clone();
        reset_kotlin_thread_parse_stats();
        let live_rep = ws_live
            .apply_changes_with_kotlin_inventory_for_test(
                &upd,
                &rem,
                &BTreeMap::new(),
                &BTreeSet::new(),
                inv_arg,
            )
            .unwrap();
        let live_parses = kotlin_thread_parse_stats().file_parse_calls;
        if ws_live.graph() != ws_cold_post.graph() {
            failures.push(format!("{tag}: Mode 2 Live incremental != Mode 5 Cold post"));
        }
        if expect_zero_total_reparses && (live_parses != 0 || !live_rep.reparsed_files.is_empty()) {
            failures.push(format!("{tag}: Mode 2 expected 0 total reparses, got calls={live_parses} files={:?}", live_rep.reparsed_files));
        }
        if expect_zero_consumer_reparses {
            for p in &live_rep.reparsed_files {
                if !upd.contains_key(p) {
                    failures.push(format!("{tag}: Mode 2 unexpectedly reparsed unmodified file '{p}'"));
                }
            }
        }

        // Mode 3: SQLite persist + fresh reopen + hydrate at pre_state (0 parses, Hit)
        let tmp_db = TempDir::new().unwrap();
        let graphs_dir = tmp_db.path().join("graphs");
        let layout = GraphPublisher::layout_for_worktree(&ws_dir_pre_path, &graphs_dir).unwrap();
        let compat_key = IrCacheCompatKey::current_for_worktree(
            layout.worktree_id.clone(),
            enabled_implemented_langs_mask(),
            RESOLUTION_PROFILE_ID_V1,
        );
        let ws_sts = IrCache::persist_workspace_snapshot_for_test(
            &layout,
            &compat_key,
            &ws_cold_pre,
            1,
            "00000000000000000000000000000000",
            IrCacheLimits::default(),
        )
        .unwrap();
        if ws_sts != CacheWriteStatus::Written {
            failures.push(format!("{tag}: Mode 3 expected CacheWriteStatus::Written, got {ws_sts:?}"));
        }

        reset_kotlin_thread_parse_stats();
        let (hyd_opt, outcome, _resets) = IrCache::load_and_hydrate_workspace_for_test(
            &layout,
            &compat_key,
            IrCacheLimits::default(),
        )
        .unwrap();
        let hyd_parses = kotlin_thread_parse_stats().file_parse_calls;
        if outcome != CacheLoadOutcome::Hit || hyd_parses != 0 {
            failures.push(format!("{tag}: Mode 3 pre-state expected Hit & 0 parses, got {outcome:?} / {hyd_parses}"));
        }
        let mut ws_hyd = match hyd_opt {
            Some(b) => b,
            None => {
                failures.push(format!("{tag}: Mode 3 pre-state load_and_hydrate returned None"));
                return;
            }
        };
        if ws_hyd.graph() != ws_cold_pre.graph() {
            failures.push(format!("{tag}: Mode 3 Hydrated pre != Mode 1 Cold pre"));
        }

        // Mode 4: Incremental mutation on freshly hydrated builder
        let pre_has_kotlin = pre_sources.keys().any(|p| p.ends_with(".kt"));
        let (_, pre_known, _) = ws_hyd.kotlin_inventory_state_for_test();
        if !pre_known && pre_has_kotlin {
            failures.push(format!("{tag}: Mode 4 non-empty Kotlin hydrated builder should have inventory_known=true"));
        }
        if !pre_known {
            // Unknown empty hydration contract (e.g., M9 State_E -> State_F): delta-only must fail closed
            let pre_snap = ws_hyd.graph().clone();
            let err = ws_hyd
                .apply_changes_with_kotlin_inventory_for_test(
                    &upd,
                    &rem,
                    &BTreeMap::new(),
                    &BTreeSet::new(),
                    None,
                )
                .unwrap_err();
            if !matches!(err, IrInvariantError::DanglingEdgeSource { .. }) {
                failures.push(format!("{tag}: Mode 4 unknown empty hydration expected DanglingEdgeSource, got {err:?}"));
            }
            if ws_hyd.graph() != &pre_snap {
                failures.push(format!("{tag}: Mode 4 unknown empty hydration failed delta mutated graph!"));
            }
            // Authoritative inventory recovery
            reset_kotlin_thread_parse_stats();
            ws_hyd
                .apply_changes_with_kotlin_inventory_for_test(
                    &upd,
                    &rem,
                    &BTreeMap::new(),
                    &BTreeSet::new(),
                    Some(post_inv),
                )
                .unwrap();
        } else {
            reset_kotlin_thread_parse_stats();
            let hyd_rep = ws_hyd
                .apply_changes_with_kotlin_inventory_for_test(
                    &upd,
                    &rem,
                    &BTreeMap::new(),
                    &BTreeSet::new(),
                    inv_arg,
                )
                .unwrap();
            let hyd_mut_parses = kotlin_thread_parse_stats().file_parse_calls;
            if expect_zero_total_reparses && (hyd_mut_parses != 0 || !hyd_rep.reparsed_files.is_empty()) {
                failures.push(format!("{tag}: Mode 4 expected 0 total reparses, got calls={hyd_mut_parses} files={:?}", hyd_rep.reparsed_files));
            }
            if expect_zero_consumer_reparses {
                for p in &hyd_rep.reparsed_files {
                    if !upd.contains_key(p) {
                        failures.push(format!("{tag}: Mode 4 unexpectedly reparsed unmodified file '{p}'"));
                    }
                }
            }
        }
        if ws_hyd.graph() != ws_cold_post.graph() {
            failures.push(format!("{tag}: Mode 4 Hydrated+delta != Mode 5 Cold post"));
        }

        // Also verify Mode 3 SQLite round-trip at post_state (0 parses, Hit)
        let tmp_post_db = TempDir::new().unwrap();
        let layout_post = GraphPublisher::layout_for_worktree(&ws_dir_post_path, &tmp_post_db.path().join("g2")).unwrap();
        let compat_post = IrCacheCompatKey::current_for_worktree(
            layout_post.worktree_id.clone(),
            enabled_implemented_langs_mask(),
            RESOLUTION_PROFILE_ID_V1,
        );
        IrCache::persist_workspace_snapshot_for_test(
            &layout_post,
            &compat_post,
            &ws_cold_post,
            1,
            "11111111111111111111111111111111",
            IrCacheLimits::default(),
        )
        .unwrap();
        reset_kotlin_thread_parse_stats();
        let (hyd_post_opt, post_out, _) = IrCache::load_and_hydrate_workspace_for_test(
            &layout_post,
            &compat_post,
            IrCacheLimits::default(),
        )
        .unwrap();
        if post_out != CacheLoadOutcome::Hit || kotlin_thread_parse_stats().file_parse_calls != 0 {
            failures.push(format!("{tag}: Mode 3 post-state expected Hit & 0 parses, got {post_out:?}"));
        }
        if let Some(hp) = hyd_post_opt {
            if hp.graph() != ws_cold_post.graph() {
                failures.push(format!("{tag}: Mode 3 Hydrated post != Mode 5 Cold post"));
            }
        } else {
            failures.push(format!("{tag}: Mode 3 post-state returned None"));
        }

        // Post-state oracle checks & waiter / file_deps checks
        collect_graph_oracles(
            tag,
            ws_cold_post.graph(),
            &[],
            false,
            exp_post_edges,
            exp_post_unres,
            prohib_post_edges,
            &[],
            &[],
            None,
            &[],
            failures,
        );

        let pre_waiters = &ws_cold_pre.graph().dependencies.unresolved_module_waiters;
        let post_waiters = &ws_cold_post.graph().dependencies.unresolved_module_waiters;
        if mech_hint.contains("kt:mod_taint:") && !post_waiters.keys().any(|k| k.starts_with("kt:mod_taint:")) {
            failures.push(format!("{tag}: expected kt:mod_taint: waiter in post state; post={post_waiters:?}"));
        }
        if mech_hint.contains("kt:root_java:") && !post_waiters.keys().any(|k| k.starts_with("kt:root_java:")) {
            failures.push(format!("{tag}: expected kt:root_java: waiter in post state; post={post_waiters:?}"));
        }
        if mech_hint.contains("kt:root_rej:") && !post_waiters.keys().any(|k| k.starts_with("kt:root_rej:")) {
            failures.push(format!("{tag}: expected kt:root_rej: waiter in post state; post={post_waiters:?}"));
        }
        if mech_hint.contains("kt:fqn:q.fn") && !pre_waiters.contains_key("kt:fqn:q.fn") {
            failures.push(format!("{tag}: expected kt:fqn:q.fn waiter in pre state; pre={pre_waiters:?}"));
        }
        if mech_hint.contains("kt:pkg:p.alpha") && !(pre_waiters.contains_key("kt:pkg:p.alpha") || post_waiters.contains_key("kt:pkg:p.alpha")) {
            failures.push(format!("{tag}: expected kt:pkg:p.alpha waiter; pre={pre_waiters:?} post={post_waiters:?}"));
        }
        if mech_hint.contains("kt:pkg:app.fmt") && !(pre_waiters.contains_key("kt:pkg:app.fmt") || post_waiters.contains_key("kt:pkg:app.fmt")) {
            failures.push(format!("{tag}: expected kt:pkg:app.fmt waiter; pre={pre_waiters:?} post={post_waiters:?}"));
        }
    }

    #[test]
    fn p2c1_kotlin_m1_to_m12_59_states_5_mode_equality() {
        let mut failures: Vec<String> = Vec::new();
        // M1: KMP sibling .kt taint (admitted & rejected)
        // M1 transition 0: S0 -> S1_admitted_kmp
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/commonMain/kotlin/p/Kmp.kt".to_string(), "package p\nfun kmp() {}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/commonMain/kotlin/p/Kmp.kt".to_string(), "package p\nfun kmp() {}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M1.S0->S1_admitted_kmp",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                ],
                &[
                    ExpUnres { file: "src/main/kotlin/p/App.kt", enclosing_symbol: Some("src/main/kotlin/p/App.kt::main#function#4346a6c95410169c"), line: 3, kind: "Call", raw_target: "ping", reason: "UnsupportedBuildConfig", detail: Some("kmp_module_taint"), candidates: &[] },
                ],
                &[
                    ProhibEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/p/Prov.kt::ping#function#4346a6c95410169c", rel: "Calls", site_line: None },
                ],
                "kt:mod_taint: waiter + file_deps",
                &mut failures,
            );
        }
        // M1 transition 1: S1_admitted_kmp -> S2_restored
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/commonMain/kotlin/p/Kmp.kt".to_string(), "package p\nfun kmp() {}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/commonMain/kotlin/p/Kmp.kt".to_string(), "package p\nfun kmp() {}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M1.S1_admitted_kmp->S2_restored",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                    ExpEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/p/Prov.kt::ping#function#4346a6c95410169c", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/p/App.kt", line: 3 },
                ],
                &[
                ],
                &[
                ],
                "file_deps removal",
                &mut failures,
            );
        }
        // M1 transition 2: S0 -> S1_rejected_kmp
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/commonMain/kotlin/p/BadKmp.kt".to_string(), vec![0xef, 0xbb, 0xbf, 0x70, 0x61, 0x63, 0x6b, 0x61, 0x67, 0x65, 0x20, 0x70, 0x0a]);
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut post_inv = KotlinPhysicalInventory::default();
            post_inv.rejected_kt_paths.insert("src/commonMain/kotlin/p/BadKmp.kt".to_string());
            verify_5_mode_transition(
                "M1.S0->S1_rejected_kmp",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                false,
                true,
                false,
                &[
                ],
                &[
                    ExpUnres { file: "src/main/kotlin/p/App.kt", enclosing_symbol: Some("src/main/kotlin/p/App.kt::main#function#4346a6c95410169c"), line: 3, kind: "Call", raw_target: "ping", reason: "UnsupportedBuildConfig", detail: Some("kmp_module_taint"), candidates: &[] },
                ],
                &[
                    ProhibEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/p/Prov.kt::ping#function#4346a6c95410169c", rel: "Calls", site_line: None },
                ],
                "inventory_delta + kt:mod_taint:",
                &mut failures,
            );
        }
        // M1 transition 3: S1_rejected_kmp -> S2_restored
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/commonMain/kotlin/p/BadKmp.kt".to_string(), vec![0xef, 0xbb, 0xbf, 0x70, 0x61, 0x63, 0x6b, 0x61, 0x67, 0x65, 0x20, 0x70, 0x0a]);
            pre_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut pre_inv = KotlinPhysicalInventory::default();
            pre_inv.rejected_kt_paths.insert("src/commonMain/kotlin/p/BadKmp.kt".to_string());
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M1.S1_rejected_kmp->S2_restored",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                false,
                true,
                false,
                &[
                    ExpEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/p/Prov.kt::ping#function#4346a6c95410169c", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/p/App.kt", line: 3 },
                ],
                &[
                ],
                &[
                ],
                "inventory_delta restoration",
                &mut failures,
            );
        }
        // M2: expect/actual taint (classified and unclassified witnesses + restoration)
        // M2 transition 0: S0 -> S1_classified_expect
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Stub.kt".to_string(), "package p\nexpect fun stub(): Int\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Stub.kt".to_string(), "package p\nexpect fun stub(): Int\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M2.S0->S1_classified_expect",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                ],
                &[
                    ExpUnres { file: "src/main/kotlin/p/App.kt", enclosing_symbol: Some("src/main/kotlin/p/App.kt::main#function#4346a6c95410169c"), line: 3, kind: "Call", raw_target: "ping", reason: "UnsupportedBuildConfig", detail: Some("expect_actual_taint"), candidates: &[] },
                ],
                &[
                    ProhibEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/p/Prov.kt::ping#function#4346a6c95410169c", rel: "Calls", site_line: None },
                ],
                "provider_fp + kt:mod_taint:",
                &mut failures,
            );
        }
        // M2 transition 1: S1_classified_expect -> S2_restored
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Stub.kt".to_string(), "package p\nexpect fun stub(): Int\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Stub.kt".to_string(), "package p\nexpect fun stub(): Int\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M2.S1_classified_expect->S2_restored",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                    ExpEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/p/Prov.kt::ping#function#4346a6c95410169c", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/p/App.kt", line: 3 },
                ],
                &[
                ],
                &[
                ],
                "file_deps removal",
                &mut failures,
            );
        }
        // M2 transition 2: S0 -> S1_classified_actual
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Stub.kt".to_string(), "package p\nactual fun stub(): Int = 1\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Stub.kt".to_string(), "package p\nactual fun stub(): Int = 1\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M2.S0->S1_classified_actual",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                ],
                &[
                    ExpUnres { file: "src/main/kotlin/p/App.kt", enclosing_symbol: Some("src/main/kotlin/p/App.kt::main#function#4346a6c95410169c"), line: 3, kind: "Call", raw_target: "ping", reason: "UnsupportedBuildConfig", detail: Some("expect_actual_taint"), candidates: &[] },
                ],
                &[
                    ProhibEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/p/Prov.kt::ping#function#4346a6c95410169c", rel: "Calls", site_line: None },
                ],
                "provider_fp + kt:mod_taint:",
                &mut failures,
            );
        }
        // M2 transition 3: S1_classified_actual -> S2_restored
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Stub.kt".to_string(), "package p\nactual fun stub(): Int = 1\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Stub.kt".to_string(), "package p\nactual fun stub(): Int = 1\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M2.S1_classified_actual->S2_restored",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                    ExpEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/p/Prov.kt::ping#function#4346a6c95410169c", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/p/App.kt", line: 3 },
                ],
                &[
                ],
                &[
                ],
                "file_deps removal",
                &mut failures,
            );
        }
        // M2 transition 4: S0 -> S1_unclassified_expect
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("custom/Stub.kt".to_string(), "package p\nexpect fun stub(): Int\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("custom/Stub.kt".to_string(), "package p\nexpect fun stub(): Int\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M2.S0->S1_unclassified_expect",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                ],
                &[
                    ExpUnres { file: "src/main/kotlin/p/App.kt", enclosing_symbol: Some("src/main/kotlin/p/App.kt::main#function#4346a6c95410169c"), line: 3, kind: "Call", raw_target: "ping", reason: "UnsupportedBuildConfig", detail: Some("expect_actual_taint"), candidates: &[] },
                ],
                &[
                    ProhibEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/p/Prov.kt::ping#function#4346a6c95410169c", rel: "Calls", site_line: None },
                ],
                "provider_fp + kt:mod_taint:",
                &mut failures,
            );
        }
        // M2 transition 5: S1_unclassified_expect -> S2_restored
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("custom/Stub.kt".to_string(), "package p\nexpect fun stub(): Int\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("custom/Stub.kt".to_string(), "package p\nexpect fun stub(): Int\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M2.S1_unclassified_expect->S2_restored",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                    ExpEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/p/Prov.kt::ping#function#4346a6c95410169c", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/p/App.kt", line: 3 },
                ],
                &[
                ],
                &[
                ],
                "file_deps removal",
                &mut failures,
            );
        }
        // M2 transition 6: S0 -> S1_unclassified_actual
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("custom/Stub.kt".to_string(), "package p\nactual fun stub(): Int = 1\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("custom/Stub.kt".to_string(), "package p\nactual fun stub(): Int = 1\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M2.S0->S1_unclassified_actual",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                ],
                &[
                    ExpUnres { file: "src/main/kotlin/p/App.kt", enclosing_symbol: Some("src/main/kotlin/p/App.kt::main#function#4346a6c95410169c"), line: 3, kind: "Call", raw_target: "ping", reason: "UnsupportedBuildConfig", detail: Some("expect_actual_taint"), candidates: &[] },
                ],
                &[
                    ProhibEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/p/Prov.kt::ping#function#4346a6c95410169c", rel: "Calls", site_line: None },
                ],
                "provider_fp + kt:mod_taint:",
                &mut failures,
            );
        }
        // M2 transition 7: S1_unclassified_actual -> S2_restored
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("custom/Stub.kt".to_string(), "package p\nactual fun stub(): Int = 1\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("custom/Stub.kt".to_string(), "package p\nactual fun stub(): Int = 1\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M2.S1_unclassified_actual->S2_restored",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                    ExpEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/p/Prov.kt::ping#function#4346a6c95410169c", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/p/App.kt", line: 3 },
                ],
                &[
                ],
                &[
                ],
                "file_deps removal",
                &mut failures,
            );
        }
        // M3: Java-context path-only taint (0 Java byte reads)
        // M3 transition 0: S0 -> S1_java
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/java/p/Peer.java".to_string(), "package p; class Peer {}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/java/p/Peer.java".to_string(), "package p; class Peer {}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut post_inv = KotlinPhysicalInventory::default();
            post_inv.colocated_java_paths.insert("src/main/java/p/Peer.java".to_string());
            verify_5_mode_transition(
                "M3.S0->S1_java",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                false,
                true,
                false,
                &[
                ],
                &[
                    ExpUnres { file: "src/main/kotlin/p/App.kt", enclosing_symbol: Some("src/main/kotlin/p/App.kt::main#function#4346a6c95410169c"), line: 3, kind: "Call", raw_target: "ping", reason: "UnsupportedBuildConfig", detail: Some("colocated_java_sources_unsupported"), candidates: &[] },
                ],
                &[
                    ProhibEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/p/Prov.kt::ping#function#4346a6c95410169c", rel: "Calls", site_line: None },
                ],
                "inventory_delta + kt:root_java:",
                &mut failures,
            );
        }
        // M3 transition 1: S1_java -> S2_restored
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/java/p/Peer.java".to_string(), "package p; class Peer {}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/java/p/Peer.java".to_string(), "package p; class Peer {}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut pre_inv = KotlinPhysicalInventory::default();
            pre_inv.colocated_java_paths.insert("src/main/java/p/Peer.java".to_string());
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M3.S1_java->S2_restored",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                false,
                true,
                false,
                &[
                    ExpEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/p/Prov.kt::ping#function#4346a6c95410169c", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/p/App.kt", line: 3 },
                ],
                &[
                ],
                &[
                ],
                "inventory_delta restoration",
                &mut failures,
            );
        }
        // M4: Independent rejected .kt inventory-only mutation AND admission flip
        // M4 transition 0: S0 -> S1_inv_only_bad_kt
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Bad.kt".to_string(), vec![0xef, 0xbb, 0xbf, 0x70, 0x61, 0x63, 0x6b, 0x61, 0x67, 0x65, 0x20, 0x70, 0x0a]);
            post_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut post_inv = KotlinPhysicalInventory::default();
            post_inv.rejected_kt_paths.insert("src/main/kotlin/p/Bad.kt".to_string());
            verify_5_mode_transition(
                "M4.S0->S1_inv_only_bad_kt",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                false,
                true,
                true,
                &[
                ],
                &[
                    ExpUnres { file: "src/main/kotlin/p/App.kt", enclosing_symbol: Some("src/main/kotlin/p/App.kt::main#function#4346a6c95410169c"), line: 3, kind: "Call", raw_target: "ping", reason: "UnsupportedBuildConfig", detail: Some("rejected_kotlin_sources_in_root"), candidates: &[] },
                ],
                &[
                    ProhibEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/p/Prov.kt::ping#function#4346a6c95410169c", rel: "Calls", site_line: None },
                ],
                "inventory_delta + kt:root_rej: (0 total Kotlin reparses)",
                &mut failures,
            );
        }
        // M4 transition 1: S1_inv_only_bad_kt -> S2_restored
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Bad.kt".to_string(), vec![0xef, 0xbb, 0xbf, 0x70, 0x61, 0x63, 0x6b, 0x61, 0x67, 0x65, 0x20, 0x70, 0x0a]);
            pre_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut pre_inv = KotlinPhysicalInventory::default();
            pre_inv.rejected_kt_paths.insert("src/main/kotlin/p/Bad.kt".to_string());
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M4.S1_inv_only_bad_kt->S2_restored",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                false,
                true,
                true,
                &[
                    ExpEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/p/Prov.kt::ping#function#4346a6c95410169c", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/p/App.kt", line: 3 },
                ],
                &[
                ],
                &[
                ],
                "inventory_delta restoration (0 total Kotlin reparses)",
                &mut failures,
            );
        }
        // M4 transition 2: S0 -> S1_bom_admission_flip
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), vec![0xef, 0xbb, 0xbf, 0x70, 0x61, 0x63, 0x6b, 0x61, 0x67, 0x65, 0x20, 0x70, 0x0a, 0x66, 0x75, 0x6e, 0x20, 0x70, 0x69, 0x6e, 0x67, 0x28, 0x29, 0x20, 0x7b, 0x7d, 0x0a]);
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            let mut post_inv = KotlinPhysicalInventory::default();
            post_inv.rejected_kt_paths.insert("src/main/kotlin/p/Prov.kt".to_string());
            verify_5_mode_transition(
                "M4.S0->S1_bom_admission_flip",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                false,
                true,
                false,
                &[
                ],
                &[
                    ExpUnres { file: "src/main/kotlin/p/App.kt", enclosing_symbol: Some("src/main/kotlin/p/App.kt::main#function#4346a6c95410169c"), line: 3, kind: "Call", raw_target: "ping", reason: "UnsupportedBuildConfig", detail: Some("rejected_kotlin_sources_in_root"), candidates: &[] },
                ],
                &[
                    ProhibEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/p/Prov.kt::ping#function#4346a6c95410169c", rel: "Calls", site_line: None },
                ],
                "admission flip + kt:root_rej:",
                &mut failures,
            );
        }
        // M4 transition 3: S1_bom_admission_flip -> S2_restored
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), vec![0xef, 0xbb, 0xbf, 0x70, 0x61, 0x63, 0x6b, 0x61, 0x67, 0x65, 0x20, 0x70, 0x0a, 0x66, 0x75, 0x6e, 0x20, 0x70, 0x69, 0x6e, 0x67, 0x28, 0x29, 0x20, 0x7b, 0x7d, 0x0a]);
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            let mut pre_inv = KotlinPhysicalInventory::default();
            pre_inv.rejected_kt_paths.insert("src/main/kotlin/p/Prov.kt".to_string());
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M4.S1_bom_admission_flip->S2_restored",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                false,
                true,
                false,
                &[
                    ExpEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/p/Prov.kt::ping#function#4346a6c95410169c", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/p/App.kt", line: 3 },
                ],
                &[
                ],
                &[
                ],
                "admission restoration",
                &mut failures,
            );
        }
        // M5: Root/module reassignment by file rename (mod-a -> mod-b -> build/ Unclassified -> restoration)
        // M5 transition 0: S0_mod_a -> S1_mod_b
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("mod-a/src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("mod-a/src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("mod-a/src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_sources.insert("mod-a/src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("mod-a/src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_all_disk.insert("mod-b/src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("mod-a/src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_sources.insert("mod-b/src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M5.S0_mod_a->S1_mod_b",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                ],
                &[
                    ExpUnres { file: "mod-a/src/main/kotlin/p/App.kt", enclosing_symbol: Some("mod-a/src/main/kotlin/p/App.kt::main#function#4346a6c95410169c"), line: 3, kind: "Call", raw_target: "ping", reason: "ExternalOrMissingModule", detail: None, candidates: &[] },
                ],
                &[
                    ProhibEdge { src: "mod-a/src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "mod-b/src/main/kotlin/p/Prov.kt::ping#function#4346a6c95410169c", rel: "Calls", site_line: None },
                ],
                "file_deps + kt:pkg: waiter",
                &mut failures,
            );
        }
        // M5 transition 1: S1_mod_b -> S2_unclassified_prov
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("mod-a/src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("mod-b/src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("mod-a/src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_sources.insert("mod-b/src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("build/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            post_all_disk.insert("mod-a/src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("build/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            post_sources.insert("mod-a/src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M5.S1_mod_b->S2_unclassified_prov",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                ],
                &[
                    ExpUnres { file: "mod-a/src/main/kotlin/p/App.kt", enclosing_symbol: Some("mod-a/src/main/kotlin/p/App.kt::main#function#4346a6c95410169c"), line: 3, kind: "Call", raw_target: "ping", reason: "ExternalOrMissingModule", detail: None, candidates: &[] },
                ],
                &[
                    ProhibEdge { src: "mod-a/src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "build/Prov.kt::ping#function#4346a6c95410169c", rel: "Calls", site_line: None },
                ],
                "unclassified prov excluded from M-CONV",
                &mut failures,
            );
        }
        // M5 transition 2: S2_unclassified_prov -> S3_restored_mod_a
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("build/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            pre_all_disk.insert("mod-a/src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("build/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            pre_sources.insert("mod-a/src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("mod-a/src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_all_disk.insert("mod-a/src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("mod-a/src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_sources.insert("mod-a/src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M5.S2_unclassified_prov->S3_restored_mod_a",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                    ExpEdge { src: "mod-a/src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "mod-a/src/main/kotlin/p/Prov.kt::ping#function#4346a6c95410169c", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "mod-a/src/main/kotlin/p/App.kt", line: 3 },
                ],
                &[
                ],
                &[
                ],
                "kt:pkg: waiter wakeup",
                &mut failures,
            );
        }
        // M6: Import precedence, generic blocker & restoration
        // M6 transition 0: S0_local -> S1_imported
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/app/App.kt".to_string(), "package app\nfun work(x: Int) {}\nfun run(x: Int) {\n    work(x)\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/tools/Tools.kt".to_string(), "package tools\nfun work(x: Int) {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/app/App.kt".to_string(), "package app\nfun work(x: Int) {}\nfun run(x: Int) {\n    work(x)\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/tools/Tools.kt".to_string(), "package tools\nfun work(x: Int) {}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/app/App.kt".to_string(), "package app\nimport tools.work\nfun work(x: Int) {}\nfun run(x: Int) {\n    work(x)\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/tools/Tools.kt".to_string(), "package tools\nfun work(x: Int) {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/app/App.kt".to_string(), "package app\nimport tools.work\nfun work(x: Int) {}\nfun run(x: Int) {\n    work(x)\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/tools/Tools.kt".to_string(), "package tools\nfun work(x: Int) {}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M6.S0_local->S1_imported",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                false,
                false,
                &[
                    ExpEdge { src: "src/main/kotlin/app/App.kt::run#function#ae627f7294681b60", dst: "src/main/kotlin/tools/Tools.kt::work#function#ae627f7294681b60", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::ImportedDirectCall, site_file: "src/main/kotlin/app/App.kt", line: 5 },
                ],
                &[
                ],
                &[
                    ProhibEdge { src: "src/main/kotlin/app/App.kt::run#function#ae627f7294681b60", dst: "src/main/kotlin/app/App.kt::work#function#ae627f7294681b60", rel: "Calls", site_line: None },
                ],
                "consumer edit + L3a > L3b",
                &mut failures,
            );
        }
        // M6 transition 1: S1_imported -> S2_generic_blocker
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/app/App.kt".to_string(), "package app\nimport tools.work\nfun work(x: Int) {}\nfun run(x: Int) {\n    work(x)\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/tools/Tools.kt".to_string(), "package tools\nfun work(x: Int) {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/app/App.kt".to_string(), "package app\nimport tools.work\nfun work(x: Int) {}\nfun run(x: Int) {\n    work(x)\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/tools/Tools.kt".to_string(), "package tools\nfun work(x: Int) {}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/app/App.kt".to_string(), "package app\nimport tools.work\nfun work(x: Int) {}\nfun run(x: Int) {\n    work(x)\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/tools/Tools.kt".to_string(), "package tools\nfun <T> work(x: T) {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/app/App.kt".to_string(), "package app\nimport tools.work\nfun work(x: Int) {}\nfun run(x: Int) {\n    work(x)\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/tools/Tools.kt".to_string(), "package tools\nfun <T> work(x: T) {}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M6.S1_imported->S2_generic_blocker",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                ],
                &[
                    ExpUnres { file: "src/main/kotlin/app/App.kt", enclosing_symbol: Some("src/main/kotlin/app/App.kt::run#function#ae627f7294681b60"), line: 5, kind: "Call", raw_target: "work", reason: "DynamicCallee", detail: None, candidates: &[] },
                ],
                &[
                    ProhibEdge { src: "src/main/kotlin/app/App.kt::run#function#ae627f7294681b60", dst: "src/main/kotlin/app/App.kt::work#function#ae627f7294681b60", rel: "Calls", site_line: None },
                ],
                "provider resolution_fp + file_deps",
                &mut failures,
            );
        }
        // M6 transition 2: S2_generic_blocker -> S3_restored_imported
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/app/App.kt".to_string(), "package app\nimport tools.work\nfun work(x: Int) {}\nfun run(x: Int) {\n    work(x)\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/tools/Tools.kt".to_string(), "package tools\nfun <T> work(x: T) {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/app/App.kt".to_string(), "package app\nimport tools.work\nfun work(x: Int) {}\nfun run(x: Int) {\n    work(x)\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/tools/Tools.kt".to_string(), "package tools\nfun <T> work(x: T) {}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/app/App.kt".to_string(), "package app\nimport tools.work\nfun work(x: Int) {}\nfun run(x: Int) {\n    work(x)\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/tools/Tools.kt".to_string(), "package tools\nfun work(x: Int) {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/app/App.kt".to_string(), "package app\nimport tools.work\nfun work(x: Int) {}\nfun run(x: Int) {\n    work(x)\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/tools/Tools.kt".to_string(), "package tools\nfun work(x: Int) {}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M6.S2_generic_blocker->S3_restored_imported",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                    ExpEdge { src: "src/main/kotlin/app/App.kt::run#function#ae627f7294681b60", dst: "src/main/kotlin/tools/Tools.kt::work#function#ae627f7294681b60", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::ImportedDirectCall, site_file: "src/main/kotlin/app/App.kt", line: 5 },
                ],
                &[
                ],
                &[
                    ProhibEdge { src: "src/main/kotlin/app/App.kt::run#function#ae627f7294681b60", dst: "src/main/kotlin/app/App.kt::work#function#ae627f7294681b60", rel: "Calls", site_line: None },
                ],
                "provider resolution_fp + file_deps restoration",
                &mut failures,
            );
        }
        // M6 transition 3: S2_generic_blocker -> S3_restored_local
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/app/App.kt".to_string(), "package app\nimport tools.work\nfun work(x: Int) {}\nfun run(x: Int) {\n    work(x)\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/tools/Tools.kt".to_string(), "package tools\nfun <T> work(x: T) {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/app/App.kt".to_string(), "package app\nimport tools.work\nfun work(x: Int) {}\nfun run(x: Int) {\n    work(x)\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/tools/Tools.kt".to_string(), "package tools\nfun <T> work(x: T) {}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/app/App.kt".to_string(), "package app\nfun work(x: Int) {}\nfun run(x: Int) {\n    work(x)\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/tools/Tools.kt".to_string(), "package tools\nfun <T> work(x: T) {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/app/App.kt".to_string(), "package app\nfun work(x: Int) {}\nfun run(x: Int) {\n    work(x)\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/tools/Tools.kt".to_string(), "package tools\nfun <T> work(x: T) {}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M6.S2_generic_blocker->S3_restored_local",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                false,
                false,
                &[
                    ExpEdge { src: "src/main/kotlin/app/App.kt::run#function#ae627f7294681b60", dst: "src/main/kotlin/app/App.kt::work#function#ae627f7294681b60", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/app/App.kt", line: 4 },
                ],
                &[
                ],
                &[
                ],
                "consumer import removal restores L3b",
                &mut failures,
            );
        }
        // M7: Visibility AND class/member modality transitions
        // M7 transition 0: S0_public -> S1_internal
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\ninternal fun ping() {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\ninternal fun ping() {}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M7.S0_public->S1_internal",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                ],
                &[
                    ExpUnres { file: "src/main/kotlin/p/App.kt", enclosing_symbol: Some("src/main/kotlin/p/App.kt::main#function#4346a6c95410169c"), line: 3, kind: "Call", raw_target: "ping", reason: "UnsupportedBuildConfig", detail: Some("internal_visibility_unproven_module"), candidates: &[] },
                ],
                &[
                    ProhibEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/p/Prov.kt::ping#function#4346a6c95410169c", rel: "Calls", site_line: None },
                ],
                "provider_fp + file_deps",
                &mut failures,
            );
        }
        // M7 transition 1: S1_internal -> S2_restored_vis
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\ninternal fun ping() {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\ninternal fun ping() {}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M7.S1_internal->S2_restored_vis",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                    ExpEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/p/Prov.kt::ping#function#4346a6c95410169c", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/p/App.kt", line: 3 },
                ],
                &[
                ],
                &[
                ],
                "provider_fp + file_deps",
                &mut failures,
            );
        }
        // M7 transition 2: S0_open_class -> S1_final_class
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/p/Base.kt".to_string(), "package p\nopen class Base\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Sub.kt".to_string(), "package p\nclass Sub : Base()\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/p/Base.kt".to_string(), "package p\nopen class Base\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Sub.kt".to_string(), "package p\nclass Sub : Base()\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/p/Base.kt".to_string(), "package p\nclass Base\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Sub.kt".to_string(), "package p\nclass Sub : Base()\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/p/Base.kt".to_string(), "package p\nclass Base\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Sub.kt".to_string(), "package p\nclass Sub : Base()\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M7.S0_open_class->S1_final_class",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                ],
                &[
                    ExpUnres { file: "src/main/kotlin/p/Sub.kt", enclosing_symbol: Some("src/main/kotlin/p/Sub.kt::Sub#class"), line: 2, kind: "Inheritance", raw_target: "Base", reason: "UnsupportedBuildConfig", detail: Some("kotlin_final_superclass_blocker"), candidates: &[] },
                ],
                &[
                    ProhibEdge { src: "src/main/kotlin/p/Sub.kt::Sub#class", dst: "src/main/kotlin/p/Base.kt::Base#class", rel: "Inherits", site_line: None },
                ],
                "provider_fp + file_deps",
                &mut failures,
            );
        }
        // M7 transition 3: S1_final_class -> S2_restored_class
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/p/Base.kt".to_string(), "package p\nclass Base\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Sub.kt".to_string(), "package p\nclass Sub : Base()\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/p/Base.kt".to_string(), "package p\nclass Base\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Sub.kt".to_string(), "package p\nclass Sub : Base()\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/p/Base.kt".to_string(), "package p\nopen class Base\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Sub.kt".to_string(), "package p\nclass Sub : Base()\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/p/Base.kt".to_string(), "package p\nopen class Base\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Sub.kt".to_string(), "package p\nclass Sub : Base()\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M7.S1_final_class->S2_restored_class",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                    ExpEdge { src: "src/main/kotlin/p/Sub.kt::Sub#class", dst: "src/main/kotlin/p/Base.kt::Base#class", rel: "Inherits", conf: "Extracted", provenance: EdgeProvenanceKind::ExplicitClassBase, site_file: "src/main/kotlin/p/Sub.kt", line: 2 },
                ],
                &[
                ],
                &[
                ],
                "provider_fp + file_deps",
                &mut failures,
            );
        }
        // M7 transition 4: S0_final_method -> S1_open_method
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/p/Svc.kt".to_string(), "package p\nopen class Svc {\n    fun ping() {}\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Use.kt".to_string(), "package p\nfun go(s: Svc) {\n    s.ping()\n}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/p/Svc.kt".to_string(), "package p\nopen class Svc {\n    fun ping() {}\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Use.kt".to_string(), "package p\nfun go(s: Svc) {\n    s.ping()\n}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/p/Svc.kt".to_string(), "package p\nopen class Svc {\n    open fun ping() {}\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Use.kt".to_string(), "package p\nfun go(s: Svc) {\n    s.ping()\n}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/p/Svc.kt".to_string(), "package p\nopen class Svc {\n    open fun ping() {}\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Use.kt".to_string(), "package p\nfun go(s: Svc) {\n    s.ping()\n}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M7.S0_final_method->S1_open_method",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                ],
                &[
                    ExpUnres { file: "src/main/kotlin/p/Use.kt", enclosing_symbol: Some("src/main/kotlin/p/Use.kt::go#function#08e2f91b173b4580"), line: 3, kind: "Call", raw_target: "s.ping", reason: "DynamicReceiver", detail: None, candidates: &[] },
                ],
                &[
                    ProhibEdge { src: "src/main/kotlin/p/Use.kt::go#function#08e2f91b173b4580", dst: "src/main/kotlin/p/Svc.kt::Svc.ping#method#4346a6c95410169c", rel: "Calls", site_line: None },
                ],
                "provider_fp + file_deps",
                &mut failures,
            );
        }
        // M7 transition 5: S1_open_method -> S2_restored_method
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/p/Svc.kt".to_string(), "package p\nopen class Svc {\n    open fun ping() {}\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Use.kt".to_string(), "package p\nfun go(s: Svc) {\n    s.ping()\n}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/p/Svc.kt".to_string(), "package p\nopen class Svc {\n    open fun ping() {}\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Use.kt".to_string(), "package p\nfun go(s: Svc) {\n    s.ping()\n}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/p/Svc.kt".to_string(), "package p\nopen class Svc {\n    fun ping() {}\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Use.kt".to_string(), "package p\nfun go(s: Svc) {\n    s.ping()\n}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/p/Svc.kt".to_string(), "package p\nopen class Svc {\n    fun ping() {}\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Use.kt".to_string(), "package p\nfun go(s: Svc) {\n    s.ping()\n}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M7.S1_open_method->S2_restored_method",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                    ExpEdge { src: "src/main/kotlin/p/Use.kt::go#function#08e2f91b173b4580", dst: "src/main/kotlin/p/Svc.kt::Svc.ping#method#4346a6c95410169c", rel: "Calls", conf: "Inferred", provenance: EdgeProvenanceKind::TypeAnnotationMethodDispatch, site_file: "src/main/kotlin/p/Use.kt", line: 3 },
                ],
                &[
                ],
                &[
                ],
                "provider_fp + file_deps",
                &mut failures,
            );
        }
        // M8: Waiter invalidation (kt:fqn:)
        // M8 transition 0: S0_missing -> S1_added
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nimport q.fn\nfun main() {\n    fn()\n}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nimport q.fn\nfun main() {\n    fn()\n}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nimport q.fn\nfun main() {\n    fn()\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/q/Prov.kt".to_string(), "package q\nfun fn() {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nimport q.fn\nfun main() {\n    fn()\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/q/Prov.kt".to_string(), "package q\nfun fn() {}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M8.S0_missing->S1_added",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                    ExpEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/q/Prov.kt::fn#function#4346a6c95410169c", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::ImportedDirectCall, site_file: "src/main/kotlin/p/App.kt", line: 4 },
                ],
                &[
                ],
                &[
                ],
                "kt:fqn:q.fn waiter wakeup",
                &mut failures,
            );
        }
        // M8 transition 1: S1_added -> S2_removed
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nimport q.fn\nfun main() {\n    fn()\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/q/Prov.kt".to_string(), "package q\nfun fn() {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nimport q.fn\nfun main() {\n    fn()\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/q/Prov.kt".to_string(), "package q\nfun fn() {}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nimport q.fn\nfun main() {\n    fn()\n}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nimport q.fn\nfun main() {\n    fn()\n}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M8.S1_added->S2_removed",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                ],
                &[
                    ExpUnres { file: "src/main/kotlin/p/App.kt", enclosing_symbol: Some("src/main/kotlin/p/App.kt::main#function#4346a6c95410169c"), line: 4, kind: "Call", raw_target: "fn", reason: "ExternalOrMissingModule", detail: None, candidates: &[] },
                ],
                &[
                ],
                "file_deps removal",
                &mut failures,
            );
        }
        // M9: Five-state inventory, deterministic taint precedence, empty removal/recreation & unknown empty hydration
        // M9 transition 0: State_BC_combined_rejected_plus_java -> State_D_combined_taint
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/java/p/Peer.java".to_string(), "package p; class Peer {}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Bad.kt".to_string(), vec![0xef, 0xbb, 0xbf, 0x70, 0x61, 0x63, 0x6b, 0x61, 0x67, 0x65, 0x20, 0x70, 0x0a]);
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/java/p/Peer.java".to_string(), "package p; class Peer {}\n".as_bytes().to_vec());
            let mut pre_inv = KotlinPhysicalInventory::default();
            pre_inv.rejected_kt_paths.insert("src/main/kotlin/p/Bad.kt".to_string());
            pre_inv.colocated_java_paths.insert("src/main/java/p/Peer.java".to_string());
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/java/p/Peer.java".to_string(), "package p; class Peer {}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Bad.kt".to_string(), vec![0xef, 0xbb, 0xbf, 0x70, 0x61, 0x63, 0x6b, 0x61, 0x67, 0x65, 0x20, 0x70, 0x0a]);
            post_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/java/p/Peer.java".to_string(), "package p; class Peer {}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut post_inv = KotlinPhysicalInventory::default();
            post_inv.rejected_kt_paths.insert("src/main/kotlin/p/Bad.kt".to_string());
            post_inv.colocated_java_paths.insert("src/main/java/p/Peer.java".to_string());
            verify_5_mode_transition(
                "M9.State_BC_combined_rejected_plus_java->State_D_combined_taint",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                false,
                true,
                false,
                &[
                ],
                &[
                    ExpUnres { file: "src/main/kotlin/p/App.kt", enclosing_symbol: Some("src/main/kotlin/p/App.kt::main#function#4346a6c95410169c"), line: 3, kind: "Call", raw_target: "ping", reason: "UnsupportedBuildConfig", detail: Some("rejected_kotlin_sources_in_root"), candidates: &[] },
                ],
                &[
                    ProhibEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/p/Prov.kt::ping#function#4346a6c95410169c", rel: "Calls", site_line: None },
                ],
                "live builder (inventory_known=true) creates slots[Kotlin]; rejected_kotlin_sources_in_root wins over colocated_java_sources_unsupported",
                &mut failures,
            );
        }
        // M9 transition 1: State_D_combined_taint -> State_E_empty_after_removal
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/java/p/Peer.java".to_string(), "package p; class Peer {}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Bad.kt".to_string(), vec![0xef, 0xbb, 0xbf, 0x70, 0x61, 0x63, 0x6b, 0x61, 0x67, 0x65, 0x20, 0x70, 0x0a]);
            pre_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/java/p/Peer.java".to_string(), "package p; class Peer {}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut pre_inv = KotlinPhysicalInventory::default();
            pre_inv.rejected_kt_paths.insert("src/main/kotlin/p/Bad.kt".to_string());
            pre_inv.colocated_java_paths.insert("src/main/java/p/Peer.java".to_string());
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/java/p/Peer.java".to_string(), "package p; class Peer {}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Bad.kt".to_string(), vec![0xef, 0xbb, 0xbf, 0x70, 0x61, 0x63, 0x6b, 0x61, 0x67, 0x65, 0x20, 0x70, 0x0a]);
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/java/p/Peer.java".to_string(), "package p; class Peer {}\n".as_bytes().to_vec());
            let mut post_inv = KotlinPhysicalInventory::default();
            post_inv.rejected_kt_paths.insert("src/main/kotlin/p/Bad.kt".to_string());
            post_inv.colocated_java_paths.insert("src/main/java/p/Peer.java".to_string());
            verify_5_mode_transition(
                "M9.State_D_combined_taint->State_E_empty_after_removal",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                false,
                true,
                false,
                &[
                ],
                &[
                ],
                &[
                ],
                "slots[Kotlin]=None, dirty_sig matches State_BC, 0 Kotlin SQLite rows",
                &mut failures,
            );
        }
        // M9 transition 2: State_E_empty_after_removal -> State_F_recreated_with_retained_taint
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/java/p/Peer.java".to_string(), "package p; class Peer {}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Bad.kt".to_string(), vec![0xef, 0xbb, 0xbf, 0x70, 0x61, 0x63, 0x6b, 0x61, 0x67, 0x65, 0x20, 0x70, 0x0a]);
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/java/p/Peer.java".to_string(), "package p; class Peer {}\n".as_bytes().to_vec());
            let mut pre_inv = KotlinPhysicalInventory::default();
            pre_inv.rejected_kt_paths.insert("src/main/kotlin/p/Bad.kt".to_string());
            pre_inv.colocated_java_paths.insert("src/main/java/p/Peer.java".to_string());
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/java/p/Peer.java".to_string(), "package p; class Peer {}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Bad.kt".to_string(), vec![0xef, 0xbb, 0xbf, 0x70, 0x61, 0x63, 0x6b, 0x61, 0x67, 0x65, 0x20, 0x70, 0x0a]);
            post_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/java/p/Peer.java".to_string(), "package p; class Peer {}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut post_inv = KotlinPhysicalInventory::default();
            post_inv.rejected_kt_paths.insert("src/main/kotlin/p/Bad.kt".to_string());
            post_inv.colocated_java_paths.insert("src/main/java/p/Peer.java".to_string());
            verify_5_mode_transition(
                "M9.State_E_empty_after_removal->State_F_recreated_with_retained_taint",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                false,
                true,
                false,
                &[
                ],
                &[
                    ExpUnres { file: "src/main/kotlin/p/App.kt", enclosing_symbol: Some("src/main/kotlin/p/App.kt::main#function#4346a6c95410169c"), line: 3, kind: "Call", raw_target: "ping", reason: "UnsupportedBuildConfig", detail: Some("rejected_kotlin_sources_in_root"), candidates: &[] },
                ],
                &[
                    ProhibEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/p/Prov.kt::ping#function#4346a6c95410169c", rel: "Calls", site_line: None },
                ],
                "live builder recreates slots[Kotlin] with retained taint; hydrated UNKNOWN builder fails closed with IrInvariantError until authoritative scan recovery",
                &mut failures,
            );
        }
        // M9 transition 3: State_F_recreated_with_retained_taint -> State_G_taint_cleared_restored
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/java/p/Peer.java".to_string(), "package p; class Peer {}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Bad.kt".to_string(), vec![0xef, 0xbb, 0xbf, 0x70, 0x61, 0x63, 0x6b, 0x61, 0x67, 0x65, 0x20, 0x70, 0x0a]);
            pre_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/java/p/Peer.java".to_string(), "package p; class Peer {}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut pre_inv = KotlinPhysicalInventory::default();
            pre_inv.rejected_kt_paths.insert("src/main/kotlin/p/Bad.kt".to_string());
            pre_inv.colocated_java_paths.insert("src/main/java/p/Peer.java".to_string());
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M9.State_F_recreated_with_retained_taint->State_G_taint_cleared_restored",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                false,
                true,
                false,
                &[
                    ExpEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/p/Prov.kt::ping#function#4346a6c95410169c", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/p/App.kt", line: 3 },
                ],
                &[
                ],
                &[
                ],
                "inventory_delta restoration -> CLEAN_EDGE",
                &mut failures,
            );
        }
        // M11: Independent provider add/remove/rename lookup
        // M11 transition 0: S0_missing -> S1_added
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    alpha(1)\n}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    alpha(1)\n}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    alpha(1)\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun alpha(x: Int) {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    alpha(1)\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun alpha(x: Int) {}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M11.S0_missing->S1_added",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                    ExpEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/p/Prov.kt::alpha#function#ae627f7294681b60", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/p/App.kt", line: 3 },
                ],
                &[
                ],
                &[
                ],
                "kt:pkg:p.alpha waiter",
                &mut failures,
            );
        }
        // M11 transition 1: S1_added -> S2_renamed_beta
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    alpha(1)\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun alpha(x: Int) {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    alpha(1)\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun alpha(x: Int) {}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    alpha(1)\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun beta(x: Int) {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    alpha(1)\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun beta(x: Int) {}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M11.S1_added->S2_renamed_beta",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                ],
                &[
                    ExpUnres { file: "src/main/kotlin/p/App.kt", enclosing_symbol: Some("src/main/kotlin/p/App.kt::main#function#4346a6c95410169c"), line: 3, kind: "Call", raw_target: "alpha", reason: "ExternalOrMissingModule", detail: None, candidates: &[] },
                ],
                &[
                    ProhibEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/p/Prov.kt::beta#function#ae627f7294681b60", rel: "Calls", site_line: None },
                ],
                "provider_fp + file_deps",
                &mut failures,
            );
        }
        // M11 transition 2: S2_renamed_beta -> S3_restored_alpha
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    alpha(1)\n}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun beta(x: Int) {}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    alpha(1)\n}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun beta(x: Int) {}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    alpha(1)\n}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun alpha(x: Int) {}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    alpha(1)\n}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun alpha(x: Int) {}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M11.S2_renamed_beta->S3_restored_alpha",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                    ExpEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/p/Prov.kt::alpha#function#ae627f7294681b60", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/p/App.kt", line: 3 },
                ],
                &[
                ],
                &[
                ],
                "kt:pkg:p.alpha waiter",
                &mut failures,
            );
        }
        // M12: Ordinary same-package overload ambiguity transition
        // M12 transition 0: S0_unique -> S1_ambiguous
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/app/P1.kt".to_string(), "package app\nfun fmt(x: Int) {}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/app/Use.kt".to_string(), "package app\nfun use() {\n    fmt(1)\n}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/app/P1.kt".to_string(), "package app\nfun fmt(x: Int) {}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/app/Use.kt".to_string(), "package app\nfun use() {\n    fmt(1)\n}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/app/P1.kt".to_string(), "package app\nfun fmt(x: Int) {}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/app/P2.kt".to_string(), "package app\nfun fmt(x: Int) {}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/app/Use.kt".to_string(), "package app\nfun use() {\n    fmt(1)\n}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/app/P1.kt".to_string(), "package app\nfun fmt(x: Int) {}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/app/P2.kt".to_string(), "package app\nfun fmt(x: Int) {}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/app/Use.kt".to_string(), "package app\nfun use() {\n    fmt(1)\n}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M12.S0_unique->S1_ambiguous",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                ],
                &[
                    ExpUnres { file: "src/main/kotlin/app/Use.kt", enclosing_symbol: Some("src/main/kotlin/app/Use.kt::use#function#4346a6c95410169c"), line: 3, kind: "Call", raw_target: "fmt", reason: "AmbiguousTarget", detail: None, candidates: &["src/main/kotlin/app/P1.kt::fmt#function#ae627f7294681b60", "src/main/kotlin/app/P2.kt::fmt#function#ae627f7294681b60"] },
                ],
                &[
                    ProhibEdge { src: "src/main/kotlin/app/Use.kt::use#function#4346a6c95410169c", dst: "src/main/kotlin/app/P1.kt::fmt#function#ae627f7294681b60", rel: "Calls", site_line: None },
                ],
                "kt:pkg:app.fmt waiter",
                &mut failures,
            );
        }
        // M12 transition 1: S1_ambiguous -> S2_restored
        {
            let mut pre_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_all_disk.insert("src/main/kotlin/app/P1.kt".to_string(), "package app\nfun fmt(x: Int) {}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/app/P2.kt".to_string(), "package app\nfun fmt(x: Int) {}\n".as_bytes().to_vec());
            pre_all_disk.insert("src/main/kotlin/app/Use.kt".to_string(), "package app\nfun use() {\n    fmt(1)\n}\n".as_bytes().to_vec());
            let mut pre_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            pre_sources.insert("src/main/kotlin/app/P1.kt".to_string(), "package app\nfun fmt(x: Int) {}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/app/P2.kt".to_string(), "package app\nfun fmt(x: Int) {}\n".as_bytes().to_vec());
            pre_sources.insert("src/main/kotlin/app/Use.kt".to_string(), "package app\nfun use() {\n    fmt(1)\n}\n".as_bytes().to_vec());
            let pre_inv = KotlinPhysicalInventory::default();
            let mut post_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_all_disk.insert("src/main/kotlin/app/P1.kt".to_string(), "package app\nfun fmt(x: Int) {}\n".as_bytes().to_vec());
            post_all_disk.insert("src/main/kotlin/app/Use.kt".to_string(), "package app\nfun use() {\n    fmt(1)\n}\n".as_bytes().to_vec());
            let mut post_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            post_sources.insert("src/main/kotlin/app/P1.kt".to_string(), "package app\nfun fmt(x: Int) {}\n".as_bytes().to_vec());
            post_sources.insert("src/main/kotlin/app/Use.kt".to_string(), "package app\nfun use() {\n    fmt(1)\n}\n".as_bytes().to_vec());
            let post_inv = KotlinPhysicalInventory::default();
            verify_5_mode_transition(
                "M12.S1_ambiguous->S2_restored",
                &pre_all_disk,
                &pre_sources,
                &pre_inv,
                &post_all_disk,
                &post_sources,
                &post_inv,
                true,
                true,
                false,
                &[
                    ExpEdge { src: "src/main/kotlin/app/Use.kt::use#function#4346a6c95410169c", dst: "src/main/kotlin/app/P1.kt::fmt#function#ae627f7294681b60", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/app/Use.kt", line: 3 },
                ],
                &[
                ],
                &[
                ],
                "file_deps removal",
                &mut failures,
            );
        }
        // M9 standalone states (State_A..State_D_isolated_*) & M9 precedence
        {
            // M9.State_A_empty
            {
                let s_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
                let s_inv = KotlinPhysicalInventory::default();
                let ws = WorkspaceGraphBuilder::build_full_from_map_with_kotlin_inventory_for_test(&s_sources, &BTreeMap::new(), &s_inv).unwrap();
                collect_graph_oracles(
                    "M9.State_A_empty",
                    ws.graph(),
                    &[],
                    false,
                    &[
                    ],
                    &[
                    ],
                    &[],
                    &[],
                    &[],
                    None,
                    &[],
                    &mut failures,
                );
            }
            // M9.State_B_rejected_only
            {
                let s_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
                let mut s_inv = KotlinPhysicalInventory::default();
                s_inv.rejected_kt_paths.insert("src/main/kotlin/p/Bad.kt".to_string());
                let ws = WorkspaceGraphBuilder::build_full_from_map_with_kotlin_inventory_for_test(&s_sources, &BTreeMap::new(), &s_inv).unwrap();
                collect_graph_oracles(
                    "M9.State_B_rejected_only",
                    ws.graph(),
                    &[],
                    false,
                    &[
                    ],
                    &[
                    ],
                    &[],
                    &[],
                    &[],
                    None,
                    &[],
                    &mut failures,
                );
            }
            // M9.State_C_java_only
            {
                let mut s_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
                s_sources.insert("src/main/java/p/Peer.java".to_string(), "package p; class Peer {}\n".as_bytes().to_vec());
                let mut s_inv = KotlinPhysicalInventory::default();
                s_inv.colocated_java_paths.insert("src/main/java/p/Peer.java".to_string());
                let ws = WorkspaceGraphBuilder::build_full_from_map_with_kotlin_inventory_for_test(&s_sources, &BTreeMap::new(), &s_inv).unwrap();
                collect_graph_oracles(
                    "M9.State_C_java_only",
                    ws.graph(),
                    &[],
                    false,
                    &[
                    ],
                    &[
                    ],
                    &[],
                    &[],
                    &[],
                    None,
                    &[],
                    &mut failures,
                );
            }
            // M9.State_BC_combined_rejected_plus_java
            {
                let mut s_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
                s_sources.insert("src/main/java/p/Peer.java".to_string(), "package p; class Peer {}\n".as_bytes().to_vec());
                let mut s_inv = KotlinPhysicalInventory::default();
                s_inv.rejected_kt_paths.insert("src/main/kotlin/p/Bad.kt".to_string());
                s_inv.colocated_java_paths.insert("src/main/java/p/Peer.java".to_string());
                let ws = WorkspaceGraphBuilder::build_full_from_map_with_kotlin_inventory_for_test(&s_sources, &BTreeMap::new(), &s_inv).unwrap();
                collect_graph_oracles(
                    "M9.State_BC_combined_rejected_plus_java",
                    ws.graph(),
                    &[],
                    false,
                    &[
                    ],
                    &[
                    ],
                    &[],
                    &[],
                    &[],
                    None,
                    &[],
                    &mut failures,
                );
            }
            // M9.State_D_isolated_rejected
            {
                let mut s_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
                s_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
                s_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
                let mut s_inv = KotlinPhysicalInventory::default();
                s_inv.rejected_kt_paths.insert("src/main/kotlin/p/Bad.kt".to_string());
                let ws = WorkspaceGraphBuilder::build_full_from_map_with_kotlin_inventory_for_test(&s_sources, &BTreeMap::new(), &s_inv).unwrap();
                collect_graph_oracles(
                    "M9.State_D_isolated_rejected",
                    ws.graph(),
                    &[],
                    false,
                    &[
                    ],
                    &[
                        ExpUnres { file: "src/main/kotlin/p/App.kt", enclosing_symbol: Some("src/main/kotlin/p/App.kt::main#function#4346a6c95410169c"), line: 3, kind: "Call", raw_target: "ping", reason: "UnsupportedBuildConfig", detail: Some("rejected_kotlin_sources_in_root"), candidates: &[] },
                    ],
                    &[],
                    &[],
                    &[],
                    None,
                    &[],
                    &mut failures,
                );
            }
            // M9.State_D_isolated_java
            {
                let mut s_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
                s_sources.insert("src/main/java/p/Peer.java".to_string(), "package p; class Peer {}\n".as_bytes().to_vec());
                s_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
                s_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
                let mut s_inv = KotlinPhysicalInventory::default();
                s_inv.colocated_java_paths.insert("src/main/java/p/Peer.java".to_string());
                let ws = WorkspaceGraphBuilder::build_full_from_map_with_kotlin_inventory_for_test(&s_sources, &BTreeMap::new(), &s_inv).unwrap();
                collect_graph_oracles(
                    "M9.State_D_isolated_java",
                    ws.graph(),
                    &[],
                    false,
                    &[
                    ],
                    &[
                        ExpUnres { file: "src/main/kotlin/p/App.kt", enclosing_symbol: Some("src/main/kotlin/p/App.kt::main#function#4346a6c95410169c"), line: 3, kind: "Call", raw_target: "ping", reason: "UnsupportedBuildConfig", detail: Some("colocated_java_sources_unsupported"), candidates: &[] },
                    ],
                    &[],
                    &[],
                    &[],
                    None,
                    &[],
                    &mut failures,
                );
            }
        }
        // M10a fast-delta rollback & M10b full-merge partition creation rollback (5-mode + SQLite hydrated)
        {
            let mut m10a_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            m10a_all_disk.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            m10a_all_disk.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut m10a_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            m10a_sources.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            m10a_sources.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let m10a_inv = KotlinPhysicalInventory::default();
            let mut upd10a = BTreeMap::new();
            upd10a.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\ninternal fun ping() {}\n".as_bytes().to_vec());
            let mut next_inv10a = m10a_inv.clone();
            next_inv10a.colocated_java_paths.insert("src/main/java/p/Peer.java".to_string());
            verify_m10_rollback_5_modes(
                &M10RollbackSpec {
                    tag: "M10a",
                    expect_fast_delta: true,
                    pre_disk: &m10a_all_disk,
                    pre_sources: &m10a_sources,
                    pre_inv: &m10a_inv,
                    upd_sources: &upd10a,
                    next_inv: &next_inv10a,
                    exp_pre_edges: &[ExpEdge { src: "src/main/kotlin/p/App.kt::main#function#4346a6c95410169c", dst: "src/main/kotlin/p/Prov.kt::ping#function#4346a6c95410169c", rel: "Calls", conf: "Extracted", provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "src/main/kotlin/p/App.kt", line: 3 }],
                    exp_pre_unres: &[],
                    staged_check: M10StagedCheck::M10aProvUpdatedAndTainted,
                },
                &mut failures,
            );
            let mut m10b_all_disk: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            m10b_all_disk.insert("src/main/java/p/Peer.java".to_string(), "package p; class Peer {}\n".as_bytes().to_vec());
            m10b_all_disk.insert("src/main/kotlin/p/Bad.kt".to_string(), vec![0xef, 0xbb, 0xbf, 0x70, 0x61, 0x63, 0x6b, 0x61, 0x67, 0x65, 0x20, 0x70, 0x0a]);
            let mut m10b_sources: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            m10b_sources.insert("src/main/java/p/Peer.java".to_string(), "package p; class Peer {}\n".as_bytes().to_vec());
            let mut m10b_inv = KotlinPhysicalInventory::default();
            m10b_inv.rejected_kt_paths.insert("src/main/kotlin/p/Bad.kt".to_string());
            m10b_inv.colocated_java_paths.insert("src/main/java/p/Peer.java".to_string());
            let mut upd10b = BTreeMap::new();
            upd10b.insert("src/main/kotlin/p/App.kt".to_string(), "package p\nfun main() {\n    ping()\n}\n".as_bytes().to_vec());
            upd10b.insert("src/main/kotlin/p/Prov.kt".to_string(), "package p\nfun ping() {}\n".as_bytes().to_vec());
            let mut next_inv10b = KotlinPhysicalInventory::default();
            next_inv10b.colocated_java_paths.insert("src/main/java/p/Peer.java".to_string());
            verify_m10_rollback_5_modes(
                &M10RollbackSpec {
                    tag: "M10b",
                    expect_fast_delta: false,
                    pre_disk: &m10b_all_disk,
                    pre_sources: &m10b_sources,
                    pre_inv: &m10b_inv,
                    upd_sources: &upd10b,
                    next_inv: &next_inv10b,
                    exp_pre_edges: &[],
                    exp_pre_unres: &[],
                    staged_check: M10StagedCheck::M10bKotlinPartitionCreated,
                },
                &mut failures,
            );
        }
        assert!(failures.is_empty(), "KT-C M1..M12 failed ({}):\n{}", failures.len(), failures.join("\n"));
    }
    #[test]
    fn p2c1_kotlin_pub_01_to_05_lifecycle_and_tamper() {
        let mut failures: Vec<String> = Vec::new();
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        fs::create_dir_all(ws.join("src/main/kotlin/app")).unwrap();
        let prov = "package app\nopen class Base\ninterface Api\nfun pub() {}\n";
        let use_kt = "package app\nclass Sub : Base(), Api\nfun go() {\n    pub()\n}\n";
        fs::write(ws.join("src/main/kotlin/app/Prov.kt"), prov).unwrap();
        fs::write(ws.join("src/main/kotlin/app/Use.kt"), use_kt).unwrap();
        let kt_scan = ScanOptions { enabled_langs_mask: LANG_MASK_KOTLIN, ..ScanOptions::default() };

        // KT-PUB-01: Cold -> Warm ReusedExisting + Owned & Mmap CSR projections + SQLite row checks
        reset_kotlin_thread_parse_stats();
        let r1 = GraphPublisher::publish_worktree_with_scan_options(&ws, &graphs, &PublishOptions::default(), &mut PublishHooks::default(), kt_scan).unwrap();
        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
        let PublishOutcome::Published { generation_id: 1, manifest: m1 } = &r1.outcome else {
            panic!("KT-PUB-01: expected Published gen 1, got {:?}", r1.outcome);
        };
        if r1.cache_stats.load_outcome != CacheLoadOutcome::ColdMiss {
            failures.push(format!("KT-PUB-01: expected ColdMiss, got {:?}", r1.cache_stats.load_outcome));
        }
        if r1.cache_stats.write_status != CacheWriteStatus::Written {
            failures.push(format!("KT-PUB-01: expected CacheWriteStatus::Written, got {:?}", r1.cache_stats.write_status));
        }
        if kotlin_thread_parse_stats().file_parse_calls != 2 {
            failures.push(format!("KT-PUB-01: expected 2 parses, got {}", kotlin_thread_parse_stats().file_parse_calls));
        }
        let idx1_bytes = fs::read(layout.worktree_dir.join(&m1.snapshot_file)).unwrap();
        let owned = OwnedCsrView::from_bytes(&idx1_bytes).unwrap();
        let mmap = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
        let expected_payload_b3 = blake3::hash(&idx1_bytes[PREAMBLE_SIZE..]);
        if owned.header().payload_blake3 != *expected_payload_b3.as_bytes() || mmap.header().payload_blake3 != *expected_payload_b3.as_bytes() {
            failures.push("KT-PUB-01: IndexHeader.payload_blake3 != blake3(payload_bytes)".to_string());
        }
        let scan1 = scan_workspace_worktree_with_options(&ws, &ScanHooks::default(), kt_scan).unwrap();
        if owned.header().dirty_sig != scan1.digest.dirty_sig || mmap.header().dirty_sig != scan1.digest.dirty_sig {
            failures.push("KT-PUB-01: IndexHeader.dirty_sig != scan_workspace_worktree_with_options".to_string());
        }
        if owned.node_count() != 7 || owned.edge_count() != 3 || mmap.node_count() != 7 || mmap.edge_count() != 3 {
            failures.push(format!("KT-PUB-01: count mismatch owned=({},{}) mmap=({},{})", owned.node_count(), owned.edge_count(), mmap.node_count(), mmap.edge_count()));
        }
        for rp in ["src/main/kotlin/app/Prov.kt", "src/main/kotlin/app/Use.kt"] {
            let oc = owned.file_capability(rp);
            let mc = mmap.file_capability(rp);
            if oc != mc {
                failures.push(format!("KT-PUB-01: Owned vs Mmap file_capability mismatch on {rp}: {oc:?} != {mc:?}"));
            }
            if let Some(cap) = oc {
                if cap.language != "kotlin" || cap.call_graph != "kotlin_ast_v2_cross_file" || cap.parse_status != "ok" {
                    failures.push(format!("KT-PUB-01: unexpected file_capability on {rp}: {cap:?}"));
                }
            } else {
                failures.push(format!("KT-PUB-01: missing file_capability for {rp}"));
            }
        }

        if owned.lookup_symbol("src/main/kotlin/app/Prov.kt::Api#interface").is_none() { failures.push("KT-PUB-01: owned missing symbol src/main/kotlin/app/Prov.kt::Api#interface".to_string()); }
        if mmap.lookup_symbol("src/main/kotlin/app/Prov.kt::Api#interface").is_none() { failures.push("KT-PUB-01: mmap missing symbol src/main/kotlin/app/Prov.kt::Api#interface".to_string()); }
        if owned.lookup_symbol("src/main/kotlin/app/Prov.kt::Base#class").is_none() { failures.push("KT-PUB-01: owned missing symbol src/main/kotlin/app/Prov.kt::Base#class".to_string()); }
        if mmap.lookup_symbol("src/main/kotlin/app/Prov.kt::Base#class").is_none() { failures.push("KT-PUB-01: mmap missing symbol src/main/kotlin/app/Prov.kt::Base#class".to_string()); }
        if owned.lookup_symbol("src/main/kotlin/app/Prov.kt::<module>#module").is_none() { failures.push("KT-PUB-01: owned missing symbol src/main/kotlin/app/Prov.kt::<module>#module".to_string()); }
        if mmap.lookup_symbol("src/main/kotlin/app/Prov.kt::<module>#module").is_none() { failures.push("KT-PUB-01: mmap missing symbol src/main/kotlin/app/Prov.kt::<module>#module".to_string()); }
        if owned.lookup_symbol("src/main/kotlin/app/Prov.kt::pub#function#4346a6c95410169c").is_none() { failures.push("KT-PUB-01: owned missing symbol src/main/kotlin/app/Prov.kt::pub#function#4346a6c95410169c".to_string()); }
        if mmap.lookup_symbol("src/main/kotlin/app/Prov.kt::pub#function#4346a6c95410169c").is_none() { failures.push("KT-PUB-01: mmap missing symbol src/main/kotlin/app/Prov.kt::pub#function#4346a6c95410169c".to_string()); }
        if owned.lookup_symbol("src/main/kotlin/app/Use.kt::Sub#class").is_none() { failures.push("KT-PUB-01: owned missing symbol src/main/kotlin/app/Use.kt::Sub#class".to_string()); }
        if mmap.lookup_symbol("src/main/kotlin/app/Use.kt::Sub#class").is_none() { failures.push("KT-PUB-01: mmap missing symbol src/main/kotlin/app/Use.kt::Sub#class".to_string()); }
        if owned.lookup_symbol("src/main/kotlin/app/Use.kt::<module>#module").is_none() { failures.push("KT-PUB-01: owned missing symbol src/main/kotlin/app/Use.kt::<module>#module".to_string()); }
        if mmap.lookup_symbol("src/main/kotlin/app/Use.kt::<module>#module").is_none() { failures.push("KT-PUB-01: mmap missing symbol src/main/kotlin/app/Use.kt::<module>#module".to_string()); }
        if owned.lookup_symbol("src/main/kotlin/app/Use.kt::go#function#4346a6c95410169c").is_none() { failures.push("KT-PUB-01: owned missing symbol src/main/kotlin/app/Use.kt::go#function#4346a6c95410169c".to_string()); }
        if mmap.lookup_symbol("src/main/kotlin/app/Use.kt::go#function#4346a6c95410169c").is_none() { failures.push("KT-PUB-01: mmap missing symbol src/main/kotlin/app/Use.kt::go#function#4346a6c95410169c".to_string()); }
        {
            match (owned.lookup_symbol("src/main/kotlin/app/Use.kt::Sub#class"), owned.lookup_symbol("src/main/kotlin/app/Prov.kt::Base#class"), mmap.lookup_symbol("src/main/kotlin/app/Use.kt::Sub#class"), mmap.lookup_symbol("src/main/kotlin/app/Prov.kt::Base#class")) {
                (Some(os), Some(od), Some(ms), Some(md)) => {
                    let o_ok = owned.outgoing_compact_edges(os.id).iter().filter(|e| e.target_node == od.id.0 && e.relation == RelationKind::Inherits && e.confidence == Confidence::Extracted && e.source_line == 2).count() == 1;
                    let m_ok = mmap.outgoing_compact_edges(ms.id).iter().filter(|e| e.target_node == md.id.0 && e.relation == RelationKind::Inherits && e.confidence == Confidence::Extracted && e.source_line == 2).count() == 1;
                    if !o_ok || !m_ok { failures.push(format!("KT-PUB-01: compact edge mismatch src/main/kotlin/app/Use.kt::Sub#class -> src/main/kotlin/app/Prov.kt::Base#class @L2 owned={o_ok} mmap={m_ok}")); }
                }
                _ => failures.push("KT-PUB-01: missing node in owned or mmap for edge src/main/kotlin/app/Use.kt::Sub#class -> src/main/kotlin/app/Prov.kt::Base#class".to_string()),
            }
        }
        {
            match (owned.lookup_symbol("src/main/kotlin/app/Use.kt::Sub#class"), owned.lookup_symbol("src/main/kotlin/app/Prov.kt::Api#interface"), mmap.lookup_symbol("src/main/kotlin/app/Use.kt::Sub#class"), mmap.lookup_symbol("src/main/kotlin/app/Prov.kt::Api#interface")) {
                (Some(os), Some(od), Some(ms), Some(md)) => {
                    let o_ok = owned.outgoing_compact_edges(os.id).iter().filter(|e| e.target_node == od.id.0 && e.relation == RelationKind::Inherits && e.confidence == Confidence::Extracted && e.source_line == 2).count() == 1;
                    let m_ok = mmap.outgoing_compact_edges(ms.id).iter().filter(|e| e.target_node == md.id.0 && e.relation == RelationKind::Inherits && e.confidence == Confidence::Extracted && e.source_line == 2).count() == 1;
                    if !o_ok || !m_ok { failures.push(format!("KT-PUB-01: compact edge mismatch src/main/kotlin/app/Use.kt::Sub#class -> src/main/kotlin/app/Prov.kt::Api#interface @L2 owned={o_ok} mmap={m_ok}")); }
                }
                _ => failures.push("KT-PUB-01: missing node in owned or mmap for edge src/main/kotlin/app/Use.kt::Sub#class -> src/main/kotlin/app/Prov.kt::Api#interface".to_string()),
            }
        }
        {
            match (owned.lookup_symbol("src/main/kotlin/app/Use.kt::go#function#4346a6c95410169c"), owned.lookup_symbol("src/main/kotlin/app/Prov.kt::pub#function#4346a6c95410169c"), mmap.lookup_symbol("src/main/kotlin/app/Use.kt::go#function#4346a6c95410169c"), mmap.lookup_symbol("src/main/kotlin/app/Prov.kt::pub#function#4346a6c95410169c")) {
                (Some(os), Some(od), Some(ms), Some(md)) => {
                    let o_ok = owned.outgoing_compact_edges(os.id).iter().filter(|e| e.target_node == od.id.0 && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.source_line == 4).count() == 1;
                    let m_ok = mmap.outgoing_compact_edges(ms.id).iter().filter(|e| e.target_node == md.id.0 && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.source_line == 4).count() == 1;
                    if !o_ok || !m_ok { failures.push(format!("KT-PUB-01: compact edge mismatch src/main/kotlin/app/Use.kt::go#function#4346a6c95410169c -> src/main/kotlin/app/Prov.kt::pub#function#4346a6c95410169c @L4 owned={o_ok} mmap={m_ok}")); }
                }
                _ => failures.push("KT-PUB-01: missing node in owned or mmap for edge src/main/kotlin/app/Use.kt::go#function#4346a6c95410169c -> src/main/kotlin/app/Prov.kt::pub#function#4346a6c95410169c".to_string()),
            }
        }

        {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard).unwrap().unwrap();
            let snap_v2 = db.load_snapshot_v2().unwrap().unwrap();
            let kt_rows: Vec<_> = snap_v2.files.iter().filter(|r| r.partition == "kotlin").collect();
            if kt_rows.len() != 2 {
                failures.push(format!("KT-PUB-01: expected 2 kotlin sqlite rows, got {}", kt_rows.len()));
            }
            for r in &kt_rows {
                if r.parsed_payload_blake3.is_empty() || r.parsed_payload_blake3.chars().all(|c| c == '0') {
                    failures.push(format!("KT-PUB-01: invalid parsed_payload_blake3 on {}", r.rel_path));
                }
                if r.resolved_payload_blake3.is_empty() || r.resolved_payload_blake3.chars().all(|c| c == '0') {
                    failures.push(format!("KT-PUB-01: invalid resolved_payload_blake3 on {}", r.rel_path));
                }
            }
            if !snap_v2.file_deps.iter().any(|d| d.0 == "src/main/kotlin/app/Use.kt" && d.1 == "src/main/kotlin/app/Prov.kt") {
                failures.push("KT-PUB-01: expected Use.kt -> Prov.kt in sqlite file_deps".to_string());
            }
            if !snap_v2.unresolved_waiters.is_empty() {
                failures.push(format!("KT-PUB-01: expected 0 unresolved_waiters, got {}", snap_v2.unresolved_waiters.len()));
            }
        }

        reset_kotlin_thread_parse_stats();
        let r2 = GraphPublisher::publish_worktree_with_scan_options(&ws, &graphs, &PublishOptions::default(), &mut PublishHooks::default(), kt_scan).unwrap();
        if !matches!(r2.outcome, PublishOutcome::ReusedExisting { generation_id: 1, .. }) {
            failures.push(format!("KT-PUB-01: expected ReusedExisting gen 1, got {:?}", r2.outcome));
        }
        if kotlin_thread_parse_stats().file_parse_calls != 0 {
            failures.push("KT-PUB-01: expected 0 parses on warm reuse".to_string());
        }

        // KT-PUB-02: Inventory-only invalidation (M3 Peer.java AND M4 Bad.kt) + Owned/Mmap 0 edges + cold parity + dirty_sig
        for case_name in ["M3_java", "M4_rejected_kt"] {
            let tmp_p2 = TempDir::new().unwrap();
            let ws2 = tmp_p2.path().join("ws");
            let gr2 = tmp_p2.path().join("graphs");
            fs::create_dir_all(ws2.join("src/main/kotlin/p")).unwrap();
            let app_src = "package p\nfun main() {\n    ping()\n}\n";
            let prov_src = "package p\nfun ping() {}\n";
            fs::write(ws2.join("src/main/kotlin/p/App.kt"), app_src).unwrap();
            fs::write(ws2.join("src/main/kotlin/p/Prov.kt"), prov_src).unwrap();
            let p2_r1 = GraphPublisher::publish_worktree_with_scan_options(&ws2, &gr2, &PublishOptions::default(), &mut PublishHooks::default(), kt_scan).unwrap();
            let PublishOutcome::Published { generation_id: 1, manifest: p2_m1 } = &p2_r1.outcome else {
                panic!("KT-PUB-02/{case_name}: expected gen 1");
            };
            if case_name == "M3_java" {
                fs::create_dir_all(ws2.join("src/main/java/p")).unwrap();
                fs::write(ws2.join("src/main/java/p/Peer.java"), "package p; class Peer {}\n").unwrap();
            } else {
                fs::write(ws2.join("src/main/kotlin/p/Bad.kt"), [0xEF, 0xBB, 0xBF, b'p']).unwrap();
            }
            reset_kotlin_thread_parse_stats();
            let p2_r2 = GraphPublisher::publish_worktree_with_scan_options(&ws2, &gr2, &PublishOptions::default(), &mut PublishHooks::default(), kt_scan).unwrap();
            let PublishOutcome::Published { generation_id: 2, manifest: p2_m2 } = &p2_r2.outcome else {
                panic!("KT-PUB-02/{case_name}: expected gen 2, got {:?}", p2_r2.outcome);
            };
            if p2_r2.cache_stats.load_outcome != CacheLoadOutcome::Hit || kotlin_thread_parse_stats().file_parse_calls != 0 {
                failures.push(format!("KT-PUB-02/{case_name}: expected Hit & 0 parses, got {:?} / {}", p2_r2.cache_stats.load_outcome, kotlin_thread_parse_stats().file_parse_calls));
            }
            let scan_p2 = scan_workspace_worktree_with_options(&ws2, &ScanHooks::default(), kt_scan).unwrap();
            let expected_hex = hex::encode(scan_p2.digest.dirty_sig);
            if p2_m2.dirty_sig_hex != expected_hex || p2_m2.dirty_sig_hex == p2_m1.dirty_sig_hex {
                failures.push(format!("KT-PUB-02/{case_name}: dirty_sig_hex contract failed: g2={} scan={} g1={}", p2_m2.dirty_sig_hex, expected_hex, p2_m1.dirty_sig_hex));
            }
            let lay2 = GraphPublisher::layout_for_worktree(&ws2, &gr2).unwrap();
            let own2 = OwnedCsrView::from_bytes(&fs::read(lay2.worktree_dir.join(&p2_m2.snapshot_file)).unwrap()).unwrap();
            let mm2 = unsafe { MmapCsrView::open_latest(&lay2) }.unwrap();
            if own2.edge_count() != 0 || mm2.edge_count() != 0 {
                failures.push(format!("KT-PUB-02/{case_name}: expected 0 edges in Owned & Mmap, got {} / {}", own2.edge_count(), mm2.edge_count()));
            }
            // Cold parity at tainted state
            let gr2_cold = tmp_p2.path().join("graphs_cold");
            let p2_cold = GraphPublisher::publish_worktree_with_scan_options(&ws2, &gr2_cold, &PublishOptions::default(), &mut PublishHooks::default(), kt_scan).unwrap();
            let PublishOutcome::Published { manifest: p2_cm, .. } = &p2_cold.outcome else {
                panic!("KT-PUB-02/{case_name}: expected cold Published");
            };
            if p2_cm.dirty_sig_hex != p2_m2.dirty_sig_hex || p2_cm.node_count != p2_m2.node_count || p2_cm.edge_count != p2_m2.edge_count {
                failures.push(format!("KT-PUB-02/{case_name}: cold parity mismatch: inc={p2_m2:?} cold={p2_cm:?}"));
            }
        }

        // KT-PUB-03: Exact M9 workspace transitions (State_G -> State_D_combined_taint -> State_E_empty -> State_F_recreated -> State_G_restored -> ReusedExisting)
        {
            let tmp_p3 = TempDir::new().unwrap();
            let ws3 = tmp_p3.path().join("ws");
            let gr3 = tmp_p3.path().join("graphs");
            let gr_bc = tmp_p3.path().join("graphs_bc");
            let ws_bc = tmp_p3.path().join("ws_bc");
            fs::create_dir_all(ws3.join("src/main/kotlin/p")).unwrap();
            fs::create_dir_all(ws_bc.join("src/main/kotlin/p")).unwrap();
            fs::create_dir_all(ws_bc.join("src/main/java/p")).unwrap();
            let app_m9 = "package p\nfun main() {\n    ping()\n}\n";
            let prov_m9 = "package p\nfun ping() {}\n";
            let bad_m9: &[u8] = &[0xEF, 0xBB, 0xBF, b'p', b'a', b'c', b'k', b'a', b'g', b'e', b' ', b'p', b'\n'];
            let peer_java = "package p; class Peer {}\n";
            fs::write(ws_bc.join("src/main/kotlin/p/Bad.kt"), bad_m9).unwrap();
            fs::write(ws_bc.join("src/main/java/p/Peer.java"), peer_java).unwrap();
            let bc_scan = scan_workspace_worktree_with_options(&ws_bc, &ScanHooks::default(), kt_scan).unwrap();

            // Gen 1: clean State_G
            fs::write(ws3.join("src/main/kotlin/p/App.kt"), app_m9).unwrap();
            fs::write(ws3.join("src/main/kotlin/p/Prov.kt"), prov_m9).unwrap();
            let g1 = GraphPublisher::publish_worktree_with_scan_options(&ws3, &gr3, &PublishOptions::default(), &mut PublishHooks::default(), kt_scan).unwrap();
            let PublishOutcome::Published { generation_id: 1, manifest: p3_m1 } = &g1.outcome else { panic!("KT-PUB-03 gen 1"); };
            if p3_m1.file_count != 2 || p3_m1.edge_count != 1 {
                failures.push(format!("KT-PUB-03 gen 1: expected 2 files 1 edge, got {p3_m1:?}"));
            }

            // Gen 2: State_D_combined_taint
            fs::write(ws3.join("src/main/kotlin/p/Bad.kt"), bad_m9).unwrap();
            fs::create_dir_all(ws3.join("src/main/java/p")).unwrap();
            fs::write(ws3.join("src/main/java/p/Peer.java"), peer_java).unwrap();
            let g2 = GraphPublisher::publish_worktree_with_scan_options(&ws3, &gr3, &PublishOptions::default(), &mut PublishHooks::default(), kt_scan).unwrap();
            let PublishOutcome::Published { generation_id: 2, manifest: p3_m2 } = &g2.outcome else { panic!("KT-PUB-03 gen 2"); };
            if p3_m2.file_count != 2 || p3_m2.edge_count != 0 {
                failures.push(format!("KT-PUB-03 gen 2: expected 2 files 0 edges, got {p3_m2:?}"));
            }

            // Gen 3: State_E_empty_after_removal (0 files, 0 kotlin SQLite rows, dirty_sig == State_BC)
            fs::remove_file(ws3.join("src/main/kotlin/p/App.kt")).unwrap();
            fs::remove_file(ws3.join("src/main/kotlin/p/Prov.kt")).unwrap();
            let g3 = GraphPublisher::publish_worktree_with_scan_options(&ws3, &gr3, &PublishOptions::default(), &mut PublishHooks::default(), kt_scan).unwrap();
            let PublishOutcome::Published { generation_id: 3, manifest: p3_m3 } = &g3.outcome else { panic!("KT-PUB-03 gen 3"); };
            if p3_m3.file_count != 0 || p3_m3.dirty_sig_hex != hex::encode(bc_scan.digest.dirty_sig) {
                failures.push(format!("KT-PUB-03 gen 3: expected 0 files & State_BC dirty_sig, got {p3_m3:?}"));
            }
            let _ = &gr_bc;
            let lay3 = GraphPublisher::layout_for_worktree(&ws3, &gr3).unwrap();
            {
                let mut lock = WorktreeCacheBuildLock::open(&lay3).unwrap();
                let guard = lock.acquire().unwrap();
                let db = IrCacheDb::open_existing(&lay3, IrCacheLimits::default(), &guard).unwrap().unwrap();
                let snap_v2 = db.load_snapshot_v2().unwrap().unwrap();
                let kt_rows = snap_v2.files.iter().filter(|r| r.partition == "kotlin").count();
                if kt_rows != 0 {
                    failures.push(format!("KT-PUB-03 gen 3: expected 0 kotlin sqlite rows, got {kt_rows}"));
                }
            }

            // Gen 4: State_F_recreated_with_retained_taint
            fs::write(ws3.join("src/main/kotlin/p/App.kt"), app_m9).unwrap();
            fs::write(ws3.join("src/main/kotlin/p/Prov.kt"), prov_m9).unwrap();
            let g4 = GraphPublisher::publish_worktree_with_scan_options(&ws3, &gr3, &PublishOptions::default(), &mut PublishHooks::default(), kt_scan).unwrap();
            let PublishOutcome::Published { generation_id: 4, manifest: p3_m4 } = &g4.outcome else { panic!("KT-PUB-03 gen 4"); };
            if p3_m4.file_count != 2 || p3_m4.edge_count != 0 {
                failures.push(format!("KT-PUB-03 gen 4: expected 2 files 0 edges, got {p3_m4:?}"));
            }

            // Gen 5: State_G_taint_cleared_restored -> same dirty_sig as gen 1 + warm ReusedExisting
            fs::remove_file(ws3.join("src/main/kotlin/p/Bad.kt")).unwrap();
            fs::remove_file(ws3.join("src/main/java/p/Peer.java")).unwrap();
            let g5 = GraphPublisher::publish_worktree_with_scan_options(&ws3, &gr3, &PublishOptions::default(), &mut PublishHooks::default(), kt_scan).unwrap();
            let PublishOutcome::Published { generation_id: 5, manifest: p3_m5 } = &g5.outcome else { panic!("KT-PUB-03 gen 5"); };
            if p3_m5.file_count != 2 || p3_m5.edge_count != 1 || p3_m5.dirty_sig_hex != p3_m1.dirty_sig_hex {
                failures.push(format!("KT-PUB-03 gen 5: expected 2 files, 1 edge, matching gen1 dirty_sig: {p3_m5:?} vs {p3_m1:?}"));
            }
            let g5_warm = GraphPublisher::publish_worktree_with_scan_options(&ws3, &gr3, &PublishOptions::default(), &mut PublishHooks::default(), kt_scan).unwrap();
            if !matches!(g5_warm.outcome, PublishOutcome::ReusedExisting { generation_id: 5, .. }) {
                failures.push(format!("KT-PUB-03 warm after gen 5: expected ReusedExisting, got {:?}", g5_warm.outcome));
            }
        }

        // KT-PUB-05: CSR & P0-PUB-2A4-01 Tamper (all 4 tamper_cases including anchored_latest_symlink_substitution)
        let mut srcs = BTreeMap::new();
        srcs.insert("src/main/kotlin/app/Prov.kt".to_string(), prov.as_bytes().to_vec());
        srcs.insert("src/main/kotlin/app/Use.kt".to_string(), use_kt.as_bytes().to_vec());
        let kb = KotlinGraphBuilder::build_from_sources(&srcs);
        let mut snap = compile_graph_ir_to_csr(
            kb.graph(),
            CsrHeaderMetadata {
                generation_id: 1,
                git_oid_len: 0,
                git_head_oid: [0u8; 32],
                dirty_sig: [0u8; 16],
                built_at_unix: 0,
            },
        ).unwrap();
        snap.files[0].kind = 19;
        let (bad19, _) = serialize_framed_snapshot(&snap).unwrap();
        if !matches!(OwnedCsrView::from_bytes(&bad19), Err(SnapshotValidationError::InvalidFileKind(19))) {
            failures.push("KT-PUB-05: expected InvalidFileKind(19)".to_string());
        }
        snap.files[0].kind = 17;
        snap.file_capabilities[0].language = 6;
        let (bad_cap, _) = serialize_framed_snapshot(&snap).unwrap();
        if !matches!(OwnedCsrView::from_bytes(&bad_cap), Err(SnapshotValidationError::FileKindCapabilityMismatch { .. })) {
            failures.push("KT-PUB-05: expected FileKindCapabilityMismatch".to_string());
        }

        let idx_path = layout.worktree_dir.join(&m1.snapshot_file);
        let mut perms = fs::metadata(&idx_path).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        fs::set_permissions(&idx_path, perms).unwrap();
        let mut idx_bytes = fs::read(&idx_path).unwrap();
        idx_bytes[16] ^= 0xFF;
        fs::write(&idx_path, &idx_bytes).unwrap();
        let r3_tam = GraphPublisher::publish_worktree_with_scan_options(&ws, &graphs, &PublishOptions::default(), &mut PublishHooks::default(), kt_scan).unwrap();
        if !matches!(r3_tam.outcome, PublishOutcome::Published { generation_id: 2, .. }) {
            failures.push(format!("KT-PUB-05: expected Published gen 2 after payload_blake3 tamper, got {:?}", r3_tam.outcome));
        }

        // anchored_latest_symlink_substitution -> StorageError::UnsafePath
        let outside_manifest = tmp.path().join("outside_manifest.json");
        fs::write(&outside_manifest, b"{}").unwrap();
        fs::remove_file(&layout.manifest_file).unwrap();
        std::os::unix::fs::symlink(&outside_manifest, &layout.manifest_file).unwrap();
        let sym_res = GraphPublisher::publish_worktree_with_scan_options(&ws, &graphs, &PublishOptions::default(), &mut PublishHooks::default(), kt_scan);
        if !matches!(sym_res, Err(PublishError::Storage(StorageError::UnsafePath(_)))) {
            failures.push(format!("KT-PUB-05: expected StorageError::UnsafePath on symlinked manifest, got {sym_res:?}"));
        }

        // KT-PUB-04 SQLite blake3_tamper & cross_row_kotlin_physical_inventory_mismatch -> CorruptReset(1) with 0 parses
        {
            let tmp_p4 = TempDir::new().unwrap();
            let ws_p4a = tmp_p4.path().join("wsa");
            let ws_p4b = tmp_p4.path().join("wsb");
            let gr_p4a = tmp_p4.path().join("gra");
            let gr_p4b = tmp_p4.path().join("grb");
            fs::create_dir_all(ws_p4a.join("src/main/kotlin/app")).unwrap();
            fs::create_dir_all(ws_p4b.join("src/main/kotlin/app")).unwrap();
            fs::create_dir_all(ws_p4b.join("src/main/java/other")).unwrap();
            fs::write(ws_p4a.join("src/main/kotlin/app/Prov.kt"), prov).unwrap();
            fs::write(ws_p4a.join("src/main/kotlin/app/Use.kt"), use_kt).unwrap();
            fs::write(ws_p4b.join("src/main/kotlin/app/Prov.kt"), prov).unwrap();
            fs::write(ws_p4b.join("src/main/kotlin/app/Use.kt"), use_kt).unwrap();
            fs::write(ws_p4b.join("src/main/java/other/Peer.java"), "package other; class Peer {}\n").unwrap();
            GraphPublisher::publish_worktree_with_scan_options(&ws_p4a, &gr_p4a, &PublishOptions::default(), &mut PublishHooks::default(), kt_scan).unwrap();
            GraphPublisher::publish_worktree_with_scan_options(&ws_p4b, &gr_p4b, &PublishOptions::default(), &mut PublishHooks::default(), kt_scan).unwrap();
            let lay_a = GraphPublisher::layout_for_worktree(&ws_p4a, &gr_p4a).unwrap();
            let lay_b = GraphPublisher::layout_for_worktree(&ws_p4b, &gr_p4b).unwrap();
            let compat_a = IrCacheCompatKey::current_for_worktree(lay_a.worktree_id.clone(), LANG_MASK_KOTLIN, RESOLUTION_PROFILE_ID_V1);

            let snap_b = {
                let mut lb = WorktreeCacheBuildLock::open(&lay_b).unwrap();
                let gb = lb.acquire().unwrap();
                let dbb = IrCacheDb::open_existing(&lay_b, IrCacheLimits::default(), &gb).unwrap().unwrap();
                dbb.load_snapshot_v2().unwrap().unwrap()
            };
            let snap_a_orig = {
                let mut la = WorktreeCacheBuildLock::open(&lay_a).unwrap();
                let ga = la.acquire().unwrap();
                let dba = IrCacheDb::open_existing(&lay_a, IrCacheLimits::default(), &ga).unwrap().unwrap();
                dba.load_snapshot_v2().unwrap().unwrap()
            };

            // 1) SQLite blake3_tamper -> CorruptReset(1), 0 parses
            {
                let mut tam = snap_a_orig.clone();
                tam.files[0].resolved_payload_blake3 = "0000000000000000000000000000000000000000000000000000000000000000".to_string();
                let mut la = WorktreeCacheBuildLock::open(&lay_a).unwrap();
                let ga = la.acquire().unwrap();
                let mut dba = IrCacheDb::open_existing(&lay_a, IrCacheLimits::default(), &ga).unwrap().unwrap();
                dba.write_snapshot_v2(&tam, &ga).unwrap();
            }
            reset_kotlin_thread_parse_stats();
            let (hyd_b3, out_b3, rst_b3) = IrCache::load_and_hydrate_workspace_for_test(&lay_a, &compat_a, IrCacheLimits::default()).unwrap();
            if hyd_b3.is_some() || out_b3 != CacheLoadOutcome::CorruptReset || rst_b3 != 1 || kotlin_thread_parse_stats().file_parse_calls != 0 {
                failures.push(format!("KT-PUB-04 SQLite blake3_tamper: expected CorruptReset(1) & 0 parses, got {out_b3:?}({rst_b3})"));
            }

            // 2) SQLite cross_row_kotlin_physical_inventory_mismatch -> CorruptReset(1), 0 parses
            {
                let mut cross = snap_a_orig;
                cross.files[1] = snap_b.files[1].clone();
                let mut la = WorktreeCacheBuildLock::open(&lay_a).unwrap();
                let ga = la.acquire().unwrap();
                let mut dba = IrCacheDb::open_or_create(&lay_a, IrCacheLimits::default(), &ga).unwrap();
                dba.write_snapshot_v2(&cross, &ga).unwrap();
            }
            reset_kotlin_thread_parse_stats();
            let (hyd_cr, out_cr, rst_cr) = IrCache::load_and_hydrate_workspace_for_test(&lay_a, &compat_a, IrCacheLimits::default()).unwrap();
            if hyd_cr.is_some() || out_cr != CacheLoadOutcome::CorruptReset || rst_cr != 1 || kotlin_thread_parse_stats().file_parse_calls != 0 {
                failures.push(format!("KT-PUB-04 SQLite cross_row_kotlin_physical_inventory_mismatch: expected CorruptReset(1) & 0 parses, got {out_cr:?}({rst_cr})"));
            }
        }

        // Scoped multi-module non-invalidation: mod-a KMP / expect-actual / rejected_kt / colocated_java leave clean mod-b untouched
        {
            let mut srcs = BTreeMap::new();
            srcs.insert("mod-a/src/main/kotlin/a/App.kt".to_string(), b"package a\nfun main() { ping() }\n".to_vec());
            srcs.insert("mod-a/src/main/kotlin/a/Prov.kt".to_string(), b"package a\nfun ping() {}\n".to_vec());
            srcs.insert("mod-b/src/main/kotlin/b/AppB.kt".to_string(), b"package b\nfun run() { ok() }\n".to_vec());
            srcs.insert("mod-b/src/main/kotlin/b/ProvB.kt".to_string(), b"package b\nfun ok() {}\n".to_vec());
            let mut ws_mm = WorkspaceGraphBuilder::build_full_from_map_with_kotlin_inventory_for_test(&srcs, &BTreeMap::new(), &KotlinPhysicalInventory::default()).unwrap();

            let mut kmp_upd = BTreeMap::new();
            kmp_upd.insert("mod-a/src/commonMain/kotlin/a/Kmp.kt".to_string(), b"package a\nfun kmp() {}\n".to_vec());
            let rep_kmp = ws_mm.apply_changes_with_kotlin_inventory_for_test(&kmp_upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new(), None).unwrap();
            if rep_kmp.reresolved_files.contains("mod-b/src/main/kotlin/b/AppB.kt") || rep_kmp.reresolved_files.contains("mod-b/src/main/kotlin/b/ProvB.kt") {
                failures.push(format!("M_SCOPED/KMP: falsely invalidated clean mod-b: {:?}", rep_kmp.reresolved_files));
            }
            if !rep_kmp.reresolved_files.contains("mod-a/src/main/kotlin/a/App.kt") {
                failures.push("M_SCOPED/KMP: mod-a App.kt should be re-resolved".to_string());
            }

            let mut rem_kmp = BTreeSet::new();
            rem_kmp.insert("mod-a/src/commonMain/kotlin/a/Kmp.kt".to_string());
            let mut exp_upd = BTreeMap::new();
            exp_upd.insert("mod-a/src/main/kotlin/a/Stub.kt".to_string(), b"package a\nexpect fun stub(): Int\n".to_vec());
            let rep_exp = ws_mm.apply_changes_with_kotlin_inventory_for_test(&exp_upd, &rem_kmp, &BTreeMap::new(), &BTreeSet::new(), None).unwrap();
            if rep_exp.reresolved_files.contains("mod-b/src/main/kotlin/b/AppB.kt") || rep_exp.reresolved_files.contains("mod-b/src/main/kotlin/b/ProvB.kt") {
                failures.push(format!("M_SCOPED/expect: falsely invalidated clean mod-b: {:?}", rep_exp.reresolved_files));
            }
        }

        assert!(failures.is_empty(), "KT-PUB-01..05 failed ({}):\n{}", failures.len(), failures.join("\n"));
    }

    #[cfg(all(feature = "tier1a-langs", feature = "tier1b-langs", feature = "tier2-langs", feature = "lang-kotlin"))]
    #[test]
    fn p2c1_kotlin_pub_06_all_10_historical_languages() {
        use priornoesis_graph::CommunityPolicy;
        use priornoesis_graph::bash_lang::{bash_thread_parse_stats, reset_bash_thread_parse_stats};
        use priornoesis_graph::c_lang::{c_thread_parse_stats, reset_c_thread_parse_stats};
        use priornoesis_graph::cpp_lang::{cpp_thread_parse_stats, reset_cpp_thread_parse_stats};
        use priornoesis_graph::csharp_lang::{csharp_thread_parse_stats, reset_csharp_thread_parse_stats};
        let mut failures: Vec<String> = Vec::new();
        // python
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            fs::create_dir_all(&ws).unwrap();
            let rel_paths = vec!["app.py", "svc.py"];
            let mut expected_src_digests: BTreeMap<String, String> = BTreeMap::new();
            let fp = ws.join("app.py");
            if let Some(par) = fp.parent() { fs::create_dir_all(par).unwrap(); }
            let bytes_src = "from svc import helper\n\ndef run():\n    return helper()\n".as_bytes();
            fs::write(&fp, bytes_src).unwrap();
            expected_src_digests.insert("app.py".to_string(), hex::encode(blake3::hash(bytes_src).as_bytes()));
            let fp = ws.join("svc.py");
            if let Some(par) = fp.parent() { fs::create_dir_all(par).unwrap(); }
            let bytes_src = "def helper():\n    return 1\n".as_bytes();
            fs::write(&fp, bytes_src).unwrap();
            expected_src_digests.insert("svc.py".to_string(), hex::encode(blake3::hash(bytes_src).as_bytes()));
            let r1 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
            if r1.cache_stats.load_outcome != CacheLoadOutcome::ColdMiss || r1.cache_stats.write_status != CacheWriteStatus::Written {
                failures.push(format!("KT-PUB-06/python: expected ColdMiss+Written, got {:?}/{:?}", r1.cache_stats.load_outcome, r1.cache_stats.write_status));
            }
            match &r1.outcome {
                PublishOutcome::Published { generation_id: 1, manifest: m1 } => {
                    if m1.file_count as usize != expected_src_digests.len() || r1.cache_stats.cache_hits != 0 || r1.cache_stats.files_reparsed != m1.file_count as u64 {
                        failures.push(format!("KT-PUB-06/python: cold stats mismatch file_count={} expected={} stats={:?}", m1.file_count, expected_src_digests.len(), r1.cache_stats));
                    }
                    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
                    let compat_key = IrCacheCompatKey::current_for_worktree(
                        layout.worktree_id.clone(),
                        enabled_implemented_langs_mask(),
                        RESOLUTION_PROFILE_ID_V1,
                    );
                    let owned = OwnedCsrView::from_bytes(&fs::read(layout.worktree_dir.join(&m1.snapshot_file)).unwrap()).unwrap();
                    let mmap = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
                    for rp in &rel_paths {
                        if *rp == "go.mod" || *rp == "Cargo.toml" || *rp == "tsconfig.json" || *rp == "package.json" {
                            continue;
                        }
                        let exp_fk = if rp.ends_with(".h") {
                            FileKind::CHeader
                        } else if rp.ends_with(".hpp") {
                            FileKind::CppHeader
                        } else {
                            FileKind::Python
                        };
                        if FileKind::from_rel_path(rp) != exp_fk {
                            failures.push(format!("KT-PUB-06/python: FileKind mismatch on {rp}"));
                        }
                        let oc = owned.file_capability(rp);
                        let mc = mmap.file_capability(rp);
                        if oc != mc {
                            failures.push(format!("KT-PUB-06/python: Owned != Mmap file_capability on {rp}"));
                        }
                        match oc {
                            Some(cap) if cap.language == "python" && cap.call_graph == "python_ast_v2_cross_file" => {}
                            other => failures.push(format!("KT-PUB-06/python: capability mismatch on {rp}: {other:?}")),
                        }
                    }
                    let os = owned.lookup_symbol("app.py::run#function");
                    let od = owned.lookup_symbol("svc.py::helper#function");
                    let ms = mmap.lookup_symbol("app.py::run#function");
                    let md = mmap.lookup_symbol("svc.py::helper#function");
                    match (os, od, ms, md) {
                        (Some(os), Some(od), Some(ms), Some(md)) => {
                            let o_cnt = owned.outgoing_compact_edges(os.id).iter().filter(|e| e.target_node == od.id.0 && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.source_line == 4).count();
                            let m_cnt = mmap.outgoing_compact_edges(ms.id).iter().filter(|e| e.target_node == md.id.0 && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.source_line == 4).count();
                            if o_cnt != 1 || m_cnt != 1 {
                                failures.push(format!("KT-PUB-06/python: compact Calls count owned={o_cnt} mmap={m_cnt} expected 1 @L4"));
                            }
                        }
                        _ => failures.push("KT-PUB-06/python: missing src or dst symbol in Owned/Mmap CSR".to_string()),
                    }
                    let r2 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
                    if !matches!(r2.outcome, PublishOutcome::ReusedExisting { generation_id: 1, .. }) {
                        failures.push(format!("KT-PUB-06/python: expected ReusedExisting gen 1, got {:?}", r2.outcome));
                    }
                    // KT-C-R03a Part A: Production ForceRecompute publish path verifies Hit & 0 reparses via PublishCacheStats + public counters
                    let r_hyd = GraphPublisher::publish_worktree_with_community_policy(&ws, &graphs, &PublishOptions::default(), CommunityPolicy::ForceRecompute).unwrap();
                    if r_hyd.cache_stats.load_outcome != CacheLoadOutcome::Hit
                        || r_hyd.cache_stats.reset_count != 0
                        || r_hyd.cache_stats.cache_hits != m1.file_count as u64
                        || r_hyd.cache_stats.cache_misses != 0
                        || r_hyd.cache_stats.files_reparsed != 0
                        || r_hyd.cache_stats.files_reresolved != 0 {
                        failures.push(format!("KT-PUB-06/python: ForceRecompute expected Hit & 0 reparses, got {:?}", r_hyd.cache_stats));
                    }
                    if !matches!(&r_hyd.outcome, PublishOutcome::Published { generation_id: 2, manifest: m2 } if m2.dirty_sig_hex == m1.dirty_sig_hex && m2.node_count == m1.node_count && m2.edge_count == m1.edge_count && m2.file_count == m1.file_count) {
                        failures.push(format!("KT-PUB-06/python: ForceRecompute gen 2 manifest mismatch: {:?}", r_hyd.outcome));
                    }
                    // KT-C-R03a Part B: Delete source worktree on disk BEFORE SQLite hydration to prove 0 source parses
                    fs::remove_dir_all(&ws).unwrap();
                    assert!(!ws.exists());
                    let (hyd_opt, hyd_out, hyd_resets) = IrCache::load_and_hydrate_workspace_for_test(&layout, &compat_key, IrCacheLimits::default()).unwrap();
                    if hyd_out != CacheLoadOutcome::Hit || hyd_resets != 0 || hyd_opt.is_none() {
                        failures.push(format!("KT-PUB-06/python: SQLite hydration with deleted sources expected Hit/0 resets/Some, got {hyd_out:?} resets={hyd_resets}"));
                    } else if let Some(hyd_ws) = hyd_opt {
                        if hyd_ws.cached_file_digests_for_test() != expected_src_digests {
                            failures.push(format!("KT-PUB-06/python: hydrated file digests mismatch expected={expected_src_digests:?} actual={:?}", hyd_ws.cached_file_digests_for_test()));
                        }
                        let hyd_edge_cnt = hyd_ws.graph().edges.iter().filter(|e| e.src == "app.py::run#function" && e.dst == "svc.py::helper#function" && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.provenance.site_line == 4).count();
                        if hyd_edge_cnt != 1 {
                            failures.push(format!("KT-PUB-06/python: hydrated graph expected 1 edge @L4, got {hyd_edge_cnt}"));
                        }
                    }
                }
                other => failures.push(format!("KT-PUB-06/python: expected Published gen 1, got {other:?}")),
            }
        }
        // typescript
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            fs::create_dir_all(&ws).unwrap();
            let rel_paths = vec!["app.ts", "svc.ts"];
            let mut expected_src_digests: BTreeMap<String, String> = BTreeMap::new();
            let fp = ws.join("app.ts");
            if let Some(par) = fp.parent() { fs::create_dir_all(par).unwrap(); }
            let bytes_src = "import { helper } from './svc';\nexport function run(): number { return helper(); }\n".as_bytes();
            fs::write(&fp, bytes_src).unwrap();
            expected_src_digests.insert("app.ts".to_string(), hex::encode(blake3::hash(bytes_src).as_bytes()));
            let fp = ws.join("svc.ts");
            if let Some(par) = fp.parent() { fs::create_dir_all(par).unwrap(); }
            let bytes_src = "export function helper(): number { return 1; }\n".as_bytes();
            fs::write(&fp, bytes_src).unwrap();
            expected_src_digests.insert("svc.ts".to_string(), hex::encode(blake3::hash(bytes_src).as_bytes()));
            let r1 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
            if r1.cache_stats.load_outcome != CacheLoadOutcome::ColdMiss || r1.cache_stats.write_status != CacheWriteStatus::Written {
                failures.push(format!("KT-PUB-06/typescript: expected ColdMiss+Written, got {:?}/{:?}", r1.cache_stats.load_outcome, r1.cache_stats.write_status));
            }
            match &r1.outcome {
                PublishOutcome::Published { generation_id: 1, manifest: m1 } => {
                    if m1.file_count as usize != expected_src_digests.len() || r1.cache_stats.cache_hits != 0 || r1.cache_stats.files_reparsed != m1.file_count as u64 {
                        failures.push(format!("KT-PUB-06/typescript: cold stats mismatch file_count={} expected={} stats={:?}", m1.file_count, expected_src_digests.len(), r1.cache_stats));
                    }
                    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
                    let compat_key = IrCacheCompatKey::current_for_worktree(
                        layout.worktree_id.clone(),
                        enabled_implemented_langs_mask(),
                        RESOLUTION_PROFILE_ID_V1,
                    );
                    let owned = OwnedCsrView::from_bytes(&fs::read(layout.worktree_dir.join(&m1.snapshot_file)).unwrap()).unwrap();
                    let mmap = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
                    for rp in &rel_paths {
                        if *rp == "go.mod" || *rp == "Cargo.toml" || *rp == "tsconfig.json" || *rp == "package.json" {
                            continue;
                        }
                        let exp_fk = if rp.ends_with(".h") {
                            FileKind::CHeader
                        } else if rp.ends_with(".hpp") {
                            FileKind::CppHeader
                        } else {
                            FileKind::TypeScript
                        };
                        if FileKind::from_rel_path(rp) != exp_fk {
                            failures.push(format!("KT-PUB-06/typescript: FileKind mismatch on {rp}"));
                        }
                        let oc = owned.file_capability(rp);
                        let mc = mmap.file_capability(rp);
                        if oc != mc {
                            failures.push(format!("KT-PUB-06/typescript: Owned != Mmap file_capability on {rp}"));
                        }
                        match oc {
                            Some(cap) if cap.language == "typescript" && cap.call_graph == "typescript_ast_v2_cross_file" => {}
                            other => failures.push(format!("KT-PUB-06/typescript: capability mismatch on {rp}: {other:?}")),
                        }
                    }
                    let os = owned.lookup_symbol("app.ts::run#function");
                    let od = owned.lookup_symbol("svc.ts::helper#function");
                    let ms = mmap.lookup_symbol("app.ts::run#function");
                    let md = mmap.lookup_symbol("svc.ts::helper#function");
                    match (os, od, ms, md) {
                        (Some(os), Some(od), Some(ms), Some(md)) => {
                            let o_cnt = owned.outgoing_compact_edges(os.id).iter().filter(|e| e.target_node == od.id.0 && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.source_line == 2).count();
                            let m_cnt = mmap.outgoing_compact_edges(ms.id).iter().filter(|e| e.target_node == md.id.0 && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.source_line == 2).count();
                            if o_cnt != 1 || m_cnt != 1 {
                                failures.push(format!("KT-PUB-06/typescript: compact Calls count owned={o_cnt} mmap={m_cnt} expected 1 @L2"));
                            }
                        }
                        _ => failures.push("KT-PUB-06/typescript: missing src or dst symbol in Owned/Mmap CSR".to_string()),
                    }
                    let r2 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
                    if !matches!(r2.outcome, PublishOutcome::ReusedExisting { generation_id: 1, .. }) {
                        failures.push(format!("KT-PUB-06/typescript: expected ReusedExisting gen 1, got {:?}", r2.outcome));
                    }
                    // KT-C-R03a Part A: Production ForceRecompute publish path verifies Hit & 0 reparses via PublishCacheStats + public counters
                    let r_hyd = GraphPublisher::publish_worktree_with_community_policy(&ws, &graphs, &PublishOptions::default(), CommunityPolicy::ForceRecompute).unwrap();
                    if r_hyd.cache_stats.load_outcome != CacheLoadOutcome::Hit
                        || r_hyd.cache_stats.reset_count != 0
                        || r_hyd.cache_stats.cache_hits != m1.file_count as u64
                        || r_hyd.cache_stats.cache_misses != 0
                        || r_hyd.cache_stats.files_reparsed != 0
                        || r_hyd.cache_stats.files_reresolved != 0 {
                        failures.push(format!("KT-PUB-06/typescript: ForceRecompute expected Hit & 0 reparses, got {:?}", r_hyd.cache_stats));
                    }
                    if !matches!(&r_hyd.outcome, PublishOutcome::Published { generation_id: 2, manifest: m2 } if m2.dirty_sig_hex == m1.dirty_sig_hex && m2.node_count == m1.node_count && m2.edge_count == m1.edge_count && m2.file_count == m1.file_count) {
                        failures.push(format!("KT-PUB-06/typescript: ForceRecompute gen 2 manifest mismatch: {:?}", r_hyd.outcome));
                    }
                    // KT-C-R03a Part B: Delete source worktree on disk BEFORE SQLite hydration to prove 0 source parses
                    fs::remove_dir_all(&ws).unwrap();
                    assert!(!ws.exists());
                    let (hyd_opt, hyd_out, hyd_resets) = IrCache::load_and_hydrate_workspace_for_test(&layout, &compat_key, IrCacheLimits::default()).unwrap();
                    if hyd_out != CacheLoadOutcome::Hit || hyd_resets != 0 || hyd_opt.is_none() {
                        failures.push(format!("KT-PUB-06/typescript: SQLite hydration with deleted sources expected Hit/0 resets/Some, got {hyd_out:?} resets={hyd_resets}"));
                    } else if let Some(hyd_ws) = hyd_opt {
                        if hyd_ws.cached_file_digests_for_test() != expected_src_digests {
                            failures.push(format!("KT-PUB-06/typescript: hydrated file digests mismatch expected={expected_src_digests:?} actual={:?}", hyd_ws.cached_file_digests_for_test()));
                        }
                        let hyd_edge_cnt = hyd_ws.graph().edges.iter().filter(|e| e.src == "app.ts::run#function" && e.dst == "svc.ts::helper#function" && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.provenance.site_line == 2).count();
                        if hyd_edge_cnt != 1 {
                            failures.push(format!("KT-PUB-06/typescript: hydrated graph expected 1 edge @L2, got {hyd_edge_cnt}"));
                        }
                    }
                }
                other => failures.push(format!("KT-PUB-06/typescript: expected Published gen 1, got {other:?}")),
            }
        }
        // javascript
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            fs::create_dir_all(&ws).unwrap();
            let rel_paths = vec!["app.js", "svc.js"];
            let mut expected_src_digests: BTreeMap<String, String> = BTreeMap::new();
            let fp = ws.join("app.js");
            if let Some(par) = fp.parent() { fs::create_dir_all(par).unwrap(); }
            let bytes_src = "import { helper } from './svc.js';\nexport function run() { return helper(); }\n".as_bytes();
            fs::write(&fp, bytes_src).unwrap();
            expected_src_digests.insert("app.js".to_string(), hex::encode(blake3::hash(bytes_src).as_bytes()));
            let fp = ws.join("svc.js");
            if let Some(par) = fp.parent() { fs::create_dir_all(par).unwrap(); }
            let bytes_src = "export function helper() { return 1; }\n".as_bytes();
            fs::write(&fp, bytes_src).unwrap();
            expected_src_digests.insert("svc.js".to_string(), hex::encode(blake3::hash(bytes_src).as_bytes()));
            let r1 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
            if r1.cache_stats.load_outcome != CacheLoadOutcome::ColdMiss || r1.cache_stats.write_status != CacheWriteStatus::Written {
                failures.push(format!("KT-PUB-06/javascript: expected ColdMiss+Written, got {:?}/{:?}", r1.cache_stats.load_outcome, r1.cache_stats.write_status));
            }
            match &r1.outcome {
                PublishOutcome::Published { generation_id: 1, manifest: m1 } => {
                    if m1.file_count as usize != expected_src_digests.len() || r1.cache_stats.cache_hits != 0 || r1.cache_stats.files_reparsed != m1.file_count as u64 {
                        failures.push(format!("KT-PUB-06/javascript: cold stats mismatch file_count={} expected={} stats={:?}", m1.file_count, expected_src_digests.len(), r1.cache_stats));
                    }
                    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
                    let compat_key = IrCacheCompatKey::current_for_worktree(
                        layout.worktree_id.clone(),
                        enabled_implemented_langs_mask(),
                        RESOLUTION_PROFILE_ID_V1,
                    );
                    let owned = OwnedCsrView::from_bytes(&fs::read(layout.worktree_dir.join(&m1.snapshot_file)).unwrap()).unwrap();
                    let mmap = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
                    for rp in &rel_paths {
                        if *rp == "go.mod" || *rp == "Cargo.toml" || *rp == "tsconfig.json" || *rp == "package.json" {
                            continue;
                        }
                        let exp_fk = if rp.ends_with(".h") {
                            FileKind::CHeader
                        } else if rp.ends_with(".hpp") {
                            FileKind::CppHeader
                        } else {
                            FileKind::JavaScript
                        };
                        if FileKind::from_rel_path(rp) != exp_fk {
                            failures.push(format!("KT-PUB-06/javascript: FileKind mismatch on {rp}"));
                        }
                        let oc = owned.file_capability(rp);
                        let mc = mmap.file_capability(rp);
                        if oc != mc {
                            failures.push(format!("KT-PUB-06/javascript: Owned != Mmap file_capability on {rp}"));
                        }
                        match oc {
                            Some(cap) if cap.language == "javascript" && cap.call_graph == "javascript_ast_v2_cross_file" => {}
                            other => failures.push(format!("KT-PUB-06/javascript: capability mismatch on {rp}: {other:?}")),
                        }
                    }
                    let os = owned.lookup_symbol("app.js::run#function");
                    let od = owned.lookup_symbol("svc.js::helper#function");
                    let ms = mmap.lookup_symbol("app.js::run#function");
                    let md = mmap.lookup_symbol("svc.js::helper#function");
                    match (os, od, ms, md) {
                        (Some(os), Some(od), Some(ms), Some(md)) => {
                            let o_cnt = owned.outgoing_compact_edges(os.id).iter().filter(|e| e.target_node == od.id.0 && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.source_line == 2).count();
                            let m_cnt = mmap.outgoing_compact_edges(ms.id).iter().filter(|e| e.target_node == md.id.0 && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.source_line == 2).count();
                            if o_cnt != 1 || m_cnt != 1 {
                                failures.push(format!("KT-PUB-06/javascript: compact Calls count owned={o_cnt} mmap={m_cnt} expected 1 @L2"));
                            }
                        }
                        _ => failures.push("KT-PUB-06/javascript: missing src or dst symbol in Owned/Mmap CSR".to_string()),
                    }
                    let r2 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
                    if !matches!(r2.outcome, PublishOutcome::ReusedExisting { generation_id: 1, .. }) {
                        failures.push(format!("KT-PUB-06/javascript: expected ReusedExisting gen 1, got {:?}", r2.outcome));
                    }
                    // KT-C-R03a Part A: Production ForceRecompute publish path verifies Hit & 0 reparses via PublishCacheStats + public counters
                    let r_hyd = GraphPublisher::publish_worktree_with_community_policy(&ws, &graphs, &PublishOptions::default(), CommunityPolicy::ForceRecompute).unwrap();
                    if r_hyd.cache_stats.load_outcome != CacheLoadOutcome::Hit
                        || r_hyd.cache_stats.reset_count != 0
                        || r_hyd.cache_stats.cache_hits != m1.file_count as u64
                        || r_hyd.cache_stats.cache_misses != 0
                        || r_hyd.cache_stats.files_reparsed != 0
                        || r_hyd.cache_stats.files_reresolved != 0 {
                        failures.push(format!("KT-PUB-06/javascript: ForceRecompute expected Hit & 0 reparses, got {:?}", r_hyd.cache_stats));
                    }
                    if !matches!(&r_hyd.outcome, PublishOutcome::Published { generation_id: 2, manifest: m2 } if m2.dirty_sig_hex == m1.dirty_sig_hex && m2.node_count == m1.node_count && m2.edge_count == m1.edge_count && m2.file_count == m1.file_count) {
                        failures.push(format!("KT-PUB-06/javascript: ForceRecompute gen 2 manifest mismatch: {:?}", r_hyd.outcome));
                    }
                    // KT-C-R03a Part B: Delete source worktree on disk BEFORE SQLite hydration to prove 0 source parses
                    fs::remove_dir_all(&ws).unwrap();
                    assert!(!ws.exists());
                    let (hyd_opt, hyd_out, hyd_resets) = IrCache::load_and_hydrate_workspace_for_test(&layout, &compat_key, IrCacheLimits::default()).unwrap();
                    if hyd_out != CacheLoadOutcome::Hit || hyd_resets != 0 || hyd_opt.is_none() {
                        failures.push(format!("KT-PUB-06/javascript: SQLite hydration with deleted sources expected Hit/0 resets/Some, got {hyd_out:?} resets={hyd_resets}"));
                    } else if let Some(hyd_ws) = hyd_opt {
                        if hyd_ws.cached_file_digests_for_test() != expected_src_digests {
                            failures.push(format!("KT-PUB-06/javascript: hydrated file digests mismatch expected={expected_src_digests:?} actual={:?}", hyd_ws.cached_file_digests_for_test()));
                        }
                        let hyd_edge_cnt = hyd_ws.graph().edges.iter().filter(|e| e.src == "app.js::run#function" && e.dst == "svc.js::helper#function" && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.provenance.site_line == 2).count();
                        if hyd_edge_cnt != 1 {
                            failures.push(format!("KT-PUB-06/javascript: hydrated graph expected 1 edge @L2, got {hyd_edge_cnt}"));
                        }
                    }
                }
                other => failures.push(format!("KT-PUB-06/javascript: expected Published gen 1, got {other:?}")),
            }
        }
        // rust
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            fs::create_dir_all(&ws).unwrap();
            let rel_paths = vec!["src/lib.rs", "src/svc.rs"];
            let mut expected_src_digests: BTreeMap<String, String> = BTreeMap::new();
            let fp = ws.join("src/lib.rs");
            if let Some(par) = fp.parent() { fs::create_dir_all(par).unwrap(); }
            let bytes_src = "mod svc;\nuse svc::helper;\npub fn run() -> i32 { helper() }\n".as_bytes();
            fs::write(&fp, bytes_src).unwrap();
            expected_src_digests.insert("src/lib.rs".to_string(), hex::encode(blake3::hash(bytes_src).as_bytes()));
            let fp = ws.join("src/svc.rs");
            if let Some(par) = fp.parent() { fs::create_dir_all(par).unwrap(); }
            let bytes_src = "pub fn helper() -> i32 { 1 }\n".as_bytes();
            fs::write(&fp, bytes_src).unwrap();
            expected_src_digests.insert("src/svc.rs".to_string(), hex::encode(blake3::hash(bytes_src).as_bytes()));
            let r1 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
            if r1.cache_stats.load_outcome != CacheLoadOutcome::ColdMiss || r1.cache_stats.write_status != CacheWriteStatus::Written {
                failures.push(format!("KT-PUB-06/rust: expected ColdMiss+Written, got {:?}/{:?}", r1.cache_stats.load_outcome, r1.cache_stats.write_status));
            }
            match &r1.outcome {
                PublishOutcome::Published { generation_id: 1, manifest: m1 } => {
                    if m1.file_count as usize != expected_src_digests.len() || r1.cache_stats.cache_hits != 0 || r1.cache_stats.files_reparsed != m1.file_count as u64 {
                        failures.push(format!("KT-PUB-06/rust: cold stats mismatch file_count={} expected={} stats={:?}", m1.file_count, expected_src_digests.len(), r1.cache_stats));
                    }
                    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
                    let compat_key = IrCacheCompatKey::current_for_worktree(
                        layout.worktree_id.clone(),
                        enabled_implemented_langs_mask(),
                        RESOLUTION_PROFILE_ID_V1,
                    );
                    let owned = OwnedCsrView::from_bytes(&fs::read(layout.worktree_dir.join(&m1.snapshot_file)).unwrap()).unwrap();
                    let mmap = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
                    for rp in &rel_paths {
                        if *rp == "go.mod" || *rp == "Cargo.toml" || *rp == "tsconfig.json" || *rp == "package.json" {
                            continue;
                        }
                        let exp_fk = if rp.ends_with(".h") {
                            FileKind::CHeader
                        } else if rp.ends_with(".hpp") {
                            FileKind::CppHeader
                        } else {
                            FileKind::Rust
                        };
                        if FileKind::from_rel_path(rp) != exp_fk {
                            failures.push(format!("KT-PUB-06/rust: FileKind mismatch on {rp}"));
                        }
                        let oc = owned.file_capability(rp);
                        let mc = mmap.file_capability(rp);
                        if oc != mc {
                            failures.push(format!("KT-PUB-06/rust: Owned != Mmap file_capability on {rp}"));
                        }
                        match oc {
                            Some(cap) if cap.language == "rust" && cap.call_graph == "rust_ast_v2_cross_file" => {}
                            other => failures.push(format!("KT-PUB-06/rust: capability mismatch on {rp}: {other:?}")),
                        }
                    }
                    let os = owned.lookup_symbol("src/lib.rs::run#function");
                    let od = owned.lookup_symbol("src/svc.rs::helper#function");
                    let ms = mmap.lookup_symbol("src/lib.rs::run#function");
                    let md = mmap.lookup_symbol("src/svc.rs::helper#function");
                    match (os, od, ms, md) {
                        (Some(os), Some(od), Some(ms), Some(md)) => {
                            let o_cnt = owned.outgoing_compact_edges(os.id).iter().filter(|e| e.target_node == od.id.0 && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.source_line == 3).count();
                            let m_cnt = mmap.outgoing_compact_edges(ms.id).iter().filter(|e| e.target_node == md.id.0 && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.source_line == 3).count();
                            if o_cnt != 1 || m_cnt != 1 {
                                failures.push(format!("KT-PUB-06/rust: compact Calls count owned={o_cnt} mmap={m_cnt} expected 1 @L3"));
                            }
                        }
                        _ => failures.push("KT-PUB-06/rust: missing src or dst symbol in Owned/Mmap CSR".to_string()),
                    }
                    let r2 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
                    if !matches!(r2.outcome, PublishOutcome::ReusedExisting { generation_id: 1, .. }) {
                        failures.push(format!("KT-PUB-06/rust: expected ReusedExisting gen 1, got {:?}", r2.outcome));
                    }
                    // KT-C-R03a Part A: Production ForceRecompute publish path verifies Hit & 0 reparses via PublishCacheStats + public counters
                    let r_hyd = GraphPublisher::publish_worktree_with_community_policy(&ws, &graphs, &PublishOptions::default(), CommunityPolicy::ForceRecompute).unwrap();
                    if r_hyd.cache_stats.load_outcome != CacheLoadOutcome::Hit
                        || r_hyd.cache_stats.reset_count != 0
                        || r_hyd.cache_stats.cache_hits != m1.file_count as u64
                        || r_hyd.cache_stats.cache_misses != 0
                        || r_hyd.cache_stats.files_reparsed != 0
                        || r_hyd.cache_stats.files_reresolved != 0 {
                        failures.push(format!("KT-PUB-06/rust: ForceRecompute expected Hit & 0 reparses, got {:?}", r_hyd.cache_stats));
                    }
                    if !matches!(&r_hyd.outcome, PublishOutcome::Published { generation_id: 2, manifest: m2 } if m2.dirty_sig_hex == m1.dirty_sig_hex && m2.node_count == m1.node_count && m2.edge_count == m1.edge_count && m2.file_count == m1.file_count) {
                        failures.push(format!("KT-PUB-06/rust: ForceRecompute gen 2 manifest mismatch: {:?}", r_hyd.outcome));
                    }
                    // KT-C-R03a Part B: Delete source worktree on disk BEFORE SQLite hydration to prove 0 source parses
                    fs::remove_dir_all(&ws).unwrap();
                    assert!(!ws.exists());
                    let (hyd_opt, hyd_out, hyd_resets) = IrCache::load_and_hydrate_workspace_for_test(&layout, &compat_key, IrCacheLimits::default()).unwrap();
                    if hyd_out != CacheLoadOutcome::Hit || hyd_resets != 0 || hyd_opt.is_none() {
                        failures.push(format!("KT-PUB-06/rust: SQLite hydration with deleted sources expected Hit/0 resets/Some, got {hyd_out:?} resets={hyd_resets}"));
                    } else if let Some(hyd_ws) = hyd_opt {
                        if hyd_ws.cached_file_digests_for_test() != expected_src_digests {
                            failures.push(format!("KT-PUB-06/rust: hydrated file digests mismatch expected={expected_src_digests:?} actual={:?}", hyd_ws.cached_file_digests_for_test()));
                        }
                        let hyd_edge_cnt = hyd_ws.graph().edges.iter().filter(|e| e.src == "src/lib.rs::run#function" && e.dst == "src/svc.rs::helper#function" && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.provenance.site_line == 3).count();
                        if hyd_edge_cnt != 1 {
                            failures.push(format!("KT-PUB-06/rust: hydrated graph expected 1 edge @L3, got {hyd_edge_cnt}"));
                        }
                    }
                }
                other => failures.push(format!("KT-PUB-06/rust: expected Published gen 1, got {other:?}")),
            }
        }
        // go
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            fs::create_dir_all(&ws).unwrap();
            let rel_paths = vec!["go.mod", "main.go"];
            let mut expected_src_digests: BTreeMap<String, String> = BTreeMap::new();
            let fp = ws.join("go.mod");
            if let Some(par) = fp.parent() { fs::create_dir_all(par).unwrap(); }
            let bytes_src = "module example.com/app\ngo 1.21\n".as_bytes();
            fs::write(&fp, bytes_src).unwrap();
            let fp = ws.join("main.go");
            if let Some(par) = fp.parent() { fs::create_dir_all(par).unwrap(); }
            let bytes_src = "package main\nfunc helper() int { return 1 }\nfunc run() int { return helper() }\n".as_bytes();
            fs::write(&fp, bytes_src).unwrap();
            expected_src_digests.insert("main.go".to_string(), hex::encode(blake3::hash(bytes_src).as_bytes()));
            let r1 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
            if r1.cache_stats.load_outcome != CacheLoadOutcome::ColdMiss || r1.cache_stats.write_status != CacheWriteStatus::Written {
                failures.push(format!("KT-PUB-06/go: expected ColdMiss+Written, got {:?}/{:?}", r1.cache_stats.load_outcome, r1.cache_stats.write_status));
            }
            match &r1.outcome {
                PublishOutcome::Published { generation_id: 1, manifest: m1 } => {
                    if m1.file_count as usize != expected_src_digests.len() || r1.cache_stats.cache_hits != 0 || r1.cache_stats.files_reparsed != m1.file_count as u64 {
                        failures.push(format!("KT-PUB-06/go: cold stats mismatch file_count={} expected={} stats={:?}", m1.file_count, expected_src_digests.len(), r1.cache_stats));
                    }
                    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
                    let compat_key = IrCacheCompatKey::current_for_worktree(
                        layout.worktree_id.clone(),
                        enabled_implemented_langs_mask(),
                        RESOLUTION_PROFILE_ID_V1,
                    );
                    let owned = OwnedCsrView::from_bytes(&fs::read(layout.worktree_dir.join(&m1.snapshot_file)).unwrap()).unwrap();
                    let mmap = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
                    for rp in &rel_paths {
                        if *rp == "go.mod" || *rp == "Cargo.toml" || *rp == "tsconfig.json" || *rp == "package.json" {
                            continue;
                        }
                        let exp_fk = if rp.ends_with(".h") {
                            FileKind::CHeader
                        } else if rp.ends_with(".hpp") {
                            FileKind::CppHeader
                        } else {
                            FileKind::Go
                        };
                        if FileKind::from_rel_path(rp) != exp_fk {
                            failures.push(format!("KT-PUB-06/go: FileKind mismatch on {rp}"));
                        }
                        let oc = owned.file_capability(rp);
                        let mc = mmap.file_capability(rp);
                        if oc != mc {
                            failures.push(format!("KT-PUB-06/go: Owned != Mmap file_capability on {rp}"));
                        }
                        match oc {
                            Some(cap) if cap.language == "go" && cap.call_graph == "go_ast_v2_cross_file" => {}
                            other => failures.push(format!("KT-PUB-06/go: capability mismatch on {rp}: {other:?}")),
                        }
                    }
                    let os = owned.lookup_symbol("main.go::run#function");
                    let od = owned.lookup_symbol("main.go::helper#function");
                    let ms = mmap.lookup_symbol("main.go::run#function");
                    let md = mmap.lookup_symbol("main.go::helper#function");
                    match (os, od, ms, md) {
                        (Some(os), Some(od), Some(ms), Some(md)) => {
                            let o_cnt = owned.outgoing_compact_edges(os.id).iter().filter(|e| e.target_node == od.id.0 && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.source_line == 3).count();
                            let m_cnt = mmap.outgoing_compact_edges(ms.id).iter().filter(|e| e.target_node == md.id.0 && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.source_line == 3).count();
                            if o_cnt != 1 || m_cnt != 1 {
                                failures.push(format!("KT-PUB-06/go: compact Calls count owned={o_cnt} mmap={m_cnt} expected 1 @L3"));
                            }
                        }
                        _ => failures.push("KT-PUB-06/go: missing src or dst symbol in Owned/Mmap CSR".to_string()),
                    }
                    let r2 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
                    if !matches!(r2.outcome, PublishOutcome::ReusedExisting { generation_id: 1, .. }) {
                        failures.push(format!("KT-PUB-06/go: expected ReusedExisting gen 1, got {:?}", r2.outcome));
                    }
                    // KT-C-R03a Part A: Production ForceRecompute publish path verifies Hit & 0 reparses via PublishCacheStats + public counters
                    let r_hyd = GraphPublisher::publish_worktree_with_community_policy(&ws, &graphs, &PublishOptions::default(), CommunityPolicy::ForceRecompute).unwrap();
                    if r_hyd.cache_stats.load_outcome != CacheLoadOutcome::Hit
                        || r_hyd.cache_stats.reset_count != 0
                        || r_hyd.cache_stats.cache_hits != m1.file_count as u64
                        || r_hyd.cache_stats.cache_misses != 0
                        || r_hyd.cache_stats.files_reparsed != 0
                        || r_hyd.cache_stats.files_reresolved != 0 {
                        failures.push(format!("KT-PUB-06/go: ForceRecompute expected Hit & 0 reparses, got {:?}", r_hyd.cache_stats));
                    }
                    if !matches!(&r_hyd.outcome, PublishOutcome::Published { generation_id: 2, manifest: m2 } if m2.dirty_sig_hex == m1.dirty_sig_hex && m2.node_count == m1.node_count && m2.edge_count == m1.edge_count && m2.file_count == m1.file_count) {
                        failures.push(format!("KT-PUB-06/go: ForceRecompute gen 2 manifest mismatch: {:?}", r_hyd.outcome));
                    }
                    // KT-C-R03a Part B: Delete source worktree on disk BEFORE SQLite hydration to prove 0 source parses
                    fs::remove_dir_all(&ws).unwrap();
                    assert!(!ws.exists());
                    let (hyd_opt, hyd_out, hyd_resets) = IrCache::load_and_hydrate_workspace_for_test(&layout, &compat_key, IrCacheLimits::default()).unwrap();
                    if hyd_out != CacheLoadOutcome::Hit || hyd_resets != 0 || hyd_opt.is_none() {
                        failures.push(format!("KT-PUB-06/go: SQLite hydration with deleted sources expected Hit/0 resets/Some, got {hyd_out:?} resets={hyd_resets}"));
                    } else if let Some(hyd_ws) = hyd_opt {
                        if hyd_ws.cached_file_digests_for_test() != expected_src_digests {
                            failures.push(format!("KT-PUB-06/go: hydrated file digests mismatch expected={expected_src_digests:?} actual={:?}", hyd_ws.cached_file_digests_for_test()));
                        }
                        let hyd_edge_cnt = hyd_ws.graph().edges.iter().filter(|e| e.src == "main.go::run#function" && e.dst == "main.go::helper#function" && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.provenance.site_line == 3).count();
                        if hyd_edge_cnt != 1 {
                            failures.push(format!("KT-PUB-06/go: hydrated graph expected 1 edge @L3, got {hyd_edge_cnt}"));
                        }
                    }
                }
                other => failures.push(format!("KT-PUB-06/go: expected Published gen 1, got {other:?}")),
            }
        }
        // java
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            fs::create_dir_all(&ws).unwrap();
            let rel_paths = vec!["App.java"];
            let mut expected_src_digests: BTreeMap<String, String> = BTreeMap::new();
            let fp = ws.join("App.java");
            if let Some(par) = fp.parent() { fs::create_dir_all(par).unwrap(); }
            let bytes_src = "package app;\npublic class App {\n    static int helper() { return 1; }\n    static int run() { return helper(); }\n}\n".as_bytes();
            fs::write(&fp, bytes_src).unwrap();
            expected_src_digests.insert("App.java".to_string(), hex::encode(blake3::hash(bytes_src).as_bytes()));
            let r1 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
            if r1.cache_stats.load_outcome != CacheLoadOutcome::ColdMiss || r1.cache_stats.write_status != CacheWriteStatus::Written {
                failures.push(format!("KT-PUB-06/java: expected ColdMiss+Written, got {:?}/{:?}", r1.cache_stats.load_outcome, r1.cache_stats.write_status));
            }
            match &r1.outcome {
                PublishOutcome::Published { generation_id: 1, manifest: m1 } => {
                    if m1.file_count as usize != expected_src_digests.len() || r1.cache_stats.cache_hits != 0 || r1.cache_stats.files_reparsed != m1.file_count as u64 {
                        failures.push(format!("KT-PUB-06/java: cold stats mismatch file_count={} expected={} stats={:?}", m1.file_count, expected_src_digests.len(), r1.cache_stats));
                    }
                    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
                    let compat_key = IrCacheCompatKey::current_for_worktree(
                        layout.worktree_id.clone(),
                        enabled_implemented_langs_mask(),
                        RESOLUTION_PROFILE_ID_V1,
                    );
                    let owned = OwnedCsrView::from_bytes(&fs::read(layout.worktree_dir.join(&m1.snapshot_file)).unwrap()).unwrap();
                    let mmap = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
                    for rp in &rel_paths {
                        if *rp == "go.mod" || *rp == "Cargo.toml" || *rp == "tsconfig.json" || *rp == "package.json" {
                            continue;
                        }
                        let exp_fk = if rp.ends_with(".h") {
                            FileKind::CHeader
                        } else if rp.ends_with(".hpp") {
                            FileKind::CppHeader
                        } else {
                            FileKind::Java
                        };
                        if FileKind::from_rel_path(rp) != exp_fk {
                            failures.push(format!("KT-PUB-06/java: FileKind mismatch on {rp}"));
                        }
                        let oc = owned.file_capability(rp);
                        let mc = mmap.file_capability(rp);
                        if oc != mc {
                            failures.push(format!("KT-PUB-06/java: Owned != Mmap file_capability on {rp}"));
                        }
                        match oc {
                            Some(cap) if cap.language == "java" && cap.call_graph == "java_ast_v2_cross_file" => {}
                            other => failures.push(format!("KT-PUB-06/java: capability mismatch on {rp}: {other:?}")),
                        }
                    }
                    let os = owned.lookup_symbol("App.java::App.run#method#4346a6c95410169c");
                    let od = owned.lookup_symbol("App.java::App.helper#method#4346a6c95410169c");
                    let ms = mmap.lookup_symbol("App.java::App.run#method#4346a6c95410169c");
                    let md = mmap.lookup_symbol("App.java::App.helper#method#4346a6c95410169c");
                    match (os, od, ms, md) {
                        (Some(os), Some(od), Some(ms), Some(md)) => {
                            let o_cnt = owned.outgoing_compact_edges(os.id).iter().filter(|e| e.target_node == od.id.0 && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.source_line == 4).count();
                            let m_cnt = mmap.outgoing_compact_edges(ms.id).iter().filter(|e| e.target_node == md.id.0 && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.source_line == 4).count();
                            if o_cnt != 1 || m_cnt != 1 {
                                failures.push(format!("KT-PUB-06/java: compact Calls count owned={o_cnt} mmap={m_cnt} expected 1 @L4"));
                            }
                        }
                        _ => failures.push("KT-PUB-06/java: missing src or dst symbol in Owned/Mmap CSR".to_string()),
                    }
                    let r2 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
                    if !matches!(r2.outcome, PublishOutcome::ReusedExisting { generation_id: 1, .. }) {
                        failures.push(format!("KT-PUB-06/java: expected ReusedExisting gen 1, got {:?}", r2.outcome));
                    }
                    // KT-C-R03a Part A: Production ForceRecompute publish path verifies Hit & 0 reparses via PublishCacheStats + public counters
                    let r_hyd = GraphPublisher::publish_worktree_with_community_policy(&ws, &graphs, &PublishOptions::default(), CommunityPolicy::ForceRecompute).unwrap();
                    if r_hyd.cache_stats.load_outcome != CacheLoadOutcome::Hit
                        || r_hyd.cache_stats.reset_count != 0
                        || r_hyd.cache_stats.cache_hits != m1.file_count as u64
                        || r_hyd.cache_stats.cache_misses != 0
                        || r_hyd.cache_stats.files_reparsed != 0
                        || r_hyd.cache_stats.files_reresolved != 0 {
                        failures.push(format!("KT-PUB-06/java: ForceRecompute expected Hit & 0 reparses, got {:?}", r_hyd.cache_stats));
                    }
                    if !matches!(&r_hyd.outcome, PublishOutcome::Published { generation_id: 2, manifest: m2 } if m2.dirty_sig_hex == m1.dirty_sig_hex && m2.node_count == m1.node_count && m2.edge_count == m1.edge_count && m2.file_count == m1.file_count) {
                        failures.push(format!("KT-PUB-06/java: ForceRecompute gen 2 manifest mismatch: {:?}", r_hyd.outcome));
                    }
                    // KT-C-R03a Part B: Delete source worktree on disk BEFORE SQLite hydration to prove 0 source parses
                    fs::remove_dir_all(&ws).unwrap();
                    assert!(!ws.exists());
                    let (hyd_opt, hyd_out, hyd_resets) = IrCache::load_and_hydrate_workspace_for_test(&layout, &compat_key, IrCacheLimits::default()).unwrap();
                    if hyd_out != CacheLoadOutcome::Hit || hyd_resets != 0 || hyd_opt.is_none() {
                        failures.push(format!("KT-PUB-06/java: SQLite hydration with deleted sources expected Hit/0 resets/Some, got {hyd_out:?} resets={hyd_resets}"));
                    } else if let Some(hyd_ws) = hyd_opt {
                        if hyd_ws.cached_file_digests_for_test() != expected_src_digests {
                            failures.push(format!("KT-PUB-06/java: hydrated file digests mismatch expected={expected_src_digests:?} actual={:?}", hyd_ws.cached_file_digests_for_test()));
                        }
                        let hyd_edge_cnt = hyd_ws.graph().edges.iter().filter(|e| e.src == "App.java::App.run#method#4346a6c95410169c" && e.dst == "App.java::App.helper#method#4346a6c95410169c" && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.provenance.site_line == 4).count();
                        if hyd_edge_cnt != 1 {
                            failures.push(format!("KT-PUB-06/java: hydrated graph expected 1 edge @L4, got {hyd_edge_cnt}"));
                        }
                    }
                }
                other => failures.push(format!("KT-PUB-06/java: expected Published gen 1, got {other:?}")),
            }
        }
        // csharp
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            fs::create_dir_all(&ws).unwrap();
            let rel_paths = vec!["App.cs"];
            let mut expected_src_digests: BTreeMap<String, String> = BTreeMap::new();
            let fp = ws.join("App.cs");
            if let Some(par) = fp.parent() { fs::create_dir_all(par).unwrap(); }
            let bytes_src = "namespace App {\n    public class Svc {\n        public static int Helper() { return 1; }\n        public static int Run() { return Helper(); }\n    }\n}\n".as_bytes();
            fs::write(&fp, bytes_src).unwrap();
            expected_src_digests.insert("App.cs".to_string(), hex::encode(blake3::hash(bytes_src).as_bytes()));
            let r1 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
            if r1.cache_stats.load_outcome != CacheLoadOutcome::ColdMiss || r1.cache_stats.write_status != CacheWriteStatus::Written {
                failures.push(format!("KT-PUB-06/csharp: expected ColdMiss+Written, got {:?}/{:?}", r1.cache_stats.load_outcome, r1.cache_stats.write_status));
            }
            match &r1.outcome {
                PublishOutcome::Published { generation_id: 1, manifest: m1 } => {
                    if m1.file_count as usize != expected_src_digests.len() || r1.cache_stats.cache_hits != 0 || r1.cache_stats.files_reparsed != m1.file_count as u64 {
                        failures.push(format!("KT-PUB-06/csharp: cold stats mismatch file_count={} expected={} stats={:?}", m1.file_count, expected_src_digests.len(), r1.cache_stats));
                    }
                    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
                    let compat_key = IrCacheCompatKey::current_for_worktree(
                        layout.worktree_id.clone(),
                        enabled_implemented_langs_mask(),
                        RESOLUTION_PROFILE_ID_V1,
                    );
                    let owned = OwnedCsrView::from_bytes(&fs::read(layout.worktree_dir.join(&m1.snapshot_file)).unwrap()).unwrap();
                    let mmap = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
                    for rp in &rel_paths {
                        if *rp == "go.mod" || *rp == "Cargo.toml" || *rp == "tsconfig.json" || *rp == "package.json" {
                            continue;
                        }
                        let exp_fk = if rp.ends_with(".h") {
                            FileKind::CHeader
                        } else if rp.ends_with(".hpp") {
                            FileKind::CppHeader
                        } else {
                            FileKind::CSharp
                        };
                        if FileKind::from_rel_path(rp) != exp_fk {
                            failures.push(format!("KT-PUB-06/csharp: FileKind mismatch on {rp}"));
                        }
                        let oc = owned.file_capability(rp);
                        let mc = mmap.file_capability(rp);
                        if oc != mc {
                            failures.push(format!("KT-PUB-06/csharp: Owned != Mmap file_capability on {rp}"));
                        }
                        match oc {
                            Some(cap) if cap.language == "csharp" && cap.call_graph == "csharp_ast_v2_cross_file" => {}
                            other => failures.push(format!("KT-PUB-06/csharp: capability mismatch on {rp}: {other:?}")),
                        }
                    }
                    let os = owned.lookup_symbol("App.cs::App.Svc.Run#method#63eb37c69147b32f");
                    let od = owned.lookup_symbol("App.cs::App.Svc.Helper#method#63eb37c69147b32f");
                    let ms = mmap.lookup_symbol("App.cs::App.Svc.Run#method#63eb37c69147b32f");
                    let md = mmap.lookup_symbol("App.cs::App.Svc.Helper#method#63eb37c69147b32f");
                    match (os, od, ms, md) {
                        (Some(os), Some(od), Some(ms), Some(md)) => {
                            let o_cnt = owned.outgoing_compact_edges(os.id).iter().filter(|e| e.target_node == od.id.0 && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.source_line == 4).count();
                            let m_cnt = mmap.outgoing_compact_edges(ms.id).iter().filter(|e| e.target_node == md.id.0 && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.source_line == 4).count();
                            if o_cnt != 1 || m_cnt != 1 {
                                failures.push(format!("KT-PUB-06/csharp: compact Calls count owned={o_cnt} mmap={m_cnt} expected 1 @L4"));
                            }
                        }
                        _ => failures.push("KT-PUB-06/csharp: missing src or dst symbol in Owned/Mmap CSR".to_string()),
                    }
                    let r2 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
                    if !matches!(r2.outcome, PublishOutcome::ReusedExisting { generation_id: 1, .. }) {
                        failures.push(format!("KT-PUB-06/csharp: expected ReusedExisting gen 1, got {:?}", r2.outcome));
                    }
                    // KT-C-R03a Part A: Production ForceRecompute publish path verifies Hit & 0 reparses via PublishCacheStats + public counters
                    reset_csharp_thread_parse_stats();
                    let r_hyd = GraphPublisher::publish_worktree_with_community_policy(&ws, &graphs, &PublishOptions::default(), CommunityPolicy::ForceRecompute).unwrap();
                    if csharp_thread_parse_stats().file_parse_calls != 0 { failures.push("KT-PUB-06/csharp: ForceRecompute hydrated publish parsed source".to_string()); }
                    if r_hyd.cache_stats.load_outcome != CacheLoadOutcome::Hit
                        || r_hyd.cache_stats.reset_count != 0
                        || r_hyd.cache_stats.cache_hits != m1.file_count as u64
                        || r_hyd.cache_stats.cache_misses != 0
                        || r_hyd.cache_stats.files_reparsed != 0
                        || r_hyd.cache_stats.files_reresolved != 0 {
                        failures.push(format!("KT-PUB-06/csharp: ForceRecompute expected Hit & 0 reparses, got {:?}", r_hyd.cache_stats));
                    }
                    if !matches!(&r_hyd.outcome, PublishOutcome::Published { generation_id: 2, manifest: m2 } if m2.dirty_sig_hex == m1.dirty_sig_hex && m2.node_count == m1.node_count && m2.edge_count == m1.edge_count && m2.file_count == m1.file_count) {
                        failures.push(format!("KT-PUB-06/csharp: ForceRecompute gen 2 manifest mismatch: {:?}", r_hyd.outcome));
                    }
                    // KT-C-R03a Part B: Delete source worktree on disk BEFORE SQLite hydration to prove 0 source parses
                    fs::remove_dir_all(&ws).unwrap();
                    assert!(!ws.exists());
                    reset_csharp_thread_parse_stats();
                    let (hyd_opt, hyd_out, hyd_resets) = IrCache::load_and_hydrate_workspace_for_test(&layout, &compat_key, IrCacheLimits::default()).unwrap();
                    if csharp_thread_parse_stats().file_parse_calls != 0 { failures.push("KT-PUB-06/csharp: direct SQLite hydration parsed source".to_string()); }
                    if hyd_out != CacheLoadOutcome::Hit || hyd_resets != 0 || hyd_opt.is_none() {
                        failures.push(format!("KT-PUB-06/csharp: SQLite hydration with deleted sources expected Hit/0 resets/Some, got {hyd_out:?} resets={hyd_resets}"));
                    } else if let Some(hyd_ws) = hyd_opt {
                        if hyd_ws.cached_file_digests_for_test() != expected_src_digests {
                            failures.push(format!("KT-PUB-06/csharp: hydrated file digests mismatch expected={expected_src_digests:?} actual={:?}", hyd_ws.cached_file_digests_for_test()));
                        }
                        let hyd_edge_cnt = hyd_ws.graph().edges.iter().filter(|e| e.src == "App.cs::App.Svc.Run#method#63eb37c69147b32f" && e.dst == "App.cs::App.Svc.Helper#method#63eb37c69147b32f" && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.provenance.site_line == 4).count();
                        if hyd_edge_cnt != 1 {
                            failures.push(format!("KT-PUB-06/csharp: hydrated graph expected 1 edge @L4, got {hyd_edge_cnt}"));
                        }
                    }
                }
                other => failures.push(format!("KT-PUB-06/csharp: expected Published gen 1, got {other:?}")),
            }
        }
        // bash
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            fs::create_dir_all(&ws).unwrap();
            let rel_paths = vec!["main.sh"];
            let mut expected_src_digests: BTreeMap<String, String> = BTreeMap::new();
            let fp = ws.join("main.sh");
            if let Some(par) = fp.parent() { fs::create_dir_all(par).unwrap(); }
            let bytes_src = "#!/usr/bin/env bash\nhelper() { echo ok; }\nrun() { helper; }\n".as_bytes();
            fs::write(&fp, bytes_src).unwrap();
            expected_src_digests.insert("main.sh".to_string(), hex::encode(blake3::hash(bytes_src).as_bytes()));
            let r1 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
            if r1.cache_stats.load_outcome != CacheLoadOutcome::ColdMiss || r1.cache_stats.write_status != CacheWriteStatus::Written {
                failures.push(format!("KT-PUB-06/bash: expected ColdMiss+Written, got {:?}/{:?}", r1.cache_stats.load_outcome, r1.cache_stats.write_status));
            }
            match &r1.outcome {
                PublishOutcome::Published { generation_id: 1, manifest: m1 } => {
                    if m1.file_count as usize != expected_src_digests.len() || r1.cache_stats.cache_hits != 0 || r1.cache_stats.files_reparsed != m1.file_count as u64 {
                        failures.push(format!("KT-PUB-06/bash: cold stats mismatch file_count={} expected={} stats={:?}", m1.file_count, expected_src_digests.len(), r1.cache_stats));
                    }
                    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
                    let compat_key = IrCacheCompatKey::current_for_worktree(
                        layout.worktree_id.clone(),
                        enabled_implemented_langs_mask(),
                        RESOLUTION_PROFILE_ID_V1,
                    );
                    let owned = OwnedCsrView::from_bytes(&fs::read(layout.worktree_dir.join(&m1.snapshot_file)).unwrap()).unwrap();
                    let mmap = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
                    for rp in &rel_paths {
                        if *rp == "go.mod" || *rp == "Cargo.toml" || *rp == "tsconfig.json" || *rp == "package.json" {
                            continue;
                        }
                        let exp_fk = if rp.ends_with(".h") {
                            FileKind::CHeader
                        } else if rp.ends_with(".hpp") {
                            FileKind::CppHeader
                        } else {
                            FileKind::Bash
                        };
                        if FileKind::from_rel_path(rp) != exp_fk {
                            failures.push(format!("KT-PUB-06/bash: FileKind mismatch on {rp}"));
                        }
                        let oc = owned.file_capability(rp);
                        let mc = mmap.file_capability(rp);
                        if oc != mc {
                            failures.push(format!("KT-PUB-06/bash: Owned != Mmap file_capability on {rp}"));
                        }
                        match oc {
                            Some(cap) if cap.language == "bash" && cap.call_graph == "bash_ast_v2_cross_file" => {}
                            other => failures.push(format!("KT-PUB-06/bash: capability mismatch on {rp}: {other:?}")),
                        }
                    }
                    let os = owned.lookup_symbol("main.sh::run#function");
                    let od = owned.lookup_symbol("main.sh::helper#function");
                    let ms = mmap.lookup_symbol("main.sh::run#function");
                    let md = mmap.lookup_symbol("main.sh::helper#function");
                    match (os, od, ms, md) {
                        (Some(os), Some(od), Some(ms), Some(md)) => {
                            let o_cnt = owned.outgoing_compact_edges(os.id).iter().filter(|e| e.target_node == od.id.0 && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.source_line == 3).count();
                            let m_cnt = mmap.outgoing_compact_edges(ms.id).iter().filter(|e| e.target_node == md.id.0 && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.source_line == 3).count();
                            if o_cnt != 1 || m_cnt != 1 {
                                failures.push(format!("KT-PUB-06/bash: compact Calls count owned={o_cnt} mmap={m_cnt} expected 1 @L3"));
                            }
                        }
                        _ => failures.push("KT-PUB-06/bash: missing src or dst symbol in Owned/Mmap CSR".to_string()),
                    }
                    let r2 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
                    if !matches!(r2.outcome, PublishOutcome::ReusedExisting { generation_id: 1, .. }) {
                        failures.push(format!("KT-PUB-06/bash: expected ReusedExisting gen 1, got {:?}", r2.outcome));
                    }
                    // KT-C-R03a Part A: Production ForceRecompute publish path verifies Hit & 0 reparses via PublishCacheStats + public counters
                    reset_bash_thread_parse_stats();
                    let r_hyd = GraphPublisher::publish_worktree_with_community_policy(&ws, &graphs, &PublishOptions::default(), CommunityPolicy::ForceRecompute).unwrap();
                    if bash_thread_parse_stats().file_parse_calls != 0 { failures.push("KT-PUB-06/bash: ForceRecompute hydrated publish parsed source".to_string()); }
                    if r_hyd.cache_stats.load_outcome != CacheLoadOutcome::Hit
                        || r_hyd.cache_stats.reset_count != 0
                        || r_hyd.cache_stats.cache_hits != m1.file_count as u64
                        || r_hyd.cache_stats.cache_misses != 0
                        || r_hyd.cache_stats.files_reparsed != 0
                        || r_hyd.cache_stats.files_reresolved != 0 {
                        failures.push(format!("KT-PUB-06/bash: ForceRecompute expected Hit & 0 reparses, got {:?}", r_hyd.cache_stats));
                    }
                    if !matches!(&r_hyd.outcome, PublishOutcome::Published { generation_id: 2, manifest: m2 } if m2.dirty_sig_hex == m1.dirty_sig_hex && m2.node_count == m1.node_count && m2.edge_count == m1.edge_count && m2.file_count == m1.file_count) {
                        failures.push(format!("KT-PUB-06/bash: ForceRecompute gen 2 manifest mismatch: {:?}", r_hyd.outcome));
                    }
                    // KT-C-R03a Part B: Delete source worktree on disk BEFORE SQLite hydration to prove 0 source parses
                    fs::remove_dir_all(&ws).unwrap();
                    assert!(!ws.exists());
                    reset_bash_thread_parse_stats();
                    let (hyd_opt, hyd_out, hyd_resets) = IrCache::load_and_hydrate_workspace_for_test(&layout, &compat_key, IrCacheLimits::default()).unwrap();
                    if bash_thread_parse_stats().file_parse_calls != 0 { failures.push("KT-PUB-06/bash: direct SQLite hydration parsed source".to_string()); }
                    if hyd_out != CacheLoadOutcome::Hit || hyd_resets != 0 || hyd_opt.is_none() {
                        failures.push(format!("KT-PUB-06/bash: SQLite hydration with deleted sources expected Hit/0 resets/Some, got {hyd_out:?} resets={hyd_resets}"));
                    } else if let Some(hyd_ws) = hyd_opt {
                        if hyd_ws.cached_file_digests_for_test() != expected_src_digests {
                            failures.push(format!("KT-PUB-06/bash: hydrated file digests mismatch expected={expected_src_digests:?} actual={:?}", hyd_ws.cached_file_digests_for_test()));
                        }
                        let hyd_edge_cnt = hyd_ws.graph().edges.iter().filter(|e| e.src == "main.sh::run#function" && e.dst == "main.sh::helper#function" && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.provenance.site_line == 3).count();
                        if hyd_edge_cnt != 1 {
                            failures.push(format!("KT-PUB-06/bash: hydrated graph expected 1 edge @L3, got {hyd_edge_cnt}"));
                        }
                    }
                }
                other => failures.push(format!("KT-PUB-06/bash: expected Published gen 1, got {other:?}")),
            }
        }
        // c
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            fs::create_dir_all(&ws).unwrap();
            let rel_paths = vec!["api.h", "main.c"];
            let mut expected_src_digests: BTreeMap<String, String> = BTreeMap::new();
            let fp = ws.join("api.h");
            if let Some(par) = fp.parent() { fs::create_dir_all(par).unwrap(); }
            let bytes_src = "int svc(int x);\n".as_bytes();
            fs::write(&fp, bytes_src).unwrap();
            expected_src_digests.insert("api.h".to_string(), hex::encode(blake3::hash(bytes_src).as_bytes()));
            let fp = ws.join("main.c");
            if let Some(par) = fp.parent() { fs::create_dir_all(par).unwrap(); }
            let bytes_src = "#include \"api.h\"\nint svc(int x) { return x; }\nint run(void) { return svc(1); }\n".as_bytes();
            fs::write(&fp, bytes_src).unwrap();
            expected_src_digests.insert("main.c".to_string(), hex::encode(blake3::hash(bytes_src).as_bytes()));
            let r1 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
            if r1.cache_stats.load_outcome != CacheLoadOutcome::ColdMiss || r1.cache_stats.write_status != CacheWriteStatus::Written {
                failures.push(format!("KT-PUB-06/c: expected ColdMiss+Written, got {:?}/{:?}", r1.cache_stats.load_outcome, r1.cache_stats.write_status));
            }
            match &r1.outcome {
                PublishOutcome::Published { generation_id: 1, manifest: m1 } => {
                    if m1.file_count as usize != expected_src_digests.len() || r1.cache_stats.cache_hits != 0 || r1.cache_stats.files_reparsed != m1.file_count as u64 {
                        failures.push(format!("KT-PUB-06/c: cold stats mismatch file_count={} expected={} stats={:?}", m1.file_count, expected_src_digests.len(), r1.cache_stats));
                    }
                    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
                    let compat_key = IrCacheCompatKey::current_for_worktree(
                        layout.worktree_id.clone(),
                        enabled_implemented_langs_mask(),
                        RESOLUTION_PROFILE_ID_V1,
                    );
                    let owned = OwnedCsrView::from_bytes(&fs::read(layout.worktree_dir.join(&m1.snapshot_file)).unwrap()).unwrap();
                    let mmap = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
                    for rp in &rel_paths {
                        if *rp == "go.mod" || *rp == "Cargo.toml" || *rp == "tsconfig.json" || *rp == "package.json" {
                            continue;
                        }
                        let exp_fk = if rp.ends_with(".h") {
                            FileKind::CHeader
                        } else if rp.ends_with(".hpp") {
                            FileKind::CppHeader
                        } else {
                            FileKind::C
                        };
                        if FileKind::from_rel_path(rp) != exp_fk {
                            failures.push(format!("KT-PUB-06/c: FileKind mismatch on {rp}"));
                        }
                        let oc = owned.file_capability(rp);
                        let mc = mmap.file_capability(rp);
                        if oc != mc {
                            failures.push(format!("KT-PUB-06/c: Owned != Mmap file_capability on {rp}"));
                        }
                        match oc {
                            Some(cap) if cap.language == "c" && cap.call_graph == "c_ast_v2_cross_file" => {}
                            other => failures.push(format!("KT-PUB-06/c: capability mismatch on {rp}: {other:?}")),
                        }
                    }
                    let os = owned.lookup_symbol("main.c::run#function");
                    let od = owned.lookup_symbol("main.c::svc#function");
                    let ms = mmap.lookup_symbol("main.c::run#function");
                    let md = mmap.lookup_symbol("main.c::svc#function");
                    match (os, od, ms, md) {
                        (Some(os), Some(od), Some(ms), Some(md)) => {
                            let o_cnt = owned.outgoing_compact_edges(os.id).iter().filter(|e| e.target_node == od.id.0 && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.source_line == 3).count();
                            let m_cnt = mmap.outgoing_compact_edges(ms.id).iter().filter(|e| e.target_node == md.id.0 && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.source_line == 3).count();
                            if o_cnt != 1 || m_cnt != 1 {
                                failures.push(format!("KT-PUB-06/c: compact Calls count owned={o_cnt} mmap={m_cnt} expected 1 @L3"));
                            }
                        }
                        _ => failures.push("KT-PUB-06/c: missing src or dst symbol in Owned/Mmap CSR".to_string()),
                    }
                    let r2 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
                    if !matches!(r2.outcome, PublishOutcome::ReusedExisting { generation_id: 1, .. }) {
                        failures.push(format!("KT-PUB-06/c: expected ReusedExisting gen 1, got {:?}", r2.outcome));
                    }
                    // KT-C-R03a Part A: Production ForceRecompute publish path verifies Hit & 0 reparses via PublishCacheStats + public counters
                    reset_c_thread_parse_stats();
                    let r_hyd = GraphPublisher::publish_worktree_with_community_policy(&ws, &graphs, &PublishOptions::default(), CommunityPolicy::ForceRecompute).unwrap();
                    if c_thread_parse_stats().file_parse_calls != 0 { failures.push("KT-PUB-06/c: ForceRecompute hydrated publish parsed source".to_string()); }
                    if r_hyd.cache_stats.load_outcome != CacheLoadOutcome::Hit
                        || r_hyd.cache_stats.reset_count != 0
                        || r_hyd.cache_stats.cache_hits != m1.file_count as u64
                        || r_hyd.cache_stats.cache_misses != 0
                        || r_hyd.cache_stats.files_reparsed != 0
                        || r_hyd.cache_stats.files_reresolved != 0 {
                        failures.push(format!("KT-PUB-06/c: ForceRecompute expected Hit & 0 reparses, got {:?}", r_hyd.cache_stats));
                    }
                    if !matches!(&r_hyd.outcome, PublishOutcome::Published { generation_id: 2, manifest: m2 } if m2.dirty_sig_hex == m1.dirty_sig_hex && m2.node_count == m1.node_count && m2.edge_count == m1.edge_count && m2.file_count == m1.file_count) {
                        failures.push(format!("KT-PUB-06/c: ForceRecompute gen 2 manifest mismatch: {:?}", r_hyd.outcome));
                    }
                    // KT-C-R03a Part B: Delete source worktree on disk BEFORE SQLite hydration to prove 0 source parses
                    fs::remove_dir_all(&ws).unwrap();
                    assert!(!ws.exists());
                    reset_c_thread_parse_stats();
                    let (hyd_opt, hyd_out, hyd_resets) = IrCache::load_and_hydrate_workspace_for_test(&layout, &compat_key, IrCacheLimits::default()).unwrap();
                    if c_thread_parse_stats().file_parse_calls != 0 { failures.push("KT-PUB-06/c: direct SQLite hydration parsed source".to_string()); }
                    if hyd_out != CacheLoadOutcome::Hit || hyd_resets != 0 || hyd_opt.is_none() {
                        failures.push(format!("KT-PUB-06/c: SQLite hydration with deleted sources expected Hit/0 resets/Some, got {hyd_out:?} resets={hyd_resets}"));
                    } else if let Some(hyd_ws) = hyd_opt {
                        if hyd_ws.cached_file_digests_for_test() != expected_src_digests {
                            failures.push(format!("KT-PUB-06/c: hydrated file digests mismatch expected={expected_src_digests:?} actual={:?}", hyd_ws.cached_file_digests_for_test()));
                        }
                        let hyd_edge_cnt = hyd_ws.graph().edges.iter().filter(|e| e.src == "main.c::run#function" && e.dst == "main.c::svc#function" && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.provenance.site_line == 3).count();
                        if hyd_edge_cnt != 1 {
                            failures.push(format!("KT-PUB-06/c: hydrated graph expected 1 edge @L3, got {hyd_edge_cnt}"));
                        }
                    }
                }
                other => failures.push(format!("KT-PUB-06/c: expected Published gen 1, got {other:?}")),
            }
        }
        // cpp
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            let graphs = tmp.path().join("graphs");
            fs::create_dir_all(&ws).unwrap();
            let rel_paths = vec!["cpp_api.hpp", "cpp_main.cpp"];
            let mut expected_src_digests: BTreeMap<String, String> = BTreeMap::new();
            let fp = ws.join("cpp_api.hpp");
            if let Some(par) = fp.parent() { fs::create_dir_all(par).unwrap(); }
            let bytes_src = "int cpp_fn(int x);\n".as_bytes();
            fs::write(&fp, bytes_src).unwrap();
            expected_src_digests.insert("cpp_api.hpp".to_string(), hex::encode(blake3::hash(bytes_src).as_bytes()));
            let fp = ws.join("cpp_main.cpp");
            if let Some(par) = fp.parent() { fs::create_dir_all(par).unwrap(); }
            let bytes_src = "#include \"cpp_api.hpp\"\nint cpp_fn(int x) { return x; }\nint cpp_run() { return cpp_fn(1); }\n".as_bytes();
            fs::write(&fp, bytes_src).unwrap();
            expected_src_digests.insert("cpp_main.cpp".to_string(), hex::encode(blake3::hash(bytes_src).as_bytes()));
            let r1 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
            if r1.cache_stats.load_outcome != CacheLoadOutcome::ColdMiss || r1.cache_stats.write_status != CacheWriteStatus::Written {
                failures.push(format!("KT-PUB-06/cpp: expected ColdMiss+Written, got {:?}/{:?}", r1.cache_stats.load_outcome, r1.cache_stats.write_status));
            }
            match &r1.outcome {
                PublishOutcome::Published { generation_id: 1, manifest: m1 } => {
                    if m1.file_count as usize != expected_src_digests.len() || r1.cache_stats.cache_hits != 0 || r1.cache_stats.files_reparsed != m1.file_count as u64 {
                        failures.push(format!("KT-PUB-06/cpp: cold stats mismatch file_count={} expected={} stats={:?}", m1.file_count, expected_src_digests.len(), r1.cache_stats));
                    }
                    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
                    let compat_key = IrCacheCompatKey::current_for_worktree(
                        layout.worktree_id.clone(),
                        enabled_implemented_langs_mask(),
                        RESOLUTION_PROFILE_ID_V1,
                    );
                    let owned = OwnedCsrView::from_bytes(&fs::read(layout.worktree_dir.join(&m1.snapshot_file)).unwrap()).unwrap();
                    let mmap = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
                    for rp in &rel_paths {
                        if *rp == "go.mod" || *rp == "Cargo.toml" || *rp == "tsconfig.json" || *rp == "package.json" {
                            continue;
                        }
                        let exp_fk = if rp.ends_with(".h") {
                            FileKind::CHeader
                        } else if rp.ends_with(".hpp") {
                            FileKind::CppHeader
                        } else {
                            FileKind::Cpp
                        };
                        if FileKind::from_rel_path(rp) != exp_fk {
                            failures.push(format!("KT-PUB-06/cpp: FileKind mismatch on {rp}"));
                        }
                        let oc = owned.file_capability(rp);
                        let mc = mmap.file_capability(rp);
                        if oc != mc {
                            failures.push(format!("KT-PUB-06/cpp: Owned != Mmap file_capability on {rp}"));
                        }
                        match oc {
                            Some(cap) if cap.language == "cpp" && cap.call_graph == "cpp_ast_v2_cross_file" => {}
                            other => failures.push(format!("KT-PUB-06/cpp: capability mismatch on {rp}: {other:?}")),
                        }
                    }
                    let os = owned.lookup_symbol("cpp_main.cpp::cpp_run#function");
                    let od = owned.lookup_symbol("cpp_main.cpp::cpp_fn#function");
                    let ms = mmap.lookup_symbol("cpp_main.cpp::cpp_run#function");
                    let md = mmap.lookup_symbol("cpp_main.cpp::cpp_fn#function");
                    match (os, od, ms, md) {
                        (Some(os), Some(od), Some(ms), Some(md)) => {
                            let o_cnt = owned.outgoing_compact_edges(os.id).iter().filter(|e| e.target_node == od.id.0 && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.source_line == 3).count();
                            let m_cnt = mmap.outgoing_compact_edges(ms.id).iter().filter(|e| e.target_node == md.id.0 && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.source_line == 3).count();
                            if o_cnt != 1 || m_cnt != 1 {
                                failures.push(format!("KT-PUB-06/cpp: compact Calls count owned={o_cnt} mmap={m_cnt} expected 1 @L3"));
                            }
                        }
                        _ => failures.push("KT-PUB-06/cpp: missing src or dst symbol in Owned/Mmap CSR".to_string()),
                    }
                    let r2 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
                    if !matches!(r2.outcome, PublishOutcome::ReusedExisting { generation_id: 1, .. }) {
                        failures.push(format!("KT-PUB-06/cpp: expected ReusedExisting gen 1, got {:?}", r2.outcome));
                    }
                    // KT-C-R03a Part A: Production ForceRecompute publish path verifies Hit & 0 reparses via PublishCacheStats + public counters
                    reset_cpp_thread_parse_stats();
                    let r_hyd = GraphPublisher::publish_worktree_with_community_policy(&ws, &graphs, &PublishOptions::default(), CommunityPolicy::ForceRecompute).unwrap();
                    if cpp_thread_parse_stats().file_parse_calls != 0 { failures.push("KT-PUB-06/cpp: ForceRecompute hydrated publish parsed source".to_string()); }
                    if r_hyd.cache_stats.load_outcome != CacheLoadOutcome::Hit
                        || r_hyd.cache_stats.reset_count != 0
                        || r_hyd.cache_stats.cache_hits != m1.file_count as u64
                        || r_hyd.cache_stats.cache_misses != 0
                        || r_hyd.cache_stats.files_reparsed != 0
                        || r_hyd.cache_stats.files_reresolved != 0 {
                        failures.push(format!("KT-PUB-06/cpp: ForceRecompute expected Hit & 0 reparses, got {:?}", r_hyd.cache_stats));
                    }
                    if !matches!(&r_hyd.outcome, PublishOutcome::Published { generation_id: 2, manifest: m2 } if m2.dirty_sig_hex == m1.dirty_sig_hex && m2.node_count == m1.node_count && m2.edge_count == m1.edge_count && m2.file_count == m1.file_count) {
                        failures.push(format!("KT-PUB-06/cpp: ForceRecompute gen 2 manifest mismatch: {:?}", r_hyd.outcome));
                    }
                    // KT-C-R03a Part B: Delete source worktree on disk BEFORE SQLite hydration to prove 0 source parses
                    fs::remove_dir_all(&ws).unwrap();
                    assert!(!ws.exists());
                    reset_cpp_thread_parse_stats();
                    let (hyd_opt, hyd_out, hyd_resets) = IrCache::load_and_hydrate_workspace_for_test(&layout, &compat_key, IrCacheLimits::default()).unwrap();
                    if cpp_thread_parse_stats().file_parse_calls != 0 { failures.push("KT-PUB-06/cpp: direct SQLite hydration parsed source".to_string()); }
                    if hyd_out != CacheLoadOutcome::Hit || hyd_resets != 0 || hyd_opt.is_none() {
                        failures.push(format!("KT-PUB-06/cpp: SQLite hydration with deleted sources expected Hit/0 resets/Some, got {hyd_out:?} resets={hyd_resets}"));
                    } else if let Some(hyd_ws) = hyd_opt {
                        if hyd_ws.cached_file_digests_for_test() != expected_src_digests {
                            failures.push(format!("KT-PUB-06/cpp: hydrated file digests mismatch expected={expected_src_digests:?} actual={:?}", hyd_ws.cached_file_digests_for_test()));
                        }
                        let hyd_edge_cnt = hyd_ws.graph().edges.iter().filter(|e| e.src == "cpp_main.cpp::cpp_run#function" && e.dst == "cpp_main.cpp::cpp_fn#function" && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.provenance.site_line == 3).count();
                        if hyd_edge_cnt != 1 {
                            failures.push(format!("KT-PUB-06/cpp: hydrated graph expected 1 edge @L3, got {hyd_edge_cnt}"));
                        }
                    }
                }
                other => failures.push(format!("KT-PUB-06/cpp: expected Published gen 1, got {other:?}")),
            }
        }
        // Witness: c_accepted_with_cpp_excluded
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws_w");
            let graphs = tmp.path().join("graphs_w");
            fs::create_dir_all(&ws).unwrap();
            fs::write(ws.join("api.h"), "int svc(int x);\n".as_bytes()).unwrap();
            fs::write(ws.join("main.c"), "#include \"api.h\"\nint svc(int x) { return x; }\nint run(void) { return svc(1); }\n".as_bytes()).unwrap();
            fs::write(ws.join("cpp_api.hpp"), "int cpp_fn(int x);\n".as_bytes()).unwrap();
            fs::write(ws.join("cpp_main.cpp"), "#include \"cpp_api.hpp\"\nint cpp_fn(int x) { return x; }\nint cpp_run() { return cpp_fn(1); }\n".as_bytes()).unwrap();
            let r = GraphPublisher::publish_worktree_with_scan_options(&ws, &graphs, &PublishOptions::default(), &mut PublishHooks::default(), ScanOptions { enabled_langs_mask: LANG_MASK_C, ..ScanOptions::default() }).unwrap();
            match r.outcome {
                PublishOutcome::Published { manifest, .. } => {
                    if manifest.dirty_sig_hex != "4c588d6cd1a9c066fe0333b401368993" {
                        failures.push(format!("KT-PUB-06/witness_c_accepted_with_cpp_excluded: dirty_sig_hex {} != 4c588d6cd1a9c066fe0333b401368993", manifest.dirty_sig_hex));
                    }
                }
                other => failures.push(format!("KT-PUB-06/witness_c_accepted_with_cpp_excluded: expected Published, got {other:?}")),
            }
        }
        // Witness: non_c_with_excluded_poly_h
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws_w");
            let graphs = tmp.path().join("graphs_w");
            fs::create_dir_all(&ws).unwrap();
            fs::write(ws.join("app.py"), "def f():\n    return 1\n".as_bytes()).unwrap();
            fs::write(ws.join("poly.h"), "#ifdef __cplusplus\nextern \"C\" {}\n#endif\n".as_bytes()).unwrap();
            let r = GraphPublisher::publish_worktree_with_scan_options(&ws, &graphs, &PublishOptions::default(), &mut PublishHooks::default(), ScanOptions { enabled_langs_mask: LANG_MASK_C, ..ScanOptions::default() }).unwrap();
            match r.outcome {
                PublishOutcome::Published { manifest, .. } => {
                    if manifest.dirty_sig_hex != "346d8ad47a6bff910f8963f5406fcf71" {
                        failures.push(format!("KT-PUB-06/witness_non_c_with_excluded_poly_h: dirty_sig_hex {} != 346d8ad47a6bff910f8963f5406fcf71", manifest.dirty_sig_hex));
                    }
                }
                other => failures.push(format!("KT-PUB-06/witness_non_c_with_excluded_poly_h: expected Published, got {other:?}")),
            }
        }
        assert!(failures.is_empty(), "KT-PUB-06 failed ({}):\n{}", failures.len(), failures.join("\n"));
    }
}
