#![allow(clippy::too_many_lines)]

#[cfg(not(feature = "lang-swift"))]
#[test]
fn p2c2_swift_disabled_feature_verification_unavailable() {
    use priornoesis_graph::lang_registry::{descriptor_for, LanguageId, LanguageSupportStatus, LanguageTier};
    use priornoesis_graph::scanner::{enabled_implemented_langs_mask, scan_workspace_worktree_with_options, ScanHooks, ScanOptions, LANG_MASK_SWIFT};
    use priornoesis_graph::unified::UnifiedSymbolResolver;
    use priornoesis_symbol::{AnchorResolver, AnchorState, AnchorVerifyInput};
    use std::fs;
    use tempfile::TempDir;

    let desc = descriptor_for(LanguageId::Swift);
    assert_eq!(desc.canonical_name, "swift");
    assert_eq!(desc.tier, LanguageTier::Tier2);
    assert_eq!(desc.support_status, LanguageSupportStatus::Implemented);
    assert!(!desc.grammar_compiled);
    assert_eq!(enabled_implemented_langs_mask() & LANG_MASK_SWIFT, 0);

    let src = b"private func run() -> Int { return 1 }\n";
    let resolver = UnifiedSymbolResolver::new();
    let v = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "S1.swift",
            symbol_name: Some("run"),
            canonical_key: Some("S1.swift::run#function#97ab45e4164f4107"),
            signature_hash: Some("97ab45e4164f4107"),
            fp_v1_legacy: None,
            fp_v2_ast: Some("ast-v2:swift:1:1:0123456789abcdef0123456789abcdef"),
        },
        src,
    );
    assert_eq!(v.state, AnchorState::VerificationUnavailable);

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("S1.swift"), src).unwrap();
    let snap = scan_workspace_worktree_with_options(&ws, &ScanHooks::default(), ScanOptions::default()).unwrap();
    assert!(!snap.sources.contains_key("S1.swift"));
    assert!(snap.swift_inventory.rejected_swift_paths.is_empty());
}

#[cfg(feature = "lang-swift")]
mod sw_enabled {
    use priornoesis_graph::ir::{EdgeProvenanceKind, IrEdge, IrInvariantError, IrResolutionCompleteness, NodeIdentityKind, UnresolvedRefKind, UnresolvedRefReason};
    use priornoesis_graph::ir_cache::{CacheLoadOutcome, CachePolicy, CacheWriteStatus, IrCache, IrCacheCompatKey};
    use priornoesis_graph::leiden::CommunityPolicy;
    use priornoesis_graph::publish::{PublishError, PublishHooks};
    use priornoesis_graph::scanner::{is_swift_candidate_path, is_swift_source_admitted, scan_workspace_worktree_with_options, ScanHooks, ScanOptions, SnapshotScanError, SwiftPhysicalInventory, LANG_MASK_PYTHON, LANG_MASK_SWIFT};
#[cfg(all(feature = "tier1a-langs", feature = "tier1b-langs", feature = "tier2-langs"))]
    use priornoesis_graph::scanner::{LANG_MASK_BASH, LANG_MASK_C, LANG_MASK_CPP, LANG_MASK_CSHARP, LANG_MASK_GO, LANG_MASK_JAVA, LANG_MASK_JAVASCRIPT, LANG_MASK_KOTLIN, LANG_MASK_RUST, LANG_MASK_TYPESCRIPT, RESOLUTION_PROFILE_ID_V1};
#[cfg(all(feature = "lang-c", not(all(feature = "tier1a-langs", feature = "tier1b-langs", feature = "tier2-langs"))))]
    use priornoesis_graph::scanner::LANG_MASK_C;
#[cfg(all(feature = "lang-kotlin", not(all(feature = "tier1a-langs", feature = "tier1b-langs", feature = "tier2-langs"))))]
    use priornoesis_graph::scanner::LANG_MASK_KOTLIN;
    use priornoesis_graph::swift_ir::SwiftGraphBuilder;
    use priornoesis_graph::swift_lang::{extract_swift_file, reset_swift_thread_parse_stats, swift_thread_parse_stats, SwiftParseStatus, SwiftSymbol};
    use priornoesis_graph::workspace_ir::{FastDeltaOutcome, FullMergeOutcome, WorkspaceGraphBuilder};
    use priornoesis_graph::{compile_graph_ir_to_csr, serialize_framed_snapshot, Confidence, CsrHeaderMetadata, FileKind, GraphIndexView, GraphIr, GraphOpenError, GraphPublisher, IrIdentityStability, MmapCsrView, OwnedCsrView, PublishOptions, PublishOutcome, RelationKind, SnapshotValidationError, PREAMBLE_SIZE};
    use priornoesis_storage::{GraphWorktreeLayout, IrCacheDb, IrCacheLimits, IrCacheSnapshotV2, StorageError, WorktreeCacheBuildLock};
    use priornoesis_symbol::SymbolKey;
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::process::Command;
    use tempfile::TempDir;

    struct ExpSym {
        canonical_key: &'static str,
        rel_path: &'static str,
        container: Option<&'static str>,
        name: &'static str,
        kind: &'static str,
        full_sig: Option<&'static str>,
        sig_hash: Option<&'static str>,
        is_module: bool,
        is_ordinal: bool,
    }

    struct ExpEdge {
        src: &'static str,
        dst: &'static str,
        relation: RelationKind,
        confidence: Confidence,
        provenance: EdgeProvenanceKind,
        site_file: &'static str,
        site_line: u32,
    }

    struct ExpUnres {
        file: &'static str,
        enclosing_symbol: Option<&'static str>,
        line: u32,
        kind: UnresolvedRefKind,
        raw_target: &'static str,
        tag: &'static str,
        detail: Option<&'static str>,
        candidates: Option<&'static [&'static str]>,
    }

    fn check_unresolved_exact(ctx_id: &str, graph: &GraphIr, exp_unres: &[ExpUnres], failures: &mut Vec<String>) {
        if graph.unresolved_references.len() != exp_unres.len() {
            failures.push(format!("{ctx_id}: unresolved len {} != {}: {:?}", graph.unresolved_references.len(), exp_unres.len(), graph.unresolved_references));
        }
        for u in exp_unres {
            let found = graph.unresolved_references.iter().any(|ur| {
                if ur.file != u.file || ur.enclosing_symbol.as_deref() != u.enclosing_symbol || ur.line != u.line || ur.kind != u.kind || ur.raw_target != u.raw_target {
                    return false;
                }
                match (&ur.reason, u.tag, u.detail, u.candidates) {
                    (UnresolvedRefReason::UnboundName, "UnboundName", _, _) => true,
                    (UnresolvedRefReason::MacroOrCfgUnsupported, "MacroOrCfgUnsupported", _, _) => true,
                    (UnresolvedRefReason::DynamicCallee, "DynamicCallee", _, _) => true,
                    (UnresolvedRefReason::DynamicReceiver, "DynamicReceiver", _, _) => true,
                    (UnresolvedRefReason::ExternalOrMissingModule, "ExternalOrMissingModule", _, _) => true,
                    (UnresolvedRefReason::UnsupportedBuildConfig { detail }, "UnsupportedBuildConfig", Some(exp_d), _) => detail == exp_d,
                    (UnresolvedRefReason::AmbiguousTarget { candidates }, "AmbiguousTarget", _, Some(exp_c)) => candidates.as_slice() == exp_c,
                    (UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates }, "SnapshotOrdinalOnlyTarget", _, Some(exp_c)) => candidates.as_slice() == exp_c,
                    _ => false,
                }
            });
            if !found {
                failures.push(format!("{ctx_id}: missing expected unresolved {} ({}, detail={:?}, cands={:?}) in {:?}", u.raw_target, u.tag, u.detail, u.candidates, graph.unresolved_references));
            }
        }
    }

    fn collect_swift_symbols(files: &BTreeMap<String, Vec<u8>>) -> BTreeMap<String, SwiftSymbol> {
        let mut out = BTreeMap::new();
        for (rel, bytes) in files {
            if is_swift_candidate_path(rel) && is_swift_source_admitted(rel, bytes) {
                let ext = extract_swift_file(rel, bytes);
                for sym in ext.symbols {
                    out.insert(sym.key.clone(), sym);
                }
            }
        }
        out
    }

    fn check_symbols(
        fid: &str,
        graph: &GraphIr,
        swift_syms: &BTreeMap<String, SwiftSymbol>,
        exps: &[ExpSym],
        subset_only: bool,
        failures: &mut Vec<String>,
    ) {
        if !subset_only && graph.nodes.len() != exps.len() {
            let keys: Vec<&String> = graph.nodes.keys().collect();
            failures.push(format!("{fid}: expected {} symbols, got {}: {keys:?}", exps.len(), graph.nodes.len()));
        }
        for e in exps {
            let Some(n) = graph.nodes.get(e.canonical_key) else {
                let keys: Vec<&String> = graph.nodes.keys().collect();
                failures.push(format!("{fid}: missing expected symbol {} (actual={keys:?})", e.canonical_key));
                continue;
            };
            if n.file_path != e.rel_path || n.container.as_deref() != e.container || n.name != e.name || n.kind != e.kind {
                failures.push(format!("{fid}: field mismatch for {}: {n:?}", e.canonical_key));
            }
            let exp_ik = if e.is_module { NodeIdentityKind::Module } else { NodeIdentityKind::Symbol };
            let exp_st = if e.is_ordinal { IrIdentityStability::SnapshotOrdinalOnly } else { IrIdentityStability::DurableCanonical };
            if n.identity_kind != exp_ik || n.identity_stability != exp_st {
                failures.push(format!("{fid}: identity meta mismatch for {}", e.canonical_key));
            }
            let sk = SymbolKey::from_canonical_string(&n.canonical_key);
            if sk.as_ref().map(|s| s.to_canonical_string()) != Some(n.canonical_key.clone()) {
                failures.push(format!("{fid}: SymbolKey roundtrip failed for {}", n.canonical_key));
            }
            if let Some(ref sk) = sk {
                if sk.has_ordinal_discriminator() != e.is_ordinal {
                    failures.push(format!("{fid}: has_ordinal_discriminator mismatch for {}", n.canonical_key));
                }
                if sk.sig_hash.as_deref() != e.sig_hash {
                    failures.push(format!("{fid}: SymbolKey sig_hash {:?} != {:?} for {}", sk.sig_hash, e.sig_hash, e.canonical_key));
                }
            }
            if let Some(ss) = swift_syms.get(e.canonical_key) {
                if ss.full_sig.as_deref() != e.full_sig || ss.sig_hash.as_deref() != e.sig_hash {
                    failures.push(format!("{fid}: SwiftSymbol sig mismatch for {}: got ({:?}, {:?}), exp ({:?}, {:?})", e.canonical_key, ss.full_sig, ss.sig_hash, e.full_sig, e.sig_hash));
                }
                if ss.container.as_deref() != e.container || ss.name != e.name || ss.kind != e.kind || ss.identity_stability != exp_st {
                    failures.push(format!("{fid}: SwiftSymbol metadata mismatch for {}", e.canonical_key));
                }
            } else if !subset_only {
                failures.push(format!("{fid}: missing SwiftSymbol entry for {}", e.canonical_key));
            }
            if !e.is_module && !n.has_parse_error {
                let ok_fp = n.ast_v2_fp.as_deref().is_some_and(|fp| fp.starts_with("ast-v2:swift:1:1:") && fp.len() == "ast-v2:swift:1:1:".len() + 32);
                if !ok_fp {
                    failures.push(format!("{fid}: invalid ast_v2_fp {:?} for {}", n.ast_v2_fp, e.canonical_key));
                }
            }
        }
    }

    fn check_edges(fid: &str, graph: &GraphIr, exps: &[ExpEdge], failures: &mut Vec<String>) {
        if graph.edges.len() != exps.len() {
            failures.push(format!("{fid}: expected {} edges, got {}: {:?}", exps.len(), graph.edges.len(), graph.edges));
        }
        for e in exps {
            let found = graph.edges.iter().any(|ge| {
                ge.src == e.src
                    && ge.dst == e.dst
                    && ge.relation == e.relation
                    && ge.confidence == e.confidence
                    && ge.provenance.kind == e.provenance
                    && ge.provenance.site_file == e.site_file
                    && ge.provenance.site_line == e.site_line
            });
            if !found {
                failures.push(format!("{fid}: missing edge {} -> {} ({:?}) in {:?}", e.src, e.dst, e.provenance, graph.edges));
            }
        }
    }

    fn sw_dirty_sig_for_sources(sources: &BTreeMap<String, Vec<u8>>, rej: &SwiftPhysicalInventory, mask: u32) -> String {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        for (rel, bytes) in sources {
            let p = ws.join(rel);
            if let Some(parent) = p.parent() { fs::create_dir_all(parent).unwrap(); }
            fs::write(p, bytes).unwrap();
        }
        for r in &rej.rejected_swift_paths {
            let p = ws.join(r);
            if let Some(parent) = p.parent() { fs::create_dir_all(parent).unwrap(); }
            let mut b = vec![0xEF, 0xBB, 0xBF];
            b.extend_from_slice(b"private func rej() {}\n");
            fs::write(p, b).unwrap();
        }
        let snap = scan_workspace_worktree_with_options(&ws, &ScanHooks::default(), ScanOptions { enabled_langs_mask: mask, ..ScanOptions::default() }).unwrap();
        hex::encode(snap.digest.dirty_sig)
    }

    fn frame_part_b3(h: &mut blake3::Hasher, tag: &[u8], data: &[u8]) {
        h.update(&(tag.len() as u32).to_le_bytes());
        h.update(tag);
        h.update(&(data.len() as u64).to_le_bytes());
        h.update(data);
    }

    #[allow(clippy::too_many_arguments)]
    fn framed_blob_b3(
        kind_tag: &[u8],
        rel_path: &str,
        partition: &str,
        content_blake3: &str,
        body_fp: &str,
        file_resolution_fp: &str,
        resolution_fp: &str,
        parse_status: &str,
        completeness: &str,
        payload: &[u8],
    ) -> String {
        let mut h = blake3::Hasher::new();
        frame_part_b3(&mut h, b"KIND", kind_tag);
        frame_part_b3(&mut h, b"PATH", rel_path.as_bytes());
        frame_part_b3(&mut h, b"PART", partition.as_bytes());
        frame_part_b3(&mut h, b"CBLK", content_blake3.as_bytes());
        frame_part_b3(&mut h, b"BFP", body_fp.as_bytes());
        frame_part_b3(&mut h, b"FRFP", file_resolution_fp.as_bytes());
        frame_part_b3(&mut h, b"RFP", resolution_fp.as_bytes());
        frame_part_b3(&mut h, b"PSTS", parse_status.as_bytes());
        frame_part_b3(&mut h, b"COMP", completeness.as_bytes());
        frame_part_b3(&mut h, b"DATA", payload);
        hex::encode(h.finalize().as_bytes())
    }

    #[test]
    fn p2c2_swift_frozen_concrete_fixtures() {
        let mut failures: Vec<String> = Vec::new();
        // SW-C01a: exact_admission_and_exclusions
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("Package.swift".to_string(), vec![47u8, 47, 32, 115, 119, 105, 102, 116, 45, 116, 111, 111, 108, 115, 45, 118, 101, 114, 115, 105, 111, 110, 58, 53, 46, 57, 10, 108, 101, 116, 32, 120, 32, 61, 32, 49, 10]);
            files.insert("Package@swift-5.9.swift".to_string(), vec![47u8, 47, 32, 111, 118, 101, 114, 114, 105, 100, 101, 10]);
            files.insert("Sources/.build/Gen.swift".to_string(), vec![102u8, 117, 110, 99, 32, 105, 110, 115, 105, 100, 101, 66, 117, 105, 108, 100, 40, 41, 32, 123, 125, 10]);
            files.insert("Sources/.swiftpm/Cfg.swift".to_string(), vec![102u8, 117, 110, 99, 32, 105, 110, 115, 105, 100, 101, 83, 119, 105, 102, 116, 112, 109, 40, 41, 32, 123, 125, 10]);
            files.insert("Sources/App.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 111, 107, 70, 110, 40, 41, 32, 123, 125, 10]);
            files.insert("Sources/Header.h".to_string(), vec![105u8, 110, 116, 32, 99, 95, 104, 100, 114, 40, 118, 111, 105, 100, 41, 59, 10]);
            files.insert("Sources/IgnoreMe.SWIFT".to_string(), vec![102u8, 117, 110, 99, 32, 105, 103, 110, 111, 114, 101, 100, 85, 112, 112, 101, 114, 40, 41, 32, 123, 125, 10]);
            files.insert("Sources/Objc.m".to_string(), vec![64u8, 105, 110, 116, 101, 114, 102, 97, 99, 101, 32, 65, 32, 64, 101, 110, 100, 10]);
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            fs::create_dir_all(&ws).unwrap();
            for (rel, bytes) in &files {
                let p = ws.join(rel);
                if let Some(par) = p.parent() { fs::create_dir_all(par).unwrap(); }
                fs::write(p, bytes).unwrap();
            }
            let snap = scan_workspace_worktree_with_options(&ws, &ScanHooks::default(), ScanOptions { enabled_langs_mask: LANG_MASK_SWIFT, ..ScanOptions::default() }).unwrap();
            let exp_adm: Vec<&str> = vec!["Sources/App.swift"];
            let act_adm: Vec<&str> = snap.sources.keys().map(String::as_str).collect();
            if act_adm != exp_adm { failures.push(format!("SW-C01a: admitted {act_adm:?} != {exp_adm:?}")); }
            let exp_rej: Vec<&str> = vec![];
            let act_rej: Vec<&str> = snap.swift_inventory.rejected_swift_paths.iter().map(String::as_str).collect();
            if act_rej != exp_rej { failures.push(format!("SW-C01a: rej {act_rej:?} != {exp_rej:?}")); }
            let sb = SwiftGraphBuilder::build_from_sources_with_inventory(&snap.sources, &snap.swift_inventory);
            let mb = WorkspaceGraphBuilder::build_full_from_map_with_swift_inventory_for_test(&snap.sources, &BTreeMap::new(), &snap.swift_inventory).unwrap();
            if sb.graph() != mb.graph() { failures.push("SW-C01a: swift vs map mismatch".to_string()); }
            let wb = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
            let wb_swift_files: BTreeMap<_, _> = wb.graph().files.iter().filter(|(p, _)| p.ends_with(".swift")).map(|(k, v)| (k.clone(), v.clone())).collect();
            let wb_swift_nodes: BTreeMap<_, _> = wb.graph().nodes.iter().filter(|(_, n)| n.file_path.ends_with(".swift")).map(|(k, v)| (k.clone(), v.clone())).collect();
            let wb_swift_edges: BTreeSet<_> = wb.graph().edges.iter().filter(|ge| ge.src.split("::").next().is_some_and(|p| p.ends_with(".swift")) || ge.dst.split("::").next().is_some_and(|p| p.ends_with(".swift"))).cloned().collect();
            if wb_swift_files != sb.graph().files || wb_swift_nodes != sb.graph().nodes || wb_swift_edges != sb.graph().edges { failures.push("SW-C01a: dir vs map swift slice mismatch".to_string()); }
            let swift_syms = collect_swift_symbols(&snap.sources);
            let exps = vec![
                ExpSym { canonical_key: "Sources/App.swift::<module>#module", rel_path: "Sources/App.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Sources/App.swift::okFn#function#1ce324a33f7a0baa", rel_path: "Sources/App.swift", container: None, name: "okFn", kind: "function", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
            ];
            check_symbols("SW-C01a", sb.graph(), &swift_syms, &exps, false, &mut failures);
            check_edges("SW-C01a", sb.graph(), &[], &mut failures);
        }
        // SW-C01b: exact_bom_nul_rejection
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("Bom.swift".to_string(), vec![239u8, 187, 191, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 98, 111, 109, 70, 110, 40, 41, 32, 123, 125, 10]);
            files.insert("Good.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 103, 111, 111, 100, 70, 110, 40, 41, 32, 123, 125, 10]);
            files.insert("Nul.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 110, 117, 108, 70, 110, 40, 41, 32, 123, 125, 0, 10]);
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            fs::create_dir_all(&ws).unwrap();
            for (rel, bytes) in &files {
                let p = ws.join(rel);
                if let Some(par) = p.parent() { fs::create_dir_all(par).unwrap(); }
                fs::write(p, bytes).unwrap();
            }
            let snap = scan_workspace_worktree_with_options(&ws, &ScanHooks::default(), ScanOptions { enabled_langs_mask: LANG_MASK_SWIFT, ..ScanOptions::default() }).unwrap();
            let exp_adm: Vec<&str> = vec!["Good.swift"];
            let act_adm: Vec<&str> = snap.sources.keys().map(String::as_str).collect();
            if act_adm != exp_adm { failures.push(format!("SW-C01b: admitted {act_adm:?} != {exp_adm:?}")); }
            let exp_rej: Vec<&str> = vec!["Bom.swift", "Nul.swift"];
            let act_rej: Vec<&str> = snap.swift_inventory.rejected_swift_paths.iter().map(String::as_str).collect();
            if act_rej != exp_rej { failures.push(format!("SW-C01b: rej {act_rej:?} != {exp_rej:?}")); }
            let sb = SwiftGraphBuilder::build_from_sources_with_inventory(&snap.sources, &snap.swift_inventory);
            let mb = WorkspaceGraphBuilder::build_full_from_map_with_swift_inventory_for_test(&snap.sources, &BTreeMap::new(), &snap.swift_inventory).unwrap();
            if sb.graph() != mb.graph() { failures.push("SW-C01b: swift vs map mismatch".to_string()); }
            let wb = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
            let wb_swift_files: BTreeMap<_, _> = wb.graph().files.iter().filter(|(p, _)| p.ends_with(".swift")).map(|(k, v)| (k.clone(), v.clone())).collect();
            let wb_swift_nodes: BTreeMap<_, _> = wb.graph().nodes.iter().filter(|(_, n)| n.file_path.ends_with(".swift")).map(|(k, v)| (k.clone(), v.clone())).collect();
            let wb_swift_edges: BTreeSet<_> = wb.graph().edges.iter().filter(|ge| ge.src.split("::").next().is_some_and(|p| p.ends_with(".swift")) || ge.dst.split("::").next().is_some_and(|p| p.ends_with(".swift"))).cloned().collect();
            if wb_swift_files != sb.graph().files || wb_swift_nodes != sb.graph().nodes || wb_swift_edges != sb.graph().edges { failures.push("SW-C01b: dir vs map swift slice mismatch".to_string()); }
            let swift_syms = collect_swift_symbols(&snap.sources);
            let exps = vec![
                ExpSym { canonical_key: "Good.swift::<module>#module", rel_path: "Good.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Good.swift::goodFn#function#1ce324a33f7a0baa", rel_path: "Good.swift", container: None, name: "goodFn", kind: "function", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
            ];
            check_symbols("SW-C01b", sb.graph(), &swift_syms, &exps, false, &mut failures);
            check_edges("SW-C01b", sb.graph(), &[], &mut failures);
        }
        // SW-C01c: exact_invalid_utf8_rejection
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("GoodUtf8.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 103, 111, 111, 100, 85, 116, 102, 56, 40, 41, 32, 123, 125, 10]);
            files.insert("InvalidUtf8.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 98, 97, 100, 85, 116, 102, 56, 40, 41, 32, 123, 125, 255, 254, 10]);
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws");
            fs::create_dir_all(&ws).unwrap();
            for (rel, bytes) in &files {
                let p = ws.join(rel);
                if let Some(par) = p.parent() { fs::create_dir_all(par).unwrap(); }
                fs::write(p, bytes).unwrap();
            }
            let snap = scan_workspace_worktree_with_options(&ws, &ScanHooks::default(), ScanOptions { enabled_langs_mask: LANG_MASK_SWIFT, ..ScanOptions::default() }).unwrap();
            let exp_adm: Vec<&str> = vec!["GoodUtf8.swift"];
            let act_adm: Vec<&str> = snap.sources.keys().map(String::as_str).collect();
            if act_adm != exp_adm { failures.push(format!("SW-C01c: admitted {act_adm:?} != {exp_adm:?}")); }
            let exp_rej: Vec<&str> = vec!["InvalidUtf8.swift"];
            let act_rej: Vec<&str> = snap.swift_inventory.rejected_swift_paths.iter().map(String::as_str).collect();
            if act_rej != exp_rej { failures.push(format!("SW-C01c: rej {act_rej:?} != {exp_rej:?}")); }
            let sb = SwiftGraphBuilder::build_from_sources_with_inventory(&snap.sources, &snap.swift_inventory);
            let mb = WorkspaceGraphBuilder::build_full_from_map_with_swift_inventory_for_test(&snap.sources, &BTreeMap::new(), &snap.swift_inventory).unwrap();
            if sb.graph() != mb.graph() { failures.push("SW-C01c: swift vs map mismatch".to_string()); }
            let wb = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
            let wb_swift_files: BTreeMap<_, _> = wb.graph().files.iter().filter(|(p, _)| p.ends_with(".swift")).map(|(k, v)| (k.clone(), v.clone())).collect();
            let wb_swift_nodes: BTreeMap<_, _> = wb.graph().nodes.iter().filter(|(_, n)| n.file_path.ends_with(".swift")).map(|(k, v)| (k.clone(), v.clone())).collect();
            let wb_swift_edges: BTreeSet<_> = wb.graph().edges.iter().filter(|ge| ge.src.split("::").next().is_some_and(|p| p.ends_with(".swift")) || ge.dst.split("::").next().is_some_and(|p| p.ends_with(".swift"))).cloned().collect();
            if wb_swift_files != sb.graph().files || wb_swift_nodes != sb.graph().nodes || wb_swift_edges != sb.graph().edges { failures.push("SW-C01c: dir vs map swift slice mismatch".to_string()); }
            let swift_syms = collect_swift_symbols(&snap.sources);
            let exps = vec![
                ExpSym { canonical_key: "GoodUtf8.swift::<module>#module", rel_path: "GoodUtf8.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "GoodUtf8.swift::goodUtf8#function#1ce324a33f7a0baa", rel_path: "GoodUtf8.swift", container: None, name: "goodUtf8", kind: "function", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
            ];
            check_symbols("SW-C01c", sb.graph(), &swift_syms, &exps, false, &mut failures);
            check_edges("SW-C01c", sb.graph(), &[], &mut failures);
        }
        // SW-C01d: exact_descriptor_anchored_symlink_exclusion
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("Real.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 114, 101, 97, 108, 70, 110, 40, 41, 32, 123, 125, 10]);
            #[cfg(unix)]
            {
                use std::os::unix::fs::symlink;
                let tmp = TempDir::new().unwrap();
                let ws = tmp.path().join("ws");
                let ext_dir = tmp.path().join("ext");
                fs::create_dir_all(&ws).unwrap();
                fs::create_dir_all(&ext_dir).unwrap();
                fs::write(ws.join("Real.swift"), files.get("Real.swift").unwrap()).unwrap();
                fs::write(ext_dir.join("Out.swift"), b"private func out() {}\n").unwrap();
                symlink(ws.join("Real.swift"), ws.join("Link.swift")).unwrap();
                symlink(&ext_dir, ws.join("SubDirLink")).unwrap();
                let snap = scan_workspace_worktree_with_options(&ws, &ScanHooks::default(), ScanOptions { enabled_langs_mask: LANG_MASK_SWIFT, ..ScanOptions::default() }).unwrap();
                assert!(snap.skipped_symlinks.iter().any(|s| s == "Link.swift"));
                assert!(snap.skipped_symlinks.iter().any(|s| s == "SubDirLink"));
                assert!(!snap.sources.contains_key("Link.swift"));
                let err_root = scan_workspace_worktree_with_options(&ws.join("SubDirLink"), &ScanHooks::default(), ScanOptions::default());
                assert!(matches!(err_root, Err(SnapshotScanError::RootOpenFailed { .. })));
            }
        }
        // SW-C01e: exact_special_file_fifo_exclusion
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("Regular.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 114, 101, 103, 117, 108, 97, 114, 70, 110, 40, 41, 32, 123, 125, 10]);
            #[cfg(unix)]
            {
                let tmp = TempDir::new().unwrap();
                let ws = tmp.path().join("ws");
                fs::create_dir_all(&ws).unwrap();
                fs::write(ws.join("Regular.swift"), files.get("Regular.swift").unwrap()).unwrap();
                let st = Command::new("mkfifo").arg(ws.join("pipe.swift")).status().unwrap();
                if st.success() {
                    let snap = scan_workspace_worktree_with_options(&ws, &ScanHooks::default(), ScanOptions { enabled_langs_mask: LANG_MASK_SWIFT, ..ScanOptions::default() }).unwrap();
                    assert!(snap.skipped_special_files.iter().any(|s| s == "pipe.swift"));
                    assert!(!snap.sources.contains_key("pipe.swift"));
                    assert!(snap.sources.contains_key("Regular.swift"));
                }
            }
        }
        // SW-C01f: exact_unreadable_source_fail_closed
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("Secret.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 115, 101, 99, 114, 101, 116, 70, 110, 40, 41, 32, 123, 125, 10]);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let tmp = TempDir::new().unwrap();
                let ws = tmp.path().join("ws");
                fs::create_dir_all(&ws).unwrap();
                let up = ws.join("Secret.swift");
                fs::write(&up, files.values().next().unwrap()).unwrap();
                let mut perms = fs::metadata(&up).unwrap().permissions();
                perms.set_mode(0o000);
                fs::set_permissions(&up, perms).unwrap();
                let is_root = fs::read(&up).is_ok();
                if !is_root {
                    let err = scan_workspace_worktree_with_options(&ws, &ScanHooks::default(), ScanOptions { enabled_langs_mask: LANG_MASK_SWIFT, ..ScanOptions::default() });
                    assert!(matches!(err, Err(SnapshotScanError::UnreadableEntry { .. })));
                }
                let mut restore = fs::metadata(&up).unwrap().permissions();
                restore.set_mode(0o644);
                fs::set_permissions(&up, restore).unwrap();
            }
        }
        // SW-C02a: exact_construct_identities_and_full_sig
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("Ids.swift".to_string(), vec![115u8, 116, 114, 117, 99, 116, 32, 80, 116, 32, 123, 32, 108, 101, 116, 32, 120, 58, 32, 73, 110, 116, 32, 125, 10, 102, 105, 110, 97, 108, 32, 99, 108, 97, 115, 115, 32, 66, 111, 120, 60, 84, 62, 32, 123, 32, 108, 101, 116, 32, 118, 58, 32, 84, 10, 105, 110, 105, 116, 40, 118, 58, 32, 84, 41, 32, 123, 32, 115, 101, 108, 102, 46, 118, 32, 61, 32, 118, 32, 125, 10, 100, 101, 105, 110, 105, 116, 32, 123, 125, 32, 125, 10, 101, 110, 117, 109, 32, 75, 105, 110, 100, 32, 123, 32, 99, 97, 115, 101, 32, 97, 44, 32, 98, 40, 99, 111, 100, 101, 58, 32, 73, 110, 116, 41, 32, 125, 10, 97, 99, 116, 111, 114, 32, 83, 116, 111, 114, 101, 32, 123, 32, 102, 117, 110, 99, 32, 112, 105, 110, 103, 40, 41, 32, 123, 125, 32, 125, 10, 112, 114, 111, 116, 111, 99, 111, 108, 32, 65, 112, 105, 32, 123, 125, 10, 102, 117, 110, 99, 32, 109, 111, 118, 101, 40, 102, 114, 111, 109, 32, 105, 110, 116, 101, 114, 110, 97, 108, 78, 97, 109, 101, 79, 110, 101, 58, 32, 73, 110, 116, 44, 32, 95, 32, 114, 97, 119, 58, 32, 83, 116, 114, 105, 110, 103, 41, 32, 116, 104, 114, 111, 119, 115, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 105, 110, 116, 101, 114, 110, 97, 108, 78, 97, 109, 101, 79, 110, 101, 32, 125, 10]);
            for (rel, bytes) in &files {
                let ext = extract_swift_file(rel, bytes);
                if rel == "Ids.swift" && ext.parse_status != SwiftParseStatus::Ok { failures.push(format!("SW-C02a: {rel} parse_status {:?} != Ok", ext.parse_status)); }
            }
            let sb = SwiftGraphBuilder::build_from_sources(&files);
            let swift_syms = collect_swift_symbols(&files);
            let exps = vec![
                ExpSym { canonical_key: "Ids.swift::<module>#module", rel_path: "Ids.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Ids.swift::Pt#struct", rel_path: "Ids.swift", container: None, name: "Pt", kind: "struct", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Ids.swift::Pt.x#property", rel_path: "Ids.swift", container: Some("Pt"), name: "x", kind: "property", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Ids.swift::Box#class", rel_path: "Ids.swift", container: None, name: "Box", kind: "class", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Ids.swift::Box.v#property", rel_path: "Ids.swift", container: Some("Box"), name: "v", kind: "property", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Ids.swift::Box.init#constructor#6efa26f9b84c40d3", rel_path: "Ids.swift", container: Some("Box"), name: "init", kind: "constructor", full_sig: Some("init||(v:T)|||"), sig_hash: Some("6efa26f9b84c40d3"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Ids.swift::Box.deinit#deinitializer", rel_path: "Ids.swift", container: Some("Box"), name: "deinit", kind: "deinitializer", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Ids.swift::Kind#enum", rel_path: "Ids.swift", container: None, name: "Kind", kind: "enum", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Ids.swift::Kind.a#enum_case#314fa4fede7b2acd", rel_path: "Ids.swift", container: Some("Kind"), name: "a", kind: "enum_case", full_sig: Some("enum_case|()"), sig_hash: Some("314fa4fede7b2acd"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Ids.swift::Kind.b#enum_case#0ed25bfd563e0b86", rel_path: "Ids.swift", container: Some("Kind"), name: "b", kind: "enum_case", full_sig: Some("enum_case|(code:Int)"), sig_hash: Some("0ed25bfd563e0b86"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Ids.swift::Store#actor", rel_path: "Ids.swift", container: None, name: "Store", kind: "actor", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Ids.swift::Store.ping#method#1ce324a33f7a0baa", rel_path: "Ids.swift", container: Some("Store"), name: "ping", kind: "method", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Ids.swift::Api#protocol", rel_path: "Ids.swift", container: None, name: "Api", kind: "protocol", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Ids.swift::move#function#d3d86ff505dea8c9", rel_path: "Ids.swift", container: None, name: "move", kind: "function", full_sig: Some("func||(from:Int,_:String)|throws|Int|"), sig_hash: Some("d3d86ff505dea8c9"), is_module: false, is_ordinal: false },
            ];
            check_symbols("SW-C02a", sb.graph(), &swift_syms, &exps, false, &mut failures);
            let exp_edges = vec![
            ];
            check_edges("SW-C02a", sb.graph(), &exp_edges, &mut failures);
            if !sb.graph().unresolved_references.is_empty() { failures.push(format!("SW-C02a: expected 0 unresolved, got {:?}", sb.graph().unresolved_references)); }
            if sb.graph().nodes.keys().any(|k| k.contains("internalNameOne")) { failures.push("SW-C02a: prohibited symbol internalNameOne".to_string()); }
        }
        // SW-C02b: exact_duplicate_extension_complete_discriminator_and_noncallable_propagation
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("DupExt.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 115, 116, 114, 117, 99, 116, 32, 80, 116, 32, 123, 32, 108, 101, 116, 32, 120, 58, 32, 73, 110, 116, 32, 125, 10, 101, 120, 116, 101, 110, 115, 105, 111, 110, 32, 80, 116, 32, 123, 10, 32, 32, 32, 32, 102, 117, 110, 99, 32, 102, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 49, 32, 125, 10, 32, 32, 32, 32, 118, 97, 114, 32, 116, 97, 103, 58, 32, 73, 110, 116, 32, 123, 32, 49, 32, 125, 10, 125, 10, 101, 120, 116, 101, 110, 115, 105, 111, 110, 32, 80, 116, 32, 123, 10, 32, 32, 32, 32, 102, 117, 110, 99, 32, 103, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 50, 32, 125, 10, 32, 32, 32, 32, 118, 97, 114, 32, 116, 97, 103, 58, 32, 73, 110, 116, 32, 123, 32, 50, 32, 125, 10, 125, 10]);
            for (rel, bytes) in &files {
                let ext = extract_swift_file(rel, bytes);
                if rel == "DupExt.swift" && ext.parse_status != SwiftParseStatus::Ok { failures.push(format!("SW-C02b: {rel} parse_status {:?} != Ok", ext.parse_status)); }
            }
            let sb = SwiftGraphBuilder::build_from_sources(&files);
            let swift_syms = collect_swift_symbols(&files);
            let exps = vec![
                ExpSym { canonical_key: "DupExt.swift::<module>#module", rel_path: "DupExt.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "DupExt.swift::Pt#struct", rel_path: "DupExt.swift", container: None, name: "Pt", kind: "struct", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "DupExt.swift::Pt.x#property", rel_path: "DupExt.swift", container: Some("Pt"), name: "x", kind: "property", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "DupExt.swift::ext_Pt#extension#b8b81178c7e88c0c_1", rel_path: "DupExt.swift", container: None, name: "ext_Pt", kind: "extension", full_sig: Some("extension|Pt||"), sig_hash: Some("b8b81178c7e88c0c_1"), is_module: false, is_ordinal: true },
                ExpSym { canonical_key: "DupExt.swift::ext_Pt__b8b81178c7e88c0c_1.f#method#97ab45e4164f4107_e1", rel_path: "DupExt.swift", container: Some("ext_Pt__b8b81178c7e88c0c_1"), name: "f", kind: "method", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107_e1"), is_module: false, is_ordinal: true },
                ExpSym { canonical_key: "DupExt.swift::ext_Pt__b8b81178c7e88c0c_1.tag#property#38afc79af2deb0af_e1", rel_path: "DupExt.swift", container: Some("ext_Pt__b8b81178c7e88c0c_1"), name: "tag", kind: "property", full_sig: None, sig_hash: Some("38afc79af2deb0af_e1"), is_module: false, is_ordinal: true },
                ExpSym { canonical_key: "DupExt.swift::ext_Pt#extension#b8b81178c7e88c0c_2", rel_path: "DupExt.swift", container: None, name: "ext_Pt", kind: "extension", full_sig: Some("extension|Pt||"), sig_hash: Some("b8b81178c7e88c0c_2"), is_module: false, is_ordinal: true },
                ExpSym { canonical_key: "DupExt.swift::ext_Pt__b8b81178c7e88c0c_2.g#method#97ab45e4164f4107_e2", rel_path: "DupExt.swift", container: Some("ext_Pt__b8b81178c7e88c0c_2"), name: "g", kind: "method", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107_e2"), is_module: false, is_ordinal: true },
                ExpSym { canonical_key: "DupExt.swift::ext_Pt__b8b81178c7e88c0c_2.tag#property#38afc79af2deb0af_e2", rel_path: "DupExt.swift", container: Some("ext_Pt__b8b81178c7e88c0c_2"), name: "tag", kind: "property", full_sig: None, sig_hash: Some("38afc79af2deb0af_e2"), is_module: false, is_ordinal: true },
            ];
            check_symbols("SW-C02b", sb.graph(), &swift_syms, &exps, false, &mut failures);
            let exp_edges = vec![
            ];
            check_edges("SW-C02b", sb.graph(), &exp_edges, &mut failures);
            if !sb.graph().unresolved_references.is_empty() { failures.push(format!("SW-C02b: expected 0 unresolved, got {:?}", sb.graph().unresolved_references)); }
            if sb.graph().nodes.keys().any(|k| k.contains("ext_Pt__b8b81178.")) { failures.push("SW-C02b: prohibited truncated symbol ext_Pt__b8b81178".to_string()); }
            if sb.graph().nodes.keys().any(|k| k.contains("tag#property#None")) { failures.push("SW-C02b: prohibited symbol tag#property#None".to_string()); }
        }
        // SW-C02c: exact_ordinal_enclosing_callable_recursive_propagation
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("NestedOrd.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 111, 117, 116, 101, 114, 40, 41, 32, 123, 10, 32, 32, 32, 32, 102, 117, 110, 99, 32, 105, 110, 110, 101, 114, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 10, 32, 32, 32, 32, 32, 32, 32, 32, 102, 117, 110, 99, 32, 100, 101, 101, 112, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 49, 32, 125, 10, 32, 32, 32, 32, 32, 32, 32, 32, 114, 101, 116, 117, 114, 110, 32, 100, 101, 101, 112, 40, 41, 10, 32, 32, 32, 32, 125, 10, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 111, 117, 116, 101, 114, 40, 41, 32, 123, 10, 32, 32, 32, 32, 102, 117, 110, 99, 32, 105, 110, 110, 101, 114, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 10, 32, 32, 32, 32, 32, 32, 32, 32, 102, 117, 110, 99, 32, 100, 101, 101, 112, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 50, 32, 125, 10, 32, 32, 32, 32, 32, 32, 32, 32, 114, 101, 116, 117, 114, 110, 32, 100, 101, 101, 112, 40, 41, 10, 32, 32, 32, 32, 125, 10, 125, 10]);
            for (rel, bytes) in &files {
                let ext = extract_swift_file(rel, bytes);
                if rel == "NestedOrd.swift" && ext.parse_status != SwiftParseStatus::Ok { failures.push(format!("SW-C02c: {rel} parse_status {:?} != Ok", ext.parse_status)); }
            }
            let sb = SwiftGraphBuilder::build_from_sources(&files);
            let swift_syms = collect_swift_symbols(&files);
            let exps = vec![
                ExpSym { canonical_key: "NestedOrd.swift::<module>#module", rel_path: "NestedOrd.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "NestedOrd.swift::outer#function#1ce324a33f7a0baa_1", rel_path: "NestedOrd.swift", container: None, name: "outer", kind: "function", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa_1"), is_module: false, is_ordinal: true },
                ExpSym { canonical_key: "NestedOrd.swift::outer__1ce324a33f7a0baa_1.inner#function#bbe5701de15192f6_p1", rel_path: "NestedOrd.swift", container: Some("outer__1ce324a33f7a0baa_1"), name: "inner", kind: "function", full_sig: Some("func||()||Int||parent_ord:1ce324a33f7a0baa_1"), sig_hash: Some("bbe5701de15192f6_p1"), is_module: false, is_ordinal: true },
                ExpSym { canonical_key: "NestedOrd.swift::outer__1ce324a33f7a0baa_1.inner__bbe5701de15192f6_p1.deep#function#184cc545fe451628_p1", rel_path: "NestedOrd.swift", container: Some("outer__1ce324a33f7a0baa_1.inner__bbe5701de15192f6_p1"), name: "deep", kind: "function", full_sig: Some("func||()||Int||parent_ord:bbe5701de15192f6_p1"), sig_hash: Some("184cc545fe451628_p1"), is_module: false, is_ordinal: true },
                ExpSym { canonical_key: "NestedOrd.swift::outer#function#1ce324a33f7a0baa_2", rel_path: "NestedOrd.swift", container: None, name: "outer", kind: "function", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa_2"), is_module: false, is_ordinal: true },
                ExpSym { canonical_key: "NestedOrd.swift::outer__1ce324a33f7a0baa_2.inner#function#02fa2a929071ab41_p2", rel_path: "NestedOrd.swift", container: Some("outer__1ce324a33f7a0baa_2"), name: "inner", kind: "function", full_sig: Some("func||()||Int||parent_ord:1ce324a33f7a0baa_2"), sig_hash: Some("02fa2a929071ab41_p2"), is_module: false, is_ordinal: true },
                ExpSym { canonical_key: "NestedOrd.swift::outer__1ce324a33f7a0baa_2.inner__02fa2a929071ab41_p2.deep#function#a4a19f49d5b33254_p2", rel_path: "NestedOrd.swift", container: Some("outer__1ce324a33f7a0baa_2.inner__02fa2a929071ab41_p2"), name: "deep", kind: "function", full_sig: Some("func||()||Int||parent_ord:02fa2a929071ab41_p2"), sig_hash: Some("a4a19f49d5b33254_p2"), is_module: false, is_ordinal: true },
            ];
            check_symbols("SW-C02c", sb.graph(), &swift_syms, &exps, false, &mut failures);
            let exp_edges = vec![
            ];
            check_edges("SW-C02c", sb.graph(), &exp_edges, &mut failures);
            if sb.graph().unresolved_references.len() != 2 { failures.push(format!("SW-C02c: expected 2 unresolved, got {:?}", sb.graph().unresolved_references)); }
            if !sb.graph().unresolved_references.iter().any(|ur| ur.file == "NestedOrd.swift" && ur.enclosing_symbol.as_deref() == Some("NestedOrd.swift::outer__1ce324a33f7a0baa_1.inner#function#bbe5701de15192f6_p1") && ur.line == 4 && ur.kind == UnresolvedRefKind::Call && ur.raw_target == "deep" && matches!(&ur.reason, UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates } if candidates.as_slice() == ["NestedOrd.swift::outer__1ce324a33f7a0baa_1.inner__bbe5701de15192f6_p1.deep#function#184cc545fe451628_p1"])) {
                failures.push(format!("SW-C02c: missing expected unresolved[0] {:?} in {:?}", "deep", sb.graph().unresolved_references));
            }
            if !sb.graph().unresolved_references.iter().any(|ur| ur.file == "NestedOrd.swift" && ur.enclosing_symbol.as_deref() == Some("NestedOrd.swift::outer__1ce324a33f7a0baa_2.inner#function#02fa2a929071ab41_p2") && ur.line == 10 && ur.kind == UnresolvedRefKind::Call && ur.raw_target == "deep" && matches!(&ur.reason, UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates } if candidates.as_slice() == ["NestedOrd.swift::outer__1ce324a33f7a0baa_2.inner__02fa2a929071ab41_p2.deep#function#a4a19f49d5b33254_p2"])) {
                failures.push(format!("SW-C02c: missing expected unresolved[1] {:?} in {:?}", "deep", sb.graph().unresolved_references));
            }
            if sb.graph().nodes.keys().any(|k| k.contains("outer.inner")) { failures.push("SW-C02c: prohibited symbol outer.inner".to_string()); }
            if sb.graph().nodes.keys().any(|k| k.contains("outer__1ce324a33f7a0baa.inner")) { failures.push("SW-C02c: prohibited symbol outer__1ce324a33f7a0baa.inner".to_string()); }
        }
        // SW-C02d: exact_distinct_durable_enclosing_overload_containers
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("NestedDurableOverloads.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 111, 117, 116, 101, 114, 40, 120, 58, 32, 73, 110, 116, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 10, 32, 32, 32, 32, 102, 117, 110, 99, 32, 105, 110, 110, 101, 114, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 10, 32, 32, 32, 32, 32, 32, 32, 32, 102, 117, 110, 99, 32, 100, 101, 101, 112, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 120, 32, 125, 10, 32, 32, 32, 32, 32, 32, 32, 32, 114, 101, 116, 117, 114, 110, 32, 100, 101, 101, 112, 40, 41, 10, 32, 32, 32, 32, 125, 10, 32, 32, 32, 32, 114, 101, 116, 117, 114, 110, 32, 105, 110, 110, 101, 114, 40, 41, 10, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 111, 117, 116, 101, 114, 40, 120, 58, 32, 83, 116, 114, 105, 110, 103, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 10, 32, 32, 32, 32, 102, 117, 110, 99, 32, 105, 110, 110, 101, 114, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 10, 32, 32, 32, 32, 32, 32, 32, 32, 102, 117, 110, 99, 32, 100, 101, 101, 112, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 50, 32, 125, 10, 32, 32, 32, 32, 32, 32, 32, 32, 114, 101, 116, 117, 114, 110, 32, 100, 101, 101, 112, 40, 41, 10, 32, 32, 32, 32, 125, 10, 32, 32, 32, 32, 114, 101, 116, 117, 114, 110, 32, 105, 110, 110, 101, 114, 40, 41, 10, 125, 10]);
            for (rel, bytes) in &files {
                let ext = extract_swift_file(rel, bytes);
                if rel == "NestedDurableOverloads.swift" && ext.parse_status != SwiftParseStatus::Ok { failures.push(format!("SW-C02d: {rel} parse_status {:?} != Ok", ext.parse_status)); }
            }
            let sb = SwiftGraphBuilder::build_from_sources(&files);
            let swift_syms = collect_swift_symbols(&files);
            let exps = vec![
                ExpSym { canonical_key: "NestedDurableOverloads.swift::<module>#module", rel_path: "NestedDurableOverloads.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "NestedDurableOverloads.swift::outer#function#0ce84c48831de5a2", rel_path: "NestedDurableOverloads.swift", container: None, name: "outer", kind: "function", full_sig: Some("func||(x:Int)||Int|"), sig_hash: Some("0ce84c48831de5a2"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "NestedDurableOverloads.swift::outer__0ce84c48831de5a2.inner#function#97ab45e4164f4107", rel_path: "NestedDurableOverloads.swift", container: Some("outer__0ce84c48831de5a2"), name: "inner", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "NestedDurableOverloads.swift::outer__0ce84c48831de5a2.inner__97ab45e4164f4107.deep#function#97ab45e4164f4107", rel_path: "NestedDurableOverloads.swift", container: Some("outer__0ce84c48831de5a2.inner__97ab45e4164f4107"), name: "deep", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "NestedDurableOverloads.swift::outer#function#162fe159cd30e063", rel_path: "NestedDurableOverloads.swift", container: None, name: "outer", kind: "function", full_sig: Some("func||(x:String)||Int|"), sig_hash: Some("162fe159cd30e063"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "NestedDurableOverloads.swift::outer__162fe159cd30e063.inner#function#97ab45e4164f4107", rel_path: "NestedDurableOverloads.swift", container: Some("outer__162fe159cd30e063"), name: "inner", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "NestedDurableOverloads.swift::outer__162fe159cd30e063.inner__97ab45e4164f4107.deep#function#97ab45e4164f4107", rel_path: "NestedDurableOverloads.swift", container: Some("outer__162fe159cd30e063.inner__97ab45e4164f4107"), name: "deep", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
            ];
            check_symbols("SW-C02d", sb.graph(), &swift_syms, &exps, false, &mut failures);
            let exp_edges = vec![
                ExpEdge { src: "NestedDurableOverloads.swift::outer__0ce84c48831de5a2.inner#function#97ab45e4164f4107", dst: "NestedDurableOverloads.swift::outer__0ce84c48831de5a2.inner__97ab45e4164f4107.deep#function#97ab45e4164f4107", relation: RelationKind::Calls, confidence: Confidence::Extracted, provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "NestedDurableOverloads.swift", site_line: 4 },
                ExpEdge { src: "NestedDurableOverloads.swift::outer#function#0ce84c48831de5a2", dst: "NestedDurableOverloads.swift::outer__0ce84c48831de5a2.inner#function#97ab45e4164f4107", relation: RelationKind::Calls, confidence: Confidence::Extracted, provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "NestedDurableOverloads.swift", site_line: 6 },
                ExpEdge { src: "NestedDurableOverloads.swift::outer__162fe159cd30e063.inner#function#97ab45e4164f4107", dst: "NestedDurableOverloads.swift::outer__162fe159cd30e063.inner__97ab45e4164f4107.deep#function#97ab45e4164f4107", relation: RelationKind::Calls, confidence: Confidence::Extracted, provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "NestedDurableOverloads.swift", site_line: 11 },
                ExpEdge { src: "NestedDurableOverloads.swift::outer#function#162fe159cd30e063", dst: "NestedDurableOverloads.swift::outer__162fe159cd30e063.inner#function#97ab45e4164f4107", relation: RelationKind::Calls, confidence: Confidence::Extracted, provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "NestedDurableOverloads.swift", site_line: 13 },
            ];
            check_edges("SW-C02d", sb.graph(), &exp_edges, &mut failures);
            if !sb.graph().unresolved_references.is_empty() { failures.push(format!("SW-C02d: expected 0 unresolved, got {:?}", sb.graph().unresolved_references)); }
            if sb.graph().nodes.contains_key("NestedDurableOverloads.swift::outer.inner#function#97ab45e4164f4107") { failures.push("SW-C02d: prohibited symbol NestedDurableOverloads.swift::outer.inner#function#97ab45e4164f4107".to_string()); }
            if sb.graph().nodes.contains_key("NestedDurableOverloads.swift::outer.inner#function#97ab45e4164f4107_1") { failures.push("SW-C02d: prohibited symbol NestedDurableOverloads.swift::outer.inner#function#97ab45e4164f4107_1".to_string()); }
        }
        // SW-C03a: exact_sw_s1_file_local_positive
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("S1.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 114, 117, 110, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 10, 32, 32, 32, 32, 114, 101, 116, 117, 114, 110, 32, 105, 110, 99, 40, 120, 58, 32, 52, 49, 41, 10, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 105, 110, 99, 40, 120, 58, 32, 73, 110, 116, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 10, 32, 32, 32, 32, 114, 101, 116, 117, 114, 110, 32, 120, 10, 125, 10]);
            for (rel, bytes) in &files {
                let ext = extract_swift_file(rel, bytes);
                if rel == "S1.swift" && ext.parse_status != SwiftParseStatus::Ok { failures.push(format!("SW-C03a: {rel} parse_status {:?} != Ok", ext.parse_status)); }
            }
            let sb = SwiftGraphBuilder::build_from_sources(&files);
            let swift_syms = collect_swift_symbols(&files);
            let exps = vec![
                ExpSym { canonical_key: "S1.swift::<module>#module", rel_path: "S1.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "S1.swift::run#function#97ab45e4164f4107", rel_path: "S1.swift", container: None, name: "run", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "S1.swift::inc#function#0ce84c48831de5a2", rel_path: "S1.swift", container: None, name: "inc", kind: "function", full_sig: Some("func||(x:Int)||Int|"), sig_hash: Some("0ce84c48831de5a2"), is_module: false, is_ordinal: false },
            ];
            check_symbols("SW-C03a", sb.graph(), &swift_syms, &exps, false, &mut failures);
            let exp_edges = vec![
            ];
            check_edges("SW-C03a", sb.graph(), &exp_edges, &mut failures);
            if sb.graph().unresolved_references.len() != 1 { failures.push(format!("SW-C03a: expected 1 unresolved, got {:?}", sb.graph().unresolved_references)); }
            if !sb.graph().unresolved_references.iter().any(|ur| ur.file == "S1.swift" && ur.enclosing_symbol.as_deref() == Some("S1.swift::run#function#97ab45e4164f4107") && ur.line == 2 && ur.kind == UnresolvedRefKind::Call && ur.raw_target == "inc" && matches!(&ur.reason, UnresolvedRefReason::UnboundName)) {
                failures.push(format!("SW-C03a: missing expected unresolved[0] {:?} in {:?}", "inc", sb.graph().unresolved_references));
            }
            let fsum = sb.graph().files.get("S1.swift").unwrap();
            if fsum.resolution_completeness != IrResolutionCompleteness::ConservativeApproximate || fsum.capability.unresolved_references != 1 { failures.push(format!("SW-C03a erratum completeness/cap mismatch: {:?}", fsum)); }
        }
        // SW-C03b: exact_internal_rejected_even_without_closed_world_heuristic
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("A.swift".to_string(), vec![102u8, 117, 110, 99, 32, 111, 112, 101, 110, 73, 110, 116, 101, 114, 110, 97, 108, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 49, 32, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 112, 118, 116, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 50, 32, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 99, 97, 108, 108, 101, 114, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 111, 112, 101, 110, 73, 110, 116, 101, 114, 110, 97, 108, 40, 41, 32, 43, 32, 112, 118, 116, 40, 41, 32, 125, 10]);
            files.insert("B.swift".to_string(), vec![108u8, 101, 116, 32, 111, 116, 104, 101, 114, 32, 61, 32, 48, 10]);
            for (rel, bytes) in &files {
                let ext = extract_swift_file(rel, bytes);
                if rel == "A.swift" && ext.parse_status != SwiftParseStatus::Ok { failures.push(format!("SW-C03b: {rel} parse_status {:?} != Ok", ext.parse_status)); }
                if rel == "B.swift" && ext.parse_status != SwiftParseStatus::Ok { failures.push(format!("SW-C03b: {rel} parse_status {:?} != Ok", ext.parse_status)); }
            }
            let sb = SwiftGraphBuilder::build_from_sources(&files);
            let swift_syms = collect_swift_symbols(&files);
            let exps = vec![
                ExpSym { canonical_key: "A.swift::<module>#module", rel_path: "A.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "A.swift::openInternal#function#97ab45e4164f4107", rel_path: "A.swift", container: None, name: "openInternal", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "A.swift::pvt#function#97ab45e4164f4107", rel_path: "A.swift", container: None, name: "pvt", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "A.swift::caller#function#97ab45e4164f4107", rel_path: "A.swift", container: None, name: "caller", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "B.swift::<module>#module", rel_path: "B.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "B.swift::other#variable", rel_path: "B.swift", container: None, name: "other", kind: "variable", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
            ];
            check_symbols("SW-C03b", sb.graph(), &swift_syms, &exps, false, &mut failures);
            let exp_edges = vec![
                ExpEdge { src: "A.swift::caller#function#97ab45e4164f4107", dst: "A.swift::pvt#function#97ab45e4164f4107", relation: RelationKind::Calls, confidence: Confidence::Extracted, provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "A.swift", site_line: 3 },
            ];
            check_edges("SW-C03b", sb.graph(), &exp_edges, &mut failures);
            if sb.graph().unresolved_references.len() != 1 { failures.push(format!("SW-C03b: expected 1 unresolved, got {:?}", sb.graph().unresolved_references)); }
            if !sb.graph().unresolved_references.iter().any(|ur| ur.file == "A.swift" && ur.enclosing_symbol.as_deref() == Some("A.swift::caller#function#97ab45e4164f4107") && ur.line == 3 && ur.kind == UnresolvedRefKind::Call && ur.raw_target == "openInternal" && matches!(&ur.reason, UnresolvedRefReason::UnsupportedBuildConfig { detail } if detail == "declaration lacks file-local private/fileprivate scope proof")) {
                failures.push(format!("SW-C03b: missing expected unresolved[0] {:?} in {:?}", "openInternal", sb.graph().unresolved_references));
            }
        }
        // SW-C03c: exact_single_file_internal_fail_closed
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("SingleInternal.swift".to_string(), vec![102u8, 117, 110, 99, 32, 111, 112, 101, 110, 73, 110, 116, 101, 114, 110, 97, 108, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 49, 32, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 99, 97, 108, 108, 101, 114, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 111, 112, 101, 110, 73, 110, 116, 101, 114, 110, 97, 108, 40, 41, 32, 125, 10]);
            for (rel, bytes) in &files {
                let ext = extract_swift_file(rel, bytes);
                if rel == "SingleInternal.swift" && ext.parse_status != SwiftParseStatus::Ok { failures.push(format!("SW-C03c: {rel} parse_status {:?} != Ok", ext.parse_status)); }
            }
            let sb = SwiftGraphBuilder::build_from_sources(&files);
            let swift_syms = collect_swift_symbols(&files);
            let exps = vec![
                ExpSym { canonical_key: "SingleInternal.swift::<module>#module", rel_path: "SingleInternal.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "SingleInternal.swift::openInternal#function#97ab45e4164f4107", rel_path: "SingleInternal.swift", container: None, name: "openInternal", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "SingleInternal.swift::caller#function#97ab45e4164f4107", rel_path: "SingleInternal.swift", container: None, name: "caller", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
            ];
            check_symbols("SW-C03c", sb.graph(), &swift_syms, &exps, false, &mut failures);
            let exp_edges = vec![
            ];
            check_edges("SW-C03c", sb.graph(), &exp_edges, &mut failures);
            if sb.graph().unresolved_references.len() != 1 { failures.push(format!("SW-C03c: expected 1 unresolved, got {:?}", sb.graph().unresolved_references)); }
            if !sb.graph().unresolved_references.iter().any(|ur| ur.file == "SingleInternal.swift" && ur.enclosing_symbol.as_deref() == Some("SingleInternal.swift::caller#function#97ab45e4164f4107") && ur.line == 2 && ur.kind == UnresolvedRefKind::Call && ur.raw_target == "openInternal" && matches!(&ur.reason, UnresolvedRefReason::UnsupportedBuildConfig { detail } if detail == "declaration lacks file-local private/fileprivate scope proof")) {
                failures.push(format!("SW-C03c: missing expected unresolved[0] {:?} in {:?}", "openInternal", sb.graph().unresolved_references));
            }
        }
        // SW-C04a: exact_sw_s3_and_bare_class_func_rejection
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("S3.swift".to_string(), vec![102u8, 105, 108, 101, 112, 114, 105, 118, 97, 116, 101, 32, 99, 108, 97, 115, 115, 32, 70, 32, 123, 10, 32, 32, 32, 32, 115, 116, 97, 116, 105, 99, 32, 102, 117, 110, 99, 32, 115, 116, 40, 41, 32, 123, 125, 10, 32, 32, 32, 32, 99, 108, 97, 115, 115, 32, 102, 117, 110, 99, 32, 111, 118, 40, 41, 32, 123, 125, 10, 32, 32, 32, 32, 102, 105, 110, 97, 108, 32, 99, 108, 97, 115, 115, 32, 102, 117, 110, 99, 32, 102, 99, 40, 41, 32, 123, 125, 10, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 103, 111, 40, 41, 32, 123, 10, 32, 32, 32, 32, 70, 46, 115, 116, 40, 41, 10, 32, 32, 32, 32, 70, 46, 102, 99, 40, 41, 10, 32, 32, 32, 32, 70, 46, 111, 118, 40, 41, 10, 125, 10]);
            for (rel, bytes) in &files {
                let ext = extract_swift_file(rel, bytes);
                if rel == "S3.swift" && ext.parse_status != SwiftParseStatus::Ok { failures.push(format!("SW-C04a: {rel} parse_status {:?} != Ok", ext.parse_status)); }
            }
            let sb = SwiftGraphBuilder::build_from_sources(&files);
            let swift_syms = collect_swift_symbols(&files);
            let exps = vec![
                ExpSym { canonical_key: "S3.swift::<module>#module", rel_path: "S3.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "S3.swift::F#class", rel_path: "S3.swift", container: None, name: "F", kind: "class", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "S3.swift::F.st#method#1ce324a33f7a0baa", rel_path: "S3.swift", container: Some("F"), name: "st", kind: "method", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "S3.swift::F.ov#method#1ce324a33f7a0baa", rel_path: "S3.swift", container: Some("F"), name: "ov", kind: "method", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "S3.swift::F.fc#method#1ce324a33f7a0baa", rel_path: "S3.swift", container: Some("F"), name: "fc", kind: "method", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "S3.swift::go#function#1ce324a33f7a0baa", rel_path: "S3.swift", container: None, name: "go", kind: "function", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
            ];
            check_symbols("SW-C04a", sb.graph(), &swift_syms, &exps, false, &mut failures);
            let exp_edges = vec![
                ExpEdge { src: "S3.swift::go#function#1ce324a33f7a0baa", dst: "S3.swift::F.st#method#1ce324a33f7a0baa", relation: RelationKind::Calls, confidence: Confidence::Extracted, provenance: EdgeProvenanceKind::ModuleQualifiedCall, site_file: "S3.swift", site_line: 7 },
                ExpEdge { src: "S3.swift::go#function#1ce324a33f7a0baa", dst: "S3.swift::F.fc#method#1ce324a33f7a0baa", relation: RelationKind::Calls, confidence: Confidence::Extracted, provenance: EdgeProvenanceKind::ModuleQualifiedCall, site_file: "S3.swift", site_line: 8 },
            ];
            check_edges("SW-C04a", sb.graph(), &exp_edges, &mut failures);
            if sb.graph().unresolved_references.len() != 1 { failures.push(format!("SW-C04a: expected 1 unresolved, got {:?}", sb.graph().unresolved_references)); }
            if !sb.graph().unresolved_references.iter().any(|ur| ur.file == "S3.swift" && ur.enclosing_symbol.as_deref() == Some("S3.swift::go#function#1ce324a33f7a0baa") && ur.line == 9 && ur.kind == UnresolvedRefKind::Call && ur.raw_target == "F.ov" && matches!(&ur.reason, UnresolvedRefReason::DynamicCallee)) {
                failures.push(format!("SW-C04a: missing expected unresolved[0] {:?} in {:?}", "F.ov", sb.graph().unresolved_references));
            }
        }
        // SW-C05a: exact_sw_s4_self_method_nonvirtual_and_dyn_rejection
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("S4.swift".to_string(), vec![102u8, 105, 108, 101, 112, 114, 105, 118, 97, 116, 101, 32, 99, 108, 97, 115, 115, 32, 79, 112, 101, 110, 66, 97, 115, 101, 32, 123, 10, 32, 32, 32, 32, 102, 117, 110, 99, 32, 100, 121, 110, 77, 40, 41, 32, 123, 125, 10, 32, 32, 32, 32, 102, 105, 110, 97, 108, 32, 102, 117, 110, 99, 32, 102, 105, 110, 77, 40, 41, 32, 123, 125, 10, 32, 32, 32, 32, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 112, 118, 116, 77, 40, 41, 32, 123, 125, 10, 32, 32, 32, 32, 102, 105, 110, 97, 108, 32, 102, 117, 110, 99, 32, 99, 97, 108, 108, 101, 114, 40, 41, 32, 123, 10, 32, 32, 32, 32, 32, 32, 32, 32, 115, 101, 108, 102, 46, 102, 105, 110, 77, 40, 41, 10, 32, 32, 32, 32, 32, 32, 32, 32, 115, 101, 108, 102, 46, 112, 118, 116, 77, 40, 41, 10, 32, 32, 32, 32, 32, 32, 32, 32, 115, 101, 108, 102, 46, 100, 121, 110, 77, 40, 41, 10, 32, 32, 32, 32, 125, 10, 125, 10]);
            for (rel, bytes) in &files {
                let ext = extract_swift_file(rel, bytes);
                if rel == "S4.swift" && ext.parse_status != SwiftParseStatus::Ok { failures.push(format!("SW-C05a: {rel} parse_status {:?} != Ok", ext.parse_status)); }
            }
            let sb = SwiftGraphBuilder::build_from_sources(&files);
            let swift_syms = collect_swift_symbols(&files);
            let exps = vec![
                ExpSym { canonical_key: "S4.swift::<module>#module", rel_path: "S4.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "S4.swift::OpenBase#class", rel_path: "S4.swift", container: None, name: "OpenBase", kind: "class", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "S4.swift::OpenBase.dynM#method#1ce324a33f7a0baa", rel_path: "S4.swift", container: Some("OpenBase"), name: "dynM", kind: "method", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "S4.swift::OpenBase.finM#method#1ce324a33f7a0baa", rel_path: "S4.swift", container: Some("OpenBase"), name: "finM", kind: "method", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "S4.swift::OpenBase.pvtM#method#1ce324a33f7a0baa", rel_path: "S4.swift", container: Some("OpenBase"), name: "pvtM", kind: "method", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "S4.swift::OpenBase.caller#method#1ce324a33f7a0baa", rel_path: "S4.swift", container: Some("OpenBase"), name: "caller", kind: "method", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
            ];
            check_symbols("SW-C05a", sb.graph(), &swift_syms, &exps, false, &mut failures);
            let exp_edges = vec![
                ExpEdge { src: "S4.swift::OpenBase.caller#method#1ce324a33f7a0baa", dst: "S4.swift::OpenBase.finM#method#1ce324a33f7a0baa", relation: RelationKind::Calls, confidence: Confidence::Extracted, provenance: EdgeProvenanceKind::SelfDirectMethodCall, site_file: "S4.swift", site_line: 6 },
                ExpEdge { src: "S4.swift::OpenBase.caller#method#1ce324a33f7a0baa", dst: "S4.swift::OpenBase.pvtM#method#1ce324a33f7a0baa", relation: RelationKind::Calls, confidence: Confidence::Extracted, provenance: EdgeProvenanceKind::SelfDirectMethodCall, site_file: "S4.swift", site_line: 7 },
            ];
            check_edges("SW-C05a", sb.graph(), &exp_edges, &mut failures);
            if sb.graph().unresolved_references.len() != 1 { failures.push(format!("SW-C05a: expected 1 unresolved, got {:?}", sb.graph().unresolved_references)); }
            if !sb.graph().unresolved_references.iter().any(|ur| ur.file == "S4.swift" && ur.enclosing_symbol.as_deref() == Some("S4.swift::OpenBase.caller#method#1ce324a33f7a0baa") && ur.line == 8 && ur.kind == UnresolvedRefKind::Call && ur.raw_target == "self.dynM" && matches!(&ur.reason, UnresolvedRefReason::DynamicReceiver)) {
                failures.push(format!("SW-C05a: missing expected unresolved[0] {:?} in {:?}", "self.dynM", sb.graph().unresolved_references));
            }
        }
        // SW-C06a: exact_sw_s5a_super_method
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("S5a.swift".to_string(), vec![102u8, 105, 108, 101, 112, 114, 105, 118, 97, 116, 101, 32, 99, 108, 97, 115, 115, 32, 66, 97, 115, 101, 32, 123, 10, 32, 32, 32, 32, 102, 117, 110, 99, 32, 109, 40, 41, 32, 123, 125, 10, 125, 10, 102, 105, 108, 101, 112, 114, 105, 118, 97, 116, 101, 32, 99, 108, 97, 115, 115, 32, 83, 117, 98, 58, 32, 66, 97, 115, 101, 32, 123, 10, 32, 32, 32, 32, 111, 118, 101, 114, 114, 105, 100, 101, 32, 102, 117, 110, 99, 32, 109, 40, 41, 32, 123, 10, 32, 32, 32, 32, 32, 32, 32, 32, 115, 117, 112, 101, 114, 46, 109, 40, 41, 10, 32, 32, 32, 32, 125, 10, 125, 10]);
            for (rel, bytes) in &files {
                let ext = extract_swift_file(rel, bytes);
                if rel == "S5a.swift" && ext.parse_status != SwiftParseStatus::Ok { failures.push(format!("SW-C06a: {rel} parse_status {:?} != Ok", ext.parse_status)); }
            }
            let sb = SwiftGraphBuilder::build_from_sources(&files);
            let swift_syms = collect_swift_symbols(&files);
            let exps = vec![
                ExpSym { canonical_key: "S5a.swift::<module>#module", rel_path: "S5a.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "S5a.swift::Base#class", rel_path: "S5a.swift", container: None, name: "Base", kind: "class", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "S5a.swift::Base.m#method#1ce324a33f7a0baa", rel_path: "S5a.swift", container: Some("Base"), name: "m", kind: "method", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "S5a.swift::Sub#class", rel_path: "S5a.swift", container: None, name: "Sub", kind: "class", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "S5a.swift::Sub.m#method#1ce324a33f7a0baa", rel_path: "S5a.swift", container: Some("Sub"), name: "m", kind: "method", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
            ];
            check_symbols("SW-C06a", sb.graph(), &swift_syms, &exps, false, &mut failures);
            let exp_edges = vec![
                ExpEdge { src: "S5a.swift::Sub#class", dst: "S5a.swift::Base#class", relation: RelationKind::Inherits, confidence: Confidence::Extracted, provenance: EdgeProvenanceKind::ExplicitClassBase, site_file: "S5a.swift", site_line: 4 },
                ExpEdge { src: "S5a.swift::Sub.m#method#1ce324a33f7a0baa", dst: "S5a.swift::Base.m#method#1ce324a33f7a0baa", relation: RelationKind::Calls, confidence: Confidence::Inferred, provenance: EdgeProvenanceKind::SuperMethodDispatch, site_file: "S5a.swift", site_line: 6 },
            ];
            check_edges("SW-C06a", sb.graph(), &exp_edges, &mut failures);
            if !sb.graph().unresolved_references.is_empty() { failures.push(format!("SW-C06a: expected 0 unresolved, got {:?}", sb.graph().unresolved_references)); }
        }
        // SW-C07a: exact_sw_s6_explicit_init_and_no_synthesized
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("S6.swift".to_string(), vec![102u8, 105, 108, 101, 112, 114, 105, 118, 97, 116, 101, 32, 115, 116, 114, 117, 99, 116, 32, 83, 121, 110, 116, 104, 32, 123, 10, 32, 32, 32, 32, 108, 101, 116, 32, 97, 58, 32, 73, 110, 116, 10, 125, 10, 102, 105, 108, 101, 112, 114, 105, 118, 97, 116, 101, 32, 115, 116, 114, 117, 99, 116, 32, 69, 120, 112, 108, 105, 99, 105, 116, 83, 32, 123, 10, 32, 32, 32, 32, 108, 101, 116, 32, 120, 58, 32, 73, 110, 116, 10, 32, 32, 32, 32, 105, 110, 105, 116, 40, 120, 58, 32, 73, 110, 116, 41, 32, 123, 10, 32, 32, 32, 32, 32, 32, 32, 32, 115, 101, 108, 102, 46, 120, 32, 61, 32, 120, 10, 32, 32, 32, 32, 125, 10, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 103, 111, 40, 41, 32, 123, 10, 32, 32, 32, 32, 108, 101, 116, 32, 95, 32, 61, 32, 83, 121, 110, 116, 104, 40, 97, 58, 32, 49, 41, 10, 32, 32, 32, 32, 108, 101, 116, 32, 95, 32, 61, 32, 69, 120, 112, 108, 105, 99, 105, 116, 83, 40, 120, 58, 32, 50, 41, 10, 125, 10]);
            for (rel, bytes) in &files {
                let ext = extract_swift_file(rel, bytes);
                if rel == "S6.swift" && ext.parse_status != SwiftParseStatus::Ok { failures.push(format!("SW-C07a: {rel} parse_status {:?} != Ok", ext.parse_status)); }
            }
            let sb = SwiftGraphBuilder::build_from_sources(&files);
            let swift_syms = collect_swift_symbols(&files);
            let exps = vec![
                ExpSym { canonical_key: "S6.swift::<module>#module", rel_path: "S6.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "S6.swift::Synth#struct", rel_path: "S6.swift", container: None, name: "Synth", kind: "struct", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "S6.swift::Synth.a#property", rel_path: "S6.swift", container: Some("Synth"), name: "a", kind: "property", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "S6.swift::ExplicitS#struct", rel_path: "S6.swift", container: None, name: "ExplicitS", kind: "struct", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "S6.swift::ExplicitS.x#property", rel_path: "S6.swift", container: Some("ExplicitS"), name: "x", kind: "property", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "S6.swift::ExplicitS.init#constructor#cb38b9247dd7afec", rel_path: "S6.swift", container: Some("ExplicitS"), name: "init", kind: "constructor", full_sig: Some("init||(x:Int)|||"), sig_hash: Some("cb38b9247dd7afec"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "S6.swift::go#function#1ce324a33f7a0baa", rel_path: "S6.swift", container: None, name: "go", kind: "function", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
            ];
            check_symbols("SW-C07a", sb.graph(), &swift_syms, &exps, false, &mut failures);
            let exp_edges = vec![
            ];
            check_edges("SW-C07a", sb.graph(), &exp_edges, &mut failures);
            if sb.graph().unresolved_references.len() != 2 { failures.push(format!("SW-C07a: expected 2 unresolved, got {:?}", sb.graph().unresolved_references)); }
            if !sb.graph().unresolved_references.iter().any(|ur| ur.file == "S6.swift" && ur.enclosing_symbol.as_deref() == Some("S6.swift::go#function#1ce324a33f7a0baa") && ur.line == 11 && ur.kind == UnresolvedRefKind::Call && ur.raw_target == "Synth" && matches!(&ur.reason, UnresolvedRefReason::UnboundName)) {
                failures.push(format!("SW-C07a: missing expected unresolved[0] {:?} in {:?}", "Synth", sb.graph().unresolved_references));
            }
            if !sb.graph().unresolved_references.iter().any(|ur| ur.file == "S6.swift" && ur.enclosing_symbol.as_deref() == Some("S6.swift::go#function#1ce324a33f7a0baa") && ur.line == 12 && ur.kind == UnresolvedRefKind::Call && ur.raw_target == "ExplicitS" && matches!(&ur.reason, UnresolvedRefReason::UnboundName)) {
                failures.push(format!("SW-C07a: missing expected unresolved[1] {:?} in {:?}", "ExplicitS", sb.graph().unresolved_references));
            }
            let fsum = sb.graph().files.get("S6.swift").unwrap();
            if fsum.resolution_completeness != IrResolutionCompleteness::ConservativeApproximate || fsum.capability.unresolved_references != 2 { failures.push(format!("SW-C07a erratum completeness/cap mismatch: {:?}", fsum)); }
            if sb.graph().nodes.contains_key("S6.swift::Synth.init#constructor") { failures.push("SW-C07a: prohibited symbol S6.swift::Synth.init#constructor".to_string()); }
        }
        // SW-C08a: exact_sw_s8_file_local_inherits
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("S8.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 112, 114, 111, 116, 111, 99, 111, 108, 32, 80, 32, 123, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 112, 114, 111, 116, 111, 99, 111, 108, 32, 81, 58, 32, 80, 32, 123, 125, 10, 102, 105, 108, 101, 112, 114, 105, 118, 97, 116, 101, 32, 99, 108, 97, 115, 115, 32, 67, 32, 123, 125, 10, 102, 105, 108, 101, 112, 114, 105, 118, 97, 116, 101, 32, 99, 108, 97, 115, 115, 32, 68, 58, 32, 67, 44, 32, 81, 32, 123, 125, 10]);
            for (rel, bytes) in &files {
                let ext = extract_swift_file(rel, bytes);
                if rel == "S8.swift" && ext.parse_status != SwiftParseStatus::Ok { failures.push(format!("SW-C08a: {rel} parse_status {:?} != Ok", ext.parse_status)); }
            }
            let sb = SwiftGraphBuilder::build_from_sources(&files);
            let swift_syms = collect_swift_symbols(&files);
            let exps = vec![
                ExpSym { canonical_key: "S8.swift::<module>#module", rel_path: "S8.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "S8.swift::P#protocol", rel_path: "S8.swift", container: None, name: "P", kind: "protocol", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "S8.swift::Q#protocol", rel_path: "S8.swift", container: None, name: "Q", kind: "protocol", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "S8.swift::C#class", rel_path: "S8.swift", container: None, name: "C", kind: "class", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "S8.swift::D#class", rel_path: "S8.swift", container: None, name: "D", kind: "class", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
            ];
            check_symbols("SW-C08a", sb.graph(), &swift_syms, &exps, false, &mut failures);
            let exp_edges = vec![
                ExpEdge { src: "S8.swift::Q#protocol", dst: "S8.swift::P#protocol", relation: RelationKind::Inherits, confidence: Confidence::Extracted, provenance: EdgeProvenanceKind::InterfaceExtends, site_file: "S8.swift", site_line: 2 },
                ExpEdge { src: "S8.swift::D#class", dst: "S8.swift::C#class", relation: RelationKind::Inherits, confidence: Confidence::Extracted, provenance: EdgeProvenanceKind::ExplicitClassBase, site_file: "S8.swift", site_line: 4 },
                ExpEdge { src: "S8.swift::D#class", dst: "S8.swift::Q#protocol", relation: RelationKind::Inherits, confidence: Confidence::Extracted, provenance: EdgeProvenanceKind::ImplementsInterface, site_file: "S8.swift", site_line: 4 },
            ];
            check_edges("SW-C08a", sb.graph(), &exp_edges, &mut failures);
            if !sb.graph().unresolved_references.is_empty() { failures.push(format!("SW-C08a: expected 0 unresolved, got {:?}", sb.graph().unresolved_references)); }
        }
        // SW-C09a: exact_deferred_families_fail_closed
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("DefA.swift".to_string(), vec![112u8, 117, 98, 108, 105, 99, 32, 102, 117, 110, 99, 32, 99, 114, 111, 115, 115, 70, 110, 40, 41, 32, 123, 125, 10]);
            files.insert("DefB.swift".to_string(), vec![105u8, 109, 112, 111, 114, 116, 32, 77, 111, 100, 10, 112, 114, 105, 118, 97, 116, 101, 32, 97, 99, 116, 111, 114, 32, 65, 99, 116, 32, 123, 32, 102, 117, 110, 99, 32, 119, 111, 114, 107, 40, 41, 32, 123, 125, 32, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 105, 110, 97, 108, 32, 99, 108, 97, 115, 115, 32, 84, 32, 123, 32, 102, 117, 110, 99, 32, 105, 110, 115, 116, 40, 41, 32, 123, 125, 32, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 114, 117, 110, 40, 116, 58, 32, 84, 44, 32, 97, 58, 32, 65, 99, 116, 41, 32, 97, 115, 121, 110, 99, 32, 123, 10, 32, 32, 32, 32, 99, 114, 111, 115, 115, 70, 110, 40, 41, 10, 32, 32, 32, 32, 116, 46, 105, 110, 115, 116, 40, 41, 10, 32, 32, 32, 32, 97, 119, 97, 105, 116, 32, 97, 46, 119, 111, 114, 107, 40, 41, 10, 125, 10]);
            for (rel, bytes) in &files {
                let ext = extract_swift_file(rel, bytes);
                if rel == "DefA.swift" && ext.parse_status != SwiftParseStatus::Ok { failures.push(format!("SW-C09a: {rel} parse_status {:?} != Ok", ext.parse_status)); }
                if rel == "DefB.swift" && ext.parse_status != SwiftParseStatus::Ok { failures.push(format!("SW-C09a: {rel} parse_status {:?} != Ok", ext.parse_status)); }
            }
            let sb = SwiftGraphBuilder::build_from_sources(&files);
            let swift_syms = collect_swift_symbols(&files);
            let exps = vec![
                ExpSym { canonical_key: "DefA.swift::<module>#module", rel_path: "DefA.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "DefA.swift::crossFn#function#1ce324a33f7a0baa", rel_path: "DefA.swift", container: None, name: "crossFn", kind: "function", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "DefB.swift::<module>#module", rel_path: "DefB.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "DefB.swift::Act#actor", rel_path: "DefB.swift", container: None, name: "Act", kind: "actor", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "DefB.swift::Act.work#method#1ce324a33f7a0baa", rel_path: "DefB.swift", container: Some("Act"), name: "work", kind: "method", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "DefB.swift::T#class", rel_path: "DefB.swift", container: None, name: "T", kind: "class", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "DefB.swift::T.inst#method#1ce324a33f7a0baa", rel_path: "DefB.swift", container: Some("T"), name: "inst", kind: "method", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "DefB.swift::run#function#155c571b20f30080", rel_path: "DefB.swift", container: None, name: "run", kind: "function", full_sig: Some("func||(t:T,a:Act)|async|Void|"), sig_hash: Some("155c571b20f30080"), is_module: false, is_ordinal: false },
            ];
            check_symbols("SW-C09a", sb.graph(), &swift_syms, &exps, false, &mut failures);
            let exp_edges = vec![
            ];
            check_edges("SW-C09a", sb.graph(), &exp_edges, &mut failures);
            if sb.graph().unresolved_references.len() != 4 { failures.push(format!("SW-C09a: expected 4 unresolved, got {:?}", sb.graph().unresolved_references)); }
            if !sb.graph().unresolved_references.iter().any(|ur| ur.file == "DefB.swift" && ur.enclosing_symbol.is_none() && ur.line == 1 && ur.kind == UnresolvedRefKind::Import && ur.raw_target == "Mod" && matches!(&ur.reason, UnresolvedRefReason::ExternalOrMissingModule)) {
                failures.push(format!("SW-C09a: missing expected unresolved[0] {:?} in {:?}", "Mod", sb.graph().unresolved_references));
            }
            if !sb.graph().unresolved_references.iter().any(|ur| ur.file == "DefB.swift" && ur.enclosing_symbol.as_deref() == Some("DefB.swift::run#function#155c571b20f30080") && ur.line == 5 && ur.kind == UnresolvedRefKind::Call && ur.raw_target == "crossFn" && matches!(&ur.reason, UnresolvedRefReason::UnboundName)) {
                failures.push(format!("SW-C09a: missing expected unresolved[1] {:?} in {:?}", "crossFn", sb.graph().unresolved_references));
            }
            if !sb.graph().unresolved_references.iter().any(|ur| ur.file == "DefB.swift" && ur.enclosing_symbol.as_deref() == Some("DefB.swift::run#function#155c571b20f30080") && ur.line == 6 && ur.kind == UnresolvedRefKind::Call && ur.raw_target == "t.inst" && matches!(&ur.reason, UnresolvedRefReason::DynamicReceiver)) {
                failures.push(format!("SW-C09a: missing expected unresolved[2] {:?} in {:?}", "t.inst", sb.graph().unresolved_references));
            }
            if !sb.graph().unresolved_references.iter().any(|ur| ur.file == "DefB.swift" && ur.enclosing_symbol.as_deref() == Some("DefB.swift::run#function#155c571b20f30080") && ur.line == 7 && ur.kind == UnresolvedRefKind::Call && ur.raw_target == "a.work" && matches!(&ur.reason, UnresolvedRefReason::DynamicReceiver)) {
                failures.push(format!("SW-C09a: missing expected unresolved[3] {:?} in {:?}", "a.work", sb.graph().unresolved_references));
            }
        }
        // SW-C10a: exact_literal_overload_ambiguity
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("Lit.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 111, 118, 40, 120, 58, 32, 73, 110, 116, 41, 32, 123, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 111, 118, 40, 120, 58, 32, 68, 111, 117, 98, 108, 101, 41, 32, 123, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 116, 101, 115, 116, 76, 105, 116, 40, 41, 32, 123, 10, 32, 32, 32, 32, 111, 118, 40, 120, 58, 32, 52, 50, 41, 10, 125, 10]);
            for (rel, bytes) in &files {
                let ext = extract_swift_file(rel, bytes);
                if rel == "Lit.swift" && ext.parse_status != SwiftParseStatus::Ok { failures.push(format!("SW-C10a: {rel} parse_status {:?} != Ok", ext.parse_status)); }
            }
            let sb = SwiftGraphBuilder::build_from_sources(&files);
            let swift_syms = collect_swift_symbols(&files);
            let exps = vec![
                ExpSym { canonical_key: "Lit.swift::<module>#module", rel_path: "Lit.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Lit.swift::ov#function#5ed6c33e9ebc20c6", rel_path: "Lit.swift", container: None, name: "ov", kind: "function", full_sig: Some("func||(x:Int)||Void|"), sig_hash: Some("5ed6c33e9ebc20c6"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Lit.swift::ov#function#3ada3d22517ff2cb", rel_path: "Lit.swift", container: None, name: "ov", kind: "function", full_sig: Some("func||(x:Double)||Void|"), sig_hash: Some("3ada3d22517ff2cb"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Lit.swift::testLit#function#1ce324a33f7a0baa", rel_path: "Lit.swift", container: None, name: "testLit", kind: "function", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
            ];
            check_symbols("SW-C10a", sb.graph(), &swift_syms, &exps, false, &mut failures);
            let exp_edges = vec![
            ];
            check_edges("SW-C10a", sb.graph(), &exp_edges, &mut failures);
            if sb.graph().unresolved_references.len() != 1 { failures.push(format!("SW-C10a: expected 1 unresolved, got {:?}", sb.graph().unresolved_references)); }
            if !sb.graph().unresolved_references.iter().any(|ur| ur.file == "Lit.swift" && ur.enclosing_symbol.as_deref() == Some("Lit.swift::testLit#function#1ce324a33f7a0baa") && ur.line == 4 && ur.kind == UnresolvedRefKind::Call && ur.raw_target == "ov" && matches!(&ur.reason, UnresolvedRefReason::AmbiguousTarget { candidates } if candidates.as_slice() == ["Lit.swift::ov#function#3ada3d22517ff2cb", "Lit.swift::ov#function#5ed6c33e9ebc20c6"])) {
                failures.push(format!("SW-C10a: missing expected unresolved[0] {:?} in {:?}", "ov", sb.graph().unresolved_references));
            }
        }
        // SW-C11a: exact_cfg_unclosed_and_split_blocking
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("CfgUnclosed.swift".to_string(), vec![35u8, 105, 102, 32, 77, 73, 83, 83, 73, 78, 71, 95, 69, 78, 68, 73, 70, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 104, 105, 100, 100, 101, 110, 85, 110, 99, 108, 111, 115, 101, 100, 40, 41, 32, 123, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 99, 97, 108, 108, 72, 105, 100, 100, 101, 110, 40, 41, 32, 123, 10, 32, 32, 32, 32, 104, 105, 100, 100, 101, 110, 85, 110, 99, 108, 111, 115, 101, 100, 40, 41, 10, 125, 10]);
            files.insert("CfgSplit.swift".to_string(), vec![35u8, 105, 102, 32, 70, 76, 65, 71, 10, 115, 116, 114, 117, 99, 116, 32, 83, 112, 108, 105, 116, 32, 123, 10, 35, 101, 108, 115, 101, 10, 99, 108, 97, 115, 115, 32, 83, 112, 108, 105, 116, 32, 123, 10, 35, 101, 110, 100, 105, 102, 10, 32, 32, 32, 32, 102, 117, 110, 99, 32, 109, 101, 109, 98, 101, 114, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 49, 32, 125, 10, 125, 10]);
            for (rel, bytes) in &files {
                let ext = extract_swift_file(rel, bytes);
                if rel == "CfgSplit.swift" && ext.parse_status != SwiftParseStatus::PartialError { failures.push(format!("SW-C11a: {rel} parse_status {:?} != PartialError", ext.parse_status)); }
                if rel == "CfgUnclosed.swift" && ext.parse_status != SwiftParseStatus::Ok { failures.push(format!("SW-C11a: {rel} parse_status {:?} != Ok", ext.parse_status)); }
            }
            let sb = SwiftGraphBuilder::build_from_sources(&files);
            let swift_syms = collect_swift_symbols(&files);
            let exps = vec![
                ExpSym { canonical_key: "CfgUnclosed.swift::<module>#module", rel_path: "CfgUnclosed.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "CfgUnclosed.swift::hiddenUnclosed#function#1ce324a33f7a0baa", rel_path: "CfgUnclosed.swift", container: None, name: "hiddenUnclosed", kind: "function", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "CfgUnclosed.swift::callHidden#function#1ce324a33f7a0baa", rel_path: "CfgUnclosed.swift", container: None, name: "callHidden", kind: "function", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "CfgSplit.swift::<module>#module", rel_path: "CfgSplit.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
            ];
            check_symbols("SW-C11a", sb.graph(), &swift_syms, &exps, false, &mut failures);
            let exp_edges = vec![
            ];
            check_edges("SW-C11a", sb.graph(), &exp_edges, &mut failures);
            if sb.graph().unresolved_references.len() != 1 { failures.push(format!("SW-C11a: expected 1 unresolved, got {:?}", sb.graph().unresolved_references)); }
            if !sb.graph().unresolved_references.iter().any(|ur| ur.file == "CfgUnclosed.swift" && ur.enclosing_symbol.as_deref() == Some("CfgUnclosed.swift::callHidden#function#1ce324a33f7a0baa") && ur.line == 4 && ur.kind == UnresolvedRefKind::Call && ur.raw_target == "hiddenUnclosed" && matches!(&ur.reason, UnresolvedRefReason::MacroOrCfgUnsupported)) {
                failures.push(format!("SW-C11a: missing expected unresolved[0] {:?} in {:?}", "hiddenUnclosed", sb.graph().unresolved_references));
            }
        }
        // SW-C11b: exact_sw_g_a06_consecutive_initializer_error_quarantine
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("ConsecutiveInitErr.swift".to_string(), vec![99u8, 108, 97, 115, 115, 32, 66, 97, 115, 101, 32, 123, 32, 105, 110, 105, 116, 40, 99, 111, 100, 101, 58, 32, 73, 110, 116, 41, 32, 123, 125, 32, 99, 111, 110, 118, 101, 110, 105, 101, 110, 99, 101, 32, 105, 110, 105, 116, 40, 41, 32, 123, 32, 115, 101, 108, 102, 46, 105, 110, 105, 116, 40, 99, 111, 100, 101, 58, 32, 48, 41, 32, 125, 32, 100, 101, 105, 110, 105, 116, 32, 123, 125, 32, 125, 10, 115, 116, 114, 117, 99, 116, 32, 67, 104, 101, 99, 107, 101, 100, 32, 123, 32, 105, 110, 105, 116, 63, 40, 114, 97, 119, 58, 32, 83, 116, 114, 105, 110, 103, 41, 32, 123, 32, 105, 102, 32, 114, 97, 119, 46, 105, 115, 69, 109, 112, 116, 121, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 110, 105, 108, 32, 125, 32, 125, 32, 105, 110, 105, 116, 33, 40, 102, 111, 114, 99, 101, 100, 58, 32, 73, 110, 116, 41, 32, 123, 32, 115, 101, 108, 102, 46, 105, 110, 105, 116, 40, 114, 97, 119, 58, 32, 34, 120, 34, 41, 32, 125, 32, 125, 10]);
            for (rel, bytes) in &files {
                let ext = extract_swift_file(rel, bytes);
                if rel == "ConsecutiveInitErr.swift" && ext.parse_status != SwiftParseStatus::PartialError { failures.push(format!("SW-C11b: {rel} parse_status {:?} != PartialError", ext.parse_status)); }
            }
            let sb = SwiftGraphBuilder::build_from_sources(&files);
            let swift_syms = collect_swift_symbols(&files);
            let exps = vec![
                ExpSym { canonical_key: "ConsecutiveInitErr.swift::<module>#module", rel_path: "ConsecutiveInitErr.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "ConsecutiveInitErr.swift::Base#class", rel_path: "ConsecutiveInitErr.swift", container: None, name: "Base", kind: "class", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "ConsecutiveInitErr.swift::Checked#struct", rel_path: "ConsecutiveInitErr.swift", container: None, name: "Checked", kind: "struct", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
            ];
            check_symbols("SW-C11b", sb.graph(), &swift_syms, &exps, true, &mut failures);
            let exp_edges = vec![
            ];
            check_edges("SW-C11b", sb.graph(), &exp_edges, &mut failures);
            if !sb.graph().unresolved_references.is_empty() { failures.push(format!("SW-C11b: expected 0 unresolved, got {:?}", sb.graph().unresolved_references)); }
            if sb.graph().edges.iter().any(|e| e.src.contains("init") || e.dst.contains("init")) { failures.push("SW-C11b: prohibited edge touching init".to_string()); }
        }
        // SW-C11c: exact_sw_g_c01_c03_malformed_recovery_no_fabrication
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("MalformedDecl.swift".to_string(), vec![102u8, 117, 110, 99, 32, 98, 114, 111, 107, 101, 110, 40, 97, 58, 32, 41, 32, 123, 10, 32, 32, 32, 32, 108, 101, 116, 32, 120, 32, 61, 10, 102, 117, 110, 99, 32, 118, 97, 108, 105, 100, 83, 105, 98, 108, 105, 110, 103, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 57, 32, 125, 10]);
            files.insert("UnterminatedComment.swift".to_string(), vec![47u8, 42, 32, 117, 110, 116, 101, 114, 109, 105, 110, 97, 116, 101, 100, 32, 47, 42, 32, 110, 101, 115, 116, 101, 100, 32, 99, 111, 109, 109, 101, 110, 116, 10, 102, 117, 110, 99, 32, 110, 111, 116, 82, 101, 97, 99, 104, 101, 100, 40, 41, 32, 123, 125, 10]);
            for (rel, bytes) in &files {
                let ext = extract_swift_file(rel, bytes);
                if rel == "MalformedDecl.swift" && ext.parse_status != SwiftParseStatus::PartialError { failures.push(format!("SW-C11c: {rel} parse_status {:?} != PartialError", ext.parse_status)); }
                if rel == "UnterminatedComment.swift" && ext.parse_status != SwiftParseStatus::PartialError { failures.push(format!("SW-C11c: {rel} parse_status {:?} != PartialError", ext.parse_status)); }
            }
            let sb = SwiftGraphBuilder::build_from_sources(&files);
            let swift_syms = collect_swift_symbols(&files);
            let exps = vec![
                ExpSym { canonical_key: "MalformedDecl.swift::<module>#module", rel_path: "MalformedDecl.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "UnterminatedComment.swift::<module>#module", rel_path: "UnterminatedComment.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
            ];
            check_symbols("SW-C11c", sb.graph(), &swift_syms, &exps, false, &mut failures);
            let exp_edges = vec![
            ];
            check_edges("SW-C11c", sb.graph(), &exp_edges, &mut failures);
            if !sb.graph().unresolved_references.is_empty() { failures.push(format!("SW-C11c: expected 0 unresolved, got {:?}", sb.graph().unresolved_references)); }
            if sb.graph().nodes.keys().any(|k| k.contains("broken")) { failures.push("SW-C11c: prohibited symbol broken".to_string()); }
            if sb.graph().nodes.keys().any(|k| k.contains("validSibling")) { failures.push("SW-C11c: prohibited symbol validSibling".to_string()); }
            if sb.graph().nodes.keys().any(|k| k.contains("notReached")) { failures.push("SW-C11c: prohibited symbol notReached".to_string()); }
        }
        // SW-C11d: exact_sw_g_a11_a12_a13_comment_string_interpolation_boundaries
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("RawStrings.swift".to_string(), vec![108u8, 101, 116, 32, 114, 32, 61, 32, 35, 34, 102, 117, 110, 99, 32, 102, 97, 107, 101, 82, 97, 119, 40, 41, 32, 123, 125, 32, 47, 47, 32, 110, 111, 116, 32, 97, 32, 99, 111, 109, 109, 101, 110, 116, 34, 35, 10, 108, 101, 116, 32, 109, 32, 61, 32, 34, 34, 34, 10, 102, 117, 110, 99, 32, 102, 97, 107, 101, 77, 117, 108, 116, 105, 40, 41, 32, 123, 125, 10, 34, 34, 34, 10, 108, 101, 116, 32, 114, 109, 32, 61, 32, 35, 34, 34, 34, 99, 108, 97, 115, 115, 32, 70, 97, 107, 101, 82, 97, 119, 77, 117, 108, 116, 105, 32, 123, 125, 34, 34, 34, 35, 10]);
            files.insert("Interp.swift".to_string(), vec![102u8, 117, 110, 99, 32, 104, 101, 108, 112, 101, 114, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 55, 32, 125, 10, 108, 101, 116, 32, 115, 49, 32, 61, 32, 34, 118, 97, 108, 61, 92, 40, 104, 101, 108, 112, 101, 114, 40, 41, 41, 34, 10, 108, 101, 116, 32, 115, 50, 32, 61, 32, 35, 34, 114, 97, 119, 61, 92, 35, 40, 104, 101, 108, 112, 101, 114, 40, 41, 41, 34, 35, 10, 108, 101, 116, 32, 115, 51, 32, 61, 32, 35, 35, 34, 114, 97, 119, 50, 61, 92, 35, 35, 40, 104, 101, 108, 112, 101, 114, 40, 41, 41, 34, 35, 35, 10]);
            files.insert("NestedComments.swift".to_string(), vec![47u8, 47, 47, 32, 68, 111, 99, 32, 99, 111, 109, 109, 101, 110, 116, 10, 102, 117, 110, 99, 32, 118, 105, 115, 105, 98, 108, 101, 66, 101, 102, 111, 114, 101, 40, 41, 32, 123, 125, 10, 47, 42, 32, 108, 101, 118, 101, 108, 49, 32, 47, 42, 32, 108, 101, 118, 101, 108, 50, 32, 102, 117, 110, 99, 32, 104, 105, 100, 100, 101, 110, 73, 110, 115, 105, 100, 101, 78, 101, 115, 116, 101, 100, 67, 111, 109, 109, 101, 110, 116, 40, 41, 32, 123, 125, 32, 42, 47, 32, 115, 116, 105, 108, 108, 32, 108, 101, 118, 101, 108, 49, 32, 42, 47, 10, 102, 117, 110, 99, 32, 118, 105, 115, 105, 98, 108, 101, 65, 102, 116, 101, 114, 40, 41, 32, 123, 125, 10]);
            for (rel, bytes) in &files {
                let ext = extract_swift_file(rel, bytes);
                if rel == "RawStrings.swift" && ext.parse_status != SwiftParseStatus::Ok { failures.push(format!("SW-C11d: {rel} parse_status {:?} != Ok", ext.parse_status)); }
                if rel == "Interp.swift" && ext.parse_status != SwiftParseStatus::Ok { failures.push(format!("SW-C11d: {rel} parse_status {:?} != Ok", ext.parse_status)); }
                if rel == "NestedComments.swift" && ext.parse_status != SwiftParseStatus::Ok { failures.push(format!("SW-C11d: {rel} parse_status {:?} != Ok", ext.parse_status)); }
            }
            let sb = SwiftGraphBuilder::build_from_sources(&files);
            let swift_syms = collect_swift_symbols(&files);
            let exps = vec![
                ExpSym { canonical_key: "RawStrings.swift::<module>#module", rel_path: "RawStrings.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "RawStrings.swift::r#variable", rel_path: "RawStrings.swift", container: None, name: "r", kind: "variable", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "RawStrings.swift::m#variable", rel_path: "RawStrings.swift", container: None, name: "m", kind: "variable", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "RawStrings.swift::rm#variable", rel_path: "RawStrings.swift", container: None, name: "rm", kind: "variable", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Interp.swift::<module>#module", rel_path: "Interp.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Interp.swift::helper#function#97ab45e4164f4107", rel_path: "Interp.swift", container: None, name: "helper", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Interp.swift::s1#variable", rel_path: "Interp.swift", container: None, name: "s1", kind: "variable", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Interp.swift::s2#variable", rel_path: "Interp.swift", container: None, name: "s2", kind: "variable", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Interp.swift::s3#variable", rel_path: "Interp.swift", container: None, name: "s3", kind: "variable", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "NestedComments.swift::<module>#module", rel_path: "NestedComments.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "NestedComments.swift::visibleBefore#function#1ce324a33f7a0baa", rel_path: "NestedComments.swift", container: None, name: "visibleBefore", kind: "function", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "NestedComments.swift::visibleAfter#function#1ce324a33f7a0baa", rel_path: "NestedComments.swift", container: None, name: "visibleAfter", kind: "function", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
            ];
            check_symbols("SW-C11d", sb.graph(), &swift_syms, &exps, false, &mut failures);
            let exp_edges = vec![
            ];
            check_edges("SW-C11d", sb.graph(), &exp_edges, &mut failures);
            if !sb.graph().unresolved_references.is_empty() { failures.push(format!("SW-C11d: expected 0 unresolved, got {:?}", sb.graph().unresolved_references)); }
            if sb.graph().nodes.keys().any(|k| k.contains("fakeRaw")) { failures.push("SW-C11d: prohibited symbol fakeRaw".to_string()); }
            if sb.graph().nodes.keys().any(|k| k.contains("fakeMulti")) { failures.push("SW-C11d: prohibited symbol fakeMulti".to_string()); }
            if sb.graph().nodes.keys().any(|k| k.contains("FakeRawMulti")) { failures.push("SW-C11d: prohibited symbol FakeRawMulti".to_string()); }
            if sb.graph().nodes.keys().any(|k| k.contains("hiddenInsideNestedComment")) { failures.push("SW-C11d: prohibited symbol hiddenInsideNestedComment".to_string()); }
        }
        // SW-C12a: exact_mismatched_argument_type_rejection
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("TypeMismatch.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 116, 97, 107, 101, 73, 110, 116, 40, 120, 58, 32, 73, 110, 116, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 120, 32, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 99, 97, 108, 108, 101, 114, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 116, 97, 107, 101, 73, 110, 116, 40, 120, 58, 32, 34, 110, 111, 112, 101, 34, 41, 32, 125, 10]);
            for (rel, bytes) in &files {
                let ext = extract_swift_file(rel, bytes);
                if rel == "TypeMismatch.swift" && ext.parse_status != SwiftParseStatus::Ok { failures.push(format!("SW-C12a: {rel} parse_status {:?} != Ok", ext.parse_status)); }
            }
            let sb = SwiftGraphBuilder::build_from_sources(&files);
            let swift_syms = collect_swift_symbols(&files);
            let exps = vec![
                ExpSym { canonical_key: "TypeMismatch.swift::<module>#module", rel_path: "TypeMismatch.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "TypeMismatch.swift::takeInt#function#0ce84c48831de5a2", rel_path: "TypeMismatch.swift", container: None, name: "takeInt", kind: "function", full_sig: Some("func||(x:Int)||Int|"), sig_hash: Some("0ce84c48831de5a2"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "TypeMismatch.swift::caller#function#97ab45e4164f4107", rel_path: "TypeMismatch.swift", container: None, name: "caller", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
            ];
            check_symbols("SW-C12a", sb.graph(), &swift_syms, &exps, false, &mut failures);
            let exp_edges = vec![
            ];
            check_edges("SW-C12a", sb.graph(), &exp_edges, &mut failures);
            if sb.graph().unresolved_references.len() != 1 { failures.push(format!("SW-C12a: expected 1 unresolved, got {:?}", sb.graph().unresolved_references)); }
            if !sb.graph().unresolved_references.iter().any(|ur| ur.file == "TypeMismatch.swift" && ur.enclosing_symbol.as_deref() == Some("TypeMismatch.swift::caller#function#97ab45e4164f4107") && ur.line == 2 && ur.kind == UnresolvedRefKind::Call && ur.raw_target == "takeInt" && matches!(&ur.reason, UnresolvedRefReason::UnboundName)) {
                failures.push(format!("SW-C12a: missing expected unresolved[0] {:?} in {:?}", "takeInt", sb.graph().unresolved_references));
            }
        }
        // SW-C12b: exact_default_argument_omission_rejection
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("DefaultArgOmit.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 119, 105, 116, 104, 68, 101, 102, 40, 97, 58, 32, 73, 110, 116, 44, 32, 98, 58, 32, 73, 110, 116, 32, 61, 32, 49, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 97, 32, 43, 32, 98, 32, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 99, 97, 108, 108, 101, 114, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 119, 105, 116, 104, 68, 101, 102, 40, 97, 58, 32, 49, 41, 32, 125, 10]);
            for (rel, bytes) in &files {
                let ext = extract_swift_file(rel, bytes);
                if rel == "DefaultArgOmit.swift" && ext.parse_status != SwiftParseStatus::Ok { failures.push(format!("SW-C12b: {rel} parse_status {:?} != Ok", ext.parse_status)); }
            }
            let sb = SwiftGraphBuilder::build_from_sources(&files);
            let swift_syms = collect_swift_symbols(&files);
            let exps = vec![
                ExpSym { canonical_key: "DefaultArgOmit.swift::<module>#module", rel_path: "DefaultArgOmit.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "DefaultArgOmit.swift::withDef#function#1ea57a75dc9cbcfe", rel_path: "DefaultArgOmit.swift", container: None, name: "withDef", kind: "function", full_sig: Some("func||(a:Int,b:Int)||Int|"), sig_hash: Some("1ea57a75dc9cbcfe"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "DefaultArgOmit.swift::caller#function#97ab45e4164f4107", rel_path: "DefaultArgOmit.swift", container: None, name: "caller", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
            ];
            check_symbols("SW-C12b", sb.graph(), &swift_syms, &exps, false, &mut failures);
            let exp_edges = vec![
            ];
            check_edges("SW-C12b", sb.graph(), &exp_edges, &mut failures);
            if sb.graph().unresolved_references.len() != 1 { failures.push(format!("SW-C12b: expected 1 unresolved, got {:?}", sb.graph().unresolved_references)); }
            if !sb.graph().unresolved_references.iter().any(|ur| ur.file == "DefaultArgOmit.swift" && ur.enclosing_symbol.as_deref() == Some("DefaultArgOmit.swift::caller#function#97ab45e4164f4107") && ur.line == 2 && ur.kind == UnresolvedRefKind::Call && ur.raw_target == "withDef" && matches!(&ur.reason, UnresolvedRefReason::UnboundName)) {
                failures.push(format!("SW-C12b: missing expected unresolved[0] {:?} in {:?}", "withDef", sb.graph().unresolved_references));
            }
        }
        // SW-C12c: exact_variadic_applicability_rejection
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("Variadic.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 115, 117, 109, 65, 108, 108, 40, 95, 32, 120, 115, 58, 32, 73, 110, 116, 46, 46, 46, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 48, 32, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 99, 97, 108, 108, 101, 114, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 115, 117, 109, 65, 108, 108, 40, 49, 41, 32, 43, 32, 115, 117, 109, 65, 108, 108, 40, 49, 44, 32, 50, 41, 32, 125, 10]);
            for (rel, bytes) in &files {
                let ext = extract_swift_file(rel, bytes);
                if rel == "Variadic.swift" && ext.parse_status != SwiftParseStatus::Ok { failures.push(format!("SW-C12c: {rel} parse_status {:?} != Ok", ext.parse_status)); }
            }
            let sb = SwiftGraphBuilder::build_from_sources(&files);
            let swift_syms = collect_swift_symbols(&files);
            let exps = vec![
                ExpSym { canonical_key: "Variadic.swift::<module>#module", rel_path: "Variadic.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Variadic.swift::sumAll#function#9d27a2e9bb7d3e6e", rel_path: "Variadic.swift", container: None, name: "sumAll", kind: "function", full_sig: Some("func||(_:Int...)||Int|"), sig_hash: Some("9d27a2e9bb7d3e6e"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Variadic.swift::caller#function#97ab45e4164f4107", rel_path: "Variadic.swift", container: None, name: "caller", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
            ];
            check_symbols("SW-C12c", sb.graph(), &swift_syms, &exps, false, &mut failures);
            let exp_edges = vec![
            ];
            check_edges("SW-C12c", sb.graph(), &exp_edges, &mut failures);
            if sb.graph().unresolved_references.len() != 1 { failures.push(format!("SW-C12c: expected 1 unresolved, got {:?}", sb.graph().unresolved_references)); }
            if !sb.graph().unresolved_references.iter().any(|ur| ur.file == "Variadic.swift" && ur.enclosing_symbol.as_deref() == Some("Variadic.swift::caller#function#97ab45e4164f4107") && ur.line == 2 && ur.kind == UnresolvedRefKind::Call && ur.raw_target == "sumAll" && matches!(&ur.reason, UnresolvedRefReason::UnboundName)) {
                failures.push(format!("SW-C12c: missing expected unresolved[0] {:?} in {:?}", "sumAll", sb.graph().unresolved_references));
            }
        }
        // SW-C12d: exact_local_param_shadowing_and_member_private_barrier
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("Shadow.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 104, 101, 108, 112, 101, 114, 40, 120, 58, 32, 73, 110, 116, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 120, 32, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 115, 104, 97, 100, 111, 119, 80, 97, 114, 97, 109, 40, 104, 101, 108, 112, 101, 114, 58, 32, 40, 73, 110, 116, 41, 32, 45, 62, 32, 73, 110, 116, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 104, 101, 108, 112, 101, 114, 40, 49, 41, 32, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 115, 104, 97, 100, 111, 119, 76, 111, 99, 97, 108, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 10, 32, 32, 32, 32, 108, 101, 116, 32, 104, 101, 108, 112, 101, 114, 32, 61, 32, 123, 32, 40, 118, 58, 32, 73, 110, 116, 41, 32, 45, 62, 32, 73, 110, 116, 32, 105, 110, 32, 114, 101, 116, 117, 114, 110, 32, 118, 32, 125, 10, 32, 32, 32, 32, 114, 101, 116, 117, 114, 110, 32, 104, 101, 108, 112, 101, 114, 40, 50, 41, 10, 125, 10]);
            files.insert("PrivateAccess.swift".to_string(), vec![102u8, 105, 108, 101, 112, 114, 105, 118, 97, 116, 101, 32, 99, 108, 97, 115, 115, 32, 66, 97, 115, 101, 32, 123, 10, 32, 32, 32, 32, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 115, 101, 99, 114, 101, 116, 40, 41, 32, 123, 125, 10, 125, 10, 102, 105, 108, 101, 112, 114, 105, 118, 97, 116, 101, 32, 99, 108, 97, 115, 115, 32, 83, 117, 98, 58, 32, 66, 97, 115, 101, 32, 123, 10, 32, 32, 32, 32, 102, 117, 110, 99, 32, 116, 114, 121, 83, 101, 99, 114, 101, 116, 40, 41, 32, 123, 10, 32, 32, 32, 32, 32, 32, 32, 32, 115, 117, 112, 101, 114, 46, 115, 101, 99, 114, 101, 116, 40, 41, 10, 32, 32, 32, 32, 125, 10, 125, 10]);
            for (rel, bytes) in &files {
                let ext = extract_swift_file(rel, bytes);
                if rel == "Shadow.swift" && ext.parse_status != SwiftParseStatus::Ok { failures.push(format!("SW-C12d: {rel} parse_status {:?} != Ok", ext.parse_status)); }
                if rel == "PrivateAccess.swift" && ext.parse_status != SwiftParseStatus::Ok { failures.push(format!("SW-C12d: {rel} parse_status {:?} != Ok", ext.parse_status)); }
            }
            let sb = SwiftGraphBuilder::build_from_sources(&files);
            let swift_syms = collect_swift_symbols(&files);
            let exps = vec![
                ExpSym { canonical_key: "Shadow.swift::<module>#module", rel_path: "Shadow.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Shadow.swift::helper#function#0ce84c48831de5a2", rel_path: "Shadow.swift", container: None, name: "helper", kind: "function", full_sig: Some("func||(x:Int)||Int|"), sig_hash: Some("0ce84c48831de5a2"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Shadow.swift::shadowParam#function#426211e613be6d0c", rel_path: "Shadow.swift", container: None, name: "shadowParam", kind: "function", full_sig: Some("func||(helper:(Int)->Int)||Int|"), sig_hash: Some("426211e613be6d0c"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Shadow.swift::shadowLocal#function#97ab45e4164f4107", rel_path: "Shadow.swift", container: None, name: "shadowLocal", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "PrivateAccess.swift::<module>#module", rel_path: "PrivateAccess.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "PrivateAccess.swift::Base#class", rel_path: "PrivateAccess.swift", container: None, name: "Base", kind: "class", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "PrivateAccess.swift::Base.secret#method#1ce324a33f7a0baa", rel_path: "PrivateAccess.swift", container: Some("Base"), name: "secret", kind: "method", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "PrivateAccess.swift::Sub#class", rel_path: "PrivateAccess.swift", container: None, name: "Sub", kind: "class", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "PrivateAccess.swift::Sub.trySecret#method#1ce324a33f7a0baa", rel_path: "PrivateAccess.swift", container: Some("Sub"), name: "trySecret", kind: "method", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
            ];
            check_symbols("SW-C12d", sb.graph(), &swift_syms, &exps, false, &mut failures);
            let exp_edges = vec![
                ExpEdge { src: "PrivateAccess.swift::Sub#class", dst: "PrivateAccess.swift::Base#class", relation: RelationKind::Inherits, confidence: Confidence::Extracted, provenance: EdgeProvenanceKind::ExplicitClassBase, site_file: "PrivateAccess.swift", site_line: 4 },
            ];
            check_edges("SW-C12d", sb.graph(), &exp_edges, &mut failures);
            if sb.graph().unresolved_references.len() != 3 { failures.push(format!("SW-C12d: expected 3 unresolved, got {:?}", sb.graph().unresolved_references)); }
            if !sb.graph().unresolved_references.iter().any(|ur| ur.file == "Shadow.swift" && ur.enclosing_symbol.as_deref() == Some("Shadow.swift::shadowParam#function#426211e613be6d0c") && ur.line == 2 && ur.kind == UnresolvedRefKind::Call && ur.raw_target == "helper" && matches!(&ur.reason, UnresolvedRefReason::DynamicCallee)) {
                failures.push(format!("SW-C12d: missing expected unresolved[0] {:?} in {:?}", "helper", sb.graph().unresolved_references));
            }
            if !sb.graph().unresolved_references.iter().any(|ur| ur.file == "Shadow.swift" && ur.enclosing_symbol.as_deref() == Some("Shadow.swift::shadowLocal#function#97ab45e4164f4107") && ur.line == 5 && ur.kind == UnresolvedRefKind::Call && ur.raw_target == "helper" && matches!(&ur.reason, UnresolvedRefReason::DynamicCallee)) {
                failures.push(format!("SW-C12d: missing expected unresolved[1] {:?} in {:?}", "helper", sb.graph().unresolved_references));
            }
            if !sb.graph().unresolved_references.iter().any(|ur| ur.file == "PrivateAccess.swift" && ur.enclosing_symbol.as_deref() == Some("PrivateAccess.swift::Sub.trySecret#method#1ce324a33f7a0baa") && ur.line == 6 && ur.kind == UnresolvedRefKind::Call && ur.raw_target == "super.secret" && matches!(&ur.reason, UnresolvedRefReason::UnboundName)) {
                failures.push(format!("SW-C12d: missing expected unresolved[2] {:?} in {:?}", "super.secret", sb.graph().unresolved_references));
            }
        }
        // SW-C13a: exact_ast_v2_trivia_invariance_and_semantic_sensitivity_pairs
        {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            files.insert("Before.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 99, 111, 109, 112, 117, 116, 101, 40, 120, 58, 32, 73, 110, 116, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 10, 32, 32, 32, 32, 114, 101, 116, 117, 114, 110, 32, 120, 10, 125, 10]);
            files.insert("AfterTriviaOnly.swift".to_string(), vec![47u8, 47, 47, 32, 68, 111, 99, 32, 99, 111, 109, 109, 101, 110, 116, 10, 47, 42, 32, 47, 42, 32, 110, 101, 115, 116, 101, 100, 32, 99, 111, 109, 109, 101, 110, 116, 32, 42, 47, 32, 42, 47, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 32, 32, 99, 111, 109, 112, 117, 116, 101, 40, 32, 32, 120, 58, 32, 73, 110, 116, 32, 41, 32, 32, 45, 62, 32, 32, 32, 73, 110, 116, 32, 32, 123, 10, 32, 32, 32, 32, 47, 47, 32, 105, 110, 108, 105, 110, 101, 32, 99, 111, 109, 109, 101, 110, 116, 10, 32, 32, 32, 32, 114, 101, 116, 117, 114, 110, 32, 32, 32, 120, 10, 125, 10]);
            files.insert("AfterSemanticChange.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 99, 111, 109, 112, 117, 116, 101, 40, 120, 58, 32, 73, 110, 116, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 10, 32, 32, 32, 32, 114, 101, 116, 117, 114, 110, 32, 120, 32, 43, 32, 49, 10, 125, 10]);
            let b_ext = extract_swift_file("Pair.swift", files.get("Before.swift").unwrap());
            let t_ext = extract_swift_file("Pair.swift", files.get("AfterTriviaOnly.swift").unwrap());
            let s_ext = extract_swift_file("Pair.swift", files.get("AfterSemanticChange.swift").unwrap());
            assert_ne!(b_ext.body_fp, t_ext.body_fp);
            assert_eq!(b_ext.ast_v2_fp, t_ext.ast_v2_fp);
            assert!(b_ext.ast_v2_fp.as_deref().unwrap().starts_with("ast-v2:swift:1:1:"));
            assert_ne!(b_ext.body_fp, s_ext.body_fp);
            assert_ne!(b_ext.ast_v2_fp, s_ext.ast_v2_fp);
            for (lbl, bytes) in [("SW-C13a/Before", files.get("Before.swift").unwrap()), ("SW-C13a/Trivia", files.get("AfterTriviaOnly.swift").unwrap()), ("SW-C13a/Sem", files.get("AfterSemanticChange.swift").unwrap())] {
                let mut m = BTreeMap::new();
                m.insert("Pair.swift".to_string(), bytes.clone());
                let sb = SwiftGraphBuilder::build_from_sources(&m);
                let swift_syms = collect_swift_symbols(&m);
                let exps = vec![
                    ExpSym { canonical_key: "Pair.swift::<module>#module", rel_path: "Pair.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                    ExpSym { canonical_key: "Pair.swift::compute#function#0ce84c48831de5a2", rel_path: "Pair.swift", container: None, name: "compute", kind: "function", full_sig: Some("func||(x:Int)||Int|"), sig_hash: Some("0ce84c48831de5a2"), is_module: false, is_ordinal: false },
                ];
                check_symbols(lbl, sb.graph(), &swift_syms, &exps, false, &mut failures);
            }
        }
        assert!(failures.is_empty(), "SW-C frozen fixture failures:\n{}", failures.join("\n"));
    }

    #[test]
    fn p2c2_swift_r01_winning_scope_blockers_and_proven_exclusions() {
        let mut failures: Vec<String> = Vec::new();
        // 1. SW-S1a: competing generic blocks; proven-inapplicable generic (external label / arity) does NOT block
        {
            let mut m_block = BTreeMap::new();
            m_block.insert("S.swift".to_string(), b"private enum Tok {}\nprivate func f<T>(x: T) {}\nprivate func f(x: Tok) {}\nprivate func go(v: Tok) { f(x: v) }\n".to_vec());
            let sb_block = SwiftGraphBuilder::build_from_sources(&m_block);
            if !sb_block.graph().edges.is_empty() { failures.push("R01/1a expected 0 edges".to_string()); }
            check_unresolved_exact("R01/1a", sb_block.graph(), &[ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::go#function#d78d2778909316c5"), line: 4, kind: UnresolvedRefKind::Call, raw_target: "f", tag: "AmbiguousTarget", detail: None, candidates: Some(&["S.swift::f#function#c8fac5826e25bbdf", "S.swift::f#function#dfc66b1ee83ca8df"]) }], &mut failures);
            let mut m_inapp = BTreeMap::new();
            m_inapp.insert("S.swift".to_string(), b"private enum Tok {}\nprivate func f<T>(y: T) {}\nprivate func f(x: Tok) {}\nprivate func go(v: Tok) { f(x: v) }\n".to_vec());
            let sb_inapp = SwiftGraphBuilder::build_from_sources(&m_inapp);
            if sb_inapp.graph().edges.len() != 1 || !sb_inapp.graph().unresolved_references.is_empty() { failures.push(format!("R01/1b: edges={:?} unres={:?}", sb_inapp.graph().edges, sb_inapp.graph().unresolved_references)); }
        }
        // 2. SW-S1a: competing default & variadic block; proven arity/label-inapplicable default/variadic do NOT block
        {
            let mut m_def_block = BTreeMap::new();
            m_def_block.insert("S.swift".to_string(), b"private func f(b: Int = 1) {}\nprivate func f() {}\nprivate func go() { f() }\n".to_vec());
            let sb_def_block = SwiftGraphBuilder::build_from_sources(&m_def_block);
            if !sb_def_block.graph().edges.is_empty() { failures.push("R01/2a expected 0 edges".to_string()); }
            check_unresolved_exact("R01/2a", sb_def_block.graph(), &[ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::go#function#1ce324a33f7a0baa"), line: 3, kind: UnresolvedRefKind::Call, raw_target: "f", tag: "AmbiguousTarget", detail: None, candidates: Some(&["S.swift::f#function#1ce324a33f7a0baa", "S.swift::f#function#5ced6fbe7c9ae64b"]) }], &mut failures);
            let mut m_var_block = BTreeMap::new();
            m_var_block.insert("S.swift".to_string(), b"private func f(_ xs: Int...) {}\nprivate func f() {}\nprivate func go() { f() }\n".to_vec());
            let sb_var_block = SwiftGraphBuilder::build_from_sources(&m_var_block);
            if !sb_var_block.graph().edges.is_empty() { failures.push("R01/2b expected 0 edges".to_string()); }
            check_unresolved_exact("R01/2b", sb_var_block.graph(), &[ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::go#function#1ce324a33f7a0baa"), line: 3, kind: UnresolvedRefKind::Call, raw_target: "f", tag: "AmbiguousTarget", detail: None, candidates: Some(&["S.swift::f#function#1ce324a33f7a0baa", "S.swift::f#function#a9113764ae2ef0e5"]) }], &mut failures);
            let mut m_ok = BTreeMap::new();
            m_ok.insert("S.swift".to_string(), b"private enum Tok {}\nprivate func f(z: Tok, b: Int = 1) {}\nprivate func f(a: Tok, w: Tok...) {}\nprivate func f() {}\nprivate func go() { f() }\n".to_vec());
            let sb_ok = SwiftGraphBuilder::build_from_sources(&m_ok);
            if sb_ok.graph().edges.len() != 1 || !sb_ok.graph().unresolved_references.is_empty() { failures.push(format!("R01/2c: edges={:?} unres={:?}", sb_ok.graph().edges, sb_ok.graph().unresolved_references)); }
        }
        // 3. SW-S1a: competing non-file-local sibling blocks with exact UnsupportedBuildConfig detail; arity/label-inapplicable internal does NOT
        {
            let mut m_nfl_block = BTreeMap::new();
            m_nfl_block.insert("S.swift".to_string(), b"private enum Tok {}\nfunc f(x: Tok) {}\nprivate func f(x: Tok) {}\nprivate func go(v: Tok) { f(x: v) }\n".to_vec());
            let sb_nfl_block = SwiftGraphBuilder::build_from_sources(&m_nfl_block);
            if !sb_nfl_block.graph().edges.is_empty() { failures.push("R01/3a expected 0 edges".to_string()); }
            check_unresolved_exact("R01/3a", sb_nfl_block.graph(), &[ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::go#function#d78d2778909316c5"), line: 4, kind: UnresolvedRefKind::Call, raw_target: "f", tag: "UnsupportedBuildConfig", detail: Some("declaration lacks file-local private/fileprivate scope proof"), candidates: None }], &mut failures);
            let mut m_nfl_inapp = BTreeMap::new();
            m_nfl_inapp.insert("S.swift".to_string(), b"private enum Tok {}\nfunc f(y: Int) {}\nprivate func f(x: Tok) {}\nprivate func go(v: Tok) { f(x: v) }\n".to_vec());
            let sb_nfl_inapp = SwiftGraphBuilder::build_from_sources(&m_nfl_inapp);
            if sb_nfl_inapp.graph().edges.len() != 1 || !sb_nfl_inapp.graph().unresolved_references.is_empty() { failures.push(format!("R01/3b: edges={:?} unres={:?}", sb_nfl_inapp.graph().edges, sb_nfl_inapp.graph().unresolved_references)); }
        }
        // 4. SW-S1b: nested competing unknown expr
        {
            let mut m_nested = BTreeMap::new();
            m_nested.insert("S.swift".to_string(), b"private enum Tok {}\nprivate func outer() {\n    func f(x: Tok) {}\n    func f(x: String) {}\n    f(x: unknownExpr())\n}\n".to_vec());
            let sb_nested = SwiftGraphBuilder::build_from_sources(&m_nested);
            if !sb_nested.graph().edges.is_empty() { failures.push("R01/4 expected 0 edges".to_string()); }
            check_unresolved_exact("R01/4", sb_nested.graph(), &[ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::outer#function#1ce324a33f7a0baa"), line: 5, kind: UnresolvedRefKind::Call, raw_target: "f", tag: "AmbiguousTarget", detail: None, candidates: Some(&["S.swift::outer__1ce324a33f7a0baa.f#function#c8fac5826e25bbdf", "S.swift::outer__1ce324a33f7a0baa.f#function#fa9112efa2ab7328"]) }, ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::outer#function#1ce324a33f7a0baa"), line: 5, kind: UnresolvedRefKind::Call, raw_target: "unknownExpr", tag: "UnboundName", detail: None, candidates: None }], &mut failures);
        }
        // 5. SW-S3: competing bare `class func` blocks with DynamicCallee; arity/label-inapplicable bare `class func` does NOT
        {
            let mut m_s3_block = BTreeMap::new();
            m_s3_block.insert("S.swift".to_string(), b"private enum Tok {}\nfileprivate class C {\n    static func m(x: Tok) {}\n    class func m(x: Tok) {}\n}\nprivate func go(v: Tok) { C.m(x: v) }\n".to_vec());
            let sb_s3_block = SwiftGraphBuilder::build_from_sources(&m_s3_block);
            if !sb_s3_block.graph().edges.is_empty() { failures.push("R01/5a expected 0 edges".to_string()); }
            check_unresolved_exact("R01/5a", sb_s3_block.graph(), &[ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::go#function#d78d2778909316c5"), line: 6, kind: UnresolvedRefKind::Call, raw_target: "C.m", tag: "DynamicCallee", detail: None, candidates: None }], &mut failures);
            let mut m_s3_ok = BTreeMap::new();
            m_s3_ok.insert("S.swift".to_string(), b"private enum Tok {}\nfileprivate class C {\n    static func m(x: Tok) {}\n    class func m(y: Int) {}\n}\nprivate func go(v: Tok) { C.m(x: v) }\n".to_vec());
            let sb_s3_ok = SwiftGraphBuilder::build_from_sources(&m_s3_ok);
            if sb_s3_ok.graph().edges.len() != 1 || !sb_s3_ok.graph().unresolved_references.is_empty() { failures.push(format!("R01/5b: edges={:?} unres={:?}", sb_s3_ok.graph().edges, sb_s3_ok.graph().unresolved_references)); }
        }
        // 6. SW-S4: competing virtual method blocks with DynamicReceiver; arity/label-inapplicable virtual does NOT
        {
            let mut m_s4_block = BTreeMap::new();
            m_s4_block.insert("S.swift".to_string(), b"private enum Tok {}\nfileprivate class C {\n    final func m(x: Tok) {}\n    func m(x: Int) {}\n    final func go(v: Tok) { self.m(x: v) }\n}\n".to_vec());
            let sb_s4_block = SwiftGraphBuilder::build_from_sources(&m_s4_block);
            if !sb_s4_block.graph().edges.is_empty() { failures.push("R01/6a expected 0 edges".to_string()); }
            check_unresolved_exact("R01/6a", sb_s4_block.graph(), &[ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::C.go#method#d78d2778909316c5"), line: 5, kind: UnresolvedRefKind::Call, raw_target: "self.m", tag: "DynamicReceiver", detail: None, candidates: None }], &mut failures);
            let mut m_s4_ok = BTreeMap::new();
            m_s4_ok.insert("S.swift".to_string(), b"fileprivate class C {\n    final func m() {}\n    func m(x: Int) {}\n    final func go() { self.m() }\n}\n".to_vec());
            let sb_s4_ok = SwiftGraphBuilder::build_from_sources(&m_s4_ok);
            if sb_s4_ok.graph().edges.len() != 1 || !sb_s4_ok.graph().unresolved_references.is_empty() { failures.push(format!("R01/6b: edges={:?} unres={:?}", sb_s4_ok.graph().edges, sb_s4_ok.graph().unresolved_references)); }
        }
        // 7. SW-S5a: competing generic/default super method blocks; proven label-inapplicable generic does NOT
        {
            let mut m_s5_block = BTreeMap::new();
            m_s5_block.insert("S.swift".to_string(), b"private enum Tok {}\nfileprivate class B {\n    func m(x: Tok) {}\n    func m<T>(x: T) {}\n}\nfileprivate class D: B {\n    override func m(x: Tok) { super.m(x: x) }\n}\n".to_vec());
            let sb_s5_block = SwiftGraphBuilder::build_from_sources(&m_s5_block);
            if sb_s5_block.graph().edges.iter().any(|e| e.relation == RelationKind::Calls) { failures.push("R01/7a expected 0 Calls edges".to_string()); }
            check_unresolved_exact("R01/7a", sb_s5_block.graph(), &[ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::D.m#method#c8fac5826e25bbdf"), line: 7, kind: UnresolvedRefKind::Call, raw_target: "super.m", tag: "AmbiguousTarget", detail: None, candidates: Some(&["S.swift::B.m#method#c8fac5826e25bbdf", "S.swift::B.m#method#dfc66b1ee83ca8df"]) }], &mut failures);
            let mut m_s5_ok = BTreeMap::new();
            m_s5_ok.insert("S.swift".to_string(), b"fileprivate class B {\n    func m() {}\n    func m<T>(y: T) {}\n}\nfileprivate class D: B {\n    override func m() { super.m() }\n}\n".to_vec());
            let sb_s5_ok = SwiftGraphBuilder::build_from_sources(&m_s5_ok);
            if sb_s5_ok.graph().edges.iter().filter(|e| e.relation == RelationKind::Calls && e.provenance.kind == EdgeProvenanceKind::SuperMethodDispatch).count() != 1 || !sb_s5_ok.graph().unresolved_references.is_empty() { failures.push(format!("R01/7b: edges={:?} unres={:?}", sb_s5_ok.graph().edges, sb_s5_ok.graph().unresolved_references)); }
        }
        // 8. SW-S6: competing failable/defaulted init blocks; proven arity/label-inapplicable defaulted init does NOT
        {
            let mut m_s6_block = BTreeMap::new();
            m_s6_block.insert("S.swift".to_string(), b"fileprivate struct S {\n    init() {}\n    init?() {}\n}\nprivate func go() { let _ = S() }\n".to_vec());
            let sb_s6_block = SwiftGraphBuilder::build_from_sources(&m_s6_block);
            if !sb_s6_block.graph().edges.is_empty() { failures.push("R01/8a expected 0 edges".to_string()); }
            check_unresolved_exact("R01/8a", sb_s6_block.graph(), &[ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::go#function#1ce324a33f7a0baa"), line: 5, kind: UnresolvedRefKind::Call, raw_target: "S", tag: "AmbiguousTarget", detail: None, candidates: Some(&["S.swift::S.init#constructor#882888796aee1986", "S.swift::S.init#constructor#bf5a7a15c47679b9"]) }], &mut failures);
            let mut m_s6_ok = BTreeMap::new();
            m_s6_ok.insert("S.swift".to_string(), b"fileprivate struct S {\n    init() {}\n    init(z: String, y: Int = 0) {}\n}\nprivate func go() { let _ = S() }\n".to_vec());
            let sb_s6_ok = SwiftGraphBuilder::build_from_sources(&m_s6_ok);
            if sb_s6_ok.graph().edges.len() != 1 || !sb_s6_ok.graph().unresolved_references.is_empty() { failures.push(format!("R01/8b: edges={:?} unres={:?}", sb_s6_ok.graph().edges, sb_s6_ok.graph().unresolved_references)); }
        }
        assert!(failures.is_empty(), "SW-C R01 failures:\n{}", failures.join("\n"));
    }

    #[test]
    fn p2c2_swift_r02_s1b_to_s5_soundness_and_positive_non_regression() {
        let mut failures: Vec<String> = Vec::new();
        struct RegCase {
            id: &'static str,
            src: &'static [u8],
            exp_calls: &'static [(&'static str, &'static str, EdgeProvenanceKind, u32)],
            exp_unres: &'static [ExpUnres],
        }
        let cases: &[RegCase] = &[
            // S1-B Positive non-regression: zero-arg SW-S6, zero-arg SW-S1a, proved file-local nominal IdentExpr, proved arity/label exclusion
            RegCase {
                id: "V5_S1B_POSITIVE_ZERO_ARG_AND_NOMINAL",
                src: b"private enum Tok {}\nfileprivate struct Z { init() {} }\nprivate func pin() {}\nprivate func take(x: Tok) {}\nprivate func take(a: Int, b: Int) {}\nprivate func go(t: Tok) { let _ = Z(); pin(); take(x: t) }\n",
                exp_calls: &[
                    ("S.swift::go#function#22a4025017e2c270", "S.swift::Z.init#constructor#bf5a7a15c47679b9", EdgeProvenanceKind::LexicalDirectCall, 6),
                    ("S.swift::go#function#22a4025017e2c270", "S.swift::pin#function#1ce324a33f7a0baa", EdgeProvenanceKind::LexicalDirectCall, 6),
                    ("S.swift::go#function#22a4025017e2c270", "S.swift::take#function#c8fac5826e25bbdf", EdgeProvenanceKind::LexicalDirectCall, 6),
                ],
                exp_unres: &[],
            },
            // S1-B Negative: bare Int/Double/Bool/String & Swift.Int fail closed
            RegCase {
                id: "V5_S1B_BARE_AND_QUALIFIED_PRIMITIVE",
                src: b"private func f(x: Int) {}\nprivate func g(x: Swift.Int) {}\nprivate func go() { f(x: 1); g(x: 2) }\n",
                exp_calls: &[],
                exp_unres: &[
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::go#function#1ce324a33f7a0baa"), line: 3, kind: UnresolvedRefKind::Call, raw_target: "f", tag: "UnboundName", detail: None, candidates: None },
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::go#function#1ce324a33f7a0baa"), line: 3, kind: UnresolvedRefKind::Call, raw_target: "g", tag: "UnboundName", detail: None, candidates: None },
                ],
            },
            // S1-B Negative: literal-convertible nominal competing with Int -> AmbiguousTarget (canonical order, no type exclusion)
            RegCase {
                id: "V5_S1B_LITERAL_CONVERTIBLE_NOMINAL",
                src: b"private struct MyNum {}\nprivate func f(x: MyNum) {}\nprivate func f(x: Int) {}\nprivate func go() { f(x: 42) }\n",
                exp_calls: &[],
                exp_unres: &[
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::go#function#1ce324a33f7a0baa"), line: 4, kind: UnresolvedRefKind::Call, raw_target: "f", tag: "AmbiguousTarget", detail: None, candidates: Some(&["S.swift::f#function#5ed6c33e9ebc20c6", "S.swift::f#function#92d866239e92b3fa"]) },
                ],
            },
            // S1-B Negative: shadowed primitive, typealias overload ambiguity, enclosing generic owner, inout/@autoclosure/pack uncertainty
            RegCase {
                id: "V5_S1B_SHADOWED_PRIMITIVE_ALIAS_GENERIC_MODIFIERS",
                src: b"fileprivate struct Int {}\nprivate enum Tok {}\nprivate typealias Alias = Tok\nprivate func h(x: Tok) {}\nprivate func h(x: Alias) {}\nprivate func k(x: Int) {}\nprivate func u(x: inout Tok) {}\nprivate func u(x: @autoclosure () -> Tok) {}\nfileprivate struct Box<T> {\n    private func m() {}\n    private func run() { self.m() }\n}\nprivate func test(t: Tok) { h(x: t); k(x: 42); u(x: &t) }\n",
                exp_calls: &[],
                exp_unres: &[
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::Box.run#method#1ce324a33f7a0baa"), line: 11, kind: UnresolvedRefKind::Call, raw_target: "self.m", tag: "UnboundName", detail: None, candidates: None },
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::test#function#22a4025017e2c270"), line: 13, kind: UnresolvedRefKind::Call, raw_target: "h", tag: "AmbiguousTarget", detail: None, candidates: Some(&["S.swift::h#function#c8fac5826e25bbdf", "S.swift::h#function#e271aaac1add9249"]) },
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::test#function#22a4025017e2c270"), line: 13, kind: UnresolvedRefKind::Call, raw_target: "k", tag: "UnboundName", detail: None, candidates: None },
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::test#function#22a4025017e2c270"), line: 13, kind: UnresolvedRefKind::Call, raw_target: "u", tag: "AmbiguousTarget", detail: None, candidates: Some(&["S.swift::u#function#418ca3975e5ec2fa", "S.swift::u#function#f44598563e2ea10f"]) },
                ],
            },
            // S2 Trailing & Multiple Trailing Closures fail closed on outer call while preserving inner call-site resolution + non-trailing control
            RegCase {
                id: "V5_S2_TRAILING_AND_MULTI_TRAILING_CLOSURES",
                src: b"private func inner() {}\nprivate func ok() {}\nprivate func run(_ f: () -> Void) {}\nprivate func run() {}\nprivate func req(x: Int, _ f: () -> Void) {}\nprivate func load(a: () -> Void, b: () -> Void) {}\nprivate func go() {\n    ok()\n    run { inner() }\n    req(x: 1) { inner() }\n    load {\n        inner()\n    } b: {\n        inner()\n    }\n}\n",
                exp_calls: &[
                    ("S.swift::go#function#1ce324a33f7a0baa", "S.swift::ok#function#1ce324a33f7a0baa", EdgeProvenanceKind::LexicalDirectCall, 8),
                    ("S.swift::go#function#1ce324a33f7a0baa", "S.swift::inner#function#1ce324a33f7a0baa", EdgeProvenanceKind::LexicalDirectCall, 9),
                    ("S.swift::go#function#1ce324a33f7a0baa", "S.swift::inner#function#1ce324a33f7a0baa", EdgeProvenanceKind::LexicalDirectCall, 10),
                    ("S.swift::go#function#1ce324a33f7a0baa", "S.swift::inner#function#1ce324a33f7a0baa", EdgeProvenanceKind::LexicalDirectCall, 12),
                    ("S.swift::go#function#1ce324a33f7a0baa", "S.swift::inner#function#1ce324a33f7a0baa", EdgeProvenanceKind::LexicalDirectCall, 14),
                ],
                exp_unres: &[
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::go#function#1ce324a33f7a0baa"), line: 9, kind: UnresolvedRefKind::Call, raw_target: "run", tag: "UnboundName", detail: None, candidates: None },
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::go#function#1ce324a33f7a0baa"), line: 10, kind: UnresolvedRefKind::Call, raw_target: "req", tag: "UnboundName", detail: None, candidates: None },
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::go#function#1ce324a33f7a0baa"), line: 11, kind: UnresolvedRefKind::Call, raw_target: "load", tag: "UnboundName", detail: None, candidates: None },
                ],
            },
            // S3 If-let / guard-let / while-let / for-in lexical scoping
            RegCase {
                id: "V5_S3_IF_GUARD_WHILE_FOR",
                src: b"private func h() {}\nprivate func tIf(c: Bool, o: Int?) {\n    if c, let h = o { h() } else { h() }\n    h()\n}\nprivate func tGuard(o: Int?) {\n    guard let h = o else { h(); return }\n    h()\n}\nprivate func tLoop(o: Int?, xs: [Int]) {\n    while let h = o { h() }\n    for h in xs { h() }\n    h()\n}\n",
                exp_calls: &[
                    ("S.swift::tIf#function#5bdc53d69ec700b4", "S.swift::h#function#1ce324a33f7a0baa", EdgeProvenanceKind::LexicalDirectCall, 3),
                    ("S.swift::tIf#function#5bdc53d69ec700b4", "S.swift::h#function#1ce324a33f7a0baa", EdgeProvenanceKind::LexicalDirectCall, 4),
                    ("S.swift::tGuard#function#ae21351954a7a8fb", "S.swift::h#function#1ce324a33f7a0baa", EdgeProvenanceKind::LexicalDirectCall, 7),
                    ("S.swift::tLoop#function#d1401a56c0c5bc12", "S.swift::h#function#1ce324a33f7a0baa", EdgeProvenanceKind::LexicalDirectCall, 13),
                ],
                exp_unres: &[
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::tIf#function#5bdc53d69ec700b4"), line: 3, kind: UnresolvedRefKind::Call, raw_target: "h", tag: "DynamicCallee", detail: None, candidates: None },
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::tGuard#function#ae21351954a7a8fb"), line: 8, kind: UnresolvedRefKind::Call, raw_target: "h", tag: "DynamicCallee", detail: None, candidates: None },
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::tLoop#function#d1401a56c0c5bc12"), line: 11, kind: UnresolvedRefKind::Call, raw_target: "h", tag: "DynamicCallee", detail: None, candidates: None },
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::tLoop#function#d1401a56c0c5bc12"), line: 12, kind: UnresolvedRefKind::Call, raw_target: "h", tag: "DynamicCallee", detail: None, candidates: None },
                ],
            },
            // S3 Do-catch (implicit & explicit), switch case-let, tuple, multi-binding, closure param & capture-list, and RHS ordering
            RegCase {
                id: "V5_S3_CATCH_CASE_TUPLE_MULTI_CLOSURE",
                src: b"private func h() {}\nprivate func error() {}\nprivate func a() {}\nprivate func step() throws {}\nprivate func tDo() {\n    do { try step() } catch { error() }\n    error()\n    do { try step() } catch let h { h() }\n    h()\n}\nprivate func tCaseClosureTuple(v: Int?, p: (Int, Int)) {\n    switch v { case let h: h() }\n    h()\n    let _ = { (h: Int) in h() }\n    let _ = { [h = v] in h() }\n    let (a, z) = p\n    a()\n    let c = 1, h = h()\n    h()\n}\n",
                exp_calls: &[
                    ("S.swift::tDo#function#1ce324a33f7a0baa", "S.swift::step#function#4c7bc6dfc9781613", EdgeProvenanceKind::LexicalDirectCall, 6),
                    ("S.swift::tDo#function#1ce324a33f7a0baa", "S.swift::error#function#1ce324a33f7a0baa", EdgeProvenanceKind::LexicalDirectCall, 7),
                    ("S.swift::tDo#function#1ce324a33f7a0baa", "S.swift::step#function#4c7bc6dfc9781613", EdgeProvenanceKind::LexicalDirectCall, 8),
                    ("S.swift::tDo#function#1ce324a33f7a0baa", "S.swift::h#function#1ce324a33f7a0baa", EdgeProvenanceKind::LexicalDirectCall, 9),
                    ("S.swift::tCaseClosureTuple#function#a014dbdc8892a61f", "S.swift::h#function#1ce324a33f7a0baa", EdgeProvenanceKind::LexicalDirectCall, 13),
                    ("S.swift::tCaseClosureTuple#function#a014dbdc8892a61f", "S.swift::h#function#1ce324a33f7a0baa", EdgeProvenanceKind::LexicalDirectCall, 18),
                ],
                exp_unres: &[
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::tDo#function#1ce324a33f7a0baa"), line: 6, kind: UnresolvedRefKind::Call, raw_target: "error", tag: "DynamicCallee", detail: None, candidates: None },
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::tDo#function#1ce324a33f7a0baa"), line: 8, kind: UnresolvedRefKind::Call, raw_target: "h", tag: "DynamicCallee", detail: None, candidates: None },
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::tCaseClosureTuple#function#a014dbdc8892a61f"), line: 12, kind: UnresolvedRefKind::Call, raw_target: "h", tag: "DynamicCallee", detail: None, candidates: None },
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::tCaseClosureTuple#function#a014dbdc8892a61f"), line: 14, kind: UnresolvedRefKind::Call, raw_target: "h", tag: "DynamicCallee", detail: None, candidates: None },
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::tCaseClosureTuple#function#a014dbdc8892a61f"), line: 15, kind: UnresolvedRefKind::Call, raw_target: "h", tag: "DynamicCallee", detail: None, candidates: None },
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::tCaseClosureTuple#function#a014dbdc8892a61f"), line: 17, kind: UnresolvedRefKind::Call, raw_target: "a", tag: "DynamicCallee", detail: None, candidates: None },
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::tCaseClosureTuple#function#a014dbdc8892a61f"), line: 19, kind: UnresolvedRefKind::Call, raw_target: "h", tag: "DynamicCallee", detail: None, candidates: None },
                ],
            },
            // S3 Tok parameter rebound inside if-let blocks type-based applicability
            RegCase {
                id: "V5_S3_SHADOWED_TOK_PARAM_REBOUND",
                src: b"private enum Tok {}\nprivate func take(x: Tok) {}\nprivate func go(t: Tok, o: Int?) {\n    if let t = o {\n        take(x: t)\n    } else {\n        take(x: t)\n    }\n}\n",
                exp_calls: &[
                    ("S.swift::go#function#9f4b82fddc8a0dda", "S.swift::take#function#c8fac5826e25bbdf", EdgeProvenanceKind::LexicalDirectCall, 7),
                ],
                exp_unres: &[
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::go#function#9f4b82fddc8a0dda"), line: 5, kind: UnresolvedRefKind::Call, raw_target: "take", tag: "UnboundName", detail: None, candidates: None },
                ],
            },
            // S4 No top-level fallback from inside nominal types/extensions while preserving Form B nested lexical calls
            RegCase {
                id: "V5_S4_MEMBER_LOOKUP_AND_FORM_B",
                src: b"private func topHelper() {}\nfileprivate class C {\n    func topHelper() {}\n    final func m() {\n        func localFn() {}\n        topHelper()\n        localFn()\n    }\n}\nextension C {\n    func extM() { topHelper() }\n}\n",
                exp_calls: &[
                    ("S.swift::C.m#method#1ce324a33f7a0baa", "S.swift::C.m__1ce324a33f7a0baa.localFn#function#1ce324a33f7a0baa", EdgeProvenanceKind::LexicalDirectCall, 7),
                ],
                exp_unres: &[
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::C.m#method#1ce324a33f7a0baa"), line: 6, kind: UnresolvedRefKind::Call, raw_target: "topHelper", tag: "DynamicReceiver", detail: None, candidates: None },
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::ext_C__c1ecfce5cece3a68.extM#method#1ce324a33f7a0baa"), line: 11, kind: UnresolvedRefKind::Call, raw_target: "topHelper", tag: "DynamicReceiver", detail: None, candidates: None },
                ],
            },
            // S5 Reject self./super. in static/class callable contexts and [weak self] closures; keep positive instance & SW-S3 controls
            RegCase {
                id: "V5_S5_STATIC_CLASS_SELF_SUPER_AND_POSITIVE",
                src: b"fileprivate class Base {\n    static func m() {}\n    func inst() {}\n}\nfileprivate class Sub: Base {\n    final func inst() {\n        self.inst()\n        super.inst()\n        Base.m()\n        let _ = { [weak self] in self.inst() }\n    }\n    static func sFn() {\n        func innerStatic() { self.m(); super.m() }\n        self.m()\n        super.m()\n    }\n    class func cFn() {\n        self.m()\n        super.m()\n    }\n}\n",
                exp_calls: &[
                    ("S.swift::Sub.inst#method#1ce324a33f7a0baa", "S.swift::Sub.inst#method#1ce324a33f7a0baa", EdgeProvenanceKind::SelfDirectMethodCall, 7),
                    ("S.swift::Sub.inst#method#1ce324a33f7a0baa", "S.swift::Base.inst#method#1ce324a33f7a0baa", EdgeProvenanceKind::SuperMethodDispatch, 8),
                    ("S.swift::Sub.inst#method#1ce324a33f7a0baa", "S.swift::Base.m#method#1ce324a33f7a0baa", EdgeProvenanceKind::ModuleQualifiedCall, 9),
                ],
                exp_unres: &[
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::Sub.inst#method#1ce324a33f7a0baa"), line: 10, kind: UnresolvedRefKind::Call, raw_target: "self.inst", tag: "DynamicReceiver", detail: None, candidates: None },
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::Sub.sFn__1ce324a33f7a0baa.innerStatic#function#1ce324a33f7a0baa"), line: 13, kind: UnresolvedRefKind::Call, raw_target: "self.m", tag: "DynamicReceiver", detail: None, candidates: None },
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::Sub.sFn__1ce324a33f7a0baa.innerStatic#function#1ce324a33f7a0baa"), line: 13, kind: UnresolvedRefKind::Call, raw_target: "super.m", tag: "DynamicReceiver", detail: None, candidates: None },
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::Sub.sFn#method#1ce324a33f7a0baa"), line: 14, kind: UnresolvedRefKind::Call, raw_target: "self.m", tag: "DynamicReceiver", detail: None, candidates: None },
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::Sub.sFn#method#1ce324a33f7a0baa"), line: 15, kind: UnresolvedRefKind::Call, raw_target: "super.m", tag: "DynamicReceiver", detail: None, candidates: None },
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::Sub.cFn#method#1ce324a33f7a0baa"), line: 18, kind: UnresolvedRefKind::Call, raw_target: "self.m", tag: "DynamicReceiver", detail: None, candidates: None },
                    ExpUnres { file: "S.swift", enclosing_symbol: Some("S.swift::Sub.cFn#method#1ce324a33f7a0baa"), line: 19, kind: UnresolvedRefKind::Call, raw_target: "super.m", tag: "DynamicReceiver", detail: None, candidates: None },
                ],
            },
        ];
        for rc in cases {
            let mut m = BTreeMap::new();
            m.insert("S.swift".to_string(), rc.src.to_vec());
            let sb = SwiftGraphBuilder::build_from_sources(&m);
            let call_edges: Vec<&IrEdge> = sb.graph().edges.iter().filter(|e| e.relation == RelationKind::Calls).map(AsRef::as_ref).collect();
            if call_edges.len() != rc.exp_calls.len() {
                failures.push(format!("{}: calls len {} != {}: {:?}", rc.id, call_edges.len(), rc.exp_calls.len(), call_edges));
            }
            for &(src, dst, prov, line) in rc.exp_calls {
                if !call_edges.iter().any(|e| e.src == src && e.dst == dst && e.provenance.kind == prov && e.provenance.site_line == line) {
                    failures.push(format!("{}: missing call {src} -> {dst} ({prov:?} @L{line}) in {:?}", rc.id, call_edges));
                }
            }
            check_unresolved_exact(rc.id, sb.graph(), rc.exp_unres, &mut failures);
        }
        assert!(failures.is_empty(), "SW-C V5 failures:\n{}", failures.join("\n"));
    }

    #[test]
    fn p2c2_swift_m01_to_m10_5mode_inventory_and_rollbacks() {
        use std::collections::{BTreeMap as Map, BTreeSet};
        let mut failures: Vec<String> = Vec::new();

        #[allow(clippy::too_many_arguments)]
        fn assert_persisted_snapshots_v2_equal(
            label: &str,
            snap_a: &IrCacheSnapshotV2,
            lay_a: &GraphWorktreeLayout,
            exp_gen_a: u64,
            snap_b: &IrCacheSnapshotV2,
            lay_b: &GraphWorktreeLayout,
            exp_gen_b: u64,
            exp_dirty_sig: &str,
            failures: &mut Vec<String>,
        ) {
            let ma = &snap_a.meta;
            let mb = &snap_b.meta;
            if ma.legacy.updated_at_unix == 0 || mb.legacy.updated_at_unix == 0 {
                failures.push(format!("{label}: updated_at_unix must be > 0"));
            }
            if ma.legacy.worktree_id != lay_a.worktree_id || mb.legacy.worktree_id != lay_b.worktree_id {
                failures.push(format!("{label}: persisted meta worktree_id mismatch vs own layout"));
            }
            if ma.legacy.last_generation_id != exp_gen_a || mb.legacy.last_generation_id != exp_gen_b {
                failures.push(format!("{label}: generation_id mismatch ({} vs {exp_gen_a}, {} vs {exp_gen_b})", ma.legacy.last_generation_id, mb.legacy.last_generation_id));
            }
            if ma.legacy.builder_semantics_ver != mb.legacy.builder_semantics_ver
                || ma.legacy.ir_codec_version != mb.legacy.ir_codec_version
                || ma.legacy.normalizer_ver != mb.legacy.normalizer_ver
                || ma.legacy.py_grammar_epoch != mb.legacy.py_grammar_epoch
                || ma.legacy.ts_grammar_epoch != mb.legacy.ts_grammar_epoch
                || ma.legacy.js_grammar_epoch != mb.legacy.js_grammar_epoch
                || ma.legacy.rs_grammar_epoch != mb.legacy.rs_grammar_epoch
                || ma.legacy.enabled_langs_mask != mb.legacy.enabled_langs_mask
                || ma.legacy.resolution_profile_id != mb.legacy.resolution_profile_id
                || ma.legacy.last_dirty_sig_hex != mb.legacy.last_dirty_sig_hex
                || ma.legacy.last_dirty_sig_hex != exp_dirty_sig
                || ma.legacy.community_state_blake3 != mb.legacy.community_state_blake3
                || ma.legacy.community_state_blob != mb.legacy.community_state_blob
            {
                failures.push(format!("{label}: cache_meta non-volatile fields mismatch"));
            }
            if ma.grammar_epochs != mb.grammar_epochs || ma.grammar_epochs_json != mb.grammar_epochs_json {
                failures.push(format!("{label}: grammar_epochs mismatch"));
            }
            let exp_ge_a = priornoesis_storage::compute_grammar_epochs_blake3(&lay_a.worktree_id, &ma.grammar_epochs_json);
            let exp_ge_b = priornoesis_storage::compute_grammar_epochs_blake3(&lay_b.worktree_id, &mb.grammar_epochs_json);
            if ma.grammar_epochs_blake3 != exp_ge_a || mb.grammar_epochs_blake3 != exp_ge_b {
                failures.push(format!("{label}: grammar_epochs_blake3 mismatch"));
            }
            if snap_a.manifests != snap_b.manifests {
                failures.push(format!("{label}: cached_manifests mismatch"));
            }
            if snap_a.file_deps != snap_b.file_deps {
                failures.push(format!("{label}: file_deps mismatch"));
            }
            if snap_a.unresolved_waiters != snap_b.unresolved_waiters {
                failures.push(format!("{label}: unresolved_waiters mismatch"));
            }
            let map_a: Map<&str, &priornoesis_storage::CachedFileRow> = snap_a.files.iter().map(|r| (r.rel_path.as_str(), r)).collect();
            let map_b: Map<&str, &priornoesis_storage::CachedFileRow> = snap_b.files.iter().map(|r| (r.rel_path.as_str(), r)).collect();
            let keys_a: BTreeSet<&str> = map_a.keys().copied().collect();
            let keys_b: BTreeSet<&str> = map_b.keys().copied().collect();
            if keys_a != keys_b {
                failures.push(format!("{label}: cached_files key set {keys_a:?} != {keys_b:?}"));
                return;
            }
            for k in keys_a {
                let fa = map_a[k];
                let fb = map_b[k];
                if fa.updated_at_unix == 0 || fb.updated_at_unix == 0 {
                    failures.push(format!("{label}/{k}: cached_files updated_at_unix must be > 0"));
                }
                if fa.rel_path != fb.rel_path
                    || fa.partition != fb.partition
                    || fa.content_blake3 != fb.content_blake3
                    || fa.body_fp != fb.body_fp
                    || fa.file_resolution_fp != fb.file_resolution_fp
                    || fa.resolution_fp != fb.resolution_fp
                    || fa.resolution_completeness != fb.resolution_completeness
                    || fa.parse_status != fb.parse_status
                    || fa.parse_error_count != fb.parse_error_count
                    || fa.has_wildcard_import != fb.has_wildcard_import
                    || fa.parsed_payload_blake3 != fb.parsed_payload_blake3
                    || fa.parsed_payload != fb.parsed_payload
                    || fa.resolved_payload_blake3 != fb.resolved_payload_blake3
                    || fa.resolved_payload != fb.resolved_payload
                {
                    failures.push(format!("{label}/{k}: cached_files non-timestamp row mismatch"));
                }
            }
        }

        #[allow(clippy::too_many_arguments)]
        fn run_5mode_transition(
            mid: &str,
            pre_files: &BTreeMap<String, Vec<u8>>,
            post_files: &BTreeMap<String, Vec<u8>>,
            upd_delta: &BTreeMap<String, Vec<u8>>,
            del_delta: &BTreeSet<String>,
            exp_pre_sig: &str,
            exp_post_sig: &str,
            exp_parsed_cnt: u64,
            exp_reresolved: &[&str],
            exp_reused: &[&str],
            exp_fast_delta: FastDeltaOutcome,
            exp_full_merge: FullMergeOutcome,
            exp_body_fp_changed: &[&str],
            exp_ast_v2_fp_changed: &[&str],
            exp_res_fp_changed: &[&str],
            exp_file_res_fp_changed: &[&str],
            exp_added_files: &[&str],
            exp_removed_files: &[&str],
            exp_pre_syms: &[ExpSym],
            exp_pre_edges: &[ExpEdge],
            exp_pre_unres: &[ExpUnres],
            exp_post_syms: &[ExpSym],
            exp_post_edges: &[ExpEdge],
            exp_post_unres: &[ExpUnres],
            failures: &mut Vec<String>,
        ) {
            let pre_sig = sw_dirty_sig_for_sources(pre_files, &SwiftPhysicalInventory::default(), LANG_MASK_SWIFT);
            if pre_sig != exp_pre_sig { failures.push(format!("{mid}: pre dirty_sig {pre_sig} != {exp_pre_sig}")); }
            let post_sig = sw_dirty_sig_for_sources(post_files, &SwiftPhysicalInventory::default(), LANG_MASK_SWIFT);
            if post_sig != exp_post_sig { failures.push(format!("{mid}: post dirty_sig {post_sig} != {exp_post_sig}")); }
            // Mode 1: Independent cold pre-state semantics + exact signature verification
            let pre_syms_map = collect_swift_symbols(pre_files);
            let mut ws_live = WorkspaceGraphBuilder::build_full_from_map_with_swift_inventory_for_test(pre_files, &BTreeMap::new(), &SwiftPhysicalInventory::default()).unwrap();
            let pre_graph_ref = ws_live.graph().clone();
            check_symbols(&format!("{mid}/Pre"), &pre_graph_ref, &pre_syms_map, exp_pre_syms, false, failures);
            check_edges(&format!("{mid}/Pre"), &pre_graph_ref, exp_pre_edges, failures);
            check_unresolved_exact(&format!("{mid}/Pre"), &pre_graph_ref, exp_pre_unres, failures);
            // Mode 2: Live apply_changes
            reset_swift_thread_parse_stats();
            let rep_live = ws_live.apply_changes_with_swift_inventory_for_test(upd_delta, del_delta, &BTreeMap::new(), &BTreeSet::new(), Some(&SwiftPhysicalInventory::default())).unwrap();
            let pcalls_live = swift_thread_parse_stats().file_parse_calls;
            if pcalls_live != exp_parsed_cnt || rep_live.parsed_file_count != exp_parsed_cnt {
                failures.push(format!("{mid}/Mode2: parse_calls={pcalls_live}, rep.parsed={} != {exp_parsed_cnt}", rep_live.parsed_file_count));
            }
            let act_re: Vec<&str> = rep_live.reresolved_files.iter().map(String::as_str).collect();
            if act_re != exp_reresolved { failures.push(format!("{mid}/Mode2: reresolved {act_re:?} != {exp_reresolved:?}")); }
            let act_ru: Vec<&str> = rep_live.unchanged_reused_files.iter().map(String::as_str).collect();
            if act_ru != exp_reused { failures.push(format!("{mid}/Mode2: reused {act_ru:?} != {exp_reused:?}")); }
            if ws_live.last_apply_fast_delta_outcome_for_test() != exp_fast_delta {
                failures.push(format!("{mid}/Mode2: fast_delta {:?} != {exp_fast_delta:?}", ws_live.last_apply_fast_delta_outcome_for_test()));
            }
            if ws_live.last_apply_full_merge_outcome_for_test() != exp_full_merge {
                failures.push(format!("{mid}/Mode2: full_merge {:?} != {exp_full_merge:?}", ws_live.last_apply_full_merge_outcome_for_test()));
            }
            if !ws_live.graph().dependencies.forward_deps.is_empty() || !ws_live.graph().dependencies.unresolved_module_waiters.is_empty() {
                failures.push(format!("{mid}/Mode2: non-empty forward_deps/waiters"));
            }
            // Mode 3: SQLite persist & hydrate of pre-state (plus fingerprint row inspection)
            let tmp = TempDir::new().unwrap();
            let ws_dir = tmp.path().join("ws_dir");
            let graphs_dir = tmp.path().join("graphs");
            fs::create_dir_all(&ws_dir).unwrap();
            for (rel, b) in post_files {
                let p = ws_dir.join(rel);
                if let Some(par) = p.parent() { fs::create_dir_all(par).unwrap(); }
                fs::write(p, b).unwrap();
            }
            let layout = GraphPublisher::layout_for_worktree(&ws_dir, &graphs_dir).unwrap();
            let compat = IrCacheCompatKey::current_default_for_layout(&layout);
            let ws_cold_pre = WorkspaceGraphBuilder::build_full_from_map_with_swift_inventory_for_test(pre_files, &BTreeMap::new(), &SwiftPhysicalInventory::default()).unwrap();
            assert_eq!(IrCache::persist_workspace_snapshot_for_test(&layout, &compat, &ws_cold_pre, 1, &pre_sig, IrCacheLimits::default()).unwrap(), CacheWriteStatus::Written);
            let pre_db_rows: BTreeMap<String, (String, String, String)> = {
                let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
                let guard = lock.acquire().unwrap();
                let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard).unwrap().unwrap();
                db.load_snapshot_v2().unwrap().unwrap().files.into_iter().map(|r| (r.rel_path, (r.body_fp, r.file_resolution_fp, r.resolution_fp))).collect()
            };
            reset_swift_thread_parse_stats();
            let (hyd_opt, hyd_out, hyd_resets) = IrCache::load_and_hydrate_workspace_for_test(&layout, &compat, IrCacheLimits::default()).unwrap();
            if hyd_out != CacheLoadOutcome::Hit || hyd_resets != 0 || swift_thread_parse_stats().file_parse_calls != 0 {
                failures.push(format!("{mid}/Mode3: expected Hit/0/0, got {hyd_out:?}/{hyd_resets}/{}", swift_thread_parse_stats().file_parse_calls));
            }
            // Mode 4: Hydrated apply_changes + exact reresolved/reused + outcome proof
            let mut ws_hyd = hyd_opt.unwrap();
            if ws_hyd.graph() != ws_cold_pre.graph() {
                failures.push(format!("{mid}/Mode3: hydrated graph != cold pre"));
            }
            reset_swift_thread_parse_stats();
            let rep_hyd = ws_hyd.apply_changes_with_swift_inventory_for_test(upd_delta, del_delta, &BTreeMap::new(), &BTreeSet::new(), Some(&SwiftPhysicalInventory::default())).unwrap();
            if rep_hyd.parsed_file_count != exp_parsed_cnt || swift_thread_parse_stats().file_parse_calls != exp_parsed_cnt {
                failures.push(format!("{mid}/Mode4: hydrated parse mismatch"));
            }
            let act_hyd_re: Vec<&str> = rep_hyd.reresolved_files.iter().map(String::as_str).collect();
            if act_hyd_re != exp_reresolved { failures.push(format!("{mid}/Mode4: reresolved {act_hyd_re:?} != {exp_reresolved:?}")); }
            let act_hyd_ru: Vec<&str> = rep_hyd.unchanged_reused_files.iter().map(String::as_str).collect();
            if act_hyd_ru != exp_reused { failures.push(format!("{mid}/Mode4: reused {act_hyd_ru:?} != {exp_reused:?}")); }
            if ws_hyd.last_apply_fast_delta_outcome_for_test() != exp_fast_delta {
                failures.push(format!("{mid}/Mode4: fast_delta {:?} != {exp_fast_delta:?}", ws_hyd.last_apply_fast_delta_outcome_for_test()));
            }
            if ws_hyd.last_apply_full_merge_outcome_for_test() != exp_full_merge {
                failures.push(format!("{mid}/Mode4: full_merge {:?} != {exp_full_merge:?}", ws_hyd.last_apply_full_merge_outcome_for_test()));
            }
            if !ws_hyd.graph().dependencies.forward_deps.is_empty() || !ws_hyd.graph().dependencies.unresolved_module_waiters.is_empty() {
                failures.push(format!("{mid}/Mode4: non-empty forward_deps/waiters"));
            }
            // Mode 5: Fresh cold post + dir equality + exact post symbols/edges/unresolved + V2 SQLite persist/compare/rehydrate
            let post_syms_map = collect_swift_symbols(post_files);
            let ws_cold_post = WorkspaceGraphBuilder::build_full_from_map_with_swift_inventory_for_test(post_files, &BTreeMap::new(), &SwiftPhysicalInventory::default()).unwrap();
            let ws_dir_post = WorkspaceGraphBuilder::build_full_from_dir(&ws_dir).unwrap();
            if ws_live.graph() != ws_cold_post.graph() || ws_hyd.graph() != ws_cold_post.graph() || ws_dir_post.graph() != ws_cold_post.graph() {
                failures.push(format!("{mid}/Mode5: live/hyd/cold/dir graph mismatch"));
            }
            if let (Some(sw_live), Some(sw_hyd), Some(sw_cold)) = (ws_live.swift_partition_graph_for_test(), ws_hyd.swift_partition_graph_for_test(), ws_cold_post.swift_partition_graph_for_test()) {
                if sw_live != sw_cold || sw_hyd != sw_cold { failures.push(format!("{mid}/Mode5: live/hyd swift partition != cold")); }
            } else if !post_files.is_empty() {
                failures.push(format!("{mid}/Mode5: missing swift partition"));
            }
            check_symbols(&format!("{mid}/Post"), ws_cold_post.graph(), &post_syms_map, exp_post_syms, false, failures);
            check_edges(&format!("{mid}/Post"), ws_cold_post.graph(), exp_post_edges, failures);
            check_unresolved_exact(&format!("{mid}/Post"), ws_cold_post.graph(), exp_post_unres, failures);

            // V2: Persist Mode 2 live, Mode 4 hydrated, and Mode 5 cold post into SEPARATE SQLite layouts for SAME ws_dir
            let gr_m2 = tmp.path().join("graphs_m2");
            let gr_m4 = tmp.path().join("graphs_m4");
            let gr_post = tmp.path().join("graphs_post");
            let lay_m2 = GraphPublisher::layout_for_worktree(&ws_dir, &gr_m2).unwrap();
            let lay_m4 = GraphPublisher::layout_for_worktree(&ws_dir, &gr_m4).unwrap();
            let lay_post = GraphPublisher::layout_for_worktree(&ws_dir, &gr_post).unwrap();
            let compat_m2 = IrCacheCompatKey::current_default_for_layout(&lay_m2);
            let compat_m4 = IrCacheCompatKey::current_default_for_layout(&lay_m4);
            let compat_post = IrCacheCompatKey::current_default_for_layout(&lay_post);
            assert_eq!(IrCache::persist_workspace_snapshot_for_test(&lay_m2, &compat_m2, &ws_live, 2, &post_sig, IrCacheLimits::default()).unwrap(), CacheWriteStatus::Written);
            assert_eq!(IrCache::persist_workspace_snapshot_for_test(&lay_m4, &compat_m4, &ws_hyd, 2, &post_sig, IrCacheLimits::default()).unwrap(), CacheWriteStatus::Written);
            assert_eq!(IrCache::persist_workspace_snapshot_for_test(&lay_post, &compat_post, &ws_cold_post, 1, &post_sig, IrCacheLimits::default()).unwrap(), CacheWriteStatus::Written);
            let load_snap_v2 = |lay: &GraphWorktreeLayout| {
                let mut lock = WorktreeCacheBuildLock::open(lay).unwrap();
                let guard = lock.acquire().unwrap();
                let db = IrCacheDb::open_existing(lay, IrCacheLimits::default(), &guard).unwrap().unwrap();
                db.load_snapshot_v2().unwrap().unwrap()
            };
            let snap_m2 = load_snap_v2(&lay_m2);
            let snap_m4 = load_snap_v2(&lay_m4);
            let snap_m5 = load_snap_v2(&lay_post);
            assert_persisted_snapshots_v2_equal(&format!("{mid}/V2(Mode2 vs Mode5)"), &snap_m2, &lay_m2, 2, &snap_m5, &lay_post, 1, &post_sig, failures);
            assert_persisted_snapshots_v2_equal(&format!("{mid}/V2(Mode4 vs Mode5)"), &snap_m4, &lay_m4, 2, &snap_m5, &lay_post, 1, &post_sig, failures);

            // V2: Rehydrate persisted Mode 2 and Mode 4 against post ws_dir -> Hit / 0 resets / 0 source parses / exact GraphIR & inventory
            for (re_lbl, re_lay, re_compat) in [("RehydMode2", &lay_m2, &compat_m2), ("RehydMode4", &lay_m4, &compat_m4)] {
                reset_swift_thread_parse_stats();
                let (ropt, rout, rresets) = IrCache::load_and_hydrate_workspace_for_test(re_lay, re_compat, IrCacheLimits::default()).unwrap();
                if rout != CacheLoadOutcome::Hit || rresets != 0 || swift_thread_parse_stats().file_parse_calls != 0 {
                    failures.push(format!("{mid}/{re_lbl}: expected Hit/0/0, got {rout:?}/{rresets}/{}", swift_thread_parse_stats().file_parse_calls));
                } else {
                    let rhyd = ropt.unwrap();
                    if rhyd.graph() != ws_cold_post.graph()
                        || rhyd.swift_inventory_state_for_test() != ws_cold_post.swift_inventory_state_for_test()
                        || rhyd.swift_partition_graph_for_test() != ws_cold_post.swift_partition_graph_for_test()
                    {
                        failures.push(format!("{mid}/{re_lbl}: rehydrated GraphIR/inventory/partition != Mode 5 cold"));
                    }
                }
            }

            // V2: Explicit added/removed file sets & ast_v2_fp + DB fingerprint delta checks (never skip missing keys silently)
            let post_db_rows: BTreeMap<String, (String, String, String)> = snap_m5.files.iter().map(|r| (r.rel_path.clone(), (r.body_fp.clone(), r.file_resolution_fp.clone(), r.resolution_fp.clone()))).collect();
            let pre_key_set: BTreeSet<&str> = pre_db_rows.keys().map(String::as_str).collect();
            let post_key_set: BTreeSet<&str> = post_db_rows.keys().map(String::as_str).collect();
            let act_added: BTreeSet<&str> = post_key_set.difference(&pre_key_set).copied().collect();
            let exp_added_set: BTreeSet<&str> = exp_added_files.iter().copied().collect();
            if act_added != exp_added_set {
                failures.push(format!("{mid}/Files: added {act_added:?} != {exp_added_set:?}"));
            }
            let act_removed: BTreeSet<&str> = pre_key_set.difference(&post_key_set).copied().collect();
            let exp_removed_set: BTreeSet<&str> = exp_removed_files.iter().copied().collect();
            if act_removed != exp_removed_set {
                failures.push(format!("{mid}/Files: removed {act_removed:?} != {exp_removed_set:?}"));
            }
            let common_keys: BTreeSet<&str> = pre_key_set.intersection(&post_key_set).copied().collect();
            let exp_all_fps: BTreeSet<&str> = exp_body_fp_changed.iter().chain(exp_ast_v2_fp_changed.iter()).chain(exp_res_fp_changed.iter()).chain(exp_file_res_fp_changed.iter()).copied().collect();
            for k in &exp_all_fps {
                if !common_keys.contains(k) {
                    failures.push(format!("{mid}/FP: expected changed key {k} missing from common pre/post file set {common_keys:?}"));
                }
            }
            for rel in common_keys {
                let (b_pre, fr_pre, r_pre) = &pre_db_rows[rel];
                let (b_post, fr_post, r_post) = &post_db_rows[rel];
                let exp_b = exp_body_fp_changed.contains(&rel);
                let exp_fr = exp_file_res_fp_changed.contains(&rel);
                let exp_r = exp_res_fp_changed.contains(&rel);
                let exp_ast = exp_ast_v2_fp_changed.contains(&rel);
                if (b_pre != b_post) != exp_b {
                    failures.push(format!("{mid}/FP: body_fp changed={} != {exp_b} on {rel}", b_pre != b_post));
                }
                if (fr_pre != fr_post) != exp_fr {
                    failures.push(format!("{mid}/FP: file_resolution_fp changed={} != {exp_fr} on {rel}", fr_pre != fr_post));
                }
                if (r_pre != r_post) != exp_r {
                    failures.push(format!("{mid}/FP: resolution_fp changed={} != {exp_r} on {rel}", r_pre != r_post));
                }
                let pre_mod_key = format!("{rel}::<module>#module");
                let pre_ast_fp = pre_graph_ref.nodes.get(&pre_mod_key).and_then(|n| n.ast_v2_fp.as_deref());
                let post_ast_fp = ws_cold_post.graph().nodes.get(&pre_mod_key).and_then(|n| n.ast_v2_fp.as_deref());
                if pre_ast_fp.is_none() || post_ast_fp.is_none() || (pre_ast_fp != post_ast_fp) != exp_ast {
                    failures.push(format!("{mid}/FP: ast_v2_fp changed={:?} (pre={pre_ast_fp:?}, post={post_ast_fp:?}) != {exp_ast} on {rel}", pre_ast_fp != post_ast_fp));
                }
            }
            if ws_live.swift_inventory_state_for_test() != (&SwiftPhysicalInventory::default(), true, !post_files.is_empty()) {
                failures.push(format!("{mid}: live inventory state mismatch"));
            }
            if ws_hyd.swift_inventory_state_for_test() != (&SwiftPhysicalInventory::default(), true, !post_files.is_empty()) {
                failures.push(format!("{mid}: hyd inventory state mismatch"));
            }
        }

        // SW-M01
        {
            let mut pre_f = BTreeMap::new();
            pre_f.insert("S1.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 114, 117, 110, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 10, 32, 32, 32, 32, 114, 101, 116, 117, 114, 110, 32, 105, 110, 99, 40, 120, 58, 32, 52, 49, 41, 10, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 105, 110, 99, 40, 120, 58, 32, 73, 110, 116, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 10, 32, 32, 32, 32, 114, 101, 116, 117, 114, 110, 32, 120, 10, 125, 10]);
            let mut post_f = BTreeMap::new();
            post_f.insert("S1.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 114, 117, 110, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 10, 32, 32, 32, 32, 114, 101, 116, 117, 114, 110, 32, 105, 110, 99, 40, 120, 58, 32, 52, 50, 41, 10, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 105, 110, 99, 40, 120, 58, 32, 73, 110, 116, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 10, 32, 32, 32, 32, 114, 101, 116, 117, 114, 110, 32, 120, 10, 125, 10]);
            let mut upd = BTreeMap::new();
            upd.insert("S1.swift".to_string(), post_f.get("S1.swift").unwrap().clone());
            let pre_syms = vec![
                ExpSym { canonical_key: "S1.swift::<module>#module", rel_path: "S1.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "S1.swift::run#function#97ab45e4164f4107", rel_path: "S1.swift", container: None, name: "run", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "S1.swift::inc#function#0ce84c48831de5a2", rel_path: "S1.swift", container: None, name: "inc", kind: "function", full_sig: Some("func||(x:Int)||Int|"), sig_hash: Some("0ce84c48831de5a2"), is_module: false, is_ordinal: false },
            ];
            let pre_edges = vec![
            ];
            let pre_unres: &[ExpUnres] = &[
                ExpUnres { file: "S1.swift", enclosing_symbol: Some("S1.swift::run#function#97ab45e4164f4107"), line: 2, kind: UnresolvedRefKind::Call, raw_target: "inc", tag: "UnboundName", detail: None, candidates: None },
            ];
            let post_syms = vec![
                ExpSym { canonical_key: "S1.swift::<module>#module", rel_path: "S1.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "S1.swift::run#function#97ab45e4164f4107", rel_path: "S1.swift", container: None, name: "run", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "S1.swift::inc#function#0ce84c48831de5a2", rel_path: "S1.swift", container: None, name: "inc", kind: "function", full_sig: Some("func||(x:Int)||Int|"), sig_hash: Some("0ce84c48831de5a2"), is_module: false, is_ordinal: false },
            ];
            let post_edges = vec![
            ];
            let post_unres: &[ExpUnres] = &[
                ExpUnres { file: "S1.swift", enclosing_symbol: Some("S1.swift::run#function#97ab45e4164f4107"), line: 2, kind: UnresolvedRefKind::Call, raw_target: "inc", tag: "UnboundName", detail: None, candidates: None },
            ];
            run_5mode_transition("SW-M01", &pre_f, &post_f, &upd, &BTreeSet::new(), "669ba12e2a86e14cc648428e4997ea53", "19231091c0cf9ca34bf07b985e6d9f6b", 1, &["S1.swift"], &[], FastDeltaOutcome::Committed, FullMergeOutcome::NotExecuted, &["S1.swift"], &["S1.swift"], &[], &[], &[], &[], &pre_syms, &pre_edges, pre_unres, &post_syms, &post_edges, post_unres, &mut failures);
        }
        // SW-M02
        {
            let mut pre_f = BTreeMap::new();
            pre_f.insert("S1.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 114, 117, 110, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 10, 32, 32, 32, 32, 114, 101, 116, 117, 114, 110, 32, 105, 110, 99, 40, 120, 58, 32, 52, 49, 41, 10, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 105, 110, 99, 40, 120, 58, 32, 73, 110, 116, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 10, 32, 32, 32, 32, 114, 101, 116, 117, 114, 110, 32, 120, 10, 125, 10]);
            let mut post_f = BTreeMap::new();
            post_f.insert("S1.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 114, 117, 110, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 10, 32, 32, 32, 32, 114, 101, 116, 117, 114, 110, 32, 105, 110, 99, 40, 120, 58, 32, 52, 49, 41, 10, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 105, 110, 99, 40, 121, 58, 32, 73, 110, 116, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 10, 32, 32, 32, 32, 114, 101, 116, 117, 114, 110, 32, 121, 10, 125, 10]);
            let mut upd = BTreeMap::new();
            upd.insert("S1.swift".to_string(), post_f.get("S1.swift").unwrap().clone());
            let pre_syms = vec![
                ExpSym { canonical_key: "S1.swift::<module>#module", rel_path: "S1.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "S1.swift::run#function#97ab45e4164f4107", rel_path: "S1.swift", container: None, name: "run", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "S1.swift::inc#function#0ce84c48831de5a2", rel_path: "S1.swift", container: None, name: "inc", kind: "function", full_sig: Some("func||(x:Int)||Int|"), sig_hash: Some("0ce84c48831de5a2"), is_module: false, is_ordinal: false },
            ];
            let pre_edges = vec![
            ];
            let pre_unres: &[ExpUnres] = &[
                ExpUnres { file: "S1.swift", enclosing_symbol: Some("S1.swift::run#function#97ab45e4164f4107"), line: 2, kind: UnresolvedRefKind::Call, raw_target: "inc", tag: "UnboundName", detail: None, candidates: None },
            ];
            let post_syms = vec![
                ExpSym { canonical_key: "S1.swift::<module>#module", rel_path: "S1.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "S1.swift::run#function#97ab45e4164f4107", rel_path: "S1.swift", container: None, name: "run", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "S1.swift::inc#function#14479275d47147fa", rel_path: "S1.swift", container: None, name: "inc", kind: "function", full_sig: Some("func||(y:Int)||Int|"), sig_hash: Some("14479275d47147fa"), is_module: false, is_ordinal: false },
            ];
            let post_edges = vec![
            ];
            let post_unres: &[ExpUnres] = &[
                ExpUnres { file: "S1.swift", enclosing_symbol: Some("S1.swift::run#function#97ab45e4164f4107"), line: 2, kind: UnresolvedRefKind::Call, raw_target: "inc", tag: "UnboundName", detail: None, candidates: None },
            ];
            run_5mode_transition("SW-M02", &pre_f, &post_f, &upd, &BTreeSet::new(), "669ba12e2a86e14cc648428e4997ea53", "5ec2daba5a570331accb0d7d4b6f70df", 1, &["S1.swift"], &[], FastDeltaOutcome::Committed, FullMergeOutcome::NotExecuted, &["S1.swift"], &["S1.swift"], &["S1.swift"], &["S1.swift"], &[], &[], &pre_syms, &pre_edges, pre_unres, &post_syms, &post_edges, post_unres, &mut failures);
        }
        // SW-M03
        {
            let mut pre_f = BTreeMap::new();
            pre_f.insert("DupExt.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 115, 116, 114, 117, 99, 116, 32, 80, 116, 32, 123, 32, 108, 101, 116, 32, 120, 58, 32, 73, 110, 116, 32, 125, 10, 101, 120, 116, 101, 110, 115, 105, 111, 110, 32, 80, 116, 32, 123, 10, 32, 32, 32, 32, 102, 117, 110, 99, 32, 102, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 49, 32, 125, 10, 32, 32, 32, 32, 118, 97, 114, 32, 116, 97, 103, 58, 32, 73, 110, 116, 32, 123, 32, 49, 32, 125, 10, 125, 10]);
            let mut post_f = BTreeMap::new();
            post_f.insert("DupExt.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 115, 116, 114, 117, 99, 116, 32, 80, 116, 32, 123, 32, 108, 101, 116, 32, 120, 58, 32, 73, 110, 116, 32, 125, 10, 101, 120, 116, 101, 110, 115, 105, 111, 110, 32, 80, 116, 32, 123, 10, 32, 32, 32, 32, 102, 117, 110, 99, 32, 102, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 49, 32, 125, 10, 32, 32, 32, 32, 118, 97, 114, 32, 116, 97, 103, 58, 32, 73, 110, 116, 32, 123, 32, 49, 32, 125, 10, 125, 10, 101, 120, 116, 101, 110, 115, 105, 111, 110, 32, 80, 116, 32, 123, 10, 32, 32, 32, 32, 102, 117, 110, 99, 32, 103, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 50, 32, 125, 10, 32, 32, 32, 32, 118, 97, 114, 32, 116, 97, 103, 58, 32, 73, 110, 116, 32, 123, 32, 50, 32, 125, 10, 125, 10]);
            let mut upd = BTreeMap::new();
            upd.insert("DupExt.swift".to_string(), post_f.get("DupExt.swift").unwrap().clone());
            let pre_syms = vec![
                ExpSym { canonical_key: "DupExt.swift::<module>#module", rel_path: "DupExt.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "DupExt.swift::Pt#struct", rel_path: "DupExt.swift", container: None, name: "Pt", kind: "struct", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "DupExt.swift::Pt.x#property", rel_path: "DupExt.swift", container: Some("Pt"), name: "x", kind: "property", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "DupExt.swift::ext_Pt#extension#b8b81178c7e88c0c", rel_path: "DupExt.swift", container: None, name: "ext_Pt", kind: "extension", full_sig: Some("extension|Pt||"), sig_hash: Some("b8b81178c7e88c0c"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "DupExt.swift::ext_Pt__b8b81178c7e88c0c.f#method#97ab45e4164f4107", rel_path: "DupExt.swift", container: Some("ext_Pt__b8b81178c7e88c0c"), name: "f", kind: "method", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "DupExt.swift::ext_Pt__b8b81178c7e88c0c.tag#property", rel_path: "DupExt.swift", container: Some("ext_Pt__b8b81178c7e88c0c"), name: "tag", kind: "property", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
            ];
            let pre_edges = vec![
            ];
            let pre_unres: &[ExpUnres] = &[
            ];
            let post_syms = vec![
                ExpSym { canonical_key: "DupExt.swift::<module>#module", rel_path: "DupExt.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "DupExt.swift::Pt#struct", rel_path: "DupExt.swift", container: None, name: "Pt", kind: "struct", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "DupExt.swift::Pt.x#property", rel_path: "DupExt.swift", container: Some("Pt"), name: "x", kind: "property", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "DupExt.swift::ext_Pt#extension#b8b81178c7e88c0c_1", rel_path: "DupExt.swift", container: None, name: "ext_Pt", kind: "extension", full_sig: Some("extension|Pt||"), sig_hash: Some("b8b81178c7e88c0c_1"), is_module: false, is_ordinal: true },
                ExpSym { canonical_key: "DupExt.swift::ext_Pt__b8b81178c7e88c0c_1.f#method#97ab45e4164f4107_e1", rel_path: "DupExt.swift", container: Some("ext_Pt__b8b81178c7e88c0c_1"), name: "f", kind: "method", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107_e1"), is_module: false, is_ordinal: true },
                ExpSym { canonical_key: "DupExt.swift::ext_Pt__b8b81178c7e88c0c_1.tag#property#38afc79af2deb0af_e1", rel_path: "DupExt.swift", container: Some("ext_Pt__b8b81178c7e88c0c_1"), name: "tag", kind: "property", full_sig: None, sig_hash: Some("38afc79af2deb0af_e1"), is_module: false, is_ordinal: true },
                ExpSym { canonical_key: "DupExt.swift::ext_Pt#extension#b8b81178c7e88c0c_2", rel_path: "DupExt.swift", container: None, name: "ext_Pt", kind: "extension", full_sig: Some("extension|Pt||"), sig_hash: Some("b8b81178c7e88c0c_2"), is_module: false, is_ordinal: true },
                ExpSym { canonical_key: "DupExt.swift::ext_Pt__b8b81178c7e88c0c_2.g#method#97ab45e4164f4107_e2", rel_path: "DupExt.swift", container: Some("ext_Pt__b8b81178c7e88c0c_2"), name: "g", kind: "method", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107_e2"), is_module: false, is_ordinal: true },
                ExpSym { canonical_key: "DupExt.swift::ext_Pt__b8b81178c7e88c0c_2.tag#property#38afc79af2deb0af_e2", rel_path: "DupExt.swift", container: Some("ext_Pt__b8b81178c7e88c0c_2"), name: "tag", kind: "property", full_sig: None, sig_hash: Some("38afc79af2deb0af_e2"), is_module: false, is_ordinal: true },
            ];
            let post_edges = vec![
            ];
            let post_unres: &[ExpUnres] = &[
            ];
            run_5mode_transition("SW-M03", &pre_f, &post_f, &upd, &BTreeSet::new(), "ffc30e7c4b74bf77fae25d99525e6e92", "d45f8c1e777cff6f0bb4cad29e704da6", 1, &["DupExt.swift"], &[], FastDeltaOutcome::Committed, FullMergeOutcome::NotExecuted, &["DupExt.swift"], &["DupExt.swift"], &["DupExt.swift"], &["DupExt.swift"], &[], &[], &pre_syms, &pre_edges, pre_unres, &post_syms, &post_edges, post_unres, &mut failures);
        }
        // SW-M04
        {
            let mut pre_f = BTreeMap::new();
            pre_f.insert("Lit.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 111, 118, 40, 120, 58, 32, 73, 110, 116, 41, 32, 123, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 116, 101, 115, 116, 76, 105, 116, 40, 41, 32, 123, 10, 32, 32, 32, 32, 111, 118, 40, 120, 58, 32, 52, 50, 41, 10, 125, 10]);
            let mut post_f = BTreeMap::new();
            post_f.insert("Lit.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 111, 118, 40, 120, 58, 32, 73, 110, 116, 41, 32, 123, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 111, 118, 40, 120, 58, 32, 68, 111, 117, 98, 108, 101, 41, 32, 123, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 116, 101, 115, 116, 76, 105, 116, 40, 41, 32, 123, 10, 32, 32, 32, 32, 111, 118, 40, 120, 58, 32, 52, 50, 41, 10, 125, 10]);
            let mut upd = BTreeMap::new();
            upd.insert("Lit.swift".to_string(), post_f.get("Lit.swift").unwrap().clone());
            let pre_syms = vec![
                ExpSym { canonical_key: "Lit.swift::<module>#module", rel_path: "Lit.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Lit.swift::ov#function#5ed6c33e9ebc20c6", rel_path: "Lit.swift", container: None, name: "ov", kind: "function", full_sig: Some("func||(x:Int)||Void|"), sig_hash: Some("5ed6c33e9ebc20c6"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Lit.swift::testLit#function#1ce324a33f7a0baa", rel_path: "Lit.swift", container: None, name: "testLit", kind: "function", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
            ];
            let pre_edges = vec![
            ];
            let pre_unres: &[ExpUnres] = &[
                ExpUnres { file: "Lit.swift", enclosing_symbol: Some("Lit.swift::testLit#function#1ce324a33f7a0baa"), line: 3, kind: UnresolvedRefKind::Call, raw_target: "ov", tag: "UnboundName", detail: None, candidates: None },
            ];
            let post_syms = vec![
                ExpSym { canonical_key: "Lit.swift::<module>#module", rel_path: "Lit.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Lit.swift::ov#function#5ed6c33e9ebc20c6", rel_path: "Lit.swift", container: None, name: "ov", kind: "function", full_sig: Some("func||(x:Int)||Void|"), sig_hash: Some("5ed6c33e9ebc20c6"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Lit.swift::ov#function#3ada3d22517ff2cb", rel_path: "Lit.swift", container: None, name: "ov", kind: "function", full_sig: Some("func||(x:Double)||Void|"), sig_hash: Some("3ada3d22517ff2cb"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Lit.swift::testLit#function#1ce324a33f7a0baa", rel_path: "Lit.swift", container: None, name: "testLit", kind: "function", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
            ];
            let post_edges = vec![
            ];
            let post_unres: &[ExpUnres] = &[
                ExpUnres { file: "Lit.swift", enclosing_symbol: Some("Lit.swift::testLit#function#1ce324a33f7a0baa"), line: 4, kind: UnresolvedRefKind::Call, raw_target: "ov", tag: "AmbiguousTarget", detail: None, candidates: Some(&["Lit.swift::ov#function#3ada3d22517ff2cb", "Lit.swift::ov#function#5ed6c33e9ebc20c6"]) },
            ];
            run_5mode_transition("SW-M04", &pre_f, &post_f, &upd, &BTreeSet::new(), "f9678f6a5c12710433bcd77d73234053", "b98a36e71e033b11956f4284765b8821", 1, &["Lit.swift"], &[], FastDeltaOutcome::Committed, FullMergeOutcome::NotExecuted, &["Lit.swift"], &["Lit.swift"], &["Lit.swift"], &["Lit.swift"], &[], &[], &pre_syms, &pre_edges, pre_unres, &post_syms, &post_edges, post_unres, &mut failures);
        }
        // SW-M06
        {
            let mut pre_f = BTreeMap::new();
            pre_f.insert("Cfg.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 104, 105, 100, 100, 101, 110, 85, 110, 99, 108, 111, 115, 101, 100, 40, 41, 32, 123, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 99, 97, 108, 108, 72, 105, 100, 100, 101, 110, 40, 41, 32, 123, 10, 32, 32, 32, 32, 104, 105, 100, 100, 101, 110, 85, 110, 99, 108, 111, 115, 101, 100, 40, 41, 10, 125, 10]);
            let mut post_f = BTreeMap::new();
            post_f.insert("Cfg.swift".to_string(), vec![35u8, 105, 102, 32, 77, 73, 83, 83, 73, 78, 71, 95, 69, 78, 68, 73, 70, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 104, 105, 100, 100, 101, 110, 85, 110, 99, 108, 111, 115, 101, 100, 40, 41, 32, 123, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 99, 97, 108, 108, 72, 105, 100, 100, 101, 110, 40, 41, 32, 123, 10, 32, 32, 32, 32, 104, 105, 100, 100, 101, 110, 85, 110, 99, 108, 111, 115, 101, 100, 40, 41, 10, 125, 10]);
            let mut upd = BTreeMap::new();
            upd.insert("Cfg.swift".to_string(), post_f.get("Cfg.swift").unwrap().clone());
            let pre_syms = vec![
                ExpSym { canonical_key: "Cfg.swift::<module>#module", rel_path: "Cfg.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Cfg.swift::hiddenUnclosed#function#1ce324a33f7a0baa", rel_path: "Cfg.swift", container: None, name: "hiddenUnclosed", kind: "function", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Cfg.swift::callHidden#function#1ce324a33f7a0baa", rel_path: "Cfg.swift", container: None, name: "callHidden", kind: "function", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
            ];
            let pre_edges = vec![
                ExpEdge { src: "Cfg.swift::callHidden#function#1ce324a33f7a0baa", dst: "Cfg.swift::hiddenUnclosed#function#1ce324a33f7a0baa", relation: RelationKind::Calls, confidence: Confidence::Extracted, provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "Cfg.swift", site_line: 3 },
            ];
            let pre_unres: &[ExpUnres] = &[
            ];
            let post_syms = vec![
                ExpSym { canonical_key: "Cfg.swift::<module>#module", rel_path: "Cfg.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Cfg.swift::hiddenUnclosed#function#1ce324a33f7a0baa", rel_path: "Cfg.swift", container: None, name: "hiddenUnclosed", kind: "function", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Cfg.swift::callHidden#function#1ce324a33f7a0baa", rel_path: "Cfg.swift", container: None, name: "callHidden", kind: "function", full_sig: Some("func||()||Void|"), sig_hash: Some("1ce324a33f7a0baa"), is_module: false, is_ordinal: false },
            ];
            let post_edges = vec![
            ];
            let post_unres: &[ExpUnres] = &[
                ExpUnres { file: "Cfg.swift", enclosing_symbol: Some("Cfg.swift::callHidden#function#1ce324a33f7a0baa"), line: 4, kind: UnresolvedRefKind::Call, raw_target: "hiddenUnclosed", tag: "MacroOrCfgUnsupported", detail: None, candidates: None },
            ];
            run_5mode_transition("SW-M06", &pre_f, &post_f, &upd, &BTreeSet::new(), "d1a336d11f88cdfa7ad74c6f7c1cf7d1", "dc8463907ee505d6ebedbe8efd6bb689", 1, &["Cfg.swift"], &[], FastDeltaOutcome::Committed, FullMergeOutcome::NotExecuted, &["Cfg.swift"], &["Cfg.swift"], &["Cfg.swift"], &["Cfg.swift"], &[], &[], &pre_syms, &pre_edges, pre_unres, &post_syms, &post_edges, post_unres, &mut failures);
        }
        // SW-M08
        {
            let mut pre_f = BTreeMap::new();
            pre_f.insert("Prov.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 97, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 49, 32, 125, 10]);
            pre_f.insert("Cons.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 98, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 50, 32, 125, 10]);
            let mut post_f = BTreeMap::new();
            post_f.insert("Prov.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 97, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 49, 48, 32, 125, 10]);
            post_f.insert("Cons.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 98, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 50, 32, 125, 10]);
            let mut upd = BTreeMap::new();
            upd.insert("Prov.swift".to_string(), post_f.get("Prov.swift").unwrap().clone());
            let pre_syms = vec![
                ExpSym { canonical_key: "Prov.swift::<module>#module", rel_path: "Prov.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Prov.swift::a#function#97ab45e4164f4107", rel_path: "Prov.swift", container: None, name: "a", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Cons.swift::<module>#module", rel_path: "Cons.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Cons.swift::b#function#97ab45e4164f4107", rel_path: "Cons.swift", container: None, name: "b", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
            ];
            let pre_edges = vec![
            ];
            let pre_unres: &[ExpUnres] = &[
            ];
            let post_syms = vec![
                ExpSym { canonical_key: "Prov.swift::<module>#module", rel_path: "Prov.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Prov.swift::a#function#97ab45e4164f4107", rel_path: "Prov.swift", container: None, name: "a", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Cons.swift::<module>#module", rel_path: "Cons.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Cons.swift::b#function#97ab45e4164f4107", rel_path: "Cons.swift", container: None, name: "b", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
            ];
            let post_edges = vec![
            ];
            let post_unres: &[ExpUnres] = &[
            ];
            run_5mode_transition("SW-M08", &pre_f, &post_f, &upd, &BTreeSet::new(), "9a9f7523c6fd3b30bbe4c01e50707bd8", "a89896b3d339933ec0eefd9a2e61887e", 1, &["Prov.swift"], &["Cons.swift"], FastDeltaOutcome::Committed, FullMergeOutcome::NotExecuted, &["Prov.swift"], &["Prov.swift"], &[], &[], &[], &[], &pre_syms, &pre_edges, pre_unres, &post_syms, &post_edges, post_unres, &mut failures);
        }
        // SW-M09
        {
            let mut pre_f = BTreeMap::new();
            pre_f.insert("Mod01.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 49, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 32, 125, 10]);
            pre_f.insert("Mod02.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 50, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 50, 32, 125, 10]);
            pre_f.insert("Mod03.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 51, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 51, 32, 125, 10]);
            pre_f.insert("Mod04.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 52, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 52, 32, 125, 10]);
            pre_f.insert("Mod05.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 53, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 53, 32, 125, 10]);
            pre_f.insert("Mod06.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 54, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 54, 32, 125, 10]);
            pre_f.insert("Mod07.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 55, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 55, 32, 125, 10]);
            pre_f.insert("Mod08.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 56, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 56, 32, 125, 10]);
            pre_f.insert("Mod09.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 57, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 57, 32, 125, 10]);
            pre_f.insert("Mod10.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 48, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 48, 32, 125, 10]);
            pre_f.insert("Mod11.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 49, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 49, 32, 125, 10]);
            pre_f.insert("Mod12.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 50, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 50, 32, 125, 10]);
            pre_f.insert("Mod13.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 51, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 51, 32, 125, 10]);
            pre_f.insert("Mod14.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 52, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 52, 32, 125, 10]);
            pre_f.insert("Mod15.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 53, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 53, 32, 125, 10]);
            pre_f.insert("Mod16.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 54, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 54, 32, 125, 10]);
            pre_f.insert("Mod17.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 55, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 55, 32, 125, 10]);
            pre_f.insert("Mod18.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 56, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 56, 32, 125, 10]);
            pre_f.insert("Mod19.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 57, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 57, 32, 125, 10]);
            pre_f.insert("Mod20.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 48, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 50, 48, 32, 125, 10]);
            pre_f.insert("Mod21.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 49, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 50, 49, 32, 125, 10]);
            pre_f.insert("Mod22.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 50, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 50, 50, 32, 125, 10]);
            pre_f.insert("Mod23.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 51, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 50, 51, 32, 125, 10]);
            pre_f.insert("Mod24.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 52, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 50, 52, 32, 125, 10]);
            pre_f.insert("Mod25.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 53, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 50, 53, 32, 125, 10]);
            pre_f.insert("Mod26.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 54, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 50, 54, 32, 125, 10]);
            pre_f.insert("Mod27.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 55, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 50, 55, 32, 125, 10]);
            pre_f.insert("Mod28.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 56, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 50, 56, 32, 125, 10]);
            pre_f.insert("Mod29.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 57, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 50, 57, 32, 125, 10]);
            pre_f.insert("Mod30.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 51, 48, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 51, 48, 32, 125, 10]);
            pre_f.insert("Mod31.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 51, 49, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 51, 49, 32, 125, 10]);
            pre_f.insert("Mod32.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 51, 50, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 51, 50, 32, 125, 10]);
            pre_f.insert("Mod33.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 51, 51, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 51, 51, 32, 125, 10]);
            let mut post_f = BTreeMap::new();
            post_f.insert("Mod01.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 49, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 48, 49, 32, 125, 10]);
            post_f.insert("Mod02.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 50, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 48, 50, 32, 125, 10]);
            post_f.insert("Mod03.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 51, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 48, 51, 32, 125, 10]);
            post_f.insert("Mod04.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 52, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 48, 52, 32, 125, 10]);
            post_f.insert("Mod05.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 53, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 48, 53, 32, 125, 10]);
            post_f.insert("Mod06.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 54, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 48, 54, 32, 125, 10]);
            post_f.insert("Mod07.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 55, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 48, 55, 32, 125, 10]);
            post_f.insert("Mod08.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 56, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 48, 56, 32, 125, 10]);
            post_f.insert("Mod09.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 57, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 48, 57, 32, 125, 10]);
            post_f.insert("Mod10.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 48, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 49, 48, 32, 125, 10]);
            post_f.insert("Mod11.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 49, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 49, 49, 32, 125, 10]);
            post_f.insert("Mod12.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 50, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 49, 50, 32, 125, 10]);
            post_f.insert("Mod13.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 51, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 49, 51, 32, 125, 10]);
            post_f.insert("Mod14.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 52, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 49, 52, 32, 125, 10]);
            post_f.insert("Mod15.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 53, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 49, 53, 32, 125, 10]);
            post_f.insert("Mod16.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 54, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 49, 54, 32, 125, 10]);
            post_f.insert("Mod17.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 55, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 49, 55, 32, 125, 10]);
            post_f.insert("Mod18.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 56, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 49, 56, 32, 125, 10]);
            post_f.insert("Mod19.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 57, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 49, 57, 32, 125, 10]);
            post_f.insert("Mod20.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 48, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 50, 48, 32, 125, 10]);
            post_f.insert("Mod21.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 49, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 50, 49, 32, 125, 10]);
            post_f.insert("Mod22.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 50, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 50, 50, 32, 125, 10]);
            post_f.insert("Mod23.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 51, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 50, 51, 32, 125, 10]);
            post_f.insert("Mod24.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 52, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 50, 52, 32, 125, 10]);
            post_f.insert("Mod25.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 53, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 50, 53, 32, 125, 10]);
            post_f.insert("Mod26.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 54, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 50, 54, 32, 125, 10]);
            post_f.insert("Mod27.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 55, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 50, 55, 32, 125, 10]);
            post_f.insert("Mod28.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 56, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 50, 56, 32, 125, 10]);
            post_f.insert("Mod29.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 57, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 50, 57, 32, 125, 10]);
            post_f.insert("Mod30.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 51, 48, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 51, 48, 32, 125, 10]);
            post_f.insert("Mod31.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 51, 49, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 51, 49, 32, 125, 10]);
            post_f.insert("Mod32.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 51, 50, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 51, 50, 32, 125, 10]);
            post_f.insert("Mod33.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 51, 51, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 51, 51, 32, 125, 10]);
            let mut upd = BTreeMap::new();
            upd.insert("Mod01.swift".to_string(), post_f.get("Mod01.swift").unwrap().clone());
            upd.insert("Mod02.swift".to_string(), post_f.get("Mod02.swift").unwrap().clone());
            upd.insert("Mod03.swift".to_string(), post_f.get("Mod03.swift").unwrap().clone());
            upd.insert("Mod04.swift".to_string(), post_f.get("Mod04.swift").unwrap().clone());
            upd.insert("Mod05.swift".to_string(), post_f.get("Mod05.swift").unwrap().clone());
            upd.insert("Mod06.swift".to_string(), post_f.get("Mod06.swift").unwrap().clone());
            upd.insert("Mod07.swift".to_string(), post_f.get("Mod07.swift").unwrap().clone());
            upd.insert("Mod08.swift".to_string(), post_f.get("Mod08.swift").unwrap().clone());
            upd.insert("Mod09.swift".to_string(), post_f.get("Mod09.swift").unwrap().clone());
            upd.insert("Mod10.swift".to_string(), post_f.get("Mod10.swift").unwrap().clone());
            upd.insert("Mod11.swift".to_string(), post_f.get("Mod11.swift").unwrap().clone());
            upd.insert("Mod12.swift".to_string(), post_f.get("Mod12.swift").unwrap().clone());
            upd.insert("Mod13.swift".to_string(), post_f.get("Mod13.swift").unwrap().clone());
            upd.insert("Mod14.swift".to_string(), post_f.get("Mod14.swift").unwrap().clone());
            upd.insert("Mod15.swift".to_string(), post_f.get("Mod15.swift").unwrap().clone());
            upd.insert("Mod16.swift".to_string(), post_f.get("Mod16.swift").unwrap().clone());
            upd.insert("Mod17.swift".to_string(), post_f.get("Mod17.swift").unwrap().clone());
            upd.insert("Mod18.swift".to_string(), post_f.get("Mod18.swift").unwrap().clone());
            upd.insert("Mod19.swift".to_string(), post_f.get("Mod19.swift").unwrap().clone());
            upd.insert("Mod20.swift".to_string(), post_f.get("Mod20.swift").unwrap().clone());
            upd.insert("Mod21.swift".to_string(), post_f.get("Mod21.swift").unwrap().clone());
            upd.insert("Mod22.swift".to_string(), post_f.get("Mod22.swift").unwrap().clone());
            upd.insert("Mod23.swift".to_string(), post_f.get("Mod23.swift").unwrap().clone());
            upd.insert("Mod24.swift".to_string(), post_f.get("Mod24.swift").unwrap().clone());
            upd.insert("Mod25.swift".to_string(), post_f.get("Mod25.swift").unwrap().clone());
            upd.insert("Mod26.swift".to_string(), post_f.get("Mod26.swift").unwrap().clone());
            upd.insert("Mod27.swift".to_string(), post_f.get("Mod27.swift").unwrap().clone());
            upd.insert("Mod28.swift".to_string(), post_f.get("Mod28.swift").unwrap().clone());
            upd.insert("Mod29.swift".to_string(), post_f.get("Mod29.swift").unwrap().clone());
            upd.insert("Mod30.swift".to_string(), post_f.get("Mod30.swift").unwrap().clone());
            upd.insert("Mod31.swift".to_string(), post_f.get("Mod31.swift").unwrap().clone());
            upd.insert("Mod32.swift".to_string(), post_f.get("Mod32.swift").unwrap().clone());
            upd.insert("Mod33.swift".to_string(), post_f.get("Mod33.swift").unwrap().clone());
            let pre_syms = vec![
                ExpSym { canonical_key: "Mod01.swift::<module>#module", rel_path: "Mod01.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod01.swift::f01#function#97ab45e4164f4107", rel_path: "Mod01.swift", container: None, name: "f01", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod02.swift::<module>#module", rel_path: "Mod02.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod02.swift::f02#function#97ab45e4164f4107", rel_path: "Mod02.swift", container: None, name: "f02", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod03.swift::<module>#module", rel_path: "Mod03.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod03.swift::f03#function#97ab45e4164f4107", rel_path: "Mod03.swift", container: None, name: "f03", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod04.swift::<module>#module", rel_path: "Mod04.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod04.swift::f04#function#97ab45e4164f4107", rel_path: "Mod04.swift", container: None, name: "f04", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod05.swift::<module>#module", rel_path: "Mod05.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod05.swift::f05#function#97ab45e4164f4107", rel_path: "Mod05.swift", container: None, name: "f05", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod06.swift::<module>#module", rel_path: "Mod06.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod06.swift::f06#function#97ab45e4164f4107", rel_path: "Mod06.swift", container: None, name: "f06", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod07.swift::<module>#module", rel_path: "Mod07.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod07.swift::f07#function#97ab45e4164f4107", rel_path: "Mod07.swift", container: None, name: "f07", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod08.swift::<module>#module", rel_path: "Mod08.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod08.swift::f08#function#97ab45e4164f4107", rel_path: "Mod08.swift", container: None, name: "f08", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod09.swift::<module>#module", rel_path: "Mod09.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod09.swift::f09#function#97ab45e4164f4107", rel_path: "Mod09.swift", container: None, name: "f09", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod10.swift::<module>#module", rel_path: "Mod10.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod10.swift::f10#function#97ab45e4164f4107", rel_path: "Mod10.swift", container: None, name: "f10", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod11.swift::<module>#module", rel_path: "Mod11.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod11.swift::f11#function#97ab45e4164f4107", rel_path: "Mod11.swift", container: None, name: "f11", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod12.swift::<module>#module", rel_path: "Mod12.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod12.swift::f12#function#97ab45e4164f4107", rel_path: "Mod12.swift", container: None, name: "f12", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod13.swift::<module>#module", rel_path: "Mod13.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod13.swift::f13#function#97ab45e4164f4107", rel_path: "Mod13.swift", container: None, name: "f13", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod14.swift::<module>#module", rel_path: "Mod14.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod14.swift::f14#function#97ab45e4164f4107", rel_path: "Mod14.swift", container: None, name: "f14", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod15.swift::<module>#module", rel_path: "Mod15.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod15.swift::f15#function#97ab45e4164f4107", rel_path: "Mod15.swift", container: None, name: "f15", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod16.swift::<module>#module", rel_path: "Mod16.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod16.swift::f16#function#97ab45e4164f4107", rel_path: "Mod16.swift", container: None, name: "f16", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod17.swift::<module>#module", rel_path: "Mod17.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod17.swift::f17#function#97ab45e4164f4107", rel_path: "Mod17.swift", container: None, name: "f17", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod18.swift::<module>#module", rel_path: "Mod18.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod18.swift::f18#function#97ab45e4164f4107", rel_path: "Mod18.swift", container: None, name: "f18", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod19.swift::<module>#module", rel_path: "Mod19.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod19.swift::f19#function#97ab45e4164f4107", rel_path: "Mod19.swift", container: None, name: "f19", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod20.swift::<module>#module", rel_path: "Mod20.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod20.swift::f20#function#97ab45e4164f4107", rel_path: "Mod20.swift", container: None, name: "f20", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod21.swift::<module>#module", rel_path: "Mod21.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod21.swift::f21#function#97ab45e4164f4107", rel_path: "Mod21.swift", container: None, name: "f21", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod22.swift::<module>#module", rel_path: "Mod22.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod22.swift::f22#function#97ab45e4164f4107", rel_path: "Mod22.swift", container: None, name: "f22", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod23.swift::<module>#module", rel_path: "Mod23.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod23.swift::f23#function#97ab45e4164f4107", rel_path: "Mod23.swift", container: None, name: "f23", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod24.swift::<module>#module", rel_path: "Mod24.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod24.swift::f24#function#97ab45e4164f4107", rel_path: "Mod24.swift", container: None, name: "f24", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod25.swift::<module>#module", rel_path: "Mod25.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod25.swift::f25#function#97ab45e4164f4107", rel_path: "Mod25.swift", container: None, name: "f25", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod26.swift::<module>#module", rel_path: "Mod26.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod26.swift::f26#function#97ab45e4164f4107", rel_path: "Mod26.swift", container: None, name: "f26", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod27.swift::<module>#module", rel_path: "Mod27.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod27.swift::f27#function#97ab45e4164f4107", rel_path: "Mod27.swift", container: None, name: "f27", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod28.swift::<module>#module", rel_path: "Mod28.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod28.swift::f28#function#97ab45e4164f4107", rel_path: "Mod28.swift", container: None, name: "f28", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod29.swift::<module>#module", rel_path: "Mod29.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod29.swift::f29#function#97ab45e4164f4107", rel_path: "Mod29.swift", container: None, name: "f29", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod30.swift::<module>#module", rel_path: "Mod30.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod30.swift::f30#function#97ab45e4164f4107", rel_path: "Mod30.swift", container: None, name: "f30", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod31.swift::<module>#module", rel_path: "Mod31.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod31.swift::f31#function#97ab45e4164f4107", rel_path: "Mod31.swift", container: None, name: "f31", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod32.swift::<module>#module", rel_path: "Mod32.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod32.swift::f32#function#97ab45e4164f4107", rel_path: "Mod32.swift", container: None, name: "f32", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod33.swift::<module>#module", rel_path: "Mod33.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod33.swift::f33#function#97ab45e4164f4107", rel_path: "Mod33.swift", container: None, name: "f33", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
            ];
            let pre_edges = vec![
            ];
            let pre_unres: &[ExpUnres] = &[
            ];
            let post_syms = vec![
                ExpSym { canonical_key: "Mod01.swift::<module>#module", rel_path: "Mod01.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod01.swift::f01#function#97ab45e4164f4107", rel_path: "Mod01.swift", container: None, name: "f01", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod02.swift::<module>#module", rel_path: "Mod02.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod02.swift::f02#function#97ab45e4164f4107", rel_path: "Mod02.swift", container: None, name: "f02", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod03.swift::<module>#module", rel_path: "Mod03.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod03.swift::f03#function#97ab45e4164f4107", rel_path: "Mod03.swift", container: None, name: "f03", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod04.swift::<module>#module", rel_path: "Mod04.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod04.swift::f04#function#97ab45e4164f4107", rel_path: "Mod04.swift", container: None, name: "f04", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod05.swift::<module>#module", rel_path: "Mod05.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod05.swift::f05#function#97ab45e4164f4107", rel_path: "Mod05.swift", container: None, name: "f05", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod06.swift::<module>#module", rel_path: "Mod06.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod06.swift::f06#function#97ab45e4164f4107", rel_path: "Mod06.swift", container: None, name: "f06", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod07.swift::<module>#module", rel_path: "Mod07.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod07.swift::f07#function#97ab45e4164f4107", rel_path: "Mod07.swift", container: None, name: "f07", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod08.swift::<module>#module", rel_path: "Mod08.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod08.swift::f08#function#97ab45e4164f4107", rel_path: "Mod08.swift", container: None, name: "f08", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod09.swift::<module>#module", rel_path: "Mod09.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod09.swift::f09#function#97ab45e4164f4107", rel_path: "Mod09.swift", container: None, name: "f09", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod10.swift::<module>#module", rel_path: "Mod10.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod10.swift::f10#function#97ab45e4164f4107", rel_path: "Mod10.swift", container: None, name: "f10", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod11.swift::<module>#module", rel_path: "Mod11.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod11.swift::f11#function#97ab45e4164f4107", rel_path: "Mod11.swift", container: None, name: "f11", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod12.swift::<module>#module", rel_path: "Mod12.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod12.swift::f12#function#97ab45e4164f4107", rel_path: "Mod12.swift", container: None, name: "f12", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod13.swift::<module>#module", rel_path: "Mod13.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod13.swift::f13#function#97ab45e4164f4107", rel_path: "Mod13.swift", container: None, name: "f13", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod14.swift::<module>#module", rel_path: "Mod14.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod14.swift::f14#function#97ab45e4164f4107", rel_path: "Mod14.swift", container: None, name: "f14", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod15.swift::<module>#module", rel_path: "Mod15.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod15.swift::f15#function#97ab45e4164f4107", rel_path: "Mod15.swift", container: None, name: "f15", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod16.swift::<module>#module", rel_path: "Mod16.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod16.swift::f16#function#97ab45e4164f4107", rel_path: "Mod16.swift", container: None, name: "f16", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod17.swift::<module>#module", rel_path: "Mod17.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod17.swift::f17#function#97ab45e4164f4107", rel_path: "Mod17.swift", container: None, name: "f17", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod18.swift::<module>#module", rel_path: "Mod18.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod18.swift::f18#function#97ab45e4164f4107", rel_path: "Mod18.swift", container: None, name: "f18", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod19.swift::<module>#module", rel_path: "Mod19.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod19.swift::f19#function#97ab45e4164f4107", rel_path: "Mod19.swift", container: None, name: "f19", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod20.swift::<module>#module", rel_path: "Mod20.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod20.swift::f20#function#97ab45e4164f4107", rel_path: "Mod20.swift", container: None, name: "f20", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod21.swift::<module>#module", rel_path: "Mod21.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod21.swift::f21#function#97ab45e4164f4107", rel_path: "Mod21.swift", container: None, name: "f21", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod22.swift::<module>#module", rel_path: "Mod22.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod22.swift::f22#function#97ab45e4164f4107", rel_path: "Mod22.swift", container: None, name: "f22", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod23.swift::<module>#module", rel_path: "Mod23.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod23.swift::f23#function#97ab45e4164f4107", rel_path: "Mod23.swift", container: None, name: "f23", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod24.swift::<module>#module", rel_path: "Mod24.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod24.swift::f24#function#97ab45e4164f4107", rel_path: "Mod24.swift", container: None, name: "f24", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod25.swift::<module>#module", rel_path: "Mod25.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod25.swift::f25#function#97ab45e4164f4107", rel_path: "Mod25.swift", container: None, name: "f25", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod26.swift::<module>#module", rel_path: "Mod26.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod26.swift::f26#function#97ab45e4164f4107", rel_path: "Mod26.swift", container: None, name: "f26", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod27.swift::<module>#module", rel_path: "Mod27.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod27.swift::f27#function#97ab45e4164f4107", rel_path: "Mod27.swift", container: None, name: "f27", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod28.swift::<module>#module", rel_path: "Mod28.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod28.swift::f28#function#97ab45e4164f4107", rel_path: "Mod28.swift", container: None, name: "f28", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod29.swift::<module>#module", rel_path: "Mod29.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod29.swift::f29#function#97ab45e4164f4107", rel_path: "Mod29.swift", container: None, name: "f29", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod30.swift::<module>#module", rel_path: "Mod30.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod30.swift::f30#function#97ab45e4164f4107", rel_path: "Mod30.swift", container: None, name: "f30", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod31.swift::<module>#module", rel_path: "Mod31.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod31.swift::f31#function#97ab45e4164f4107", rel_path: "Mod31.swift", container: None, name: "f31", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod32.swift::<module>#module", rel_path: "Mod32.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod32.swift::f32#function#97ab45e4164f4107", rel_path: "Mod32.swift", container: None, name: "f32", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "Mod33.swift::<module>#module", rel_path: "Mod33.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "Mod33.swift::f33#function#97ab45e4164f4107", rel_path: "Mod33.swift", container: None, name: "f33", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
            ];
            let post_edges = vec![
            ];
            let post_unres: &[ExpUnres] = &[
            ];
            run_5mode_transition("SW-M09", &pre_f, &post_f, &upd, &BTreeSet::new(), "da865865e6f2ae2471b6297728b54578", "39979568be30e1c26a55abbd90cb19a1", 33, &["Mod01.swift", "Mod02.swift", "Mod03.swift", "Mod04.swift", "Mod05.swift", "Mod06.swift", "Mod07.swift", "Mod08.swift", "Mod09.swift", "Mod10.swift", "Mod11.swift", "Mod12.swift", "Mod13.swift", "Mod14.swift", "Mod15.swift", "Mod16.swift", "Mod17.swift", "Mod18.swift", "Mod19.swift", "Mod20.swift", "Mod21.swift", "Mod22.swift", "Mod23.swift", "Mod24.swift", "Mod25.swift", "Mod26.swift", "Mod27.swift", "Mod28.swift", "Mod29.swift", "Mod30.swift", "Mod31.swift", "Mod32.swift", "Mod33.swift"], &[], FastDeltaOutcome::NotAttempted, FullMergeOutcome::Committed, &["Mod01.swift", "Mod02.swift", "Mod03.swift", "Mod04.swift", "Mod05.swift", "Mod06.swift", "Mod07.swift", "Mod08.swift", "Mod09.swift", "Mod10.swift", "Mod11.swift", "Mod12.swift", "Mod13.swift", "Mod14.swift", "Mod15.swift", "Mod16.swift", "Mod17.swift", "Mod18.swift", "Mod19.swift", "Mod20.swift", "Mod21.swift", "Mod22.swift", "Mod23.swift", "Mod24.swift", "Mod25.swift", "Mod26.swift", "Mod27.swift", "Mod28.swift", "Mod29.swift", "Mod30.swift", "Mod31.swift", "Mod32.swift", "Mod33.swift"], &["Mod01.swift", "Mod02.swift", "Mod03.swift", "Mod04.swift", "Mod05.swift", "Mod06.swift", "Mod07.swift", "Mod08.swift", "Mod09.swift", "Mod10.swift", "Mod11.swift", "Mod12.swift", "Mod13.swift", "Mod14.swift", "Mod15.swift", "Mod16.swift", "Mod17.swift", "Mod18.swift", "Mod19.swift", "Mod20.swift", "Mod21.swift", "Mod22.swift", "Mod23.swift", "Mod24.swift", "Mod25.swift", "Mod26.swift", "Mod27.swift", "Mod28.swift", "Mod29.swift", "Mod30.swift", "Mod31.swift", "Mod32.swift", "Mod33.swift"], &[], &[], &[], &[], &pre_syms, &pre_edges, pre_unres, &post_syms, &post_edges, post_unres, &mut failures);
        }
        // SW-M05 (Step A add + Step B edit) & V2 File Removal Transition (mid -> pre deleting B.swift)
        {
            let mut f0 = BTreeMap::new();
            f0.insert("A.swift".to_string(), vec![102u8, 117, 110, 99, 32, 111, 112, 101, 110, 73, 110, 116, 101, 114, 110, 97, 108, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 49, 32, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 112, 118, 116, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 50, 32, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 99, 97, 108, 108, 101, 114, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 111, 112, 101, 110, 73, 110, 116, 101, 114, 110, 97, 108, 40, 41, 32, 43, 32, 112, 118, 116, 40, 41, 32, 125, 10]);
            let mut f1 = f0.clone();
            f1.insert("B.swift".to_string(), vec![108u8, 101, 116, 32, 111, 116, 104, 101, 114, 32, 61, 32, 48, 10]);
            let mut f2 = f1.clone();
            f2.insert("A.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 111, 112, 101, 110, 73, 110, 116, 101, 114, 110, 97, 108, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 49, 32, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 112, 118, 116, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 50, 32, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 99, 97, 108, 108, 101, 114, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 111, 112, 101, 110, 73, 110, 116, 101, 114, 110, 97, 108, 40, 41, 32, 43, 32, 112, 118, 116, 40, 41, 32, 125, 10]);
            let mut d_a = BTreeMap::new();
            d_a.insert("B.swift".to_string(), vec![108u8, 101, 116, 32, 111, 116, 104, 101, 114, 32, 61, 32, 48, 10]);
            let mut d_b = BTreeMap::new();
            d_b.insert("A.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 111, 112, 101, 110, 73, 110, 116, 101, 114, 110, 97, 108, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 49, 32, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 112, 118, 116, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 50, 32, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 99, 97, 108, 108, 101, 114, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 111, 112, 101, 110, 73, 110, 116, 101, 114, 110, 97, 108, 40, 41, 32, 43, 32, 112, 118, 116, 40, 41, 32, 125, 10]);
            let d_rem = BTreeSet::from(["B.swift".to_string()]);
            let m5_pre_syms = vec![
                ExpSym { canonical_key: "A.swift::<module>#module", rel_path: "A.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "A.swift::openInternal#function#97ab45e4164f4107", rel_path: "A.swift", container: None, name: "openInternal", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "A.swift::pvt#function#97ab45e4164f4107", rel_path: "A.swift", container: None, name: "pvt", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "A.swift::caller#function#97ab45e4164f4107", rel_path: "A.swift", container: None, name: "caller", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
            ];
            let m5_pre_edges = vec![
                ExpEdge { src: "A.swift::caller#function#97ab45e4164f4107", dst: "A.swift::pvt#function#97ab45e4164f4107", relation: RelationKind::Calls, confidence: Confidence::Extracted, provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "A.swift", site_line: 3 },
            ];
            let m5_pre_unres: &[ExpUnres] = &[
                ExpUnres { file: "A.swift", enclosing_symbol: Some("A.swift::caller#function#97ab45e4164f4107"), line: 3, kind: UnresolvedRefKind::Call, raw_target: "openInternal", tag: "UnsupportedBuildConfig", detail: Some("declaration lacks file-local private/fileprivate scope proof"), candidates: None },
            ];
            let m5_mid_syms = vec![
                ExpSym { canonical_key: "A.swift::<module>#module", rel_path: "A.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "A.swift::openInternal#function#97ab45e4164f4107", rel_path: "A.swift", container: None, name: "openInternal", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "A.swift::pvt#function#97ab45e4164f4107", rel_path: "A.swift", container: None, name: "pvt", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "A.swift::caller#function#97ab45e4164f4107", rel_path: "A.swift", container: None, name: "caller", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "B.swift::<module>#module", rel_path: "B.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "B.swift::other#variable", rel_path: "B.swift", container: None, name: "other", kind: "variable", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
            ];
            let m5_mid_edges = vec![
                ExpEdge { src: "A.swift::caller#function#97ab45e4164f4107", dst: "A.swift::pvt#function#97ab45e4164f4107", relation: RelationKind::Calls, confidence: Confidence::Extracted, provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "A.swift", site_line: 3 },
            ];
            let m5_mid_unres: &[ExpUnres] = &[
                ExpUnres { file: "A.swift", enclosing_symbol: Some("A.swift::caller#function#97ab45e4164f4107"), line: 3, kind: UnresolvedRefKind::Call, raw_target: "openInternal", tag: "UnsupportedBuildConfig", detail: Some("declaration lacks file-local private/fileprivate scope proof"), candidates: None },
            ];
            let m5_post_syms = vec![
                ExpSym { canonical_key: "A.swift::<module>#module", rel_path: "A.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "A.swift::openInternal#function#97ab45e4164f4107", rel_path: "A.swift", container: None, name: "openInternal", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "A.swift::pvt#function#97ab45e4164f4107", rel_path: "A.swift", container: None, name: "pvt", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "A.swift::caller#function#97ab45e4164f4107", rel_path: "A.swift", container: None, name: "caller", kind: "function", full_sig: Some("func||()||Int|"), sig_hash: Some("97ab45e4164f4107"), is_module: false, is_ordinal: false },
                ExpSym { canonical_key: "B.swift::<module>#module", rel_path: "B.swift", container: None, name: "<module>", kind: "module", full_sig: None, sig_hash: None, is_module: true, is_ordinal: false },
                ExpSym { canonical_key: "B.swift::other#variable", rel_path: "B.swift", container: None, name: "other", kind: "variable", full_sig: None, sig_hash: None, is_module: false, is_ordinal: false },
            ];
            let m5_post_edges = vec![
                ExpEdge { src: "A.swift::caller#function#97ab45e4164f4107", dst: "A.swift::openInternal#function#97ab45e4164f4107", relation: RelationKind::Calls, confidence: Confidence::Extracted, provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "A.swift", site_line: 3 },
                ExpEdge { src: "A.swift::caller#function#97ab45e4164f4107", dst: "A.swift::pvt#function#97ab45e4164f4107", relation: RelationKind::Calls, confidence: Confidence::Extracted, provenance: EdgeProvenanceKind::LexicalDirectCall, site_file: "A.swift", site_line: 3 },
            ];
            let m5_post_unres: &[ExpUnres] = &[
            ];
            run_5mode_transition("SW-M05/StepA", &f0, &f1, &d_a, &BTreeSet::new(), "0e0fd2922c54bd33ba9690de26ec69b9", "e1429c47ad4313eb13705fb41b066623", 1, &["B.swift"], &["A.swift"], FastDeltaOutcome::Committed, FullMergeOutcome::NotExecuted, &[], &[], &[], &[], &["B.swift"], &[], &m5_pre_syms, &m5_pre_edges, m5_pre_unres, &m5_mid_syms, &m5_mid_edges, m5_mid_unres, &mut failures);
            run_5mode_transition("SW-M05/StepB", &f1, &f2, &d_b, &BTreeSet::new(), "e1429c47ad4313eb13705fb41b066623", "aa768553fd31b0a3c32aa90b2bde6023", 1, &["A.swift"], &["B.swift"], FastDeltaOutcome::Committed, FullMergeOutcome::NotExecuted, &["A.swift"], &["A.swift"], &["A.swift"], &["A.swift"], &[], &[], &m5_mid_syms, &m5_mid_edges, m5_mid_unres, &m5_post_syms, &m5_post_edges, m5_post_unres, &mut failures);
            run_5mode_transition("V2/FileRemoval", &f1, &f0, &BTreeMap::new(), &d_rem, "e1429c47ad4313eb13705fb41b066623", "0e0fd2922c54bd33ba9690de26ec69b9", 0, &[], &["A.swift"], FastDeltaOutcome::NotAttempted, FullMergeOutcome::Committed, &[], &[], &[], &[], &[], &["B.swift"], &m5_mid_syms, &m5_mid_edges, m5_mid_unres, &m5_pre_syms, &m5_pre_edges, m5_pre_unres, &mut failures);
        }
        // SW-M07: 9-state SwiftPhysicalInventory & dirty_sig lifecycle
        {
            let good_src = vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 103, 111, 111, 100, 70, 110, 40, 41, 32, 123, 125, 10];
            let bom_src = vec![239u8, 187, 191, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 98, 111, 109, 70, 110, 40, 41, 32, 123, 125, 10];
            let py_src = b"def helper():\n    return 1\n".to_vec();
            let mut inv_bom = SwiftPhysicalInventory::default();
            inv_bom.rejected_swift_paths.insert("Bom.swift".to_string());
            let mut s_good = BTreeMap::new(); s_good.insert("Good.swift".to_string(), good_src.clone());
            assert_eq!(sw_dirty_sig_for_sources(&s_good, &inv_bom, LANG_MASK_SWIFT), "4aaa44b6064953e321be7e70340bb58a");
            let mut ws1 = WorkspaceGraphBuilder::build_full_from_map_with_swift_inventory_for_test(&s_good, &BTreeMap::new(), &inv_bom).unwrap();
            assert_eq!(ws1.graph().nodes.len(), 2);
            let del_good = BTreeSet::from(["Good.swift".to_string()]);
            ws1.apply_changes_with_swift_inventory_for_test(&BTreeMap::new(), &del_good, &BTreeMap::new(), &BTreeSet::new(), Some(&inv_bom)).unwrap();
            assert!(ws1.graph().nodes.is_empty());
            assert_eq!(ws1.swift_inventory_state_for_test(), (&inv_bom, true, false));
            assert_eq!(sw_dirty_sig_for_sources(&BTreeMap::new(), &inv_bom, LANG_MASK_SWIFT), "4b6ca54766329163cbc5dc1d0fef84e8");
            assert_eq!(sw_dirty_sig_for_sources(&BTreeMap::new(), &SwiftPhysicalInventory::default(), LANG_MASK_SWIFT), "3ae8c6781dfb550b3315672364f2a1ea");
            let ws2 = WorkspaceGraphBuilder::build_full_from_map_with_swift_inventory_for_test(&BTreeMap::new(), &BTreeMap::new(), &SwiftPhysicalInventory::default()).unwrap();
            assert_eq!(ws2.swift_inventory_state_for_test(), (&SwiftPhysicalInventory::default(), true, false));
            ws1.apply_changes_with_swift_inventory_for_test(&s_good, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new(), Some(&inv_bom)).unwrap();
            assert_eq!(ws1.graph().nodes.len(), 2);
            if cfg!(feature = "lang-python") {
                let tmp = TempDir::new().unwrap();
                let ws_p = tmp.path().join("ws_py");
                let gr_p = tmp.path().join("gr_py");
                fs::create_dir_all(&ws_p).unwrap();
                fs::write(ws_p.join("app.py"), &py_src).unwrap();
                let mut py_only = BTreeMap::new(); py_only.insert("app.py".to_string(), py_src.clone());
                let d_py = sw_dirty_sig_for_sources(&py_only, &SwiftPhysicalInventory::default(), LANG_MASK_PYTHON | LANG_MASK_SWIFT);
                assert_eq!(d_py, "2a887b39816db3facb926286f70f27e6");
                let ws_py = WorkspaceGraphBuilder::build_full_from_map_with_swift_inventory_for_test(&py_only, &BTreeMap::new(), &SwiftPhysicalInventory::default()).unwrap();
                let lay = GraphPublisher::layout_for_worktree(&ws_p, &gr_p).unwrap();
                let compat = IrCacheCompatKey::current_default_for_layout(&lay);
                assert_eq!(IrCache::persist_workspace_snapshot_for_test(&lay, &compat, &ws_py, 1, &d_py, IrCacheLimits::default()).unwrap(), CacheWriteStatus::Written);
                let (hyd_opt, hyd_out, _) = IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default()).unwrap();
                assert_eq!(hyd_out, CacheLoadOutcome::Hit);
                let mut ws_hyd = hyd_opt.unwrap();
                assert_eq!(ws_hyd.swift_inventory_state_for_test(), (&SwiftPhysicalInventory::default(), false, false));
                let g_before = ws_hyd.graph().clone();
                let man_before = ws_hyd.manifests_for_test().clone();
                let dig_before = ws_hyd.cached_file_digests_for_test();
                let err = ws_hyd.apply_changes_with_swift_inventory_for_test(&s_good, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new(), None);
                assert!(matches!(err, Err(IrInvariantError::DanglingEdgeSource { .. })));
                assert_eq!(ws_hyd.graph(), &g_before);
                assert_eq!(ws_hyd.manifests_for_test(), &man_before);
                assert_eq!(ws_hyd.cached_file_digests_for_test(), dig_before);
                assert_eq!(ws_hyd.swift_inventory_state_for_test(), (&SwiftPhysicalInventory::default(), false, false));
                ws_hyd.apply_changes_with_swift_inventory_for_test(&s_good, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new(), Some(&inv_bom)).unwrap();
                assert_eq!(ws_hyd.swift_inventory_state_for_test(), (&inv_bom, true, true));
                let mut py_sw = py_only.clone(); py_sw.insert("Good.swift".to_string(), good_src.clone());
                assert_eq!(sw_dirty_sig_for_sources(&py_sw, &inv_bom, LANG_MASK_PYTHON | LANG_MASK_SWIFT), "0080fd00955bed93870f0bb46730ed07");
                ws_hyd.apply_changes_with_swift_inventory_for_test(&BTreeMap::new(), &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new(), Some(&SwiftPhysicalInventory::default())).unwrap();
                assert_eq!(ws_hyd.swift_inventory_state_for_test(), (&SwiftPhysicalInventory::default(), true, true));
                assert_eq!(sw_dirty_sig_for_sources(&py_sw, &SwiftPhysicalInventory::default(), LANG_MASK_PYTHON | LANG_MASK_SWIFT), "e766c7efb707456508e0cee6abbc4235");
                assert_eq!(sw_dirty_sig_for_sources(&s_good, &SwiftPhysicalInventory::default(), LANG_MASK_SWIFT), "9e6eaefde1d14e17fb2fd5bdd95e0c52");
            }
            // State 9: Cross-row SwiftPhysicalInventory mismatch
            {
                let tmp = TempDir::new().unwrap();
                let ws9 = tmp.path().join("ws9");
                let gr9 = tmp.path().join("gr9");
                fs::create_dir_all(&ws9).unwrap();
                fs::write(ws9.join("Good.swift"), &good_src).unwrap();
                fs::write(ws9.join("Good2.swift"), b"private func good2() {}\n").unwrap();
                let mut m_clean = BTreeMap::new();
                m_clean.insert("Good.swift".to_string(), good_src.clone());
                m_clean.insert("Good2.swift".to_string(), b"private func good2() {}\n".to_vec());
                let wb_clean = WorkspaceGraphBuilder::build_full_from_map_with_swift_inventory_for_test(&m_clean, &BTreeMap::new(), &SwiftPhysicalInventory::default()).unwrap();
                let wb_tainted = WorkspaceGraphBuilder::build_full_from_map_with_swift_inventory_for_test(&m_clean, &BTreeMap::new(), &inv_bom).unwrap();
                let lay = GraphPublisher::layout_for_worktree(&ws9, &gr9).unwrap();
                let compat = IrCacheCompatKey::current_default_for_layout(&lay);
                IrCache::persist_workspace_snapshot_for_test(&lay, &compat, &wb_tainted, 1, "00000000000000000000000000000000", IrCacheLimits::default()).unwrap();
                let tainted_row_b = {
                    let mut lock = WorktreeCacheBuildLock::open(&lay).unwrap();
                    let guard = lock.acquire().unwrap();
                    let db = IrCacheDb::open_existing(&lay, IrCacheLimits::default(), &guard).unwrap().unwrap();
                    db.load_snapshot_v2().unwrap().unwrap().files.into_iter().find(|r| r.rel_path == "Good2.swift").unwrap()
                };
                IrCache::persist_workspace_snapshot_for_test(&lay, &compat, &wb_clean, 2, "00000000000000000000000000000000", IrCacheLimits::default()).unwrap();
                let out = Command::new("python3")
                    .arg("-c")
                    .arg("import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.execute('UPDATE cached_files SET resolved_payload=?, resolved_payload_blake3=? WHERE rel_path=?', (bytes.fromhex(sys.argv[2]), sys.argv[3], 'Good2.swift')); c.commit(); c.close()")
                    .arg(&lay.ir_cache_file)
                    .arg(hex::encode(&tainted_row_b.resolved_payload))
                    .arg(&tainted_row_b.resolved_payload_blake3)
                    .output().unwrap();
                assert!(out.status.success());
                let (hopt, hout, _) = IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default()).unwrap();
                assert!(hopt.is_none());
                assert_eq!(hout, CacheLoadOutcome::CorruptReset);
            }
            let _ = bom_src;
        }
        // SW-M10: Warm deleted-worktree Hit + format_ver IncompatibleReset + magic CorruptReset
        {
            let tmp = TempDir::new().unwrap();
            let ws_dir = tmp.path().join("ws_m10");
            let graphs_dir = tmp.path().join("gr_m10");
            fs::create_dir_all(&ws_dir).unwrap();
            let wsrc = vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 119, 97, 114, 109, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 55, 32, 125, 10];
            fs::write(ws_dir.join("Warm.swift"), &wsrc).unwrap();
            let lay = GraphPublisher::layout_for_worktree(&ws_dir, &graphs_dir).unwrap();
            let compat = IrCacheCompatKey::current_default_for_layout(&lay);
            let mut wm = BTreeMap::new(); wm.insert("Warm.swift".to_string(), wsrc);
            let wb = WorkspaceGraphBuilder::build_full_from_map_with_swift_inventory_for_test(&wm, &BTreeMap::new(), &SwiftPhysicalInventory::default()).unwrap();
            assert!(wb.graph().edges.is_empty());
            assert!(wb.graph().unresolved_references.is_empty());
            IrCache::persist_workspace_snapshot_for_test(&lay, &compat, &wb, 1, "8ab2b80b59cb4f811d64468dead647c4", IrCacheLimits::default()).unwrap();
            fs::remove_file(ws_dir.join("Warm.swift")).unwrap();
            reset_swift_thread_parse_stats();
            let (hopt, hout, _) = IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default()).unwrap();
            assert_eq!(hout, CacheLoadOutcome::Hit);
            assert_eq!(hopt.unwrap().graph(), wb.graph());
            assert_eq!(swift_thread_parse_stats().file_parse_calls, 0);
            let row = {
                let mut lock = WorktreeCacheBuildLock::open(&lay).unwrap();
                let guard = lock.acquire().unwrap();
                let db = IrCacheDb::open_existing(&lay, IrCacheLimits::default(), &guard).unwrap().unwrap();
                db.load_snapshot_v2().unwrap().unwrap().files.into_iter().next().unwrap()
            };
            let mut bad_p_ver = row.parsed_payload.clone();
            bad_p_ver[8..12].copy_from_slice(&1u32.to_le_bytes());
            let mut bad_r_ver = row.resolved_payload.clone();
            bad_r_ver[8..12].copy_from_slice(&1u32.to_le_bytes());
            let bad_p_ver_b3 = framed_blob_b3(b"PARSED", &row.rel_path, &row.partition, &row.content_blake3, &row.body_fp, &row.file_resolution_fp, &row.resolution_fp, &row.parse_status, &row.resolution_completeness, &bad_p_ver);
            let bad_r_ver_b3 = framed_blob_b3(b"RESOLVED", &row.rel_path, &row.partition, &row.content_blake3, &row.body_fp, &row.file_resolution_fp, &row.resolution_fp, &row.parse_status, &row.resolution_completeness, &bad_r_ver);
            let out1 = Command::new("python3").arg("-c").arg("import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.execute('UPDATE cached_files SET parsed_payload=?, parsed_payload_blake3=?, resolved_payload=?, resolved_payload_blake3=? WHERE rel_path=?', (bytes.fromhex(sys.argv[2]), sys.argv[3], bytes.fromhex(sys.argv[4]), sys.argv[5], 'Warm.swift')); c.commit(); c.close()").arg(&lay.ir_cache_file).arg(hex::encode(&bad_p_ver)).arg(&bad_p_ver_b3).arg(hex::encode(&bad_r_ver)).arg(&bad_r_ver_b3).output().unwrap();
            assert!(out1.status.success());
            let (h1, o1, _) = IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default()).unwrap();
            assert!(h1.is_none());
            assert_eq!(o1, CacheLoadOutcome::IncompatibleReset);
            IrCache::persist_workspace_snapshot_for_test(&lay, &compat, &wb, 2, "8ab2b80b59cb4f811d64468dead647c4", IrCacheLimits::default()).unwrap();
            let mixed_p_ver_b3 = framed_blob_b3(b"PARSED", &row.rel_path, &row.partition, &row.content_blake3, &row.body_fp, &row.file_resolution_fp, &row.resolution_fp, &row.parse_status, &row.resolution_completeness, &bad_p_ver);
            let out_mix = Command::new("python3").arg("-c").arg("import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.execute('UPDATE cached_files SET parsed_payload=?, parsed_payload_blake3=? WHERE rel_path=?', (bytes.fromhex(sys.argv[2]), sys.argv[3], 'Warm.swift')); c.commit(); c.close()").arg(&lay.ir_cache_file).arg(hex::encode(&bad_p_ver)).arg(&mixed_p_ver_b3).output().unwrap();
            assert!(out_mix.status.success());
            let (hmix, omix, _) = IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default()).unwrap();
            assert!(hmix.is_none());
            assert_eq!(omix, CacheLoadOutcome::CorruptReset);
            IrCache::persist_workspace_snapshot_for_test(&lay, &compat, &wb, 3, "8ab2b80b59cb4f811d64468dead647c4", IrCacheLimits::default()).unwrap();
            let mut bad_mag = row.parsed_payload.clone();
            bad_mag[0..8].copy_from_slice(b"BADSWIRV");
            let bad_mag_b3 = framed_blob_b3(b"PARSED", &row.rel_path, &row.partition, &row.content_blake3, &row.body_fp, &row.file_resolution_fp, &row.resolution_fp, &row.parse_status, &row.resolution_completeness, &bad_mag);
            let out2 = Command::new("python3").arg("-c").arg("import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.execute('UPDATE cached_files SET parsed_payload=?, parsed_payload_blake3=? WHERE rel_path=?', (bytes.fromhex(sys.argv[2]), sys.argv[3], 'Warm.swift')); c.commit(); c.close()").arg(&lay.ir_cache_file).arg(hex::encode(&bad_mag)).arg(&bad_mag_b3).output().unwrap();
            assert!(out2.status.success());
            let (h2, o2, _) = IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default()).unwrap();
            assert!(h2.is_none());
            assert_eq!(o2, CacheLoadOutcome::CorruptReset);
        }
        // RB-01..RB-04 Transactional Rollbacks
        {
            let mut m8_pre: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            m8_pre.insert("Prov.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 97, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 49, 32, 125, 10]);
            m8_pre.insert("Cons.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 98, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 50, 32, 125, 10]);
            let mut m8_upd: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            m8_upd.insert("Prov.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 97, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 49, 48, 32, 125, 10]);
            let mut m9_pre: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            m9_pre.insert("Mod01.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 49, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 32, 125, 10]);
            m9_pre.insert("Mod02.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 50, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 50, 32, 125, 10]);
            m9_pre.insert("Mod03.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 51, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 51, 32, 125, 10]);
            m9_pre.insert("Mod04.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 52, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 52, 32, 125, 10]);
            m9_pre.insert("Mod05.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 53, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 53, 32, 125, 10]);
            m9_pre.insert("Mod06.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 54, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 54, 32, 125, 10]);
            m9_pre.insert("Mod07.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 55, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 55, 32, 125, 10]);
            m9_pre.insert("Mod08.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 56, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 56, 32, 125, 10]);
            m9_pre.insert("Mod09.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 57, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 57, 32, 125, 10]);
            m9_pre.insert("Mod10.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 48, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 48, 32, 125, 10]);
            m9_pre.insert("Mod11.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 49, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 49, 32, 125, 10]);
            m9_pre.insert("Mod12.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 50, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 50, 32, 125, 10]);
            m9_pre.insert("Mod13.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 51, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 51, 32, 125, 10]);
            m9_pre.insert("Mod14.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 52, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 52, 32, 125, 10]);
            m9_pre.insert("Mod15.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 53, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 53, 32, 125, 10]);
            m9_pre.insert("Mod16.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 54, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 54, 32, 125, 10]);
            m9_pre.insert("Mod17.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 55, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 55, 32, 125, 10]);
            m9_pre.insert("Mod18.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 56, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 56, 32, 125, 10]);
            m9_pre.insert("Mod19.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 57, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 57, 32, 125, 10]);
            m9_pre.insert("Mod20.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 48, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 50, 48, 32, 125, 10]);
            m9_pre.insert("Mod21.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 49, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 50, 49, 32, 125, 10]);
            m9_pre.insert("Mod22.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 50, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 50, 50, 32, 125, 10]);
            m9_pre.insert("Mod23.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 51, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 50, 51, 32, 125, 10]);
            m9_pre.insert("Mod24.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 52, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 50, 52, 32, 125, 10]);
            m9_pre.insert("Mod25.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 53, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 50, 53, 32, 125, 10]);
            m9_pre.insert("Mod26.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 54, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 50, 54, 32, 125, 10]);
            m9_pre.insert("Mod27.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 55, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 50, 55, 32, 125, 10]);
            m9_pre.insert("Mod28.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 56, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 50, 56, 32, 125, 10]);
            m9_pre.insert("Mod29.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 57, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 50, 57, 32, 125, 10]);
            m9_pre.insert("Mod30.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 51, 48, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 51, 48, 32, 125, 10]);
            m9_pre.insert("Mod31.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 51, 49, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 51, 49, 32, 125, 10]);
            m9_pre.insert("Mod32.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 51, 50, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 51, 50, 32, 125, 10]);
            m9_pre.insert("Mod33.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 51, 51, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 51, 51, 32, 125, 10]);
            let mut m9_upd: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            m9_upd.insert("Mod01.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 49, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 48, 49, 32, 125, 10]);
            m9_upd.insert("Mod02.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 50, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 48, 50, 32, 125, 10]);
            m9_upd.insert("Mod03.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 51, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 48, 51, 32, 125, 10]);
            m9_upd.insert("Mod04.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 52, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 48, 52, 32, 125, 10]);
            m9_upd.insert("Mod05.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 53, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 48, 53, 32, 125, 10]);
            m9_upd.insert("Mod06.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 54, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 48, 54, 32, 125, 10]);
            m9_upd.insert("Mod07.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 55, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 48, 55, 32, 125, 10]);
            m9_upd.insert("Mod08.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 56, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 48, 56, 32, 125, 10]);
            m9_upd.insert("Mod09.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 48, 57, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 48, 57, 32, 125, 10]);
            m9_upd.insert("Mod10.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 48, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 49, 48, 32, 125, 10]);
            m9_upd.insert("Mod11.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 49, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 49, 49, 32, 125, 10]);
            m9_upd.insert("Mod12.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 50, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 49, 50, 32, 125, 10]);
            m9_upd.insert("Mod13.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 51, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 49, 51, 32, 125, 10]);
            m9_upd.insert("Mod14.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 52, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 49, 52, 32, 125, 10]);
            m9_upd.insert("Mod15.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 53, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 49, 53, 32, 125, 10]);
            m9_upd.insert("Mod16.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 54, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 49, 54, 32, 125, 10]);
            m9_upd.insert("Mod17.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 55, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 49, 55, 32, 125, 10]);
            m9_upd.insert("Mod18.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 56, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 49, 56, 32, 125, 10]);
            m9_upd.insert("Mod19.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 49, 57, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 49, 57, 32, 125, 10]);
            m9_upd.insert("Mod20.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 48, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 50, 48, 32, 125, 10]);
            m9_upd.insert("Mod21.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 49, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 50, 49, 32, 125, 10]);
            m9_upd.insert("Mod22.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 50, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 50, 50, 32, 125, 10]);
            m9_upd.insert("Mod23.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 51, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 50, 51, 32, 125, 10]);
            m9_upd.insert("Mod24.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 52, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 50, 52, 32, 125, 10]);
            m9_upd.insert("Mod25.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 53, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 50, 53, 32, 125, 10]);
            m9_upd.insert("Mod26.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 54, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 50, 54, 32, 125, 10]);
            m9_upd.insert("Mod27.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 55, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 50, 55, 32, 125, 10]);
            m9_upd.insert("Mod28.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 56, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 50, 56, 32, 125, 10]);
            m9_upd.insert("Mod29.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 50, 57, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 50, 57, 32, 125, 10]);
            m9_upd.insert("Mod30.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 51, 48, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 51, 48, 32, 125, 10]);
            m9_upd.insert("Mod31.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 51, 49, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 51, 49, 32, 125, 10]);
            m9_upd.insert("Mod32.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 51, 50, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 51, 50, 32, 125, 10]);
            m9_upd.insert("Mod33.swift".to_string(), vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 102, 51, 51, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 51, 51, 32, 125, 10]);
            for (rb_id, is_hydrated, exp_fd_out, exp_fm_out, exp_rb_flag, exp_parses, pre_map, upd_map) in [
                ("RB-01", false, FastDeltaOutcome::PostCheckRollback, FullMergeOutcome::NotExecuted, true, 1u64, &m8_pre, &m8_upd),
                ("RB-02", true, FastDeltaOutcome::PostCheckRollback, FullMergeOutcome::NotExecuted, true, 1u64, &m8_pre, &m8_upd),
                ("RB-03", false, FastDeltaOutcome::NotAttempted, FullMergeOutcome::PostCheckRollback, false, 33u64, &m9_pre, &m9_upd),
                ("RB-04", true, FastDeltaOutcome::NotAttempted, FullMergeOutcome::PostCheckRollback, false, 33u64, &m9_pre, &m9_upd),
            ] {
                let cold_pre = WorkspaceGraphBuilder::build_full_from_map_with_swift_inventory_for_test(pre_map, &BTreeMap::new(), &SwiftPhysicalInventory::default()).unwrap();
                let tmp_guard = TempDir::new().unwrap();
                let ws_dir = tmp_guard.path().join("ws");
                let gr_dir = tmp_guard.path().join("gr");
                fs::create_dir_all(&ws_dir).unwrap();
                let lay = GraphPublisher::layout_for_worktree(&ws_dir, &gr_dir).unwrap();
                let compat = IrCacheCompatKey::current_default_for_layout(&lay);
                let mut sqlite_before = None;
                let mut hyd_pre_opt = None;
                let mut ws = if is_hydrated {
                    assert_eq!(IrCache::persist_workspace_snapshot_for_test(&lay, &compat, &cold_pre, 1, "00000000000000000000000000000000", IrCacheLimits::default()).unwrap(), CacheWriteStatus::Written);
                    sqlite_before = Some({
                        let mut lock = WorktreeCacheBuildLock::open(&lay).unwrap();
                        let guard = lock.acquire().unwrap();
                        let db = IrCacheDb::open_existing(&lay, IrCacheLimits::default(), &guard).unwrap().unwrap();
                        db.load_snapshot_v2().unwrap().unwrap()
                    });
                    reset_swift_thread_parse_stats();
                    let (hopt, hout, hresets) = IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default()).unwrap();
                    assert_eq!(hout, CacheLoadOutcome::Hit, "{rb_id}");
                    assert_eq!(hresets, 0, "{rb_id}");
                    assert_eq!(swift_thread_parse_stats().file_parse_calls, 0, "{rb_id}");
                    let hyd = hopt.unwrap();
                    hyd_pre_opt = Some(hyd.clone());
                    hyd
                } else {
                    cold_pre.clone()
                };
                let exp_known_before = true;
                let mut saw_staged = false;
                reset_swift_thread_parse_stats();
                let res = ws.apply_changes_with_swift_inventory_and_post_check_for_test(
                    upd_map, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new(), Some(&SwiftPhysicalInventory::default()),
                    |staged| {
                        saw_staged = staged != cold_pre.graph();
                        Err(IrInvariantError::DanglingEdgeSource { src: format!("{rb_id}_forced_rollback") })
                    },
                );
                let rb_parses = swift_thread_parse_stats().file_parse_calls;
                if rb_parses != exp_parses { failures.push(format!("{rb_id}: parses during rollback {rb_parses} != {exp_parses}")); }
                if !matches!(res, Err(IrInvariantError::DanglingEdgeSource { .. })) { failures.push(format!("{rb_id}: expected rollback error")); }
                if !saw_staged { failures.push(format!("{rb_id}: staged mutation not observed before rollback")); }
                if ws.last_apply_fast_delta_outcome_for_test() != exp_fd_out {
                    failures.push(format!("{rb_id}: FastDeltaOutcome {:?} != {exp_fd_out:?}", ws.last_apply_fast_delta_outcome_for_test()));
                }
                if ws.last_apply_full_merge_outcome_for_test() != exp_fm_out {
                    failures.push(format!("{rb_id}: FullMergeOutcome {:?} != {exp_fm_out:?}", ws.last_apply_full_merge_outcome_for_test()));
                }
                if ws.last_fast_delta_post_check_rollback_for_test() != exp_rb_flag {
                    failures.push(format!("{rb_id}: rollback flag {} != {exp_rb_flag}", ws.last_fast_delta_post_check_rollback_for_test()));
                }
                if ws.graph() != cold_pre.graph()
                    || ws.manifests_for_test() != cold_pre.manifests_for_test()
                    || ws.cached_file_digests_for_test() != cold_pre.cached_file_digests_for_test()
                    || ws.swift_inventory_state_for_test() != (&SwiftPhysicalInventory::default(), exp_known_before, true)
                    || ws.swift_partition_graph_for_test() != cold_pre.swift_partition_graph_for_test()
                {
                    failures.push(format!("{rb_id}: state not preserved across rollback"));
                }
                if let Some(ref hyd_pre) = hyd_pre_opt {
                    if ws.swift_partition_graph_for_test() != hyd_pre.swift_partition_graph_for_test() {
                        failures.push(format!("{rb_id}: swift partition mismatch vs hyd_pre"));
                    }
                }
                if let Some(ref snap_before) = sqlite_before {
                    let snap_after = {
                        let mut lock = WorktreeCacheBuildLock::open(&lay).unwrap();
                        let guard = lock.acquire().unwrap();
                        let db = IrCacheDb::open_existing(&lay, IrCacheLimits::default(), &guard).unwrap().unwrap();
                        db.load_snapshot_v2().unwrap().unwrap()
                    };
                    if snap_before != &snap_after {
                        failures.push(format!("{rb_id}: persisted SQLite snapshot mutated across rollback"));
                    }
                    reset_swift_thread_parse_stats();
                    let (rehyd_opt, rehyd_out, rehyd_resets) = IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default()).unwrap();
                    if rehyd_out != CacheLoadOutcome::Hit || rehyd_resets != 0 || swift_thread_parse_stats().file_parse_calls != 0 {
                        failures.push(format!("{rb_id}: post-rollback rehydrate expected Hit/0/0, got {rehyd_out:?}/{rehyd_resets}/{}", swift_thread_parse_stats().file_parse_calls));
                    }
                    let rehyd = rehyd_opt.unwrap();
                    if rehyd.graph() != cold_pre.graph() || rehyd.cached_file_digests_for_test() != cold_pre.cached_file_digests_for_test() {
                        failures.push(format!("{rb_id}: post-rollback rehydrated graph/digests mismatch"));
                    }
                }
            }
        }

        assert!(failures.is_empty(), "SW-M01..M11/RB failures:\n{}", failures.join("\n"));
    }

    #[test]
    fn p2c2_swift_pub_01_to_05_lifecycle_and_tamper() {
        let sw_scan = ScanOptions { enabled_langs_mask: LANG_MASK_SWIFT, ..ScanOptions::default() };
        let s1 = vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 114, 117, 110, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 10, 32, 32, 32, 32, 114, 101, 116, 117, 114, 110, 32, 105, 110, 99, 40, 120, 58, 32, 52, 49, 41, 10, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 105, 110, 99, 40, 120, 58, 32, 73, 110, 116, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 10, 32, 32, 32, 32, 114, 101, 116, 117, 114, 110, 32, 120, 10, 125, 10];
        let s1_g2 = vec![112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 114, 117, 110, 40, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 10, 32, 32, 32, 32, 114, 101, 116, 117, 114, 110, 32, 105, 110, 99, 40, 120, 58, 32, 57, 57, 41, 10, 125, 10, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 105, 110, 99, 40, 120, 58, 32, 73, 110, 116, 41, 32, 45, 62, 32, 73, 110, 116, 32, 123, 10, 32, 32, 32, 32, 114, 101, 116, 117, 114, 110, 32, 120, 10, 125, 10];
        // SW-PUB-01: full CSR node/edge/capability & generation transition verification (S1-B erratum: 0 edges, 1 unresolved)
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws1"); let gr = tmp.path().join("gr1");
            fs::create_dir_all(&ws).unwrap();
            fs::write(ws.join("S1.swift"), &s1).unwrap();
            reset_swift_thread_parse_stats();
            let r1 = GraphPublisher::publish_worktree_with_full_options(&ws, &gr, &PublishOptions::default(), &mut PublishHooks::default(), sw_scan, CachePolicy::Enabled, IrCacheLimits::default(), CommunityPolicy::ForceRecompute).unwrap();
            let PublishOutcome::Published { generation_id: 1, manifest: m1 } = &r1.outcome else { panic!("PUB-01 g1"); };
            assert_eq!(m1.dirty_sig_hex, "669ba12e2a86e14cc648428e4997ea53");
            assert_eq!(m1.file_count, 1);
            assert_eq!(m1.node_count, 3);
            assert_eq!(m1.edge_count, 0);
            assert_eq!(r1.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
            assert_eq!(r1.cache_stats.write_status, CacheWriteStatus::Written);
            assert_eq!(r1.cache_stats.files_reparsed, 1);
            let lay = GraphPublisher::layout_for_worktree(&ws, &gr).unwrap();
            let idx1 = fs::read(lay.worktree_dir.join(&m1.snapshot_file)).unwrap();
            let owned = OwnedCsrView::from_bytes(&idx1).unwrap();
            let mmap = unsafe { MmapCsrView::open_latest(&lay) }.unwrap();
            assert_eq!(FileKind::from_rel_path("S1.swift"), FileKind::Swift);
            let o_cap = owned.file_capability("S1.swift").unwrap();
            let m_cap = mmap.file_capability("S1.swift").unwrap();
            assert_eq!(o_cap, m_cap);
            assert_eq!(o_cap.language, "swift");
            assert_eq!(o_cap.analysis_tier, 1);
            assert_eq!(o_cap.parse_status, "ok");
            assert_eq!(o_cap.symbol_resolution, "ast_v2_local");
            assert_eq!(o_cap.call_graph, "swift_ast_v2_same_file");
            assert_eq!(o_cap.unresolved_references, 1);
            for key in ["S1.swift::<module>#module", "S1.swift::run#function#97ab45e4164f4107", "S1.swift::inc#function#0ce84c48831de5a2"] {
                assert!(owned.lookup_symbol(key).is_some(), "Owned missing {key}");
                assert!(mmap.lookup_symbol(key).is_some(), "Mmap missing {key}");
            }
            assert_eq!(owned.edge_count(), 0);
            assert_eq!(mmap.edge_count(), 0);
            assert_eq!(m1.payload_blake3, hex::encode(blake3::hash(&idx1[PREAMBLE_SIZE..]).as_bytes()));
            // Step 2: Warm Auto -> ReusedExisting
            let r2 = GraphPublisher::publish_worktree_with_scan_options(&ws, &gr, &PublishOptions::default(), &mut PublishHooks::default(), sw_scan).unwrap();
            assert!(matches!(r2.outcome, PublishOutcome::ReusedExisting { generation_id: 1, .. }));
            assert_eq!(r2.cache_stats.files_reparsed, 0);
            // Step 3: Warm ForceRecompute -> Hit + 0 reparses (Gen 2)
            let r3 = GraphPublisher::publish_worktree_with_full_options(&ws, &gr, &PublishOptions::default(), &mut PublishHooks::default(), sw_scan, CachePolicy::Enabled, IrCacheLimits::default(), CommunityPolicy::ForceRecompute).unwrap();
            assert!(matches!(r3.outcome, PublishOutcome::Published { generation_id: 2, .. }));
            assert_eq!(r3.cache_stats.load_outcome, CacheLoadOutcome::Hit);
            assert_eq!(r3.cache_stats.files_reparsed, 0);
            // Step 4: Admitted edit -> Gen 3
            fs::write(ws.join("S1.swift"), &s1_g2).unwrap();
            let r4 = GraphPublisher::publish_worktree_with_scan_options(&ws, &gr, &PublishOptions::default(), &mut PublishHooks::default(), sw_scan).unwrap();
            let PublishOutcome::Published { generation_id: 3, manifest: m3 } = &r4.outcome else { panic!("PUB-01 g3"); };
            assert_eq!(m3.dirty_sig_hex, "90232de39ec1df632c4cad2d0108c258");
            assert_eq!(r4.cache_stats.files_reparsed, 1);
            let idx3 = fs::read(lay.worktree_dir.join(&m3.snapshot_file)).unwrap();
            assert!(OwnedCsrView::from_bytes(&idx3).is_ok());
            assert_eq!(m3.payload_blake3, hex::encode(blake3::hash(&idx3[PREAMBLE_SIZE..]).as_bytes()));
        }
        // SW-PUB-02
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws2"); let gr = tmp.path().join("gr2");
            fs::create_dir_all(&ws).unwrap();
            let good_bytes_b: &[u8] = &[112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 103, 111, 111, 100, 70, 110, 40, 41, 32, 123, 125, 10];
            fs::write(ws.join("Good.swift"), good_bytes_b).unwrap();
            let g1 = GraphPublisher::publish_worktree_with_scan_options(&ws, &gr, &PublishOptions::default(), &mut PublishHooks::default(), sw_scan).unwrap();
            let PublishOutcome::Published { manifest: mc, .. } = &g1.outcome else { panic!("PUB-02 clean"); };
            assert_eq!(mc.dirty_sig_hex, "9e6eaefde1d14e17fb2fd5bdd95e0c52");
            let bom_bytes_b: &[u8] = &[239u8, 187, 191, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 98, 111, 109, 70, 110, 40, 41, 32, 123, 125, 10];
            fs::write(ws.join("Bom.swift"), bom_bytes_b).unwrap();
            let g2 = GraphPublisher::publish_worktree_with_scan_options(&ws, &gr, &PublishOptions::default(), &mut PublishHooks::default(), sw_scan).unwrap();
            let PublishOutcome::Published { generation_id: 2, manifest: mt } = &g2.outcome else { panic!("PUB-02 tainted"); };
            assert_eq!(mt.dirty_sig_hex, "4aaa44b6064953e321be7e70340bb58a");
            assert_ne!(mc.dirty_sig_hex, mt.dirty_sig_hex);
        }
        // SW-PUB-03 (Clarifications A & B + CORR-03 publish rebuild + CORR-06a/b UnsafePath + recovery; S1-B erratum on rebuilt S1)
        {
            for case_id in ["CORR-01", "CORR-01b-MIXED", "CORR-02a", "CORR-02b"] {
                let tmp = TempDir::new().unwrap();
                let ws = tmp.path().join("ws"); let gr = tmp.path().join("gr");
                fs::create_dir_all(&ws).unwrap();
                fs::write(ws.join("S1.swift"), &s1).unwrap();
                GraphPublisher::publish_worktree_with_full_options(&ws, &gr, &PublishOptions::default(), &mut PublishHooks::default(), sw_scan, CachePolicy::Enabled, IrCacheLimits::default(), CommunityPolicy::ForceRecompute).unwrap();
                let lay = GraphPublisher::layout_for_worktree(&ws, &gr).unwrap();
                let row = {
                    let mut lock = WorktreeCacheBuildLock::open(&lay).unwrap();
                    let guard = lock.acquire().unwrap();
                    let db = IrCacheDb::open_existing(&lay, IrCacheLimits::default(), &guard).unwrap().unwrap();
                    db.load_snapshot_v2().unwrap().unwrap().files.into_iter().next().unwrap()
                };
                let mut bad_p = row.parsed_payload.clone();
                let mut bad_r = row.resolved_payload.clone();
                match case_id {
                    "CORR-01" => {
                        bad_p[8..12].copy_from_slice(&1u32.to_le_bytes());
                        bad_r[8..12].copy_from_slice(&1u32.to_le_bytes());
                    }
                    "CORR-01b-MIXED" => {
                        bad_p[8..12].copy_from_slice(&1u32.to_le_bytes());
                    }
                    "CORR-02a" => bad_p[0..8].copy_from_slice(b"BADSWIRV"),
                    _ => bad_p.truncate(12),
                }
                let p_b3 = framed_blob_b3(b"PARSED", &row.rel_path, &row.partition, &row.content_blake3, &row.body_fp, &row.file_resolution_fp, &row.resolution_fp, &row.parse_status, &row.resolution_completeness, &bad_p);
                let r_b3 = framed_blob_b3(b"RESOLVED", &row.rel_path, &row.partition, &row.content_blake3, &row.body_fp, &row.file_resolution_fp, &row.resolution_fp, &row.parse_status, &row.resolution_completeness, &bad_r);
                let out = Command::new("python3").arg("-c").arg("import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.execute('UPDATE cached_files SET parsed_payload=?, parsed_payload_blake3=?, resolved_payload=?, resolved_payload_blake3=? WHERE rel_path=?', (bytes.fromhex(sys.argv[2]), sys.argv[3], bytes.fromhex(sys.argv[4]), sys.argv[5], 'S1.swift')); c.commit(); c.close()").arg(&lay.ir_cache_file).arg(hex::encode(&bad_p)).arg(&p_b3).arg(hex::encode(&bad_r)).arg(&r_b3).output().unwrap();
                assert!(out.status.success());
                let rec = GraphPublisher::publish_worktree_with_full_options(&ws, &gr, &PublishOptions::default(), &mut PublishHooks::default(), sw_scan, CachePolicy::Enabled, IrCacheLimits::default(), CommunityPolicy::ForceRecompute).unwrap();
                let exp_load = if case_id == "CORR-01" { CacheLoadOutcome::IncompatibleReset } else { CacheLoadOutcome::CorruptReset };
                assert_eq!(rec.cache_stats.load_outcome, exp_load, "{case_id}");
                assert_eq!(rec.cache_stats.reset_count, 1, "{case_id}");
                assert_eq!(rec.cache_stats.files_reparsed, 1, "{case_id}");
                let PublishOutcome::Published { manifest: rec_m, .. } = &rec.outcome else { panic!("{case_id} rebuild"); };
                assert_eq!(rec_m.edge_count, 0);
                let rec_mmap = unsafe { MmapCsrView::open_latest(&lay) }.unwrap();
                assert_eq!(rec_mmap.file_capability("S1.swift").unwrap().unresolved_references, 1);
                let hit = GraphPublisher::publish_worktree_with_full_options(&ws, &gr, &PublishOptions::default(), &mut PublishHooks::default(), sw_scan, CachePolicy::Enabled, IrCacheLimits::default(), CommunityPolicy::ForceRecompute).unwrap();
                assert_eq!(hit.cache_stats.load_outcome, CacheLoadOutcome::Hit, "{case_id}");
                assert_eq!(hit.cache_stats.files_reparsed, 0, "{case_id}");
            }
            // CORR-03
            {
                let tmp = TempDir::new().unwrap();
                let ws_t = tmp.path().join("ws_t"); let gr_t = tmp.path().join("gr_t");
                let ws_c = tmp.path().join("ws_c"); let gr_c = tmp.path().join("gr_c");
                fs::create_dir_all(&ws_t).unwrap(); fs::create_dir_all(&ws_c).unwrap();
                let g_b: &[u8] = &[112u8, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 103, 111, 111, 100, 70, 110, 40, 41, 32, 123, 125, 10];
                let b_b: &[u8] = &[239u8, 187, 191, 112, 114, 105, 118, 97, 116, 101, 32, 102, 117, 110, 99, 32, 98, 111, 109, 70, 110, 40, 41, 32, 123, 125, 10];
                fs::write(ws_t.join("Good.swift"), g_b).unwrap();
                fs::write(ws_t.join("Good2.swift"), b"private func g2() {}\n").unwrap();
                fs::write(ws_t.join("Bom.swift"), b_b).unwrap();
                fs::write(ws_c.join("Good.swift"), g_b).unwrap();
                fs::write(ws_c.join("Good2.swift"), b"private func g2() {}\n").unwrap();
                GraphPublisher::publish_worktree_with_full_options(&ws_t, &gr_t, &PublishOptions::default(), &mut PublishHooks::default(), sw_scan, CachePolicy::Enabled, IrCacheLimits::default(), CommunityPolicy::ForceRecompute).unwrap();
                let lay_t = GraphPublisher::layout_for_worktree(&ws_t, &gr_t).unwrap();
                let tainted_row = {
                    let mut lock = WorktreeCacheBuildLock::open(&lay_t).unwrap();
                    let guard = lock.acquire().unwrap();
                    let db = IrCacheDb::open_existing(&lay_t, IrCacheLimits::default(), &guard).unwrap().unwrap();
                    db.load_snapshot_v2().unwrap().unwrap().files.into_iter().find(|r| r.rel_path == "Good2.swift").unwrap()
                };
                GraphPublisher::publish_worktree_with_full_options(&ws_c, &gr_c, &PublishOptions::default(), &mut PublishHooks::default(), sw_scan, CachePolicy::Enabled, IrCacheLimits::default(), CommunityPolicy::ForceRecompute).unwrap();
                let lay_c = GraphPublisher::layout_for_worktree(&ws_c, &gr_c).unwrap();
                let out = Command::new("python3").arg("-c").arg("import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.execute('UPDATE cached_files SET resolved_payload=?, resolved_payload_blake3=? WHERE rel_path=?', (bytes.fromhex(sys.argv[2]), sys.argv[3], 'Good2.swift')); c.commit(); c.close()").arg(&lay_c.ir_cache_file).arg(hex::encode(&tainted_row.resolved_payload)).arg(&tainted_row.resolved_payload_blake3).output().unwrap();
                assert!(out.status.success());
                let rec3 = GraphPublisher::publish_worktree_with_full_options(&ws_c, &gr_c, &PublishOptions::default(), &mut PublishHooks::default(), sw_scan, CachePolicy::Enabled, IrCacheLimits::default(), CommunityPolicy::ForceRecompute).unwrap();
                assert_eq!(rec3.cache_stats.load_outcome, CacheLoadOutcome::CorruptReset);
                assert_eq!(rec3.cache_stats.reset_count, 1);
                assert_eq!(rec3.cache_stats.files_reparsed, 2);
                let hit3 = GraphPublisher::publish_worktree_with_full_options(&ws_c, &gr_c, &PublishOptions::default(), &mut PublishHooks::default(), sw_scan, CachePolicy::Enabled, IrCacheLimits::default(), CommunityPolicy::ForceRecompute).unwrap();
                assert_eq!(hit3.cache_stats.load_outcome, CacheLoadOutcome::Hit);
                assert_eq!(hit3.cache_stats.files_reparsed, 0);
            }
            // CORR-04, 05a, 05b, 07 (CSR)
            let mut m1 = BTreeMap::new(); m1.insert("S1.swift".to_string(), s1.clone());
            let sb = SwiftGraphBuilder::build_from_sources(&m1);
            let mut snap = compile_graph_ir_to_csr(sb.graph(), CsrHeaderMetadata { generation_id: 1, git_oid_len: 0, git_head_oid: [0u8; 32], dirty_sig: [0u8; 16], built_at_unix: 0 }).unwrap();
            snap.files[0].kind = 19;
            let (b04, _) = serialize_framed_snapshot(&snap).unwrap();
            assert!(matches!(OwnedCsrView::from_bytes(&b04), Err(SnapshotValidationError::InvalidFileKind(19))));
            snap.files[0].kind = FileKind::Swift as u8;
            snap.file_capabilities[0].language = 1;
            let (b05a, _) = serialize_framed_snapshot(&snap).unwrap();
            assert!(matches!(OwnedCsrView::from_bytes(&b05a), Err(SnapshotValidationError::FileKindCapabilityMismatch { file_kind: 18, capability_language: 1, .. })));
            snap.file_capabilities[0].language = 12;
            snap.file_capabilities[0].call_graph = 12;
            let (b05b, _) = serialize_framed_snapshot(&snap).unwrap();
            assert!(matches!(OwnedCsrView::from_bytes(&b05b), Err(SnapshotValidationError::FileKindCapabilityMismatch { file_kind: 18, capability_language: 12, .. })));
            snap.file_capabilities[0].call_graph = 13;
            let (mut b07, _) = serialize_framed_snapshot(&snap).unwrap();
            b07[PREAMBLE_SIZE + 8] ^= 0xFF;
            assert!(matches!(OwnedCsrView::from_bytes(&b07), Err(SnapshotValidationError::PayloadBlake3Mismatch)));
            // CORR-06a & CORR-06b (Unix symlink security + exact UnsafePath classification + recovery)
            #[cfg(unix)]
            {
                use std::os::unix::fs::symlink;
                let tmp = TempDir::new().unwrap();
                let ws = tmp.path().join("ws6"); let gr = tmp.path().join("gr6");
                let ext_f = tmp.path().join("ext_target.jevidx");
                fs::create_dir_all(&ws).unwrap();
                fs::write(ws.join("S1.swift"), &s1).unwrap();
                fs::write(&ext_f, b"fake").unwrap();
                let pub_res = GraphPublisher::publish_worktree_with_full_options(&ws, &gr, &PublishOptions::default(), &mut PublishHooks::default(), sw_scan, CachePolicy::Enabled, IrCacheLimits::default(), CommunityPolicy::ForceRecompute).unwrap();
                let PublishOutcome::Published { manifest: m6, .. } = &pub_res.outcome else { panic!("CORR-06a"); };
                let lay = GraphPublisher::layout_for_worktree(&ws, &gr).unwrap();
                let snap_p = lay.worktree_dir.join(&m6.snapshot_file);
                fs::remove_file(&snap_p).unwrap();
                symlink(&ext_f, &snap_p).unwrap();
                let open_err = unsafe { MmapCsrView::open_latest(&lay) };
                assert!(matches!(open_err, Err(GraphOpenError::Storage(StorageError::UnsafePath(_)))));
                fs::remove_file(&snap_p).unwrap();
                let rec_snap = GraphPublisher::publish_worktree_with_full_options(&ws, &gr, &PublishOptions::default(), &mut PublishHooks::default(), sw_scan, CachePolicy::Enabled, IrCacheLimits::default(), CommunityPolicy::ForceRecompute).unwrap();
                assert!(matches!(rec_snap.outcome, PublishOutcome::Published { generation_id: 2, .. }));
                let mmap_ok = unsafe { MmapCsrView::open_latest(&lay) }.unwrap();
                assert_eq!(mmap_ok.file_capability("S1.swift").unwrap().call_graph, "swift_ast_v2_same_file");
                fs::remove_file(&lay.ir_cache_file).unwrap();
                let ext_db = tmp.path().join("ext.sqlite");
                fs::write(&ext_db, b"").unwrap();
                symlink(&ext_db, &lay.ir_cache_file).unwrap();
                let err6b = GraphPublisher::publish_worktree_with_full_options(&ws, &gr, &PublishOptions::default(), &mut PublishHooks::default(), sw_scan, CachePolicy::Enabled, IrCacheLimits::default(), CommunityPolicy::ForceRecompute);
                assert!(matches!(err6b, Err(PublishError::Storage(StorageError::UnsafePath { .. }))));
                fs::remove_file(&lay.ir_cache_file).unwrap();
                let clean = GraphPublisher::publish_worktree_with_full_options(&ws, &gr, &PublishOptions::default(), &mut PublishHooks::default(), sw_scan, CachePolicy::Enabled, IrCacheLimits::default(), CommunityPolicy::ForceRecompute).unwrap();
                assert_eq!(clean.cache_stats.write_status, CacheWriteStatus::Written);
                let warm_ok = GraphPublisher::publish_worktree_with_scan_options(&ws, &gr, &PublishOptions::default(), &mut PublishHooks::default(), sw_scan).unwrap();
                assert!(matches!(warm_ok.outcome, PublishOutcome::ReusedExisting { .. }));
            }
        }
        // SW-PUB-04 (Kotlin + Swift coexistence; S1-B erratum: 10 nodes, 3 Kotlin edges, 0 Swift edges, 1 S1 unresolved)
        #[cfg(feature = "lang-kotlin")]
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws4"); let gr = tmp.path().join("gr4");
            fs::create_dir_all(ws.join("src/main/kotlin/app")).unwrap();
            let kt_prov_b: &[u8] = &[112u8, 97, 99, 107, 97, 103, 101, 32, 97, 112, 112, 10, 111, 112, 101, 110, 32, 99, 108, 97, 115, 115, 32, 66, 97, 115, 101, 10, 105, 110, 116, 101, 114, 102, 97, 99, 101, 32, 65, 112, 105, 10, 102, 117, 110, 32, 112, 117, 98, 40, 41, 32, 123, 125, 10];
            let kt_use_b: &[u8] = &[112u8, 97, 99, 107, 97, 103, 101, 32, 97, 112, 112, 10, 99, 108, 97, 115, 115, 32, 83, 117, 98, 32, 58, 32, 66, 97, 115, 101, 40, 41, 44, 32, 65, 112, 105, 10, 102, 117, 110, 32, 103, 111, 40, 41, 32, 123, 10, 32, 32, 32, 32, 112, 117, 98, 40, 41, 10, 125, 10];
            fs::write(ws.join("src/main/kotlin/app/Prov.kt"), kt_prov_b).unwrap();
            fs::write(ws.join("src/main/kotlin/app/Use.kt"), kt_use_b).unwrap();
            fs::write(ws.join("S1.swift"), &s1).unwrap();
            let mask = LANG_MASK_KOTLIN | LANG_MASK_SWIFT;
            let opts = ScanOptions { enabled_langs_mask: mask, ..ScanOptions::default() };
            let r1 = GraphPublisher::publish_worktree_with_full_options(&ws, &gr, &PublishOptions::default(), &mut PublishHooks::default(), opts, CachePolicy::Enabled, IrCacheLimits::default(), CommunityPolicy::ForceRecompute).unwrap();
            let PublishOutcome::Published { generation_id: 1, manifest: m4 } = &r1.outcome else { panic!("PUB-04"); };
            assert_eq!(m4.dirty_sig_hex, "3fa09c834d30996a9b0da55dc970c5e5");
            assert_eq!(m4.file_count, 3);
            assert_eq!(m4.node_count, 10);
            assert_eq!(m4.edge_count, 3);
            assert_eq!(r1.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
            assert_eq!(r1.cache_stats.write_status, CacheWriteStatus::Written);
            let lay = GraphPublisher::layout_for_worktree(&ws, &gr).unwrap();
            let idx4 = fs::read(lay.worktree_dir.join(&m4.snapshot_file)).unwrap();
            let owned = OwnedCsrView::from_bytes(&idx4).unwrap();
            let mmap = unsafe { MmapCsrView::open_latest(&lay) }.unwrap();
            assert_eq!(FileKind::from_rel_path("src/main/kotlin/app/Prov.kt"), FileKind::Kotlin);
            assert_eq!(FileKind::from_rel_path("src/main/kotlin/app/Use.kt"), FileKind::Kotlin);
            assert_eq!(FileKind::from_rel_path("S1.swift"), FileKind::Swift);
            assert_eq!(mmap.file_capability("S1.swift").unwrap().language, "swift");
            assert_eq!(mmap.file_capability("S1.swift").unwrap().unresolved_references, 1);
            assert_eq!(mmap.file_capability("src/main/kotlin/app/Prov.kt").unwrap().language, "kotlin");
            assert_eq!(owned.file_capability("S1.swift"), mmap.file_capability("S1.swift"));
            assert_eq!(owned.file_capability("src/main/kotlin/app/Prov.kt"), mmap.file_capability("src/main/kotlin/app/Prov.kt"));
            let wb4 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
            assert_eq!(wb4.graph().nodes.len(), 10);
            assert_eq!(wb4.graph().edges.len(), 3);
            assert_eq!(wb4.graph().edges.iter().filter(|e| e.provenance.site_file.ends_with(".kt")).count(), 3);
            assert_eq!(wb4.graph().edges.iter().filter(|e| e.provenance.site_file.ends_with(".swift")).count(), 0);
            assert_eq!(wb4.graph().edges.iter().filter(|e| wb4.graph().nodes.get(&e.src).unwrap().file_path.ends_with(".swift") != wb4.graph().nodes.get(&e.dst).unwrap().file_path.ends_with(".swift")).count(), 0);
            assert!(wb4.swift_partition_graph_for_test().unwrap().dependencies.forward_deps.is_empty());
            assert!(wb4.swift_partition_graph_for_test().unwrap().dependencies.unresolved_module_waiters.is_empty());
            let r2 = GraphPublisher::publish_worktree_with_full_options(&ws, &gr, &PublishOptions::default(), &mut PublishHooks::default(), opts, CachePolicy::Enabled, IrCacheLimits::default(), CommunityPolicy::ForceRecompute).unwrap();
            assert_eq!(r2.cache_stats.load_outcome, CacheLoadOutcome::Hit);
            assert_eq!(r2.cache_stats.files_reparsed, 0);
        }
        // SW-PUB-05 (Mixed Swift + C .h isolation & C-only dirty sig preservation; S1-B erratum: 2 C edges, 0 Swift edges, 1 S1 unresolved)
        #[cfg(feature = "lang-c")]
        {
            let tmp = TempDir::new().unwrap();
            let ws_c = tmp.path().join("ws_c"); let ws_mix = tmp.path().join("ws_mix"); let gr_mix = tmp.path().join("gr_mix");
            fs::create_dir_all(&ws_c).unwrap(); fs::create_dir_all(&ws_mix).unwrap();
            let pub5_c_api_b: &[u8] = &[105u8, 110, 116, 32, 115, 118, 99, 40, 105, 110, 116, 32, 120, 41, 59, 10];
            let pub5_c_main_b: &[u8] = &[35u8, 105, 110, 99, 108, 117, 100, 101, 32, 34, 97, 112, 105, 46, 104, 34, 10, 105, 110, 116, 32, 115, 118, 99, 40, 105, 110, 116, 32, 120, 41, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 120, 59, 32, 125, 10, 105, 110, 116, 32, 114, 117, 110, 40, 118, 111, 105, 100, 41, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 115, 118, 99, 40, 49, 41, 59, 32, 125, 10];
            fs::write(ws_c.join("api.h"), pub5_c_api_b).unwrap();
            fs::write(ws_c.join("main.c"), pub5_c_main_b).unwrap();
            fs::write(ws_mix.join("api.h"), pub5_c_api_b).unwrap();
            fs::write(ws_mix.join("main.c"), pub5_c_main_b).unwrap();
            fs::write(ws_mix.join("S1.swift"), &s1).unwrap();
            let c_only_opts = ScanOptions { enabled_langs_mask: LANG_MASK_C, ..ScanOptions::default() };
            let sc_c = scan_workspace_worktree_with_options(&ws_c, &ScanHooks::default(), c_only_opts).unwrap();
            assert_eq!(hex::encode(sc_c.digest.dirty_sig), "4c588d6cd1a9c066fe0333b401368993");
            let mix_opts = ScanOptions { enabled_langs_mask: LANG_MASK_C | LANG_MASK_SWIFT, ..ScanOptions::default() };
            let sc_c_2176 = scan_workspace_worktree_with_options(&ws_c, &ScanHooks::default(), mix_opts).unwrap();
            assert_eq!(hex::encode(sc_c_2176.digest.dirty_sig), "edf7a839bf467804358dfc924f109a3d");
            let pr = GraphPublisher::publish_worktree_with_scan_options(&ws_mix, &gr_mix, &PublishOptions::default(), &mut PublishHooks::default(), mix_opts).unwrap();
            let PublishOutcome::Published { manifest: mm, .. } = &pr.outcome else { panic!("PUB-05"); };
            assert_eq!(mm.dirty_sig_hex, "c933a030e28bc01dec2eb30e7852b611");
            let lay = GraphPublisher::layout_for_worktree(&ws_mix, &gr_mix).unwrap();
            let view = unsafe { MmapCsrView::open_latest(&lay) }.unwrap();
            assert_eq!(view.file_capability("api.h").unwrap().language, "c");
            assert_eq!(view.file_capability("main.c").unwrap().language, "c");
            assert_eq!(view.file_capability("S1.swift").unwrap().language, "swift");
            assert_eq!(view.file_capability("S1.swift").unwrap().unresolved_references, 1);
            let idx = fs::read(lay.worktree_dir.join(&mm.snapshot_file)).unwrap();
            let owned = OwnedCsrView::from_bytes(&idx).unwrap();
            assert_eq!(FileKind::from_rel_path("api.h"), FileKind::CHeader);
            assert_eq!(FileKind::from_rel_path("main.c"), FileKind::C);
            assert_eq!(FileKind::from_rel_path("S1.swift"), FileKind::Swift);
            assert_eq!(owned.edge_count(), 2);
            let wb_mix = WorkspaceGraphBuilder::build_full_from_dir(&ws_mix).unwrap();
            assert_eq!(wb_mix.graph().edges.len(), 2);
            assert_eq!(wb_mix.graph().edges.iter().filter(|e| !e.provenance.site_file.ends_with(".swift")).count(), 2);
            let swift_nodes_for_dot_h = wb_mix.graph().nodes.values().filter(|n| n.file_path.ends_with(".h") && n.ast_v2_fp.as_deref().is_some_and(|fp| fp.starts_with("ast-v2:swift:"))).count();
            assert_eq!(swift_nodes_for_dot_h, 0);
            let cross_lang_edges = wb_mix.graph().edges.iter().filter(|ge| {
                let s_sw = wb_mix.graph().nodes.get(&ge.src).is_some_and(|n| n.file_path.ends_with(".swift"));
                let d_sw = wb_mix.graph().nodes.get(&ge.dst).is_some_and(|n| n.file_path.ends_with(".swift"));
                s_sw != d_sw
            }).count();
            assert_eq!(cross_lang_edges, 0);
        }
    }

#[cfg(all(feature = "tier1a-langs", feature = "tier1b-langs", feature = "tier2-langs"))]
    #[test]
    fn p2c2_swift_pub_06_all_11_historical_witnesses() {
        struct HistWit {
            lang: &'static str,
            scan_mask: u32,
            exp_lang_field: &'static str,
            exp_call_graph: &'static str,
            exp_kind: FileKind,
            primary_rel: &'static str,
            files: &'static [(&'static str, &'static [u8])],
            src_key: &'static str,
            dst_key: &'static str,
            exp_prov: EdgeProvenanceKind,
            site_line: u32,
        }
        const HIST_PYTHON_FILES: &[(&str, &[u8])] = &[
            ("app.py", &[102u8, 114, 111, 109, 32, 115, 118, 99, 32, 105, 109, 112, 111, 114, 116, 32, 104, 101, 108, 112, 101, 114, 10, 10, 100, 101, 102, 32, 114, 117, 110, 40, 41, 58, 10, 32, 32, 32, 32, 114, 101, 116, 117, 114, 110, 32, 104, 101, 108, 112, 101, 114, 40, 41, 10]),
            ("svc.py", &[100u8, 101, 102, 32, 104, 101, 108, 112, 101, 114, 40, 41, 58, 10, 32, 32, 32, 32, 114, 101, 116, 117, 114, 110, 32, 49, 10]),
        ];
        const HIST_TYPESCRIPT_FILES: &[(&str, &[u8])] = &[
            ("app.ts", &[105u8, 109, 112, 111, 114, 116, 32, 123, 32, 104, 101, 108, 112, 101, 114, 32, 125, 32, 102, 114, 111, 109, 32, 39, 46, 47, 115, 118, 99, 39, 59, 10, 101, 120, 112, 111, 114, 116, 32, 102, 117, 110, 99, 116, 105, 111, 110, 32, 114, 117, 110, 40, 41, 58, 32, 110, 117, 109, 98, 101, 114, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 104, 101, 108, 112, 101, 114, 40, 41, 59, 32, 125, 10]),
            ("svc.ts", &[101u8, 120, 112, 111, 114, 116, 32, 102, 117, 110, 99, 116, 105, 111, 110, 32, 104, 101, 108, 112, 101, 114, 40, 41, 58, 32, 110, 117, 109, 98, 101, 114, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 59, 32, 125, 10]),
        ];
        const HIST_JAVASCRIPT_FILES: &[(&str, &[u8])] = &[
            ("app.js", &[105u8, 109, 112, 111, 114, 116, 32, 123, 32, 104, 101, 108, 112, 101, 114, 32, 125, 32, 102, 114, 111, 109, 32, 39, 46, 47, 115, 118, 99, 46, 106, 115, 39, 59, 10, 101, 120, 112, 111, 114, 116, 32, 102, 117, 110, 99, 116, 105, 111, 110, 32, 114, 117, 110, 40, 41, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 104, 101, 108, 112, 101, 114, 40, 41, 59, 32, 125, 10]),
            ("svc.js", &[101u8, 120, 112, 111, 114, 116, 32, 102, 117, 110, 99, 116, 105, 111, 110, 32, 104, 101, 108, 112, 101, 114, 40, 41, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 59, 32, 125, 10]),
        ];
        const HIST_RUST_FILES: &[(&str, &[u8])] = &[
            ("src/lib.rs", &[109u8, 111, 100, 32, 115, 118, 99, 59, 10, 117, 115, 101, 32, 115, 118, 99, 58, 58, 104, 101, 108, 112, 101, 114, 59, 10, 112, 117, 98, 32, 102, 110, 32, 114, 117, 110, 40, 41, 32, 45, 62, 32, 105, 51, 50, 32, 123, 32, 104, 101, 108, 112, 101, 114, 40, 41, 32, 125, 10]),
            ("src/svc.rs", &[112u8, 117, 98, 32, 102, 110, 32, 104, 101, 108, 112, 101, 114, 40, 41, 32, 45, 62, 32, 105, 51, 50, 32, 123, 32, 49, 32, 125, 10]),
        ];
        const HIST_GO_FILES: &[(&str, &[u8])] = &[
            ("go.mod", &[109u8, 111, 100, 117, 108, 101, 32, 101, 120, 97, 109, 112, 108, 101, 46, 99, 111, 109, 47, 97, 112, 112, 10, 103, 111, 32, 49, 46, 50, 49, 10]),
            ("main.go", &[112u8, 97, 99, 107, 97, 103, 101, 32, 109, 97, 105, 110, 10, 102, 117, 110, 99, 32, 104, 101, 108, 112, 101, 114, 40, 41, 32, 105, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 32, 125, 10, 102, 117, 110, 99, 32, 114, 117, 110, 40, 41, 32, 105, 110, 116, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 104, 101, 108, 112, 101, 114, 40, 41, 32, 125, 10]),
        ];
        const HIST_JAVA_FILES: &[(&str, &[u8])] = &[
            ("App.java", &[112u8, 97, 99, 107, 97, 103, 101, 32, 97, 112, 112, 59, 10, 112, 117, 98, 108, 105, 99, 32, 99, 108, 97, 115, 115, 32, 65, 112, 112, 32, 123, 10, 32, 32, 32, 32, 115, 116, 97, 116, 105, 99, 32, 105, 110, 116, 32, 104, 101, 108, 112, 101, 114, 40, 41, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 59, 32, 125, 10, 32, 32, 32, 32, 115, 116, 97, 116, 105, 99, 32, 105, 110, 116, 32, 114, 117, 110, 40, 41, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 104, 101, 108, 112, 101, 114, 40, 41, 59, 32, 125, 10, 125, 10]),
        ];
        const HIST_CSHARP_FILES: &[(&str, &[u8])] = &[
            ("App.cs", &[110u8, 97, 109, 101, 115, 112, 97, 99, 101, 32, 65, 112, 112, 32, 123, 10, 32, 32, 32, 32, 112, 117, 98, 108, 105, 99, 32, 99, 108, 97, 115, 115, 32, 83, 118, 99, 32, 123, 10, 32, 32, 32, 32, 32, 32, 32, 32, 112, 117, 98, 108, 105, 99, 32, 115, 116, 97, 116, 105, 99, 32, 105, 110, 116, 32, 72, 101, 108, 112, 101, 114, 40, 41, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 49, 59, 32, 125, 10, 32, 32, 32, 32, 32, 32, 32, 32, 112, 117, 98, 108, 105, 99, 32, 115, 116, 97, 116, 105, 99, 32, 105, 110, 116, 32, 82, 117, 110, 40, 41, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 72, 101, 108, 112, 101, 114, 40, 41, 59, 32, 125, 10, 32, 32, 32, 32, 125, 10, 125, 10]),
        ];
        const HIST_BASH_FILES: &[(&str, &[u8])] = &[
            ("main.sh", &[35u8, 33, 47, 117, 115, 114, 47, 98, 105, 110, 47, 101, 110, 118, 32, 98, 97, 115, 104, 10, 104, 101, 108, 112, 101, 114, 40, 41, 32, 123, 32, 101, 99, 104, 111, 32, 111, 107, 59, 32, 125, 10, 114, 117, 110, 40, 41, 32, 123, 32, 104, 101, 108, 112, 101, 114, 59, 32, 125, 10]),
        ];
        const HIST_C_FILES: &[(&str, &[u8])] = &[
            ("api.h", &[105u8, 110, 116, 32, 115, 118, 99, 40, 105, 110, 116, 32, 120, 41, 59, 10]),
            ("main.c", &[35u8, 105, 110, 99, 108, 117, 100, 101, 32, 34, 97, 112, 105, 46, 104, 34, 10, 105, 110, 116, 32, 115, 118, 99, 40, 105, 110, 116, 32, 120, 41, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 120, 59, 32, 125, 10, 105, 110, 116, 32, 114, 117, 110, 40, 118, 111, 105, 100, 41, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 115, 118, 99, 40, 49, 41, 59, 32, 125, 10]),
        ];
        const HIST_CPP_FILES: &[(&str, &[u8])] = &[
            ("cpp_api.hpp", &[105u8, 110, 116, 32, 99, 112, 112, 95, 102, 110, 40, 105, 110, 116, 32, 120, 41, 59, 10]),
            ("cpp_main.cpp", &[35u8, 105, 110, 99, 108, 117, 100, 101, 32, 34, 99, 112, 112, 95, 97, 112, 105, 46, 104, 112, 112, 34, 10, 105, 110, 116, 32, 99, 112, 112, 95, 102, 110, 40, 105, 110, 116, 32, 120, 41, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 120, 59, 32, 125, 10, 105, 110, 116, 32, 99, 112, 112, 95, 114, 117, 110, 40, 41, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 99, 112, 112, 95, 102, 110, 40, 49, 41, 59, 32, 125, 10]),
        ];
        const HIST_KT_FILES: &[(&str, &[u8])] = &[
            ("src/main/kotlin/app/Prov.kt", &[112u8, 97, 99, 107, 97, 103, 101, 32, 97, 112, 112, 10, 111, 112, 101, 110, 32, 99, 108, 97, 115, 115, 32, 66, 97, 115, 101, 10, 105, 110, 116, 101, 114, 102, 97, 99, 101, 32, 65, 112, 105, 10, 102, 117, 110, 32, 112, 117, 98, 40, 41, 32, 123, 125, 10]),
            ("src/main/kotlin/app/Use.kt", &[112u8, 97, 99, 107, 97, 103, 101, 32, 97, 112, 112, 10, 99, 108, 97, 115, 115, 32, 83, 117, 98, 32, 58, 32, 66, 97, 115, 101, 40, 41, 44, 32, 65, 112, 105, 10, 102, 117, 110, 32, 103, 111, 40, 41, 32, 123, 10, 32, 32, 32, 32, 112, 117, 98, 40, 41, 10, 125, 10]),
        ];
        let witnesses = vec![
            HistWit { lang: "python", scan_mask: LANG_MASK_PYTHON, exp_lang_field: "python", exp_call_graph: "python_ast_v2_cross_file", exp_kind: FileKind::Python, primary_rel: "app.py", files: HIST_PYTHON_FILES, src_key: "app.py::run#function", dst_key: "svc.py::helper#function", exp_prov: EdgeProvenanceKind::ImportedDirectCall, site_line: 4 },
            HistWit { lang: "typescript", scan_mask: LANG_MASK_TYPESCRIPT, exp_lang_field: "typescript", exp_call_graph: "typescript_ast_v2_cross_file", exp_kind: FileKind::TypeScript, primary_rel: "app.ts", files: HIST_TYPESCRIPT_FILES, src_key: "app.ts::run#function", dst_key: "svc.ts::helper#function", exp_prov: EdgeProvenanceKind::ImportedDirectCall, site_line: 2 },
            HistWit { lang: "javascript", scan_mask: LANG_MASK_JAVASCRIPT, exp_lang_field: "javascript", exp_call_graph: "javascript_ast_v2_cross_file", exp_kind: FileKind::JavaScript, primary_rel: "app.js", files: HIST_JAVASCRIPT_FILES, src_key: "app.js::run#function", dst_key: "svc.js::helper#function", exp_prov: EdgeProvenanceKind::ImportedDirectCall, site_line: 2 },
            HistWit { lang: "rust", scan_mask: LANG_MASK_RUST, exp_lang_field: "rust", exp_call_graph: "rust_ast_v2_cross_file", exp_kind: FileKind::Rust, primary_rel: "src/lib.rs", files: HIST_RUST_FILES, src_key: "src/lib.rs::run#function", dst_key: "src/svc.rs::helper#function", exp_prov: EdgeProvenanceKind::ImportedDirectCall, site_line: 3 },
            HistWit { lang: "go", scan_mask: LANG_MASK_GO, exp_lang_field: "go", exp_call_graph: "go_ast_v2_cross_file", exp_kind: FileKind::Go, primary_rel: "main.go", files: HIST_GO_FILES, src_key: "main.go::run#function", dst_key: "main.go::helper#function", exp_prov: EdgeProvenanceKind::LexicalDirectCall, site_line: 3 },
            HistWit { lang: "java", scan_mask: LANG_MASK_JAVA, exp_lang_field: "java", exp_call_graph: "java_ast_v2_cross_file", exp_kind: FileKind::Java, primary_rel: "App.java", files: HIST_JAVA_FILES, src_key: "App.java::App.run#method#4346a6c95410169c", dst_key: "App.java::App.helper#method#4346a6c95410169c", exp_prov: EdgeProvenanceKind::LexicalDirectCall, site_line: 4 },
            HistWit { lang: "csharp", scan_mask: LANG_MASK_CSHARP, exp_lang_field: "csharp", exp_call_graph: "csharp_ast_v2_cross_file", exp_kind: FileKind::CSharp, primary_rel: "App.cs", files: HIST_CSHARP_FILES, src_key: "App.cs::App.Svc.Run#method#63eb37c69147b32f", dst_key: "App.cs::App.Svc.Helper#method#63eb37c69147b32f", exp_prov: EdgeProvenanceKind::LexicalDirectCall, site_line: 4 },
            HistWit { lang: "bash", scan_mask: LANG_MASK_BASH, exp_lang_field: "bash", exp_call_graph: "bash_ast_v2_cross_file", exp_kind: FileKind::Bash, primary_rel: "main.sh", files: HIST_BASH_FILES, src_key: "main.sh::run#function", dst_key: "main.sh::helper#function", exp_prov: EdgeProvenanceKind::LexicalDirectCall, site_line: 3 },
            HistWit { lang: "c", scan_mask: LANG_MASK_C, exp_lang_field: "c", exp_call_graph: "c_ast_v2_cross_file", exp_kind: FileKind::C, primary_rel: "main.c", files: HIST_C_FILES, src_key: "main.c::run#function", dst_key: "main.c::svc#function", exp_prov: EdgeProvenanceKind::LexicalDirectCall, site_line: 3 },
            HistWit { lang: "cpp", scan_mask: LANG_MASK_CPP, exp_lang_field: "cpp", exp_call_graph: "cpp_ast_v2_cross_file", exp_kind: FileKind::Cpp, primary_rel: "cpp_main.cpp", files: HIST_CPP_FILES, src_key: "cpp_main.cpp::cpp_run#function", dst_key: "cpp_main.cpp::cpp_fn#function", exp_prov: EdgeProvenanceKind::LexicalDirectCall, site_line: 3 },
            HistWit { lang: "kotlin", scan_mask: LANG_MASK_KOTLIN, exp_lang_field: "kotlin", exp_call_graph: "kotlin_ast_v2_cross_file", exp_kind: FileKind::Kotlin, primary_rel: "src/main/kotlin/app/Use.kt", files: HIST_KT_FILES, src_key: "src/main/kotlin/app/Use.kt::go#function#4346a6c95410169c", dst_key: "src/main/kotlin/app/Prov.kt::pub#function#4346a6c95410169c", exp_prov: EdgeProvenanceKind::LexicalDirectCall, site_line: 4 },
        ];
        for wit in witnesses {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws"); let gr = tmp.path().join("gr");
            fs::create_dir_all(&ws).unwrap();
            let mut exp_digests: BTreeMap<String, String> = BTreeMap::new();
            for (rel, bytes) in wit.files {
                let p = ws.join(rel);
                if let Some(par) = p.parent() { fs::create_dir_all(par).unwrap(); }
                fs::write(p, bytes).unwrap();
                if *rel != "go.mod" {
                    exp_digests.insert((*rel).to_string(), hex::encode(blake3::hash(bytes).as_bytes()));
                }
            }
            let scan_opts = ScanOptions { enabled_langs_mask: wit.scan_mask, ..ScanOptions::default() };
            let r1 = GraphPublisher::publish_worktree_with_full_options(&ws, &gr, &PublishOptions::default(), &mut PublishHooks::default(), scan_opts, CachePolicy::Enabled, IrCacheLimits::default(), CommunityPolicy::ForceRecompute).unwrap();
            let PublishOutcome::Published { generation_id: 1, manifest: m1 } = &r1.outcome else { panic!("PUB-06 {} g1", wit.lang); };
            assert_eq!(r1.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss, "{}", wit.lang);
            assert_eq!(r1.cache_stats.write_status, CacheWriteStatus::Written, "{}", wit.lang);
            assert_eq!(r1.cache_stats.files_reparsed, m1.file_count as u64, "{}", wit.lang);
            let lay = GraphPublisher::layout_for_worktree(&ws, &gr).unwrap();
            let idx = fs::read(lay.worktree_dir.join(&m1.snapshot_file)).unwrap();
            assert_eq!(m1.payload_blake3, hex::encode(blake3::hash(&idx[PREAMBLE_SIZE..]).as_bytes()), "{}", wit.lang);
            let owned = OwnedCsrView::from_bytes(&idx).unwrap();
            let mmap = unsafe { MmapCsrView::open_latest(&lay) }.unwrap();
            assert_eq!(FileKind::from_rel_path(wit.primary_rel), wit.exp_kind, "{}", wit.lang);
            let o_cap = owned.file_capability(wit.primary_rel).unwrap();
            let m_cap = mmap.file_capability(wit.primary_rel).unwrap();
            assert_eq!(o_cap, m_cap, "{}", wit.lang);
            assert_eq!(o_cap.language, wit.exp_lang_field, "{}", wit.lang);
            assert_eq!(o_cap.call_graph, wit.exp_call_graph, "{}", wit.lang);
            let o_src = owned.lookup_symbol(wit.src_key).expect("owned src");
            let o_dst = owned.lookup_symbol(wit.dst_key).expect("owned dst");
            let m_src = mmap.lookup_symbol(wit.src_key).expect("mmap src");
            let m_dst = mmap.lookup_symbol(wit.dst_key).expect("mmap dst");
            assert_eq!(owned.outgoing_compact_edges(o_src.id).iter().filter(|e| e.target_node == o_dst.id.0 && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.source_line == wit.site_line).count(), 1, "owned compact Calls {}", wit.lang);
            assert_eq!(mmap.outgoing_compact_edges(m_src.id).iter().filter(|e| e.target_node == m_dst.id.0 && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.source_line == wit.site_line).count(), 1, "mmap compact Calls {}", wit.lang);
            let r2 = GraphPublisher::publish_worktree_with_scan_options(&ws, &gr, &PublishOptions::default(), &mut PublishHooks::default(), scan_opts).unwrap();
            assert!(matches!(r2.outcome, PublishOutcome::ReusedExisting { generation_id: 1, .. }), "{}", wit.lang);
            assert_eq!(r2.cache_stats.files_reparsed, 0, "{}", wit.lang);
            let r3 = GraphPublisher::publish_worktree_with_full_options(&ws, &gr, &PublishOptions::default(), &mut PublishHooks::default(), scan_opts, CachePolicy::Enabled, IrCacheLimits::default(), CommunityPolicy::ForceRecompute).unwrap();
            assert!(matches!(&r3.outcome, PublishOutcome::Published { generation_id: 2, manifest: m2 } if m2.dirty_sig_hex == m1.dirty_sig_hex && m2.node_count == m1.node_count && m2.edge_count == m1.edge_count && m2.file_count == m1.file_count), "{}", wit.lang);
            assert_eq!(r3.cache_stats.load_outcome, CacheLoadOutcome::Hit, "{}", wit.lang);
            assert_eq!(r3.cache_stats.files_reparsed, 0, "{}", wit.lang);
            fs::remove_dir_all(&ws).unwrap();
            let compat = IrCacheCompatKey::current_for_worktree(&lay.worktree_id, wit.scan_mask, RESOLUTION_PROFILE_ID_V1);
            let (hyd_opt, hyd_out, hyd_resets) = IrCache::load_and_hydrate_workspace_for_test(&lay, &compat, IrCacheLimits::default()).unwrap();
            assert_eq!(hyd_out, CacheLoadOutcome::Hit, "{}", wit.lang);
            assert_eq!(hyd_resets, 0, "{}", wit.lang);
            let hyd_ws = hyd_opt.unwrap();
            assert_eq!(hyd_ws.cached_file_digests_for_test(), exp_digests, "{}", wit.lang);
            assert!(hyd_ws.graph().edges.iter().any(|e| e.src == wit.src_key && e.dst == wit.dst_key && e.relation == RelationKind::Calls && e.confidence == Confidence::Extracted && e.provenance.kind == wit.exp_prov && e.provenance.site_file == wit.primary_rel && e.provenance.site_line == wit.site_line), "missing hydrated edge w/ provenance for {}", wit.lang);
            if wit.lang == "kotlin" {
                let kt_syms = [
                    ("src/main/kotlin/app/Prov.kt::<module>#module", "module", true),
                    ("src/main/kotlin/app/Prov.kt::Api#interface", "interface", false),
                    ("src/main/kotlin/app/Prov.kt::Base#class", "class", false),
                    ("src/main/kotlin/app/Prov.kt::pub#function#4346a6c95410169c", "function", false),
                    ("src/main/kotlin/app/Use.kt::<module>#module", "module", true),
                    ("src/main/kotlin/app/Use.kt::Sub#class", "class", false),
                    ("src/main/kotlin/app/Use.kt::go#function#4346a6c95410169c", "function", false),
                ];
                assert_eq!(hyd_ws.graph().nodes.len(), 7, "KT-C02a 7 symbols");
                for (ck, knd, is_m) in kt_syms {
                    let n = hyd_ws.graph().nodes.get(ck).expect("KT-C02a hydrated symbol");
                    assert_eq!(n.kind, knd);
                    assert_eq!(n.identity_kind == NodeIdentityKind::Module, is_m);
                    assert!(owned.lookup_symbol(ck).is_some(), "Owned KT missing {ck}");
                    assert!(mmap.lookup_symbol(ck).is_some(), "Mmap KT missing {ck}");
                }
                let kt_edges = [
                    ("src/main/kotlin/app/Use.kt::Sub#class", "src/main/kotlin/app/Prov.kt::Base#class", RelationKind::Inherits, Confidence::Extracted, EdgeProvenanceKind::ExplicitClassBase, "src/main/kotlin/app/Use.kt", 2),
                    ("src/main/kotlin/app/Use.kt::Sub#class", "src/main/kotlin/app/Prov.kt::Api#interface", RelationKind::Inherits, Confidence::Extracted, EdgeProvenanceKind::ImplementsInterface, "src/main/kotlin/app/Use.kt", 2),
                    ("src/main/kotlin/app/Use.kt::go#function#4346a6c95410169c", "src/main/kotlin/app/Prov.kt::pub#function#4346a6c95410169c", RelationKind::Calls, Confidence::Extracted, EdgeProvenanceKind::LexicalDirectCall, "src/main/kotlin/app/Use.kt", 4),
                ];
                assert_eq!(hyd_ws.graph().edges.len(), 3, "KT-C02a 3 relationships");
                for (src, dst, rel, conf, prov, sf, sl) in kt_edges {
                    assert!(hyd_ws.graph().edges.iter().any(|e| e.src == src && e.dst == dst && e.relation == rel && e.confidence == conf && e.provenance.kind == prov && e.provenance.site_file == sf && e.provenance.site_line == sl), "KT-C02a missing edge {src} -> {dst}");
                    let os = owned.lookup_symbol(src).unwrap();
                    let od = owned.lookup_symbol(dst).unwrap();
                    assert_eq!(owned.outgoing_compact_edges(os.id).iter().filter(|e| e.target_node == od.id.0 && e.relation == rel && e.confidence == conf && e.source_line == sl).count(), 1, "Owned KT edge {src} -> {dst}");
                    let ms = mmap.lookup_symbol(src).unwrap();
                    let md = mmap.lookup_symbol(dst).unwrap();
                    assert_eq!(mmap.outgoing_compact_edges(ms.id).iter().filter(|e| e.target_node == md.id.0 && e.relation == rel && e.confidence == conf && e.source_line == sl).count(), 1, "Mmap KT edge {src} -> {dst}");
                }
            }
        }

        // Preserved C dirty signature witnesses under explicit LANG_MASK_C = 128
        {
            let tmp1 = TempDir::new().unwrap();
            let cf1: &[u8] = &[105u8, 110, 116, 32, 115, 118, 99, 40, 105, 110, 116, 32, 120, 41, 59, 10];
            fs::write(tmp1.path().join("api.h"), cf1).unwrap();
            let cf1: &[u8] = &[35u8, 105, 110, 99, 108, 117, 100, 101, 32, 34, 97, 112, 105, 46, 104, 34, 10, 105, 110, 116, 32, 115, 118, 99, 40, 105, 110, 116, 32, 120, 41, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 120, 59, 32, 125, 10, 105, 110, 116, 32, 114, 117, 110, 40, 118, 111, 105, 100, 41, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 115, 118, 99, 40, 49, 41, 59, 32, 125, 10];
            fs::write(tmp1.path().join("main.c"), cf1).unwrap();
            let cf1: &[u8] = &[105u8, 110, 116, 32, 99, 112, 112, 95, 102, 110, 40, 105, 110, 116, 32, 120, 41, 59, 10];
            fs::write(tmp1.path().join("cpp_api.hpp"), cf1).unwrap();
            let cf1: &[u8] = &[35u8, 105, 110, 99, 108, 117, 100, 101, 32, 34, 99, 112, 112, 95, 97, 112, 105, 46, 104, 112, 112, 34, 10, 105, 110, 116, 32, 99, 112, 112, 95, 102, 110, 40, 105, 110, 116, 32, 120, 41, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 120, 59, 32, 125, 10, 105, 110, 116, 32, 99, 112, 112, 95, 114, 117, 110, 40, 41, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 99, 112, 112, 95, 102, 110, 40, 49, 41, 59, 32, 125, 10];
            fs::write(tmp1.path().join("cpp_main.cpp"), cf1).unwrap();
            let sc1 = scan_workspace_worktree_with_options(tmp1.path(), &ScanHooks::default(), ScanOptions { enabled_langs_mask: LANG_MASK_C, ..ScanOptions::default() }).unwrap();
            assert_eq!(hex::encode(sc1.digest.dirty_sig), "4c588d6cd1a9c066fe0333b401368993");
            let tmp2 = TempDir::new().unwrap();
            let cf2: &[u8] = &[100u8, 101, 102, 32, 102, 40, 41, 58, 10, 32, 32, 32, 32, 114, 101, 116, 117, 114, 110, 32, 49, 10];
            fs::write(tmp2.path().join("app.py"), cf2).unwrap();
            let cf2: &[u8] = &[35u8, 105, 102, 100, 101, 102, 32, 95, 95, 99, 112, 108, 117, 115, 112, 108, 117, 115, 10, 101, 120, 116, 101, 114, 110, 32, 34, 67, 34, 32, 123, 125, 10, 35, 101, 110, 100, 105, 102, 10];
            fs::write(tmp2.path().join("poly.h"), cf2).unwrap();
            let sc2 = scan_workspace_worktree_with_options(tmp2.path(), &ScanHooks::default(), ScanOptions { enabled_langs_mask: LANG_MASK_C, ..ScanOptions::default() }).unwrap();
            assert_eq!(hex::encode(sc2.digest.dirty_sig), "346d8ad47a6bff910f8963f5406fcf71");
        }
    }
}
