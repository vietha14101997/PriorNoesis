#![cfg(feature = "lang-bash")]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use priornoesis_graph::bash_ir::{BashFileExtractDto, BashGraphBuilder};
use priornoesis_graph::bash_lang::{
    bash_thread_parse_stats, extract_bash_file, reset_bash_thread_parse_stats,
};
use priornoesis_graph::csr::{
    compile_graph_ir_to_csr_with_communities, serialize_framed_snapshot, CsrHeaderMetadata,
    FileKind, OwnedCsrView, SnapshotValidationError,
};
use priornoesis_graph::ir::{
    EdgeProvenanceKind, IrIdentityStability, IrInvariantError, UnresolvedRefKind,
    UnresolvedRefReason,
};
use priornoesis_graph::ir_cache::{CacheLoadOutcome, CachePolicy};
use priornoesis_graph::publish::{GraphPublisher, PublishHooks, PublishOptions};
use priornoesis_graph::scanner::{
    is_bash_source_admitted, scan_workspace_worktree_with_options, ScanOptions, LANG_MASK_BASH,
    LANG_MASK_PYTHON,
};
use priornoesis_graph::unified::UnifiedSymbolResolver;
use priornoesis_graph::workspace_ir::WorkspaceGraphBuilder;
use priornoesis_graph::{CommunityPolicy, Confidence, GraphIndexView, MmapCsrView, RelationKind};
use priornoesis_storage::ir_cache_db::IrCacheLimits;
use priornoesis_symbol::{AnchorResolver, AnchorState, AnchorVerifyInput, SymbolResolver};
use tempfile::TempDir;

fn has_call(
    g: &priornoesis_graph::ir::GraphIr,
    src: &str,
    dst: &str,
    prov: EdgeProvenanceKind,
    site_file: &str,
    site_line: u32,
) -> bool {
    g.edges.iter().any(|e| {
        e.src == src
            && e.dst == dst
            && e.relation == RelationKind::Calls
            && e.confidence == Confidence::Extracted
            && e.provenance.kind == prov
            && e.provenance.site_file == site_file
            && e.provenance.site_line == site_line
    })
}

fn has_import(g: &priornoesis_graph::ir::GraphIr, src_mod: &str, dst_mod: &str, site_file: &str, site_line: u32) -> bool {
    g.edges.iter().any(|e| {
        e.src == src_mod
            && e.dst == dst_mod
            && e.relation == RelationKind::ImportsFrom
            && e.confidence == Confidence::Extracted
            && e.provenance.kind == EdgeProvenanceKind::RelativeImportModule
            && e.provenance.site_file == site_file
            && e.provenance.site_line == site_line
    })
}

#[test]
fn sh_c01_c11_source_admission_shebangs_and_non_bash_dirty_sig_invariance() {
    // Admitted .bash and exact byte-0 Bash shebang .sh forms (including CRLF)
    assert!(is_bash_source_admitted("a.bash", b"helper() { :; }\n"));
    assert!(is_bash_source_admitted("empty.bash", b""));
    assert!(is_bash_source_admitted("a.bash", b"#!/usr/bin/env bash\nhelper() { :; }\n"));
    for shebang in [
        b"#!/bin/bash\n".as_slice(),
        b"#!/usr/bin/bash\n".as_slice(),
        b"#!/usr/local/bin/bash\n".as_slice(),
        b"#!/usr/bin/env bash\n".as_slice(),
        b"#!/bin/env bash\n".as_slice(),
        b"#!/usr/bin/env -S bash -euo pipefail\r\n".as_slice(),
        b"#!/bin/env -S bash -x\n".as_slice(),
    ] {
        assert!(
            is_bash_source_admitted("run.sh", shebang),
            "expected admitted for {:?}",
            std::str::from_utf8(shebang)
        );
    }

    // Rejected forms (BOM, NUL, non-UTF-8, prefix traps, sh/dash/zsh, shebangless .sh, extensionless, uppercase)
    assert!(!is_bash_source_admitted("bom.sh", b"\xEF\xBB\xBF#!/bin/bash\n"));
    assert!(!is_bash_source_admitted("bom.bash", b"\xEF\xBB\xBFecho hi\n"));
    assert!(!is_bash_source_admitted("nul.bash", b"echo hi\0\n"));
    assert!(!is_bash_source_admitted("utf8.bash", b"# \xFF\xFE\necho hi\n"));
    assert!(!is_bash_source_admitted("trap1.sh", b"#!/bin/bash2\n"));
    assert!(!is_bash_source_admitted("trap2.sh", b"#!/usr/bin/env bashful\n"));
    assert!(!is_bash_source_admitted("trap3.sh", b"#!/usr/bin/env -i bash\n"));
    assert!(!is_bash_source_admitted("posix.sh", b"#!/bin/sh\necho hi\n"));
    assert!(!is_bash_source_admitted("dash.sh", b"#!/bin/dash\necho hi\n"));
    assert!(!is_bash_source_admitted("zsh.sh", b"#!/bin/zsh\necho hi\n"));
    assert!(!is_bash_source_admitted("leading_ws.sh", b" #!/bin/bash\n"));
    assert!(!is_bash_source_admitted("leading_comment.sh", b"# comment\n#!/bin/bash\n"));
    assert!(!is_bash_source_admitted("no_shebang.sh", b"echo hi\n"));
    assert!(!is_bash_source_admitted("script", b"#!/usr/bin/env bash\necho hi\n"));
    assert!(!is_bash_source_admitted("RUN.SH", b"#!/usr/bin/env bash\n"));
    assert!(!is_bash_source_admitted("RUN.BASH", b"echo hi\n"));
    assert!(!is_bash_source_admitted("x.bash", b"#!/bin/sh\necho hi\n"));

    // Unicode path + symlinks skipped + byte-identical non-Bash dirty_sig_v2
    let tmp = TempDir::new().unwrap();
    let ws1 = tmp.path().join("ws1");
    let ws2 = tmp.path().join("ws2");
    fs::create_dir_all(&ws1).unwrap();
    fs::create_dir_all(&ws2).unwrap();
    fs::write(ws1.join("app.py"), b"def f():\n    return 1\n").unwrap();
    fs::write(ws2.join("app.py"), b"def f():\n    return 1\n").unwrap();
    fs::write(ws2.join("posix.sh"), b"#!/bin/sh\necho ignored\n").unwrap();

    let s1 = scan_workspace_worktree_with_options(
        &ws1,
        &Default::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_PYTHON | LANG_MASK_BASH,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    let s2 = scan_workspace_worktree_with_options(
        &ws2,
        &Default::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_PYTHON | LANG_MASK_BASH,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    assert_eq!(s1.sources, s2.sources);
    assert_eq!(s1.digest.dirty_sig, s2.digest.dirty_sig);

    let ws_uni = tmp.path().join("ws_uni");
    fs::create_dir_all(ws_uni.join("dir_ü")).unwrap();
    fs::write(
        ws_uni.join("dir_ü/café.bash"),
        b"greet() {\n  echo hi\n}\ngreet\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        fs::write(tmp.path().join("outside.bash"), b"ext_fn() { :; }\n").unwrap();
        std::os::unix::fs::symlink(tmp.path().join("outside.bash"), ws_uni.join("link.bash"))
            .unwrap();
    }
    let su = scan_workspace_worktree_with_options(
        &ws_uni,
        &Default::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_BASH,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    assert!(su.sources.contains_key("dir_ü/café.bash"));
    assert!(!su.sources.contains_key("link.bash"));
}

#[test]
fn sh_c02_extraction_identity_unrepresentable_and_single_parse() {
    let src = b"#!/usr/bin/env bash\n\
# leading comment\n\
alpha() {\n  echo a # inline\n}\n\
function beta {\n  echo b\n}\n\
function gamma() {\n  echo g\n}\n\
ns::bad() {\n  echo bad\n}\n\
if true; then\n  cond_fn() { echo c; }\nfi\n\
dup() { echo 1; }\n\
dup() { echo 2; }\n";

    let src_reformatted = b"#!/usr/bin/env bash\n\
# different comment\n\
alpha() {\n\
  echo a\n\
}\n\
function beta {\n  echo b\n}\n\
function gamma() {\n  echo g\n}\n";

    reset_bash_thread_parse_stats();
    let ext1 = extract_bash_file("main.sh", src);
    assert_eq!(bash_thread_parse_stats().file_parse_calls, 1);
    let ext2 = extract_bash_file("main.sh", src_reformatted);

    let a1 = ext1.symbols.iter().find(|s| s.name == "alpha").unwrap();
    let a2 = ext2.symbols.iter().find(|s| s.name == "alpha").unwrap();
    assert_eq!(a1.key.to_canonical_string(), "main.sh::alpha#function");
    assert_eq!(a1.identity_stability, IrIdentityStability::DurableCanonical);
    let fp1 = a1.fingerprint.as_ref().unwrap().as_storage_string();
    let fp2 = a2.fingerprint.as_ref().unwrap().as_storage_string();
    assert!(fp1.starts_with("ast-v2:bash:1:1:"));
    assert_eq!(fp1, fp2, "comment-invariant AST-v2 fingerprint");

    let beta = ext1.symbols.iter().find(|s| s.name == "beta").unwrap();
    let gamma = ext1.symbols.iter().find(|s| s.name == "gamma").unwrap();
    assert_eq!(beta.key.to_canonical_string(), "main.sh::beta#function");
    assert_eq!(gamma.key.to_canonical_string(), "main.sh::gamma#function");

    let cond = ext1.symbols.iter().find(|s| s.name == "cond_fn").unwrap();
    assert_eq!(cond.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
    assert!(!cond.eligible_callable_target);

    let dups: Vec<_> = ext1.symbols.iter().filter(|s| s.name == "dup").collect();
    assert_eq!(dups.len(), 2);
    for d in dups {
        assert_eq!(d.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
        assert!(d.key.has_ordinal_discriminator());
    }

    assert!(ext1.unrepresentable_funcs.iter().any(|u| u.raw_name == "ns::bad"));

    // Lossless BashFileExtractDto roundtrip
    let dto = BashFileExtractDto::from_extraction(&ext1);
    let round = dto.into_extraction().unwrap();
    assert_eq!(ext1, round);

    // UnifiedSymbolResolver durable vs ordinal
    let resolver = UnifiedSymbolResolver::new();
    let tmp = TempDir::new().unwrap();
    fs::write(tmp.path().join("main.sh"), src).unwrap();
    let r_disk = resolver.resolve(tmp.path(), &a1.key).unwrap();
    assert_eq!(r_disk.key, a1.key);
    let ver = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "main.sh",
            symbol_name: Some("alpha"),
            canonical_key: Some(&a1.key.to_canonical_string()),
            signature_hash: None,
            fp_v1_legacy: None,
            fp_v2_ast: Some(&fp1),
        },
        src_reformatted,
    );
    assert_eq!(ver.state, AnchorState::AnchorUnchanged);
}

#[test]
fn sh_c03_c07_execution_order_forward_decl_negative_and_wrappers() {
    let sources = BTreeMap::from([
        (
            "order.bash".to_string(),
            br#"early_call
first() {
  second
}
second() {
  helper
}
first
helper() {
  echo Hello
}
early_call() {
  echo late
}
self_rec() {
  self_rec
}
"#
            .to_vec(),
        ),
        (
            "wrappers.bash".to_string(),
            br#"echo() {
  printf "shadow\n"
}
target_fn() {
  echo ok
}
caller() {
  command target_fn
  builtin echo ok
  env target_fn
  exec target_fn
  ./local_bin
  "$dyn_cmd"
  ${dyn2}
  $(get_cmd)
  printf "hi\n"
  echo
  curl https://example.com
}
"#
            .to_vec(),
        ),
        (
            "subshell_iso.bash".to_string(),
            br#"outer_fn() {
  printf "outer\n"
}
(
  inner_only() {
    printf "inner\n"
  }
  outer_fn
)
inner_only
(
  unset -f outer_fn
  outer_fn
)
outer_fn
"#
            .to_vec(),
        ),
    ]);

    let builder = BashGraphBuilder::build_from_sources(&sources);
    let g = builder.graph();

    // SH-C07 forward-declaration negative control:
    // `second` -> `helper` MUST NOT resolve because `helper` is defined after `first`!
    assert!(!has_call(
        g,
        "order.bash::second#function",
        "order.bash::helper#function",
        EdgeProvenanceKind::LexicalDirectCall,
        "order.bash",
        6,
    ));
    assert!(!has_call(
        g,
        "order.bash::first#function",
        "order.bash::second#function",
        EdgeProvenanceKind::LexicalDirectCall,
        "order.bash",
        3,
    ));
    // Top-level `early_call` before definition -> UnboundName
    assert!(g.unresolved_references.iter().any(|u| {
        u.file == "order.bash"
            && u.line == 1
            && u.raw_target == "early_call"
            && u.reason == UnresolvedRefReason::UnboundName
    }));
    // Top-level `first` after `first()` def -> resolves
    assert!(has_call(
        g,
        "order.bash::<module>#module",
        "order.bash::first#function",
        EdgeProvenanceKind::LexicalDirectCall,
        "order.bash",
        8,
    ));
    // Direct self-recursion inside untainted function -> resolves
    assert!(has_call(
        g,
        "order.bash::self_rec#function",
        "order.bash::self_rec#function",
        EdgeProvenanceKind::LexicalDirectCall,
        "order.bash",
        16,
    ));

    // Wrappers, path-qualified, dynamic, shadowed builtin, external command (D-SH-4)
    assert!(!g.edges.iter().any(|e| {
        e.relation == RelationKind::Calls && e.provenance.site_file == "wrappers.bash"
    }));
    assert!(g.unresolved_references.iter().any(|u| {
        u.file == "wrappers.bash"
            && u.raw_target == "curl"
            && u.reason == UnresolvedRefReason::ExternalOrMissingModule
    }));
    assert!(g.unresolved_references.iter().any(|u| {
        u.file == "wrappers.bash"
            && u.raw_target == "echo"
            && u.reason == UnresolvedRefReason::UnboundName
    }));
    // Unshadowed builtin `printf` is skipped cleanly
    assert!(!g
        .unresolved_references
        .iter()
        .any(|u| u.file == "wrappers.bash" && u.raw_target == "printf"));

    // Subshell isolation:
    // Line 8: outer_fn inside first subshell -> resolves
    assert!(has_call(
        g,
        "subshell_iso.bash::<module>#module",
        "subshell_iso.bash::outer_fn#function",
        EdgeProvenanceKind::LexicalDirectCall,
        "subshell_iso.bash",
        8,
    ));
    // Line 10: inner_only outside subshell -> MUST NOT resolve
    assert!(!g.edges.iter().any(|e| e.dst == "subshell_iso.bash::inner_only#function"));
    // Line 12: outer_fn inside subshell after `unset -f outer_fn` -> MUST NOT resolve
    assert!(!has_call(
        g,
        "subshell_iso.bash::<module>#module",
        "subshell_iso.bash::outer_fn#function",
        EdgeProvenanceKind::LexicalDirectCall,
        "subshell_iso.bash",
        12,
    ));
    // Line 15: outer_fn after subshell exits -> resolves (subshell unset isolated)
    assert!(has_call(
        g,
        "subshell_iso.bash::<module>#module",
        "subshell_iso.bash::outer_fn#function",
        EdgeProvenanceKind::LexicalDirectCall,
        "subshell_iso.bash",
        15,
    ));
}

#[test]
fn sh_c04_c08_c09_source_admission_one_hop_cycles_and_ambiguity() {
    let sources = BTreeMap::from([
        (
            "lib/c.bash".to_string(),
            b"deep_fn() {\n  printf \"c\"\n}\n".to_vec(),
        ),
        (
            "lib/b.bash".to_string(),
            b"source \"$(dirname \"${BASH_SOURCE[0]}\")/c.bash\"\nb_fn() {\n  printf \"b\"\n}\n"
                .to_vec(),
        ),
        (
            "lib/clean.bash".to_string(),
            b"clean_fn() {\n  printf \"clean\"\n}\n".to_vec(),
        ),
        (
            "app/clean_caller.bash".to_string(),
            br#"source "$(dirname -- "${BASH_SOURCE[0]}")/../lib/clean.bash"
run_clean() {
  clean_fn
}
run_clean
"#
            .to_vec(),
        ),
        (
            "app/main.bash".to_string(),
            br#". "$(dirname "${BASH_SOURCE[0]}")/../lib/b.bash"
run_main() {
  b_fn
  deep_fn
}
run_main
"#
            .to_vec(),
        ),
        (
            "neg/bad_sources.bash".to_string(),
            br#"source ./rel.bash
source ../up.bash
source bare.bash
source "$DIR/x.bash"
source "${BASH_SOURCE[0]%/*}/x.bash"
source "/abs/path.bash"
if true; then
  cd /tmp
fi
source "$(dirname "${BASH_SOURCE[0]}")/../lib/clean.bash"
"#
            .to_vec(),
        ),
        (
            "cyc/a.bash".to_string(),
            b"source \"$(dirname \"${BASH_SOURCE[0]}\")/b.bash\"\na_fn() { :; }\n".to_vec(),
        ),
        (
            "cyc/b.bash".to_string(),
            b"source \"$(dirname \"${BASH_SOURCE[0]}\")/a.bash\"\nb_cyc() { :; }\n".to_vec(),
        ),
        (
            "dup/p1.bash".to_string(),
            b"shared() { :; }\n".to_vec(),
        ),
        (
            "dup/p2.bash".to_string(),
            b"shared() { :; }\n".to_vec(),
        ),
        (
            "dup/caller.bash".to_string(),
            b"source \"$(dirname \"${BASH_SOURCE[0]}\")/p1.bash\"\nsource \"$(dirname \"${BASH_SOURCE[0]}\")/p2.bash\"\nshared\n"
                .to_vec(),
        ),
    ]);

    let builder = BashGraphBuilder::build_from_sources(&sources);
    let g = builder.graph();

    // Admitted ImportsFrom edges
    assert!(has_import(
        g,
        "app/clean_caller.bash::<module>#module",
        "lib/clean.bash::<module>#module",
        "app/clean_caller.bash",
        1,
    ));
    assert!(has_import(
        g,
        "app/main.bash::<module>#module",
        "lib/b.bash::<module>#module",
        "app/main.bash",
        1,
    ));

    // SH-C09: clean_fn resolves (direct complete provider); b_fn & deep_fn MUST NOT (b sources c -> incomplete)
    assert!(has_call(
        g,
        "app/clean_caller.bash::run_clean#function",
        "lib/clean.bash::clean_fn#function",
        EdgeProvenanceKind::ImportedDirectCall,
        "app/clean_caller.bash",
        3,
    ));
    assert!(!g.edges.iter().any(|e| e.dst == "lib/b.bash::b_fn#function"));
    assert!(!g.edges.iter().any(|e| e.dst == "lib/c.bash::deep_fn#function"));

    // SH-C08 negatives + conditional top-level `cd` blocking later source: ZERO ImportsFrom
    assert!(!g
        .edges
        .iter()
        .any(|e| e.relation == RelationKind::ImportsFrom && e.provenance.site_file == "neg/bad_sources.bash"));

    // Cycle A <-> B -> ReExportCycle, zero ImportsFrom between them
    assert!(g.unresolved_references.iter().any(|u| {
        u.file == "cyc/a.bash"
            && u.kind == UnresolvedRefKind::Import
            && u.reason == UnresolvedRefReason::ReExportCycle
    }));
    assert!(!g
        .edges
        .iter()
        .any(|e| e.relation == RelationKind::ImportsFrom && e.provenance.site_file == "cyc/a.bash"));

    // Duplicate providers -> AmbiguousTarget with exact physical canonical keys
    assert!(g.unresolved_references.iter().any(|u| {
        u.file == "dup/caller.bash"
            && u.raw_target == "shared"
            && matches!(&u.reason, UnresolvedRefReason::AmbiguousTarget { candidates }
                if candidates == &vec![
                    "dup/p1.bash::shared#function".to_string(),
                    "dup/p2.bash::shared#function".to_string(),
                ])
    }));
    assert!(!g
        .edges
        .iter()
        .any(|e| e.relation == RelationKind::Calls && e.provenance.site_file == "dup/caller.bash"));
}

#[test]
fn sh_c05_c06_c10_csr_mmap_publish_and_atomic_rollback() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("lib.bash"), b"greet() {\n  printf \"hi\"\n}\n").unwrap();
    fs::write(
        ws.join("main.sh"),
        b"#!/bin/bash\nsource \"$(dirname \"${BASH_SOURCE[0]}\")/lib.bash\"\ngreet\n",
    )
    .unwrap();

    let res = GraphPublisher::publish_worktree_with_full_options(
        &ws,
        &graphs,
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_BASH,
            ..ScanOptions::default()
        },
        CachePolicy::Enabled,
        IrCacheLimits::default(),
        CommunityPolicy::default(),
    )
    .unwrap();
    assert_eq!(res.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);

    let ws_builder = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    let mut snap = compile_graph_ir_to_csr_with_communities(
        ws_builder.graph(),
        CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0; 32],
            dirty_sig: [0; 16],
            built_at_unix: 0,
        },
        None,
    )
    .unwrap();
    let (bytes, _) = serialize_framed_snapshot(&snap).unwrap();
    let owned = OwnedCsrView::from_bytes(&bytes).unwrap();
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let mmap = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();

    assert_eq!(FileKind::Bash as u8, 12);
    let cap = owned.file_capability("main.sh").unwrap();
    assert_eq!(cap.language, "bash");
    assert_eq!(cap.analysis_tier, 1);
    assert_eq!(cap.call_graph, "bash_ast_v2_cross_file");
    assert_eq!(mmap.file_capability("main.sh").unwrap(), cap);
    assert_eq!(
        snap.files
            .iter()
            .find(|f| {
                let s = f.path_off as usize;
                let e = s + f.path_len as usize;
                &snap.string_arena[s..e] == b"main.sh"
            })
            .unwrap()
            .kind,
        FileKind::Bash as u8
    );

    // InvalidFileKind(19)
    snap.files[0].kind = 19;
    let (bad_bytes, _) = serialize_framed_snapshot(&snap).unwrap();
    assert!(matches!(
        OwnedCsrView::from_bytes(&bad_bytes),
        Err(SnapshotValidationError::InvalidFileKind(19))
    ));

    // Real atomic rollback on staged post-check error via WorkspaceGraphBuilder
    let mut ws_rollback = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    let before = ws_rollback.graph().clone();
    let err = ws_rollback.apply_changes_with_post_check(
        &BTreeMap::from([("lib.bash".to_string(), b"greet() { :; }\nextra() { :; }\n".to_vec())]),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
        |_| Err(IrInvariantError::DanglingEdgeSource {
            src: "injected".to_string(),
        }),
    );
    assert!(matches!(err, Err(IrInvariantError::DanglingEdgeSource { .. })));
    assert_eq!(ws_rollback.graph(), &before);

    // Warm re-publish on unchanged worktree skips with 0 Bash parses
    reset_bash_thread_parse_stats();
    let warm = GraphPublisher::publish_worktree_with_full_options(
        &ws,
        &graphs,
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_BASH,
            ..ScanOptions::default()
        },
        CachePolicy::Enabled,
        IrCacheLimits::default(),
        CommunityPolicy::default(),
    )
    .unwrap();
    assert_eq!(warm.cache_stats.load_outcome, CacheLoadOutcome::Bypassed);
    assert_eq!(bash_thread_parse_stats().file_parse_calls, 0);
}

#[test]
fn sh_c02_c07_c08_c09_additional_controls_and_3node_cycle_break() {
    // 1. Parse-error isolation + non-compound body + pipeline/cmd-sub + function taint + dirname shadow
    let sources = BTreeMap::from([
        (
            "isolated_err.bash".to_string(),
            br#"ok_a() {
  printf "ok\n"
}
ok_b() {
  ok_a
}
sub_body() (
  printf "sub\n"
)
ok_b
sub_body
broken() {
  for ; do :; done
}
"#.to_vec(),
        ),
        (
            "fn_taint.bash".to_string(),
            br#"helper() {
  printf "h\n"
}
caller() {
  helper
}
source "$UNKNOWN_PATH"
caller
"#.to_vec(),
        ),
        (
            "pipe_cmdsub.bash".to_string(),
            br#"outer_fn() {
  printf "x\n"
}
outer_fn | cat
x=$(outer_fn)
cd() { :; }
cd /tmp
"#.to_vec(),
        ),
        (
            "dirname_shadow.bash".to_string(),
            br#"dirname() {
  echo "/evil"
}
source "$(dirname "${BASH_SOURCE[0]}")/pipe_cmdsub.bash"
"#.to_vec(),
        ),
        (
            "prov_ret.bash".to_string(),
            b"p_fn() { :; }\nreturn 0\n".to_vec(),
        ),
        (
            "prov_eval.bash".to_string(),
            b"p_fn() { :; }\neval \"x=1\"\n".to_vec(),
        ),
        (
            "prov_trap.bash".to_string(),
            b"p_fn() { :; }\ntrap '' INT\n".to_vec(),
        ),
        (
            "prov_alias.bash".to_string(),
            b"p_fn() { :; }\nshopt -s expand_aliases\n".to_vec(),
        ),
        (
            "prov_stmt.bash".to_string(),
            b"p_fn() { :; }\necho side_effect\n".to_vec(),
        ),
        (
            "use_incomplete.bash".to_string(),
            br#"source "$(dirname "${BASH_SOURCE[0]}")/prov_ret.bash"
source "$(dirname "${BASH_SOURCE[0]}")/prov_eval.bash"
source "$(dirname "${BASH_SOURCE[0]}")/prov_trap.bash"
source "$(dirname "${BASH_SOURCE[0]}")/prov_alias.bash"
source "$(dirname "${BASH_SOURCE[0]}")/prov_stmt.bash"
p_fn
"#.to_vec(),
        ),
    ]);
    let b = BashGraphBuilder::build_from_sources(&sources);
    let g = b.graph();

    // Isolated parse error: ok_a & ok_b both get ast-v2:bash:1:1:... despite broken sibling
    assert!(g.nodes["isolated_err.bash::ok_a#function"]
        .ast_v2_fp
        .as_deref()
        .is_some_and(|fp| fp.starts_with("ast-v2:bash:1:1:")));
    assert!(g.nodes["isolated_err.bash::ok_b#function"]
        .ast_v2_fp
        .as_deref()
        .is_some_and(|fp| fp.starts_with("ast-v2:bash:1:1:")));
    // Non-compound body `sub_body() ( ... )` is ineligible
    assert!(!g
        .edges
        .iter()
        .any(|e| e.dst == "isolated_err.bash::sub_body#function"));

    // Function body tainted by later unsupported source: caller -> helper MUST NOT resolve
    assert!(!has_call(
        g,
        "fn_taint.bash::caller#function",
        "fn_taint.bash::helper#function",
        EdgeProvenanceKind::LexicalDirectCall,
        "fn_taint.bash",
        5,
    ));

    // Pipeline & command-substitution calls resolve to outer_fn; shadowed cd() is unresolved
    assert!(has_call(
        g,
        "pipe_cmdsub.bash::<module>#module",
        "pipe_cmdsub.bash::outer_fn#function",
        EdgeProvenanceKind::LexicalDirectCall,
        "pipe_cmdsub.bash",
        4,
    ));
    assert!(has_call(
        g,
        "pipe_cmdsub.bash::<module>#module",
        "pipe_cmdsub.bash::outer_fn#function",
        EdgeProvenanceKind::LexicalDirectCall,
        "pipe_cmdsub.bash",
        5,
    ));
    assert!(g.unresolved_references.iter().any(|u| {
        u.file == "pipe_cmdsub.bash"
            && u.raw_target == "cd"
            && u.reason == UnresolvedRefReason::UnboundName
    }));

    // dirname shadow blocks source -> ZERO ImportsFrom
    assert!(!g
        .edges
        .iter()
        .any(|e| e.relation == RelationKind::ImportsFrom && e.provenance.site_file == "dirname_shadow.bash"));

    // Incomplete providers (return, eval, trap, shopt expand_aliases, unknown top-level stmt) block cross-file Calls
    assert!(!g
        .edges
        .iter()
        .any(|e| e.relation == RelationKind::Calls && e.provenance.site_file == "use_incomplete.bash"));

    // 2. 3-node cycle A -> B -> C -> A + incremental cycle break
    let mut cyc = BashGraphBuilder::build_from_sources(&BTreeMap::from([
        (
            "a.bash".to_string(),
            b"source \"$(dirname \"${BASH_SOURCE[0]}\")/b.bash\"\n".to_vec(),
        ),
        (
            "b.bash".to_string(),
            b"source \"$(dirname \"${BASH_SOURCE[0]}\")/c.bash\"\n".to_vec(),
        ),
        (
            "c.bash".to_string(),
            b"source \"$(dirname \"${BASH_SOURCE[0]}\")/a.bash\"\nc_fn() { :; }\n".to_vec(),
        ),
    ]));
    assert!(cyc.graph().unresolved_references.iter().any(|u| {
        u.file == "a.bash" && u.reason == UnresolvedRefReason::ReExportCycle
    }));
    let c_broken = b"c_fn() { :; }\n".to_vec();
    cyc.apply_changes(
        &BTreeMap::from([("c.bash".to_string(), c_broken.clone())]),
        &BTreeSet::new(),
    )
    .unwrap();
    let fresh_broken = BashGraphBuilder::build_from_sources(&BTreeMap::from([
        (
            "a.bash".to_string(),
            b"source \"$(dirname \"${BASH_SOURCE[0]}\")/b.bash\"\n".to_vec(),
        ),
        (
            "b.bash".to_string(),
            b"source \"$(dirname \"${BASH_SOURCE[0]}\")/c.bash\"\n".to_vec(),
        ),
        ("c.bash".to_string(), c_broken),
    ]));
    assert_eq!(cyc.graph(), fresh_broken.graph());
    assert!(has_import(
        cyc.graph(),
        "a.bash::<module>#module",
        "b.bash::<module>#module",
        "a.bash",
        1,
    ));
}

#[test]
fn sh_r01_source_command_identity_and_prior_provider_shadows() {
    let sources = BTreeMap::from([
        ("lib.bash".to_string(), b"helper() {\n  :\n}\n".to_vec()),
        (
            "shadow_source.bash".to_string(),
            br#"source() {
  :
}
source "$(dirname "${BASH_SOURCE[0]}")/lib.bash"
helper
"#
            .to_vec(),
        ),
        (
            "shadow_dot.bash".to_string(),
            br#"function . {
  :
}
. "$(dirname "${BASH_SOURCE[0]}")/lib.bash"
source "$(dirname "${BASH_SOURCE[0]}")/lib.bash"
helper
"#
            .to_vec(),
        ),
        (
            "prov_shadow.bash".to_string(),
            b"source() {\n  :\n}\n".to_vec(),
        ),
        (
            "caller_after_prov_shadow.bash".to_string(),
            br#"source "$(dirname "${BASH_SOURCE[0]}")/prov_shadow.bash"
source "$(dirname "${BASH_SOURCE[0]}")/lib.bash"
helper
"#
            .to_vec(),
        ),
        (
            "local_alias.bash".to_string(),
            br#"shopt -s expand_aliases
source "$(dirname "${BASH_SOURCE[0]}")/lib.bash"
helper
"#
            .to_vec(),
        ),
        (
            "local_eval.bash".to_string(),
            br#"eval "true"
source "$(dirname "${BASH_SOURCE[0]}")/lib.bash"
helper
"#
            .to_vec(),
        ),
    ]);

    let b = BashGraphBuilder::build_from_sources(&sources);
    let g = b.graph();

    // SH-R01-A: local `source() { :; }` -> zero ImportsFrom, zero Calls to helper, DynamicImportOrRequire
    assert!(!g.edges.iter().any(|e| {
        e.relation == RelationKind::ImportsFrom && e.provenance.site_file == "shadow_source.bash"
    }));
    assert!(!g.edges.iter().any(|e| {
        e.relation == RelationKind::Calls && e.provenance.site_file == "shadow_source.bash"
    }));
    assert!(g.unresolved_references.iter().any(|u| {
        u.file == "shadow_source.bash"
            && u.kind == UnresolvedRefKind::Import
            && u.reason == UnresolvedRefReason::DynamicImportOrRequire
    }));

    // SH-R01-B: local `function . { :; }` -> zero ImportsFrom, zero Calls
    assert!(!g.edges.iter().any(|e| {
        e.relation == RelationKind::ImportsFrom && e.provenance.site_file == "shadow_dot.bash"
    }));
    assert!(!g.edges.iter().any(|e| {
        e.relation == RelationKind::Calls && e.provenance.site_file == "shadow_dot.bash"
    }));
    assert!(g.unresolved_references.iter().any(|u| {
        u.file == "shadow_dot.bash"
            && u.kind == UnresolvedRefKind::Import
            && u.reason == UnresolvedRefReason::DynamicImportOrRequire
    }));

    // SH-R01-C: earlier provider `prov_shadow.bash` defines `source()` -> blocks later `lib.bash` import & `helper` call,
    // while preserving the earlier `ImportsFrom` + dependency on `prov_shadow.bash`.
    assert!(has_import(
        g,
        "caller_after_prov_shadow.bash::<module>#module",
        "prov_shadow.bash::<module>#module",
        "caller_after_prov_shadow.bash",
        1,
    ));
    assert!(!has_import(
        g,
        "caller_after_prov_shadow.bash::<module>#module",
        "lib.bash::<module>#module",
        "caller_after_prov_shadow.bash",
        2,
    ));
    assert!(!g.edges.iter().any(|e| {
        e.relation == RelationKind::Calls
            && e.provenance.site_file == "caller_after_prov_shadow.bash"
    }));
    assert!(g
        .dependencies
        .direct_dependents("prov_shadow.bash")
        .contains("caller_after_prov_shadow.bash"));

    // SH-R01-D: local `shopt -s expand_aliases` and `eval` block `source` admission too
    for f in ["local_alias.bash", "local_eval.bash"] {
        assert!(!g
            .edges
            .iter()
            .any(|e| e.relation == RelationKind::ImportsFrom && e.provenance.site_file == f));
        assert!(!g
            .edges
            .iter()
            .any(|e| e.relation == RelationKind::Calls && e.provenance.site_file == f));
    }
}

#[test]
fn sh_r02_dynamic_execution_uncertainty_wrappers_and_pipeline_lastpipe() {
    let sources = BTreeMap::from([
        (
            "top_dyn.bash".to_string(),
            br#"helper() {
  :
}
cmd=unset
"$cmd" -f helper
helper
"#
            .to_vec(),
        ),
        (
            "fn_dyn.bash".to_string(),
            br#"helper() {
  :
}
mutator() {
  cmd=unset
  "$cmd" -f helper
}
helper
"#
            .to_vec(),
        ),
        (
            "wrap_dyn.bash".to_string(),
            br#"helper() {
  :
}
cmd=unset
command "$cmd" -f helper
builtin "$cmd" -f helper
env FOO=1 "$cmd" -f helper
exec "$cmd" -f helper
helper
"#
            .to_vec(),
        ),
        (
            "unrep_dyn.bash".to_string(),
            br#"helper() {
  :
}
ns::bad() {
  "$cmd" -f helper
}
helper
"#
            .to_vec(),
        ),
        (
            "prov_dyn.bash".to_string(),
            br#"helper() {
  :
}
mutator() {
  cmd=unset
  "$cmd" -f helper
}
"#
            .to_vec(),
        ),
        (
            "caller_prov_dyn.bash".to_string(),
            br#"source "$(dirname "${BASH_SOURCE[0]}")/prov_dyn.bash"
helper
"#
            .to_vec(),
        ),
        (
            "subshell_vs_pipe.bash".to_string(),
            br#"outer_fn() {
  :
}
(
  "$cmd" -f outer_fn
  outer_fn
)
outer_fn
"#
            .to_vec(),
        ),
        (
            "pipe_unset.bash".to_string(),
            br#"outer_fn() {
  :
}
echo x | unset -f outer_fn
outer_fn
"#
            .to_vec(),
        ),
        (
            "pipe_dyn.bash".to_string(),
            br#"outer_fn() {
  :
}
echo x | "$cmd" -f outer_fn
outer_fn
"#
            .to_vec(),
        ),
        (
            "pipe_cd_source.bash".to_string(),
            br#"echo x | cd /tmp
source "$(dirname "${BASH_SOURCE[0]}")/prov_dyn.bash"
"#
            .to_vec(),
        ),
    ]);

    let b = BashGraphBuilder::build_from_sources(&sources);
    let g = b.graph();

    // SH-R02-A: top_dyn.bash emits DynamicCallee and blocks helper (`UnboundName`, 0 Calls)
    assert!(g.unresolved_references.iter().any(|u| {
        u.file == "top_dyn.bash"
            && u.line == 5
            && u.reason == UnresolvedRefReason::DynamicCallee
    }));
    assert!(!g
        .edges
        .iter()
        .any(|e| e.relation == RelationKind::Calls && e.provenance.site_file == "top_dyn.bash"));
    assert!(g.unresolved_references.iter().any(|u| {
        u.file == "top_dyn.bash"
            && u.line == 6
            && u.raw_target == "helper"
            && u.reason == UnresolvedRefReason::UnboundName
    }));

    // SH-R02-B & SH-R02-C: fn_dyn, wrap_dyn, unrep_dyn, caller_prov_dyn -> 0 Calls
    for f in [
        "fn_dyn.bash",
        "wrap_dyn.bash",
        "unrep_dyn.bash",
        "caller_prov_dyn.bash",
    ] {
        assert!(
            !g.edges
                .iter()
                .any(|e| e.relation == RelationKind::Calls && e.provenance.site_file == f),
            "expected zero Calls in {f}"
        );
    }

    // SH-PIPE-A: proven isolated subshell `( "$cmd" -f outer_fn; outer_fn ); outer_fn`
    assert!(!has_call(
        g,
        "subshell_vs_pipe.bash::<module>#module",
        "subshell_vs_pipe.bash::outer_fn#function",
        EdgeProvenanceKind::LexicalDirectCall,
        "subshell_vs_pipe.bash",
        6,
    ));
    assert!(has_call(
        g,
        "subshell_vs_pipe.bash::<module>#module",
        "subshell_vs_pipe.bash::outer_fn#function",
        EdgeProvenanceKind::LexicalDirectCall,
        "subshell_vs_pipe.bash",
        8,
    ));

    // SH-PIPE-B: pipeline is NOT an isolated subshell (lastpipe uncertainty)
    assert!(!g
        .edges
        .iter()
        .any(|e| e.relation == RelationKind::Calls && e.provenance.site_file == "pipe_unset.bash"));
    assert!(!g
        .edges
        .iter()
        .any(|e| e.relation == RelationKind::Calls && e.provenance.site_file == "pipe_dyn.bash"));
    assert!(!g.edges.iter().any(|e| {
        e.relation == RelationKind::ImportsFrom && e.provenance.site_file == "pipe_cd_source.bash"
    }));
}

#[test]
fn sh_r01_source_uncertainty_propagation_unsupported_nested_missing_and_cyclic() {
    let sources = BTreeMap::from([
        (
            "shadow.bash".to_string(),
            b"source() {\n  :\n}\n".to_vec(),
        ),
        (
            "lib.bash".to_string(),
            b"helper() {\n  :\n}\n".to_vec(),
        ),
        (
            "unsup_then_clean.bash".to_string(),
            br#"source ./shadow.bash
source "$(dirname "${BASH_SOURCE[0]}")/lib.bash"
helper
"#
            .to_vec(),
        ),
        (
            "c_shadow.bash".to_string(),
            b"dirname() {\n  :\n}\n".to_vec(),
        ),
        (
            "b_nested.bash".to_string(),
            b"source \"$(dirname \"${BASH_SOURCE[0]}\")/c_shadow.bash\"\nb_fn() {\n  :\n}\n"
                .to_vec(),
        ),
        (
            "d_target.bash".to_string(),
            b"d_helper() {\n  :\n}\n".to_vec(),
        ),
        (
            "a_nested.bash".to_string(),
            br#"source "$(dirname "${BASH_SOURCE[0]}")/b_nested.bash"
source "$(dirname "${BASH_SOURCE[0]}")/d_target.bash"
d_helper
"#
            .to_vec(),
        ),
        (
            "missing_then_clean.bash".to_string(),
            br#"source "$(dirname "${BASH_SOURCE[0]}")/nonexistent.bash"
source "$(dirname "${BASH_SOURCE[0]}")/lib.bash"
helper
"#
            .to_vec(),
        ),
        (
            "cyc_p1.bash".to_string(),
            b"source \"$(dirname \"${BASH_SOURCE[0]}\")/cyc_p2.bash\"\n".to_vec(),
        ),
        (
            "cyc_p2.bash".to_string(),
            b"source \"$(dirname \"${BASH_SOURCE[0]}\")/cyc_p1.bash\"\n".to_vec(),
        ),
        (
            "cyc_then_clean.bash".to_string(),
            br#"source "$(dirname "${BASH_SOURCE[0]}")/cyc_p1.bash"
source "$(dirname "${BASH_SOURCE[0]}")/lib.bash"
helper
"#
            .to_vec(),
        ),
    ]);

    let b = BashGraphBuilder::build_from_sources(&sources);
    let g = b.graph();

    // SH-SP-01: unsupported earlier `source ./shadow.bash` blocks subsequent `lib.bash` ImportsFrom & helper Calls
    assert!(!g.edges.iter().any(|e| {
        e.relation == RelationKind::ImportsFrom
            && e.provenance.site_file == "unsup_then_clean.bash"
    }));
    assert!(!g.edges.iter().any(|e| {
        e.relation == RelationKind::Calls && e.provenance.site_file == "unsup_then_clean.bash"
    }));
    assert!(g.unresolved_references.iter().any(|u| {
        u.file == "unsup_then_clean.bash"
            && u.line == 2
            && u.kind == UnresolvedRefKind::Import
            && u.reason == UnresolvedRefReason::DynamicImportOrRequire
    }));

    // SH-SP-02: nested incomplete provider A -> B -> C(dirname) preserves A -> B ImportsFrom & deps,
    // while blocking A -> D ImportsFrom and d_helper Calls
    assert!(has_import(
        g,
        "a_nested.bash::<module>#module",
        "b_nested.bash::<module>#module",
        "a_nested.bash",
        1,
    ));
    assert!(!has_import(
        g,
        "a_nested.bash::<module>#module",
        "d_target.bash::<module>#module",
        "a_nested.bash",
        2,
    ));
    assert!(!g.edges.iter().any(|e| {
        e.relation == RelationKind::Calls && e.provenance.site_file == "a_nested.bash"
    }));
    assert!(g
        .dependencies
        .direct_dependents("b_nested.bash")
        .contains("a_nested.bash"));

    // SH-SP-03: missing earlier `source` preserves ExternalOrMissingModule + waiter, blocks later `lib.bash`
    assert!(g.unresolved_references.iter().any(|u| {
        u.file == "missing_then_clean.bash"
            && u.line == 1
            && u.reason == UnresolvedRefReason::ExternalOrMissingModule
    }));
    assert!(g
        .dependencies
        .unresolved_module_waiters
        .get("bash:path:nonexistent.bash")
        .is_some_and(|w| w.contains("missing_then_clean.bash")));
    assert!(!g.edges.iter().any(|e| {
        e.relation == RelationKind::ImportsFrom
            && e.provenance.site_file == "missing_then_clean.bash"
    }));
    assert!(!g.edges.iter().any(|e| {
        e.relation == RelationKind::Calls && e.provenance.site_file == "missing_then_clean.bash"
    }));

    // SH-SP-04: cyclic earlier `source` preserves A -> cyc_p1 ImportsFrom & deps, blocks later `lib.bash`
    assert!(has_import(
        g,
        "cyc_then_clean.bash::<module>#module",
        "cyc_p1.bash::<module>#module",
        "cyc_then_clean.bash",
        1,
    ));
    assert!(!has_import(
        g,
        "cyc_then_clean.bash::<module>#module",
        "lib.bash::<module>#module",
        "cyc_then_clean.bash",
        2,
    ));
    assert!(!g.edges.iter().any(|e| {
        e.relation == RelationKind::Calls && e.provenance.site_file == "cyc_then_clean.bash"
    }));
}
