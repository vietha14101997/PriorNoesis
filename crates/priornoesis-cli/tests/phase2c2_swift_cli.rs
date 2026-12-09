use priornoesis_graph::lang_registry::{descriptor_for, LanguageId, LanguageSupportStatus, LanguageTier};
use priornoesis_graph::scanner::{enabled_implemented_langs_mask, ScanOptions, LANG_MASK_SWIFT};
use priornoesis_graph::{
    GraphIndexView, GraphPublisher, MmapCsrView, PublishOptions, PublishOutcome,
};
use std::fs;
use std::process::Command;
use tempfile::TempDir;

#[test]
fn p2c2_cli_swift_tier2_exclusion_and_activation() {
    let sw_desc = descriptor_for(LanguageId::Swift);
    assert_eq!(sw_desc.canonical_name, "swift");
    assert_eq!(sw_desc.tier, LanguageTier::Tier2);
    assert_eq!(sw_desc.support_status, LanguageSupportStatus::Implemented);
    assert_eq!(sw_desc.mask_bit, LANG_MASK_SWIFT);

    let tier2_enabled = cfg!(feature = "tier2-langs");
    assert_eq!(sw_desc.grammar_compiled, tier2_enabled);
    assert_eq!(sw_desc.is_active_implemented(), tier2_enabled);
    assert_eq!(
        (enabled_implemented_langs_mask() & LANG_MASK_SWIFT) != 0,
        tier2_enabled
    );
    assert_eq!(
        (ScanOptions::default().enabled_langs_mask & LANG_MASK_SWIFT) != 0,
        tier2_enabled
    );

    let bin = env!("CARGO_BIN_EXE_priornoesis");
    let out = Command::new(bin)
        .arg("doctor")
        .output()
        .expect("run priornoesis doctor");
    assert!(
        out.status.success(),
        "priornoesis doctor failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    fs::create_dir_all(&ws).unwrap();
    fs::write(
        ws.join("S1.swift"),
        "private func run() -> Int {\n    return inc(x: 41)\n}\nprivate func inc(x: Int) -> Int {\n    return x\n}\n",
    )
    .unwrap();

    let pub_res = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default())
        .expect("publish swift workspace");
    assert!(matches!(pub_res.outcome, PublishOutcome::Published { .. }));

    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let view = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
    let has_run = view
        .lookup_symbol("S1.swift::run#function#97ab45e4164f4107")
        .is_some();
    assert_eq!(has_run, tier2_enabled);
}
