use priornoesis_graph::lang_registry::{descriptor_for, LanguageId, LanguageSupportStatus, LanguageTier};
use priornoesis_graph::scanner::{enabled_implemented_langs_mask, ScanOptions, LANG_MASK_KOTLIN};
use priornoesis_graph::{
    GraphIndexView, GraphPublisher, MmapCsrView, PublishOptions, PublishOutcome,
};
use std::fs;
use std::process::Command;
use tempfile::TempDir;

#[test]
fn p2c1_cli_tier2_default_exclusion_and_activation_contract() {
    let kt_desc = descriptor_for(LanguageId::Kotlin);
    assert_eq!(kt_desc.canonical_name, "kotlin");
    assert_eq!(kt_desc.tier, LanguageTier::Tier2);
    assert_eq!(kt_desc.support_status, LanguageSupportStatus::Implemented);
    assert_eq!(kt_desc.mask_bit, LANG_MASK_KOTLIN);

    let tier2_enabled = cfg!(feature = "tier2-langs");
    assert_eq!(kt_desc.grammar_compiled, tier2_enabled);
    assert_eq!(kt_desc.is_active_implemented(), tier2_enabled);
    assert_eq!(
        (enabled_implemented_langs_mask() & LANG_MASK_KOTLIN) != 0,
        tier2_enabled
    );
    assert_eq!(
        (ScanOptions::default().enabled_langs_mask & LANG_MASK_KOTLIN) != 0,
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
    fs::create_dir_all(ws.join("src/main/kotlin/app")).unwrap();
    fs::write(
        ws.join("src/main/kotlin/app/Prov.kt"),
        "package app\nfun pub() {}\n",
    )
    .unwrap();
    fs::write(
        ws.join("src/main/kotlin/app/Use.kt"),
        "package app\nfun go() { pub() }\n",
    )
    .unwrap();

    let pub_res = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default())
        .expect("publish kotlin workspace");
    assert!(matches!(pub_res.outcome, PublishOutcome::Published { .. }));

    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let view = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
    let has_prov = view
        .lookup_symbol("src/main/kotlin/app/Prov.kt::pub#function#4346a6c95410169c")
        .is_some();
    assert_eq!(has_prov, tier2_enabled);
}
