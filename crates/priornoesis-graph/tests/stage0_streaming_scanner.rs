use priornoesis_graph::scanner::{
    scan_workspace_inventory_with_limits, scan_workspace_inventory_with_options,
    scan_workspace_worktree_with_limits, scan_workspace_worktree_with_options, ScanHooks,
    ScanLimits, ScanOptions, LANG_MASK_BASH, LANG_MASK_C, LANG_MASK_CPP, LANG_MASK_KOTLIN,
    LANG_MASK_PYTHON, LANG_MASK_SWIFT,
};
use std::fs;
use std::path::Path;

fn write(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, bytes).unwrap();
}

fn assert_inventory_matches_full(root: &Path, opts: ScanOptions) {
    let hooks = ScanHooks::default();
    let full = scan_workspace_worktree_with_options(root, &hooks, opts).unwrap();
    let inv = scan_workspace_inventory_with_options(root, &hooks, opts).unwrap();
    assert_eq!(inv.digest, full.digest);
    assert_eq!(inv.source_entries.len(), full.sources.len());
    assert_eq!(inv.manifest_entries.len(), full.manifests.len());
    for entry in &inv.source_entries {
        let bytes = full.sources.get(&entry.rel_path).expect("source path");
        assert_eq!(entry.size_bytes, bytes.len() as u64);
        assert_eq!(&entry.content_blake3, blake3::hash(bytes).as_bytes());
    }
    for entry in &inv.manifest_entries {
        let bytes = full.manifests.get(&entry.rel_path).expect("manifest path");
        assert_eq!(entry.size_bytes, bytes.len() as u64);
        assert_eq!(&entry.content_blake3, blake3::hash(bytes).as_bytes());
    }
    assert_eq!(inv.c_rejected_header_paths, full.c_rejected_header_paths);
    assert_eq!(
        inv.cpp_rejected_header_paths,
        full.cpp_rejected_header_paths
    );
    assert_eq!(inv.kotlin_inventory, full.kotlin_inventory);
    assert_eq!(inv.swift_inventory, full.swift_inventory);
    assert_eq!(inv.skipped_symlinks, full.skipped_symlinks);
    assert_eq!(inv.skipped_special_files, full.skipped_special_files);
}

#[test]
fn streaming_inventory_digest_matches_retained_scan_python_fixture() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write(&root.join("z.py"), b"def z():\n    return 1\n");
    write(&root.join("a.py"), b"def a():\n    return 0\n");
    write(&root.join("pkg/mod.py"), b"class M:\n    pass\n");
    write(&root.join("requirements.txt"), b"blake3==1.8.7\n");
    write(&root.join("notes.txt"), b"not a source\n");
    write(&root.join("node_modules/ignored.py"), b"ignored = True\n");
    #[cfg(unix)]
    std::os::unix::fs::symlink(root.join("a.py"), root.join("linked.py")).unwrap();

    let opts = ScanOptions {
        enabled_langs_mask: LANG_MASK_PYTHON,
        resolution_profile_id: 7,
    };
    assert_inventory_matches_full(root, opts);
}

#[test]
fn streaming_inventory_digest_matches_retained_scan_conditional_languages() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write(&root.join("ok.c"), b"int ok(void) { return 1; }\n");
    write(&root.join("bad.c"), b"\xef\xbb\xbfinvalid utf8 \xff\n");
    write(
        &root.join("objcpp.h"),
        b"#import <Foundation/Foundation.h>\n",
    );
    write(&root.join("plain.h"), b"#pragma once\nint plain(void);\n");
    write(
        &root.join("ok.cpp"),
        b"#include <vector>\nint cpp() { return 2; }\n",
    );
    write(&root.join("script.sh"), b"#!/bin/sh\necho ok\n");
    write(&root.join("notscript.sh"), b"echo no-shebang\n");
    write(&root.join("run.bash"), b"echo extension-admitted\n");
    write(&root.join("Main.kt"), b"fun main() = println(\"ok\")\n");
    write(&root.join("Bad.kt"), b"\xffnot utf8\n");
    write(&root.join("Main.swift"), b"print(\"ok\")\n");
    write(&root.join("Bad.swift"), b"\xffnot utf8\n");

    let opts = ScanOptions {
        enabled_langs_mask: LANG_MASK_C
            | LANG_MASK_CPP
            | LANG_MASK_BASH
            | LANG_MASK_KOTLIN
            | LANG_MASK_SWIFT,
        resolution_profile_id: 9,
    };
    assert_inventory_matches_full(root, opts);
}

#[test]
fn streaming_inventory_preserves_scan_limits() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write(&root.join("a.py"), b"print('a')\n");
    write(&root.join("b.py"), b"print('b')\n");
    let opts = ScanOptions {
        enabled_langs_mask: LANG_MASK_PYTHON,
        resolution_profile_id: 0,
    };
    let limits = ScanLimits {
        max_source_files: 8,
        max_total_source_bytes: 12,
        max_total_manifest_bytes: 1024,
    };
    let hooks = ScanHooks::default();
    let full = scan_workspace_worktree_with_limits(root, &hooks, opts, &limits);
    let inv = scan_workspace_inventory_with_limits(root, &hooks, opts, &limits);
    assert_eq!(format!("{full:?}"), format!("{inv:?}"));
}

#[cfg(unix)]
#[test]
fn streaming_inventory_preserves_toctou_hook_mutation_detection() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("ws");
    fs::create_dir_all(&root).unwrap();
    let outside = tmp.path().join("outside.py");
    fs::write(&outside, "SECRET = 1
").unwrap();
    let victim = root.join("victim.py");
    fs::write(&victim, "def victim():
    return 1
").unwrap();
    let cb = |rel: &str| {
        if rel == "victim.py" {
            let _ = fs::remove_file(&victim);
            let _ = symlink(&outside, &victim);
        }
    };
    let hooks = ScanHooks {
        on_before_open: Some(&cb),
        ..ScanHooks::default()
    };
    let opts = ScanOptions {
        enabled_langs_mask: LANG_MASK_PYTHON,
        resolution_profile_id: 0,
    };
    let err = scan_workspace_inventory_with_options(&root, &hooks, opts).unwrap_err();
    assert!(matches!(
        err,
        priornoesis_graph::scanner::SnapshotScanError::ConcurrentMutation { .. }
    ));
}
