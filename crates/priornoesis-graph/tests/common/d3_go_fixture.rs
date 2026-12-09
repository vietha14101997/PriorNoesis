//! Shared neutral Go fixture and CSR community agreement helpers for Phase 2D-D3 controls.
#![allow(dead_code)]

use priornoesis_graph::leiden::{materialize_community_assignment, project_graph_ir, CommunityAssignment};
use priornoesis_graph::ir::GraphIr;
use priornoesis_graph::{GraphIndexView, MmapCsrView, OwnedCsrView};
use priornoesis_storage::GraphWorktreeLayout;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const TYPES_GO: &str = "package shapes\n\ntype Box struct {\n\tW int\n}\n\nfunc NewBox() *Box { return &Box{W: 1} }\n\nfunc (b *Box) Clone() *Box { return &Box{W: b.W} }\n";
pub const METHODS_GO: &str = "package shapes\n\nfunc (b *Box) Area() int { return b.W * helper() }\n";
pub const UTIL_GO: &str = "package shapes\n\nfunc helper() int { return 2 }\n";
pub const ZPLAT_GO: &str = "//go:build linux\n\npackage shapes\n\nfunc (b *Box) Scale() int { return b.W * 2 }\n";
pub const MAIN_GO: &str = "package app\n\nimport \"example.com/m/shapes\"\n\nfunc Run() int {\n\tb := shapes.NewBox()\n\treturn b.Area()\n}\n";
pub const EXTRA_GO: &str = "package app\n\nimport \"example.com/m/shapes\"\n\nfunc Extra() int { return shapes.NewBox().W + Run() }\n";
pub const GO_MOD: &str = "module example.com/m\n\ngo 1.22\n";

pub fn fixture_with_pkg_dir(dir: &str) -> (BTreeMap<String, Vec<u8>>, BTreeMap<String, Vec<u8>>) {
    let imp = format!("\"example.com/m/{dir}\"");
    let mut s = BTreeMap::new();
    s.insert(format!("{dir}/types.go"), TYPES_GO.as_bytes().to_vec());
    s.insert(format!("{dir}/methods.go"), METHODS_GO.as_bytes().to_vec());
    s.insert(format!("{dir}/util.go"), UTIL_GO.as_bytes().to_vec());
    s.insert(format!("{dir}/zplat.go"), ZPLAT_GO.as_bytes().to_vec());
    s.insert("app/main.go".to_string(), MAIN_GO.replace("\"example.com/m/shapes\"", &imp).into_bytes());
    s.insert("app/extra.go".to_string(), EXTRA_GO.replace("\"example.com/m/shapes\"", &imp).into_bytes());
    let mut m = BTreeMap::new();
    m.insert("go.mod".to_string(), GO_MOD.as_bytes().to_vec());
    (s, m)
}

pub fn fixture() -> (BTreeMap<String, Vec<u8>>, BTreeMap<String, Vec<u8>>) {
    fixture_with_pkg_dir("shapes")
}

pub fn write_ws(root: &Path, s: &BTreeMap<String, Vec<u8>>, m: &BTreeMap<String, Vec<u8>>) {
    for (rel, bytes) in s.iter().chain(m.iter()) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, bytes).unwrap();
    }
}

pub fn assert_csr_matches(layout: &GraphWorktreeLayout, ca: &CommunityAssignment) {
    let owned = OwnedCsrView::open_latest(layout).unwrap();
    let mmap = unsafe { MmapCsrView::open_latest(layout) }.unwrap();
    assert_eq!(owned.community_names(), ca.community_names);
    assert_eq!(mmap.community_names(), ca.community_names);
    for (k, &cid) in &ca.node_communities {
        let id = owned.lookup_symbol(k).unwrap_or_else(|| panic!("missing {k}")).id;
        assert_eq!(owned.node_community_id(id), Some(cid), "{k}");
        let mid = mmap.lookup_symbol(k).unwrap().id;
        assert_eq!(mmap.node_community_id(mid), Some(cid), "{k}");
    }
    for (f, &cid) in &ca.file_communities {
        assert_eq!(owned.file_community_id(f), Some(cid), "{f}");
        assert_eq!(mmap.file_community_id(f), Some(cid), "{f}");
    }
}

pub fn stale_singleton_assignment(ir: &GraphIr) -> CommunityAssignment {
    let (keys, g, _) = project_graph_ir(ir).unwrap();
    let raw: Vec<usize> = (0..keys.len()).collect();
    materialize_community_assignment(ir, &keys, &g, &raw).unwrap()
}
