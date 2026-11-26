use crate::ir::{
    EdgeProvenanceKind, FileInvalidationRecord, FileIrSummary, GraphIr, IncrementalUpdateReport,
    InvalidationReason, IrEdge, IrInvariantError, IrNode, IrResolutionCompleteness,
    NodeIdentityKind, UnresolvedRefKind, UnresolvedRefReason, UnresolvedReference,
};
use crate::rust_lang::{
    classify_cfg_attrs, normalize_rust_rel_path, CfgStatus, RustFileExtraction, RustParseStatus,
};
use crate::workspace_ir::is_rust_manifest;
use crate::RelationKind;
use blake3::Hasher;
use std::collections::{BTreeMap, BTreeSet};
use tree_sitter::{Node, Parser};

const MAX_EXPORT_DEPTH: usize = 16;

#[derive(Debug, Clone, Default)]
struct DepSpec {
    raw_target_pkg: Option<String>, // exact raw `package = "..."` without `-` -> `_` normalization
    path: Option<String>,
    workspace: bool,
    unsupported: bool,
}

#[derive(Debug, Clone, Default)]
struct ParsedCargoToml {
    raw_pkg_name: Option<String>, // exact raw `[package] name` without `-` -> `_` normalization
    has_workspace_section: bool,
    lib_path: Option<String>,
    bin_paths: Vec<String>,
    test_paths: Vec<String>,
    build_script: Option<String>,
    workspace_members: Vec<String>,
    workspace_deps: BTreeMap<String, DepSpec>,
    duplicate_workspace_deps: BTreeSet<String>,
    normal_deps: BTreeMap<String, DepSpec>,
    dev_deps: BTreeMap<String, DepSpec>,
    build_deps: BTreeMap<String, DepSpec>,
    cfg_unknown_deps: BTreeSet<String>,
    unsupported_syntax: Option<String>,
}

fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_dq = false;
    let mut in_sq = false;
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        if in_dq {
            if ch == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if ch == b'"' {
                in_dq = false;
            }
        } else if in_sq {
            if ch == b'\'' {
                in_sq = false;
            }
        } else if ch == b'"' {
            in_dq = true;
        } else if ch == b'\'' {
            in_sq = true;
        } else if ch == b'#' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn unquote_toml(s: &str) -> Option<String> {
    let t = s.trim();
    if let Some(inner) = t.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        Some(inner.to_string())
    } else {
        t.strip_prefix('\'')
            .and_then(|x| x.strip_suffix('\''))
            .map(ToString::to_string)
    }
}

fn parse_toml_string_array(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let inner = s.trim().trim_start_matches('[').trim_end_matches(']');
    for part in inner.split(',') {
        if let Some(v) = unquote_toml(part) {
            out.push(v);
        }
    }
    out
}

fn unquote_or_trim_toml_key(k: &str) -> String {
    unquote_toml(k).unwrap_or_else(|| k.trim().to_string())
}

fn parse_dep_spec(val: &str) -> DepSpec {
    let t = val.trim();
    if let Some(inner) = t.strip_prefix('{').and_then(|x| x.strip_suffix('}')) {
        let mut spec = DepSpec::default();
        for kv in inner.split(',') {
            let Some((k, v)) = kv.split_once('=') else {
                continue;
            };
            match k.trim() {
                "path" => spec.path = unquote_toml(v),
                "package" => spec.raw_target_pkg = unquote_toml(v),
                "workspace" => spec.workspace = v.trim() == "true",
                _ => {}
            }
        }
        if spec.workspace && spec.path.is_some() {
            spec.unsupported = true;
        }
        spec
    } else if unquote_toml(t).is_some() {
        DepSpec::default() // registry version string, no local path
    } else {
        DepSpec {
            unsupported: true,
            ..Default::default()
        }
    }
}

fn parse_static_cargo_toml(raw: &str) -> ParsedCargoToml {
    let mut out = ParsedCargoToml::default();
    let mut section = String::new();
    let mut pending_key: Option<String> = None;
    let mut pending_arr = String::new();

    for raw_line in raw.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(pk) = pending_key.take() {
            pending_arr.push(' ');
            pending_arr.push_str(line);
            if line.contains(']') {
                let items = parse_toml_string_array(&pending_arr);
                if section == "workspace" && pk == "members" {
                    out.workspace_members = items;
                }
                pending_arr.clear();
            } else {
                pending_key = Some(pk);
            }
            continue;
        }
        if line.starts_with("[[") && line.ends_with("]]") {
            section = format!("arr:{}", line[2..line.len() - 2].trim());
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            if matches!(section.as_str(), "workspace" | "workspace.dependencies") {
                out.has_workspace_section = true;
            }
            continue;
        }
        let Some((k_raw, v_raw)) = line.split_once('=') else {
            out.unsupported_syntax = Some(format!("unrecognized Cargo.toml line: {line}"));
            continue;
        };
        let k = k_raw.trim();
        let v = v_raw.trim();

        if v.starts_with('[') && !v.contains(']') {
            pending_key = Some(k.to_string());
            pending_arr = v.to_string();
            continue;
        }

        match section.as_str() {
            "package" => {
                if k == "name" {
                    out.raw_pkg_name = unquote_toml(v);
                } else if k == "build" {
                    out.build_script = unquote_toml(v);
                }
            }
            "lib" => {
                if k == "path" {
                    out.lib_path = unquote_toml(v);
                }
            }
            "arr:bin" => {
                if k == "path" {
                    if let Some(p) = unquote_toml(v) {
                        out.bin_paths.push(p);
                    }
                }
            }
            "arr:test" => {
                if k == "path" {
                    if let Some(p) = unquote_toml(v) {
                        out.test_paths.push(p);
                    }
                }
            }
            "workspace" => {
                if k == "members" {
                    out.workspace_members = parse_toml_string_array(v);
                }
            }
            "workspace.dependencies" | "dependencies" | "dev-dependencies" | "build-dependencies" => {
                let is_ws_deps = section == "workspace.dependencies";
                if let Some((dep_alias, sub_k)) = k.split_once('.') {
                    let raw_key = unquote_or_trim_toml_key(dep_alias);
                    let target_map = match section.as_str() {
                        "workspace.dependencies" => &mut out.workspace_deps,
                        "dependencies" => &mut out.normal_deps,
                        "dev-dependencies" => &mut out.dev_deps,
                        "build-dependencies" => &mut out.build_deps,
                        _ => unreachable!(),
                    };
                    let entry = target_map.entry(raw_key).or_default();
                    match sub_k.trim() {
                        "path" => entry.path = unquote_toml(v),
                        "package" => entry.raw_target_pkg = unquote_toml(v),
                        "workspace" => entry.workspace = v == "true",
                        _ => {}
                    }
                    if entry.workspace && entry.path.is_some() {
                        entry.unsupported = true;
                    }
                } else {
                    let raw_key = unquote_or_trim_toml_key(k);
                    let target_map = match section.as_str() {
                        "workspace.dependencies" => &mut out.workspace_deps,
                        "dependencies" => &mut out.normal_deps,
                        "dev-dependencies" => &mut out.dev_deps,
                        "build-dependencies" => &mut out.build_deps,
                        _ => unreachable!(),
                    };
                    if let Some(existing) = target_map.get_mut(&raw_key) {
                        if is_ws_deps {
                            out.duplicate_workspace_deps.insert(raw_key);
                        }
                        existing.unsupported = true;
                    } else {
                        target_map.insert(raw_key, parse_dep_spec(v));
                    }
                }
            }
            other if other.starts_with("target.") => {
                let dep_alias = k.split('.').next().unwrap_or(k).trim().replace('-', "_");
                out.cfg_unknown_deps.insert(dep_alias);
            }
            _ => {}
        }
    }
    out
}

fn parent_rel_dir(rel_path: &str) -> String {
    match rel_path.rsplit_once('/') {
        Some((d, _)) => d.to_string(),
        None => String::new(),
    }
}

fn join_rel(dir: &str, rel: &str) -> Option<String> {
    let mut parts: Vec<String> = if dir.is_empty() {
        Vec::new()
    } else {
        dir.split('/').filter(|s| !s.is_empty()).map(ToString::to_string).collect()
    };
    for seg in rel.replace('\\', "/").split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other.to_string()),
        }
    }
    Some(parts.join("/"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetKind {
    Normal,
    IntegrationTest,
    BuildScript,
    OrphanOrUnknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DepResolution {
    Local(String), // pkg_dir of verified target crate
    External,      // declared non-local dependency (e.g. registry)
    Unsupported,
}

#[derive(Debug, Clone)]
struct CratePkg {
    crate_name: String,
    lib_root: Option<String>,
    bin_roots: Vec<String>,
    test_roots: Vec<String>,
    build_root: Option<String>,
    normal_deps: BTreeMap<String, DepResolution>,
    test_deps: BTreeMap<String, DepResolution>,
    build_deps: BTreeMap<String, DepResolution>,
    cfg_unknown_deps: BTreeSet<String>,
    unsupported_manifest: Option<String>,
}

#[derive(Debug, Clone)]
struct ModDecl {
    name: String,
    path_attr: Option<String>,
    has_non_literal_path: bool,
    cfg: CfgStatus,
    line: u32,
}

#[derive(Debug, Clone)]
struct UseDecl {
    prefix: String,        // "crate", "self", "super", or crate/mod name
    segments: Vec<String>, // path segments after prefix
    local_alias: String,
    is_glob: bool,
    is_pub: bool,
    cfg: CfgStatus,
    line: u32,
}

#[derive(Debug, Clone)]
struct ImplDecl {
    trait_name: Option<String>,
    type_name: String,
    cfg: CfgStatus,
    line: u32,
}

#[derive(Debug, Clone)]
struct RustCallSite {
    enclosing_key: String,
    expr_kind: RustCallKind,
    cfg: CfgStatus,
    in_test_ctx: bool,
    line: u32,
    local_types: BTreeMap<String, (String, bool)>, // var -> (TypeName, is_dyn_or_bound)
}

#[derive(Debug, Clone)]
enum RustCallKind {
    Path(String),
    Method { receiver: String, method: String },
    MacroArgPath(String),
    UnsupportedMacro(String),
}

#[derive(Debug, Clone)]
struct ParsedRustFile {
    extraction: RustFileExtraction,
    mod_decls: Vec<ModDecl>,
    uses: Vec<UseDecl>,
    impls: Vec<ImplDecl>,
    calls: Vec<RustCallSite>,
    has_macro_or_cfg_unknown: bool,
    has_impl_or_trait: bool,
    content_blake3: String,
    body_fp: String,
    resolution_fp: String,
}

fn node_str<'a>(n: Node<'_>, src: &'a [u8]) -> &'a str {
    std::str::from_utf8(&src[n.start_byte()..n.end_byte()]).unwrap_or("")
}

fn expand_use_tree(
    node: Node<'_>,
    src: &[u8],
    prefix: &mut Vec<String>,
    is_pub: bool,
    cfg: &CfgStatus,
    line: u32,
    out: &mut Vec<UseDecl>,
) {
    match node.kind() {
        "identifier" | "crate" | "self" | "super" => {
            let mut full = prefix.clone();
            full.push(node_str(node, src).trim().to_string());
            if let Some((first, rest)) = full.split_first() {
                let alias = rest.last().cloned().unwrap_or_else(|| first.clone());
                out.push(UseDecl {
                    prefix: first.clone(),
                    segments: rest.to_vec(),
                    local_alias: alias,
                    is_glob: false,
                    is_pub,
                    cfg: cfg.clone(),
                    line,
                });
            }
        }
        "scoped_identifier" => {
            let txt = node_str(node, src).trim();
            let mut full = prefix.clone();
            for seg in txt.split("::") {
                let t = seg.trim();
                if !t.is_empty() {
                    full.push(t.to_string());
                }
            }
            if let Some((first, rest)) = full.split_first() {
                let alias = rest.last().cloned().unwrap_or_else(|| first.clone());
                out.push(UseDecl {
                    prefix: first.clone(),
                    segments: rest.to_vec(),
                    local_alias: alias,
                    is_glob: false,
                    is_pub,
                    cfg: cfg.clone(),
                    line,
                });
            }
        }
        "use_as_clause" => {
            if let (Some(path_n), Some(alias_n)) = (
                node.child_by_field_name("path"),
                node.child_by_field_name("alias"),
            ) {
                let alias = node_str(alias_n, src).trim().to_string();
                let mut tmp = Vec::new();
                expand_use_tree(path_n, src, prefix, is_pub, cfg, line, &mut tmp);
                for mut u in tmp {
                    u.local_alias = alias.clone();
                    out.push(u);
                }
            }
        }
        "use_wildcard" => {
            let mut full = prefix.clone();
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                let txt = node_str(ch, src).trim();
                for seg in txt.split("::") {
                    if !seg.is_empty() {
                        full.push(seg.to_string());
                    }
                }
            }
            if let Some((first, rest)) = full.split_first() {
                out.push(UseDecl {
                    prefix: first.clone(),
                    segments: rest.to_vec(),
                    local_alias: "*".to_string(),
                    is_glob: true,
                    is_pub,
                    cfg: cfg.clone(),
                    line,
                });
            }
        }
        "scoped_use_list" => {
            let mut saved_len = prefix.len();
            if let Some(p) = node.child_by_field_name("path") {
                for seg in node_str(p, src).trim().split("::") {
                    let t = seg.trim();
                    if !t.is_empty() {
                        prefix.push(t.to_string());
                    }
                }
            }
            if let Some(list) = node.child_by_field_name("list") {
                let mut lc = list.walk();
                for item in list.named_children(&mut lc) {
                    expand_use_tree(item, src, prefix, is_pub, cfg, line, out);
                }
            }
            prefix.truncate(saved_len);
            let _ = &mut saved_len;
        }
        "use_list" => {
            let mut lc = node.walk();
            for item in node.named_children(&mut lc) {
                expand_use_tree(item, src, prefix, is_pub, cfg, line, out);
            }
        }
        _ => {}
    }
}

fn strip_ty_base(raw: &str) -> Option<(String, bool)> {
    let mut s = raw.trim();
    while let Some(rest) = s
        .strip_prefix('&')
        .or_else(|| s.strip_prefix("mut "))
        .or_else(|| s.strip_prefix("'static "))
    {
        s = rest.trim();
    }
    let is_dyn = s.starts_with("dyn ");
    if is_dyn {
        s = s.strip_prefix("dyn ").unwrap_or(s).trim();
    }
    let before_lt = s.split('<').next().unwrap_or(s).trim();
    let last = before_lt.rsplit("::").next().unwrap_or(before_lt).trim();
    if last.is_empty() || !last.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        None
    } else {
        Some((last.to_string(), is_dyn))
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_rust_calls_in_body(
    node: Node<'_>,
    src: &[u8],
    enclosing_key: &str,
    cfg: &CfgStatus,
    in_test_ctx: bool,
    local_types: &mut BTreeMap<String, (String, bool)>,
    calls: &mut Vec<RustCallSite>,
    has_macro_or_cfg_unknown: &mut bool,
    macro_parser: &mut Parser,
) {
    let line = node.start_position().row as u32 + 1;
    match node.kind() {
        "let_declaration" => {
            if let Some(pat) = node.child_by_field_name("pattern") {
                let var = node_str(pat, src).trim().to_string();
                if let Some(ty) = node.child_by_field_name("type") {
                    if let Some((tname, is_dyn)) = strip_ty_base(node_str(ty, src)) {
                        local_types.insert(var.clone(), (tname, is_dyn));
                    }
                } else if let Some(val) = node.child_by_field_name("value") {
                    if val.kind() == "identifier" {
                        // `let v = StrictVerifier;`
                        local_types.insert(var, (node_str(val, src).trim().to_string(), false));
                    } else if val.kind() == "struct_expression" {
                        if let Some(sn) = val.child_by_field_name("name") {
                            if let Some((tname, _)) = strip_ty_base(node_str(sn, src)) {
                                local_types.insert(var, (tname, false));
                            }
                        }
                    } else if val.kind() == "call_expression" {
                        if let Some(func) = val.child_by_field_name("function") {
                            let ft = node_str(func, src).trim();
                            if let Some((ty_part, _)) = ft.rsplit_once("::") {
                                if let Some((tname, _)) = strip_ty_base(ty_part) {
                                    local_types.insert(var, (tname, false));
                                }
                            }
                        }
                    }
                }
            }
        }
        "call_expression" => {
            if let Some(func) = node.child_by_field_name("function") {
                if func.kind() == "field_expression" {
                    if let (Some(val), Some(fld)) = (
                        func.child_by_field_name("value"),
                        func.child_by_field_name("field"),
                    ) {
                        calls.push(RustCallSite {
                            enclosing_key: enclosing_key.to_string(),
                            expr_kind: RustCallKind::Method {
                                receiver: node_str(val, src).trim().to_string(),
                                method: node_str(fld, src).trim().to_string(),
                            },
                            cfg: cfg.clone(),
                            in_test_ctx,
                            line,
                            local_types: local_types.clone(),
                        });
                    }
                } else {
                    calls.push(RustCallSite {
                        enclosing_key: enclosing_key.to_string(),
                        expr_kind: RustCallKind::Path(node_str(func, src).trim().to_string()),
                        cfg: cfg.clone(),
                        in_test_ctx,
                        line,
                        local_types: local_types.clone(),
                    });
                }
            }
        }
        "macro_invocation" => {
            let macro_name = node
                .child_by_field_name("macro")
                .map(|m| node_str(m, src).trim().to_string())
                .unwrap_or_default();
            if matches!(
                macro_name.as_str(),
                "assert"
                    | "assert_eq"
                    | "assert_ne"
                    | "debug_assert"
                    | "debug_assert_eq"
                    | "dbg"
                    | "println"
                    | "eprintln"
                    | "format"
                    | "vec"
            ) {
                if let Some(tt) = {
                let mut tc = node.walk();
                let found = node.children(&mut tc).find(|c| c.kind() == "token_tree");
                found
            } {
                    // Inspect token_tree text for simple `ident(...)` calls
                    let raw = node_str(tt, src);
                    crate::rust_lang::record_rust_macro_parse();
                    let wrapped = format!("fn __w() {{ {raw} }}");
                    if let Some(wt) = macro_parser.parse(wrapped.as_bytes(), None) {
                        #[allow(clippy::too_many_arguments)]
                        fn scan_macro_calls(
                            n: Node<'_>,
                            wsrc: &[u8],
                            enc: &str,
                            cfg: &CfgStatus,
                            in_test: bool,
                            ltypes: &BTreeMap<String, (String, bool)>,
                            line: u32,
                            out: &mut Vec<RustCallSite>,
                        ) {
                            if n.kind() == "call_expression" {
                                if let Some(f) = n.child_by_field_name("function") {
                                    let ft = node_str(f, wsrc).trim().to_string();
                                    out.push(RustCallSite {
                                        enclosing_key: enc.to_string(),
                                        expr_kind: RustCallKind::MacroArgPath(ft),
                                        cfg: cfg.clone(),
                                        in_test_ctx: in_test,
                                        line,
                                        local_types: ltypes.clone(),
                                    });
                                }
                            }
                            let mut c = n.walk();
                            for ch in n.children(&mut c) {
                                scan_macro_calls(ch, wsrc, enc, cfg, in_test, ltypes, line, out);
                            }
                        }
                        scan_macro_calls(
                            wt.root_node(),
                            wrapped.as_bytes(),
                            enclosing_key,
                            cfg,
                            in_test_ctx,
                            local_types,
                            line,
                            calls,
                        );
                    }
                }
            } else {
                *has_macro_or_cfg_unknown = true;
                calls.push(RustCallSite {
                    enclosing_key: enclosing_key.to_string(),
                    expr_kind: RustCallKind::UnsupportedMacro(format!("{macro_name}!")),
                    cfg: cfg.clone(),
                    in_test_ctx,
                    line,
                    local_types: local_types.clone(),
                });
            }
            return;
        }
        _ => {}
    }

    let mut c = node.walk();
    for ch in node.children(&mut c) {
        if !matches!(ch.kind(), "function_item" | "impl_item" | "mod_item") {
            collect_rust_calls_in_body(
                ch,
                src,
                enclosing_key,
                cfg,
                in_test_ctx,
                local_types,
                calls,
                has_macro_or_cfg_unknown,
                macro_parser,
            );
        }
    }
}

fn parse_rust_file(
    rel_path: &str,
    bytes: &[u8],
    manifests: &BTreeMap<String, Vec<u8>>,
    parser: &mut Option<Parser>,
) -> ParsedRustFile {
    let parser_ref = match parser {
        Some(p) => Some(p),
        None => {
            *parser = crate::rust_lang::new_rust_parser();
            parser.as_mut()
        }
    };
    let (extraction, tree) = match parser_ref {
        Some(p) => crate::rust_lang::extract_rust_file_with_parser(rel_path, bytes, p),
        None => (
            crate::rust_lang::extract_rust_file_from_tree(rel_path, bytes, None),
            None,
        ),
    };
    let content_blake3 = hex::encode(blake3::hash(bytes).as_bytes());
    let mut mod_decls = Vec::new();
    let mut uses = Vec::new();
    let mut impls = Vec::new();
    let mut calls = Vec::new();
    let mut has_macro_or_cfg_unknown = false;
    let mut has_impl_or_trait = false;

    if let (Some(ref tree), Some(macro_parser)) = (tree, parser.as_mut()) {
            #[allow(clippy::too_many_arguments)]
            fn walk_mod(
                parent: Node<'_>,
                bytes: &[u8],
                extraction: &RustFileExtraction,
                container: Option<&str>,
                parent_cfg: &CfgStatus,
                in_test_ctx: bool,
                mod_decls: &mut Vec<ModDecl>,
                uses: &mut Vec<UseDecl>,
                impls: &mut Vec<ImplDecl>,
                calls: &mut Vec<RustCallSite>,
                has_macro_or_cfg_unknown: &mut bool,
                has_impl_or_trait: &mut bool,
                macro_parser: &mut Parser,
            ) {
                let mut c = parent.walk();
                let mut pending_attrs: Vec<Node<'_>> = Vec::new();
                for ch in parent.children(&mut c) {
                    if matches!(ch.kind(), "line_comment" | "block_comment") {
                        continue;
                    }
                    if matches!(ch.kind(), "attribute_item" | "inner_attribute_item") {
                        pending_attrs.push(ch);
                        continue;
                    }
                    let item_cfg = parent_cfg.merge(&classify_cfg_attrs(&pending_attrs, bytes));
                    if matches!(item_cfg, CfgStatus::CfgUnknown(_)) {
                        *has_macro_or_cfg_unknown = true;
                    }
                    let item_in_test = in_test_ctx || matches!(item_cfg, CfgStatus::CfgTest);
                    let line = ch.start_position().row as u32 + 1;

                    match ch.kind() {
                        "mod_item" => {
                            if let Some(nn) = ch.child_by_field_name("name") {
                                let mname = node_str(nn, bytes).trim().to_string();
                                if let Some(body) = ch.child_by_field_name("body") {
                                    let next_c = match container {
                                        Some(c) => format!("{c}.{mname}"),
                                        None => mname,
                                    };
                                    walk_mod(
                                        body,
                                        bytes,
                                        extraction,
                                        Some(&next_c),
                                        &item_cfg,
                                        item_in_test,
                                        mod_decls,
                                        uses,
                                        impls,
                                        calls,
                                        has_macro_or_cfg_unknown,
                                        has_impl_or_trait,
                                        macro_parser,
                                    );
                                } else {
                                    let mut path_attr = None;
                                    let mut has_non_literal_path = false;
                                    for a in &pending_attrs {
                                        let atxt = node_str(*a, bytes);
                                        if atxt.contains("path") && atxt.contains('=') {
                                            if let Some((_, rhs)) = atxt.split_once('=') {
                                                let rhs_trim = rhs.trim().trim_end_matches(']').trim();
                                                if let Some(lit) = unquote_toml(rhs_trim) {
                                                    path_attr = Some(lit);
                                                } else {
                                                    has_non_literal_path = true;
                                                }
                                            }
                                        }
                                    }
                                    mod_decls.push(ModDecl {
                                        name: mname,
                                        path_attr,
                                        has_non_literal_path,
                                        cfg: item_cfg,
                                        line,
                                    });
                                }
                            }
                        }
                        "use_declaration" => {
                            let is_pub = node_str(ch, bytes).trim_start().starts_with("pub");
                            if let Some(arg) = ch.child_by_field_name("argument") {
                                let mut prefix = Vec::new();
                                expand_use_tree(arg, bytes, &mut prefix, is_pub, &item_cfg, line, uses);
                            }
                        }
                        "trait_item" => {
                            *has_impl_or_trait = true;
                        }
                        "impl_item" => {
                            *has_impl_or_trait = true;
                            let trait_name = ch
                                .child_by_field_name("trait")
                                .and_then(|t| strip_ty_base(node_str(t, bytes)))
                                .map(|(n, _)| n);
                            let type_name = ch
                                .child_by_field_name("type")
                                .and_then(|t| strip_ty_base(node_str(t, bytes)))
                                .map(|(n, _)| n);
                            if let Some(tn) = type_name {
                                impls.push(ImplDecl {
                                    trait_name: trait_name.clone(),
                                    type_name: tn.clone(),
                                    cfg: item_cfg.clone(),
                                    line,
                                });
                                if let Some(body) = ch.child_by_field_name("body") {
                                    let next_c = match container {
                                        Some(c) => format!("{c}.{tn}"),
                                        None => tn,
                                    };
                                    let mut bc = body.walk();
                                    for mch in body.children(&mut bc) {
                                        if mch.kind() == "function_item" {
                                            if let Some(mn) = mch.child_by_field_name("name") {
                                                let mname = node_str(mn, bytes).trim();
                                                if let Some(msym) = extraction.symbols.iter().find(|s| {
                                                    s.container.as_deref() == Some(next_c.as_str())
                                                        && s.name == mname
                                                        && s.kind == "method"
                                                }) {
                                                    let mut ltypes = BTreeMap::new();
                                                    if let Some(params) = mch.child_by_field_name("parameters") {
                                                        let mut pc = params.walk();
                                                        for p in params.named_children(&mut pc) {
                                                            if let (Some(pn), Some(pt)) = (
                                                                p.child_by_field_name("pattern"),
                                                                p.child_by_field_name("type"),
                                                            ) {
                                                                if let Some((t, is_dyn)) = strip_ty_base(node_str(pt, bytes)) {
                                                                    ltypes.insert(node_str(pn, bytes).trim().to_string(), (t, is_dyn));
                                                                }
                                                            }
                                                        }
                                                    }
                                                    if let Some(fbody) = mch.child_by_field_name("body") {
                                                        collect_rust_calls_in_body(
                                                            fbody,
                                                            bytes,
                                                            &msym.key.to_canonical_string(),
                                                            &item_cfg,
                                                            item_in_test,
                                                            &mut ltypes,
                                                            calls,
                                                            has_macro_or_cfg_unknown,
                                                            macro_parser,
                                                        );
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        "function_item" => {
                            if let Some(nn) = ch.child_by_field_name("name") {
                                let fname = node_str(nn, bytes).trim();
                                if let Some(fsym) = extraction.symbols.iter().find(|s| {
                                    s.container.as_deref() == container
                                        && s.name == fname
                                        && s.kind == "function"
                                }) {
                                    let mut ltypes = BTreeMap::new();
                                    if let Some(tp) = ch.child_by_field_name("type_parameters") {
                                        let mut tc = tp.walk();
                                        for tparam in tp.named_children(&mut tc) {
                                            if tparam.kind() == "constrained_type_parameter" {
                                                if let (Some(tname), Some(bounds)) = (
                                                    tparam.child_by_field_name("left"),
                                                    tparam.child_by_field_name("bounds"),
                                                ) {
                                                    if let Some((tr, _)) = strip_ty_base(node_str(bounds, bytes)) {
                                                        ltypes.insert(
                                                            format!("@tp:{}", node_str(tname, bytes).trim()),
                                                            (tr, true),
                                                        );
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    if let Some(params) = ch.child_by_field_name("parameters") {
                                        let mut pc = params.walk();
                                        for p in params.named_children(&mut pc) {
                                            if let (Some(pn), Some(pt)) = (
                                                p.child_by_field_name("pattern"),
                                                p.child_by_field_name("type"),
                                            ) {
                                                let pt_raw = node_str(pt, bytes);
                                                if let Some((t, is_dyn)) = strip_ty_base(pt_raw) {
                                                    if let Some((bound_tr, _)) = ltypes.get(&format!("@tp:{t}")).cloned() {
                                                        ltypes.insert(
                                                            node_str(pn, bytes).trim().to_string(),
                                                            (bound_tr, true),
                                                        );
                                                    } else {
                                                        ltypes.insert(
                                                            node_str(pn, bytes).trim().to_string(),
                                                            (t, is_dyn),
                                                        );
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    if let Some(fbody) = ch.child_by_field_name("body") {
                                        collect_rust_calls_in_body(
                                            fbody,
                                            bytes,
                                            &fsym.key.to_canonical_string(),
                                            &item_cfg,
                                            item_in_test,
                                            &mut ltypes,
                                            calls,
                                            has_macro_or_cfg_unknown,
                                            macro_parser,
                                        );
                                    }
                                }
                            }
                        }
                        "macro_invocation" => {
                            *has_macro_or_cfg_unknown = true;
                            let mname = ch
                                .child_by_field_name("macro")
                                .map(|m| node_str(m, bytes).trim().to_string())
                                .unwrap_or_default();
                            calls.push(RustCallSite {
                                enclosing_key: format!("{}::<module>#module", extraction.rel_path),
                                expr_kind: RustCallKind::UnsupportedMacro(format!("{mname}!")),
                                cfg: item_cfg,
                                in_test_ctx: item_in_test,
                                line,
                                local_types: BTreeMap::new(),
                            });
                        }
                        _ => {}
                    }
                    pending_attrs.clear();
                }
            }
            walk_mod(
                tree.root_node(),
                bytes,
                &extraction,
                None,
                &CfgStatus::Unconditional,
                false,
                &mut mod_decls,
                &mut uses,
                &mut impls,
                &mut calls,
                &mut has_macro_or_cfg_unknown,
                &mut has_impl_or_trait,
                macro_parser,
            );
    }

    let mut body_h = Hasher::new();
    body_h.update(bytes);
    let body_fp = hex::encode(&body_h.finalize().as_bytes()[..16]);

    let mut res_h = Hasher::new();
    res_h.update(extraction.rel_path.as_bytes());
    res_h.update(&extraction.parse_error_count.to_le_bytes());
    for sym in &extraction.symbols {
        res_h.update(sym.key.to_canonical_string().as_bytes());
        res_h.update(sym.cfg_status.canonical_label().as_bytes());
    }
    for md in &mod_decls {
        res_h.update(md.name.as_bytes());
        res_h.update(md.cfg.canonical_label().as_bytes());
    }
    for u in &uses {
        res_h.update(u.prefix.as_bytes());
        for s in &u.segments {
            res_h.update(s.as_bytes());
        }
    }
    for im in &impls {
        if let Some(ref tr) = im.trait_name {
            res_h.update(tr.as_bytes());
        }
        res_h.update(im.type_name.as_bytes());
    }
    for (mp, mbytes) in manifests {
        if is_rust_manifest(mp) {
            res_h.update(mp.as_bytes());
            res_h.update(blake3::hash(mbytes).as_bytes());
        }
    }
    let resolution_fp = hex::encode(&res_h.finalize().as_bytes()[..16]);

    ParsedRustFile {
        extraction,
        mod_decls,
        uses,
        impls,
        calls,
        has_macro_or_cfg_unknown,
        has_impl_or_trait,
        content_blake3,
        body_fp,
        resolution_fp,
    }
}

#[derive(Debug, Clone)]
pub struct RustGraphBuilder {
    graph: GraphIr,
    sources: BTreeMap<String, Vec<u8>>,
    manifests: BTreeMap<String, Vec<u8>>,
}

impl RustGraphBuilder {
    pub fn graph(&self) -> &GraphIr {
        &self.graph
    }

    pub fn into_graph(self) -> GraphIr {
        self.graph
    }

    pub fn build_full_from_map(
        sources: &BTreeMap<String, Vec<u8>>,
    ) -> Result<Self, IrInvariantError> {
        Self::build_full_from_map_with_manifests(sources, &BTreeMap::new())
    }

    pub fn build_full_from_map_with_manifests(
        sources: &BTreeMap<String, Vec<u8>>,
        manifests: &BTreeMap<String, Vec<u8>>,
    ) -> Result<Self, IrInvariantError> {
        let mut norm_sources = BTreeMap::new();
        for (p, b) in sources {
            let np = normalize_rust_rel_path(p);
            if np.ends_with(".rs") {
                norm_sources.insert(np, b.clone());
            }
        }
        let mut norm_manifests = BTreeMap::new();
        for (p, b) in manifests {
            let np = normalize_rust_rel_path(p);
            if is_rust_manifest(&np) {
                norm_manifests.insert(np, b.clone());
            }
        }
        let graph = build_rust_graph(&norm_sources, &norm_manifests)?;
        Ok(Self {
            graph,
            sources: norm_sources,
            manifests: norm_manifests,
        })
    }

    pub fn apply_changes(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError> {
        let mut next_sources = self.sources.clone();
        let mut next_manifests = self.manifests.clone();
        let mut report = IncrementalUpdateReport::default();

        for p in removed_manifests {
            let np = normalize_rust_rel_path(p);
            if is_rust_manifest(&np) {
                next_manifests.remove(&np);
            }
        }
        for (p, b) in updated_manifests {
            let np = normalize_rust_rel_path(p);
            if is_rust_manifest(&np) {
                next_manifests.insert(np, b.clone());
            }
        }
        let manifest_changed = next_manifests != self.manifests;

        let mut added_or_removed = false;
        for p in removed_sources {
            let np = normalize_rust_rel_path(p);
            if next_sources.remove(&np).is_some() {
                added_or_removed = true;
                report.removed_files.insert(np.clone());
                report.invalidations.push(FileInvalidationRecord {
                    file: np,
                    reasons: [InvalidationReason::FileDeleted].into_iter().collect(),
                });
            }
        }

        let mut changed_files = BTreeSet::new();
        for (p, b) in updated_sources {
            let np = normalize_rust_rel_path(p);
            if !np.ends_with(".rs") {
                continue;
            }
            if !next_sources.contains_key(&np) {
                added_or_removed = true;
                changed_files.insert(np.clone());
                report.invalidations.push(FileInvalidationRecord {
                    file: np.clone(),
                    reasons: [InvalidationReason::FileAdded].into_iter().collect(),
                });
            } else if next_sources.get(&np) != Some(b) {
                changed_files.insert(np.clone());
                report.invalidations.push(FileInvalidationRecord {
                    file: np.clone(),
                    reasons: [InvalidationReason::FileContentChanged].into_iter().collect(),
                });
            }
            next_sources.insert(np, b.clone());
        }

        if !manifest_changed && !added_or_removed && changed_files.is_empty() {
            for f in self.graph.files.keys() {
                report.unchanged_reused_files.insert(f.clone());
            }
            return Ok(report);
        }

        // Intentional Phase 2A.5 conservative full-partition rebuild: report actual work
        // truthfully without overstating per-file reuse (deferred to Phase 2A.6).
        report.conservative_fallback_triggered = true;
        for f in next_sources.keys() {
            report.reparsed_files.insert(f.clone());
            report.reresolved_files.insert(f.clone());
        }

        let staged_graph = build_rust_graph(&next_sources, &next_manifests)?;
        self.graph = staged_graph;
        self.sources = next_sources;
        self.manifests = next_manifests;
        Ok(report)
    }
}

fn member_matches_pkg_dir(ws_dir: &str, member_pat: &str, pkg_dir: &str) -> bool {
    let trimmed = member_pat
        .trim()
        .trim_start_matches("./")
        .trim_end_matches('/');
    if let Some(prefix) = trimmed.strip_suffix("/*") {
        let Some(base) = join_rel(ws_dir, prefix) else {
            return false;
        };
        if base.is_empty() {
            !pkg_dir.is_empty() && !pkg_dir.contains('/')
        } else {
            pkg_dir
                .strip_prefix(&format!("{base}/"))
                .is_some_and(|rest| !rest.is_empty() && !rest.contains('/'))
        }
    } else {
        join_rel(ws_dir, trimmed).as_deref() == Some(pkg_dir)
    }
}

fn discover_crates(
    source_set: &BTreeSet<String>,
    manifests: &BTreeMap<String, Vec<u8>>,
) -> BTreeMap<String, CratePkg> {
    let mut parsed_cargos = BTreeMap::new();

    for (path, bytes) in manifests {
        if is_rust_manifest(path) {
            let pkg_dir = parent_rel_dir(path);
            let parsed = match std::str::from_utf8(bytes) {
                Ok(s) => parse_static_cargo_toml(s),
                Err(_) => ParsedCargoToml {
                    unsupported_syntax: Some(format!("non-utf8 {path}")),
                    ..Default::default()
                },
            };
            parsed_cargos.insert(pkg_dir, parsed);
        }
    }

    let mut crates: BTreeMap<String, CratePkg> = BTreeMap::new();
    if parsed_cargos.is_empty() {
        // Standalone fixture dir without Cargo.toml (e.g. rust_mini/)
        let lib_root = if source_set.contains("src/lib.rs") {
            Some("src/lib.rs".to_string())
        } else if source_set.contains("lib.rs") {
            Some("lib.rs".to_string())
        } else {
            None
        };
        let mut bin_roots = Vec::new();
        for c in ["src/main.rs", "main.rs"] {
            if source_set.contains(c) {
                bin_roots.push(c.to_string());
            }
        }
        crates.insert(
            String::new(),
            CratePkg {
                crate_name: "crate_root".to_string(),
                lib_root,
                bin_roots,
                test_roots: Vec::new(),
                build_root: None,
                normal_deps: BTreeMap::new(),
                test_deps: BTreeMap::new(),
                build_deps: BTreeMap::new(),
                cfg_unknown_deps: BTreeSet::new(),
                unsupported_manifest: None,
            },
        );
        return crates;
    }

    for (pkg_dir, pc) in &parsed_cargos {
        let Some(ref raw_cname) = pc.raw_pkg_name else {
            continue; // workspace-only virtual Cargo.toml
        };
        let prefix = if pkg_dir.is_empty() {
            String::new()
        } else {
            format!("{pkg_dir}/")
        };
        let lib_root = pc
            .lib_path
            .as_ref()
            .and_then(|p| join_rel(pkg_dir, p))
            .or_else(|| {
                let d = format!("{prefix}src/lib.rs");
                source_set.contains(&d).then_some(d)
            });
        let mut bin_roots = Vec::new();
        for bp in &pc.bin_paths {
            if let Some(j) = join_rel(pkg_dir, bp) {
                bin_roots.push(j);
            }
        }
        let dmain = format!("{prefix}src/main.rs");
        if source_set.contains(&dmain) && !bin_roots.contains(&dmain) {
            bin_roots.push(dmain);
        }
        for s in source_set {
            if s.starts_with(&format!("{prefix}src/bin/")) && s.ends_with(".rs") && !bin_roots.contains(s) {
                bin_roots.push(s.clone());
            }
        }
        let mut test_roots = Vec::new();
        for tp in &pc.test_paths {
            if let Some(j) = join_rel(pkg_dir, tp) {
                test_roots.push(j);
            }
        }
        for s in source_set {
            if s.starts_with(&format!("{prefix}tests/")) && s.ends_with(".rs") && !test_roots.contains(s) {
                test_roots.push(s.clone());
            }
        }
        let build_root = pc
            .build_script
            .as_ref()
            .and_then(|p| join_rel(pkg_dir, p))
            .or_else(|| {
                let d = format!("{prefix}build.rs");
                source_set.contains(&d).then_some(d)
            });

        // Nearest enclosing workspace manifest for `workspace = true` inheritance.
        let enclosing_ws = parsed_cargos
            .iter()
            .filter(|(ws_dir, ws_pc)| {
                ws_pc.has_workspace_section
                    && (ws_dir.is_empty()
                        || pkg_dir == *ws_dir
                        || pkg_dir.starts_with(&format!("{ws_dir}/")))
            })
            .max_by_key(|(ws_dir, _)| ws_dir.len())
            .filter(|(ws_dir, ws_pc)| {
                ws_pc.workspace_members.is_empty()
                    || pkg_dir == *ws_dir
                    || ws_pc
                        .workspace_members
                        .iter()
                        .any(|m| member_matches_pkg_dir(ws_dir, m, pkg_dir))
            });

        let resolve_deps = |raw_deps: &BTreeMap<String, DepSpec>| -> BTreeMap<String, DepResolution> {
            let mut alias_counts: BTreeMap<String, usize> = BTreeMap::new();
            for raw_key in raw_deps.keys() {
                *alias_counts.entry(raw_key.replace('-', "_")).or_insert(0) += 1;
            }

            let mut out: BTreeMap<String, DepResolution> = BTreeMap::new();
            for (raw_key, sp) in raw_deps {
                let rust_alias = raw_key.replace('-', "_");
                if alias_counts.get(&rust_alias).copied().unwrap_or(0) > 1 {
                    out.insert(rust_alias, DepResolution::Unsupported);
                    continue;
                }
                if sp.unsupported || (sp.workspace && sp.path.is_some()) {
                    out.insert(rust_alias, DepResolution::Unsupported);
                    continue;
                }

                let (eff_base_dir, eff_path, expected_raw_pkg) = if sp.workspace {
                    let Some((ws_dir, ws_pc)) = enclosing_ws else {
                        out.insert(rust_alias, DepResolution::Unsupported);
                        continue;
                    };
                    let ws_lookup = sp.raw_target_pkg.as_deref().unwrap_or(raw_key.as_str());
                    if ws_pc.duplicate_workspace_deps.contains(ws_lookup) {
                        out.insert(rust_alias, DepResolution::Unsupported);
                        continue;
                    }
                    let Some(wsp) = ws_pc.workspace_deps.get(ws_lookup) else {
                        out.insert(rust_alias, DepResolution::Unsupported);
                        continue;
                    };
                    if wsp.unsupported {
                        out.insert(rust_alias, DepResolution::Unsupported);
                        continue;
                    }
                    if sp.raw_target_pkg.is_some()
                        && wsp.raw_target_pkg.is_some()
                        && sp.raw_target_pkg != wsp.raw_target_pkg
                    {
                        out.insert(rust_alias, DepResolution::Unsupported);
                        continue;
                    }
                    let expected = wsp.raw_target_pkg.as_deref().unwrap_or(ws_lookup);
                    (ws_dir.as_str(), wsp.path.as_deref(), expected)
                } else {
                    let expected = sp.raw_target_pkg.as_deref().unwrap_or(raw_key.as_str());
                    (pkg_dir.as_str(), sp.path.as_deref(), expected)
                };

                if let Some(p) = eff_path {
                    let verified_target = join_rel(eff_base_dir, p).and_then(|target_dir| {
                        let target_pc = parsed_cargos.get(&target_dir)?;
                        if target_pc.raw_pkg_name.as_deref() == Some(expected_raw_pkg) {
                            Some(target_dir)
                        } else {
                            None
                        }
                    });
                    if let Some(target_dir) = verified_target {
                        out.insert(rust_alias, DepResolution::Local(target_dir));
                    } else {
                        // Explicit path dependency that cannot be verified (missing path or
                        // raw package identity mismatch) MUST fail closed — never fall back by name.
                        out.insert(rust_alias, DepResolution::Unsupported);
                    }
                } else {
                    // Preserve occupancy for registry-only / non-local declarations so they
                    // participate in normalized alias collision and test-context checks.
                    out.insert(rust_alias, DepResolution::External);
                }
            }
            out
        };

        let normal_deps = resolve_deps(&pc.normal_deps);
        let dev_deps = resolve_deps(&pc.dev_deps);
        let build_deps = resolve_deps(&pc.build_deps);

        let mut test_raw_keys: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for raw_key in pc.normal_deps.keys().chain(pc.dev_deps.keys()) {
            test_raw_keys
                .entry(raw_key.replace('-', "_"))
                .or_default()
                .insert(raw_key.clone());
        }
        let mut test_deps: BTreeMap<String, DepResolution> = BTreeMap::new();
        for (alias, raw_keys) in test_raw_keys {
            if raw_keys.len() > 1 {
                test_deps.insert(alias, DepResolution::Unsupported);
                continue;
            }
            let res = match (normal_deps.get(&alias), dev_deps.get(&alias)) {
                (Some(nr), Some(dr)) => {
                    if nr == dr && matches!(nr, DepResolution::Local(_)) {
                        nr.clone()
                    } else {
                        DepResolution::Unsupported
                    }
                }
                (Some(nr), None) => nr.clone(),
                (None, Some(dr)) => dr.clone(),
                (None, None) => unreachable!(),
            };
            test_deps.insert(alias, res);
        }

        crates.insert(
            pkg_dir.clone(),
            CratePkg {
                crate_name: raw_cname.replace('-', "_"),
                lib_root,
                bin_roots,
                test_roots,
                build_root,
                normal_deps,
                test_deps,
                build_deps,
                cfg_unknown_deps: pc.cfg_unknown_deps.clone(),
                unsupported_manifest: pc.unsupported_syntax.clone(),
            },
        );
    }

    crates
}

enum ModResolve {
    Resolved(String),
    Ambiguous(Vec<String>),
    Unsupported(String),
    Missing,
}

fn resolve_mod_decl(
    declaring_file: &str,
    md: &ModDecl,
    source_set: &BTreeSet<String>,
) -> ModResolve {
    if md.has_non_literal_path {
        return ModResolve::Unsupported("non-literal #[path]".to_string());
    }
    let dir = parent_rel_dir(declaring_file);
    if let Some(ref p) = md.path_attr {
        let Some(joined) = join_rel(&dir, p) else {
            return ModResolve::Unsupported(format!("#[path = \"{p}\"] escapes worktree"));
        };
        return if source_set.contains(&joined) {
            ModResolve::Resolved(joined)
        } else {
            ModResolve::Missing
        };
    }

    let file_name = declaring_file.rsplit('/').next().unwrap_or(declaring_file);
    let is_dir_root = matches!(file_name, "lib.rs" | "main.rs" | "mod.rs");
    let base_dir = if is_dir_root {
        dir
    } else {
        let stem = file_name.strip_suffix(".rs").unwrap_or(file_name);
        if dir.is_empty() {
            stem.to_string()
        } else {
            format!("{dir}/{stem}")
        }
    };

    let cand_rs = if base_dir.is_empty() {
        format!("{}.rs", md.name)
    } else {
        format!("{base_dir}/{}.rs", md.name)
    };
    let cand_mod = if base_dir.is_empty() {
        format!("{}/mod.rs", md.name)
    } else {
        format!("{base_dir}/{}/mod.rs", md.name)
    };

    match (source_set.contains(&cand_rs), source_set.contains(&cand_mod)) {
        (true, true) => ModResolve::Ambiguous(vec![cand_rs, cand_mod]),
        (true, false) => ModResolve::Resolved(cand_rs),
        (false, true) => ModResolve::Resolved(cand_mod),
        (false, false) => ModResolve::Missing,
    }
}

fn build_rust_graph(
    sources: &BTreeMap<String, Vec<u8>>,
    manifests: &BTreeMap<String, Vec<u8>>,
) -> Result<GraphIr, IrInvariantError> {
    let source_set: BTreeSet<String> = sources.keys().cloned().collect();
    let crates = discover_crates(&source_set, manifests);
    let mut parsed_by_file = BTreeMap::new();
    let mut rs_parser: Option<Parser> = None;
    for (rel, bytes) in sources {
        parsed_by_file.insert(rel.clone(), parse_rust_file(rel, bytes, manifests, &mut rs_parser));
    }

    // Assign files to owning crate & TargetKind + module parent map
    let mut file_crate: BTreeMap<String, String> = BTreeMap::new();
    let mut file_target_kind: BTreeMap<String, TargetKind> = BTreeMap::new();
    let mut file_crate_root: BTreeMap<String, String> = BTreeMap::new();
    let mut file_parent_mod: BTreeMap<String, String> = BTreeMap::new();
    let mut mod_child_map: BTreeMap<(String, String), String> = BTreeMap::new(); // (parent_file, mod_name) -> child_file

    for f in source_set.iter() {
        let mut best_dir: Option<&String> = None;
        for pkg_dir in crates.keys() {
            if (pkg_dir.is_empty() || f.starts_with(&format!("{pkg_dir}/")))
                && best_dir.is_none_or(|b| pkg_dir.len() > b.len())
            {
                best_dir = Some(pkg_dir);
            }
        }
        if let Some(bd) = best_dir {
            file_crate.insert(f.clone(), bd.clone());
        }
        file_target_kind.insert(f.clone(), TargetKind::OrphanOrUnknown);
    }

    // Walk mod trees from each crate root
    let mut walk_queue: Vec<(String, String, TargetKind)> = Vec::new();
    for (pkg_dir, pkg) in &crates {
        if let Some(ref lr) = pkg.lib_root {
            if source_set.contains(lr) {
                walk_queue.push((lr.clone(), lr.clone(), TargetKind::Normal));
            }
        }
        for br in &pkg.bin_roots {
            if source_set.contains(br) {
                walk_queue.push((br.clone(), br.clone(), TargetKind::Normal));
            }
        }
        for tr in &pkg.test_roots {
            if source_set.contains(tr) {
                walk_queue.push((tr.clone(), tr.clone(), TargetKind::IntegrationTest));
            }
        }
        if let Some(ref bld) = pkg.build_root {
            if source_set.contains(bld) {
                walk_queue.push((bld.clone(), bld.clone(), TargetKind::BuildScript));
            }
        }
        let _ = pkg_dir;
    }

    let mut visited_mods = BTreeSet::new();
    while let Some((cur_file, root_file, tk)) = walk_queue.pop() {
        if !visited_mods.insert(cur_file.clone()) {
            continue;
        }
        file_target_kind.insert(cur_file.clone(), tk);
        file_crate_root.insert(cur_file.clone(), root_file.clone());
        if let Some(pf) = parsed_by_file.get(&cur_file) {
            for md in &pf.mod_decls {
                if matches!(md.cfg, CfgStatus::CfgUnknown(_)) {
                    continue;
                }
                if let ModResolve::Resolved(child_file) = resolve_mod_decl(&cur_file, md, &source_set) {
                    mod_child_map.insert((cur_file.clone(), md.name.clone()), child_file.clone());
                    file_parent_mod.insert(child_file.clone(), cur_file.clone());
                    let child_tk = if matches!(md.cfg, CfgStatus::CfgTest) {
                        TargetKind::IntegrationTest
                    } else {
                        tk
                    };
                    walk_queue.push((child_file, root_file.clone(), child_tk));
                }
            }
        }
    }

    let mut ir = GraphIr::default();
    for (rel, pf) in &parsed_by_file {
        let mod_ck = format!("{rel}::<module>#module");
        ir.nodes.insert(
            mod_ck.clone(),
            IrNode {
                canonical_key: mod_ck,
                file_path: rel.clone(),
                module_name: pf.extraction.module_name.clone(),
                container: None,
                name: "<module>".to_string(),
                qualified_name: pf.extraction.module_name.clone(),
                kind: "module".to_string(),
                start_line: 1,
                end_line: 1,
                identity_kind: NodeIdentityKind::Module,
                identity_stability: crate::ir::IrIdentityStability::DurableCanonical,
                has_parse_error: pf.extraction.parse_status == RustParseStatus::Failed,
                ast_v2_fp: None,
                resolution_fp: pf.resolution_fp.clone(),
                docstring: None,
            },
        );
        for sym in &pf.extraction.symbols {
            let ck = sym.key.to_canonical_string();
            ir.nodes.insert(
                ck.clone(),
                IrNode {
                    canonical_key: ck,
                    file_path: rel.clone(),
                    module_name: pf.extraction.module_name.clone(),
                    container: sym.container.clone(),
                    name: sym.name.clone(),
                    qualified_name: sym.qualified_name.clone(),
                    kind: sym.kind.clone(),
                    start_line: sym.start_line,
                    end_line: sym.end_line,
                    identity_kind: NodeIdentityKind::Symbol,
                    identity_stability: sym.identity_stability,
                    has_parse_error: sym.has_parse_error,
                    ast_v2_fp: sym.fingerprint.as_ref().map(|f| f.as_storage_string()),
                    resolution_fp: pf.resolution_fp.clone(),
                    docstring: sym.docstring.clone(),
                },
            );
        }
    }

    // Resolve mod, use, impl, calls
    let mut unresolved_counts: BTreeMap<String, u32> = BTreeMap::new();
    for (rel, pf) in &parsed_by_file {
        let mod_ck = format!("{rel}::<module>#module");
        let tk = file_target_kind.get(rel).copied().unwrap_or(TargetKind::OrphanOrUnknown);
        let owner_pkg = file_crate.get(rel).and_then(|d| crates.get(d));
        let mut fdeps = BTreeSet::new();
        let mut imported_symbols: BTreeMap<String, (String, bool)> = BTreeMap::new(); // local_name -> (canonical_key, requires_test_ctx)
        let mut imported_types: BTreeMap<String, (String, bool)> = BTreeMap::new();
        let mut glob_sources: Vec<(String, bool)> = Vec::new(); // (source_file, requires_test_ctx)

        for md in &pf.mod_decls {
            if matches!(md.cfg, CfgStatus::CfgUnknown(_)) {
                *unresolved_counts.entry(rel.clone()).or_insert(0) += 1;
                ir.unresolved_references.insert(UnresolvedReference {
                    file: rel.clone(),
                    enclosing_symbol: Some(mod_ck.clone()),
                    line: md.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: md.name.clone(),
                    reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                });
                continue;
            }
            match resolve_mod_decl(rel, md, &source_set) {
                ModResolve::Resolved(target_file) => {
                    fdeps.insert(target_file.clone());
                    ir.edges.insert(IrEdge::new(
                        mod_ck.clone(),
                        format!("{target_file}::<module>#module"),
                        RelationKind::ImportsFrom,
                        EdgeProvenanceKind::RustModDeclaration,
                        rel.clone(),
                        md.line,
                        vec![md.name.clone()],
                    ));
                }
                ModResolve::Ambiguous(candidates) => {
                    *unresolved_counts.entry(rel.clone()).or_insert(0) += 1;
                    ir.unresolved_references.insert(UnresolvedReference {
                        file: rel.clone(),
                        enclosing_symbol: Some(mod_ck.clone()),
                        line: md.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: md.name.clone(),
                        reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                    });
                }
                ModResolve::Unsupported(detail) => {
                    *unresolved_counts.entry(rel.clone()).or_insert(0) += 1;
                    ir.unresolved_references.insert(UnresolvedReference {
                        file: rel.clone(),
                        enclosing_symbol: Some(mod_ck.clone()),
                        line: md.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: md.name.clone(),
                        reason: if md.has_non_literal_path {
                            UnresolvedRefReason::MacroOrCfgUnsupported
                        } else {
                            UnresolvedRefReason::UnsupportedBuildConfig { detail }
                        },
                    });
                }
                ModResolve::Missing => {
                    *unresolved_counts.entry(rel.clone()).or_insert(0) += 1;
                    ir.unresolved_references.insert(UnresolvedReference {
                        file: rel.clone(),
                        enclosing_symbol: Some(mod_ck.clone()),
                        line: md.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: md.name.clone(),
                        reason: UnresolvedRefReason::ExternalOrMissingModule,
                    });
                    ir.dependencies
                        .unresolved_module_waiters
                        .entry(format!("rs:{}", md.name))
                        .or_default()
                        .insert(rel.clone());
                }
            }
        }

        // Resolve `use` declarations respecting TargetKind + #[cfg]
        for u in &pf.uses {
            let use_in_test = tk == TargetKind::IntegrationTest || matches!(u.cfg, CfgStatus::CfgTest);
            if matches!(u.cfg, CfgStatus::CfgUnknown(_)) {
                *unresolved_counts.entry(rel.clone()).or_insert(0) += 1;
                ir.unresolved_references.insert(UnresolvedReference {
                    file: rel.clone(),
                    enclosing_symbol: Some(mod_ck.clone()),
                    line: u.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: u.prefix.clone(),
                    reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                });
                continue;
            }
            if tk == TargetKind::OrphanOrUnknown && !matches!(u.prefix.as_str(), "self" | "super") {
                *unresolved_counts.entry(rel.clone()).or_insert(0) += 1;
                ir.unresolved_references.insert(UnresolvedReference {
                    file: rel.clone(),
                    enclosing_symbol: Some(mod_ck.clone()),
                    line: u.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: u.prefix.clone(),
                    reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                });
                continue;
            }

            // Determine starting module file + remaining segments
            let mut cur_file_opt: Option<String> = None;
            let mut rem_segs: &[String] = &u.segments;
            match u.prefix.as_str() {
                "self" => cur_file_opt = Some(rel.clone()),
                "super" => cur_file_opt = file_parent_mod.get(rel).cloned().or_else(|| Some(rel.clone())),
                "crate" => cur_file_opt = file_crate_root.get(rel).cloned(),
                other => {
                    if let Some(child) = mod_child_map.get(&(rel.clone(), other.to_string())) {
                        cur_file_opt = Some(child.clone());
                    } else if let Some(pkg) = owner_pkg {
                        if pkg.cfg_unknown_deps.contains(other) {
                            *unresolved_counts.entry(rel.clone()).or_insert(0) += 1;
                            ir.unresolved_references.insert(UnresolvedReference {
                                file: rel.clone(),
                                enclosing_symbol: Some(mod_ck.clone()),
                                line: u.line,
                                kind: UnresolvedRefKind::Import,
                                raw_target: other.to_string(),
                                reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                            });
                            continue;
                        }
                        let dep_opt = match tk {
                            TargetKind::Normal => {
                                if use_in_test {
                                    pkg.test_deps.get(other)
                                } else {
                                    pkg.normal_deps.get(other)
                                }
                            }
                            TargetKind::IntegrationTest => {
                                if other == pkg.crate_name
                                    && !matches!(
                                        pkg.test_deps.get(other),
                                        Some(DepResolution::Unsupported)
                                    )
                                {
                                    cur_file_opt = pkg.lib_root.clone();
                                    None
                                } else {
                                    pkg.test_deps.get(other)
                                }
                            }
                            TargetKind::BuildScript => pkg.build_deps.get(other),
                            TargetKind::OrphanOrUnknown => None,
                        };
                        match dep_opt {
                            Some(DepResolution::Unsupported) => {
                                *unresolved_counts.entry(rel.clone()).or_insert(0) += 1;
                                ir.unresolved_references.insert(UnresolvedReference {
                                    file: rel.clone(),
                                    enclosing_symbol: Some(mod_ck.clone()),
                                    line: u.line,
                                    kind: UnresolvedRefKind::Import,
                                    raw_target: other.to_string(),
                                    reason: UnresolvedRefReason::UnsupportedBuildConfig {
                                        detail: format!("unsupported or ambiguous dep spec '{other}'"),
                                    },
                                });
                                continue;
                            }
                            Some(DepResolution::Local(crate_id)) => {
                                if let Some(target_pkg) = crates.get(crate_id) {
                                    cur_file_opt = target_pkg.lib_root.clone();
                                }
                            }
                            Some(DepResolution::External) | None => {}
                        }
                    }
                    if cur_file_opt.is_none() {
                        rem_segs = &[];
                    }
                }
            }

            let Some(mut target_file) = cur_file_opt else {
                *unresolved_counts.entry(rel.clone()).or_insert(0) += 1;
                ir.unresolved_references.insert(UnresolvedReference {
                    file: rel.clone(),
                    enclosing_symbol: Some(mod_ck.clone()),
                    line: u.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: format!("{}::{}", u.prefix, u.segments.join("::")),
                    reason: UnresolvedRefReason::ExternalOrMissingModule,
                });
                continue;
            };

            // Walk module segments down mod_child_map
            let mut seg_idx = 0;
            while seg_idx < rem_segs.len() {
                if let Some(next_f) = mod_child_map.get(&(target_file.clone(), rem_segs[seg_idx].clone())) {
                    target_file = next_f.clone();
                    seg_idx += 1;
                } else {
                    break;
                }
            }

            if target_file != *rel {
                fdeps.insert(target_file.clone());
            }

            if u.is_glob {
                glob_sources.push((target_file.clone(), use_in_test));
                if target_file != *rel {
                    ir.edges.insert(IrEdge::new(
                        mod_ck.clone(),
                        format!("{target_file}::<module>#module"),
                        RelationKind::ImportsFrom,
                        EdgeProvenanceKind::RustGlobUseImport,
                        rel.clone(),
                        u.line,
                        vec![u.prefix.clone()],
                    ));
                }
                continue;
            }

            let target_sym_name = rem_segs.get(seg_idx).cloned().unwrap_or_else(|| u.local_alias.clone());
            if let Some(tpf) = parsed_by_file.get(&target_file) {
                let matching: Vec<_> = tpf
                    .extraction
                    .symbols
                    .iter()
                    .filter(|s| s.container.is_none() && s.name == target_sym_name)
                    .collect();
                if let Some(tsym) = matching.first() {
                    let allowed = match &tsym.cfg_status {
                        CfgStatus::Unconditional => true,
                        CfgStatus::CfgTest => use_in_test,
                        CfgStatus::CfgUnknown(_) => false,
                    };
                    if !allowed {
                        *unresolved_counts.entry(rel.clone()).or_insert(0) += 1;
                        ir.unresolved_references.insert(UnresolvedReference {
                            file: rel.clone(),
                            enclosing_symbol: Some(mod_ck.clone()),
                            line: u.line,
                            kind: UnresolvedRefKind::Import,
                            raw_target: target_sym_name,
                            reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                        });
                        continue;
                    }
                    let tck = tsym.key.to_canonical_string();
                    let req_test = matches!(u.cfg, CfgStatus::CfgTest);
                    if !imported_symbols.get(&u.local_alias).is_some_and(|(_, existing_req)| !existing_req) {
                        imported_symbols.insert(u.local_alias.clone(), (tck.clone(), req_test));
                    }
                    if !imported_types.get(&u.local_alias).is_some_and(|(_, existing_req)| !existing_req) {
                        imported_types.insert(u.local_alias.clone(), (tck.clone(), req_test));
                    }
                    if target_file != *rel {
                        ir.edges.insert(IrEdge::new(
                            mod_ck.clone(),
                            tck,
                            RelationKind::ImportsFrom,
                            if u.is_pub {
                                EdgeProvenanceKind::RustPubUseReExport
                            } else {
                                EdgeProvenanceKind::RustUseImport
                            },
                            rel.clone(),
                            u.line,
                            vec![u.prefix.clone()],
                        ));
                    }
                } else if target_file != *rel {
                    ir.edges.insert(IrEdge::new(
                        mod_ck.clone(),
                        format!("{target_file}::<module>#module"),
                        RelationKind::ImportsFrom,
                        EdgeProvenanceKind::RustUseImport,
                        rel.clone(),
                        u.line,
                        vec![u.prefix.clone()],
                    ));
                }
            }
        }

        // `impl Trait for Type` -> Inherits
        for im in &pf.impls {
            let Some(ref tr_name) = im.trait_name else {
                continue;
            };
            let im_in_test = tk == TargetKind::IntegrationTest || matches!(im.cfg, CfgStatus::CfgTest);
            let ty_ck = pf
                .extraction
                .symbols
                .iter()
                .find(|s| s.container.is_none() && s.name == im.type_name)
                .map(|s| s.key.to_canonical_string())
                .or_else(|| {
                    imported_types
                        .get(&im.type_name)
                        .filter(|(_, req_t)| !*req_t || im_in_test)
                        .map(|(k, _)| k.clone())
                });
            let tr_ck = pf
                .extraction
                .symbols
                .iter()
                .find(|s| s.container.is_none() && s.name == *tr_name)
                .map(|s| s.key.to_canonical_string())
                .or_else(|| {
                    imported_types
                        .get(tr_name)
                        .filter(|(_, req_t)| !*req_t || im_in_test)
                        .map(|(k, _)| k.clone())
                });
            if let (Some(src_k), Some(dst_k)) = (ty_ck, tr_ck) {
                if matches!(im.cfg, CfgStatus::CfgUnknown(_)) {
                    *unresolved_counts.entry(rel.clone()).or_insert(0) += 1;
                    ir.unresolved_references.insert(UnresolvedReference {
                        file: rel.clone(),
                        enclosing_symbol: Some(src_k),
                        line: im.line,
                        kind: UnresolvedRefKind::Inheritance,
                        raw_target: tr_name.clone(),
                        reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                    });
                } else {
                    ir.edges.insert(IrEdge::new(
                        src_k,
                        dst_k,
                        RelationKind::Inherits,
                        EdgeProvenanceKind::RustTraitImpl,
                        rel.clone(),
                        im.line,
                        vec![tr_name.clone()],
                    ));
                }
            }
        }

        // Calls
        for call in &pf.calls {
            let call_in_test = call.in_test_ctx || tk == TargetKind::IntegrationTest;
            if matches!(call.cfg, CfgStatus::CfgUnknown(_)) {
                *unresolved_counts.entry(rel.clone()).or_insert(0) += 1;
                ir.unresolved_references.insert(UnresolvedReference {
                    file: rel.clone(),
                    enclosing_symbol: Some(call.enclosing_key.clone()),
                    line: call.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: "cfg_unknown_call_site".to_string(),
                    reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                });
                continue;
            }
            match &call.expr_kind {
                RustCallKind::UnsupportedMacro(mname) => {
                    *unresolved_counts.entry(rel.clone()).or_insert(0) += 1;
                    ir.unresolved_references.insert(UnresolvedReference {
                        file: rel.clone(),
                        enclosing_symbol: Some(call.enclosing_key.clone()),
                        line: call.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: mname.clone(),
                        reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                    });
                }
                RustCallKind::Path(path_expr) | RustCallKind::MacroArgPath(path_expr) => {
                    let is_macro_arg = matches!(call.expr_kind, RustCallKind::MacroArgPath(_));
                    let target_sym_opt = if let Some((ty_part, fn_part)) = path_expr.rsplit_once("::") {
                        let ty_base = ty_part.rsplit("::").next().unwrap_or(ty_part).trim();
                        // Search local & imported type's methods or module's functions
                        pf.extraction
                            .symbols
                            .iter()
                            .find(|s| s.container.as_deref() == Some(ty_base) && s.name == fn_part)
                            .or_else(|| {
                                imported_symbols
                                    .get(ty_base)
                                    .filter(|(_, req_t)| !*req_t || call_in_test)
                                    .and_then(|(ck, _)| {
                                        let (tf, _) = ck.split_once("::")?;
                                        parsed_by_file.get(tf)?.extraction.symbols.iter().find(|s| {
                                            s.container.as_deref() == Some(ty_base) && s.name == fn_part
                                        })
                                    })
                            })
                    } else {
                        pf.extraction
                            .symbols
                            .iter()
                            .find(|s| s.container.is_none() && s.name == *path_expr)
                            .or_else(|| {
                                imported_symbols
                                    .get(path_expr)
                                    .filter(|(_, req_t)| !*req_t || call_in_test)
                                    .and_then(|(ck, _)| {
                                        let (tf, _) = ck.split_once("::")?;
                                        parsed_by_file
                                            .get(tf)?
                                            .extraction
                                            .symbols
                                            .iter()
                                            .find(|s| s.key.to_canonical_string() == *ck)
                                    })
                            })
                            .or_else(|| {
                                // Check glob_sources (e.g. `use super::*;`)
                                glob_sources
                                    .iter()
                                    .filter(|(_, req_t)| !*req_t || call_in_test)
                                    .find_map(|(gf, _)| {
                                        parsed_by_file.get(gf)?.extraction.symbols.iter().find(|s| {
                                            s.container.is_none() && s.name == *path_expr
                                        })
                                    })
                            })
                    };

                    if let Some(tsym) = target_sym_opt {
                        let allowed = match &tsym.cfg_status {
                            CfgStatus::Unconditional => true,
                            CfgStatus::CfgTest => call_in_test,
                            CfgStatus::CfgUnknown(_) => false,
                        };
                        if !allowed {
                            *unresolved_counts.entry(rel.clone()).or_insert(0) += 1;
                            ir.unresolved_references.insert(UnresolvedReference {
                                file: rel.clone(),
                                enclosing_symbol: Some(call.enclosing_key.clone()),
                                line: call.line,
                                kind: UnresolvedRefKind::Call,
                                raw_target: path_expr.clone(),
                                reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                            });
                            continue;
                        }
                        let prov = if is_macro_arg {
                            EdgeProvenanceKind::RustMacroArgumentCall
                        } else if path_expr.contains("::") {
                            EdgeProvenanceKind::RustPathCall
                        } else if tsym.key.rel_path == *rel {
                            EdgeProvenanceKind::LexicalDirectCall
                        } else {
                            EdgeProvenanceKind::ImportedDirectCall
                        };
                        ir.edges.insert(IrEdge::new(
                            call.enclosing_key.clone(),
                            tsym.key.to_canonical_string(),
                            RelationKind::Calls,
                            prov,
                            rel.clone(),
                            call.line,
                            vec![path_expr.clone()],
                        ));
                    }
                }
                RustCallKind::Method { receiver, method } => {
                    let Some((ty_name, is_dyn)) = call.local_types.get(receiver) else {
                        continue;
                    };
                    // Find file defining `ty_name`
                    let mut search_files: Vec<String> = vec![rel.clone()];
                    if let Some((ck, req_t)) = imported_symbols.get(ty_name) {
                        if !*req_t || call_in_test {
                            if let Some((tf, _)) = ck.split_once("::") {
                                if !search_files.contains(&tf.to_string()) {
                                    search_files.push(tf.to_string());
                                }
                            }
                        }
                    }
                    for (gf, req_t) in &glob_sources {
                        if (!*req_t || call_in_test) && !search_files.contains(gf) {
                            search_files.push(gf.clone());
                        }
                    }

                    if *is_dyn {
                        // Trait interface dispatch ONLY -> Trait.method#trait_method
                        let mut matches = Vec::new();
                        for sf in &search_files {
                            if let Some(spf) = parsed_by_file.get(sf) {
                                for s in &spf.extraction.symbols {
                                    if s.container.as_deref() == Some(ty_name.as_str())
                                        && s.name == *method
                                        && s.kind == "trait_method"
                                    {
                                        matches.push(s);
                                    }
                                }
                            }
                        }
                        if matches.len() == 1 {
                            let s = matches[0];
                            if matches!(s.cfg_status, CfgStatus::CfgUnknown(_))
                                || (matches!(s.cfg_status, CfgStatus::CfgTest) && !call_in_test)
                            {
                                *unresolved_counts.entry(rel.clone()).or_insert(0) += 1;
                                ir.unresolved_references.insert(UnresolvedReference {
                                    file: rel.clone(),
                                    enclosing_symbol: Some(call.enclosing_key.clone()),
                                    line: call.line,
                                    kind: UnresolvedRefKind::Call,
                                    raw_target: format!("{ty_name}::{method}"),
                                    reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                                });
                            } else {
                                ir.edges.insert(IrEdge::new(
                                    call.enclosing_key.clone(),
                                    s.key.to_canonical_string(),
                                    RelationKind::Calls,
                                    EdgeProvenanceKind::RustTraitInterfaceDispatch,
                                    rel.clone(),
                                    call.line,
                                    vec![format!("{receiver}.{method}")],
                                ));
                            }
                        }
                        continue;
                    }

                    // Concrete receiver: inherent method beats trait impl method
                    let mut inherent_matches = Vec::new();
                    let mut trait_impl_matches = Vec::new();
                    for sf in &search_files {
                        if let Some(spf) = parsed_by_file.get(sf) {
                            for s in &spf.extraction.symbols {
                                if s.container.as_deref() == Some(ty_name.as_str())
                                    && s.name == *method
                                    && s.kind == "method"
                                {
                                    if s.impl_trait.is_none() {
                                        inherent_matches.push(s);
                                    } else {
                                        trait_impl_matches.push(s);
                                    }
                                }
                            }
                        }
                    }
                    let chosen = if !inherent_matches.is_empty() {
                        (inherent_matches, EdgeProvenanceKind::ConstructorBindingMethodDispatch)
                    } else {
                        (trait_impl_matches, EdgeProvenanceKind::RustTraitMethodDispatch)
                    };
                    if chosen.0.len() == 1 {
                        let s = chosen.0[0];
                        if matches!(s.cfg_status, CfgStatus::CfgUnknown(_))
                            || (matches!(s.cfg_status, CfgStatus::CfgTest) && !call_in_test)
                        {
                            *unresolved_counts.entry(rel.clone()).or_insert(0) += 1;
                            ir.unresolved_references.insert(UnresolvedReference {
                                file: rel.clone(),
                                enclosing_symbol: Some(call.enclosing_key.clone()),
                                line: call.line,
                                kind: UnresolvedRefKind::Call,
                                raw_target: format!("{ty_name}::{method}"),
                                reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                            });
                        } else {
                            ir.edges.insert(IrEdge::new(
                                call.enclosing_key.clone(),
                                s.key.to_canonical_string(),
                                RelationKind::Calls,
                                chosen.1,
                                rel.clone(),
                                call.line,
                                vec![format!("{receiver}.{method}")],
                            ));
                        }
                    } else if chosen.0.len() > 1 {
                        *unresolved_counts.entry(rel.clone()).or_insert(0) += 1;
                        ir.unresolved_references.insert(UnresolvedReference {
                            file: rel.clone(),
                            enclosing_symbol: Some(call.enclosing_key.clone()),
                            line: call.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: format!("{ty_name}::{method}"),
                            reason: UnresolvedRefReason::AmbiguousTarget {
                                candidates: chosen
                                    .0
                                    .into_iter()
                                    .map(|s| s.key.to_canonical_string())
                                    .collect(),
                            },
                        });
                    }
                }
            }
        }

        if let Some(pkg) = owner_pkg {
            if let Some(ref err) = pkg.unsupported_manifest {
                *unresolved_counts.entry(rel.clone()).or_insert(0) += 1;
                ir.unresolved_references.insert(UnresolvedReference {
                    file: rel.clone(),
                    enclosing_symbol: Some(mod_ck),
                    line: 1,
                    kind: UnresolvedRefKind::Import,
                    raw_target: "Cargo.toml".to_string(),
                    reason: UnresolvedRefReason::UnsupportedBuildConfig {
                        detail: err.clone(),
                    },
                });
            }
        }

        ir.dependencies.forward_deps.insert(rel.clone(), fdeps);
    }

    unresolved_counts.clear();
    for u in &ir.unresolved_references {
        *unresolved_counts.entry(u.file.clone()).or_insert(0) += 1;
    }

    for (rel, pf) in &parsed_by_file {
        let mut cap = pf.extraction.capability.clone();
        cap.unresolved_references = unresolved_counts.get(rel).copied().unwrap_or(0);
        let has_glob = pf.uses.iter().any(|u| u.is_glob);
        let completeness = if pf.extraction.parse_error_count > 0
            || has_glob
            || pf.has_impl_or_trait
            || pf.has_macro_or_cfg_unknown
        {
            IrResolutionCompleteness::ConservativeApproximate
        } else {
            IrResolutionCompleteness::Complete
        };
        ir.files.insert(
            rel.clone(),
            FileIrSummary {
                rel_path: rel.clone(),
                module_name: pf.extraction.module_name.clone(),
                content_blake3: pf.content_blake3.clone(),
                body_fp: pf.body_fp.clone(),
                resolution_fp: pf.resolution_fp.clone(),
                resolution_completeness: completeness,
                has_wildcard_import: has_glob,
                parse_error_count: pf.extraction.parse_error_count,
                capability: cap,
            },
        );
    }

    let _ = MAX_EXPORT_DEPTH;
    ir.dependencies.rebuild_from_forward();
    ir.validate_invariants()?;
    Ok(ir)
}
