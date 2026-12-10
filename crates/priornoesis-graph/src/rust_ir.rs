use crate::ast_v2::{BoundedBufHasher, BOUNDED_HASH_BUF_CAP};
use crate::ir::{
    framed_blake3_128_pair, hash_frame, union_dependency_index, verify_p1_ir_01_postcondition,
    EdgeProvenanceKind, FileInvalidationRecord, FileIrSummary, GraphIr, IncrementalUpdateReport,
    InvalidationReason, IrEdge, IrInvariantError, IrNode, IrResolutionCompleteness,
    NodeIdentityKind, ProbeOutcome, ProbedTarget, ReverseDependencyIndex, UnresolvedRefKind,
    UnresolvedRefReason, UnresolvedReference,
};
use crate::rust_lang::{
    classify_cfg_attrs, normalize_rust_rel_path, CfgStatus, RustFileExtraction, RustParseStatus,
    RustSymbol,
};
use crate::workspace_ir::is_rust_manifest;
use crate::{IrIdentityStability, RelationKind};
use blake3::Hasher;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use tree_sitter::{Node, Parser, Tree};

const MAX_EXPORT_DEPTH: usize = 16;
const MAX_RUST_EXTRACTION_WORKERS: usize = 4;
const MIN_PARALLEL_RUST_FILES: usize = 4;
const MIN_PARALLEL_RUST_BYTES: usize = 32_768;

fn select_rust_extraction_workers_with_avail(
    file_count: usize,
    total_bytes: usize,
    avail_parallelism: usize,
) -> usize {
    if file_count < MIN_PARALLEL_RUST_FILES
        || total_bytes < MIN_PARALLEL_RUST_BYTES
        || avail_parallelism <= 1
    {
        return 1;
    }
    file_count
        .min(avail_parallelism)
        .clamp(1, MAX_RUST_EXTRACTION_WORKERS)
}

fn select_rust_extraction_workers(file_count: usize, total_bytes: usize) -> usize {
    if file_count < MIN_PARALLEL_RUST_FILES || total_bytes < MIN_PARALLEL_RUST_BYTES {
        return 1;
    }
    let avail = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    select_rust_extraction_workers_with_avail(file_count, total_bytes, avail)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TaskSchedule {
    DescBytes,
    #[cfg(test)]
    AscBytes,
    #[cfg(test)]
    Interleaved,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct RustExtractionObservation {
    selected_workers: usize,
    spawned_workers: usize,
    active_workers: usize,
    parser_init_attempts: u64,
    parser_init_successes: u64,
    file_parse_calls: u64,
    macro_parse_calls: u64,
    idle_worker_parser_inits: u64,
}

#[cfg(test)]
type TestTaskSchedule = TaskSchedule;

#[cfg(test)]
#[derive(Clone)]
pub(crate) struct ScopedParallelPanicSpec {
    pub panic_worker_id: usize,
    pub worker_override: Option<usize>,
    pub entered_parallel: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pub spawned_workers: std::sync::Arc<AtomicUsize>,
    pub completed_sibling_workers: std::sync::Arc<AtomicUsize>,
}

#[cfg(test)]
thread_local! {
    static TEST_SCOPED_PANIC: std::cell::RefCell<Option<ScopedParallelPanicSpec>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) struct ScopedParallelPanicGuard {
    pub entered_parallel: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pub spawned_workers: std::sync::Arc<AtomicUsize>,
    pub completed_sibling_workers: std::sync::Arc<AtomicUsize>,
}

#[cfg(test)]
impl Drop for ScopedParallelPanicGuard {
    fn drop(&mut self) {
        TEST_SCOPED_PANIC.with(|cell| {
            let _ = cell.borrow_mut().take();
        });
    }
}

#[cfg(test)]
pub(crate) fn arm_scoped_parallel_panic(
    panic_worker_id: usize,
    worker_override: Option<usize>,
) -> ScopedParallelPanicGuard {
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    let entered = Arc::new(AtomicBool::new(false));
    let spawned = Arc::new(AtomicUsize::new(0));
    let siblings = Arc::new(AtomicUsize::new(0));
    let spec = ScopedParallelPanicSpec {
        panic_worker_id,
        worker_override,
        entered_parallel: entered.clone(),
        spawned_workers: spawned.clone(),
        completed_sibling_workers: siblings.clone(),
    };
    TEST_SCOPED_PANIC.with(|cell| {
        *cell.borrow_mut() = Some(spec);
    });
    ScopedParallelPanicGuard {
        entered_parallel: entered,
        spawned_workers: spawned,
        completed_sibling_workers: siblings,
    }
}

fn extract_rust_files_core<F>(
    norm_sources: &BTreeMap<String, Vec<u8>>,
    w_eff: usize,
    schedule: TaskSchedule,
    #[cfg(test)] panic_spec: Option<ScopedParallelPanicSpec>,
    parser_factory: &F,
) -> (BTreeMap<String, ParsedRustFile>, RustExtractionObservation)
where
    F: Fn(usize, &str) -> Option<Parser> + Sync,
{
    let mut parsed_by_file = BTreeMap::new();
    if w_eff <= 1 {
        let mut rs_parser: Option<Parser> = None;
        let mut init_attempts = 0u64;
        let mut init_successes = 0u64;
        let mut file_parse_calls = 0u64;
        let mut macro_parse_calls = 0u64;
        let mut body_hash_buf = Vec::with_capacity(BOUNDED_HASH_BUF_CAP);
        for (rel, bytes) in norm_sources {
            parsed_by_file.insert(
                rel.clone(),
                parse_rust_file_with_ops(
                    rel,
                    bytes,
                    &mut rs_parser,
                    &mut init_attempts,
                    &mut init_successes,
                    &mut file_parse_calls,
                    &mut macro_parse_calls,
                    &mut body_hash_buf,
                    &mut |r| parser_factory(0, r),
                ),
            );
        }
        let obs = RustExtractionObservation {
            selected_workers: 1,
            spawned_workers: 0,
            active_workers: usize::from(!norm_sources.is_empty()),
            parser_init_attempts: init_attempts,
            parser_init_successes: init_successes,
            file_parse_calls,
            macro_parse_calls,
            idle_worker_parser_inits: 0,
        };
        return (parsed_by_file, obs);
    }

    let entries: Vec<(&String, &Vec<u8>)> = norm_sources.iter().collect();
    let mut order: Vec<usize> = (0..entries.len()).collect();
    match schedule {
        TaskSchedule::DescBytes => {
            order.sort_by(|&a, &b| {
                entries[b]
                    .1
                    .len()
                    .cmp(&entries[a].1.len())
                    .then_with(|| a.cmp(&b))
            });
        }
        #[cfg(test)]
        TaskSchedule::AscBytes => {
            order.sort_by(|&a, &b| {
                entries[a]
                    .1
                    .len()
                    .cmp(&entries[b].1.len())
                    .then_with(|| a.cmp(&b))
            });
        }
        #[cfg(test)]
        TaskSchedule::Interleaved => {
            let mut asc = order.clone();
            asc.sort_by(|&a, &b| {
                entries[a]
                    .1
                    .len()
                    .cmp(&entries[b].1.len())
                    .then_with(|| a.cmp(&b))
            });
            order.clear();
            let mut lo = 0usize;
            let mut hi = asc.len();
            while lo < hi {
                hi -= 1;
                order.push(asc[hi]);
                if lo < hi {
                    order.push(asc[lo]);
                    lo += 1;
                }
            }
        }
    }

    #[cfg(test)]
    if let Some(ref spec) = panic_spec {
        spec.entered_parallel.store(true, Ordering::SeqCst);
        spec.spawned_workers.store(w_eff, Ordering::SeqCst);
    }

    // Shared atomic task index over descending-byte-size order (not work-stealing).
    let next_idx = AtomicUsize::new(0);
    let entries_ref = &entries;
    let order_ref = &order;
    let next_ref = &next_idx;
    #[cfg(test)]
    let panic_ref = &panic_spec;

    let worker_outputs = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(w_eff);
        for wid in 0..w_eff {
            handles.push(s.spawn(move || {
                #[cfg(test)]
                if let Some(ref spec) = panic_ref {
                    if wid == spec.panic_worker_id {
                        panic!("ws4_a2_v04 simulated worker {wid} panic");
                    }
                }
                let mut rs_parser: Option<Parser> = None;
                let mut init_attempts = 0u64;
                let mut init_successes = 0u64;
                let mut file_parse_calls = 0u64;
                let mut macro_parse_calls = 0u64;
                let mut body_hash_buf = Vec::with_capacity(BOUNDED_HASH_BUF_CAP);
                let mut local = Vec::new();
                loop {
                    let pos = next_ref.fetch_add(1, Ordering::Relaxed);
                    if pos >= order_ref.len() {
                        break;
                    }
                    let orig_idx = order_ref[pos];
                    let (rel, bytes) = entries_ref[orig_idx];
                    local.push((
                        orig_idx,
                        parse_rust_file_with_ops(
                            rel,
                            bytes,
                            &mut rs_parser,
                            &mut init_attempts,
                            &mut init_successes,
                            &mut file_parse_calls,
                            &mut macro_parse_calls,
                            &mut body_hash_buf,
                            &mut |r| parser_factory(wid, r),
                        ),
                    ));
                }
                #[cfg(test)]
                if let Some(ref spec) = panic_ref {
                    spec.completed_sibling_workers.fetch_add(1, Ordering::SeqCst);
                }
                (local, init_attempts, init_successes, file_parse_calls, macro_parse_calls)
            }));
        }
        // Explicitly join every spawned worker handle before propagating any panic.
        let mut results = Vec::with_capacity(w_eff);
        let mut first_panic = None;
        for h in handles {
            match h.join() {
                Ok(out) => results.push(out),
                Err(payload) => {
                    if first_panic.is_none() {
                        first_panic = Some(payload);
                    }
                }
            }
        }
        if let Some(payload) = first_panic {
            std::panic::resume_unwind(payload);
        }
        results
    });

    let mut obs = RustExtractionObservation {
        selected_workers: w_eff,
        spawned_workers: w_eff,
        ..Default::default()
    };
    let mut merged: Vec<Option<ParsedRustFile>> = vec![None; entries.len()];
    for (bucket, ia, is, fc, mc) in worker_outputs {
        if bucket.is_empty() {
            obs.idle_worker_parser_inits += ia;
        } else {
            obs.active_workers += 1;
        }
        obs.parser_init_attempts += ia;
        obs.parser_init_successes += is;
        obs.file_parse_calls += fc;
        obs.macro_parse_calls += mc;
        for (orig_idx, pf) in bucket {
            merged[orig_idx] = Some(pf);
        }
    }
    for (idx, opt_pf) in merged.into_iter().enumerate() {
        parsed_by_file.insert(
            entries[idx].0.clone(),
            opt_pf.expect("every file must be extracted"),
        );
    }
    (parsed_by_file, obs)
}

#[cfg(test)]
fn extract_rust_files_with_obs<F>(
    norm_sources: &BTreeMap<String, Vec<u8>>,
    w_eff: usize,
    schedule: TestTaskSchedule,
    panic_spec: Option<ScopedParallelPanicSpec>,
    parser_factory: &F,
) -> (BTreeMap<String, ParsedRustFile>, RustExtractionObservation)
where
    F: Fn(usize, &str) -> Option<Parser> + Sync,
{
    extract_rust_files_core(norm_sources, w_eff, schedule, panic_spec, parser_factory)
}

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

#[derive(Debug, Clone, PartialEq, Eq)]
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
    enclosing_container: Option<String>,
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct RustCallSite {
    enclosing_key: String,
    expr_kind: RustCallKind,
    cfg: CfgStatus,
    in_test_ctx: bool,
    line: u32,
    local_types: BTreeMap<String, (String, bool)>, // var -> (TypeName, is_dyn_or_bound)
}

#[derive(Debug, Clone, PartialEq, Eq)]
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
    file_resolution_fp: String,
}

fn node_str<'a>(n: Node<'_>, src: &'a [u8]) -> &'a str {
    std::str::from_utf8(&src[n.start_byte()..n.end_byte()]).unwrap_or("")
}

#[allow(clippy::too_many_arguments)]
fn expand_use_tree(
    node: Node<'_>,
    src: &[u8],
    prefix: &mut Vec<String>,
    enclosing_container: Option<&str>,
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
                    enclosing_container: enclosing_container.map(str::to_string),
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
                    enclosing_container: enclosing_container.map(str::to_string),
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
                expand_use_tree(
                    path_n,
                    src,
                    prefix,
                    enclosing_container,
                    is_pub,
                    cfg,
                    line,
                    &mut tmp,
                );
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
                    enclosing_container: enclosing_container.map(str::to_string),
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
                    expand_use_tree(
                        item,
                        src,
                        prefix,
                        enclosing_container,
                        is_pub,
                        cfg,
                        line,
                        out,
                    );
                }
            }
            prefix.truncate(saved_len);
            let _ = &mut saved_len;
        }
        "use_list" => {
            let mut lc = node.walk();
            for item in node.named_children(&mut lc) {
                expand_use_tree(
                    item,
                    src,
                    prefix,
                    enclosing_container,
                    is_pub,
                    cfg,
                    line,
                    out,
                );
            }
        }
        _ => {}
    }
}

fn strip_ty_base(raw: &str) -> Option<(String, bool)> {
    let mut s = raw.trim();
    loop {
        if let Some(rest) = s.strip_prefix('&').or_else(|| s.strip_prefix("mut ")) {
            s = rest.trim();
            continue;
        }
        if let Some(after_q) = s.strip_prefix('\'') {
            let lt_len = after_q
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            if lt_len > 0 {
                let after_lt = &after_q[lt_len..];
                if after_lt.is_empty() || after_lt.starts_with(char::is_whitespace) {
                    s = after_lt.trim();
                    continue;
                }
            }
        }
        break;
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
fn collect_rust_calls_in_body_cursor(
    cursor: &mut tree_sitter::TreeCursor<'_>,
    src: &[u8],
    enclosing_key: &str,
    cfg: &CfgStatus,
    in_test_ctx: bool,
    local_types: &mut BTreeMap<String, (String, bool)>,
    calls: &mut Vec<RustCallSite>,
    has_macro_or_cfg_unknown: &mut bool,
    macro_parser: &mut Parser,
    macro_parse_counter: &mut u64,
) {
    let node = cursor.node();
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
                let tt_opt = (0..node.child_count())
                    .filter_map(|i| node.child(i))
                    .find(|c| c.kind() == "token_tree");
                if let Some(tt) = tt_opt {
                    // Inspect token_tree text for simple `ident(...)` calls
                    let raw = node_str(tt, src);
                    crate::rust_lang::record_rust_macro_parse();
                    *macro_parse_counter += 1;
                    let wrapped = format!("fn __w() {{ {raw} }}");
                    if let Some(wt) = macro_parser.parse(wrapped.as_bytes(), None) {
                        #[allow(clippy::too_many_arguments)]
                        fn scan_macro_calls_cursor(
                            mcur: &mut tree_sitter::TreeCursor<'_>,
                            wsrc: &[u8],
                            enc: &str,
                            cfg: &CfgStatus,
                            in_test: bool,
                            ltypes: &BTreeMap<String, (String, bool)>,
                            line: u32,
                            out: &mut Vec<RustCallSite>,
                        ) {
                            let mut depth = 0usize;
                            loop {
                                let n = mcur.node();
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
                                if n.child_count() > 0 && mcur.goto_first_child() {
                                    depth += 1;
                                    continue;
                                }
                                loop {
                                    if depth == 0 {
                                        return;
                                    }
                                    if mcur.goto_next_sibling() {
                                        break;
                                    }
                                    mcur.goto_parent();
                                    depth -= 1;
                                }
                            }
                        }
                        let mut mcur = wt.root_node().walk();
                        scan_macro_calls_cursor(
                            &mut mcur,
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

    if node.child_count() > 0 && cursor.goto_first_child() {
        loop {
            if !matches!(
                cursor.node().kind(),
                "function_item" | "impl_item" | "mod_item"
            ) {
                collect_rust_calls_in_body_cursor(
                    cursor,
                    src,
                    enclosing_key,
                    cfg,
                    in_test_ctx,
                    local_types,
                    calls,
                    has_macro_or_cfg_unknown,
                    macro_parser,
                    macro_parse_counter,
                );
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
        cursor.goto_parent();
    }
}

fn compute_rust_body_fp(tree: Option<&Tree>, bytes: &[u8], buf: &mut Vec<u8>) -> String {
    let mut h = Hasher::new();
    {
        let mut bhash = BoundedBufHasher::new(&mut h, buf);
        let Some(t) = tree else {
            bhash.write_body_frame(b"RAW", bytes);
            bhash.finish();
            return hex::encode(&h.finalize().as_bytes()[..16]);
        };
        let root = t.root_node();
        let mut cursor = root.walk();
        let mut depth = 0usize;
        loop {
            let n = cursor.node();
            let descended = if matches!(n.kind(), "line_comment" | "block_comment") {
                false
            } else {
                bhash.write_body_frame(b"N", n.kind().as_bytes());
                if n.child_count() == 0 {
                    bhash.write_body_frame(b"T", &bytes[n.start_byte()..n.end_byte()]);
                    bhash.write_body_frame(b"E", b"");
                    false
                } else if cursor.goto_first_child() {
                    depth += 1;
                    true
                } else {
                    bhash.write_body_frame(b"E", b"");
                    false
                }
            };
            if descended {
                continue;
            }
            loop {
                if depth == 0 {
                    bhash.finish();
                    return hex::encode(&h.finalize().as_bytes()[..16]);
                }
                if cursor.goto_next_sibling() {
                    break;
                }
                cursor.goto_parent();
                depth -= 1;
                bhash.write_body_frame(b"E", b"");
            }
        }
    }
}

fn compute_rust_file_resolution_fp(
    extraction: &crate::rust_lang::RustFileExtraction,
    mod_decls: &[ModDecl],
    uses: &[UseDecl],
    impls: &[ImplDecl],
    has_macro_or_cfg_unknown: bool,
    has_impl_or_trait: bool,
) -> String {
    let mut res_h = Hasher::new();
    hash_frame(&mut res_h, b"PATH", extraction.rel_path.as_bytes());
    hash_frame(&mut res_h, b"PSTAT", extraction.parse_status.as_str().as_bytes());
    hash_frame(
        &mut res_h,
        b"PERR",
        &extraction.parse_error_count.to_le_bytes(),
    );
    for sym in &extraction.symbols {
        hash_frame(&mut res_h, b"SYM_CK", sym.key.to_canonical_string().as_bytes());
        hash_frame(
            &mut res_h,
            b"SYM_CONT",
            sym.container.as_deref().unwrap_or("").as_bytes(),
        );
        hash_frame(&mut res_h, b"SYM_NAME", sym.name.as_bytes());
        hash_frame(&mut res_h, b"SYM_KIND", sym.kind.as_bytes());
        hash_frame(
            &mut res_h,
            b"SYM_CFG",
            sym.cfg_status.canonical_label().as_bytes(),
        );
        hash_frame(
            &mut res_h,
            b"SYM_IMPLT",
            sym.impl_trait.as_deref().unwrap_or("").as_bytes(),
        );
        hash_frame(
            &mut res_h,
            b"SYM_STAB",
            format!("{:?}", sym.identity_stability).as_bytes(),
        );
    }
    for md in mod_decls {
        hash_frame(&mut res_h, b"MOD_N", md.name.as_bytes());
        hash_frame(
            &mut res_h,
            b"MOD_P",
            md.path_attr.as_deref().unwrap_or("").as_bytes(),
        );
        hash_frame(
            &mut res_h,
            b"MOD_NL",
            &[md.has_non_literal_path as u8],
        );
        hash_frame(&mut res_h, b"MOD_C", md.cfg.canonical_label().as_bytes());
    }
    for u in uses {
        hash_frame(&mut res_h, b"USE_PRE", u.prefix.as_bytes());
        for s in &u.segments {
            hash_frame(&mut res_h, b"USE_SEG", s.as_bytes());
        }
        hash_frame(&mut res_h, b"USE_AL", u.local_alias.as_bytes());
        hash_frame(
            &mut res_h,
            b"USE_EC",
            u.enclosing_container.as_deref().unwrap_or("").as_bytes(),
        );
        hash_frame(&mut res_h, b"USE_FL", &[u.is_glob as u8, u.is_pub as u8]);
        hash_frame(&mut res_h, b"USE_CFG", u.cfg.canonical_label().as_bytes());
    }
    for im in impls {
        hash_frame(
            &mut res_h,
            b"IMP_TR",
            im.trait_name.as_deref().unwrap_or("").as_bytes(),
        );
        hash_frame(&mut res_h, b"IMP_TY", im.type_name.as_bytes());
        hash_frame(&mut res_h, b"IMP_CFG", im.cfg.canonical_label().as_bytes());
    }
    hash_frame(
        &mut res_h,
        b"FLAGS",
        &[has_macro_or_cfg_unknown as u8, has_impl_or_trait as u8],
    );
    hex::encode(&res_h.finalize().as_bytes()[..16])
}

fn parse_rust_file(
    rel_path: &str,
    bytes: &[u8],
    parser: &mut Option<Parser>,
    local_parser_inits: &mut u64,
    local_parse_calls: &mut u64,
    body_hash_buf: &mut Vec<u8>,
) -> ParsedRustFile {
    let mut _init_attempts = 0u64;
    let mut macro_parse_calls = 0u64;
    let parsed = parse_rust_file_with_ops(
        rel_path,
        bytes,
        parser,
        &mut _init_attempts,
        local_parser_inits,
        local_parse_calls,
        &mut macro_parse_calls,
        body_hash_buf,
        &mut |_| crate::rust_lang::new_rust_parser(),
    );
    *local_parse_calls += macro_parse_calls;
    parsed
}

#[allow(clippy::too_many_arguments)]
fn parse_rust_file_with_ops<F>(
    rel_path: &str,
    bytes: &[u8],
    parser: &mut Option<Parser>,
    local_init_attempts: &mut u64,
    local_init_successes: &mut u64,
    local_parse_calls: &mut u64,
    local_macro_parse_calls: &mut u64,
    body_hash_buf: &mut Vec<u8>,
    parser_factory: &mut F,
) -> ParsedRustFile
where
    F: FnMut(&str) -> Option<Parser>,
{
    let parser_ref = match parser {
        Some(p) => Some(p),
        None => {
            *local_init_attempts += 1;
            *parser = parser_factory(rel_path);
            if parser.is_some() {
                *local_init_successes += 1;
            }
            parser.as_mut()
        }
    };
    let (extraction, tree) = match parser_ref {
        Some(p) => {
            *local_parse_calls += 1;
            crate::rust_lang::extract_rust_file_with_parser(rel_path, bytes, p)
        }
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

    if let (Some(tree_ref), Some(macro_parser)) = (tree.as_ref(), parser.as_mut()) {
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
                macro_parse_counter: &mut u64,
            ) {
                let mut c = parent.walk();
                let mut scope_cfg = parent_cfg.clone();
                let mut pending_attrs: Vec<Node<'_>> = Vec::new();
                for ch in parent.children(&mut c) {
                    if matches!(ch.kind(), "line_comment" | "block_comment") {
                        continue;
                    }
                    if ch.kind() == "inner_attribute_item" {
                        scope_cfg = scope_cfg.merge(&classify_cfg_attrs(&[ch], bytes));
                        if matches!(scope_cfg, CfgStatus::CfgUnknown(_)) {
                            *has_macro_or_cfg_unknown = true;
                        }
                        continue;
                    }
                    if ch.kind() == "attribute_item" {
                        pending_attrs.push(ch);
                        continue;
                    }
                    let item_cfg = scope_cfg.merge(&classify_cfg_attrs(&pending_attrs, bytes));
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
                                        macro_parse_counter,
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
                                expand_use_tree(
                                    arg,
                                    bytes,
                                    &mut prefix,
                                    container,
                                    is_pub,
                                    &item_cfg,
                                    line,
                                    uses,
                                );
                            }
                        }
                        "trait_item" => {
                            *has_impl_or_trait = true;
                        }
                        "impl_item" => {
                            *has_impl_or_trait = true;
                            let mut impl_type_params = BTreeSet::new();
                            if let Some(tp) = ch.child_by_field_name("type_parameters") {
                                let mut tc = tp.walk();
                                for tparam in tp.named_children(&mut tc) {
                                    match tparam.kind() {
                                        "type_identifier" => {
                                            impl_type_params.insert(node_str(tparam, bytes).trim().to_string());
                                        }
                                        "constrained_type_parameter" => {
                                            if let Some(left) = tparam.child_by_field_name("left") {
                                                impl_type_params.insert(node_str(left, bytes).trim().to_string());
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                            let trait_name = ch
                                .child_by_field_name("trait")
                                .and_then(|t| strip_ty_base(node_str(t, bytes)))
                                .map(|(n, _)| n);
                            let type_name = ch
                                .child_by_field_name("type")
                                .and_then(|t| crate::rust_lang::extract_nominal_impl_target(node_str(t, bytes)));
                            if let Some(tn) = type_name {
                                let is_concrete_nominal = !impl_type_params.contains(&tn);
                                impls.push(ImplDecl {
                                    trait_name: trait_name.clone(),
                                    type_name: tn.clone(),
                                    cfg: item_cfg.clone(),
                                    line,
                                });
                                if let Some(body) = ch.child_by_field_name("body") {
                                    let next_c = match container {
                                        Some(c) => format!("{c}.{tn}"),
                                        None => tn.clone(),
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
                                                        && s.decl_start_byte == mch.start_byte()
                                                }) {
                                                    let mut ltypes = BTreeMap::new();
                                                    if let Some(params) = mch.child_by_field_name("parameters") {
                                                        let mut pc = params.walk();
                                                        for p in params.named_children(&mut pc) {
                                                            if p.kind() == "self_parameter" {
                                                                if is_concrete_nominal {
                                                                    ltypes.insert(
                                                                        "self".to_string(),
                                                                        (tn.clone(), false),
                                                                    );
                                                                }
                                                            } else if let (Some(pn), Some(pt)) = (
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
                                                        let mut bcur = fbody.walk();
                                                        collect_rust_calls_in_body_cursor(
                                                            &mut bcur,
                                                            bytes,
                                                            &msym.key.to_canonical_string(),
                                                            &item_cfg,
                                                            item_in_test,
                                                            &mut ltypes,
                                                            calls,
                                                            has_macro_or_cfg_unknown,
                                                            macro_parser,
                                                            macro_parse_counter,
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
                                        let mut bcur = fbody.walk();
                                        collect_rust_calls_in_body_cursor(
                                            &mut bcur,
                                            bytes,
                                            &fsym.key.to_canonical_string(),
                                            &item_cfg,
                                            item_in_test,
                                            &mut ltypes,
                                            calls,
                                            has_macro_or_cfg_unknown,
                                            macro_parser,
                                            macro_parse_counter,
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
                tree_ref.root_node(),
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
                local_macro_parse_calls,
            );
    }

    let body_fp = compute_rust_body_fp(tree.as_ref(), bytes, body_hash_buf);
    let file_resolution_fp = compute_rust_file_resolution_fp(
        &extraction,
        &mod_decls,
        &uses,
        &impls,
        has_macro_or_cfg_unknown,
        has_impl_or_trait,
    );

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
        file_resolution_fp,
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct RustTopologyIndex {
    crates: BTreeMap<String, CratePkg>,
    file_crate: BTreeMap<String, String>,
    file_target_kind: BTreeMap<String, TargetKind>,
    file_crate_root: BTreeMap<String, String>,
    file_parent_mod: BTreeMap<String, String>,
    ambiguous_crate_roots: BTreeMap<String, Vec<String>>,
    ambiguous_parent_mods: BTreeMap<String, Vec<String>>,
    mod_child_map: BTreeMap<(String, String), String>,
}

#[derive(Debug, Clone)]
struct ResolvedRustFile {
    summary: FileIrSummary,
    nodes: Vec<IrNode>,
    edges: BTreeSet<IrEdge>,
    unresolved_references: BTreeSet<UnresolvedReference>,
    forward_file_deps: BTreeSet<String>,
    unresolved_waiters: BTreeSet<String>,
    probed_targets: BTreeSet<ProbedTarget>,
    probed_mod_edges: BTreeSet<(String, String)>,
}

#[derive(Debug, Clone)]
struct RustFileCacheEntry {
    parsed: ParsedRustFile,
    resolved: ResolvedRustFile,
}

fn compute_effective_rust_manifest_fp(manifests: &BTreeMap<String, Vec<u8>>) -> String {
    let mut h = Hasher::new();
    for (mp, mbytes) in manifests {
        if is_rust_manifest(mp) {
            hash_frame(&mut h, b"MP", mp.as_bytes());
            hash_frame(&mut h, b"MB", blake3::hash(mbytes).as_bytes());
        }
    }
    hex::encode(&h.finalize().as_bytes()[..16])
}

fn rust_is_approx(pf: &ParsedRustFile) -> bool {
    let has_glob = pf.uses.iter().any(|u| u.is_glob);
    pf.extraction.parse_error_count > 0 || has_glob || pf.has_impl_or_trait || pf.has_macro_or_cfg_unknown
}

#[derive(Debug, Clone)]
pub struct RustGraphBuilder {
    files: BTreeMap<String, RustFileCacheEntry>,
    manifests: BTreeMap<String, Vec<u8>>,
    topology: RustTopologyIndex,
    graph: GraphIr,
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

        let source_set: BTreeSet<String> = norm_sources.keys().cloned().collect();
        let total_bytes: usize = norm_sources.values().map(|v| v.len()).sum();
        let w_eff = select_rust_extraction_workers(norm_sources.len(), total_bytes);

        #[cfg(not(test))]
        let (parsed_by_file, _obs) = extract_rust_files_core(
            &norm_sources,
            w_eff,
            TaskSchedule::DescBytes,
            &|_, _| crate::rust_lang::new_rust_parser(),
        );

        #[cfg(test)]
        let parsed_by_file = {
            let panic_spec = TEST_SCOPED_PANIC.with(|cell| cell.borrow_mut().take());
            let w_test = panic_spec
                .as_ref()
                .and_then(|s| s.worker_override)
                .unwrap_or(w_eff);
            let (map, _obs) = extract_rust_files_core(
                &norm_sources,
                w_test,
                TaskSchedule::DescBytes,
                panic_spec,
                &|_, _| crate::rust_lang::new_rust_parser(),
            );
            map
        };

        let topology = compute_rust_topology(&source_set, &parsed_by_file, &norm_manifests);
        let effective_manifest_fp = compute_effective_rust_manifest_fp(&norm_manifests);
        let mut files = BTreeMap::new();
        for (rel, pf) in &parsed_by_file {
            let resolved = resolve_rust_file(
                rel,
                pf,
                &parsed_by_file,
                &source_set,
                &topology,
                &effective_manifest_fp,
            );
            files.insert(
                rel.clone(),
                RustFileCacheEntry {
                    parsed: pf.clone(),
                    resolved,
                },
            );
        }

        let graph = assemble_rust_graph(&files);
        graph.validate_invariants()?;
        Ok(Self {
            files,
            manifests: norm_manifests,
            topology,
            graph,
        })
    }

    pub fn apply_changes(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError> {
        self.apply_changes_with_post_check(
            updated_sources,
            removed_sources,
            updated_manifests,
            removed_manifests,
            |_| Ok(()),
        )
    }

    #[doc(hidden)]
    pub fn apply_changes_with_post_check<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
        post_check: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr) -> Result<(), IrInvariantError>,
    {
        self.apply_changes_with_staged_check(
            updated_sources,
            removed_sources,
            updated_manifests,
            removed_manifests,
            |next_graph, _| post_check(next_graph),
        )
    }

    pub(crate) fn apply_changes_with_staged_check<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
        post_check: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr, &IncrementalUpdateReport) -> Result<(), IrInvariantError>,
    {
        let old_deps = self.graph.dependencies.clone();
        let mut next_manifests = self.manifests.clone();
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

        let mut next_parsed: BTreeMap<String, ParsedRustFile> = self
            .files
            .iter()
            .map(|(k, v)| (k.clone(), v.parsed.clone()))
            .collect();
        let mut report = IncrementalUpdateReport::default();
        let mut invalidation_map: BTreeMap<String, BTreeSet<InvalidationReason>> = BTreeMap::new();
        let mut dirty_resolve: BTreeSet<String> = BTreeSet::new();
        let mut rev_seeds: BTreeSet<String> = BTreeSet::new();
        let mut approx_changed: BTreeSet<String> = BTreeSet::new();
        let mut added_or_deleted_paths: BTreeSet<String> = BTreeSet::new();
        let mut added_files: BTreeSet<String> = BTreeSet::new();

        for p in removed_sources {
            let np = normalize_rust_rel_path(p);
            if next_parsed.remove(&np).is_some() {
                added_or_deleted_paths.insert(np.clone());
                report.removed_files.insert(np.clone());
                rev_seeds.insert(np.clone());
                if self
                    .files
                    .get(&np)
                    .is_some_and(|e| {
                        e.resolved.summary.resolution_completeness
                            == IrResolutionCompleteness::ConservativeApproximate
                    })
                {
                    report.conservative_fallback_triggered = true;
                    approx_changed.insert(np);
                }
            }
        }

        let mut rs_parser: Option<Parser> = None;
        let mut local_parser_inits: u64 = 0;
        let mut local_parse_calls: u64 = 0;

        let mut body_hash_buf = Vec::with_capacity(BOUNDED_HASH_BUF_CAP);
        for (p, b) in updated_sources {
            let np = normalize_rust_rel_path(p);
            if !np.ends_with(".rs") {
                continue;
            }
            let new_hash = hex::encode(blake3::hash(b).as_bytes());
            if let Some(old_entry) = self.files.get(&np) {
                if old_entry.parsed.content_blake3 == new_hash {
                    continue;
                }
            } else {
                added_or_deleted_paths.insert(np.clone());
                added_files.insert(np.clone());
            }

            let new_parsed = parse_rust_file(
                &np,
                b,
                &mut rs_parser,
                &mut local_parser_inits,
                &mut local_parse_calls,
                &mut body_hash_buf,
            );
            report.reparsed_files.insert(np.clone());
            dirty_resolve.insert(np.clone());

            if let Some(old_entry) = self.files.get(&np) {
                let mut reasons = BTreeSet::new();
                reasons.insert(InvalidationReason::FileContentChanged);
                if old_entry.parsed.file_resolution_fp != new_parsed.file_resolution_fp {
                    reasons.insert(InvalidationReason::ResolutionSurfaceChanged);
                    rev_seeds.insert(np.clone());
                }
                if old_entry.parsed.extraction.parse_status != new_parsed.extraction.parse_status {
                    reasons.insert(InvalidationReason::ParseStatusChanged);
                    rev_seeds.insert(np.clone());
                }
                let old_glob = old_entry.parsed.uses.iter().any(|u| u.is_glob);
                let new_glob = new_parsed.uses.iter().any(|u| u.is_glob);
                if old_glob || new_glob {
                    reasons.insert(InvalidationReason::WildcardImportPresent);
                    rev_seeds.insert(np.clone());
                }
                let old_approx = old_entry.resolved.summary.resolution_completeness
                    == IrResolutionCompleteness::ConservativeApproximate;
                let new_approx = rust_is_approx(&new_parsed);
                if (old_approx || new_approx)
                    && (old_entry.parsed.body_fp != new_parsed.body_fp
                        || old_entry.parsed.file_resolution_fp != new_parsed.file_resolution_fp)
                {
                    reasons.insert(InvalidationReason::ConservativeApproximateMetadata);
                    report.conservative_fallback_triggered = true;
                    rev_seeds.insert(np.clone());
                    approx_changed.insert(np.clone());
                }
                invalidation_map.entry(np.clone()).or_default().extend(reasons);
            } else {
                invalidation_map
                    .entry(np.clone())
                    .or_default()
                    .insert(InvalidationReason::FileAdded);
            }

            next_parsed.insert(np, new_parsed);
        }

        if !manifest_changed && report.reparsed_files.is_empty() && report.removed_files.is_empty()
        {
            for f in self.files.keys() {
                report.unchanged_reused_files.insert(f.clone());
            }
            let n = self.files.len() as u64;
            report.parse_reused_file_count = n;
            report.fully_reused_file_count = n;
            return Ok(report);
        }

        let source_set: BTreeSet<String> = next_parsed.keys().cloned().collect();
        let new_topology = compute_rust_topology(&source_set, &next_parsed, &next_manifests);
        let any_unsupported_manifest = new_topology
            .crates
            .values()
            .any(|c| c.unsupported_manifest.is_some())
            || self
                .topology
                .crates
                .values()
                .any(|c| c.unsupported_manifest.is_some());
        let effective_manifest_fp = compute_effective_rust_manifest_fp(&next_manifests);

        let mut next_files: BTreeMap<String, RustFileCacheEntry> = BTreeMap::new();
        for (rel, pf) in &next_parsed {
            if let Some(old_e) = self.files.get(rel) {
                next_files.insert(
                    rel.clone(),
                    RustFileCacheEntry {
                        parsed: pf.clone(),
                        resolved: old_e.resolved.clone(),
                    },
                );
            }
        }

        let mut force_partition_resolve = manifest_changed || any_unsupported_manifest;
        if manifest_changed {
            report.conservative_fallback_triggered = true;
        }

        if !force_partition_resolve {
            // Diff old_topology vs new_topology per file (catches E0761, TargetKind, crate_root, parent_mod, mod_child_map)
            for rel in &source_set {
                let topo_changed = self.topology.file_crate.get(rel)
                    != new_topology.file_crate.get(rel)
                    || self.topology.file_target_kind.get(rel)
                        != new_topology.file_target_kind.get(rel)
                    || self.topology.file_crate_root.get(rel)
                        != new_topology.file_crate_root.get(rel)
                    || self.topology.file_parent_mod.get(rel)
                        != new_topology.file_parent_mod.get(rel)
                    || self.topology.ambiguous_crate_roots.get(rel)
                        != new_topology.ambiguous_crate_roots.get(rel)
                    || self.topology.ambiguous_parent_mods.get(rel)
                        != new_topology.ambiguous_parent_mods.get(rel);
                if topo_changed {
                    dirty_resolve.insert(rel.clone());
                    rev_seeds.insert(rel.clone());
                    invalidation_map
                        .entry(rel.clone())
                        .or_default()
                        .insert(InvalidationReason::ModuleResolutionPrecedenceChanged);
                }
            }

            // Wake files whose probed_targets OR probed_mod_edges changed
            for (rel, old_e) in &self.files {
                if !next_parsed.contains_key(rel) {
                    continue;
                }
                let probe_hit = !added_or_deleted_paths.is_empty()
                    && old_e
                        .resolved
                        .probed_targets
                        .iter()
                        .any(|pt| added_or_deleted_paths.contains(&pt.probed_rel_path));
                let mod_edge_hit = old_e.resolved.probed_mod_edges.iter().any(|k| {
                    self.topology.mod_child_map.get(k) != new_topology.mod_child_map.get(k)
                });
                if probe_hit || mod_edge_hit {
                    dirty_resolve.insert(rel.clone());
                    rev_seeds.insert(rel.clone());
                    invalidation_map
                        .entry(rel.clone())
                        .or_default()
                        .insert(InvalidationReason::ProbedCandidateChanged);
                }
            }

            for seed in &rev_seeds {
                for dep in old_deps.transitive_dependents(seed) {
                    if next_parsed.contains_key(&dep) {
                        dirty_resolve.insert(dep.clone());
                        invalidation_map
                            .entry(dep)
                            .or_default()
                            .insert(InvalidationReason::TransitiveReverseDependent);
                    }
                }
            }

            // Fixed-point resolution loop over old_deps U new_deps
            let max_iters = next_parsed.len().min(64) + 1;
            let mut resolved_once: BTreeSet<String> = BTreeSet::new();
            let mut iters = 0usize;
            loop {
                let to_resolve: Vec<String> = dirty_resolve
                    .iter()
                    .filter(|f| !resolved_once.contains(*f) && next_parsed.contains_key(*f))
                    .cloned()
                    .collect();
                if to_resolve.is_empty() {
                    break;
                }
                iters += 1;
                if iters > max_iters {
                    force_partition_resolve = true;
                    report.conservative_fallback_triggered = true;
                    break;
                }

                let mut iter_new_deps = ReverseDependencyIndex::default();
                for f in &to_resolve {
                    let pf = &next_parsed[f];
                    let res = resolve_rust_file(
                        f,
                        pf,
                        &next_parsed,
                        &source_set,
                        &new_topology,
                        &effective_manifest_fp,
                    );
                    if !res.forward_file_deps.is_empty() {
                        iter_new_deps
                            .forward_deps
                            .insert(f.clone(), res.forward_file_deps.clone());
                    }
                    if res.summary.resolution_completeness
                        == IrResolutionCompleteness::ConservativeApproximate
                        && (added_files.contains(f) || rev_seeds.contains(f))
                    {
                        approx_changed.insert(f.clone());
                        report.conservative_fallback_triggered = true;
                    }
                    next_files.insert(
                        f.clone(),
                        RustFileCacheEntry {
                            parsed: pf.clone(),
                            resolved: res,
                        },
                    );
                    resolved_once.insert(f.clone());
                }

                let union_deps = union_dependency_index(&old_deps, &iter_new_deps);
                for f in &to_resolve {
                    if rev_seeds.contains(f) || approx_changed.contains(f) {
                        for dep in union_deps.transitive_dependents(f) {
                            if next_parsed.contains_key(&dep) && dirty_resolve.insert(dep.clone()) {
                                invalidation_map
                                    .entry(dep)
                                    .or_default()
                                    .insert(InvalidationReason::TransitiveReverseDependent);
                            }
                        }
                    }
                }
            }
        }

        if force_partition_resolve {
            report.partition_resolve_fallbacks = 1;
            report.conservative_fallback_triggered = true;
            for (rel, pf) in &next_parsed {
                let res = resolve_rust_file(
                    rel,
                    pf,
                    &next_parsed,
                    &source_set,
                    &new_topology,
                    &effective_manifest_fp,
                );
                next_files.insert(
                    rel.clone(),
                    RustFileCacheEntry {
                        parsed: pf.clone(),
                        resolved: res,
                    },
                );
                dirty_resolve.insert(rel.clone());
                if manifest_changed {
                    invalidation_map
                        .entry(rel.clone())
                        .or_default()
                        .insert(InvalidationReason::BuildManifestChanged);
                } else {
                    invalidation_map
                        .entry(rel.clone())
                        .or_default()
                        .insert(InvalidationReason::ClosureUnprovenFallback);
                }
            }
        }

        for rel in next_parsed.keys() {
            if dirty_resolve.contains(rel) {
                report.reresolved_files.insert(rel.clone());
            } else {
                report.unchanged_reused_files.insert(rel.clone());
            }
        }
        report.invalidations = invalidation_map
            .into_iter()
            .map(|(file, reasons)| FileInvalidationRecord { file, reasons })
            .collect();

        report.parsed_file_count = report.reparsed_files.len() as u64;
        report.resolved_file_count = report.reresolved_files.len() as u64;
        report.fully_reused_file_count = report.unchanged_reused_files.len() as u64;
        report.parse_reused_file_count = next_parsed
            .len()
            .saturating_sub(report.reparsed_files.len()) as u64;
        report.parser_init_count = local_parser_inits;
        report.parse_call_count = local_parse_calls;

        let next_graph = assemble_rust_graph(&next_files);
        verify_p1_ir_01_postcondition(
            &old_deps,
            &next_graph.dependencies,
            &approx_changed,
            &source_set,
            &report,
        )?;
        next_graph.validate_invariants()?;
        post_check(&next_graph, &report)?;

        self.files = next_files;
        self.manifests = next_manifests;
        self.topology = new_topology;
        self.graph = next_graph;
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

fn resolve_mod_decl_with_probes(
    declaring_file: &str,
    md: &ModDecl,
    source_set: &BTreeSet<String>,
    mut probes: Option<&mut BTreeSet<ProbedTarget>>,
) -> ModResolve {
    if md.has_non_literal_path {
        return ModResolve::Unsupported("non-literal #[path]".to_string());
    }
    let dir = parent_rel_dir(declaring_file);
    if let Some(ref p) = md.path_attr {
        let Some(joined) = join_rel(&dir, p) else {
            return ModResolve::Unsupported(format!("#[path = \"{p}\"] escapes worktree"));
        };
        let exists = source_set.contains(&joined);
        if let Some(ref mut pr) = probes {
            pr.insert(ProbedTarget {
                specifier: md.name.clone(),
                probed_rel_path: joined.clone(),
                outcome: if exists {
                    ProbeOutcome::Positive
                } else {
                    ProbeOutcome::Negative
                },
            });
        }
        return if exists {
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

    let has_rs = source_set.contains(&cand_rs);
    let has_mod = source_set.contains(&cand_mod);
    if let Some(ref mut pr) = probes {
        let (out_rs, out_mod) = match (has_rs, has_mod) {
            (true, true) => (ProbeOutcome::Rejected, ProbeOutcome::Rejected),
            (true, false) => (ProbeOutcome::Positive, ProbeOutcome::Negative),
            (false, true) => (ProbeOutcome::Negative, ProbeOutcome::Positive),
            (false, false) => (ProbeOutcome::Negative, ProbeOutcome::Negative),
        };
        pr.insert(ProbedTarget {
            specifier: md.name.clone(),
            probed_rel_path: cand_rs.clone(),
            outcome: out_rs,
        });
        pr.insert(ProbedTarget {
            specifier: md.name.clone(),
            probed_rel_path: cand_mod.clone(),
            outcome: out_mod,
        });
    }

    match (has_rs, has_mod) {
        (true, true) => ModResolve::Ambiguous(vec![cand_rs, cand_mod]),
        (true, false) => ModResolve::Resolved(cand_rs),
        (false, true) => ModResolve::Resolved(cand_mod),
        (false, false) => ModResolve::Missing,
    }
}

fn compute_rust_topology(
    source_set: &BTreeSet<String>,
    parsed_by_file: &BTreeMap<String, ParsedRustFile>,
    manifests: &BTreeMap<String, Vec<u8>>,
) -> RustTopologyIndex {
    let crates = discover_crates(source_set, manifests);
    let mut file_crate: BTreeMap<String, String> = BTreeMap::new();
    let mut file_target_kind: BTreeMap<String, TargetKind> = BTreeMap::new();
    let mut file_crate_root: BTreeMap<String, String> = BTreeMap::new();
    let mut file_parent_mod: BTreeMap<String, String> = BTreeMap::new();
    let mut ambiguous_crate_roots: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut ambiguous_parent_mods: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut mod_child_map: BTreeMap<(String, String), String> = BTreeMap::new();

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

    let mut walk_queue: std::collections::VecDeque<(String, String, TargetKind)> =
        std::collections::VecDeque::new();
    for pkg in crates.values() {
        if let Some(ref lr) = pkg.lib_root {
            if source_set.contains(lr) {
                walk_queue.push_back((lr.clone(), lr.clone(), TargetKind::Normal));
            }
        }
        for br in &pkg.bin_roots {
            if source_set.contains(br) {
                walk_queue.push_back((br.clone(), br.clone(), TargetKind::Normal));
            }
        }
        for tr in &pkg.test_roots {
            if source_set.contains(tr) {
                walk_queue.push_back((tr.clone(), tr.clone(), TargetKind::IntegrationTest));
            }
        }
        if let Some(ref bld) = pkg.build_root {
            if source_set.contains(bld) {
                walk_queue.push_back((bld.clone(), bld.clone(), TargetKind::BuildScript));
            }
        }
    }

    let mut visited_pair: BTreeSet<(String, String)> = BTreeSet::new();
    let mut visited_mods = BTreeSet::new();
    while let Some((cur_file, root_file, tk)) = walk_queue.pop_front() {
        if let Some(prev_root) = file_crate_root.get(&cur_file) {
            if prev_root != &root_file {
                let entry = ambiguous_crate_roots.entry(cur_file.clone()).or_default();
                if !entry.contains(prev_root) {
                    entry.push(prev_root.clone());
                }
                if !entry.contains(&root_file) {
                    entry.push(root_file.clone());
                }
                entry.sort();
            }
        } else {
            file_crate_root.insert(cur_file.clone(), root_file.clone());
            file_target_kind.insert(cur_file.clone(), tk);
        }
        if !visited_pair.insert((cur_file.clone(), root_file.clone())) {
            continue;
        }
        let first_visit_of_file = visited_mods.insert(cur_file.clone());
        if let Some(pf) = parsed_by_file.get(&cur_file) {
            for md in &pf.mod_decls {
                if matches!(md.cfg, CfgStatus::CfgUnknown(_)) {
                    continue;
                }
                if let ModResolve::Resolved(child_file) =
                    resolve_mod_decl_with_probes(&cur_file, md, source_set, None)
                {
                    if first_visit_of_file {
                        mod_child_map
                            .insert((cur_file.clone(), md.name.clone()), child_file.clone());
                    }
                    if let Some(prev_parent) = file_parent_mod.get(&child_file) {
                        if prev_parent != &cur_file {
                            let entry =
                                ambiguous_parent_mods.entry(child_file.clone()).or_default();
                            if !entry.contains(prev_parent) {
                                entry.push(prev_parent.clone());
                            }
                            if !entry.contains(&cur_file) {
                                entry.push(cur_file.clone());
                            }
                            entry.sort();
                        }
                    } else {
                        file_parent_mod.insert(child_file.clone(), cur_file.clone());
                    }
                    let child_tk = if matches!(md.cfg, CfgStatus::CfgTest) {
                        TargetKind::IntegrationTest
                    } else {
                        tk
                    };
                    walk_queue.push_back((child_file, root_file.clone(), child_tk));
                }
            }
        }
    }

    RustTopologyIndex {
        crates,
        file_crate,
        file_target_kind,
        file_crate_root,
        file_parent_mod,
        ambiguous_crate_roots,
        ambiguous_parent_mods,
        mod_child_map,
    }
}

fn rust_ck_is_ordinal(
    ck: &str,
    pf: &ParsedRustFile,
    parsed_by_file: &BTreeMap<String, ParsedRustFile>,
) -> bool {
    let Some((target_file, _)) = ck.split_once("::") else {
        return false;
    };
    let symbols = if target_file == pf.extraction.rel_path {
        &pf.extraction.symbols
    } else if let Some(tpf) = parsed_by_file.get(target_file) {
        &tpf.extraction.symbols
    } else {
        return false;
    };
    symbols
        .iter()
        .find(|s| s.key.to_canonical_string() == ck)
        .is_some_and(|s| s.identity_stability == IrIdentityStability::SnapshotOrdinalOnly)
}

fn resolve_rust_file(
    rel: &str,
    pf: &ParsedRustFile,
    parsed_by_file: &BTreeMap<String, ParsedRustFile>,
    source_set: &BTreeSet<String>,
    topology: &RustTopologyIndex,
    effective_manifest_fp: &str,
) -> ResolvedRustFile {
    let resolution_fp = framed_blake3_128_pair(&pf.file_resolution_fp, effective_manifest_fp);
    let mod_ck = format!("{rel}::<module>#module");
    let mut nodes = Vec::new();
    nodes.push(IrNode {
        canonical_key: mod_ck.clone(),
        file_path: rel.to_string(),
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
        resolution_fp: resolution_fp.clone(),
        docstring: None,
    });
    for sym in &pf.extraction.symbols {
        let ck = sym.key.to_canonical_string();
        nodes.push(IrNode {
            canonical_key: ck,
            file_path: rel.to_string(),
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
            resolution_fp: resolution_fp.clone(),
            docstring: sym.docstring.clone(),
        });
    }

    let tk = topology
        .file_target_kind
        .get(rel)
        .copied()
        .unwrap_or(TargetKind::OrphanOrUnknown);
    let owner_pkg = topology
        .file_crate
        .get(rel)
        .and_then(|d| topology.crates.get(d));
    let mut edges = BTreeSet::new();
    let mut unresolved_references = BTreeSet::new();
    let mut fdeps = BTreeSet::new();
    let mut unresolved_waiters = BTreeSet::new();
    let mut probes = BTreeSet::new();
    let mut probed_mod_edges = BTreeSet::new();
    let mut imported_symbols: BTreeMap<String, (String, bool)> = BTreeMap::new();
    let mut imported_types: BTreeMap<String, (String, bool)> = BTreeMap::new();
    let mut imported_modules: BTreeMap<String, (String, Option<String>, bool)> = BTreeMap::new();
    let mut glob_sources: Vec<(String, Option<String>, bool)> = Vec::new();

    for md in &pf.mod_decls {
        if matches!(md.cfg, CfgStatus::CfgUnknown(_)) {
            unresolved_references.insert(UnresolvedReference {
                file: rel.to_string(),
                enclosing_symbol: Some(mod_ck.clone()),
                line: md.line,
                kind: UnresolvedRefKind::Import,
                raw_target: md.name.clone(),
                reason: UnresolvedRefReason::MacroOrCfgUnsupported,
            });
            continue;
        }
        match resolve_mod_decl_with_probes(rel, md, source_set, Some(&mut probes)) {
            ModResolve::Resolved(target_file) => {
                fdeps.insert(target_file.clone());
                edges.insert(IrEdge::new(
                    mod_ck.clone(),
                    format!("{target_file}::<module>#module"),
                    RelationKind::ImportsFrom,
                    EdgeProvenanceKind::RustModDeclaration,
                    rel.to_string(),
                    md.line,
                    vec![md.name.clone()],
                ));
            }
            ModResolve::Ambiguous(candidates) => {
                unresolved_references.insert(UnresolvedReference {
                    file: rel.to_string(),
                    enclosing_symbol: Some(mod_ck.clone()),
                    line: md.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: md.name.clone(),
                    reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                });
            }
            ModResolve::Unsupported(detail) => {
                unresolved_references.insert(UnresolvedReference {
                    file: rel.to_string(),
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
                unresolved_references.insert(UnresolvedReference {
                    file: rel.to_string(),
                    enclosing_symbol: Some(mod_ck.clone()),
                    line: md.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: md.name.clone(),
                    reason: UnresolvedRefReason::ExternalOrMissingModule,
                });
                unresolved_waiters.insert(format!("rs:{}", md.name));
            }
        }
    }

    let step_super = |cur_file: &mut String, cur_inline: &mut Vec<String>| -> Result<(), UnresolvedRefReason> {
        if !cur_inline.is_empty() {
            cur_inline.pop();
            return Ok(());
        }
        if let Some(cands) = topology.ambiguous_parent_mods.get(cur_file.as_str()) {
            return Err(UnresolvedRefReason::AmbiguousTarget {
                candidates: cands.clone(),
            });
        }
        if let Some(parent) = topology.file_parent_mod.get(cur_file.as_str()) {
            *cur_file = parent.clone();
            Ok(())
        } else {
            Err(UnresolvedRefReason::ExternalOrMissingModule)
        }
    };

    for u in &pf.uses {
        let use_in_test = tk == TargetKind::IntegrationTest || matches!(u.cfg, CfgStatus::CfgTest);
        if matches!(u.cfg, CfgStatus::CfgUnknown(_)) {
            unresolved_references.insert(UnresolvedReference {
                file: rel.to_string(),
                enclosing_symbol: Some(mod_ck.clone()),
                line: u.line,
                kind: UnresolvedRefKind::Import,
                raw_target: u.prefix.clone(),
                reason: UnresolvedRefReason::MacroOrCfgUnsupported,
            });
            continue;
        }
        if tk == TargetKind::OrphanOrUnknown && !matches!(u.prefix.as_str(), "self" | "super") {
            unresolved_references.insert(UnresolvedReference {
                file: rel.to_string(),
                enclosing_symbol: Some(mod_ck.clone()),
                line: u.line,
                kind: UnresolvedRefKind::Import,
                raw_target: u.prefix.clone(),
                reason: UnresolvedRefReason::MacroOrCfgUnsupported,
            });
            continue;
        }

        let mut cur_file_opt: Option<String> = None;
        let mut cur_inline_segs: Vec<String> = u
            .enclosing_container
            .as_deref()
            .map(|c| c.split('.').map(str::to_string).collect())
            .unwrap_or_default();
        let mut rem_segs: &[String] = &u.segments;
        let mut init_err: Option<UnresolvedRefReason> = None;
        match u.prefix.as_str() {
            "self" => cur_file_opt = Some(rel.to_string()),
            "super" => {
                let mut cf = rel.to_string();
                match step_super(&mut cf, &mut cur_inline_segs) {
                    Ok(()) => {
                        while rem_segs.first().map(String::as_str) == Some("super") {
                            rem_segs = &rem_segs[1..];
                            if let Err(reason) = step_super(&mut cf, &mut cur_inline_segs) {
                                init_err = Some(reason);
                                break;
                            }
                        }
                        if init_err.is_none() {
                            cur_file_opt = Some(cf);
                        }
                    }
                    Err(reason) => init_err = Some(reason),
                }
            }
            "crate" => {
                if let Some(cands) = topology.ambiguous_crate_roots.get(rel) {
                    init_err = Some(UnresolvedRefReason::AmbiguousTarget {
                        candidates: cands.clone(),
                    });
                } else {
                    cur_inline_segs.clear();
                    cur_file_opt = topology.file_crate_root.get(rel).cloned();
                }
            }
            other => {
                let inline_container =
                    (!cur_inline_segs.is_empty()).then(|| cur_inline_segs.join("."));
                let inline_hit = pf.extraction.symbols.iter().find(|s| {
                    s.kind == "mod" && s.container == inline_container && s.name == other
                });
                if let Some(msym) = inline_hit {
                    if matches!(msym.cfg_status, CfgStatus::CfgUnknown(_))
                        || (matches!(msym.cfg_status, CfgStatus::CfgTest) && !use_in_test)
                    {
                        init_err = Some(UnresolvedRefReason::MacroOrCfgUnsupported);
                    } else {
                        cur_inline_segs.push(other.to_string());
                        cur_file_opt = Some(rel.to_string());
                    }
                } else {
                    if cur_inline_segs.is_empty() {
                        probed_mod_edges.insert((rel.to_string(), other.to_string()));
                    }
                    if let Some(child) = cur_inline_segs
                        .is_empty()
                        .then(|| topology.mod_child_map.get(&(rel.to_string(), other.to_string())))
                        .flatten()
                    {
                        cur_file_opt = Some(child.clone());
                    } else if let Some(pkg) = owner_pkg {
                        if pkg.cfg_unknown_deps.contains(other) {
                            unresolved_references.insert(UnresolvedReference {
                                file: rel.to_string(),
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
                                    if let Some(own_id) = topology.file_crate.get(rel) {
                                        record_absent_crate_root_probe(&mut probes, own_id, pkg, source_set);
                                    }
                                    cur_inline_segs.clear();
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
                                unresolved_references.insert(UnresolvedReference {
                                    file: rel.to_string(),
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
                                if let Some(target_pkg) = topology.crates.get(crate_id) {
                                    record_absent_crate_root_probe(&mut probes, crate_id, target_pkg, source_set);
                                    cur_inline_segs.clear();
                                    cur_file_opt = target_pkg.lib_root.clone();
                                }
                            }
                            Some(DepResolution::External) | None => {}
                        }
                    }
                    if cur_file_opt.is_none() && init_err.is_none() {
                        rem_segs = &[];
                    }
                }
            }
        }

        if let Some(reason) = init_err {
            unresolved_references.insert(UnresolvedReference {
                file: rel.to_string(),
                enclosing_symbol: Some(mod_ck.clone()),
                line: u.line,
                kind: UnresolvedRefKind::Import,
                raw_target: format!("{}::{}", u.prefix, u.segments.join("::")),
                reason,
            });
            continue;
        }

        let Some(mut target_file) = cur_file_opt else {
            unresolved_references.insert(UnresolvedReference {
                file: rel.to_string(),
                enclosing_symbol: Some(mod_ck.clone()),
                line: u.line,
                kind: UnresolvedRefKind::Import,
                raw_target: format!("{}::{}", u.prefix, u.segments.join("::")),
                reason: UnresolvedRefReason::ExternalOrMissingModule,
            });
            continue;
        };

        if target_file != *rel {
            fdeps.insert(target_file.clone());
        }

        // Walk verified module segments (external files or inline `mod` items); never skip unverified prefixes
        let mod_step_limit = if u.is_glob {
            rem_segs.len()
        } else {
            rem_segs.len().saturating_sub(1)
        };
        let mut seg_idx = 0;
        let mut walk_err: Option<UnresolvedRefReason> = None;
        let mut stopped_at_type_parent = false;
        while seg_idx < mod_step_limit {
            let seg = &rem_segs[seg_idx];
            let inline_c = (!cur_inline_segs.is_empty()).then(|| cur_inline_segs.join("."));
            let inline_mod = parsed_by_file.get(&target_file).and_then(|tpf| {
                tpf.extraction
                    .symbols
                    .iter()
                    .find(|s| s.kind == "mod" && s.container == inline_c && s.name == *seg)
            });
            if let Some(msym) = inline_mod {
                if matches!(msym.cfg_status, CfgStatus::CfgUnknown(_))
                    || (matches!(msym.cfg_status, CfgStatus::CfgTest) && !use_in_test)
                {
                    walk_err = Some(UnresolvedRefReason::MacroOrCfgUnsupported);
                    break;
                }
                cur_inline_segs.push(seg.clone());
                seg_idx += 1;
                continue;
            }
            if cur_inline_segs.is_empty() {
                let key = (target_file.clone(), seg.clone());
                probed_mod_edges.insert(key.clone());
                if let Some(next_f) = topology.mod_child_map.get(&key) {
                    target_file = next_f.clone();
                    if target_file != *rel {
                        fdeps.insert(target_file.clone());
                    }
                    seg_idx += 1;
                    continue;
                }
            }
            // Allow `Enum::Variant` / `Type::Item` only as the direct parent of the terminal item
            if !u.is_glob && seg_idx + 1 == mod_step_limit {
                let is_type_sym = parsed_by_file.get(&target_file).is_some_and(|tpf| {
                    tpf.extraction.symbols.iter().any(|s| {
                        s.kind != "mod"
                            && s.container == inline_c
                            && s.name == *seg
                            && match &s.cfg_status {
                                CfgStatus::Unconditional => true,
                                CfgStatus::CfgTest => use_in_test,
                                CfgStatus::CfgUnknown(_) => false,
                            }
                    })
                });
                if is_type_sym {
                    stopped_at_type_parent = true;
                    break;
                }
            }
            walk_err = Some(UnresolvedRefReason::ExternalOrMissingModule);
            break;
        }

        if let Some(reason) = walk_err {
            unresolved_references.insert(UnresolvedReference {
                file: rel.to_string(),
                enclosing_symbol: Some(mod_ck.clone()),
                line: u.line,
                kind: UnresolvedRefKind::Import,
                raw_target: format!("{}::{}", u.prefix, u.segments.join("::")),
                reason,
            });
            continue;
        }

        let target_container = (!cur_inline_segs.is_empty()).then(|| cur_inline_segs.join("."));

        if u.is_glob {
            glob_sources.push((target_file.clone(), target_container.clone(), use_in_test));
            if target_file != *rel {
                edges.insert(IrEdge::new(
                    mod_ck.clone(),
                    format!("{target_file}::<module>#module"),
                    RelationKind::ImportsFrom,
                    EdgeProvenanceKind::RustGlobUseImport,
                    rel.to_string(),
                    u.line,
                    vec![u.prefix.clone()],
                ));
            }
            continue;
        }

        let target_sym_name = if stopped_at_type_parent {
            rem_segs[seg_idx].clone()
        } else if let Some(last) = rem_segs.last() {
            last.clone()
        } else {
            // Bare module import (`use foo;` or `use super;`)
            let req_test = matches!(u.cfg, CfgStatus::CfgTest);
            imported_modules
                .entry(u.local_alias.clone())
                .or_insert((target_file.clone(), target_container.clone(), req_test));
            if target_file != *rel {
                edges.insert(IrEdge::new(
                    mod_ck.clone(),
                    format!("{target_file}::<module>#module"),
                    RelationKind::ImportsFrom,
                    if u.is_pub {
                        EdgeProvenanceKind::RustPubUseReExport
                    } else {
                        EdgeProvenanceKind::RustUseImport
                    },
                    rel.to_string(),
                    u.line,
                    vec![u.prefix.clone()],
                ));
            }
            continue;
        };

        // Check if terminal segment refers to a module (`use crate::sub;` / `use crate::inline_mod;`)
        if !stopped_at_type_parent {
            if let Some(inline_mod_sym) = parsed_by_file.get(&target_file).and_then(|tpf| {
                tpf.extraction.symbols.iter().find(|s| {
                    s.kind == "mod" && s.container == target_container && s.name == target_sym_name
                })
            }) {
                let allowed = match &inline_mod_sym.cfg_status {
                    CfgStatus::Unconditional => true,
                    CfgStatus::CfgTest => use_in_test,
                    CfgStatus::CfgUnknown(_) => false,
                };
                if !allowed {
                    unresolved_references.insert(UnresolvedReference {
                        file: rel.to_string(),
                        enclosing_symbol: Some(mod_ck.clone()),
                        line: u.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: target_sym_name,
                        reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                    });
                    continue;
                }
                let next_inline = match &target_container {
                    Some(c) => format!("{c}.{target_sym_name}"),
                    None => target_sym_name.clone(),
                };
                let req_test = matches!(u.cfg, CfgStatus::CfgTest);
                imported_modules.insert(
                    u.local_alias.clone(),
                    (target_file.clone(), Some(next_inline), req_test),
                );
                if target_file != *rel {
                    edges.insert(IrEdge::new(
                        mod_ck.clone(),
                        inline_mod_sym.key.to_canonical_string(),
                        RelationKind::ImportsFrom,
                        if u.is_pub {
                            EdgeProvenanceKind::RustPubUseReExport
                        } else {
                            EdgeProvenanceKind::RustUseImport
                        },
                        rel.to_string(),
                        u.line,
                        vec![u.prefix.clone()],
                    ));
                }
                continue;
            }
            if target_container.is_none() {
                let key = (target_file.clone(), target_sym_name.clone());
                probed_mod_edges.insert(key.clone());
                if let Some(next_f) = topology.mod_child_map.get(&key) {
                    fdeps.insert(next_f.clone());
                    let req_test = matches!(u.cfg, CfgStatus::CfgTest);
                    imported_modules.insert(u.local_alias.clone(), (next_f.clone(), None, req_test));
                    if next_f != rel {
                        edges.insert(IrEdge::new(
                            mod_ck.clone(),
                            format!("{next_f}::<module>#module"),
                            RelationKind::ImportsFrom,
                            if u.is_pub {
                                EdgeProvenanceKind::RustPubUseReExport
                            } else {
                                EdgeProvenanceKind::RustUseImport
                            },
                            rel.to_string(),
                            u.line,
                            vec![u.prefix.clone()],
                        ));
                    }
                    continue;
                }
            }
        }

        if let Some(tpf) = parsed_by_file.get(&target_file) {
            let matching: Vec<_> = tpf
                .extraction
                .symbols
                .iter()
                .filter(|s| {
                    s.kind != "mod"
                        && s.container == target_container
                        && s.name == target_sym_name
                })
                .collect();
            if matching.len() > 1 {
                unresolved_references.insert(UnresolvedReference {
                    file: rel.to_string(),
                    enclosing_symbol: Some(mod_ck.clone()),
                    line: u.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: target_sym_name,
                    reason: UnresolvedRefReason::AmbiguousTarget {
                        candidates: matching
                            .iter()
                            .map(|s| s.key.to_canonical_string())
                            .collect(),
                    },
                });
                continue;
            }
            if let Some(tsym) = matching.first() {
                let allowed = match &tsym.cfg_status {
                    CfgStatus::Unconditional => true,
                    CfgStatus::CfgTest => use_in_test,
                    CfgStatus::CfgUnknown(_) => false,
                };
                if !allowed {
                    unresolved_references.insert(UnresolvedReference {
                        file: rel.to_string(),
                        enclosing_symbol: Some(mod_ck.clone()),
                        line: u.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: target_sym_name,
                        reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                    });
                    continue;
                }
                let tck = tsym.key.to_canonical_string();
                if !u.is_pub && tsym.identity_stability == IrIdentityStability::SnapshotOrdinalOnly {
                    unresolved_references.insert(UnresolvedReference {
                        file: rel.to_string(),
                        enclosing_symbol: Some(mod_ck.clone()),
                        line: u.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: target_sym_name,
                        reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                            candidates: vec![tck],
                        },
                    });
                    continue;
                }
                let req_test = matches!(u.cfg, CfgStatus::CfgTest);
                if !imported_symbols
                    .get(&u.local_alias)
                    .is_some_and(|(_, existing_req)| !existing_req)
                {
                    imported_symbols.insert(u.local_alias.clone(), (tck.clone(), req_test));
                }
                if !imported_types
                    .get(&u.local_alias)
                    .is_some_and(|(_, existing_req)| !existing_req)
                {
                    imported_types.insert(u.local_alias.clone(), (tck.clone(), req_test));
                }
                if target_file != *rel {
                    edges.insert(IrEdge::new(
                        mod_ck.clone(),
                        tck,
                        RelationKind::ImportsFrom,
                        if u.is_pub {
                            EdgeProvenanceKind::RustPubUseReExport
                        } else {
                            EdgeProvenanceKind::RustUseImport
                        },
                        rel.to_string(),
                        u.line,
                        vec![u.prefix.clone()],
                    ));
                }
            } else if target_file != *rel {
                edges.insert(IrEdge::new(
                    mod_ck.clone(),
                    format!("{target_file}::<module>#module"),
                    RelationKind::ImportsFrom,
                    EdgeProvenanceKind::RustUseImport,
                    rel.to_string(),
                    u.line,
                    vec![u.prefix.clone()],
                ));
            }
        }
    }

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
        let local_traits: Vec<_> = pf
            .extraction
            .symbols
            .iter()
            .filter(|s| s.container.is_none() && s.name == *tr_name)
            .map(|s| s.key.to_canonical_string())
            .collect();
        let tr_ck = if local_traits.len() > 1 {
            if let Some(src_k) = ty_ck {
                unresolved_references.insert(UnresolvedReference {
                    file: rel.to_string(),
                    enclosing_symbol: Some(src_k),
                    line: im.line,
                    kind: UnresolvedRefKind::Inheritance,
                    raw_target: tr_name.clone(),
                    reason: UnresolvedRefReason::AmbiguousTarget {
                        candidates: local_traits,
                    },
                });
            }
            continue;
        } else if let Some(tk_ck) = local_traits.into_iter().next() {
            Some(tk_ck)
        } else {
            imported_types
                .get(tr_name)
                .filter(|(_, req_t)| !*req_t || im_in_test)
                .map(|(k, _)| k.clone())
        };
        if let (Some(src_k), Some(dst_k)) = (ty_ck, tr_ck) {
            if matches!(im.cfg, CfgStatus::CfgUnknown(_)) {
                unresolved_references.insert(UnresolvedReference {
                    file: rel.to_string(),
                    enclosing_symbol: Some(src_k),
                    line: im.line,
                    kind: UnresolvedRefKind::Inheritance,
                    raw_target: tr_name.clone(),
                    reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                });
            } else if rust_ck_is_ordinal(&dst_k, pf, parsed_by_file) {
                unresolved_references.insert(UnresolvedReference {
                    file: rel.to_string(),
                    enclosing_symbol: Some(src_k),
                    line: im.line,
                    kind: UnresolvedRefKind::Inheritance,
                    raw_target: tr_name.clone(),
                    reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                        candidates: vec![dst_k],
                    },
                });
            } else {
                if let Some((tf, _)) = dst_k.split_once("::") {
                    if tf != rel {
                        fdeps.insert(tf.to_string());
                    }
                }
                edges.insert(IrEdge::new(
                    src_k,
                    dst_k,
                    RelationKind::Inherits,
                    EdgeProvenanceKind::RustTraitImpl,
                    rel.to_string(),
                    im.line,
                    vec![tr_name.clone()],
                ));
            }
        }
    }

    for call in &pf.calls {
        let call_in_test = call.in_test_ctx || tk == TargetKind::IntegrationTest;
        if matches!(call.cfg, CfgStatus::CfgUnknown(_)) {
            unresolved_references.insert(UnresolvedReference {
                file: rel.to_string(),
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
                unresolved_references.insert(UnresolvedReference {
                    file: rel.to_string(),
                    enclosing_symbol: Some(call.enclosing_key.clone()),
                    line: call.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: mname.clone(),
                    reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                });
            }
            RustCallKind::Path(path_expr) | RustCallKind::MacroArgPath(path_expr) => {
                let is_macro_arg = matches!(call.expr_kind, RustCallKind::MacroArgPath(_));
                let target_syms: Vec<&RustSymbol> = if path_expr.contains("::") {
                    let segs: Vec<&str> = path_expr
                        .split("::")
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect();
                    let mut resolved: Vec<&RustSymbol> = Vec::new();
                    let mut handled_as_module_path = false;
                    let mut ambig_cands: Option<Vec<String>> = None;

                    if segs.len() >= 2 {
                        let first = segs[0];
                        let is_inline_mod = pf
                            .extraction
                            .symbols
                            .iter()
                            .any(|s| s.kind == "mod" && s.container.is_none() && s.name == first);
                        let is_child_mod = topology
                            .mod_child_map
                            .contains_key(&(rel.to_string(), first.to_string()));
                        let imp_mod = imported_modules
                            .get(first)
                            .filter(|(_, _, req_t)| !*req_t || call_in_test);

                        if matches!(first, "crate" | "self" | "super")
                            || is_inline_mod
                            || is_child_mod
                            || imp_mod.is_some()
                        {
                            handled_as_module_path = true;
                            let mut cur_file_opt: Option<String> = None;
                            let mut cur_inline: Vec<String> = Vec::new();
                            let mut rest = &segs[1..];
                            match first {
                                "self" => cur_file_opt = Some(rel.to_string()),
                                "super" => {
                                    let mut cf = rel.to_string();
                                    let mut ok = true;
                                    let mut step = || -> bool {
                                        if !cur_inline.is_empty() {
                                            cur_inline.pop();
                                            true
                                        } else if let Some(cands) =
                                            topology.ambiguous_parent_mods.get(cf.as_str())
                                        {
                                            ambig_cands = Some(cands.clone());
                                            false
                                        } else if let Some(p) =
                                            topology.file_parent_mod.get(cf.as_str())
                                        {
                                            cf = p.clone();
                                            true
                                        } else {
                                            false
                                        }
                                    };
                                    if !step() {
                                        ok = false;
                                    } else {
                                        while rest.first().copied() == Some("super") {
                                            rest = &rest[1..];
                                            if !step() {
                                                ok = false;
                                                break;
                                            }
                                        }
                                    }
                                    if ok {
                                        cur_file_opt = Some(cf);
                                    }
                                }
                                "crate" => {
                                    if let Some(cands) = topology.ambiguous_crate_roots.get(rel) {
                                        ambig_cands = Some(cands.clone());
                                    } else {
                                        cur_file_opt = topology.file_crate_root.get(rel).cloned();
                                    }
                                }
                                _ => {
                                    if let Some((mf, mi, _)) = imp_mod {
                                        cur_file_opt = Some(mf.clone());
                                        if let Some(ic) = mi {
                                            cur_inline = ic.split('.').map(str::to_string).collect();
                                        }
                                    } else if is_inline_mod {
                                        cur_file_opt = Some(rel.to_string());
                                        cur_inline.push(first.to_string());
                                    } else if let Some(next_f) =
                                        topology.mod_child_map.get(&(rel.to_string(), first.to_string()))
                                    {
                                        cur_file_opt = Some(next_f.clone());
                                    }
                                }
                            }
                            if let Some(mut tf) = cur_file_opt {
                                let mut path_ok = !rest.is_empty();
                                let mut sidx = 0usize;
                                let mut type_container: Option<String> = None;
                                while path_ok && sidx + 1 < rest.len() {
                                    let seg = rest[sidx];
                                    let ic = (!cur_inline.is_empty()).then(|| cur_inline.join("."));
                                    let inl = parsed_by_file.get(&tf).and_then(|tpf| {
                                        tpf.extraction
                                            .symbols
                                            .iter()
                                            .find(|s| s.kind == "mod" && s.container == ic && s.name == seg)
                                    });
                                    if inl.is_some() {
                                        cur_inline.push(seg.to_string());
                                        sidx += 1;
                                    } else if cur_inline.is_empty() {
                                        if let Some(nf) =
                                            topology.mod_child_map.get(&(tf.clone(), seg.to_string()))
                                        {
                                            tf = nf.clone();
                                            sidx += 1;
                                        } else if sidx + 2 == rest.len() {
                                            type_container = Some(seg.to_string());
                                            sidx += 1;
                                            break;
                                        } else {
                                            path_ok = false;
                                        }
                                    } else if sidx + 2 == rest.len() {
                                        type_container = Some(seg.to_string());
                                        sidx += 1;
                                        break;
                                    } else {
                                        path_ok = false;
                                    }
                                }
                                if path_ok && sidx + 1 == rest.len() {
                                    let leaf = rest[sidx];
                                    let container_match = match (cur_inline.is_empty(), type_container) {
                                        (true, None) => None,
                                        (false, None) => Some(cur_inline.join(".")),
                                        (true, Some(t)) => Some(t),
                                        (false, Some(t)) => Some(format!("{}.{t}", cur_inline.join("."))),
                                    };
                                    if let Some(tpf) = parsed_by_file.get(&tf) {
                                        resolved = tpf
                                            .extraction
                                            .symbols
                                            .iter()
                                            .filter(|s| {
                                                s.kind != "mod"
                                                    && s.container == container_match
                                                    && s.name == leaf
                                            })
                                            .collect();
                                    }
                                }
                            }
                        }
                    }

                    if let Some(cands) = ambig_cands {
                        unresolved_references.insert(UnresolvedReference {
                            file: rel.to_string(),
                            enclosing_symbol: Some(call.enclosing_key.clone()),
                            line: call.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: path_expr.clone(),
                            reason: UnresolvedRefReason::AmbiguousTarget { candidates: cands },
                        });
                        continue;
                    }

                    if !handled_as_module_path && segs.len() == 2 {
                        let ty_base = segs[0];
                        let fn_part = segs[1];
                        let local: Vec<_> = pf
                            .extraction
                            .symbols
                            .iter()
                            .filter(|s| s.container.as_deref() == Some(ty_base) && s.name == fn_part)
                            .collect();
                        if !local.is_empty() {
                            resolved = local;
                        } else {
                            resolved = imported_symbols
                                .get(ty_base)
                                .filter(|(_, req_t)| !*req_t || call_in_test)
                                .and_then(|(ck, _)| {
                                    let (tf, _) = ck.split_once("::")?;
                                    Some(
                                        parsed_by_file
                                            .get(tf)?
                                            .extraction
                                            .symbols
                                            .iter()
                                            .filter(|s| {
                                                s.container.as_deref() == Some(ty_base)
                                                    && s.name == fn_part
                                            })
                                            .collect::<Vec<_>>(),
                                    )
                                })
                                .unwrap_or_default();
                        }
                    }
                    resolved
                } else {
                    let local: Vec<_> = pf
                        .extraction
                        .symbols
                        .iter()
                        .filter(|s| s.container.is_none() && s.name == *path_expr)
                        .collect();
                    if !local.is_empty() {
                        local
                    } else {
                        let imp: Vec<_> = imported_symbols
                            .get(path_expr)
                            .filter(|(_, req_t)| !*req_t || call_in_test)
                            .and_then(|(ck, _)| {
                                let (tf, _) = ck.split_once("::")?;
                                Some(
                                    parsed_by_file
                                        .get(tf)?
                                        .extraction
                                        .symbols
                                        .iter()
                                        .filter(|s| s.key.to_canonical_string() == *ck)
                                        .collect::<Vec<_>>(),
                                )
                            })
                            .unwrap_or_default();
                        if !imp.is_empty() {
                            imp
                        } else {
                            glob_sources
                                .iter()
                                .filter(|(_, _, req_t)| !*req_t || call_in_test)
                                .flat_map(|(gf, gf_container, _)| {
                                    parsed_by_file
                                        .get(gf)
                                        .into_iter()
                                        .flat_map(move |gpf| {
                                            gpf.extraction.symbols.iter().filter(move |s| {
                                                s.container == *gf_container && s.name == *path_expr
                                            })
                                        })
                                })
                                .collect()
                        }
                    }
                };

                if target_syms.len() > 1 {
                    unresolved_references.insert(UnresolvedReference {
                        file: rel.to_string(),
                        enclosing_symbol: Some(call.enclosing_key.clone()),
                        line: call.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: path_expr.clone(),
                        reason: UnresolvedRefReason::AmbiguousTarget {
                            candidates: target_syms
                                .iter()
                                .map(|s| s.key.to_canonical_string())
                                .collect(),
                        },
                    });
                } else if let Some(tsym) = target_syms.first() {
                    if tsym.key.rel_path != *rel {
                        fdeps.insert(tsym.key.rel_path.clone());
                    }
                    let allowed = match &tsym.cfg_status {
                        CfgStatus::Unconditional => true,
                        CfgStatus::CfgTest => call_in_test,
                        CfgStatus::CfgUnknown(_) => false,
                    };
                    if !allowed {
                        unresolved_references.insert(UnresolvedReference {
                            file: rel.to_string(),
                            enclosing_symbol: Some(call.enclosing_key.clone()),
                            line: call.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: path_expr.clone(),
                            reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                        });
                        continue;
                    }
                    if !is_macro_arg
                        && tsym.identity_stability == IrIdentityStability::SnapshotOrdinalOnly
                    {
                        unresolved_references.insert(UnresolvedReference {
                            file: rel.to_string(),
                            enclosing_symbol: Some(call.enclosing_key.clone()),
                            line: call.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: path_expr.clone(),
                            reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                                candidates: vec![tsym.key.to_canonical_string()],
                            },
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
                    edges.insert(IrEdge::new(
                        call.enclosing_key.clone(),
                        tsym.key.to_canonical_string(),
                        RelationKind::Calls,
                        prov,
                        rel.to_string(),
                        call.line,
                        vec![path_expr.clone()],
                    ));
                }
            }
            RustCallKind::Method { receiver, method } => {
                let Some((ty_name, is_dyn)) = call.local_types.get(receiver) else {
                    continue;
                };
                let mut search_files: Vec<String> = vec![rel.to_string()];
                if let Some((ck, req_t)) = imported_symbols.get(ty_name) {
                    if !*req_t || call_in_test {
                        if let Some((tf, _)) = ck.split_once("::") {
                            if !search_files.contains(&tf.to_string()) {
                                search_files.push(tf.to_string());
                            }
                        }
                    }
                }
                for (gf, _, req_t) in &glob_sources {
                    if (!*req_t || call_in_test) && !search_files.contains(gf) {
                        search_files.push(gf.clone());
                    }
                }

                if *is_dyn {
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
                        if s.key.rel_path != *rel {
                            fdeps.insert(s.key.rel_path.clone());
                        }
                        if matches!(s.cfg_status, CfgStatus::CfgUnknown(_))
                            || (matches!(s.cfg_status, CfgStatus::CfgTest) && !call_in_test)
                        {
                            unresolved_references.insert(UnresolvedReference {
                                file: rel.to_string(),
                                enclosing_symbol: Some(call.enclosing_key.clone()),
                                line: call.line,
                                kind: UnresolvedRefKind::Call,
                                raw_target: format!("{ty_name}::{method}"),
                                reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                            });
                        } else {
                            edges.insert(IrEdge::new(
                                call.enclosing_key.clone(),
                                s.key.to_canonical_string(),
                                RelationKind::Calls,
                                EdgeProvenanceKind::RustTraitInterfaceDispatch,
                                rel.to_string(),
                                call.line,
                                vec![format!("{receiver}.{method}")],
                            ));
                        }
                    }
                    continue;
                }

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
                    if s.key.rel_path != *rel {
                        fdeps.insert(s.key.rel_path.clone());
                    }
                    if matches!(s.cfg_status, CfgStatus::CfgUnknown(_))
                        || (matches!(s.cfg_status, CfgStatus::CfgTest) && !call_in_test)
                    {
                        unresolved_references.insert(UnresolvedReference {
                            file: rel.to_string(),
                            enclosing_symbol: Some(call.enclosing_key.clone()),
                            line: call.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: format!("{ty_name}::{method}"),
                            reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                        });
                    } else {
                        edges.insert(IrEdge::new(
                            call.enclosing_key.clone(),
                            s.key.to_canonical_string(),
                            RelationKind::Calls,
                            chosen.1,
                            rel.to_string(),
                            call.line,
                            vec![format!("{receiver}.{method}")],
                        ));
                    }
                } else if chosen.0.len() > 1 {
                    unresolved_references.insert(UnresolvedReference {
                        file: rel.to_string(),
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
            unresolved_references.insert(UnresolvedReference {
                file: rel.to_string(),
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

    fdeps.remove(rel);

    let mut cap = pf.extraction.capability.clone();
    cap.unresolved_references = unresolved_references.len() as u32;
    let has_glob = pf.uses.iter().any(|u| u.is_glob);
    let completeness = if rust_is_approx(pf) {
        IrResolutionCompleteness::ConservativeApproximate
    } else {
        IrResolutionCompleteness::Complete
    };

    let summary = FileIrSummary {
        rel_path: rel.to_string(),
        module_name: pf.extraction.module_name.clone(),
        content_blake3: pf.content_blake3.clone(),
        body_fp: pf.body_fp.clone(),
        resolution_fp,
        resolution_completeness: completeness,
        has_wildcard_import: has_glob,
        parse_error_count: pf.extraction.parse_error_count,
        capability: cap,
    };

    ResolvedRustFile {
        summary,
        nodes,
        edges,
        unresolved_references,
        forward_file_deps: fdeps,
        unresolved_waiters,
        probed_targets: probes,
        probed_mod_edges,
    }
}

/// Crate-name-rooted paths (`use my_crate::..` from an integration test, or a local workspace dependency)
/// resolve through the target package's library root. When that root file is absent from the current
/// source set, record a Negative probe on the exact root path the package would use, so a later addition
/// of that file wakes this dependent through the existing `probed_targets` invalidation path. Present roots
/// need no probe: removal already wakes dependents via `forward_file_deps`.
fn record_absent_crate_root_probe(
    probes: &mut BTreeSet<ProbedTarget>,
    crate_id: &str,
    pkg: &CratePkg,
    source_set: &BTreeSet<String>,
) {
    let root_path = match pkg.lib_root {
        Some(ref p) => p.clone(),
        None if crate_id.is_empty() => "src/lib.rs".to_string(),
        None => format!("{crate_id}/src/lib.rs"),
    };
    if !source_set.contains(&root_path) {
        probes.insert(ProbedTarget {
            specifier: format!("crate-root:{}", pkg.crate_name),
            probed_rel_path: root_path,
            outcome: ProbeOutcome::Negative,
        });
    }
}

fn assemble_rust_graph(files: &BTreeMap<String, RustFileCacheEntry>) -> GraphIr {
    let _ = MAX_EXPORT_DEPTH;
    let mut ir = GraphIr::default();
    for (rel, entry) in files {
        ir.files.insert(rel.clone(), entry.resolved.summary.clone());
        for node in &entry.resolved.nodes {
            ir.nodes.insert(node.canonical_key.clone(), std::sync::Arc::new(node.clone()));
        }
        ir.edges.extend(entry.resolved.edges.iter().cloned().map(std::sync::Arc::new));
        ir.unresolved_references
            .extend(entry.resolved.unresolved_references.iter().cloned().map(std::sync::Arc::new));
        ir.dependencies
            .forward_deps
            .insert(rel.clone(), entry.resolved.forward_file_deps.clone());
        for w in &entry.resolved.unresolved_waiters {
            ir.dependencies
                .unresolved_module_waiters
                .entry(w.clone())
                .or_default()
                .insert(rel.clone());
        }
    }
    ir.dependencies.rebuild_from_forward();
    ir
}

mod cache_codec {
    use super::*;
    use crate::ir_cache::{
        completeness_str, decode_rkyv, encode_rkyv, ExportedPartitionFile, FileCapabilityDto,
        FileIrSummaryDto, FingerprintDto, HydratedPartitionFile, IrCacheError, IrEdgeDto,
        IrIdentityStabilityDto, IrNodeDto, ProbedTargetDto, SymbolKeyDto, UnresolvedReferenceDto,
    };
    use crate::rust_lang::{RustParseStatus, RustSymbol};

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    enum CfgStatusDto {
        Unconditional,
        CfgTest,
        CfgUnknown(Vec<String>),
    }

    impl From<&CfgStatus> for CfgStatusDto {
        fn from(c: &CfgStatus) -> Self {
            match c {
                CfgStatus::Unconditional => Self::Unconditional,
                CfgStatus::CfgTest => Self::CfgTest,
                CfgStatus::CfgUnknown(v) => Self::CfgUnknown(v.clone()),
            }
        }
    }

    impl From<CfgStatusDto> for CfgStatus {
        fn from(d: CfgStatusDto) -> Self {
            match d {
                CfgStatusDto::Unconditional => Self::Unconditional,
                CfgStatusDto::CfgTest => Self::CfgTest,
                CfgStatusDto::CfgUnknown(v) => Self::CfgUnknown(v),
            }
        }
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct ModDeclDto {
        name: String,
        path_attr: Option<String>,
        has_non_literal_path: bool,
        cfg: CfgStatusDto,
        line: u32,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct UseDeclDto {
        prefix: String,
        segments: Vec<String>,
        local_alias: String,
        enclosing_container: Option<String>,
        is_glob: bool,
        is_pub: bool,
        cfg: CfgStatusDto,
        line: u32,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct ImplDeclDto {
        trait_name: Option<String>,
        type_name: String,
        cfg: CfgStatusDto,
        line: u32,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    enum RustCallKindDto {
        Path(String),
        Method { receiver: String, method: String },
        MacroArgPath(String),
        UnsupportedMacro(String),
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct RustCallSiteDto {
        enclosing_key: String,
        expr_kind: RustCallKindDto,
        cfg: CfgStatusDto,
        in_test_ctx: bool,
        line: u32,
        local_types: BTreeMap<String, (String, bool)>,
    }

    #[derive(Copy, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    enum RustParseStatusDto {
        Ok,
        PartialError,
        Failed,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct RustSymbolDto {
        key: SymbolKeyDto,
        name: String,
        container: Option<String>,
        qualified_name: String,
        kind: String,
        start_line: u32,
        end_line: u32,
        header_start_byte: u64,
        decl_start_byte: u64,
        decl_end_byte: u64,
        name_start_byte: u64,
        name_end_byte: u64,
        identity_stability: IrIdentityStabilityDto,
        has_parse_error: bool,
        fingerprint: Option<FingerprintDto>,
        docstring: Option<String>,
        cfg_status: CfgStatusDto,
        impl_trait: Option<String>,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct RustFileExtractionDto {
        rel_path: String,
        module_name: String,
        parse_status: RustParseStatusDto,
        parse_error_count: u32,
        symbols: Vec<RustSymbolDto>,
        capability: FileCapabilityDto,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct ParsedRustFileDto {
        extraction: RustFileExtractionDto,
        mod_decls: Vec<ModDeclDto>,
        uses: Vec<UseDeclDto>,
        impls: Vec<ImplDeclDto>,
        calls: Vec<RustCallSiteDto>,
        has_macro_or_cfg_unknown: bool,
        has_impl_or_trait: bool,
        content_blake3: String,
        body_fp: String,
        file_resolution_fp: String,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct ResolvedRustFileDto {
        summary: FileIrSummaryDto,
        nodes: Vec<IrNodeDto>,
        edges: Vec<IrEdgeDto>,
        unresolved_references: Vec<UnresolvedReferenceDto>,
        forward_file_deps: Vec<String>,
        unresolved_waiters: Vec<String>,
        probed_targets: Vec<ProbedTargetDto>,
        probed_mod_edges: Vec<(String, String)>,
    }

    fn encode_parsed(p: &ParsedRustFile) -> Result<Vec<u8>, IrCacheError> {
        let dto = ParsedRustFileDto {
            extraction: RustFileExtractionDto {
                rel_path: p.extraction.rel_path.clone(),
                module_name: p.extraction.module_name.clone(),
                parse_status: match p.extraction.parse_status {
                    RustParseStatus::Ok => RustParseStatusDto::Ok,
                    RustParseStatus::PartialError => RustParseStatusDto::PartialError,
                    RustParseStatus::Failed => RustParseStatusDto::Failed,
                },
                parse_error_count: p.extraction.parse_error_count,
                symbols: p
                    .extraction
                    .symbols
                    .iter()
                    .map(|s| RustSymbolDto {
                        key: (&s.key).into(),
                        name: s.name.clone(),
                        container: s.container.clone(),
                        qualified_name: s.qualified_name.clone(),
                        kind: s.kind.clone(),
                        start_line: s.start_line,
                        end_line: s.end_line,
                        header_start_byte: s.header_start_byte as u64,
                        decl_start_byte: s.decl_start_byte as u64,
                        decl_end_byte: s.decl_end_byte as u64,
                        name_start_byte: s.name_start_byte as u64,
                        name_end_byte: s.name_end_byte as u64,
                        identity_stability: s.identity_stability.into(),
                        has_parse_error: s.has_parse_error,
                        fingerprint: s.fingerprint.as_ref().map(Into::into),
                        docstring: s.docstring.clone(),
                        cfg_status: (&s.cfg_status).into(),
                        impl_trait: s.impl_trait.clone(),
                    })
                    .collect(),
                capability: (&p.extraction.capability).into(),
            },
            mod_decls: p
                .mod_decls
                .iter()
                .map(|m| ModDeclDto {
                    name: m.name.clone(),
                    path_attr: m.path_attr.clone(),
                    has_non_literal_path: m.has_non_literal_path,
                    cfg: (&m.cfg).into(),
                    line: m.line,
                })
                .collect(),
            uses: p
                .uses
                .iter()
                .map(|u| UseDeclDto {
                    prefix: u.prefix.clone(),
                    segments: u.segments.clone(),
                    local_alias: u.local_alias.clone(),
                    enclosing_container: u.enclosing_container.clone(),
                    is_glob: u.is_glob,
                    is_pub: u.is_pub,
                    cfg: (&u.cfg).into(),
                    line: u.line,
                })
                .collect(),
            impls: p
                .impls
                .iter()
                .map(|i| ImplDeclDto {
                    trait_name: i.trait_name.clone(),
                    type_name: i.type_name.clone(),
                    cfg: (&i.cfg).into(),
                    line: i.line,
                })
                .collect(),
            calls: p
                .calls
                .iter()
                .map(|c| RustCallSiteDto {
                    enclosing_key: c.enclosing_key.clone(),
                    expr_kind: match &c.expr_kind {
                        RustCallKind::Path(s) => RustCallKindDto::Path(s.clone()),
                        RustCallKind::Method { receiver, method } => RustCallKindDto::Method {
                            receiver: receiver.clone(),
                            method: method.clone(),
                        },
                        RustCallKind::MacroArgPath(s) => RustCallKindDto::MacroArgPath(s.clone()),
                        RustCallKind::UnsupportedMacro(s) => {
                            RustCallKindDto::UnsupportedMacro(s.clone())
                        }
                    },
                    cfg: (&c.cfg).into(),
                    in_test_ctx: c.in_test_ctx,
                    line: c.line,
                    local_types: c.local_types.clone(),
                })
                .collect(),
            has_macro_or_cfg_unknown: p.has_macro_or_cfg_unknown,
            has_impl_or_trait: p.has_impl_or_trait,
            content_blake3: p.content_blake3.clone(),
            body_fp: p.body_fp.clone(),
            file_resolution_fp: p.file_resolution_fp.clone(),
        };
        encode_rkyv(&dto)
    }

    fn decode_parsed(
        bytes: &[u8],
        max_blob: usize,
        max_total: usize,
        acc: &mut usize,
    ) -> Result<ParsedRustFile, IrCacheError> {
        let d: ParsedRustFileDto = decode_rkyv(bytes, max_blob, max_total, acc)?;
        Ok(ParsedRustFile {
            extraction: RustFileExtraction {
                rel_path: d.extraction.rel_path,
                module_name: d.extraction.module_name,
                parse_status: match d.extraction.parse_status {
                    RustParseStatusDto::Ok => RustParseStatus::Ok,
                    RustParseStatusDto::PartialError => RustParseStatus::PartialError,
                    RustParseStatusDto::Failed => RustParseStatus::Failed,
                },
                parse_error_count: d.extraction.parse_error_count,
                symbols: d
                    .extraction
                    .symbols
                    .into_iter()
                    .map(|s| RustSymbol {
                        key: s.key.into(),
                        name: s.name,
                        container: s.container,
                        qualified_name: s.qualified_name,
                        kind: s.kind,
                        start_line: s.start_line,
                        end_line: s.end_line,
                        header_start_byte: s.header_start_byte as usize,
                        decl_start_byte: s.decl_start_byte as usize,
                        decl_end_byte: s.decl_end_byte as usize,
                        name_start_byte: s.name_start_byte as usize,
                        name_end_byte: s.name_end_byte as usize,
                        identity_stability: s.identity_stability.into(),
                        has_parse_error: s.has_parse_error,
                        fingerprint: s.fingerprint.map(Into::into),
                        docstring: s.docstring,
                        cfg_status: s.cfg_status.into(),
                        impl_trait: s.impl_trait,
                    })
                    .collect(),
                capability: d.extraction.capability.into(),
            },
            mod_decls: d
                .mod_decls
                .into_iter()
                .map(|m| ModDecl {
                    name: m.name,
                    path_attr: m.path_attr,
                    has_non_literal_path: m.has_non_literal_path,
                    cfg: m.cfg.into(),
                    line: m.line,
                })
                .collect(),
            uses: d
                .uses
                .into_iter()
                .map(|u| UseDecl {
                    prefix: u.prefix,
                    segments: u.segments,
                    local_alias: u.local_alias,
                    enclosing_container: u.enclosing_container,
                    is_glob: u.is_glob,
                    is_pub: u.is_pub,
                    cfg: u.cfg.into(),
                    line: u.line,
                })
                .collect(),
            impls: d
                .impls
                .into_iter()
                .map(|i| ImplDecl {
                    trait_name: i.trait_name,
                    type_name: i.type_name,
                    cfg: i.cfg.into(),
                    line: i.line,
                })
                .collect(),
            calls: d
                .calls
                .into_iter()
                .map(|c| RustCallSite {
                    enclosing_key: c.enclosing_key,
                    expr_kind: match c.expr_kind {
                        RustCallKindDto::Path(s) => RustCallKind::Path(s),
                        RustCallKindDto::Method { receiver, method } => {
                            RustCallKind::Method { receiver, method }
                        }
                        RustCallKindDto::MacroArgPath(s) => RustCallKind::MacroArgPath(s),
                        RustCallKindDto::UnsupportedMacro(s) => RustCallKind::UnsupportedMacro(s),
                    },
                    cfg: c.cfg.into(),
                    in_test_ctx: c.in_test_ctx,
                    line: c.line,
                    local_types: c.local_types,
                })
                .collect(),
            has_macro_or_cfg_unknown: d.has_macro_or_cfg_unknown,
            has_impl_or_trait: d.has_impl_or_trait,
            content_blake3: d.content_blake3,
            body_fp: d.body_fp,
            file_resolution_fp: d.file_resolution_fp,
        })
    }

    pub(super) fn encode_resolved(r: &ResolvedRustFile) -> Result<Vec<u8>, IrCacheError> {
        let dto = ResolvedRustFileDto {
            summary: (&r.summary).into(),
            nodes: r.nodes.iter().map(Into::into).collect(),
            edges: r.edges.iter().map(Into::into).collect(),
            unresolved_references: r.unresolved_references.iter().map(Into::into).collect(),
            forward_file_deps: r.forward_file_deps.iter().cloned().collect(),
            unresolved_waiters: r.unresolved_waiters.iter().cloned().collect(),
            probed_targets: r.probed_targets.iter().map(Into::into).collect(),
            probed_mod_edges: r.probed_mod_edges.iter().cloned().collect(),
        };
        encode_rkyv(&dto)
    }

    pub(super) fn decode_resolved(
        bytes: &[u8],
        max_blob: usize,
        max_total: usize,
        acc: &mut usize,
    ) -> Result<ResolvedRustFile, IrCacheError> {
        let d: ResolvedRustFileDto = decode_rkyv(bytes, max_blob, max_total, acc)?;
        Ok(ResolvedRustFile {
            summary: d.summary.into(),
            nodes: d.nodes.into_iter().map(Into::into).collect(),
            edges: d.edges.into_iter().map(Into::into).collect(),
            unresolved_references: d.unresolved_references.into_iter().map(Into::into).collect(),
            forward_file_deps: d.forward_file_deps.into_iter().collect(),
            unresolved_waiters: d.unresolved_waiters.into_iter().collect(),
            probed_targets: d.probed_targets.into_iter().map(Into::into).collect(),
            probed_mod_edges: d.probed_mod_edges.into_iter().collect(),
        })
    }

    impl RustGraphBuilder {
        pub(crate) fn export_cache_entries(
            &self,
        ) -> Result<Vec<ExportedPartitionFile>, IrCacheError> {
            let mut out = Vec::with_capacity(self.files.len());
            for (rel_path, entry) in &self.files {
                let p = &entry.parsed;
                let r = &entry.resolved;
                let has_glob = p.uses.iter().any(|u| u.is_glob);
                out.push(ExportedPartitionFile {
                    rel_path: rel_path.clone(),
                    partition: "rust",
                    content_blake3: p.content_blake3.clone(),
                    body_fp: p.body_fp.clone(),
                    file_resolution_fp: p.file_resolution_fp.clone(),
                    resolution_fp: r.summary.resolution_fp.clone(),
                    resolution_completeness: completeness_str(r.summary.resolution_completeness),
                    parse_status: p.extraction.parse_status.as_str().to_string(),
                    parse_error_count: p.extraction.parse_error_count,
                    has_wildcard_import: has_glob,
                    parsed_payload: encode_parsed(p)?,
                    resolved_payload: encode_resolved(r)?,
                    forward_file_deps: r.forward_file_deps.clone(),
                    unresolved_waiter_keys: r.unresolved_waiters.clone(),
                });
            }
            Ok(out)
        }

        pub(crate) fn from_hydrated_entries(
            entries: &[&HydratedPartitionFile],
            manifests: BTreeMap<String, Vec<u8>>,
            max_blob: usize,
            max_total: usize,
            decoded_acc: &mut usize,
        ) -> Result<Self, IrCacheError> {
            let mut norm_manifests = BTreeMap::new();
            for (p, b) in manifests {
                let np = normalize_rust_rel_path(&p);
                if is_rust_manifest(&np) {
                    norm_manifests.insert(np, b);
                }
            }
            let effective_manifest_fp = compute_effective_rust_manifest_fp(&norm_manifests);
            let mut files = BTreeMap::new();
            let mut parsed_by_file = BTreeMap::new();
            for h in entries {
                if h.partition != "rust" {
                    return Err(IrCacheError::IncompatiblePartition(format!(
                        "hydrated rust entry '{}' has partition '{}'",
                        h.rel_path, h.partition
                    )));
                }
                let parsed = decode_parsed(&h.parsed_payload, max_blob, max_total, decoded_acc)?;
                let resolved =
                    decode_resolved(&h.resolved_payload, max_blob, max_total, decoded_acc)?;
                let expected_file_res_fp = compute_rust_file_resolution_fp(
                    &parsed.extraction,
                    &parsed.mod_decls,
                    &parsed.uses,
                    &parsed.impls,
                    parsed.has_macro_or_cfg_unknown,
                    parsed.has_impl_or_trait,
                );
                let expected_res_fp =
                    framed_blake3_128_pair(&expected_file_res_fp, &effective_manifest_fp);
                if parsed.file_resolution_fp != expected_file_res_fp
                    || h.file_resolution_fp != expected_file_res_fp
                    || resolved.summary.resolution_fp != expected_res_fp
                    || h.resolution_fp != expected_res_fp
                {
                    return Err(IrCacheError::IncompatiblePartition(format!(
                        "stale or mismatched rust cache fingerprint for '{}'",
                        h.rel_path
                    )));
                }
                if h.rel_path != normalize_rust_rel_path(&h.rel_path)
                    || !h.rel_path.ends_with(".rs")
                    || parsed.extraction.rel_path != h.rel_path
                    || resolved.summary.rel_path != h.rel_path
                    || parsed.content_blake3 != h.content_blake3
                    || resolved.summary.content_blake3 != h.content_blake3
                    || parsed.body_fp != h.body_fp
                    || resolved.summary.body_fp != h.body_fp
                    || parsed.extraction.parse_status.as_str() != h.parse_status
                    || parsed.extraction.parse_error_count != h.parse_error_count
                    || resolved.forward_file_deps != h.expected_file_deps
                    || resolved.unresolved_waiters != h.expected_waiter_keys
                {
                    return Err(IrCacheError::Integrity(format!(
                        "hydrated rust metadata mismatch for '{}'",
                        h.rel_path
                    )));
                }
                let expected_glob = parsed.uses.iter().any(|u| u.is_glob);
                let expected_completeness = if rust_is_approx(&parsed) {
                    IrResolutionCompleteness::ConservativeApproximate
                } else {
                    IrResolutionCompleteness::Complete
                };
                if h.has_wildcard_import != expected_glob
                    || resolved.summary.has_wildcard_import != expected_glob
                    || resolved.summary.resolution_completeness != expected_completeness
                    || completeness_str(resolved.summary.resolution_completeness)
                        != h.resolution_completeness
                    || resolved.summary.module_name != parsed.extraction.module_name
                    || resolved.summary.parse_error_count != parsed.extraction.parse_error_count
                    || resolved.summary.capability.language != parsed.extraction.capability.language
                    || resolved.summary.capability.analysis_tier
                        != parsed.extraction.capability.analysis_tier
                    || resolved.summary.capability.parse_status
                        != parsed.extraction.capability.parse_status
                    || resolved.summary.capability.symbol_resolution
                        != parsed.extraction.capability.symbol_resolution
                    || resolved.summary.capability.call_graph
                        != parsed.extraction.capability.call_graph
                    || resolved.summary.capability.unresolved_references as usize
                        != resolved.unresolved_references.len()
                {
                    return Err(IrCacheError::Integrity(format!(
                        "hydrated rust summary/completeness mismatch for '{}'",
                        h.rel_path
                    )));
                }
                let expected_prefix = format!("{}::", h.rel_path);
                for n in &resolved.nodes {
                    if n.file_path != h.rel_path || !n.canonical_key.starts_with(&expected_prefix) {
                        return Err(IrCacheError::Integrity(format!(
                            "hydrated rust node ownership mismatch for '{}': '{}'",
                            h.rel_path, n.canonical_key
                        )));
                    }
                }
                for e in &resolved.edges {
                    if e.provenance.site_file != h.rel_path {
                        return Err(IrCacheError::Integrity(format!(
                            "hydrated rust edge site_file mismatch for '{}': '{}' -> '{}' (site '{}')",
                            h.rel_path, e.src, e.dst, e.provenance.site_file
                        )));
                    }
                    let Some(src_key) = priornoesis_symbol::SymbolKey::from_canonical_string(&e.src) else {
                        return Err(IrCacheError::Integrity(format!(
                            "hydrated rust edge invalid src key for '{}': '{}'",
                            h.rel_path, e.src
                        )));
                    };
                    let Some(dst_key) = priornoesis_symbol::SymbolKey::from_canonical_string(&e.dst) else {
                        return Err(IrCacheError::Integrity(format!(
                            "hydrated rust edge invalid dst key for '{}': '{}'",
                            h.rel_path, e.dst
                        )));
                    };
                    if e.src.starts_with(&expected_prefix) {
                        if src_key.rel_path != h.rel_path {
                            return Err(IrCacheError::Integrity(format!(
                                "hydrated rust edge src rel_path mismatch for '{}': '{}'",
                                h.rel_path, e.src
                            )));
                        }
                    } else {
                        let valid_foreign_trait_impl =
                            e.provenance.kind == EdgeProvenanceKind::RustTraitImpl
                                && e.relation == RelationKind::Inherits
                                && e.confidence == e.provenance.kind.expected_confidence()
                                && src_key.rel_path != h.rel_path
                                && src_key.rel_path.ends_with(".rs")
                                && resolved.forward_file_deps.contains(&src_key.rel_path);
                        if !valid_foreign_trait_impl {
                            return Err(IrCacheError::Integrity(format!(
                                "hydrated rust edge ownership mismatch for '{}': '{}' -> '{}' ({:?}/{:?})",
                                h.rel_path, e.src, e.dst, e.relation, e.provenance.kind
                            )));
                        }
                    }
                    if dst_key.rel_path != h.rel_path
                        && e.provenance.kind == EdgeProvenanceKind::RustTraitImpl
                        && !resolved.forward_file_deps.contains(&dst_key.rel_path)
                    {
                        return Err(IrCacheError::Integrity(format!(
                            "hydrated rust RustTraitImpl missing dst dependency '{}' for '{}'",
                            dst_key.rel_path, h.rel_path
                        )));
                    }
                }
                for u in &resolved.unresolved_references {
                    if u.file != h.rel_path {
                        return Err(IrCacheError::Integrity(format!(
                            "hydrated rust unresolved ownership mismatch for '{}': '{}'",
                            h.rel_path, u.file
                        )));
                    }
                }
                parsed_by_file.insert(h.rel_path.clone(), parsed.clone());
                files.insert(
                    h.rel_path.clone(),
                    RustFileCacheEntry { parsed, resolved },
                );
            }
            let source_set: BTreeSet<String> = parsed_by_file.keys().cloned().collect();
            let topology = compute_rust_topology(&source_set, &parsed_by_file, &norm_manifests);
            let graph = assemble_rust_graph(&files);
            graph.validate_invariants()?;
            Ok(Self {
                files,
                manifests: norm_manifests,
                topology,
                graph,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::csr::{CURRENT_BUILDER_SEMANTICS_VER, JEVIDX_FORMAT_VERSION};
    use crate::IR_CODEC_VERSION;

    fn ref_compute_rust_body_fp(tree: Option<&Tree>, bytes: &[u8]) -> String {
        let mut h = Hasher::new();
        let Some(t) = tree else {
            hash_frame(&mut h, b"RAW", bytes);
            return hex::encode(&h.finalize().as_bytes()[..16]);
        };
        fn walk(n: Node<'_>, src: &[u8], h: &mut Hasher) {
            if matches!(n.kind(), "line_comment" | "block_comment") {
                return;
            }
            hash_frame(h, b"N", n.kind().as_bytes());
            if n.child_count() == 0 {
                hash_frame(h, b"T", &src[n.start_byte()..n.end_byte()]);
            } else {
                let mut c = n.walk();
                for ch in n.children(&mut c) {
                    walk(ch, src, h);
                }
            }
            hash_frame(h, b"E", b"");
        }
        walk(t.root_node(), bytes, &mut h);
        hex::encode(&h.finalize().as_bytes()[..16])
    }

    #[allow(clippy::too_many_arguments)]
    fn ref_collect_rust_calls_in_body(
        node: Node<'_>,
        src: &[u8],
        enclosing_key: &str,
        cfg: &CfgStatus,
        in_test_ctx: bool,
        local_types: &mut BTreeMap<String, (String, bool)>,
        calls: &mut Vec<RustCallSite>,
        has_macro_or_cfg_unknown: &mut bool,
        macro_parser: &mut Parser,
        macro_parse_counter: &mut u64,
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
                    let mut tc = node.walk();
                    let found = node.children(&mut tc).find(|c| c.kind() == "token_tree");
                    if let Some(tt) = found {
                        let raw = node_str(tt, src);
                        *macro_parse_counter += 1;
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
                ref_collect_rust_calls_in_body(
                    ch,
                    src,
                    enclosing_key,
                    cfg,
                    in_test_ctx,
                    local_types,
                    calls,
                    has_macro_or_cfg_unknown,
                    macro_parser,
                    macro_parse_counter,
                );
            }
        }
    }

    #[test]
    fn ws4_a1_body_fp_d_and_m4_calls_match_recursive_oracles() {
        assert_eq!(IR_CODEC_VERSION, 2);
        assert_eq!(CURRENT_BUILDER_SEMANTICS_VER, 9);
        assert_eq!(JEVIDX_FORMAT_VERSION, 2);

        let mut buf = Vec::with_capacity(BOUNDED_HASH_BUF_CAP);
        let raw_small = b"fn raw_small() {}";
        let raw_large = vec![b'r'; 24_576];
        for raw in [raw_small.as_slice(), raw_large.as_slice()] {
            assert_eq!(
                compute_rust_body_fp(None, raw, &mut buf),
                ref_compute_rust_body_fp(None, raw)
            );
            assert!(buf.capacity() <= BOUNDED_HASH_BUF_CAP);
        }

        let mut parser = crate::rust_lang::new_rust_parser().unwrap();
        let big = "k".repeat(24_576);
        let src = format!(
            "// top comment\n\
             pub fn outer(v: StrictVerifier) -> i32 {{\n\
                 /* nested /* comment */ */\n\
                 let s = \"// literal\";\n\
                 let big = r#\"{big}\"#;\n\
                 let _ = v.verify();\n\
                 fn inner() {{ helper(); }}\n\
                 struct S;\n\
                 impl S {{ fn m(&self) {{ nested_m(); }} }}\n\
                 println!(\"x {{}} {{}}\", foo(1), bar(2));\n\
                 custom_macro!(baz());\n\
                 helper_top(s.len(), big.len())\n\
             }}\n\
             pub fn broken() {{ let x = ; }}\n"
        );
        let bytes = src.as_bytes();
        let tree = parser.parse(bytes, None).unwrap();
        assert_eq!(
            compute_rust_body_fp(Some(&tree), bytes, &mut buf),
            ref_compute_rust_body_fp(Some(&tree), bytes)
        );
        assert!(buf.capacity() <= BOUNDED_HASH_BUF_CAP);

        let root = tree.root_node();
        let mut rc = root.walk();
        let fn_node = root
            .children(&mut rc)
            .find(|c| c.kind() == "function_item")
            .unwrap();
        let body = fn_node.child_by_field_name("body").unwrap();

        let mut mp_ref = crate::rust_lang::new_rust_parser().unwrap();
        let mut lt_ref = BTreeMap::new();
        let mut calls_ref = Vec::new();
        let mut mac_ref = false;
        let mut cnt_ref = 0u64;
        ref_collect_rust_calls_in_body(
            body,
            bytes,
            "src/lib.rs::outer#function",
            &CfgStatus::Unconditional,
            false,
            &mut lt_ref,
            &mut calls_ref,
            &mut mac_ref,
            &mut mp_ref,
            &mut cnt_ref,
        );

        let mut mp_opt = crate::rust_lang::new_rust_parser().unwrap();
        let mut lt_opt = BTreeMap::new();
        let mut calls_opt = Vec::new();
        let mut mac_opt = false;
        let mut cnt_opt = 0u64;
        let mut bcur = body.walk();
        collect_rust_calls_in_body_cursor(
            &mut bcur,
            bytes,
            "src/lib.rs::outer#function",
            &CfgStatus::Unconditional,
            false,
            &mut lt_opt,
            &mut calls_opt,
            &mut mac_opt,
            &mut mp_opt,
            &mut cnt_opt,
        );

        assert_eq!(calls_opt, calls_ref);
        assert_eq!(mac_opt, mac_ref);
        assert_eq!(cnt_opt, cnt_ref);
        assert!(calls_opt.len() >= 5);
    }

    #[test]
    fn ws4_a2_layer1_t36_exact_observations_and_idle_workers() {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();

        // 1) Empty map -> 0 active workers, 0 inits, 0 parse calls
        let empty = BTreeMap::new();
        let (m_empty, obs_empty) = extract_rust_files_with_obs(
            &empty,
            1,
            TestTaskSchedule::DescBytes,
            None,
            &|_, _| crate::rust_lang::new_rust_parser(),
        );
        assert!(m_empty.is_empty());
        assert_eq!(obs_empty.active_workers, 0);
        assert_eq!(obs_empty.parser_init_attempts, 0);
        assert_eq!(obs_empty.parser_init_successes, 0);
        assert_eq!(obs_empty.file_parse_calls, 0);
        assert_eq!(obs_empty.idle_worker_parser_inits, 0);

        // 2) Below-threshold sequential full build (2 files)
        let mut small = BTreeMap::new();
        small.insert("src/a.rs".to_string(), b"pub fn a() -> i32 { 1 }\n".to_vec());
        small.insert("src/b.rs".to_string(), b"pub fn b() -> i32 { 2 }\n".to_vec());
        let w_small = select_rust_extraction_workers_with_avail(small.len(), 48, 8);
        assert_eq!(w_small, 1);
        assert_eq!(select_rust_extraction_workers(small.len(), 48), 1);
        let (_, obs_small) = extract_rust_files_with_obs(
            &small,
            w_small,
            TestTaskSchedule::DescBytes,
            None,
            &|_, _| crate::rust_lang::new_rust_parser(),
        );
        assert_eq!(obs_small.selected_workers, 1);
        assert_eq!(obs_small.spawned_workers, 0);
        assert_eq!(obs_small.active_workers, 1);
        assert_eq!(obs_small.parser_init_attempts, 1);
        assert_eq!(obs_small.parser_init_successes, 1);
        assert_eq!(obs_small.file_parse_calls, 2);
        assert_eq!(obs_small.idle_worker_parser_inits, 0);

        // 3) Forced idle workers: 2 files across 4 spawned workers -> idle workers must do 0 parser inits
        let (_, obs_idle) = extract_rust_files_with_obs(
            &small,
            4,
            TestTaskSchedule::DescBytes,
            None,
            &|_, _| crate::rust_lang::new_rust_parser(),
        );
        assert_eq!(obs_idle.spawned_workers, 4);
        assert!(obs_idle.active_workers <= 2);
        assert_eq!(obs_idle.parser_init_attempts, obs_idle.active_workers as u64);
        assert_eq!(obs_idle.parser_init_successes, obs_idle.active_workers as u64);
        assert_eq!(obs_idle.idle_worker_parser_inits, 0);
        assert_eq!(obs_idle.file_parse_calls, 2);

        // 4) Core parallel full build (6 files, 71,841 B) with explicit worker budget 4
        //    (frozen historical corpus: exact counts must not drift with evolving crates/priornoesis-core)
        let mut core_srcs = BTreeMap::new();
        for ent in std::fs::read_dir(root.join("tests/golden_fixtures/sample_repos/rust_core_p2a6/src")).unwrap() {
            let p = ent.unwrap().path();
            if p.extension().is_some_and(|e| e == "rs") {
                let rel = format!("src/{}", p.file_name().unwrap().to_string_lossy());
                core_srcs.insert(rel, std::fs::read(&p).unwrap());
            }
        }
        assert_eq!(core_srcs.len(), 6);
        let (_, obs_core) = extract_rust_files_with_obs(
            &core_srcs,
            4,
            TestTaskSchedule::DescBytes,
            None,
            &|_, _| crate::rust_lang::new_rust_parser(),
        );
        assert_eq!(obs_core.selected_workers, 4);
        assert_eq!(obs_core.spawned_workers, 4);
        assert!((1..=4).contains(&obs_core.active_workers));
        assert_eq!(obs_core.parser_init_attempts, obs_core.active_workers as u64);
        assert_eq!(obs_core.parser_init_successes, obs_core.active_workers as u64);
        assert_eq!(obs_core.idle_worker_parser_inits, 0);
        assert_eq!(obs_core.file_parse_calls, 6);
        assert_eq!(obs_core.macro_parse_calls, 94);

        // 5) Sequential multi-file apply_changes (2 changed files) + no-op (0 changed files)
        let mut rb = RustGraphBuilder::build_full_from_map(&core_srcs).unwrap();
        let mut upd = BTreeMap::new();
        let mut s_bytes = core_srcs["src/session.rs"].clone();
        s_bytes.extend_from_slice(b"\npub fn ws4_a2_t36_inc1() -> i32 { 1 }\n");
        let mut p_bytes = core_srcs["src/paths.rs"].clone();
        p_bytes.extend_from_slice(b"\npub fn ws4_a2_t36_inc2() -> i32 { 2 }\n");
        upd.insert("src/session.rs".to_string(), s_bytes);
        upd.insert("src/paths.rs".to_string(), p_bytes);
        let rep = rb
            .apply_changes(&upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        assert_eq!(rep.reparsed_files.len(), 2);
        assert_eq!(rep.parser_init_count, 1);
        assert_eq!(rep.parse_call_count, 6);

        let rep_noop = rb
            .apply_changes(&BTreeMap::new(), &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        assert!(rep_noop.reparsed_files.is_empty());
        assert_eq!(rep_noop.parser_init_count, 0);
        assert_eq!(rep_noop.parse_call_count, 0);
    }

    #[test]
    fn ws4_a2_v03_schedule_and_task_order_determinism() {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let mut core_srcs = BTreeMap::new();
        for ent in std::fs::read_dir(root.join("crates/priornoesis-core/src")).unwrap() {
            let p = ent.unwrap().path();
            if p.extension().is_some_and(|e| e == "rs") {
                let rel = format!("src/{}", p.file_name().unwrap().to_string_lossy());
                core_srcs.insert(rel, std::fs::read(&p).unwrap());
            }
        }
        let mut manifests = BTreeMap::new();
        manifests.insert(
            "Cargo.toml".to_string(),
            std::fs::read(root.join("crates/priornoesis-core/Cargo.toml")).unwrap(),
        );
        let source_set: BTreeSet<String> = core_srcs.keys().cloned().collect();
        let eff_man = compute_effective_rust_manifest_fp(&manifests);

        let assemble = |parsed_by_file: BTreeMap<String, ParsedRustFile>| {
            let topology = compute_rust_topology(&source_set, &parsed_by_file, &manifests);
            let mut files = BTreeMap::new();
            for (rel, pf) in &parsed_by_file {
                let resolved = resolve_rust_file(
                    rel,
                    pf,
                    &parsed_by_file,
                    &source_set,
                    &topology,
                    &eff_man,
                );
                files.insert(rel.clone(), RustFileCacheEntry { parsed: pf.clone(), resolved });
            }
            let g = assemble_rust_graph(&files);
            g.validate_invariants().unwrap();
            g
        };

        let (p_seq, obs_seq) = extract_rust_files_with_obs(
            &core_srcs,
            1,
            TestTaskSchedule::DescBytes,
            None,
            &|_, _| crate::rust_lang::new_rust_parser(),
        );
        let g_seq = assemble(p_seq);

        for (w, sched) in [
            (4, TestTaskSchedule::DescBytes),
            (4, TestTaskSchedule::AscBytes),
            (3, TestTaskSchedule::Interleaved),
        ] {
            let (p_par, obs_par) = extract_rust_files_with_obs(
                &core_srcs,
                w,
                sched,
                None,
                &|_, _| crate::rust_lang::new_rust_parser(),
            );
            assert_eq!(obs_par.macro_parse_calls, obs_seq.macro_parse_calls);
            assert_eq!(obs_par.file_parse_calls, 6);
            let g_par = assemble(p_par);
            assert_eq!(g_par, g_seq, "schedule {sched:?} w={w} diverged from sequential GraphIr");
        }
    }

    struct BoundedRendezvous {
        state: std::sync::Mutex<(usize, bool)>,
        cv: std::sync::Condvar,
        target: usize,
        timeout: std::time::Duration,
    }

    struct RendezvousAbortGuard<'a>(&'a BoundedRendezvous);

    impl Drop for RendezvousAbortGuard<'_> {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    impl BoundedRendezvous {
        fn new(target: usize, timeout: std::time::Duration) -> Self {
            Self {
                state: std::sync::Mutex::new((0, false)),
                cv: std::sync::Condvar::new(),
                target,
                timeout,
            }
        }

        fn abort(&self) {
            if let Ok(mut g) = self.state.lock() {
                g.1 = true;
                self.cv.notify_all();
            }
        }

        fn arrive_and_wait(&self) -> bool {
            let mut g = match self.state.lock() {
                Ok(g) => g,
                Err(_) => return false,
            };
            g.0 += 1;
            if g.0 >= self.target {
                self.cv.notify_all();
                return !g.1;
            }
            let deadline = std::time::Instant::now() + self.timeout;
            while g.0 < self.target && !g.1 {
                let now = std::time::Instant::now();
                if now >= deadline {
                    g.1 = true;
                    self.cv.notify_all();
                    return false;
                }
                let rem = deadline - now;
                let (ng, res) = match self.cv.wait_timeout(g, rem) {
                    Ok(v) => v,
                    Err(_) => return false,
                };
                g = ng;
                if res.timed_out() && g.0 < self.target {
                    g.1 = true;
                    self.cv.notify_all();
                    return false;
                }
            }
            !g.1
        }
    }

    #[test]
    fn ws4_a2_c01_incremental_report_compatibility() {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let mut srcs = BTreeMap::new();
        srcs.insert(
            "src/session.rs".to_string(),
            std::fs::read(root.join("tests/golden_fixtures/sample_repos/rust_core_p2a6/src/session.rs")).unwrap(),
        );
        srcs.insert(
            "src/paths.rs".to_string(),
            std::fs::read(root.join("tests/golden_fixtures/sample_repos/rust_core_p2a6/src/paths.rs")).unwrap(),
        );

        let mut rb = RustGraphBuilder::build_full_from_map(&srcs).unwrap();

        // 1) Macro-bearing single-file incremental edit (paths.rs): parse_call_count includes file parse + macro parses.
        let mut p1_bytes = srcs["src/paths.rs"].clone();
        p1_bytes.extend_from_slice(b"\npub fn ws4_a2_c01_single() -> i32 { 1 }\n");
        let mut upd_macro = BTreeMap::new();
        upd_macro.insert("src/paths.rs".to_string(), p1_bytes);
        let rep_macro = rb
            .apply_changes(&upd_macro, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        assert_eq!(
            rep_macro.reparsed_files,
            BTreeSet::from(["src/paths.rs".to_string()])
        );
        assert_eq!(rep_macro.parser_init_count, 1);
        assert_eq!(rep_macro.parse_call_count, 5, "1 file parse + 4 macro parses");

        // 2) Multi-file incremental edit: single parser init reused across both files.
        let mut s2_bytes = srcs["src/session.rs"].clone();
        s2_bytes.extend_from_slice(b"\npub fn ws4_a2_c01_multi1() -> i32 { 2 }\n");
        let mut p_bytes = srcs["src/paths.rs"].clone();
        p_bytes.extend_from_slice(b"\npub fn ws4_a2_c01_multi2() -> i32 { 3 }\n");
        let mut upd_multi = BTreeMap::new();
        upd_multi.insert("src/session.rs".to_string(), s2_bytes);
        upd_multi.insert("src/paths.rs".to_string(), p_bytes);
        let rep_multi = rb
            .apply_changes(&upd_multi, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        assert_eq!(rep_multi.reparsed_files.len(), 2);
        assert_eq!(rep_multi.parser_init_count, 1);
        assert_eq!(rep_multi.parse_call_count, 6, "2 file parses + 4 macro parses");

        // 3) No-op incremental edit: 0 inits, 0 parse calls.
        let rep_noop = rb
            .apply_changes(&BTreeMap::new(), &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        assert!(rep_noop.reparsed_files.is_empty());
        assert_eq!(rep_noop.parser_init_count, 0);
        assert_eq!(rep_noop.parse_call_count, 0);

        // 4) Legacy adapter + init-failure/retry semantics: init count increments only on success.
        let mut p: Option<Parser> = None;
        let mut inits = 0u64;
        let mut calls = 0u64;
        let mut buf = Vec::with_capacity(BOUNDED_HASH_BUF_CAP);
        let pf = parse_rust_file(
            "src/paths.rs",
            &upd_macro["src/paths.rs"],
            &mut p,
            &mut inits,
            &mut calls,
            &mut buf,
        );
        assert_eq!(pf.extraction.parse_status, RustParseStatus::Ok);
        assert_eq!(inits, 1);
        assert_eq!(calls, rep_macro.parse_call_count);

        let mut p_retry: Option<Parser> = None;
        let mut ia = 0u64;
        let mut is = 0u64;
        let mut fc = 0u64;
        let mut mc = 0u64;
        let mut attempt = 0usize;
        let fail_first = parse_rust_file_with_ops(
            "src/paths.rs",
            &upd_multi["src/paths.rs"],
            &mut p_retry,
            &mut ia,
            &mut is,
            &mut fc,
            &mut mc,
            &mut buf,
            &mut |_| {
                attempt += 1;
                if attempt == 1 {
                    None
                } else {
                    crate::rust_lang::new_rust_parser()
                }
            },
        );
        assert_eq!(fail_first.extraction.parse_status, RustParseStatus::Failed);
        assert_eq!(ia, 1);
        assert_eq!(is, 0);
        assert_eq!(fc + mc, 0);

        let ok_retry = parse_rust_file_with_ops(
            "src/paths.rs",
            &upd_multi["src/paths.rs"],
            &mut p_retry,
            &mut ia,
            &mut is,
            &mut fc,
            &mut mc,
            &mut buf,
            &mut |_| {
                attempt += 1;
                if attempt == 1 {
                    None
                } else {
                    crate::rust_lang::new_rust_parser()
                }
            },
        );
        assert_eq!(ok_retry.extraction.parse_status, RustParseStatus::Ok);
        assert_eq!(ia, 2);
        assert_eq!(is, 1);
        assert!(fc == 1 && (fc + mc) >= 1);
    }

    #[test]
    fn ws4_a2_v04_mixed_failure_retry_parity_and_panic_join() {
        use std::sync::atomic::AtomicBool;
        use std::sync::{Arc, Mutex};

        let mut srcs = BTreeMap::new();
        for i in 0..12 {
            srcs.insert(
                format!("src/f{i:02}.rs"),
                format!("pub fn fn_{i}(x: i32) -> i32 {{ x + {i} }}\n").into_bytes(),
            );
        }

        // 1) Mixed worker success/failure with deterministic BoundedRendezvous scheduling
        let (parsed_seq, _) = extract_rust_files_with_obs(
            &srcs,
            1,
            TestTaskSchedule::DescBytes,
            None,
            &|_, _| crate::rust_lang::new_rust_parser(),
        );
        let mix_gate = Arc::new(BoundedRendezvous::new(3, std::time::Duration::from_secs(5)));
        let _mix_abort = RendezvousAbortGuard(&mix_gate);
        let mix_owners = Mutex::new(Vec::<(usize, String)>::new());
        let (parsed_mix, obs_mix) = extract_rust_files_with_obs(
            &srcs,
            3,
            TestTaskSchedule::DescBytes,
            None,
            &|wid, rel| {
                mix_owners.lock().unwrap().push((wid, rel.to_string()));
                assert!(
                    mix_gate.arrive_and_wait(),
                    "BoundedRendezvous timed out waiting for 3 workers"
                );
                if wid == 1 {
                    None
                } else {
                    crate::rust_lang::new_rust_parser()
                }
            },
        );
        assert_eq!(parsed_mix.len(), 12);
        let keys: BTreeSet<String> = parsed_mix.keys().cloned().collect();
        let expected_keys: BTreeSet<String> = (0..12).map(|i| format!("src/f{i:02}.rs")).collect();
        assert_eq!(keys, expected_keys);
        let mix_owner_log = mix_owners.into_inner().unwrap();
        let w1_files: BTreeSet<String> = mix_owner_log
            .iter()
            .filter(|(w, _)| *w == 1)
            .map(|(_, r)| r.clone())
            .collect();
        let ok_workers: BTreeSet<usize> = mix_owner_log
            .iter()
            .filter(|(w, _)| *w != 1)
            .map(|(w, _)| *w)
            .collect();
        assert!(!w1_files.is_empty(), "worker 1 must claim at least 1 task");
        assert_eq!(ok_workers.len(), 2, "workers 0 and 2 must both succeed");
        let failed_files: usize = parsed_mix
            .values()
            .filter(|pf| pf.extraction.parse_status == RustParseStatus::Failed)
            .count();
        assert_eq!(failed_files, w1_files.len());
        assert_eq!(obs_mix.file_parse_calls + failed_files as u64, 12);
        assert_eq!(obs_mix.parser_init_attempts, 2 + w1_files.len() as u64);
        assert_eq!(obs_mix.parser_init_successes, 2);
        assert_eq!(obs_mix.macro_parse_calls, 0);
        for (rel, pf) in &parsed_mix {
            if w1_files.contains(rel) {
                assert_eq!(pf.extraction.parse_status, RustParseStatus::Failed);
                assert_eq!(pf.extraction.parse_error_count, 1);
                assert!(pf.extraction.symbols.is_empty());
            } else {
                let seq_pf = &parsed_seq[rel];
                assert_eq!(pf.extraction, seq_pf.extraction);
                assert_eq!(pf.body_fp, seq_pf.body_fp);
                assert_eq!(pf.file_resolution_fp, seq_pf.file_resolution_fp);
            }
        }

        // 2) Parser-init retry parity with two-stage deterministic BoundedRendezvous scheduling
        let retry_gate1 = Arc::new(BoundedRendezvous::new(2, std::time::Duration::from_secs(5)));
        let retry_gate2 = Arc::new(BoundedRendezvous::new(2, std::time::Duration::from_secs(5)));
        let _retry_abort1 = RendezvousAbortGuard(&retry_gate1);
        let _retry_abort2 = RendezvousAbortGuard(&retry_gate2);
        let w0_attempts = AtomicUsize::new(0);
        let w1_first = AtomicBool::new(true);
        let retry_owners = Mutex::new(Vec::<(usize, String, bool)>::new());
        let (parsed_retry, obs_retry) = extract_rust_files_with_obs(
            &srcs,
            2,
            TestTaskSchedule::DescBytes,
            None,
            &|wid, rel| {
                let ok = if wid == 0 {
                    let att = w0_attempts.fetch_add(1, Ordering::SeqCst);
                    if att == 0 {
                        assert!(
                            retry_gate1.arrive_and_wait(),
                            "BoundedRendezvous gate1 timed out for worker 0"
                        );
                        false
                    } else if att == 1 {
                        assert!(
                            retry_gate2.arrive_and_wait(),
                            "BoundedRendezvous gate2 timed out for worker 0"
                        );
                        true
                    } else {
                        true
                    }
                } else {
                    if w1_first.swap(false, Ordering::SeqCst) {
                        assert!(
                            retry_gate1.arrive_and_wait(),
                            "BoundedRendezvous gate1 timed out for worker 1"
                        );
                        assert!(
                            retry_gate2.arrive_and_wait(),
                            "BoundedRendezvous gate2 timed out for worker 1"
                        );
                    }
                    true
                };
                retry_owners
                    .lock()
                    .unwrap()
                    .push((wid, rel.to_string(), ok));
                if ok {
                    crate::rust_lang::new_rust_parser()
                } else {
                    None
                }
            },
        );
        assert_eq!(parsed_retry.len(), 12);
        let retry_owner_log = retry_owners.into_inner().unwrap();
        assert!(retry_owner_log.iter().any(|(w, _, ok)| *w == 0 && !ok));
        assert!(retry_owner_log.iter().any(|(w, _, ok)| *w == 0 && *ok));
        assert!(retry_owner_log.iter().any(|(w, _, ok)| *w == 1 && *ok));
        let failed_rel: Vec<String> = retry_owner_log
            .iter()
            .filter(|(_, _, ok)| !ok)
            .map(|(_, r, _)| r.clone())
            .collect();
        assert_eq!(failed_rel.len(), 1, "exactly first file on worker 0 should fail");
        let failed_cnt = parsed_retry
            .values()
            .filter(|pf| pf.extraction.parse_status == RustParseStatus::Failed)
            .count();
        assert_eq!(failed_cnt, 1);
        assert_eq!(
            parsed_retry[&failed_rel[0]].extraction.parse_status,
            RustParseStatus::Failed
        );
        for (rel, pf) in &parsed_retry {
            if rel != &failed_rel[0] {
                let seq_pf = &parsed_seq[rel];
                assert_eq!(pf.extraction, seq_pf.extraction);
                assert_eq!(pf.body_fp, seq_pf.body_fp);
                assert_eq!(pf.file_resolution_fp, seq_pf.file_resolution_fp);
            }
        }
        assert_eq!(obs_retry.parser_init_attempts, 3);
        assert_eq!(obs_retry.parser_init_successes, 2);
        assert_eq!(obs_retry.file_parse_calls, 11);
        assert_eq!(obs_retry.macro_parse_calls, 0);

        // 3) Infrastructure panic inside scoped worker joins all sibling workers & yields zero partial graph
        let entered = Arc::new(AtomicBool::new(false));
        let spawned = Arc::new(AtomicUsize::new(0));
        let siblings = Arc::new(AtomicUsize::new(0));
        let spec = ScopedParallelPanicSpec {
            panic_worker_id: 0,
            worker_override: Some(3),
            entered_parallel: entered.clone(),
            spawned_workers: spawned.clone(),
            completed_sibling_workers: siblings.clone(),
        };
        let mut built: Option<BTreeMap<String, ParsedRustFile>> = None;
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let (m, _) = extract_rust_files_with_obs(
                &srcs,
                3,
                TestTaskSchedule::DescBytes,
                Some(spec),
                &|_, _| crate::rust_lang::new_rust_parser(),
            );
            built = Some(m);
        }));
        assert!(res.is_err());
        assert!(built.is_none());
        assert!(entered.load(Ordering::SeqCst));
        assert_eq!(spawned.load(Ordering::SeqCst), 3);
        assert_eq!(siblings.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn ws4_d2_v03_complete_6file_observed_active_workers_and_equivalence() {
        use std::fmt::Write as _;

        let mut srcs = BTreeMap::new();
        let mut lib_src = String::from(
            "pub mod f1;\npub mod f2;\npub mod f3;\npub mod f4;\npub mod f5;\n\
             pub fn root_entry(x: i32) -> i32 {\n    let base = x + 1;\n    base + f1::helper_1(x)\n}\n",
        );
        for i in 0..140 {
            let _ = writeln!(lib_src, "pub fn pad_lib_{i}(x: i32) -> i32 {{ x + {i} }}");
        }
        srcs.insert("src/lib.rs".to_string(), lib_src.into_bytes());
        for m in 1..=5 {
            let mut mod_src = format!(
                "pub fn helper_{m}(x: i32) -> i32 {{\n    let v = x + {m};\n    v * 2\n}}\n"
            );
            for i in 0..140 {
                let _ = writeln!(mod_src, "pub fn pad_m{m}_{i}(x: i32) -> i32 {{ x + {i} }}");
            }
            srcs.insert(format!("src/f{m}.rs"), mod_src.into_bytes());
        }
        let total_bytes: usize = srcs.values().map(Vec::len).sum();
        assert_eq!(srcs.len(), 6);
        assert!(total_bytes >= 36 * 1024);

        // Distinguish policy eligibility, selected workers, spawned workers, and actually active workers.
        let selected_w = select_rust_extraction_workers_with_avail(srcs.len(), total_bytes, 4);
        assert_eq!(selected_w, 4);

        let rendezvous = std::sync::Arc::new(BoundedRendezvous::new(
            2,
            std::time::Duration::from_secs(5),
        ));
        let _abort_guard = RendezvousAbortGuard(&rendezvous);
        let rv = rendezvous.clone();
        let (parsed_par, obs_par) = extract_rust_files_with_obs(
            &srcs,
            selected_w,
            TestTaskSchedule::DescBytes,
            None,
            &|_wid, _reused| {
                assert!(rv.arrive_and_wait(), "expected >= 2 active workers to rendezvous");
                crate::rust_lang::new_rust_parser()
            },
        );
        assert_eq!(obs_par.selected_workers, 4);
        assert_eq!(obs_par.spawned_workers, 4);
        assert!(obs_par.active_workers >= 2, "expected >= 2 active workers, got {}", obs_par.active_workers);
        assert_eq!(obs_par.file_parse_calls, 6);
        assert_eq!(obs_par.idle_worker_parser_inits, 0);

        let (parsed_seq, obs_seq) = extract_rust_files_with_obs(
            &srcs,
            1,
            TestTaskSchedule::DescBytes,
            None,
            &|_, _| crate::rust_lang::new_rust_parser(),
        );
        assert_eq!(obs_seq.selected_workers, 1);
        assert_eq!(obs_seq.spawned_workers, 0);
        assert_eq!(obs_seq.active_workers, 1);

        let mut manifests = BTreeMap::new();
        manifests.insert(
            "Cargo.toml".to_string(),
            b"[package]\nname = \"exact_ws4_d2_v03\"\nversion = \"0.1.0\"\nedition = \"2021\"\n".to_vec(),
        );
        let source_set: BTreeSet<String> = srcs.keys().cloned().collect();
        let eff_man = compute_effective_rust_manifest_fp(&manifests);
        let assemble = |parsed_by_file: BTreeMap<String, ParsedRustFile>| {
            let topology = compute_rust_topology(&source_set, &parsed_by_file, &manifests);
            let mut files = BTreeMap::new();
            for (rel, pf) in &parsed_by_file {
                let resolved = resolve_rust_file(
                    rel,
                    pf,
                    &parsed_by_file,
                    &source_set,
                    &topology,
                    &eff_man,
                );
                files.insert(rel.clone(), RustFileCacheEntry { parsed: pf.clone(), resolved });
            }
            let g = assemble_rust_graph(&files);
            g.validate_invariants().unwrap();
            for summary in g.files.values() {
                assert_eq!(summary.resolution_completeness, IrResolutionCompleteness::Complete);
            }
            g
        };
        assert_eq!(assemble(parsed_par), assemble(parsed_seq));
    }

    #[test]
    fn d2_r01_rust_trait_impl_hydration_edge_ownership_matrix() {
        use crate::ir_cache::HydratedPartitionFile;

        let mut srcs = BTreeMap::new();
        srcs.insert("src/lib.rs".to_string(), b"pub mod a;\npub mod b;\n".to_vec());
        srcs.insert("src/a.rs".to_string(), b"pub struct Foo;\n".to_vec());
        srcs.insert(
            "src/b.rs".to_string(),
            b"use crate::a::Foo;\npub trait LocalTrait {}\nimpl LocalTrait for Foo {}\n".to_vec(),
        );

        let rb = RustGraphBuilder::build_full_from_map(&srcs).unwrap();
        let entries = rb.export_cache_entries().unwrap();
        let hydrated: Vec<HydratedPartitionFile> = entries
            .into_iter()
            .map(|e| HydratedPartitionFile {
                rel_path: e.rel_path,
                partition: e.partition.to_string(),
                content_blake3: e.content_blake3,
                body_fp: e.body_fp,
                file_resolution_fp: e.file_resolution_fp,
                resolution_fp: e.resolution_fp,
                resolution_completeness: e.resolution_completeness.to_string(),
                parse_status: e.parse_status,
                parse_error_count: e.parse_error_count,
                has_wildcard_import: e.has_wildcard_import,
                parsed_payload: e.parsed_payload,
                resolved_payload: e.resolved_payload,
                expected_file_deps: e.forward_file_deps,
                expected_waiter_keys: e.unresolved_waiter_keys,
            })
            .collect();

        // 1. Valid cross-file foreign-src RustTraitImpl hydration succeeds and equals cold GraphIr.
        let refs_ok: Vec<&HydratedPartitionFile> = hydrated.iter().collect();
        let mut acc = 0usize;
        let hyd_ok = RustGraphBuilder::from_hydrated_entries(
            &refs_ok,
            BTreeMap::new(),
            usize::MAX,
            usize::MAX,
            &mut acc,
        )
        .unwrap();
        assert_eq!(hyd_ok.graph(), rb.graph());
        assert!(hyd_ok.graph().edges.iter().any(|e| {
            e.src == "src/a.rs::Foo#struct"
                && e.provenance.site_file == "src/b.rs"
                && e.provenance.kind == EdgeProvenanceKind::RustTraitImpl
        }));

        let decode_b = |rows: &[HydratedPartitionFile]| -> ResolvedRustFile {
            let b_row = rows.iter().find(|r| r.rel_path == "src/b.rs").unwrap();
            let mut dacc = 0usize;
            cache_codec::decode_resolved(&b_row.resolved_payload, usize::MAX, usize::MAX, &mut dacc)
                .unwrap()
        };
        let reencode_b = |rows: &mut Vec<HydratedPartitionFile>, res_b: &ResolvedRustFile| {
            let b_row = rows.iter_mut().find(|r| r.rel_path == "src/b.rs").unwrap();
            b_row.resolved_payload = cache_codec::encode_resolved(res_b).unwrap();
            b_row.expected_file_deps = res_b.forward_file_deps.clone();
        };

        // Tamper 1: Foreign-source edge with non-RustTraitImpl provenance must fail with Integrity.
        {
            let mut tam = hydrated.clone();
            let mut res_b = decode_b(&tam);
            let mut new_edges = BTreeSet::new();
            for mut e in std::mem::take(&mut res_b.edges) {
                if e.src == "src/a.rs::Foo#struct" {
                    e.provenance.kind = EdgeProvenanceKind::RustPathCall;
                    e.confidence = e.provenance.kind.expected_confidence();
                }
                new_edges.insert(e);
            }
            res_b.edges = new_edges;
            reencode_b(&mut tam, &res_b);
            let refs: Vec<&HydratedPartitionFile> = tam.iter().collect();
            let mut tacc = 0usize;
            assert!(matches!(
                RustGraphBuilder::from_hydrated_entries(&refs, BTreeMap::new(), usize::MAX, usize::MAX, &mut tacc),
                Err(crate::ir_cache::IrCacheError::Integrity(_))
            ));
        }

        // Tamper 2: Wrong relation on foreign-src RustTraitImpl edge must fail with Integrity.
        {
            let mut tam = hydrated.clone();
            let mut res_b = decode_b(&tam);
            let mut new_edges = BTreeSet::new();
            for mut e in std::mem::take(&mut res_b.edges) {
                if e.src == "src/a.rs::Foo#struct" {
                    e.relation = RelationKind::Calls;
                }
                new_edges.insert(e);
            }
            res_b.edges = new_edges;
            reencode_b(&mut tam, &res_b);
            let refs: Vec<&HydratedPartitionFile> = tam.iter().collect();
            let mut tacc = 0usize;
            assert!(matches!(
                RustGraphBuilder::from_hydrated_entries(&refs, BTreeMap::new(), usize::MAX, usize::MAX, &mut tacc),
                Err(crate::ir_cache::IrCacheError::Integrity(_))
            ));
        }

        // Tamper 3: Incorrect provenance.site_file ("src/a.rs" inside src/b.rs) must fail with Integrity.
        {
            let mut tam = hydrated.clone();
            let mut res_b = decode_b(&tam);
            let mut new_edges = BTreeSet::new();
            for mut e in std::mem::take(&mut res_b.edges) {
                if e.src == "src/a.rs::Foo#struct" {
                    e.provenance.site_file = "src/a.rs".to_string();
                }
                new_edges.insert(e);
            }
            res_b.edges = new_edges;
            reencode_b(&mut tam, &res_b);
            let refs: Vec<&HydratedPartitionFile> = tam.iter().collect();
            let mut tacc = 0usize;
            assert!(matches!(
                RustGraphBuilder::from_hydrated_entries(&refs, BTreeMap::new(), usize::MAX, usize::MAX, &mut tacc),
                Err(crate::ir_cache::IrCacheError::Integrity(_))
            ));
        }

        // Tamper 4: Missing required foreign-source dependency in forward_file_deps must fail with Integrity.
        {
            let mut tam = hydrated.clone();
            let mut res_b = decode_b(&tam);
            res_b.forward_file_deps.remove("src/a.rs");
            reencode_b(&mut tam, &res_b);
            let refs: Vec<&HydratedPartitionFile> = tam.iter().collect();
            let mut tacc = 0usize;
            assert!(matches!(
                RustGraphBuilder::from_hydrated_entries(&refs, BTreeMap::new(), usize::MAX, usize::MAX, &mut tacc),
                Err(crate::ir_cache::IrCacheError::Integrity(_))
            ));
        }
    }
}
