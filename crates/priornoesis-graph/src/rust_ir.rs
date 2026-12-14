use crate::compact_ir::PartitionEdge;
use crate::export_index::SummaryLookup;
use crate::partition_driver::{CompactResolverRows, ResolverKeys, ResolverOutputAdmission, ResolverRows};
use crate::resource::{
    allocate_admitted_vec, AdmissionGuard, BudgetedVec, CapacityClass, ResourceBudgetError, ResourceGovernor,
};
use crate::ast_v2::{BoundedBufHasher, BOUNDED_HASH_BUF_CAP};
#[cfg(any(test, feature = "compact-test-support"))]
use crate::ir::GraphIr;
use crate::ir::{
    framed_blake3_128_pair, hash_frame, union_dependency_index, verify_p1_ir_01_postcondition,
    EdgeProvenanceKind, FileInvalidationRecord, FileIrSummary, IncrementalUpdateReport,
    InvalidationReason, IrInvariantError, IrResolutionCompleteness,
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
use std::sync::Arc;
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

#[derive(Default)]
struct DepSpec<'a> {
    raw_target_pkg: Option<&'a str>,
    path: Option<&'a str>,
    workspace: bool,
    unsupported: bool,
}

enum CargoParseRows<T> {
    Ordinary(Vec<T>),
    Governed(BudgetedVec<T>),
}

impl<T> Default for CargoParseRows<T> {
    fn default() -> Self {
        Self::Ordinary(Vec::new())
    }
}

impl<T> CargoParseRows<T> {
    fn new(scratch: &Option<CargoManifestScratch>, resource: &'static str) -> Result<Self, ResourceBudgetError> {
        if let Some(owner) = scratch {
            Ok(Self::Governed(owner.governor.budgeted_vec(
                CapacityClass::TransientWorking, "compact-builder", resource,
            )?))
        } else {
            Ok(Self::default())
        }
    }

    fn as_slice(&self) -> &[T] {
        match self {
            Self::Ordinary(rows) => rows,
            Self::Governed(rows) => rows.as_slice(),
        }
    }

    fn as_mut_slice(&mut self) -> &mut [T] {
        match self {
            Self::Ordinary(rows) => rows,
            Self::Governed(rows) => rows.as_mut_slice(),
        }
    }

    fn insert(&mut self, index: usize, row: T) -> Result<(), ResourceBudgetError> {
        match self {
            Self::Ordinary(rows) => {
                rows.insert(index, row);
                Ok(())
            }
            Self::Governed(rows) => rows.try_insert(index, row),
        }
    }
}

type CargoParsedDeps<'a> = CargoParseRows<(&'a str, DepSpec<'a>)>;

impl<'a> CargoParsedDeps<'a> {
    fn position(&self, key: &str) -> Result<usize, usize> {
        self.as_slice().binary_search_by_key(&key, |(raw, _)| *raw)
    }

    fn get(&self, key: &str) -> Option<&DepSpec<'a>> {
        self.position(key).ok().map(|index| &self.as_slice()[index].1)
    }

    fn keys(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.as_slice().iter().map(|(key, _)| *key)
    }
}

#[derive(Default)]
struct ParsedCargoToml<'a> {
    raw_pkg_name: Option<&'a str>,
    has_workspace_section: bool,
    lib_path: Option<&'a str>,
    bin_paths: Vec<&'a str>,
    test_paths: Vec<&'a str>,
    build_script: Option<&'a str>,
    workspace_members: Vec<String>,
    workspace_deps: CargoParsedDeps<'a>,
    normal_deps: CargoParsedDeps<'a>,
    dev_deps: CargoParsedDeps<'a>,
    build_deps: CargoParsedDeps<'a>,
    cfg_unknown_deps: CargoParseRows<&'a str>,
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

fn quoted_toml(s: &str) -> Option<&str> {
    let text = s.trim();
    text.strip_prefix('"').and_then(|inner| inner.strip_suffix('"'))
        .or_else(|| text.strip_prefix('\'').and_then(|inner| inner.strip_suffix('\'')))
}

fn unquote_toml(s: &str) -> Option<String> {
    quoted_toml(s).map(str::to_owned)
}

struct CargoManifestScratch {
    governor: ResourceGovernor,
    retained: AdmissionGuard,
}

impl CargoManifestScratch {
    fn admit(governor: &ResourceGovernor) -> Result<Self, ResourceBudgetError> {
        let mut governor = governor.clone();
        let retained = crate::partition_driver::admit_working_set(&mut governor, "cargo-parsed-manifests", &[])?;
        Ok(Self { governor, retained })
    }

    fn rows<T>(&mut self, count: usize, resource: &'static str) -> Result<Vec<T>, ResourceBudgetError> {
        let bytes = crate::partition_driver::mul_work(count, std::mem::size_of::<T>(), resource)?;
        let permit = self.governor.try_admit_guard(
            CapacityClass::TransientWorking, "compact-builder", resource, bytes as u64,
        )?;
        let rows = allocate_admitted_vec(count, "compact-builder", resource)?;
        self.retained.absorb(permit);
        Ok(rows)
    }
}

fn cargo_rows<T>(
    scratch: &mut Option<CargoManifestScratch>, count: usize, resource: &'static str,
) -> Result<Vec<T>, ResourceBudgetError> {
    if let Some(scratch) = scratch {
        return scratch.rows(count, resource);
    }
    Ok(Vec::with_capacity(count))
}

fn parse_toml_string_array(
    s: &str, scratch: &mut Option<CargoManifestScratch>,
) -> Result<Vec<String>, ResourceBudgetError> {
    let inner = s.trim().trim_start_matches('[').trim_end_matches(']');
    let items = inner.split(',').filter_map(quoted_toml);
    let mut out = cargo_rows(scratch, items.clone().count(), "cargo-array-rows")?;
    for value in items {
        if let Some(scratch) = scratch {
            let mut text = scratch.rows(value.len(), "cargo-array-text")?;
            text.extend_from_slice(value.as_bytes());
            out.push(String::from_utf8(text).expect("copied UTF-8 Cargo array entry"));
        } else {
            out.push(value.to_owned());
        }
    }
    Ok(out)
}

fn unquote_or_trim_toml_key(k: &str) -> &str {
    quoted_toml(k).unwrap_or_else(|| k.trim())
}

fn parse_dep_spec(val: &str) -> DepSpec<'_> {
    let t = val.trim();
    if let Some(inner) = t.strip_prefix('{').and_then(|x| x.strip_suffix('}')) {
        let mut spec = DepSpec::default();
        for kv in inner.split(',') {
            let Some((k, v)) = kv.split_once('=') else {
                continue;
            };
            match k.trim() {
                "path" => spec.path = quoted_toml(v),
                "package" => spec.raw_target_pkg = quoted_toml(v),
                "workspace" => spec.workspace = v.trim() == "true",
                _ => {}
            }
        }
        if spec.workspace && spec.path.is_some() {
            spec.unsupported = true;
        }
        spec
    } else if quoted_toml(t).is_some() {
        DepSpec::default() // registry version string, no local path
    } else {
        DepSpec {
            unsupported: true,
            ..Default::default()
        }
    }
}

fn parse_static_cargo_toml<'a>(
    raw: &'a str, scratch: &mut Option<CargoManifestScratch>,
) -> Result<ParsedCargoToml<'a>, ResourceBudgetError> {
    let path_sites = if scratch.is_some() {
        raw.lines().map(strip_toml_comment).filter_map(|line| line.split_once('='))
            .filter(|(key, value)| key.trim() == "path" && quoted_toml(value).is_some()).count()
    } else {
        0
    };
    let mut out = ParsedCargoToml {
        bin_paths: cargo_rows(scratch, path_sites, "cargo-bin-path-rows")?,
        test_paths: cargo_rows(scratch, path_sites, "cargo-test-path-rows")?,
        workspace_deps: CargoParseRows::new(scratch, "rust-cargo-parsed-workspace-dependencies")?,
        normal_deps: CargoParseRows::new(scratch, "rust-cargo-parsed-normal-dependencies")?,
        dev_deps: CargoParseRows::new(scratch, "rust-cargo-parsed-dev-dependencies")?,
        build_deps: CargoParseRows::new(scratch, "rust-cargo-parsed-build-dependencies")?,
        cfg_unknown_deps: CargoParseRows::new(scratch, "rust-cargo-parsed-conditional-dependencies")?,
        ..Default::default()
    };
    let mut section = "";
    let mut array_section = false;
    let mut pending_key: Option<&str> = None;
    let mut pending_arr = String::new();

    let mut lines = raw.lines();
    while let Some(raw_line) = lines.next() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(pk) = pending_key.take() {
            pending_arr.push(' ');
            pending_arr.push_str(line);
            if line.contains(']') {
                let items = parse_toml_string_array(&pending_arr, scratch)?;
                if !array_section && section == "workspace" && pk == "members" {
                    out.workspace_members = items;
                }
                pending_arr.clear();
            } else {
                pending_key = Some(pk);
            }
            continue;
        }
        if line.starts_with("[[") && line.ends_with("]]") {
            section = line[2..line.len() - 2].trim();
            array_section = true;
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim();
            array_section = false;
            if matches!(section, "workspace" | "workspace.dependencies") {
                out.has_workspace_section = true;
            }
            continue;
        }
        let Some((k_raw, v_raw)) = line.split_once('=') else {
            const RESOURCE: &str = "rust-cargo-parser-diagnostic";
            let prefix = "unrecognized Cargo.toml line: ";
            let width = crate::partition_driver::add_work(prefix.len(), line.len(), RESOURCE)?;
            let mut bytes = cargo_rows(scratch, width, RESOURCE)?;
            bytes.extend_from_slice(prefix.as_bytes());
            bytes.extend_from_slice(line.as_bytes());
            out.unsupported_syntax = Some(String::from_utf8(bytes).expect("copied UTF-8 Cargo diagnostic"));
            continue;
        };
        let k = k_raw.trim();
        let v = v_raw.trim();

        if v.starts_with('[') && !v.contains(']') {
            pending_key = Some(k);
            if scratch.is_some() {
                const RESOURCE: &str = "cargo-multiline-array";
                let mut width = v.len();
                for continuation in lines.clone().map(strip_toml_comment).map(str::trim).filter(|line| !line.is_empty()) {
                    width = crate::partition_driver::add_work(width, 1, RESOURCE)?;
                    width = crate::partition_driver::add_work(width, continuation.len(), RESOURCE)?;
                    if continuation.contains(']') {
                        break;
                    }
                }
                let mut text = cargo_rows(scratch, width, RESOURCE)?;
                text.extend_from_slice(v.as_bytes());
                pending_arr = String::from_utf8(text).expect("copied UTF-8 Cargo array");
            } else {
                pending_arr = v.to_string();
            }
            continue;
        }

        match (array_section, section) {
            (false, "package") => {
                if k == "name" {
                    out.raw_pkg_name = quoted_toml(v);
                } else if k == "build" {
                    out.build_script = quoted_toml(v);
                }
            }
            (false, "lib") => {
                if k == "path" {
                    out.lib_path = quoted_toml(v);
                }
            }
            (true, "bin") | (false, "arr:bin") => {
                if k == "path" {
                    if let Some(p) = quoted_toml(v) {
                        out.bin_paths.push(p);
                    }
                }
            }
            (true, "test") | (false, "arr:test") => {
                if k == "path" {
                    if let Some(p) = quoted_toml(v) {
                        out.test_paths.push(p);
                    }
                }
            }
            (false, "workspace") => {
                if k == "members" {
                    out.workspace_members = parse_toml_string_array(v, scratch)?;
                }
            }
            (false, "workspace.dependencies" | "dependencies" | "dev-dependencies" | "build-dependencies") => {
                let target = match section {
                    "workspace.dependencies" => &mut out.workspace_deps,
                    "dependencies" => &mut out.normal_deps,
                    "dev-dependencies" => &mut out.dev_deps,
                    "build-dependencies" => &mut out.build_deps,
                    _ => unreachable!(),
                };
                if let Some((dep_alias, sub_key)) = k.split_once('.') {
                    let raw_key = unquote_or_trim_toml_key(dep_alias);
                    let position = match target.position(raw_key) {
                        Ok(index) => index,
                        Err(index) => {
                            target.insert(index, (raw_key, DepSpec::default()))?;
                            index
                        }
                    };
                    let entry = &mut target.as_mut_slice()[position].1;
                    match sub_key.trim() {
                        "path" => entry.path = quoted_toml(v),
                        "package" => entry.raw_target_pkg = quoted_toml(v),
                        "workspace" => entry.workspace = v == "true",
                        _ => {}
                    }
                    if entry.workspace && entry.path.is_some() {
                        entry.unsupported = true;
                    }
                } else {
                    let raw_key = unquote_or_trim_toml_key(k);
                    match target.position(raw_key) {
                        Ok(index) => target.as_mut_slice()[index].1.unsupported = true,
                        Err(index) => target.insert(index, (raw_key, parse_dep_spec(v)))?,
                    }
                }
            }
            (false, other) if other.starts_with("target.") => {
                let dep_alias = k.split('.').next().unwrap_or(k).trim();
                if let Err(index) = out.cfg_unknown_deps.as_slice()
                    .binary_search_by(|existing| cargo_alias_cmp(existing, dep_alias))
                {
                    out.cfg_unknown_deps.insert(index, dep_alias)?;
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

fn parent_rel_dir(rel_path: &str) -> String {
    match rel_path.rsplit_once('/') {
        Some((d, _)) => d.to_string(),
        None => String::new(),
    }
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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct CargoDependencies(Vec<(String, DepResolution)>);

impl CargoDependencies {
    fn get(&self, alias: &str) -> Option<&DepResolution> {
        self.0.binary_search_by(|(key, _)| key.as_str().cmp(alias))
            .ok().map(|index| &self.0[index].1)
    }
}

fn cargo_alias_cmp(left: &str, right: &str) -> std::cmp::Ordering {
    let normalize = |value| if value == b'-' { b'_' } else { value };
    left.bytes().map(normalize).cmp(right.bytes().map(normalize))
}

fn copy_cargo_alias(
    raw: &str, owner: &mut RustScratchBuffers, resource: &'static str,
) -> Result<String, ResourceBudgetError> {
    let mut bytes = owner.rows(raw.len(), resource)?;
    bytes.extend(raw.bytes().map(|byte| if byte == b'-' { b'_' } else { byte }));
    Ok(String::from_utf8(bytes).expect("normalizing ASCII hyphens preserves UTF-8"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CratePkg {
    crate_name: String,
    lib_root: Option<String>,
    bin_roots: Vec<String>,
    test_roots: Vec<String>,
    build_root: Option<String>,
    normal_deps: CargoDependencies,
    test_deps: CargoDependencies,
    build_deps: CargoDependencies,
    cfg_unknown_deps: Vec<String>,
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
    enclosing_key: Arc<str>,
    expr_kind: RustCallKind,
    cfg: CfgStatus,
    in_test_ctx: bool,
    line: u32,
    local_types: BTreeMap<Arc<str>, (Arc<str>, bool)>, // var -> (TypeName, is_dyn_or_bound)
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
    enclosing_key: &Arc<str>,
    cfg: &CfgStatus,
    in_test_ctx: bool,
    local_types: &mut BTreeMap<Arc<str>, (Arc<str>, bool)>,
    calls: &mut Vec<RustCallSite>,
    has_macro_or_cfg_unknown: &mut bool,
    macro_parser: &mut Parser,
    macro_parse_counter: &mut u64,
    project_receiver: bool,
) {
    let node = cursor.node();
    let line = node.start_position().row as u32 + 1;
    match node.kind() {
        "let_declaration" => {
            if let Some(pat) = node.child_by_field_name("pattern") {
                let var: Arc<str> = Arc::from(node_str(pat, src).trim());
                if let Some(ty) = node.child_by_field_name("type") {
                    if let Some((tname, is_dyn)) = strip_ty_base(node_str(ty, src)) {
                        local_types.insert(var, (Arc::from(tname), is_dyn));
                    }
                } else if let Some(val) = node.child_by_field_name("value") {
                    if val.kind() == "identifier" {
                        // `let v = StrictVerifier;`
                        local_types.insert(var, (Arc::from(node_str(val, src).trim()), false));
                    } else if val.kind() == "struct_expression" {
                        if let Some(sn) = val.child_by_field_name("name") {
                            if let Some((tname, _)) = strip_ty_base(node_str(sn, src)) {
                                local_types.insert(var, (Arc::from(tname), false));
                            }
                        }
                    } else if val.kind() == "call_expression" {
                        if let Some(func) = val.child_by_field_name("function") {
                            let ft = node_str(func, src).trim();
                            if let Some((ty_part, _)) = ft.rsplit_once("::") {
                                if let Some((tname, _)) = strip_ty_base(ty_part) {
                                    local_types.insert(var, (Arc::from(tname), false));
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
                        let receiver = node_str(val, src).trim();
                        let receiver_types = if project_receiver {
                            local_types
                                .get_key_value(receiver)
                                .map(|(name, ty)| (Arc::clone(name), (Arc::clone(&ty.0), ty.1)))
                                .into_iter()
                                .collect()
                        } else {
                            local_types.clone()
                        };
                        calls.push(RustCallSite {
                            enclosing_key: Arc::clone(enclosing_key),
                            expr_kind: RustCallKind::Method {
                                receiver: receiver.to_owned(),
                                method: node_str(fld, src).trim().to_string(),
                            },
                            cfg: cfg.clone(),
                            in_test_ctx,
                            line,
                            local_types: receiver_types,
                        });
                    }
                } else {
                    calls.push(RustCallSite {
                        enclosing_key: Arc::clone(enclosing_key),
                        expr_kind: RustCallKind::Path(node_str(func, src).trim().to_string()),
                        cfg: cfg.clone(),
                        in_test_ctx,
                        line,
                        local_types: if project_receiver { BTreeMap::new() } else { local_types.clone() },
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
                            enc: &Arc<str>,
                            cfg: &CfgStatus,
                            in_test: bool,
                            ltypes: &BTreeMap<Arc<str>, (Arc<str>, bool)>,
                            line: u32,
                            out: &mut Vec<RustCallSite>,
                            project_receiver: bool,
                        ) {
                            let mut depth = 0usize;
                            loop {
                                let n = mcur.node();
                                if n.kind() == "call_expression" {
                                    if let Some(f) = n.child_by_field_name("function") {
                                        let ft = node_str(f, wsrc).trim().to_string();
                                        out.push(RustCallSite {
                                            enclosing_key: Arc::clone(enc),
                                            expr_kind: RustCallKind::MacroArgPath(ft),
                                            cfg: cfg.clone(),
                                            in_test_ctx: in_test,
                                            line,
                                            local_types: if project_receiver { BTreeMap::new() } else { ltypes.clone() },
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
                            project_receiver,
                        );
                    }
                }
            } else {
                *has_macro_or_cfg_unknown = true;
                calls.push(RustCallSite {
                    enclosing_key: Arc::clone(enclosing_key),
                    expr_kind: RustCallKind::UnsupportedMacro(format!("{macro_name}!")),
                    cfg: cfg.clone(),
                    in_test_ctx,
                    line,
                    local_types: if project_receiver { BTreeMap::new() } else { local_types.clone() },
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
                    project_receiver,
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
    parse_rust_file_with_syntax(
        rel_path, bytes, parser, local_init_attempts, local_init_successes, local_parse_calls,
        local_macro_parse_calls, body_hash_buf, parser_factory, true, None, |_, _| Ok(()),
    ).expect("unmetered Rust extraction")
}

#[allow(clippy::too_many_arguments)]
fn parse_rust_file_with_syntax<F>(
    rel_path: &str,
    bytes: &[u8],
    parser: &mut Option<Parser>,
    local_init_attempts: &mut u64,
    local_init_successes: &mut u64,
    local_parse_calls: &mut u64,
    local_macro_parse_calls: &mut u64,
    body_hash_buf: &mut Vec<u8>,
    parser_factory: &mut F,
    project_receiver: bool,
    scratch: Option<&mut crate::partition_driver::RustBatchScratch>,
    admit_syntax: impl FnOnce(&tree_sitter::Tree, &mut crate::partition_driver::RustBatchScratch)
        -> Result<(), ResourceBudgetError>,
) -> Result<ParsedRustFile, ResourceBudgetError>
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
            crate::rust_lang::extract_rust_file_with_syntax(rel_path, bytes, p, scratch, admit_syntax)?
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
                project_receiver: bool,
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
                                        project_receiver,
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
                                                    let mut ltypes: BTreeMap<Arc<str>, (Arc<str>, bool)> = BTreeMap::new();
                                                    let tn_arc: Arc<str> = Arc::from(tn.as_str());
                                                    if let Some(params) = mch.child_by_field_name("parameters") {
                                                        let mut pc = params.walk();
                                                        for p in params.named_children(&mut pc) {
                                                            if p.kind() == "self_parameter" {
                                                                if is_concrete_nominal {
                                                                    ltypes.insert(
                                                                        Arc::from("self"),
                                                                        (Arc::clone(&tn_arc), false),
                                                                    );
                                                                }
                                                            } else if let (Some(pn), Some(pt)) = (
                                                                p.child_by_field_name("pattern"),
                                                                p.child_by_field_name("type"),
                                                            ) {
                                                                if let Some((t, is_dyn)) = strip_ty_base(node_str(pt, bytes)) {
                                                                    ltypes.insert(Arc::from(node_str(pn, bytes).trim()), (Arc::from(t), is_dyn));
                                                                }
                                                            }
                                                        }
                                                    }
                                                    if let Some(fbody) = mch.child_by_field_name("body") {
                                                        let mut bcur = fbody.walk();
                                                        let enc_key: Arc<str> = Arc::from(msym.key.to_canonical_string());
                                                        collect_rust_calls_in_body_cursor(
                                                            &mut bcur,
                                                            bytes,
                                                            &enc_key,
                                                            &item_cfg,
                                                            item_in_test,
                                                            &mut ltypes,
                                                            calls,
                                                            has_macro_or_cfg_unknown,
                                                            macro_parser,
                                                            macro_parse_counter,
                                        project_receiver,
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
                                    let mut ltypes: BTreeMap<Arc<str>, (Arc<str>, bool)> = BTreeMap::new();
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
                                                            Arc::from(format!("@tp:{}", node_str(tname, bytes).trim())),
                                                            (Arc::from(tr), true),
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
                                                    if let Some((bound_tr, _)) = ltypes.get(format!("@tp:{t}").as_str()).cloned() {
                                                        ltypes.insert(
                                                            Arc::from(node_str(pn, bytes).trim()),
                                                            (bound_tr, true),
                                                        );
                                                    } else {
                                                        ltypes.insert(
                                                            Arc::from(node_str(pn, bytes).trim()),
                                                            (Arc::from(t), is_dyn),
                                                        );
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    if let Some(fbody) = ch.child_by_field_name("body") {
                                        let mut bcur = fbody.walk();
                                        let enc_key: Arc<str> = Arc::from(fsym.key.to_canonical_string());
                                        collect_rust_calls_in_body_cursor(
                                            &mut bcur,
                                            bytes,
                                            &enc_key,
                                            &item_cfg,
                                            item_in_test,
                                            &mut ltypes,
                                            calls,
                                            has_macro_or_cfg_unknown,
                                            macro_parser,
                                            macro_parse_counter,
                                        project_receiver,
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
                                enclosing_key: Arc::from(format!("{}::<module>#module", extraction.rel_path)),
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
                                        project_receiver,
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

    Ok(ParsedRustFile {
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
    })
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct RustTopologyIndex {
    crates: CargoPackages,
    files: Vec<(String, FileTopology<String>)>,
    ambiguous_crate_roots: ModuleAmbiguities,
    ambiguous_parent_mods: ModuleAmbiguities,
    module_children: Vec<(String, String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileTopology<Path> {
    package: Option<Path>,
    target_kind: TargetKind,
    root: Option<Path>,
    parent: Option<Path>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ModuleAmbiguities(Vec<(String, Vec<String>)>);

impl ModuleAmbiguities {
    fn get(&self, file: &str) -> Option<&Vec<String>> {
        self.0.binary_search_by(|(key, _)| key.as_str().cmp(file))
            .ok().map(|index| &self.0[index].1)
    }

    fn from_pairs(pairs: &ModulePairSet<'_>, owner: &mut RustScratchBuffers) -> Result<Self, ResourceBudgetError> {
        let mut previous = None;
        let count = pairs.iter().filter(|&(file, _)| {
            previous.replace(file) != Some(file)
        }).count();
        let mut result = owner.rows(count, "rust-module-ambiguity-groups")?;
        let mut remaining = pairs.iter().peekable();
        const TEXT: &str = "rust-module-ambiguity-text";
        while let Some(&(file, _)) = remaining.peek() {
            let count = remaining.clone().take_while(|&(key, _)| key == file).count();
            let mut candidates = owner.rows(count, "rust-module-ambiguity-candidates")?;
            for (_, path) in remaining.by_ref().take(count) {
                candidates.push(owner.text([path].into_iter(), TEXT)?);
            }
            result.push((owner.text([file].into_iter(), TEXT)?, candidates));
        }
        Ok(Self(result))
    }
}

impl RustTopologyIndex {
    fn file(&self, path: &str) -> Option<&FileTopology<String>> {
        self.files.binary_search_by(|(key, _)| key.as_str().cmp(path))
            .ok().map(|index| &self.files[index].1)
    }

    fn module_child(&self, parent: &str, name: &str) -> Option<&String> {
        self.module_children.binary_search_by(|(file, module, _)| {
            (file.as_str(), module.as_str()).cmp(&(parent, name))
        }).ok().map(|index| &self.module_children[index].2)
    }
}

fn rust_file_topology_changed(before: &RustTopologyIndex, after: &RustTopologyIndex, rel: &str) -> bool {
    before.file(rel) != after.file(rel)
        || before.ambiguous_crate_roots.get(rel) != after.ambiguous_crate_roots.get(rel)
        || before.ambiguous_parent_mods.get(rel) != after.ambiguous_parent_mods.get(rel)
}

#[derive(Debug, Clone)]
struct ResolvedRustFile<E = BTreeSet<PartitionEdge>, U = BTreeSet<UnresolvedReference>, D = BTreeSet<String>> {
    summary: FileIrSummary,
    nodes: Vec<crate::ir_cache::IrNodeDto>,
    edges: E,
    unresolved_references: U,
    forward_file_deps: D,
    unresolved_waiters: D,
    probed_targets: BTreeSet<ProbedTarget>,
    probed_mod_edges: BTreeSet<(String, String)>,
}

#[derive(Debug, Clone)]
struct RustFileCacheEntry {
    parsed: ParsedRustFile,
    resolved: ResolvedRustFile,
}

pub(crate) fn compute_effective_rust_manifest_fp<P: AsRef<str>, B: AsRef<[u8]>>(
    manifests: impl IntoIterator<Item = (P, B)>,
) -> String {
    let mut h = Hasher::new();
    for (mp, mbytes) in manifests {
        let mp = mp.as_ref();
        if is_rust_manifest(mp) {
            hash_frame(&mut h, b"MP", mp.as_bytes());
            hash_frame(&mut h, b"MB", blake3::hash(mbytes.as_ref()).as_bytes());
        }
    }
    hex::encode(&h.finalize().as_bytes()[..16])
}

fn rust_is_approx(pf: &ParsedRustFile) -> bool {
    let has_glob = pf.uses.iter().any(|u| u.is_glob);
    pf.extraction.parse_error_count > 0 || has_glob || pf.has_impl_or_trait || pf.has_macro_or_cfg_unknown
}

#[derive(Debug, Clone)]
#[cfg(any(test, feature = "compact-test-support"))]
pub struct RustGraphBuilder {
    files: BTreeMap<String, RustFileCacheEntry>,
    manifests: BTreeMap<String, Vec<u8>>,
    topology: RustTopologyIndex,
    graph: GraphIr,
}

#[cfg(any(test, feature = "compact-test-support"))]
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
                let topo_changed = rust_file_topology_changed(&self.topology, &new_topology, rel);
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
                    self.topology.module_child(&k.0, &k.1) != new_topology.module_child(&k.0, &k.1)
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

fn member_matches_pkg_dir(
    ws_dir: &str, member_pat: &str, pkg_dir: &str, governor: Option<&ResourceGovernor>,
) -> Result<bool, ResourceBudgetError> {
    let trimmed = member_pat.trim().trim_start_matches("./").trim_end_matches('/');
    let mut scratch = RustScratchBuffers::new(governor);
    if let Some(prefix) = trimmed.strip_suffix("/*") {
        let Some(base) = scratch.join_relative(ws_dir, prefix)? else {
            return Ok(false);
        };
        if base.is_empty() {
            Ok(!pkg_dir.is_empty() && !pkg_dir.contains('/'))
        } else {
            Ok(pkg_dir.strip_prefix(&base).and_then(|rest| rest.strip_prefix('/'))
                .is_some_and(|rest| !rest.is_empty() && !rest.contains('/')))
        }
    } else {
        Ok(scratch.join_relative(ws_dir, trimmed)?.as_deref() == Some(pkg_dir))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct CargoPackages(Vec<(String, CratePkg)>);

impl CargoPackages {
    fn get(&self, dir: &str) -> Option<&CratePkg> {
        self.0.binary_search_by(|(key, _)| key.as_str().cmp(dir))
            .ok().map(|index| &self.0[index].1)
    }

    fn keys(&self) -> impl Iterator<Item = &String> {
        self.0.iter().map(|(dir, _)| dir)
    }

    fn values(&self) -> impl Iterator<Item = &CratePkg> {
        self.0.iter().map(|(_, package)| package)
    }
}

fn cargo_root(
    pkg_dir: &str, explicit: Option<&str>, default: &str, source_set: &BTreeSet<String>,
    governor: Option<&ResourceGovernor>, retained: &mut RustScratchBuffers,
) -> Result<Option<String>, ResourceBudgetError> {
    let mut checking = RustScratchBuffers::new(governor);
    if let Some(path) = explicit {
        if let Some(path) = checking.join_relative(pkg_dir, path)? {
            return retained.text([path.as_str()].into_iter(), "rust-cargo-package-root-text").map(Some);
        }
    }
    let slash = if pkg_dir.is_empty() { "" } else { "/" };
    let candidate = checking.text([pkg_dir, slash, default].into_iter(), "rust-cargo-root-probe")?;
    source_set.get(&candidate).map(|path| {
        retained.text([path.as_str()].into_iter(), "rust-cargo-package-root-text")
    }).transpose()
}

fn cargo_root_list(
    pkg_dir: &str, explicit: &[&str], default: Option<&str>, prefix: &str,
    source_set: &BTreeSet<String>, governor: Option<&ResourceGovernor>, retained: &mut RustScratchBuffers,
) -> Result<Vec<String>, ResourceBudgetError> {
    let auto_roots = source_set.iter().filter(|path| {
        let relative = if pkg_dir.is_empty() {
            Some(path.as_str())
        } else {
            path.strip_prefix(pkg_dir).and_then(|rest| rest.strip_prefix('/'))
        };
        relative.is_some_and(|relative| relative.starts_with(prefix) && relative.ends_with(".rs"))
    });
    const ROWS: &str = "rust-cargo-package-root-rows";
    const TEXT: &str = "rust-cargo-package-root-text";
    let count = crate::partition_driver::add_work(explicit.len(), auto_roots.clone().count(), ROWS)?;
    let count = crate::partition_driver::add_work(count, usize::from(default.is_some()), ROWS)?;
    let mut roots = retained.rows(count, ROWS)?;
    for path in explicit {
        let mut checking = RustScratchBuffers::new(governor);
        if let Some(path) = checking.join_relative(pkg_dir, path)? {
            roots.push(retained.text([path.as_str()].into_iter(), TEXT)?);
        }
    }
    if let Some(default) = default {
        let mut checking = RustScratchBuffers::new(governor);
        if let Some(path) = cargo_root(pkg_dir, None, default, source_set, governor, &mut checking)? {
            if !roots.contains(&path) {
                roots.push(retained.text([path.as_str()].into_iter(), TEXT)?);
            }
        }
    }
    for path in auto_roots {
        if !roots.contains(path) {
            roots.push(retained.text([path.as_str()].into_iter(), TEXT)?);
        }
    }
    Ok(roots)
}

fn discover_crates<'a>(
    source_set: &BTreeSet<String>,
    manifests: impl ExactSizeIterator<Item = (&'a str, &'a [u8])>,
    governor: Option<&ResourceGovernor>,
) -> Result<(CargoPackages, Option<AdmissionGuard>), ResourceBudgetError> {
    let mut scratch = governor.filter(|governor| governor.uses_exact_vec_layouts())
        .map(CargoManifestScratch::admit).transpose()?;
    let mut catalog_owner = RustScratchBuffers::new(governor);
    let mut parsed_cargos = catalog_owner.rows(manifests.len(), "rust-cargo-parsed-catalog")?;
    for (path, bytes) in manifests {
        if is_rust_manifest(path) {
            let pkg_dir = path.rsplit_once('/').map_or("", |(dir, _)| dir);
            let parsed = match std::str::from_utf8(bytes) {
                Ok(source) => parse_static_cargo_toml(source, &mut scratch)?,
                Err(_) => ParsedCargoToml {
                    unsupported_syntax: Some(catalog_owner.text(
                        ["non-utf8 ", path].into_iter(), "rust-cargo-parser-diagnostic",
                    )?),
                    ..Default::default()
                },
            };
            let row = (pkg_dir, parsed);
            match parsed_cargos.binary_search_by_key(&pkg_dir, |(dir, _)| *dir) {
                Ok(index) => parsed_cargos[index] = row,
                Err(index) => parsed_cargos.insert(index, row),
            }
        }
    }

    let mut dependency_owner = RustScratchBuffers::new(governor);
    let named_packages = parsed_cargos.iter().filter(|(_, parsed)| parsed.raw_pkg_name.is_some()).count();
    let mut crates = dependency_owner.rows(
        named_packages.max(usize::from(parsed_cargos.is_empty())), "rust-cargo-package-rows",
    )?;
    if parsed_cargos.is_empty() {
        // Standalone fixtures retain the conventional root selections.
        const TEXT: &str = "rust-cargo-package-root-text";
        let lib_root = ["src/lib.rs", "lib.rs"].into_iter().find(|path| source_set.contains(*path))
            .map(|path| dependency_owner.text([path].into_iter(), TEXT)).transpose()?;
        let paths = ["src/main.rs", "main.rs"].into_iter().filter(|path| source_set.contains(*path));
        let mut bin_roots = dependency_owner.rows(paths.clone().count(), "rust-cargo-package-root-rows")?;
        for path in paths {
            bin_roots.push(dependency_owner.text([path].into_iter(), TEXT)?);
        }
        crates.push((String::new(), CratePkg {
            crate_name: dependency_owner.text(["crate_root"].into_iter(), "rust-cargo-package-text")?,
            lib_root,
            bin_roots,
            test_roots: Vec::new(),
            build_root: None,
            normal_deps: CargoDependencies::default(),
            test_deps: CargoDependencies::default(),
            build_deps: CargoDependencies::default(),
            cfg_unknown_deps: Vec::new(),
            unsupported_manifest: None,
        }));
        return Ok((CargoPackages(crates), dependency_owner.admission));
    }

    for &(pkg_dir, ref pc) in &parsed_cargos {
        let Some(ref raw_cname) = pc.raw_pkg_name else {
            continue; // workspace-only virtual Cargo.toml
        };
        let lib_root = cargo_root(pkg_dir, pc.lib_path.as_deref(), "src/lib.rs", source_set, governor, &mut dependency_owner)?;
        let bin_roots = cargo_root_list(
            pkg_dir, &pc.bin_paths, Some("src/main.rs"), "src/bin/", source_set, governor, &mut dependency_owner,
        )?;
        let test_roots = cargo_root_list(
            pkg_dir, &pc.test_paths, None, "tests/", source_set, governor, &mut dependency_owner,
        )?;
        let build_root = cargo_root(pkg_dir, pc.build_script.as_deref(), "build.rs", source_set, governor, &mut dependency_owner)?;

        // Nearest enclosing workspace manifest for `workspace = true` inheritance.
        let enclosing_ws = parsed_cargos
            .iter()
            .filter(|(ws_dir, ws_pc)| {
                ws_pc.has_workspace_section
                    && (ws_dir.is_empty()
                        || pkg_dir == *ws_dir
                        || pkg_dir.strip_prefix(*ws_dir).is_some_and(|suffix| suffix.starts_with('/')))
            })
            .max_by_key(|(ws_dir, _)| ws_dir.len());
        let enclosing_ws = if let Some((ws_dir, ws_pc)) = enclosing_ws {
            let mut includes = ws_pc.workspace_members.is_empty() || pkg_dir == *ws_dir;
            for member in &ws_pc.workspace_members {
                if includes {
                    break;
                }
                includes = member_matches_pkg_dir(ws_dir, member, pkg_dir, governor)?;
            }
            includes.then_some((ws_dir, ws_pc))
        } else {
            None
        };

        let resolve_deps = |raw_deps: &CargoParsedDeps<'_>, retained: &mut RustScratchBuffers| -> Result<CargoDependencies, ResourceBudgetError> {
            let mut temporary = RustScratchBuffers::new(governor);
            let mut order = temporary.rows(raw_deps.as_slice().len(), "rust-cargo-dependency-order")?;
            order.extend(raw_deps.as_slice().iter().map(|(raw, dep)| (*raw, dep)));
            order.sort_unstable_by(|(left, _), (right, _)| cargo_alias_cmp(left, right));
            let groups = order.chunk_by(|(left, _), (right, _)| cargo_alias_cmp(left, right).is_eq());
            let mut out = retained.rows(groups.clone().count(), "rust-cargo-dependency-rows")?;
            for group in groups {
                let (raw_key, sp) = group[0];
                let rust_alias = copy_cargo_alias(raw_key, retained, "rust-cargo-dependency-alias-text")?;
                if group.len() > 1 || sp.unsupported || (sp.workspace && sp.path.is_some()) {
                    out.push((rust_alias, DepResolution::Unsupported));
                    continue;
                }

                let (eff_base_dir, eff_path, expected_raw_pkg) = if sp.workspace {
                    let Some((ws_dir, ws_pc)) = enclosing_ws else {
                        out.push((rust_alias, DepResolution::Unsupported));
                        continue;
                    };
                    let ws_lookup = sp.raw_target_pkg.as_deref().unwrap_or(raw_key);
                    let Some(wsp) = ws_pc.workspace_deps.get(ws_lookup) else {
                        out.push((rust_alias, DepResolution::Unsupported));
                        continue;
                    };
                    if wsp.unsupported {
                        out.push((rust_alias, DepResolution::Unsupported));
                        continue;
                    }
                    if sp.raw_target_pkg.is_some()
                        && wsp.raw_target_pkg.is_some()
                        && sp.raw_target_pkg != wsp.raw_target_pkg
                    {
                        out.push((rust_alias, DepResolution::Unsupported));
                        continue;
                    }
                    let expected = wsp.raw_target_pkg.as_deref().unwrap_or(ws_lookup);
                    (*ws_dir, wsp.path.as_deref(), expected)
                } else {
                    let expected = sp.raw_target_pkg.as_deref().unwrap_or(raw_key);
                    (pkg_dir, sp.path.as_deref(), expected)
                };

                if let Some(p) = eff_path {
                    let mut path_owner = RustScratchBuffers::new(governor);
                    let candidate = path_owner.join_relative(eff_base_dir, p)?;
                    let verified = candidate.as_deref().filter(|target_dir| {
                        parsed_cargos.binary_search_by_key(target_dir, |(dir, _)| *dir).ok()
                            .is_some_and(|index| parsed_cargos[index].1.raw_pkg_name.as_deref() == Some(expected_raw_pkg))
                    });
                    let resolution = match verified {
                        Some(target_dir) => DepResolution::Local(
                            retained.text([target_dir].into_iter(), "rust-cargo-dependency-target-text")?,
                        ),
                        None => DepResolution::Unsupported,
                    };
                    out.push((rust_alias, resolution));
                } else {
                    // Preserve occupancy for registry-only / non-local declarations so they
                    // participate in normalized alias collision and test-context checks.
                    out.push((rust_alias, DepResolution::External));
                }
            }
            Ok(CargoDependencies(out))
        };

        let normal_deps = resolve_deps(&pc.normal_deps, &mut dependency_owner)?;
        let build_deps = resolve_deps(&pc.build_deps, &mut dependency_owner)?;
        let mut test_scratch = RustScratchBuffers::new(governor);
        let dev_deps = resolve_deps(&pc.dev_deps, &mut test_scratch)?;

        let test_key_count = crate::partition_driver::add_work(
            pc.normal_deps.as_slice().len(), pc.dev_deps.as_slice().len(), "rust-cargo-test-dependency-order",
        )?;
        let mut test_raw_keys = test_scratch.rows(test_key_count, "rust-cargo-test-dependency-order")?;
        test_raw_keys.extend(pc.normal_deps.keys().chain(pc.dev_deps.keys()));
        test_raw_keys.sort_unstable_by(|left, right| cargo_alias_cmp(left, right));
        let groups = test_raw_keys.chunk_by(|left, right| cargo_alias_cmp(left, right).is_eq());
        let mut test_rows = dependency_owner.rows(groups.clone().count(), "rust-cargo-test-dependency-rows")?;
        for group in groups {
            let raw = group[0];
            let alias = copy_cargo_alias(raw, &mut dependency_owner, "rust-cargo-dependency-alias-text")?;
            let resolved = if group.iter().all(|&other| other == raw) {
                match (normal_deps.get(&alias), dev_deps.get(&alias)) {
                    (Some(normal), Some(dev)) if normal == dev && matches!(normal, DepResolution::Local(_)) => normal,
                    (Some(_), Some(_)) => &DepResolution::Unsupported,
                    (Some(normal), None) => normal,
                    (None, Some(dev)) => dev,
                    (None, None) => unreachable!("every key comes from a resolved dependency map"),
                }
            } else {
                &DepResolution::Unsupported
            };
            let resolution = match resolved {
                DepResolution::Local(target) => DepResolution::Local(dependency_owner.text(
                    [target.as_str()].into_iter(), "rust-cargo-dependency-target-text",
                )?),
                DepResolution::External => DepResolution::External,
                DepResolution::Unsupported => DepResolution::Unsupported,
            };
            test_rows.push((alias, resolution));
        }
        let test_deps = CargoDependencies(test_rows);

        const TEXT: &str = "rust-cargo-package-text";
        let mut cfg_unknown_deps = dependency_owner.rows(pc.cfg_unknown_deps.as_slice().len(), "rust-cargo-cfg-rows")?;
        for alias in pc.cfg_unknown_deps.as_slice() {
            cfg_unknown_deps.push(copy_cargo_alias(alias, &mut dependency_owner, TEXT)?);
        }
        let unsupported_manifest = pc.unsupported_syntax.as_deref()
            .map(|text| dependency_owner.text([text].into_iter(), TEXT)).transpose()?;
        let package_dir = dependency_owner.text([pkg_dir].into_iter(), TEXT)?;
        crates.push((package_dir, CratePkg {
            crate_name: copy_cargo_alias(raw_cname, &mut dependency_owner, TEXT)?,
            lib_root,
            bin_roots,
            test_roots,
            build_root,
            normal_deps,
            test_deps,
            build_deps,
            cfg_unknown_deps,
            unsupported_manifest,
        }));
    }

    Ok((CargoPackages(crates), dependency_owner.admission))
}

enum ModResolve {
    Resolved(String),
    Ambiguous(Vec<String>),
    Unsupported(String),
    Missing,
}

struct RustScratchBuffers {
    governor: Option<ResourceGovernor>,
    admission: Option<AdmissionGuard>,
}

impl RustScratchBuffers {
    fn new(governor: Option<&ResourceGovernor>) -> Self {
        Self {
            governor: governor.filter(|governor| governor.uses_exact_vec_layouts()).cloned(),
            admission: None,
        }
    }

    fn rows<T>(&mut self, count: usize, resource: &'static str) -> Result<Vec<T>, ResourceBudgetError> {
        let Some(governor) = self.governor.as_mut() else { return Ok(Vec::new()) };
        let reservation = crate::partition_driver::admit_working_set(
            governor, resource, &[(count, std::mem::size_of::<T>())],
        )?;
        let rows = allocate_admitted_vec(count, "compact-builder", resource)?;
        match &mut self.admission {
            Some(owner) => owner.absorb(reservation),
            None => self.admission = Some(reservation),
        }
        Ok(rows)
    }

    fn text<'a>(
        &mut self, parts: impl Iterator<Item = &'a str> + Clone, resource: &'static str,
    ) -> Result<String, ResourceBudgetError> {
        let width = parts.clone().try_fold(0, |len, part| {
            crate::partition_driver::add_work(len, part.len(), resource)
        })?;
        let mut bytes = self.rows(width, resource)?;
        for part in parts {
            bytes.extend_from_slice(part.as_bytes());
        }
        Ok(String::from_utf8(bytes).expect("copied UTF-8 module path"))
    }

    fn matching_symbols<'a>(
        &mut self, candidates: impl Iterator<Item = &'a RustSymbol> + Clone,
    ) -> Result<Vec<&'a RustSymbol>, ResourceBudgetError> {
        let mut matches = self.rows(candidates.clone().count(), "rust-call-matching-symbols")?;
        matches.extend(candidates);
        Ok(matches)
    }

    fn candidate_keys<'a>(
        &mut self, candidates: impl Iterator<Item = &'a RustSymbol> + Clone,
    ) -> Result<Vec<String>, ResourceBudgetError> {
        let mut keys = self.rows(candidates.clone().count(), "rust-resolver-candidate-rows")?;
        for symbol in candidates {
            keys.push(self.text(symbol.key.canonical_parts().into_iter(), "rust-resolver-candidate-text")?);
        }
        Ok(keys)
    }

    fn topology_candidates(&mut self, paths: &[String]) -> Result<Vec<String>, ResourceBudgetError> {
        let mut candidates = self.rows(paths.len(), "rust-resolver-topology-candidate-rows")?;
        for path in paths {
            candidates.push(self.text([path.as_str()].into_iter(), "rust-resolver-topology-candidate-text")?);
        }
        Ok(candidates)
    }

    fn join_relative(
        &mut self, dir: &str, relative: &str,
    ) -> Result<Option<String>, ResourceBudgetError> {
        let base = dir.split('/').filter(|segment| !segment.is_empty());
        let relative = relative.split(['/', '\\']);
        let resource = "rust-module-path-segments";
        let count = crate::partition_driver::add_work(base.clone().count(), relative.clone().count(), resource)?;
        let mut segments = self.rows(count, resource)?;
        segments.extend(base);
        for segment in relative {
            match segment {
                "" | "." => {},
                ".." => {
                    if segments.pop().is_none() {
                        return Ok(None);
                    }
                }
                _ => segments.push(segment),
            }
        }
        self.text(segments.iter().enumerate().flat_map(|(index, &segment)| {
            [if index == 0 { "" } else { "/" }, segment]
        }), "rust-module-path-text").map(Some)
    }
}

fn resolve_mod_decl_with_probes(
    declaring_file: &str,
    md: &ModDecl,
    source_set: &BTreeSet<String>,
    mut probes: Option<&mut BTreeSet<ProbedTarget>>,
    buffers: &mut RustScratchBuffers,
) -> Result<ModResolve, ResourceBudgetError> {
    const TEXT: &str = "rust-module-path-text";
    if md.has_non_literal_path {
        return Ok(ModResolve::Unsupported(buffers.text(["non-literal #[path]"].into_iter(), TEXT)?));
    }
    let (dir, file_name) = declaring_file.rsplit_once('/').unwrap_or(("", declaring_file));
    if let Some(ref p) = md.path_attr {
        let Some(joined) = buffers.join_relative(dir, p)? else {
            let parts = ["#[path = \"", p, "\"] escapes worktree"];
            return Ok(ModResolve::Unsupported(buffers.text(parts.into_iter(), TEXT)?));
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
        return Ok(if exists { ModResolve::Resolved(joined) } else { ModResolve::Missing });
    }

    let is_dir_root = matches!(file_name, "lib.rs" | "main.rs" | "mod.rs");
    let stem = if is_dir_root { "" } else { file_name.strip_suffix(".rs").unwrap_or(file_name) };
    let before_stem = if dir.is_empty() || is_dir_root { "" } else { "/" };
    let after_base = if dir.is_empty() && stem.is_empty() { "" } else { "/" };
    let basename = [dir, before_stem, stem, after_base, &md.name];
    let cand_rs = buffers.text(basename.into_iter().chain([".rs"]), TEXT)?;
    let cand_mod = buffers.text(basename.into_iter().chain(["/mod.rs"]), TEXT)?;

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

    Ok(match (has_rs, has_mod) {
        (true, true) => {
            let mut candidates = buffers.rows(2, "rust-module-ambiguous-paths")?;
            candidates.extend([cand_rs, cand_mod]);
            ModResolve::Ambiguous(candidates)
        }
        (true, false) => ModResolve::Resolved(cand_rs),
        (false, true) => ModResolve::Resolved(cand_mod),
        (false, false) => ModResolve::Missing,
    })
}

fn compute_rust_topology(
    source_set: &BTreeSet<String>,
    parsed_by_file: &impl SummaryLookup<ParsedRustFile>,
    manifests: &BTreeMap<String, Vec<u8>>,
) -> RustTopologyIndex {
    let (crates, _) = discover_crates(source_set, manifests.iter().map(|(path, bytes)| (path.as_str(), bytes.as_slice())), None)
        .expect("ordinary Cargo discovery has no resource governor");
    compute_rust_topology_from_crates(source_set, parsed_by_file, crates, None)
        .expect("ordinary Rust module traversal has no resource governor")
        .index
}

struct ComputedRustTopology {
    index: RustTopologyIndex,
    _relationships: Option<AdmissionGuard>,
}

type ModuleWalkEntry<'a> = (&'a str, &'a str, TargetKind);

struct ModulePairSet<'a> {
    ordinary: BTreeSet<(&'a str, &'a str)>,
    exact: Option<BudgetedVec<(&'a str, &'a str)>>,
}

impl<'a> ModulePairSet<'a> {
    fn new(governor: Option<&ResourceGovernor>, resource: &'static str) -> Result<Self, ResourceBudgetError> {
        let exact = governor.map(|governor| governor.budgeted_vec(
            CapacityClass::TransientWorking, "compact-builder", resource,
        )).transpose()?;
        Ok(Self { ordinary: BTreeSet::new(), exact })
    }

    fn insert(&mut self, row: (&'a str, &'a str)) -> Result<bool, ResourceBudgetError> {
        let Some(exact) = self.exact.as_mut() else {
            return Ok(self.ordinary.insert(row));
        };
        match exact.as_slice().binary_search(&row) {
            Ok(_) => Ok(false),
            Err(index) => {
                exact.try_insert(index, row)?;
                Ok(true)
            }
        }
    }

    fn iter(&self) -> impl Iterator<Item = (&'a str, &'a str)> + Clone + '_ {
        self.ordinary.iter().chain(self.exact.iter().flat_map(|rows| rows.iter())).copied()
    }
}

enum ModuleFrontier<'a> {
    Ordinary(std::collections::VecDeque<ModuleWalkEntry<'a>>),
    Governed {
        active: BudgetedVec<ModuleWalkEntry<'a>>,
        pending: BudgetedVec<ModuleWalkEntry<'a>>,
    },
}

impl<'a> ModuleFrontier<'a> {
    fn new(governor: Option<&ResourceGovernor>) -> Result<Self, ResourceBudgetError> {
        let Some(governor) = governor else {
            return Ok(Self::Ordinary(std::collections::VecDeque::new()));
        };
        let queue = || governor.budgeted_vec(
            CapacityClass::TransientWorking, "compact-builder", "rust-module-frontier",
        );
        Ok(Self::Governed { active: queue()?, pending: queue()? })
    }

    fn push(&mut self, entry: ModuleWalkEntry<'a>) -> Result<(), ResourceBudgetError> {
        match self {
            Self::Ordinary(queue) => {
                queue.push_back(entry);
                Ok(())
            }
            Self::Governed { pending, .. } => pending.try_push(entry),
        }
    }

    fn pop(&mut self) -> Option<ModuleWalkEntry<'a>> {
        match self {
            Self::Ordinary(queue) => queue.pop_front(),
            Self::Governed { active, pending } => {
                if active.is_empty() {
                    pending.as_mut_slice().reverse();
                    std::mem::swap(active, pending);
                }
                active.pop()
            }
        }
    }
}

fn compute_rust_topology_from_crates(
    source_set: &BTreeSet<String>,
    parsed_by_file: &impl SummaryLookup<ParsedRustFile>,
    crates: CargoPackages,
    governor: Option<&ResourceGovernor>,
) -> Result<ComputedRustTopology, ResourceBudgetError> {
    let governor = governor.filter(|governor| governor.uses_exact_vec_layouts());
    let mut ambiguous_roots = ModulePairSet::new(governor, "rust-module-ambiguous-root-pairs")?;
    let mut ambiguous_parents = ModulePairSet::new(governor, "rust-module-ambiguous-parent-pairs")?;
    let resource = "rust-module-child-order";
    let child_capacity = if governor.is_some() {
        parsed_by_file.iter_items().try_fold(0, |count, (_, parsed)| {
            crate::partition_driver::add_work(count, parsed.mod_decls.len(), resource)
        })?
    } else {
        0
    };
    let mut order_buffers = RustScratchBuffers::new(governor);
    let mut child_order = order_buffers.rows(child_capacity, resource)?;

    let mut file_order_owner = RustScratchBuffers::new(governor);
    let mut file_order = file_order_owner.rows(source_set.len(), "rust-file-topology-order")?;
    for f in source_set {
        let mut best_dir: Option<&str> = None;
        for pkg_dir in crates.keys() {
            if (pkg_dir.is_empty() || f.strip_prefix(pkg_dir)
                .is_some_and(|tail| tail.starts_with('/')))
                && best_dir.is_none_or(|b| pkg_dir.len() > b.len())
            {
                best_dir = Some(pkg_dir.as_str());
            }
        }
        file_order.push((f.as_str(), FileTopology {
            package: best_dir,
            target_kind: TargetKind::OrphanOrUnknown,
            root: None,
            parent: None,
        }));
    }

    let mut walk_queue = ModuleFrontier::new(governor)?;
    for pkg in crates.values() {
        if let Some(ref lr) = pkg.lib_root {
            if let Some(root) = source_set.get(lr) {
                walk_queue.push((root, root, TargetKind::Normal))?;
            }
        }
        for br in &pkg.bin_roots {
            if let Some(root) = source_set.get(br) {
                walk_queue.push((root, root, TargetKind::Normal))?;
            }
        }
        for tr in &pkg.test_roots {
            if let Some(root) = source_set.get(tr) {
                walk_queue.push((root, root, TargetKind::IntegrationTest))?;
            }
        }
        if let Some(ref bld) = pkg.build_root {
            if let Some(root) = source_set.get(bld) {
                walk_queue.push((root, root, TargetKind::BuildScript))?;
            }
        }
    }

    let mut visits = ModulePairSet::new(governor, "rust-module-visited-pairs")?;
    while let Some((cur_file, root_file, tk)) = walk_queue.pop() {
        // A shared file can be reached from several roots.
        if !visits.insert((cur_file, root_file))? {
            continue;
        }
        let file_index = file_order.binary_search_by_key(&cur_file, |(path, _)| *path)
            .expect("module file is in the source inventory");
        let current = &mut file_order[file_index].1;
        let first_visit_of_file = if let Some(prev_root) = current.root {
            if prev_root != root_file {
                ambiguous_roots.insert((cur_file, prev_root))?;
                ambiguous_roots.insert((cur_file, root_file))?;
            }
            false
        } else {
            current.root = Some(root_file);
            current.target_kind = tk;
            true
        };
        if let Some(pf) = parsed_by_file.get(cur_file) {
            for md in &pf.mod_decls {
                if matches!(md.cfg, CfgStatus::CfgUnknown(_)) {
                    continue;
                }
                let mut paths = RustScratchBuffers::new(governor);
                if let ModResolve::Resolved(child_file) =
                    resolve_mod_decl_with_probes(cur_file, md, source_set, None, &mut paths)?
                {
                    let child = source_set.get(&child_file).expect("resolved module is in the source set");
                    if first_visit_of_file {
                        child_order.push((cur_file, md.name.as_str(), child_order.len(), child.as_str()));
                        let child_index = file_order.binary_search_by_key(&child.as_str(), |(path, _)| *path)
                            .expect("module child is in the source inventory");
                        let child_topology = &mut file_order[child_index].1;
                        if let Some(prev_parent) = child_topology.parent {
                            if prev_parent != cur_file {
                                ambiguous_parents.insert((child, prev_parent))?;
                                ambiguous_parents.insert((child, cur_file))?;
                            }
                        } else {
                            child_topology.parent = Some(cur_file);
                        }
                    }
                    let child_tk = if matches!(md.cfg, CfgStatus::CfgTest) {
                        TargetKind::IntegrationTest
                    } else {
                        tk
                    };
                    walk_queue.push((child, root_file, child_tk))?;
                }
            }
        }
    }

    // Canonicalize duplicate declarations using the last discovery ordinal.
    child_order.sort_unstable_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)).then_with(|| b.2.cmp(&a.2)));
    child_order.dedup_by(|a, b| (a.0, a.1) == (b.0, b.1));
    drop(visits);
    drop(walk_queue);

    let mut retained = RustScratchBuffers::new(governor);
    let mut files = retained.rows(file_order.len(), "rust-file-topology-rows")?;
    for (path, file) in file_order {
        let mut copy = |value| retained.text([value].into_iter(), "rust-file-topology-text");
        files.push((copy(path)?, FileTopology {
            package: file.package.map(&mut copy).transpose()?,
            target_kind: file.target_kind,
            root: file.root.map(&mut copy).transpose()?,
            parent: file.parent.map(&mut copy).transpose()?,
        }));
    }
    drop(file_order_owner);
    let ambiguous_crate_roots = ModuleAmbiguities::from_pairs(&ambiguous_roots, &mut retained)?;
    drop(ambiguous_roots);
    let ambiguous_parent_mods = ModuleAmbiguities::from_pairs(&ambiguous_parents, &mut retained)?;
    drop(ambiguous_parents);
    let mut module_children = retained.rows(child_order.len(), "rust-module-child-rows")?;
    const TEXT: &str = "rust-module-child-text";
    for &(file, module, _, child) in &child_order {
        module_children.push((
            retained.text([file].into_iter(), TEXT)?,
            retained.text([module].into_iter(), TEXT)?,
            retained.text([child].into_iter(), TEXT)?,
        ));
    }
    Ok(ComputedRustTopology {
        index: RustTopologyIndex {
            crates,
            files,
            ambiguous_crate_roots,
            ambiguous_parent_mods,
            module_children,
        },
        _relationships: retained.admission,
    })
}

fn rust_ck_is_ordinal(
    ck: &str,
    pf: &ParsedRustFile,
    parsed_by_file: &impl SummaryLookup<ParsedRustFile>,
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

fn declaration_fields<'a>(
    parsed: &'a ParsedRustFile,
    resolution_fp: &'a str,
    key: &'a str,
    symbol: Option<&'a crate::rust_lang::RustSymbol>,
    fingerprint: Option<&'a str>,
) -> crate::compact_ir::CompactNodeFields<'a> {
    use crate::compact_ir::CompactNodeFields;
    let module_name = &parsed.extraction.module_name;
    if let Some(symbol) = symbol {
        CompactNodeFields {
            canonical_key: key,
            module_name,
            container: symbol.container.as_deref(),
            name: &symbol.name,
            qualified_name: &symbol.qualified_name,
            kind: &symbol.kind,
            start_line: symbol.start_line,
            end_line: symbol.end_line,
            identity_kind: NodeIdentityKind::Symbol,
            identity_stability: symbol.identity_stability,
            has_parse_error: symbol.has_parse_error,
            ast_v2_fp: fingerprint,
            resolution_fp,
            docstring: symbol.docstring.as_deref(),
        }
    } else {
        CompactNodeFields {
            canonical_key: key,
            module_name,
            container: None,
            name: "<module>",
            qualified_name: module_name,
            kind: "module",
            start_line: 1,
            end_line: 1,
            identity_kind: NodeIdentityKind::Module,
            identity_stability: crate::ir::IrIdentityStability::DurableCanonical,
            has_parse_error: parsed.extraction.parse_status == RustParseStatus::Failed,
            ast_v2_fp: None,
            resolution_fp,
            docstring: None,
        }
    }
}

fn rust_cache_declarations<'a>(
    rel: &'a str, parsed: &'a ParsedRustFile, resolution_fp: &'a str,
) -> impl Iterator<Item = crate::ir_cache::IrNodeDto> + 'a {
    std::iter::once(None)
        .chain(parsed.extraction.symbols.iter().map(Some))
        .map(move |symbol| {
            let key = symbol.map(|symbol| symbol.key.to_canonical_string())
                .unwrap_or_else(|| format!("{rel}::<module>#module"));
            let fingerprint = symbol.and_then(|symbol| symbol.fingerprint.as_ref())
                .map(|value| value.as_storage_string());
            crate::ir_cache::IrNodeDto::from_compact_fields(
                rel, declaration_fields(parsed, resolution_fp, &key, symbol, fingerprint.as_deref()),
            )
        })
}

/// Budgeted twin of `rust_cache_declarations`: every node allocation, and the
/// key and fingerprint temporaries, are admitted before they are made.
fn rust_cache_declarations_admitted(
    rel: &str,
    parsed: &ParsedRustFile,
    effective_manifest_fp: &str,
    gov: &mut ResourceGovernor,
) -> Result<(Vec<crate::ir_cache::IrNodeDto>, crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
    let mut hasher = blake3::Hasher::new();
    crate::ir::hash_frame(&mut hasher, b"FRFP", parsed.file_resolution_fp.as_bytes());
    crate::ir::hash_frame(&mut hasher, b"EMFP", effective_manifest_fp.as_bytes());
    let mut fp_buf = [0u8; 32];
    hex::encode_to_slice(&hasher.finalize().as_bytes()[..16], &mut fp_buf).expect("16 bytes encode to 32 hex digits");
    let resolution_fp = std::str::from_utf8(&fp_buf).expect("ASCII hex");
    let mut budget = crate::ir_cache::CacheEncodeBudget::new(gov, "rust-cache-nodes")?;
    let sources = std::iter::once(None).chain(parsed.extraction.symbols.iter().map(Some));
    let nodes = budget.vec_counted(parsed.extraction.symbols.len() + 1, sources, |b, symbol| {
        let key = match symbol {
            Some(symbol) => b.concat(&symbol.key.canonical_parts())?,
            None => b.concat(&[rel, "::<module>#module"])?,
        };
        let fingerprint = symbol
            .and_then(|symbol| symbol.fingerprint.as_ref())
            .map(|value| b.fingerprint_storage(value))
            .transpose()?;
        let node = b.node_fields(rel, declaration_fields(parsed, resolution_fp, &key, symbol, fingerprint.as_deref()))?;
        let temporaries = key.len() + fingerprint.as_ref().map_or(0, String::len);
        drop(key);
        drop(fingerprint);
        b.release(temporaries);
        Ok(node)
    })?;
    Ok((nodes, budget.into_guard()))
}

fn resolve_rust_file(
    rel: &str,
    pf: &ParsedRustFile,
    parsed_by_file: &impl SummaryLookup<ParsedRustFile>,
    source_set: &BTreeSet<String>,
    topology: &RustTopologyIndex,
    effective_manifest_fp: &str,
) -> ResolvedRustFile {
    resolve_rust_file_with_output(
        rel, pf, parsed_by_file, source_set, topology, effective_manifest_fp, true, None,
    ).expect("ordinary Rust resolution has no budget admission")
}

fn matches_inline_module(container: Option<&str>, segments: &[&str]) -> bool {
    match container {
        None => segments.is_empty(),
        Some(container) => container.split('.').eq(segments.iter().copied()),
    }
}

struct RustImportLookup<'a, T> {
    rows: Vec<(&'a str, T, Option<AdmissionGuard>)>,
    _rows: Option<AdmissionGuard>,
}

impl<'a, T> RustImportLookup<'a, T> {
    fn new(
        capacity: usize, governor: Option<&ResourceGovernor>, resource: &'static str,
    ) -> Result<Self, ResourceBudgetError> {
        let mut storage = RustScratchBuffers::new(governor);
        let rows = storage.rows(capacity, resource)?;
        Ok(Self { rows, _rows: storage.admission })
    }

    fn get(&self, name: &str) -> Option<&T> {
        self.rows.binary_search_by_key(&name, |(local, _, _)| *local)
            .ok().map(|index| &self.rows[index].1)
    }

    fn insert(&mut self, name: &'a str, value: T, owner: Option<AdmissionGuard>) {
        let row = (name, value, owner);
        match self.rows.binary_search_by_key(&name, |(local, _, _)| *local) {
            Ok(index) => self.rows[index] = row,
            Err(index) => self.rows.insert(index, row),
        }
    }
}

fn resolve_rust_file_with_output<E, U, D>(
    rel: &str,
    pf: &ParsedRustFile,
    parsed_by_file: &impl SummaryLookup<ParsedRustFile>,
    source_set: &BTreeSet<String>,
    topology: &RustTopologyIndex,
    effective_manifest_fp: &str,
    emit_cache_rows: bool,
    mut output: Option<&mut ResolverOutputAdmission>,
) -> Result<ResolvedRustFile<E, U, D>, ResourceBudgetError>
where
    E: ResolverRows<PartitionEdge>,
    U: ResolverRows<UnresolvedReference>,
    D: ResolverKeys,
{
    let resolution_fp = framed_blake3_128_pair(&pf.file_resolution_fp, effective_manifest_fp);
    let mod_ck = format!("{rel}::<module>#module");
    // Governed callers build cache declaration nodes under the cache encode
    // budget (`rust_cache_declarations_admitted`) instead of here.
    let nodes = if emit_cache_rows && output.is_none() {
        rust_cache_declarations(rel, pf, &resolution_fp).collect()
    } else {
        Vec::new()
    };

    let current_topology = topology.file(rel);
    let tk = current_topology.map_or(TargetKind::OrphanOrUnknown, |file| file.target_kind);
    let owner_crate = current_topology.and_then(|file| file.package.as_ref());
    let owner_pkg = owner_crate.and_then(|directory| topology.crates.get(directory));
    let mut edges = E::empty(output.as_deref(), "resolver-edges")?;
    let mut unresolved_references = U::empty(output.as_deref(), "resolver-unresolved")?;
    let mut fdeps = D::empty(output.as_deref(), "resolver-dependency-files")?;
    let mut unresolved_waiters = D::empty(output.as_deref(), "resolver-dependency-waiters")?;
    let mut probes = BTreeSet::new();
    let mut probed_mod_edges = BTreeSet::new();
    let query_governor = output.as_deref().map(ResolverOutputAdmission::governor).cloned();
    let query_governor = query_governor.as_ref();
    let mut imported_symbols = RustImportLookup::new(pf.uses.len(), query_governor, "rust-imported-symbols")?;
    let mut imported_modules = RustImportLookup::new(pf.uses.len(), query_governor, "rust-imported-modules")?;
    const IMPORT_TEXT: &str = "rust-imported-binding-text";
    let mut glob_owner = RustScratchBuffers::new(query_governor);
    let glob_count = pf.uses.iter().filter(|import| import.is_glob).count();
    let mut glob_sources = glob_owner.rows(glob_count, "rust-imported-glob-rows")?;

    for md in &pf.mod_decls {
        if matches!(md.cfg, CfgStatus::CfgUnknown(_)) {
            ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                file: rel.to_string(),
                enclosing_symbol: Some(mod_ck.clone()),
                line: md.line,
                kind: UnresolvedRefKind::Import,
                raw_target: md.name.clone(),
                reason: UnresolvedRefReason::MacroOrCfgUnsupported,
            })?;
            continue;
        }
        let mut paths = RustScratchBuffers::new(output.as_deref().map(ResolverOutputAdmission::governor));
        let cache_probes = emit_cache_rows.then_some(&mut probes);
        match resolve_mod_decl_with_probes(rel, md, source_set, cache_probes, &mut paths)? {
            ModResolve::Resolved(target_file) => {
                fdeps.record("", &target_file, &mut output)?;
                ResolverOutputAdmission::insert(&mut output, &mut edges, PartitionEdge::new(
                    mod_ck.clone(),
                    format!("{target_file}::<module>#module"),
                    RelationKind::ImportsFrom,
                    EdgeProvenanceKind::RustModDeclaration,
                    rel.to_string(),
                    md.line,
                    vec![md.name.clone()],
                ))?;
            }
            ModResolve::Ambiguous(candidates) => {
                ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                    file: rel.to_string(),
                    enclosing_symbol: Some(mod_ck.clone()),
                    line: md.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: md.name.clone(),
                    reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                })?;
            }
            ModResolve::Unsupported(detail) => {
                ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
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
                })?;
            }
            ModResolve::Missing => {
                ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                    file: rel.to_string(),
                    enclosing_symbol: Some(mod_ck.clone()),
                    line: md.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: md.name.clone(),
                    reason: UnresolvedRefReason::ExternalOrMissingModule,
                })?;
                unresolved_waiters.record("rs:", &md.name, &mut output)?;
            }
        }
    }

    for u in &pf.uses {
        let use_in_test = tk == TargetKind::IntegrationTest || matches!(u.cfg, CfgStatus::CfgTest);
        if matches!(u.cfg, CfgStatus::CfgUnknown(_)) {
            ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                file: rel.to_string(),
                enclosing_symbol: Some(mod_ck.clone()),
                line: u.line,
                kind: UnresolvedRefKind::Import,
                raw_target: u.prefix.clone(),
                reason: UnresolvedRefReason::MacroOrCfgUnsupported,
            })?;
            continue;
        }
        if tk == TargetKind::OrphanOrUnknown && !matches!(u.prefix.as_str(), "self" | "super") {
            ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                file: rel.to_string(),
                enclosing_symbol: Some(mod_ck.clone()),
                line: u.line,
                kind: UnresolvedRefKind::Import,
                raw_target: u.prefix.clone(),
                reason: UnresolvedRefReason::MacroOrCfgUnsupported,
            })?;
            continue;
        }

        let mut cur_file_opt: Option<String> = None;
        let mut buffers = RustScratchBuffers::new(output.as_deref().map(ResolverOutputAdmission::governor));
        let enclosing = u.enclosing_container.iter().flat_map(|name| name.split('.'));
        let resource = "rust-use-inline-segments";
        let segment_count = crate::partition_driver::add_work(u.segments.len(), 1, resource)?;
        let inline_capacity = crate::partition_driver::add_work(enclosing.clone().count(), segment_count, resource)?;
        let mut cur_inline_segs = buffers.rows(inline_capacity, resource)?;
        cur_inline_segs.extend(enclosing);
        let mut rem_segs: &[String] = &u.segments;
        let mut init_err: Option<UnresolvedRefReason> = None;
        match u.prefix.as_str() {
            "self" => cur_file_opt = Some(rel.to_string()),
            "super" => {
                let mut current = rel;
                loop {
                    if cur_inline_segs.pop().is_none() {
                        if let Some(candidates) = topology.ambiguous_parent_mods.get(current) {
                            init_err = Some(UnresolvedRefReason::AmbiguousTarget {
                                candidates: buffers.topology_candidates(candidates)?,
                            });
                            break;
                        }
                        let Some(parent) = topology.file(current).and_then(|file| file.parent.as_ref()) else {
                            init_err = Some(UnresolvedRefReason::ExternalOrMissingModule);
                            break;
                        };
                        current = parent;
                    }
                    if rem_segs.first().map(String::as_str) != Some("super") {
                        cur_file_opt = Some(current.to_owned());
                        break;
                    }
                    rem_segs = &rem_segs[1..];
                }
            }
            "crate" => {
                if let Some(candidates) = topology.ambiguous_crate_roots.get(rel) {
                    init_err = Some(UnresolvedRefReason::AmbiguousTarget {
                        candidates: buffers.topology_candidates(candidates)?,
                    });
                } else {
                    cur_inline_segs.clear();
                    cur_file_opt = current_topology.and_then(|file| file.root.clone());
                }
            }
            other => {
                let inline_hit = pf.extraction.symbols.iter().find(|s| {
                    s.kind == "mod" && s.name == other
                        && matches_inline_module(s.container.as_deref(), &cur_inline_segs)
                });
                if let Some(msym) = inline_hit {
                    if matches!(msym.cfg_status, CfgStatus::CfgUnknown(_))
                        || (matches!(msym.cfg_status, CfgStatus::CfgTest) && !use_in_test)
                    {
                        init_err = Some(UnresolvedRefReason::MacroOrCfgUnsupported);
                    } else {
                        cur_inline_segs.push(other);
                        cur_file_opt = Some(rel.to_string());
                    }
                } else {
                    if emit_cache_rows && cur_inline_segs.is_empty() {
                        probed_mod_edges.insert((rel.to_string(), other.to_string()));
                    }
                    if let Some(child) = cur_inline_segs
                        .is_empty()
                        .then(|| topology.module_child(rel, other))
                        .flatten()
                    {
                        cur_file_opt = Some(child.clone());
                    } else if let Some(pkg) = owner_pkg {
                        if pkg.cfg_unknown_deps.binary_search_by(|alias| alias.as_str().cmp(other)).is_ok() {
                            ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                                file: rel.to_string(),
                                enclosing_symbol: Some(mod_ck.clone()),
                                line: u.line,
                                kind: UnresolvedRefKind::Import,
                                raw_target: other.to_string(),
                                reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                            })?;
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
                                    if emit_cache_rows {
                                        if let Some(own_id) = owner_crate {
                                            record_absent_crate_root_probe(&mut probes, own_id, pkg, source_set);
                                        }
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
                                ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                                    file: rel.to_string(),
                                    enclosing_symbol: Some(mod_ck.clone()),
                                    line: u.line,
                                    kind: UnresolvedRefKind::Import,
                                    raw_target: other.to_string(),
                                    reason: UnresolvedRefReason::UnsupportedBuildConfig {
                                        detail: format!("unsupported or ambiguous dep spec '{other}'"),
                                    },
                                })?;
                                continue;
                            }
                            Some(DepResolution::Local(crate_id)) => {
                                if let Some(target_pkg) = topology.crates.get(crate_id) {
                                    if emit_cache_rows {
                                        record_absent_crate_root_probe(&mut probes, crate_id, target_pkg, source_set);
                                    }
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
            ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                file: rel.to_string(),
                enclosing_symbol: Some(mod_ck.clone()),
                line: u.line,
                kind: UnresolvedRefKind::Import,
                raw_target: format!("{}::{}", u.prefix, u.segments.join("::")),
                reason,
            })?;
            continue;
        }

        let Some(mut target_file) = cur_file_opt else {
            ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                file: rel.to_string(),
                enclosing_symbol: Some(mod_ck.clone()),
                line: u.line,
                kind: UnresolvedRefKind::Import,
                raw_target: format!("{}::{}", u.prefix, u.segments.join("::")),
                reason: UnresolvedRefReason::ExternalOrMissingModule,
            })?;
            continue;
        };

        if target_file != *rel {
            fdeps.record("", &target_file, &mut output)?;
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
            let inline_mod = parsed_by_file.get(&target_file).and_then(|tpf| {
                tpf.extraction.symbols.iter().find(|s| {
                    s.kind == "mod" && s.name == *seg
                        && matches_inline_module(s.container.as_deref(), &cur_inline_segs)
                })
            });
            if let Some(msym) = inline_mod {
                if matches!(msym.cfg_status, CfgStatus::CfgUnknown(_))
                    || (matches!(msym.cfg_status, CfgStatus::CfgTest) && !use_in_test)
                {
                    walk_err = Some(UnresolvedRefReason::MacroOrCfgUnsupported);
                    break;
                }
                cur_inline_segs.push(seg);
                seg_idx += 1;
                continue;
            }
            if cur_inline_segs.is_empty() {
                if emit_cache_rows {
                    probed_mod_edges.insert((target_file.clone(), seg.clone()));
                }
                if let Some(next_f) = topology.module_child(&target_file, seg) {
                    target_file = next_f.clone();
                    if target_file != *rel {
                        fdeps.record("", &target_file, &mut output)?;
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
                            && matches_inline_module(s.container.as_deref(), &cur_inline_segs)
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
            ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                file: rel.to_string(),
                enclosing_symbol: Some(mod_ck.clone()),
                line: u.line,
                kind: UnresolvedRefKind::Import,
                raw_target: format!("{}::{}", u.prefix, u.segments.join("::")),
                reason,
            })?;
            continue;
        }

        let target_container = if cur_inline_segs.is_empty() {
            None
        } else {
            let parts = cur_inline_segs.iter().enumerate().flat_map(|(index, &name)| {
                [if index == 0 { "" } else { "." }, name]
            });
            Some(buffers.text(parts, "rust-use-inline-text")?)
        };

        if u.is_glob {
            let file = glob_owner.text([target_file.as_str()].into_iter(), IMPORT_TEXT)?;
            let container = target_container.as_deref()
                .map(|text| glob_owner.text([text].into_iter(), IMPORT_TEXT)).transpose()?;
            glob_sources.push((file, container, use_in_test));
            if target_file != *rel {
                ResolverOutputAdmission::insert(&mut output, &mut edges, PartitionEdge::new(
                    mod_ck.clone(),
                    format!("{target_file}::<module>#module"),
                    RelationKind::ImportsFrom,
                    EdgeProvenanceKind::RustGlobUseImport,
                    rel.to_string(),
                    u.line,
                    vec![u.prefix.clone()],
                ))?;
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
            if imported_modules.get(&u.local_alias).is_none() {
                let mut owner = RustScratchBuffers::new(query_governor);
                let file = owner.text([target_file.as_str()].into_iter(), IMPORT_TEXT)?;
                let container = target_container.as_deref()
                    .map(|text| owner.text([text].into_iter(), IMPORT_TEXT)).transpose()?;
                imported_modules.insert(&u.local_alias, (file, container, req_test), owner.admission);
            }
            if target_file != *rel {
                ResolverOutputAdmission::insert(&mut output, &mut edges, PartitionEdge::new(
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
                ))?;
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
                    ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                        file: rel.to_string(),
                        enclosing_symbol: Some(mod_ck.clone()),
                        line: u.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: target_sym_name,
                        reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                    })?;
                    continue;
                }
                let mut owner = RustScratchBuffers::new(query_governor);
                let prefix = target_container.as_deref().into_iter().flat_map(|container| [container, "."]);
                let next_inline = owner.text(prefix.chain([target_sym_name.as_str()]), IMPORT_TEXT)?;
                let path = owner.text([target_file.as_str()].into_iter(), IMPORT_TEXT)?;
                let req_test = matches!(u.cfg, CfgStatus::CfgTest);
                imported_modules.insert(&u.local_alias, (path, Some(next_inline), req_test), owner.admission);
                if target_file != *rel {
                    ResolverOutputAdmission::insert(&mut output, &mut edges, PartitionEdge::new(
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
                    ))?;
                }
                continue;
            }
            if target_container.is_none() {
                if emit_cache_rows {
                    probed_mod_edges.insert((target_file.clone(), target_sym_name.clone()));
                }
                if let Some(next_f) = topology.module_child(&target_file, &target_sym_name) {
                    fdeps.record("", &next_f, &mut output)?;
                    let req_test = matches!(u.cfg, CfgStatus::CfgTest);
                    let mut owner = RustScratchBuffers::new(query_governor);
                    let path = owner.text([next_f.as_str()].into_iter(), IMPORT_TEXT)?;
                    imported_modules.insert(&u.local_alias, (path, None, req_test), owner.admission);
                    if next_f != rel {
                        ResolverOutputAdmission::insert(&mut output, &mut edges, PartitionEdge::new(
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
                        ))?;
                    }
                    continue;
                }
            }
        }

        if let Some(tpf) = parsed_by_file.get(&target_file) {
            let mut matching = tpf.extraction.symbols.iter().filter(|s| {
                s.kind != "mod" && s.container == target_container && s.name == target_sym_name
            });
            let first = matching.next();
            if let Some(second) = matching.next() {
                let mut buffers = RustScratchBuffers::new(output.as_deref().map(ResolverOutputAdmission::governor));
                let candidates = buffers.candidate_keys(first.into_iter().chain([second]).chain(matching))?;
                ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                    file: rel.to_string(),
                    enclosing_symbol: Some(mod_ck.clone()),
                    line: u.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: target_sym_name,
                    reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                })?;
                continue;
            }
            if let Some(tsym) = first {
                let allowed = match &tsym.cfg_status {
                    CfgStatus::Unconditional => true,
                    CfgStatus::CfgTest => use_in_test,
                    CfgStatus::CfgUnknown(_) => false,
                };
                if !allowed {
                    ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                        file: rel.to_string(),
                        enclosing_symbol: Some(mod_ck.clone()),
                        line: u.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: target_sym_name,
                        reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                    })?;
                    continue;
                }
                let mut edge_owner = RustScratchBuffers::new(query_governor);
                let tck = edge_owner.text(tsym.key.canonical_parts().into_iter(), IMPORT_TEXT)?;
                if !u.is_pub && tsym.identity_stability == IrIdentityStability::SnapshotOrdinalOnly {
                    ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                        file: rel.to_string(),
                        enclosing_symbol: Some(mod_ck.clone()),
                        line: u.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: target_sym_name,
                        reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                            candidates: vec![tck],
                        },
                    })?;
                    continue;
                }
                let req_test = matches!(u.cfg, CfgStatus::CfgTest);
                if !imported_symbols
                    .get(&u.local_alias)
                    .is_some_and(|(_, existing_req)| !existing_req)
                {
                    let mut owner = RustScratchBuffers::new(query_governor);
                    let key = owner.text([tck.as_str()].into_iter(), IMPORT_TEXT)?;
                    imported_symbols.insert(&u.local_alias, (key, req_test), owner.admission);
                }
                if target_file != *rel {
                    ResolverOutputAdmission::insert(&mut output, &mut edges, PartitionEdge::new(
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
                    ))?;
                }
            } else if target_file != *rel {
                ResolverOutputAdmission::insert(&mut output, &mut edges, PartitionEdge::new(
                    mod_ck.clone(),
                    format!("{target_file}::<module>#module"),
                    RelationKind::ImportsFrom,
                    EdgeProvenanceKind::RustUseImport,
                    rel.to_string(),
                    u.line,
                    vec![u.prefix.clone()],
                ))?;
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
                imported_symbols
                    .get(&im.type_name)
                    .filter(|(_, req_t)| !*req_t || im_in_test)
                    .map(|(k, _)| k.clone())
            });
        let mut local_traits = pf.extraction.symbols.iter()
            .filter(|s| s.container.is_none() && s.name == *tr_name);
        let first = local_traits.next();
        let tr_ck = if let Some(second) = local_traits.next() {
            if let Some(src_k) = ty_ck {
                let mut buffers = RustScratchBuffers::new(output.as_deref().map(ResolverOutputAdmission::governor));
                let candidates = buffers.candidate_keys(first.into_iter().chain([second]).chain(local_traits))?;
                ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                    file: rel.to_string(),
                    enclosing_symbol: Some(src_k),
                    line: im.line,
                    kind: UnresolvedRefKind::Inheritance,
                    raw_target: tr_name.clone(),
                    reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                })?;
            }
            continue;
        } else if let Some(symbol) = first {
            Some(symbol.key.to_canonical_string())
        } else {
            imported_symbols
                .get(tr_name)
                .filter(|(_, req_t)| !*req_t || im_in_test)
                .map(|(k, _)| k.clone())
        };
        if let (Some(src_k), Some(dst_k)) = (ty_ck, tr_ck) {
            if matches!(im.cfg, CfgStatus::CfgUnknown(_)) {
                ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                    file: rel.to_string(),
                    enclosing_symbol: Some(src_k),
                    line: im.line,
                    kind: UnresolvedRefKind::Inheritance,
                    raw_target: tr_name.clone(),
                    reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                })?;
            } else if rust_ck_is_ordinal(&dst_k, pf, parsed_by_file) {
                ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                    file: rel.to_string(),
                    enclosing_symbol: Some(src_k),
                    line: im.line,
                    kind: UnresolvedRefKind::Inheritance,
                    raw_target: tr_name.clone(),
                    reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                        candidates: vec![dst_k],
                    },
                })?;
            } else {
                if let Some((tf, _)) = dst_k.split_once("::") {
                    if tf != rel {
                        fdeps.record("", tf, &mut output)?;
                    }
                }
                ResolverOutputAdmission::insert(&mut output, &mut edges, PartitionEdge::new(
                    src_k,
                    dst_k,
                    RelationKind::Inherits,
                    EdgeProvenanceKind::RustTraitImpl,
                    rel.to_string(),
                    im.line,
                    vec![tr_name.clone()],
                ))?;
            }
        }
    }

    for call in &pf.calls {
        let call_in_test = call.in_test_ctx || tk == TargetKind::IntegrationTest;
        if matches!(call.cfg, CfgStatus::CfgUnknown(_)) {
            ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                file: rel.to_string(),
                enclosing_symbol: Some(call.enclosing_key.to_string()),
                line: call.line,
                kind: UnresolvedRefKind::Call,
                raw_target: "cfg_unknown_call_site".to_string(),
                reason: UnresolvedRefReason::MacroOrCfgUnsupported,
            })?;
            continue;
        }
        match &call.expr_kind {
            RustCallKind::UnsupportedMacro(mname) => {
                ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                    file: rel.to_string(),
                    enclosing_symbol: Some(call.enclosing_key.to_string()),
                    line: call.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: mname.clone(),
                    reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                })?;
            }
            RustCallKind::Path(path_expr) | RustCallKind::MacroArgPath(path_expr) => {
                let is_macro_arg = matches!(call.expr_kind, RustCallKind::MacroArgPath(_));
                let mut scratch = RustScratchBuffers::new(query_governor);
                let target_syms = if path_expr.contains("::") {
                    let segments = path_expr.split("::").map(str::trim).filter(|s| !s.is_empty());
                    let mut segs = scratch.rows(segments.clone().count(), "rust-call-path-segments")?;
                    segs.extend(segments);
                    let mut resolved: Vec<&RustSymbol> = Vec::new();
                    let mut handled_as_module_path = false;
                    let mut ambig_cands = None;

                    if segs.len() >= 2 {
                        let first = segs[0];
                        let is_inline_mod = pf
                            .extraction
                            .symbols
                            .iter()
                            .any(|s| s.kind == "mod" && s.container.is_none() && s.name == first);
                        let is_child_mod = topology.module_child(rel, first).is_some();
                        let imp_mod = imported_modules
                            .get(first)
                            .filter(|(_, _, req_t)| !*req_t || call_in_test);

                        if matches!(first, "crate" | "self" | "super")
                            || is_inline_mod
                            || is_child_mod
                            || imp_mod.is_some()
                        {
                            handled_as_module_path = true;
                            let mut cur_file_opt: Option<&str> = None;
                            let imported_container = imp_mod.and_then(|(_, container, _)| container.as_deref());
                            let prefix_count = imported_container.map_or(0, |name| name.split('.').count());
                            let capacity = crate::partition_driver::add_work(
                                segs.len(), prefix_count, "rust-call-inline-segments",
                            )?;
                            let mut cur_inline = scratch.rows(capacity, "rust-call-inline-segments")?;
                            let mut rest = &segs[1..];
                            match first {
                                "self" => cur_file_opt = Some(rel),
                                "super" => {
                                    let mut cf = rel;
                                    let mut ok = true;
                                    let mut step = || -> bool {
                                        if !cur_inline.is_empty() {
                                            cur_inline.pop();
                                            true
                                        } else if let Some(cands) =
                                            topology.ambiguous_parent_mods.get(cf)
                                        {
                                            ambig_cands = Some(cands.as_slice());
                                            false
                                        } else if let Some(p) =
                                            topology.file(cf).and_then(|file| file.parent.as_deref())
                                        {
                                            cf = p;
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
                                        ambig_cands = Some(cands.as_slice());
                                    } else {
                                        cur_file_opt = current_topology.and_then(|file| file.root.as_deref());
                                    }
                                }
                                _ => {
                                    if let Some((mf, mi, _)) = imp_mod {
                                        cur_file_opt = Some(mf.as_str());
                                        if let Some(ic) = mi {
                                            cur_inline.extend(ic.split('.'));
                                        }
                                    } else if is_inline_mod {
                                        cur_file_opt = Some(rel);
                                        cur_inline.push(first);
                                    } else if let Some(next_f) =
                                        topology.module_child(rel, first)
                                    {
                                        cur_file_opt = Some(next_f.as_str());
                                    }
                                }
                            }
                            if let Some(mut tf) = cur_file_opt {
                                let mut path_ok = !rest.is_empty();
                                let mut sidx = 0usize;
                                let mut type_container = None;
                                while path_ok && sidx + 1 < rest.len() {
                                    let seg = rest[sidx];
                                    let inl = parsed_by_file.get(tf).is_some_and(|tpf| {
                                        tpf.extraction.symbols.iter().any(|s| {
                                            s.kind == "mod" && s.name == seg
                                                && matches_inline_module(s.container.as_deref(), &cur_inline)
                                        })
                                    });
                                    if inl {
                                        cur_inline.push(seg);
                                        sidx += 1;
                                    } else if cur_inline.is_empty() {
                                        if let Some(nf) =
                                            topology.module_child(tf, seg)
                                        {
                                            tf = nf;
                                            sidx += 1;
                                        } else if sidx + 2 == rest.len() {
                                            type_container = Some(seg);
                                            sidx += 1;
                                            break;
                                        } else {
                                            path_ok = false;
                                        }
                                    } else if sidx + 2 == rest.len() {
                                        type_container = Some(seg);
                                        sidx += 1;
                                        break;
                                    } else {
                                        path_ok = false;
                                    }
                                }
                                if path_ok && sidx + 1 == rest.len() {
                                    let leaf = rest[sidx];
                                    cur_inline.extend(type_container);
                                    if let Some(tpf) = parsed_by_file.get(tf) {
                                        resolved = scratch.matching_symbols(tpf.extraction.symbols.iter().filter(|s| {
                                            s.kind != "mod" && s.name == leaf
                                                && matches_inline_module(s.container.as_deref(), &cur_inline)
                                        }))?;
                                    }
                                }
                            }
                        }
                    }

                    if let Some(paths) = ambig_cands {
                        let mut buffers = RustScratchBuffers::new(output.as_deref().map(ResolverOutputAdmission::governor));
                        let candidates = buffers.topology_candidates(paths)?;
                        ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                            file: rel.to_string(),
                            enclosing_symbol: Some(call.enclosing_key.to_string()),
                            line: call.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: path_expr.clone(),
                            reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                        })?;
                        continue;
                    }

                    if !handled_as_module_path && segs.len() == 2 {
                        let ty_base = segs[0];
                        let fn_part = segs[1];
                        let local = pf.extraction.symbols.iter().filter(|symbol| {
                            symbol.container.as_deref() == Some(ty_base) && symbol.name == fn_part
                        });
                        resolved = if local.clone().next().is_some() {
                            scratch.matching_symbols(local)?
                        } else if let Some(imported) = imported_symbols.get(ty_base)
                            .filter(|(_, req_t)| !*req_t || call_in_test)
                            .and_then(|(key, _)| key.split_once("::"))
                            .and_then(|(path, _)| parsed_by_file.get(path))
                        {
                            scratch.matching_symbols(imported.extraction.symbols.iter().filter(|symbol| {
                                symbol.container.as_deref() == Some(ty_base) && symbol.name == fn_part
                            }))?
                        } else {
                            Vec::new()
                        };
                    }
                    resolved
                } else {
                    let local = pf.extraction.symbols.iter()
                        .filter(|symbol| symbol.container.is_none() && symbol.name == *path_expr);
                    if local.clone().next().is_some() {
                        scratch.matching_symbols(local)?
                    } else {
                        let imported = imported_symbols.get(path_expr)
                            .filter(|(_, req_t)| !*req_t || call_in_test)
                            .and_then(|(key, _)| {
                                let (path, _) = key.split_once("::")?;
                                Some((parsed_by_file.get(path)?, key))
                            }).into_iter()
                            .flat_map(|(parsed, key)| parsed.extraction.symbols.iter().filter(move |symbol| {
                                symbol.key.canonical_parts().into_iter().try_fold(
                                    key.as_str(), |rest, part| rest.strip_prefix(part),
                                ) == Some("")
                            }));
                        if imported.clone().next().is_some() {
                            scratch.matching_symbols(imported)?
                        } else {
                            let globs = glob_sources.iter()
                                .filter(|(_, _, req_t)| !*req_t || call_in_test)
                                .flat_map(|(file, container, _)| {
                                    parsed_by_file.get(file).into_iter().flat_map(move |parsed| {
                                        parsed.extraction.symbols.iter().filter(move |symbol| {
                                            symbol.container == *container && symbol.name == *path_expr
                                        })
                                    })
                                });
                            scratch.matching_symbols(globs)?
                        }
                    }
                };

                if target_syms.len() > 1 {
                    let candidates = scratch.candidate_keys(target_syms.iter().copied())?;
                    ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                        file: rel.to_string(),
                        enclosing_symbol: Some(call.enclosing_key.to_string()),
                        line: call.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: path_expr.clone(),
                        reason: UnresolvedRefReason::AmbiguousTarget {
                            candidates,
                        },
                    })?;
                } else if let Some(tsym) = target_syms.first() {
                    if tsym.key.rel_path != *rel {
                        fdeps.record("", &tsym.key.rel_path, &mut output)?;
                    }
                    let allowed = match &tsym.cfg_status {
                        CfgStatus::Unconditional => true,
                        CfgStatus::CfgTest => call_in_test,
                        CfgStatus::CfgUnknown(_) => false,
                    };
                    if !allowed {
                        ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                            file: rel.to_string(),
                            enclosing_symbol: Some(call.enclosing_key.to_string()),
                            line: call.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: path_expr.clone(),
                            reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                        })?;
                        continue;
                    }
                    if !is_macro_arg
                        && tsym.identity_stability == IrIdentityStability::SnapshotOrdinalOnly
                    {
                        ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                            file: rel.to_string(),
                            enclosing_symbol: Some(call.enclosing_key.to_string()),
                            line: call.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: path_expr.clone(),
                            reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                                candidates: vec![tsym.key.to_canonical_string()],
                            },
                        })?;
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
                    ResolverOutputAdmission::insert(&mut output, &mut edges, PartitionEdge::new(
                        call.enclosing_key.as_ref(),
                        tsym.key.to_canonical_string(),
                        RelationKind::Calls,
                        prov,
                        rel.to_string(),
                        call.line,
                        vec![path_expr.clone()],
                    ))?;
                }
            }
            RustCallKind::Method { receiver, method } => {
                let Some((ty_name, is_dyn)) = call.local_types.get(receiver.as_str()) else {
                    continue;
                };
                let mut scratch = RustScratchBuffers::new(query_governor);
                let resource = "rust-method-search-files";
                let capacity = crate::partition_driver::add_work(glob_sources.len(), 2, resource)?;
                let mut search_files = scratch.rows(capacity, resource)?;
                search_files.push(rel);
                if let Some((ck, req_t)) = imported_symbols.get(ty_name.as_ref()) {
                    if !*req_t || call_in_test {
                        if let Some((file, _)) = ck.split_once("::") {
                            if !search_files.contains(&file) {
                                search_files.push(file);
                            }
                        }
                    }
                }
                for (file, _, needs_test) in &glob_sources {
                    if (!*needs_test || call_in_test) && !search_files.contains(&file.as_str()) {
                        search_files.push(file.as_str());
                    }
                }
                let matching = search_files.iter()
                    .filter_map(|file| parsed_by_file.get(file))
                    .flat_map(|parsed| parsed.extraction.symbols.iter())
                    .filter(|symbol| symbol.container.as_deref() == Some(ty_name.as_ref()) && symbol.name == *method);

                if *is_dyn {
                    let mut trait_methods = matching.filter(|symbol| symbol.kind == "trait_method");
                    let first = trait_methods.next();
                    if let Some(s) = first.filter(|_| trait_methods.next().is_none()) {
                        if s.key.rel_path != *rel {
                            fdeps.record("", &s.key.rel_path, &mut output)?;
                        }
                        if matches!(s.cfg_status, CfgStatus::CfgUnknown(_))
                            || (matches!(s.cfg_status, CfgStatus::CfgTest) && !call_in_test)
                        {
                            ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                                file: rel.to_string(),
                                enclosing_symbol: Some(call.enclosing_key.to_string()),
                                line: call.line,
                                kind: UnresolvedRefKind::Call,
                                raw_target: format!("{ty_name}::{method}"),
                                reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                            })?;
                        } else {
                            ResolverOutputAdmission::insert(&mut output, &mut edges, PartitionEdge::new(
                                call.enclosing_key.as_ref(),
                                s.key.to_canonical_string(),
                                RelationKind::Calls,
                                EdgeProvenanceKind::RustTraitInterfaceDispatch,
                                rel.to_string(),
                                call.line,
                                vec![format!("{receiver}.{method}")],
                            ))?;
                        }
                    }
                    continue;
                }

                let methods = matching.filter(|symbol| symbol.kind == "method");
                let prefer_inherent = methods.clone().any(|symbol| symbol.impl_trait.is_none());
                let mut chosen = methods.filter(|symbol| symbol.impl_trait.is_none() == prefer_inherent);
                let first = chosen.next();
                if let Some(s) = first.filter(|_| chosen.clone().next().is_none()) {
                    if s.key.rel_path != *rel {
                        fdeps.record("", &s.key.rel_path, &mut output)?;
                    }
                    if matches!(s.cfg_status, CfgStatus::CfgUnknown(_))
                        || (matches!(s.cfg_status, CfgStatus::CfgTest) && !call_in_test)
                    {
                        ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                            file: rel.to_string(),
                            enclosing_symbol: Some(call.enclosing_key.to_string()),
                            line: call.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: format!("{ty_name}::{method}"),
                            reason: UnresolvedRefReason::MacroOrCfgUnsupported,
                        })?;
                    } else {
                        ResolverOutputAdmission::insert(&mut output, &mut edges, PartitionEdge::new(
                            call.enclosing_key.as_ref(),
                            s.key.to_canonical_string(),
                            RelationKind::Calls,
                            if prefer_inherent {
                                EdgeProvenanceKind::ConstructorBindingMethodDispatch
                            } else {
                                EdgeProvenanceKind::RustTraitMethodDispatch
                            },
                            rel.to_string(),
                            call.line,
                            vec![format!("{receiver}.{method}")],
                        ))?;
                    }
                } else if let Some(first) = first {
                    let candidates = scratch.candidate_keys([first].into_iter().chain(chosen))?;
                    ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                        file: rel.to_string(),
                        enclosing_symbol: Some(call.enclosing_key.to_string()),
                        line: call.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: format!("{ty_name}::{method}"),
                        reason: UnresolvedRefReason::AmbiguousTarget {
                            candidates,
                        },
                    })?;
                }
            }
        }
    }

    if let Some(pkg) = owner_pkg {
        if let Some(ref err) = pkg.unsupported_manifest {
            ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                file: rel.to_string(),
                enclosing_symbol: Some(mod_ck),
                line: 1,
                kind: UnresolvedRefKind::Import,
                raw_target: "Cargo.toml".to_string(),
                reason: UnresolvedRefReason::UnsupportedBuildConfig {
                    detail: err.clone(),
                },
            })?;
        }
    }

    fdeps.retain_keys(|key| key != rel);

    let mut cap = pf.extraction.capability.clone();
    cap.unresolved_references = unresolved_references.iter_rows().len() as u32;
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

    Ok(ResolvedRustFile {
        summary,
        nodes,
        edges,
        unresolved_references,
        forward_file_deps: fdeps,
        unresolved_waiters,
        probed_targets: probes,
        probed_mod_edges,
    })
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

#[cfg(any(test, feature = "compact-test-support"))]
fn assemble_rust_graph(files: &BTreeMap<String, RustFileCacheEntry>) -> GraphIr {
    let _ = MAX_EXPORT_DEPTH;
    let mut ir = GraphIr::default();
    for (rel, entry) in files {
        ir.files.insert(rel.clone(), entry.resolved.summary.clone());
        for node in &entry.resolved.nodes {
            ir.nodes.insert(node.canonical_key.clone(), std::sync::Arc::new(node.clone().into()));
        }
        ir.edges.extend(entry.resolved.edges.iter().map(PartitionEdge::to_legacy_edge).map(std::sync::Arc::new));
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
        completeness_str, encode_rkyv, encode_rkyv_admitted_with_prefix_guarded,
        ExportedPartitionFile, FileCapabilityDto, FileIrSummaryDto, FingerprintDto,
        HydratedPartitionFile, IrCacheError, IrEdgeDto, IrIdentityStabilityDto, IrNodeDto,
        ProbedTargetDto, SymbolKeyDto, UnresolvedReferenceDto,
    };
    #[cfg(any(test, feature = "compact-test-support"))]
    use crate::ir_cache::decode_rkyv;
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

    impl From<CfgStatus> for CfgStatusDto {
        fn from(c: CfgStatus) -> Self {
            match c {
                CfgStatus::Unconditional => Self::Unconditional,
                CfgStatus::CfgTest => Self::CfgTest,
                CfgStatus::CfgUnknown(v) => Self::CfgUnknown(v),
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

    fn parsed_to_dto_owned(p: ParsedRustFile) -> Result<ParsedRustFileDto, IrCacheError> {
        use crate::partition_driver::try_collect_vec;
        const RES: &str = "rust-cache-dto-spine";
        let map_err = |e: ResourceBudgetError| IrCacheError::CapExceeded(e.to_string());
        let symbols = try_collect_vec(RES, p.extraction.symbols.into_iter(), |s| RustSymbolDto {
            key: s.key.into(),
            name: s.name,
            container: s.container,
            qualified_name: s.qualified_name,
            kind: s.kind,
            start_line: s.start_line,
            end_line: s.end_line,
            header_start_byte: s.header_start_byte as u64,
            decl_start_byte: s.decl_start_byte as u64,
            decl_end_byte: s.decl_end_byte as u64,
            name_start_byte: s.name_start_byte as u64,
            name_end_byte: s.name_end_byte as u64,
            identity_stability: s.identity_stability.into(),
            has_parse_error: s.has_parse_error,
            fingerprint: s.fingerprint.map(Into::into),
            docstring: s.docstring,
            cfg_status: s.cfg_status.into(),
            impl_trait: s.impl_trait,
        })
        .map_err(map_err)?;
        let mod_decls = try_collect_vec(RES, p.mod_decls.into_iter(), |m| ModDeclDto {
            name: m.name,
            path_attr: m.path_attr,
            has_non_literal_path: m.has_non_literal_path,
            cfg: m.cfg.into(),
            line: m.line,
        })
        .map_err(map_err)?;
        let uses = try_collect_vec(RES, p.uses.into_iter(), |u| UseDeclDto {
            prefix: u.prefix,
            segments: u.segments,
            local_alias: u.local_alias,
            enclosing_container: u.enclosing_container,
            is_glob: u.is_glob,
            is_pub: u.is_pub,
            cfg: u.cfg.into(),
            line: u.line,
        })
        .map_err(map_err)?;
        let impls = try_collect_vec(RES, p.impls.into_iter(), |i| ImplDeclDto {
            trait_name: i.trait_name,
            type_name: i.type_name,
            cfg: i.cfg.into(),
            line: i.line,
        })
        .map_err(map_err)?;
        let calls = try_collect_vec(RES, p.calls.into_iter(), |c| RustCallSiteDto {
            enclosing_key: c.enclosing_key.to_string(),
            expr_kind: match c.expr_kind {
                RustCallKind::Path(s) => RustCallKindDto::Path(s),
                RustCallKind::Method { receiver, method } => {
                    RustCallKindDto::Method { receiver, method }
                }
                RustCallKind::MacroArgPath(s) => RustCallKindDto::MacroArgPath(s),
                RustCallKind::UnsupportedMacro(s) => RustCallKindDto::UnsupportedMacro(s),
            },
            cfg: c.cfg.into(),
            in_test_ctx: c.in_test_ctx,
            line: c.line,
            local_types: c
                .local_types
                .into_iter()
                .map(|(k, (v, d))| (k.to_string(), (v.to_string(), d)))
                .collect(),
        })
        .map_err(map_err)?;
        Ok(ParsedRustFileDto {
            extraction: RustFileExtractionDto {
                rel_path: p.extraction.rel_path,
                module_name: p.extraction.module_name,
                parse_status: match p.extraction.parse_status {
                    RustParseStatus::Ok => RustParseStatusDto::Ok,
                    RustParseStatus::PartialError => RustParseStatusDto::PartialError,
                    RustParseStatus::Failed => RustParseStatusDto::Failed,
                },
                parse_error_count: p.extraction.parse_error_count,
                symbols,
                capability: p.extraction.capability.into(),
            },
            mod_decls,
            uses,
            impls,
            calls,
            has_macro_or_cfg_unknown: p.has_macro_or_cfg_unknown,
            has_impl_or_trait: p.has_impl_or_trait,
            content_blake3: p.content_blake3,
            body_fp: p.body_fp,
            file_resolution_fp: p.file_resolution_fp,
        })
    }

    pub(super) fn encode_parsed(p: &ParsedRustFile) -> Result<Vec<u8>, IrCacheError> {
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
                    enclosing_key: c.enclosing_key.to_string(),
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
                    local_types: c
                        .local_types
                        .iter()
                        .map(|(k, (v, d))| (k.to_string(), (v.to_string(), *d)))
                        .collect(),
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

    #[cfg(any(test, feature = "compact-test-support"))]
    pub(super) fn decode_parsed(
        bytes: &[u8],
        max_blob: usize,
        max_total: usize,
        acc: &mut usize,
    ) -> Result<ParsedRustFile, IrCacheError> {
        parsed_from_dto(decode_rkyv(bytes, max_blob, max_total, acc)?)
    }

    fn parsed_from_dto(d: ParsedRustFileDto) -> Result<ParsedRustFile, IrCacheError> {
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
                    enclosing_key: Arc::from(c.enclosing_key),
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
                    local_types: c
                        .local_types
                        .into_iter()
                        .map(|(k, (v, d))| (Arc::from(k), (Arc::from(v), d)))
                        .collect(),
                })
                .collect(),
            has_macro_or_cfg_unknown: d.has_macro_or_cfg_unknown,
            has_impl_or_trait: d.has_impl_or_trait,
            content_blake3: d.content_blake3,
            body_fp: d.body_fp,
            file_resolution_fp: d.file_resolution_fp,
        })
    }

    pub(super) fn encode_parsed_owned(
        p: ParsedRustFile,
        wire_lb: usize,
        spine_bytes: usize,
        max_blob_bytes: usize,
        gov: &mut ResourceGovernor,
    ) -> Result<(Vec<u8>, AdmissionGuard), IrCacheError> {
        if wire_lb > max_blob_bytes {
            return Err(IrCacheError::CapExceeded(format!(
                "Rust parsed wire lower bound {wire_lb} exceeds max_blob_bytes {max_blob_bytes}"
            )));
        }
        let _spine = crate::partition_driver::admit_working_set(
            gov,
            "rust-cache-dto-spine",
            &[(1, spine_bytes)],
        )
        .map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
        let dto = parsed_to_dto_owned(p)?;
        let initial_scratch = (wire_lb / 4).clamp(64 * 1024, max_blob_bytes.max(64 * 1024));
        let res = encode_rkyv_admitted_with_prefix_guarded(
            &dto,
            &[],
            max_blob_bytes,
            wire_lb,
            initial_scratch,
            gov,
        );
        drop(dto);
        drop(_spine);
        res
    }

    pub(super) fn encode_parsed_admitted_ref(
        p: &ParsedRustFile,
        wire_lb: usize,
        clone_working_bytes: usize,
        max_blob_bytes: usize,
        gov: &mut ResourceGovernor,
    ) -> Result<(Vec<u8>, AdmissionGuard), IrCacheError> {
        if wire_lb > max_blob_bytes {
            return Err(IrCacheError::CapExceeded(format!(
                "Rust parsed wire lower bound {wire_lb} exceeds max_blob_bytes {max_blob_bytes}"
            )));
        }
        let _clone = crate::partition_driver::admit_working_set(
            gov,
            "rust-cache-dto-clone",
            &[(1, clone_working_bytes)],
        )
        .map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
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
                    enclosing_key: c.enclosing_key.to_string(),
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
                    local_types: c
                        .local_types
                        .iter()
                        .map(|(k, (v, d))| (k.to_string(), (v.to_string(), *d)))
                        .collect(),
                })
                .collect(),
            has_macro_or_cfg_unknown: p.has_macro_or_cfg_unknown,
            has_impl_or_trait: p.has_impl_or_trait,
            content_blake3: p.content_blake3.clone(),
            body_fp: p.body_fp.clone(),
            file_resolution_fp: p.file_resolution_fp.clone(),
        };
        let initial_scratch = (wire_lb / 4).clamp(64 * 1024, max_blob_bytes.max(64 * 1024));
        let res = encode_rkyv_admitted_with_prefix_guarded(
            &dto,
            &[],
            max_blob_bytes,
            wire_lb,
            initial_scratch,
            gov,
        );
        drop(dto);
        drop(_clone);
        res
    }

    pub(super) fn encode_resolved_owned<
        E: ResolverRows<PartitionEdge>,
        U: ResolverRows<UnresolvedReference>,
        D: ResolverKeys,
    >(
        mut r: ResolvedRustFile<E, U, D>,
        wire_lb: usize,
        spine_bytes: usize,
        max_blob_bytes: usize,
        gov: &mut ResourceGovernor,
    ) -> Result<(Vec<u8>, AdmissionGuard), IrCacheError> {
        use crate::partition_driver::try_collect_vec;
        const RES: &str = "rust-cache-dto-spine";
        let map_err = |e: ResourceBudgetError| IrCacheError::CapExceeded(e.to_string());
        if wire_lb > max_blob_bytes {
            return Err(IrCacheError::CapExceeded(format!(
                "Rust resolved wire lower bound {wire_lb} exceeds max_blob_bytes {max_blob_bytes}"
            )));
        }
        let _spine = crate::partition_driver::admit_working_set(
            gov,
            RES,
            &[(1, spine_bytes)],
        )
        .map_err(map_err)?;
        let raw_edges = r.edges.drain_into_vec().map_err(map_err)?;
        let edges = try_collect_vec(RES, raw_edges.into_iter(), IrEdgeDto::from_owned_partition_edge)
            .map_err(map_err)?;
        let raw_unresolved = r.unresolved_references.drain_into_vec().map_err(map_err)?;
        let unresolved_references =
            try_collect_vec(RES, raw_unresolved.into_iter(), Into::into).map_err(map_err)?;
        let forward_file_deps = r.forward_file_deps.drain_into_vec().map_err(map_err)?;
        let unresolved_waiters = r.unresolved_waiters.drain_into_vec().map_err(map_err)?;
        let probed_targets =
            try_collect_vec(RES, r.probed_targets.into_iter(), Into::into).map_err(map_err)?;
        let probed_mod_edges = r.probed_mod_edges.into_iter().collect();
        let dto = ResolvedRustFileDto {
            summary: r.summary.into(),
            nodes: r.nodes,
            edges,
            unresolved_references,
            forward_file_deps,
            unresolved_waiters,
            probed_targets,
            probed_mod_edges,
        };
        let initial_scratch = (wire_lb / 4).clamp(64 * 1024, max_blob_bytes.max(64 * 1024));
        let res = encode_rkyv_admitted_with_prefix_guarded(
            &dto,
            &[],
            max_blob_bytes,
            wire_lb,
            initial_scratch,
            gov,
        );
        drop(dto);
        drop(_spine);
        res
    }

    pub(super) fn encode_resolved<E: ResolverRows<PartitionEdge>, U: ResolverRows<UnresolvedReference>, D: ResolverKeys>(
        r: &ResolvedRustFile<E, U, D>,
    ) -> Result<Vec<u8>, IrCacheError> {
        let dto = ResolvedRustFileDto {
            summary: (&r.summary).into(),
            nodes: r.nodes.clone(),
            edges: r.edges.iter_rows().map(IrEdgeDto::from_partition_edge).collect(),
            unresolved_references: r.unresolved_references.iter_rows().map(Into::into).collect(),
            forward_file_deps: r.forward_file_deps.iter_rows().cloned().collect(),
            unresolved_waiters: r.unresolved_waiters.iter_rows().cloned().collect(),
            probed_targets: r.probed_targets.iter().map(Into::into).collect(),
            probed_mod_edges: r.probed_mod_edges.iter().cloned().collect(),
        };
        encode_rkyv(&dto)
    }

    #[cfg(any(test, feature = "compact-test-support"))]
    pub(super) fn decode_resolved(
        bytes: &[u8],
        max_blob: usize,
        max_total: usize,
        acc: &mut usize,
    ) -> Result<ResolvedRustFile, IrCacheError> {
        Ok(resolved_from_dto(decode_rkyv(bytes, max_blob, max_total, acc)?))
    }

    fn resolved_from_dto(d: ResolvedRustFileDto) -> ResolvedRustFile {
        ResolvedRustFile {
            summary: d.summary.into(),
            nodes: d.nodes,
            edges: d.edges.into_iter().map(IrEdgeDto::into_partition_edge).collect(),
            unresolved_references: d.unresolved_references.into_iter().map(Into::into).collect(),
            forward_file_deps: d.forward_file_deps.into_iter().collect(),
            unresolved_waiters: d.unresolved_waiters.into_iter().collect(),
            probed_targets: d.probed_targets.into_iter().map(Into::into).collect(),
            probed_mod_edges: d.probed_mod_edges.into_iter().collect(),
        }
    }

    pub(super) fn encode_cache_row<E: ResolverRows<PartitionEdge>, U: ResolverRows<UnresolvedReference>, D: ResolverKeys>(
        p: &ParsedRustFile, r: &ResolvedRustFile<E, U, D>,
    ) -> Result<ExportedPartitionFile, IrCacheError> {
        let has_glob = p.uses.iter().any(|u| u.is_glob);
        Ok(ExportedPartitionFile {
            rel_path: p.extraction.rel_path.clone(),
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
            forward_file_deps: r.forward_file_deps.iter_rows().cloned().collect(),
            dep_group: None,
            unresolved_waiter_keys: r.unresolved_waiters.iter_rows().cloned().collect(),
        })
    }

    pub(super) fn validate_cached_file(
        h: &HydratedPartitionFile,
        parsed: &ParsedRustFile,
        resolved: &ResolvedRustFile,
        effective_manifest_fp: &str,
    ) -> Result<(), IrCacheError> {
        if h.partition != "rust" {
            return Err(IrCacheError::IncompatiblePartition(format!(
                "hydrated rust entry '{}' has partition '{}'",
                h.rel_path, h.partition
            )));
        }
        let expected_file_res_fp = compute_rust_file_resolution_fp(
            &parsed.extraction,
            &parsed.mod_decls,
            &parsed.uses,
            &parsed.impls,
            parsed.has_macro_or_cfg_unknown,
            parsed.has_impl_or_trait,
        );
        let expected_res_fp =
            framed_blake3_128_pair(&expected_file_res_fp, effective_manifest_fp);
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
        let expected_completeness = if rust_is_approx(parsed) {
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
            if e.site_file != h.rel_path {
                return Err(IrCacheError::Integrity(format!(
                    "hydrated rust edge site_file mismatch for '{}': '{}' -> '{}' (site '{}')",
                    h.rel_path, e.src, e.dst, e.site_file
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
                    e.fields().kind == EdgeProvenanceKind::RustTraitImpl
                        && e.fields().relation == RelationKind::Inherits
                        && e.fields().confidence == e.fields().kind.expected_confidence()
                        && src_key.rel_path != h.rel_path
                        && src_key.rel_path.ends_with(".rs")
                        && resolved.forward_file_deps.contains(&src_key.rel_path);
                if !valid_foreign_trait_impl {
                    return Err(IrCacheError::Integrity(format!(
                        "hydrated rust edge ownership mismatch for '{}': '{}' -> '{}' ({:?}/{:?})",
                        h.rel_path, e.src, e.dst, e.fields().relation, e.fields().kind
                    )));
                }
            }
            if dst_key.rel_path != h.rel_path
                && e.fields().kind == EdgeProvenanceKind::RustTraitImpl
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
        Ok(())
    }

    crate::ir_cache::decode_heap_inline!(RustParseStatusDto);
    crate::ir_cache::decode_heap_struct! {
        ModDeclDto => ArchivedModDeclDto { name, path_attr, has_non_literal_path, cfg, line };
        UseDeclDto => ArchivedUseDeclDto { prefix, segments, local_alias, enclosing_container, is_glob, is_pub, cfg, line };
        ImplDeclDto => ArchivedImplDeclDto { trait_name, type_name, cfg, line };
        RustCallSiteDto => ArchivedRustCallSiteDto { enclosing_key, expr_kind, cfg, in_test_ctx, line, local_types };
        RustSymbolDto => ArchivedRustSymbolDto {
            key, name, container, qualified_name, kind, start_line, end_line, header_start_byte, decl_start_byte,
            decl_end_byte, name_start_byte, name_end_byte, identity_stability, has_parse_error, fingerprint, docstring,
            cfg_status, impl_trait,
        };
        RustFileExtractionDto => ArchivedRustFileExtractionDto { rel_path, module_name, parse_status, parse_error_count, symbols, capability };
        ParsedRustFileDto => ArchivedParsedRustFileDto {
            extraction, mod_decls, uses, impls, calls, has_macro_or_cfg_unknown, has_impl_or_trait, content_blake3,
            body_fp, file_resolution_fp,
        };
        ResolvedRustFileDto => ArchivedResolvedRustFileDto {
            summary, nodes, edges, unresolved_references, forward_file_deps, unresolved_waiters, probed_targets,
            probed_mod_edges,
        };
    }
    crate::ir_cache::decode_heap_enum! {
        CfgStatusDto => ArchivedCfgStatusDto { Unconditional, CfgTest, CfgUnknown(preds: Vec<String>) }
    }
    crate::ir_cache::decode_heap_enum! {
        RustCallKindDto => ArchivedRustCallKindDto {
            Path(path: String), Method { receiver: String, method: String }, MacroArgPath(path: String),
            UnsupportedMacro(name: String),
        }
    }

    /// Owned bytes `parsed_from_dto` allocates beyond the consumed DTO: the
    /// symbol, module, use, impl and call vectors, the shared `Arc<str>`
    /// copies of call keys and local types, and the local-type maps.
    /// `provider`: the provider summary converts no call sites.
    fn parsed_conversion_bytes_for(
        archived: &ArchivedParsedRustFileDto, acc: &mut crate::ir_cache::DecodeBytes, provider: bool,
    ) -> Result<(), ResourceBudgetError> {
        acc.rows::<RustSymbol>(archived.extraction.symbols.len())?;
        acc.rows::<ModDecl>(archived.mod_decls.len())?;
        acc.rows::<UseDecl>(archived.uses.len())?;
        acc.rows::<ImplDecl>(archived.impls.len())?;
        if provider {
            return Ok(());
        }
        acc.rows::<RustCallSite>(archived.calls.len())?;
        for call in archived.calls.iter() {
            acc.arc_text(call.enclosing_key.len())?;
            acc.collect_tree::<Arc<str>, (Arc<str>, bool)>(call.local_types.len())?;
            let mut types = Ok(());
            call.local_types.visit(|key, value| {
                types = acc.arc_text(key.len()).and_then(|()| acc.arc_text(value.0.len()));
                if types.is_ok() { std::ops::ControlFlow::Continue(()) } else { std::ops::ControlFlow::Break(()) }
            });
            types?;
        }
        Ok(())
    }

    fn parsed_conversion_bytes(
        archived: &ArchivedParsedRustFileDto, acc: &mut crate::ir_cache::DecodeBytes,
    ) -> Result<(), ResourceBudgetError> {
        parsed_conversion_bytes_for(archived, acc, false)
    }

    /// Owned bytes `decode_resolved` allocates beyond the consumed DTO: the
    /// edge, unresolved, dependency, waiter, probe and module-edge sets.
    fn resolved_conversion_bytes(
        archived: &ArchivedResolvedRustFileDto, acc: &mut crate::ir_cache::DecodeBytes,
    ) -> Result<(), ResourceBudgetError> {
        acc.collect_tree::<PartitionEdge, ()>(archived.edges.len())?;
        acc.collect_tree::<UnresolvedReference, ()>(archived.unresolved_references.len())?;
        acc.collect_tree::<String, ()>(archived.forward_file_deps.len())?;
        acc.collect_tree::<String, ()>(archived.unresolved_waiters.len())?;
        acc.collect_tree::<ProbedTarget, ()>(archived.probed_targets.len())?;
        acc.collect_tree::<(String, String), ()>(archived.probed_mod_edges.len())
    }

    /// Decodes a stored (`source == false`) or freshly encoded (`source ==
    /// true`) parsed payload under an exact archive-derived reservation.
    pub(super) fn decode_parsed_admitted(
        bytes: &[u8], max_blob: usize, max_total: usize, acc: &mut usize, gov: &mut ResourceGovernor, source: bool,
    ) -> Result<(ParsedRustFile, AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
        crate::ir_cache::decode_rkyv_admitted::<ParsedRustFileDto, _, _>(
            bytes, max_blob, max_total, acc, gov, "rust-cache-parsed", source, parsed_conversion_bytes, parsed_from_dto,
        )
    }

    pub(super) fn decode_resolved_admitted(
        bytes: &[u8], max_blob: usize, max_total: usize, acc: &mut usize, gov: &mut ResourceGovernor,
    ) -> Result<(ResolvedRustFile, AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
        crate::ir_cache::decode_rkyv_admitted::<ResolvedRustFileDto, _, _>(
            bytes, max_blob, max_total, acc, gov, "rust-cached-file", false, resolved_conversion_bytes,
            |d| Ok(resolved_from_dto(d)),
        )
    }

    /// Temporaries of `validate_cached_file`: the fingerprint recomputation
    /// (one canonical key, configuration label or `Debug` spelling at a time
    /// and the hex result), the second fingerprint, the normalized path, the
    /// ownership prefix, and one edge's parsed source and target keys.
    pub(super) fn validation_bytes(
        h: &HydratedPartitionFile, parsed: &ParsedRustFile, resolved: &ResolvedRustFile,
    ) -> Result<usize, ResourceBudgetError> {
        use crate::partition_driver::add_work;
        const RES: &str = "rust-cached-validation";
        let label = |cfg: &CfgStatus| -> Result<usize, ResourceBudgetError> {
            let CfgStatus::CfgUnknown(preds) = cfg else { return Ok(16) };
            let joined = preds.iter().try_fold(preds.len(), |n, p| add_work(n, p.len(), RES))?;
            let mut acc = crate::ir_cache::DecodeBytes::default();
            acc.add(joined)?;
            acc.grown_text(add_work(joined, 13, RES)?)?;
            Ok(acc.bytes())
        };
        let mut temp = 3 * 32usize;
        for symbol in &parsed.extraction.symbols {
            let key = symbol.key.canonical_parts().iter().try_fold(0usize, |n, part| add_work(n, part.len(), RES))?;
            temp = temp.max(key).max(label(&symbol.cfg_status)?);
        }
        for cfg in parsed.mod_decls.iter().map(|m| &m.cfg).chain(parsed.uses.iter().map(|u| &u.cfg)) {
            temp = temp.max(label(cfg)?);
        }
        let mut acc = crate::ir_cache::DecodeBytes::default();
        acc.add(temp)?;
        acc.grown_text(32)?;
        acc.grown_text(32)?;
        acc.grown_text(h.rel_path.len())?;
        acc.add(h.rel_path.len())?;
        acc.grown_text(add_work(h.rel_path.len(), 2, RES)?)?;
        let edge = resolved.edges.iter().map(|e| e.src.len().saturating_add(e.dst.len())).max().unwrap_or(0);
        acc.add(edge)?;
        Ok(acc.bytes())
    }

    /// `validate_cached_file` under an admission of its temporaries.
    pub(super) fn validate_cached_file_admitted(
        h: &HydratedPartitionFile, parsed: &ParsedRustFile, resolved: &ResolvedRustFile, effective_manifest_fp: &str,
        gov: &mut ResourceGovernor,
    ) -> Result<(), crate::ir_cache::CompactCacheLoadError> {
        let _validation = crate::ir_cache::admit_cache_working_set(
            gov, "rust-cached-validation", &[(1, validation_bytes(h, parsed, resolved)?)],
        )?;
        Ok(validate_cached_file(h, parsed, resolved, effective_manifest_fp)?)
    }

    /// Owned bytes the provider summary holds at once: the deserialized
    /// declaration fields and their conversion.
    fn archived_rust_provider_summary_bytes(
        a: &ArchivedParsedRustFileDto,
    ) -> Result<usize, crate::ir_cache::CompactCacheLoadError> {
        let mut acc = crate::ir_cache::DecodeBytes::default();
        acc.decoded::<RustFileExtractionDto>(&a.extraction)?;
        acc.decoded::<Vec<ModDeclDto>>(&a.mod_decls)?;
        acc.decoded::<Vec<UseDeclDto>>(&a.uses)?;
        acc.decoded::<Vec<ImplDeclDto>>(&a.impls)?;
        for text in [&a.content_blake3, &a.body_fp, &a.file_resolution_fp] {
            acc.text(text)?;
        }
        parsed_conversion_bytes_for(a, &mut acc, true)?;
        Ok(acc.bytes())
    }

    pub(super) fn read_provider_summary(
        bytes: &[u8], gov: &mut crate::resource::ResourceGovernor,
    ) -> Result<(ParsedRustFile, AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
        fn field<T>(
            archived: &impl rkyv::Deserialize<T, rkyv::api::high::HighDeserializer<rkyv::rancor::Error>>,
        ) -> Result<T, IrCacheError> {
            rkyv::deserialize::<T, rkyv::rancor::Error>(archived).map_err(|error| IrCacheError::Codec(error.to_string()))
        }

        // File fingerprints and cache compatibility depend on declarations and
        // configuration. Caller-local body sites can stay in the V2 archive.
        crate::ir_cache::with_checked_cache_archive_gov::<ParsedRustFileDto, _>(
            bytes, gov, "rust-parsed-cache", |archive, gov| {
                let summary_bytes = archived_rust_provider_summary_bytes(archive)?;
                let summary_guard = crate::ir_cache::admit_cache_working_set(
                    gov,
                    "rust-provider-summary",
                    &[(1, summary_bytes)],
                )?;
                let parsed = parsed_from_dto(ParsedRustFileDto {
                    extraction: field(&archive.extraction)?,
                    mod_decls: field(&archive.mod_decls)?,
                    uses: field(&archive.uses)?,
                    impls: field(&archive.impls)?,
                    calls: Vec::new(),
                    has_macro_or_cfg_unknown: field(&archive.has_macro_or_cfg_unknown)?,
                    has_impl_or_trait: field(&archive.has_impl_or_trait)?,
                    content_blake3: field(&archive.content_blake3)?,
                    body_fp: field(&archive.body_fp)?,
                    file_resolution_fp: field(&archive.file_resolution_fp)?,
                })?;
                Ok((parsed, summary_guard))
            },
        )
    }

    pub(crate) fn emit_cached_rust(
        rows: &[HydratedPartitionFile],
        manifest_fp: &str,
        limits: priornoesis_storage::IrCacheLimits,
        sink: &mut crate::compact_ir::CompactGraphSink,
        mut relationships: Option<&mut crate::partition_driver::DependencySink>,
        gov: &mut crate::resource::ResourceGovernor,
    ) -> Result<(), crate::ir_cache::CompactCacheLoadError> {
        use crate::partition_driver::{compact_error, visit_borrowed_declarations};
        use crate::workspace_ir::PartitionKind;

        let mut decoded = 0usize;
        for row in rows {
            let (resolved, _resolved_guard) = {
                let resolved_bytes = row.resolved_payload_admitted(limits, gov)?;
                decode_resolved_admitted(&resolved_bytes, limits.max_blob_bytes,
                    limits.max_total_hydrated_bytes, &mut decoded, gov)?
            };
            if let Some(deps) = relationships.as_deref_mut() {
                for edge in &resolved.edges {
                    sink.emit_partition_edge(edge, gov).map_err(compact_error)?;
                }
                for reference in &resolved.unresolved_references {
                    sink.emit_unresolved(reference, gov).map_err(compact_error)?;
                }
                deps.emit(sink, PartitionKind::Rust, &row.rel_path,
                    resolved.forward_file_deps.iter().map(String::as_str),
                    resolved.unresolved_waiters.iter().map(String::as_str), true, gov)?;
            } else {
                {
                    let parsed_bytes = row.parsed_payload_admitted(limits, gov)?;
                    decoded = decoded.checked_add(parsed_bytes.len()).filter(|&total| {
                        parsed_bytes.len() <= limits.max_blob_bytes && total <= limits.max_total_hydrated_bytes
                    }).ok_or_else(|| IrCacheError::CapExceeded("rust parsed cache exceeds byte cap".into()))?;
                    let (parsed, _parsed_guard) = read_provider_summary(&parsed_bytes, gov)?;
                    validate_cached_file_admitted(row, &parsed, &resolved, manifest_fp, gov)?;
                }
                let file = sink.emit_file(&resolved.summary, gov).map_err(compact_error)?;
                visit_borrowed_declarations(
                    &resolved.nodes, |node| node.canonical_key.as_str(), gov,
                    |key, node, gov| sink.emit_node_fields(file, key, node.compact_fields(), gov).map_err(compact_error),
                )?;
            }
        }
        Ok(())
    }

    #[cfg(any(test, feature = "compact-test-support"))]
    impl RustGraphBuilder {
        pub(crate) fn export_cache_entries(
            &self,
        ) -> Result<Vec<ExportedPartitionFile>, IrCacheError> {
            self.files.values()
                .map(|entry| encode_cache_row(&entry.parsed, &entry.resolved))
                .collect()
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
                let parsed = decode_parsed(&h.parsed_payload, max_blob, max_total, decoded_acc)?;
                let resolved =
                    decode_resolved(&h.resolved_payload, max_blob, max_total, decoded_acc)?;
                validate_cached_file(h, &parsed, &resolved, &effective_manifest_fp)?;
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
        enclosing_key: &Arc<str>,
        cfg: &CfgStatus,
        in_test_ctx: bool,
        local_types: &mut BTreeMap<Arc<str>, (Arc<str>, bool)>,
        calls: &mut Vec<RustCallSite>,
        has_macro_or_cfg_unknown: &mut bool,
        macro_parser: &mut Parser,
        macro_parse_counter: &mut u64,
    ) {
        let line = node.start_position().row as u32 + 1;
        match node.kind() {
            "let_declaration" => {
                if let Some(pat) = node.child_by_field_name("pattern") {
                    let var: Arc<str> = Arc::from(node_str(pat, src).trim());
                    if let Some(ty) = node.child_by_field_name("type") {
                        if let Some((tname, is_dyn)) = strip_ty_base(node_str(ty, src)) {
                            local_types.insert(var, (Arc::from(tname), is_dyn));
                        }
                    } else if let Some(val) = node.child_by_field_name("value") {
                        if val.kind() == "identifier" {
                            local_types.insert(var, (Arc::from(node_str(val, src).trim()), false));
                        } else if val.kind() == "struct_expression" {
                            if let Some(sn) = val.child_by_field_name("name") {
                                if let Some((tname, _)) = strip_ty_base(node_str(sn, src)) {
                                    local_types.insert(var, (Arc::from(tname), false));
                                }
                            }
                        } else if val.kind() == "call_expression" {
                            if let Some(func) = val.child_by_field_name("function") {
                                let ft = node_str(func, src).trim();
                                if let Some((ty_part, _)) = ft.rsplit_once("::") {
                                    if let Some((tname, _)) = strip_ty_base(ty_part) {
                                        local_types.insert(var, (Arc::from(tname), false));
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
                                enclosing_key: Arc::clone(enclosing_key),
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
                            enclosing_key: Arc::clone(enclosing_key),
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
                                enc: &Arc<str>,
                                cfg: &CfgStatus,
                                in_test: bool,
                                ltypes: &BTreeMap<Arc<str>, (Arc<str>, bool)>,
                                line: u32,
                                out: &mut Vec<RustCallSite>,
                            ) {
                                if n.kind() == "call_expression" {
                                    if let Some(f) = n.child_by_field_name("function") {
                                        let ft = node_str(f, wsrc).trim().to_string();
                                        out.push(RustCallSite {
                                            enclosing_key: Arc::clone(enc),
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
                        enclosing_key: Arc::clone(enclosing_key),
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
        assert_eq!(IR_CODEC_VERSION, 3);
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
        let enc_test: Arc<str> = Arc::from("src/lib.rs::outer#function");
        ref_collect_rust_calls_in_body(
            body,
            bytes,
            &enc_test,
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
            &enc_test,
            &CfgStatus::Unconditional,
            false,
            &mut lt_opt,
            &mut calls_opt,
            &mut mac_opt,
            &mut mp_opt,
            &mut cnt_opt,
            false,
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
                expected_dep_group: e.dep_group,
                expected_waiter_keys: e.unresolved_waiter_keys,
                row_guard: None,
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
            let mut tam: Vec<HydratedPartitionFile> = hydrated
                .iter()
                .map(HydratedPartitionFile::clone_unguarded_for_test)
                .collect();
            let mut res_b = decode_b(&tam);
            let mut new_edges = BTreeSet::new();
            for mut e in std::mem::take(&mut res_b.edges) {
                if e.src == "src/a.rs::Foo#struct" {
                    e.set_classification(
                        e.fields().relation, EdgeProvenanceKind::RustPathCall,
                        EdgeProvenanceKind::RustPathCall.expected_confidence(),
                    );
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
            let mut tam: Vec<HydratedPartitionFile> = hydrated
                .iter()
                .map(HydratedPartitionFile::clone_unguarded_for_test)
                .collect();
            let mut res_b = decode_b(&tam);
            let mut new_edges = BTreeSet::new();
            for mut e in std::mem::take(&mut res_b.edges) {
                if e.src == "src/a.rs::Foo#struct" {
                    e.set_classification(RelationKind::Calls, e.fields().kind, e.fields().confidence);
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
            let mut tam: Vec<HydratedPartitionFile> = hydrated
                .iter()
                .map(HydratedPartitionFile::clone_unguarded_for_test)
                .collect();
            let mut res_b = decode_b(&tam);
            let mut new_edges = BTreeSet::new();
            for mut e in std::mem::take(&mut res_b.edges) {
                if e.src == "src/a.rs::Foo#struct" {
                    e.site_file = "src/a.rs".to_string();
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
            let mut tam: Vec<HydratedPartitionFile> = hydrated
                .iter()
                .map(HydratedPartitionFile::clone_unguarded_for_test)
                .collect();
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

mod compact_driver {
    use super::*;
    use crate::compact_ir::CompactGraphSink;
    use crate::export_index::{FileExportSummaries, SummaryCapacity};
    use crate::ir_cache::CacheRowVisitor;
    use crate::partition_driver::{
        admit_partition_index, admit_working_set, compact_error, declaration_file,
        DependencySink, LanguagePartitionDriver, PartitionManifests, RustBatchScratch, SourceBatch, SourceBatches,
    };
    use crate::publish::PublishError;
    use crate::resource::{AdmissionGuard, ResourceGovernor};
    use crate::workspace_ir::PartitionKind;
    use std::mem::size_of;

    struct CrateInputs {
        paths: BTreeSet<String>,
        fingerprint: String,
        crates: CargoPackages,
        _dependencies: Option<AdmissionGuard>,
        _admission: AdmissionGuard,
    }

    #[derive(Default)]
    pub(crate) struct RustPartitionDriver {
        parser: Option<Parser>,
        inputs: Option<CrateInputs>,
        exports: FileExportSummaries<ParsedRustFile>,
    }

    fn tree_row<K, V>() -> usize {
        12 * (size_of::<(K, V)>() + size_of::<usize>()) + 128
    }

    fn cfg_bytes(bytes: &mut SummaryCapacity, cfg: &CfgStatus) -> Result<(), ResourceBudgetError> {
        if let CfgStatus::CfgUnknown(predicates) = cfg {
            bytes.strings(predicates)?;
        }
        Ok(())
    }

    fn summary_capacity(pf: &ParsedRustFile) -> Result<SummaryCapacity, ResourceBudgetError> {
        let mut bytes = SummaryCapacity::default();
        let ext = &pf.extraction;
        bytes.texts([&ext.rel_path, &ext.module_name, &pf.content_blake3, &pf.body_fp, &pf.file_resolution_fp])?;
        bytes.texts([&ext.capability.language, &ext.capability.parse_status,
            &ext.capability.symbol_resolution, &ext.capability.call_graph])?;
        bytes.rows(&ext.symbols)?;
        for sym in &ext.symbols {
            bytes.key(&sym.key)?;
            bytes.texts([&sym.name, &sym.qualified_name, &sym.kind])?;
            bytes.texts(sym.container.iter().chain(&sym.impl_trait))?;
            bytes.fingerprint(&sym.fingerprint)?;
            cfg_bytes(&mut bytes, &sym.cfg_status)?;
        }
        bytes.rows(&pf.mod_decls)?;
        for item in &pf.mod_decls {
            bytes.text(&item.name)?;
            bytes.texts(&item.path_attr)?;
            cfg_bytes(&mut bytes, &item.cfg)?;
        }
        Ok(bytes)
    }

    fn crate_inputs(
        batches: &SourceBatches<'_>, gov: &mut ResourceGovernor,
    ) -> Result<CrateInputs, PublishError> {
        const RESOURCE: &str = "rust-crate-inputs";
        let manifests = PartitionManifests::load(batches, gov, is_rust_manifest,
            |path| path.trim().trim_start_matches("./"))?;
        let mut paths = SummaryCapacity::default();
        for entry in batches.entries(PartitionKind::Rust) {
            paths.add(tree_row::<String, ()>() + 2 * size_of::<String>())?;
            paths.text(&entry.rel_path)?;
        }
        // Cargo may retain all parsed manifests while checking workspace
        // membership and dependency path declarations.
        let parsed_bytes = manifests.parse_working_bytes()?;
        let _parser = admit_working_set(gov, RESOURCE, &[(1, parsed_bytes), (1, paths.bytes())])?;
        let admission = admit_partition_index(gov, RESOURCE, &[
            (1, parsed_bytes), (1, paths.bytes()), (manifests.iter().len().max(1), tree_row::<String, CratePkg>()),
        ])?;
        let paths = batches.entries(PartitionKind::Rust).map(|entry| entry.rel_path.clone()).collect();
        let (crates, dependencies) = discover_crates(&paths, manifests.iter(), Some(gov))?;
        let fingerprint = compute_effective_rust_manifest_fp(manifests.iter());
        Ok(CrateInputs { paths, fingerprint, crates, _dependencies: dependencies, _admission: admission })
    }

    fn topology_bytes(files: &FileExportSummaries<ParsedRustFile>) -> Result<SummaryCapacity, ResourceBudgetError> {
        let longest = files.iter().map(|(path, _)| path.len()).max().unwrap_or(0);
        let mut bytes = SummaryCapacity::default();
        for (path, pf) in files.iter() {
            // File ownership, target class, crate root and parent maps. The
            // ambiguity and child tables also own one row per mod declaration.
            bytes.add(4 * tree_row::<String, String>() + 4 * longest)?;
            bytes.text(path)?;
            for decl in &pf.mod_decls {
                bytes.add(tree_row::<(String, String), String>() + 3 * size_of::<String>() + 3 * longest)?;
                bytes.text(&decl.name)?;
                bytes.texts(&decl.path_attr)?;
            }
        }
        Ok(bytes)
    }

    #[cfg(test)]
    thread_local! {
        static INJECT_BATCH_PANIC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    #[cfg(test)]
    pub(crate) const COMPACT_BATCH_PANIC: &str = "injected compact Rust batch panic";

    #[cfg(test)]
    pub(crate) fn with_test_rust_batch_panic<T>(operation: impl FnOnce() -> T) -> T {
        struct Reset(bool);
        impl Drop for Reset {
            fn drop(&mut self) {
                INJECT_BATCH_PANIC.set(self.0);
            }
        }
        let _reset = Reset(INJECT_BATCH_PANIC.replace(true));
        operation()
    }

    impl RustPartitionDriver {
        fn parse(
            &mut self, batch: &SourceBatch<'_>, scratch: &mut RustBatchScratch, compact_receiver_types: bool,
        ) -> Result<ParsedRustFile, ResourceBudgetError> {
            let mut body_hash_buf = Vec::new();
            let parsed = parse_rust_file_with_syntax(
                &batch.entry.rel_path, batch.bytes(), &mut self.parser,
                &mut 0, &mut 0, &mut 0, &mut 0, &mut body_hash_buf,
                &mut |_| crate::rust_lang::new_rust_parser(), compact_receiver_types, Some(scratch),
                |tree, scratch| scratch.admit_syntax(tree.root_node(), |site| match site.kind() {
                    "function_item" | "struct_item" | "enum_item" | "trait_item" | "type_item"
                    | "const_item" | "static_item" | "mod_item" =>
                        size_of::<crate::rust_lang::RustSymbol>() + size_of::<crate::compact_ir::CompactNodeFields<'_>>() + size_of::<ModDecl>(),
                    "use_declaration" | "use_as_clause" | "use_wildcard" => size_of::<UseDecl>(),
                    "use_list" => site.named_child_count() * size_of::<UseDecl>(),
                    "impl_item" => size_of::<ImplDecl>(),
                    "call_expression" | "macro_invocation" =>
                        size_of::<RustCallSite>() + tree_row::<Arc<str>, (Arc<str>, bool)>(),
                    "let_declaration" | "parameter" | "constrained_type_parameter" =>
                        size_of::<(Arc<str>, (Arc<str>, bool))>(),
                    "attribute_item" => size_of::<Node<'_>>(),
                    _ => 0,
                }, |kind| matches!(kind, "scoped_identifier" | "field_expression" | "token_tree"
                    | "generic_type" | "attribute" | "reference_type")),
            )?;
            if let Some(parser) = &mut self.parser {
                parser.reset();
            }
            #[cfg(test)]
            if INJECT_BATCH_PANIC.replace(false) {
                std::panic::panic_any(COMPACT_BATCH_PANIC);
            }
            Ok(parsed)
        }
    }

    fn rust_min_str_heap(s: &str) -> usize {
        if s.is_empty() { 0 } else { s.len().max(16) }
    }

    fn rust_parsed_wire_lower_bound(parsed: &ParsedRustFile) -> Result<usize, ResourceBudgetError> {
        use crate::partition_driver::{add_work, rkyv_str_wire_lower_bound};
        const RESOURCE: &str = "rust-cache-encode";
        let add = |acc: usize, n: usize| add_work(acc, n, RESOURCE);
        let mut wire = 64usize;
        wire = add(wire, rkyv_str_wire_lower_bound(&parsed.extraction.rel_path))?;
        wire = add(wire, rkyv_str_wire_lower_bound(&parsed.extraction.module_name))?;
        wire = add(wire, rkyv_str_wire_lower_bound(&parsed.extraction.capability.language))?;
        wire = add(wire, rkyv_str_wire_lower_bound(&parsed.extraction.capability.parse_status))?;
        wire = add(wire, rkyv_str_wire_lower_bound(&parsed.extraction.capability.symbol_resolution))?;
        wire = add(wire, rkyv_str_wire_lower_bound(&parsed.extraction.capability.call_graph))?;
        for sym in &parsed.extraction.symbols {
            wire = add(wire, 80)?;
            for part in sym.key.canonical_parts() {
                wire = add(wire, rkyv_str_wire_lower_bound(part))?;
            }
            wire = add(wire, rkyv_str_wire_lower_bound(&sym.name))?;
            wire = add(wire, rkyv_str_wire_lower_bound(&sym.qualified_name))?;
            if let Some(c) = sym.container.as_deref() {
                wire = add(wire, rkyv_str_wire_lower_bound(c))?;
            }
            if let Some(d) = sym.docstring.as_deref() {
                wire = add(wire, rkyv_str_wire_lower_bound(d))?;
            }
            if let Some(t) = sym.impl_trait.as_deref() {
                wire = add(wire, rkyv_str_wire_lower_bound(t))?;
            }
        }
        for m in &parsed.mod_decls {
            wire = add(wire, 16 + rkyv_str_wire_lower_bound(&m.name))?;
            if let Some(p) = m.path_attr.as_deref() {
                wire = add(wire, rkyv_str_wire_lower_bound(p))?;
            }
        }
        for u in &parsed.uses {
            wire = add(wire, 24 + rkyv_str_wire_lower_bound(&u.prefix) + rkyv_str_wire_lower_bound(&u.local_alias))?;
            for seg in &u.segments {
                wire = add(wire, rkyv_str_wire_lower_bound(seg))?;
            }
            if let Some(c) = u.enclosing_container.as_deref() {
                wire = add(wire, rkyv_str_wire_lower_bound(c))?;
            }
        }
        for i in &parsed.impls {
            wire = add(wire, 16 + rkyv_str_wire_lower_bound(&i.type_name))?;
            if let Some(t) = i.trait_name.as_deref() {
                wire = add(wire, rkyv_str_wire_lower_bound(t))?;
            }
        }
        for c in &parsed.calls {
            wire = add(wire, 24 + rkyv_str_wire_lower_bound(&c.enclosing_key))?;
            match &c.expr_kind {
                RustCallKind::Path(s) | RustCallKind::MacroArgPath(s) | RustCallKind::UnsupportedMacro(s) => {
                    wire = add(wire, rkyv_str_wire_lower_bound(s))?;
                }
                RustCallKind::Method { receiver, method } => {
                    wire = add(wire, rkyv_str_wire_lower_bound(receiver) + rkyv_str_wire_lower_bound(method))?;
                }
            }
            for (k, (v, _)) in &c.local_types {
                wire = add(wire, 20 + rkyv_str_wire_lower_bound(k) + rkyv_str_wire_lower_bound(v))?;
            }
        }
        wire = add(wire, rkyv_str_wire_lower_bound(&parsed.content_blake3))?;
        wire = add(wire, rkyv_str_wire_lower_bound(&parsed.body_fp))?;
        add(wire, rkyv_str_wire_lower_bound(&parsed.file_resolution_fp))
    }

    fn rust_resolved_wire_lower_bound<
        E: ResolverRows<PartitionEdge>,
        U: ResolverRows<UnresolvedReference>,
        D: ResolverKeys,
    >(
        resolved: &ResolvedRustFile<E, U, D>,
    ) -> Result<usize, ResourceBudgetError> {
        use crate::partition_driver::{add_work, rkyv_str_wire_lower_bound};
        const RESOURCE: &str = "rust-cache-encode";
        let add = |acc: usize, n: usize| add_work(acc, n, RESOURCE);
        let mut wire = 64usize;
        wire = add(wire, rkyv_str_wire_lower_bound(&resolved.summary.rel_path))?;
        wire = add(wire, rkyv_str_wire_lower_bound(&resolved.summary.module_name))?;
        wire = add(wire, rkyv_str_wire_lower_bound(&resolved.summary.content_blake3))?;
        wire = add(wire, rkyv_str_wire_lower_bound(&resolved.summary.body_fp))?;
        wire = add(wire, rkyv_str_wire_lower_bound(&resolved.summary.resolution_fp))?;
        for node in &resolved.nodes {
            wire = add(wire, 64)?;
            wire = add(wire, rkyv_str_wire_lower_bound(&node.canonical_key))?;
            wire = add(wire, rkyv_str_wire_lower_bound(&node.file_path))?;
            wire = add(wire, rkyv_str_wire_lower_bound(&node.module_name))?;
            if let Some(c) = node.container.as_deref() {
                wire = add(wire, rkyv_str_wire_lower_bound(c))?;
            }
            wire = add(wire, rkyv_str_wire_lower_bound(&node.name))?;
            wire = add(wire, rkyv_str_wire_lower_bound(&node.qualified_name))?;
            wire = add(wire, rkyv_str_wire_lower_bound(&node.kind))?;
            if let Some(fp) = node.ast_v2_fp.as_deref() {
                wire = add(wire, rkyv_str_wire_lower_bound(fp))?;
            }
            wire = add(wire, rkyv_str_wire_lower_bound(&node.resolution_fp))?;
            if let Some(d) = node.docstring.as_deref() {
                wire = add(wire, rkyv_str_wire_lower_bound(d))?;
            }
        }
        for edge in resolved.edges.iter_rows() {
            let f = edge.fields();
            wire = add(wire, 40 + rkyv_str_wire_lower_bound(f.src) + rkyv_str_wire_lower_bound(f.dst) + rkyv_str_wire_lower_bound(f.site_file))?;
            for ev in f.evidence {
                wire = add(wire, rkyv_str_wire_lower_bound(ev))?;
            }
        }
        for u in resolved.unresolved_references.iter_rows() {
            wire = add(wire, 24 + rkyv_str_wire_lower_bound(&u.file) + rkyv_str_wire_lower_bound(&u.raw_target))?;
            if let Some(e) = u.enclosing_symbol.as_deref() {
                wire = add(wire, rkyv_str_wire_lower_bound(e))?;
            }
            match &u.reason {
                UnresolvedRefReason::AmbiguousTarget { candidates }
                | UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates } => {
                    for c in candidates {
                        wire = add(wire, rkyv_str_wire_lower_bound(c))?;
                    }
                }
                UnresolvedRefReason::UnsupportedBuildConfig { detail } => {
                    wire = add(wire, rkyv_str_wire_lower_bound(detail))?;
                }
                _ => {}
            }
        }
        for dep in resolved.forward_file_deps.iter_rows() {
            wire = add(wire, rkyv_str_wire_lower_bound(dep))?;
        }
        for w in resolved.unresolved_waiters.iter_rows() {
            wire = add(wire, rkyv_str_wire_lower_bound(w))?;
        }
        for p in &resolved.probed_targets {
            wire = add(wire, 12 + rkyv_str_wire_lower_bound(&p.specifier) + rkyv_str_wire_lower_bound(&p.probed_rel_path))?;
        }
        for (a, b) in &resolved.probed_mod_edges {
            wire = add(wire, rkyv_str_wire_lower_bound(a) + rkyv_str_wire_lower_bound(b))?;
        }
        Ok(wire)
    }

    fn rust_parsed_dto_spine_bytes(parsed: &ParsedRustFile) -> Result<usize, ResourceBudgetError> {
        use crate::partition_driver::{add_work, mul_work};
        const RESOURCE: &str = "rust-cache-dto-spine";
        const BTREE_LEAF_FLOOR: usize = 640;
        let mut total = mul_work(parsed.extraction.symbols.len(), 320, RESOURCE)?;
        total = add_work(total, mul_work(parsed.mod_decls.len(), 96, RESOURCE)?, RESOURCE)?;
        total = add_work(total, mul_work(parsed.uses.len(), 128, RESOURCE)?, RESOURCE)?;
        total = add_work(total, mul_work(parsed.impls.len(), 96, RESOURCE)?, RESOURCE)?;
        total = add_work(total, mul_work(parsed.calls.len(), 128, RESOURCE)?, RESOURCE)?;
        for c in &parsed.calls {
            total = add_work(total, rust_min_str_heap(&c.enclosing_key), RESOURCE)?;
            if !c.local_types.is_empty() {
                total = add_work(total, BTREE_LEAF_FLOOR, RESOURCE)?;
                for (k, (v, _)) in &c.local_types {
                    total = add_work(
                        total,
                        tree_row::<String, (String, bool)>() + rust_min_str_heap(k) + rust_min_str_heap(v),
                        RESOURCE,
                    )?;
                }
            }
        }
        Ok(total)
    }

    fn rust_resolved_dto_spine_bytes<
        E: ResolverRows<PartitionEdge>,
        U: ResolverRows<UnresolvedReference>,
        D: ResolverKeys,
    >(
        resolved: &ResolvedRustFile<E, U, D>,
    ) -> Result<usize, ResourceBudgetError> {
        use crate::partition_driver::{add_work, mul_work};
        const RESOURCE: &str = "rust-cache-dto-spine";
        let mut total = mul_work(
            resolved.edges.iter_rows().len(),
            std::mem::size_of::<crate::ir_cache::IrEdgeDto>(),
            RESOURCE,
        )?;
        total = add_work(
            total,
            mul_work(
                resolved.unresolved_references.iter_rows().len(),
                std::mem::size_of::<crate::ir_cache::UnresolvedReferenceDto>(),
                RESOURCE,
            )?,
            RESOURCE,
        )?;
        total = add_work(
            total,
            mul_work(
                resolved.forward_file_deps.iter_rows().len() + resolved.unresolved_waiters.iter_rows().len(),
                size_of::<String>(),
                RESOURCE,
            )?,
            RESOURCE,
        )?;
        total = add_work(
            total,
            mul_work(resolved.probed_targets.len(), std::mem::size_of::<crate::ir_cache::ProbedTargetDto>(), RESOURCE)?,
            RESOURCE,
        )?;
        add_work(
            total,
            mul_work(resolved.probed_mod_edges.len(), size_of::<(String, String)>(), RESOURCE)?,
            RESOURCE,
        )
    }

    fn rust_parsed_clone_working_bytes(parsed: &ParsedRustFile) -> Result<usize, ResourceBudgetError> {
        use crate::partition_driver::{add_work, mul_work};
        const RESOURCE: &str = "rust-cache-dto-clone";
        let add = |acc: usize, n: usize| add_work(acc, n, RESOURCE);
        let mut total = rust_parsed_dto_spine_bytes(parsed)?;
        total = add(
            total,
            rust_min_str_heap(&parsed.extraction.rel_path)
                + rust_min_str_heap(&parsed.extraction.module_name)
                + rust_min_str_heap(&parsed.content_blake3)
                + rust_min_str_heap(&parsed.body_fp)
                + rust_min_str_heap(&parsed.file_resolution_fp),
        )?;
        for sym in &parsed.extraction.symbols {
            for part in sym.key.canonical_parts() {
                total = add(total, rust_min_str_heap(part))?;
            }
            total = add(
                total,
                rust_min_str_heap(&sym.name)
                    + rust_min_str_heap(&sym.qualified_name)
                    + rust_min_str_heap(&sym.kind)
                    + sym.container.as_deref().map_or(0, rust_min_str_heap)
                    + sym.docstring.as_deref().map_or(0, rust_min_str_heap)
                    + sym.impl_trait.as_deref().map_or(0, rust_min_str_heap),
            )?;
        }
        for u in &parsed.uses {
            total = add(
                total,
                rust_min_str_heap(&u.prefix)
                    + rust_min_str_heap(&u.local_alias)
                    + u.enclosing_container.as_deref().map_or(0, rust_min_str_heap)
                    + mul_work(u.segments.len(), size_of::<String>(), RESOURCE)?,
            )?;
            for seg in &u.segments {
                total = add(total, rust_min_str_heap(seg))?;
            }
        }
        for c in &parsed.calls {
            match &c.expr_kind {
                RustCallKind::Path(s) | RustCallKind::MacroArgPath(s) | RustCallKind::UnsupportedMacro(s) => {
                    total = add(total, rust_min_str_heap(s))?;
                }
                RustCallKind::Method { receiver, method } => {
                    total = add(total, rust_min_str_heap(receiver) + rust_min_str_heap(method))?;
                }
            }
        }
        Ok(total)
    }

    fn rust_export_meta_bytes<
        E: ResolverRows<PartitionEdge>,
        U: ResolverRows<UnresolvedReference>,
        D: ResolverKeys,
    >(
        parsed: &ParsedRustFile,
        resolved: &ResolvedRustFile<E, U, D>,
    ) -> Result<usize, ResourceBudgetError> {
        use crate::partition_driver::add_work;
        const RESOURCE: &str = "rust-cache-export-meta";
        let add = |acc: usize, n: usize| add_work(acc, n, RESOURCE);
        let mut total = rust_min_str_heap(&parsed.extraction.rel_path)
            + rust_min_str_heap(&parsed.content_blake3)
            + rust_min_str_heap(&parsed.body_fp)
            + rust_min_str_heap(&parsed.file_resolution_fp)
            + rust_min_str_heap(&resolved.summary.resolution_fp)
            + rust_min_str_heap(parsed.extraction.parse_status.as_str());
        if resolved.forward_file_deps.iter_rows().len() > 0 {
            total = add(total, 640)?;
            for d in resolved.forward_file_deps.iter_rows() {
                total = add(total, tree_row::<String, ()>() + rust_min_str_heap(d))?;
            }
        }
        if resolved.unresolved_waiters.iter_rows().len() > 0 {
            total = add(total, 640)?;
            for w in resolved.unresolved_waiters.iter_rows() {
                total = add(total, tree_row::<String, ()>() + rust_min_str_heap(w))?;
            }
        }
        Ok(total)
    }

    fn retain_provider_summary(parsed: &mut ParsedRustFile) {
        parsed.calls = Vec::new();
        parsed.uses = Vec::new();
        parsed.impls = Vec::new();
        for sym in &mut parsed.extraction.symbols {
            sym.docstring = None;
        }
    }

    fn rust_lookup_capacity(
        exports: &FileExportSummaries<ParsedRustFile>,
    ) -> Result<SummaryCapacity, ResourceBudgetError> {
        let mut lookup = SummaryCapacity::default();
        for (path, file) in exports.iter() {
            lookup.add(tree_row::<String, ()>())?;
            lookup.text(path)?;
            for sym in &file.extraction.symbols {
                lookup.add(2 * size_of::<String>() + size_of::<&crate::rust_lang::RustSymbol>())?;
                lookup.key(&sym.key)?;
            }
        }
        Ok(lookup)
    }

    pub(crate) fn resolve_cached_rust_edits(
        rows: &mut Vec<crate::ir_cache::HydratedPartitionFile>,
        batches: &SourceBatches<'_>,
        old_manifests: &BTreeMap<String, Vec<u8>>,
        limits: priornoesis_storage::IrCacheLimits,
        gov: &mut ResourceGovernor,
    ) -> Result<(usize, usize, String), crate::ir_cache::CompactCacheLoadError> {
        use crate::ir_cache::CachedEditClosure;
        use cache_codec::{decode_parsed_admitted, decode_resolved_admitted, read_provider_summary, validate_cached_file_admitted};

        let inputs = crate_inputs(batches, gov)?;
        let old_manifest_fp = compute_effective_rust_manifest_fp(old_manifests);
        let previous = crate::ir_cache::rebuild_partition_rows(rows, batches, crate::workspace_ir::PartitionKind::Rust);
        let mut path_capacity = SummaryCapacity::default();
        for row in &previous {
            path_capacity.add(tree_row::<String, ()>())?;
            path_capacity.text(&row.rel_path)?;
        }
        let _plan = admit_working_set(gov, "rust-cache-edit-plan", &[
            (1, path_capacity.bytes()),
            (previous.len(), size_of::<&str>() + tree_row::<u32, ()>() * 2),
            (inputs.paths.len(), size_of::<&str>() + size_of::<crate::ir_cache::HydratedPartitionFile>()
                + 4 * tree_row::<usize, ()>() + tree_row::<usize, (Vec<u8>, AdmissionGuard)>()),
        ])?;
        let old_paths: Vec<_> = previous.iter().map(|row| row.rel_path.as_str()).collect();
        let new_paths: Vec<_> = inputs.paths.iter().map(String::as_str).collect();
        let mut closure = CachedEditClosure::new(&previous, &old_paths, &new_paths, gov)?;
        let old_source_set: BTreeSet<_> = old_paths.iter().map(|path| (*path).to_owned()).collect();
        let mut old_exports = FileExportSummaries::default();
        let mut decoded = 0;
        for row in &previous {
            let (resolved, _resolved_guard) = {
                let resolved_bytes = row.resolved_payload_admitted(limits, gov)?;
                decode_resolved_admitted(&resolved_bytes, limits.max_blob_bytes,
                    limits.max_total_hydrated_bytes, &mut decoded, gov)?
            };
            let (mut parsed, _parsed_guard) = {
                let parsed_bytes = row.parsed_payload_admitted(limits, gov)?;
                read_provider_summary(&parsed_bytes, gov)?
            };
            validate_cached_file_admitted(row, &parsed, &resolved, &old_manifest_fp, gov)?;
            retain_provider_summary(&mut parsed);
            parsed.extraction.symbols = Vec::new();
            let capacity = summary_capacity(&parsed)?;
            old_exports.insert(parsed, |row| std::borrow::Cow::Borrowed(row.extraction.rel_path.as_str()), capacity, gov)?;
            drop(_parsed_guard);
        }
        let old_topology_bytes = topology_bytes(&old_exports)?.bytes();
        let manifest_units = old_manifests.iter().filter(|(path, _)| is_rust_manifest(path))
            .map(|(_, bytes)| (bytes.len(), bytes.iter().filter(|&&byte| matches!(byte,
                b',' | b':' | b'[' | b'{' | b'=' | b'\n')).count()));
        let mut manifest_capacity = SummaryCapacity::default();
        for (text, rows) in manifest_units {
            manifest_capacity.add(text)?;
            manifest_capacity.add(crate::partition_driver::mul_work(rows, 192, "rust-cache-crates")?)?;
            manifest_capacity.add(tree_row::<String, CratePkg>())?;
        }
        let old_crates_bytes = crate::partition_driver::add_work(
            manifest_capacity.bytes(), path_capacity.bytes(), "rust-cache-crates",
        )?;
        let _old_topology = admit_partition_index(gov, "rust-cached-topology", &[
            (1, old_topology_bytes), (1, old_crates_bytes),
        ])?;
        let old_topology = {
            let _queue = admit_working_set(gov, "rust-cached-topology", &[
                (1, old_topology_bytes), (1, old_crates_bytes),
            ])?;
            compute_rust_topology(&old_source_set, &old_exports, old_manifests)
        };
        drop(old_exports);

        let mut driver = RustPartitionDriver::default();
        let mut exports = FileExportSummaries::default();
        let mut edits = BTreeMap::new();
        // Build the current module catalog before comparing any cached probes.
        for (index, entry) in batches.entries(PartitionKind::Rust).enumerate() {
            let old = old_paths.binary_search(&entry.rel_path.as_str()).ok().map(|index| &previous[index]);
            let unchanged = old.is_some_and(|row| {
                let mut digest = [0; 32];
                hex::decode_to_slice(&row.content_blake3, &mut digest).is_ok()
                    && digest == entry.content_blake3
            });
            if let Some(row) = old.filter(|_| unchanged) {
                let (mut parsed, _provider_guard) = {
                    let parsed_bytes = row.parsed_payload_admitted(limits, gov)?;
                    read_provider_summary(&parsed_bytes, gov)?
                };
                retain_provider_summary(&mut parsed);
                let capacity = summary_capacity(&parsed)?;
                exports.insert(parsed, |row| std::borrow::Cow::Borrowed(row.extraction.rel_path.as_str()), capacity, gov)?;
                drop(_provider_guard);
            } else {
                let batch = batches.read_batch(entry, gov)?;
                let mut scratch = batch.rust_scratch(gov)?;
                let mut parsed = driver.parse(&batch, &mut scratch, true)?;
                let wire_lb = rust_parsed_wire_lower_bound(&parsed)?;
                let clone_bytes = rust_parsed_clone_working_bytes(&parsed)?;
                let (payload, hold) = cache_codec::encode_parsed_admitted_ref(
                    &parsed,
                    wire_lb,
                    clone_bytes,
                    limits.max_blob_bytes,
                    gov,
                )
                .map_err(crate::ir_cache::CompactCacheLoadError::Cache)?;
                let (payload, hold) = crate::ir_cache::compress_admitted_cache_blob(payload, Some(hold), gov)?;
                edits.insert(index, (payload, hold));
                if let Some(row) = old {
                    let surface = row.file_resolution_fp != parsed.file_resolution_fp;
                    let propagate = surface || row.parse_status != parsed.extraction.parse_status.as_str()
                        || row.has_wildcard_import || parsed.uses.iter().any(|use_decl| use_decl.is_glob);
                    let approximate = (row.resolution_completeness == "conservative_approximate"
                        || rust_is_approx(&parsed)) && (row.body_fp != parsed.body_fp || surface);
                    closure.dirty_file(index, propagate, approximate);
                } else {
                    closure.added_file(index);
                }
                retain_provider_summary(&mut parsed);
                let capacity = summary_capacity(&parsed)?;
                exports.insert(parsed, |row| std::borrow::Cow::Borrowed(row.extraction.rel_path.as_str()), capacity, gov)?;
            }
        }
        let new_topology_bytes = topology_bytes(&exports)?.bytes();
        let _new_topology = admit_partition_index(gov, "rust-module-topology", &[(1, new_topology_bytes)])?;
        let topology = {
            let _queue = admit_working_set(gov, "rust-module-queue", &[(1, new_topology_bytes)])?;
            compute_rust_topology_from_crates(&inputs.paths, &exports, inputs.crates, None)?.index
        };
        let force = old_manifest_fp != inputs.fingerprint || old_topology.crates.values()
            .chain(topology.crates.values()).any(|item| item.unsupported_manifest.is_some());
        if !force {
            for (index, path) in new_paths.iter().enumerate() {
                if rust_file_topology_changed(&old_topology, &topology, path) {
                    closure.dirty_file(index, true, false);
                }
            }
        }
        let mut decoded = 0;
        for (index, row) in previous.iter().enumerate() {
            let probe_changed = if !force && inputs.paths.contains(&row.rel_path) {
                let (resolved, _resolved_guard) = {
                    let resolved_bytes = row.resolved_payload_admitted(limits, gov)?;
                    decode_resolved_admitted(&resolved_bytes, limits.max_blob_bytes,
                        limits.max_total_hydrated_bytes, &mut decoded, gov)?
                };
                resolved.probed_targets.iter().any(|probe| {
                    let path = probe.probed_rel_path.as_str();
                    old_paths.binary_search(&path).is_ok() != new_paths.binary_search(&path).is_ok()
                }) || resolved.probed_mod_edges.iter().any(|edge| {
                    old_topology.module_child(&edge.0, &edge.1) != topology.module_child(&edge.0, &edge.1)
                })
            } else {
                false
            };
            closure.previous_file(index, probe_changed, row.resolution_completeness == "conservative_approximate");
        }
        drop(old_topology);
        drop(_old_topology);
        drop(old_paths);
        let mut previous = previous.into_iter().peekable();
        for &path in &new_paths {
            while previous.peek().is_some_and(|row| row.rel_path.as_str() < path) {
                previous.next();
            }
            rows.push(previous.next_if(|row| row.rel_path == path).unwrap_or_else(|| {
                crate::ir_cache::HydratedPartitionFile::pending(path.to_owned(), PartitionKind::Rust)
            }));
        }
        drop(previous);

        let parsed_count = edits.len();
        let lookup = rust_lookup_capacity(&exports)?;
        let resolved = closure.resolve(&new_paths, rows, force, gov, |index, row, gov| {
            let changed = edits.remove(&index);
            let (parsed, _parsed_guard) = if let Some((payload, _hold)) = changed.as_ref() {
                let parsed_bytes = crate::ir_cache::admit_stored_payload(
                    payload,
                    priornoesis_storage::IrCacheLimits {
                        max_blob_bytes: usize::MAX,
                        max_total_hydrated_bytes: limits.max_total_hydrated_bytes.max(
                            crate::ir_cache::stored_uncompressed_len(payload),
                        ),
                        ..limits
                    },
                    gov,
                )?;
                decode_parsed_admitted(
                    &parsed_bytes,
                    usize::MAX,
                    limits.max_total_hydrated_bytes.max(parsed_bytes.len()),
                    &mut 0,
                    gov,
                    true,
                )?
            } else {
                let parsed_bytes = row.parsed_payload_admitted(limits, gov)?;
                decode_parsed_admitted(&parsed_bytes, limits.max_blob_bytes,
                    limits.max_total_hydrated_bytes.max(parsed_bytes.len()), &mut 0, gov, false)?
            };
            let _query = admit_working_set(gov, "rust-resolver", &[
                (1, lookup.bytes()), (parsed.uses.len(), tree_row::<String, (String, bool)>()),
            ])?;
            let mut output = ResolverOutputAdmission::new(gov)?;
            let mut resolved = resolve_rust_file_with_output::<CompactResolverRows<_>, CompactResolverRows<_>, CompactResolverRows<_>>(
                &row.rel_path, &parsed, &exports, &inputs.paths, &topology,
                &inputs.fingerprint, true, Some(&mut output),
            )?;
            let (nodes, _nodes_guard) = rust_cache_declarations_admitted(&row.rel_path, &parsed, &inputs.fingerprint, gov)?;
            resolved.nodes = nodes;
            let parsed_wire_lb = rust_parsed_wire_lower_bound(&parsed)?;
            let parsed_spine = rust_parsed_dto_spine_bytes(&parsed)?;
            let resolved_wire_lb = rust_resolved_wire_lower_bound(&resolved)?;
            let resolved_spine = rust_resolved_dto_spine_bytes(&resolved)?;
            let meta_bytes = rust_export_meta_bytes(&parsed, &resolved)?;
            let _meta_guard = admit_working_set(gov, "rust-cache-export-meta", &[(1, meta_bytes)])?;
            let max_blob = priornoesis_storage::MAX_BLOB_BYTES;
            let rel_path = parsed.extraction.rel_path.clone();
            let content_blake3 = parsed.content_blake3.clone();
            let body_fp = parsed.body_fp.clone();
            let file_resolution_fp = parsed.file_resolution_fp.clone();
            let resolution_fp = resolved.summary.resolution_fp.clone();
            let resolution_completeness = crate::ir_cache::completeness_str(resolved.summary.resolution_completeness);
            let parse_status = parsed.extraction.parse_status.as_str().to_string();
            let parse_error_count = parsed.extraction.parse_error_count;
            let has_wildcard_import = parsed.uses.iter().any(|u| u.is_glob);
            let forward_file_deps: BTreeSet<String> = resolved.forward_file_deps.iter_rows().cloned().collect();
            let unresolved_waiter_keys: BTreeSet<String> = resolved.unresolved_waiters.iter_rows().cloned().collect();
            drop(_query);
            drop(changed);
            let (parsed_payload, p_guard) = cache_codec::encode_parsed_owned(
                parsed, parsed_wire_lb, parsed_spine, max_blob, gov,
            )?;
            drop(_parsed_guard);
            let (resolved_payload, r_guard) = cache_codec::encode_resolved_owned(
                resolved, resolved_wire_lb, resolved_spine, max_blob, gov,
            )?;
            drop(output);
            crate::ir_cache::AdmittedCacheRow::new(
                crate::ir_cache::ExportedPartitionFile {
                    rel_path,
                    partition: "rust",
                    content_blake3,
                    body_fp,
                    file_resolution_fp,
                    resolution_fp,
                    resolution_completeness,
                    parse_status,
                    parse_error_count,
                    has_wildcard_import,
                    parsed_payload,
                    resolved_payload,
                    forward_file_deps,
                    dep_group: None,
                    unresolved_waiter_keys,
                },
                p_guard,
                r_guard,
                _meta_guard,
            )?
            .into_hydrated(gov)
        })?;
        Ok((parsed_count, resolved, inputs.fingerprint))
    }

    fn emit_declarations(
        file: u32, parsed: &ParsedRustFile, resolution_fp: &str,
        sink: &mut CompactGraphSink, gov: &mut ResourceGovernor,
    ) -> Result<(), PublishError> {
        let extracted = &parsed.extraction;
        crate::partition_driver::visit_keyed_declarations(
            &extracted.rel_path, &extracted.symbols, |symbol| &symbol.key, gov,
            |key, symbol, gov| {
                let fingerprint = symbol.and_then(|symbol| symbol.fingerprint.as_ref())
                    .map(|value| value.as_storage_string());
                let fields = declaration_fields(parsed, resolution_fp, key, symbol, fingerprint.as_deref());
                sink.emit_node_fields(file, key, fields, gov).map_err(compact_error)
            },
        )
    }

    impl LanguagePartitionDriver for RustPartitionDriver {
        fn kind(&self) -> PartitionKind { PartitionKind::Rust }

        fn extract_partition(
            &mut self, batches: &SourceBatches<'_>, sink: &mut CompactGraphSink, gov: &mut ResourceGovernor,
        ) -> Result<(), PublishError> {
            let kind = self.kind();
            if batches.entries(kind).next().is_none() {
                return Ok(());
            }
            self.inputs = Some(crate_inputs(batches, gov)?);
            batches.process(kind, gov, |batch, gov| self.extract_batch(batch, sink, gov))
        }

        fn extract_batch(
            &mut self, batch: &SourceBatch<'_>, sink: &mut CompactGraphSink, gov: &mut ResourceGovernor,
        ) -> Result<(), PublishError> {
            let mut scratch = batch.rust_scratch(gov)?;
            let mut parsed = self.parse(batch, &mut scratch, true)?;
            let inputs = self.inputs.as_ref().expect("Rust crate inputs loaded");
            let path = &parsed.extraction.rel_path;
            let fp = framed_blake3_128_pair(&parsed.file_resolution_fp, &inputs.fingerprint);
            let summary = declaration_file(path, &parsed.extraction.module_name, &parsed.content_blake3);
            let file = sink.emit_file(&summary, gov).map_err(compact_error)?;
            emit_declarations(file, &parsed, &fp, sink, gov)?;
            retain_provider_summary(&mut parsed);
            let bytes = summary_capacity(&parsed)?;
            self.exports.insert(parsed, |row| std::borrow::Cow::Borrowed(row.extraction.rel_path.as_str()), bytes, gov)?;
            Ok(())
        }

        fn resolve_partition(
            &mut self, batches: &SourceBatches<'_>, sink: &mut CompactGraphSink,
            deps: &mut DependencySink, gov: &mut ResourceGovernor,
            mut cache_rows: Option<CacheRowVisitor<'_>>,
        ) -> Result<(), PublishError> {
            let Some(inputs) = self.inputs.take() else { return Ok(()) };
            let exports = std::mem::take(&mut self.exports);
            let topology_bytes = if gov.uses_exact_vec_layouts() { 0 } else { topology_bytes(&exports)?.bytes() };
            let _topology = admit_partition_index(gov, "rust-module-topology", &[(1, topology_bytes)])?;
            let computed = {
                let _queue = admit_working_set(gov, "rust-module-queue", &[(1, topology_bytes)])?;
                compute_rust_topology_from_crates(&inputs.paths, &exports, inputs.crates, Some(gov))?
            };
            let topology = &computed.index;
            let lookup = rust_lookup_capacity(&exports)?;
            let kind = self.kind();
            batches.process(kind, gov, |batch, gov| {
                let mut scratch = batch.rust_scratch(gov)?;
                let parsed = self.parse(batch, &mut scratch, true)?;
                let path = parsed.extraction.rel_path.as_str();
                let _query = admit_working_set(gov, "rust-resolver", &[
                    (1, lookup.bytes()), (parsed.uses.len(), tree_row::<String, (String, bool)>()),
                    (1, batch.bytes().len()),
                ])?;
                let mut output = ResolverOutputAdmission::new(gov)?;
                let resolved = resolve_rust_file_with_output::<CompactResolverRows<_>, CompactResolverRows<_>, CompactResolverRows<_>>(
                    path, &parsed, &exports, &inputs.paths, topology,
                    &inputs.fingerprint, cache_rows.is_some(), Some(&mut output),
                )?;
                sink.update_file(&resolved.summary, gov).map_err(compact_error)?;
                for edge in resolved.edges.iter_rows() {
                    sink.emit_partition_edge(edge, gov).map_err(compact_error)?;
                }
                for unresolved in resolved.unresolved_references.iter_rows() {
                    sink.emit_unresolved(unresolved, gov).map_err(compact_error)?;
                }
                deps.emit(sink, kind, path, resolved.forward_file_deps.iter_rows().map(String::as_str),
                    resolved.unresolved_waiters.iter_rows().map(String::as_str), true, gov)?;
                if let Some(capture) = cache_rows.as_deref_mut() {
                    let (nodes, _nodes_guard) = match rust_cache_declarations_admitted(path, &parsed, &inputs.fingerprint, gov) {
                        Ok(admitted) => admitted,
                        Err(crate::ir_cache::CompactCacheLoadError::Cache(error)) => {
                            if !capture(Err(error)) {
                                cache_rows = None;
                            }
                            return Ok(());
                        }
                        Err(crate::ir_cache::CompactCacheLoadError::Resource(error)) => return Err(error.into()),
                        Err(crate::ir_cache::CompactCacheLoadError::Scan(error)) => return Err(error.into()),
                    };
                    let mut resolved = resolved;
                    resolved.nodes = nodes;
                    let parsed_wire_lb = rust_parsed_wire_lower_bound(&parsed)?;
                    let resolved_wire_lb = rust_resolved_wire_lower_bound(&resolved)?;
                    let parsed_spine = rust_parsed_dto_spine_bytes(&parsed)?;
                    let resolved_spine = rust_resolved_dto_spine_bytes(&resolved)?;
                    let meta_bytes = rust_export_meta_bytes(&parsed, &resolved)?;
                    let max_blob = priornoesis_storage::MAX_BLOB_BYTES;
                    let encode_res = if parsed_wire_lb > max_blob || resolved_wire_lb > max_blob {
                        Err(crate::ir_cache::IrCacheError::CapExceeded(format!(
                            "Rust cache row wire lower bound ({parsed_wire_lb} / {resolved_wire_lb}) exceeds MAX_BLOB_BYTES {max_blob}"
                        )))
                    } else {
                        match admit_working_set(gov, "rust-cache-export-meta", &[(1, meta_bytes)]) {
                            Err(ResourceBudgetError::WorkingBudgetExceeded { .. }) => {
                                Err(crate::ir_cache::IrCacheError::CapExceeded(
                                    "Rust cache row metadata exceeds transient working budget".into(),
                                ))
                            }
                            Err(error) => return Err(PublishError::ResourceBudget(error)),
                            Ok(meta_guard) => {
                                let rel_path = parsed.extraction.rel_path.clone();
                                let content_blake3 = parsed.content_blake3.clone();
                                let body_fp = parsed.body_fp.clone();
                                let file_resolution_fp = parsed.file_resolution_fp.clone();
                                let resolution_fp = resolved.summary.resolution_fp.clone();
                                let resolution_completeness = crate::ir_cache::completeness_str(
                                    resolved.summary.resolution_completeness,
                                );
                                let parse_status = parsed.extraction.parse_status.as_str().to_string();
                                let parse_error_count = parsed.extraction.parse_error_count;
                                let has_wildcard_import = parsed.uses.iter().any(|u| u.is_glob);
                                let forward_file_deps: BTreeSet<String> =
                                    resolved.forward_file_deps.iter_rows().cloned().collect();
                                let unresolved_waiter_keys: BTreeSet<String> =
                                    resolved.unresolved_waiters.iter_rows().cloned().collect();
                                drop(_query);
                                match cache_codec::encode_parsed_owned(
                                    parsed,
                                    parsed_wire_lb,
                                    parsed_spine,
                                    max_blob,
                                    gov,
                                ) {
                                    Err(err) => Err(err),
                                    Ok((parsed_payload, p_guard)) => {
                                        drop(scratch);
                                        match cache_codec::encode_resolved_owned(
                                            resolved,
                                            resolved_wire_lb,
                                            resolved_spine,
                                            max_blob,
                                            gov,
                                        ) {
                                            Err(err) => Err(err),
                                            Ok((resolved_payload, r_guard)) => {
                                                drop(output);
                                                let row = crate::ir_cache::AdmittedCacheRow::new(
                                                    crate::ir_cache::ExportedPartitionFile {
                                                        rel_path,
                                                        partition: "rust",
                                                        content_blake3,
                                                        body_fp,
                                                        file_resolution_fp,
                                                        resolution_fp,
                                                        resolution_completeness,
                                                        parse_status,
                                                        parse_error_count,
                                                        has_wildcard_import,
                                                        parsed_payload,
                                                        resolved_payload,
                                                        forward_file_deps,
                                                        dep_group: None,
                                                        unresolved_waiter_keys,
                                                    },
                                                    p_guard,
                                                    r_guard,
                                                    meta_guard,
                                                );
                                                if !crate::ir_cache::deliver_cache_row(capture, row)? {
                                                    cache_rows = None;
                                                }
                                                return Ok(());
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    };
                    if !capture(encode_res) {
                        cache_rows = None;
                    }
                }
                Ok(())
            })
        }
    }
}

pub(crate) use cache_codec::emit_cached_rust;
#[cfg(test)]
pub(crate) use compact_driver::{with_test_rust_batch_panic, COMPACT_BATCH_PANIC};
pub(crate) use compact_driver::{resolve_cached_rust_edits, RustPartitionDriver};

#[cfg(all(test, feature = "compact-test-support"))]
#[test]
fn s3d_rust_streaming_projection() {

    let root = tempfile::tempdir().unwrap();
    let sources = BTreeMap::from([
        ("src/lib.rs".to_owned(), b"#[path = \"provider.rs\"] pub mod item;\nuse crate::item::Item;\npub fn use_item(x: Item) -> i32 { x.ready() }".to_vec()),
        ("src/provider.rs".to_owned(), b"pub struct Item;\nimpl Item { pub fn ready(&self) -> i32 { 1 } }".to_vec()),
    ]);
    let manifests = BTreeMap::from([
        ("Cargo.toml".to_owned(), b"[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n".to_vec()),
    ]);
    for (path, bytes) in sources.iter().chain(&manifests) {
        let target = root.path().join(path);
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(target, bytes).unwrap();
    }
    let legacy = crate::workspace_ir::WorkspaceGraphBuilder::build_full_from_map_with_manifests(
        &sources, &manifests,
    ).unwrap();
    let opts = crate::scanner::ScanOptions::default();
    let inventory = crate::scanner::scan_workspace_inventory_with_options(root.path(), &Default::default(), opts).unwrap();
    let mut governor = crate::resource::ResourceGovernor::new(crate::resource::ResourceBudgetConfig::default());
    let compact = crate::workspace_ir::WorkspaceGraphBuilder::build_compact_for_publish(
        root.path(), &inventory, opts.enabled_langs_mask, &mut governor,
    ).unwrap();
    assert_eq!(&compact.to_legacy_graph_ir_for_test().unwrap(), legacy.graph());
    assert!(legacy.graph().edges.iter().any(|edge|
        edge.relation == RelationKind::Calls && edge.provenance.site_file == "src/lib.rs"));
    drop(compact);
    assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);

    let mut rows = Vec::new();
    let graph = crate::workspace_ir::WorkspaceGraphBuilder::build_compact_for_publish_with_cache(
        root.path(), &inventory, opts.enabled_langs_mask, &mut governor,
        Some(&mut |row| { rows.push(row.unwrap().into_parts().0); true }),
    ).unwrap();
    rows.sort_unstable_by(|a, b| a.rel_path.cmp(&b.rel_path));
    assert_eq!(rows, legacy.export_cache_snapshot().unwrap());
    assert_eq!(&graph.to_legacy_graph_ir_for_test().unwrap(), legacy.graph());
    drop(graph);
    assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
}

#[cfg(all(test, feature = "lang-rust"))]
mod s4_rust_ownership_tests {
    use crate::ir_cache::{CacheLoadOutcome, CachePolicy, CacheWriteStatus};
    use crate::publish::{GraphPublisher, PublishHooks, PublishOptions, PublishOutcome};
    use priornoesis_storage::IrCacheLimits;

    #[test]
    fn s4_rust_direct_and_member_call_long_type_cache_closure() {
        let dir = tempfile::tempdir().unwrap();
        let graphs = tempfile::tempdir().unwrap();
        let long_ty = "T".repeat(16_384);
        let direct_calls = "    target();\n".repeat(4_608);
        let rs_direct = format!(
            "pub struct {long_ty};\nfn target() {{}}\npub fn driver(param: {long_ty}) {{\n{direct_calls}}}\n"
        );
        std::fs::write(dir.path().join("Cargo.toml"), b"[package]\nname = \"rs_w\"\nversion = \"0.1.0\"\n").unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/lib.rs"), rs_direct.as_bytes()).unwrap();

        let res = GraphPublisher::publish_worktree_with_cache_options(
            dir.path(),
            graphs.path(),
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            crate::scanner::ScanOptions::default(),
            CachePolicy::Enabled,
            IrCacheLimits::default(),
        )
        .unwrap();
        assert!(matches!(res.outcome, PublishOutcome::Published { generation_id: 1, .. }));
        assert_eq!(res.cache_stats.write_status, CacheWriteStatus::Written);

        // Warm incremental edit works cleanly.
        let edited = rs_direct.replace("target();\n", "target();\n// comment\n");
        std::fs::write(dir.path().join("src/lib.rs"), edited.as_bytes()).unwrap();
        let res_edit = GraphPublisher::publish_worktree_with_cache_options(
            dir.path(),
            graphs.path(),
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            crate::scanner::ScanOptions::default(),
            CachePolicy::Enabled,
            IrCacheLimits::default(),
        )
        .unwrap();
        assert_eq!(res_edit.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(res_edit.cache_stats.write_status, CacheWriteStatus::Written);

        // Adversarial member-call exceeding MAX_BLOB_BYTES fails closed cleanly pre-DTO/pre-rkyv.
        let method_calls = "    x.run();\n".repeat(4_608);
        let rs_member = format!(
            "pub struct {long_ty};\npub fn driver(x: {long_ty}) {{\n{method_calls}}}\n"
        );
        std::fs::write(dir.path().join("src/lib.rs"), rs_member.as_bytes()).unwrap();
        let res_member = GraphPublisher::publish_worktree_with_cache_options(
            dir.path(),
            graphs.path(),
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            crate::scanner::ScanOptions::default(),
            CachePolicy::Enabled,
            IrCacheLimits::default(),
        )
        .unwrap();
        assert!(matches!(res_member.outcome, PublishOutcome::Published { .. }));
        assert!(matches!(
            res_member.cache_stats.write_status,
            CacheWriteStatus::QuotaExceededSkipped { .. }
        ));
    }

    #[test]
    fn s4_fail2_rust_9000_member_calls_16kib_type_and_warm_hit() {
        let long_ty = "T".repeat(16_384);
        let calls_9000 = "    x0.m();\n".repeat(9_000);
        let src_9000 = format!("pub struct {long_ty};\npub fn f(x0: {long_ty}) {{\n{calls_9000}}}\n");
        let dir = tempfile::tempdir().unwrap();
        let graphs_byp = tempfile::tempdir().unwrap();
        let graphs_en = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), b"[package]\nname = \"f2\"\nversion = \"0.1.0\"\n").unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/lib.rs"), src_9000.as_bytes()).unwrap();
        std::fs::write(dir.path().join("src/aux.rs"), b"pub fn a() -> u32 { 1 }\n").unwrap();

        let byp = GraphPublisher::publish_worktree_with_cache_options(
            dir.path(), graphs_byp.path(), &PublishOptions::default(), &mut PublishHooks::default(),
            crate::scanner::ScanOptions::default(), CachePolicy::Bypass, IrCacheLimits::default(),
        ).unwrap();
        assert!(matches!(byp.outcome, PublishOutcome::Published { .. }));

        let en = GraphPublisher::publish_worktree_with_cache_options(
            dir.path(), graphs_en.path(), &PublishOptions::default(), &mut PublishHooks::default(),
            crate::scanner::ScanOptions::default(), CachePolicy::Enabled, IrCacheLimits::default(),
        ).unwrap();
        assert!(matches!(en.outcome, PublishOutcome::Published { .. }));
        assert!(matches!(en.cache_stats.write_status, CacheWriteStatus::QuotaExceededSkipped { .. }));

        // N=6 x 2000 calls warm hit control
        let d2 = tempfile::tempdir().unwrap();
        let g2 = tempfile::tempdir().unwrap();
        std::fs::write(d2.path().join("Cargo.toml"), b"[package]\nname = \"f2w\"\nversion = \"0.1.0\"\n").unwrap();
        std::fs::create_dir_all(d2.path().join("src")).unwrap();
        let calls_2000 = "    x0.m();\n".repeat(2_000);
        let mut mod_list = String::new();
        for i in 0..6 {
            let file = format!("pub struct {long_ty};\npub fn f{i}(x0: {long_ty}) {{\n{calls_2000}}}\n");
            std::fs::write(d2.path().join(format!("src/m{i}.rs")), file.as_bytes()).unwrap();
            mod_list.push_str(&format!("pub mod m{i};\n"));
        }
        mod_list.push_str("pub fn s() -> u32 { 1 }\n");
        std::fs::write(d2.path().join("src/lib.rs"), mod_list.as_bytes()).unwrap();

        let cold = GraphPublisher::publish_worktree_with_cache_options(
            d2.path(), g2.path(), &PublishOptions::default(), &mut PublishHooks::default(),
            crate::scanner::ScanOptions::default(), CachePolicy::Enabled, IrCacheLimits::default(),
        ).unwrap();
        assert_eq!(cold.cache_stats.write_status, CacheWriteStatus::Written);

        std::fs::write(d2.path().join("src/lib.rs"), mod_list.replace("{ 1 }", "{ 2 }").as_bytes()).unwrap();
        let warm = GraphPublisher::publish_worktree_with_cache_options(
            d2.path(), g2.path(), &PublishOptions::default(), &mut PublishHooks::default(),
            crate::scanner::ScanOptions::default(), CachePolicy::Enabled, IrCacheLimits::default(),
        ).unwrap();
        assert_eq!(warm.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(warm.cache_stats.write_status, CacheWriteStatus::Written);
    }
}

#[cfg(all(test, feature = "compact-test-support"))]
mod s4_hydration_decode_tests {
    use super::cache_codec::{decode_parsed_admitted, decode_resolved_admitted, read_provider_summary, validate_cached_file_admitted};
    use crate::ir_cache::decode_admission_controls::{covered, covered_and_denied, rows};
    use crate::workspace_ir::WorkspaceGraphBuilder;
    use std::collections::BTreeMap;

    #[test]
    fn s4_hydration_rust_decode_admission_covers_parsed_and_resolved_heavy_rows() {
        let limits = priornoesis_storage::IrCacheLimits::default();
        for (calls, decls) in [(0usize, 0usize), (25, 0), (40, 30), (3_500, 0), (7_000, 0), (0, 2_000), (3_500, 2_000)] {
            let body: String = (0..calls).map(|i| format!("    let v{i} = x + {}; missing_target_{i:05}(v{i});\n", i % 7)).collect();
            let defs: String = (0..decls).map(|i| format!("#[cfg(feature = \"f{}\")]\npub fn declared_{i:05}(a: i32, b: &str) -> i32 {{ a }}\n", i % 3)).collect();
            let sources = BTreeMap::from([
                ("src/lib.rs".to_owned(), b"pub mod heavy;\npub mod tiny;\n".to_vec()),
                ("src/heavy.rs".to_owned(), format!("use crate::tiny::tiny_value;\n{defs}pub fn heavy_entry(x: i32) {{\n    tiny_value();\n{body}}}\n").into_bytes()),
                ("src/tiny.rs".to_owned(), b"pub fn tiny_value() -> i32 { 1 }\n".to_vec()),
            ]);
            let manifests = BTreeMap::from([("Cargo.toml".to_owned(), b"[package]\nname = \"app\"\nversion = \"0.1.0\"\n".to_vec())]);
            let mut builder = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
            let rows = rows(builder.export_cache_snapshot().unwrap());
            for row in rows.iter().filter(|row| row.partition == "rust") {
                let label = format!("rust calls={calls} decls={decls} {}", row.rel_path);
                covered_and_denied(&format!("{label} parsed"), |gov| {
                    decode_parsed_admitted(&row.parsed_payload, limits.max_blob_bytes, limits.max_total_hydrated_bytes, &mut 0, gov, false)
                });
                covered_and_denied(&format!("{label} resolved"), |gov| {
                    decode_resolved_admitted(&row.resolved_payload, limits.max_blob_bytes, limits.max_total_hydrated_bytes, &mut 0, gov)
                });
                covered_and_denied(&format!("{label} provider summary"), |gov| read_provider_summary(&row.parsed_payload, gov));
                covered_and_denied(&format!("{label} validation"), |gov| {
                    let (parsed, parsed_guard) = read_provider_summary(&row.parsed_payload, gov)?;
                    let (resolved, resolved_guard) = decode_resolved_admitted(&row.resolved_payload, usize::MAX, usize::MAX, &mut 0, gov)?;
                    let fp = crate::rust_ir::compute_effective_rust_manifest_fp(&manifests);
                    validate_cached_file_admitted(row, &parsed, &resolved, &fp, gov)?;
                    Ok((parsed, parsed_guard, resolved, resolved_guard))
                });
                let source = covered(&format!("{label} edit source"), None, |gov| {
                    decode_parsed_admitted(&row.parsed_payload, usize::MAX, usize::MAX, &mut 0, gov, true)
                }).unwrap();
                let denied = covered(&format!("{label} edit source tight"), Some(source.peak_transient - 1), |gov| {
                    decode_parsed_admitted(&row.parsed_payload, usize::MAX, usize::MAX, &mut 0, gov, true)
                });
                assert!(matches!(denied, Err(crate::ir_cache::CompactCacheLoadError::Resource(crate::resource::ResourceBudgetError::WorkingBudgetExceeded { .. }))),
                    "{label}: source decode denial is a genuine budget failure, got {denied:?}");
            }
        }
    }
}
