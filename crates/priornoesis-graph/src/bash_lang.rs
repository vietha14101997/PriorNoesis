//! Bounded Phase 2B.4: Bash AST extraction, source admission, physical symbol identity,
//! AST-v2 fingerprinting, and single-parse thread-local statistics.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

use priornoesis_symbol::{Fingerprint, SymbolKey};
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use tree_sitter::{Node, Parser, Tree};

use crate::ast_v2::{compute_bash_ast_v2_reusing, BASH_GRAMMAR_EPOCH, BOUNDED_HASH_BUF_CAP};
use crate::partition_driver::{
    count_extraction_rows, count_extraction_sites, reserve_extraction_rows, RustBatchScratch,
};
use crate::resource::ResourceBudgetError;
use crate::ir::IrIdentityStability;
use crate::scanner::is_bash_source_admitted;

thread_local! {
    static BASH_FILE_PARSE_CALLS: Cell<u64> = const { Cell::new(0) };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BashThreadParseStats {
    pub file_parse_calls: u64,
}

pub fn reset_bash_thread_parse_stats() {
    BASH_FILE_PARSE_CALLS.with(|c| c.set(0));
}

pub fn bash_thread_parse_stats() -> BashThreadParseStats {
    BashThreadParseStats {
        file_parse_calls: BASH_FILE_PARSE_CALLS.with(Cell::get),
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Archive, RkyvSerialize, RkyvDeserialize,
)]
#[repr(u8)]
pub enum BashParseStatus {
    Ok = 0,
    PartialError = 1,
    Failed = 2,
}

impl BashParseStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::PartialError => "partial_error",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum BashSourceKind {
    /// Admitted `source "$(dirname "${BASH_SOURCE[0]}")/<static_rel>"` (or `dirname --` / `.` equivalent)
    /// at unconditional top-level before any `cd`/`pushd`/`popd`.
    StaticScriptRelative { resolved_rel_path: String },
    /// Deferred/unsupported source form (`./`, `../`, bare, `$DIR`, `${BASH_SOURCE[0]%/*}`, `$0`, `cd+pwd`,
    /// `/abs`, conditional, in-function, subshell, post-`cd`, multi-arg, or workspace escape).
    Unsupported {
        is_external_or_missing: bool,
        is_top_level: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct BashSourceSite {
    pub raw_target: String,
    pub kind: BashSourceKind,
    pub line: u32,
    pub start_byte: usize,
    pub end_byte: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum BashCallKind {
    StaticWord(String),
    PathQualified(String),
    Dynamic(String),
    WrapperDispatch {
        wrapper: String,
        inner_target: String,
        inner_is_known_builtin: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct BashCallSite {
    pub enclosing_symbol_idx: Option<usize>,
    pub raw_target: String,
    pub kind: BashCallKind,
    pub line: u32,
    pub byte_offset: usize,
    pub in_subshell_or_pipeline: bool,
    pub has_parse_error: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct BashUnrepresentableFunc {
    pub raw_name: String,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BashSymbol {
    pub key: SymbolKey,
    pub name: String,
    pub qualified_name: String,
    pub kind: String,
    pub start_line: u32,
    pub end_line: u32,
    pub header_start_byte: usize,
    pub decl_start_byte: usize,
    pub decl_end_byte: usize,
    pub stmt_end_byte: usize,
    pub name_start_byte: usize,
    pub name_end_byte: usize,
    pub identity_stability: IrIdentityStability,
    pub has_parse_error: bool,
    pub fingerprint: Option<Fingerprint>,
    pub is_top_level_unconditional: bool,
    pub is_unique_in_file: bool,
    pub is_builtin_shadow: bool,
    pub body_is_supported_compound: bool,
    pub eligible_callable_target: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BashFileExtraction {
    pub rel_path: String,
    pub module_name: String,
    pub is_admitted: bool,
    pub parse_status: BashParseStatus,
    pub parse_error_count: u32,
    pub symbols: Vec<BashSymbol>,
    pub unrepresentable_funcs: Vec<BashUnrepresentableFunc>,
    pub source_sites: Vec<BashSourceSite>,
    pub call_sites: Vec<BashCallSite>,
    pub first_cd_byte: Option<usize>,
    pub has_eval: bool,
    pub first_eval_byte: Option<usize>,
    pub has_alias_or_expand_aliases: bool,
    pub has_trap: bool,
    pub has_top_level_return_or_exit: bool,
    pub has_unknown_top_level_stmt: bool,
    pub has_any_source_cmd: bool,
    pub has_dynamic_unset: bool,
    pub has_any_subshell_unset: bool,
    pub unset_names: BTreeSet<String>,
    pub subshell_taint_spans: Vec<(usize, usize)>,
    pub has_nested_or_conditional_or_dup_func: bool,
    pub has_dirname_shadow: bool,
    pub has_top_level_parse_error: bool,
    pub provider_complete: bool,
    pub body_fp: String,
    pub provider_fp: String,
    pub resolution_fp: String,
}

pub fn new_bash_parser() -> Option<Parser> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .ok()?;
    Some(parser)
}

pub fn parse_bash_tree(parser_opt: Option<&mut Parser>, source_bytes: &[u8]) -> Option<Tree> {
    BASH_FILE_PARSE_CALLS.with(|c| c.set(c.get() + 1));
    if let Some(p) = parser_opt {
        p.parse(source_bytes, None)
    } else {
        let mut p = new_bash_parser()?;
        p.parse(source_bytes, None)
    }
}

pub fn extract_bash_file(rel_path: &str, source_bytes: &[u8]) -> BashFileExtraction {
    let mut parser = new_bash_parser();
    let tree = parse_bash_tree(parser.as_mut(), source_bytes);
    extract_bash_file_from_tree(rel_path, source_bytes, tree.as_ref())
}

pub fn normalize_bash_rel_path(raw: &str) -> String {
    let s = raw.trim().replace('\\', "/");
    s.trim_start_matches("./").to_string()
}

pub fn module_name_from_bash_rel_path(rel_path: &str) -> String {
    let norm = normalize_bash_rel_path(rel_path);
    let stem = norm
        .strip_suffix(".bash")
        .or_else(|| norm.strip_suffix(".sh"))
        .unwrap_or(&norm);
    stem.replace('/', ".")
}

pub fn is_representable_bash_func_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

pub fn is_bash_builtin(name: &str) -> bool {
    matches!(
        name,
        ":" | "."
            | "["
            | "[["
            | "alias"
            | "bg"
            | "bind"
            | "break"
            | "builtin"
            | "caller"
            | "cd"
            | "command"
            | "compgen"
            | "complete"
            | "compopt"
            | "continue"
            | "coproc"
            | "declare"
            | "dirs"
            | "disown"
            | "echo"
            | "enable"
            | "eval"
            | "exec"
            | "exit"
            | "export"
            | "false"
            | "fc"
            | "fg"
            | "getopts"
            | "hash"
            | "help"
            | "history"
            | "jobs"
            | "kill"
            | "let"
            | "local"
            | "logout"
            | "mapfile"
            | "popd"
            | "printf"
            | "pushd"
            | "pwd"
            | "read"
            | "readarray"
            | "readonly"
            | "return"
            | "set"
            | "shift"
            | "shopt"
            | "source"
            | "suspend"
            | "test"
            | "times"
            | "trap"
            | "true"
            | "type"
            | "typeset"
            | "ulimit"
            | "umask"
            | "unalias"
            | "unset"
            | "unsetenv"
            | "wait"
    )
}

fn node_text(node: Node<'_>, src: &[u8]) -> String {
    std::str::from_utf8(&src[node.start_byte()..node.end_byte()])
        .unwrap_or("")
        .trim()
        .to_string()
}

fn count_parse_errors(node: Node<'_>) -> u32 {
    let mut count = 0u32;
    if node.kind() == "ERROR" || node.is_missing() {
        count = 1;
    }
    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        count = count.saturating_add(count_parse_errors(ch));
    }
    count
}

fn normalize_joined_rel_path(caller_rel: &str, suffix: &str) -> Option<String> {
    if suffix.is_empty()
        || suffix.starts_with('/')
        || suffix.contains('\0')
        || suffix.chars().any(char::is_control)
    {
        return None;
    }
    let caller_dir = caller_rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    let mut stack: Vec<&str> = Vec::new();
    if !caller_dir.is_empty() {
        for seg in caller_dir.split('/') {
            if !seg.is_empty() && seg != "." {
                stack.push(seg);
            }
        }
    }
    for seg in suffix.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            stack.pop()?;
        } else {
            stack.push(seg);
        }
    }
    if stack.is_empty() {
        None
    } else {
        Some(stack.join("/"))
    }
}

/// Strictly matches ONLY:
/// `"$(dirname "${BASH_SOURCE[0]}")/<static_rel>"` or `"$(dirname -- "${BASH_SOURCE[0]}")/<static_rel>"`.
fn parse_static_bash_source_arg(arg: Node<'_>, src: &[u8], caller_rel: &str) -> Option<String> {
    if arg.kind() != "string" || arg.has_error() || arg.is_missing() {
        return None;
    }
    let mut cmd_sub: Option<Node<'_>> = None;
    let mut suffix_node: Option<Node<'_>> = None;
    let mut cur = arg.walk();
    for ch in arg.children(&mut cur) {
        match ch.kind() {
            "\"" => {}
            "command_substitution" if cmd_sub.is_none() && suffix_node.is_none() => {
                cmd_sub = Some(ch);
            }
            "string_content" if cmd_sub.is_some() && suffix_node.is_none() => {
                suffix_node = Some(ch);
            }
            _ => return None,
        }
    }
    let cs = cmd_sub?;
    let sc = suffix_node?;
    let suffix_raw = std::str::from_utf8(&src[sc.start_byte()..sc.end_byte()]).ok()?;
    let rel_suffix = suffix_raw.strip_prefix('/')?;
    if rel_suffix.is_empty()
        || rel_suffix.contains('$')
        || rel_suffix.contains('`')
        || rel_suffix.contains('*')
        || rel_suffix.contains('?')
        || rel_suffix.contains('[')
        || rel_suffix.contains(']')
        || rel_suffix.contains('\\')
        || rel_suffix.chars().any(char::is_whitespace)
    {
        return None;
    }

    // Validate $(dirname "${BASH_SOURCE[0]}") or $(dirname -- "${BASH_SOURCE[0]}")
    let cs_txt = node_text(cs, src);
    if !cs_txt.starts_with("$(") || !cs_txt.ends_with(')') {
        return None;
    }
    let mut named_stmts = Vec::new();
    let mut ccur = cs.walk();
    for ch in cs.named_children(&mut ccur) {
        if ch.kind() != "comment" {
            named_stmts.push(ch);
        }
    }
    if named_stmts.len() != 1 || named_stmts[0].kind() != "command" {
        return None;
    }
    let cmd = named_stmts[0];
    if cmd.has_error() || cmd.is_missing() {
        return None;
    }
    let name_node = cmd.child_by_field_name("name")?;
    if node_text(name_node, src) != "dirname" {
        return None;
    }
    let mut args = Vec::new();
    let mut acur = cmd.walk();
    for (idx, ch) in cmd.children(&mut acur).enumerate() {
        if cmd.field_name_for_child(idx as u32) == Some("argument") {
            args.push(ch);
        } else if ch.kind() == "variable_assignment" || ch.kind() == "file_redirect" {
            return None;
        }
    }
    let path_arg = match args.as_slice() {
        [only] => *only,
        [flag, target] if node_text(*flag, src) == "--" => *target,
        _ => return None,
    };
    let pat = node_text(path_arg, src);
    if pat != "\"${BASH_SOURCE[0]}\"" && pat != "${BASH_SOURCE[0]}" {
        return None;
    }
    normalize_joined_rel_path(caller_rel, rel_suffix)
}

fn classify_command_name(name_node: Node<'_>, src: &[u8]) -> BashCallKind {
    let raw = node_text(name_node, src);
    if name_node.has_error() || name_node.is_missing() || raw.is_empty() {
        return BashCallKind::Dynamic(raw);
    }
    // In tree-sitter-bash, command_name wraps a single _literal child.
    let mut cur = name_node.walk();
    let inner = name_node.named_children(&mut cur).collect::<Vec<_>>();
    if inner.len() == 1 && inner[0].kind() == "word" {
        if raw.contains('\\') {
            return BashCallKind::Dynamic(raw);
        }
        if raw.contains('/') {
            return BashCallKind::PathQualified(raw);
        }
        return BashCallKind::StaticWord(raw);
    }
    BashCallKind::Dynamic(raw)
}

#[derive(Clone, Copy)]
struct WalkScope {
    in_function_idx: Option<usize>,
    in_unrepresentable_fn: bool,
    is_conditional: bool,
    in_isolated_subshell: bool,
    in_pipeline: bool,
    subshell_end_byte: Option<usize>,
    has_parse_error: bool,
}

struct ExtractState {
    rel_path: String,
    symbols: Vec<BashSymbol>,
    unrepresentable_funcs: Vec<BashUnrepresentableFunc>,
    source_sites: Vec<BashSourceSite>,
    call_sites: Vec<BashCallSite>,
    first_cd_byte: Option<usize>,
    has_eval: bool,
    first_eval_byte: Option<usize>,
    has_alias_or_expand_aliases: bool,
    has_trap: bool,
    has_top_level_return_or_exit: bool,
    has_unknown_top_level_stmt: bool,
    has_any_source_cmd: bool,
    has_dynamic_unset: bool,
    has_any_subshell_unset: bool,
    unset_names: BTreeSet<String>,
    subshell_taint_spans: Vec<(usize, usize)>,
    has_nested_or_conditional_or_dup_func: bool,
    has_dirname_shadow: bool,
    has_top_level_parse_error: bool,
}

impl ExtractState {
    fn record_cd(&mut self, byte: usize, scope: WalkScope) {
        if scope.in_function_idx.is_none()
            && !scope.in_isolated_subshell
            && self.first_cd_byte.is_none_or(|b| byte < b)
        {
            self.first_cd_byte = Some(byte);
        }
    }

    fn walk_stmt<'a>(
        &mut self,
        node: Node<'a>,
        src: &[u8],
        scope: WalkScope,
        ts_cursor: &mut tree_sitter::TreeCursor<'a>,
        ast_buf: &mut Vec<u8>,
    ) {
        let kind = node.kind();
        let node_err = scope.has_parse_error || node.has_error() || node.is_missing();
        if node.kind() == "ERROR" || node.is_missing() {
            if scope.in_function_idx.is_none() {
                self.has_top_level_parse_error = true;
            }
            return;
        }

        match kind {
            "program" | "compound_statement" | "do_group" => {
                let mut cur = node.walk();
                for ch in node.named_children(&mut cur) {
                    self.walk_stmt(ch, src, scope, ts_cursor, ast_buf);
                }
            }
            "comment" => {}
            "function_definition" => {
                let is_top_uncond = scope.in_function_idx.is_none()
                    && !scope.is_conditional
                    && !scope.in_isolated_subshell
                    && !scope.in_pipeline;
                let name_node = node.child_by_field_name("name");
                let raw_name = name_node.map(|n| node_text(n, src)).unwrap_or_default();
                let body_node = node.child_by_field_name("body");
                let body_is_supported_compound = body_node.is_some_and(|b| {
                    b.kind() == "compound_statement"
                        || (b.kind() == "redirected_statement"
                            && b.child_by_field_name("body")
                                .is_some_and(|inner| inner.kind() == "compound_statement"))
                });
                if raw_name == "dirname" {
                    self.has_dirname_shadow = true;
                }
                if !is_top_uncond {
                    self.has_nested_or_conditional_or_dup_func = true;
                }
                let start_line = node.start_position().row as u32 + 1;
                let end_line = node.end_position().row as u32 + 1;
                if !is_representable_bash_func_name(&raw_name) {
                    self.unrepresentable_funcs.push(BashUnrepresentableFunc {
                        raw_name,
                        line: start_line,
                    });
                    if let Some(b) = body_node {
                        let body_scope = WalkScope {
                            in_unrepresentable_fn: true,
                            has_parse_error: node_err,
                            ..scope
                        };
                        self.walk_stmt(b, src, body_scope, ts_cursor, ast_buf);
                    }
                    if let Some(redir) = node.child_by_field_name("redirect") {
                        self.walk_exprs_for_substitutions(redir, src, scope, ts_cursor, ast_buf);
                    }
                    return;
                }
                let fp = if !node_err {
                    compute_bash_ast_v2_reusing(node, src, ts_cursor, ast_buf).ok()
                } else {
                    None
                };
                let (ns_b, ne_b) = name_node
                    .map(|n| (n.start_byte(), n.end_byte()))
                    .unwrap_or((node.start_byte(), node.start_byte()));
                let decl_end = body_node
                    .map(|b| b.start_byte())
                    .unwrap_or(node.end_byte());
                let sym_idx = self.symbols.len();
                self.symbols.push(BashSymbol {
                    key: SymbolKey {
                        rel_path: self.rel_path.clone(),
                        container: None,
                        name: raw_name.clone(),
                        kind: "function".to_string(),
                        sig_hash: None,
                    },
                    name: raw_name,
                    qualified_name: String::new(),
                    kind: "function".to_string(),
                    start_line,
                    end_line,
                    header_start_byte: node.start_byte(),
                    decl_start_byte: node.start_byte(),
                    decl_end_byte: decl_end,
                    stmt_end_byte: node.end_byte(),
                    name_start_byte: ns_b,
                    name_end_byte: ne_b,
                    identity_stability: if is_top_uncond && body_is_supported_compound && !node_err
                    {
                        IrIdentityStability::DurableCanonical
                    } else {
                        IrIdentityStability::SnapshotOrdinalOnly
                    },
                    has_parse_error: node_err,
                    fingerprint: fp,
                    is_top_level_unconditional: is_top_uncond,
                    is_unique_in_file: true,
                    is_builtin_shadow: false,
                    body_is_supported_compound,
                    eligible_callable_target: false,
                });
                if let Some(b) = body_node {
                    let body_scope = WalkScope {
                        in_function_idx: Some(sym_idx),
                        in_unrepresentable_fn: scope.in_unrepresentable_fn,
                        is_conditional: scope.is_conditional,
                        in_isolated_subshell: scope.in_isolated_subshell,
                        in_pipeline: scope.in_pipeline,
                        subshell_end_byte: scope.subshell_end_byte,
                        has_parse_error: node_err,
                    };
                    self.walk_stmt(b, src, body_scope, ts_cursor, ast_buf);
                }
                if let Some(redir) = node.child_by_field_name("redirect") {
                    self.walk_exprs_for_substitutions(redir, src, scope, ts_cursor, ast_buf);
                }
            }
            "redirected_statement" => {
                let body = node.child_by_field_name("body");
                if scope.in_function_idx.is_none()
                    && !body.is_some_and(|b| b.kind() == "function_definition")
                {
                    self.has_unknown_top_level_stmt = true;
                }
                if let Some(b) = body {
                    self.walk_stmt(b, src, scope, ts_cursor, ast_buf);
                }
                let mut cur = node.walk();
                for ch in node.named_children(&mut cur) {
                    if Some(ch.id()) != body.map(|b| b.id()) {
                        self.walk_exprs_for_substitutions(ch, src, scope, ts_cursor, ast_buf);
                    }
                }
            }
            "subshell" => {
                if scope.in_function_idx.is_none() {
                    self.has_unknown_top_level_stmt = true;
                }
                let sub_scope = WalkScope {
                    in_isolated_subshell: true,
                    subshell_end_byte: Some(node.end_byte()),
                    ..scope
                };
                let mut cur = node.walk();
                for ch in node.named_children(&mut cur) {
                    self.walk_stmt(ch, src, sub_scope, ts_cursor, ast_buf);
                }
            }
            "pipeline" => {
                if scope.in_function_idx.is_none() {
                    self.has_unknown_top_level_stmt = true;
                }
                let pipe_scope = WalkScope {
                    in_pipeline: true,
                    ..scope
                };
                let mut cur = node.walk();
                for ch in node.named_children(&mut cur) {
                    self.walk_stmt(ch, src, pipe_scope, ts_cursor, ast_buf);
                }
            }
            "command_substitution" | "process_substitution" => {
                if scope.in_function_idx.is_none() {
                    self.has_unknown_top_level_stmt = true;
                }
                let sub_scope = WalkScope {
                    in_isolated_subshell: true,
                    subshell_end_byte: Some(node.end_byte()),
                    ..scope
                };
                let mut cur = node.walk();
                for ch in node.named_children(&mut cur) {
                    self.walk_stmt(ch, src, sub_scope, ts_cursor, ast_buf);
                }
            }
            "test_command" => {
                if scope.in_function_idx.is_none() {
                    self.has_unknown_top_level_stmt = true;
                }
                self.walk_exprs_for_substitutions(node, src, scope, ts_cursor, ast_buf);
            }
            "if_statement" | "elif_clause" | "else_clause" | "case_statement" | "case_item"
            | "last_case_item" | "for_statement" | "c_style_for_statement" | "while_statement"
            | "list" | "negated_command" => {
                if scope.in_function_idx.is_none() {
                    self.has_unknown_top_level_stmt = true;
                }
                let cond_scope = WalkScope {
                    is_conditional: true,
                    ..scope
                };
                let mut cur = node.walk();
                for ch in node.named_children(&mut cur) {
                    self.walk_stmt(ch, src, cond_scope, ts_cursor, ast_buf);
                }
            }
            "unset_command" => {
                let mut cur = node.walk();
                let mut is_var_only = false;
                let mut after_double_dash = false;
                let mut saw_target = false;
                for ch in node.named_children(&mut cur) {
                    let txt = node_text(ch, src);
                    if !after_double_dash && ch.kind() == "word" && txt.starts_with('-') {
                        if txt == "--" {
                            after_double_dash = true;
                        } else if txt == "-v" {
                            is_var_only = true;
                        } else if txt.contains('f') {
                            is_var_only = false;
                        }
                        continue;
                    }
                    saw_target = true;
                    if matches!(ch.kind(), "word" | "variable_name")
                        && is_representable_bash_func_name(&txt)
                    {
                        if !is_var_only {
                            if scope.in_isolated_subshell {
                                self.has_any_subshell_unset = true;
                                self.subshell_taint_spans.push((
                                    node.start_byte(),
                                    scope.subshell_end_byte.unwrap_or(node.end_byte()),
                                ));
                            } else {
                                self.unset_names.insert(txt);
                            }
                        }
                    } else if !is_var_only {
                        if scope.in_isolated_subshell {
                            self.has_any_subshell_unset = true;
                            self.subshell_taint_spans.push((
                                node.start_byte(),
                                scope.subshell_end_byte.unwrap_or(node.end_byte()),
                            ));
                        } else {
                            self.has_dynamic_unset = true;
                        }
                    }
                }
                if !saw_target {
                    if scope.in_isolated_subshell {
                        self.has_any_subshell_unset = true;
                    } else {
                        self.has_dynamic_unset = true;
                    }
                }
            }
            "declaration_command" => {
                let txt = node_text(node, src);
                if txt.starts_with("declare ")
                    || txt.starts_with("typeset ")
                    || txt.starts_with("export ")
                    || txt.starts_with("readonly ")
                {
                    let mut cur = node.walk();
                    for ch in node.named_children(&mut cur) {
                        if ch.kind() == "word" {
                            let w = node_text(ch, src);
                            if w == "-f" || w == "-F" {
                                self.has_dynamic_unset = true;
                            }
                        }
                        self.walk_exprs_for_substitutions(ch, src, scope, ts_cursor, ast_buf);
                    }
                }
            }
            "variable_assignment" | "variable_assignments" => {
                self.walk_exprs_for_substitutions(node, src, scope, ts_cursor, ast_buf);
            }
            "command" => {
                let Some(name_node) = node.child_by_field_name("name") else {
                    return;
                };
                let cmd_kind = classify_command_name(name_node, src);
                let mut args = Vec::new();
                let mut has_var_assign_or_redirect = false;
                let mut acur = node.walk();
                for (idx, ch) in node.children(&mut acur).enumerate() {
                    if node.field_name_for_child(idx as u32) == Some("argument") {
                        args.push(ch);
                    } else if matches!(ch.kind(), "variable_assignment" | "file_redirect" | "heredoc_redirect" | "herestring_redirect") {
                        has_var_assign_or_redirect = true;
                    }
                }

                let raw_name = node_text(name_node, src);
                let line = node.start_position().row as u32 + 1;

                // Walk substitutions in args/assignments
                self.walk_exprs_for_substitutions(node, src, scope, ts_cursor, ast_buf);

                if let BashCallKind::StaticWord(ref w) = cmd_kind {
                    if w == "source" || w == "." {
                        self.has_any_source_cmd = true;
                        let raw_arg_str = args
                            .first()
                            .map(|a| node_text(*a, src))
                            .unwrap_or_default();
                        let is_top_uncond = scope.in_function_idx.is_none()
                            && !scope.is_conditional
                            && !scope.in_isolated_subshell
                            && !scope.in_pipeline
                            && !node_err
                            && !has_var_assign_or_redirect;
                        let site_kind = if is_top_uncond
                            && args.len() == 1
                            && self.first_cd_byte.is_none_or(|b| node.start_byte() < b)
                        {
                            if let Some(resolved) =
                                parse_static_bash_source_arg(args[0], src, &self.rel_path)
                            {
                                BashSourceKind::StaticScriptRelative {
                                    resolved_rel_path: resolved,
                                }
                            } else {
                                let ext_missing = raw_arg_str.starts_with('/')
                                    || raw_arg_str.starts_with("\"/");
                                BashSourceKind::Unsupported {
                                    is_external_or_missing: ext_missing,
                                    is_top_level: true,
                                }
                            }
                        } else {
                            let ext_missing = raw_arg_str.starts_with('/')
                                || raw_arg_str.starts_with("\"/");
                            BashSourceKind::Unsupported {
                                is_external_or_missing: ext_missing,
                                is_top_level: scope.in_function_idx.is_none(),
                            }
                        };
                        self.source_sites.push(BashSourceSite {
                            raw_target: raw_arg_str,
                            kind: site_kind,
                            line,
                            start_byte: node.start_byte(),
                            end_byte: node.end_byte(),
                        });
                        return;
                    }

                    match w.as_str() {
                        "cd" | "pushd" | "popd" => {
                            self.record_cd(node.start_byte(), scope);
                        }
                        "eval" => {
                            self.has_eval = true;
                            if self.first_eval_byte.is_none_or(|b| node.start_byte() < b) {
                                self.first_eval_byte = Some(node.start_byte());
                            }
                        }
                        "alias" | "unalias" => {
                            self.has_alias_or_expand_aliases = true;
                        }
                        "shopt" => {
                            if args.iter().any(|a| node_text(*a, src) == "expand_aliases") {
                                self.has_alias_or_expand_aliases = true;
                            }
                        }
                        "trap" => {
                            self.has_trap = true;
                        }
                        "return" | "exit" => {
                            if scope.in_function_idx.is_none() {
                                self.has_top_level_return_or_exit = true;
                            }
                        }
                        "command" | "builtin" | "env" | "exec" => {
                            let mut inner_node = None;
                            let mut inner_idx = 0usize;
                            let mut after_double_dash = false;
                            for (i, a) in args.iter().enumerate() {
                                let t = node_text(*a, src);
                                if !after_double_dash && a.kind() == "word" && t == "--" {
                                    after_double_dash = true;
                                    continue;
                                }
                                if !after_double_dash && a.kind() == "word" && t.starts_with('-') {
                                    continue;
                                }
                                if w == "env"
                                    && (a.kind() == "variable_assignment"
                                        || (a.kind() == "word" && t.contains('=')))
                                {
                                    continue;
                                }
                                inner_node = Some(*a);
                                inner_idx = i;
                                break;
                            }
                            let inner_target = inner_node
                                .map(|n| node_text(n, src))
                                .unwrap_or_default();
                            let inner_is_dynamic = inner_node.is_some_and(|n| {
                                n.kind() != "word" || node_text(n, src).contains('\\')
                            });
                            if scope.in_function_idx.is_none() {
                                self.has_unknown_top_level_stmt = true;
                            }
                            if inner_is_dynamic {
                                if scope.in_isolated_subshell {
                                    self.has_any_subshell_unset = true;
                                    self.subshell_taint_spans.push((
                                        node.start_byte(),
                                        scope.subshell_end_byte.unwrap_or(node.end_byte()),
                                    ));
                                } else if scope.in_unrepresentable_fn {
                                    self.has_dynamic_unset = true;
                                }
                                if !scope.in_unrepresentable_fn {
                                    self.call_sites.push(BashCallSite {
                                        enclosing_symbol_idx: scope.in_function_idx,
                                        raw_target: format!("{w} {inner_target}"),
                                        kind: BashCallKind::Dynamic(format!("{w} {inner_target}")),
                                        line,
                                        byte_offset: node.start_byte(),
                                        in_subshell_or_pipeline: scope.in_isolated_subshell,
                                        has_parse_error: node_err,
                                    });
                                }
                                return;
                            }
                            match inner_target.as_str() {
                                "source" | "." => {
                                    self.has_any_source_cmd = true;
                                    self.source_sites.push(BashSourceSite {
                                        raw_target: raw_name.clone(),
                                        kind: BashSourceKind::Unsupported {
                                            is_external_or_missing: false,
                                            is_top_level: scope.in_function_idx.is_none(),
                                        },
                                        line,
                                        start_byte: node.start_byte(),
                                        end_byte: node.end_byte(),
                                    });
                                }
                                "eval" => {
                                    self.has_eval = true;
                                    if self.first_eval_byte.is_none_or(|b| node.start_byte() < b) {
                                        self.first_eval_byte = Some(node.start_byte());
                                    }
                                }
                                "unset" => {
                                    if scope.in_isolated_subshell {
                                        self.has_any_subshell_unset = true;
                                        self.subshell_taint_spans.push((
                                            node.start_byte(),
                                            scope.subshell_end_byte.unwrap_or(node.end_byte()),
                                        ));
                                    } else {
                                        self.has_dynamic_unset = true;
                                    }
                                }
                                "cd" | "pushd" | "popd" => {
                                    self.record_cd(node.start_byte(), scope);
                                }
                                "alias" | "unalias" => {
                                    self.has_alias_or_expand_aliases = true;
                                }
                                "shopt" => {
                                    if args
                                        .iter()
                                        .skip(inner_idx + 1)
                                        .any(|a| node_text(*a, src) == "expand_aliases")
                                    {
                                        self.has_alias_or_expand_aliases = true;
                                    }
                                }
                                "trap" => {
                                    self.has_trap = true;
                                }
                                _ => {}
                            }
                            let inner_is_known_builtin = is_bash_builtin(&inner_target);
                            if !scope.in_unrepresentable_fn {
                                self.call_sites.push(BashCallSite {
                                    enclosing_symbol_idx: scope.in_function_idx,
                                    raw_target: raw_name,
                                    kind: BashCallKind::WrapperDispatch {
                                        wrapper: w.clone(),
                                        inner_target,
                                        inner_is_known_builtin,
                                    },
                                    line,
                                    byte_offset: node.start_byte(),
                                    in_subshell_or_pipeline: scope.in_isolated_subshell,
                                    has_parse_error: node_err,
                                });
                            }
                            return;
                        }
                        _ => {}
                    }
                }

                if matches!(cmd_kind, BashCallKind::Dynamic(_)) {
                    if scope.in_isolated_subshell {
                        self.has_any_subshell_unset = true;
                        self.subshell_taint_spans.push((
                            node.start_byte(),
                            scope.subshell_end_byte.unwrap_or(node.end_byte()),
                        ));
                    } else if scope.in_unrepresentable_fn {
                        self.has_dynamic_unset = true;
                    }
                }

                if scope.in_function_idx.is_none() {
                    self.has_unknown_top_level_stmt = true;
                }

                if !scope.in_unrepresentable_fn {
                    self.call_sites.push(BashCallSite {
                        enclosing_symbol_idx: scope.in_function_idx,
                        raw_target: raw_name,
                        kind: cmd_kind,
                        line,
                        byte_offset: node.start_byte(),
                        in_subshell_or_pipeline: scope.in_isolated_subshell,
                        has_parse_error: node_err,
                    });
                }
            }
            _ => {
                if scope.in_function_idx.is_none() {
                    self.has_unknown_top_level_stmt = true;
                }
                let mut cur = node.walk();
                for ch in node.named_children(&mut cur) {
                    self.walk_stmt(ch, src, scope, ts_cursor, ast_buf);
                }
            }
        }
    }

    fn walk_exprs_for_substitutions<'a>(
        &mut self,
        node: Node<'a>,
        src: &[u8],
        scope: WalkScope,
        ts_cursor: &mut tree_sitter::TreeCursor<'a>,
        ast_buf: &mut Vec<u8>,
    ) {
        let mut cur = node.walk();
        for ch in node.named_children(&mut cur) {
            match ch.kind() {
                "command_substitution" | "process_substitution" => {
                    if scope.in_function_idx.is_none() {
                        self.has_unknown_top_level_stmt = true;
                    }
                    let sub_scope = WalkScope {
                        in_isolated_subshell: true,
                        subshell_end_byte: Some(ch.end_byte()),
                        ..scope
                    };
                    let mut scur = ch.walk();
                    for inner in ch.named_children(&mut scur) {
                        self.walk_stmt(inner, src, sub_scope, ts_cursor, ast_buf);
                    }
                }
                _ => {
                    self.walk_exprs_for_substitutions(ch, src, scope, ts_cursor, ast_buf);
                }
            }
        }
    }
}

pub fn extract_bash_file_from_tree(
    rel_path: &str,
    source_bytes: &[u8],
    tree: Option<&Tree>,
) -> BashFileExtraction {
    extract_bash_file_from_tree_admitted(rel_path, source_bytes, tree, None)
        .unwrap_or_else(|never| unreachable!("ordinary Bash extraction has no governor: {never}"))
}

pub(crate) fn extract_bash_file_from_tree_admitted(
    rel_path: &str,
    source_bytes: &[u8],
    tree: Option<&Tree>,
    mut scratch: Option<&mut RustBatchScratch>,
) -> Result<BashFileExtraction, ResourceBudgetError> {
    let norm_path = normalize_bash_rel_path(rel_path);
    let module_name = module_name_from_bash_rel_path(&norm_path);
    let admitted = is_bash_source_admitted(&norm_path, source_bytes);

    if !admitted {
        let h = blake3::hash(source_bytes).to_hex().to_string();
        return Ok(BashFileExtraction {
            rel_path: norm_path,
            module_name,
            is_admitted: false,
            parse_status: BashParseStatus::Failed,
            parse_error_count: 1,
            symbols: Vec::new(),
            unrepresentable_funcs: Vec::new(),
            source_sites: Vec::new(),
            call_sites: Vec::new(),
            first_cd_byte: None,
            has_eval: false,
            first_eval_byte: None,
            has_alias_or_expand_aliases: false,
            has_trap: false,
            has_top_level_return_or_exit: false,
            has_unknown_top_level_stmt: false,
            has_any_source_cmd: false,
            has_dynamic_unset: false,
            has_any_subshell_unset: false,
            unset_names: BTreeSet::new(),
            subshell_taint_spans: Vec::new(),
            has_nested_or_conditional_or_dup_func: false,
            has_dirname_shadow: false,
            has_top_level_parse_error: true,
            provider_complete: false,
            body_fp: h.clone(),
            provider_fp: h.clone(),
            resolution_fp: h,
        });
    }

    let Some(t) = tree else {
        let h = blake3::hash(source_bytes).to_hex().to_string();
        return Ok(BashFileExtraction {
            rel_path: norm_path,
            module_name,
            is_admitted: true,
            parse_status: BashParseStatus::Failed,
            parse_error_count: 1,
            symbols: Vec::new(),
            unrepresentable_funcs: Vec::new(),
            source_sites: Vec::new(),
            call_sites: Vec::new(),
            first_cd_byte: None,
            has_eval: false,
            first_eval_byte: None,
            has_alias_or_expand_aliases: false,
            has_trap: false,
            has_top_level_return_or_exit: false,
            has_unknown_top_level_stmt: false,
            has_any_source_cmd: false,
            has_dynamic_unset: false,
            has_any_subshell_unset: false,
            unset_names: BTreeSet::new(),
            subshell_taint_spans: Vec::new(),
            has_nested_or_conditional_or_dup_func: false,
            has_dirname_shadow: false,
            has_top_level_parse_error: true,
            provider_complete: false,
            body_fp: h.clone(),
            provider_fp: h.clone(),
            resolution_fp: h,
        });
    };

    let root = t.root_node();
    let parse_error_count = count_parse_errors(root);
    let parse_status = if parse_error_count == 0 {
        BashParseStatus::Ok
    } else {
        BashParseStatus::PartialError
    };

    let exact = scratch.as_ref().is_some_and(|scratch| scratch.uses_exact_extraction_layouts());
    let (functions, commands, taint_spans) = if exact {
        const CENSUS: &str = "bash-extraction-census";
        (
            count_extraction_sites(root, |kind| kind == "function_definition", CENSUS)?,
            count_extraction_sites(root, |kind| kind == "command", CENSUS)?,
            count_extraction_rows(root, |node| match node.kind() {
                "command" => 1,
                "unset_command" => node.named_child_count(),
                _ => 0,
            }, CENSUS)?,
        )
    } else {
        (0, 0, 0)
    };
    // A command can emit one site of each kind, including wrapper dispatch
    // of a source command. An unset can emit one taint span per target.
    let mut state = ExtractState {
        rel_path: norm_path.clone(),
        symbols: reserve_extraction_rows(scratch.as_deref_mut(), functions, "bash-extraction-symbols")?,
        unrepresentable_funcs: reserve_extraction_rows(scratch.as_deref_mut(), functions, "bash-extraction-unrepresentable")?,
        source_sites: reserve_extraction_rows(scratch.as_deref_mut(), commands, "bash-extraction-sources")?,
        call_sites: reserve_extraction_rows(scratch.as_deref_mut(), commands, "bash-extraction-calls")?,
        first_cd_byte: None,
        has_eval: false,
        first_eval_byte: None,
        has_alias_or_expand_aliases: false,
        has_trap: false,
        has_top_level_return_or_exit: false,
        has_unknown_top_level_stmt: false,
        has_any_source_cmd: false,
        has_dynamic_unset: false,
        has_any_subshell_unset: false,
        unset_names: BTreeSet::new(),
        subshell_taint_spans: reserve_extraction_rows(scratch.as_deref_mut(), taint_spans, "bash-extraction-taint-spans")?,
        has_nested_or_conditional_or_dup_func: false,
        has_dirname_shadow: false,
        has_top_level_parse_error: false,
    };

    let mut ts_cursor = root.walk();
    let mut ast_buf = reserve_extraction_rows(
        scratch.as_deref_mut(), BOUNDED_HASH_BUF_CAP, "bash-extraction-hash",
    )?;
    state.walk_stmt(
        root,
        source_bytes,
        WalkScope {
            in_function_idx: None,
            in_unrepresentable_fn: false,
            is_conditional: false,
            in_isolated_subshell: false,
            in_pipeline: false,
            subshell_end_byte: None,
            has_parse_error: false,
        },
        &mut ts_cursor,
        &mut ast_buf,
    );

    // Count occurrences per representable function name to detect duplicate/redefined functions
    let mut name_counts: BTreeMap<String, usize> = BTreeMap::new();
    for s in &state.symbols {
        *name_counts.entry(s.name.clone()).or_insert(0) += 1;
    }
    if name_counts.values().any(|&c| c > 1) {
        state.has_nested_or_conditional_or_dup_func = true;
    }

    // Assign exact canonical keys (ordinal suffixes for duplicates/non-durable symbols)
    let mut name_ord: BTreeMap<String, usize> = BTreeMap::new();
    for s in &mut state.symbols {
        let cnt = name_counts.get(&s.name).copied().unwrap_or(1);
        s.is_unique_in_file = cnt == 1;
        s.is_builtin_shadow = is_bash_builtin(&s.name);
        s.qualified_name = s.name.clone();
        if !s.is_unique_in_file
            || s.identity_stability == IrIdentityStability::SnapshotOrdinalOnly
            || s.has_parse_error
        {
            s.identity_stability = IrIdentityStability::SnapshotOrdinalOnly;
            let ord = name_ord.entry(s.name.clone()).or_insert(0);
            let cur_ord = *ord;
            *ord += 1;
            let mut h = blake3::Hasher::new();
            h.update(s.key.rel_path.as_bytes());
            h.update(s.name.as_bytes());
            h.update(&s.start_line.to_le_bytes());
            let hex8 = &h.finalize().to_hex()[..8];
            s.key.sig_hash = Some(format!("{hex8}_{cur_ord}"));
            s.eligible_callable_target = false;
        } else {
            s.eligible_callable_target = s.is_top_level_unconditional
                && s.body_is_supported_compound
                && !s.has_parse_error
                && !s.is_builtin_shadow
                && !state.unset_names.contains(&s.name);
        }
    }

    // Also evaluate whether any call_site is unknown top-level stmt only if it calls a known unique
    // declared function AFTER its declaration; wait: top-level calls to declared functions are valid
    // executable statements, whereas provider_complete requires a definition-only provider (SH-C09)!
    let body_fp = blake3::hash(source_bytes).to_hex().to_string();
    let mut ext = BashFileExtraction {
        rel_path: norm_path,
        module_name,
        is_admitted: true,
        parse_status,
        parse_error_count,
        symbols: state.symbols,
        unrepresentable_funcs: state.unrepresentable_funcs,
        source_sites: state.source_sites,
        call_sites: state.call_sites,
        first_cd_byte: state.first_cd_byte,
        has_eval: state.has_eval,
        first_eval_byte: state.first_eval_byte,
        has_alias_or_expand_aliases: state.has_alias_or_expand_aliases,
        has_trap: state.has_trap,
        has_top_level_return_or_exit: state.has_top_level_return_or_exit,
        has_unknown_top_level_stmt: state.has_unknown_top_level_stmt,
        has_any_source_cmd: state.has_any_source_cmd,
        has_dynamic_unset: state.has_dynamic_unset,
        has_any_subshell_unset: state.has_any_subshell_unset,
        unset_names: state.unset_names,
        subshell_taint_spans: state.subshell_taint_spans,
        has_nested_or_conditional_or_dup_func: state.has_nested_or_conditional_or_dup_func,
        has_dirname_shadow: state.has_dirname_shadow,
        has_top_level_parse_error: state.has_top_level_parse_error,
        provider_complete: false,
        body_fp,
        provider_fp: String::new(),
        resolution_fp: String::new(),
    };
    ext.provider_complete = recompute_bash_provider_complete(&ext);
    ext.provider_fp = recompute_bash_provider_fp(&ext);
    ext.resolution_fp = recompute_bash_resolution_fp(&ext);
    Ok(ext)
}

pub fn bash_has_source_or_dot_shadow(ext: &BashFileExtraction) -> bool {
    ext.symbols.iter().any(|s| s.name == "source")
        || ext
            .unrepresentable_funcs
            .iter()
            .any(|uf| uf.raw_name == "source" || uf.raw_name == ".")
}

pub fn bash_has_non_subshell_dynamic_exec(ext: &BashFileExtraction) -> bool {
    ext.has_dynamic_unset
        || ext
            .call_sites
            .iter()
            .any(|cs| matches!(cs.kind, BashCallKind::Dynamic(_)) && !cs.in_subshell_or_pipeline)
}

pub fn bash_has_any_dynamic_exec(ext: &BashFileExtraction) -> bool {
    ext.has_dynamic_unset
        || ext
            .call_sites
            .iter()
            .any(|cs| matches!(cs.kind, BashCallKind::Dynamic(_)))
}

pub fn recompute_bash_provider_complete(ext: &BashFileExtraction) -> bool {
    ext.is_admitted
        && ext.first_cd_byte.is_none()
        && !ext.has_any_source_cmd
        && !ext.has_top_level_return_or_exit
        && !ext.has_trap
        && !ext.has_eval
        && !ext.has_alias_or_expand_aliases
        && !ext.has_dynamic_unset
        && !ext.has_any_subshell_unset
        && ext.unset_names.is_empty()
        && !ext.has_nested_or_conditional_or_dup_func
        && !ext.has_dirname_shadow
        && !bash_has_source_or_dot_shadow(ext)
        && !bash_has_any_dynamic_exec(ext)
        && !ext.has_unknown_top_level_stmt
        && !ext.has_top_level_parse_error
        && ext.unrepresentable_funcs.is_empty()
        && ext.parse_error_count == 0
}

pub fn recompute_bash_provider_fp(ext: &BashFileExtraction) -> String {
    let provider_complete = recompute_bash_provider_complete(ext);
    let source_or_dot_shadow = bash_has_source_or_dot_shadow(ext);
    let non_subshell_dyn = bash_has_non_subshell_dynamic_exec(ext);
    let any_dyn = bash_has_any_dynamic_exec(ext);
    let mut h = blake3::Hasher::new();
    h.update(b"bash-prov-fp-v2\0");
    h.update(&BASH_GRAMMAR_EPOCH.to_le_bytes());
    h.update(&ext.parse_error_count.to_le_bytes());
    h.update(&[
        provider_complete as u8,
        ext.first_cd_byte.is_some() as u8,
        ext.has_eval as u8,
        ext.has_alias_or_expand_aliases as u8,
        ext.has_trap as u8,
        ext.has_top_level_return_or_exit as u8,
        ext.has_unknown_top_level_stmt as u8,
        ext.has_any_source_cmd as u8,
        ext.has_dynamic_unset as u8,
        ext.has_any_subshell_unset as u8,
        ext.has_nested_or_conditional_or_dup_func as u8,
        ext.has_dirname_shadow as u8,
        source_or_dot_shadow as u8,
        non_subshell_dyn as u8,
        any_dyn as u8,
        ext.has_top_level_parse_error as u8,
    ]);
    for u in &ext.unset_names {
        h.update(b"unset:");
        h.update(u.as_bytes());
    }
    h.update(&(ext.symbols.len() as u64).to_le_bytes());
    for s in &ext.symbols {
        h.update(s.key.to_canonical_string().as_bytes());
        h.update(&[
            s.identity_stability as u8,
            s.eligible_callable_target as u8,
            s.has_parse_error as u8,
        ]);
    }
    h.update(&(ext.unrepresentable_funcs.len() as u64).to_le_bytes());
    for uf in &ext.unrepresentable_funcs {
        h.update(uf.raw_name.as_bytes());
        h.update(&uf.line.to_le_bytes());
    }
    h.update(&(ext.source_sites.len() as u64).to_le_bytes());
    for ss in &ext.source_sites {
        h.update(ss.raw_target.as_bytes());
        match &ss.kind {
            BashSourceKind::StaticScriptRelative { resolved_rel_path } => {
                h.update(&[1]);
                h.update(resolved_rel_path.as_bytes());
            }
            BashSourceKind::Unsupported {
                is_external_or_missing,
                is_top_level,
            } => {
                h.update(&[0, *is_external_or_missing as u8, *is_top_level as u8]);
            }
        }
    }
    h.finalize().to_hex().to_string()
}

pub fn recompute_bash_resolution_fp(ext: &BashFileExtraction) -> String {
    let provider_fp = recompute_bash_provider_fp(ext);
    let mut h = blake3::Hasher::new();
    h.update(b"bash-res-fp-v3\0");
    h.update(provider_fp.as_bytes());
    h.update(ext.body_fp.as_bytes());
    h.update(&(ext.call_sites.len() as u64).to_le_bytes());
    for cs in &ext.call_sites {
        h.update(cs.raw_target.as_bytes());
        h.update(&cs.line.to_le_bytes());
        h.update(&cs.byte_offset.to_le_bytes());
    }
    h.finalize().to_hex().to_string()
}
