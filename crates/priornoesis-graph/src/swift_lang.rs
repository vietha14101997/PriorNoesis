//! Single-parse Tree-sitter Swift extractor (`tree-sitter-swift = "=0.7.4"`, ABI 15).
//! Extracts physical symbols with recursive `SW-B-F02` identities, AST-v2 fingerprints,
//! lexical `#if`/`#elseif`/`#else`/`#endif` depth tainting, `ERROR`/`MISSING` quarantine,
//! local shadowing/visibility metadata, inheritance specs, imports, and call sites.

use crate::partition_driver::{
    add_work, count_extraction_rows, count_extraction_sites, mul_work, reserve_extraction_rows,
};
use crate::ast_v2::{assign_sig_hashes_admitted, compute_swift_ast_v2_reusing, SigCandidate, BOUNDED_HASH_BUF_CAP};
use crate::ir::IrIdentityStability;
use crate::scanner::is_swift_source_admitted;
use priornoesis_symbol::{Fingerprint, SymbolKey};
use std::cell::Cell;
use std::collections::BTreeSet;
use tree_sitter::{Node, Parser};

thread_local! {
    static SW_FILE_PARSE_CALLS: Cell<u64> = const { Cell::new(0) };
    static SW_PARSER_INIT_CALLS: Cell<u64> = const { Cell::new(0) };
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SwiftThreadParseStats {
    pub file_parse_calls: u64,
    pub parser_init_calls: u64,
}

pub fn reset_swift_thread_parse_stats() {
    SW_FILE_PARSE_CALLS.with(|c| c.set(0));
    SW_PARSER_INIT_CALLS.with(|c| c.set(0));
}

pub fn swift_thread_parse_stats() -> SwiftThreadParseStats {
    SwiftThreadParseStats {
        file_parse_calls: SW_FILE_PARSE_CALLS.with(|c| c.get()),
        parser_init_calls: SW_PARSER_INIT_CALLS.with(|c| c.get()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SwiftParseStatus {
    Ok,
    PartialError,
    Failed,
}

impl SwiftParseStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::PartialError => "partial_error",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SwiftVisibility {
    DefaultInternal,
    Private,
    Fileprivate,
    Public,
    Open,
}

impl SwiftVisibility {
    pub const fn is_file_local(self) -> bool {
        matches!(self, Self::Private | Self::Fileprivate)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SwiftCallableDispatch {
    NormalMethod,
    FinalMethod,
    StaticMethod,
    ClassMethod,
    FinalClassMethod,
    FreeFunction,
    Constructor,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwiftParamSpec {
    pub external_label: String,
    pub internal_name: Option<String>,
    pub norm_type: String,
    pub is_variadic: bool,
    pub has_default: bool,
    pub has_unsupported_modifier: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwiftLocalBinding {
    pub block_id: usize,
    pub name: String,
    pub decl_start_byte: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwiftLexicalBlock {
    pub id: usize,
    pub parent_id: Option<usize>,
    pub owner_callable_key: Option<String>,
    pub owner_type_key: Option<String>,
    pub start_byte: usize,
    pub end_byte: usize,
    pub in_callable_scope: bool,
    pub unmodeled_binding_after_byte: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwiftInheritanceEntry {
    pub owner_key: String,
    pub owner_kind: String,
    pub raw_target: String,
    pub line: u32,
    pub cfg_guarded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwiftImport {
    pub raw_module: String,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwiftArgKind {
    IntLiteral,
    FloatLiteral,
    StringLiteral,
    BoolLiteral,
    NilLiteral,
    IdentExpr(String),
    UnknownExpr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwiftCallArg {
    pub label: Option<String>,
    pub kind: SwiftArgKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwiftCallForm {
    DirectUnqualified {
        callee_name: String,
    },
    TypeOrModuleQualified {
        qualifier: String,
        member_name: String,
    },
    SelfMethod {
        member_name: String,
    },
    SuperMethod {
        member_name: String,
    },
    SelfInit,
    SuperInit,
    DynamicMember {
        raw_target: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwiftCallSite {
    pub form: SwiftCallForm,
    pub raw_target: String,
    pub enclosing_symbol: String,
    pub enclosing_type_key: Option<String>,
    pub block_id: usize,
    pub byte_offset: usize,
    pub line: u32,
    pub args: Vec<SwiftCallArg>,
    pub cfg_guarded: bool,
    pub has_trailing_closure: bool,
    pub has_unsupported_args: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwiftSymbol {
    pub key: String,
    pub symbol_key: SymbolKey,
    pub container: Option<String>,
    pub name: String,
    pub qualified_name: String,
    pub kind: String,
    pub start_line: u32,
    pub end_line: u32,
    pub header_start_byte: usize,
    pub decl_end_byte: usize,
    pub stmt_end_byte: usize,
    pub name_start_byte: usize,
    pub name_end_byte: usize,
    pub body_start_byte: usize,
    pub body_end_byte: usize,
    pub visibility: SwiftVisibility,
    pub effective_file_local: bool,
    pub is_final_type: bool,
    pub is_generic: bool,
    pub generic_param_names: Vec<String>,
    pub enclosing_is_generic: bool,
    pub has_unparsed_or_pack_params: bool,
    pub dispatch: Option<SwiftCallableDispatch>,
    pub params: Vec<SwiftParamSpec>,
    pub full_sig: Option<String>,
    pub sig_hash: Option<String>,
    pub identity_stability: IrIdentityStability,
    pub has_parse_error: bool,
    pub cfg_guarded: bool,
    pub enclosing_block_id: usize,
    pub owner_type_key: Option<String>,
    pub fingerprint: Option<Fingerprint>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwiftFileExtraction {
    pub rel_path: String,
    pub module_name: String,
    pub is_admitted: bool,
    pub body_fp: String,
    pub ast_v2_fp: Option<String>,
    pub parse_status: SwiftParseStatus,
    pub parse_error_count: u32,
    pub has_wildcard_import: bool,
    pub file_has_unclosed_cfg: bool,
    pub imports: Vec<SwiftImport>,
    pub local_extension_targets: BTreeSet<String>,
    pub typealias_names: BTreeSet<String>,
    pub nested_type_names: BTreeSet<String>,
    pub inheritance_entries: Vec<SwiftInheritanceEntry>,
    pub symbols: Vec<SwiftSymbol>,
    pub blocks: Vec<SwiftLexicalBlock>,
    pub local_bindings: Vec<SwiftLocalBinding>,
    pub call_sites: Vec<SwiftCallSite>,
}

#[derive(Debug, Clone)]
struct PendingSymbol {
    parent_temp_id: Option<usize>,
    is_extension: bool,
    is_callable: bool,
    always_hash: bool,
    name: String,
    kind: String,
    full_sig: String,
    start_line: u32,
    end_line: u32,
    header_start_byte: usize,
    decl_end_byte: usize,
    stmt_end_byte: usize,
    name_start_byte: usize,
    name_end_byte: usize,
    body_start_byte: usize,
    body_end_byte: usize,
    visibility: SwiftVisibility,
    effective_file_local: bool,
    is_final_type: bool,
    is_generic: bool,
    generic_param_names: Vec<String>,
    enclosing_is_generic: bool,
    has_unparsed_or_pack_params: bool,
    dispatch: Option<SwiftCallableDispatch>,
    params: Vec<SwiftParamSpec>,
    has_parse_error: bool,
    cfg_guarded: bool,
    enclosing_block_id: usize,
    owner_type_temp_id: Option<usize>,
    fingerprint: Option<Fingerprint>,
}

#[derive(Debug, Clone)]
struct ResolvedIdentity {
    container: Option<String>,
    sig_hash: Option<String>,
    full_sig_stored: Option<String>,
    identity_stability: IrIdentityStability,
    ordinal_num: Option<usize>,
    key: String,
    symbol_key: SymbolKey,
    qualified_name: String,
}

#[derive(Debug, Clone)]
struct RawCallSite {
    form: SwiftCallForm,
    raw_target: String,
    enclosing_temp_id: usize,
    enclosing_type_temp_id: Option<usize>,
    block_id: usize,
    byte_offset: usize,
    line: u32,
    args: Vec<SwiftCallArg>,
    cfg_guarded: bool,
    has_trailing_closure: bool,
    has_unsupported_args: bool,
}

#[derive(Debug, Clone)]
struct RawInheritanceEntry {
    owner_temp_id: usize,
    owner_kind: String,
    raw_target: String,
    line: u32,
    cfg_guarded: bool,
}

fn make_failed_swift_module_symbol(norm_rel: &str, module_name: &str, byte_len: usize) -> SwiftSymbol {
    let symbol_key = SymbolKey {
        rel_path: norm_rel.to_string(),
        container: None,
        name: "<module>".to_string(),
        kind: "module".to_string(),
        sig_hash: None,
    };
    SwiftSymbol {
        key: symbol_key.to_canonical_string(),
        symbol_key,
        container: None,
        name: "<module>".to_string(),
        qualified_name: module_name.to_string(),
        kind: "module".to_string(),
        start_line: 1,
        end_line: 1,
        header_start_byte: 0,
        decl_end_byte: byte_len,
        stmt_end_byte: byte_len,
        name_start_byte: 0,
        name_end_byte: 0,
        body_start_byte: 0,
        body_end_byte: byte_len,
        visibility: SwiftVisibility::DefaultInternal,
        effective_file_local: false,
        is_final_type: false,
        is_generic: false,
        generic_param_names: Vec::new(),
        enclosing_is_generic: false,
        has_unparsed_or_pack_params: false,
        dispatch: None,
        params: Vec::new(),
        full_sig: None,
        sig_hash: None,
        identity_stability: IrIdentityStability::DurableCanonical,
        has_parse_error: true,
        cfg_guarded: false,
        enclosing_block_id: 0,
        owner_type_key: None,
        fingerprint: None,
    }
}

#[derive(Default)]
pub(crate) struct SwiftParser {
    parser: Option<Parser>,
}

impl SwiftParser {
    pub(crate) fn reset(&mut self) {
        if let Some(parser) = self.parser.as_mut() {
            parser.reset();
        }
    }

    pub(crate) fn extract(&mut self, rel_path: &str, bytes: &[u8]) -> SwiftFileExtraction {
        extract_with_parser(rel_path, bytes, &mut self.parser, None).expect("legacy extraction has no scratch admission")
    }

    pub(crate) fn extract_with_scratch(
        &mut self, rel_path: &str, bytes: &[u8],
        scratch: &mut crate::partition_driver::RustBatchScratch,
    ) -> Result<SwiftFileExtraction, crate::resource::ResourceBudgetError> {
        extract_with_parser(rel_path, bytes, &mut self.parser, Some(scratch))
    }
}

pub fn extract_swift_file(rel_path: &str, bytes: &[u8]) -> SwiftFileExtraction {
    SwiftParser::default().extract(rel_path, bytes)
}

fn extract_with_parser(
    rel_path: &str, bytes: &[u8], parser: &mut Option<Parser>,
    mut scratch: Option<&mut crate::partition_driver::RustBatchScratch>,
) -> Result<SwiftFileExtraction, crate::resource::ResourceBudgetError> {
    let norm_rel = rel_path.replace('\\', "/").trim_start_matches("./").to_string();
    let module_name = derive_module_name(&norm_rel);
    let body_fp = hex::encode(blake3::hash(bytes).as_bytes());
    let is_admitted = is_swift_source_admitted(&norm_rel, bytes);

    if !is_admitted {
        return Ok(SwiftFileExtraction {
            rel_path: norm_rel,
            module_name,
            is_admitted: false,
            body_fp,
            ast_v2_fp: None,
            parse_status: SwiftParseStatus::Failed,
            parse_error_count: 1,
            has_wildcard_import: false,
            file_has_unclosed_cfg: false,
            imports: Vec::new(),
            local_extension_targets: BTreeSet::new(),
            typealias_names: BTreeSet::new(),
            nested_type_names: BTreeSet::new(),
            inheritance_entries: Vec::new(),
            symbols: Vec::new(),
            blocks: Vec::new(),
            local_bindings: Vec::new(),
            call_sites: Vec::new(),
        });
    }

    let source_str = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => {
            return Ok(SwiftFileExtraction {
                rel_path: norm_rel,
                module_name,
                is_admitted: false,
                body_fp,
                ast_v2_fp: None,
                parse_status: SwiftParseStatus::Failed,
                parse_error_count: 1,
                has_wildcard_import: false,
                file_has_unclosed_cfg: false,
                imports: Vec::new(),
                local_extension_targets: BTreeSet::new(),
                typealias_names: BTreeSet::new(),
                nested_type_names: BTreeSet::new(),
                inheritance_entries: Vec::new(),
                symbols: Vec::new(),
                blocks: Vec::new(),
                local_bindings: Vec::new(),
                call_sites: Vec::new(),
            });
        }
    };

    let mut configured = true;
    let parser = parser.get_or_insert_with(|| {
        let mut parser = Parser::new();
        let lang: tree_sitter::Language = tree_sitter_swift::LANGUAGE.into();
        SW_PARSER_INIT_CALLS.with(|c| c.set(c.get() + 1));
        configured = parser.set_language(&lang).is_ok();
        parser
    });
    if !configured {
        return Ok(SwiftFileExtraction {
            rel_path: norm_rel.clone(),
            module_name: module_name.clone(),
            is_admitted: true,
            body_fp,
            ast_v2_fp: None,
            parse_status: SwiftParseStatus::Failed,
            parse_error_count: 1,
            has_wildcard_import: false,
            file_has_unclosed_cfg: false,
            imports: Vec::new(),
            local_extension_targets: BTreeSet::new(),
            typealias_names: BTreeSet::new(),
            nested_type_names: BTreeSet::new(),
            inheritance_entries: Vec::new(),
            symbols: vec![make_failed_swift_module_symbol(&norm_rel, &module_name, bytes.len())],
            blocks: Vec::new(),
            local_bindings: Vec::new(),
            call_sites: Vec::new(),
        });
    }

    SW_FILE_PARSE_CALLS.with(|c| c.set(c.get() + 1));
    let Some(tree) = parser.parse(bytes, None) else {
        return Ok(SwiftFileExtraction {
            rel_path: norm_rel.clone(),
            module_name: module_name.clone(),
            is_admitted: true,
            body_fp,
            ast_v2_fp: None,
            parse_status: SwiftParseStatus::Failed,
            parse_error_count: 1,
            has_wildcard_import: false,
            file_has_unclosed_cfg: false,
            imports: Vec::new(),
            local_extension_targets: BTreeSet::new(),
            typealias_names: BTreeSet::new(),
            nested_type_names: BTreeSet::new(),
            inheritance_entries: Vec::new(),
            symbols: vec![make_failed_swift_module_symbol(&norm_rel, &module_name, bytes.len())],
            blocks: Vec::new(),
            local_bindings: Vec::new(),
            call_sites: Vec::new(),
        });
    };

    let root = tree.root_node();
    if let Some(scratch) = scratch.as_deref_mut() {
        use std::mem::size_of;
        let symbol = size_of::<SwiftSymbol>() + size_of::<PendingSymbol>()
            + size_of::<crate::compact_ir::CompactNodeFields<'_>>() + size_of::<SigCandidate>();
        let scope = size_of::<SwiftLexicalBlock>();
        let binding = size_of::<SwiftLocalBinding>();
        scratch.admit_syntax(root, |node| match node.kind() {
            "class_declaration" | "protocol_declaration" | "function_declaration"
            | "init_declaration" | "deinit_declaration" | "property_declaration"
            | "typealias_declaration" | "associatedtype_declaration" =>
                symbol + scope + binding,
            "enum_entry" => {
                let mut cursor = node.walk();
                node.children_by_field_name("name", &mut cursor).count()
                    * (symbol + size_of::<(Node<'_>, String)>())
            }
            "if_statement" | "guard_statement" | "while_statement" | "repeat_while_statement"
            | "for_statement" | "do_statement" | "catch_block" | "switch_entry"
            | "lambda_literal" | "statements" => 2 * scope + binding,
            "parameter" | "lambda_parameter" => size_of::<SwiftParamSpec>() + binding,
            "pattern" | "switch_pattern" | "capture_list_item" => binding,
            "inheritance_specifier" => size_of::<SwiftInheritanceEntry>(),
            "import_declaration" => size_of::<SwiftImport>(),
            "call_expression" => size_of::<SwiftCallSite>(),
            "value_argument" => size_of::<SwiftCallArg>(),
            _ => 0,
        }, |kind| {
            kind.ends_with("_type")
                || matches!(kind, "navigation_expression" | "call_expression"
                    | "prefix_expression" | "postfix_expression" | "type_arguments"
                    | "type_parameters" | "type_constraints" | "enum_type_parameters" | "attribute")
        })?;
    }
    let parse_error_count = count_errors_and_missing(root);
    let parse_status = if parse_error_count > 0 || root.has_error() {
        SwiftParseStatus::PartialError
    } else {
        SwiftParseStatus::Ok
    };

    let mut hash_cursor = root.walk();
    // The file fingerprint and declaration fingerprints hash sequentially.
    let mut hash_buf = reserve_extraction_rows(
        scratch.as_deref_mut(), BOUNDED_HASH_BUF_CAP, "swift-extraction-hash",
    )?;
    let ast_v2_fp = compute_swift_ast_v2_reusing(root, bytes, &mut hash_cursor, &mut hash_buf).ok();

    let total_lines = (source_str.bytes().filter(|&b| b == b'\n').count() as u32).max(1);
    let exact = scratch.as_ref().is_some_and(|scratch| scratch.uses_exact_extraction_layouts());
    let (declarations, imports, inherits, calls, nested_blocks, binding_sites) = if exact {
        const CENSUS: &str = "swift-extraction-census";
        (
            count_extraction_rows(root, |node| match node.kind() {
                "class_declaration" | "protocol_declaration" | "function_declaration"
                | "init_declaration" | "deinit_declaration" | "property_declaration" => 1,
                "enum_entry" => {
                    let mut cursor = node.walk();
                    node.children_by_field_name("name", &mut cursor).count()
                }
                _ => 0,
            }, CENSUS)?,
            count_extraction_sites(root, |kind| kind == "import_declaration", CENSUS)?,
            count_extraction_sites(root, |kind| kind == "inheritance_specifier", CENSUS)?,
            count_extraction_sites(root, |kind| kind == "call_expression", CENSUS)?,
            count_extraction_rows(root, |node| match node.kind() {
                // Conditional bindings may introduce one continuation scope.
                // An if also has then and else blocks.
                "if_statement" => 3,
                "guard_statement" | "while_statement" => 2,
                "class_declaration" | "function_declaration" | "init_declaration"
                | "repeat_while_statement" | "for_statement" | "do_statement"
                | "catch_block" | "switch_entry" | "lambda_literal" => 1,
                _ => 0,
            }, CENSUS)?,
            count_extraction_rows(root, |node| match node.kind() {
                "parameter" | "lambda_parameter" | "capture_list_item" | "catch_block" => 1,
                "if_statement" | "guard_statement" | "while_statement" => {
                    node.children_by_field_name("bound_identifier", &mut node.walk()).count()
                }
                "pattern" => (0..node.child_count()).filter(|&index| {
                    node.field_name_for_child(index as u32) == Some("bound_identifier")
                        || node.child(index).is_some_and(|child| child.kind() == "simple_identifier")
                }).count(),
                _ => 0,
            }, CENSUS)?,
        )
    } else {
        (0, 0, 0, 0, 0, 0)
    };
    let pending_rows = add_work(declarations, 1, "swift-extraction-pending")?;
    let block_rows = add_work(nested_blocks, 1, "swift-extraction-blocks")?;
    // A conditional binding can be visible both to a later condition and to
    // the body. Other binding sites are emitted at most once.
    let binding_rows = add_work(binding_sites, binding_sites, "swift-extraction-bindings")?;
    let mut blocks = reserve_extraction_rows(scratch.as_deref_mut(), block_rows, "swift-extraction-blocks")?;
    blocks.push(SwiftLexicalBlock {
            id: 0,
            parent_id: None,
            owner_callable_key: None,
            owner_type_key: None,
            start_byte: 0,
            end_byte: bytes.len(),
            in_callable_scope: false,
            unmodeled_binding_after_byte: None,
    });
    let mut ctx = ExtractCtx {
        source: bytes,
        unclosed_comment_byte: find_unclosed_block_comment_start(bytes),
        blocks,
        local_bindings: reserve_extraction_rows(scratch.as_deref_mut(), binding_rows, "swift-extraction-bindings")?,
        pending: reserve_extraction_rows(scratch.as_deref_mut(), pending_rows, "swift-extraction-pending")?,
        imports: reserve_extraction_rows(scratch.as_deref_mut(), imports, "swift-extraction-imports")?,
        local_extension_targets: BTreeSet::new(),
        typealias_names: BTreeSet::new(),
        nested_type_names: BTreeSet::new(),
        raw_inherits: reserve_extraction_rows(scratch.as_deref_mut(), inherits, "swift-extraction-raw-inherits")?,
        raw_calls: reserve_extraction_rows(scratch.as_deref_mut(), calls, "swift-extraction-raw-calls")?,
        cfg_depth: 0,
        saw_directive: false,
        unclosed_cfg: false,
        hash_cursor: root.walk(),
        hash_buf,
    };

    // Temp id 0 is always <module>
    ctx.pending.push(PendingSymbol {
        parent_temp_id: None,
        is_extension: false,
        is_callable: false,
        always_hash: false,
        name: "<module>".to_string(),
        kind: "module".to_string(),
        full_sig: String::new(),
        start_line: 1,
        end_line: total_lines,
        header_start_byte: 0,
        decl_end_byte: bytes.len(),
        stmt_end_byte: bytes.len(),
        name_start_byte: 0,
        name_end_byte: 0,
        body_start_byte: 0,
        body_end_byte: bytes.len(),
        visibility: SwiftVisibility::DefaultInternal,
        effective_file_local: false,
        is_final_type: false,
        is_generic: false,
        generic_param_names: Vec::new(),
        enclosing_is_generic: false,
        has_unparsed_or_pack_params: false,
        dispatch: None,
        params: Vec::new(),
        has_parse_error: parse_error_count > 0 || root.has_error(),
        cfg_guarded: false,
        enclosing_block_id: 0,
        owner_type_temp_id: None,
        fingerprint: ast_v2_fp.clone(),
    });

    extract_source_children(root, 0, None, false, false, false, 0, &mut ctx);
    if ctx.cfg_depth > 0 {
        ctx.unclosed_cfg = true;
    }

    let resolved = resolve_recursive_identities(&norm_rel, &ctx.pending, scratch.as_deref_mut())?;
    if let Some(scratch) = scratch.as_deref_mut() {
        const RESOURCE: &str = "swift-identity-projections";
        let references = ctx.blocks.iter().flat_map(|block| {
            [&block.owner_callable_key, &block.owner_type_key].into_iter().filter_map(|key| {
                key.as_deref().and_then(|key| key.parse::<usize>().ok())
            })
        })
            .chain(ctx.pending.iter().filter_map(|pending| pending.owner_type_temp_id))
            .chain(ctx.raw_inherits.iter().map(|entry| entry.owner_temp_id))
            .chain(ctx.raw_calls.iter().flat_map(|call| {
                [Some(call.enclosing_temp_id), call.enclosing_type_temp_id].into_iter().flatten()
            }));
        let bytes = references.filter_map(|id| resolved.get(id)).try_fold(0, |bytes, identity| {
            add_work(bytes, identity.key.len(), RESOURCE)
        })?;
        scratch.admit_extraction_payload(RESOURCE, &[(1, bytes)])?;
    }
    let mut blocks = ctx.blocks;
    for b in &mut blocks {
        if let Some(tid) = b
            .owner_callable_key
            .as_deref()
            .and_then(|s| s.parse::<usize>().ok())
        {
            b.owner_callable_key = resolved.get(tid).map(|r| r.key.clone());
        }
        if let Some(tid) = b
            .owner_type_key
            .as_deref()
            .and_then(|s| s.parse::<usize>().ok())
        {
            b.owner_type_key = resolved.get(tid).map(|r| r.key.clone());
        }
    }

    let mut symbols = reserve_extraction_rows(scratch.as_deref_mut(), ctx.pending.len(), "swift-extraction-symbols")?;
    symbols.extend(ctx
        .pending
        .into_iter()
        .enumerate()
        .map(|(i, p)| {
            let r = &resolved[i];
            SwiftSymbol {
                key: r.key.clone(),
                symbol_key: r.symbol_key.clone(),
                container: r.container.clone(),
                name: p.name,
                qualified_name: r.qualified_name.clone(),
                kind: p.kind,
                start_line: p.start_line,
                end_line: p.end_line,
                header_start_byte: p.header_start_byte,
                decl_end_byte: p.decl_end_byte,
                stmt_end_byte: p.stmt_end_byte,
                name_start_byte: p.name_start_byte,
                name_end_byte: p.name_end_byte,
                body_start_byte: p.body_start_byte,
                body_end_byte: p.body_end_byte,
                visibility: p.visibility,
                effective_file_local: p.effective_file_local,
                is_final_type: p.is_final_type,
                is_generic: p.is_generic,
                generic_param_names: p.generic_param_names,
                enclosing_is_generic: p.enclosing_is_generic,
                has_unparsed_or_pack_params: p.has_unparsed_or_pack_params,
                dispatch: p.dispatch,
                params: p.params,
                full_sig: r.full_sig_stored.clone(),
                sig_hash: r.sig_hash.clone(),
                identity_stability: r.identity_stability,
                has_parse_error: p.has_parse_error,
                cfg_guarded: p.cfg_guarded,
                enclosing_block_id: p.enclosing_block_id,
                owner_type_key: p
                    .owner_type_temp_id
                    .and_then(|tid| resolved.get(tid))
                    .map(|ri| ri.key.clone()),
                fingerprint: p.fingerprint,
            }
        }));

    let mut inheritance_entries = reserve_extraction_rows(
        scratch.as_deref_mut(), ctx.raw_inherits.len(), "swift-extraction-inheritances",
    )?;
    inheritance_entries.extend(ctx.raw_inherits
        .into_iter()
        .filter_map(|e| {
            resolved.get(e.owner_temp_id).map(|r| SwiftInheritanceEntry {
                owner_key: r.key.clone(),
                owner_kind: e.owner_kind,
                raw_target: e.raw_target,
                line: e.line,
                cfg_guarded: e.cfg_guarded,
            })
        }));

    let mut call_sites = reserve_extraction_rows(
        scratch.as_deref_mut(), ctx.raw_calls.len(), "swift-extraction-calls",
    )?;
    call_sites.extend(ctx.raw_calls
        .into_iter()
        .filter_map(|c| {
            resolved.get(c.enclosing_temp_id).map(|r| SwiftCallSite {
                form: c.form,
                raw_target: c.raw_target,
                enclosing_symbol: r.key.clone(),
                enclosing_type_key: c
                    .enclosing_type_temp_id
                    .and_then(|tid| resolved.get(tid))
                    .map(|ri| ri.key.clone()),
                block_id: c.block_id,
                byte_offset: c.byte_offset,
                line: c.line,
                args: c.args,
                cfg_guarded: c.cfg_guarded,
                has_trailing_closure: c.has_trailing_closure,
                has_unsupported_args: c.has_unsupported_args,
            })
        }));

    Ok(SwiftFileExtraction {
        rel_path: norm_rel,
        module_name,
        is_admitted: true,
        body_fp,
        ast_v2_fp: ast_v2_fp.as_ref().map(Fingerprint::as_storage_string),
        parse_status,
        parse_error_count,
        has_wildcard_import: false,
        file_has_unclosed_cfg: ctx.unclosed_cfg,
        imports: ctx.imports,
        local_extension_targets: ctx.local_extension_targets,
        typealias_names: ctx.typealias_names,
        nested_type_names: ctx.nested_type_names,
        inheritance_entries,
        symbols,
        blocks,
        local_bindings: ctx.local_bindings,
        call_sites,
    })
}

struct ExtractCtx<'a> {
    source: &'a [u8],
    unclosed_comment_byte: Option<usize>,
    blocks: Vec<SwiftLexicalBlock>,
    local_bindings: Vec<SwiftLocalBinding>,
    pending: Vec<PendingSymbol>,
    imports: Vec<SwiftImport>,
    local_extension_targets: BTreeSet<String>,
    typealias_names: BTreeSet<String>,
    nested_type_names: BTreeSet<String>,
    raw_inherits: Vec<RawInheritanceEntry>,
    raw_calls: Vec<RawCallSite>,
    cfg_depth: usize,
    saw_directive: bool,
    unclosed_cfg: bool,
    hash_cursor: tree_sitter::TreeCursor<'a>,
    hash_buf: Vec<u8>,
}

fn derive_module_name(rel_path: &str) -> String {
    let fname = rel_path.rsplit('/').next().unwrap_or(rel_path);
    fname.strip_suffix(".swift").unwrap_or(fname).to_string()
}

fn count_errors_and_missing(root: Node<'_>) -> u32 {
    let mut count = 0u32;
    let mut cursor = root.walk();
    let mut depth = 0usize;
    loop {
        let node = cursor.node();
        if node.is_error() || node.is_missing() {
            count = count.saturating_add(1);
        }
        if cursor.goto_first_child() {
            depth += 1;
            continue;
        }
        loop {
            if depth == 0 {
                return count;
            }
            if cursor.goto_next_sibling() {
                break;
            }
            cursor.goto_parent();
            depth -= 1;
        }
    }
}

/// Scans UTF-8 Swift source bytes outside comments/strings for an unterminated `/*` block comment.
/// Matches `SW-G-C03` where Tree-sitter Swift recovers subsequent lines as valid nodes.
fn find_unclosed_block_comment_start(bytes: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    let n = bytes.len();
    let mut block_start = None;
    let mut block_depth = 0;
    while i < n {
        if block_depth != 0 {
            if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth += 1;
                i += 2;
                continue;
            }
            if i + 1 < n && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                block_depth -= 1;
                if block_depth == 0 {
                    block_start = None;
                }
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        // Line comment
        if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment open
        if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            block_start = Some(i);
            block_depth = 1;
            i += 2;
            continue;
        }
        // Raw string / multiline string / regular string literal: #* "..." or """..."""
        if bytes[i] == b'#' || bytes[i] == b'"' {
            let mut hashes = 0usize;
            let mut j = i;
            while j < n && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < n && bytes[j] == b'"' {
                let triple = j + 2 < n && bytes[j + 1] == b'"' && bytes[j + 2] == b'"';
                i = j + if triple { 3 } else { 1 };
                while i < n {
                    if hashes == 0 && bytes[i] == b'\\' {
                        if i + 1 < n && bytes[i + 1] == b'(' {
                            i += 2;
                            let mut paren = 1usize;
                            while i < n && paren > 0 {
                                if bytes[i] == b'(' {
                                    paren += 1;
                                } else if bytes[i] == b')' {
                                    paren -= 1;
                                }
                                i += 1;
                            }
                            continue;
                        }
                        i = (i + 2).min(n);
                        continue;
                    }
                    if hashes > 0 && bytes[i] == b'\\' {
                        let mut k = i + 1;
                        let mut h = 0usize;
                        while k < n && bytes[k] == b'#' && h < hashes {
                            h += 1;
                            k += 1;
                        }
                        if h == hashes && k < n && bytes[k] == b'(' {
                            i = k + 1;
                            let mut paren = 1usize;
                            while i < n && paren > 0 {
                                if bytes[i] == b'(' {
                                    paren += 1;
                                } else if bytes[i] == b')' {
                                    paren -= 1;
                                }
                                i += 1;
                            }
                            continue;
                        }
                    }
                    if bytes[i] == b'"' {
                        let close_quotes_ok = if triple {
                            i + 2 < n && bytes[i + 1] == b'"' && bytes[i + 2] == b'"'
                        } else {
                            true
                        };
                        if close_quotes_ok {
                            let after_q = i + if triple { 3 } else { 1 };
                            let mut h = 0usize;
                            while after_q + h < n && bytes[after_q + h] == b'#' && h < hashes {
                                h += 1;
                            }
                            if h == hashes {
                                i = after_q + h;
                                break;
                            }
                        }
                    }
                    if !triple && bytes[i] == b'\n' {
                        break;
                    }
                    i += 1;
                }
                continue;
            }
        }
        i += 1;
    }
    block_start
}

fn node_text<'a>(node: Node<'_>, src: &'a [u8]) -> &'a str {
    std::str::from_utf8(&src[node.start_byte()..node.end_byte()]).unwrap_or("")
}

fn is_commented_out(node: Node<'_>, ctx: &ExtractCtx<'_>) -> bool {
    ctx.unclosed_comment_byte
        .is_some_and(|start| node.start_byte() >= start)
}

fn node_has_error_or_missing(node: Node<'_>) -> bool {
    node.is_error() || node.is_missing() || node.has_error()
}

fn decl_header_has_error_or_missing(node: Node<'_>) -> bool {
    if node.is_error() || node.is_missing() {
        return true;
    }
    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        if matches!(
            ch.kind(),
            "class_body" | "enum_class_body" | "protocol_body" | "function_body"
        ) {
            continue;
        }
        if ch.is_error() || ch.is_missing() || ch.has_error() {
            return true;
        }
    }
    false
}

fn update_directive_depth(node: Node<'_>, ctx: &mut ExtractCtx<'_>) {
    let txt = node_text(node, ctx.source).trim_start();
    ctx.saw_directive = true;
    if txt.starts_with("#if") {
        ctx.cfg_depth += 1;
    } else if txt.starts_with("#endif") {
        ctx.cfg_depth = ctx.cfg_depth.saturating_sub(1);
    }
}

fn node_contains_directive(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    let mut depth = 0usize;
    loop {
        if cursor.node().kind() == "directive" {
            return true;
        }
        if cursor.goto_first_child() {
            depth += 1;
            continue;
        }
        loop {
            if depth == 0 {
                return false;
            }
            if cursor.goto_next_sibling() {
                break;
            }
            cursor.goto_parent();
            depth -= 1;
        }
    }
}

fn extract_type_parameter_names(node: Node<'_>, src: &[u8]) -> Vec<String> {
    let mut names = BTreeSet::new();
    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        if ch.kind() == "type_parameter" {
            if let Some(nn) = ch.child_by_field_name("name") {
                let raw = normalize_ws_compact(node_text(nn, src));
                if !raw.is_empty() {
                    names.insert(raw);
                }
            } else {
                let mut tcur = ch.walk();
                for sub in ch.children(&mut tcur) {
                    if matches!(sub.kind(), "type_identifier" | "simple_identifier") {
                        let raw = normalize_ws_compact(node_text(sub, src));
                        if !raw.is_empty() {
                            names.insert(raw);
                        }
                        break;
                    }
                }
            }
        }
    }
    names.into_iter().collect()
}

fn record_typealias_or_assoc_name(node: Node<'_>, ctx: &mut ExtractCtx<'_>) {
    if node_has_error_or_missing(node) || node_contains_directive(node) {
        count_directives_in_skipped(node, ctx);
        return;
    }
    if let Some(nn) = node.child_by_field_name("name") {
        let raw = normalize_ws_compact(node_text(nn, ctx.source));
        let base = raw.split('<').next().unwrap_or(&raw).trim();
        if !base.is_empty() {
            ctx.typealias_names.insert(base.to_string());
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_source_children<'a>(
    container_node: Node<'a>,
    parent_temp_id: usize,
    owner_type_temp_id: Option<usize>,
    enclosing_is_file_local: bool,
    enclosing_is_generic: bool,
    inside_callable: bool,
    block_id: usize,
    ctx: &mut ExtractCtx<'a>,
) {
    let mut cursor = container_node.walk();
    for child in container_node.children(&mut cursor) {
        if is_commented_out(child, ctx) {
            continue;
        }
        match child.kind() {
            "comment" | "multiline_comment" => {}
            "directive" => {
                update_directive_depth(child, ctx);
            }
            "ERROR" => {
                // Quarantine malformed/error subtrees strictly per SW-G-A06 / SW-G-C01.
            }
            "import_declaration" => {
                if !inside_callable && owner_type_temp_id.is_none() && !node_has_error_or_missing(child) {
                    if let Some(imp) = extract_import(child, ctx.source) {
                        ctx.imports.push(imp);
                    }
                }
            }
            "typealias_declaration" | "associatedtype_declaration" => {
                record_typealias_or_assoc_name(child, ctx);
            }
            "class_declaration" => {
                extract_class_like_decl(
                    child,
                    parent_temp_id,
                    enclosing_is_file_local,
                    enclosing_is_generic,
                    inside_callable,
                    block_id,
                    ctx,
                );
            }
            "protocol_declaration" => {
                extract_protocol_decl(
                    child,
                    parent_temp_id,
                    enclosing_is_file_local,
                    enclosing_is_generic,
                    inside_callable,
                    block_id,
                    ctx,
                );
            }
            "function_declaration" => {
                extract_function_decl(
                    child,
                    parent_temp_id,
                    owner_type_temp_id,
                    enclosing_is_file_local,
                    enclosing_is_generic,
                    inside_callable,
                    block_id,
                    ctx,
                );
            }
            "init_declaration" => {
                extract_init_decl(
                    child,
                    parent_temp_id,
                    owner_type_temp_id,
                    enclosing_is_file_local,
                    enclosing_is_generic,
                    block_id,
                    ctx,
                );
            }
            "deinit_declaration" => {
                extract_deinit_decl(
                    child,
                    parent_temp_id,
                    owner_type_temp_id,
                    enclosing_is_file_local,
                    enclosing_is_generic,
                    block_id,
                    ctx,
                );
            }
            "property_declaration" => {
                extract_property_decl(
                    child,
                    parent_temp_id,
                    owner_type_temp_id,
                    enclosing_is_file_local,
                    enclosing_is_generic,
                    inside_callable,
                    block_id,
                    ctx,
                );
            }
            "enum_entry" => {
                if owner_type_temp_id.is_some() && !inside_callable {
                    extract_enum_entries(
                        child,
                        parent_temp_id,
                        owner_type_temp_id,
                        enclosing_is_file_local,
                        enclosing_is_generic,
                        block_id,
                        ctx,
                    );
                }
            }
            "statements" | "class_body" | "enum_class_body" | "protocol_body" => {
                extract_source_children(
                    child,
                    parent_temp_id,
                    owner_type_temp_id,
                    enclosing_is_file_local,
                    enclosing_is_generic,
                    inside_callable,
                    block_id,
                    ctx,
                );
            }
            _ => {
                if inside_callable {
                    scan_callable_stmt_node(
                        child,
                        parent_temp_id,
                        owner_type_temp_id,
                        enclosing_is_file_local,
                        enclosing_is_generic,
                        block_id,
                        ctx,
                    );
                }
            }
        }
    }
}

fn extract_import(node: Node<'_>, src: &[u8]) -> Option<SwiftImport> {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "identifier" {
            let raw = node_text(child, src)
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>();
            if !raw.is_empty() {
                return Some(SwiftImport {
                    raw_module: raw,
                    line: node.start_position().row as u32 + 1,
                });
            }
        }
    }
    None
}

#[derive(Default)]
struct DeclModifiers {
    visibility: Option<SwiftVisibility>,
    is_final: bool,
    is_static: bool,
    is_class_token: bool,
    is_override: bool,
    is_convenience: bool,
}

fn parse_decl_modifiers(node: Node<'_>, src: &[u8]) -> DeclModifiers {
    let mut out = DeclModifiers::default();
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        match child.kind() {
            "modifiers" => {
                let mut mcur = child.walk();
                for mc in child.children(&mut mcur) {
                    apply_modifier_node(mc, src, &mut out);
                }
            }
            "visibility_modifier"
            | "inheritance_modifier"
            | "property_modifier"
            | "member_modifier" => {
                apply_modifier_node(child, src, &mut out);
            }
            _ => {
                if !child.is_named() && node_text(child, src).trim() == "class" {
                    out.is_class_token = true;
                }
            }
        }
    }
    out
}

fn apply_modifier_node(mc: Node<'_>, src: &[u8], out: &mut DeclModifiers) {
    let txt = node_text(mc, src).trim();
    match mc.kind() {
        "visibility_modifier" => {
            if txt.starts_with("private") {
                out.visibility = Some(SwiftVisibility::Private);
            } else if txt.starts_with("fileprivate") {
                out.visibility = Some(SwiftVisibility::Fileprivate);
            } else if txt.starts_with("internal") {
                out.visibility = Some(SwiftVisibility::DefaultInternal);
            } else if txt.starts_with("public") {
                out.visibility = Some(SwiftVisibility::Public);
            } else if txt.starts_with("open") {
                out.visibility = Some(SwiftVisibility::Open);
            }
        }
        "inheritance_modifier" => {
            if txt == "final" {
                out.is_final = true;
            }
        }
        "property_modifier" => {
            if txt == "static" {
                out.is_static = true;
            } else if txt == "class" {
                out.is_class_token = true;
            }
        }
        "member_modifier" => {
            if txt == "override" {
                out.is_override = true;
            } else if txt == "convenience" {
                out.is_convenience = true;
            }
        }
        _ => {
            if !mc.is_named() && txt == "class" {
                out.is_class_token = true;
            }
        }
    }
}

fn sanitize_type_ident(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect::<String>()
        .trim_matches('_')
        .to_string()
}

fn normalize_ws_compact(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join("")
}

fn normalize_generics_text(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if !ch.is_whitespace() {
            out.push(ch);
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn extract_class_like_decl<'a>(
    node: Node<'a>,
    parent_temp_id: usize,
    enclosing_is_file_local: bool,
    enclosing_is_generic: bool,
    inside_callable: bool,
    block_id: usize,
    ctx: &mut ExtractCtx<'a>,
) {
    if decl_header_has_error_or_missing(node) || node_contains_directive(node) {
        // Count directives cleanly if split decl contained them
        count_directives_in_skipped(node, ctx);
        return;
    }

    let decl_kind = node
        .child_by_field_name("declaration_kind")
        .map(|n| node_text(n, ctx.source).trim())
        .unwrap_or("class");
    let is_extension = decl_kind == "extension";

    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let raw_name = normalize_ws_compact(node_text(name_node, ctx.source));
    if raw_name.is_empty() {
        return;
    }

    let mods = parse_decl_modifiers(node, ctx.source);
    let vis = mods.visibility.unwrap_or(SwiftVisibility::DefaultInternal);
    let effective_file_local = !is_extension && (vis.is_file_local() || enclosing_is_file_local);
    let is_final_type = matches!(decl_kind, "struct" | "enum" | "actor") || mods.is_final;

    let mut inherits: Vec<(String, u32)> = Vec::new();
    let mut where_text = String::new();
    let mut generics_text = String::new();
    let mut generic_param_names = Vec::new();
    let mut body_node: Option<Node<'_>> = None;

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        match child.kind() {
            "inheritance_specifier" => {
                if let Some(inh) = child.child_by_field_name("inherits_from") {
                    let t = normalize_ws_compact(node_text(inh, ctx.source));
                    if !t.is_empty() {
                        inherits.push((t, child.start_position().row as u32 + 1));
                    }
                }
            }
            "type_constraints" => {
                where_text = normalize_type_constraints(child, ctx.source);
            }
            "type_parameters" => {
                generics_text = normalize_generics_text(node_text(child, ctx.source));
                generic_param_names = extract_type_parameter_names(child, ctx.source);
            }
            "class_body" | "enum_class_body" => {
                body_node = Some(child);
            }
            _ => {}
        }
    }

    if !is_extension && (parent_temp_id != 0 || inside_callable) {
        ctx.nested_type_names.insert(raw_name.clone());
    }

    let is_generic = !generics_text.is_empty();
    let child_enclosing_is_generic = enclosing_is_generic || is_generic;
    let cfg_guarded = ctx.cfg_depth > 0;
    let fp = compute_swift_ast_v2_reusing(node, ctx.source, &mut ctx.hash_cursor, &mut ctx.hash_buf).ok();

    let (sym_name, sym_kind, full_sig, always_hash) = if is_extension {
        ctx.local_extension_targets.insert(raw_name.clone());
        let mut sorted_conf: Vec<String> = inherits.iter().map(|(s, _)| s.clone()).collect();
        sorted_conf.sort();
        let conf_str = sorted_conf.join(",");
        let san = sanitize_type_ident(&raw_name);
        (
            format!("ext_{san}"),
            "extension".to_string(),
            format!("extension|{raw_name}|{conf_str}|{where_text}"),
            true,
        )
    } else {
        (
            raw_name.clone(),
            decl_kind.to_string(),
            format!("type|{decl_kind}|{generics_text}"),
            false,
        )
    };

    let temp_id = ctx.pending.len();
    let (body_start_byte, body_end_byte) = body_node
        .map(|b| (b.start_byte(), b.end_byte()))
        .unwrap_or((node.start_byte(), node.end_byte()));

    ctx.pending.push(PendingSymbol {
        parent_temp_id: if parent_temp_id == 0 { None } else { Some(parent_temp_id) },
        is_extension,
        is_callable: false,
        always_hash,
        name: sym_name,
        kind: sym_kind.clone(),
        full_sig,
        start_line: node.start_position().row as u32 + 1,
        end_line: node.end_position().row as u32 + 1,
        header_start_byte: node.start_byte(),
        decl_end_byte: node.end_byte(),
        stmt_end_byte: node.end_byte(),
        name_start_byte: name_node.start_byte(),
        name_end_byte: name_node.end_byte(),
        body_start_byte,
        body_end_byte,
        visibility: vis,
        effective_file_local,
        is_final_type,
        is_generic,
        generic_param_names,
        enclosing_is_generic,
        has_unparsed_or_pack_params: false,
        dispatch: None,
        params: Vec::new(),
        has_parse_error: node.has_error(),
        cfg_guarded,
        enclosing_block_id: block_id,
        owner_type_temp_id: Some(temp_id),
        fingerprint: fp,
    });

    if !is_extension && !inside_callable {
        for (target, line) in inherits {
            ctx.raw_inherits.push(RawInheritanceEntry {
                owner_temp_id: temp_id,
                owner_kind: sym_kind.clone(),
                raw_target: target,
                line,
                cfg_guarded,
            });
        }
    }

    if let Some(body) = body_node {
        let child_block_id = ctx.blocks.len();
        ctx.blocks.push(SwiftLexicalBlock {
            id: child_block_id,
            parent_id: Some(block_id),
            owner_callable_key: None,
            owner_type_key: Some(temp_id.to_string()),
            start_byte: body.start_byte(),
            end_byte: body.end_byte(),
            in_callable_scope: false,
            unmodeled_binding_after_byte: None,
        });
        extract_source_children(
            body,
            temp_id,
            Some(temp_id),
            effective_file_local,
            child_enclosing_is_generic,
            inside_callable,
            child_block_id,
            ctx,
        );
    }
}

fn extract_protocol_decl<'a>(
    node: Node<'a>,
    parent_temp_id: usize,
    enclosing_is_file_local: bool,
    enclosing_is_generic: bool,
    inside_callable: bool,
    block_id: usize,
    ctx: &mut ExtractCtx<'a>,
) {
    if node_has_error_or_missing(node) || node_contains_directive(node) {
        count_directives_in_skipped(node, ctx);
        return;
    }
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let raw_name = normalize_ws_compact(node_text(name_node, ctx.source));
    if raw_name.is_empty() {
        return;
    }
    if parent_temp_id != 0 || inside_callable {
        ctx.nested_type_names.insert(raw_name.clone());
    }
    let mods = parse_decl_modifiers(node, ctx.source);
    let vis = mods.visibility.unwrap_or(SwiftVisibility::DefaultInternal);
    let effective_file_local = vis.is_file_local() || enclosing_is_file_local;
    let cfg_guarded = ctx.cfg_depth > 0;
    let fp = compute_swift_ast_v2_reusing(node, ctx.source, &mut ctx.hash_cursor, &mut ctx.hash_buf).ok();

    let mut inherits: Vec<(String, u32)> = Vec::new();
    let mut generic_param_names = Vec::new();
    let mut is_generic = false;
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "inheritance_specifier" {
            if let Some(inh) = child.child_by_field_name("inherits_from") {
                let t = normalize_ws_compact(node_text(inh, ctx.source));
                if !t.is_empty() {
                    inherits.push((t, child.start_position().row as u32 + 1));
                }
            }
        } else if child.kind() == "type_parameters" {
            is_generic = true;
            generic_param_names = extract_type_parameter_names(child, ctx.source);
        } else if child.kind() == "protocol_body" {
            let mut pcur = child.walk();
            for pch in child.children(&mut pcur) {
                if pch.kind() == "associatedtype_declaration" || pch.kind() == "typealias_declaration" {
                    record_typealias_or_assoc_name(pch, ctx);
                }
            }
        }
    }

    let temp_id = ctx.pending.len();
    ctx.pending.push(PendingSymbol {
        parent_temp_id: if parent_temp_id == 0 { None } else { Some(parent_temp_id) },
        is_extension: false,
        is_callable: false,
        always_hash: false,
        name: raw_name,
        kind: "protocol".to_string(),
        full_sig: "type|protocol|".to_string(),
        start_line: node.start_position().row as u32 + 1,
        end_line: node.end_position().row as u32 + 1,
        header_start_byte: node.start_byte(),
        decl_end_byte: node.end_byte(),
        stmt_end_byte: node.end_byte(),
        name_start_byte: name_node.start_byte(),
        name_end_byte: name_node.end_byte(),
        body_start_byte: node.start_byte(),
        body_end_byte: node.end_byte(),
        visibility: vis,
        effective_file_local,
        is_final_type: false,
        is_generic,
        generic_param_names,
        enclosing_is_generic,
        has_unparsed_or_pack_params: false,
        dispatch: None,
        params: Vec::new(),
        has_parse_error: node.has_error(),
        cfg_guarded,
        enclosing_block_id: block_id,
        owner_type_temp_id: Some(temp_id),
        fingerprint: fp,
    });

    if !inside_callable {
        for (target, line) in inherits {
            ctx.raw_inherits.push(RawInheritanceEntry {
                owner_temp_id: temp_id,
                owner_kind: "protocol".to_string(),
                raw_target: target,
                line,
                cfg_guarded,
            });
        }
    }
}

fn count_directives_in_skipped(node: Node<'_>, ctx: &mut ExtractCtx<'_>) {
    let mut cursor = node.walk();
    let mut depth = 0usize;
    loop {
        let cur = cursor.node();
        if cur.kind() == "directive" {
            update_directive_depth(cur, ctx);
        }
        if cursor.goto_first_child() {
            depth += 1;
            continue;
        }
        loop {
            if depth == 0 {
                return;
            }
            if cursor.goto_next_sibling() {
                break;
            }
            cursor.goto_parent();
            depth -= 1;
        }
    }
}

fn normalize_type_constraints(node: Node<'_>, src: &[u8]) -> String {
    let txt = node_text(node, src).trim();
    let stripped = txt.strip_prefix("where").unwrap_or(txt);
    normalize_ws_compact(stripped)
}

fn node_contains_any_kind(node: Node<'_>, kinds: &[&str]) -> bool {
    let mut cursor = node.walk();
    let mut depth = 0usize;
    loop {
        if kinds.contains(&cursor.node().kind()) {
            return true;
        }
        if cursor.goto_first_child() {
            depth += 1;
            continue;
        }
        loop {
            if depth == 0 {
                return false;
            }
            if cursor.goto_next_sibling() {
                break;
            }
            cursor.goto_parent();
            depth -= 1;
        }
    }
}

fn parse_parameter_node(
    node: Node<'_>,
    src: &[u8],
    has_preceding_attr: bool,
) -> (Option<SwiftParamSpec>, bool) {
    let mut external_label: Option<String> = None;
    let mut internal_name: Option<String> = None;
    let mut type_parts: Vec<String> = Vec::new();
    let mut saw_underscore = false;
    let mut saw_colon = false;
    let mut is_variadic = false;
    let mut has_unsupported_modifier = has_preceding_attr;
    let mut has_pack = node_contains_any_kind(node, &["type_pack_expansion", "value_parameter_pack", "type_parameter_pack"]);

    for idx in 0..node.child_count() {
        let Some(child) = node.child(idx) else {
            continue;
        };
        let f = node.field_name_for_child(idx as u32);
        let kind = child.kind();
        let txt = node_text(child, src).trim();
        if !child.is_named() {
            if txt == ":" {
                saw_colon = true;
            } else if txt == "_" && !saw_colon {
                saw_underscore = true;
            } else if txt == "..." {
                is_variadic = true;
            }
            continue;
        }
        if !saw_colon {
            if f == Some("external_name") {
                external_label = Some(txt.to_string());
            } else if kind == "simple_identifier" {
                if external_label.is_none() && !saw_underscore && internal_name.is_some() {
                    external_label = internal_name.take();
                }
                internal_name = Some(txt.to_string());
            } else if matches!(kind, "parameter_modifiers" | "parameter_modifier") {
                has_unsupported_modifier = true;
            }
        } else {
            if matches!(kind, "parameter_modifiers" | "parameter_modifier" | "attribute") {
                has_unsupported_modifier = true;
            }
            if matches!(kind, "type_pack_expansion" | "value_parameter_pack" | "type_parameter_pack") {
                has_pack = true;
            }
            let norm = normalize_ws_compact(txt);
            if !norm.is_empty() {
                type_parts.push(norm);
            }
        }
    }

    let lbl = if saw_underscore {
        "_".to_string()
    } else if let Some(ext) = external_label {
        ext
    } else if let Some(ref int_n) = internal_name {
        int_n.clone()
    } else {
        "_".to_string()
    };

    let mut ty_str = type_parts.join("");
    if is_variadic && !ty_str.ends_with("...") {
        ty_str.push_str("...");
    }
    if ty_str.is_empty() {
        return (None, true);
    }

    (
        Some(SwiftParamSpec {
            external_label: lbl,
            internal_name,
            norm_type: ty_str,
            is_variadic,
            has_default: false,
            has_unsupported_modifier,
        }),
        has_pack,
    )
}

fn format_param_tuple(params: &[SwiftParamSpec]) -> String {
    let items: Vec<String> = params
        .iter()
        .map(|p| format!("{}:{}", p.external_label, p.norm_type))
        .collect();
    format!("({})", items.join(","))
}

#[allow(clippy::too_many_arguments)]
fn extract_function_decl<'a>(
    node: Node<'a>,
    parent_temp_id: usize,
    owner_type_temp_id: Option<usize>,
    enclosing_is_file_local: bool,
    enclosing_is_generic: bool,
    inside_callable: bool,
    block_id: usize,
    ctx: &mut ExtractCtx<'a>,
) {
    if node_has_error_or_missing(node) || node_contains_directive(node) {
        count_directives_in_skipped(node, ctx);
        return;
    }

    let mut fn_name_node: Option<Node<'_>> = None;
    let mut generics_text = String::new();
    let mut generic_param_names = Vec::new();
    let mut params: Vec<SwiftParamSpec> = Vec::new();
    let mut effects: Vec<String> = Vec::new();
    let mut return_type = String::new();
    let mut where_text = String::new();
    let mut body_node: Option<Node<'_>> = None;
    let mut saw_arrow = false;
    let mut saw_param_or_lparen = false;
    let mut pending_param_attr = false;
    let mut has_unparsed_or_pack_params = false;

    for idx in 0..node.child_count() {
        let Some(child) = node.child(idx) else {
            continue;
        };
        let f = node.field_name_for_child(idx as u32);
        let k = child.kind();
        let txt = node_text(child, ctx.source).trim();
        if f == Some("default_value") {
            if let Some(last) = params.last_mut() {
                last.has_default = true;
            }
            continue;
        }
        if !child.is_named() {
            match txt {
                "(" => saw_param_or_lparen = true,
                "->" => saw_arrow = true,
                "async" => effects.push("async".to_string()),
                "rethrows" => effects.push("rethrows".to_string()),
                "throws" => effects.push("throws".to_string()),
                _ => {}
            }
            continue;
        }
        match k {
            "modifiers" => {}
            "attribute" if saw_param_or_lparen && !saw_arrow => {
                pending_param_attr = true;
            }
            "simple_identifier" if fn_name_node.is_none() && !saw_param_or_lparen && !saw_arrow => {
                fn_name_node = Some(child);
            }
            "type_parameters" => {
                generics_text = normalize_generics_text(node_text(child, ctx.source));
                generic_param_names = extract_type_parameter_names(child, ctx.source);
            }
            "parameter" => {
                saw_param_or_lparen = true;
                let (parsed, unparsed_or_pack) =
                    parse_parameter_node(child, ctx.source, pending_param_attr);
                pending_param_attr = false;
                if unparsed_or_pack {
                    has_unparsed_or_pack_params = true;
                }
                if let Some(p) = parsed {
                    params.push(p);
                } else {
                    has_unparsed_or_pack_params = true;
                }
            }
            "throws" | "throws_clause" => {
                let t = txt;
                if t.contains("rethrows") {
                    effects.push("rethrows".to_string());
                } else {
                    effects.push("throws".to_string());
                }
            }
            "type_constraints" => {
                where_text = normalize_type_constraints(child, ctx.source);
            }
            "function_body" => {
                body_node = Some(child);
            }
            _ if (saw_arrow || f == Some("return_type")) && !txt.is_empty() && k != "attribute" => {
                return_type.push_str(&normalize_ws_compact(txt));
            }
            _ => {}
        }
    }

    let Some(name_n) = fn_name_node else {
        return;
    };
    let name = node_text(name_n, ctx.source).trim().to_string();
    if name.is_empty() {
        return;
    }

    if return_type.is_empty() {
        return_type = "Void".to_string();
    }

    let mods = parse_decl_modifiers(node, ctx.source);
    let vis = mods.visibility.unwrap_or(SwiftVisibility::DefaultInternal);
    let is_method = owner_type_temp_id.is_some() && !inside_callable;
    let kind = if is_method { "method" } else { "function" }.to_string();
    let dispatch = if is_method {
        if mods.is_static {
            SwiftCallableDispatch::StaticMethod
        } else if mods.is_class_token {
            if mods.is_final {
                SwiftCallableDispatch::FinalClassMethod
            } else {
                SwiftCallableDispatch::ClassMethod
            }
        } else if mods.is_final {
            SwiftCallableDispatch::FinalMethod
        } else {
            SwiftCallableDispatch::NormalMethod
        }
    } else {
        SwiftCallableDispatch::FreeFunction
    };

    let effective_file_local = vis.is_file_local() || enclosing_is_file_local;
    let is_generic = !generics_text.is_empty();
    let body_is_generic = enclosing_is_generic || is_generic;
    let params_tuple = format_param_tuple(&params);
    let eff_str = effects.join(" ");
    let full_sig = format!("func|{generics_text}|{params_tuple}|{eff_str}|{return_type}|{where_text}");
    let cfg_guarded = ctx.cfg_depth > 0;
    let fp = compute_swift_ast_v2_reusing(node, ctx.source, &mut ctx.hash_cursor, &mut ctx.hash_buf).ok();

    let (body_start_byte, body_end_byte) = body_node
        .map(|b| (b.start_byte(), b.end_byte()))
        .unwrap_or((node.start_byte(), node.end_byte()));

    let temp_id = ctx.pending.len();
    ctx.pending.push(PendingSymbol {
        parent_temp_id: if parent_temp_id == 0 { None } else { Some(parent_temp_id) },
        is_extension: false,
        is_callable: true,
        always_hash: true,
        name: name.clone(),
        kind,
        full_sig,
        start_line: node.start_position().row as u32 + 1,
        end_line: node.end_position().row as u32 + 1,
        header_start_byte: node.start_byte(),
        decl_end_byte: node.end_byte(),
        stmt_end_byte: node.end_byte(),
        name_start_byte: name_n.start_byte(),
        name_end_byte: name_n.end_byte(),
        body_start_byte,
        body_end_byte,
        visibility: vis,
        effective_file_local,
        is_final_type: false,
        is_generic,
        generic_param_names,
        enclosing_is_generic,
        has_unparsed_or_pack_params,
        dispatch: Some(dispatch),
        params: params.clone(),
        has_parse_error: false,
        cfg_guarded,
        enclosing_block_id: block_id,
        owner_type_temp_id,
        fingerprint: fp,
    });

    if let Some(body) = body_node {
        let fn_block_id = ctx.blocks.len();
        ctx.blocks.push(SwiftLexicalBlock {
            id: fn_block_id,
            parent_id: Some(block_id),
            owner_callable_key: Some(temp_id.to_string()),
            owner_type_key: owner_type_temp_id.map(|t| t.to_string()),
            start_byte: body.start_byte(),
            end_byte: body.end_byte(),
            in_callable_scope: true,
            unmodeled_binding_after_byte: None,
        });
        for p in &params {
            if let Some(ref iname) = p.internal_name {
                if iname != "_" {
                    ctx.local_bindings.push(SwiftLocalBinding {
                        block_id: fn_block_id,
                        name: iname.clone(),
                        decl_start_byte: node.start_byte(),
                    });
                }
            }
        }
        extract_source_children(
            body,
            temp_id,
            owner_type_temp_id,
            effective_file_local,
            body_is_generic,
            true,
            fn_block_id,
            ctx,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_init_decl<'a>(
    node: Node<'a>,
    parent_temp_id: usize,
    owner_type_temp_id: Option<usize>,
    enclosing_is_file_local: bool,
    enclosing_is_generic: bool,
    block_id: usize,
    ctx: &mut ExtractCtx<'a>,
) {
    // SW-G-A06: quarantine ERROR/MISSING init_declaration AND any init_declaration inside an
    // ERROR-tainted class_body (consecutive semicolonless initializers on one line).
    let in_error_class_body = node
        .parent()
        .is_some_and(|p| matches!(p.kind(), "class_body" | "enum_class_body") && p.has_error());
    if node_has_error_or_missing(node) || in_error_class_body || node_contains_directive(node) {
        count_directives_in_skipped(node, ctx);
        return;
    }

    let mut failable_mark = "";
    let mut generics_text = String::new();
    let mut generic_param_names = Vec::new();
    let mut params: Vec<SwiftParamSpec> = Vec::new();
    let mut effects: Vec<String> = Vec::new();
    let mut where_text = String::new();
    let mut body_node: Option<Node<'_>> = None;
    let mut init_name_span = (node.start_byte(), (node.start_byte() + 4).min(node.end_byte()));
    let mut pending_param_attr = false;
    let mut has_unparsed_or_pack_params = false;
    let mut saw_lparen = false;

    for idx in 0..node.child_count() {
        let Some(child) = node.child(idx) else {
            continue;
        };
        let f = node.field_name_for_child(idx as u32);
        let k = child.kind();
        let txt = node_text(child, ctx.source).trim();
        if f == Some("default_value") {
            if let Some(last) = params.last_mut() {
                last.has_default = true;
            }
            continue;
        }
        if !child.is_named() {
            match txt {
                "(" => saw_lparen = true,
                "init" => init_name_span = (child.start_byte(), child.end_byte()),
                "?" => failable_mark = "?",
                "!" => failable_mark = "!",
                "async" => effects.push("async".to_string()),
                "rethrows" => effects.push("rethrows".to_string()),
                "throws" => effects.push("throws".to_string()),
                _ => {}
            }
            continue;
        }
        match k {
            "bang" => failable_mark = "!",
            "attribute" if saw_lparen => {
                pending_param_attr = true;
            }
            "type_parameters" => {
                generics_text = normalize_generics_text(node_text(child, ctx.source));
                generic_param_names = extract_type_parameter_names(child, ctx.source);
            }
            "parameter" => {
                saw_lparen = true;
                let (parsed, unparsed_or_pack) =
                    parse_parameter_node(child, ctx.source, pending_param_attr);
                pending_param_attr = false;
                if unparsed_or_pack {
                    has_unparsed_or_pack_params = true;
                }
                if let Some(p) = parsed {
                    params.push(p);
                } else {
                    has_unparsed_or_pack_params = true;
                }
            }
            "throws" | "throws_clause" => {
                if txt.contains("rethrows") {
                    effects.push("rethrows".to_string());
                } else {
                    effects.push("throws".to_string());
                }
            }
            "type_constraints" => {
                where_text = normalize_type_constraints(child, ctx.source);
            }
            "function_body" => {
                body_node = Some(child);
            }
            _ => {}
        }
    }

    let mods = parse_decl_modifiers(node, ctx.source);
    let vis = mods.visibility.unwrap_or(SwiftVisibility::DefaultInternal);
    let effective_file_local = vis.is_file_local() || enclosing_is_file_local;
    let is_generic = !generics_text.is_empty();
    let body_is_generic = enclosing_is_generic || is_generic;
    let params_tuple = format_param_tuple(&params);
    let eff_str = effects.join(" ");
    let full_sig = format!("init{failable_mark}|{generics_text}|{params_tuple}|{eff_str}||{where_text}");
    let cfg_guarded = ctx.cfg_depth > 0;
    let fp = compute_swift_ast_v2_reusing(node, ctx.source, &mut ctx.hash_cursor, &mut ctx.hash_buf).ok();

    let (body_start_byte, body_end_byte) = body_node
        .map(|b| (b.start_byte(), b.end_byte()))
        .unwrap_or((node.start_byte(), node.end_byte()));

    let temp_id = ctx.pending.len();
    ctx.pending.push(PendingSymbol {
        parent_temp_id: if parent_temp_id == 0 { None } else { Some(parent_temp_id) },
        is_extension: false,
        is_callable: true,
        always_hash: true,
        name: "init".to_string(),
        kind: "constructor".to_string(),
        full_sig,
        start_line: node.start_position().row as u32 + 1,
        end_line: node.end_position().row as u32 + 1,
        header_start_byte: node.start_byte(),
        decl_end_byte: node.end_byte(),
        stmt_end_byte: node.end_byte(),
        name_start_byte: init_name_span.0,
        name_end_byte: init_name_span.1,
        body_start_byte,
        body_end_byte,
        visibility: vis,
        effective_file_local,
        is_final_type: false,
        is_generic,
        generic_param_names,
        enclosing_is_generic,
        has_unparsed_or_pack_params,
        dispatch: Some(SwiftCallableDispatch::Constructor),
        params: params.clone(),
        has_parse_error: false,
        cfg_guarded,
        enclosing_block_id: block_id,
        owner_type_temp_id,
        fingerprint: fp,
    });

    if let Some(body) = body_node {
        let fn_block_id = ctx.blocks.len();
        ctx.blocks.push(SwiftLexicalBlock {
            id: fn_block_id,
            parent_id: Some(block_id),
            owner_callable_key: Some(temp_id.to_string()),
            owner_type_key: owner_type_temp_id.map(|t| t.to_string()),
            start_byte: body.start_byte(),
            end_byte: body.end_byte(),
            in_callable_scope: true,
            unmodeled_binding_after_byte: None,
        });
        for p in &params {
            if let Some(ref iname) = p.internal_name {
                if iname != "_" {
                    ctx.local_bindings.push(SwiftLocalBinding {
                        block_id: fn_block_id,
                        name: iname.clone(),
                        decl_start_byte: node.start_byte(),
                    });
                }
            }
        }
        extract_source_children(
            body,
            temp_id,
            owner_type_temp_id,
            effective_file_local,
            body_is_generic,
            true,
            fn_block_id,
            ctx,
        );
    }
}

fn extract_deinit_decl<'a>(
    node: Node<'a>,
    parent_temp_id: usize,
    owner_type_temp_id: Option<usize>,
    enclosing_is_file_local: bool,
    enclosing_is_generic: bool,
    block_id: usize,
    ctx: &mut ExtractCtx<'a>,
) {
    if node_has_error_or_missing(node) || node_contains_directive(node) {
        count_directives_in_skipped(node, ctx);
        return;
    }
    let cfg_guarded = ctx.cfg_depth > 0;
    let fp = compute_swift_ast_v2_reusing(node, ctx.source, &mut ctx.hash_cursor, &mut ctx.hash_buf).ok();
    ctx.pending.push(PendingSymbol {
        parent_temp_id: if parent_temp_id == 0 { None } else { Some(parent_temp_id) },
        is_extension: false,
        is_callable: false,
        always_hash: false,
        name: "deinit".to_string(),
        kind: "deinitializer".to_string(),
        full_sig: "deinit".to_string(),
        start_line: node.start_position().row as u32 + 1,
        end_line: node.end_position().row as u32 + 1,
        header_start_byte: node.start_byte(),
        decl_end_byte: node.end_byte(),
        stmt_end_byte: node.end_byte(),
        name_start_byte: node.start_byte(),
        name_end_byte: (node.start_byte() + 6).min(node.end_byte()),
        body_start_byte: node.start_byte(),
        body_end_byte: node.end_byte(),
        visibility: SwiftVisibility::DefaultInternal,
        effective_file_local: enclosing_is_file_local,
        is_final_type: false,
        is_generic: false,
        generic_param_names: Vec::new(),
        enclosing_is_generic,
        has_unparsed_or_pack_params: false,
        dispatch: None,
        params: Vec::new(),
        has_parse_error: node.has_error(),
        cfg_guarded,
        enclosing_block_id: block_id,
        owner_type_temp_id,
        fingerprint: fp,
    });
}

fn collect_pattern_bound_idents(
    node: Node<'_>,
    src: &[u8],
    out_idents: &mut Vec<String>,
) -> bool {
    match node.kind() {
        "wildcard_pattern" | "value_binding_pattern" | "type_annotation" => true,
        "pattern" => {
            let mut modeled = true;
            for idx in 0..node.child_count() {
                let Some(ch) = node.child(idx) else {
                    continue;
                };
                if !ch.is_named() {
                    continue;
                }
                let f = node.field_name_for_child(idx as u32);
                if f == Some("bound_identifier") {
                    let ident = node_text(ch, src).trim().to_string();
                    if !ident.is_empty() && ident != "_" {
                        out_idents.push(ident);
                    }
                    continue;
                }
                match ch.kind() {
                    "value_binding_pattern" | "wildcard_pattern" | "type_annotation" => {}
                    "simple_identifier" => {
                        // Tuple element labels like `(x: a, y: b)` appear as a simple_identifier
                        // immediately before `:`; check next sibling token.
                        let is_tuple_label = node
                            .child(idx + 1)
                            .is_some_and(|nxt| !nxt.is_named() && node_text(nxt, src).trim() == ":");
                        if !is_tuple_label {
                            let ident = node_text(ch, src).trim().to_string();
                            if !ident.is_empty() && ident != "_" {
                                out_idents.push(ident);
                            }
                        }
                    }
                    "pattern" => {
                        if !collect_pattern_bound_idents(ch, src, out_idents) {
                            modeled = false;
                        }
                    }
                    _ => {
                        modeled = false;
                    }
                }
            }
            modeled
        }
        _ => false,
    }
}

fn mark_unmodeled_binding(ctx: &mut ExtractCtx<'_>, block_id: usize, byte: usize) {
    if let Some(blk) = ctx.blocks.get_mut(block_id) {
        blk.unmodeled_binding_after_byte = Some(
            blk.unmodeled_binding_after_byte
                .map_or(byte, |prev| prev.min(byte)),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_property_decl<'a>(
    node: Node<'a>,
    parent_temp_id: usize,
    owner_type_temp_id: Option<usize>,
    enclosing_is_file_local: bool,
    enclosing_is_generic: bool,
    inside_callable: bool,
    block_id: usize,
    ctx: &mut ExtractCtx<'a>,
) {
    if node_has_error_or_missing(node) || node_contains_directive(node) {
        count_directives_in_skipped(node, ctx);
        return;
    }
    if inside_callable {
        let flush_pat = |pat: Node<'_>, decl_byte: usize, ctx: &mut ExtractCtx<'_>| {
            let mut idents = Vec::new();
            let modeled = collect_pattern_bound_idents(pat, ctx.source, &mut idents);
            for ident in idents {
                ctx.local_bindings.push(SwiftLocalBinding {
                    block_id,
                    name: ident,
                    decl_start_byte: decl_byte,
                });
            }
            if !modeled {
                mark_unmodeled_binding(ctx, block_id, decl_byte);
            }
        };
        let mut pending_pat: Option<Node<'_>> = None;
        let mut saw_any_pat = false;
        for idx in 0..node.child_count() {
            let Some(child) = node.child(idx) else {
                continue;
            };
            let f = node.field_name_for_child(idx as u32);
            if f == Some("name") {
                if let Some(prev) = pending_pat.take() {
                    let prev_end = prev.end_byte();
                    flush_pat(prev, prev_end, ctx);
                }
                saw_any_pat = true;
                pending_pat = Some(child);
            } else if f == Some("value")
                || f == Some("computed_value")
                || child.kind() == "computed_property"
                || child.kind() == "willset_didset_block"
            {
                scan_callable_stmt_node(
                    child,
                    parent_temp_id,
                    owner_type_temp_id,
                    enclosing_is_file_local,
                    enclosing_is_generic,
                    block_id,
                    ctx,
                );
                if let Some(prev) = pending_pat.take() {
                    flush_pat(prev, child.end_byte(), ctx);
                }
            } else if !child.is_named() && node_text(child, ctx.source).trim() == "," {
                if let Some(prev) = pending_pat.take() {
                    let prev_end = prev.end_byte();
                    flush_pat(prev, prev_end, ctx);
                }
            }
        }
        if let Some(prev) = pending_pat.take() {
            let prev_end = prev.end_byte();
            flush_pat(prev, prev_end, ctx);
        }
        if !saw_any_pat {
            mark_unmodeled_binding(ctx, block_id, node.start_byte());
        }
        return;
    }

    let mut name_node: Option<Node<'_>> = None;
    for idx in 0..node.child_count() {
        let Some(child) = node.child(idx) else {
            continue;
        };
        let f = node.field_name_for_child(idx as u32);
        if f == Some("name") && child.kind() == "pattern" {
            if let Some(idn) = child.child_by_field_name("bound_identifier") {
                name_node = Some(idn);
            }
        }
    }

    let Some(nn) = name_node else {
        return;
    };
    let name = node_text(nn, ctx.source).trim().to_string();
    if name.is_empty() || name == "_" {
        return;
    }
    let mods = parse_decl_modifiers(node, ctx.source);
    let vis = mods.visibility.unwrap_or(SwiftVisibility::DefaultInternal);
    let kind = if owner_type_temp_id.is_some() {
        "property"
    } else {
        "variable"
    }
    .to_string();
    let cfg_guarded = ctx.cfg_depth > 0;
    let fp = compute_swift_ast_v2_reusing(node, ctx.source, &mut ctx.hash_cursor, &mut ctx.hash_buf).ok();

    ctx.pending.push(PendingSymbol {
        parent_temp_id: if parent_temp_id == 0 { None } else { Some(parent_temp_id) },
        is_extension: false,
        is_callable: false,
        always_hash: false,
        name: name.clone(),
        kind: kind.clone(),
        full_sig: format!("{kind}|{name}"),
        start_line: node.start_position().row as u32 + 1,
        end_line: node.end_position().row as u32 + 1,
        header_start_byte: node.start_byte(),
        decl_end_byte: node.end_byte(),
        stmt_end_byte: node.end_byte(),
        name_start_byte: nn.start_byte(),
        name_end_byte: nn.end_byte(),
        body_start_byte: node.start_byte(),
        body_end_byte: node.end_byte(),
        visibility: vis,
        effective_file_local: vis.is_file_local() || enclosing_is_file_local,
        is_final_type: false,
        is_generic: false,
        generic_param_names: Vec::new(),
        enclosing_is_generic,
        has_unparsed_or_pack_params: false,
        dispatch: None,
        params: Vec::new(),
        has_parse_error: node.has_error(),
        cfg_guarded,
        enclosing_block_id: block_id,
        owner_type_temp_id,
        fingerprint: fp,
    });
}

fn extract_enum_entries<'a>(
    node: Node<'a>,
    parent_temp_id: usize,
    owner_type_temp_id: Option<usize>,
    enclosing_is_file_local: bool,
    enclosing_is_generic: bool,
    block_id: usize,
    ctx: &mut ExtractCtx<'a>,
) {
    if node_has_error_or_missing(node) || node_contains_directive(node) {
        count_directives_in_skipped(node, ctx);
        return;
    }
    let cfg_guarded = ctx.cfg_depth > 0;
    let fp = compute_swift_ast_v2_reusing(node, ctx.source, &mut ctx.hash_cursor, &mut ctx.hash_buf).ok();

    let mut cases: Vec<(Node<'_>, String)> = Vec::new();
    for idx in 0..node.child_count() {
        let Some(child) = node.child(idx) else {
            continue;
        };
        let f = node.field_name_for_child(idx as u32);
        if f == Some("name") && child.kind() == "simple_identifier" {
            cases.push((child, String::new()));
        } else if f == Some("data_contents") && child.kind() == "enum_type_parameters" {
            if let Some(last) = cases.last_mut() {
                last.1 = format_enum_payload(child, ctx.source);
            }
        }
    }

    for (name_n, payload_tuple) in cases {
        let name = node_text(name_n, ctx.source).trim().to_string();
        if name.is_empty() {
            continue;
        }
        let tuple_str = if payload_tuple.is_empty() {
            "()".to_string()
        } else {
            payload_tuple
        };
        let full_sig = format!("enum_case|{tuple_str}");
        ctx.pending.push(PendingSymbol {
            parent_temp_id: if parent_temp_id == 0 { None } else { Some(parent_temp_id) },
            is_extension: false,
            is_callable: false,
            always_hash: true,
            name,
            kind: "enum_case".to_string(),
            full_sig,
            start_line: node.start_position().row as u32 + 1,
            end_line: node.end_position().row as u32 + 1,
            header_start_byte: node.start_byte(),
            decl_end_byte: node.end_byte(),
            stmt_end_byte: node.end_byte(),
            name_start_byte: name_n.start_byte(),
            name_end_byte: name_n.end_byte(),
            body_start_byte: node.start_byte(),
            body_end_byte: node.end_byte(),
            visibility: SwiftVisibility::DefaultInternal,
            effective_file_local: enclosing_is_file_local,
            is_final_type: false,
            is_generic: false,
            generic_param_names: Vec::new(),
            enclosing_is_generic,
            has_unparsed_or_pack_params: false,
            dispatch: None,
            params: Vec::new(),
            has_parse_error: false,
            cfg_guarded,
            enclosing_block_id: block_id,
            owner_type_temp_id,
            fingerprint: fp.clone(),
        });
    }
}

fn format_enum_payload(node: Node<'_>, src: &[u8]) -> String {
    let mut items: Vec<String> = Vec::new();
    let mut cur_label: Option<String> = None;
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if !child.is_named() {
            continue;
        }
        if child.kind() == "simple_identifier" {
            cur_label = Some(node_text(child, src).trim().to_string());
        } else {
            let ty = normalize_ws_compact(node_text(child, src));
            if !ty.is_empty() {
                if let Some(lbl) = cur_label.take() {
                    items.push(format!("{lbl}:{ty}"));
                } else {
                    items.push(ty);
                }
            }
        }
    }
    format!("({})", items.join(","))
}

fn push_callable_child_block(
    ctx: &mut ExtractCtx<'_>,
    parent_block_id: usize,
    owner_type_temp_id: Option<usize>,
    start_byte: usize,
    end_byte: usize,
) -> usize {
    let bid = ctx.blocks.len();
    ctx.blocks.push(SwiftLexicalBlock {
        id: bid,
        parent_id: Some(parent_block_id),
        owner_callable_key: None,
        owner_type_key: owner_type_temp_id.map(|t| t.to_string()),
        start_byte,
        end_byte,
        in_callable_scope: true,
        unmodeled_binding_after_byte: None,
    });
    bid
}

fn collect_switch_pattern_bindings(
    node: Node<'_>,
    src: &[u8],
    out_idents: &mut Vec<String>,
) -> (bool, bool) {
    // Returns (saw_binding_construct, all_modeled)
    let mut saw_binding = false;
    let mut all_modeled = true;
    let mut stack = vec![node];
    while let Some(cur) = stack.pop() {
        match cur.kind() {
            "value_binding_pattern" => {
                saw_binding = true;
            }
            "pattern" => {
                for idx in 0..cur.child_count() {
                    let Some(ch) = cur.child(idx) else {
                        continue;
                    };
                    if cur.field_name_for_child(idx as u32) == Some("bound_identifier") {
                        saw_binding = true;
                        let id = node_text(ch, src).trim().to_string();
                        if !id.is_empty() && id != "_" {
                            out_idents.push(id);
                        }
                    } else if ch.kind() == "value_binding_pattern" {
                        saw_binding = true;
                    } else if ch.kind() == "pattern" {
                        stack.push(ch);
                    } else if matches!(ch.kind(), "wildcard_pattern" | "type_annotation")
                        || !ch.is_named()
                    {
                    } else if ch.kind() == "type_casting_pattern" {
                        saw_binding = true;
                        all_modeled = false;
                    } else {
                        // Associated value or enum case sub-pattern: keep descending into child patterns if present
                        if node_contains_any_kind(ch, &["value_binding_pattern", "pattern"]) {
                            saw_binding = true;
                            stack.push(ch);
                        }
                    }
                }
            }
            "switch_pattern" => {
                let mut kcur = cur.walk();
                for ch in cur.children(&mut kcur) {
                    if ch.is_named() {
                        stack.push(ch);
                    }
                }
            }
            _ => {
                if node_contains_any_kind(cur, &["value_binding_pattern", "pattern"]) {
                    let mut kcur = cur.walk();
                    for ch in cur.children(&mut kcur) {
                        if ch.kind() == "value_binding_pattern" {
                            saw_binding = true;
                        } else if matches!(ch.kind(), "pattern" | "switch_pattern")
                            || node_contains_any_kind(ch, &["value_binding_pattern", "pattern"])
                        {
                            stack.push(ch);
                        }
                    }
                }
            }
        }
    }
    (saw_binding, all_modeled)
}

#[allow(clippy::too_many_arguments)]
fn scan_condition_nodes_collecting<'a>(
    statement: Node<'a>,
    condition_end: usize,
    parent_temp_id: usize,
    owner_type_temp_id: Option<usize>,
    enclosing_is_file_local: bool,
    enclosing_is_generic: bool,
    outer_block_id: usize,
    ctx: &mut ExtractCtx<'a>,
) -> (Vec<String>, bool) {
    let mut cond_scope_block = outer_block_id;
    let mut all_bound_idents: Vec<String> = Vec::new();
    let mut all_modeled = true;
    let mut pending_binding_idents: Vec<String> = Vec::new();
    let mut pending_modeled = true;
    let mut saw_binding_in_item = false;

    for index in 0..condition_end {
        let Some(ch) = statement.child(index) else { continue };
        let fld = statement.field_name_for_child(index as u32);
        if !ch.is_named() {
            let txt = ch.utf8_text(ctx.source).unwrap_or("").trim();
            if txt == ","
                && (saw_binding_in_item
                    || !pending_bound_idents_empty(&pending_binding_idents)
                    || !pending_modeled)
            {
                if cond_scope_block == outer_block_id {
                        cond_scope_block = push_callable_child_block(
                            ctx,
                            outer_block_id,
                            owner_type_temp_id,
                            ch.start_byte(),
                            ch.end_byte(),
                        );
                    }
                    for id in pending_binding_idents.drain(..) {
                        all_bound_idents.push(id.clone());
                        ctx.local_bindings.push(SwiftLocalBinding {
                            block_id: cond_scope_block,
                            name: id,
                            decl_start_byte: 0,
                        });
                    }
                    if !pending_modeled {
                        all_modeled = false;
                        mark_unmodeled_binding(ctx, cond_scope_block, 0);
                    }
                    pending_modeled = true;
                    saw_binding_in_item = false;
            }
            continue;
        }
        if fld == Some("bound_identifier") {
            saw_binding_in_item = true;
            let id = node_text(ch, ctx.source).trim().to_string();
            if !id.is_empty() && id != "_" {
                pending_binding_idents.push(id);
            }
            continue;
        }
        match ch.kind() {
            "value_binding_pattern" => {
                saw_binding_in_item = true;
            }
            "pattern" => {
                saw_binding_in_item = true;
                if !collect_pattern_bound_idents(ch, ctx.source, &mut pending_binding_idents) {
                    pending_modeled = false;
                }
            }
            "type_annotation" | "availability_condition" => {}
            _ => {
                // Evaluate RHS condition expression BEFORE the current binding enters scope,
                // while still seeing earlier comma-separated condition bindings.
                scan_callable_stmt_node(
                    ch,
                    parent_temp_id,
                    owner_type_temp_id,
                    enclosing_is_file_local,
                    enclosing_is_generic,
                    cond_scope_block,
                    ctx,
                );
            }
        }
    }
    if saw_binding_in_item || !pending_binding_idents.is_empty() || !pending_modeled {
        all_bound_idents.extend(pending_binding_idents);
        if !pending_modeled {
            all_modeled = false;
        }
    }
    (all_bound_idents, all_modeled)
}

fn pending_bound_idents_empty(v: &[String]) -> bool {
    v.is_empty()
}

#[allow(clippy::too_many_arguments)]
fn scan_callable_stmt_node<'a>(
    node: Node<'a>,
    enclosing_temp_id: usize,
    owner_type_temp_id: Option<usize>,
    enclosing_is_file_local: bool,
    enclosing_is_generic: bool,
    block_id: usize,
    ctx: &mut ExtractCtx<'a>,
) {
    if is_commented_out(node, ctx) {
        return;
    }
    match node.kind() {
        // String / raw / multiline / regex literals and comments: NEVER descend (SW-G-A11/A12/A13).
        "comment"
        | "multiline_comment"
        | "line_string_literal"
        | "multi_line_string_literal"
        | "raw_string_literal"
        | "regex_literal" => {}
        "directive" => {
            update_directive_depth(node, ctx);
        }
        "ERROR" => {}
        "typealias_declaration" | "associatedtype_declaration" => {
            record_typealias_or_assoc_name(node, ctx);
        }
        "function_declaration" => {
            extract_function_decl(
                node,
                enclosing_temp_id,
                owner_type_temp_id,
                enclosing_is_file_local,
                enclosing_is_generic,
                true,
                block_id,
                ctx,
            );
        }
        "class_declaration" => {
            extract_class_like_decl(
                node,
                enclosing_temp_id,
                enclosing_is_file_local,
                enclosing_is_generic,
                true,
                block_id,
                ctx,
            );
        }
        "protocol_declaration" => {
            extract_protocol_decl(
                node,
                enclosing_temp_id,
                enclosing_is_file_local,
                enclosing_is_generic,
                true,
                block_id,
                ctx,
            );
        }
        "property_declaration" => {
            extract_property_decl(
                node,
                enclosing_temp_id,
                owner_type_temp_id,
                enclosing_is_file_local,
                enclosing_is_generic,
                true,
                block_id,
                ctx,
            );
        }
        "if_statement" => {
            let child_count = node.child_count();
            let else_at = (0..child_count).find(|&index| node.child(index).is_some_and(|child| {
                child.kind() == "else" || child.utf8_text(ctx.source).unwrap_or("").trim() == "else"
            })).unwrap_or(child_count);
            let body_open = (0..else_at).find(|&index| node.child(index).is_some_and(|child| {
                !child.is_named() && child.utf8_text(ctx.source).unwrap_or("").trim() == "{"
            }));
            let condition_end = body_open.unwrap_or(else_at);
            let body_start = body_open.map_or(else_at, |index| index + 1);
            let (bound, modeled) = scan_condition_nodes_collecting(
                node,
                condition_end,
                enclosing_temp_id,
                owner_type_temp_id,
                enclosing_is_file_local,
                enclosing_is_generic,
                block_id,
                ctx,
            );
            let then_blk = push_callable_child_block(
                ctx,
                block_id,
                owner_type_temp_id,
                node.start_byte(),
                node.end_byte(),
            );
            for id in bound {
                ctx.local_bindings.push(SwiftLocalBinding {
                    block_id: then_blk,
                    name: id,
                    decl_start_byte: node.start_byte(),
                });
            }
            if !modeled {
                mark_unmodeled_binding(ctx, then_blk, node.start_byte());
            }
            for ch in (body_start..else_at).filter_map(|index| node.child(index)) {
                scan_callable_stmt_node(
                    ch,
                    enclosing_temp_id,
                    owner_type_temp_id,
                    enclosing_is_file_local,
                    enclosing_is_generic,
                    then_blk,
                    ctx,
                );
            }
            let else_start = if else_at < child_count { else_at + 1 } else { child_count };
            let mut else_nodes = (else_start..child_count).filter_map(|index| node.child(index)).peekable();
            if else_nodes.peek().is_some() {
                let else_blk = push_callable_child_block(
                    ctx,
                    block_id,
                    owner_type_temp_id,
                    node.start_byte(),
                    node.end_byte(),
                );
                for ch in else_nodes {
                    scan_callable_stmt_node(
                        ch,
                        enclosing_temp_id,
                        owner_type_temp_id,
                        enclosing_is_file_local,
                        enclosing_is_generic,
                        else_blk,
                        ctx,
                    );
                }
            }
        }
        "guard_statement" => {
            let child_count = node.child_count();
            let else_at = (0..child_count).find(|&index| node.child(index).is_some_and(|child| {
                child.kind() == "else" || child.utf8_text(ctx.source).unwrap_or("").trim() == "else"
            })).unwrap_or(child_count);
            let (bound, modeled) = scan_condition_nodes_collecting(
                node,
                else_at,
                enclosing_temp_id,
                owner_type_temp_id,
                enclosing_is_file_local,
                enclosing_is_generic,
                block_id,
                ctx,
            );
            // Else branch MUST NOT see guard-let bindings
            let else_blk = push_callable_child_block(
                ctx,
                block_id,
                owner_type_temp_id,
                node.start_byte(),
                node.end_byte(),
            );
            let else_start = if else_at < child_count { else_at + 1 } else { child_count };
            for ch in (else_start..child_count).filter_map(|index| node.child(index)) {
                scan_callable_stmt_node(
                    ch,
                    enclosing_temp_id,
                    owner_type_temp_id,
                    enclosing_is_file_local,
                    enclosing_is_generic,
                    else_blk,
                    ctx,
                );
            }
            // Enclosing block sees guard-let bindings strictly AFTER guard_statement ends
            for id in bound {
                ctx.local_bindings.push(SwiftLocalBinding {
                    block_id,
                    name: id,
                    decl_start_byte: node.end_byte(),
                });
            }
            if !modeled {
                mark_unmodeled_binding(ctx, block_id, node.end_byte());
            }
        }
        "while_statement" => {
            let child_count = node.child_count();
            let body_open = (0..child_count).find(|&index| node.child(index).is_some_and(|child| {
                !child.is_named() && child.utf8_text(ctx.source).unwrap_or("").trim() == "{"
            }));
            let condition_end = body_open.unwrap_or(child_count);
            let body_start = body_open.map_or(child_count, |index| index + 1);
            let (bound, modeled) = scan_condition_nodes_collecting(
                node,
                condition_end,
                enclosing_temp_id,
                owner_type_temp_id,
                enclosing_is_file_local,
                enclosing_is_generic,
                block_id,
                ctx,
            );
            let loop_blk = push_callable_child_block(
                ctx,
                block_id,
                owner_type_temp_id,
                node.start_byte(),
                node.end_byte(),
            );
            for id in bound {
                ctx.local_bindings.push(SwiftLocalBinding {
                    block_id: loop_blk,
                    name: id,
                    decl_start_byte: node.start_byte(),
                });
            }
            if !modeled {
                mark_unmodeled_binding(ctx, loop_blk, node.start_byte());
            }
            for ch in (body_start..child_count).filter_map(|index| node.child(index)) {
                scan_callable_stmt_node(
                    ch,
                    enclosing_temp_id,
                    owner_type_temp_id,
                    enclosing_is_file_local,
                    enclosing_is_generic,
                    loop_blk,
                    ctx,
                );
            }
        }
        "repeat_while_statement" => {
            let body_blk = push_callable_child_block(
                ctx,
                block_id,
                owner_type_temp_id,
                node.start_byte(),
                node.end_byte(),
            );
            let mut cur = node.walk();
            for ch in node.children(&mut cur) {
                if ch.kind() == "statements" {
                    scan_callable_stmt_node(
                        ch,
                        enclosing_temp_id,
                        owner_type_temp_id,
                        enclosing_is_file_local,
                        enclosing_is_generic,
                        body_blk,
                        ctx,
                    );
                } else {
                    scan_callable_stmt_node(
                        ch,
                        enclosing_temp_id,
                        owner_type_temp_id,
                        enclosing_is_file_local,
                        enclosing_is_generic,
                        block_id,
                        ctx,
                    );
                }
            }
        }
        "for_statement" => {
            let mut item_pat: Option<Node<'_>> = None;
            for idx in 0..node.child_count() {
                let Some(ch) = node.child(idx) else {
                    continue;
                };
                match node.field_name_for_child(idx as u32) {
                    Some("collection") => {
                        scan_callable_stmt_node(
                            ch,
                            enclosing_temp_id,
                            owner_type_temp_id,
                            enclosing_is_file_local,
                            enclosing_is_generic,
                            block_id,
                            ctx,
                        );
                    }
                    Some("item") => {
                        item_pat = Some(ch);
                    }
                    _ => {}
                }
            }
            let for_blk = push_callable_child_block(
                ctx,
                block_id,
                owner_type_temp_id,
                node.start_byte(),
                node.end_byte(),
            );
            if let Some(pat) = item_pat {
                let mut idents = Vec::new();
                let modeled = collect_pattern_bound_idents(pat, ctx.source, &mut idents);
                for id in idents {
                    ctx.local_bindings.push(SwiftLocalBinding {
                        block_id: for_blk,
                        name: id,
                        decl_start_byte: node.start_byte(),
                    });
                }
                if !modeled {
                    mark_unmodeled_binding(ctx, for_blk, node.start_byte());
                }
            } else {
                mark_unmodeled_binding(ctx, for_blk, node.start_byte());
            }
            let body = (0..node.child_count())
                .filter(|&index| !matches!(node.field_name_for_child(index as u32), Some("collection" | "item")))
                .filter_map(|index| node.child(index))
                .filter(|child| matches!(child.kind(), "statements" | "where_clause"));
            for ch in body {
                scan_callable_stmt_node(
                    ch,
                    enclosing_temp_id,
                    owner_type_temp_id,
                    enclosing_is_file_local,
                    enclosing_is_generic,
                    for_blk,
                    ctx,
                );
            }
        }
        "do_statement" => {
            let do_blk = push_callable_child_block(
                ctx,
                block_id,
                owner_type_temp_id,
                node.start_byte(),
                node.end_byte(),
            );
            let mut cur = node.walk();
            for ch in node.children(&mut cur) {
                if ch.kind() == "catch_block" {
                    scan_callable_stmt_node(
                        ch,
                        enclosing_temp_id,
                        owner_type_temp_id,
                        enclosing_is_file_local,
                        enclosing_is_generic,
                        block_id,
                        ctx,
                    );
                } else {
                    scan_callable_stmt_node(
                        ch,
                        enclosing_temp_id,
                        owner_type_temp_id,
                        enclosing_is_file_local,
                        enclosing_is_generic,
                        do_blk,
                        ctx,
                    );
                }
            }
        }
        "catch_block" => {
            let catch_blk = push_callable_child_block(
                ctx,
                block_id,
                owner_type_temp_id,
                node.start_byte(),
                node.end_byte(),
            );
            if let Some(err_pat) = node.child_by_field_name("error") {
                let mut idents = Vec::new();
                let modeled = collect_pattern_bound_idents(err_pat, ctx.source, &mut idents);
                for id in idents {
                    ctx.local_bindings.push(SwiftLocalBinding {
                        block_id: catch_blk,
                        name: id,
                        decl_start_byte: node.start_byte(),
                    });
                }
                if !modeled {
                    mark_unmodeled_binding(ctx, catch_blk, node.start_byte());
                }
            } else {
                // Implicit Swift `error` constant inside catch block without pattern
                ctx.local_bindings.push(SwiftLocalBinding {
                    block_id: catch_blk,
                    name: "error".to_string(),
                    decl_start_byte: node.start_byte(),
                });
            }
            let mut cur = node.walk();
            for ch in node.children(&mut cur) {
                if node.child_by_field_name("error").is_some_and(|e| e.id() == ch.id()) {
                    continue;
                }
                scan_callable_stmt_node(
                    ch,
                    enclosing_temp_id,
                    owner_type_temp_id,
                    enclosing_is_file_local,
                    enclosing_is_generic,
                    catch_blk,
                    ctx,
                );
            }
        }
        "switch_entry" => {
            let case_blk = push_callable_child_block(
                ctx,
                block_id,
                owner_type_temp_id,
                node.start_byte(),
                node.end_byte(),
            );
            let mut saw_colon = false;
            let mut cur = node.walk();
            for ch in node.children(&mut cur) {
                if !saw_colon && !ch.is_named() && node_text(ch, ctx.source).trim() == ":" {
                    saw_colon = true;
                    continue;
                }
                if ch.kind() == "switch_pattern" {
                    let mut idents = Vec::new();
                    let (saw_b, modeled) = collect_switch_pattern_bindings(ch, ctx.source, &mut idents);
                    for id in idents {
                        ctx.local_bindings.push(SwiftLocalBinding {
                            block_id: case_blk,
                            name: id,
                            decl_start_byte: node.start_byte(),
                        });
                    }
                    if saw_b && !modeled {
                        mark_unmodeled_binding(ctx, case_blk, node.start_byte());
                    }
                } else {
                    scan_callable_stmt_node(
                        ch,
                        enclosing_temp_id,
                        owner_type_temp_id,
                        enclosing_is_file_local,
                        enclosing_is_generic,
                        case_blk,
                        ctx,
                    );
                }
            }
        }
        "lambda_literal" => {
            let lam_block = push_callable_child_block(
                ctx,
                block_id,
                owner_type_temp_id,
                node.start_byte(),
                node.end_byte(),
            );
            let mut cur = node.walk();
            for ch in node.children(&mut cur) {
                match ch.kind() {
                    "capture_list" => {
                        let mut ccur = ch.walk();
                        for item in ch.children(&mut ccur) {
                            if item.kind() != "capture_list_item" {
                                continue;
                            }
                            if let Some(val) = item.child_by_field_name("value") {
                                scan_callable_stmt_node(
                                    val,
                                    enclosing_temp_id,
                                    owner_type_temp_id,
                                    enclosing_is_file_local,
                                    enclosing_is_generic,
                                    block_id,
                                    ctx,
                                );
                            }
                            if let Some(name_n) = item.child_by_field_name("name") {
                                let nm = node_text(name_n, ctx.source).trim().to_string();
                                if name_n.kind() == "simple_identifier" && !nm.is_empty() && nm != "_" {
                                    ctx.local_bindings.push(SwiftLocalBinding {
                                        block_id: lam_block,
                                        name: nm,
                                        decl_start_byte: node.start_byte(),
                                    });
                                } else if name_n.kind() == "self_expression" {
                                    let has_own = item
                                        .children(&mut item.walk())
                                        .any(|sub| sub.kind() == "ownership_modifier");
                                    if has_own {
                                        ctx.local_bindings.push(SwiftLocalBinding {
                                            block_id: lam_block,
                                            name: "self".to_string(),
                                            decl_start_byte: node.start_byte(),
                                        });
                                    }
                                }
                            } else {
                                mark_unmodeled_binding(ctx, lam_block, node.start_byte());
                            }
                        }
                    }
                    "lambda_function_type" => {
                        let mut stack = vec![ch];
                        while let Some(cur_l) = stack.pop() {
                            if cur_l.kind() == "lambda_parameter" {
                                if let Some(pn) = cur_l.child_by_field_name("name") {
                                    let nm = node_text(pn, ctx.source).trim().to_string();
                                    if pn.kind() == "simple_identifier" && !nm.is_empty() && nm != "_" {
                                        ctx.local_bindings.push(SwiftLocalBinding {
                                            block_id: lam_block,
                                            name: nm,
                                            decl_start_byte: node.start_byte(),
                                        });
                                    } else {
                                        mark_unmodeled_binding(ctx, lam_block, node.start_byte());
                                    }
                                }
                            } else {
                                let mut lcur = cur_l.walk();
                                for sub in cur_l.children(&mut lcur) {
                                    if sub.is_named() {
                                        stack.push(sub);
                                    }
                                }
                            }
                        }
                    }
                    _ => {
                        scan_callable_stmt_node(
                            ch,
                            enclosing_temp_id,
                            owner_type_temp_id,
                            enclosing_is_file_local,
                            enclosing_is_generic,
                            lam_block,
                            ctx,
                        );
                    }
                }
            }
        }
        "call_expression" => {
            record_call_expression(node, enclosing_temp_id, owner_type_temp_id, block_id, ctx);
            let mut cur = node.walk();
            for ch in node.children(&mut cur) {
                scan_callable_stmt_node(
                    ch,
                    enclosing_temp_id,
                    owner_type_temp_id,
                    enclosing_is_file_local,
                    enclosing_is_generic,
                    block_id,
                    ctx,
                );
            }
        }
        _ => {
            let mut cur = node.walk();
            for ch in node.children(&mut cur) {
                scan_callable_stmt_node(
                    ch,
                    enclosing_temp_id,
                    owner_type_temp_id,
                    enclosing_is_file_local,
                    enclosing_is_generic,
                    block_id,
                    ctx,
                );
            }
        }
    }
}

fn record_call_expression(
    node: Node<'_>,
    enclosing_temp_id: usize,
    owner_type_temp_id: Option<usize>,
    block_id: usize,
    ctx: &mut ExtractCtx<'_>,
) {
    if node_has_error_or_missing(node) {
        return;
    }
    let mut callee_node: Option<Node<'_>> = None;
    let mut suffix_node: Option<Node<'_>> = None;
    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        if ch.kind() == "call_suffix" {
            suffix_node = Some(ch);
        } else if callee_node.is_none() && ch.is_named() {
            callee_node = Some(ch);
        }
    }
    let Some(mut callee) = callee_node else {
        return;
    };
    while matches!(
        callee.kind(),
        "additive_expression"
            | "multiplicative_expression"
            | "infix_expression"
            | "comparison_expression"
            | "conjunction_expression"
            | "disjunction_expression"
            | "equality_expression"
            | "bitwise_operation"
            | "nil_coalescing_expression"
    ) {
        if let Some(rhs) = callee.child_by_field_name("rhs") {
            callee = rhs;
        } else {
            break;
        }
    }
    let (args, has_trailing_closure, has_unsupported_args) = suffix_node
        .map(|s| parse_call_arguments(s, ctx.source))
        .unwrap_or((Vec::new(), false, false));

    let (form, raw_target) = match callee.kind() {
        "simple_identifier" => {
            let ident = node_text(callee, ctx.source).trim().to_string();
            (
                SwiftCallForm::DirectUnqualified {
                    callee_name: ident.clone(),
                },
                ident,
            )
        }
        "navigation_expression" => {
            let target = callee.child_by_field_name("target");
            let suffix = callee.child_by_field_name("suffix");
            let member = suffix
                .and_then(|s| s.child_by_field_name("suffix"))
                .map(|m| node_text(m, ctx.source).trim().to_string())
                .unwrap_or_default();
            match target.map(|t| (t.kind(), node_text(t, ctx.source).trim())) {
                Some(("self_expression", _)) | Some((_, "self")) => {
                    if member == "init" {
                        (SwiftCallForm::SelfInit, "self.init".to_string())
                    } else {
                        (
                            SwiftCallForm::SelfMethod {
                                member_name: member.clone(),
                            },
                            format!("self.{member}"),
                        )
                    }
                }
                Some(("super_expression", _)) | Some((_, "super")) => {
                    if member == "init" {
                        (SwiftCallForm::SuperInit, "super.init".to_string())
                    } else {
                        (
                            SwiftCallForm::SuperMethod {
                                member_name: member.clone(),
                            },
                            format!("super.{member}"),
                        )
                    }
                }
                Some(("simple_identifier", qual)) if !member.is_empty() => (
                    SwiftCallForm::TypeOrModuleQualified {
                        qualifier: qual.to_string(),
                        member_name: member.clone(),
                    },
                    format!("{qual}.{member}"),
                ),
                _ => {
                    let raw = normalize_ws_compact(node_text(callee, ctx.source));
                    (
                        SwiftCallForm::DynamicMember {
                            raw_target: raw.clone(),
                        },
                        raw,
                    )
                }
            }
        }
        _ => {
            let raw = normalize_ws_compact(node_text(callee, ctx.source));
            (
                SwiftCallForm::DynamicMember {
                    raw_target: raw.clone(),
                },
                raw,
            )
        }
    };

    if raw_target.is_empty() {
        return;
    }

    ctx.raw_calls.push(RawCallSite {
        form,
        raw_target,
        enclosing_temp_id,
        enclosing_type_temp_id: owner_type_temp_id,
        block_id,
        byte_offset: node.start_byte(),
        line: node.start_position().row as u32 + 1,
        args,
        cfg_guarded: ctx.cfg_depth > 0,
        has_trailing_closure,
        has_unsupported_args,
    });
}

fn parse_call_arguments(suffix_node: Node<'_>, src: &[u8]) -> (Vec<SwiftCallArg>, bool, bool) {
    let mut out = Vec::new();
    let mut has_trailing_closure = false;
    let mut has_unsupported_args = false;
    let mut cur = suffix_node.walk();
    for ch in suffix_node.children(&mut cur) {
        if ch.kind() == "lambda_literal" {
            has_trailing_closure = true;
            continue;
        }
        if ch.kind() == "ERROR" || ch.is_missing() {
            has_unsupported_args = true;
            continue;
        }
        if ch.kind() == "value_arguments" {
            let mut acur = ch.walk();
            for arg_node in ch.children(&mut acur) {
                if arg_node.kind() != "value_argument" {
                    continue;
                }
                if arg_node.has_error() || arg_node.is_missing() {
                    has_unsupported_args = true;
                }
                let mut label: Option<String> = None;
                let mut val_node: Option<Node<'_>> = None;
                for idx in 0..arg_node.child_count() {
                    let Some(part) = arg_node.child(idx) else {
                        continue;
                    };
                    match arg_node.field_name_for_child(idx as u32) {
                        Some("name") => {
                            let l = node_text(part, src).trim().to_string();
                            if !l.is_empty() {
                                label = Some(l);
                            }
                        }
                        Some("value") => {
                            val_node = Some(part);
                            if part.kind() == "value_pack_expansion" {
                                has_unsupported_args = true;
                            }
                        }
                        _ => {}
                    }
                }
                if val_node.is_none() {
                    has_unsupported_args = true;
                }
                let kind = val_node
                    .map(|v| classify_arg_expr(v, src))
                    .unwrap_or(SwiftArgKind::UnknownExpr);
                out.push(SwiftCallArg { label, kind });
            }
        }
    }
    (out, has_trailing_closure, has_unsupported_args)
}

fn classify_arg_expr(v: Node<'_>, src: &[u8]) -> SwiftArgKind {
    match v.kind() {
        "integer_literal" | "hex_literal" | "bin_literal" | "oct_literal" => SwiftArgKind::IntLiteral,
        "real_literal" => SwiftArgKind::FloatLiteral,
        "line_string_literal" | "multi_line_string_literal" | "raw_string_literal" => {
            SwiftArgKind::StringLiteral
        }
        "boolean_literal" => SwiftArgKind::BoolLiteral,
        "nil_literal" => SwiftArgKind::NilLiteral,
        "simple_identifier" => SwiftArgKind::IdentExpr(node_text(v, src).trim().to_string()),
        _ => SwiftArgKind::UnknownExpr,
    }
}

/// Computes `SW-B-F02` recursive container chains, hashes, and ordinal ancestor propagation
/// in topological parent-before-child order across arbitrary nesting depths.
fn resolve_recursive_identities(
    rel_path: &str, pending: &[PendingSymbol],
    mut scratch: Option<&mut crate::partition_driver::RustBatchScratch>,
) -> Result<Vec<ResolvedIdentity>, crate::resource::ResourceBudgetError> {
    let n = pending.len();
    if let Some(scratch) = scratch.as_deref_mut() {
        use std::mem::size_of;
        const RESOURCE: &str = "swift-recursive-identities";
        // 16 hex digits, up to two ordinal groups, and separators in
        // callable/extension ancestor segments.
        let decimal = usize::MAX.ilog10() as usize + 1;
        let hash_text = 16 + 2 * (decimal + 2);
        let mut ancestor_bytes = 0;
        let mut own_bytes = 0;
        let mut signature_bytes = 0;
        let mut max_depth = 0;
        for symbol in pending {
            let mut ancestor = symbol.parent_temp_id;
            let mut depth = 0;
            while let Some(id) = ancestor {
                let parent = &pending[id];
                ancestor_bytes = add_work(ancestor_bytes, parent.name.len(), RESOURCE)?;
                ancestor_bytes = add_work(ancestor_bytes, 1, RESOURCE)?;
                if parent.is_callable || parent.is_extension {
                    ancestor_bytes = add_work(ancestor_bytes, hash_text + 2, RESOURCE)?;
                }
                depth = add_work(depth, 1, RESOURCE)?;
                ancestor = parent.parent_temp_id;
            }
            max_depth = max_depth.max(depth);
            own_bytes = add_work(own_bytes, symbol.name.len(), RESOURCE)?;
            own_bytes = add_work(own_bytes, symbol.kind.len(), RESOURCE)?;
            signature_bytes = add_work(signature_bytes, symbol.full_sig.len(), RESOURCE)?;
        }
        scratch.admit_extraction_payload(RESOURCE, &[
            // Both identity arrays can coexist during collection. A depth's
            // grouping, signature candidates and their assignment rows overlap.
            (n, size_of::<Option<ResolvedIdentity>>() + size_of::<ResolvedIdentity>()
                + 5 * size_of::<usize>() + 2 * size_of::<Option<String>>()
                + size_of::<String>() + size_of::<SigCandidate>()
                + size_of::<(Option<String>, bool)>()),
            (max_depth.max(4), 4 * size_of::<String>()),
            // Owned identity copies, qualified display and canonical text, plus
            // current-depth candidate text and segment/formatting overlap.
            (12, ancestor_bytes), (10, own_bytes), (5, signature_bytes),
            (n, mul_work(4, rel_path.len(), RESOURCE)?),
            (n, 12 * (hash_text + 16)),
        ])?;
    }
    let mut out: Vec<Option<ResolvedIdentity>> = vec![None; n];

    // Group non-module symbols by depth so each level's container strings are finalized
    // before running assign_sig_hashes and propagating to children.
    let mut depths = vec![0usize; n];
    for i in 1..n {
        let mut d = 1usize;
        let mut p = pending[i].parent_temp_id;
        while let Some(pid) = p {
            d += 1;
            p = pending[pid].parent_temp_id;
        }
        depths[i] = d;
    }
    let max_depth = depths.iter().copied().max().unwrap_or(0);

    // Finalize `<module>` at index 0
    {
        let mod_sk = SymbolKey {
            rel_path: rel_path.to_string(),
            container: None,
            name: "<module>".to_string(),
            kind: "module".to_string(),
            sig_hash: None,
        };
        out[0] = Some(ResolvedIdentity {
            container: None,
            sig_hash: None,
            full_sig_stored: None,
            identity_stability: IrIdentityStability::DurableCanonical,
            ordinal_num: None,
            key: mod_sk.to_canonical_string(),
            symbol_key: mod_sk,
            qualified_name: "<module>".to_string(),
        });
    }

    for depth in 1..=max_depth {
        let level_indices: Vec<usize> = (1..n).filter(|&i| depths[i] == depth).collect();
        if level_indices.is_empty() {
            continue;
        }

        let mut containers: Vec<Option<String>> = Vec::with_capacity(level_indices.len());
        let mut full_sigs_for_hash: Vec<String> = Vec::with_capacity(level_indices.len());
        let mut ord_ancestor_tags: Vec<Option<String>> = Vec::with_capacity(level_indices.len());

        for &idx in &level_indices {
            let p = &pending[idx];
            let container = build_container_for_parent(p.parent_temp_id, pending, &out);
            let ord_tag = nearest_ordinal_ancestor_tag(p.parent_temp_id, pending, &out);

            let effective_full_sig = if p.is_callable {
                if let Some(pid) = p.parent_temp_id {
                    let parent_resolved = out[pid].as_ref().expect("parent finalized");
                    if parent_resolved.identity_stability == IrIdentityStability::SnapshotOrdinalOnly
                        && !pending[pid].is_extension
                    {
                        if let Some(ref psh) = parent_resolved.sig_hash {
                            format!("{}|parent_ord:{psh}", p.full_sig)
                        } else {
                            p.full_sig.clone()
                        }
                    } else {
                        p.full_sig.clone()
                    }
                } else {
                    p.full_sig.clone()
                }
            } else {
                p.full_sig.clone()
            };

            containers.push(container);
            full_sigs_for_hash.push(effective_full_sig);
            ord_ancestor_tags.push(ord_tag);
        }

        let candidates: Vec<SigCandidate> = level_indices
            .iter()
            .enumerate()
            .map(|(pos, &idx)| {
                let p = &pending[idx];
                SigCandidate {
                    group_key: (containers[pos].clone(), p.name.clone(), p.kind.clone()),
                    always_hash: p.always_hash,
                    full_sig: full_sigs_for_hash[pos].clone(),
                }
            })
            .collect();

        let assigned = assign_sig_hashes_admitted(&candidates, scratch.as_deref_mut())?;

        for (pos, &idx) in level_indices.iter().enumerate() {
            let p = &pending[idx];
            let (mut sig_hash, mut is_ord) = assigned[pos].clone();
            let mut ordinal_num = if is_ord {
                sig_hash
                    .as_deref()
                    .and_then(|s| s.rsplit_once('_').and_then(|(_, k)| k.parse::<usize>().ok()))
            } else {
                None
            };

            if let Some(ref tag) = ord_ancestor_tags[pos] {
                is_ord = true;
                sig_hash = match sig_hash {
                    None => {
                        let base16 = hex::encode(
                            &blake3::hash(format!("{}|{}", p.kind, p.name).as_bytes()).as_bytes()[..8],
                        );
                        Some(format!("{base16}_{tag}"))
                    }
                    Some(sh) if sh.contains('_') => Some(sh),
                    Some(sh) => Some(format!("{sh}_{tag}")),
                };
                if ordinal_num.is_none() {
                    ordinal_num = tag
                        .trim_start_matches(['e', 'p'])
                        .parse::<usize>()
                        .ok();
                }
            }

            let stability = if is_ord {
                IrIdentityStability::SnapshotOrdinalOnly
            } else {
                IrIdentityStability::DurableCanonical
            };
            let sk = SymbolKey {
                rel_path: rel_path.to_string(),
                container: containers[pos].clone(),
                name: p.name.clone(),
                kind: p.kind.clone(),
                sig_hash: sig_hash.clone(),
            };
            let qualified_name = match &containers[pos] {
                Some(c) => format!("{c}.{}", p.name),
                None => p.name.clone(),
            };
            let full_sig_stored = if p.always_hash || (p.is_callable && !full_sigs_for_hash[pos].is_empty()) {
                Some(full_sigs_for_hash[pos].clone())
            } else {
                None
            };

            out[idx] = Some(ResolvedIdentity {
                container: containers[pos].clone(),
                sig_hash,
                full_sig_stored,
                identity_stability: stability,
                ordinal_num,
                key: sk.to_canonical_string(),
                symbol_key: sk,
                qualified_name,
            });
        }
    }

    Ok(out.into_iter().map(|r| r.expect("all finalized")).collect())
}

fn build_container_for_parent(
    parent_temp_id: Option<usize>,
    pending: &[PendingSymbol],
    resolved: &[Option<ResolvedIdentity>],
) -> Option<String> {
    let mut segments = Vec::new();
    let mut cur = parent_temp_id;
    while let Some(pid) = cur {
        let pp = &pending[pid];
        let pr = resolved[pid].as_ref().expect("parent finalized");
        if pp.is_callable || pp.is_extension {
            let sh = pr.sig_hash.as_deref().unwrap_or("");
            segments.push(format!("{}__{}", pp.name, sh));
        } else {
            segments.push(pp.name.clone());
        }
        cur = pp.parent_temp_id;
    }
    if segments.is_empty() {
        None
    } else {
        segments.reverse();
        Some(segments.join("."))
    }
}

fn nearest_ordinal_ancestor_tag(
    parent_temp_id: Option<usize>,
    pending: &[PendingSymbol],
    resolved: &[Option<ResolvedIdentity>],
) -> Option<String> {
    let mut cur = parent_temp_id;
    while let Some(pid) = cur {
        let pp = &pending[pid];
        let pr = resolved[pid].as_ref().expect("parent finalized");
        if pr.identity_stability == IrIdentityStability::SnapshotOrdinalOnly {
            let k = pr.ordinal_num.unwrap_or(1);
            let prefix = if pp.is_extension { 'e' } else { 'p' };
            return Some(format!("{prefix}{k}"));
        }
        cur = pp.parent_temp_id;
    }
    None
}
