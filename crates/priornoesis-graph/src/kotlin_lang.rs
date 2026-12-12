//! Single-parse Tree-sitter Kotlin extractor (`tree-sitter-kotlin-ng = "=1.1.0"`, ABI 14).
//! Extracts physical symbols, M-CONV source-root classification, visibility/modality,
//! supertypes, imports, constructor delegation, call sites, lexical scopes, and smart-cast P1-P4 state.

use crate::{ast_v2::{compute_kotlin_ast_v2_reusing, BOUNDED_HASH_BUF_CAP}, ir::IrIdentityStability, scanner::is_kotlin_source_admitted};
use priornoesis_symbol::{Fingerprint, SymbolKey};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use tree_sitter::{Node, Parser};

thread_local! {
    static KT_FILE_PARSE_CALLS: Cell<u64> = const { Cell::new(0) };
    static KT_PARSER_INIT_CALLS: Cell<u64> = const { Cell::new(0) };
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KotlinThreadParseStats {
    pub file_parse_calls: u64,
    pub parser_init_calls: u64,
}

pub fn reset_kotlin_thread_parse_stats() {
    KT_FILE_PARSE_CALLS.with(|c| c.set(0));
    KT_PARSER_INIT_CALLS.with(|c| c.set(0));
}

pub fn kotlin_thread_parse_stats() -> KotlinThreadParseStats {
    KotlinThreadParseStats {
        file_parse_calls: KT_FILE_PARSE_CALLS.with(|c| c.get()),
        parser_init_calls: KT_PARSER_INIT_CALLS.with(|c| c.get()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KotlinParseStatus {
    Ok,
    PartialError,
    Failed,
}

impl KotlinParseStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::PartialError => "partial_error",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KotlinSourceRoot {
    Clean {
        module_prefix: String,
        source_set: String,
    },
    Kmp {
        module_prefix: String,
        source_set: String,
    },
    Unclassified,
}

impl KotlinSourceRoot {
    pub fn classify(rel_path: &str) -> Self {
        let norm = rel_path.replace('\\', "/");
        let norm = norm.trim_start_matches("./");
        let segs: Vec<&str> = norm.split('/').collect();
        for i in 0..segs.len() {
            if segs[i] == "src" && i + 2 < segs.len() && segs[i + 2] == "kotlin" {
                let source_set = segs[i + 1];
                if !source_set.is_empty() {
                    let module_prefix = if i == 0 {
                        String::new()
                    } else {
                        segs[..i].join("/")
                    };
                    if matches!(source_set, "main" | "test") {
                        return Self::Clean {
                            module_prefix,
                            source_set: source_set.to_string(),
                        };
                    }
                    return Self::Kmp {
                        module_prefix,
                        source_set: source_set.to_string(),
                    };
                }
            }
        }
        Self::Unclassified
    }

    pub fn is_clean(&self) -> bool {
        matches!(self, Self::Clean { .. })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KotlinVisibility {
    Public,
    Internal,
    Protected,
    Private,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KotlinModality {
    Final,
    Open,
    Abstract,
    Sealed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KotlinParam {
    pub name: String,
    pub type_raw: String,
    pub base_type: String,
    pub nullable: bool,
    pub has_default: bool,
    pub is_vararg: bool,
    pub is_val_or_var: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KotlinSymbol {
    pub key: String,
    pub symbol_key: SymbolKey,
    pub container: Option<String>,
    pub name: String,
    pub qualified_name: String,
    pub kind: String,
    pub full_sig: Option<String>,
    pub sig_hash: Option<String>,
    pub visibility: KotlinVisibility,
    pub modality: KotlinModality,
    pub is_interface: bool,
    pub is_object: bool,
    pub is_companion: bool,
    pub is_data: bool,
    pub is_enum: bool,
    pub is_inner: bool,
    pub is_expect: bool,
    pub is_actual: bool,
    pub is_override: bool,
    pub has_explicit_visibility: bool,
    pub type_params: Vec<String>,
    pub params: Vec<KotlinParam>,
    pub return_type: Option<String>,
    pub start_line: u32,
    pub end_line: u32,
    pub header_start_byte: usize,
    pub decl_end_byte: usize,
    pub stmt_end_byte: usize,
    pub name_start_byte: usize,
    pub name_end_byte: usize,
    pub identity_stability: IrIdentityStability,
    pub has_parse_error: bool,
    pub fingerprint: Option<Fingerprint>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KotlinImportKind {
    Explicit {
        fq_path: String,
        alias: Option<String>,
    },
    Wildcard {
        package_prefix: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KotlinImport {
    pub kind: KotlinImportKind,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KotlinSupertypeRef {
    pub owner_class_key: String,
    pub owner_ctor_key: Option<String>,
    pub raw_type_name: String,
    pub simple_name: String,
    pub is_delegated_by: bool,
    pub has_ctor_args: bool,
    pub ctor_args: Vec<KotlinCallArg>,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KotlinCtorDelegation {
    pub owner_class_key: String,
    pub ctor_key: String,
    pub is_this: bool,
    pub args: Vec<KotlinCallArg>,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KotlinArgKind {
    IntLiteral(i128),
    LongLiteral,
    UnsignedLiteral,
    StringLiteral,
    NullLiteral,
    BooleanLiteral,
    CharLiteral,
    FloatLiteral,
    TypedVar {
        base_type: String,
        nullable: bool,
    },
    ParenthesizedLiteral,
    NamedArg,
    ComplexExpr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KotlinCallArg {
    pub kind: KotlinArgKind,
    pub is_named: bool,
    pub smart_cast_failed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KotlinCallForm {
    Direct {
        callee_name: String,
        has_type_args: bool,
    },
    Qualified {
        receiver_expr: String,
        callee_name: String,
        is_safe_call: bool,
        receiver_is_this: bool,
        receiver_is_super: bool,
        super_qualifier: Option<String>,
        receiver_binding: Option<KotlinReceiverBinding>,
    },
    Dynamic {
        raw_target: String,
        is_receiver_dynamic: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KotlinReceiverBinding {
    pub var_name: String,
    pub base_type: String,
    pub nullable: bool,
    pub smart_cast_eligible: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KotlinLocalShadow {
    LocalFunction,
    LocalProperty,
    Parameter,
    LambdaParameter,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KotlinCallSite {
    pub enclosing_symbol: String,
    pub enclosing_class_key: Option<String>,
    pub enclosing_is_companion: bool,
    pub enclosing_is_interface: bool,
    pub enclosing_is_inner: bool,
    pub form: KotlinCallForm,
    pub args: Vec<KotlinCallArg>,
    pub local_shadow: Option<KotlinLocalShadow>,
    pub receiver_shadow: Option<KotlinLocalShadow>,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KotlinFileExtraction {
    pub rel_path: String,
    pub body_fp: String,
    pub is_admitted: bool,
    pub source_root: KotlinSourceRoot,
    pub package_name: String,
    pub poisoned_header: bool,
    pub parse_status: KotlinParseStatus,
    pub parse_error_count: u32,
    pub has_wildcard_import: bool,
    pub has_kmp_expect_actual: bool,
    pub module_key: String,
    pub imports: Vec<KotlinImport>,
    pub symbols: Vec<KotlinSymbol>,
    pub supertypes: Vec<KotlinSupertypeRef>,
    pub ctor_delegations: Vec<KotlinCtorDelegation>,
    pub call_sites: Vec<KotlinCallSite>,
}

pub fn normalize_kotlin_sig_hash(full_sig: &str) -> String {
    let h = blake3::hash(full_sig.as_bytes());
    hex::encode(&h.as_bytes()[..8])
}

#[derive(Debug, Clone)]
struct LocalVarState {
    base_type: Option<String>,
    nullable: bool,
    smart_cast_eligible: bool,
    shadow_kind: KotlinLocalShadow,
}

#[derive(Debug, Clone, Default)]
struct ScopeEnv {
    vars: BTreeMap<String, LocalVarState>,
    local_funs: BTreeSet<String>,
    has_branch_or_complex_stmt: bool,
}

fn make_failed_kotlin_module_symbol(norm_rel: &str, module_key: &str, byte_len: usize) -> KotlinSymbol {
    KotlinSymbol {
        symbol_key: SymbolKey {
            rel_path: norm_rel.to_string(),
            container: None,
            name: "<module>".to_string(),
            kind: "module".to_string(),
            sig_hash: None,
        },
        key: module_key.to_string(),
        container: None,
        name: "<module>".to_string(),
        qualified_name: String::new(),
        kind: "module".to_string(),
        full_sig: None,
        sig_hash: None,
        visibility: KotlinVisibility::Public,
        modality: KotlinModality::Final,
        is_interface: false,
        is_object: false,
        is_companion: false,
        is_data: false,
        is_enum: false,
        is_inner: false,
        is_expect: false,
        is_actual: false,
        is_override: false,
        has_explicit_visibility: false,
        type_params: Vec::new(),
        params: Vec::new(),
        return_type: None,
        start_line: 1,
        end_line: 1,
        header_start_byte: 0,
        decl_end_byte: 0,
        stmt_end_byte: byte_len,
        name_start_byte: 0,
        name_end_byte: 0,
        identity_stability: IrIdentityStability::DurableCanonical,
        has_parse_error: true,
        fingerprint: None,
    }
}

#[derive(Default)]
pub(crate) struct KotlinParser {
    parser: Option<Parser>,
}

impl KotlinParser {
    pub(crate) fn reset(&mut self) {
        if let Some(parser) = self.parser.as_mut() {
            parser.reset();
        }
    }

    pub(crate) fn extract(&mut self, rel_path: &str, source_bytes: &[u8]) -> KotlinFileExtraction {
        extract_with_parser(rel_path, source_bytes, &mut self.parser, None).expect("legacy extraction has no scratch admission")
    }

    pub(crate) fn extract_with_scratch(
        &mut self, rel_path: &str, source_bytes: &[u8],
        scratch: &mut crate::partition_driver::RustBatchScratch,
    ) -> Result<KotlinFileExtraction, crate::resource::ResourceBudgetError> {
        extract_with_parser(rel_path, source_bytes, &mut self.parser, Some(scratch))
    }
}

pub fn extract_kotlin_file(rel_path: &str, source_bytes: &[u8]) -> KotlinFileExtraction {
    KotlinParser::default().extract(rel_path, source_bytes)
}

fn extract_with_parser(
    rel_path: &str, source_bytes: &[u8], parser: &mut Option<Parser>,
    scratch: Option<&mut crate::partition_driver::RustBatchScratch>,
) -> Result<KotlinFileExtraction, crate::resource::ResourceBudgetError> {
    let norm_rel = rel_path.replace('\\', "/").trim_start_matches("./").to_string();
    let body_fp = hex::encode(blake3::hash(source_bytes).as_bytes());
    let source_root = KotlinSourceRoot::classify(&norm_rel);

    if !is_kotlin_source_admitted(&norm_rel, source_bytes) {
        return Ok(KotlinFileExtraction {
            rel_path: norm_rel.clone(),
            body_fp,
            is_admitted: false,
            source_root,
            package_name: String::new(),
            poisoned_header: false,
            parse_status: KotlinParseStatus::Failed,
            parse_error_count: 1,
            has_wildcard_import: false,
            has_kmp_expect_actual: false,
            module_key: format!("{norm_rel}::<module>#module"),
            imports: Vec::new(),
            symbols: Vec::new(),
            supertypes: Vec::new(),
            ctor_delegations: Vec::new(),
            call_sites: Vec::new(),
        });
    }

    let source_str = std::str::from_utf8(source_bytes).unwrap_or("");
    KT_FILE_PARSE_CALLS.with(|c| c.set(c.get() + 1));
    let mut configured = true;
    let parser = parser.get_or_insert_with(|| {
        let mut parser = Parser::new();
        let lang: tree_sitter::Language = tree_sitter_kotlin_ng::LANGUAGE.into();
        KT_PARSER_INIT_CALLS.with(|c| c.set(c.get() + 1));
        configured = parser.set_language(&lang).is_ok();
        parser
    });
    if !configured {
        let module_key = format!("{norm_rel}::<module>#module");
        return Ok(KotlinFileExtraction {
            rel_path: norm_rel.clone(),
            body_fp,
            is_admitted: true,
            source_root,
            package_name: String::new(),
            poisoned_header: false,
            parse_status: KotlinParseStatus::Failed,
            parse_error_count: 1,
            has_wildcard_import: false,
            has_kmp_expect_actual: false,
            module_key: module_key.clone(),
            imports: Vec::new(),
            symbols: vec![make_failed_kotlin_module_symbol(
                &norm_rel,
                &module_key,
                source_bytes.len(),
            )],
            supertypes: Vec::new(),
            ctor_delegations: Vec::new(),
            call_sites: Vec::new(),
        });
    }

    let Some(tree) = parser.parse(source_bytes, None) else {
        let module_key = format!("{norm_rel}::<module>#module");
        return Ok(KotlinFileExtraction {
            rel_path: norm_rel.clone(),
            body_fp,
            is_admitted: true,
            source_root,
            package_name: String::new(),
            poisoned_header: false,
            parse_status: KotlinParseStatus::Failed,
            parse_error_count: 1,
            has_wildcard_import: false,
            has_kmp_expect_actual: false,
            module_key: module_key.clone(),
            imports: Vec::new(),
            symbols: vec![make_failed_kotlin_module_symbol(
                &norm_rel,
                &module_key,
                source_bytes.len(),
            )],
            supertypes: Vec::new(),
            ctor_delegations: Vec::new(),
            call_sites: Vec::new(),
        });
    };

    let root = tree.root_node();
    if let Some(scratch) = scratch {
        use std::mem::size_of;
        let symbol = size_of::<KotlinSymbol>() + size_of::<crate::ir::IrNode>();
        scratch.admit_syntax(root, |node| match node.kind() {
            "class_declaration" => 2 * symbol + size_of::<LocalVarState>(),
            "object_declaration" | "companion_object" | "function_declaration" | "property_declaration" | "enum_entry" =>
                symbol + size_of::<LocalVarState>(),
            "primary_constructor" | "secondary_constructor" =>
                symbol + size_of::<KotlinCtorDelegation>(),
            "class_parameter" => symbol + size_of::<KotlinParam>() + size_of::<LocalVarState>(),
            "parameter" | "variable_declaration" => size_of::<KotlinParam>() + size_of::<LocalVarState>(),
            "delegation_specifier" | "constructor_invocation" | "user_type" | "explicit_delegation" =>
                size_of::<KotlinSupertypeRef>(),
            "call_expression" => size_of::<KotlinCallSite>(),
            "value_argument" => size_of::<KotlinCallArg>(),
            "import" => size_of::<KotlinImport>(),
            _ => 0,
        }, |kind| {
            kind.ends_with("_type")
                || matches!(kind, "qualified_identifier" | "type_arguments" | "type_parameters"
                    | "navigation_expression" | "call_expression" | "index_expression"
                    | "parenthesized_expression" | "annotated_expression")
        })?;
    }
    let parse_error_count = count_errors(root);
    let parse_status = if parse_error_count == 0 {
        KotlinParseStatus::Ok
    } else {
        KotlinParseStatus::PartialError
    };

    let mut package_name = "<module>".to_string();
    let mut poisoned_header = false;
    let mut imports = Vec::new();
    let mut has_wildcard_import = false;

    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        match child.kind() {
            "package_header" => {
                if child.has_error() || child.is_error() || child.is_missing() {
                    poisoned_header = true;
                    package_name = String::new();
                } else if let Some(qid) = find_first_kind(child, "qualified_identifier") {
                    let txt = node_text(qid, source_str).trim().to_string();
                    if txt.is_empty() || txt.contains("..") {
                        poisoned_header = true;
                        package_name = String::new();
                    } else {
                        package_name = txt;
                    }
                } else {
                    poisoned_header = true;
                    package_name = String::new();
                }
            }
            "import" if !child.has_error() => {
                if let Some(imp) = parse_import_node(child, source_str) {
                    if matches!(imp.kind, KotlinImportKind::Wildcard { .. }) {
                        has_wildcard_import = true;
                    }
                    imports.push(imp);
                }
            }
            _ => {}
        }
    }

    // Check for any top-level ERROR node before/in package header
    let mut err_cur = root.walk();
    for child in root.children(&mut err_cur) {
        if child.is_error() {
            let txt = node_text(child, source_str);
            if txt.trim_start().starts_with("package") {
                poisoned_header = true;
                package_name = String::new();
            }
        }
    }

    let module_key = format!("{norm_rel}::<module>#module");
    let end_line = root.end_position().row as u32 + 1;
    let module_symbol_key = SymbolKey {
        rel_path: norm_rel.clone(),
        container: None,
        name: "<module>".to_string(),
        kind: "module".to_string(),
        sig_hash: None,
    };
    let mut symbols = Vec::new();
    symbols.push(KotlinSymbol {
        symbol_key: module_symbol_key,
        key: module_key.clone(),
        container: None,
        name: "<module>".to_string(),
        qualified_name: package_name.clone(),
        kind: "module".to_string(),
        full_sig: None,
        sig_hash: None,
        visibility: KotlinVisibility::Public,
        modality: KotlinModality::Final,
        is_interface: false,
        is_object: false,
        is_companion: false,
        is_data: false,
        is_enum: false,
        is_inner: false,
        is_expect: false,
        is_actual: false,
        is_override: false,
        has_explicit_visibility: false,
        type_params: Vec::new(),
        params: Vec::new(),
        return_type: None,
        start_line: 1,
        end_line,
        header_start_byte: 0,
        decl_end_byte: 0,
        stmt_end_byte: source_bytes.len(),
        name_start_byte: 0,
        name_end_byte: 0,
        identity_stability: IrIdentityStability::DurableCanonical,
        has_parse_error: parse_error_count > 0,
        fingerprint: None,
    });

    if poisoned_header {
        return Ok(KotlinFileExtraction {
            rel_path: norm_rel,
            body_fp,
            is_admitted: true,
            source_root,
            package_name,
            poisoned_header: true,
            parse_status: KotlinParseStatus::PartialError,
            parse_error_count: parse_error_count.max(1),
            has_wildcard_import,
            has_kmp_expect_actual: false,
            module_key,
            imports,
            symbols,
            supertypes: Vec::new(),
            ctor_delegations: Vec::new(),
            call_sites: Vec::new(),
        });
    }

    let (mut supertypes, mut ctor_delegations, mut call_sites, has_kmp_expect_actual) = {
        let mut ctx = ExtractCtx {
            rel_path: &norm_rel,
            source_bytes,
            source_str,
            symbols: &mut symbols,
            supertypes: Vec::new(),
            ctor_delegations: Vec::new(),
            call_sites: Vec::new(),
            has_kmp_expect_actual: false,
            ast_cursor: root.walk(),
            ast_buf: Vec::with_capacity(BOUNDED_HASH_BUF_CAP),
        };

        let mut top_cur = root.walk();
        for child in root.children(&mut top_cur) {
            match child.kind() {
                "class_declaration" => ctx.extract_class_or_interface(child, None),
                "object_declaration" => ctx.extract_object(child, None, false),
                "function_declaration" => {
                    ctx.extract_function(child, None, false, false, false, None);
                }
                "property_declaration" => {
                    ctx.extract_property(child, None, false);
                }
                _ => {
                }
            }
        }

        (
            ctx.supertypes,
            ctx.ctor_delegations,
            ctx.call_sites,
            ctx.has_kmp_expect_actual,
        )
    };

    // P2D-DEF-009.c: Detect colliding canonical keys ONLY and mark SnapshotOrdinalOnly + deterministic suffix + remap refs
    let mut key_counts: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    for s in &symbols {
        *key_counts.entry(s.key.clone()).or_insert(0) += 1;
    }
    let mut seen_occ: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    let mut colliding_remaps: std::collections::HashMap<String, Vec<(u32, u32, String)>> =
        std::collections::HashMap::new();

    for s in &mut symbols {
        if key_counts.get(&s.key).copied().unwrap_or(0) > 1 {
            let old_key = s.key.clone();
            let occ = {
                let c = seen_occ.entry(old_key.clone()).or_insert(0);
                let cur = *c;
                *c += 1;
                cur
            };
            s.identity_stability = IrIdentityStability::SnapshotOrdinalOnly;
            s.sig_hash = Some(match &s.sig_hash {
                Some(h) => format!("{h}_ord{occ}"),
                None => format!("ord{occ}"),
            });
            s.symbol_key = SymbolKey {
                rel_path: norm_rel.clone(),
                container: s.container.clone(),
                name: s.name.clone(),
                kind: s.kind.clone(),
                sig_hash: s.sig_hash.clone(),
            };
            s.key = s.symbol_key.to_canonical_string();
            colliding_remaps
                .entry(old_key)
                .or_default()
                .push((s.start_line, s.end_line, s.key.clone()));
        } else {
            s.symbol_key = SymbolKey {
                rel_path: norm_rel.clone(),
                container: s.container.clone(),
                name: s.name.clone(),
                kind: s.kind.clone(),
                sig_hash: s.sig_hash.clone(),
            };
        }
    }

    if !colliding_remaps.is_empty() {
        let remap_key = |k: &mut String, line: u32| {
            if let Some(entries) = colliding_remaps.get(k.as_str()) {
                let chosen = entries
                    .iter()
                    .find(|(sl, el, _)| *sl <= line && line <= *el)
                    .or_else(|| entries.first());
                if let Some((_, _, new_k)) = chosen {
                    *k = new_k.clone();
                }
            }
        };
        for sup in &mut supertypes {
            remap_key(&mut sup.owner_class_key, sup.line);
            if let Some(ref mut ctor_k) = sup.owner_ctor_key {
                remap_key(ctor_k, sup.line);
            }
        }
        for d in &mut ctor_delegations {
            remap_key(&mut d.ctor_key, d.line);
            remap_key(&mut d.owner_class_key, d.line);
        }
        for cs in &mut call_sites {
            remap_key(&mut cs.enclosing_symbol, cs.line);
            if let Some(ref mut cls_k) = cs.enclosing_class_key {
                remap_key(cls_k, cs.line);
            }
        }
    }

    Ok(KotlinFileExtraction {
        rel_path: norm_rel,
        body_fp,
        is_admitted: true,
        source_root,
        package_name,
        poisoned_header: false,
        parse_status,
        parse_error_count,
        has_wildcard_import,
        has_kmp_expect_actual,
        module_key,
        imports,
        symbols,
        supertypes,
        ctor_delegations,
        call_sites,
    })
}

struct ExtractCtx<'a> {
    rel_path: &'a str,
    source_bytes: &'a [u8],
    source_str: &'a str,
    symbols: &'a mut Vec<KotlinSymbol>,
    supertypes: Vec<KotlinSupertypeRef>,
    ctor_delegations: Vec<KotlinCtorDelegation>,
    call_sites: Vec<KotlinCallSite>,
    has_kmp_expect_actual: bool,
    ast_cursor: tree_sitter::TreeCursor<'a>,
    ast_buf: Vec<u8>,
}

impl<'a> ExtractCtx<'a> {
    fn compute_ast_v2(&mut self, node: Node<'a>) -> Option<Fingerprint> {
        compute_kotlin_ast_v2_reusing(node, self.source_bytes, &mut self.ast_cursor, &mut self.ast_buf).ok()
    }

    fn extract_class_or_interface(&mut self, node: Node<'a>, container: Option<&str>) {
        let mods = parse_modifiers(node, self.source_str);
        if mods.is_expect || mods.is_actual {
            self.has_kmp_expect_actual = true;
        }
        let is_interface = has_anon_token(node, "interface");
        let name_node = node.child_by_field_name("name").or_else(|| find_first_kind(node, "identifier"));
        let Some(name_node) = name_node else {
            return;
        };
        let name = node_text(name_node, self.source_str).trim().to_string();
        if name.is_empty() {
            return;
        }
        let qualified = match container {
            Some(c) => format!("{c}.{name}"),
            None => name.clone(),
        };
        let kind = if is_interface { "interface" } else { "class" };
        let class_key = format!("{}::{qualified}#{kind}", self.rel_path);
        let type_params = extract_type_params(node, self.source_str);
        let fp = self.compute_ast_v2(node);

        self.symbols.push(KotlinSymbol {
        symbol_key: SymbolKey { rel_path: String::new(), container: None, name: String::new(), kind: String::new(), sig_hash: None },
            key: class_key.clone(),
            container: container.map(|s| s.to_string()),
            name: name.clone(),
            qualified_name: qualified.clone(),
            kind: kind.to_string(),
            full_sig: None,
            sig_hash: None,
            visibility: mods.visibility,
            modality: mods.modality,
            is_interface,
            is_object: false,
            is_companion: false,
            is_data: mods.is_data,
            is_enum: mods.is_enum,
            is_inner: mods.is_inner,
            is_expect: mods.is_expect,
            is_actual: mods.is_actual,
            is_override: false,
            has_explicit_visibility: mods.has_explicit_visibility,
            type_params,
            params: Vec::new(),
            return_type: None,
            start_line: node.start_position().row as u32 + 1,
            end_line: node.end_position().row as u32 + 1,
            header_start_byte: node.start_byte(),
            decl_end_byte: node.end_byte(),
            stmt_end_byte: node.end_byte(),
            name_start_byte: name_node.start_byte(),
            name_end_byte: name_node.end_byte(),
            identity_stability: IrIdentityStability::DurableCanonical,
            has_parse_error: node.has_error(),
            fingerprint: fp,
        });

        let mut primary_ctor_key: Option<String> = None;
        let mut primary_ctor_env = ScopeEnv::default();
        let mut cur = node.walk();
        for child in node.children(&mut cur) {
            if child.kind() == "primary_constructor" {
                let (ckey, params) = self.extract_primary_constructor(child, &qualified, &name);
                primary_ctor_key = Some(ckey);
                for p in params {
                    primary_ctor_env.vars.insert(
                        p.name,
                        LocalVarState {
                            base_type: Some(p.base_type),
                            nullable: p.nullable,
                            smart_cast_eligible: true,
                            shadow_kind: KotlinLocalShadow::Parameter,
                        },
                    );
                }
            }
        }

        let mut sup_cur = node.walk();
        for child in node.children(&mut sup_cur) {
            if child.kind() == "delegation_specifiers" {
                self.extract_delegation_specifiers(
                    child,
                    &class_key,
                    primary_ctor_key.as_deref(),
                    &primary_ctor_env,
                );
            }
        }

        let mut bcur = node.walk();
        for ch in node.children(&mut bcur) {
            if matches!(ch.kind(), "class_body" | "interface_body" | "enum_class_body") || ch.is_error() {
                self.extract_class_body(
                    ch,
                    &qualified,
                    &class_key,
                    is_interface,
                    mods.is_inner,
                    false,
                );
            }
        }
    }

    fn extract_object(
        &mut self,
        node: Node<'a>,
        container: Option<&str>,
        is_companion: bool,
    ) {
        let mods = parse_modifiers(node, self.source_str);
        if mods.is_expect || mods.is_actual {
            self.has_kmp_expect_actual = true;
        }
        let name_node = node
            .child_by_field_name("name")
            .or_else(|| find_first_kind(node, "identifier"));
        let name = if is_companion {
            name_node
                .map(|n| node_text(n, self.source_str).trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "Companion".to_string())
        } else {
            let Some(nn) = name_node else { return };
            let s = node_text(nn, self.source_str).trim().to_string();
            if s.is_empty() {
                return;
            }
            s
        };
        let qualified = match container {
            Some(c) => format!("{c}.{name}"),
            None => name.clone(),
        };
        let kind = if is_companion {
            "companion_object"
        } else {
            "object"
        };
        let obj_key = format!("{}::{qualified}#{kind}", self.rel_path);
        let fp = self.compute_ast_v2(node);
        let span_node = name_node.unwrap_or(node);

        self.symbols.push(KotlinSymbol {
        symbol_key: SymbolKey { rel_path: String::new(), container: None, name: String::new(), kind: String::new(), sig_hash: None },
            key: obj_key.clone(),
            container: container.map(|s| s.to_string()),
            name,
            qualified_name: qualified.clone(),
            kind: kind.to_string(),
            full_sig: None,
            sig_hash: None,
            visibility: mods.visibility,
            modality: KotlinModality::Final,
            is_interface: false,
            is_object: !is_companion,
            is_companion,
            is_data: false,
            is_enum: false,
            is_inner: false,
            is_expect: mods.is_expect,
            is_actual: mods.is_actual,
            is_override: false,
            has_explicit_visibility: mods.has_explicit_visibility,
            type_params: Vec::new(),
            params: Vec::new(),
            return_type: None,
            start_line: node.start_position().row as u32 + 1,
            end_line: node.end_position().row as u32 + 1,
            header_start_byte: node.start_byte(),
            decl_end_byte: node.end_byte(),
            stmt_end_byte: node.end_byte(),
            name_start_byte: span_node.start_byte(),
            name_end_byte: span_node.end_byte(),
            identity_stability: IrIdentityStability::DurableCanonical,
            has_parse_error: node.has_error(),
            fingerprint: fp,
        });

        let mut sup_cur = node.walk();
        for child in node.children(&mut sup_cur) {
            if child.kind() == "delegation_specifiers" {
                self.extract_delegation_specifiers(child, &obj_key, None, &ScopeEnv::default());
            }
        }

        if let Some(body) = find_first_kind(node, "class_body") {
            self.extract_class_body(body, &qualified, &obj_key, false, false, is_companion);
        }
    }

    fn extract_class_body(
        &mut self,
        body: Node<'a>,
        container_qual: &str,
        class_key: &str,
        is_interface: bool,
        is_inner: bool,
        is_companion: bool,
    ) {
        let mut cur = body.walk();
        for child in body.children(&mut cur) {
            match child.kind() {
                "function_declaration" => {
                    self.extract_function(
                        child,
                        Some(container_qual),
                        true,
                        is_interface,
                        is_inner,
                        Some((class_key, is_companion)),
                    );
                }
                "property_declaration" => {
                    self.extract_property(child, Some(container_qual), true);
                }
                "secondary_constructor" => {
                    self.extract_secondary_constructor(child, container_qual, class_key);
                }
                "companion_object" => {
                    self.extract_object(child, Some(container_qual), true);
                }
                "object_declaration" => {
                    self.extract_object(child, Some(container_qual), false);
                }
                "class_declaration" => {
                    self.extract_class_or_interface(child, Some(container_qual));
                }
                "enum_entry" => {
                    if let Some(id_node) = find_first_kind(child, "identifier") {
                        let ename = node_text(id_node, self.source_str).trim().to_string();
                        if !ename.is_empty() {
                            let qual = format!("{container_qual}.{ename}");
                            let fp = self.compute_ast_v2(child);
                            self.symbols.push(KotlinSymbol {
        symbol_key: SymbolKey { rel_path: String::new(), container: None, name: String::new(), kind: String::new(), sig_hash: None },
                                key: format!("{}::{qual}#enum_entry", self.rel_path),
                                container: Some(container_qual.to_string()),
                                name: ename,
                                qualified_name: qual,
                                kind: "enum_entry".to_string(),
                                full_sig: None,
                                sig_hash: None,
                                visibility: KotlinVisibility::Public,
                                modality: KotlinModality::Final,
                                is_interface: false,
                                is_object: false,
                                is_companion: false,
                                is_data: false,
                                is_enum: false,
                                is_inner: false,
                                is_expect: false,
                                is_actual: false,
                                is_override: false,
                                has_explicit_visibility: false,
                                type_params: Vec::new(),
                                params: Vec::new(),
                                return_type: None,
                                start_line: child.start_position().row as u32 + 1,
                                end_line: child.end_position().row as u32 + 1,
                                header_start_byte: child.start_byte(),
                                decl_end_byte: child.end_byte(),
                                stmt_end_byte: child.end_byte(),
                                name_start_byte: id_node.start_byte(),
                                name_end_byte: id_node.end_byte(),
                                identity_stability: IrIdentityStability::DurableCanonical,
                                has_parse_error: child.has_error(),
                                fingerprint: fp,
                            });
                        }
                    }
                }
                _ => {
                    if child.is_error() {
                        self.extract_class_body(
                            child,
                            container_qual,
                            class_key,
                            is_interface,
                            is_inner,
                            is_companion,
                        );
                    }
                }
            }
        }
    }

    fn extract_primary_constructor(
        &mut self,
        node: Node<'a>,
        class_qual: &str,
        class_simple: &str,
    ) -> (String, Vec<KotlinParam>) {
        let mods = parse_modifiers(node, self.source_str);
        let params = extract_class_params(node, self.source_str);
        let full_sig = format_full_sig(&[], &params);
        let sig_hash = normalize_kotlin_sig_hash(&full_sig);
        let qual = format!("{class_qual}.{class_simple}");
        let ctor_key = format!("{}::{qual}#constructor#{sig_hash}", self.rel_path);
        let fp = self.compute_ast_v2(node);

        self.symbols.push(KotlinSymbol {
        symbol_key: SymbolKey { rel_path: String::new(), container: None, name: String::new(), kind: String::new(), sig_hash: None },
            key: ctor_key.clone(),
            container: Some(class_qual.to_string()),
            name: class_simple.to_string(),
            qualified_name: qual,
            kind: "constructor".to_string(),
            full_sig: Some(full_sig),
            sig_hash: Some(sig_hash),
            visibility: mods.visibility,
            modality: KotlinModality::Final,
            is_interface: false,
            is_object: false,
            is_companion: false,
            is_data: false,
            is_enum: false,
            is_inner: false,
            is_expect: false,
            is_actual: false,
            is_override: false,
            has_explicit_visibility: mods.has_explicit_visibility,
            type_params: Vec::new(),
            params: params.clone(),
            return_type: Some(class_simple.to_string()),
            start_line: node.start_position().row as u32 + 1,
            end_line: node.end_position().row as u32 + 1,
            header_start_byte: node.start_byte(),
            decl_end_byte: node.end_byte(),
            stmt_end_byte: node.end_byte(),
            name_start_byte: node.start_byte(),
            name_end_byte: node.end_byte(),
            identity_stability: IrIdentityStability::DurableCanonical,
            has_parse_error: node.has_error(),
            fingerprint: fp,
        });

        // Also emit property symbols for `val`/`var` primary constructor parameters
        let mut pcur = node.walk();
        for child in node.children(&mut pcur) {
            if child.kind() == "class_parameters" {
                let mut cp_cur = child.walk();
                for param in child.children(&mut cp_cur) {
                    if param.kind() == "class_parameter"
                        && (has_anon_token(param, "val") || has_anon_token(param, "var"))
                    {
                        if let Some(id_n) = find_first_kind(param, "identifier") {
                            let pname = node_text(id_n, self.source_str).trim().to_string();
                            if !pname.is_empty() {
                                let pqual = format!("{class_qual}.{pname}");
                                let pmods = parse_modifiers(param, self.source_str);
                                let pfp = self.compute_ast_v2(param);
                                self.symbols.push(KotlinSymbol {
        symbol_key: SymbolKey { rel_path: String::new(), container: None, name: String::new(), kind: String::new(), sig_hash: None },
                                    key: format!("{}::{pqual}#property", self.rel_path),
                                    container: Some(class_qual.to_string()),
                                    name: pname,
                                    qualified_name: pqual,
                                    kind: "property".to_string(),
                                    full_sig: None,
                                    sig_hash: None,
                                    visibility: pmods.visibility,
                                    modality: pmods.modality,
                                    is_interface: false,
                                    is_object: false,
                                    is_companion: false,
                                    is_data: false,
                                    is_enum: false,
                                    is_inner: false,
                                    is_expect: false,
                                    is_actual: false,
                                    is_override: pmods.is_override,
                                    has_explicit_visibility: pmods.has_explicit_visibility,
                                    type_params: Vec::new(),
                                    params: Vec::new(),
                                    return_type: None,
                                    start_line: param.start_position().row as u32 + 1,
                                    end_line: param.end_position().row as u32 + 1,
                                    header_start_byte: param.start_byte(),
                                    decl_end_byte: param.end_byte(),
                                    stmt_end_byte: param.end_byte(),
                                    name_start_byte: id_n.start_byte(),
                                    name_end_byte: id_n.end_byte(),
                                    identity_stability: IrIdentityStability::DurableCanonical,
                                    has_parse_error: param.has_error(),
                                    fingerprint: pfp,
                                });
                            }
                        }
                    }
                }
            }
        }
        (ctor_key, params)
    }

    fn extract_secondary_constructor(
        &mut self,
        node: Node<'a>,
        class_qual: &str,
        class_key: &str,
    ) {
        let mods = parse_modifiers(node, self.source_str);
        let class_simple = class_qual.rsplit('.').next().unwrap_or(class_qual);
        let params = find_first_kind(node, "function_value_parameters")
            .map(|p| extract_fn_params(p, self.source_str))
            .unwrap_or_default();
        let full_sig = format_full_sig(&[], &params);
        let sig_hash = normalize_kotlin_sig_hash(&full_sig);
        let qual = format!("{class_qual}.{class_simple}");
        let ctor_key = format!("{}::{qual}#constructor#{sig_hash}", self.rel_path);
        let fp = self.compute_ast_v2(node);

        self.symbols.push(KotlinSymbol {
        symbol_key: SymbolKey { rel_path: String::new(), container: None, name: String::new(), kind: String::new(), sig_hash: None },
            key: ctor_key.clone(),
            container: Some(class_qual.to_string()),
            name: class_simple.to_string(),
            qualified_name: qual,
            kind: "constructor".to_string(),
            full_sig: Some(full_sig),
            sig_hash: Some(sig_hash),
            visibility: mods.visibility,
            modality: KotlinModality::Final,
            is_interface: false,
            is_object: false,
            is_companion: false,
            is_data: false,
            is_enum: false,
            is_inner: false,
            is_expect: false,
            is_actual: false,
            is_override: false,
            has_explicit_visibility: mods.has_explicit_visibility,
            type_params: Vec::new(),
            params: params.clone(),
            return_type: Some(class_simple.to_string()),
            start_line: node.start_position().row as u32 + 1,
            end_line: node.end_position().row as u32 + 1,
            header_start_byte: node.start_byte(),
            decl_end_byte: node.end_byte(),
            stmt_end_byte: node.end_byte(),
            name_start_byte: node.start_byte(),
            name_end_byte: node.end_byte(),
            identity_stability: IrIdentityStability::DurableCanonical,
            has_parse_error: node.has_error(),
            fingerprint: fp,
        });

        if let Some(deleg) = find_first_kind(node, "constructor_delegation_call") {
            let is_this = has_anon_token(deleg, "this");
            let mut env = ScopeEnv::default();
            for p in &params {
                env.vars.insert(
                    p.name.clone(),
                    LocalVarState {
                        base_type: Some(p.base_type.clone()),
                        nullable: p.nullable,
                        smart_cast_eligible: true,
                        shadow_kind: KotlinLocalShadow::Parameter,
                    },
                );
            }
            let args = find_first_kind(deleg, "value_arguments")
                .map(|va| extract_call_args(va, self.source_str, &env))
                .unwrap_or_default();
            self.ctor_delegations.push(KotlinCtorDelegation {
                owner_class_key: class_key.to_string(),
                ctor_key: ctor_key.clone(),
                is_this,
                args,
                line: deleg.start_position().row as u32 + 1,
            });
        }
    }

    fn extract_delegation_specifiers(
        &mut self,
        node: Node<'a>,
        owner_class_key: &str,
        owner_ctor_key: Option<&str>,
        ctor_env: &ScopeEnv,
    ) {
        let mut cur = node.walk();
        for child in node.children(&mut cur) {
            if child.kind() != "delegation_specifier" {
                continue;
            }
            let line = child.start_position().row as u32 + 1;
            let is_delegated_by = find_first_kind(child, "explicit_delegation").is_some()
                || has_anon_token(child, "by");
            if let Some(ci) = find_first_kind(child, "constructor_invocation") {
                if let Some(ut) = find_first_kind(ci, "user_type") {
                    let raw = clean_type_name(node_text(ut, self.source_str));
                    let simple = raw.rsplit('.').next().unwrap_or(&raw).to_string();
                    let args = find_first_kind(ci, "value_arguments")
                        .map(|va| extract_call_args(va, self.source_str, ctor_env))
                        .unwrap_or_default();
                    self.supertypes.push(KotlinSupertypeRef {
                        owner_class_key: owner_class_key.to_string(),
                        owner_ctor_key: owner_ctor_key.map(|s| s.to_string()),
                        raw_type_name: raw,
                        simple_name: simple,
                        is_delegated_by,
                        has_ctor_args: true,
                        ctor_args: args,
                        line,
                    });
                    continue;
                }
            }
            if let Some(ut) = find_first_kind(child, "user_type").or_else(|| {
                find_first_kind(child, "explicit_delegation")
                    .and_then(|ed| find_first_kind(ed, "user_type"))
            }) {
                let raw = clean_type_name(node_text(ut, self.source_str));
                let simple = raw.rsplit('.').next().unwrap_or(&raw).to_string();
                self.supertypes.push(KotlinSupertypeRef {
                    owner_class_key: owner_class_key.to_string(),
                    owner_ctor_key: None,
                    raw_type_name: raw,
                    simple_name: simple,
                    is_delegated_by,
                    has_ctor_args: false,
                    ctor_args: Vec::new(),
                    line,
                });
            }
        }
    }

    fn extract_property(&mut self, node: Node<'a>, container: Option<&str>, is_member: bool) {
        let mods = parse_modifiers(node, self.source_str);
        if mods.is_expect || mods.is_actual {
            self.has_kmp_expect_actual = true;
        }
        let var_decl = find_first_kind(node, "variable_declaration");
        let name_node = var_decl
            .and_then(|v| find_first_kind(v, "identifier"))
            .or_else(|| find_first_kind(node, "identifier"));
        let Some(name_node) = name_node else { return };
        let name = node_text(name_node, self.source_str).trim().to_string();
        if name.is_empty() {
            return;
        }
        let qual = match container {
            Some(c) => format!("{c}.{name}"),
            None => name.clone(),
        };
        let key = format!("{}::{qual}#property", self.rel_path);
        let fp = self.compute_ast_v2(node);
        let _ = is_member;
        self.symbols.push(KotlinSymbol {
        symbol_key: SymbolKey { rel_path: String::new(), container: None, name: String::new(), kind: String::new(), sig_hash: None },
            key,
            container: container.map(|s| s.to_string()),
            name,
            qualified_name: qual,
            kind: "property".to_string(),
            full_sig: None,
            sig_hash: None,
            visibility: mods.visibility,
            modality: mods.modality,
            is_interface: false,
            is_object: false,
            is_companion: false,
            is_data: false,
            is_enum: false,
            is_inner: false,
            is_expect: mods.is_expect,
            is_actual: mods.is_actual,
            is_override: mods.is_override,
            has_explicit_visibility: mods.has_explicit_visibility,
            type_params: Vec::new(),
            params: Vec::new(),
            return_type: None,
            start_line: node.start_position().row as u32 + 1,
            end_line: node.end_position().row as u32 + 1,
            header_start_byte: node.start_byte(),
            decl_end_byte: node.end_byte(),
            stmt_end_byte: node.end_byte(),
            name_start_byte: name_node.start_byte(),
            name_end_byte: name_node.end_byte(),
            identity_stability: IrIdentityStability::DurableCanonical,
            has_parse_error: node.has_error(),
            fingerprint: fp,
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn extract_function(
        &mut self,
        node: Node<'a>,
        container: Option<&str>,
        is_member: bool,
        enclosing_is_interface: bool,
        enclosing_is_inner: bool,
        enclosing_class: Option<(&str, bool)>,
    ) {
        let mods = parse_modifiers(node, self.source_str);
        if mods.is_expect || mods.is_actual {
            self.has_kmp_expect_actual = true;
        }
        let name_node = node
            .child_by_field_name("name")
            .or_else(|| find_first_kind(node, "identifier"));
        let Some(name_node) = name_node else { return };
        let name = node_text(name_node, self.source_str).trim().to_string();
        if name.is_empty() {
            return;
        }
        let Some(params_node) = find_first_kind(node, "function_value_parameters") else {
            return;
        };
        let mut sig_cur = node.walk();
        let has_sig_error = node.children(&mut sig_cur).any(|ch| {
            ch.kind() != "function_body" && (ch.is_error() || ch.is_missing() || ch.has_error())
        });
        if has_sig_error {
            return;
        }
        let qual = match container {
            Some(c) => format!("{c}.{name}"),
            None => name.clone(),
        };
        let type_params = extract_type_params(node, self.source_str);
        let params = extract_fn_params(params_node, self.source_str);
        let full_sig = format_full_sig(&type_params, &params);
        let sig_hash = normalize_kotlin_sig_hash(&full_sig);
        let kind = if is_member { "method" } else { "function" };
        let fn_key = format!("{}::{qual}#{kind}#{sig_hash}", self.rel_path);
        let fp = self.compute_ast_v2(node);

        let return_type = find_return_type_after_params(node, self.source_str);

        self.symbols.push(KotlinSymbol {
        symbol_key: SymbolKey { rel_path: String::new(), container: None, name: String::new(), kind: String::new(), sig_hash: None },
            key: fn_key.clone(),
            container: container.map(|s| s.to_string()),
            name,
            qualified_name: qual,
            kind: kind.to_string(),
            full_sig: Some(full_sig),
            sig_hash: Some(sig_hash),
            visibility: mods.visibility,
            modality: if enclosing_is_interface || mods.is_override {
                if mods.modality == KotlinModality::Abstract {
                    KotlinModality::Abstract
                } else {
                    KotlinModality::Open
                }
            } else {
                mods.modality
            },
            is_interface: false,
            is_object: false,
            is_companion: false,
            is_data: false,
            is_enum: false,
            is_inner: false,
            is_expect: mods.is_expect,
            is_actual: mods.is_actual,
            is_override: mods.is_override,
            has_explicit_visibility: mods.has_explicit_visibility,
            type_params,
            params: params.clone(),
            return_type,
            start_line: node.start_position().row as u32 + 1,
            end_line: node.end_position().row as u32 + 1,
            header_start_byte: node.start_byte(),
            decl_end_byte: node.end_byte(),
            stmt_end_byte: node.end_byte(),
            name_start_byte: name_node.start_byte(),
            name_end_byte: name_node.end_byte(),
            identity_stability: IrIdentityStability::DurableCanonical,
            has_parse_error: node.has_error(),
            fingerprint: fp,
        });

        let mut env = ScopeEnv::default();
        for p in &params {
            env.vars.insert(
                p.name.clone(),
                LocalVarState {
                    base_type: Some(p.base_type.clone()),
                    nullable: p.nullable,
                    smart_cast_eligible: true,
                    shadow_kind: KotlinLocalShadow::Parameter,
                },
            );
        }

        if let Some(body) = find_first_kind(node, "function_body") {
            let mut bcur = body.walk();
            for child in body.children(&mut bcur) {
                if matches!(child.kind(), "block" | "statements") {
                    self.walk_block(
                        child,
                        &fn_key,
                        enclosing_class.map(|x| x.0),
                        enclosing_class.is_some_and(|x| x.1),
                        enclosing_is_interface,
                        enclosing_is_inner,
                        &mut env,
                        true,
                    );
                } else {
                    self.walk_expr(
                        child,
                        &fn_key,
                        enclosing_class.map(|x| x.0),
                        enclosing_class.is_some_and(|x| x.1),
                        enclosing_is_interface,
                        enclosing_is_inner,
                        &env,
                        true,
                    );
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_block(
        &mut self,
        block: Node<'a>,
        enclosing_symbol: &str,
        enclosing_class_key: Option<&str>,
        enclosing_is_companion: bool,
        enclosing_is_interface: bool,
        enclosing_is_inner: bool,
        env: &mut ScopeEnv,
        is_root_block: bool,
    ) {
        let mut cur = block.walk();
        for stmt in block.children(&mut cur) {
            if !stmt.is_named() {
                continue;
            }
            match stmt.kind() {
                "function_declaration" => {
                    if let Some(id_n) = stmt
                        .child_by_field_name("name")
                        .or_else(|| find_first_kind(stmt, "identifier"))
                    {
                        let lname = node_text(id_n, self.source_str).trim().to_string();
                        if !lname.is_empty() {
                            env.local_funs.insert(lname);
                        }
                    }
                    env.has_branch_or_complex_stmt = true;
                }
                "property_declaration" => {
                    let is_val = has_anon_token(stmt, "val");
                    let var_decl = find_first_kind(stmt, "variable_declaration");
                    let vname = var_decl
                        .and_then(|v| find_first_kind(v, "identifier"))
                        .map(|n| node_text(n, self.source_str).trim().to_string());
                    let explicit_type = var_decl.and_then(|v| {
                        find_first_kind(v, "user_type")
                            .or_else(|| find_first_kind(v, "nullable_type"))
                            .map(|t| parse_type_ref(node_text(t, self.source_str)))
                    });
                    // Check initializer
                    let init_node = find_property_initializer(stmt);
                    let init_is_pure_lit = init_node.is_some_and(is_pure_primitive_literal);
                    if !is_val || !init_is_pure_lit {
                        env.has_branch_or_complex_stmt = true;
                    }
                    if let Some(vn) = vname {
                        let (base_t, nullable, sc_elig) = if let Some((bt, nul)) = explicit_type {
                            let clean_init = is_val
                                && init_node.is_some_and(|n| {
                                    is_clean_non_null_init(n, self.source_str)
                                });
                            (Some(bt), nul, clean_init && !nul)
                        } else {
                            let inferred = init_node.and_then(|n| {
                                if is_pure_int_literal(n) {
                                    Some(("Int".to_string(), false))
                                } else {
                                    None
                                }
                            });
                            match inferred {
                                Some((bt, nul)) => (Some(bt), nul, is_val),
                                None => (None, false, false),
                            }
                        };
                        env.vars.insert(
                            vn,
                            LocalVarState {
                                base_type: base_t,
                                nullable,
                                smart_cast_eligible: sc_elig,
                                shadow_kind: KotlinLocalShadow::LocalProperty,
                            },
                        );
                    }
                    if let Some(init_n) = init_node {
                        self.walk_expr(
                            init_n,
                            enclosing_symbol,
                            enclosing_class_key,
                            enclosing_is_companion,
                            enclosing_is_interface,
                            enclosing_is_inner,
                            env,
                            is_root_block && !env.has_branch_or_complex_stmt,
                        );
                    }
                }
                "if_expression" | "when_expression" | "for_statement" | "while_statement"
                | "do_while_statement" | "try_expression" => {
                    env.has_branch_or_complex_stmt = true;
                    self.walk_expr(
                        stmt,
                        enclosing_symbol,
                        enclosing_class_key,
                        enclosing_is_companion,
                        enclosing_is_interface,
                        enclosing_is_inner,
                        env,
                        false,
                    );
                }
                _ => {
                    let is_pure_call = stmt.kind() == "call_expression"
                        && is_clean_call_expr(stmt, self.source_str);
                    let sc_ok = is_root_block && !env.has_branch_or_complex_stmt && is_pure_call;
                    self.walk_expr(
                        stmt,
                        enclosing_symbol,
                        enclosing_class_key,
                        enclosing_is_companion,
                        enclosing_is_interface,
                        enclosing_is_inner,
                        env,
                        sc_ok,
                    );
                    // P3: any statement other than a pure primitive-literal val invalidates smart-cast eligibility for subsequent statements
                    env.has_branch_or_complex_stmt = true;
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_expr(
        &mut self,
        node: Node<'a>,
        enclosing_symbol: &str,
        enclosing_class_key: Option<&str>,
        enclosing_is_companion: bool,
        enclosing_is_interface: bool,
        enclosing_is_inner: bool,
        env: &ScopeEnv,
        p1_p4_eligible: bool,
    ) {
        match node.kind() {
            "lambda_literal" => {
                let mut sub_env = env.clone();
                sub_env.has_branch_or_complex_stmt = true;
                if let Some(lp) = find_first_kind(node, "lambda_parameters") {
                    let mut lcur = lp.walk();
                    for ch in lp.children(&mut lcur) {
                        if let Some(id_n) = find_first_kind(ch, "identifier").or_else(|| {
                            if ch.kind() == "identifier" {
                                Some(ch)
                            } else {
                                None
                            }
                        }) {
                            let pname = node_text(id_n, self.source_str).trim().to_string();
                            if !pname.is_empty() {
                                sub_env.vars.insert(
                                    pname,
                                    LocalVarState {
                                        base_type: None,
                                        nullable: false,
                                        smart_cast_eligible: false,
                                        shadow_kind: KotlinLocalShadow::LambdaParameter,
                                    },
                                );
                            }
                        }
                    }
                }
                if let Some(st) = find_first_kind(node, "statements") {
                    self.walk_block(
                        st,
                        enclosing_symbol,
                        enclosing_class_key,
                        enclosing_is_companion,
                        enclosing_is_interface,
                        enclosing_is_inner,
                        &mut sub_env,
                        false,
                    );
                } else {
                    let mut ccur = node.walk();
                    for ch in node.children(&mut ccur) {
                        if ch.is_named() && ch.kind() != "lambda_parameters" {
                            self.walk_expr(
                                ch,
                                enclosing_symbol,
                                enclosing_class_key,
                                enclosing_is_companion,
                                enclosing_is_interface,
                                enclosing_is_inner,
                                &sub_env,
                                false,
                            );
                        }
                    }
                }
                return;
            }
            "block" => {
                let mut sub_env = env.clone();
                sub_env.has_branch_or_complex_stmt = true;
                self.walk_block(
                    node,
                    enclosing_symbol,
                    enclosing_class_key,
                    enclosing_is_companion,
                    enclosing_is_interface,
                    enclosing_is_inner,
                    &mut sub_env,
                    false,
                );
                return;
            }
            "call_expression" => {
                self.record_call_expression(
                    node,
                    enclosing_symbol,
                    enclosing_class_key,
                    enclosing_is_companion,
                    enclosing_is_interface,
                    enclosing_is_inner,
                    env,
                    p1_p4_eligible,
                );
                // Also inspect nested calls inside value_arguments
                if let Some(va) = find_first_kind(node, "value_arguments") {
                    self.walk_expr(
                        va,
                        enclosing_symbol,
                        enclosing_class_key,
                        enclosing_is_companion,
                        enclosing_is_interface,
                        enclosing_is_inner,
                        env,
                        false,
                    );
                }
                return;
            }
            _ => {}
        }

        let mut cur = node.walk();
        for ch in node.children(&mut cur) {
            self.walk_expr(
                ch,
                enclosing_symbol,
                enclosing_class_key,
                enclosing_is_companion,
                enclosing_is_interface,
                enclosing_is_inner,
                env,
                p1_p4_eligible,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_call_expression(
        &mut self,
        node: Node<'a>,
        enclosing_symbol: &str,
        enclosing_class_key: Option<&str>,
        enclosing_is_companion: bool,
        enclosing_is_interface: bool,
        enclosing_is_inner: bool,
        env: &ScopeEnv,
        p1_p4_eligible: bool,
    ) {
        let line = node.start_position().row as u32 + 1;
        let has_type_args = find_first_kind(node, "type_arguments").is_some();
        let mut args = find_first_kind(node, "value_arguments")
            .map(|va| extract_call_args(va, self.source_str, env))
            .unwrap_or_default();
        if !p1_p4_eligible {
            for a in &mut args {
                if let KotlinArgKind::TypedVar { .. } = a.kind {
                    a.smart_cast_failed = true;
                }
            }
        }

        let Some(callee_node) = node.named_child(0) else {
            return;
        };
        let form = match callee_node.kind() {
            "identifier" => {
                let cname = node_text(callee_node, self.source_str).trim().to_string();
                let local_shadow = if env.local_funs.contains(&cname) {
                    Some(KotlinLocalShadow::LocalFunction)
                } else {
                    env.vars.get(&cname).map(|v| v.shadow_kind.clone())
                };
                self.call_sites.push(KotlinCallSite {
                    enclosing_symbol: enclosing_symbol.to_string(),
                    enclosing_class_key: enclosing_class_key.map(|s| s.to_string()),
                    enclosing_is_companion,
                    enclosing_is_interface,
                    enclosing_is_inner,
                    form: KotlinCallForm::Direct {
                        callee_name: cname,
                        has_type_args,
                    },
                    args,
                    local_shadow,
                    receiver_shadow: None,
                    line,
                });
                return;
            }
            "navigation_expression" => {
                let mut nav_cur = callee_node.walk();
                let named_parts: Vec<Node<'a>> = callee_node
                    .named_children(&mut nav_cur)
                    .collect();
                if named_parts.len() < 2 {
                    KotlinCallForm::Dynamic {
                        raw_target: node_text(callee_node, self.source_str).trim().to_string(),
                        is_receiver_dynamic: true,
                    }
                } else {
                    let recv = named_parts[0];
                    let member = named_parts[named_parts.len() - 1];
                    let callee_name = node_text(member, self.source_str).trim().to_string();
                    let full_txt = node_text(callee_node, self.source_str).trim().to_string();
                    let is_safe_call = full_txt.contains("?.");
                    let receiver_expr = node_text(recv, self.source_str).trim().to_string();
                    let receiver_is_this = recv.kind() == "this_expression";
                    let receiver_is_super = recv.kind() == "super_expression";
                    let super_qualifier = if receiver_is_super && receiver_expr.contains('<') {
                        Some(receiver_expr.clone())
                    } else {
                        None
                    };
                    let receiver_binding = if recv.kind() == "identifier" {
                        env.vars.get(&receiver_expr).and_then(|v| {
                            v.base_type.as_ref().map(|bt| KotlinReceiverBinding {
                                var_name: receiver_expr.clone(),
                                base_type: bt.clone(),
                                nullable: v.nullable,
                                smart_cast_eligible: v.smart_cast_eligible && p1_p4_eligible,
                            })
                        })
                    } else {
                        None
                    };
                    let receiver_shadow = if recv.kind() == "identifier" {
                        env.vars.get(&receiver_expr).map(|v| v.shadow_kind.clone())
                    } else {
                        None
                    };
                    self.call_sites.push(KotlinCallSite {
                        enclosing_symbol: enclosing_symbol.to_string(),
                        enclosing_class_key: enclosing_class_key.map(|s| s.to_string()),
                        enclosing_is_companion,
                        enclosing_is_interface,
                        enclosing_is_inner,
                        form: KotlinCallForm::Qualified {
                            receiver_expr,
                            callee_name,
                            is_safe_call,
                            receiver_is_this,
                            receiver_is_super,
                            super_qualifier,
                            receiver_binding,
                        },
                        args,
                        local_shadow: None,
                        receiver_shadow,
                        line,
                    });
                    return;
                }
            }
            _ => KotlinCallForm::Dynamic {
                raw_target: node_text(callee_node, self.source_str).trim().to_string(),
                is_receiver_dynamic: false,
            },
        };

        self.call_sites.push(KotlinCallSite {
            enclosing_symbol: enclosing_symbol.to_string(),
            enclosing_class_key: enclosing_class_key.map(|s| s.to_string()),
            enclosing_is_companion,
            enclosing_is_interface,
            enclosing_is_inner,
            form,
            args,
            local_shadow: None,
            receiver_shadow: None,
            line,
        });
    }
}

fn count_errors(node: Node<'_>) -> u32 {
    let mut cnt = 0u32;
    if node.is_error() || node.is_missing() {
        cnt += 1;
    }
    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        cnt += count_errors(ch);
    }
    cnt
}

fn node_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    source.get(node.start_byte()..node.end_byte()).unwrap_or("")
}

fn find_first_kind<'a>(node: Node<'a>, kind: &str) -> Option<Node<'a>> {
    let mut cur = node.walk();
    let res = node.children(&mut cur).find(|ch| ch.kind() == kind);
    res
}

fn has_anon_token(node: Node<'_>, tok: &str) -> bool {
    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        if !ch.is_named() && ch.kind() == tok {
            return true;
        }
    }
    false
}

struct ModifiersInfo {
    visibility: KotlinVisibility,
    has_explicit_visibility: bool,
    modality: KotlinModality,
    is_data: bool,
    is_enum: bool,
    is_inner: bool,
    is_expect: bool,
    is_actual: bool,
    is_override: bool,
}

fn parse_modifiers(node: Node<'_>, source: &str) -> ModifiersInfo {
    let mut info = ModifiersInfo {
        visibility: KotlinVisibility::Public,
        has_explicit_visibility: false,
        modality: KotlinModality::Final,
        is_data: false,
        is_enum: false,
        is_inner: false,
        is_expect: false,
        is_actual: false,
        is_override: false,
    };
    let Some(mods_node) = find_first_kind(node, "modifiers") else {
        return info;
    };
    let txt = node_text(mods_node, source);
    for tok in txt.split_whitespace() {
        match tok {
            "public" => {
                info.visibility = KotlinVisibility::Public;
                info.has_explicit_visibility = true;
            }
            "internal" => {
                info.visibility = KotlinVisibility::Internal;
                info.has_explicit_visibility = true;
            }
            "protected" => {
                info.visibility = KotlinVisibility::Protected;
                info.has_explicit_visibility = true;
            }
            "private" => {
                info.visibility = KotlinVisibility::Private;
                info.has_explicit_visibility = true;
            }
            "open" => info.modality = KotlinModality::Open,
            "abstract" => info.modality = KotlinModality::Abstract,
            "sealed" => info.modality = KotlinModality::Sealed,
            "final" => info.modality = KotlinModality::Final,
            "data" => info.is_data = true,
            "enum" => info.is_enum = true,
            "inner" => info.is_inner = true,
            "expect" => info.is_expect = true,
            "actual" => info.is_actual = true,
            "override" => info.is_override = true,
            _ => {}
        }
    }
    info
}

fn parse_import_node(node: Node<'_>, source: &str) -> Option<KotlinImport> {
    let line = node.start_position().row as u32 + 1;
    let qid = find_first_kind(node, "qualified_identifier")?;
    let fq = node_text(qid, source).trim().to_string();
    if fq.is_empty() {
        return None;
    }
    if has_anon_token(node, "*") {
        return Some(KotlinImport {
            kind: KotlinImportKind::Wildcard { package_prefix: fq },
            line,
        });
    }
    let alias = if has_anon_token(node, "as") {
        let mut cur = node.walk();
        let mut last_id = None;
        for ch in node.children(&mut cur) {
            if ch.kind() == "identifier" {
                last_id = Some(node_text(ch, source).trim().to_string());
            }
        }
        last_id
    } else {
        None
    };
    Some(KotlinImport {
        kind: KotlinImportKind::Explicit { fq_path: fq, alias },
        line,
    })
}

fn extract_type_params(node: Node<'_>, source: &str) -> Vec<String> {
    let Some(tp_list) = find_first_kind(node, "type_parameters") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cur = tp_list.walk();
    for ch in tp_list.children(&mut cur) {
        if ch.kind() == "type_parameter" {
            if let Some(id_n) = find_first_kind(ch, "identifier") {
                out.push(node_text(id_n, source).trim().to_string());
            }
        }
    }
    out
}

fn clean_type_name(raw: &str) -> String {
    let trimmed: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if let Some(idx) = trimmed.find('<') {
        if trimmed.ends_with('?') {
            format!("{}?", &trimmed[..idx])
        } else {
            trimmed[..idx].to_string()
        }
    } else {
        trimmed
    }
}

fn parse_type_ref(raw: &str) -> (String, bool) {
    let cleaned = clean_type_name(raw);
    if let Some(base) = cleaned.strip_suffix('?') {
        (base.to_string(), true)
    } else {
        (cleaned, false)
    }
}

fn has_vararg_modifier(node: Node<'_>, prev_sibling: Option<Node<'_>>, source: &str) -> bool {
    let check_modifiers = |m: Node<'_>| -> bool {
        if m.kind() != "parameter_modifiers" {
            return false;
        }
        let mut mc = m.walk();
        for ch in m.children(&mut mc) {
            if ch.kind() == "parameter_modifier" {
                let mut mc2 = ch.walk();
                if ch.children(&mut mc2).any(|t| !t.is_named() && t.kind() == "vararg") {
                    return true;
                }
                if node_text(ch, source).trim() == "vararg" {
                    return true;
                }
            } else if !ch.is_named() && ch.kind() == "vararg" {
                return true;
            }
        }
        false
    };
    if has_anon_token(node, "vararg") {
        return true;
    }
    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        if check_modifiers(ch) {
            return true;
        }
    }
    if let Some(prev) = prev_sibling {
        if check_modifiers(prev) {
            return true;
        }
    }
    false
}

fn extract_fn_params(params_node: Node<'_>, source: &str) -> Vec<KotlinParam> {
    let mut out = Vec::new();
    let mut cur = params_node.walk();
    let children: Vec<Node<'_>> = params_node.children(&mut cur).collect();
    for (idx, &ch) in children.iter().enumerate() {
        if ch.kind() == "parameter" {
            let mut pname = String::new();
            let mut ptype = String::new();
            let mut pcur = ch.walk();
            for pch in ch.children(&mut pcur) {
                match pch.kind() {
                    "identifier" if pname.is_empty() => {
                        pname = node_text(pch, source).trim().to_string();
                    }
                    "user_type" | "nullable_type" | "function_type" => {
                        ptype = clean_type_name(node_text(pch, source));
                    }
                    _ => {
                }
                }
            }
            let next_is_eq = children
                .get(idx + 1)
                .is_some_and(|n| !n.is_named() && n.kind() == "=");
            let has_default = has_anon_token(ch, "=") || next_is_eq;
            let prev = idx.checked_sub(1).and_then(|pi| children.get(pi).copied());
            let is_vararg = has_vararg_modifier(ch, prev, source);
            let (base_type, nullable) = parse_type_ref(&ptype);
            out.push(KotlinParam {
                name: pname,
                type_raw: ptype,
                base_type,
                nullable,
                has_default,
                is_vararg,
                is_val_or_var: false,
            });
        }
    }
    out
}

fn extract_class_params(primary_ctor: Node<'_>, source: &str) -> Vec<KotlinParam> {
    let Some(cp) = find_first_kind(primary_ctor, "class_parameters") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cur = cp.walk();
    let children: Vec<Node<'_>> = cp.children(&mut cur).collect();
    for (idx, &ch) in children.iter().enumerate() {
        if ch.kind() == "class_parameter" {
            let mut pname = String::new();
            let mut ptype = String::new();
            let mut pcur = ch.walk();
            for pch in ch.children(&mut pcur) {
                match pch.kind() {
                    "identifier" if pname.is_empty() => {
                        pname = node_text(pch, source).trim().to_string();
                    }
                    "user_type" | "nullable_type" | "function_type" => {
                        ptype = clean_type_name(node_text(pch, source));
                    }
                    _ => {
                }
                }
            }
            let has_default = has_anon_token(ch, "=");
            let is_val_or_var = has_anon_token(ch, "val") || has_anon_token(ch, "var");
            let prev = idx.checked_sub(1).and_then(|pi| children.get(pi).copied());
            let is_vararg = has_vararg_modifier(ch, prev, source);
            let (base_type, nullable) = parse_type_ref(&ptype);
            out.push(KotlinParam {
                name: pname,
                type_raw: ptype,
                base_type,
                nullable,
                has_default,
                is_vararg,
                is_val_or_var,
            });
        }
    }
    out
}

fn format_full_sig(type_params: &[String], params: &[KotlinParam]) -> String {
    let p_str = params
        .iter()
        .map(|p| {
            if p.is_vararg {
                format!("vararg {}", p.type_raw)
            } else {
                p.type_raw.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(",");
    if type_params.is_empty() {
        format!("params:({p_str})")
    } else {
        format!("tparams:{}|params:({p_str})", type_params.len())
    }
}

fn find_return_type_after_params(fn_node: Node<'_>, source: &str) -> Option<String> {
    let mut seen_colon = false;
    let mut seen_params = false;
    let mut cur = fn_node.walk();
    for ch in fn_node.children(&mut cur) {
        if ch.kind() == "function_value_parameters" {
            seen_params = true;
        } else if seen_params && !ch.is_named() && ch.kind() == ":" {
            seen_colon = true;
        } else if seen_colon && matches!(ch.kind(), "user_type" | "nullable_type") {
            return Some(clean_type_name(node_text(ch, source)));
        } else if ch.kind() == "function_body" {
            break;
        }
    }
    None
}

fn find_property_initializer(prop: Node<'_>) -> Option<Node<'_>> {
    let mut seen_eq = false;
    let mut cur = prop.walk();
    for ch in prop.children(&mut cur) {
        if !ch.is_named() && ch.kind() == "=" {
            seen_eq = true;
        } else if seen_eq && ch.is_named() {
            return Some(ch);
        }
    }
    None
}

fn is_pure_int_literal(node: Node<'_>) -> bool {
    match node.kind() {
        "number_literal" | "integer_literal" => true,
        "prefix_expression" | "unary_expression" => node
            .named_child(0)
            .is_some_and(|c| matches!(c.kind(), "number_literal" | "integer_literal")),
        _ => false,
    }
}

fn is_pure_primitive_literal(node: Node<'_>) -> bool {
    is_pure_int_literal(node)
        || matches!(
            node.kind(),
            "long_literal" | "boolean_literal" | "character_literal" | "real_literal"
        )
}

fn is_clean_non_null_init(node: Node<'_>, source: &str) -> bool {
    if is_pure_primitive_literal(node) || node.kind() == "string_literal" {
        return true;
    }
    let txt = node_text(node, source);
    if txt.contains("as") || txt.contains("!!") || txt.contains("?:") {
        return false;
    }
    matches!(node.kind(), "identifier" | "call_expression")
}

fn is_clean_call_expr(node: Node<'_>, source: &str) -> bool {
    let txt = node_text(node, source);
    if txt.contains("&&")
        || txt.contains("||")
        || txt.contains("!!")
        || txt.contains("?:")
        || txt.contains(" as ")
        || txt.contains(" as?")
        || txt.contains(" is ")
    {
        return false;
    }
    if let Some(va) = find_first_kind(node, "value_arguments") {
        let mut cur = va.walk();
        for ch in va.children(&mut cur) {
            if ch.kind() == "value_argument" {
                let mut acur = ch.walk();
                for ach in ch.children(&mut acur) {
                    if matches!(ach.kind(), "call_expression" | "lambda_literal" | "if_expression" | "when_expression") {
                        return false;
                    }
                }
            }
        }
    }
    true
}

fn extract_call_args(va: Node<'_>, source: &str, env: &ScopeEnv) -> Vec<KotlinCallArg> {
    let mut out = Vec::new();
    let mut cur = va.walk();
    for ch in va.children(&mut cur) {
        if ch.kind() != "value_argument" {
            continue;
        }
        let raw_arg = node_text(ch, source).trim();
        let is_named = has_anon_token(ch, "=") && find_first_kind(ch, "identifier").is_some();
        if is_named {
            out.push(KotlinCallArg {
                kind: KotlinArgKind::NamedArg,
                is_named: true,
                smart_cast_failed: false,
            });
            continue;
        }
        let expr = ch.named_child(0);
        let kind = match expr {
            Some(e) => classify_arg_expr(e, raw_arg, source, env),
            None => KotlinArgKind::ComplexExpr,
        };
        out.push(KotlinCallArg {
            kind,
            is_named: false,
            smart_cast_failed: false,
        });
    }
    out
}

fn classify_arg_expr(expr: Node<'_>, raw: &str, source: &str, env: &ScopeEnv) -> KotlinArgKind {
    match expr.kind() {
        "number_literal" | "integer_literal" => {
            let txt = node_text(expr, source).trim();
            if txt.ends_with('u') || txt.ends_with('U') {
                KotlinArgKind::UnsignedLiteral
            } else if txt.ends_with('L') || txt.ends_with('l') {
                KotlinArgKind::LongLiteral
            } else if let Ok(v) = txt.replace('_', "").parse::<i128>() {
                KotlinArgKind::IntLiteral(v)
            } else {
                KotlinArgKind::ComplexExpr
            }
        }
        "long_literal" => KotlinArgKind::LongLiteral,
        "unsigned_literal" => KotlinArgKind::UnsignedLiteral,
        "prefix_expression" | "unary_expression" => {
            let txt = node_text(expr, source).trim();
            if txt.starts_with('-') {
                let inner = expr.named_child(0);
                if let Some(in_n) = inner {
                    if in_n.kind() == "parenthesized_expression" {
                        return KotlinArgKind::ParenthesizedLiteral;
                    }
                    if matches!(in_n.kind(), "number_literal" | "integer_literal") {
                        let itxt = node_text(in_n, source).trim();
                        if itxt.ends_with('L') {
                            return KotlinArgKind::LongLiteral;
                        }
                        if let Ok(v) = format!("-{}", itxt.replace('_', "")).parse::<i128>() {
                            return KotlinArgKind::IntLiteral(v);
                        }
                    }
                }
            }
            KotlinArgKind::ComplexExpr
        }
        "parenthesized_expression" => KotlinArgKind::ParenthesizedLiteral,
        "string_literal" => KotlinArgKind::StringLiteral,
        "null_literal" => KotlinArgKind::NullLiteral,
        "boolean_literal" => KotlinArgKind::BooleanLiteral,
        "character_literal" => KotlinArgKind::CharLiteral,
        "real_literal" => KotlinArgKind::FloatLiteral,
        "identifier" => {
            let name = node_text(expr, source).trim();
            if name == "null" {
                return KotlinArgKind::NullLiteral;
            }
            if let Some(st) = env.vars.get(name) {
                if let Some(ref bt) = st.base_type {
                    return KotlinArgKind::TypedVar {
                        base_type: bt.clone(),
                        nullable: st.nullable,
                    };
                }
            }
            let _ = raw;
            KotlinArgKind::ComplexExpr
        }
        _ => KotlinArgKind::ComplexExpr,
    }
}
