//! Single-parse Tree-sitter Kotlin extractor (`tree-sitter-kotlin-ng = "=1.1.0"`, ABI 14).
//! Extracts physical symbols, M-CONV source-root classification, visibility/modality,
//! supertypes, imports, constructor delegation, call sites, lexical scopes, and smart-cast P1-P4 state.

use crate::partition_driver::{count_extraction_rows, count_extraction_sites, reserve_extraction_rows, RustBatchScratch};
use crate::resource::{AdmissionGuard, BudgetedVec, CapacityClass, ResourceBudgetError, ResourceGovernor};
use crate::{ast_v2::{compute_kotlin_ast_v2_reusing, BOUNDED_HASH_BUF_CAP}, ir::IrIdentityStability, scanner::is_kotlin_source_admitted};
use priornoesis_symbol::{Fingerprint, SymbolKey};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::Arc;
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
        base_type: Arc<str>,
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
    pub var_name: Arc<str>,
    pub base_type: Arc<str>,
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
    pub enclosing_symbol: Arc<str>,
    pub enclosing_class_key: Option<Arc<str>>,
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
    base_type: Option<Arc<str>>,
    nullable: bool,
    smart_cast_eligible: bool,
    shadow_kind: KotlinLocalShadow,
}

struct ScopeBinding {
    name: Arc<str>,
    variable: Option<LocalVarState>,
    _admission: AdmissionGuard,
}

enum ScopeTable {
    Ordinary(BTreeMap<Arc<str>, Option<LocalVarState>>),
    Governed(BudgetedVec<ScopeBinding>),
}

impl ScopeTable {
    fn new(governor: Option<&ResourceGovernor>, resource: &'static str) -> Result<Self, ResourceBudgetError> {
        match governor {
            Some(governor) => Ok(Self::Governed(governor.budgeted_vec(CapacityClass::TransientWorking, "compact-builder", resource)?)),
            None => Ok(Self::Ordinary(BTreeMap::new())),
        }
    }

    fn get(&self, name: &str) -> Option<&Option<LocalVarState>> {
        self.get_entry(name).map(|(_, value)| value)
    }

    fn get_entry(&self, name: &str) -> Option<(&Arc<str>, &Option<LocalVarState>)> {
        match self {
            Self::Ordinary(rows) => rows.get_key_value(name),
            Self::Governed(rows) => rows.as_slice()
                .binary_search_by(|row| row.name.as_ref().cmp(name)).ok()
                .map(|index| {
                    let row = &rows.as_slice()[index];
                    (&row.name, &row.variable)
                }),
        }
    }

    fn insert(
        &mut self, name: &str, base_type: Option<&str>, variable: Option<LocalVarState>,
        governor: Option<&ResourceGovernor>,
    ) -> Result<(), ResourceBudgetError> {
        match self {
            Self::Ordinary(rows) => {
                let value = variable.map(|mut value| {
                    value.base_type = base_type.map(|base| {
                        let s: String = base.chars().filter(|ch| !ch.is_whitespace()).collect();
                        Arc::from(s)
                    });
                    value
                });
                rows.insert(Arc::from(name), value);
            }
            Self::Governed(rows) => {
                const RESOURCE: &str = "kotlin-lexical-binding-text";
                let governor = governor.expect("governed scope has a budget");
                let base_bytes = base_type.map_or(0, |base| base.chars()
                    .filter(|ch| !ch.is_whitespace()).map(char::len_utf8).sum());
                let bytes = crate::partition_driver::add_work(name.len(), base_bytes, RESOURCE)?;
                let admission = crate::partition_driver::admit_working_set(
                    &mut governor.clone(), RESOURCE, &[(1, bytes)],
                )?;
                let mut key = crate::resource::allocate_admitted_vec(name.len(), "compact-builder", RESOURCE)?;
                key.extend_from_slice(name.as_bytes());
                let mut variable = variable;
                if let (Some(base), Some(value)) = (base_type, variable.as_mut()) {
                    let mut text = crate::resource::allocate_admitted_vec(base_bytes, "compact-builder", RESOURCE)?;
                    for character in base.chars().filter(|ch| !ch.is_whitespace()) {
                        text.extend_from_slice(character.encode_utf8(&mut [0; 4]).as_bytes());
                    }
                    value.base_type = Some(Arc::from(String::from_utf8(text).expect("copied UTF-8 Kotlin type")));
                }
                let row = ScopeBinding {
                    name: Arc::from(String::from_utf8(key).expect("copied UTF-8 Kotlin binding")),
                    variable,
                    _admission: admission,
                };
                match rows.as_slice().binary_search_by(|old| old.name.as_ref().cmp(name)) {
                    Ok(index) => rows.as_mut_slice()[index] = row,
                    Err(index) => rows.try_insert(index, row)?,
                }
            }
        }
        Ok(())
    }
}

struct ScopeEnv<'a> {
    parent: Option<&'a ScopeEnv<'a>>,
    governor: Option<ResourceGovernor>,
    vars: ScopeTable,
    local_funs: ScopeTable,
    has_branch_or_complex_stmt: bool,
}

impl ScopeEnv<'_> {
    fn new(governor: Option<&ResourceGovernor>) -> Result<Self, ResourceBudgetError> {
        Ok(Self {
            parent: None,
            governor: governor.cloned(),
            vars: ScopeTable::new(governor, "kotlin-lexical-variable-rows")?,
            local_funs: ScopeTable::new(governor, "kotlin-lexical-function-rows")?,
            has_branch_or_complex_stmt: false,
        })
    }

    fn child(&self) -> Result<ScopeEnv<'_>, ResourceBudgetError> {
        let mut child = ScopeEnv::new(self.governor.as_ref())?;
        child.parent = Some(self);
        child.has_branch_or_complex_stmt = true;
        Ok(child)
    }

    fn bind(
        &mut self, name: &str, base_type: Option<&str>, nullable: bool,
        smart_cast_eligible: bool, shadow_kind: KotlinLocalShadow,
    ) -> Result<(), ResourceBudgetError> {
        let state = LocalVarState { base_type: None, nullable, smart_cast_eligible, shadow_kind };
        self.vars.insert(name, base_type, Some(state), self.governor.as_ref())
    }

    fn bind_param(&mut self, param: &KotlinParam) -> Result<(), ResourceBudgetError> {
        self.bind(&param.name, Some(&param.base_type), param.nullable, true, KotlinLocalShadow::Parameter)
    }

    fn bind_function(&mut self, name: &str) -> Result<(), ResourceBudgetError> {
        self.local_funs.insert(name, None, None, self.governor.as_ref())
    }

    fn var(&self, name: &str) -> Option<&LocalVarState> {
        self.vars.get(name).and_then(Option::as_ref)
            .or_else(|| self.parent.and_then(|parent| parent.var(name)))
    }

    fn var_binding(&self, name: &str) -> Option<(&Arc<str>, &LocalVarState)> {
        self.vars
            .get_entry(name)
            .and_then(|(k, v)| v.as_ref().map(|state| (k, state)))
            .or_else(|| self.parent.and_then(|parent| parent.var_binding(name)))
    }

    fn has_local_function(&self, name: &str) -> bool {
        self.local_funs.get(name).is_some()
            || self.parent.is_some_and(|parent| parent.has_local_function(name))
    }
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
        scratch: &mut RustBatchScratch,
    ) -> Result<KotlinFileExtraction, ResourceBudgetError> {
        extract_with_parser(rel_path, source_bytes, &mut self.parser, Some(scratch))
    }
}

pub fn extract_kotlin_file(rel_path: &str, source_bytes: &[u8]) -> KotlinFileExtraction {
    KotlinParser::default().extract(rel_path, source_bytes)
}

fn extract_with_parser(
    rel_path: &str, source_bytes: &[u8], parser: &mut Option<Parser>,
    mut scratch: Option<&mut RustBatchScratch>,
) -> Result<KotlinFileExtraction, ResourceBudgetError> {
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
    if let Some(scratch) = scratch.as_deref_mut() {
        use std::mem::size_of;
        let symbol = size_of::<KotlinSymbol>() + size_of::<crate::compact_ir::CompactNodeFields<'_>>();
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
    let exact = scratch.as_ref().is_some_and(|scratch| scratch.uses_exact_extraction_layouts());
    let import_sites = if exact {
        count_extraction_sites(root, |kind| kind == "import", "kotlin-extraction-census")?
    } else { 0 };
    let mut imports = reserve_extraction_rows(scratch.as_deref_mut(), import_sites, "kotlin-extraction-imports")?;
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
    let declarations = if exact && !poisoned_header {
        count_extraction_rows(root, |node| match node.kind() {
            "class_declaration" | "object_declaration" | "companion_object" => 2,
            "function_declaration" | "property_declaration" | "class_parameter"
            | "primary_constructor" | "secondary_constructor" | "enum_entry" => 1,
            _ => 0,
        }, "kotlin-extraction-census")?
    } else { 0 };
    let symbols_capacity = crate::partition_driver::add_work(declarations, 1, "kotlin-extraction-symbols")?;
    let mut symbols = reserve_extraction_rows(scratch.as_deref_mut(), symbols_capacity, "kotlin-extraction-symbols")?;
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

    let (supertype_sites, constructor_sites, call_sites) = if exact {
        const CENSUS: &str = "kotlin-extraction-census";
        (
            count_extraction_sites(root, |kind| kind == "delegation_specifier", CENSUS)?,
            count_extraction_sites(root, |kind| kind == "secondary_constructor", CENSUS)?,
            count_extraction_sites(root, |kind| kind == "call_expression", CENSUS)?,
        )
    } else {
        (0, 0, 0)
    };
    let (mut supertypes, mut ctor_delegations, mut call_sites, has_kmp_expect_actual) = {
        let mut ctx = ExtractCtx {
            rel_path: &norm_rel,
            source_bytes,
            source_str,
            symbols: &mut symbols,
            supertypes: reserve_extraction_rows(scratch.as_deref_mut(), supertype_sites, "kotlin-extraction-supertypes")?,
            ctor_delegations: reserve_extraction_rows(scratch.as_deref_mut(), constructor_sites, "kotlin-extraction-constructors")?,
            call_sites: reserve_extraction_rows(scratch.as_deref_mut(), call_sites, "kotlin-extraction-calls")?,
            has_kmp_expect_actual: false,
            ast_cursor: root.walk(),
            ast_buf: reserve_extraction_rows(scratch.as_deref_mut(), BOUNDED_HASH_BUF_CAP, "kotlin-extraction-hash")?,
            scratch: scratch.as_deref_mut(),
        };

        let mut top_cur = root.walk();
        for child in root.children(&mut top_cur) {
            match child.kind() {
                "class_declaration" => ctx.extract_class_or_interface(child, None)?,
                "object_declaration" => ctx.extract_object(child, None, false)?,
                "function_declaration" => {
                    ctx.extract_function(child, None, false, false, false, None)?;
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

    // P2D-DEF-009.c: Equal canonical keys receive ordinals in original
    // declaration order. Keep one old key per collision group for remapping.
    let mut order = reserve_extraction_rows(scratch.as_deref_mut(), symbols.len(), "kotlin-extraction-ordinal-order")?;
    order.extend(0..symbols.len());
    order.sort_unstable_by(|&a, &b| symbols[a].key.cmp(&symbols[b].key).then_with(|| a.cmp(&b)));
    let collision_groups = order.chunk_by(|&a, &b| symbols[a].key == symbols[b].key)
        .filter(|group| group.len() > 1).count();
    let mut remaps = reserve_extraction_rows(scratch.as_deref_mut(), collision_groups, "kotlin-extraction-ordinal-groups")?;
    let mut start = 0;
    const TEXT: &str = "kotlin-extraction-ordinal-text";
    while start < order.len() {
        let first = order[start];
        let len = order[start..].partition_point(|&index| symbols[index].key == symbols[first].key);
        let end = start + len;
        if len > 1 {
            remaps.push((std::mem::take(&mut symbols[first].key), start..end));
        }
        for (ordinal, &index) in order[start..end].iter().enumerate() {
            let symbol = &mut symbols[index];
            if len > 1 {
                symbol.identity_stability = IrIdentityStability::SnapshotOrdinalOnly;
                let mut digits = [0; 40];
                let mut writer = std::io::Cursor::new(digits.as_mut_slice());
                std::io::Write::write_fmt(&mut writer, format_args!("{ordinal}")).expect("ordinal fits stack decimal buffer");
                let width = writer.position() as usize;
                let decimal = std::str::from_utf8(&digits[..width]).expect("decimal ordinal");
                let parts = match symbol.sig_hash.as_deref() {
                    Some(hash) => [hash, "_ord", decimal],
                    None => ["", "ord", decimal],
                };
                symbol.sig_hash = Some(copy_kotlin_fragments(&parts, scratch.as_deref_mut(), TEXT)?);
            }
            symbol.symbol_key = SymbolKey {
                rel_path: norm_rel.clone(),
                container: symbol.container.clone(),
                name: symbol.name.clone(),
                kind: symbol.kind.clone(),
                sig_hash: symbol.sig_hash.clone(),
            };
            if len > 1 {
                symbol.key = copy_kotlin_fragments(
                    &symbol.symbol_key.canonical_parts(), scratch.as_deref_mut(), TEXT,
                )?;
            }
        }
        start = end;
    }

    if !remaps.is_empty() {
        let mut resolve_remap = |key: &str, line: u32| -> Result<Option<String>, ResourceBudgetError> {
            if let Ok(group) = remaps.binary_search_by(|(old, _)| old.as_str().cmp(key)) {
                let indices = &order[remaps[group].1.clone()];
                let chosen = indices.iter().map(|&index| &symbols[index]).find(|symbol| {
                    symbol.start_line <= line && line <= symbol.end_line
                }).unwrap_or(&symbols[indices[0]]);
                let remapped = copy_kotlin_fragments(&[chosen.key.as_str()], scratch.as_deref_mut(), TEXT)?;
                return Ok(Some(remapped));
            }
            Ok(None)
        };
        for sup in &mut supertypes {
            if let Some(mapped) = resolve_remap(&sup.owner_class_key, sup.line)? {
                sup.owner_class_key = mapped;
            }
            if let Some(ref mut ctor_k) = sup.owner_ctor_key {
                if let Some(mapped) = resolve_remap(ctor_k, sup.line)? {
                    *ctor_k = mapped;
                }
            }
        }
        for delegation in &mut ctor_delegations {
            if let Some(mapped) = resolve_remap(&delegation.ctor_key, delegation.line)? {
                delegation.ctor_key = mapped;
            }
            if let Some(mapped) = resolve_remap(&delegation.owner_class_key, delegation.line)? {
                delegation.owner_class_key = mapped;
            }
        }
        for site in &mut call_sites {
            if let Some(mapped) = resolve_remap(&site.enclosing_symbol, site.line)? {
                site.enclosing_symbol = Arc::from(mapped);
            }
            if let Some(ref mut class_key) = site.enclosing_class_key {
                if let Some(mapped) = resolve_remap(class_key, site.line)? {
                    *class_key = Arc::from(mapped);
                }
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

struct ExtractCtx<'a, 's> {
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
    scratch: Option<&'s mut RustBatchScratch>,
}

impl<'a> ExtractCtx<'a, '_> {
    fn scope(&self) -> Result<ScopeEnv<'static>, ResourceBudgetError> {
        ScopeEnv::new(self.scratch.as_deref().and_then(RustBatchScratch::exact_extraction_governor))
    }

    fn compute_ast_v2(&mut self, node: Node<'a>) -> Option<Fingerprint> {
        compute_kotlin_ast_v2_reusing(node, self.source_bytes, &mut self.ast_cursor, &mut self.ast_buf).ok()
    }

    fn extract_class_or_interface(&mut self, node: Node<'a>, container: Option<&str>) -> Result<(), ResourceBudgetError> {
        let mods = parse_modifiers(node, self.source_str);
        if mods.is_expect || mods.is_actual {
            self.has_kmp_expect_actual = true;
        }
        let is_interface = has_anon_token(node, "interface");
        let name_node = node.child_by_field_name("name").or_else(|| find_first_kind(node, "identifier"));
        let Some(name_node) = name_node else {
            return Ok(());
        };
        let name = node_text(name_node, self.source_str).trim().to_string();
        if name.is_empty() {
            return Ok(());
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
        let mut primary_ctor_env = self.scope()?;
        let mut cur = node.walk();
        for child in node.children(&mut cur) {
            if child.kind() == "primary_constructor" {
                let (ckey, params) = self.extract_primary_constructor(child, &qualified, &name);
                primary_ctor_key = Some(ckey);
                for param in &params {
                    primary_ctor_env.bind_param(param)?;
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
                )?;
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
                )?;
            }
        }
        Ok(())
    }

    fn extract_object(
        &mut self,
        node: Node<'a>,
        container: Option<&str>,
        is_companion: bool,
    ) -> Result<(), ResourceBudgetError> {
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
            let Some(nn) = name_node else { return Ok(()) };
            let s = node_text(nn, self.source_str).trim().to_string();
            if s.is_empty() {
                return Ok(());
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
                let scope = self.scope()?;
                self.extract_delegation_specifiers(child, &obj_key, None, &scope)?;
            }
        }

        if let Some(body) = find_first_kind(node, "class_body") {
            self.extract_class_body(body, &qualified, &obj_key, false, false, is_companion)?;
        }
        Ok(())
    }

    fn extract_class_body(
        &mut self,
        body: Node<'a>,
        container_qual: &str,
        class_key: &str,
        is_interface: bool,
        is_inner: bool,
        is_companion: bool,
    ) -> Result<(), ResourceBudgetError> {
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
                    )?;
                }
                "property_declaration" => {
                    self.extract_property(child, Some(container_qual), true);
                }
                "secondary_constructor" => {
                    self.extract_secondary_constructor(child, container_qual, class_key)?;
                }
                "companion_object" => {
                    self.extract_object(child, Some(container_qual), true)?;
                }
                "object_declaration" => {
                    self.extract_object(child, Some(container_qual), false)?;
                }
                "class_declaration" => {
                    self.extract_class_or_interface(child, Some(container_qual))?;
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
                        )?;
                    }
                }
            }
        }
        Ok(())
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
    ) -> Result<(), ResourceBudgetError> {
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
            let mut env = self.scope()?;
            for param in &params {
                env.bind_param(param)?;
            }
            let args = extract_call_args(deleg, self.source_str, &env, self.scratch.as_deref_mut())?;
            self.ctor_delegations.push(KotlinCtorDelegation {
                owner_class_key: class_key.to_string(),
                ctor_key: ctor_key.clone(),
                is_this,
                args,
                line: deleg.start_position().row as u32 + 1,
            });
        }
        Ok(())
    }

    fn extract_delegation_specifiers(
        &mut self,
        node: Node<'a>,
        owner_class_key: &str,
        owner_ctor_key: Option<&str>,
        ctor_env: &ScopeEnv,
    ) -> Result<(), ResourceBudgetError> {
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
                    let args = extract_call_args(ci, self.source_str, ctor_env, self.scratch.as_deref_mut())?;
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
        Ok(())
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
    ) -> Result<(), ResourceBudgetError> {
        let mods = parse_modifiers(node, self.source_str);
        if mods.is_expect || mods.is_actual {
            self.has_kmp_expect_actual = true;
        }
        let name_node = node
            .child_by_field_name("name")
            .or_else(|| find_first_kind(node, "identifier"));
        let Some(name_node) = name_node else { return Ok(()) };
        let name = node_text(name_node, self.source_str).trim().to_string();
        if name.is_empty() {
            return Ok(());
        }
        let Some(params_node) = find_first_kind(node, "function_value_parameters") else {
            return Ok(());
        };
        let mut sig_cur = node.walk();
        let has_sig_error = node.children(&mut sig_cur).any(|ch| {
            ch.kind() != "function_body" && (ch.is_error() || ch.is_missing() || ch.has_error())
        });
        if has_sig_error {
            return Ok(());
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

        let mut env = self.scope()?;
        for param in &params {
            env.bind_param(param)?;
        }

        if let Some(body) = find_first_kind(node, "function_body") {
            let fn_key_arc: Arc<str> = Arc::from(fn_key.as_str());
            let cls_key_arc: Option<Arc<str>> = enclosing_class.map(|x| Arc::from(x.0));
            let mut bcur = body.walk();
            for child in body.children(&mut bcur) {
                if matches!(child.kind(), "block" | "statements") {
                    self.walk_block(
                        child,
                        &fn_key_arc,
                        cls_key_arc.as_ref(),
                        enclosing_class.is_some_and(|x| x.1),
                        enclosing_is_interface,
                        enclosing_is_inner,
                        &mut env,
                        true,
                    )?;
                } else {
                    self.walk_expr(
                        child,
                        &fn_key_arc,
                        cls_key_arc.as_ref(),
                        enclosing_class.is_some_and(|x| x.1),
                        enclosing_is_interface,
                        enclosing_is_inner,
                        &env,
                        true,
                    )?;
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_block(
        &mut self,
        block: Node<'a>,
        enclosing_symbol: &Arc<str>,
        enclosing_class_key: Option<&Arc<str>>,
        enclosing_is_companion: bool,
        enclosing_is_interface: bool,
        enclosing_is_inner: bool,
        env: &mut ScopeEnv,
        is_root_block: bool,
    ) -> Result<(), ResourceBudgetError> {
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
                        let name = node_text(id_n, self.source_str).trim();
                        if !name.is_empty() {
                            env.bind_function(name)?;
                        }
                    }
                    env.has_branch_or_complex_stmt = true;
                }
                "property_declaration" => {
                    let is_val = has_anon_token(stmt, "val");
                    let var_decl = find_first_kind(stmt, "variable_declaration");
                    let vname = var_decl
                        .and_then(|v| find_first_kind(v, "identifier"))
                        .map(|n| node_text(n, self.source_str).trim());
                    let explicit_type = var_decl.and_then(|v| {
                        find_first_kind(v, "user_type")
                            .or_else(|| find_first_kind(v, "nullable_type"))
                            .map(|t| scope_type_parts(node_text(t, self.source_str)))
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
                                    Some(("Int", false))
                                } else {
                                    None
                                }
                            });
                            match inferred {
                                Some((bt, nul)) => (Some(bt), nul, is_val),
                                None => (None, false, false),
                            }
                        };
                        env.bind(vn, base_t, nullable, sc_elig, KotlinLocalShadow::LocalProperty)?;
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
                        )?;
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
                    )?;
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
                    )?;
                    // P3: any statement other than a pure primitive-literal val invalidates smart-cast eligibility for subsequent statements
                    env.has_branch_or_complex_stmt = true;
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_expr(
        &mut self,
        node: Node<'a>,
        enclosing_symbol: &Arc<str>,
        enclosing_class_key: Option<&Arc<str>>,
        enclosing_is_companion: bool,
        enclosing_is_interface: bool,
        enclosing_is_inner: bool,
        env: &ScopeEnv,
        p1_p4_eligible: bool,
    ) -> Result<(), ResourceBudgetError> {
        match node.kind() {
            "lambda_literal" => {
                let mut sub_env = env.child()?;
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
                            let name = node_text(id_n, self.source_str).trim();
                            if !name.is_empty() {
                                sub_env.bind(name, None, false, false, KotlinLocalShadow::LambdaParameter)?;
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
                    )?;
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
                            )?;
                        }
                    }
                }
                return Ok(());
            }
            "block" => {
                let mut sub_env = env.child()?;
                self.walk_block(
                    node,
                    enclosing_symbol,
                    enclosing_class_key,
                    enclosing_is_companion,
                    enclosing_is_interface,
                    enclosing_is_inner,
                    &mut sub_env,
                    false,
                )?;
                return Ok(());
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
                )?;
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
                    )?;
                }
                return Ok(());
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
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn record_call_expression(
        &mut self,
        node: Node<'a>,
        enclosing_symbol: &Arc<str>,
        enclosing_class_key: Option<&Arc<str>>,
        enclosing_is_companion: bool,
        enclosing_is_interface: bool,
        enclosing_is_inner: bool,
        env: &ScopeEnv,
        p1_p4_eligible: bool,
    ) -> Result<(), ResourceBudgetError> {
        let line = node.start_position().row as u32 + 1;
        let has_type_args = find_first_kind(node, "type_arguments").is_some();
        let Some(callee_node) = node.named_child(0) else {
            return Ok(());
        };
        let mut args = extract_call_args(node, self.source_str, env, self.scratch.as_deref_mut())?;
        if !p1_p4_eligible {
            for a in &mut args {
                if let KotlinArgKind::TypedVar { .. } = a.kind {
                    a.smart_cast_failed = true;
                }
            }
        }

        let form = match callee_node.kind() {
            "identifier" => {
                let cname = node_text(callee_node, self.source_str).trim().to_string();
                let local_shadow = if env.has_local_function(&cname) {
                    Some(KotlinLocalShadow::LocalFunction)
                } else {
                    env.var(&cname).map(|v| v.shadow_kind.clone())
                };
                self.call_sites.push(KotlinCallSite {
                    enclosing_symbol: Arc::clone(enclosing_symbol),
                    enclosing_class_key: enclosing_class_key.map(Arc::clone),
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
                return Ok(());
            }
            "navigation_expression" => {
                let mut nav_cur = callee_node.walk();
                let mut parts = callee_node.named_children(&mut nav_cur);
                if let (Some(recv), Some(member)) = (parts.next(), parts.last()) {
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
                        env.var_binding(&receiver_expr).and_then(|(vname, v)| {
                            v.base_type.as_ref().map(|bt| KotlinReceiverBinding {
                                var_name: Arc::clone(vname),
                                base_type: Arc::clone(bt),
                                nullable: v.nullable,
                                smart_cast_eligible: v.smart_cast_eligible && p1_p4_eligible,
                            })
                        })
                    } else {
                        None
                    };
                    let receiver_shadow = if recv.kind() == "identifier" {
                        env.var(&receiver_expr).map(|v| v.shadow_kind.clone())
                    } else {
                        None
                    };
                    self.call_sites.push(KotlinCallSite {
                        enclosing_symbol: Arc::clone(enclosing_symbol),
                        enclosing_class_key: enclosing_class_key.map(Arc::clone),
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
                    return Ok(());
                }
                KotlinCallForm::Dynamic {
                    raw_target: node_text(callee_node, self.source_str).trim().to_string(),
                    is_receiver_dynamic: true,
                }
            }
            _ => KotlinCallForm::Dynamic {
                raw_target: node_text(callee_node, self.source_str).trim().to_string(),
                is_receiver_dynamic: false,
            },
        };

        self.call_sites.push(KotlinCallSite {
            enclosing_symbol: Arc::clone(enclosing_symbol),
            enclosing_class_key: enclosing_class_key.map(Arc::clone),
            enclosing_is_companion,
            enclosing_is_interface,
            enclosing_is_inner,
            form,
            args,
            local_shadow: None,
            receiver_shadow: None,
            line,
        });
        Ok(())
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

fn scope_type_parts(raw: &str) -> (&str, bool) {
    let raw = raw.trim_end();
    let base = if let Some((prefix, _)) = raw.split_once('<') {
        let prefix = prefix.trim_end();
        if raw.ends_with('?') {
            return (prefix, true);
        }
        prefix
    } else {
        raw
    };
    base.strip_suffix('?').map_or((base, false), |trimmed| (trimmed, true))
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

fn extract_call_args(
    site: Node<'_>, source: &str, env: &ScopeEnv<'_>, mut scratch: Option<&mut RustBatchScratch>,
) -> Result<Vec<KotlinCallArg>, ResourceBudgetError> {
    let Some(va) = find_first_kind(site, "value_arguments") else { return Ok(Vec::new()) };
    let count = va.children(&mut va.walk()).filter(|child| child.kind() == "value_argument").count();
    let mut out = reserve_extraction_rows(scratch.as_deref_mut(), count, "kotlin-extraction-argument-rows")?;
    let mut cur = va.walk();
    for ch in va.children(&mut cur) {
        if ch.kind() != "value_argument" {
            continue;
        }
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
            Some(e) => classify_arg_expr(e, source, env, scratch.as_deref_mut())?,
            None => KotlinArgKind::ComplexExpr,
        };
        out.push(KotlinCallArg {
            kind,
            is_named: false,
            smart_cast_failed: false,
        });
    }
    Ok(out)
}

fn copy_kotlin_fragments(
    parts: &[&str], scratch: Option<&mut RustBatchScratch>, resource: &'static str,
) -> Result<String, ResourceBudgetError> {
    let capacity = parts.iter().try_fold(0, |len, text| {
        crate::partition_driver::add_work(len, text.len(), resource)
    })?;
    let mut bytes = reserve_extraction_rows(scratch, capacity, resource)?;
    for part in parts {
        bytes.extend_from_slice(part.as_bytes());
    }
    Ok(String::from_utf8(bytes).expect("copied UTF-8 Kotlin text"))
}

fn parse_argument_integer(
    text: &str, negative: bool, governor: Option<&ResourceGovernor>,
) -> Result<Option<i128>, ResourceBudgetError> {
    if !negative && !text.contains('_') {
        return Ok(text.parse().ok());
    }
    const RESOURCE: &str = "kotlin-extraction-integer-text";
    let Some(governor) = governor else {
        let normalized = text.replace('_', "");
        return Ok(if negative { format!("-{normalized}").parse().ok() } else { normalized.parse().ok() });
    };
    let digits = text.bytes().filter(|&byte| byte != b'_');
    let width = crate::partition_driver::add_work(digits.clone().count(), usize::from(negative), RESOURCE)?;
    let mut normalized = governor.budgeted_vec_with_capacity(
        width, CapacityClass::TransientWorking, "compact-builder", RESOURCE,
    )?;
    if negative {
        normalized.try_push(b'-')?;
    }
    for digit in digits {
        normalized.try_push(digit)?;
    }
    let text = std::str::from_utf8(normalized.as_slice()).expect("removing ASCII underscores preserves UTF-8");
    Ok(text.parse().ok())
}

fn classify_arg_expr(
    expr: Node<'_>, source: &str, env: &ScopeEnv<'_>, scratch: Option<&mut RustBatchScratch>,
) -> Result<KotlinArgKind, ResourceBudgetError> {
    let governor = scratch.as_deref().and_then(RustBatchScratch::exact_extraction_governor);
    Ok(match expr.kind() {
        "number_literal" | "integer_literal" => {
            let txt = node_text(expr, source).trim();
            if txt.ends_with('u') || txt.ends_with('U') {
                KotlinArgKind::UnsignedLiteral
            } else if txt.ends_with('L') || txt.ends_with('l') {
                KotlinArgKind::LongLiteral
            } else if let Some(v) = parse_argument_integer(txt, false, governor)? {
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
                        return Ok(KotlinArgKind::ParenthesizedLiteral);
                    }
                    if matches!(in_n.kind(), "number_literal" | "integer_literal") {
                        let itxt = node_text(in_n, source).trim();
                        if itxt.ends_with('L') {
                            return Ok(KotlinArgKind::LongLiteral);
                        }
                        if let Some(v) = parse_argument_integer(itxt, true, governor)? {
                            return Ok(KotlinArgKind::IntLiteral(v));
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
                return Ok(KotlinArgKind::NullLiteral);
            }
            if let Some(st) = env.var(name) {
                if let Some(ref bt) = st.base_type {
                    return Ok(KotlinArgKind::TypedVar {
                        base_type: Arc::clone(bt),
                        nullable: st.nullable,
                    });
                }
            }
            KotlinArgKind::ComplexExpr
        }
        _ => KotlinArgKind::ComplexExpr,
    })
}
