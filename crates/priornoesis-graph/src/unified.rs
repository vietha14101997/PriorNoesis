#[allow(unused_imports)]
use priornoesis_symbol::{
    clean_symbol_name, AnchorResolver, AnchorState, AnchorUpgrade, AnchorVerification,
    AnchorVerifyInput, Fingerprint, FingerprintKind, LegacyV1Resolver, ResolveError,
    ResolvedAnchorSpec, ResolvedSymbol, SymbolKey, SymbolResolver,
};
use std::path::Path;

#[cfg(any(
    feature = "lang-python",
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java",
    feature = "lang-csharp",
    feature = "lang-c",
    feature = "lang-cpp",
    feature = "lang-bash",
    feature = "lang-kotlin",
    feature = "lang-swift"
))]
use crate::ast_v2::{ast_v2_metadata_compatible, AST_V2_NORMALIZER_VER};
#[cfg(feature = "lang-bash")]
use crate::ast_v2::BASH_GRAMMAR_EPOCH;
#[cfg(feature = "lang-kotlin")]
use crate::ast_v2::KOTLIN_GRAMMAR_EPOCH;
#[cfg(feature = "lang-swift")]
use crate::ast_v2::SWIFT_GRAMMAR_EPOCH;
#[cfg(feature = "lang-c")]
use crate::ast_v2::C_GRAMMAR_EPOCH;
#[cfg(feature = "lang-cpp")]
use crate::ast_v2::CPP_GRAMMAR_EPOCH;
#[cfg(feature = "lang-csharp")]
use crate::ast_v2::CSHARP_GRAMMAR_EPOCH;
#[cfg(feature = "lang-go")]
use crate::ast_v2::GO_GRAMMAR_EPOCH;
#[cfg(feature = "lang-java")]
use crate::ast_v2::JAVA_GRAMMAR_EPOCH;
#[cfg(feature = "lang-javascript")]
use crate::ast_v2::JAVASCRIPT_GRAMMAR_EPOCH;
#[cfg(feature = "lang-python")]
use crate::ast_v2::PYTHON_GRAMMAR_EPOCH;
#[cfg(feature = "lang-rust")]
use crate::ast_v2::RUST_GRAMMAR_EPOCH;
#[cfg(feature = "lang-typescript")]
use crate::ast_v2::TYPESCRIPT_GRAMMAR_EPOCH;
#[cfg(any(
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java",
    feature = "lang-csharp",
    feature = "lang-c",
    feature = "lang-cpp",
    feature = "lang-bash",
    feature = "lang-kotlin",
    feature = "lang-swift"
))]
use crate::ir::IrIdentityStability;
#[cfg(feature = "lang-bash")]
use crate::bash_lang::{BashFileExtraction, BashParseStatus};
#[cfg(feature = "lang-kotlin")]
use crate::kotlin_lang::{KotlinFileExtraction, KotlinParseStatus};
#[cfg(feature = "lang-swift")]
use crate::swift_lang::{SwiftFileExtraction, SwiftParseStatus};
#[cfg(feature = "lang-c")]
use crate::c_lang::{CFileExtraction, CParseStatus};
#[cfg(feature = "lang-cpp")]
use crate::cpp_lang::{CppFileExtraction, CppParseStatus};
#[cfg(feature = "lang-csharp")]
use crate::csharp_lang::{CSharpFileExtraction, CSharpParseStatus};
#[cfg(feature = "lang-go")]
use crate::go_lang::{GoFileExtraction, GoParseStatus};
#[cfg(feature = "lang-java")]
use crate::java_lang::{JavaFileExtraction, JavaParseStatus};
#[cfg(feature = "lang-python")]
use crate::python::{
    extract_python_file, IdentityStability, ParseStatus, PythonFileExtraction, PythonSymbol,
};
#[cfg(feature = "lang-rust")]
use crate::rust_lang::{extract_rust_file, RustFileExtraction, RustParseStatus};
#[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
use crate::ts_js::{extract_ts_js_file, TsJsFileExtraction, TsJsParseStatus};
#[cfg(any(
    feature = "lang-python",
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java",
    feature = "lang-csharp",
    feature = "lang-c",
    feature = "lang-cpp",
    feature = "lang-bash",
    feature = "lang-kotlin",
    feature = "lang-swift"
))]
use std::collections::HashMap;
#[cfg(any(
    feature = "lang-python",
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java",
    feature = "lang-csharp",
    feature = "lang-c",
    feature = "lang-cpp",
    feature = "lang-bash",
    feature = "lang-kotlin",
    feature = "lang-swift"
))]
use std::sync::{Arc, RwLock};

#[cfg(feature = "lang-python")]
type ExtractionCache = RwLock<HashMap<(String, [u8; 32]), Arc<PythonFileExtraction>>>;
#[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
type TsJsExtractionCache = RwLock<HashMap<(String, [u8; 32]), Arc<TsJsFileExtraction>>>;
#[cfg(feature = "lang-rust")]
type RustExtractionCache = RwLock<HashMap<(String, [u8; 32]), Arc<RustFileExtraction>>>;
#[cfg(feature = "lang-go")]
type GoExtractionCache = RwLock<HashMap<(String, [u8; 32]), Arc<GoFileExtraction>>>;
#[cfg(feature = "lang-java")]
type JavaExtractionCache = RwLock<HashMap<(String, [u8; 32]), Arc<JavaFileExtraction>>>;
#[cfg(feature = "lang-csharp")]
type CSharpExtractionCache = RwLock<HashMap<(String, [u8; 32]), Arc<CSharpFileExtraction>>>;
#[cfg(feature = "lang-c")]
type CExtractionCache = RwLock<HashMap<(String, [u8; 32]), Arc<CFileExtraction>>>;
#[cfg(feature = "lang-cpp")]
type CppExtractionCache = RwLock<HashMap<(String, [u8; 32]), Arc<CppFileExtraction>>>;
#[cfg(feature = "lang-bash")]
type BashExtractionCache = RwLock<HashMap<(String, [u8; 32]), Arc<BashFileExtraction>>>;
#[cfg(feature = "lang-kotlin")]
type KotlinExtractionCache = RwLock<HashMap<(String, [u8; 32]), Arc<KotlinFileExtraction>>>;
#[cfg(feature = "lang-swift")]
type SwiftExtractionCache = RwLock<HashMap<(String, [u8; 32]), Arc<SwiftFileExtraction>>>;

/// Unified Symbol & Anchor Resolver (Phase 2A.2 + Phase 2A.5):
/// - Routes Python `.py`/`.pyi`, TS/TSX `.ts`/`.tsx`/`.mts`/`.cts`/`.d.ts`, JS/JSX `.js`/`.jsx`/`.mjs`/`.cjs`,
///   and Rust `.rs` symbols through native Tree-sitter AST-v2 engines when their feature flags are enabled.
/// - Computes dual `fp_v2_ast` + `fp_v1_legacy` on the exact same verified source buffer.
/// - Rejects snapshot-local ordinal discriminators (`_<idx>` / `SnapshotOrdinalOnly`) as durable identity.
/// - Enforces AST-v2 version compatibility before durable writes and on reads (never silently downgrading).
/// - Requires conservative R1 exact-original-byte-offset same-target proof before TS/JS/Rust v1->v2 upgrade.
#[derive(Debug)]
pub struct UnifiedSymbolResolver {
    legacy: LegacyV1Resolver,
    #[cfg(feature = "lang-python")]
    cache: ExtractionCache,
    #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
    ts_js_cache: TsJsExtractionCache,
    #[cfg(feature = "lang-rust")]
    rust_cache: RustExtractionCache,
    #[cfg(feature = "lang-go")]
    go_cache: GoExtractionCache,
    #[cfg(feature = "lang-java")]
    java_cache: JavaExtractionCache,
    #[cfg(feature = "lang-csharp")]
    csharp_cache: CSharpExtractionCache,
    #[cfg(feature = "lang-c")]
    c_cache: CExtractionCache,
    #[cfg(feature = "lang-cpp")]
    cpp_cache: CppExtractionCache,
    #[cfg(feature = "lang-bash")]
    bash_cache: BashExtractionCache,
    #[cfg(feature = "lang-kotlin")]
    kotlin_cache: KotlinExtractionCache,
    #[cfg(feature = "lang-swift")]
    swift_cache: SwiftExtractionCache,
}

impl Default for UnifiedSymbolResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl UnifiedSymbolResolver {
    pub fn new() -> Self {
        Self {
            legacy: LegacyV1Resolver::new(),
            #[cfg(feature = "lang-python")]
            cache: RwLock::new(HashMap::new()),
            #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
            ts_js_cache: RwLock::new(HashMap::new()),
            #[cfg(feature = "lang-rust")]
            rust_cache: RwLock::new(HashMap::new()),
            #[cfg(feature = "lang-go")]
            go_cache: RwLock::new(HashMap::new()),
            #[cfg(feature = "lang-java")]
            java_cache: RwLock::new(HashMap::new()),
            #[cfg(feature = "lang-csharp")]
            csharp_cache: RwLock::new(HashMap::new()),
            #[cfg(feature = "lang-c")]
            c_cache: RwLock::new(HashMap::new()),
            #[cfg(feature = "lang-cpp")]
            cpp_cache: RwLock::new(HashMap::new()),
            #[cfg(feature = "lang-bash")]
            bash_cache: RwLock::new(HashMap::new()),
            #[cfg(feature = "lang-kotlin")]
            kotlin_cache: RwLock::new(HashMap::new()),
            #[cfg(feature = "lang-swift")]
            swift_cache: RwLock::new(HashMap::new()),
        }
    }

    pub fn with_python_bridge(allow: bool) -> Self {
        Self {
            legacy: LegacyV1Resolver::with_python_bridge(allow),
            #[cfg(feature = "lang-python")]
            cache: RwLock::new(HashMap::new()),
            #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
            ts_js_cache: RwLock::new(HashMap::new()),
            #[cfg(feature = "lang-rust")]
            rust_cache: RwLock::new(HashMap::new()),
            #[cfg(feature = "lang-go")]
            go_cache: RwLock::new(HashMap::new()),
            #[cfg(feature = "lang-java")]
            java_cache: RwLock::new(HashMap::new()),
            #[cfg(feature = "lang-csharp")]
            csharp_cache: RwLock::new(HashMap::new()),
            #[cfg(feature = "lang-c")]
            c_cache: RwLock::new(HashMap::new()),
            #[cfg(feature = "lang-cpp")]
            cpp_cache: RwLock::new(HashMap::new()),
            #[cfg(feature = "lang-bash")]
            bash_cache: RwLock::new(HashMap::new()),
            #[cfg(feature = "lang-kotlin")]
            kotlin_cache: RwLock::new(HashMap::new()),
            #[cfg(feature = "lang-swift")]
            swift_cache: RwLock::new(HashMap::new()),
        }
    }

    pub fn is_python_path(rel_path: &str) -> bool {
        let low = rel_path.trim().to_ascii_lowercase();
        low.ends_with(".py") || low.ends_with(".pyi")
    }

    pub fn is_typescript_path(rel_path: &str) -> bool {
        let low = rel_path.trim().to_ascii_lowercase();
        low.ends_with(".ts")
            || low.ends_with(".tsx")
            || low.ends_with(".mts")
            || low.ends_with(".cts")
            || low.ends_with(".d.ts")
            || low.ends_with(".d.mts")
            || low.ends_with(".d.cts")
    }

    pub fn is_javascript_path(rel_path: &str) -> bool {
        let low = rel_path.trim().to_ascii_lowercase();
        low.ends_with(".js")
            || low.ends_with(".jsx")
            || low.ends_with(".mjs")
            || low.ends_with(".cjs")
    }

    pub fn is_rust_path(rel_path: &str) -> bool {
        rel_path.trim().to_ascii_lowercase().ends_with(".rs")
    }

    pub fn is_go_path(rel_path: &str) -> bool {
        rel_path.trim().to_ascii_lowercase().ends_with(".go")
    }

    pub fn is_java_path(rel_path: &str) -> bool {
        rel_path.trim().to_ascii_lowercase().ends_with(".java")
    }

    pub fn is_csharp_path(rel_path: &str) -> bool {
        rel_path.trim().to_ascii_lowercase().ends_with(".cs")
    }

    pub fn is_bash_path(rel_path: &str) -> bool {
        crate::scanner::is_bash_candidate_path(rel_path.trim())
    }

    pub fn is_c_path(rel_path: &str) -> bool {
        crate::scanner::is_c_candidate_path(rel_path.trim())
    }

    pub fn is_cpp_path(rel_path: &str) -> bool {
        crate::scanner::is_cpp_candidate_path(rel_path.trim())
    }

    pub fn is_kotlin_path(rel_path: &str) -> bool {
        crate::scanner::is_kotlin_candidate_path(rel_path.trim())
    }

    pub fn is_swift_path(rel_path: &str) -> bool {
        crate::scanner::is_swift_candidate_path(rel_path.trim())
    }

    pub fn expected_ast_v2_lang_for_path(rel_path: &str) -> Option<&'static str> {
        if Self::is_python_path(rel_path) {
            Some("python")
        } else if Self::is_typescript_path(rel_path) {
            Some("typescript")
        } else if Self::is_javascript_path(rel_path) {
            Some("javascript")
        } else if Self::is_rust_path(rel_path) {
            Some("rust")
        } else if Self::is_go_path(rel_path) {
            Some("go")
        } else if Self::is_java_path(rel_path) {
            Some("java")
        } else if Self::is_csharp_path(rel_path) {
            Some("csharp")
        } else if Self::is_c_path(rel_path) {
            Some("c")
        } else if Self::is_cpp_path(rel_path) {
            Some("cpp")
        } else if Self::is_bash_path(rel_path) {
            Some("bash")
        } else if Self::is_kotlin_path(rel_path) {
            Some("kotlin")
        } else if Self::is_swift_path(rel_path) {
            Some("swift")
        } else {
            None
        }
    }

    #[cfg(any(
        feature = "lang-python",
        feature = "lang-typescript",
        feature = "lang-javascript",
        feature = "lang-rust",
        feature = "lang-go",
        feature = "lang-java",
        feature = "lang-csharp",
        feature = "lang-c",
        feature = "lang-cpp",
        feature = "lang-bash",
        feature = "lang-kotlin",
        feature = "lang-swift"
    ))]
    fn resolver_ast_v2_lang_for_path(rel_path: &str) -> Option<&'static str> {
        if Self::is_java_path(rel_path) {
            Some("java")
        } else if Self::is_csharp_path(rel_path) {
            Some("csharp")
        } else if Self::is_c_path(rel_path) {
            Some("c")
        } else if Self::is_cpp_path(rel_path) {
            Some("cpp")
        } else if Self::is_bash_path(rel_path) {
            Some("bash")
        } else if Self::is_kotlin_path(rel_path) {
            Some("kotlin")
        } else if Self::is_swift_path(rel_path) {
            Some("swift")
        } else {
            Self::expected_ast_v2_lang_for_path(rel_path)
        }
    }

    #[cfg(feature = "lang-python")]
    fn extract_cached(&self, rel_path: &str, source_bytes: &[u8]) -> Arc<PythonFileExtraction> {
        let digest: [u8; 32] = *blake3::hash(source_bytes).as_bytes();
        let key = (rel_path.to_string(), digest);
        if let Ok(guard) = self.cache.read() {
            if let Some(hit) = guard.get(&key) {
                return Arc::clone(hit);
            }
        }
        let ext = Arc::new(extract_python_file(rel_path, source_bytes));
        if let Ok(mut guard) = self.cache.write() {
            if guard.len() >= 64 {
                guard.clear();
            }
            guard.insert(key, Arc::clone(&ext));
        }
        ext
    }

    #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
    fn extract_ts_js_cached(&self, rel_path: &str, source_bytes: &[u8]) -> Arc<TsJsFileExtraction> {
        let digest: [u8; 32] = *blake3::hash(source_bytes).as_bytes();
        let key = (rel_path.to_string(), digest);
        if let Ok(guard) = self.ts_js_cache.read() {
            if let Some(hit) = guard.get(&key) {
                return Arc::clone(hit);
            }
        }
        let ext = Arc::new(extract_ts_js_file(rel_path, source_bytes));
        if let Ok(mut guard) = self.ts_js_cache.write() {
            if guard.len() >= 64 {
                guard.clear();
            }
            guard.insert(key, Arc::clone(&ext));
        }
        ext
    }

    #[cfg(feature = "lang-rust")]
    fn extract_rust_cached(&self, rel_path: &str, source_bytes: &[u8]) -> Arc<RustFileExtraction> {
        let digest: [u8; 32] = *blake3::hash(source_bytes).as_bytes();
        let key = (rel_path.to_string(), digest);
        if let Ok(guard) = self.rust_cache.read() {
            if let Some(hit) = guard.get(&key) {
                return Arc::clone(hit);
            }
        }
        let ext = Arc::new(extract_rust_file(rel_path, source_bytes));
        if let Ok(mut guard) = self.rust_cache.write() {
            if guard.len() >= 64 {
                guard.clear();
            }
            guard.insert(key, Arc::clone(&ext));
        }
        ext
    }

    #[cfg(feature = "lang-go")]
    fn extract_go_cached(&self, rel_path: &str, source_bytes: &[u8]) -> Arc<GoFileExtraction> {
        let digest: [u8; 32] = *blake3::hash(source_bytes).as_bytes();
        let key = (rel_path.to_string(), digest);
        if let Ok(guard) = self.go_cache.read() {
            if let Some(hit) = guard.get(&key) {
                return Arc::clone(hit);
            }
        }
        let ext = Arc::new(crate::go_lang::extract_go_file(rel_path, source_bytes));
        if let Ok(mut guard) = self.go_cache.write() {
            if guard.len() >= 64 {
                guard.clear();
            }
            guard.insert(key, Arc::clone(&ext));
        }
        ext
    }

    #[cfg(feature = "lang-java")]
    fn extract_java_cached(&self, rel_path: &str, source_bytes: &[u8]) -> Arc<JavaFileExtraction> {
        let digest: [u8; 32] = *blake3::hash(source_bytes).as_bytes();
        let key = (rel_path.to_string(), digest);
        if let Ok(guard) = self.java_cache.read() {
            if let Some(hit) = guard.get(&key) {
                return Arc::clone(hit);
            }
        }
        let ext = Arc::new(crate::java_lang::extract_java_file(rel_path, source_bytes));
        if let Ok(mut guard) = self.java_cache.write() {
            if guard.len() >= 64 {
                guard.clear();
            }
            guard.insert(key, Arc::clone(&ext));
        }
        ext
    }

    #[cfg(feature = "lang-csharp")]
    fn extract_csharp_cached(&self, rel_path: &str, source_bytes: &[u8]) -> Arc<CSharpFileExtraction> {
        let digest: [u8; 32] = *blake3::hash(source_bytes).as_bytes();
        let key = (rel_path.to_string(), digest);
        if let Ok(guard) = self.csharp_cache.read() {
            if let Some(hit) = guard.get(&key) {
                return Arc::clone(hit);
            }
        }
        let ext = Arc::new(crate::csharp_lang::extract_csharp_file(rel_path, source_bytes));
        if let Ok(mut guard) = self.csharp_cache.write() {
            if guard.len() >= 64 {
                guard.clear();
            }
            guard.insert(key, Arc::clone(&ext));
        }
        ext
    }

    #[cfg(feature = "lang-bash")]
    fn extract_bash_cached(&self, rel_path: &str, source_bytes: &[u8]) -> Arc<BashFileExtraction> {
        let digest: [u8; 32] = *blake3::hash(source_bytes).as_bytes();
        let key = (rel_path.to_string(), digest);
        if let Ok(guard) = self.bash_cache.read() {
            if let Some(hit) = guard.get(&key) {
                return Arc::clone(hit);
            }
        }
        let ext = Arc::new(crate::bash_lang::extract_bash_file(rel_path, source_bytes));
        if let Ok(mut guard) = self.bash_cache.write() {
            if guard.len() >= 64 {
                guard.clear();
            }
            guard.insert(key, Arc::clone(&ext));
        }
        ext
    }

    #[cfg(feature = "lang-kotlin")]
    fn extract_kotlin_cached(
        &self,
        rel_path: &str,
        source_bytes: &[u8],
    ) -> Arc<KotlinFileExtraction> {
        let digest: [u8; 32] = *blake3::hash(source_bytes).as_bytes();
        let key = (rel_path.to_string(), digest);
        if let Ok(guard) = self.kotlin_cache.read() {
            if let Some(hit) = guard.get(&key) {
                return Arc::clone(hit);
            }
        }
        let ext = Arc::new(crate::kotlin_lang::extract_kotlin_file(
            rel_path,
            source_bytes,
        ));
        if let Ok(mut guard) = self.kotlin_cache.write() {
            if guard.len() >= 64 {
                guard.clear();
            }
            guard.insert(key, Arc::clone(&ext));
        }
        ext
    }

    #[cfg(feature = "lang-swift")]
    fn extract_swift_cached(
        &self,
        rel_path: &str,
        source_bytes: &[u8],
    ) -> Arc<SwiftFileExtraction> {
        let digest: [u8; 32] = *blake3::hash(source_bytes).as_bytes();
        let key = (rel_path.to_string(), digest);
        if let Ok(guard) = self.swift_cache.read() {
            if let Some(hit) = guard.get(&key) {
                return Arc::clone(hit);
            }
        }
        let ext = Arc::new(crate::swift_lang::extract_swift_file(
            rel_path,
            source_bytes,
        ));
        if let Ok(mut guard) = self.swift_cache.write() {
            if guard.len() >= 64 {
                guard.clear();
            }
            guard.insert(key, Arc::clone(&ext));
        }
        ext
    }

    #[cfg(feature = "lang-c")]
    fn extract_c_cached(&self, rel_path: &str, source_bytes: &[u8]) -> Arc<CFileExtraction> {
        let digest: [u8; 32] = *blake3::hash(source_bytes).as_bytes();
        let key = (rel_path.to_string(), digest);
        if let Ok(guard) = self.c_cache.read() {
            if let Some(hit) = guard.get(&key) {
                return Arc::clone(hit);
            }
        }
        let ext = Arc::new(crate::c_lang::extract_c_file(rel_path, source_bytes));
        if let Ok(mut guard) = self.c_cache.write() {
            if guard.len() >= 64 {
                guard.clear();
            }
            guard.insert(key, Arc::clone(&ext));
        }
        ext
    }

    #[cfg(feature = "lang-cpp")]
    fn extract_cpp_cached(&self, rel_path: &str, source_bytes: &[u8]) -> Arc<CppFileExtraction> {
        let digest: [u8; 32] = *blake3::hash(source_bytes).as_bytes();
        let key = (rel_path.to_string(), digest);
        if let Ok(guard) = self.cpp_cache.read() {
            if let Some(hit) = guard.get(&key) {
                return Arc::clone(hit);
            }
        }
        let ext = Arc::new(crate::cpp_lang::extract_cpp_file(rel_path, source_bytes));
        if let Ok(mut guard) = self.cpp_cache.write() {
            if guard.len() >= 64 {
                guard.clear();
            }
            guard.insert(key, Arc::clone(&ext));
        }
        ext
    }
}

#[cfg(feature = "lang-python")]
enum PythonMatch<'a> {
    UniqueDurable(&'a PythonSymbol),
    Ambiguous(Vec<String>),
    OrdinalNotDurable(Vec<String>),
    InvalidCanonicalKey(String),
    ParseUnavailable,
    NotFound,
}

#[cfg(any(
    feature = "lang-python",
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java",
    feature = "lang-csharp",
    feature = "lang-c",
    feature = "lang-cpp",
    feature = "lang-bash",
    feature = "lang-kotlin",
    feature = "lang-swift"
))]
fn normalize_rel_path(p: &str) -> String {
    p.trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

#[cfg(any(
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java",
    feature = "lang-csharp",
    feature = "lang-c",
    feature = "lang-cpp",
    feature = "lang-bash",
    feature = "lang-kotlin",
    feature = "lang-swift"
))]
#[derive(Clone, Copy)]
#[allow(dead_code)]
struct NonPySymbolRef<'a> {
    key: &'a SymbolKey,
    name: &'a str,
    container: Option<&'a str>,
    qualified_name: &'a str,
    kind: &'a str,
    start_line: u32,
    end_line: u32,
    header_start_byte: usize,
    decl_end_byte: usize,
    stmt_end_byte: usize,
    name_start_byte: usize,
    name_end_byte: usize,
    identity_stability: IrIdentityStability,
    has_parse_error: bool,
    fingerprint: Option<&'a Fingerprint>,
}

#[cfg(any(
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java",
    feature = "lang-csharp",
    feature = "lang-c",
    feature = "lang-cpp",
    feature = "lang-bash",
    feature = "lang-kotlin",
    feature = "lang-swift"
))]
enum NonPyMatch<'a> {
    UniqueDurable(NonPySymbolRef<'a>),
    Ambiguous(Vec<String>),
    OrdinalNotDurable(Vec<String>),
    InvalidCanonicalKey(String),
    ParseUnavailable,
    NotFound,
}

#[cfg(any(
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java",
    feature = "lang-csharp",
    feature = "lang-c",
    feature = "lang-cpp",
    feature = "lang-bash",
    feature = "lang-kotlin",
    feature = "lang-swift"
))]
fn finalize_nonpy_matches<'a>(
    parse_ok: bool,
    matches: Vec<NonPySymbolRef<'a>>,
) -> NonPyMatch<'a> {
    if matches.is_empty() {
        return if !parse_ok {
            NonPyMatch::ParseUnavailable
        } else {
            NonPyMatch::NotFound
        };
    }
    if matches.len() > 1 {
        let candidates = matches
            .into_iter()
            .map(|m| m.key.to_canonical_string())
            .collect();
        return NonPyMatch::Ambiguous(candidates);
    }
    let sym = matches[0];
    if sym.identity_stability == IrIdentityStability::SnapshotOrdinalOnly {
        return NonPyMatch::OrdinalNotDurable(vec![sym.key.to_canonical_string()]);
    }
    if sym.has_parse_error || sym.fingerprint.is_none() {
        return NonPyMatch::ParseUnavailable;
    }
    NonPyMatch::UniqueDurable(sym)
}

#[cfg(any(
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java",
    feature = "lang-csharp",
    feature = "lang-c",
    feature = "lang-cpp",
    feature = "lang-bash",
    feature = "lang-kotlin",
    feature = "lang-swift"
))]
fn match_nonpy_by_canonical_key<'a>(
    syms: &[NonPySymbolRef<'a>],
    parse_ok: bool,
    expected_rel_path: &str,
    raw_canonical_key: &str,
    expected_sig_col: Option<Option<&str>>,
) -> NonPyMatch<'a> {
    if expected_sig_col
        .flatten()
        .map(str::trim)
        .is_some_and(SymbolKey::is_ordinal_sig_hash)
    {
        return NonPyMatch::OrdinalNotDurable(vec![raw_canonical_key.to_string()]);
    }
    let Some(ck) = SymbolKey::from_canonical_string(raw_canonical_key) else {
        return NonPyMatch::InvalidCanonicalKey(format!(
            "malformed canonical_key '{raw_canonical_key}'"
        ));
    };
    if ck.has_ordinal_discriminator() {
        return NonPyMatch::OrdinalNotDurable(vec![raw_canonical_key.to_string()]);
    }
    if normalize_rel_path(&ck.rel_path) != normalize_rel_path(expected_rel_path) {
        return NonPyMatch::InvalidCanonicalKey(format!(
            "canonical_key path '{}' mismatches '{expected_rel_path}'",
            ck.rel_path
        ));
    }
    if let Some(sig_col) = expected_sig_col {
        let norm_col = sig_col.map(str::trim).filter(|s| !s.is_empty());
        if ck.sig_hash.as_deref() != norm_col {
            return NonPyMatch::InvalidCanonicalKey(format!(
                "contradictory signature metadata: canonical_key {:?} vs signature_hash {:?}",
                ck.sig_hash, norm_col
            ));
        }
    }
    let matches: Vec<NonPySymbolRef<'a>> = syms
        .iter()
        .copied()
        .filter(|sym| {
            sym.name == ck.name
                && sym.container == ck.container.as_deref()
                && sym.kind == ck.kind
                && (ck.sig_hash.is_none()
                    || sym.key.sig_hash == ck.sig_hash
                    || (sym.identity_stability == IrIdentityStability::SnapshotOrdinalOnly
                        && sym
                            .key
                            .sig_hash
                            .as_deref()
                            .and_then(|sh| sh.split_once('_').map(|(base, _)| base))
                            == ck.sig_hash.as_deref()))
        })
        .collect();
    finalize_nonpy_matches(parse_ok, matches)
}

#[cfg(any(
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java",
    feature = "lang-csharp",
    feature = "lang-c",
    feature = "lang-cpp",
    feature = "lang-bash",
    feature = "lang-kotlin",
    feature = "lang-swift"
))]
fn match_nonpy_by_hint<'a>(
    syms: &[NonPySymbolRef<'a>],
    parse_ok: bool,
    symbol_hint: Option<&str>,
    signature_hash: Option<&str>,
) -> NonPyMatch<'a> {
    let sig_col = signature_hash.map(str::trim).filter(|s| !s.is_empty());
    if sig_col.is_some_and(SymbolKey::is_ordinal_sig_hash) {
        return NonPyMatch::OrdinalNotDurable(Vec::new());
    }
    let Some(raw_sym) = symbol_hint.map(str::trim).filter(|s| !s.is_empty()) else {
        return NonPyMatch::NotFound;
    };
    let cleaned = clean_symbol_name(Some(raw_sym));
    let normalized_rust = cleaned.replace("::", ".");
    let trimmed = normalized_rust.trim_start_matches('.');
    if trimmed.is_empty() {
        return NonPyMatch::NotFound;
    }
    let (container, name) = match trimmed.rsplit_once('.') {
        Some((c, n)) => (Some(c), n),
        None => (None, trimmed),
    };
    let matches: Vec<NonPySymbolRef<'a>> = syms
        .iter()
        .copied()
        .filter(|sym| {
            sym.name == name
                && (container.is_none() || sym.container == container)
                && (sig_col.is_none() || sym.key.sig_hash.as_deref() == sig_col)
        })
        .collect();
    finalize_nonpy_matches(parse_ok, matches)
}

#[cfg(any(
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java"
))]
fn is_brace_legacy_ext(rel_path: &str) -> bool {
    let ext = Path::new(rel_path)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "mjs"
            | "cjs"
            | "js"
            | "jsx"
            | "ts"
            | "tsx"
            | "go"
            | "rs"
            | "java"
            | "kt"
            | "swift"
            | "c"
            | "cc"
            | "cpp"
    )
}

#[cfg(any(
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java"
))]
fn strip_c_style_comments_with_orig_map(source: &str) -> (String, Vec<Option<usize>>) {
    let bytes = source.as_bytes();
    let n = bytes.len();
    let mut out = Vec::with_capacity(n);
    let mut map: Vec<Option<usize>> = Vec::with_capacity(n);
    let mut i = 0usize;
    let mut quote: Option<u8> = None;

    while i < n {
        let ch = bytes[i];
        let nxt = if i + 1 < n { bytes[i + 1] } else { 0 };
        if let Some(q) = quote {
            out.push(ch);
            map.push(Some(i));
            if ch == b'\\' && i + 1 < n {
                out.push(bytes[i + 1]);
                map.push(Some(i + 1));
                i += 2;
                continue;
            }
            if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if ch == b'\'' || ch == b'"' || ch == b'`' {
            quote = Some(ch);
            out.push(ch);
            map.push(Some(i));
            i += 1;
            continue;
        }
        if ch == b'/' && nxt == b'/' {
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if ch == b'/' && nxt == b'*' {
            i += 2;
            while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
            out.push(b' ');
            map.push(None);
            continue;
        }
        out.push(ch);
        map.push(Some(i));
        i += 1;
    }
    (String::from_utf8_lossy(&out).into_owned(), map)
}

#[cfg(any(
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java"
))]
fn is_ascii_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[cfg(any(
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java"
))]
fn is_regex_ascii_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r')
}

#[cfg(any(
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java"
))]
fn skip_regex_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && is_regex_ascii_ws(bytes[i]) {
        i += 1;
    }
    i
}

#[cfg(any(
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java"
))]
fn match_kw_ws(bytes: &[u8], i: usize, kw: &[u8]) -> Option<usize> {
    if bytes.get(i..i + kw.len()) == Some(kw) {
        let after = i + kw.len();
        if after < bytes.len() && is_regex_ascii_ws(bytes[after]) {
            return Some(skip_regex_ws(bytes, after));
        }
    }
    None
}

#[cfg(any(
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java"
))]
fn find_pat1(cleaned: &str, leaf: &str) -> Option<(usize, usize)> {
    let bytes = cleaned.as_bytes();
    let leaf_b = leaf.as_bytes();
    for i in 0..bytes.len() {
        if i > 0 && is_ascii_word(bytes[i - 1]) {
            continue;
        }
        let mut p = i;
        if let Some(np) = match_kw_ws(bytes, p, b"export") {
            p = np;
        }
        if let Some(np) = match_kw_ws(bytes, p, b"default") {
            p = np;
        }
        if let Some(np) = match_kw_ws(bytes, p, b"async") {
            p = np;
        }
        let mut matched_kw = false;
        for kw in [
            b"function".as_slice(),
            b"fn".as_slice(),
            b"func".as_slice(),
            b"class".as_slice(),
            b"struct".as_slice(),
        ] {
            if let Some(np) = match_kw_ws(bytes, p, kw) {
                p = np;
                matched_kw = true;
                break;
            }
        }
        if !matched_kw {
            continue;
        }
        if bytes.get(p..p + leaf_b.len()) == Some(leaf_b) {
            let end = p + leaf_b.len();
            if end == bytes.len() || !is_ascii_word(bytes[end]) {
                return Some((i, end));
            }
        }
    }
    None
}

#[cfg(any(
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java"
))]
fn find_pat2(cleaned: &str, leaf: &str) -> Option<(usize, usize)> {
    let bytes = cleaned.as_bytes();
    let leaf_b = leaf.as_bytes();
    for i in 0..bytes.len() {
        if i > 0 && is_ascii_word(bytes[i - 1]) {
            continue;
        }
        let mut p = i;
        if let Some(np) = match_kw_ws(bytes, p, b"export") {
            p = np;
        }
        let mut matched_kw = false;
        for kw in [b"const".as_slice(), b"let".as_slice(), b"var".as_slice()] {
            if let Some(np) = match_kw_ws(bytes, p, kw) {
                p = np;
                matched_kw = true;
                break;
            }
        }
        if !matched_kw {
            continue;
        }
        if bytes.get(p..p + leaf_b.len()) == Some(leaf_b) {
            let mut end = p + leaf_b.len();
            if end < bytes.len() && is_ascii_word(bytes[end]) {
                continue;
            }
            end = skip_regex_ws(bytes, end);
            if bytes.get(end) == Some(&b'=') {
                return Some((i, end + 1));
            }
        }
    }
    None
}

#[cfg(any(
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java"
))]
fn find_pat3(cleaned: &str, leaf: &str) -> Option<(usize, usize)> {
    let bytes = cleaned.as_bytes();
    let leaf_b = leaf.as_bytes();
    for i in 0..bytes.len() {
        // Match `(?m)(?:^|[\n;{])\s*(?:public\s+|private\s+|protected\s+|static\s+|async\s+)*{leaf}\s*(?:<[^>]*>)?\s*\(`
        // preserving exact regex match start `i`.
        let mut after_anchors = [None, None];
        let mut count = 0usize;
        if i == 0 || bytes[i - 1] == b'\n' {
            after_anchors[count] = Some(i);
            count += 1;
        }
        if matches!(bytes[i], b'\n' | b';' | b'{') {
            let next_pos = i + 1;
            if count == 0 || after_anchors[0] != Some(next_pos) {
                after_anchors[count] = Some(next_pos);
                count += 1;
            }
        }
        if count == 0 {
            continue;
        }

        for after_anchor in after_anchors.into_iter().take(count).flatten() {
            let p0 = skip_regex_ws(bytes, after_anchor);
            let mut candidates = vec![p0];
            let mut cur = p0;
            loop {
                let mut adv = None;
                for kw in [
                    b"public".as_slice(),
                    b"private".as_slice(),
                    b"protected".as_slice(),
                    b"static".as_slice(),
                    b"async".as_slice(),
                ] {
                    if let Some(np) = match_kw_ws(bytes, cur, kw) {
                        adv = Some(np);
                        break;
                    }
                }
                if let Some(np) = adv {
                    candidates.push(np);
                    cur = np;
                } else {
                    break;
                }
            }
            for p in candidates.into_iter().rev() {
                if bytes.get(p..p + leaf_b.len()) != Some(leaf_b) {
                    continue;
                }
                let mut q = skip_regex_ws(bytes, p + leaf_b.len());
                if bytes.get(q) == Some(&b'<') {
                    let mut k = q + 1;
                    while k < bytes.len() && bytes[k] != b'>' {
                        k += 1;
                    }
                    if k < bytes.len() && bytes[k] == b'>' {
                        q = skip_regex_ws(bytes, k + 1);
                    } else {
                        continue;
                    }
                }
                if bytes.get(q) == Some(&b'(') {
                    return Some((i, q + 1));
                }
            }
        }
    }
    None
}

#[cfg(any(
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java"
))]
fn replay_brace_legacy_span(cleaned: &str, symbol: &str) -> Option<(usize, usize)> {
    let leaf = symbol.rsplit('.').next().unwrap_or("");
    if leaf.is_empty() {
        return None;
    }
    let (start, scan_idx) = find_pat1(cleaned, leaf)
        .or_else(|| find_pat2(cleaned, leaf))
        .or_else(|| find_pat3(cleaned, leaf))?;

    let bytes = cleaned.as_bytes();
    let n = bytes.len();
    let mut cur = scan_idx;
    while cur < n && matches!(bytes[cur], b' ' | b'\t' | b'\r' | b'\n') {
        cur += 1;
    }
    if cur < n && bytes[cur] == b'<' {
        cur = priornoesis_symbol::legacy_v1::skip_balanced_delim(cleaned, cur, b'<', b'>');
        while cur < n && matches!(bytes[cur], b' ' | b'\t' | b'\r' | b'\n') {
            cur += 1;
        }
    }
    if cur < n && bytes[cur] == b'(' {
        cur = priornoesis_symbol::legacy_v1::skip_balanced_delim(cleaned, cur, b'(', b')');
    }

    let brace_open = cleaned[cur..].find('{').map(|off| cur + off);
    let semi_pos = cleaned[cur..].find(';').map(|off| cur + off);

    if brace_open.is_none()
        || (semi_pos.is_some()
            && brace_open.is_some()
            && semi_pos.unwrap() < brace_open.unwrap()
            && cleaned[start..semi_pos.unwrap()].contains("=>"))
    {
        // Fail closed if legacy_v1 would fall back to `n.min(cur + 400)`.
        let s_pos = semi_pos?;
        return Some((start, s_pos + 1));
    }

    let mut b_open = brace_open?;
    let header_between = cleaned[cur..b_open].trim();
    if header_between.starts_with(':') && !header_between.contains("=>") {
        let after_type = priornoesis_symbol::legacy_v1::skip_balanced_delim(cleaned, b_open, b'{', b'}');
        let mut rem = after_type;
        while rem < n && matches!(bytes[rem], b' ' | b'\t' | b'\r' | b'\n') {
            rem += 1;
        }
        if rem < n && bytes[rem] == b'{' {
            b_open = rem;
        }
    }

    let end_idx = priornoesis_symbol::legacy_v1::skip_balanced_delim(cleaned, b_open, b'{', b'}');
    if end_idx == 0 || end_idx > n || bytes[end_idx - 1] != b'}' {
        return None;
    }
    Some((start, end_idx))
}

#[cfg(any(
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java"
))]
fn prove_brace_legacy_same_target(
    source_bytes: &[u8],
    symbol_hint: Option<&str>,
    saved_fp_v1: &str,
    sym: NonPySymbolRef<'_>,
    all_syms: &[NonPySymbolRef<'_>],
) -> bool {
    let Ok(source_str) = std::str::from_utf8(source_bytes) else {
        return false;
    };
    // Require unique leaf name across all extracted symbols in the file.
    if all_syms.iter().filter(|s| s.name == sym.name).count() != 1 {
        return false;
    }
    // Reject file-level or missing symbol_hint when upgrading a symbol anchor.
    let cleaned_hint = clean_symbol_name(symbol_hint);
    if cleaned_hint.is_empty() {
        return false;
    }
    let leaf = cleaned_hint.rsplit('.').next().unwrap_or("");
    if leaf.is_empty() || !leaf.bytes().all(is_ascii_word) {
        return false;
    }
    let (cleaned, map) = strip_c_style_comments_with_orig_map(source_str);
    // Exact comment-strip parity with protected legacy_v1.
    if cleaned != priornoesis_symbol::legacy_v1::strip_c_style_comments(source_str) {
        return false;
    }
    // Strict ASCII-post-comment-strip proof domain (UTF-8 inside stripped comments remains allowed).
    if !cleaned.is_ascii() {
        return false;
    }
    // Verify saved legacy fingerprint on the exact full source buffer.
    if priornoesis_symbol::legacy_v1::brace_symbol_fingerprint(source_str, &cleaned_hint).as_deref()
        != Some(saved_fp_v1)
    {
        return false;
    }
    let Some((c_start, c_end)) = replay_brace_legacy_span(&cleaned, &cleaned_hint) else {
        return false;
    };
    if c_start >= c_end || c_end > map.len() {
        return false;
    }

    // Supplementary safeguards: guard against double-stripping and boundary-context discrepancies,
    // bind the replay-selected slice's legacy hash, and prove zero earlier matches in `cleaned[..c_start]`.
    let slice = &cleaned[c_start..c_end];
    if priornoesis_symbol::legacy_v1::strip_c_style_comments(slice) != slice {
        return false;
    }
    if priornoesis_symbol::legacy_v1::brace_symbol_fingerprint(slice, &cleaned_hint).as_deref()
        != Some(saved_fp_v1)
    {
        return false;
    }
    let prefix = &cleaned[..c_start];
    if priornoesis_symbol::legacy_v1::strip_c_style_comments(prefix) != prefix {
        return false;
    }
    if priornoesis_symbol::legacy_v1::brace_symbol_fingerprint(prefix, &cleaned_hint).is_some() {
        return false;
    }

    let c_bytes = cleaned.as_bytes();
    let mut real_start = c_start;
    while real_start < c_end && is_regex_ascii_ws(c_bytes[real_start]) {
        real_start += 1;
    }
    let mut real_end_excl = c_end;
    while real_end_excl > real_start && is_regex_ascii_ws(c_bytes[real_end_excl - 1]) {
        real_end_excl -= 1;
    }
    if real_start >= real_end_excl {
        return false;
    }
    let Some(orig_start) = map[real_start] else {
        return false;
    };
    let Some(orig_end_last) = map[real_end_excl - 1] else {
        return false;
    };
    let orig_end = orig_end_last + 1;

    orig_start >= sym.header_start_byte
        && orig_start <= sym.name_start_byte
        && sym.name_end_byte <= orig_end
        && (orig_end == sym.decl_end_byte || orig_end == sym.stmt_end_byte)
}

#[cfg(feature = "lang-python")]
fn finalize_python_matches<'a>(
    extraction: &'a PythonFileExtraction,
    matches: Vec<&'a PythonSymbol>,
) -> PythonMatch<'a> {
    if matches.is_empty() {
        return if extraction.parse_status != ParseStatus::Ok {
            PythonMatch::ParseUnavailable
        } else {
            PythonMatch::NotFound
        };
    }

    if matches.len() > 1 {
        let candidates = matches
            .into_iter()
            .map(|m| m.key.to_canonical_string())
            .collect();
        return PythonMatch::Ambiguous(candidates);
    }

    let sym = matches[0];
    if sym.identity_stability == IdentityStability::SnapshotOrdinalOnly {
        return PythonMatch::OrdinalNotDurable(vec![sym.key.to_canonical_string()]);
    }
    if sym.has_parse_error || sym.fingerprint.is_none() {
        return PythonMatch::ParseUnavailable;
    }
    PythonMatch::UniqueDurable(sym)
}

#[cfg(feature = "lang-python")]
fn match_python_by_canonical_key<'a>(
    extraction: &'a PythonFileExtraction,
    expected_rel_path: &str,
    raw_canonical_key: &str,
    expected_sig_col: Option<Option<&str>>,
) -> PythonMatch<'a> {
    if expected_sig_col
        .flatten()
        .map(str::trim)
        .is_some_and(SymbolKey::is_ordinal_sig_hash)
    {
        return PythonMatch::OrdinalNotDurable(vec![raw_canonical_key.to_string()]);
    }

    let Some(ck) = SymbolKey::from_canonical_string(raw_canonical_key) else {
        return PythonMatch::InvalidCanonicalKey(format!(
            "malformed canonical_key '{raw_canonical_key}'"
        ));
    };

    if ck.has_ordinal_discriminator() {
        return PythonMatch::OrdinalNotDurable(vec![raw_canonical_key.to_string()]);
    }

    if normalize_rel_path(&ck.rel_path) != normalize_rel_path(expected_rel_path) {
        return PythonMatch::InvalidCanonicalKey(format!(
            "canonical_key path '{}' mismatches '{expected_rel_path}'",
            ck.rel_path
        ));
    }

    if let Some(sig_col) = expected_sig_col {
        let norm_col = sig_col.map(str::trim).filter(|s| !s.is_empty());
        if ck.sig_hash.as_deref() != norm_col {
            return PythonMatch::InvalidCanonicalKey(format!(
                "contradictory signature metadata: canonical_key {:?} vs signature_hash {:?}",
                ck.sig_hash, norm_col
            ));
        }
    }

    let matches: Vec<&PythonSymbol> = extraction
        .symbols
        .iter()
        .filter(|sym| {
            sym.name == ck.name
                && sym.container == ck.container
                && sym.kind == ck.kind
                && (ck.sig_hash.is_none() || sym.key.sig_hash == ck.sig_hash)
        })
        .collect();

    finalize_python_matches(extraction, matches)
}

#[cfg(feature = "lang-python")]
fn match_python_by_hint<'a>(
    extraction: &'a PythonFileExtraction,
    symbol_hint: Option<&str>,
    signature_hash: Option<&str>,
) -> PythonMatch<'a> {
    let sig_col = signature_hash.map(str::trim).filter(|s| !s.is_empty());
    if sig_col.is_some_and(SymbolKey::is_ordinal_sig_hash) {
        return PythonMatch::OrdinalNotDurable(Vec::new());
    }

    let Some(raw_sym) = symbol_hint.map(str::trim).filter(|s| !s.is_empty()) else {
        return PythonMatch::NotFound;
    };

    let cleaned = clean_symbol_name(Some(raw_sym));
    let trimmed = cleaned.trim_start_matches('.');
    if trimmed.is_empty() {
        return PythonMatch::NotFound;
    }

    let (container, name) = match trimmed.rsplit_once('.') {
        Some((c, n)) => (Some(c.to_string()), n.to_string()),
        None => (None, trimmed.to_string()),
    };

    let matches: Vec<&PythonSymbol> = extraction
        .symbols
        .iter()
        .filter(|sym| {
            sym.name == name
                && (container.is_none() || sym.container == container)
                && (sig_col.is_none() || sym.key.sig_hash.as_deref() == sig_col)
        })
        .collect();

    finalize_python_matches(extraction, matches)
}

impl UnifiedSymbolResolver {
    #[cfg(any(
        feature = "lang-typescript",
        feature = "lang-javascript",
        feature = "lang-rust",
        feature = "lang-go",
        feature = "lang-java",
        feature = "lang-csharp",
        feature = "lang-c",
        feature = "lang-cpp",
        feature = "lang-bash",
        feature = "lang-kotlin",
        feature = "lang-swift"
    ))]
    fn with_nonpy_symbols<R>(
        &self,
        rel_path: &str,
        source_bytes: &[u8],
        f: impl FnOnce(bool, &[NonPySymbolRef<'_>]) -> R,
    ) -> Option<R> {
        #[cfg(feature = "lang-typescript")]
        if Self::is_typescript_path(rel_path) {
            let ext = self.extract_ts_js_cached(rel_path, source_bytes);
            let refs: Vec<NonPySymbolRef<'_>> = ext
                .symbols
                .iter()
                .map(|s| NonPySymbolRef {
                    key: &s.key,
                    name: &s.name,
                    container: s.container.as_deref(),
                    qualified_name: &s.qualified_name,
                    kind: &s.kind,
                    start_line: s.start_line,
                    end_line: s.end_line,
                    header_start_byte: s.header_start_byte,
                    decl_end_byte: s.decl_end_byte,
                    stmt_end_byte: s.stmt_end_byte,
                    name_start_byte: s.name_start_byte,
                    name_end_byte: s.name_end_byte,
                    identity_stability: s.identity_stability,
                    has_parse_error: s.has_parse_error,
                    fingerprint: s.fingerprint.as_ref(),
                })
                .collect();
            return Some(f(ext.parse_status == TsJsParseStatus::Ok, &refs));
        }
        #[cfg(feature = "lang-javascript")]
        if Self::is_javascript_path(rel_path) {
            let ext = self.extract_ts_js_cached(rel_path, source_bytes);
            let refs: Vec<NonPySymbolRef<'_>> = ext
                .symbols
                .iter()
                .map(|s| NonPySymbolRef {
                    key: &s.key,
                    name: &s.name,
                    container: s.container.as_deref(),
                    qualified_name: &s.qualified_name,
                    kind: &s.kind,
                    start_line: s.start_line,
                    end_line: s.end_line,
                    header_start_byte: s.header_start_byte,
                    decl_end_byte: s.decl_end_byte,
                    stmt_end_byte: s.stmt_end_byte,
                    name_start_byte: s.name_start_byte,
                    name_end_byte: s.name_end_byte,
                    identity_stability: s.identity_stability,
                    has_parse_error: s.has_parse_error,
                    fingerprint: s.fingerprint.as_ref(),
                })
                .collect();
            return Some(f(ext.parse_status == TsJsParseStatus::Ok, &refs));
        }
        #[cfg(feature = "lang-rust")]
        if Self::is_rust_path(rel_path) {
            let ext = self.extract_rust_cached(rel_path, source_bytes);
            let refs: Vec<NonPySymbolRef<'_>> = ext
                .symbols
                .iter()
                .map(|s| NonPySymbolRef {
                    key: &s.key,
                    name: &s.name,
                    container: s.container.as_deref(),
                    qualified_name: &s.qualified_name,
                    kind: &s.kind,
                    start_line: s.start_line,
                    end_line: s.end_line,
                    header_start_byte: s.header_start_byte,
                    decl_end_byte: s.decl_end_byte,
                    stmt_end_byte: s.decl_end_byte,
                    name_start_byte: s.name_start_byte,
                    name_end_byte: s.name_end_byte,
                    identity_stability: s.identity_stability,
                    has_parse_error: s.has_parse_error,
                    fingerprint: s.fingerprint.as_ref(),
                })
                .collect();
            return Some(f(ext.parse_status == RustParseStatus::Ok, &refs));
        }
        #[cfg(feature = "lang-go")]
        if Self::is_go_path(rel_path) {
            let ext = self.extract_go_cached(rel_path, source_bytes);
            let refs: Vec<NonPySymbolRef<'_>> = ext
                .symbols
                .iter()
                .map(|s| NonPySymbolRef {
                    key: &s.key,
                    name: &s.name,
                    container: s.container.as_deref(),
                    qualified_name: &s.qualified_name,
                    kind: &s.kind,
                    start_line: s.start_line,
                    end_line: s.end_line,
                    header_start_byte: s.header_start_byte,
                    decl_end_byte: s.decl_end_byte,
                    stmt_end_byte: s.decl_end_byte,
                    name_start_byte: s.name_start_byte,
                    name_end_byte: s.name_end_byte,
                    identity_stability: s.identity_stability,
                    has_parse_error: s.has_parse_error,
                    fingerprint: s.fingerprint.as_ref(),
                })
                .collect();
            return Some(f(ext.parse_status == GoParseStatus::Ok, &refs));
        }
        #[cfg(feature = "lang-java")]
        if Self::is_java_path(rel_path) {
            let ext = self.extract_java_cached(rel_path, source_bytes);
            let refs: Vec<NonPySymbolRef<'_>> = ext
                .symbols
                .iter()
                .map(|s| NonPySymbolRef {
                    key: &s.key,
                    name: &s.name,
                    container: s.container.as_deref(),
                    qualified_name: &s.qualified_name,
                    kind: &s.kind,
                    start_line: s.start_line,
                    end_line: s.end_line,
                    header_start_byte: s.header_start_byte,
                    decl_end_byte: s.decl_end_byte,
                    stmt_end_byte: s.stmt_end_byte,
                    name_start_byte: s.name_start_byte,
                    name_end_byte: s.name_end_byte,
                    identity_stability: s.identity_stability,
                    has_parse_error: s.has_parse_error,
                    fingerprint: s.fingerprint.as_ref(),
                })
                .collect();
            return Some(f(ext.parse_status == JavaParseStatus::Ok, &refs));
        }
        #[cfg(feature = "lang-csharp")]
        if Self::is_csharp_path(rel_path) {
            let ext = self.extract_csharp_cached(rel_path, source_bytes);
            let refs: Vec<NonPySymbolRef<'_>> = ext
                .symbols
                .iter()
                .map(|s| NonPySymbolRef {
                    key: &s.key,
                    name: &s.name,
                    container: s.container.as_deref(),
                    qualified_name: &s.qualified_name,
                    kind: &s.kind,
                    start_line: s.start_line,
                    end_line: s.end_line,
                    header_start_byte: s.header_start_byte,
                    decl_end_byte: s.decl_end_byte,
                    stmt_end_byte: s.stmt_end_byte,
                    name_start_byte: s.name_start_byte,
                    name_end_byte: s.name_end_byte,
                    identity_stability: s.identity_stability,
                    has_parse_error: s.has_parse_error,
                    fingerprint: s.fingerprint.as_ref(),
                })
                .collect();
            return Some(f(ext.parse_status == CSharpParseStatus::Ok, &refs));
        }
        #[cfg(feature = "lang-bash")]
        if Self::is_bash_path(rel_path) && crate::scanner::is_bash_source_admitted(rel_path, source_bytes) {
            let ext = self.extract_bash_cached(rel_path, source_bytes);
            let refs: Vec<NonPySymbolRef<'_>> = ext
                .symbols
                .iter()
                .map(|s| NonPySymbolRef {
                    key: &s.key,
                    name: &s.name,
                    container: None,
                    qualified_name: &s.qualified_name,
                    kind: &s.kind,
                    start_line: s.start_line,
                    end_line: s.end_line,
                    header_start_byte: s.header_start_byte,
                    decl_end_byte: s.decl_end_byte,
                    stmt_end_byte: s.stmt_end_byte,
                    name_start_byte: s.name_start_byte,
                    name_end_byte: s.name_end_byte,
                    identity_stability: s.identity_stability,
                    has_parse_error: s.has_parse_error,
                    fingerprint: s.fingerprint.as_ref(),
                })
                .collect();
            return Some(f(ext.parse_status == BashParseStatus::Ok, &refs));
        }
        #[cfg(feature = "lang-kotlin")]
        if Self::is_kotlin_path(rel_path)
            && crate::scanner::is_kotlin_source_admitted(rel_path, source_bytes)
        {
            let ext = self.extract_kotlin_cached(rel_path, source_bytes);
            let refs: Vec<NonPySymbolRef<'_>> = ext
                .symbols
                .iter()
                .map(|s| NonPySymbolRef {
                    key: &s.symbol_key,
                    name: &s.name,
                    container: s.container.as_deref(),
                    qualified_name: &s.qualified_name,
                    kind: &s.kind,
                    start_line: s.start_line,
                    end_line: s.end_line,
                    header_start_byte: s.header_start_byte,
                    decl_end_byte: s.decl_end_byte,
                    stmt_end_byte: s.stmt_end_byte,
                    name_start_byte: s.name_start_byte,
                    name_end_byte: s.name_end_byte,
                    identity_stability: s.identity_stability,
                    has_parse_error: s.has_parse_error,
                    fingerprint: s.fingerprint.as_ref(),
                })
                .collect();
            return Some(f(ext.parse_status == KotlinParseStatus::Ok, &refs));
        }
        #[cfg(feature = "lang-swift")]
        if Self::is_swift_path(rel_path)
            && crate::scanner::is_swift_source_admitted(rel_path, source_bytes)
        {
            let ext = self.extract_swift_cached(rel_path, source_bytes);
            let refs: Vec<NonPySymbolRef<'_>> = ext
                .symbols
                .iter()
                .map(|s| NonPySymbolRef {
                    key: &s.symbol_key,
                    name: &s.name,
                    container: s.container.as_deref(),
                    qualified_name: &s.qualified_name,
                    kind: &s.kind,
                    start_line: s.start_line,
                    end_line: s.end_line,
                    header_start_byte: s.header_start_byte,
                    decl_end_byte: s.decl_end_byte,
                    stmt_end_byte: s.stmt_end_byte,
                    name_start_byte: s.name_start_byte,
                    name_end_byte: s.name_end_byte,
                    identity_stability: s.identity_stability,
                    has_parse_error: s.has_parse_error,
                    fingerprint: s.fingerprint.as_ref(),
                })
                .collect();
            return Some(f(ext.parse_status == SwiftParseStatus::Ok, &refs));
        }
        #[cfg(feature = "lang-c")]
        if Self::is_c_path(rel_path) && crate::scanner::is_c_source_admitted(rel_path, source_bytes) {
            let ext = self.extract_c_cached(rel_path, source_bytes);
            let refs: Vec<NonPySymbolRef<'_>> = ext
                .symbols
                .iter()
                .map(|s| NonPySymbolRef {
                    key: &s.key,
                    name: &s.name,
                    container: None,
                    qualified_name: &s.qualified_name,
                    kind: &s.kind,
                    start_line: s.start_line,
                    end_line: s.end_line,
                    header_start_byte: s.header_start_byte,
                    decl_end_byte: s.decl_end_byte,
                    stmt_end_byte: s.stmt_end_byte,
                    name_start_byte: s.name_start_byte,
                    name_end_byte: s.name_end_byte,
                    identity_stability: s.identity_stability,
                    has_parse_error: s.has_parse_error,
                    fingerprint: s.fingerprint.as_ref(),
                })
                .collect();
            return Some(f(ext.parse_status == CParseStatus::Ok, &refs));
        }
        #[cfg(feature = "lang-cpp")]
        if Self::is_cpp_path(rel_path) && crate::scanner::is_cpp_source_admitted(rel_path, source_bytes) {
            let ext = self.extract_cpp_cached(rel_path, source_bytes);
            let refs: Vec<NonPySymbolRef<'_>> = ext
                .symbols
                .iter()
                .map(|s| NonPySymbolRef {
                    key: &s.key,
                    name: &s.name,
                    container: s.container.as_deref(),
                    qualified_name: &s.qualified_name,
                    kind: &s.kind,
                    start_line: s.start_line,
                    end_line: s.end_line,
                    header_start_byte: 0,
                    decl_end_byte: 0,
                    stmt_end_byte: 0,
                    name_start_byte: 0,
                    name_end_byte: 0,
                    identity_stability: s.identity_stability,
                    has_parse_error: s.has_parse_error,
                    fingerprint: s.fingerprint.as_ref(),
                })
                .collect();
            return Some(f(ext.parse_status == CppParseStatus::Ok, &refs));
        }
        let _ = (rel_path, source_bytes, f);
        None
    }
}

impl SymbolResolver for UnifiedSymbolResolver {
    fn resolve(&self, code_root: &Path, key: &SymbolKey) -> Result<ResolvedSymbol, ResolveError> {
        #[cfg(feature = "lang-python")]
        if Self::is_python_path(&key.rel_path) {
            if key.has_ordinal_discriminator() {
                return Err(ResolveError::Ambiguous {
                    target: key.to_canonical_string(),
                    candidates: vec![key.to_canonical_string()],
                });
            }
            let path = code_root.join(&key.rel_path);
            if !path.is_file() {
                return Err(ResolveError::NotFound(key.rel_path.clone()));
            }
            let bytes =
                std::fs::read(&path).map_err(|e| ResolveError::Unavailable(e.to_string()))?;
            let extraction = self.extract_cached(&key.rel_path, &bytes);
            let ckey_str = key.to_canonical_string();
            return match match_python_by_canonical_key(
                &extraction,
                &key.rel_path,
                &ckey_str,
                Some(key.sig_hash.as_deref()),
            ) {
                PythonMatch::UniqueDurable(sym) => Ok(ResolvedSymbol {
                    key: sym.key.clone(),
                    start_line: sym.start_line,
                    end_line: sym.end_line,
                }),
                PythonMatch::Ambiguous(candidates) | PythonMatch::OrdinalNotDurable(candidates) => {
                    Err(ResolveError::Ambiguous {
                        target: ckey_str,
                        candidates,
                    })
                }
                PythonMatch::InvalidCanonicalKey(msg) => Err(ResolveError::Unavailable(msg)),
                PythonMatch::ParseUnavailable => Err(ResolveError::Unavailable(format!(
                    "parse_error in {}",
                    key.rel_path
                ))),
                PythonMatch::NotFound => Err(ResolveError::NotFound(ckey_str)),
            };
        }
        #[cfg(any(
            feature = "lang-typescript",
            feature = "lang-javascript",
            feature = "lang-rust",
            feature = "lang-go",
            feature = "lang-java",
            feature = "lang-csharp",
            feature = "lang-c",
            feature = "lang-cpp",
            feature = "lang-bash",
            feature = "lang-kotlin",
            feature = "lang-swift"
        ))]
        if Self::is_typescript_path(&key.rel_path)
            || Self::is_javascript_path(&key.rel_path)
            || Self::is_rust_path(&key.rel_path)
            || Self::is_go_path(&key.rel_path)
            || Self::is_java_path(&key.rel_path)
            || Self::is_csharp_path(&key.rel_path)
            || Self::is_c_path(&key.rel_path)
            || Self::is_cpp_path(&key.rel_path)
            || Self::is_bash_path(&key.rel_path)
            || Self::is_kotlin_path(&key.rel_path)
            || Self::is_swift_path(&key.rel_path)
        {
            if key.has_ordinal_discriminator() {
                return Err(ResolveError::Ambiguous {
                    target: key.to_canonical_string(),
                    candidates: vec![key.to_canonical_string()],
                });
            }
            let path = code_root.join(&key.rel_path);
            if path.is_file() {
                let bytes =
                    std::fs::read(&path).map_err(|e| ResolveError::Unavailable(e.to_string()))?;
                let ckey_str = key.to_canonical_string();
                if let Some(res) = self.with_nonpy_symbols(&key.rel_path, &bytes, |parse_ok, syms| {
                    match match_nonpy_by_canonical_key(
                        syms,
                        parse_ok,
                        &key.rel_path,
                        &ckey_str,
                        Some(key.sig_hash.as_deref()),
                    ) {
                        NonPyMatch::UniqueDurable(sym) => Ok(ResolvedSymbol {
                            key: sym.key.clone(),
                            start_line: sym.start_line,
                            end_line: sym.end_line,
                        }),
                        NonPyMatch::Ambiguous(candidates)
                        | NonPyMatch::OrdinalNotDurable(candidates) => Err(ResolveError::Ambiguous {
                            target: ckey_str.clone(),
                            candidates,
                        }),
                        NonPyMatch::InvalidCanonicalKey(msg) => Err(ResolveError::Unavailable(msg)),
                        NonPyMatch::ParseUnavailable => Err(ResolveError::Unavailable(format!(
                            "parse_error in {}",
                            key.rel_path
                        ))),
                        NonPyMatch::NotFound => Err(ResolveError::NotFound(ckey_str.clone())),
                    }
                }) {
                    return res;
                }
            } else {
                return Err(ResolveError::NotFound(key.rel_path.clone()));
            }
        }
        self.legacy.resolve(code_root, key)
    }

    fn fingerprint(&self, key: &SymbolKey, source_bytes: &[u8]) -> Result<Fingerprint, ResolveError> {
        #[cfg(feature = "lang-python")]
        if Self::is_python_path(&key.rel_path) {
            if key.has_ordinal_discriminator() {
                return Err(ResolveError::Ambiguous {
                    target: key.to_canonical_string(),
                    candidates: vec![key.to_canonical_string()],
                });
            }
            let extraction = self.extract_cached(&key.rel_path, source_bytes);
            let ckey_str = key.to_canonical_string();
            return match match_python_by_canonical_key(
                &extraction,
                &key.rel_path,
                &ckey_str,
                Some(key.sig_hash.as_deref()),
            ) {
                PythonMatch::UniqueDurable(sym) => sym.fingerprint.clone().ok_or_else(|| {
                    ResolveError::Unavailable(format!("parse_error in {ckey_str}"))
                }),
                PythonMatch::Ambiguous(candidates) | PythonMatch::OrdinalNotDurable(candidates) => {
                    Err(ResolveError::Ambiguous {
                        target: ckey_str,
                        candidates,
                    })
                }
                PythonMatch::InvalidCanonicalKey(msg) => Err(ResolveError::Unavailable(msg)),
                PythonMatch::ParseUnavailable => Err(ResolveError::Unavailable(format!(
                    "parse_error in {}",
                    key.rel_path
                ))),
                PythonMatch::NotFound => Err(ResolveError::NotFound(ckey_str)),
            };
        }
        #[cfg(any(
            feature = "lang-typescript",
            feature = "lang-javascript",
            feature = "lang-rust",
            feature = "lang-go",
            feature = "lang-java",
            feature = "lang-csharp",
            feature = "lang-c",
            feature = "lang-cpp",
            feature = "lang-bash",
            feature = "lang-kotlin",
            feature = "lang-swift"
        ))]
        if Self::is_typescript_path(&key.rel_path)
            || Self::is_javascript_path(&key.rel_path)
            || Self::is_rust_path(&key.rel_path)
            || Self::is_go_path(&key.rel_path)
            || Self::is_java_path(&key.rel_path)
            || Self::is_csharp_path(&key.rel_path)
            || Self::is_c_path(&key.rel_path)
            || Self::is_cpp_path(&key.rel_path)
            || Self::is_bash_path(&key.rel_path)
            || Self::is_kotlin_path(&key.rel_path)
            || Self::is_swift_path(&key.rel_path)
        {
            if key.has_ordinal_discriminator() {
                return Err(ResolveError::Ambiguous {
                    target: key.to_canonical_string(),
                    candidates: vec![key.to_canonical_string()],
                });
            }
            let ckey_str = key.to_canonical_string();
            if let Some(res) =
                self.with_nonpy_symbols(&key.rel_path, source_bytes, |parse_ok, syms| {
                    match match_nonpy_by_canonical_key(
                        syms,
                        parse_ok,
                        &key.rel_path,
                        &ckey_str,
                        Some(key.sig_hash.as_deref()),
                    ) {
                        NonPyMatch::UniqueDurable(sym) => sym.fingerprint.cloned().ok_or_else(|| {
                            ResolveError::Unavailable(format!("parse_error in {ckey_str}"))
                        }),
                        NonPyMatch::Ambiguous(candidates)
                        | NonPyMatch::OrdinalNotDurable(candidates) => Err(ResolveError::Ambiguous {
                            target: ckey_str.clone(),
                            candidates,
                        }),
                        NonPyMatch::InvalidCanonicalKey(msg) => Err(ResolveError::Unavailable(msg)),
                        NonPyMatch::ParseUnavailable => Err(ResolveError::Unavailable(format!(
                            "parse_error in {}",
                            key.rel_path
                        ))),
                        NonPyMatch::NotFound => Err(ResolveError::NotFound(ckey_str.clone())),
                    }
                })
            {
                return res;
            }
        }
        self.legacy.fingerprint(key, source_bytes)
    }
}

impl AnchorResolver for UnifiedSymbolResolver {
    fn build_anchor_from_bytes(
        &self,
        rel_path: &str,
        source_bytes: &[u8],
        symbol_hint: Option<&str>,
    ) -> Result<ResolvedAnchorSpec, ResolveError> {
        let cleaned = clean_symbol_name(symbol_hint);
        if cleaned.is_empty() {
            return self.legacy.build_anchor_from_bytes(rel_path, source_bytes, None);
        }

        #[cfg(feature = "lang-python")]
        if Self::is_python_path(rel_path) {
            let extraction = self.extract_cached(rel_path, source_bytes);
            let matched = if cleaned.contains("::") {
                match_python_by_canonical_key(&extraction, rel_path, &cleaned, None)
            } else {
                match_python_by_hint(&extraction, Some(&cleaned), None)
            };
            return match matched {
                PythonMatch::UniqueDurable(sym) => {
                    let fp_v2_str = sym
                        .fingerprint
                        .as_ref()
                        .ok_or_else(|| {
                            ResolveError::Unavailable(format!(
                                "missing AST-v2 fingerprint for {}",
                                sym.key.to_canonical_string()
                            ))
                        })?
                        .as_storage_string();
                    if !self.is_ast_v2_compatible(&fp_v2_str) {
                        return Err(ResolveError::Unavailable(format!(
                            "incompatible AST-v2 metadata '{fp_v2_str}'"
                        )));
                    }
                    // Compute legacy fingerprint from the EXACT same verified source buffer.
                    let fp_v1_legacy = self
                        .legacy
                        .compute_bytes_fingerprint(
                            Path::new(rel_path),
                            source_bytes,
                            Some(&sym.qualified_name),
                        )
                        .ok()
                        .and_then(|(fp, _)| fp);
                    Ok(ResolvedAnchorSpec {
                        symbol_name: Some(sym.qualified_name.clone()),
                        canonical_key: Some(sym.key.to_canonical_string()),
                        signature_hash: sym.key.sig_hash.clone(),
                        fp_v1_legacy,
                        fp_v2_ast: Some(fp_v2_str),
                    })
                }
                PythonMatch::Ambiguous(candidates) => Err(ResolveError::Ambiguous {
                    target: cleaned,
                    candidates,
                }),
                PythonMatch::OrdinalNotDurable(candidates) => Err(ResolveError::Ambiguous {
                    target: format!(
                        "snapshot-local ordinal identity is not durable for '{cleaned}'"
                    ),
                    candidates,
                }),
                PythonMatch::InvalidCanonicalKey(msg) => Err(ResolveError::Unavailable(msg)),
                PythonMatch::ParseUnavailable => Err(ResolveError::Unavailable(format!(
                    "parse_error while resolving '{cleaned}' in {rel_path}"
                ))),
                PythonMatch::NotFound => Err(ResolveError::NotFound(cleaned)),
            };
        }

        #[cfg(any(
            feature = "lang-typescript",
            feature = "lang-javascript",
            feature = "lang-rust",
            feature = "lang-go",
            feature = "lang-java",
            feature = "lang-csharp",
            feature = "lang-c",
            feature = "lang-cpp",
            feature = "lang-bash",
            feature = "lang-kotlin",
            feature = "lang-swift"
        ))]
        if let Some(res) = self.with_nonpy_symbols(rel_path, source_bytes, |parse_ok, syms| {
            let matched = if cleaned.contains("::")
                && (!(Self::is_rust_path(rel_path) || Self::is_cpp_path(rel_path))
                    || cleaned.contains('#'))
            {
                match_nonpy_by_canonical_key(syms, parse_ok, rel_path, &cleaned, None)
            } else {
                match_nonpy_by_hint(syms, parse_ok, Some(&cleaned), None)
            };
            match matched {
                NonPyMatch::UniqueDurable(sym) => {
                    let fp_v2_str = sym
                        .fingerprint
                        .ok_or_else(|| {
                            ResolveError::Unavailable(format!(
                                "missing AST-v2 fingerprint for {}",
                                sym.key.to_canonical_string()
                            ))
                        })?
                        .as_storage_string();
                    if !self.is_ast_v2_compatible(&fp_v2_str) {
                        return Err(ResolveError::Unavailable(format!(
                            "incompatible AST-v2 metadata '{fp_v2_str}'"
                        )));
                    }
                    let fp_v1_legacy = self
                        .legacy
                        .compute_bytes_fingerprint(
                            Path::new(rel_path),
                            source_bytes,
                            Some(sym.qualified_name),
                        )
                        .ok()
                        .and_then(|(fp, _)| fp);
                    Ok(ResolvedAnchorSpec {
                        symbol_name: Some(sym.qualified_name.to_string()),
                        canonical_key: Some(sym.key.to_canonical_string()),
                        signature_hash: sym.key.sig_hash.clone(),
                        fp_v1_legacy,
                        fp_v2_ast: Some(fp_v2_str),
                    })
                }
                NonPyMatch::Ambiguous(candidates) => Err(ResolveError::Ambiguous {
                    target: cleaned.clone(),
                    candidates,
                }),
                NonPyMatch::OrdinalNotDurable(candidates) => Err(ResolveError::Ambiguous {
                    target: format!(
                        "snapshot-local ordinal identity is not durable for '{cleaned}'"
                    ),
                    candidates,
                }),
                NonPyMatch::InvalidCanonicalKey(msg) => Err(ResolveError::Unavailable(msg)),
                NonPyMatch::ParseUnavailable => Err(ResolveError::Unavailable(format!(
                    "parse_error while resolving '{cleaned}' in {rel_path}"
                ))),
                NonPyMatch::NotFound => Err(ResolveError::NotFound(cleaned.clone())),
            }
        }) {
            return res;
        }

        self.legacy
            .build_anchor_from_bytes(rel_path, source_bytes, Some(&cleaned))
    }

    fn verify_anchor_bytes(
        &self,
        input: &AnchorVerifyInput<'_>,
        source_bytes: &[u8],
    ) -> AnchorVerification {
        // Priority 4: Never treat ordinal discriminators as durable identity.
        if input
            .signature_hash
            .map(str::trim)
            .is_some_and(SymbolKey::is_ordinal_sig_hash)
            || input
                .canonical_key
                .and_then(SymbolKey::from_canonical_string)
                .is_some_and(|k| k.has_ordinal_discriminator())
        {
            return AnchorVerification {
                state: AnchorState::AmbiguousTarget,
                upgrade: None,
            };
        }

        if let Some(saved_v2) = input.fp_v2_ast.map(str::trim).filter(|s| !s.is_empty()) {
            // Priority 5: Enforce AST-v2 version compatibility + expected path language on read (no silent downgrade).
            #[cfg(any(
                feature = "lang-python",
                feature = "lang-typescript",
                feature = "lang-javascript",
                feature = "lang-rust",
                feature = "lang-go",
                feature = "lang-java",
                feature = "lang-csharp",
                feature = "lang-c",
                feature = "lang-cpp",
                feature = "lang-bash",
                feature = "lang-kotlin",
                feature = "lang-swift"
            ))]
            let lang_matches_path = Self::resolver_ast_v2_lang_for_path(input.rel_path)
                .is_some_and(|exp| saved_v2.starts_with(&format!("ast-v2:{exp}:")));
            #[cfg(not(any(
                feature = "lang-python",
                feature = "lang-typescript",
                feature = "lang-javascript",
                feature = "lang-rust",
                feature = "lang-go",
                feature = "lang-java",
                feature = "lang-csharp",
                feature = "lang-c",
                feature = "lang-cpp",
                feature = "lang-bash",
                feature = "lang-kotlin",
                feature = "lang-swift"
            )))]
            let lang_matches_path = Self::expected_ast_v2_lang_for_path(input.rel_path)
                .is_some_and(|exp| saved_v2.starts_with(&format!("ast-v2:{exp}:")));
            if !lang_matches_path || !self.is_ast_v2_compatible(saved_v2) {
                return AnchorVerification {
                    state: AnchorState::VerificationUnavailable,
                    upgrade: None,
                };
            }
            #[cfg(feature = "lang-python")]
            if Self::is_python_path(input.rel_path) {
                let extraction = self.extract_cached(input.rel_path, source_bytes);
                let matched = match input.canonical_key {
                    Some(raw_ck) => match_python_by_canonical_key(
                        &extraction,
                        input.rel_path,
                        raw_ck,
                        Some(input.signature_hash),
                    ),
                    None => {
                        let hint = input.symbol_name.map(str::trim).unwrap_or("");
                        if hint.contains("::") {
                            match_python_by_canonical_key(
                                &extraction,
                                input.rel_path,
                                hint,
                                Some(input.signature_hash),
                            )
                        } else {
                            match_python_by_hint(
                                &extraction,
                                input.symbol_name,
                                input.signature_hash,
                            )
                        }
                    }
                };
                let state = match matched {
                    PythonMatch::UniqueDurable(sym) => {
                        let cur_v2 = sym.fingerprint.as_ref().map(Fingerprint::as_storage_string);
                        if cur_v2.as_deref() == Some(saved_v2) {
                            AnchorState::AnchorUnchanged
                        } else {
                            AnchorState::CodeModifiedSinceSaved
                        }
                    }
                    PythonMatch::Ambiguous(_) | PythonMatch::OrdinalNotDurable(_) => {
                        AnchorState::AmbiguousTarget
                    }
                    PythonMatch::InvalidCanonicalKey(_) | PythonMatch::ParseUnavailable => {
                        AnchorState::VerificationUnavailable
                    }
                    PythonMatch::NotFound => AnchorState::CodeModifiedSinceSaved,
                };
                return AnchorVerification {
                    state,
                    upgrade: None,
                };
            }
            #[cfg(any(
                feature = "lang-typescript",
                feature = "lang-javascript",
                feature = "lang-rust",
                feature = "lang-go",
                feature = "lang-java",
                feature = "lang-csharp",
                feature = "lang-c",
                feature = "lang-cpp",
                feature = "lang-bash",
                feature = "lang-kotlin",
                feature = "lang-swift"
            ))]
            if let Some(res) =
                self.with_nonpy_symbols(input.rel_path, source_bytes, |parse_ok, syms| {
                    let matched = match input.canonical_key {
                        Some(raw_ck) => match_nonpy_by_canonical_key(
                            syms,
                            parse_ok,
                            input.rel_path,
                            raw_ck,
                            Some(input.signature_hash),
                        ),
                        None => {
                            let hint = input.symbol_name.map(str::trim).unwrap_or("");
                            if hint.contains('#') && hint.contains("::") {
                                match_nonpy_by_canonical_key(
                                    syms,
                                    parse_ok,
                                    input.rel_path,
                                    hint,
                                    Some(input.signature_hash),
                                )
                            } else {
                                match_nonpy_by_hint(
                                    syms,
                                    parse_ok,
                                    input.symbol_name,
                                    input.signature_hash,
                                )
                            }
                        }
                    };
                    let state = match matched {
                        NonPyMatch::UniqueDurable(sym) => {
                            let cur_v2 =
                                sym.fingerprint.map(Fingerprint::as_storage_string);
                            if cur_v2.as_deref() == Some(saved_v2) {
                                AnchorState::AnchorUnchanged
                            } else {
                                AnchorState::CodeModifiedSinceSaved
                            }
                        }
                        NonPyMatch::Ambiguous(_) | NonPyMatch::OrdinalNotDurable(_) => {
                            AnchorState::AmbiguousTarget
                        }
                        NonPyMatch::InvalidCanonicalKey(_) | NonPyMatch::ParseUnavailable => {
                            AnchorState::VerificationUnavailable
                        }
                        NonPyMatch::NotFound => AnchorState::CodeModifiedSinceSaved,
                    };
                    AnchorVerification {
                        state,
                        upgrade: None,
                    }
                })
            {
                return res;
            }
            return AnchorVerification {
                state: AnchorState::VerificationUnavailable,
                upgrade: None,
            };
        }

        // Priority 2: Legacy Python anchor verification + single-buffer AST-v2 upgrade.
        #[cfg(feature = "lang-python")]
        if Self::is_python_path(input.rel_path)
            && (input.canonical_key.is_some()
                || input
                    .symbol_name
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty()))
        {
            let legacy_state = self.legacy.verify_anchor(
                Path::new(input.rel_path),
                Some(source_bytes),
                input.symbol_name,
                input.fp_v1_legacy,
            );
            if legacy_state != AnchorState::AnchorUnchanged {
                return AnchorVerification {
                    state: legacy_state,
                    upgrade: None,
                };
            }
            let extraction = self.extract_cached(input.rel_path, source_bytes);
            let matched = match input.canonical_key {
                Some(raw_ck) => match_python_by_canonical_key(
                    &extraction,
                    input.rel_path,
                    raw_ck,
                    Some(input.signature_hash),
                ),
                None => {
                    let hint = input.symbol_name.map(str::trim).unwrap_or("");
                    if hint.contains("::") {
                        match_python_by_canonical_key(
                            &extraction,
                            input.rel_path,
                            hint,
                            Some(input.signature_hash),
                        )
                    } else {
                        match_python_by_hint(
                            &extraction,
                            input.symbol_name,
                            input.signature_hash,
                        )
                    }
                }
            };
            return match matched {
                PythonMatch::UniqueDurable(sym) => {
                    let Some(fp_v2_str) =
                        sym.fingerprint.as_ref().map(Fingerprint::as_storage_string)
                    else {
                        return AnchorVerification {
                            state: AnchorState::VerificationUnavailable,
                            upgrade: None,
                        };
                    };
                    if !self.is_ast_v2_compatible(&fp_v2_str) {
                        return AnchorVerification {
                            state: AnchorState::VerificationUnavailable,
                            upgrade: None,
                        };
                    }
                    AnchorVerification {
                        state: AnchorState::AnchorUnchanged,
                        upgrade: Some(AnchorUpgrade {
                            canonical_key: sym.key.to_canonical_string(),
                            signature_hash: sym.key.sig_hash.clone(),
                            fp_v2_ast: fp_v2_str,
                        }),
                    }
                }
                PythonMatch::Ambiguous(_) | PythonMatch::OrdinalNotDurable(_) => {
                    AnchorVerification {
                        state: AnchorState::AmbiguousTarget,
                        upgrade: None,
                    }
                }
                PythonMatch::InvalidCanonicalKey(_)
                | PythonMatch::ParseUnavailable
                | PythonMatch::NotFound => AnchorVerification {
                    state: AnchorState::VerificationUnavailable,
                    upgrade: None,
                },
            };
        }

        // Priority 2b: Legacy TS/JS/Rust/Go/Java anchor verification + R1 exact-byte-offset same-target proof.
        #[cfg(any(
            feature = "lang-typescript",
            feature = "lang-javascript",
            feature = "lang-rust",
            feature = "lang-go",
            feature = "lang-java"
        ))]
        if (Self::is_typescript_path(input.rel_path)
            || Self::is_javascript_path(input.rel_path)
            || Self::is_rust_path(input.rel_path)
            || Self::is_go_path(input.rel_path)
            || Self::is_java_path(input.rel_path))
            && (input.canonical_key.is_some()
                || input
                    .symbol_name
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty()))
        {
            if let Some(res) =
                self.with_nonpy_symbols(input.rel_path, source_bytes, |parse_ok, syms| {
                    // Check 1: Legacy fingerprint must be LegacySha1 and extension in brace-legacy set (not .mts/.cts)
                    let Some(saved_fp_v1) = input
                        .fp_v1_legacy
                        .map(str::trim)
                        .filter(|s| Fingerprint::classify_raw(s) == FingerprintKind::LegacySha1)
                    else {
                        return AnchorVerification {
                            state: AnchorState::VerificationUnavailable,
                            upgrade: None,
                        };
                    };
                    if !is_brace_legacy_ext(input.rel_path) {
                        return AnchorVerification {
                            state: AnchorState::VerificationUnavailable,
                            upgrade: None,
                        };
                    }
                    // Check 2: Legacy verify on exact same buffer
                    let legacy_state = self.legacy.verify_anchor(
                        Path::new(input.rel_path),
                        Some(source_bytes),
                        input.symbol_name,
                        input.fp_v1_legacy,
                    );
                    if legacy_state != AnchorState::AnchorUnchanged {
                        return AnchorVerification {
                            state: legacy_state,
                            upgrade: None,
                        };
                    }
                    // Check 3: Resolve AST-v2 target + validate metadata consistency
                    let matched = match input.canonical_key {
                        Some(raw_ck) => match_nonpy_by_canonical_key(
                            syms,
                            parse_ok,
                            input.rel_path,
                            raw_ck,
                            Some(input.signature_hash),
                        ),
                        None => {
                            let hint = input.symbol_name.map(str::trim).unwrap_or("");
                            if hint.contains('#') && hint.contains("::") {
                                match_nonpy_by_canonical_key(
                                    syms,
                                    parse_ok,
                                    input.rel_path,
                                    hint,
                                    Some(input.signature_hash),
                                )
                            } else {
                                match_nonpy_by_hint(
                                    syms,
                                    parse_ok,
                                    input.symbol_name,
                                    input.signature_hash,
                                )
                            }
                        }
                    };
                    match matched {
                        NonPyMatch::UniqueDurable(sym) => {
                            if sym.kind == "overload_decl" {
                                return AnchorVerification {
                                    state: AnchorState::VerificationUnavailable,
                                    upgrade: None,
                                };
                            }
                            let Some(fp_v2_str) = sym.fingerprint.map(Fingerprint::as_storage_string)
                            else {
                                return AnchorVerification {
                                    state: AnchorState::VerificationUnavailable,
                                    upgrade: None,
                                };
                            };
                            if !self.is_ast_v2_compatible(&fp_v2_str) {
                                return AnchorVerification {
                                    state: AnchorState::VerificationUnavailable,
                                    upgrade: None,
                                };
                            }
                            // Check 4: R1 exact original-byte-offset same-target proof
                            if !prove_brace_legacy_same_target(
                                source_bytes,
                                input.symbol_name,
                                saved_fp_v1,
                                sym,
                                syms,
                            ) {
                                return AnchorVerification {
                                    state: AnchorState::VerificationUnavailable,
                                    upgrade: None,
                                };
                            }
                            AnchorVerification {
                                state: AnchorState::AnchorUnchanged,
                                upgrade: Some(AnchorUpgrade {
                                    canonical_key: sym.key.to_canonical_string(),
                                    signature_hash: sym.key.sig_hash.clone(),
                                    fp_v2_ast: fp_v2_str,
                                }),
                            }
                        }
                        NonPyMatch::Ambiguous(_) | NonPyMatch::OrdinalNotDurable(_) => {
                            AnchorVerification {
                                state: AnchorState::AmbiguousTarget,
                                upgrade: None,
                            }
                        }
                        NonPyMatch::InvalidCanonicalKey(_)
                        | NonPyMatch::ParseUnavailable
                        | NonPyMatch::NotFound => AnchorVerification {
                            state: AnchorState::VerificationUnavailable,
                            upgrade: None,
                        },
                    }
                })
            {
                return res;
            }
        }

        self.legacy.verify_anchor_bytes(input, source_bytes)
    }

    fn is_ast_v2_compatible(&self, raw_fp_v2: &str) -> bool {
        #[cfg(any(
            feature = "lang-python",
            feature = "lang-typescript",
            feature = "lang-javascript",
            feature = "lang-rust",
            feature = "lang-go",
            feature = "lang-java",
            feature = "lang-csharp",
            feature = "lang-c",
            feature = "lang-cpp",
            feature = "lang-bash",
            feature = "lang-kotlin",
            feature = "lang-swift"
        ))]
        {
            #[cfg(feature = "lang-python")]
            if ast_v2_metadata_compatible(
                raw_fp_v2,
                "python",
                AST_V2_NORMALIZER_VER,
                PYTHON_GRAMMAR_EPOCH,
            ) {
                return true;
            }
            #[cfg(feature = "lang-typescript")]
            if ast_v2_metadata_compatible(
                raw_fp_v2,
                "typescript",
                AST_V2_NORMALIZER_VER,
                TYPESCRIPT_GRAMMAR_EPOCH,
            ) {
                return true;
            }
            #[cfg(feature = "lang-javascript")]
            if ast_v2_metadata_compatible(
                raw_fp_v2,
                "javascript",
                AST_V2_NORMALIZER_VER,
                JAVASCRIPT_GRAMMAR_EPOCH,
            ) {
                return true;
            }
            #[cfg(feature = "lang-rust")]
            if ast_v2_metadata_compatible(
                raw_fp_v2,
                "rust",
                AST_V2_NORMALIZER_VER,
                RUST_GRAMMAR_EPOCH,
            ) {
                return true;
            }
            #[cfg(feature = "lang-go")]
            if ast_v2_metadata_compatible(
                raw_fp_v2,
                "go",
                AST_V2_NORMALIZER_VER,
                GO_GRAMMAR_EPOCH,
            ) {
                return true;
            }
            #[cfg(feature = "lang-java")]
            if ast_v2_metadata_compatible(
                raw_fp_v2,
                "java",
                AST_V2_NORMALIZER_VER,
                JAVA_GRAMMAR_EPOCH,
            ) {
                return true;
            }
            #[cfg(feature = "lang-csharp")]
            if ast_v2_metadata_compatible(
                raw_fp_v2,
                "csharp",
                AST_V2_NORMALIZER_VER,
                CSHARP_GRAMMAR_EPOCH,
            ) {
                return true;
            }
            #[cfg(feature = "lang-bash")]
            if ast_v2_metadata_compatible(
                raw_fp_v2,
                "bash",
                AST_V2_NORMALIZER_VER,
                BASH_GRAMMAR_EPOCH,
            ) {
                return true;
            }
            #[cfg(feature = "lang-kotlin")]
            if ast_v2_metadata_compatible(
                raw_fp_v2,
                "kotlin",
                AST_V2_NORMALIZER_VER,
                KOTLIN_GRAMMAR_EPOCH,
            ) {
                return true;
            }
            #[cfg(feature = "lang-swift")]
            if ast_v2_metadata_compatible(
                raw_fp_v2,
                "swift",
                AST_V2_NORMALIZER_VER,
                SWIFT_GRAMMAR_EPOCH,
            ) {
                return true;
            }
            #[cfg(feature = "lang-c")]
            if ast_v2_metadata_compatible(
                raw_fp_v2,
                "c",
                AST_V2_NORMALIZER_VER,
                C_GRAMMAR_EPOCH,
            ) {
                return true;
            }
            #[cfg(feature = "lang-cpp")]
            if ast_v2_metadata_compatible(
                raw_fp_v2,
                "cpp",
                AST_V2_NORMALIZER_VER,
                CPP_GRAMMAR_EPOCH,
            ) {
                return true;
            }
            let _ = raw_fp_v2;
            false
        }
        #[cfg(not(any(
            feature = "lang-python",
            feature = "lang-typescript",
            feature = "lang-javascript",
            feature = "lang-rust",
            feature = "lang-go",
            feature = "lang-java",
            feature = "lang-csharp",
            feature = "lang-c",
            feature = "lang-cpp",
            feature = "lang-bash",
            feature = "lang-kotlin",
            feature = "lang-swift"
        )))]
        {
            let _ = raw_fp_v2;
            false
        }
    }

    fn matches_relocation_candidate(
        &self,
        input: &AnchorVerifyInput<'_>,
        candidate_rel_path: &str,
        candidate_bytes: &[u8],
    ) -> Option<Option<String>> {
        #[cfg(feature = "lang-python")]
        if Self::is_python_path(candidate_rel_path) {
            if let Some(saved_v2) = input.fp_v2_ast.map(str::trim).filter(|s| !s.is_empty()) {
                if !self.is_ast_v2_compatible(saved_v2) {
                    return None;
                }
                let extraction = self.extract_cached(candidate_rel_path, candidate_bytes);
                if let Some(raw_ck) = input.canonical_key {
                    let ck = SymbolKey::from_canonical_string(raw_ck)?;
                    if ck.has_ordinal_discriminator() {
                        return None;
                    }
                    let norm_sig = input
                        .signature_hash
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    if ck.sig_hash.as_deref() != norm_sig {
                        return None;
                    }
                    let matches: Vec<&PythonSymbol> = extraction
                        .symbols
                        .iter()
                        .filter(|s| {
                            s.identity_stability == IdentityStability::DurableCanonical
                                && !s.has_parse_error
                                && s.name == ck.name
                                && s.container == ck.container
                                && s.kind == ck.kind
                                && (ck.sig_hash.is_none() || s.key.sig_hash == ck.sig_hash)
                                && s.fingerprint
                                    .as_ref()
                                    .map(Fingerprint::as_storage_string)
                                    .as_deref()
                                    == Some(saved_v2)
                        })
                        .collect();
                    if matches.len() == 1 {
                        return Some(Some(matches[0].key.to_canonical_string()));
                    }
                    return None;
                }

                let target_sym = input
                    .symbol_name
                    .map(|s| clean_symbol_name(Some(s)))
                    .filter(|s| !s.is_empty());
                let matches: Vec<&PythonSymbol> = extraction
                    .symbols
                    .iter()
                    .filter(|s| {
                        s.identity_stability == IdentityStability::DurableCanonical
                            && !s.has_parse_error
                            && s.fingerprint
                                .as_ref()
                                .map(Fingerprint::as_storage_string)
                                .as_deref()
                                == Some(saved_v2)
                            && target_sym.as_ref().is_none_or(|t| {
                                s.qualified_name == *t
                                    || s.name == t.rsplit('.').next().unwrap_or(t)
                            })
                    })
                    .collect();
                if matches.len() == 1 {
                    return Some(Some(matches[0].key.to_canonical_string()));
                }
                return None;
            }
        }
        #[cfg(any(
            feature = "lang-typescript",
            feature = "lang-javascript",
            feature = "lang-rust",
            feature = "lang-go",
            feature = "lang-java",
            feature = "lang-csharp",
            feature = "lang-c",
            feature = "lang-cpp",
            feature = "lang-bash",
            feature = "lang-kotlin",
            feature = "lang-swift"
        ))]
        if !Self::is_python_path(candidate_rel_path) {
            if let Some(saved_v2) = input.fp_v2_ast.map(str::trim).filter(|s| !s.is_empty()) {
                let lang_matches_path = Self::resolver_ast_v2_lang_for_path(candidate_rel_path)
                    .is_some_and(|exp| saved_v2.starts_with(&format!("ast-v2:{exp}:")));
                if !lang_matches_path || !self.is_ast_v2_compatible(saved_v2) {
                    return None;
                }
                if let Some(res) =
                    self.with_nonpy_symbols(candidate_rel_path, candidate_bytes, |_, syms| {
                        if let Some(raw_ck) = input.canonical_key {
                            let ck = SymbolKey::from_canonical_string(raw_ck)?;
                            if ck.has_ordinal_discriminator() {
                                return None;
                            }
                            let norm_sig = input
                                .signature_hash
                                .map(str::trim)
                                .filter(|s| !s.is_empty());
                            if ck.sig_hash.as_deref() != norm_sig {
                                return None;
                            }
                            let matches: Vec<NonPySymbolRef<'_>> = syms
                                .iter()
                                .copied()
                                .filter(|s| {
                                    s.identity_stability == IrIdentityStability::DurableCanonical
                                        && !s.has_parse_error
                                        && s.name == ck.name
                                        && s.container == ck.container.as_deref()
                                        && s.kind == ck.kind
                                        && (ck.sig_hash.is_none() || s.key.sig_hash == ck.sig_hash)
                                        && s.fingerprint
                                            .map(Fingerprint::as_storage_string)
                                            .as_deref()
                                            == Some(saved_v2)
                                })
                                .collect();
                            if matches.len() == 1 {
                                return Some(Some(matches[0].key.to_canonical_string()));
                            }
                            return None;
                        }
                        let target_sym = input
                            .symbol_name
                            .map(|s| clean_symbol_name(Some(s)))
                            .filter(|s| !s.is_empty());
                        let matches: Vec<NonPySymbolRef<'_>> = syms
                            .iter()
                            .copied()
                            .filter(|s| {
                                s.identity_stability == IrIdentityStability::DurableCanonical
                                    && !s.has_parse_error
                                    && s.fingerprint
                                        .map(Fingerprint::as_storage_string)
                                        .as_deref()
                                        == Some(saved_v2)
                                    && target_sym.as_ref().is_none_or(|t| {
                                        s.qualified_name == *t
                                            || s.name == t.rsplit('.').next().unwrap_or(t)
                                    })
                            })
                            .collect();
                        if matches.len() == 1 {
                            return Some(Some(matches[0].key.to_canonical_string()));
                        }
                        None
                    })
                {
                    return res;
                }
            }
        }
        self.legacy
            .matches_relocation_candidate(input, candidate_rel_path, candidate_bytes)
    }
}

#[cfg(all(test, not(feature = "lang-rust")))]
mod disabled_lang_tests {
    use super::*;

    #[test]
    fn p2a5_t15_disabled_lang_rust_never_silently_downgrades_ast_v2() {
        let resolver = UnifiedSymbolResolver::new();
        let src = b"pub fn check_ok(x: i32) -> bool { x > 0 }\n";
        let fp_v1 = priornoesis_symbol::legacy_v1::brace_symbol_fingerprint(
            std::str::from_utf8(src).unwrap(),
            "check_ok",
        )
        .unwrap();
        let res = resolver.verify_anchor_bytes(
            &AnchorVerifyInput {
                rel_path: "lib.rs",
                symbol_name: Some("check_ok"),
                canonical_key: Some("lib.rs::check_ok#function"),
                signature_hash: None,
                fp_v1_legacy: Some(&fp_v1),
                fp_v2_ast: Some("ast-v2:rust:1:1:00000000000000000000000000000000"),
            },
            src,
        );
        assert_eq!(res.state, AnchorState::VerificationUnavailable);
        assert!(res.upgrade.is_none());
    }
}

#[cfg(test)]
mod isolated_feature_runtime_tests {
    use super::*;

    #[test]
    fn p2a5_isolated_feature_runtime_matrix() {
        let resolver = UnifiedSymbolResolver::new();
        let mask = crate::scanner::enabled_tier1a_langs_mask();

        let py_src = b"def py_ok(x):\n    return x + 1\n";
        let ts_src = b"export function ts_ok(x: number): number { return x + 1; }\n";
        let js_src = b"export function js_ok(x) { return x + 1; }\n";
        let rs_src = b"pub fn rs_ok(x: i32) -> i32 { x + 1 }\n";

        if cfg!(feature = "lang-python") {
            assert_ne!(mask & crate::scanner::LANG_MASK_PYTHON, 0);
            let spec = resolver
                .build_anchor_from_bytes("a.py", py_src, Some("py_ok"))
                .expect("python enabled");
            let fp_v2 = spec.fp_v2_ast.as_deref().unwrap();
            assert!(fp_v2.starts_with("ast-v2:python:"));
            let ver = resolver.verify_anchor_bytes(
                &AnchorVerifyInput {
                    rel_path: "a.py",
                    symbol_name: Some("py_ok"),
                    canonical_key: spec.canonical_key.as_deref(),
                    signature_hash: spec.signature_hash.as_deref(),
                    fp_v1_legacy: spec.fp_v1_legacy.as_deref(),
                    fp_v2_ast: Some(fp_v2),
                },
                py_src,
            );
            assert_eq!(ver.state, AnchorState::AnchorUnchanged);
        } else {
            assert_eq!(mask & crate::scanner::LANG_MASK_PYTHON, 0);
            let ver = resolver.verify_anchor_bytes(
                &AnchorVerifyInput {
                    rel_path: "a.py",
                    symbol_name: Some("py_ok"),
                    canonical_key: Some("a.py::py_ok#function"),
                    signature_hash: None,
                    fp_v1_legacy: None,
                    fp_v2_ast: Some("ast-v2:python:1:1:00000000000000000000000000000000"),
                },
                py_src,
            );
            assert_eq!(ver.state, AnchorState::VerificationUnavailable);
            assert!(ver.upgrade.is_none());
        }

        if cfg!(feature = "lang-typescript") {
            assert_ne!(mask & crate::scanner::LANG_MASK_TYPESCRIPT, 0);
            let spec = resolver
                .build_anchor_from_bytes("a.ts", ts_src, Some("ts_ok"))
                .expect("typescript enabled");
            assert!(spec.fp_v2_ast.as_deref().unwrap().starts_with("ast-v2:typescript:"));
            let legacy_fp = priornoesis_symbol::legacy_v1::brace_symbol_fingerprint(
                std::str::from_utf8(ts_src).unwrap(),
                "ts_ok",
            )
            .unwrap();
            let ver = resolver.verify_anchor_bytes(
                &AnchorVerifyInput {
                    rel_path: "a.ts",
                    symbol_name: Some("ts_ok"),
                    canonical_key: None,
                    signature_hash: None,
                    fp_v1_legacy: Some(&legacy_fp),
                    fp_v2_ast: None,
                },
                ts_src,
            );
            assert_eq!(ver.state, AnchorState::AnchorUnchanged);
            assert!(ver.upgrade.is_some());
        } else {
            assert_eq!(mask & crate::scanner::LANG_MASK_TYPESCRIPT, 0);
            let ver = resolver.verify_anchor_bytes(
                &AnchorVerifyInput {
                    rel_path: "a.ts",
                    symbol_name: Some("ts_ok"),
                    canonical_key: Some("a.ts::ts_ok#function"),
                    signature_hash: None,
                    fp_v1_legacy: None,
                    fp_v2_ast: Some("ast-v2:typescript:1:1:00000000000000000000000000000000"),
                },
                ts_src,
            );
            assert_eq!(ver.state, AnchorState::VerificationUnavailable);
            assert!(ver.upgrade.is_none());
        }

        if cfg!(feature = "lang-javascript") {
            assert_ne!(mask & crate::scanner::LANG_MASK_JAVASCRIPT, 0);
            let spec = resolver
                .build_anchor_from_bytes("a.js", js_src, Some("js_ok"))
                .expect("javascript enabled");
            assert!(spec.fp_v2_ast.as_deref().unwrap().starts_with("ast-v2:javascript:"));
            let legacy_fp = priornoesis_symbol::legacy_v1::brace_symbol_fingerprint(
                std::str::from_utf8(js_src).unwrap(),
                "js_ok",
            )
            .unwrap();
            let ver = resolver.verify_anchor_bytes(
                &AnchorVerifyInput {
                    rel_path: "a.js",
                    symbol_name: Some("js_ok"),
                    canonical_key: None,
                    signature_hash: None,
                    fp_v1_legacy: Some(&legacy_fp),
                    fp_v2_ast: None,
                },
                js_src,
            );
            assert_eq!(ver.state, AnchorState::AnchorUnchanged);
            assert!(ver.upgrade.is_some());
        } else {
            assert_eq!(mask & crate::scanner::LANG_MASK_JAVASCRIPT, 0);
            let ver = resolver.verify_anchor_bytes(
                &AnchorVerifyInput {
                    rel_path: "a.js",
                    symbol_name: Some("js_ok"),
                    canonical_key: Some("a.js::js_ok#function"),
                    signature_hash: None,
                    fp_v1_legacy: None,
                    fp_v2_ast: Some("ast-v2:javascript:1:1:00000000000000000000000000000000"),
                },
                js_src,
            );
            assert_eq!(ver.state, AnchorState::VerificationUnavailable);
            assert!(ver.upgrade.is_none());
        }

        if cfg!(feature = "lang-rust") {
            assert_ne!(mask & crate::scanner::LANG_MASK_RUST, 0);
            let spec = resolver
                .build_anchor_from_bytes("a.rs", rs_src, Some("rs_ok"))
                .expect("rust enabled");
            assert!(spec.fp_v2_ast.as_deref().unwrap().starts_with("ast-v2:rust:"));
            let legacy_fp = priornoesis_symbol::legacy_v1::brace_symbol_fingerprint(
                std::str::from_utf8(rs_src).unwrap(),
                "rs_ok",
            )
            .unwrap();
            let ver = resolver.verify_anchor_bytes(
                &AnchorVerifyInput {
                    rel_path: "a.rs",
                    symbol_name: Some("rs_ok"),
                    canonical_key: None,
                    signature_hash: None,
                    fp_v1_legacy: Some(&legacy_fp),
                    fp_v2_ast: None,
                },
                rs_src,
            );
            assert_eq!(ver.state, AnchorState::AnchorUnchanged);
            assert!(ver.upgrade.is_some());
        } else {
            assert_eq!(mask & crate::scanner::LANG_MASK_RUST, 0);
            let ver = resolver.verify_anchor_bytes(
                &AnchorVerifyInput {
                    rel_path: "a.rs",
                    symbol_name: Some("rs_ok"),
                    canonical_key: Some("a.rs::rs_ok#function"),
                    signature_hash: None,
                    fp_v1_legacy: None,
                    fp_v2_ast: Some("ast-v2:rust:1:1:00000000000000000000000000000000"),
                },
                rs_src,
            );
            assert_eq!(ver.state, AnchorState::VerificationUnavailable);
            assert!(ver.upgrade.is_none());
        }
    }

    #[test]
    fn p2b2_ja_isolated_java_feature_runtime() {
        let resolver = UnifiedSymbolResolver::new();
        let java_src = b"package p;\npublic class Demo {\n  public int add(int x) { return x + 1; }\n}\n";
        let java_ctor_src = b"package p;\npublic class Demo {\n  public Demo() {}\n}\n";

        if cfg!(feature = "lang-java") {
            let spec = resolver
                .build_anchor_from_bytes("Demo.java", java_src, Some("Demo.add"))
                .expect("java enabled");
            let fp_v2 = spec.fp_v2_ast.as_deref().unwrap();
            assert!(fp_v2.starts_with("ast-v2:java:1:1:"));
            let ver = resolver.verify_anchor_bytes(
                &AnchorVerifyInput {
                    rel_path: "Demo.java",
                    symbol_name: Some("Demo.add"),
                    canonical_key: spec.canonical_key.as_deref(),
                    signature_hash: spec.signature_hash.as_deref(),
                    fp_v1_legacy: spec.fp_v1_legacy.as_deref(),
                    fp_v2_ast: Some(fp_v2),
                },
                java_src,
            );
            assert_eq!(ver.state, AnchorState::AnchorUnchanged);

            // R1 legacy class upgrade (unique leaf name, brace_symbol_fingerprint matches `class Demo`)
            let legacy_cls_fp = priornoesis_symbol::legacy_v1::brace_symbol_fingerprint(
                std::str::from_utf8(java_src).unwrap(),
                "Demo",
            )
            .unwrap();
            let upg = resolver.verify_anchor_bytes(
                &AnchorVerifyInput {
                    rel_path: "Demo.java",
                    symbol_name: Some("Demo"),
                    canonical_key: None,
                    signature_hash: None,
                    fp_v1_legacy: Some(&legacy_cls_fp),
                    fp_v2_ast: None,
                },
                java_src,
            );
            assert_eq!(upg.state, AnchorState::AnchorUnchanged);
            assert!(upg.upgrade.is_some());

            // R1 fail closed when class has explicit constructor (non-unique leaf name `Demo`)
            let legacy_ctor_cls_fp = priornoesis_symbol::legacy_v1::brace_symbol_fingerprint(
                std::str::from_utf8(java_ctor_src).unwrap(),
                "Demo",
            )
            .unwrap();
            let fail_ambig = resolver.verify_anchor_bytes(
                &AnchorVerifyInput {
                    rel_path: "Demo.java",
                    symbol_name: Some("Demo"),
                    canonical_key: None,
                    signature_hash: None,
                    fp_v1_legacy: Some(&legacy_ctor_cls_fp),
                    fp_v2_ast: None,
                },
                java_ctor_src,
            );
            assert_eq!(fail_ambig.state, AnchorState::AmbiguousTarget);
            assert!(fail_ambig.upgrade.is_none());
        } else {
            let ver = resolver.verify_anchor_bytes(
                &AnchorVerifyInput {
                    rel_path: "Demo.java",
                    symbol_name: Some("Demo.add"),
                    canonical_key: Some("Demo.java::Demo.add#method#0123456789abcdef"),
                    signature_hash: Some("0123456789abcdef"),
                    fp_v1_legacy: None,
                    fp_v2_ast: Some("ast-v2:java:1:1:00000000000000000000000000000000"),
                },
                java_src,
            );
            assert_eq!(ver.state, AnchorState::VerificationUnavailable);
            assert!(ver.upgrade.is_none());
        }
    }

    #[test]
    fn p2b3_csa_isolated_csharp_feature_runtime() {
        let resolver = UnifiedSymbolResolver::new();
        let cs_src = b"namespace P;\npublic class Demo {\n  public int Add(int x) { return x + 1; }\n}\n";

        if cfg!(feature = "lang-csharp") {
            let spec = resolver
                .build_anchor_from_bytes("Demo.cs", cs_src, Some("P.Demo.Add"))
                .expect("csharp enabled");
            let fp_v2 = spec.fp_v2_ast.as_deref().unwrap();
            assert!(fp_v2.starts_with("ast-v2:csharp:1:1:"));
            let ver = resolver.verify_anchor_bytes(
                &AnchorVerifyInput {
                    rel_path: "Demo.cs",
                    symbol_name: Some("P.Demo.Add"),
                    canonical_key: spec.canonical_key.as_deref(),
                    signature_hash: spec.signature_hash.as_deref(),
                    fp_v1_legacy: spec.fp_v1_legacy.as_deref(),
                    fp_v2_ast: Some(fp_v2),
                },
                cs_src,
            );
            assert_eq!(ver.state, AnchorState::AnchorUnchanged);
        } else {
            let ver = resolver.verify_anchor_bytes(
                &AnchorVerifyInput {
                    rel_path: "Demo.cs",
                    symbol_name: Some("P.Demo.Add"),
                    canonical_key: Some("Demo.cs::P.Demo.Add#method#0123456789abcdef"),
                    signature_hash: Some("0123456789abcdef"),
                    fp_v1_legacy: None,
                    fp_v2_ast: Some("ast-v2:csharp:1:1:00000000000000000000000000000000"),
                },
                cs_src,
            );
            assert_eq!(ver.state, AnchorState::VerificationUnavailable);
            assert!(ver.upgrade.is_none());
        }
    }

    #[test]
    fn p2b4_isolated_bash_feature_runtime() {
        let resolver = UnifiedSymbolResolver::new();
        let bash_src = b"#!/usr/bin/env bash\nhelper() {\n  echo ok\n}\n";

        if cfg!(feature = "lang-bash") {
            let spec = resolver
                .build_anchor_from_bytes("run.sh", bash_src, Some("helper"))
                .expect("bash enabled");
            let fp_v2 = spec.fp_v2_ast.as_deref().unwrap();
            assert!(fp_v2.starts_with("ast-v2:bash:1:1:"));
            let ver = resolver.verify_anchor_bytes(
                &AnchorVerifyInput {
                    rel_path: "run.sh",
                    symbol_name: Some("helper"),
                    canonical_key: spec.canonical_key.as_deref(),
                    signature_hash: spec.signature_hash.as_deref(),
                    fp_v1_legacy: spec.fp_v1_legacy.as_deref(),
                    fp_v2_ast: Some(fp_v2),
                },
                bash_src,
            );
            assert_eq!(ver.state, AnchorState::AnchorUnchanged);
        } else {
            let ver = resolver.verify_anchor_bytes(
                &AnchorVerifyInput {
                    rel_path: "run.sh",
                    symbol_name: Some("helper"),
                    canonical_key: Some("run.sh::helper#function"),
                    signature_hash: None,
                    fp_v1_legacy: None,
                    fp_v2_ast: Some("ast-v2:bash:1:1:00000000000000000000000000000000"),
                },
                bash_src,
            );
            assert_eq!(ver.state, AnchorState::VerificationUnavailable);
            assert!(ver.upgrade.is_none());
        }
    }
}
