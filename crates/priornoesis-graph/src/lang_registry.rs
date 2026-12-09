use std::collections::BTreeMap;

/// Canonical language identifiers registered in Native Graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LanguageId {
    Python,
    TypeScript,
    JavaScript,
    Rust,
    Go,
    Java,
    CSharp,
    C,
    Cpp,
    Bash,
    Kotlin,
    Swift,
}

impl LanguageId {
    pub const fn canonical_name(self) -> &'static str {
        match self {
            Self::Python => "python",
            Self::TypeScript => "typescript",
            Self::JavaScript => "javascript",
            Self::Rust => "rust",
            Self::Go => "go",
            Self::Java => "java",
            Self::CSharp => "csharp",
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::Bash => "bash",
            Self::Kotlin => "kotlin",
            Self::Swift => "swift",
        }
    }
}

/// Roadmap language tier per ADR-008.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LanguageTier {
    Tier1A,
    Tier1B,
    Tier2,
}

/// Explicit distinction between grammar compilation and implemented adapter capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LanguageSupportStatus {
    Implemented,
    GrammarRegisteredAdapterPending,
}

/// Static capability descriptor for a registered language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LanguageDescriptor {
    pub id: LanguageId,
    pub canonical_name: &'static str,
    pub tier: LanguageTier,
    pub mask_bit: u32,
    pub support_status: LanguageSupportStatus,
    pub grammar_compiled: bool,
    pub grammar_epoch: Option<u32>,
}

impl LanguageDescriptor {
    pub const fn is_active_implemented(&self) -> bool {
        self.grammar_compiled && matches!(self.support_status, LanguageSupportStatus::Implemented)
    }
}

#[cfg(feature = "lang-python")]
const PY_EPOCH: Option<u32> = Some(crate::ast_v2::PYTHON_GRAMMAR_EPOCH);
#[cfg(not(feature = "lang-python"))]
const PY_EPOCH: Option<u32> = None;

#[cfg(feature = "lang-typescript")]
const TS_EPOCH: Option<u32> = Some(crate::ast_v2::TYPESCRIPT_GRAMMAR_EPOCH);
#[cfg(not(feature = "lang-typescript"))]
const TS_EPOCH: Option<u32> = None;

#[cfg(feature = "lang-javascript")]
const JS_EPOCH: Option<u32> = Some(crate::ast_v2::JAVASCRIPT_GRAMMAR_EPOCH);
#[cfg(not(feature = "lang-javascript"))]
const JS_EPOCH: Option<u32> = None;

#[cfg(feature = "lang-rust")]
const RS_EPOCH: Option<u32> = Some(crate::ast_v2::RUST_GRAMMAR_EPOCH);
#[cfg(not(feature = "lang-rust"))]
const RS_EPOCH: Option<u32> = None;

#[cfg(feature = "lang-go")]
const GO_EPOCH: Option<u32> = Some(crate::ast_v2::GO_GRAMMAR_EPOCH);
#[cfg(not(feature = "lang-go"))]
const GO_EPOCH: Option<u32> = None;

#[cfg(feature = "lang-java")]
const JAVA_EPOCH: Option<u32> = Some(crate::ast_v2::JAVA_GRAMMAR_EPOCH);
#[cfg(not(feature = "lang-java"))]
const JAVA_EPOCH: Option<u32> = None;

#[cfg(feature = "lang-csharp")]
const CSHARP_EPOCH: Option<u32> = Some(crate::ast_v2::CSHARP_GRAMMAR_EPOCH);
#[cfg(not(feature = "lang-csharp"))]
const CSHARP_EPOCH: Option<u32> = None;

#[cfg(feature = "lang-c")]
const C_EPOCH: Option<u32> = Some(crate::ast_v2::C_GRAMMAR_EPOCH);
#[cfg(not(feature = "lang-c"))]
const C_EPOCH: Option<u32> = None;

#[cfg(feature = "lang-cpp")]
const CPP_EPOCH: Option<u32> = Some(crate::ast_v2::CPP_GRAMMAR_EPOCH);
#[cfg(not(feature = "lang-cpp"))]
const CPP_EPOCH: Option<u32> = None;

#[cfg(feature = "lang-bash")]
const BASH_EPOCH: Option<u32> = Some(crate::ast_v2::BASH_GRAMMAR_EPOCH);
#[cfg(not(feature = "lang-bash"))]
const BASH_EPOCH: Option<u32> = None;

#[cfg(feature = "lang-kotlin")]
const KOTLIN_EPOCH: Option<u32> = Some(crate::ast_v2::KOTLIN_GRAMMAR_EPOCH);
#[cfg(not(feature = "lang-kotlin"))]
const KOTLIN_EPOCH: Option<u32> = None;

#[cfg(feature = "lang-swift")]
const SWIFT_EPOCH: Option<u32> = Some(crate::ast_v2::SWIFT_GRAMMAR_EPOCH);
#[cfg(not(feature = "lang-swift"))]
const SWIFT_EPOCH: Option<u32> = None;

pub const REGISTERED_LANGUAGES: [LanguageDescriptor; 12] = [
    LanguageDescriptor {
        id: LanguageId::Python,
        canonical_name: "python",
        tier: LanguageTier::Tier1A,
        mask_bit: crate::scanner::LANG_MASK_PYTHON,
        support_status: LanguageSupportStatus::Implemented,
        grammar_compiled: cfg!(feature = "lang-python"),
        grammar_epoch: PY_EPOCH,
    },
    LanguageDescriptor {
        id: LanguageId::TypeScript,
        canonical_name: "typescript",
        tier: LanguageTier::Tier1A,
        mask_bit: crate::scanner::LANG_MASK_TYPESCRIPT,
        support_status: LanguageSupportStatus::Implemented,
        grammar_compiled: cfg!(feature = "lang-typescript"),
        grammar_epoch: TS_EPOCH,
    },
    LanguageDescriptor {
        id: LanguageId::JavaScript,
        canonical_name: "javascript",
        tier: LanguageTier::Tier1A,
        mask_bit: crate::scanner::LANG_MASK_JAVASCRIPT,
        support_status: LanguageSupportStatus::Implemented,
        grammar_compiled: cfg!(feature = "lang-javascript"),
        grammar_epoch: JS_EPOCH,
    },
    LanguageDescriptor {
        id: LanguageId::Rust,
        canonical_name: "rust",
        tier: LanguageTier::Tier1A,
        mask_bit: crate::scanner::LANG_MASK_RUST,
        support_status: LanguageSupportStatus::Implemented,
        grammar_compiled: cfg!(feature = "lang-rust"),
        grammar_epoch: RS_EPOCH,
    },
    LanguageDescriptor {
        id: LanguageId::Go,
        canonical_name: "go",
        tier: LanguageTier::Tier1B,
        mask_bit: crate::scanner::LANG_MASK_GO,
        support_status: LanguageSupportStatus::Implemented,
        grammar_compiled: cfg!(feature = "lang-go"),
        grammar_epoch: GO_EPOCH,
    },
    LanguageDescriptor {
        id: LanguageId::Java,
        canonical_name: "java",
        tier: LanguageTier::Tier1B,
        mask_bit: crate::scanner::LANG_MASK_JAVA,
        support_status: LanguageSupportStatus::Implemented,
        grammar_compiled: cfg!(feature = "lang-java"),
        grammar_epoch: JAVA_EPOCH,
    },
    LanguageDescriptor {
        id: LanguageId::CSharp,
        canonical_name: "csharp",
        tier: LanguageTier::Tier1B,
        mask_bit: crate::scanner::LANG_MASK_CSHARP,
        support_status: LanguageSupportStatus::Implemented,
        grammar_compiled: cfg!(feature = "lang-csharp"),
        grammar_epoch: CSHARP_EPOCH,
    },
    LanguageDescriptor {
        id: LanguageId::C,
        canonical_name: "c",
        tier: LanguageTier::Tier1B,
        mask_bit: crate::scanner::LANG_MASK_C,
        support_status: LanguageSupportStatus::Implemented,
        grammar_compiled: cfg!(feature = "lang-c"),
        grammar_epoch: C_EPOCH,
    },
    LanguageDescriptor {
        id: LanguageId::Cpp,
        canonical_name: "cpp",
        tier: LanguageTier::Tier1B,
        mask_bit: crate::scanner::LANG_MASK_CPP,
        support_status: LanguageSupportStatus::Implemented,
        grammar_compiled: cfg!(feature = "lang-cpp"),
        grammar_epoch: CPP_EPOCH,
    },
    LanguageDescriptor {
        id: LanguageId::Bash,
        canonical_name: "bash",
        tier: LanguageTier::Tier1B,
        mask_bit: crate::scanner::LANG_MASK_BASH,
        support_status: LanguageSupportStatus::Implemented,
        grammar_compiled: cfg!(feature = "lang-bash"),
        grammar_epoch: BASH_EPOCH,
    },
    LanguageDescriptor {
        id: LanguageId::Kotlin,
        canonical_name: "kotlin",
        tier: LanguageTier::Tier2,
        mask_bit: crate::scanner::LANG_MASK_KOTLIN,
        support_status: LanguageSupportStatus::Implemented,
        grammar_compiled: cfg!(feature = "lang-kotlin"),
        grammar_epoch: KOTLIN_EPOCH,
    },
    LanguageDescriptor {
        id: LanguageId::Swift,
        canonical_name: "swift",
        tier: LanguageTier::Tier2,
        mask_bit: crate::scanner::LANG_MASK_SWIFT,
        support_status: LanguageSupportStatus::Implemented,
        grammar_compiled: cfg!(feature = "lang-swift"),
        grammar_epoch: SWIFT_EPOCH,
    },
];

pub fn all_registered_languages() -> &'static [LanguageDescriptor] {
    &REGISTERED_LANGUAGES
}

pub fn descriptor_for(lang: LanguageId) -> &'static LanguageDescriptor {
    REGISTERED_LANGUAGES
        .iter()
        .find(|d| d.id == lang)
        .expect("all LanguageId variants present in REGISTERED_LANGUAGES")
}

/// Bitmask of all grammar crates compiled into this binary (regardless of adapter readiness).
pub fn compiled_grammars_mask() -> u32 {
    let mut mask = 0u32;
    for d in &REGISTERED_LANGUAGES {
        if d.grammar_compiled {
            mask |= d.mask_bit;
        }
    }
    mask
}

/// Bitmask of compiled languages that also have implemented extraction/resolution adapters.
pub fn enabled_implemented_langs_mask() -> u32 {
    let mut mask = 0u32;
    for d in &REGISTERED_LANGUAGES {
        if d.is_active_implemented() {
            mask |= d.mask_bit;
        }
    }
    mask
}

/// Canonical deterministic grammar epoch map for active implemented languages.
pub fn implemented_grammar_epochs() -> BTreeMap<String, u32> {
    let mut map = BTreeMap::new();
    for d in &REGISTERED_LANGUAGES {
        if d.is_active_implemented() {
            if let Some(ep) = d.grammar_epoch {
                map.insert(d.canonical_name.to_string(), ep);
            }
        }
    }
    map
}

/// Verifies that a compiled grammar crate loads cleanly into `tree_sitter::Parser` (ABI check)
/// and parses a 1-line smoke snippet without syntax errors. Returns `Ok(false)` if the language
/// feature is not compiled in.
pub fn verify_compiled_grammar_abi(lang: LanguageId) -> Result<bool, String> {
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
        let _ = lang;
        Ok(false)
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
    {
        let pair: Option<(tree_sitter::Language, &'static str)> = match lang {
            LanguageId::Python => {
                #[cfg(feature = "lang-python")]
                {
                    Some((tree_sitter_python::LANGUAGE.into(), "def ok():\n    return 1\n"))
                }
                #[cfg(not(feature = "lang-python"))]
                {
                    None
                }
            }
            LanguageId::TypeScript => {
                #[cfg(feature = "lang-typescript")]
                {
                    Some((
                        tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
                        "export function ok(): number { return 1; }\n",
                    ))
                }
                #[cfg(not(feature = "lang-typescript"))]
                {
                    None
                }
            }
            LanguageId::JavaScript => {
                #[cfg(feature = "lang-javascript")]
                {
                    Some((
                        tree_sitter_javascript::LANGUAGE.into(),
                        "export function ok() { return 1; }\n",
                    ))
                }
                #[cfg(not(feature = "lang-javascript"))]
                {
                    None
                }
            }
            LanguageId::Rust => {
                #[cfg(feature = "lang-rust")]
                {
                    Some((tree_sitter_rust::LANGUAGE.into(), "pub fn ok() -> i32 { 1 }\n"))
                }
                #[cfg(not(feature = "lang-rust"))]
                {
                    None
                }
            }
            LanguageId::Go => {
                #[cfg(feature = "lang-go")]
                {
                    Some((tree_sitter_go::LANGUAGE.into(), "package main\nfunc ok() int { return 1 }\n"))
                }
                #[cfg(not(feature = "lang-go"))]
                {
                    None
                }
            }
            LanguageId::Java => {
                #[cfg(feature = "lang-java")]
                {
                    Some((
                        tree_sitter_java::LANGUAGE.into(),
                        "public class Ok { int ok() { return 1; } }\n",
                    ))
                }
                #[cfg(not(feature = "lang-java"))]
                {
                    None
                }
            }
            LanguageId::CSharp => {
                #[cfg(feature = "lang-csharp")]
                {
                    Some((
                        tree_sitter_c_sharp::LANGUAGE.into(),
                        "namespace App { public class Ok { public int Run() => 1; } }\n",
                    ))
                }
                #[cfg(not(feature = "lang-csharp"))]
                {
                    None
                }
            }
            LanguageId::C => {
                #[cfg(feature = "lang-c")]
                {
                    Some((tree_sitter_c::LANGUAGE.into(), "int ok(void) { return 1; }\n"))
                }
                #[cfg(not(feature = "lang-c"))]
                {
                    None
                }
            }
            LanguageId::Cpp => {
                #[cfg(feature = "lang-cpp")]
                {
                    Some((
                        tree_sitter_cpp::LANGUAGE.into(),
                        "namespace app { int ok() { return 1; } }\n",
                    ))
                }
                #[cfg(not(feature = "lang-cpp"))]
                {
                    None
                }
            }
            LanguageId::Bash => {
                #[cfg(feature = "lang-bash")]
                {
                    Some((tree_sitter_bash::LANGUAGE.into(), "ok() { echo 1; }\n"))
                }
                #[cfg(not(feature = "lang-bash"))]
                {
                    None
                }
            }
            LanguageId::Kotlin => {
                #[cfg(feature = "lang-kotlin")]
                {
                    Some((tree_sitter_kotlin_ng::LANGUAGE.into(), "fun ok(): Int = 1\n"))
                }
                #[cfg(not(feature = "lang-kotlin"))]
                {
                    None
                }
            }
            LanguageId::Swift => {
                #[cfg(feature = "lang-swift")]
                {
                    Some((tree_sitter_swift::LANGUAGE.into(), "func ok() -> Int { 1 }\n"))
                }
                #[cfg(not(feature = "lang-swift"))]
                {
                    None
                }
            }
        };

        let Some((ts_lang, snippet)) = pair else {
            return Ok(false);
        };
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&ts_lang)
            .map_err(|e| format!("set_language({}): {e}", lang.canonical_name()))?;
        let tree = parser
            .parse(snippet, None)
            .ok_or_else(|| format!("parse({}) returned None", lang.canonical_name()))?;
        if tree.root_node().has_error() {
            return Err(format!(
                "smoke parse({}) produced syntax error",
                lang.canonical_name()
            ));
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_distinguishes_compiled_grammars_from_implemented_adapters() {
        for desc in all_registered_languages() {
            let abi_ok = verify_compiled_grammar_abi(desc.id).expect("grammar ABI smoke check");
            assert_eq!(abi_ok, desc.grammar_compiled);
            if desc.tier == LanguageTier::Tier1B || desc.tier == LanguageTier::Tier2 {
                if matches!(
                    desc.id,
                    LanguageId::Go
                        | LanguageId::Java
                        | LanguageId::CSharp
                        | LanguageId::C
                        | LanguageId::Cpp
                        | LanguageId::Bash
                        | LanguageId::Kotlin
                        | LanguageId::Swift
                ) {
                    assert_eq!(desc.support_status, LanguageSupportStatus::Implemented);
                    assert_eq!(desc.is_active_implemented(), desc.grammar_compiled);
                } else {
                    assert_eq!(
                        desc.support_status,
                        LanguageSupportStatus::GrammarRegisteredAdapterPending
                    );
                    assert!(!desc.is_active_implemented());
                    assert_eq!(desc.grammar_epoch, None);
                }
            }
        }
        let expected_mask = crate::scanner::enabled_tier1a_langs_mask()
            | if cfg!(feature = "lang-go") {
                crate::scanner::LANG_MASK_GO
            } else {
                0
            }
            | if cfg!(feature = "lang-java") {
                crate::scanner::LANG_MASK_JAVA
            } else {
                0
            }
            | if cfg!(feature = "lang-csharp") {
                crate::scanner::LANG_MASK_CSHARP
            } else {
                0
            }
            | if cfg!(feature = "lang-c") {
                crate::scanner::LANG_MASK_C
            } else {
                0
            }
            | if cfg!(feature = "lang-cpp") {
                crate::scanner::LANG_MASK_CPP
            } else {
                0
            }
            | if cfg!(feature = "lang-bash") {
                crate::scanner::LANG_MASK_BASH
            } else {
                0
            }
            | if cfg!(feature = "lang-kotlin") {
                crate::scanner::LANG_MASK_KOTLIN
            } else {
                0
            }
            | if cfg!(feature = "lang-swift") {
                crate::scanner::LANG_MASK_SWIFT
            } else {
                0
            };
        assert_eq!(enabled_implemented_langs_mask(), expected_mask);
    }
}
