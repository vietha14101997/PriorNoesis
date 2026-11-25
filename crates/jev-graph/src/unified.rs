use jev_symbol::{
    clean_symbol_name, AnchorResolver, AnchorState, AnchorUpgrade, AnchorVerification,
    AnchorVerifyInput, Fingerprint, LegacyV1Resolver, ResolveError, ResolvedAnchorSpec,
    ResolvedSymbol, SymbolKey, SymbolResolver,
};
use std::path::Path;

#[cfg(feature = "lang-python")]
use crate::ast_v2::{ast_v2_metadata_compatible, AST_V2_NORMALIZER_VER, PYTHON_GRAMMAR_EPOCH};
#[cfg(feature = "lang-python")]
use crate::python::{
    extract_python_file, IdentityStability, ParseStatus, PythonFileExtraction, PythonSymbol,
};
#[cfg(feature = "lang-python")]
use std::collections::HashMap;
#[cfg(feature = "lang-python")]
use std::sync::{Arc, RwLock};

#[cfg(feature = "lang-python")]
type ExtractionCache = RwLock<HashMap<(String, [u8; 32]), Arc<PythonFileExtraction>>>;

/// Unified Symbol & Anchor Resolver (Phase 2A.2):
/// - Routes Python `.py`/`.pyi` symbols through the native Tree-sitter AST-v2 engine
///   when `lang-python` is enabled.
/// - Computes dual `fp_v2_ast` + `fp_v1_legacy` on the exact same verified source buffer.
/// - Rejects snapshot-local ordinal discriminators (`_<idx>` / `SnapshotOrdinalOnly`) as durable identity.
/// - Enforces AST-v2 version compatibility before durable writes and on reads.
/// - Falls back to `LegacyV1Resolver` for non-Python languages and file-level anchors.
#[derive(Debug)]
pub struct UnifiedSymbolResolver {
    legacy: LegacyV1Resolver,
    #[cfg(feature = "lang-python")]
    cache: ExtractionCache,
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
        }
    }

    pub fn with_python_bridge(allow: bool) -> Self {
        Self {
            legacy: LegacyV1Resolver::with_python_bridge(allow),
            #[cfg(feature = "lang-python")]
            cache: RwLock::new(HashMap::new()),
        }
    }

    pub fn is_python_path(rel_path: &str) -> bool {
        let low = rel_path.trim().to_ascii_lowercase();
        low.ends_with(".py") || low.ends_with(".pyi")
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
}

#[cfg(feature = "lang-python")]
enum PythonMatch<'a> {
    UniqueDurable(&'a PythonSymbol),
    Ambiguous(Vec<String>),
    OrdinalNotDurable(Vec<String>),
    ParseUnavailable,
    NotFound,
}

#[cfg(feature = "lang-python")]
fn match_python_symbols<'a>(
    extraction: &'a PythonFileExtraction,
    rel_path: &str,
    symbol_hint: Option<&str>,
    canonical_key: Option<&str>,
    signature_hash: Option<&str>,
) -> PythonMatch<'a> {
    if signature_hash
        .map(str::trim)
        .is_some_and(SymbolKey::is_ordinal_sig_hash)
    {
        return PythonMatch::OrdinalNotDurable(
            canonical_key.map(|k| vec![k.to_string()]).unwrap_or_default(),
        );
    }

    let parsed_ckey = canonical_key
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(SymbolKey::from_canonical_string);

    if parsed_ckey
        .as_ref()
        .is_some_and(SymbolKey::has_ordinal_discriminator)
    {
        return PythonMatch::OrdinalNotDurable(vec![canonical_key.unwrap_or("").to_string()]);
    }

    let lookup_key = if let Some(ck) = parsed_ckey {
        ck
    } else if let Some(raw_sym) = symbol_hint.map(str::trim).filter(|s| !s.is_empty()) {
        if raw_sym.contains("::") {
            let Some(ck) = SymbolKey::from_canonical_string(raw_sym) else {
                return PythonMatch::NotFound;
            };
            if ck.has_ordinal_discriminator() {
                return PythonMatch::OrdinalNotDurable(vec![raw_sym.to_string()]);
            }
            ck
        } else {
            let cleaned = clean_symbol_name(Some(raw_sym));
            let trimmed = cleaned.trim_start_matches('.');
            let (container, name) = match trimmed.rsplit_once('.') {
                Some((c, n)) => (Some(c.to_string()), n.to_string()),
                None => (None, trimmed.to_string()),
            };
            SymbolKey {
                rel_path: rel_path.to_string(),
                container,
                name,
                kind: String::new(),
                sig_hash: signature_hash
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string),
            }
        }
    } else {
        return PythonMatch::NotFound;
    };

    let matches: Vec<&PythonSymbol> = extraction
        .symbols
        .iter()
        .filter(|sym| {
            sym.name == lookup_key.name
                && (lookup_key.container.is_none() || sym.container == lookup_key.container)
                && (lookup_key.kind.is_empty() || sym.kind == lookup_key.kind)
                && (lookup_key.sig_hash.is_none() || sym.key.sig_hash == lookup_key.sig_hash)
        })
        .collect();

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
            return match match_python_symbols(
                &extraction,
                &key.rel_path,
                None,
                Some(&ckey_str),
                key.sig_hash.as_deref(),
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
                PythonMatch::ParseUnavailable => Err(ResolveError::Unavailable(format!(
                    "parse_error in {}",
                    key.rel_path
                ))),
                PythonMatch::NotFound => Err(ResolveError::NotFound(ckey_str)),
            };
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
            return match match_python_symbols(
                &extraction,
                &key.rel_path,
                None,
                Some(&ckey_str),
                key.sig_hash.as_deref(),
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
                PythonMatch::ParseUnavailable => Err(ResolveError::Unavailable(format!(
                    "parse_error in {}",
                    key.rel_path
                ))),
                PythonMatch::NotFound => Err(ResolveError::NotFound(ckey_str)),
            };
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
            return match match_python_symbols(&extraction, rel_path, Some(&cleaned), None, None) {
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
                PythonMatch::ParseUnavailable => Err(ResolveError::Unavailable(format!(
                    "parse_error while resolving '{cleaned}' in {rel_path}"
                ))),
                PythonMatch::NotFound => Err(ResolveError::NotFound(cleaned)),
            };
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
            // Priority 5: Enforce AST-v2 version compatibility on read.
            if !self.is_ast_v2_compatible(saved_v2) {
                return AnchorVerification {
                    state: AnchorState::VerificationUnavailable,
                    upgrade: None,
                };
            }
            #[cfg(feature = "lang-python")]
            if Self::is_python_path(input.rel_path) {
                let extraction = self.extract_cached(input.rel_path, source_bytes);
                let state = match match_python_symbols(
                    &extraction,
                    input.rel_path,
                    input.symbol_name,
                    input.canonical_key,
                    input.signature_hash,
                ) {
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
                    PythonMatch::ParseUnavailable => AnchorState::VerificationUnavailable,
                    PythonMatch::NotFound => AnchorState::CodeModifiedSinceSaved,
                };
                return AnchorVerification {
                    state,
                    upgrade: None,
                };
            }
            return AnchorVerification {
                state: AnchorState::VerificationUnavailable,
                upgrade: None,
            };
        }

        // Priority 2: Legacy Python anchor verification + single-buffer AST-v2 upgrade.
        #[cfg(feature = "lang-python")]
        if Self::is_python_path(input.rel_path)
            && input
                .symbol_name
                .map(str::trim)
                .is_some_and(|s| !s.is_empty())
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
            return match match_python_symbols(
                &extraction,
                input.rel_path,
                input.symbol_name,
                input.canonical_key,
                input.signature_hash,
            ) {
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
                PythonMatch::ParseUnavailable | PythonMatch::NotFound => AnchorVerification {
                    state: AnchorState::VerificationUnavailable,
                    upgrade: None,
                },
            };
        }

        self.legacy.verify_anchor_bytes(input, source_bytes)
    }

    fn is_ast_v2_compatible(&self, raw_fp_v2: &str) -> bool {
        #[cfg(feature = "lang-python")]
        {
            ast_v2_metadata_compatible(
                raw_fp_v2,
                "python",
                AST_V2_NORMALIZER_VER,
                PYTHON_GRAMMAR_EPOCH,
            )
        }
        #[cfg(not(feature = "lang-python"))]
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
                let target_sym = input
                    .canonical_key
                    .and_then(SymbolKey::from_canonical_string)
                    .map(|k| k.name)
                    .or_else(|| {
                        input
                            .symbol_name
                            .map(|s| clean_symbol_name(Some(s)))
                            .filter(|s| !s.is_empty())
                    });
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
        self.legacy
            .matches_relocation_candidate(input, candidate_rel_path, candidate_bytes)
    }
}
