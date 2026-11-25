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
    InvalidCanonicalKey(String),
    ParseUnavailable,
    NotFound,
}

#[cfg(feature = "lang-python")]
fn normalize_rel_path(p: &str) -> String {
    p.trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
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
        self.legacy
            .matches_relocation_candidate(input, candidate_rel_path, candidate_bytes)
    }
}
