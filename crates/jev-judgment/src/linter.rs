use crate::readers::extract_questions_map;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::sync::LazyLock;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintIssue {
    pub code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub question: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintReport {
    pub ok: bool,
    pub question_count: usize,
    pub errors: Vec<LintIssue>,
    pub warnings: Vec<LintIssue>,
}

static QID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_-]{1,64}$").expect("valid regex"));
static OPAQUE_OPT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[a-zA-Z]|[0-9]+|(?:opt|option|choice|cat|category|item|label)[_-]?[0-9a-zA-Z])$")
        .expect("valid regex")
});
static GYMNASTICS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:not if|pick this even if|unless they|if none of the|only when none|do not pick if)\b")
        .expect("valid regex")
});
static DECISION_VERB_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:what should\b.*\bdo|should (?:we|support|the agent|the system) (?:escalate|approve|reject|block|route)|determine the best (?:course of )?action)\b")
        .expect("valid regex")
});
static COMPOUND_MARKERS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:\band/or\b|\b(?:or|and)\s+whether\b|\band\s+also\b|;\s*(?:and\b|or\b)?\s*\w+)")
        .expect("valid regex")
});
static TWO_CLAUSE_COMMA_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^[^,]+,\s*(?:or|and)\s+(?:does|did|is|are|has|have|can|will|should|threaten\w*|ask\w*|request\w*|want\w*|report\w*|mention\w*|violat\w*|break\w*)\b")
        .expect("valid regex")
});
static ADJ_AND_CLAUSE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:angry|upset|frustrated|urgent|late|invalid)\s+and\s+(?:asking|requesting|wanting|threatening|demanding)\b")
        .expect("valid regex")
});
static RELATIVE_LEVEL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:previous level|next level|above level|worse than level|more than level)\b")
        .expect("valid regex")
});

static CATCHALL_KEYS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    ["other", "others", "none", "none_of_the_above", "unknown", "misc", "fallback"]
        .into_iter()
        .collect()
});
static CLOSED_WORLD_NEG_KEYS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    ["unrelated_noise", "not_applicable", "no_violation", "none_apply", "no_issue"]
        .into_iter()
        .collect()
});

fn is_compound_question(text: &str) -> bool {
    COMPOUND_MARKERS_RE.is_match(text)
        || TWO_CLAUSE_COMMA_RE.is_match(text)
        || ADJ_AND_CLAUSE_RE.is_match(text)
}

fn flatten_text(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Array(arr) => arr.iter().map(flatten_text).collect::<Vec<_>>().join(" "),
        Value::Object(map) => map.values().map(flatten_text).collect::<Vec<_>>().join(" "),
        _ => String::new(),
    }
}

pub fn lint_questions(payload_or_questions: &Value) -> LintReport {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    let Some(root_obj) = payload_or_questions.as_object() else {
        errors.push(LintIssue {
            code: "INVALID_ROOT".to_string(),
            question: None,
            message: "Input must be a JSON object.".to_string(),
        });
        return LintReport {
            ok: false,
            question_count: 0,
            errors,
            warnings,
        };
    };

    let Some((questions, _model)) = extract_questions_map(payload_or_questions) else {
        errors.push(LintIssue {
            code: "EMPTY_QUESTIONS".to_string(),
            question: None,
            message: "'questions' must be a non-empty object.".to_string(),
        });
        return LintReport {
            ok: false,
            question_count: 0,
            errors,
            warnings,
        };
    };

    let is_wrapper = root_obj.contains_key("questions")
        && root_obj
            .get("questions")
            .and_then(|q| q.get("type"))
            .and_then(|t| t.as_str())
            .map(|t| !matches!(t, "noul" | "choice" | "score" | "box"))
            .unwrap_or(true);

    if is_wrapper {
        if let Some(state_val) = root_obj.get("state").filter(|v| !v.is_null()) {
            if let Ok(serialized) = serde_json::to_string(state_val) {
                let state_chars = serialized.chars().count();
                if state_chars > 24_000 {
                    warnings.push(LintIssue {
                        code: "LARGE_STATE".to_string(),
                        question: Some("*".to_string()),
                        message: format!(
                            "State is {state_chars} chars (~{} tokens). Strip unused fields or pre-screen with a cheap noul to avoid context rot.",
                            state_chars / 4
                        ),
                    });
                }
            }
        }
    }

    if questions.is_empty() {
        errors.push(LintIssue {
            code: "EMPTY_QUESTIONS".to_string(),
            question: None,
            message: "'questions' must be a non-empty object.".to_string(),
        });
        return LintReport {
            ok: false,
            question_count: 0,
            errors,
            warnings,
        };
    }

    let has_noul = questions
        .values()
        .any(|s| s.get("type").and_then(|t| t.as_str()) == Some("noul"));
    let has_box = questions
        .values()
        .any(|s| s.get("type").and_then(|t| t.as_str()) == Some("box"));

    if has_box && !has_noul {
        warnings.push(LintIssue {
            code: "UNPAIRED_BOX".to_string(),
            question: Some("*".to_string()),
            message: "'box' always emits coordinates even when absent; pair it with a confirming 'noul' in the same request.".to_string(),
        });
    }

    for (qid, spec_val) in &questions {
        if !QID_RE.is_match(qid) {
            errors.push(LintIssue {
                code: "INVALID_QUESTION_ID".to_string(),
                question: Some(qid.clone()),
                message: "Question ID must match ^[A-Za-z0-9_-]{1,64}$ for cross-provider compatibility.".to_string(),
            });
        }
        let Some(spec) = spec_val.as_object() else {
            errors.push(LintIssue {
                code: "INVALID_QUESTION_SPEC".to_string(),
                question: Some(qid.clone()),
                message: "Question spec must be a JSON object.".to_string(),
            });
            continue;
        };

        let qtype = spec.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if !matches!(qtype, "noul" | "choice" | "score" | "box") {
            errors.push(LintIssue {
                code: "UNKNOWN_TYPE".to_string(),
                question: Some(qid.clone()),
                message: format!("Unsupported question type {qtype:?}; expected noul, choice, score, or box."),
            });
            continue;
        }

        let instr_text = spec
            .get("instructions")
            .map(flatten_text)
            .unwrap_or_default()
            .trim()
            .to_string();

        if instr_text.is_empty() {
            warnings.push(LintIssue {
                code: "EMPTY_INSTRUCTIONS".to_string(),
                question: Some(qid.clone()),
                message: "Question IDs are not sent to JEV; write the full question in 'instructions'.".to_string(),
            });
        } else {
            if DECISION_VERB_RE.is_match(&instr_text) {
                warnings.push(LintIssue {
                    code: "ASKING_FOR_DECISION".to_string(),
                    question: Some(qid.clone()),
                    message: "Instructions ask JEV to make the final decision/action. Ask observable judgments instead and put action logic in code.".to_string(),
                });
            }
            if matches!(qtype, "noul" | "score") && is_compound_question(&instr_text) {
                warnings.push(LintIssue {
                    code: "COMPOUND_QUESTION".to_string(),
                    question: Some(qid.clone()),
                    message: "Instructions appear to join multiple conditions ('or'/'and' clauses). Split into separate atomic questions in the same request.".to_string(),
                });
            }
        }

        let criteria = spec.get("criteria");
        match qtype {
            "choice" => {
                let Some(crit_map) = criteria.and_then(|v| v.as_object()).filter(|m| !m.is_empty()) else {
                    errors.push(LintIssue {
                        code: "INVALID_CHOICE_CRITERIA".to_string(),
                        question: Some(qid.clone()),
                        message: "'choice' requires a non-empty 'criteria' object mapping option names to descriptions.".to_string(),
                    });
                    continue;
                };
                if crit_map.len() > 255 {
                    errors.push(LintIssue {
                        code: "TOO_MANY_OPTIONS".to_string(),
                        question: Some(qid.clone()),
                        message: format!("'choice' supports at most 255 options (got {}). Use 2-pass shortlist or hierarchical choice.", crit_map.len()),
                    });
                }
                let opaque: Vec<String> = crit_map
                    .keys()
                    .filter(|k| OPAQUE_OPT_RE.is_match(k))
                    .cloned()
                    .collect();
                if !opaque.is_empty() {
                    let sample: Vec<&str> = opaque.iter().take(4).map(|s| s.as_str()).collect();
                    warnings.push(LintIssue {
                        code: "OPAQUE_OPTION_NAMES".to_string(),
                        question: Some(qid.clone()),
                        message: format!("Option keys {sample:?} are sent to the model; use descriptive names (e.g. 'billing_refund'), never 'A'/'opt_1'."),
                    });
                }
                let catchalls: Vec<&String> = crit_map
                    .keys()
                    .filter(|k| CATCHALL_KEYS.contains(k.to_ascii_lowercase().as_str()))
                    .collect();
                let has_closed_neg = crit_map
                    .keys()
                    .any(|k| CLOSED_WORLD_NEG_KEYS.contains(k.to_ascii_lowercase().as_str()));
                if !catchalls.is_empty() && !has_noul {
                    warnings.push(LintIssue {
                        code: "CATCHALL_CHOICE_OPTION".to_string(),
                        question: Some(qid.clone()),
                        message: format!("Option '{}' competes with real options for probability; prefer a companion 'noul' asking whether any option fits.", catchalls[0]),
                    });
                } else if !has_noul && !has_closed_neg {
                    warnings.push(LintIssue {
                        code: "UNPAIRED_CHOICE".to_string(),
                        question: Some(qid.clone()),
                        message: "'choice' always selects one option even when none fit; pair it with a gating 'noul' question in the same request.".to_string(),
                    });
                }
                for (opt_k, opt_v) in crit_map {
                    let opt_text = flatten_text(opt_v);
                    if GYMNASTICS_RE.is_match(&opt_text) || opt_text.chars().count() > 260 {
                        warnings.push(LintIssue {
                            code: "PROMPT_GYMNASTICS".to_string(),
                            question: Some(format!("{qid}.{opt_k}")),
                            message: "Option criteria embeds branching caveats or long prose rules. Decompose into separate 'noul' questions and combine in code.".to_string(),
                        });
                        break;
                    }
                }
            }
            "score" => {
                let Some(crit_arr) = criteria.and_then(|v| v.as_array()).filter(|a| !a.is_empty()) else {
                    errors.push(LintIssue {
                        code: "INVALID_SCORE_CRITERIA".to_string(),
                        question: Some(qid.clone()),
                        message: "'score' requires a non-empty 'criteria' array of ordered level descriptions.".to_string(),
                    });
                    continue;
                };
                if crit_arr.len() > 10 {
                    errors.push(LintIssue {
                        code: "TOO_MANY_SCORE_LEVELS".to_string(),
                        question: Some(qid.clone()),
                        message: format!("'score' supports at most 10 levels (got {}).", crit_arr.len()),
                    });
                }
                if crit_arr.len() < 2 {
                    warnings.push(LintIssue {
                        code: "SINGLE_LEVEL_SCORE".to_string(),
                        question: Some(qid.clone()),
                        message: "'score' should define at least 2 distinct situational levels.".to_string(),
                    });
                }
                for (lv_idx, lv) in crit_arr.iter().enumerate() {
                    let lv_text = flatten_text(lv).trim().to_string();
                    if lv_text.chars().all(|c| c.is_ascii_digit())
                        || lv_text.chars().count() < 6
                        || RELATIVE_LEVEL_RE.is_match(&lv_text)
                    {
                        warnings.push(LintIssue {
                            code: "WEAK_SCORE_LEVEL".to_string(),
                            question: Some(format!("{qid}[{lv_idx}]")),
                            message: "Each score level is judged in isolation; describe a concrete situation rather than bare numbers, labels, or 'worse than previous'.".to_string(),
                        });
                        break;
                    }
                }
            }
            "noul" => {
                if let Some(crit) = criteria.filter(|c| !c.is_null()) {
                    let valid_obj = crit
                        .as_object()
                        .map(|m| m.keys().all(|k| k == "true" || k == "false"))
                        .unwrap_or(false);
                    if !valid_obj {
                        errors.push(LintIssue {
                            code: "INVALID_NOUL_CRITERIA".to_string(),
                            question: Some(qid.clone()),
                            message: "'noul' criteria must be null/omitted or an object with 'true' and/or 'false' keys.".to_string(),
                        });
                    } else if let Some(false_v) = crit.get("false") {
                        let ft = flatten_text(false_v).trim().to_ascii_lowercase();
                        if ft.starts_with("not ") && ft.split_whitespace().count() <= 5 {
                            warnings.push(LintIssue {
                                code: "NEGATIVE_FALSE_CRITERION".to_string(),
                                question: Some(qid.clone()),
                                message: "Describe 'criteria.false' as a concrete situation (e.g. 'package arrived on time'), not merely 'not X'.".to_string(),
                            });
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if questions.len() == 1 && !warnings.is_empty() {
        warnings.push(LintIssue {
            code: "SINGLE_QUESTION_SMELL".to_string(),
            question: Some("*".to_string()),
            message: "Only 1 question in payload alongside design warnings. Consider fanning out multiple atomic judgments in this single request.".to_string(),
        });
    }

    LintReport {
        ok: errors.is_empty(),
        question_count: questions.len(),
        errors,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn unpaired_choice_warns_until_paired_with_noul() {
        let unpaired = json!({
            "topic": {
                "type": "choice",
                "instructions": "Which billing category describes this ticket?",
                "criteria": {
                    "refund_request": "Customer asks for money back.",
                    "invoice_copy": "Customer asks for a PDF invoice."
                }
            }
        });
        let rep1 = lint_questions(&unpaired);
        assert!(rep1.ok);
        assert!(rep1.warnings.iter().any(|w| w.code == "UNPAIRED_CHOICE"));

        let paired = json!({
            "topic": unpaired["topic"],
            "is_billing": {
                "type": "noul",
                "instructions": "Is this ticket about billing, charges, refunds, or invoices?"
            }
        });
        let rep2 = lint_questions(&paired);
        assert!(rep2.ok);
        assert!(rep2.warnings.is_empty());
    }
}
