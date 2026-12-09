use crate::{DecisionRequest, JudgmentError, NoulBand, ValidationMode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponseValidationError {
    EnvelopeInvalid(String),
    QuestionViolation { qid: String, reason: String },
}

impl std::fmt::Display for ResponseValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EnvelopeInvalid(msg) => write!(f, "{msg}"),
            Self::QuestionViolation { qid, reason } => write!(f, "{qid}: {reason}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SanitizedResponse {
    pub value: Value,
    pub violations: Vec<ResponseValidationError>,
    pub valid_or_refusal_count: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChoiceAnswer {
    pub choice: String,
    pub top_probability: f64,
    pub probabilities: BTreeMap<String, f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScoreAnswer {
    pub score: f64,
    pub confidence: f64,
    pub probabilities: BTreeMap<String, f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoxAnswer {
    pub top: f64,
    pub bottom: f64,
    pub left: f64,
    pub right: f64,
    pub confidence: Option<f64>,
}

fn unwrap_answers(resp_or_answers: &Value) -> Option<&Map<String, Value>> {
    let obj = resp_or_answers.as_object()?;
    if let Some(answers) = obj.get("answers").and_then(|v| v.as_object()) {
        return Some(answers);
    }
    Some(obj)
}

fn as_finite_f64(val: &Value) -> Option<f64> {
    if val.is_boolean() {
        return None;
    }
    let f = val.as_f64()?;
    f.is_finite().then_some(f)
}

/// Fail-closed noul reader: returns P(yes) in [0.0, 1.0], or None on refusal/missing/NaN/Inf/OOB.
pub fn read_noul(resp_or_answers: &Value, question_id: &str) -> Option<f64> {
    let ans = unwrap_answers(resp_or_answers)?.get(question_id)?.as_object()?;
    if ans.get("type").and_then(|v| v.as_str()) != Some("noul") {
        return None;
    }
    let val = ans.get("noul")?;
    let f = as_finite_f64(val)?;
    (0.0..=1.0).contains(&f).then_some(f)
}

/// Fail-closed noul band classifier: `>= high` -> Yes, `<= low` -> No, middle/None/NaN -> Unsure.
pub fn noul_band(prob: Option<f64>, low: f64, high: f64) -> NoulBand {
    match prob {
        Some(p) if p.is_finite() && (0.0..=1.0).contains(&p) => {
            if p >= high {
                NoulBand::Yes
            } else if p <= low {
                NoulBand::No
            } else {
                NoulBand::Unsure
            }
        }
        _ => NoulBand::Unsure,
    }
}

pub fn read_choice(resp_or_answers: &Value, question_id: &str) -> Option<ChoiceAnswer> {
    read_choice_validated(resp_or_answers, question_id, None)
}

/// Request-aware choice reader (IBC #3): if `req_question` is given, `picked` MUST exist in `criteria` keys.
pub fn read_choice_validated(
    resp_or_answers: &Value,
    question_id: &str,
    req_question: Option<&Value>,
) -> Option<ChoiceAnswer> {
    let ans = unwrap_answers(resp_or_answers)?.get(question_id)?.as_object()?;
    if ans.get("type").and_then(|v| v.as_str()) != Some("choice") {
        return None;
    }
    let picked = ans.get("choice").and_then(|v| v.as_str())?;
    if picked.is_empty() {
        return None;
    }

    if let Some(criteria) = req_question
        .and_then(|q| q.get("criteria"))
        .and_then(|c| c.as_object())
    {
        if !criteria.contains_key(picked) {
            return None;
        }
    }

    let mut probs = BTreeMap::new();
    if let Some(raw_probs) = ans.get("probabilities").and_then(|v| v.as_object()) {
        for (k, v) in raw_probs {
            if let Some(f) = as_finite_f64(v) {
                if (0.0..=1.0).contains(&f) {
                    probs.insert(k.clone(), f);
                }
            }
        }
    }

    let conf_val = ans
        .get("confidence")
        .and_then(as_finite_f64)
        .filter(|f| (0.0..=1.0).contains(f))
        .unwrap_or(0.0);
    let top_probability = probs.get(picked).copied().unwrap_or(conf_val);

    Some(ChoiceAnswer {
        choice: picked.to_string(),
        top_probability,
        probabilities: probs,
    })
}

pub fn read_score(resp_or_answers: &Value, question_id: &str) -> Option<ScoreAnswer> {
    read_score_validated(resp_or_answers, question_id, None)
}

/// Request-aware score reader (IBC #3): if `req_question.criteria` is an array of len N, score must be in [0.0, N-1].
pub fn read_score_validated(
    resp_or_answers: &Value,
    question_id: &str,
    req_question: Option<&Value>,
) -> Option<ScoreAnswer> {
    let ans = unwrap_answers(resp_or_answers)?.get(question_id)?.as_object()?;
    if ans.get("type").and_then(|v| v.as_str()) != Some("score") {
        return None;
    }
    let sc = as_finite_f64(ans.get("score")?)?;

    if let Some(criteria) = req_question
        .and_then(|q| q.get("criteria"))
        .and_then(|c| c.as_array())
    {
        if !criteria.is_empty() {
            let max_idx = (criteria.len() - 1) as f64;
            if sc < 0.0 || sc > max_idx {
                return None;
            }
        }
    }

    let conf = ans
        .get("confidence")
        .and_then(as_finite_f64)
        .filter(|f| (0.0..=1.0).contains(f))
        .unwrap_or(0.0);

    let mut probs = BTreeMap::new();
    if let Some(raw_probs) = ans.get("probabilities").and_then(|v| v.as_object()) {
        for (k, v) in raw_probs {
            if let Some(f) = as_finite_f64(v) {
                if (0.0..=1.0).contains(&f) {
                    probs.insert(k.clone(), f);
                }
            }
        }
    }

    Some(ScoreAnswer {
        score: sc,
        confidence: conf,
        probabilities: probs,
    })
}

pub fn read_box(resp_or_answers: &Value, question_id: &str) -> Option<BoxAnswer> {
    let ans = unwrap_answers(resp_or_answers)?.get(question_id)?.as_object()?;
    if ans.get("type").and_then(|v| v.as_str()) != Some("box") {
        return None;
    }
    let b = ans.get("box")?.as_object()?;
    let top = as_finite_f64(b.get("top")?)?;
    let bottom = as_finite_f64(b.get("bottom")?)?;
    let left = as_finite_f64(b.get("left")?)?;
    let right = as_finite_f64(b.get("right")?)?;
    for v in [top, bottom, left, right] {
        if !(0.0..=1.0).contains(&v) {
            return None;
        }
    }
    if top > bottom || left > right {
        return None;
    }
    let confidence = match ans.get("confidence") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let f = as_finite_f64(v)?;
            if !(0.0..=1.0).contains(&f) {
                return None;
            }
            Some(f)
        }
    };
    Some(BoxAnswer {
        top,
        bottom,
        left,
        right,
        confidence,
    })
}

pub fn find_refusals(resp: &Value) -> Vec<String> {
    let Some(answers) = resp.get("answers").and_then(|v| v.as_object()) else {
        return Vec::new();
    };
    answers
        .iter()
        .filter_map(|(qid, ans)| {
            let obj = ans.as_object()?;
            (obj.get("type").and_then(|v| v.as_str()) == Some("refusal")).then(|| qid.clone())
        })
        .collect()
}

/// Request-aware validation and fail-closed sanitization of a full response against original questions.
pub fn validate_and_sanitize_response(
    req: &DecisionRequest,
    resp: &Value,
    mode: ValidationMode,
) -> Result<SanitizedResponse, JudgmentError> {
    if mode == ValidationMode::Off {
        return Ok(SanitizedResponse {
            value: resp.clone(),
            violations: Vec::new(),
            valid_or_refusal_count: req.questions.len(),
        });
    }
    let Some(resp_obj) = resp.as_object() else {
        return Err(JudgmentError::TransientError(
            "Invalid JEV response envelope: expected JSON object".to_string(),
        ));
    };
    let Some(answers) = resp_obj.get("answers").and_then(|v| v.as_object()) else {
        return Err(JudgmentError::TransientError(
            "Invalid JEV response envelope: missing 'answers' object".to_string(),
        ));
    };

    let mut sanitized = resp.clone();
    let mut violations = Vec::new();
    let mut valid_or_refusal_count = 0usize;

    // Strip any unrequested answer keys so caller never sees hallucinated/extra QIDs.
    if let Some(san_answers) = sanitized.get_mut("answers").and_then(|v| v.as_object_mut()) {
        san_answers.retain(|k, _| req.questions.contains_key(k));
    }

    for (qid, qspec) in &req.questions {
        let Some(raw_ans) = answers.get(qid) else {
            let reason = "missing answer".to_string();
            violations.push(ResponseValidationError::QuestionViolation {
                qid: qid.clone(),
                reason: reason.clone(),
            });
            sanitized["answers"][qid] = json!({"type": "invalid_answer", "violation": reason});
            continue;
        };
        let Some(ans) = raw_ans.as_object() else {
            let reason = "answer is not a JSON object".to_string();
            violations.push(ResponseValidationError::QuestionViolation {
                qid: qid.clone(),
                reason: reason.clone(),
            });
            sanitized["answers"][qid] = json!({"type": "invalid_answer", "violation": reason});
            continue;
        };
        let atype = ans.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if atype == "refusal" {
            valid_or_refusal_count += 1;
            continue;
        }
        let expected = qspec.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if !expected.is_empty() && atype != expected {
            let reason = format!("expected answer type '{expected}', got '{atype}'");
            violations.push(ResponseValidationError::QuestionViolation {
                qid: qid.clone(),
                reason: reason.clone(),
            });
            sanitized["answers"][qid] = json!({"type": "invalid_answer", "violation": reason});
            continue;
        }
        let failure_reason = match atype {
            "noul" => read_noul(resp, qid)
                .is_none()
                .then(|| "invalid noul value".to_string()),
            "choice" => read_choice_validated(resp, qid, Some(qspec))
                .is_none()
                .then(|| "choice answer outside criteria bounds".to_string()),
            "score" => read_score_validated(resp, qid, Some(qspec))
                .is_none()
                .then(|| "score answer outside criteria bounds".to_string()),
            "box" => read_box(resp, qid)
                .is_none()
                .then(|| "invalid box coordinates".to_string()),
            other => Some(format!("unknown answer type '{other}'")),
        };
        if let Some(reason) = failure_reason {
            violations.push(ResponseValidationError::QuestionViolation {
                qid: qid.clone(),
                reason: reason.clone(),
            });
            sanitized["answers"][qid] = json!({"type": "invalid_answer", "violation": reason});
        } else {
            valid_or_refusal_count += 1;
        }
    }

    if !violations.is_empty() {
        let v_msgs: Vec<String> = violations.iter().map(|v| v.to_string()).collect();
        sanitized["_jev_validation"] = json!({
            "degraded": true,
            "violations": v_msgs,
        });
    }

    Ok(SanitizedResponse {
        value: sanitized,
        violations,
        valid_or_refusal_count,
    })
}

/// Request-aware validation of a full response against original questions.
pub fn validate_response(req: &DecisionRequest, resp: &Value, mode: ValidationMode) -> Vec<String> {
    match validate_and_sanitize_response(req, resp, mode) {
        Ok(san) => san.violations.into_iter().map(|v| v.to_string()).collect(),
        Err(e) => vec![e.to_string()],
    }
}

pub fn extract_questions_map(obj: &Value) -> Option<(Map<String, Value>, Option<String>)> {
    let map = obj.as_object()?;
    if let Some(inner) = map.get("questions").and_then(|v| v.as_object()) {
        let inner_type = inner.get("type").and_then(|v| v.as_str());
        if !matches!(inner_type, Some("noul" | "choice" | "score" | "box")) {
            let model_hint = map
                .get("model")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            return Some((inner.clone(), model_hint));
        }
    }
    Some((map.clone(), None))
}

pub fn format_decide_compact(resp: &Value, req_questions: Option<&Map<String, Value>>) -> String {
    let empty_map = Map::new();
    let answers = unwrap_answers(resp).unwrap_or(&empty_map);
    let refusals = find_refusals(resp);
    let is_degraded = resp
        .get("_jev_validation")
        .and_then(|v| v.get("degraded"))
        .and_then(|v| v.as_bool())
        == Some(true);
    let status = if is_degraded {
        format!("JEV DEGRADED | {} answers | refusals={}", answers.len(), refusals.len())
    } else if !refusals.is_empty() {
        format!("JEV WARN | {} answers | refusals={}", answers.len(), refusals.len())
    } else {
        format!("JEV OK | {} answers", answers.len())
    };
    let mut lines = vec![status];
    for (qid, ans) in answers {
        let Some(obj) = ans.as_object() else {
            lines.push(format!("  {qid}: INVALID_ANSWER"));
            continue;
        };
        let qspec = req_questions.and_then(|m| m.get(qid));
        match obj.get("type").and_then(|v| v.as_str()).unwrap_or("") {
            "refusal" => {
                let reason = obj
                    .get("reason")
                    .or_else(|| obj.get("message"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                let suffix = if reason.is_empty() {
                    String::new()
                } else {
                    let short: String = reason.chars().take(80).collect();
                    format!(" ({short})")
                };
                lines.push(format!("  {qid}: REFUSAL{suffix}"));
            }
            "noul" => match read_noul(resp, qid) {
                Some(p) => lines.push(format!("  {qid}: noul={p:.3}")),
                None => lines.push(format!("  {qid}: INVALID_NOUL")),
            },
            "choice" => match read_choice_validated(resp, qid, qspec) {
                Some(c) => {
                    let mut alts: Vec<(&String, &f64)> = c
                        .probabilities
                        .iter()
                        .filter(|(k, _)| *k != &c.choice)
                        .collect();
                    alts.sort_by(|a, b| b.1.partial_cmp(a.1).unwrap_or(std::cmp::Ordering::Equal));
                    let alt_s = if let Some((ak, av)) = alts.first() {
                        format!("; alt={ak}:{av:.2}")
                    } else {
                        String::new()
                    };
                    lines.push(format!("  {qid}: choice={} (p={:.3}{alt_s})", c.choice, c.top_probability));
                }
                None => lines.push(format!("  {qid}: INVALID_CHOICE")),
            },
            "score" => match read_score_validated(resp, qid, qspec) {
                Some(s) => {
                    let unc = if s.confidence < 0.5 { " [uncertain]" } else { "" };
                    lines.push(format!("  {qid}: score={:.2} (conf={:.2}){unc}", s.score, s.confidence));
                }
                None => lines.push(format!("  {qid}: INVALID_SCORE")),
            },
            "box" => match read_box(resp, qid) {
                Some(b) => {
                    let conf_s = b
                        .confidence
                        .map(|c| format!(" (conf={c:.2})"))
                        .unwrap_or_default();
                    lines.push(format!(
                        "  {qid}: box=[t={:.3},b={:.3},l={:.3},r={:.3}]{conf_s}",
                        b.top, b.bottom, b.left, b.right
                    ));
                }
                None => lines.push(format!("  {qid}: INVALID_BOX")),
            },
            "invalid_answer" => {
                let reason = obj
                    .get("violation")
                    .and_then(|v| v.as_str())
                    .unwrap_or("validation failed");
                lines.push(format!("  {qid}: INVALID_ANSWER ({reason})"));
            }
            _ => lines.push(format!("  {qid}: UNKNOWN_ANSWER")),
        }
    }
    if let Some(usage) = resp.get("usage").and_then(|v| v.as_object()) {
        let mut parts = Vec::new();
        if let Some(it) = usage.get("input_tokens").and_then(|v| v.as_f64()) {
            parts.push(format!("in_tok={}", it as i64));
        }
        if let Some(cost) = usage.get("cost").and_then(|v| v.as_f64()) {
            parts.push(format!("cost=${cost:.6}"));
        }
        if !parts.is_empty() {
            lines.push(format!("usage: {}", parts.join(" ")));
        }
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::noul_band;
    use serde_json::json;

    #[test]
    fn noul_band_is_fail_closed() {
        assert_eq!(noul_band(Some(0.83), 0.30, 0.70), NoulBand::Yes);
        assert_eq!(noul_band(Some(0.51), 0.30, 0.70), NoulBand::Unsure);
        assert_eq!(noul_band(Some(0.20), 0.30, 0.70), NoulBand::No);
        assert_eq!(noul_band(None, 0.30, 0.70), NoulBand::Unsure);
        assert_eq!(noul_band(Some(f64::NAN), 0.30, 0.70), NoulBand::Unsure);
        assert_eq!(noul_band(Some(1.5), 0.30, 0.70), NoulBand::Unsure);
    }

    #[test]
    fn request_aware_choice_and_score_bounds() {
        let req_c = json!({"type": "choice", "criteria": {"refund": "Refund", "billing": "Billing"}});
        let bad_c = json!({"answers": {"c": {"type": "choice", "choice": "invented_opt", "probabilities": {"invented_opt": 0.9}}}});
        assert!(read_choice_validated(&bad_c, "c", Some(&req_c)).is_none());

        let req_s = json!({"type": "score", "criteria": ["Low", "Med", "High"]});
        let bad_s = json!({"answers": {"s": {"type": "score", "score": 5.0, "confidence": 0.9}}});
        assert!(read_score_validated(&bad_s, "s", Some(&req_s)).is_none());
        let good_s = json!({"answers": {"s": {"type": "score", "score": 2.0, "confidence": 0.9}}});
        assert_eq!(read_score_validated(&good_s, "s", Some(&req_s)).unwrap().score, 2.0);
    }
}
