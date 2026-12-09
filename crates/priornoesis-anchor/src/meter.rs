use crate::{NUDGE_COOLDOWN_SECONDS, SOFT_BLOAT_TOKEN_BUDGET};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AdaptiveMeterState {
    pub compact_epoch: i64,
    pub lifecycle_tracked: bool,
    pub last_compact_epoch_ts: f64,
    pub accumulated_tool_tokens: i64,
    pub last_nudge_tokens: i64,
    pub last_transcript_nudge_tokens: i64,
    pub last_tool_nudge_tokens: i64,
    pub epoch_nudge_count: i64,
    pub last_nudge_ts: f64,
    pub high_water_warned_at_tokens: i64,
    pub tool_calls: i64,
    pub transcript_path: Option<String>,
    pub transcript_ino: u64,
    pub read_offset: u64,
    pub epoch_start_offset: u64,
    pub baseline_transcript_bytes: u64,
    #[serde(default)]
    pub baseline_initialized: bool,
    #[serde(default)]
    pub transcript_generation: u64,
    #[serde(default)]
    pub compact_pending_completion_epoch: Option<i64>,
    #[serde(default)]
    pub post_compact_activity_observed: bool,
    pub last_seen_transcript_bytes: u64,
    pub handled_checkpoints: Vec<String>,
    pub provider_usage_tokens: Option<i64>,
    pub context_window_tokens: Option<i64>,
    pub agy_pref_emitted_epoch: Option<i64>,
    pub last_seen_head_sha: String,
}

impl AdaptiveMeterState {
    pub fn reset_epoch_counters(&mut self) {
        self.accumulated_tool_tokens = 0;
        self.last_nudge_tokens = 0;
        self.last_transcript_nudge_tokens = 0;
        self.last_tool_nudge_tokens = 0;
        self.epoch_nudge_count = 0;
        self.high_water_warned_at_tokens = 0;
        self.last_nudge_ts = 0.0;
        self.tool_calls = 0;
    }

    pub fn bump_compact_epoch(&mut self, now: f64, dedup_window_sec: f64) -> i64 {
        if dedup_window_sec > 0.0
            && self.last_compact_epoch_ts > 0.0
            && (now - self.last_compact_epoch_ts) < dedup_window_sec
        {
            return self.compact_epoch;
        }
        self.compact_epoch += 1;
        self.last_compact_epoch_ts = now;
        self.compact_epoch
    }
}

pub fn next_nudge_delta(epoch_nudge_count: i64) -> Option<i64> {
    match epoch_nudge_count {
        c if c <= 0 => Some(SOFT_BLOAT_TOKEN_BUDGET),
        1 => Some(65_000),
        2 => Some(95_000),
        _ => None,
    }
}

#[derive(Debug, Clone)]
pub enum NudgeDecision {
    None,
    HighWater {
        text: String,
        provider_usage_tokens: i64,
        tier: &'static str,
    },
    Meter {
        text: String,
        tier: &'static str,
    },
}

/// 4-Tier Adaptive Context Meter (IBC #5, ADR-007).
/// Tier 1: Host usage + host window (72% early, 84% high-water).
/// Tier 2: Host usage + configured window (`JEV_CONTEXT_WINDOW`).
/// Tier 3: Transcript delta bytes (`38k` / `+65k` / `+95k`).
/// Tier 4: Unknown window & no transcript -> tool-token / milestone checkpoint (NO 200k-500k guess!).
pub fn evaluate_pre_invocation_nudge(
    meter: &mut AdaptiveMeterState,
    transcript_tokens: i64,
    has_transcript: bool,
    now_ts: f64,
) -> NudgeDecision {
    let p_usage = meter.provider_usage_tokens;
    let configured_window = priornoesis_core::envcompat::var("JEV_CONTEXT_WINDOW")
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .filter(|&w| w > 0);

    let (eff_window, window_tier) = match (meter.context_window_tokens, configured_window) {
        (Some(w), _) if w > 0 => (Some(w), "host_window"),
        (_, Some(w)) => (Some(w), "configured_window"),
        _ => (None, "unknown_window"),
    };

    // Tier 1 & Tier 2: Known context window + provider usage
    if let (Some(usage), Some(win)) = (p_usage, eff_window) {
        let early_thresh = ((win as f64) * 0.72).round() as i64;
        let hw_thresh = ((win as f64) * 0.84).round() as i64;
        let renudge_delta = ((win as f64) * 0.10).round().max(10_000.0) as i64;
        if usage >= hw_thresh
            && (meter.high_water_warned_at_tokens == 0
                || (usage - meter.high_water_warned_at_tokens) >= renudge_delta)
        {
            meter.high_water_warned_at_tokens = usage;
            meter.last_nudge_ts = now_ts;
            let pct = ((usage as f64 / win as f64) * 100.0).round() as i64;
            return NudgeDecision::HighWater {
                text: format!(
                    "[Anchor Meter — High Context ~{}k/{}k tokens ({pct}%)] Approaching auto-compact ceiling. Advisory only (does not grant write authorization). Checkpointing writes outside the repo to durable state.sqlite + cache.sqlite: if permitted and useful unresolved working memory remains, consider `priornoesis anchor quick-save --compact --repo . --goal \"...\" --pin \"...\" --next \"...\"` at a safe boundary to preserve working memory.",
                    usage / 1000,
                    win / 1000
                ),
                provider_usage_tokens: usage,
                tier: window_tier,
            };
        }
        if usage >= early_thresh
            && meter.epoch_nudge_count == 0
            && (now_ts - meter.last_nudge_ts) >= NUDGE_COOLDOWN_SECONDS
        {
            meter.epoch_nudge_count += 1;
            meter.last_nudge_ts = now_ts;
            let pct = ((usage as f64 / win as f64) * 100.0).round() as i64;
            return NudgeDecision::Meter {
                text: format_anchor_meter_nudge(
                    &format!("~{}k/{}k prompt tokens ({pct}%).", usage / 1000, win / 1000),
                    true,
                ),
                tier: window_tier,
            };
        }
    }

    // Tier 3: Transcript delta heuristic
    if has_transcript {
        if let Some(needed) = next_nudge_delta(meter.epoch_nudge_count) {
            if (transcript_tokens - meter.last_transcript_nudge_tokens) >= needed
                && (now_ts - meter.last_nudge_ts) >= NUDGE_COOLDOWN_SECONDS
            {
                let is_first = meter.epoch_nudge_count == 0;
                meter.last_transcript_nudge_tokens = transcript_tokens;
                meter.last_nudge_tokens = transcript_tokens;
                meter.epoch_nudge_count += 1;
                meter.last_nudge_ts = now_ts;
                meter.accumulated_tool_tokens =
                    meter.accumulated_tool_tokens.max(transcript_tokens);
                let prefix = match p_usage {
                    Some(pu) if pu > 0 => format!(
                        "~{}k prompt tokens (post-checkpoint ~{}k).",
                        pu / 1000,
                        transcript_tokens / 1000
                    ),
                    _ => format!(
                        "~{}k est. transcript-growth tokens since last epoch/checkpoint.",
                        transcript_tokens / 1000
                    ),
                };
                return NudgeDecision::Meter {
                    text: format_anchor_meter_nudge(&prefix, is_first),
                    tier: "transcript_delta_heuristic",
                };
            }
        }
    }

    // Tier 4: Unknown window & no transcript -> milestone/tool-call checkpoint
    if !has_transcript && eff_window.is_none() && meter.tool_calls >= 25 && meter.epoch_nudge_count == 0
        && (now_ts - meter.last_nudge_ts) >= NUDGE_COOLDOWN_SECONDS
    {
        meter.epoch_nudge_count += 1;
        meter.last_nudge_ts = now_ts;
        return NudgeDecision::Meter {
            text: format_anchor_meter_nudge(
                &format!("{} tool calls since last checkpoint (context window unknown).", meter.tool_calls),
                true,
            ),
            tier: "tool_call_milestone",
        };
    }

    NudgeDecision::None
}

pub fn format_anchor_meter_nudge(usage_prefix: &str, is_first: bool) -> String {
    if is_first {
        format!(
            "[Anchor Meter] {usage_prefix} Advisory only (does not grant write authorization); checkpointing writes outside the repo to durable `state.sqlite` + `cache.sqlite`: if permitted and useful unresolved working memory remains, consider `priornoesis anchor quick-save --compact --repo . --goal \"...\" --pin \"...\" --next \"...\"` at a safe boundary, then `/compact`."
        )
    } else {
        format!(
            "[Anchor Meter] {usage_prefix} Advisory only (does not grant write authorization); if useful unresolved working memory remains, consider `priornoesis anchor quick-save --compact` at a safe boundary, then `/compact`."
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn d2_nudges_truthfully_describe_external_sqlite_without_cache_only_or_plan_mode_claims() {
        let mut hw_meter = AdaptiveMeterState {
            provider_usage_tokens: Some(85_000),
            context_window_tokens: Some(100_000),
            ..Default::default()
        };
        match evaluate_pre_invocation_nudge(&mut hw_meter, 0, true, 1000.0) {
            NudgeDecision::HighWater { text, .. } => {
                assert!(!text.contains("cache-only"));
                assert!(!text.contains("Safe in Plan Mode"));
                assert!(text.contains("Advisory only"));
                assert!(text.contains("does not grant write authorization"));
                assert!(text.contains("state.sqlite"));
                assert!(text.contains("cache.sqlite"));
            }
            other => panic!("expected HighWater, got {other:?}"),
        }

        let mut early_meter = AdaptiveMeterState {
            provider_usage_tokens: Some(73_000),
            context_window_tokens: Some(100_000),
            ..Default::default()
        };
        match evaluate_pre_invocation_nudge(&mut early_meter, 0, true, 1000.0) {
            NudgeDecision::Meter { text, .. } => {
                assert!(!text.contains("cache-only"));
                assert!(!text.contains("Safe in Plan Mode"));
                assert!(text.contains("Advisory only"));
                assert!(text.contains("does not grant write authorization"));
                assert!(text.contains("state.sqlite"));
                assert!(text.contains("cache.sqlite"));
            }
            other => panic!("expected Meter, got {other:?}"),
        }

        // Cooldown (90s) remains intact for regular nudges
        assert!(matches!(
            evaluate_pre_invocation_nudge(&mut early_meter, 120_000, true, 1030.0),
            NudgeDecision::None
        ));
    }
}
