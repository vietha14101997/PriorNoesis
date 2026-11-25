use crate::meter::AdaptiveMeterState;
use directories::BaseDirs;
use serde_json::Value;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct TranscriptScanResult {
    pub new_compact_detected: bool,
    pub checkpoint_key: Option<String>,
    pub post_compact_growth_bytes: u64,
    pub provider_usage_tokens: Option<i64>,
    pub context_window_tokens: Option<i64>,
    pub metric_source: &'static str,
    pub compact_detection_mode: &'static str,
}

fn file_plus_wal_size(p: &Path) -> u64 {
    let Ok(meta) = fs::metadata(p) else {
        return 0;
    };
    let mut total = meta.len();
    for suffix in ["-wal", ".wal"] {
        let wp = Path::new(&format!("{}{suffix}", p.display())).to_path_buf();
        if let Ok(wm) = fs::metadata(&wp) {
            if wm.is_file() {
                total += wm.len();
            }
        }
    }
    total
}

pub fn detect_live_transcript_bytes(
    transcript_path: Option<&str>,
    conversation_id: Option<&str>,
    allow_recent_fallback: bool,
) -> (Option<String>, u64) {
    if let Some(tp_raw) = transcript_path.filter(|s| !s.trim().is_empty()) {
        let tp = jev_core::paths::expand_tilde(tp_raw.trim());
        if tp.is_file() {
            let canon = fs::canonicalize(&tp).unwrap_or(tp);
            let sz = file_plus_wal_size(&canon);
            return (Some(canon.to_string_lossy().into_owned()), sz);
        }
    }

    let Some(bd) = BaseDirs::new() else {
        return (None, 0);
    };
    let gemini_home = bd.home_dir().join(".gemini");
    let agy_products = ["antigravity", "antigravity-cli", "antigravity-ide"];

    if let Some(cid) = conversation_id.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        for prod in agy_products {
            let brain_logs = gemini_home
                .join(prod)
                .join("brain")
                .join(cid)
                .join(".system_generated")
                .join("logs");
            for log_name in ["transcript_full.jsonl", "transcript.jsonl"] {
                let cand = brain_logs.join(log_name);
                if cand.is_file() {
                    let sz = file_plus_wal_size(&cand);
                    return (Some(cand.to_string_lossy().into_owned()), sz);
                }
            }
            let conv_dir = gemini_home.join(prod).join("conversations");
            for ext in [".db", ".pb", ".jsonl", ""] {
                let cand = conv_dir.join(format!("{cid}{ext}"));
                if cand.is_file() {
                    let sz = file_plus_wal_size(&cand);
                    return (Some(cand.to_string_lossy().into_owned()), sz);
                }
            }
        }
    }

    if !allow_recent_fallback {
        return (None, 0);
    }
    (None, 0)
}

pub fn transcript_delta_tokens(
    meter: &AdaptiveMeterState,
    cur_path: Option<&str>,
    cur_bytes: u64,
) -> i64 {
    let Some(cp) = cur_path else {
        return 0;
    };
    if cur_bytes == 0 {
        return 0;
    }
    let is_binary_db = cp.ends_with(".db") || cp.ends_with(".pb");
    let divisor = if is_binary_db { 100.0 } else { 4.0 };
    let delta = if meter.transcript_path.as_deref() == Some(cp)
        && meter.baseline_transcript_bytes > 0
        && cur_bytes >= meter.baseline_transcript_bytes
    {
        cur_bytes - meter.baseline_transcript_bytes
    } else {
        let floor = if is_binary_db { 2_000_000 } else { 120_000 };
        cur_bytes.saturating_sub(floor)
    };
    ((delta as f64) / divisor).round() as i64
}

fn is_trusted_agy_checkpoint(obj: &serde_json::Map<String, Value>) -> bool {
    if obj.get("source").and_then(|v| v.as_str()) != Some("SYSTEM")
        || obj.get("type").and_then(|v| v.as_str()) != Some("CHECKPOINT")
        || obj.get("status").and_then(|v| v.as_str()) != Some("DONE")
    {
        return false;
    }
    let Some(step_val) = obj.get("step_index") else {
        return false;
    };
    if step_val.is_boolean() || step_val.as_i64().is_none() {
        return false;
    }
    obj.get("content")
        .and_then(|v| v.as_str())
        .map(|s| s.trim_start().starts_with("# Resuming from a compaction"))
        .unwrap_or(false)
}

#[cfg(unix)]
fn inode_of(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.ino()
}

#[cfg(not(unix))]
fn inode_of(_meta: &fs::Metadata) -> u64 {
    0
}

pub fn scan_antigravity_transcript(
    t_path: &Path,
    meter: &mut AdaptiveMeterState,
) -> TranscriptScanResult {
    let Ok(meta) = fs::metadata(t_path) else {
        return TranscriptScanResult {
            new_compact_detected: false,
            checkpoint_key: None,
            post_compact_growth_bytes: 0,
            provider_usage_tokens: None,
            context_window_tokens: None,
            metric_source: "unavailable",
            compact_detection_mode: "unavailable",
        };
    };
    let cur_ino = inode_of(&meta);
    let cur_size = meta.len();
    let resolved_str = fs::canonicalize(t_path)
        .unwrap_or_else(|_| t_path.to_path_buf())
        .to_string_lossy()
        .into_owned();

    if meter.transcript_path.as_deref() != Some(&resolved_str)
        || (meter.transcript_ino != 0 && cur_ino != 0 && meter.transcript_ino != cur_ino)
        || cur_size < meter.read_offset
    {
        meter.read_offset = 0;
        meter.epoch_start_offset = 0;
        meter.handled_checkpoints.clear();
        meter.provider_usage_tokens = None;
    }

    let mut new_compact_detected = false;
    let mut latest_ckpt_key = None;

    if cur_size > meter.read_offset {
        if let Ok(mut fh) = File::open(t_path) {
            if fh.seek(SeekFrom::Start(meter.read_offset)).is_ok() {
                let mut chunk = Vec::new();
                if fh.read_to_end(&mut chunk).is_ok() {
                    if let Some(last_nl) = chunk.iter().rposition(|&b| b == b'\n') {
                        let complete = &chunk[..=last_nl];
                        let mut pos = meter.read_offset;
                        meter.read_offset += (last_nl + 1) as u64;

                        for raw_line in complete.split_inclusive(|&b| b == b'\n') {
                            pos += raw_line.len() as u64;
                            let line_str = String::from_utf8_lossy(raw_line);
                            let trimmed = line_str.trim();
                            if trimmed.is_empty() {
                                continue;
                            }
                            let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed) else {
                                continue;
                            };
                            if is_trusted_agy_checkpoint(&obj) {
                                let step_idx = obj.get("step_index").and_then(|v| v.as_i64()).unwrap_or(0);
                                let created_at = obj.get("created_at").and_then(|v| v.as_str()).unwrap_or("");
                                let ckpt_key = format!("{step_idx}:{created_at}");
                                if !meter.handled_checkpoints.contains(&ckpt_key) {
                                    meter.handled_checkpoints.push(ckpt_key.clone());
                                    if meter.handled_checkpoints.len() > 32 {
                                        let drain = meter.handled_checkpoints.len() - 32;
                                        meter.handled_checkpoints.drain(..drain);
                                    }
                                    meter.epoch_start_offset = pos;
                                    new_compact_detected = true;
                                    latest_ckpt_key = Some(ckpt_key);
                                    meter.provider_usage_tokens = None;
                                }
                            } else if obj.get("type").and_then(|v| v.as_str()) == Some("PLANNER_RESPONSE") {
                                let in_tok = obj
                                    .get("input_tokens")
                                    .filter(|v| !v.is_boolean())
                                    .and_then(|v| v.as_i64())
                                    .filter(|&v| v >= 0);
                                let cache_tok = obj
                                    .get("cache_read_tokens")
                                    .filter(|v| !v.is_boolean())
                                    .and_then(|v| v.as_i64())
                                    .filter(|&v| v >= 0)
                                    .unwrap_or(0);
                                if let Some(it) = in_tok {
                                    meter.provider_usage_tokens = Some(it + cache_tok);
                                }
                                if let Some(cw) = obj
                                    .get("context_window")
                                    .filter(|v| !v.is_boolean())
                                    .and_then(|v| v.as_i64())
                                    .filter(|&v| v > 0)
                                {
                                    meter.context_window_tokens = Some(cw);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let growth_bytes = meter.read_offset.saturating_sub(meter.epoch_start_offset);
    meter.transcript_path = Some(resolved_str);
    meter.transcript_ino = cur_ino;
    meter.last_seen_transcript_bytes = cur_size;

    TranscriptScanResult {
        new_compact_detected,
        checkpoint_key: latest_ckpt_key,
        post_compact_growth_bytes: growth_bytes,
        provider_usage_tokens: meter.provider_usage_tokens,
        context_window_tokens: meter.context_window_tokens,
        metric_source: if meter.provider_usage_tokens.is_some() {
            "provider_usage"
        } else {
            "byte_heuristic"
        },
        compact_detection_mode: "event_based",
    }
}
