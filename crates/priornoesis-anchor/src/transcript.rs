use crate::meter::AdaptiveMeterState;
use directories::BaseDirs;
use priornoesis_core::Platform;
use serde_json::Value;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TranscriptParserKind {
    AntigravityJsonl,
    GenericAppendOnlyBytes,
    #[default]
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TranscriptAvailability {
    #[default]
    MetadataUnavailable,
    MetadataAvailable,
    ContentReadable,
    ContentUnreadable,
}

impl TranscriptAvailability {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MetadataUnavailable => "metadata_unavailable",
            Self::MetadataAvailable => "metadata_available",
            Self::ContentReadable => "content_readable",
            Self::ContentUnreadable => "content_unreadable",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TranscriptMeasurementState {
    #[default]
    Unavailable,
    BaselineUnknown,
    KnownZeroGrowth,
    EstimatedNonzeroGrowth { growth_bytes: u64, est_tokens: i64 },
}

impl TranscriptMeasurementState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::BaselineUnknown => "baseline_unknown",
            Self::KnownZeroGrowth => "known_zero_growth",
            Self::EstimatedNonzeroGrowth { .. } => "estimated_nonzero_growth",
        }
    }

    pub fn is_usable(self) -> bool {
        matches!(
            self,
            Self::KnownZeroGrowth | Self::EstimatedNonzeroGrowth { .. }
        )
    }
}

#[derive(Debug, Clone, Default)]
pub struct TranscriptObservation {
    pub path: Option<String>,
    pub bytes: u64,
    pub inode: u64,
    pub parser: TranscriptParserKind,
    pub availability: TranscriptAvailability,
}

#[derive(Debug, Clone)]
pub struct TranscriptScanResult {
    pub new_compact_detected: bool,
    pub checkpoint_key: Option<String>,
    pub post_compact_growth_bytes: u64,
    pub provider_usage_tokens: Option<i64>,
    pub context_window_tokens: Option<i64>,
    pub metric_source: &'static str,
    pub compact_detection_mode: &'static str,
    pub availability: TranscriptAvailability,
}

#[derive(Debug, Clone)]
pub struct TranscriptMeasureReport {
    pub new_compact_detected: bool,
    pub shrunk_after_compact: bool,
    pub growth_bytes: u64,
    pub est_tokens: i64,
    pub availability: TranscriptAvailability,
    pub measurement_state: TranscriptMeasurementState,
    pub measurement_usable: bool,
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

pub fn select_transcript_parser(platform: Platform, path: Option<&str>) -> TranscriptParserKind {
    let Some(p) = path.map(str::trim).filter(|s| !s.is_empty()) else {
        return TranscriptParserKind::Unavailable;
    };
    if !Path::new(p).is_file() {
        return TranscriptParserKind::Unavailable;
    }
    if platform == Platform::Antigravity && p.ends_with(".jsonl") {
        TranscriptParserKind::AntigravityJsonl
    } else {
        TranscriptParserKind::GenericAppendOnlyBytes
    }
}

fn observe_regular_path_metadata(platform: Platform, cand: &Path) -> Option<TranscriptObservation> {
    let meta = fs::metadata(cand).ok()?;
    if !meta.is_file() {
        return None;
    }
    let canon = fs::canonicalize(cand).unwrap_or_else(|_| cand.to_path_buf());
    let canon_str = canon.to_string_lossy().into_owned();
    let canon_meta = fs::metadata(&canon).ok()?;
    if !canon_meta.is_file() {
        return None;
    }
    let ino = inode_of(&canon_meta);
    let sz = file_plus_wal_size(&canon);
    let parser = select_transcript_parser(platform, Some(&canon_str));
    Some(TranscriptObservation {
        path: Some(canon_str),
        bytes: sz,
        inode: ino,
        parser,
        availability: TranscriptAvailability::MetadataAvailable,
    })
}

pub fn observe_live_transcript(
    platform: Platform,
    transcript_path: Option<&str>,
    conversation_id: Option<&str>,
) -> TranscriptObservation {
    if let Some(tp_raw) = transcript_path.filter(|s| !s.trim().is_empty()) {
        let tp = priornoesis_core::paths::expand_tilde(tp_raw.trim());
        if let Some(obs) = observe_regular_path_metadata(platform, &tp) {
            return obs;
        }
    }

    if platform != Platform::Antigravity {
        return TranscriptObservation::default();
    }

    let Some(bd) = BaseDirs::new() else {
        return TranscriptObservation::default();
    };
    let gemini_home = bd.home_dir().join(".gemini");
    let agy_products = ["antigravity", "antigravity-cli", "antigravity-ide"];

    if let Some(cid) = conversation_id.map(str::trim).filter(|s| !s.is_empty()) {
        for prod in agy_products {
            let brain_logs = gemini_home
                .join(prod)
                .join("brain")
                .join(cid)
                .join(".system_generated")
                .join("logs");
            for log_name in ["transcript_full.jsonl", "transcript.jsonl"] {
                let cand = brain_logs.join(log_name);
                if let Some(obs) = observe_regular_path_metadata(platform, &cand) {
                    return obs;
                }
            }
            let conv_dir = gemini_home.join(prod).join("conversations");
            for ext in [".db", ".pb", ".jsonl", ""] {
                let cand = conv_dir.join(format!("{cid}{ext}"));
                if let Some(obs) = observe_regular_path_metadata(platform, &cand) {
                    return obs;
                }
            }
        }
    }

    TranscriptObservation::default()
}

pub fn detect_live_transcript_bytes(
    transcript_path: Option<&str>,
    conversation_id: Option<&str>,
    _allow_recent_fallback: bool,
) -> (Option<String>, u64) {
    let obs = observe_live_transcript(Platform::Antigravity, transcript_path, conversation_id);
    (obs.path, obs.bytes)
}

fn bytes_to_est_tokens(path: Option<&str>, delta_bytes: u64) -> i64 {
    if delta_bytes == 0 {
        return 0;
    }
    let is_binary_db = path.is_some_and(|cp| cp.ends_with(".db") || cp.ends_with(".pb"));
    let divisor = if is_binary_db { 100.0 } else { 4.0 };
    ((delta_bytes as f64) / divisor).round() as i64
}

pub fn transcript_delta_bytes(
    meter: &AdaptiveMeterState,
    cur_path: Option<&str>,
    cur_inode: u64,
    cur_bytes: u64,
) -> u64 {
    let Some(cp) = cur_path else {
        return 0;
    };
    if cur_bytes == 0 {
        return 0;
    }
    let same_path = meter.transcript_path.as_deref() == Some(cp);
    let ino_ok = meter.transcript_ino == 0 || cur_inode == 0 || meter.transcript_ino == cur_inode;
    let has_baseline = meter.baseline_initialized || meter.baseline_transcript_bytes > 0;
    if same_path && ino_ok && has_baseline && cur_bytes >= meter.baseline_transcript_bytes {
        cur_bytes - meter.baseline_transcript_bytes
    } else {
        0
    }
}

pub fn transcript_delta_tokens_checked(
    meter: &AdaptiveMeterState,
    cur_path: Option<&str>,
    cur_inode: u64,
    cur_bytes: u64,
) -> i64 {
    let delta = transcript_delta_bytes(meter, cur_path, cur_inode, cur_bytes);
    bytes_to_est_tokens(cur_path, delta)
}

pub fn transcript_delta_tokens(
    meter: &AdaptiveMeterState,
    cur_path: Option<&str>,
    cur_bytes: u64,
) -> i64 {
    transcript_delta_tokens_checked(meter, cur_path, 0, cur_bytes)
}

/// Pure metadata-only baseline & growth classification for generic append-only transcripts (`M1`).
pub fn evaluate_generic_transcript_measurement(
    meter: &AdaptiveMeterState,
    obs: &TranscriptObservation,
) -> (TranscriptMeasurementState, u64, i64) {
    if obs.parser != TranscriptParserKind::GenericAppendOnlyBytes
        || obs.availability != TranscriptAvailability::MetadataAvailable
    {
        return (TranscriptMeasurementState::Unavailable, 0, 0);
    }
    let Some(ref cp) = obs.path else {
        return (TranscriptMeasurementState::Unavailable, 0, 0);
    };
    let same_path = meter.transcript_path.as_deref() == Some(cp.as_str());
    let ino_ok = meter.transcript_ino == 0 || obs.inode == 0 || meter.transcript_ino == obs.inode;
    let has_baseline = meter.baseline_initialized || meter.baseline_transcript_bytes > 0;
    if same_path && ino_ok && has_baseline && obs.bytes >= meter.baseline_transcript_bytes {
        let growth = obs.bytes - meter.baseline_transcript_bytes;
        let toks = bytes_to_est_tokens(Some(cp.as_str()), growth);
        let state = if growth == 0 {
            TranscriptMeasurementState::KnownZeroGrowth
        } else {
            TranscriptMeasurementState::EstimatedNonzeroGrowth {
                growth_bytes: growth,
                est_tokens: toks,
            }
        };
        (state, growth, toks)
    } else {
        (TranscriptMeasurementState::BaselineUnknown, 0, 0)
    }
}

/// Anchor `meter` baseline at an observed transcript position (called on explicit checkpoint/compaction).
pub fn anchor_meter_to_observation(meter: &mut AdaptiveMeterState, obs: &TranscriptObservation) {
    match obs.parser {
        TranscriptParserKind::AntigravityJsonl => {
            if let Some(ref tp) = obs.path {
                let scan = scan_antigravity_transcript(Path::new(tp), meter);
                if scan.availability == TranscriptAvailability::ContentReadable {
                    meter.epoch_start_offset = meter.read_offset;
                    meter.baseline_transcript_bytes = obs.bytes;
                    meter.baseline_initialized = true;
                    meter.last_seen_transcript_bytes = obs.bytes;
                }
            }
        }
        TranscriptParserKind::GenericAppendOnlyBytes => {
            let same_path = meter.transcript_path.as_deref() == obs.path.as_deref();
            let ino_ok =
                meter.transcript_ino == 0 || obs.inode == 0 || meter.transcript_ino == obs.inode;
            let has_baseline =
                meter.baseline_initialized || meter.baseline_transcript_bytes > 0;
            if same_path && ino_ok && has_baseline && obs.bytes >= meter.baseline_transcript_bytes {
                meter.baseline_transcript_bytes =
                    meter.baseline_transcript_bytes.max(obs.bytes);
                meter.last_seen_transcript_bytes =
                    meter.last_seen_transcript_bytes.max(obs.bytes);
                meter.baseline_initialized = true;
                if meter.transcript_ino == 0 {
                    meter.transcript_ino = obs.inode;
                }
            } else {
                meter.transcript_path = obs.path.clone();
                meter.transcript_ino = obs.inode;
                meter.baseline_transcript_bytes = obs.bytes;
                meter.baseline_initialized = true;
                meter.last_seen_transcript_bytes = obs.bytes;
                meter.last_transcript_nudge_tokens = 0;
                meter.transcript_generation = meter.transcript_generation.saturating_add(1);
            }
        }
        TranscriptParserKind::Unavailable => {}
    }
}

/// Detailed measurement report distinguishing availability and baseline certainty (`M1`/`M2`).
pub fn measure_transcript_for_meter_detailed(
    meter: &mut AdaptiveMeterState,
    obs: &TranscriptObservation,
) -> TranscriptMeasureReport {
    match obs.parser {
        TranscriptParserKind::AntigravityJsonl => {
            let Some(ref tp) = obs.path else {
                return TranscriptMeasureReport {
                    new_compact_detected: false,
                    shrunk_after_compact: false,
                    growth_bytes: 0,
                    est_tokens: 0,
                    availability: TranscriptAvailability::MetadataUnavailable,
                    measurement_state: TranscriptMeasurementState::Unavailable,
                    measurement_usable: false,
                };
            };
            let scan = scan_antigravity_transcript(Path::new(tp), meter);
            if scan.availability != TranscriptAvailability::ContentReadable {
                return TranscriptMeasureReport {
                    new_compact_detected: false,
                    shrunk_after_compact: false,
                    growth_bytes: 0,
                    est_tokens: 0,
                    availability: scan.availability,
                    measurement_state: TranscriptMeasurementState::Unavailable,
                    measurement_usable: false,
                };
            }
            let toks = ((scan.post_compact_growth_bytes as f64) / 4.0).round() as i64;
            let state = if scan.post_compact_growth_bytes == 0 {
                TranscriptMeasurementState::KnownZeroGrowth
            } else {
                TranscriptMeasurementState::EstimatedNonzeroGrowth {
                    growth_bytes: scan.post_compact_growth_bytes,
                    est_tokens: toks,
                }
            };
            TranscriptMeasureReport {
                new_compact_detected: scan.new_compact_detected,
                shrunk_after_compact: false,
                growth_bytes: scan.post_compact_growth_bytes,
                est_tokens: toks,
                availability: scan.availability,
                measurement_state: state,
                measurement_usable: true,
            }
        }
        TranscriptParserKind::GenericAppendOnlyBytes => {
            if obs.availability != TranscriptAvailability::MetadataAvailable {
                return TranscriptMeasureReport {
                    new_compact_detected: false,
                    shrunk_after_compact: false,
                    growth_bytes: 0,
                    est_tokens: 0,
                    availability: obs.availability,
                    measurement_state: TranscriptMeasurementState::Unavailable,
                    measurement_usable: false,
                };
            }
            let same_path = meter.transcript_path.as_deref() == obs.path.as_deref();
            let ino_changed =
                meter.transcript_ino != 0 && obs.inode != 0 && meter.transcript_ino != obs.inode;
            let has_baseline =
                meter.baseline_initialized || meter.baseline_transcript_bytes > 0;
            let prev_bytes = meter
                .last_seen_transcript_bytes
                .max(meter.baseline_transcript_bytes);

            if !same_path || ino_changed || !has_baseline {
                meter.transcript_path = obs.path.clone();
                meter.transcript_ino = obs.inode;
                meter.baseline_transcript_bytes = obs.bytes;
                meter.baseline_initialized = true;
                meter.last_seen_transcript_bytes = obs.bytes;
                meter.last_transcript_nudge_tokens = 0;
                meter.transcript_generation = meter.transcript_generation.saturating_add(1);
                return TranscriptMeasureReport {
                    new_compact_detected: false,
                    shrunk_after_compact: false,
                    growth_bytes: 0,
                    est_tokens: 0,
                    availability: TranscriptAvailability::MetadataAvailable,
                    measurement_state: TranscriptMeasurementState::BaselineUnknown,
                    measurement_usable: false,
                };
            }

            if obs.bytes < prev_bytes {
                let shrunk = prev_bytes >= 32_000
                    && obs.bytes > 0
                    && obs.bytes < ((prev_bytes as f64) * 0.65) as u64;
                if shrunk || obs.bytes < meter.baseline_transcript_bytes {
                    meter.baseline_transcript_bytes = obs.bytes;
                    meter.baseline_initialized = true;
                    meter.last_seen_transcript_bytes = obs.bytes;
                    meter.last_transcript_nudge_tokens = 0;
                    meter.transcript_generation = meter.transcript_generation.saturating_add(1);
                    return TranscriptMeasureReport {
                        new_compact_detected: false,
                        shrunk_after_compact: shrunk,
                        growth_bytes: 0,
                        est_tokens: 0,
                        availability: TranscriptAvailability::MetadataAvailable,
                        measurement_state: TranscriptMeasurementState::BaselineUnknown,
                        measurement_usable: false,
                    };
                }
                meter.last_seen_transcript_bytes = obs.bytes;
                let growth = obs.bytes - meter.baseline_transcript_bytes;
                let toks = bytes_to_est_tokens(obs.path.as_deref(), growth);
                let state = if growth == 0 {
                    TranscriptMeasurementState::KnownZeroGrowth
                } else {
                    TranscriptMeasurementState::EstimatedNonzeroGrowth {
                        growth_bytes: growth,
                        est_tokens: toks,
                    }
                };
                return TranscriptMeasureReport {
                    new_compact_detected: false,
                    shrunk_after_compact: false,
                    growth_bytes: growth,
                    est_tokens: toks,
                    availability: TranscriptAvailability::MetadataAvailable,
                    measurement_state: state,
                    measurement_usable: true,
                };
            }

            meter.last_seen_transcript_bytes = obs.bytes;
            if meter.transcript_ino == 0 {
                meter.transcript_ino = obs.inode;
            }
            let growth = obs.bytes.saturating_sub(meter.baseline_transcript_bytes);
            let toks = bytes_to_est_tokens(obs.path.as_deref(), growth);
            let state = if growth == 0 {
                TranscriptMeasurementState::KnownZeroGrowth
            } else {
                TranscriptMeasurementState::EstimatedNonzeroGrowth {
                    growth_bytes: growth,
                    est_tokens: toks,
                }
            };
            TranscriptMeasureReport {
                new_compact_detected: false,
                shrunk_after_compact: false,
                growth_bytes: growth,
                est_tokens: toks,
                availability: TranscriptAvailability::MetadataAvailable,
                measurement_state: state,
                measurement_usable: true,
            }
        }
        TranscriptParserKind::Unavailable => TranscriptMeasureReport {
            new_compact_detected: false,
            shrunk_after_compact: false,
            growth_bytes: 0,
            est_tokens: 0,
            availability: obs.availability,
            measurement_state: TranscriptMeasurementState::Unavailable,
            measurement_usable: false,
        },
    }
}

/// Measure transcript growth for `meter` cleanly according to provenance (`TranscriptParserKind`).
/// Returns `(new_compact_detected, shrunk_after_compact, growth_bytes, est_tokens)`.
pub fn measure_transcript_for_meter(
    meter: &mut AdaptiveMeterState,
    obs: &TranscriptObservation,
) -> (bool, bool, u64, i64) {
    let rep = measure_transcript_for_meter_detailed(meter, obs);
    (
        rep.new_compact_detected,
        rep.shrunk_after_compact,
        rep.growth_bytes,
        rep.est_tokens,
    )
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
    let unavailable_scan = |avail: TranscriptAvailability| TranscriptScanResult {
        new_compact_detected: false,
        checkpoint_key: None,
        post_compact_growth_bytes: 0,
        provider_usage_tokens: None,
        context_window_tokens: None,
        metric_source: "unavailable",
        compact_detection_mode: "unavailable",
        availability: avail,
    };

    let Ok(meta) = fs::metadata(t_path) else {
        return unavailable_scan(TranscriptAvailability::MetadataUnavailable);
    };
    if !meta.is_file() {
        return unavailable_scan(TranscriptAvailability::MetadataUnavailable);
    }
    let cur_ino = inode_of(&meta);
    let cur_size = meta.len();
    let resolved_str = fs::canonicalize(t_path)
        .unwrap_or_else(|_| t_path.to_path_buf())
        .to_string_lossy()
        .into_owned();

    let needs_reset = meter.transcript_path.as_deref() != Some(&resolved_str)
        || (meter.transcript_ino != 0 && cur_ino != 0 && meter.transcript_ino != cur_ino)
        || cur_size < meter.read_offset;
    let start_offset = if needs_reset { 0 } else { meter.read_offset };

    // Always verify content readability (fd open) for Antigravity JSONL; read bytes only when new data arrived.
    let Ok(mut fh) = File::open(t_path) else {
        return unavailable_scan(TranscriptAvailability::ContentUnreadable);
    };

    let mut parsed_read_offset = start_offset;
    let mut parsed_epoch_start_offset = if needs_reset {
        0
    } else {
        meter.epoch_start_offset
    };
    let mut new_compact_detected = false;
    let mut latest_ckpt_key = None;
    let mut next_handled = if needs_reset {
        Vec::new()
    } else {
        meter.handled_checkpoints.clone()
    };
    let mut next_usage = if needs_reset {
        None
    } else {
        meter.provider_usage_tokens
    };
    let mut next_window = meter.context_window_tokens;

    if cur_size > start_offset {
        if fh.seek(SeekFrom::Start(start_offset)).is_err() {
            return unavailable_scan(TranscriptAvailability::ContentUnreadable);
        }
        let mut chunk = Vec::new();
        if fh.read_to_end(&mut chunk).is_err() {
            return unavailable_scan(TranscriptAvailability::ContentUnreadable);
        }
        if let Some(last_nl) = chunk.iter().rposition(|&b| b == b'\n') {
            let complete = &chunk[..=last_nl];
            let mut pos = start_offset;
            let mut parsed_json_lines = 0usize;
            let mut malformed_json_lines = 0usize;
            parsed_read_offset += (last_nl + 1) as u64;

            for raw_line in complete.split_inclusive(|&b| b == b'\n') {
                pos += raw_line.len() as u64;
                let line_str = String::from_utf8_lossy(raw_line);
                let trimmed = line_str.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed) else {
                    malformed_json_lines += 1;
                    continue;
                };
                parsed_json_lines += 1;
                if is_trusted_agy_checkpoint(&obj) {
                    let step_idx = obj.get("step_index").and_then(|v| v.as_i64()).unwrap_or(0);
                    let created_at = obj.get("created_at").and_then(|v| v.as_str()).unwrap_or("");
                    let ckpt_key = format!("{step_idx}:{created_at}");
                    if !next_handled.contains(&ckpt_key) {
                        next_handled.push(ckpt_key.clone());
                        if next_handled.len() > 32 {
                            let drain = next_handled.len() - 32;
                            next_handled.drain(..drain);
                        }
                        parsed_epoch_start_offset = pos;
                        new_compact_detected = true;
                        latest_ckpt_key = Some(ckpt_key);
                        next_usage = None;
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
                        next_usage = Some(it + cache_tok);
                    }
                    if let Some(cw) = obj
                        .get("context_window")
                        .filter(|v| !v.is_boolean())
                        .and_then(|v| v.as_i64())
                        .filter(|&v| v > 0)
                    {
                        next_window = Some(cw);
                    }
                }
            }
            if parsed_json_lines == 0 && malformed_json_lines > 0 {
                return unavailable_scan(TranscriptAvailability::ContentUnreadable);
            }
        }
    }

    if needs_reset || !meter.baseline_initialized {
        if needs_reset {
            meter.transcript_generation = meter.transcript_generation.saturating_add(1);
        }
    }
    meter.read_offset = parsed_read_offset;
    meter.epoch_start_offset = parsed_epoch_start_offset;
    meter.handled_checkpoints = next_handled;
    meter.provider_usage_tokens = next_usage;
    meter.context_window_tokens = next_window;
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
        availability: TranscriptAvailability::ContentReadable,
    }
}
