use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NormalizedEventType {
    SessionStart,
    SessionResume,
    PreInvocation,
    ToolCompleted,
    CompactBefore,
    CompactAfter,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryGuarantee {
    BestEffortAtLeastOnce,
}
