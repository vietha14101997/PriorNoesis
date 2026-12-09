pub mod adapters;
pub mod dispatcher;

pub use adapters::{detect_hook_host, format_hook_response, normalize_lifecycle_event, HookHost};
pub use dispatcher::{
    commit_emitted, commit_emitted_with_sink, dispatch_hook_to_writer, dispatch_hook_to_writer_with_platform,
    dispatch_hook_to_writer_with_platform_and_sink,
    prepare_hook_response, prepare_hook_response_with_platform,
    prepare_hook_response_with_resolver, HookCommitPlan, HookEmitOutcome, HookPreparedOutput,
    PoppedPendingRef,
};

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
