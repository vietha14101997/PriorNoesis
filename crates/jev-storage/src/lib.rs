use std::path::PathBuf;

/// Resolved 3-tier OS paths (Config / Durable Data / Rebuildable Cache).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoragePaths {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub cache_dir: PathBuf,
}

/// SQLite durability classification per ADR-002.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurabilityPolicy {
    DurableFull,
    CacheNormal,
    BestEffortEphemeral,
}

/// Explicit lock-wait budget per workload class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockWaitBudget {
    SilentHookMs(u64),
    RecallMs(u64),
    ExplicitWriteMs(u64),
}

impl LockWaitBudget {
    pub const DEFAULT_SILENT_HOOK: Self = Self::SilentHookMs(25);
    pub const DEFAULT_RECALL: Self = Self::RecallMs(100);
    pub const DEFAULT_EXPLICIT_WRITE: Self = Self::ExplicitWriteMs(3000);
}
