//! Stage 1B/S0 resource measurement and bounded-allocation foundation.
//!
//! This module deliberately does **not** claim process-wide hard enforcement. Rust collections
//! outside `BudgetedVec`, tree-sitter's C allocator, SQLite, and allocator fragmentation are
//! outside the managed ledger; `proc_pid_rusage` sampling is an observation/tripwire for those
//! external allocations, not a byte-exact pre-allocation mechanism.

use std::sync::{Arc, Mutex, MutexGuard};
use thiserror::Error;

#[cfg(test)]
thread_local! {
    static TEST_REPORTED_EXTRA_CAPACITY_ELEMS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static TEST_FORCE_RESERVATION_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static TEST_EXACT_ALLOCATION_ATTEMPTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    #[cfg(any(feature = "lang-go", feature = "lang-python", feature = "lang-java", feature = "lang-c", feature = "lang-cpp", feature = "lang-csharp"))]
    static TEST_DENY_SITE: std::cell::Cell<Option<(&'static str, &'static str, usize)>> = const { std::cell::Cell::new(None) };
    static TEST_FAIL_EXACT_SITE: std::cell::Cell<Option<(&'static str, &'static str)>> = const { std::cell::Cell::new(None) };
    static TEST_FORCE_WATCHDOG_SAMPLE_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn sample_process_memory_for_watchdog(pid: u32) -> Result<ProcessMemoryObservation, ProcessMeasurementError> {
    if TEST_FORCE_WATCHDOG_SAMPLE_FAILURE.with(|v| v.get()) {
        return Err(ProcessMeasurementError::SysCallFailed { pid: pid as i32, errno: 3 });
    }
    sample_process_memory(pid)
}

#[cfg(not(test))]
fn sample_process_memory_for_watchdog(pid: u32) -> Result<ProcessMemoryObservation, ProcessMeasurementError> {
    sample_process_memory(pid)
}

pub const DEFAULT_MAX_WORKING_BUFFER_BYTES: u64 = 128 * 1024 * 1024;
pub const DEFAULT_TARGET_PROCESS_FOOTPRINT_BYTES: u64 = 512 * 1024 * 1024;
pub const DEFAULT_HARD_PROCESS_FOOTPRINT_BYTES: u64 = 1024 * 1024 * 1024;
pub const DEFAULT_MAX_SOURCE_BATCH_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_MAX_SINGLE_SOURCE_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_MEMO_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_MAX_SQLITE_CACHE_KIB: i32 = -16_384;
pub const DEFAULT_MAX_SQLITE_WAL_BYTES: u64 = 32 * 1024 * 1024;
pub const DEFAULT_MAX_IR_CACHE_TOTAL_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceBudgetConfig {
    pub max_working_buffer_bytes: u64,
    pub target_process_footprint_bytes: u64,
    pub hard_process_footprint_bytes: u64,
    pub max_source_batch_bytes: usize,
    pub max_single_source_bytes: usize,
    pub max_memo_bytes: usize,
    pub max_sqlite_cache_bytes: i32,
    pub max_sqlite_wal_bytes: u64,
    pub max_ir_cache_total_bytes: u64,
    /// Optional accounting ceiling for transient + persistent managed memory. This is distinct
    /// from `max_working_buffer_bytes`; the latter governs only transient working capacity.
    pub max_managed_allocation_bytes: u64,
    pub max_disk_bytes: u64,
}

impl Default for ResourceBudgetConfig {
    fn default() -> Self {
        Self {
            max_working_buffer_bytes: DEFAULT_MAX_WORKING_BUFFER_BYTES,
            target_process_footprint_bytes: DEFAULT_TARGET_PROCESS_FOOTPRINT_BYTES,
            hard_process_footprint_bytes: DEFAULT_HARD_PROCESS_FOOTPRINT_BYTES,
            max_source_batch_bytes: DEFAULT_MAX_SOURCE_BATCH_BYTES,
            max_single_source_bytes: DEFAULT_MAX_SINGLE_SOURCE_BYTES,
            max_memo_bytes: DEFAULT_MAX_MEMO_BYTES,
            max_sqlite_cache_bytes: DEFAULT_MAX_SQLITE_CACHE_KIB,
            max_sqlite_wal_bytes: DEFAULT_MAX_SQLITE_WAL_BYTES,
            max_ir_cache_total_bytes: DEFAULT_MAX_IR_CACHE_TOTAL_BYTES,
            max_managed_allocation_bytes: u64::MAX,
            max_disk_bytes: u64::MAX,
        }
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ResourceBudgetError {
    #[error("working buffer budget exceeded in {phase} ({resource}): requested={requested_bytes}, accounted={accounted_bytes}, limit={limit_bytes}")]
    WorkingBudgetExceeded {
        phase: &'static str,
        resource: &'static str,
        requested_bytes: u64,
        accounted_bytes: u64,
        limit_bytes: u64,
    },
    #[error("managed allocation budget exceeded in {phase} ({resource}): requested={requested_bytes}, accounted={accounted_bytes}, limit={limit_bytes}")]
    ManagedBudgetExceeded {
        phase: &'static str,
        resource: &'static str,
        requested_bytes: u64,
        accounted_bytes: u64,
        limit_bytes: u64,
    },
    #[error("physical footprint ceiling exceeded at {phase}: observed={observed_footprint_bytes}, baseline={baseline_footprint_bytes}, limit={limit_bytes}")]
    PhysicalFootprintCeilingExceeded {
        phase: &'static str,
        observed_footprint_bytes: u64,
        baseline_footprint_bytes: u64,
        limit_bytes: u64,
    },
    #[error("capacity exhausted for {kind}: actual={actual}, max={max}")]
    CapacityExhausted {
        kind: &'static str,
        actual: u64,
        max: u64,
    },
    #[error("disk quota exceeded for {store}: current={current_bytes}, projected={projected_bytes}, limit={limit_bytes}")]
    DiskQuotaExceeded {
        store: &'static str,
        current_bytes: u64,
        projected_bytes: u64,
        limit_bytes: u64,
    },
    #[error("allocator reservation failed in {phase} ({resource}) for {requested_bytes} bytes")]
    AllocatorReserveFailed {
        phase: &'static str,
        resource: &'static str,
        requested_bytes: u64,
    },
    #[error("checked capacity arithmetic overflow in {phase} ({resource})")]
    CapacityArithmeticOverflow {
        phase: &'static str,
        resource: &'static str,
    },
    #[error("process memory measurement unsupported or failed: {0}")]
    MeasurementUnsupported(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapacityClass {
    TransientWorking,
    PersistentGraph,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LedgerInner {
    transient_working_bytes: u64,
    persistent_graph_bytes: u64,
    managed_total_bytes: u64,
    disk_bytes: u64,
    peak_transient_working_bytes: u64,
    peak_persistent_graph_bytes: u64,
    peak_managed_total_bytes: u64,
    peak_disk_bytes: u64,
    observed_resident_bytes: u64,
    observed_physical_footprint_bytes: u64,
    peak_observed_resident_bytes: u64,
    peak_observed_physical_footprint_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceLedgerSnapshot {
    pub transient_working_bytes: u64,
    pub persistent_graph_bytes: u64,
    pub managed_total_bytes: u64,
    pub disk_bytes: u64,
    pub peak_transient_working_bytes: u64,
    pub peak_persistent_graph_bytes: u64,
    pub peak_managed_total_bytes: u64,
    pub peak_disk_bytes: u64,
    pub observed_resident_bytes: u64,
    pub observed_physical_footprint_bytes: u64,
    pub peak_observed_resident_bytes: u64,
    pub peak_observed_physical_footprint_bytes: u64,
}

impl From<LedgerInner> for ResourceLedgerSnapshot {
    fn from(v: LedgerInner) -> Self {
        Self {
            transient_working_bytes: v.transient_working_bytes,
            persistent_graph_bytes: v.persistent_graph_bytes,
            managed_total_bytes: v.managed_total_bytes,
            disk_bytes: v.disk_bytes,
            peak_transient_working_bytes: v.peak_transient_working_bytes,
            peak_persistent_graph_bytes: v.peak_persistent_graph_bytes,
            peak_managed_total_bytes: v.peak_managed_total_bytes,
            peak_disk_bytes: v.peak_disk_bytes,
            observed_resident_bytes: v.observed_resident_bytes,
            observed_physical_footprint_bytes: v.observed_physical_footprint_bytes,
            peak_observed_resident_bytes: v.peak_observed_resident_bytes,
            peak_observed_physical_footprint_bytes: v.peak_observed_physical_footprint_bytes,
        }
    }
}

fn lock_inner(ledger: &Arc<Mutex<LedgerInner>>) -> MutexGuard<'_, LedgerInner> {
    ledger
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn checked_capacity_bytes(
    phase: &'static str,
    resource: &'static str,
    capacity: usize,
    elem_size: usize,
    metadata_bytes: u64,
) -> Result<u64, ResourceBudgetError> {
    let elems = u64::try_from(capacity)
        .map_err(|_| ResourceBudgetError::CapacityArithmeticOverflow { phase, resource })?;
    let elem_bytes = u64::try_from(elem_size)
        .map_err(|_| ResourceBudgetError::CapacityArithmeticOverflow { phase, resource })?;
    elems
        .checked_mul(elem_bytes)
        .and_then(|v| v.checked_add(metadata_bytes))
        .ok_or(ResourceBudgetError::CapacityArithmeticOverflow { phase, resource })
}

/// Allocate an exact vector layout after the caller has admitted that layout.
/// The allocation remains length zero until the owner initializes the elements.
pub(crate) fn allocate_admitted_vec<T>(
    capacity: usize,
    phase: &'static str,
    resource: &'static str,
) -> Result<Vec<T>, ResourceBudgetError> {
    let layout = std::alloc::Layout::array::<T>(capacity)
        .map_err(|_| ResourceBudgetError::CapacityArithmeticOverflow { phase, resource })?;
    if layout.size() == 0 {
        return Ok(Vec::new());
    }
    #[cfg(test)]
    if TEST_FAIL_EXACT_SITE.with(|site| site.get() == Some((phase, resource))) {
        return Err(ResourceBudgetError::AllocatorReserveFailed {
            phase, resource, requested_bytes: layout.size() as u64,
        });
    }
    // SAFETY: a nonempty checked layout supplies sufficient size and alignment.
    let ptr = unsafe { std::alloc::alloc(layout).cast::<T>() };
    if ptr.is_null() {
        return Err(ResourceBudgetError::AllocatorReserveFailed {
            phase, resource, requested_bytes: layout.size() as u64,
        });
    }
    // SAFETY: the global allocator supplied the exact array layout for this
    // capacity, no other owner exists, and zero elements have been initialized.
    Ok(unsafe { Vec::from_raw_parts(ptr, 0, capacity) })
}

#[cfg(test)]
pub(crate) fn with_test_exact_allocation_failure<T>(
    phase: &'static str,
    resource: &'static str,
    run: impl FnOnce() -> T,
) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            TEST_FAIL_EXACT_SITE.with(|site| site.set(None));
        }
    }
    TEST_FAIL_EXACT_SITE.with(|site| assert!(site.replace(Some((phase, resource))).is_none()));
    let _reset = Reset;
    run()
}

#[derive(Debug, Clone)]
pub struct ResourceGovernor {
    config: ResourceBudgetConfig,
    ledger: Arc<Mutex<LedgerInner>>,
    baseline_footprint_bytes: u64,
    exact_vec_layouts: bool,
}

impl ResourceGovernor {
    pub fn new(config: ResourceBudgetConfig) -> Self {
        Self {
            config,
            ledger: Arc::new(Mutex::new(LedgerInner::default())),
            baseline_footprint_bytes: 0,
            exact_vec_layouts: false,
        }
    }

    /// Use explicitly sized vector allocations for an overlay's managed storage.
    /// The caller and returned governor share all live reservations.
    #[allow(dead_code)] // The overlay compile entry point is language-feature gated.
    pub(crate) fn for_dirty_overlay(&self) -> Self {
        Self { exact_vec_layouts: true, ..self.clone() }
    }

    pub(crate) fn uses_exact_vec_layouts(&self) -> bool {
        self.exact_vec_layouts
    }

    pub fn config(&self) -> ResourceBudgetConfig {
        self.config
    }

    pub fn ledger_snapshot(&self) -> ResourceLedgerSnapshot {
        (*lock_inner(&self.ledger)).into()
    }

    pub fn set_baseline_footprint_bytes(&mut self, bytes: u64) {
        self.baseline_footprint_bytes = bytes;
    }

    fn admit_locked(
        inner: &mut LedgerInner,
        config: &ResourceBudgetConfig,
        class: CapacityClass,
        phase: &'static str,
        resource: &'static str,
        bytes: u64,
    ) -> Result<(), ResourceBudgetError> {
        if bytes == 0 {
            return Ok(());
        }
        let (class_bytes, limit) = match class {
            CapacityClass::TransientWorking => (
                inner.transient_working_bytes,
                config.max_working_buffer_bytes,
            ),
            CapacityClass::PersistentGraph => (inner.persistent_graph_bytes, u64::MAX),
        };
        let new_class = class_bytes
            .checked_add(bytes)
            .ok_or(ResourceBudgetError::CapacityArithmeticOverflow { phase, resource })?;
        if class == CapacityClass::TransientWorking && new_class > limit {
            #[cfg(all(test, feature = "compact-test-support"))]
            heap_meter::denied();
            return Err(ResourceBudgetError::WorkingBudgetExceeded {
                phase,
                resource,
                requested_bytes: bytes,
                accounted_bytes: class_bytes,
                limit_bytes: limit,
            });
        }
        let new_total = inner
            .managed_total_bytes
            .checked_add(bytes)
            .ok_or(ResourceBudgetError::CapacityArithmeticOverflow { phase, resource })?;
        #[cfg(all(test, any(feature = "lang-go", feature = "lang-python", feature = "lang-java", feature = "lang-c", feature = "lang-cpp", feature = "lang-csharp")))]
        if test_deny_site(phase, resource) {
            return Err(ResourceBudgetError::ManagedBudgetExceeded {
                phase, resource, requested_bytes: bytes,
                accounted_bytes: inner.managed_total_bytes, limit_bytes: new_total - 1,
            });
        }
        if new_total > config.max_managed_allocation_bytes {
            return Err(ResourceBudgetError::ManagedBudgetExceeded {
                phase,
                resource,
                requested_bytes: bytes,
                accounted_bytes: inner.managed_total_bytes,
                limit_bytes: config.max_managed_allocation_bytes,
            });
        }
        match class {
            CapacityClass::TransientWorking => {
                inner.transient_working_bytes = new_class;
                inner.peak_transient_working_bytes =
                    inner.peak_transient_working_bytes.max(new_class);
            }
            CapacityClass::PersistentGraph => {
                inner.persistent_graph_bytes = new_class;
                inner.peak_persistent_graph_bytes =
                    inner.peak_persistent_graph_bytes.max(new_class);
            }
        }
        inner.managed_total_bytes = new_total;
        inner.peak_managed_total_bytes = inner.peak_managed_total_bytes.max(new_total);
        #[cfg(feature = "compact-test-support")]
        GLOBAL_MANAGED_FOR_TEST.fetch_add(bytes as i64, std::sync::atomic::Ordering::Relaxed);
        #[cfg(all(test, feature = "compact-test-support"))]
        heap_meter::managed(bytes as i64);
        Ok(())
    }

    fn release_locked(
        inner: &mut LedgerInner,
        class: CapacityClass,
        bytes: u64,
    ) -> Result<(), ResourceBudgetError> {
        if bytes == 0 {
            return Ok(());
        }
        let class_ref = match class {
            CapacityClass::TransientWorking => &mut inner.transient_working_bytes,
            CapacityClass::PersistentGraph => &mut inner.persistent_graph_bytes,
        };
        *class_ref =
            class_ref
                .checked_sub(bytes)
                .ok_or(ResourceBudgetError::CapacityExhausted {
                    kind: "accounted-capacity-release-underflow",
                    actual: bytes,
                    max: *class_ref,
                })?;
        inner.managed_total_bytes = inner.managed_total_bytes.checked_sub(bytes).ok_or(
            ResourceBudgetError::CapacityExhausted {
                kind: "managed-total-release-underflow",
                actual: bytes,
                max: inner.managed_total_bytes,
            },
        )?;
        #[cfg(feature = "compact-test-support")]
        GLOBAL_MANAGED_FOR_TEST.fetch_sub(bytes as i64, std::sync::atomic::Ordering::Relaxed);
        #[cfg(all(test, feature = "compact-test-support"))]
        heap_meter::managed(-(bytes as i64));
        Ok(())
    }

    pub fn try_admit(
        &mut self,
        class: CapacityClass,
        phase: &'static str,
        resource: &'static str,
        bytes: u64,
    ) -> Result<(), ResourceBudgetError> {
        let mut inner = lock_inner(&self.ledger);
        Self::admit_locked(&mut inner, &self.config, class, phase, resource, bytes)
    }

    pub fn release(&mut self, class: CapacityClass, bytes: u64) -> Result<(), ResourceBudgetError> {
        let mut inner = lock_inner(&self.ledger);
        Self::release_locked(&mut inner, class, bytes)
    }

    pub fn try_admit_disk(
        &mut self,
        store: &'static str,
        bytes: u64,
    ) -> Result<(), ResourceBudgetError> {
        let mut inner = lock_inner(&self.ledger);
        let projected = inner.disk_bytes.checked_add(bytes).ok_or(
            ResourceBudgetError::CapacityArithmeticOverflow {
                phase: "disk-admission",
                resource: store,
            },
        )?;
        if projected > self.config.max_disk_bytes {
            return Err(ResourceBudgetError::DiskQuotaExceeded {
                store,
                current_bytes: inner.disk_bytes,
                projected_bytes: projected,
                limit_bytes: self.config.max_disk_bytes,
            });
        }
        inner.disk_bytes = projected;
        inner.peak_disk_bytes = inner.peak_disk_bytes.max(projected);
        Ok(())
    }

    pub fn release_disk(&mut self, bytes: u64) -> Result<(), ResourceBudgetError> {
        let mut inner = lock_inner(&self.ledger);
        inner.disk_bytes =
            inner
                .disk_bytes
                .checked_sub(bytes)
                .ok_or(ResourceBudgetError::CapacityExhausted {
                    kind: "disk-release-underflow",
                    actual: bytes,
                    max: inner.disk_bytes,
                })?;
        Ok(())
    }

    pub fn sample_process_memory(
        &mut self,
        phase: &'static str,
    ) -> Result<ProcessMemoryObservation, ResourceBudgetError> {
        let obs = sample_process_memory(std::process::id())
            .map_err(|e| ResourceBudgetError::MeasurementUnsupported(e.to_string()))?;
        let mut inner = lock_inner(&self.ledger);
        inner.observed_resident_bytes = obs.resident_bytes;
        inner.observed_physical_footprint_bytes = obs.physical_footprint_bytes;
        inner.peak_observed_resident_bytes =
            inner.peak_observed_resident_bytes.max(obs.resident_bytes);
        inner.peak_observed_physical_footprint_bytes = inner
            .peak_observed_physical_footprint_bytes
            .max(obs.physical_footprint_bytes);
        if obs.physical_footprint_bytes > self.config.hard_process_footprint_bytes {
            return Err(ResourceBudgetError::PhysicalFootprintCeilingExceeded {
                phase,
                observed_footprint_bytes: obs.physical_footprint_bytes,
                baseline_footprint_bytes: self.baseline_footprint_bytes,
                limit_bytes: self.config.hard_process_footprint_bytes,
            });
        }
        Ok(obs)
    }

    pub(crate) fn try_admit_guard(
        &mut self,
        class: CapacityClass,
        phase: &'static str,
        resource: &'static str,
        bytes: u64,
    ) -> Result<AdmissionGuard, ResourceBudgetError> {
        AdmissionGuard::try_admit(&self.ledger, &self.config, class, phase, resource, bytes)
    }

    pub fn budgeted_vec<T>(
        &self,
        class: CapacityClass,
        phase: &'static str,
        resource: &'static str,
    ) -> Result<BudgetedVec<T>, ResourceBudgetError> {
        BudgetedVec::try_new(self, class, phase, resource)
    }

    pub fn budgeted_vec_with_capacity<T>(
        &self,
        capacity: usize,
        class: CapacityClass,
        phase: &'static str,
        resource: &'static str,
    ) -> Result<BudgetedVec<T>, ResourceBudgetError> {
        let mut buffer = self.budgeted_vec(class, phase, resource)?;
        buffer.try_reserve_exact(capacity)?;
        Ok(buffer)
    }
}

#[cfg(all(test, any(feature = "lang-go", feature = "lang-python", feature = "lang-java", feature = "lang-c", feature = "lang-cpp", feature = "lang-csharp")))]
fn test_deny_site(phase: &'static str, resource: &'static str) -> bool {
    TEST_DENY_SITE.with(|site| match site.get() {
        Some((expected_phase, expected_resource, skip))
            if phase == expected_phase && resource == expected_resource =>
        {
            if skip == 0 {
                site.set(None);
                true
            } else {
                site.set(Some((expected_phase, expected_resource, skip - 1)));
                false
            }
        }
        _ => false,
    })
}

#[cfg(all(test, any(feature = "lang-go", feature = "lang-python", feature = "lang-java", feature = "lang-c", feature = "lang-cpp", feature = "lang-csharp")))]
pub(crate) fn with_test_denial<T>(
    phase: &'static str,
    resource: &'static str,
    skip: usize,
    run: impl FnOnce() -> T,
) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            TEST_DENY_SITE.with(|site| site.set(None));
        }
    }
    TEST_DENY_SITE.with(|site| assert!(site.replace(Some((phase, resource, skip))).is_none()));
    let _reset = Reset;
    run()
}

/// Process-wide sum of managed bytes across every ledger, for allocator-level
/// accounting probes that compare live heap with admitted bytes at the same
/// instant. Test-support builds only.
#[cfg(feature = "compact-test-support")]
static GLOBAL_MANAGED_FOR_TEST: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

#[cfg(feature = "compact-test-support")]
#[doc(hidden)]
pub fn global_managed_bytes_for_test() -> i64 {
    GLOBAL_MANAGED_FOR_TEST.load(std::sync::atomic::Ordering::Relaxed)
}

/// Test-binary heap meter: on a thread that enables it, every allocation
/// instant compares the thread's live Rust heap growth with the bytes that
/// thread has admitted to any ledger since the meter was started.
#[cfg(all(test, feature = "compact-test-support"))]
pub(crate) mod heap_meter {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    #[derive(Clone, Copy, Default)]
    struct State { on: bool, frozen: bool, live: i64, managed: i64, peak_live: i64, max_uncovered: i64 }

    thread_local! {
        static STATE: Cell<State> = const { Cell::new(State { on: false, frozen: false, live: 0, managed: 0, peak_live: 0, max_uncovered: 0 }) };
    }

    pub(crate) fn managed(delta: i64) {
        let _ = STATE.try_with(|cell| {
            let mut s = cell.get();
            if s.on {
                s.managed += delta;
                cell.set(s);
            }
        });
    }

    /// A working-budget denial: coverage is judged up to this instant; what
    /// follows is error reporting and unwinding of covered state.
    pub(crate) fn denied() {
        let _ = STATE.try_with(|cell| {
            let mut s = cell.get();
            if s.on {
                s.frozen = true;
                cell.set(s);
            }
        });
    }

    fn live(delta: i64) {
        let _ = STATE.try_with(|cell| {
            let mut s = cell.get();
            if s.on {
                s.live += delta;
                s.peak_live = s.peak_live.max(s.live);
                if delta > 0 && !s.frozen {
                    s.max_uncovered = s.max_uncovered.max(s.live - s.managed);
                }
                cell.set(s);
            }
        });
    }

    /// Peak live heap growth and the largest (live growth - admitted growth)
    /// observed at any allocation instant while `f` ran on this thread.
    #[derive(Debug, Clone, Copy)]
    pub(crate) struct Reading { pub(crate) peak_live: i64, pub(crate) max_uncovered: i64, pub(crate) live_after: i64, pub(crate) managed_after: i64 }

    pub(crate) fn measure<R>(f: impl FnOnce() -> R) -> (R, Reading) {
        STATE.with(|cell| cell.set(State { on: true, ..State::default() }));
        let out = f();
        let s = STATE.with(|cell| { let s = cell.get(); cell.set(State::default()); s });
        (out, Reading { peak_live: s.peak_live, max_uncovered: s.max_uncovered, live_after: s.live, managed_after: s.managed })
    }

    struct Meter;

    unsafe impl GlobalAlloc for Meter {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let ptr = unsafe { System.alloc(layout) };
            if !ptr.is_null() { live(layout.size() as i64); }
            ptr
        }
        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            let ptr = unsafe { System.alloc_zeroed(layout) };
            if !ptr.is_null() { live(layout.size() as i64); }
            ptr
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe { System.dealloc(ptr, layout) };
            live(-(layout.size() as i64));
        }
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            let out = unsafe { System.realloc(ptr, layout, new_size) };
            if !out.is_null() {
                // A moving reallocation briefly holds both blocks.
                live(new_size as i64);
                live(-(layout.size() as i64));
            }
            out
        }
    }

    #[global_allocator]
    static METER: Meter = Meter;
}

/// Owns a charge on a ledger until it is dropped or transferred to another owner.
pub(crate) struct AdmissionGuard {
    ledger: Arc<Mutex<LedgerInner>>,
    class: CapacityClass,
    bytes: u64,
    armed: bool,
}

impl std::fmt::Debug for AdmissionGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdmissionGuard")
            .field("class", &self.class)
            .field("bytes", &self.bytes)
            .field("armed", &self.armed)
            .finish()
    }
}

impl AdmissionGuard {
    fn new(ledger: Arc<Mutex<LedgerInner>>, class: CapacityClass, bytes: u64) -> Self {
        Self { ledger, class, bytes, armed: true }
    }

    pub(crate) fn try_admit(
        ledger: &Arc<Mutex<LedgerInner>>,
        config: &ResourceBudgetConfig,
        class: CapacityClass,
        phase: &'static str,
        resource: &'static str,
        bytes: u64,
    ) -> Result<Self, ResourceBudgetError> {
        BudgetedVec::<u8>::admit_delta(ledger, config, class, phase, resource, bytes)?;
        Ok(Self::new(Arc::clone(ledger), class, bytes))
    }

    pub(crate) fn disarm(&mut self) { self.armed = false; }
    #[allow(dead_code)]
    pub(crate) fn bytes(&self) -> u64 { self.bytes }
    pub(crate) fn absorb(&mut self, mut other: AdmissionGuard) {
        assert!(self.armed && other.armed);
        assert!(Arc::ptr_eq(&self.ledger, &other.ledger) && self.class == other.class);
        self.add_owned_bytes(other.bytes);
        other.disarm();
    }
    fn add_owned_bytes(&mut self, bytes: u64) {
        self.bytes = self
            .bytes
            .checked_add(bytes)
            .expect("reservation guard ownership arithmetic overflow");
    }
    /// Transfers `bytes` of this reservation to a new guard without touching
    /// the ledger, so a moved allocation keeps exactly one live reservation.
    #[allow(dead_code)]
    pub(crate) fn split_off(&mut self, bytes: u64) -> AdmissionGuard {
        assert!(self.armed);
        self.bytes = self
            .bytes
            .checked_sub(bytes)
            .expect("reservation guard split exceeds owned bytes");
        AdmissionGuard::new(Arc::clone(&self.ledger), self.class, bytes)
    }
    pub(crate) fn release_part(&mut self, bytes: u64) {
        assert!(self.armed);
        let remaining = self
            .bytes
            .checked_sub(bytes)
            .expect("reservation guard release exceeds owned bytes");
        BudgetedVec::<u8>::release_delta(&self.ledger, self.class, bytes);
        self.bytes = remaining;
    }
}

impl Drop for AdmissionGuard {
    fn drop(&mut self) {
        if self.armed {
            BudgetedVec::<u8>::release_delta(&self.ledger, self.class, self.bytes);
        }
    }
}

/// Accounts for vector storage. Any allocations owned by elements need their own reservations.
/// Replacement growth holds both charges until the original allocation is freed.
pub struct BudgetedVec<T> {
    vec: Vec<T>,
    accounted_heap_bytes: u64,
    ledger: Arc<Mutex<LedgerInner>>,
    config: ResourceBudgetConfig,
    class: CapacityClass,
    phase: &'static str,
    resource: &'static str,
    exact_layout: bool,
}

impl<T> std::fmt::Debug for BudgetedVec<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BudgetedVec")
            .field("len", &self.vec.len())
            .field("capacity", &self.vec.capacity())
            .field("class", &self.class)
            .field("phase", &self.phase)
            .field("resource", &self.resource)
            .finish()
    }
}

impl<T> BudgetedVec<T> {
    fn metadata_bytes() -> u64 {
        std::mem::size_of::<Vec<T>>() as u64
    }

    fn heap_bytes_for_capacity(&self, capacity: usize) -> Result<u64, ResourceBudgetError> {
        checked_capacity_bytes(
            self.phase,
            self.resource,
            capacity,
            std::mem::size_of::<T>(),
            0,
        )
    }

    fn observed_heap_bytes_for_vec(&self, vec: &Vec<T>) -> Result<u64, ResourceBudgetError> {
        #[cfg(test)]
        let capacity = vec
            .capacity()
            .checked_add(TEST_REPORTED_EXTRA_CAPACITY_ELEMS.with(|v| v.get()))
            .ok_or(ResourceBudgetError::CapacityArithmeticOverflow {
                phase: self.phase,
                resource: self.resource,
            })?;
        #[cfg(not(test))]
        let capacity = vec.capacity();
        self.heap_bytes_for_capacity(capacity)
    }

    fn admit_delta(
        ledger: &Arc<Mutex<LedgerInner>>,
        config: &ResourceBudgetConfig,
        class: CapacityClass,
        phase: &'static str,
        resource: &'static str,
        bytes: u64,
    ) -> Result<(), ResourceBudgetError> {
        let mut inner = lock_inner(ledger);
        ResourceGovernor::admit_locked(&mut inner, config, class, phase, resource, bytes)
    }

    fn release_delta(ledger: &Arc<Mutex<LedgerInner>>, class: CapacityClass, bytes: u64) {
        let mut inner = lock_inner(ledger);
        let result = ResourceGovernor::release_locked(&mut inner, class, bytes);
        debug_assert!(
            result.is_ok(),
            "managed allocation release underflowed exact ownership invariant: {result:?}"
        );
    }

    fn try_new(
        governor: &ResourceGovernor,
        class: CapacityClass,
        phase: &'static str,
        resource: &'static str,
    ) -> Result<Self, ResourceBudgetError> {
        let metadata = Self::metadata_bytes();
        Self::admit_delta(&governor.ledger, &governor.config, class, phase, resource, metadata)?;
        Ok(Self {
            vec: Vec::new(),
            accounted_heap_bytes: 0,
            ledger: Arc::clone(&governor.ledger),
            config: governor.config,
            class,
            phase,
            resource,
            exact_layout: governor.exact_vec_layouts,
        })
    }

    pub fn len(&self) -> usize {
        self.vec.len()
    }

    pub fn capacity(&self) -> usize {
        self.vec.capacity()
    }

    pub fn is_empty(&self) -> bool {
        self.vec.is_empty()
    }

    pub fn as_slice(&self) -> &[T] {
        &self.vec
    }

    pub fn as_mut_slice(&mut self) -> &mut [T] {
        &mut self.vec
    }

    pub fn get(&self, index: usize) -> Option<&T> {
        self.vec.get(index)
    }

    pub fn get_mut(&mut self, index: usize) -> Option<&mut T> {
        self.vec.get_mut(index)
    }

    pub fn iter(&self) -> std::slice::Iter<'_, T> {
        self.vec.iter()
    }

    pub(crate) fn drain_all(&mut self) -> std::vec::Drain<'_, T> {
        self.vec.drain(..)
    }

    pub fn try_reserve_exact(&mut self, additional: usize) -> Result<(), ResourceBudgetError> {
        if additional == 0 {
            return Ok(());
        }
        let required_cap = self.vec.len().checked_add(additional).ok_or(
            ResourceBudgetError::CapacityArithmeticOverflow {
                phase: self.phase,
                resource: self.resource,
            },
        )?;
        if required_cap <= self.vec.capacity() {
            return Ok(());
        }
        std::alloc::Layout::array::<T>(required_cap).map_err(|_| {
            ResourceBudgetError::CapacityArithmeticOverflow {
                phase: self.phase,
                resource: self.resource,
            }
        })?;
        let requested_cap_bytes = self.heap_bytes_for_capacity(required_cap)?;
        let old_accounted_bytes = self.accounted_heap_bytes;

        // Transactional replacement: build and validate the candidate allocation before moving
        // any elements. The requested allocation is pre-admitted while the old allocation remains
        // live. If the allocator reports more exact capacity than requested, the excess is admitted
        // before the candidate is used; if that reconciliation is rejected the candidate is dropped
        // and the original vector/accounting are untouched.
        Self::admit_delta(
            &self.ledger,
            &self.config,
            self.class,
            self.phase,
            self.resource,
            requested_cap_bytes,
        )?;
        let mut admission_guard = AdmissionGuard::new(
            Arc::clone(&self.ledger),
            self.class,
            requested_cap_bytes,
        );
        let mut replacement = self.allocate_replacement(required_cap, requested_cap_bytes)?;
        let actual_new_bytes = if self.exact_layout {
            requested_cap_bytes
        } else {
            self.observed_heap_bytes_for_vec(&replacement)?
        };
        if actual_new_bytes > requested_cap_bytes {
            let excess = actual_new_bytes - requested_cap_bytes;
            Self::admit_delta(
                &self.ledger, &self.config, self.class, self.phase, self.resource, excess,
            )?;
            admission_guard.add_owned_bytes(excess);
        } else if requested_cap_bytes > actual_new_bytes {
            admission_guard.release_part(requested_cap_bytes - actual_new_bytes);
        }

        // Moving into replacement cannot allocate because its capacity is at least required_cap.
        replacement.append(&mut self.vec);
        let old = std::mem::replace(&mut self.vec, replacement);
        drop(old);
        Self::release_delta(&self.ledger, self.class, old_accounted_bytes);
        self.accounted_heap_bytes = actual_new_bytes;
        admission_guard.disarm();
        Ok(())
    }

    fn allocate_replacement(
        &self,
        capacity: usize,
        requested_bytes: u64,
    ) -> Result<Vec<T>, ResourceBudgetError> {
        let failed = ResourceBudgetError::AllocatorReserveFailed {
            phase: self.phase,
            resource: self.resource,
            requested_bytes,
        };
        #[cfg(test)]
        if self.exact_layout {
            TEST_EXACT_ALLOCATION_ATTEMPTS.with(|attempts| attempts.set(attempts.get() + 1));
        }
        #[cfg(test)]
        if TEST_FORCE_RESERVATION_FAILURE.with(|v| v.get()) {
            return Err(failed);
        }
        if !self.exact_layout {
            let mut replacement = Vec::new();
            replacement.try_reserve_exact(capacity).map_err(|_| failed)?;
            return Ok(replacement);
        }

        allocate_admitted_vec(capacity, self.phase, self.resource)
    }

    pub fn try_push(&mut self, value: T) -> Result<(), ResourceBudgetError> {
        if self.vec.len() == self.vec.capacity() {
            let next_cap = if self.vec.capacity() == 0 {
                1
            } else {
                self.vec.capacity().checked_mul(2).ok_or(
                    ResourceBudgetError::CapacityArithmeticOverflow {
                        phase: self.phase,
                        resource: self.resource,
                    },
                )?
            };
            let additional = next_cap - self.vec.len();
            self.try_reserve_exact(additional)?;
        }
        self.vec.push(value);
        Ok(())
    }

    pub fn pop(&mut self) -> Option<T> {
        self.vec.pop()
    }

    #[cfg(feature = "lang-python")]
    pub(crate) fn swap_remove(&mut self, index: usize) -> T {
        self.vec.swap_remove(index)
    }

    pub fn try_insert(&mut self, index: usize, value: T) -> Result<(), ResourceBudgetError> {
        if self.vec.len() == self.vec.capacity() {
            let next_cap = if self.vec.capacity() == 0 {
                1
            } else {
                self.vec.capacity().checked_mul(2).ok_or(
                    ResourceBudgetError::CapacityArithmeticOverflow {
                        phase: self.phase,
                        resource: self.resource,
                    },
                )?
            };
            let additional = next_cap - self.vec.len();
            self.try_reserve_exact(additional)?;
        }
        self.vec.insert(index, value);
        Ok(())
    }

    pub fn try_extend_from_slice(&mut self, values: &[T]) -> Result<(), ResourceBudgetError>
    where
        T: Clone,
    {
        if values.is_empty() {
            return Ok(());
        }
        self.try_reserve_exact(values.len())?;
        self.vec.extend_from_slice(values);
        Ok(())
    }

    pub fn try_resize(&mut self, new_len: usize, value: T) -> Result<(), ResourceBudgetError>
    where
        T: Clone,
    {
        if new_len > self.vec.len() {
            self.try_reserve_exact(new_len - self.vec.len())?;
        }
        self.vec.resize(new_len, value);
        Ok(())
    }

    #[cfg(any(feature = "lang-java", feature = "lang-bash", feature = "lang-kotlin", feature = "lang-csharp", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-rust", feature = "lang-c", feature = "lang-cpp", feature = "lang-go"))]
    pub(crate) fn retain(&mut self, keep: impl FnMut(&T) -> bool) {
        self.vec.retain(keep);
    }

    pub fn truncate(&mut self, len: usize) {
        self.vec.truncate(len);
    }

    pub fn clear(&mut self) {
        self.vec.clear();
    }

    pub fn sort_unstable_by<F>(&mut self, compare: F)
    where
        F: FnMut(&T, &T) -> std::cmp::Ordering,
    {
        self.vec.sort_unstable_by(compare);
    }

    pub(crate) fn dedup_by(&mut self, same: impl FnMut(&mut T, &mut T) -> bool) {
        self.vec.dedup_by(same);
    }
}

impl<T> Drop for BudgetedVec<T> {
    fn drop(&mut self) {
        let _reservation = AdmissionGuard::new(
            Arc::clone(&self.ledger), self.class, self.accounted_heap_bytes + Self::metadata_bytes(),
        );
        drop(std::mem::take(&mut self.vec));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessMemoryObservation {
    pub pid: i32,
    pub resident_bytes: u64,
    pub physical_footprint_bytes: u64,
    /// Cumulative process I/O is not validated as allocated disk usage in S0. These fields are
    /// therefore explicitly unavailable (`None`) rather than usable as resource-acceptance evidence.
    pub diskio_bytes_read: Option<u64>,
    pub diskio_bytes_written: Option<u64>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProcessMeasurementError {
    #[error("proc_pid_rusage unsupported on this platform")]
    UnsupportedPlatform,
    #[error("proc_pid_rusage failed for pid {pid}: errno {errno}")]
    SysCallFailed { pid: i32, errno: i32 },
}

#[cfg(target_os = "macos")]
pub fn sample_process_memory(
    pid: u32,
) -> Result<ProcessMemoryObservation, ProcessMeasurementError> {
    // Native-compatible layout verified against the macOS SDK sys/resource.h definition of
    // struct rusage_info_v4: 16 uuid bytes followed by 35 u64 fields (288 bytes, align 8).
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RusageInfoV4 {
        ri_uuid: [u8; 16],
        ri_user_time: u64,
        ri_system_time: u64,
        ri_pkg_idle_wkups: u64,
        ri_interrupt_wkups: u64,
        ri_pageins: u64,
        ri_wired_size: u64,
        ri_resident_size: u64,
        ri_phys_footprint: u64,
        ri_proc_start_abstime: u64,
        ri_proc_exit_abstime: u64,
        ri_child_user_time: u64,
        ri_child_system_time: u64,
        ri_child_pkg_idle_wkups: u64,
        ri_child_interrupt_wkups: u64,
        ri_child_pageins: u64,
        ri_child_elapsed_abstime: u64,
        ri_diskio_bytesread: u64,
        ri_diskio_byteswritten: u64,
        ri_cpu_time_qos_default: u64,
        ri_cpu_time_qos_maintenance: u64,
        ri_cpu_time_qos_background: u64,
        ri_cpu_time_qos_utility: u64,
        ri_cpu_time_qos_legacy: u64,
        ri_cpu_time_qos_user_initiated: u64,
        ri_cpu_time_qos_user_interactive: u64,
        ri_billed_system_time: u64,
        ri_serviced_system_time: u64,
        ri_logical_writes: u64,
        ri_lifetime_max_phys_footprint: u64,
        ri_instructions: u64,
        ri_cycles: u64,
        ri_billed_energy: u64,
        ri_serviced_energy: u64,
        ri_interval_max_phys_footprint: u64,
        ri_runnable_time: u64,
    }
    const _: [(); 296] = [(); std::mem::size_of::<RusageInfoV4>()];
    const _: [(); 8] = [(); std::mem::align_of::<RusageInfoV4>()];
    extern "C" {
        fn proc_pid_rusage(pid: i32, flavor: i32, buffer: *mut core::ffi::c_void) -> i32;
    }
    const RUSAGE_INFO_V4: i32 = 4;
    let mut info = RusageInfoV4 {
        ri_uuid: [0; 16],
        ri_user_time: 0,
        ri_system_time: 0,
        ri_pkg_idle_wkups: 0,
        ri_interrupt_wkups: 0,
        ri_pageins: 0,
        ri_wired_size: 0,
        ri_resident_size: 0,
        ri_phys_footprint: 0,
        ri_proc_start_abstime: 0,
        ri_proc_exit_abstime: 0,
        ri_child_user_time: 0,
        ri_child_system_time: 0,
        ri_child_pkg_idle_wkups: 0,
        ri_child_interrupt_wkups: 0,
        ri_child_pageins: 0,
        ri_child_elapsed_abstime: 0,
        ri_diskio_bytesread: 0,
        ri_diskio_byteswritten: 0,
        ri_cpu_time_qos_default: 0,
        ri_cpu_time_qos_maintenance: 0,
        ri_cpu_time_qos_background: 0,
        ri_cpu_time_qos_utility: 0,
        ri_cpu_time_qos_legacy: 0,
        ri_cpu_time_qos_user_initiated: 0,
        ri_cpu_time_qos_user_interactive: 0,
        ri_billed_system_time: 0,
        ri_serviced_system_time: 0,
        ri_logical_writes: 0,
        ri_lifetime_max_phys_footprint: 0,
        ri_instructions: 0,
        ri_cycles: 0,
        ri_billed_energy: 0,
        ri_serviced_energy: 0,
        ri_interval_max_phys_footprint: 0,
        ri_runnable_time: 0,
    };
    let rc = unsafe {
        proc_pid_rusage(
            pid as i32,
            RUSAGE_INFO_V4,
            (&mut info as *mut RusageInfoV4).cast::<core::ffi::c_void>(),
        )
    };
    if rc != 0 {
        return Err(ProcessMeasurementError::SysCallFailed {
            pid: pid as i32,
            errno: std::io::Error::last_os_error().raw_os_error().unwrap_or(-1),
        });
    }
    Ok(ProcessMemoryObservation {
        pid: pid as i32,
        resident_bytes: info.ri_resident_size,
        physical_footprint_bytes: info.ri_phys_footprint,
        diskio_bytes_read: None,
        diskio_bytes_written: None,
    })
}

#[cfg(not(target_os = "macos"))]
pub fn sample_process_memory(
    _pid: u32,
) -> Result<ProcessMemoryObservation, ProcessMeasurementError> {
    Err(ProcessMeasurementError::UnsupportedPlatform)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExperimentalWatchdogConfig {
    pub hard_physical_footprint_bytes: u64,
    pub poll_interval: std::time::Duration,
    pub max_consecutive_measurement_failures: u32,
    pub max_execution_duration: std::time::Duration,
}

impl Default for ExperimentalWatchdogConfig {
    fn default() -> Self {
        Self {
            hard_physical_footprint_bytes: DEFAULT_HARD_PROCESS_FOOTPRINT_BYTES,
            poll_interval: std::time::Duration::from_millis(20),
            max_consecutive_measurement_failures: 20,
            max_execution_duration: std::time::Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExperimentalWatchdogOutcome {
    pub exit_status: Option<std::process::ExitStatus>,
    pub killed_by_watchdog: bool,
    pub measurement_supported: bool,
    pub peak_resident_bytes: u64,
    pub peak_physical_footprint_bytes: u64,
    pub samples: u64,
    pub consecutive_measurement_failures: u32,
    pub deadline_exceeded: bool,
}

/// Run one child process under an independent, experimental parent watchdog. This is intentionally
/// scoped to explicit verification/benchmark subprocesses; it is not a resident monitor or daemon.
pub fn run_child_with_experimental_watchdog(
    command: &mut std::process::Command,
    config: ExperimentalWatchdogConfig,
) -> std::io::Result<ExperimentalWatchdogOutcome> {
    let mut child = command.spawn()?;
    let mut outcome = ExperimentalWatchdogOutcome {
        exit_status: None,
        killed_by_watchdog: false,
        measurement_supported: true,
        peak_resident_bytes: 0,
        peak_physical_footprint_bytes: 0,
        samples: 0,
        consecutive_measurement_failures: 0,
        deadline_exceeded: false,
    };
    let started = std::time::Instant::now();
    loop {
        if started.elapsed() >= config.max_execution_duration {
            outcome.deadline_exceeded = true;
            outcome.killed_by_watchdog = true;
            let _ = child.kill();
            outcome.exit_status = Some(child.wait()?);
            return Ok(outcome);
        }
        if let Some(status) = child.try_wait()? {
            outcome.exit_status = Some(status);
            return Ok(outcome);
        }
        match sample_process_memory_for_watchdog(child.id()) {
            Ok(obs) => {
                outcome.samples += 1;
                outcome.consecutive_measurement_failures = 0;
                outcome.peak_resident_bytes = outcome.peak_resident_bytes.max(obs.resident_bytes);
                outcome.peak_physical_footprint_bytes = outcome
                    .peak_physical_footprint_bytes
                    .max(obs.physical_footprint_bytes);
                if obs.physical_footprint_bytes > config.hard_physical_footprint_bytes {
                    let _ = child.kill();
                    let status = child.wait()?;
                    outcome.exit_status = Some(status);
                    outcome.killed_by_watchdog = true;
                    return Ok(outcome);
                }
            }
            Err(ProcessMeasurementError::UnsupportedPlatform) => {
                // Fail closed for watchdog-protected workloads: an unobserved child must not be
                // allowed to run forever. This remains a child-scoped experimental control.
                outcome.measurement_supported = false;
                let _ = child.kill();
                let status = child.wait()?;
                outcome.exit_status = Some(status);
                outcome.killed_by_watchdog = true;
                return Ok(outcome);
            }
            Err(ProcessMeasurementError::SysCallFailed { .. }) => {
                // A single failure can be an ordinary child-exit race. Repeated failure while the
                // child remains alive is not allowed to become unbounded unobserved execution.
                outcome.consecutive_measurement_failures = outcome
                    .consecutive_measurement_failures
                    .saturating_add(1);
                if outcome.consecutive_measurement_failures
                    >= config.max_consecutive_measurement_failures
                {
                    outcome.measurement_supported = false;
                    outcome.killed_by_watchdog = true;
                    let _ = child.kill();
                    outcome.exit_status = Some(child.wait()?);
                    return Ok(outcome);
                }
            }
        }
        std::thread::sleep(config.poll_interval);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config(limit: u64) -> ResourceBudgetConfig {
        ResourceBudgetConfig {
            max_working_buffer_bytes: limit,
            max_managed_allocation_bytes: u64::MAX,
            ..ResourceBudgetConfig::default()
        }
    }

    #[test]
    fn resource_accounting_exact_budget_and_minus_one_rejection() {
        let mut gov = ResourceGovernor::new(test_config(1024));
        gov.try_admit(CapacityClass::TransientWorking, "test", "exact", 1024)
            .unwrap();
        let snap = gov.ledger_snapshot();
        assert_eq!(snap.transient_working_bytes, 1024);
        assert_eq!(snap.managed_total_bytes, 1024);

        let mut under = ResourceGovernor::new(test_config(1023));
        let err = under
            .try_admit(
                CapacityClass::TransientWorking,
                "test",
                "minus-one-control",
                1024,
            )
            .unwrap_err();
        assert!(matches!(
            err,
            ResourceBudgetError::WorkingBudgetExceeded { .. }
        ));
    }

    #[test]
    fn resource_accounting_classes_and_checked_arithmetic_are_distinct() {
        let mut gov = ResourceGovernor::new(test_config(2048));
        gov.try_admit(CapacityClass::TransientWorking, "test", "transient", 512)
            .unwrap();
        gov.try_admit(CapacityClass::PersistentGraph, "test", "persistent", 768)
            .unwrap();
        gov.try_admit_disk("test-store", 128).unwrap();
        let snap = gov.ledger_snapshot();
        assert_eq!(snap.transient_working_bytes, 512);
        assert_eq!(snap.persistent_graph_bytes, 768);
        assert_eq!(snap.managed_total_bytes, 1280);
        assert_eq!(snap.disk_bytes, 128);

        let mut overflow = ResourceGovernor::new(ResourceBudgetConfig {
            max_working_buffer_bytes: u64::MAX,
            max_managed_allocation_bytes: u64::MAX,
            ..ResourceBudgetConfig::default()
        });
        overflow
            .try_admit(CapacityClass::PersistentGraph, "test", "seed", u64::MAX - 1)
            .unwrap();
        assert!(matches!(
            overflow.try_admit(CapacityClass::PersistentGraph, "test", "overflow", 2),
            Err(ResourceBudgetError::CapacityArithmeticOverflow { .. })
        ));
    }

    #[test]
    fn budgeted_vec_transient_reallocation_and_release_accounting() {
        let config = test_config(4096);
        let gov = ResourceGovernor::new(config);
        let start = gov.ledger_snapshot().managed_total_bytes;
        {
            let mut v: BudgetedVec<u64> = gov
                .budgeted_vec(CapacityClass::TransientWorking, "test", "budgeted-vec")
                .unwrap();
            for i in 0..32u64 {
                v.try_push(i).unwrap();
            }
            let mid = gov.ledger_snapshot();
            let expected = (v.capacity() * std::mem::size_of::<u64>()
                + std::mem::size_of::<Vec<u64>>()) as u64;
            assert_eq!(mid.transient_working_bytes, expected);
            assert!(mid.peak_transient_working_bytes >= mid.transient_working_bytes);
        }
        let end = gov.ledger_snapshot();
        assert_eq!(end.transient_working_bytes, start);
        assert_eq!(end.managed_total_bytes, start);
        assert!(end.peak_transient_working_bytes > 0);
    }

    #[test]
    fn typed_rejection_precedes_allocation_without_large_footprint_delta() {
        let config = ResourceBudgetConfig {
            max_working_buffer_bytes: 1024,
            max_managed_allocation_bytes: u64::MAX,
            ..ResourceBudgetConfig::default()
        };
        let gov = ResourceGovernor::new(config);
        let before = sample_process_memory(std::process::id()).unwrap();
        let err = gov
            .budgeted_vec_with_capacity::<u64>(
                32 * 1024 * 1024,
                CapacityClass::TransientWorking,
                "test",
                "preallocation-rejection",
            )
            .map(|v| v.capacity())
            .unwrap_err();
        assert!(matches!(
            err,
            ResourceBudgetError::WorkingBudgetExceeded { .. }
        ));
        let after = sample_process_memory(std::process::id()).unwrap();
        let delta = after
            .physical_footprint_bytes
            .saturating_sub(before.physical_footprint_bytes);
        assert!(
            delta < 16 * 1024 * 1024,
            "rejected pre-allocation unexpectedly increased footprint by {delta} bytes"
        );
        assert_eq!(gov.ledger_snapshot().managed_total_bytes, 0);
    }

    #[test]
    fn capacity_overflow_returns_typed_error_not_panic_or_wrap() {
        let config = ResourceBudgetConfig {
            max_working_buffer_bytes: u64::MAX,
            max_managed_allocation_bytes: u64::MAX,
            ..ResourceBudgetConfig::default()
        };
        let gov = ResourceGovernor::new(config);
        let mut v: BudgetedVec<usize> = gov
            .budgeted_vec(CapacityClass::TransientWorking, "test", "overflow-vec")
            .unwrap();
        let err = v.try_reserve_exact(usize::MAX).unwrap_err();
        assert!(matches!(
            err,
            ResourceBudgetError::CapacityArithmeticOverflow { .. }
        ));
    }

    #[test]
    fn overlay_growth_denial_precedes_allocation_and_failure_rolls_back() {
        let metadata = std::mem::size_of::<Vec<u64>>() as u64;
        for spare in [23, 24] {
            let gov = ResourceGovernor::new(test_config(metadata + spare)).for_dirty_overlay();
            let mut v = gov.budgeted_vec::<u64>(CapacityClass::TransientWorking, "test", "exact").unwrap();
            v.try_push(11).unwrap();
            let attempts = TEST_EXACT_ALLOCATION_ATTEMPTS.with(|v| v.get());

            TEST_FORCE_RESERVATION_FAILURE.with(|v| v.set(true));
            let error = v.try_push(12).unwrap_err();
            TEST_FORCE_RESERVATION_FAILURE.with(|v| v.set(false));
            if spare == 23 {
                assert_eq!(error, ResourceBudgetError::WorkingBudgetExceeded {
                    phase: "test", resource: "exact", requested_bytes: 16,
                    accounted_bytes: metadata + 8, limit_bytes: metadata + 23,
                });
                assert_eq!(TEST_EXACT_ALLOCATION_ATTEMPTS.with(|v| v.get()), attempts);
            } else {
                assert_eq!(error, ResourceBudgetError::AllocatorReserveFailed {
                    phase: "test", resource: "exact", requested_bytes: 16,
                });
                assert_eq!(TEST_EXACT_ALLOCATION_ATTEMPTS.with(|v| v.get()), attempts + 1);
            }
            assert_eq!(v.as_slice(), &[11]);
            assert_eq!(v.capacity(), 1);
            assert_eq!(gov.ledger_snapshot().managed_total_bytes, metadata + 8);
            if spare == 24 {
                v.try_push(12).unwrap();
                assert_eq!(v.as_slice(), &[11, 12]);
                assert_eq!(gov.ledger_snapshot().peak_managed_total_bytes, metadata + 24);
                assert_eq!(gov.ledger_snapshot().managed_total_bytes, metadata + 16);
            }
            drop(v);
            assert_eq!(gov.ledger_snapshot().managed_total_bytes, 0);
        }
    }

    #[test]
    fn overlay_extend_and_resize_admit_growth_with_spare_capacity() {
        let metadata = std::mem::size_of::<Vec<u8>>() as u64;
        let gov = ResourceGovernor::new(test_config(metadata + 13)).for_dirty_overlay();
        for resize in [false, true] {
            let mut v = gov.budgeted_vec_with_capacity::<u8>(6, CapacityClass::TransientWorking, "test", "spare").unwrap();
            v.try_extend_from_slice(&[1, 2, 3, 4]).unwrap();
            let attempts = TEST_EXACT_ALLOCATION_ATTEMPTS.with(|v| v.get());
            let error = if resize { v.try_resize(8, 0) } else { v.try_extend_from_slice(&[0; 4]) };
            assert!(matches!(error, Err(ResourceBudgetError::WorkingBudgetExceeded { requested_bytes: 8, .. })));
            assert_eq!(TEST_EXACT_ALLOCATION_ATTEMPTS.with(|v| v.get()), attempts);
            assert_eq!(v.capacity(), 6);
            assert_eq!(v.as_slice(), &[1, 2, 3, 4]);
            assert_eq!(gov.ledger_snapshot().managed_total_bytes, metadata + 6);
        }
        assert_eq!(gov.ledger_snapshot().managed_total_bytes, 0);
    }

    #[test]
    fn overlay_layout_overflow_does_not_enter_allocator() {
        let gov = ResourceGovernor::new(test_config(u64::MAX)).for_dirty_overlay();
        let mut v = gov.budgeted_vec::<u8>(CapacityClass::TransientWorking, "test", "layout").unwrap();
        let attempts = TEST_EXACT_ALLOCATION_ATTEMPTS.with(|v| v.get());
        assert_eq!(v.try_reserve_exact(usize::MAX), Err(ResourceBudgetError::CapacityArithmeticOverflow {
            phase: "test", resource: "layout",
        }));
        assert_eq!(TEST_EXACT_ALLOCATION_ATTEMPTS.with(|v| v.get()), attempts);
        assert!(v.is_empty());
    }

    #[test]
    fn overlay_drop_retains_charge_during_element_drop() {
        struct ObservedDrop(ResourceGovernor, u64);

        impl Drop for ObservedDrop {
            fn drop(&mut self) {
                assert_eq!(self.0.ledger_snapshot().managed_total_bytes, self.1);
            }
        }

        let gov = ResourceGovernor::new(test_config(4096)).for_dirty_overlay();
        let mut v = gov.budgeted_vec_with_capacity(1, CapacityClass::TransientWorking, "test", "drop").unwrap();
        v.try_push(ObservedDrop(gov.clone(), gov.ledger_snapshot().managed_total_bytes)).unwrap();
        drop(v);
        assert_eq!(gov.ledger_snapshot().managed_total_bytes, 0);
    }

    #[test]
    fn overlay_reservations_share_ledger_and_transfer_without_release() {
        let mut gov = ResourceGovernor::new(test_config(17)).for_dirty_overlay();
        let mut owner = gov.try_admit_guard(CapacityClass::TransientWorking, "test", "owner", 8).unwrap();
        let mut other = gov.clone();
        let charge = std::thread::spawn(move || {
            let charge = other.try_admit_guard(CapacityClass::TransientWorking, "test", "concurrent", 9).unwrap();
            assert_eq!(other.ledger_snapshot().managed_total_bytes, 17);
            charge
        }).join().unwrap();
        assert_eq!(gov.ledger_snapshot().managed_total_bytes, 17);
        owner.absorb(charge);
        assert_eq!(gov.ledger_snapshot().managed_total_bytes, 17);
        drop(owner);
        assert_eq!(gov.ledger_snapshot().managed_total_bytes, 0);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn proc_pid_rusage_macos_64mib_allocation_control() {
        let before = sample_process_memory(std::process::id()).unwrap();
        let mut v = vec![0u8; 64 * 1024 * 1024];
        for i in (0..v.len()).step_by(4096) {
            v[i] = 1;
        }
        let after = sample_process_memory(std::process::id()).unwrap();
        std::hint::black_box(&v);
        let delta = after.physical_footprint_bytes as i64 - before.physical_footprint_bytes as i64;
        assert!(
            delta > 40 * 1024 * 1024 && delta < 96 * 1024 * 1024,
            "unexpected physical footprint delta {delta} before={before:?} after={after:?}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn experimental_child_watchdog_kills_over_tiny_tripwire() {
        let mut cmd = std::process::Command::new("/bin/sleep");
        cmd.arg("5");
        let outcome = run_child_with_experimental_watchdog(
            &mut cmd,
            ExperimentalWatchdogConfig {
                hard_physical_footprint_bytes: 1,
                poll_interval: std::time::Duration::from_millis(5),
                max_consecutive_measurement_failures: 20,
                max_execution_duration: std::time::Duration::from_secs(2),
            },
        )
        .unwrap();
        assert!(outcome.measurement_supported);
        assert!(outcome.killed_by_watchdog);
    }

    #[test]
    fn reconciliation_rejection_preserves_original_allocation_and_accounting() {
        let metadata = std::mem::size_of::<Vec<u64>>() as u64;
        let config = test_config(metadata + 16 + 8 - 1);
        let gov = ResourceGovernor::new(config);
        let mut v: BudgetedVec<u64> = gov
            .budgeted_vec(CapacityClass::TransientWorking, "test", "reconcile-reject")
            .unwrap();
        v.try_push(7).unwrap();
        let before = gov.ledger_snapshot().transient_working_bytes;
        TEST_REPORTED_EXTRA_CAPACITY_ELEMS.with(|x| x.set(1));
        let err = v.try_reserve_exact(v.capacity() + 1).unwrap_err();
        TEST_REPORTED_EXTRA_CAPACITY_ELEMS.with(|x| x.set(0));
        assert!(matches!(err, ResourceBudgetError::WorkingBudgetExceeded { .. }));
        assert_eq!(v.as_slice(), &[7]);
        assert_eq!(gov.ledger_snapshot().transient_working_bytes, before);
        drop(v);
        assert_eq!(gov.ledger_snapshot().transient_working_bytes, 0);
        assert_eq!(gov.ledger_snapshot().managed_total_bytes, 0);
    }

    #[test]
    fn reconciliation_success_accounts_observed_excess_and_releases_exactly() {
        let metadata = std::mem::size_of::<Vec<u64>>() as u64;
        let config = test_config(metadata + 64 + 16);
        let gov = ResourceGovernor::new(config);
        let mut v: BudgetedVec<u64> = gov
            .budgeted_vec(CapacityClass::TransientWorking, "test", "reconcile-success")
            .unwrap();
        v.try_push(7).unwrap();
        TEST_REPORTED_EXTRA_CAPACITY_ELEMS.with(|x| x.set(1));
        v.try_reserve_exact(v.capacity() + 1).unwrap();
        TEST_REPORTED_EXTRA_CAPACITY_ELEMS.with(|x| x.set(0));
        let expected = metadata + v.accounted_heap_bytes;
        assert_eq!(gov.ledger_snapshot().transient_working_bytes, expected);
        assert!(v.accounted_heap_bytes > 0);
        drop(v);
        assert_eq!(gov.ledger_snapshot().transient_working_bytes, 0);
        assert_eq!(gov.ledger_snapshot().managed_total_bytes, 0);
    }

    #[test]
    fn shared_governor_rejection_then_success_and_multiple_drops_are_deterministic() {
        let metadata = std::mem::size_of::<Vec<u64>>() as u64;
        let config = test_config(metadata * 2 + 32);
        let gov = ResourceGovernor::new(config);
        let mut a: BudgetedVec<u64> = gov
            .budgeted_vec(CapacityClass::TransientWorking, "test", "shared-a")
            .unwrap();
        let mut b: BudgetedVec<u64> = gov
            .budgeted_vec(CapacityClass::TransientWorking, "test", "shared-b")
            .unwrap();
        a.try_push(1).unwrap();
        b.try_push(2).unwrap();
        let occupied = gov.ledger_snapshot().transient_working_bytes;
        let err = a.try_reserve_exact(100).unwrap_err();
        assert!(matches!(err, ResourceBudgetError::WorkingBudgetExceeded { .. }));
        assert_eq!(gov.ledger_snapshot().transient_working_bytes, occupied);
        assert!(a.try_push(3).is_ok() || a.capacity() >= 2);
        drop(a);
        let after_a = gov.ledger_snapshot().transient_working_bytes;
        assert!(after_a < occupied);
        drop(b);
        assert_eq!(gov.ledger_snapshot().transient_working_bytes, 0);
        assert_eq!(gov.ledger_snapshot().managed_total_bytes, 0);
    }


    #[test]
    fn forced_allocator_reservation_failure_rolls_back_and_preserves_vector() {
        let metadata = std::mem::size_of::<Vec<u64>>() as u64;
        let config = test_config(metadata + 512);
        let gov = ResourceGovernor::new(config);
        let mut v: BudgetedVec<u64> = gov
            .budgeted_vec(CapacityClass::TransientWorking, "test", "alloc-failure")
            .unwrap();
        v.try_push(11).unwrap();
        let before = gov.ledger_snapshot();
        let before_cap = v.capacity();
        TEST_FORCE_RESERVATION_FAILURE.with(|x| x.set(true));
        let err = v.try_reserve_exact(8).unwrap_err();
        TEST_FORCE_RESERVATION_FAILURE.with(|x| x.set(false));
        assert!(matches!(err, ResourceBudgetError::AllocatorReserveFailed { .. }));
        assert_eq!(v.as_slice(), &[11]);
        assert_eq!(v.capacity(), before_cap);
        assert_eq!(gov.ledger_snapshot().transient_working_bytes, before.transient_working_bytes);
        assert!(v.try_push(12).is_ok() || v.capacity() > before_cap);
        drop(v);
        assert_eq!(gov.ledger_snapshot().managed_total_bytes, 0);
    }

    #[test]
    fn forced_observed_capacity_arithmetic_failure_rolls_back_reservation() {
        let config = test_config(4096);
        let gov = ResourceGovernor::new(config);
        let mut v: BudgetedVec<u64> = gov
            .budgeted_vec(CapacityClass::TransientWorking, "test", "capacity-arithmetic-failure")
            .unwrap();
        v.try_push(5).unwrap();
        let before = gov.ledger_snapshot().transient_working_bytes;
        let before_cap = v.capacity();
        TEST_REPORTED_EXTRA_CAPACITY_ELEMS.with(|x| x.set(usize::MAX));
        let err = v.try_reserve_exact(2).unwrap_err();
        TEST_REPORTED_EXTRA_CAPACITY_ELEMS.with(|x| x.set(0));
        assert!(matches!(err, ResourceBudgetError::CapacityArithmeticOverflow { .. }));
        assert_eq!(v.as_slice(), &[5]);
        assert_eq!(v.capacity(), before_cap);
        assert_eq!(gov.ledger_snapshot().transient_working_bytes, before);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn experimental_watchdog_persistent_measurement_failure_fails_closed() {
        let mut cmd = std::process::Command::new("/bin/sleep");
        cmd.arg("5");
        TEST_FORCE_WATCHDOG_SAMPLE_FAILURE.with(|x| x.set(true));
        let outcome = run_child_with_experimental_watchdog(
            &mut cmd,
            ExperimentalWatchdogConfig {
                hard_physical_footprint_bytes: u64::MAX,
                poll_interval: std::time::Duration::from_millis(1),
                max_consecutive_measurement_failures: 3,
                max_execution_duration: std::time::Duration::from_secs(2),
            },
        )
        .unwrap();
        TEST_FORCE_WATCHDOG_SAMPLE_FAILURE.with(|x| x.set(false));
        assert!(outcome.killed_by_watchdog);
        assert!(!outcome.measurement_supported);
        assert!(outcome.consecutive_measurement_failures >= 3);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn experimental_watchdog_total_deadline_fails_closed() {
        let mut cmd = std::process::Command::new("/bin/sleep");
        cmd.arg("5");
        let outcome = run_child_with_experimental_watchdog(
            &mut cmd,
            ExperimentalWatchdogConfig {
                hard_physical_footprint_bytes: u64::MAX,
                poll_interval: std::time::Duration::from_millis(5),
                max_consecutive_measurement_failures: 20,
                max_execution_duration: std::time::Duration::from_millis(30),
            },
        )
        .unwrap();
        assert!(outcome.killed_by_watchdog);
        assert!(outcome.deadline_exceeded);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn disk_io_counters_are_explicitly_unavailable_for_acceptance_measurement() {
        let obs = sample_process_memory(std::process::id()).unwrap();
        assert_eq!(obs.diskio_bytes_read, None);
        assert_eq!(obs.diskio_bytes_written, None);
    }


    #[test]
    fn initial_metadata_admission_rejection_does_not_underflow_drop() {
        let gov = ResourceGovernor::new(test_config(1));
        let err = gov
            .budgeted_vec::<u64>(CapacityClass::TransientWorking, "test", "metadata-reject")
            .unwrap_err();
        assert!(matches!(err, ResourceBudgetError::WorkingBudgetExceeded { .. }));
        assert_eq!(gov.ledger_snapshot().transient_working_bytes, 0);
        assert_eq!(gov.ledger_snapshot().managed_total_bytes, 0);
    }

}
