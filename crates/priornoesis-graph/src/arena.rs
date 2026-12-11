use crate::resource::{AdmissionGuard, BudgetedVec, CapacityClass, ResourceBudgetError, ResourceGovernor};
use std::num::NonZeroU32;

pub const ARENA_PAGE_BYTES: usize = 1024 * 1024;
pub const ARENA_MIN_PAGE_BYTES: usize = 64 * 1024;
pub const ARENA_SPAN_LEN_BITS: u32 = 19;
pub const ARENA_SPAN_OFFSET_BITS: u32 = 20;
pub const ARENA_SPAN_PAGE_BITS: u32 = 24;
pub const MAX_INLINE_SPAN_LEN: usize = (1usize << ARENA_SPAN_LEN_BITS) - 1;
pub const MAX_PAGE_OFFSET: usize = (1usize << ARENA_SPAN_OFFSET_BITS) - 1;
pub const EMPTY_PAGE_INDEX: u32 = (1u32 << ARENA_SPAN_PAGE_BITS) - 1;
pub const MAX_REAL_PAGE_INDEX: u32 = EMPTY_PAGE_INDEX - 1;

const LARGE_SPAN_FLAG: u64 = 1u64 << 63;
const PAGE_SHIFT: u32 = ARENA_SPAN_OFFSET_BITS + ARENA_SPAN_LEN_BITS;
const OFFSET_MASK: u64 = (1u64 << ARENA_SPAN_OFFSET_BITS) - 1;
const LEN_MASK: u64 = (1u64 << ARENA_SPAN_LEN_BITS) - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct StringId(pub NonZeroU32);

impl StringId {
    pub fn index(self) -> usize {
        (self.0.get() - 1) as usize
    }
}

struct PageAllocation {
    bytes: Vec<u8>,
    _reservation: AdmissionGuard,
}

struct LargeBlobAllocation {
    bytes: Vec<u8>,
    _reservation: AdmissionGuard,
}

#[cfg(test)]
thread_local! {
    static TEST_ARENA_FORCE_RESERVATION_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static TEST_ARENA_EXTRA_CAPACITY: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn test_set_arena_force_reservation_failure(value: bool) {
    TEST_ARENA_FORCE_RESERVATION_FAILURE.with(|v| v.set(value));
}

#[cfg(test)]
pub(crate) fn test_set_arena_extra_capacity(value: usize) {
    TEST_ARENA_EXTRA_CAPACITY.with(|v| v.set(value));
}

/// Allocate a zero-filled Vec whose observable capacity is admitted exactly. Admission occurs
/// before allocation; excess allocator capacity is reconciled before the allocation is used,
/// and the RAII guard remains paired with the owned allocation on every return path.
fn allocate_zeroed_vec(
    len: usize,
    phase: &'static str,
    resource: &'static str,
    governor: &mut ResourceGovernor,
) -> Result<(Vec<u8>, AdmissionGuard), ResourceBudgetError> {
    let len_u64 = u64::try_from(len).map_err(|_| ResourceBudgetError::CapacityArithmeticOverflow {
        phase,
        resource,
    })?;
    let mut reservation = governor.try_admit_guard(
        CapacityClass::PersistentGraph,
        phase,
        resource,
        len_u64,
    )?;
    #[cfg(test)]
    let forced_failure = TEST_ARENA_FORCE_RESERVATION_FAILURE.with(|v| v.get());
    #[cfg(not(test))]
    let forced_failure = false;
    if forced_failure {
        return Err(ResourceBudgetError::AllocatorReserveFailed {
            phase, resource, requested_bytes: len_u64,
        });
    }
    if governor.uses_exact_vec_layouts() {
        let mut bytes = crate::resource::allocate_admitted_vec(len, phase, resource)?;
        bytes.resize(len, 0);
        return Ok((bytes, reservation));
    }
    let mut bytes = Vec::new();
    #[cfg(test)]
    let artificial_extra = TEST_ARENA_EXTRA_CAPACITY.with(|v| v.get());
    #[cfg(not(test))]
    let artificial_extra = 0usize;
    let reserve_len = len.checked_add(artificial_extra).ok_or(ResourceBudgetError::CapacityArithmeticOverflow { phase, resource })?;
    if bytes.try_reserve_exact(reserve_len).is_err() {
        return Err(ResourceBudgetError::AllocatorReserveFailed {
            phase,
            resource,
            requested_bytes: len_u64,
        });
    }
    let actual_u64 = u64::try_from(bytes.capacity()).map_err(|_| ResourceBudgetError::CapacityArithmeticOverflow { phase, resource })?;
    if actual_u64 > len_u64 {
        let excess = actual_u64 - len_u64;
        governor.try_admit_guard(CapacityClass::PersistentGraph, phase, resource, excess)
            .map(|guard| reservation.absorb(guard))?;
    } else if len_u64 > actual_u64 {
        reservation.release_part(len_u64 - actual_u64);
    }
    bytes.resize(len, 0);
    Ok((bytes, reservation))
}

fn inline_page_capacity(payload_len: usize) -> Result<usize, ResourceBudgetError> {
    let minimum = ARENA_MIN_PAGE_BYTES.max(payload_len);
    let capacity = minimum.checked_next_power_of_two().ok_or(ResourceBudgetError::CapacityArithmeticOverflow {
        phase: "arena",
        resource: "arena-page-capacity",
    })?;
    if capacity > ARENA_PAGE_BYTES {
        return Err(capacity_exhausted(
            "arena-inline-payload-page-capacity",
            payload_len as u64,
            ARENA_PAGE_BYTES as u64,
        ));
    }
    Ok(capacity)
}

fn capacity_exhausted(kind: &'static str, actual: u64, max: u64) -> ResourceBudgetError {
    ResourceBudgetError::CapacityExhausted { kind, actual, max }
}

fn pack_inline_span(page: u32, offset: usize, len: usize) -> Result<u64, ResourceBudgetError> {
    if page == EMPTY_PAGE_INDEX && (offset != 0 || len != 0) {
        return Err(capacity_exhausted(
            "arena-empty-page-sentinel",
            u64::from(page),
            u64::from(EMPTY_PAGE_INDEX),
        ));
    }
    if page != EMPTY_PAGE_INDEX && page > MAX_REAL_PAGE_INDEX {
        return Err(capacity_exhausted(
            "arena-page-index",
            u64::from(page) + 1,
            u64::from(MAX_REAL_PAGE_INDEX) + 1,
        ));
    }
    if offset > MAX_PAGE_OFFSET {
        return Err(capacity_exhausted(
            "arena-page-offset",
            offset as u64,
            MAX_PAGE_OFFSET as u64,
        ));
    }
    if len > MAX_INLINE_SPAN_LEN {
        return Err(capacity_exhausted(
            "arena-inline-span-length",
            len as u64,
            MAX_INLINE_SPAN_LEN as u64,
        ));
    }
    Ok((u64::from(page) << PAGE_SHIFT)
        | ((offset as u64) << ARENA_SPAN_LEN_BITS)
        | (len as u64))
}

fn pack_large_span(index: u32) -> Result<u64, ResourceBudgetError> {
    if index > MAX_REAL_PAGE_INDEX {
        return Err(capacity_exhausted(
            "arena-large-blob-index",
            u64::from(index) + 1,
            u64::from(MAX_REAL_PAGE_INDEX) + 1,
        ));
    }
    Ok(LARGE_SPAN_FLAG | (u64::from(index) << PAGE_SHIFT))
}

fn checked_string_id(span_count: usize) -> Result<StringId, ResourceBudgetError> {
    let next = span_count.checked_add(1).ok_or(ResourceBudgetError::CapacityExhausted {
        kind: "arena-string-id-arithmetic",
        actual: u64::MAX,
        max: u64::from(u32::MAX),
    })?;
    let next_u32 = u32::try_from(next).map_err(|_| ResourceBudgetError::CapacityExhausted {
        kind: "arena-string-id",
        actual: next as u64,
        max: u64::from(u32::MAX),
    })?;
    let id = NonZeroU32::new(next_u32).ok_or(ResourceBudgetError::CapacityExhausted {
        kind: "arena-string-id-nonzero",
        actual: u64::from(next_u32),
        max: u64::from(u32::MAX),
    })?;
    Ok(StringId(id))
}

pub struct PagedByteArena {
    pages: BudgetedVec<PageAllocation>,
    cur_len: usize,
    large_blobs: BudgetedVec<LargeBlobAllocation>,
    spans: BudgetedVec<u64>,
    utf8_words: BudgetedVec<u64>,
}

impl PagedByteArena {
    pub fn new(governor: &ResourceGovernor) -> Result<Self, ResourceBudgetError> {
        Ok(Self {
            pages: governor.budgeted_vec(CapacityClass::PersistentGraph, "arena", "arena-pages")?,
            cur_len: 0,
            large_blobs: governor.budgeted_vec(
                CapacityClass::PersistentGraph,
                "arena",
                "arena-large-blobs",
            )?,
            spans: governor.budgeted_vec(CapacityClass::PersistentGraph, "arena", "arena-spans")?,
            utf8_words: governor.budgeted_vec(
                CapacityClass::PersistentGraph,
                "arena",
                "arena-utf8-bits",
            )?,
        })
    }

    pub fn span_count(&self) -> usize {
        self.spans.len()
    }

    fn span_bytes(&self, span: u64) -> Option<&[u8]> {
        if span & LARGE_SPAN_FLAG != 0 {
            let idx = ((span >> PAGE_SHIFT) & u64::from(EMPTY_PAGE_INDEX)) as usize;
            return self.large_blobs.get(idx).map(|b| b.bytes.as_ref());
        }
        let len = (span & LEN_MASK) as usize;
        if len == 0 {
            return Some(&[]);
        }
        let page = (span >> PAGE_SHIFT) as u32;
        let offset = ((span >> ARENA_SPAN_LEN_BITS) & OFFSET_MASK) as usize;
        let end = offset.checked_add(len)?;
        self.pages
            .get(page as usize)
            .and_then(|p| p.bytes.get(offset..end))
    }

    pub fn get_bytes(&self, id: StringId) -> Option<&[u8]> {
        self.spans
            .get(id.index())
            .and_then(|span| self.span_bytes(*span))
    }

    fn utf8_bit(&self, index: usize) -> bool {
        self.utf8_words
            .get(index / 64)
            .is_some_and(|word| (word & (1u64 << (index % 64))) != 0)
    }

    pub fn get_str(&self, id: StringId) -> Option<&str> {
        if !self.utf8_bit(id.index()) {
            return None;
        }
        let bytes = self.get_bytes(id)?;
        Some(unsafe { std::str::from_utf8_unchecked(bytes) })
    }

    fn push_utf8_bit(&mut self, utf8: bool) -> Result<(), ResourceBudgetError> {
        let bit_index = self.spans.len().saturating_sub(1);
        let word_index = bit_index / 64;
        while self.utf8_words.len() <= word_index {
            self.utf8_words.try_push(0u64)?;
        }
        if utf8 {
            if let Some(word) = self.utf8_words.get_mut(word_index) {
                *word |= 1u64 << (bit_index % 64);
            }
        }
        Ok(())
    }

    fn clear_utf8_bit(&mut self, bit_index: usize) {
        if let Some(word) = self.utf8_words.get_mut(bit_index / 64) {
            *word &= !(1u64 << (bit_index % 64));
        }
    }

    pub fn append_bytes(
        &mut self,
        bytes: &[u8],
        governor: &mut ResourceGovernor,
    ) -> Result<StringId, ResourceBudgetError> {
        let id = checked_string_id(self.spans.len())?;
        let utf8 = std::str::from_utf8(bytes).is_ok();
        if bytes.len() > MAX_INLINE_SPAN_LEN {
            let blob_index_u32 = u32::try_from(self.large_blobs.len()).map_err(|_| {
                ResourceBudgetError::CapacityExhausted {
                    kind: "arena-large-blob-index",
                    actual: self.large_blobs.len() as u64,
                    max: u64::from(MAX_REAL_PAGE_INDEX) + 1,
                }
            })?;
            let span = pack_large_span(blob_index_u32)?;
            let len_u64 = u64::try_from(bytes.len()).map_err(|_| {
                ResourceBudgetError::CapacityArithmeticOverflow {
                    phase: "arena",
                    resource: "arena-large-blob-payload",
                }
            })?;
            let (mut allocation, reservation) = allocate_zeroed_vec(
                bytes.len(),
                "arena",
                "arena-large-blob-payload",
                governor,
            )?;
            allocation.copy_from_slice(bytes);
            let payload = LargeBlobAllocation {
                bytes: allocation,
                _reservation: reservation,
            };
            self.large_blobs.try_push(payload).map_err(|e| match e {
                ResourceBudgetError::AllocatorReserveFailed { requested_bytes, .. } => {
                    ResourceBudgetError::AllocatorReserveFailed {
                        phase: "arena",
                        resource: "arena-large-blob-descriptor",
                        requested_bytes,
                    }
                }
                other => other,
            })?;
            if let Err(e) = self.spans.try_push(span) {
                let _ = self.large_blobs.pop();
                return Err(e);
            }
            if let Err(e) = self.push_utf8_bit(utf8) {
                let _ = self.spans.pop();
                let _ = self.large_blobs.pop();
                return Err(e);
            }
            let _ = len_u64;
            return Ok(id);
        }

        if bytes.is_empty() {
            let span = pack_inline_span(EMPTY_PAGE_INDEX, 0, 0)?;
            self.spans.try_push(span)?;
            if let Err(e) = self.push_utf8_bit(utf8) {
                let _ = self.spans.pop();
                return Err(e);
            }
            return Ok(id);
        }

        let current_page_capacity = self.pages.as_slice().last().map(|p| p.bytes.len()).unwrap_or(0);
        let needs_new_page = current_page_capacity == 0
            || self.cur_len > current_page_capacity
            || bytes.len() > current_page_capacity - self.cur_len;
        let mut inserted_page = false;
        let previous_cur_len = self.cur_len;
        if needs_new_page {
            let page_index = self.pages.len();
            if page_index > MAX_REAL_PAGE_INDEX as usize {
                return Err(capacity_exhausted(
                    "arena-page-index",
                    page_index as u64 + 1,
                    u64::from(MAX_REAL_PAGE_INDEX) + 1,
                ));
            }
            let page_capacity = inline_page_capacity(bytes.len())?;
            let (allocation, reservation) = allocate_zeroed_vec(
                page_capacity,
                "arena",
                "arena-page-payload",
                governor,
            )?;
            let page = PageAllocation {
                bytes: allocation,
                _reservation: reservation,
            };
            self.pages.try_push(page)?;
            self.cur_len = 0;
            inserted_page = true;
        }
        let page_index = self.pages.len().saturating_sub(1);
        let page_u32 = u32::try_from(page_index).map_err(|_| ResourceBudgetError::CapacityExhausted {
            kind: "arena-page-index",
            actual: page_index as u64,
            max: u64::from(MAX_REAL_PAGE_INDEX) + 1,
        })?;
        let offset = self.cur_len;
        let span = pack_inline_span(page_u32, offset, bytes.len())?;
        if let Err(e) = self.spans.try_push(span) {
            if inserted_page {
                let _ = self.pages.pop();
                self.cur_len = previous_cur_len;
            }
            return Err(e);
        }
        if let Err(e) = self.push_utf8_bit(utf8) {
            self.clear_utf8_bit(self.spans.len().saturating_sub(1));
            let _ = self.spans.pop();
            if inserted_page {
                let _ = self.pages.pop();
                self.cur_len = previous_cur_len;
            }
            return Err(e);
        }
        if let Some(page) = self.pages.get_mut(page_index) {
            page.bytes[offset..offset + bytes.len()].copy_from_slice(bytes);
        }
        self.cur_len += bytes.len();
        Ok(id)
    }
}

pub struct CompactInternIndex {
    arena: PagedByteArena,
    slots: BudgetedVec<u32>,
    len: usize,
    seed: u64,
    #[cfg(test)]
    force_zero_hash: bool,
}

impl CompactInternIndex {
    pub fn new(governor: &mut ResourceGovernor) -> Result<Self, ResourceBudgetError> {
        Self::with_seed(governor, 0x50e7_5a1d_15e7_a11f)
    }

    pub fn with_seed(governor: &mut ResourceGovernor, seed: u64) -> Result<Self, ResourceBudgetError> {
        let mut slots = governor.budgeted_vec_with_capacity(
            16,
            CapacityClass::PersistentGraph,
            "interner",
            "interner-slots",
        )?;
        slots.try_resize(16, 0u32)?;
        Ok(Self {
            arena: PagedByteArena::new(governor)?,
            slots,
            len: 0,
            seed,
            #[cfg(test)]
            force_zero_hash: false,
        })
    }

    #[cfg(test)]
    pub(crate) fn new_forced_zero_hash(governor: &mut ResourceGovernor) -> Result<Self, ResourceBudgetError> {
        let mut out = Self::new(governor)?;
        out.force_zero_hash = true;
        Ok(out)
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn arena(&self) -> &PagedByteArena {
        &self.arena
    }

    pub fn into_arena(self) -> PagedByteArena {
        self.arena
    }

    fn hash_bytes(&self, bytes: &[u8]) -> u64 {
        #[cfg(test)]
        if self.force_zero_hash {
            return 0;
        }
        let digest = blake3::hash(bytes);
        let mut first = [0u8; 8];
        first.copy_from_slice(&digest.as_bytes()[..8]);
        u64::from_le_bytes(first) ^ self.seed
    }

    fn probe_slot(&self, bytes: &[u8], hash: u64) -> Result<Result<(usize, StringId), usize>, ResourceBudgetError> {
        let cap = self.slots.len();
        if cap == 0 {
            return Err(capacity_exhausted("interner-slots", 0, 0));
        }
        let mask = cap - 1;
        for step in 0..cap {
            let idx = ((hash as usize).wrapping_add(step)) & mask;
            let raw = self.slots.as_slice()[idx];
            if raw == 0 {
                return Ok(Err(idx));
            }
            let id = StringId(NonZeroU32::new(raw).ok_or(ResourceBudgetError::CapacityExhausted {
                kind: "interner-slot-zero-id",
                actual: u64::from(raw),
                max: u64::from(u32::MAX),
            })?);
            if self.arena.get_bytes(id) == Some(bytes) {
                return Ok(Ok((idx, id)));
            }
        }
        Err(capacity_exhausted("interner-open-addressing-table", cap as u64, cap as u64))
    }

    fn rehash(&mut self, new_capacity: usize, governor: &mut ResourceGovernor) -> Result<(), ResourceBudgetError> {
        if !new_capacity.is_power_of_two() || new_capacity <= self.slots.len() {
            return Err(capacity_exhausted(
                "interner-rehash-capacity",
                new_capacity as u64,
                (self.slots.len() * 2) as u64,
            ));
        }
        let mut replacement = governor.budgeted_vec_with_capacity(
            new_capacity,
            CapacityClass::PersistentGraph,
            "interner",
            "interner-rehash-slots",
        )?;
        replacement.try_resize(new_capacity, 0u32)?;
        let mask = new_capacity - 1;
        for raw in self.slots.as_slice() {
            if *raw == 0 {
                continue;
            }
            let id = StringId(NonZeroU32::new(*raw).ok_or(ResourceBudgetError::CapacityExhausted {
                kind: "interner-slot-zero-id",
                actual: u64::from(*raw),
                max: u64::from(u32::MAX),
            })?);
            let bytes = self.arena.get_bytes(id).ok_or(ResourceBudgetError::CapacityExhausted {
                kind: "interner-missing-span-during-rehash",
                actual: u64::from(*raw),
                max: self.arena.span_count() as u64,
            })?;
            let hash = self.hash_bytes(bytes);
            let mut inserted = false;
            for step in 0..new_capacity {
                let idx = ((hash as usize).wrapping_add(step)) & mask;
                if replacement.as_slice()[idx] == 0 {
                    replacement.as_mut_slice()[idx] = raw.to_owned();
                    inserted = true;
                    break;
                }
            }
            if !inserted {
                return Err(capacity_exhausted(
                    "interner-rehash-open-addressing-table",
                    new_capacity as u64,
                    new_capacity as u64,
                ));
            }
        }
        let old = std::mem::replace(&mut self.slots, replacement);
        drop(old);
        Ok(())
    }

    fn ensure_capacity_for_one_more(&mut self, governor: &mut ResourceGovernor) -> Result<(), ResourceBudgetError> {
        let cap = self.slots.len();
        let needed = self.len.checked_add(1).ok_or(ResourceBudgetError::CapacityExhausted {
            kind: "interner-length",
            actual: self.len as u64,
            max: u64::from(u32::MAX),
        })?;
        if needed * 10 < cap * 7 {
            return Ok(());
        }
        let new_cap = cap.checked_mul(2).ok_or(ResourceBudgetError::CapacityArithmeticOverflow {
            phase: "interner",
            resource: "interner-slots",
        })?;
        self.rehash(new_cap, governor)
    }

    pub fn intern_bytes(
        &mut self,
        bytes: &[u8],
        governor: &mut ResourceGovernor,
    ) -> Result<StringId, ResourceBudgetError> {
        let hash = self.hash_bytes(bytes);
        if let Ok((_slot, id)) = self.probe_slot(bytes, hash)? {
            return Ok(id);
        }
        self.ensure_capacity_for_one_more(governor)?;
        let hash = self.hash_bytes(bytes);
        let slot = match self.probe_slot(bytes, hash)? {
            Ok((_slot, id)) => return Ok(id),
            Err(slot) => slot,
        };
        let id = self.arena.append_bytes(bytes, governor)?;
        self.slots.as_mut_slice()[slot] = id.0.get();
        self.len += 1;
        Ok(id)
    }

    pub fn intern_str(
        &mut self,
        value: &str,
        governor: &mut ResourceGovernor,
    ) -> Result<StringId, ResourceBudgetError> {
        self.intern_bytes(value.as_bytes(), governor)
    }

    pub fn get_bytes(&self, id: StringId) -> Option<&[u8]> {
        self.arena.get_bytes(id)
    }

    pub fn get_str(&self, id: StringId) -> Option<&str> {
        self.arena.get_str(id)
    }
}

pub struct TextBlobArena {
    inner: PagedByteArena,
}

impl TextBlobArena {
    pub fn new(governor: &ResourceGovernor) -> Result<Self, ResourceBudgetError> {
        Ok(Self {
            inner: PagedByteArena::new(governor)?,
        })
    }

    pub fn append(
        &mut self,
        bytes: &[u8],
        governor: &mut ResourceGovernor,
    ) -> Result<StringId, ResourceBudgetError> {
        self.inner.append_bytes(bytes, governor)
    }

    pub fn get_bytes(&self, id: StringId) -> Option<&[u8]> {
        self.inner.get_bytes(id)
    }

    pub fn get_str(&self, id: StringId) -> Option<&str> {
        self.inner.get_str(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resource::ResourceBudgetConfig;

    fn governor(limit: u64) -> ResourceGovernor {
        ResourceGovernor::new(ResourceBudgetConfig {
            max_working_buffer_bytes: u64::MAX,
            max_managed_allocation_bytes: limit,
            ..ResourceBudgetConfig::default()
        })
    }

    #[test]
    fn interner_empty_utf8_duplicates_and_exact_lookup() {
        let mut gov = governor(u64::MAX);
        let mut interner = CompactInternIndex::new(&mut gov).unwrap();
        let empty1 = interner.intern_str("", &mut gov).unwrap();
        let empty2 = interner.intern_str("", &mut gov).unwrap();
        assert_eq!(empty1, empty2);
        let unicode = "héllo🙂 boundaries";
        let a = interner.intern_str(unicode, &mut gov).unwrap();
        let b = interner.intern_str(unicode, &mut gov).unwrap();
        assert_eq!(a, b);
        assert_eq!(interner.get_str(a), Some(unicode));
        assert_eq!(interner.len(), 2);
    }

    #[test]
    fn forced_zero_hash_preserves_every_colliding_entry() {
        let mut gov = governor(u64::MAX);
        let mut interner = CompactInternIndex::new_forced_zero_hash(&mut gov).unwrap();
        let mut ids = Vec::new();
        for i in 0..2_000 {
            let s = format!("collision-key-{i}");
            ids.push((s.clone(), interner.intern_str(&s, &mut gov).unwrap()));
        }
        let unique: std::collections::BTreeSet<_> = ids.iter().map(|(_, id)| *id).collect();
        assert_eq!(unique.len(), ids.len());
        for (s, id) in ids {
            assert_eq!(interner.get_str(id), Some(s.as_str()));
        }
    }

    #[test]
    fn inline_large_blob_and_packed_boundaries_are_checked() {
        assert!(pack_inline_span(MAX_REAL_PAGE_INDEX, MAX_PAGE_OFFSET, MAX_INLINE_SPAN_LEN).is_ok());
        assert!(pack_inline_span(EMPTY_PAGE_INDEX, 0, 0).is_ok());
        assert!(pack_inline_span(EMPTY_PAGE_INDEX, 1, 0).is_err());
        assert!(pack_inline_span(0, MAX_PAGE_OFFSET + 1, 0).is_err());
        assert!(pack_inline_span(0, 0, MAX_INLINE_SPAN_LEN + 1).is_err());
        assert!(checked_string_id(u32::MAX as usize).is_err());

        let mut gov = governor(u64::MAX);
        let mut arena = PagedByteArena::new(&gov).unwrap();
        let inline = vec![b'a'; MAX_INLINE_SPAN_LEN];
        let large = vec![b'b'; MAX_INLINE_SPAN_LEN + 1];
        let inline_id = arena.append_bytes(&inline, &mut gov).unwrap();
        let large_id = arena.append_bytes(&large, &mut gov).unwrap();
        assert_eq!(arena.get_bytes(inline_id), Some(inline.as_slice()));
        assert_eq!(arena.get_bytes(large_id), Some(large.as_slice()));
    }

    #[test]
    fn budget_rejection_preserves_existing_identity_and_allows_drop() {
        let mut unlimited = governor(u64::MAX);
        let mut interner = CompactInternIndex::new(&mut unlimited).unwrap();
        let first = interner.intern_str("first", &mut unlimited).unwrap();
        assert_eq!(interner.get_str(first), Some("first"));
        let baseline = unlimited.ledger_snapshot().managed_total_bytes;

        let mut tight = governor(baseline + 16);
        let interner2 = CompactInternIndex::new(&mut tight);
        if let Ok(mut existing) = interner2 {
            let _ = existing.intern_str("x", &mut tight);
        }

        assert_eq!(interner.get_str(first), Some("first"));
        drop(interner);
        assert_eq!(unlimited.ledger_snapshot().managed_total_bytes, 0);
    }
}
