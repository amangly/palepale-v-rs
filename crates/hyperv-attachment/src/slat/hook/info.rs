//! SLAT shadow-hook storage types and lock-protected global hook state.
//!
//! Reference sources:
//! - `reference-hyper-reV/hyperv-attachment/src/slat/hook/info.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/slat/hook/hide.cpp` (encapsulated state fields)
//! - `reference-hyper-reV/vendor/cstd/src/list.hpp` (`single_linked_list` LIFO / `remove_if` semantics)
//!
//! # Const Initialization & Lock Hierarchy (`docs/PORTING.md` §4, §5 #3, #5, #10)
//!
//! - [`HookList::new`], [`HookState::new`], and [`HOOKS`] are `const`-initialized in empty state,
//!   requiring zero `.CRT$XCU` static initializers and zero allocations before first use.
//! - [`HOOKS`] sits at **Lock Level 2** (`RwSpinLock<HookState>`). Node allocation and deallocation
//!   in [`HookList`] acquire `slab::BUCKETS[2]` (**Lock Level 4**) and, on slab page refill,
//!   `page::PAGE_MTX` (**Lock Level 5**). All [`HOOKS`] and [`HookList`] mutating operations are
//!   strictly **non-NMI-safe**.
//! - Never upgrade a [`HOOKS`] read guard to a write guard in place (doing so deadlocks); drop any
//!   read guard first or acquire `.write()` directly.
//! - This module owns storage primitives only; hook/hide/remove/merge/page-split behavior and
//!   `SHADOW_MTX` live in separate modules.

use crate::{
    arch::defs::PhysAddr,
    mem::alloc::slab,
    sync::{
        RwSpinLock, SlabVec,
        rw_spin_lock::{ReadGuard, WriteGuard},
    },
};
use core::{
    iter::FusedIterator,
    marker::PhantomData,
    mem::{align_of, offset_of, size_of},
    ops::{Deref, DerefMut},
    ptr::NonNull,
    sync::atomic::{AtomicUsize, Ordering},
};

/// Single SLAT shadow-hook or dual-backing record mapping a guest physical address to its
/// original, `HYPERV`, and `SHADOW` HPAs, ownership tracking for Ring -1 hidden-heap shadow
/// backing pages, dual-backing marker, and original `HYPERV` leaf permissions.
///
/// Mirrors `slat::hook::info` in `reference-hyper-reV/hyperv-attachment/src/slat/hook/info.hpp`,
/// extended with:
/// - `hyperv_hpa`: active `HYPERV` backing HPA (`original_hpa` for ordinary hooks, backing `A`
///   for dual-mapped entries),
/// - `shadow_owned`: `true` iff `shadow_hpa` is a Ring -1 hidden-heap page that must be
///   reclaimed through the epoch-acknowledged retired-page queue (`false` for guest-RAM dual
///   backings),
/// - `dual_mapped`: `true` iff installed via `HcType::DualMapSet` (fail-closed against ordinary
///   `HookRemove` / `HookSwap` / `HookSwapPair`),
/// - `orig_hyperv_perm`: compact encoded pre-mutation `HYPERV` leaf permissions (low 3 bits =
///   `PagePerm`, bit 3 = Intel MBEC `UME ^ X` delta) restored by `DualMapRemove`.
///
/// Raw addresses (including `0` and unaligned values) are stored verbatim as plain data.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::slat) struct HookInfo {
    pub(in crate::slat) gpa: PhysAddr,
    pub(in crate::slat) original_hpa: PhysAddr,
    pub(in crate::slat) shadow_hpa: PhysAddr,
    pub(in crate::slat) hyperv_hpa: PhysAddr,
    pub(in crate::slat) shadow_owned: bool,
    pub(in crate::slat) dual_mapped: bool,
    pub(in crate::slat) orig_hyperv_perm: u8,
}

/// Tracked cross-page split-instruction execute grant in `slat::cr3::SHADOW`.
///
/// Associates the 4 KiB-aligned neighbor `page_gpa` that received `PagePerm::EXECUTE` with the
/// 4 KiB-aligned `hook_gpa` whose cross-page instruction required it, enabling 2 MiB merge
/// blocking and execute revocation when `hook_gpa` is removed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::slat) struct SplitExecGrant {
    pub(in crate::slat) hook_gpa: PhysAddr,
    pub(in crate::slat) page_gpa: PhysAddr,
}

/// Fixed capacity of [`RetiredPtQueue`] inside [`HookState`].
///
/// Holds up to `64` unlinked 4 KiB Ring -1 heap pages (both SLAT page-table pages unlinked by
/// 2 MiB merges and Ring -1-owned shadow pages superseded by `HookSwap`/`HookSwapPair` or unlinked
/// by `HookRemove`; `1024` bytes inline, keeping `HookState` well below the 4 KiB Ring -1
/// stack-frame threshold).
pub(in crate::slat) const RETIRED_PT_QUEUE_CAP: usize = 64;

/// A 4 KiB Ring -1 heap page (either a SLAT page-table frame unlinked by a 2 MiB merge or a
/// Ring -1-owned shadow backing page superseded by `HookSwap`/`HookSwapPair` or removed by
/// `HookRemove`), queued until every initialized vCPU has acknowledged at least `retire_epoch`
/// before returning the page to `mem::alloc::page::free`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::slat) struct RetiredPt {
    pub(in crate::slat) pt_phys: PhysAddr,
    pub(in crate::slat) retire_epoch: u64,
}

/// Fixed-size, const-initialized FIFO queue of retired 4 KiB SLAT page-table frames awaiting
/// epoch-based deferred reclamation (zero heap allocations, zero `.CRT$XCU`).
pub(in crate::slat) struct RetiredPtQueue {
    entries: [RetiredPt; RETIRED_PT_QUEUE_CAP],
    len: usize,
}

impl Default for RetiredPtQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl RetiredPtQueue {
    /// Creates an empty [`RetiredPtQueue`] with zero allocations.
    #[must_use]
    pub(in crate::slat) const fn new() -> Self {
        Self {
            entries: [RetiredPt {
                pt_phys: 0,
                retire_epoch: 0,
            }; RETIRED_PT_QUEUE_CAP],
            len: 0,
        }
    }

    /// Returns the number of queued retired PT frames.
    #[must_use]
    pub(in crate::slat) const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no retired PT frames are queued.
    #[must_use]
    pub(in crate::slat) const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if the queue has reached [`RETIRED_PT_QUEUE_CAP`].
    #[must_use]
    pub(in crate::slat) const fn is_full(&self) -> bool {
        self.len == RETIRED_PT_QUEUE_CAP
    }

    /// Returns the fixed maximum number of entries supported by this queue.
    #[must_use]
    pub(in crate::slat) const fn capacity(&self) -> usize {
        RETIRED_PT_QUEUE_CAP
    }

    /// Returns `true` iff any queued retired entry matches `page_hpa` (page-aligned).
    #[must_use]
    pub(in crate::slat) fn contains_phys(&self, page_hpa: PhysAddr) -> bool {
        let target = page_hpa & !0xFFFu64;
        self.entries[..self.len]
            .iter()
            .any(|e| (e.pt_phys & !0xFFFu64) == target)
    }

    /// Appends `entry` to the fixed-size queue, deduplicating by `pt_phys` (keeping the maximum
    /// `retire_epoch` so the same physical page can never be freed twice).
    ///
    /// Returns `Err(entry)` without mutating existing entries if the queue is already full.
    pub(in crate::slat) fn push(&mut self, entry: RetiredPt) -> Result<(), RetiredPt> {
        for existing in &mut self.entries[..self.len] {
            if existing.pt_phys == entry.pt_phys {
                if entry.retire_epoch > existing.retire_epoch {
                    existing.retire_epoch = entry.retire_epoch;
                }
                return Ok(());
            }
        }
        if self.len == RETIRED_PT_QUEUE_CAP {
            return Err(entry);
        }
        self.entries[self.len] = entry;
        self.len += 1;
        Ok(())
    }

    /// Reclaims every queued PT entry whose `retire_epoch <= min_acked_epoch` (and
    /// `retire_epoch > 0`), invoking `free_pt(pt_phys)` in FIFO order strictly **after** removing
    /// the entry from the queue so unwinds can never cause a double-free.
    ///
    /// Returns the number of reclaimed entries.
    pub(in crate::slat) fn reclaim_eligible<F>(
        &mut self,
        min_acked_epoch: u64,
        mut free_pt: F,
    ) -> usize
    where
        F: FnMut(PhysAddr),
    {
        if min_acked_epoch == 0 || self.len == 0 {
            return 0;
        }
        let mut idx = 0usize;
        let mut reclaimed = 0usize;
        while idx < self.len {
            let entry = self.entries[idx];
            if entry.retire_epoch > 0 && entry.retire_epoch <= min_acked_epoch {
                self.entries.copy_within((idx + 1)..self.len, idx);
                self.len -= 1;
                reclaimed += 1;
                free_pt(entry.pt_phys);
            } else {
                idx += 1;
            }
        }
        reclaimed
    }
}

#[repr(C)]
struct Node {
    next: Option<NonNull<Node>>,
    value: HookInfo,
}

const _: () = {
    assert!(size_of::<HookInfo>() == 40);
    assert!(align_of::<HookInfo>() == 8);
    assert!(size_of::<SplitExecGrant>() == 16);
    assert!(align_of::<SplitExecGrant>() == 8);
    assert!(size_of::<RetiredPt>() == 16);
    assert!(align_of::<RetiredPt>() == 8);
    assert!(RETIRED_PT_QUEUE_CAP == 64);
    assert!(size_of::<HookState>() < 4096);
    assert!(size_of::<Node>() == 48);
    assert!(align_of::<Node>() == 8);
    assert!(offset_of!(Node, next) == 0);
    assert!(offset_of!(Node, value) == 8);
    assert!(size_of::<Node>() <= slab::SIZE_CLASSES[2]);
    assert!(slab::SIZE_CLASSES[2] % align_of::<Node>() == 0);

    let empty_list = HookList::new();
    let list_head_none = matches!(empty_list.head, None);
    let list_len = empty_list.len();
    let list_empty = empty_list.is_empty();
    core::mem::forget(empty_list);
    assert!(list_head_none);
    assert!(list_len == 0);
    assert!(list_empty);

    let empty_state = HookState::new();
    let state_list_len = empty_state.list.len();
    let state_list_empty = empty_state.list.is_empty();
    let state_zero = empty_state.zero_page_hpa;
    let state_heap_gpa = empty_state.heap_gpa;
    let state_heap_pages = empty_state.heap_pages;
    let state_hidden_len = empty_state.hidden_pages.len();
    let state_hidden_cap = empty_state.hidden_pages.capacity();
    let state_hidden_empty = empty_state.hidden_pages.is_empty();
    let state_split_len = empty_state.split_exec_grants.len();
    let state_split_cap = empty_state.split_exec_grants.capacity();
    let state_split_empty = empty_state.split_exec_grants.is_empty();
    let state_retired_len = empty_state.retired_pts.len();
    let state_retired_cap = empty_state.retired_pts.capacity();
    let state_retired_empty = empty_state.retired_pts.is_empty();
    let state_retired_full = empty_state.retired_pts.is_full();
    core::mem::forget(empty_state);
    assert!(state_list_len == 0);
    assert!(state_list_empty);
    assert!(state_zero == 0);
    assert!(state_heap_gpa == 0);
    assert!(state_heap_pages == 0);
    assert!(state_hidden_len == 0);
    assert!(state_hidden_cap == 0);
    assert!(state_hidden_empty);
    assert!(state_split_len == 0);
    assert!(state_split_cap == 0);
    assert!(state_split_empty);
    assert!(state_retired_len == 0);
    assert!(state_retired_cap == RETIRED_PT_QUEUE_CAP);
    assert!(state_retired_empty);
    assert!(!state_retired_full);
};

/// Const-empty, slab-owned singly-linked list specialized for [`HookInfo`] entries.
///
/// Replaces `cstd::single_linked_list<slat::hook::info>` with the exact operations needed by
/// `crate::slat`: LIFO [`push_front`](Self::push_front), immutable iteration ([`iter`](Self::iter)
/// / `&HookList` [`IntoIterator`]), full-list predicate removal ([`remove_if`](Self::remove_if)),
/// and iterative [`clear`](Self::clear) / [`Drop`].
pub(in crate::slat) struct HookList {
    head: Option<NonNull<Node>>,
    len: usize,
    _owns: PhantomData<Node>,
}

// SAFETY: `HookList` exclusively owns every slab-allocated `Node` reachable from `head`,
// `HookInfo` is `Send`, and `slab::free` is thread-safe.
unsafe impl Send for HookList {}

// SAFETY: Shared `&HookList` exposes only immutable access to `HookInfo` (`Sync`) with no
// interior mutability; every list mutation requires `&mut self`.
unsafe impl Sync for HookList {}

impl Default for HookList {
    fn default() -> Self {
        Self::new()
    }
}

impl HookList {
    /// Creates an empty list without allocating or touching allocator locks (zero `.CRT$XCU`).
    #[must_use]
    pub(in crate::slat) const fn new() -> Self {
        Self {
            head: None,
            len: 0,
            _owns: PhantomData,
        }
    }

    /// Returns the number of [`HookInfo`] entries currently stored in the list.
    #[must_use]
    pub(in crate::slat) const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the list contains no entries.
    #[must_use]
    pub(in crate::slat) const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Allocates a slab node and inserts `value` at the front of the list (LIFO order).
    ///
    /// Preserves `value` verbatim (including zero or unaligned GPAs and duplicate GPAs).
    /// On slab allocation failure, returns `Err(value)` and leaves the list completely unchanged.
    ///
    /// Acquires `slab::BUCKETS[2]` (Lock Level 4) and, on refill, `page::PAGE_MTX` (Lock Level 5);
    /// not NMI-safe.
    pub(in crate::slat) fn push_front(&mut self, value: HookInfo) -> Result<(), HookInfo> {
        let Some(raw) = slab::alloc(size_of::<Node>()) else {
            return Err(value);
        };
        let node_ptr = raw.cast::<Node>();
        debug_assert_eq!(node_ptr.as_ptr().addr() % align_of::<Node>(), 0);
        // SAFETY: `slab::alloc(size_of::<Node>())` returns an exclusively owned, non-null
        // 64-byte slot aligned to 64 bytes (`>= align_of::<Node>()`). Writing the full `Node`
        // initializes every byte (overwriting any dirty slab free-list header or prior slot bytes)
        // without reading uninitialized memory.
        unsafe {
            node_ptr.as_ptr().write(Node {
                next: self.head,
                value,
            });
        }
        self.head = Some(node_ptr);
        self.len += 1;
        Ok(())
    }

    /// Returns an immutable iterator over all entries in LIFO (front-to-back) order.
    #[must_use]
    pub(in crate::slat) fn iter(&self) -> HookListIter<'_> {
        HookListIter {
            current: self.head,
            remaining: self.len,
            _marker: PhantomData,
        }
    }

    /// Returns a mutable reference to the first [`HookInfo`] matching `pred` in LIFO
    /// (front-to-back) order, or `None` if no entry matches.
    #[must_use]
    pub(in crate::slat) fn find_mut<F>(&mut self, mut pred: F) -> Option<&mut HookInfo>
    where
        F: FnMut(&HookInfo) -> bool,
    {
        let mut current = self.head;
        while let Some(node_ptr) = current {
            // SAFETY: `node_ptr` is a live, initialized slab-owned `Node` in this list and
            // `&mut self` guarantees exclusive access for the borrow lifetime.
            let matched = {
                let info = unsafe { &(*node_ptr.as_ptr()).value };
                pred(info)
            };
            if matched {
                // SAFETY: `node_ptr` remains live and exclusively owned by `self`; returning
                // `&mut (*node_ptr.as_ptr()).value` ties its lifetime to `&mut self`.
                return Some(unsafe { &mut (*node_ptr.as_ptr()).value });
            }
            // SAFETY: `node_ptr` remains live and exclusively owned by `self`.
            current = unsafe { (*node_ptr.as_ptr()).next };
        }
        None
    }

    /// Removes and frees every entry for which `pred(&entry)` returns `true`, visiting all nodes
    /// in LIFO (front-to-back) order, and returns the count of removed entries.
    ///
    /// Each matched node is unlinked, decremented from `len`, and freed before advancing to the
    /// next node. If `pred` panics, every previously matched node has already been unlinked and
    /// freed once, while the panicking node and all subsequent nodes remain intact and linked so
    /// the list stays valid for reuse or unwind drop.
    ///
    /// Acquires `slab::BUCKETS[2]` (Lock Level 4) for each removed node; not NMI-safe.
    pub(in crate::slat) fn remove_if<F>(&mut self, mut pred: F) -> usize
    where
        F: FnMut(&HookInfo) -> bool,
    {
        let mut removed = 0usize;
        let mut prev: Option<NonNull<Node>> = None;
        let mut current = self.head;

        while let Some(node_ptr) = current {
            // SAFETY: `node_ptr` is a live, initialized slab-owned `Node` in this list, `&mut self`
            // excludes concurrent accesses, and `info` ends strictly before any unlink or free.
            let should_remove = {
                let info = unsafe { &(*node_ptr.as_ptr()).value };
                pred(info)
            };
            // SAFETY: `node_ptr` remains live and exclusively owned by `self`.
            let next = unsafe { (*node_ptr.as_ptr()).next };

            if should_remove {
                match prev {
                    Some(prev_ptr) => {
                        // SAFETY: `prev_ptr` is a live, distinct node preceding `node_ptr` in this
                        // list, exclusively owned by `self`, with no active references into it.
                        unsafe {
                            (*prev_ptr.as_ptr()).next = next;
                        }
                    }
                    None => {
                        self.head = next;
                    }
                }
                self.len -= 1;
                removed += 1;
                // SAFETY: `node_ptr` came from `slab::alloc(size_of::<Node>())`, has been unlinked
                // from `self`, and has no remaining references.
                unsafe {
                    slab::free(node_ptr.as_ptr().cast::<u8>());
                }
            } else {
                prev = Some(node_ptr);
            }

            current = next;
        }

        removed
    }

    /// Iteratively removes and frees every node in the list (`O(1)` stack space).
    ///
    /// A no-op on an empty list (acquires no locks). For non-empty lists, acquires
    /// `slab::BUCKETS[2]` (Lock Level 4) per node; not NMI-safe.
    pub(in crate::slat) fn clear(&mut self) {
        let mut current = self.head.take();
        self.len = 0;

        while let Some(node_ptr) = current {
            // SAFETY: `node_ptr` is a live, exclusively owned `Node` detached from `self` above;
            // `next` is read strictly before returning its slab slot to `slab::free`.
            unsafe {
                current = (*node_ptr.as_ptr()).next;
                slab::free(node_ptr.as_ptr().cast::<u8>());
            }
        }
    }
}

impl Drop for HookList {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Immutable LIFO iterator over a [`HookList`].
#[derive(Clone, Debug)]
pub(in crate::slat) struct HookListIter<'a> {
    current: Option<NonNull<Node>>,
    remaining: usize,
    _marker: PhantomData<&'a HookInfo>,
}

// SAFETY: `HookListIter<'a>` holds only a shared borrow of an immutable `HookList` for `'a`, and
// `HookInfo` is `Sync`.
unsafe impl Send for HookListIter<'_> {}

// SAFETY: Shared `&HookListIter<'a>` exposes no interior mutability and only references immutable
// `HookInfo` (`Sync`) entries.
unsafe impl Sync for HookListIter<'_> {}

impl<'a> Iterator for HookListIter<'a> {
    type Item = &'a HookInfo;

    fn next(&mut self) -> Option<Self::Item> {
        let node_ptr = self.current?;
        // SAFETY: `HookListIter<'a>` borrows the owning `HookList` immutably for `'a`, so every
        // node reachable from `current` remains live, initialized, and unmutated for `'a`.
        let node: &'a Node = unsafe { &*node_ptr.as_ptr() };
        self.current = node.next;
        self.remaining -= 1;
        Some(&node.value)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl ExactSizeIterator for HookListIter<'_> {
    fn len(&self) -> usize {
        self.remaining
    }
}

impl FusedIterator for HookListIter<'_> {}

impl<'a> IntoIterator for &'a HookList {
    type Item = &'a HookInfo;
    type IntoIter = HookListIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Global SLAT hook, hidden-page, and split-execute-grant metadata protected by [`HOOKS`].
///
/// Consolidates `slat::hook::list` (`info.hpp`), `zero_page_hpa` / `heap_gpa` / `heap_pages`
/// (`hide.cpp`), `hidden_pages` (`PORTING.md` §5 #10), and `split_exec_grants` under one
/// `RwSpinLock` (Lock Level 2).
pub(in crate::slat) struct HookState {
    pub(in crate::slat) list: HookList,
    pub(in crate::slat) zero_page_hpa: PhysAddr,
    pub(in crate::slat) heap_gpa: PhysAddr,
    pub(in crate::slat) heap_pages: usize,
    pub(in crate::slat) hidden_pages: SlabVec<u64>,
    pub(in crate::slat) split_exec_grants: SlabVec<SplitExecGrant>,
    pub(in crate::slat) retired_pts: RetiredPtQueue,
}

impl Default for HookState {
    fn default() -> Self {
        Self::new()
    }
}

impl HookState {
    /// Creates an empty, zero-initialized [`HookState`] with no allocations (zero `.CRT$XCU`).
    #[must_use]
    pub(in crate::slat) const fn new() -> Self {
        Self {
            list: HookList::new(),
            zero_page_hpa: 0,
            heap_gpa: 0,
            heap_pages: 0,
            hidden_pages: SlabVec::new(),
            split_exec_grants: SlabVec::new(),
            retired_pts: RetiredPtQueue::new(),
        }
    }
}

/// Exclusive write guard for [`HooksLock`] that synchronizes the lock-free `active_hooks` and
/// `retired_pts` counters with [`HookState`] before releasing the underlying [`RwSpinLock`].
#[must_use = "dropping the guard releases exclusive ownership"]
pub(in crate::slat) struct HooksWriteGuard<'a> {
    guard: WriteGuard<'a, HookState>,
    active_hooks: &'a AtomicUsize,
    retired_pts: &'a AtomicUsize,
}

impl HooksWriteGuard<'_> {
    /// Publishes `self.list.len()` to the lock-free `active_hooks` counter with `Ordering::Release`
    /// while the write lock remains held (used by `hook::add` strictly before mutating `HYPERV`
    /// PTEs so peer vCPUs never fast-path miss a newly installed hook).
    #[inline]
    pub(in crate::slat) fn publish_active_hook_count(&self) {
        self.active_hooks
            .store(self.guard.list.len(), Ordering::Release);
    }
}

impl Deref for HooksWriteGuard<'_> {
    type Target = HookState;

    #[inline]
    fn deref(&self) -> &HookState {
        &self.guard
    }
}

impl DerefMut for HooksWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut HookState {
        &mut self.guard
    }
}

impl Drop for HooksWriteGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        // Store current counts strictly before `self.guard` drops and releases the
        // `RwSpinLock`, guaranteeing serialized writer updates and Release/Acquire visibility.
        self.active_hooks
            .store(self.guard.list.len(), Ordering::Release);
        self.retired_pts
            .store(self.guard.retired_pts.len(), Ordering::Release);
    }
}

/// Lock-protected SLAT hook state (**Lock Level 2**) paired with synchronized lock-free
/// active-hook and retired-PT count fast paths (`active_hook_count`, `retired_pt_count`).
pub(in crate::slat) struct HooksLock {
    inner: RwSpinLock<HookState>,
    active_hooks: AtomicUsize,
    retired_pts: AtomicUsize,
}

impl HooksLock {
    /// Creates a `const`-initialized empty [`HooksLock`] (zero `.CRT$XCU`).
    #[must_use]
    pub(in crate::slat) const fn new() -> Self {
        Self {
            inner: RwSpinLock::new(HookState::new()),
            active_hooks: AtomicUsize::new(0),
            retired_pts: AtomicUsize::new(0),
        }
    }

    /// Lock-free `Ordering::Acquire` snapshot of the active hook count (`HookState.list.len()`).
    #[must_use]
    #[inline]
    pub(in crate::slat) fn active_hook_count(&self) -> usize {
        self.active_hooks.load(Ordering::Acquire)
    }

    /// Lock-free `Ordering::Acquire` snapshot of queued retired PT frames
    /// (`HookState.retired_pts.len()`).
    #[must_use]
    #[inline]
    pub(in crate::slat) fn retired_pt_count(&self) -> usize {
        self.retired_pts.load(Ordering::Acquire)
    }

    #[inline]
    pub(in crate::slat) fn read(&self) -> ReadGuard<'_, HookState> {
        self.inner.read()
    }

    #[cfg(test)]
    #[inline]
    pub(in crate::slat) fn try_read(&self) -> Option<ReadGuard<'_, HookState>> {
        self.inner.try_read()
    }

    #[cfg(test)]
    #[inline]
    pub(in crate::slat) fn is_read_locked(&self) -> bool {
        self.inner.is_read_locked()
    }

    #[cfg(test)]
    #[inline]
    pub(in crate::slat) fn is_write_locked(&self) -> bool {
        self.inner.is_write_locked()
    }

    #[inline]
    pub(in crate::slat) fn write(&self) -> HooksWriteGuard<'_> {
        HooksWriteGuard {
            guard: self.inner.write(),
            active_hooks: &self.active_hooks,
            retired_pts: &self.retired_pts,
        }
    }

    #[inline]
    pub(in crate::slat) fn try_write(&self) -> Option<HooksWriteGuard<'_>> {
        self.inner.try_write().map(|guard| HooksWriteGuard {
            guard,
            active_hooks: &self.active_hooks,
            retired_pts: &self.retired_pts,
        })
    }
}

/// Global lock-protected SLAT hook and hidden-page state (**Lock Level 2**, non-NMI-safe).
///
/// Lock order: `SHADOW_MTX` (1) -> `HOOKS` (2) -> `slab::BUCKETS[i]` (4) -> `page::PAGE_MTX` (5).
/// Never upgrade a read guard to a write guard in place.
pub(in crate::slat) static HOOKS: HooksLock = HooksLock::new();

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        arch::defs::PAGE_SIZE,
        mem::alloc::page::{
            self,
            test_support::{with_heap, with_reserved},
        },
    };
    use core::{
        mem::ManuallyDrop,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use shared::heap::HVA_HEAP_PAGE_COUNT;
    use std::{
        panic::{AssertUnwindSafe, catch_unwind},
        vec::Vec,
    };

    const NODE_SLOT_SIZE: usize = slab::SIZE_CLASSES[2];
    const SLOTS_PER_NODE_PAGE: usize = PAGE_SIZE / NODE_SLOT_SIZE;
    #[cfg(miri)]
    const MAX_WAIT_YIELDS: usize = 20_000;
    #[cfg(not(miri))]
    const MAX_WAIT_YIELDS: usize = 10_000_000;
    const POST_FINISH_GRACE_YIELDS: usize = 1024;

    fn make_entry(id: u64) -> HookInfo {
        HookInfo {
            gpa: (id + 1) * 0x1000,
            original_hpa: 0x10_0000 + id * 0x1000,
            shadow_hpa: 0x20_0000 + id * 0x1000,
            hyperv_hpa: 0x10_0000 + id * 0x1000,
            shadow_owned: true,
            dual_mapped: false,
            orig_hyperv_perm: 7,
        }
    }

    fn node_addrs(list: &HookList) -> Vec<usize> {
        let expected_len = list.len();
        let mut addrs = Vec::with_capacity(expected_len);
        let mut current = list.head;
        for step in 0..expected_len {
            let node_ptr = current.unwrap_or_else(|| {
                panic!("HookList terminated early at step {step} (expected len {expected_len})")
            });
            addrs.push(node_ptr.as_ptr().addr());
            // SAFETY: `list` is immutably borrowed and every node reachable from `head` is live.
            current = unsafe { (*node_ptr.as_ptr()).next };
        }
        assert!(
            current.is_none(),
            "HookList did not terminate with None after {expected_len} nodes (cycle or length mismatch)"
        );
        addrs
    }

    fn assert_all_node_slots_accounted(expected_total: usize, required_subset: &[usize]) {
        let mut slots = Vec::with_capacity(expected_total);
        let mut addrs = Vec::with_capacity(expected_total);
        for _ in 0..expected_total {
            let ptr = slab::alloc(size_of::<Node>()).expect("expected free 64-byte slab slot");
            assert_eq!(ptr.as_ptr().addr() % NODE_SLOT_SIZE, 0);
            addrs.push(ptr.as_ptr().addr());
            slots.push(ptr);
        }
        assert!(
            slab::alloc(size_of::<Node>()).is_none(),
            "unexpected extra 32-byte slab slot beyond exact capacity"
        );
        addrs.sort_unstable();
        addrs.dedup();
        assert_eq!(
            addrs.len(),
            expected_total,
            "duplicate slab slot detected (possible double-free)"
        );
        for &required in required_subset {
            assert!(
                addrs.binary_search(&required).is_ok(),
                "missing expected reclaimed slot address {required:#x}"
            );
        }
        for slot in slots {
            // SAFETY: all `slots` are distinct, exclusively owned 32-byte slab allocations.
            unsafe {
                slab::free(slot.as_ptr());
            }
        }
    }

    fn assert_hooks_clean() {
        let state = HOOKS.read();
        assert!(state.list.head.is_none());
        assert!(state.list.is_empty());
        assert_eq!(state.list.len(), 0);
        assert!(node_addrs(&state.list).is_empty());
        assert_eq!(state.zero_page_hpa, 0);
        assert_eq!(state.heap_gpa, 0);
        assert_eq!(state.heap_pages, 0);
        assert!(state.hidden_pages.is_empty());
        assert_eq!(state.hidden_pages.capacity(), 0);
        assert!(state.split_exec_grants.is_empty());
        assert_eq!(state.split_exec_grants.capacity(), 0);
        assert!(state.retired_pts.is_empty());
        assert_eq!(state.retired_pts.len(), 0);
        drop(state);
        assert_eq!(HOOKS.active_hook_count(), 0);
        assert_eq!(HOOKS.retired_pt_count(), 0);
    }

    struct HooksResetGuard;
    impl Drop for HooksResetGuard {
        fn drop(&mut self) {
            let mut state = HOOKS.write();
            // Swap empty state into `HOOKS` before dropping the old backing under the lock so
            // all slab frees finish before releasing `HOOKS` (Level 2 -> Level 4 -> Level 5) and
            // `HOOKS` never retains stale pointers across unwind.
            let old = core::mem::replace(&mut *state, HookState::new());
            drop(old);
        }
    }

    struct AbortFlagOnDrop<'a> {
        aborted: &'a AtomicBool,
        armed: bool,
    }

    impl<'a> AbortFlagOnDrop<'a> {
        fn new(aborted: &'a AtomicBool) -> Self {
            Self {
                aborted,
                armed: true,
            }
        }

        fn disarm(&mut self) {
            self.armed = false;
        }
    }

    impl Drop for AbortFlagOnDrop<'_> {
        fn drop(&mut self) {
            if self.armed {
                // Relaxed-only abort signaling wakes peers on unwind without introducing any
                // Release/Acquire happens-before edge for `HOOKS` payloads.
                self.aborted.store(true, Ordering::Relaxed);
            }
        }
    }

    fn wait_until_bounded(aborted: &AtomicBool, mut cond: impl FnMut() -> bool, timeout_msg: &str) {
        let mut yields = 0usize;
        while !cond() {
            assert!(
                !aborted.load(Ordering::Relaxed),
                "peer aborted while waiting: {timeout_msg}"
            );
            yields += 1;
            assert!(yields < MAX_WAIT_YIELDS, "timed out waiting: {timeout_msg}");
            std::thread::yield_now();
        }
    }

    fn gen_zero_page_hpa(generation: u64) -> PhysAddr {
        0x0020_0000 + generation * 0x1000
    }

    fn gen_heap_gpa(generation: u64) -> PhysAddr {
        0x0100_0000 + generation * 0x1000
    }

    fn gen_heap_pages(generation: u64) -> usize {
        HVA_HEAP_PAGE_COUNT - (generation as usize)
    }

    fn gen_hidden_pages(generation: u64) -> [u64; 2] {
        [
            0x0030_0000 + generation * 0x1000,
            0x0040_0000 + generation * 0x1000,
        ]
    }

    fn gen_transient_entry(generation: u64) -> HookInfo {
        let orig = 0x0060_0000 + generation * 0x1000;
        HookInfo {
            gpa: 0x0008_0000 + generation * 0x1000,
            original_hpa: orig,
            shadow_hpa: orig ^ 0x1000_0000,
            hyperv_hpa: orig,
            shadow_owned: (generation & 1) != 0,
            dual_mapped: false,
            orig_hyperv_perm: 7,
        }
    }

    fn validate_hook_state(state: &HookState, base_entry: HookInfo) -> u64 {
        if state.zero_page_hpa == 0 {
            assert_eq!(state.heap_gpa, 0);
            assert_eq!(state.heap_pages, 0);
            assert!(state.hidden_pages.is_empty());
            assert!(state.list.head.is_none());
            assert!(state.list.is_empty());
            assert_eq!(state.list.len(), 0);
            assert!(node_addrs(&state.list).is_empty());
            return 0;
        }

        assert!(
            state.zero_page_hpa >= 0x0020_1000,
            "unexpected torn or invalid zero_page_hpa: {:#x}",
            state.zero_page_hpa
        );
        let delta = state.zero_page_hpa - 0x0020_0000;
        assert_eq!(delta % 0x1000, 0, "unaligned generation delta");
        let generation = delta / 0x1000;
        assert!(generation >= 1);

        assert_eq!(state.heap_gpa, gen_heap_gpa(generation));
        assert_eq!(state.heap_pages, gen_heap_pages(generation));
        assert_eq!(state.hidden_pages.as_slice(), &gen_hidden_pages(generation));

        let addrs = node_addrs(&state.list);
        assert_eq!(addrs.len(), state.list.len());

        let mut collected = Vec::with_capacity(state.list.len());
        for entry in &state.list {
            assert_eq!(entry.shadow_hpa, entry.original_hpa ^ 0x1000_0000);
            collected.push(*entry);
        }
        assert_eq!(collected.len(), state.list.len());

        match collected.as_slice() {
            [only] => assert_eq!(*only, base_entry),
            [head, tail] => {
                assert_eq!(*head, gen_transient_entry(generation));
                assert_eq!(*tail, base_entry);
            }
            other => panic!(
                "unexpected HookList snapshot len {} for generation {generation}: {other:?}",
                other.len()
            ),
        }

        generation
    }

    #[test]
    fn const_empty_layout_and_default_state() {
        assert_eq!(size_of::<HookInfo>(), 40);
        assert_eq!(align_of::<HookInfo>(), 8);
        assert_eq!(size_of::<Node>(), 48);
        assert_eq!(align_of::<Node>(), 8);
        assert_eq!(offset_of!(Node, next), 0);
        assert_eq!(offset_of!(Node, value), 8);
        assert_eq!(slab::bucket_for(size_of::<Node>()), Some(2));
        assert_eq!(SLOTS_PER_NODE_PAGE, 64);
        assert_eq!(
            HookInfo::default(),
            HookInfo {
                gpa: 0,
                original_hpa: 0,
                shadow_hpa: 0,
                hyperv_hpa: 0,
                shadow_owned: false,
                dual_mapped: false,
                orig_hyperv_perm: 0,
            }
        );

        let run = || {
            assert_eq!(page::free_count(), HVA_HEAP_PAGE_COUNT);

            for mut list in [HookList::new(), HookList::default()] {
                assert!(list.head.is_none());
                assert!(list.is_empty());
                assert_eq!(list.len(), 0);
                assert!(node_addrs(&list).is_empty());
                let mut it = list.iter();
                assert_eq!(it.len(), 0);
                assert_eq!(it.size_hint(), (0, Some(0)));
                assert_eq!(it.next(), None);
                assert_eq!(it.next(), None);
                assert_eq!(it.len(), 0);
                for _ in &list {
                    panic!("empty HookList must yield no entries");
                }
                let mut calls = 0usize;
                assert_eq!(
                    list.remove_if(|_| {
                        calls += 1;
                        true
                    }),
                    0
                );
                assert_eq!(calls, 0);
                list.clear();
                list.clear();
                assert!(list.head.is_none());
                assert!(list.is_empty());
                drop(list);
            }

            for state in [HookState::new(), HookState::default()] {
                assert!(state.list.head.is_none());
                assert!(state.list.is_empty());
                assert_eq!(state.list.len(), 0);
                assert!(node_addrs(&state.list).is_empty());
                assert_eq!(state.zero_page_hpa, 0);
                assert_eq!(state.heap_gpa, 0);
                assert_eq!(state.heap_pages, 0);
                assert!(state.hidden_pages.is_empty());
                assert_eq!(state.hidden_pages.capacity(), 0);
                assert!(state.split_exec_grants.is_empty());
                assert_eq!(state.split_exec_grants.capacity(), 0);
                assert!(state.retired_pts.is_empty());
                assert_eq!(state.retired_pts.capacity(), RETIRED_PT_QUEUE_CAP);
                drop(state);
            }

            assert_eq!(page::free_count(), HVA_HEAP_PAGE_COUNT);
        };
        // SAFETY: Serialized single-threaded test; all `HookList`/`HookState` values stay inside
        // `run` and drop before arena teardown, with no worker threads or escaped pointers.
        unsafe {
            with_heap(run);
        }

        // Verify `node_addrs` fails boundedly on malformed chains (cycle, non-null empty head,
        // and early null termination) without spinning unboundedly.
        let mut cyclic_node = Node {
            next: None,
            value: make_entry(0),
        };
        let cyclic_raw = &raw mut cyclic_node;
        let cyclic_ptr = NonNull::new(cyclic_raw).unwrap();
        // SAFETY: `cyclic_raw` points exclusively to live stack-local `cyclic_node` before any
        // shared borrow is created, and `ManuallyDrop` ensures `HookList::drop` never frees it.
        unsafe {
            (*cyclic_raw).next = Some(cyclic_ptr);
        }
        let cyclic_list = ManuallyDrop::new(HookList {
            head: Some(cyclic_ptr),
            len: 1,
            _owns: PhantomData,
        });
        assert!(
            catch_unwind(AssertUnwindSafe(|| {
                let _ = node_addrs(&cyclic_list);
            }))
            .is_err()
        );
        let non_null_empty = ManuallyDrop::new(HookList {
            head: Some(cyclic_ptr),
            len: 0,
            _owns: PhantomData,
        });
        assert!(
            catch_unwind(AssertUnwindSafe(|| {
                let _ = node_addrs(&non_null_empty);
            }))
            .is_err()
        );
        let early_null = ManuallyDrop::new(HookList {
            head: None,
            len: 1,
            _owns: PhantomData,
        });
        assert!(
            catch_unwind(AssertUnwindSafe(|| {
                let _ = node_addrs(&early_null);
            }))
            .is_err()
        );
    }

    #[test]
    fn lifo_order_zero_unaligned_and_distinct_duplicates() {
        let run = || {
            let e0 = HookInfo {
                gpa: 0,
                original_hpa: 0,
                shadow_hpa: 0,
                shadow_owned: false,
                ..HookInfo::default()
            };
            let e1 = HookInfo {
                gpa: 0x0000_1234_5678_9ab7,
                original_hpa: 0x0000_2000_0000_0003,
                shadow_hpa: 0x0000_3000_0000_0fff,
                hyperv_hpa: 0x0000_4000_0000_0005,
                shadow_owned: true,
                dual_mapped: true,
                orig_hyperv_perm: 5,
            };
            let e2 = HookInfo {
                gpa: u64::MAX,
                original_hpa: 0xFFFF_FFFF_FFFF_F000,
                shadow_hpa: 0x8000_0000_0000_0001,
                shadow_owned: true,
                ..HookInfo::default()
            };
            let e3 = HookInfo {
                gpa: 0x4000,
                original_hpa: 0x0010_0000,
                shadow_hpa: 0x0020_0000,
                shadow_owned: false,
                ..HookInfo::default()
            };
            let e4 = HookInfo {
                gpa: 0x5000,
                original_hpa: 0x0011_0000,
                shadow_hpa: 0x0021_0000,
                shadow_owned: true,
                ..HookInfo::default()
            };
            let e5 = HookInfo {
                gpa: 0x4000,
                original_hpa: 0x0030_0000,
                shadow_hpa: 0x0040_0000,
                shadow_owned: true,
                ..HookInfo::default()
            };
            let e6 = HookInfo {
                gpa: 0x4000,
                original_hpa: 0x0010_0000,
                shadow_hpa: 0x0020_0000,
                shadow_owned: false,
                ..HookInfo::default()
            };

            let mut list = HookList::new();
            for (i, entry) in [e0, e1, e2, e3, e4, e5, e6].into_iter().enumerate() {
                assert_eq!(list.push_front(entry), Ok(()));
                assert_eq!(list.len(), i + 1);
                assert!(!list.is_empty());
            }

            let expected_lifo = [e6, e5, e4, e3, e2, e1, e0];

            // Verify ExactSizeIterator, Clone independence, FusedIterator, and borrowed lifetime.
            let mut it = list.iter();
            assert_eq!(it.len(), 7);
            assert_eq!(it.size_hint(), (7, Some(7)));
            assert_eq!(it.next(), Some(&e6));
            assert_eq!(it.next(), Some(&e5));
            assert_eq!(it.len(), 5);

            let mut cloned = it.clone();
            assert_eq!(cloned.len(), 5);
            assert_eq!(
                cloned.by_ref().copied().collect::<Vec<_>>(),
                [e4, e3, e2, e1, e0]
            );
            assert_eq!(cloned.len(), 0);
            assert_eq!(cloned.next(), None);
            assert_eq!(cloned.next(), None);

            assert_eq!(
                it.by_ref().copied().collect::<Vec<_>>(),
                [e4, e3, e2, e1, e0]
            );
            assert_eq!(it.len(), 0);
            assert_eq!(it.size_hint(), (0, Some(0)));
            assert_eq!(it.next(), None);
            assert_eq!(it.next(), None);

            // Reference yielded by iterator remains valid after iterator is dropped.
            let head_ref: &HookInfo = {
                let mut short_iter = list.iter();
                short_iter.next().unwrap()
            };
            assert_eq!(*head_ref, e6);

            // IntoIterator for &HookList matches exact LIFO order.
            let mut via_for = Vec::new();
            for entry in &list {
                via_for.push(*entry);
            }
            assert_eq!(via_for, expected_lifo);

            // remove_if visits every node in LIFO order and removes all duplicate-GPA entries.
            let mut visited = Vec::new();
            let removed = list.remove_if(|entry| {
                visited.push(*entry);
                entry.gpa == 0x4000
            });
            assert_eq!(visited, expected_lifo);
            assert_eq!(removed, 3);
            assert_eq!(list.len(), 4);
            assert_eq!(list.iter().copied().collect::<Vec<_>>(), [e4, e2, e1, e0]);

            // Zero GPA and unaligned GPA are preserved verbatim (not sentinel-filtered or masked).
            assert_eq!(list.remove_if(|entry| entry.gpa == 0), 1);
            assert_eq!(
                list.remove_if(|entry| entry.gpa == 0x0000_1234_5678_9000),
                0
            );
            assert_eq!(
                list.remove_if(|entry| entry.gpa == 0x0000_1234_5678_9ab7),
                1
            );
            assert_eq!(list.len(), 2);
            assert_eq!(list.iter().copied().collect::<Vec<_>>(), [e4, e2]);
        };
        // SAFETY: Serialized single-threaded test; `list` drops before arena teardown and no
        // worker threads or arena pointers escape.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn remove_if_first_middle_last_none_and_all() {
        let run = || {
            let mut list = HookList::new();
            for id in 0..6u64 {
                assert_eq!(list.push_front(make_entry(id)), Ok(()));
            }

            // None match: visits all 6 in LIFO order and leaves list untouched.
            let mut visited = Vec::new();
            assert_eq!(
                list.remove_if(|entry| {
                    visited.push(*entry);
                    entry.gpa == 0xDEAD_0000
                }),
                0
            );
            assert_eq!(
                visited,
                [
                    make_entry(5),
                    make_entry(4),
                    make_entry(3),
                    make_entry(2),
                    make_entry(1),
                    make_entry(0),
                ]
            );
            assert_eq!(list.len(), 6);

            // Remove first (head).
            assert_eq!(list.remove_if(|e| e.gpa == make_entry(5).gpa), 1);
            assert_eq!(
                list.iter().copied().collect::<Vec<_>>(),
                [
                    make_entry(4),
                    make_entry(3),
                    make_entry(2),
                    make_entry(1),
                    make_entry(0),
                ]
            );

            // Remove last (tail).
            assert_eq!(list.remove_if(|e| e.gpa == make_entry(0).gpa), 1);
            assert_eq!(
                list.iter().copied().collect::<Vec<_>>(),
                [make_entry(4), make_entry(3), make_entry(2), make_entry(1)]
            );

            // Remove single middle element.
            assert_eq!(list.remove_if(|e| e.gpa == make_entry(2).gpa), 1);
            assert_eq!(
                list.iter().copied().collect::<Vec<_>>(),
                [make_entry(4), make_entry(3), make_entry(1)]
            );

            // Remove consecutive elements starting at head.
            assert_eq!(list.push_front(make_entry(6)), Ok(()));
            assert_eq!(
                list.remove_if(|e| e.gpa == make_entry(6).gpa || e.gpa == make_entry(4).gpa),
                2
            );
            assert_eq!(
                list.iter().copied().collect::<Vec<_>>(),
                [make_entry(3), make_entry(1)]
            );

            // Remove consecutive middle elements.
            assert_eq!(list.push_front(make_entry(7)), Ok(()));
            assert_eq!(list.push_front(make_entry(8)), Ok(()));
            assert_eq!(
                list.remove_if(|e| e.gpa == make_entry(7).gpa || e.gpa == make_entry(3).gpa),
                2
            );
            assert_eq!(
                list.iter().copied().collect::<Vec<_>>(),
                [make_entry(8), make_entry(1)]
            );

            // Reduce to single element and remove sole element.
            assert_eq!(list.remove_if(|e| e.gpa == make_entry(1).gpa), 1);
            assert_eq!(list.iter().copied().collect::<Vec<_>>(), [make_entry(8)]);
            assert_eq!(list.remove_if(|e| e.gpa == make_entry(8).gpa), 1);
            assert!(list.head.is_none());
            assert!(list.is_empty());
            assert_eq!(list.len(), 0);
            assert!(node_addrs(&list).is_empty());
            assert_eq!(list.iter().next(), None);

            // Remove on now-empty list invokes callback zero times.
            let mut empty_calls = 0usize;
            assert_eq!(
                list.remove_if(|_| {
                    empty_calls += 1;
                    true
                }),
                0
            );
            assert_eq!(empty_calls, 0);

            // Remove consecutive tail elements while preserving a surviving multi-node prefix.
            for id in 30..34u64 {
                assert_eq!(list.push_front(make_entry(id)), Ok(()));
            }
            let mut tail_visited = Vec::new();
            assert_eq!(
                list.remove_if(|e| {
                    tail_visited.push(*e);
                    e.gpa == make_entry(31).gpa || e.gpa == make_entry(30).gpa
                }),
                2
            );
            assert_eq!(
                tail_visited,
                [
                    make_entry(33),
                    make_entry(32),
                    make_entry(31),
                    make_entry(30),
                ]
            );
            assert_eq!(list.len(), 2);
            assert_eq!(
                list.iter().copied().collect::<Vec<_>>(),
                [make_entry(33), make_entry(32)]
            );
            assert_eq!(node_addrs(&list).len(), 2);
            assert_eq!(list.remove_if(|_| true), 2);
            assert!(list.head.is_none());
            assert!(list.is_empty());
            assert_eq!(list.len(), 0);
            assert!(node_addrs(&list).is_empty());

            // Remove all entries in one pass.
            for id in 10..14u64 {
                assert_eq!(list.push_front(make_entry(id)), Ok(()));
            }
            assert_eq!(list.remove_if(|_| true), 4);
            assert!(list.head.is_none());
            assert!(list.is_empty());
            assert_eq!(list.len(), 0);
            assert!(node_addrs(&list).is_empty());
            assert_eq!(list.iter().next(), None);

            // Reuse after emptying and clear.
            assert_eq!(list.push_front(make_entry(20)), Ok(()));
            assert_eq!(list.len(), 1);
            assert_eq!(list.iter().copied().collect::<Vec<_>>(), [make_entry(20)]);
            list.clear();
            assert!(list.head.is_none());
            assert!(list.is_empty());
            assert_eq!(list.len(), 0);
            assert!(node_addrs(&list).is_empty());
            assert_eq!(list.iter().next(), None);
        };
        // SAFETY: Serialized single-threaded test; `list` drops before arena teardown and no
        // worker threads or arena pointers escape.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn remove_if_predicate_panic_preserves_state_and_frees_once() {
        let run = || {
            assert_eq!(page::free_count(), 1);

            // Case 1: List retained outside catch_unwind; predicate removes head (e4) and middle
            // (e2) before panicking on e1. Previously matched nodes must already be unlinked and
            // freed once, while remaining nodes stay intact and reusable.
            let mut list = HookList::new();
            for id in 0..5u64 {
                assert_eq!(list.push_front(make_entry(id)), Ok(()));
            }
            let initial_addrs = node_addrs(&list);
            assert_eq!(initial_addrs.len(), 5);
            let [addr_e4, addr_e3, addr_e2, addr_e1, addr_e0] = [
                initial_addrs[0],
                initial_addrs[1],
                initial_addrs[2],
                initial_addrs[3],
                initial_addrs[4],
            ];

            let panic_result = catch_unwind(AssertUnwindSafe(|| {
                list.remove_if(|e| {
                    if e.gpa == make_entry(4).gpa || e.gpa == make_entry(2).gpa {
                        true
                    } else if e.gpa == make_entry(3).gpa {
                        false
                    } else if e.gpa == make_entry(1).gpa {
                        panic!("predicate panic on e1");
                    } else {
                        unreachable!("predicate must not advance past panicking node");
                    }
                });
            }));
            assert!(panic_result.is_err());

            assert_eq!(list.len(), 3);
            assert_eq!(
                list.iter().copied().collect::<Vec<_>>(),
                [make_entry(3), make_entry(1), make_entry(0)]
            );
            assert_eq!(node_addrs(&list), [addr_e3, addr_e1, addr_e0]);

            // Verify e2 (freed second) and e4 (freed first) are immediately on top of bucket 1.
            let top = slab::alloc(size_of::<Node>()).unwrap();
            let second = slab::alloc(size_of::<Node>()).unwrap();
            assert_eq!(top.as_ptr().addr(), addr_e2);
            assert_eq!(second.as_ptr().addr(), addr_e4);
            // SAFETY: `second` and `top` are distinct owned 32-byte slab slots returned in reverse
            // order to restore exact LIFO top (`addr_e2`, then `addr_e4`).
            unsafe {
                slab::free(second.as_ptr());
                slab::free(top.as_ptr());
            }

            // Reuse surviving list after caught panic.
            assert_eq!(list.push_front(make_entry(5)), Ok(()));
            assert_eq!(list.len(), 4);
            assert_eq!(
                list.iter().copied().collect::<Vec<_>>(),
                [make_entry(5), make_entry(3), make_entry(1), make_entry(0)]
            );
            assert_eq!(node_addrs(&list)[0], addr_e2);
            assert_eq!(list.remove_if(|e| e.gpa == make_entry(1).gpa), 1);
            assert_eq!(
                list.iter().copied().collect::<Vec<_>>(),
                [make_entry(5), make_entry(3), make_entry(0)]
            );
            drop(list);

            assert_all_node_slots_accounted(SLOTS_PER_NODE_PAGE, &initial_addrs);

            // Case 2: List owned inside catch_unwind; predicate removes head then panics so unwind
            // Drop frees every remaining node exactly once.
            let owned_panic = catch_unwind(AssertUnwindSafe(|| {
                let mut owned = HookList::new();
                for id in 0..5u64 {
                    assert_eq!(owned.push_front(make_entry(id)), Ok(()));
                }
                owned.remove_if(|e| {
                    if e.gpa == make_entry(4).gpa {
                        true
                    } else if e.gpa == make_entry(3).gpa {
                        panic!("unwind drop owned HookList");
                    } else {
                        false
                    }
                });
            }));
            assert!(owned_panic.is_err());

            assert_all_node_slots_accounted(SLOTS_PER_NODE_PAGE, &initial_addrs);
        };
        // SAFETY: Serialized single-threaded test; all `HookList` instances and raw slab slots
        // are dropped or freed before arena teardown (including across caught unwinds).
        unsafe {
            with_reserved(HVA_HEAP_PAGE_COUNT - 1, run);
        }
    }

    #[test]
    fn actual_slab_node_oom_leaves_list_unchanged_and_valid_retry() {
        let rejected = HookInfo {
            gpa: 0xDEAD_0007,
            original_hpa: 0xBEEF_0001,
            shadow_hpa: 0xCAFE_0002,
            shadow_owned: true,
            ..HookInfo::default()
        };
        let extra = HookInfo {
            gpa: 0xF00D_0009,
            original_hpa: 0x1234_0001,
            shadow_hpa: 0x5678_0002,
            shadow_owned: true,
            ..HookInfo::default()
        };

        // Part A: Zero free pages — pushing into an empty list fails with Err(rejected).
        let run_empty_oom = || {
            assert_eq!(page::free_count(), 0);
            let mut empty = HookList::new();
            assert_eq!(empty.push_front(rejected), Err(rejected));
            assert!(empty.head.is_none());
            assert!(empty.is_empty());
            assert_eq!(empty.len(), 0);
            assert!(node_addrs(&empty).is_empty());
            assert_eq!(empty.iter().next(), None);
        };
        // SAFETY: Serialized single-threaded test; `empty` drops before arena teardown with no
        // escaped allocations or worker threads.
        unsafe {
            with_reserved(HVA_HEAP_PAGE_COUNT, run_empty_oom);
        }

        // Part B: Single free page (exact 128 slab node slots) — exhaust, reject OOM unchanged,
        // free one slot via remove_if, retry succeeds with 0 free pages remaining, then clear and
        // refill all 128 slots.
        let run_one_page_oom = || {
            assert_eq!(page::free_count(), 1);
            let mut list = HookList::new();
            for i in 0..SLOTS_PER_NODE_PAGE {
                assert_eq!(list.push_front(make_entry(i as u64)), Ok(()));
            }
            assert_eq!(list.len(), SLOTS_PER_NODE_PAGE);
            assert_eq!(page::free_count(), 0);

            // 129th push hits real slab bucket-1 refill OOM and returns rejected value ownership.
            assert_eq!(list.push_front(rejected), Err(rejected));
            assert_eq!(list.len(), SLOTS_PER_NODE_PAGE);
            assert_eq!(page::free_count(), 0);

            let expected_full: Vec<HookInfo> = (0..SLOTS_PER_NODE_PAGE)
                .rev()
                .map(|i| make_entry(i as u64))
                .collect();
            assert_eq!(list.iter().copied().collect::<Vec<_>>(), expected_full);

            // Freeing one node returns its 32-byte slot to bucket 1 even with 0 free pages.
            assert_eq!(list.remove_if(|e| e.gpa == make_entry(42).gpa), 1);
            assert_eq!(list.len(), SLOTS_PER_NODE_PAGE - 1);
            assert_eq!(page::free_count(), 0);

            // Retry now succeeds in LIFO order.
            assert_eq!(list.push_front(rejected), Ok(()));
            assert_eq!(list.len(), SLOTS_PER_NODE_PAGE);
            let mut expected_after = Vec::with_capacity(SLOTS_PER_NODE_PAGE);
            expected_after.push(rejected);
            for i in (0..SLOTS_PER_NODE_PAGE).rev() {
                if i != 42 {
                    expected_after.push(make_entry(i as u64));
                }
            }
            assert_eq!(list.iter().copied().collect::<Vec<_>>(), expected_after);

            // Bucket 1 is full again.
            assert_eq!(list.push_front(extra), Err(extra));
            assert_eq!(list.len(), SLOTS_PER_NODE_PAGE);

            // Clearing returns all 128 slots for full reuse while `page::free_count()` stays 0.
            list.clear();
            assert!(list.head.is_none());
            assert!(list.is_empty());
            assert!(node_addrs(&list).is_empty());
            assert_eq!(page::free_count(), 0);
            for i in 0..SLOTS_PER_NODE_PAGE {
                assert_eq!(list.push_front(make_entry((1000 + i) as u64)), Ok(()));
            }
            assert_eq!(list.len(), SLOTS_PER_NODE_PAGE);
            assert_eq!(list.push_front(extra), Err(extra));
            drop(list);
            assert_all_node_slots_accounted(SLOTS_PER_NODE_PAGE, &[]);
        };
        // SAFETY: Serialized single-threaded test; `list` and all probed slots are released before
        // arena teardown with no escaped pointers or worker threads.
        unsafe {
            with_reserved(HVA_HEAP_PAGE_COUNT - 1, run_one_page_oom);
        }
    }

    #[test]
    fn poisoned_slab_slot_reuse_and_exact_slot_accounting() {
        let run = || {
            assert_eq!(page::free_count(), 1);

            // Partition the sole page into 128 32-byte slots and poison 8 slots with 0xA5 before
            // returning them to bucket 1 (leaving non-null Slot::next headers in bytes 0..8 and
            // 0xA5 bytes in 8..32).
            let mut poisoned = Vec::with_capacity(8);
            let mut poisoned_addrs = Vec::with_capacity(8);
            for _ in 0..8 {
                let ptr = slab::alloc(size_of::<Node>()).unwrap();
                poisoned_addrs.push(ptr.as_ptr().addr());
                // SAFETY: `ptr` is an exclusively owned 32-byte slab slot.
                unsafe {
                    ptr.as_ptr().write_bytes(0xA5, size_of::<Node>());
                }
                poisoned.push(ptr);
            }
            assert_eq!(page::free_count(), 0);
            for ptr in poisoned {
                // SAFETY: each poisoned slot is distinct and exclusively owned.
                unsafe {
                    slab::free(ptr.as_ptr());
                }
            }

            // Push 8 entries starting with an all-zero HookInfo (whose Node::next is None and all
            // 24 value bytes are 0) to prove every dirty byte of each reused slot is overwritten.
            let entries = [
                HookInfo {
                    gpa: 0,
                    original_hpa: 0,
                    shadow_hpa: 0,
                    shadow_owned: false,
                    ..HookInfo::default()
                },
                HookInfo {
                    gpa: 0x0000_0001_0000_0005,
                    original_hpa: 0x0000_0002_0000_0007,
                    shadow_hpa: 0x0000_0003_0000_0009,
                    shadow_owned: true,
                    ..HookInfo::default()
                },
                make_entry(2),
                make_entry(3),
                make_entry(4),
                make_entry(5),
                make_entry(6),
                HookInfo {
                    gpa: u64::MAX,
                    original_hpa: 0,
                    shadow_hpa: u64::MAX,
                    shadow_owned: true,
                    ..HookInfo::default()
                },
            ];

            let mut list = HookList::new();
            for entry in entries {
                assert_eq!(list.push_front(entry), Ok(()));
            }
            // Freed in order p0..p7 -> popped LIFO p7..p0 -> list head..tail is p0..p7.
            assert_eq!(node_addrs(&list), poisoned_addrs);
            let expected_lifo: Vec<HookInfo> = entries.into_iter().rev().collect();
            assert_eq!(list.iter().copied().collect::<Vec<_>>(), expected_lifo);

            // Small slab pages are never returned to page::free (`page::free_count() == 0`), so
            // verify actual slot return by exhausting all 128 bucket-1 slots without leaks.
            assert_eq!(
                list.remove_if(|e| e.gpa == 0 || e.gpa == make_entry(3).gpa || e.gpa == u64::MAX),
                3
            );
            assert_eq!(list.len(), 5);
            list.clear();
            assert!(list.head.is_none());
            assert!(list.is_empty());
            assert!(node_addrs(&list).is_empty());
            assert_eq!(page::free_count(), 0);
            assert_all_node_slots_accounted(SLOTS_PER_NODE_PAGE, &poisoned_addrs);

            // Repeated full/partial fill + remove_if + drop cycles must leak zero slots.
            for (cycle, count) in [SLOTS_PER_NODE_PAGE, 32, SLOTS_PER_NODE_PAGE]
                .into_iter()
                .enumerate()
            {
                let mut cycle_list = HookList::new();
                for i in 0..count {
                    assert_eq!(
                        cycle_list.push_front(make_entry((cycle * 256 + i) as u64)),
                        Ok(())
                    );
                }
                let removed = cycle_list.remove_if(|e| ((e.gpa >> 12) & 1) == 0);
                assert_eq!(cycle_list.len(), count - removed);
                drop(cycle_list);
                assert_all_node_slots_accounted(SLOTS_PER_NODE_PAGE, &poisoned_addrs);
            }
        };
        // SAFETY: Serialized single-threaded test; every slab allocation and `HookList` is freed
        // before arena teardown, with no worker threads or escaped pointers.
        unsafe {
            with_reserved(HVA_HEAP_PAGE_COUNT - 1, run);
        }
    }

    #[test]
    fn iterative_drop_large_chain_does_not_stack_overflow_and_returns_all_slots() {
        #[cfg(miri)]
        const CHAIN_LEN: usize = 256;
        #[cfg(not(miri))]
        const CHAIN_LEN: usize = 65_536;
        const EXPECTED_PAGES: usize = CHAIN_LEN / SLOTS_PER_NODE_PAGE;
        #[cfg(not(miri))]
        const DROP_WORKER_STACK_BYTES: usize = 128 * 1024;

        let run = || {
            assert_eq!(page::free_count(), EXPECTED_PAGES);

            let mut list = HookList::new();
            for i in 0..CHAIN_LEN {
                assert_eq!(list.push_front(make_entry(i as u64)), Ok(()));
            }
            assert_eq!(list.len(), CHAIN_LEN);
            assert_eq!(page::free_count(), 0);
            assert_eq!(
                list.push_front(make_entry(CHAIN_LEN as u64)),
                Err(make_entry(CHAIN_LEN as u64))
            );
            assert_eq!(
                list.iter().next(),
                Some(&make_entry((CHAIN_LEN - 1) as u64))
            );
            assert_eq!(list.iter().last(), Some(&make_entry(0)));

            // Finite configured-stack witness on native builds (65,536 nodes dropped on a 128 KiB
            // scoped worker stack; this is finite configuration evidence rather than a universal
            // proof of nonrecursion or final codegen/stack bounds). Miri keeps the 256-node
            // multi-page drop path directly.
            #[cfg(not(miri))]
            std::thread::scope(|scope| {
                std::thread::Builder::new()
                    .name(std::string::String::from("hooklist-drop-witness"))
                    .stack_size(DROP_WORKER_STACK_BYTES)
                    .spawn_scoped(scope, move || {
                        drop(list);
                    })
                    .expect("failed to spawn modest-stack drop witness thread")
                    .join()
                    .expect("modest-stack drop witness thread panicked");
            });
            #[cfg(miri)]
            drop(list);

            assert_eq!(page::free_count(), 0);
            assert_all_node_slots_accounted(CHAIN_LEN, &[]);
        };
        // SAFETY: Serialized test; on native builds `std::thread::scope` joins the drop worker
        // before `run` exits or unwinds, all probed slots are released before arena teardown, and
        // no allocations or pointers escape.
        unsafe {
            with_reserved(HVA_HEAP_PAGE_COUNT - EXPECTED_PAGES, run);
        }
    }

    #[test]
    fn send_sync_auto_traits_and_hooks_rw_spin_lock_concurrency() {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}
        fn assert_iter_send_sync<'a>() {
            assert_send::<HookListIter<'a>>();
            assert_sync::<HookListIter<'a>>();
        }

        assert_send::<HookInfo>();
        assert_sync::<HookInfo>();
        assert_send::<SplitExecGrant>();
        assert_sync::<SplitExecGrant>();
        assert_send::<HookList>();
        assert_sync::<HookList>();
        assert_send::<HookState>();
        assert_sync::<HookState>();
        assert_iter_send_sync();
        assert_send::<HookListIter<'static>>();
        assert_sync::<HookListIter<'static>>();
        assert_send::<RwSpinLock<HookState>>();
        assert_sync::<RwSpinLock<HookState>>();
        assert_send::<HooksLock>();
        assert_sync::<HooksLock>();

        const READERS: usize = 3;
        const TOTAL_PARTICIPANTS: usize = READERS + 1;
        #[cfg(miri)]
        const WRITE_CYCLES: usize = 8;
        #[cfg(not(miri))]
        const WRITE_CYCLES: usize = 32;
        #[cfg(miri)]
        const READ_CYCLES: usize = 16;
        #[cfg(not(miri))]
        const READ_CYCLES: usize = 64;

        let run = || {
            // Part A: Cross-thread Send + Sync on HookList and non-'static HookListIter<'a>.
            let mut owned = HookList::new();
            for id in 0..4u64 {
                assert_eq!(owned.push_front(make_entry(id)), Ok(()));
            }
            let returned = std::thread::scope(|scope| {
                scope
                    .spawn(move || {
                        assert_eq!(owned.len(), 4);
                        assert_eq!(owned.push_front(make_entry(4)), Ok(()));
                        assert_eq!(owned.remove_if(|e| e.gpa == make_entry(1).gpa), 1);
                        owned
                    })
                    .join()
                    .unwrap()
            });
            let expected = [make_entry(4), make_entry(3), make_entry(2), make_entry(0)];
            assert_eq!(returned.len(), 4);
            assert_eq!(node_addrs(&returned).len(), 4);

            let list_ref = &returned;
            let sent_iter = returned.iter();
            let shared_iter = returned.iter();
            let shared_iter_ref = &shared_iter;
            std::thread::scope(|scope| {
                scope.spawn(move || {
                    assert_eq!(sent_iter.copied().collect::<Vec<_>>(), expected);
                });
                // Share `&HookListIter<'a>` tied to local non-'static `returned` across workers.
                for _ in 0..2 {
                    scope.spawn(move || {
                        assert_eq!(shared_iter_ref.len(), 4);
                        assert_eq!(
                            shared_iter_ref.clone().copied().collect::<Vec<_>>(),
                            expected
                        );
                    });
                }
                for _ in 0..3 {
                    scope.spawn(move || {
                        assert_eq!(list_ref.len(), 4);
                        let collected: Vec<HookInfo> = list_ref.iter().copied().collect();
                        assert_eq!(collected, expected);
                        let mut via_for = Vec::new();
                        for entry in list_ref {
                            via_for.push(*entry);
                        }
                        assert_eq!(via_for, expected);
                    });
                }
            });
            assert_eq!(shared_iter.len(), 4);
            assert_eq!(shared_iter.copied().collect::<Vec<_>>(), expected);
            drop(returned);

            // Part B: Global HOOKS RwSpinLock<HookState> explicit contention and post-start
            // non-atomic metadata + HookList publication with `HOOKS` as the sole payload edge.
            // Assert clean entry strictly BEFORE installing the unwind-safe reset guard; keep
            // `HOOKS` empty before spawn/start so no baseline is published by thread creation.
            assert_hooks_clean();
            {
                let _reset = HooksResetGuard;
                let base_entry = HookInfo {
                    gpa: 0x0001_0000,
                    original_hpa: 0x0050_0000,
                    shadow_hpa: 0x0050_0000 ^ 0x1000_0000,
                    hyperv_hpa: 0x0050_0000,
                    shadow_owned: true,
                    dual_mapped: false,
                    orig_hyperv_perm: 7,
                };

                let aborted = AtomicBool::new(false);
                let start_arrived = AtomicUsize::new(0);
                let writer_holding_gen1 = AtomicBool::new(false);
                let readers_saw_write_contention = AtomicUsize::new(0);
                let readers_holding_gen1 = AtomicUsize::new(0);
                let writer_saw_read_contention = AtomicBool::new(false);
                let readers_validated_gen2_live = AtomicUsize::new(0);
                let writer_finished = AtomicBool::new(false);

                let aborted_ref = &aborted;
                let start_arrived_ref = &start_arrived;
                let writer_holding_gen1_ref = &writer_holding_gen1;
                let readers_saw_write_contention_ref = &readers_saw_write_contention;
                let readers_holding_gen1_ref = &readers_holding_gen1;
                let writer_saw_read_contention_ref = &writer_saw_read_contention;
                let readers_validated_gen2_live_ref = &readers_validated_gen2_live;
                let writer_finished_ref = &writer_finished;

                std::thread::scope(|scope| {
                    // Keep `writer_abort` armed through thread spawns, all producer writes and
                    // assertions, and every reader join so any unwind immediately releases peers.
                    let mut writer_abort = AbortFlagOnDrop::new(aborted_ref);
                    let mut reader_handles = Vec::with_capacity(READERS);

                    for _ in 0..READERS {
                        reader_handles.push(scope.spawn(move || {
                            let mut reader_abort = AbortFlagOnDrop::new(aborted_ref);
                            start_arrived_ref.fetch_add(1, Ordering::Relaxed);
                            wait_until_bounded(
                                aborted_ref,
                                || start_arrived_ref.load(Ordering::Relaxed) >= TOTAL_PARTICIPANTS,
                                "all participants to reach start",
                            );

                            // Phase 1: Observe explicit contention while writer holds
                            // `HOOKS.write()` on an intentionally torn intermediate state.
                            wait_until_bounded(
                                aborted_ref,
                                || writer_holding_gen1_ref.load(Ordering::Relaxed),
                                "writer to acquire HOOKS.write() for generation 1",
                            );
                            assert!(
                                HOOKS.try_read().is_none(),
                                "try_read must fail while writer holds HOOKS.write()"
                            );
                            assert!(
                                HOOKS.try_write().is_none(),
                                "try_write must fail while writer holds HOOKS.write()"
                            );
                            readers_saw_write_contention_ref.fetch_add(1, Ordering::Relaxed);

                            // Poll `HOOKS.read()` directly with no post-publication atomic flag;
                            // `HOOKS` WriteGuard Release -> ReadGuard Acquire is the sole edge
                            // publishing generation 1 metadata, hidden_pages, and HookList nodes.
                            let gen1_guard = {
                                let mut wait_yields = 0usize;
                                let mut post_finish_yields = 0usize;
                                loop {
                                    assert!(
                                        !aborted_ref.load(Ordering::Relaxed),
                                        "peer aborted while waiting for generation 1 publication"
                                    );
                                    let guard = HOOKS.read();
                                    assert!(
                                        !aborted_ref.load(Ordering::Relaxed),
                                        "peer aborted while reading generation 1"
                                    );
                                    let generation = validate_hook_state(&guard, base_entry);
                                    if generation == 1 {
                                        assert_eq!(guard.list.len(), 2);
                                        break guard;
                                    }
                                    drop(guard);
                                    if writer_finished_ref.load(Ordering::Relaxed) {
                                        post_finish_yields += 1;
                                        assert!(
                                            post_finish_yields < POST_FINISH_GRACE_YIELDS,
                                            "writer finished without publishing generation 1"
                                        );
                                    }
                                    wait_yields += 1;
                                    assert!(
                                        wait_yields < MAX_WAIT_YIELDS,
                                        "timed out waiting for generation 1 publication"
                                    );
                                    std::thread::yield_now();
                                }
                            };

                            // Phase 2: Hold `HOOKS.read()` simultaneously across all readers so
                            // the writer observes explicit `try_write().is_none()` contention.
                            assert!(
                                HOOKS.try_write().is_none(),
                                "try_write must fail while reader holds HOOKS.read()"
                            );
                            readers_holding_gen1_ref.fetch_add(1, Ordering::Relaxed);
                            wait_until_bounded(
                                aborted_ref,
                                || writer_saw_read_contention_ref.load(Ordering::Relaxed),
                                "writer to observe reader contention on generation 1",
                            );
                            assert_eq!(validate_hook_state(&gen1_guard, base_entry), 1);
                            assert_eq!(gen1_guard.list.len(), 2);
                            drop(gen1_guard);

                            // Phase 3: Validate newly published post-start generation 2 metadata
                            // and transient HookList payload strictly before join while the
                            // writer remains active.
                            let mut saw_gen2_transient = false;
                            let mut wait_yields = 0usize;
                            let mut post_finish_yields = 0usize;
                            while !saw_gen2_transient {
                                assert!(
                                    !aborted_ref.load(Ordering::Relaxed),
                                    "peer aborted while waiting for generation 2 transient payload"
                                );
                                {
                                    let state = HOOKS.read();
                                    assert!(
                                        !aborted_ref.load(Ordering::Relaxed),
                                        "peer aborted during generation 2 read"
                                    );
                                    let generation = validate_hook_state(&state, base_entry);
                                    if generation == 2 && state.list.len() == 2 {
                                        assert!(
                                            !writer_finished_ref.load(Ordering::Relaxed),
                                            "reader must validate post-start generation 2 while writer is active"
                                        );
                                        saw_gen2_transient = true;
                                    }
                                }
                                if !saw_gen2_transient {
                                    if writer_finished_ref.load(Ordering::Relaxed) {
                                        post_finish_yields += 1;
                                        assert!(
                                            post_finish_yields < POST_FINISH_GRACE_YIELDS,
                                            "writer finished without publishing generation 2 transient payload"
                                        );
                                    }
                                    wait_yields += 1;
                                    assert!(
                                        wait_yields < MAX_WAIT_YIELDS,
                                        "timed out waiting for generation 2 transient payload"
                                    );
                                    std::thread::yield_now();
                                }
                            }
                            readers_validated_gen2_live_ref.fetch_add(1, Ordering::Relaxed);

                            // Continue concurrent read cycles while writer publishes remaining
                            // generations.
                            let mut max_seen_gen = 2u64;
                            for _ in 0..READ_CYCLES {
                                assert!(
                                    !aborted_ref.load(Ordering::Relaxed),
                                    "peer aborted during concurrent HOOKS read cycles"
                                );
                                let state = HOOKS.read();
                                let generation = validate_hook_state(&state, base_entry);
                                assert!(
                                    generation >= 2,
                                    "generation regressed below 2 during concurrent reads: {generation}"
                                );
                                if generation > max_seen_gen {
                                    max_seen_gen = generation;
                                }
                                drop(state);
                                std::thread::yield_now();
                            }

                            reader_abort.disarm();
                            max_seen_gen
                        }));
                    }

                    start_arrived_ref.fetch_add(1, Ordering::Relaxed);
                    wait_until_bounded(
                        aborted_ref,
                        || start_arrived_ref.load(Ordering::Relaxed) >= TOTAL_PARTICIPANTS,
                        "readers to reach start",
                    );

                    // Phase 1: Acquire `HOOKS.write()`, write an intentionally torn intermediate
                    // state while readers observe explicit `try_read`/`try_write` contention,
                    // then complete generation 1 before dropping the write guard.
                    {
                        let mut state = HOOKS.write();
                        assert!(state.list.head.is_none());
                        assert_eq!(state.zero_page_hpa, 0);
                        state.zero_page_hpa = 0xDEAD_BEEF;
                        state.heap_gpa = 0;

                        writer_holding_gen1_ref.store(true, Ordering::Relaxed);
                        wait_until_bounded(
                            aborted_ref,
                            || readers_saw_write_contention_ref.load(Ordering::Relaxed) == READERS,
                            "readers to observe writer contention",
                        );
                        assert!(
                            HOOKS.try_read().is_none(),
                            "try_read must fail while writer holds HOOKS.write()"
                        );
                        assert!(
                            HOOKS.try_write().is_none(),
                            "try_write must fail while writer holds HOOKS.write()"
                        );

                        state.zero_page_hpa = gen_zero_page_hpa(1);
                        state.heap_gpa = gen_heap_gpa(1);
                        state.heap_pages = gen_heap_pages(1);
                        state.hidden_pages = SlabVec::with_capacity(4).unwrap();
                        let [h0, h1] = gen_hidden_pages(1);
                        assert_eq!(state.hidden_pages.try_push(h0), Ok(()));
                        assert_eq!(state.hidden_pages.try_push(h1), Ok(()));
                        assert_eq!(state.list.push_front(base_entry), Ok(()));
                        assert_eq!(state.list.push_front(gen_transient_entry(1)), Ok(()));
                        assert_eq!(state.list.len(), 2);
                    }

                    // Phase 2: Wait for all readers to hold generation 1 read guards, observe
                    // explicit `try_write().is_none()` contention and concurrent `try_read()`,
                    // then release readers to enter Phase 3.
                    wait_until_bounded(
                        aborted_ref,
                        || readers_holding_gen1_ref.load(Ordering::Relaxed) == READERS,
                        "readers to acquire generation 1 read guards",
                    );
                    assert!(
                        HOOKS.try_write().is_none(),
                        "try_write must fail while all readers hold HOOKS.read()"
                    );
                    {
                        let probe = HOOKS
                            .try_read()
                            .expect("try_read must succeed alongside active readers");
                        assert_eq!(validate_hook_state(&probe, base_entry), 1);
                        assert_eq!(probe.list.len(), 2);
                    }
                    writer_saw_read_contention_ref.store(true, Ordering::Relaxed);

                    {
                        let mut state = HOOKS.write();
                        assert_eq!(
                            state
                                .list
                                .remove_if(|e| e.gpa == gen_transient_entry(1).gpa),
                            1
                        );
                        assert_eq!(state.list.len(), 1);
                    }

                    // Phase 3: Publish post-start generation 2..=WRITE_CYCLES+1 metadata and
                    // transient list payloads; require all readers to observe and validate
                    // generation 2 while the writer remains active.
                    for cycle in 0..WRITE_CYCLES as u64 {
                        let generation = cycle + 2;
                        {
                            let mut state = HOOKS.write();
                            state.zero_page_hpa = gen_zero_page_hpa(generation);
                            state.heap_gpa = gen_heap_gpa(generation);
                            state.heap_pages = gen_heap_pages(generation);
                            state.hidden_pages.clear();
                            let [h0, h1] = gen_hidden_pages(generation);
                            assert_eq!(state.hidden_pages.try_push(h0), Ok(()));
                            assert_eq!(state.hidden_pages.try_push(h1), Ok(()));
                            assert_eq!(
                                state.list.push_front(gen_transient_entry(generation)),
                                Ok(())
                            );
                            assert_eq!(state.list.len(), 2);
                        }

                        if cycle == 0 {
                            wait_until_bounded(
                                aborted_ref,
                                || {
                                    readers_validated_gen2_live_ref.load(Ordering::Relaxed)
                                        == READERS
                                },
                                "readers to validate live post-start generation 2 payload",
                            );
                        } else {
                            std::thread::yield_now();
                        }

                        {
                            let mut state = HOOKS.write();
                            assert_eq!(
                                state
                                    .list
                                    .remove_if(|e| e.gpa == gen_transient_entry(generation).gpa),
                                1
                            );
                            assert_eq!(state.list.len(), 1);
                        }
                    }

                    writer_finished_ref.store(true, Ordering::Relaxed);

                    for handle in reader_handles {
                        let max_seen = handle.join().expect("reader thread should not panic");
                        assert!(max_seen >= 2);
                    }
                    assert_eq!(
                        readers_saw_write_contention_ref.load(Ordering::Relaxed),
                        READERS
                    );
                    assert_eq!(readers_holding_gen1_ref.load(Ordering::Relaxed), READERS);
                    assert_eq!(
                        readers_validated_gen2_live_ref.load(Ordering::Relaxed),
                        READERS
                    );

                    writer_abort.disarm();
                });

                let final_gen = WRITE_CYCLES as u64 + 1;
                let state = HOOKS.read();
                assert_eq!(validate_hook_state(&state, base_entry), final_gen);
                assert_eq!(state.list.len(), 1);
                assert_eq!(state.list.iter().next(), Some(&base_entry));
            }
            assert_hooks_clean();

            // Part C: Verify HooksResetGuard cleans up global HOOKS on unwind while arena is live.
            let unwind = catch_unwind(AssertUnwindSafe(|| {
                assert_hooks_clean();
                let _reset = HooksResetGuard;
                let mut state = HOOKS.write();
                state.zero_page_hpa = 0x0090_0000;
                state.heap_gpa = 0x0200_0000;
                state.heap_pages = 16;
                state.hidden_pages = SlabVec::with_capacity(4).unwrap();
                assert_eq!(state.hidden_pages.try_push(0x00A0_0000), Ok(()));
                for id in 0..3u64 {
                    assert_eq!(state.list.push_front(make_entry(id)), Ok(()));
                }
                drop(state);
                panic!("simulated unwind with populated HOOKS");
            }));
            assert!(unwind.is_err());
            assert_hooks_clean();
        };
        // SAFETY: Serialized test; `std::thread::scope` joins every worker thread before exit or
        // unwind, `HooksResetGuard` clears `HOOKS` before `with_heap` teardown, and no allocations
        // or pointers escape `run`.
        unsafe {
            with_heap(run);
        }
    }
}
