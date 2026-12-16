//! Fixed 8,192-page first-fit allocator from `mem/alloc/page.cpp`.

use crate::{
    arch::defs::PAGE_SIZE,
    sync::{Bitset, SpinLock},
};
use core::{
    ptr::{self, NonNull},
    sync::atomic::{AtomicPtr, AtomicUsize, Ordering},
};
use shared::{boot_info::BootInfo, heap::HVA_HEAP_PAGE_COUNT, identity_map::hva_identity_map_base};

pub const ARENA_SIZE: usize = HVA_HEAP_PAGE_COUNT * PAGE_SIZE;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitError {
    InvalidArena,
    InvalidBootRange,
    AlreadyInitialized,
}

struct PageState {
    free: Bitset<128>,
    reserved: usize,
}

static ARENA_BASE: AtomicPtr<u8> = AtomicPtr::new(ptr::null_mut());
static RESERVED_PAGES: AtomicUsize = AtomicUsize::new(0);
static PAGE_MTX: SpinLock<PageState> = SpinLock::new(PageState {
    free: Bitset::new(),
    reserved: 0,
});

/// Initialize from the boot loader's physical arena descriptor.
///
/// Invalid boot ranges (`Err(InitError::InvalidBootRange)`) and calls when an arena is
/// already active (`Err(InitError::AlreadyInitialized)`) are rejected without
/// dereferencing the identity-mapped physical range.
///
/// # Safety
/// - Never call from NMI context (acquires `PAGE_MTX`).
/// - Whenever `info` describes a valid boot range and the allocator is currently
///   uninitialized (so this call accepts the arena), `hva_identity_map_base() +
///   info.heap_range.base` must be an identity-mapped, live, writable, exclusively owned
///   `ARENA_SIZE` region of ordinary RAM for the attachment's lifetime, with
///   `info.heap_range.base..info.usable_heap_base` covering every boot-time allocation.
pub unsafe fn init(info: &BootInfo) -> Result<(), InitError> {
    let end = info
        .heap_range
        .base
        .checked_add(info.heap_range.size)
        .ok_or(InitError::InvalidBootRange)?;
    if info.heap_range.size != ARENA_SIZE
        || !info.heap_range.base.is_multiple_of(PAGE_SIZE)
        || end > 1usize << 39
        || info.usable_heap_base < info.heap_range.base
        || info.usable_heap_base > end
        || !info.usable_heap_base.is_multiple_of(PAGE_SIZE)
    {
        return Err(InitError::InvalidBootRange);
    }
    let address = hva_identity_map_base()
        .checked_add(info.heap_range.base)
        .ok_or(InitError::InvalidBootRange)?;
    let reserved = (info.usable_heap_base - info.heap_range.base) / PAGE_SIZE;
    // SAFETY: not in NMI; invalid/already-initialized calls reject without dereferencing,
    // and for a valid fresh initialization the caller guarantees exclusive ownership of
    // the identity-mapped `ARENA_SIZE` region.
    unsafe {
        init_mapped(
            ptr::with_exposed_provenance_mut(address),
            info.heap_range.size,
            reserved,
        )
    }
}

/// Pointer-preserving arena initialization, also used by host simulations.
///
/// Invalid parameters (`Err(InitError::InvalidArena)`) and calls when an arena is
/// already active (`Err(InitError::AlreadyInitialized)`) are rejected without
/// dereferencing `base`.
///
/// # Safety
/// - Never call from NMI context (acquires `PAGE_MTX`).
/// - Whenever the parameters are valid and the allocator is currently uninitialized
///   (so this call accepts the arena), `base` must point to an exclusively owned, live,
///   writable contiguous allocation of `size` bytes (`ARENA_SIZE`, 4 KiB-aligned) whose
///   non-reserved pages (`reserved..HVA_HEAP_PAGE_COUNT`) remain valid and exclusively
///   managed by this allocator for every subsequent allocator operation and outstanding
///   allocation. Reserved pages (`0..reserved`) are excluded from allocation.
pub unsafe fn init_mapped(base: *mut u8, size: usize, reserved: usize) -> Result<(), InitError> {
    if base.is_null()
        || !base.addr().is_multiple_of(PAGE_SIZE)
        || size != ARENA_SIZE
        || reserved > HVA_HEAP_PAGE_COUNT
        || base.addr().checked_add(size).is_none()
    {
        return Err(InitError::InvalidArena);
    }
    let mut state = PAGE_MTX.lock();
    if !ARENA_BASE.load(Ordering::Acquire).is_null() {
        return Err(InitError::AlreadyInitialized);
    }
    state.free.set_all();
    for index in 0..reserved {
        state.free.reset(index);
    }
    state.reserved = reserved;
    RESERVED_PAGES.store(reserved, Ordering::Release);
    ARENA_BASE.store(base, Ordering::Release);
    Ok(())
}

fn index_from_base(base: *mut u8, p: *const u8) -> Option<usize> {
    if base.is_null() {
        return None;
    }
    let offset = p.addr().checked_sub(base.addr())?;
    (offset < ARENA_SIZE).then_some(offset / PAGE_SIZE)
}

/// Page containing any byte of this allocator's arena; lock-free and reads no pointee.
pub fn index_of(p: *const u8) -> Option<usize> {
    index_from_base(ARENA_BASE.load(Ordering::Acquire), p)
}

/// Returns `true` iff `p` is a 4 KiB-aligned pointer inside the allocatable (non-reserved)
/// portion of this allocator's arena (`reserved <= index < HVA_HEAP_PAGE_COUNT`).
///
/// Lock-free and reads no pointee.
#[must_use]
pub fn is_freeable_page(p: *const u8) -> bool {
    let base = ARENA_BASE.load(Ordering::Acquire);
    let Some(index) = index_from_base(base, p) else {
        return false;
    };
    p.addr().is_multiple_of(PAGE_SIZE) && index >= RESERVED_PAGES.load(Ordering::Acquire)
}

/// Number of currently free 4 KiB pages. Acquires `PAGE_MTX` and is not NMI-safe.
pub fn free_count() -> usize {
    PAGE_MTX.lock().free.count()
}

/// Allocate and zero a contiguous run. This lock-taking operation is not NMI-safe.
pub fn alloc(n: usize) -> Option<NonNull<u8>> {
    alloc_with_reserve(n, 0)
}

/// Allocate and zero a contiguous run of `n` pages ONLY if at least `min_free_after` free pages
/// remain in the arena after the allocation succeeds (checked atomically under `PAGE_MTX`).
///
/// Used for Ring -1-owned SLAT shadow-page backing so hook shadow allocations can never starve
/// page-split PT or slab allocations. This lock-taking operation is not NMI-safe.
pub fn alloc_with_reserve(n: usize, min_free_after: usize) -> Option<NonNull<u8>> {
    if n == 0 || n > HVA_HEAP_PAGE_COUNT {
        return None;
    }
    let min_required = n.checked_add(min_free_after)?;
    let mut state = PAGE_MTX.lock();
    let base = ARENA_BASE.load(Ordering::Acquire);
    if base.is_null() {
        return None;
    }
    if state.free.count() < min_required {
        return None;
    }
    let start = state.free.find_first_run(n);
    if start == HVA_HEAP_PAGE_COUNT {
        return None;
    }
    for i in start..start + n {
        state.free.reset(i);
    }
    // SAFETY: initialization published `base` with provenance for `ARENA_SIZE` bytes;
    // the selected run is exclusively allocated and within `0..HVA_HEAP_PAGE_COUNT`.
    unsafe {
        let pointer = base.add(start * PAGE_SIZE);
        pointer.write_bytes(0, n * PAGE_SIZE);
        Some(NonNull::new_unchecked(pointer))
    }
}

/// Return a previously allocated contiguous run; null/zero requests are no-ops.
///
/// Out-of-arena, unaligned, reserved-prefix, range-overflow, and already-free
/// inputs panic before mutating the bitmap and never dereference `p`.
///
/// # Safety
/// - Never call from NMI context (acquires `PAGE_MTX`).
/// - Whenever `(p, n)` passes the runtime validation checks above (non-null, `n > 0`,
///   4 KiB-aligned, inside the non-reserved arena, and currently marked allocated),
///   `(p, n)` must exactly describe a live allocation from `alloc` exclusively owned by
///   the caller, must not overlap a slab page or another live allocation, and all
///   references and hardware accesses to the run must have ended.
pub unsafe fn free(p: *mut u8, n: usize) {
    if p.is_null() || n == 0 {
        return;
    }
    let mut state = PAGE_MTX.lock();
    let base = ARENA_BASE.load(Ordering::Acquire);
    let start = index_from_base(base, p).expect("page free outside arena");
    assert_eq!(p.addr() % PAGE_SIZE, 0, "unaligned page free");
    assert!(start >= state.reserved, "page free in reserved prefix");
    assert!(n <= HVA_HEAP_PAGE_COUNT - start, "page free range overflow");
    for i in start..start + n {
        assert!(!state.free.test(i), "double page free");
    }
    for i in start..start + n {
        state.free.set(i);
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::alloc::{Layout, alloc_zeroed, dealloc, handle_alloc_error};

    pub(super) static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct Arena(*mut u8);
    impl Drop for Arena {
        fn drop(&mut self) {
            {
                let mut state = PAGE_MTX.lock();
                ARENA_BASE.store(ptr::null_mut(), Ordering::Release);
                RESERVED_PAGES.store(0, Ordering::Release);
                state.free.reset_all();
                state.reserved = 0;
            }
            // SAFETY: `PAGE_MTX` is unlocked (preserving `BUCKETS` -> `PAGE_MTX` lock order),
            // the page allocator and published `ARENA_BASE` are disabled, and the caller's
            // contract guarantees quiescence with all worker threads joined and no live allocations.
            unsafe {
                crate::mem::alloc::slab::reset_for_test();
            }
            // SAFETY: the exact original allocation and Layout remain owned by this guard.
            unsafe {
                dealloc(
                    self.0,
                    Layout::from_size_align(ARENA_SIZE, PAGE_SIZE).unwrap(),
                );
            }
        }
    }

    /// Run `f` with a fresh serialized 32 MiB test arena (zero reserved pages).
    ///
    /// # Safety
    /// - No code outside `with_heap` / `with_reserved` may concurrently initialize or access
    ///   the page or slab allocators during this serialized test.
    /// - No allocation, `SlabVec`, raw pointer, or reference derived from the arena may escape
    ///   `f`, whether `f` returns normally or unwinds.
    /// - All worker threads spawned by `f` that access the allocators or arena must be joined
    ///   before `f` exits, even on unwind (for example, via `std::thread::scope`).
    /// - No thread may access the allocators or arena memory after `f` exits or unwinds.
    pub unsafe fn with_heap(f: impl FnOnce()) {
        // SAFETY: caller upholds the exact quiescence, non-escape, and thread-join contract.
        unsafe {
            with_reserved(0, f);
        }
    }

    /// Run `f` with a fresh serialized 32 MiB test arena (`reserved` initial pages unavailable).
    ///
    /// # Safety
    /// - No code outside `with_heap` / `with_reserved` may concurrently initialize or access
    ///   the page or slab allocators during this serialized test.
    /// - No allocation, `SlabVec`, raw pointer, or reference derived from the arena may escape
    ///   `f`, whether `f` returns normally or unwinds.
    /// - All worker threads spawned by `f` that access the allocators or arena must be joined
    ///   before `f` exits, even on unwind (for example, via `std::thread::scope`).
    /// - No thread may access the allocators or arena memory after `f` exits or unwinds.
    pub unsafe fn with_reserved(reserved: usize, f: impl FnOnce()) {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let layout = Layout::from_size_align(ARENA_SIZE, PAGE_SIZE).unwrap();
        // SAFETY: the checked Layout allocates one aligned byte arena without creating references.
        let pointer = unsafe { alloc_zeroed(layout) };
        if pointer.is_null() {
            handle_alloc_error(layout);
        }
        let _arena = Arena(pointer);
        // SAFETY: not in NMI; `SERIAL` guarantees the allocator is uninitialized, `_arena`
        // exclusively owns `pointer` (`ARENA_SIZE`, 4 KiB-aligned) until `f` exits or unwinds
        // with all workers joined and no escaped allocations.
        unsafe {
            init_mapped(pointer, ARENA_SIZE, reserved).unwrap();
        }
        f();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::defs::PAGE_MASK;
    use shared::boot_info::PhysRange;
    use test_support::{with_heap, with_reserved};

    #[test]
    fn exhaust_all_8192_pages_and_rezero_every_page() {
        let run = || {
            let zero = [0u8; PAGE_SIZE];
            let mut pages = std::vec::Vec::with_capacity(HVA_HEAP_PAGE_COUNT);
            for index in 0..HVA_HEAP_PAGE_COUNT {
                let p = alloc(1).unwrap();
                assert_eq!(index_of(p.as_ptr()), Some(index));
                // SAFETY: this test exclusively owns the live full page.
                unsafe {
                    assert_eq!(core::slice::from_raw_parts(p.as_ptr(), PAGE_SIZE), &zero);
                    p.as_ptr().write_bytes(0xAA, PAGE_SIZE);
                }
                pages.push(p);
            }
            assert_eq!(free_count(), 0);
            assert!(alloc(1).is_none());
            assert!(alloc(0).is_none());
            assert!(alloc(usize::MAX).is_none());
            for p in pages.drain(..) {
                // SAFETY: every pointer is its original live one-page allocation.
                unsafe {
                    free(p.as_ptr(), 1);
                }
            }
            assert_eq!(free_count(), 8192);
            for index in 0..HVA_HEAP_PAGE_COUNT {
                let p = alloc(1).unwrap();
                assert_eq!(index_of(p.as_ptr()), Some(index));
                // SAFETY: the newly allocated page is exclusively owned here.
                unsafe {
                    assert_eq!(core::slice::from_raw_parts(p.as_ptr(), PAGE_SIZE), &zero);
                }
                pages.push(p);
            }
            for p in pages {
                // SAFETY: each original one-page run is returned exactly once.
                unsafe {
                    free(p.as_ptr(), 1);
                }
            }
            assert_eq!(free_count(), 8192);
        };
        // SAFETY: serialized single-threaded test; no allocations or pointers escape the closure
        // on normal return or unwind, and no allocator access occurs outside it.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn fragmentation_contiguous_runs_and_reserved_prefix() {
        let run = || {
            assert_eq!(free_count(), 8190);
            let a = alloc(3).unwrap();
            let b = alloc(4).unwrap();
            let c = alloc(2).unwrap();
            assert_eq!(
                (
                    index_of(a.as_ptr()),
                    index_of(b.as_ptr()),
                    index_of(c.as_ptr())
                ),
                (Some(2), Some(5), Some(9))
            );
            // SAFETY: all freed runs are original, disjoint and no references remain.
            unsafe {
                free(a.as_ptr(), 3);
                free(b.as_ptr(), 4);
            }
            let merged = alloc(7).unwrap();
            assert_eq!(merged, a);
            assert!(alloc(8182).is_none());
            // SAFETY: two currently owned runs, each with its exact allocation size.
            unsafe {
                free(merged.as_ptr(), 7);
                free(c.as_ptr(), 2);
            }
            assert_eq!(free_count(), 8190);
            let whole = alloc(8190).unwrap();
            assert_eq!(index_of(whole.as_ptr()), Some(2));
            assert!(alloc(1).is_none());
            // SAFETY: whole is the sole live usable run.
            unsafe {
                free(whole.as_ptr(), 8190);
            }
        };
        // SAFETY: serialized single-threaded test; no allocations or pointers escape the closure
        // on normal return or unwind, and no allocator access occurs outside it.
        unsafe {
            with_reserved(2, run);
        }
    }

    #[test]
    fn bounded_fragmentation_oom_and_first_fit_selection() {
        let base_idx = HVA_HEAP_PAGE_COUNT - 12;
        let run = || {
            assert_eq!(free_count(), 12);

            // Fragment into disjoint holes of size 2 and 3 (5 free total): request of 4 fails,
            // and request of 3 skips the shorter 2-page first hole.
            let h1 = alloc(2).unwrap();
            let p1 = alloc(1).unwrap();
            let h2 = alloc(3).unwrap();
            let tail = alloc(6).unwrap();
            assert_eq!(free_count(), 0);
            // SAFETY: `h1` and `h2` are disjoint live runs owned exclusively by this test.
            unsafe {
                free(h1.as_ptr(), 2);
                free(h2.as_ptr(), 3);
            }
            assert_eq!(free_count(), 5);
            assert!(alloc(4).is_none());
            assert!(alloc(5).is_none());

            let take3 = alloc(3).unwrap();
            assert_eq!(take3, h2);
            assert_eq!(index_of(take3.as_ptr()), Some(base_idx + 3));
            assert_eq!(free_count(), 2);

            let take2 = alloc(2).unwrap();
            assert_eq!(take2, h1);
            assert_eq!(index_of(take2.as_ptr()), Some(base_idx));
            assert_eq!(free_count(), 0);

            // SAFETY: all four disjoint live runs are returned with exact allocation lengths.
            unsafe {
                free(take2.as_ptr(), 2);
                free(p1.as_ptr(), 1);
                free(take3.as_ptr(), 3);
                free(tail.as_ptr(), 6);
            }
            assert_eq!(free_count(), 12);

            // Distinguish first-fit (earlier larger 4-page hole) from best-fit (later exact 2-page hole).
            let early_large = alloc(4).unwrap();
            let b1 = alloc(1).unwrap();
            let late_exact = alloc(2).unwrap();
            let b2 = alloc(5).unwrap();
            assert_eq!(free_count(), 0);
            // SAFETY: `early_large` and `late_exact` are disjoint live runs owned here.
            unsafe {
                free(early_large.as_ptr(), 4);
                free(late_exact.as_ptr(), 2);
            }
            assert_eq!(free_count(), 6);

            let pick = alloc(2).unwrap();
            assert_eq!(pick, early_large);
            assert_eq!(index_of(pick.as_ptr()), Some(base_idx));

            let rem = alloc(2).unwrap();
            assert_eq!(index_of(rem.as_ptr()), Some(base_idx + 2));

            let last = alloc(2).unwrap();
            assert_eq!(last, late_exact);
            assert_eq!(index_of(last.as_ptr()), Some(base_idx + 5));
            assert_eq!(free_count(), 0);

            // SAFETY: all five disjoint live runs are returned with exact allocation lengths.
            unsafe {
                free(pick.as_ptr(), 2);
                free(rem.as_ptr(), 2);
                free(b1.as_ptr(), 1);
                free(last.as_ptr(), 2);
                free(b2.as_ptr(), 5);
            }
            assert_eq!(free_count(), 12);
        };
        // SAFETY: serialized single-threaded test; no allocations or pointers escape the closure
        // on normal return or unwind, and no allocator access occurs outside it.
        unsafe {
            with_reserved(base_idx, run);
        }
    }

    #[test]
    fn interior_index_and_invalid_initialization_are_transactional() {
        let run = || {
            let p = alloc(2).unwrap();
            // SAFETY: interior pointers stay within the live two-page run; invalid/already-initialized
            // `init_mapped` calls are guaranteed to reject without dereferencing their base pointer.
            unsafe {
                assert_eq!(index_of(p.as_ptr().add(4095)), Some(0));
                assert_eq!(index_of(p.as_ptr().add(4096)), Some(1));
                assert_eq!(
                    init_mapped(p.as_ptr().add(1), ARENA_SIZE, 0),
                    Err(InitError::InvalidArena)
                );
                assert_eq!(
                    init_mapped(p.as_ptr(), ARENA_SIZE, 8193),
                    Err(InitError::InvalidArena)
                );
                assert_eq!(
                    init_mapped(p.as_ptr(), ARENA_SIZE, 0),
                    Err(InitError::AlreadyInitialized)
                );
            }
            assert_eq!(index_of(p.as_ptr().wrapping_sub(1)), None);
            assert_eq!(index_of(p.as_ptr().wrapping_add(ARENA_SIZE)), None);
            assert_eq!(free_count(), 8190);
            assert_eq!(index_of(ptr::null()), None);
            // SAFETY: returning this original two-page run ends all its accesses.
            unsafe {
                free(p.as_ptr(), 2);
            }
            assert_eq!(free_count(), 8192);
        };
        // SAFETY: serialized single-threaded test; no allocations or pointers escape the closure
        // on normal return or unwind, and no allocator access occurs outside it.
        unsafe {
            with_heap(run);
        }
        let run = || {
            assert_eq!(free_count(), 0);
            assert!(alloc(1).is_none());
        };
        // SAFETY: serialized single-threaded test; no allocations or pointers escape the closure
        // on normal return or unwind, and no allocator access occurs outside it.
        unsafe {
            with_reserved(8192, run);
        }
    }

    #[test]
    fn boot_info_seven_invalid_predicates_and_valid_controls_do_not_dereference() {
        let valid = BootInfo {
            heap_range: PhysRange {
                base: 0x0010_0000,
                size: ARENA_SIZE,
            },
            usable_heap_base: 0x0010_2000,
            ..BootInfo::default()
        };
        let valid_zero_reserved = BootInfo {
            usable_heap_base: valid.heap_range.base,
            ..valid
        };
        let valid_upper_boundary = BootInfo {
            heap_range: PhysRange {
                base: (1usize << 39) - ARENA_SIZE,
                size: ARENA_SIZE,
            },
            usable_heap_base: 1usize << 39,
            ..BootInfo::default()
        };

        // Seven isolated non-vacuous invalid `BootInfo` witnesses (each breaks exactly one predicate):
        let invalid_cases = [
            // 1. `heap_range.base + heap_range.size` overflows `usize`.
            BootInfo {
                heap_range: PhysRange {
                    base: usize::MAX & !PAGE_MASK,
                    size: ARENA_SIZE,
                },
                usable_heap_base: usize::MAX & !PAGE_MASK,
                ..BootInfo::default()
            },
            // 2. `heap_range.size != ARENA_SIZE` (smaller and larger).
            BootInfo {
                heap_range: PhysRange {
                    base: 0x0010_0000,
                    size: ARENA_SIZE - PAGE_SIZE,
                },
                usable_heap_base: 0x0010_0000,
                ..BootInfo::default()
            },
            BootInfo {
                heap_range: PhysRange {
                    base: 0x0010_0000,
                    size: ARENA_SIZE + PAGE_SIZE,
                },
                usable_heap_base: 0x0010_0000,
                ..BootInfo::default()
            },
            // 3. `heap_range.base % PAGE_SIZE != 0` (`usable_heap_base` remains page-aligned & in range).
            BootInfo {
                heap_range: PhysRange {
                    base: 0x0010_0001,
                    size: ARENA_SIZE,
                },
                usable_heap_base: 0x0010_1000,
                ..BootInfo::default()
            },
            // 4. `end > 1usize << 39` (exceeds 512 GiB identity-map slot without usize overflow).
            BootInfo {
                heap_range: PhysRange {
                    base: (1usize << 39) - ARENA_SIZE + PAGE_SIZE,
                    size: ARENA_SIZE,
                },
                usable_heap_base: (1usize << 39) - ARENA_SIZE + PAGE_SIZE,
                ..BootInfo::default()
            },
            // 5. `usable_heap_base < heap_range.base`.
            BootInfo {
                heap_range: PhysRange {
                    base: 0x0010_0000,
                    size: ARENA_SIZE,
                },
                usable_heap_base: 0x0010_0000 - PAGE_SIZE,
                ..BootInfo::default()
            },
            // 6. `usable_heap_base > end`.
            BootInfo {
                heap_range: PhysRange {
                    base: 0x0010_0000,
                    size: ARENA_SIZE,
                },
                usable_heap_base: 0x0010_0000 + ARENA_SIZE + PAGE_SIZE,
                ..BootInfo::default()
            },
            // 7. `usable_heap_base % PAGE_SIZE != 0`.
            BootInfo {
                heap_range: PhysRange {
                    base: 0x0010_0000,
                    size: ARENA_SIZE,
                },
                usable_heap_base: 0x0010_0001,
                ..BootInfo::default()
            },
        ];

        // Part 1: verify all 7 invalid predicates reject while uninitialized without dereference.
        {
            let _serial = test_support::SERIAL
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            assert!(ARENA_BASE.load(Ordering::Acquire).is_null());
            assert_eq!(free_count(), 0);
            for case in &invalid_cases {
                // SAFETY: not in NMI; each case fails `BootInfo` validation and rejects without
                // dereferencing the physical/identity-mapped address.
                let result = unsafe { init(case) };
                assert_eq!(result, Err(InitError::InvalidBootRange));
            }
            assert!(ARENA_BASE.load(Ordering::Acquire).is_null());
            assert_eq!(free_count(), 0);
        }

        // Part 2: while initialized, invalid cases still return `InvalidBootRange` while valid
        // positive controls pass all 7 predicates and return `AlreadyInitialized` without dereference.
        let run = || {
            for case in &invalid_cases {
                // SAFETY: not in NMI; invalid boot range rejects before `init_mapped` without dereference.
                assert_eq!(unsafe { init(case) }, Err(InitError::InvalidBootRange));
            }
            for control in [&valid, &valid_zero_reserved, &valid_upper_boundary] {
                // SAFETY: not in NMI; allocator is already active so valid `BootInfo` controls
                // reject with `AlreadyInitialized` without dereferencing the physical address.
                assert_eq!(unsafe { init(control) }, Err(InitError::AlreadyInitialized));
            }
            assert_eq!(free_count(), HVA_HEAP_PAGE_COUNT);
        };
        // SAFETY: serialized single-threaded test; no allocations or pointers escape the closure
        // on normal return or unwind, and no allocator access occurs outside it.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn concurrent_page_alloc_and_free_preserve_live_content() {
        let run = || {
            std::thread::scope(|scope| {
                for thread in 0..8u8 {
                    scope.spawn(move || {
                        for cycle in 0..16usize {
                            let pair = if (thread as usize + cycle).is_multiple_of(2) {
                                [1usize, 2]
                            } else {
                                [2usize, 3]
                            };
                            let mut live = [(NonNull::dangling(), 0usize, 0u8); 2];
                            for (slot, &pages) in pair.iter().enumerate() {
                                let p = alloc(pages).unwrap();
                                let start_idx = index_of(p.as_ptr()).unwrap();
                                let tag = thread
                                    .wrapping_mul(37)
                                    .wrapping_add((cycle * 2 + slot + 1) as u8);
                                let bytes = pages * PAGE_SIZE;
                                // SAFETY: this thread exclusively owns all `bytes` of `p`.
                                unsafe {
                                    assert_eq!(
                                        index_of(p.as_ptr().add(bytes - 1)),
                                        Some(start_idx + pages - 1)
                                    );
                                    for page in 0..pages {
                                        let base = p.as_ptr().add(page * PAGE_SIZE);
                                        assert_eq!(*base, 0);
                                        assert_eq!(*base.add(PAGE_SIZE - 1), 0);
                                    }
                                    p.as_ptr().write_bytes(tag, bytes);
                                }
                                live[slot] = (p, pages, tag);
                            }
                            std::thread::yield_now();
                            for (p, pages, tag) in live {
                                // SAFETY: `p` remains exclusively owned by this thread until `free`.
                                unsafe {
                                    for page in 0..pages {
                                        let base = p.as_ptr().add(page * PAGE_SIZE);
                                        assert_eq!(*base, tag);
                                        assert_eq!(*base.add(PAGE_SIZE / 2), tag);
                                        assert_eq!(*base.add(PAGE_SIZE - 1), tag);
                                    }
                                    free(p.as_ptr(), pages);
                                }
                            }
                        }
                    });
                }
            });
            assert_eq!(free_count(), HVA_HEAP_PAGE_COUNT);
            let whole = alloc(HVA_HEAP_PAGE_COUNT).unwrap();
            assert_eq!(index_of(whole.as_ptr()), Some(0));
            // SAFETY: `whole` is the sole live allocation and spans the entire arena.
            unsafe {
                free(whole.as_ptr(), HVA_HEAP_PAGE_COUNT);
            }
            assert_eq!(free_count(), HVA_HEAP_PAGE_COUNT);
        };
        // SAFETY: serialized test; `std::thread::scope` joins all spawned workers before the
        // closure returns or unwinds, no allocations or pointers escape, and no allocator
        // access occurs outside the closure.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn free_reserved_prefix_panics_without_mutating_bitmap() {
        let run = || {
            let first_usable = alloc(1).unwrap();
            assert_eq!(index_of(first_usable.as_ptr()), Some(2));
            assert_eq!(free_count(), HVA_HEAP_PAGE_COUNT - 3);

            for offset_pages in [2usize, 1] {
                // SAFETY: `first_usable` has provenance for the full contiguous arena;
                // subtracting 1 or 2 pages stays inside the reserved prefix `[0, 2)`.
                let reserved_ptr = unsafe { first_usable.as_ptr().sub(offset_pages * PAGE_SIZE) };
                assert!(!is_freeable_page(reserved_ptr));
                let err = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    // SAFETY: not in NMI; reserved-prefix pointers deterministically panic
                    // before mutating the bitmap and without dereferencing.
                    unsafe {
                        free(reserved_ptr, 1);
                    }
                }))
                .unwrap_err();
                let msg = err
                    .downcast_ref::<&str>()
                    .copied()
                    .or_else(|| {
                        err.downcast_ref::<std::string::String>()
                            .map(|s| s.as_str())
                    })
                    .unwrap_or("");
                assert!(
                    msg.contains("page free in reserved prefix"),
                    "unexpected panic payload: {msg}"
                );
            }

            assert_eq!(free_count(), HVA_HEAP_PAGE_COUNT - 3);
            assert!(is_freeable_page(first_usable.as_ptr()));
            assert!(!is_freeable_page(first_usable.as_ptr().wrapping_add(1)));
            assert!(!is_freeable_page(ptr::null()));
            // SAFETY: `first_usable` is the sole live one-page allocation owned by this test.
            unsafe {
                free(first_usable.as_ptr(), 1);
            }
            assert_eq!(free_count(), HVA_HEAP_PAGE_COUNT - 2);
        };
        // SAFETY: serialized single-threaded test; no allocations or pointers escape the closure
        // on normal return or unwind, and no allocator access occurs outside it.
        unsafe {
            with_reserved(2, run);
        }
    }

    #[test]
    fn alloc_with_reserve_enforces_watermark_without_starving_regular_alloc() {
        const RESERVE: usize = 256;

        // Uninitialized arena rejects cleanly without panic.
        {
            let _serial = test_support::SERIAL
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            assert!(ARENA_BASE.load(Ordering::Acquire).is_null());
            assert!(alloc_with_reserve(1, RESERVE).is_none());
            assert!(alloc_with_reserve(1, usize::MAX).is_none());
        }

        // Arena with exactly `RESERVE + 2` free pages: two 1-page reserve allocations succeed,
        // third fails at exact watermark `RESERVE`, while unrestricted `alloc(1)` still succeeds
        // for page-split PT allocations.
        let reserved = HVA_HEAP_PAGE_COUNT - (RESERVE + 2);
        let run = || {
            assert_eq!(free_count(), RESERVE + 2);
            assert!(alloc_with_reserve(0, RESERVE).is_none());
            assert!(alloc_with_reserve(1, usize::MAX).is_none());
            assert!(alloc_with_reserve(3, RESERVE).is_none());

            let p1 = alloc_with_reserve(1, RESERVE).expect("free=258 -> 257 >= 256");
            assert_eq!(free_count(), RESERVE + 1);
            // SAFETY: `p1` is exclusively owned, zeroed 4 KiB page.
            unsafe {
                assert!(core::slice::from_raw_parts(p1.as_ptr(), PAGE_SIZE).iter().all(|&b| b == 0));
                p1.as_ptr().write_bytes(0x5A, PAGE_SIZE);
            }

            let p2 = alloc_with_reserve(1, RESERVE).expect("free=257 -> 256 >= 256");
            assert_eq!(free_count(), RESERVE);
            assert_ne!(p1, p2);

            // At exact watermark (`free_count == 256`), reserve-guarded allocation MUST fail.
            assert!(alloc_with_reserve(1, RESERVE).is_none());
            assert_eq!(free_count(), RESERVE);

            // Unrestricted `alloc(1)` (used by SLAT page splits and slab refills) MUST still draw
            // from the reserved watermark pages cleanly.
            let pt_page = alloc(1).expect("unrestricted alloc must still succeed inside reserve");
            assert_eq!(free_count(), RESERVE - 1);
            assert!(alloc_with_reserve(1, RESERVE).is_none());

            // Freeing `pt_page` and `p1` restores `free_count == RESERVE + 1`, allowing reserve alloc
            // again and re-zeroing the freed page.
            // SAFETY: `pt_page` and `p1` are exclusively owned 1-page allocations.
            unsafe {
                free(pt_page.as_ptr(), 1);
                free(p1.as_ptr(), 1);
            }
            assert_eq!(free_count(), RESERVE + 1);
            let p3 = alloc_with_reserve(1, RESERVE).expect("free=257 -> 256 succeeds after free");
            assert_eq!(p3, p1);
            // SAFETY: `p3` is exclusively owned and freshly re-zeroed.
            unsafe {
                assert!(core::slice::from_raw_parts(p3.as_ptr(), PAGE_SIZE).iter().all(|&b| b == 0));
                free(p3.as_ptr(), 1);
                free(p2.as_ptr(), 1);
            }
            assert_eq!(free_count(), RESERVE + 2);
        };
        // SAFETY: serialized single-threaded test; no pointers escape the closure.
        unsafe {
            with_reserved(reserved, run);
        }
    }
}
