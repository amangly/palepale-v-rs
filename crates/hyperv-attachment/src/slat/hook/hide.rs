//! Guest physical page hiding and attachment heap hiding (`hide.hpp` / `hide.cpp`).
//!
//! Reference sources:
//! - `reference-hyper-reV/hyperv-attachment/src/slat/hook/hide.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/slat/hook/hide.cpp`
//!
//! # Locking, Ownership, & Hardware Boundaries (`docs/PORTING.md` §4, §5 #9, #10, #11, #36, #37, #39)
//!
//! - [`init_hide`], [`hide`], and [`hide_heap`] each acquire [`HOOKS`] (`RwSpinLock<HookState>`,
//!   Lock Level 2) **once** via `.write()`. Internal helpers borrow `&mut HookState` without
//!   relocking, upgrading, or acquiring `SHADOW_MTX` (Lock Level 1). All three entry points are
//!   strictly **non-NMI-safe** (Lock Level 2 -> Level 4 `slab::BUCKETS` / Level 5 `page::PAGE_MTX`).
//! - Valid whether or not the caller already holds `SHADOW_MTX` outer (Level 1 -> Level 2).
//!   Callers of [`hide`] and [`hide_heap`] must serialize against `slat::cr3::init_shadow()`
//!   (which requires structural/software stability of `HYPERV` per §5 #36 and would otherwise race
//!   `SHADOW` publication); `SHADOW_MTX` is not migrated into this module.
//! - Holding `HOOKS.write()` establishes **only** attachment-level software serialization of
//!   `HookState` and attachment SLAT mutations; it does **not** quiesce Hyper-V, peer processors,
//!   external software writers, or hardware page-table walkers / Accessed-Dirty updaters.
//! - Live leaf `SlatPte` modification snapshots the aligned 8-byte entry once via `read_volatile`,
//!   updates only the declared 36-bit PFN field (`[47:12]`) on the local value, and commits the
//!   whole word via one aligned `AtomicU64::store(Ordering::Release)` — never forming `&` or
//!   `&mut` to live page tables, and performing **no** implicit SLAT/TLB cache flush.
//! - [`hide`] tracks completed arbitrary page-masked GPAs in `HookState.hidden_pages` (`SlabVec<u64>`,
//!   hard cap `32_256` entries = 63 raw pages) with upfront bounded deduplication and fallible
//!   capacity reservation before any PTE write; [`hide_heap`] hides the separately recorded stable
//!   declared heap range (`heap_gpa`, `heap_pages`) without duplicating entries into `hidden_pages`.

use super::{HOOKS, HookState, HooksLock};
use crate::arch::{
    SlatPte,
    defs::{PAGE_MASK, PAGE_SHIFT, PAGE_SIZE, PhysAddr},
};
use crate::mem::{
    self,
    alloc::{page, slab},
};
use crate::slat::cr3;
use crate::sync::SlabVec;
use core::mem::{align_of, size_of};
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU64, Ordering};
use ia32::cr::Cr3;
use shared::boot_info::BootInfo;

/// Result of hiding guest physical page(s) in `HYPERV` and (when published) `SHADOW` SLAT tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HideOutcome {
    /// `true` iff every requested page was hidden in `HYPERV` and (when published) `SHADOW`.
    pub ok: bool,
    /// `true` iff at least one SLAT leaf PTE was modified (requiring a cross-vCPU SLAT TLB
    /// shootdown via [`crate::slat::hook::cache::flush_all`] even when `ok == false`).
    pub mutated: bool,
}

/// Number of physical frame number bits in 4 KiB SLAT leaf PTEs (`bits [47:12]`).
const PFN_4K_BITS: u32 = 36;

/// Maximum representable 36-bit physical frame number (`0x000F_FFFF_FFFF`) under this port's
/// below-48-bit physical address schema (`docs/PORTING.md` §5 #37, #39).
const PFN_4K_MAX: u64 = (1u64 << PFN_4K_BITS) - 1;

/// Bitmask clearing the 12-bit 4 KiB page offset (`~page_mask`, `0xFFFF_FFFF_FFFF_F000`).
const PAGE_ALIGN_MASK: u64 = !(PAGE_MASK as u64);

/// Maximum number of `u64` page-masked GPAs representable in `HookState.hidden_pages`,
/// bounded by `slab::MAX_RAW_PAGES` (`63 * 4096 / 8 == 32_256` entries).
const MAX_HIDDEN_PAGES: usize = (slab::MAX_RAW_PAGES * PAGE_SIZE) / size_of::<u64>();

/// Minimum non-zero initial capacity for `HookState.hidden_pages` (`16 * 8 == 128` bytes,
/// matching `slab::SIZE_CLASSES[3]`).
const MIN_HIDDEN_CAP: usize = 16;

/// Validates an unmasked physical address for the attachment zero-page cache: nonzero (rejecting
/// `HookState.zero_page_hpa == 0` cache sentinel), 4 KiB-aligned, and representable in this
/// port's declared 36-bit `[47:12]` leaf PFN field (`docs/PORTING.md` §5 #39).
///
/// Rejecting physical address `0` applies solely to the zero-page cache sentinel; physical frame
/// `0` remains valid in SLAT roots, intermediate tables, and ordinary leaf entries. This numeric
/// check does **not** establish mapping provenance, lifetime, or disjoint ownership, which remain
/// caller obligations.
#[inline]
const fn checked_zero_page_pfn(phys: usize) -> Option<u64> {
    if phys == 0 || (phys & PAGE_MASK) != 0 {
        return None;
    }
    let pfn = (phys >> PAGE_SHIFT) as u64;
    if pfn > PFN_4K_MAX {
        return None;
    }
    Some(pfn)
}

/// Computes the `index`-th guest physical address in a `hide` range using the reference's
/// 64-bit unsigned wrapping arithmetic (`gpa + i * page_size`, `hide.cpp:36`).
#[inline]
const fn page_gpa_at(gpa: PhysAddr, index: usize) -> PhysAddr {
    gpa.wrapping_add((index as u64).wrapping_mul(PAGE_SIZE as u64))
}

/// Computes the preferred geometric growth target for `HookState.hidden_pages`, clamped to
/// [`MAX_HIDDEN_PAGES`], or `None` if `required > MAX_HIDDEN_PAGES`.
#[inline]
const fn next_hidden_capacity(current_cap: usize, required: usize) -> Option<usize> {
    if required > MAX_HIDDEN_PAGES {
        return None;
    }
    if required <= current_cap {
        return Some(current_cap);
    }
    let doubled = current_cap.saturating_mul(2);
    let target = if doubled > required {
        doubled
    } else {
        required
    };
    let target = if target < MIN_HIDDEN_CAP {
        MIN_HIDDEN_CAP
    } else {
        target
    };
    let target = if target > MAX_HIDDEN_PAGES {
        MAX_HIDDEN_PAGES
    } else {
        target
    };
    Some(target)
}

const _: () = {
    assert!(size_of::<usize>() == 8);
    assert!(size_of::<PhysAddr>() == 8);
    assert!(size_of::<u64>() == 8);
    assert!(PAGE_SHIFT == 12);
    assert!(PAGE_SIZE == 0x1000);
    assert!(PAGE_MASK == 0x0FFF);
    assert!(PAGE_ALIGN_MASK == 0xFFFF_FFFF_FFFF_F000);
    assert!(PFN_4K_MAX == 0x000F_FFFF_FFFF);
    assert!(MAX_HIDDEN_PAGES == 32_256);
    assert!(MAX_HIDDEN_PAGES * size_of::<u64>() == slab::MAX_RAW_PAGES * PAGE_SIZE);
    assert!(MIN_HIDDEN_CAP * size_of::<u64>() == slab::SIZE_CLASSES[3]);
    assert!(size_of::<AtomicU64>() == 8 && align_of::<AtomicU64>() == 8);
    assert!(size_of::<SlatPte>() == 8 && align_of::<SlatPte>() == 8);

    // Pin zero-page HPA validation boundaries (HPA 0 sentinel, alignment, 36-bit PFN ceiling).
    assert!(checked_zero_page_pfn(0).is_none());
    assert!(checked_zero_page_pfn(1).is_none());
    assert!(checked_zero_page_pfn(PAGE_MASK).is_none());
    assert!(checked_zero_page_pfn(PAGE_SIZE | 1).is_none());
    assert!(matches!(checked_zero_page_pfn(PAGE_SIZE), Some(1)));
    assert!(matches!(
        checked_zero_page_pfn((PFN_4K_MAX as usize) << PAGE_SHIFT),
        Some(0x000F_FFFF_FFFF)
    ));
    assert!(checked_zero_page_pfn(((PFN_4K_MAX + 1) as usize) << PAGE_SHIFT).is_none());
    assert!(checked_zero_page_pfn(((PFN_4K_MAX as usize) << PAGE_SHIFT) | 1).is_none());
    assert!(checked_zero_page_pfn(usize::MAX & !PAGE_MASK).is_none());

    // Pin `SlatPte::set_page_frame_number` mutates ONLY bits `[47:12]` and preserves all other
    // bits (including `[11:0]`, `[51:48]`, and `[63:52]`).
    let mut from_zero_pfn = SlatPte::from_raw(0xFFFF_0000_0000_0FFF);
    assert!(from_zero_pfn.page_frame_number() == 0);
    from_zero_pfn.set_page_frame_number(0x000A_55A5_5AA5);
    assert!(from_zero_pfn.raw() == 0xFFFF_A55A_55AA_5FFF);
    assert!(from_zero_pfn.page_frame_number() == 0x000A_55A5_5AA5);

    let mut cleared = SlatPte::from_raw(0xA55A_FFFF_FFFF_F5A5);
    assert!(cleared.page_frame_number() == 0x000F_FFFF_FFFF);
    cleared.set_page_frame_number(0);
    assert!(cleared.raw() == 0xA55A_0000_0000_05A5);
    assert!(cleared.page_frame_number() == 0);

    let mut hi_48_51 = SlatPte::from_raw(0x000F_0000_0000_0000);
    hi_48_51.set_page_frame_number(0x000F_FFFF_FFFF);
    assert!(hi_48_51.raw() == 0x000F_FFFF_FFFF_F000);

    // Pin hidden-page capacity growth arithmetic and cap ceiling.
    assert!(matches!(next_hidden_capacity(0, 0), Some(0)));
    assert!(matches!(next_hidden_capacity(0, 1), Some(16)));
    assert!(matches!(next_hidden_capacity(0, 20), Some(20)));
    assert!(matches!(next_hidden_capacity(16, 16), Some(16)));
    assert!(matches!(next_hidden_capacity(16, 17), Some(32)));
    assert!(matches!(next_hidden_capacity(20_000, 20_001), Some(32_256)));
    assert!(matches!(next_hidden_capacity(0, 32_256), Some(32_256)));
    assert!(next_hidden_capacity(0, 32_257).is_none());
    assert!(next_hidden_capacity(32_256, 32_257).is_none());
    assert!(next_hidden_capacity(0, usize::MAX).is_none());
};

/// Pre-counts distinct page-masked GPAs in `[gpa, gpa + page_count * PAGE_SIZE)` (mod 2^64) that
/// are not already present in `hidden`, rejecting in `O(1)` when `page_count > MAX_HIDDEN_PAGES`
/// or early-returning `None` if `hidden.len() + new_needed > MAX_HIDDEN_PAGES`.
///
/// Because `MAX_HIDDEN_PAGES == 32_256 < 2^52`, any admitted `page_count <= MAX_HIDDEN_PAGES`
/// produces strictly pairwise-distinct page-masked GPAs within that single call, and any
/// `page_count > MAX_HIDDEN_PAGES` necessarily requires more than `MAX_HIDDEN_PAGES` distinct
/// page positions regardless of existing entries (`docs/PORTING.md` §5 #39).
fn count_new_hidden_pages(
    hidden: &SlabVec<u64>,
    gpa: PhysAddr,
    page_count: usize,
) -> Option<usize> {
    if page_count == 0 {
        return Some(0);
    }
    if page_count > MAX_HIDDEN_PAGES {
        return None;
    }
    let existing = hidden.as_slice();
    let max_new = MAX_HIDDEN_PAGES.checked_sub(existing.len())?;
    let mut new_needed = 0usize;
    for i in 0..page_count {
        let masked = page_gpa_at(gpa, i) & PAGE_ALIGN_MASK;
        if !existing.contains(&masked) {
            new_needed += 1;
            if new_needed > max_new {
                return None;
            }
        }
    }
    Some(new_needed)
}

/// Fallibly ensures `hidden` has room for `new_needed` additional entries before any SLAT
/// mutation, using geometric growth clamped to [`MAX_HIDDEN_PAGES`] with an exact-`required`
/// allocation fallback. Commits the replacement vector only after all existing entries are copied;
/// on failure leaves `hidden` completely unchanged (`docs/PORTING.md` §5 #39).
fn reserve_hidden_pages(hidden: &mut SlabVec<u64>, new_needed: usize) -> bool {
    if new_needed == 0 {
        return true;
    }
    let Some(required) = hidden.len().checked_add(new_needed) else {
        return false;
    };
    if required > MAX_HIDDEN_PAGES {
        return false;
    }
    if required <= hidden.capacity() {
        return true;
    }
    let Some(preferred) = next_hidden_capacity(hidden.capacity(), required) else {
        return false;
    };
    let mut replacement = match SlabVec::with_capacity(preferred) {
        Some(vec) => vec,
        None if preferred > required => match SlabVec::with_capacity(required) {
            Some(vec) => vec,
            None => return false,
        },
        None => return false,
    };
    for &gpa in hidden.as_slice() {
        if replacement.try_push(gpa).is_err() {
            return false;
        }
    }
    *hidden = replacement;
    true
}

/// Acquires or validates the attachment zero page without publishing a freshly allocated page into
/// `state` yet.
///
/// - If `state.zero_page_hpa != 0`, validates the cached HPA via [`checked_zero_page_pfn`] without
///   ever freeing it.
/// - If `state.zero_page_hpa == 0`, allocates one zeroed 4 KiB page via `page::alloc(1)`
///   (`docs/PORTING.md` §5 #9), validates its unmasked physical address from `mem::phys_for_map`
///   (nonzero, 4 KiB-aligned, 36-bit PFN), and frees **only** that still-private page on rejection
///   (`docs/PORTING.md` §5 #39).
/// - On success, returns `(zero_pfn, newly_allocated)` where `newly_allocated` is `Some((ptr, hpa))`
///   iff this call allocated a fresh private page that the caller must either commit into
///   `state.zero_page_hpa` or free before returning.
fn prepare_zero_page(state: &HookState) -> Option<(u64, Option<(NonNull<u8>, PhysAddr)>)> {
    if state.zero_page_hpa != 0 {
        let pfn = checked_zero_page_pfn(state.zero_page_hpa as usize)?;
        return Some((pfn, None));
    }

    let page_ptr = page::alloc(1)?;
    let phys = mem::phys_for_map(page_ptr.as_ptr());
    let Some(pfn) = checked_zero_page_pfn(phys) else {
        // SAFETY: `page_ptr` is a freshly allocated, still-private, exclusively owned 1-page
        // allocation from `page::alloc(1)` that was never published into `state` or any table.
        unsafe { page::free(page_ptr.as_ptr(), 1) };
        return None;
    };

    Some((pfn, Some((page_ptr, phys as PhysAddr))))
}

/// Redirects `page_count` consecutive wrapping 4 KiB pages starting at `gpa` in `root` to
/// `zero_pfn`, preserving all non-PFN leaf bits and performing no implicit SLAT/TLB flush
/// (`hide.cpp:31-44`, `docs/PORTING.md` §5 #11, #36, #37, #39).
///
/// When `track` is `Some(hidden)`, appends each newly hidden page-masked GPA (`page_gpa & !0xFFF`)
/// immediately after its completed leaf write (relying on upfront capacity reservation). Stops on
/// the first null return from [`cr3::find_split_leaf`] and returns `false`; already-published
/// splits and completed leaf writes remain live.
///
/// # Safety
/// - Upholds every [`cr3::find_split_leaf`] precondition for `root` and every accessed `page_gpa`
///   (non-NMI context, lock order below `page::PAGE_MTX`, live identity-mapped 4 KiB-aligned
///   512-entry SLAT tables matching the compiled architecture with compatible raw provenance,
///   initialized/disjoint/round-trip-mapped page allocator when splitting is needed, serialized
///   structural mutation with exclusive software ownership on overwritten large parents, and the
///   separate §5 #36 vs §5 #11/#37 hardware boundaries).
/// - Whenever `find_split_leaf` returns a non-null `*mut SlatPte`, that 8-byte-aligned leaf slot
///   must be live, initialized, and exclusively software-owned (no concurrent Rust or external
///   software readers/writers and no conflicting Rust `&`/`&mut` references) with compatible raw
///   read/write provenance.
/// - Committing the updated leaf `SlatPte` with an aligned `AtomicU64` `Release` store is **not**
///   authorized by §5 #36's read-only snapshot assumption: caller must separately establish either
///   hardware page-walker / A/D-updater quiescence on that PTE or all architectural x86-64
///   conditions required for in-place live leaf-PTE updates (memory type/alignment, tolerance of
///   overwritten concurrent hardware A/D bits, and caller-managed SLAT/TLB cache synchronization).
///   An atomic store does **not** establish hardware A/D preservation, hardware quiescence, remote
///   SLAT/TLB cache invalidation, or live reclamation.
unsafe fn hide_in_root(
    root: Cr3,
    gpa: PhysAddr,
    page_count: usize,
    zero_pfn: u64,
    mut track: Option<&mut SlabVec<u64>>,
) -> HideOutcome {
    let mut mutated = false;
    for i in 0..page_count {
        let page_gpa = page_gpa_at(gpa, i);
        // SAFETY: Caller upholds all `slat::cr3::find_split_leaf` preconditions for `root` and
        // `page_gpa`.
        let pte = unsafe { cr3::find_split_leaf(root, page_gpa) };
        if pte.is_null() {
            return HideOutcome { ok: false, mutated };
        }

        // SAFETY: `pte` is non-null, 8-byte-aligned, live, initialized, and exclusively
        // software-owned with compatible raw read/write provenance; snapshot once by value via
        // volatile load without forming `&` or `&mut` to live page-table memory
        // (`docs/PORTING.md` §5 #11, #36, #39).
        let mut entry = unsafe { pte.read_volatile() };
        entry.set_page_frame_number(zero_pfn);

        // SAFETY: `pte` is non-null, 8-byte-aligned, live, and exclusively software-owned with
        // compatible raw write provenance; `SlatPte` is `#[repr(transparent)]` over `u64`
        // (8-byte size/align matching `AtomicU64`). Caller upholds the separate live-leaf
        // hardware-reader/updater and cache-synchronization boundary (`docs/PORTING.md` §5 #11,
        // #37, #39).
        unsafe {
            AtomicU64::from_ptr(pte.cast::<u64>()).store(entry.raw(), Ordering::Release);
        }
        mutated = true;

        if let Some(hidden) = track.as_mut() {
            let masked = page_gpa & PAGE_ALIGN_MASK;
            if !hidden.as_slice().contains(&masked) {
                let pushed = hidden.try_push(masked);
                debug_assert!(
                    pushed.is_ok(),
                    "pre-reserved hidden_pages capacity must accommodate newly hidden GPA"
                );
                let _ = pushed;
            }
        }
    }

    HideOutcome { ok: true, mutated }
}

/// Core hide implementation operating on an already-locked `&mut HookState` and parameterized only
/// over the `HYPERV` and `SHADOW` root getters (`hide.cpp:53-72`, `docs/PORTING.md` §5 #39).
///
/// Preserves exact reference evaluation order:
/// 1. When `track && page_count > 0`, pre-counts missing distinct GPAs and enforces the
///    `MAX_HIDDEN_PAGES` cap before any allocation or root query.
/// 2. Ensures/validates the zero page (keeping a freshly allocated page private during tracking
///    reservation so reservation OOM releases only that uncommitted private page).
/// 3. Commits a valid newly allocated zero page into `state.zero_page_hpa` before walking tables.
/// 4. Queries `read_hyperv()` and processes all `page_count` pages in `HYPERV` (always processed,
///    including raw `Cr3(0)`). On failure, returns `false` without querying `read_shadow()`.
/// 5. Only after `HYPERV` succeeds for all `page_count` pages, queries `read_shadow()` and, when
///    `shadow.raw() != 0`, processes all `page_count` pages in `SHADOW` (retaining `hidden_pages`
///    entries recorded during `HYPERV` even if `SHADOW` fails).
///
/// # Safety
/// - `state` must be exclusively locked under `HOOKS.write()` (or an exclusive quiescent test
///   state), outside NMI context, with no locks held at level `>= 3` (`logs::STATE`,
///   `slab::BUCKETS`, `page::PAGE_MTX`).
/// - Caller must not execute concurrently with `slat::cr3::init_shadow()`.
/// - Whenever `page_count > 0`, the `HYPERV` root returned by `read_hyperv` and (when nonzero)
///   the `SHADOW` root returned by `read_shadow` must uphold all [`hide_in_root`] preconditions for
///   every page in `[gpa, gpa + page_count * PAGE_SIZE)` (mod 2^64).
/// - `mem::alloc::page` must be initialized with valid identity-map provenance for any zero-page
///   allocation, `hidden_pages` allocation, or SLAT split.
unsafe fn hide_in_state<FHyperv, FShadow>(
    state: &mut HookState,
    read_hyperv: FHyperv,
    read_shadow: FShadow,
    gpa: PhysAddr,
    page_count: usize,
    track: bool,
) -> HideOutcome
where
    FHyperv: FnOnce() -> Cr3,
    FShadow: FnOnce() -> Cr3,
{
    let new_needed = if track && page_count > 0 {
        let Some(needed) = count_new_hidden_pages(&state.hidden_pages, gpa, page_count) else {
            return HideOutcome {
                ok: false,
                mutated: false,
            };
        };
        needed
    } else {
        0
    };

    let Some((zero_pfn, new_zero_page)) = prepare_zero_page(state) else {
        return HideOutcome {
            ok: false,
            mutated: false,
        };
    };

    if track && new_needed > 0 && !reserve_hidden_pages(&mut state.hidden_pages, new_needed) {
        if let Some((page_ptr, _)) = new_zero_page {
            // SAFETY: `page_ptr` is a freshly allocated, still-private, uncommitted 1-page
            // allocation from `page::alloc(1)` that was never published into `state` or any SLAT
            // table (`docs/PORTING.md` §5 #39).
            unsafe { page::free(page_ptr.as_ptr(), 1) };
        }
        return HideOutcome {
            ok: false,
            mutated: false,
        };
    }

    if let Some((_, hpa)) = new_zero_page {
        state.zero_page_hpa = hpa;
    }

    let hyperv_cr3 = read_hyperv();
    let track_vec = if track {
        Some(&mut state.hidden_pages)
    } else {
        None
    };
    // SAFETY: Caller upholds all `hide_in_root` preconditions for `hyperv_cr3` and `gpa`.
    let hv = unsafe { hide_in_root(hyperv_cr3, gpa, page_count, zero_pfn, track_vec) };
    if !hv.ok {
        return hv;
    }

    // Query `SHADOW` strictly after `HYPERV` completes all `page_count` pages (`hide.cpp:63-69`,
    // `docs/PORTING.md` §5 #39). Skip `SHADOW` only on its raw `0` unpublished sentinel.
    let shadow_cr3 = read_shadow();
    if shadow_cr3.raw() != 0 {
        // SAFETY: Caller upholds all `hide_in_root` preconditions for nonzero `shadow_cr3`.
        let sh = unsafe { hide_in_root(shadow_cr3, gpa, page_count, zero_pfn, None) };
        return HideOutcome {
            ok: sh.ok,
            mutated: hv.mutated || sh.mutated,
        };
    }

    hv
}

/// Core arbitrary-range hide acquiring `hooks.write()` once (`hide.cpp:53-72`).
///
/// # Safety
/// Caller must not already hold `hooks` or any lock at level `>= 3`, must not execute in NMI
/// context, and must uphold all [`hide_in_state`] preconditions.
unsafe fn hide_with<FHyperv, FShadow>(
    hooks: &HooksLock,
    read_hyperv: FHyperv,
    read_shadow: FShadow,
    gpa: PhysAddr,
    page_count: usize,
) -> HideOutcome
where
    FHyperv: FnOnce() -> Cr3,
    FShadow: FnOnce() -> Cr3,
{
    let mut state = hooks.write();
    // SAFETY: `hooks.write()` is held exclusively (Lock Level 2); caller upholds all
    // `hide_in_state` preconditions.
    unsafe { hide_in_state(&mut state, read_hyperv, read_shadow, gpa, page_count, true) }
}

/// Core declared-heap hide acquiring `hooks.write()` once without duplicating entries into
/// `HookState.hidden_pages` (`hide.cpp:74-77`, `docs/PORTING.md` §5 #10, #39).
///
/// # Safety
/// Checked-empty exemption: when `HookState.heap_pages == 0`, returns
/// `HideOutcome { ok: false, mutated: false }` immediately without allocating or invoking
/// `read_hyperv`/`read_shadow`. When `heap_pages > 0`, caller must uphold all [`hide_in_state`]
/// preconditions for `(heap_gpa, heap_pages)` and keep the declared heap range stable while
/// hidden. In all cases, caller must not already hold `hooks` or any lock at level `>= 3` and
/// must not execute in NMI context.
unsafe fn hide_heap_with<FHyperv, FShadow>(
    hooks: &HooksLock,
    read_hyperv: FHyperv,
    read_shadow: FShadow,
) -> HideOutcome
where
    FHyperv: FnOnce() -> Cr3,
    FShadow: FnOnce() -> Cr3,
{
    let mut state = hooks.write();
    let heap_pages = state.heap_pages;
    if heap_pages == 0 {
        return HideOutcome {
            ok: false,
            mutated: false,
        };
    }
    let heap_gpa = state.heap_gpa;
    // SAFETY: `hooks.write()` is held exclusively (Lock Level 2); caller upholds all
    // `hide_in_state` preconditions for the declared heap range `(heap_gpa, heap_pages)`.
    unsafe {
        hide_in_state(
            &mut state,
            read_hyperv,
            read_shadow,
            heap_gpa,
            heap_pages,
            false,
        )
    }
}

/// Records the attachment heap guest physical base and whole-page count
/// (`bi.heap_range.size / PAGE_SIZE`) into [`HOOKS`] (`hide.cpp:47-51`).
///
/// Setup-only: executes during single-threaded attachment initialization (`entry_point` ->
/// `slat::hook::init`) before any [`hide_heap`] or future merge operation relies on the declared
/// heap range. The declared heap range must remain stable while hidden (`docs/PORTING.md` §5 #39).
///
/// Acquires `HOOKS.write()` once (Lock Level 2); must **never** be called from NMI context or
/// while already holding `HOOKS` or a higher-numbered lock. Performs no allocations and leaves
/// `zero_page_hpa`, `hidden_pages`, and `list` untouched.
pub fn init_hide(bi: &BootInfo) {
    let mut state = HOOKS.write();
    state.heap_gpa = bi.heap_range.base as PhysAddr;
    state.heap_pages = bi.heap_range.size / PAGE_SIZE;
}

/// Points `page_count` consecutive wrapping 4 KiB guest physical pages starting at `gpa` at the
/// attachment's zero page in `slat::cr3::HYPERV` and, when nonzero, `slat::cr3::SHADOW`, durably
/// recording completed page-masked GPAs in `HookState.hidden_pages` (`hide.cpp:53-72`,
/// `docs/PORTING.md` §5 #10, #39).
///
/// - `page_count == 0` still ensures/validates the zero page and returns `true` without allocating
///   `hidden_pages` or walking any SLAT table.
/// - `page_count > 0` pre-validates deduplicated capacity against `SlabVec<u64>`'s 32,256-entry
///   hard ceiling and reserves tracking storage before any PTE write. On mid-range `HYPERV`
///   failure, already-published splits and completed leaf writes remain live and the completed
///   prefix is retained in `hidden_pages`; on `SHADOW` failure, all `HYPERV`-modified GPAs remain
///   retained in `hidden_pages`.
/// - Performs **no** implicit SLAT/TLB cache flush.
///
/// # Concurrency & Lock Order (`docs/PORTING.md` §4, §5 #39)
/// - Must **never** be called from NMI context (acquires `HOOKS.write()` at Lock Level 2 and may
///   reach `slab::BUCKETS` at Lock Level 4 and `page::PAGE_MTX` at Lock Level 5).
/// - Caller must **not** already hold `HOOKS` or any lock at level `>= 3`; holding `SHADOW_MTX`
///   (Lock Level 1) outer is permitted.
/// - Caller must **not** execute this function concurrently with `slat::cr3::init_shadow()`.
/// - Holding `HOOKS.write()` serializes attachment-level hook/hide mutations only; it does **not**
///   quiesce Hyper-V, peer processors, external software writers, or hardware page-table walkers.
///
/// # Safety
/// - `slat::cr3::init()` must have completed (happens-before this call) so `slat::cr3::hyperv()`
///   holds a valid, live, identity-mapped SLAT root matching the compiled architecture (raw `0`
///   can be a valid AMD `nested_cr3` and does not prove initialization occurred). Whenever
///   `slat::cr3::shadow()` is nonzero, it must likewise hold a valid, live, identity-mapped SLAT
///   root matching the compiled architecture.
/// - Caller must uphold every [`cr3::find_split_leaf`] and live leaf-PTE update precondition on
///   both `HYPERV` and (when nonzero) `SHADOW`: live 4 KiB-aligned 512-entry tables with
///   compatible raw provenance, initialized/disjoint/round-trip-mapped `mem::alloc::page`,
///   exclusive software ownership of overwritten split parents and leaf `SlatPte` slots, and the
///   separate `docs/PORTING.md` §5 #36 (read-only snapshots) vs §5 #11/#37/#39 (aligned 64-bit
///   `Release` publication, hardware walker/A-D quiescence or architectural tolerances, and
///   caller-managed SLAT/TLB cache synchronization) boundaries.
#[must_use]
pub unsafe fn hide(gpa: PhysAddr, page_count: usize) -> HideOutcome {
    // SAFETY: Caller upholds all non-NMI, lock-hierarchy, `cr3::init()` happens-before,
    // `init_shadow()` non-concurrency, live SLAT mapping, allocator, exclusive software ownership,
    // and §5 #11 / #36 / #37 / #39 preconditions.
    unsafe { hide_with(&HOOKS, cr3::hyperv, cr3::shadow, gpa, page_count) }
}

/// Hides the declared attachment heap range `(heap_gpa, heap_pages)` set by [`init_hide`] in
/// `slat::cr3::HYPERV` and, when nonzero, `slat::cr3::SHADOW` (`hide.cpp:74-77`,
/// `docs/PORTING.md` §5 #10, #39).
///
/// Uses the separately recorded stable heap range (`HookState.{heap_gpa, heap_pages}`) instead of
/// duplicating entries into `HookState.hidden_pages`. Returns `false` immediately without
/// allocating or reading SLAT roots when `heap_pages == 0`. Performs **no** implicit SLAT/TLB
/// cache flush.
///
/// # Concurrency & Lock Order (`docs/PORTING.md` §4, §5 #39)
/// - Must **never** be called from NMI context (acquires `HOOKS.write()` at Lock Level 2 and may
///   reach `page::PAGE_MTX` at Lock Level 5 when `heap_pages > 0`).
/// - Caller must **not** already hold `HOOKS` or any lock at level `>= 3`; holding `SHADOW_MTX`
///   (Lock Level 1) outer (such as inside `ensure_shadow`) is permitted.
/// - When `heap_pages > 0`, caller must **not** execute concurrently with `slat::cr3::init_shadow()`.
///
/// # Safety
/// - **Checked-empty exemption:** When `HookState.heap_pages == 0`, this function returns `false`
///   immediately under `HOOKS.write()` without allocating or accessing `slat::cr3::hyperv()`,
///   `slat::cr3::shadow()`, or any SLAT table.
/// - When `HookState.heap_pages > 0`, caller must uphold all [`hide`] safety preconditions for the
///   declared `(heap_gpa, heap_pages)` range and keep that declared heap range stable while hidden.
#[must_use]
pub unsafe fn hide_heap() -> HideOutcome {
    // SAFETY: Under the checked-empty exemption (`heap_pages == 0`), returns
    // `HideOutcome { ok: false, mutated: false }` without allocating or reading roots/tables.
    // When `heap_pages > 0`, caller upholds all non-NMI, lock-hierarchy, `cr3::init()`
    // happens-before, `init_shadow()` non-concurrency, stable heap range, live SLAT mapping,
    // allocator, exclusive software ownership, and §5 #11 / #36 / #37 / #39 preconditions.
    unsafe { hide_heap_with(&HOOKS, cr3::hyperv, cr3::shadow) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::defs::{LARGE_PAGE_1GB_SHIFT, LARGE_PAGE_SHIFT, PAGING_ENTRY_COUNT, VirtAddr};
    use crate::mem::alloc::page::test_support::with_reserved;
    use crate::mem::map::test_override::{self, with_identity_map};
    use crate::mem::{map_phys, pfn_for_map};
    use core::cell::RefCell;
    use core::sync::atomic::{AtomicBool, AtomicUsize};
    use shared::boot_info::PhysRange;
    use shared::heap::HVA_HEAP_PAGE_COUNT;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::vec::Vec;

    const MASK_4KB_PFN_IN_RAW: u64 = 0x0000_FFFF_FFFF_F000;
    const BIT_LARGE_PAGE: u64 = 1u64 << 7;

    #[cfg(feature = "intel")]
    const NONLEAF_TABLE_FLAGS: u64 = 0x0000_0000_0000_0407; // R | W | X | UserModeExec
    #[cfg(feature = "amd")]
    const NONLEAF_TABLE_FLAGS: u64 = 0x0000_0000_0000_0007; // Present | Write | Supervisor

    #[cfg(feature = "intel")]
    const LEAF_DIRTY_ATTRS: u64 = 0x920A_0000_0000_0777; // R|W|X|MT=6|IPAT|A|D|U-exec|[51:48]=0xA|VGP|SSS|SVE
    #[cfg(feature = "amd")]
    const LEAF_DIRTY_ATTRS: u64 = 0xA55A_0000_0000_0FFF; // P|W|U|PWT|PCD|A|D|PAT|G|ign|restart|[51:48]=0xA|ign2|PKEY|XD

    #[cfg(feature = "intel")]
    const LEAF_ALT_PRESENT_ATTRS: u64 = 0x0000_0000_0000_0004; // Execute-only EPT leaf (R=0, W=0, X=1)
    #[cfg(feature = "amd")]
    const LEAF_ALT_PRESENT_ATTRS: u64 = 0x8000_0000_0000_0001; // Present RO + NX NPT leaf

    #[cfg(feature = "intel")]
    const LEAF_NONPRESENT_ATTRS: u64 = 0x8005_0000_0000_0370; // R=W=X=0 with preserved non-PFN bits
    #[cfg(feature = "amd")]
    const LEAF_NONPRESENT_ATTRS: u64 = 0x8005_0000_0000_0006; // P=0 with Write|User|XD bits set

    #[cfg(feature = "intel")]
    const LARGE_ATTRS: u64 = 0x8000_0000_0000_0437 | BIT_LARGE_PAGE; // R|W|X|MT=6|large|U-exec|SVE
    #[cfg(feature = "amd")]
    const LARGE_ATTRS: u64 = 0x8000_0000_0000_0007 | BIT_LARGE_PAGE; // P|W|U|large|XD

    #[cfg(feature = "intel")]
    const NONZERO_CR3_FLAGS: u64 = 0x0000_0000_0000_001E; // WB + 4-level walk length (3 << 3)
    #[cfg(feature = "amd")]
    const NONZERO_CR3_FLAGS: u64 = 0x0000_0000_0000_0008; // PWT

    #[cfg(miri)]
    const MAX_WAIT_YIELDS: usize = 20_000;
    #[cfg(not(miri))]
    const MAX_WAIT_YIELDS: usize = 10_000_000;
    const POST_FINISH_GRACE_YIELDS: usize = 1024;

    fn assert_hooks_clean() {
        let state = HOOKS.read();
        assert!(state.list.is_empty());
        assert_eq!(state.zero_page_hpa, 0);
        assert_eq!(state.heap_gpa, 0);
        assert_eq!(state.heap_pages, 0);
        assert!(state.hidden_pages.is_empty());
        assert_eq!(state.hidden_pages.capacity(), 0);
        assert!(state.split_exec_grants.is_empty());
        assert_eq!(state.split_exec_grants.capacity(), 0);
        assert!(state.retired_pts.is_empty());
        drop(state);
        assert_eq!(HOOKS.active_hook_count(), 0);
        assert_eq!(HOOKS.retired_pt_count(), 0);
    }

    fn assert_hooks_unlocked() {
        // Probe read and write availability in separate scopes so a temporary guard never masks
        // the conflicting lock check (`AGENTS.md` §4.11).
        {
            assert!(HOOKS.try_read().is_some(), "HOOKS must be read-acquirable");
        }
        {
            assert!(
                HOOKS.try_write().is_some(),
                "HOOKS must be write-acquirable"
            );
        }
    }

    struct HooksResetGuard;
    impl Drop for HooksResetGuard {
        fn drop(&mut self) {
            let mut state = HOOKS.write();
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
                // Relaxed-only abort flag wakes peers on unwind without introducing a second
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

    /// Runs `f` inside a serialized 32 MiB arena with `usable_pages` free allocator pages at
    /// `[reserved..HVA_HEAP_PAGE_COUNT)` and `0..reserved` reserved for synthetic SLAT tables,
    /// installing `HooksResetGuard` inside the arena scope so `HOOKS` releases all slab/page
    /// backing strictly before arena teardown.
    ///
    /// # Safety
    /// - No code outside this serialized fixture may concurrently initialize or access the page or
    ///   slab allocators, `HOOKS`, or this thread's identity-map override.
    /// - No allocation, `SlabVec`, raw pointer, or reference derived from `arena_base` may escape
    ///   `f`, whether `f` returns normally or unwinds.
    /// - All worker threads spawned by `f` must be joined before `f` exits or unwinds.
    /// - No pointer derived from `arena_base` may be dereferenced outside the 32 MiB arena.
    unsafe fn with_hide_arena(usable_pages: usize, f: impl FnOnce(*mut u8, usize)) {
        assert!(
            usable_pages <= HVA_HEAP_PAGE_COUNT,
            "usable_pages must be <= {HVA_HEAP_PAGE_COUNT}"
        );
        assert!(
            test_override::base().is_none(),
            "identity-map override must be clean before entering hide arena"
        );

        let reserved = HVA_HEAP_PAGE_COUNT - usable_pages;
        let run = || {
            assert!(
                test_override::base().is_none(),
                "identity-map override must be clean on entry"
            );
            assert_hooks_clean();
            assert_hooks_unlocked();
            assert_eq!(page::free_count(), usable_pages);

            {
                let _hooks_guard = HooksResetGuard;
                if usable_pages == 0 {
                    f(core::ptr::null_mut(), reserved);
                } else {
                    let probe = page::alloc(1).expect("probe page must allocate from usable tail");
                    assert_eq!(page::index_of(probe.as_ptr()), Some(reserved));
                    // SAFETY: `probe` came from the single contiguous `ARENA_SIZE` allocation at
                    // page index `reserved`, so subtracting `reserved * PAGE_SIZE` lands at byte 0
                    // with provenance covering the entire 32 MiB arena.
                    let arena_base = unsafe { probe.as_ptr().sub(reserved * PAGE_SIZE) };
                    // SAFETY: `probe` is the exact 1-page allocation acquired above with no live
                    // aliases.
                    unsafe { page::free(probe.as_ptr(), 1) };
                    assert_eq!(page::free_count(), usable_pages);

                    // SAFETY: `arena_base` is non-null, 4 KiB-aligned, covers `ARENA_SIZE` zeroed
                    // bytes, remains live for the full closure, and caller upholds no-escape /
                    // quiescence / thread-join / mapping-bounds invariants across normal return and
                    // panic unwind.
                    unsafe {
                        with_identity_map(arena_base, || {
                            assert_eq!(pfn_for_map(arena_base), 0);
                            assert_eq!(map_phys::<u8>(0), arena_base);
                            f(arena_base, reserved);
                        });
                    }
                    assert!(
                        test_override::base().is_none(),
                        "identity-map override must be restored on exit"
                    );
                }
            }
            assert_hooks_clean();
            assert_hooks_unlocked();
        };
        // SAFETY: Caller upholds the serialized no-escape, quiescence, thread-join, and mapping
        // contract across normal return and panic unwind.
        unsafe { with_reserved(reserved, run) };
    }

    fn make_table_entry(child_frame: usize) -> u64 {
        ((child_frame as u64) << PAGE_SHIFT) | NONLEAF_TABLE_FLAGS
    }

    fn make_cr3(pml4_frame: usize, flags: u64) -> Cr3 {
        let mut cr3 = Cr3::from_raw(flags);
        cr3.set_address_of_page_directory(pml4_frame as u64);
        cr3
    }

    /// Minimal synthetic 4-level SLAT builder over the reserved carrier prefix `0..carrier_limit`.
    ///
    /// Table carriers occupy strictly `0..carrier_limit` (disjoint from `page::alloc` pages at
    /// `carrier_limit..HVA_HEAP_PAGE_COUNT` and disjoint from target data PFNs above
    /// `HVA_HEAP_PAGE_COUNT`). Asserts empty slots before installing large leaves and refuses to
    /// descend through an existing large leaf as a child-table pointer (`AGENTS.md` §4.11).
    struct TableCarrierPool {
        next_frame: usize,
        limit: usize,
    }

    impl TableCarrierPool {
        fn new(limit: usize) -> Self {
            assert!(limit <= HVA_HEAP_PAGE_COUNT);
            Self {
                next_frame: 0,
                limit,
            }
        }

        fn alloc_frame(&mut self) -> usize {
            assert!(
                self.next_frame < self.limit,
                "synthetic table carrier pool exhausted"
            );
            let frame = self.next_frame;
            self.next_frame += 1;
            // SAFETY: `frame < limit <= HVA_HEAP_PAGE_COUNT` inside the live 32 MiB mapped arena.
            unsafe {
                map_phys::<u8>(frame * PAGE_SIZE).write_bytes(0, PAGE_SIZE);
            }
            frame
        }

        unsafe fn read_word(frame: usize, idx: usize) -> u64 {
            assert!(frame < HVA_HEAP_PAGE_COUNT && idx < PAGING_ENTRY_COUNT);
            // SAFETY: `frame` and `idx` stay strictly inside the mapped 32 MiB arena.
            unsafe { map_phys::<u64>(frame * PAGE_SIZE).add(idx).read_volatile() }
        }

        unsafe fn write_word(frame: usize, idx: usize, val: u64) {
            assert!(frame < HVA_HEAP_PAGE_COUNT && idx < PAGING_ENTRY_COUNT);
            // SAFETY: `frame` and `idx` stay strictly inside the mapped 32 MiB arena.
            unsafe {
                map_phys::<u64>(frame * PAGE_SIZE)
                    .add(idx)
                    .write_volatile(val);
            }
        }

        /// Ensures non-leaf intermediate table at `parent[idx]` exists (allocating if 0) and
        /// rejects descending into an existing large leaf.
        unsafe fn ensure_child_table(
            &mut self,
            parent_frame: usize,
            idx: usize,
            can_be_large: bool,
        ) -> usize {
            // SAFETY: Caller keeps frames inside the mapped arena.
            let raw = unsafe { Self::read_word(parent_frame, idx) };
            if raw == 0 {
                let child = self.alloc_frame();
                // SAFETY: `parent_frame` and `idx` are in bounds.
                unsafe { Self::write_word(parent_frame, idx, make_table_entry(child)) };
                return child;
            }
            if can_be_large {
                assert_eq!(
                    raw & BIT_LARGE_PAGE,
                    0,
                    "refusing to interpret existing large leaf {raw:#x} as child table pointer"
                );
            }
            ((raw & MASK_4KB_PFN_IN_RAW) >> PAGE_SHIFT) as usize
        }

        /// Installs a 4 KiB leaf with exact raw value `leaf_raw` at `gpa`, returning `(pt_frame, pte_idx)`.
        unsafe fn map_4kb(&mut self, pml4: usize, gpa: PhysAddr, leaf_raw: u64) -> (usize, usize) {
            let va = VirtAddr(gpa);
            // SAFETY: All frames remain inside the live 32 MiB mapped arena.
            unsafe {
                let pdpt = self.ensure_child_table(pml4, va.pml4e(), false);
                let pd = self.ensure_child_table(pdpt, va.pdpte(), true);
                let pt = self.ensure_child_table(pd, va.pde(), true);
                Self::write_word(pt, va.pte(), leaf_raw);
                (pt, va.pte())
            }
        }

        /// Installs a 2 MiB large leaf at `gpa` (asserting the PDE slot is empty first), returning
        /// `(pd_frame, pde_idx)`.
        unsafe fn map_2mb(
            &mut self,
            pml4: usize,
            gpa: PhysAddr,
            target_2mb_pfn: u64,
            attrs: u64,
        ) -> (usize, usize) {
            assert_ne!(attrs & BIT_LARGE_PAGE, 0, "2 MiB leaf must set large bit");
            assert_eq!(
                target_2mb_pfn & !((1u64 << 27) - 1),
                0,
                "2 MiB PFN must fit 27 bits"
            );
            let va = VirtAddr(gpa);
            // SAFETY: All frames remain inside the live 32 MiB mapped arena.
            unsafe {
                let pdpt = self.ensure_child_table(pml4, va.pml4e(), false);
                let pd = self.ensure_child_table(pdpt, va.pdpte(), true);
                assert_eq!(
                    Self::read_word(pd, va.pde()),
                    0,
                    "PDE slot must be empty before installing 2 MiB large leaf"
                );
                let raw = attrs | (target_2mb_pfn << LARGE_PAGE_SHIFT);
                Self::write_word(pd, va.pde(), raw);
                (pd, va.pde())
            }
        }

        /// Installs a 1 GiB large leaf at `gpa` (asserting the PDPTE slot is empty first),
        /// returning `(pdpt_frame, pdpte_idx)`.
        unsafe fn map_1gb(
            &mut self,
            pml4: usize,
            gpa: PhysAddr,
            target_1gb_pfn: u64,
            attrs: u64,
        ) -> (usize, usize) {
            assert_ne!(attrs & BIT_LARGE_PAGE, 0, "1 GiB leaf must set large bit");
            assert_eq!(
                target_1gb_pfn & !((1u64 << 18) - 1),
                0,
                "1 GiB PFN must fit 18 bits"
            );
            let va = VirtAddr(gpa);
            // SAFETY: All frames remain inside the live 32 MiB mapped arena.
            unsafe {
                let pdpt = self.ensure_child_table(pml4, va.pml4e(), false);
                assert_eq!(
                    Self::read_word(pdpt, va.pdpte()),
                    0,
                    "PDPTE slot must be empty before installing 1 GiB large leaf"
                );
                let raw = attrs | (target_1gb_pfn << LARGE_PAGE_1GB_SHIFT);
                Self::write_word(pdpt, va.pdpte(), raw);
                (pdpt, va.pdpte())
            }
        }

        /// Reads the 4 KiB leaf raw word at `gpa` assuming a 4-level non-large path exists.
        unsafe fn read_4kb_leaf(pml4: usize, gpa: PhysAddr) -> u64 {
            let va = VirtAddr(gpa);
            // SAFETY: Caller guarantees valid 4-level path inside the live 32 MiB arena.
            unsafe {
                let pml4e = Self::read_word(pml4, va.pml4e());
                let pdpt = ((pml4e & MASK_4KB_PFN_IN_RAW) >> PAGE_SHIFT) as usize;
                let pdpte = Self::read_word(pdpt, va.pdpte());
                assert_eq!(pdpte & BIT_LARGE_PAGE, 0, "expected split non-large PDPTE");
                let pd = ((pdpte & MASK_4KB_PFN_IN_RAW) >> PAGE_SHIFT) as usize;
                let pde = Self::read_word(pd, va.pde());
                assert_eq!(pde & BIT_LARGE_PAGE, 0, "expected split non-large PDE");
                let pt = ((pde & MASK_4KB_PFN_IN_RAW) >> PAGE_SHIFT) as usize;
                Self::read_word(pt, va.pte())
            }
        }
    }

    #[test]
    fn const_and_private_validation_witnesses() {
        // Explicit runtime coverage of boundary cases that cannot arise through the 4 KiB-aligned
        // allocator + aligned identity-map override (e.g., misaligned physical addresses and exact
        // `1 << 48` 36-bit PFN boundary).
        assert_eq!(MAX_HIDDEN_PAGES, 32_256);
        assert_eq!(checked_zero_page_pfn(0), None);
        assert_eq!(checked_zero_page_pfn(1), None);
        assert_eq!(checked_zero_page_pfn(0xFFF), None);
        assert_eq!(checked_zero_page_pfn(PAGE_SIZE + 8), None);
        assert_eq!(checked_zero_page_pfn(PAGE_SIZE), Some(1));
        assert_eq!(
            checked_zero_page_pfn((PFN_4K_MAX as usize) << PAGE_SHIFT),
            Some(PFN_4K_MAX)
        );
        assert_eq!(
            checked_zero_page_pfn(((PFN_4K_MAX + 1) as usize) << PAGE_SHIFT),
            None
        );
        assert_eq!(
            checked_zero_page_pfn(((PFN_4K_MAX as usize) << PAGE_SHIFT) | 0x800),
            None
        );
        assert_eq!(checked_zero_page_pfn(usize::MAX), None);

        // Cap & geometric growth arithmetic across boundaries without allocating 32,256 entries.
        assert_eq!(next_hidden_capacity(0, 0), Some(0));
        assert_eq!(next_hidden_capacity(0, 1), Some(MIN_HIDDEN_CAP));
        assert_eq!(next_hidden_capacity(0, 17), Some(17));
        assert_eq!(next_hidden_capacity(16, 17), Some(32));
        assert_eq!(next_hidden_capacity(16_384, 16_385), Some(MAX_HIDDEN_PAGES));
        assert_eq!(next_hidden_capacity(32_256, 32_256), Some(MAX_HIDDEN_PAGES));
        assert_eq!(next_hidden_capacity(32_256, 32_257), None);
        assert_eq!(next_hidden_capacity(0, MAX_HIDDEN_PAGES + 1), None);
        assert_eq!(next_hidden_capacity(0, usize::MAX), None);

        // Unsigned wrapping page-address stepping (`hide.cpp:36`).
        assert_eq!(page_gpa_at(0x1234, 0), 0x1234);
        assert_eq!(page_gpa_at(0x1234, 3), 0x4234);
        assert_eq!(page_gpa_at(u64::MAX - 0x0555, 0), 0xFFFF_FFFF_FFFF_FAAA);
        assert_eq!(page_gpa_at(u64::MAX - 0x0555, 1), 0x0000_0000_0000_0AAA);

        // Exact non-PFN bit preservation on `SlatPte`.
        let mut pte = SlatPte::from_raw(LEAF_DIRTY_ATTRS | (0x0003_4567_89ABu64 << PAGE_SHIFT));
        pte.set_page_frame_number(0x000F_0F0F_0F0Fu64);
        assert_eq!(
            pte.raw(),
            LEAF_DIRTY_ATTRS | (0x000F_0F0F_0F0Fu64 << PAGE_SHIFT)
        );
    }

    #[test]
    fn init_hide_floors_heap_pages_and_empty_hide_heap_returns_false_without_allocating() {
        let run = |_arena: *mut u8, _reserved: usize| {
            let initial_free = page::free_count();
            assert_eq!(initial_free, 64);

            // Real public `hide_heap()` on clean state (`heap_pages == 0`): checked-empty
            // exemption returns `ok: false, mutated: false` without allocating or reading roots.
            // SAFETY: `HookState.heap_pages == 0`, invoking the checked-empty exemption outside
            // NMI context with no locks held.
            assert_eq!(
                unsafe { hide_heap() },
                HideOutcome {
                    ok: false,
                    mutated: false
                }
            );
            assert_eq!(page::free_count(), initial_free);
            assert_hooks_unlocked();
            assert_hooks_clean();

            // `init_hide` floors `size / PAGE_SIZE` (`PAGE_SIZE - 1` -> 0 pages).
            let mut bi = BootInfo::default();
            bi.heap_range = PhysRange {
                base: 0x0010_0000,
                size: PAGE_SIZE - 1,
            };
            init_hide(&bi);
            assert_hooks_unlocked();
            {
                let state = HOOKS.read();
                assert_eq!(state.heap_gpa, 0x0010_0000);
                assert_eq!(state.heap_pages, 0);
                assert_eq!(state.zero_page_hpa, 0);
                assert!(state.hidden_pages.is_empty());
                assert_eq!(state.hidden_pages.capacity(), 0);
            }
            assert_eq!(page::free_count(), initial_free);

            // Real public `hide_heap()` still hits checked-empty exemption when floored to 0.
            // SAFETY: `HookState.heap_pages == 0` (checked-empty exemption), outside NMI context.
            assert_eq!(
                unsafe { hide_heap() },
                HideOutcome {
                    ok: false,
                    mutated: false
                }
            );
            assert_eq!(page::free_count(), initial_free);
            assert_hooks_unlocked();

            // Verify `hide_heap_with` invokes neither root getter when `heap_pages == 0`.
            let mut hv_calls = 0usize;
            let mut sh_calls = 0usize;
            // SAFETY: `heap_pages == 0` checked-empty exemption; no locks held, outside NMI.
            let out = unsafe {
                hide_heap_with(
                    &HOOKS,
                    || {
                        hv_calls += 1;
                        Cr3::from_raw(0)
                    },
                    || {
                        sh_calls += 1;
                        Cr3::from_raw(0)
                    },
                )
            };
            assert_eq!(
                out,
                HideOutcome {
                    ok: false,
                    mutated: false
                }
            );
            assert_eq!(hv_calls, 0);
            assert_eq!(sh_calls, 0);
            assert_eq!(page::free_count(), initial_free);

            // Non-page-multiple `size` floors to exact whole pages (`3 * PAGE_SIZE + 0xFFF -> 3`).
            bi.heap_range = PhysRange {
                base: 0x0040_0000,
                size: 3 * PAGE_SIZE + 0x0FFF,
            };
            init_hide(&bi);
            {
                let state = HOOKS.read();
                assert_eq!(state.heap_gpa, 0x0040_0000);
                assert_eq!(state.heap_pages, 3);
                assert_eq!(state.zero_page_hpa, 0);
                assert!(state.hidden_pages.is_empty());
                assert_eq!(state.hidden_pages.capacity(), 0);
            }
            assert_eq!(page::free_count(), initial_free);
            assert_hooks_unlocked();
        };
        // SAFETY: Serialized single-threaded test; no pointers or allocations escape `run`.
        unsafe { with_hide_arena(64, run) };

        // Unwind cleanup: verify `HooksResetGuard` releases populated `HOOKS` metadata and
        // `hidden_pages` backing on panic unwind strictly while the arena remains live.
        let run_unwind = |_arena: *mut u8, reserved: usize| {
            let unwind = catch_unwind(AssertUnwindSafe(|| {
                let _nested_reset = HooksResetGuard;
                let mut bi = BootInfo::default();
                bi.heap_range = PhysRange {
                    base: 0x0040_0000,
                    size: 2 * PAGE_SIZE,
                };
                init_hide(&bi);
                {
                    let mut state = HOOKS.write();
                    state.zero_page_hpa = (reserved * PAGE_SIZE) as u64;
                    let mut seeded = SlabVec::with_capacity(MIN_HIDDEN_CAP).expect("slab cap");
                    assert_eq!(seeded.try_push(0x0010_0000), Ok(()));
                    state.hidden_pages = seeded;
                }
                panic!("simulated unwind with populated hide state");
            }));
            assert!(unwind.is_err());
            assert_hooks_clean();
            assert_hooks_unlocked();
        };
        // SAFETY: Serialized single-threaded test; nested `HooksResetGuard` cleans up `HOOKS` on
        // unwind strictly before `with_hide_arena` tears down the arena.
        unsafe { with_hide_arena(16, run_unwind) };
    }

    #[test]
    fn zero_count_hide_ensures_zero_page_and_preserves_query_order() {
        // Exhausted heap: `page_count == 0` still requires a zero page -> fails without querying roots.
        let run_oom = |_arena: *mut u8, _reserved: usize| {
            let mut hv_calls = 0usize;
            let mut sh_calls = 0usize;
            // SAFETY: `page_count == 0` dereferences no SLAT tables; outside NMI, no locks held.
            let out = unsafe {
                hide_with(
                    &HOOKS,
                    || {
                        hv_calls += 1;
                        Cr3::from_raw(0)
                    },
                    || {
                        sh_calls += 1;
                        Cr3::from_raw(0)
                    },
                    0x2000,
                    0,
                )
            };
            assert_eq!(
                out,
                HideOutcome {
                    ok: false,
                    mutated: false
                }
            );
            assert_eq!(hv_calls, 0);
            assert_eq!(sh_calls, 0);
            assert_eq!(HOOKS.read().zero_page_hpa, 0);
            assert_hooks_unlocked();
        };
        // SAFETY: Serialized single-threaded test; no pointers or allocations escape.
        unsafe { with_hide_arena(0, run_oom) };

        // Available heap: allocates & caches a zeroed page, touches zero tables, allocates zero
        // `hidden_pages` capacity, and queries `HYPERV` strictly before `SHADOW`.
        let run_ok = |_arena: *mut u8, reserved: usize| {
            let before_free = page::free_count();
            // Dirty the first usable page and return it so verifying all 4,096 bytes of the
            // cached zero page are 0 is non-vacuous (`docs/PORTING.md` §5 #9).
            let dirty = page::alloc(1).expect("dirty probe page");
            assert_eq!(page::index_of(dirty.as_ptr()), Some(reserved));
            // SAFETY: `dirty` is an exclusively owned 1-page allocation.
            unsafe {
                dirty.as_ptr().write_bytes(0xAA, PAGE_SIZE);
                page::free(dirty.as_ptr(), 1);
            }
            assert_eq!(page::free_count(), before_free);

            let events = RefCell::new(Vec::new());
            let bogus_hv = make_cr3(HVA_HEAP_PAGE_COUNT + 100, NONZERO_CR3_FLAGS);
            let bogus_sh = make_cr3(HVA_HEAP_PAGE_COUNT + 200, NONZERO_CR3_FLAGS);

            // SAFETY: `page_count == 0` performs zero SLAT table reads/writes; outside NMI, no
            // locks held, allocator initialized with valid identity mapping.
            let out = unsafe {
                hide_with(
                    &HOOKS,
                    || {
                        events.borrow_mut().push("hyperv");
                        bogus_hv
                    },
                    || {
                        events.borrow_mut().push("shadow");
                        bogus_sh
                    },
                    0x0012_3456,
                    0,
                )
            };
            assert_eq!(
                out,
                HideOutcome {
                    ok: true,
                    mutated: false
                }
            );
            assert_eq!(*events.borrow(), ["hyperv", "shadow"]);
            assert_eq!(page::free_count(), before_free - 1);

            let cached_hpa = {
                let state = HOOKS.read();
                assert_eq!(state.zero_page_hpa, (reserved * PAGE_SIZE) as u64);
                assert!(state.hidden_pages.is_empty());
                assert_eq!(state.hidden_pages.capacity(), 0);
                state.zero_page_hpa
            };

            // Verify zero-page content is genuinely zeroed (`PORTING.md` §5 #9).
            let zero_ptr = map_phys::<u8>(cached_hpa as usize);
            for off in 0..PAGE_SIZE {
                // SAFETY: `cached_hpa` is the live allocated zero page inside the mapped arena.
                assert_eq!(unsafe { zero_ptr.add(off).read_volatile() }, 0);
            }

            // Second zero-count call reuses cached `zero_page_hpa` with zero further allocations.
            events.borrow_mut().clear();
            // SAFETY: `page_count == 0` performs zero SLAT table reads/writes.
            let out2 = unsafe {
                hide_with(
                    &HOOKS,
                    || {
                        events.borrow_mut().push("hyperv");
                        bogus_hv
                    },
                    || {
                        events.borrow_mut().push("shadow");
                        Cr3::from_raw(0)
                    },
                    0x9000,
                    0,
                )
            };
            assert_eq!(
                out2,
                HideOutcome {
                    ok: true,
                    mutated: false
                }
            );
            assert_eq!(*events.borrow(), ["hyperv", "shadow"]);
            assert_eq!(page::free_count(), before_free - 1);
            assert_eq!(HOOKS.read().zero_page_hpa, cached_hpa);
            assert_eq!(HOOKS.read().hidden_pages.capacity(), 0);
        };
        // SAFETY: Serialized single-threaded test; no pointers or allocations escape.
        unsafe { with_hide_arena(64, run_ok) };
    }

    #[test]
    fn hide_updates_4kb_2mb_1gb_preserves_non_pfn_bits_and_handles_roots_and_wrapping() {
        let run = |_arena: *mut u8, reserved: usize| {
            let mut pool = TableCarrierPool::new(reserved);

            // Frame 0 holds a live valid PML4 used both as a raw-zero `HYPERV` root AND as a
            // poison table proving `SHADOW == Cr3(0)` is skipped rather than walked at frame 0.
            let frame0_pml4 = pool.alloc_frame();
            assert_eq!(frame0_pml4, 0);
            let hv_pml4 = pool.alloc_frame();
            let sh_pml4 = pool.alloc_frame();

            let gpa_4k_dirty: PhysAddr = 0x0000_0000_0001_2345; // unaligned offset 0x345
            let gpa_4k_alt: PhysAddr = 0x0000_0000_0001_3000;
            let gpa_4k_nonpresent: PhysAddr = 0x0000_0000_0001_4000;
            let gpa_2mb_target: PhysAddr = 0x0000_0000_0040_3000; // inside 2 MiB region 0x40_0000
            let gpa_2mb_sibling: PhysAddr = 0x0000_0000_0040_4000;
            let gpa_1gb_target: PhysAddr = 0x0000_0000_4020_5000; // inside 1 GiB region 0x4000_0000
            let gpa_1gb_sibling: PhysAddr = 0x0000_0000_4020_6000;

            let orig_pfn_0 = 0x0000_0000_0000_0000u64; // valid frame-0 leaf PFN control
            let orig_pfn_1 = 0x0000_0000_0002_1001u64;
            let orig_pfn_2 = 0x0000_0000_0002_2002u64;

            let raw_dirty = LEAF_DIRTY_ATTRS | (orig_pfn_0 << PAGE_SHIFT);
            let raw_alt = LEAF_ALT_PRESENT_ATTRS | (orig_pfn_1 << PAGE_SHIFT);
            let raw_nonpresent = LEAF_NONPRESENT_ATTRS | (orig_pfn_2 << PAGE_SHIFT);
            let raw_sh_dirty = LEAF_ALT_PRESENT_ATTRS | (0x0000_0000_0003_3003u64 << PAGE_SHIFT);
            let poison_frame0_raw = LEAF_DIRTY_ATTRS | (0x0000_0000_0004_4004u64 << PAGE_SHIFT);

            // SAFETY: All frames are allocated in `0..reserved` inside the live mapped arena.
            unsafe {
                // Frame-0 poison entry for `gpa_4k_dirty` (must NOT change when `SHADOW == 0`).
                pool.map_4kb(frame0_pml4, gpa_4k_dirty, poison_frame0_raw);

                // `hv_pml4`: 3 consecutive 4 KiB leaves starting at 0x1_2000.
                pool.map_4kb(hv_pml4, gpa_4k_dirty, raw_dirty);
                pool.map_4kb(hv_pml4, gpa_4k_alt, raw_alt);
                pool.map_4kb(hv_pml4, gpa_4k_nonpresent, raw_nonpresent);

                // `hv_pml4` & `sh_pml4`: 2 MiB and 1 GiB large leaves.
                pool.map_2mb(hv_pml4, gpa_2mb_target, 0x100, LARGE_ATTRS);
                pool.map_2mb(sh_pml4, gpa_2mb_target, 0x200, LARGE_ATTRS);
                pool.map_1gb(hv_pml4, gpa_1gb_target, 0x2, LARGE_ATTRS);
                pool.map_1gb(sh_pml4, gpa_1gb_target, 0x3, LARGE_ATTRS);

                // `sh_pml4`: 4 KiB leaf with distinct attributes for dual-root preservation test.
                pool.map_4kb(sh_pml4, gpa_4k_dirty, raw_sh_dirty);
            }

            let hv_cr3 = make_cr3(hv_pml4, NONZERO_CR3_FLAGS);
            let sh_cr3 = make_cr3(sh_pml4, NONZERO_CR3_FLAGS);

            // 1. Hide 3 consecutive 4 KiB pages (unaligned start, frame-0 PFN, alt-present,
            // non-present) with `SHADOW == Cr3(0)` -> `SHADOW` skipped, frame-0 poison untouched.
            let order = RefCell::new(Vec::new());
            // SAFETY: `hv_cr3` maps valid synthetic tables in the live arena; outside NMI.
            let out = unsafe {
                hide_with(
                    &HOOKS,
                    || {
                        order.borrow_mut().push("hyperv");
                        hv_cr3
                    },
                    || {
                        order.borrow_mut().push("shadow");
                        Cr3::from_raw(0)
                    },
                    gpa_4k_dirty,
                    3,
                )
            };
            assert_eq!(
                out,
                HideOutcome {
                    ok: true,
                    mutated: true
                }
            );
            assert_eq!(*order.borrow(), ["hyperv", "shadow"]);

            let zero_pfn = {
                let state = HOOKS.read();
                assert_ne!(state.zero_page_hpa, 0);
                assert_eq!(
                    state.hidden_pages.as_slice(),
                    &[0x1_2000, 0x1_3000, 0x1_4000]
                );
                state.zero_page_hpa >> PAGE_SHIFT
            };

            // SAFETY: Synthetic tables live in the mapped arena.
            unsafe {
                assert_eq!(
                    TableCarrierPool::read_4kb_leaf(hv_pml4, gpa_4k_dirty),
                    LEAF_DIRTY_ATTRS | (zero_pfn << PAGE_SHIFT)
                );
                assert_eq!(
                    TableCarrierPool::read_4kb_leaf(hv_pml4, gpa_4k_alt),
                    LEAF_ALT_PRESENT_ATTRS | (zero_pfn << PAGE_SHIFT)
                );
                assert_eq!(
                    TableCarrierPool::read_4kb_leaf(hv_pml4, gpa_4k_nonpresent),
                    LEAF_NONPRESENT_ATTRS | (zero_pfn << PAGE_SHIFT)
                );
                // Frame-0 poison table was NOT modified when `SHADOW == Cr3(0)`.
                assert_eq!(
                    TableCarrierPool::read_4kb_leaf(frame0_pml4, gpa_4k_dirty),
                    poison_frame0_raw
                );
                // `sh_pml4` was NOT modified when `SHADOW == Cr3(0)`.
                assert_eq!(
                    TableCarrierPool::read_4kb_leaf(sh_pml4, gpa_4k_dirty),
                    raw_sh_dirty
                );
            }

            // 2. Hide 2 MiB and 1 GiB targets across BOTH `HYPERV` and nonzero `SHADOW`.
            order.borrow_mut().clear();
            // SAFETY: Both `hv_cr3` and `sh_cr3` map valid synthetic tables; allocator initialized.
            assert_eq!(
                unsafe {
                    hide_with(
                        &HOOKS,
                        || {
                            order.borrow_mut().push("hyperv");
                            hv_cr3
                        },
                        || {
                            order.borrow_mut().push("shadow");
                            sh_cr3
                        },
                        gpa_2mb_target,
                        1,
                    )
                },
                HideOutcome {
                    ok: true,
                    mutated: true
                }
            );
            assert_eq!(*order.borrow(), ["hyperv", "shadow"]);

            // SAFETY: Both roots now have split 4 KiB page tables for `gpa_2mb_target`.
            unsafe {
                let hv_leaf = TableCarrierPool::read_4kb_leaf(hv_pml4, gpa_2mb_target);
                let hv_sib = TableCarrierPool::read_4kb_leaf(hv_pml4, gpa_2mb_sibling);
                let sh_leaf = TableCarrierPool::read_4kb_leaf(sh_pml4, gpa_2mb_target);
                let sh_sib = TableCarrierPool::read_4kb_leaf(sh_pml4, gpa_2mb_sibling);
                assert_eq!((hv_leaf & MASK_4KB_PFN_IN_RAW) >> PAGE_SHIFT, zero_pfn);
                assert_eq!((sh_leaf & MASK_4KB_PFN_IN_RAW) >> PAGE_SHIFT, zero_pfn);
                assert_eq!(
                    (hv_sib & MASK_4KB_PFN_IN_RAW) >> PAGE_SHIFT,
                    (0x100 << 9) + 4
                );
                assert_eq!(
                    (sh_sib & MASK_4KB_PFN_IN_RAW) >> PAGE_SHIFT,
                    (0x200 << 9) + 4
                );
                // Non-PFN bits of the hidden leaf match its split sibling verbatim.
                assert_eq!(
                    hv_leaf & !MASK_4KB_PFN_IN_RAW,
                    hv_sib & !MASK_4KB_PFN_IN_RAW
                );
                assert_eq!(
                    sh_leaf & !MASK_4KB_PFN_IN_RAW,
                    sh_sib & !MASK_4KB_PFN_IN_RAW
                );
            }

            // 1 GiB split + hide in both `HYPERV` and `SHADOW`.
            // SAFETY: Both roots have valid 1 GiB leaves; allocator has plenty of free pages.
            assert_eq!(
                unsafe { hide_with(&HOOKS, || hv_cr3, || sh_cr3, gpa_1gb_target, 1) },
                HideOutcome {
                    ok: true,
                    mutated: true
                }
            );
            // SAFETY: Both roots now have 1 GiB -> 2 MiB -> 4 KiB split paths.
            unsafe {
                let hv_leaf = TableCarrierPool::read_4kb_leaf(hv_pml4, gpa_1gb_target);
                let hv_sib = TableCarrierPool::read_4kb_leaf(hv_pml4, gpa_1gb_sibling);
                let sh_leaf = TableCarrierPool::read_4kb_leaf(sh_pml4, gpa_1gb_target);
                let sh_sib = TableCarrierPool::read_4kb_leaf(sh_pml4, gpa_1gb_sibling);
                assert_eq!((hv_leaf & MASK_4KB_PFN_IN_RAW) >> PAGE_SHIFT, zero_pfn);
                assert_eq!((sh_leaf & MASK_4KB_PFN_IN_RAW) >> PAGE_SHIFT, zero_pfn);
                assert_eq!(
                    (hv_sib & MASK_4KB_PFN_IN_RAW) >> PAGE_SHIFT,
                    (0x2u64 << 18) + (1 << 9) + 6
                );
                assert_eq!(
                    (sh_sib & MASK_4KB_PFN_IN_RAW) >> PAGE_SHIFT,
                    (0x3u64 << 18) + (1 << 9) + 6
                );
                assert_eq!(
                    hv_leaf & !MASK_4KB_PFN_IN_RAW,
                    hv_sib & !MASK_4KB_PFN_IN_RAW
                );
                assert_eq!(
                    sh_leaf & !MASK_4KB_PFN_IN_RAW,
                    sh_sib & !MASK_4KB_PFN_IN_RAW
                );
            }

            // 3. Raw-zero `HYPERV` (`Cr3(0)` -> `frame0_pml4 == 0`) IS processed (never skipped!)
            // alongside nonzero `SHADOW`, plus unsigned wrapping GPA across `u64::MAX -> 0`.
            let wrap_start: PhysAddr = u64::MAX - 0x0555; // 0xFFFF_FFFF_FFFF_FAAA
            let wrap_next: PhysAddr = 0x0000_0000_0000_0AAA;
            let raw_wrap_hi = LEAF_DIRTY_ATTRS | (0x0000_0000_0005_5005u64 << PAGE_SHIFT);
            let raw_wrap_lo = LEAF_ALT_PRESENT_ATTRS | (0x0000_0000_0006_6006u64 << PAGE_SHIFT);
            // SAFETY: All frames live inside the mapped arena.
            unsafe {
                pool.map_4kb(frame0_pml4, wrap_start, raw_wrap_hi);
                pool.map_4kb(frame0_pml4, wrap_next, raw_wrap_lo);
                pool.map_4kb(sh_pml4, wrap_start, raw_wrap_lo);
                pool.map_4kb(sh_pml4, wrap_next, raw_wrap_hi);
            }
            // SAFETY: Raw `Cr3(0)` validly references `frame0_pml4` at frame 0; `sh_cr3` valid.
            assert_eq!(
                unsafe { hide_with(&HOOKS, || Cr3::from_raw(0), || sh_cr3, wrap_start, 2) },
                HideOutcome {
                    ok: true,
                    mutated: true
                }
            );
            // SAFETY: Tables remain live in the mapped arena.
            unsafe {
                assert_eq!(
                    TableCarrierPool::read_4kb_leaf(frame0_pml4, wrap_start),
                    LEAF_DIRTY_ATTRS | (zero_pfn << PAGE_SHIFT)
                );
                assert_eq!(
                    TableCarrierPool::read_4kb_leaf(frame0_pml4, wrap_next),
                    LEAF_ALT_PRESENT_ATTRS | (zero_pfn << PAGE_SHIFT)
                );
                assert_eq!(
                    TableCarrierPool::read_4kb_leaf(sh_pml4, wrap_start),
                    LEAF_ALT_PRESENT_ATTRS | (zero_pfn << PAGE_SHIFT)
                );
                assert_eq!(
                    TableCarrierPool::read_4kb_leaf(sh_pml4, wrap_next),
                    LEAF_DIRTY_ATTRS | (zero_pfn << PAGE_SHIFT)
                );
            }

            // 4. Frame-0 `SHADOW` with nonzero flags (`raw() != 0`) IS processed (distinguishing
            // physical frame 0 in a published root from the raw-zero unpublished sentinel).
            let gpa_sh_frame0: PhysAddr = 0x0000_0000_0001_5000;
            let raw_hv_f0 = LEAF_DIRTY_ATTRS | (0x0000_0000_0007_7007u64 << PAGE_SHIFT);
            let raw_sh_f0 = LEAF_ALT_PRESENT_ATTRS | (0x0000_0000_0008_8008u64 << PAGE_SHIFT);
            let sh_frame0_cr3 = make_cr3(frame0_pml4, NONZERO_CR3_FLAGS);
            assert_eq!(sh_frame0_cr3.address_of_page_directory(), 0);
            assert_ne!(sh_frame0_cr3.raw(), 0);
            // SAFETY: All frames live inside the mapped arena.
            unsafe {
                pool.map_4kb(hv_pml4, gpa_sh_frame0, raw_hv_f0);
                pool.map_4kb(frame0_pml4, gpa_sh_frame0, raw_sh_f0);
            }
            // SAFETY: Both `hv_cr3` and `sh_frame0_cr3` validly map synthetic tables.
            assert_eq!(
                unsafe { hide_with(&HOOKS, || hv_cr3, || sh_frame0_cr3, gpa_sh_frame0, 1) },
                HideOutcome {
                    ok: true,
                    mutated: true
                }
            );
            // SAFETY: Tables remain live in the mapped arena.
            unsafe {
                assert_eq!(
                    TableCarrierPool::read_4kb_leaf(hv_pml4, gpa_sh_frame0),
                    LEAF_DIRTY_ATTRS | (zero_pfn << PAGE_SHIFT)
                );
                assert_eq!(
                    TableCarrierPool::read_4kb_leaf(frame0_pml4, gpa_sh_frame0),
                    LEAF_ALT_PRESENT_ATTRS | (zero_pfn << PAGE_SHIFT)
                );
            }
            assert_eq!(
                HOOKS.read().hidden_pages.as_slice(),
                &[
                    0x1_2000,
                    0x1_3000,
                    0x1_4000,
                    0x40_3000,
                    0x4020_5000,
                    0xFFFF_FFFF_FFFF_F000,
                    0x0000_0000_0000_0000,
                    0x1_5000,
                ]
            );
        };
        // SAFETY: Serialized single-threaded test; no pointers or allocations escape.
        unsafe { with_hide_arena(256, run) };
    }

    #[test]
    fn private_zero_page_validation_rejects_hpa_zero_bad_pfn_without_leak_and_preserves_cached() {
        // Part A: `reserved == 0` -> first `page::alloc(1)` returns `arena_base`, whose
        // `phys_for_map` is `0` (HPA-zero cache sentinel). Must reject and free that private page
        // without leaking, then succeed once page 0 is occupied (positive control).
        let run_hpa_zero = |arena_base: *mut u8, reserved: usize| {
            assert_eq!(reserved, 0);
            assert_eq!(page::free_count(), HVA_HEAP_PAGE_COUNT);

            let mut hv_calls = 0usize;
            let mut sh_calls = 0usize;
            // SAFETY: Fails during `prepare_zero_page` before any root query or table access.
            let out = unsafe {
                hide_with(
                    &HOOKS,
                    || {
                        hv_calls += 1;
                        Cr3::from_raw(0)
                    },
                    || {
                        sh_calls += 1;
                        Cr3::from_raw(0)
                    },
                    0x2000,
                    0,
                )
            };
            assert_eq!(
                out,
                HideOutcome {
                    ok: false,
                    mutated: false
                }
            );
            assert_eq!(hv_calls, 0);
            assert_eq!(sh_calls, 0);
            assert_eq!(HOOKS.read().zero_page_hpa, 0);
            assert_eq!(
                page::free_count(),
                HVA_HEAP_PAGE_COUNT,
                "HPA-zero private page must be freed, not leaked"
            );

            // Part B: >36-bit PFN rejection via an aligned override base placed past page 0 inside
            // the live arena so `phys_for_map(page0)` wraps above `1 << 48`.
            // SAFETY: `(HVA_HEAP_PAGE_COUNT - 1) * PAGE_SIZE` stays inside the 32 MiB arena and is
            // 4 KiB-aligned; `prepare_zero_page` only computes `phys_for_map` and never
            // dereferences through `high_base`.
            let high_base = unsafe { arena_base.add((HVA_HEAP_PAGE_COUNT - 1) * PAGE_SIZE) };
            // SAFETY: `high_base` is non-null and 4 KiB-aligned; no pointers escape.
            unsafe {
                with_identity_map(high_base, || {
                    // SAFETY: Fails during `prepare_zero_page` (>36-bit PFN) before any root
                    // query or table access; outside NMI, no locks held.
                    let out_hi = hide_with(
                        &HOOKS,
                        || {
                            hv_calls += 1;
                            Cr3::from_raw(0)
                        },
                        || {
                            sh_calls += 1;
                            Cr3::from_raw(0)
                        },
                        0x2000,
                        0,
                    );
                    assert_eq!(
                        out_hi,
                        HideOutcome {
                            ok: false,
                            mutated: false
                        }
                    );
                });
            }
            assert_eq!(hv_calls, 0);
            assert_eq!(sh_calls, 0);
            assert_eq!(HOOKS.read().zero_page_hpa, 0);
            assert_eq!(
                page::free_count(),
                HVA_HEAP_PAGE_COUNT,
                ">36-bit PFN private page must be freed, not leaked"
            );

            // Positive control under the identical mapping once frame 0 is occupied so the next
            // page maps to HPA `0x1000` (PFN 1).
            let hold_page0 = page::alloc(1).expect("page 0 must allocate");
            assert_eq!(mem::phys_for_map(hold_page0.as_ptr()), 0);
            // SAFETY: `page_count == 0` performs zero SLAT table accesses.
            assert_eq!(
                unsafe {
                    hide_with(&HOOKS, || Cr3::from_raw(0), || Cr3::from_raw(0), 0x2000, 0)
                },
                HideOutcome {
                    ok: true,
                    mutated: false
                }
            );
            assert_eq!(HOOKS.read().zero_page_hpa, PAGE_SIZE as u64);
            assert_eq!(page::free_count(), HVA_HEAP_PAGE_COUNT - 2);

            // Part C: Prior cached `zero_page_hpa` stays live and unfreed across later failures.
            let cached_hpa = HOOKS.read().zero_page_hpa;
            let free_after_cache = page::free_count();
            // Oversized count fails before table access and must never free cached `zero_page_hpa`.
            // SAFETY: Oversized count returns `ok: false, mutated: false` before querying roots or tables.
            assert_eq!(
                unsafe {
                    hide_with(
                        &HOOKS,
                        || Cr3::from_raw(0),
                        || Cr3::from_raw(0),
                        0x2000,
                        MAX_HIDDEN_PAGES + 1,
                    )
                },
                HideOutcome {
                    ok: false,
                    mutated: false
                }
            );
            assert_eq!(HOOKS.read().zero_page_hpa, cached_hpa);
            assert_eq!(page::free_count(), free_after_cache);

            // Injected invalid cached `zero_page_hpa` (misaligned and >36-bit) fails without
            // freeing anything.
            for bad_cached in [PAGE_SIZE as u64 | 0x10, (PFN_4K_MAX + 1) << PAGE_SHIFT] {
                HOOKS.write().zero_page_hpa = bad_cached;
                // SAFETY: `prepare_zero_page` rejects before root query or table access.
                assert_eq!(
                    unsafe {
                        hide_with(&HOOKS, || Cr3::from_raw(0), || Cr3::from_raw(0), 0x2000, 0)
                    },
                    HideOutcome {
                        ok: false,
                        mutated: false
                    }
                );
                assert_eq!(HOOKS.read().zero_page_hpa, bad_cached);
                assert_eq!(page::free_count(), free_after_cache);
            }
            HOOKS.write().zero_page_hpa = cached_hpa;

            // Release temporary hold_page0 cleanly; cached zero page is released on arena teardown
            // after `HooksResetGuard` resets `HOOKS` (zero page is not referenced by any table).
            // SAFETY: `hold_page0` is the exact 1-page allocation held above.
            unsafe { page::free(hold_page0.as_ptr(), 1) };
        };
        // SAFETY: Serialized single-threaded test; no pointers or allocations escape.
        unsafe { with_hide_arena(HVA_HEAP_PAGE_COUNT, run_hpa_zero) };

        // Part D: After successful preflight, the newly allocated zero page is cached BEFORE tree
        // walking and remains cached (not freed) even when the very first walk fails on page 0
        // (`docs/PORTING.md` §5 #39).
        let run_retain_after_walk_fail = |_arena: *mut u8, reserved: usize| {
            let mut pool = TableCarrierPool::new(reserved);
            let empty_hv_pml4 = pool.alloc_frame();
            let hv_cr3 = make_cr3(empty_hv_pml4, NONZERO_CR3_FLAGS);
            let sh_cr3 = make_cr3(pool.alloc_frame(), NONZERO_CR3_FLAGS);
            let free_start = page::free_count();

            let mut sh_calls = 0usize;
            // SAFETY: `hv_cr3` maps a valid zeroed (non-present) PML4 inside the mapped arena.
            assert_eq!(
                unsafe {
                    hide_with(
                        &HOOKS,
                        || hv_cr3,
                        || {
                            sh_calls += 1;
                            sh_cr3
                        },
                        0x0001_0000,
                        1,
                    )
                },
                HideOutcome {
                    ok: false,
                    mutated: false
                }
            );
            assert_eq!(sh_calls, 0);
            let cached_hpa = {
                let state = HOOKS.read();
                assert_eq!(state.zero_page_hpa, (reserved * PAGE_SIZE) as u64);
                assert!(state.hidden_pages.is_empty());
                assert_eq!(state.hidden_pages.capacity(), MIN_HIDDEN_CAP);
                state.zero_page_hpa
            };
            // 1 page for cached zero page + 1 slab page for `hidden_pages` (`MIN_HIDDEN_CAP`).
            assert_eq!(page::free_count(), free_start - 2);

            // Subsequent zero-count call reuses the retained cached zero page with zero new allocs.
            // SAFETY: `page_count == 0` dereferences no SLAT tables.
            assert_eq!(
                unsafe { hide_with(&HOOKS, || hv_cr3, || Cr3::from_raw(0), 0x0001_0000, 0) },
                HideOutcome {
                    ok: true,
                    mutated: false
                }
            );
            assert_eq!(HOOKS.read().zero_page_hpa, cached_hpa);
            assert_eq!(page::free_count(), free_start - 2);
        };
        // SAFETY: Serialized single-threaded test; no pointers or allocations escape.
        unsafe { with_hide_arena(16, run_retain_after_walk_fail) };
    }

    #[test]
    fn tracking_preflight_oom_retry_fallback_dedup_and_oversized_guard() {
        // Part A: Oversized-count O(1) rejection + preflight OOM releasing uncommitted private
        // zero page + retry once memory is available + dedup at 0 free pages.
        let run_preflight = |_arena: *mut u8, reserved: usize| {
            let mut pool = TableCarrierPool::new(reserved);
            let hv_pml4 = pool.alloc_frame();
            let hv_cr3 = make_cr3(hv_pml4, NONZERO_CR3_FLAGS);
            let gpa0: PhysAddr = 0x0000_0000_0002_0000;
            let gpa1: PhysAddr = 0x0000_0000_0002_1000;
            let orig0 = LEAF_DIRTY_ATTRS | (0x0000_0000_0001_0010u64 << PAGE_SHIFT);
            let orig1 = LEAF_DIRTY_ATTRS | (0x0000_0000_0001_0011u64 << PAGE_SHIFT);
            // SAFETY: Frames lie inside `0..reserved` in the live mapped arena.
            unsafe {
                pool.map_4kb(hv_pml4, gpa0, orig0);
                pool.map_4kb(hv_pml4, gpa1, orig1);
            }

            // 1. Oversized counts (`MAX_HIDDEN_PAGES + 1`, `usize::MAX`) reject in O(1) with zero
            // allocations, zero root queries, and untouched leaf PTE.
            let start_free = page::free_count();
            for bad_count in [MAX_HIDDEN_PAGES + 1, usize::MAX] {
                let mut hv_calls = 0usize;
                let mut sh_calls = 0usize;
                // SAFETY: Rejects before root query or table access.
                assert_eq!(
                    unsafe {
                        hide_with(
                            &HOOKS,
                            || {
                                hv_calls += 1;
                                hv_cr3
                            },
                            || {
                                sh_calls += 1;
                                Cr3::from_raw(0)
                            },
                            gpa0,
                            bad_count,
                        )
                    },
                    HideOutcome {
                        ok: false,
                        mutated: false
                    }
                );
                assert_eq!(hv_calls, 0);
                assert_eq!(sh_calls, 0);
                assert_eq!(page::free_count(), start_free);
                assert_eq!(HOOKS.read().zero_page_hpa, 0);
                assert_eq!(HOOKS.read().hidden_pages.capacity(), 0);
                // SAFETY: Table remains live.
                assert_eq!(
                    unsafe { TableCarrierPool::read_4kb_leaf(hv_pml4, gpa0) },
                    orig0
                );
            }

            // 2. Leave exactly 1 free page: private zero page allocates, then `hidden_pages`
            // reservation fails OOM -> private zero page is freed, `free_count()` restored to 1,
            // zero leaf changes, zero root queries.
            let mut held = Vec::new();
            while page::free_count() > 1 {
                held.push(page::alloc(1).expect("drain page"));
            }
            assert_eq!(page::free_count(), 1);
            let mut hv_calls = 0usize;
            // SAFETY: Preflight OOM returns `ok: false, mutated: false` before querying roots or touching tables.
            assert_eq!(
                unsafe {
                    hide_with(
                        &HOOKS,
                        || {
                            hv_calls += 1;
                            hv_cr3
                        },
                        || Cr3::from_raw(0),
                        gpa0,
                        1,
                    )
                },
                HideOutcome {
                    ok: false,
                    mutated: false
                }
            );
            assert_eq!(hv_calls, 0);
            assert_eq!(page::free_count(), 1);
            assert_eq!(HOOKS.read().zero_page_hpa, 0);
            assert_eq!(HOOKS.read().hidden_pages.capacity(), 0);
            // SAFETY: Table remains live.
            assert_eq!(
                unsafe { TableCarrierPool::read_4kb_leaf(hv_pml4, gpa0) },
                orig0
            );

            // 3. Free 1 more page (total 2 free: 1 for zero page + 1 for bucket-3 slab page) ->
            // retry succeeds!
            let extra = held.pop().expect("held page");
            // SAFETY: `extra` is an exclusively owned 1-page allocation.
            unsafe { page::free(extra.as_ptr(), 1) };
            assert_eq!(page::free_count(), 2);
            // SAFETY: `hv_cr3` maps valid synthetic tables in the live arena.
            assert_eq!(
                unsafe { hide_with(&HOOKS, || hv_cr3, || Cr3::from_raw(0), gpa0, 1) },
                HideOutcome {
                    ok: true,
                    mutated: true
                }
            );
            assert_eq!(page::free_count(), 0);
            let zero_hpa = HOOKS.read().zero_page_hpa;
            let zero_pfn = zero_hpa >> PAGE_SHIFT;
            assert_eq!(HOOKS.read().hidden_pages.as_slice(), &[gpa0]);
            assert_eq!(HOOKS.read().hidden_pages.capacity(), MIN_HIDDEN_CAP);
            // SAFETY: Table remains live.
            assert_eq!(
                unsafe { TableCarrierPool::read_4kb_leaf(hv_pml4, gpa0) },
                LEAF_DIRTY_ATTRS | (zero_pfn << PAGE_SHIFT)
            );

            // 4. Repeated hide on identical GPA & unaligned offset (`gpa0 | 0x789`) succeeds with
            // ZERO free pages remaining and ZERO `hidden_pages` growth.
            // SAFETY: `hv_cr3` maps valid synthetic tables.
            assert_eq!(
                unsafe { hide_with(&HOOKS, || hv_cr3, || Cr3::from_raw(0), gpa0 | 0x789, 1) },
                HideOutcome {
                    ok: true,
                    mutated: true
                }
            );
            assert_eq!(HOOKS.read().hidden_pages.as_slice(), &[gpa0]);
            assert_eq!(HOOKS.read().hidden_pages.capacity(), MIN_HIDDEN_CAP);

            // Overlapping range `[gpa0, gpa1]` appends only `gpa1` (no duplicate `gpa0`).
            // SAFETY: `hv_cr3` maps valid synthetic tables; `hidden_pages` has room (`cap == 16`).
            assert_eq!(
                unsafe { hide_with(&HOOKS, || hv_cr3, || Cr3::from_raw(0), gpa0, 2) },
                HideOutcome {
                    ok: true,
                    mutated: true
                }
            );
            assert_eq!(HOOKS.read().hidden_pages.as_slice(), &[gpa0, gpa1]);
            assert_eq!(HOOKS.read().hidden_pages.capacity(), MIN_HIDDEN_CAP);

            // 5. Fill `hidden_pages` to `MIN_HIDDEN_CAP` (16) while 0 free pages remain; a new
            // page must fail preflight OOM WITHOUT freeing the cached `zero_page_hpa` and WITHOUT
            // modifying its leaf PTE!
            let gpa_overflow: PhysAddr = 0x0000_0000_0003_0000;
            let orig_overflow = LEAF_DIRTY_ATTRS | (0x0000_0000_0001_0099u64 << PAGE_SHIFT);
            // SAFETY: Table frame inside `0..reserved`.
            unsafe {
                pool.map_4kb(hv_pml4, gpa_overflow, orig_overflow);
            }
            {
                let mut state = HOOKS.write();
                for k in 2..MIN_HIDDEN_CAP {
                    state
                        .hidden_pages
                        .try_push(0x0000_0000_0008_0000 + (k as u64) * PAGE_SIZE as u64)
                        .expect("within MIN_HIDDEN_CAP");
                }
                assert_eq!(state.hidden_pages.len(), MIN_HIDDEN_CAP);
            }
            assert_eq!(page::free_count(), 0);
            // SAFETY: Preflight OOM returns `ok: false, mutated: false` before querying roots or touching tables.
            assert_eq!(
                unsafe { hide_with(&HOOKS, || hv_cr3, || Cr3::from_raw(0), gpa_overflow, 1) },
                HideOutcome {
                    ok: false,
                    mutated: false
                }
            );
            assert_eq!(HOOKS.read().zero_page_hpa, zero_hpa);
            assert_eq!(HOOKS.read().hidden_pages.len(), MIN_HIDDEN_CAP);
            assert_eq!(HOOKS.read().hidden_pages.capacity(), MIN_HIDDEN_CAP);
            // SAFETY: Table remains live.
            assert_eq!(
                unsafe { TableCarrierPool::read_4kb_leaf(hv_pml4, gpa_overflow) },
                orig_overflow
            );

            // Already-tracked GPA STILL succeeds even at full capacity with 0 free pages!
            // SAFETY: `hv_cr3` maps valid synthetic tables.
            assert_eq!(
                unsafe { hide_with(&HOOKS, || hv_cr3, || Cr3::from_raw(0), gpa0, 2) },
                HideOutcome {
                    ok: true,
                    mutated: true
                }
            );
            assert_eq!(HOOKS.read().hidden_pages.len(), MIN_HIDDEN_CAP);

            for p in held.drain(..) {
                // SAFETY: Every `p` is its original 1-page allocation.
                unsafe { page::free(p.as_ptr(), 1) };
            }
        };
        // SAFETY: Serialized single-threaded test; no pointers or allocations escape.
        unsafe { with_hide_arena(16, run_preflight) };

        // Part B: Geometric-growth fallback to exact-`required` capacity (`cap 1024` = 2 raw pages
        // -> `required 1025` = 3 raw pages vs `preferred 2048` = 4 raw pages).
        let run_fallback = |_arena: *mut u8, reserved: usize| {
            let mut pool = TableCarrierPool::new(reserved);
            let hv_pml4 = pool.alloc_frame();
            let hv_cr3 = make_cr3(hv_pml4, NONZERO_CR3_FLAGS);
            let target_gpa: PhysAddr = 0x0000_0000_0050_0000;
            let orig_leaf = LEAF_DIRTY_ATTRS | (0x0000_0000_0002_5000u64 << PAGE_SHIFT);
            // SAFETY: Frame inside `0..reserved`.
            unsafe {
                pool.map_4kb(hv_pml4, target_gpa, orig_leaf);
            }

            // Seed zero page + `hidden_pages` at exact 1024 entries (2 raw pages = 8 KiB).
            // SAFETY: `page_count == 0` ensures zero page with zero table walks.
            assert_eq!(
                unsafe { hide_with(&HOOKS, || hv_cr3, || Cr3::from_raw(0), target_gpa, 0) },
                HideOutcome {
                    ok: true,
                    mutated: false
                }
            );
            let zero_pfn = HOOKS.read().zero_page_hpa >> PAGE_SHIFT;
            {
                let mut state = HOOKS.write();
                let mut seeded = SlabVec::with_capacity(1024).expect("2 raw pages");
                for k in 0..1024u64 {
                    seeded
                        .try_push(0x0000_0000_0100_0000 + k * PAGE_SIZE as u64)
                        .expect("within 1024");
                }
                state.hidden_pages = seeded;
            }

            // Leave only 2 free pages -> BOTH `preferred` (2048 = 4 pages) and `required`
            // (1025 = 3 pages) fail; prior 1024 entries and target PTE remain intact.
            let mut held = Vec::new();
            while page::free_count() > 2 {
                held.push(page::alloc(1).expect("drain"));
            }
            assert_eq!(page::free_count(), 2);
            // SAFETY: Fails during `reserve_hidden_pages` before touching tables.
            assert_eq!(
                unsafe { hide_with(&HOOKS, || hv_cr3, || Cr3::from_raw(0), target_gpa, 1) },
                HideOutcome {
                    ok: false,
                    mutated: false
                }
            );
            assert_eq!(HOOKS.read().hidden_pages.len(), 1024);
            assert_eq!(HOOKS.read().hidden_pages.capacity(), 1024);
            // SAFETY: Table remains live.
            assert_eq!(
                unsafe { TableCarrierPool::read_4kb_leaf(hv_pml4, target_gpa) },
                orig_leaf
            );

            // Release 1 page (total 3 free pages: enough for exact `required = 1025` = 3 pages,
            // insufficient for geometric `preferred = 2048` = 4 pages) -> fallback succeeds!
            let one = held.pop().expect("held");
            // SAFETY: `one` is its original 1-page allocation.
            unsafe { page::free(one.as_ptr(), 1) };
            assert_eq!(page::free_count(), 3);
            // SAFETY: `hv_cr3` maps valid synthetic tables.
            assert_eq!(
                unsafe { hide_with(&HOOKS, || hv_cr3, || Cr3::from_raw(0), target_gpa, 1) },
                HideOutcome {
                    ok: true,
                    mutated: true
                }
            );
            {
                let state = HOOKS.read();
                assert_eq!(state.hidden_pages.len(), 1025);
                assert_eq!(state.hidden_pages.capacity(), 1025);
                assert_eq!(state.hidden_pages[0], 0x0000_0000_0100_0000);
                assert_eq!(
                    state.hidden_pages[1023],
                    0x0000_0000_0100_0000 + 1023 * PAGE_SIZE as u64
                );
                assert_eq!(state.hidden_pages[1024], target_gpa);
            }
            // Old 2-page backing was freed on commit -> 3 - 3 + 2 == 2 free pages.
            assert_eq!(page::free_count(), 2);
            // SAFETY: Table remains live.
            assert_eq!(
                unsafe { TableCarrierPool::read_4kb_leaf(hv_pml4, target_gpa) },
                LEAF_DIRTY_ATTRS | (zero_pfn << PAGE_SHIFT)
            );

            for p in held.drain(..) {
                // SAFETY: Every `p` is its original 1-page allocation.
                unsafe { page::free(p.as_ptr(), 1) };
            }
        };
        // SAFETY: Serialized single-threaded test; no pointers or allocations escape.
        unsafe { with_hide_arena(16, run_fallback) };
    }

    #[test]
    fn partial_hyperv_prefix_and_shadow_failure_retain_durable_hidden_pages() {
        let run = |_arena: *mut u8, reserved: usize| {
            let mut pool = TableCarrierPool::new(reserved);
            let hv_pml4 = pool.alloc_frame();
            let sh_pml4 = pool.alloc_frame();
            let hv_cr3 = make_cr3(hv_pml4, NONZERO_CR3_FLAGS);
            let sh_cr3 = make_cr3(sh_pml4, NONZERO_CR3_FLAGS);

            // 1. Partial `HYPERV` non-present failure at index 2 of 4 (with viable downstream leaf
            // behind the non-present PDE so we verify the downstream word is untouched).
            let base_boundary: PhysAddr = 0x0000_0000_007F_E000;
            let b0 = base_boundary; // 0x7F_E000 (PDE 3, PTE 510)
            let b1 = base_boundary + 0x1000; // 0x7F_F000 (PDE 3, PTE 511)
            let b2 = base_boundary + 0x2000; // 0x80_0000 (PDE 4, PTE 0) -> non-present PDE
            let b3 = base_boundary + 0x3000; // 0x80_1000 (PDE 4, PTE 1)

            let raw_b0 = LEAF_DIRTY_ATTRS | (0x0000_0000_0001_1000u64 << PAGE_SHIFT);
            let raw_b1 = LEAF_DIRTY_ATTRS | (0x0000_0000_0001_1001u64 << PAGE_SHIFT);
            let raw_b2 = LEAF_DIRTY_ATTRS | (0x0000_0000_0001_1002u64 << PAGE_SHIFT);
            let raw_b3 = LEAF_DIRTY_ATTRS | (0x0000_0000_0001_1003u64 << PAGE_SHIFT);

            // SAFETY: All frames live inside `0..reserved`.
            let (b2_pd_frame, b2_pde_idx, b2_pt_frame, b2_saved_pde) = unsafe {
                pool.map_4kb(hv_pml4, b0, raw_b0);
                pool.map_4kb(hv_pml4, b1, raw_b1);
                let (pt2, _) = pool.map_4kb(hv_pml4, b2, raw_b2);
                pool.map_4kb(hv_pml4, b3, raw_b3);

                // Clear presence on `b2`'s PDE while keeping its downstream PT (`pt2`) live!
                let va2 = VirtAddr(b2);
                let pml4e = TableCarrierPool::read_word(hv_pml4, va2.pml4e());
                let pdpt = ((pml4e & MASK_4KB_PFN_IN_RAW) >> PAGE_SHIFT) as usize;
                let pdpte = TableCarrierPool::read_word(pdpt, va2.pdpte());
                let pd = ((pdpte & MASK_4KB_PFN_IN_RAW) >> PAGE_SHIFT) as usize;
                let saved_pde = TableCarrierPool::read_word(pd, va2.pde());
                TableCarrierPool::write_word(pd, va2.pde(), saved_pde & !NONLEAF_TABLE_FLAGS);

                // Map all 4 in `sh_pml4` to confirm `SHADOW` is NEVER touched on `HYPERV` failure.
                pool.map_4kb(sh_pml4, b0, raw_b0);
                pool.map_4kb(sh_pml4, b1, raw_b1);
                pool.map_4kb(sh_pml4, b2, raw_b2);
                pool.map_4kb(sh_pml4, b3, raw_b3);
                (pd, va2.pde(), pt2, saved_pde)
            };

            let mut sh_calls = 0usize;
            // SAFETY: Tables live inside mapped arena.
            let out_partial = unsafe {
                hide_with(
                    &HOOKS,
                    || hv_cr3,
                    || {
                        sh_calls += 1;
                        sh_cr3
                    },
                    b0,
                    4,
                )
            };
            assert_eq!(
                out_partial,
                HideOutcome {
                    ok: false,
                    mutated: true
                }
            );
            assert_eq!(
                sh_calls, 0,
                "SHADOW must not be queried after HYPERV failure"
            );
            let zero_pfn = HOOKS.read().zero_page_hpa >> PAGE_SHIFT;
            assert_eq!(HOOKS.read().hidden_pages.as_slice(), &[b0, b1]);

            // SAFETY: Tables live inside mapped arena.
            unsafe {
                assert_eq!(
                    TableCarrierPool::read_4kb_leaf(hv_pml4, b0),
                    LEAF_DIRTY_ATTRS | (zero_pfn << PAGE_SHIFT)
                );
                assert_eq!(
                    TableCarrierPool::read_4kb_leaf(hv_pml4, b1),
                    LEAF_DIRTY_ATTRS | (zero_pfn << PAGE_SHIFT)
                );
                // Downstream leaves behind non-present PDE remain completely untouched.
                assert_eq!(TableCarrierPool::read_word(b2_pt_frame, 0), raw_b2);
                assert_eq!(TableCarrierPool::read_word(b2_pt_frame, 1), raw_b3);
                // `sh_pml4` completely untouched because `HYPERV` failed.
                assert_eq!(TableCarrierPool::read_4kb_leaf(sh_pml4, b0), raw_b0);
            }

            // Positive control: restore `b2`'s PDE present bits and retry `hide_with(b0, 4)`:
            // `b0, b1` deduplicate (no duplicates) and `b2, b3` append!
            // SAFETY: Restoring valid saved PDE inside live arena.
            unsafe {
                TableCarrierPool::write_word(b2_pd_frame, b2_pde_idx, b2_saved_pde);
                assert_eq!(
                    hide_with(&HOOKS, || hv_cr3, || sh_cr3, b0, 4),
                    HideOutcome {
                        ok: true,
                        mutated: true
                    }
                );
            }
            assert_eq!(HOOKS.read().hidden_pages.as_slice(), &[b0, b1, b2, b3]);
            // SAFETY: All 4 leaves in both roots now point to `zero_pfn`.
            unsafe {
                for gpa in [b0, b1, b2, b3] {
                    assert_eq!(
                        TableCarrierPool::read_4kb_leaf(hv_pml4, gpa),
                        LEAF_DIRTY_ATTRS | (zero_pfn << PAGE_SHIFT)
                    );
                    assert_eq!(
                        TableCarrierPool::read_4kb_leaf(sh_pml4, gpa),
                        LEAF_DIRTY_ATTRS | (zero_pfn << PAGE_SHIFT)
                    );
                }
            }

            // 2. `HYPERV` full success + `SHADOW` non-present failure at index 1 of 3 -> returns
            // `false`, and ALL 3 `HYPERV`-modified GPAs remain durably retained in `hidden_pages`!
            let s0: PhysAddr = 0x0000_0000_00BF_F000; // PDE 5, PTE 511
            let s1: PhysAddr = 0x0000_0000_00C0_0000; // PDE 6, PTE 0 (non-present in SHADOW)
            let s2: PhysAddr = 0x0000_0000_00C0_1000; // PDE 6, PTE 1
            let raw_s = LEAF_DIRTY_ATTRS | (0x0000_0000_0002_2000u64 << PAGE_SHIFT);
            // SAFETY: Frames inside `0..reserved`.
            let (sh_s1_pd, sh_s1_pde_idx, sh_s1_pt, sh_s1_saved_pde) = unsafe {
                pool.map_4kb(hv_pml4, s0, raw_s);
                pool.map_4kb(hv_pml4, s1, raw_s);
                pool.map_4kb(hv_pml4, s2, raw_s);

                pool.map_4kb(sh_pml4, s0, raw_s);
                let (pt_s1, _) = pool.map_4kb(sh_pml4, s1, raw_s);
                pool.map_4kb(sh_pml4, s2, raw_s);

                let va_s1 = VirtAddr(s1);
                let pml4e = TableCarrierPool::read_word(sh_pml4, va_s1.pml4e());
                let pdpt = ((pml4e & MASK_4KB_PFN_IN_RAW) >> PAGE_SHIFT) as usize;
                let pdpte = TableCarrierPool::read_word(pdpt, va_s1.pdpte());
                let pd = ((pdpte & MASK_4KB_PFN_IN_RAW) >> PAGE_SHIFT) as usize;
                let pde = TableCarrierPool::read_word(pd, va_s1.pde());
                TableCarrierPool::write_word(pd, va_s1.pde(), pde & !NONLEAF_TABLE_FLAGS);
                (pd, va_s1.pde(), pt_s1, pde)
            };

            // SAFETY: Valid synthetic tables.
            assert_eq!(
                unsafe { hide_with(&HOOKS, || hv_cr3, || sh_cr3, s0, 3) },
                HideOutcome {
                    ok: false,
                    mutated: true
                }
            );
            assert_eq!(
                HOOKS.read().hidden_pages.as_slice(),
                &[b0, b1, b2, b3, s0, s1, s2]
            );
            // SAFETY: Inspect both roots after `SHADOW` failure.
            unsafe {
                for gpa in [s0, s1, s2] {
                    assert_eq!(
                        TableCarrierPool::read_4kb_leaf(hv_pml4, gpa),
                        LEAF_DIRTY_ATTRS | (zero_pfn << PAGE_SHIFT)
                    );
                }
                assert_eq!(
                    TableCarrierPool::read_4kb_leaf(sh_pml4, s0),
                    LEAF_DIRTY_ATTRS | (zero_pfn << PAGE_SHIFT)
                );
                assert_eq!(TableCarrierPool::read_word(sh_s1_pt, 0), raw_s);
                assert_eq!(TableCarrierPool::read_word(sh_s1_pt, 1), raw_s);
            }

            // Positive control for `SHADOW` non-present guard: restore `s1`'s PDE present bits
            // and retry -> completes `SHADOW` without duplicating `[s0, s1, s2]` in `hidden_pages`.
            // SAFETY: Restoring valid saved PDE inside live arena.
            unsafe {
                TableCarrierPool::write_word(sh_s1_pd, sh_s1_pde_idx, sh_s1_saved_pde);
                assert_eq!(
                    hide_with(&HOOKS, || hv_cr3, || sh_cr3, s0, 3),
                    HideOutcome {
                        ok: true,
                        mutated: true
                    }
                );
                for gpa in [s0, s1, s2] {
                    assert_eq!(
                        TableCarrierPool::read_4kb_leaf(sh_pml4, gpa),
                        LEAF_DIRTY_ATTRS | (zero_pfn << PAGE_SHIFT)
                    );
                }
            }
            assert_eq!(
                HOOKS.read().hidden_pages.as_slice(),
                &[b0, b1, b2, b3, s0, s1, s2]
            );

            // 3. Partial `HYPERV` split OOM (2 MiB page 0 splits & hides; next 2 MiB page OOMs
            // during split) and separately `SHADOW` split OOM.
            let oom_hv_p0: PhysAddr = 0x0000_0000_011F_F000; // in 2 MiB 0x100_0000
            let oom_hv_p1: PhysAddr = 0x0000_0000_0120_0000; // in 2 MiB 0x120_0000
            // SAFETY: Frames inside `0..reserved`.
            let (oom_pd_frame, oom_pde1_idx) = unsafe {
                pool.map_2mb(hv_pml4, oom_hv_p0, 0x300, LARGE_ATTRS);
                pool.map_2mb(hv_pml4, oom_hv_p1, 0x301, LARGE_ATTRS)
            };

            // Reserve `hidden_pages` capacity via 2 extra existing entries? Already cap == 16,
            // len == 7, so 2 new entries require zero `hidden_pages` allocations!
            let mut held = Vec::new();
            while page::free_count() > 1 {
                held.push(page::alloc(1).expect("drain"));
            }
            assert_eq!(page::free_count(), 1);
            let mut sh_calls_oom = 0usize;
            // SAFETY: `hv_cr3` valid; exactly 1 free page lets `oom_hv_p0` split while `oom_hv_p1` OOMs.
            assert_eq!(
                unsafe {
                    hide_with(
                        &HOOKS,
                        || hv_cr3,
                        || {
                            sh_calls_oom += 1;
                            sh_cr3
                        },
                        oom_hv_p0,
                        2,
                    )
                },
                HideOutcome {
                    ok: false,
                    mutated: true
                }
            );
            assert_eq!(sh_calls_oom, 0);
            assert_eq!(page::free_count(), 0);
            assert_eq!(
                HOOKS.read().hidden_pages.as_slice(),
                &[b0, b1, b2, b3, s0, s1, s2, oom_hv_p0]
            );
            // SAFETY: First 2 MiB page split & hidden; second remains an unsplit 2 MiB large leaf.
            unsafe {
                assert_eq!(
                    (TableCarrierPool::read_4kb_leaf(hv_pml4, oom_hv_p0) & MASK_4KB_PFN_IN_RAW)
                        >> PAGE_SHIFT,
                    zero_pfn
                );
                assert_ne!(
                    TableCarrierPool::read_word(oom_pd_frame, oom_pde1_idx) & BIT_LARGE_PAGE,
                    0
                );
            }

            // `SHADOW` split OOM: `p0, p1` at disjoint PDE 10 (`0x140_0000`) are 4 KiB in `HYPERV`
            // (0 splits needed) and 2 MiB in `SHADOW` (needs 1 split page, 0 free -> `SHADOW`
            // fails, `HYPERV` entries retained!).
            let p0: PhysAddr = 0x0000_0000_0140_0000;
            let p1: PhysAddr = p0 + PAGE_SIZE as u64;
            // SAFETY: Frames inside `0..reserved`.
            unsafe {
                pool.map_4kb(hv_pml4, p0, raw_s);
                pool.map_4kb(hv_pml4, p1, raw_s);
                pool.map_2mb(sh_pml4, p0, 0x310, LARGE_ATTRS);
            }
            assert_eq!(page::free_count(), 0);
            // SAFETY: `hidden_pages` has capacity 16 (`len == 8`), so no tracking allocation occurs.
            assert_eq!(
                unsafe { hide_with(&HOOKS, || hv_cr3, || sh_cr3, p0, 2) },
                HideOutcome {
                    ok: false,
                    mutated: true
                }
            );
            assert_eq!(
                HOOKS.read().hidden_pages.as_slice(),
                &[b0, b1, b2, b3, s0, s1, s2, oom_hv_p0, p0, p1]
            );
            // SAFETY: Both `HYPERV` leaves were updated.
            unsafe {
                assert_eq!(
                    TableCarrierPool::read_4kb_leaf(hv_pml4, p0),
                    LEAF_DIRTY_ATTRS | (zero_pfn << PAGE_SHIFT)
                );
                assert_eq!(
                    TableCarrierPool::read_4kb_leaf(hv_pml4, p1),
                    LEAF_DIRTY_ATTRS | (zero_pfn << PAGE_SHIFT)
                );
            }

            // 4. Separate 1 GiB initial-allocation OOM (0 free pages) from post-publication OOM
            // (1 free page publishes the new PD then fails `split_2mb`), checking exact parent
            // words, allocation counts, and retry ownership (`AGENTS.md` §4.11).
            let gpa_1gb_oom: PhysAddr = 0x0000_0000_8000_2000; // disjoint PDPT index 2, PTE 2
            let orig_1gb_word = LARGE_ATTRS | (0x4u64 << LARGE_PAGE_1GB_SHIFT);
            // SAFETY: Frame inside `0..reserved`.
            let (gb_pdpt_frame, gb_pdpte_idx) =
                unsafe { pool.map_1gb(hv_pml4, gpa_1gb_oom, 0x4, LARGE_ATTRS) };
            assert_eq!(page::free_count(), 0);
            // Initial-allocation OOM: exact parent word unchanged, 0 allocations, untracked.
            // SAFETY: `hidden_pages` has capacity 16 (`len == 10`), no tracking allocation occurs.
            assert_eq!(
                unsafe { hide_with(&HOOKS, || hv_cr3, || Cr3::from_raw(0), gpa_1gb_oom, 1) },
                HideOutcome {
                    ok: false,
                    mutated: false
                }
            );
            assert_eq!(page::free_count(), 0);
            // SAFETY: Table remains live.
            assert_eq!(
                unsafe { TableCarrierPool::read_word(gb_pdpt_frame, gb_pdpte_idx) },
                orig_1gb_word
            );
            assert_eq!(HOOKS.read().hidden_pages.len(), 10);

            // Post-publication OOM: release exactly 1 page -> `split_1gb` publishes that PD into
            // `gb_pdpt_frame[gb_pdpte_idx]` and retains ownership while `split_2mb` OOMs.
            let one_pd = held.pop().expect("held page for PD");
            let published_pd_pfn = pfn_for_map(one_pd.as_ptr());
            // SAFETY: `one_pd` is its original 1-page allocation.
            unsafe { page::free(one_pd.as_ptr(), 1) };
            assert_eq!(page::free_count(), 1);
            // SAFETY: Valid synthetic tables; `hidden_pages` capacity already sufficient.
            assert_eq!(
                unsafe { hide_with(&HOOKS, || hv_cr3, || Cr3::from_raw(0), gpa_1gb_oom, 1) },
                HideOutcome {
                    ok: false,
                    mutated: false
                }
            );
            assert_eq!(page::free_count(), 0);
            // SAFETY: Parent PDPTE now encodes the published non-large PD table entry.
            assert_eq!(
                unsafe { TableCarrierPool::read_word(gb_pdpt_frame, gb_pdpte_idx) },
                make_table_entry(published_pd_pfn as usize)
            );
            assert_eq!(HOOKS.read().hidden_pages.len(), 10);

            // Retry with 1 more page: reuses the already-published PD, allocates only the PT,
            // hides `gpa_1gb_oom`, preserves sibling `(0x4 << 18) + 3`, and records `gpa_1gb_oom`.
            let one_pt = held.pop().expect("held page for PT");
            // SAFETY: `one_pt` is its original 1-page allocation.
            unsafe { page::free(one_pt.as_ptr(), 1) };
            assert_eq!(page::free_count(), 1);
            // SAFETY: Valid synthetic tables; 1 page suffices because the PD is already published.
            assert_eq!(
                unsafe { hide_with(&HOOKS, || hv_cr3, || Cr3::from_raw(0), gpa_1gb_oom, 1) },
                HideOutcome {
                    ok: true,
                    mutated: true
                }
            );
            assert_eq!(page::free_count(), 0);
            // SAFETY: Inspect published PDPTE, hidden leaf, and untouched sibling leaf.
            unsafe {
                assert_eq!(
                    TableCarrierPool::read_word(gb_pdpt_frame, gb_pdpte_idx),
                    make_table_entry(published_pd_pfn as usize)
                );
                assert_eq!(
                    (TableCarrierPool::read_4kb_leaf(hv_pml4, gpa_1gb_oom) & MASK_4KB_PFN_IN_RAW)
                        >> PAGE_SHIFT,
                    zero_pfn
                );
                assert_eq!(
                    (TableCarrierPool::read_4kb_leaf(hv_pml4, gpa_1gb_oom + PAGE_SIZE as u64)
                        & MASK_4KB_PFN_IN_RAW)
                        >> PAGE_SHIFT,
                    (0x4u64 << 18) + 3
                );
            }
            assert_eq!(
                HOOKS.read().hidden_pages.as_slice(),
                &[b0, b1, b2, b3, s0, s1, s2, oom_hv_p0, p0, p1, gpa_1gb_oom]
            );

            for p in held.drain(..) {
                // SAFETY: Every `p` is its original 1-page allocation.
                unsafe { page::free(p.as_ptr(), 1) };
            }
        };
        // SAFETY: Serialized single-threaded test; no pointers or allocations escape.
        unsafe { with_hide_arena(64, run) };
    }

    #[test]
    fn hide_heap_uses_separate_heap_inventory_and_handles_both_roots_and_partial_failure() {
        let run = |_arena: *mut u8, reserved: usize| {
            let mut pool = TableCarrierPool::new(reserved);
            let hv_pml4 = pool.alloc_frame();
            let sh_pml4 = pool.alloc_frame();
            let hv_cr3 = make_cr3(hv_pml4, NONZERO_CR3_FLAGS);
            let sh_cr3 = make_cr3(sh_pml4, NONZERO_CR3_FLAGS);

            let heap_base: PhysAddr = 0x0000_0000_0020_0000;
            let orig_hv = LEAF_DIRTY_ATTRS | (0x0000_0000_0005_0000u64 << PAGE_SHIFT);
            let orig_sh = LEAF_ALT_PRESENT_ATTRS | (0x0000_0000_0006_0000u64 << PAGE_SHIFT);

            // SAFETY: Frames inside `0..reserved`.
            unsafe {
                for i in 0..4u64 {
                    let gpa = heap_base + i * PAGE_SIZE as u64;
                    pool.map_4kb(hv_pml4, gpa, orig_hv);
                    pool.map_4kb(sh_pml4, gpa, orig_sh);
                }
            }

            let mut bi = BootInfo::default();
            bi.heap_range = PhysRange {
                base: heap_base as usize,
                size: 4 * PAGE_SIZE + 0x777, // floors to 4 pages
            };
            init_hide(&bi);

            // 1. First pass (like `first::handle_non_bsp` before `SHADOW` exists): hides heap in
            // `HYPERV` only, leaves `hidden_pages` completely empty (`len == 0, cap == 0`).
            let order = RefCell::new(Vec::new());
            // SAFETY: Valid synthetic tables; outside NMI.
            assert_eq!(
                unsafe {
                    hide_heap_with(
                        &HOOKS,
                        || {
                            order.borrow_mut().push("hyperv");
                            hv_cr3
                        },
                        || {
                            order.borrow_mut().push("shadow");
                            Cr3::from_raw(0)
                        },
                    )
                },
                HideOutcome {
                    ok: true,
                    mutated: true
                }
            );
            assert_eq!(*order.borrow(), ["hyperv", "shadow"]);
            let zero_hpa = HOOKS.read().zero_page_hpa;
            let zero_pfn = zero_hpa >> PAGE_SHIFT;
            assert_ne!(zero_hpa, 0);
            assert!(HOOKS.read().hidden_pages.is_empty());
            assert_eq!(HOOKS.read().hidden_pages.capacity(), 0);
            // SAFETY: Inspect both roots.
            unsafe {
                for i in 0..4u64 {
                    let gpa = heap_base + i * PAGE_SIZE as u64;
                    assert_eq!(
                        TableCarrierPool::read_4kb_leaf(hv_pml4, gpa),
                        LEAF_DIRTY_ATTRS | (zero_pfn << PAGE_SHIFT)
                    );
                    assert_eq!(TableCarrierPool::read_4kb_leaf(sh_pml4, gpa), orig_sh);
                }
            }

            // 2. Second pass (like `ensure_shadow` once `SHADOW` is published): reuses cached
            // `zero_page_hpa`, hides heap in both roots, still allocates zero `hidden_pages`.
            let free_before_second = page::free_count();
            // SAFETY: Valid synthetic tables; outside NMI.
            assert_eq!(
                unsafe { hide_heap_with(&HOOKS, || hv_cr3, || sh_cr3) },
                HideOutcome {
                    ok: true,
                    mutated: true
                }
            );
            assert_eq!(page::free_count(), free_before_second);
            assert_eq!(HOOKS.read().zero_page_hpa, zero_hpa);
            assert!(HOOKS.read().hidden_pages.is_empty());
            assert_eq!(HOOKS.read().hidden_pages.capacity(), 0);
            // SAFETY: Inspect `SHADOW` leaves.
            unsafe {
                for i in 0..4u64 {
                    let gpa = heap_base + i * PAGE_SIZE as u64;
                    assert_eq!(
                        TableCarrierPool::read_4kb_leaf(sh_pml4, gpa),
                        LEAF_ALT_PRESENT_ATTRS | (zero_pfn << PAGE_SHIFT)
                    );
                }
            }

            // 3. Partial `HYPERV` failure on `hide_heap_with` skips `read_shadow` and keeps
            // `hidden_pages` empty and `zero_page_hpa` cached.
            let unmapped_base: PhysAddr = 0x0000_0000_0200_0000;
            // SAFETY: Map only page 0 of a 2-page heap across a PDE boundary.
            unsafe {
                pool.map_4kb(hv_pml4, unmapped_base - PAGE_SIZE as u64, orig_hv);
            }
            bi.heap_range = PhysRange {
                base: (unmapped_base - PAGE_SIZE as u64) as usize,
                size: 2 * PAGE_SIZE,
            };
            init_hide(&bi);
            let mut sh_calls = 0usize;
            // SAFETY: Valid synthetic `hv_cr3`; second page is non-present.
            assert_eq!(
                unsafe {
                    hide_heap_with(
                        &HOOKS,
                        || hv_cr3,
                        || {
                            sh_calls += 1;
                            sh_cr3
                        },
                    )
                },
                HideOutcome {
                    ok: false,
                    mutated: true
                }
            );
            assert_eq!(sh_calls, 0);
            assert_eq!(HOOKS.read().zero_page_hpa, zero_hpa);
            assert!(HOOKS.read().hidden_pages.is_empty());
            assert_eq!(HOOKS.read().hidden_pages.capacity(), 0);
            assert_eq!(HOOKS.read().heap_gpa, unmapped_base - PAGE_SIZE as u64);
            assert_eq!(HOOKS.read().heap_pages, 2);
            // SAFETY: Page 0 of the 2-page heap range was hidden in `HYPERV` before page 1 failed.
            assert_eq!(
                unsafe {
                    TableCarrierPool::read_4kb_leaf(hv_pml4, unmapped_base - PAGE_SIZE as u64)
                },
                LEAF_DIRTY_ATTRS | (zero_pfn << PAGE_SHIFT)
            );
        };
        // SAFETY: Serialized single-threaded test; no pointers or allocations escape.
        unsafe { with_hide_arena(64, run) };
    }

    #[test]
    fn concurrent_hide_publishes_state_through_hooks_under_contention() {
        const TOTAL_PAGES: usize = 8;

        let run = |_arena: *mut u8, reserved: usize| {
            let mut pool = TableCarrierPool::new(reserved);
            let hv_pml4 = pool.alloc_frame();
            let sh_pml4 = pool.alloc_frame();
            let hv_cr3 = make_cr3(hv_pml4, NONZERO_CR3_FLAGS);
            let sh_cr3 = make_cr3(sh_pml4, NONZERO_CR3_FLAGS);

            let mut expected_gpas = [0u64; TOTAL_PAGES];
            for (i, slot) in expected_gpas.iter_mut().enumerate() {
                let gpa = 0x0000_0000_0030_0000 + (i as u64) * PAGE_SIZE as u64;
                *slot = gpa;
                let orig = LEAF_DIRTY_ATTRS | ((0x0004_0000 + i as u64) << PAGE_SHIFT);
                // SAFETY: Frames inside `0..reserved`.
                unsafe {
                    pool.map_4kb(hv_pml4, gpa, orig);
                    pool.map_4kb(sh_pml4, gpa, orig);
                }
            }
            let expected_zero_hpa = (reserved * PAGE_SIZE) as u64;

            // Relaxed-only coordination flags: `HOOKS` is the SOLE Release/Acquire payload
            // publication edge after worker spawn (`AGENTS.md` §4.11, `PORTING.md` §5 #26).
            let aborted = AtomicBool::new(false);
            let in_hide_write = AtomicBool::new(false);
            let saw_contention = AtomicBool::new(false);
            let writer_active = AtomicBool::new(false);
            let writer_finished = AtomicBool::new(false);
            let worker_saw_post_start = AtomicBool::new(false);
            let validated_while_active = AtomicUsize::new(0);

            assert_hooks_unlocked();

            std::thread::scope(|scope| {
                let mut producer_abort = AbortFlagOnDrop::new(&aborted);

                let reader = scope.spawn(|| {
                    let mut worker_abort = AbortFlagOnDrop::new(&aborted);

                    // 1. Wait until `hide_with` itself is inside its `HOOKS.write()` critical
                    // section, then observe genuine `try_read` / `try_write` contention.
                    wait_until_bounded(
                        &aborted,
                        || in_hide_write.load(Ordering::Relaxed),
                        "reader waiting for hide_with to enter HOOKS.write()",
                    );
                    assert!(
                        HOOKS.try_read().is_none(),
                        "HOOKS.try_read must fail while hide_with holds HOOKS.write()"
                    );
                    assert!(
                        HOOKS.try_write().is_none(),
                        "HOOKS.try_write must fail while hide_with holds HOOKS.write()"
                    );
                    saw_contention.store(true, Ordering::Relaxed);

                    // 2. Validate post-start `zero_page_hpa` and `hidden_pages` updates through
                    // `HOOKS.read()` before join while producer remains active, rejecting any torn
                    // `zero_page_hpa != 0 && len == 0` observation and bounding missing publication.
                    let mut wait_yields = 0usize;
                    let mut post_finish_yields = 0usize;
                    loop {
                        assert!(
                            !aborted.load(Ordering::Relaxed),
                            "peer aborted while waiting for hidden_pages publication"
                        );
                        let done = {
                            let state = HOOKS.read();
                            let len = state.hidden_pages.len();
                            if state.zero_page_hpa == 0 {
                                assert_eq!(len, 0);
                                assert_eq!(state.hidden_pages.capacity(), 0);
                                false
                            } else {
                                assert_eq!(state.zero_page_hpa, expected_zero_hpa);
                                assert!(
                                    len >= 1,
                                    "reader must not observe torn zero_page_hpa before first hidden page commits"
                                );
                                assert!(len <= TOTAL_PAGES);
                                assert!(state.hidden_pages.capacity() >= len);
                                assert_eq!(state.hidden_pages.as_slice(), &expected_gpas[..len]);
                                if writer_active.load(Ordering::Relaxed) {
                                    validated_while_active.fetch_add(1, Ordering::Relaxed);
                                }
                                worker_saw_post_start.store(true, Ordering::Relaxed);
                                len == TOTAL_PAGES
                            }
                        };
                        if done {
                            break;
                        }
                        if writer_finished.load(Ordering::Relaxed) {
                            post_finish_yields += 1;
                            assert!(
                                post_finish_yields < POST_FINISH_GRACE_YIELDS,
                                "producer finished without publishing all {TOTAL_PAGES} hidden_pages"
                            );
                        }
                        wait_yields += 1;
                        assert!(
                            wait_yields < MAX_WAIT_YIELDS,
                            "timed out waiting for all hidden_pages entries to publish via HOOKS"
                        );
                        std::thread::yield_now();
                    }

                    assert!(
                        validated_while_active.load(Ordering::Relaxed) > 0,
                        "worker must validate post-start payload while producer is active"
                    );
                    worker_abort.disarm();
                });

                writer_active.store(true, Ordering::Relaxed);
                // Publish first page post-start; inside `hide_with`'s own `HOOKS.write()` guard
                // (`zero_page_hpa` already set, `hidden_pages` still empty), pause in `read_hyperv`
                // until the reader observes contention, and confirm the same write guard stays held
                // across `read_shadow`.
                // SAFETY: Valid synthetic tables on the mapped producer thread; outside NMI.
                assert_eq!(
                    unsafe {
                        hide_with(
                            &HOOKS,
                            || {
                                assert!(HOOKS.try_read().is_none());
                                assert!(HOOKS.try_write().is_none());
                                in_hide_write.store(true, Ordering::Relaxed);
                                wait_until_bounded(
                                    &aborted,
                                    || saw_contention.load(Ordering::Relaxed),
                                    "producer waiting for reader contention observation inside hide_with",
                                );
                                hv_cr3
                            },
                            || {
                                assert!(
                                    HOOKS.try_read().is_none(),
                                    "single HOOKS.write() guard must remain held through read_shadow"
                                );
                                assert!(
                                    HOOKS.try_write().is_none(),
                                    "single HOOKS.write() guard must remain held through read_shadow"
                                );
                                sh_cr3
                            },
                            expected_gpas[0],
                            1,
                        )
                    },
                    HideOutcome {
                        ok: true,
                        mutated: true
                    }
                );
                wait_until_bounded(
                    &aborted,
                    || worker_saw_post_start.load(Ordering::Relaxed),
                    "producer waiting for worker to validate post-start update while active",
                );

                for &gpa in &expected_gpas[1..] {
                    // SAFETY: Valid synthetic tables on the mapped producer thread; outside NMI.
                    assert_eq!(
                        unsafe { hide_with(&HOOKS, || hv_cr3, || sh_cr3, gpa, 1) },
                        HideOutcome {
                            ok: true,
                            mutated: true
                        }
                    );
                    std::thread::yield_now();
                }
                writer_active.store(false, Ordering::Relaxed);
                writer_finished.store(true, Ordering::Relaxed);

                // Keep `producer_abort` armed through join and assertions (`AGENTS.md` §4.11).
                reader.join().expect("reader worker panicked");
                assert!(saw_contention.load(Ordering::Relaxed));
                assert!(worker_saw_post_start.load(Ordering::Relaxed));
                assert!(validated_while_active.load(Ordering::Relaxed) > 0);
                producer_abort.disarm();
            });

            assert_eq!(HOOKS.read().zero_page_hpa, expected_zero_hpa);
            assert_eq!(HOOKS.read().hidden_pages.as_slice(), &expected_gpas);
            assert_hooks_unlocked();
        };
        // SAFETY: Serialized test; worker thread is joined inside `std::thread::scope` before
        // `HooksResetGuard`, `with_identity_map`, and `with_reserved` tear down, and no pointers
        // escape `run`.
        unsafe { with_hide_arena(64, run) };
    }

    #[test]
    fn single_page_shadow_failure_reports_mutated_so_callers_flush_hyperv_tlbs() {
        let run = |_arena: *mut u8, reserved: usize| {
            let mut pool = TableCarrierPool::new(reserved);
            let hv_pml4 = pool.alloc_frame();
            let empty_sh_pml4 = pool.alloc_frame();
            let hv_cr3 = make_cr3(hv_pml4, NONZERO_CR3_FLAGS);
            let sh_cr3 = make_cr3(empty_sh_pml4, NONZERO_CR3_FLAGS);

            let gpa: PhysAddr = 0x0000_0000_0005_0000;
            // Disjoint 2 MiB PDE (`0x40_0000`, non-present PDE) so `find_split_leaf` returns null.
            let unmapped_gpa: PhysAddr = 0x0000_0000_0040_0000;
            let orig_hv = LEAF_DIRTY_ATTRS | (0x0000_0000_0003_4000u64 << PAGE_SHIFT);
            // SAFETY: Frames lie inside `0..reserved` in the live mapped arena.
            unsafe {
                pool.map_4kb(hv_pml4, gpa, orig_hv);
            }

            // 1. Clean failure on HYPERV leaf miss (zero PTE mutations -> mutated == false).
            // SAFETY: `hv_cr3` and `sh_cr3` map valid synthetic tables inside the arena.
            assert_eq!(
                unsafe { hide_with(&HOOKS, || hv_cr3, || sh_cr3, unmapped_gpa, 1) },
                HideOutcome {
                    ok: false,
                    mutated: false
                }
            );
            assert!(HOOKS.read().hidden_pages.is_empty());

            // 2. Partial failure (`HidePage` shape: `page_count == 1`): HYPERV leaf is updated
            //    and recorded in `hidden_pages`, then SHADOW lookup fails -> MUST report
            //    `ok: false, mutated: true` so `HcType::HidePage` still runs `flush_all()`.
            // SAFETY: `hv_cr3` maps `gpa`, `sh_cr3` is an empty valid PML4 inside the arena.
            assert_eq!(
                unsafe { hide_with(&HOOKS, || hv_cr3, || sh_cr3, gpa, 1) },
                HideOutcome {
                    ok: false,
                    mutated: true
                }
            );
            let zero_pfn = HOOKS.read().zero_page_hpa >> PAGE_SHIFT;
            assert_eq!(HOOKS.read().hidden_pages.as_slice(), &[gpa]);
            // SAFETY: `hv_pml4` lives inside the active arena.
            assert_eq!(
                unsafe { TableCarrierPool::read_4kb_leaf(hv_pml4, gpa) },
                LEAF_DIRTY_ATTRS | (zero_pfn << PAGE_SHIFT)
            );
        };

        // SAFETY: Serialized single-threaded test; no pointers or allocations escape.
        unsafe { with_hide_arena(64, run) };
    }
}
