//! SLAT shadow-hook controller (`hook.hpp` / `hook.cpp`).
//!
//! Reference sources:
//! - `reference-hyper-reV/hyperv-attachment/src/slat/hook/hook.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/slat/hook/hook.cpp`
//!
//! # Lock Hierarchy, Atomicity, & Retirement Boundaries (`docs/PORTING.md` §4, §5 #10, #11, #35, #36, #37, #39, #62, #63)
//!
//! - [`SHADOW_MTX`] sits at **Lock Level 1** (outermost) and serializes one-time lazy construction
//!   of `slat::cr3::SHADOW` (`cr3::init_shadow`) together with hiding the declared attachment heap
//!   (`hide_heap`, Lock Level 2 -> Level 5). [`ensure_shadow`] drops [`SHADOW_MTX`] strictly
//!   before [`add`] acquires [`HOOKS`] (`RwSpinLock<HookState>`, **Lock Level 2**).
//! - Both [`add`] and [`remove`] (as well as [`swap`] and [`swap_pair`]) drop their
//!   `HOOKS.write()` guard strictly **before** calling [`cache::flush_all`] (which broadcasts
//!   cross-CPU NMIs). None of [`init`], [`add`], [`remove`], [`swap`], or [`swap_pair`] is
//!   NMI-safe.
//! - **Ring -1 hidden-heap shadow backing:** [`add`], [`swap`], and [`swap_pair`] never map a
//!   guest/usermode page directly as a live `SHADOW` backing frame. Instead they validate the
//!   caller's transient 4 KiB staging buffer via `MemRead`-style bounded / [`PhysMemGuard`]
//!   translation (`mem::guest::copy_from_guest_va_guarded` using `HYPERV` SLAT), allocate a 4 KiB
//!   page from the Ring -1 hidden heap via `page::alloc_with_reserve(1, SHADOW_HEAP_RESERVE_PAGES)`
//!   (reserving 256 free pages so shadow backing can never starve SLAT page-split PT or slab
//!   allocations), copy the 4 KiB staging bytes into that private Ring -1 page, and record
//!   `shadow_owned: true` in [`HookInfo`]. Guest staging walks run with **no** attachment locks
//!   held; any unpublished private page is freed immediately on failure.
//! - In [`add`], the new [`HookInfo`] node is pushed onto `HookState.list` **before** mutating
//!   either `HYPERV` or `SHADOW` leaf PTEs so slab OOM fails cleanly with zero partial PTE
//!   corruption and immediately frees the still-private shadow page.
//! - Live leaf `SlatPte` mutations snapshot the aligned 8-byte entry once via `read_volatile`,
//!   update only the target permission/PFN fields on the local value, and publish the whole word
//!   via one aligned `AtomicU64::store(Ordering::Release)` — never forming `&` or `&mut` to live
//!   page tables.
//! - Before [`remove`] requests a 2 MiB merge via `slat::cr3::merge_with_state`,
//!   [`is_2mb_merge_blocked`] checks **all four** attachment inventories (`docs/PORTING.md` §5 #10):
//!   remaining hooks in `HookState.list`, the declared hidden heap range `(heap_gpa, heap_pages)`,
//!   tracked arbitrary hidden pages in `HookState.hidden_pages`, and tracked split-execute grants in
//!   `HookState.split_exec_grants`. Any heap-owned 4 KiB PT page retired by a 2 MiB merge AND any
//!   Ring -1-owned 4 KiB shadow page superseded by [`swap`]/[`swap_pair`] or unlinked by [`remove`]
//!   is reclaimed via `mem::alloc::page::free` strictly **after** every initialized vCPU has
//!   acknowledged the post-unlink shootdown epoch (`cache::min_acked_epoch() >= retire_epoch`),
//!   deferring unacknowledged frames in `HookState.retired_pts`.

pub mod cache;
mod hide;
mod info;
pub(in crate::slat) mod page_split;

pub use hide::{HideOutcome, hide, hide_heap, init_hide};
pub(in crate::slat) use info::{
    HOOKS, HookInfo, HookState, HooksLock, RetiredPt, SplitExecGrant,
};
#[cfg(test)]
use info::{RETIRED_PT_QUEUE_CAP, RetiredPtQueue};

use crate::arch::{
    self, SlatPte,
    defs::{LARGE_PAGE_SHIFT, PAGE_MASK, PAGE_SHIFT, PAGE_SIZE, PagePerm, PhysAddr},
};
use crate::mem::{
    self,
    alloc::page,
    guest::{
        IDENTITY_MAP_LIMIT, PhysMemGuard, WalkedTableSet, active_phys_mem_guard,
        copy_from_guest_va_guarded, translate_slat_bounded_recording,
        translate_va_with_slat_bounded_recording, validate_dual_map_remove_gpa,
        validate_dual_map_request,
    },
};
use crate::slat::cr3;
use crate::sync::SpinLock;
use core::mem::{align_of, size_of};
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicU64, Ordering};
use ia32::cr::Cr3;
use shared::boot_info::BootInfo;
use shared::hypercall::{
    DUAL_MAP_FLAG_ALLOW_A_EQ_ORIG, DUAL_MAP_FLAG_BACKING_VA, DUAL_MAP_FLAG_SHADOW_RX,
    DualMapRequest, DualMapResponse, DualMapStatus, normalize_cr3,
};

/// Minimum free 4 KiB pages reserved in the Ring -1 hidden heap after any hook shadow-page
/// allocation (`1 MiB`) so shadow-page backing can never starve SLAT page-split PT or slab
/// allocations.
pub const SHADOW_HEAP_RESERVE_PAGES: usize = 256;

/// Bitmask clearing the 12-bit 4 KiB page offset (`~page_mask`, `0xFFFF_FFFF_FFFF_F000`).
const PAGE_ALIGN_MASK: PhysAddr = !(PAGE_MASK as u64);

/// Maximum representable 36-bit 4 KiB physical frame number (`bits [47:12]`).
const PFN_4K_MAX: u64 = (1u64 << 36) - 1;

/// Upper exclusive bound of 48-bit physical addresses walked by 4-level SLAT paging.
const PHYS_48_LIMIT: PhysAddr = 1u64 << 48;

/// Size of one 2 MiB large page in bytes (`1 << 21 == 0x20_0000`).
const LARGE_PAGE_2MB_SIZE: PhysAddr = 1u64 << LARGE_PAGE_SHIFT;

/// Bitmask for the 21-bit offset within a 2 MiB large page (`0x1F_FFFF`).
const LARGE_PAGE_2MB_MASK: PhysAddr = LARGE_PAGE_2MB_SIZE - 1;

/// Bitmask clearing the 21-bit offset within a 2 MiB large page (`0xFFFF_FFFF_FFE0_0000`).
const LARGE_PAGE_2MB_ALIGN_MASK: PhysAddr = !LARGE_PAGE_2MB_MASK;

/// Serializes one-time lazy construction and heap-hiding of `slat::cr3::SHADOW` (**Lock Level 1**,
/// outermost lock, non-NMI-safe).
///
/// Mirrors file-private `shadow_mtx` in `reference-hyper-reV/hyperv-attachment/src/slat/hook/hook.cpp`.
/// Lock order (`docs/PORTING.md` §4): `SHADOW_MTX` (1) -> `HOOKS` (2) -> `slab::BUCKETS[i]` (4) ->
/// `page::PAGE_MTX` (5).
static SHADOW_MTX: SpinLock<()> = SpinLock::new(());

const _: () = {
    assert!(size_of::<usize>() == 8);
    assert!(size_of::<PhysAddr>() == 8);
    assert!(PAGE_SHIFT == 12);
    assert!(PAGE_SIZE == 0x1000);
    assert!(PAGE_MASK == 0x0FFF);
    assert!(PAGE_ALIGN_MASK == 0xFFFF_FFFF_FFFF_F000);
    assert!(PFN_4K_MAX == 0x000F_FFFF_FFFF);
    assert!(PHYS_48_LIMIT == (1u64 << 48));
    assert!(LARGE_PAGE_SHIFT == 21);
    assert!(LARGE_PAGE_2MB_SIZE == 0x0020_0000);
    assert!(LARGE_PAGE_2MB_MASK == 0x001F_FFFF);
    assert!(LARGE_PAGE_2MB_ALIGN_MASK == 0xFFFF_FFFF_FFE0_0000);
    assert!(SHADOW_HEAP_RESERVE_PAGES == 256);
    assert!(size_of::<AtomicU64>() == 8 && align_of::<AtomicU64>() == 8);
    assert!(size_of::<SlatPte>() == 8 && align_of::<SlatPte>() == 8);
    assert!(checked_shadow_pfn(0).is_none());
    assert!(checked_shadow_pfn(1).is_none());
    assert!(checked_shadow_pfn(PAGE_SIZE | 1).is_none());
    assert!(matches!(checked_shadow_pfn(PAGE_SIZE), Some(1)));
    assert!(checked_shadow_pfn(IDENTITY_MAP_LIMIT as usize).is_none());
    const MAX_IDMAP_PFN: u64 = (IDENTITY_MAP_LIMIT - PAGE_SIZE as u64) >> PAGE_SHIFT;
    assert!(matches!(
        checked_shadow_pfn((IDENTITY_MAP_LIMIT - PAGE_SIZE as u64) as usize),
        Some(MAX_IDMAP_PFN)
    ));

    // Pin O(1) wrapping heap-to-2MiB intersection boundary checks at compile time.
    assert!(!heap_intersects_2mb_region(0x0020_0000, 0, 0x0020_0000));
    assert!(heap_intersects_2mb_region(0x0020_0000, 1, 0x0020_0000));
    assert!(!heap_intersects_2mb_region(0x0020_0000, 1, 0x0000_0000));
    assert!(!heap_intersects_2mb_region(0x0020_0000, 1, 0x0040_0000));
    assert!(!heap_intersects_2mb_region(0x003F_F000, 1, 0x0040_0000));
    assert!(heap_intersects_2mb_region(0x003F_F000, 2, 0x0040_0000));
    assert!(!heap_intersects_2mb_region(
        0xFFFF_FFFF_FFFF_F000,
        1,
        0x0000_0000
    ));
    assert!(heap_intersects_2mb_region(
        0xFFFF_FFFF_FFFF_F000,
        2,
        0x0000_0000
    ));
    assert!(!heap_intersects_2mb_region(
        0xFFFF_FFFF_FFE0_0000,
        512,
        0x0000_0000
    ));
    assert!(heap_intersects_2mb_region(
        0xFFFF_FFFF_FFE0_0000,
        513,
        0x0000_0000
    ));

    // Pin O(1) wrapping 4 KiB heap-membership check.
    assert!(!phys_in_heap_range(0x0020_0000, 0x0020_0000, 0));
    assert!(!phys_in_heap_range(0x001F_F000, 0x0020_0000, 2));
    assert!(phys_in_heap_range(0x0020_0000, 0x0020_0000, 2));
    assert!(phys_in_heap_range(0x0020_1000, 0x0020_0000, 2));
    assert!(!phys_in_heap_range(0x0020_2000, 0x0020_0000, 2));
    assert!(phys_in_heap_range(0x0000_0000, 0xFFFF_FFFF_FFFF_F000, 2));
    assert!(!phys_in_heap_range(0x0000_0000, 0xFFFF_FFFF_FFFF_F000, 1));
};

/// Returns `true` if `addr`'s 4 KiB page lies within the declared wrapping heap range
/// `[heap_gpa, heap_gpa + heap_pages * PAGE_SIZE)` (matching `hide.rs` wrapping arithmetic).
#[inline]
const fn phys_in_heap_range(addr: PhysAddr, heap_gpa: PhysAddr, heap_pages: usize) -> bool {
    if heap_pages == 0 {
        return false;
    }
    const TOTAL_4K_PAGES: u64 = 1u64 << (64 - PAGE_SHIFT);
    const PFN_64_MASK: u64 = TOTAL_4K_PAGES - 1;
    let count = heap_pages as u64;
    if count >= TOTAL_4K_PAGES {
        return true;
    }
    let start_pfn = heap_gpa >> PAGE_SHIFT;
    let addr_pfn = addr >> PAGE_SHIFT;
    let dist = addr_pfn.wrapping_sub(start_pfn) & PFN_64_MASK;
    dist < count
}

/// Bit 3 of `HookInfo::orig_hyperv_perm`: set on Intel EPT iff the original leaf had
/// `user_mode_execute != execute_access` (split MBEC supervisor/user execute state).
#[cfg(feature = "intel")]
const INTEL_UME_XOR_BIT: u8 = 1 << 3;

/// Compactly encodes a leaf `SlatPte`'s architectural permission bits into `u8`:
/// - bits `[2:0]`: `PagePerm` (`READ | WRITE | EXECUTE`),
/// - bit `3` (Intel only): `execute_access ^ user_mode_execute` so MBEC split-execute leaves
///   restore bit-for-bit identically while ordinary leaves (`X == UME`) equal `PagePerm.0`.
#[inline]
fn encode_slat_perm(entry: SlatPte) -> u8 {
    let perm = arch::slat_perm(entry);
    #[cfg(feature = "intel")]
    {
        let exec = (perm & PagePerm::EXECUTE) != PagePerm::NONE;
        let ume = entry.user_mode_execute();
        perm.0 | if exec != ume { INTEL_UME_XOR_BIT } else { 0 }
    }
    #[cfg(feature = "amd")]
    {
        perm.0
    }
}

/// Restores a leaf `SlatPte`'s architectural permission bits previously saved by
/// [`encode_slat_perm`].
#[inline]
fn restore_slat_perm(entry: &mut SlatPte, saved: u8) {
    let perm = PagePerm(saved & PagePerm::RWX.0);
    arch::slat_set_perm(entry, perm);
    #[cfg(feature = "intel")]
    if (saved & INTEL_UME_XOR_BIT) != 0 {
        let exec = (perm & PagePerm::EXECUTE) != PagePerm::NONE;
        entry.set_user_mode_execute(!exec);
    }
}

/// Validates an unmasked physical address of a newly allocated Ring -1 hidden-heap shadow page:
/// nonzero, 4 KiB-aligned, strictly within the 512 GiB identity map (`[phys, phys + 4 KiB) <=
/// IDENTITY_MAP_LIMIT`), and representable in the declared 36-bit `[47:12]` leaf PFN field.
#[inline]
const fn checked_shadow_pfn(phys: usize) -> Option<u64> {
    if phys == 0 || (phys & PAGE_MASK) != 0 {
        return None;
    }
    let phys_u64 = phys as u64;
    let Some(end) = phys_u64.checked_add(PAGE_SIZE as u64) else {
        return None;
    };
    if end > IDENTITY_MAP_LIMIT {
        return None;
    }
    let pfn = phys_u64 >> PAGE_SHIFT;
    if pfn > PFN_4K_MAX {
        return None;
    }
    Some(pfn)
}

/// Freshly allocated, still-private Ring -1 hidden-heap shadow page (`ptr`, `hpa`).
///
/// Must either be published into `HookInfo` + `SHADOW` PTE (transferring ownership for deferred
/// epoch-acked reclamation) or freed immediately via `free_private` on any failure path.
#[derive(Clone, Copy)]
struct PrivateShadowPage {
    ptr: NonNull<u8>,
    hpa: PhysAddr,
}

/// Allocates a 4 KiB page from Ring -1's hidden heap via `alloc_page`, validates its HPA
/// (`checked_shadow_pfn`), and copies the 4 KiB guest staging image into it via `copy_staging`.
///
/// If validation or staging copy fails, immediately frees the still-private page via
/// `free_private` and returns `None` with zero leaked pages.
#[inline]
fn stage_owned_shadow_page<FAlloc, FFreePriv, FCopy>(
    alloc_page: &mut FAlloc,
    free_private: &mut FFreePriv,
    mut copy_staging: FCopy,
) -> Option<PrivateShadowPage>
where
    FAlloc: FnMut() -> Option<(NonNull<u8>, PhysAddr)>,
    FFreePriv: FnMut(NonNull<u8>, PhysAddr),
    FCopy: FnMut(*mut u8) -> bool,
{
    let (ptr, hpa) = alloc_page()?;
    if checked_shadow_pfn(hpa as usize).is_none() {
        free_private(ptr, hpa);
        return None;
    }
    if !copy_staging(ptr.as_ptr()) {
        free_private(ptr, hpa);
        return None;
    }
    Some(PrivateShadowPage { ptr, hpa })
}

/// Allocates one zeroed 4 KiB page from Ring -1's hidden heap while preserving at least
/// `reserve_pages` free pages for SLAT page splits and slab allocations.
///
/// Acquires `page::PAGE_MTX` (Lock Level 5) briefly and releases it before returning. Not NMI-safe.
fn alloc_owned_shadow_page(reserve_pages: usize) -> Option<(NonNull<u8>, PhysAddr)> {
    let ptr = page::alloc_with_reserve(1, reserve_pages)?;
    let phys = mem::phys_for_map(ptr.as_ptr());
    if checked_shadow_pfn(phys).is_none() {
        // SAFETY: `ptr` is a freshly allocated, still-private, exclusively owned 1-page
        // allocation from `page::alloc_with_reserve(1, _)` that was never published.
        unsafe { page::free(ptr.as_ptr(), 1) };
        return None;
    }
    Some((ptr, phys as PhysAddr))
}

/// Immediately frees an unpublished, still-private 4 KiB Ring -1 hidden-heap shadow page on an
/// error path (no SLAT PTE ever referenced it, so no shootdown is required).
///
/// # Safety
/// - Must never be called from NMI context (acquires `page::PAGE_MTX`, Lock Level 5).
/// - `ptr` must be an exclusively owned, never-published 1-page allocation from
///   `mem::alloc::page` with no remaining references.
#[inline]
unsafe fn free_private_shadow_page(ptr: NonNull<u8>) {
    // SAFETY: Caller guarantees `ptr` is an exclusively owned unpublished 1-page allocation.
    unsafe { page::free(ptr.as_ptr(), 1) };
}

/// Returns `true` if any 4 KiB page `heap_gpa.wrapping_add((i as u64).wrapping_mul(PAGE_SIZE as u64))`
/// for `i in 0..heap_pages` falls inside the 2 MiB region `[region_base, region_base + 2 MiB)`
/// (matching `hide.rs`'s 64-bit unsigned wrapping page arithmetic in `O(1)` time).
#[inline]
const fn heap_intersects_2mb_region(
    heap_gpa: PhysAddr,
    heap_pages: usize,
    region_base: PhysAddr,
) -> bool {
    if heap_pages == 0 {
        return false;
    }

    const TOTAL_4K_PAGES: u64 = 1u64 << (64 - PAGE_SHIFT);
    const PFN_64_MASK: u64 = TOTAL_4K_PAGES - 1;

    let count = heap_pages as u64;
    if count >= TOTAL_4K_PAGES {
        return true;
    }

    let aligned_region = region_base & LARGE_PAGE_2MB_ALIGN_MASK;
    if (heap_gpa & LARGE_PAGE_2MB_ALIGN_MASK) == aligned_region {
        return true;
    }

    // `heap_gpa` starts outside `aligned_region`, so advancing +1 page mod 2^52 enters the
    // non-wrapping 512-page interval `[aligned_region >> 12, (aligned_region >> 12) + 511]`
    // strictly at its lower boundary `aligned_region >> 12`.
    let start_pfn = heap_gpa >> PAGE_SHIFT;
    let region_start_pfn = aligned_region >> PAGE_SHIFT;
    let dist_to_region = region_start_pfn.wrapping_sub(start_pfn) & PFN_64_MASK;
    dist_to_region < count
}

/// Returns `true` if merging the 2 MiB SLAT region containing `gpa` is blocked by any of the
/// four attachment inventories (`docs/PORTING.md` §5 #10, #63):
/// 1. Any remaining active hook in `state.list` inside the same 2 MiB region,
/// 2. Any 4 KiB page of the declared hidden heap range `[state.heap_gpa, state.heap_pages)`
///    intersecting the same 2 MiB region (with 64-bit wrapping page arithmetic matching `hide.rs`),
/// 3. Any tracked arbitrary hidden page in `state.hidden_pages` inside the same 2 MiB region,
/// 4. Any tracked cross-page split-execute grant in `state.split_exec_grants` inside the same
///    2 MiB region.
#[inline]
pub(in crate::slat) fn is_2mb_merge_blocked(state: &HookState, gpa: PhysAddr) -> bool {
    let region_base = gpa & LARGE_PAGE_2MB_ALIGN_MASK;

    for entry in &state.list {
        if (entry.gpa & LARGE_PAGE_2MB_ALIGN_MASK) == region_base {
            return true;
        }
    }

    if heap_intersects_2mb_region(state.heap_gpa, state.heap_pages, region_base) {
        return true;
    }

    for &hidden_gpa in state.hidden_pages.as_slice() {
        if (hidden_gpa & LARGE_PAGE_2MB_ALIGN_MASK) == region_base {
            return true;
        }
    }

    for grant in state.split_exec_grants.as_slice() {
        if (grant.page_gpa & LARGE_PAGE_2MB_ALIGN_MASK) == region_base {
            return true;
        }
    }

    false
}

/// Publishes a locally modified `SlatPte` value to a live 8-byte-aligned leaf slot using one
/// aligned `AtomicU64` `Release` store (`docs/PORTING.md` §5 #11, #37).
///
/// # Safety
/// - `pte` must be non-null, 8-byte-aligned, live, and exclusively software-owned (no concurrent
///   Rust or external software readers/writers and no conflicting Rust `&`/`&mut` references) with
///   compatible raw write provenance.
/// - Caller must separately establish either hardware page-walker / A/D-updater quiescence on
///   `pte` or all architectural x86-64 conditions required for in-place live leaf-PTE updates
///   (including subsequent local/remote SLAT/TLB cache synchronization).
#[inline]
unsafe fn store_pte_release(pte: *mut SlatPte, entry: SlatPte) {
    // SAFETY: Caller guarantees `pte` is non-null, 8-byte-aligned, live, and exclusively
    // software-owned with compatible raw write provenance; `SlatPte` is `#[repr(transparent)]`
    // over `u64` (8-byte size/align matching `AtomicU64`).
    unsafe {
        AtomicU64::from_ptr(pte.cast::<u64>()).store(entry.raw(), Ordering::Release);
    }
}

/// Result of [`ensure_shadow`] / [`ensure_shadow_with`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EnsureShadowOutcome {
    /// `true` iff `SHADOW` is published and (when newly initialized) `hide_heap` succeeded.
    ok: bool,
    /// `true` iff this call newly initialized `SHADOW` and/or `hide_heap` modified SLAT mappings,
    /// requiring a cross-vCPU SLAT TLB shootdown (`cache::flush_all`) after releasing locks even
    /// if `ok == false` or a subsequent hook commit fails.
    needs_flush: bool,
}

/// Injectable core for [`ensure_shadow`] (`hook.cpp:30-43`, `docs/PORTING.md` §4, §5 #35, #63).
///
/// Acquires `shadow_mtx` (Lock Level 1), checks `read_shadow().raw() != 0`, and if unpublished
/// invokes `init_shadow()`. If `!ok || read_shadow().raw() == 0`, returns
/// `EnsureShadowOutcome { ok: false, needs_flush: false }`; otherwise invokes `hide_heap_fn()`
/// while `shadow_mtx` remains held, then releases `shadow_mtx` before returning whether
/// `hide_heap` succeeded and whether SLAT mappings changed (`needs_flush`).
fn ensure_shadow_with<FShadow, FInitShadow, FHideHeap>(
    shadow_mtx: &SpinLock<()>,
    mut read_shadow: FShadow,
    init_shadow: FInitShadow,
    hide_heap_fn: FHideHeap,
) -> EnsureShadowOutcome
where
    FShadow: FnMut() -> Cr3,
    FInitShadow: FnOnce() -> bool,
    FHideHeap: FnOnce() -> HideOutcome,
{
    let _guard = shadow_mtx.lock();

    if read_shadow().raw() != 0 {
        return EnsureShadowOutcome {
            ok: true,
            needs_flush: false,
        };
    }

    let ok = init_shadow();
    if !ok || read_shadow().raw() == 0 {
        return EnsureShadowOutcome {
            ok: false,
            needs_flush: false,
        };
    }

    let hide_out = hide_heap_fn();
    EnsureShadowOutcome {
        ok: hide_out.ok,
        needs_flush: hide_out.ok || hide_out.mutated,
    }
}

/// Ensures `slat::cr3::SHADOW` is constructed and the attachment heap is hidden in both SLAT
/// hierarchies (`hook.cpp:30-43`).
///
/// Acquires [`SHADOW_MTX`] (Lock Level 1), invokes [`cr3::init_shadow`] and [`hide_heap`] (Lock
/// Level 2 -> Level 5) on first initialization, and unconditionally releases [`SHADOW_MTX`] before
/// returning.
///
/// # Safety
/// - Must never be called from NMI context or while holding [`SHADOW_MTX`], [`HOOKS`], or any
///   higher-numbered lock (`docs/PORTING.md` §4).
/// - Caller must uphold all [`cr3::init_shadow`] and [`hide_heap`] preconditions (`cr3::init()`
///   happens-before, live identity-mapped SLAT tables, §5 #36 read-only snapshot stability on
///   `HYPERV` during deep copy, initialized/disjoint/round-trip-mapped `mem::alloc::page`, and
///   live leaf-PTE update preconditions).
#[must_use]
unsafe fn ensure_shadow() -> EnsureShadowOutcome {
    ensure_shadow_with(
        &SHADOW_MTX,
        cr3::shadow,
        || {
            // SAFETY: `SHADOW_MTX` (Lock Level 1) is held exclusively; caller upholds all
            // `cr3::init_shadow` non-NMI, `cr3::init()` happens-before, table stability (§5 #36),
            // and allocator preconditions.
            unsafe { cr3::init_shadow() }
        },
        || {
            // SAFETY: `SHADOW_MTX` (Lock Level 1) is held outer, `HOOKS` is not held, `SHADOW`
            // was just published by `cr3::init_shadow`, and caller upholds all `hide_heap`
            // preconditions.
            unsafe { hide_heap() }
        },
    )
}

/// Returns a retired, shootdown-quiesced 4 KiB SLAT page-table frame back to `mem::alloc::page`
/// after defensively verifying that its identity-mapped address belongs to the allocatable
/// (non-reserved) page-allocator arena.
///
/// # Safety
/// - Must never be called from NMI context (acquires `page::PAGE_MTX`, Lock Level 5).
/// - `pt_phys` must have been unlinked from every SLAT hierarchy strictly before its shootdown
///   epoch and every logical processor must have completed its SLAT cache flush for that epoch
///   (`cache::min_acked_epoch() >= retire_epoch`), with no remaining live software or hardware
///   references to the frame.
#[inline]
unsafe fn free_retired_pt_page(pt_phys: PhysAddr) {
    let ptr = mem::map_phys::<u8>(pt_phys as usize);
    if page::is_freeable_page(ptr.cast_const()) {
        // SAFETY: `ptr` is verified 4 KiB-aligned inside the allocatable arena prefix and caller
        // guarantees `pt_phys` is exclusively owned, unlinked, and shootdown-quiesced.
        unsafe { page::free(ptr, 1) };
    }
}

/// Reclaims every retired 4 KiB PT frame in `state.retired_pts` whose `retire_epoch <= min_acked`,
/// invoking `free_page(pt_phys)` in FIFO order after removing each eligible entry from the queue.
#[inline]
pub(in crate::slat) fn reclaim_retired_pts_in_state<F>(
    state: &mut HookState,
    min_acked: u64,
    free_page: F,
) -> usize
where
    F: FnMut(PhysAddr),
{
    state.retired_pts.reclaim_eligible(min_acked, free_page)
}

/// Best-effort non-blocking reclamation of retired 4 KiB PT pages under `hooks`.
///
/// Fast-paths lock-free when `hooks.retired_pt_count() == 0`. Otherwise attempts
/// `hooks.try_write()` (Lock Level 2 -> Level 5 `page::PAGE_MTX`) and frees every queued PT page
/// whose `retire_epoch <= read_min_acked()`.
#[inline]
pub(in crate::slat) fn try_reclaim_retired_pts_with<FMinAcked, FFree>(
    hooks: &HooksLock,
    read_min_acked: FMinAcked,
    free_page: FFree,
) -> usize
where
    FMinAcked: FnOnce() -> u64,
    FFree: FnMut(PhysAddr),
{
    if hooks.retired_pt_count() == 0 {
        return 0;
    }
    let Some(mut state) = hooks.try_write() else {
        return 0;
    };
    let min_acked = read_min_acked();
    reclaim_retired_pts_in_state(&mut state, min_acked, free_page)
}

/// Best-effort non-blocking reclamation of retired 4 KiB PT pages from global [`HOOKS`] using
/// [`cache::min_acked_epoch`] and `mem::alloc::page::free`.
///
/// Lock-free no-op when no retired PT pages are queued. Safe to invoke after [`cache::flush_all`]
/// completes outside NMI context with no locks held.
///
/// # Safety
/// - Must never be called from NMI context or while holding any lock at level `>= 2`.
/// - Every entry queued in `HOOKS.retired_pts` must have been unlinked from all SLAT tables
///   strictly before its `retire_epoch` and exclusively owned by `mem::alloc::page`.
pub(in crate::slat) unsafe fn try_reclaim_retired_pts() -> usize {
    try_reclaim_retired_pts_with(&HOOKS, cache::min_acked_epoch, |pt_phys| {
        // SAFETY: Entry passed `retire_epoch <= min_acked_epoch()`, caller guarantees non-NMI
        // lock-clean context and valid unlink-before-epoch retirement provenance.
        unsafe { free_retired_pt_page(pt_phys) };
    })
}

/// Injectable core for [`add`] (`hook.cpp:51-79`, `docs/PORTING.md` §4, §5 #11, #36, #37, #63)
/// extended with Ring -1 hidden-heap shadow-page backing.
///
/// Execution and lock-order invariants:
/// 1. Validates `gpa < PHYS_48_LIMIT`, `staging_len == PAGE_SIZE`, and canonical 48-bit
///    `[staging_va, staging_va + PAGE_SIZE)` upfront with zero locks or allocations.
/// 2. If active hooks exist, performs a brief `hooks.read()` pre-check rejecting duplicate hooks
///    on `page_gpa` before allocating or walking guest staging memory, then releases `hooks.read()`.
/// 3. Performs best-effort reclamation of already-acked retired pages (`try_reclaim_retired_pts_with`)
///    so freshly reclaimed Ring -1 pages are available before enforcing the shadow heap watermark.
/// 4. With **no** attachment locks held, allocates a 4 KiB Ring -1 hidden-heap page via
///    `alloc_shadow` and populates it via `copy_staging(staging_va, dst)` (`PhysMemGuard`-guarded
///    2D guest walk). On any watermark/OOM/validation/copy failure, frees any private page via
///    `free_private` and returns `false` with zero `SHADOW` construction, zero PTE mutation, and
///    zero shootdowns.
/// 5. Invokes `ensure_shadow_fn()` (Lock Level 1 `SHADOW_MTX`, released before Lock Level 2). On
///    failure, immediately frees the unpublished private shadow page via `free_private` and, if
///    `ensure_shadow_fn` already modified SLAT mappings (`needs_flush`), invokes `flush_all()`
///    with zero locks held before returning `false`.
/// 6. Under `hooks.write()` (Lock Level 2): reclaims eligible `state.retired_pts`, re-checks
///    duplicate `page_gpa` (TOCTOU-safe), resolves both leaf PTEs, snapshots both entries by value,
///    records `HookInfo { gpa, original_hpa, shadow_hpa: staged.hpa, shadow_owned: true }` BEFORE
///    mutating either PTE (freeing the still-private shadow page on slab OOM with both PTEs
///    untouched), publishes `active_hook_count`, commits `PagePerm::RW` on `orig_pte` and
///    `(staged.hpa >> PAGE_SHIFT, PagePerm::RWX)` on `shadow_pte` via aligned `AtomicU64`
///    `Release` stores.
/// 7. Drops `hooks.write()` strictly before freeing on failure or calling `flush_all()`. On
///    commit failure, still invokes `flush_all()` with zero locks held whenever `ensure_shadow_fn`
///    newly initialized `SHADOW` / changed mappings (`needs_flush`).
///
/// # Safety
/// - Caller must not already hold `hooks`, `SHADOW_MTX`, or any lock at level `>= 3`, and must not
///   execute in NMI context.
/// - Whenever `find_leaf` returns a non-null `*mut SlatPte`, that pointer must be 8-byte-aligned,
///   live, initialized, and exclusively software-owned with compatible raw read/write provenance
///   (and the two leaf slots for `HYPERV` and `SHADOW` must be distinct), upholding the §5 #11 /
///   #36 / #37 live-leaf snapshot and atomic `Release` publication boundaries.
#[allow(clippy::too_many_arguments)]
#[must_use]
unsafe fn add_with_reclaim<
    FEnsure,
    FHyperv,
    FShadow,
    FAllocShadow,
    FFreePrivate,
    FCopyStaging,
    FFindLeaf,
    FFlush,
    FMinAcked,
    FFreeRetired,
>(
    hooks: &HooksLock,
    ensure_shadow_fn: FEnsure,
    read_hyperv: FHyperv,
    read_shadow: FShadow,
    mut alloc_shadow: FAllocShadow,
    mut free_private: FFreePrivate,
    mut copy_staging: FCopyStaging,
    mut find_leaf: FFindLeaf,
    flush_all: FFlush,
    mut read_min_acked: FMinAcked,
    mut free_retired: FFreeRetired,
    gpa: PhysAddr,
    staging_va: u64,
    staging_len: u64,
) -> bool
where
    FEnsure: FnOnce() -> EnsureShadowOutcome,
    FHyperv: FnOnce() -> Cr3,
    FShadow: FnOnce() -> Cr3,
    FAllocShadow: FnMut() -> Option<(NonNull<u8>, PhysAddr)>,
    FFreePrivate: FnMut(NonNull<u8>, PhysAddr),
    FCopyStaging: FnMut(u64, *mut u8) -> bool,
    FFindLeaf: FnMut(Cr3, PhysAddr) -> *mut SlatPte,
    FFlush: FnOnce(),
    FMinAcked: FnMut() -> u64,
    FFreeRetired: FnMut(PhysAddr),
{
    if gpa >= PHYS_48_LIMIT
        || staging_len != PAGE_SIZE as u64
        || !mem::guest::is_valid_va_range(staging_va, staging_len)
    {
        return false;
    }

    let page_gpa = gpa & PAGE_ALIGN_MASK;

    // Fast fail-closed duplicate pre-check before allocating hidden-heap memory or walking guest
    // staging tables. Re-checked authoritatively under `hooks.write()` below.
    if hooks.active_hook_count() != 0 {
        let state = hooks.read();
        if state
            .list
            .iter()
            .any(|entry| (entry.gpa & PAGE_ALIGN_MASK) == page_gpa)
        {
            return false;
        }
    }

    // Reclaim any already-acked retired frames before checking the shadow reserve watermark.
    let _ = try_reclaim_retired_pts_with(hooks, &mut read_min_acked, &mut free_retired);

    // Stage the private Ring -1 hidden-heap shadow page with zero attachment locks held.
    let Some(staged) = stage_owned_shadow_page(&mut alloc_shadow, &mut free_private, |dst| {
        copy_staging(staging_va, dst)
    }) else {
        return false;
    };

    let ensure_out = ensure_shadow_fn();
    if !ensure_out.ok {
        free_private(staged.ptr, staged.hpa);
        if ensure_out.needs_flush {
            flush_all();
        }
        return false;
    }

    let mut committed = false;
    {
        let mut state = hooks.write();

        if !state.retired_pts.is_empty() {
            let min_acked = read_min_acked();
            reclaim_retired_pts_in_state(&mut state, min_acked, &mut free_retired);
        }

        // Authoritative fail-closed duplicate check under `hooks.write()` so concurrent callers
        // can never overwrite an active hook's `shadow_hpa` or orphan its original HPA.
        let duplicate = state
            .list
            .iter()
            .any(|entry| (entry.gpa & PAGE_ALIGN_MASK) == page_gpa);
        if !duplicate {
            let hyperv_cr3 = read_hyperv();
            let orig_pte = find_leaf(hyperv_cr3, page_gpa);
            if !orig_pte.is_null() {
                let shadow_cr3 = read_shadow();
                let shadow_pte = find_leaf(shadow_cr3, page_gpa);
                if !shadow_pte.is_null() {
                    // SAFETY: Both `orig_pte` and `shadow_pte` are non-null, 8-byte-aligned, live,
                    // initialized, and exclusively software-owned with compatible raw read/write
                    // provenance; snapshot by value via volatile load without forming `&`/`&mut`
                    // to live page-table memory (`docs/PORTING.md` §5 #11, #36).
                    let mut orig_entry = unsafe { orig_pte.read_volatile() };
                    let mut shadow_entry = unsafe { shadow_pte.read_volatile() };

                    let original_hpa = orig_entry.page_frame_number() << PAGE_SHIFT;

                    // Push metadata BEFORE mutating either PTE so slab OOM fails cleanly with both
                    // PTEs untouched (`docs/PORTING.md` §5 #63).
                    let orig_hyperv_perm = encode_slat_perm(orig_entry);
                    if state
                        .list
                        .push_front(HookInfo {
                            gpa: page_gpa,
                            original_hpa,
                            shadow_hpa: staged.hpa,
                            hyperv_hpa: original_hpa,
                            shadow_owned: true,
                            dual_mapped: false,
                            orig_hyperv_perm,
                        })
                        .is_ok()
                    {
                        // Publish the incremented active hook count BEFORE making `orig_pte`
                        // non-executable so no peer vCPU hitting `orig_pte` can take the zero-hook
                        // fast path in `violation::handle`.
                        state.publish_active_hook_count();

                        arch::slat_set_perm(&mut orig_entry, PagePerm::RW);
                        // SAFETY: Caller upholds aligned `AtomicU64` `Release` live-leaf
                        // publication preconditions on `orig_pte` (`docs/PORTING.md` §5 #11, #37).
                        unsafe { store_pte_release(orig_pte, orig_entry) };

                        shadow_entry.set_page_frame_number(staged.hpa >> PAGE_SHIFT);
                        arch::slat_set_perm(&mut shadow_entry, PagePerm::RWX);
                        // SAFETY: Caller upholds aligned `AtomicU64` `Release` live-leaf
                        // publication preconditions on `shadow_pte` (`docs/PORTING.md` §5 #11, #37).
                        unsafe { store_pte_release(shadow_pte, shadow_entry) };

                        committed = true;
                    }
                }
            }
        }
    }

    if !committed {
        free_private(staged.ptr, staged.hpa);
        if ensure_out.needs_flush {
            flush_all();
        }
        return false;
    }

    flush_all();
    true
}

/// Test convenience wrapper around [`add_with_reclaim`] supplying a synthetic pre-validated
/// Ring -1 shadow HPA with no-op staging/retirement callbacks for PTE-focused unit tests.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
#[must_use]
unsafe fn add_with<FEnsure, FHyperv, FShadow, FFindLeaf, FFlush>(
    hooks: &HooksLock,
    ensure_shadow_fn: FEnsure,
    read_hyperv: FHyperv,
    read_shadow: FShadow,
    find_leaf: FFindLeaf,
    flush_all: FFlush,
    gpa: PhysAddr,
    shadow_hpa: PhysAddr,
) -> bool
where
    FEnsure: FnOnce() -> bool,
    FHyperv: FnOnce() -> Cr3,
    FShadow: FnOnce() -> Cr3,
    FFindLeaf: FnMut(Cr3, PhysAddr) -> *mut SlatPte,
    FFlush: FnOnce(),
{
    const SYNTH_STAGING_VA: u64 = 0x0000_7FF6_0010_0000;
    // SAFETY: Forwarded directly to `add_with_reclaim` under identical caller preconditions;
    // `copy_staging` is a no-op so `NonNull::dangling()` is never dereferenced.
    unsafe {
        add_with_reclaim(
            hooks,
            || EnsureShadowOutcome {
                ok: ensure_shadow_fn(),
                needs_flush: false,
            },
            read_hyperv,
            read_shadow,
            || Some((NonNull::dangling(), shadow_hpa)),
            |_, _| {},
            |_, _| true,
            find_leaf,
            flush_all,
            || 0,
            |_| {},
            gpa,
            SYNTH_STAGING_VA,
            PAGE_SIZE as u64,
        )
    }
}

/// Cleans up `split_exec_grants` associated with a removed hook or dual-mapped page `page_gpa`
/// and revokes `PagePerm::EXECUTE` on each tracked `SHADOW` neighbor leaf no longer needed by any
/// remaining split grant or active hook/dual-map entry.
///
/// # Safety
/// Caller holds `HOOKS.write()` exclusively and upholds live-leaf `find_leaf` / `store_pte_release`
/// preconditions on `shadow_cr3`.
unsafe fn cleanup_split_exec_grants<FFindLeaf>(
    state: &mut HookState,
    shadow_cr3: Cr3,
    page_gpa: PhysAddr,
    find_leaf: &mut FFindLeaf,
) where
    FFindLeaf: FnMut(Cr3, PhysAddr) -> *mut SlatPte,
{
    // Drop any stale split-execute tracking targeting `page_gpa` itself (whose SHADOW PTE was just
    // restored to `PagePerm::RW`; if another active hook still needs a split into `page_gpa`,
    // `page_split` will cleanly re-grant and re-record it on demand).
    let mut idx = state.split_exec_grants.len();
    while idx > 0 {
        idx -= 1;
        if state.split_exec_grants[idx].page_gpa == page_gpa {
            let _ = state.split_exec_grants.remove(idx);
        }
    }

    // Remove all split-execute grants owned by `page_gpa` and revoke `PagePerm::EXECUTE` on each
    // neighbor page that is no longer referenced by any remaining split grant and is not itself
    // an active hook or dual-mapped entry.
    let mut idx = state.split_exec_grants.len();
    while idx > 0 {
        idx -= 1;
        if state.split_exec_grants[idx].hook_gpa == page_gpa {
            let grant = state.split_exec_grants.remove(idx);
            let target = grant.page_gpa;
            let still_needed = state
                .split_exec_grants
                .as_slice()
                .iter()
                .any(|other| other.page_gpa == target)
                || state
                    .list
                    .iter()
                    .any(|h| (h.gpa & PAGE_ALIGN_MASK) == target);
            if !still_needed {
                let split_pte = find_leaf(shadow_cr3, target);
                if !split_pte.is_null() {
                    // SAFETY: `split_pte` is non-null, 8-byte-aligned, live, initialized, and
                    // exclusively software-owned with compatible raw provenance.
                    let mut split_entry = unsafe { split_pte.read_volatile() };
                    let perm = arch::slat_perm(split_entry) & !PagePerm::EXECUTE;
                    arch::slat_set_perm(&mut split_entry, perm);
                    // SAFETY: Caller upholds aligned `AtomicU64` `Release` publication.
                    unsafe { store_pte_release(split_pte, split_entry) };
                }
            }
        }
    }
}

/// Injectable core for [`remove`] (`hook.cpp:81-118`, `docs/PORTING.md` §4, §5 #10, #11, #62, #63).
///
/// Under `hooks.write()`, first reclaims any previously retired PT frames whose
/// `retire_epoch <= read_min_acked()`, removes the active entry matching
/// `page_gpa = gpa & !PAGE_MASK`, restores `orig_pte` (`PagePerm::RWX`) and `shadow_pte`
/// (`entry.original_hpa >> PAGE_SHIFT`, `PagePerm::RW` — non-executable so subsequent 2 MiB merges
/// never make a shadow region executable) via aligned `AtomicU64` `Release` stores, cleans up any
/// `page_split` tracking entries associated with `page_gpa`, and revokes `PagePerm::EXECUTE` on
/// tracked split neighbor pages no longer needed by any remaining hook or split grant. When
/// [`is_2mb_merge_blocked`] reports all four inventories clear for `page_gpa`'s 2 MiB region,
/// invokes `merge_fn` on `HYPERV` and `SHADOW` and captures any heap-owned `replaced_pt_phys`
/// from each [`cr3::MergeOutcome`]. Drops `hooks.write()` strictly before invoking `flush_all()`
/// when `found` is `true`, then reclaims immediately if `quiesce.target_epoch <= read_min_acked()`
/// or enqueues the retired PT page(s) in `HookState.retired_pts` for deferred epoch-based
/// reclamation.
///
/// # Safety
/// - Caller must not already hold `hooks` or any lock at level `>= 3`, and must not execute in
///   NMI context.
/// - Whenever `find_leaf` returns a non-null `*mut SlatPte`, that pointer must be 8-byte-aligned,
///   live, initialized, and exclusively software-owned with compatible raw read/write provenance,
///   upholding the §5 #11 / #36 / #37 live-leaf snapshot and atomic `Release` publication
///   boundaries.
#[allow(clippy::too_many_arguments)]
#[must_use]
unsafe fn remove_with_reclaim<FHyperv, FShadow, FFindLeaf, FMerge, FFlush, FMinAcked, FFree>(
    hooks: &HooksLock,
    mut read_hyperv: FHyperv,
    mut read_shadow: FShadow,
    mut find_leaf: FFindLeaf,
    mut merge_fn: FMerge,
    flush_all: FFlush,
    mut read_min_acked: FMinAcked,
    mut free_page: FFree,
    gpa: PhysAddr,
) -> bool
where
    FHyperv: FnMut() -> Cr3,
    FShadow: FnMut() -> Cr3,
    FFindLeaf: FnMut(Cr3, PhysAddr) -> *mut SlatPte,
    FMerge: FnMut(Cr3, PhysAddr, &HookState) -> cr3::MergeOutcome,
    FFlush: FnOnce() -> cache::QuiesceResult,
    FMinAcked: FnMut() -> u64,
    FFree: FnMut(PhysAddr),
{
    let page_gpa = gpa & PAGE_ALIGN_MASK;
    let mut found = false;
    // Slots [0..2]: optional heap-owned 4 KiB PT frames retired by 2 MiB merges in HYPERV/SHADOW.
    // Slot  [2]: optional Ring -1-owned 4 KiB shadow backing page unlinked from SHADOW.
    let mut retired: [Option<PhysAddr>; 3] = [None, None, None];

    {
        let mut state = hooks.write();

        if !state.retired_pts.is_empty() {
            let min_acked = read_min_acked();
            reclaim_retired_pts_in_state(&mut state, min_acked, &mut free_page);
        }

        let mut removed_entry: Option<HookInfo> = None;
        state.list.remove_if(|entry| {
            // Fail closed on `dual_mapped` entries: `HookRemove` only removes ordinary hooks;
            // dual-mapped pages must be torn down via `DualMapRemove`.
            if removed_entry.is_none()
                && !entry.dual_mapped
                && (entry.gpa & PAGE_ALIGN_MASK) == page_gpa
            {
                removed_entry = Some(*entry);
                true
            } else {
                false
            }
        });

        if let Some(entry) = removed_entry {
            found = true;

            let hyperv_cr3 = read_hyperv();
            let orig_pte = find_leaf(hyperv_cr3, page_gpa);
            if !orig_pte.is_null() {
                // SAFETY: `orig_pte` is non-null, 8-byte-aligned, live, initialized, and
                // exclusively software-owned with compatible raw read/write provenance
                // (`docs/PORTING.md` §5 #11, #36, #37).
                let mut orig_entry = unsafe { orig_pte.read_volatile() };
                arch::slat_set_perm(&mut orig_entry, PagePerm::RWX);
                // SAFETY: Caller upholds aligned `AtomicU64` `Release` live-leaf publication
                // preconditions on `orig_pte` (`docs/PORTING.md` §5 #11, #37).
                unsafe { store_pte_release(orig_pte, orig_entry) };
            }

            let shadow_cr3 = read_shadow();
            let shadow_pte = find_leaf(shadow_cr3, page_gpa);
            let mut shadow_unlinked = false;
            if !shadow_pte.is_null() {
                // SAFETY: `shadow_pte` is non-null, 8-byte-aligned, live, initialized, and
                // exclusively software-owned with compatible raw read/write provenance
                // (`docs/PORTING.md` §5 #11, #36, #37).
                let mut shadow_entry = unsafe { shadow_pte.read_volatile() };
                shadow_entry.set_page_frame_number(entry.original_hpa >> PAGE_SHIFT);
                // Restore SHADOW to non-executable `PagePerm::RW` BEFORE any 2 MiB merge so
                // unhooked shadow pages (and merged 2 MiB shadow PDEs) stay NX.
                arch::slat_set_perm(&mut shadow_entry, PagePerm::RW);
                // SAFETY: Caller upholds aligned `AtomicU64` `Release` live-leaf publication
                // preconditions on `shadow_pte` (`docs/PORTING.md` §5 #11, #37).
                unsafe { store_pte_release(shadow_pte, shadow_entry) };
                shadow_unlinked = true;
            }

            // SAFETY: `HOOKS.write()` is held exclusively and caller upholds live-leaf
            // `find_leaf`/`store_pte_release` preconditions on `shadow_cr3`.
            unsafe { cleanup_split_exec_grants(&mut state, shadow_cr3, page_gpa, &mut find_leaf) };

            if !is_2mb_merge_blocked(&state, page_gpa) {
                let hyperv_cr3 = read_hyperv();
                let hv_out = merge_fn(hyperv_cr3, page_gpa, &state);
                if hv_out.owned_by_heap {
                    retired[0] = hv_out.replaced_pt_phys;
                }
                let shadow_cr3 = read_shadow();
                let sh_out = merge_fn(shadow_cr3, page_gpa, &state);
                if sh_out.owned_by_heap && sh_out.replaced_pt_phys != retired[0] {
                    retired[1] = sh_out.replaced_pt_phys;
                }
            }

            // Queue the Ring -1-owned shadow page for deferred epoch-acked reclamation strictly
            // after verifying its `SHADOW` leaf PTE was overwritten (unlinked). Never free inline
            // before `flush_all()`, and conservatively retain if `shadow_pte` was null.
            if shadow_unlinked && entry.shadow_owned && entry.shadow_hpa != 0 {
                let owned_hpa = entry.shadow_hpa & PAGE_ALIGN_MASK;
                if owned_hpa != 0
                    && Some(owned_hpa) != retired[0]
                    && Some(owned_hpa) != retired[1]
                {
                    retired[2] = Some(owned_hpa);
                }
            }
        }
    }

    if found {
        let quiesce = flush_all();
        let has_newly_retired = retired.iter().any(Option::is_some);
        if has_newly_retired || hooks.retired_pt_count() > 0 {
            let mut state = hooks.write();
            let min_acked = read_min_acked();
            reclaim_retired_pts_in_state(&mut state, min_acked, &mut free_page);

            for pt_phys in retired.into_iter().flatten() {
                if quiesce.target_epoch > 0 {
                    if quiesce.target_epoch <= min_acked {
                        free_page(pt_phys);
                    } else {
                        // Defer reclamation until every vCPU acknowledges `quiesce.target_epoch`.
                        // If the fixed-size queue is saturated by stalled vCPUs, conservatively
                        // retain the page unfreed rather than causing UAF or panicking.
                        let _ = state.retired_pts.push(RetiredPt {
                            pt_phys,
                            retire_epoch: quiesce.target_epoch,
                        });
                    }
                }
            }
        }
    }

    found
}

/// Test convenience wrapper around [`remove_with_reclaim`] for unit tests that mock `merge_fn`
/// without heap-owned PT reclamation.
#[cfg(test)]
#[must_use]
unsafe fn remove_with<FHyperv, FShadow, FFindLeaf, FMerge, FFlush>(
    hooks: &HooksLock,
    read_hyperv: FHyperv,
    read_shadow: FShadow,
    find_leaf: FFindLeaf,
    mut merge_fn: FMerge,
    flush_all: FFlush,
    gpa: PhysAddr,
) -> bool
where
    FHyperv: FnMut() -> Cr3,
    FShadow: FnMut() -> Cr3,
    FFindLeaf: FnMut(Cr3, PhysAddr) -> *mut SlatPte,
    FMerge: FnMut(Cr3, PhysAddr, &HookState),
    FFlush: FnOnce(),
{
    // SAFETY: Forwarded directly to `remove_with_reclaim` under identical caller preconditions.
    unsafe {
        remove_with_reclaim(
            hooks,
            read_hyperv,
            read_shadow,
            find_leaf,
            |root, addr, state| {
                merge_fn(root, addr, state);
                cr3::MergeOutcome {
                    ok: true,
                    replaced_pt_phys: None,
                    owned_by_heap: false,
                }
            },
            || {
                flush_all();
                cache::QuiesceResult {
                    fully_acked: true,
                    target_epoch: 1,
                }
            },
            || 1,
            |_| {},
            gpa,
        )
    }
}

/// Validated single-page shadow replacement target collected under `HOOKS.write()` before
/// publishing any mutation.
#[derive(Clone, Copy)]
struct ValidatedSwap {
    page_gpa: PhysAddr,
    new_shadow_hpa: PhysAddr,
    shadow_pte: *mut SlatPte,
    shadow_entry: SlatPte,
}

/// Injectable core for [`swap`] (`N = 1`) and [`swap_pair`] (`N = 2`), atomically allocating fresh
/// Ring -1 hidden-heap shadow page(s), copying validated guest staging image(s), publishing ONLY
/// the `SHADOW` leaf PFN(s), and retiring superseded Ring -1-owned shadow page(s) via the
/// epoch-acknowledged deferred reclamation queue.
///
/// Execution and lock-order invariants (never acquires `SHADOW_MTX`):
/// 1. Validates `N >= 1`, `staging_len == PAGE_SIZE`, target GPAs `< PHYS_48_LIMIT` and pairwise
///    distinct, and canonical 48-bit `[staging_va, staging_va + PAGE_SIZE)` ranges upfront with
///    zero locks or allocations.
/// 2. Brief read-only pre-check (`read_shadow().raw() != 0` and all target GPAs active in
///    `hooks.read()`) to fail fast with zero heap allocations or guest walks on unpublished
///    `SHADOW` or unhooked target GPAs.
/// 3. Reclaims any already-acked retired frames (`try_reclaim_retired_pts_with`) before checking
///    the shadow heap reserve watermark.
/// 4. With **no** attachment locks held, allocates `N` 4 KiB Ring -1 hidden-heap pages via
///    `alloc_shadow` and populates each via `copy_staging(staging_va, dst)` (`PhysMemGuard`-guarded
///    2D guest walk). On any watermark/OOM/validation/copy failure, immediately frees every
///    already-staged unpublished private page via `free_private` and returns `false` with zero
///    mutations and zero shootdowns.
/// 5. Under `hooks.write()` (Lock Level 2): reclaims eligible `state.retired_pts`, authoritatively
///    re-validates `shadow_cr3 != 0`, active hook presence for all `N` GPAs, and non-null,
///    pairwise-distinct, present `SHADOW` leaf PTEs BEFORE mutating any state. On failure, drops
///    `hooks.write()`, immediately frees all `N` unpublished private pages via `free_private`, and
///    returns `false` leaving old live shadow pages untouched.
/// 6. Commits every entry by recording any superseded Ring -1-owned `old_shadow_hpa` (when
///    `info.shadow_owned`), updating `info.shadow_hpa = new_hpa` and `info.shadow_owned = true`
///    (leaving `gpa` and `original_hpa` untouched), and publishing ONLY each `SHADOW` leaf's PFN
///    via one aligned `AtomicU64` `Release` store (`store_pte_release`), leaving `HYPERV`
///    completely untouched.
/// 7. Drops `hooks.write()` strictly BEFORE invoking the bounded epoch-acked `flush_all()`, then
///    reclaims superseded owned shadow page(s) if `quiesce.target_epoch <= read_min_acked()` or
///    enqueues them in `state.retired_pts` for deferred epoch-acked reclamation.
///
/// # Safety
/// - Caller must not already hold `hooks` or any lock at level `>= 3`, and must not execute in
///   NMI context.
/// - Whenever `find_leaf` returns a non-null `*mut SlatPte`, that pointer must be 8-byte-aligned,
///   live, initialized, and exclusively software-owned under `hooks.write()` with compatible raw
///   read/write provenance, upholding `docs/PORTING.md` §5 #11, #36, and #37.
#[allow(clippy::too_many_arguments)]
#[must_use]
unsafe fn swap_pages_with<
    const N: usize,
    FShadow,
    FAllocShadow,
    FFreePrivate,
    FCopyStaging,
    FFindLeaf,
    FFlush,
    FMinAcked,
    FFreeRetired,
>(
    hooks: &HooksLock,
    mut read_shadow: FShadow,
    mut alloc_shadow: FAllocShadow,
    mut free_private: FFreePrivate,
    mut copy_staging: FCopyStaging,
    mut find_leaf: FFindLeaf,
    flush_all: FFlush,
    mut read_min_acked: FMinAcked,
    mut free_retired: FFreeRetired,
    pairs: [(PhysAddr, u64); N],
    staging_len: u64,
) -> bool
where
    FShadow: FnMut() -> Cr3,
    FAllocShadow: FnMut() -> Option<(NonNull<u8>, PhysAddr)>,
    FFreePrivate: FnMut(NonNull<u8>, PhysAddr),
    FCopyStaging: FnMut(u64, *mut u8) -> bool,
    FFindLeaf: FnMut(Cr3, PhysAddr) -> *mut SlatPte,
    FFlush: FnOnce() -> cache::QuiesceResult,
    FMinAcked: FnMut() -> u64,
    FFreeRetired: FnMut(PhysAddr),
{
    if N == 0 || staging_len != PAGE_SIZE as u64 {
        return false;
    }

    let mut page_gpas = [0u64; N];
    let mut staging_vas = [0u64; N];
    for i in 0..N {
        let raw_gpa = pairs[i].0;
        let va = pairs[i].1;
        if raw_gpa >= PHYS_48_LIMIT || !mem::guest::is_valid_va_range(va, staging_len) {
            return false;
        }
        let page_gpa = raw_gpa & PAGE_ALIGN_MASK;
        for &prev in &page_gpas[..i] {
            if prev == page_gpa {
                return false;
            }
        }
        page_gpas[i] = page_gpa;
        staging_vas[i] = va;
    }

    // Fast fail-closed pre-check before allocating hidden-heap pages or walking guest staging
    // tables: SHADOW must be published and every target GPA must currently be hooked.
    if read_shadow().raw() == 0 {
        return false;
    }
    {
        let state = hooks.read();
        for &page_gpa in &page_gpas {
            if !state
                .list
                .iter()
                .any(|entry| !entry.dual_mapped && (entry.gpa & PAGE_ALIGN_MASK) == page_gpa)
            {
                return false;
            }
        }
    }

    // Reclaim any already-acked retired pages before enforcing the shadow heap reserve watermark.
    let _ = try_reclaim_retired_pts_with(hooks, &mut read_min_acked, &mut free_retired);

    // Stage all `N` private Ring -1 hidden-heap shadow pages with zero attachment locks held.
    let mut staged: [Option<PrivateShadowPage>; N] = [None; N];
    for i in 0..N {
        let Some(page) = stage_owned_shadow_page(&mut alloc_shadow, &mut free_private, |dst| {
            copy_staging(staging_vas[i], dst)
        }) else {
            for prev in staged.into_iter().flatten() {
                free_private(prev.ptr, prev.hpa);
            }
            return false;
        };
        staged[i] = Some(page);
    }

    let mut committed = false;
    let mut superseded: [Option<PhysAddr>; N] = [None; N];

    {
        let mut state = hooks.write();

        if !state.retired_pts.is_empty() {
            let min_acked = read_min_acked();
            reclaim_retired_pts_in_state(&mut state, min_acked, &mut free_retired);
        }

        let shadow_cr3 = read_shadow();
        if shadow_cr3.raw() != 0 {
            let mut validated = [ValidatedSwap {
                page_gpa: 0,
                new_shadow_hpa: 0,
                shadow_pte: ptr::null_mut(),
                shadow_entry: SlatPte::new(),
            }; N];

            // Pass 1: authoritatively re-validate active hook existence and resolve/snapshot
            // every `SHADOW` leaf PTE strictly before mutating any state.
            let mut all_valid = true;
            for i in 0..N {
                let page_gpa = page_gpas[i];
                let new_shadow_hpa = match staged[i] {
                    Some(p) => p.hpa,
                    None => {
                        all_valid = false;
                        break;
                    }
                };
                if !state
                    .list
                    .iter()
                    .any(|entry| !entry.dual_mapped && (entry.gpa & PAGE_ALIGN_MASK) == page_gpa)
                {
                    all_valid = false;
                    break;
                }
                let shadow_pte = find_leaf(shadow_cr3, page_gpa);
                if shadow_pte.is_null() {
                    all_valid = false;
                    break;
                }
                if validated[..i].iter().any(|prev| prev.shadow_pte == shadow_pte) {
                    all_valid = false;
                    break;
                }
                // SAFETY: `shadow_pte` is non-null, 8-byte-aligned, live, initialized, and
                // exclusively software-owned under `HOOKS.write()` (`docs/PORTING.md` §5 #11, #36).
                let shadow_entry = unsafe { shadow_pte.read_volatile() };
                if !arch::slat_is_present(shadow_entry) {
                    all_valid = false;
                    break;
                }
                validated[i] = ValidatedSwap {
                    page_gpa,
                    new_shadow_hpa,
                    shadow_pte,
                    shadow_entry,
                };
            }

            // Pass 2: commit `HookInfo.{shadow_hpa, shadow_owned}` and publish ONLY each `SHADOW`
            // leaf's PFN via one aligned `AtomicU64::store(Ordering::Release)`. `HYPERV` and
            // `original_hpa` remain completely untouched.
            if all_valid {
                for (i, item) in validated.iter().enumerate() {
                    let Some(info) = state
                        .list
                        .find_mut(|entry| {
                            !entry.dual_mapped && (entry.gpa & PAGE_ALIGN_MASK) == item.page_gpa
                        })
                    else {
                        all_valid = false;
                        break;
                    };
                    if info.shadow_owned
                        && info.shadow_hpa != 0
                        && (info.shadow_hpa & PAGE_ALIGN_MASK) != item.new_shadow_hpa
                    {
                        let old_hpa = info.shadow_hpa & PAGE_ALIGN_MASK;
                        if old_hpa != 0 && !superseded[..i].contains(&Some(old_hpa)) {
                            superseded[i] = Some(old_hpa);
                        }
                    }
                    info.shadow_hpa = item.new_shadow_hpa;
                    info.shadow_owned = true;

                    let mut next_entry = item.shadow_entry;
                    next_entry.set_page_frame_number(item.new_shadow_hpa >> PAGE_SHIFT);
                    // SAFETY: Caller upholds aligned `AtomicU64` `Release` live-leaf publication
                    // preconditions on `item.shadow_pte` (`docs/PORTING.md` §5 #11, #37).
                    unsafe { store_pte_release(item.shadow_pte, next_entry) };
                }
                committed = all_valid;
            }
        }
    }

    if !committed {
        for page in staged.into_iter().flatten() {
            free_private(page.ptr, page.hpa);
        }
        return false;
    }

    // `HOOKS.write()` was dropped strictly before broadcasting the bounded epoch-acked shootdown.
    let quiesce = flush_all();

    let has_superseded = superseded.iter().any(Option::is_some);
    if has_superseded || hooks.retired_pt_count() > 0 {
        let mut state = hooks.write();
        let min_acked = read_min_acked();
        reclaim_retired_pts_in_state(&mut state, min_acked, &mut free_retired);

        for old_phys in superseded.into_iter().flatten() {
            if quiesce.target_epoch > 0 {
                if quiesce.target_epoch <= min_acked {
                    free_retired(old_phys);
                } else {
                    // Defer reclamation until every vCPU acknowledges `quiesce.target_epoch`.
                    let _ = state.retired_pts.push(RetiredPt {
                        pt_phys: old_phys,
                        retire_epoch: quiesce.target_epoch,
                    });
                }
            }
        }
    }

    true
}

/// Atomically allocates a fresh Ring -1 hidden-heap 4 KiB shadow page, populates it from the
/// caller's validated transient staging buffer `(caller_cr3, staging_va, staging_len)`, replaces
/// ONLY the published `SHADOW` leaf PFN of already-hooked `target_gpa`, broadcasts a bounded
/// epoch-acked SLAT shootdown, and retires the superseded Ring -1-owned shadow page strictly after
/// every vCPU acknowledges the shootdown epoch (`HcType::HookSwap`).
///
/// Reserves at least [`SHADOW_HEAP_RESERVE_PAGES`] (256) free Ring -1 heap pages so shadow
/// allocations never starve SLAT page-split PT allocations. Leaves `HYPERV` PTEs and
/// `HookInfo.original_hpa` completely untouched.
///
/// Returns `false` on any validation, watermark, or staging failure without mutating any PTE,
/// mutating `HookInfo`, leaking pages, or freeing the still-live old shadow page.
///
/// # Concurrency & Lock Order (`docs/PORTING.md` §4)
/// - Must **never** be called from NMI context.
/// - Caller must **not** hold [`HOOKS`] (Lock Level 2) or any lock at level `>= 3`.
///
/// # Safety
/// - `slat::cr3::init()` must have completed (happens-before this call), and live identity-mapped
///   `HYPERV`, `SHADOW`, and `caller_cr3` guest tables must uphold
///   [`copy_from_guest_va_guarded`], [`cr3::find_split_leaf`], live leaf-PTE atomic `Release`
///   publication (`docs/PORTING.md` §5 #11, #36, #37), and [`cache::flush_all`] preconditions.
#[must_use]
pub unsafe fn swap(
    target_gpa: PhysAddr,
    caller_cr3: Cr3,
    staging_va: u64,
    staging_len: u64,
) -> bool {
    let guard = active_phys_mem_guard();
    let hyperv_cr3 = cr3::hyperv();
    // SAFETY: Caller upholds non-NMI, lock-order, live guest/SLAT table, atomic Release leaf
    // publication, and `cache::flush_all` Ring -1 / vCPU / APIC preconditions.
    unsafe {
        swap_pages_with(
            &HOOKS,
            cr3::shadow,
            || alloc_owned_shadow_page(SHADOW_HEAP_RESERVE_PAGES),
            |ptr, _| free_private_shadow_page(ptr),
            |va, dst| copy_from_guest_va_guarded(caller_cr3, hyperv_cr3, va, dst, PAGE_SIZE, guard),
            |root, addr| cr3::find_split_leaf(root, addr),
            || cache::flush_all(),
            cache::min_acked_epoch,
            |phys| free_retired_pt_page(phys),
            [(target_gpa, staging_va)],
            staging_len,
        )
    }
}

/// Atomically stages two fresh Ring -1 hidden-heap 4 KiB shadow pages from the caller's validated
/// transient staging buffers (`staging0_va`, `staging1_va`, each `staging_len == 4096`), replaces
/// ONLY the published `SHADOW` leaf PFNs of two distinct already-hooked pages (`target0_gpa`,
/// `target1_gpa`) in a single [`HOOKS`] write critical section followed by a single bounded
/// epoch-acked [`cache::flush_all`] shootdown, and retires both superseded Ring -1-owned shadow
/// pages strictly after epoch acknowledgement (`HcType::HookSwapPair`).
///
/// Intended for cross-page shared-shadow hook updates (target + overflow pages): all-or-nothing
/// validation ensures that any staging, watermark, or leaf failure on either page frees any
/// unpublished private page and leaves both live `SHADOW` PTEs and both `HookInfo` records
/// untouched with zero shootdown, while successful updates publish both `SHADOW` leaf PFNs
/// back-to-back under one lock acquisition and one cross-vCPU NMI shootdown (leaving both `HYPERV`
/// PTEs and both `original_hpa` values untouched).
///
/// Note: x86-64 hardware does not provide a single-instruction cross-page atomic PTE+TLB switch
/// across peer logical processors; this two-page batch minimizes the cross-page transition window
/// without stop-the-world vCPU quiescing.
///
/// # Concurrency & Lock Order (`docs/PORTING.md` §4)
/// - Must **never** be called from NMI context.
/// - Caller must **not** hold [`HOOKS`] (Lock Level 2) or any lock at level `>= 3`.
///
/// # Safety
/// Same preconditions as [`swap`].
#[must_use]
pub unsafe fn swap_pair(
    target0_gpa: PhysAddr,
    staging0_va: u64,
    target1_gpa: PhysAddr,
    staging1_va: u64,
    caller_cr3: Cr3,
    staging_len: u64,
) -> bool {
    let guard = active_phys_mem_guard();
    let hyperv_cr3 = cr3::hyperv();
    // SAFETY: Caller upholds non-NMI, lock-order, live guest/SLAT table, atomic Release leaf
    // publication, and `cache::flush_all` Ring -1 / vCPU / APIC preconditions.
    unsafe {
        swap_pages_with(
            &HOOKS,
            cr3::shadow,
            || alloc_owned_shadow_page(SHADOW_HEAP_RESERVE_PAGES),
            |ptr, _| free_private_shadow_page(ptr),
            |va, dst| copy_from_guest_va_guarded(caller_cr3, hyperv_cr3, va, dst, PAGE_SIZE, guard),
            |root, addr| cr3::find_split_leaf(root, addr),
            || cache::flush_all(),
            cache::min_acked_epoch,
            |phys| free_retired_pt_page(phys),
            [(target0_gpa, staging0_va), (target1_gpa, staging1_va)],
            staging_len,
        )
    }
}

/// Initializes the SLAT shadow-hook subsystem by recording the attachment heap range via
/// [`init_hide`] (`hook.cpp:46-49`).
///
/// Setup-only: executes during single-threaded attachment initialization (`entry_point`) before
/// any [`add`], [`remove`], or [`hide_heap`] call. Acquires `HOOKS.write()` once (Lock Level 2);
/// must **never** be called from NMI context or while already holding `HOOKS` or a higher-numbered
/// lock.
pub fn init(bi: &BootInfo) {
    init_hide(bi);
}

/// Installs a SLAT shadow hook at guest physical address `gpa` backed by a freshly allocated
/// 4 KiB Ring -1 hidden-heap shadow page populated from the caller's validated transient staging
/// buffer `(caller_cr3, staging_va, staging_len)` (`hook.cpp:51-79`, `docs/PORTING.md` §5 #63).
///
/// Validates and copies the 4 KiB staging buffer via `MemRead`-style bounded / [`PhysMemGuard`]
/// translation with zero attachment locks held while enforcing the [`SHADOW_HEAP_RESERVE_PAGES`]
/// (256-page) free-page watermark, lazily constructs `slat::cr3::SHADOW` and hides the attachment
/// heap on first use under [`SHADOW_MTX`] (Lock Level 1), releases [`SHADOW_MTX`], then acquires
/// [`HOOKS`] write lock (Lock Level 2), splits/locates leaf PTEs in both `HYPERV` and `SHADOW`,
/// records [`HookInfo`] (`shadow_owned: true`) before mutating either PTE (freeing the still-private
/// shadow page on any failure so both PTEs remain untouched), commits `PagePerm::RW` on `HYPERV`
/// and `(owned_shadow_hpa >> PAGE_SHIFT, PagePerm::RWX)` on `SHADOW` via aligned `AtomicU64`
/// `Release` stores, drops `HOOKS`, and broadcasts [`cache::flush_all`].
///
/// # Concurrency & Lock Order (`docs/PORTING.md` §4, §5 #63)
/// - Must **never** be called from NMI context.
/// - Caller must **not** hold [`SHADOW_MTX`] (Lock Level 1), [`HOOKS`] (Lock Level 2), or any
///   lock at level `>= 3` (`logs::STATE`, `slab::BUCKETS`, `page::PAGE_MTX`).
/// - Holding [`SHADOW_MTX`] / `HOOKS.write()` serializes attachment-level mutations only; it does
///   **not** quiesce Hyper-V, peer processors, external software writers, or hardware page-table
///   walkers.
///
/// # Safety
/// - `slat::cr3::init()` must have completed (happens-before this call) so `slat::cr3::hyperv()`
///   holds a valid, live, identity-mapped SLAT root matching the compiled architecture.
/// - Caller must uphold every precondition of [`copy_from_guest_va_guarded`], [`cr3::init_shadow`],
///   [`hide_heap`], [`cr3::find_split_leaf`], live leaf-PTE atomic `Release` publication
///   (`docs/PORTING.md` §5 #11, #35, #36, #37, #39), and [`cache::flush_all`] (Ring -1 VMX root /
///   SVM host context after `vcpu::init`, `arch::init`, and `intr::nmi::init` with valid `GS` and
///   APIC state).
#[must_use]
pub unsafe fn add(
    gpa: PhysAddr,
    caller_cr3: Cr3,
    staging_va: u64,
    staging_len: u64,
) -> bool {
    let guard = active_phys_mem_guard();
    let hyperv_cr3 = cr3::hyperv();
    // SAFETY: Caller upholds all non-NMI, lock-hierarchy, `cr3::init()` happens-before,
    // `copy_from_guest_va_guarded`/`init_shadow`/`hide_heap`/`find_split_leaf`, live-leaf atomic
    // `Release` publication (§5 #11/#36/#37), and `cache::flush_all` Ring -1 / vCPU / APIC
    // preconditions.
    unsafe {
        add_with_reclaim(
            &HOOKS,
            || {
                // SAFETY: Neither `SHADOW_MTX` nor `HOOKS` is held; caller upholds all
                // `ensure_shadow` preconditions.
                ensure_shadow()
            },
            cr3::hyperv,
            cr3::shadow,
            || alloc_owned_shadow_page(SHADOW_HEAP_RESERVE_PAGES),
            |ptr, _| free_private_shadow_page(ptr),
            |va, dst| copy_from_guest_va_guarded(caller_cr3, hyperv_cr3, va, dst, PAGE_SIZE, guard),
            |root, addr| {
                // SAFETY: `HOOKS.write()` is held exclusively (Lock Level 2); caller upholds all
                // `cr3::find_split_leaf` live-table, allocator, and §5 #11/#36/#37 preconditions.
                cr3::find_split_leaf(root, addr)
            },
            || {
                // SAFETY: `HOOKS.write()` has been dropped; caller upholds `cache::flush_all`
                // Ring -1, vCPU, and APIC preconditions.
                let _ = cache::flush_all();
            },
            cache::min_acked_epoch,
            |pt_phys| {
                // SAFETY: `HOOKS.write()` is held (Lock Level 2 -> Level 5 `page::PAGE_MTX`);
                // `pt_phys` passed `retire_epoch <= cache::min_acked_epoch()`.
                free_retired_pt_page(pt_phys);
            },
            gpa,
            staging_va,
            staging_len,
        )
    }
}

/// Removes the active SLAT shadow hook on `gpa`'s 4 KiB page, restores `HYPERV` (`PagePerm::RWX`)
/// and `SHADOW` (`entry.original_hpa >> PAGE_SHIFT`, `PagePerm::RW` — non-executable) leaf PTEs,
/// cleans up and revokes execute on tracked `page_split` neighbor pages no longer needed by any
/// remaining hook, optionally merges the enclosing 2 MiB region via `cr3::merge_with_state` when
/// unblocked across all four inventories, drops [`HOOKS`], broadcasts [`cache::flush_all`], and
/// reclaims or enqueues any heap-owned retired 4 KiB PT page(s) for epoch-based deferred
/// reclamation (`hook.cpp:81-118`, `docs/PORTING.md` §5 #10, #62, #63).
///
/// # Concurrency & Lock Order (`docs/PORTING.md` §4, §5 #63)
/// - Must **never** be called from NMI context.
/// - Caller must **not** hold [`HOOKS`] (Lock Level 2) or any lock at level `>= 3`
///   (`logs::STATE`, `slab::BUCKETS`, `page::PAGE_MTX`).
///
/// # Safety
/// - `slat::cr3::init()` must have completed (happens-before this call), and whenever a matching
///   hook exists in `HOOKS`, `slat::cr3::shadow()` must hold the live published shadow SLAT root.
/// - Caller must uphold every precondition of [`cr3::find_split_leaf`], `cr3::merge_with_state`,
///   live leaf-PTE atomic `Release` publication (`docs/PORTING.md` §5 #10, #11, #36, #37, #62), and
///   [`cache::flush_all`] (Ring -1 VMX root / SVM host context after `vcpu::init`, `arch::init`,
///   and `intr::nmi::init` with valid `GS` and APIC state).
#[must_use]
pub unsafe fn remove(gpa: PhysAddr) -> bool {
    // SAFETY: Caller upholds all non-NMI, lock-hierarchy, `cr3::init()`/`init_shadow()`
    // happens-before, `find_split_leaf`/`merge_with_state`, live-leaf atomic `Release` publication
    // (§5 #10/#11/#36/#37/#62), and `cache::flush_all` Ring -1 / vCPU / APIC preconditions.
    unsafe {
        remove_with_reclaim(
            &HOOKS,
            cr3::hyperv,
            cr3::shadow,
            |root, addr| {
                // SAFETY: `HOOKS.write()` is held exclusively (Lock Level 2); caller upholds all
                // `cr3::find_split_leaf` live-table, allocator, and §5 #11/#36/#37 preconditions.
                cr3::find_split_leaf(root, addr)
            },
            |root, addr, state| {
                // SAFETY: `HOOKS.write()` is held exclusively (Lock Level 2); caller upholds all
                // `cr3::merge_with_state` live-table and §5 #10/#11/#36/#62 preconditions.
                let mut out = cr3::merge_with_state(root, addr, state);
                if out.owned_by_heap
                    && let Some(pt_phys) = out.replaced_pt_phys
                {
                    let ptr = mem::map_phys::<u8>(pt_phys as usize).cast_const();
                    out.owned_by_heap = page::is_freeable_page(ptr);
                }
                out
            },
            || {
                // SAFETY: `HOOKS.write()` has been dropped; caller upholds `cache::flush_all`
                // Ring -1, vCPU, and APIC preconditions.
                cache::flush_all()
            },
            cache::min_acked_epoch,
            |pt_phys| {
                // SAFETY: `HOOKS.write()` is held (Lock Level 2 -> Level 5 `page::PAGE_MTX`);
                // `pt_phys` passed `retire_epoch <= cache::min_acked_epoch()` and was validated
                // freeable above.
                free_retired_pt_page(pt_phys);
            },
            gpa,
        )
    }
}

/// Validates that a resolved 4 KiB backing or target HPA is non-zero, 4 KiB-aligned, strictly
/// `< IDENTITY_MAP_LIMIT` (512 GiB), and permitted by `guard` under strict RAM-only rules.
#[inline]
const fn validate_dual_map_hpa(hpa: PhysAddr, guard: PhysMemGuard<'_>) -> Result<(), DualMapStatus> {
    if hpa == 0 {
        return Err(DualMapStatus::TranslationFailed);
    }
    if (hpa & (PAGE_MASK as u64)) != 0 {
        return Err(DualMapStatus::InvalidAddress);
    }
    let Some(end) = hpa.checked_add(PAGE_SIZE as u64) else {
        return Err(DualMapStatus::InvalidAddress);
    };
    if end > IDENTITY_MAP_LIMIT {
        return Err(DualMapStatus::InvalidAddress);
    }
    if !guard.is_phys_range_allowed_strict_ram(hpa, PAGE_SIZE as u64) {
        return Err(DualMapStatus::GuardRejected);
    }
    Ok(())
}

/// Checks pairwise aliasing between `original_hpa`, `backing_a_hpa`, and `backing_b_hpa`.
#[inline]
const fn check_dual_map_hpa_distinct(
    original_hpa: PhysAddr,
    backing_a_hpa: PhysAddr,
    backing_b_hpa: PhysAddr,
    allow_a_eq_orig: bool,
) -> Result<(), DualMapStatus> {
    if backing_a_hpa == backing_b_hpa || backing_b_hpa == original_hpa {
        return Err(DualMapStatus::AliasConflict);
    }
    if backing_a_hpa == original_hpa && !allow_a_eq_orig {
        return Err(DualMapStatus::AliasConflict);
    }
    Ok(())
}

/// Authoritatively checks `target_gpa`, `backing_a_gpa`, `backing_b_gpa`, and their resolved HPAs
/// against all `HookState` inventories (zero page, active hooks/dual-maps, hidden pages, declared
/// heap range, retired PT queue) and walked page-table HPAs.
#[allow(clippy::too_many_arguments)]
fn check_dual_map_state_aliases(
    state: &HookState,
    walked: &WalkedTableSet,
    target_gpa: PhysAddr,
    backing_a_gpa: PhysAddr,
    backing_b_gpa: PhysAddr,
    original_hpa: PhysAddr,
    backing_a_hpa: PhysAddr,
    backing_b_hpa: PhysAddr,
) -> Result<(), DualMapStatus> {
    if walked.overflowed()
        || walked.contains(original_hpa)
        || walked.contains(backing_a_hpa)
        || walked.contains(backing_b_hpa)
    {
        return Err(DualMapStatus::AliasConflict);
    }

    if state.zero_page_hpa != 0 {
        let zp = state.zero_page_hpa & PAGE_ALIGN_MASK;
        if original_hpa == zp || backing_a_hpa == zp || backing_b_hpa == zp {
            return Err(DualMapStatus::AliasConflict);
        }
    }

    for &hidden_gpa in state.hidden_pages.as_slice() {
        let hg = hidden_gpa & PAGE_ALIGN_MASK;
        if target_gpa == hg || backing_a_gpa == hg || backing_b_gpa == hg {
            return Err(DualMapStatus::AliasConflict);
        }
    }

    for addr in [
        target_gpa,
        backing_a_gpa,
        backing_b_gpa,
        original_hpa,
        backing_a_hpa,
        backing_b_hpa,
    ] {
        if phys_in_heap_range(addr, state.heap_gpa, state.heap_pages) {
            return Err(DualMapStatus::AliasConflict);
        }
    }

    for entry in &state.list {
        let eg = entry.gpa & PAGE_ALIGN_MASK;
        if target_gpa == eg {
            return Err(DualMapStatus::AlreadyMapped);
        }
        if backing_a_gpa == eg || backing_b_gpa == eg {
            return Err(DualMapStatus::AliasConflict);
        }
        for raw_hpa in [entry.original_hpa, entry.shadow_hpa, entry.hyperv_hpa] {
            let hp = raw_hpa & PAGE_ALIGN_MASK;
            if hp != 0 && (original_hpa == hp || backing_a_hpa == hp || backing_b_hpa == hp) {
                return Err(DualMapStatus::AliasConflict);
            }
        }
    }

    if state.retired_pts.contains_phys(original_hpa)
        || state.retired_pts.contains_phys(backing_a_hpa)
        || state.retired_pts.contains_phys(backing_b_hpa)
    {
        return Err(DualMapStatus::AliasConflict);
    }

    Ok(())
}

/// Injectable core for [`dual_map_set`] (`HcType::DualMapSet = 18`).
///
/// Maps `req.target_gpa` to backing HPA `A` (`PagePerm::RW`, NX; clearing Intel MBEC `UME`) in
/// `HYPERV` and backing HPA `B` (`PagePerm::RWX` or `PagePerm::RX` when
/// [`DUAL_MAP_FLAG_SHADOW_RX`] is set) in `SHADOW`.
///
/// Execution and lock-order invariants:
/// 1. Validates `req` flags/reserved, 4 KiB alignment, 48-bit GPA / canonical VA bounds, and
///    strict non-empty RAM map upfront with zero locks, walks, or allocations.
/// 2. Fast duplicate pre-check under `hooks.read()` (dropped immediately).
/// 3. Read-only bounded translation of `backing_a`, `backing_b` (via `caller_cr3` + `HYPERV`
///    when [`DUAL_MAP_FLAG_BACKING_VA`] is set, or direct `HYPERV` GPA lookup) and `target_gpa`
///    with zero locks held, collecting every visited guest and SLAT page-table HPA into a
///    fixed-size stack [`WalkedTableSet`], enforcing `< 512 GiB` and strict RAM-only
///    [`PhysMemGuard::is_phys_range_allowed_strict_ram`] on `original_hpa`, `A`, and `B`, and
///    verifying `A != B`, `B != original_hpa`, `A != original_hpa || ALLOW_A_EQ_ORIG`, and zero
///    walked-table aliasing.
/// 4. Best-effort reclamation of already-acked retired PT frames, then lazy `ensure_shadow_fn()`
///    (Lock Level 1 `SHADOW_MTX`, released strictly before Lock Level 2).
/// 5. Under `hooks.write()` (Lock Level 2): reclaims eligible `retired_pts`, authoritatively
///    re-checks duplicates, read-only walks `target_gpa` in both `HYPERV` and `SHADOW` (verifying
///    both roots agree on `original_hpa` and recording all visited `HYPERV`/`SHADOW` table HPAs),
///    enforces strict RAM guard and all `HookState` alias checks (zero page, active hooks,
///    `hidden_pages`, heap range, `retired_pts`, walked tables) BEFORE any split or leaf write,
///    locates/splits both leaf PTEs (verifying distinctness, leaf presence, and leaf HPA
///    agreement), pushes `HookInfo` (`dual_mapped: true`, `shadow_owned: false`) FIRST, publishes
///    `active_hook_count`, stores `shadow_pte -> B` (`RWX`/`RX`) FIRST, then stores
///    `orig_pte -> A` (`RW`, clearing Intel MBEC `UME`) via aligned `AtomicU64` `Release` stores.
/// 6. Drops `hooks.write()` strictly before calling `flush_all()` and reports quiesce + epoch in
///    [`DualMapResponse`]. Any failure leaves zero leaf PTE mutations (still flushing if
///    `ensure_shadow_fn` newly initialized `SHADOW` / hid heap).
///
/// # Safety
/// - Caller must not already hold `hooks`, `SHADOW_MTX`, or any lock at level `>= 3`, and must
///   not execute in NMI context.
/// - `resolve_va`, `resolve_gpa`, and `find_leaf` must uphold live identity-mapped table and
///   exclusive software-ownership / atomic `Release` publication preconditions
///   (`docs/PORTING.md` §5 #11, #35, #36, #37).
#[allow(clippy::too_many_arguments)]
#[must_use]
unsafe fn dual_map_set_with<
    FEnsure,
    FHyperv,
    FShadow,
    FResolveVa,
    FResolveGpa,
    FFindLeaf,
    FFlush,
    FMinAcked,
    FFreeRetired,
>(
    hooks: &HooksLock,
    guard: PhysMemGuard<'_>,
    ensure_shadow_fn: FEnsure,
    mut read_hyperv: FHyperv,
    mut read_shadow: FShadow,
    mut resolve_va: FResolveVa,
    mut resolve_gpa: FResolveGpa,
    mut find_leaf: FFindLeaf,
    flush_all: FFlush,
    mut read_min_acked: FMinAcked,
    mut free_retired: FFreeRetired,
    caller_cr3: Cr3,
    req: DualMapRequest,
) -> DualMapResponse
where
    FEnsure: FnOnce() -> EnsureShadowOutcome,
    FHyperv: FnMut() -> Cr3,
    FShadow: FnMut() -> Cr3,
    FResolveVa: FnMut(Cr3, Cr3, u64, &mut WalkedTableSet) -> Result<PhysAddr, DualMapStatus>,
    FResolveGpa: FnMut(Cr3, PhysAddr, &mut WalkedTableSet) -> Result<PhysAddr, DualMapStatus>,
    FFindLeaf: FnMut(Cr3, PhysAddr) -> *mut SlatPte,
    FFlush: FnOnce() -> cache::QuiesceResult,
    FMinAcked: FnMut() -> u64,
    FFreeRetired: FnMut(PhysAddr),
{
    if let Err(status) = validate_dual_map_request(req) {
        return DualMapResponse::err(status);
    }

    let backing_va_mode = (req.flags & DUAL_MAP_FLAG_BACKING_VA) != 0;
    let allow_a_eq_orig = (req.flags & DUAL_MAP_FLAG_ALLOW_A_EQ_ORIG) != 0;
    let shadow_perm = if (req.flags & DUAL_MAP_FLAG_SHADOW_RX) != 0 {
        PagePerm::RX
    } else {
        PagePerm::RWX
    };

    if backing_va_mode && normalize_cr3(caller_cr3.raw()) == 0 {
        return DualMapResponse::err(DualMapStatus::TranslationFailed);
    }
    if !guard.has_usable_ram() {
        return DualMapResponse::err(DualMapStatus::GuardRejected);
    }

    let target_gpa = req.target_gpa;

    // Fast fail-closed duplicate pre-check before walking guest tables or initializing SHADOW.
    if hooks.active_hook_count() != 0 {
        let state = hooks.read();
        if state
            .list
            .iter()
            .any(|entry| (entry.gpa & PAGE_ALIGN_MASK) == target_gpa)
        {
            return DualMapResponse::err(DualMapStatus::AlreadyMapped);
        }
    }

    // Resolve target original HPA and backing A/B HPAs read-only with zero locks held, collecting
    // all walked guest and HYPERV SLAT page-table HPAs.
    let mut walked = WalkedTableSet::new();
    let pre_hv_cr3 = read_hyperv();

    let (backing_a_gpa, backing_b_gpa) = if backing_va_mode {
        let gpa_a = match resolve_va(caller_cr3, pre_hv_cr3, req.backing_a, &mut walked) {
            Ok(gpa) => gpa,
            Err(status) => return DualMapResponse::err(status),
        };
        let gpa_b = match resolve_va(caller_cr3, pre_hv_cr3, req.backing_b, &mut walked) {
            Ok(gpa) => gpa,
            Err(status) => return DualMapResponse::err(status),
        };
        (gpa_a, gpa_b)
    } else {
        (req.backing_a, req.backing_b)
    };

    let pre_orig_hpa = match resolve_gpa(pre_hv_cr3, target_gpa, &mut walked) {
        Ok(hpa) => hpa,
        Err(status) => return DualMapResponse::err(status),
    };
    let backing_a_hpa = match resolve_gpa(pre_hv_cr3, backing_a_gpa, &mut walked) {
        Ok(hpa) => hpa,
        Err(status) => return DualMapResponse::err(status),
    };
    let backing_b_hpa = match resolve_gpa(pre_hv_cr3, backing_b_gpa, &mut walked) {
        Ok(hpa) => hpa,
        Err(status) => return DualMapResponse::err(status),
    };

    if let Err(status) = validate_dual_map_hpa(pre_orig_hpa, guard) {
        return DualMapResponse::err(status);
    }
    if let Err(status) = validate_dual_map_hpa(backing_a_hpa, guard) {
        return DualMapResponse::err(status);
    }
    if let Err(status) = validate_dual_map_hpa(backing_b_hpa, guard) {
        return DualMapResponse::err(status);
    }
    if let Err(status) =
        check_dual_map_hpa_distinct(pre_orig_hpa, backing_a_hpa, backing_b_hpa, allow_a_eq_orig)
    {
        return DualMapResponse::err(status);
    }
    if walked.overflowed()
        || walked.contains(pre_orig_hpa)
        || walked.contains(backing_a_hpa)
        || walked.contains(backing_b_hpa)
    {
        return DualMapResponse::err(DualMapStatus::AliasConflict);
    }

    // Reclaim any already-acked retired PT pages before lazy SHADOW construction / splits.
    let _ = try_reclaim_retired_pts_with(hooks, &mut read_min_acked, &mut free_retired);

    // Lazy SHADOW root construction under Lock Level 1 (`SHADOW_MTX`), released before Lock Level 2.
    let ensure_out = ensure_shadow_fn();
    if !ensure_out.ok {
        if ensure_out.needs_flush {
            let _ = flush_all();
        }
        return DualMapResponse::err(DualMapStatus::OutOfMemory);
    }

    let commit_result: Result<(), DualMapStatus>;
    {
        let mut state = hooks.write();

        if !state.retired_pts.is_empty() {
            let min_acked = read_min_acked();
            reclaim_retired_pts_in_state(&mut state, min_acked, &mut free_retired);
        }

        commit_result = (|| -> Result<(), DualMapStatus> {
            // Authoritative duplicate check under `HOOKS.write()`.
            if state
                .list
                .iter()
                .any(|entry| (entry.gpa & PAGE_ALIGN_MASK) == target_gpa)
            {
                return Err(DualMapStatus::AlreadyMapped);
            }

            let hyperv_cr3 = read_hyperv();
            let shadow_cr3 = read_shadow();
            if shadow_cr3.raw() == 0 {
                return Err(DualMapStatus::OutOfMemory);
            }

            // Authoritative read-only walks in BOTH roots strictly before any split or mutation:
            // verify both roots are mapped, within `< 512 GiB`, and agree on `original_hpa`,
            // while recording all walked HYPERV and SHADOW table HPAs.
            let hv_orig_hpa = resolve_gpa(hyperv_cr3, target_gpa, &mut walked)?;
            let sh_orig_hpa = resolve_gpa(shadow_cr3, target_gpa, &mut walked)?;
            validate_dual_map_hpa(hv_orig_hpa, guard)?;
            validate_dual_map_hpa(sh_orig_hpa, guard)?;
            if hv_orig_hpa != sh_orig_hpa {
                return Err(DualMapStatus::AliasConflict);
            }
            let original_hpa = hv_orig_hpa;

            check_dual_map_hpa_distinct(
                original_hpa,
                backing_a_hpa,
                backing_b_hpa,
                allow_a_eq_orig,
            )?;

            check_dual_map_state_aliases(
                &state,
                &walked,
                target_gpa,
                backing_a_gpa,
                backing_b_gpa,
                original_hpa,
                backing_a_hpa,
                backing_b_hpa,
            )?;

            // Locate (splitting large pages if needed) both 4 KiB leaf PTEs.
            let orig_pte = find_leaf(hyperv_cr3, target_gpa);
            if orig_pte.is_null() {
                return Err(DualMapStatus::OutOfMemory);
            }
            let shadow_pte = find_leaf(shadow_cr3, target_gpa);
            if shadow_pte.is_null() {
                return Err(DualMapStatus::OutOfMemory);
            }
            if orig_pte == shadow_pte {
                return Err(DualMapStatus::AliasConflict);
            }

            // SAFETY: Both `orig_pte` and `shadow_pte` are non-null, 8-byte-aligned, distinct,
            // live, initialized, and exclusively software-owned under `HOOKS.write()`
            // (`docs/PORTING.md` §5 #11, #36).
            let mut orig_entry = unsafe { orig_pte.read_volatile() };
            let mut shadow_entry = unsafe { shadow_pte.read_volatile() };

            // Verify leaf presence and exact HPA agreement on the snapshotted leaves.
            if !arch::slat_is_present(orig_entry) || !arch::slat_is_present(shadow_entry) {
                return Err(DualMapStatus::TranslationFailed);
            }
            let leaf_hv_hpa = orig_entry.page_frame_number() << PAGE_SHIFT;
            let leaf_sh_hpa = shadow_entry.page_frame_number() << PAGE_SHIFT;
            if leaf_hv_hpa != leaf_sh_hpa || leaf_hv_hpa != original_hpa {
                return Err(DualMapStatus::AliasConflict);
            }

            let orig_hyperv_perm = encode_slat_perm(orig_entry);

            // 1. Push `HookInfo` FIRST so slab OOM fails cleanly with zero PTE mutations.
            state
                .list
                .push_front(HookInfo {
                    gpa: target_gpa,
                    original_hpa,
                    shadow_hpa: backing_b_hpa,
                    hyperv_hpa: backing_a_hpa,
                    shadow_owned: false,
                    dual_mapped: true,
                    orig_hyperv_perm,
                })
                .map_err(|_| DualMapStatus::OutOfMemory)?;

            // 2. Publish incremented active hook count BEFORE mutating PTEs so no peer vCPU can
            //    take the zero-hook fast path in `violation::handle`.
            state.publish_active_hook_count();

            // 3. Store SHADOW leaf -> B (`RWX` or `RX`) FIRST so any vCPU switching to SHADOW
            //    immediately after `orig_pte` becomes NX observes the ready execute backing.
            shadow_entry.set_page_frame_number(backing_b_hpa >> PAGE_SHIFT);
            arch::slat_set_perm(&mut shadow_entry, shadow_perm);
            // SAFETY: Caller upholds aligned `AtomicU64` `Release` live-leaf publication
            // preconditions on `shadow_pte` (`docs/PORTING.md` §5 #11, #37).
            unsafe { store_pte_release(shadow_pte, shadow_entry) };

            // 4. Store HYPERV leaf -> A (`PagePerm::RW`; `slat_set_perm` clears Intel MBEC `UME`).
            orig_entry.set_page_frame_number(backing_a_hpa >> PAGE_SHIFT);
            arch::slat_set_perm(&mut orig_entry, PagePerm::RW);
            // SAFETY: Caller upholds aligned `AtomicU64` `Release` live-leaf publication
            // preconditions on `orig_pte` (`docs/PORTING.md` §5 #11, #37).
            unsafe { store_pte_release(orig_pte, orig_entry) };

            Ok(())
        })();
    }

    match commit_result {
        Ok(()) => {
            // `HOOKS.write()` is strictly dropped before broadcasting cross-vCPU shootdown.
            let quiesce = flush_all();
            DualMapResponse::ok(quiesce.fully_acked, quiesce.target_epoch as u32)
        }
        Err(status) => {
            if ensure_out.needs_flush {
                let _ = flush_all();
            }
            DualMapResponse::err(status)
        }
    }
}

/// Injectable core for [`dual_map_remove`] (`HcType::DualMapRemove = 19`).
///
/// Restores BOTH `HYPERV` (`original_hpa` + saved `orig_hyperv_perm`) and `SHADOW`
/// (`original_hpa` + `PagePerm::RW` NX) leaves for an active `dual_mapped` entry at `target_gpa`,
/// revokes associated `split_exec_grants`, attempts 2 MiB merges in both roots when unblocked,
/// drops `HOOKS.write()`, broadcasts `flush_all()`, reclaims/enqueues any retired heap-owned PT
/// pages strictly after epoch ack, and returns [`DualMapResponse`] with quiesce status and epoch.
///
/// Fails closed with [`DualMapStatus::NotFound`] on unmapped GPAs or ordinary (non-dual) hooks,
/// and leaves zero PTE mutations on any failure. Never frees caller guest-RAM backing frames `A`/`B`.
///
/// # Safety
/// Same lock-hierarchy, non-NMI, and live-leaf publication preconditions as [`remove_with_reclaim`].
#[allow(clippy::too_many_arguments)]
#[must_use]
unsafe fn dual_map_remove_with<FHyperv, FShadow, FFindLeaf, FMerge, FFlush, FMinAcked, FFree>(
    hooks: &HooksLock,
    mut read_hyperv: FHyperv,
    mut read_shadow: FShadow,
    mut find_leaf: FFindLeaf,
    mut merge_fn: FMerge,
    flush_all: FFlush,
    mut read_min_acked: FMinAcked,
    mut free_page: FFree,
    target_gpa: PhysAddr,
) -> DualMapResponse
where
    FHyperv: FnMut() -> Cr3,
    FShadow: FnMut() -> Cr3,
    FFindLeaf: FnMut(Cr3, PhysAddr) -> *mut SlatPte,
    FMerge: FnMut(Cr3, PhysAddr, &HookState) -> cr3::MergeOutcome,
    FFlush: FnOnce() -> cache::QuiesceResult,
    FMinAcked: FnMut() -> u64,
    FFree: FnMut(PhysAddr),
{
    if let Err(status) = validate_dual_map_remove_gpa(target_gpa) {
        return DualMapResponse::err(status);
    }

    let mut retired: [Option<PhysAddr>; 2] = [None, None];
    let remove_result: Result<(), DualMapStatus>;

    {
        let mut state = hooks.write();

        if !state.retired_pts.is_empty() {
            let min_acked = read_min_acked();
            reclaim_retired_pts_in_state(&mut state, min_acked, &mut free_page);
        }

        remove_result = (|| -> Result<(), DualMapStatus> {
            let entry = state
                .list
                .iter()
                .find(|e| e.dual_mapped && (e.gpa & PAGE_ALIGN_MASK) == target_gpa)
                .copied()
                .ok_or(DualMapStatus::NotFound)?;

            let hyperv_cr3 = read_hyperv();
            let shadow_cr3 = read_shadow();
            if shadow_cr3.raw() == 0 {
                return Err(DualMapStatus::NotFound);
            }

            // Locate BOTH leaf slots strictly BEFORE mutating either PTE or unlinking `HookInfo`
            // so any lookup failure leaves zero PTE mutations and keeps metadata intact.
            let orig_pte = find_leaf(hyperv_cr3, target_gpa);
            if orig_pte.is_null() {
                return Err(DualMapStatus::TranslationFailed);
            }
            let shadow_pte = find_leaf(shadow_cr3, target_gpa);
            if shadow_pte.is_null() {
                return Err(DualMapStatus::TranslationFailed);
            }
            if orig_pte == shadow_pte {
                return Err(DualMapStatus::AliasConflict);
            }

            // Restore HYPERV leaf to `original_hpa` + saved `orig_hyperv_perm`.
            // SAFETY: `orig_pte` is non-null, 8-byte-aligned, live, initialized, and exclusively
            // software-owned under `HOOKS.write()` (`docs/PORTING.md` §5 #11, #36, #37).
            let mut orig_entry = unsafe { orig_pte.read_volatile() };
            orig_entry.set_page_frame_number(entry.original_hpa >> PAGE_SHIFT);
            restore_slat_perm(&mut orig_entry, entry.orig_hyperv_perm);
            // SAFETY: Caller upholds aligned `AtomicU64` `Release` live-leaf publication.
            unsafe { store_pte_release(orig_pte, orig_entry) };

            // Restore SHADOW leaf to `original_hpa` + `PagePerm::RW` (NX).
            // SAFETY: `shadow_pte` is non-null, 8-byte-aligned, distinct, live, initialized, and
            // exclusively software-owned under `HOOKS.write()` (`docs/PORTING.md` §5 #11, #36, #37).
            let mut shadow_entry = unsafe { shadow_pte.read_volatile() };
            shadow_entry.set_page_frame_number(entry.original_hpa >> PAGE_SHIFT);
            arch::slat_set_perm(&mut shadow_entry, PagePerm::RW);
            // SAFETY: Caller upholds aligned `AtomicU64` `Release` live-leaf publication.
            unsafe { store_pte_release(shadow_pte, shadow_entry) };

            // Unlink the dual-mapped `HookInfo` entry.
            let mut unlinked = false;
            state.list.remove_if(|e| {
                if !unlinked && e.dual_mapped && (e.gpa & PAGE_ALIGN_MASK) == target_gpa {
                    unlinked = true;
                    true
                } else {
                    false
                }
            });

            // Revoke split-execute grants associated with `target_gpa`.
            // SAFETY: `HOOKS.write()` is held exclusively and caller upholds live-leaf
            // `find_leaf`/`store_pte_release` preconditions on `shadow_cr3`.
            unsafe { cleanup_split_exec_grants(&mut state, shadow_cr3, target_gpa, &mut find_leaf) };

            // Attempt 2 MiB merge in both roots when all four attachment inventories are clear.
            if !is_2mb_merge_blocked(&state, target_gpa) {
                let hv_out = merge_fn(hyperv_cr3, target_gpa, &state);
                if hv_out.owned_by_heap {
                    retired[0] = hv_out.replaced_pt_phys;
                }
                let sh_out = merge_fn(shadow_cr3, target_gpa, &state);
                if sh_out.owned_by_heap && sh_out.replaced_pt_phys != retired[0] {
                    retired[1] = sh_out.replaced_pt_phys;
                }
            }

            Ok(())
        })();
    }

    if let Err(status) = remove_result {
        return DualMapResponse::err(status);
    }

    // `HOOKS.write()` is strictly dropped before broadcasting cross-vCPU shootdown.
    let quiesce = flush_all();

    let has_newly_retired = retired.iter().any(Option::is_some);
    if has_newly_retired || hooks.retired_pt_count() > 0 {
        let mut state = hooks.write();
        let min_acked = read_min_acked();
        reclaim_retired_pts_in_state(&mut state, min_acked, &mut free_page);

        for pt_phys in retired.into_iter().flatten() {
            if quiesce.target_epoch > 0 {
                if quiesce.target_epoch <= min_acked {
                    free_page(pt_phys);
                } else {
                    let _ = state.retired_pts.push(RetiredPt {
                        pt_phys,
                        retire_epoch: quiesce.target_epoch,
                    });
                }
            }
        }
    }

    DualMapResponse::ok(quiesce.fully_acked, quiesce.target_epoch as u32)
}

/// Installs a dual-backing SLAT mapping on `req.target_gpa` (`HcType::DualMapSet = 18`):
/// `HYPERV` maps `target_gpa` to backing HPA `A` (`PagePerm::RW`, NX, clearing Intel MBEC `UME`),
/// while `SHADOW` maps `target_gpa` to backing HPA `B` (`PagePerm::RWX` or `PagePerm::RX`).
///
/// # Concurrency & Lock Order (`docs/PORTING.md` §4)
/// - Must **never** be called from NMI context.
/// - Caller must **not** hold [`SHADOW_MTX`] (Lock Level 1), [`HOOKS`] (Lock Level 2), or any
///   lock at level `>= 3`.
///
/// # Safety
/// - `slat::cr3::init()` must have completed (happens-before this call), and live identity-mapped
///   `HYPERV`, `SHADOW` (when published), and `caller_cr3` guest tables must uphold bounded walk,
///   [`cr3::init_shadow`], [`hide_heap`], [`cr3::find_split_leaf`], live leaf-PTE atomic `Release`
///   publication (`docs/PORTING.md` §5 #11, #35, #36, #37), and [`cache::flush_all`] preconditions.
#[must_use]
pub unsafe fn dual_map_set(caller_cr3: Cr3, req: DualMapRequest) -> DualMapResponse {
    #[cfg(test)]
    let _guard_read = mem::guest::test_guard_sync::read_guard();
    let guard = active_phys_mem_guard();
    // SAFETY: Caller upholds all non-NMI, lock-hierarchy, live guest/SLAT table, `ensure_shadow`,
    // `find_split_leaf`, live-leaf atomic `Release` publication, and `cache::flush_all` contracts.
    unsafe {
        dual_map_set_with(
            &HOOKS,
            guard,
            || ensure_shadow(),
            cr3::hyperv,
            cr3::shadow,
            |guest_cr3, slat_cr3, va, walked| {
                translate_va_with_slat_bounded_recording(guest_cr3, slat_cr3, va, walked)
            },
            |slat_cr3, gpa, walked| translate_slat_bounded_recording(slat_cr3, gpa, walked),
            |root, addr| cr3::find_split_leaf(root, addr),
            || cache::flush_all(),
            cache::min_acked_epoch,
            |pt_phys| free_retired_pt_page(pt_phys),
            caller_cr3,
            req,
        )
    }
}

/// Removes an active dual-backing SLAT mapping on `target_gpa` (`HcType::DualMapRemove = 19`),
/// restoring both `HYPERV` (`original_hpa` + original permissions) and `SHADOW` (`original_hpa` +
/// `PagePerm::RW` NX), revoking split-execute grants, merging 2 MiB regions when unblocked, and
/// broadcasting a bounded epoch-acked SLAT shootdown.
///
/// # Concurrency & Lock Order (`docs/PORTING.md` §4)
/// - Must **never** be called from NMI context.
/// - Caller must **not** hold [`HOOKS`] (Lock Level 2) or any lock at level `>= 3`.
///
/// # Safety
/// Same preconditions as [`remove`].
#[must_use]
pub unsafe fn dual_map_remove(target_gpa: PhysAddr) -> DualMapResponse {
    // SAFETY: Caller upholds all non-NMI, lock-hierarchy, `cr3::init()`/`init_shadow()`
    // happens-before, `find_split_leaf`/`merge_with_state`, live-leaf atomic `Release`
    // publication, and `cache::flush_all` preconditions.
    unsafe {
        dual_map_remove_with(
            &HOOKS,
            cr3::hyperv,
            cr3::shadow,
            |root, addr| cr3::find_split_leaf(root, addr),
            |root, addr, state| {
                let mut out = cr3::merge_with_state(root, addr, state);
                if out.owned_by_heap
                    && let Some(pt_phys) = out.replaced_pt_phys
                {
                    let ptr = mem::map_phys::<u8>(pt_phys as usize).cast_const();
                    out.owned_by_heap = page::is_freeable_page(ptr);
                }
                out
            },
            || cache::flush_all(),
            cache::min_acked_epoch,
            |pt_phys| free_retired_pt_page(pt_phys),
            target_gpa,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::alloc::page::{
        self,
        test_support::{with_heap, with_reserved},
    };
    use crate::sync::SlabVec;
    use core::cell::{Cell, RefCell, UnsafeCell};
    use core::ptr;
    use shared::boot_info::PhysRange;
    use shared::heap::HVA_HEAP_PAGE_COUNT;
    use std::vec::Vec;

    const MASK_4K_PFN_IN_RAW: u64 = 0x0000_FFFF_FFFF_F000;

    // Independent literal architectural permission masks (`docs/PORTING.md` §5 #36).
    #[cfg(feature = "intel")]
    const PERM_BITS_MASK: u64 = 0x0000_0000_0000_0407; // R | W | X | MBEC UME (bit 10)
    #[cfg(feature = "intel")]
    const RW_PERM_BITS: u64 = 0x0000_0000_0000_0003; // R=1, W=1, X=0, UME=0
    #[cfg(feature = "intel")]
    const RWX_PERM_BITS: u64 = 0x0000_0000_0000_0407; // R=1, W=1, X=1, UME=1
    #[cfg(feature = "intel")]
    const ORIG_DIRTY_ATTRS: u64 = 0xA50A_0000_0000_0378;
    #[cfg(feature = "intel")]
    const SHADOW_DIRTY_ATTRS: u64 = 0x9205_0000_0000_0130;

    #[cfg(feature = "amd")]
    const PERM_BITS_MASK: u64 = 0x8000_0000_0000_0003;
    #[cfg(feature = "amd")]
    const RW_PERM_BITS: u64 = 0x8000_0000_0000_0003; // P=1, W=1, XD=1
    #[cfg(feature = "amd")]
    const RWX_PERM_BITS: u64 = 0x0000_0000_0000_0003; // P=1, W=1, XD=0
    #[cfg(feature = "amd")]
    const ORIG_DIRTY_ATTRS: u64 = 0x255A_0000_0000_0FFC;
    #[cfg(feature = "amd")]
    const SHADOW_DIRTY_ATTRS: u64 = 0x4AA5_0000_0000_0A54;

    const _: () = {
        assert!((ORIG_DIRTY_ATTRS & PERM_BITS_MASK) == 0);
        assert!((ORIG_DIRTY_ATTRS & MASK_4K_PFN_IN_RAW) == 0);
        assert!((SHADOW_DIRTY_ATTRS & PERM_BITS_MASK) == 0);
        assert!((SHADOW_DIRTY_ATTRS & MASK_4K_PFN_IN_RAW) == 0);
        assert!((RW_PERM_BITS & !PERM_BITS_MASK) == 0);
        assert!((RWX_PERM_BITS & !PERM_BITS_MASK) == 0);
        assert!(RW_PERM_BITS != RWX_PERM_BITS);
        assert!(ORIG_DIRTY_ATTRS != SHADOW_DIRTY_ATTRS);
    };

    /// Raw-provenance-clean synthetic 8-byte-aligned `SlatPte` cell for Miri and host tests
    /// (`AGENTS.md` §4.11, `docs/PORTING.md` §5 #21).
    #[repr(transparent)]
    struct MockPte(UnsafeCell<SlatPte>);

    impl MockPte {
        const fn new(raw: u64) -> Self {
            Self(UnsafeCell::new(SlatPte::from_raw(raw)))
        }

        fn as_ptr(&self) -> *mut SlatPte {
            self.0.get()
        }

        fn load_raw(&self) -> u64 {
            // SAFETY: `self.0` is a live, 8-byte-aligned, initialized `SlatPte` accessed strictly
            // through raw pointers derived from `UnsafeCell::get`.
            unsafe { AtomicU64::from_ptr(self.0.get().cast::<u64>()).load(Ordering::Acquire) }
        }
    }

    const fn make_pte_raw(pfn: u64, attrs: u64, perm_bits: u64) -> u64 {
        ((pfn & 0x000F_FFFF_FFFF) << PAGE_SHIFT) | attrs | perm_bits
    }

    fn is_hooks_write_locked(hooks: &HooksLock) -> bool {
        // Probe read and write in separate scopes so a temporary guard never masks the peer check
        // (`docs/PORTING.md` §5 #26).
        let can_read = { hooks.try_read().is_some() };
        let can_write = { hooks.try_write().is_some() };
        !can_read && !can_write
    }

    fn is_hooks_unlocked(hooks: &HooksLock) -> bool {
        let can_read = { hooks.try_read().is_some() };
        let can_write = { hooks.try_write().is_some() };
        can_read && can_write
    }

    fn assert_hooks_clean() {
        let state = HOOKS.read();
        assert!(state.list.is_empty());
        assert_eq!(state.list.len(), 0);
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

    struct HooksResetGuard;
    impl Drop for HooksResetGuard {
        fn drop(&mut self) {
            let mut state = HOOKS.write();
            let old = core::mem::replace(&mut *state, HookState::new());
            drop(old);
        }
    }

    #[test]
    fn init_delegates_to_init_hide_and_retains_public_entry_points() {
        let run = || {
            assert_hooks_clean();
            assert!(is_hooks_unlocked(&HOOKS));
            assert!(SHADOW_MTX.try_lock().is_some());

            let _reset = HooksResetGuard;
            let bi = BootInfo {
                heap_range: PhysRange {
                    base: 0x0040_0000,
                    size: 0x0020_0123, // 512 whole pages + 0x123 trailing bytes
                },
                ..BootInfo::default()
            };

            init(&bi);

            {
                let state = HOOKS.read();
                assert_eq!(state.heap_gpa, 0x0040_0000);
                assert_eq!(state.heap_pages, 512);
                assert_eq!(state.zero_page_hpa, 0);
                assert!(state.list.is_empty());
                assert!(state.hidden_pages.is_empty());
            }
            assert!(is_hooks_unlocked(&HOOKS));
            assert!(SHADOW_MTX.try_lock().is_some());
        };
        // SAFETY: Serialized single-threaded fixture; all state resets strictly before teardown.
        unsafe {
            with_heap(run);
        }

        // Bounded native-only non-invoked function-pointer retention (`docs/PORTING.md` §5 #41):
        // pins exact public signatures without invoking privileged Ring -1 / APIC operations.
        #[cfg(not(miri))]
        {
            let init_fn: fn(&BootInfo) = init;
            let add_fn: unsafe fn(PhysAddr, Cr3, u64, u64) -> bool = add;
            let remove_fn: unsafe fn(PhysAddr) -> bool = remove;
            let swap_fn: unsafe fn(PhysAddr, Cr3, u64, u64) -> bool = swap;
            let swap_pair_fn: unsafe fn(PhysAddr, u64, PhysAddr, u64, Cr3, u64) -> bool = swap_pair;

            let init_ptr = core::hint::black_box(init_fn as *const ());
            let add_ptr = core::hint::black_box(add_fn as *const ());
            let remove_ptr = core::hint::black_box(remove_fn as *const ());
            let swap_ptr = core::hint::black_box(swap_fn as *const ());
            let swap_pair_ptr = core::hint::black_box(swap_pair_fn as *const ());

            assert!(!init_ptr.is_null());
            assert!(!add_ptr.is_null());
            assert!(!remove_ptr.is_null());
            assert!(!swap_ptr.is_null());
            assert!(!swap_pair_ptr.is_null());
            assert_ne!(init_ptr, add_ptr);
            assert_ne!(init_ptr, remove_ptr);
            assert_ne!(add_ptr, remove_ptr);
            assert_ne!(swap_ptr, add_ptr);
            assert_ne!(swap_ptr, remove_ptr);
            assert_ne!(swap_pair_ptr, swap_ptr);
        }
    }

    #[test]
    fn ensure_shadow_lock_serialization_fast_path_and_failure_paths() {
        let mtx = SpinLock::new(());

        // 1. Fast path: already-published SHADOW returns ok without calling init_shadow/hide_heap
        //    and does NOT request a shootdown (`needs_flush == false`).
        let events = RefCell::new(Vec::new());
        let out = ensure_shadow_with(
            &mtx,
            || {
                assert!(mtx.try_lock().is_none(), "SHADOW_MTX must be held on read");
                events.borrow_mut().push("read_shadow");
                Cr3::from_raw(0x0002_0000)
            },
            || {
                events.borrow_mut().push("init_shadow");
                true
            },
            || {
                events.borrow_mut().push("hide_heap");
                HideOutcome {
                    ok: true,
                    mutated: true,
                }
            },
        );
        assert_eq!(
            out,
            EnsureShadowOutcome {
                ok: true,
                needs_flush: false,
            }
        );
        assert_eq!(events.borrow().as_slice(), &["read_shadow"]);
        assert!(mtx.try_lock().is_some(), "SHADOW_MTX must unlock on return");

        // 2. init_shadow returns false -> returns ok=false, needs_flush=false without calling
        //    hide_heap, unlocks mtx.
        events.borrow_mut().clear();
        let shadow_val = Cell::new(0u64);
        let out = ensure_shadow_with(
            &mtx,
            || {
                assert!(mtx.try_lock().is_none());
                events.borrow_mut().push("read_shadow");
                Cr3::from_raw(shadow_val.get())
            },
            || {
                assert!(mtx.try_lock().is_none());
                events.borrow_mut().push("init_shadow_fail");
                false
            },
            || {
                events.borrow_mut().push("hide_heap");
                HideOutcome {
                    ok: true,
                    mutated: true,
                }
            },
        );
        assert_eq!(
            out,
            EnsureShadowOutcome {
                ok: false,
                needs_flush: false,
            }
        );
        assert_eq!(
            events.borrow().as_slice(),
            &["read_shadow", "init_shadow_fail"]
        );
        assert!(mtx.try_lock().is_some());

        // 3. init_shadow returns true but leaves SHADOW == 0 -> defensive recheck returns
        //    ok=false, needs_flush=false.
        events.borrow_mut().clear();
        let out = ensure_shadow_with(
            &mtx,
            || {
                assert!(mtx.try_lock().is_none());
                events.borrow_mut().push("read_shadow");
                Cr3::from_raw(0)
            },
            || {
                assert!(mtx.try_lock().is_none());
                events.borrow_mut().push("init_shadow_zero");
                true
            },
            || {
                events.borrow_mut().push("hide_heap");
                HideOutcome {
                    ok: true,
                    mutated: true,
                }
            },
        );
        assert_eq!(
            out,
            EnsureShadowOutcome {
                ok: false,
                needs_flush: false,
            }
        );
        assert_eq!(
            events.borrow().as_slice(),
            &["read_shadow", "init_shadow_zero", "read_shadow"]
        );
        assert!(mtx.try_lock().is_some());

        // 4a. init_shadow publishes SHADOW != 0, hide_heap fails with zero mutations ->
        //     returns ok=false, needs_flush=false, unlocks mtx.
        events.borrow_mut().clear();
        shadow_val.set(0);
        let out = ensure_shadow_with(
            &mtx,
            || {
                assert!(mtx.try_lock().is_none());
                events.borrow_mut().push("read_shadow");
                Cr3::from_raw(shadow_val.get())
            },
            || {
                assert!(mtx.try_lock().is_none());
                events.borrow_mut().push("init_shadow_ok");
                shadow_val.set(0x0003_0000);
                true
            },
            || {
                assert!(
                    mtx.try_lock().is_none(),
                    "SHADOW_MTX must stay held across hide_heap"
                );
                events.borrow_mut().push("hide_heap_fail");
                HideOutcome {
                    ok: false,
                    mutated: false,
                }
            },
        );
        assert_eq!(
            out,
            EnsureShadowOutcome {
                ok: false,
                needs_flush: false,
            }
        );
        assert_eq!(
            events.borrow().as_slice(),
            &[
                "read_shadow",
                "init_shadow_ok",
                "read_shadow",
                "hide_heap_fail"
            ]
        );
        assert!(mtx.try_lock().is_some());

        // 4b. init_shadow publishes SHADOW != 0, hide_heap partially mutates then fails ->
        //     returns ok=false, needs_flush=true, unlocks mtx.
        events.borrow_mut().clear();
        shadow_val.set(0);
        let out = ensure_shadow_with(
            &mtx,
            || {
                assert!(mtx.try_lock().is_none());
                events.borrow_mut().push("read_shadow");
                Cr3::from_raw(shadow_val.get())
            },
            || {
                assert!(mtx.try_lock().is_none());
                events.borrow_mut().push("init_shadow_ok");
                shadow_val.set(0x0003_8000);
                true
            },
            || {
                assert!(mtx.try_lock().is_none());
                events.borrow_mut().push("hide_heap_partial_fail");
                HideOutcome {
                    ok: false,
                    mutated: true,
                }
            },
        );
        assert_eq!(
            out,
            EnsureShadowOutcome {
                ok: false,
                needs_flush: true,
            }
        );
        assert_eq!(
            events.borrow().as_slice(),
            &[
                "read_shadow",
                "init_shadow_ok",
                "read_shadow",
                "hide_heap_partial_fail"
            ]
        );
        assert!(mtx.try_lock().is_some());

        // 5. Happy path: init_shadow publishes SHADOW != 0, hide_heap succeeds -> returns
        //    ok=true, needs_flush=true.
        events.borrow_mut().clear();
        shadow_val.set(0);
        let out = ensure_shadow_with(
            &mtx,
            || {
                assert!(mtx.try_lock().is_none());
                events.borrow_mut().push("read_shadow");
                Cr3::from_raw(shadow_val.get())
            },
            || {
                assert!(mtx.try_lock().is_none());
                events.borrow_mut().push("init_shadow_ok");
                shadow_val.set(0x0004_001E);
                true
            },
            || {
                assert!(mtx.try_lock().is_none());
                events.borrow_mut().push("hide_heap_ok");
                HideOutcome {
                    ok: true,
                    mutated: true,
                }
            },
        );
        assert_eq!(
            out,
            EnsureShadowOutcome {
                ok: true,
                needs_flush: true,
            }
        );
        assert_eq!(
            events.borrow().as_slice(),
            &[
                "read_shadow",
                "init_shadow_ok",
                "read_shadow",
                "hide_heap_ok"
            ]
        );
        assert!(mtx.try_lock().is_some());
    }

    #[test]
    fn is_2mb_merge_blocked_covers_all_three_inventories_and_wrapping_boundaries() {
        let run = || {
            let mut state = HookState::new();

            // Empty state: never blocked anywhere.
            for probe in [
                0x0000_0000,
                0x001F_F000,
                0x0020_0000,
                0x1000_0000,
                0xFFFF_FFFF_FFE0_0000,
            ] {
                assert!(!is_2mb_merge_blocked(&state, probe));
            }

            // 1. Inventory 1: sibling hooks in `state.list` (same 2 MiB vs adjacent 2 MiB).
            assert_eq!(
                state.list.push_front(HookInfo {
                    gpa: 0x0040_3000,
                    original_hpa: 0x0040_3000,
                    shadow_hpa: 0x0090_3000,
                    shadow_owned: true,
                    ..HookInfo::default()
                }),
                Ok(())
            );
            assert_eq!(
                state.list.push_front(HookInfo {
                    gpa: 0x0081_2345, // unaligned GPA inside region 0x0080_0000
                    original_hpa: 0x0081_2000,
                    shadow_hpa: 0x0091_2000,
                    shadow_owned: true,
                    ..HookInfo::default()
                }),
                Ok(())
            );
            assert!(!is_2mb_merge_blocked(&state, 0x0020_0000));
            assert!(!is_2mb_merge_blocked(&state, 0x003F_F000));
            assert!(is_2mb_merge_blocked(&state, 0x0040_0000));
            assert!(is_2mb_merge_blocked(&state, 0x0040_3000));
            assert!(is_2mb_merge_blocked(&state, 0x005F_F000));
            assert!(is_2mb_merge_blocked(&state, 0x005F_FFFF));
            assert!(!is_2mb_merge_blocked(&state, 0x0060_0000));
            assert!(!is_2mb_merge_blocked(&state, 0x007F_F000));
            assert!(is_2mb_merge_blocked(&state, 0x0080_0000));
            assert!(is_2mb_merge_blocked(&state, 0x009F_F000));
            assert!(!is_2mb_merge_blocked(&state, 0x00A0_0000));
            state.list.clear();

            // 2. Inventory 2: declared heap range `(heap_gpa, heap_pages)`.
            // 2a. `heap_pages == 0` never blocks even when `heap_gpa == gpa`.
            state.heap_gpa = 0x0120_0000;
            state.heap_pages = 0;
            assert!(!is_2mb_merge_blocked(&state, 0x0120_0000));
            assert!(!is_2mb_merge_blocked(&state, 0x0120_5000));

            // 2b. Single-page partial overlap inside one 2 MiB region.
            state.heap_gpa = 0x0120_3000;
            state.heap_pages = 1;
            assert!(!is_2mb_merge_blocked(&state, 0x011F_F000));
            assert!(is_2mb_merge_blocked(&state, 0x0120_0000));
            assert!(is_2mb_merge_blocked(&state, 0x013F_F000));
            assert!(!is_2mb_merge_blocked(&state, 0x0140_0000));

            // 2c. Exact 2 MiB boundary straddle (last page of region A + first page of region B).
            state.heap_gpa = 0x013F_F000;
            state.heap_pages = 1;
            assert!(is_2mb_merge_blocked(&state, 0x0120_0000));
            assert!(!is_2mb_merge_blocked(&state, 0x0140_0000));
            state.heap_pages = 2;
            assert!(!is_2mb_merge_blocked(&state, 0x011F_F000));
            assert!(is_2mb_merge_blocked(&state, 0x0120_0000));
            assert!(is_2mb_merge_blocked(&state, 0x0140_0000));
            assert!(is_2mb_merge_blocked(&state, 0x015F_F000));
            assert!(!is_2mb_merge_blocked(&state, 0x0160_0000));

            // 2d. Exact single 2 MiB region (512 pages).
            state.heap_gpa = 0x0200_0000;
            state.heap_pages = 512;
            assert!(!is_2mb_merge_blocked(&state, 0x01FF_F000));
            assert!(is_2mb_merge_blocked(&state, 0x0200_0000));
            assert!(is_2mb_merge_blocked(&state, 0x021F_F000));
            assert!(!is_2mb_merge_blocked(&state, 0x0220_0000));

            // 2e. Multi-2 MiB realistic 32 MiB attachment heap (8,192 pages = 16 regions).
            state.heap_gpa = 0x1000_0000;
            state.heap_pages = HVA_HEAP_PAGE_COUNT;
            assert!(!is_2mb_merge_blocked(&state, 0x0FE0_0000));
            assert!(!is_2mb_merge_blocked(&state, 0x0FFF_F000));
            for region_idx in 0u64..16 {
                let base = 0x1000_0000 + region_idx * LARGE_PAGE_2MB_SIZE;
                assert!(is_2mb_merge_blocked(&state, base));
                assert!(is_2mb_merge_blocked(&state, base + 0x001F_F000));
            }
            assert!(!is_2mb_merge_blocked(&state, 0x1200_0000));

            // 2f. Unaligned `heap_gpa` with low 12 bits set (consistent with `hide.rs::page_gpa_at`).
            state.heap_gpa = 0x031F_FABC;
            state.heap_pages = 2;
            assert!(!is_2mb_merge_blocked(&state, 0x02E0_0000));
            assert!(is_2mb_merge_blocked(&state, 0x0300_0000));
            assert!(is_2mb_merge_blocked(&state, 0x0320_0000));
            assert!(!is_2mb_merge_blocked(&state, 0x0340_0000));

            // 2g. 64-bit wrapping range across `u64::MAX` -> `0x0`.
            state.heap_gpa = 0xFFFF_FFFF_FFFF_F000;
            state.heap_pages = 1;
            assert!(is_2mb_merge_blocked(&state, 0xFFFF_FFFF_FFE0_0000));
            assert!(!is_2mb_merge_blocked(&state, 0xFFFF_FFFF_FFC0_0000));
            assert!(!is_2mb_merge_blocked(&state, 0x0000_0000));
            state.heap_pages = 2;
            assert!(is_2mb_merge_blocked(&state, 0xFFFF_FFFF_FFE0_0000));
            assert!(is_2mb_merge_blocked(&state, 0x0000_0000));
            assert!(is_2mb_merge_blocked(&state, 0x001F_F000));
            assert!(!is_2mb_merge_blocked(&state, 0x0020_0000));
            assert!(!is_2mb_merge_blocked(&state, 0xFFFF_FFFF_FFC0_0000));

            // 2h. Full 64-bit address-space page count wraps over every region.
            state.heap_gpa = 0x0060_0000;
            state.heap_pages = 1usize << (64 - PAGE_SHIFT);
            assert!(is_2mb_merge_blocked(&state, 0x0000_0000));
            assert!(is_2mb_merge_blocked(&state, 0xFFFF_FFFF_FFE0_0000));

            state.heap_gpa = 0;
            state.heap_pages = 0;

            // 3. Inventory 3: arbitrary hidden pages in `state.hidden_pages`.
            let mut hidden = SlabVec::with_capacity(4).expect("hidden_pages alloc");
            assert!(hidden.try_push(0x0425_7000).is_ok());
            assert!(hidden.try_push(0x0680_0000).is_ok());
            state.hidden_pages = hidden;

            assert!(!is_2mb_merge_blocked(&state, 0x0400_0000));
            assert!(!is_2mb_merge_blocked(&state, 0x041F_F000));
            assert!(is_2mb_merge_blocked(&state, 0x0420_0000));
            assert!(is_2mb_merge_blocked(&state, 0x0425_7000));
            assert!(is_2mb_merge_blocked(&state, 0x043F_F000));
            assert!(!is_2mb_merge_blocked(&state, 0x0440_0000));

            assert!(!is_2mb_merge_blocked(&state, 0x0660_0000));
            assert!(is_2mb_merge_blocked(&state, 0x0680_0000));
            assert!(is_2mb_merge_blocked(&state, 0x069F_F000));
            assert!(!is_2mb_merge_blocked(&state, 0x06A0_0000));

            state.hidden_pages.clear();

            // 4. Inventory 4: tracked split-execute grants in `state.split_exec_grants`.
            let mut grants = SlabVec::with_capacity(4).expect("split_exec_grants alloc");
            assert!(
                grants
                    .try_push(SplitExecGrant {
                        hook_gpa: 0x07FF_F000, // in 2 MiB region 0x07E0_0000
                        page_gpa: 0x0800_0000, // in 2 MiB region 0x0800_0000
                    })
                    .is_ok()
            );
            state.split_exec_grants = grants;
            assert!(!is_2mb_merge_blocked(&state, 0x07E0_0000));
            assert!(is_2mb_merge_blocked(&state, 0x0800_0000));
            assert!(is_2mb_merge_blocked(&state, 0x081F_F000));
            assert!(!is_2mb_merge_blocked(&state, 0x0820_0000));
        };
        // SAFETY: Serialized single-threaded fixture; local `HookState` drops before teardown.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn add_with_happy_path_updates_ptes_records_hook_and_flushes_after_unlock() {
        let run = || {
            assert_hooks_clean();
            let _reset = HooksResetGuard;

            const HV_CR3: Cr3 = Cr3(0x0001_001E);
            const SH_CR3: Cr3 = Cr3(0x0002_001E);
            const GPA: PhysAddr = 0x0040_7000;
            const ORIG_PFN: u64 = 0x0000_0012_3456;
            const SHADOW_PFN: u64 = 0x0000_0345_6789;
            const SHADOW_HPA: PhysAddr = SHADOW_PFN << PAGE_SHIFT;

            let orig_initial = make_pte_raw(ORIG_PFN, ORIG_DIRTY_ATTRS, RWX_PERM_BITS);
            let shadow_initial = make_pte_raw(ORIG_PFN, SHADOW_DIRTY_ATTRS, RW_PERM_BITS);
            let orig_pte = MockPte::new(orig_initial);
            let shadow_pte = MockPte::new(shadow_initial);

            let expected_orig_after = make_pte_raw(ORIG_PFN, ORIG_DIRTY_ATTRS, RW_PERM_BITS);
            let expected_shadow_after = make_pte_raw(SHADOW_PFN, SHADOW_DIRTY_ATTRS, RWX_PERM_BITS);

            let events = RefCell::new(Vec::new());
            let shadow_mtx = SpinLock::new(());
            let shadow_published = Cell::new(false);

            // SAFETY: Both `MockPte` cells are live, 8-byte-aligned, initialized, and exclusively
            // owned for the entire `add_with` call with raw provenance from `UnsafeCell::get`.
            let added = unsafe {
                add_with(
                    &HOOKS,
                    || {
                        assert!(
                            is_hooks_unlocked(&HOOKS),
                            "HOOKS must not be held during ensure_shadow"
                        );
                        let ensured = ensure_shadow_with(
                            &shadow_mtx,
                            || {
                                if shadow_published.get() {
                                    SH_CR3
                                } else {
                                    Cr3::from_raw(0)
                                }
                            },
                            || {
                                assert!(shadow_mtx.try_lock().is_none());
                                shadow_published.set(true);
                                true
                            },
                            || {
                                assert!(shadow_mtx.try_lock().is_none());
                                // Mirrors real `hide_heap()` acquiring HOOKS.write() inside Level 1.
                                let _g = HOOKS.write();
                                HideOutcome {
                                    ok: true,
                                    mutated: true,
                                }
                            },
                        );
                        assert_eq!(
                            ensured,
                            EnsureShadowOutcome {
                                ok: true,
                                needs_flush: true,
                            }
                        );
                        events.borrow_mut().push("ensure_shadow");
                        ensured.ok
                    },
                    || {
                        assert!(
                            shadow_mtx.try_lock().is_some(),
                            "SHADOW_MTX must be released before HOOKS.write()"
                        );
                        assert!(is_hooks_write_locked(&HOOKS));
                        events.borrow_mut().push("read_hyperv");
                        HV_CR3
                    },
                    || {
                        assert!(is_hooks_write_locked(&HOOKS));
                        events.borrow_mut().push("read_shadow");
                        SH_CR3
                    },
                    |root, addr| {
                        assert!(is_hooks_write_locked(&HOOKS));
                        assert_eq!(addr, GPA);
                        if root.raw() == HV_CR3.raw() {
                            events.borrow_mut().push("find_leaf_hv");
                            orig_pte.as_ptr()
                        } else if root.raw() == SH_CR3.raw() {
                            events.borrow_mut().push("find_leaf_sh");
                            shadow_pte.as_ptr()
                        } else {
                            panic!("unexpected SLAT root {root:?}");
                        }
                    },
                    || {
                        assert!(
                            HOOKS.try_write().is_some(),
                            "HOOKS write lock must be dropped strictly before flush_all"
                        );
                        assert!(
                            HOOKS.try_read().is_some(),
                            "HOOKS must be fully unlocked before flush_all"
                        );
                        assert!(shadow_mtx.try_lock().is_some());
                        // Both PTEs and hook metadata must already be committed before flush.
                        assert_eq!(orig_pte.load_raw(), expected_orig_after);
                        assert_eq!(shadow_pte.load_raw(), expected_shadow_after);
                        assert_eq!(HOOKS.read().list.len(), 1);
                        events.borrow_mut().push("flush_all");
                    },
                    GPA,
                    SHADOW_HPA,
                )
            };

            assert!(added);
            assert_eq!(
                events.borrow().as_slice(),
                &[
                    "ensure_shadow",
                    "read_hyperv",
                    "find_leaf_hv",
                    "read_shadow",
                    "find_leaf_sh",
                    "flush_all",
                ]
            );
            assert_eq!(orig_pte.load_raw(), expected_orig_after);
            assert_eq!(shadow_pte.load_raw(), expected_shadow_after);
            {
                let state = HOOKS.read();
                let entries: Vec<HookInfo> = state.list.iter().copied().collect();
                assert_eq!(
                    entries,
                    [HookInfo {
                        gpa: GPA,
                        original_hpa: ORIG_PFN << PAGE_SHIFT,
                        shadow_hpa: SHADOW_HPA,
                        hyperv_hpa: ORIG_PFN << PAGE_SHIFT,
                        shadow_owned: true,
                        dual_mapped: false,
                        orig_hyperv_perm: PagePerm::RWX.0,
                    }]
                );
            }
            assert!(is_hooks_unlocked(&HOOKS));

            // Negative controls: ensure_shadow failure, null orig_pte, and null shadow_pte leave
            // PTEs and HOOKS untouched and never invoke flush_all.
            let neg_orig = MockPte::new(orig_initial);
            let neg_shadow = MockPte::new(shadow_initial);
            let flush_calls = Cell::new(0usize);
            let shadow_reads = Cell::new(0usize);

            // SAFETY: No non-null PTE is dereferenced when ensure_shadow fails.
            let ok_ensure_fail = unsafe {
                add_with(
                    &HOOKS,
                    || false,
                    || panic!("must not read hyperv when ensure_shadow fails"),
                    || panic!("must not read shadow when ensure_shadow fails"),
                    |_, _| panic!("must not walk tables when ensure_shadow fails"),
                    || flush_calls.set(flush_calls.get() + 1),
                    0x0060_0000,
                    SHADOW_HPA,
                )
            };
            assert!(!ok_ensure_fail);
            assert_eq!(flush_calls.get(), 0);
            assert!(is_hooks_unlocked(&HOOKS));

            // SAFETY: `find_leaf` returns null for `HV_CR3`; no PTE is dereferenced.
            let ok_null_orig = unsafe {
                add_with(
                    &HOOKS,
                    || true,
                    || HV_CR3,
                    || {
                        shadow_reads.set(shadow_reads.get() + 1);
                        SH_CR3
                    },
                    |_, _| ptr::null_mut(),
                    || flush_calls.set(flush_calls.get() + 1),
                    0x0060_0000,
                    SHADOW_HPA,
                )
            };
            assert!(!ok_null_orig);
            assert_eq!(shadow_reads.get(), 0);
            assert_eq!(flush_calls.get(), 0);
            assert_eq!(neg_orig.load_raw(), orig_initial);
            assert_eq!(neg_shadow.load_raw(), shadow_initial);
            assert!(is_hooks_unlocked(&HOOKS));

            // SAFETY: `neg_orig` is live and valid, `find_leaf` returns null for `SH_CR3`.
            let ok_null_shadow = unsafe {
                add_with(
                    &HOOKS,
                    || true,
                    || HV_CR3,
                    || SH_CR3,
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            neg_orig.as_ptr()
                        } else {
                            ptr::null_mut()
                        }
                    },
                    || flush_calls.set(flush_calls.get() + 1),
                    0x0060_0000,
                    SHADOW_HPA,
                )
            };
            assert!(!ok_null_shadow);
            assert_eq!(flush_calls.get(), 0);
            assert_eq!(neg_orig.load_raw(), orig_initial);
            assert_eq!(neg_shadow.load_raw(), shadow_initial);
            assert_eq!(HOOKS.read().list.len(), 1);
            assert!(is_hooks_unlocked(&HOOKS));
        };
        // SAFETY: Serialized single-threaded fixture; all state resets before teardown.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn add_with_slab_oom_leaves_ptes_and_list_unchanged_without_flushing() {
        const HV_CR3: Cr3 = Cr3(0x0001_001E);
        const SH_CR3: Cr3 = Cr3(0x0002_001E);
        const GPA: PhysAddr = 0x0080_1000;
        const ORIG_PFN: u64 = 0x0000_0005_4321;
        const SHADOW_HPA: PhysAddr = 0x0000_0009_9999_0000;

        // 1. Zero usable pages -> immediate slab OOM on empty `HookList`.
        let run_empty_oom = || {
            assert_hooks_clean();
            assert_eq!(page::free_count(), 0);
            let _reset = HooksResetGuard;

            let orig_initial = make_pte_raw(ORIG_PFN, ORIG_DIRTY_ATTRS, RWX_PERM_BITS);
            let shadow_initial = make_pte_raw(ORIG_PFN, SHADOW_DIRTY_ATTRS, RW_PERM_BITS);
            let orig_pte = MockPte::new(orig_initial);
            let shadow_pte = MockPte::new(shadow_initial);
            let flushed = Cell::new(false);

            // SAFETY: Both `MockPte` cells are live, aligned, initialized, and exclusively owned.
            let added = unsafe {
                add_with(
                    &HOOKS,
                    || true,
                    || HV_CR3,
                    || SH_CR3,
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            orig_pte.as_ptr()
                        } else {
                            shadow_pte.as_ptr()
                        }
                    },
                    || flushed.set(true),
                    GPA,
                    SHADOW_HPA,
                )
            };

            assert!(!added, "slab OOM must return false");
            assert!(!flushed.get(), "slab OOM must not invoke flush_all");
            assert_eq!(
                orig_pte.load_raw(),
                orig_initial,
                "orig_pte must remain bit-for-bit unchanged on slab OOM"
            );
            assert_eq!(
                shadow_pte.load_raw(),
                shadow_initial,
                "shadow_pte must remain bit-for-bit unchanged on slab OOM"
            );
            assert!(HOOKS.read().list.is_empty());
            assert!(is_hooks_unlocked(&HOOKS));
        };
        // SAFETY: Serialized single-threaded fixture with 0 usable pages; clean teardown.
        unsafe {
            with_reserved(HVA_HEAP_PAGE_COUNT, run_empty_oom);
        }

        // 2. Single usable page (64 `Node` slots in 64-byte slab bucket 2): fill all 64 slots,
        // then verify the 65th `add_with` hits OOM with PTEs untouched and prior 64 entries
        // preserved.
        let run_full_bucket_oom = || {
            assert_hooks_clean();
            assert_eq!(page::free_count(), 1);
            let _reset = HooksResetGuard;

            const SLOTS_PER_NODE_PAGE: usize = PAGE_SIZE / 64;
            {
                let mut state = HOOKS.write();
                for i in 0..SLOTS_PER_NODE_PAGE {
                    assert_eq!(
                        state.list.push_front(HookInfo {
                            gpa: 0x0100_0000 + (i as u64) * (PAGE_SIZE as u64),
                            original_hpa: 0x0200_0000 + (i as u64) * (PAGE_SIZE as u64),
                            shadow_hpa: 0x0300_0000 + (i as u64) * (PAGE_SIZE as u64),
                            shadow_owned: true,
                            ..HookInfo::default()
                        }),
                        Ok(())
                    );
                }
            }
            assert_eq!(page::free_count(), 0);
            assert_eq!(HOOKS.read().list.len(), SLOTS_PER_NODE_PAGE);

            let orig_initial = make_pte_raw(ORIG_PFN, ORIG_DIRTY_ATTRS, RWX_PERM_BITS);
            let shadow_initial = make_pte_raw(ORIG_PFN, SHADOW_DIRTY_ATTRS, RW_PERM_BITS);
            let orig_pte = MockPte::new(orig_initial);
            let shadow_pte = MockPte::new(shadow_initial);
            let flushed = Cell::new(false);

            // SAFETY: Both `MockPte` cells are live, aligned, initialized, and exclusively owned.
            let added = unsafe {
                add_with(
                    &HOOKS,
                    || true,
                    || HV_CR3,
                    || SH_CR3,
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            orig_pte.as_ptr()
                        } else {
                            shadow_pte.as_ptr()
                        }
                    },
                    || flushed.set(true),
                    GPA,
                    SHADOW_HPA,
                )
            };

            assert!(!added);
            assert!(!flushed.get());
            assert_eq!(orig_pte.load_raw(), orig_initial);
            assert_eq!(shadow_pte.load_raw(), shadow_initial);
            assert_eq!(HOOKS.read().list.len(), SLOTS_PER_NODE_PAGE);
            assert!(is_hooks_unlocked(&HOOKS));
        };
        // SAFETY: Serialized single-threaded fixture with 1 usable page; clean teardown.
        unsafe {
            with_reserved(HVA_HEAP_PAGE_COUNT - 1, run_full_bucket_oom);
        }
    }

    #[test]
    fn remove_with_restores_ptes_merges_only_when_unblocked_and_flushes_after_unlock() {
        let run = || {
            assert_hooks_clean();
            let _reset = HooksResetGuard;

            const HV_CR3: Cr3 = Cr3(0x0001_001E);
            const SH_CR3: Cr3 = Cr3(0x0002_001E);

            // Case A: miss on empty list does nothing and returns false.
            // SAFETY: `HOOKS.list` is empty, so no leaf lookup or PTE dereference occurs.
            let miss = unsafe {
                remove_with(
                    &HOOKS,
                    || panic!("miss must not read hyperv"),
                    || panic!("miss must not read shadow"),
                    |_, _| panic!("miss must not walk tables"),
                    |_, _, _| panic!("miss must not merge"),
                    || panic!("miss must not flush"),
                    0x0040_0000,
                )
            };
            assert!(!miss);
            assert!(is_hooks_unlocked(&HOOKS));

            // Case B: single hook (including valid physical frame 0!) -> add then remove restores
            // HYPERV to RWX and SHADOW to RW (non-executable) + original_hpa (PFN 0), merges both
            // HV and SH under HOOKS.write(), drops HOOKS strictly before flush_all.
            const GPA_ZERO_FRAME: PhysAddr = 0x0020_4000;
            const SHADOW_PFN_A: u64 = 0x0000_0000_0777;
            let orig_a = MockPte::new(make_pte_raw(0, ORIG_DIRTY_ATTRS, RWX_PERM_BITS));
            let shadow_a = MockPte::new(make_pte_raw(0, SHADOW_DIRTY_ATTRS, RW_PERM_BITS));

            // SAFETY: Both `MockPte` cells are live, aligned, initialized, and exclusively owned.
            let added_a = unsafe {
                add_with(
                    &HOOKS,
                    || true,
                    || HV_CR3,
                    || SH_CR3,
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            orig_a.as_ptr()
                        } else {
                            shadow_a.as_ptr()
                        }
                    },
                    || {},
                    GPA_ZERO_FRAME,
                    SHADOW_PFN_A << PAGE_SHIFT,
                )
            };
            assert!(added_a);
            assert_eq!(
                orig_a.load_raw(),
                make_pte_raw(0, ORIG_DIRTY_ATTRS, RW_PERM_BITS)
            );
            assert_eq!(
                shadow_a.load_raw(),
                make_pte_raw(SHADOW_PFN_A, SHADOW_DIRTY_ATTRS, RWX_PERM_BITS)
            );

            let events = RefCell::new(Vec::new());
            let merges = RefCell::new(Vec::new());
            // SAFETY: Both `MockPte` cells are live, aligned, initialized, and exclusively owned.
            let removed_a = unsafe {
                remove_with(
                    &HOOKS,
                    || HV_CR3,
                    || SH_CR3,
                    |root, addr| {
                        assert!(is_hooks_write_locked(&HOOKS));
                        assert_eq!(addr, GPA_ZERO_FRAME);
                        if root.raw() == HV_CR3.raw() {
                            events.borrow_mut().push("find_hv");
                            orig_a.as_ptr()
                        } else {
                            events.borrow_mut().push("find_sh");
                            shadow_a.as_ptr()
                        }
                    },
                    |root, addr, _state| {
                        assert!(
                            is_hooks_write_locked(&HOOKS),
                            "cr3::merge must execute under HOOKS.write()"
                        );
                        merges.borrow_mut().push((root.raw(), addr));
                        events.borrow_mut().push("merge");
                    },
                    || {
                        assert!(
                            HOOKS.try_write().is_some(),
                            "HOOKS must be write-acquirable inside flush_all"
                        );
                        assert!(
                            HOOKS.try_read().is_some(),
                            "HOOKS must be read-acquirable inside flush_all"
                        );
                        assert!(HOOKS.read().list.is_empty());
                        events.borrow_mut().push("flush");
                    },
                    GPA_ZERO_FRAME,
                )
            };
            assert!(removed_a);
            assert_eq!(
                orig_a.load_raw(),
                make_pte_raw(0, ORIG_DIRTY_ATTRS, RWX_PERM_BITS)
            );
            assert_eq!(
                shadow_a.load_raw(),
                make_pte_raw(0, SHADOW_DIRTY_ATTRS, RW_PERM_BITS)
            );
            assert_eq!(
                merges.borrow().as_slice(),
                &[
                    (HV_CR3.raw(), GPA_ZERO_FRAME),
                    (SH_CR3.raw(), GPA_ZERO_FRAME),
                ]
            );
            assert_eq!(
                events.borrow().as_slice(),
                &["find_hv", "find_sh", "merge", "merge", "flush"]
            );

            // Case C: blocked by Inventory 1 (sibling hook in same 2 MiB region), then unblocked
            // once sibling is removed.
            const GPA_SIB_1: PhysAddr = 0x0040_1000;
            const GPA_SIB_2: PhysAddr = 0x0040_2000;
            const PFN_SIB_1: u64 = 0x1001;
            const PFN_SIB_2: u64 = 0x1002;
            let orig_s1 = MockPte::new(make_pte_raw(PFN_SIB_1, ORIG_DIRTY_ATTRS, RWX_PERM_BITS));
            let sh_s1 = MockPte::new(make_pte_raw(PFN_SIB_1, SHADOW_DIRTY_ATTRS, RW_PERM_BITS));
            let orig_s2 = MockPte::new(make_pte_raw(PFN_SIB_2, ORIG_DIRTY_ATTRS, RWX_PERM_BITS));
            let sh_s2 = MockPte::new(make_pte_raw(PFN_SIB_2, SHADOW_DIRTY_ATTRS, RW_PERM_BITS));

            // SAFETY: MockPte cells are live, aligned, initialized, and exclusively owned.
            assert!(unsafe {
                add_with(
                    &HOOKS,
                    || true,
                    || HV_CR3,
                    || SH_CR3,
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            orig_s1.as_ptr()
                        } else {
                            sh_s1.as_ptr()
                        }
                    },
                    || {},
                    GPA_SIB_1,
                    0x2001u64 << PAGE_SHIFT,
                )
            });
            // SAFETY: MockPte cells are live, aligned, initialized, and exclusively owned.
            assert!(unsafe {
                add_with(
                    &HOOKS,
                    || true,
                    || HV_CR3,
                    || SH_CR3,
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            orig_s2.as_ptr()
                        } else {
                            sh_s2.as_ptr()
                        }
                    },
                    || {},
                    GPA_SIB_2,
                    0x2002u64 << PAGE_SHIFT,
                )
            });

            let sib_merges = RefCell::new(Vec::new());
            let sib_flushes = Cell::new(0usize);
            // SAFETY: MockPte cells are live, aligned, initialized, and exclusively owned.
            assert!(unsafe {
                remove_with(
                    &HOOKS,
                    || HV_CR3,
                    || SH_CR3,
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            orig_s1.as_ptr()
                        } else {
                            sh_s1.as_ptr()
                        }
                    },
                    |root, addr, _| sib_merges.borrow_mut().push((root.raw(), addr)),
                    || {
                        assert!(HOOKS.try_write().is_some());
                        sib_flushes.set(sib_flushes.get() + 1);
                    },
                    GPA_SIB_1,
                )
            });
            assert!(
                sib_merges.borrow().is_empty(),
                "sibling hook in same 2 MiB region must block merge"
            );
            assert_eq!(sib_flushes.get(), 1);
            assert_eq!(
                orig_s1.load_raw(),
                make_pte_raw(PFN_SIB_1, ORIG_DIRTY_ATTRS, RWX_PERM_BITS)
            );
            assert_eq!(
                sh_s1.load_raw(),
                make_pte_raw(PFN_SIB_1, SHADOW_DIRTY_ATTRS, RW_PERM_BITS)
            );

            // Removing the last remaining hook in 0x0040_0000 unblocks the 2 MiB merge.
            // SAFETY: MockPte cells are live, aligned, initialized, and exclusively owned.
            assert!(unsafe {
                remove_with(
                    &HOOKS,
                    || HV_CR3,
                    || SH_CR3,
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            orig_s2.as_ptr()
                        } else {
                            sh_s2.as_ptr()
                        }
                    },
                    |root, addr, _| sib_merges.borrow_mut().push((root.raw(), addr)),
                    || {
                        assert!(HOOKS.try_write().is_some());
                        sib_flushes.set(sib_flushes.get() + 1);
                    },
                    GPA_SIB_2,
                )
            });
            assert_eq!(
                sib_merges.borrow().as_slice(),
                &[(HV_CR3.raw(), GPA_SIB_2), (SH_CR3.raw(), GPA_SIB_2)]
            );
            assert_eq!(sib_flushes.get(), 2);

            // Case D: Inventory 2 (declared hidden heap range) blocks same 2 MiB, not adjacent.
            {
                let mut state = HOOKS.write();
                state.heap_gpa = 0x0080_5000;
                state.heap_pages = 3;
            }
            const GPA_IN_HEAP_2M: PhysAddr = 0x0080_1000;
            const GPA_ADJ_HEAP_2M: PhysAddr = 0x00A0_0000;
            let orig_h1 = MockPte::new(make_pte_raw(0x3001, ORIG_DIRTY_ATTRS, RWX_PERM_BITS));
            let sh_h1 = MockPte::new(make_pte_raw(0x3001, SHADOW_DIRTY_ATTRS, RW_PERM_BITS));
            let orig_h2 = MockPte::new(make_pte_raw(0x3002, ORIG_DIRTY_ATTRS, RWX_PERM_BITS));
            let sh_h2 = MockPte::new(make_pte_raw(0x3002, SHADOW_DIRTY_ATTRS, RW_PERM_BITS));

            // SAFETY: MockPte cells are live, aligned, initialized, and exclusively owned.
            assert!(unsafe {
                add_with(
                    &HOOKS,
                    || true,
                    || HV_CR3,
                    || SH_CR3,
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            orig_h1.as_ptr()
                        } else {
                            sh_h1.as_ptr()
                        }
                    },
                    || {},
                    GPA_IN_HEAP_2M,
                    0x4001u64 << PAGE_SHIFT,
                )
            });
            let heap_merges = RefCell::new(Vec::new());
            // SAFETY: MockPte cells are live, aligned, initialized, and exclusively owned.
            assert!(unsafe {
                remove_with(
                    &HOOKS,
                    || HV_CR3,
                    || SH_CR3,
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            orig_h1.as_ptr()
                        } else {
                            sh_h1.as_ptr()
                        }
                    },
                    |root, addr, _| heap_merges.borrow_mut().push((root.raw(), addr)),
                    || assert!(HOOKS.try_write().is_some()),
                    GPA_IN_HEAP_2M,
                )
            });
            assert!(
                heap_merges.borrow().is_empty(),
                "hidden heap overlap must block 2 MiB merge"
            );

            // Adjacent 2 MiB region outside heap range MUST merge.
            // SAFETY: MockPte cells are live, aligned, initialized, and exclusively owned.
            assert!(unsafe {
                add_with(
                    &HOOKS,
                    || true,
                    || HV_CR3,
                    || SH_CR3,
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            orig_h2.as_ptr()
                        } else {
                            sh_h2.as_ptr()
                        }
                    },
                    || {},
                    GPA_ADJ_HEAP_2M,
                    0x4002u64 << PAGE_SHIFT,
                )
            });
            // SAFETY: MockPte cells are live, aligned, initialized, and exclusively owned.
            assert!(unsafe {
                remove_with(
                    &HOOKS,
                    || HV_CR3,
                    || SH_CR3,
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            orig_h2.as_ptr()
                        } else {
                            sh_h2.as_ptr()
                        }
                    },
                    |root, addr, _| heap_merges.borrow_mut().push((root.raw(), addr)),
                    || assert!(HOOKS.try_write().is_some()),
                    GPA_ADJ_HEAP_2M,
                )
            });
            assert_eq!(
                heap_merges.borrow().as_slice(),
                &[
                    (HV_CR3.raw(), GPA_ADJ_HEAP_2M),
                    (SH_CR3.raw(), GPA_ADJ_HEAP_2M),
                ]
            );

            // Case E: Inventory 3 (arbitrary `hidden_pages`) blocks same 2 MiB, not adjacent.
            {
                let mut state = HOOKS.write();
                state.heap_gpa = 0;
                state.heap_pages = 0;
                let mut hidden = SlabVec::with_capacity(2).expect("hidden_pages alloc");
                assert!(hidden.try_push(0x00C0_9000).is_ok());
                state.hidden_pages = hidden;
            }
            const GPA_IN_HIDDEN_2M: PhysAddr = 0x00C0_2000;
            const GPA_ADJ_HIDDEN_2M: PhysAddr = 0x00E0_0000;
            let orig_p1 = MockPte::new(make_pte_raw(0x5001, ORIG_DIRTY_ATTRS, RWX_PERM_BITS));
            let sh_p1 = MockPte::new(make_pte_raw(0x5001, SHADOW_DIRTY_ATTRS, RW_PERM_BITS));
            let orig_p2 = MockPte::new(make_pte_raw(0x5002, ORIG_DIRTY_ATTRS, RWX_PERM_BITS));
            let sh_p2 = MockPte::new(make_pte_raw(0x5002, SHADOW_DIRTY_ATTRS, RW_PERM_BITS));

            // SAFETY: MockPte cells are live, aligned, initialized, and exclusively owned.
            assert!(unsafe {
                add_with(
                    &HOOKS,
                    || true,
                    || HV_CR3,
                    || SH_CR3,
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            orig_p1.as_ptr()
                        } else {
                            sh_p1.as_ptr()
                        }
                    },
                    || {},
                    GPA_IN_HIDDEN_2M,
                    0x6001u64 << PAGE_SHIFT,
                )
            });
            let hidden_merges = RefCell::new(Vec::new());
            // SAFETY: MockPte cells are live, aligned, initialized, and exclusively owned.
            assert!(unsafe {
                remove_with(
                    &HOOKS,
                    || HV_CR3,
                    || SH_CR3,
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            orig_p1.as_ptr()
                        } else {
                            sh_p1.as_ptr()
                        }
                    },
                    |root, addr, _| hidden_merges.borrow_mut().push((root.raw(), addr)),
                    || assert!(HOOKS.try_write().is_some()),
                    GPA_IN_HIDDEN_2M,
                )
            });
            assert!(
                hidden_merges.borrow().is_empty(),
                "arbitrary hidden page in same 2 MiB region must block merge"
            );

            // Adjacent 2 MiB region outside `hidden_pages` MUST merge.
            // SAFETY: MockPte cells are live, aligned, initialized, and exclusively owned.
            assert!(unsafe {
                add_with(
                    &HOOKS,
                    || true,
                    || HV_CR3,
                    || SH_CR3,
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            orig_p2.as_ptr()
                        } else {
                            sh_p2.as_ptr()
                        }
                    },
                    || {},
                    GPA_ADJ_HIDDEN_2M,
                    0x6002u64 << PAGE_SHIFT,
                )
            });
            // SAFETY: MockPte cells are live, aligned, initialized, and exclusively owned.
            assert!(unsafe {
                remove_with(
                    &HOOKS,
                    || HV_CR3,
                    || SH_CR3,
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            orig_p2.as_ptr()
                        } else {
                            sh_p2.as_ptr()
                        }
                    },
                    |root, addr, _| hidden_merges.borrow_mut().push((root.raw(), addr)),
                    || assert!(HOOKS.try_write().is_some()),
                    GPA_ADJ_HIDDEN_2M,
                )
            });
            assert_eq!(
                hidden_merges.borrow().as_slice(),
                &[
                    (HV_CR3.raw(), GPA_ADJ_HIDDEN_2M),
                    (SH_CR3.raw(), GPA_ADJ_HIDDEN_2M),
                ]
            );
        };
        // SAFETY: Serialized single-threaded fixture; all state resets before teardown.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn duplicate_gpa_add_fails_closed_and_remove_handles_single_entry_and_null_leaf() {
        let run = || {
            assert_hooks_clean();
            let _reset = HooksResetGuard;

            const HV_CR3: Cr3 = Cr3(0x0001_001E);
            const SH_CR3: Cr3 = Cr3(0x0002_001E);
            const GPA_A: PhysAddr = 0x0100_3000;
            const GPA_B: PhysAddr = 0x0120_3000;
            const ORIG_PFN_A: u64 = 0x0000_0007_1111;
            const SHADOW_PFN_A1: u64 = 0x0000_0008_1111;
            const SHADOW_PFN_A2: u64 = 0x0000_0008_2222;
            const ORIG_PFN_B: u64 = 0x0000_0007_3333;
            const SHADOW_PFN_B: u64 = 0x0000_0008_3333;

            let orig_a = MockPte::new(make_pte_raw(ORIG_PFN_A, ORIG_DIRTY_ATTRS, RWX_PERM_BITS));
            let sh_a = MockPte::new(make_pte_raw(ORIG_PFN_A, SHADOW_DIRTY_ATTRS, RW_PERM_BITS));
            let orig_b = MockPte::new(make_pte_raw(ORIG_PFN_B, ORIG_DIRTY_ATTRS, RWX_PERM_BITS));
            let sh_b = MockPte::new(make_pte_raw(ORIG_PFN_B, SHADOW_DIRTY_ATTRS, RW_PERM_BITS));

            // 1. First install on GPA_A succeeds.
            assert!(unsafe {
                add_with(
                    &HOOKS,
                    || true,
                    || HV_CR3,
                    || SH_CR3,
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            orig_a.as_ptr()
                        } else {
                            sh_a.as_ptr()
                        }
                    },
                    || {},
                    GPA_A,
                    SHADOW_PFN_A1 << PAGE_SHIFT,
                )
            });
            let orig_a_hooked = orig_a.load_raw();
            let sh_a_hooked = sh_a.load_raw();
            assert_eq!(
                orig_a_hooked,
                make_pte_raw(ORIG_PFN_A, ORIG_DIRTY_ATTRS, RW_PERM_BITS)
            );
            assert_eq!(
                sh_a_hooked,
                make_pte_raw(SHADOW_PFN_A1, SHADOW_DIRTY_ATTRS, RWX_PERM_BITS)
            );
            assert_eq!(HOOKS.active_hook_count(), 1);

            // 2. Duplicate install on exact GPA_A AND unaligned offset on same 4 KiB page MUST fail
            //    closed with zero table walk, zero list mutation, zero PTE mutation, and zero flush.
            for dup_gpa in [GPA_A, GPA_A | 0x001, GPA_A | 0xABC, GPA_A | 0xFFF] {
                let dup_ok = unsafe {
                    add_with(
                        &HOOKS,
                        || true,
                        || panic!("duplicate GPA add must not read hyperv"),
                        || panic!("duplicate GPA add must not read shadow"),
                        |_, _| panic!("duplicate GPA add must not walk/split tables"),
                        || panic!("duplicate GPA add must not flush"),
                        dup_gpa,
                        SHADOW_PFN_A2 << PAGE_SHIFT,
                    )
                };
                assert!(!dup_ok, "duplicate add on {dup_gpa:#x} must fail closed");
                assert_eq!(orig_a.load_raw(), orig_a_hooked);
                assert_eq!(sh_a.load_raw(), sh_a_hooked);
                assert_eq!(HOOKS.read().list.len(), 1);
                assert_eq!(HOOKS.active_hook_count(), 1);
                assert!(is_hooks_unlocked(&HOOKS));
            }

            // 3. Install on distinct 4 KiB page GPA_B succeeds alongside GPA_A.
            assert!(unsafe {
                add_with(
                    &HOOKS,
                    || true,
                    || HV_CR3,
                    || SH_CR3,
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            orig_b.as_ptr()
                        } else {
                            sh_b.as_ptr()
                        }
                    },
                    || {},
                    GPA_B,
                    SHADOW_PFN_B << PAGE_SHIFT,
                )
            });
            assert_eq!(HOOKS.read().list.len(), 2);
            assert_eq!(HOOKS.active_hook_count(), 2);

            // 4. Removing GPA_A (even via an unaligned offset on page GPA_A) removes ONLY GPA_A,
            //    restoring HYPERV to RWX and SHADOW to RW (NX), leaving GPA_B untouched.
            let merges = RefCell::new(Vec::new());
            let flushes = Cell::new(0usize);
            assert!(unsafe {
                remove_with(
                    &HOOKS,
                    || HV_CR3,
                    || SH_CR3,
                    |root, addr| {
                        assert_eq!(addr, GPA_A);
                        if root.raw() == HV_CR3.raw() {
                            orig_a.as_ptr()
                        } else {
                            sh_a.as_ptr()
                        }
                    },
                    |root, addr, _| merges.borrow_mut().push((root.raw(), addr)),
                    || {
                        assert!(HOOKS.try_write().is_some());
                        flushes.set(flushes.get() + 1);
                    },
                    GPA_A | 0x456,
                )
            });
            assert_eq!(
                orig_a.load_raw(),
                make_pte_raw(ORIG_PFN_A, ORIG_DIRTY_ATTRS, RWX_PERM_BITS)
            );
            assert_eq!(
                sh_a.load_raw(),
                make_pte_raw(ORIG_PFN_A, SHADOW_DIRTY_ATTRS, RW_PERM_BITS)
            );
            assert_eq!(
                merges.borrow().as_slice(),
                &[(HV_CR3.raw(), GPA_A), (SH_CR3.raw(), GPA_A)]
            );
            assert_eq!(flushes.get(), 1);
            assert_eq!(HOOKS.active_hook_count(), 1);
            {
                let state = HOOKS.read();
                let remaining: Vec<PhysAddr> = state.list.iter().map(|e| e.gpa).collect();
                assert_eq!(remaining, [GPA_B]);
            }

            // 5. Null-leaf tolerance on GPA_B: when `find_leaf(HV_CR3)` returns null, `remove_with`
            //    still removes GPA_B, restores SHADOW to RW (NX), merges, and flushes after unlock.
            let merges_null = RefCell::new(Vec::new());
            let flushes_null = Cell::new(0usize);
            let removed_other = unsafe {
                remove_with(
                    &HOOKS,
                    || HV_CR3,
                    || SH_CR3,
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            ptr::null_mut()
                        } else {
                            sh_b.as_ptr()
                        }
                    },
                    |root, addr, _| merges_null.borrow_mut().push((root.raw(), addr)),
                    || {
                        assert!(HOOKS.try_write().is_some());
                        flushes_null.set(flushes_null.get() + 1);
                    },
                    GPA_B,
                )
            };
            assert!(removed_other);
            assert_eq!(
                sh_b.load_raw(),
                make_pte_raw(ORIG_PFN_B, SHADOW_DIRTY_ATTRS, RW_PERM_BITS)
            );
            assert_eq!(
                merges_null.borrow().as_slice(),
                &[(HV_CR3.raw(), GPA_B), (SH_CR3.raw(), GPA_B)]
            );
            assert_eq!(flushes_null.get(), 1);
            assert!(HOOKS.read().list.is_empty());
            assert_eq!(HOOKS.active_hook_count(), 0);
            assert!(is_hooks_unlocked(&HOOKS));
        };
        // SAFETY: Serialized single-threaded fixture; all state resets before teardown.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn shadow_nx_after_remove_4kb_and_merged_2mb_and_split_grant_merge_blocking_and_revocation() {
        use crate::arch::defs::PAGING_ENTRY_COUNT;
        use crate::mem::map::test_override;
        use crate::mem::{map_phys, pfn_for_map};

        const BIT_LARGE_PAGE: u64 = 1u64 << 7;
        #[cfg(feature = "intel")]
        const NONLEAF_FLAGS: u64 = 0x0000_0000_0000_0407; // R|W|X|UME
        #[cfg(feature = "amd")]
        const NONLEAF_FLAGS: u64 = 0x0000_0000_0000_0007; // P|W|U

        #[cfg(feature = "intel")]
        const LARGE_2M_RWX_ATTRS: u64 = 0x0000_0000_0000_0437 | BIT_LARGE_PAGE; // R|W|X|MT=6|UME|large
        #[cfg(feature = "intel")]
        const LARGE_2M_RW_ATTRS: u64 = 0x0000_0000_0000_0033 | BIT_LARGE_PAGE; // R|W|MT=6|large (X=0, UME=0)

        #[cfg(feature = "amd")]
        const LARGE_2M_RWX_ATTRS: u64 = 0x0000_0000_0000_0007 | BIT_LARGE_PAGE; // P|W|U|large (XD=0)
        #[cfg(feature = "amd")]
        const LARGE_2M_RW_ATTRS: u64 = 0x8000_0000_0000_0007 | BIT_LARGE_PAGE; // P|W|U|large|XD=1

        let make_table = |frame: usize| ((frame as u64) << PAGE_SHIFT) | NONLEAF_FLAGS;
        let read_word = |frame: usize, idx: usize| -> u64 {
            assert!(frame < HVA_HEAP_PAGE_COUNT && idx < PAGING_ENTRY_COUNT);
            // SAFETY: In-bounds 8-byte-aligned word inside the active synthetic arena.
            unsafe { map_phys::<u64>(frame * PAGE_SIZE).add(idx).read_volatile() }
        };
        let write_word = |frame: usize, idx: usize, val: u64| {
            assert!(frame < HVA_HEAP_PAGE_COUNT && idx < PAGING_ENTRY_COUNT);
            // SAFETY: In-bounds 8-byte-aligned word inside the active synthetic arena.
            unsafe {
                map_phys::<u64>(frame * PAGE_SIZE)
                    .add(idx)
                    .write_volatile(val);
            }
        };

        let usable_pages = 32usize;
        let reserved = HVA_HEAP_PAGE_COUNT - usable_pages;

        let run = || {
            assert_hooks_clean();
            let _reset = HooksResetGuard;

            let probe = page::alloc(1).expect("probe allocation");
            assert_eq!(page::index_of(probe.as_ptr()), Some(reserved));
            // SAFETY: `probe` resides at frame `reserved` in the contiguous 32 MiB arena.
            let arena_base = unsafe { probe.as_ptr().sub(reserved * PAGE_SIZE) };
            // SAFETY: `probe` is exclusively owned with no aliases.
            unsafe { page::free(probe.as_ptr(), 1) };

            // SAFETY: `arena_base` covers 32 MiB for the closure; serialized single-threaded test.
            unsafe {
                test_override::with_identity_map(arena_base, || {
                    assert_eq!(pfn_for_map(arena_base), 0);

                    // Build real synthetic `HYPERV` (2 MiB RWX) and `SHADOW` (2 MiB RW NX) trees
                    // covering two adjacent 2 MiB regions: PDE 0 (`0x0000_0000..0x0020_0000`) and
                    // PDE 1 (`0x0020_0000..0x0040_0000`).
                    let hv_pml4 = 1usize;
                    let hv_pdpt = 2usize;
                    let hv_pd = 3usize;
                    let sh_pml4 = 4usize;
                    let sh_pdpt = 5usize;
                    let sh_pd = 6usize;

                    for f in 1..=6 {
                        map_phys::<u8>(f * PAGE_SIZE).write_bytes(0, PAGE_SIZE);
                    }
                    write_word(hv_pml4, 0, make_table(hv_pdpt));
                    write_word(hv_pdpt, 0, make_table(hv_pd));
                    write_word(hv_pd, 0, (0x10u64 << LARGE_PAGE_SHIFT) | LARGE_2M_RWX_ATTRS);
                    write_word(hv_pd, 1, (0x11u64 << LARGE_PAGE_SHIFT) | LARGE_2M_RWX_ATTRS);

                    write_word(sh_pml4, 0, make_table(sh_pdpt));
                    write_word(sh_pdpt, 0, make_table(sh_pd));
                    write_word(sh_pd, 0, (0x10u64 << LARGE_PAGE_SHIFT) | LARGE_2M_RW_ATTRS);
                    write_word(sh_pd, 1, (0x11u64 << LARGE_PAGE_SHIFT) | LARGE_2M_RW_ATTRS);

                    let hv_cr3 = Cr3((hv_pml4 as u64) << PAGE_SHIFT);
                    let sh_cr3 = Cr3((sh_pml4 as u64) << PAGE_SHIFT);

                    let add_real = |gpa: PhysAddr, shadow_hpa: PhysAddr| -> bool {
                        add_with(
                            &HOOKS,
                            || true,
                            || hv_cr3,
                            || sh_cr3,
                            |root, addr| cr3::find_split_leaf(root, addr),
                            || {},
                            gpa,
                            shadow_hpa,
                        )
                    };
                    let remove_real = |gpa: PhysAddr| -> bool {
                        remove_with(
                            &HOOKS,
                            || hv_cr3,
                            || sh_cr3,
                            |root, addr| cr3::find_split_leaf(root, addr),
                            |root, addr, state| {
                                let _ = cr3::merge_with_state(root, addr, state);
                            },
                            || {},
                            gpa,
                        )
                    };

                    // Part 1: Shadow NX after remove (4 KiB while sibling hook blocks merge, then
                    // merged 2 MiB NX after removing the last hook in region 0).
                    let gpa_r0_a = 0x0000_3000u64; // PDE 0, PTE 3
                    let gpa_r0_b = 0x0000_5000u64; // PDE 0, PTE 5
                    assert!(add_real(gpa_r0_a, 0x0500_0000));
                    assert!(add_real(gpa_r0_b, 0x0500_1000));

                    // Remove `gpa_r0_a` while `gpa_r0_b` remains active -> PDE 0 stays 4 KiB PT,
                    // and `SHADOW` PTE 3 MUST be NX (`PagePerm::RW`, original PFN).
                    assert!(remove_real(gpa_r0_a));
                    let sh_pde0_mid = read_word(sh_pd, 0);
                    assert_eq!(sh_pde0_mid & BIT_LARGE_PAGE, 0, "sibling hook must keep 4 KiB PT");
                    let sh_pt0_frame = ((sh_pde0_mid & MASK_4K_PFN_IN_RAW) >> PAGE_SHIFT) as usize;
                    let sh_pte3 = SlatPte::from_raw(read_word(sh_pt0_frame, 3));
                    assert_eq!(arch::slat_perm(sh_pte3), PagePerm::RW);
                    assert_eq!(sh_pte3.page_frame_number(), (0x10u64 << 9) + 3);
                    #[cfg(feature = "intel")]
                    assert_eq!(sh_pte3.raw() & ((1u64 << 2) | (1u64 << 10)), 0);
                    #[cfg(feature = "amd")]
                    assert_ne!(sh_pte3.raw() & (1u64 << 63), 0);

                    // Remove last hook `gpa_r0_b` -> BOTH `HYPERV` and `SHADOW` PDE 0 merge back
                    // into 2 MiB large PDEs; `HYPERV` is RWX and `SHADOW` MUST be NX (RW)!
                    assert!(remove_real(gpa_r0_b));
                    let hv_pde0_after = read_word(hv_pd, 0);
                    let sh_pde0_after = read_word(sh_pd, 0);
                    assert_ne!(hv_pde0_after & BIT_LARGE_PAGE, 0);
                    assert_ne!(sh_pde0_after & BIT_LARGE_PAGE, 0);
                    assert_eq!(
                        arch::slat_perm(crate::arch::SlatPde2Mb::from_raw(hv_pde0_after)),
                        PagePerm::RWX
                    );
                    assert_eq!(
                        arch::slat_perm(crate::arch::SlatPde2Mb::from_raw(sh_pde0_after)),
                        PagePerm::RW
                    );
                    #[cfg(feature = "intel")]
                    assert_eq!(sh_pde0_after & ((1u64 << 2) | (1u64 << 10)), 0);
                    #[cfg(feature = "amd")]
                    assert_ne!(sh_pde0_after & (1u64 << 63), 0);

                    // Part 2: Split-execute grant blocks 2 MiB merge across regions AND revokes
                    // execute on hook remove while preserving shared grants and active hooks.
                    let hook_r0_last = 0x001F_F000u64; // PDE 0, PTE 511
                    let split_r1_first = 0x0020_0000u64; // PDE 1, PTE 0 (granted for hook_r0_last)
                    let split_r0_only = 0x001F_E000u64; // PDE 0, PTE 510 (granted only for hook_r0_last)
                    let hook_r1_other = 0x0020_4000u64; // PDE 1, PTE 4
                    let hook_r1_sharer = 0x0020_1000u64; // PDE 1, PTE 1 (also shares split_r1_first)
                    let hook_r0_active = 0x001F_D000u64; // PDE 0, PTE 509 (active hook)

                    assert!(add_real(hook_r0_last, 0x0600_0000));
                    assert!(add_real(hook_r1_other, 0x0600_1000));
                    assert!(add_real(hook_r0_active, 0x0600_2000));

                    // Simulate `page_split` granting execute on `split_r1_first`, `split_r0_only`,
                    // and an entry referencing `hook_r0_active` (for `hook_r0_last`).
                    {
                        let mut state = HOOKS.write();
                        let mut grants = SlabVec::with_capacity(8).expect("grants alloc");
                        for &target in &[split_r1_first, split_r0_only, hook_r0_active] {
                            let pte = cr3::find_split_leaf(sh_cr3, target);
                            assert!(!pte.is_null());
                            let mut entry = pte.read_volatile();
                            let perm = arch::slat_perm(entry) | PagePerm::EXECUTE;
                            arch::slat_set_perm(&mut entry, perm);
                            store_pte_release(pte, entry);
                            assert!(
                                grants
                                    .try_push(SplitExecGrant {
                                        hook_gpa: hook_r0_last,
                                        page_gpa: target,
                                    })
                                    .is_ok()
                            );
                        }
                        state.split_exec_grants = grants;
                    }

                    // Removing `hook_r1_other` leaves ZERO hooks in PDE 1, yet `split_r1_first`
                    // (owned by `hook_r0_last` in PDE 0) MUST block merging PDE 1!
                    assert!(remove_real(hook_r1_other));
                    assert_eq!(
                        read_word(hv_pd, 1) & BIT_LARGE_PAGE,
                        0,
                        "split-execute grant in PDE 1 must block HYPERV 2 MiB merge"
                    );
                    assert_eq!(
                        read_word(sh_pd, 1) & BIT_LARGE_PAGE,
                        0,
                        "split-execute grant in PDE 1 must block SHADOW 2 MiB merge"
                    );
                    assert!(!cr3::merge(hv_cr3, hook_r1_other).ok);
                    assert!(!cr3::merge(sh_cr3, hook_r1_other).ok);

                    // Add `hook_r1_sharer` and attach a second grant `(hook_r1_sharer -> split_r1_first)`.
                    assert!(add_real(hook_r1_sharer, 0x0600_3000));
                    {
                        let mut state = HOOKS.write();
                        assert!(
                            state
                                .split_exec_grants
                                .try_push(SplitExecGrant {
                                    hook_gpa: hook_r1_sharer,
                                    page_gpa: split_r1_first,
                                })
                                .is_ok()
                        );
                    }

                    // Remove `hook_r0_last`:
                    // - `split_r0_only` (only owned by `hook_r0_last`) MUST be revoked to NX (`RW`).
                    // - `hook_r0_active` (still an active hook) MUST remain `RWX`.
                    // - `split_r1_first` (still needed by `hook_r1_sharer`) MUST remain `RWX`.
                    assert!(remove_real(hook_r0_last));
                    let pte_r0_only = cr3::find_split_leaf(sh_cr3, split_r0_only).read_volatile();
                    assert_eq!(arch::slat_perm(pte_r0_only), PagePerm::RW);
                    let pte_r0_active =
                        cr3::find_split_leaf(sh_cr3, hook_r0_active).read_volatile();
                    assert_eq!(arch::slat_perm(pte_r0_active), PagePerm::RWX);
                    let pte_r1_shared =
                        cr3::find_split_leaf(sh_cr3, split_r1_first).read_volatile();
                    assert_eq!(arch::slat_perm(pte_r1_shared), PagePerm::RWX);

                    // Now remove `hook_r1_sharer`: `split_r1_first` is no longer needed, so it is
                    // revoked to NX BEFORE merge, allowing PDE 1 to merge cleanly into a 2 MiB NX
                    // PDE in `SHADOW` and 2 MiB RWX PDE in `HYPERV`!
                    assert!(remove_real(hook_r1_sharer));
                    assert!(HOOKS.read().split_exec_grants.is_empty());
                    assert_ne!(read_word(hv_pd, 1) & BIT_LARGE_PAGE, 0);
                    assert_ne!(read_word(sh_pd, 1) & BIT_LARGE_PAGE, 0);
                    assert_eq!(
                        arch::slat_perm(crate::arch::SlatPde2Mb::from_raw(read_word(hv_pd, 1))),
                        PagePerm::RWX
                    );
                    assert_eq!(
                        arch::slat_perm(crate::arch::SlatPde2Mb::from_raw(read_word(sh_pd, 1))),
                        PagePerm::RW
                    );

                    // Remove final remaining hook `hook_r0_active`: PDE 0 also merges to 2 MiB NX.
                    assert!(remove_real(hook_r0_active));
                    assert_ne!(read_word(sh_pd, 0) & BIT_LARGE_PAGE, 0);
                    assert_eq!(
                        arch::slat_perm(crate::arch::SlatPde2Mb::from_raw(read_word(sh_pd, 0))),
                        PagePerm::RW
                    );
                });
            }
        };

        // SAFETY: Serialized single-threaded fixture; all allocations/state reset before teardown.
        unsafe {
            with_reserved(reserved, run);
        }
    }

    #[test]
    fn deferred_pt_reclamation_holds_until_ack_then_reclaims_and_reuses_heap_pages() {
        use crate::mem::map::test_override;
        use crate::mem::{map_phys, pfn_for_map};
        use crate::vcpu;

        const BIT_LARGE_PAGE: u64 = 1u64 << 7;
        #[cfg(feature = "intel")]
        const NONLEAF_FLAGS: u64 = 0x0000_0000_0000_0407;
        #[cfg(feature = "amd")]
        const NONLEAF_FLAGS: u64 = 0x0000_0000_0000_0007;

        #[cfg(feature = "intel")]
        const LARGE_2M_RWX_ATTRS: u64 = 0x0000_0000_0000_0437 | BIT_LARGE_PAGE;
        #[cfg(feature = "intel")]
        const LARGE_2M_RW_ATTRS: u64 = 0x0000_0000_0000_0033 | BIT_LARGE_PAGE;

        #[cfg(feature = "amd")]
        const LARGE_2M_RWX_ATTRS: u64 = 0x0000_0000_0000_0007 | BIT_LARGE_PAGE;
        #[cfg(feature = "amd")]
        const LARGE_2M_RW_ATTRS: u64 = 0x8000_0000_0000_0007 | BIT_LARGE_PAGE;

        let make_table = |frame: usize| ((frame as u64) << PAGE_SHIFT) | NONLEAF_FLAGS;
        let write_word = |frame: usize, idx: usize, val: u64| {
            // SAFETY: In-bounds 8-byte-aligned word inside the active synthetic arena.
            unsafe {
                map_phys::<u64>(frame * PAGE_SIZE)
                    .add(idx)
                    .write_volatile(val);
            }
        };

        let usable_pages = 32usize;
        let reserved = HVA_HEAP_PAGE_COUNT - usable_pages;

        let run = || {
            assert_hooks_clean();
            let _reset = HooksResetGuard;

            // Initialize 3 vCPUs (uses 1 slab page -> 31 free pages left).
            let bi = BootInfo {
                curr_cpu_id_gs_off: 0x184,
                cpu_count: 3,
                ..BootInfo::default()
            };
            assert_eq!(vcpu::init(&bi), Ok(()));
            let free_after_vcpu = page::free_count();

            // Probe arena base from first usable page.
            let probe = page::alloc(1).expect("probe allocation");
            let probe_idx = page::index_of(probe.as_ptr()).unwrap();
            // SAFETY: `probe` resides at frame `probe_idx` in the contiguous 32 MiB arena.
            let arena_base = unsafe { probe.as_ptr().sub(probe_idx * PAGE_SIZE) };
            // SAFETY: Exclusively owned probe page with no aliases.
            unsafe { page::free(probe.as_ptr(), 1) };
            assert_eq!(page::free_count(), free_after_vcpu);

            // SAFETY: Serialized single-threaded fixture; `arena_base` spans 32 MiB for closure.
            unsafe {
                test_override::with_identity_map(arena_base, || {
                    assert_eq!(pfn_for_map(arena_base), 0);

                    let hv_pml4 = 1usize;
                    let hv_pdpt = 2usize;
                    let hv_pd = 3usize;
                    let sh_pml4 = 4usize;
                    let sh_pdpt = 5usize;
                    let sh_pd = 6usize;
                    for f in 1..=6 {
                        map_phys::<u8>(f * PAGE_SIZE).write_bytes(0, PAGE_SIZE);
                    }
                    write_word(hv_pml4, 0, make_table(hv_pdpt));
                    write_word(hv_pdpt, 0, make_table(hv_pd));
                    write_word(hv_pd, 0, (0x10u64 << LARGE_PAGE_SHIFT) | LARGE_2M_RWX_ATTRS);

                    write_word(sh_pml4, 0, make_table(sh_pdpt));
                    write_word(sh_pdpt, 0, make_table(sh_pd));
                    write_word(sh_pd, 0, (0x10u64 << LARGE_PAGE_SHIFT) | LARGE_2M_RW_ATTRS);

                    let hv_cr3 = Cr3((hv_pml4 as u64) << PAGE_SHIFT);
                    let sh_cr3 = Cr3((sh_pml4 as u64) << PAGE_SHIFT);
                    let target_gpa = 0x0000_4000u64;
                    const SYNTH_STAGING_VA: u64 = 0x0000_7FF6_0020_0000;

                    // Install hook: allocates 1 Ring -1-owned shadow page from the hidden heap,
                    // splits 2 MiB PDEs in BOTH HYPERV and SHADOW (2 PT pages allocated), and
                    // warms 1 slab page for the HookList Node bucket.
                    assert!(add_with_reclaim(
                        &HOOKS,
                        || EnsureShadowOutcome {
                            ok: true,
                            needs_flush: false,
                        },
                        || hv_cr3,
                        || sh_cr3,
                        || alloc_owned_shadow_page(0),
                        |ptr, _| free_private_shadow_page(ptr),
                        |va, dst| {
                            assert_eq!(va, SYNTH_STAGING_VA);
                            dst.write_bytes(0xCC, PAGE_SIZE);
                            true
                        },
                        |root, addr| cr3::find_split_leaf(root, addr),
                        || {
                            let _ = cache::flush_all_with(|| {}, || 0, || {
                                assert!(cache::handle_vcpu_with(vcpu::get(1), || {}));
                                assert!(cache::handle_vcpu_with(vcpu::get(2), || {}));
                            });
                        },
                        cache::min_acked_epoch,
                        |pt| free_retired_pt_page(pt),
                        target_gpa,
                        SYNTH_STAGING_VA,
                        PAGE_SIZE as u64,
                    ));
                    assert_eq!(cache::min_acked_epoch(), 1);
                    // Record free page count AFTER Node slab page is warmed, 1 owned shadow page
                    // is allocated, and 2 PT pages are split.
                    let free_while_hooked = page::free_count();
                    assert_eq!(free_while_hooked, free_after_vcpu - 4); // 1 slab + 1 shadow + 2 PTs
                    let owned_shadow_hpa = HOOKS.read().list.iter().next().unwrap().shadow_hpa;
                    assert!(HOOKS.read().list.iter().next().unwrap().shadow_owned);
                    assert_eq!(map_phys::<u8>(owned_shadow_hpa as usize).read_volatile(), 0xCC);

                    // Remove hook with PARTIAL ack (vCPU 2 stalls -> timeout):
                    // Both HYPERV and SHADOW merge back to 2 MiB, retiring 2 PT pages + 1 owned
                    // Ring -1 shadow page = 3 retired pages at epoch 2.
                    // Because min_acked_epoch() == 1 < 2, NONE of the 3 pages may be freed yet!
                    assert!(remove_with_reclaim(
                        &HOOKS,
                        || hv_cr3,
                        || sh_cr3,
                        |root, addr| cr3::find_split_leaf(root, addr),
                        |root, addr, state| cr3::merge_with_state(root, addr, state),
                        || {
                            let res = cache::flush_all_with(|| {}, || 0, || {
                                // Only vCPU 1 acks; vCPU 2 deliberately lags at epoch 1.
                                assert!(cache::handle_vcpu_with(vcpu::get(1), || {}));
                            });
                            assert!(!res.fully_acked);
                            assert_eq!(res.target_epoch, 2);
                            res
                        },
                        cache::min_acked_epoch,
                        |pt| free_retired_pt_page(pt),
                        target_gpa,
                    ));
                    assert_eq!(cache::min_acked_epoch(), 1);
                    assert_eq!(
                        HOOKS.retired_pt_count(),
                        3,
                        "both merged PT pages AND the Ring -1 owned shadow page must remain queued before all vCPUs ack"
                    );
                    assert_eq!(
                        page::free_count(),
                        free_while_hooked,
                        "retired PT and owned shadow pages must NOT be reclaimed before min_acked_epoch >= retire_epoch"
                    );

                    // Calling reclaim before vCPU 2 acks must free 0 pages.
                    assert_eq!(try_reclaim_retired_pts(), 0);
                    assert_eq!(HOOKS.retired_pt_count(), 3);
                    assert_eq!(page::free_count(), free_while_hooked);

                    // Now vCPU 2 services its delayed NMI -> min_acked_epoch() reaches 2!
                    assert!(cache::handle_vcpu_with(vcpu::get(2), || {}));
                    assert_eq!(cache::min_acked_epoch(), 2);

                    // Reclamation now frees ALL 3 retired pages (2 PTs + 1 owned shadow page)!
                    assert_eq!(try_reclaim_retired_pts(), 3);
                    assert_eq!(HOOKS.retired_pt_count(), 0);
                    assert!(HOOKS.read().retired_pts.is_empty());
                    assert_eq!(
                        page::free_count(),
                        free_while_hooked + 3,
                        "both retired 4 KiB PT pages and owned shadow page must be returned to the page allocator after ack"
                    );

                    // Repeated add/remove cycles with full ack reclaim immediately with zero leak!
                    let steady_free = page::free_count();
                    for round in 0..8u64 {
                        let fill = (0xA0u8).wrapping_add(round as u8);
                        assert!(add_with_reclaim(
                            &HOOKS,
                            || EnsureShadowOutcome {
                                ok: true,
                                needs_flush: false,
                            },
                            || hv_cr3,
                            || sh_cr3,
                            || alloc_owned_shadow_page(0),
                            |ptr, _| free_private_shadow_page(ptr),
                            |_, dst| {
                                dst.write_bytes(fill, PAGE_SIZE);
                                true
                            },
                            |root, addr| cr3::find_split_leaf(root, addr),
                            || {
                                let res = cache::flush_all_with(|| {}, || 0, || {
                                    assert!(cache::handle_vcpu_with(vcpu::get(1), || {}));
                                    assert!(cache::handle_vcpu_with(vcpu::get(2), || {}));
                                });
                                assert!(res.fully_acked);
                            },
                            cache::min_acked_epoch,
                            |pt| free_retired_pt_page(pt),
                            target_gpa,
                            SYNTH_STAGING_VA,
                            PAGE_SIZE as u64,
                        ));
                        assert_eq!(page::free_count(), steady_free - 3);

                        assert!(remove_with_reclaim(
                            &HOOKS,
                            || hv_cr3,
                            || sh_cr3,
                            |root, addr| cr3::find_split_leaf(root, addr),
                            |root, addr, state| cr3::merge_with_state(root, addr, state),
                            || {
                                let res = cache::flush_all_with(|| {}, || 0, || {
                                    assert!(cache::handle_vcpu_with(vcpu::get(1), || {}));
                                    assert!(cache::handle_vcpu_with(vcpu::get(2), || {}));
                                });
                                assert!(res.fully_acked);
                                res
                            },
                            cache::min_acked_epoch,
                            |pt| free_retired_pt_page(pt),
                            target_gpa,
                        ));
                        assert_eq!(HOOKS.retired_pt_count(), 0);
                        assert_eq!(
                            page::free_count(),
                            steady_free,
                            "round {round} leaked PT or owned shadow pages instead of reclaiming"
                        );
                    }
                });
            }
        };

        // SAFETY: Serialized fixture; `with_vcpu_heap_reserved` cleans up `vcpu` and `FLUSH_EPOCH`
        // before arena teardown.
        unsafe {
            vcpu::test_support::with_vcpu_heap_reserved(reserved, run);
        }
    }

    #[test]
    fn retired_pt_queue_enforces_epoch_boundary_dedup_and_fixed_capacity() {
        let mut q = RetiredPtQueue::new();
        assert!(q.is_empty());
        assert_eq!(q.capacity(), RETIRED_PT_QUEUE_CAP);

        // Push distinct entries at epochs 3, 5, 4.
        assert_eq!(q.push(RetiredPt { pt_phys: 0x1000, retire_epoch: 3 }), Ok(()));
        assert_eq!(q.push(RetiredPt { pt_phys: 0x2000, retire_epoch: 5 }), Ok(()));
        assert_eq!(q.push(RetiredPt { pt_phys: 0x3000, retire_epoch: 4 }), Ok(()));
        // Duplicate pt_phys updates retire_epoch to max without duplicating entry.
        assert_eq!(q.push(RetiredPt { pt_phys: 0x1000, retire_epoch: 6 }), Ok(()));
        assert_eq!(q.len(), 3);

        // Before min_acked reaches 4: nothing reclaimed.
        let mut freed = Vec::new();
        assert_eq!(q.reclaim_eligible(0, |p| freed.push(p)), 0);
        assert_eq!(q.reclaim_eligible(3, |p| freed.push(p)), 0);
        assert!(freed.is_empty());

        // At min_acked == 4: only 0x3000 (epoch 4) is reclaimed; 0x1000 (updated to 6) and
        // 0x2000 (epoch 5) remain queued in FIFO order.
        assert_eq!(q.reclaim_eligible(4, |p| freed.push(p)), 1);
        assert_eq!(freed, [0x3000]);
        assert_eq!(q.len(), 2);

        // At min_acked == 5: 0x2000 reclaimed; 0x1000 (epoch 6) stays queued.
        freed.clear();
        assert_eq!(q.reclaim_eligible(5, |p| freed.push(p)), 1);
        assert_eq!(freed, [0x2000]);
        assert_eq!(q.len(), 1);

        // At min_acked == 6: 0x1000 reclaimed.
        freed.clear();
        assert_eq!(q.reclaim_eligible(6, |p| freed.push(p)), 1);
        assert_eq!(freed, [0x1000]);
        assert!(q.is_empty());

        // Fixed-capacity saturation rejects overflow conservatively without clobbering queued items.
        for i in 0..RETIRED_PT_QUEUE_CAP {
            assert_eq!(
                q.push(RetiredPt {
                    pt_phys: ((i + 1) as u64) * 0x1000,
                    retire_epoch: 100,
                }),
                Ok(())
            );
        }
        assert!(q.is_full());
        let overflow = RetiredPt {
            pt_phys: 0x9999_0000,
            retire_epoch: 100,
        };
        assert_eq!(q.push(overflow), Err(overflow));
        assert_eq!(q.len(), RETIRED_PT_QUEUE_CAP);

        let mut drained = 0usize;
        assert_eq!(q.reclaim_eligible(99, |_| drained += 1), 0);
        assert_eq!(q.reclaim_eligible(100, |_| drained += 1), RETIRED_PT_QUEUE_CAP);
        assert_eq!(drained, RETIRED_PT_QUEUE_CAP);
        assert!(q.is_empty());
    }

    #[test]
    fn swap_pages_with_updates_only_shadow_pfn_preserves_hyperv_and_original_hpa_and_retires_old_after_ack()
    {
        let run = || {
            assert_hooks_clean();
            let _reset = HooksResetGuard;

            const HV_CR3: Cr3 = Cr3(0x0001_001E);
            const SH_CR3: Cr3 = Cr3(0x0002_001E);
            const TARGET_GPA: PhysAddr = 0x0040_7000;
            const ORIG_PFN: u64 = 0x0000_0001_2345;
            const SHADOW_PFN_1: u64 = 0x0000_0002_0010;
            const SHADOW_PFN_2: u64 = 0x0000_0002_0020;
            const STAGING_VA: u64 = 0x0000_7FF6_0050_0000;

            let orig_pte = MockPte::new(make_pte_raw(ORIG_PFN, ORIG_DIRTY_ATTRS, RWX_PERM_BITS));
            let shadow_pte = MockPte::new(make_pte_raw(ORIG_PFN, SHADOW_DIRTY_ATTRS, RW_PERM_BITS));

            // Install initial hook via `add_with` (`shadow_owned: true`).
            // SAFETY: Both `MockPte` cells are live, aligned, initialized, and exclusively owned.
            assert!(unsafe {
                add_with(
                    &HOOKS,
                    || true,
                    || HV_CR3,
                    || SH_CR3,
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            orig_pte.as_ptr()
                        } else {
                            shadow_pte.as_ptr()
                        }
                    },
                    || {},
                    TARGET_GPA,
                    SHADOW_PFN_1 << PAGE_SHIFT,
                )
            });

            let hv_before_swap = orig_pte.load_raw();
            let sh_before_swap = shadow_pte.load_raw();
            assert_eq!(
                hv_before_swap,
                make_pte_raw(ORIG_PFN, ORIG_DIRTY_ATTRS, RW_PERM_BITS)
            );
            assert_eq!(
                sh_before_swap,
                make_pte_raw(SHADOW_PFN_1, SHADOW_DIRTY_ATTRS, RWX_PERM_BITS)
            );

            let events = RefCell::new(Vec::new());
            let retired_freed = RefCell::new(Vec::new());
            let min_acked = Cell::new(0u64);
            // SAFETY: `shadow_pte` is live, aligned, initialized, and exclusively owned;
            // `copy_staging` does not dereference `NonNull::dangling()`.
            let swapped = unsafe {
                swap_pages_with(
                    &HOOKS,
                    || {
                        events.borrow_mut().push("read_shadow");
                        SH_CR3
                    },
                    || {
                        assert!(
                            is_hooks_unlocked(&HOOKS),
                            "alloc_shadow must execute with zero attachment locks held"
                        );
                        events.borrow_mut().push("alloc_shadow");
                        Some((NonNull::dangling(), SHADOW_PFN_2 << PAGE_SHIFT))
                    },
                    |_, _| panic!("happy path must not free private staged page"),
                    |va, _dst| {
                        assert!(
                            is_hooks_unlocked(&HOOKS),
                            "copy_staging must execute with zero attachment locks held"
                        );
                        assert_eq!(va, STAGING_VA);
                        events.borrow_mut().push("copy_staging");
                        true
                    },
                    |root, addr| {
                        assert!(is_hooks_write_locked(&HOOKS));
                        assert_eq!(
                            root.raw(),
                            SH_CR3.raw(),
                            "swap must walk SHADOW only, never HYPERV"
                        );
                        assert_eq!(addr, TARGET_GPA);
                        events.borrow_mut().push("find_leaf_sh");
                        shadow_pte.as_ptr()
                    },
                    || {
                        assert!(
                            HOOKS.try_write().is_some(),
                            "HOOKS.write() must be dropped strictly before flush_all"
                        );
                        assert!(HOOKS.try_read().is_some());
                        // SHADOW leaf and HookInfo must already be published before flush.
                        assert_eq!(orig_pte.load_raw(), hv_before_swap);
                        assert_eq!(
                            shadow_pte.load_raw(),
                            make_pte_raw(SHADOW_PFN_2, SHADOW_DIRTY_ATTRS, RWX_PERM_BITS)
                        );
                        assert!(
                            retired_freed.borrow().is_empty(),
                            "superseded shadow page must NOT be freed before shootdown ack"
                        );
                        events.borrow_mut().push("flush_all");
                        cache::QuiesceResult {
                            fully_acked: false,
                            target_epoch: 7,
                        }
                    },
                    || min_acked.get(),
                    |phys| {
                        events.borrow_mut().push("free_retired");
                        retired_freed.borrow_mut().push(phys);
                    },
                    [(TARGET_GPA | 0x234, STAGING_VA)],
                    PAGE_SIZE as u64,
                )
            };

            assert!(swapped);
            assert_eq!(
                events.borrow().as_slice(),
                &[
                    "read_shadow",
                    "alloc_shadow",
                    "copy_staging",
                    "read_shadow",
                    "find_leaf_sh",
                    "flush_all",
                ]
            );
            // Superseded owned shadow page MUST be held in `retired_pts` until epoch 7 is acked!
            assert!(retired_freed.borrow().is_empty());
            assert_eq!(HOOKS.retired_pt_count(), 1);
            assert_eq!(
                try_reclaim_retired_pts_with(&HOOKS, || 6, |p| retired_freed.borrow_mut().push(p)),
                0
            );
            assert!(retired_freed.borrow().is_empty());
            assert_eq!(
                try_reclaim_retired_pts_with(&HOOKS, || 7, |p| retired_freed.borrow_mut().push(p)),
                1
            );
            assert_eq!(
                retired_freed.borrow().as_slice(),
                &[SHADOW_PFN_1 << PAGE_SHIFT]
            );
            assert_eq!(HOOKS.retired_pt_count(), 0);

            // HYPERV PTE is completely untouched.
            assert_eq!(orig_pte.load_raw(), hv_before_swap);
            // SHADOW leaf changed ONLY its PFN bits `[47:12]` (preserving RWX + all attr bits).
            assert_eq!(
                shadow_pte.load_raw(),
                make_pte_raw(SHADOW_PFN_2, SHADOW_DIRTY_ATTRS, RWX_PERM_BITS)
            );
            assert_eq!(
                shadow_pte.load_raw() & !MASK_4K_PFN_IN_RAW,
                sh_before_swap & !MASK_4K_PFN_IN_RAW
            );

            // HookInfo preserves `gpa` and `original_hpa` while updating `shadow_hpa` + `shadow_owned`.
            {
                let state = HOOKS.read();
                let entries: Vec<HookInfo> = state.list.iter().copied().collect();
                assert_eq!(
                    entries,
                    [HookInfo {
                        gpa: TARGET_GPA,
                        original_hpa: ORIG_PFN << PAGE_SHIFT,
                        shadow_hpa: SHADOW_PFN_2 << PAGE_SHIFT,
                        hyperv_hpa: ORIG_PFN << PAGE_SHIFT,
                        shadow_owned: true,
                        dual_mapped: false,
                        orig_hyperv_perm: PagePerm::RWX.0,
                    }]
                );
            }
            assert_eq!(HOOKS.active_hook_count(), 1);
            assert!(is_hooks_unlocked(&HOOKS));

            // Subsequent `remove_with_reclaim` restores `ORIG_PFN` and retires `SHADOW_PFN_2` only
            // after epoch acknowledgement.
            retired_freed.borrow_mut().clear();
            // SAFETY: Both `MockPte` cells are live, aligned, initialized, and exclusively owned.
            assert!(unsafe {
                remove_with_reclaim(
                    &HOOKS,
                    || HV_CR3,
                    || SH_CR3,
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            orig_pte.as_ptr()
                        } else {
                            shadow_pte.as_ptr()
                        }
                    },
                    |_, _, _| cr3::MergeOutcome {
                        ok: true,
                        replaced_pt_phys: None,
                        owned_by_heap: false,
                    },
                    || {
                        assert!(retired_freed.borrow().is_empty());
                        cache::QuiesceResult {
                            fully_acked: true,
                            target_epoch: 8,
                        }
                    },
                    || 8,
                    |phys| retired_freed.borrow_mut().push(phys),
                    TARGET_GPA,
                )
            });
            assert_eq!(
                retired_freed.borrow().as_slice(),
                &[SHADOW_PFN_2 << PAGE_SHIFT]
            );
            assert_eq!(
                orig_pte.load_raw(),
                make_pte_raw(ORIG_PFN, ORIG_DIRTY_ATTRS, RWX_PERM_BITS)
            );
            assert_eq!(
                shadow_pte.load_raw(),
                make_pte_raw(ORIG_PFN, SHADOW_DIRTY_ATTRS, RW_PERM_BITS)
            );
        };
        // SAFETY: Serialized single-threaded fixture; all state resets before teardown.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn swap_pages_with_rejects_invalid_requests_without_mutating_ptes_leaking_or_freeing_live() {
        let run = || {
            assert_hooks_clean();
            let _reset = HooksResetGuard;

            const HV_CR3: Cr3 = Cr3(0x0001_001E);
            const SH_CR3: Cr3 = Cr3(0x0002_001E);
            const TARGET_GPA: PhysAddr = 0x0040_7000;
            const UNHOOKED_GPA: PhysAddr = 0x0040_8000;
            const ORIG_PFN: u64 = 0x0000_0001_2345;
            const SHADOW_PFN_1: u64 = 0x0000_0002_0010;
            const VALID_NEW_HPA: PhysAddr = 0x0000_0000_2002_0000;
            const VALID_STAGING_VA: u64 = 0x0000_7FF6_0050_0000;

            let orig_pte = MockPte::new(make_pte_raw(ORIG_PFN, ORIG_DIRTY_ATTRS, RWX_PERM_BITS));
            let shadow_pte = MockPte::new(make_pte_raw(ORIG_PFN, SHADOW_DIRTY_ATTRS, RW_PERM_BITS));

            // SAFETY: Both `MockPte` cells are live, aligned, initialized, and exclusively owned.
            assert!(unsafe {
                add_with(
                    &HOOKS,
                    || true,
                    || HV_CR3,
                    || SH_CR3,
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            orig_pte.as_ptr()
                        } else {
                            shadow_pte.as_ptr()
                        }
                    },
                    || {},
                    TARGET_GPA,
                    SHADOW_PFN_1 << PAGE_SHIFT,
                )
            });

            let hv_snapshot = orig_pte.load_raw();
            let sh_snapshot = shadow_pte.load_raw();

            let assert_unchanged = || {
                assert_eq!(orig_pte.load_raw(), hv_snapshot);
                assert_eq!(shadow_pte.load_raw(), sh_snapshot);
                let state = HOOKS.read();
                let entries: Vec<HookInfo> = state.list.iter().copied().collect();
                assert_eq!(
                    entries,
                    [HookInfo {
                        gpa: TARGET_GPA,
                        original_hpa: ORIG_PFN << PAGE_SHIFT,
                        shadow_hpa: SHADOW_PFN_1 << PAGE_SHIFT,
                        hyperv_hpa: ORIG_PFN << PAGE_SHIFT,
                        shadow_owned: true,
                        dual_mapped: false,
                        orig_hyperv_perm: PagePerm::RWX.0,
                    }]
                );
                assert!(state.retired_pts.is_empty());
                drop(state);
                assert!(is_hooks_unlocked(&HOOKS));
            };

            // 1. Invalid staging lengths (0, 4095, 4097) fail upfront with zero alloc/walk/flush.
            for bad_len in [0u64, 4095, 4097] {
                assert!(!unsafe {
                    swap_pages_with(
                        &HOOKS,
                        || panic!("bad staging_len must reject before read_shadow"),
                        || panic!("bad staging_len must not alloc"),
                        |_, _| panic!("bad staging_len must not free"),
                        |_, _| panic!("bad staging_len must not copy"),
                        |_, _| panic!("bad staging_len must not walk SHADOW"),
                        || panic!("bad staging_len must not flush"),
                        || 0,
                        |_| panic!("bad staging_len must not free live page"),
                        [(TARGET_GPA, VALID_STAGING_VA)],
                        bad_len,
                    )
                });
                assert_unchanged();
            }

            // 2. Non-canonical / wrapping staging VA or target GPA >= PHYS_48_LIMIT.
            for (bad_gpa, bad_va) in [
                (TARGET_GPA, 0x0000_8000_0000_0000u64),
                (TARGET_GPA, 0x0000_7FFF_FFFF_F800u64),
                (TARGET_GPA, u64::MAX - 0x100),
                (PHYS_48_LIMIT, VALID_STAGING_VA),
            ] {
                assert!(!unsafe {
                    swap_pages_with(
                        &HOOKS,
                        || panic!("bad VA/GPA must reject before read_shadow"),
                        || panic!("bad VA/GPA must not alloc"),
                        |_, _| panic!("bad VA/GPA must not free"),
                        |_, _| panic!("bad VA/GPA must not copy"),
                        |_, _| panic!("bad VA/GPA must not walk SHADOW"),
                        || panic!("bad VA/GPA must not flush"),
                        || 0,
                        |_| panic!("bad VA/GPA must not free live page"),
                        [(bad_gpa, bad_va)],
                        PAGE_SIZE as u64,
                    )
                });
                assert_unchanged();
            }

            // 3. Unpublished SHADOW root (`Cr3(0)`).
            assert!(!unsafe {
                swap_pages_with(
                    &HOOKS,
                    || Cr3(0),
                    || panic!("must not alloc when SHADOW is unpublished"),
                    |_, _| panic!("must not free when SHADOW is unpublished"),
                    |_, _| panic!("must not copy when SHADOW is unpublished"),
                    |_, _| panic!("must not walk SHADOW when unpublished"),
                    || panic!("must not flush on failure"),
                    || 0,
                    |_| panic!("must not free live page on failure"),
                    [(TARGET_GPA, VALID_STAGING_VA)],
                    PAGE_SIZE as u64,
                )
            });
            assert_unchanged();

            // 4. Unhooked target GPA.
            assert!(!unsafe {
                swap_pages_with(
                    &HOOKS,
                    || SH_CR3,
                    || panic!("must not alloc for unhooked GPA"),
                    |_, _| panic!("must not free for unhooked GPA"),
                    |_, _| panic!("must not copy for unhooked GPA"),
                    |_, _| panic!("must not walk SHADOW for unhooked GPA"),
                    || panic!("must not flush on failure"),
                    || 0,
                    |_| panic!("must not free live page on failure"),
                    [(UNHOOKED_GPA, VALID_STAGING_VA)],
                    PAGE_SIZE as u64,
                )
            });
            assert_unchanged();

            // 5. Watermark / OOM (`alloc_shadow` returns `None`).
            assert!(!unsafe {
                swap_pages_with(
                    &HOOKS,
                    || SH_CR3,
                    || None,
                    |_, _| panic!("must not free on alloc OOM"),
                    |_, _| panic!("must not copy on alloc OOM"),
                    |_, _| panic!("must not walk SHADOW on alloc OOM"),
                    || panic!("must not flush on alloc OOM"),
                    || 0,
                    |_| panic!("must not free live page on alloc OOM"),
                    [(TARGET_GPA, VALID_STAGING_VA)],
                    PAGE_SIZE as u64,
                )
            });
            assert_unchanged();

            // 6. Invalid allocated HPA (0, unaligned, >= IDENTITY_MAP_LIMIT) frees private page.
            for bad_hpa in [0u64, 0x0000_0000_0000_0123, IDENTITY_MAP_LIMIT] {
                let freed_private = RefCell::new(Vec::new());
                assert!(!unsafe {
                    swap_pages_with(
                        &HOOKS,
                        || SH_CR3,
                        || Some((NonNull::dangling(), bad_hpa)),
                        |_, hpa| freed_private.borrow_mut().push(hpa),
                        |_, _| panic!("invalid allocated HPA must reject before copy"),
                        |_, _| panic!("invalid allocated HPA must not walk SHADOW"),
                        || panic!("invalid allocated HPA must not flush"),
                        || 0,
                        |_| panic!("invalid allocated HPA must not free live page"),
                        [(TARGET_GPA, VALID_STAGING_VA)],
                        PAGE_SIZE as u64,
                    )
                });
                assert_eq!(freed_private.borrow().as_slice(), &[bad_hpa]);
                assert_unchanged();
            }

            // 7. Staging copy failure (`copy_staging == false`) frees private page immediately.
            let freed_private = RefCell::new(Vec::new());
            assert!(!unsafe {
                swap_pages_with(
                    &HOOKS,
                    || SH_CR3,
                    || Some((NonNull::dangling(), VALID_NEW_HPA)),
                    |_, hpa| freed_private.borrow_mut().push(hpa),
                    |_, _| false,
                    |_, _| panic!("staging copy failure must not walk SHADOW"),
                    || panic!("staging copy failure must not flush"),
                    || 0,
                    |_| panic!("staging copy failure must not free live page"),
                    [(TARGET_GPA, VALID_STAGING_VA)],
                    PAGE_SIZE as u64,
                )
            });
            assert_eq!(freed_private.borrow().as_slice(), &[VALID_NEW_HPA]);
            assert_unchanged();

            // 8. Null `SHADOW` leaf pointer frees unpublished private page, leaves live untouched.
            freed_private.borrow_mut().clear();
            assert!(!unsafe {
                swap_pages_with(
                    &HOOKS,
                    || SH_CR3,
                    || Some((NonNull::dangling(), VALID_NEW_HPA)),
                    |_, hpa| freed_private.borrow_mut().push(hpa),
                    |_, _| true,
                    |_, _| ptr::null_mut(),
                    || panic!("must not flush on null SHADOW leaf"),
                    || 0,
                    |_| panic!("must not free live page on null SHADOW leaf"),
                    [(TARGET_GPA, VALID_STAGING_VA)],
                    PAGE_SIZE as u64,
                )
            });
            assert_eq!(freed_private.borrow().as_slice(), &[VALID_NEW_HPA]);
            assert_unchanged();

            // 9. Non-present `SHADOW` leaf PTE frees unpublished private page, leaves live untouched.
            freed_private.borrow_mut().clear();
            let non_present_pte = MockPte::new(0);
            assert!(!unsafe {
                swap_pages_with(
                    &HOOKS,
                    || SH_CR3,
                    || Some((NonNull::dangling(), VALID_NEW_HPA)),
                    |_, hpa| freed_private.borrow_mut().push(hpa),
                    |_, _| true,
                    |_, _| non_present_pte.as_ptr(),
                    || panic!("must not flush on non-present SHADOW leaf"),
                    || 0,
                    |_| panic!("must not free live page on non-present SHADOW leaf"),
                    [(TARGET_GPA, VALID_STAGING_VA)],
                    PAGE_SIZE as u64,
                )
            });
            assert_eq!(freed_private.borrow().as_slice(), &[VALID_NEW_HPA]);
            assert_eq!(non_present_pte.load_raw(), 0);
            assert_unchanged();
        };
        // SAFETY: Serialized single-threaded fixture; all state resets before teardown.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn swap_pair_updates_two_pages_atomically_retires_both_and_rejects_all_or_nothing() {
        let run = || {
            assert_hooks_clean();
            let _reset = HooksResetGuard;

            const HV_CR3: Cr3 = Cr3(0x0001_001E);
            const SH_CR3: Cr3 = Cr3(0x0002_001E);
            const GPA_0: PhysAddr = 0x0040_1000;
            const GPA_1: PhysAddr = 0x0040_2000;
            const ORIG_PFN_0: u64 = 0x0000_0001_1000;
            const ORIG_PFN_1: u64 = 0x0000_0001_2000;
            const OLD_SH_PFN_0: u64 = 0x0000_0002_1000;
            const OLD_SH_PFN_1: u64 = 0x0000_0002_2000;
            const NEW_SH_PFN_0: u64 = 0x0000_0003_1000;
            const NEW_SH_PFN_1: u64 = 0x0000_0003_2000;
            const STAGING_VA_0: u64 = 0x0000_7FF6_0080_1000;
            const STAGING_VA_1: u64 = 0x0000_7FF6_0080_2000;

            let hv0 = MockPte::new(make_pte_raw(ORIG_PFN_0, ORIG_DIRTY_ATTRS, RWX_PERM_BITS));
            let sh0 = MockPte::new(make_pte_raw(ORIG_PFN_0, SHADOW_DIRTY_ATTRS, RW_PERM_BITS));
            let hv1 = MockPte::new(make_pte_raw(ORIG_PFN_1, ORIG_DIRTY_ATTRS, RWX_PERM_BITS));
            let sh1 = MockPte::new(make_pte_raw(ORIG_PFN_1, SHADOW_DIRTY_ATTRS, RW_PERM_BITS));

            // Install both hooks.
            for (gpa, sh_pfn, hv, sh) in [
                (GPA_0, OLD_SH_PFN_0, &hv0, &sh0),
                (GPA_1, OLD_SH_PFN_1, &hv1, &sh1),
            ] {
                assert!(unsafe {
                    add_with(
                        &HOOKS,
                        || true,
                        || HV_CR3,
                        || SH_CR3,
                        |root, _| {
                            if root.raw() == HV_CR3.raw() {
                                hv.as_ptr()
                            } else {
                                sh.as_ptr()
                            }
                        },
                        || {},
                        gpa,
                        sh_pfn << PAGE_SHIFT,
                    )
                });
            }

            let hv0_init = hv0.load_raw();
            let sh0_init = sh0.load_raw();
            let hv1_init = hv1.load_raw();
            let sh1_init = sh1.load_raw();

            // 1. Duplicate target GPA in a pair is rejected upfront with zero alloc/mutation.
            assert!(!unsafe {
                swap_pages_with(
                    &HOOKS,
                    || SH_CR3,
                    || panic!("duplicate pair must reject before alloc"),
                    |_, _| panic!("duplicate pair must not free"),
                    |_, _| panic!("duplicate pair must not copy"),
                    |_, _| panic!("duplicate pair must reject before leaf lookup"),
                    || panic!("duplicate pair must not flush"),
                    || 0,
                    |_| panic!("duplicate pair must not free live page"),
                    [(GPA_0, STAGING_VA_0), (GPA_0 | 0x10, STAGING_VA_1)],
                    PAGE_SIZE as u64,
                )
            });
            assert_eq!(sh0.load_raw(), sh0_init);
            assert_eq!(sh1.load_raw(), sh1_init);

            // 2. All-or-nothing: valid page 0 paired with failing page 1 staging frees page 0's
            //    unpublished private page and leaves both live pages untouched!
            let alloc_idx = Cell::new(0usize);
            let freed_priv = RefCell::new(Vec::new());
            assert!(!unsafe {
                swap_pages_with(
                    &HOOKS,
                    || SH_CR3,
                    || {
                        let i = alloc_idx.get();
                        alloc_idx.set(i + 1);
                        let pfn = if i == 0 { NEW_SH_PFN_0 } else { NEW_SH_PFN_1 };
                        Some((NonNull::dangling(), pfn << PAGE_SHIFT))
                    },
                    |_, hpa| freed_priv.borrow_mut().push(hpa),
                    |va, _| va == STAGING_VA_0,
                    |_, _| panic!("second-page staging failure must abort before leaf lookup"),
                    || panic!("failed pair must not flush"),
                    || 0,
                    |_| panic!("failed pair must not free live pages"),
                    [(GPA_0, STAGING_VA_0), (GPA_1, STAGING_VA_1)],
                    PAGE_SIZE as u64,
                )
            });
            assert_eq!(
                freed_priv.borrow().as_slice(),
                &[NEW_SH_PFN_1 << PAGE_SHIFT, NEW_SH_PFN_0 << PAGE_SHIFT]
            );
            assert_eq!(hv0.load_raw(), hv0_init);
            assert_eq!(sh0.load_raw(), sh0_init);
            assert_eq!(hv1.load_raw(), hv1_init);
            assert_eq!(sh1.load_raw(), sh1_init);

            // 3. All-or-nothing: null leaf on page 1 frees BOTH unpublished private pages and
            //    leaves page 0 untouched!
            alloc_idx.set(0);
            freed_priv.borrow_mut().clear();
            assert!(!unsafe {
                swap_pages_with(
                    &HOOKS,
                    || SH_CR3,
                    || {
                        let i = alloc_idx.get();
                        alloc_idx.set(i + 1);
                        let pfn = if i == 0 { NEW_SH_PFN_0 } else { NEW_SH_PFN_1 };
                        Some((NonNull::dangling(), pfn << PAGE_SHIFT))
                    },
                    |_, hpa| freed_priv.borrow_mut().push(hpa),
                    |_, _| true,
                    |_, addr| {
                        if addr == GPA_0 {
                            sh0.as_ptr()
                        } else {
                            ptr::null_mut()
                        }
                    },
                    || panic!("null second leaf must not flush"),
                    || 0,
                    |_| panic!("null second leaf must not free live pages"),
                    [(GPA_0, STAGING_VA_0), (GPA_1, STAGING_VA_1)],
                    PAGE_SIZE as u64,
                )
            });
            assert_eq!(
                freed_priv.borrow().as_slice(),
                &[NEW_SH_PFN_0 << PAGE_SHIFT, NEW_SH_PFN_1 << PAGE_SHIFT]
            );
            assert_eq!(sh0.load_raw(), sh0_init);
            assert_eq!(sh1.load_raw(), sh1_init);

            // 4. Happy path: updates BOTH SHADOW leaf PFNs in one HOOKS.write() + ONE flush_all(),
            //    preserving both HYPERV PTEs and both original_hpa values, and retiring BOTH
            //    superseded Ring -1-owned shadow pages strictly after epoch ack.
            alloc_idx.set(0);
            let flush_count = Cell::new(0usize);
            let retired = RefCell::new(Vec::new());
            assert!(unsafe {
                swap_pages_with(
                    &HOOKS,
                    || SH_CR3,
                    || {
                        assert!(is_hooks_unlocked(&HOOKS));
                        let i = alloc_idx.get();
                        alloc_idx.set(i + 1);
                        let pfn = if i == 0 { NEW_SH_PFN_0 } else { NEW_SH_PFN_1 };
                        Some((NonNull::dangling(), pfn << PAGE_SHIFT))
                    },
                    |_, _| panic!("happy swap_pair must not free private pages"),
                    |va, _| {
                        assert!(is_hooks_unlocked(&HOOKS));
                        va == STAGING_VA_0 || va == STAGING_VA_1
                    },
                    |root, addr| {
                        assert!(is_hooks_write_locked(&HOOKS));
                        assert_eq!(root.raw(), SH_CR3.raw());
                        if addr == GPA_0 {
                            sh0.as_ptr()
                        } else {
                            assert_eq!(addr, GPA_1);
                            sh1.as_ptr()
                        }
                    },
                    || {
                        assert!(is_hooks_unlocked(&HOOKS));
                        // Both SHADOW PTEs must already be published before the single shootdown.
                        assert_eq!(
                            sh0.load_raw(),
                            make_pte_raw(NEW_SH_PFN_0, SHADOW_DIRTY_ATTRS, RWX_PERM_BITS)
                        );
                        assert_eq!(
                            sh1.load_raw(),
                            make_pte_raw(NEW_SH_PFN_1, SHADOW_DIRTY_ATTRS, RWX_PERM_BITS)
                        );
                        assert!(retired.borrow().is_empty());
                        flush_count.set(flush_count.get() + 1);
                        cache::QuiesceResult {
                            fully_acked: false,
                            target_epoch: 11,
                        }
                    },
                    || 10,
                    |phys| retired.borrow_mut().push(phys),
                    [(GPA_0, STAGING_VA_0), (GPA_1, STAGING_VA_1)],
                    PAGE_SIZE as u64,
                )
            });
            assert_eq!(flush_count.get(), 1);
            assert!(retired.borrow().is_empty());
            assert_eq!(HOOKS.retired_pt_count(), 2);
            assert_eq!(
                try_reclaim_retired_pts_with(&HOOKS, || 11, |p| retired.borrow_mut().push(p)),
                2
            );
            assert_eq!(
                retired.borrow().as_slice(),
                &[OLD_SH_PFN_0 << PAGE_SHIFT, OLD_SH_PFN_1 << PAGE_SHIFT]
            );
            assert_eq!(hv0.load_raw(), hv0_init);
            assert_eq!(hv1.load_raw(), hv1_init);
            assert_eq!(
                sh0.load_raw(),
                make_pte_raw(NEW_SH_PFN_0, SHADOW_DIRTY_ATTRS, RWX_PERM_BITS)
            );
            assert_eq!(
                sh1.load_raw(),
                make_pte_raw(NEW_SH_PFN_1, SHADOW_DIRTY_ATTRS, RWX_PERM_BITS)
            );

            let state = HOOKS.read();
            let mut entries: Vec<HookInfo> = state.list.iter().copied().collect();
            entries.sort_by_key(|e| e.gpa);
            assert_eq!(
                entries,
                [
                    HookInfo {
                        gpa: GPA_0,
                        original_hpa: ORIG_PFN_0 << PAGE_SHIFT,
                        shadow_hpa: NEW_SH_PFN_0 << PAGE_SHIFT,
                        hyperv_hpa: ORIG_PFN_0 << PAGE_SHIFT,
                        shadow_owned: true,
                        dual_mapped: false,
                        orig_hyperv_perm: PagePerm::RWX.0,
                    },
                    HookInfo {
                        gpa: GPA_1,
                        original_hpa: ORIG_PFN_1 << PAGE_SHIFT,
                        shadow_hpa: NEW_SH_PFN_1 << PAGE_SHIFT,
                        hyperv_hpa: ORIG_PFN_1 << PAGE_SHIFT,
                        shadow_owned: true,
                        dual_mapped: false,
                        orig_hyperv_perm: PagePerm::RWX.0,
                    },
                ]
            );
        };
        // SAFETY: Serialized single-threaded fixture; all state resets before teardown.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn ring1_owned_shadow_end_to_end_2d_staging_copy_swap_and_deferred_remove() {
        use crate::mem::guest::{PhysGuardRange, PhysMemGuard, copy_from_guest_va_guarded};
        use crate::mem::map::test_override;
        use crate::mem::map_phys;
        use crate::vcpu;

        #[cfg(feature = "intel")]
        const SLAT_NONLEAF: u64 = 0x0000_0000_0000_0407; // R|W|X|UME
        #[cfg(feature = "amd")]
        const SLAT_NONLEAF: u64 = 0x0000_0000_0000_0007; // P|W|U
        const GUEST_PTE_RW: u64 = 0x0000_0000_0000_0007; // P|W|U

        let make_slat_table = |frame: usize| ((frame as u64) << PAGE_SHIFT) | SLAT_NONLEAF;
        let make_guest_table = |frame: usize| ((frame as u64) << PAGE_SHIFT) | GUEST_PTE_RW;
        let read_word = |frame: usize, idx: usize| -> u64 {
            // SAFETY: In-bounds 8-byte-aligned word inside the active synthetic arena.
            unsafe { map_phys::<u64>(frame * PAGE_SIZE).add(idx).read_volatile() }
        };
        let write_word = |frame: usize, idx: usize, val: u64| {
            // SAFETY: In-bounds 8-byte-aligned word inside the active synthetic arena.
            unsafe {
                map_phys::<u64>(frame * PAGE_SIZE)
                    .add(idx)
                    .write_volatile(val);
            }
        };

        // Reserve enough free heap pages for `SHADOW_HEAP_RESERVE_PAGES` + staging + tables + vcpus.
        let usable_pages = SHADOW_HEAP_RESERVE_PAGES + 16;
        let reserved = HVA_HEAP_PAGE_COUNT - usable_pages;

        let run = || {
            assert_hooks_clean();
            let _reset = HooksResetGuard;

            let bi = BootInfo {
                curr_cpu_id_gs_off: 0x184,
                cpu_count: 3,
                ..BootInfo::default()
            };
            assert_eq!(vcpu::init(&bi), Ok(()));

            let probe = page::alloc(1).expect("probe allocation");
            let probe_idx = page::index_of(probe.as_ptr()).unwrap();
            // SAFETY: `probe` resides at frame `probe_idx` in the contiguous 32 MiB arena.
            let arena_base = unsafe { probe.as_ptr().sub(probe_idx * PAGE_SIZE) };
            // SAFETY: Exclusively owned probe page with no aliases.
            unsafe { page::free(probe.as_ptr(), 1) };

            // SAFETY: `arena_base` spans 32 MiB for closure; serialized single-threaded test.
            unsafe {
                test_override::with_identity_map(arena_base, || {
                    // Low reserved arena frames hold synthetic SLAT tables, guest CR3 tables, and
                    // guest staging backing pages (disjoint from allocatable hidden-heap frames at
                    // `reserved..HVA_HEAP_PAGE_COUNT`).
                    let hv_pml4 = 1usize;
                    let hv_pdpt = 2usize;
                    let hv_pd = 3usize;
                    let hv_pt = 4usize;
                    let sh_pml4 = 5usize;
                    let sh_pdpt = 6usize;
                    let sh_pd = 7usize;
                    let sh_pt = 8usize;
                    let g_pml4 = 9usize;
                    let g_pdpt = 10usize;
                    let g_pd = 11usize;
                    let g_pt = 12usize;
                    let staging_frame_a = 13usize;
                    let staging_frame_b = 14usize;
                    let forbidden_heap_frame = 15usize;
                    let forbidden_boot_frame = 16usize;

                    for f in 1..=16 {
                        map_phys::<u8>(f * PAGE_SIZE).write_bytes(0, PAGE_SIZE);
                    }

                    // Populate SLAT trees (`HYPERV` + `SHADOW`).
                    write_word(hv_pml4, 0, make_slat_table(hv_pdpt));
                    write_word(hv_pdpt, 0, make_slat_table(hv_pd));
                    write_word(hv_pd, 0, make_slat_table(hv_pt));

                    write_word(sh_pml4, 0, make_slat_table(sh_pdpt));
                    write_word(sh_pdpt, 0, make_slat_table(sh_pd));
                    write_word(sh_pd, 0, make_slat_table(sh_pt));

                    // Identity-map guest paging tables (`g_pml4..=g_pt`) and staging GPAs in HYPERV.
                    for f in [
                        g_pml4,
                        g_pdpt,
                        g_pd,
                        g_pt,
                        staging_frame_a,
                        staging_frame_b,
                        forbidden_heap_frame,
                        forbidden_boot_frame,
                    ] {
                        let hpa = (f as u64) << PAGE_SHIFT;
                        write_word(hv_pt, f, make_pte_raw(hpa >> PAGE_SHIFT, 0, RWX_PERM_BITS));
                    }

                    // Guest CR3 maps:
                    // - VA 0x1000 -> staging_frame_a (allowed RAM)
                    // - VA 0x2000 -> staging_frame_b (allowed RAM)
                    // - VA 0x3000 -> forbidden_heap_frame (inside guard.heap_range)
                    // - VA 0x4000 -> forbidden_boot_frame (inside guard.boot_img)
                    // - VA 0x5000 -> MMIO GPA (outside guard.ram_ranges)
                    // - VA 0x6000 -> unmapped in guest PT
                    write_word(g_pml4, 0, make_guest_table(g_pdpt));
                    write_word(g_pdpt, 0, make_guest_table(g_pd));
                    write_word(g_pd, 0, make_guest_table(g_pt));
                    write_word(g_pt, 1, ((staging_frame_a as u64) << PAGE_SHIFT) | GUEST_PTE_RW);
                    write_word(g_pt, 2, ((staging_frame_b as u64) << PAGE_SHIFT) | GUEST_PTE_RW);
                    write_word(
                        g_pt,
                        3,
                        ((forbidden_heap_frame as u64) << PAGE_SHIFT) | GUEST_PTE_RW,
                    );
                    write_word(
                        g_pt,
                        4,
                        ((forbidden_boot_frame as u64) << PAGE_SHIFT) | GUEST_PTE_RW,
                    );
                    write_word(g_pt, 5, (20u64 << PAGE_SHIFT) | GUEST_PTE_RW);
                    write_word(hv_pt, 20, make_pte_raw(0x000F_EE00, 0, RWX_PERM_BITS));

                    const TARGET_IDX: usize = 3;
                    const TARGET_GPA: PhysAddr = (TARGET_IDX * PAGE_SIZE) as u64;
                    const ORIG_HPA: PhysAddr = 0x0011_0000;
                    write_word(
                        hv_pt,
                        TARGET_IDX,
                        make_pte_raw(ORIG_HPA >> PAGE_SHIFT, ORIG_DIRTY_ATTRS, RWX_PERM_BITS),
                    );
                    write_word(
                        sh_pt,
                        TARGET_IDX,
                        make_pte_raw(ORIG_HPA >> PAGE_SHIFT, SHADOW_DIRTY_ATTRS, RW_PERM_BITS),
                    );

                    // Fill guest staging page A with pattern 1 and staging page B with pattern 2.
                    let staging_a_ptr = map_phys::<u8>(staging_frame_a * PAGE_SIZE);
                    let staging_b_ptr = map_phys::<u8>(staging_frame_b * PAGE_SIZE);
                    for off in 0..PAGE_SIZE {
                        staging_a_ptr
                            .add(off)
                            .write_volatile(((off * 7 + 0x11) & 0xFF) as u8);
                        staging_b_ptr
                            .add(off)
                            .write_volatile(((off * 13 + 0x5A) & 0xFF) as u8);
                    }

                    let hv_cr3 = Cr3((hv_pml4 as u64) << PAGE_SHIFT);
                    let sh_cr3 = Cr3((sh_pml4 as u64) << PAGE_SHIFT);
                    let guest_cr3 = Cr3((g_pml4 as u64) << PAGE_SHIFT);

                    let ram = [PhysGuardRange::from_start_end(
                        (g_pml4 * PAGE_SIZE) as u64,
                        ((forbidden_boot_frame + 1) * PAGE_SIZE) as u64,
                    )];
                    let guard = PhysMemGuard {
                        heap_range: PhysGuardRange::from_start_end(
                            (forbidden_heap_frame * PAGE_SIZE) as u64,
                            ((forbidden_heap_frame + 1) * PAGE_SIZE) as u64,
                        ),
                        boot_img: PhysGuardRange::from_start_end(
                            (forbidden_boot_frame * PAGE_SIZE) as u64,
                            ((forbidden_boot_frame + 1) * PAGE_SIZE) as u64,
                        ),
                        ram_ranges: Some(&ram),
                    };

                    let hv_init = read_word(hv_pt, TARGET_IDX);
                    let sh_init = read_word(sh_pt, TARGET_IDX);
                    let free_before_bad = page::free_count();

                    // 1. Invalid staging VAs on `add_with_reclaim` (heap, boot_img, MMIO, unmapped)
                    //    must fail with zero PTE mutation, zero heap leak, and zero flush.
                    for bad_va in [0x3000u64, 0x4000, 0x5000, 0x6000] {
                        assert!(
                            !add_with_reclaim(
                                &HOOKS,
                                || panic!("invalid staging must reject before ensure_shadow"),
                                || hv_cr3,
                                || sh_cr3,
                                || alloc_owned_shadow_page(SHADOW_HEAP_RESERVE_PAGES),
                                |ptr, _| free_private_shadow_page(ptr),
                                |va, dst| copy_from_guest_va_guarded(
                                    guest_cr3, hv_cr3, va, dst, PAGE_SIZE, guard
                                ),
                                |root, addr| cr3::find_split_leaf(root, addr),
                                || panic!("invalid staging must not flush"),
                                cache::min_acked_epoch,
                                |pt| free_retired_pt_page(pt),
                                TARGET_GPA,
                                bad_va,
                                PAGE_SIZE as u64,
                            ),
                            "bad staging VA {bad_va:#x} must fail closed"
                        );
                        assert_eq!(page::free_count(), free_before_bad);
                        assert_eq!(read_word(hv_pt, TARGET_IDX), hv_init);
                        assert_eq!(read_word(sh_pt, TARGET_IDX), sh_init);
                    }

                    // 2. Valid `add_with_reclaim` allocates a Ring -1 hidden-heap shadow page,
                    //    copies all 4096 bytes from guest staging VA `0x1000`, and publishes the
                    //    hidden-heap HPA (distinct from guest staging frame A!).
                    assert!(add_with_reclaim(
                        &HOOKS,
                        || EnsureShadowOutcome {
                            ok: true,
                            needs_flush: false,
                        },
                        || hv_cr3,
                        || sh_cr3,
                        || alloc_owned_shadow_page(SHADOW_HEAP_RESERVE_PAGES),
                        |ptr, _| free_private_shadow_page(ptr),
                        |va, dst| copy_from_guest_va_guarded(
                            guest_cr3, hv_cr3, va, dst, PAGE_SIZE, guard
                        ),
                        |root, addr| cr3::find_split_leaf(root, addr),
                        || {
                            let res = cache::flush_all_with(|| {}, || 0, || {
                                assert!(cache::handle_vcpu_with(vcpu::get(1), || {}));
                                assert!(cache::handle_vcpu_with(vcpu::get(2), || {}));
                            });
                            assert!(res.fully_acked);
                        },
                        cache::min_acked_epoch,
                        |pt| free_retired_pt_page(pt),
                        TARGET_GPA,
                        0x1000,
                        PAGE_SIZE as u64,
                    ));

                    let owned_hpa_1 = HOOKS.read().list.iter().next().unwrap().shadow_hpa;
                    assert!(HOOKS.read().list.iter().next().unwrap().shadow_owned);
                    assert_ne!(owned_hpa_1, (staging_frame_a * PAGE_SIZE) as u64);
                    assert!(page::is_freeable_page(
                        map_phys::<u8>(owned_hpa_1 as usize).cast_const()
                    ));
                    assert_eq!(
                        read_word(sh_pt, TARGET_IDX),
                        make_pte_raw(
                            owned_hpa_1 >> PAGE_SHIFT,
                            SHADOW_DIRTY_ATTRS,
                            RWX_PERM_BITS
                        )
                    );

                    // Overwriting/freeing the guest staging page AFTER `add` must NOT change the
                    // live Ring -1 hidden-heap shadow page bytes!
                    staging_a_ptr.write_bytes(0x00, PAGE_SIZE);
                    let owned_1_ptr = map_phys::<u8>(owned_hpa_1 as usize);
                    for off in 0..PAGE_SIZE {
                        assert_eq!(
                            owned_1_ptr.add(off).read_volatile(),
                            ((off * 7 + 0x11) & 0xFF) as u8
                        );
                    }

                    let hv_hooked = read_word(hv_pt, TARGET_IDX);
                    let sh_hooked_1 = read_word(sh_pt, TARGET_IDX);
                    let free_after_add = page::free_count();

                    // 3. Invalid staging VA on `swap_pages_with` leaves owned_hpa_1 live,
                    //    unfreed, and leaks zero pages.
                    for bad_va in [0x3000u64, 0x4000, 0x5000, 0x6000] {
                        assert!(!swap_pages_with(
                            &HOOKS,
                            || sh_cr3,
                            || alloc_owned_shadow_page(SHADOW_HEAP_RESERVE_PAGES),
                            |ptr, _| free_private_shadow_page(ptr),
                            |va, dst| copy_from_guest_va_guarded(
                                guest_cr3, hv_cr3, va, dst, PAGE_SIZE, guard
                            ),
                            |root, addr| cr3::find_split_leaf(root, addr),
                            || panic!("invalid swap staging must not flush"),
                            cache::min_acked_epoch,
                            |pt| free_retired_pt_page(pt),
                            [(TARGET_GPA, bad_va)],
                            PAGE_SIZE as u64,
                        ));
                        assert_eq!(page::free_count(), free_after_add);
                        assert_eq!(read_word(hv_pt, TARGET_IDX), hv_hooked);
                        assert_eq!(read_word(sh_pt, TARGET_IDX), sh_hooked_1);
                        assert_eq!(HOOKS.retired_pt_count(), 0);
                    }

                    // 4. Valid `swap_pages_with` from guest staging VA `0x2000` with lagging vCPU 2
                    //    publishes a second Ring -1 hidden-heap page (`owned_hpa_2`), leaves HYPERV
                    //    untouched, and holds `owned_hpa_1` in `retired_pts` until vCPU 2 acks!
                    assert!(swap_pages_with(
                        &HOOKS,
                        || sh_cr3,
                        || alloc_owned_shadow_page(SHADOW_HEAP_RESERVE_PAGES),
                        |ptr, _| free_private_shadow_page(ptr),
                        |va, dst| copy_from_guest_va_guarded(
                            guest_cr3, hv_cr3, va, dst, PAGE_SIZE, guard
                        ),
                        |root, addr| cr3::find_split_leaf(root, addr),
                        || {
                            let res = cache::flush_all_with(|| {}, || 0, || {
                                assert!(cache::handle_vcpu_with(vcpu::get(1), || {}));
                            });
                            assert!(!res.fully_acked);
                            assert_eq!(res.target_epoch, 2);
                            res
                        },
                        cache::min_acked_epoch,
                        |pt| free_retired_pt_page(pt),
                        [(TARGET_GPA, 0x2000)],
                        PAGE_SIZE as u64,
                    ));

                    let owned_hpa_2 = HOOKS.read().list.iter().next().unwrap().shadow_hpa;
                    assert_ne!(owned_hpa_2, owned_hpa_1);
                    assert_eq!(read_word(hv_pt, TARGET_IDX), hv_hooked);
                    assert_eq!(
                        read_word(sh_pt, TARGET_IDX),
                        make_pte_raw(
                            owned_hpa_2 >> PAGE_SHIFT,
                            SHADOW_DIRTY_ATTRS,
                            RWX_PERM_BITS
                        )
                    );
                    let owned_2_ptr = map_phys::<u8>(owned_hpa_2 as usize);
                    for off in 0..PAGE_SIZE {
                        assert_eq!(
                            owned_2_ptr.add(off).read_volatile(),
                            ((off * 13 + 0x5A) & 0xFF) as u8
                        );
                    }
                    // `owned_hpa_1` is still held until vCPU 2 acks epoch 2.
                    assert_eq!(HOOKS.retired_pt_count(), 1);
                    assert_eq!(page::free_count(), free_after_add - 1);

                    // Once vCPU 2 acks, `owned_hpa_1` is reclaimed back to `page::free_count()`.
                    assert!(cache::handle_vcpu_with(vcpu::get(2), || {}));
                    assert_eq!(try_reclaim_retired_pts(), 1);
                    assert_eq!(HOOKS.retired_pt_count(), 0);
                    assert_eq!(page::free_count(), free_after_add);

                    // 5. `remove_with_reclaim` with lagging vCPU 2 restores HYPERV/SHADOW and
                    //    defers freeing `owned_hpa_2` until vCPU 2 acks epoch 3!
                    assert!(remove_with_reclaim(
                        &HOOKS,
                        || hv_cr3,
                        || sh_cr3,
                        |root, addr| cr3::find_split_leaf(root, addr),
                        |_, _, _| cr3::MergeOutcome {
                            ok: false,
                            replaced_pt_phys: None,
                            owned_by_heap: false,
                        },
                        || {
                            let res = cache::flush_all_with(|| {}, || 0, || {
                                assert!(cache::handle_vcpu_with(vcpu::get(1), || {}));
                            });
                            assert!(!res.fully_acked);
                            assert_eq!(res.target_epoch, 3);
                            res
                        },
                        cache::min_acked_epoch,
                        |pt| free_retired_pt_page(pt),
                        TARGET_GPA,
                    ));
                    assert_eq!(read_word(hv_pt, TARGET_IDX), hv_init);
                    assert_eq!(read_word(sh_pt, TARGET_IDX), sh_init);
                    assert_eq!(HOOKS.retired_pt_count(), 1);
                    assert_eq!(page::free_count(), free_after_add);

                    assert!(cache::handle_vcpu_with(vcpu::get(2), || {}));
                    assert_eq!(try_reclaim_retired_pts(), 1);
                    assert_eq!(HOOKS.retired_pt_count(), 0);
                    assert_eq!(page::free_count(), free_after_add + 1);
                });
            }
        };
        // SAFETY: Serialized fixture; `with_vcpu_heap_reserved` cleans up `vcpu` and `FLUSH_EPOCH`.
        unsafe {
            vcpu::test_support::with_vcpu_heap_reserved(reserved, run);
        }
    }

    #[test]
    fn ring1_shadow_heap_watermark_preserves_reserve_for_pt_splits_and_recovers_after_reclaim() {
        use crate::mem::map::test_override;
        use crate::vcpu;

        // Allocate `SHADOW_HEAP_RESERVE_PAGES + 4` usable pages (1 for vcpu array, 1 for HookList
        // slab warmup, leaving exactly `SHADOW_HEAP_RESERVE_PAGES + 2` free pages for shadow
        // allocations).
        let usable_pages = SHADOW_HEAP_RESERVE_PAGES + 4;
        let reserved = HVA_HEAP_PAGE_COUNT - usable_pages;

        let run = || {
            assert_hooks_clean();
            let _reset = HooksResetGuard;

            const HV_CR3: Cr3 = Cr3(0x0001_001E);
            const SH_CR3: Cr3 = Cr3(0x0002_001E);
            const GPA_1: PhysAddr = 0x0040_1000;
            const GPA_2: PhysAddr = 0x0040_2000;
            const ORIG_PFN_1: u64 = 0x1001;
            const ORIG_PFN_2: u64 = 0x1002;
            const STAGING_VA: u64 = 0x0000_7FF6_0010_0000;

            let bi = BootInfo {
                curr_cpu_id_gs_off: 0x184,
                cpu_count: 2,
                ..BootInfo::default()
            };
            assert_eq!(vcpu::init(&bi), Ok(()));

            let probe = page::alloc(1).expect("probe allocation");
            let probe_idx = page::index_of(probe.as_ptr()).unwrap();
            // SAFETY: `probe` resides at frame `probe_idx` in the contiguous 32 MiB arena.
            let arena_base = unsafe { probe.as_ptr().sub(probe_idx * PAGE_SIZE) };
            // SAFETY: Exclusively owned probe page with no aliases.
            unsafe { page::free(probe.as_ptr(), 1) };

            // Warm the 64-byte HookList slab bucket so subsequent `add` uses 0 extra slab pages.
            {
                let mut state = HOOKS.write();
                assert_eq!(
                    state.list.push_front(HookInfo {
                        gpa: 0x0099_0000,
                        original_hpa: 0x0099_0000,
                        shadow_hpa: 0x0099_1000,
                        shadow_owned: false,
                        ..HookInfo::default()
                    }),
                    Ok(())
                );
                state.list.clear();
            }
            assert_eq!(page::free_count(), SHADOW_HEAP_RESERVE_PAGES + 2);

            let hv1 = MockPte::new(make_pte_raw(ORIG_PFN_1, ORIG_DIRTY_ATTRS, RWX_PERM_BITS));
            let sh1 = MockPte::new(make_pte_raw(ORIG_PFN_1, SHADOW_DIRTY_ATTRS, RW_PERM_BITS));
            let hv2 = MockPte::new(make_pte_raw(ORIG_PFN_2, ORIG_DIRTY_ATTRS, RWX_PERM_BITS));
            let sh2 = MockPte::new(make_pte_raw(ORIG_PFN_2, SHADOW_DIRTY_ATTRS, RW_PERM_BITS));

            // SAFETY: `arena_base` covers 32 MiB for closure; serialized single-threaded test.
            unsafe {
                test_override::with_identity_map(arena_base, || {
                    // 1. First `add` succeeds: free_count 258 -> 257.
                    assert!(add_with_reclaim(
                        &HOOKS,
                        || EnsureShadowOutcome {
                            ok: true,
                            needs_flush: false,
                        },
                        || HV_CR3,
                        || SH_CR3,
                        || alloc_owned_shadow_page(SHADOW_HEAP_RESERVE_PAGES),
                        |ptr, _| free_private_shadow_page(ptr),
                        |_, dst| {
                            dst.write_bytes(0x11, PAGE_SIZE);
                            true
                        },
                        |root, _| {
                            if root.raw() == HV_CR3.raw() {
                                hv1.as_ptr()
                            } else {
                                sh1.as_ptr()
                            }
                        },
                        || {
                            let res = cache::flush_all_with(|| {}, || 0, || {
                                assert!(cache::handle_vcpu_with(vcpu::get(1), || {}));
                            });
                            assert!(res.fully_acked);
                        },
                        cache::min_acked_epoch,
                        |pt| free_retired_pt_page(pt),
                        GPA_1,
                        STAGING_VA,
                        PAGE_SIZE as u64,
                    ));
                    assert_eq!(page::free_count(), SHADOW_HEAP_RESERVE_PAGES + 1);

                    // 2. `swap` with lagging vCPU 1 succeeds: free_count 257 -> 256 (exact watermark),
                    //    holding the superseded owned page in `retired_pts` at epoch 2.
                    assert!(swap_pages_with(
                        &HOOKS,
                        || SH_CR3,
                        || alloc_owned_shadow_page(SHADOW_HEAP_RESERVE_PAGES),
                        |ptr, _| free_private_shadow_page(ptr),
                        |_, dst| {
                            dst.write_bytes(0x22, PAGE_SIZE);
                            true
                        },
                        |_, _| sh1.as_ptr(),
                        || {
                            let res = cache::flush_all_with(|| {}, || 0, || {});
                            assert!(!res.fully_acked);
                            assert_eq!(res.target_epoch, 2);
                            res
                        },
                        cache::min_acked_epoch,
                        |pt| free_retired_pt_page(pt),
                        [(GPA_1, STAGING_VA)],
                        PAGE_SIZE as u64,
                    ));
                    assert_eq!(page::free_count(), SHADOW_HEAP_RESERVE_PAGES);
                    assert_eq!(HOOKS.retired_pt_count(), 1);
                    let sh1_live_at_watermark = sh1.load_raw();

                    // 3. At the exact 256-page watermark, BOTH `add` (GPA_2) and `swap` (GPA_1)
                    //    MUST fail closed without mutating PTEs or freeing the live page!
                    assert!(!add_with_reclaim(
                        &HOOKS,
                        || panic!("watermark failure must occur before ensure_shadow"),
                        || HV_CR3,
                        || SH_CR3,
                        || alloc_owned_shadow_page(SHADOW_HEAP_RESERVE_PAGES),
                        |ptr, _| free_private_shadow_page(ptr),
                        |_, _| panic!("watermark failure must occur before staging copy"),
                        |root, _| {
                            if root.raw() == HV_CR3.raw() {
                                hv2.as_ptr()
                            } else {
                                sh2.as_ptr()
                            }
                        },
                        || panic!("watermark failure must not flush"),
                        cache::min_acked_epoch,
                        |pt| free_retired_pt_page(pt),
                        GPA_2,
                        STAGING_VA,
                        PAGE_SIZE as u64,
                    ));
                    assert!(!swap_pages_with(
                        &HOOKS,
                        || SH_CR3,
                        || alloc_owned_shadow_page(SHADOW_HEAP_RESERVE_PAGES),
                        |ptr, _| free_private_shadow_page(ptr),
                        |_, _| panic!("watermark failure must occur before staging copy"),
                        |_, _| sh1.as_ptr(),
                        || panic!("watermark failure must not flush"),
                        cache::min_acked_epoch,
                        |pt| free_retired_pt_page(pt),
                        [(GPA_1, STAGING_VA)],
                        PAGE_SIZE as u64,
                    ));
                    assert_eq!(sh1.load_raw(), sh1_live_at_watermark);
                    assert_eq!(page::free_count(), SHADOW_HEAP_RESERVE_PAGES);

                    // 4. Regular `page::alloc(1)` for SLAT 2 MiB -> 4 KiB PT splits MUST STILL
                    //    SUCCEED from the 256-page reserved headroom!
                    let pt_page = page::alloc(1)
                        .expect("reserved watermark pages must remain available for PT splits");
                    assert_eq!(page::free_count(), SHADOW_HEAP_RESERVE_PAGES - 1);
                    page::free(pt_page.as_ptr(), 1);
                    assert_eq!(page::free_count(), SHADOW_HEAP_RESERVE_PAGES);

                    // 5. Once vCPU 1 acks epoch 2, the next `swap` automatically reclaims the
                    //    retired page (256 -> 257) BEFORE checking the watermark, and succeeds!
                    assert!(cache::handle_vcpu_with(vcpu::get(1), || {}));
                    assert!(swap_pages_with(
                        &HOOKS,
                        || SH_CR3,
                        || alloc_owned_shadow_page(SHADOW_HEAP_RESERVE_PAGES),
                        |ptr, _| free_private_shadow_page(ptr),
                        |_, dst| {
                            dst.write_bytes(0x33, PAGE_SIZE);
                            true
                        },
                        |_, _| sh1.as_ptr(),
                        || {
                            let res = cache::flush_all_with(|| {}, || 0, || {
                                assert!(cache::handle_vcpu_with(vcpu::get(1), || {}));
                            });
                            assert!(res.fully_acked);
                            res
                        },
                        cache::min_acked_epoch,
                        |pt| free_retired_pt_page(pt),
                        [(GPA_1, STAGING_VA)],
                        PAGE_SIZE as u64,
                    ));
                    assert_eq!(HOOKS.retired_pt_count(), 0);
                    assert_eq!(page::free_count(), SHADOW_HEAP_RESERVE_PAGES + 1);

                    // 6. Null `shadow_pte` during `remove_with_reclaim` conservatively retains the
                    //    Ring -1-owned shadow page (never frees a page whose SHADOW PTE might still
                    //    reference it!).
                    let freed_on_null_shadow = Cell::new(0usize);
                    assert!(remove_with_reclaim(
                        &HOOKS,
                        || HV_CR3,
                        || SH_CR3,
                        |root, _| {
                            if root.raw() == HV_CR3.raw() {
                                hv1.as_ptr()
                            } else {
                                ptr::null_mut()
                            }
                        },
                        |_, _, _| cr3::MergeOutcome {
                            ok: false,
                            replaced_pt_phys: None,
                            owned_by_heap: false,
                        },
                        || cache::QuiesceResult {
                            fully_acked: true,
                            target_epoch: 10,
                        },
                        || 10,
                        |_| freed_on_null_shadow.set(freed_on_null_shadow.get() + 1),
                        GPA_1,
                    ));
                    assert_eq!(
                        freed_on_null_shadow.get(),
                        0,
                        "null shadow_pte must conservatively NOT free owned shadow page"
                    );
                    assert_eq!(HOOKS.retired_pt_count(), 0);
                });
            }
        };
        // SAFETY: Serialized fixture; `with_vcpu_heap_reserved` cleans up `vcpu` and `FLUSH_EPOCH`.
        unsafe {
            vcpu::test_support::with_vcpu_heap_reserved(reserved, run);
        }
    }

    #[test]
    fn first_add_failure_after_ensure_shadow_still_flushes_after_unlock() {
        const HV_CR3: Cr3 = Cr3(0x0001_001E);
        const SH_CR3: Cr3 = Cr3(0x0002_001E);
        const GPA: PhysAddr = 0x0050_0000;
        const ORIG_PFN: u64 = 0x0000_0012_3000;
        const SHADOW_HPA: PhysAddr = 0x0000_0008_0000_0000;
        const STAGING_VA: u64 = 0x0000_7FF6_0010_0000;

        let run = || {
            assert_hooks_clean();
            let _reset = HooksResetGuard;

            let orig_initial = make_pte_raw(ORIG_PFN, ORIG_DIRTY_ATTRS, RWX_PERM_BITS);
            let orig_pte = MockPte::new(orig_initial);

            // 1. First HookAdd: `ensure_shadow_with` newly initializes SHADOW and runs `hide_heap`,
            //    returning `{ ok: true, needs_flush: true }`. Then `add_with_reclaim` fails under
            //    `HOOKS.write()` on null `shadow_pte` (and separately null `orig_pte`).
            //    MUST free the private shadow page, drop all locks, AND invoke `flush_all()`.
            for fail_orig in [true, false] {
                let shadow_mtx = SpinLock::new(());
                let shadow_published = Cell::new(false);
                let events = RefCell::new(Vec::new());

                // SAFETY: `orig_pte` is a live aligned `MockPte`; `NonNull::dangling()` is never
                // dereferenced because `copy_staging` and `free_private` are mocks.
                let ok = unsafe {
                    add_with_reclaim(
                        &HOOKS,
                        || {
                            let out = ensure_shadow_with(
                                &shadow_mtx,
                                || {
                                    if shadow_published.get() {
                                        SH_CR3
                                    } else {
                                        Cr3::from_raw(0)
                                    }
                                },
                                || {
                                    shadow_published.set(true);
                                    true
                                },
                                || {
                                    let _g = HOOKS.write();
                                    HideOutcome {
                                        ok: true,
                                        mutated: true,
                                    }
                                },
                            );
                            assert_eq!(
                                out,
                                EnsureShadowOutcome {
                                    ok: true,
                                    needs_flush: true,
                                }
                            );
                            events.borrow_mut().push("ensure_shadow");
                            out
                        },
                        || HV_CR3,
                        || SH_CR3,
                        || Some((NonNull::dangling(), SHADOW_HPA)),
                        |_, hpa| {
                            assert_eq!(hpa, SHADOW_HPA);
                            assert!(is_hooks_unlocked(&HOOKS));
                            assert!(shadow_mtx.try_lock().is_some());
                            events.borrow_mut().push("free_private");
                        },
                        |_, _| true,
                        |root, _| {
                            if !fail_orig && root.raw() == HV_CR3.raw() {
                                orig_pte.as_ptr()
                            } else {
                                ptr::null_mut()
                            }
                        },
                        || {
                            assert!(
                                is_hooks_unlocked(&HOOKS),
                                "HOOKS must be unlocked before flush_all on first-add failure"
                            );
                            assert!(
                                shadow_mtx.try_lock().is_some(),
                                "SHADOW_MTX must be unlocked before flush_all on first-add failure"
                            );
                            events.borrow_mut().push("flush_all");
                        },
                        || 0,
                        |_| {},
                        GPA,
                        STAGING_VA,
                        PAGE_SIZE as u64,
                    )
                };

                assert!(!ok);
                assert_eq!(
                    events.borrow().as_slice(),
                    &["ensure_shadow", "free_private", "flush_all"]
                );
                assert_eq!(orig_pte.load_raw(), orig_initial);
                assert!(HOOKS.read().list.is_empty());
                assert!(is_hooks_unlocked(&HOOKS));
            }

            // 2. First HookAdd where `ensure_shadow_with` initializes SHADOW and `hide_heap`
            //    partially mutates PTEs then returns `{ ok: false, mutated: true }`:
            //    `add_with_reclaim` must free the private shadow page, drop all locks, call
            //    `flush_all()`, and return `false`.
            {
                let shadow_mtx = SpinLock::new(());
                let shadow_published = Cell::new(false);
                let events = RefCell::new(Vec::new());

                // SAFETY: Fails after `ensure_shadow_fn` before touching any SLAT leaf pointer.
                let ok = unsafe {
                    add_with_reclaim(
                        &HOOKS,
                        || {
                            let out = ensure_shadow_with(
                                &shadow_mtx,
                                || {
                                    if shadow_published.get() {
                                        SH_CR3
                                    } else {
                                        Cr3::from_raw(0)
                                    }
                                },
                                || {
                                    shadow_published.set(true);
                                    true
                                },
                                || HideOutcome {
                                    ok: false,
                                    mutated: true,
                                },
                            );
                            assert_eq!(
                                out,
                                EnsureShadowOutcome {
                                    ok: false,
                                    needs_flush: true,
                                }
                            );
                            events.borrow_mut().push("ensure_shadow_partial_fail");
                            out
                        },
                        || panic!("must not read hyperv after ensure_shadow failure"),
                        || panic!("must not read shadow after ensure_shadow failure"),
                        || Some((NonNull::dangling(), SHADOW_HPA)),
                        |_, _| events.borrow_mut().push("free_private"),
                        |_, _| true,
                        |_, _| panic!("must not walk tables after ensure_shadow failure"),
                        || {
                            assert!(is_hooks_unlocked(&HOOKS));
                            assert!(shadow_mtx.try_lock().is_some());
                            events.borrow_mut().push("flush_all");
                        },
                        || 0,
                        |_| {},
                        GPA,
                        STAGING_VA,
                        PAGE_SIZE as u64,
                    )
                };

                assert!(!ok);
                assert_eq!(
                    events.borrow().as_slice(),
                    &["ensure_shadow_partial_fail", "free_private", "flush_all"]
                );
                assert!(is_hooks_unlocked(&HOOKS));
            }

            // 3. Subsequent HookAdd (`SHADOW` already published -> fast path `{ ok: true,
            //    needs_flush: false }`) failing under `HOOKS.write()` MUST NOT call `flush_all()`.
            {
                let shadow_mtx = SpinLock::new(());
                let events = RefCell::new(Vec::new());

                // SAFETY: Returns null leaf before dereferencing any PTE.
                let ok = unsafe {
                    add_with_reclaim(
                        &HOOKS,
                        || {
                            let out = ensure_shadow_with(
                                &shadow_mtx,
                                || SH_CR3,
                                || panic!("fast path must not call init_shadow"),
                                || panic!("fast path must not call hide_heap"),
                            );
                            assert_eq!(
                                out,
                                EnsureShadowOutcome {
                                    ok: true,
                                    needs_flush: false,
                                }
                            );
                            events.borrow_mut().push("ensure_shadow_fast");
                            out
                        },
                        || HV_CR3,
                        || SH_CR3,
                        || Some((NonNull::dangling(), SHADOW_HPA)),
                        |_, _| events.borrow_mut().push("free_private"),
                        |_, _| true,
                        |_, _| ptr::null_mut(),
                        || events.borrow_mut().push("flush_all"),
                        || 0,
                        |_| {},
                        GPA,
                        STAGING_VA,
                        PAGE_SIZE as u64,
                    )
                };

                assert!(!ok);
                assert_eq!(
                    events.borrow().as_slice(),
                    &["ensure_shadow_fast", "free_private"]
                );
            }
        };

        // SAFETY: Serialized single-threaded fixture; all state resets cleanly before teardown.
        unsafe {
            with_heap(run);
        }

        // 4. First HookAdd hitting slab OOM under `HOOKS.write()` after `ensure_shadow` newly
        //    initialized SHADOW / hid heap: MUST still free private shadow page, drop locks, and
        //    call `flush_all()`.
        let run_oom = || {
            assert_hooks_clean();
            assert_eq!(page::free_count(), 0);
            let _reset = HooksResetGuard;

            let orig_initial = make_pte_raw(ORIG_PFN, ORIG_DIRTY_ATTRS, RWX_PERM_BITS);
            let shadow_initial = make_pte_raw(ORIG_PFN, SHADOW_DIRTY_ATTRS, RW_PERM_BITS);
            let orig_pte = MockPte::new(orig_initial);
            let shadow_pte = MockPte::new(shadow_initial);
            let events = RefCell::new(Vec::new());

            // SAFETY: Both `MockPte` cells are live, aligned, initialized, and exclusively owned.
            let ok = unsafe {
                add_with_reclaim(
                    &HOOKS,
                    || {
                        events.borrow_mut().push("ensure_shadow");
                        EnsureShadowOutcome {
                            ok: true,
                            needs_flush: true,
                        }
                    },
                    || HV_CR3,
                    || SH_CR3,
                    || Some((NonNull::dangling(), SHADOW_HPA)),
                    |_, _| {
                        assert!(is_hooks_unlocked(&HOOKS));
                        events.borrow_mut().push("free_private");
                    },
                    |_, _| true,
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            orig_pte.as_ptr()
                        } else {
                            shadow_pte.as_ptr()
                        }
                    },
                    || {
                        assert!(is_hooks_unlocked(&HOOKS));
                        events.borrow_mut().push("flush_all");
                    },
                    || 0,
                    |_| {},
                    GPA,
                    STAGING_VA,
                    PAGE_SIZE as u64,
                )
            };

            assert!(!ok);
            assert_eq!(
                events.borrow().as_slice(),
                &["ensure_shadow", "free_private", "flush_all"]
            );
            assert_eq!(orig_pte.load_raw(), orig_initial);
            assert_eq!(shadow_pte.load_raw(), shadow_initial);
            assert!(HOOKS.read().list.is_empty());
        };
        // SAFETY: Serialized single-threaded fixture with 0 usable pages; clean teardown.
        unsafe {
            with_reserved(HVA_HEAP_PAGE_COUNT, run_oom);
        }
    }

    #[cfg(feature = "intel")]
    const RX_PERM_BITS: u64 = 0x0000_0000_0000_0405; // R=1, W=0, X=1, UME=1
    #[cfg(feature = "amd")]
    const RX_PERM_BITS: u64 = 0x0000_0000_0000_0001; // P=1, W=0, XD=0

    #[test]
    fn dual_map_set_happy_path_rwx_rx_ordering_and_flush_after_unlock() {
        use crate::mem::guest::{PhysGuardRange, PhysMemGuard};
        use shared::hypercall::{
            DUAL_MAP_FLAG_ALLOW_A_EQ_ORIG, DUAL_MAP_FLAG_SHADOW_RX, DualMapRequest,
            DualMapResponse, DualMapStatus,
        };

        let run = || {
            assert_hooks_clean();
            let _reset = HooksResetGuard;

            const HV_CR3: Cr3 = Cr3(0x0001_001E);
            const SH_CR3: Cr3 = Cr3(0x0002_001E);
            const CALLER_CR3: Cr3 = Cr3(0x0003_0000);
            const GPA_1: PhysAddr = 0x0040_7000;
            const GPA_2: PhysAddr = 0x0040_8000;
            const GPA_3: PhysAddr = 0x0040_9000;
            const ORIG_PFN_1: u64 = 0x0000_0001_1000;
            const BACK_A_GPA_1: PhysAddr = 0x0050_1000;
            const BACK_B_GPA_1: PhysAddr = 0x0050_2000;
            const BACK_A_PFN_1: u64 = 0x0000_0002_1000;
            const BACK_B_PFN_1: u64 = 0x0000_0003_1000;

            const ORIG_PFN_2: u64 = 0x0000_0001_2000;
            const BACK_A_GPA_2: PhysAddr = 0x0050_3000;
            const BACK_B_GPA_2: PhysAddr = 0x0050_4000;
            const BACK_A_PFN_2: u64 = 0x0000_0002_2000;
            const BACK_B_PFN_2: u64 = 0x0000_0003_2000;

            const ORIG_PFN_3: u64 = 0x0000_0001_3000;
            const BACK_B_GPA_3: PhysAddr = 0x0050_5000;
            const BACK_B_PFN_3: u64 = 0x0000_0003_3000;

            let ram = [PhysGuardRange::from_start_end(0x0000_1000, 0x0000_FFFF_0000)];
            let guard = PhysMemGuard {
                heap_range: PhysGuardRange::EMPTY,
                boot_img: PhysGuardRange::EMPTY,
                ram_ranges: Some(&ram),
            };

            let orig1 = MockPte::new(make_pte_raw(ORIG_PFN_1, ORIG_DIRTY_ATTRS, RWX_PERM_BITS));
            let shadow1 = MockPte::new(make_pte_raw(ORIG_PFN_1, SHADOW_DIRTY_ATTRS, RW_PERM_BITS));

            let expected_orig1_after =
                make_pte_raw(BACK_A_PFN_1, ORIG_DIRTY_ATTRS, RW_PERM_BITS);
            let expected_shadow1_after =
                make_pte_raw(BACK_B_PFN_1, SHADOW_DIRTY_ATTRS, RWX_PERM_BITS);

            let events = RefCell::new(Vec::new());
            let shadow_mtx = SpinLock::new(());
            let shadow_published = Cell::new(false);

            let req1 = DualMapRequest {
                target_gpa: GPA_1,
                backing_a: BACK_A_GPA_1,
                backing_b: BACK_B_GPA_1,
                flags: 0,
                reserved: 0,
            };

            // SAFETY: Both `MockPte` cells are live, aligned, initialized, and exclusively owned.
            let resp1 = unsafe {
                dual_map_set_with(
                    &HOOKS,
                    guard,
                    || {
                        assert!(is_hooks_unlocked(&HOOKS));
                        let ensured = ensure_shadow_with(
                            &shadow_mtx,
                            || {
                                if shadow_published.get() {
                                    SH_CR3
                                } else {
                                    Cr3::from_raw(0)
                                }
                            },
                            || {
                                shadow_published.set(true);
                                true
                            },
                            || {
                                let _g = HOOKS.write();
                                HideOutcome {
                                    ok: true,
                                    mutated: true,
                                }
                            },
                        );
                        events.borrow_mut().push("ensure_shadow");
                        ensured
                    },
                    || HV_CR3,
                    || SH_CR3,
                    |_, _, _, _| panic!("GPA mode must not invoke resolve_va"),
                    |root, gpa, walked| {
                        walked.record(0x0000_9000);
                        match (root.raw(), gpa) {
                            (r, GPA_1) if r == HV_CR3.raw() || r == SH_CR3.raw() => {
                                Ok(ORIG_PFN_1 << PAGE_SHIFT)
                            }
                            (r, BACK_A_GPA_1) if r == HV_CR3.raw() => Ok(BACK_A_PFN_1 << PAGE_SHIFT),
                            (r, BACK_B_GPA_1) if r == HV_CR3.raw() => Ok(BACK_B_PFN_1 << PAGE_SHIFT),
                            _ => Err(DualMapStatus::TranslationFailed),
                        }
                    },
                    |root, addr| {
                        assert!(is_hooks_write_locked(&HOOKS));
                        assert_eq!(addr, GPA_1);
                        if root.raw() == HV_CR3.raw() {
                            events.borrow_mut().push("find_leaf_hv");
                            orig1.as_ptr()
                        } else {
                            assert_eq!(root.raw(), SH_CR3.raw());
                            events.borrow_mut().push("find_leaf_sh");
                            shadow1.as_ptr()
                        }
                    },
                    || {
                        assert!(
                            is_hooks_unlocked(&HOOKS),
                            "HOOKS.write() must be dropped strictly before flush_all"
                        );
                        assert!(shadow_mtx.try_lock().is_some());
                        assert_eq!(HOOKS.active_hook_count(), 1);
                        assert_eq!(orig1.load_raw(), expected_orig1_after);
                        assert_eq!(shadow1.load_raw(), expected_shadow1_after);
                        events.borrow_mut().push("flush_all");
                        cache::QuiesceResult {
                            fully_acked: true,
                            target_epoch: 17,
                        }
                    },
                    || 0,
                    |_| {},
                    CALLER_CR3,
                    req1,
                )
            };

            assert_eq!(resp1, DualMapResponse::ok(true, 17));
            assert!(resp1.is_ok());
            assert!(resp1.is_quiesced());
            assert_eq!(resp1.epoch(), 17);
            assert_eq!(
                events.borrow().as_slice(),
                &["ensure_shadow", "find_leaf_hv", "find_leaf_sh", "flush_all"]
            );
            assert_eq!(orig1.load_raw(), expected_orig1_after);
            assert_eq!(shadow1.load_raw(), expected_shadow1_after);
            {
                let state = HOOKS.read();
                let entries: Vec<HookInfo> = state.list.iter().copied().collect();
                assert_eq!(
                    entries,
                    [HookInfo {
                        gpa: GPA_1,
                        original_hpa: ORIG_PFN_1 << PAGE_SHIFT,
                        shadow_hpa: BACK_B_PFN_1 << PAGE_SHIFT,
                        hyperv_hpa: BACK_A_PFN_1 << PAGE_SHIFT,
                        shadow_owned: false,
                        dual_mapped: true,
                        orig_hyperv_perm: PagePerm::RWX.0,
                    }]
                );
            }

            // 2. SHADOW_RX mode + non-quiesced shootdown result propagation.
            let orig2 = MockPte::new(make_pte_raw(ORIG_PFN_2, ORIG_DIRTY_ATTRS, RWX_PERM_BITS));
            let shadow2 = MockPte::new(make_pte_raw(ORIG_PFN_2, SHADOW_DIRTY_ATTRS, RW_PERM_BITS));
            let req2 = DualMapRequest {
                target_gpa: GPA_2,
                backing_a: BACK_A_GPA_2,
                backing_b: BACK_B_GPA_2,
                flags: DUAL_MAP_FLAG_SHADOW_RX,
                reserved: 0,
            };
            // SAFETY: Both `MockPte` cells are live, aligned, initialized, and exclusively owned.
            let resp2 = unsafe {
                dual_map_set_with(
                    &HOOKS,
                    guard,
                    || EnsureShadowOutcome {
                        ok: true,
                        needs_flush: false,
                    },
                    || HV_CR3,
                    || SH_CR3,
                    |_, _, _, _| panic!("GPA mode must not invoke resolve_va"),
                    |_, gpa, _| match gpa {
                        GPA_2 => Ok(ORIG_PFN_2 << PAGE_SHIFT),
                        BACK_A_GPA_2 => Ok(BACK_A_PFN_2 << PAGE_SHIFT),
                        BACK_B_GPA_2 => Ok(BACK_B_PFN_2 << PAGE_SHIFT),
                        _ => Err(DualMapStatus::TranslationFailed),
                    },
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            orig2.as_ptr()
                        } else {
                            shadow2.as_ptr()
                        }
                    },
                    || cache::QuiesceResult {
                        fully_acked: false,
                        target_epoch: 18,
                    },
                    || 0,
                    |_| {},
                    CALLER_CR3,
                    req2,
                )
            };
            assert_eq!(resp2, DualMapResponse::ok(false, 18));
            assert!(resp2.is_ok());
            assert!(!resp2.is_quiesced());
            assert_eq!(resp2.epoch(), 18);
            assert_eq!(
                orig2.load_raw(),
                make_pte_raw(BACK_A_PFN_2, ORIG_DIRTY_ATTRS, RW_PERM_BITS)
            );
            assert_eq!(
                shadow2.load_raw(),
                make_pte_raw(BACK_B_PFN_2, SHADOW_DIRTY_ATTRS, RX_PERM_BITS)
            );

            // 3. ALLOW_A_EQ_ORIG: rejected without flag, accepted with flag; B == orig always rejected.
            let orig3 = MockPte::new(make_pte_raw(ORIG_PFN_3, ORIG_DIRTY_ATTRS, RWX_PERM_BITS));
            let shadow3 = MockPte::new(make_pte_raw(ORIG_PFN_3, SHADOW_DIRTY_ATTRS, RW_PERM_BITS));
            let orig3_init = orig3.load_raw();
            let shadow3_init = shadow3.load_raw();

            let req_a_eq_no_flag = DualMapRequest {
                target_gpa: GPA_3,
                backing_a: GPA_3,
                backing_b: BACK_B_GPA_3,
                flags: 0,
                reserved: 0,
            };
            let resp_no_flag = unsafe {
                dual_map_set_with(
                    &HOOKS,
                    guard,
                    || panic!("A==orig without flag must reject before ensure_shadow"),
                    || HV_CR3,
                    || SH_CR3,
                    |_, _, _, _| unreachable!(),
                    |_, gpa, _| match gpa {
                        GPA_3 => Ok(ORIG_PFN_3 << PAGE_SHIFT),
                        BACK_B_GPA_3 => Ok(BACK_B_PFN_3 << PAGE_SHIFT),
                        _ => Err(DualMapStatus::TranslationFailed),
                    },
                    |_, _| panic!("must not touch leaves on alias conflict"),
                    || panic!("must not flush on alias conflict"),
                    || 0,
                    |_| {},
                    CALLER_CR3,
                    req_a_eq_no_flag,
                )
            };
            assert_eq!(resp_no_flag, DualMapResponse::err(DualMapStatus::AliasConflict));
            assert_eq!(orig3.load_raw(), orig3_init);
            assert_eq!(shadow3.load_raw(), shadow3_init);

            // B == orig must ALWAYS fail even with ALLOW_A_EQ_ORIG.
            let req_b_eq_orig = DualMapRequest {
                target_gpa: GPA_3,
                backing_a: BACK_B_GPA_3,
                backing_b: GPA_3,
                flags: DUAL_MAP_FLAG_ALLOW_A_EQ_ORIG,
                reserved: 0,
            };
            let resp_b_eq = unsafe {
                dual_map_set_with(
                    &HOOKS,
                    guard,
                    || panic!("B==orig must reject before ensure_shadow"),
                    || HV_CR3,
                    || SH_CR3,
                    |_, _, _, _| unreachable!(),
                    |_, gpa, _| match gpa {
                        GPA_3 => Ok(ORIG_PFN_3 << PAGE_SHIFT),
                        BACK_B_GPA_3 => Ok(BACK_B_PFN_3 << PAGE_SHIFT),
                        _ => Err(DualMapStatus::TranslationFailed),
                    },
                    |_, _| panic!("must not touch leaves on B==orig"),
                    || panic!("must not flush on B==orig"),
                    || 0,
                    |_| {},
                    CALLER_CR3,
                    req_b_eq_orig,
                )
            };
            assert_eq!(resp_b_eq, DualMapResponse::err(DualMapStatus::AliasConflict));

            // A == orig WITH ALLOW_A_EQ_ORIG succeeds.
            let req_a_eq_ok = DualMapRequest {
                target_gpa: GPA_3,
                backing_a: GPA_3,
                backing_b: BACK_B_GPA_3,
                flags: DUAL_MAP_FLAG_ALLOW_A_EQ_ORIG,
                reserved: 0,
            };
            let resp_a_eq_ok = unsafe {
                dual_map_set_with(
                    &HOOKS,
                    guard,
                    || EnsureShadowOutcome {
                        ok: true,
                        needs_flush: false,
                    },
                    || HV_CR3,
                    || SH_CR3,
                    |_, _, _, _| unreachable!(),
                    |_, gpa, _| match gpa {
                        GPA_3 => Ok(ORIG_PFN_3 << PAGE_SHIFT),
                        BACK_B_GPA_3 => Ok(BACK_B_PFN_3 << PAGE_SHIFT),
                        _ => Err(DualMapStatus::TranslationFailed),
                    },
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            orig3.as_ptr()
                        } else {
                            shadow3.as_ptr()
                        }
                    },
                    || cache::QuiesceResult {
                        fully_acked: true,
                        target_epoch: 19,
                    },
                    || 0,
                    |_| {},
                    CALLER_CR3,
                    req_a_eq_ok,
                )
            };
            assert_eq!(resp_a_eq_ok, DualMapResponse::ok(true, 19));
            assert_eq!(
                orig3.load_raw(),
                make_pte_raw(ORIG_PFN_3, ORIG_DIRTY_ATTRS, RW_PERM_BITS)
            );
            assert_eq!(
                shadow3.load_raw(),
                make_pte_raw(BACK_B_PFN_3, SHADOW_DIRTY_ATTRS, RWX_PERM_BITS)
            );
        };
        // SAFETY: Serialized single-threaded fixture; all state resets before teardown.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn dual_map_set_rejects_invalid_guard_alias_duplicate_oom_with_zero_pte_mutation() {
        use crate::mem::guest::{PhysGuardRange, PhysMemGuard};
        use shared::hypercall::{
            DUAL_MAP_FLAG_BACKING_VA, DualMapRequest, DualMapResponse, DualMapStatus,
        };

        const HV_CR3: Cr3 = Cr3(0x0001_001E);
        const SH_CR3: Cr3 = Cr3(0x0002_001E);
        const CALLER_CR3: Cr3 = Cr3(0x0003_0000);
        const TARGET_GPA: PhysAddr = 0x0040_1000;
        const BACK_A_GPA: PhysAddr = 0x0040_2000;
        const BACK_B_GPA: PhysAddr = 0x0040_3000;
        const ORIG_HPA: PhysAddr = 0x0011_0000;
        const BACK_A_HPA: PhysAddr = 0x0012_0000;
        const BACK_B_HPA: PhysAddr = 0x0013_0000;
        const HEAP_HPA: PhysAddr = 0x0014_0000;
        const BOOT_HPA: PhysAddr = 0x0015_0000;
        const MMIO_HPA: PhysAddr = 0x00FE_0000;
        const ZERO_HPA: PhysAddr = 0x0016_0000;
        const RETIRED_HPA: PhysAddr = 0x0017_0000;
        const WALKED_PT_HPA: PhysAddr = 0x0018_0000;

        let ram = [PhysGuardRange::from_start_end(0x0010_0000, 0x0020_0000)];
        let guard = PhysMemGuard {
            heap_range: PhysGuardRange::from_start_end(HEAP_HPA, HEAP_HPA + PAGE_SIZE as u64),
            boot_img: PhysGuardRange::from_start_end(BOOT_HPA, BOOT_HPA + PAGE_SIZE as u64),
            ram_ranges: Some(&ram),
        };

        let base_req = DualMapRequest {
            target_gpa: TARGET_GPA,
            backing_a: BACK_A_GPA,
            backing_b: BACK_B_GPA,
            flags: 0,
            reserved: 0,
        };

        let run = || {
            assert_hooks_clean();
            let _reset = HooksResetGuard;

            let orig_init = make_pte_raw(ORIG_HPA >> PAGE_SHIFT, ORIG_DIRTY_ATTRS, RWX_PERM_BITS);
            let shadow_init =
                make_pte_raw(ORIG_HPA >> PAGE_SHIFT, SHADOW_DIRTY_ATTRS, RW_PERM_BITS);
            let orig_pte = MockPte::new(orig_init);
            let shadow_pte = MockPte::new(shadow_init);

            // 1. Upfront request validation rejections (flags, reserved, alignment, >= 2^48, VA mode).
            let syntactic_cases = [
                (
                    DualMapRequest {
                        flags: 1 << 3,
                        ..base_req
                    },
                    DualMapStatus::InvalidFlags,
                ),
                (
                    DualMapRequest {
                        reserved: 1,
                        ..base_req
                    },
                    DualMapStatus::InvalidFlags,
                ),
                (
                    DualMapRequest {
                        target_gpa: TARGET_GPA | 1,
                        ..base_req
                    },
                    DualMapStatus::InvalidAddress,
                ),
                (
                    DualMapRequest {
                        target_gpa: PHYS_48_LIMIT,
                        ..base_req
                    },
                    DualMapStatus::InvalidAddress,
                ),
                (
                    DualMapRequest {
                        backing_a: BACK_A_GPA | 0x800,
                        ..base_req
                    },
                    DualMapStatus::InvalidAddress,
                ),
                (
                    DualMapRequest {
                        backing_b: PHYS_48_LIMIT,
                        ..base_req
                    },
                    DualMapStatus::InvalidAddress,
                ),
                (
                    DualMapRequest {
                        backing_a: 0,
                        backing_b: 0x0000_7FF6_0001_0000,
                        flags: DUAL_MAP_FLAG_BACKING_VA,
                        ..base_req
                    },
                    DualMapStatus::InvalidAddress,
                ),
                (
                    DualMapRequest {
                        backing_a: 0x0000_8000_0000_0000,
                        backing_b: 0x0000_7FF6_0001_0000,
                        flags: DUAL_MAP_FLAG_BACKING_VA,
                        ..base_req
                    },
                    DualMapStatus::InvalidAddress,
                ),
                (
                    DualMapRequest {
                        backing_a: 0x0000_7FF6_0001_0000,
                        backing_b: 0x0000_7FF6_0002_0001,
                        flags: DUAL_MAP_FLAG_BACKING_VA,
                        ..base_req
                    },
                    DualMapStatus::InvalidAddress,
                ),
            ];
            for (bad_req, expected) in syntactic_cases {
                let resp = unsafe {
                    dual_map_set_with(
                        &HOOKS,
                        guard,
                        || panic!("syntactic failure must not call ensure_shadow"),
                        || panic!("syntactic failure must not read_hyperv"),
                        || panic!("syntactic failure must not read_shadow"),
                        |_, _, _, _| panic!("syntactic failure must not walk VA"),
                        |_, _, _| panic!("syntactic failure must not walk GPA"),
                        |_, _| panic!("syntactic failure must not find_leaf"),
                        || panic!("syntactic failure must not flush"),
                        || 0,
                        |_| {},
                        CALLER_CR3,
                        bad_req,
                    )
                };
                assert_eq!(resp, DualMapResponse::err(expected));
            }

            // 2. Missing RAM map (`None`) and empty RAM map (`Some(&[])`) fail closed (`GuardRejected`).
            for bad_guard in [
                PhysMemGuard::UNRESTRICTED,
                PhysMemGuard {
                    heap_range: PhysGuardRange::EMPTY,
                    boot_img: PhysGuardRange::EMPTY,
                    ram_ranges: Some(&[]),
                },
            ] {
                let resp = unsafe {
                    dual_map_set_with(
                        &HOOKS,
                        bad_guard,
                        || panic!("missing RAM map must reject before ensure_shadow"),
                        || panic!("missing RAM map must reject before read_hyperv"),
                        || SH_CR3,
                        |_, _, _, _| unreachable!(),
                        |_, _, _| unreachable!(),
                        |_, _| unreachable!(),
                        || panic!("must not flush"),
                        || 0,
                        |_| {},
                        CALLER_CR3,
                        base_req,
                    )
                };
                assert_eq!(resp, DualMapResponse::err(DualMapStatus::GuardRejected));
            }

            // 3. Strict PhysMemGuard rejections for heap_range, boot_img (before wipe), MMIO, and >= 512 GiB HPA.
            for (o, a, b, expected) in [
                (HEAP_HPA, BACK_A_HPA, BACK_B_HPA, DualMapStatus::GuardRejected),
                (ORIG_HPA, HEAP_HPA, BACK_B_HPA, DualMapStatus::GuardRejected),
                (ORIG_HPA, BACK_A_HPA, HEAP_HPA, DualMapStatus::GuardRejected),
                (BOOT_HPA, BACK_A_HPA, BACK_B_HPA, DualMapStatus::GuardRejected),
                (ORIG_HPA, BOOT_HPA, BACK_B_HPA, DualMapStatus::GuardRejected),
                (ORIG_HPA, BACK_A_HPA, BOOT_HPA, DualMapStatus::GuardRejected),
                (MMIO_HPA, BACK_A_HPA, BACK_B_HPA, DualMapStatus::GuardRejected),
                (ORIG_HPA, MMIO_HPA, BACK_B_HPA, DualMapStatus::GuardRejected),
                (ORIG_HPA, BACK_A_HPA, MMIO_HPA, DualMapStatus::GuardRejected),
                (
                    IDENTITY_MAP_LIMIT,
                    BACK_A_HPA,
                    BACK_B_HPA,
                    DualMapStatus::InvalidAddress,
                ),
                (
                    ORIG_HPA,
                    IDENTITY_MAP_LIMIT,
                    BACK_B_HPA,
                    DualMapStatus::InvalidAddress,
                ),
                (
                    ORIG_HPA,
                    BACK_A_HPA,
                    IDENTITY_MAP_LIMIT,
                    DualMapStatus::InvalidAddress,
                ),
                (
                    ORIG_HPA,
                    BACK_A_HPA,
                    BACK_A_HPA,
                    DualMapStatus::AliasConflict,
                ),
            ] {
                let resp = unsafe {
                    dual_map_set_with(
                        &HOOKS,
                        guard,
                        || panic!("guard/oob/alias failure must reject before ensure_shadow"),
                        || HV_CR3,
                        || SH_CR3,
                        |_, _, _, _| unreachable!(),
                        |_, gpa, _| match gpa {
                            TARGET_GPA => Ok(o),
                            BACK_A_GPA => Ok(a),
                            BACK_B_GPA => Ok(b),
                            _ => Err(DualMapStatus::TranslationFailed),
                        },
                        |_, _| panic!("must not touch leaves"),
                        || panic!("must not flush"),
                        || 0,
                        |_| {},
                        CALLER_CR3,
                        base_req,
                    )
                };
                assert_eq!(resp, DualMapResponse::err(expected));
            }

            // 4. HYPERV and SHADOW disagree on `original_hpa` -> AliasConflict, zero PTE mutation.
            let resp_disagree = unsafe {
                dual_map_set_with(
                    &HOOKS,
                    guard,
                    || EnsureShadowOutcome {
                        ok: true,
                        needs_flush: false,
                    },
                    || HV_CR3,
                    || SH_CR3,
                    |_, _, _, _| unreachable!(),
                    |root, gpa, _| match (root.raw(), gpa) {
                        (r, TARGET_GPA) if r == HV_CR3.raw() => Ok(ORIG_HPA),
                        (r, TARGET_GPA) if r == SH_CR3.raw() => Ok(ORIG_HPA + 0x1000),
                        (_, BACK_A_GPA) => Ok(BACK_A_HPA),
                        (_, BACK_B_GPA) => Ok(BACK_B_HPA),
                        _ => Err(DualMapStatus::TranslationFailed),
                    },
                    |_, _| panic!("root disagreement must reject before find_leaf"),
                    || panic!("must not flush"),
                    || 0,
                    |_| {},
                    CALLER_CR3,
                    base_req,
                )
            };
            assert_eq!(
                resp_disagree,
                DualMapResponse::err(DualMapStatus::AliasConflict)
            );

            // 5. Alias against HookState inventories: zero_page_hpa, hidden_pages, state.heap_gpa,
            //    active hook GPA/HPAs, retired_pts, and walked page-table HPAs.
            {
                let mut state = HOOKS.write();
                state.zero_page_hpa = ZERO_HPA;
                state.heap_gpa = 0x0019_0000;
                state.heap_pages = 2;
                let mut hidden = SlabVec::with_capacity(4).unwrap();
                hidden.try_push(0x0040_9000).unwrap();
                state.hidden_pages = hidden;
                assert!(
                    state
                        .retired_pts
                        .push(RetiredPt {
                            pt_phys: RETIRED_HPA,
                            retire_epoch: 99,
                        })
                        .is_ok()
                );
                assert_eq!(
                    state.list.push_front(HookInfo {
                        gpa: 0x0040_A000,
                        original_hpa: 0x001A_0000,
                        shadow_hpa: 0x001B_0000,
                        hyperv_hpa: 0x001C_0000,
                        shadow_owned: false,
                        dual_mapped: true,
                        orig_hyperv_perm: PagePerm::RWX.0,
                    }),
                    Ok(())
                );
            }

            let alias_cases: &[(PhysAddr, PhysAddr, PhysAddr, PhysAddr, PhysAddr, PhysAddr, DualMapStatus)] = &[
                // Duplicate target GPA against active hook/dual-map
                (
                    0x0040_A000,
                    BACK_A_GPA,
                    BACK_B_GPA,
                    ORIG_HPA,
                    BACK_A_HPA,
                    BACK_B_HPA,
                    DualMapStatus::AlreadyMapped,
                ),
                // Backing A aliases zero_page_hpa
                (
                    TARGET_GPA,
                    BACK_A_GPA,
                    BACK_B_GPA,
                    ORIG_HPA,
                    ZERO_HPA,
                    BACK_B_HPA,
                    DualMapStatus::AliasConflict,
                ),
                // Target GPA is in hidden_pages
                (
                    0x0040_9000,
                    BACK_A_GPA,
                    BACK_B_GPA,
                    ORIG_HPA,
                    BACK_A_HPA,
                    BACK_B_HPA,
                    DualMapStatus::AliasConflict,
                ),
                // Backing B GPA is in hidden_pages
                (
                    TARGET_GPA,
                    BACK_A_GPA,
                    0x0040_9000,
                    ORIG_HPA,
                    BACK_A_HPA,
                    BACK_B_HPA,
                    DualMapStatus::AliasConflict,
                ),
                // Backing A HPA overlaps state.heap_gpa
                (
                    TARGET_GPA,
                    BACK_A_GPA,
                    BACK_B_GPA,
                    ORIG_HPA,
                    0x0019_1000,
                    BACK_B_HPA,
                    DualMapStatus::AliasConflict,
                ),
                // Backing B HPA aliases active hook's original_hpa, shadow_hpa, or hyperv_hpa
                (
                    TARGET_GPA,
                    BACK_A_GPA,
                    BACK_B_GPA,
                    ORIG_HPA,
                    BACK_A_HPA,
                    0x001A_0000,
                    DualMapStatus::AliasConflict,
                ),
                (
                    TARGET_GPA,
                    BACK_A_GPA,
                    BACK_B_GPA,
                    ORIG_HPA,
                    BACK_A_HPA,
                    0x001B_0000,
                    DualMapStatus::AliasConflict,
                ),
                (
                    TARGET_GPA,
                    BACK_A_GPA,
                    BACK_B_GPA,
                    ORIG_HPA,
                    BACK_A_HPA,
                    0x001C_0000,
                    DualMapStatus::AliasConflict,
                ),
                // Backing A GPA equals active hook's GPA
                (
                    TARGET_GPA,
                    0x0040_A000,
                    BACK_B_GPA,
                    ORIG_HPA,
                    BACK_A_HPA,
                    BACK_B_HPA,
                    DualMapStatus::AliasConflict,
                ),
                // Backing B HPA aliases retired PT
                (
                    TARGET_GPA,
                    BACK_A_GPA,
                    BACK_B_GPA,
                    ORIG_HPA,
                    BACK_A_HPA,
                    RETIRED_HPA,
                    DualMapStatus::AliasConflict,
                ),
                // Backing A HPA aliases walked page-table HPA
                (
                    TARGET_GPA,
                    BACK_A_GPA,
                    BACK_B_GPA,
                    ORIG_HPA,
                    WALKED_PT_HPA,
                    BACK_B_HPA,
                    DualMapStatus::AliasConflict,
                ),
            ];

            for &(t_gpa, a_gpa, b_gpa, o_hpa, a_hpa, b_hpa, expected) in alias_cases {
                let req = DualMapRequest {
                    target_gpa: t_gpa,
                    backing_a: a_gpa,
                    backing_b: b_gpa,
                    flags: 0,
                    reserved: 0,
                };
                let resp = unsafe {
                    dual_map_set_with(
                        &HOOKS,
                        guard,
                        || EnsureShadowOutcome {
                            ok: true,
                            needs_flush: false,
                        },
                        || HV_CR3,
                        || SH_CR3,
                        |_, _, _, _| unreachable!(),
                        |_, gpa, walked| {
                            walked.record(WALKED_PT_HPA);
                            if gpa == t_gpa {
                                Ok(o_hpa)
                            } else if gpa == a_gpa {
                                Ok(a_hpa)
                            } else if gpa == b_gpa {
                                Ok(b_hpa)
                            } else {
                                Err(DualMapStatus::TranslationFailed)
                            }
                        },
                        |_, _| panic!("alias/dup case must reject before find_leaf"),
                        || panic!("alias/dup case must not flush"),
                        || 0,
                        |_| {},
                        CALLER_CR3,
                        req,
                    )
                };
                assert_eq!(resp, DualMapResponse::err(expected));
            }

            // 6. Non-present leaf in HYPERV or SHADOW -> TranslationFailed, zero PTE mutation.
            let non_present = MockPte::new(0);
            let resp_np = unsafe {
                dual_map_set_with(
                    &HOOKS,
                    guard,
                    || EnsureShadowOutcome {
                        ok: true,
                        needs_flush: false,
                    },
                    || HV_CR3,
                    || SH_CR3,
                    |_, _, _, _| unreachable!(),
                    |_, gpa, _| match gpa {
                        TARGET_GPA => Ok(ORIG_HPA),
                        BACK_A_GPA => Ok(BACK_A_HPA),
                        BACK_B_GPA => Ok(BACK_B_HPA),
                        _ => Err(DualMapStatus::TranslationFailed),
                    },
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            orig_pte.as_ptr()
                        } else {
                            non_present.as_ptr()
                        }
                    },
                    || panic!("non-present leaf must not flush"),
                    || 0,
                    |_| {},
                    CALLER_CR3,
                    base_req,
                )
            };
            assert_eq!(
                resp_np,
                DualMapResponse::err(DualMapStatus::TranslationFailed)
            );
            assert_eq!(orig_pte.load_raw(), orig_init);
            assert_eq!(shadow_pte.load_raw(), shadow_init);
            assert_eq!(non_present.load_raw(), 0);
        };
        // SAFETY: Serialized single-threaded fixture; all state resets before teardown.
        unsafe {
            with_heap(run);
        }

        // 7. Slab OOM under `HOOKS.write()` leaves both PTEs untouched (and flushes iff ensure_shadow
        //    newly initialized SHADOW / hid heap).
        let run_oom = || {
            assert_hooks_clean();
            assert_eq!(page::free_count(), 0);
            let _reset = HooksResetGuard;

            let orig_init = make_pte_raw(ORIG_HPA >> PAGE_SHIFT, ORIG_DIRTY_ATTRS, RWX_PERM_BITS);
            let shadow_init =
                make_pte_raw(ORIG_HPA >> PAGE_SHIFT, SHADOW_DIRTY_ATTRS, RW_PERM_BITS);
            let orig_pte = MockPte::new(orig_init);
            let shadow_pte = MockPte::new(shadow_init);
            let flushed = Cell::new(false);

            let resp = unsafe {
                dual_map_set_with(
                    &HOOKS,
                    guard,
                    || EnsureShadowOutcome {
                        ok: true,
                        needs_flush: true,
                    },
                    || HV_CR3,
                    || SH_CR3,
                    |_, _, _, _| unreachable!(),
                    |_, gpa, _| match gpa {
                        TARGET_GPA => Ok(ORIG_HPA),
                        BACK_A_GPA => Ok(BACK_A_HPA),
                        BACK_B_GPA => Ok(BACK_B_HPA),
                        _ => Err(DualMapStatus::TranslationFailed),
                    },
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            orig_pte.as_ptr()
                        } else {
                            shadow_pte.as_ptr()
                        }
                    },
                    || {
                        assert!(is_hooks_unlocked(&HOOKS));
                        flushed.set(true);
                        cache::QuiesceResult {
                            fully_acked: true,
                            target_epoch: 1,
                        }
                    },
                    || 0,
                    |_| {},
                    CALLER_CR3,
                    base_req,
                )
            };
            assert_eq!(resp, DualMapResponse::err(DualMapStatus::OutOfMemory));
            assert!(flushed.get(), "ensure_shadow needs_flush must still flush");
            assert_eq!(orig_pte.load_raw(), orig_init);
            assert_eq!(shadow_pte.load_raw(), shadow_init);
            assert!(HOOKS.read().list.is_empty());
        };
        // SAFETY: Serialized single-threaded fixture with 0 usable pages; clean teardown.
        unsafe {
            with_reserved(HVA_HEAP_PAGE_COUNT, run_oom);
        }
    }

    #[test]
    fn dual_map_remove_restores_both_leaves_revokes_split_grants_and_blocks_swap_and_hook_remove() {
        use crate::mem::guest::{PhysGuardRange, PhysMemGuard};
        use shared::hypercall::{
            DUAL_MAP_FLAG_SHADOW_RX, DualMapRequest, DualMapResponse, DualMapStatus,
        };

        let run = || {
            assert_hooks_clean();
            let _reset = HooksResetGuard;

            const HV_CR3: Cr3 = Cr3(0x0001_001E);
            const SH_CR3: Cr3 = Cr3(0x0002_001E);
            const CALLER_CR3: Cr3 = Cr3(0x0003_0000);
            const DUAL_GPA: PhysAddr = 0x0040_1000;
            const NEIGHBOR_GPA: PhysAddr = 0x0040_2000;
            const ORD_GPA: PhysAddr = 0x0060_1000;
            const BACK_A_GPA: PhysAddr = 0x0050_1000;
            const BACK_B_GPA: PhysAddr = 0x0050_2000;
            const ORIG_HPA: PhysAddr = 0x0011_0000;
            const BACK_A_HPA: PhysAddr = 0x0012_0000;
            const BACK_B_HPA: PhysAddr = 0x0013_0000;
            const ORD_ORIG_HPA: PhysAddr = 0x0014_0000;
            const ORD_SH_HPA: PhysAddr = 0x0015_0000;

            let ram = [PhysGuardRange::from_start_end(0x0010_0000, 0x0020_0000)];
            let guard = PhysMemGuard {
                heap_range: PhysGuardRange::EMPTY,
                boot_img: PhysGuardRange::EMPTY,
                ram_ranges: Some(&ram),
            };

            // Use a non-RWX original permission on HYPERV:
            // - Intel: split MBEC user-only exec (`R=1, W=0, X=0, UME=1` == `0x0401`)
            // - AMD: `RX` (`P=1, W=0, XD=0`)
            #[cfg(feature = "intel")]
            const CUSTOM_ORIG_PERM: u64 = 0x0000_0000_0000_0401;
            #[cfg(feature = "amd")]
            const CUSTOM_ORIG_PERM: u64 = RX_PERM_BITS;

            let dual_orig_init =
                make_pte_raw(ORIG_HPA >> PAGE_SHIFT, ORIG_DIRTY_ATTRS, CUSTOM_ORIG_PERM);
            let dual_sh_init =
                make_pte_raw(ORIG_HPA >> PAGE_SHIFT, SHADOW_DIRTY_ATTRS, RW_PERM_BITS);
            let dual_orig_pte = MockPte::new(dual_orig_init);
            let dual_sh_pte = MockPte::new(dual_sh_init);
            let neighbor_sh_pte = MockPte::new(make_pte_raw(0x199, SHADOW_DIRTY_ATTRS, RWX_PERM_BITS));

            let ord_orig_pte =
                MockPte::new(make_pte_raw(ORD_ORIG_HPA >> PAGE_SHIFT, ORIG_DIRTY_ATTRS, RWX_PERM_BITS));
            let ord_sh_pte =
                MockPte::new(make_pte_raw(ORD_ORIG_HPA >> PAGE_SHIFT, SHADOW_DIRTY_ATTRS, RW_PERM_BITS));

            // Install one ordinary hook (ORD_GPA) and one dual-mapped entry (DUAL_GPA).
            assert!(unsafe {
                add_with(
                    &HOOKS,
                    || true,
                    || HV_CR3,
                    || SH_CR3,
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            ord_orig_pte.as_ptr()
                        } else {
                            ord_sh_pte.as_ptr()
                        }
                    },
                    || {},
                    ORD_GPA,
                    ORD_SH_HPA,
                )
            });

            let set_resp = unsafe {
                dual_map_set_with(
                    &HOOKS,
                    guard,
                    || EnsureShadowOutcome {
                        ok: true,
                        needs_flush: false,
                    },
                    || HV_CR3,
                    || SH_CR3,
                    |_, _, _, _| unreachable!(),
                    |_, gpa, _| match gpa {
                        DUAL_GPA => Ok(ORIG_HPA),
                        BACK_A_GPA => Ok(BACK_A_HPA),
                        BACK_B_GPA => Ok(BACK_B_HPA),
                        _ => Err(DualMapStatus::TranslationFailed),
                    },
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            dual_orig_pte.as_ptr()
                        } else {
                            dual_sh_pte.as_ptr()
                        }
                    },
                    || cache::QuiesceResult {
                        fully_acked: true,
                        target_epoch: 30,
                    },
                    || 0,
                    |_| {},
                    CALLER_CR3,
                    DualMapRequest {
                        target_gpa: DUAL_GPA,
                        backing_a: BACK_A_GPA,
                        backing_b: BACK_B_GPA,
                        flags: DUAL_MAP_FLAG_SHADOW_RX,
                        reserved: 0,
                    },
                )
            };
            assert_eq!(set_resp, DualMapResponse::ok(true, 30));
            let dual_hv_active = make_pte_raw(BACK_A_HPA >> PAGE_SHIFT, ORIG_DIRTY_ATTRS, RW_PERM_BITS);
            let dual_sh_active = make_pte_raw(BACK_B_HPA >> PAGE_SHIFT, SHADOW_DIRTY_ATTRS, RX_PERM_BITS);
            assert_eq!(dual_orig_pte.load_raw(), dual_hv_active);
            assert_eq!(dual_sh_pte.load_raw(), dual_sh_active);

            // Attach a split-execute grant owned by DUAL_GPA -> NEIGHBOR_GPA.
            {
                let mut state = HOOKS.write();
                let mut grants = SlabVec::with_capacity(4).unwrap();
                grants
                    .try_push(SplitExecGrant {
                        hook_gpa: DUAL_GPA,
                        page_gpa: NEIGHBOR_GPA,
                    })
                    .unwrap();
                state.split_exec_grants = grants;
            }

            // 1. HookSwap and HookSwapPair MUST reject dual-mapped entries with zero alloc/mutation/flush.
            assert!(!unsafe {
                swap_pages_with(
                    &HOOKS,
                    || SH_CR3,
                    || panic!("HookSwap on dual_mapped must reject before alloc"),
                    |_, _| panic!("must not free"),
                    |_, _| panic!("must not copy"),
                    |_, _| panic!("must not walk"),
                    || panic!("must not flush"),
                    || 0,
                    |_| panic!("must not free retired"),
                    [(DUAL_GPA, 0x0000_7FF6_0010_0000)],
                    PAGE_SIZE as u64,
                )
            });
            assert!(!unsafe {
                swap_pages_with(
                    &HOOKS,
                    || SH_CR3,
                    || panic!("HookSwapPair with dual_mapped must reject before alloc"),
                    |_, _| panic!("must not free"),
                    |_, _| panic!("must not copy"),
                    |_, _| panic!("must not walk"),
                    || panic!("must not flush"),
                    || 0,
                    |_| panic!("must not free retired"),
                    [
                        (ORD_GPA, 0x0000_7FF6_0010_0000),
                        (DUAL_GPA, 0x0000_7FF6_0020_0000),
                    ],
                    PAGE_SIZE as u64,
                )
            });
            assert_eq!(dual_orig_pte.load_raw(), dual_hv_active);
            assert_eq!(dual_sh_pte.load_raw(), dual_sh_active);

            // 2. Ordinary HookRemove MUST fail closed on dual_mapped entry without mutating PTEs or flushing.
            assert!(!unsafe {
                remove_with(
                    &HOOKS,
                    || HV_CR3,
                    || SH_CR3,
                    |_, _| panic!("HookRemove on dual_mapped must not touch leaves"),
                    |_, _, _| panic!("HookRemove on dual_mapped must not merge"),
                    || panic!("HookRemove on dual_mapped must not flush"),
                    DUAL_GPA,
                )
            });
            assert_eq!(dual_orig_pte.load_raw(), dual_hv_active);
            assert_eq!(dual_sh_pte.load_raw(), dual_sh_active);
            assert_eq!(HOOKS.active_hook_count(), 2);

            // 3. DualMapRemove MUST reject ordinary hooks (`NotFound`) and misaligned/OOB GPAs (`InvalidAddress`).
            assert_eq!(
                unsafe {
                    dual_map_remove_with(
                        &HOOKS,
                        || HV_CR3,
                        || SH_CR3,
                        |_, _| panic!("DualMapRemove on ordinary hook must not touch leaves"),
                        |_, _, _| panic!("must not merge"),
                        || panic!("must not flush"),
                        || 0,
                        |_| panic!("must not free"),
                        ORD_GPA,
                    )
                },
                DualMapResponse::err(DualMapStatus::NotFound)
            );
            for bad_gpa in [DUAL_GPA | 1, PHYS_48_LIMIT] {
                assert_eq!(
                    unsafe {
                        dual_map_remove_with(
                            &HOOKS,
                            || panic!("invalid GPA must reject upfront"),
                            || SH_CR3,
                            |_, _| unreachable!(),
                            |_, _, _| unreachable!(),
                            || panic!("must not flush"),
                            || 0,
                            |_| unreachable!(),
                            bad_gpa,
                        )
                    },
                    DualMapResponse::err(DualMapStatus::InvalidAddress)
                );
            }

            // 4. DualMapRemove on DUAL_GPA restores BOTH leaves (exact original HYPERV perm + SHADOW RW),
            //    revokes NEIGHBOR_GPA's execute bit, attempts merge in both roots, flushes after unlock,
            //    and never frees guest RAM backing A or B.
            let merge_roots = RefCell::new(Vec::new());
            let freed = RefCell::new(Vec::new());
            let rm_resp = unsafe {
                dual_map_remove_with(
                    &HOOKS,
                    || HV_CR3,
                    || SH_CR3,
                    |root, addr| {
                        if root.raw() == HV_CR3.raw() && addr == DUAL_GPA {
                            dual_orig_pte.as_ptr()
                        } else if root.raw() == SH_CR3.raw() && addr == DUAL_GPA {
                            dual_sh_pte.as_ptr()
                        } else if root.raw() == SH_CR3.raw() && addr == NEIGHBOR_GPA {
                            neighbor_sh_pte.as_ptr()
                        } else {
                            ptr::null_mut()
                        }
                    },
                    |root, addr, state| {
                        assert_eq!(addr, DUAL_GPA);
                        assert!(!is_2mb_merge_blocked(state, addr));
                        merge_roots.borrow_mut().push(root.raw());
                        cr3::MergeOutcome {
                            ok: true,
                            replaced_pt_phys: None,
                            owned_by_heap: false,
                        }
                    },
                    || {
                        assert!(is_hooks_unlocked(&HOOKS));
                        assert_eq!(dual_orig_pte.load_raw(), dual_orig_init);
                        assert_eq!(dual_sh_pte.load_raw(), dual_sh_init);
                        cache::QuiesceResult {
                            fully_acked: true,
                            target_epoch: 31,
                        }
                    },
                    || 31,
                    |phys| freed.borrow_mut().push(phys),
                    DUAL_GPA,
                )
            };
            assert_eq!(rm_resp, DualMapResponse::ok(true, 31));
            assert_eq!(dual_orig_pte.load_raw(), dual_orig_init);
            assert_eq!(dual_sh_pte.load_raw(), dual_sh_init);
            assert_eq!(
                neighbor_sh_pte.load_raw(),
                make_pte_raw(0x199, SHADOW_DIRTY_ATTRS, RW_PERM_BITS)
            );
            assert_eq!(merge_roots.borrow().as_slice(), &[HV_CR3.raw(), SH_CR3.raw()]);
            assert!(
                freed.borrow().is_empty(),
                "guest RAM dual backings must never be passed to page::free"
            );
            assert_eq!(HOOKS.active_hook_count(), 1);
            assert!(HOOKS.read().split_exec_grants.is_empty());

            // 5. Ordinary HookRemove still removes ORD_GPA cleanly.
            assert!(unsafe {
                remove_with(
                    &HOOKS,
                    || HV_CR3,
                    || SH_CR3,
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            ord_orig_pte.as_ptr()
                        } else {
                            ord_sh_pte.as_ptr()
                        }
                    },
                    |_, _, _| {},
                    || {},
                    ORD_GPA,
                )
            });
            assert_eq!(HOOKS.active_hook_count(), 0);
        };
        // SAFETY: Serialized single-threaded fixture; all state resets before teardown.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn dual_map_va_mode_walked_table_alias_and_2mb_merge_blocking_end_to_end() {
        use crate::mem::guest::{PhysGuardRange, PhysMemGuard};
        use crate::mem::map::test_override;
        use crate::mem::map_phys;
        use shared::hypercall::{
            DUAL_MAP_FLAG_BACKING_VA, DualMapRequest, DualMapResponse, DualMapStatus,
        };

        #[cfg(feature = "intel")]
        const SLAT_NONLEAF: u64 = 0x0000_0000_0000_0407; // R|W|X|UME
        #[cfg(feature = "amd")]
        const SLAT_NONLEAF: u64 = 0x0000_0000_0000_0007; // P|W|U
        #[cfg(feature = "intel")]
        const LARGE_2M_HV_FLAGS: u64 = 0x0000_0000_0000_0487; // R|W|X|UME|PS
        #[cfg(feature = "intel")]
        const LARGE_2M_SH_FLAGS: u64 = 0x0000_0000_0000_0083; // R|W|PS (NX)
        #[cfg(feature = "amd")]
        const LARGE_2M_HV_FLAGS: u64 = 0x0000_0000_0000_0087; // P|W|U|PS
        #[cfg(feature = "amd")]
        const LARGE_2M_SH_FLAGS: u64 = 0x8000_0000_0000_0087; // P|W|U|PS|XD
        const GUEST_PTE_RW: u64 = 0x0000_0000_0000_0007;

        let make_slat_table = |frame: usize| ((frame as u64) << PAGE_SHIFT) | SLAT_NONLEAF;
        let make_guest_table = |frame: usize| ((frame as u64) << PAGE_SHIFT) | GUEST_PTE_RW;
        let write_word = |frame: usize, idx: usize, val: u64| {
            // SAFETY: In-bounds 8-byte-aligned entry inside the active synthetic RAM arena.
            unsafe {
                map_phys::<u64>(frame * PAGE_SIZE)
                    .add(idx)
                    .write_volatile(val);
            }
        };
        let read_word = |frame: usize, idx: usize| -> u64 {
            // SAFETY: In-bounds 8-byte-aligned entry inside the active synthetic RAM arena.
            unsafe { map_phys::<u64>(frame * PAGE_SIZE).add(idx).read_volatile() }
        };

        let usable_pages = 32;
        let reserved = HVA_HEAP_PAGE_COUNT - usable_pages;

        let run = || {
            assert_hooks_clean();
            let _reset = HooksResetGuard;

            let probe = page::alloc(1).expect("probe");
            let probe_idx = page::index_of(probe.as_ptr()).unwrap();
            // SAFETY: `probe` resides at `probe_idx` in the contiguous 32 MiB arena.
            let arena_base = unsafe { probe.as_ptr().sub(probe_idx * PAGE_SIZE) };
            // SAFETY: Exclusively owned probe page.
            unsafe { page::free(probe.as_ptr(), 1) };

            // SAFETY: `arena_base` spans 32 MiB for closure; serialized single-threaded test.
            unsafe {
                test_override::with_identity_map(arena_base, || {
                    let hv_pml4 = 1usize;
                    let hv_pdpt = 2usize;
                    let hv_pd = 3usize;
                    let hv_pt0 = 4usize; // covers 0x0000_0000..0x0020_0000
                    let sh_pml4 = 5usize;
                    let sh_pdpt = 6usize;
                    let sh_pd = 7usize;
                    let sh_pt0 = 8usize;
                    let g_pml4 = 9usize;
                    let g_pdpt = 10usize;
                    let g_pd = 11usize;
                    let g_pt = 12usize;
                    let backing_a_frame = 13usize;
                    let backing_b_frame = 14usize;

                    for f in 1..=14 {
                        map_phys::<u8>(f * PAGE_SIZE).write_bytes(0, PAGE_SIZE);
                    }

                    write_word(hv_pml4, 0, make_slat_table(hv_pdpt));
                    write_word(hv_pdpt, 0, make_slat_table(hv_pd));
                    write_word(hv_pd, 0, make_slat_table(hv_pt0));
                    // PDE[1] covers 2 MiB region 0x0020_0000..0x0040_0000 as a 2 MiB large page!
                    let large_hv_raw = 0x0020_0000u64 | LARGE_2M_HV_FLAGS;
                    let large_sh_raw = 0x0020_0000u64 | LARGE_2M_SH_FLAGS;
                    write_word(hv_pd, 1, large_hv_raw);

                    write_word(sh_pml4, 0, make_slat_table(sh_pdpt));
                    write_word(sh_pdpt, 0, make_slat_table(sh_pd));
                    write_word(sh_pd, 0, make_slat_table(sh_pt0));
                    write_word(sh_pd, 1, large_sh_raw);

                    // Identity-map guest tables and backing frames + SLAT table frames in HYPERV PT0.
                    for f in 1..=14 {
                        write_word(hv_pt0, f, make_pte_raw(f as u64, 0, RWX_PERM_BITS));
                        write_word(sh_pt0, f, make_pte_raw(f as u64, 0, RW_PERM_BITS));
                    }

                    // Guest CR3 maps:
                    // - VA 0x1000 -> backing_a_frame GPA
                    // - VA 0x2000 -> backing_b_frame GPA
                    // - VA 0x3000 -> g_pt GPA (aliases a walked guest page-table HPA!)
                    // - VA 0x4000 -> hv_pd GPA (aliases a walked HYPERV SLAT table HPA!)
                    write_word(g_pml4, 0, make_guest_table(g_pdpt));
                    write_word(g_pdpt, 0, make_guest_table(g_pd));
                    write_word(g_pd, 0, make_guest_table(g_pt));
                    write_word(
                        g_pt,
                        1,
                        ((backing_a_frame as u64) << PAGE_SHIFT) | GUEST_PTE_RW,
                    );
                    write_word(
                        g_pt,
                        2,
                        ((backing_b_frame as u64) << PAGE_SHIFT) | GUEST_PTE_RW,
                    );
                    write_word(g_pt, 3, ((g_pt as u64) << PAGE_SHIFT) | GUEST_PTE_RW);
                    write_word(g_pt, 4, ((hv_pd as u64) << PAGE_SHIFT) | GUEST_PTE_RW);

                    let hv_cr3 = Cr3((hv_pml4 as u64) << PAGE_SHIFT);
                    let sh_cr3 = Cr3((sh_pml4 as u64) << PAGE_SHIFT);
                    let guest_cr3 = Cr3((g_pml4 as u64) << PAGE_SHIFT);

                    let target_gpa: PhysAddr = 0x0020_5000; // inside 2 MiB PDE[1]
                    let ram = [PhysGuardRange::from_start_end(0x0000_1000, 0x0100_0000)];
                    let guard = PhysMemGuard {
                        heap_range: PhysGuardRange::from_start_end(
                            (reserved * PAGE_SIZE) as u64,
                            (HVA_HEAP_PAGE_COUNT * PAGE_SIZE) as u64,
                        ),
                        boot_img: PhysGuardRange::EMPTY,
                        ram_ranges: Some(&ram),
                    };

                    // 1. Backing VA aliasing a walked guest PT HPA (VA 0x3000) or walked SLAT table HPA
                    //    (VA 0x4000) MUST fail with AliasConflict and leave 2 MiB PDEs unsplit!
                    for bad_va_a in [0x3000u64, 0x4000] {
                        let resp = dual_map_set_with(
                            &HOOKS,
                            guard,
                            || panic!("walked-table alias must reject before ensure_shadow"),
                            || hv_cr3,
                            || sh_cr3,
                            |gcr3, scr3, va, walked| {
                                translate_va_with_slat_bounded_recording(gcr3, scr3, va, walked)
                            },
                            |scr3, gpa, walked| translate_slat_bounded_recording(scr3, gpa, walked),
                            |root, addr| cr3::find_split_leaf(root, addr),
                            || panic!("must not flush"),
                            || 0,
                            |_| {},
                            guest_cr3,
                            DualMapRequest {
                                target_gpa,
                                backing_a: bad_va_a,
                                backing_b: 0x2000,
                                flags: DUAL_MAP_FLAG_BACKING_VA,
                                reserved: 0,
                            },
                        );
                        assert_eq!(resp, DualMapResponse::err(DualMapStatus::AliasConflict));
                        assert_eq!(read_word(hv_pd, 1), large_hv_raw);
                        assert_eq!(read_word(sh_pd, 1), large_sh_raw);
                    }

                    // 2. Valid VA-mode DualMapSet splits the 2 MiB PDE in both roots and installs A/B.
                    let free_before = page::free_count();
                    let resp = dual_map_set_with(
                        &HOOKS,
                        guard,
                        || EnsureShadowOutcome {
                            ok: true,
                            needs_flush: false,
                        },
                        || hv_cr3,
                        || sh_cr3,
                        |gcr3, scr3, va, walked| {
                            translate_va_with_slat_bounded_recording(gcr3, scr3, va, walked)
                        },
                        |scr3, gpa, walked| translate_slat_bounded_recording(scr3, gpa, walked),
                        |root, addr| cr3::find_split_leaf(root, addr),
                        || cache::QuiesceResult {
                            fully_acked: true,
                            target_epoch: 50,
                        },
                        || 0,
                        |_| {},
                        guest_cr3,
                        DualMapRequest {
                            target_gpa,
                            backing_a: 0x1000,
                            backing_b: 0x2000,
                            flags: DUAL_MAP_FLAG_BACKING_VA,
                            reserved: 0,
                        },
                    );
                    assert_eq!(resp, DualMapResponse::ok(true, 50));
                    // 2 split PT pages + 1 slab page for HookList node.
                    assert_eq!(page::free_count(), free_before - 3);

                    // Both PDE[1] entries are now non-large 4 KiB PT pointers.
                    let hv_pde_split = read_word(hv_pd, 1);
                    let sh_pde_split = read_word(sh_pd, 1);
                    assert_ne!(hv_pde_split, large_hv_raw);
                    assert_ne!(sh_pde_split, large_sh_raw);

                    // Dual entry MUST block 2 MiB merge in BOTH HYPERV and SHADOW!
                    {
                        let state = HOOKS.read();
                        assert!(is_2mb_merge_blocked(&state, target_gpa));
                        assert!(!cr3::merge_with_state(hv_cr3, target_gpa, &state).ok);
                        assert!(!cr3::merge_with_state(sh_cr3, target_gpa, &state).ok);
                    }
                    assert_eq!(read_word(hv_pd, 1), hv_pde_split);
                    assert_eq!(read_word(sh_pd, 1), sh_pde_split);

                    // 3. DualMapRemove restores both leaves, merges both 2 MiB PDEs back, and
                    //    reclaims BOTH heap-owned retired 4 KiB split PT frames after epoch ack!
                    let free_before_rm = page::free_count();
                    let rm_resp = dual_map_remove_with(
                        &HOOKS,
                        || hv_cr3,
                        || sh_cr3,
                        |root, addr| cr3::find_split_leaf(root, addr),
                        |root, addr, state| {
                            let mut out = cr3::merge_with_state(root, addr, state);
                            if out.owned_by_heap
                                && let Some(pt_phys) = out.replaced_pt_phys
                            {
                                let ptr = mem::map_phys::<u8>(pt_phys as usize).cast_const();
                                out.owned_by_heap = page::is_freeable_page(ptr);
                            }
                            out
                        },
                        || cache::QuiesceResult {
                            fully_acked: true,
                            target_epoch: 51,
                        },
                        || 51,
                        |pt_phys| free_retired_pt_page(pt_phys),
                        target_gpa,
                    );
                    assert_eq!(rm_resp, DualMapResponse::ok(true, 51));
                    assert_eq!(read_word(hv_pd, 1), large_hv_raw);
                    assert_eq!(read_word(sh_pd, 1), large_sh_raw);
                    assert_eq!(
                        page::free_count(),
                        free_before_rm + 2,
                        "both heap-owned 4 KiB split PT frames must be reclaimed after ack"
                    );
                    assert_eq!(HOOKS.active_hook_count(), 0);
                });
            }
        };
        // SAFETY: Serialized single-threaded fixture; all allocations/state drop before teardown.
        unsafe {
            with_reserved(reserved, run);
        }
    }
}
