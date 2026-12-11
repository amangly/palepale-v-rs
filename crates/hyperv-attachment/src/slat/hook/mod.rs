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
//! - Both [`add`] and [`remove`] drop their `HOOKS.write()` guard strictly **before** calling
//!   [`cache::flush_all`] (which broadcasts cross-CPU NMIs). None of [`init`], [`add`], or
//!   [`remove`] is NMI-safe.
//! - In [`add`], the new [`HookInfo`] node is pushed onto `HookState.list` **before** mutating
//!   either `HYPERV` or `SHADOW` leaf PTEs so slab OOM fails cleanly with zero partial PTE
//!   corruption.
//! - Live leaf `SlatPte` mutations snapshot the aligned 8-byte entry once via `read_volatile`,
//!   update only the target permission/PFN fields on the local value, and publish the whole word
//!   via one aligned `AtomicU64::store(Ordering::Release)` — never forming `&` or `&mut` to live
//!   page tables.
//! - Before [`remove`] requests a 2 MiB merge via `slat::cr3::merge`, [`is_2mb_merge_blocked`]
//!   checks **all three** attachment inventories (`docs/PORTING.md` §5 #10): remaining hooks in
//!   `HookState.list`, the declared hidden heap range `(heap_gpa, heap_pages)`, and tracked
//!   arbitrary hidden pages in `HookState.hidden_pages`. Per `docs/PORTING.md` §5 #62's
//!   conservative non-reclamation rule, neither `cr3::merge` nor [`remove`] frees replaced PT
//!   pages after the unacknowledged asynchronous [`cache::flush_all`] broadcast.

pub mod cache;
mod hide;
mod info;
pub(in crate::slat) mod page_split;

pub use hide::{hide, hide_heap, init_hide};
pub(in crate::slat) use info::{HOOKS, HookInfo, HookState};

use crate::arch::{
    self, SlatPte,
    defs::{LARGE_PAGE_SHIFT, PAGE_MASK, PAGE_SHIFT, PAGE_SIZE, PagePerm, PhysAddr},
};
use crate::slat::cr3;
use crate::sync::{RwSpinLock, SpinLock};
use core::mem::{align_of, size_of};
use core::sync::atomic::{AtomicU64, Ordering};
use ia32::cr::Cr3;
use shared::boot_info::BootInfo;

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
    assert!(LARGE_PAGE_SHIFT == 21);
    assert!(LARGE_PAGE_2MB_SIZE == 0x0020_0000);
    assert!(LARGE_PAGE_2MB_MASK == 0x001F_FFFF);
    assert!(LARGE_PAGE_2MB_ALIGN_MASK == 0xFFFF_FFFF_FFE0_0000);
    assert!(size_of::<AtomicU64>() == 8 && align_of::<AtomicU64>() == 8);
    assert!(size_of::<SlatPte>() == 8 && align_of::<SlatPte>() == 8);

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
};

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
/// three attachment inventories (`docs/PORTING.md` §5 #10, #63):
/// 1. Any remaining active hook in `state.list` inside the same 2 MiB region,
/// 2. Any 4 KiB page of the declared hidden heap range `[state.heap_gpa, state.heap_pages)`
///    intersecting the same 2 MiB region (with 64-bit wrapping page arithmetic matching `hide.rs`),
/// 3. Any tracked arbitrary hidden page in `state.hidden_pages` inside the same 2 MiB region.
#[inline]
fn is_2mb_merge_blocked(state: &HookState, gpa: PhysAddr) -> bool {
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

/// Injectable core for [`ensure_shadow`] (`hook.cpp:30-43`, `docs/PORTING.md` §4, §5 #35, #63).
///
/// Acquires `shadow_mtx` (Lock Level 1), checks `read_shadow().raw() != 0`, and if unpublished
/// invokes `init_shadow()`. If `!ok || read_shadow().raw() == 0`, returns `false`; otherwise
/// invokes `hide_heap_fn()` while `shadow_mtx` remains held, then releases `shadow_mtx` before
/// returning.
fn ensure_shadow_with<FShadow, FInitShadow, FHideHeap>(
    shadow_mtx: &SpinLock<()>,
    mut read_shadow: FShadow,
    init_shadow: FInitShadow,
    hide_heap_fn: FHideHeap,
) -> bool
where
    FShadow: FnMut() -> Cr3,
    FInitShadow: FnOnce() -> bool,
    FHideHeap: FnOnce() -> bool,
{
    let _guard = shadow_mtx.lock();

    if read_shadow().raw() != 0 {
        return true;
    }

    let ok = init_shadow();
    if !ok || read_shadow().raw() == 0 {
        return false;
    }

    hide_heap_fn()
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
unsafe fn ensure_shadow() -> bool {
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

/// Injectable core for [`add`] (`hook.cpp:51-79`, `docs/PORTING.md` §4, §5 #11, #36, #37, #63).
///
/// Invokes `ensure_shadow_fn()` strictly before acquiring `hooks.write()` (preserving Lock Level 1
/// -> released -> Lock Level 2 ordering). Under `hooks.write()`, resolves both leaf PTEs,
/// snapshots both entries by value, records `HookInfo` in `state.list` BEFORE mutating either PTE
/// (returning `false` with both PTEs untouched on slab OOM), commits `PagePerm::RW` on `orig_pte`
/// and `(shadow_hpa >> PAGE_SHIFT, PagePerm::RWX)` on `shadow_pte` via aligned `AtomicU64`
/// `Release` stores, drops `hooks.write()`, and finally calls `flush_all()`.
///
/// # Safety
/// - Caller must not already hold `hooks` or any lock at level `>= 3`, and must not execute in
///   NMI context.
/// - Whenever `find_leaf` returns a non-null `*mut SlatPte`, that pointer must be 8-byte-aligned,
///   live, initialized, and exclusively software-owned with compatible raw read/write provenance
///   (and the two leaf slots for `HYPERV` and `SHADOW` must be distinct), upholding the §5 #11 /
///   #36 / #37 live-leaf snapshot and atomic `Release` publication boundaries.
#[allow(clippy::too_many_arguments)]
#[must_use]
unsafe fn add_with<FEnsure, FHyperv, FShadow, FFindLeaf, FFlush>(
    hooks: &RwSpinLock<HookState>,
    ensure_shadow_fn: FEnsure,
    read_hyperv: FHyperv,
    read_shadow: FShadow,
    mut find_leaf: FFindLeaf,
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
    if !ensure_shadow_fn() {
        return false;
    }

    {
        let mut state = hooks.write();

        let hyperv_cr3 = read_hyperv();
        let orig_pte = find_leaf(hyperv_cr3, gpa);
        if orig_pte.is_null() {
            return false;
        }

        let shadow_cr3 = read_shadow();
        let shadow_pte = find_leaf(shadow_cr3, gpa);
        if shadow_pte.is_null() {
            return false;
        }

        // SAFETY: Both `orig_pte` and `shadow_pte` are non-null, 8-byte-aligned, live,
        // initialized, and exclusively software-owned with compatible raw read/write provenance;
        // snapshot by value via volatile load without forming `&` or `&mut` to live page-table
        // memory (`docs/PORTING.md` §5 #11, #36).
        let mut orig_entry = unsafe { orig_pte.read_volatile() };
        let mut shadow_entry = unsafe { shadow_pte.read_volatile() };

        let original_hpa = orig_entry.page_frame_number() << PAGE_SHIFT;

        // Push metadata BEFORE mutating either PTE so slab OOM fails cleanly with both PTEs
        // untouched (`docs/PORTING.md` §5 #63).
        if state
            .list
            .push_front(HookInfo {
                gpa,
                original_hpa,
                shadow_hpa,
            })
            .is_err()
        {
            return false;
        }

        arch::slat_set_perm(&mut orig_entry, PagePerm::RW);
        // SAFETY: Caller upholds aligned `AtomicU64` `Release` live-leaf publication preconditions
        // on `orig_pte` (`docs/PORTING.md` §5 #11, #37).
        unsafe { store_pte_release(orig_pte, orig_entry) };

        shadow_entry.set_page_frame_number(shadow_hpa >> PAGE_SHIFT);
        arch::slat_set_perm(&mut shadow_entry, PagePerm::RWX);
        // SAFETY: Caller upholds aligned `AtomicU64` `Release` live-leaf publication preconditions
        // on `shadow_pte` (`docs/PORTING.md` §5 #11, #37).
        unsafe { store_pte_release(shadow_pte, shadow_entry) };
    }

    flush_all();
    true
}

/// Injectable core for [`remove`] (`hook.cpp:81-118`, `docs/PORTING.md` §4, §5 #10, #11, #62, #63).
///
/// Under `hooks.write()`, removes every entry in `state.list` with exact `entry.gpa == gpa`,
/// restoring `orig_pte` (`PagePerm::RWX`) and `shadow_pte` (`entry.original_hpa >> PAGE_SHIFT`,
/// `PagePerm::RWX`) via aligned `AtomicU64` `Release` stores. When at least one entry was removed
/// and [`is_2mb_merge_blocked`] reports all three inventories clear for `gpa`'s 2 MiB region,
/// invokes `merge_fn` on `HYPERV` and `SHADOW` (without freeing replaced PT pages, per §5 #62).
/// Drops `hooks.write()` strictly before invoking `flush_all()` when `found` is `true`.
///
/// # Safety
/// - Caller must not already hold `hooks` or any lock at level `>= 3`, and must not execute in
///   NMI context.
/// - Whenever `find_leaf` returns a non-null `*mut SlatPte`, that pointer must be 8-byte-aligned,
///   live, initialized, and exclusively software-owned with compatible raw read/write provenance,
///   upholding the §5 #11 / #36 / #37 live-leaf snapshot and atomic `Release` publication
///   boundaries.
#[must_use]
unsafe fn remove_with<FHyperv, FShadow, FFindLeaf, FMerge, FFlush>(
    hooks: &RwSpinLock<HookState>,
    mut read_hyperv: FHyperv,
    mut read_shadow: FShadow,
    mut find_leaf: FFindLeaf,
    mut merge_fn: FMerge,
    flush_all: FFlush,
    gpa: PhysAddr,
) -> bool
where
    FHyperv: FnMut() -> Cr3,
    FShadow: FnMut() -> Cr3,
    FFindLeaf: FnMut(Cr3, PhysAddr) -> *mut SlatPte,
    FMerge: FnMut(Cr3, PhysAddr),
    FFlush: FnOnce(),
{
    let mut found = false;

    {
        let mut state = hooks.write();

        state.list.remove_if(|entry| {
            if entry.gpa != gpa {
                return false;
            }

            found = true;

            let hyperv_cr3 = read_hyperv();
            let orig_pte = find_leaf(hyperv_cr3, gpa);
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
            let shadow_pte = find_leaf(shadow_cr3, gpa);
            if !shadow_pte.is_null() {
                // SAFETY: `shadow_pte` is non-null, 8-byte-aligned, live, initialized, and
                // exclusively software-owned with compatible raw read/write provenance
                // (`docs/PORTING.md` §5 #11, #36, #37).
                let mut shadow_entry = unsafe { shadow_pte.read_volatile() };
                shadow_entry.set_page_frame_number(entry.original_hpa >> PAGE_SHIFT);
                arch::slat_set_perm(&mut shadow_entry, PagePerm::RWX);
                // SAFETY: Caller upholds aligned `AtomicU64` `Release` live-leaf publication
                // preconditions on `shadow_pte` (`docs/PORTING.md` §5 #11, #37).
                unsafe { store_pte_release(shadow_pte, shadow_entry) };
            }

            true
        });

        if found && !is_2mb_merge_blocked(&state, gpa) {
            let hyperv_cr3 = read_hyperv();
            merge_fn(hyperv_cr3, gpa);
            let shadow_cr3 = read_shadow();
            merge_fn(shadow_cr3, gpa);
        }
    }

    if found {
        flush_all();
    }

    found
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

/// Installs a SLAT shadow hook at guest physical address `gpa` redirecting execute fetches in
/// `slat::cr3::SHADOW` to `shadow_hpa` (`hook.cpp:51-79`, `docs/PORTING.md` §5 #63).
///
/// Lazily constructs `slat::cr3::SHADOW` and hides the attachment heap on first use under
/// [`SHADOW_MTX`] (Lock Level 1), releases [`SHADOW_MTX`], then acquires [`HOOKS`] write lock
/// (Lock Level 2), splits/locates leaf PTEs in both `HYPERV` and `SHADOW`, records [`HookInfo`]
/// before mutating either PTE (so slab OOM returns `false` with both PTEs untouched), commits
/// `PagePerm::RW` on `HYPERV` and `(shadow_hpa >> PAGE_SHIFT, PagePerm::RWX)` on `SHADOW` via
/// aligned `AtomicU64` `Release` stores, drops `HOOKS`, and broadcasts [`cache::flush_all`].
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
/// - Caller must uphold every precondition of [`cr3::init_shadow`], [`hide_heap`],
///   [`cr3::find_split_leaf`], live leaf-PTE atomic `Release` publication (`docs/PORTING.md`
///   §5 #11, #35, #36, #37, #39), and [`cache::flush_all`] (Ring -1 VMX root / SVM host context
///   after `vcpu::init`, `arch::init`, and `intr::nmi::init` with valid `GS` and APIC state).
#[must_use]
pub unsafe fn add(gpa: PhysAddr, shadow_hpa: PhysAddr) -> bool {
    // SAFETY: Caller upholds all non-NMI, lock-hierarchy, `cr3::init()` happens-before,
    // `init_shadow`/`hide_heap`/`find_split_leaf`, live-leaf atomic `Release` publication
    // (§5 #11/#36/#37), and `cache::flush_all` Ring -1 / vCPU / APIC preconditions.
    unsafe {
        add_with(
            &HOOKS,
            || {
                // SAFETY: Neither `SHADOW_MTX` nor `HOOKS` is held; caller upholds all
                // `ensure_shadow` preconditions.
                ensure_shadow()
            },
            cr3::hyperv,
            cr3::shadow,
            |root, addr| {
                // SAFETY: `HOOKS.write()` is held exclusively (Lock Level 2); caller upholds all
                // `cr3::find_split_leaf` live-table, allocator, and §5 #11/#36/#37 preconditions.
                cr3::find_split_leaf(root, addr)
            },
            || {
                // SAFETY: `HOOKS.write()` has been dropped; caller upholds `cache::flush_all`
                // Ring -1, vCPU, and APIC preconditions.
                cache::flush_all()
            },
            gpa,
            shadow_hpa,
        )
    }
}

/// Removes all SLAT shadow hooks matching exact `gpa`, restores `HYPERV` (`PagePerm::RWX`) and
/// `SHADOW` (`entry.original_hpa >> PAGE_SHIFT`, `PagePerm::RWX`) leaf PTEs, optionally merges
/// the enclosing 2 MiB region when unblocked across all three inventories, drops [`HOOKS`], and
/// broadcasts [`cache::flush_all`] when at least one hook was removed (`hook.cpp:81-118`,
/// `docs/PORTING.md` §5 #10, #62, #63).
///
/// Per `docs/PORTING.md` §5 #62's conservative non-reclamation rule, replaced PT pages reported by
/// `cr3::merge` are intentionally not freed after the unacknowledged asynchronous NMI flush
/// broadcast.
///
/// # Concurrency & Lock Order (`docs/PORTING.md` §4, §5 #63)
/// - Must **never** be called from NMI context.
/// - Caller must **not** hold [`HOOKS`] (Lock Level 2) or any lock at level `>= 3`
///   (`logs::STATE`, `slab::BUCKETS`, `page::PAGE_MTX`).
///
/// # Safety
/// - `slat::cr3::init()` must have completed (happens-before this call), and whenever a matching
///   hook exists in `HOOKS`, `slat::cr3::shadow()` must hold the live published shadow SLAT root.
/// - Caller must uphold every precondition of [`cr3::find_split_leaf`], `cr3::merge`, live
///   leaf-PTE atomic `Release` publication (`docs/PORTING.md` §5 #10, #11, #36, #37, #62), and
///   [`cache::flush_all`] (Ring -1 VMX root / SVM host context after `vcpu::init`, `arch::init`,
///   and `intr::nmi::init` with valid `GS` and APIC state).
#[must_use]
pub unsafe fn remove(gpa: PhysAddr) -> bool {
    // SAFETY: Caller upholds all non-NMI, lock-hierarchy, `cr3::init()`/`init_shadow()`
    // happens-before, `find_split_leaf`/`merge`, live-leaf atomic `Release` publication
    // (§5 #10/#11/#36/#37/#62), and `cache::flush_all` Ring -1 / vCPU / APIC preconditions.
    unsafe {
        remove_with(
            &HOOKS,
            cr3::hyperv,
            cr3::shadow,
            |root, addr| {
                // SAFETY: `HOOKS.write()` is held exclusively (Lock Level 2); caller upholds all
                // `cr3::find_split_leaf` live-table, allocator, and §5 #11/#36/#37 preconditions.
                cr3::find_split_leaf(root, addr)
            },
            |root, addr| {
                // SAFETY: `HOOKS.write()` is held exclusively (Lock Level 2); caller upholds all
                // `cr3::merge` live-table and §5 #10/#11/#36/#62 preconditions. The returned
                // `MergeOutcome` is intentionally discarded without calling `page::free` per
                // §5 #62's conservative non-reclamation rule.
                let _ = cr3::merge(root, addr);
            },
            || {
                // SAFETY: `HOOKS.write()` has been dropped; caller upholds `cache::flush_all`
                // Ring -1, vCPU, and APIC preconditions.
                cache::flush_all()
            },
            gpa,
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
    const PERM_BITS_MASK: u64 = 0x0000_0000_0000_0007;
    #[cfg(feature = "intel")]
    const RW_PERM_BITS: u64 = 0x0000_0000_0000_0003; // R=1, W=1, X=0
    #[cfg(feature = "intel")]
    const RWX_PERM_BITS: u64 = 0x0000_0000_0000_0007; // R=1, W=1, X=1
    #[cfg(feature = "intel")]
    const ORIG_DIRTY_ATTRS: u64 = 0xA50A_0000_0000_0778;
    #[cfg(feature = "intel")]
    const SHADOW_DIRTY_ATTRS: u64 = 0x9205_0000_0000_0530;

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

    fn is_hooks_write_locked(hooks: &RwSpinLock<HookState>) -> bool {
        // Probe read and write in separate scopes so a temporary guard never masks the peer check
        // (`docs/PORTING.md` §5 #26).
        let can_read = { hooks.try_read().is_some() };
        let can_write = { hooks.try_write().is_some() };
        !can_read && !can_write
    }

    fn is_hooks_unlocked(hooks: &RwSpinLock<HookState>) -> bool {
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
            let add_fn: unsafe fn(PhysAddr, PhysAddr) -> bool = add;
            let remove_fn: unsafe fn(PhysAddr) -> bool = remove;

            let init_ptr = core::hint::black_box(init_fn as *const ());
            let add_ptr = core::hint::black_box(add_fn as *const ());
            let remove_ptr = core::hint::black_box(remove_fn as *const ());

            assert!(!init_ptr.is_null());
            assert!(!add_ptr.is_null());
            assert!(!remove_ptr.is_null());
            assert_ne!(init_ptr, add_ptr);
            assert_ne!(init_ptr, remove_ptr);
            assert_ne!(add_ptr, remove_ptr);
        }
    }

    #[test]
    fn ensure_shadow_lock_serialization_fast_path_and_failure_paths() {
        let mtx = SpinLock::new(());

        // 1. Fast path: already-published SHADOW returns true without calling init_shadow/hide_heap.
        let events = RefCell::new(Vec::new());
        let ok = ensure_shadow_with(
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
                true
            },
        );
        assert!(ok);
        assert_eq!(events.borrow().as_slice(), &["read_shadow"]);
        assert!(mtx.try_lock().is_some(), "SHADOW_MTX must unlock on return");

        // 2. init_shadow returns false -> returns false without calling hide_heap, unlocks mtx.
        events.borrow_mut().clear();
        let shadow_val = Cell::new(0u64);
        let ok = ensure_shadow_with(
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
                true
            },
        );
        assert!(!ok);
        assert_eq!(
            events.borrow().as_slice(),
            &["read_shadow", "init_shadow_fail"]
        );
        assert!(mtx.try_lock().is_some());

        // 3. init_shadow returns true but leaves SHADOW == 0 -> defensive recheck returns false.
        events.borrow_mut().clear();
        let ok = ensure_shadow_with(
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
                true
            },
        );
        assert!(!ok);
        assert_eq!(
            events.borrow().as_slice(),
            &["read_shadow", "init_shadow_zero", "read_shadow"]
        );
        assert!(mtx.try_lock().is_some());

        // 4. init_shadow publishes SHADOW != 0, hide_heap fails -> returns false, unlocks mtx.
        events.borrow_mut().clear();
        shadow_val.set(0);
        let ok = ensure_shadow_with(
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
                false
            },
        );
        assert!(!ok);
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

        // 5. Happy path: init_shadow publishes SHADOW != 0, hide_heap succeeds -> returns true.
        events.borrow_mut().clear();
        shadow_val.set(0);
        let ok = ensure_shadow_with(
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
                true
            },
        );
        assert!(ok);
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
                }),
                Ok(())
            );
            assert_eq!(
                state.list.push_front(HookInfo {
                    gpa: 0x0081_2345, // unaligned GPA inside region 0x0080_0000
                    original_hpa: 0x0081_2000,
                    shadow_hpa: 0x0091_2000,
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
            const SHADOW_PFN: u64 = 0x0003_4567_89AB;
            const SHADOW_HPA: PhysAddr = (SHADOW_PFN << PAGE_SHIFT) | 0x789;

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
                                true
                            },
                        );
                        events.borrow_mut().push("ensure_shadow");
                        ensured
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

        // 2. Single usable page (128 `Node` slots): fill all 128 slots, then verify the 129th
        // `add_with` hits OOM with PTEs untouched and prior 128 entries preserved.
        let run_full_bucket_oom = || {
            assert_hooks_clean();
            assert_eq!(page::free_count(), 1);
            let _reset = HooksResetGuard;

            const SLOTS_PER_NODE_PAGE: usize = PAGE_SIZE / 32;
            {
                let mut state = HOOKS.write();
                for i in 0..SLOTS_PER_NODE_PAGE {
                    assert_eq!(
                        state.list.push_front(HookInfo {
                            gpa: 0x0100_0000 + (i as u64) * (PAGE_SIZE as u64),
                            original_hpa: 0x0200_0000 + (i as u64) * (PAGE_SIZE as u64),
                            shadow_hpa: 0x0300_0000 + (i as u64) * (PAGE_SIZE as u64),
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
                    |_, _| panic!("miss must not merge"),
                    || panic!("miss must not flush"),
                    0x0040_0000,
                )
            };
            assert!(!miss);
            assert!(is_hooks_unlocked(&HOOKS));

            // Case B: single hook (including valid physical frame 0!) -> add then remove restores
            // RWX + original_hpa (PFN 0), merges both HV and SH under HOOKS.write(), drops HOOKS
            // strictly before flush_all.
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
                    |root, addr| {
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
                make_pte_raw(0, SHADOW_DIRTY_ATTRS, RWX_PERM_BITS)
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
                    |root, addr| sib_merges.borrow_mut().push((root.raw(), addr)),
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
                make_pte_raw(PFN_SIB_1, SHADOW_DIRTY_ATTRS, RWX_PERM_BITS)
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
                    |root, addr| sib_merges.borrow_mut().push((root.raw(), addr)),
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
                    |root, addr| heap_merges.borrow_mut().push((root.raw(), addr)),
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
                    |root, addr| heap_merges.borrow_mut().push((root.raw(), addr)),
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
                    |root, addr| hidden_merges.borrow_mut().push((root.raw(), addr)),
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
                    |root, addr| hidden_merges.borrow_mut().push((root.raw(), addr)),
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
    fn remove_with_handles_duplicate_gpa_entries_and_null_leaf_tolerance() {
        let run = || {
            assert_hooks_clean();
            let _reset = HooksResetGuard;

            const HV_CR3: Cr3 = Cr3(0x0001_001E);
            const SH_CR3: Cr3 = Cr3(0x0002_001E);
            const DUP_GPA: PhysAddr = 0x0100_3000;
            const OTHER_GPA: PhysAddr = 0x0120_3000;
            const OLD_ORIG_PFN: u64 = 0x0000_0007_1111;
            const NEW_ORIG_PFN: u64 = 0x0000_0007_2222;

            {
                let mut state = HOOKS.write();
                // Older entry first, newer entry pushed on top (LIFO).
                assert_eq!(
                    state.list.push_front(HookInfo {
                        gpa: DUP_GPA,
                        original_hpa: OLD_ORIG_PFN << PAGE_SHIFT,
                        shadow_hpa: 0x0000_0008_1111_0000,
                    }),
                    Ok(())
                );
                assert_eq!(
                    state.list.push_front(HookInfo {
                        gpa: OTHER_GPA,
                        original_hpa: 0x0000_0007_3333 << PAGE_SHIFT,
                        shadow_hpa: 0x0000_0008_3333_0000,
                    }),
                    Ok(())
                );
                assert_eq!(
                    state.list.push_front(HookInfo {
                        gpa: DUP_GPA,
                        original_hpa: NEW_ORIG_PFN << PAGE_SHIFT,
                        shadow_hpa: 0x0000_0008_2222_0000,
                    }),
                    Ok(())
                );
            }

            let orig_pte = MockPte::new(make_pte_raw(OLD_ORIG_PFN, ORIG_DIRTY_ATTRS, RW_PERM_BITS));
            let sh_pte = MockPte::new(make_pte_raw(0x8_2222, SHADOW_DIRTY_ATTRS, RWX_PERM_BITS));
            let observed_shadow_pfns = RefCell::new(Vec::new());
            let merges = RefCell::new(Vec::new());
            let flushes = Cell::new(0usize);

            // SAFETY: Both `MockPte` cells are live, aligned, initialized, and exclusively owned.
            let removed = unsafe {
                remove_with(
                    &HOOKS,
                    || HV_CR3,
                    || SH_CR3,
                    |root, addr| {
                        assert_eq!(addr, DUP_GPA);
                        if root.raw() == HV_CR3.raw() {
                            orig_pte.as_ptr()
                        } else {
                            // Capture previous shadow PFN before this entry overwrites it.
                            observed_shadow_pfns.borrow_mut().push(
                                (sh_pte.load_raw() & MASK_4K_PFN_IN_RAW) >> PAGE_SHIFT,
                            );
                            sh_pte.as_ptr()
                        }
                    },
                    |root, addr| merges.borrow_mut().push((root.raw(), addr)),
                    || {
                        assert!(HOOKS.try_write().is_some());
                        flushes.set(flushes.get() + 1);
                    },
                    DUP_GPA,
                )
            };
            assert!(removed);
            // LIFO order visits newer entry (`NEW_ORIG_PFN`) first, then older (`OLD_ORIG_PFN`)
            // last, so `sh_pte` ends with the earliest `OLD_ORIG_PFN`.
            assert_eq!(
                observed_shadow_pfns.borrow().as_slice(),
                &[0x8_2222, NEW_ORIG_PFN]
            );
            assert_eq!(
                orig_pte.load_raw(),
                make_pte_raw(OLD_ORIG_PFN, ORIG_DIRTY_ATTRS, RWX_PERM_BITS)
            );
            assert_eq!(
                sh_pte.load_raw(),
                make_pte_raw(OLD_ORIG_PFN, SHADOW_DIRTY_ATTRS, RWX_PERM_BITS)
            );
            assert_eq!(
                merges.borrow().as_slice(),
                &[(HV_CR3.raw(), DUP_GPA), (SH_CR3.raw(), DUP_GPA)]
            );
            assert_eq!(flushes.get(), 1);
            {
                let state = HOOKS.read();
                let remaining: Vec<PhysAddr> = state.list.iter().map(|e| e.gpa).collect();
                assert_eq!(remaining, [OTHER_GPA]);
            }

            // Null-leaf tolerance: when `find_leaf(HV_CR3)` returns null, `remove_with` still
            // removes the matching entry, restores `SH_CR3`, merges, and flushes after unlock.
            let sh_other = MockPte::new(make_pte_raw(0x8_3333, SHADOW_DIRTY_ATTRS, RW_PERM_BITS));
            let merges_null = RefCell::new(Vec::new());
            let flushes_null = Cell::new(0usize);
            // SAFETY: `sh_other` is live, aligned, initialized, and exclusively owned; `HV_CR3`
            // returns null and is not dereferenced.
            let removed_other = unsafe {
                remove_with(
                    &HOOKS,
                    || HV_CR3,
                    || SH_CR3,
                    |root, _| {
                        if root.raw() == HV_CR3.raw() {
                            ptr::null_mut()
                        } else {
                            sh_other.as_ptr()
                        }
                    },
                    |root, addr| merges_null.borrow_mut().push((root.raw(), addr)),
                    || {
                        assert!(HOOKS.try_write().is_some());
                        flushes_null.set(flushes_null.get() + 1);
                    },
                    OTHER_GPA,
                )
            };
            assert!(removed_other);
            assert_eq!(
                sh_other.load_raw(),
                make_pte_raw(0x7_3333, SHADOW_DIRTY_ATTRS, RWX_PERM_BITS)
            );
            assert_eq!(
                merges_null.borrow().as_slice(),
                &[(HV_CR3.raw(), OTHER_GPA), (SH_CR3.raw(), OTHER_GPA)]
            );
            assert_eq!(flushes_null.get(), 1);
            assert!(HOOKS.read().list.is_empty());
            assert!(is_hooks_unlocked(&HOOKS));
        };
        // SAFETY: Serialized single-threaded fixture; all state resets before teardown.
        unsafe {
            with_heap(run);
        }
    }
}
