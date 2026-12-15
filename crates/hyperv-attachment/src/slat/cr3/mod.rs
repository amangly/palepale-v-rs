//! Hyper-V and shadow SLAT root pointers (`EPTP` on Intel, `nested_cr3` on AMD).
//!
//! Reference sources:
//! - `reference-hyper-reV/hyperv-attachment/src/slat/cr3/cr3.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/slat/cr3/cr3.cpp`
//!
//! # Publication, Ownership, Lock Hierarchy, & Snapshot Stability (`docs/PORTING.md` §4, §5 #6, #35, #36)
//!
//! - Root atomics (`HYPERV`, `SHADOW`) are module-private `AtomicU64` values accessed through
//!   lock-free, allocation-free, NMI-safe `Ordering::Acquire` getters ([`hyperv`], [`shadow`])
//!   and controlled `Ordering::Release` initializers ([`init`], [`init_shadow`]).
//! - [`init`] executes once during BSP first-VMEXIT setup (`vmexit::first::handle`), forwarding
//!   all [`crate::arch::slat_cr3`] hardware preconditions and publishing `HYPERV` with `Release`.
//!   Completion of [`init`] is an explicit caller-ordering obligation; a physical root frame of
//!   `0` (including AMD raw `Cr3(0)`) is a valid input and is not rejected.
//! - [`init_shadow`] executes outside NMI context while the caller holds `slat::hook::SHADOW_MTX`
//!   (Lock Level 1). `SHADOW_MTX` serializes attachment initialization **only**; it does **not**
//!   quiesce Hyper-V, peer processors, or hardware page-table walkers. [`init_shadow`] acquires
//!   no SLAT locks itself, reaching only `PAGE_MTX` (Lock Level 5) via
//!   `mem::alloc::page::{alloc, free}`.
//! - On allocation or validation failure, [`init_shadow`] releases every newly allocated page,
//!   leaves `SHADOW` untouched at `0`, and returns `false` so callers (`ensure_shadow`) can
//!   preserve their lock/check/init/recheck flow and retry later.

pub mod deep_copy;
pub mod split;

pub use deep_copy::deep_copy;
pub use split::{MergeOutcome, find_split_leaf, merge};
pub(in crate::slat) use split::merge_with_state;

use crate::arch::{
    SlatPml4e,
    defs::{PAGE_SHIFT, PAGE_SIZE},
};
use crate::mem::{self, alloc::page};
use core::mem::{align_of, size_of};
use core::sync::atomic::{AtomicU64, Ordering};
use ia32::cr::Cr3;

/// Cached original Hyper-V SLAT root pointer (`EPTP` / `nested_cr3`).
///
/// Module-private; published once by [`init`] with `Ordering::Release` and read via [`hyperv`]
/// with `Ordering::Acquire`.
static HYPERV: AtomicU64 = AtomicU64::new(0);

/// Cached shadow SLAT root pointer (`EPTP` / `nested_cr3`), or `0` while unpublished.
///
/// Module-private; published once after complete tree construction by [`init_shadow`] with
/// `Ordering::Release` under the caller's `SHADOW_MTX`, and read via [`shadow`] with
/// `Ordering::Acquire`.
static SHADOW: AtomicU64 = AtomicU64::new(0);

const _: () = {
    assert!(size_of::<Cr3>() == 8);
    assert!(align_of::<Cr3>() == 8);
    assert!(PAGE_SHIFT == 12);
    assert!(PAGE_SIZE == 0x1000);
    assert!(Cr3::new().raw() == 0);

    // Independently pin `Cr3` root PFN `[47:12]` replacement preserving every metadata bit
    // outside `[47:12]` (explicitly including `[51:48]`, `[63:52]`, and `[11:0]`).
    let mut probe = Cr3(0xffff_0000_0000_0fff);
    assert!(probe.address_of_page_directory() == 0);
    probe.set_address_of_page_directory(0x000a_55a5_5aa5);
    assert!(probe.raw() == 0xffff_a55a_55aa_5fff);
    assert!(probe.address_of_page_directory() == 0x000a_55a5_5aa5);

    let mut cleared = Cr3(0xa55a_ffff_ffff_f5a5);
    assert!(cleared.address_of_page_directory() == 0x000f_ffff_ffff);
    cleared.set_address_of_page_directory(0);
    assert!(cleared.raw() == 0xa55a_0000_0000_05a5);
    assert!(cleared.address_of_page_directory() == 0);

    // Isolate `[51:48]` from `[47:12]` and pin 36-bit setter truncation at bit 36.
    let mut hi_48_51 = Cr3(0x000f_0000_0000_0000);
    assert!(hi_48_51.address_of_page_directory() == 0);
    hi_48_51.set_address_of_page_directory(0x000f_ffff_ffff);
    assert!(hi_48_51.raw() == 0x000f_ffff_ffff_f000);
    assert!(hi_48_51.address_of_page_directory() == 0x000f_ffff_ffff);

    let mut trunc = Cr3(0x0005_0000_0000_0000);
    trunc.set_address_of_page_directory(1u64 << 36);
    assert!(trunc.raw() == 0x0005_0000_0000_0000);
    assert!(trunc.address_of_page_directory() == 0);
};

/// Returns the cached Hyper-V SLAT root pointer (`EPTP` on Intel, `nested_cr3` on AMD).
///
/// Lock-free and allocation-free (NMI-safe). Performs an `Ordering::Acquire` load.
/// Callers must ensure [`init`] happened-before relying on this value; raw `0` can be a valid
/// AMD `nested_cr3` and does not indicate an uninitialized root.
#[must_use]
#[inline]
pub fn hyperv() -> Cr3 {
    Cr3::from_raw(HYPERV.load(Ordering::Acquire))
}

/// Returns the cached shadow SLAT root pointer, or `Cr3(0)` if shadow construction has not been
/// published yet.
///
/// Lock-free and allocation-free (NMI-safe). Performs an `Ordering::Acquire` load.
#[must_use]
#[inline]
pub fn shadow() -> Cr3 {
    Cr3::from_raw(SHADOW.load(Ordering::Acquire))
}

/// Internal write-once publication helper for `HYPERV`.
///
/// # Safety
/// Must execute at most once before any [`init_shadow`] or reader relying on [`hyperv`], with
/// no concurrent writers to `HYPERV`, and `root` must encode the live Hyper-V SLAT root.
#[inline]
unsafe fn init_from(root: Cr3) {
    HYPERV.store(root.raw(), Ordering::Release);
}

/// Captures the active Hyper-V SLAT root pointer via [`crate::arch::slat_cr3`] and publishes
/// it to `HYPERV` with `Ordering::Release`.
///
/// Mirrors `slat::cr3::init` in `reference-hyper-reV/hyperv-attachment/src/slat/cr3/cr3.cpp`.
///
/// # Safety
/// - Caller must execute in Ring -1 VMX root / SVM host VMEXIT context strictly after
///   [`crate::arch::init`] has completed (forwarding all [`crate::arch::slat_cr3`] hardware
///   preconditions).
/// - Write-once initialization: must execute once during BSP first-VMEXIT setup
///   (`vmexit::first::handle`) strictly before any [`init_shadow`] call or reader relying on
///   [`hyperv`], with no concurrent writers to `HYPERV`.
#[inline]
pub unsafe fn init() {
    // SAFETY: Caller upholds `arch::slat_cr3` Ring -1 and post-`arch::init` preconditions.
    let root = unsafe { crate::arch::slat_cr3() };
    // SAFETY: Caller upholds write-once BSP initialization ordering.
    unsafe { init_from(root) };
}

/// Constructs an independent shadow SLAT tree from `HYPERV` (with Execute cleared on present
/// 4 KiB / 2 MiB / 1 GiB leaves) and publishes the completed root to `SHADOW` with
/// `Ordering::Release`.
///
/// Mirrors `slat::cr3::init_shadow` in
/// `reference-hyper-reV/hyperv-attachment/src/slat/cr3/cr3.cpp`, extended with transactional
/// allocation-failure rollback (`docs/PORTING.md` §5 #35).
///
/// Returns `true` if `SHADOW` is published (either already nonzero on entry without replacement,
/// or newly built and published by this call). Returns `false` on allocation or validation
/// failure after releasing every newly allocated page and leaving `SHADOW` at `0`.
///
/// # Concurrency & Lock Order
/// - Must **never** be called from NMI context (acquires `PAGE_MTX` at Lock Level 5 via
///   `mem::alloc::page::{alloc, free}`).
/// - Acquires no SLAT locks itself; callers serialize initialization under
///   `slat::hook::SHADOW_MTX` (Lock Level 1 -> Lock Level 5). `SHADOW_MTX` serializes attachment
///   initialization **only**; it does **not** quiesce Hyper-V, peer processors, or hardware
///   page-table walkers.
///
/// # Safety
/// - [`init`] must have completed (happens-before this call) so `HYPERV` holds a valid, live,
///   identity-mapped 4-level SLAT root of the active architecture (`Arch`). Completion of
///   [`init`] is an explicit caller-ordering obligation and is not inferred from `HYPERV != 0`
///   (physical root frame `0` and AMD raw `Cr3(0)` are valid inputs).
/// - Callers must serialize concurrent calls to [`init_shadow`] (single-writer protocol under
///   `slat::hook::SHADOW_MTX`).
/// - Every present non-large table reachable from `HYPERV` must remain live, initialized,
///   4 KiB-aligned (so every entry is 8-byte aligned), identity-mapped, disjoint from all pages
///   returned by `mem::alloc::page::alloc`, and structurally/software-stable for the duration of
///   the call: no software writer, relocation, reclamation or free, PFN/presence/large-page/
///   permission change, or conflicting Rust reference / Rust data race is permitted during
///   copying.
/// - Hardware-only Accessed/Dirty (A/D) updates by x86-64 page-table walkers are permitted only
///   under the explicit x86-64 boundary assumption (`docs/PORTING.md` §5 #36): each 8-byte-aligned
///   source word resides in suitable page-table RAM and is fetched and consumed once as a
///   single-copy-atomic 64-bit snapshot with only architectural A/D bits varying. No coherent
///   whole-tree A/D snapshot or preservation of the latest A/D state is promised, `read_volatile`
///   is neither portable atomic synchronization nor permission for concurrent Rust software
///   writes, and actual instruction lowering and live hardware/caller satisfaction remain
///   separate Tier-4/Tier-5 obligations.
/// - `mem::alloc::page` must be initialized with an identity-mapped arena whose pages carry
///   valid provenance for [`crate::mem::pfn_for_map`] / [`crate::mem::map_phys`] round-trips.
#[must_use]
pub unsafe fn init_shadow() -> bool {
    if SHADOW.load(Ordering::Acquire) != 0 {
        return true;
    }

    let hv = hyperv();
    let src_pa = (hv.address_of_page_directory() << PAGE_SHIFT) as usize;
    let src_pml4 = mem::map_phys::<SlatPml4e>(src_pa).cast_const();
    if src_pml4.is_null() || !src_pml4.addr().is_multiple_of(PAGE_SIZE) {
        return false;
    }

    let Some(dest_page) = page::alloc(1) else {
        return false;
    };
    let dest_pfn = mem::pfn_for_map(dest_page.as_ptr());

    let mut sh = hv;
    sh.set_address_of_page_directory(dest_pfn);
    if !deep_copy::pfn_fits_4k(dest_pfn) || sh.raw() == 0 {
        // SAFETY: `dest_page` is exclusively owned, unpublished, and from `page::alloc(1)`.
        unsafe { page::free(dest_page.as_ptr(), 1) };
        return false;
    }

    let dest_pml4 = dest_page.as_ptr().cast::<SlatPml4e>();
    // SAFETY: `src_pml4` is the caller-guaranteed live, initialized, structurally/software-stable
    // 4-level SLAT root (with hardware-only A/D variation admitted only under §5 #36); `dest_pml4`
    // is a freshly zeroed, exclusively owned, 4 KiB-aligned page disjoint from the source table
    // graph; allocator pages are disjoint from the source table graph.
    if !unsafe { deep_copy::deep_copy(src_pml4, dest_pml4) } {
        // `deep_copy` already freed every child page it allocated and restored `dest_pml4` to 0.
        // SAFETY: `dest_page` is exclusively owned, unpublished, and from `page::alloc(1)`.
        unsafe { page::free(dest_page.as_ptr(), 1) };
        return false;
    }

    SHADOW.store(sh.raw(), Ordering::Release);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::defs::{LARGE_PAGE_1GB_SHIFT, LARGE_PAGE_SHIFT, PAGING_ENTRY_COUNT};
    use crate::arch::{SlatPde, SlatPdpte, SlatPte};
    use crate::mem::alloc::page::test_support::with_heap;
    use crate::mem::map::test_override::with_identity_map;
    use core::ptr::NonNull;
    use core::sync::atomic::AtomicBool;
    use shared::heap::HVA_HEAP_PAGE_COUNT;
    use std::collections::BTreeSet;
    use std::sync::{Condvar, Mutex};
    use std::vec::Vec;

    const ROOT_PFN_MASK: u64 = 0x0000_ffff_ffff_f000;

    /// Teardown ownership/mapping context for the module-private `SHADOW` root.
    #[derive(Clone, Copy)]
    enum ShadowOwnership {
        /// Negative/rejection scope where `SHADOW` is expected to stay `0`. If an unexpected
        /// truncated or unvalidated root is published before a panic unwinds, teardown resets
        /// `SHADOW` to `0` without attempting a wrong-map tree walk.
        RejectOnly,
        /// Valid-mapping scope where any published `SHADOW` root and its descendants were
        /// allocated and encoded under `map_base` within the live arena.
        ValidUnder { map_base: *mut u8 },
    }

    /// Unwind-safe teardown guard for module-private `HYPERV`/`SHADOW` and test-owned page runs.
    ///
    /// Constructed strictly AFTER asserting clean entry (`HYPERV == 0 && SHADOW == 0`).
    /// On drop (normal return or panic unwind), tears down any validly published shadow tree
    /// under the exact `map_base` that produced it (or skips walking in `RejectOnly` scopes) and
    /// resets `HYPERV`/`SHADOW` to `0` strictly BEFORE the enclosing `with_identity_map` and
    /// `with_heap` guards tear down.
    struct ShadowTestGuard {
        owned_pages: Vec<(NonNull<u8>, usize)>,
        shadow_ownership: ShadowOwnership,
    }

    impl ShadowTestGuard {
        fn new(arena_base: *mut u8) -> Self {
            assert_eq!(
                HYPERV.load(Ordering::Acquire),
                0,
                "HYPERV must be clean on test entry"
            );
            assert_eq!(
                SHADOW.load(Ordering::Acquire),
                0,
                "SHADOW must be clean on test entry"
            );
            Self {
                owned_pages: Vec::new(),
                shadow_ownership: ShadowOwnership::ValidUnder {
                    map_base: arena_base,
                },
            }
        }

        fn set_shadow_ownership(&mut self, ownership: ShadowOwnership) {
            self.shadow_ownership = ownership;
        }

        fn alloc_page(&mut self) -> (NonNull<u8>, u64) {
            let ptr = page::alloc(1).expect("test page allocation should succeed");
            let pfn = mem::pfn_for_map(ptr.as_ptr());
            self.owned_pages.push((ptr, 1));
            (ptr, pfn)
        }

        fn alloc_run(&mut self, pages: usize) -> NonNull<u8> {
            let ptr = page::alloc(pages).expect("test run allocation should succeed");
            self.owned_pages.push((ptr, pages));
            ptr
        }

        fn release_all_owned(&mut self) {
            for (ptr, pages) in self.owned_pages.drain(..) {
                // SAFETY: Every tracked run came from `page::alloc(pages)` and is exclusively owned.
                unsafe { page::free(ptr.as_ptr(), pages) };
            }
        }

        fn teardown_published_shadow(&mut self) {
            let sh_raw = SHADOW.load(Ordering::Acquire);
            if sh_raw != 0 {
                if let ShadowOwnership::ValidUnder { map_base } = self.shadow_ownership {
                    let sh_pa =
                        (Cr3::from_raw(sh_raw).address_of_page_directory() << PAGE_SHIFT) as usize;
                    let root = map_base.wrapping_byte_add(sh_pa).cast::<SlatPml4e>();
                    if page::index_of(root.cast::<u8>()).is_some() {
                        // SAFETY: Published shadow was built privately under `map_base` in this
                        // serialized test arena; no hardware or concurrent reader accesses it
                        // during teardown.
                        unsafe {
                            with_identity_map(map_base, || {
                                deep_copy::free_unpublished_tree(root);
                            });
                        }
                    }
                }
            }
            // Finish teardown writes before publishing the reset state.
            SHADOW.store(0, Ordering::Release);
        }

        fn reset_roots(&mut self) {
            self.teardown_published_shadow();
            HYPERV.store(0, Ordering::Release);
        }
    }

    impl Drop for ShadowTestGuard {
        fn drop(&mut self) {
            self.teardown_published_shadow();
            HYPERV.store(0, Ordering::Release);
            self.release_all_owned();
        }
    }

    /// Unwind-safe RAII owner for temporary `page::alloc(pages)` runs inside tests.
    struct TempRunGuard {
        ptr: NonNull<u8>,
        pages: usize,
        active: bool,
    }

    impl TempRunGuard {
        fn alloc(pages: usize) -> Self {
            let ptr = page::alloc(pages).expect("temp run allocation should succeed");
            Self {
                ptr,
                pages,
                active: true,
            }
        }

        fn as_ptr(&self) -> *mut u8 {
            self.ptr.as_ptr()
        }

        fn free_now(mut self) {
            if self.active {
                self.active = false;
                // SAFETY: Exclusively owned run returned by `page::alloc(self.pages)`.
                unsafe { page::free(self.ptr.as_ptr(), self.pages) };
            }
        }
    }

    impl Drop for TempRunGuard {
        fn drop(&mut self) {
            if self.active {
                self.active = false;
                // SAFETY: Exclusively owned run returned by `page::alloc(self.pages)`.
                unsafe { page::free(self.ptr.as_ptr(), self.pages) };
            }
        }
    }

    /// Runs `f(arena_base, &mut guard)` inside a serialized 32 MiB `page` arena with
    /// `with_identity_map(arena_base, ...)` active and clean-entry/unwind-safe teardown.
    ///
    /// On entry to `f`, all 8,192 pages (`0..8192`) are free and `arena_base` carries full
    /// 32 MiB provenance of the live backing arena.
    ///
    /// # Safety
    /// Upholds `with_heap` and `with_identity_map` no-escape/quiescence contracts: no pointer,
    /// reference, or spawned thread may outlive `f` on normal return or unwind.
    unsafe fn with_slat_arena(f: impl FnOnce(*mut u8, &mut ShadowTestGuard)) {
        let run = || {
            // Obtain page 0's raw pointer to recover the 32 MiB arena base with root provenance,
            // then return page 0 so tests have full control over frame 0 placement.
            let p0 = page::alloc(1).expect("fresh heap must have page 0");
            assert_eq!(page::index_of(p0.as_ptr()), Some(0));
            let arena_base = p0.as_ptr();
            // SAFETY: `p0` is exclusively owned, from `page::alloc(1)`, and not dereferenced here.
            unsafe { page::free(p0.as_ptr(), 1) };
            assert_eq!(page::free_count(), HVA_HEAP_PAGE_COUNT);

            // SAFETY: `arena_base` is non-null, 4 KiB-aligned, and owns 32 MiB for the duration
            // of `with_heap`; caller guarantees no pointer or thread escapes `f`.
            unsafe {
                with_identity_map(arena_base, || {
                    let mut guard = ShadowTestGuard::new(arena_base);
                    f(arena_base, &mut guard);
                    drop(guard);
                    assert_eq!(page::free_count(), HVA_HEAP_PAGE_COUNT);
                });
            }
        };
        // SAFETY: Caller guarantees serialized no-escape/quiescence across `f`.
        unsafe { with_heap(run) };
    }

    #[inline]
    unsafe fn read_entry<T: Copy>(page: *const T, idx: usize) -> T {
        // SAFETY: Caller ensures `page` is live, aligned, and `idx < 512`.
        unsafe { page.add(idx).read_volatile() }
    }

    #[inline]
    unsafe fn write_entry<T: Copy>(page: *mut T, idx: usize, val: T) {
        // SAFETY: Caller ensures `page` is live, aligned, exclusively writable, and `idx < 512`.
        unsafe { page.add(idx).write_volatile(val) };
    }

    fn snapshot_page(ptr: NonNull<u8>) -> Vec<u8> {
        let mut out = std::vec![0u8; PAGE_SIZE];
        // SAFETY: `ptr` is a live, initialized 4 KiB page owned by the test fixture.
        unsafe { core::ptr::copy_nonoverlapping(ptr.as_ptr(), out.as_mut_ptr(), PAGE_SIZE) };
        out
    }

    fn gpa_from_indices(pml4: usize, pdpt: usize, pd: usize, pt: usize, off: usize) -> usize {
        (pml4 << 39) | (pdpt << 30) | (pd << 21) | (pt << 12) | off
    }

    /// Independent literal architectural leaf-NX expectation (`docs/PORTING.md` §5 #36):
    /// clears Intel EPT execute bit 2 AND MBEC user-mode-execute bit 10 (`raw & !((1 << 2) | (1 << 10))`)
    /// or sets AMD NPT execute-disable bit 63 (`raw | (1 << 63)`), preserving every other bit
    /// without calling production permission helpers.
    fn clear_execute_expected<E: Into<u64>>(ent: E) -> u64 {
        let raw: u64 = ent.into();
        #[cfg(feature = "intel")]
        {
            raw & !((1u64 << 2) | (1u64 << 10))
        }
        #[cfg(feature = "amd")]
        {
            raw | (1u64 << 63)
        }
    }

    /// Unwind-safe abortable rendezvous shared by cross-thread publication witnesses.
    struct Rendezvous {
        state: Mutex<(usize, bool)>,
        cv: Condvar,
    }

    impl Rendezvous {
        fn new() -> Self {
            Self {
                state: Mutex::new((0, false)),
                cv: Condvar::new(),
            }
        }

        fn abort(&self) {
            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            g.1 = true;
            self.cv.notify_all();
        }

        fn arrive_and_wait(&self, target: usize) -> bool {
            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            g.0 += 1;
            if g.0 >= target {
                self.cv.notify_all();
            }
            while g.0 < target && !g.1 {
                g = self.cv.wait(g).unwrap_or_else(|e| e.into_inner());
            }
            !g.1
        }
    }

    struct AbortOnDrop<'a> {
        rendezvous: &'a Rendezvous,
        armed: bool,
    }

    impl<'a> AbortOnDrop<'a> {
        fn new(rendezvous: &'a Rendezvous) -> Self {
            Self {
                rendezvous,
                armed: true,
            }
        }

        fn disarm(&mut self) {
            self.armed = false;
        }
    }

    impl Drop for AbortOnDrop<'_> {
        fn drop(&mut self) {
            if self.armed {
                self.rendezvous.abort();
            }
        }
    }

    struct FlagAbortOnDrop<'a> {
        flag: &'a AtomicBool,
        armed: bool,
    }

    impl Drop for FlagAbortOnDrop<'_> {
        fn drop(&mut self) {
            if self.armed {
                // Relaxed abort signal only on unwind; never written on the passing path so the
                // atomic under test (`HYPERV` or `SHADOW`) remains the sole publication edge.
                self.flag.store(true, Ordering::Relaxed);
            }
        }
    }

    /// Wrapper passing the live arena base pointer into a scoped consumer thread.
    #[derive(Clone, Copy)]
    struct SendBase(*mut u8);

    impl SendBase {
        #[inline]
        fn as_ptr(self) -> *mut u8 {
            self.0
        }
    }

    // SAFETY: The backing 32 MiB arena lives for the entire `std::thread::scope`, and consumer
    // reads occur strictly after observing the tested atomic's `Release`/`Acquire` edge.
    unsafe impl Send for SendBase {}

    #[cfg(feature = "intel")]
    mod arch_entries {
        use ia32::ept::{EptPde, EptPde2Mb, EptPdpte, EptPdpte1Gb, EptPml4e, EptPte};

        pub fn table_pml4e(pfn: u64, r: bool, w: bool, x: bool) -> EptPml4e {
            let mut e = EptPml4e::new();
            e.set_read_access(r);
            e.set_write_access(w);
            e.set_execute_access(x);
            e.set_accessed(true);
            e.set_user_mode_execute(true);
            e.set_page_frame_number(pfn);
            // Set ignored/reserved high bits to verify exact preservation.
            EptPml4e(e.raw() | (1u64 << 11) | (0x5a5u64 << 52))
        }

        pub fn table_pdpte(pfn: u64, r: bool, w: bool, x: bool) -> EptPdpte {
            let mut e = EptPdpte::new();
            e.set_read_access(r);
            e.set_write_access(w);
            e.set_execute_access(x);
            e.set_accessed(true);
            e.set_user_mode_execute(true);
            e.set_page_frame_number(pfn);
            EptPdpte(e.raw() | (1u64 << 11) | (0x3c3u64 << 52))
        }

        pub fn leaf_1gb(pfn_1g: u64, r: bool, w: bool, x: bool) -> EptPdpte {
            let mut e = EptPdpte1Gb::new();
            e.set_read_access(r);
            e.set_write_access(w);
            e.set_execute_access(x);
            e.set_memory_type(6);
            e.set_ignore_pat(true);
            e.set_large_page(true);
            e.set_accessed(true);
            e.set_dirty(true);
            e.set_user_mode_execute(true);
            e.set_page_frame_number(pfn_1g);
            e.set_verify_guest_paging(true);
            e.set_paging_write_access(true);
            e.set_supervisor_shadow_stack(true);
            e.set_suppress_ve(true);
            EptPdpte(e.raw())
        }

        pub fn table_pde(pfn: u64, r: bool, w: bool, x: bool) -> EptPde {
            let mut e = EptPde::new();
            e.set_read_access(r);
            e.set_write_access(w);
            e.set_execute_access(x);
            e.set_accessed(true);
            e.set_user_mode_execute(true);
            e.set_page_frame_number(pfn);
            EptPde(e.raw() | (1u64 << 11) | (0x2d2u64 << 52))
        }

        pub fn leaf_2mb(pfn_2m: u64, r: bool, w: bool, x: bool) -> EptPde {
            let mut e = EptPde2Mb::new();
            e.set_read_access(r);
            e.set_write_access(w);
            e.set_execute_access(x);
            e.set_memory_type(5);
            e.set_ignore_pat(true);
            e.set_large_page(true);
            e.set_accessed(true);
            e.set_dirty(true);
            e.set_user_mode_execute(true);
            e.set_page_frame_number(pfn_2m);
            e.set_verify_guest_paging(true);
            e.set_paging_write_access(true);
            e.set_supervisor_shadow_stack(true);
            e.set_suppress_ve(true);
            EptPde(e.raw())
        }

        pub fn leaf_4k(pfn_4k: u64, r: bool, w: bool, x: bool) -> EptPte {
            let mut e = EptPte::new();
            e.set_read_access(r);
            e.set_write_access(w);
            e.set_execute_access(x);
            e.set_memory_type(6);
            e.set_ignore_pat(true);
            e.set_accessed(true);
            e.set_dirty(true);
            e.set_user_mode_execute(true);
            e.set_page_frame_number(pfn_4k);
            e.set_verify_guest_paging(true);
            e.set_paging_write_access(true);
            e.set_supervisor_shadow_stack(true);
            e.set_sub_page_write_permissions(true);
            e.set_suppress_ve(true);
            e
        }

        pub fn non_present_raw(pfn: u64, large: bool) -> u64 {
            // R=W=X=0 (non-present in Intel EPT), with nonzero PFN, user_mode_execute,
            // optional large bit, and high reserved/ignored bits.
            (pfn << 12) | (u64::from(large) << 7) | (1u64 << 8) | (1u64 << 10) | (0x9b9u64 << 52)
        }

        pub const REALISTIC_METADATA: u64 = 0x0000_0000_0000_005e;
        pub const MIXED_METADATA: u64 = 0xa55a_0000_0000_05a5;
    }

    #[cfg(feature = "amd")]
    mod arch_entries {
        use ia32::paging::{Pde2Mb64, Pde64, Pdpte1Gb64, Pdpte64, Pml4e64, Pte64};

        pub fn table_pml4e(pfn: u64, present: bool, write: bool, exec: bool) -> Pml4e64 {
            let mut e = Pml4e64::new();
            e.set_present(present);
            e.set_write(write);
            e.set_supervisor(true);
            e.set_page_level_write_through(true);
            e.set_page_level_cache_disable(true);
            e.set_accessed(true);
            e.set_ignored_1(0b101);
            e.set_restart(true);
            e.set_page_frame_number(pfn);
            e.set_ignored_2(0x5a5);
            e.set_execute_disable(!exec);
            e
        }

        pub fn table_pdpte(pfn: u64, present: bool, write: bool, exec: bool) -> Pdpte64 {
            let mut e = Pdpte64::new();
            e.set_present(present);
            e.set_write(write);
            e.set_supervisor(true);
            e.set_page_level_write_through(true);
            e.set_accessed(true);
            e.set_ignored_1(0b011);
            e.set_restart(true);
            e.set_page_frame_number(pfn);
            e.set_ignored_2(0x3c3);
            e.set_execute_disable(!exec);
            e
        }

        pub fn leaf_1gb(pfn_1g: u64, present: bool, write: bool, exec: bool) -> Pdpte64 {
            let mut e = Pdpte1Gb64::new();
            e.set_present(present);
            e.set_write(write);
            e.set_supervisor(true);
            e.set_page_level_write_through(true);
            e.set_page_level_cache_disable(true);
            e.set_accessed(true);
            e.set_dirty(true);
            e.set_large_page(true);
            e.set_global(true);
            e.set_ignored_1(0b10);
            e.set_restart(true);
            e.set_pat(true);
            e.set_page_frame_number(pfn_1g);
            e.set_ignored_2(0x55);
            e.set_protection_key(0b1010);
            e.set_execute_disable(!exec);
            Pdpte64(e.raw())
        }

        pub fn table_pde(pfn: u64, present: bool, write: bool, exec: bool) -> Pde64 {
            let mut e = Pde64::new();
            e.set_present(present);
            e.set_write(write);
            e.set_supervisor(true);
            e.set_page_level_cache_disable(true);
            e.set_accessed(true);
            e.set_ignored_1(0b110);
            e.set_restart(true);
            e.set_page_frame_number(pfn);
            e.set_ignored_2(0x2d2);
            e.set_execute_disable(!exec);
            e
        }

        pub fn leaf_2mb(pfn_2m: u64, present: bool, write: bool, exec: bool) -> Pde64 {
            let mut e = Pde2Mb64::new();
            e.set_present(present);
            e.set_write(write);
            e.set_supervisor(true);
            e.set_page_level_write_through(true);
            e.set_accessed(true);
            e.set_dirty(true);
            e.set_large_page(true);
            e.set_global(true);
            e.set_ignored_1(0b01);
            e.set_restart(true);
            e.set_pat(true);
            e.set_page_frame_number(pfn_2m);
            e.set_ignored_2(0x3a);
            e.set_protection_key(0b0101);
            e.set_execute_disable(!exec);
            Pde64(e.raw())
        }

        pub fn leaf_4k(pfn_4k: u64, present: bool, write: bool, exec: bool) -> Pte64 {
            let mut e = Pte64::new();
            e.set_present(present);
            e.set_write(write);
            e.set_supervisor(true);
            e.set_page_level_write_through(true);
            e.set_page_level_cache_disable(true);
            e.set_accessed(true);
            e.set_dirty(true);
            e.set_pat(true);
            e.set_global(true);
            e.set_ignored_1(0b11);
            e.set_restart(true);
            e.set_page_frame_number(pfn_4k);
            e.set_ignored_2(0x6b);
            e.set_protection_key(0b1100);
            e.set_execute_disable(!exec);
            e
        }

        pub fn non_present_raw(pfn: u64, large: bool) -> u64 {
            // Bit 0 (`present`) == 0, with write=1, supervisor=1, execute_disable=0 (must stay 0!),
            // optional large bit, nonzero PFN, and ignored/reserved bits.
            (pfn << 12) | (1u64 << 1) | (1u64 << 2) | (u64::from(large) << 7) | (0x3a5u64 << 52)
        }

        pub const REALISTIC_METADATA: u64 = 0x0000_0000_0000_0018;
        pub const MIXED_METADATA: u64 = 0xa55a_0000_0000_05a5;
    }

    #[test]
    fn deep_copy_and_init_shadow_preserve_mappings_clear_only_leaf_execute_and_keep_metadata() {
        // Pin zero `Default::default()` alongside `const` `new()` pins for all copied SLAT types.
        assert_eq!(SlatPml4e::default().raw(), 0);
        assert_eq!(SlatPdpte::default().raw(), 0);
        assert_eq!(SlatPde::default().raw(), 0);
        assert_eq!(SlatPte::default().raw(), 0);
        assert_eq!(Cr3::default().raw(), 0);

        // SAFETY: Serialized single-threaded test; no pointers or threads escape the closure.
        unsafe {
            with_slat_arena(|_arena_base, guard| {
                // Keep page 0 occupied so source & shadow roots are nonzero in this test.
                let (_guard_p0, guard_p0_pfn) = guard.alloc_page();
                assert_eq!(guard_p0_pfn, 0);

                // Allocate source tables + a live poison page referenced ONLY by non-present entries.
                let (src_pml4_pg, src_pml4_pfn) = guard.alloc_page();
                let (src_pdpt_a_pg, src_pdpt_a_pfn) = guard.alloc_page();
                let (src_pdpt_b_pg, src_pdpt_b_pfn) = guard.alloc_page();
                let (src_pd_a_pg, src_pd_a_pfn) = guard.alloc_page();
                let (src_pt_a_pg, src_pt_a_pfn) = guard.alloc_page();
                let (poison_pg, poison_pfn) = guard.alloc_page();

                let src_pml4 = src_pml4_pg.as_ptr().cast::<SlatPml4e>();
                let src_pdpt_a = src_pdpt_a_pg.as_ptr().cast::<SlatPdpte>();
                let src_pdpt_b = src_pdpt_b_pg.as_ptr().cast::<SlatPdpte>();
                let src_pd_a = src_pd_a_pg.as_ptr().cast::<SlatPde>();
                let src_pt_a = src_pt_a_pg.as_ptr().cast::<SlatPte>();

                // Populate poison page with sentinel bytes; `deep_copy` must never walk or mutate it.
                poison_pg.as_ptr().write_bytes(0xCC, PAGE_SIZE);

                // PML4 entries:
                // - [0x002] -> src_pdpt_a (RWX)
                // - [0x105] -> src_pdpt_a (DAG-shared source PDPT! Must copy into an independent tree)
                // - [0x120] -> src_pdpt_b (arch-specific present non-leaf: X-only on Intel, ROX on AMD)
                // - [0x1FF] -> non-present with live `poison_pfn` and reserved/ignored bits
                let pml4_e_rwx = arch_entries::table_pml4e(src_pdpt_a_pfn, true, true, true);
                let pml4_e_dag = arch_entries::table_pml4e(src_pdpt_a_pfn, true, false, true);
                #[cfg(feature = "intel")]
                let pml4_e_alt = arch_entries::table_pml4e(src_pdpt_b_pfn, false, false, true);
                #[cfg(feature = "amd")]
                let pml4_e_alt = arch_entries::table_pml4e(src_pdpt_b_pfn, true, false, true);
                let pml4_e_np = SlatPml4e::from(arch_entries::non_present_raw(poison_pfn, false));

                write_entry(src_pml4, 0x002, pml4_e_rwx);
                write_entry(src_pml4, 0x105, pml4_e_dag);
                write_entry(src_pml4, 0x120, pml4_e_alt);
                write_entry(src_pml4, 0x1ff, pml4_e_np);

                // PDPT A entries:
                // - [0x010] -> non-leaf src_pd_a (RWX)
                // - [0x040] -> 1 GiB leaf (RWX, PFN 0x15)
                // - [0x041] -> 1 GiB leaf (already NX: RW, PFN 0x16)
                // - [0x042] -> Intel X-only 1 GiB leaf / AMD ROX 1 GiB leaf (PFN 0x17)
                // - [0x1FE] -> non-present with large=1 and poison_pfn
                // - [0x1FF] -> non-present with large=0 and poison_pfn
                let pdpt_a_tbl = arch_entries::table_pdpte(src_pd_a_pfn, true, true, true);
                let pdpt_a_1g_rwx = arch_entries::leaf_1gb(0x15, true, true, true);
                let pdpt_a_1g_nx = arch_entries::leaf_1gb(0x16, true, true, false);
                #[cfg(feature = "intel")]
                let pdpt_a_1g_alt = arch_entries::leaf_1gb(0x17, false, false, true);
                #[cfg(feature = "amd")]
                let pdpt_a_1g_alt = arch_entries::leaf_1gb(0x17, true, false, true);
                let pdpt_a_np_lg = SlatPdpte::from(arch_entries::non_present_raw(poison_pfn, true));
                let pdpt_a_np_sm =
                    SlatPdpte::from(arch_entries::non_present_raw(poison_pfn, false));

                write_entry(src_pdpt_a, 0x010, pdpt_a_tbl);
                write_entry(src_pdpt_a, 0x040, pdpt_a_1g_rwx);
                write_entry(src_pdpt_a, 0x041, pdpt_a_1g_nx);
                write_entry(src_pdpt_a, 0x042, pdpt_a_1g_alt);
                write_entry(src_pdpt_a, 0x1fe, pdpt_a_np_lg);
                write_entry(src_pdpt_a, 0x1ff, pdpt_a_np_sm);

                // PDPT B entries: a single 1 GiB leaf to verify `pml4[0x120]` descended.
                let pdpt_b_1g = arch_entries::leaf_1gb(0x2a, true, true, true);
                write_entry(src_pdpt_b, 0x003, pdpt_b_1g);

                // PD A entries:
                // - [0x020] -> non-leaf src_pt_a (RWX on AMD; write-only on Intel to test R=0,W=1,X=0 presence)
                // - [0x080] -> 2 MiB leaf (RWX, PFN 0x123)
                // - [0x081] -> 2 MiB leaf (already NX: RW, PFN 0x124)
                // - [0x082] -> Intel X-only 2 MiB leaf / AMD ROX 2 MiB leaf (PFN 0x125)
                // - [0x1FE] -> non-present with large=1 and poison_pfn
                // - [0x1FF] -> non-present with large=0 and poison_pfn
                #[cfg(feature = "intel")]
                let pd_a_tbl = arch_entries::table_pde(src_pt_a_pfn, false, true, false);
                #[cfg(feature = "amd")]
                let pd_a_tbl = arch_entries::table_pde(src_pt_a_pfn, true, true, true);
                let pd_a_2m_rwx = arch_entries::leaf_2mb(0x123, true, true, true);
                let pd_a_2m_nx = arch_entries::leaf_2mb(0x124, true, true, false);
                #[cfg(feature = "intel")]
                let pd_a_2m_alt = arch_entries::leaf_2mb(0x125, false, false, true);
                #[cfg(feature = "amd")]
                let pd_a_2m_alt = arch_entries::leaf_2mb(0x125, true, false, true);
                let pd_a_np_lg = SlatPde::from(arch_entries::non_present_raw(poison_pfn, true));
                let pd_a_np_sm = SlatPde::from(arch_entries::non_present_raw(poison_pfn, false));

                write_entry(src_pd_a, 0x020, pd_a_tbl);
                write_entry(src_pd_a, 0x080, pd_a_2m_rwx);
                write_entry(src_pd_a, 0x081, pd_a_2m_nx);
                write_entry(src_pd_a, 0x082, pd_a_2m_alt);
                write_entry(src_pd_a, 0x1fe, pd_a_np_lg);
                write_entry(src_pd_a, 0x1ff, pd_a_np_sm);

                // PT A entries:
                // - [0x001] -> 4 KiB leaf RWX (PFN 0x4567)
                // - [0x002] -> 4 KiB leaf RX (PFN 0x4568)
                // - [0x003] -> 4 KiB leaf already NX RW (PFN 0x4569)
                // - [0x004] -> Intel X-only / AMD RO+NX (PFN 0x456A)
                // - [0x1FF] -> non-present with poison_pfn and reserved bits
                let pt_a_4k_rwx = arch_entries::leaf_4k(0x4567, true, true, true);
                let pt_a_4k_rx = arch_entries::leaf_4k(0x4568, true, false, true);
                let pt_a_4k_nx = arch_entries::leaf_4k(0x4569, true, true, false);
                #[cfg(feature = "intel")]
                let pt_a_4k_alt = arch_entries::leaf_4k(0x456a, false, false, true);
                #[cfg(feature = "amd")]
                let pt_a_4k_alt = arch_entries::leaf_4k(0x456a, true, false, false);
                let pt_a_np = SlatPte::from(arch_entries::non_present_raw(poison_pfn, false));

                write_entry(src_pt_a, 0x001, pt_a_4k_rwx);
                write_entry(src_pt_a, 0x002, pt_a_4k_rx);
                write_entry(src_pt_a, 0x003, pt_a_4k_nx);
                write_entry(src_pt_a, 0x004, pt_a_4k_alt);
                write_entry(src_pt_a, 0x1ff, pt_a_np);

                // Snapshot every source page and poison page before `init_shadow`.
                let src_pages = [
                    src_pml4_pg,
                    src_pdpt_a_pg,
                    src_pdpt_b_pg,
                    src_pd_a_pg,
                    src_pt_a_pg,
                    poison_pg,
                ];
                let snapshots: Vec<Vec<u8>> = src_pages.iter().map(|&p| snapshot_page(p)).collect();

                // Expected shadow page count:
                // 1 PML4 + 3 PDPTs (0x002, 0x105 DAG copy, 0x120) + 2 PDs (under 0x002 and 0x105) + 2 PTs = 8 pages.
                let free_before = page::free_count();
                let hv_root = Cr3((src_pml4_pfn << PAGE_SHIFT) | arch_entries::MIXED_METADATA);
                init_from(hv_root);
                assert_eq!(hyperv(), hv_root);
                assert_eq!(shadow(), Cr3(0));

                assert!(init_shadow());
                assert_eq!(page::free_count(), free_before - 8);

                // Root metadata outside [47:12] preserved bit-for-bit.
                let sh_root = shadow();
                assert_ne!(sh_root.raw(), 0);
                assert_eq!(
                    sh_root.raw() & !ROOT_PFN_MASK,
                    hv_root.raw() & !ROOT_PFN_MASK
                );
                assert_ne!(sh_root.address_of_page_directory(), src_pml4_pfn);

                // Source pages and poison page must be byte-for-byte untouched.
                for (pg, snap) in src_pages.iter().zip(snapshots.iter()) {
                    assert_eq!(&snapshot_page(*pg), snap);
                }

                // Collect every table PFN in source vs shadow and assert complete disjointness
                // and uniqueness (including across DAG-duplicated branches!).
                let src_table_pfns: BTreeSet<u64> = [
                    src_pml4_pfn,
                    src_pdpt_a_pfn,
                    src_pdpt_b_pfn,
                    src_pd_a_pfn,
                    src_pt_a_pfn,
                    poison_pfn,
                ]
                .into_iter()
                .collect();

                let sh_pml4_pfn = sh_root.address_of_page_directory();
                let sh_pml4 =
                    mem::map_phys::<SlatPml4e>((sh_pml4_pfn << PAGE_SHIFT) as usize).cast_const();

                let sh_pml4_002 = read_entry(sh_pml4, 0x002);
                let sh_pml4_105 = read_entry(sh_pml4, 0x105);
                let sh_pml4_120 = read_entry(sh_pml4, 0x120);
                let sh_pml4_1ff = read_entry(sh_pml4, 0x1ff);

                // Non-leaf PML4Es preserve all bits except updated child PFN (Execute retained!).
                let mut exp_002 = pml4_e_rwx;
                exp_002.set_page_frame_number(sh_pml4_002.page_frame_number());
                assert_eq!(sh_pml4_002, exp_002);

                let mut exp_105 = pml4_e_dag;
                exp_105.set_page_frame_number(sh_pml4_105.page_frame_number());
                assert_eq!(sh_pml4_105, exp_105);

                let mut exp_120 = pml4_e_alt;
                exp_120.set_page_frame_number(sh_pml4_120.page_frame_number());
                assert_eq!(sh_pml4_120, exp_120);

                // Non-present PML4E copied verbatim.
                assert_eq!(sh_pml4_1ff, pml4_e_np);

                let sh_pdpt_002_pfn = sh_pml4_002.page_frame_number();
                let sh_pdpt_105_pfn = sh_pml4_105.page_frame_number();
                let sh_pdpt_120_pfn = sh_pml4_120.page_frame_number();

                let sh_pdpt_002 =
                    mem::map_phys::<SlatPdpte>((sh_pdpt_002_pfn << PAGE_SHIFT) as usize)
                        .cast_const();
                let sh_pdpt_105 =
                    mem::map_phys::<SlatPdpte>((sh_pdpt_105_pfn << PAGE_SHIFT) as usize)
                        .cast_const();
                let sh_pdpt_120 =
                    mem::map_phys::<SlatPdpte>((sh_pdpt_120_pfn << PAGE_SHIFT) as usize)
                        .cast_const();

                let mut sh_table_pfns = BTreeSet::new();
                for pfn in [
                    sh_pml4_pfn,
                    sh_pdpt_002_pfn,
                    sh_pdpt_105_pfn,
                    sh_pdpt_120_pfn,
                ] {
                    assert!(
                        sh_table_pfns.insert(pfn),
                        "duplicate shadow table PFN {pfn}"
                    );
                    assert!(
                        !src_table_pfns.contains(&pfn),
                        "shadow PFN {pfn} aliased source"
                    );
                }

                // Verify both independent DAG copies of PDPT A (under 0x002 and 0x105).
                for sh_pdpt in [sh_pdpt_002, sh_pdpt_105] {
                    let sh_pdpt_tbl = read_entry(sh_pdpt, 0x010);
                    let mut exp_pdpt_tbl = pdpt_a_tbl;
                    exp_pdpt_tbl.set_page_frame_number(sh_pdpt_tbl.page_frame_number());
                    assert_eq!(sh_pdpt_tbl, exp_pdpt_tbl);

                    // 1 GiB leaves: Execute cleared, every other bit preserved verbatim.
                    assert_eq!(
                        u64::from(read_entry(sh_pdpt, 0x040)),
                        clear_execute_expected(pdpt_a_1g_rwx)
                    );
                    assert_eq!(
                        u64::from(read_entry(sh_pdpt, 0x041)),
                        clear_execute_expected(pdpt_a_1g_nx)
                    );
                    assert_eq!(
                        u64::from(read_entry(sh_pdpt, 0x042)),
                        clear_execute_expected(pdpt_a_1g_alt)
                    );
                    assert_eq!(read_entry(sh_pdpt, 0x1fe), pdpt_a_np_lg);
                    assert_eq!(read_entry(sh_pdpt, 0x1ff), pdpt_a_np_sm);

                    let sh_pd_pfn = sh_pdpt_tbl.page_frame_number();
                    assert!(sh_table_pfns.insert(sh_pd_pfn));
                    assert!(!src_table_pfns.contains(&sh_pd_pfn));
                    let sh_pd =
                        mem::map_phys::<SlatPde>((sh_pd_pfn << PAGE_SHIFT) as usize).cast_const();

                    let sh_pd_tbl = read_entry(sh_pd, 0x020);
                    let mut exp_pd_tbl = pd_a_tbl;
                    exp_pd_tbl.set_page_frame_number(sh_pd_tbl.page_frame_number());
                    assert_eq!(sh_pd_tbl, exp_pd_tbl);

                    // 2 MiB leaves: Execute cleared, every other bit preserved verbatim.
                    assert_eq!(
                        u64::from(read_entry(sh_pd, 0x080)),
                        clear_execute_expected(pd_a_2m_rwx)
                    );
                    assert_eq!(
                        u64::from(read_entry(sh_pd, 0x081)),
                        clear_execute_expected(pd_a_2m_nx)
                    );
                    assert_eq!(
                        u64::from(read_entry(sh_pd, 0x082)),
                        clear_execute_expected(pd_a_2m_alt)
                    );
                    assert_eq!(read_entry(sh_pd, 0x1fe), pd_a_np_lg);
                    assert_eq!(read_entry(sh_pd, 0x1ff), pd_a_np_sm);

                    let sh_pt_pfn = sh_pd_tbl.page_frame_number();
                    assert!(sh_table_pfns.insert(sh_pt_pfn));
                    assert!(!src_table_pfns.contains(&sh_pt_pfn));
                    let sh_pt =
                        mem::map_phys::<SlatPte>((sh_pt_pfn << PAGE_SHIFT) as usize).cast_const();

                    // 4 KiB leaves: Execute cleared, every other bit preserved verbatim.
                    assert_eq!(
                        u64::from(read_entry(sh_pt, 0x001)),
                        clear_execute_expected(pt_a_4k_rwx)
                    );
                    assert_eq!(
                        u64::from(read_entry(sh_pt, 0x002)),
                        clear_execute_expected(pt_a_4k_rx)
                    );
                    assert_eq!(
                        u64::from(read_entry(sh_pt, 0x003)),
                        clear_execute_expected(pt_a_4k_nx)
                    );
                    assert_eq!(
                        u64::from(read_entry(sh_pt, 0x004)),
                        clear_execute_expected(pt_a_4k_alt)
                    );
                    assert_eq!(read_entry(sh_pt, 0x1ff), pt_a_np);
                }
                assert_eq!(sh_table_pfns.len(), 8);

                // Verify PDPT B 1 GiB leaf.
                assert_eq!(
                    u64::from(read_entry(sh_pdpt_120, 0x003)),
                    clear_execute_expected(pdpt_b_1g)
                );

                // Verify `mem::translate_slat` equivalence across 4 KiB, 2 MiB, and 1 GiB leaves.
                for pml4_idx in [0x002usize, 0x105] {
                    // 4 KiB leaf (RWX -> RW)
                    let gpa_4k = gpa_from_indices(pml4_idx, 0x010, 0x020, 0x001, 0x345);
                    let exp_4k = (0x4567u64 << PAGE_SHIFT) | 0x345;
                    assert_eq!(mem::translate_slat(hv_root, gpa_4k), exp_4k);
                    assert_eq!(mem::translate_slat(sh_root, gpa_4k), exp_4k);

                    // 2 MiB leaf (RWX -> RW)
                    let gpa_2m = gpa_from_indices(pml4_idx, 0x010, 0x080, 0x0ab, 0x678);
                    let exp_2m = (0x123u64 << LARGE_PAGE_SHIFT) | (0x0abu64 << PAGE_SHIFT) | 0x678;
                    assert_eq!(mem::translate_slat(hv_root, gpa_2m), exp_2m);
                    assert_eq!(mem::translate_slat(sh_root, gpa_2m), exp_2m);

                    // 1 GiB leaf (RWX -> RW)
                    let gpa_1g = gpa_from_indices(pml4_idx, 0x040, 0x0cd, 0x0ef, 0x9ab);
                    let exp_1g = (0x15u64 << LARGE_PAGE_1GB_SHIFT)
                        | (0x0cdu64 << LARGE_PAGE_SHIFT)
                        | (0x0efu64 << PAGE_SHIFT)
                        | 0x9ab;
                    assert_eq!(mem::translate_slat(hv_root, gpa_1g), exp_1g);
                    assert_eq!(mem::translate_slat(sh_root, gpa_1g), exp_1g);

                    // Non-present entry remains unmapped in both trees.
                    let gpa_np = gpa_from_indices(pml4_idx, 0x1fe, 0x000, 0x000, 0x010);
                    assert_eq!(mem::translate_slat(hv_root, gpa_np), 0);
                    assert_eq!(mem::translate_slat(sh_root, gpa_np), 0);
                }

                // Intel execute-only leaves (R=0, W=0, X=1) become R=W=X=0 in shadow,
                // so `translate_slat` resolves in `hv_root` and becomes unmapped in `sh_root`.
                #[cfg(feature = "intel")]
                {
                    let gpa_xo_1g = gpa_from_indices(0x002, 0x042, 0, 0, 0x12);
                    assert_eq!(
                        mem::translate_slat(hv_root, gpa_xo_1g),
                        (0x17u64 << LARGE_PAGE_1GB_SHIFT) | 0x12
                    );
                    assert_eq!(mem::translate_slat(sh_root, gpa_xo_1g), 0);

                    let gpa_xo_2m = gpa_from_indices(0x002, 0x010, 0x082, 0, 0x34);
                    assert_eq!(
                        mem::translate_slat(hv_root, gpa_xo_2m),
                        (0x125u64 << LARGE_PAGE_SHIFT) | 0x34
                    );
                    assert_eq!(mem::translate_slat(sh_root, gpa_xo_2m), 0);

                    let gpa_xo_4k = gpa_from_indices(0x002, 0x010, 0x020, 0x004, 0x56);
                    assert_eq!(
                        mem::translate_slat(hv_root, gpa_xo_4k),
                        (0x456au64 << PAGE_SHIFT) | 0x56
                    );
                    assert_eq!(mem::translate_slat(sh_root, gpa_xo_4k), 0);
                }

                // Direct independence witness: mutating a shadow 4 KiB PTE must alter shadow
                // translation without affecting Hyper-V's source PT entry or translation.
                let sh_pt_002_mut = mem::map_phys::<SlatPte>(
                    (read_entry(
                        mem::map_phys::<SlatPde>(
                            (read_entry(sh_pdpt_002, 0x010).page_frame_number() << PAGE_SHIFT)
                                as usize,
                        )
                        .cast_const(),
                        0x020,
                    )
                    .page_frame_number()
                        << PAGE_SHIFT) as usize,
                );
                let gpa_4k_mut = gpa_from_indices(0x002, 0x010, 0x020, 0x001, 0x345);
                write_entry(
                    sh_pt_002_mut,
                    0x001,
                    arch_entries::leaf_4k(0x7654, true, true, false),
                );
                assert_eq!(
                    mem::translate_slat(sh_root, gpa_4k_mut),
                    (0x7654u64 << PAGE_SHIFT) | 0x345
                );
                assert_eq!(
                    mem::translate_slat(hv_root, gpa_4k_mut),
                    (0x4567u64 << PAGE_SHIFT) | 0x345
                );
                assert_eq!(read_entry(src_pt_a, 0x001), pt_a_4k_rwx);
                // DAG sibling under PML4[0x105] must also remain unaffected by mutating 0x002's PT!
                let gpa_4k_dag = gpa_from_indices(0x105, 0x010, 0x020, 0x001, 0x345);
                assert_eq!(
                    mem::translate_slat(sh_root, gpa_4k_dag),
                    (0x4567u64 << PAGE_SHIFT) | 0x345
                );

                // Idempotent `init_shadow()` when already published: succeeds even with 0 free pages,
                // performs zero allocations, and leaves `shadow()` unchanged.
                let rem = page::free_count();
                let filler = guard.alloc_run(rem);
                assert_eq!(page::free_count(), 0);
                assert!(init_shadow());
                assert_eq!(shadow(), sh_root);
                assert_eq!(page::free_count(), 0);
                let _ = filler;
            });
        }
    }

    #[test]
    fn oom_rollback_exhaustive_root_interior_later_sibling_and_retry() {
        // SAFETY: Serialized single-threaded test; no pointers or threads escape the closure.
        unsafe {
            with_slat_arena(|_arena_base, guard| {
                // Allocate tracked in-arena 0x88-canary base pages for 1 GiB leaf (`pfn_1g = 0`,
                // whose 4 KiB `[47:12]` field is PFN 0 or PFN 1 when AMD PAT bit 12 is set).
                // Byte `0x88` has bits `[2:0] == 0`, so it is non-present on both Intel and AMD
                // while serving as a live in-arena corruption/free oracle (no invalid-memory oracle).
                let (leaf_1g_base0_pg, leaf_1g_base0_pfn) = guard.alloc_page();
                assert_eq!(leaf_1g_base0_pfn, 0);
                let (leaf_1g_base1_pg, leaf_1g_base1_pfn) = guard.alloc_page();
                assert_eq!(leaf_1g_base1_pfn, 1);

                // Source tree layout:
                // - src_pml4:
                //   - [0x001] -> src_pdpt_1 (Intel X-only R=0 / AMD RWX):
                //       - [0x002] -> 1 GiB RWX leaf at `pfn_1g = 0` (tracked in-arena pages 0/1)
                //       - [0x003] -> non-present with `poison_pfn` (must NEVER be freed!)
                //       - [0x004] -> Intel X-only 1 GiB leaf (becomes non-present in dest!) / AMD ROX
                //       - [0x010] -> src_pd_1 (Intel W-only R=0 / AMD RWX):
                //           - [0x001] -> 2 MiB RWX leaf at `pfn_2m = 1` (tracked in-arena pages 512/513)
                //           - [0x002] -> non-present with `poison_pfn` (must NEVER be freed!)
                //           - [0x003] -> Intel X-only 2 MiB leaf at `pfn_2m = 2` (pages 1024/1025) / AMD ROX
                //           - [0x005] -> src_pt_1 (Intel W-only R=0 / AMD RWX, 4 KiB leaf)
                //           - [0x009] -> src_pt_2 (Intel X-only R=0 / AMD ROX, later-sibling PT!)
                //       - [0x020] -> src_pd_2 (Intel X-only R=0 / AMD ROX, later-sibling PD!):
                //           - [0x003] -> src_pt_2 (Intel X-only R=0 / AMD RWX, DAG-shared PT!)
                //   - [0x004] -> non-present with `poison_pfn` (must NEVER be freed!)
                //   - [0x010] -> src_pdpt_2 (Intel W-only R=0 / AMD ROX, later-sibling PDPT!):
                //       - [0x007] -> src_pd_2 (Intel W-only R=0 / AMD RWX, DAG-shared PD!)
                //
                // Exact shadow pages required by `init_shadow()`:
                //   1 PML4
                // + 1 PDPT (0x001) + 1 PD (0x010) + 2 PTs (0x005, 0x009)
                //                  + 1 PD (0x020) + 1 PT (0x003)
                // + 1 PDPT (0x010) + 1 PD (0x007) + 1 PT (0x003)
                // = 10 pages total (9 child pages for `deep_copy`).
                const TOTAL_NEEDED: usize = 10;
                const CHILDREN_NEEDED: usize = TOTAL_NEEDED - 1;

                let (src_pml4_pg, src_pml4_pfn) = guard.alloc_page();
                let (src_pdpt_1_pg, src_pdpt_1_pfn) = guard.alloc_page();
                let (src_pdpt_2_pg, src_pdpt_2_pfn) = guard.alloc_page();
                let (src_pd_1_pg, src_pd_1_pfn) = guard.alloc_page();
                let (src_pd_2_pg, src_pd_2_pfn) = guard.alloc_page();
                let (src_pt_1_pg, src_pt_1_pfn) = guard.alloc_page();
                let (src_pt_2_pg, src_pt_2_pfn) = guard.alloc_page();
                let (poison_pg, poison_pfn) = guard.alloc_page();
                let (data_pg, data_pfn) = guard.alloc_page();
                assert_eq!(data_pfn, 10);

                // Place tracked in-arena canary pages at exact 2 MiB leaf base PFNs:
                // `pfn_2m = 1` -> 4 KiB pages 512/513; `pfn_2m = 2` -> 4 KiB pages 1024/1025.
                let _pad_to_512 = guard.alloc_run(512 - 11);
                let (leaf_2m_rwx_base0_pg, leaf_2m_rwx_base0_pfn) = guard.alloc_page();
                assert_eq!(leaf_2m_rwx_base0_pfn, 512);
                let (leaf_2m_rwx_base1_pg, leaf_2m_rwx_base1_pfn) = guard.alloc_page();
                assert_eq!(leaf_2m_rwx_base1_pfn, 513);

                let _pad_to_1024 = guard.alloc_run(1024 - 514);
                let (leaf_2m_alt_base0_pg, leaf_2m_alt_base0_pfn) = guard.alloc_page();
                assert_eq!(leaf_2m_alt_base0_pfn, 1024);
                let (leaf_2m_alt_base1_pg, leaf_2m_alt_base1_pfn) = guard.alloc_page();
                assert_eq!(leaf_2m_alt_base1_pfn, 1025);

                for canary_pg in [
                    leaf_1g_base0_pg,
                    leaf_1g_base1_pg,
                    poison_pg,
                    leaf_2m_rwx_base0_pg,
                    leaf_2m_rwx_base1_pg,
                    leaf_2m_alt_base0_pg,
                    leaf_2m_alt_base1_pg,
                ] {
                    canary_pg.as_ptr().write_bytes(0x88, PAGE_SIZE);
                }
                data_pg.as_ptr().write_bytes(0x77, PAGE_SIZE);

                let src_pml4 = src_pml4_pg.as_ptr().cast::<SlatPml4e>();
                let src_pdpt_1 = src_pdpt_1_pg.as_ptr().cast::<SlatPdpte>();
                let src_pdpt_2 = src_pdpt_2_pg.as_ptr().cast::<SlatPdpte>();
                let src_pd_1 = src_pd_1_pg.as_ptr().cast::<SlatPde>();
                let src_pd_2 = src_pd_2_pg.as_ptr().cast::<SlatPde>();
                let src_pt_1 = src_pt_1_pg.as_ptr().cast::<SlatPte>();
                let src_pt_2 = src_pt_2_pg.as_ptr().cast::<SlatPte>();

                // Non-leaf permissions explicitly cover Intel `R=0` write-only and execute-only
                // present entries across all 3 rollback levels (PML4, PDPT, PD).
                #[cfg(feature = "intel")]
                let (pml4_e1, pml4_e2, pdpt1_e1, pdpt1_e2, pdpt2_e1, pd1_e1, pd1_e2, pd2_e1) = (
                    arch_entries::table_pml4e(src_pdpt_1_pfn, false, false, true),
                    arch_entries::table_pml4e(src_pdpt_2_pfn, false, true, false),
                    arch_entries::table_pdpte(src_pd_1_pfn, false, true, false),
                    arch_entries::table_pdpte(src_pd_2_pfn, false, false, true),
                    arch_entries::table_pdpte(src_pd_2_pfn, false, true, false),
                    arch_entries::table_pde(src_pt_1_pfn, false, true, false),
                    arch_entries::table_pde(src_pt_2_pfn, false, false, true),
                    arch_entries::table_pde(src_pt_2_pfn, false, false, true),
                );
                #[cfg(feature = "amd")]
                let (pml4_e1, pml4_e2, pdpt1_e1, pdpt1_e2, pdpt2_e1, pd1_e1, pd1_e2, pd2_e1) = (
                    arch_entries::table_pml4e(src_pdpt_1_pfn, true, true, true),
                    arch_entries::table_pml4e(src_pdpt_2_pfn, true, false, true),
                    arch_entries::table_pdpte(src_pd_1_pfn, true, true, true),
                    arch_entries::table_pdpte(src_pd_2_pfn, true, false, true),
                    arch_entries::table_pdpte(src_pd_2_pfn, true, true, true),
                    arch_entries::table_pde(src_pt_1_pfn, true, true, true),
                    arch_entries::table_pde(src_pt_2_pfn, true, false, true),
                    arch_entries::table_pde(src_pt_2_pfn, true, true, true),
                );

                #[cfg(feature = "intel")]
                let (leaf_1g_alt, leaf_2m_alt) = (
                    arch_entries::leaf_1gb(0, false, false, true),
                    arch_entries::leaf_2mb(2, false, false, true),
                );
                #[cfg(feature = "amd")]
                let (leaf_1g_alt, leaf_2m_alt) = (
                    arch_entries::leaf_1gb(0, true, false, true),
                    arch_entries::leaf_2mb(2, true, false, true),
                );

                write_entry(src_pml4, 0x001, pml4_e1);
                write_entry(
                    src_pml4,
                    0x004,
                    SlatPml4e::from(arch_entries::non_present_raw(poison_pfn, false)),
                );
                write_entry(src_pml4, 0x010, pml4_e2);

                write_entry(
                    src_pdpt_1,
                    0x002,
                    arch_entries::leaf_1gb(0, true, true, true),
                );
                write_entry(
                    src_pdpt_1,
                    0x003,
                    SlatPdpte::from(arch_entries::non_present_raw(poison_pfn, false)),
                );
                write_entry(src_pdpt_1, 0x004, leaf_1g_alt);
                write_entry(src_pdpt_1, 0x010, pdpt1_e1);
                write_entry(src_pdpt_1, 0x020, pdpt1_e2);

                write_entry(src_pd_1, 0x001, arch_entries::leaf_2mb(1, true, true, true));
                write_entry(
                    src_pd_1,
                    0x002,
                    SlatPde::from(arch_entries::non_present_raw(poison_pfn, false)),
                );
                write_entry(src_pd_1, 0x003, leaf_2m_alt);
                write_entry(src_pd_1, 0x005, pd1_e1);
                write_entry(src_pd_1, 0x009, pd1_e2);

                write_entry(src_pd_2, 0x003, pd2_e1);
                write_entry(src_pdpt_2, 0x007, pdpt2_e1);

                write_entry(
                    src_pt_1,
                    0x001,
                    arch_entries::leaf_4k(data_pfn, true, true, true),
                );
                write_entry(
                    src_pt_2,
                    0x002,
                    arch_entries::leaf_4k(data_pfn, true, true, true),
                );

                let tracked = [
                    leaf_1g_base0_pg,
                    leaf_1g_base1_pg,
                    src_pml4_pg,
                    src_pdpt_1_pg,
                    src_pdpt_2_pg,
                    src_pd_1_pg,
                    src_pd_2_pg,
                    src_pt_1_pg,
                    src_pt_2_pg,
                    poison_pg,
                    data_pg,
                    leaf_2m_rwx_base0_pg,
                    leaf_2m_rwx_base1_pg,
                    leaf_2m_alt_base0_pg,
                    leaf_2m_alt_base1_pg,
                ];
                let snaps: Vec<Vec<u8>> = tracked.iter().map(|&p| snapshot_page(p)).collect();

                let hv_root = Cr3((src_pml4_pfn << PAGE_SHIFT) | arch_entries::REALISTIC_METADATA);
                init_from(hv_root);

                // Hold a single bulk filler outside the OOM sweep loops so each iteration only
                // adjusts a small window (32 pages), preserving exact `free_count()` invariants
                // while keeping Miri execution fast.
                let total_free = page::free_count();
                let bulk_pages = total_free - 32;
                let _bulk_filler = guard.alloc_run(bulk_pages);

                // Exhaustive `init_shadow()` OOM sweep: budget 0 (root OOM) through TOTAL_NEEDED-1
                // (fails on the very last PT of the second PML4E's DAG branch).
                let baseline_free = page::free_count();
                assert_eq!(baseline_free, 32);
                for budget in 0..TOTAL_NEEDED {
                    let filler_pages = baseline_free - budget;
                    let filler = TempRunGuard::alloc(filler_pages);
                    assert_eq!(page::free_count(), budget);

                    assert!(
                        !init_shadow(),
                        "init_shadow must fail with budget={budget} < {TOTAL_NEEDED}"
                    );
                    assert_eq!(
                        shadow().raw(),
                        0,
                        "SHADOW must stay 0 on OOM budget={budget}"
                    );
                    assert_eq!(
                        page::free_count(),
                        budget,
                        "exact free_count must be restored on OOM budget={budget}"
                    );

                    // Return filler and verify source/poison/data/large-leaf canary pages are untouched.
                    filler.free_now();
                    assert_eq!(page::free_count(), baseline_free);
                    for (pg, snap) in tracked.iter().zip(snaps.iter()) {
                        assert_eq!(&snapshot_page(*pg), snap);
                    }
                }

                // Exhaustive direct `deep_copy(src_pml4, caller_root)` OOM sweep: budget 0..CHILDREN_NEEDED.
                // Caller retains ownership of `caller_root`, and `deep_copy` restores it to all zeros.
                for budget in 0..CHILDREN_NEEDED {
                    let caller_root = TempRunGuard::alloc(1);
                    let free_after_root = page::free_count();
                    let filler_pages = free_after_root - budget;
                    let filler = TempRunGuard::alloc(filler_pages);
                    assert_eq!(page::free_count(), budget);

                    assert!(
                        !deep_copy(src_pml4, caller_root.as_ptr().cast::<SlatPml4e>()),
                        "deep_copy must fail with child budget={budget} < {CHILDREN_NEEDED}"
                    );
                    assert_eq!(
                        page::free_count(),
                        budget,
                        "deep_copy must leak 0 child pages and must not free caller_root"
                    );
                    for slot in 0..PAGING_ENTRY_COUNT {
                        assert_eq!(
                            u64::from(read_entry(caller_root.as_ptr().cast::<SlatPml4e>(), slot)),
                            0,
                            "caller_root[{slot}] must be zeroed after OOM rollback"
                        );
                    }

                    filler.free_now();
                    // Freeing `caller_root` here also verifies `deep_copy` did not double-free it.
                    caller_root.free_now();
                    assert_eq!(page::free_count(), baseline_free);
                    for (pg, snap) in tracked.iter().zip(snaps.iter()) {
                        assert_eq!(&snapshot_page(*pg), snap);
                    }
                }

                // Post-OOM retry with exact minimum budget (`TOTAL_NEEDED`) must succeed cleanly!
                let exact_filler_pages = baseline_free - TOTAL_NEEDED;
                let exact_filler = TempRunGuard::alloc(exact_filler_pages);
                assert_eq!(page::free_count(), TOTAL_NEEDED);
                assert!(init_shadow());
                assert_eq!(page::free_count(), 0);
                assert_ne!(shadow().raw(), 0);
                assert_eq!(
                    shadow().raw() & !ROOT_PFN_MASK,
                    hv_root.raw() & !ROOT_PFN_MASK
                );

                // Verify translations across all branches (4 KiB, 2 MiB, 1 GiB, and X-only large leaves).
                let gpa_pt1 = gpa_from_indices(0x001, 0x010, 0x005, 0x001, 0x456);
                let gpa_pt2 = gpa_from_indices(0x001, 0x010, 0x009, 0x002, 0x789);
                let gpa_dag = gpa_from_indices(0x010, 0x007, 0x003, 0x002, 0xabc);
                let gpa_1g_rwx = gpa_from_indices(0x001, 0x002, 0x000, 0x000, 0x123);
                let gpa_1g_alt = gpa_from_indices(0x001, 0x004, 0x000, 0x000, 0x234);
                let gpa_2m_rwx = gpa_from_indices(0x001, 0x010, 0x001, 0x000, 0x345);
                let gpa_2m_alt = gpa_from_indices(0x001, 0x010, 0x003, 0x000, 0x456);
                assert_eq!(
                    mem::translate_slat(shadow(), gpa_pt1),
                    (data_pfn << PAGE_SHIFT) | 0x456
                );
                assert_eq!(
                    mem::translate_slat(shadow(), gpa_pt2),
                    (data_pfn << PAGE_SHIFT) | 0x789
                );
                assert_eq!(
                    mem::translate_slat(shadow(), gpa_dag),
                    (data_pfn << PAGE_SHIFT) | 0xabc
                );
                assert_eq!(mem::translate_slat(hv_root, gpa_1g_rwx), 0x123);
                assert_eq!(mem::translate_slat(shadow(), gpa_1g_rwx), 0x123);
                assert_eq!(
                    mem::translate_slat(hv_root, gpa_2m_rwx),
                    (1u64 << LARGE_PAGE_SHIFT) | 0x345
                );
                assert_eq!(
                    mem::translate_slat(shadow(), gpa_2m_rwx),
                    (1u64 << LARGE_PAGE_SHIFT) | 0x345
                );
                assert_eq!(mem::translate_slat(hv_root, gpa_1g_alt), 0x234);
                assert_eq!(
                    mem::translate_slat(hv_root, gpa_2m_alt),
                    (2u64 << LARGE_PAGE_SHIFT) | 0x456
                );
                #[cfg(feature = "intel")]
                {
                    // Intel X-only large leaves become non-present (`R=W=X=0`) in shadow.
                    assert_eq!(mem::translate_slat(shadow(), gpa_1g_alt), 0);
                    assert_eq!(mem::translate_slat(shadow(), gpa_2m_alt), 0);
                }
                #[cfg(feature = "amd")]
                {
                    assert_eq!(mem::translate_slat(shadow(), gpa_1g_alt), 0x234);
                    assert_eq!(
                        mem::translate_slat(shadow(), gpa_2m_alt),
                        (2u64 << LARGE_PAGE_SHIFT) | 0x456
                    );
                }
                for (pg, snap) in tracked.iter().zip(snaps.iter()) {
                    assert_eq!(&snapshot_page(*pg), snap);
                }

                exact_filler.free_now();
            });
        }
    }

    #[test]
    fn source_frame_zero_and_destination_frame_zero_vs_all_zero_sentinel() {
        // SAFETY: Serialized single-threaded test; no pointers or threads escape the closure.
        unsafe {
            with_slat_arena(|_arena_base, guard| {
                // --- Part 1: Viable source root at physical frame 0 (including AMD raw root 0
                //             and metadata-bearing frame-0 EPT/NPT root). ---
                let (src0_pml4_pg, src0_pml4_pfn) = guard.alloc_page();
                assert_eq!(src0_pml4_pfn, 0, "source PML4 must occupy physical frame 0");
                let (src0_pdpt_pg, src0_pdpt_pfn) = guard.alloc_page();
                let (src0_pd_pg, src0_pd_pfn) = guard.alloc_page();
                let (src0_pt_pg, src0_pt_pfn) = guard.alloc_page();

                write_entry(
                    src0_pml4_pg.as_ptr().cast::<SlatPml4e>(),
                    0x001,
                    arch_entries::table_pml4e(src0_pdpt_pfn, true, true, true),
                );
                write_entry(
                    src0_pdpt_pg.as_ptr().cast::<SlatPdpte>(),
                    0x002,
                    arch_entries::table_pdpte(src0_pd_pfn, true, true, true),
                );
                write_entry(
                    src0_pd_pg.as_ptr().cast::<SlatPde>(),
                    0x003,
                    arch_entries::table_pde(src0_pt_pfn, true, true, true),
                );
                write_entry(
                    src0_pt_pg.as_ptr().cast::<SlatPte>(),
                    0x004,
                    arch_entries::leaf_4k(0x999, true, true, true),
                );

                let gpa = gpa_from_indices(0x001, 0x002, 0x003, 0x004, 0x111);
                let expected_hpa = (0x999u64 << PAGE_SHIFT) | 0x111;

                // Test raw Cr3(0) (valid AMD nCR3 at PFN 0 with zero metadata) AND realistic
                // metadata-bearing frame-0 root (e.g. Intel EPTP with PFN 0).
                for root_meta in [0u64, arch_entries::REALISTIC_METADATA] {
                    let hv = Cr3(root_meta);
                    assert_eq!(hv.address_of_page_directory(), 0);
                    let free_before = page::free_count();
                    init_from(hv);
                    assert_eq!(hyperv(), hv);

                    assert!(
                        init_shadow(),
                        "init_shadow must accept valid source root at physical frame 0 (meta={root_meta:#x})"
                    );
                    let sh = shadow();
                    assert_ne!(sh.raw(), 0);
                    assert_eq!(sh.raw() & !ROOT_PFN_MASK, root_meta);
                    assert_ne!(sh.address_of_page_directory(), 0);
                    assert_eq!(page::free_count(), free_before - 4);
                    assert_eq!(mem::translate_slat(hv, gpa), expected_hpa);
                    assert_eq!(mem::translate_slat(sh, gpa), expected_hpa);

                    guard.reset_roots();
                    assert_eq!(page::free_count(), free_before);
                }

                // Release Part 1 source pages so we can place source at frame >= 1 and leave
                // frame 0 free for destination allocation in Part 2 & Part 3.
                guard.release_all_owned();
                assert_eq!(page::free_count(), HVA_HEAP_PAGE_COUNT);

                // --- Part 2 & 3: Destination root allocated at physical frame 0 (`dest_pfn == 0`). ---
                let temp_p0 = page::alloc(1).expect("page 0 should be available");
                assert_eq!(page::index_of(temp_p0.as_ptr()), Some(0));

                let (src1_pml4_pg, src1_pml4_pfn) = guard.alloc_page();
                assert_eq!(src1_pml4_pfn, 1);
                let (src1_pdpt_pg, src1_pdpt_pfn) = guard.alloc_page();
                let (src1_pd_pg, src1_pd_pfn) = guard.alloc_page();
                let (src1_pt_pg, src1_pt_pfn) = guard.alloc_page();

                write_entry(
                    src1_pml4_pg.as_ptr().cast::<SlatPml4e>(),
                    0x001,
                    arch_entries::table_pml4e(src1_pdpt_pfn, true, true, true),
                );
                write_entry(
                    src1_pdpt_pg.as_ptr().cast::<SlatPdpte>(),
                    0x002,
                    arch_entries::table_pdpte(src1_pd_pfn, true, true, true),
                );
                write_entry(
                    src1_pd_pg.as_ptr().cast::<SlatPde>(),
                    0x003,
                    arch_entries::table_pde(src1_pt_pfn, true, true, true),
                );
                write_entry(
                    src1_pt_pg.as_ptr().cast::<SlatPte>(),
                    0x004,
                    arch_entries::leaf_4k(0x888, true, true, true),
                );

                // Free page 0 so first-fit `page::alloc(1)` assigns PFN 0 to `dest_pml4`.
                page::free(temp_p0.as_ptr(), 1);
                let free_with_p0 = page::free_count();
                let expected_hpa_1 = (0x888u64 << PAGE_SHIFT) | 0x111;

                // Part 2 (positive control): dest PFN 0 with nonzero low or high root metadata
                // produces a nonzero `SHADOW` encoding and MUST SUCCEED.
                for meta in [arch_entries::REALISTIC_METADATA, 1u64 << 62] {
                    let hv = Cr3((src1_pml4_pfn << PAGE_SHIFT) | meta);
                    init_from(hv);
                    assert!(
                        init_shadow(),
                        "dest PFN 0 with nonzero metadata {meta:#x} must succeed"
                    );
                    let sh = shadow();
                    assert_eq!(sh.address_of_page_directory(), 0);
                    assert_eq!(sh.raw(), meta);
                    assert_eq!(page::free_count(), free_with_p0 - 4);
                    assert_eq!(mem::translate_slat(sh, gpa), expected_hpa_1);

                    guard.reset_roots();
                    assert_eq!(page::free_count(), free_with_p0);
                }

                // Part 3 (negative sentinel control): dest PFN 0 with ALL-ZERO metadata yields
                // `sh.raw() == 0` (colliding with the uninitialized sentinel) -> MUST REJECT,
                // free page 0 cleanly, and leave `SHADOW == 0`.
                let hv_zero_meta = Cr3(src1_pml4_pfn << PAGE_SHIFT);
                init_from(hv_zero_meta);
                assert!(
                    !init_shadow(),
                    "dest PFN 0 with all-zero metadata must reject colliding raw-0 sentinel"
                );
                assert_eq!(shadow().raw(), 0);
                assert_eq!(page::free_count(), free_with_p0);

                // Positive retry with identical `hv_zero_meta` once frame 0 is occupied (dest PFN != 0):
                let (_occ_p0, occ_p0_pfn) = guard.alloc_page();
                assert_eq!(occ_p0_pfn, 0);
                let free_no_p0 = page::free_count();
                assert!(init_shadow());
                let sh = shadow();
                assert_ne!(sh.raw(), 0);
                assert_ne!(sh.address_of_page_directory(), 0);
                assert_eq!(sh.raw() & !ROOT_PFN_MASK, 0);
                assert_eq!(page::free_count(), free_no_p0 - 4);
                assert_eq!(mem::translate_slat(sh, gpa), expected_hpa_1);

                // Part 4: Interior child page allocated at PFN 0 during `deep_copy` (both OOM
                // rollback and full copy succeed cleanly).
                guard.reset_roots();
                guard.release_all_owned();
                let temp_p0_child = page::alloc(1).expect("page 0");
                let (c_src_pml4_pg, _c_src_pml4_pfn) = guard.alloc_page();
                let (c_src_pdpt_pg, c_src_pdpt_pfn) = guard.alloc_page();
                let (c_src_pd_pg, c_src_pd_pfn) = guard.alloc_page();
                let (c_src_pt_pg, c_src_pt_pfn) = guard.alloc_page();
                let (c_dest_root_pg, _c_dest_root_pfn) = guard.alloc_page();

                write_entry(
                    c_src_pml4_pg.as_ptr().cast::<SlatPml4e>(),
                    0x001,
                    arch_entries::table_pml4e(c_src_pdpt_pfn, true, true, true),
                );
                write_entry(
                    c_src_pdpt_pg.as_ptr().cast::<SlatPdpte>(),
                    0x002,
                    arch_entries::table_pdpte(c_src_pd_pfn, true, true, true),
                );
                write_entry(
                    c_src_pd_pg.as_ptr().cast::<SlatPde>(),
                    0x003,
                    arch_entries::table_pde(c_src_pt_pfn, true, true, true),
                );
                write_entry(
                    c_src_pt_pg.as_ptr().cast::<SlatPte>(),
                    0x004,
                    arch_entries::leaf_4k(0x777, true, true, true),
                );

                // Free page 0 so first child (dest PDPT) is allocated at PFN 0!
                page::free(temp_p0_child.as_ptr(), 1);
                let free_before_child_p0 = page::free_count();

                // Budget = 2 pages (dest PDPT at PFN 0 + dest PD, then PT OOM -> rolls back PDPT at PFN 0!).
                let filler_n = free_before_child_p0 - 2;
                let filler = page::alloc(filler_n).expect("filler");
                assert!(!deep_copy(
                    c_src_pml4_pg.as_ptr().cast::<SlatPml4e>().cast_const(),
                    c_dest_root_pg.as_ptr().cast::<SlatPml4e>(),
                ));
                assert_eq!(page::free_count(), 2);
                assert_eq!(
                    u64::from(read_entry(
                        c_dest_root_pg.as_ptr().cast::<SlatPml4e>(),
                        0x001
                    )),
                    0
                );
                page::free(filler.as_ptr(), filler_n);
                assert_eq!(page::free_count(), free_before_child_p0);

                // Full copy with child PDPT at PFN 0 succeeds and frees cleanly.
                assert!(deep_copy(
                    c_src_pml4_pg.as_ptr().cast::<SlatPml4e>().cast_const(),
                    c_dest_root_pg.as_ptr().cast::<SlatPml4e>(),
                ));
                assert_eq!(
                    read_entry(c_dest_root_pg.as_ptr().cast::<SlatPml4e>(), 0x001)
                        .page_frame_number(),
                    0
                );
                deep_copy::free_unpublished_children(c_dest_root_pg.as_ptr().cast::<SlatPml4e>());
                assert_eq!(page::free_count(), free_before_child_p0);

                // Part 5: Viable source child table at physical frame 0 at EVERY child level
                // (source PDPT at PFN 0, source PD at PFN 0, and source PT at PFN 0).
                for child_level in 0..3usize {
                    guard.reset_roots();
                    guard.release_all_owned();
                    assert_eq!(page::free_count(), HVA_HEAP_PAGE_COUNT);

                    let (p0_pg, p0_pfn) = guard.alloc_page();
                    assert_eq!(p0_pfn, 0);
                    let (p1_pg, p1_pfn) = guard.alloc_page();
                    let (p2_pg, p2_pfn) = guard.alloc_page();
                    let (p3_pg, p3_pfn) = guard.alloc_page();

                    let (
                        (s_pml4_pg, s_pml4_pfn),
                        (s_pdpt_pg, s_pdpt_pfn),
                        (s_pd_pg, s_pd_pfn),
                        (s_pt_pg, s_pt_pfn),
                    ) = match child_level {
                        0 => (
                            (p1_pg, p1_pfn),
                            (p0_pg, p0_pfn),
                            (p2_pg, p2_pfn),
                            (p3_pg, p3_pfn),
                        ),
                        1 => (
                            (p1_pg, p1_pfn),
                            (p2_pg, p2_pfn),
                            (p0_pg, p0_pfn),
                            (p3_pg, p3_pfn),
                        ),
                        _ => (
                            (p1_pg, p1_pfn),
                            (p2_pg, p2_pfn),
                            (p3_pg, p3_pfn),
                            (p0_pg, p0_pfn),
                        ),
                    };

                    let src_leaf = arch_entries::leaf_4k(0x666, true, true, true);
                    write_entry(
                        s_pml4_pg.as_ptr().cast::<SlatPml4e>(),
                        0x001,
                        arch_entries::table_pml4e(s_pdpt_pfn, true, true, true),
                    );
                    write_entry(
                        s_pdpt_pg.as_ptr().cast::<SlatPdpte>(),
                        0x002,
                        arch_entries::table_pdpte(s_pd_pfn, true, true, true),
                    );
                    write_entry(
                        s_pd_pg.as_ptr().cast::<SlatPde>(),
                        0x003,
                        arch_entries::table_pde(s_pt_pfn, true, true, true),
                    );
                    write_entry(s_pt_pg.as_ptr().cast::<SlatPte>(), 0x004, src_leaf);

                    let free_before_lvl = page::free_count();
                    let hv = Cr3((s_pml4_pfn << PAGE_SHIFT) | arch_entries::REALISTIC_METADATA);
                    init_from(hv);
                    assert!(
                        init_shadow(),
                        "init_shadow must succeed when source child level {child_level} is at PFN 0"
                    );
                    let sh = shadow();
                    assert_eq!(page::free_count(), free_before_lvl - 4);
                    let exp_hpa = (0x666u64 << PAGE_SHIFT) | 0x111;
                    assert_eq!(mem::translate_slat(hv, gpa), exp_hpa);
                    assert_eq!(mem::translate_slat(sh, gpa), exp_hpa);

                    // Confirm every shadow table PFN is nonzero and distinct from the source PFN-0 table.
                    let sh_pml4_pfn = sh.address_of_page_directory();
                    let sh_pml4 = mem::map_phys::<SlatPml4e>((sh_pml4_pfn << PAGE_SHIFT) as usize)
                        .cast_const();
                    let sh_pdpt_pfn = read_entry(sh_pml4, 0x001).page_frame_number();
                    let sh_pdpt = mem::map_phys::<SlatPdpte>((sh_pdpt_pfn << PAGE_SHIFT) as usize)
                        .cast_const();
                    let sh_pd_pfn = read_entry(sh_pdpt, 0x002).page_frame_number();
                    let sh_pd =
                        mem::map_phys::<SlatPde>((sh_pd_pfn << PAGE_SHIFT) as usize).cast_const();
                    let sh_pt_pfn = read_entry(sh_pd, 0x003).page_frame_number();
                    let sh_pt =
                        mem::map_phys::<SlatPte>((sh_pt_pfn << PAGE_SHIFT) as usize).cast_const();
                    for pfn in [sh_pml4_pfn, sh_pdpt_pfn, sh_pd_pfn, sh_pt_pfn] {
                        assert_ne!(pfn, 0);
                    }
                    assert_eq!(
                        u64::from(read_entry(sh_pt, 0x004)),
                        clear_execute_expected(src_leaf)
                    );
                }

                // Part 6: Completed owned PFN-0 sibling rollback (NOT just direct failed child
                // free) across all 3 rollback levels: `rollback_pml4` (via public `deep_copy`),
                // `rollback_pdpt`, and `rollback_pd`.
                //
                // 6a. `rollback_pml4`: completed owned PDPT sibling at PFN 0 (with full PD+PT
                //     descendants) written to `dest_pml4[0x001]` before `pml4[0x003]` OOMs.
                guard.reset_roots();
                guard.release_all_owned();
                {
                    let tmp_p0 = TempRunGuard::alloc(1);
                    assert_eq!(page::index_of(tmp_p0.as_ptr()), Some(0));
                    let (s_pml4_pg, _) = guard.alloc_page();
                    let (s_pdpt_1_pg, s_pdpt_1_pfn) = guard.alloc_page();
                    let (s_pdpt_2_pg, s_pdpt_2_pfn) = guard.alloc_page();
                    let (s_pd_1_pg, s_pd_1_pfn) = guard.alloc_page();
                    let (s_pt_1_pg, s_pt_1_pfn) = guard.alloc_page();
                    let (s_poison_pg, s_poison_pfn) = guard.alloc_page();
                    let (dest_root_pg, _) = guard.alloc_page();
                    s_poison_pg.as_ptr().write_bytes(0x88, PAGE_SIZE);
                    let poison_snap = snapshot_page(s_poison_pg);

                    write_entry(
                        s_pml4_pg.as_ptr().cast::<SlatPml4e>(),
                        0x001,
                        arch_entries::table_pml4e(s_pdpt_1_pfn, true, true, true),
                    );
                    write_entry(
                        s_pml4_pg.as_ptr().cast::<SlatPml4e>(),
                        0x002,
                        SlatPml4e::from(arch_entries::non_present_raw(s_poison_pfn, false)),
                    );
                    write_entry(
                        s_pml4_pg.as_ptr().cast::<SlatPml4e>(),
                        0x003,
                        arch_entries::table_pml4e(s_pdpt_2_pfn, true, true, true),
                    );
                    write_entry(
                        s_pdpt_1_pg.as_ptr().cast::<SlatPdpte>(),
                        0x001,
                        arch_entries::table_pdpte(s_pd_1_pfn, true, true, true),
                    );
                    write_entry(
                        s_pd_1_pg.as_ptr().cast::<SlatPde>(),
                        0x001,
                        arch_entries::table_pde(s_pt_1_pfn, true, true, true),
                    );
                    write_entry(
                        s_pt_1_pg.as_ptr().cast::<SlatPte>(),
                        0x001,
                        arch_entries::leaf_4k(0x555, true, true, true),
                    );
                    write_entry(
                        s_pdpt_2_pg.as_ptr().cast::<SlatPdpte>(),
                        0x001,
                        arch_entries::leaf_1gb(0, true, true, true),
                    );

                    // Free page 0 so completed sibling `dest_pdpt_1` gets PFN 0; leave budget = 3
                    // so `pml4[0x001]` completes (writing PFN 0 into `dest_root[0x001]`) and
                    // `pml4[0x003]` OOMs, forcing `rollback_pml4` to free completed PFN 0.
                    tmp_p0.free_now();
                    let free_avail = page::free_count();
                    let filler = TempRunGuard::alloc(free_avail - 3);
                    assert_eq!(page::free_count(), 3);

                    assert!(!deep_copy(
                        s_pml4_pg.as_ptr().cast::<SlatPml4e>().cast_const(),
                        dest_root_pg.as_ptr().cast::<SlatPml4e>(),
                    ));
                    assert_eq!(page::free_count(), 3);
                    for slot in 0..PAGING_ENTRY_COUNT {
                        assert_eq!(
                            u64::from(read_entry(dest_root_pg.as_ptr().cast::<SlatPml4e>(), slot)),
                            0
                        );
                    }
                    assert_eq!(snapshot_page(s_poison_pg), poison_snap);

                    // Prove page 0 itself was actually freed back to the allocator.
                    let probe_p0 = TempRunGuard::alloc(1);
                    assert_eq!(page::index_of(probe_p0.as_ptr()), Some(0));
                    probe_p0.free_now();
                    filler.free_now();
                    assert_eq!(page::free_count(), free_avail);
                }

                // 6b. `rollback_pdpt`: completed owned PD sibling at PFN 0 (with PT child) written
                //     to `dest_pdpt[0x001]` before `pdpt[0x003]` OOMs.
                guard.release_all_owned();
                {
                    let tmp_p0 = TempRunGuard::alloc(1);
                    assert_eq!(page::index_of(tmp_p0.as_ptr()), Some(0));
                    let (s_pdpt_pg, _) = guard.alloc_page();
                    let (s_pd_1_pg, s_pd_1_pfn) = guard.alloc_page();
                    let (s_pd_2_pg, s_pd_2_pfn) = guard.alloc_page();
                    let (s_pt_1_pg, s_pt_1_pfn) = guard.alloc_page();
                    let (s_poison_pg, s_poison_pfn) = guard.alloc_page();
                    let (dest_pdpt_pg, _) = guard.alloc_page();
                    s_poison_pg.as_ptr().write_bytes(0x88, PAGE_SIZE);
                    let poison_snap = snapshot_page(s_poison_pg);

                    write_entry(
                        s_pdpt_pg.as_ptr().cast::<SlatPdpte>(),
                        0x001,
                        arch_entries::table_pdpte(s_pd_1_pfn, true, true, true),
                    );
                    write_entry(
                        s_pdpt_pg.as_ptr().cast::<SlatPdpte>(),
                        0x002,
                        SlatPdpte::from(arch_entries::non_present_raw(s_poison_pfn, false)),
                    );
                    write_entry(
                        s_pdpt_pg.as_ptr().cast::<SlatPdpte>(),
                        0x003,
                        arch_entries::table_pdpte(s_pd_2_pfn, true, true, true),
                    );
                    write_entry(
                        s_pd_1_pg.as_ptr().cast::<SlatPde>(),
                        0x001,
                        arch_entries::table_pde(s_pt_1_pfn, true, true, true),
                    );
                    write_entry(
                        s_pt_1_pg.as_ptr().cast::<SlatPte>(),
                        0x001,
                        arch_entries::leaf_4k(0x444, true, true, true),
                    );
                    write_entry(
                        s_pd_2_pg.as_ptr().cast::<SlatPde>(),
                        0x001,
                        arch_entries::leaf_2mb(1, true, true, true),
                    );

                    tmp_p0.free_now();
                    let free_avail = page::free_count();
                    let filler = TempRunGuard::alloc(free_avail - 2);
                    assert_eq!(page::free_count(), 2);

                    assert!(!deep_copy::copy_pdpt_for_test(
                        s_pdpt_pg.as_ptr().cast::<SlatPdpte>().cast_const(),
                        dest_pdpt_pg.as_ptr().cast::<SlatPdpte>(),
                    ));
                    assert_eq!(page::free_count(), 2);
                    for slot in 0..PAGING_ENTRY_COUNT {
                        assert_eq!(
                            u64::from(read_entry(dest_pdpt_pg.as_ptr().cast::<SlatPdpte>(), slot)),
                            0
                        );
                    }
                    assert_eq!(snapshot_page(s_poison_pg), poison_snap);

                    let probe_p0 = TempRunGuard::alloc(1);
                    assert_eq!(page::index_of(probe_p0.as_ptr()), Some(0));
                    probe_p0.free_now();
                    filler.free_now();
                    assert_eq!(page::free_count(), free_avail);
                }

                // 6c. `rollback_pd`: completed owned PT sibling at PFN 0 written to `dest_pd[0x001]`
                //     before `pd[0x003]` OOMs.
                guard.release_all_owned();
                {
                    let tmp_p0 = TempRunGuard::alloc(1);
                    assert_eq!(page::index_of(tmp_p0.as_ptr()), Some(0));
                    let (s_pd_pg, _) = guard.alloc_page();
                    let (s_pt_1_pg, s_pt_1_pfn) = guard.alloc_page();
                    let (s_pt_2_pg, s_pt_2_pfn) = guard.alloc_page();
                    let (s_poison_pg, s_poison_pfn) = guard.alloc_page();
                    let (dest_pd_pg, _) = guard.alloc_page();
                    s_poison_pg.as_ptr().write_bytes(0x88, PAGE_SIZE);
                    let poison_snap = snapshot_page(s_poison_pg);

                    write_entry(
                        s_pd_pg.as_ptr().cast::<SlatPde>(),
                        0x001,
                        arch_entries::table_pde(s_pt_1_pfn, true, true, true),
                    );
                    write_entry(
                        s_pd_pg.as_ptr().cast::<SlatPde>(),
                        0x002,
                        SlatPde::from(arch_entries::non_present_raw(s_poison_pfn, false)),
                    );
                    write_entry(
                        s_pd_pg.as_ptr().cast::<SlatPde>(),
                        0x003,
                        arch_entries::table_pde(s_pt_2_pfn, true, true, true),
                    );
                    write_entry(
                        s_pt_1_pg.as_ptr().cast::<SlatPte>(),
                        0x001,
                        arch_entries::leaf_4k(0x333, true, true, true),
                    );
                    write_entry(
                        s_pt_2_pg.as_ptr().cast::<SlatPte>(),
                        0x001,
                        arch_entries::leaf_4k(0x334, true, true, true),
                    );

                    tmp_p0.free_now();
                    let free_avail = page::free_count();
                    let filler = TempRunGuard::alloc(free_avail - 1);
                    assert_eq!(page::free_count(), 1);

                    assert!(!deep_copy::copy_pd_for_test(
                        s_pd_pg.as_ptr().cast::<SlatPde>().cast_const(),
                        dest_pd_pg.as_ptr().cast::<SlatPde>(),
                    ));
                    assert_eq!(page::free_count(), 1);
                    for slot in 0..PAGING_ENTRY_COUNT {
                        assert_eq!(
                            u64::from(read_entry(dest_pd_pg.as_ptr().cast::<SlatPde>(), slot)),
                            0
                        );
                    }
                    assert_eq!(snapshot_page(s_poison_pg), poison_snap);

                    let probe_p0 = TempRunGuard::alloc(1);
                    assert_eq!(page::index_of(probe_p0.as_ptr()), Some(0));
                    probe_p0.free_now();
                    filler.free_now();
                    assert_eq!(page::free_count(), free_avail);
                }
            });
        }
    }

    #[test]
    fn checked_top_level_pointers_and_unrepresentable_destination_pfn() {
        // SAFETY: Serialized single-threaded test; no pointers or threads escape the closure.
        unsafe {
            with_slat_arena(|arena_base, guard| {
                let (valid_src_pg, _src_pfn) = guard.alloc_page();
                let (poison_dest_pg, _dest_pfn) = guard.alloc_page();
                poison_dest_pg.as_ptr().write_bytes(0xA5, PAGE_SIZE);
                let dest_snap = snapshot_page(poison_dest_pg);

                let valid_src = valid_src_pg.as_ptr().cast::<SlatPml4e>().cast_const();
                let valid_dest = poison_dest_pg.as_ptr().cast::<SlatPml4e>();
                let free_before = page::free_count();

                // Checked null/misaligned rejection must access neither pointer and allocate nothing.
                let bad_src_cases = [
                    core::ptr::null::<SlatPml4e>(),
                    valid_src_pg
                        .as_ptr()
                        .add(1)
                        .cast::<SlatPml4e>()
                        .cast_const(),
                    valid_src_pg
                        .as_ptr()
                        .add(8)
                        .cast::<SlatPml4e>()
                        .cast_const(),
                    valid_src_pg
                        .as_ptr()
                        .add(2048)
                        .cast::<SlatPml4e>()
                        .cast_const(),
                    core::ptr::without_provenance::<SlatPml4e>(8),
                ];
                for bad_src in bad_src_cases {
                    assert!(!deep_copy(bad_src, valid_dest));
                    assert_eq!(snapshot_page(poison_dest_pg), dest_snap);
                    assert_eq!(page::free_count(), free_before);
                }

                let bad_dest_cases = [
                    core::ptr::null_mut::<SlatPml4e>(),
                    poison_dest_pg.as_ptr().add(1).cast::<SlatPml4e>(),
                    poison_dest_pg.as_ptr().add(8).cast::<SlatPml4e>(),
                    poison_dest_pg.as_ptr().add(2048).cast::<SlatPml4e>(),
                    core::ptr::without_provenance_mut::<SlatPml4e>(8),
                ];
                for bad_dest in bad_dest_cases {
                    assert!(!deep_copy(valid_src, bad_dest));
                    assert_eq!(page::free_count(), free_before);
                }
                assert!(!deep_copy(core::ptr::null(), core::ptr::null_mut()));
                assert_eq!(page::free_count(), free_before);

                // --- Part A: Isolate `init_shadow()` root `!pfn_fits_4k` guard (`B -> V` shifted map) ---
                // Leave ONLY 1 bad page (page 0 < shifted_base) free while pages 12..8192 are ALL
                // valid (`>= shifted_base`), so removing the root guard would allow downstream
                // `deep_copy` allocations to succeed and publish a truncated root.
                guard.release_all_owned();
                let low_hole = TempRunGuard::alloc(1); // single bad page: page 0
                assert_eq!(page::index_of(low_hole.as_ptr()), Some(0));
                let _pad_1_8 = guard.alloc_run(7); // pages 1..8 occupied
                let (s_pml4_pg, _) = guard.alloc_page(); // page 8 -> PFN 0 under shifted_base
                let (s_pdpt_pg, _) = guard.alloc_page(); // page 9 -> PFN 1 under shifted_base
                let (s_pd_pg, _) = guard.alloc_page(); // page 10 -> PFN 2 under shifted_base
                let (s_pt_pg, _) = guard.alloc_page(); // page 11 -> PFN 3 under shifted_base

                write_entry(
                    s_pml4_pg.as_ptr().cast::<SlatPml4e>(),
                    0x001,
                    arch_entries::table_pml4e(1, true, true, true),
                );
                write_entry(
                    s_pdpt_pg.as_ptr().cast::<SlatPdpte>(),
                    0x002,
                    arch_entries::table_pdpte(2, true, true, true),
                );
                write_entry(
                    s_pd_pg.as_ptr().cast::<SlatPde>(),
                    0x003,
                    arch_entries::table_pde(3, true, true, true),
                );
                write_entry(
                    s_pt_pg.as_ptr().cast::<SlatPte>(),
                    0x004,
                    arch_entries::leaf_4k(0x321, true, true, true),
                );
                let root_src_pages = [s_pml4_pg, s_pdpt_pg, s_pd_pg, s_pt_pg];
                let root_src_snaps: Vec<Vec<u8>> =
                    root_src_pages.iter().map(|&p| snapshot_page(p)).collect();

                // Free ONLY page 0 so the 1st allocation (root) is bad and all later allocations
                // (pages 12..8192) are valid under `shifted_base`.
                low_hole.free_now();
                let free_before_root = page::free_count();
                let shifted_base = arena_base.add(8 * PAGE_SIZE);
                let root_gpa = gpa_from_indices(0x001, 0x002, 0x003, 0x004, 0x123);
                let root_exp_hpa = (0x321u64 << PAGE_SHIFT) | 0x123;

                with_identity_map(shifted_base, || {
                    let hv_shifted = Cr3(arch_entries::REALISTIC_METADATA); // PFN 0 -> s_pml4_pg
                    init_from(hv_shifted);

                    // Negative case: `RejectOnly` ensures that even if an assertion failed after
                    // an unexpected truncated publication, unwind will never walk a truncated root.
                    guard.set_shadow_ownership(ShadowOwnership::RejectOnly);
                    assert!(
                        !init_shadow(),
                        "root !pfn_fits_4k guard must reject single bad page 0"
                    );
                    assert_eq!(shadow().raw(), 0);
                    assert_eq!(page::free_count(), free_before_root);
                    for (pg, snap) in root_src_pages.iter().zip(root_src_snaps.iter()) {
                        assert_eq!(&snapshot_page(*pg), snap);
                    }

                    // Positive control under the IDENTICAL `shifted_base`: occupy page 0 so all
                    // 4 allocations come from valid pages `>= 12`, then tear down inside this scope.
                    let occ_p0 = TempRunGuard::alloc(1);
                    assert_eq!(page::index_of(occ_p0.as_ptr()), Some(0));
                    let free_pos_root = page::free_count();
                    guard.set_shadow_ownership(ShadowOwnership::ValidUnder {
                        map_base: shifted_base,
                    });
                    assert!(
                        init_shadow(),
                        "positive control under identical shifted_base must succeed"
                    );
                    let sh = shadow();
                    assert_ne!(sh.raw(), 0);
                    assert_eq!(sh.raw() & !ROOT_PFN_MASK, arch_entries::REALISTIC_METADATA);
                    assert_eq!(page::free_count(), free_pos_root - 4);
                    assert_eq!(mem::translate_slat(sh, root_gpa), root_exp_hpa);

                    guard.reset_roots();
                    assert_eq!(page::free_count(), free_pos_root);
                    occ_p0.free_now();
                    guard.set_shadow_ownership(ShadowOwnership::ValidUnder {
                        map_base: arena_base,
                    });
                });

                // --- Part B: Isolate each interior `!pfn_fits_4k` guard (`copy_pml4`, `copy_pdpt`,
                //             `copy_pd`) at the exact 36-bit boundary (`V -> B` at PFN `1 << 36`) ---
                // With `boundary_base = arena_base.wrapping_byte_sub(((1 << 36) - k_valid) * PAGE_SIZE)`:
                // - arena pages `0..k_valid` have valid 36-bit PFNs `((1 << 36) - k_valid)..=(1 << 36) - 1`,
                // - arena page `k_valid` has the exact first unrepresentable PFN `1 << 36`.
                // Each target branch ends in a leaf-only table (zero downstream allocations), so
                // removing that level's guard cannot be masked by any deeper level.
                guard.release_all_owned();
                assert_eq!(page::free_count(), HVA_HEAP_PAGE_COUNT);

                struct TempChildrenGuard {
                    root: *mut SlatPml4e,
                    map_base: *mut u8,
                    armed: bool,
                }
                impl TempChildrenGuard {
                    fn free_now(&mut self) {
                        if self.armed {
                            self.armed = false;
                            // SAFETY: Positive-control children were validly built under `map_base`.
                            unsafe {
                                with_identity_map(self.map_base, || {
                                    deep_copy::free_unpublished_children(self.root);
                                });
                            }
                        }
                    }
                }
                impl Drop for TempChildrenGuard {
                    fn drop(&mut self) {
                        self.free_now();
                    }
                }

                let mut k_valid = 32usize;
                let mut boundary_base =
                    arena_base.wrapping_byte_sub(((1usize << 36) - k_valid) * PAGE_SIZE);
                if boundary_base.is_null() {
                    k_valid = 33;
                    boundary_base =
                        arena_base.wrapping_byte_sub(((1usize << 36) - k_valid) * PAGE_SIZE);
                }
                assert!(!boundary_base.is_null());
                assert!(boundary_base.addr().is_multiple_of(PAGE_SIZE));

                let (b_pml4_pg, _) = guard.alloc_page(); // idx 0
                let (b_pdpt_prev_pg, _) = guard.alloc_page(); // idx 1
                let (b_pdpt_leaf_pg, _) = guard.alloc_page(); // idx 2 (1 GiB leaf only: 0 downstream allocs)
                let (b_pdpt_target_pg, _) = guard.alloc_page(); // idx 3
                let (b_pd_prev_pg, _) = guard.alloc_page(); // idx 4
                let (b_pd_leaf_pg, _) = guard.alloc_page(); // idx 5 (2 MiB leaf only: 0 downstream allocs)
                let (b_pd_target_pg, _) = guard.alloc_page(); // idx 6
                let (b_pt_prev_pg, _) = guard.alloc_page(); // idx 7
                let (b_pt_target_pg, _) = guard.alloc_page(); // idx 8 (4 KiB leaf: 0 downstream allocs)
                let (b_poison_pg, _) = guard.alloc_page(); // idx 9
                let (b_caller_root_pg, _) = guard.alloc_page(); // idx 10
                assert_eq!(page::index_of(b_caller_root_pg.as_ptr()), Some(10));
                const SETUP_PAGES: usize = 11;

                b_poison_pg.as_ptr().write_bytes(0x88, PAGE_SIZE);

                let b_pml4 = b_pml4_pg.as_ptr().cast::<SlatPml4e>();
                let b_pdpt_prev = b_pdpt_prev_pg.as_ptr().cast::<SlatPdpte>();
                let b_pdpt_leaf = b_pdpt_leaf_pg.as_ptr().cast::<SlatPdpte>();
                let b_pdpt_target = b_pdpt_target_pg.as_ptr().cast::<SlatPdpte>();
                let b_pd_prev = b_pd_prev_pg.as_ptr().cast::<SlatPde>();
                let b_pd_leaf = b_pd_leaf_pg.as_ptr().cast::<SlatPde>();
                let b_pd_target = b_pd_target_pg.as_ptr().cast::<SlatPde>();
                let b_pt_prev = b_pt_prev_pg.as_ptr().cast::<SlatPte>();
                let b_pt_target = b_pt_target_pg.as_ptr().cast::<SlatPte>();
                let b_caller_root = b_caller_root_pg.as_ptr().cast::<SlatPml4e>();

                with_identity_map(boundary_base, || {
                    assert_eq!(
                        mem::pfn_for_map(arena_base.add(k_valid * PAGE_SIZE)),
                        1u64 << 36
                    );
                    let pfn_pdpt_prev = mem::pfn_for_map(b_pdpt_prev_pg.as_ptr());
                    let pfn_pdpt_leaf = mem::pfn_for_map(b_pdpt_leaf_pg.as_ptr());
                    let pfn_pdpt_target = mem::pfn_for_map(b_pdpt_target_pg.as_ptr());
                    let pfn_pd_prev = mem::pfn_for_map(b_pd_prev_pg.as_ptr());
                    let pfn_pd_leaf = mem::pfn_for_map(b_pd_leaf_pg.as_ptr());
                    let pfn_pd_target = mem::pfn_for_map(b_pd_target_pg.as_ptr());
                    let pfn_pt_prev = mem::pfn_for_map(b_pt_prev_pg.as_ptr());
                    let pfn_pt_target = mem::pfn_for_map(b_pt_target_pg.as_ptr());
                    let pfn_poison = mem::pfn_for_map(b_poison_pg.as_ptr());
                    let pfn_caller_root = mem::pfn_for_map(b_caller_root_pg.as_ptr());
                    let caller_cr3 = Cr3(pfn_caller_root << PAGE_SHIFT);

                    write_entry(
                        b_pdpt_prev,
                        0x001,
                        arch_entries::leaf_1gb(0x11, true, true, true),
                    );
                    write_entry(
                        b_pdpt_leaf,
                        0x001,
                        arch_entries::leaf_1gb(0x22, true, true, true),
                    );
                    write_entry(
                        b_pd_prev,
                        0x001,
                        arch_entries::leaf_2mb(0x33, true, true, true),
                    );
                    write_entry(
                        b_pd_leaf,
                        0x001,
                        arch_entries::leaf_2mb(0x44, true, true, true),
                    );
                    write_entry(
                        b_pt_prev,
                        0x001,
                        arch_entries::leaf_4k(0x555, true, true, true),
                    );
                    write_entry(
                        b_pt_target,
                        0x001,
                        arch_entries::leaf_4k(0x666, true, true, true),
                    );

                    write_entry(
                        b_pd_target,
                        0x001,
                        arch_entries::table_pde(pfn_pt_prev, true, true, true),
                    );
                    write_entry(
                        b_pd_target,
                        0x002,
                        SlatPde::from(arch_entries::non_present_raw(pfn_poison, false)),
                    );
                    write_entry(
                        b_pd_target,
                        0x003,
                        arch_entries::table_pde(pfn_pt_target, true, true, true),
                    );

                    let np_pml4 = SlatPml4e::from(arch_entries::non_present_raw(pfn_poison, false));
                    write_entry(
                        b_pml4,
                        0x001,
                        arch_entries::table_pml4e(pfn_pdpt_prev, true, true, true),
                    );
                    write_entry(b_pml4, 0x002, np_pml4);

                    let b_tracked = [
                        b_pml4_pg,
                        b_pdpt_prev_pg,
                        b_pdpt_leaf_pg,
                        b_pdpt_target_pg,
                        b_pd_prev_pg,
                        b_pd_leaf_pg,
                        b_pd_target_pg,
                        b_pt_prev_pg,
                        b_pt_target_pg,
                        b_poison_pg,
                    ];

                    let assert_root_all_zero = || {
                        for slot in 0..PAGING_ENTRY_COUNT {
                            assert_eq!(
                                u64::from(read_entry(b_caller_root, slot)),
                                0,
                                "caller_root[{slot}] must be zero"
                            );
                        }
                    };

                    // B1: Isolate `copy_pml4` `!pfn_fits_4k` guard (1 prior completed PDPT sibling
                    //     + nonzero NP slot + 0 downstream allocs on target PDPT).
                    write_entry(
                        b_pml4,
                        0x003,
                        arch_entries::table_pml4e(pfn_pdpt_leaf, true, true, true),
                    );
                    let snaps_b1: Vec<Vec<u8>> =
                        b_tracked.iter().map(|&p| snapshot_page(p)).collect();
                    {
                        let pad = TempRunGuard::alloc(k_valid - SETUP_PAGES - 1);
                        let free_neg = page::free_count();
                        assert!(
                            !deep_copy(b_pml4.cast_const(), b_caller_root),
                            "copy_pml4 guard must reject PFN 1<<36 with 0 downstream allocs"
                        );
                        assert_eq!(page::free_count(), free_neg);
                        assert_root_all_zero();
                        for (pg, snap) in b_tracked.iter().zip(snaps_b1.iter()) {
                            assert_eq!(&snapshot_page(*pg), snap);
                        }
                        pad.free_now();
                    }
                    {
                        // Positive control under identical `boundary_base` (2 valid pages before `k_valid`).
                        let pad = TempRunGuard::alloc(k_valid - SETUP_PAGES - 2);
                        let free_pos = page::free_count();
                        assert!(deep_copy(b_pml4.cast_const(), b_caller_root));
                        let mut ch_guard = TempChildrenGuard {
                            root: b_caller_root,
                            map_base: boundary_base,
                            armed: true,
                        };
                        assert_eq!(page::free_count(), free_pos - 2);
                        assert_eq!(
                            mem::translate_slat(
                                caller_cr3,
                                gpa_from_indices(0x001, 0x001, 0, 0, 0x11)
                            ),
                            (0x11u64 << LARGE_PAGE_1GB_SHIFT) | 0x11
                        );
                        assert_eq!(
                            mem::translate_slat(
                                caller_cr3,
                                gpa_from_indices(0x003, 0x001, 0, 0, 0x22)
                            ),
                            (0x22u64 << LARGE_PAGE_1GB_SHIFT) | 0x22
                        );
                        assert_eq!(read_entry(b_caller_root, 0x002), np_pml4);
                        ch_guard.free_now();
                        assert_eq!(page::free_count(), free_pos);
                        assert_root_all_zero();
                        pad.free_now();
                    }

                    // B2: Isolate `copy_pdpt` `!pfn_fits_4k` guard (prior completed PML4 & PDPT
                    //     siblings + nonzero NP slots + 0 downstream allocs on target PD).
                    write_entry(
                        b_pml4,
                        0x003,
                        arch_entries::table_pml4e(pfn_pdpt_target, true, true, true),
                    );
                    write_entry(
                        b_pdpt_target,
                        0x001,
                        arch_entries::table_pdpte(pfn_pd_prev, true, true, true),
                    );
                    write_entry(
                        b_pdpt_target,
                        0x002,
                        SlatPdpte::from(arch_entries::non_present_raw(pfn_poison, false)),
                    );
                    write_entry(
                        b_pdpt_target,
                        0x003,
                        arch_entries::table_pdpte(pfn_pd_leaf, true, true, true),
                    );
                    let snaps_b2: Vec<Vec<u8>> =
                        b_tracked.iter().map(|&p| snapshot_page(p)).collect();
                    {
                        let pad = TempRunGuard::alloc(k_valid - SETUP_PAGES - 3);
                        let free_neg = page::free_count();
                        assert!(
                            !deep_copy(b_pml4.cast_const(), b_caller_root),
                            "copy_pdpt guard must reject PFN 1<<36 with 0 downstream allocs"
                        );
                        assert_eq!(page::free_count(), free_neg);
                        assert_root_all_zero();
                        for (pg, snap) in b_tracked.iter().zip(snaps_b2.iter()) {
                            assert_eq!(&snapshot_page(*pg), snap);
                        }
                        pad.free_now();
                    }
                    {
                        // Positive control under identical `boundary_base` (4 valid pages before `k_valid`).
                        let pad = TempRunGuard::alloc(k_valid - SETUP_PAGES - 4);
                        let free_pos = page::free_count();
                        assert!(deep_copy(b_pml4.cast_const(), b_caller_root));
                        let mut ch_guard = TempChildrenGuard {
                            root: b_caller_root,
                            map_base: boundary_base,
                            armed: true,
                        };
                        assert_eq!(page::free_count(), free_pos - 4);
                        assert_eq!(
                            mem::translate_slat(
                                caller_cr3,
                                gpa_from_indices(0x001, 0x001, 0, 0, 0x11)
                            ),
                            (0x11u64 << LARGE_PAGE_1GB_SHIFT) | 0x11
                        );
                        assert_eq!(
                            mem::translate_slat(
                                caller_cr3,
                                gpa_from_indices(0x003, 0x001, 0x001, 0, 0x33)
                            ),
                            (0x33u64 << LARGE_PAGE_SHIFT) | 0x33
                        );
                        assert_eq!(
                            mem::translate_slat(
                                caller_cr3,
                                gpa_from_indices(0x003, 0x003, 0x001, 0, 0x44)
                            ),
                            (0x44u64 << LARGE_PAGE_SHIFT) | 0x44
                        );
                        ch_guard.free_now();
                        assert_eq!(page::free_count(), free_pos);
                        assert_root_all_zero();
                        pad.free_now();
                    }

                    // B3: Isolate `copy_pd` `!pfn_fits_4k` guard (prior completed PML4, PDPT, and
                    //     PD siblings + nonzero NP slots + 0 downstream allocs in `copy_pt`).
                    write_entry(
                        b_pdpt_target,
                        0x003,
                        arch_entries::table_pdpte(pfn_pd_target, true, true, true),
                    );
                    let snaps_b3: Vec<Vec<u8>> =
                        b_tracked.iter().map(|&p| snapshot_page(p)).collect();
                    {
                        let pad = TempRunGuard::alloc(k_valid - SETUP_PAGES - 5);
                        let free_neg = page::free_count();
                        assert!(
                            !deep_copy(b_pml4.cast_const(), b_caller_root),
                            "copy_pd guard must reject PFN 1<<36 with 0 downstream allocs"
                        );
                        assert_eq!(page::free_count(), free_neg);
                        assert_root_all_zero();
                        for (pg, snap) in b_tracked.iter().zip(snaps_b3.iter()) {
                            assert_eq!(&snapshot_page(*pg), snap);
                        }
                        pad.free_now();
                    }
                    {
                        // Positive control under identical `boundary_base` (6 valid pages before `k_valid`).
                        let pad = TempRunGuard::alloc(k_valid - SETUP_PAGES - 6);
                        let free_pos = page::free_count();
                        assert!(deep_copy(b_pml4.cast_const(), b_caller_root));
                        let mut ch_guard = TempChildrenGuard {
                            root: b_caller_root,
                            map_base: boundary_base,
                            armed: true,
                        };
                        assert_eq!(page::free_count(), free_pos - 6);
                        assert_eq!(
                            mem::translate_slat(
                                caller_cr3,
                                gpa_from_indices(0x001, 0x001, 0, 0, 0x11)
                            ),
                            (0x11u64 << LARGE_PAGE_1GB_SHIFT) | 0x11
                        );
                        assert_eq!(
                            mem::translate_slat(
                                caller_cr3,
                                gpa_from_indices(0x003, 0x001, 0x001, 0, 0x33)
                            ),
                            (0x33u64 << LARGE_PAGE_SHIFT) | 0x33
                        );
                        assert_eq!(
                            mem::translate_slat(
                                caller_cr3,
                                gpa_from_indices(0x003, 0x003, 0x001, 0x001, 0x55)
                            ),
                            (0x555u64 << PAGE_SHIFT) | 0x55
                        );
                        assert_eq!(
                            mem::translate_slat(
                                caller_cr3,
                                gpa_from_indices(0x003, 0x003, 0x003, 0x001, 0x66)
                            ),
                            (0x666u64 << PAGE_SHIFT) | 0x66
                        );
                        ch_guard.free_now();
                        assert_eq!(page::free_count(), free_pos);
                        assert_root_all_zero();
                        pad.free_now();
                    }
                });
            });
        }
    }

    #[test]
    fn hyperv_and_shadow_release_acquire_cross_thread_publication() {
        // SAFETY: Serialized fixture; `std::thread::scope` joins the consumer before exit/unwind.
        unsafe {
            with_slat_arena(|arena_base, guard| {
                let (_p0, _) = guard.alloc_page();
                let (src_pml4_pg, src_pml4_pfn) = guard.alloc_page();
                let (src_pdpt_pg, src_pdpt_pfn) = guard.alloc_page();
                let (src_pd_pg, src_pd_pfn) = guard.alloc_page();
                let (src_pt_pg, src_pt_pfn) = guard.alloc_page();

                write_entry(
                    src_pml4_pg.as_ptr().cast::<SlatPml4e>(),
                    0x005,
                    arch_entries::table_pml4e(src_pdpt_pfn, true, true, true),
                );
                write_entry(
                    src_pdpt_pg.as_ptr().cast::<SlatPdpte>(),
                    0x006,
                    arch_entries::table_pdpte(src_pd_pfn, true, true, true),
                );
                write_entry(
                    src_pd_pg.as_ptr().cast::<SlatPde>(),
                    0x007,
                    arch_entries::table_pde(src_pt_pfn, true, true, true),
                );
                let src_leaf = arch_entries::leaf_4k(0xbeef, true, true, true);
                write_entry(src_pt_pg.as_ptr().cast::<SlatPte>(), 0x008, src_leaf);

                let gpa = gpa_from_indices(0x005, 0x006, 0x007, 0x008, 0x234);
                let expected_hpa = (0xbeefu64 << PAGE_SHIFT) | 0x234;
                let expected_leaf = clear_execute_expected(src_leaf);
                let hv_root = Cr3((src_pml4_pfn << PAGE_SHIFT) | arch_entries::MIXED_METADATA);

                let start = Rendezvous::new();
                let producer_aborted = AtomicBool::new(false);
                let start_ref = &start;
                let aborted_ref = &producer_aborted;
                let base_send = SendBase(arena_base);

                std::thread::scope(|scope| {
                    let mut pre_start_abort = AbortOnDrop::new(start_ref);
                    let mut post_start_abort = FlagAbortOnDrop {
                        flag: aborted_ref,
                        armed: true,
                    };

                    let consumer = scope.spawn(move || {
                        let mut c_abort = AbortOnDrop::new(start_ref);
                        let started = start_ref.arrive_and_wait(2);
                        c_abort.disarm();
                        assert!(started, "producer aborted before rendezvous");

                        // Install the same arena identity-map base on this thread so `translate_slat`
                        // and table reads observe the exact published shadow tables.
                        with_identity_map(base_send.as_ptr(), || {
                            // Spin on `shadow()` (`Acquire`) as the sole publication edge; bound
                            // iterations so a missing publication fails cleanly rather than hanging.
                            let mut observed = Cr3(0);
                            for _ in 0..10_000_000usize {
                                let s = shadow();
                                if s.raw() != 0 {
                                    observed = s;
                                    break;
                                }
                                if aborted_ref.load(Ordering::Relaxed) {
                                    panic!("producer unwound before publishing SHADOW");
                                }
                                std::thread::yield_now();
                            }
                            assert_ne!(
                                observed.raw(),
                                0,
                                "bounded wait expired without observing published SHADOW"
                            );

                            // Validate published `HYPERV`, `SHADOW` metadata, distinct root PFN,
                            // leaf NX bit, and translated HPA strictly BEFORE thread join.
                            assert_eq!(hyperv(), hv_root);
                            assert_eq!(
                                observed.raw() & !ROOT_PFN_MASK,
                                hv_root.raw() & !ROOT_PFN_MASK
                            );
                            assert_ne!(observed.address_of_page_directory(), src_pml4_pfn);
                            assert_eq!(mem::translate_slat(observed, gpa), expected_hpa);

                            let sh_pml4 = mem::map_phys::<SlatPml4e>(
                                (observed.address_of_page_directory() << PAGE_SHIFT) as usize,
                            )
                            .cast_const();
                            let sh_pdpt = mem::map_phys::<SlatPdpte>(
                                (read_entry(sh_pml4, 0x005).page_frame_number() << PAGE_SHIFT)
                                    as usize,
                            )
                            .cast_const();
                            let sh_pd = mem::map_phys::<SlatPde>(
                                (read_entry(sh_pdpt, 0x006).page_frame_number() << PAGE_SHIFT)
                                    as usize,
                            )
                            .cast_const();
                            let sh_pt = mem::map_phys::<SlatPte>(
                                (read_entry(sh_pd, 0x007).page_frame_number() << PAGE_SHIFT)
                                    as usize,
                            )
                            .cast_const();
                            assert_eq!(u64::from(read_entry(sh_pt, 0x008)), expected_leaf);
                        });
                    });

                    let started = start_ref.arrive_and_wait(2);
                    pre_start_abort.disarm();
                    assert!(started, "consumer aborted before rendezvous");

                    init_from(hv_root);
                    assert!(init_shadow());

                    // Keep `post_start_abort` armed through producer assertions and consumer join.
                    assert_ne!(shadow().raw(), 0);
                    consumer.join().expect("consumer thread should not panic");
                    post_start_abort.armed = false;
                });
            });
        }
    }

    #[test]
    fn hyperv_release_acquire_sole_edge_cross_thread_publication() {
        const PAYLOAD_OFFSET: usize = 0x238;
        const PAYLOAD_MAGIC: u64 = 0x1122_3344_5566_7788;

        // SAFETY: Serialized fixture; `std::thread::scope` joins the consumer before exit/unwind.
        unsafe {
            with_slat_arena(|arena_base, guard| {
                // Pre-allocate zeroed pages ONLY; write all source tables and payload bytes
                // strictly AFTER the rendezvous so `HYPERV`'s `Release`/`Acquire` is the sole
                // cross-thread happens-before edge (while `SHADOW` stays 0 throughout).
                let (_p0, _) = guard.alloc_page();
                let (src_pml4_pg, src_pml4_pfn) = guard.alloc_page();
                let (src_pdpt_pg, src_pdpt_pfn) = guard.alloc_page();
                let (src_pd_pg, src_pd_pfn) = guard.alloc_page();
                let (src_pt_pg, src_pt_pfn) = guard.alloc_page();
                let (src_data_pg, src_data_pfn) = guard.alloc_page();

                let src_leaf = arch_entries::leaf_4k(src_data_pfn, true, true, true);
                let gpa = gpa_from_indices(0x009, 0x00a, 0x00b, 0x00c, PAYLOAD_OFFSET);
                let expected_hpa = (src_data_pfn << PAGE_SHIFT) | PAYLOAD_OFFSET as u64;
                let hv_root = Cr3((src_pml4_pfn << PAGE_SHIFT) | arch_entries::MIXED_METADATA);
                assert_ne!(hv_root.raw(), 0);
                assert_eq!(hyperv().raw(), 0);
                assert_eq!(shadow().raw(), 0);

                let start = Rendezvous::new();
                let producer_aborted = AtomicBool::new(false);
                let start_ref = &start;
                let aborted_ref = &producer_aborted;
                let base_send = SendBase(arena_base);

                std::thread::scope(|scope| {
                    let mut pre_start_abort = AbortOnDrop::new(start_ref);
                    let mut post_start_abort = FlagAbortOnDrop {
                        flag: aborted_ref,
                        armed: true,
                    };

                    let consumer = scope.spawn(move || {
                        let mut c_abort = AbortOnDrop::new(start_ref);
                        let started = start_ref.arrive_and_wait(2);
                        c_abort.disarm();
                        assert!(started, "producer aborted before rendezvous");

                        with_identity_map(base_send.as_ptr(), || {
                            // Spin ONLY on `hyperv()` (`Acquire`) as the sole publication edge.
                            let mut observed = Cr3(0);
                            for _ in 0..10_000_000usize {
                                let h = hyperv();
                                if h.raw() != 0 {
                                    observed = h;
                                    break;
                                }
                                if aborted_ref.load(Ordering::Relaxed) {
                                    panic!("producer unwound before publishing HYPERV");
                                }
                                std::thread::yield_now();
                            }
                            assert_ne!(
                                observed.raw(),
                                0,
                                "bounded wait expired without observing published HYPERV"
                            );

                            // Validate `HYPERV`, untouched `SHADOW == 0`, 4-level translation,
                            // table entry, and non-atomic payload bytes strictly BEFORE join.
                            assert_eq!(observed, hv_root);
                            assert_eq!(
                                shadow().raw(),
                                0,
                                "SHADOW must remain 0 in HYPERV-only publication witness"
                            );
                            assert_eq!(mem::translate_slat(observed, gpa), expected_hpa);

                            let pml4 = mem::map_phys::<SlatPml4e>(
                                (observed.address_of_page_directory() << PAGE_SHIFT) as usize,
                            )
                            .cast_const();
                            let pdpt = mem::map_phys::<SlatPdpte>(
                                (read_entry(pml4, 0x009).page_frame_number() << PAGE_SHIFT)
                                    as usize,
                            )
                            .cast_const();
                            let pd = mem::map_phys::<SlatPde>(
                                (read_entry(pdpt, 0x00a).page_frame_number() << PAGE_SHIFT)
                                    as usize,
                            )
                            .cast_const();
                            let pt = mem::map_phys::<SlatPte>(
                                (read_entry(pd, 0x00b).page_frame_number() << PAGE_SHIFT) as usize,
                            )
                            .cast_const();
                            assert_eq!(read_entry(pt, 0x00c), src_leaf);

                            let data_ptr = mem::map_phys::<u64>(expected_hpa as usize).cast_const();
                            assert_eq!(data_ptr.read(), PAYLOAD_MAGIC);
                        });
                    });

                    let started = start_ref.arrive_and_wait(2);
                    pre_start_abort.disarm();
                    assert!(started, "consumer aborted before rendezvous");

                    // Write payload bytes and all 4 source tables strictly AFTER rendezvous,
                    // then publish ONLY `HYPERV` with `Ordering::Release`.
                    src_data_pg
                        .as_ptr()
                        .add(PAYLOAD_OFFSET)
                        .cast::<u64>()
                        .write(PAYLOAD_MAGIC);
                    write_entry(
                        src_pml4_pg.as_ptr().cast::<SlatPml4e>(),
                        0x009,
                        arch_entries::table_pml4e(src_pdpt_pfn, true, true, true),
                    );
                    write_entry(
                        src_pdpt_pg.as_ptr().cast::<SlatPdpte>(),
                        0x00a,
                        arch_entries::table_pdpte(src_pd_pfn, true, true, true),
                    );
                    write_entry(
                        src_pd_pg.as_ptr().cast::<SlatPde>(),
                        0x00b,
                        arch_entries::table_pde(src_pt_pfn, true, true, true),
                    );
                    write_entry(src_pt_pg.as_ptr().cast::<SlatPte>(), 0x00c, src_leaf);

                    init_from(hv_root);

                    // Keep `post_start_abort` armed through producer assertions and consumer join.
                    assert_eq!(hyperv(), hv_root);
                    assert_eq!(shadow().raw(), 0);
                    consumer.join().expect("consumer thread should not panic");
                    post_start_abort.armed = false;
                });
            });
        }
    }

    #[test]
    fn table_boundary_indices_zero_and_511_copy_and_oom_rollback() {
        // SAFETY: Serialized single-threaded test; no pointers or threads escape the closure.
        unsafe {
            with_slat_arena(|_arena_base, guard| {
                // --- Part 1: Present entries at boundary indices `0` and `511` across all 4 levels ---
                let (_p0, p0_pfn) = guard.alloc_page();
                assert_eq!(p0_pfn, 0);

                let (src_pml4_pg, src_pml4_pfn) = guard.alloc_page();
                let (src_pdpt_0_pg, src_pdpt_0_pfn) = guard.alloc_page();
                let (src_pdpt_511_pg, src_pdpt_511_pfn) = guard.alloc_page();
                let (src_pd_0_pg, src_pd_0_pfn) = guard.alloc_page();
                let (src_pd_511_pg, src_pd_511_pfn) = guard.alloc_page();
                let (src_pt_0_pg, src_pt_0_pfn) = guard.alloc_page();
                let (src_pt_511_pg, src_pt_511_pfn) = guard.alloc_page();
                let (_d0_pg, d0_pfn) = guard.alloc_page();
                let (_d1_pg, d1_pfn) = guard.alloc_page();
                let (_d2_pg, d2_pfn) = guard.alloc_page();
                let (_d3_pg, d3_pfn) = guard.alloc_page();

                let src_pml4 = src_pml4_pg.as_ptr().cast::<SlatPml4e>();
                let src_pdpt_0 = src_pdpt_0_pg.as_ptr().cast::<SlatPdpte>();
                let src_pdpt_511 = src_pdpt_511_pg.as_ptr().cast::<SlatPdpte>();
                let src_pd_0 = src_pd_0_pg.as_ptr().cast::<SlatPde>();
                let src_pd_511 = src_pd_511_pg.as_ptr().cast::<SlatPde>();
                let src_pt_0 = src_pt_0_pg.as_ptr().cast::<SlatPte>();
                let src_pt_511 = src_pt_511_pg.as_ptr().cast::<SlatPte>();

                let pml4_e0 = arch_entries::table_pml4e(src_pdpt_0_pfn, true, true, true);
                let pml4_e511 = arch_entries::table_pml4e(src_pdpt_511_pfn, true, true, true);
                write_entry(src_pml4, 0, pml4_e0);
                write_entry(src_pml4, 511, pml4_e511);

                let pdpt0_e0 = arch_entries::table_pdpte(src_pd_0_pfn, true, true, true);
                let pdpt0_e511 = arch_entries::leaf_1gb(0x01, true, true, true);
                write_entry(src_pdpt_0, 0, pdpt0_e0);
                write_entry(src_pdpt_0, 511, pdpt0_e511);

                let pdpt511_e0 = arch_entries::leaf_1gb(0x02, true, true, true);
                let pdpt511_e511 = arch_entries::table_pdpte(src_pd_511_pfn, true, true, true);
                write_entry(src_pdpt_511, 0, pdpt511_e0);
                write_entry(src_pdpt_511, 511, pdpt511_e511);

                let pd0_e0 = arch_entries::table_pde(src_pt_0_pfn, true, true, true);
                let pd0_e511 = arch_entries::leaf_2mb(0x03, true, true, true);
                write_entry(src_pd_0, 0, pd0_e0);
                write_entry(src_pd_0, 511, pd0_e511);

                let pd511_e0 = arch_entries::leaf_2mb(0x04, true, true, true);
                let pd511_e511 = arch_entries::table_pde(src_pt_511_pfn, true, true, true);
                write_entry(src_pd_511, 0, pd511_e0);
                write_entry(src_pd_511, 511, pd511_e511);

                let pt0_e0 = arch_entries::leaf_4k(d0_pfn, true, true, true);
                let pt0_e511 = arch_entries::leaf_4k(d1_pfn, true, true, true);
                write_entry(src_pt_0, 0, pt0_e0);
                write_entry(src_pt_0, 511, pt0_e511);

                let pt511_e0 = arch_entries::leaf_4k(d2_pfn, true, true, true);
                let pt511_e511 = arch_entries::leaf_4k(d3_pfn, true, true, true);
                write_entry(src_pt_511, 0, pt511_e0);
                write_entry(src_pt_511, 511, pt511_e511);

                let src_tables = [
                    src_pml4_pg,
                    src_pdpt_0_pg,
                    src_pdpt_511_pg,
                    src_pd_0_pg,
                    src_pd_511_pg,
                    src_pt_0_pg,
                    src_pt_511_pg,
                ];
                let src_snaps: Vec<Vec<u8>> =
                    src_tables.iter().map(|&p| snapshot_page(p)).collect();

                let free_before = page::free_count();
                let hv_root = Cr3((src_pml4_pfn << PAGE_SHIFT) | arch_entries::MIXED_METADATA);
                init_from(hv_root);
                assert!(init_shadow());
                assert_eq!(page::free_count(), free_before - 7);

                let sh_root = shadow();
                let sh_pml4_pfn = sh_root.address_of_page_directory();
                let sh_pml4 =
                    mem::map_phys::<SlatPml4e>((sh_pml4_pfn << PAGE_SHIFT) as usize).cast_const();
                let sh_pdpt_0_pfn = read_entry(sh_pml4, 0).page_frame_number();
                let sh_pdpt_511_pfn = read_entry(sh_pml4, 511).page_frame_number();
                let sh_pdpt_0 =
                    mem::map_phys::<SlatPdpte>((sh_pdpt_0_pfn << PAGE_SHIFT) as usize).cast_const();
                let sh_pdpt_511 =
                    mem::map_phys::<SlatPdpte>((sh_pdpt_511_pfn << PAGE_SHIFT) as usize)
                        .cast_const();
                let sh_pd_0_pfn = read_entry(sh_pdpt_0, 0).page_frame_number();
                let sh_pd_511_pfn = read_entry(sh_pdpt_511, 511).page_frame_number();
                let sh_pd_0 =
                    mem::map_phys::<SlatPde>((sh_pd_0_pfn << PAGE_SHIFT) as usize).cast_const();
                let sh_pd_511 =
                    mem::map_phys::<SlatPde>((sh_pd_511_pfn << PAGE_SHIFT) as usize).cast_const();
                let sh_pt_0_pfn = read_entry(sh_pd_0, 0).page_frame_number();
                let sh_pt_511_pfn = read_entry(sh_pd_511, 511).page_frame_number();
                let sh_pt_0 =
                    mem::map_phys::<SlatPte>((sh_pt_0_pfn << PAGE_SHIFT) as usize).cast_const();
                let sh_pt_511 =
                    mem::map_phys::<SlatPte>((sh_pt_511_pfn << PAGE_SHIFT) as usize).cast_const();

                // All 7 shadow table PFNs are distinct and disjoint from all 7 source table PFNs.
                let src_pfns: BTreeSet<u64> = [
                    src_pml4_pfn,
                    src_pdpt_0_pfn,
                    src_pdpt_511_pfn,
                    src_pd_0_pfn,
                    src_pd_511_pfn,
                    src_pt_0_pfn,
                    src_pt_511_pfn,
                ]
                .into_iter()
                .collect();
                let mut sh_pfns = BTreeSet::new();
                for pfn in [
                    sh_pml4_pfn,
                    sh_pdpt_0_pfn,
                    sh_pdpt_511_pfn,
                    sh_pd_0_pfn,
                    sh_pd_511_pfn,
                    sh_pt_0_pfn,
                    sh_pt_511_pfn,
                ] {
                    assert!(sh_pfns.insert(pfn));
                    assert!(!src_pfns.contains(&pfn));
                }

                // Exact non-leaf preservation (all bits except updated child PFN, Execute retained).
                let mut exp_pml4_0 = pml4_e0;
                exp_pml4_0.set_page_frame_number(sh_pdpt_0_pfn);
                assert_eq!(read_entry(sh_pml4, 0), exp_pml4_0);
                let mut exp_pml4_511 = pml4_e511;
                exp_pml4_511.set_page_frame_number(sh_pdpt_511_pfn);
                assert_eq!(read_entry(sh_pml4, 511), exp_pml4_511);

                let mut exp_pdpt0_0 = pdpt0_e0;
                exp_pdpt0_0.set_page_frame_number(sh_pd_0_pfn);
                assert_eq!(read_entry(sh_pdpt_0, 0), exp_pdpt0_0);
                let mut exp_pdpt511_511 = pdpt511_e511;
                exp_pdpt511_511.set_page_frame_number(sh_pd_511_pfn);
                assert_eq!(read_entry(sh_pdpt_511, 511), exp_pdpt511_511);

                let mut exp_pd0_0 = pd0_e0;
                exp_pd0_0.set_page_frame_number(sh_pt_0_pfn);
                assert_eq!(read_entry(sh_pd_0, 0), exp_pd0_0);
                let mut exp_pd511_511 = pd511_e511;
                exp_pd511_511.set_page_frame_number(sh_pt_511_pfn);
                assert_eq!(read_entry(sh_pd_511, 511), exp_pd511_511);

                // Exact leaf NX words at both boundaries 0 and 511 across all leaf sizes.
                assert_eq!(
                    u64::from(read_entry(sh_pdpt_0, 511)),
                    clear_execute_expected(pdpt0_e511)
                );
                assert_eq!(
                    u64::from(read_entry(sh_pdpt_511, 0)),
                    clear_execute_expected(pdpt511_e0)
                );
                assert_eq!(
                    u64::from(read_entry(sh_pd_0, 511)),
                    clear_execute_expected(pd0_e511)
                );
                assert_eq!(
                    u64::from(read_entry(sh_pd_511, 0)),
                    clear_execute_expected(pd511_e0)
                );
                assert_eq!(
                    u64::from(read_entry(sh_pt_0, 0)),
                    clear_execute_expected(pt0_e0)
                );
                assert_eq!(
                    u64::from(read_entry(sh_pt_0, 511)),
                    clear_execute_expected(pt0_e511)
                );
                assert_eq!(
                    u64::from(read_entry(sh_pt_511, 0)),
                    clear_execute_expected(pt511_e0)
                );
                assert_eq!(
                    u64::from(read_entry(sh_pt_511, 511)),
                    clear_execute_expected(pt511_e511)
                );

                // Every untouched interior slot `1..511` in all 7 copied tables must remain 0.
                for slot in 1..511usize {
                    assert_eq!(u64::from(read_entry(sh_pml4, slot)), 0);
                    assert_eq!(u64::from(read_entry(sh_pdpt_0, slot)), 0);
                    assert_eq!(u64::from(read_entry(sh_pdpt_511, slot)), 0);
                    assert_eq!(u64::from(read_entry(sh_pd_0, slot)), 0);
                    assert_eq!(u64::from(read_entry(sh_pd_511, slot)), 0);
                    assert_eq!(u64::from(read_entry(sh_pt_0, slot)), 0);
                    assert_eq!(u64::from(read_entry(sh_pt_511, slot)), 0);
                }

                // Exact translation parity at all 8 boundary leaves plus unmapped interior GPAs.
                let boundary_checks = [
                    (
                        gpa_from_indices(0, 0, 0, 0, 0x111),
                        (d0_pfn << PAGE_SHIFT) | 0x111,
                    ),
                    (
                        gpa_from_indices(0, 0, 0, 511, 0x222),
                        (d1_pfn << PAGE_SHIFT) | 0x222,
                    ),
                    (
                        gpa_from_indices(0, 0, 511, 0x12, 0x333),
                        (0x03u64 << LARGE_PAGE_SHIFT) | (0x12u64 << PAGE_SHIFT) | 0x333,
                    ),
                    (
                        gpa_from_indices(0, 511, 0x34, 0x56, 0x444),
                        (0x01u64 << LARGE_PAGE_1GB_SHIFT)
                            | (0x34u64 << LARGE_PAGE_SHIFT)
                            | (0x56u64 << PAGE_SHIFT)
                            | 0x444,
                    ),
                    (
                        gpa_from_indices(511, 0, 0x78, 0x9a, 0x555),
                        (0x02u64 << LARGE_PAGE_1GB_SHIFT)
                            | (0x78u64 << LARGE_PAGE_SHIFT)
                            | (0x9au64 << PAGE_SHIFT)
                            | 0x555,
                    ),
                    (
                        gpa_from_indices(511, 511, 0, 0xbc, 0x666),
                        (0x04u64 << LARGE_PAGE_SHIFT) | (0xbcu64 << PAGE_SHIFT) | 0x666,
                    ),
                    (
                        gpa_from_indices(511, 511, 511, 0, 0x777),
                        (d2_pfn << PAGE_SHIFT) | 0x777,
                    ),
                    (
                        gpa_from_indices(511, 511, 511, 511, 0x888),
                        (d3_pfn << PAGE_SHIFT) | 0x888,
                    ),
                ];
                for (gpa, exp_hpa) in boundary_checks {
                    assert_eq!(mem::translate_slat(hv_root, gpa), exp_hpa);
                    assert_eq!(mem::translate_slat(sh_root, gpa), exp_hpa);
                }
                for unmapped_gpa in [
                    gpa_from_indices(1, 0, 0, 0, 0x10),
                    gpa_from_indices(0, 1, 0, 0, 0x10),
                    gpa_from_indices(0, 0, 1, 0, 0x10),
                    gpa_from_indices(0, 0, 0, 1, 0x10),
                ] {
                    assert_eq!(mem::translate_slat(hv_root, unmapped_gpa), 0);
                    assert_eq!(mem::translate_slat(sh_root, unmapped_gpa), 0);
                }
                for (pg, snap) in src_tables.iter().zip(src_snaps.iter()) {
                    assert_eq!(&snapshot_page(*pg), snap);
                }

                // --- Part 2: OOM rollback with earlier completed slot `0` at all 3 rollback levels ---
                guard.reset_roots();
                guard.release_all_owned();

                let (_o_p0, _) = guard.alloc_page();
                let (o_pml4_pg, _) = guard.alloc_page();
                let (o_pdpt_0_pg, o_pdpt_0_pfn) = guard.alloc_page();
                let (o_pdpt_511_pg, o_pdpt_511_pfn) = guard.alloc_page();
                let (o_pd_0_pg, o_pd_0_pfn) = guard.alloc_page();
                let (o_pd_511_pg, o_pd_511_pfn) = guard.alloc_page();
                let (o_pd_c_pg, o_pd_c_pfn) = guard.alloc_page();
                let (o_pt_0_pg, o_pt_0_pfn) = guard.alloc_page();
                let (o_pt_511_pg, o_pt_511_pfn) = guard.alloc_page();
                let (o_pt_b0_pg, o_pt_b0_pfn) = guard.alloc_page();
                let (o_pt_c_pg, o_pt_c_pfn) = guard.alloc_page();

                let o_pml4 = o_pml4_pg.as_ptr().cast::<SlatPml4e>();
                write_entry(
                    o_pml4,
                    0,
                    arch_entries::table_pml4e(o_pdpt_0_pfn, true, true, true),
                );
                write_entry(
                    o_pml4,
                    511,
                    arch_entries::table_pml4e(o_pdpt_511_pfn, true, true, true),
                );
                write_entry(
                    o_pdpt_0_pg.as_ptr().cast::<SlatPdpte>(),
                    0,
                    arch_entries::table_pdpte(o_pd_0_pfn, true, true, true),
                );
                write_entry(
                    o_pdpt_0_pg.as_ptr().cast::<SlatPdpte>(),
                    511,
                    arch_entries::table_pdpte(o_pd_511_pfn, true, true, true),
                );
                write_entry(
                    o_pd_0_pg.as_ptr().cast::<SlatPde>(),
                    0,
                    arch_entries::table_pde(o_pt_0_pfn, true, true, true),
                );
                write_entry(
                    o_pd_0_pg.as_ptr().cast::<SlatPde>(),
                    511,
                    arch_entries::table_pde(o_pt_511_pfn, true, true, true),
                );
                write_entry(
                    o_pd_511_pg.as_ptr().cast::<SlatPde>(),
                    0,
                    arch_entries::table_pde(o_pt_b0_pfn, true, true, true),
                );
                write_entry(
                    o_pdpt_511_pg.as_ptr().cast::<SlatPdpte>(),
                    0,
                    arch_entries::table_pdpte(o_pd_c_pfn, true, true, true),
                );
                write_entry(
                    o_pd_c_pg.as_ptr().cast::<SlatPde>(),
                    0,
                    arch_entries::table_pde(o_pt_c_pfn, true, true, true),
                );
                for pt_pg in [o_pt_0_pg, o_pt_511_pg, o_pt_b0_pg, o_pt_c_pg] {
                    write_entry(
                        pt_pg.as_ptr().cast::<SlatPte>(),
                        0,
                        arch_entries::leaf_4k(0x111, true, true, true),
                    );
                    write_entry(
                        pt_pg.as_ptr().cast::<SlatPte>(),
                        511,
                        arch_entries::leaf_4k(0x222, true, true, true),
                    );
                }

                let o_tracked = [
                    o_pml4_pg,
                    o_pdpt_0_pg,
                    o_pdpt_511_pg,
                    o_pd_0_pg,
                    o_pd_511_pg,
                    o_pd_c_pg,
                    o_pt_0_pg,
                    o_pt_511_pg,
                    o_pt_b0_pg,
                    o_pt_c_pg,
                ];
                let o_snaps: Vec<Vec<u8>> = o_tracked.iter().map(|&p| snapshot_page(p)).collect();

                // Exact child count:
                // - pml4[0]: pdpt_0 (1) + pd_0 (2) + pt_0 (3) + pt_511 (4) + pd_511 (5) + pt_b0 (6)
                // - pml4[511]: pdpt_511 (7) + pd_c (8) + pt_c (9)
                // Budgets 3, 4, and 6 specifically force rollback of completed slot `0` in
                // `rollback_pd`, `rollback_pdpt`, and `rollback_pml4` respectively.
                const OOM_CHILDREN: usize = 9;
                let _bulk = guard.alloc_run(page::free_count() - 24);
                let baseline = page::free_count();
                assert_eq!(baseline, 24);

                for budget in 0..OOM_CHILDREN {
                    let caller_root = TempRunGuard::alloc(1);
                    let filler = TempRunGuard::alloc(page::free_count() - budget);
                    assert_eq!(page::free_count(), budget);

                    assert!(
                        !deep_copy(
                            o_pml4.cast_const(),
                            caller_root.as_ptr().cast::<SlatPml4e>()
                        ),
                        "boundary OOM sweep must fail at child budget={budget}"
                    );
                    assert_eq!(page::free_count(), budget);
                    for slot in 0..PAGING_ENTRY_COUNT {
                        assert_eq!(
                            u64::from(read_entry(caller_root.as_ptr().cast::<SlatPml4e>(), slot)),
                            0
                        );
                    }

                    filler.free_now();
                    caller_root.free_now();
                    assert_eq!(page::free_count(), baseline);
                    for (pg, snap) in o_tracked.iter().zip(o_snaps.iter()) {
                        assert_eq!(&snapshot_page(*pg), snap);
                    }
                }

                // Exact-budget retry succeeds and frees cleanly.
                let caller_root = TempRunGuard::alloc(1);
                let exact_filler = TempRunGuard::alloc(page::free_count() - OOM_CHILDREN);
                assert_eq!(page::free_count(), OOM_CHILDREN);
                assert!(deep_copy(
                    o_pml4.cast_const(),
                    caller_root.as_ptr().cast::<SlatPml4e>(),
                ));
                assert_eq!(page::free_count(), 0);
                assert_ne!(
                    u64::from(read_entry(caller_root.as_ptr().cast::<SlatPml4e>(), 0)),
                    0
                );
                assert_ne!(
                    u64::from(read_entry(caller_root.as_ptr().cast::<SlatPml4e>(), 511)),
                    0
                );
                for slot in 1..511usize {
                    assert_eq!(
                        u64::from(read_entry(caller_root.as_ptr().cast::<SlatPml4e>(), slot)),
                        0
                    );
                }
                deep_copy::free_unpublished_children(caller_root.as_ptr().cast::<SlatPml4e>());
                assert_eq!(page::free_count(), OOM_CHILDREN);
                exact_filler.free_now();
                caller_root.free_now();
                assert_eq!(page::free_count(), baseline);
            });
        }
    }
}
