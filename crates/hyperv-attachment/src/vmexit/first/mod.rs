//! First-VMEXIT one-time initialization (`vmexit/first/first.{hpp,cpp}`).
//!
//! Reference sources:
//! - `reference-hyper-reV/hyperv-attachment/src/vmexit/first/first.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/vmexit/first/first.cpp`
//!
//! # Concurrency, Publication, & Lock Order (`docs/PORTING.md` §4, §5 #3, #4, #61)
//!
//! - All statics ([`BOOT_IMG`], [`FIRST_ONCE`], [`NON_BSP_ONCE`]) are `const`-initialized with
//!   zero `.CRT$XCU` static constructors (§5 #3).
//! - [`init`] records `BootInfo::boot_img` into [`BOOT_IMG`] once during single-threaded
//!   `entry_point` execution strictly before any VMEXIT occurs.
//! - [`handle`] fixes the reference C++ initialization race (§5 #4): instead of flipping a
//!   two-state `AtomicBool` before `slat::init()` / `intr::nmi::init()`, it synchronizes through
//!   [`FIRST_ONCE`] (`crate::sync::Once`, 3-state `UNINIT`/`INITIALIZING`/`DONE` `Acquire`/`Release`
//!   spinning barrier). Secondary vCPUs spin until `wipe_boot_img()`, `slat::init()`, and
//!   `intr::nmi::init()` have all completed and been published with `Ordering::Release`.
//! - [`handle_non_bsp`] preserves the reference's single global once (`first.cpp:46-61`): BSP
//!   VMEXITs return early without setting [`NON_BSP_ONCE`]; the first non-BSP VMEXIT (after
//!   [`handle`] has established `FIRST_ONCE == DONE`) flips [`NON_BSP_ONCE`], calls
//!   [`crate::slat::hook::hide_heap`] globally once, and broadcasts a cross-vCPU SLAT shootdown
//!   via [`crate::slat::hook::cache::flush_all`] whenever any PTE was modified. Subsequent VMEXITs
//!   on all vCPUs return on the `Ordering::Acquire` fast path without reading `GS`.
//! - Neither [`handle`] nor [`handle_non_bsp`] is NMI-safe (`handle` initializes APIC/IDT and
//!   wipes the UEFI boot image; `handle_non_bsp` invokes `slat::hook::hide_heap` and
//!   `slat::hook::cache::flush_all`, acquiring `HOOKS.write()` at Lock Level 2 -> `page::PAGE_MTX`
//!   at Lock Level 5 before dropping all locks for the shootdown).

use crate::sync::{Once, SyncCell};
use core::mem::{align_of, size_of};
use core::sync::atomic::{AtomicBool, Ordering};
use shared::boot_info::{BootInfo, PhysRange};

const _: () = {
    assert!(size_of::<usize>() == 8);
    assert!(size_of::<PhysRange>() == 16);
    assert!(align_of::<PhysRange>() == 8);
    assert!(size_of::<BootInfo>() == 96);
    assert!(align_of::<BootInfo>() == 8);

    const fn assert_copy<T: Copy>() {}
    assert_copy::<PhysRange>();
    assert_copy::<BootInfo>();
};

/// Physical base and byte size of the UEFI boot loader image to wipe on the first VMEXIT.
///
/// Write-once during single-threaded `entry_point` via [`init`]; read once inside [`FIRST_ONCE`].
static BOOT_IMG: SyncCell<PhysRange> = SyncCell::new(PhysRange { base: 0, size: 0 });

/// Three-state `Acquire`/`Release` spinning barrier serializing first-VMEXIT initialization
/// (`wipe_boot_img` -> `slat::init` -> `intr::nmi::init`) across all vCPUs (`PORTING.md` §5 #4).
static FIRST_ONCE: Once = Once::new();

/// Single global once gate triggering `slat::hook::hide_heap()` on the first non-BSP VMEXIT
/// (`first.cpp:46-61`).
static NON_BSP_ONCE: AtomicBool = AtomicBool::new(false);

/// Zeroes the physical byte range recorded in `boot_img` through `map_phys` and invokes
/// `on_wiped` strictly after all bytes have been zeroed, skipping both `map_phys` and `on_wiped`
/// for zero-size ranges without dereferencing any pointer.
///
/// # Safety
/// - Initialization of `boot_img` must have happened-before this call, with no concurrent writers
///   to `boot_img`.
/// - **Zero-size exemption:** When `boot_img.size == 0`, this function returns immediately without
///   invoking `map_phys`, dereferencing any memory, or invoking `on_wiped`.
/// - When `boot_img.size > 0`:
///   - `boot_img.size` must fit within `isize::MAX`.
///   - `map_phys(boot_img.base)` must return a non-null, live, writable pointer covering
///     `[ptr, ptr + boot_img.size)` within a single mapped object/range with valid raw write
///     provenance and exclusive access (no concurrent readers, writers, execution of the boot
///     image, or conflicting Rust `&`/`&mut` references).
unsafe fn wipe_boot_img_with<FMap, FOnWiped>(
    boot_img: &SyncCell<PhysRange>,
    map_phys: FMap,
    on_wiped: FOnWiped,
) where
    FMap: FnOnce(usize) -> *mut u8,
    FOnWiped: FnOnce(),
{
    // SAFETY: Caller guarantees write-once initialization of `boot_img` happened-before this call
    // and no concurrent writer modifies `boot_img`.
    let range = unsafe { boot_img.get().read() };
    if range.size == 0 {
        return;
    }

    let img_base = map_phys(range.base);
    for i in 0..range.size {
        // SAFETY: Caller guarantees `range.size > 0` (`<= isize::MAX`) and `img_base` points to a
        // live, writable, exclusively accessible byte range of length `range.size` with valid raw
        // write provenance. `i < range.size` remains strictly in-bounds.
        unsafe {
            core::ptr::write_volatile(img_base.add(i), 0u8);
        }
    }

    on_wiped();
}

/// Wipes the UEFI boot loader image range stored in [`BOOT_IMG`] through the permanent identity
/// map (`first.cpp:18-23`) and, strictly after all bytes have been zeroed, calls
/// [`crate::mem::guest::release_boot_img_guard`] so reclaimed Windows RAM in that range is no
/// longer rejected by `PhysMemGuard` (while `heap_range` remains permanently protected).
///
/// Skips `map_phys`, all memory writes, and guard release if `BOOT_IMG.size == 0`.
///
/// # Safety
/// - [`init`] must have completed and happened-before this call, with no concurrent writers to
///   [`BOOT_IMG`].
/// - Whenever `BOOT_IMG.size > 0`, `BOOT_IMG.size <= isize::MAX` and
///   `crate::mem::map::map_phys::<u8>(BOOT_IMG.base)` must map a live, writable, exclusively
///   accessible physical byte range of length `BOOT_IMG.size` with valid raw write provenance.
unsafe fn wipe_boot_img() {
    // SAFETY: Caller guarantees `init` happened-before this call, no concurrent `BOOT_IMG`
    // writers exist, and any nonzero `BOOT_IMG` range is live, writable, and exclusively owned
    // through `crate::mem::map::map_phys::<u8>`.
    unsafe {
        wipe_boot_img_with(
            &BOOT_IMG,
            crate::mem::map::map_phys::<u8>,
            crate::mem::guest::release_boot_img_guard,
        );
    }
}

/// Injectable core of [`handle`]: runs `wipe` -> `init_slat` -> `init_nmi` strictly once under
/// `once`'s 3-state `Acquire`/`Release` spinning barrier.
fn handle_with<FWipe, FSlat, FNmi>(once: &Once, wipe: FWipe, init_slat: FSlat, init_nmi: FNmi)
where
    FWipe: FnOnce(),
    FSlat: FnOnce(),
    FNmi: FnOnce(),
{
    once.call_once(|| {
        wipe();
        init_slat();
        init_nmi();
    });
}

/// Injectable core of [`handle_non_bsp`]: fast-paths once `once` is `true`, skips BSP callers
/// without modifying `once`, invokes `hide_heap` globally once on the winning non-BSP caller, and
/// invokes `flush_all` strictly after `hide_heap` whenever any SLAT PTE was modified.
fn handle_non_bsp_with<FIsBsp, FHideHeap, FFlushAll>(
    once: &AtomicBool,
    is_bsp: FIsBsp,
    hide_heap: FHideHeap,
    flush_all: FFlushAll,
) where
    FIsBsp: FnOnce() -> bool,
    FHideHeap: FnOnce() -> crate::slat::hook::HideOutcome,
    FFlushAll: FnOnce(),
{
    if once.load(Ordering::Acquire) {
        return;
    }

    if is_bsp() {
        return;
    }

    if once.swap(true, Ordering::AcqRel) {
        return;
    }

    // The shadow SLAT table is created lazily on the first hook, which hides the heap for itself;
    // here we hide the attachment heap in Hyper-V's SLAT table once globally (`first.cpp:59-60`),
    // then shoot down stale SLAT TLB entries across all vCPUs whenever any PTE changed.
    let outcome = hide_heap();
    if outcome.ok || outcome.mutated {
        flush_all();
    }
}

/// Records the UEFI boot image physical range from `bi` for wiping on the first VMEXIT.
///
/// Mirrors `vmexit::first::init` in `reference-hyper-reV/hyperv-attachment/src/vmexit/first/first.cpp`.
///
/// # Safety
/// - Write-once single-threaded initialization: must execute during `entry_point` strictly before
///   any VMEXIT occurs (and before any call to [`handle`] or `wipe_boot_img`), with no concurrent
///   readers or writers of [`BOOT_IMG`].
/// - The boot handoff launching VMEXITs on logical processors must establish happens-before from
///   this write to the first [`handle`] call.
pub unsafe fn init(bi: &BootInfo) {
    // SAFETY: Caller guarantees write-once single-threaded initialization strictly before any
    // VMEXIT or concurrent access to `BOOT_IMG`.
    unsafe {
        BOOT_IMG.get().write(bi.boot_img);
    }
}

/// Performs global first-VMEXIT initialization once across all logical processors:
/// 1. Wipes the UEFI boot image physical range (`wipe_boot_img`) and releases its `PhysMemGuard`
///    protection once every byte has been zeroed ([`crate::mem::guest::release_boot_img_guard`]).
/// 2. Captures and publishes Hyper-V's SLAT root pointer ([`crate::slat::init`]).
/// 3. Initializes the local APIC controller singleton and, on Intel, hooks host IDT\[2\]
///    ([`crate::intr::nmi::init`]).
///
/// Uses [`FIRST_ONCE`] (3-state `Acquire`/`Release` spinning barrier) so concurrent secondary
/// vCPUs spin until all three steps complete and observe their `Release` publication before
/// proceeding to [`handle_non_bsp`] (`docs/PORTING.md` §5 #4, #61).
///
/// Mirrors `vmexit::first::handle` in `reference-hyper-reV/hyperv-attachment/src/vmexit/first/first.cpp`.
///
/// # Safety
/// - Must **not** be called from NMI context or recursively during initialization.
/// - Attachment startup (`mem::alloc::page::init`, `vcpu::init`, `arch::init`, `vmexit::init` /
///   [`init`], `slat::hook::init`, `logs::init`) must have completed and happened-before any
///   logical processor calls this function.
/// - Caller must uphold all forwarded preconditions of:
///   - `wipe_boot_img` (if `BOOT_IMG.size > 0`, `[BOOT_IMG.base, BOOT_IMG.base + BOOT_IMG.size)`
///     maps live, writable, exclusively owned physical memory no longer in use, with
///     `size <= isize::MAX` and valid raw write provenance),
///   - [`crate::slat::init`] (Ring -1 VMX root / SVM host VMEXIT context after `arch::init`,
///     write-once `HYPERV` publication prior to `init_shadow` / `hyperv()` readers), and
///   - [`crate::intr::nmi::init`] (Ring 0 / Ring -1 privilege, legal APIC mode/base and permanent
///     live identity-mapped xAPIC MMIO provenance, same-CPU serialization, and on Intel every
///     `intr::idt::hook_nmi` and immediately-reachable NMI handler precondition).
pub unsafe fn handle() {
    handle_with(
        &FIRST_ONCE,
        || {
            // SAFETY: Caller guarantees `init` happened-before this call and upholds all
            // `wipe_boot_img` mapping/exclusivity preconditions inside `FIRST_ONCE`.
            unsafe {
                wipe_boot_img();
            }
        },
        || {
            // SAFETY: Caller upholds all `slat::init` Ring -1, post-`arch::init`, and write-once
            // preconditions inside `FIRST_ONCE`.
            unsafe {
                crate::slat::init();
            }
        },
        || {
            // SAFETY: Caller upholds all `intr::nmi::init` write-once, Ring -1, APIC, and
            // (on Intel) IDT/NMI-handler preconditions inside `FIRST_ONCE`.
            unsafe {
                crate::intr::nmi::init();
            }
        },
    );
}

/// Hides the attachment heap in Hyper-V's SLAT table globally once on the first non-BSP VMEXIT
/// and broadcasts a SLAT shootdown whenever any mapping changed.
///
/// BSP VMEXITs return early without flipping [`NON_BSP_ONCE`]. Once the first non-BSP VMEXIT
/// claims [`NON_BSP_ONCE`], runs [`crate::slat::hook::hide_heap`], and (if any PTE changed)
/// broadcasts [`crate::slat::hook::cache::flush_all`], all subsequent VMEXITs on every logical
/// processor return immediately on the `Ordering::Acquire` fast path without reading `GS`.
///
/// Mirrors `vmexit::first::handle_non_bsp` in
/// `reference-hyper-reV/hyperv-attachment/src/vmexit/first/first.cpp`, extended with the
/// post-hide SLAT TLB shootdown.
///
/// # Safety
/// - Must **not** be called from NMI context (when claiming [`NON_BSP_ONCE`], invokes
///   [`crate::slat::hook::hide_heap`], acquiring `HOOKS.write()` at Lock Level 2 ->
///   `page::PAGE_MTX` at Lock Level 5, and then [`crate::slat::hook::cache::flush_all`] with no
///   locks held).
/// - Caller must **not** already hold `SHADOW_MTX`, `HOOKS`, or any lock at level `>= 3`.
/// - [`handle`] must have completed and happened-before this call so `slat::cr3::HYPERV` and
///   `intr::nmi` (`APIC_INST` / Intel IDT\[2\]) are published.
/// - Whenever [`NON_BSP_ONCE`] is `false`:
///   - `crate::vcpu::init` must have completed and caller must uphold all [`crate::vcpu::is_bsp`]
///     `GS` hardware preconditions.
///   - On a non-BSP processor, caller must uphold all [`crate::slat::hook::hide_heap`] and
///     [`crate::slat::hook::cache::flush_all`] preconditions (non-concurrency with
///     `slat::cr3::init_shadow`, live identity-mapped SLAT tables, allocator, exclusive software
///     ownership, APIC/NMI readiness, and `PORTING.md` §5 #11/#36/#37/#39).
pub unsafe fn handle_non_bsp() {
    handle_non_bsp_with(
        &NON_BSP_ONCE,
        || {
            // SAFETY: Caller guarantees `vcpu::init` completed and upholds `vcpu::is_bsp` `GS`
            // hardware preconditions.
            unsafe { crate::vcpu::is_bsp() }
        },
        || {
            // SAFETY: Caller guarantees `handle()` happened-before this call, non-NMI context,
            // lock order, and all `slat::hook::hide_heap` preconditions.
            unsafe { crate::slat::hook::hide_heap() }
        },
        || {
            // SAFETY: `hide_heap()` released `HOOKS.write()` before returning; caller guarantees
            // `handle()` happened-before this call (publishing `APIC_INST` and `HYPERV`), non-NMI
            // context, zero held locks, and all `slat::hook::cache::flush_all` preconditions.
            let _ = unsafe { crate::slat::hook::cache::flush_all() };
        },
    );
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::sync::{Mutex, MutexGuard};

    static FIRST_TEST_LOCK: Mutex<()> = Mutex::new(());

    struct FirstGlobalsResetGuard {
        _lock: MutexGuard<'static, ()>,
    }

    impl FirstGlobalsResetGuard {
        fn acquire_clean() -> Self {
            let lock = FIRST_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            // Assert clean entry state strictly before arming teardown.
            // SAFETY: `lock` serializes all test accesses to `BOOT_IMG` and `NON_BSP_ONCE`.
            let range = unsafe { BOOT_IMG.get().read() };
            assert_eq!(
                range,
                PhysRange { base: 0, size: 0 },
                "BOOT_IMG must be zeroed on fixture entry"
            );
            assert!(
                !NON_BSP_ONCE.load(Ordering::Acquire),
                "NON_BSP_ONCE must be false on fixture entry"
            );
            assert!(
                !FIRST_ONCE.is_completed(),
                "FIRST_ONCE must remain uncompleted on fixture entry"
            );
            Self { _lock: lock }
        }
    }

    impl Drop for FirstGlobalsResetGuard {
        fn drop(&mut self) {
            // `Drop::drop` executes strictly before `_lock` drops, keeping `BOOT_IMG` and
            // `NON_BSP_ONCE` serialized across normal exit and panic unwind.
            // SAFETY: `_lock` is still held and caller guarantees full worker-thread quiescence.
            unsafe {
                BOOT_IMG.get().write(PhysRange { base: 0, size: 0 });
            }
            NON_BSP_ONCE.store(false, Ordering::Release);
        }
    }

    /// Runs `f` with [`BOOT_IMG`], [`NON_BSP_ONCE`], and global `PhysMemGuard` statics serialized,
    /// asserted clean on entry, and unconditionally reset on normal return or panic unwind.
    ///
    /// Lock order: `FIRST_TEST_LOCK` -> `mem::guest::test_guard_sync::GUARD_LOCK`.
    ///
    /// # Safety
    /// - No code outside `test_support` may concurrently access [`BOOT_IMG`] or [`NON_BSP_ONCE`].
    /// - Every worker thread spawned inside `f` that accesses [`BOOT_IMG`], [`NON_BSP_ONCE`], or
    ///   global `PhysMemGuard` statics must be joined before `f` exits or unwinds (for example via
    ///   `std::thread::scope`).
    pub(crate) unsafe fn with_clean_first_globals<R>(f: impl FnOnce() -> R) -> R {
        let _guard = FirstGlobalsResetGuard::acquire_clean();
        crate::mem::guest::test_guard_sync::with_exclusive_phys_mem_guard(f)
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::with_clean_first_globals;
    use super::*;
    use crate::arch::defs::PAGE_SIZE;
    use crate::mem::map::test_override::{self, with_identity_map};
    use core::cell::{Cell, RefCell};
    use core::sync::atomic::AtomicUsize;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::{Condvar, Mutex};
    use std::vec::Vec;

    #[cfg(miri)]
    const MAX_WAIT_YIELDS: usize = 20_000;
    #[cfg(not(miri))]
    const MAX_WAIT_YIELDS: usize = 10_000_000;

    #[cfg(miri)]
    const SPIN_OBSERVE_YIELDS: usize = 32;
    #[cfg(not(miri))]
    const SPIN_OBSERVE_YIELDS: usize = 256;

    #[cfg(miri)]
    const RACE_WORKERS: usize = 4;
    #[cfg(not(miri))]
    const RACE_WORKERS: usize = 8;

    const fn canary_byte(index: usize) -> u8 {
        ((index.wrapping_mul(37) ^ 0xA5) | 1) as u8
    }

    struct AlignedArena {
        ptr: *mut u8,
        layout: std::alloc::Layout,
    }

    impl AlignedArena {
        fn new(pages: usize) -> Self {
            assert!(pages > 0, "arena must have at least one page");
            let size = pages * PAGE_SIZE;
            let layout = std::alloc::Layout::from_size_align(size, PAGE_SIZE)
                .expect("valid page-aligned arena layout");
            // SAFETY: `size > 0` and `PAGE_SIZE` is a valid power-of-two alignment.
            let ptr = unsafe { std::alloc::alloc_zeroed(layout) };
            assert!(!ptr.is_null(), "arena allocation must succeed");
            Self { ptr, layout }
        }

        fn len(&self) -> usize {
            self.layout.size()
        }

        fn fill_canaries(&self) {
            let len = self.len();
            for i in 0..len {
                let b = canary_byte(i);
                // SAFETY: `i < len` stays in-bounds of this live exclusively owned arena with no
                // conflicting Rust references.
                unsafe {
                    self.ptr.add(i).write(b);
                }
            }
        }

        fn read_byte(&self, offset: usize) -> u8 {
            assert!(offset < self.len());
            // SAFETY: `offset < self.len()` stays in-bounds of this live initialized arena.
            unsafe { self.ptr.add(offset).read() }
        }

        fn assert_zeroed_range_and_canaries(&self, zero_start: usize, zero_len: usize) {
            let zero_end = zero_start
                .checked_add(zero_len)
                .expect("zero range must not overflow");
            let total = self.len();
            assert!(zero_end <= total, "zero range must stay within arena");

            for i in 0..zero_start {
                assert_eq!(
                    self.read_byte(i),
                    canary_byte(i),
                    "leading canary corrupted at offset {i:#x}"
                );
            }
            for i in zero_start..zero_end {
                assert_eq!(self.read_byte(i), 0u8, "byte not zeroed at offset {i:#x}");
            }
            for i in zero_end..total {
                assert_eq!(
                    self.read_byte(i),
                    canary_byte(i),
                    "trailing canary corrupted at offset {i:#x}"
                );
            }
        }
    }

    impl Drop for AlignedArena {
        fn drop(&mut self) {
            // SAFETY: `self.ptr` was allocated with `self.layout` via `alloc_zeroed`.
            unsafe {
                std::alloc::dealloc(self.ptr, self.layout);
            }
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
                // Relaxed-only abort flag wakes peers on unwind without introducing an extra
                // Release/Acquire happens-before edge for `Once`-published payloads.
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

    struct RendezvousAbortGuard<'a> {
        rendezvous: &'a Rendezvous,
        armed: bool,
    }

    impl<'a> RendezvousAbortGuard<'a> {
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

    impl Drop for RendezvousAbortGuard<'_> {
        fn drop(&mut self) {
            if self.armed {
                self.rendezvous.abort();
            }
        }
    }

    #[test]
    fn wipe_boot_img_zeroes_exact_range_preserves_canaries_and_skips_zero_size() {
        let run = || {
            assert!(
                test_override::base().is_none(),
                "identity-map override must be clean before wipe test"
            );

            // 1. Default zero-size BOOT_IMG (`{ base: 0, size: 0 }`) must skip `map_phys` and
            //    `on_wiped` and never dereference the unmapped default identity map.
            let map_calls = Cell::new(0usize);
            let release_calls = Cell::new(0usize);
            // SAFETY: Serialized single-threaded test; zero-size exemption never dereferences.
            unsafe {
                wipe_boot_img_with(
                    &BOOT_IMG,
                    |_| {
                        map_calls.set(map_calls.get() + 1);
                        core::ptr::null_mut()
                    },
                    || {
                        release_calls.set(release_calls.get() + 1);
                    },
                );
                wipe_boot_img();
            }
            assert_eq!(map_calls.get(), 0);
            assert_eq!(release_calls.get(), 0);
            assert!(!crate::mem::guest::is_boot_img_guard_released());

            // 2. Nonzero unmapped base with `size == 0` must also skip `map_phys` and `on_wiped`
            //    and never dereference.
            let zero_size_bi = BootInfo {
                boot_img: PhysRange {
                    base: 0xDEAD_BEEF_1000,
                    size: 0,
                },
                ..BootInfo::default()
            };
            // SAFETY: Serialized single-threaded test; `BOOT_IMG.size == 0` skips mapping.
            unsafe {
                init(&zero_size_bi);
                wipe_boot_img_with(
                    &BOOT_IMG,
                    |_| {
                        map_calls.set(map_calls.get() + 1);
                        core::ptr::null_mut()
                    },
                    || {
                        release_calls.set(release_calls.get() + 1);
                    },
                );
                wipe_boot_img();
            }
            assert_eq!(map_calls.get(), 0);
            assert_eq!(release_calls.get(), 0);
            assert!(!crate::mem::guest::is_boot_img_guard_released());

            // 3. Exact cross-page unaligned zeroing via real `init` -> `wipe_boot_img` ->
            //    `crate::mem::map::map_phys::<u8>` with synthetic 2-page identity-map arena.
            let arena = AlignedArena::new(2);
            arena.fill_canaries();

            let cross_page_base = 0x137usize;
            let cross_page_size = 0x1205usize;
            let bi = BootInfo {
                orig_vmexit_handler: core::ptr::without_provenance_mut(0x1111_2222),
                vmcb_gadget: core::ptr::without_provenance_mut(0x3333_4444),
                boot_img: PhysRange {
                    base: cross_page_base,
                    size: cross_page_size,
                },
                heap_range: PhysRange {
                    base: 0x5555_0000,
                    size: 0x200_0000,
                },
                usable_heap_base: 0x5556_0000,
                curr_cpu_id_gs_off: 0x184,
                cpu_count: 8,
                ram_map_phys: 0,
                ram_map_count: 0,
                hypercall_key: 0,
            };
            // SAFETY: Serialized single-threaded test; `arena.ptr` is 4 KiB-aligned, covers
            // 2 pages (`8192` bytes), and strictly contains `[0x137..0x133C)`.
            unsafe {
                init(&bi);
                with_identity_map(arena.ptr, || {
                    // SAFETY: `init(&bi)` set `BOOT_IMG` inside `[0..8192)` of the live active
                    // synthetic identity-map arena with exclusive access.
                    wipe_boot_img();
                });
            }
            arena.assert_zeroed_range_and_canaries(cross_page_base, cross_page_size);

            // 4. Single-byte boundary wipe (`size == 1` at exact page boundary `PAGE_SIZE`).
            arena.fill_canaries();
            let single_byte_bi = BootInfo {
                boot_img: PhysRange {
                    base: PAGE_SIZE,
                    size: 1,
                },
                ..BootInfo::default()
            };
            // SAFETY: Serialized single-threaded test; byte `PAGE_SIZE` is strictly inside arena.
            unsafe {
                init(&single_byte_bi);
                with_identity_map(arena.ptr, || {
                    // SAFETY: `BOOT_IMG` covers single byte `PAGE_SIZE` inside the live arena.
                    wipe_boot_img();
                });
            }
            arena.assert_zeroed_range_and_canaries(PAGE_SIZE, 1);

            // 5. Physical base `0` with nonzero size (`17`) is a valid range and must NOT be
            //    treated as an uninitialized skip sentinel.
            arena.fill_canaries();
            let base_zero_bi = BootInfo {
                boot_img: PhysRange { base: 0, size: 17 },
                ..BootInfo::default()
            };
            // SAFETY: Serialized single-threaded test; `[0..17)` is strictly inside `arena`.
            unsafe {
                init(&base_zero_bi);
                with_identity_map(arena.ptr, || {
                    // SAFETY: `BOOT_IMG` covers `[0..17)` inside the live arena.
                    wipe_boot_img();
                });
            }
            arena.assert_zeroed_range_and_canaries(0, 17);

            // 6. Direct injectable `wipe_boot_img_with` forwards exact `range.base` once, zeroes
            //    only `[offset..offset + len)`, and invokes `on_wiped` strictly after all bytes
            //    are zeroed.
            arena.fill_canaries();
            let local_cell = SyncCell::new(PhysRange {
                base: 0x0042_0025,
                size: 31,
            });
            let observed_base = Cell::new(0usize);
            let local_calls = Cell::new(0usize);
            let local_releases = Cell::new(0usize);
            let arena_off = 0x25usize;
            // SAFETY: `local_cell` has no concurrent writers, and `arena.ptr.add(0x25)` covers
            // 31 live writable bytes inside `arena`.
            unsafe {
                wipe_boot_img_with(
                    &local_cell,
                    |base| {
                        observed_base.set(base);
                        local_calls.set(local_calls.get() + 1);
                        assert_eq!(
                            local_releases.get(),
                            0,
                            "on_wiped must not run before mapping/zeroing"
                        );
                        // SAFETY: `arena_off + 31 <= arena.len()` stays in-bounds of `arena`.
                        arena.ptr.add(arena_off)
                    },
                    || {
                        // Every byte in the boot image must already be zeroed when `on_wiped` runs.
                        arena.assert_zeroed_range_and_canaries(arena_off, 31);
                        local_releases.set(local_releases.get() + 1);
                    },
                );
            }
            assert_eq!(local_calls.get(), 1);
            assert_eq!(local_releases.get(), 1);
            assert_eq!(observed_base.get(), 0x0042_0025);
            arena.assert_zeroed_range_and_canaries(arena_off, 31);
        };
        // SAFETY: Serialized single-threaded test with clean entry and unwind-safe teardown.
        unsafe {
            with_clean_first_globals(run);
        }

        // Bounded native-only non-invoked function-pointer retention block: retains the public
        // `init` / `handle` / `handle_non_bsp` entrypoints for native codegen without invoking
        // Ring -1 hardware (`slat::init`, `intr::nmi::init`, `vcpu::is_bsp`, `hide_heap`).
        // Signature-pinned function pointers are cast to `*const ()` before `black_box` to avoid
        // `useless_ptr_null_checks`. All semantic assertions above remain active under Miri.
        #[cfg(not(miri))]
        {
            let public_init: unsafe fn(&BootInfo) = init;
            let public_handle: unsafe fn() = handle;
            let public_handle_non_bsp: unsafe fn() = handle_non_bsp;

            let retained_init: *const () = core::hint::black_box(public_init as *const ());
            let retained_handle: *const () = core::hint::black_box(public_handle as *const ());
            let retained_handle_non_bsp: *const () =
                core::hint::black_box(public_handle_non_bsp as *const ());

            assert!(!retained_init.is_null());
            assert!(!retained_handle.is_null());
            assert!(!retained_handle_non_bsp.is_null());
        }
    }

    #[test]
    fn handle_runs_steps_in_exact_order_once_and_retries_after_panic() {
        let once = Once::new();
        let events: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        assert!(!once.is_completed());

        handle_with(
            &once,
            || {
                assert!(!once.is_completed());
                events.borrow_mut().push("wipe");
            },
            || {
                assert!(!once.is_completed());
                events.borrow_mut().push("slat");
            },
            || {
                assert!(!once.is_completed());
                events.borrow_mut().push("nmi");
            },
        );

        assert!(once.is_completed());
        assert_eq!(events.borrow().as_slice(), &["wipe", "slat", "nmi"]);

        // Subsequent invocations must skip all three callbacks.
        for _ in 0..3 {
            handle_with(
                &once,
                || panic!("duplicate wipe must not execute"),
                || panic!("duplicate slat::init must not execute"),
                || panic!("duplicate intr::nmi::init must not execute"),
            );
        }
        assert!(once.is_completed());
        assert_eq!(events.borrow().as_slice(), &["wipe", "slat", "nmi"]);

        // A panicking step resets `Once` to `UNINIT`, permitting a clean retry in exact order.
        let retry_once = Once::new();
        let retry_events: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            handle_with(
                &retry_once,
                || {
                    retry_events.borrow_mut().push("wipe-1");
                },
                || {
                    retry_events.borrow_mut().push("slat-1-panic");
                    panic!("simulated slat::init failure");
                },
                || {
                    retry_events.borrow_mut().push("nmi-1-unreachable");
                },
            );
        }));
        assert!(unwound.is_err());
        assert!(!retry_once.is_completed());
        assert_eq!(
            retry_events.borrow().as_slice(),
            &["wipe-1", "slat-1-panic"]
        );

        handle_with(
            &retry_once,
            || {
                retry_events.borrow_mut().push("wipe-2");
            },
            || {
                retry_events.borrow_mut().push("slat-2");
            },
            || {
                retry_events.borrow_mut().push("nmi-2");
            },
        );
        assert!(retry_once.is_completed());
        assert_eq!(
            retry_events.borrow().as_slice(),
            &["wipe-1", "slat-1-panic", "wipe-2", "slat-2", "nmi-2"]
        );
    }

    #[test]
    fn handle_concurrent_barrier_spins_waiter_and_publishes_nonatomic_payload() {
        const WIPE_TAG: u64 = 0x1111_2222_3333_4444;
        const SLAT_TAG: u64 = 0x5555_6666_7777_8888;
        const NMI_TAG: u64 = 0x9999_AAAA_BBBB_CCCC;
        const EXPECTED: [u64; 3] = [WIPE_TAG, SLAT_TAG, NMI_TAG];

        let once = Once::new();
        let payload = SyncCell::new([0u64; 3]);
        let entered = AtomicBool::new(false);
        let release_init = AtomicBool::new(false);
        let waiter_started = AtomicBool::new(false);
        let waiter_returned = AtomicBool::new(false);
        let aborted = AtomicBool::new(false);

        std::thread::scope(|s| {
            let mut main_abort = AbortFlagOnDrop::new(&aborted);

            let init_thread = s.spawn(|| {
                let mut init_abort = AbortFlagOnDrop::new(&aborted);
                handle_with(
                    &once,
                    || {
                        entered.store(true, Ordering::Relaxed);
                        wait_until_bounded(
                            &aborted,
                            || release_init.load(Ordering::Relaxed),
                            "release_init signal",
                        );
                        // Written strictly AFTER `release_init` so `Once`'s `Release`/`Acquire`
                        // transition to `DONE` is the SOLE happens-before edge to `waiter`'s read.
                        // SAFETY: Sole initializer holds `INITIALIZING` until `DONE` is published.
                        unsafe {
                            payload.get().cast::<u64>().add(0).write(WIPE_TAG);
                        }
                    },
                    || {
                        // SAFETY: Same sole initializer thread inside `Once::call_once`.
                        unsafe {
                            assert_eq!(payload.get().cast::<u64>().add(0).read(), WIPE_TAG);
                            payload.get().cast::<u64>().add(1).write(SLAT_TAG);
                        }
                    },
                    || {
                        // SAFETY: Same sole initializer thread inside `Once::call_once`.
                        unsafe {
                            assert_eq!(payload.get().cast::<u64>().add(1).read(), SLAT_TAG);
                            payload.get().cast::<u64>().add(2).write(NMI_TAG);
                        }
                    },
                );
                init_abort.disarm();
            });

            wait_until_bounded(
                &aborted,
                || entered.load(Ordering::Relaxed),
                "initializer entered wipe",
            );
            assert!(!once.is_completed());

            let waiter_thread = s.spawn(|| {
                let mut waiter_abort = AbortFlagOnDrop::new(&aborted);
                waiter_started.store(true, Ordering::Relaxed);
                handle_with(
                    &once,
                    || panic!("secondary vCPU must not run wipe"),
                    || panic!("secondary vCPU must not run slat::init"),
                    || panic!("secondary vCPU must not run intr::nmi::init"),
                );
                // Read non-atomic payload immediately after `handle_with` returns with no joins,
                // mutexes, or additional Acquire barriers (`Once` is the sole publication edge).
                // SAFETY: `Once::call_once` returned only after observing `DONE` with `Acquire`.
                let observed = unsafe { payload.get().read() };
                assert_eq!(observed, EXPECTED);
                waiter_returned.store(true, Ordering::Relaxed);
                waiter_abort.disarm();
            });

            wait_until_bounded(
                &aborted,
                || waiter_started.load(Ordering::Relaxed),
                "secondary waiter started",
            );

            // Secondary vCPU must keep spinning while initializer has not published `DONE`.
            for _ in 0..SPIN_OBSERVE_YIELDS {
                assert!(
                    !aborted.load(Ordering::Relaxed),
                    "peer aborted during spin observation"
                );
                assert!(
                    !waiter_returned.load(Ordering::Relaxed),
                    "secondary vCPU returned before first::handle completed"
                );
                assert!(!once.is_completed());
                std::thread::yield_now();
            }

            release_init.store(true, Ordering::Relaxed);
            init_thread.join().expect("initializer thread panicked");
            waiter_thread.join().expect("waiter thread panicked");
            main_abort.disarm();
        });

        assert!(waiter_returned.load(Ordering::Relaxed));
        assert!(once.is_completed());
        // SAFETY: Scoped worker threads have joined and initialization completed.
        assert_eq!(unsafe { payload.get().read() }, EXPECTED);
    }

    #[test]
    fn handle_concurrent_race_executes_once_and_publishes_to_all_vcpus() {
        const EXPECTED: [u64; 3] = [0xA101_0001, 0xB202_0002, 0xC303_0003];

        let once = Once::new();
        let start = Rendezvous::new();
        let payload = SyncCell::new([0u64; 3]);
        let wipe_calls = AtomicUsize::new(0);
        let slat_calls = AtomicUsize::new(0);
        let nmi_calls = AtomicUsize::new(0);
        let step_seq = AtomicUsize::new(0);

        std::thread::scope(|s| {
            let mut spawn_guard = RendezvousAbortGuard::new(&start);
            let mut handles = Vec::with_capacity(RACE_WORKERS);

            for _ in 0..RACE_WORKERS {
                let start_ref = &start;
                let once_ref = &once;
                let payload_ref = &payload;
                let wipe_ref = &wipe_calls;
                let slat_ref = &slat_calls;
                let nmi_ref = &nmi_calls;
                let seq_ref = &step_seq;

                handles.push(s.spawn(move || {
                    let mut worker_guard = RendezvousAbortGuard::new(start_ref);
                    let ok = start_ref.arrive_and_wait(RACE_WORKERS);
                    worker_guard.disarm();
                    assert!(ok, "peer aborted before concurrent handle_with race");

                    handle_with(
                        once_ref,
                        || {
                            assert_eq!(seq_ref.fetch_add(1, Ordering::Relaxed), 0);
                            wipe_ref.fetch_add(1, Ordering::Relaxed);
                            // SAFETY: Sole winner holds `INITIALIZING` until `DONE` publication.
                            unsafe {
                                payload_ref.get().cast::<u64>().add(0).write(EXPECTED[0]);
                            }
                        },
                        || {
                            assert_eq!(seq_ref.fetch_add(1, Ordering::Relaxed), 1);
                            slat_ref.fetch_add(1, Ordering::Relaxed);
                            // SAFETY: Same sole winner inside `Once::call_once`.
                            unsafe {
                                payload_ref.get().cast::<u64>().add(1).write(EXPECTED[1]);
                            }
                        },
                        || {
                            assert_eq!(seq_ref.fetch_add(1, Ordering::Relaxed), 2);
                            nmi_ref.fetch_add(1, Ordering::Relaxed);
                            // SAFETY: Same sole winner inside `Once::call_once`.
                            unsafe {
                                payload_ref.get().cast::<u64>().add(2).write(EXPECTED[2]);
                            }
                        },
                    );

                    // SAFETY: `handle_with` observed `DONE` with `Acquire`, synchronizing all
                    // non-atomic writes performed by the winning initializer.
                    let observed = unsafe { payload_ref.get().read() };
                    assert_eq!(observed, EXPECTED);
                }));
            }

            spawn_guard.disarm();
            for handle in handles {
                handle.join().expect("racing handle_with worker panicked");
            }
        });

        assert!(once.is_completed());
        assert_eq!(wipe_calls.load(Ordering::Relaxed), 1);
        assert_eq!(slat_calls.load(Ordering::Relaxed), 1);
        assert_eq!(nmi_calls.load(Ordering::Relaxed), 1);
        assert_eq!(step_seq.load(Ordering::Relaxed), 3);
        // SAFETY: All workers joined and initialization completed.
        assert_eq!(unsafe { payload.get().read() }, EXPECTED);
    }

    #[test]
    fn handle_non_bsp_skips_bsp_runs_once_on_first_non_bsp_and_fast_paths_after() {
        use crate::slat::hook::HideOutcome;

        let run = || {
            let is_bsp_calls = Cell::new(0usize);
            let events: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());

            // 1. Repeated BSP calls must never set `NON_BSP_ONCE`, invoke `hide_heap`, or flush.
            for expected_bsp_checks in 1..=3 {
                handle_non_bsp_with(
                    &NON_BSP_ONCE,
                    || {
                        is_bsp_calls.set(is_bsp_calls.get() + 1);
                        true
                    },
                    || {
                        events.borrow_mut().push("hide_heap");
                        HideOutcome {
                            ok: true,
                            mutated: true,
                        }
                    },
                    || events.borrow_mut().push("flush_all"),
                );
                assert_eq!(is_bsp_calls.get(), expected_bsp_checks);
                assert!(events.borrow().is_empty());
                assert!(!NON_BSP_ONCE.load(Ordering::Acquire));
            }

            // 2. First non-BSP call flips `NON_BSP_ONCE`, runs `hide_heap`, then calls `flush_all`.
            handle_non_bsp_with(
                &NON_BSP_ONCE,
                || {
                    is_bsp_calls.set(is_bsp_calls.get() + 1);
                    false
                },
                || {
                    assert!(
                        NON_BSP_ONCE.load(Ordering::Acquire),
                        "NON_BSP_ONCE must already be true when hide_heap executes"
                    );
                    events.borrow_mut().push("hide_heap");
                    HideOutcome {
                        ok: true,
                        mutated: true,
                    }
                },
                || {
                    events.borrow_mut().push("flush_all");
                },
            );
            assert_eq!(is_bsp_calls.get(), 4);
            assert_eq!(events.borrow().as_slice(), &["hide_heap", "flush_all"]);
            assert!(NON_BSP_ONCE.load(Ordering::Acquire));

            // 3. Subsequent calls (both non-BSP and BSP) take the `Acquire` fast path without
            //    even calling `is_bsp`, `hide_heap`, or `flush_all`.
            for _ in 0..4 {
                handle_non_bsp_with(
                    &NON_BSP_ONCE,
                    || panic!("fast path must return before checking is_bsp"),
                    || panic!("fast path must return before calling hide_heap"),
                    || panic!("fast path must return before calling flush_all"),
                );
            }
            assert_eq!(is_bsp_calls.get(), 4);
            assert_eq!(events.borrow().as_slice(), &["hide_heap", "flush_all"]);
            assert!(NON_BSP_ONCE.load(Ordering::Acquire));

            // 4. Partial hide mutation (`ok: false, mutated: true`) still invokes `flush_all`;
            //    zero-mutation failure (`ok: false, mutated: false`, e.g. heap_pages == 0) skips it.
            let partial_once = AtomicBool::new(false);
            let partial_events: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
            handle_non_bsp_with(
                &partial_once,
                || false,
                || {
                    partial_events.borrow_mut().push("hide_heap_partial");
                    HideOutcome {
                        ok: false,
                        mutated: true,
                    }
                },
                || partial_events.borrow_mut().push("flush_all"),
            );
            assert_eq!(
                partial_events.borrow().as_slice(),
                &["hide_heap_partial", "flush_all"]
            );

            let empty_once = AtomicBool::new(false);
            let empty_events: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
            handle_non_bsp_with(
                &empty_once,
                || false,
                || {
                    empty_events.borrow_mut().push("hide_heap_empty");
                    HideOutcome {
                        ok: false,
                        mutated: false,
                    }
                },
                || empty_events.borrow_mut().push("flush_all"),
            );
            assert_eq!(empty_events.borrow().as_slice(), &["hide_heap_empty"]);
        };
        // SAFETY: Serialized single-threaded test with clean entry and unwind-safe teardown.
        unsafe {
            with_clean_first_globals(run);
        }

        // Verify unwind-safe teardown restores both `BOOT_IMG` and `NON_BSP_ONCE` cleanly.
        let unwound = catch_unwind(|| {
            let dirty_then_panic = || {
                let bi = BootInfo {
                    boot_img: PhysRange {
                        base: 0x2000,
                        size: 0x1000,
                    },
                    ..BootInfo::default()
                };
                // SAFETY: Serialized single-threaded test inside `with_clean_first_globals`.
                unsafe {
                    init(&bi);
                }
                handle_non_bsp_with(
                    &NON_BSP_ONCE,
                    || false,
                    || HideOutcome {
                        ok: true,
                        mutated: true,
                    },
                    || {},
                );
                assert!(NON_BSP_ONCE.load(Ordering::Acquire));
                panic!("intentional unwind to verify FirstGlobalsResetGuard teardown");
            };
            // SAFETY: Serialized single-threaded test with clean entry and unwind-safe teardown.
            unsafe {
                with_clean_first_globals(dirty_then_panic);
            }
        });
        assert!(unwound.is_err());

        // Re-entry asserts clean reset of `BOOT_IMG` and `NON_BSP_ONCE`.
        // SAFETY: Serialized single-threaded test confirming reset after unwind.
        unsafe {
            with_clean_first_globals(|| {
                assert!(!NON_BSP_ONCE.load(Ordering::Acquire));
            });
        }
    }

    #[test]
    fn handle_non_bsp_concurrent_mixed_vcpus_invokes_hide_heap_exactly_once() {
        use crate::slat::hook::HideOutcome;

        let run = || {
            // Phase 1: Concurrent BSP-only race must leave `NON_BSP_ONCE == false` and call
            // `hide_heap` and `flush_all` zero times.
            let bsp_start = Rendezvous::new();
            let bsp_checks = AtomicUsize::new(0);
            let bsp_hides = AtomicUsize::new(0);
            let bsp_flushes = AtomicUsize::new(0);

            std::thread::scope(|s| {
                let mut spawn_guard = RendezvousAbortGuard::new(&bsp_start);
                let mut handles = Vec::with_capacity(RACE_WORKERS);

                for _ in 0..RACE_WORKERS {
                    let start_ref = &bsp_start;
                    let checks_ref = &bsp_checks;
                    let hides_ref = &bsp_hides;
                    let flushes_ref = &bsp_flushes;

                    handles.push(s.spawn(move || {
                        let mut worker_guard = RendezvousAbortGuard::new(start_ref);
                        let ok = start_ref.arrive_and_wait(RACE_WORKERS);
                        worker_guard.disarm();
                        assert!(ok, "peer aborted before BSP-only race");

                        handle_non_bsp_with(
                            &NON_BSP_ONCE,
                            || {
                                checks_ref.fetch_add(1, Ordering::Relaxed);
                                true
                            },
                            || {
                                hides_ref.fetch_add(1, Ordering::Relaxed);
                                HideOutcome {
                                    ok: true,
                                    mutated: true,
                                }
                            },
                            || {
                                flushes_ref.fetch_add(1, Ordering::Relaxed);
                            },
                        );
                    }));
                }

                spawn_guard.disarm();
                for handle in handles {
                    handle.join().expect("BSP-only worker panicked");
                }
            });

            assert_eq!(bsp_checks.load(Ordering::Relaxed), RACE_WORKERS);
            assert_eq!(bsp_hides.load(Ordering::Relaxed), 0);
            assert_eq!(bsp_flushes.load(Ordering::Relaxed), 0);
            assert!(!NON_BSP_ONCE.load(Ordering::Acquire));

            // Phase 2: Concurrent mixed BSP + non-BSP race must invoke `hide_heap` then
            // `flush_all` strictly once, strictly from a non-BSP worker.
            const BSP_THREADS: usize = 2;
            let total_workers = BSP_THREADS + RACE_WORKERS;
            let mixed_start = Rendezvous::new();
            let hide_calls = AtomicUsize::new(0);
            let flush_calls = AtomicUsize::new(0);

            std::thread::scope(|s| {
                let mut spawn_guard = RendezvousAbortGuard::new(&mixed_start);
                let mut handles = Vec::with_capacity(total_workers);

                for idx in 0..total_workers {
                    let is_bsp_cpu = idx < BSP_THREADS;
                    let start_ref = &mixed_start;
                    let hide_ref = &hide_calls;
                    let flush_ref = &flush_calls;

                    handles.push(s.spawn(move || {
                        let mut worker_guard = RendezvousAbortGuard::new(start_ref);
                        let ok = start_ref.arrive_and_wait(total_workers);
                        worker_guard.disarm();
                        assert!(ok, "peer aborted before mixed non-BSP race");

                        handle_non_bsp_with(
                            &NON_BSP_ONCE,
                            || is_bsp_cpu,
                            || {
                                assert!(!is_bsp_cpu, "BSP must never invoke hide_heap");
                                assert!(
                                    NON_BSP_ONCE.load(Ordering::Acquire),
                                    "NON_BSP_ONCE must be true before hide_heap runs"
                                );
                                hide_ref.fetch_add(1, Ordering::Relaxed);
                                HideOutcome {
                                    ok: true,
                                    mutated: true,
                                }
                            },
                            || {
                                assert!(!is_bsp_cpu, "BSP must never invoke flush_all");
                                assert_eq!(
                                    hide_ref.load(Ordering::Relaxed),
                                    1,
                                    "flush_all must run strictly after hide_heap"
                                );
                                flush_ref.fetch_add(1, Ordering::Relaxed);
                            },
                        );
                    }));
                }

                spawn_guard.disarm();
                for handle in handles {
                    handle.join().expect("mixed non-BSP worker panicked");
                }
            });

            assert_eq!(hide_calls.load(Ordering::Relaxed), 1);
            assert_eq!(flush_calls.load(Ordering::Relaxed), 1);
            assert!(NON_BSP_ONCE.load(Ordering::Acquire));

            // Post-race call must take the `Acquire` fast path without querying `is_bsp`.
            handle_non_bsp_with(
                &NON_BSP_ONCE,
                || panic!("post-race fast path must not invoke is_bsp"),
                || panic!("post-race fast path must not invoke hide_heap"),
                || panic!("post-race fast path must not invoke flush_all"),
            );
        };
        // SAFETY: Serialized fixture; all scoped worker threads join before returning or
        // unwinding, and `FirstGlobalsResetGuard` resets `NON_BSP_ONCE` strictly after joins.
        unsafe {
            with_clean_first_globals(run);
        }
    }

    #[test]
    fn wipe_boot_img_releases_phys_mem_guard_after_zeroing_keeps_heap_protected_and_is_idempotent()
    {
        use crate::mem::guest::{
            PhysGuardRange, active_phys_mem_guard, init_phys_mem_guard,
            is_boot_img_guard_released, release_boot_img_guard,
        };

        let run = || {
            // 5-page synthetic physical arena:
            // - page 0: reserved zero sentinel
            // - page 1: `boot_img` (inside usable RAM, like EfiLoaderCode/EfiBootServicesCode)
            // - page 2: `heap_range` (holds handoff `PhysRange` RAM map, permanently protected)
            // - page 3: ordinary usable RAM
            // - page 4: MMIO (outside usable RAM)
            let arena = AlignedArena::new(5);
            arena.fill_canaries();

            let boot_pa = PAGE_SIZE;
            let heap_pa = 2 * PAGE_SIZE;
            let ram_pa = 3 * PAGE_SIZE;
            let mmio_pa = 4 * PAGE_SIZE;

            let ram_descriptors = [
                PhysRange {
                    base: boot_pa,
                    size: PAGE_SIZE,
                },
                PhysRange {
                    base: ram_pa,
                    size: PAGE_SIZE,
                },
            ];
            // SAFETY: `heap_pa` is 4 KiB-aligned inside `arena` with room for 2 `PhysRange`s.
            unsafe {
                let dst = arena.ptr.add(heap_pa).cast::<PhysRange>();
                dst.add(0).write(ram_descriptors[0]);
                dst.add(1).write(ram_descriptors[1]);
            }

            let bi = BootInfo {
                boot_img: PhysRange {
                    base: boot_pa,
                    size: PAGE_SIZE,
                },
                heap_range: PhysRange {
                    base: heap_pa,
                    size: PAGE_SIZE,
                },
                ram_map_phys: heap_pa,
                ram_map_count: ram_descriptors.len(),
                ..BootInfo::default()
            };

            // SAFETY: Serialized by `with_clean_first_globals` (holds `FIRST_TEST_LOCK` and
            // `GUARD_LOCK` exclusively); `arena.ptr` is 4 KiB-aligned and live for the closure.
            unsafe {
                with_identity_map(arena.ptr, || {
                    init_phys_mem_guard(&bi);
                });
                init(&bi);
            }

            // 1. Before wipe: `boot_img`, `heap_range`, and MMIO are rejected; ordinary RAM allowed.
            assert!(!is_boot_img_guard_released());
            let before = active_phys_mem_guard();
            assert_eq!(
                before.boot_img,
                PhysGuardRange::from_start_end(boot_pa as u64, (boot_pa + PAGE_SIZE) as u64)
            );
            assert_eq!(
                before.heap_range,
                PhysGuardRange::from_start_end(heap_pa as u64, (heap_pa + PAGE_SIZE) as u64)
            );
            assert!(!before.is_phys_range_allowed(boot_pa as u64, PAGE_SIZE as u64));
            assert!(!before.is_phys_range_allowed(heap_pa as u64, PAGE_SIZE as u64));
            assert!(!before.is_phys_range_allowed(mmio_pa as u64, PAGE_SIZE as u64));
            assert!(before.is_phys_range_allowed(ram_pa as u64, PAGE_SIZE as u64));

            // 2. Verify ordering via `wipe_boot_img_with`: guard remains locked during `map_phys`
            //    and every byte of `boot_img` is already zero before `on_wiped` releases it.
            // SAFETY: `BOOT_IMG` covers page 1 inside `arena` with exclusive access.
            unsafe {
                wipe_boot_img_with(
                    &BOOT_IMG,
                    |base| {
                        assert_eq!(base, boot_pa);
                        assert!(!is_boot_img_guard_released());
                        assert!(
                            !active_phys_mem_guard()
                                .is_phys_range_allowed(boot_pa as u64, PAGE_SIZE as u64)
                        );
                        // SAFETY: `boot_pa + PAGE_SIZE <= arena.len()`.
                        arena.ptr.add(base)
                    },
                    || {
                        for off in boot_pa..boot_pa + PAGE_SIZE {
                            assert_eq!(
                                arena.read_byte(off),
                                0u8,
                                "boot_img byte at {off:#x} must be zeroed before guard release"
                            );
                        }
                        assert!(!is_boot_img_guard_released());
                        release_boot_img_guard();
                    },
                );
            }
            assert!(is_boot_img_guard_released());
            assert!(
                active_phys_mem_guard().is_phys_range_allowed(boot_pa as u64, PAGE_SIZE as u64)
            );
            assert!(
                !active_phys_mem_guard().is_phys_range_allowed(heap_pa as u64, PAGE_SIZE as u64)
            );

            // 3. Re-initialize and execute the real `wipe_boot_img()` path.
            arena.fill_canaries();
            // SAFETY: `heap_pa` is 4 KiB-aligned inside `arena` with room for 2 `PhysRange`s.
            unsafe {
                let dst = arena.ptr.add(heap_pa).cast::<PhysRange>();
                dst.add(0).write(ram_descriptors[0]);
                dst.add(1).write(ram_descriptors[1]);
                with_identity_map(arena.ptr, || {
                    init_phys_mem_guard(&bi);
                });
                init(&bi);
            }
            // Restore canaries across all pages (RAM map was already copied into static storage).
            arena.fill_canaries();
            assert!(!is_boot_img_guard_released());
            assert!(
                !active_phys_mem_guard().is_phys_range_allowed(boot_pa as u64, PAGE_SIZE as u64)
            );

            // SAFETY: `BOOT_IMG` covers page 1 inside `arena` with exclusive access.
            unsafe {
                with_identity_map(arena.ptr, || {
                    wipe_boot_img();
                });
            }
            arena.assert_zeroed_range_and_canaries(boot_pa, PAGE_SIZE);
            assert!(is_boot_img_guard_released());

            let after = active_phys_mem_guard();
            assert_eq!(after.boot_img, PhysGuardRange::EMPTY);
            assert_eq!(after.heap_range, before.heap_range);
            assert_eq!(after.ram_ranges, before.ram_ranges);
            assert!(after.is_phys_range_allowed(boot_pa as u64, PAGE_SIZE as u64));
            assert!(after.is_phys_range_allowed(ram_pa as u64, PAGE_SIZE as u64));
            assert!(!after.is_phys_range_allowed(heap_pa as u64, PAGE_SIZE as u64));
            assert!(!after.is_phys_range_allowed(mmio_pa as u64, PAGE_SIZE as u64));

            // 4. Double-wipe and repeated `release_boot_img_guard()` are strictly idempotent.
            // SAFETY: `BOOT_IMG` covers page 1 inside `arena` with exclusive access.
            unsafe {
                with_identity_map(arena.ptr, || {
                    wipe_boot_img();
                });
            }
            release_boot_img_guard();
            arena.assert_zeroed_range_and_canaries(boot_pa, PAGE_SIZE);
            assert!(is_boot_img_guard_released());
            assert_eq!(active_phys_mem_guard(), after);
            assert!(
                active_phys_mem_guard().is_phys_range_allowed(boot_pa as u64, PAGE_SIZE as u64)
            );
            assert!(
                !active_phys_mem_guard().is_phys_range_allowed(heap_pa as u64, PAGE_SIZE as u64)
            );
            assert!(
                !active_phys_mem_guard().is_phys_range_allowed(mmio_pa as u64, PAGE_SIZE as u64)
            );

            // 5. Fail-closed zero-size `BOOT_IMG` must NEVER release a non-empty `PhysMemGuard`.
            let no_map_bi = BootInfo {
                boot_img: bi.boot_img,
                heap_range: bi.heap_range,
                ..BootInfo::default()
            };
            let zero_boot_bi = BootInfo {
                boot_img: PhysRange { base: 0, size: 0 },
                ..BootInfo::default()
            };
            // SAFETY: Serialized exclusively; `ram_map_phys == 0` and `BOOT_IMG.size == 0`.
            unsafe {
                init_phys_mem_guard(&no_map_bi);
                init(&zero_boot_bi);
                wipe_boot_img();
            }
            assert!(!is_boot_img_guard_released());
            assert!(
                !active_phys_mem_guard().is_phys_range_allowed(boot_pa as u64, PAGE_SIZE as u64)
            );
            assert!(
                !active_phys_mem_guard().is_phys_range_allowed(heap_pa as u64, PAGE_SIZE as u64)
            );
        };
        // SAFETY: Serialized fixture with clean entry and unwind-safe teardown.
        unsafe {
            with_clean_first_globals(run);
        }
    }

    #[test]
    fn wipe_boot_img_concurrent_readers_never_observe_unwiped_bytes_and_keep_heap_protected() {
        use crate::mem::guest::{
            active_phys_mem_guard, init_phys_mem_guard, is_boot_img_guard_released,
        };

        #[derive(Clone, Copy)]
        struct SyncArenaPtr(*mut u8);
        impl SyncArenaPtr {
            fn as_ptr(self) -> *mut u8 {
                self.0
            }
        }
        // SAFETY: `arena` remains live for the full `std::thread::scope`. Only the wiper thread
        // writes `boot_img`, strictly sequenced-before `release_boot_img_guard()` (`Release`).
        // Reader threads read `boot_img` strictly after observing `is_phys_range_allowed == true`
        // (via `active_phys_mem_guard()`'s `Acquire` load of `BOOT_IMG_WIPED`), establishing
        // happens-before with zero data races.
        unsafe impl Send for SyncArenaPtr {}
        unsafe impl Sync for SyncArenaPtr {}

        let run = || {
            let arena = AlignedArena::new(4);
            arena.fill_canaries();

            let boot_pa = PAGE_SIZE;
            let heap_pa = 2 * PAGE_SIZE;
            let mmio_pa = 3 * PAGE_SIZE;

            let ram_descriptors = [PhysRange {
                base: boot_pa,
                size: PAGE_SIZE,
            }];
            // SAFETY: `heap_pa` is 4 KiB-aligned inside `arena` with room for 1 `PhysRange`.
            unsafe {
                arena
                    .ptr
                    .add(heap_pa)
                    .cast::<PhysRange>()
                    .write(ram_descriptors[0]);
            }

            let bi = BootInfo {
                boot_img: PhysRange {
                    base: boot_pa,
                    size: PAGE_SIZE,
                },
                heap_range: PhysRange {
                    base: heap_pa,
                    size: PAGE_SIZE,
                },
                ram_map_phys: heap_pa,
                ram_map_count: ram_descriptors.len(),
                ..BootInfo::default()
            };

            // SAFETY: Serialized by `with_clean_first_globals`; `arena.ptr` is 4 KiB-aligned.
            unsafe {
                with_identity_map(arena.ptr, || {
                    init_phys_mem_guard(&bi);
                });
                init(&bi);
            }
            assert!(!is_boot_img_guard_released());

            let arena_ptr = SyncArenaPtr(arena.ptr);
            let start = Rendezvous::new();
            let total_workers = RACE_WORKERS + 1;

            std::thread::scope(|s| {
                let mut spawn_guard = RendezvousAbortGuard::new(&start);
                let mut handles = Vec::with_capacity(total_workers);

                // Wiper thread: runs `wipe_boot_img()` once after all readers are ready.
                let wiper_start = &start;
                handles.push(s.spawn(move || {
                    let mut worker_guard = RendezvousAbortGuard::new(wiper_start);
                    let ok = wiper_start.arrive_and_wait(total_workers);
                    worker_guard.disarm();
                    assert!(ok, "peer aborted before concurrent wipe race");

                    // SAFETY: `arena_ptr` is 4 KiB-aligned, covers `boot_pa..boot_pa+PAGE_SIZE`,
                    // and no reader touches `boot_img` bytes until after `release_boot_img_guard`
                    // publishes `BOOT_IMG_WIPED == true` with `Release`.
                    let raw_ptr = arena_ptr.as_ptr();
                    unsafe {
                        with_identity_map(raw_ptr, || {
                            wipe_boot_img();
                        });
                    }
                }));

                // Reader threads: poll `active_phys_mem_guard()` concurrently with the wipe.
                for _ in 0..RACE_WORKERS {
                    let reader_start = &start;
                    handles.push(s.spawn(move || {
                        let mut worker_guard = RendezvousAbortGuard::new(reader_start);
                        let ok = reader_start.arrive_and_wait(total_workers);
                        worker_guard.disarm();
                        assert!(ok, "peer aborted before concurrent wipe race");

                        let mut yields = 0usize;
                        loop {
                            let guard = active_phys_mem_guard();
                            assert!(
                                !guard.is_phys_range_allowed(heap_pa as u64, PAGE_SIZE as u64),
                                "heap_range must always remain rejected"
                            );
                            assert!(
                                !guard.is_phys_range_allowed(mmio_pa as u64, PAGE_SIZE as u64),
                                "MMIO must always remain rejected"
                            );

                            if guard.is_phys_range_allowed(boot_pa as u64, PAGE_SIZE as u64) {
                                // `active_phys_mem_guard()` observed `BOOT_IMG_WIPED == true`
                                // with `Ordering::Acquire`, synchronizing-with the wiper thread's
                                // `Ordering::Release` store after all volatile zero writes.
                                // Every byte in `boot_img` MUST already be zero.
                                // SAFETY: Happens-before guarantees wiper finished all writes.
                                let bytes = unsafe {
                                    core::slice::from_raw_parts(
                                        arena_ptr.as_ptr().add(boot_pa),
                                        PAGE_SIZE,
                                    )
                                };
                                assert!(
                                    bytes.iter().all(|&b| b == 0u8),
                                    "observed non-zero boot_img byte after guard release"
                                );
                                break;
                            }

                            yields += 1;
                            assert!(
                                yields < MAX_WAIT_YIELDS,
                                "timed out waiting for boot_img guard release"
                            );
                            std::thread::yield_now();
                        }

                        // Post-release monotonicity check.
                        for _ in 0..8 {
                            let guard = active_phys_mem_guard();
                            assert!(guard.is_phys_range_allowed(boot_pa as u64, PAGE_SIZE as u64));
                            assert!(!guard.is_phys_range_allowed(heap_pa as u64, PAGE_SIZE as u64));
                            assert!(!guard.is_phys_range_allowed(mmio_pa as u64, PAGE_SIZE as u64));
                        }
                    }));
                }

                spawn_guard.disarm();
                for handle in handles {
                    handle.join().expect("concurrent wipe/reader worker panicked");
                }
            });

            assert!(is_boot_img_guard_released());
            for off in boot_pa..boot_pa + PAGE_SIZE {
                assert_eq!(arena.read_byte(off), 0u8);
            }
        };
        // SAFETY: Serialized fixture; all scoped threads join before reset runs.
        unsafe {
            with_clean_first_globals(run);
        }
    }
}
