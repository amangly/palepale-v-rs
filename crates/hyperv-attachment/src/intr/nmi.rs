//! Local APIC NMI broadcast initialization, identity-map glue, and NMI handler dispatch.
//!
//! Reference sources:
//! - `reference-hyper-reV/hyperv-attachment/src/intr/apic_glue.cpp`
//! - `reference-hyper-reV/hyperv-attachment/src/intr/nmi.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/intr/nmi.cpp`
//!
//! # Publication & Concurrency Contract
//!
//! - [`APIC_INST`] is a const-initialized [`SyncCell<Option<Controller>>`] written at most once
//!   inside [`init`] while `vmexit::first::handle`'s 3-state `Once` holds `INITING`, and
//!   published to all logical processors via `Once`'s `Release`/`Acquire` transition to `DONE`.
//!   After publication it is read-only for the attachment's `'static` lifetime.
//! - [`process`] (and its Win64 assembly entry [`nmi_process`]) executes in NMI context and is
//!   strictly **lock-free** and **allocation-free**, delegating directly to
//!   [`crate::slat::hook::cache::handle`].
//! - Per `docs/PORTING.md` §5 #7, [`init`] unconditionally calls [`super::idt::hook_nmi`] on
//!   `#[cfg(feature = "intel")]` builds (fixing the dead `#ifdef ARCH_INTEL` omission in
//!   reference `nmi.cpp`).

use crate::sync::SyncCell;
use apic::{Controller, IcrDestinationShorthand};

const _: () = {
    assert!(core::mem::size_of::<usize>() == 8);
    const fn assert_copy<T: Copy>() {}
    assert_copy::<Controller>();
};

/// Global local APIC controller singleton, write-once published during `vmexit::first::handle`'s
/// 3-state `Once` initialization and read-only thereafter.
static APIC_INST: SyncCell<Option<Controller>> = SyncCell::new(None);

/// Maps a local APIC physical base address through the attachment's permanent identity map.
///
/// Replaces `apic_lib_map_physical_address` in
/// `reference-hyper-reV/hyperv-attachment/src/intr/apic_glue.cpp` (unmap is a no-op because the
/// identity map is permanent).
///
/// Delegates unconditionally to [`crate::mem::map::map_phys`]: even `physical_address == 0` maps
/// to the non-null identity-map base (`hva_identity_map_base()`). Null-mapping suppression belongs
/// solely to [`apic::XApic::new`], which checks the **raw** 64-bit `IA32_APIC_BASE` MSR value
/// (`raw() != 0`) before extracting `apic_physical_address()` and invoking this callback.
///
/// Forming this pointer performs no memory access; dereferencing it requires a live, mapped
/// local APIC MMIO page (or scoped test arena override) with valid raw provenance.
#[must_use]
#[inline]
pub fn map_apic_physical_address(physical_address: u64) -> *mut u8 {
    crate::mem::map::map_phys::<u8>(physical_address as usize)
}

/// Initializes the global local APIC controller singleton and, on Intel builds, hooks host
/// IDT\[2\] (NMI).
///
/// Mirrors `intr::nmi::init` in `reference-hyper-reV/hyperv-attachment/src/intr/nmi.cpp` with
/// the `docs/PORTING.md` §5 #7 fix: under `#[cfg(feature = "intel")]`, [`super::idt::hook_nmi`]
/// is always invoked.
///
/// # Safety
/// - **Write-once publication contract:** Must be called at most once during single-core
///   initialization inside `vmexit::first::handle`'s 3-state `Once` (strictly before publishing
///   `DONE` with `Ordering::Release`). No other CPU or thread may concurrently read or write
///   `APIC_INST` during this call.
/// - **Privilege & CPU serialization:** Caller must execute at Ring 0 / Ring -1 (VMX root /
///   SVM host) where `rdmsr(0x1B)` (`IA32_APIC_BASE`) is valid (and `wrmsr(0x1B)` if globally
///   disabled), without CPU migration or same-CPU interrupt/NMI reentrancy across APIC mode
///   detection, `IA32_APIC_BASE` MSR I/O, and (on Intel) IDT\[2\] patching.
/// - **APIC mode, `Copy` reuse, physical base, mapping lifetime, & provenance:**
///   - Caller must uphold every precondition of [`apic::Controller::create`], including a legal
///     single-write `IA32_APIC_BASE` transition if the local APIC is globally disabled (`EN == 0`).
///   - Because a single [`Controller`] is stored in `APIC_INST` and copied by value (`Copy`) on
///     every logical processor in [`send_all_but_self`], all logical processors that later call
///     [`send_all_but_self`] must operate in the same APIC mode (`XApic` or `X2Apic`), remain
///     globally enabled in that mode, and never change APIC mode or relocate `IA32_APIC_BASE`.
///   - When `XApic` mode is selected, [`apic::XApic::new`] distinguishes the **raw** 64-bit
///     `IA32_APIC_BASE` MSR (`apic_base.raw()`) from its extracted 36-bit (`< 64 GiB`) physical
///     address field (`apic_base.apic_physical_address()`, 24-bit PFN in bits `[35:12]` shifted
///     left by 12):
///     - Only if the **raw** `IA32_APIC_BASE` MSR is `0` (`apic_base.raw() == 0`) does
///       [`apic::XApic::new`] skip [`map_apic_physical_address`] and store a null `mapped_base`
///       (turning subsequent MMIO reads/writes into no-ops).
///     - Whenever the **raw** `IA32_APIC_BASE` MSR is non-zero (`apic_base.raw() != 0`)—even if
///       the extracted `apic_physical_address()` field were `0`—[`apic::XApic::new`] calls
///       [`map_apic_physical_address`], which maps unconditionally via [`crate::mem::map::map_phys`]
///       to the non-null address `hva_identity_map_base() + apic_physical_address` (no
///       physical-zero-to-null shortcut). Caller must therefore ensure that whenever raw
///       `IA32_APIC_BASE != 0`, every logical processor uses the same valid 4 KiB-aligned local
///       APIC physical base address fitting within [`apic::Base`]'s 36-bit (`< 64 GiB`, bits
///       `[35:12]`) dependency width (no non-zero bits above bit 35), and that the resulting
///       non-wrapping 4 KiB MMIO mapping at `hva_identity_map_base() + apic_physical_address`
///       remains live for the attachment's `'static` lifetime (covering every subsequent `Copy` of
///       `XApic` read from `APIC_INST`), with consistent raw MMIO provenance and no conflicting
///       Rust `&`/`&mut` references.
/// - **Intel IDT & immediately reachable NMI handler contract (`#[cfg(feature = "intel")]`):**
///   Caller must uphold every precondition of [`super::idt::hook_nmi`], including `sidt`
///   privilege, live writable host IDT covering vector 2, exclusive write / live-gate commit
///   preconditions (`docs/PORTING.md` §5 #34), and every prerequisite of the immediately reachable
///   NMI handler (`vcpu::init` and `arch::init` already completed and published, valid `GS`/CPU
///   ID, `arch::flush_slat_cache`, 64-bit hardware frame/stack/SSE invariants, and a valid
///   distinct original NMI handler or GDT selector `0x0008`).
pub unsafe fn init() {
    // SAFETY: Caller guarantees write-once single-core execution, Ring 0/Ring -1 privilege, legal
    // APIC mode state, and permanent live identity-mapped xAPIC MMIO provenance if xAPIC is used.
    let ctrl = unsafe { Controller::create(map_apic_physical_address) };
    // SAFETY: Caller guarantees exclusive write-once access to `APIC_INST` strictly before
    // `first::handle`'s 3-state `Once` publishes `DONE` with `Ordering::Release`.
    unsafe {
        APIC_INST.get().write(Some(ctrl));
    }

    #[cfg(feature = "intel")]
    // SAFETY: Caller upholds all `super::idt::hook_nmi` preconditions on Intel VMX root init.
    unsafe {
        super::idt::hook_nmi();
    }
}

/// Handles an incoming NMI on the current logical processor by delegating to
/// [`crate::slat::hook::cache::handle`].
///
/// Strictly **lock-free** and **allocation-free** (NMI-safe).
/// Mirrors `intr::nmi::process` in `reference-hyper-reV/hyperv-attachment/src/intr/nmi.cpp`.
///
/// # Safety
/// - **Uninitialized fail-safe path:** If [`crate::vcpu::init`] has not completed,
///   [`crate::slat::hook::cache::handle`] returns immediately without reading `GS` or flushing.
/// - **Initialized Ring -1 path:**
///   - Caller must execute in Ring -1 VMX root / SVM host context strictly after
///     [`crate::arch::init`] has completed and been published to the current logical processor.
///   - Caller must uphold [`crate::vcpu::try_curr`] (`GS` base valid, stable, and readable at
///     `curr_cpu_id_gs_off`, and no concurrent CPU migration invalidating `GS`); out-of-range CPU
///     IDs (`>= vcpu::count()`) return safely as a no-op.
///   - Caller must uphold [`crate::arch::flush_slat_cache`] hardware preconditions (Intel VMX root
///     at CPL 0 with all-context `INVEPT` support; or AMD SVM host with valid initialized
///     `VMCB_GADGET` and live exclusively accessible per-vCPU `Vmcb`).
#[inline]
pub unsafe fn process() {
    // SAFETY: Caller upholds Ring -1 hardware, initialized `vcpu`/`arch`, and `GS` preconditions.
    unsafe {
        crate::slat::hook::cache::handle();
    }
}

/// `extern "win64"` entry target invoked from [`super::nmi_entry`] after saving all 15 GPRs and
/// 16 XMM registers, executing `cld`, and establishing 16-byte stack alignment + 32-byte Win64
/// shadow space.
///
/// Strictly **lock-free** and **allocation-free** (NMI-safe).
///
/// # Safety
/// Caller (`nmi_entry` / `nmi_standalone_entry` assembly stub) must uphold [`process`]
/// preconditions plus Win64 ABI entry requirements (`RFLAGS.DF == 0`, 16-byte-aligned stack
/// before `call`, 32-byte shadow space).
#[cfg(all(target_arch = "x86_64", not(miri)))]
pub(crate) unsafe extern "win64" fn nmi_process() {
    // SAFETY: Caller (`nmi_entry` / `nmi_standalone_entry`) upholds `process` and Win64 ABI
    // preconditions.
    unsafe {
        process();
    }
}

/// Broadcasts an NMI to all logical processors except the current processor using the local APIC
/// `AllButSelf` destination shorthand.
///
/// Mirrors `intr::nmi::send_all_but_self` in
/// `reference-hyper-reV/hyperv-attachment/src/intr/nmi.cpp`.
///
/// Note: Writing the APIC ICR initiates asynchronous NMI delivery; it does **not** wait for or
/// acknowledge completion of remote NMI handlers.
///
/// # Safety
/// - **Initialization & publication contract:** [`init`] must have already completed, and a
///   synchronization edge (such as `vmexit::first::handle`'s 3-state `Once` `Release`/`Acquire`)
///   must establish happens-before between [`init`]'s write to `APIC_INST` and this call. Calling
///   concurrently with [`init`] is a data race (UB); calling while `APIC_INST` is `None` panics
///   fail-closed.
/// - **Privilege, `Controller` `Copy`, active mode, physical base, & MMIO provenance:**
///   - This function reads a by-value `Copy` of the stored [`Controller`] from `APIC_INST`.
///   - Caller must execute at Ring 0 / Ring -1 (VMX root / SVM host) with the current logical
///     processor's local APIC globally enabled in the exact same operating mode (`XApic` or
///     `X2Apic`) as the stored [`Controller`].
///   - For `Controller::XApic`, the current logical processor's local APIC must use the same
///     physical base address captured during [`init`], and (when `mapped_base` is non-null) the
///     4 KiB MMIO mapping pointed to by `XApic::mapped_base()` must remain live, 4 KiB-aligned,
///     provenance-valid, and free of conflicting Rust `&`/`&mut` references for the duration of
///     the ICR writes.
/// - **Same-CPU serialization & target readiness:** Caller must prevent CPU migration and
///   conflicting same-CPU interrupt/NMI reentrancy across the ICR write(s) (in particular between
///   xAPIC `ICR_HIGH` `+0x310` and `ICR_LOW` `+0x300`; see [`apic::Controller::send_nmi_shorthand`]),
///   and every remote logical processor must have initialized `vcpu`/`arch` and a valid NMI
///   handler or NMI VMEXIT intercept ready to service the delivered NMI safely.
pub unsafe fn send_all_but_self() {
    // SAFETY: Caller guarantees `init()` happens-before this call and `APIC_INST` is immutable
    // after publication. `Controller` is `Copy`, so reading by value avoids holding any shared
    // reference across hardware I/O.
    let ctrl = unsafe { APIC_INST.get().read() }
        .expect("intr::nmi::send_all_but_self called before intr::nmi::init");

    // SAFETY: Caller upholds privilege, active APIC mode matching `ctrl`, live MMIO mapping
    // provenance (if `XApic`), same-CPU serialization, and target NMI readiness.
    unsafe {
        ctrl.send_nmi_shorthand(IcrDestinationShorthand::AllButSelf);
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use apic::XApic;
    use core::cell::UnsafeCell;
    use std::sync::{Mutex, MutexGuard};

    static APIC_INST_TEST_LOCK: Mutex<()> = Mutex::new(());

    /// 4 KiB-aligned synthetic xAPIC MMIO register page backed by `UnsafeCell` so raw volatile
    /// pointer accesses retain consistent provenance under Miri without conflicting borrows.
    #[repr(C, align(4096))]
    pub(crate) struct SyntheticXApicPage(UnsafeCell<[u32; 1024]>);

    impl SyntheticXApicPage {
        pub(crate) const fn new(fill: u32) -> Self {
            Self(UnsafeCell::new([fill; 1024]))
        }

        pub(crate) const fn base_ptr(&self) -> *mut u8 {
            self.0.get().cast::<u8>()
        }

        /// Reads the 32-bit word at xAPIC byte `offset` (`offset < 0x1000 && offset % 4 == 0`)
        /// using a non-atomic raw pointer read without creating any `&` or `&mut` to the backing
        /// array.
        ///
        /// Because `SyntheticXApicPage` is `!Sync`, calls without an active raw-pointer escape are
        /// single-threaded; whenever [`with_xapic_mmio`] (or a raw `base_ptr()` user) publishes the
        /// backing pointer, that `unsafe` boundary's contract excludes any concurrent `read_reg`
        /// or raw MMIO reads/writes across threads.
        pub(crate) fn read_reg(&self, offset: usize) -> u32 {
            assert!(offset < 0x1000 && offset.is_multiple_of(4));
            let ptr = self.0.get().cast::<u32>();
            // SAFETY: `offset / 4 < 1024` is in-bounds of the initialized `UnsafeCell` array;
            // `SyntheticXApicPage` is `!Sync` and any `unsafe` raw-pointer publication (such as
            // `with_xapic_mmio`) excludes concurrent `read_reg` / raw MMIO writes.
            unsafe { ptr.add(offset / 4).read() }
        }
    }

    struct ApicInstResetGuard {
        _lock: MutexGuard<'static, ()>,
    }

    impl ApicInstResetGuard {
        fn acquire_clean() -> Self {
            let lock = APIC_INST_TEST_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            // Assert clean uninitialized entry state strictly before arming the teardown guard.
            // SAFETY: `lock` serializes all test accesses to `APIC_INST`.
            assert!(
                unsafe { APIC_INST.get().read() }.is_none(),
                "APIC_INST must be None on fixture entry"
            );
            Self { _lock: lock }
        }
    }

    impl Drop for ApicInstResetGuard {
        fn drop(&mut self) {
            // `Drop::drop` runs strictly before dropping `_lock`, keeping `APIC_INST` serialized
            // across teardown (including on panic unwind).
            // SAFETY: `_lock` is still held and caller guarantees quiescence / no escaped access.
            unsafe {
                APIC_INST.get().write(None);
            }
        }
    }

    /// Runs `f` with `APIC_INST` guaranteed `None` on entry and reset to `None` on exit/unwind.
    ///
    /// # Safety
    /// No code outside `test_support` may concurrently access `APIC_INST`, and all worker threads
    /// spawned inside `f` that touch `APIC_INST` must be joined before `f` exits or unwinds.
    pub(crate) unsafe fn with_clean_apic_inst<R>(f: impl FnOnce() -> R) -> R {
        let _guard = ApicInstResetGuard::acquire_clean();
        f()
    }

    /// Installs a real `Controller::XApic` backed by `page` into `APIC_INST` for the duration of
    /// `f`, asserting clean entry and restoring `APIC_INST = None` on exit or panic unwind.
    ///
    /// # Safety
    /// - Same serialization, quiescence, and unwind-safe worker-thread join contract as
    ///   [`with_clean_apic_inst`]: no code outside `test_support` may concurrently access
    ///   `APIC_INST`, and every worker thread spawned inside `f` that touches `APIC_INST` or
    ///   `page`'s MMIO backing must be joined before `f` exits or unwinds.
    /// - `page` must remain live for the entire duration of `f` with no conflicting Rust `&`/`&mut`
    ///   references into its backing.
    /// - **No concurrent `read_reg` or raw MMIO across workers:** Because `SyntheticXApicPage` is
    ///   backed by non-atomic `UnsafeCell<[u32; 1024]>` and `APIC_INST` publishes `page.base_ptr()`
    ///   globally, caller must exclude any concurrent `page.read_reg(...)` calls and any concurrent
    ///   raw MMIO reads/writes (through [`send_all_but_self`], `APIC_INST`, or `page.base_ptr()`)
    ///   across worker threads or same-thread reentrancy; every access to `page`'s backing words
    ///   must be strictly serialized (e.g., single-threaded or ordered by explicit happens-before
    ///   synchronization).
    pub(crate) unsafe fn with_xapic_mmio<R>(page: &SyntheticXApicPage, f: impl FnOnce() -> R) -> R {
        let _guard = ApicInstResetGuard::acquire_clean();
        // SAFETY: `page.base_ptr()` is 4 KiB-aligned, points to a live 4 KiB `UnsafeCell` array,
        // and `_guard` clears `APIC_INST` strictly before `page` can be dropped.
        let ctrl = Controller::XApic(unsafe { XApic::from_mapped_base(page.base_ptr()) });
        // SAFETY: `_guard` serializes access to `APIC_INST`.
        unsafe {
            APIC_INST.get().write(Some(ctrl));
        }
        f()
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{SyntheticXApicPage, with_clean_apic_inst, with_xapic_mmio};
    use super::*;
    use crate::arch::defs::PAGE_SIZE;
    use crate::mem::map::test_override::with_identity_map;
    use apic::{DEFAULT_APIC_PFN, ICR_REG};
    use shared::identity_map::hva_identity_map_base;

    #[test]
    fn map_apic_physical_address_uses_identity_map_and_preserves_override_provenance() {
        let default_apic_pa = DEFAULT_APIC_PFN << 12;
        assert_eq!(default_apic_pa, 0xFEE0_0000);
        assert_eq!(
            map_apic_physical_address(default_apic_pa).addr(),
            hva_identity_map_base() + (default_apic_pa as usize)
        );
        // Physical address `0` maps unconditionally to the non-null identity-map base
        // (no physical-zero-to-null shortcut); inspect address/nullness only without dereferencing
        // unmapped default MMIO.
        let default_zero = map_apic_physical_address(0);
        assert!(!default_zero.is_null());
        assert_eq!(default_zero.addr(), hva_identity_map_base());

        let layout = std::alloc::Layout::from_size_align(2 * PAGE_SIZE, PAGE_SIZE)
            .expect("valid 2-page layout");
        // SAFETY: Non-zero size and power-of-two alignment.
        let arena = unsafe { std::alloc::alloc_zeroed(layout) };
        assert!(!arena.is_null());

        struct FreeOnDrop(*mut u8, std::alloc::Layout);
        impl Drop for FreeOnDrop {
            fn drop(&mut self) {
                // SAFETY: `self.0` was allocated with `self.1` via `alloc_zeroed`.
                unsafe { std::alloc::dealloc(self.0, self.1) };
            }
        }
        let _arena_guard = FreeOnDrop(arena, layout);

        let run = || {
            let mapped_zero = map_apic_physical_address(0);
            assert!(!mapped_zero.is_null());
            assert_eq!(mapped_zero, arena);
            assert_eq!(mapped_zero.addr(), arena.addr());
            // SAFETY: `mapped_zero` carries live raw provenance to page 0 of `arena`.
            unsafe {
                mapped_zero.cast::<u32>().write_volatile(0x8765_4321);
                assert_eq!(arena.cast::<u32>().read(), 0x8765_4321);
            }

            let mapped = map_apic_physical_address(PAGE_SIZE as u64);
            assert_eq!(mapped.addr(), arena.addr() + PAGE_SIZE);
            // SAFETY: `mapped` carries live raw provenance to page 1 of `arena`.
            unsafe {
                mapped.cast::<u32>().write_volatile(0x1234_5678);
                assert_eq!(arena.add(PAGE_SIZE).cast::<u32>().read(), 0x1234_5678);
                assert_eq!(arena.cast::<u32>().read(), 0x8765_4321);
            }
        };
        // SAFETY: `arena` is 4 KiB-aligned, covers 2 pages, and outlives the closure.
        unsafe {
            with_identity_map(arena, run);
        }
    }

    #[test]
    fn send_all_but_self_panics_fail_closed_before_init() {
        let run = || {
            let res = std::panic::catch_unwind(|| {
                // SAFETY: Testing fail-closed panic path when `APIC_INST` is `None`.
                unsafe {
                    send_all_but_self();
                }
            });
            assert!(
                res.is_err(),
                "send_all_but_self must panic fail-closed when APIC_INST is uninitialized"
            );
        };
        // SAFETY: Serialized single-threaded test with clean entry and unwind-safe teardown.
        unsafe {
            with_clean_apic_inst(run);
        }
    }

    #[test]
    fn send_all_but_self_writes_exact_xapic_icr_all_but_self_nmi_command() {
        const POISON: u32 = 0xA5A5_5A5A;
        let page = SyntheticXApicPage::new(POISON);

        let run = || {
            // SAFETY: `APIC_INST` holds a live `XApic` backed by `page` (no privileged MSRs).
            unsafe {
                send_all_but_self();
            }
        };
        // SAFETY: Serialized single-threaded test; `page` outlives `with_xapic_mmio`, no workers
        // are spawned, and `page.read_reg` runs only after `with_xapic_mmio` returns.
        unsafe {
            with_xapic_mmio(&page, run);
        }

        let icr_low_off = ICR_REG.xapic() as usize;
        let icr_high_off = icr_low_off + 0x10;
        assert_eq!(icr_low_off, 0x300);
        assert_eq!(icr_high_off, 0x310);

        // `AllButSelf` NMI shorthand: vector=0, delivery=NMI(4), dest_mode=Physical(0),
        // level=Assert(1), trigger=Edge(0), shorthand=AllButSelf(3) => 0x000C_4400; high = 0.
        assert_eq!(page.read_reg(icr_high_off), 0x0000_0000);
        assert_eq!(page.read_reg(icr_low_off), 0x000C_4400);

        // Neighboring MMIO words must remain completely untouched.
        assert_eq!(page.read_reg(icr_low_off - 0x10), POISON);
        assert_eq!(page.read_reg(icr_low_off + 0x04), POISON);
        assert_eq!(page.read_reg(icr_high_off + 0x04), POISON);
        assert_eq!(page.read_reg(icr_high_off + 0x10), POISON);
    }

    #[test]
    fn apic_inst_fixture_resets_cleanly_on_unwind_and_reentry() {
        const POISON: u32 = 0x3C3C_3C3C;
        let page = SyntheticXApicPage::new(POISON);

        // 1. Panic unwind while `with_xapic_mmio` holds a live `Controller::XApic` must clear
        //    `APIC_INST` back to `None` strictly before dropping the lock and before `page` drops.
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let run = || {
                // SAFETY: `APIC_INST` holds a live synthetic `XApic` backed by `page`.
                unsafe {
                    send_all_but_self();
                }
                panic!("intentional unwind to verify ApicInstResetGuard teardown");
            };
            // SAFETY: Serialized single-threaded test; `page` outlives `with_xapic_mmio`, no
            // concurrent `read_reg` or raw MMIO across workers.
            unsafe {
                with_xapic_mmio(&page, run);
            }
        }));
        assert!(unwound.is_err());

        let icr_low_off = ICR_REG.xapic() as usize;
        let icr_high_off = icr_low_off + 0x10;
        assert_eq!(page.read_reg(icr_high_off), 0x0000_0000);
        assert_eq!(page.read_reg(icr_low_off), 0x000C_4400);

        // 2. Clean re-entry into `with_clean_apic_inst` proves `APIC_INST` was reset to `None`
        //    on unwind, and `send_all_but_self` once again panics fail-closed.
        let run_clean = || {
            let res = std::panic::catch_unwind(|| {
                // SAFETY: Testing fail-closed panic path after unwind teardown.
                unsafe {
                    send_all_but_self();
                }
            });
            assert!(res.is_err());
        };
        // SAFETY: Serialized single-threaded test with clean entry and unwind-safe teardown.
        unsafe {
            with_clean_apic_inst(run_clean);
        }

        // 3. Re-entry into `with_xapic_mmio` on a fresh page succeeds cleanly after unwind.
        let page2 = SyntheticXApicPage::new(POISON);
        let run_reentry = || {
            // SAFETY: `APIC_INST` holds a live synthetic `XApic` backed by `page2`.
            unsafe {
                send_all_but_self();
            }
        };
        // SAFETY: Serialized single-threaded test; `page2` outlives `with_xapic_mmio`, no
        // concurrent `read_reg` or raw MMIO across workers.
        unsafe {
            with_xapic_mmio(&page2, run_reentry);
        }
        assert_eq!(page2.read_reg(icr_high_off), 0x0000_0000);
        assert_eq!(page2.read_reg(icr_low_off), 0x000C_4400);
    }
}
