//! VMEXIT dispatch subsystem (`vmexit/vmexit.{hpp,cpp}`).
//!
//! Reference sources:
//! - `reference-hyper-reV/hyperv-attachment/src/vmexit/vmexit.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/vmexit/vmexit.cpp`
//!
//! # Initialization, Ordering, & Lock Hierarchy (`docs/PORTING.md` §3.5, §4, §5 #3, #4, #65)
//!
//! - [`ORIG_HANDLER`] is const-initialized (`AtomicUsize::new(0)`, zero `.CRT$XCU` static
//!   constructors, §5 #3).
//! - [`init`] calls [`first::init`] (fixing reference C++'s dead `vmexit::first::init` omission so
//!   `first::BOOT_IMG` is initialized from `bi.boot_img`) and publishes `bi.orig_vmexit_handler`
//!   into [`ORIG_HANDLER`] with `Ordering::Release`.
//! - [`detour`] preserves reference `vmexit.cpp:41-55` ordering while gating the 16-GPR snapshot
//!   on exit reasons that inspect or write back guest registers:
//!   1. [`first::handle`] (3-state `Acquire`/`Release` spinning barrier, §5 #4)
//!   2. [`first::handle_non_bsp`] (one-time global `slat::hook::hide_heap` on first non-BSP exit)
//!   3. Read normalized [`ExitReason`] via [`crate::arch::exit_reason`]
//!   4. On [`ExitReason::Cpuid`] and [`ExitReason::SlatViolation`], snapshot pre-exit guest
//!      registers via [`crate::arch::guest_regs`] **before** calling Hyper-V's original VMEXIT
//!      handler; skip the snapshot completely on [`ExitReason::Nmi`] and [`ExitReason::Unknown`]
//!   5. Invoke Hyper-V's original VMEXIT handler (`orig_handler(a1, a2, a3, a4)`)
//!   6. Dispatch the exit reason (`hypercall::handle` on `Cpuid`, `slat::violation::handle` on
//!      `SlatViolation`, `intr::nmi::process` on `Nmi`); if handled (`true` on `Cpuid` or
//!      `SlatViolation`), write back the (possibly modified) pre-exit snapshot via
//!      [`crate::arch::set_guest_regs`] while preserving Hyper-V's RIP advance
//!   7. Return `orig_handler`'s `u64` result unchanged.
//! - **Not host-IDT NMI-safe:** [`detour`] invokes [`first::handle`], [`first::handle_non_bsp`],
//!   [`hypercall::handle`], and [`crate::slat::violation::handle`], which may acquire Lock Levels
//!   1–5. Only the [`ExitReason::Nmi`] arm (`intr::nmi::process`) is lock-free and
//!   allocation-free.

pub mod first;
pub mod hypercall;

use crate::arch::{self, exit_reason::ExitReason};
use crate::intr::nmi;
use crate::slat::violation;
use core::mem::{align_of, size_of};
use core::sync::atomic::{AtomicUsize, Ordering};
use shared::boot_info::BootInfo;
use shared::guest_regs::GuestRegs;

/// Win64 ABI signature of Hyper-V's original VMEXIT handler and [`detour`] (`vmexit.cpp:11`).
pub type HandlerFn = unsafe extern "win64" fn(u64, u64, u64, u64) -> u64;

/// Published address of Hyper-V's original VMEXIT handler (`vmexit.cpp:15`).
///
/// Write-once during single-threaded `entry_point` via [`init`] (`Ordering::Release`); read on
/// every VMEXIT via [`detour`] (`Ordering::Acquire`).
static ORIG_HANDLER: AtomicUsize = AtomicUsize::new(0);

const _: () = {
    assert!(size_of::<usize>() == 8);
    assert!(size_of::<*const ()>() == 8);
    assert!(size_of::<HandlerFn>() == 8);
    assert!(align_of::<HandlerFn>() == 8);
    assert!(size_of::<Option<HandlerFn>>() == 8);
    assert!(size_of::<AtomicUsize>() == 8);
    assert!(align_of::<AtomicUsize>() == 8);
    assert!(size_of::<GuestRegs>() == 128);
    assert!(align_of::<GuestRegs>() == 8);
    assert!(size_of::<BootInfo>() == 88);
    assert!(align_of::<BootInfo>() == 8);
    assert!(size_of::<ExitReason>() == 4);
};

/// Returns the currently published original VMEXIT handler address (`0` before [`init`]).
///
/// Lock-free and allocation-free.
#[must_use]
#[inline]
pub fn orig_handler_addr() -> usize {
    ORIG_HANDLER.load(Ordering::Acquire)
}

/// Injectable core of [`init`]: initializes `first::BOOT_IMG` then publishes `orig_vmexit_handler`.
#[inline]
fn init_with<FFirst, FStore>(bi: &BootInfo, init_first: FFirst, store_orig: FStore)
where
    FFirst: FnOnce(&BootInfo),
    FStore: FnOnce(usize),
{
    init_first(bi);
    store_orig(bi.orig_vmexit_handler.expose_provenance());
}

/// Initializes the VMEXIT subsystem from `bi` during single-threaded `entry_point`.
///
/// Calls [`first::init`] to record `bi.boot_img` (fixing reference C++'s dead `vmexit::first::init`
/// omission, `docs/PORTING.md` §5 #65) and publishes `bi.orig_vmexit_handler` into [`ORIG_HANDLER`]
/// with `Ordering::Release`.
///
/// Mirrors `vmexit::init` in `reference-hyper-reV/hyperv-attachment/src/vmexit/vmexit.cpp`.
///
/// # Safety
/// - Write-once single-threaded initialization: must execute during `entry_point` strictly before
///   any VMEXIT occurs (and before any call to [`detour`] or [`first::handle`]), with no
///   concurrent readers or writers of `first::BOOT_IMG` or [`ORIG_HANDLER`].
/// - For subsequent [`detour`] invocations to be sound, `bi.orig_vmexit_handler` must be a
///   non-null, live, executable Win64-ABI function pointer matching [`HandlerFn`], and the boot
///   handoff launching VMEXITs must establish happens-before from this call.
pub unsafe fn init(bi: &BootInfo) {
    init_with(
        bi,
        |info| {
            // SAFETY: Caller guarantees write-once single-threaded initialization strictly before
            // any VMEXIT or concurrent access to `first::BOOT_IMG`.
            unsafe { first::init(info) };
        },
        |orig_addr| {
            ORIG_HANDLER.store(orig_addr, Ordering::Release);
        },
    );
}

/// Loads [`ORIG_HANDLER`] with `Ordering::Acquire`, rejects `0` fail-closed, and invokes Hyper-V's
/// original VMEXIT handler.
///
/// # Safety
/// - [`init`] must have completed and happened-before this call with a non-null, live, executable
///   Win64-ABI function pointer matching [`HandlerFn`].
/// - Caller must uphold all Ring -1 VMEXIT and argument ABI preconditions of Hyper-V's original
///   VMEXIT handler for `(a1, a2, a3, a4)`.
#[inline]
unsafe fn call_orig_handler(a1: u64, a2: u64, a3: u64, a4: u64) -> u64 {
    let orig_addr = ORIG_HANDLER.load(Ordering::Acquire);
    assert!(
        orig_addr != 0,
        "vmexit::detour called before vmexit::init with non-null orig_vmexit_handler"
    );
    let orig_ptr: *const () = core::ptr::with_exposed_provenance(orig_addr);
    // SAFETY: `orig_addr` is checked non-null above; caller guarantees `init` published a valid,
    // live, executable Win64-ABI `HandlerFn` pointer, and `size_of::<*const ()>() ==
    // size_of::<HandlerFn>()` is asserted at compile time.
    let orig_fn: HandlerFn = unsafe { core::mem::transmute::<*const (), HandlerFn>(orig_ptr) };
    // SAFETY: Caller upholds Hyper-V's original VMEXIT handler Ring -1 and ABI preconditions.
    unsafe { orig_fn(a1, a2, a3, a4) }
}

/// Injectable core of [`handle_vmexit`] (`vmexit.cpp:17-33`).
#[must_use]
#[inline]
fn handle_vmexit_with<FReason, FHypercall, FSlat, FNmi>(
    regs: &mut GuestRegs,
    read_exit_reason: FReason,
    handle_hypercall: FHypercall,
    handle_slat_violation: FSlat,
    process_nmi: FNmi,
) -> bool
where
    FReason: FnOnce() -> ExitReason,
    FHypercall: FnOnce(&mut GuestRegs) -> bool,
    FSlat: FnOnce() -> bool,
    FNmi: FnOnce(),
{
    match read_exit_reason() {
        ExitReason::Cpuid => handle_hypercall(regs),
        ExitReason::SlatViolation => handle_slat_violation(),
        ExitReason::Nmi => {
            process_nmi();
            false
        }
        ExitReason::Unknown => false,
    }
}

/// Dispatches the current VMEXIT by normalized [`ExitReason`] (`vmexit.cpp:17-33`).
///
/// - [`ExitReason::Cpuid`]: delegates to [`hypercall::handle`] on `regs`.
/// - [`ExitReason::SlatViolation`]: delegates to [`crate::slat::violation::handle`].
/// - [`ExitReason::Nmi`]: invokes lock-free [`crate::intr::nmi::process`] and returns `false`.
/// - [`ExitReason::Unknown`]: returns `false` without mutating `regs`.
///
/// Returns `true` if the attachment handled the exit and [`detour`] should write `regs` back via
/// [`crate::arch::set_guest_regs`].
///
/// # Concurrency & Lock Order (`docs/PORTING.md` §4)
/// - Must **not** be called from host IDT NMI context or while holding any attachment lock
///   (CPUID hypercalls and SLAT violations acquire Lock Levels 1–5).
///
/// # Safety
/// - Caller must execute on x86-64 hardware (unavailable under Miri) in Ring -1 VMX root / SVM
///   host VMEXIT context strictly after `entry_point` and [`first::handle`] have completed.
/// - Caller must uphold all forwarded preconditions of [`crate::arch::exit_reason`],
///   [`hypercall::handle`] (on `Cpuid`), [`crate::slat::violation::handle`] (on `SlatViolation`),
///   and [`crate::intr::nmi::process`] (on `Nmi`).
#[must_use]
pub unsafe fn handle_vmexit(regs: &mut GuestRegs) -> bool {
    handle_vmexit_with(
        regs,
        || {
            // SAFETY: Caller guarantees Ring -1 VMEXIT context after `arch::init`.
            unsafe { arch::exit_reason() }
        },
        |guest_regs| {
            // SAFETY: Caller guarantees non-NMI Ring -1 VMEXIT context, lock-order cleanliness,
            // and all `hypercall::handle` preconditions.
            unsafe { hypercall::handle(guest_regs) }
        },
        || {
            // SAFETY: Caller guarantees non-NMI Ring -1 SLAT-violation VMEXIT context, lock-order
            // cleanliness, and all `slat::violation::handle` preconditions.
            unsafe { violation::handle() }
        },
        || {
            // SAFETY: Caller guarantees Ring -1 context after `vcpu::init` and `arch::init` with
            // valid `GS` and SLAT flush preconditions.
            unsafe { nmi::process() };
        },
    )
}

/// Injectable core of [`detour`] (`vmexit.cpp:41-55`, gated `guest_regs` snapshot).
///
/// Reads the normalized [`ExitReason`] before calling `orig_handler` and only snapshots pre-exit
/// guest registers on exit reasons whose handling path inspects or writes back [`GuestRegs`]
/// (`ExitReason::Cpuid` and `ExitReason::SlatViolation`). `ExitReason::Nmi` (whose handler is
/// register-independent and never writes back) and `ExitReason::Unknown` skip `arch::guest_regs`
/// completely.
#[allow(clippy::too_many_arguments)]
#[inline]
fn detour_with<FFirst, FNonBsp, FReason, FGetRegs, FOrig, FHypercall, FSlat, FNmi, FSetRegs>(
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    first_handle: FFirst,
    first_handle_non_bsp: FNonBsp,
    read_exit_reason: FReason,
    get_guest_regs: FGetRegs,
    orig_handler: FOrig,
    handle_hypercall: FHypercall,
    handle_slat_violation: FSlat,
    process_nmi: FNmi,
    set_guest_regs: FSetRegs,
) -> u64
where
    FFirst: FnOnce(),
    FNonBsp: FnOnce(),
    FReason: FnOnce() -> ExitReason,
    FGetRegs: FnOnce(u64, u64) -> GuestRegs,
    FOrig: FnOnce(u64, u64, u64, u64) -> u64,
    FHypercall: FnOnce(&mut GuestRegs) -> bool,
    FSlat: FnOnce() -> bool,
    FNmi: FnOnce(),
    FSetRegs: FnOnce(u64, u64, &GuestRegs),
{
    first_handle();
    first_handle_non_bsp();

    match read_exit_reason() {
        ExitReason::Cpuid => {
            let mut regs = get_guest_regs(a1, a2);
            let ret = orig_handler(a1, a2, a3, a4);
            if handle_hypercall(&mut regs) {
                set_guest_regs(a1, a2, &regs);
            }
            ret
        }
        ExitReason::SlatViolation => {
            let regs = get_guest_regs(a1, a2);
            let ret = orig_handler(a1, a2, a3, a4);
            if handle_slat_violation() {
                set_guest_regs(a1, a2, &regs);
            }
            ret
        }
        ExitReason::Nmi => {
            let ret = orig_handler(a1, a2, a3, a4);
            process_nmi();
            ret
        }
        ExitReason::Unknown => orig_handler(a1, a2, a3, a4),
    }
}

/// Primary Ring -1 VMEXIT detour installed by `uefi-boot` in place of Hyper-V's VMEXIT handler.
///
/// Mirrors `vmexit::detour` in `reference-hyper-reV/hyperv-attachment/src/vmexit/vmexit.cpp` with
/// exit-reason-gated register snapshots:
/// 1. Runs [`first::handle`] and [`first::handle_non_bsp`].
/// 2. Reads normalized [`ExitReason`] (`arch::exit_reason()`).
/// 3. On [`ExitReason::Cpuid`] and [`ExitReason::SlatViolation`], snapshots pre-exit guest GPRs
///    (`arch::guest_regs(a1, a2)`) **before** Hyper-V runs; skips the snapshot on
///    [`ExitReason::Nmi`] and [`ExitReason::Unknown`].
/// 4. Invokes Hyper-V's original VMEXIT handler (`ORIG_HANDLER(a1, a2, a3, a4)`).
/// 5. Dispatches the exit reason (`hypercall::handle` / `slat::violation::handle` /
///    `intr::nmi::process`); when handled (`true` on `Cpuid` or `SlatViolation`), writes the
///    pre-exit snapshot back via `arch::set_guest_regs(a1, a2, &regs)` (preserving Hyper-V's RIP
///    advance).
/// 6. Returns Hyper-V's original handler return value unchanged.
///
/// # Safety
/// - Must execute on x86-64 hardware (unavailable under Miri) in Ring -1 VMX root / SVM host
///   VMEXIT context strictly after `entry_point` (including [`init`]) has completed and been
///   published to this logical processor.
/// - Must **not** be invoked from host IDT NMI context or while holding any attachment lock.
/// - `(a1, a2, a3, a4)` must satisfy Hyper-V's VMEXIT handler ABI as well as
///   [`crate::arch::guest_regs`] and [`crate::arch::set_guest_regs`] context-slot preconditions;
///   all forwarded preconditions of [`first::handle`], [`first::handle_non_bsp`],
///   [`crate::arch::exit_reason`], [`call_orig_handler`], [`hypercall::handle`],
///   [`crate::slat::violation::handle`], and [`crate::intr::nmi::process`] must hold.
pub unsafe extern "win64" fn detour(a1: u64, a2: u64, a3: u64, a4: u64) -> u64 {
    detour_with(
        a1,
        a2,
        a3,
        a4,
        || {
            // SAFETY: Caller guarantees post-`entry_point` non-NMI Ring -1 VMEXIT context and all
            // `first::handle` preconditions.
            unsafe { first::handle() };
        },
        || {
            // SAFETY: `first::handle()` just completed on this logical processor; caller upholds
            // non-NMI, lock-order, `vcpu::is_bsp`, and `slat::hook::hide_heap` preconditions.
            unsafe { first::handle_non_bsp() };
        },
        || {
            // SAFETY: Caller guarantees Ring -1 VMEXIT context after `arch::init`.
            unsafe { arch::exit_reason() }
        },
        |arg1, arg2| {
            // SAFETY: Caller upholds `arch::guest_regs` Ring -1 and context-slot preconditions.
            unsafe { arch::guest_regs(arg1, arg2) }
        },
        |arg1, arg2, arg3, arg4| {
            // SAFETY: Caller guarantees `init` published a valid live `HandlerFn` and upholds
            // Hyper-V's original VMEXIT handler preconditions.
            unsafe { call_orig_handler(arg1, arg2, arg3, arg4) }
        },
        |regs| {
            // SAFETY: Caller guarantees non-NMI Ring -1 CPUID VMEXIT context, lock-order
            // cleanliness, and all `hypercall::handle` preconditions.
            unsafe { hypercall::handle(regs) }
        },
        || {
            // SAFETY: Caller guarantees non-NMI Ring -1 SLAT-violation VMEXIT context, lock-order
            // cleanliness, and all `slat::violation::handle` preconditions.
            unsafe { violation::handle() }
        },
        || {
            // SAFETY: Caller guarantees Ring -1 context after `vcpu::init` and `arch::init` with
            // valid `GS` and SLAT flush preconditions.
            unsafe { nmi::process() };
        },
        |arg1, arg2, regs| {
            // SAFETY: `regs` is a stack-local `GuestRegs` disjoint from Hyper-V's context slot
            // and AMD's `Vmcb`; caller upholds all `arch::set_guest_regs` preconditions.
            unsafe { arch::set_guest_regs(arg1, arg2, regs) };
        },
    )
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::sync::{Mutex, MutexGuard};

    static VMEXIT_TEST_LOCK: Mutex<()> = Mutex::new(());

    struct VmexitGlobalsResetGuard {
        _lock: MutexGuard<'static, ()>,
    }

    impl VmexitGlobalsResetGuard {
        fn acquire_clean() -> Self {
            let lock = VMEXIT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(
                ORIG_HANDLER.load(Ordering::Acquire),
                0,
                "ORIG_HANDLER must be 0 on fixture entry"
            );
            Self { _lock: lock }
        }
    }

    impl Drop for VmexitGlobalsResetGuard {
        fn drop(&mut self) {
            // Reset `ORIG_HANDLER` strictly before releasing `_lock` (unwind-safe).
            ORIG_HANDLER.store(0, Ordering::Release);
        }
    }

    /// Runs `f` with [`ORIG_HANDLER`] and `first` globals serialized, asserted clean on entry,
    /// and unconditionally reset on normal return or panic unwind.
    ///
    /// Lock order: `VMEXIT_TEST_LOCK` -> `FIRST_TEST_LOCK`.
    ///
    /// # Safety
    /// - No code outside `test_support` may concurrently access [`ORIG_HANDLER`] or `first`
    ///   globals.
    /// - Every worker thread spawned inside `f` that accesses these globals must be joined before
    ///   `f` exits or unwinds.
    pub(crate) unsafe fn with_clean_vmexit_globals<R>(f: impl FnOnce() -> R) -> R {
        let _guard = VmexitGlobalsResetGuard::acquire_clean();
        // SAFETY: Caller upholds quiescence and thread-join invariants for `first` globals.
        unsafe { first::test_support::with_clean_first_globals(f) }
    }
}

#[cfg(test)]
mod tests {
    use super::hypercall::{self, HypercallBackend};
    use super::test_support::with_clean_vmexit_globals;
    use super::*;
    use crate::arch::defs::PhysAddr;
    use core::cell::{Cell, RefCell};
    use ia32::cr::Cr3;
    use shared::boot_info::PhysRange;
    use shared::hypercall::{
        ALLOWED_KEY, HcInfo, HcMemStatus, HcType, MemOpRequest, MemOpResponse,
    };
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::vec::Vec;

    unsafe extern "win64" fn mock_orig_handler(a1: u64, a2: u64, a3: u64, a4: u64) -> u64 {
        a1.wrapping_mul(3)
            .wrapping_add(a2.wrapping_mul(5))
            .wrapping_add(a3.wrapping_mul(7))
            .wrapping_add(a4.wrapping_mul(11))
    }

    fn sample_regs(rax: u64, rcx: u64) -> GuestRegs {
        GuestRegs {
            rax,
            rcx,
            rdx: 0x0102_0304_0506_0708,
            rbx: 0x1112_1314_1516_1718,
            rsp: 0x2122_2324_2526_2728,
            rbp: 0x3132_3334_3536_3738,
            rsi: 0x4142_4344_4546_4748,
            rdi: 0x5152_5354_5556_5758,
            r8: 0x6162_6364_6566_6768,
            r9: 0x7172_7374_7576_7778,
            r10: 0x8182_8384_8586_8788,
            r11: 0x9192_9394_9596_9798,
            r12: 0xA1A2_A3A4_A5A6_A7A8,
            r13: 0xB1B2_B3B4_B5B6_B7B8,
            r14: 0xC1C2_C3C4_C5C6_C7C8,
            r15: 0xD1D2_D3D4_D5D6_D7D8,
        }
    }

    #[test]
    fn init_publishes_orig_handler_and_initializes_first_boot_img() {
        // 1. Injectable `init_with` verifies exact `first::init(bi)` -> `store_orig` sequence
        //    and forwarded fields.
        let events: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        let observed_boot_img = Cell::new(PhysRange::default());
        let observed_orig = Cell::new(0usize);

        let synthetic_bi = BootInfo {
            orig_vmexit_handler: core::ptr::without_provenance_mut(0xFFFF_F800_1234_5678),
            boot_img: PhysRange {
                base: 0x0012_3000,
                size: 0x5600,
            },
            ..BootInfo::default()
        };

        init_with(
            &synthetic_bi,
            |info| {
                events.borrow_mut().push("first::init");
                observed_boot_img.set(info.boot_img);
            },
            |addr| {
                events.borrow_mut().push("store_orig");
                observed_orig.set(addr);
            },
        );
        assert_eq!(events.borrow().as_slice(), &["first::init", "store_orig"]);
        assert_eq!(observed_boot_img.get(), synthetic_bi.boot_img);
        assert_eq!(observed_orig.get(), 0xFFFF_F800_1234_5678);

        // 2. Real `vmexit::init` + `call_orig_handler` null guard and live Win64 fn invocation
        //    under serialized unwind-safe global reset.
        // SAFETY: Serialized single-threaded test with clean entry and unwind-safe teardown.
        unsafe {
            with_clean_vmexit_globals(|| {
                assert_eq!(orig_handler_addr(), 0);

                // Calling before `init` must fail closed before transmuting 0 to `HandlerFn`.
                let panicked = catch_unwind(AssertUnwindSafe(|| {
                    // SAFETY: Testing fail-closed null guard when `ORIG_HANDLER == 0`.
                    call_orig_handler(1, 2, 3, 4)
                }));
                assert!(panicked.is_err());

                // Publishing a live `HandlerFn` via `init` exposes provenance and invokes cleanly.
                let handler_fn: HandlerFn = mock_orig_handler;
                let handler_ptr = (handler_fn as *const ()).cast_mut().cast::<u8>();
                let live_bi = BootInfo {
                    orig_vmexit_handler: handler_ptr,
                    boot_img: PhysRange {
                        base: 0x0040_0000,
                        size: 0x2000,
                    },
                    ..BootInfo::default()
                };

                // SAFETY: Serialized single-threaded test; `handler_ptr` is a live `HandlerFn`.
                init(&live_bi);
                assert_eq!(orig_handler_addr(), handler_ptr.addr());

                // SAFETY: `init(&live_bi)` published `mock_orig_handler` matching `HandlerFn`.
                let ret = call_orig_handler(10, 20, 30, 40);
                assert_eq!(ret, 10 * 3 + 20 * 5 + 30 * 7 + 40 * 11);
            });
        }

        // Verify teardown cleanly restored both `ORIG_HANDLER` and `first::BOOT_IMG`.
        // SAFETY: Serialized re-entry confirms clean state after drop.
        unsafe {
            with_clean_vmexit_globals(|| {
                assert_eq!(orig_handler_addr(), 0);
            });
        }

        // Bounded native-only non-invoked function-pointer retention block for `init`,
        // `handle_vmexit`, and `detour`.
        #[cfg(not(miri))]
        {
            let public_init: unsafe fn(&BootInfo) = init;
            let public_handle_vmexit: unsafe fn(&mut GuestRegs) -> bool = handle_vmexit;
            let public_detour: HandlerFn = detour;

            let retained_init: *const () = core::hint::black_box(public_init as *const ());
            let retained_handle: *const () =
                core::hint::black_box(public_handle_vmexit as *const ());
            let retained_detour: *const () = core::hint::black_box(public_detour as *const ());

            assert!(!retained_init.is_null());
            assert!(!retained_handle.is_null());
            assert!(!retained_detour.is_null());
        }
    }

    #[test]
    fn handle_vmexit_routes_all_four_exit_reasons() {
        // 1. ExitReason::Cpuid routes solely to `handle_hypercall` (both true and false).
        for hc_ret in [true, false] {
            let events: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
            let before = sample_regs(0xAA, 0xBB);
            let mut regs = before;

            let handled = handle_vmexit_with(
                &mut regs,
                || {
                    events.borrow_mut().push("reason");
                    ExitReason::Cpuid
                },
                |r| {
                    events.borrow_mut().push("hypercall");
                    if hc_ret {
                        r.rax = 0x1337;
                    }
                    hc_ret
                },
                || {
                    events.borrow_mut().push("slat");
                    true
                },
                || {
                    events.borrow_mut().push("nmi");
                },
            );

            assert_eq!(handled, hc_ret);
            assert_eq!(events.borrow().as_slice(), &["reason", "hypercall"]);
            let mut expected = before;
            if hc_ret {
                expected.rax = 0x1337;
            }
            assert_eq!(regs, expected);
        }

        // 2. ExitReason::SlatViolation routes solely to `handle_slat_violation` (true and false).
        for slat_ret in [true, false] {
            let events: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
            let before = sample_regs(0xCC, 0xDD);
            let mut regs = before;

            let handled = handle_vmexit_with(
                &mut regs,
                || {
                    events.borrow_mut().push("reason");
                    ExitReason::SlatViolation
                },
                |_| {
                    events.borrow_mut().push("hypercall");
                    true
                },
                || {
                    events.borrow_mut().push("slat");
                    slat_ret
                },
                || {
                    events.borrow_mut().push("nmi");
                },
            );

            assert_eq!(handled, slat_ret);
            assert_eq!(events.borrow().as_slice(), &["reason", "slat"]);
            assert_eq!(regs, before);
        }

        // 3. ExitReason::Nmi runs `process_nmi` and ALWAYS returns false without touching `regs`.
        {
            let events: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
            let before = sample_regs(0xEE, 0xFF);
            let mut regs = before;

            let handled = handle_vmexit_with(
                &mut regs,
                || {
                    events.borrow_mut().push("reason");
                    ExitReason::Nmi
                },
                |_| {
                    events.borrow_mut().push("hypercall");
                    true
                },
                || {
                    events.borrow_mut().push("slat");
                    true
                },
                || {
                    events.borrow_mut().push("nmi");
                },
            );

            assert!(!handled);
            assert_eq!(events.borrow().as_slice(), &["reason", "nmi"]);
            assert_eq!(regs, before);
        }

        // 4. ExitReason::Unknown calls no sub-handler and returns false without touching `regs`.
        {
            let events: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
            let before = sample_regs(0x11, 0x22);
            let mut regs = before;

            let handled = handle_vmexit_with(
                &mut regs,
                || {
                    events.borrow_mut().push("reason");
                    ExitReason::Unknown
                },
                |_| {
                    events.borrow_mut().push("hypercall");
                    true
                },
                || {
                    events.borrow_mut().push("slat");
                    true
                },
                || {
                    events.borrow_mut().push("nmi");
                },
            );

            assert!(!handled);
            assert_eq!(events.borrow().as_slice(), &["reason"]);
            assert_eq!(regs, before);
        }
    }

    #[test]
    fn detour_runs_exact_sequence_and_writes_back_modified_pre_exit_regs_when_handled() {
        let pre_exit = sample_regs(0xAAAA_BBBB_CCCC_DDDD, 0x1111_2222_3333_4444);
        let clobbered_by_hv = GuestRegs {
            rax: 0x0000_000D,
            rbx: 0x756E_6547,
            rcx: 0x6C65_746E,
            rdx: 0x4965_6E69,
            ..pre_exit
        };

        let events: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        let hv_context: RefCell<GuestRegs> = RefCell::new(pre_exit);
        let observed_get_args = Cell::new((0u64, 0u64));
        let observed_orig_args = Cell::new((0u64, 0u64, 0u64, 0u64));
        let observed_set_args = Cell::new((0u64, 0u64));

        let ret = detour_with(
            0x1001,
            0x2002,
            0x3003,
            0x4004,
            || {
                events.borrow_mut().push("first::handle");
            },
            || {
                events.borrow_mut().push("first::handle_non_bsp");
            },
            || {
                events.borrow_mut().push("arch::exit_reason");
                ExitReason::Cpuid
            },
            |a1, a2| {
                events.borrow_mut().push("arch::guest_regs");
                observed_get_args.set((a1, a2));
                *hv_context.borrow()
            },
            |a1, a2, a3, a4| {
                events.borrow_mut().push("orig_handler");
                observed_orig_args.set((a1, a2, a3, a4));
                // Simulate Hyper-V overwriting guest CPUID output registers during orig_handler.
                *hv_context.borrow_mut() = clobbered_by_hv;
                0xCAFE_BABE_1234_5678
            },
            |regs| {
                events.borrow_mut().push("hypercall::handle");
                // Must observe the pre-exit snapshot, NOT Hyper-V's clobbered registers.
                assert_eq!(*regs, pre_exit);
                regs.rax = 0x1337;
                true
            },
            || panic!("slat must not run on Cpuid"),
            || panic!("nmi must not run on Cpuid"),
            |a1, a2, regs| {
                events.borrow_mut().push("arch::set_guest_regs");
                observed_set_args.set((a1, a2));
                *hv_context.borrow_mut() = *regs;
            },
        );

        assert_eq!(ret, 0xCAFE_BABE_1234_5678);
        assert_eq!(
            events.borrow().as_slice(),
            &[
                "first::handle",
                "first::handle_non_bsp",
                "arch::exit_reason",
                "arch::guest_regs",
                "orig_handler",
                "hypercall::handle",
                "arch::set_guest_regs",
            ]
        );
        assert_eq!(observed_get_args.get(), (0x1001, 0x2002));
        assert_eq!(observed_orig_args.get(), (0x1001, 0x2002, 0x3003, 0x4004));
        assert_eq!(observed_set_args.get(), (0x1001, 0x2002));

        let mut expected_final = pre_exit;
        expected_final.rax = 0x1337;
        assert_eq!(*hv_context.borrow(), expected_final);
    }

    #[test]
    fn detour_skips_set_guest_regs_when_unhandled_and_preserves_orig_return() {
        for orig_ret in [0u64, 1, 0xDEAD_BEEF_CAFE_0001, u64::MAX] {
            // 1. Unhandled `ExitReason::Cpuid` snapshots pre-exit regs, skips writeback, and
            //    leaves Hyper-V's genuine CPUID output intact.
            {
                let pre_exit = sample_regs(0x0000_0001, 0x0000_0000);
                let hv_cpuid_result = GuestRegs {
                    rax: 0x0009_06EA,
                    rbx: 0x0110_0800,
                    rcx: 0x7FFA_FBBF,
                    rdx: 0xBFEB_FBFF,
                    ..pre_exit
                };

                let events: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
                let hv_context: RefCell<GuestRegs> = RefCell::new(pre_exit);

                let ret = detour_with(
                    0xA1,
                    0xA2,
                    0xA3,
                    0xA4,
                    || {
                        events.borrow_mut().push("first::handle");
                    },
                    || {
                        events.borrow_mut().push("first::handle_non_bsp");
                    },
                    || {
                        events.borrow_mut().push("arch::exit_reason");
                        ExitReason::Cpuid
                    },
                    |_, _| {
                        events.borrow_mut().push("arch::guest_regs");
                        *hv_context.borrow()
                    },
                    |_, _, _, _| {
                        events.borrow_mut().push("orig_handler");
                        *hv_context.borrow_mut() = hv_cpuid_result;
                        orig_ret
                    },
                    |regs| {
                        events.borrow_mut().push("hypercall::handle");
                        assert_eq!(*regs, pre_exit);
                        false
                    },
                    || panic!("slat must not run on Cpuid"),
                    || panic!("nmi must not run on Cpuid"),
                    |_, _, _| {
                        events.borrow_mut().push("arch::set_guest_regs");
                    },
                );

                assert_eq!(ret, orig_ret);
                assert_eq!(
                    events.borrow().as_slice(),
                    &[
                        "first::handle",
                        "first::handle_non_bsp",
                        "arch::exit_reason",
                        "arch::guest_regs",
                        "orig_handler",
                        "hypercall::handle",
                    ]
                );
                // Hyper-V's genuine CPUID output must remain intact.
                assert_eq!(*hv_context.borrow(), hv_cpuid_result);
            }

            // 2. Unhandled `ExitReason::SlatViolation` skips writeback and preserves Hyper-V state.
            {
                let pre_exit = sample_regs(0x2222, 0x3333);
                let hv_after = GuestRegs {
                    rax: 0x4444,
                    ..pre_exit
                };
                let events: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
                let hv_context: RefCell<GuestRegs> = RefCell::new(pre_exit);

                let ret = detour_with(
                    0xB1,
                    0xB2,
                    0xB3,
                    0xB4,
                    || {
                        events.borrow_mut().push("first::handle");
                    },
                    || {
                        events.borrow_mut().push("first::handle_non_bsp");
                    },
                    || {
                        events.borrow_mut().push("arch::exit_reason");
                        ExitReason::SlatViolation
                    },
                    |_, _| {
                        events.borrow_mut().push("arch::guest_regs");
                        *hv_context.borrow()
                    },
                    |_, _, _, _| {
                        events.borrow_mut().push("orig_handler");
                        *hv_context.borrow_mut() = hv_after;
                        orig_ret
                    },
                    |_| panic!("hypercall must not run on SlatViolation"),
                    || {
                        events.borrow_mut().push("slat::violation::handle");
                        false
                    },
                    || panic!("nmi must not run on SlatViolation"),
                    |_, _, _| {
                        events.borrow_mut().push("arch::set_guest_regs");
                    },
                );

                assert_eq!(ret, orig_ret);
                assert_eq!(
                    events.borrow().as_slice(),
                    &[
                        "first::handle",
                        "first::handle_non_bsp",
                        "arch::exit_reason",
                        "arch::guest_regs",
                        "orig_handler",
                        "slat::violation::handle",
                    ]
                );
                assert_eq!(*hv_context.borrow(), hv_after);
            }
        }
    }

    #[test]
    fn detour_skips_guest_regs_snapshot_on_non_handled_and_nmi_exits() {
        for orig_ret in [0u64, 1, 0xDEAD_BEEF_CAFE_0001, u64::MAX] {
            // 1. `ExitReason::Unknown` (hot path for non-handled exits) must NEVER call
            //    `arch::guest_regs` or `arch::set_guest_regs`, while forwarding all 4 arguments
            //    to `orig_handler` and returning its result verbatim.
            {
                let events: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
                let observed_orig_args = Cell::new((0u64, 0u64, 0u64, 0u64));
                let guest_regs_calls = Cell::new(0usize);
                let set_regs_calls = Cell::new(0usize);
                let hv_context = RefCell::new(sample_regs(0x1010, 0x2020));
                let hv_after = GuestRegs {
                    rax: 0x9999,
                    ..*hv_context.borrow()
                };

                let ret = detour_with(
                    0x11,
                    0x22,
                    0x33,
                    0x44,
                    || {
                        events.borrow_mut().push("first::handle");
                    },
                    || {
                        events.borrow_mut().push("first::handle_non_bsp");
                    },
                    || {
                        events.borrow_mut().push("arch::exit_reason");
                        ExitReason::Unknown
                    },
                    |_, _| {
                        guest_regs_calls.set(guest_regs_calls.get() + 1);
                        panic!("arch::guest_regs must NOT be called on ExitReason::Unknown");
                    },
                    |a1, a2, a3, a4| {
                        events.borrow_mut().push("orig_handler");
                        observed_orig_args.set((a1, a2, a3, a4));
                        *hv_context.borrow_mut() = hv_after;
                        orig_ret
                    },
                    |_| panic!("hypercall must not run on ExitReason::Unknown"),
                    || panic!("slat must not run on ExitReason::Unknown"),
                    || panic!("nmi must not run on ExitReason::Unknown"),
                    |_, _, _| {
                        set_regs_calls.set(set_regs_calls.get() + 1);
                        panic!("arch::set_guest_regs must NOT be called on ExitReason::Unknown");
                    },
                );

                assert_eq!(ret, orig_ret);
                assert_eq!(guest_regs_calls.get(), 0);
                assert_eq!(set_regs_calls.get(), 0);
                assert_eq!(observed_orig_args.get(), (0x11, 0x22, 0x33, 0x44));
                assert_eq!(*hv_context.borrow(), hv_after);
                assert_eq!(
                    events.borrow().as_slice(),
                    &[
                        "first::handle",
                        "first::handle_non_bsp",
                        "arch::exit_reason",
                        "orig_handler",
                    ]
                );
            }

            // 2. `ExitReason::Nmi` does not inspect or write back guest registers, so it must
            //    skip `arch::guest_regs` and `arch::set_guest_regs` while invoking `orig_handler`
            //    followed by `intr::nmi::process`.
            {
                let events: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
                let observed_orig_args = Cell::new((0u64, 0u64, 0u64, 0u64));
                let guest_regs_calls = Cell::new(0usize);
                let set_regs_calls = Cell::new(0usize);
                let nmi_calls = Cell::new(0usize);

                let ret = detour_with(
                    0x55,
                    0x66,
                    0x77,
                    0x88,
                    || {
                        events.borrow_mut().push("first::handle");
                    },
                    || {
                        events.borrow_mut().push("first::handle_non_bsp");
                    },
                    || {
                        events.borrow_mut().push("arch::exit_reason");
                        ExitReason::Nmi
                    },
                    |_, _| {
                        guest_regs_calls.set(guest_regs_calls.get() + 1);
                        panic!("arch::guest_regs must NOT be called on ExitReason::Nmi");
                    },
                    |a1, a2, a3, a4| {
                        events.borrow_mut().push("orig_handler");
                        observed_orig_args.set((a1, a2, a3, a4));
                        orig_ret
                    },
                    |_| panic!("hypercall must not run on ExitReason::Nmi"),
                    || panic!("slat must not run on ExitReason::Nmi"),
                    || {
                        events.borrow_mut().push("intr::nmi::process");
                        nmi_calls.set(nmi_calls.get() + 1);
                    },
                    |_, _, _| {
                        set_regs_calls.set(set_regs_calls.get() + 1);
                        panic!("arch::set_guest_regs must NOT be called on ExitReason::Nmi");
                    },
                );

                assert_eq!(ret, orig_ret);
                assert_eq!(guest_regs_calls.get(), 0);
                assert_eq!(set_regs_calls.get(), 0);
                assert_eq!(nmi_calls.get(), 1);
                assert_eq!(observed_orig_args.get(), (0x55, 0x66, 0x77, 0x88));
                assert_eq!(
                    events.borrow().as_slice(),
                    &[
                        "first::handle",
                        "first::handle_non_bsp",
                        "arch::exit_reason",
                        "orig_handler",
                        "intr::nmi::process",
                    ]
                );
            }
        }
    }

    #[test]
    fn detour_composes_with_handle_vmexit_and_hypercall_for_all_paths() {
        struct PanicBackend;

        impl HypercallBackend for PanicBackend {
            fn guest_cr3(&mut self) -> Cr3 {
                unreachable!("unexpected guest_cr3")
            }
            fn copy_phys(&mut self, _: usize, _: usize, _: u64) -> bool {
                unreachable!("unexpected copy_phys")
            }
            fn copy_virt(&mut self, _: Cr3, _: usize, _: Cr3, _: usize, _: u64) -> bool {
                unreachable!("unexpected copy_virt")
            }
            fn translate_guest_va(&mut self, _: Cr3, _: usize) -> PhysAddr {
                unreachable!("unexpected translate_guest_va")
            }
            fn hyperv_slat_cr3(&mut self) -> Cr3 {
                unreachable!("unexpected hyperv_slat_cr3")
            }
            fn translate_slat(&mut self, _: Cr3, _: usize) -> PhysAddr {
                unreachable!("unexpected translate_slat")
            }
            fn hook_add(&mut self, _: PhysAddr, _: PhysAddr) -> bool {
                unreachable!("unexpected hook_add")
            }
            fn hook_remove(&mut self, _: PhysAddr) -> bool {
                unreachable!("unexpected hook_remove")
            }
            fn hide_page(&mut self, _: PhysAddr, _: usize) -> bool {
                unreachable!("unexpected hide_page")
            }
            fn free_page_count(&mut self) -> usize {
                unreachable!("unexpected free_page_count")
            }
            fn add_log(&mut self, _: &GuestRegs) {
                unreachable!("unexpected add_log")
            }
            fn flush_logs(&mut self, _: Cr3, _: usize, _: u16) -> usize {
                unreachable!("unexpected flush_logs")
            }
            fn mem_read(&mut self, _: MemOpRequest) -> MemOpResponse {
                unreachable!("unexpected mem_read")
            }
            fn mem_write(&mut self, _: MemOpRequest) -> MemOpResponse {
                unreachable!("unexpected mem_write")
            }
        }

        // Case A: Authenticated `HcType::Test` hypercall over `ExitReason::Cpuid`.
        {
            let pre_exit = sample_regs(0xDEAD, HcInfo::new(HcType::Test, ALLOWED_KEY).raw());
            let hv_context: RefCell<GuestRegs> = RefCell::new(pre_exit);
            let snapshots = Cell::new(0usize);
            let writebacks = Cell::new(0usize);

            let ret = detour_with(
                1,
                2,
                3,
                4,
                || {},
                || {},
                || ExitReason::Cpuid,
                |_, _| {
                    snapshots.set(snapshots.get() + 1);
                    *hv_context.borrow()
                },
                |_, _, _, _| {
                    hv_context.borrow_mut().rax = 0xFFFF_FFFF;
                    hv_context.borrow_mut().rcx = 0x0;
                    0x55
                },
                |r| {
                    let mut b = PanicBackend;
                    hypercall::handle_with(r, &mut b)
                },
                || panic!("slat must not run on Cpuid"),
                || panic!("nmi must not run on Cpuid"),
                |_, _, regs| {
                    writebacks.set(writebacks.get() + 1);
                    *hv_context.borrow_mut() = *regs;
                },
            );

            assert_eq!(ret, 0x55);
            assert_eq!(snapshots.get(), 1);
            assert_eq!(writebacks.get(), 1);
            let mut expected = pre_exit;
            expected.rax = hypercall::TEST_MAGIC;
            assert_eq!(*hv_context.borrow(), expected);
        }

        // Case B: Unauthenticated `CPUID` leaves Hyper-V's output untouched.
        {
            let pre_exit = sample_regs(0x0, HcInfo::new(HcType::Test, ALLOWED_KEY ^ 1).raw());
            let hv_after = GuestRegs {
                rax: 0x1111,
                rbx: 0x2222,
                rcx: 0x3333,
                rdx: 0x4444,
                ..pre_exit
            };
            let hv_context: RefCell<GuestRegs> = RefCell::new(pre_exit);
            let snapshots = Cell::new(0usize);
            let writebacks = Cell::new(0usize);

            let ret = detour_with(
                1,
                2,
                3,
                4,
                || {},
                || {},
                || ExitReason::Cpuid,
                |_, _| {
                    snapshots.set(snapshots.get() + 1);
                    *hv_context.borrow()
                },
                |_, _, _, _| {
                    *hv_context.borrow_mut() = hv_after;
                    0x66
                },
                |r| {
                    let mut b = PanicBackend;
                    hypercall::handle_with(r, &mut b)
                },
                || panic!("slat must not run on Cpuid"),
                || panic!("nmi must not run on Cpuid"),
                |_, _, _| {
                    writebacks.set(writebacks.get() + 1);
                },
            );

            assert_eq!(ret, 0x66);
            assert_eq!(snapshots.get(), 1);
            assert_eq!(writebacks.get(), 0);
            assert_eq!(*hv_context.borrow(), hv_after);
        }

        // Case C: `ExitReason::Nmi` invokes NMI handler without snapshotting or writing back regs.
        {
            let nmi_calls = Cell::new(0usize);
            let writebacks = Cell::new(0usize);

            let ret = detour_with(
                1,
                2,
                3,
                4,
                || {},
                || {},
                || ExitReason::Nmi,
                |_, _| panic!("guest_regs must not run on Nmi"),
                |_, _, _, _| 0x77,
                |_| panic!("hypercall must not run on Nmi"),
                || panic!("slat must not run on Nmi"),
                || nmi_calls.set(nmi_calls.get() + 1),
                |_, _, _| {
                    writebacks.set(writebacks.get() + 1);
                },
            );

            assert_eq!(ret, 0x77);
            assert_eq!(nmi_calls.get(), 1);
            assert_eq!(writebacks.get(), 0);
        }

        // Case D: Handled `ExitReason::SlatViolation` writes back pre-exit `regs` (`vmexit.cpp:51-52`).
        {
            let pre_exit = sample_regs(0x99, 0xAA);
            let hv_context: RefCell<GuestRegs> = RefCell::new(pre_exit);
            let snapshots = Cell::new(0usize);
            let writebacks = Cell::new(0usize);

            let ret = detour_with(
                1,
                2,
                3,
                4,
                || {},
                || {},
                || ExitReason::SlatViolation,
                |_, _| {
                    snapshots.set(snapshots.get() + 1);
                    *hv_context.borrow()
                },
                |_, _, _, _| {
                    hv_context.borrow_mut().rax = 0xBAD;
                    0x88
                },
                |_| panic!("hypercall must not run on SlatViolation"),
                || true,
                || panic!("nmi must not run on SlatViolation"),
                |_, _, regs| {
                    writebacks.set(writebacks.get() + 1);
                    *hv_context.borrow_mut() = *regs;
                },
            );

            assert_eq!(ret, 0x88);
            assert_eq!(snapshots.get(), 1);
            assert_eq!(writebacks.get(), 1);
            assert_eq!(*hv_context.borrow(), pre_exit);
        }

        // Case E: Invalid `HcType::MemRead` makes zero backend calls (`PanicBackend`) and returns
        // `true` so `detour_with` writes the acknowledged `MemOpResponse` back into `rax`.
        {
            let mut pre_exit = sample_regs(0xDEAD, HcInfo::new(HcType::MemRead, ALLOWED_KEY).raw());
            pre_exit.r10 = 0; // zero length -> InvalidLength
            pre_exit.r11 = 0; // valid flags
            let hv_context: RefCell<GuestRegs> = RefCell::new(pre_exit);
            let snapshots = Cell::new(0usize);
            let writebacks = Cell::new(0usize);

            let ret = detour_with(
                1,
                2,
                3,
                4,
                || {},
                || {},
                || ExitReason::Cpuid,
                |_, _| {
                    snapshots.set(snapshots.get() + 1);
                    *hv_context.borrow()
                },
                |_, _, _, _| {
                    hv_context.borrow_mut().rax = 0x20;
                    0x99
                },
                |r| {
                    let mut b = PanicBackend;
                    hypercall::handle_with(r, &mut b)
                },
                || panic!("slat must not run on Cpuid"),
                || panic!("nmi must not run on Cpuid"),
                |_, _, regs| {
                    writebacks.set(writebacks.get() + 1);
                    *hv_context.borrow_mut() = *regs;
                },
            );

            assert_eq!(ret, 0x99);
            assert_eq!(snapshots.get(), 1);
            assert_eq!(writebacks.get(), 1);
            let mut expected = pre_exit;
            expected.rax = MemOpResponse::new(HcMemStatus::InvalidLength, 0).raw();
            assert_eq!(*hv_context.borrow(), expected);
        }

        // Case F: `ExitReason::Unknown` skips `guest_regs`, all attachment sub-handlers, and
        // `set_guest_regs`, returning Hyper-V's result untouched.
        {
            let hv_after = sample_regs(0xCAFE, 0xBABE);
            let hv_context: RefCell<GuestRegs> = RefCell::new(sample_regs(0x1, 0x2));
            let writebacks = Cell::new(0usize);

            let ret = detour_with(
                1,
                2,
                3,
                4,
                || {},
                || {},
                || ExitReason::Unknown,
                |_, _| panic!("guest_regs must not run on Unknown"),
                |_, _, _, _| {
                    *hv_context.borrow_mut() = hv_after;
                    0xAA
                },
                |_| panic!("hypercall must not run on Unknown"),
                || panic!("slat must not run on Unknown"),
                || panic!("nmi must not run on Unknown"),
                |_, _, _| {
                    writebacks.set(writebacks.get() + 1);
                },
            );

            assert_eq!(ret, 0xAA);
            assert_eq!(writebacks.get(), 0);
            assert_eq!(*hv_context.borrow(), hv_after);
        }
    }
}
