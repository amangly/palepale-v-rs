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
//!   2. Resolve current vCPU once via [`crate::vcpu::try_curr`] and mark it active via
//!      [`crate::vcpu::Vcpu::mark_active`] (sets per-vCPU `active` flag on first VMEXIT; single
//!      `Relaxed` load once active)
//!   3. [`first::handle_non_bsp`] (one-time global `slat::hook::hide_heap` + shootdown on first
//!      non-BSP exit)
//!   4. Read normalized [`ExitReason`] via [`crate::arch::exit_reason`]
//!   5. On [`ExitReason::Cpuid`] and [`ExitReason::SlatViolation`], snapshot pre-exit guest
//!      registers via [`crate::arch::guest_regs`] **before** calling Hyper-V's original VMEXIT
//!      handler; skip the snapshot completely on [`ExitReason::Nmi`] and [`ExitReason::Unknown`]
//!   6. Invoke Hyper-V's original VMEXIT handler (`orig_handler(a1, a2, a3, a4)`)
//!   7. Dispatch the exit reason (`hypercall::handle` on `Cpuid`, `slat::violation::handle` on
//!      `SlatViolation`, `intr::nmi::process` on `Nmi`); if handled (`true` on `Cpuid` or
//!      `SlatViolation`), write back the (possibly modified) pre-exit snapshot via
//!      [`crate::arch::set_guest_regs`] while preserving Hyper-V's RIP advance. On non-NMI exits
//!      (`Cpuid` unhandled, `SlatViolation`, and `Unknown` only—never `Nmi`), invoke lock-free
//!      [`hypercall::observe_cpl0_cr3_if_armed`] (fast-path single `Acquire` load when disarmed)
//!   8. Post-dispatch SLAT flush catch-up / missed-NMI drain:
//!      - If `newly_active`, call [`crate::slat::hook::cache::catch_up_curr`] to flush and
//!        acknowledge any shootdown epoch that occurred while the vCPU was inactive.
//!      - Otherwise, on any non-NMI VMEXIT (`Cpuid`, `SlatViolation`, `Unknown`), check the
//!        current vCPU's `flush_needed` flag with a single read-only `Ordering::Relaxed` load
//!        (same 64-byte cache line as `active`, zero atomic RMWs or writes on the common `false`
//!        path) and, if `true`, call lock-free [`crate::slat::hook::cache::handle`] so AMD
//!        host-mode NMIs dropped by `hvax64` (and any missed Intel NMI) still flush on the next
//!        VMEXIT.
//!   9. Return `orig_handler`'s `u64` result unchanged.
//! - **Not host-IDT NMI-safe:** [`detour`] invokes [`first::handle`], [`first::handle_non_bsp`],
//!   [`hypercall::handle`], and [`crate::slat::violation::handle`], which may acquire Lock Levels
//!   1–5. Only the [`ExitReason::Nmi`] arm (`intr::nmi::process`) is lock-free and
//!   allocation-free.

pub mod first;
pub mod hypercall;

use crate::arch::{self, exit_reason::ExitReason};
use crate::intr::nmi;
use crate::slat::violation;
use crate::vcpu::Vcpu;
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
    assert!(size_of::<BootInfo>() == 96);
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

/// Injectable core of [`init`]: initializes `first::BOOT_IMG`, caches the per-boot hypercall key
/// and resets CR3 session binding, then publishes `orig_vmexit_handler`.
#[inline]
fn init_with<FFirst, FHypercall, FStore>(
    bi: &BootInfo,
    init_first: FFirst,
    init_hypercall: FHypercall,
    store_orig: FStore,
) where
    FFirst: FnOnce(&BootInfo),
    FHypercall: FnOnce(&BootInfo),
    FStore: FnOnce(usize),
{
    init_first(bi);
    init_hypercall(bi);
    store_orig(bi.orig_vmexit_handler.expose_provenance());
}

/// Initializes the VMEXIT subsystem from `bi` during single-threaded `entry_point`.
///
/// Calls [`first::init`] to record `bi.boot_img` (fixing reference C++'s dead `vmexit::first::init`
/// omission, `docs/PORTING.md` §5 #65), calls [`hypercall::init`] to cache `bi.hypercall_key` and
/// reset CR3 session binding, and publishes `bi.orig_vmexit_handler` into [`ORIG_HANDLER`] with
/// `Ordering::Release`.
///
/// Mirrors `vmexit::init` in `reference-hyper-reV/hyperv-attachment/src/vmexit/vmexit.cpp`.
///
/// # Safety
/// - Write-once single-threaded initialization: must execute during `entry_point` strictly before
///   any VMEXIT occurs (and before any call to [`detour`] or [`first::handle`]), with no
///   concurrent readers or writers of `first::BOOT_IMG`, `hypercall` auth state, or [`ORIG_HANDLER`].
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
        |info| {
            hypercall::init(info);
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

/// Injectable core of [`detour`] (`vmexit.cpp:41-55`, gated `guest_regs` snapshot + pending-flush
/// drain on non-NMI exits).
///
/// Reads the normalized [`ExitReason`] before calling `orig_handler` and only snapshots pre-exit
/// guest registers on exit reasons whose handling path inspects or writes back [`GuestRegs`]
/// (`ExitReason::Cpuid` and `ExitReason::SlatViolation`). `ExitReason::Nmi` (whose handler is
/// register-independent and never writes back) and `ExitReason::Unknown` skip `arch::guest_regs`
/// completely.
///
/// After exit dispatch:
/// - If this VMEXIT activated the current vCPU (`newly_active`), invokes `catch_up_flush`.
/// - Otherwise, on any non-NMI exit (`!matches!(reason, ExitReason::Nmi)`), reads the already-
///   resolved vCPU's `flush_needed` with a single `Ordering::Relaxed` load (same 64-byte cache
///   line as `active`; zero atomic RMWs or writes when `false`) and calls `handle_pending_flush`
///   if `true`.
#[allow(clippy::too_many_arguments)]
#[inline]
fn detour_with<
    'a,
    FFirst,
    FTryCurr,
    FNonBsp,
    FReason,
    FGetRegs,
    FOrig,
    FHypercall,
    FSlat,
    FNmi,
    FSetRegs,
    FObserveCr3,
    FCatchUp,
    FHandleFlush,
>(
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    first_handle: FFirst,
    try_curr_vcpu: FTryCurr,
    first_handle_non_bsp: FNonBsp,
    read_exit_reason: FReason,
    get_guest_regs: FGetRegs,
    orig_handler: FOrig,
    handle_hypercall: FHypercall,
    handle_slat_violation: FSlat,
    process_nmi: FNmi,
    set_guest_regs: FSetRegs,
    observe_cpl0_cr3: FObserveCr3,
    catch_up_flush: FCatchUp,
    handle_pending_flush: FHandleFlush,
) -> u64
where
    FFirst: FnOnce(),
    FTryCurr: FnOnce() -> Option<&'a Vcpu>,
    FNonBsp: FnOnce(),
    FReason: FnOnce() -> ExitReason,
    FGetRegs: FnOnce(u64, u64) -> GuestRegs,
    FOrig: FnOnce(u64, u64, u64, u64) -> u64,
    FHypercall: FnOnce(&mut GuestRegs) -> bool,
    FSlat: FnOnce() -> bool,
    FNmi: FnOnce(),
    FSetRegs: FnOnce(u64, u64, &GuestRegs),
    FObserveCr3: FnOnce(),
    FCatchUp: FnOnce(),
    FHandleFlush: FnOnce(),
{
    first_handle();
    let curr_cpu = try_curr_vcpu();
    let newly_active = curr_cpu.is_some_and(Vcpu::mark_active);
    first_handle_non_bsp();

    let reason = read_exit_reason();
    let is_nmi = matches!(reason, ExitReason::Nmi);
    let ret = match reason {
        ExitReason::Cpuid => {
            let mut regs = get_guest_regs(a1, a2);
            let ret = orig_handler(a1, a2, a3, a4);
            if handle_hypercall(&mut regs) {
                set_guest_regs(a1, a2, &regs);
            } else {
                observe_cpl0_cr3();
            }
            ret
        }
        ExitReason::SlatViolation => {
            let regs = get_guest_regs(a1, a2);
            let ret = orig_handler(a1, a2, a3, a4);
            if handle_slat_violation() {
                set_guest_regs(a1, a2, &regs);
            }
            observe_cpl0_cr3();
            ret
        }
        ExitReason::Nmi => {
            let ret = orig_handler(a1, a2, a3, a4);
            process_nmi();
            ret
        }
        ExitReason::Unknown => {
            let ret = orig_handler(a1, a2, a3, a4);
            observe_cpl0_cr3();
            ret
        }
    };

    if newly_active {
        catch_up_flush();
    } else if !is_nmi && curr_cpu.is_some_and(|cpu| cpu.flush_needed.load(Ordering::Relaxed)) {
        handle_pending_flush();
    }

    ret
}

/// Primary Ring -1 VMEXIT detour installed by `uefi-boot` in place of Hyper-V's VMEXIT handler.
///
/// Mirrors `vmexit::detour` in `reference-hyper-reV/hyperv-attachment/src/vmexit/vmexit.cpp` with
/// exit-reason-gated register snapshots and missed-NMI SLAT flush draining:
/// 1. Runs [`first::handle`], resolves the current vCPU once via [`crate::vcpu::try_curr`] to
///    mark it active (`Vcpu::mark_active`), and runs [`first::handle_non_bsp`].
/// 2. Reads normalized [`ExitReason`] (`arch::exit_reason()`).
/// 3. On [`ExitReason::Cpuid`] and [`ExitReason::SlatViolation`], snapshots pre-exit guest GPRs
///    (`arch::guest_regs(a1, a2)`) **before** Hyper-V runs; skips the snapshot on
///    [`ExitReason::Nmi`] and [`ExitReason::Unknown`].
/// 4. Invokes Hyper-V's original VMEXIT handler (`ORIG_HANDLER(a1, a2, a3, a4)`).
/// 5. Dispatches the exit reason (`hypercall::handle` / `slat::violation::handle` /
///    `intr::nmi::process`); when handled (`true` on `Cpuid` or `SlatViolation`), writes the
///    pre-exit snapshot back via `arch::set_guest_regs(a1, a2, &regs)` (preserving Hyper-V's RIP
///    advance). On non-NMI exits (`Cpuid` unhandled, `SlatViolation`, `Unknown`—never `Nmi`),
///    runs lock-free [`hypercall::observe_cpl0_cr3_if_armed`].
/// 6. If the vCPU transitioned `active: false -> true`, runs [`crate::slat::hook::cache::catch_up_curr`];
///    otherwise, on any non-NMI exit, checks `curr_cpu.flush_needed` with a single `Relaxed` load
///    (same cache line as `active`, zero atomic RMWs/writes on the common `false` path) and calls
///    lock-free [`crate::slat::hook::cache::handle`] if `true`.
/// 7. Returns Hyper-V's original handler return value unchanged.
///
/// # Safety
/// - Must execute on x86-64 hardware (unavailable under Miri) in Ring -1 VMX root / SVM host
///   VMEXIT context strictly after `entry_point` (including [`init`]) has completed and been
///   published to this logical processor.
/// - Must **not** be invoked from host IDT NMI context or while holding any attachment lock.
/// - `(a1, a2, a3, a4)` must satisfy Hyper-V's VMEXIT handler ABI as well as
///   [`crate::arch::guest_regs`] and [`crate::arch::set_guest_regs`] context-slot preconditions;
///   all forwarded preconditions of [`first::handle`], [`crate::vcpu::try_curr`],
///   [`first::handle_non_bsp`], [`crate::arch::exit_reason`], [`call_orig_handler`],
///   [`hypercall::handle`], [`crate::slat::violation::handle`], [`crate::intr::nmi::process`],
///   [`crate::slat::hook::cache::catch_up_curr`], and [`crate::slat::hook::cache::handle`] must
///   hold.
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
            // SAFETY: Caller guarantees `vcpu::init` completed and upholds `vcpu::try_curr` `GS`
            // hardware preconditions.
            unsafe { crate::vcpu::try_curr() }
        },
        || {
            // SAFETY: `first::handle()` just completed on this logical processor; caller upholds
            // non-NMI, lock-order, `vcpu::is_bsp`, `slat::hook::hide_heap`, and
            // `slat::hook::cache::flush_all` preconditions.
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
        || {
            // SAFETY: Runs strictly after `orig_handler` on non-NMI VMEXITs (`Cpuid` non-hypercall,
            // `SlatViolation`, `Unknown`) after `first::handle` initialized `slat::cr3::HYPERV`;
            // fast path is a single lock-free Acquire load of `CAPTURE_PROBE_VA`.
            unsafe { hypercall::observe_cpl0_cr3_if_armed() };
        },
        || {
            // SAFETY: Runs strictly after `orig_handler` on a newly activated vCPU's first VMEXIT;
            // caller guarantees Ring -1 context after `vcpu::init` and `arch::init` with valid `GS`
            // and SLAT flush preconditions.
            unsafe { crate::slat::hook::cache::catch_up_curr() };
        },
        || {
            // SAFETY: Runs strictly after `orig_handler` on an already-active vCPU's non-NMI
            // VMEXIT when `flush_needed` was observed `true`; `cache::handle()` is lock-free,
            // allocation-free, VMCS-free, and epoch-safe, and caller guarantees Ring -1 context
            // after `vcpu::init` and `arch::init` with valid `GS` and SLAT flush preconditions.
            unsafe { crate::slat::hook::cache::handle() };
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
            assert_eq!(
                hypercall::boot_key(),
                0,
                "hypercall::BOOT_KEY must be 0 on fixture entry"
            );
            assert_eq!(
                hypercall::bound_cr3(),
                0,
                "hypercall::BOUND_CR3 must be 0 on fixture entry"
            );
            assert_eq!(
                hypercall::captured_kernel_cr3(),
                0,
                "hypercall::CAPTURED_KERNEL_CR3 must be 0 on fixture entry"
            );
            assert_eq!(
                hypercall::capture_probe_va(),
                0,
                "hypercall::CAPTURE_PROBE_VA must be 0 on fixture entry"
            );
            Self { _lock: lock }
        }
    }

    impl Drop for VmexitGlobalsResetGuard {
        fn drop(&mut self) {
            // Reset `ORIG_HANDLER` and hypercall auth globals strictly before releasing `_lock` (unwind-safe).
            hypercall::reset_for_test();
            ORIG_HANDLER.store(0, Ordering::Release);
        }
    }

    /// Runs `f` with [`ORIG_HANDLER`] and `first` globals serialized, asserted clean on entry,
    /// and unconditionally reset on normal return or panic unwind.
    ///
    /// Lock order: `VMEXIT_TEST_LOCK` -> `FIRST_TEST_LOCK` ->
    /// `mem::guest::test_guard_sync::GUARD_LOCK`.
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
    use crate::slat::hook::cache;
    use crate::vcpu;
    use core::cell::{Cell, RefCell, UnsafeCell};
    use core::sync::atomic::{AtomicBool, AtomicU64};
    use ia32::cr::Cr3;
    use shared::boot_info::PhysRange;
    use shared::hypercall::{
        HcInfo, HcMemStatus, HcType, MemOpRequest, MemOpResponse, normalize_cr3,
    };
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::vec::Vec;

    fn active_vcpu() -> Vcpu {
        let cpu = Vcpu::new();
        assert!(cpu.mark_active());
        cpu
    }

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
        let observed_key = Cell::new(0u64);
        let observed_orig = Cell::new(0usize);

        let synthetic_bi = BootInfo {
            orig_vmexit_handler: core::ptr::without_provenance_mut(0xFFFF_F800_1234_5678),
            boot_img: PhysRange {
                base: 0x0012_3000,
                size: 0x5600,
            },
            hypercall_key: 0x0000_CAFE_BABE_1234,
            ..BootInfo::default()
        };

        init_with(
            &synthetic_bi,
            |info| {
                events.borrow_mut().push("first::init");
                observed_boot_img.set(info.boot_img);
            },
            |info| {
                events.borrow_mut().push("hypercall::init");
                observed_key.set(info.hypercall_key);
            },
            |addr| {
                events.borrow_mut().push("store_orig");
                observed_orig.set(addr);
            },
        );
        assert_eq!(
            events.borrow().as_slice(),
            &["first::init", "hypercall::init", "store_orig"]
        );
        assert_eq!(observed_boot_img.get(), synthetic_bi.boot_img);
        assert_eq!(observed_key.get(), synthetic_bi.hypercall_key);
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
                    hypercall_key: 0x0000_5A5A_1234_ABCD,
                    ..BootInfo::default()
                };

                // SAFETY: Serialized single-threaded test; `handler_ptr` is a live `HandlerFn`.
                init(&live_bi);
                assert_eq!(orig_handler_addr(), handler_ptr.addr());
                assert_eq!(hypercall::boot_key(), live_bi.hypercall_key);
                assert_eq!(hypercall::bound_cr3(), 0);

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

        let cpu = active_vcpu();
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
                events.borrow_mut().push("vcpu::try_curr");
                Some(&cpu)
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
            || panic!("observe_cpl0_cr3 must not run on handled hypercall Cpuid"),
            || panic!("catch_up_flush must not run when already active"),
            || panic!("handle_pending_flush must not run when flush_needed is false"),
        );

        assert_eq!(ret, 0xCAFE_BABE_1234_5678);
        assert_eq!(
            events.borrow().as_slice(),
            &[
                "first::handle",
                "vcpu::try_curr",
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

                let cpu = active_vcpu();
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
                        events.borrow_mut().push("vcpu::try_curr");
                        Some(&cpu)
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
                    || {
                        events.borrow_mut().push("observe_cpl0_cr3");
                    },
                    || panic!("catch_up_flush must not run when already active"),
                    || panic!("handle_pending_flush must not run when flush_needed is false"),
                );

                assert_eq!(ret, orig_ret);
                assert_eq!(
                    events.borrow().as_slice(),
                    &[
                        "first::handle",
                        "vcpu::try_curr",
                        "first::handle_non_bsp",
                        "arch::exit_reason",
                        "arch::guest_regs",
                        "orig_handler",
                        "hypercall::handle",
                        "observe_cpl0_cr3",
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
                let cpu = active_vcpu();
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
                        events.borrow_mut().push("vcpu::try_curr");
                        Some(&cpu)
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
                    || {
                        events.borrow_mut().push("observe_cpl0_cr3");
                    },
                    || panic!("catch_up_flush must not run when already active"),
                    || panic!("handle_pending_flush must not run when flush_needed is false"),
                );

                assert_eq!(ret, orig_ret);
                assert_eq!(
                    events.borrow().as_slice(),
                    &[
                        "first::handle",
                        "vcpu::try_curr",
                        "first::handle_non_bsp",
                        "arch::exit_reason",
                        "arch::guest_regs",
                        "orig_handler",
                        "slat::violation::handle",
                        "observe_cpl0_cr3",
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
                let cpu = active_vcpu();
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
                        events.borrow_mut().push("vcpu::try_curr");
                        Some(&cpu)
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
                    || {
                        events.borrow_mut().push("observe_cpl0_cr3");
                    },
                    || panic!("catch_up_flush must not run when already active"),
                    || panic!("handle_pending_flush must not run when flush_needed is false"),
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
                        "vcpu::try_curr",
                        "first::handle_non_bsp",
                        "arch::exit_reason",
                        "orig_handler",
                        "observe_cpl0_cr3",
                    ]
                );
            }

            // 2. `ExitReason::Nmi` does not inspect or write back guest registers, so it must
            //    skip `arch::guest_regs` and `arch::set_guest_regs` while invoking `orig_handler`
            //    followed by `intr::nmi::process`.
            {
                let cpu = active_vcpu();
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
                        events.borrow_mut().push("vcpu::try_curr");
                        Some(&cpu)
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
                    || panic!("observe_cpl0_cr3 must NEVER be called on ExitReason::Nmi"),
                    || panic!("catch_up_flush must not run when already active"),
                    || panic!("handle_pending_flush must not run on ExitReason::Nmi"),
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
                        "vcpu::try_curr",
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
        const TEST_KEY: u64 = 0x0000_A1B2_C3D4_E5F6;
        const TEST_CR3: u64 = 0x0000_0001_2345_6000;

        struct PanicBackend;

        impl HypercallBackend for PanicBackend {
            fn boot_key(&self) -> u64 {
                TEST_KEY
            }
            fn bound_cr3(&self) -> u64 {
                normalize_cr3(TEST_CR3)
            }
            fn try_bind_cr3(&mut self, _: u64) -> bool {
                unreachable!("unexpected try_bind_cr3")
            }
            fn try_unbind_cr3(&mut self, _: u64) -> bool {
                unreachable!("unexpected try_unbind_cr3")
            }
            fn guest_cpl(&mut self) -> u8 {
                unreachable!("unexpected guest_cpl")
            }
            fn guest_cr3(&mut self) -> Cr3 {
                Cr3::from_raw(TEST_CR3)
            }
            fn translate_guest_va(&mut self, _: Cr3, _: usize) -> PhysAddr {
                unreachable!("unexpected translate_guest_va")
            }
            fn hook_add(&mut self, _: PhysAddr, _: Cr3, _: u64, _: u64) -> bool {
                unreachable!("unexpected hook_add")
            }
            fn hook_remove(&mut self, _: PhysAddr) -> bool {
                unreachable!("unexpected hook_remove")
            }
            fn hook_swap(&mut self, _: PhysAddr, _: Cr3, _: u64, _: u64) -> bool {
                unreachable!("unexpected hook_swap")
            }
            fn hook_swap_pair(
                &mut self,
                _: PhysAddr,
                _: u64,
                _: PhysAddr,
                _: u64,
                _: Cr3,
                _: u64,
            ) -> bool {
                unreachable!("unexpected hook_swap_pair")
            }
            fn hide_page(&mut self, _: PhysAddr, _: usize) -> crate::slat::hook::HideOutcome {
                unreachable!("unexpected hide_page")
            }
            fn flush_slat_all(&mut self) {
                unreachable!("unexpected flush_slat_all")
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
            fn probe_kernel_va(&mut self, _: Cr3, _: u64) -> bool {
                unreachable!("unexpected probe_kernel_va")
            }
            fn captured_kernel_cr3(&self) -> u64 {
                unreachable!("unexpected captured_kernel_cr3")
            }
            fn arm_kernel_cr3_capture(&mut self, _: u64) {
                unreachable!("unexpected arm_kernel_cr3_capture")
            }
            fn dual_map_set(
                &mut self,
                _: Cr3,
                _: shared::hypercall::DualMapRequest,
            ) -> shared::hypercall::DualMapResponse {
                unreachable!("unexpected dual_map_set")
            }
            fn dual_map_remove(&mut self, _: PhysAddr) -> shared::hypercall::DualMapResponse {
                unreachable!("unexpected dual_map_remove")
            }
        }

        // Case A: Authenticated `HcType::Test` hypercall over `ExitReason::Cpuid`.
        {
            let cpu = active_vcpu();
            let pre_exit = sample_regs(0xDEAD, HcInfo::new(HcType::Test, TEST_KEY).raw());
            let hv_context: RefCell<GuestRegs> = RefCell::new(pre_exit);
            let snapshots = Cell::new(0usize);
            let writebacks = Cell::new(0usize);

            let ret = detour_with(
                1,
                2,
                3,
                4,
                || {},
                || Some(&cpu),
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
                || panic!("observe_cpl0_cr3 must not run on handled hypercall Cpuid"),
                || panic!("catch_up_flush must not run when already active"),
                || panic!("handle_pending_flush must not run when flush_needed is false"),
            );

            assert_eq!(ret, 0x55);
            assert_eq!(snapshots.get(), 1);
            assert_eq!(writebacks.get(), 1);
            let mut expected = pre_exit;
            expected.rax = hypercall::TEST_MAGIC;
            assert_eq!(*hv_context.borrow(), expected);
        }

        // Case B: Unauthenticated `CPUID` leaves Hyper-V's output untouched and invokes observe.
        {
            let cpu = active_vcpu();
            let pre_exit = sample_regs(0x0, HcInfo::new(HcType::Test, TEST_KEY ^ 1).raw());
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
            let observes = Cell::new(0usize);

            let ret = detour_with(
                1,
                2,
                3,
                4,
                || {},
                || Some(&cpu),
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
                || {
                    observes.set(observes.get() + 1);
                },
                || panic!("catch_up_flush must not run when already active"),
                || panic!("handle_pending_flush must not run when flush_needed is false"),
            );

            assert_eq!(ret, 0x66);
            assert_eq!(snapshots.get(), 1);
            assert_eq!(writebacks.get(), 0);
            assert_eq!(observes.get(), 1);
            assert_eq!(*hv_context.borrow(), hv_after);
        }

        // Case C: `ExitReason::Nmi` invokes NMI handler without snapshotting, writing back regs,
        // or calling `observe_cpl0_cr3`.
        {
            let cpu = active_vcpu();
            let nmi_calls = Cell::new(0usize);
            let writebacks = Cell::new(0usize);

            let ret = detour_with(
                1,
                2,
                3,
                4,
                || {},
                || Some(&cpu),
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
                || panic!("observe_cpl0_cr3 must NEVER run on Nmi"),
                || panic!("catch_up_flush must not run when already active"),
                || panic!("handle_pending_flush must not run on Nmi"),
            );

            assert_eq!(ret, 0x77);
            assert_eq!(nmi_calls.get(), 1);
            assert_eq!(writebacks.get(), 0);
        }

        // Case D: Handled `ExitReason::SlatViolation` writes back pre-exit `regs` (`vmexit.cpp:51-52`)
        // and runs `observe_cpl0_cr3`.
        {
            let cpu = active_vcpu();
            let pre_exit = sample_regs(0x99, 0xAA);
            let hv_context: RefCell<GuestRegs> = RefCell::new(pre_exit);
            let snapshots = Cell::new(0usize);
            let writebacks = Cell::new(0usize);
            let observes = Cell::new(0usize);

            let ret = detour_with(
                1,
                2,
                3,
                4,
                || {},
                || Some(&cpu),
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
                || {
                    observes.set(observes.get() + 1);
                },
                || panic!("catch_up_flush must not run when already active"),
                || panic!("handle_pending_flush must not run when flush_needed is false"),
            );

            assert_eq!(ret, 0x88);
            assert_eq!(snapshots.get(), 1);
            assert_eq!(writebacks.get(), 1);
            assert_eq!(observes.get(), 1);
            assert_eq!(*hv_context.borrow(), pre_exit);
        }

        // Case E: Invalid `HcType::MemRead` makes zero memory-op backend calls (`PanicBackend`)
        // and returns `true` so `detour_with` writes the acknowledged `MemOpResponse` back into `rax`.
        {
            let cpu = active_vcpu();
            let mut pre_exit = sample_regs(0xDEAD, HcInfo::new(HcType::MemRead, TEST_KEY).raw());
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
                || Some(&cpu),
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
                || panic!("observe_cpl0_cr3 must not run on handled hypercall Cpuid"),
                || panic!("catch_up_flush must not run when already active"),
                || panic!("handle_pending_flush must not run when flush_needed is false"),
            );

            assert_eq!(ret, 0x99);
            assert_eq!(snapshots.get(), 1);
            assert_eq!(writebacks.get(), 1);
            let mut expected = pre_exit;
            expected.rax = MemOpResponse::new(HcMemStatus::InvalidLength, 0).raw();
            assert_eq!(*hv_context.borrow(), expected);
        }

        // Case F: `ExitReason::Unknown` skips `guest_regs`, all attachment sub-handlers, and
        // `set_guest_regs`, invokes `observe_cpl0_cr3`, and returns Hyper-V's result untouched.
        {
            let cpu = active_vcpu();
            let hv_after = sample_regs(0xCAFE, 0xBABE);
            let hv_context: RefCell<GuestRegs> = RefCell::new(sample_regs(0x1, 0x2));
            let writebacks = Cell::new(0usize);
            let observes = Cell::new(0usize);

            let ret = detour_with(
                1,
                2,
                3,
                4,
                || {},
                || Some(&cpu),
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
                || {
                    observes.set(observes.get() + 1);
                },
                || panic!("catch_up_flush must not run when already active"),
                || panic!("handle_pending_flush must not run when flush_needed is false"),
            );

            assert_eq!(ret, 0xAA);
            assert_eq!(writebacks.get(), 0);
            assert_eq!(observes.get(), 1);
            assert_eq!(*hv_context.borrow(), hv_after);
        }
    }

    #[test]
    fn detour_marks_vcpu_active_and_runs_catch_up_flush_once_on_first_vmexit() {
        let cpu = crate::vcpu::Vcpu::new();
        assert!(!cpu.is_active());

        let events: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        let ret1 = detour_with(
            1,
            2,
            3,
            4,
            || events.borrow_mut().push("first::handle"),
            || {
                events.borrow_mut().push("try_curr");
                Some(&cpu)
            },
            || {
                assert!(
                    cpu.is_active(),
                    "vCPU must already be marked active before handle_non_bsp"
                );
                events.borrow_mut().push("first::handle_non_bsp");
            },
            || {
                events.borrow_mut().push("exit_reason");
                ExitReason::Unknown
            },
            |_, _| panic!("guest_regs must not run on Unknown"),
            |_, _, _, _| {
                events.borrow_mut().push("orig_handler");
                0x42
            },
            |_| panic!("hypercall must not run on Unknown"),
            || panic!("slat must not run on Unknown"),
            || panic!("nmi must not run on Unknown"),
            |_, _, _| panic!("set_guest_regs must not run on Unknown"),
            || events.borrow_mut().push("observe_cpl0_cr3"),
            || events.borrow_mut().push("catch_up_flush"),
            || panic!("handle_pending_flush must not run when newly_active"),
        );

        assert_eq!(ret1, 0x42);
        assert!(cpu.is_active());
        assert_eq!(
            events.borrow().as_slice(),
            &[
                "first::handle",
                "try_curr",
                "first::handle_non_bsp",
                "exit_reason",
                "orig_handler",
                "observe_cpl0_cr3",
                "catch_up_flush",
            ]
        );

        // Second VMEXIT on the same vCPU sees `mark_active() == false` and `flush_needed == false`,
        // skipping both `catch_up_flush` and `handle_pending_flush`.
        events.borrow_mut().clear();
        let ret2 = detour_with(
            1,
            2,
            3,
            4,
            || events.borrow_mut().push("first::handle"),
            || {
                events.borrow_mut().push("try_curr");
                Some(&cpu)
            },
            || events.borrow_mut().push("first::handle_non_bsp"),
            || {
                events.borrow_mut().push("exit_reason");
                ExitReason::Unknown
            },
            |_, _| panic!("guest_regs must not run on Unknown"),
            |_, _, _, _| {
                events.borrow_mut().push("orig_handler");
                0x43
            },
            |_| panic!("hypercall must not run on Unknown"),
            || panic!("slat must not run on Unknown"),
            || panic!("nmi must not run on Unknown"),
            |_, _, _| panic!("set_guest_regs must not run on Unknown"),
            || events.borrow_mut().push("observe_cpl0_cr3"),
            || panic!("catch_up_flush must not run on subsequent VMEXITs"),
            || panic!("handle_pending_flush must not run when flush_needed is false"),
        );

        assert_eq!(ret2, 0x43);
        assert_eq!(
            events.borrow().as_slice(),
            &[
                "first::handle",
                "try_curr",
                "first::handle_non_bsp",
                "exit_reason",
                "orig_handler",
                "observe_cpl0_cr3",
            ]
        );
    }

    #[test]
    fn detour_active_vcpu_drains_pending_flush_on_all_non_nmi_exits() {
        #[derive(Clone, Copy)]
        enum NonNmiCase {
            UnknownPreSet,
            UnknownSetDuringOrig,
            CpuidHandled,
            CpuidUnhandled,
            SlatHandled,
            SlatUnhandled,
        }

        let cases = [
            (NonNmiCase::UnknownPreSet, 0x1001u64),
            (NonNmiCase::UnknownSetDuringOrig, 0x1002u64),
            (NonNmiCase::CpuidHandled, 0x1003u64),
            (NonNmiCase::CpuidUnhandled, 0x1004u64),
            (NonNmiCase::SlatHandled, 0x1005u64),
            (NonNmiCase::SlatUnhandled, 0x1006u64),
        ];

        let epoch = AtomicU64::new(0);
        let cpu = active_vcpu();

        for (step, (case, orig_ret)) in cases.into_iter().enumerate() {
            let target_epoch = (step as u64) + 1;
            let pre_set = !matches!(case, NonNmiCase::UnknownSetDuringOrig);
            if pre_set {
                epoch.store(target_epoch, Ordering::SeqCst);
                cpu.flush_needed.store(true, Ordering::Release);
            }

            let events: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
            let flushes = Cell::new(0usize);
            cache::reset_handle_swap_count();

            let reason = match case {
                NonNmiCase::UnknownPreSet | NonNmiCase::UnknownSetDuringOrig => ExitReason::Unknown,
                NonNmiCase::CpuidHandled | NonNmiCase::CpuidUnhandled => ExitReason::Cpuid,
                NonNmiCase::SlatHandled | NonNmiCase::SlatUnhandled => ExitReason::SlatViolation,
            };

            let ret = detour_with(
                1,
                2,
                3,
                4,
                || events.borrow_mut().push("first::handle"),
                || {
                    events.borrow_mut().push("try_curr");
                    Some(&cpu)
                },
                || events.borrow_mut().push("first::handle_non_bsp"),
                || {
                    events.borrow_mut().push("exit_reason");
                    reason
                },
                |_, _| {
                    events.borrow_mut().push("guest_regs");
                    sample_regs(0x11, 0x22)
                },
                |_, _, _, _| {
                    events.borrow_mut().push("orig_handler");
                    if !pre_set {
                        // Simulate a concurrent shootdown whose host-mode NMI is dropped by AMD
                        // `hvax64` while `orig_handler` is executing.
                        epoch.store(target_epoch, Ordering::SeqCst);
                        cpu.flush_needed.store(true, Ordering::Release);
                    }
                    orig_ret
                },
                |_| {
                    events.borrow_mut().push("hypercall::handle");
                    matches!(case, NonNmiCase::CpuidHandled)
                },
                || {
                    events.borrow_mut().push("slat::violation::handle");
                    matches!(case, NonNmiCase::SlatHandled)
                },
                || panic!("nmi must not run on non-NMI case"),
                |_, _, _| events.borrow_mut().push("set_guest_regs"),
                || events.borrow_mut().push("observe_cpl0_cr3"),
                || panic!("catch_up_flush must not run on already-active vCPU"),
                || {
                    events.borrow_mut().push("cache::handle");
                    assert!(cache::handle_vcpu_with_epoch(&epoch, &cpu, || {
                        events.borrow_mut().push("flush_local");
                        flushes.set(flushes.get() + 1);
                    }));
                },
            );

            assert_eq!(ret, orig_ret);
            assert_eq!(flushes.get(), 1);
            assert_eq!(cache::handle_swap_count(), 1);
            assert!(!cpu.flush_needed.load(Ordering::Acquire));
            assert_eq!(cpu.flush_epoch_acked.load(Ordering::Acquire), target_epoch);

            // Pending-flush drain must run strictly after `orig_handler` and exit dispatch.
            let expected_tail: &[&'static str] = match case {
                NonNmiCase::UnknownPreSet | NonNmiCase::UnknownSetDuringOrig => &[
                    "orig_handler",
                    "observe_cpl0_cr3",
                    "cache::handle",
                    "flush_local",
                ],
                NonNmiCase::CpuidHandled => &[
                    "orig_handler",
                    "hypercall::handle",
                    "set_guest_regs",
                    "cache::handle",
                    "flush_local",
                ],
                NonNmiCase::CpuidUnhandled => &[
                    "orig_handler",
                    "hypercall::handle",
                    "observe_cpl0_cr3",
                    "cache::handle",
                    "flush_local",
                ],
                NonNmiCase::SlatHandled => &[
                    "orig_handler",
                    "slat::violation::handle",
                    "set_guest_regs",
                    "observe_cpl0_cr3",
                    "cache::handle",
                    "flush_local",
                ],
                NonNmiCase::SlatUnhandled => &[
                    "orig_handler",
                    "slat::violation::handle",
                    "observe_cpl0_cr3",
                    "cache::handle",
                    "flush_local",
                ],
            };
            let ev = events.borrow();
            assert!(
                ev.ends_with(expected_tail),
                "unexpected event tail: got {ev:?}, expected suffix {expected_tail:?}"
            );

            // Immediate follow-up VMEXIT on the same exit reason with `flush_needed == false` must
            // hit the relaxed false fast path without calling `handle_pending_flush` or swapping.
            cache::reset_handle_swap_count();
            let ret_fast = detour_with(
                1,
                2,
                3,
                4,
                || {},
                || Some(&cpu),
                || {},
                || reason,
                |_, _| sample_regs(0x33, 0x44),
                |_, _, _, _| orig_ret ^ 0xFF,
                |_| matches!(case, NonNmiCase::CpuidHandled),
                || matches!(case, NonNmiCase::SlatHandled),
                || panic!("nmi must not run on non-NMI case"),
                |_, _, _| {},
                || {},
                || panic!("catch_up_flush must not run on already-active vCPU"),
                || panic!("false fast path must NOT call handle_pending_flush"),
            );
            assert_eq!(ret_fast, orig_ret ^ 0xFF);
            assert_eq!(cache::handle_swap_count(), 0);
            assert!(!cpu.flush_needed.load(Ordering::Acquire));
            assert_eq!(cpu.flush_epoch_acked.load(Ordering::Acquire), target_epoch);
        }
    }

    #[test]
    fn detour_active_vcpu_false_fast_path_nmi_skip_newly_active_exclusivity_and_none_vcpu() {
        // 1. Active vCPU false fast path: zero `handle_pending_flush` calls and zero swaps across
        //    repeated non-NMI exits when `flush_needed == false`.
        {
            let cpu = active_vcpu();
            cache::reset_handle_swap_count();
            for reason in [
                ExitReason::Unknown,
                ExitReason::Cpuid,
                ExitReason::SlatViolation,
            ] {
                let ret = detour_with(
                    1,
                    2,
                    3,
                    4,
                    || {},
                    || Some(&cpu),
                    || {},
                    || reason,
                    |_, _| sample_regs(1, 2),
                    |_, _, _, _| 0x5A,
                    |_| false,
                    || false,
                    || panic!("nmi must not run on non-NMI reason"),
                    |_, _, _| panic!("set_guest_regs must not run when unhandled"),
                    || {},
                    || panic!("catch_up_flush must not run on already-active vCPU"),
                    || panic!("false fast path must NOT call handle_pending_flush"),
                );
                assert_eq!(ret, 0x5A);
            }
            assert_eq!(cache::handle_swap_count(), 0);
            assert!(!cpu.flush_needed.load(Ordering::Acquire));
        }

        // 2. `ExitReason::Nmi` on an already-active vCPU relies on `process_nmi()` and does NOT
        //    invoke the non-NMI fallback `handle_pending_flush`, even if `flush_needed` remains
        //    `true` under a mocked `process_nmi`.
        {
            let cpu = active_vcpu();
            cpu.flush_needed.store(true, Ordering::Release);
            let nmi_calls = Cell::new(0usize);
            let ret = detour_with(
                1,
                2,
                3,
                4,
                || {},
                || Some(&cpu),
                || {},
                || ExitReason::Nmi,
                |_, _| panic!("guest_regs must not run on Nmi"),
                |_, _, _, _| 0x6B,
                |_| panic!("hypercall must not run on Nmi"),
                || panic!("slat must not run on Nmi"),
                || nmi_calls.set(nmi_calls.get() + 1),
                |_, _, _| panic!("set_guest_regs must not run on Nmi"),
                || panic!("observe_cpl0_cr3 must not run on Nmi"),
                || panic!("catch_up_flush must not run on already-active vCPU"),
                || panic!("handle_pending_flush must NOT run on ExitReason::Nmi"),
            );
            assert_eq!(ret, 0x6B);
            assert_eq!(nmi_calls.get(), 1);
            assert!(cpu.flush_needed.load(Ordering::Acquire));
        }

        // 3. Newly activated vCPU with `flush_needed == true` and pending epoch runs ONLY
        //    `catch_up_flush` (never `handle_pending_flush`), clearing the flag and acking once.
        {
            let epoch = AtomicU64::new(7);
            let cpu = Vcpu::new();
            cpu.flush_needed.store(true, Ordering::Release);
            let flushes = Cell::new(0usize);

            let ret = detour_with(
                1,
                2,
                3,
                4,
                || {},
                || Some(&cpu),
                || {},
                || ExitReason::Unknown,
                |_, _| panic!("guest_regs must not run on Unknown"),
                |_, _, _, _| 0x7C,
                |_| panic!("hypercall must not run on Unknown"),
                || panic!("slat must not run on Unknown"),
                || panic!("nmi must not run on Unknown"),
                |_, _, _| panic!("set_guest_regs must not run on Unknown"),
                || {},
                || {
                    assert!(cache::catch_up_vcpu_with_epoch(&epoch, &cpu, || {
                        flushes.set(flushes.get() + 1);
                    }));
                },
                || panic!("handle_pending_flush must NOT also run when newly_active"),
            );
            assert_eq!(ret, 0x7C);
            assert!(cpu.is_active());
            assert_eq!(flushes.get(), 1);
            assert!(!cpu.flush_needed.load(Ordering::Acquire));
            assert_eq!(cpu.flush_epoch_acked.load(Ordering::Acquire), 7);
        }

        // 4. Out-of-range CPU ID (`try_curr_vcpu() == None`) returns cleanly across every
        //    `ExitReason` without panicking or calling either flush callback.
        for reason in [
            ExitReason::Unknown,
            ExitReason::Cpuid,
            ExitReason::SlatViolation,
            ExitReason::Nmi,
        ] {
            let ret = detour_with(
                1,
                2,
                3,
                4,
                || {},
                || None,
                || {},
                || reason,
                |_, _| sample_regs(1, 2),
                |_, _, _, _| 0x8D,
                |_| false,
                || false,
                || {},
                |_, _, _| {},
                || {},
                || panic!("catch_up_flush must not run when curr_cpu is None"),
                || panic!("handle_pending_flush must not run when curr_cpu is None"),
            );
            assert_eq!(ret, 0x8D);
        }
    }

    #[test]
    fn detour_active_vcpu_concurrent_missed_nmi_shootdown_drains_and_unblocks_quiesce() {
        struct SharedPte(UnsafeCell<u64>);
        // SAFETY: Synchronized via `flush_all_bounded_with` (`Release` store of `flush_needed`)
        // -> `detour_with` (`Relaxed` pre-check -> `cache::handle_vcpu_with_epoch` `AcqRel` swap).
        unsafe impl Sync for SharedPte {}

        const EXPECTED_PTE: u64 = 0x0000_0004_5678_9007;

        let run = || {
            let bi = BootInfo {
                curr_cpu_id_gs_off: 0x184,
                cpu_count: 2,
                ..BootInfo::default()
            };
            assert_eq!(vcpu::init(&bi), Ok(()));
            assert!(vcpu::get(0).mark_active());
            assert!(vcpu::get(1).mark_active());

            let epoch = AtomicU64::new(0);
            let pte = SharedPte(UnsafeCell::new(0));
            let nmi_dropped = AtomicBool::new(false);

            let epoch_ref = &epoch;
            let pte_ref = &pte;
            let nmi_dropped_ref = &nmi_dropped;

            let quiesce = std::thread::scope(|scope| {
                let remote = scope.spawn(move || {
                    let cpu1 = vcpu::get(1);

                    // Wait until CPU 0's `flush_all` has bumped the epoch, flagged CPU 1, and
                    // simulated an AMD `hvax64` dropped host-mode NMI.
                    while !nmi_dropped_ref.load(Ordering::Acquire) {
                        std::thread::yield_now();
                    }

                    // A single non-NMI VMEXIT (`ExitReason::Unknown`) on already-active CPU 1 must
                    // observe `flush_needed == true`, invoke `cache::handle`, read the published
                    // PTE race-free, flush locally, clear `flush_needed`, and ack epoch 1.
                    let mut observed_pte = 0u64;
                    let mut flushes = 0usize;
                    cache::reset_handle_swap_count();
                    let ret = detour_with(
                        1,
                        2,
                        3,
                        4,
                        || {},
                        || Some(cpu1),
                        || {},
                        || ExitReason::Unknown,
                        |_, _| panic!("guest_regs must not run on Unknown"),
                        |_, _, _, _| 0xC0DE,
                        |_| panic!("hypercall must not run on Unknown"),
                        || panic!("slat must not run on Unknown"),
                        || panic!("nmi must not run on Unknown"),
                        |_, _, _| panic!("set_guest_regs must not run on Unknown"),
                        || {},
                        || panic!("catch_up_flush must not run on already-active CPU 1"),
                        || {
                            assert!(cache::handle_vcpu_with_epoch(epoch_ref, cpu1, || {
                                // SAFETY: `flush_needed.swap(false, AcqRel)` inside
                                // `handle_vcpu_with_epoch` synchronizes-with CPU 0's
                                // `flush_needed.store(true, Release)` strictly after the write.
                                observed_pte = unsafe { pte_ref.0.get().read() };
                                flushes += 1;
                            }));
                        },
                    );
                    assert_eq!(ret, 0xC0DE);
                    assert_eq!(flushes, 1);
                    assert_eq!(observed_pte, EXPECTED_PTE);
                    assert_eq!(cache::handle_swap_count(), 1);
                    assert!(!cpu1.flush_needed.load(Ordering::Acquire));
                    assert_eq!(cpu1.flush_epoch_acked.load(Ordering::Acquire), 1);

                    // Subsequent non-NMI VMEXIT returns to the zero-swap false fast path.
                    cache::reset_handle_swap_count();
                    let ret2 = detour_with(
                        1,
                        2,
                        3,
                        4,
                        || {},
                        || Some(cpu1),
                        || {},
                        || ExitReason::Unknown,
                        |_, _| panic!("guest_regs must not run on Unknown"),
                        |_, _, _, _| 0xC0DF,
                        |_| panic!("hypercall must not run on Unknown"),
                        || panic!("slat must not run on Unknown"),
                        || panic!("nmi must not run on Unknown"),
                        |_, _, _| panic!("set_guest_regs must not run on Unknown"),
                        || {},
                        || panic!("catch_up_flush must not run on already-active CPU 1"),
                        || panic!("false fast path must NOT call handle_pending_flush"),
                    );
                    assert_eq!(ret2, 0xC0DF);
                    assert_eq!(cache::handle_swap_count(), 0);
                });

                // Broadcaster CPU 0 writes PTE, bumps epoch, flags CPU 1, drops the NMI (no-op
                // NMI delivery), and waits for quiescence.
                // SAFETY: Remote CPU 1 only reads `pte` after `flush_needed` synchronizes-with
                // `flush_all_bounded_with`'s `Release` store.
                unsafe {
                    pte_ref.0.get().write(EXPECTED_PTE);
                }
                let result = cache::flush_all_bounded_with(
                    epoch_ref,
                    || {},
                    || 0,
                    || {
                        // Model AMD `hvax64` dropping the host-mode NMI: no NMI handler runs.
                        nmi_dropped_ref.store(true, Ordering::Release);
                    },
                    100_000,
                    1,
                    || {
                        std::thread::yield_now();
                        0
                    },
                );

                remote.join().expect("remote vCPU thread must not panic");
                result
            });

            assert_eq!(
                quiesce,
                cache::QuiesceResult {
                    fully_acked: true,
                    target_epoch: 1,
                }
            );
            assert_eq!(cache::min_acked_epoch(), 1);
            assert!(!vcpu::get(1).flush_needed.load(Ordering::Acquire));
        };

        // SAFETY: Serialized single-threaded fixture entry; scoped thread joined before exit.
        unsafe {
            vcpu::test_support::with_vcpu_heap(run);
        }
    }
}
