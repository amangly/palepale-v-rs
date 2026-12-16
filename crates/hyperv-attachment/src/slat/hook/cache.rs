//! Lock-free per-vCPU SLAT TLB-shootdown handling, epoch tracking, and bounded quiesce wait.
//!
//! Reference sources:
//! - `reference-hyper-reV/hyperv-attachment/src/slat/hook/cache.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/slat/hook/cache.cpp`
//!
//! # NMI-Safety & Ordering Contract
//!
//! - [`handle`] runs from both host NMI IDT\[2\] context (`intr::nmi::process`) and guest NMI
//!   VMEXIT context. It acquires **zero** locks, performs **zero** allocations, and performs
//!   **zero** Intel VMCS accesses (`VMREAD`/`VMWRITE`), touching only `vcpu::is_initialized()`,
//!   [`FLUSH_EPOCH`], `vcpu::try_curr()` (`{flush_needed, flush_epoch_acked, active}`), and
//!   [`crate::arch::flush_slat_cache`]. If the `vcpu` table is uninitialized or `curr_id() >=
//!   vcpu::count()`, [`handle`] returns safely without panicking or spinning.
//! - [`handle`] takes a read-only `Ordering::Relaxed` fast path when `flush_needed == false` and
//!   `flush_epoch_acked >= FLUSH_EPOCH` so Hyper-V's own NMIs do not execute `swap` or dirty the
//!   `Vcpu` cache line unnecessarily. Otherwise it clears `flush_needed` (`Ordering::AcqRel`)
//!   **strictly before** snapshotting `target = FLUSH_EPOCH.load(Ordering::Acquire)` and executing
//!   [`crate::arch::flush_slat_cache`], then advances `flush_epoch_acked` monotonically via
//!   `fetch_max(target, Ordering::Release)` **strictly after** flushing so a later epoch bumped
//!   concurrently during the flush is never falsely acknowledged.
//! - [`flush_all`] executes in strict five-phase order (outside NMI context, with no locks held):
//!   1. Bump [`FLUSH_EPOCH`] monotonically (`Ordering::SeqCst`) to obtain `target_epoch`.
//!   2. Local SLAT cache flush via [`crate::arch::flush_slat_cache`].
//!   3. Acknowledge `target_epoch` on the current vCPU and mark every remote vCPU
//!      (`id != curr_id()`) with `flush_needed.store(true, Ordering::Release)`.
//!   4. `fence(Ordering::SeqCst)` followed by `AllButSelf` NMI broadcast via
//!      [`crate::intr::nmi::send_all_but_self`].
//!   5. Strictly bounded quiesce wait (capped by both iteration count and TSC cycles, never an
//!      unbounded spin) returning [`QuiesceResult`], followed by best-effort reclamation of any
//!      retired 4 KiB PT pages whose `retire_epoch <= min_acked_epoch()`.

use crate::vcpu::Vcpu;
use core::sync::atomic::{AtomicU64, Ordering, fence};

/// Monotonically increasing global SLAT shootdown epoch counter.
///
/// Initialized to `0`; each [`flush_all`] bumps it by `1` (`Ordering::SeqCst`) strictly after
/// SLAT page-table updates have been published with `Ordering::Release`.
static FLUSH_EPOCH: AtomicU64 = AtomicU64::new(0);

/// Default maximum spin-loop iterations for [`flush_all`]'s bounded quiesce wait.
///
/// Strictly bounded so a parked, halted, offline, or NMI-masked remote vCPU can never cause an
/// unbounded spin or deadlock in Ring -1.
pub const DEFAULT_MAX_WAIT_ITERS: usize = 100_000;

/// Default maximum TSC cycle budget for [`flush_all`]'s bounded quiesce wait
/// (~2–5 ms on 2–5 GHz x86-64 processors).
pub const DEFAULT_MAX_WAIT_TSC: u64 = 10_000_000;

/// Result of a bounded cross-vCPU SLAT TLB-shootdown broadcast ([`flush_all`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuiesceResult {
    /// `true` iff every initialized vCPU acknowledged `target_epoch` before the wait bound expired.
    pub fully_acked: bool,
    /// Monotonically increasing shootdown epoch assigned to this broadcast (`>= 1`).
    pub target_epoch: u64,
}

/// Returns the current global SLAT shootdown epoch (`Ordering::Acquire`).
///
/// Lock-free, allocation-free, and NMI-safe.
#[must_use]
#[inline]
pub fn current_epoch() -> u64 {
    FLUSH_EPOCH.load(Ordering::Acquire)
}

/// Monotonically advances `cpu.flush_epoch_acked` to at least `epoch` (`Ordering::Release`).
///
/// Uses `AtomicU64::fetch_max` so a nested NMI preempting a local `flush_all` can never cause
/// `flush_epoch_acked` to regress to an older epoch. Lock-free, allocation-free, and NMI-safe.
#[inline]
pub(crate) fn ack_epoch(cpu: &Vcpu, epoch: u64) {
    cpu.flush_epoch_acked.fetch_max(epoch, Ordering::Release);
}

/// Returns the minimum `flush_epoch_acked` across all **active** initialized vCPUs
/// (`Ordering::Acquire`), ignoring inactive vCPUs that have never entered Ring -1 so disabled,
/// offline, or parked logical processors never pin reclamation at `0`.
///
/// Returns `0` if the vCPU table is uninitialized or no vCPU is active yet (fail-closed against
/// premature page reclamation). Lock-free and allocation-free.
#[must_use]
pub fn min_acked_epoch() -> u64 {
    let cpus = crate::vcpu::as_slice();
    if cpus.is_empty() {
        return 0;
    }
    let mut min_epoch = u64::MAX;
    let mut any_active = false;
    for cpu in cpus {
        if !cpu.is_active() {
            continue;
        }
        any_active = true;
        let acked = cpu.flush_epoch_acked.load(Ordering::Acquire);
        if acked < min_epoch {
            min_epoch = acked;
        }
    }
    if any_active { min_epoch } else { 0 }
}

/// Returns `true` iff at least one vCPU is active and every **active** initialized vCPU has
/// `flush_epoch_acked >= target_epoch` (`Ordering::Acquire`).
///
/// Inactive vCPUs (never entered Ring -1) are skipped so disabled/offline/parked processors do not
/// force every shootdown to hit the wait timeout, while still receiving `flush_needed = true`.
#[inline]
fn all_vcpus_acked(target_epoch: u64) -> bool {
    let mut any_active = false;
    for cpu in crate::vcpu::as_slice() {
        if !cpu.is_active() {
            continue;
        }
        any_active = true;
        if cpu.flush_epoch_acked.load(Ordering::Acquire) < target_epoch {
            return false;
        }
    }
    any_active
}

/// Monotonically bumps `epoch_counter` by `1` (`Ordering::SeqCst`) and returns the new epoch.
#[inline]
fn bump_epoch(epoch_counter: &AtomicU64) -> u64 {
    epoch_counter.fetch_add(1, Ordering::SeqCst).wrapping_add(1)
}

/// Reads the x86-64 hardware timestamp counter (`RDTSC`), or `0` on non-`x86_64`/Miri.
#[inline]
fn read_tsc_hw() -> u64 {
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    {
        // SAFETY: `RDTSC` is an architectural counter read with no memory side effects in Ring -1.
        unsafe { core::arch::x86_64::_rdtsc() }
    }
    #[cfg(not(all(target_arch = "x86_64", not(miri))))]
    {
        0
    }
}

#[cfg(test)]
std::thread_local! {
    static HANDLE_SWAP_COUNT: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

#[cfg(test)]
#[inline]
pub(crate) fn reset_handle_swap_count() {
    HANDLE_SWAP_COUNT.with(|c| c.set(0));
}

#[cfg(test)]
#[inline]
pub(crate) fn handle_swap_count() -> usize {
    HANDLE_SWAP_COUNT.with(core::cell::Cell::get)
}

/// Lock-free, allocation-free, VMCS-free per-vCPU SLAT cache-flush core parameterized over
/// `epoch_counter`.
///
/// Fast path: performs cheap read-only `Ordering::Relaxed` loads of `cpu.flush_needed`,
/// `cpu.flush_epoch_acked`, and `epoch_counter`. When `flush_needed` is `false` and
/// `flush_epoch_acked >= current_epoch` (e.g., Hyper-V's own NMIs with no pending shootdown),
/// returns `false` immediately without executing an atomic `swap` or dirtying the `Vcpu` cache
/// line.
///
/// Slow path (pending flag or unacknowledged epoch): atomically clears `cpu.flush_needed`
/// (`Ordering::AcqRel`) **strictly before** snapshotting
/// `target = epoch_counter.load(Ordering::Acquire)`. If `was_flagged` or `target >
/// cpu.flush_epoch_acked`, invokes `flush_local()`, monotonically updates `cpu.flush_epoch_acked`
/// via `fetch_max(target, Ordering::Release)` strictly **after** `flush_local()` returns, and
/// marks `cpu` active.
///
/// Because [`flush_all_bounded_with`] allocates `target_epoch` (`Ordering::SeqCst`) strictly
/// before setting `cpu.flush_needed.store(true, Ordering::Release)`, both the `flush_needed`
/// (`Release` -> `AcqRel`) and epoch-catch-up (`SeqCst` -> `Acquire`) paths establish
/// happens-before with every SLAT mutation preceding the shootdown, while concurrent later
/// broadcasts either land after `swap` (leaving `flush_needed == true` for the subsequent NMI)
/// or are captured in `target`.
///
/// Returns `true` if a local flush was triggered.
#[inline]
pub(crate) fn handle_vcpu_with_epoch<F: FnOnce()>(
    epoch_counter: &AtomicU64,
    cpu: &Vcpu,
    flush_local: F,
) -> bool {
    if !cpu.flush_needed.load(Ordering::Relaxed)
        && cpu.flush_epoch_acked.load(Ordering::Relaxed) >= epoch_counter.load(Ordering::Relaxed)
    {
        return false;
    }

    #[cfg(test)]
    HANDLE_SWAP_COUNT.with(|c| c.set(c.get() + 1));

    let was_flagged = cpu.flush_needed.swap(false, Ordering::AcqRel);
    let target = epoch_counter.load(Ordering::Acquire);
    if was_flagged || target > cpu.flush_epoch_acked.load(Ordering::Relaxed) {
        flush_local();
        ack_epoch(cpu, target);
        let _ = cpu.mark_active();
        true
    } else {
        false
    }
}

/// Lock-free, allocation-free, VMCS-free per-vCPU SLAT cache-flush dispatch over an optional
/// resolved [`Vcpu`] entry.
///
/// Returns `false` safely when `cpu` is `None` (uninitialized `vcpu` table or out-of-range CPU ID
/// `>= vcpu::count()`) without panicking, spinning, dirtying cache lines, or invoking `flush_local`.
#[inline]
pub(crate) fn handle_opt_vcpu_with_epoch<F: FnOnce()>(
    epoch_counter: &AtomicU64,
    cpu: Option<&Vcpu>,
    flush_local: F,
) -> bool {
    let Some(cpu) = cpu else {
        return false;
    };
    handle_vcpu_with_epoch(epoch_counter, cpu, flush_local)
}

/// Lock-free, allocation-free, VMCS-free per-vCPU SLAT cache-flush dispatch by logical CPU ID.
///
/// Resolves `cpu_id` via [`crate::vcpu::try_get`] and returns `false` safely when `vcpu` is
/// uninitialized or `cpu_id >= vcpu::count()`.
#[cfg(test)]
#[inline]
pub(crate) fn handle_cpu_id_with_epoch<F: FnOnce()>(
    epoch_counter: &AtomicU64,
    cpu_id: usize,
    flush_local: F,
) -> bool {
    handle_opt_vcpu_with_epoch(epoch_counter, crate::vcpu::try_get(cpu_id), flush_local)
}

/// Services a newer shootdown epoch locally on `cpu` when `epoch_counter` has advanced past
/// `cpu.flush_epoch_acked` (e.g., dual concurrent `flush_all` with masked NMIs / AMD `GIF=0`).
///
/// Mirrors [`handle_vcpu_with_epoch`]'s ordering: clears `cpu.flush_needed` (`Ordering::AcqRel`)
/// **strictly before** reloading `latest = epoch_counter.load(Ordering::Acquire)`, then flushes
/// and acknowledges `latest`. This prevents clearing a newer concurrent broadcast's `flush_needed`
/// flag while only acknowledging the stale earlier epoch.
///
/// `after_behind_check` is an injectable deterministic test hook (no-op in production).
#[inline]
fn service_self_if_behind_with<FL, FHook>(
    epoch_counter: &AtomicU64,
    cpu: &Vcpu,
    flush_local: &mut FL,
    after_behind_check: FHook,
) -> bool
where
    FL: FnMut(),
    FHook: FnOnce(),
{
    if epoch_counter.load(Ordering::Acquire) > cpu.flush_epoch_acked.load(Ordering::Relaxed) {
        after_behind_check();
        let _ = cpu.flush_needed.swap(false, Ordering::AcqRel);
        let latest = epoch_counter.load(Ordering::Acquire);
        flush_local();
        ack_epoch(cpu, latest);
        true
    } else {
        false
    }
}

/// Catches up a newly activated vCPU on its first VMEXIT if any shootdown epoch occurred while it
/// was inactive.
///
/// Clears `cpu.flush_needed` (`Ordering::AcqRel`) **strictly before** reading
/// `latest = epoch_counter.load(Ordering::Acquire)` so concurrent broadcasts either land after
/// the swap (leaving `flush_needed == true` for their NMI) or are captured in `latest` and
/// flushed+acknowledged here.
///
/// Returns `true` if a local SLAT flush was executed.
#[inline]
pub(crate) fn catch_up_vcpu_with_epoch<F: FnOnce()>(
    epoch_counter: &AtomicU64,
    cpu: &Vcpu,
    flush_local: F,
) -> bool {
    let was_flagged = cpu.flush_needed.swap(false, Ordering::AcqRel);
    let latest = epoch_counter.load(Ordering::Acquire);
    if was_flagged || latest > cpu.flush_epoch_acked.load(Ordering::Relaxed) {
        flush_local();
        ack_epoch(cpu, latest);
        true
    } else {
        false
    }
}

/// Lock-free per-vCPU SLAT cache-flush core bound to the global [`FLUSH_EPOCH`].
///
/// Returns `true` if a local flush was triggered.
#[cfg(test)]
#[inline]
pub(crate) fn handle_vcpu_with<F: FnOnce()>(cpu: &Vcpu, flush_local: F) -> bool {
    handle_vcpu_with_epoch(&FLUSH_EPOCH, cpu, flush_local)
}

/// Five-phase SLAT cache-flush broadcast and strictly bounded quiesce core:
/// 1. Bump `epoch_counter` (`Ordering::SeqCst`) to allocate `target_epoch`,
/// 2. `flush_local()` on the current logical processor,
/// 3. Read `self_id = current_cpu_id()`, acknowledge `target_epoch` on `self_id` (if in bounds),
///    and set `cpu.flush_needed.store(true, Ordering::Release)` on every other vCPU,
/// 4. `fence(Ordering::SeqCst)` followed by `send_nmi()`,
/// 5. Strictly bounded spin wait capped by both `max_iters` and `max_tsc` (never unbounded),
///    servicing any newer epoch locally if a concurrent broadcaster advances `epoch_counter`
///    while waiting.
#[allow(clippy::too_many_arguments)]
#[inline]
pub(crate) fn flush_all_bounded_with<FL, ID, SN, RT>(
    epoch_counter: &AtomicU64,
    mut flush_local: FL,
    current_cpu_id: ID,
    send_nmi: SN,
    max_iters: usize,
    max_tsc: u64,
    mut read_tsc: RT,
) -> QuiesceResult
where
    FL: FnMut(),
    ID: FnOnce() -> usize,
    SN: FnOnce(),
    RT: FnMut() -> u64,
{
    let target_epoch = bump_epoch(epoch_counter);

    flush_local();

    let self_id = current_cpu_id();
    let self_cpu = crate::vcpu::try_get(self_id);
    if let Some(cpu) = self_cpu {
        ack_epoch(cpu, target_epoch);
        let _ = cpu.mark_active();
    }

    crate::vcpu::foreach_except(self_id, |cpu, _| {
        cpu.flush_needed.store(true, Ordering::Release);
    });

    fence(Ordering::SeqCst);
    send_nmi();

    // Helper: if a concurrent broadcaster advanced `epoch_counter` above our own acked epoch
    // while we are waiting (e.g., dual concurrent `flush_all` with masked NMIs / AMD GIF=0),
    // service the newer epoch locally so broadcasters cannot livelock waiting on each other.
    // Swaps `flush_needed` false strictly BEFORE reloading `epoch_counter` to mirror
    // `handle_vcpu_with_epoch` and avoid losing a concurrent newer broadcast's epoch ack.
    let service_self_if_behind = |flush_local: &mut FL| {
        if max_iters == 0 {
            return;
        }
        if let Some(cpu) = self_cpu {
            let _ = service_self_if_behind_with(epoch_counter, cpu, flush_local, || {});
        }
    };

    if all_vcpus_acked(target_epoch) {
        service_self_if_behind(&mut flush_local);
        return QuiesceResult {
            fully_acked: true,
            target_epoch,
        };
    }

    let start_tsc = read_tsc();
    let mut iters = 0usize;
    while iters < max_iters {
        service_self_if_behind(&mut flush_local);

        if all_vcpus_acked(target_epoch) {
            service_self_if_behind(&mut flush_local);
            return QuiesceResult {
                fully_acked: true,
                target_epoch,
            };
        }

        if max_tsc > 0 && read_tsc().wrapping_sub(start_tsc) >= max_tsc {
            break;
        }

        core::hint::spin_loop();
        iters += 1;
    }

    service_self_if_behind(&mut flush_local);
    QuiesceResult {
        fully_acked: all_vcpus_acked(target_epoch),
        target_epoch,
    }
}

/// Broadcast core bound to [`FLUSH_EPOCH`] with zero extra spin wait (`max_iters = 0`) for
/// single-threaded ordering tests.
#[cfg(test)]
#[inline]
pub(crate) fn flush_all_with<FL, ID, SN>(
    flush_local: FL,
    current_cpu_id: ID,
    send_nmi: SN,
) -> QuiesceResult
where
    FL: FnMut(),
    ID: FnOnce() -> usize,
    SN: FnOnce(),
{
    flush_all_bounded_with(&FLUSH_EPOCH, flush_local, current_cpu_id, send_nmi, 0, 0, || 0)
}

/// Resets the global [`FLUSH_EPOCH`] counter to `0` during quiescent test teardown.
#[cfg(test)]
#[inline]
pub(crate) fn reset_epoch_for_test() {
    FLUSH_EPOCH.store(0, Ordering::Release);
}

/// Services a pending SLAT cache-flush request on the current logical processor.
///
/// Strictly **lock-free**, **allocation-free**, and **VMCS-free** (NMI-safe inside Intel IDT\[2\]
/// and AMD NMI VMEXIT). Returns safely without panicking or spinning if [`crate::vcpu::init`] has
/// not completed or if [`crate::vcpu::try_curr`] yields `None` (out-of-range CPU ID `>=
/// vcpu::count()`). Takes a cheap relaxed fast path without issuing `swap` when `flush_needed` is
/// `false` and `flush_epoch_acked >= FLUSH_EPOCH`, and otherwise clears `flush_needed` before
/// snapshotting [`FLUSH_EPOCH`], executing [`crate::arch::flush_slat_cache`], and monotonically
/// updating `flush_epoch_acked`.
///
/// Mirrors `slat::cache::handle` in `reference-hyper-reV/hyperv-attachment/src/slat/hook/cache.cpp`
/// extended with out-of-range safety, relaxed fast path, and monotonic epoch catch-up/ack.
///
/// # Safety
/// - **Uninitialized fail-safe path:** If [`crate::vcpu::init`] has not completed
///   (`!vcpu::is_initialized()`), this function returns immediately without reading `GS` or
///   touching hardware SLAT caches; no `GS` or `arch::flush_slat_cache` preconditions apply.
/// - **Initialized Ring -1 path:**
///   - Caller must execute in Ring -1 VMX root / SVM host context strictly after
///     [`crate::arch::init`] has completed and been published to the current logical processor.
///   - Caller must uphold [`crate::vcpu::try_curr`] (`GS` base valid, stable, and readable at
///     `curr_cpu_id_gs_off`, and no concurrent CPU migration invalidating `GS`). Out-of-range CPU
///     IDs (`>= vcpu::count()`) return safely as a no-op.
///   - Caller must uphold [`crate::arch::flush_slat_cache`] hardware preconditions (Intel VMX root
///     at CPL 0 with `INVEPT` support; or AMD SVM host with valid initialized `VMCB_GADGET` and
///     live exclusively accessible per-vCPU `Vmcb`).
#[inline]
pub unsafe fn handle() {
    if !crate::vcpu::is_initialized() {
        return;
    }
    // SAFETY: `vcpu::is_initialized()` holds and caller upholds `vcpu::try_curr` `GS` hardware
    // preconditions.
    let cpu = unsafe { crate::vcpu::try_curr() };
    let _ = handle_opt_vcpu_with_epoch(&FLUSH_EPOCH, cpu, || {
        // SAFETY: Caller upholds `arch::flush_slat_cache` Ring -1 hardware preconditions.
        unsafe {
            crate::arch::flush_slat_cache();
        }
    });
}

/// Catches up the current logical processor's SLAT cache and epoch acknowledgement on its first
/// VMEXIT if any shootdown occurred while it was inactive.
///
/// Lock-free, allocation-free, and VMCS-free.
///
/// # Safety
/// - Caller must execute in Ring -1 VMX root / SVM host context strictly after
///   [`crate::vcpu::init`] and [`crate::arch::init`] have completed and been published.
/// - Caller must uphold [`crate::vcpu::try_curr`] (`GS` preconditions) and
///   [`crate::arch::flush_slat_cache`] hardware preconditions.
#[inline]
pub unsafe fn catch_up_curr() {
    // SAFETY: Caller upholds `vcpu::try_curr` initialization and `GS` hardware preconditions.
    if let Some(cpu) = unsafe { crate::vcpu::try_curr() } {
        let _ = catch_up_vcpu_with_epoch(&FLUSH_EPOCH, cpu, || {
            // SAFETY: Caller upholds `arch::flush_slat_cache` Ring -1 hardware preconditions.
            unsafe {
                crate::arch::flush_slat_cache();
            }
        });
    }
}

/// Bumps [`FLUSH_EPOCH`], flushes the local SLAT cache and acknowledges self, flags every other
/// logical processor, broadcasts an `AllButSelf` NMI, waits with a strictly bounded iteration and
/// TSC cap for remote vCPUs to acknowledge `target_epoch`, and performs best-effort deferred
/// reclamation of any retired 4 KiB PT pages whose `retire_epoch <= min_acked_epoch()`.
///
/// Returns [`QuiesceResult`] reporting whether every initialized vCPU acknowledged `target_epoch`
/// before the wait bound expired.
///
/// # Concurrency & Lock Order
/// - Must **never** be called from NMI context.
/// - Caller must hold **no** attachment locks (`SHADOW_MTX`, `HOOKS`, `logs::STATE`,
///   `slab::BUCKETS`, `page::PAGE_MTX`).
///
/// # Safety
/// - Caller must execute in Ring -1 VMX root / SVM host context strictly after
///   [`crate::vcpu::init`], [`crate::arch::init`], and [`crate::intr::nmi::init`] have completed
///   and been published (with `vmexit::first::handle`'s 3-state `Once` `Release`/`Acquire`
///   publication edge for `APIC_INST`).
/// - Caller must uphold [`crate::arch::flush_slat_cache`] hardware preconditions on the current
///   logical processor (Intel VMX root at CPL 0 with `INVEPT` support; or AMD SVM host with valid
///   initialized `VMCB_GADGET` and live exclusively accessible per-vCPU `Vmcb`).
/// - Caller must uphold [`crate::vcpu::curr_id`] (`GS` base valid, stable, and readable at
///   `curr_cpu_id_gs_off`, with no concurrent CPU migration invalidating `GS`). In production,
///   `curr_id()` should be `< vcpu::count()` (if `curr_id() >= vcpu::count()`,
///   [`crate::vcpu::foreach_except`] visits every initialized vCPU).
/// - Caller must uphold every precondition of [`crate::intr::nmi::send_all_but_self`]
///   (privilege, active APIC mode and physical base matching the stored `Controller`, live
///   aligned xAPIC MMIO mapping provenance or active x2APIC mode, same-CPU serialization across
///   ICR writes, and remote logical processors ready to service delivered NMIs).
pub unsafe fn flush_all() -> QuiesceResult {
    let result = flush_all_bounded_with(
        &FLUSH_EPOCH,
        || {
            // SAFETY: Caller upholds `arch::flush_slat_cache` Ring -1 hardware preconditions.
            unsafe {
                crate::arch::flush_slat_cache();
            }
        },
        || {
            // SAFETY: Caller upholds `vcpu::curr_id` initialization and `GS` preconditions.
            unsafe { crate::vcpu::curr_id() }
        },
        || {
            // SAFETY: Caller upholds `intr::nmi::send_all_but_self` initialization, privilege,
            // APIC mode/mapping, serialization, and target-readiness preconditions.
            unsafe {
                crate::intr::nmi::send_all_but_self();
            }
        },
        DEFAULT_MAX_WAIT_ITERS,
        DEFAULT_MAX_WAIT_TSC,
        read_tsc_hw,
    );

    // SAFETY: Caller is outside NMI context and holds no attachment locks; any page queued in
    // `HOOKS.retired_pts` was unlinked strictly before its `retire_epoch` and validated freeable.
    unsafe {
        let _ = super::try_reclaim_retired_pts();
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intr::nmi::test_support::{SyntheticXApicPage, with_xapic_mmio};
    use crate::vcpu;
    use crate::vcpu::test_support::with_vcpu_heap;
    use apic::ICR_REG;
    use core::cell::{Cell, RefCell, UnsafeCell};
    use core::sync::atomic::{AtomicBool, AtomicUsize};
    use shared::boot_info::BootInfo;
    use std::sync::{Condvar, Mutex};

    struct SharedPayload(UnsafeCell<u64>);
    // SAFETY: Synchronized solely through `Vcpu::flush_needed` (`Release` store -> `AcqRel` swap).
    unsafe impl Sync for SharedPayload {}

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

    fn init_vcpus(cpu_count: usize) {
        let bi = BootInfo {
            curr_cpu_id_gs_off: 0x184,
            cpu_count,
            ..BootInfo::default()
        };
        assert_eq!(vcpu::init(&bi), Ok(()));
    }

    fn init_active_vcpus(cpu_count: usize) {
        init_vcpus(cpu_count);
        vcpu::foreach(|cpu, _| {
            let _ = cpu.mark_active();
        });
    }

    #[test]
    fn handle_flushes_if_and_only_if_flag_was_set() {
        let run = || {
            init_vcpus(3);

            let cpu = vcpu::get(1);
            let mut flush_count = 0usize;

            // Initially false: must not flush.
            assert!(!handle_vcpu_with(cpu, || flush_count += 1));
            assert_eq!(flush_count, 0);
            assert!(!cpu.flush_needed.load(Ordering::Acquire));

            // Set flag: first handle flushes exactly once and clears flag.
            cpu.flush_needed.store(true, Ordering::Release);
            assert!(handle_vcpu_with(cpu, || flush_count += 1));
            assert_eq!(flush_count, 1);
            assert!(!cpu.flush_needed.load(Ordering::Acquire));

            // Repeated handle with cleared flag must not flush again.
            assert!(!handle_vcpu_with(cpu, || flush_count += 1));
            assert_eq!(flush_count, 1);

            // Adjacent vCPUs remain completely unaffected.
            assert!(!vcpu::get(0).flush_needed.load(Ordering::Acquire));
            assert!(!vcpu::get(2).flush_needed.load(Ordering::Acquire));
        };

        // SAFETY: Serialized single-threaded fixture with clean entry; no `&'static Vcpu` escapes.
        unsafe {
            with_vcpu_heap(run);
        }
    }

    #[test]
    fn flush_all_executes_local_flush_then_remote_flags_then_nmi_in_strict_order() {
        let run = || {
            init_vcpus(4);

            for self_id in [0usize, 1, 3] {
                // Start every iteration with all flags clean.
                vcpu::foreach(|cpu, _| cpu.flush_needed.store(false, Ordering::Release));

                let events: RefCell<std::vec::Vec<&'static str>> =
                    RefCell::new(std::vec::Vec::new());

                flush_all_with(
                    || {
                        // Phase 1: Local flush must run strictly BEFORE any remote flag is set.
                        vcpu::foreach(|cpu, id| {
                            assert!(
                                !cpu.flush_needed.load(Ordering::Acquire),
                                "vCPU {id} must not be flagged before local flush completes"
                            );
                        });
                        events.borrow_mut().push("local_flush");
                    },
                    || {
                        // Phase 2 entry: `current_cpu_id` runs strictly AFTER local flush and
                        // BEFORE any remote flag is set.
                        assert_eq!(events.borrow().as_slice(), &["local_flush"]);
                        vcpu::foreach(|cpu, id| {
                            assert!(
                                !cpu.flush_needed.load(Ordering::Acquire),
                                "vCPU {id} must not be flagged before current_cpu_id completes"
                            );
                        });
                        events.borrow_mut().push("cpu_id");
                        self_id
                    },
                    || {
                        // Phase 3: NMI broadcast must run strictly AFTER local flush, AFTER
                        // `current_cpu_id`, and AFTER every remote vCPU (and NOT self_id) has
                        // been flagged.
                        assert_eq!(events.borrow().as_slice(), &["local_flush", "cpu_id"]);
                        vcpu::foreach(|cpu, id| {
                            let expected = id != self_id;
                            assert_eq!(
                                cpu.flush_needed.load(Ordering::Acquire),
                                expected,
                                "unexpected flush_needed on vCPU {id} for self_id={self_id}"
                            );
                        });
                        events.borrow_mut().push("send_nmi");
                    },
                );

                assert_eq!(
                    events.borrow().as_slice(),
                    &["local_flush", "cpu_id", "send_nmi"]
                );

                // Simulate every vCPU running `handle_vcpu_with`: each remote vCPU flushes once,
                // self_id does not flush, and a second pass flushes nobody.
                for id in 0..4 {
                    let mut flushed = 0usize;
                    let did_flush = handle_vcpu_with(vcpu::get(id), || flushed += 1);
                    assert_eq!(did_flush, id != self_id);
                    assert_eq!(flushed, usize::from(id != self_id));
                    assert!(!handle_vcpu_with(vcpu::get(id), || flushed += 1));
                    assert_eq!(flushed, usize::from(id != self_id));
                }
            }
        };

        // SAFETY: Serialized single-threaded fixture with clean entry; no `&'static Vcpu` escapes.
        unsafe {
            with_vcpu_heap(run);
        }
    }

    #[test]
    fn flush_all_integrates_with_real_xapic_send_all_but_self_in_order() {
        let run = || {
            init_vcpus(4);

            const POISON: u32 = 0x55AA_55AA;
            let page = SyntheticXApicPage::new(POISON);
            let icr_low_off = ICR_REG.xapic() as usize;
            let icr_high_off = icr_low_off + 0x10;
            let local_flushes = Cell::new(0usize);

            let run_mmio = || {
                flush_all_with(
                    || {
                        // Before remote flagging and NMI broadcast, MMIO ICR is still poisoned
                        // and every vCPU flag is false.
                        assert_eq!(page.read_reg(icr_low_off), POISON);
                        assert_eq!(page.read_reg(icr_high_off), POISON);
                        vcpu::foreach(|cpu, _| {
                            assert!(!cpu.flush_needed.load(Ordering::Acquire));
                        });
                        local_flushes.set(local_flushes.get() + 1);
                    },
                    || 2,
                    || {
                        // Strictly BEFORE `send_all_but_self()` writes xAPIC ICR: local flush
                        // already ran once, MMIO ICR is still poisoned, and remotes 0/1/3 are
                        // flagged while self (2) remains false.
                        assert_eq!(local_flushes.get(), 1);
                        assert_eq!(page.read_reg(icr_low_off), POISON);
                        assert_eq!(page.read_reg(icr_high_off), POISON);
                        assert!(vcpu::get(0).flush_needed.load(Ordering::Acquire));
                        assert!(vcpu::get(1).flush_needed.load(Ordering::Acquire));
                        assert!(!vcpu::get(2).flush_needed.load(Ordering::Acquire));
                        assert!(vcpu::get(3).flush_needed.load(Ordering::Acquire));
                        // SAFETY: `APIC_INST` holds a live `XApic` backed by `page`, and no
                        // concurrent `read_reg` or raw MMIO accesses occur.
                        unsafe {
                            crate::intr::nmi::send_all_but_self();
                        }
                    },
                );
            };
            // Lock hierarchy in tests: `with_vcpu_heap` outside `with_xapic_mmio`.
            // SAFETY: Serialized single-threaded test; `page` outlives `with_xapic_mmio`, no
            // workers are spawned, and `page.read_reg` runs strictly before `send_all_but_self`.
            unsafe {
                with_xapic_mmio(&page, run_mmio);
            }

            assert_eq!(local_flushes.get(), 1);
            assert!(vcpu::get(0).flush_needed.load(Ordering::Acquire));
            assert!(vcpu::get(1).flush_needed.load(Ordering::Acquire));
            assert!(!vcpu::get(2).flush_needed.load(Ordering::Acquire));
            assert!(vcpu::get(3).flush_needed.load(Ordering::Acquire));
            assert_eq!(page.read_reg(icr_high_off), 0x0000_0000);
            assert_eq!(page.read_reg(icr_low_off), 0x000C_4400);
        };

        // SAFETY: Serialized single-threaded fixture with clean entry; no references escape.
        unsafe {
            with_vcpu_heap(run);
        }
    }

    #[test]
    fn flush_needed_release_acqrel_establishes_cross_thread_publication() {
        #[cfg(miri)]
        const MAX_WAIT_YIELDS: usize = 20_000;
        #[cfg(not(miri))]
        const MAX_WAIT_YIELDS: usize = 10_000_000;
        const POST_FINISH_GRACE_YIELDS: usize = 1024;

        struct SetAbortOnDrop<'a> {
            flag: &'a AtomicBool,
            armed: bool,
        }
        impl Drop for SetAbortOnDrop<'_> {
            fn drop(&mut self) {
                if self.armed {
                    // Relaxed abort notification only on unwind; never written on the passing
                    // path so it never creates a second payload-publication edge.
                    self.flag.store(true, Ordering::Relaxed);
                }
            }
        }

        let run = || {
            init_vcpus(2);

            let payload = SharedPayload(UnsafeCell::new(0));
            let start = Rendezvous::new();
            let producer_aborted = AtomicBool::new(false);
            let producer_finished = AtomicBool::new(false);
            let observed_flushes = AtomicUsize::new(0);
            const EXPECTED_PTE: u64 = 0x0000_0001_2345_6007;

            let payload_ref = &payload;
            let start_ref = &start;
            let aborted_ref = &producer_aborted;
            let finished_ref = &producer_finished;
            let observed_ref = &observed_flushes;

            std::thread::scope(|scope| {
                let mut producer_abort = AbortOnDrop::new(start_ref);
                let mut post_start_abort = SetAbortOnDrop {
                    flag: aborted_ref,
                    armed: true,
                };

                let consumer = scope.spawn(move || {
                    let mut consumer_abort = AbortOnDrop::new(start_ref);
                    let started = start_ref.arrive_and_wait(2);
                    consumer_abort.disarm();
                    assert!(started, "producer aborted before rendezvous");

                    let remote_cpu = vcpu::get(1);
                    let mut seen_value = None;
                    let mut total_yields = 0usize;
                    let mut post_finish_yields = 0usize;
                    while seen_value.is_none() {
                        handle_vcpu_with(remote_cpu, || {
                            // SAFETY: `handle_vcpu_with` observed `flush_needed == true` via
                            // `Ordering::AcqRel`, establishing happens-before with the producer's
                            // payload write before `flush_all_with`'s `Ordering::Release` store.
                            // Neither `producer_aborted` nor `producer_finished` (`Relaxed`)
                            // creates a payload-publication edge.
                            let val = unsafe { payload_ref.0.get().read() };
                            seen_value = Some(val);
                            observed_ref.fetch_add(1, Ordering::Relaxed);
                        });
                        if seen_value.is_none() {
                            if aborted_ref.load(Ordering::Relaxed) {
                                panic!("producer unwound before publishing flush_needed");
                            }
                            if finished_ref.load(Ordering::Relaxed) {
                                post_finish_yields += 1;
                                assert!(
                                    post_finish_yields < POST_FINISH_GRACE_YIELDS,
                                    "producer returned without publishing flush_needed"
                                );
                            }
                            total_yields += 1;
                            assert!(
                                total_yields < MAX_WAIT_YIELDS,
                                "timed out waiting for flush_needed publication"
                            );
                            std::thread::yield_now();
                        }
                    }

                    // Validate payload strictly before thread join (no post-join masking).
                    assert_eq!(seen_value, Some(EXPECTED_PTE));
                    assert_eq!(remote_cpu.flush_epoch_acked.load(Ordering::Acquire), 1);
                });

                let started = start_ref.arrive_and_wait(2);
                producer_abort.disarm();
                assert!(started, "consumer aborted before rendezvous");

                // Write non-atomic payload strictly BEFORE `flush_all_with` publishes epoch/flag.
                // SAFETY: Consumer does not read `payload` until `handle_vcpu_with` synchronizes
                // via `flush_needed` (`Release` -> `AcqRel`) or `FLUSH_EPOCH` (`SeqCst` -> `Acquire`).
                unsafe {
                    payload_ref.0.get().write(EXPECTED_PTE);
                }

                let mut local_flushed = false;
                let mut nmi_sent = false;
                flush_all_with(
                    || {
                        local_flushed = true;
                    },
                    || 0,
                    || {
                        nmi_sent = true;
                    },
                );
                // Relaxed completion hint so consumer fails boundedly if `flush_all_with` omitted
                // publication, without creating any payload-publication edge.
                finished_ref.store(true, Ordering::Relaxed);

                // Keep `post_start_abort` armed through EVERY producer assertion and through
                // `consumer.join()` so an unwind here immediately releases the consumer.
                assert!(local_flushed);
                assert!(nmi_sent);
                assert!(!vcpu::get(0).flush_needed.load(Ordering::Acquire));

                consumer.join().expect("consumer thread should not panic");
                post_start_abort.armed = false;
            });

            // If the consumer caught up via `FLUSH_EPOCH` in the window between `bump_epoch` and
            // `vcpu[1].flush_needed.store(true, Release)`, drain that late NMI flag once now.
            let late_flag_drained = handle_vcpu_with(vcpu::get(1), || {
                observed_flushes.fetch_add(1, Ordering::Relaxed);
            });
            let total_flushes = observed_flushes.load(Ordering::Relaxed);
            assert_eq!(total_flushes, if late_flag_drained { 2 } else { 1 });
            assert!(!vcpu::get(1).flush_needed.load(Ordering::Acquire));
            assert_eq!(vcpu::get(1).flush_epoch_acked.load(Ordering::Acquire), 1);

            // Subsequent handle with clean flag and acked epoch must take the fast path (no flush,
            // no swap).
            reset_handle_swap_count();
            assert!(!handle_vcpu_with(vcpu::get(1), || {
                panic!("clean caught-up vCPU must not re-flush");
            }));
            assert_eq!(handle_swap_count(), 0);
        };

        // SAFETY: Serialized fixture with clean entry; scoped worker joins before `run` exits
        // (even on unwind) and no `&'static Vcpu` reference escapes.
        unsafe {
            with_vcpu_heap(run);
        }
    }

    #[test]
    fn flush_all_single_vcpu_flushes_locally_and_sets_no_flags() {
        let run = || {
            init_vcpus(1);

            let events: RefCell<std::vec::Vec<&'static str>> = RefCell::new(std::vec::Vec::new());
            flush_all_with(
                || {
                    assert!(!vcpu::get(0).flush_needed.load(Ordering::Acquire));
                    events.borrow_mut().push("local_flush");
                },
                || {
                    assert_eq!(events.borrow().as_slice(), &["local_flush"]);
                    assert!(!vcpu::get(0).flush_needed.load(Ordering::Acquire));
                    events.borrow_mut().push("cpu_id");
                    0
                },
                || {
                    assert_eq!(events.borrow().as_slice(), &["local_flush", "cpu_id"]);
                    assert!(!vcpu::get(0).flush_needed.load(Ordering::Acquire));
                    events.borrow_mut().push("send_nmi");
                },
            );

            assert_eq!(
                events.borrow().as_slice(),
                &["local_flush", "cpu_id", "send_nmi"]
            );
            assert!(!vcpu::get(0).flush_needed.load(Ordering::Acquire));

            let mut handled = 0usize;
            assert!(!handle_vcpu_with(vcpu::get(0), || handled += 1));
            assert_eq!(handled, 0);
        };

        // SAFETY: Serialized single-threaded fixture with clean entry; no references escape.
        unsafe {
            with_vcpu_heap(run);
        }
    }

    #[test]
    fn flush_all_and_handle_preserve_already_set_and_already_clear_idempotence() {
        let run = || {
            init_vcpus(4);

            // Seed self (vCPU 0) AND remote vCPU 1 as already `true`, while vCPUs 2 and 3 start
            // `false`. `flush_all_with` must leave self untouched, keep already-set remotes `true`
            // (never toggle), and set remaining remotes to `true`.
            vcpu::get(0).flush_needed.store(true, Ordering::Release);
            vcpu::get(1).flush_needed.store(true, Ordering::Release);

            let local_flushes = Cell::new(0usize);
            let mut nmi_sends = 0usize;
            for pass in 0..2 {
                let expected_pre_flush = if pass == 0 {
                    [true, true, false, false]
                } else {
                    [true, true, true, true]
                };
                flush_all_with(
                    || {
                        assert_eq!(local_flushes.get(), pass);
                        for (id, &expected) in expected_pre_flush.iter().enumerate() {
                            assert_eq!(
                                vcpu::get(id).flush_needed.load(Ordering::Acquire),
                                expected,
                                "unexpected pre-flush flag on vCPU {id} for pass {pass}"
                            );
                        }
                        local_flushes.set(local_flushes.get() + 1);
                    },
                    || 0,
                    || {
                        assert_eq!(local_flushes.get(), pass + 1);
                        nmi_sends += 1;
                        assert_eq!(nmi_sends, pass + 1);
                        for id in 0..4 {
                            assert!(
                                vcpu::get(id).flush_needed.load(Ordering::Acquire),
                                "vCPU {id} must be true on pass {pass}"
                            );
                        }
                    },
                );
            }
            assert_eq!(local_flushes.get(), 2);
            assert_eq!(nmi_sends, 2);

            // Each vCPU handles its pending flag exactly once, and repeated already-clear calls
            // remain no-ops.
            for id in 0..4 {
                let mut count = 0usize;
                assert!(handle_vcpu_with(vcpu::get(id), || count += 1));
                assert_eq!(count, 1);
                assert!(!vcpu::get(id).flush_needed.load(Ordering::Acquire));
                assert!(!handle_vcpu_with(vcpu::get(id), || count += 1));
                assert!(!handle_vcpu_with(vcpu::get(id), || count += 1));
                assert_eq!(count, 1);
                assert!(!vcpu::get(id).flush_needed.load(Ordering::Acquire));
            }
        };

        // SAFETY: Serialized single-threaded fixture with clean entry; no references escape.
        unsafe {
            with_vcpu_heap(run);
        }
    }

    #[test]
    fn flush_all_out_of_range_self_id_preserves_foreach_except_visit_all_semantics() {
        let run = || {
            init_vcpus(3);

            // Matches actual `vcpu::foreach_except` behavior (`vcpu/mod.rs:343-355`): when
            // `self_id >= vcpu::count()`, no entry equals `self_id`, so every initialized vCPU in
            // `0..count()` is visited and flagged.
            for oob_self_id in [3usize, usize::MAX] {
                vcpu::foreach(|cpu, _| cpu.flush_needed.store(false, Ordering::Release));

                let events: RefCell<std::vec::Vec<&'static str>> =
                    RefCell::new(std::vec::Vec::new());
                flush_all_with(
                    || {
                        vcpu::foreach(|cpu, id| {
                            assert!(
                                !cpu.flush_needed.load(Ordering::Acquire),
                                "vCPU {id} must be false before local flush (self_id={oob_self_id})"
                            );
                        });
                        events.borrow_mut().push("local_flush");
                    },
                    || {
                        assert_eq!(events.borrow().as_slice(), &["local_flush"]);
                        vcpu::foreach(|cpu, id| {
                            assert!(
                                !cpu.flush_needed.load(Ordering::Acquire),
                                "vCPU {id} must be false before current_cpu_id (self_id={oob_self_id})"
                            );
                        });
                        events.borrow_mut().push("cpu_id");
                        oob_self_id
                    },
                    || {
                        assert_eq!(events.borrow().as_slice(), &["local_flush", "cpu_id"]);
                        for id in 0..3 {
                            assert!(
                                vcpu::get(id).flush_needed.load(Ordering::Acquire),
                                "OOB self_id={oob_self_id} must flag every vCPU (vCPU {id} unset)"
                            );
                        }
                        events.borrow_mut().push("send_nmi");
                    },
                );
                assert_eq!(
                    events.borrow().as_slice(),
                    &["local_flush", "cpu_id", "send_nmi"]
                );
            }
        };

        // SAFETY: Serialized single-threaded fixture with clean entry; no references escape.
        unsafe {
            with_vcpu_heap(run);
        }
    }

    #[test]
    fn flush_all_bounded_wait_full_ack_synchronous_and_concurrent() {
        let run = || {
            init_active_vcpus(4);
            assert_eq!(current_epoch(), 0);
            assert_eq!(min_acked_epoch(), 0);

            // 1. Synchronous NMI delivery inside `send_nmi` acks all remote vCPUs before wait.
            let remote_flushes = Cell::new(0usize);
            let res = flush_all_bounded_with(
                &FLUSH_EPOCH,
                || {},
                || 1,
                || {
                    for id in [0usize, 2, 3] {
                        assert!(handle_vcpu_with(vcpu::get(id), || {
                            remote_flushes.set(remote_flushes.get() + 1);
                        }));
                    }
                },
                100,
                1_000,
                || 0,
            );
            assert_eq!(
                res,
                QuiesceResult {
                    fully_acked: true,
                    target_epoch: 1,
                }
            );
            assert_eq!(remote_flushes.get(), 3);
            assert_eq!(min_acked_epoch(), 1);
            for id in 0..4 {
                assert_eq!(vcpu::get(id).flush_epoch_acked.load(Ordering::Acquire), 1);
            }

            // 2. Concurrent remote threads service NMI while broadcaster spins in bounded wait.
            let nmi_sent = AtomicBool::new(false);
            let remote_handled = AtomicUsize::new(0);
            let nmi_sent_ref = &nmi_sent;
            let remote_handled_ref = &remote_handled;

            let conc_res = std::thread::scope(|scope| {
                let mut workers = std::vec::Vec::new();
                for id in 1..4 {
                    workers.push(scope.spawn(move || {
                        while !nmi_sent_ref.load(Ordering::Acquire) {
                            std::thread::yield_now();
                        }
                        let mut spins = 0usize;
                        while !handle_vcpu_with(vcpu::get(id), || {
                            remote_handled_ref.fetch_add(1, Ordering::Relaxed);
                        }) {
                            spins += 1;
                            assert!(spins < 1_000_000, "remote vCPU {id} never observed flush");
                            std::thread::yield_now();
                        }
                    }));
                }

                #[cfg(miri)]
                let wait_iters = 50_000;
                #[cfg(not(miri))]
                let wait_iters = 5_000_000;

                let r = flush_all_bounded_with(
                    &FLUSH_EPOCH,
                    || {},
                    || 0,
                    || {
                        nmi_sent_ref.store(true, Ordering::Release);
                    },
                    wait_iters,
                    0,
                    || 0,
                );

                for w in workers {
                    w.join().expect("remote worker must not panic");
                }
                r
            });

            assert_eq!(
                conc_res,
                QuiesceResult {
                    fully_acked: true,
                    target_epoch: 2,
                }
            );
            assert_eq!(remote_handled.load(Ordering::Relaxed), 3);
            assert_eq!(min_acked_epoch(), 2);
        };

        // SAFETY: Serialized fixture with clean entry; scoped workers join before return/unwind.
        unsafe {
            with_vcpu_heap(run);
        }
    }

    #[test]
    fn flush_all_bounded_wait_partial_ack_and_timeout_by_iters_and_tsc() {
        let run = || {
            init_active_vcpus(4);

            // 1. Partial ack (vCPUs 1 and 2 ack, vCPU 3 stalls) -> stops strictly at `max_iters`.
            let tsc_reads = Cell::new(0usize);
            let res_iter = flush_all_bounded_with(
                &FLUSH_EPOCH,
                || {},
                || 0,
                || {
                    assert!(handle_vcpu_with(vcpu::get(1), || {}));
                    assert!(handle_vcpu_with(vcpu::get(2), || {}));
                    // vCPU 3 deliberately does NOT service the NMI.
                },
                7,
                0,
                || {
                    tsc_reads.set(tsc_reads.get() + 1);
                    0
                },
            );
            assert_eq!(
                res_iter,
                QuiesceResult {
                    fully_acked: false,
                    target_epoch: 1,
                }
            );
            assert_eq!(tsc_reads.get(), 1); // only `start_tsc` read when `max_tsc == 0`
            assert_eq!(vcpu::get(0).flush_epoch_acked.load(Ordering::Acquire), 1);
            assert_eq!(vcpu::get(1).flush_epoch_acked.load(Ordering::Acquire), 1);
            assert_eq!(vcpu::get(2).flush_epoch_acked.load(Ordering::Acquire), 1);
            assert_eq!(vcpu::get(3).flush_epoch_acked.load(Ordering::Acquire), 0);
            assert_eq!(min_acked_epoch(), 0);

            // 2. TSC cap expiry stops strictly before `max_iters` when simulated TSC advances.
            let fake_tsc = Cell::new(1_000u64);
            let tsc_calls = Cell::new(0usize);
            let res_tsc = flush_all_bounded_with(
                &FLUSH_EPOCH,
                || {},
                || 0,
                || {
                    // Only vCPU 1 acks; vCPUs 2 and 3 stall.
                    assert!(handle_vcpu_with(vcpu::get(1), || {}));
                },
                100_000,
                50,
                || {
                    let cur = fake_tsc.get();
                    tsc_calls.set(tsc_calls.get() + 1);
                    fake_tsc.set(cur.wrapping_add(20));
                    cur
                },
            );
            assert_eq!(
                res_tsc,
                QuiesceResult {
                    fully_acked: false,
                    target_epoch: 2,
                }
            );
            // start=1000, iter0=1020 (diff 20), iter1=1040 (diff 40), iter2=1060 (diff 60 >= 50 -> break)
            assert_eq!(tsc_calls.get(), 4);
            assert_eq!(vcpu::get(0).flush_epoch_acked.load(Ordering::Acquire), 2);
            assert_eq!(vcpu::get(1).flush_epoch_acked.load(Ordering::Acquire), 2);
            assert_eq!(vcpu::get(2).flush_epoch_acked.load(Ordering::Acquire), 1);
            assert_eq!(vcpu::get(3).flush_epoch_acked.load(Ordering::Acquire), 0);
            assert_eq!(min_acked_epoch(), 0);

            // 3. Delayed NMI arrival on stalled vCPUs catches them up to epoch 2.
            assert!(handle_vcpu_with(vcpu::get(2), || {}));
            assert!(handle_vcpu_with(vcpu::get(3), || {}));
            assert_eq!(min_acked_epoch(), 2);
        };

        // SAFETY: Serialized single-threaded fixture with clean entry; no references escape.
        unsafe {
            with_vcpu_heap(run);
        }
    }

    #[test]
    fn epoch_monotonicity_snapshot_before_flush_and_nested_ack_non_regression() {
        let run = || {
            init_active_vcpus(3);
            assert_eq!(current_epoch(), 0);

            // 1. Successive `flush_all` calls assign strictly monotonically increasing epochs.
            let mut prev_epoch = 0u64;
            for step in 1..=6u64 {
                let res = flush_all_bounded_with(
                    &FLUSH_EPOCH,
                    || {},
                    || 0,
                    || {
                        assert!(handle_vcpu_with(vcpu::get(1), || {}));
                        assert!(handle_vcpu_with(vcpu::get(2), || {}));
                    },
                    16,
                    0,
                    || 0,
                );
                assert!(res.fully_acked);
                assert_eq!(res.target_epoch, step);
                assert!(res.target_epoch > prev_epoch);
                assert_eq!(current_epoch(), step);
                assert_eq!(min_acked_epoch(), step);
                prev_epoch = res.target_epoch;
            }

            // 2. Nested/out-of-order `ack_epoch` MUST NOT regress a vCPU's `flush_epoch_acked`.
            let cpu1 = vcpu::get(1);
            assert_eq!(cpu1.flush_epoch_acked.load(Ordering::Acquire), 6);
            ack_epoch(cpu1, 2);
            assert_eq!(cpu1.flush_epoch_acked.load(Ordering::Acquire), 6);
            ack_epoch(cpu1, 6);
            assert_eq!(cpu1.flush_epoch_acked.load(Ordering::Acquire), 6);
            ack_epoch(cpu1, 10);
            assert_eq!(cpu1.flush_epoch_acked.load(Ordering::Acquire), 10);
            ack_epoch(cpu1, 7);
            assert_eq!(cpu1.flush_epoch_acked.load(Ordering::Acquire), 10);

            // 3. Snapshot-before-flush guarantee: if a concurrent broadcaster bumps the epoch and
            //    re-flags `flush_needed` WHILE `flush_local` is executing on a remote vCPU, the
            //    in-flight handler MUST only ack the earlier snapshotted epoch (100), leaving
            //    `flush_needed == true` for the subsequent NMI to flush and ack epoch 101.
            let isolated_epoch = AtomicU64::new(100);
            let test_cpu = Vcpu::new();
            test_cpu.flush_needed.store(true, Ordering::Release);
            let did_flush = handle_vcpu_with_epoch(&isolated_epoch, &test_cpu, || {
                // Mid-flush concurrent broadcast: bump 100 -> 101 and re-arm `flush_needed`.
                isolated_epoch.store(101, Ordering::SeqCst);
                test_cpu.flush_needed.store(true, Ordering::Release);
            });
            assert!(did_flush);
            assert_eq!(
                test_cpu.flush_epoch_acked.load(Ordering::Acquire),
                100,
                "NMI handler must only ack the epoch snapshotted strictly BEFORE flush_local"
            );

            // Subsequent NMI observes the re-armed `flush_needed`, flushes, and acks 101.
            assert!(test_cpu.flush_needed.load(Ordering::Acquire));
            let did_flush_again = handle_vcpu_with_epoch(&isolated_epoch, &test_cpu, || {});
            assert!(did_flush_again);
            assert_eq!(test_cpu.flush_epoch_acked.load(Ordering::Acquire), 101);
            assert!(!test_cpu.flush_needed.load(Ordering::Acquire));
            assert!(!handle_vcpu_with_epoch(&isolated_epoch, &test_cpu, || {
                panic!("must not flush when flush_needed is false");
            }));
        };

        // SAFETY: Serialized single-threaded fixture with clean entry; no references escape.
        unsafe {
            with_vcpu_heap(run);
        }
    }

    #[test]
    fn concurrent_dual_broadcasters_self_help_without_livelock() {
        let run = || {
            init_vcpus(2);
            let barrier = std::sync::Barrier::new(2);
            let barrier_ref = &barrier;

            #[cfg(miri)]
            let wait_iters = 50_000;
            #[cfg(not(miri))]
            let wait_iters = 5_000_000;

            let (r0, r1) = std::thread::scope(|scope| {
                let t0 = scope.spawn(move || {
                    // Rendezvous inside `send_nmi` (with no NMI delivery, simulating AMD GIF=0
                    // or mutually masked NMIs) so both broadcasters are simultaneously in-flight
                    // and must converge solely via self-help without livelock.
                    flush_all_bounded_with(
                        &FLUSH_EPOCH,
                        || {},
                        || 0,
                        || {
                            barrier_ref.wait();
                        },
                        wait_iters,
                        0,
                        || 0,
                    )
                });
                let t1 = scope.spawn(move || {
                    flush_all_bounded_with(
                        &FLUSH_EPOCH,
                        || {},
                        || 1,
                        || {
                            barrier_ref.wait();
                        },
                        wait_iters,
                        0,
                        || 0,
                    )
                });
                (t0.join().unwrap(), t1.join().unwrap())
            });

            assert!(r0.fully_acked, "CPU 0 must converge via self-help");
            assert!(r1.fully_acked, "CPU 1 must converge via self-help");
            assert_ne!(r0.target_epoch, r1.target_epoch);
            assert_eq!(r0.target_epoch.min(r1.target_epoch), 1);
            assert_eq!(r0.target_epoch.max(r1.target_epoch), 2);
            assert_eq!(min_acked_epoch(), 2);
        };

        // SAFETY: Serialized fixture with clean entry; scoped threads join before exit/unwind.
        unsafe {
            with_vcpu_heap(run);
        }
    }

    #[test]
    fn service_self_if_behind_swap_before_epoch_reload_prevents_lost_ack() {
        let epoch_counter = AtomicU64::new(2);
        let cpu = Vcpu::new();
        let _ = cpu.mark_active();
        ack_epoch(&cpu, 1);
        cpu.flush_needed.store(true, Ordering::Release);

        // 1. Interleaving between the initial behind-check (`epoch 2 > acked 1`) and
        //    `flush_needed.swap(false, AcqRel)`: a concurrent broadcaster bumps the epoch to 3
        //    and stores `flush_needed = true`. Because `service_self_if_behind_with` swaps
        //    `flush_needed` to `false` strictly BEFORE reloading `epoch_counter`, it MUST capture
        //    and acknowledge epoch 3 (not stale epoch 2) so epoch 3's ack is never lost.
        let mut flushes = 0usize;
        let serviced = service_self_if_behind_with(
            &epoch_counter,
            &cpu,
            &mut || {
                assert!(
                    !cpu.flush_needed.load(Ordering::Acquire),
                    "flush_needed must be cleared before flush_local executes"
                );
                flushes += 1;
            },
            || {
                let ep = bump_epoch(&epoch_counter);
                assert_eq!(ep, 3);
                cpu.flush_needed.store(true, Ordering::Release);
            },
        );
        assert!(serviced);
        assert_eq!(flushes, 1);
        assert!(!cpu.flush_needed.load(Ordering::Acquire));
        assert_eq!(
            cpu.flush_epoch_acked.load(Ordering::Acquire),
            3,
            "reloading epoch_counter after swap(false) must acknowledge concurrent epoch 3"
        );

        // 2. Interleaving during `flush_local`: a broadcast bumping epoch 3 -> 4 arrives strictly
        //    after `swap(false)` and epoch reload. Must ack only epoch 3 and leave `flush_needed`
        //    armed so the follow-up NMI / self-help flushes and acks epoch 4.
        let ep4 = bump_epoch(&epoch_counter);
        assert_eq!(ep4, 4);
        cpu.flush_needed.store(true, Ordering::Release);

        let mut flushes2 = 0usize;
        let serviced2 = service_self_if_behind_with(
            &epoch_counter,
            &cpu,
            &mut || {
                flushes2 += 1;
                // Concurrent epoch 5 arrives mid-flush (after swap(false) & reload of 4).
                let ep5 = bump_epoch(&epoch_counter);
                assert_eq!(ep5, 5);
                cpu.flush_needed.store(true, Ordering::Release);
            },
            || {},
        );
        assert!(serviced2);
        assert_eq!(flushes2, 1);
        assert_eq!(cpu.flush_epoch_acked.load(Ordering::Acquire), 4);
        assert!(
            cpu.flush_needed.load(Ordering::Acquire),
            "mid-flush broadcast must keep flush_needed armed for epoch 5"
        );

        // Follow-up NMI handler observes the armed flag, flushes, and acks epoch 5.
        let mut nmi_flushes = 0usize;
        assert!(handle_vcpu_with_epoch(&epoch_counter, &cpu, || {
            nmi_flushes += 1;
        }));
        assert_eq!(nmi_flushes, 1);
        assert_eq!(cpu.flush_epoch_acked.load(Ordering::Acquire), 5);
        assert!(!cpu.flush_needed.load(Ordering::Acquire));

        // 3. Already caught up (`acked == 5 == epoch_counter`): no-op, leaves flush_needed intact.
        cpu.flush_needed.store(true, Ordering::Release);
        let mut noop_flushes = 0usize;
        let serviced3 = service_self_if_behind_with(
            &epoch_counter,
            &cpu,
            &mut || noop_flushes += 1,
            || panic!("hook must not run when already caught up"),
        );
        assert!(!serviced3);
        assert_eq!(noop_flushes, 0);
        assert!(cpu.flush_needed.load(Ordering::Acquire));
    }

    #[test]
    fn inactive_vcpus_are_flagged_but_skipped_by_quiesce_and_min_acked_and_catch_up_on_activation()
    {
        let run = || {
            init_vcpus(4);

            // 1. Fail-closed when zero vCPUs are active yet.
            assert_eq!(min_acked_epoch(), 0);
            assert!(!all_vcpus_acked(0));
            assert!(!all_vcpus_acked(1));

            // 2. Activate only vCPUs 0 and 1; leave vCPUs 2 and 3 inactive (offline/parked).
            assert!(vcpu::get(0).mark_active());
            assert!(vcpu::get(1).mark_active());
            assert!(!vcpu::get(2).is_active());
            assert!(!vcpu::get(3).is_active());
            assert_eq!(min_acked_epoch(), 0);

            // Broadcast epoch 1 from CPU 0: only active CPU 1 handles the NMI; CPUs 2 and 3 never
            // enter VMX/SVM and never handle the NMI. `flush_all` must converge immediately
            // without hitting the timeout, `min_acked_epoch()` must advance to 1, AND inactive
            // CPUs 2 and 3 must still have `flush_needed == true` set.
            let res1 = flush_all_bounded_with(
                &FLUSH_EPOCH,
                || {},
                || 0,
                || {
                    assert!(vcpu::get(1).flush_needed.load(Ordering::Acquire));
                    assert!(vcpu::get(2).flush_needed.load(Ordering::Acquire));
                    assert!(vcpu::get(3).flush_needed.load(Ordering::Acquire));
                    assert!(handle_vcpu_with(vcpu::get(1), || {}));
                },
                10,
                0,
                || 0,
            );
            assert_eq!(
                res1,
                QuiesceResult {
                    fully_acked: true,
                    target_epoch: 1,
                }
            );
            assert_eq!(min_acked_epoch(), 1);
            assert!(!vcpu::get(2).is_active());
            assert!(!vcpu::get(3).is_active());
            assert!(vcpu::get(2).flush_needed.load(Ordering::Acquire));
            assert!(vcpu::get(3).flush_needed.load(Ordering::Acquire));
            assert_eq!(vcpu::get(2).flush_epoch_acked.load(Ordering::Acquire), 0);
            assert_eq!(vcpu::get(3).flush_epoch_acked.load(Ordering::Acquire), 0);

            // 3. Second broadcast (epoch 2) also advances `min_acked_epoch()` cleanly with CPUs 2
            //    and 3 still inactive.
            let res2 = flush_all_bounded_with(
                &FLUSH_EPOCH,
                || {},
                || 1,
                || {
                    assert!(handle_vcpu_with(vcpu::get(0), || {}));
                },
                10,
                0,
                || 0,
            );
            assert_eq!(
                res2,
                QuiesceResult {
                    fully_acked: true,
                    target_epoch: 2,
                }
            );
            assert_eq!(min_acked_epoch(), 2);

            // 4. Late activation of CPU 2 (simulating first VMEXIT in `vmexit::detour`):
            //    `mark_active()` transitions false -> true once, and `catch_up_vcpu_with_epoch`
            //    flushes once, clears `flush_needed`, and acks epoch 2 so `min_acked_epoch()`
            //    remains 2 while CPU 3 stays inactive.
            assert!(vcpu::get(2).mark_active());
            assert!(!vcpu::get(2).mark_active());
            let mut catch_up_flushes = 0usize;
            assert!(catch_up_vcpu_with_epoch(&FLUSH_EPOCH, vcpu::get(2), || {
                catch_up_flushes += 1;
            }));
            assert_eq!(catch_up_flushes, 1);
            assert!(!vcpu::get(2).flush_needed.load(Ordering::Acquire));
            assert_eq!(vcpu::get(2).flush_epoch_acked.load(Ordering::Acquire), 2);
            assert_eq!(min_acked_epoch(), 2);

            // Second catch-up call when already caught up is a no-op.
            assert!(!catch_up_vcpu_with_epoch(&FLUSH_EPOCH, vcpu::get(2), || {
                catch_up_flushes += 1;
            }));
            assert_eq!(catch_up_flushes, 1);

            // 5. Once active, CPU 2 DOES participate in quiescence: if CPU 2 stalls on epoch 3,
            //    `flush_all_bounded_with` times out (`fully_acked == false`) and `min_acked_epoch`
            //    stays at 2 until CPU 2 handles the NMI (while CPU 3 remains ignored).
            let res3 = flush_all_bounded_with(
                &FLUSH_EPOCH,
                || {},
                || 0,
                || {
                    assert!(handle_vcpu_with(vcpu::get(1), || {}));
                    // Active CPU 2 stalls; inactive CPU 3 is ignored.
                },
                5,
                0,
                || 0,
            );
            assert_eq!(
                res3,
                QuiesceResult {
                    fully_acked: false,
                    target_epoch: 3,
                }
            );
            assert_eq!(min_acked_epoch(), 2);

            // Once active CPU 2 services the NMI, `min_acked_epoch()` advances to 3 even though
            // inactive CPU 3 still has `flush_epoch_acked == 0`.
            assert!(handle_vcpu_with(vcpu::get(2), || {}));
            assert_eq!(min_acked_epoch(), 3);
            assert!(!vcpu::get(3).is_active());
            assert!(vcpu::get(3).flush_needed.load(Ordering::Acquire));
            assert_eq!(vcpu::get(3).flush_epoch_acked.load(Ordering::Acquire), 0);
        };

        // SAFETY: Serialized single-threaded fixture with clean entry; no references escape.
        unsafe {
            with_vcpu_heap(run);
        }
    }

    #[test]
    fn handle_out_of_range_cpu_id_and_uninitialized_vcpu_return_safely() {
        let run = || {
            // 1. Before `vcpu::init`, `handle()` and ID/Option helpers must return safely with
            //    zero panics, zero spins, zero flushes, and zero atomic swaps.
            assert!(!vcpu::is_initialized());
            reset_handle_swap_count();
            // SAFETY: Uninitialized fail-safe path returns before touching `GS` or hardware.
            unsafe {
                handle();
            }
            assert_eq!(handle_swap_count(), 0);
            assert!(!handle_cpu_id_with_epoch(&FLUSH_EPOCH, 0, || {
                panic!("uninitialized vcpu table must not flush");
            }));
            assert!(!handle_opt_vcpu_with_epoch(&FLUSH_EPOCH, None, || {
                panic!("None vcpu must not flush");
            }));
            assert_eq!(handle_swap_count(), 0);

            // 2. After `vcpu::init(4)` with pending epoch and flagged valid entries, out-of-range
            //    CPU IDs (`>= vcpu::count()`) must return `false` safely without panicking,
            //    flushing, executing `swap`, or disturbing valid vCPU entries.
            init_vcpus(4);
            let target_epoch = bump_epoch(&FLUSH_EPOCH);
            assert_eq!(target_epoch, 1);
            vcpu::foreach(|cpu, _| {
                cpu.flush_needed.store(true, Ordering::Release);
            });

            reset_handle_swap_count();
            for oob_id in [4usize, 5, 63, 1024, usize::MAX] {
                assert!(
                    !handle_cpu_id_with_epoch(&FLUSH_EPOCH, oob_id, || {
                        panic!("out-of-range CPU ID {oob_id} must not flush");
                    }),
                    "out-of-range CPU ID {oob_id} must return false"
                );
            }
            assert!(!handle_opt_vcpu_with_epoch(&FLUSH_EPOCH, None, || {
                panic!("None vcpu must not flush");
            }));
            assert_eq!(
                handle_swap_count(),
                0,
                "out-of-range / None lookups must never execute flush_needed.swap"
            );

            // Valid vCPUs remain untouched after out-of-range lookups.
            for id in 0..4 {
                assert!(vcpu::get(id).flush_needed.load(Ordering::Acquire));
                assert_eq!(vcpu::get(id).flush_epoch_acked.load(Ordering::Acquire), 0);
                assert!(!vcpu::get(id).is_active());
            }

            // 3. In-range CPU ID dispatches normally through `handle_cpu_id_with_epoch`.
            let mut flushes = 0usize;
            assert!(handle_cpu_id_with_epoch(&FLUSH_EPOCH, 2, || {
                flushes += 1;
            }));
            assert_eq!(flushes, 1);
            assert_eq!(handle_swap_count(), 1);
            assert!(!vcpu::get(2).flush_needed.load(Ordering::Acquire));
            assert_eq!(vcpu::get(2).flush_epoch_acked.load(Ordering::Acquire), 1);
            assert!(vcpu::get(2).is_active());
        };

        // SAFETY: Serialized single-threaded fixture with clean entry; no references escape.
        unsafe {
            with_vcpu_heap(run);
        }
    }

    #[test]
    fn handle_fast_path_avoids_swap_and_dirtying_when_clean_and_acked() {
        let epoch = AtomicU64::new(0);
        let cpu = Vcpu::new();

        // 1. Clean initial state (`flush_needed == false`, `acked == 0 == epoch`):
        //    repeated NMIs (e.g., Hyper-V's own NMIs) must hit the relaxed fast path with zero
        //    flushes, zero `swap`s, and without marking `active` (zero writes to the Vcpu line).
        reset_handle_swap_count();
        for _ in 0..8 {
            assert!(!handle_vcpu_with_epoch(&epoch, &cpu, || {
                panic!("fast path must not invoke flush_local");
            }));
        }
        assert_eq!(handle_swap_count(), 0);
        assert!(!cpu.flush_needed.load(Ordering::Acquire));
        assert_eq!(cpu.flush_epoch_acked.load(Ordering::Acquire), 0);
        assert!(!cpu.is_active());

        // 2. Caught-up non-zero epoch (`acked == epoch == 5`, `flush_needed == false`):
        //    must still hit the relaxed fast path with zero `swap`s.
        epoch.store(5, Ordering::SeqCst);
        ack_epoch(&cpu, 5);
        reset_handle_swap_count();
        for _ in 0..8 {
            assert!(!handle_vcpu_with_epoch(&epoch, &cpu, || {
                panic!("caught-up fast path must not invoke flush_local");
            }));
        }
        assert_eq!(handle_swap_count(), 0);
        assert_eq!(cpu.flush_epoch_acked.load(Ordering::Acquire), 5);
        assert!(!cpu.is_active());

        // 3. Ahead epoch (`acked == 7 > epoch == 5`, `flush_needed == false`):
        //    must also hit the relaxed fast path with zero `swap`s and no regression.
        ack_epoch(&cpu, 7);
        reset_handle_swap_count();
        assert!(!handle_vcpu_with_epoch(&epoch, &cpu, || {
            panic!("ahead-epoch fast path must not invoke flush_local");
        }));
        assert_eq!(handle_swap_count(), 0);
        assert_eq!(cpu.flush_epoch_acked.load(Ordering::Acquire), 7);
        assert!(!cpu.is_active());
    }

    #[test]
    fn handle_pending_flag_path_flushes_clears_flag_and_returns_to_fast_path() {
        let epoch = AtomicU64::new(3);
        let cpu = Vcpu::new();

        // 1. Pending flag with stale epoch (`flush_needed == true`, `acked == 0 < epoch == 3`):
        //    takes slow path once, clears flag, flushes, acks 3, and marks active.
        cpu.flush_needed.store(true, Ordering::Release);
        reset_handle_swap_count();
        let mut flushes = 0usize;
        assert!(handle_vcpu_with_epoch(&epoch, &cpu, || {
            assert!(
                !cpu.flush_needed.load(Ordering::Acquire),
                "flush_needed must be cleared before flush_local runs"
            );
            flushes += 1;
        }));
        assert_eq!(flushes, 1);
        assert_eq!(handle_swap_count(), 1);
        assert!(!cpu.flush_needed.load(Ordering::Acquire));
        assert_eq!(cpu.flush_epoch_acked.load(Ordering::Acquire), 3);
        assert!(cpu.is_active());

        // Immediate follow-up returns to the relaxed fast path (0 additional swaps).
        assert!(!handle_vcpu_with_epoch(&epoch, &cpu, || {
            flushes += 1;
        }));
        assert_eq!(flushes, 1);
        assert_eq!(handle_swap_count(), 1);

        // 2. Explicit pending flag when epoch is already acked (`flush_needed == true`,
        //    `acked == 3 == epoch`): must NOT be skipped by the fast path; clears flag and flushes.
        cpu.flush_needed.store(true, Ordering::Release);
        assert!(handle_vcpu_with_epoch(&epoch, &cpu, || {
            flushes += 1;
        }));
        assert_eq!(flushes, 2);
        assert_eq!(handle_swap_count(), 2);
        assert!(!cpu.flush_needed.load(Ordering::Acquire));
        assert_eq!(cpu.flush_epoch_acked.load(Ordering::Acquire), 3);

        // Follow-up returns to the relaxed fast path again (0 additional swaps).
        assert!(!handle_vcpu_with_epoch(&epoch, &cpu, || {
            flushes += 1;
        }));
        assert_eq!(flushes, 2);
        assert_eq!(handle_swap_count(), 2);

        // 3. Mid-flush re-arm (`epoch` 3 -> 4 + `flush_needed = true` during `flush_local`):
        //    first handle acks only snapshotted epoch 3; second handle flushes and acks 4;
        //    third handle returns to the fast path.
        cpu.flush_needed.store(true, Ordering::Release);
        assert!(handle_vcpu_with_epoch(&epoch, &cpu, || {
            flushes += 1;
            epoch.store(4, Ordering::SeqCst);
            cpu.flush_needed.store(true, Ordering::Release);
        }));
        assert_eq!(flushes, 3);
        assert_eq!(handle_swap_count(), 3);
        assert_eq!(cpu.flush_epoch_acked.load(Ordering::Acquire), 3);
        assert!(cpu.flush_needed.load(Ordering::Acquire));

        assert!(handle_vcpu_with_epoch(&epoch, &cpu, || {
            flushes += 1;
        }));
        assert_eq!(flushes, 4);
        assert_eq!(handle_swap_count(), 4);
        assert_eq!(cpu.flush_epoch_acked.load(Ordering::Acquire), 4);
        assert!(!cpu.flush_needed.load(Ordering::Acquire));

        assert!(!handle_vcpu_with_epoch(&epoch, &cpu, || {
            flushes += 1;
        }));
        assert_eq!(flushes, 4);
        assert_eq!(handle_swap_count(), 4);
    }

    #[test]
    fn handle_epoch_catch_up_flushes_and_acks_when_flag_false_but_epoch_pending() {
        let epoch = AtomicU64::new(4);
        let cpu = Vcpu::new();

        // 1. `flush_needed == false`, `acked == 0 < epoch == 4`: must bypass the fast path,
        //    flush once, advance `flush_epoch_acked` to 4, and mark active.
        assert!(!cpu.flush_needed.load(Ordering::Acquire));
        reset_handle_swap_count();
        let mut flushes = 0usize;
        assert!(handle_vcpu_with_epoch(&epoch, &cpu, || {
            flushes += 1;
        }));
        assert_eq!(flushes, 1);
        assert_eq!(handle_swap_count(), 1);
        assert!(!cpu.flush_needed.load(Ordering::Acquire));
        assert_eq!(cpu.flush_epoch_acked.load(Ordering::Acquire), 4);
        assert!(cpu.is_active());

        // Subsequent call with `acked == 4 == epoch` and `flush_needed == false` takes fast path.
        assert!(!handle_vcpu_with_epoch(&epoch, &cpu, || {
            flushes += 1;
        }));
        assert_eq!(flushes, 1);
        assert_eq!(handle_swap_count(), 1);

        // 2. Multi-epoch jump (`acked == 4`, `epoch == 9`, `flush_needed == false`): catches up
        //    directly to epoch 9 in a single flush, then resumes fast path.
        epoch.store(9, Ordering::SeqCst);
        assert!(handle_vcpu_with_epoch(&epoch, &cpu, || {
            flushes += 1;
        }));
        assert_eq!(flushes, 2);
        assert_eq!(handle_swap_count(), 2);
        assert_eq!(cpu.flush_epoch_acked.load(Ordering::Acquire), 9);

        assert!(!handle_vcpu_with_epoch(&epoch, &cpu, || {
            flushes += 1;
        }));
        assert_eq!(flushes, 2);
        assert_eq!(handle_swap_count(), 2);

        // 3. Snapshot-before-flush during pure epoch catch-up: concurrent bump `10 -> 11`
        //    (without setting `flush_needed`) arriving mid-flush must NOT be acked prematurely.
        epoch.store(10, Ordering::SeqCst);
        assert!(handle_vcpu_with_epoch(&epoch, &cpu, || {
            flushes += 1;
            epoch.store(11, Ordering::SeqCst);
        }));
        assert_eq!(flushes, 3);
        assert_eq!(handle_swap_count(), 3);
        assert_eq!(
            cpu.flush_epoch_acked.load(Ordering::Acquire),
            10,
            "catch-up must only ack the epoch snapshotted strictly before flush_local"
        );
        assert!(!cpu.flush_needed.load(Ordering::Acquire));

        // Follow-up NMI sees `acked (10) < epoch (11)` even with `flush_needed == false`,
        // flushes once more, acks 11, and then returns to the fast path.
        assert!(handle_vcpu_with_epoch(&epoch, &cpu, || {
            flushes += 1;
        }));
        assert_eq!(flushes, 4);
        assert_eq!(handle_swap_count(), 4);
        assert_eq!(cpu.flush_epoch_acked.load(Ordering::Acquire), 11);

        assert!(!handle_vcpu_with_epoch(&epoch, &cpu, || {
            flushes += 1;
        }));
        assert_eq!(flushes, 4);
        assert_eq!(handle_swap_count(), 4);
    }

    #[test]
    fn handle_cross_thread_publication_for_flag_only_and_epoch_catch_up_paths() {
        #[cfg(miri)]
        const MAX_WAIT_YIELDS: usize = 20_000;
        #[cfg(not(miri))]
        const MAX_WAIT_YIELDS: usize = 10_000_000;

        // Part 1: Pure pending-flag (`epoch == 0`, `flush_needed` Release -> AcqRel) publishes
        // non-atomic payload race-free across threads without epoch catch-up.
        {
            const EXPECTED_FLAG_PTE: u64 = 0x0000_0002_3456_7007;
            let epoch = AtomicU64::new(0);
            let cpu = Vcpu::new();
            let payload = SharedPayload(UnsafeCell::new(0));
            let start = Rendezvous::new();

            let epoch_ref = &epoch;
            let cpu_ref = &cpu;
            let payload_ref = &payload;
            let start_ref = &start;

            std::thread::scope(|scope| {
                let mut prod_abort = AbortOnDrop::new(start_ref);
                let consumer = scope.spawn(move || {
                    let mut cons_abort = AbortOnDrop::new(start_ref);
                    assert!(start_ref.arrive_and_wait(2));
                    cons_abort.disarm();

                    let mut seen = None;
                    let mut yields = 0usize;
                    while seen.is_none() {
                        handle_vcpu_with_epoch(epoch_ref, cpu_ref, || {
                            // SAFETY: `flush_needed.swap(false, AcqRel)` synchronized-with the
                            // producer's `flush_needed.store(true, Release)`.
                            seen = Some(unsafe { payload_ref.0.get().read() });
                        });
                        if seen.is_none() {
                            yields += 1;
                            assert!(yields < MAX_WAIT_YIELDS, "timed out waiting on flag path");
                            std::thread::yield_now();
                        }
                    }
                    assert_eq!(seen, Some(EXPECTED_FLAG_PTE));
                    reset_handle_swap_count();
                    assert!(!handle_vcpu_with_epoch(epoch_ref, cpu_ref, || {
                        panic!("post-flag handle must take fast path");
                    }));
                    assert_eq!(handle_swap_count(), 0);
                });

                assert!(start_ref.arrive_and_wait(2));
                prod_abort.disarm();

                // SAFETY: Consumer does not read `payload` until `flush_needed == true` is
                // observed via `AcqRel`.
                unsafe {
                    payload_ref.0.get().write(EXPECTED_FLAG_PTE);
                }
                cpu_ref.flush_needed.store(true, Ordering::Release);

                consumer.join().expect("flag-path consumer must not panic");
            });

            assert!(!cpu.flush_needed.load(Ordering::Acquire));
            assert!(cpu.is_active());
        }

        // Part 2: Pure epoch catch-up (`flush_needed == false`, `epoch` SeqCst -> Acquire)
        // publishes non-atomic payload race-free across threads and returns to the fast path.
        {
            const EXPECTED_EPOCH_PTE: u64 = 0x0000_0003_4567_8007;
            let epoch = AtomicU64::new(0);
            let cpu = Vcpu::new();
            let payload = SharedPayload(UnsafeCell::new(0));
            let start = Rendezvous::new();

            let epoch_ref = &epoch;
            let cpu_ref = &cpu;
            let payload_ref = &payload;
            let start_ref = &start;

            std::thread::scope(|scope| {
                let mut prod_abort = AbortOnDrop::new(start_ref);
                let consumer = scope.spawn(move || {
                    let mut cons_abort = AbortOnDrop::new(start_ref);
                    assert!(start_ref.arrive_and_wait(2));
                    cons_abort.disarm();

                    let mut seen = None;
                    let mut yields = 0usize;
                    while seen.is_none() {
                        handle_vcpu_with_epoch(epoch_ref, cpu_ref, || {
                            // SAFETY: `epoch.load(Acquire)` synchronized-with `bump_epoch`
                            // (`SeqCst`) strictly after the producer's payload write.
                            seen = Some(unsafe { payload_ref.0.get().read() });
                        });
                        if seen.is_none() {
                            yields += 1;
                            assert!(
                                yields < MAX_WAIT_YIELDS,
                                "timed out waiting on epoch catch-up path"
                            );
                            std::thread::yield_now();
                        }
                    }
                    assert_eq!(seen, Some(EXPECTED_EPOCH_PTE));
                    assert_eq!(cpu_ref.flush_epoch_acked.load(Ordering::Acquire), 1);
                    reset_handle_swap_count();
                    assert!(!handle_vcpu_with_epoch(epoch_ref, cpu_ref, || {
                        panic!("post-catch-up handle must take fast path");
                    }));
                    assert_eq!(handle_swap_count(), 0);
                });

                assert!(start_ref.arrive_and_wait(2));
                prod_abort.disarm();

                // SAFETY: Consumer does not read `payload` until `epoch.load(Acquire)` observes 1.
                unsafe {
                    payload_ref.0.get().write(EXPECTED_EPOCH_PTE);
                }
                assert_eq!(bump_epoch(epoch_ref), 1);

                consumer
                    .join()
                    .expect("epoch-catch-up consumer must not panic");
            });

            assert!(!cpu.flush_needed.load(Ordering::Acquire));
            assert_eq!(cpu.flush_epoch_acked.load(Ordering::Acquire), 1);
            assert!(cpu.is_active());
        }
    }
}
