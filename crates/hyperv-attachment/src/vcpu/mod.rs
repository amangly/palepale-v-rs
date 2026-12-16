//! Per-vCPU state table and lock-free `GS`-based current processor lookup.
//!
//! Reference sources:
//! - `reference-hyper-reV/hyperv-attachment/src/vcpu/vcpu.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/vcpu/vcpu.cpp`
//!
//! # Concurrency & NMI Contract
//!
//! - [`init`] allocates the fixed per-vCPU table once from the attachment slab allocator and
//!   publishes both the table and `BootInfo::curr_cpu_id_gs_off` via `Release`/`Acquire`.
//!   [`init`] is **not** NMI-safe because allocation acquires allocator locks.
//! - Once [`init`] succeeds, the table is immutable in length and location for the attachment's
//!   lifetime (`'static`). Every post-init query and iteration helper ([`is_initialized`],
//!   [`gs_offset`], [`count`], [`as_slice`], [`get`], [`try_get`], [`curr_id`], [`is_bsp`],
//!   [`is_bsp_id`], [`curr`], [`try_curr`], [`foreach`], [`foreach_except`], [`foreach_but_self`])
//!   performs **zero** lock acquisitions and **zero** allocations, making them NMI-safe.

use crate::sync::{SlabVec, SyncCell};
use core::mem::{align_of, offset_of, size_of};
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use shared::boot_info::BootInfo;

/// Logical processor index of the bootstrap processor (BSP).
pub const BSP_ID: usize = 0;

const STATE_UNINIT: u8 = 0;
const STATE_INITING: u8 = 1;
const STATE_READY: u8 = 2;

const UNINIT_PANIC_MSG: &str = "vcpu subsystem not initialized";

#[cfg(not(all(target_arch = "x86_64", not(miri))))]
const GS_UNSUPPORTED_MSG: &str =
    "read_gs_u32 requires x86_64 hardware and is unavailable under Miri";

static INIT_STATE: AtomicU8 = AtomicU8::new(STATE_UNINIT);
static CURR_CPU_ID_GS_OFF: AtomicU32 = AtomicU32::new(0);
static VCPUS: SyncCell<SlabVec<Vcpu>> = SyncCell::new(SlabVec::new());

/// Errors returned by [`init`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitError {
    /// `BootInfo::cpu_count` was zero.
    InvalidCpuCount,
    /// The vCPU table was already initialized.
    AlreadyInitialized,
    /// The slab/page allocator could not allocate storage for `BootInfo::cpu_count` entries.
    AllocationFailed,
}

/// Per-vCPU runtime state stored in the static published vCPU table.
///
/// Cache-line aligned (`64` bytes) to prevent false sharing between logical processors
/// when remote vCPUs acknowledge SLAT shootdown epochs (`flush_epoch_acked`) concurrently
/// with broadcasters polling for quiescence.
///
/// Extends `struct vcpu` in `reference-hyper-reV/hyperv-attachment/src/vcpu/vcpu.hpp`
/// with monotonic per-vCPU shootdown epoch acknowledgement and first-VMEXIT activity tracking.
#[repr(C, align(64))]
#[derive(Debug)]
pub struct Vcpu {
    /// Highest SLAT flush epoch acknowledged by this vCPU after completing a local SLAT flush.
    ///
    /// Located at offset `0` of the 64-byte-aligned `Vcpu` struct so the atomic itself is
    /// cache-line aligned and isolated from adjacent logical processors.
    pub flush_epoch_acked: AtomicU64,
    /// Pending SLAT cache-flush flag set by broadcasters and cleared lock-free in NMI context.
    pub flush_needed: AtomicBool,
    /// Whether this logical processor has entered Ring -1 at least once (via VMEXIT or shootdown).
    ///
    /// Starts `false` at [`init`] so disabled, offline, or parked logical processors that never
    /// enter VMX/SVM do not stall [`crate::slat::hook::cache::flush_all`] or pin
    /// [`crate::slat::hook::cache::min_acked_epoch`] at `0`.
    pub active: AtomicBool,
    /// Number of consecutive `AlreadyExecutable` local-flush retries attempted in `SHADOW` on this
    /// logical processor for `(split_retry_rip, split_retry_gpa, split_retry_epoch)`.
    ///
    /// Accessed exclusively by the owning logical processor outside NMI context to bound local
    /// stale-TLB retries without cross-vCPU contention or NMI reentrancy hazards.
    pub(crate) split_retry_count: AtomicU8,
    /// Guest `RIP` of the last `AlreadyExecutable` `SHADOW` retry recorded on this logical processor.
    pub(crate) split_retry_rip: AtomicU64,
    /// 4 KiB-aligned faulting GPA of the last `AlreadyExecutable` `SHADOW` retry on this processor.
    pub(crate) split_retry_gpa: AtomicU64,
    /// Global SLAT flush epoch observed when `split_retry_count` was recorded on this processor.
    pub(crate) split_retry_epoch: AtomicU64,
}

const _: () = {
    assert!(size_of::<Vcpu>() == 64);
    assert!(align_of::<Vcpu>() == 64);
    assert!(offset_of!(Vcpu, flush_epoch_acked) == 0);
    assert!(offset_of!(Vcpu, flush_needed) == 8);
    assert!(offset_of!(Vcpu, active) == 9);
    assert!(offset_of!(Vcpu, split_retry_count) == 10);
    assert!(offset_of!(Vcpu, split_retry_rip) == 16);
    assert!(offset_of!(Vcpu, split_retry_gpa) == 24);
    assert!(offset_of!(Vcpu, split_retry_epoch) == 32);
};

impl Vcpu {
    /// Create a per-vCPU entry with `flush_epoch_acked == 0`, `flush_needed == false`,
    /// `active == false`, and cleared split-retry tracking.
    pub const fn new() -> Self {
        Self {
            flush_epoch_acked: AtomicU64::new(0),
            flush_needed: AtomicBool::new(false),
            active: AtomicBool::new(false),
            split_retry_count: AtomicU8::new(0),
            split_retry_rip: AtomicU64::new(0),
            split_retry_gpa: AtomicU64::new(0),
            split_retry_epoch: AtomicU64::new(0),
        }
    }

    /// Records a bounded `AlreadyExecutable` `SHADOW` local-flush retry attempt on this vCPU for
    /// `(rip, page_gpa)` at shootdown `epoch`, returning `true` iff the attempt is within
    /// `max_retries` (allowing a local `SHADOW` flush + stay-in-`SHADOW` retry).
    ///
    /// Once `max_retries` attempts have been consumed for the same `(rip, page_gpa, epoch)`,
    /// returns `false` and leaves the saturated state intact so further repeats continue falling
    /// back to `HYPERV` without oscillating. A different `(rip, page_gpa)`, a newer global
    /// shootdown `epoch`, or an explicit [`Self::clear_split_retry`] grants a fresh retry budget.
    ///
    /// Lock-free and allocation-free; accessed exclusively by the owning logical processor outside
    /// NMI context.
    #[must_use]
    #[inline]
    pub(crate) fn try_consume_split_retry(
        &self,
        rip: u64,
        page_gpa: u64,
        epoch: u64,
        max_retries: u8,
    ) -> bool {
        if max_retries == 0 {
            return false;
        }
        let count = self.split_retry_count.load(Ordering::Relaxed);
        if count > 0
            && self.split_retry_rip.load(Ordering::Relaxed) == rip
            && self.split_retry_gpa.load(Ordering::Relaxed) == page_gpa
            && self.split_retry_epoch.load(Ordering::Relaxed) == epoch
        {
            if count >= max_retries {
                return false;
            }
            self.split_retry_count.store(count + 1, Ordering::Relaxed);
            return true;
        }
        self.split_retry_rip.store(rip, Ordering::Relaxed);
        self.split_retry_gpa.store(page_gpa, Ordering::Relaxed);
        self.split_retry_epoch.store(epoch, Ordering::Relaxed);
        self.split_retry_count.store(1, Ordering::Relaxed);
        true
    }

    /// Clears this vCPU's `AlreadyExecutable` retry state if non-zero (fast-paths with a single
    /// read-only `Relaxed` load when already `0` to avoid unnecessary cache-line dirtying).
    ///
    /// Lock-free and allocation-free; accessed exclusively by the owning logical processor outside
    /// NMI context.
    #[inline]
    pub(crate) fn clear_split_retry(&self) {
        if self.split_retry_count.load(Ordering::Relaxed) != 0 {
            self.split_retry_count.store(0, Ordering::Relaxed);
        }
    }

    /// Marks this vCPU as active in Ring -1, returning `true` iff this call transitioned
    /// `active` from `false` to `true`.
    ///
    /// Fast-paths with a single read-only `Ordering::Relaxed` load once active so hot VMEXIT
    /// paths avoid cache-line dirtying; transitions `false -> true` with `Ordering::SeqCst` to
    /// pair with [`crate::slat::hook::cache::flush_all`]'s `SeqCst` epoch/flag barrier.
    /// Lock-free, allocation-free, and NMI-safe.
    #[inline]
    pub fn mark_active(&self) -> bool {
        if self.active.load(Ordering::Relaxed) {
            return false;
        }
        !self.active.swap(true, Ordering::SeqCst)
    }

    /// Returns whether this vCPU has entered Ring -1 at least once (`Ordering::Acquire`).
    ///
    /// Lock-free, allocation-free, and NMI-safe.
    #[must_use]
    #[inline]
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }
}

impl Default for Vcpu {
    fn default() -> Self {
        Self::new()
    }
}

struct InitResetGuard {
    armed: bool,
}

impl Drop for InitResetGuard {
    fn drop(&mut self) {
        if self.armed {
            INIT_STATE.store(STATE_UNINIT, Ordering::Release);
        }
    }
}

/// Initialize the static per-vCPU table and `GS` CPU-ID offset from `bi`.
///
/// Allocates `bi.cpu_count` [`Vcpu`] entries once from the attachment slab allocator, initializes
/// every `flush_needed` flag to `false`, and publishes the table and `bi.curr_cpu_id_gs_off` via
/// `Release`/`Acquire`.
///
/// Initialization is transactional on failure, with explicit error precedence:
/// 1. `bi.cpu_count == 0` is validated first and returns `Err(InitError::InvalidCpuCount)` both
///    before and after initialization, without touching `INIT_STATE` or published state.
/// 2. Otherwise, calls after a successful initialization return
///    `Err(InitError::AlreadyInitialized)` without allocating or modifying the published table or
///    `GS` offset.
/// 3. Otherwise, allocation failure returns `Err(InitError::AllocationFailed)` and rolls back
///    `INIT_STATE` to uninitialized so a subsequent call (for example after freeing pages or heap
///    setup) can succeed.
///
/// Not NMI-safe (allocates via [`crate::mem::alloc::slab`]).
pub fn init(bi: &BootInfo) -> Result<(), InitError> {
    if bi.cpu_count == 0 {
        return Err(InitError::InvalidCpuCount);
    }

    loop {
        match INIT_STATE.compare_exchange(
            STATE_UNINIT,
            STATE_INITING,
            Ordering::Acquire,
            Ordering::Acquire,
        ) {
            Ok(_) => break,
            Err(STATE_READY) => return Err(InitError::AlreadyInitialized),
            Err(_) => core::hint::spin_loop(),
        }
    }

    let mut reset = InitResetGuard { armed: true };

    let mut storage =
        SlabVec::<Vcpu>::with_capacity(bi.cpu_count).ok_or(InitError::AllocationFailed)?;
    for _ in 0..bi.cpu_count {
        if storage.try_push(Vcpu::new()).is_err() {
            return Err(InitError::AllocationFailed);
        }
    }

    CURR_CPU_ID_GS_OFF.store(bi.curr_cpu_id_gs_off, Ordering::Relaxed);
    // SAFETY:
    // - Holding `STATE_INITING` grants exclusive write access to `VCPUS`.
    // - `VCPUS` holds an empty `SlabVec::new()` (capacity 0, no backing allocation to leak).
    // - No reader dereferences `VCPUS` until `STATE_READY` is published with `Ordering::Release`.
    unsafe {
        VCPUS.get().write(storage);
    }

    INIT_STATE.store(STATE_READY, Ordering::Release);
    reset.armed = false;
    Ok(())
}

/// Return whether [`init`] has completed and published the vCPU table.
///
/// Lock-free, allocation-free, and NMI-safe.
#[inline]
pub fn is_initialized() -> bool {
    INIT_STATE.load(Ordering::Acquire) == STATE_READY
}

/// Return the published `GS` offset configured by [`init`], or `None` before initialization.
///
/// Lock-free, allocation-free, and NMI-safe.
#[inline]
pub fn gs_offset() -> Option<u32> {
    if !is_initialized() {
        return None;
    }
    Some(CURR_CPU_ID_GS_OFF.load(Ordering::Relaxed))
}

/// Return the published immutable slice of per-vCPU entries, or `&[]` before [`init`].
///
/// Lock-free, allocation-free, and NMI-safe.
#[inline]
pub fn as_slice() -> &'static [Vcpu] {
    if !is_initialized() {
        return &[];
    }
    // SAFETY:
    // - `is_initialized()` observed `STATE_READY` with `Ordering::Acquire`, establishing
    //   happens-before with `init`'s `VCPUS.get().write(storage)` and `Ordering::Release` store.
    // - Once published, `VCPUS` is never resized, moved, or deallocated during attachment
    //   execution (and in tests only reset under an explicit unsafe quiescence contract).
    // - Per-entry mutation occurs solely through `Vcpu::{flush_epoch_acked, flush_needed, active,
    //   split_retry_count, split_retry_rip, split_retry_gpa, split_retry_epoch}` atomics.
    unsafe {
        let storage: &'static SlabVec<Vcpu> = &*VCPUS.get();
        storage.as_slice()
    }
}

/// Return the number of initialized vCPUs (`0` before [`init`]).
///
/// Lock-free, allocation-free, and NMI-safe.
#[inline]
pub fn count() -> usize {
    as_slice().len()
}

/// Read a 32-bit unsigned integer from `gs:[offset]`.
///
/// Mirrors MSVC `__readgsdword(offset)` (`mov {out:e}, dword ptr gs:[{off:r}]`).
/// Lock-free, allocation-free, and NMI-safe.
///
/// # Safety
/// - **Fail-closed path (non-`x86_64` or Miri):** Deterministically panics with
///   `GS_UNSUPPORTED_MSG` without executing hardware assembly or fabricating a value; no `GS`
///   hardware preconditions apply on this path.
/// - **Native `x86_64` hardware load path (`#[cfg(all(target_arch = "x86_64", not(miri)))]`):**
///   - The current execution context must have an active, valid `GS` segment base that remains
///     stable across the load, and `gs:[offset..offset + 4]` must map live, readable, initialized
///     4-byte memory.
///   - No concurrent write may race with this 32-bit load.
///   - Execution must not concurrently migrate across CPUs/threads or change the `GS` base in a
///     way that invalidates the mapping or observed word.
#[inline]
unsafe fn read_gs_u32(offset: u32) -> u32 {
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    {
        let off = offset as usize;
        let out: u32;
        // SAFETY: Caller guarantees an active stable `GS` base where `gs:[off..off + 4]` maps
        // live, readable, initialized memory with no concurrent writes or invalidating migration.
        // `off` is zero-extended to 64 bits; `mov` zero-extends the 32-bit load into `out`
        // without touching flags or stack.
        unsafe {
            core::arch::asm!(
                "mov {out:e}, dword ptr gs:[{off:r}]",
                off = in(reg) off,
                out = lateout(reg) out,
                options(nostack, readonly, preserves_flags),
            );
        }
        out
    }
    #[cfg(not(all(target_arch = "x86_64", not(miri))))]
    {
        let _ = offset;
        panic!("{GS_UNSUPPORTED_MSG}")
    }
}

/// Return the current logical processor ID by reading `dword ptr gs:[curr_cpu_id_gs_off]`.
///
/// Panics before touching `GS` if [`init`] has not succeeded.
/// Lock-free, allocation-free, and NMI-safe.
///
/// # Safety
/// - **Fail-closed paths (no hardware `GS` load is executed):**
///   - If [`init`] has not succeeded (`!is_initialized()`), this function deterministically panics
///     (`"vcpu subsystem not initialized"`) before touching `GS`; no `GS` preconditions apply.
///   - If initialized on non-`x86_64` or under Miri, this function deterministically panics with
///     `GS_UNSUPPORTED_MSG` without executing hardware assembly.
/// - **Initialized native `x86_64` hardware load path (`is_initialized()` and
///   `#[cfg(all(target_arch = "x86_64", not(miri)))]`):**
///   - The active `GS` segment base must be valid and remain stable across the load, with
///     `gs:[off..off + 4]` (for the `BootInfo::curr_cpu_id_gs_off` published by [`init`]) mapping
///     live, readable, initialized 4-byte memory holding the current logical CPU ID.
///   - No concurrent write may race with this 32-bit `GS` load.
///   - Execution must not concurrently migrate across CPUs/threads or change the `GS` base in a
///     way that invalidates the mapping or observed logical CPU ID.
#[inline]
pub unsafe fn curr_id() -> usize {
    let offset = gs_offset().expect(UNINIT_PANIC_MSG);
    // SAFETY: Caller upholds `read_gs_u32`'s fail-closed or native `x86_64` `GS` hardware contract
    // for the published `curr_cpu_id_gs_off`.
    unsafe { read_gs_u32(offset) as usize }
}

/// Return whether logical processor index `id` is the bootstrap processor (`0`).
///
/// Lock-free, allocation-free, and NMI-safe.
#[inline]
pub const fn is_bsp_id(id: usize) -> bool {
    id == BSP_ID
}

/// Return whether the current logical processor is the bootstrap processor (`curr_id() == 0`).
///
/// Panics before touching `GS` if [`init`] has not succeeded.
/// Lock-free, allocation-free, and NMI-safe.
///
/// # Safety
/// Same separated fail-closed / initialized native `x86_64` `GS` hardware contract as [`curr_id`].
#[inline]
pub unsafe fn is_bsp() -> bool {
    // SAFETY: Caller upholds the `curr_id` fail-closed / `GS` hardware contract.
    is_bsp_id(unsafe { curr_id() })
}

/// Return a shared reference to vCPU entry `id`, or `None` if uninitialized or out of bounds.
///
/// Lock-free, allocation-free, and NMI-safe.
#[inline]
pub fn try_get(id: usize) -> Option<&'static Vcpu> {
    as_slice().get(id)
}

/// Return a shared reference to vCPU entry `id`.
///
/// Panics if [`init`] has not succeeded or `id >= count()`.
/// Lock-free, allocation-free, and NMI-safe.
#[inline]
pub fn get(id: usize) -> &'static Vcpu {
    &as_slice()[id]
}

/// Return a shared reference to the current logical processor's [`Vcpu`] entry, or `None` if the
/// ID read from `GS` is `>= count()`.
///
/// Panics before touching `GS` if [`init`] has not succeeded.
/// Lock-free, allocation-free, and NMI-safe.
///
/// # Safety
/// Same separated fail-closed / initialized native `x86_64` `GS` hardware contract as [`curr_id`].
#[inline]
pub unsafe fn try_curr() -> Option<&'static Vcpu> {
    // SAFETY: Caller upholds the `curr_id` fail-closed / `GS` hardware contract.
    try_get(unsafe { curr_id() })
}

/// Return a shared reference to the current logical processor's [`Vcpu`] entry.
///
/// Panics before touching `GS` if [`init`] has not succeeded, or if `curr_id() >= count()`.
/// Lock-free, allocation-free, and NMI-safe.
///
/// # Safety
/// Same separated fail-closed / initialized native `x86_64` `GS` hardware contract as [`curr_id`].
#[inline]
pub unsafe fn curr() -> &'static Vcpu {
    // SAFETY: Caller upholds the `curr_id` fail-closed / `GS` hardware contract.
    get(unsafe { curr_id() })
}

/// Marks the current logical processor's [`Vcpu`] entry as active if `curr_id() < count()`,
/// returning `true` iff this call transitioned `active` from `false` to `true`.
///
/// Panics before touching `GS` if [`init`] has not succeeded.
/// Lock-free, allocation-free, and NMI-safe.
///
/// # Safety
/// Same separated fail-closed / initialized native `x86_64` `GS` hardware contract as [`curr_id`].
#[inline]
pub unsafe fn mark_curr_active() -> bool {
    // SAFETY: Caller upholds the `curr_id` fail-closed / `GS` hardware contract.
    match unsafe { try_curr() } {
        Some(cpu) => cpu.mark_active(),
        None => false,
    }
}

/// Invoke `f(vcpu, id)` for every initialized vCPU in ascending order `0..count()`.
///
/// Lock-free, allocation-free, and NMI-safe (provided `f` is).
#[inline]
pub fn foreach<F>(mut f: F)
where
    F: FnMut(&'static Vcpu, usize),
{
    for (id, cpu) in as_slice().iter().enumerate() {
        f(cpu, id);
    }
}

/// Invoke `f(vcpu, id)` for every initialized vCPU in ascending order `0..count()` except
/// `id == self_id`.
///
/// Mirrors the loop body of `vcpu::foreach_but_self`: if `self_id >= count()`, every entry in
/// `0..count()` is visited.
/// Lock-free, allocation-free, and NMI-safe (provided `f` is).
#[inline]
pub fn foreach_except<F>(self_id: usize, mut f: F)
where
    F: FnMut(&'static Vcpu, usize),
{
    for (id, cpu) in as_slice().iter().enumerate() {
        if id == self_id {
            continue;
        }
        f(cpu, id);
    }
}

/// Read `curr_id()` once and invoke `f(vcpu, id)` for every other initialized vCPU in ascending
/// order `0..count()`.
///
/// Panics before touching `GS` if [`init`] has not succeeded.
/// Lock-free, allocation-free, and NMI-safe (provided `f` is).
///
/// # Safety
/// Same separated fail-closed / initialized native `x86_64` `GS` hardware contract as [`curr_id`].
#[inline]
pub unsafe fn foreach_but_self<F>(f: F)
where
    F: FnMut(&'static Vcpu, usize),
{
    // SAFETY: Caller upholds the `curr_id` fail-closed / `GS` hardware contract.
    let self_id = unsafe { curr_id() };
    foreach_except(self_id, f);
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::mem::alloc::page::test_support::with_reserved;

    /// Reset global `vcpu` state and release its `SlabVec` backing to the active slab allocator.
    ///
    /// Replaces and drops `VCPUS` storage and clears `CURR_CPU_ID_GS_OFF` strictly before
    /// publishing `STATE_UNINIT` with `Ordering::Release`.
    ///
    /// # Safety
    /// - Caller must guarantee complete quiescence: no other thread may concurrently read,
    ///   initialize, or reset global `vcpu` state.
    /// - No `&'static Vcpu` or `&'static [Vcpu]` reference obtained from a previous [`init`] may
    ///   remain live or be dereferenced after this call.
    /// - If `VCPUS` holds a backing allocation, the page/slab allocator arena backing it must
    ///   still be active so dropping the previous `SlabVec<Vcpu>` can legally call `slab::free`.
    pub unsafe fn reset_for_test() {
        // SAFETY: Caller guarantees full quiescence and no live references to `VCPUS`; replacing
        // with `SlabVec::new()` returns ownership of any prior allocation while the arena is live.
        let old = unsafe { core::ptr::replace(VCPUS.get(), SlabVec::new()) };
        drop(old);
        CURR_CPU_ID_GS_OFF.store(0, Ordering::Relaxed);
        crate::slat::hook::cache::reset_epoch_for_test();
        INIT_STATE.store(STATE_UNINIT, Ordering::Release);
    }

    struct ResetGuard;
    impl Drop for ResetGuard {
        fn drop(&mut self) {
            // SAFETY: `with_vcpu_heap_reserved` enforces clean entry and caller
            // quiescence/no-escape, and this guard drops strictly before `with_reserved`'s arena
            // teardown.
            unsafe {
                reset_for_test();
            }
        }
    }

    /// Run `f` with a fresh serialized heap (`reserved` unavailable pages) and clean `vcpu`
    /// global state, resetting `vcpu` before heap teardown (including on unwind).
    ///
    /// # Safety
    /// - All safety requirements of [`crate::mem::alloc::page::test_support::with_reserved`].
    /// - Global `vcpu` state must already be clean and uninitialized on entry
    ///   (`INIT_STATE == STATE_UNINIT`, `CURR_CPU_ID_GS_OFF == 0`, and empty `VCPUS` with
    ///   `len == 0 && capacity == 0`).
    /// - No code outside `with_vcpu_heap` / `with_vcpu_heap_reserved` may concurrently access or
    ///   initialize global `vcpu` state during this test.
    /// - No `&'static Vcpu` or `&'static [Vcpu]` reference derived from `vcpu` may escape `f`,
    ///   whether `f` returns normally or unwinds.
    /// - All worker threads spawned by `f` that access `vcpu` must be joined before `f` exits,
    ///   even on unwind (for example, via `std::thread::scope`).
    pub unsafe fn with_vcpu_heap_reserved(reserved: usize, f: impl FnOnce()) {
        // SAFETY: Caller upholds allocator and `vcpu` clean-entry/quiescence/no-escape/thread-join
        // contracts; clean-entry assertions run under `with_reserved`'s serialized arena strictly
        // before arming `ResetGuard`, and `ResetGuard` drops strictly before arena teardown.
        unsafe {
            with_reserved(reserved, || {
                assert_eq!(
                    INIT_STATE.load(Ordering::Acquire),
                    STATE_UNINIT,
                    "vcpu INIT_STATE must be uninitialized on fixture entry"
                );
                assert_eq!(
                    CURR_CPU_ID_GS_OFF.load(Ordering::Relaxed),
                    0,
                    "vcpu GS offset must be cleared on fixture entry"
                );
                // SAFETY: Caller guarantees quiescence and `INIT_STATE == STATE_UNINIT` above.
                let (len, cap) = {
                    let storage = &*VCPUS.get();
                    (storage.len(), storage.capacity())
                };
                assert_eq!(
                    (len, cap),
                    (0, 0),
                    "vcpu storage must be empty on fixture entry"
                );
                let _reset = ResetGuard;
                f();
            });
        }
    }

    /// Run `f` with a fresh serialized 32 MiB heap (0 reserved pages) and clean `vcpu` state.
    ///
    /// # Safety
    /// Same clean-entry, quiescence, non-escape, and thread-join requirements as
    /// [`with_vcpu_heap_reserved`].
    pub unsafe fn with_vcpu_heap(f: impl FnOnce()) {
        // SAFETY: Caller upholds all `with_vcpu_heap_reserved` requirements.
        unsafe {
            with_vcpu_heap_reserved(0, f);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        arch::defs::PAGE_SIZE,
        mem::alloc::{page, slab},
    };
    use core::sync::atomic::AtomicUsize;
    use shared::heap::HVA_HEAP_PAGE_COUNT;
    use test_support::{with_vcpu_heap, with_vcpu_heap_reserved};

    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}

    fn panic_message(payload: &(dyn core::any::Any + Send)) -> &str {
        payload
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| {
                payload
                    .downcast_ref::<std::string::String>()
                    .map(|s| s.as_str())
            })
            .unwrap_or("")
    }

    struct SetRelaxedOnDrop<'a>(&'a AtomicBool);
    impl Drop for SetRelaxedOnDrop<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    struct HeldPages(std::vec::Vec<core::ptr::NonNull<u8>>);
    impl HeldPages {
        fn drain_all() -> Self {
            let mut pages = std::vec::Vec::new();
            while let Some(p) = page::alloc(1) {
                pages.push(p);
            }
            Self(pages)
        }
    }
    impl Drop for HeldPages {
        fn drop(&mut self) {
            for p in self.0.drain(..) {
                // SAFETY: Every pointer in `self.0` is an exclusively owned 1-page allocation
                // obtained from `page::alloc(1)` in the active arena, freed before teardown.
                unsafe {
                    page::free(p.as_ptr(), 1);
                }
            }
        }
    }

    struct HeldSlabSlots(std::vec::Vec<core::ptr::NonNull<u8>>);
    impl HeldSlabSlots {
        fn drain_all_buckets() -> Self {
            let mut slots = std::vec::Vec::new();
            for size in slab::SIZE_CLASSES {
                while let Some(p) = slab::alloc(size) {
                    slots.push(p);
                }
            }
            Self(slots)
        }
    }
    impl Drop for HeldSlabSlots {
        fn drop(&mut self) {
            for p in self.0.drain(..) {
                // SAFETY: Every pointer in `self.0` is an exclusively owned slab slot obtained
                // from `slab::alloc` in the active arena, freed before arena teardown.
                unsafe {
                    slab::free(p.as_ptr());
                }
            }
        }
    }

    #[test]
    fn vcpu_type_defaults_layout_and_send_sync_traits() {
        assert_send::<Vcpu>();
        assert_sync::<Vcpu>();
        assert_eq!(core::mem::size_of::<Vcpu>(), 64);
        assert_eq!(core::mem::align_of::<Vcpu>(), 64);
        assert_eq!(core::mem::offset_of!(Vcpu, flush_epoch_acked), 0);
        assert_eq!(core::mem::offset_of!(Vcpu, flush_needed), 8);
        assert_eq!(core::mem::offset_of!(Vcpu, active), 9);
        assert_eq!(core::mem::offset_of!(Vcpu, split_retry_count), 10);
        assert_eq!(core::mem::offset_of!(Vcpu, split_retry_rip), 16);
        assert_eq!(core::mem::offset_of!(Vcpu, split_retry_gpa), 24);
        assert_eq!(core::mem::offset_of!(Vcpu, split_retry_epoch), 32);
        assert_eq!(BSP_ID, 0);
        assert!(is_bsp_id(0));
        assert!(!is_bsp_id(1));
        assert!(!is_bsp_id(usize::MAX));

        let a = Vcpu::new();
        let b = Vcpu::default();
        assert_eq!(a.flush_epoch_acked.load(Ordering::Acquire), 0);
        assert_eq!(b.flush_epoch_acked.load(Ordering::Acquire), 0);
        assert!(!a.flush_needed.load(Ordering::Acquire));
        assert!(!b.flush_needed.load(Ordering::Acquire));
        assert!(!a.active.load(Ordering::Acquire));
        assert!(!b.active.load(Ordering::Acquire));
        assert_eq!(a.split_retry_count.load(Ordering::Relaxed), 0);
        assert_eq!(b.split_retry_count.load(Ordering::Relaxed), 0);
        assert_eq!(a.split_retry_rip.load(Ordering::Relaxed), 0);
        assert_eq!(a.split_retry_gpa.load(Ordering::Relaxed), 0);
        assert_eq!(a.split_retry_epoch.load(Ordering::Relaxed), 0);
        assert!(!a.is_active());
        assert!(!b.is_active());

        // Bounded per-vCPU split-retry tracker: zero-limit fails closed; single retry saturates
        // without oscillating; new rip/gpa/epoch or explicit clear restores budget; peer vCPU
        // remains completely independent.
        assert!(!a.try_consume_split_retry(0x1000_0FF1, 0, 0, 0));
        assert_eq!(a.split_retry_count.load(Ordering::Relaxed), 0);
        assert!(a.try_consume_split_retry(0x1000_0FF1, 0, 0, 1));
        assert!(!a.try_consume_split_retry(0x1000_0FF1, 0, 0, 1));
        assert!(!a.try_consume_split_retry(0x1000_0FF1, 0, 0, 1));
        // Peer `b` is unaffected by `a`'s retry saturation.
        assert!(b.try_consume_split_retry(0x1000_0FF1, 0, 0, 1));
        assert!(!b.try_consume_split_retry(0x1000_0FF1, 0, 0, 1));
        // Different RIP, different GPA, or newer epoch grants a fresh bounded retry.
        assert!(a.try_consume_split_retry(0x1000_0FF2, 0, 0, 1));
        assert!(!a.try_consume_split_retry(0x1000_0FF2, 0, 0, 1));
        assert!(a.try_consume_split_retry(0x1000_0FF2, 0x2000, 0, 1));
        assert!(!a.try_consume_split_retry(0x1000_0FF2, 0x2000, 0, 1));
        assert!(a.try_consume_split_retry(0x1000_0FF2, 0x2000, 1, 2));
        assert!(a.try_consume_split_retry(0x1000_0FF2, 0x2000, 1, 2));
        assert!(!a.try_consume_split_retry(0x1000_0FF2, 0x2000, 1, 2));
        // Explicit clear restores budget on the same tuple.
        a.clear_split_retry();
        assert_eq!(a.split_retry_count.load(Ordering::Relaxed), 0);
        a.clear_split_retry();
        assert!(a.try_consume_split_retry(0x1000_0FF2, 0x2000, 1, 1));
        assert!(!a.try_consume_split_retry(0x1000_0FF2, 0x2000, 1, 1));

        // Exact monotonic active transition: false -> true once, then stays true.
        assert!(a.mark_active());
        assert!(a.is_active());
        assert!(!a.mark_active());
        assert!(a.is_active());
        assert!(!b.is_active());

        // Exact NMI cache-flush flag transition: true -> swap(false) returns true once, then false.
        assert!(!a.flush_needed.swap(false, Ordering::AcqRel));
        a.flush_needed.store(true, Ordering::Release);
        assert!(a.flush_needed.swap(false, Ordering::AcqRel));
        assert!(!a.flush_needed.swap(false, Ordering::AcqRel));
    }

    #[test]
    fn uninitialized_state_queries_and_fail_closed_access() {
        let run = || {
            assert!(!is_initialized());
            assert_eq!(gs_offset(), None);
            assert_eq!(count(), 0);
            assert!(as_slice().is_empty());
            assert!(try_get(0).is_none());
            assert!(try_get(usize::MAX).is_none());

            let mut visits = 0usize;
            foreach(|_, _| visits += 1);
            foreach_except(0, |_, _| visits += 1);
            foreach_except(7, |_, _| visits += 1);
            assert_eq!(visits, 0);

            assert!(
                std::panic::catch_unwind(|| {
                    let _ = get(0);
                })
                .is_err()
            );

            let assert_uninit_panic = |res: std::thread::Result<()>| {
                let err = res.expect_err("expected uninitialized panic");
                let msg = panic_message(err.as_ref());
                assert_eq!(msg, UNINIT_PANIC_MSG, "unexpected panic message: {msg}");
            };

            // Every GS-dependent entrypoint must fail closed before executing the GS read.
            assert_uninit_panic(std::panic::catch_unwind(|| {
                // SAFETY: Uninitialized `curr_id` panics before touching `GS`.
                unsafe {
                    let _ = curr_id();
                }
            }));
            assert_uninit_panic(std::panic::catch_unwind(|| {
                // SAFETY: Uninitialized `is_bsp` panics before touching `GS`.
                unsafe {
                    let _ = is_bsp();
                }
            }));
            assert_uninit_panic(std::panic::catch_unwind(|| {
                // SAFETY: Uninitialized `curr` panics before touching `GS`.
                unsafe {
                    let _ = curr();
                }
            }));
            assert_uninit_panic(std::panic::catch_unwind(|| {
                // SAFETY: Uninitialized `try_curr` panics before touching `GS`.
                unsafe {
                    let _ = try_curr();
                }
            }));
            assert_uninit_panic(std::panic::catch_unwind(|| {
                // SAFETY: Uninitialized `mark_curr_active` panics before touching `GS`.
                unsafe {
                    let _ = mark_curr_active();
                }
            }));
            let callback_hits = AtomicUsize::new(0);
            assert_uninit_panic(std::panic::catch_unwind(|| {
                // SAFETY: Uninitialized `foreach_but_self` panics before touching `GS`.
                unsafe {
                    foreach_but_self(|_, _| {
                        callback_hits.fetch_add(1, Ordering::Relaxed);
                    });
                }
            }));
            assert_eq!(callback_hits.load(Ordering::Relaxed), 0);
            assert!(!is_initialized());
        };
        // SAFETY: Serialized single-threaded test; no references escape and teardown resets
        // `vcpu` strictly before freeing the heap arena.
        unsafe {
            with_vcpu_heap(run);
        }
    }

    #[test]
    fn init_validation_oom_transactional_failure_and_retry() {
        let run = || {
            let zero_cpus = BootInfo {
                curr_cpu_id_gs_off: 0x184,
                cpu_count: 0,
                ..BootInfo::default()
            };
            assert_eq!(init(&zero_cpus), Err(InitError::InvalidCpuCount));
            assert!(!is_initialized());
            assert_eq!(gs_offset(), None);
            assert_eq!(count(), 0);
            assert_eq!(page::free_count(), HVA_HEAP_PAGE_COUNT);

            // Oversized CPU counts exceed slab raw-page limit and must roll back transactionally.
            for bad_count in [
                slab::MAX_RAW_PAGES * PAGE_SIZE / core::mem::size_of::<Vcpu>() + 1,
                usize::MAX,
            ] {
                let oversized = BootInfo {
                    curr_cpu_id_gs_off: 0x188,
                    cpu_count: bad_count,
                    ..BootInfo::default()
                };
                assert_eq!(init(&oversized), Err(InitError::AllocationFailed));
                assert!(!is_initialized());
                assert_eq!(gs_offset(), None);
                assert_eq!(count(), 0);
                assert_eq!(page::free_count(), HVA_HEAP_PAGE_COUNT);
            }

            // Retry with valid BootInfo must succeed cleanly.
            let valid = BootInfo {
                curr_cpu_id_gs_off: 0x184,
                cpu_count: 4,
                ..BootInfo::default()
            };
            assert_eq!(init(&valid), Ok(()));
            assert!(is_initialized());
            assert_eq!(gs_offset(), Some(0x184));
            assert_eq!(count(), 4);
            let stable_ptr = as_slice().as_ptr();
            let free_after_init = page::free_count();

            // Invalid zero-count still reports InvalidCpuCount and leaves published state intact.
            assert_eq!(init(&zero_cpus), Err(InitError::InvalidCpuCount));
            assert_eq!(gs_offset(), Some(0x184));
            assert_eq!(count(), 4);
            assert_eq!(as_slice().as_ptr(), stable_ptr);

            // Second valid init must reject without mutating state or allocating extra memory.
            let second = BootInfo {
                curr_cpu_id_gs_off: 0x240,
                cpu_count: 8,
                ..BootInfo::default()
            };
            assert_eq!(init(&second), Err(InitError::AlreadyInitialized));
            assert_eq!(gs_offset(), Some(0x184));
            assert_eq!(count(), 4);
            assert_eq!(as_slice().as_ptr(), stable_ptr);
            assert_eq!(page::free_count(), free_after_init);

            // Explicit test reset must drop storage, clear offset, and republish UNINIT cleanly.
            // SAFETY: Single-threaded quiescent test; no references to `VCPUS` remain live and the
            // arena backing `VCPUS` is still active.
            unsafe {
                test_support::reset_for_test();
            }
            assert!(!is_initialized());
            assert_eq!(gs_offset(), None);
            assert_eq!(count(), 0);
            // SAFETY: Quiescent single-threaded test immediately after `reset_for_test`.
            let (len_after_reset, cap_after_reset) = unsafe {
                let storage = &*VCPUS.get();
                (storage.len(), storage.capacity())
            };
            assert_eq!((len_after_reset, cap_after_reset), (0, 0));
            assert_eq!(init(&second), Ok(()));
            assert_eq!(gs_offset(), Some(0x240));
            assert_eq!(count(), 8);
        };
        // SAFETY: Serialized single-threaded test with clean entry; no references escape and
        // teardown resets `vcpu` strictly before freeing the heap arena.
        unsafe {
            with_vcpu_heap(run);
        }

        // Exhausted heap (0 free pages) must fail with AllocationFailed and leave state uninit.
        let oom_run = || {
            assert_eq!(page::free_count(), 0);
            let bi = BootInfo {
                curr_cpu_id_gs_off: 0x40,
                cpu_count: 4,
                ..BootInfo::default()
            };
            assert_eq!(init(&bi), Err(InitError::AllocationFailed));
            assert!(!is_initialized());
            assert_eq!(gs_offset(), None);
            assert_eq!(count(), 0);
        };
        // SAFETY: Serialized single-threaded test with zero usable pages; no references escape.
        unsafe {
            with_vcpu_heap_reserved(HVA_HEAP_PAGE_COUNT, oom_run);
        }

        // True OOM failure under temporarily exhausted pages must roll back cleanly and allow a
        // subsequent retry to succeed once pages are freed back to the allocator.
        let oom_retry_run = || {
            assert_eq!(page::free_count(), 4);
            let held = HeldPages::drain_all();
            assert_eq!(page::free_count(), 0);
            assert!(page::alloc(1).is_none());

            let bi = BootInfo {
                curr_cpu_id_gs_off: 0x48,
                cpu_count: 4,
                ..BootInfo::default()
            };
            assert_eq!(init(&bi), Err(InitError::AllocationFailed));
            assert!(!is_initialized());
            assert_eq!(gs_offset(), None);
            assert_eq!(count(), 0);

            drop(held);
            assert_eq!(page::free_count(), 4);

            assert_eq!(init(&bi), Ok(()));
            assert!(is_initialized());
            assert_eq!(gs_offset(), Some(0x48));
            assert_eq!(count(), 4);
            assert_eq!(page::free_count(), 3);
            for id in 0..4 {
                assert!(!get(id).flush_needed.load(Ordering::Acquire));
                assert!(!get(id).active.load(Ordering::Acquire));
                assert_eq!(get(id).flush_epoch_acked.load(Ordering::Acquire), 0);
            }
        };
        // SAFETY: Serialized single-threaded test with clean entry; `HeldPages` frees on exit or
        // unwind and no references escape.
        unsafe {
            with_vcpu_heap_reserved(HVA_HEAP_PAGE_COUNT - 4, oom_retry_run);
        }
    }

    #[test]
    fn init_overwrites_poisoned_slab_slot_and_supports_raw_page_counts() {
        let poison_run = || {
            let poisoned = slab::alloc(256).unwrap();
            let poisoned_addr = poisoned.as_ptr().addr();
            // SAFETY: `poisoned` is an exclusively owned 256-byte slab slot, freed immediately.
            unsafe {
                poisoned.as_ptr().write_bytes(0xFF, 256);
                slab::free(poisoned.as_ptr());
            }

            let bi = BootInfo {
                curr_cpu_id_gs_off: 0,
                cpu_count: 4,
                ..BootInfo::default()
            };
            assert_eq!(init(&bi), Ok(()));
            assert_eq!(gs_offset(), Some(0));
            assert_eq!(count(), 4);
            assert_eq!(as_slice().as_ptr().addr(), poisoned_addr);
            assert_eq!(as_slice().as_ptr().addr() % 64, 0);
            for id in 0..4 {
                assert!(
                    !get(id).flush_needed.load(Ordering::Acquire),
                    "vcpu {id} retained poisoned non-false flush_needed byte"
                );
                assert!(
                    !get(id).active.load(Ordering::Acquire),
                    "vcpu {id} retained poisoned non-false active byte"
                );
                assert_eq!(
                    get(id).flush_epoch_acked.load(Ordering::Acquire),
                    0,
                    "vcpu {id} retained poisoned non-zero flush_epoch_acked word"
                );
                assert_eq!(
                    get(id).split_retry_count.load(Ordering::Relaxed),
                    0,
                    "vcpu {id} retained poisoned non-zero split_retry_count byte"
                );
                assert_eq!(
                    get(id).split_retry_rip.load(Ordering::Relaxed),
                    0,
                    "vcpu {id} retained poisoned non-zero split_retry_rip word"
                );
                assert_eq!(
                    get(id).split_retry_gpa.load(Ordering::Relaxed),
                    0,
                    "vcpu {id} retained poisoned non-zero split_retry_gpa word"
                );
                assert_eq!(
                    get(id).split_retry_epoch.load(Ordering::Relaxed),
                    0,
                    "vcpu {id} retained poisoned non-zero split_retry_epoch word"
                );
                assert_eq!((&raw const get(id).flush_epoch_acked).addr() % 64, 0);
            }
        };
        // SAFETY: Serialized single-threaded test; no references escape and teardown resets
        // `vcpu` before freeing the heap arena.
        unsafe {
            with_vcpu_heap(poison_run);
        }

        // Cross the 2048-byte slab ceiling into raw-page backing (`33` vCPUs * 64B = 2112B ->
        // 1 raw page), and verify extreme `u32::MAX` GS offset round-trips unchanged.
        let raw_page_run = || {
            let bi = BootInfo {
                curr_cpu_id_gs_off: u32::MAX,
                cpu_count: 33,
                ..BootInfo::default()
            };
            assert_eq!(init(&bi), Ok(()));
            assert_eq!(gs_offset(), Some(u32::MAX));
            assert_eq!(count(), 33);
            assert_eq!(page::free_count(), HVA_HEAP_PAGE_COUNT - 1);
            assert!(!get(0).flush_needed.load(Ordering::Acquire));
            assert!(!get(0).active.load(Ordering::Acquire));
            assert_eq!(get(0).flush_epoch_acked.load(Ordering::Acquire), 0);
            assert!(!get(32).flush_needed.load(Ordering::Acquire));
            assert!(!get(32).active.load(Ordering::Acquire));
            assert_eq!(get(32).flush_epoch_acked.load(Ordering::Acquire), 0);
            assert_eq!(
                (get(32) as *const Vcpu).addr() - (get(0) as *const Vcpu).addr(),
                32 * core::mem::size_of::<Vcpu>()
            );
            assert_eq!((&raw const get(32).flush_epoch_acked).addr() % 64, 0);
            assert!(try_get(33).is_none());
        };
        // SAFETY: Serialized single-threaded test; no references escape and teardown releases the
        // raw page before arena teardown.
        unsafe {
            with_vcpu_heap(raw_page_run);
        }
    }

    #[test]
    fn foreach_and_foreach_except_exact_order_and_bounds() {
        let single_cpu_run = || {
            let bi = BootInfo {
                curr_cpu_id_gs_off: 0x10,
                cpu_count: 1,
                ..BootInfo::default()
            };
            assert_eq!(init(&bi), Ok(()));

            let mut all = std::vec::Vec::new();
            foreach(|cpu, id| {
                assert!(core::ptr::eq(cpu, get(id)));
                all.push(id);
            });
            assert_eq!(all, [0]);

            let mut except_self = std::vec::Vec::new();
            foreach_except(0, |_, id| except_self.push(id));
            assert!(except_self.is_empty());

            // Out-of-range self ID skips nothing (matching C++ `if (i == self) continue;`).
            let mut except_oob = std::vec::Vec::new();
            foreach_except(1, |cpu, id| {
                assert!(core::ptr::eq(cpu, get(id)));
                except_oob.push(id);
            });
            assert_eq!(except_oob, [0]);
        };
        // SAFETY: Serialized single-threaded test; no references escape.
        unsafe {
            with_vcpu_heap(single_cpu_run);
        }

        let multi_cpu_run = || {
            let bi = BootInfo {
                curr_cpu_id_gs_off: 0x20,
                cpu_count: 6,
                ..BootInfo::default()
            };
            assert_eq!(init(&bi), Ok(()));

            let mut all = std::vec::Vec::new();
            foreach(|cpu, id| {
                assert!(core::ptr::eq(cpu, get(id)));
                all.push(id);
            });
            assert_eq!(all, [0, 1, 2, 3, 4, 5]);

            for self_id in 0..6 {
                let mut visited = std::vec::Vec::new();
                foreach_except(self_id, |cpu, id| {
                    assert!(core::ptr::eq(cpu, get(id)));
                    cpu.flush_needed.store(true, Ordering::Release);
                    visited.push(id);
                });
                let expected: std::vec::Vec<usize> = (0..6).filter(|&i| i != self_id).collect();
                assert_eq!(visited, expected);
                assert!(!get(self_id).flush_needed.load(Ordering::Acquire));

                for id in 0..6 {
                    let was_pending = get(id).flush_needed.swap(false, Ordering::AcqRel);
                    assert_eq!(was_pending, id != self_id);
                    assert!(!get(id).flush_needed.swap(false, Ordering::AcqRel));
                }
            }

            for oob_self in [6usize, usize::MAX] {
                let mut visited = std::vec::Vec::new();
                foreach_except(oob_self, |_, id| visited.push(id));
                assert_eq!(visited, [0, 1, 2, 3, 4, 5]);
            }

            assert!(try_get(5).is_some());
            assert!(try_get(6).is_none());
            assert!(
                std::panic::catch_unwind(|| {
                    let _ = get(6);
                })
                .is_err()
            );
        };
        // SAFETY: Serialized single-threaded test; no references escape.
        unsafe {
            with_vcpu_heap(multi_cpu_run);
        }
    }

    #[test]
    fn post_init_hot_paths_do_not_allocate_even_under_heap_exhaustion() {
        let run = || {
            let bi = BootInfo {
                curr_cpu_id_gs_off: 0x64,
                cpu_count: 4,
                ..BootInfo::default()
            };
            assert_eq!(init(&bi), Ok(()));
            let free_after_init = page::free_count();

            // Exhaust all remaining free pages AND all cached free slab slots (from the 256-byte
            // slab page partitioned by `init` for 4 * 64B `Vcpu`s) behind RAII guards so neither
            // `page::alloc` nor any `slab::alloc` size class/raw-page request can succeed, and
            // cleanup runs on unwind.
            let held_pages = HeldPages::drain_all();
            let held_slots = HeldSlabSlots::drain_all_buckets();
            assert_eq!(page::free_count(), 0);
            assert!(page::alloc(1).is_none());
            assert_eq!(held_slots.0.len(), PAGE_SIZE / 256 - 1);
            for size in slab::SIZE_CLASSES {
                assert!(slab::alloc(size).is_none());
            }
            assert!(slab::alloc(PAGE_SIZE).is_none());

            assert!(is_initialized());
            assert_eq!(gs_offset(), Some(0x64));
            assert_eq!(count(), 4);
            let slice = as_slice();
            assert_eq!(slice.len(), 4);
            assert!(is_bsp_id(0));
            assert!(!is_bsp_id(1));
            for id in 0..4 {
                assert!(core::ptr::eq(get(id), &slice[id]));
                assert!(core::ptr::eq(try_get(id).unwrap(), get(id)));
            }
            assert!(try_get(4).is_none());

            foreach_except(2, |cpu, _| cpu.flush_needed.store(true, Ordering::Release));
            let mut flushed = [false; 4];
            foreach(|cpu, id| {
                assert!(core::ptr::eq(cpu, get(id)));
                flushed[id] = cpu.flush_needed.swap(false, Ordering::AcqRel);
            });
            assert_eq!(flushed, [true, true, false, true]);

            drop(held_slots);
            drop(held_pages);
            assert_eq!(page::free_count(), free_after_init);
        };
        // SAFETY: Serialized single-threaded test with clean entry; RAII guards free every held
        // slab slot and page before teardown (including on unwind) and no references escape.
        unsafe {
            with_vcpu_heap(run);
        }
    }

    #[test]
    fn concurrent_init_publication_and_lockfree_nmi_style_flush_handover() {
        const THREADS: usize = 8;

        // Part 1: Separate `init` race and NMI-style flush stress into distinct scopes so no
        // thread ever waits on a second barrier after a fallible assertion.
        let race_run = || {
            let start = std::sync::Barrier::new(THREADS);
            let ok_count = AtomicUsize::new(0);
            let already_count = AtomicUsize::new(0);
            let winner_offset = AtomicU32::new(0);
            let winner_ptr = AtomicUsize::new(0);
            let observed_offsets = [const { AtomicU32::new(0) }; THREADS];
            let observed_ptrs = [const { AtomicUsize::new(0) }; THREADS];
            let observed_counts = [const { AtomicUsize::new(0) }; THREADS];

            // Scope 1a: 8 threads race `init` behind a single start barrier; winner publishes via
            // Release/Acquire and losers immediately observe the published table with no extra
            // synchronization edge.
            std::thread::scope(|s| {
                for tid in 0..THREADS {
                    let start = &start;
                    let ok_count = &ok_count;
                    let already_count = &already_count;
                    let winner_offset = &winner_offset;
                    let winner_ptr = &winner_ptr;
                    let observed_offsets = &observed_offsets;
                    let observed_ptrs = &observed_ptrs;
                    let observed_counts = &observed_counts;

                    s.spawn(move || {
                        let bi = BootInfo {
                            curr_cpu_id_gs_off: 0x100 + tid as u32,
                            cpu_count: THREADS,
                            ..BootInfo::default()
                        };
                        start.wait();
                        match init(&bi) {
                            Ok(()) => {
                                ok_count.fetch_add(1, Ordering::Relaxed);
                                winner_offset.store(bi.curr_cpu_id_gs_off, Ordering::Relaxed);
                                winner_ptr.store(as_slice().as_ptr().addr(), Ordering::Relaxed);
                            }
                            Err(InitError::AlreadyInitialized) => {
                                already_count.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(other) => panic!("unexpected init error: {other:?}"),
                        }

                        // Immediate reads rely solely on `INIT_STATE` Release/Acquire publication.
                        assert!(is_initialized());
                        observed_offsets[tid].store(gs_offset().unwrap(), Ordering::Relaxed);
                        observed_counts[tid].store(count(), Ordering::Relaxed);
                        observed_ptrs[tid].store(as_slice().as_ptr().addr(), Ordering::Relaxed);
                        assert!(!get(tid).flush_needed.load(Ordering::Relaxed));
                    });
                }
            });

            assert_eq!(ok_count.load(Ordering::Relaxed), 1);
            assert_eq!(already_count.load(Ordering::Relaxed), THREADS - 1);
            let expected_off = winner_offset.load(Ordering::Relaxed);
            let expected_ptr = winner_ptr.load(Ordering::Relaxed);
            assert!(expected_off >= 0x100 && expected_off < 0x100 + THREADS as u32);
            assert_ne!(expected_ptr, 0);
            for tid in 0..THREADS {
                assert_eq!(observed_offsets[tid].load(Ordering::Relaxed), expected_off);
                assert_eq!(observed_counts[tid].load(Ordering::Relaxed), THREADS);
                assert_eq!(observed_ptrs[tid].load(Ordering::Relaxed), expected_ptr);
            }

            // Scope 1b: concurrent `foreach_except` broadcasts vs NMI-style `swap` handover.
            let flush_start = std::sync::Barrier::new(THREADS);
            let flush_consumes = AtomicUsize::new(0);
            std::thread::scope(|s| {
                for tid in 0..THREADS {
                    let flush_start = &flush_start;
                    let flush_consumes = &flush_consumes;

                    s.spawn(move || {
                        flush_start.wait();
                        for _ in 0..32 {
                            foreach_except(tid, |cpu, id| {
                                assert_ne!(id, tid);
                                cpu.flush_needed.store(true, Ordering::Release);
                            });
                            if get(tid).flush_needed.swap(false, Ordering::AcqRel) {
                                flush_consumes.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    });
                }
            });

            let mut remaining = 0usize;
            foreach(|cpu, _| {
                if cpu.flush_needed.swap(false, Ordering::AcqRel) {
                    remaining += 1;
                }
                assert!(!cpu.flush_needed.load(Ordering::Acquire));
            });
            assert!(flush_consumes.load(Ordering::Relaxed) + remaining > 0);
        };
        // SAFETY: Serialized test with clean entry; `std::thread::scope` joins all worker threads
        // before return or unwind, no references escape, and teardown resets `vcpu` before arena
        // deallocation.
        unsafe {
            with_vcpu_heap(race_run);
        }

        // Part 2: Observer spinning on `is_initialized()` sees the full published table via
        // `INIT_STATE` Release/Acquire as the sole happens-before edge. Both ready and abort
        // signals are strictly `Ordering::Relaxed` so they cannot mask a missing publication edge
        // while still preventing livelock on panic/unwind.
        let observer_run = || {
            let observer_ready = AtomicBool::new(false);
            let main_abort = AtomicBool::new(false);
            let observed_ok = AtomicBool::new(false);
            std::thread::scope(|s| {
                let observer = s.spawn(|| {
                    let _ready_guard = SetRelaxedOnDrop(&observer_ready);
                    assert!(!is_initialized());
                    observer_ready.store(true, Ordering::Relaxed);
                    while !is_initialized() && !main_abort.load(Ordering::Relaxed) {
                        std::thread::yield_now();
                    }
                    assert!(
                        !main_abort.load(Ordering::Relaxed),
                        "main thread aborted before publishing vcpu state"
                    );
                    assert_eq!(gs_offset(), Some(0x2A4));
                    assert_eq!(count(), 4);
                    for id in 0..4 {
                        assert!(!get(id).flush_needed.load(Ordering::Relaxed));
                    }
                    observed_ok.store(true, Ordering::Relaxed);
                });
                let _abort_guard = SetRelaxedOnDrop(&main_abort);
                while !observer_ready.load(Ordering::Relaxed) {
                    std::thread::yield_now();
                }
                let bi = BootInfo {
                    curr_cpu_id_gs_off: 0x2A4,
                    cpu_count: 4,
                    ..BootInfo::default()
                };
                assert_eq!(init(&bi), Ok(()));
                observer.join().unwrap();
            });
            assert!(observed_ok.load(Ordering::Relaxed));
        };
        // SAFETY: Serialized test with clean entry; `std::thread::scope` joins the observer before
        // exit/unwind and no references escape.
        unsafe {
            with_vcpu_heap(observer_run);
        }
    }

    #[test]
    fn concurrent_init_failure_rollback_and_oom_retry() {
        // Phase A: Concurrent OOM failures roll back `STATE_INITING -> STATE_UNINIT` cleanly, then
        // freeing held pages lets a subsequent concurrent retry + Relaxed-abort-guarded observer
        // observe the published table solely through `INIT_STATE` Release/Acquire.
        let oom_concurrent_retry = || {
            const RACERS: usize = 4;
            const RETRY_GS_OFF: u32 = 0x310;

            let held = HeldPages::drain_all();
            assert_eq!(page::free_count(), 0);

            let fail_start = std::sync::Barrier::new(RACERS);
            let oom_failures = AtomicUsize::new(0);
            std::thread::scope(|s| {
                for _ in 0..RACERS {
                    let fail_start = &fail_start;
                    let oom_failures = &oom_failures;
                    s.spawn(move || {
                        let bi = BootInfo {
                            curr_cpu_id_gs_off: RETRY_GS_OFF,
                            cpu_count: 4,
                            ..BootInfo::default()
                        };
                        fail_start.wait();
                        assert_eq!(init(&bi), Err(InitError::AllocationFailed));
                        oom_failures.fetch_add(1, Ordering::Relaxed);
                    });
                }
            });
            assert_eq!(oom_failures.load(Ordering::Relaxed), RACERS);
            assert!(!is_initialized());
            assert_eq!(gs_offset(), None);
            assert_eq!(count(), 0);

            drop(held);
            assert_eq!(page::free_count(), 4);

            let observer_ready = AtomicBool::new(false);
            let main_abort = AtomicBool::new(false);
            let observer_ok = AtomicBool::new(false);
            let ok_count = AtomicUsize::new(0);
            let already_count = AtomicUsize::new(0);
            let retry_start = std::sync::Barrier::new(RACERS);

            std::thread::scope(|s| {
                let observer = s.spawn(|| {
                    let _ready_guard = SetRelaxedOnDrop(&observer_ready);
                    assert!(!is_initialized());
                    observer_ready.store(true, Ordering::Relaxed);
                    while !is_initialized() && !main_abort.load(Ordering::Relaxed) {
                        std::thread::yield_now();
                    }
                    assert!(
                        !main_abort.load(Ordering::Relaxed),
                        "retry scope aborted before vcpu::init published"
                    );
                    assert_eq!(gs_offset(), Some(RETRY_GS_OFF));
                    assert_eq!(count(), 4);
                    for id in 0..4 {
                        assert!(!get(id).flush_needed.load(Ordering::Relaxed));
                    }
                    observer_ok.store(true, Ordering::Relaxed);
                });
                let _abort_guard = SetRelaxedOnDrop(&main_abort);
                while !observer_ready.load(Ordering::Relaxed) {
                    std::thread::yield_now();
                }

                let mut handles = std::vec::Vec::with_capacity(RACERS);
                for tid in 0..RACERS {
                    let retry_start = &retry_start;
                    let ok_count = &ok_count;
                    let already_count = &already_count;
                    handles.push(s.spawn(move || {
                        let bi = BootInfo {
                            curr_cpu_id_gs_off: RETRY_GS_OFF,
                            cpu_count: 4,
                            ..BootInfo::default()
                        };
                        retry_start.wait();
                        match init(&bi) {
                            Ok(()) => {
                                ok_count.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(InitError::AlreadyInitialized) => {
                                already_count.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(other) => panic!("unexpected retry init error: {other:?}"),
                        }
                        assert!(is_initialized());
                        assert_eq!(gs_offset(), Some(RETRY_GS_OFF));
                        assert_eq!(count(), 4);
                        assert!(!get(tid).flush_needed.load(Ordering::Relaxed));
                    }));
                }
                for h in handles {
                    h.join().unwrap();
                }
                assert_eq!(ok_count.load(Ordering::Relaxed), 1);
                assert_eq!(already_count.load(Ordering::Relaxed), RACERS - 1);
                observer.join().unwrap();
            });
            assert!(observer_ok.load(Ordering::Relaxed));
            assert_eq!(page::free_count(), 3);
        };
        // SAFETY: Serialized test with clean entry; `HeldPages` and `std::thread::scope` clean up
        // on normal return or unwind and no references escape.
        unsafe {
            with_vcpu_heap_reserved(HVA_HEAP_PAGE_COUNT - 4, oom_concurrent_retry);
        }

        // Phase B: Bounded multi-round race between failing oversized `init` calls (rolling back
        // `STATE_INITING -> STATE_UNINIT`) and valid `init` calls, observed concurrently via
        // `is_initialized()` with no ancillary publication edge.
        for round in 0..4u32 {
            let expected_off = 0x400 + round * 4;
            let mixed_race = || {
                const FAILERS: usize = 3;
                const WINNERS: usize = 3;

                let observer_ready = AtomicBool::new(false);
                let main_abort = AtomicBool::new(false);
                let observer_ok = AtomicBool::new(false);
                let ok_count = AtomicUsize::new(0);
                let valid_already = AtomicUsize::new(0);
                let fail_alloc = AtomicUsize::new(0);
                let fail_already = AtomicUsize::new(0);
                let start = std::sync::Barrier::new(FAILERS + WINNERS);

                std::thread::scope(|s| {
                    let observer = s.spawn(|| {
                        let _ready_guard = SetRelaxedOnDrop(&observer_ready);
                        assert!(!is_initialized());
                        observer_ready.store(true, Ordering::Relaxed);
                        while !is_initialized() && !main_abort.load(Ordering::Relaxed) {
                            std::thread::yield_now();
                        }
                        assert!(
                            !main_abort.load(Ordering::Relaxed),
                            "mixed rollback race aborted before vcpu::init published"
                        );
                        assert_eq!(gs_offset(), Some(expected_off));
                        assert_eq!(count(), 4);
                        for id in 0..4 {
                            assert!(!get(id).flush_needed.load(Ordering::Relaxed));
                        }
                        observer_ok.store(true, Ordering::Relaxed);
                    });
                    let _abort_guard = SetRelaxedOnDrop(&main_abort);
                    while !observer_ready.load(Ordering::Relaxed) {
                        std::thread::yield_now();
                    }

                    let mut handles = std::vec::Vec::with_capacity(FAILERS + WINNERS);
                    for _ in 0..FAILERS {
                        let start = &start;
                        let fail_alloc = &fail_alloc;
                        let fail_already = &fail_already;
                        handles.push(s.spawn(move || {
                            let oversized = BootInfo {
                                curr_cpu_id_gs_off: 0xDEAD,
                                cpu_count: slab::MAX_RAW_PAGES * PAGE_SIZE + 1,
                                ..BootInfo::default()
                            };
                            start.wait();
                            match init(&oversized) {
                                Err(InitError::AllocationFailed) => {
                                    fail_alloc.fetch_add(1, Ordering::Relaxed);
                                }
                                Err(InitError::AlreadyInitialized) => {
                                    fail_already.fetch_add(1, Ordering::Relaxed);
                                    assert!(is_initialized());
                                    assert_eq!(gs_offset(), Some(expected_off));
                                    assert_eq!(count(), 4);
                                    assert!(!get(0).flush_needed.load(Ordering::Relaxed));
                                }
                                other => panic!("unexpected oversized init outcome: {other:?}"),
                            }
                        }));
                    }
                    for tid in 0..WINNERS {
                        let start = &start;
                        let ok_count = &ok_count;
                        let valid_already = &valid_already;
                        handles.push(s.spawn(move || {
                            let valid = BootInfo {
                                curr_cpu_id_gs_off: expected_off,
                                cpu_count: 4,
                                ..BootInfo::default()
                            };
                            start.wait();
                            match init(&valid) {
                                Ok(()) => {
                                    ok_count.fetch_add(1, Ordering::Relaxed);
                                }
                                Err(InitError::AlreadyInitialized) => {
                                    valid_already.fetch_add(1, Ordering::Relaxed);
                                }
                                Err(other) => panic!("unexpected valid init error: {other:?}"),
                            }
                            assert!(is_initialized());
                            assert_eq!(gs_offset(), Some(expected_off));
                            assert_eq!(count(), 4);
                            assert!(!get(tid).flush_needed.load(Ordering::Relaxed));
                        }));
                    }
                    for h in handles {
                        h.join().unwrap();
                    }
                    assert_eq!(ok_count.load(Ordering::Relaxed), 1);
                    assert_eq!(valid_already.load(Ordering::Relaxed), WINNERS - 1);
                    assert_eq!(
                        fail_alloc.load(Ordering::Relaxed) + fail_already.load(Ordering::Relaxed),
                        FAILERS
                    );
                    observer.join().unwrap();
                });
                assert!(observer_ok.load(Ordering::Relaxed));
                assert_eq!(page::free_count(), 3);
            };
            // SAFETY: Serialized test with clean entry; `std::thread::scope` joins all threads
            // before exit/unwind and no references escape.
            unsafe {
                with_vcpu_heap_reserved(HVA_HEAP_PAGE_COUNT - 4, mixed_race);
            }
        }
    }

    #[cfg(all(target_arch = "x86_64", target_os = "windows", not(miri)))]
    #[test]
    fn native_gs_read_and_curr_id_dispatch_against_teb() {
        use core::ffi::c_void;

        // On x86-64 Windows usermode, GS points to the current thread's TEB:
        // - +0x40: ClientId.UniqueProcess low 32 bits (current PID, non-zero)
        // - +0x44: ClientId.UniqueProcess high 32 bits (zero-extended HANDLE -> 0)
        // - +0x48: ClientId.UniqueThread low 32 bits (current TID, distinct per OS thread)
        // - +0x1480 + slot * 8: inline `TEB.TlsSlots[slot]` (`slot < 64`), managed strictly via
        //   Win32 `TlsAlloc`/`TlsSetValue`/`TlsFree` with zero raw TEB writes.
        const TEB_PID_OFFSET: u32 = 0x40;
        const TEB_PID_HI_OFFSET: u32 = 0x44;
        const TEB_TID_OFFSET: u32 = 0x48;
        const TEB_TLS_SLOTS_OFFSET: u32 = 0x1480;
        const TEB_INLINE_TLS_SLOTS: u32 = 64;
        const TLS_OUT_OF_INDEXES: u32 = 0xFFFF_FFFF;

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn TlsAlloc() -> u32;
            fn TlsSetValue(dw_tls_index: u32, lp_tls_value: *mut c_void) -> i32;
            fn TlsFree(dw_tls_index: u32) -> i32;
        }

        struct TlsSlotGuard(u32);
        impl TlsSlotGuard {
            fn alloc() -> Self {
                // SAFETY: `TlsAlloc` allocates a fresh Win32 TLS index with no pointer arguments.
                let slot = unsafe { TlsAlloc() };
                assert_ne!(slot, TLS_OUT_OF_INDEXES, "TlsAlloc failed");
                Self(slot)
            }
            fn set_usize(&self, val: usize) {
                // SAFETY: `self.0` is an exclusively owned live TLS index; `TlsSetValue` writes
                // only the current thread's API-managed TLS slot.
                let ok = unsafe { TlsSetValue(self.0, core::ptr::without_provenance_mut(val)) };
                assert_ne!(ok, 0, "TlsSetValue failed");
            }
            fn teb_gs_offset(&self) -> u32 {
                assert!(
                    self.0 < TEB_INLINE_TLS_SLOTS,
                    "TlsAlloc returned expansion slot {} >= 64 (not inline in TEB.TlsSlots)",
                    self.0
                );
                TEB_TLS_SLOTS_OFFSET + self.0 * 8
            }
        }
        impl Drop for TlsSlotGuard {
            fn drop(&mut self) {
                // SAFETY: `self.0` is a live TLS index exclusively owned by this guard.
                unsafe {
                    let _ = TlsSetValue(self.0, core::ptr::null_mut());
                    let _ = TlsFree(self.0);
                }
            }
        }

        let expected_pid = std::process::id();
        assert_ne!(expected_pid, 0);

        // SAFETY: Executing on x86-64 Windows usermode with a stable live TEB at GS; offsets
        // 0x40, 0x44, and 0x48 hold initialized, immutable process/thread ID dwords for this
        // thread with no concurrent writes.
        let (main_pid, main_pid_hi, main_tid) = unsafe {
            (
                read_gs_u32(TEB_PID_OFFSET),
                read_gs_u32(TEB_PID_HI_OFFSET),
                read_gs_u32(TEB_TID_OFFSET),
            )
        };
        assert_eq!(main_pid, expected_pid);
        assert_eq!(main_pid_hi, 0);
        assert_ne!(main_tid, 0);

        let (worker_pid, worker_tid) = std::thread::scope(|s| {
            s.spawn(|| {
                // SAFETY: Stable live worker thread TEB at GS; initialized immutable PID/TID
                // dwords with no concurrent writes.
                unsafe { (read_gs_u32(TEB_PID_OFFSET), read_gs_u32(TEB_TID_OFFSET)) }
            })
            .join()
            .unwrap()
        });
        assert_eq!(worker_pid, expected_pid);
        assert_ne!(worker_tid, 0);
        assert_ne!(worker_tid, main_tid);

        // Exercise non-zero `curr_id()` (`is_bsp() == false`) and bounds handling against PID.
        let non_bsp_run = || {
            let bi = BootInfo {
                curr_cpu_id_gs_off: TEB_PID_OFFSET,
                cpu_count: 2,
                ..BootInfo::default()
            };
            assert_eq!(init(&bi), Ok(()));
            // SAFETY: `init` published `TEB_PID_OFFSET`, which maps the initialized, live,
            // immutable PID dword in this thread's TEB with no concurrent writes.
            unsafe {
                assert_eq!(curr_id(), expected_pid as usize);
                assert!(!is_bsp());
                if (expected_pid as usize) < count() {
                    let current = curr();
                    assert!(core::ptr::eq(current, get(expected_pid as usize)));
                    assert!(core::ptr::eq(try_curr().unwrap(), current));
                } else {
                    assert!(try_curr().is_none());
                    assert!(
                        std::panic::catch_unwind(|| {
                            // SAFETY: `TEB_PID_OFFSET` satisfies the native `GS` contract;
                            // out-of-bounds `curr()` panics cleanly on slice indexing.
                            let _ = curr();
                        })
                        .is_err()
                    );
                }

                let mut visited = std::vec::Vec::new();
                foreach_but_self(|cpu, id| {
                    assert!(core::ptr::eq(cpu, get(id)));
                    visited.push(id);
                });
                let expected_visited: std::vec::Vec<usize> = (0..count())
                    .filter(|&id| id != expected_pid as usize)
                    .collect();
                assert_eq!(visited, expected_visited);
            }
        };
        // SAFETY: Serialized single-threaded test with clean entry; no references escape and
        // teardown resets `vcpu` before freeing the heap arena.
        unsafe {
            with_vcpu_heap(non_bsp_run);
        }

        // Exercise zero `curr_id()` (`is_bsp() == true`), in-bounds `curr()`, and `foreach_but_self`
        // skipping self (`0`) against the zero high dword of `ClientId.UniqueProcess`.
        let bsp_run = || {
            let bi = BootInfo {
                curr_cpu_id_gs_off: TEB_PID_HI_OFFSET,
                cpu_count: 4,
                ..BootInfo::default()
            };
            assert_eq!(init(&bi), Ok(()));
            // SAFETY: `init` published `TEB_PID_HI_OFFSET`, which maps the initialized, immutable
            // zero high dword of `ClientId.UniqueProcess` in this thread's TEB.
            unsafe {
                assert_eq!(curr_id(), 0);
                assert!(is_bsp());
                assert!(core::ptr::eq(curr(), get(0)));
                assert!(core::ptr::eq(try_curr().unwrap(), get(0)));

                let mut visited = std::vec::Vec::new();
                foreach_but_self(|cpu, id| {
                    assert!(core::ptr::eq(cpu, get(id)));
                    cpu.flush_needed.store(true, Ordering::Release);
                    visited.push(id);
                });
                assert_eq!(visited, [1, 2, 3]);
                assert!(!curr().flush_needed.load(Ordering::Acquire));
                for id in 1..4 {
                    assert!(get(id).flush_needed.swap(false, Ordering::AcqRel));
                    assert!(!get(id).flush_needed.load(Ordering::Acquire));
                }
            }
        };
        // SAFETY: Serialized single-threaded test with clean entry; no references escape and
        // teardown resets `vcpu` before freeing the heap arena.
        unsafe {
            with_vcpu_heap(bsp_run);
        }

        // Exercise in-bounds non-zero `curr_id()`, `curr()`, `try_curr()`, `!is_bsp()`, and
        // `foreach_but_self` skipping a non-zero self ID using a Win32 API-managed TLS slot.
        let tls_slot = TlsSlotGuard::alloc();
        let tls_gs_off = tls_slot.teb_gs_offset();
        tls_slot.set_usize(2);
        // SAFETY: `tls_gs_off` addresses this thread's initialized inline `TEB.TlsSlots[slot]`
        // dword populated via `TlsSetValue` with no concurrent writes.
        assert_eq!(unsafe { read_gs_u32(tls_gs_off) }, 2);
        let worker_tls_val = std::thread::scope(|s| {
            s.spawn(|| {
                // SAFETY: Worker thread's own initialized inline `TEB.TlsSlots[slot]` (default 0).
                unsafe { read_gs_u32(tls_gs_off) }
            })
            .join()
            .unwrap()
        });
        assert_eq!(worker_tls_val, 0);

        let tls_nonzero_run = || {
            let bi = BootInfo {
                curr_cpu_id_gs_off: tls_gs_off,
                cpu_count: 5,
                ..BootInfo::default()
            };
            assert_eq!(init(&bi), Ok(()));

            // Interior non-zero in-bounds ID (`2` of `0..5`).
            tls_slot.set_usize(2);
            // SAFETY: `init` published `tls_gs_off`, addressing this thread's initialized inline
            // TLS slot set to `2` via `TlsSetValue` with no concurrent writes or migration.
            unsafe {
                assert_eq!(curr_id(), 2);
                assert!(!is_bsp());
                assert!(core::ptr::eq(curr(), get(2)));
                assert!(core::ptr::eq(try_curr().unwrap(), get(2)));

                let mut visited = std::vec::Vec::new();
                foreach_but_self(|cpu, id| {
                    assert!(core::ptr::eq(cpu, get(id)));
                    cpu.flush_needed.store(true, Ordering::Release);
                    visited.push(id);
                });
                assert_eq!(visited, [0, 1, 3, 4]);
                assert!(!curr().flush_needed.load(Ordering::Acquire));
                for id in [0usize, 1, 3, 4] {
                    assert!(get(id).flush_needed.swap(false, Ordering::AcqRel));
                    assert!(!get(id).flush_needed.load(Ordering::Acquire));
                }
            }

            // Last valid non-zero in-bounds ID (`4` of `0..5`).
            tls_slot.set_usize(4);
            // SAFETY: Single-threaded update via `TlsSetValue` completed before GS load.
            unsafe {
                assert_eq!(curr_id(), 4);
                assert!(!is_bsp());
                assert!(core::ptr::eq(curr(), get(4)));
                assert!(core::ptr::eq(try_curr().unwrap(), get(4)));

                let mut visited = std::vec::Vec::new();
                foreach_but_self(|cpu, id| {
                    assert!(core::ptr::eq(cpu, get(id)));
                    visited.push(id);
                });
                assert_eq!(visited, [0, 1, 2, 3]);
            }

            // Exact upper out-of-bounds boundary (`5 == count()`).
            tls_slot.set_usize(5);
            // SAFETY: Single-threaded update via `TlsSetValue` completed before GS load.
            unsafe {
                assert_eq!(curr_id(), 5);
                assert!(!is_bsp());
                assert!(try_curr().is_none());
                assert!(
                    std::panic::catch_unwind(|| {
                        // SAFETY: `tls_gs_off` is valid; `curr()` panics on out-of-bounds index 5.
                        let _ = curr();
                    })
                    .is_err()
                );

                let mut visited = std::vec::Vec::new();
                foreach_but_self(|cpu, id| {
                    assert!(core::ptr::eq(cpu, get(id)));
                    visited.push(id);
                });
                assert_eq!(visited, [0, 1, 2, 3, 4]);
            }
        };
        // SAFETY: Serialized single-threaded test with clean entry; `tls_slot` outlives the
        // closure and cleans up via `Drop`, and no references escape.
        unsafe {
            with_vcpu_heap(tls_nonzero_run);
        }
    }

    #[cfg(miri)]
    #[test]
    fn miri_read_gs_u32_fails_closed_without_fake_backend() {
        let assert_gs_unsupported = |res: std::thread::Result<()>| {
            let err = res.expect_err("expected Miri fail-closed GS panic");
            let msg = panic_message(err.as_ref());
            assert_eq!(
                msg, GS_UNSUPPORTED_MSG,
                "unexpected Miri panic message: {msg}"
            );
        };

        assert_gs_unsupported(std::panic::catch_unwind(|| {
            // SAFETY: Under Miri, `read_gs_u32` takes its fail-closed panic path without executing
            // hardware assembly or returning a dummy value.
            unsafe {
                let _ = read_gs_u32(0x40);
            }
        }));

        // Once initialized, GS-dependent public entrypoints must also fail closed with the exact
        // `GS_UNSUPPORTED_MSG` (distinct from `UNINIT_PANIC_MSG`).
        let init_run = || {
            let bi = BootInfo {
                curr_cpu_id_gs_off: 0x40,
                cpu_count: 2,
                ..BootInfo::default()
            };
            assert_eq!(init(&bi), Ok(()));

            assert_gs_unsupported(std::panic::catch_unwind(|| {
                // SAFETY: Under Miri, initialized `curr_id` takes the fail-closed `read_gs_u32`
                // panic path without executing hardware assembly.
                unsafe {
                    let _ = curr_id();
                }
            }));
            assert_gs_unsupported(std::panic::catch_unwind(|| {
                // SAFETY: Under Miri, initialized `is_bsp` takes the fail-closed `read_gs_u32`
                // panic path without executing hardware assembly.
                unsafe {
                    let _ = is_bsp();
                }
            }));
            assert_gs_unsupported(std::panic::catch_unwind(|| {
                // SAFETY: Under Miri, initialized `curr` takes the fail-closed `read_gs_u32`
                // panic path without executing hardware assembly.
                unsafe {
                    let _ = curr();
                }
            }));
            assert_gs_unsupported(std::panic::catch_unwind(|| {
                // SAFETY: Under Miri, initialized `try_curr` takes the fail-closed `read_gs_u32`
                // panic path without executing hardware assembly.
                unsafe {
                    let _ = try_curr();
                }
            }));
            let callback_hits = AtomicUsize::new(0);
            assert_gs_unsupported(std::panic::catch_unwind(|| {
                // SAFETY: Under Miri, initialized `foreach_but_self` takes the fail-closed
                // `read_gs_u32` panic path before invoking the callback.
                unsafe {
                    foreach_but_self(|_, _| {
                        callback_hits.fetch_add(1, Ordering::Relaxed);
                    });
                }
            }));
            assert_eq!(callback_hits.load(Ordering::Relaxed), 0);
        };
        // SAFETY: Serialized single-threaded test with clean entry; no references escape and
        // teardown resets `vcpu` before freeing the heap arena.
        unsafe {
            with_vcpu_heap(init_run);
        }
    }
}
