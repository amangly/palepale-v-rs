//! Usermode hypercall client wrappers and `cpuid` dispatch stub.
//!
//! Reference source:
//! - `reference-hyper-reV/usermode/src/hypercall/hypercall.hpp`
//! - `reference-hyper-reV/usermode/src/hypercall/hypercall.cpp`
//! - `reference-hyper-reV/usermode/src/hypercall/hc_stub.asm`

#[cfg(not(target_arch = "x86_64"))]
compile_error!("usermode::hypercall requires x86_64");

#[cfg(target_arch = "x86_64")]
use core::arch::asm;
use core::mem::{align_of, offset_of, size_of};

use shared::hypercall::{ALLOWED_KEY, HcInfo, HcParams, HcType};
use shared::log::LogEntry;

// Compile-time ABI pins for the `HcParams` layout consumed by `send_hypercall`
// (`[rcx + 0..=40]`) and the 64-bit return / `LogEntry` alignment invariants.
const _: () = assert!(size_of::<usize>() == 8);
const _: () = assert!(size_of::<HcInfo>() == 8);
const _: () = assert!(align_of::<HcInfo>() == 8);
const _: () = assert!(size_of::<HcParams>() == 48);
const _: () = assert!(align_of::<HcParams>() == 8);
const _: () = assert!(offset_of!(HcParams, info) == 0);
const _: () = assert!(offset_of!(HcParams, args) == 8);
const _: () = assert!(size_of::<[u64; 5]>() == 40);
const _: () = assert!(size_of::<LogEntry>() == 184);
const _: () = assert!(align_of::<LogEntry>() == 8);

/// Builds the 48-byte `HcParams` payload matching `hypercall.cpp::send`.
#[inline]
const fn build_params(hc_type: HcType, args: [u64; 5]) -> HcParams {
    HcParams {
        info: HcInfo::new(hc_type, ALLOWED_KEY),
        args,
    }
}

/// Low-level `cpuid` hypercall stub matching `hc_stub.asm::send_hypercall`.
///
/// Loads `args[0..5]` from `[rcx + 8..=40]` into `rdx`, `r8`, `r9`, `r10`, `r11`,
/// loads `info` from `[rcx]` into `rcx`, zeroes `eax` for deterministic CPUID leaf 0
/// when the hypervisor attachment is absent, preserves `rbx` (sometimes reserved by
/// LLVM and nonvolatile on Win64) across `cpuid` via a compiler-allocated `out(reg)`
/// scratch register while leaving `rsp` unchanged inside the `asm!` body, and returns
/// the full 64-bit `rax`.
///
/// Actual emitted machine code and Win64 unwind metadata verification remain pending
/// later native codegen gates.
///
/// # Safety
/// - `params` must point to a valid, initialized, 8-byte-aligned `HcParams` for the
///   entire duration of the call.
/// - Either the compatible `hyperv-attachment` hypercall handler matching
///   `shared::hypercall` is active in Ring -1 and all operation-specific memory,
///   mapping, residency, and aliasing preconditions are satisfied, or no attachment
///   is active (for leaf-0 probe semantics).
#[cfg(target_arch = "x86_64")]
#[cfg_attr(all(test, miri), allow(dead_code))]
unsafe fn send_hypercall(params: *const HcParams) -> u64 {
    let ret: u64;
    // SAFETY: Caller guarantees `params` is a valid, aligned, initialized `HcParams`
    // pointer and upholds all hypervisor ABI, memory, residency, and aliasing contracts.
    // `cpuid` clobbers `rbx`, which LLVM sometimes reserves internally (preventing an
    // explicit `rbx` operand). Using `saved_rbx = out(reg) _` (early-clobber, never
    // `lateout`) keeps the scratch disjoint from `params` (`rcx`) and all fixed
    // hypercall inputs/outputs (`rax`, `rcx`, `rdx`, `r8`..=`r11`): when LLVM selects
    // a register other than `rbx`, the `mov` pair saves and restores `rbx` across
    // `cpuid`; when LLVM selects `rbx` itself, `out(reg)` already marks it clobbered
    // so the compiler handles any required preservation. `rsp` remains unchanged inside
    // the `asm!` body (actual emitted instructions and Win64 unwind metadata
    // verification remain pending later native codegen gates). `xor eax, eax` modifies
    // RFLAGS (`preserves_flags` is omitted). The hypervisor may read or write guest
    // memory during `cpuid` (`nomem`, `readonly`, and `pure` are omitted). `nostack`
    // governs stack usage below `rsp` / in a red-zone rather than reads through
    // `params`, and is conservatively omitted.
    unsafe {
        asm!(
            "mov {saved_rbx:r}, rbx",
            "mov rdx, qword ptr [rcx + 8]",
            "mov r8,  qword ptr [rcx + 16]",
            "mov r9,  qword ptr [rcx + 24]",
            "mov r10, qword ptr [rcx + 32]",
            "mov r11, qword ptr [rcx + 40]",
            "mov rcx, qword ptr [rcx]",
            "xor eax, eax",
            "cpuid",
            "mov rbx, {saved_rbx:r}",
            saved_rbx = out(reg) _,
            inout("rcx") params => _,
            out("rax") ret,
            out("rdx") _,
            out("r8") _,
            out("r9") _,
            out("r10") _,
            out("r11") _,
        );
    }
    ret
}

#[cfg(not(test))]
#[inline]
unsafe fn dispatch_hypercall(params: *const HcParams) -> u64 {
    // SAFETY: Caller upholds all preconditions of `send_hypercall`.
    unsafe { send_hypercall(params) }
}

#[cfg(test)]
#[inline]
unsafe fn dispatch_hypercall(params: *const HcParams) -> u64 {
    // SAFETY: `params` is a valid, aligned, initialized `HcParams` for this call.
    unsafe { test_transport::dispatch(params) }
}

/// Builds `HcParams` on the stack and dispatches it via the active transport.
///
/// # Safety
/// Caller must uphold all hardware, hypervisor ABI, memory, residency, lifetime,
/// and aliasing preconditions required by `hc_type` and `args`.
#[inline]
unsafe fn send(hc_type: HcType, args: [u64; 5]) -> u64 {
    let params = build_params(hc_type, args);
    // SAFETY: `params` is a live, initialized, 8-byte-aligned stack `HcParams`
    // for the full duration of `dispatch_hypercall`, and the caller upholds all
    // hypercall-specific preconditions.
    unsafe { dispatch_hypercall(&raw const params) }
}

/// Sends `HcType::Test` (`0`) and returns the raw 64-bit hypervisor response.
///
/// # Safety
/// Either the compatible `hyperv-attachment` handler is active in Ring -1 and ready
/// to service `HcType::Test`, or no attachment is loaded (in which case hardware
/// executes ordinary `cpuid` leaf 0 while preserving `rbx`). No incompatible
/// hypervisor may intercept `ALLOWED_KEY` with unexpected register/memory effects.
pub unsafe fn test() -> u64 {
    // SAFETY: Forwarded to caller contract.
    unsafe { send(HcType::Test, [0; 5]) }
}

/// Sends `HcType::CurrCr3` (`1`) and returns the current guest CR3 snapshot.
///
/// # Safety
/// Compatible `hyperv-attachment` must be active in Ring -1. The returned CR3 is
/// a point-in-time value for the executing logical processor; callers using it for
/// subsequent virtual-memory hypercalls must account for address-space lifetime
/// and thread scheduling.
pub unsafe fn curr_cr3() -> u64 {
    // SAFETY: Forwarded to caller contract.
    unsafe { send(HcType::CurrCr3, [0; 5]) }
}

/// Sends `HcType::PhysMemOp` (`2`) to copy `size` bytes from `src_phys` to `dest_phys`.
///
/// Returns `true` if the 64-bit hypervisor return value is nonzero.
///
/// # Safety
/// - Compatible `hyperv-attachment` must be active in Ring -1.
/// - When `size == 0`, the backend performs zero iterations and accesses no mappings
///   or memory; `src_phys` and `dest_phys` may be arbitrary.
/// - For `size > 0`, the backend copies in ascending 4 KiB-bounded chunks
///   (`chunk = remaining.min(0x1000 - (curr_src & 0xFFF)).min(0x1000 - (curr_dest & 0xFFF))`)
///   using per-chunk overlap-permitting `core::ptr::copy` (`PORTING.md` §5 #33, not
///   whole-range `memmove`: earlier chunk writes affect later source chunks; a missing
///   mapping returns `false` while preserving any already-copied prefix). Neither
///   cursor may wrap except at the unused post-end address.
/// - Every accessed chunk must resolve to valid, live, mapped, resident physical
///   memory suitable for Ring -1 copying (the hypervisor cannot service guest page
///   faults; keep local `<= 8`-byte transfers within a single 4 KiB page, e.g.
///   8-byte aligned, per `PORTING.md` §5 #13), and destination writes must not
///   corrupt hypervisor/attachment code, heap, stack, or allocator state, nor OS,
///   MMIO, or live page-table state.
/// - For any source or destination bytes backed by local Rust allocations in this
///   process: the originating pointer's provenance must be exposed before crossing
///   this integer/translated boundary; the allocation must remain live and resident
///   for the full call; source bytes must be initialized and readable with no live
///   `&mut` borrow or concurrent writes; destination bytes must be writable with no
///   live conflicting `&`/`&mut` references or concurrent reads/writes. When source
///   and destination overlap within the same local allocation, both endpoints must
///   carry compatible exposed raw writable provenance covering both endpoints, with
///   no access through an incompatible live borrow.
pub unsafe fn phys_copy(src_phys: u64, dest_phys: u64, size: u64) -> bool {
    // SAFETY: Forwarded to caller contract.
    unsafe { send(HcType::PhysMemOp, [src_phys, dest_phys, size, 0, 0]) != 0 }
}

/// Sends `HcType::VirtMemOp` (`3`) to copy `size` bytes from `(src_cr3, src_va)` to
/// `(dest_cr3, dest_va)`.
///
/// Returns `true` if the 64-bit hypervisor return value is nonzero.
///
/// # Safety
/// - Compatible `hyperv-attachment` must be active in Ring -1.
/// - When `size == 0`, the backend accesses no guest page tables or buffers; CR3 and
///   virtual-address arguments may be arbitrary.
/// - For `size > 0`, `src_cr3` and `dest_cr3` must be valid, live guest CR3 roots
///   for the full call. The backend translates and copies in ascending 4 KiB-bounded
///   chunks (`chunk = remaining.min(0x1000 - (curr_src & 0xFFF)).min(0x1000 - (curr_dest & 0xFFF))`)
///   using per-chunk overlap-permitting `core::ptr::copy` (`PORTING.md` §5 #33, not
///   whole-range `memmove`: earlier chunk writes affect later source chunks; a missing
///   translation returns `false` while preserving any already-copied prefix). Neither
///   virtual cursor may wrap except at the unused post-end address.
/// - Every accessed chunk must be mapped and resident in physical memory (any local
///   buffer touched/initialized beforehand, never `MaybeUninit`, as the hypervisor
///   cannot service guest page faults, `PORTING.md` §5 #13), and destination writes
///   must not corrupt hypervisor/attachment code, heap, stack, or allocator state,
///   nor OS/process, MMIO, or live page-table state.
/// - For any source or destination bytes backed by local Rust allocations in this
///   process: the originating pointer's provenance must be exposed before crossing
///   this integer/translated boundary; the allocation must remain live and resident
///   for the full call; source bytes must be initialized and readable with no live
///   `&mut` borrow or concurrent writes; destination bytes must be writable with no
///   live conflicting `&`/`&mut` references or concurrent reads/writes. When source
///   and destination overlap within the same local allocation, both endpoints must
///   carry compatible exposed raw writable provenance covering both endpoints, with
///   no access through an incompatible live borrow.
pub unsafe fn virt_copy(src_cr3: u64, src_va: u64, dest_cr3: u64, dest_va: u64, size: u64) -> bool {
    // SAFETY: Forwarded to caller contract.
    unsafe {
        send(
            HcType::VirtMemOp,
            [src_cr3, src_va, dest_cr3, dest_va, size],
        ) != 0
    }
}

/// Sends `HcType::TranslateVa` (`4`) to translate `va` under `cr3` to a guest physical
/// address (or `0` on failure).
///
/// # Safety
/// - Compatible `hyperv-attachment` must be active in Ring -1.
/// - `cr3` must be a valid, live guest CR3 page-table root for the duration of the call.
/// - The returned GPA is a point-in-time translation; callers relying on it afterward
///   must ensure the page remains pinned/resident (e.g. via `VirtualLock`).
pub unsafe fn translate_va(cr3: u64, va: u64) -> u64 {
    // SAFETY: Forwarded to caller contract.
    unsafe { send(HcType::TranslateVa, [cr3, va, 0, 0, 0]) }
}

/// Sends `HcType::HookAdd` (`5`) to install a SLAT shadow hook redirecting execution
/// of `target_gpa` to `shadow_gpa`.
///
/// Returns `true` if the 64-bit hypervisor return value is nonzero.
///
/// # Safety
/// - Compatible `hyperv-attachment` must be active in Ring -1.
/// - `target_gpa` and `shadow_gpa` must be valid, page-aligned GPAs of resident, locked
///   pages; `shadow_gpa`'s backing allocation must remain pinned and live until removed
///   with `hook_remove(target_gpa)` strictly before freeing (`PORTING.md` §5 #2 & #16).
/// - The shadow page must contain valid code/data compatible with guest execution.
pub unsafe fn hook_add(target_gpa: u64, shadow_gpa: u64) -> bool {
    // SAFETY: Forwarded to caller contract.
    unsafe { send(HcType::HookAdd, [target_gpa, shadow_gpa, 0, 0, 0]) != 0 }
}

/// Sends `HcType::HookRemove` (`6`) to remove an active SLAT shadow hook on `target_gpa`.
///
/// Returns `true` if the 64-bit hypervisor return value is nonzero.
///
/// # Safety
/// - Compatible `hyperv-attachment` must be active in Ring -1.
/// - `target_gpa` must be a valid GPA; callers tearing down a shadow page must ensure
///   `hook_remove` completes before unlocking/freeing the shadow backing and that no
///   concurrent execution still relies on the hook.
pub unsafe fn hook_remove(target_gpa: u64) -> bool {
    // SAFETY: Forwarded to caller contract.
    unsafe { send(HcType::HookRemove, [target_gpa, 0, 0, 0, 0]) != 0 }
}

/// Sends `HcType::HidePage` (`7`) to hide `target_gpa` in SLAT behind the zero page.
///
/// Returns `true` if the 64-bit hypervisor return value is nonzero.
///
/// # Safety
/// - Compatible `hyperv-attachment` must be active in Ring -1.
/// - `target_gpa` must be a valid GPA whose remapping to the zero page will not break
///   OS, DMA, or Rust memory-safety invariants.
pub unsafe fn hide_page(target_gpa: u64) -> bool {
    // SAFETY: Forwarded to caller contract.
    unsafe { send(HcType::HidePage, [target_gpa, 0, 0, 0, 0]) != 0 }
}

/// Sends `HcType::RemHeapSize` (`8`) and returns the remaining attachment heap size
/// in bytes.
///
/// # Safety
/// Compatible `hyperv-attachment` must be active in Ring -1.
pub unsafe fn rem_heap_size() -> usize {
    // SAFETY: Forwarded to caller contract; `usize` is pinned to 8 bytes above.
    unsafe { send(HcType::RemHeapSize, [0; 5]) as usize }
}

/// Sends `HcType::AddLog` (`9`) to record a guest register and stack snapshot into
/// the hypervisor log ring.
///
/// Returns `true` if the 64-bit hypervisor return value is nonzero.
///
/// # Safety
/// Compatible `hyperv-attachment` must be active in Ring -1 and ready to snapshot
/// the current guest registers and top 5 `u64` stack words at `rsp`.
pub unsafe fn add_log() -> bool {
    // SAFETY: Forwarded to caller contract.
    unsafe { send(HcType::AddLog, [0; 5]) != 0 }
}

/// Sends `HcType::FlushLogs` (`10`) to copy `n = min(count, ring.len())` queued log
/// entries into `out` and returns the number of copied entries (or `0`).
///
/// Matches `hypercall.cpp::flush_logs` and backend `logs::flush`:
/// - Passes `out`'s address in `args[0]` and exact `count` in `args[1]` without
///   client-side clamping or extra validation.
/// - If `n == 0` (`count == 0` or the ring is empty), the backend returns `0` with
///   no effect: no SLAT, guest-table, or guest-memory accesses and no ring clear.
/// - If the guest copy fails, the backend returns `0` and retains the entire ring
///   intact, though an earlier page-bounded prefix may already have been written into
///   `out` (copying is not all-or-nothing / atomic).
/// - If a positive copy (`n > 0`) succeeds, the backend clears the **entire** ring
///   even when `count < ring.len()` limited the copied count (unreturned entries are
///   discarded rather than paginated) and returns `n`.
///
/// # Safety
/// - Compatible `hyperv-attachment` must be active in Ring -1.
/// - When `count == 0` (so `n == 0` regardless of ring length), the backend performs
///   no guest table walk or memory access; `out` may be arbitrary (including null).
/// - When `count > 0`, `out` must be non-null, aligned to `align_of::<LogEntry>()` (8),
///   carry valid writable provenance for at least `usize::from(count)` contiguous
///   `LogEntry` elements (`usize::from(count) * size_of::<LogEntry>()` bytes without
///   address wrap), and point to a live, already-initialized (e.g. zero-initialized)
///   resident allocation for the full call (never `MaybeUninit`, as the hypervisor
///   cannot service guest page faults, `PORTING.md` §5 #13).
/// - Destination writes must not overlap or corrupt hypervisor/attachment state
///   (including the log ring/lock, code, heap, active host stack, or allocator state)
///   or live page tables required during the transfer.
/// - No live Rust references (`&` or `&mut`) may alias the `count`-entry span, and no
///   concurrent reads or writes may race with the hypervisor writeback during the call.
pub unsafe fn flush_logs(out: *mut LogEntry, count: u16) -> usize {
    let out_addr = out.expose_provenance() as u64;
    // SAFETY: Forwarded to caller contract; `usize` is pinned to 8 bytes above.
    unsafe { send(HcType::FlushLogs, [out_addr, u64::from(count), 0, 0, 0]) as usize }
}

#[cfg(test)]
mod test_transport {
    use core::cell::Cell;

    use shared::hypercall::HcParams;

    type RawTransportFn = unsafe fn(*const (), *const HcParams) -> u64;

    std::thread_local! {
        static ACTIVE: Cell<Option<(RawTransportFn, *const ())>> = const { Cell::new(None) };
    }

    /// Dispatches a test hypercall to the active thread-local mock transport.
    ///
    /// # Safety
    /// `params` must point to a live, aligned, initialized `HcParams` for the
    /// duration of this call only; mock callbacks must not retain or dereference
    /// `params` after returning.
    pub(super) unsafe fn dispatch(params: *const HcParams) -> u64 {
        let Some((call, ctx)) = ACTIVE.with(Cell::get) else {
            panic!("hypercall invoked in test without an active mock transport");
        };
        // SAFETY: `with_mock_transport` keeps `ctx` pointing to a live, unmoved `F`
        // for the full dynamic extent of `ResetGuard`, and `params` is valid for
        // reading only during this callback invocation.
        unsafe { call(ctx, params) }
    }

    struct ResetGuard(Option<(RawTransportFn, *const ())>);

    impl Drop for ResetGuard {
        fn drop(&mut self) {
            ACTIVE.with(|slot| slot.set(self.0));
        }
    }

    /// Runs `body` with a thread-local pure-Rust mock hypercall transport installed.
    /// Restores any previous transport on both normal return and unwind.
    ///
    /// The `*const HcParams` pointer passed to `handler` points to `send`'s stack
    /// payload and is valid for reading only for the duration of that callback
    /// invocation; handlers must never retain or dereference it after returning.
    pub(super) fn with_mock_transport<F, R>(handler: F, body: impl FnOnce() -> R) -> R
    where
        F: Fn(*const HcParams) -> u64,
    {
        unsafe fn trampoline<F: Fn(*const HcParams) -> u64>(
            ctx: *const (),
            params: *const HcParams,
        ) -> u64 {
            // SAFETY: `ctx` was created from `&raw const handler` in `with_mock_transport`
            // and remains live and unmoved until `_guard` drops before `handler`.
            let f = unsafe { &*ctx.cast::<F>() };
            f(params)
        }

        let handler = handler;
        let ctx = (&raw const handler).cast::<()>();
        let prev = ACTIVE.with(|slot| slot.replace(Some((trampoline::<F>, ctx))));
        let _guard = ResetGuard(prev);
        body()
    }
}

#[cfg(test)]
mod tests {
    use core::cell::{Cell, RefCell};
    use core::mem::{align_of, align_of_val, offset_of, size_of};
    use std::alloc::{Layout, alloc_zeroed, dealloc};
    use std::any::Any;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::{Condvar, Mutex, PoisonError};
    use std::time::{Duration, Instant};

    use shared::hypercall::{HcInfo, HcParams, HcType};
    use shared::log::LogEntry;

    use super::test_transport::with_mock_transport;
    use super::{
        add_log, build_params, curr_cr3, flush_logs, hide_page, hook_add, hook_remove, phys_copy,
        rem_heap_size, test as hc_test, translate_va, virt_copy,
    };

    // Independent literal key-shifted base: `0x08A3_B55C_7927 << 16`.
    const LITERAL_INFO_BASE: u64 = 0x08A3_B55C_7927_0000;
    const EXPECTED_NO_MOCK_PANIC: &str =
        "hypercall invoked in test without an active mock transport";

    fn panic_payload_str(payload: &(dyn Any + Send)) -> Option<&str> {
        if let Some(s) = payload.downcast_ref::<&'static str>() {
            Some(*s)
        } else if let Some(s) = payload.downcast_ref::<String>() {
            Some(s.as_str())
        } else {
            None
        }
    }

    struct ZeroedLogBacking {
        ptr: *mut LogEntry,
        layout: Layout,
    }

    impl ZeroedLogBacking {
        fn new(count: usize) -> Self {
            assert!(count > 0);
            let layout =
                Layout::array::<LogEntry>(count).expect("valid contiguous LogEntry layout");
            // SAFETY: `count > 0` and `size_of::<LogEntry>() == 184`, so `layout.size() > 0`.
            let raw = unsafe { alloc_zeroed(layout) };
            assert!(!raw.is_null(), "failed to allocate zeroed LogEntry backing");
            Self {
                ptr: raw.cast::<LogEntry>(),
                layout,
            }
        }

        fn as_mut_ptr(&self) -> *mut LogEntry {
            self.ptr
        }
    }

    impl Drop for ZeroedLogBacking {
        fn drop(&mut self) {
            // SAFETY: `self.ptr` was allocated via `alloc_zeroed` with `self.layout`.
            unsafe { dealloc(self.ptr.cast::<u8>(), self.layout) };
        }
    }

    struct BoundedRendezvous {
        state: Mutex<(usize, bool)>,
        cvar: Condvar,
        parties: usize,
    }

    struct RendezvousAbortGuard<'a> {
        rendezvous: &'a BoundedRendezvous,
        armed: bool,
    }

    impl<'a> RendezvousAbortGuard<'a> {
        fn new(rendezvous: &'a BoundedRendezvous) -> Self {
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

    impl BoundedRendezvous {
        fn new(parties: usize) -> Self {
            Self {
                state: Mutex::new((0, false)),
                cvar: Condvar::new(),
                parties,
            }
        }

        fn abort(&self) {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.1 = true;
            self.cvar.notify_all();
        }

        fn arrive_and_wait(&self, timeout: Duration) -> Result<(), &'static str> {
            let Some(deadline) = Instant::now().checked_add(timeout) else {
                self.abort();
                return Err("rendezvous deadline overflow");
            };
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.1 {
                return Err("rendezvous aborted by peer");
            }
            guard.0 += 1;
            if guard.0 >= self.parties {
                self.cvar.notify_all();
                return Ok(());
            }
            while guard.0 < self.parties && !guard.1 {
                let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                    guard.1 = true;
                    self.cvar.notify_all();
                    return Err("rendezvous timed out");
                };
                if remaining.is_zero() {
                    guard.1 = true;
                    self.cvar.notify_all();
                    return Err("rendezvous timed out");
                }
                let (next, wait_res) = self
                    .cvar
                    .wait_timeout(guard, remaining)
                    .unwrap_or_else(PoisonError::into_inner);
                guard = next;
                if wait_res.timed_out() && guard.0 < self.parties && !guard.1 {
                    guard.1 = true;
                    self.cvar.notify_all();
                    return Err("rendezvous timed out");
                }
            }
            if guard.1 {
                Err("rendezvous aborted by peer")
            } else {
                Ok(())
            }
        }
    }

    fn capture_single<R>(ret_val: u64, call: impl FnOnce() -> R) -> (HcParams, R) {
        let captured = RefCell::new(None::<HcParams>);
        let result = with_mock_transport(
            |params| {
                assert!(
                    !params.is_null(),
                    "transport received null HcParams pointer"
                );
                assert!(
                    params.is_aligned(),
                    "transport received misaligned HcParams pointer"
                );
                // SAFETY: `send` passes a valid, aligned, initialized `HcParams`.
                let snapshot = unsafe { *params };
                let prev = captured.borrow_mut().replace(snapshot);
                assert!(prev.is_none(), "expected exactly one hypercall dispatch");
                ret_val
            },
            call,
        );
        let recorded = captured
            .into_inner()
            .expect("expected hypercall wrapper to dispatch through transport");
        (recorded, result)
    }

    #[test]
    fn params_abi_layout_and_field_offsets_match_stub() {
        assert_eq!(size_of::<usize>(), 8);
        assert_eq!(size_of::<HcInfo>(), 8);
        assert_eq!(align_of::<HcInfo>(), 8);
        assert_eq!(size_of::<HcParams>(), 48);
        assert_eq!(align_of::<HcParams>(), 8);
        assert_eq!(offset_of!(HcParams, info), 0);
        assert_eq!(offset_of!(HcParams, args), 8);
        assert_eq!(size_of::<LogEntry>(), 184);
        assert_eq!(align_of::<LogEntry>(), 8);

        let p = HcParams {
            info: HcInfo::from_raw(0x08A3_B55C_7927_0003),
            args: [
                0x8100_0000_0000_0011,
                0x8200_0000_0000_0022,
                0x8300_0000_0000_0033,
                0x8400_0000_0000_0044,
                0x8500_0000_0000_0055,
            ],
        };

        let base = (&raw const p).cast::<u8>();
        // SAFETY: All fields lie within the single stack allocation `p`.
        unsafe {
            assert_eq!((&raw const p.info).cast::<u8>().offset_from(base), 0);
            assert_eq!((&raw const p.args[0]).cast::<u8>().offset_from(base), 8);
            assert_eq!((&raw const p.args[1]).cast::<u8>().offset_from(base), 16);
            assert_eq!((&raw const p.args[2]).cast::<u8>().offset_from(base), 24);
            assert_eq!((&raw const p.args[3]).cast::<u8>().offset_from(base), 32);
            assert_eq!((&raw const p.args[4]).cast::<u8>().offset_from(base), 40);
        }

        // Verify exact little-endian 48-byte wire representation matching `[rcx + 0..=40]`.
        // SAFETY: `HcParams` is 48 initialized bytes with no padding, and `[u8; 48]` has align 1.
        let raw_bytes: [u8; 48] = unsafe { core::ptr::read(base.cast::<[u8; 48]>()) };
        assert_eq!(
            u64::from_le_bytes(raw_bytes[0..8].try_into().unwrap()),
            0x08A3_B55C_7927_0003
        );
        assert_eq!(
            u64::from_le_bytes(raw_bytes[8..16].try_into().unwrap()),
            0x8100_0000_0000_0011
        );
        assert_eq!(
            u64::from_le_bytes(raw_bytes[16..24].try_into().unwrap()),
            0x8200_0000_0000_0022
        );
        assert_eq!(
            u64::from_le_bytes(raw_bytes[24..32].try_into().unwrap()),
            0x8300_0000_0000_0033
        );
        assert_eq!(
            u64::from_le_bytes(raw_bytes[32..40].try_into().unwrap()),
            0x8400_0000_0000_0044
        );
        assert_eq!(
            u64::from_le_bytes(raw_bytes[40..48].try_into().unwrap()),
            0x8500_0000_0000_0055
        );

        // Retain the actual native `send_hypercall` body for future native `--lib --no-run`
        // codegen without ever executing `cpuid`. Only this retention hook is native-only;
        // this test and all its ABI assertions remain active under Miri. Emitted machine
        // code and Win64 unwind metadata remain subject to later native codegen gates.
        #[cfg(not(miri))]
        {
            let transport: unsafe fn(*const HcParams) -> u64 = super::send_hypercall;
            let _ = core::hint::black_box(transport);
        }
    }

    #[test]
    fn build_params_packs_independent_literal_info_and_all_five_slots() {
        let cases: [(HcType, u64); 11] = [
            (HcType::Test, 0x08A3_B55C_7927_0000),
            (HcType::CurrCr3, 0x08A3_B55C_7927_0001),
            (HcType::PhysMemOp, 0x08A3_B55C_7927_0002),
            (HcType::VirtMemOp, 0x08A3_B55C_7927_0003),
            (HcType::TranslateVa, 0x08A3_B55C_7927_0004),
            (HcType::HookAdd, 0x08A3_B55C_7927_0005),
            (HcType::HookRemove, 0x08A3_B55C_7927_0006),
            (HcType::HidePage, 0x08A3_B55C_7927_0007),
            (HcType::RemHeapSize, 0x08A3_B55C_7927_0008),
            (HcType::AddLog, 0x08A3_B55C_7927_0009),
            (HcType::FlushLogs, 0x08A3_B55C_7927_000A),
        ];

        for (idx, (hc_type, expected_raw)) in cases.into_iter().enumerate() {
            assert_eq!(expected_raw, LITERAL_INFO_BASE | (idx as u64));
            let args = [
                0x8000_0000_0000_0001_u64 ^ ((idx as u64) << 40),
                0x9000_0000_0000_0002_u64 ^ ((idx as u64) << 32),
                0xA000_0000_0000_0003_u64 ^ ((idx as u64) << 24),
                0xB000_0000_0000_0004_u64 ^ ((idx as u64) << 16),
                0xC000_0000_0000_0005_u64 ^ ((idx as u64) << 8),
            ];
            let built = build_params(hc_type, args);
            assert_eq!(built.info.raw(), expected_raw);
            assert_eq!(built.info.hc_type(), Some(hc_type));
            assert_eq!(built.info.key(), 0x08A3_B55C_7927);
            assert_eq!(built.args, args);
        }
    }

    #[test]
    fn zero_arg_wrappers_dispatch_exact_info_zero_slots_and_64bit_returns() {
        let return_witnesses: [u64; 5] =
            [0, 1, 0x0000_0001_0000_0000, 0x8000_DEAD_BEEF_CAFE, u64::MAX];

        for expected in return_witnesses {
            let (p_test, r_test) = capture_single(expected, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { hc_test() }
            });
            assert_eq!(p_test.info.raw(), 0x08A3_B55C_7927_0000);
            assert_eq!(p_test.args, [0, 0, 0, 0, 0]);
            assert_eq!(r_test, expected);

            let (p_cr3, r_cr3) = capture_single(expected, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { curr_cr3() }
            });
            assert_eq!(p_cr3.info.raw(), 0x08A3_B55C_7927_0001);
            assert_eq!(p_cr3.args, [0, 0, 0, 0, 0]);
            assert_eq!(r_cr3, expected);

            let (p_heap, r_heap) = capture_single(expected, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { rem_heap_size() }
            });
            assert_eq!(p_heap.info.raw(), 0x08A3_B55C_7927_0008);
            assert_eq!(p_heap.args, [0, 0, 0, 0, 0]);
            assert_eq!(r_heap, expected as usize);

            let (p_log, r_log) = capture_single(expected, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { add_log() }
            });
            assert_eq!(p_log.info.raw(), 0x08A3_B55C_7927_0009);
            assert_eq!(p_log.args, [0, 0, 0, 0, 0]);
            assert_eq!(r_log, expected != 0);
        }
    }

    #[test]
    fn phys_copy_and_virt_copy_map_exact_distinct_highbit_slots_and_asymmetric_zeros() {
        let phys_cases: [(u64, u64, u64); 4] = [
            (
                0x8000_0000_1111_1000,
                0x9000_0000_2222_2000,
                0xA000_0000_0000_0040,
            ),
            (0, 0xFEDC_BA98_7654_3210, 0x8000_0000_0000_0008),
            (0x8000_1234_5678_9ABC, 0, 0x0000_0001_0000_0001),
            (0xFFFF_0000_0000_0001, 0x8000_0000_0000_0002, 0),
        ];

        for (src, dst, size) in phys_cases {
            let (params, ok) = capture_single(1, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { phys_copy(src, dst, size) }
            });
            assert_eq!(params.info.raw(), 0x08A3_B55C_7927_0002);
            assert_eq!(params.args, [src, dst, size, 0, 0]);
            assert!(ok);
        }

        let virt_cases: [(u64, u64, u64, u64, u64); 6] = [
            (
                0x8000_0000_0010_0000,
                0xFFFF_F801_1111_1111,
                0x9000_0000_0020_0000,
                0xFFFF_F802_2222_2222,
                0xA000_0000_0000_0100,
            ),
            (0, 0x8001, 0x8002, 0x8003, 0x8004),
            (0x8001, 0, 0x8002, 0x8003, 0x8004),
            (0x8001, 0x8002, 0, 0x8003, 0x8004),
            (0x8001, 0x8002, 0x8003, 0, 0x8004),
            (0x8001, 0x8002, 0x8003, 0x8004, 0),
        ];

        for (src_cr3, src_va, dest_cr3, dest_va, size) in virt_cases {
            let (params, ok) = capture_single(1, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { virt_copy(src_cr3, src_va, dest_cr3, dest_va, size) }
            });
            assert_eq!(params.info.raw(), 0x08A3_B55C_7927_0003);
            assert_eq!(params.args, [src_cr3, src_va, dest_cr3, dest_va, size]);
            assert!(ok);
        }
    }

    #[test]
    fn translate_va_hook_and_hide_wrappers_map_exact_slots_and_zero_unused_tail() {
        let translate_cases: [(u64, u64, u64); 4] = [
            (
                0x8000_0000_001A_B000,
                0xFFFF_F800_1234_5678,
                0x8000_DEAD_BEEF_F000,
            ),
            (0, 0xFFFF_8000_0000_0001, 0),
            (0x0000_0000_001A_C000, 0, 0x0000_0000_0000_1000),
            (u64::MAX, 0x8000_0000_0000_0000, u64::MAX),
        ];

        for (cr3, va, ret) in translate_cases {
            let (params, gpa) = capture_single(ret, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { translate_va(cr3, va) }
            });
            assert_eq!(params.info.raw(), 0x08A3_B55C_7927_0004);
            assert_eq!(params.args, [cr3, va, 0, 0, 0]);
            assert_eq!(gpa, ret);
        }

        let hook_add_cases: [(u64, u64); 3] = [
            (0x8000_0000_0040_0000, 0xC000_0000_0050_0000),
            (0, 0x8000_0000_0060_0000),
            (0x8000_0000_0070_0000, 0),
        ];

        for (target_gpa, shadow_gpa) in hook_add_cases {
            let (params, ok) = capture_single(1, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { hook_add(target_gpa, shadow_gpa) }
            });
            assert_eq!(params.info.raw(), 0x08A3_B55C_7927_0005);
            assert_eq!(params.args, [target_gpa, shadow_gpa, 0, 0, 0]);
            assert!(ok);
        }

        for target_gpa in [0_u64, 0x0000_0000_0012_3000, 0x8000_FFFF_FFFF_F000] {
            let (p_rem, ok_rem) = capture_single(1, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { hook_remove(target_gpa) }
            });
            assert_eq!(p_rem.info.raw(), 0x08A3_B55C_7927_0006);
            assert_eq!(p_rem.args, [target_gpa, 0, 0, 0, 0]);
            assert!(ok_rem);

            let (p_hide, ok_hide) = capture_single(1, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { hide_page(target_gpa) }
            });
            assert_eq!(p_hide.info.raw(), 0x08A3_B55C_7927_0007);
            assert_eq!(p_hide.args, [target_gpa, 0, 0, 0, 0]);
            assert!(ok_hide);
        }
    }

    #[test]
    fn bool_wrappers_convert_any_nonzero_64bit_return_to_true() {
        let return_cases: [(u64, bool); 6] = [
            (0x0000_0000_0000_0000, false),
            (0x0000_0000_0000_0001, true),
            (0x0000_0000_0000_0002, true),
            (0x0000_0001_0000_0000, true),
            (0x8000_0000_0000_0000, true),
            (0xFFFF_FFFF_FFFF_FFFF, true),
        ];

        for (raw_ret, expected) in return_cases {
            let (_, r_phys) = capture_single(raw_ret, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { phys_copy(0x1000, 0x2000, 8) }
            });
            assert_eq!(r_phys, expected, "phys_copy raw_ret={raw_ret:#x}");

            let (_, r_virt) = capture_single(raw_ret, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { virt_copy(0x1000, 0x2000, 0x3000, 0x4000, 8) }
            });
            assert_eq!(r_virt, expected, "virt_copy raw_ret={raw_ret:#x}");

            let (_, r_add) = capture_single(raw_ret, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { hook_add(0x5000, 0x6000) }
            });
            assert_eq!(r_add, expected, "hook_add raw_ret={raw_ret:#x}");

            let (_, r_rem) = capture_single(raw_ret, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { hook_remove(0x5000) }
            });
            assert_eq!(r_rem, expected, "hook_remove raw_ret={raw_ret:#x}");

            let (_, r_hide) = capture_single(raw_ret, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { hide_page(0x7000) }
            });
            assert_eq!(r_hide, expected, "hide_page raw_ret={raw_ret:#x}");

            let (_, r_log) = capture_single(raw_ret, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { add_log() }
            });
            assert_eq!(r_log, expected, "add_log raw_ret={raw_ret:#x}");
        }
    }

    #[test]
    fn flush_logs_preserves_pointer_identity_u16_counts_and_initialized_output_sentinels() {
        // Explicitly zero-initialized, 8-byte-aligned resident output buffer per PORTING §5 #13.
        let mut zeroed_buf = [LogEntry::default(); 4];
        assert!(align_of_val(&zeroed_buf) >= 8);
        for entry in &zeroed_buf {
            // SAFETY: `LogEntry` is 184 initialized bytes with no padding (`16 + 2 + 5 = 23` u64s).
            let entry_bytes: [u8; 184] =
                unsafe { core::ptr::read((&raw const *entry).cast::<[u8; 184]>()) };
            assert!(
                entry_bytes.iter().all(|&b| b == 0),
                "LogEntry::default() must be completely zero-initialized"
            );
        }

        let base_ptr: *mut LogEntry = zeroed_buf.as_mut_ptr();
        let base_addr = base_ptr.addr() as u64;
        // SAFETY: `zeroed_buf` has 4 elements; offset 1 is strictly in-bounds.
        let second_ptr: *mut LogEntry = unsafe { base_ptr.add(1) };
        let second_addr = second_ptr.addr() as u64;
        assert_eq!(second_addr - base_addr, 184);

        // Small-buffer count checks within the 4-entry stack array.
        for (count, mock_ret) in [(0_u16, 0_u64), (1_u16, 1_u64)] {
            let (params, flushed) = capture_single(mock_ret, || {
                // SAFETY: Pure mock transport active; `base_ptr` points to 4 aligned,
                // zero-initialized `LogEntry` elements (`count <= 4`).
                unsafe { flush_logs(base_ptr, count) }
            });
            assert_eq!(params.info.raw(), 0x08A3_B55C_7927_000A);
            assert_eq!(params.args, [base_addr, u64::from(count), 0, 0, 0]);
            assert_eq!(flushed, mock_ret as usize);
        }

        // Distinct offset pointer identity check (3 elements starting at index 1 fit in 4).
        let (params_off, flushed_off) = capture_single(2, || {
            // SAFETY: Pure mock transport active; `second_ptr` points to 3 contiguous
            // aligned, zero-initialized `LogEntry` elements.
            unsafe { flush_logs(second_ptr, 3) }
        });
        assert_eq!(params_off.info.raw(), 0x08A3_B55C_7927_000A);
        assert_eq!(params_off.args, [second_addr, 3, 0, 0, 0]);
        assert_eq!(flushed_off, 2);

        // Full u16 count-forwarding cases backed by an adequate zero-initialized heap
        // allocation (`u16::MAX` contiguous `LogEntry` elements) so every call satisfies
        // `flush_logs`'s memory contract without client-side clamping.
        let count_backing = ZeroedLogBacking::new(usize::from(u16::MAX));
        let backing_ptr: *mut LogEntry = count_backing.as_mut_ptr();
        let backing_addr = backing_ptr.addr() as u64;
        assert!(backing_ptr.is_aligned());
        assert_ne!(backing_addr, base_addr);
        // SAFETY: `count_backing` owns `u16::MAX` contiguous zero-initialized entries.
        unsafe {
            assert_eq!(core::ptr::read(backing_ptr), LogEntry::default());
            assert_eq!(
                core::ptr::read(backing_ptr.add(usize::from(u16::MAX) - 1)),
                LogEntry::default()
            );
        }

        let count_cases: [(u16, u64); 6] = [
            (0, 0),
            (1, 1),
            (800, 800),
            (0x7FFF, 0x0000_0000_0000_7FFF),
            (0x8000, 0x8000_0000_0000_0005),
            (u16::MAX, u64::MAX),
        ];

        for (count, mock_ret) in count_cases {
            // Address-only check: mock transport compares `args[0]` as an integer and
            // never casts or dereferences `args[0]` back to a pointer.
            let (params, flushed) = capture_single(mock_ret, || {
                // SAFETY: Pure mock transport active; `backing_ptr` points to `u16::MAX`
                // contiguous aligned, zero-initialized `LogEntry` elements (`count <= u16::MAX`).
                unsafe { flush_logs(backing_ptr, count) }
            });
            assert_eq!(params.info.raw(), 0x08A3_B55C_7927_000A);
            assert_eq!(params.args, [backing_addr, u64::from(count), 0, 0, 0]);
            assert_eq!(flushed, mock_ret as usize);
        }

        // Live initialized output buffer with distinct sentinel payloads to ensure
        // no wrong aliasing or unintended mutation occurs across mock dispatch.
        let mut sentinel_buf = [LogEntry::default(); 2];
        sentinel_buf[0].regs.rax = 0x1111_2222_3333_4444;
        sentinel_buf[0].rip = 0xFFFF_F801_AAAA_BBBB;
        sentinel_buf[0].cr3 = 0x0000_0000_001A_D000;
        sentinel_buf[0].stack_data = [0xA1, 0xA2, 0xA3, 0xA4, 0xA5];
        sentinel_buf[1].regs.r15 = 0x5555_6666_7777_8888;
        sentinel_buf[1].rip = 0xFFFF_F802_CCCC_DDDD;
        sentinel_buf[1].cr3 = 0x0000_0000_002B_E000;
        sentinel_buf[1].stack_data = [0xB1, 0xB2, 0xB3, 0xB4, 0xB5];

        let sentinel_ptr: *mut LogEntry = sentinel_buf.as_mut_ptr();
        let sentinel_addr = sentinel_ptr.addr() as u64;
        assert_ne!(sentinel_addr, base_addr);
        assert_ne!(sentinel_addr, backing_addr);

        let (params_sent, flushed_sent) = capture_single(2, || {
            // SAFETY: Pure mock transport active; temporary raw pointer preserves provenance
            // without creating a conflicting `&mut` alias during mock inspection.
            unsafe { flush_logs(sentinel_ptr, 2) }
        });
        assert_eq!(params_sent.info.raw(), 0x08A3_B55C_7927_000A);
        assert_eq!(params_sent.args, [sentinel_addr, 2, 0, 0, 0]);
        assert_eq!(flushed_sent, 2);

        // Verify sentinel contents remain intact after the pure mock call.
        assert_eq!(sentinel_buf[0].regs.rax, 0x1111_2222_3333_4444);
        assert_eq!(sentinel_buf[0].rip, 0xFFFF_F801_AAAA_BBBB);
        assert_eq!(sentinel_buf[0].cr3, 0x0000_0000_001A_D000);
        assert_eq!(sentinel_buf[0].stack_data, [0xA1, 0xA2, 0xA3, 0xA4, 0xA5]);
        assert_eq!(sentinel_buf[1].regs.r15, 0x5555_6666_7777_8888);
        assert_eq!(sentinel_buf[1].rip, 0xFFFF_F802_CCCC_DDDD);
        assert_eq!(sentinel_buf[1].cr3, 0x0000_0000_002B_E000);
        assert_eq!(sentinel_buf[1].stack_data, [0xB1, 0xB2, 0xB3, 0xB4, 0xB5]);

        // Fresh small initialized writeback fixture: `writeback_buf` has never had its
        // provenance exposed before calling public `flush_logs` (`expected_target_addr`
        // uses `.addr()` only). Inside the mock callback, the write pointer is recovered
        // strictly from `params.args[0]` via `with_exposed_provenance_mut`, with no live
        // Rust references aliasing `writeback_buf` across the write. Any Miri exposed-
        // provenance (`inttoptr`) warning here is expected limited coverage, not suppressed
        // and not hardware verification.
        let mut writeback_buf = [LogEntry::default(); 4];
        writeback_buf[0].regs.rax = 0xDEAD_0000_0000_0001;
        writeback_buf[0].rip = 0xFFFF_F800_0000_0010;
        writeback_buf[0].cr3 = 0x0000_0000_0010_0000;
        writeback_buf[0].stack_data = [0x11, 0x12, 0x13, 0x14, 0x15];
        writeback_buf[1].regs.rbx = 0xCAFE_0000_0000_0001;
        writeback_buf[2].regs.rcx = 0xCAFE_0000_0000_0002;
        writeback_buf[3].regs.r15 = 0xDEAD_0000_0000_0004;
        writeback_buf[3].rip = 0xFFFF_F800_0000_0040;
        writeback_buf[3].cr3 = 0x0000_0000_0040_0000;
        writeback_buf[3].stack_data = [0x41, 0x42, 0x43, 0x44, 0x45];

        let guard_before = writeback_buf[0];
        let guard_after = writeback_buf[3];

        let mut written_0 = LogEntry::default();
        written_0.regs.rax = 0x0123_4567_89AB_CDEF;
        written_0.regs.rdx = 0x1020_3040_5060_7080;
        written_0.rip = 0xFFFF_F803_1111_2222;
        written_0.cr3 = 0x0000_0000_003C_F000;
        written_0.stack_data = [0xC1, 0xC2, 0xC3, 0xC4, 0xC5];

        let mut written_1 = LogEntry::default();
        written_1.regs.r8 = 0xFEDC_BA98_7654_3210;
        written_1.regs.r14 = 0x90A0_B0C0_D0E0_F000;
        written_1.rip = 0xFFFF_F804_3333_4444;
        written_1.cr3 = 0x0000_0000_004D_E000;
        written_1.stack_data = [0xD1, 0xD2, 0xD3, 0xD4, 0xD5];

        assert_ne!(written_0, written_1);
        assert_ne!(written_0, writeback_buf[1]);
        assert_ne!(written_1, writeback_buf[2]);
        assert_ne!(written_0, guard_before);
        assert_ne!(written_1, guard_after);

        let wb_base: *mut LogEntry = (&raw mut writeback_buf).cast::<LogEntry>();
        // SAFETY: `writeback_buf` has 4 elements; index 1 leaves 2 target slots plus a trailing guard.
        let target_ptr: *mut LogEntry = unsafe { wb_base.add(1) };
        let expected_target_addr = target_ptr.addr() as u64;

        let flushed_wb = with_mock_transport(
            |params| {
                // SAFETY: `send` passes a valid, aligned, initialized `HcParams` for this callback only.
                let p = unsafe { *params };
                assert_eq!(p.info.raw(), 0x08A3_B55C_7927_000A);
                assert_eq!(p.args, [expected_target_addr, 2, 0, 0, 0]);

                let out_ptr: *mut LogEntry =
                    core::ptr::with_exposed_provenance_mut(p.args[0] as usize);
                assert!(out_ptr.is_aligned());
                // SAFETY: Public `flush_logs` exposed writable provenance for 2 contiguous
                // `LogEntry` slots at `target_ptr`, and no live Rust references alias
                // `writeback_buf` across this write.
                unsafe {
                    out_ptr.write(written_0);
                    out_ptr.add(1).write(written_1);
                }
                2
            },
            || {
                // SAFETY: Mock transport active; `target_ptr` points to 2 contiguous aligned,
                // initialized, writable `LogEntry` elements with no live Rust references.
                unsafe { flush_logs(target_ptr, 2) }
            },
        );

        assert_eq!(flushed_wb, 2);
        assert_eq!(writeback_buf[0], guard_before);
        assert_eq!(writeback_buf[1], written_0);
        assert_eq!(writeback_buf[2], written_1);
        assert_eq!(writeback_buf[3], guard_after);

        // Zero-count null-pointer passthrough confirms no silent client-side validation
        // alters C++ argument forwarding semantics.
        let (params_null, flushed_null) = capture_single(0, || {
            // SAFETY: Pure mock transport active; `count == 0` requires no output buffer.
            unsafe { flush_logs(core::ptr::null_mut(), 0) }
        });
        assert_eq!(params_null.info.raw(), 0x08A3_B55C_7927_000A);
        assert_eq!(params_null.args, [0, 0, 0, 0, 0]);
        assert_eq!(flushed_null, 0);
    }

    #[test]
    fn mock_transport_fail_closed_nested_and_unwind_restoration() {
        // Without an installed mock transport, test dispatch fails closed rather than
        // executing `cpuid` or returning a dummy success.
        let unguarded = catch_unwind(|| {
            // SAFETY: In `#[cfg(test)]`, `dispatch_hypercall` panics when no mock is active.
            unsafe { hc_test() }
        });
        let unguarded_err = unguarded.expect_err("unguarded dispatch must panic");
        assert_eq!(
            panic_payload_str(unguarded_err.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );

        let events = RefCell::new(Vec::<(&'static str, u64)>::new());

        with_mock_transport(
            |params| {
                // SAFETY: `send` passes a valid, initialized `HcParams` for this callback only.
                let raw = unsafe { (*params).info.raw() };
                events.borrow_mut().push(("outer", raw));
                0x1111_0000_0000_0001
            },
            || {
                // SAFETY: Outer mock transport is active.
                assert_eq!(unsafe { hc_test() }, 0x1111_0000_0000_0001);

                // Nested normal return restores outer transport.
                with_mock_transport(
                    |params| {
                        // SAFETY: `send` passes a valid, initialized `HcParams` for this callback only.
                        let raw = unsafe { (*params).info.raw() };
                        events.borrow_mut().push(("inner-ok", raw));
                        0x2222_0000_0000_0002
                    },
                    || {
                        // SAFETY: Inner mock transport is active.
                        assert_eq!(unsafe { curr_cr3() }, 0x2222_0000_0000_0002);
                    },
                );

                // SAFETY: Outer mock transport is restored after normal return.
                assert_eq!(unsafe { rem_heap_size() }, 0x1111_0000_0000_0001_usize);

                // Nested body panic unwind also restores outer transport.
                let inner_panic = catch_unwind(AssertUnwindSafe(|| {
                    with_mock_transport(
                        |params| {
                            // SAFETY: `send` passes a valid, initialized `HcParams` for this callback only.
                            let raw = unsafe { (*params).info.raw() };
                            events.borrow_mut().push(("inner-panic", raw));
                            0x3333_0000_0000_0003
                        },
                        || {
                            // SAFETY: Inner mock transport is active.
                            assert!(unsafe { add_log() });
                            panic!("simulated inner test failure");
                        },
                    );
                }));
                let inner_err = inner_panic.expect_err("inner body panic must unwind");
                assert_eq!(
                    panic_payload_str(inner_err.as_ref()),
                    Some("simulated inner test failure")
                );

                // SAFETY: Outer mock transport is restored after inner body unwind.
                assert_eq!(
                    unsafe { translate_va(0x1000, 0x2000) },
                    0x1111_0000_0000_0001
                );

                // Panic originating inside a nested handler also restores outer transport.
                let inner_handler_panic = catch_unwind(AssertUnwindSafe(|| {
                    with_mock_transport(
                        |params| {
                            // SAFETY: `send` passes a valid, initialized `HcParams` for this callback only.
                            let raw = unsafe { (*params).info.raw() };
                            events.borrow_mut().push(("inner-handler-panic", raw));
                            panic!("simulated nested handler panic");
                        },
                        || {
                            // SAFETY: Inner mock transport is active and panics inside callback.
                            let _ = unsafe { hide_page(0x9000) };
                        },
                    );
                }));
                let inner_handler_err =
                    inner_handler_panic.expect_err("nested handler panic must unwind");
                assert_eq!(
                    panic_payload_str(inner_handler_err.as_ref()),
                    Some("simulated nested handler panic")
                );

                // SAFETY: Outer mock transport is restored after nested handler unwind.
                assert_eq!(unsafe { hc_test() }, 0x1111_0000_0000_0001);
            },
        );

        assert_eq!(
            *events.borrow(),
            vec![
                ("outer", 0x08A3_B55C_7927_0000),
                ("inner-ok", 0x08A3_B55C_7927_0001),
                ("outer", 0x08A3_B55C_7927_0008),
                ("inner-panic", 0x08A3_B55C_7927_0009),
                ("outer", 0x08A3_B55C_7927_0004),
                ("inner-handler-panic", 0x08A3_B55C_7927_0007),
                ("outer", 0x08A3_B55C_7927_0000),
            ]
        );

        // After outer scope exits, transport is cleared back to fail-closed `None`.
        let post_unguarded = catch_unwind(|| {
            // SAFETY: In `#[cfg(test)]`, `dispatch_hypercall` panics when no mock is active.
            unsafe { hc_test() }
        });
        let post_err = post_unguarded.expect_err("post-outer dispatch must panic");
        assert_eq!(
            panic_payload_str(post_err.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );

        // Bounded reentry into the same handler and nesting a new transport from inside
        // the handler, with short `RefCell` borrows released before every nested call.
        let reentry_depth = Cell::new(0_usize);
        let reentry_events = RefCell::new(Vec::<(&'static str, u64)>::new());

        let reentry_ret = with_mock_transport(
            |params| {
                // SAFETY: `send` passes a valid, aligned, initialized `HcParams` for this callback only.
                let raw = unsafe { (*params).info.raw() };
                let step = reentry_depth.get();
                reentry_depth.set(step + 1);
                match step {
                    0 => {
                        reentry_events
                            .borrow_mut()
                            .push(("reentry-outer-enter", raw));
                        // SAFETY: Reentrant dispatch to the same active mock handler.
                        let same_ret = unsafe { curr_cr3() };
                        assert_eq!(same_ret, 0x4444_0000_0000_0001);

                        let nested_ret = with_mock_transport(
                            |inner_params| {
                                // SAFETY: `send` passes a valid, aligned, initialized `HcParams` for this callback only.
                                let inner_raw = unsafe { (*inner_params).info.raw() };
                                reentry_events
                                    .borrow_mut()
                                    .push(("nested-from-handler", inner_raw));
                                0x5555_0000_0000_0002
                            },
                            || {
                                // SAFETY: Nested mock transport installed inside handler is active.
                                unsafe { rem_heap_size() }
                            },
                        );
                        assert_eq!(nested_ret, 0x5555_0000_0000_0002_usize);

                        // SAFETY: Same outer handler was restored after nested scope exited.
                        assert!(unsafe { add_log() });
                        reentry_events
                            .borrow_mut()
                            .push(("reentry-outer-exit", raw));
                        same_ret ^ 0x0000_FFFF_0000_0000
                    }
                    1 => {
                        reentry_events
                            .borrow_mut()
                            .push(("reentry-same-handler", raw));
                        0x4444_0000_0000_0001
                    }
                    2 => {
                        reentry_events
                            .borrow_mut()
                            .push(("reentry-after-nested", raw));
                        1
                    }
                    _ => panic!("unexpected reentry depth {step}"),
                }
            },
            || {
                // SAFETY: Reentrant mock transport is active.
                unsafe { hc_test() }
            },
        );
        assert_eq!(reentry_ret, 0x4444_FFFF_0000_0001);
        assert_eq!(reentry_depth.get(), 3);
        assert_eq!(
            *reentry_events.borrow(),
            vec![
                ("reentry-outer-enter", 0x08A3_B55C_7927_0000),
                ("reentry-same-handler", 0x08A3_B55C_7927_0001),
                ("nested-from-handler", 0x08A3_B55C_7927_0008),
                ("reentry-after-nested", 0x08A3_B55C_7927_0009),
                ("reentry-outer-exit", 0x08A3_B55C_7927_0000),
            ]
        );
        let post_reentry_err = catch_unwind(|| {
            // SAFETY: No mock transport active after reentry scope exits.
            unsafe { hc_test() }
        })
        .expect_err("post-reentry dispatch must panic");
        assert_eq!(
            panic_payload_str(post_reentry_err.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );

        // Outermost body unwind restores `None`.
        let outer_body_panic = catch_unwind(|| {
            with_mock_transport(
                |_params| 0x7777_0000_0000_0007,
                || {
                    // SAFETY: Outermost mock transport is active.
                    assert_eq!(unsafe { hc_test() }, 0x7777_0000_0000_0007);
                    panic!("simulated outermost body panic");
                },
            );
        });
        let outer_body_err = outer_body_panic.expect_err("outermost body panic must unwind");
        assert_eq!(
            panic_payload_str(outer_body_err.as_ref()),
            Some("simulated outermost body panic")
        );
        let after_outer_body_err = catch_unwind(|| {
            // SAFETY: Outermost body unwind restored `None`.
            unsafe { hc_test() }
        })
        .expect_err("dispatch after outermost body unwind must panic");
        assert_eq!(
            panic_payload_str(after_outer_body_err.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );

        // Outermost handler unwind restores `None`.
        let outer_handler_panic = catch_unwind(|| {
            with_mock_transport(
                |_params| panic!("simulated outermost handler panic"),
                || {
                    // SAFETY: Outermost mock transport is active and panics inside callback.
                    let _ = unsafe { hc_test() };
                },
            );
        });
        let outer_handler_err =
            outer_handler_panic.expect_err("outermost handler panic must unwind");
        assert_eq!(
            panic_payload_str(outer_handler_err.as_ref()),
            Some("simulated outermost handler panic")
        );
        let after_outer_handler_err = catch_unwind(|| {
            // SAFETY: Outermost handler unwind restored `None`.
            unsafe { hc_test() }
        })
        .expect_err("dispatch after outermost handler unwind must panic");
        assert_eq!(
            panic_payload_str(after_outer_handler_err.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );

        // Concurrent per-thread TLS isolation: two threads hold distinct active mock
        // transports simultaneously while a third unconfigured thread fails closed.
        // Abort guards ensure any early panic wakes all peers without stranding waits.
        const CONCURRENT_TIMEOUT: Duration = Duration::from_secs(5);
        let installed_gate = BoundedRendezvous::new(3);
        let done_gate = BoundedRendezvous::new(3);

        let (res_a, res_b, res_c) = std::thread::scope(|s| {
            let mut spawn_installed_guard = RendezvousAbortGuard::new(&installed_gate);
            let mut spawn_done_guard = RendezvousAbortGuard::new(&done_gate);

            let ha = s.spawn(|| {
                let mut g_installed = RendezvousAbortGuard::new(&installed_gate);
                let mut g_done = RendezvousAbortGuard::new(&done_gate);
                let seen = RefCell::new(Vec::<u64>::new());
                with_mock_transport(
                    |params| {
                        // SAFETY: `send` passes a valid, aligned, initialized `HcParams` for this callback only.
                        let raw = unsafe { (*params).info.raw() };
                        seen.borrow_mut().push(raw);
                        0xAAAA_0000_0000_0001
                    },
                    || {
                        installed_gate
                            .arrive_and_wait(CONCURRENT_TIMEOUT)
                            .expect("thread A installed_gate");
                        g_installed.disarm();

                        // SAFETY: Thread A's mock transport is active.
                        assert_eq!(unsafe { hc_test() }, 0xAAAA_0000_0000_0001);
                        // SAFETY: Thread A's mock transport is active.
                        assert_eq!(unsafe { curr_cr3() }, 0xAAAA_0000_0000_0001);

                        done_gate
                            .arrive_and_wait(CONCURRENT_TIMEOUT)
                            .expect("thread A done_gate");
                        g_done.disarm();
                    },
                );
                let after_err = catch_unwind(|| {
                    // SAFETY: Thread A's transport exited; dispatch fails closed.
                    unsafe { hc_test() }
                })
                .expect_err("thread A post-exit dispatch must panic");
                assert_eq!(
                    panic_payload_str(after_err.as_ref()),
                    Some(EXPECTED_NO_MOCK_PANIC)
                );
                seen.into_inner()
            });

            let hb = s.spawn(|| {
                let mut g_installed = RendezvousAbortGuard::new(&installed_gate);
                let mut g_done = RendezvousAbortGuard::new(&done_gate);
                let seen = RefCell::new(Vec::<u64>::new());
                with_mock_transport(
                    |params| {
                        // SAFETY: `send` passes a valid, aligned, initialized `HcParams` for this callback only.
                        let raw = unsafe { (*params).info.raw() };
                        seen.borrow_mut().push(raw);
                        0xBBBB_0000_0000_0002
                    },
                    || {
                        installed_gate
                            .arrive_and_wait(CONCURRENT_TIMEOUT)
                            .expect("thread B installed_gate");
                        g_installed.disarm();

                        // SAFETY: Thread B's mock transport is active.
                        assert_eq!(unsafe { rem_heap_size() }, 0xBBBB_0000_0000_0002_usize);
                        // SAFETY: Thread B's mock transport is active.
                        assert_eq!(
                            unsafe { translate_va(0x1111, 0x2222) },
                            0xBBBB_0000_0000_0002
                        );

                        done_gate
                            .arrive_and_wait(CONCURRENT_TIMEOUT)
                            .expect("thread B done_gate");
                        g_done.disarm();
                    },
                );
                let after_err = catch_unwind(|| {
                    // SAFETY: Thread B's transport exited; dispatch fails closed.
                    unsafe { hc_test() }
                })
                .expect_err("thread B post-exit dispatch must panic");
                assert_eq!(
                    panic_payload_str(after_err.as_ref()),
                    Some(EXPECTED_NO_MOCK_PANIC)
                );
                seen.into_inner()
            });

            let hc = s.spawn(|| {
                let mut g_installed = RendezvousAbortGuard::new(&installed_gate);
                let mut g_done = RendezvousAbortGuard::new(&done_gate);

                installed_gate
                    .arrive_and_wait(CONCURRENT_TIMEOUT)
                    .expect("thread C installed_gate");
                g_installed.disarm();

                let unconfigured_err = catch_unwind(|| {
                    // SAFETY: No mock transport installed on thread C; dispatch fails closed.
                    unsafe { hc_test() }
                })
                .expect_err("unconfigured thread C must fail closed");
                assert_eq!(
                    panic_payload_str(unconfigured_err.as_ref()),
                    Some(EXPECTED_NO_MOCK_PANIC)
                );

                done_gate
                    .arrive_and_wait(CONCURRENT_TIMEOUT)
                    .expect("thread C done_gate");
                g_done.disarm();
            });

            spawn_installed_guard.disarm();
            spawn_done_guard.disarm();

            (ha.join(), hb.join(), hc.join())
        });

        let seen_a = res_a.expect("thread A panicked");
        let seen_b = res_b.expect("thread B panicked");
        res_c.expect("thread C panicked");
        assert_eq!(seen_a, vec![0x08A3_B55C_7927_0000, 0x08A3_B55C_7927_0001]);
        assert_eq!(seen_b, vec![0x08A3_B55C_7927_0008, 0x08A3_B55C_7927_0004]);

        let final_unguarded_err = catch_unwind(|| {
            // SAFETY: Main thread still has no active mock transport.
            unsafe { hc_test() }
        })
        .expect_err("main thread dispatch must remain fail-closed");
        assert_eq!(
            panic_payload_str(final_unguarded_err.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );
    }
}
