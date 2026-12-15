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
use core::fmt;
use core::mem::{align_of, offset_of, size_of};

use shared::hypercall::{
    ALLOWED_KEY, HcInfo, HcMemStatus, HcParams, HcType, MAX_MEM_OP_LEN, MEM_OP_RESP_STATUS_MASK,
    MemOpRequest, MemOpResponse,
};
use shared::log::LogEntry;

use crate::arch::PAGE_SIZE;
use crate::nt::alloc::VirtualAllocBuf;

const MAX_MEM_OP_CHUNK: usize = MAX_MEM_OP_LEN as usize;
const PAGE_SIZE_USIZE: usize = PAGE_SIZE as usize;

// Compile-time ABI pins for the `HcParams` layout consumed by `send_hypercall`
// (`[rcx + 0..=40]`) and the 64-bit return / `LogEntry` / `MemOp*` alignment invariants.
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
const _: () = assert!(HcType::MemRead as u64 == 11);
const _: () = assert!(HcType::MemWrite as u64 == 12);
const _: () = assert!(MAX_MEM_OP_LEN == 64 * 1024);
const _: () = assert!(MAX_MEM_OP_CHUNK == 64 * 1024);
const _: () = assert!(PAGE_SIZE_USIZE == 4096);
const _: () = assert!(MAX_MEM_OP_CHUNK.is_multiple_of(PAGE_SIZE_USIZE));
const _: () = assert!(size_of::<MemOpRequest>() == 40);
const _: () = assert!(align_of::<MemOpRequest>() == 8);
const _: () = assert!(size_of::<MemOpResponse>() == 8);
const _: () = assert!(align_of::<MemOpResponse>() == 8);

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

/// High-level failure classification for [`MemOpError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemOpErrorKind {
    /// The hypercall returned without bit 31 (`MEM_OP_RESP_ACK_BIT`) set
    /// (for example, raw hardware `cpuid` leaf 0), indicating the attachment is not present.
    AttachmentNotPresent,
    /// The hypervisor acknowledged the call and returned a known non-`Ok` [`HcMemStatus`].
    HypervisorStatus(HcMemStatus),
    /// The hypervisor acknowledged the call with an unknown 16-bit status discriminant.
    UnknownStatus(u16),
    /// The hypervisor acknowledged [`HcMemStatus::Ok`] with a byte count that did not match
    /// the requested chunk length.
    UnexpectedByteCount { expected: u32, actual: u32 },
    /// Target address arithmetic overflowed `u64`.
    AddressOverflow,
    /// Local page-aligned staging buffer allocation (`VirtualAlloc`) failed.
    LocalAllocFailed,
    /// Local staging buffer working-set lock (`VirtualLock`) failed.
    LocalLockFailed,
}

/// Error returned by chunked [`mem_read`] and [`mem_write`] transfers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemOpError {
    /// Failure classification, distinguishing unacknowledged "attachment not present"
    /// responses from hypervisor status errors and local buffer preparation failures.
    pub kind: MemOpErrorKind,
    /// Decoded hypervisor status when acknowledged with a known [`HcMemStatus`], or `None`
    /// when unacknowledged ("attachment not present"), unknown-status, or failed locally.
    pub status: Option<HcMemStatus>,
    /// Raw 64-bit hypercall response (`MemOpResponse(0)` when failing locally before dispatch).
    pub raw_response: MemOpResponse,
    /// Cumulative number of bytes transferred prior to stopping on error.
    pub bytes_transferred: usize,
}

impl MemOpError {
    /// Returns `true` if the response lacked the hypervisor ACK bit ("attachment not present").
    #[inline]
    pub const fn is_attachment_not_present(&self) -> bool {
        matches!(self.kind, MemOpErrorKind::AttachmentNotPresent)
    }

    const fn attachment_not_present(raw_response: MemOpResponse, bytes_transferred: usize) -> Self {
        Self {
            kind: MemOpErrorKind::AttachmentNotPresent,
            status: None,
            raw_response,
            bytes_transferred,
        }
    }

    const fn hypervisor_status(
        status: HcMemStatus,
        raw_response: MemOpResponse,
        bytes_transferred: usize,
    ) -> Self {
        Self {
            kind: MemOpErrorKind::HypervisorStatus(status),
            status: Some(status),
            raw_response,
            bytes_transferred,
        }
    }

    const fn unknown_status(
        raw_status: u16,
        raw_response: MemOpResponse,
        bytes_transferred: usize,
    ) -> Self {
        Self {
            kind: MemOpErrorKind::UnknownStatus(raw_status),
            status: None,
            raw_response,
            bytes_transferred,
        }
    }

    const fn unexpected_byte_count(
        expected: u32,
        actual: u32,
        raw_response: MemOpResponse,
        bytes_transferred: usize,
    ) -> Self {
        Self {
            kind: MemOpErrorKind::UnexpectedByteCount { expected, actual },
            status: Some(HcMemStatus::Ok),
            raw_response,
            bytes_transferred,
        }
    }

    const fn address_overflow(bytes_transferred: usize) -> Self {
        Self {
            kind: MemOpErrorKind::AddressOverflow,
            status: None,
            raw_response: MemOpResponse(0),
            bytes_transferred,
        }
    }

    const fn local_alloc_failed(bytes_transferred: usize) -> Self {
        Self {
            kind: MemOpErrorKind::LocalAllocFailed,
            status: None,
            raw_response: MemOpResponse(0),
            bytes_transferred,
        }
    }

    const fn local_lock_failed(bytes_transferred: usize) -> Self {
        Self {
            kind: MemOpErrorKind::LocalLockFailed,
            status: None,
            raw_response: MemOpResponse(0),
            bytes_transferred,
        }
    }
}

impl fmt::Display for MemOpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            MemOpErrorKind::AttachmentNotPresent => write!(
                f,
                "attachment not present (raw={:#018x}, bytes_transferred={})",
                self.raw_response.raw(),
                self.bytes_transferred
            ),
            MemOpErrorKind::HypervisorStatus(status) => write!(
                f,
                "memory hypercall failed: {status:?} (raw={:#018x}, bytes_transferred={})",
                self.raw_response.raw(),
                self.bytes_transferred
            ),
            MemOpErrorKind::UnknownStatus(code) => write!(
                f,
                "memory hypercall returned unknown status {code:#06x} (raw={:#018x}, bytes_transferred={})",
                self.raw_response.raw(),
                self.bytes_transferred
            ),
            MemOpErrorKind::UnexpectedByteCount { expected, actual } => write!(
                f,
                "memory hypercall byte count mismatch: expected {expected}, got {actual} (raw={:#018x}, bytes_transferred={})",
                self.raw_response.raw(),
                self.bytes_transferred
            ),
            MemOpErrorKind::AddressOverflow => write!(
                f,
                "memory hypercall target address overflow (bytes_transferred={})",
                self.bytes_transferred
            ),
            MemOpErrorKind::LocalAllocFailed => write!(
                f,
                "memory hypercall local staging allocation failed (bytes_transferred={})",
                self.bytes_transferred
            ),
            MemOpErrorKind::LocalLockFailed => write!(
                f,
                "memory hypercall local staging lock failed (bytes_transferred={})",
                self.bytes_transferred
            ),
        }
    }
}

impl std::error::Error for MemOpError {}

/// Sends `HcType::MemRead` (`11`) with the exact [`MemOpRequest`] arguments (`args[0..5]`)
/// and returns the packed 64-bit [`MemOpResponse`].
///
/// # Safety
/// - Either the compatible `hyperv-attachment` handler is active in Ring -1 and ready to
///   service `HcType::MemRead`, or no attachment is loaded (yielding an unacknowledged
///   hardware `cpuid` leaf-0 value).
/// - When the attachment is active and `req.len > 0`, `req.buf_va` must refer to a valid,
///   resident, pre-touched, writable local buffer of at least `req.len` bytes with exposed
///   writable provenance and no conflicting live Rust references or concurrent accesses.
/// - `req.target_cr3` (when `MEM_OP_FLAG_PHYSICAL` is clear) and `req.target_addr` must be
///   valid for Ring -1 reading without triggering unintended MMIO side effects.
pub unsafe fn mem_read_raw(req: MemOpRequest) -> MemOpResponse {
    // SAFETY: Forwarded to caller contract.
    MemOpResponse::from_raw(unsafe { send(HcType::MemRead, req.to_args()) })
}

/// Sends `HcType::MemWrite` (`12`) with the exact [`MemOpRequest`] arguments (`args[0..5]`)
/// and returns the packed 64-bit [`MemOpResponse`].
///
/// # Safety
/// - Either the compatible `hyperv-attachment` handler is active in Ring -1 and ready to
///   service `HcType::MemWrite`, or no attachment is loaded (yielding an unacknowledged
///   hardware `cpuid` leaf-0 value).
/// - When the attachment is active and `req.len > 0`, `req.buf_va` must refer to a valid,
///   resident, pre-touched, initialized local buffer of at least `req.len` bytes with exposed
///   readable provenance and no conflicting `&mut` borrows or concurrent writes.
/// - Writing `req.len` bytes to `(req.target_cr3, req.target_addr)` must not corrupt
///   hypervisor/attachment state, OS/process invariants, MMIO, live page tables, or local
///   Rust aliasing/safety invariants.
pub unsafe fn mem_write_raw(req: MemOpRequest) -> MemOpResponse {
    // SAFETY: Forwarded to caller contract.
    MemOpResponse::from_raw(unsafe { send(HcType::MemWrite, req.to_args()) })
}

#[inline]
fn check_target_span(target_addr: u64, len: usize) -> bool {
    let Some(last_offset) = (len as u64).checked_sub(1) else {
        return true;
    };
    target_addr.checked_add(last_offset).is_some()
}

/// Faults every 4 KiB page of `buf` into hardware PTEs via volatile zero writes so
/// demand-zero pages are resident before `VirtualLock` and before any Ring -1 hypercall.
fn touch_pages_zero(buf: &mut [u8]) {
    let base_ptr = buf.as_mut_ptr();
    for page_off in (0..buf.len()).step_by(PAGE_SIZE_USIZE) {
        // SAFETY: `page_off < buf.len()` lies within the uniquely borrowed writable slice;
        // volatile zero store forces demand-zero page residency without compiler elision.
        unsafe {
            core::ptr::write_volatile(base_ptr.add(page_off), 0u8);
        }
    }
}

/// Touches every 4 KiB page of `buf` via volatile read-modify-write preserving existing
/// payload bytes immediately before a Ring -1 hypercall.
fn touch_pages_preserve(buf: &mut [u8]) {
    let base_ptr = buf.as_mut_ptr();
    for page_off in (0..buf.len()).step_by(PAGE_SIZE_USIZE) {
        // SAFETY: `page_off < buf.len()` lies within the uniquely borrowed writable slice;
        // volatile read/write touches each page without altering payload bytes or elision.
        unsafe {
            let ptr = base_ptr.add(page_off);
            let byte = core::ptr::read_volatile(ptr);
            core::ptr::write_volatile(ptr, byte);
        }
    }
}

/// Allocates a page-aligned, page-rounded [`VirtualAllocBuf`] for a single chunk,
/// pre-touches every 4 KiB page to commit hardware PTEs, and locks the region into the
/// process working set via `VirtualLock`.
fn prepare_chunk_buffer(
    chunk_len: usize,
    transferred: usize,
) -> Result<VirtualAllocBuf, MemOpError> {
    debug_assert!((1..=MAX_MEM_OP_CHUNK).contains(&chunk_len));
    let alloc_len = chunk_len.next_multiple_of(PAGE_SIZE_USIZE);
    let mut staging = VirtualAllocBuf::new(alloc_len)
        .ok_or_else(|| MemOpError::local_alloc_failed(transferred))?;

    {
        let Some(dst) = staging.try_as_mut_slice() else {
            return Err(MemOpError::local_alloc_failed(transferred));
        };
        touch_pages_zero(dst);
    }

    if !staging.lock() {
        return Err(MemOpError::local_lock_failed(transferred));
    }

    debug_assert_eq!(staging.as_ptr().addr() % PAGE_SIZE_USIZE, 0);
    Ok(staging)
}

/// Validates a chunk's [`MemOpResponse`].
///
/// Returns `Ok(())` when the hypervisor acknowledged `HcMemStatus::Ok` with exactly
/// `chunk_len` bytes transferred, or `Err((partial_chunk_bytes, err))` where
/// `partial_chunk_bytes <= chunk_len` is the valid prefix transferred in this chunk and
/// `err.bytes_transferred == transferred + partial_chunk_bytes`.
fn evaluate_chunk_response(
    resp: MemOpResponse,
    chunk_len: usize,
    transferred: usize,
) -> Result<(), (usize, MemOpError)> {
    if !resp.is_acknowledged() {
        return Err((0, MemOpError::attachment_not_present(resp, transferred)));
    }

    match resp.status() {
        Some(HcMemStatus::Ok) => {
            let actual = resp.bytes_transferred();
            let actual_usize = actual as usize;
            if actual_usize == chunk_len {
                Ok(())
            } else if actual_usize < chunk_len {
                Err((
                    actual_usize,
                    MemOpError::unexpected_byte_count(
                        chunk_len as u32,
                        actual,
                        resp,
                        transferred + actual_usize,
                    ),
                ))
            } else {
                Err((
                    0,
                    MemOpError::unexpected_byte_count(chunk_len as u32, actual, resp, transferred),
                ))
            }
        }
        Some(err_status) => {
            let partial = (resp.bytes_transferred() as usize).min(chunk_len);
            Err((
                partial,
                MemOpError::hypervisor_status(err_status, resp, transferred + partial),
            ))
        }
        None => {
            let raw_status = (resp.raw() & MEM_OP_RESP_STATUS_MASK) as u16;
            Err((0, MemOpError::unknown_status(raw_status, resp, transferred)))
        }
    }
}

/// Reads `out.len()` bytes from virtual address `(target_cr3, target_addr)` in chunks of
/// at most [`MAX_MEM_OP_LEN`] (64 KiB) via `HcType::MemRead` (`11`).
///
/// For each chunk, allocates a page-aligned [`VirtualAllocBuf`], pre-touches every 4 KiB
/// page, locks it with `VirtualLock`, issues [`mem_read_raw`], validates the ACK bit and
/// [`HcMemStatus`], and copies the transferred bytes into `out`. Stops on the first error
/// and reports the cumulative number of bytes transferred in [`MemOpError::bytes_transferred`].
///
/// Note: [`MemOpRequest`] carries 5 register arguments (`target_cr3`, `target_addr`,
/// `buf_va`, `len`, `flags`), and Ring -1 resolves `buf_va` under the calling vCPU's active
/// guest CR3; `writer_cr3` is accepted by the wrapper signature but is not transmitted on
/// the wire.
///
/// # Safety
/// - Either the compatible `hyperv-attachment` handler is active in Ring -1, or no
///   attachment is loaded (in which case hardware executes `cpuid` leaf 0 and this wrapper
///   returns [`MemOpErrorKind::AttachmentNotPresent`]).
/// - When `out` is non-empty and the attachment is active, `target_cr3` must be a valid,
///   live guest CR3 root and reading `[target_addr, target_addr + out.len())` must not
///   cause unintended MMIO or hardware side effects.
pub unsafe fn mem_read(
    writer_cr3: u64,
    target_cr3: u64,
    target_addr: u64,
    out: &mut [u8],
) -> Result<(), MemOpError> {
    let _ = writer_cr3;
    if out.is_empty() {
        return Ok(());
    }
    if !check_target_span(target_addr, out.len()) {
        return Err(MemOpError::address_overflow(0));
    }

    let mut transferred = 0usize;
    for out_chunk in out.chunks_mut(MAX_MEM_OP_CHUNK) {
        let chunk_len = out_chunk.len();
        let chunk_addr = target_addr
            .checked_add(transferred as u64)
            .ok_or_else(|| MemOpError::address_overflow(transferred))?;

        let mut staging = prepare_chunk_buffer(chunk_len, transferred)?;
        {
            let Some(dst) = staging.try_as_mut_slice() else {
                return Err(MemOpError::local_alloc_failed(transferred));
            };
            touch_pages_zero(dst);
        }

        let buf_va = staging.as_mut_ptr().expose_provenance() as u64;
        let req = MemOpRequest {
            target_cr3,
            target_addr: chunk_addr,
            buf_va,
            len: chunk_len as u64,
            flags: 0,
        };

        // SAFETY: Forwarded to caller contract; `staging` is a page-aligned, pre-touched,
        // working-set-locked, zero-initialized `VirtualAllocBuf` covering `chunk_len` bytes
        // with exposed writable provenance and no live Rust references across the call.
        let resp = unsafe { mem_read_raw(req) };

        match evaluate_chunk_response(resp, chunk_len, transferred) {
            Ok(()) => {
                let Some(src) = staging.try_as_slice() else {
                    return Err(MemOpError::local_alloc_failed(transferred));
                };
                out_chunk.copy_from_slice(&src[..chunk_len]);
                transferred += chunk_len;
            }
            Err((partial, err)) => {
                if partial > 0
                    && let Some(src) = staging.try_as_slice()
                {
                    out_chunk[..partial].copy_from_slice(&src[..partial]);
                }
                return Err(err);
            }
        }
    }

    Ok(())
}

/// Writes `data` to virtual address `(target_cr3, target_addr)` in chunks of at most
/// [`MAX_MEM_OP_LEN`] (64 KiB) via `HcType::MemWrite` (`12`).
///
/// For each chunk, allocates a page-aligned [`VirtualAllocBuf`], pre-touches every 4 KiB
/// page, locks it with `VirtualLock`, copies the chunk payload into the locked buffer,
/// re-touches every page without altering payload bytes, issues [`mem_write_raw`], and
/// validates the ACK bit and [`HcMemStatus`]. Stops on the first error and reports the
/// cumulative number of bytes transferred in [`MemOpError::bytes_transferred`].
///
/// Note: [`MemOpRequest`] carries 5 register arguments (`target_cr3`, `target_addr`,
/// `buf_va`, `len`, `flags`), and Ring -1 resolves `buf_va` under the calling vCPU's active
/// guest CR3; `writer_cr3` is accepted by the wrapper signature but is not transmitted on
/// the wire.
///
/// # Safety
/// - Either the compatible `hyperv-attachment` handler is active in Ring -1, or no
///   attachment is loaded (in which case hardware executes `cpuid` leaf 0 and this wrapper
///   returns [`MemOpErrorKind::AttachmentNotPresent`]).
/// - When `data` is non-empty and the attachment is active, `target_cr3` must be a valid,
///   live guest CR3 root and writing `[target_addr, target_addr + data.len())` must not
///   corrupt hypervisor/attachment state, OS/process invariants, MMIO, live page tables, or
///   local Rust aliasing/memory-safety invariants.
pub unsafe fn mem_write(
    writer_cr3: u64,
    target_cr3: u64,
    target_addr: u64,
    data: &[u8],
) -> Result<(), MemOpError> {
    let _ = writer_cr3;
    if data.is_empty() {
        return Ok(());
    }
    if !check_target_span(target_addr, data.len()) {
        return Err(MemOpError::address_overflow(0));
    }

    let mut transferred = 0usize;
    for in_chunk in data.chunks(MAX_MEM_OP_CHUNK) {
        let chunk_len = in_chunk.len();
        let chunk_addr = target_addr
            .checked_add(transferred as u64)
            .ok_or_else(|| MemOpError::address_overflow(transferred))?;

        let mut staging = prepare_chunk_buffer(chunk_len, transferred)?;
        {
            let Some(dst) = staging.try_as_mut_slice() else {
                return Err(MemOpError::local_alloc_failed(transferred));
            };
            dst[..chunk_len].copy_from_slice(in_chunk);
            touch_pages_preserve(dst);
        }

        let buf_va = staging.as_ptr().expose_provenance() as u64;
        let req = MemOpRequest {
            target_cr3,
            target_addr: chunk_addr,
            buf_va,
            len: chunk_len as u64,
            flags: 0,
        };

        // SAFETY: Forwarded to caller contract; `staging` is a page-aligned, pre-touched,
        // working-set-locked `VirtualAllocBuf` initialized with `in_chunk` in `0..chunk_len`,
        // with exposed readable provenance and no live Rust references across the call.
        let resp = unsafe { mem_write_raw(req) };

        match evaluate_chunk_response(resp, chunk_len, transferred) {
            Ok(()) => {
                transferred += chunk_len;
            }
            Err((_, err)) => {
                return Err(err);
            }
        }
    }

    Ok(())
}

/// Reads `staging_out.len()` bytes from virtual address `(target_cr3, target_addr)` in
/// chunks of at most [`MAX_MEM_OP_LEN`] (64 KiB) directly into a caller-provided,
/// resident, working-set-locked staging buffer via `HcType::MemRead` (`11`).
///
/// Unlike [`mem_read`], this helper performs **no** `VirtualAlloc`, `VirtualLock`, or
/// secondary copy: Ring -1 writes directly into `staging_out`. Validates the target span,
/// bit-31 hypervisor ACK, [`HcMemStatus`], and exact chunk byte count, stopping on the
/// first error with cumulative [`MemOpError::bytes_transferred`].
///
/// Note: `writer_cr3` is accepted for signature parity with [`mem_read`] and is not
/// transmitted on the wire; Ring -1 resolves `staging_out` under the calling vCPU's active
/// guest CR3.
///
/// # Safety
/// - Either the compatible `hyperv-attachment` handler is active in Ring -1, or no
///   attachment is loaded (yielding [`MemOpErrorKind::AttachmentNotPresent`]).
/// - When `staging_out` is non-empty and the attachment is active, `staging_out` must
///   point to a live, resident, pre-touched, working-set-locked writable buffer (typically
///   a page-aligned [`VirtualAllocBuf`]) covering all bytes of `staging_out` with no
///   concurrent accesses during the call.
/// - `target_cr3` must be a valid, live guest CR3 root and reading
///   `[target_addr, target_addr + staging_out.len())` must not cause unintended MMIO or
///   hardware side effects.
pub unsafe fn mem_read_locked(
    writer_cr3: u64,
    target_cr3: u64,
    target_addr: u64,
    staging_out: &mut [u8],
) -> Result<(), MemOpError> {
    let _ = writer_cr3;
    if staging_out.is_empty() {
        return Ok(());
    }
    if !check_target_span(target_addr, staging_out.len()) {
        return Err(MemOpError::address_overflow(0));
    }

    let mut transferred = 0usize;
    for out_chunk in staging_out.chunks_mut(MAX_MEM_OP_CHUNK) {
        let chunk_len = out_chunk.len();
        let chunk_addr = target_addr
            .checked_add(transferred as u64)
            .ok_or_else(|| MemOpError::address_overflow(transferred))?;

        let buf_va = out_chunk.as_mut_ptr().expose_provenance() as u64;
        let req = MemOpRequest {
            target_cr3,
            target_addr: chunk_addr,
            buf_va,
            len: chunk_len as u64,
            flags: 0,
        };

        // SAFETY: Caller guarantees `staging_out` is a live, resident, pre-touched,
        // working-set-locked writable buffer with valid provenance and no concurrent
        // accesses; `out_chunk` is not accessed again before `mem_read_raw` returns.
        let resp = unsafe { mem_read_raw(req) };

        match evaluate_chunk_response(resp, chunk_len, transferred) {
            Ok(()) => {
                transferred += chunk_len;
            }
            Err((_, err)) => {
                return Err(err);
            }
        }
    }

    Ok(())
}

/// Writes `staging_data` from a caller-provided, resident, working-set-locked staging
/// buffer to virtual address `(target_cr3, target_addr)` in chunks of at most
/// [`MAX_MEM_OP_LEN`] (64 KiB) via `HcType::MemWrite` (`12`).
///
/// Unlike [`mem_write`], this helper performs **no** `VirtualAlloc`, `VirtualLock`, or
/// secondary copy: Ring -1 reads directly from `staging_data`. Validates the target span,
/// bit-31 hypervisor ACK, [`HcMemStatus`], and exact chunk byte count, stopping on the
/// first error with cumulative [`MemOpError::bytes_transferred`].
///
/// Note: `writer_cr3` is accepted for signature parity with [`mem_write`] and is not
/// transmitted on the wire; Ring -1 resolves `staging_data` under the calling vCPU's active
/// guest CR3.
///
/// # Safety
/// - Either the compatible `hyperv-attachment` handler is active in Ring -1, or no
///   attachment is loaded (yielding [`MemOpErrorKind::AttachmentNotPresent`]).
/// - When `staging_data` is non-empty and the attachment is active, `staging_data` must
///   point to a live, resident, pre-touched, working-set-locked initialized buffer
///   (typically a page-aligned [`VirtualAllocBuf`]) covering all bytes of `staging_data`
///   with no concurrent writes during the call.
/// - `target_cr3` must be a valid, live guest CR3 root and writing
///   `[target_addr, target_addr + staging_data.len())` must not corrupt hypervisor or OS
///   state, MMIO, live page tables, or local Rust aliasing/memory-safety invariants.
pub unsafe fn mem_write_locked(
    writer_cr3: u64,
    target_cr3: u64,
    target_addr: u64,
    staging_data: &[u8],
) -> Result<(), MemOpError> {
    let _ = writer_cr3;
    if staging_data.is_empty() {
        return Ok(());
    }
    if !check_target_span(target_addr, staging_data.len()) {
        return Err(MemOpError::address_overflow(0));
    }

    let mut transferred = 0usize;
    for in_chunk in staging_data.chunks(MAX_MEM_OP_CHUNK) {
        let chunk_len = in_chunk.len();
        let chunk_addr = target_addr
            .checked_add(transferred as u64)
            .ok_or_else(|| MemOpError::address_overflow(transferred))?;

        let buf_va = in_chunk.as_ptr().expose_provenance() as u64;
        let req = MemOpRequest {
            target_cr3,
            target_addr: chunk_addr,
            buf_va,
            len: chunk_len as u64,
            flags: 0,
        };

        // SAFETY: Caller guarantees `staging_data` is a live, resident, pre-touched,
        // working-set-locked initialized buffer with valid readable provenance and no
        // concurrent writes across the call.
        let resp = unsafe { mem_write_raw(req) };

        match evaluate_chunk_response(resp, chunk_len, transferred) {
            Ok(()) => {
                transferred += chunk_len;
            }
            Err((_, err)) => {
                return Err(err);
            }
        }
    }

    Ok(())
}

#[cfg(test)]
pub(crate) mod test_transport {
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
    pub(crate) fn with_mock_transport<F, R>(handler: F, body: impl FnOnce() -> R) -> R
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
    use core::ffi::c_void;
    use core::mem::{align_of, align_of_val, offset_of, size_of};
    use core::ptr::NonNull;
    use std::alloc::{Layout, alloc_zeroed, dealloc};
    use std::any::Any;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::rc::Rc;
    use std::sync::{Condvar, Mutex, PoisonError};
    use std::time::{Duration, Instant};

    use shared::hypercall::{
        HcInfo, HcMemStatus, HcParams, HcType, MAX_MEM_OP_LEN, MEM_OP_FLAG_PHYSICAL,
        MEM_OP_RESP_ACK_BIT, MEM_OP_RESP_BYTES_SHIFT, MemOpRequest, MemOpResponse,
    };
    use shared::log::LogEntry;
    use windows_sys::core::BOOL;

    use crate::nt::alloc::test_backend::{
        AllocBackend, ModelEvent, SyntheticModel, with_custom_backend,
        with_default_alloc_transport, with_synthetic_backend,
    };

    use super::test_transport::with_mock_transport;
    use super::{
        MAX_MEM_OP_CHUNK, MemOpError, MemOpErrorKind, PAGE_SIZE_USIZE, add_log, build_params,
        curr_cr3, flush_logs, hide_page, hook_add, hook_remove, mem_read, mem_read_locked,
        mem_read_raw, mem_write, mem_write_locked, mem_write_raw, phys_copy, rem_heap_size,
        test as hc_test, translate_va, virt_copy,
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

    fn pattern_byte(index: usize, seed: u8) -> u8 {
        seed.wrapping_add(((index.wrapping_mul(31)) ^ (index >> 8)) as u8)
    }

    #[test]
    fn mem_raw_wrappers_pack_exact_info_key_and_request_slots() {
        let reqs = [
            MemOpRequest::default(),
            MemOpRequest {
                target_cr3: 0x0000_0001_2345_0000,
                target_addr: 0xFFFF_F800_1234_5678,
                buf_va: 0x0000_7FF6_ABCD_E000,
                len: MAX_MEM_OP_LEN,
                flags: 0,
            },
            MemOpRequest {
                target_cr3: 0x8000_0000_0000_1000,
                target_addr: 0x0000_0000_FEDC_BA98,
                buf_va: 0x0000_0002_3456_7000,
                len: 0x1234,
                flags: MEM_OP_FLAG_PHYSICAL,
            },
        ];

        let responses = [
            MemOpResponse::new(HcMemStatus::Ok, MAX_MEM_OP_LEN as u32),
            MemOpResponse::new(HcMemStatus::TargetTranslationFailed, 0x1000),
            MemOpResponse::new(HcMemStatus::BufferTranslationFailed, 0),
            MemOpResponse::from_raw(0x0000_0000_0000_0016),
            MemOpResponse::from_raw(0x0000_0000_0000_0000),
        ];

        for req in reqs {
            for expected_resp in responses {
                let (p_read, r_read) = capture_single(expected_resp.raw(), || {
                    // SAFETY: Pure mock transport active; no real `cpuid` issued.
                    unsafe { mem_read_raw(req) }
                });
                assert_eq!(p_read.info.raw(), 0x08A3_B55C_7927_000B);
                assert_eq!(p_read.info.raw(), LITERAL_INFO_BASE | 11);
                assert_eq!(p_read.info.hc_type(), Some(HcType::MemRead));
                assert_eq!(p_read.info.key(), 0x08A3_B55C_7927);
                assert_eq!(p_read.args, req.to_args());
                assert_eq!(MemOpRequest::from_args(p_read.args), req);
                assert_eq!(r_read, expected_resp);

                let (p_write, r_write) = capture_single(expected_resp.raw(), || {
                    // SAFETY: Pure mock transport active; no real `cpuid` issued.
                    unsafe { mem_write_raw(req) }
                });
                assert_eq!(p_write.info.raw(), 0x08A3_B55C_7927_000C);
                assert_eq!(p_write.info.raw(), LITERAL_INFO_BASE | 12);
                assert_eq!(p_write.info.hc_type(), Some(HcType::MemWrite));
                assert_eq!(p_write.info.key(), 0x08A3_B55C_7927);
                assert_eq!(p_write.args, req.to_args());
                assert_eq!(MemOpRequest::from_args(p_write.args), req);
                assert_eq!(r_write, expected_resp);
            }
        }
    }

    #[test]
    fn mem_read_and_write_chunk_splitting_at_64kib_boundaries() {
        let writer_cr3 = 0x0000_0001_1111_0000_u64;
        let target_cr3 = 0x0000_0002_2222_0000_u64;
        let base_addr = 0xFFFF_F801_0000_0123_u64;

        let cases: [(usize, &[usize]); 6] = [
            (0, &[]),
            (1, &[1]),
            (MAX_MEM_OP_CHUNK - 1, &[MAX_MEM_OP_CHUNK - 1]),
            (MAX_MEM_OP_CHUNK, &[MAX_MEM_OP_CHUNK]),
            (MAX_MEM_OP_CHUNK + 1, &[MAX_MEM_OP_CHUNK, 1]),
            (
                2 * MAX_MEM_OP_CHUNK + 17,
                &[MAX_MEM_OP_CHUNK, MAX_MEM_OP_CHUNK, 17],
            ),
        ];

        for (total_len, expected_chunks) in cases {
            let expected_data: Vec<u8> =
                (0..total_len).map(|idx| pattern_byte(idx, 0x3A)).collect();

            // 1. mem_read across each boundary size.
            let read_model = SyntheticModel::new();
            let read_calls = RefCell::new(Vec::<(u64, MemOpRequest)>::new());
            let mut read_out = vec![0xEEu8; total_len];

            let read_res = with_synthetic_backend(10, None, &read_model, || {
                with_mock_transport(
                    |params| {
                        // SAFETY: `send` passes a live, aligned, initialized `HcParams`.
                        let p = unsafe { *params };
                        let req = MemOpRequest::from_args(p.args);
                        assert_eq!(p.info.raw(), 0x08A3_B55C_7927_000B);
                        assert_eq!(req.target_cr3, target_cr3);
                        assert_eq!(req.flags, 0);
                        assert_ne!(req.buf_va, 0);
                        assert_eq!(req.buf_va % (PAGE_SIZE_USIZE as u64), 0);

                        let offset = usize::try_from(req.target_addr - base_addr).unwrap();
                        let len = usize::try_from(req.len).unwrap();
                        let dst: *mut u8 =
                            core::ptr::with_exposed_provenance_mut(req.buf_va as usize);
                        // SAFETY: `mem_read` allocated, pre-touched, locked, and exposed
                        // writable provenance for `len` bytes with no live Rust references.
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                expected_data[offset..offset + len].as_ptr(),
                                dst,
                                len,
                            );
                        }
                        read_calls.borrow_mut().push((p.info.raw(), req));
                        MemOpResponse::new(HcMemStatus::Ok, len as u32).raw()
                    },
                    || {
                        // SAFETY: Mock hypercall and synthetic alloc transports are active.
                        unsafe { mem_read(writer_cr3, target_cr3, base_addr, &mut read_out) }
                    },
                )
            });

            assert_eq!(read_res, Ok(()), "mem_read total_len={total_len}");
            assert_eq!(
                read_out, expected_data,
                "mem_read data total_len={total_len}"
            );
            assert_eq!(read_model.live_count(), 0);

            let recorded_reads = read_calls.into_inner();
            assert_eq!(recorded_reads.len(), expected_chunks.len());
            let mut cursor = 0usize;
            for ((info_raw, req), &expected_len) in
                recorded_reads.iter().zip(expected_chunks.iter())
            {
                assert_eq!(*info_raw, 0x08A3_B55C_7927_000B);
                assert_eq!(req.target_cr3, target_cr3);
                assert_eq!(req.target_addr, base_addr + cursor as u64);
                assert_eq!(req.len, expected_len as u64);
                assert_eq!(req.flags, 0);
                cursor += expected_len;
            }

            // Every chunk must perform Alloc -> Lock -> Free with page-rounded size.
            let events = read_model.events();
            assert_eq!(events.len(), expected_chunks.len() * 3);
            for (chunk_idx, &expected_len) in expected_chunks.iter().enumerate() {
                let expected_alloc = expected_len.next_multiple_of(PAGE_SIZE_USIZE);
                match &events[chunk_idx * 3] {
                    ModelEvent::Alloc { size, .. } => assert_eq!(*size, expected_alloc),
                    other => panic!("expected Alloc event, got {other:?}"),
                }
                match &events[chunk_idx * 3 + 1] {
                    ModelEvent::Lock { size, result, .. } => {
                        assert_eq!(*size, expected_alloc);
                        assert_ne!(*result, 0);
                    }
                    other => panic!("expected Lock event, got {other:?}"),
                }
                match &events[chunk_idx * 3 + 2] {
                    ModelEvent::Free { result, .. } => assert_ne!(*result, 0),
                    other => panic!("expected Free event, got {other:?}"),
                }
            }

            // 2. mem_write across each boundary size.
            let write_model = SyntheticModel::new();
            let write_calls = RefCell::new(Vec::<(u64, MemOpRequest)>::new());
            let written_sink = RefCell::new(vec![0u8; total_len]);

            let write_res = with_synthetic_backend(11, None, &write_model, || {
                with_mock_transport(
                    |params| {
                        // SAFETY: `send` passes a live, aligned, initialized `HcParams`.
                        let p = unsafe { *params };
                        let req = MemOpRequest::from_args(p.args);
                        assert_eq!(p.info.raw(), 0x08A3_B55C_7927_000C);
                        assert_eq!(req.target_cr3, target_cr3);
                        assert_eq!(req.flags, 0);
                        assert_ne!(req.buf_va, 0);
                        assert_eq!(req.buf_va % (PAGE_SIZE_USIZE as u64), 0);

                        let offset = usize::try_from(req.target_addr - base_addr).unwrap();
                        let len = usize::try_from(req.len).unwrap();
                        let src: *const u8 =
                            core::ptr::with_exposed_provenance(req.buf_va as usize);
                        // SAFETY: `mem_write` initialized `len` bytes and exposed readable
                        // provenance with no conflicting `&mut` borrow across the call.
                        unsafe {
                            let bytes = core::slice::from_raw_parts(src, len);
                            written_sink.borrow_mut()[offset..offset + len].copy_from_slice(bytes);
                        }
                        write_calls.borrow_mut().push((p.info.raw(), req));
                        MemOpResponse::new(HcMemStatus::Ok, len as u32).raw()
                    },
                    || {
                        // SAFETY: Mock hypercall and synthetic alloc transports are active.
                        unsafe { mem_write(writer_cr3, target_cr3, base_addr, &expected_data) }
                    },
                )
            });

            assert_eq!(write_res, Ok(()), "mem_write total_len={total_len}");
            assert_eq!(
                written_sink.into_inner(),
                expected_data,
                "mem_write data total_len={total_len}"
            );
            assert_eq!(write_model.live_count(), 0);

            let recorded_writes = write_calls.into_inner();
            assert_eq!(recorded_writes.len(), expected_chunks.len());
            let mut write_cursor = 0usize;
            for ((info_raw, req), &expected_len) in
                recorded_writes.iter().zip(expected_chunks.iter())
            {
                assert_eq!(*info_raw, 0x08A3_B55C_7927_000C);
                assert_eq!(req.target_cr3, target_cr3);
                assert_eq!(req.target_addr, base_addr + write_cursor as u64);
                assert_eq!(req.len, expected_len as u64);
                assert_eq!(req.flags, 0);
                write_cursor += expected_len;
            }
            assert_eq!(write_model.events().len(), expected_chunks.len() * 3);
        }
    }

    #[test]
    fn mem_read_and_write_pretouch_every_page_before_lock_and_hypercall() {
        struct SentinelEntry {
            ptr: NonNull<u8>,
            layout: Layout,
            size: usize,
        }

        struct PreTouchCheckBackend {
            live: RefCell<Vec<SentinelEntry>>,
            locked_pages: Cell<usize>,
        }

        impl PreTouchCheckBackend {
            fn new() -> Self {
                Self {
                    live: RefCell::new(Vec::new()),
                    locked_pages: Cell::new(0),
                }
            }
        }

        // SAFETY: Every allocation returned by `virtual_alloc` is a page-aligned, initialized
        // backing covering `size` bytes that remains live until `virtual_free`.
        unsafe impl AllocBackend for PreTouchCheckBackend {
            unsafe fn virtual_alloc(
                &self,
                _address: *const c_void,
                size: usize,
                _alloc_type: u32,
                _protect: u32,
            ) -> *mut c_void {
                let backing_len = size.next_multiple_of(PAGE_SIZE_USIZE);
                let layout = Layout::from_size_align(backing_len, PAGE_SIZE_USIZE)
                    .expect("valid page-aligned layout");
                // SAFETY: `backing_len >= 4096 > 0`.
                let raw = unsafe { alloc_zeroed(layout) };
                let ptr = NonNull::new(raw).expect("host alloc failed");
                // Seed every byte with non-zero sentinel `0xCC` so `virtual_lock` can verify
                // that `prepare_chunk_buffer` explicitly wrote `0x00` to every 4 KiB page.
                // SAFETY: Newly allocated exclusive buffer of `backing_len` bytes.
                unsafe {
                    core::ptr::write_bytes(ptr.as_ptr(), 0xCC, backing_len);
                }
                self.live
                    .borrow_mut()
                    .push(SentinelEntry { ptr, layout, size });
                ptr.as_ptr().cast::<c_void>()
            }

            unsafe fn virtual_lock(&self, address: *const c_void, size: usize) -> BOOL {
                let live = self.live.borrow();
                let entry = live
                    .iter()
                    .find(|e| core::ptr::eq(e.ptr.as_ptr().cast_const(), address.cast::<u8>()))
                    .expect("virtual_lock must target a live allocation");
                assert_eq!(entry.size, size);
                assert_eq!(size % PAGE_SIZE_USIZE, 0);

                let mut pages = 0usize;
                for page_off in (0..size).step_by(PAGE_SIZE_USIZE) {
                    // SAFETY: `page_off + 1 < size <= backing_len`; no live Rust slice borrows
                    // exist during `VirtualAllocBuf::lock`.
                    let (first_byte, second_byte) = unsafe {
                        (
                            *entry.ptr.as_ptr().add(page_off),
                            *entry.ptr.as_ptr().add(page_off + 1),
                        )
                    };
                    assert_eq!(
                        first_byte, 0x00,
                        "page at offset {page_off:#x} was not pre-touched before VirtualLock"
                    );
                    assert_eq!(
                        second_byte,
                        0xCC,
                        "sentinel byte at offset {:#x} unexpectedly altered",
                        page_off + 1
                    );
                    pages += 1;
                }
                self.locked_pages.set(self.locked_pages.get() + pages);
                1
            }

            unsafe fn virtual_free(
                &self,
                address: *mut c_void,
                _size: usize,
                _free_type: u32,
            ) -> BOOL {
                let mut live = self.live.borrow_mut();
                let idx = live
                    .iter()
                    .position(|e| {
                        core::ptr::eq(
                            e.ptr.as_ptr().cast_const(),
                            address.cast::<u8>().cast_const(),
                        )
                    })
                    .expect("virtual_free must target a live allocation");
                let entry = live.remove(idx);
                // SAFETY: Allocated with `alloc_zeroed(entry.layout)`.
                unsafe { dealloc(entry.ptr.as_ptr(), entry.layout) };
                1
            }
        }

        let len = MAX_MEM_OP_CHUNK + 1;
        let payload: Vec<u8> = (0..len).map(|idx| pattern_byte(idx, 0x71) | 1).collect();

        // Check mem_read pre-touch across 16 pages (chunk 0) + 1 page (chunk 1) = 17 pages.
        let read_backend = Rc::new(PreTouchCheckBackend::new());
        let mut read_out = vec![0u8; len];
        let run_read = || {
            with_mock_transport(
                |params| {
                    // SAFETY: `send` passes a live, aligned, initialized `HcParams`.
                    let req = MemOpRequest::from_args(unsafe { (*params).args });
                    let chunk_len = usize::try_from(req.len).unwrap();
                    let dst: *mut u8 = core::ptr::with_exposed_provenance_mut(req.buf_va as usize);
                    // Verify every page offset is still zero-touched right at hypercall entry.
                    for page_off in
                        (0..chunk_len.next_multiple_of(PAGE_SIZE_USIZE)).step_by(PAGE_SIZE_USIZE)
                    {
                        // SAFETY: `dst` covers `chunk_len.next_multiple_of(4096)` bytes.
                        assert_eq!(unsafe { *dst.add(page_off) }, 0x00);
                    }
                    let offset = usize::try_from(req.target_addr - 0x4000).unwrap();
                    // SAFETY: `dst` has exposed writable provenance for `chunk_len` bytes.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            payload[offset..offset + chunk_len].as_ptr(),
                            dst,
                            chunk_len,
                        );
                    }
                    MemOpResponse::new(HcMemStatus::Ok, chunk_len as u32).raw()
                },
                || {
                    // SAFETY: Mock hypercall and custom alloc transports are active.
                    unsafe { mem_read(0x1000, 0x2000, 0x4000, &mut read_out) }
                },
            )
        };
        // SAFETY: `PreTouchCheckBackend` upholds `AllocBackend` validity and lifetime invariants.
        let read_res =
            unsafe { with_custom_backend(20, None, Rc::clone(&read_backend) as _, run_read) };
        assert_eq!(read_res, Ok(()));
        assert_eq!(read_out, payload);
        assert_eq!(read_backend.locked_pages.get(), 17);
        assert_eq!(read_backend.live.borrow().len(), 0);

        // Check mem_write pre-touch before VirtualLock AND exact payload preservation at page starts.
        let write_backend = Rc::new(PreTouchCheckBackend::new());
        let captured = RefCell::new(vec![0u8; len]);
        let run_write = || {
            with_mock_transport(
                |params| {
                    // SAFETY: `send` passes a live, aligned, initialized `HcParams`.
                    let req = MemOpRequest::from_args(unsafe { (*params).args });
                    let chunk_len = usize::try_from(req.len).unwrap();
                    let offset = usize::try_from(req.target_addr - 0x8000).unwrap();
                    let src: *const u8 = core::ptr::with_exposed_provenance(req.buf_va as usize);
                    // SAFETY: `mem_write` initialized `chunk_len` bytes and exposed readable provenance.
                    let slice = unsafe { core::slice::from_raw_parts(src, chunk_len) };
                    captured.borrow_mut()[offset..offset + chunk_len].copy_from_slice(slice);
                    MemOpResponse::new(HcMemStatus::Ok, chunk_len as u32).raw()
                },
                || {
                    // SAFETY: Mock hypercall and custom alloc transports are active.
                    unsafe { mem_write(0x1000, 0x2000, 0x8000, &payload) }
                },
            )
        };
        // SAFETY: `PreTouchCheckBackend` upholds `AllocBackend` validity and lifetime invariants.
        let write_res =
            unsafe { with_custom_backend(21, None, Rc::clone(&write_backend) as _, run_write) };
        assert_eq!(write_res, Ok(()));
        assert_eq!(captured.into_inner(), payload);
        assert_eq!(write_backend.locked_pages.get(), 17);
        assert_eq!(write_backend.live.borrow().len(), 0);
    }

    #[test]
    fn mem_read_and_write_mid_chunk_failure_reports_cumulative_bytes_and_stops() {
        let total_len = 2 * MAX_MEM_OP_CHUNK + 512;
        let base_addr = 0xFFFF_F802_1000_0000_u64;
        let target_cr3 = 0x0000_0000_003A_B000_u64;
        let partial_in_chunk_1 = 0x1234_usize;

        let source_data: Vec<u8> = (0..total_len).map(|idx| pattern_byte(idx, 0x55)).collect();

        // A. mem_read: chunk 0 succeeds (64 KiB), chunk 1 fails mid-way with 0x1234 bytes
        // transferred -> stops before chunk 2, reports cumulative 65536 + 0x1234, copies prefix.
        let read_model = SyntheticModel::new();
        let read_call_count = Cell::new(0usize);
        let mut read_out = vec![0xA5u8; total_len];
        let expected_err_resp = MemOpResponse::new(
            HcMemStatus::TargetTranslationFailed,
            partial_in_chunk_1 as u32,
        );

        let read_err = with_synthetic_backend(30, None, &read_model, || {
            with_mock_transport(
                |params| {
                    let call_idx = read_call_count.get();
                    read_call_count.set(call_idx + 1);
                    // SAFETY: `send` passes a live, aligned, initialized `HcParams`.
                    let req = MemOpRequest::from_args(unsafe { (*params).args });
                    let dst: *mut u8 = core::ptr::with_exposed_provenance_mut(req.buf_va as usize);
                    match call_idx {
                        0 => {
                            assert_eq!(req.target_addr, base_addr);
                            assert_eq!(req.len, MAX_MEM_OP_LEN);
                            // SAFETY: `dst` has exposed writable provenance for chunk 0.
                            unsafe {
                                core::ptr::copy_nonoverlapping(
                                    source_data[..MAX_MEM_OP_CHUNK].as_ptr(),
                                    dst,
                                    MAX_MEM_OP_CHUNK,
                                );
                            }
                            MemOpResponse::new(HcMemStatus::Ok, MAX_MEM_OP_LEN as u32).raw()
                        }
                        1 => {
                            assert_eq!(req.target_addr, base_addr + MAX_MEM_OP_LEN);
                            assert_eq!(req.len, MAX_MEM_OP_LEN);
                            // SAFETY: `dst` has exposed writable provenance for partial prefix.
                            unsafe {
                                core::ptr::copy_nonoverlapping(
                                    source_data
                                        [MAX_MEM_OP_CHUNK..MAX_MEM_OP_CHUNK + partial_in_chunk_1]
                                        .as_ptr(),
                                    dst,
                                    partial_in_chunk_1,
                                );
                            }
                            expected_err_resp.raw()
                        }
                        other => panic!("unexpected chunk dispatch #{other} after failure"),
                    }
                },
                || {
                    // SAFETY: Mock hypercall and synthetic alloc transports are active.
                    unsafe { mem_read(0x9000, target_cr3, base_addr, &mut read_out) }
                },
            )
        })
        .expect_err("mid-chunk failure must return Err");

        let expected_cumulative = MAX_MEM_OP_CHUNK + partial_in_chunk_1;
        assert_eq!(read_call_count.get(), 2);
        assert_eq!(read_model.live_count(), 0);
        assert_eq!(
            read_err,
            MemOpError {
                kind: MemOpErrorKind::HypervisorStatus(HcMemStatus::TargetTranslationFailed),
                status: Some(HcMemStatus::TargetTranslationFailed),
                raw_response: expected_err_resp,
                bytes_transferred: expected_cumulative,
            }
        );
        assert!(!read_err.is_attachment_not_present());
        assert_eq!(
            &read_out[..expected_cumulative],
            &source_data[..expected_cumulative]
        );
        assert!(
            read_out[expected_cumulative..].iter().all(|&b| b == 0xA5),
            "tail bytes beyond partial failure must remain untouched"
        );

        // B. mem_write: chunk 0 succeeds (64 KiB), chunk 1 fails with BufferTranslationFailed
        // and 0x2000 partial bytes -> stops before chunk 2, reports 65536 + 0x2000.
        let write_model = SyntheticModel::new();
        let write_call_count = Cell::new(0usize);
        let write_err_resp = MemOpResponse::new(HcMemStatus::BufferTranslationFailed, 0x2000);

        let write_err = with_synthetic_backend(31, None, &write_model, || {
            with_mock_transport(
                |params| {
                    let call_idx = write_call_count.get();
                    write_call_count.set(call_idx + 1);
                    // SAFETY: `send` passes a live, aligned, initialized `HcParams`.
                    let req = MemOpRequest::from_args(unsafe { (*params).args });
                    match call_idx {
                        0 => {
                            assert_eq!(req.len, MAX_MEM_OP_LEN);
                            MemOpResponse::new(HcMemStatus::Ok, MAX_MEM_OP_LEN as u32).raw()
                        }
                        1 => {
                            assert_eq!(req.target_addr, base_addr + MAX_MEM_OP_LEN);
                            assert_eq!(req.len, MAX_MEM_OP_LEN);
                            write_err_resp.raw()
                        }
                        other => panic!("unexpected chunk dispatch #{other} after failure"),
                    }
                },
                || {
                    // SAFETY: Mock hypercall and synthetic alloc transports are active.
                    unsafe { mem_write(0x9000, target_cr3, base_addr, &source_data) }
                },
            )
        })
        .expect_err("mid-chunk write failure must return Err");

        assert_eq!(write_call_count.get(), 2);
        assert_eq!(write_model.live_count(), 0);
        assert_eq!(
            write_err,
            MemOpError {
                kind: MemOpErrorKind::HypervisorStatus(HcMemStatus::BufferTranslationFailed),
                status: Some(HcMemStatus::BufferTranslationFailed),
                raw_response: write_err_resp,
                bytes_transferred: MAX_MEM_OP_CHUNK + 0x2000,
            }
        );

        // C. Short Ok transfer on chunk 1, over-reported error count clamping, and unknown status.
        let short_model = SyntheticModel::new();
        let short_step = Cell::new(0usize);
        let mut short_buf = vec![0xBBu8; MAX_MEM_OP_CHUNK + 8192];
        let short_resp = MemOpResponse::new(HcMemStatus::Ok, 4096);
        let short_err = with_synthetic_backend(32, None, &short_model, || {
            with_mock_transport(
                |_params| {
                    let step = short_step.get();
                    short_step.set(step + 1);
                    if step == 0 {
                        MemOpResponse::new(HcMemStatus::Ok, MAX_MEM_OP_LEN as u32).raw()
                    } else {
                        short_resp.raw()
                    }
                },
                || {
                    // SAFETY: Mock hypercall and synthetic alloc transports are active.
                    unsafe { mem_read(0x9000, target_cr3, base_addr, &mut short_buf) }
                },
            )
        })
        .expect_err("short Ok transfer must fail");
        assert_eq!(short_model.live_count(), 0);
        assert_eq!(
            short_err,
            MemOpError {
                kind: MemOpErrorKind::UnexpectedByteCount {
                    expected: 8192,
                    actual: 4096,
                },
                status: Some(HcMemStatus::Ok),
                raw_response: short_resp,
                bytes_transferred: MAX_MEM_OP_CHUNK + 4096,
            }
        );

        // Over-reported partial count on error status clamps to chunk_len without panic.
        let clamp_model = SyntheticModel::new();
        let mut tiny_buf = [0xCCu8; 32];
        let over_err_resp = MemOpResponse::new(HcMemStatus::TargetTranslationFailed, u32::MAX);
        let clamp_err = with_synthetic_backend(33, None, &clamp_model, || {
            with_mock_transport(
                |_params| over_err_resp.raw(),
                || {
                    // SAFETY: Mock hypercall and synthetic alloc transports are active.
                    unsafe { mem_read(0x9000, target_cr3, base_addr, &mut tiny_buf) }
                },
            )
        })
        .expect_err("error status with over-reported bytes must return Err");
        assert_eq!(clamp_model.live_count(), 0);
        assert_eq!(clamp_err.bytes_transferred, 32);
        assert_eq!(clamp_err.raw_response, over_err_resp);

        // Over-reported Ok byte count does not panic and does not advance bytes_transferred.
        let over_ok_model = SyntheticModel::new();
        let over_ok_resp = MemOpResponse::new(HcMemStatus::Ok, 128);
        let over_ok_err = with_synthetic_backend(34, None, &over_ok_model, || {
            with_mock_transport(
                |_params| over_ok_resp.raw(),
                || {
                    // SAFETY: Mock hypercall and synthetic alloc transports are active.
                    unsafe { mem_write(0x9000, target_cr3, base_addr, &[1u8; 32]) }
                },
            )
        })
        .expect_err("Ok with over-reported bytes must fail");
        assert_eq!(over_ok_model.live_count(), 0);
        assert_eq!(
            over_ok_err,
            MemOpError {
                kind: MemOpErrorKind::UnexpectedByteCount {
                    expected: 32,
                    actual: 128,
                },
                status: Some(HcMemStatus::Ok),
                raw_response: over_ok_resp,
                bytes_transferred: 0,
            }
        );

        // Acknowledged response with unknown status discriminant is not "attachment not present".
        let unknown_model = SyntheticModel::new();
        let unknown_resp = MemOpResponse::from_raw(MEM_OP_RESP_ACK_BIT | 0x0042);
        let unknown_err = with_synthetic_backend(35, None, &unknown_model, || {
            with_mock_transport(
                |_params| unknown_resp.raw(),
                || {
                    // SAFETY: Mock hypercall and synthetic alloc transports are active.
                    unsafe { mem_write(0x9000, target_cr3, base_addr, &[0x99u8; 16]) }
                },
            )
        })
        .expect_err("unknown status discriminant must fail");
        assert_eq!(unknown_model.live_count(), 0);
        assert!(!unknown_err.is_attachment_not_present());
        assert_eq!(
            unknown_err,
            MemOpError {
                kind: MemOpErrorKind::UnknownStatus(0x0042),
                status: None,
                raw_response: unknown_resp,
                bytes_transferred: 0,
            }
        );
    }

    #[test]
    fn mem_read_and_write_unacknowledged_leaf0_treated_as_attachment_not_present() {
        // Raw hardware `cpuid` leaf-0 values (bit 31 clear), plus an unacknowledged value with
        // non-zero upper 32 bits that must NEVER be counted as transferred bytes.
        let unacked_values: [u64; 6] = [
            0x0000_0000_0000_0000,
            0x0000_0000_0000_0001,
            0x0000_0000_0000_000D,
            0x0000_0000_0000_0016,
            0x0000_0000_0000_0020,
            (4096_u64 << MEM_OP_RESP_BYTES_SHIFT) | (HcMemStatus::Ok as u64),
        ];

        for raw_leaf0 in unacked_values {
            let expected_resp = MemOpResponse::from_raw(raw_leaf0);
            assert!(!expected_resp.is_acknowledged());
            assert_eq!(expected_resp.status(), None);

            // Chunk-0 unacknowledged on mem_read (multi-chunk request stops at chunk 0).
            let read_model = SyntheticModel::new();
            let read_calls = Cell::new(0usize);
            let mut out = vec![0x5Au8; MAX_MEM_OP_CHUNK + 64];
            let read_err = with_synthetic_backend(40, None, &read_model, || {
                with_mock_transport(
                    |_params| {
                        read_calls.set(read_calls.get() + 1);
                        raw_leaf0
                    },
                    || {
                        // SAFETY: Mock hypercall and synthetic alloc transports are active.
                        unsafe { mem_read(0x1000, 0x2000, 0x3000, &mut out) }
                    },
                )
            })
            .expect_err("unacknowledged leaf-0 response must fail mem_read");

            assert_eq!(read_calls.get(), 1);
            assert_eq!(read_model.live_count(), 0);
            assert!(read_err.is_attachment_not_present());
            assert_eq!(
                read_err,
                MemOpError {
                    kind: MemOpErrorKind::AttachmentNotPresent,
                    status: None,
                    raw_response: expected_resp,
                    bytes_transferred: 0,
                }
            );
            assert!(
                read_err.to_string().contains("attachment not present"),
                "Display should describe attachment not present: {read_err}"
            );
            assert!(out.iter().all(|&b| b == 0x5A));

            // Chunk-1 unacknowledged on mem_write after chunk 0 succeeded:
            // cumulative bytes_transferred must remain 65536 (never adding unacked high bits).
            let write_model = SyntheticModel::new();
            let write_calls = Cell::new(0usize);
            let input = vec![0x3Cu8; MAX_MEM_OP_CHUNK + 64];
            let write_err = with_synthetic_backend(41, None, &write_model, || {
                with_mock_transport(
                    |_params| {
                        let idx = write_calls.get();
                        write_calls.set(idx + 1);
                        if idx == 0 {
                            MemOpResponse::new(HcMemStatus::Ok, MAX_MEM_OP_LEN as u32).raw()
                        } else {
                            raw_leaf0
                        }
                    },
                    || {
                        // SAFETY: Mock hypercall and synthetic alloc transports are active.
                        unsafe { mem_write(0x1000, 0x2000, 0x3000, &input) }
                    },
                )
            })
            .expect_err("unacknowledged leaf-0 response on chunk 1 must fail mem_write");

            assert_eq!(write_calls.get(), 2);
            assert_eq!(write_model.live_count(), 0);
            assert!(write_err.is_attachment_not_present());
            assert_eq!(
                write_err,
                MemOpError {
                    kind: MemOpErrorKind::AttachmentNotPresent,
                    status: None,
                    raw_response: expected_resp,
                    bytes_transferred: MAX_MEM_OP_CHUNK,
                }
            );
            assert!(write_err.to_string().contains("attachment not present"));
        }
    }

    #[test]
    fn mem_read_and_write_local_alloc_lock_overflow_and_native_transport() {
        // 1. Local VirtualAlloc failure before hypercall dispatch.
        let alloc_fail_model = SyntheticModel::new();
        alloc_fail_model.set_force_alloc_null(true);
        let calls = Cell::new(0usize);
        let mut buf = [0u8; 64];
        let alloc_err = with_synthetic_backend(50, None, &alloc_fail_model, || {
            with_mock_transport(
                |_params| {
                    calls.set(calls.get() + 1);
                    MemOpResponse::new(HcMemStatus::Ok, 64).raw()
                },
                || {
                    // SAFETY: Mock hypercall and synthetic alloc transports are active.
                    unsafe { mem_read(0x1000, 0x2000, 0x3000, &mut buf) }
                },
            )
        })
        .expect_err("alloc failure must return Err");
        assert_eq!(calls.get(), 0);
        assert_eq!(alloc_fail_model.live_count(), 0);
        assert!(!alloc_err.is_attachment_not_present());
        assert_eq!(alloc_err.kind, MemOpErrorKind::LocalAllocFailed);
        assert_eq!(alloc_err.status, None);
        assert_eq!(alloc_err.raw_response, MemOpResponse(0));
        assert_eq!(alloc_err.bytes_transferred, 0);

        // 2. Local VirtualLock failure on chunk 1 after chunk 0 succeeded.
        let lock_fail_model = SyntheticModel::new();
        lock_fail_model.push_lock_result(1);
        lock_fail_model.push_lock_result(0);
        let lock_calls = Cell::new(0usize);
        let data = vec![0x77u8; MAX_MEM_OP_CHUNK + 1];
        let lock_err = with_synthetic_backend(51, None, &lock_fail_model, || {
            with_mock_transport(
                |_params| {
                    lock_calls.set(lock_calls.get() + 1);
                    MemOpResponse::new(HcMemStatus::Ok, MAX_MEM_OP_LEN as u32).raw()
                },
                || {
                    // SAFETY: Mock hypercall and synthetic alloc transports are active.
                    unsafe { mem_write(0x1000, 0x2000, 0x3000, &data) }
                },
            )
        })
        .expect_err("chunk-1 lock failure must return Err");
        assert_eq!(lock_calls.get(), 1);
        assert_eq!(lock_fail_model.live_count(), 0);
        assert!(!lock_err.is_attachment_not_present());
        assert_eq!(lock_err.kind, MemOpErrorKind::LocalLockFailed);
        assert_eq!(lock_err.bytes_transferred, MAX_MEM_OP_CHUNK);

        // 3. Target address wraparound rejected before any allocation or hypercall.
        let ovf_model = SyntheticModel::new();
        let ovf_calls = Cell::new(0usize);
        let ovf_err = with_synthetic_backend(52, None, &ovf_model, || {
            with_mock_transport(
                |_params| {
                    ovf_calls.set(ovf_calls.get() + 1);
                    0
                },
                || {
                    // SAFETY: Mock hypercall and synthetic alloc transports are active.
                    unsafe { mem_read(0x1000, 0x2000, u64::MAX - 3, &mut [0u8; 8]) }
                },
            )
        })
        .expect_err("wrapping target span must fail with AddressOverflow");
        assert_eq!(ovf_calls.get(), 0);
        assert!(ovf_model.events().is_empty());
        assert_eq!(ovf_err.kind, MemOpErrorKind::AddressOverflow);
        assert_eq!(ovf_err.bytes_transferred, 0);

        // 4. Native Windows VirtualAlloc/VirtualLock/VirtualFree (or synthetic under Miri)
        // end-to-end round-trip across the 64 KiB + 1 chunk boundary.
        let len = MAX_MEM_OP_CHUNK + 1;
        let expected: Vec<u8> = (0..len).map(|i| pattern_byte(i, 0xA9)).collect();
        let mut read_out = vec![0u8; len];
        let written = RefCell::new(vec![0u8; len]);

        let (r_res, w_res) = with_default_alloc_transport(|| {
            let r = with_mock_transport(
                |params| {
                    // SAFETY: `send` passes a live, aligned, initialized `HcParams`.
                    let req = MemOpRequest::from_args(unsafe { (*params).args });
                    assert_eq!(req.buf_va % (PAGE_SIZE_USIZE as u64), 0);
                    let off = usize::try_from(req.target_addr - 0x10_0000).unwrap();
                    let n = usize::try_from(req.len).unwrap();
                    let dst: *mut u8 = core::ptr::with_exposed_provenance_mut(req.buf_va as usize);
                    // SAFETY: `mem_read` exposed writable provenance for `n` bytes.
                    unsafe {
                        core::ptr::copy_nonoverlapping(expected[off..off + n].as_ptr(), dst, n);
                    }
                    MemOpResponse::new(HcMemStatus::Ok, n as u32).raw()
                },
                || {
                    // SAFETY: Mock hypercall transport and default alloc transport are active.
                    unsafe { mem_read(0x1000, 0x2000, 0x10_0000, &mut read_out) }
                },
            );
            let w = with_mock_transport(
                |params| {
                    // SAFETY: `send` passes a live, aligned, initialized `HcParams`.
                    let req = MemOpRequest::from_args(unsafe { (*params).args });
                    assert_eq!(req.buf_va % (PAGE_SIZE_USIZE as u64), 0);
                    let off = usize::try_from(req.target_addr - 0x20_0000).unwrap();
                    let n = usize::try_from(req.len).unwrap();
                    let src: *const u8 = core::ptr::with_exposed_provenance(req.buf_va as usize);
                    // SAFETY: `mem_write` exposed readable provenance for `n` bytes.
                    let slice = unsafe { core::slice::from_raw_parts(src, n) };
                    written.borrow_mut()[off..off + n].copy_from_slice(slice);
                    MemOpResponse::new(HcMemStatus::Ok, n as u32).raw()
                },
                || {
                    // SAFETY: Mock hypercall transport and default alloc transport are active.
                    unsafe { mem_write(0x1000, 0x2000, 0x20_0000, &expected) }
                },
            );
            (r, w)
        });
        assert_eq!(r_res, Ok(()));
        assert_eq!(w_res, Ok(()));
        assert_eq!(read_out, expected);
        assert_eq!(written.into_inner(), expected);
    }

    #[test]
    fn mem_read_locked_and_write_locked_use_caller_buffer_with_zero_extra_allocs() {
        let model = SyntheticModel::new();
        let target_cr3 = 0x0000_0000_005A_B000_u64;
        let base_addr = 0xFFFF_F803_0000_0000_u64;

        with_synthetic_backend(60, None, &model, || {
            // 1. Empty slice and address overflow perform zero hypercalls and zero allocations.
            let calls = Cell::new(0usize);
            with_mock_transport(
                |_params| {
                    calls.set(calls.get() + 1);
                    0
                },
                || {
                    // SAFETY: Empty slices perform zero hypercalls or memory accesses.
                    assert_eq!(unsafe { mem_read_locked(0x1000, target_cr3, base_addr, &mut []) }, Ok(()));
                    // SAFETY: Empty slices perform zero hypercalls or memory accesses.
                    assert_eq!(unsafe { mem_write_locked(0x1000, target_cr3, base_addr, &[]) }, Ok(()));
                    let mut small = [0u8; 8];
                    // SAFETY: Overflow check rejects before hypercall dispatch.
                    let ovf_r = unsafe { mem_read_locked(0x1000, target_cr3, u64::MAX - 3, &mut small) }
                        .unwrap_err();
                    assert_eq!(ovf_r.kind, MemOpErrorKind::AddressOverflow);
                    assert_eq!(ovf_r.bytes_transferred, 0);
                    // SAFETY: Overflow check rejects before hypercall dispatch.
                    let ovf_w = unsafe { mem_write_locked(0x1000, target_cr3, u64::MAX - 3, &small) }
                        .unwrap_err();
                    assert_eq!(ovf_w.kind, MemOpErrorKind::AddressOverflow);
                    assert_eq!(ovf_w.bytes_transferred, 0);
                },
            );
            assert_eq!(calls.get(), 0);
            assert!(model.events().is_empty());

            // 2. Single-chunk caller-provided locked buffer (64 KiB): ZERO additional allocs/locks.
            let chunk_len = MAX_MEM_OP_CHUNK;
            let expected: Vec<u8> = (0..chunk_len).map(|i| pattern_byte(i, 0x3D)).collect();
            let mut caller_buf = crate::nt::alloc::VirtualAllocBuf::new(chunk_len).expect("alloc");
            assert!(caller_buf.lock());
            let caller_base = caller_buf.as_ptr().addr() as u64;
            let events_after_caller_setup = model.events().len();
            assert_eq!(events_after_caller_setup, 2); // 1 Alloc + 1 Lock

            // Read directly into caller_buf via mem_read_locked.
            let read_buf_vas = RefCell::new(Vec::new());
            let read_res = with_mock_transport(
                |params| {
                    // SAFETY: `send` passes a live, aligned, initialized `HcParams`.
                    let p = unsafe { *params };
                    assert_eq!(p.info.raw(), 0x08A3_B55C_7927_000B);
                    let req = MemOpRequest::from_args(p.args);
                    assert_eq!(req.target_cr3, target_cr3);
                    assert_eq!(req.target_addr, base_addr);
                    assert_eq!(req.len, chunk_len as u64);
                    assert_eq!(req.flags, 0);
                    read_buf_vas.borrow_mut().push(req.buf_va);
                    let dst: *mut u8 = core::ptr::with_exposed_provenance_mut(req.buf_va as usize);
                    // SAFETY: `mem_read_locked` exposed writable provenance for `chunk_len` bytes.
                    unsafe {
                        core::ptr::copy_nonoverlapping(expected.as_ptr(), dst, chunk_len);
                    }
                    MemOpResponse::new(HcMemStatus::Ok, chunk_len as u32).raw()
                },
                || {
                    let slice = caller_buf.try_as_mut_slice().expect("rw slice");
                    // SAFETY: Mock transport active; `slice` is locked and resident.
                    unsafe { mem_read_locked(0x1000, target_cr3, base_addr, slice) }
                },
            );
            assert_eq!(read_res, Ok(()));
            assert_eq!(read_buf_vas.into_inner(), vec![caller_base]);
            assert_eq!(caller_buf.as_slice(), expected.as_slice());
            assert_eq!(
                model.events().len(),
                events_after_caller_setup,
                "mem_read_locked must perform zero local allocations or locks"
            );

            // Write directly from caller_buf via mem_write_locked.
            let written = RefCell::new(vec![0u8; chunk_len]);
            let write_buf_vas = RefCell::new(Vec::new());
            let write_res = with_mock_transport(
                |params| {
                    // SAFETY: `send` passes a live, aligned, initialized `HcParams`.
                    let p = unsafe { *params };
                    assert_eq!(p.info.raw(), 0x08A3_B55C_7927_000C);
                    let req = MemOpRequest::from_args(p.args);
                    assert_eq!(req.target_cr3, target_cr3);
                    assert_eq!(req.target_addr, base_addr + 0x10_0000);
                    assert_eq!(req.len, chunk_len as u64);
                    assert_eq!(req.flags, 0);
                    write_buf_vas.borrow_mut().push(req.buf_va);
                    let src: *const u8 = core::ptr::with_exposed_provenance(req.buf_va as usize);
                    // SAFETY: `mem_write_locked` exposed readable provenance for `chunk_len` bytes.
                    let bytes = unsafe { core::slice::from_raw_parts(src, chunk_len) };
                    written.borrow_mut().copy_from_slice(bytes);
                    MemOpResponse::new(HcMemStatus::Ok, chunk_len as u32).raw()
                },
                || {
                    let slice = caller_buf.as_slice();
                    // SAFETY: Mock transport active; `slice` is locked and resident.
                    unsafe { mem_write_locked(0x1000, target_cr3, base_addr + 0x10_0000, slice) }
                },
            );
            assert_eq!(write_res, Ok(()));
            assert_eq!(write_buf_vas.into_inner(), vec![caller_base]);
            assert_eq!(written.into_inner(), expected);
            assert_eq!(
                model.events().len(),
                events_after_caller_setup,
                "mem_write_locked must perform zero local allocations or locks"
            );

            // 3. Unacknowledged leaf-0 response and partial error still classify identically
            //    with zero extra allocations.
            let unacked = with_mock_transport(
                |_params| 0x0000_0000_0000_0020_u64,
                || {
                    let slice = caller_buf.try_as_mut_slice().expect("rw slice");
                    // SAFETY: Mock transport active; `slice` is locked and resident.
                    unsafe { mem_read_locked(0x1000, target_cr3, base_addr, &mut slice[..4096]) }
                },
            )
            .unwrap_err();
            assert!(unacked.is_attachment_not_present());
            assert_eq!(unacked.bytes_transferred, 0);

            let partial_err = with_mock_transport(
                |_params| MemOpResponse::new(HcMemStatus::TargetTranslationFailed, 1024).raw(),
                || {
                    let slice = caller_buf.as_slice();
                    // SAFETY: Mock transport active; `slice` is locked and resident.
                    unsafe { mem_write_locked(0x1000, target_cr3, base_addr, &slice[..4096]) }
                },
            )
            .unwrap_err();
            assert_eq!(
                partial_err.kind,
                MemOpErrorKind::HypervisorStatus(HcMemStatus::TargetTranslationFailed)
            );
            assert_eq!(partial_err.bytes_transferred, 1024);
            assert_eq!(model.events().len(), events_after_caller_setup);

            drop(caller_buf);
        });
        assert_eq!(model.live_count(), 0);
        // Exactly 1 Alloc + 1 Lock + 1 Free total across all calls.
        assert_eq!(model.events().len(), 3);
    }
}
