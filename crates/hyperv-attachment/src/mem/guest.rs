//! Guest physical/virtual translation and memory-copy helpers from
//! `hyperv-attachment/src/mem/guest.hpp`.
//!
//! Includes the coordinator-signed leaf-GPA SLAT translation fix for host copies
//! (`docs/PORTING.md` §5 #32), deliberate overlap-permitting per-chunk
//! `core::ptr::copy` in ascending page-bounded chunk order (`docs/PORTING.md`
//! §5 #33, not whole-range `memmove`), and separate ordinary-paging versus SLAT
//! presence semantics (`docs/PORTING.md` §5 #12).

use crate::arch::defs::{PAGE_MASK, PAGE_SIZE, PhysAddr};
use crate::mem::{
    copy_virt_with, map_phys, translate_slat, translate_slat_with, translate_va_with,
};
use crate::sync::SyncCell;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use ia32::cr::Cr3;
use shared::boot_info::{BootInfo, MAX_RAM_RANGES, PhysRange};
use shared::hypercall::{
    DUAL_MAP_FLAG_BACKING_VA, DUAL_MAP_FLAG_MASK, DualMapRequest, DualMapStatus,
    HOOK_SHADOW_FLAG_MASK, HOOK_SHADOW_PAGE_SIZE, HcMemStatus, HookShadowRequest,
    HookSwapPairRequest, MAX_MEM_OP_LEN, MEM_OP_FLAG_MASK, MEM_OP_FLAG_PHYSICAL, MemOpRequest,
    MemOpResponse,
};

/// Upper exclusive bound of the attachment's `PML4[255]` physical identity map (512 GiB).
pub const IDENTITY_MAP_LIMIT: u64 = 1u64 << 39;

/// Upper exclusive bound of 48-bit physical addresses walked by 4-level SLAT paging.
const PHYS_48_LIMIT: u64 = 1u64 << 48;

/// Bit 47 (sign bit for 48-bit x86-64 canonical virtual addresses).
const CANONICAL_SIGN_BIT: u64 = 1u64 << 47;

/// Translate a guest physical address through `slat_cr3` and return its host
/// identity-mapped pointer, or null when unmapped (or when the resolved host
/// physical address is zero, preserving the physical-zero sentinel).
///
/// Mirrors the explicit-SLAT overload of `mem::guest::map_gpa` in `guest.hpp`,
/// using platform SLAT presence semantics ([`translate_slat`]: Intel EPT
/// `R|W|X`, AMD NPT `Present`).
///
/// # Safety
/// - `slat_cr3` must reference a live SLAT hierarchy matching the compiled
///   architecture feature (`intel` EPT or `amd` NPT), with every reached table
///   mapped through the attachment's identity map.
/// - Every reached SLAT table must reference at least 512 initialized,
///   8-byte-aligned `u64` entries, remain alive for the full duration of each
///   volatile read, carry compatible raw provenance, and be free of Rust data
///   races and conflicting Rust borrows (no active `&mut` references).
/// - Returning a non-null pointer does not by itself authorize dereferencing
///   it; callers must uphold mapping validity, alignment, provenance, and
///   aliasing before reading or writing through the returned pointer.
#[must_use]
#[inline]
pub unsafe fn map_gpa_with_slat<T>(slat_cr3: Cr3, gpa: usize) -> *mut T {
    // SAFETY: Caller guarantees live identity-mapped SLAT tables for `slat_cr3`.
    let hpa = unsafe { translate_slat(slat_cr3, gpa) };
    if hpa == 0 {
        core::ptr::null_mut()
    } else {
        map_phys::<T>(hpa as usize)
    }
}

/// Translate a guest physical address through the current vCPU's active SLAT
/// ([`crate::arch::slat_cr3`]) and return its host identity-mapped pointer, or
/// null when unmapped.
///
/// Mirrors the single-argument overload of `mem::guest::map_gpa` in `guest.hpp`.
///
/// # Safety
/// - Must uphold all [`crate::arch::slat_cr3`] /
///   [`crate::arch::ArchBackend::slat_cr3`] preconditions: caller must execute
///   on x86-64 hardware (unavailable under Miri) in Ring -1 VMX root (with an
///   active current VMCS on Intel) or SVM host VMEXIT context strictly after
///   [`crate::arch::init`] has completed (happens-before this call; never
///   before [`crate::arch::init`]); on AMD, the initialized VMCB-lookup gadget
///   must remain stable and executable with instruction-cache coherency and no
///   concurrent writes, under Hyper-V's expected VMEXIT `GS`/register state
///   yielding a live, readable current-vCPU `Vmcb`.
/// - The active SLAT hierarchy and any subsequent dereference of the returned
///   pointer must satisfy [`map_gpa_with_slat`].
#[must_use]
#[inline]
pub unsafe fn map_gpa<T>(gpa: usize) -> *mut T {
    // SAFETY: Caller guarantees Ring -1 VMEXIT context where `arch::slat_cr3()` is valid.
    let slat_cr3 = unsafe { crate::arch::slat_cr3() };
    // SAFETY: Caller guarantees the active SLAT satisfies `map_gpa_with_slat`.
    unsafe { map_gpa_with_slat::<T>(slat_cr3, gpa) }
}

/// Translate a guest virtual address through `guest_cr3` (ordinary x86-64
/// paging, checking bit 0 `Present`), resolving each guest page-table GPA
/// through `slat_cr3` (platform SLAT presence). Returns the resulting guest
/// physical address, or `0` when unmapped (preserving the physical-zero
/// sentinel).
///
/// Mirrors the explicit-SLAT overload of `mem::guest::translate_va` in
/// `guest.hpp`.
///
/// # Safety
/// - `slat_cr3` must satisfy [`map_gpa_with_slat`] for every guest table GPA
///   reached during the walk.
/// - Every non-null mapped guest page table reached from `guest_cr3` must
///   reference at least 512 initialized, 8-byte-aligned `u64` entries, remain
///   alive for the full duration of each volatile read, carry compatible raw
///   provenance, and be free of Rust data races and conflicting same-thread
///   Rust borrows (no active `&mut` references covering any reached table).
#[must_use]
#[inline]
pub unsafe fn translate_va_with_slat(guest_cr3: Cr3, slat_cr3: Cr3, va: usize) -> PhysAddr {
    // SAFETY: Caller guarantees `slat_cr3` and every mapped guest table uphold
    // `map_gpa_with_slat` and `translate_va_with` invariants.
    unsafe {
        translate_va_with(guest_cr3, va, |table_gpa| {
            // SAFETY: Caller guarantees `slat_cr3` satisfies `map_gpa_with_slat`
            // for every guest table GPA reached during this walk.
            map_gpa_with_slat::<u64>(slat_cr3, table_gpa).cast_const()
        })
    }
}

/// Translate a guest virtual address through `guest_cr3` and the current
/// vCPU's active SLAT ([`crate::arch::slat_cr3`]).
///
/// Mirrors the two-argument overload of `mem::guest::translate_va` in
/// `guest.hpp`.
///
/// # Safety
/// - Must uphold all [`crate::arch::slat_cr3`] /
///   [`crate::arch::ArchBackend::slat_cr3`] preconditions: caller must execute
///   on x86-64 hardware (unavailable under Miri) in Ring -1 VMX root (with an
///   active current VMCS on Intel) or SVM host VMEXIT context strictly after
///   [`crate::arch::init`] has completed (happens-before this call; never
///   before [`crate::arch::init`]); on AMD, the initialized VMCB-lookup gadget
///   must remain stable and executable with instruction-cache coherency and no
///   concurrent writes, under Hyper-V's expected VMEXIT `GS`/register state
///   yielding a live, readable current-vCPU `Vmcb`.
/// - `guest_cr3` and the active SLAT must satisfy [`translate_va_with_slat`].
#[must_use]
#[inline]
pub unsafe fn translate_va(guest_cr3: Cr3, va: usize) -> PhysAddr {
    // SAFETY: Caller guarantees Ring -1 VMEXIT context where `arch::slat_cr3()` is valid.
    let slat_cr3 = unsafe { crate::arch::slat_cr3() };
    // SAFETY: Caller guarantees `guest_cr3` and the active SLAT satisfy `translate_va_with_slat`.
    unsafe { translate_va_with_slat(guest_cr3, slat_cr3, va) }
}

/// Copy `size` bytes between guest virtual address spaces using an explicit
/// `slat_cr3`, chunking at both source and destination 4 KiB page boundaries
/// in ascending order.
///
/// Each resolved chunk uses overlap-permitting `core::ptr::copy`
/// (`docs/PORTING.md` §5 #33). This is **not** whole-range `memmove`: earlier
/// chunk writes are visible to later source chunks when ranges overlap.
///
/// A missing guest or SLAT translation returns `false` after preserving any
/// already-copied prefix.
///
/// Mirrors the explicit-SLAT overload of `mem::guest::copy_virt` in `guest.hpp`.
///
/// # Safety
/// - When `size == 0`, no page tables, mappings, or buffers are accessed; `Cr3`
///   and virtual-address arguments may be arbitrary.
/// - For `size > 0`, every table reached during source and destination
///   translation must satisfy [`translate_va_with_slat`] and
///   [`map_gpa_with_slat`], and mappings must remain stable across the copy
///   (writes must not corrupt live guest or SLAT tables still required by
///   subsequent chunks or concurrent observers).
/// - Source resolution runs before destination resolution on every chunk; a
///   missing source translation (`gpa == 0` or null `map_gpa_with_slat`)
///   aborts immediately before translating `dest` or dereferencing any pointer,
///   and a missing destination translation aborts before dereferencing the
///   resolved source pointer.
/// - Whenever both endpoints resolve to non-null pointers for an iteration, let
///   `chunk = remaining.min(PAGE_SIZE - (curr_src & PAGE_MASK)).min(PAGE_SIZE - (curr_dest & PAGE_MASK))`:
///   the mapped source must be valid for reading `chunk` initialized bytes
///   (remaining valid across the peer destination translation and copy), the
///   mapped destination must be valid for writing `chunk` bytes, and both
///   resolved `chunk`-byte ranges must have valid compatible provenance (no
///   conflicting active Rust references), be free of data races, and uphold
///   ownership/metadata integrity. Overlapping ranges (including physical/SLAT
///   aliases) are permitted per chunk via `core::ptr::copy`.
/// - Virtual cursors must not wrap except for the unused cursor after the final
///   copied byte.
#[inline]
pub unsafe fn copy_virt_with_slat(
    slat_cr3: Cr3,
    src_cr3: Cr3,
    src: usize,
    dest_cr3: Cr3,
    dest: usize,
    size: u64,
) -> bool {
    let resolve = |guest_cr3, va| {
        // SAFETY: Caller guarantees live SLAT and guest tables for this walk.
        let gpa = unsafe { translate_va_with_slat(guest_cr3, slat_cr3, va) };
        if gpa == 0 {
            core::ptr::null_mut()
        } else {
            // SAFETY: Caller guarantees live SLAT tables and valid identity mapping.
            unsafe { map_gpa_with_slat::<u8>(slat_cr3, gpa as usize) }
        }
    };
    // SAFETY: Caller guarantees per-chunk buffer validity, compatible provenance,
    // stable mappings, ownership/metadata integrity, and data-race freedom;
    // per-chunk overlap is permitted by `copy_virt_with` (`docs/PORTING.md` §5 #33).
    unsafe { copy_virt_with(src_cr3, src, dest_cr3, dest, size, resolve) }
}

/// Copy `size` bytes between guest virtual address spaces using the current
/// vCPU's active SLAT ([`crate::arch::slat_cr3`]).
///
/// Mirrors the five-argument overload of `mem::guest::copy_virt` in `guest.hpp`.
///
/// # Safety
/// - Must uphold all [`crate::arch::slat_cr3`] /
///   [`crate::arch::ArchBackend::slat_cr3`] preconditions even when `size == 0`
///   ([`crate::arch::slat_cr3`] is called unconditionally, matching
///   `guest.hpp`): caller must execute on x86-64 hardware (unavailable under
///   Miri) in Ring -1 VMX root (with an active current VMCS on Intel) or SVM
///   host VMEXIT context strictly after [`crate::arch::init`] has completed
///   (happens-before this call; never before [`crate::arch::init`]); on AMD,
///   the initialized VMCB-lookup gadget must remain stable and executable with
///   instruction-cache coherency and no concurrent writes, under Hyper-V's
///   expected VMEXIT `GS`/register state yielding a live, readable current-vCPU
///   `Vmcb`.
/// - When `size == 0`, no page tables, mappings, or guest buffers are accessed
///   after reading [`crate::arch::slat_cr3`]; for `size > 0`, the active SLAT,
///   guest tables, and resolved buffers must satisfy [`copy_virt_with_slat`].
#[inline]
pub unsafe fn copy_virt(src_cr3: Cr3, src: usize, dest_cr3: Cr3, dest: usize, size: u64) -> bool {
    // SAFETY: Caller guarantees Ring -1 VMEXIT context where `arch::slat_cr3()` is valid.
    let slat_cr3 = unsafe { crate::arch::slat_cr3() };
    // SAFETY: Caller guarantees active SLAT, guest tables, and buffers satisfy `copy_virt_with_slat`.
    unsafe { copy_virt_with_slat(slat_cr3, src_cr3, src, dest_cr3, dest, size) }
}

/// Copy `size` bytes between physical addresses using the attachment's
/// identity map in ascending 4 KiB page-bounded chunks.
///
/// Mirrors `mem::guest::copy_phys` in `guest.hpp` with overlap-permitting
/// per-chunk `core::ptr::copy` (`docs/PORTING.md` §5 #33, not whole-range
/// `memmove`).
///
/// # Safety
/// Upholds all [`crate::mem::copy_phys`] preconditions (zero-size exemption,
/// checked-null short-circuiting, per-chunk validity across the peer mapping,
/// compatible provenance, initialization, data-race freedom, stable mappings,
/// ownership/metadata integrity, and non-wrapping cursors). Per-chunk overlap
/// is permitted.
#[inline]
pub unsafe fn copy_phys(src: usize, dest: usize, size: u64) -> bool {
    // SAFETY: Forwarded directly to `crate::mem::copy_phys` under identical preconditions.
    unsafe { crate::mem::copy_phys(src, dest, size) }
}

/// Transfer direction for host-buffer copies (`mem::guest::direction`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    FromGuest,
    ToGuest,
}

/// Copy `size` bytes between guest virtual memory and a host buffer in
/// ascending 4 KiB page-bounded chunks using an explicit `slat_cr3`.
///
/// Unlike reference `guest.hpp:72-76`, each resolved leaf GPA is translated
/// through [`map_gpa_with_slat`] using the same `slat_cr3` before host access
/// so non-identity SLAT mappings address the true host physical page
/// (`docs/PORTING.md` §5 #32).
///
/// Each resolved chunk uses overlap-permitting [`core::ptr::copy`]
/// (`docs/PORTING.md` §5 #33) rather than `copy_nonoverlapping`. This is
/// **not** whole-range `memmove`: chunks execute in ascending page-bounded
/// order, so earlier chunk writes may affect later source chunks when ranges
/// overlap.
///
/// A missing guest translation (`gpa == 0`) or missing SLAT leaf mapping
/// (`map_gpa_with_slat` returning null) returns `false` immediately before
/// accessing memory for that chunk, preserving any already-copied prefix.
///
/// # Safety
/// - When `size == 0`, no page tables, mappings, or `host_buf` are accessed;
///   `Cr3`, `guest_va`, and `host_buf` (including null) may be arbitrary.
/// - For `size > 0`, every table reached during [`translate_va_with_slat`] and
///   leaf [`map_gpa_with_slat`] must satisfy their respective safety contracts,
///   and mappings must remain stable across the copy (writes must not corrupt
///   live guest or SLAT tables still required by subsequent chunks or
///   concurrent observers).
/// - For each iteration where [`translate_va_with_slat`] returns non-zero and
///   [`map_gpa_with_slat`] returns non-null, let
///   `chunk = remaining.min(PAGE_SIZE - (va & PAGE_MASK))`:
///   - When `direction == Direction::FromGuest`, the mapped guest page must be
///     valid for reading `chunk` initialized bytes and `host_buf` at the
///     current offset must be valid for writing `chunk` bytes.
///   - When `direction == Direction::ToGuest`, `host_buf` at the current offset
///     must be valid for reading `chunk` initialized bytes and the mapped guest
///     page must be valid for writing `chunk` bytes. Shared-read provenance on
///     `host_buf` is sufficient when disjoint from the mapped guest bytes; when
///     overlapping the destination within one allocation, `host_buf` must carry
///     provenance compatible with the destination write (no conflicting active
///     Rust references).
///   - Both ranges must carry valid compatible provenance, be free of data
///     races, and uphold ownership/metadata integrity. Per-chunk overlap within
///     a single allocation is permitted via `core::ptr::copy`.
/// - `guest_va` must not wrap except for the unused cursor after the final
///   copied byte, and `host_buf` offsets for all copied chunks must remain
///   valid within the host buffer allocation.
#[inline]
pub unsafe fn copy_host_with_slat(
    direction: Direction,
    guest_cr3: Cr3,
    slat_cr3: Cr3,
    guest_va: usize,
    host_buf: *mut u8,
    size: usize,
) -> bool {
    let mut remaining = size;
    let mut va = guest_va;
    let mut host = host_buf;

    while remaining > 0 {
        // SAFETY: Caller guarantees live SLAT and guest tables for this walk.
        let gpa = unsafe { translate_va_with_slat(guest_cr3, slat_cr3, va) };
        if gpa == 0 {
            return false;
        }

        // Complete leaf GPA -> HPA translation through the same `slat_cr3`
        // (`docs/PORTING.md` §5 #32) before dereferencing host memory.
        // SAFETY: Caller guarantees live SLAT tables and valid identity mapping.
        let mapped = unsafe { map_gpa_with_slat::<u8>(slat_cr3, gpa as usize) };
        if mapped.is_null() {
            return false;
        }

        let page_left = PAGE_SIZE - (va & PAGE_MASK);
        let chunk = remaining.min(page_left);

        match direction {
            Direction::FromGuest => {
                // SAFETY: Caller guarantees `mapped` is valid for reading `chunk`
                // initialized bytes and `host` is valid for writing `chunk` bytes
                // with valid compatible provenance, stable mappings, ownership
                // integrity, and no data races; per-chunk overlap is permitted
                // via `core::ptr::copy` (`docs/PORTING.md` §5 #33).
                unsafe { core::ptr::copy(mapped.cast_const(), host, chunk) };
            }
            Direction::ToGuest => {
                // SAFETY: Caller guarantees `host` is valid for reading `chunk`
                // initialized bytes and `mapped` is valid for writing `chunk` bytes
                // with valid compatible provenance, stable mappings, ownership
                // integrity, and no data races; per-chunk overlap is permitted
                // via `core::ptr::copy` (`docs/PORTING.md` §5 #33).
                unsafe { core::ptr::copy(host.cast_const(), mapped, chunk) };
            }
        }

        va = va.wrapping_add(chunk);
        host = host.wrapping_add(chunk);
        remaining -= chunk;
    }

    true
}

/// Copy `size` bytes between guest virtual memory and a host buffer using the
/// current vCPU's active SLAT ([`crate::arch::slat_cr3`]).
///
/// Mirrors `mem::guest::copy_host` in `guest.hpp` with the §5 #32 leaf SLAT
/// translation fix applied using a single captured `slat_cr3`.
///
/// # Safety
/// - When `size == 0`, returns `true` immediately without calling
///   [`crate::arch::slat_cr3`] or accessing any page tables, mappings, or
///   `host_buf` (matching the zero-iteration loop in `guest.hpp:70`); none of
///   the [`crate::arch::slat_cr3`] or [`copy_host_with_slat`] preconditions
///   apply for `size == 0`.
/// - For `size > 0`, must uphold all [`crate::arch::slat_cr3`] /
///   [`crate::arch::ArchBackend::slat_cr3`] preconditions: caller must execute
///   on x86-64 hardware (unavailable under Miri) in Ring -1 VMX root (with an
///   active current VMCS on Intel) or SVM host VMEXIT context strictly after
///   [`crate::arch::init`] has completed (happens-before this call; never
///   before [`crate::arch::init`]); on AMD, the initialized VMCB-lookup gadget
///   must remain stable and executable with instruction-cache coherency and no
///   concurrent writes, under Hyper-V's expected VMEXIT `GS`/register state
///   yielding a live, readable current-vCPU `Vmcb`.
/// - For `size > 0`, the active SLAT, guest tables, and `host_buf` must also
///   satisfy [`copy_host_with_slat`].
#[inline]
pub unsafe fn copy_host(
    direction: Direction,
    guest_cr3: Cr3,
    guest_va: usize,
    host_buf: *mut u8,
    size: usize,
) -> bool {
    if size == 0 {
        return true;
    }
    // SAFETY: Caller guarantees Ring -1 VMEXIT context where `arch::slat_cr3()` is valid.
    let slat_cr3 = unsafe { crate::arch::slat_cr3() };
    // SAFETY: Caller guarantees active SLAT, guest tables, and buffer satisfy `copy_host_with_slat`.
    unsafe { copy_host_with_slat(direction, guest_cr3, slat_cr3, guest_va, host_buf, size) }
}

/// Read `size` bytes from guest virtual memory into `host_dest` using an
/// explicit `slat_cr3`.
///
/// # Safety
/// Same preconditions as [`copy_host_with_slat`] with [`Direction::FromGuest`].
#[inline]
pub unsafe fn read_virt_with_slat(
    guest_cr3: Cr3,
    slat_cr3: Cr3,
    guest_va: usize,
    host_dest: *mut u8,
    size: usize,
) -> bool {
    // SAFETY: Caller upholds `copy_host_with_slat` preconditions for `FromGuest`.
    unsafe {
        copy_host_with_slat(
            Direction::FromGuest,
            guest_cr3,
            slat_cr3,
            guest_va,
            host_dest,
            size,
        )
    }
}

/// Read `size` bytes from guest virtual memory into `host_dest` using the
/// current vCPU's active SLAT ([`crate::arch::slat_cr3`]).
///
/// Mirrors `mem::guest::read_virt` in `guest.hpp`.
///
/// # Safety
/// Same preconditions as [`copy_host`] with [`Direction::FromGuest`].
#[inline]
pub unsafe fn read_virt(guest_cr3: Cr3, guest_va: usize, host_dest: *mut u8, size: usize) -> bool {
    // SAFETY: Caller upholds `copy_host` preconditions for `FromGuest`.
    unsafe { copy_host(Direction::FromGuest, guest_cr3, guest_va, host_dest, size) }
}

/// Write `size` bytes from `host_src` into guest virtual memory using an
/// explicit `slat_cr3`.
///
/// # Safety
/// Same preconditions as [`copy_host_with_slat`] with [`Direction::ToGuest`].
/// `host_src` is only read: shared-read provenance is sufficient when disjoint
/// from the destination, whereas overlapping copies within one allocation
/// require raw provenance compatible with the destination write (no conflicting
/// active `&` reference covering written bytes).
#[inline]
pub unsafe fn write_virt_with_slat(
    guest_cr3: Cr3,
    slat_cr3: Cr3,
    guest_va: usize,
    host_src: *const u8,
    size: usize,
) -> bool {
    // SAFETY: Caller upholds `copy_host_with_slat` preconditions for `ToGuest`;
    // `ToGuest` only reads from `host_src` via `.cast_const()`.
    unsafe {
        copy_host_with_slat(
            Direction::ToGuest,
            guest_cr3,
            slat_cr3,
            guest_va,
            host_src.cast_mut(),
            size,
        )
    }
}

/// Write `size` bytes from `host_src` into guest virtual memory using the
/// current vCPU's active SLAT ([`crate::arch::slat_cr3`]).
///
/// Mirrors `mem::guest::write_virt` in `guest.hpp`.
///
/// # Safety
/// Same preconditions as [`copy_host`] with [`Direction::ToGuest`].
/// `host_src` is only read: shared-read provenance is sufficient when disjoint
/// from the destination, whereas overlapping copies within one allocation
/// require raw provenance compatible with the destination write (no conflicting
/// active `&` reference covering written bytes).
#[inline]
pub unsafe fn write_virt(
    guest_cr3: Cr3,
    guest_va: usize,
    host_src: *const u8,
    size: usize,
) -> bool {
    // SAFETY: Caller upholds `copy_host` preconditions for `ToGuest`;
    // `ToGuest` only reads from `host_src` via `.cast_const()`.
    unsafe {
        copy_host(
            Direction::ToGuest,
            guest_cr3,
            guest_va,
            host_src.cast_mut(),
            size,
        )
    }
}

/// Returns `true` iff `va` is a canonical 48-bit x86-64 virtual address
/// (bits `[63:48]` are sign-extended copies of bit 47).
#[must_use]
#[inline]
pub const fn is_canonical_va(va: u64) -> bool {
    (((va as i64) << 16) >> 16) as u64 == va
}

/// Returns `true` iff `va` is a canonical upper-half x86-64 kernel virtual address
/// (`0xFFFF_8000_0000_0000..=0xFFFF_FFFF_FFFF_FFFF`).
#[must_use]
#[inline]
pub const fn is_kernel_va(va: u64) -> bool {
    is_canonical_va(va) && (va & CANONICAL_SIGN_BIT) != 0
}

/// Returns `true` iff `[start, start + len)` (with `len >= 1`) lies entirely within a single
/// canonical 48-bit virtual half without `u64` overflow or crossing the non-canonical hole.
#[must_use]
#[inline]
pub const fn is_valid_va_range(start: u64, len: u64) -> bool {
    if len == 0 || !is_canonical_va(start) {
        return false;
    }
    let Some(last) = start.checked_add(len - 1) else {
        return false;
    };
    is_canonical_va(last) && ((start ^ last) & CANONICAL_SIGN_BIT) == 0
}

/// Returns `true` iff `[start, start + len)` (with `len >= 1`) does not overflow `u64` and stays
/// strictly below the 512 GiB physical identity-map ceiling ([`IDENTITY_MAP_LIMIT`]).
#[must_use]
#[inline]
pub const fn is_valid_gpa_range(start: u64, len: u64) -> bool {
    if len == 0 {
        return false;
    }
    match start.checked_add(len) {
        Some(end) => end <= IDENTITY_MAP_LIMIT,
        None => false,
    }
}

/// Validates a [`MemOpRequest`] before any guest or SLAT page-table walk or backend call.
///
/// Validation order:
/// 1. `flags`: rejects any unknown bits outside [`MEM_OP_FLAG_MASK`] with
///    [`HcMemStatus::InvalidFlags`].
/// 2. `len`: requires `1..=MAX_MEM_OP_LEN` (`1..=65536`), otherwise
///    [`HcMemStatus::InvalidLength`].
/// 3. `buf_va`: `[buf_va, buf_va + len)` must be a non-wrapping canonical 48-bit virtual range
///    without crossing the non-canonical hole, otherwise [`HcMemStatus::InvalidAddress`].
/// 4. `target_addr`:
///    - When [`MEM_OP_FLAG_PHYSICAL`] is set: `[target_addr, target_addr + len)` must be a
///      non-wrapping GPA range strictly `< 512 GiB` ([`IDENTITY_MAP_LIMIT`]).
///    - Otherwise (virtual mode): `[target_addr, target_addr + len)` must be a non-wrapping
///      canonical 48-bit virtual range without crossing the non-canonical hole.
#[inline]
pub const fn validate_mem_op_request(req: MemOpRequest) -> Result<(), HcMemStatus> {
    if (req.flags & !MEM_OP_FLAG_MASK) != 0 {
        return Err(HcMemStatus::InvalidFlags);
    }
    if req.len == 0 || req.len > MAX_MEM_OP_LEN {
        return Err(HcMemStatus::InvalidLength);
    }
    if !is_valid_va_range(req.buf_va, req.len) {
        return Err(HcMemStatus::InvalidAddress);
    }
    let target_ok = if (req.flags & MEM_OP_FLAG_PHYSICAL) != 0 {
        is_valid_gpa_range(req.target_addr, req.len)
    } else {
        is_valid_va_range(req.target_addr, req.len)
    };
    if !target_ok {
        return Err(HcMemStatus::InvalidAddress);
    }
    Ok(())
}

/// Validates a [`HookShadowRequest`] (`HcType::HookAdd` / `HcType::HookSwap`) upfront before any
/// guest/SLAT page-table walk, lock acquisition, or Ring -1 heap allocation.
///
/// Requires:
/// - `flags` contains no undefined bits (`flags & !HOOK_SHADOW_FLAG_MASK == 0`) and `reserved == 0`,
/// - `staging_len == HOOK_SHADOW_PAGE_SIZE` (exact 4 KiB staging buffer),
/// - `target_gpa < PHYS_48_LIMIT` (48-bit physical address),
/// - `[staging_va, staging_va + staging_len)` is a canonical non-wrapping 48-bit virtual range.
#[must_use]
#[inline]
pub const fn validate_hook_shadow_request(req: HookShadowRequest) -> bool {
    if (req.flags & !HOOK_SHADOW_FLAG_MASK) != 0 || req.reserved != 0 {
        return false;
    }
    if req.staging_len != HOOK_SHADOW_PAGE_SIZE {
        return false;
    }
    if req.target_gpa >= PHYS_48_LIMIT {
        return false;
    }
    is_valid_va_range(req.staging_va, req.staging_len)
}

/// Validates a [`HookSwapPairRequest`] (`HcType::HookSwapPair`) upfront before any guest/SLAT
/// page-table walk, lock acquisition, or Ring -1 heap allocation.
///
/// Requires:
/// - `staging_len == HOOK_SHADOW_PAGE_SIZE` (exact 4 KiB per staging buffer),
/// - both `target0_gpa` and `target1_gpa` are `< PHYS_48_LIMIT` and lie on distinct 4 KiB pages,
/// - both `[staging0_va, staging0_va + staging_len)` and `[staging1_va, staging1_va + staging_len)`
///   are canonical non-wrapping 48-bit virtual ranges.
#[must_use]
#[inline]
pub const fn validate_hook_swap_pair_request(req: HookSwapPairRequest) -> bool {
    const PAGE_ALIGN_MASK: u64 = !(PAGE_MASK as u64);
    if req.staging_len != HOOK_SHADOW_PAGE_SIZE {
        return false;
    }
    if req.target0_gpa >= PHYS_48_LIMIT || req.target1_gpa >= PHYS_48_LIMIT {
        return false;
    }
    if (req.target0_gpa & PAGE_ALIGN_MASK) == (req.target1_gpa & PAGE_ALIGN_MASK) {
        return false;
    }
    is_valid_va_range(req.staging0_va, req.staging_len)
        && is_valid_va_range(req.staging1_va, req.staging_len)
}

/// Validates a [`DualMapRequest`] (`HcType::DualMapSet`) upfront before any guest/SLAT
/// page-table walk, lock acquisition, or shadow-root initialization.
///
/// Validation order:
/// 1. `flags` / `reserved`: rejects unknown flag bits outside [`DUAL_MAP_FLAG_MASK`] or any
///    non-zero `reserved` value with [`DualMapStatus::InvalidFlags`].
/// 2. `target_gpa`: requires 4 KiB alignment and `< 2^48` ([`PHYS_48_LIMIT`]), otherwise
///    [`DualMapStatus::InvalidAddress`].
/// 3. `backing_a`, `backing_b`:
///    - When [`DUAL_MAP_FLAG_BACKING_VA`] is set: requires non-zero, 4 KiB-aligned canonical
///      48-bit 4 KiB virtual page ranges (`is_valid_va_range(va, PAGE_SIZE)`).
///    - Otherwise (GPA mode): requires 4 KiB alignment and `< 2^48` ([`PHYS_48_LIMIT`]).
#[inline]
pub const fn validate_dual_map_request(req: DualMapRequest) -> Result<(), DualMapStatus> {
    const PAGE_MASK_U64: u64 = PAGE_MASK as u64;
    if (req.flags & !DUAL_MAP_FLAG_MASK) != 0 || req.reserved != 0 {
        return Err(DualMapStatus::InvalidFlags);
    }
    if (req.target_gpa & PAGE_MASK_U64) != 0 || req.target_gpa >= PHYS_48_LIMIT {
        return Err(DualMapStatus::InvalidAddress);
    }
    if (req.flags & DUAL_MAP_FLAG_BACKING_VA) != 0 {
        if req.backing_a == 0
            || (req.backing_a & PAGE_MASK_U64) != 0
            || !is_valid_va_range(req.backing_a, PAGE_SIZE as u64)
        {
            return Err(DualMapStatus::InvalidAddress);
        }
        if req.backing_b == 0
            || (req.backing_b & PAGE_MASK_U64) != 0
            || !is_valid_va_range(req.backing_b, PAGE_SIZE as u64)
        {
            return Err(DualMapStatus::InvalidAddress);
        }
    } else {
        if (req.backing_a & PAGE_MASK_U64) != 0 || req.backing_a >= PHYS_48_LIMIT {
            return Err(DualMapStatus::InvalidAddress);
        }
        if (req.backing_b & PAGE_MASK_U64) != 0 || req.backing_b >= PHYS_48_LIMIT {
            return Err(DualMapStatus::InvalidAddress);
        }
    }
    Ok(())
}

/// Validates a `target_gpa` argument for `HcType::DualMapRemove` (`19`) upfront: requires
/// 4 KiB alignment and `< 2^48` ([`PHYS_48_LIMIT`]), otherwise [`DualMapStatus::InvalidAddress`].
#[inline]
pub const fn validate_dual_map_remove_gpa(target_gpa: u64) -> Result<(), DualMapStatus> {
    if (target_gpa & (PAGE_MASK as u64)) != 0 || target_gpa >= PHYS_48_LIMIT {
        return Err(DualMapStatus::InvalidAddress);
    }
    Ok(())
}

/// Fixed-capacity deduplicating set of 4 KiB-aligned host physical page-table addresses visited
/// during bounded guest and SLAT page-table walks (zero heap allocation, Ring -1 stack-safe).
///
/// Capacity `64` comfortably covers the worst-case distinct table HPAs across two 2D VA walks
/// plus target/backing SLAT walks (`<= 56` total table visits). Any overflow marks `overflowed`
/// so callers fail closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalkedTableSet {
    hpas: [PhysAddr; Self::CAP],
    len: usize,
    overflowed: bool,
}

impl Default for WalkedTableSet {
    fn default() -> Self {
        Self::new()
    }
}

impl WalkedTableSet {
    pub const CAP: usize = 64;

    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self {
            hpas: [0; Self::CAP],
            len: 0,
            overflowed: false,
        }
    }

    #[inline]
    pub fn record(&mut self, hpa: PhysAddr) {
        let page = hpa & !(PAGE_MASK as u64);
        let mut i = 0;
        while i < self.len {
            if self.hpas[i] == page {
                return;
            }
            i += 1;
        }
        if self.len < Self::CAP {
            self.hpas[self.len] = page;
            self.len += 1;
        } else {
            self.overflowed = true;
        }
    }

    #[must_use]
    #[inline]
    pub fn contains(&self, hpa: PhysAddr) -> bool {
        let page = hpa & !(PAGE_MASK as u64);
        let mut i = 0;
        while i < self.len {
            if self.hpas[i] == page {
                return true;
            }
            i += 1;
        }
        false
    }

    #[must_use]
    #[inline]
    pub const fn overflowed(&self) -> bool {
        self.overflowed
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    #[inline]
    pub fn as_slice(&self) -> &[PhysAddr] {
        &self.hpas[..self.len]
    }
}

/// Walks `slat_cr3` for a 4 KiB-aligned `gpa`, recording every visited intermediate SLAT table
/// HPA into `walked` and enforcing `(0, IDENTITY_MAP_LIMIT)` (`< 512 GiB`) on every intermediate
/// table and the resulting 4 KiB leaf HPA.
///
/// # Safety
/// Same SLAT preconditions as [`translate_slat_bounded`].
#[inline]
pub unsafe fn translate_slat_bounded_recording(
    slat_cr3: Cr3,
    gpa: u64,
    walked: &mut WalkedTableSet,
) -> Result<PhysAddr, DualMapStatus> {
    if (gpa & (PAGE_MASK as u64)) != 0 || gpa >= PHYS_48_LIMIT {
        return Err(DualMapStatus::InvalidAddress);
    }
    let mut table_oob = false;
    // SAFETY: Closure enforces `0 < pa`, 4 KiB alignment, and `pa + PAGE_SIZE <= IDENTITY_MAP_LIMIT`
    // strictly before returning any non-null pointer to `translate_slat_with`.
    let hpa = unsafe {
        translate_slat_with(slat_cr3, gpa as usize, |pa| {
            let pa_u64 = pa as u64;
            if pa_u64 == 0 {
                return core::ptr::null();
            }
            if !pa_u64.is_multiple_of(PAGE_SIZE as u64)
                || pa_u64
                    .checked_add(PAGE_SIZE as u64)
                    .is_none_or(|end| end > IDENTITY_MAP_LIMIT)
            {
                table_oob = true;
                return core::ptr::null();
            }
            walked.record(pa_u64);
            map_phys::<u64>(pa).cast_const()
        })
    };
    if walked.overflowed() {
        return Err(DualMapStatus::AliasConflict);
    }
    if table_oob {
        return Err(DualMapStatus::InvalidAddress);
    }
    if hpa == 0 {
        return Err(DualMapStatus::TranslationFailed);
    }
    if (hpa & (PAGE_MASK as u64)) != 0
        || hpa
            .checked_add(PAGE_SIZE as u64)
            .is_none_or(|end| end > IDENTITY_MAP_LIMIT)
    {
        return Err(DualMapStatus::InvalidAddress);
    }
    Ok(hpa)
}

/// Walks `guest_cr3` (ordinary 4-level paging) through `slat_cr3` for a 4 KiB-aligned canonical
/// `va`, recording every visited guest page-table HPA **and** every visited SLAT table HPA into
/// `walked`, and returning the resolved 4 KiB-aligned leaf GPA (`< PHYS_48_LIMIT`).
///
/// # Safety
/// Same SLAT and guest page-table preconditions as [`translate_va_with_slat_bounded`].
#[inline]
pub unsafe fn translate_va_with_slat_bounded_recording(
    guest_cr3: Cr3,
    slat_cr3: Cr3,
    va: u64,
    walked: &mut WalkedTableSet,
) -> Result<PhysAddr, DualMapStatus> {
    if va == 0 || (va & (PAGE_MASK as u64)) != 0 || !is_valid_va_range(va, PAGE_SIZE as u64) {
        return Err(DualMapStatus::InvalidAddress);
    }
    if shared::hypercall::normalize_cr3(guest_cr3.raw()) == 0 {
        return Err(DualMapStatus::TranslationFailed);
    }
    let mut inner_err: Option<DualMapStatus> = None;
    // SAFETY: Every guest table GPA is translated through `translate_slat_bounded_recording`,
    // which bounds all SLAT and guest table HPAs to `(0, IDENTITY_MAP_LIMIT)` before returning a
    // non-null pointer to `translate_va_with`.
    let gpa = unsafe {
        translate_va_with(guest_cr3, va as usize, |table_gpa| {
            // SAFETY: Forwarded SLAT table invariants from caller.
            match translate_slat_bounded_recording(slat_cr3, table_gpa as u64, walked) {
                Ok(table_hpa) => {
                    walked.record(table_hpa);
                    map_phys::<u64>(table_hpa as usize).cast_const()
                }
                Err(status) => {
                    if inner_err.is_none() {
                        inner_err = Some(status);
                    }
                    core::ptr::null()
                }
            }
        })
    };
    if walked.overflowed() {
        return Err(DualMapStatus::AliasConflict);
    }
    if let Some(status) = inner_err {
        return Err(status);
    }
    if gpa == 0 {
        return Err(DualMapStatus::TranslationFailed);
    }
    if (gpa & (PAGE_MASK as u64)) != 0 || gpa >= PHYS_48_LIMIT {
        return Err(DualMapStatus::InvalidAddress);
    }
    Ok(gpa)
}

/// Maps a 4 KiB-aligned host physical page-table address strictly within `(0, IDENTITY_MAP_LIMIT)`,
/// returning null (stopping the walk before dereference) for physical address `0`, unaligned
/// addresses, or any 4 KiB page reaching or exceeding 512 GiB.
#[inline]
fn map_hpa_table_bounded(pa: usize) -> *const u64 {
    let pa_u64 = pa as u64;
    if pa_u64 == 0
        || !pa_u64.is_multiple_of(PAGE_SIZE as u64)
        || pa_u64
            .checked_add(PAGE_SIZE as u64)
            .is_none_or(|end| end > IDENTITY_MAP_LIMIT)
    {
        return core::ptr::null();
    }
    map_phys::<u64>(pa).cast_const()
}

/// Walks the platform SLAT (`slat_cr3`) for `gpa` while ensuring every intermediate SLAT table
/// HPA (`[pa, pa + PAGE_SIZE)`) and the resulting leaf HPA lie strictly below
/// [`IDENTITY_MAP_LIMIT`] (512 GiB) before any dereference.
///
/// Uses volatile page-table reads via [`translate_slat_with`] and returns `0` on unmapped entry,
/// physical-zero sentinel, out-of-range 48-bit GPA, or any intermediate/leaf HPA `>= 512 GiB`.
///
/// # Safety
/// - `slat_cr3` must reference a live SLAT hierarchy matching the compiled architecture feature
///   (`intel` EPT or `amd` NPT) whose reachable tables within `(0, IDENTITY_MAP_LIMIT)` are mapped
///   through the attachment's identity map, 4 KiB-aligned, initialized (512 `u64` entries), and
///   free of data races and conflicting Rust borrows.
#[must_use]
#[inline]
pub unsafe fn translate_slat_bounded(slat_cr3: Cr3, gpa: u64) -> PhysAddr {
    if gpa >= PHYS_48_LIMIT {
        return 0;
    }
    // SAFETY: `map_hpa_table_bounded` enforces `0 < pa` and `pa + PAGE_SIZE <= IDENTITY_MAP_LIMIT`
    // before any volatile read inside `translate_slat_with`; caller guarantees live, aligned,
    // race-free SLAT tables within the identity map.
    let hpa = unsafe { translate_slat_with(slat_cr3, gpa as usize, map_hpa_table_bounded) };
    if hpa == 0 || hpa >= IDENTITY_MAP_LIMIT {
        0
    } else {
        hpa
    }
}

/// Translates a 4 KiB guest page-table GPA through `slat_cr3`, enforcing `< 512 GiB` on every
/// intermediate SLAT table HPA and on the resulting 4 KiB guest table HPA before returning a
/// non-null identity-mapped pointer.
///
/// # Safety
/// Same SLAT preconditions as [`translate_slat_bounded`].
#[inline]
unsafe fn map_gpa_table_with_slat_bounded(slat_cr3: Cr3, table_gpa: usize) -> *const u64 {
    // SAFETY: Caller guarantees live SLAT tables within the identity map.
    let hpa = unsafe { translate_slat_bounded(slat_cr3, table_gpa as u64) };
    if hpa == 0
        || !hpa.is_multiple_of(PAGE_SIZE as u64)
        || hpa
            .checked_add(PAGE_SIZE as u64)
            .is_none_or(|end| end > IDENTITY_MAP_LIMIT)
    {
        return core::ptr::null();
    }
    map_phys::<u64>(hpa as usize).cast_const()
}

/// Translates a canonical 48-bit guest virtual address through `guest_cr3` (ordinary x86-64
/// paging) and `slat_cr3` (platform SLAT), enforcing `< 512 GiB` ([`IDENTITY_MAP_LIMIT`]) on
/// every intermediate SLAT table HPA and every guest page-table HPA before dereferencing.
///
/// Uses volatile page-table reads via [`translate_va_with`] and returns `0` on non-canonical VA,
/// unmapped entry, physical-zero sentinel, or out-of-bounds intermediate HPA.
///
/// # Safety
/// - `slat_cr3` must satisfy [`translate_slat_bounded`].
/// - Every mapped guest page table whose resolved HPA lies within `(0, IDENTITY_MAP_LIMIT)` must
///   reference 512 initialized, 8-byte-aligned `u64` entries, remain alive and race-free for each
///   volatile read, and carry no conflicting Rust `&mut` borrows.
#[must_use]
#[inline]
pub unsafe fn translate_va_with_slat_bounded(guest_cr3: Cr3, slat_cr3: Cr3, va: u64) -> PhysAddr {
    if !is_canonical_va(va) {
        return 0;
    }
    // SAFETY: Every guest table GPA is translated through `map_gpa_table_with_slat_bounded`, which
    // bounds all intermediate SLAT and guest table HPAs to `(0, IDENTITY_MAP_LIMIT)` before any
    // volatile read inside `translate_va_with`.
    unsafe {
        translate_va_with(guest_cr3, va as usize, |table_gpa| {
            // SAFETY: Forwarded SLAT table invariants from caller.
            map_gpa_table_with_slat_bounded(slat_cr3, table_gpa)
        })
    }
}

/// Half-open host physical address interval `[start, end)` (`start < end` when non-empty).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PhysGuardRange {
    pub start: PhysAddr,
    pub end: PhysAddr,
}

impl PhysGuardRange {
    /// Empty physical range (`[0, 0)`), matching no addresses.
    pub const EMPTY: Self = Self { start: 0, end: 0 };

    /// Constructs a half-open range `[start, end)`, collapsing inverted/empty spans to [`Self::EMPTY`].
    #[must_use]
    #[inline]
    pub const fn from_start_end(start: PhysAddr, end: PhysAddr) -> Self {
        if start < end {
            Self { start, end }
        } else {
            Self::EMPTY
        }
    }

    /// Converts a `BootInfo` [`PhysRange`] (`base`, `size`) into a half-open [`PhysGuardRange`].
    ///
    /// Zero-size ranges map to [`Self::EMPTY`]. If `base + size` overflows `u64`, `end` saturates
    /// to `u64::MAX` (fail-closed) so an overflowing descriptor never silently disables protection.
    #[must_use]
    #[inline]
    pub const fn from_phys_range(range: PhysRange) -> Self {
        if range.size == 0 {
            return Self::EMPTY;
        }
        let start = range.base as u64;
        let end = match start.checked_add(range.size as u64) {
            Some(end) => end,
            None => u64::MAX,
        };
        Self { start, end }
    }

    /// Returns `true` when this range covers zero bytes.
    #[must_use]
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.start >= self.end
    }

    /// Returns `true` iff non-empty `[addr, addr + len)` overlaps `self`, or if `addr + len`
    /// overflows `u64` (fail-closed).
    #[must_use]
    #[inline]
    pub const fn overlaps(self, addr: u64, len: u64) -> bool {
        if len == 0 || self.is_empty() {
            return false;
        }
        let Some(end) = addr.checked_add(len) else {
            return true;
        };
        addr < self.end && self.start < end
    }
}

/// Returns `true` iff `ram_ranges` contains at least one non-empty range.
#[must_use]
#[inline]
const fn has_any_nonempty_range(ram_ranges: &[PhysGuardRange]) -> bool {
    let mut i = 0usize;
    while i < ram_ranges.len() {
        if !ram_ranges[i].is_empty() {
            return true;
        }
        i += 1;
    }
    false
}

/// Returns `true` iff every byte of non-empty `[addr, addr + len)` is covered by the union of
/// `ram_ranges` (handling unsorted, overlapping, and adjacent contiguous descriptors with zero
/// allocation).
#[must_use]
#[inline]
pub const fn is_covered_by_ram(ram_ranges: &[PhysGuardRange], addr: u64, len: u64) -> bool {
    if len == 0 {
        return false;
    }
    let Some(target_end) = addr.checked_add(len) else {
        return false;
    };
    let mut cursor = addr;
    let mut steps = 0usize;
    while cursor < target_end && steps <= ram_ranges.len() {
        let mut best_end = cursor;
        let mut i = 0usize;
        while i < ram_ranges.len() {
            let r = ram_ranges[i];
            if !r.is_empty() && r.start <= cursor && r.end > best_end {
                best_end = r.end;
                if best_end >= target_end {
                    return true;
                }
            }
            i += 1;
        }
        if best_end == cursor {
            return false;
        }
        cursor = best_end;
        steps += 1;
    }
    cursor >= target_end
}

/// Physical-memory access policy enforced by [`mem_read`], [`mem_write`], and guarded host/guest
/// memory helpers.
///
/// Rejects any physical range overlapping:
/// - `heap_range`: the attachment's own `BootInfo::heap_range` (DLL image + page/slab/SLAT arena),
///   which remains permanently protected for the lifetime of the hypervisor,
/// - `boot_img`: the `BootInfo::boot_img` firmware boot loader physical range, which is protected
///   until `vmexit::first::wipe_boot_img` finishes zeroing every byte and calls
///   [`release_boot_img_guard`] (after which [`active_phys_mem_guard`] returns
///   `boot_img: PhysGuardRange::EMPTY` so pages reclaimed by Windows are accepted when covered by
///   `ram_ranges`).
///
/// When `ram_ranges` is `Some(map)` (platform memory map available), additionally requires
/// every byte of the resolved physical range to lie within usable RAM in `map` (rejecting
/// non-RAM/MMIO ranges).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PhysMemGuard<'a> {
    pub heap_range: PhysGuardRange,
    pub boot_img: PhysGuardRange,
    pub ram_ranges: Option<&'a [PhysGuardRange]>,
}

impl<'a> PhysMemGuard<'a> {
    /// Guard with no configured protected ranges and no platform RAM map.
    pub const UNRESTRICTED: Self = Self {
        heap_range: PhysGuardRange::EMPTY,
        boot_img: PhysGuardRange::EMPTY,
        ram_ranges: None,
    };

    /// Constructs a guard from `BootInfo` protected ranges (`heap_range` and `boot_img`) and an
    /// optional platform RAM map.
    #[must_use]
    #[inline]
    pub const fn from_boot_info(bi: &BootInfo, ram_ranges: Option<&'a [PhysGuardRange]>) -> Self {
        Self {
            heap_range: PhysGuardRange::from_phys_range(bi.heap_range),
            boot_img: PhysGuardRange::from_phys_range(bi.boot_img),
            ram_ranges,
        }
    }

    /// Returns `true` iff `[pa, pa + len)` overlaps either the attachment heap or `BootInfo`
    /// firmware boot image.
    #[must_use]
    #[inline]
    pub const fn overlaps_protected(&self, pa: u64, len: u64) -> bool {
        self.heap_range.overlaps(pa, len) || self.boot_img.overlaps(pa, len)
    }

    /// Cheap upfront range validation executed before entering the chunk loop.
    ///
    /// - When a platform RAM map is present (`Some(ram)`) but contains no usable RAM, rejects
    ///   fail-closed immediately.
    /// - In physical mode ([`MEM_OP_FLAG_PHYSICAL`]), rejects any request whose target physical
    ///   range directly overlaps `heap_range` or `boot_img` before walking any page tables.
    #[must_use]
    #[inline]
    pub const fn precheck_request(&self, req: MemOpRequest) -> bool {
        if let Some(ram) = self.ram_ranges
            && !has_any_nonempty_range(ram)
        {
            return false;
        }
        !((req.flags & MEM_OP_FLAG_PHYSICAL) != 0
            && self.overlaps_protected(req.target_addr, req.len))
    }

    /// Per-chunk validation for a resolved host physical range `[pa, pa + len)`.
    ///
    /// Returns `true` iff `[pa, pa + len)` is non-empty, non-overflowing, strictly within
    /// [`IDENTITY_MAP_LIMIT`], does not overlap `heap_range` or `boot_img`, and (when
    /// `ram_ranges` is `Some(map)`) is completely covered by usable RAM in `map`.
    #[must_use]
    #[inline]
    pub const fn is_phys_range_allowed(&self, pa: u64, len: u64) -> bool {
        if len == 0 {
            return false;
        }
        let Some(end) = pa.checked_add(len) else {
            return false;
        };
        if end > IDENTITY_MAP_LIMIT || self.overlaps_protected(pa, len) {
            return false;
        }
        match self.ram_ranges {
            Some(ram) => is_covered_by_ram(ram, pa, len),
            None => true,
        }
    }

    /// Returns `true` iff a platform usable-RAM allow-list is configured (`Some(ram)`) and
    /// contains at least one non-empty range.
    #[must_use]
    #[inline]
    pub const fn has_usable_ram(&self) -> bool {
        match self.ram_ranges {
            Some(ram) => has_any_nonempty_range(ram),
            None => false,
        }
    }

    /// Strict RAM-only physical-range check for SLAT dual-backing (`HcType::DualMapSet`).
    ///
    /// Unlike [`Self::is_phys_range_allowed`], fails closed when `ram_ranges` is `None` (no
    /// platform RAM map configured) or empty. Requires `pa != 0`, `len != 0`, non-overflowing
    /// `[pa, pa + len) <= IDENTITY_MAP_LIMIT` (`< 512 GiB`), disjoint from `heap_range` and
    /// `boot_img` (before wipe), and completely covered by usable RAM in `ram_ranges`.
    #[must_use]
    #[inline]
    pub const fn is_phys_range_allowed_strict_ram(&self, pa: u64, len: u64) -> bool {
        if pa == 0 || len == 0 {
            return false;
        }
        let Some(end) = pa.checked_add(len) else {
            return false;
        };
        if end > IDENTITY_MAP_LIMIT || self.overlaps_protected(pa, len) {
            return false;
        }
        match self.ram_ranges {
            Some(ram) => is_covered_by_ram(ram, pa, len),
            None => false,
        }
    }
}

/// Write-once published physical range of the attachment's own heap (`BootInfo::heap_range`).
/// Published with `Ordering::Release` during `entry_point`; read lock-free with `Ordering::Acquire`.
static PROTECTED_HEAP_START: AtomicU64 = AtomicU64::new(0);
static PROTECTED_HEAP_END: AtomicU64 = AtomicU64::new(0);

/// Write-once published physical range of the UEFI boot loader image (`BootInfo::boot_img`).
static PROTECTED_BOOT_IMG_START: AtomicU64 = AtomicU64::new(0);
static PROTECTED_BOOT_IMG_END: AtomicU64 = AtomicU64::new(0);

/// Monotonic flag set with `Ordering::Release` by [`release_boot_img_guard`] strictly after
/// `vmexit::first::wipe_boot_img` finishes zeroing every byte of `BootInfo::boot_img`.
///
/// Reset to `false` during single-threaded [`init_phys_mem_guard`] (`entry_point`). Once `true`,
/// [`active_phys_mem_guard`] returns `boot_img: PhysGuardRange::EMPTY` so reclaimed OS RAM in the
/// former UEFI boot image range is permitted, while `heap_range` remains permanently protected.
static BOOT_IMG_WIPED: AtomicBool = AtomicBool::new(false);

/// No platform RAM map has been configured (`active_phys_mem_guard().ram_ranges == None`).
const RAM_MAP_STATE_UNSET: u8 = 0;

/// Platform RAM map is active (`active_phys_mem_guard().ram_ranges == Some(&PLATFORM_RAM_RANGES[..count])`).
/// A `count` of `0` in this state represents a fail-closed empty/malformed map.
const RAM_MAP_STATE_ACTIVE: u8 = 1;

/// Write-once publication state of [`PLATFORM_RAM_RANGES`].
static RAM_MAP_STATE: AtomicU8 = AtomicU8::new(RAM_MAP_STATE_UNSET);

/// Number of initialized [`PhysGuardRange`] entries in [`PLATFORM_RAM_RANGES`] (`0..=MAX_RAM_RANGES`).
static RAM_MAP_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Write-once platform usable-RAM allow-list copied from `BootInfo::ram_map_phys` during
/// single-threaded `entry_point`, read lock-free by [`active_phys_mem_guard`] on every VMEXIT.
static PLATFORM_RAM_RANGES: SyncCell<[PhysGuardRange; MAX_RAM_RANGES]> =
    SyncCell::new([PhysGuardRange::EMPTY; MAX_RAM_RANGES]);

#[cfg(test)]
pub(crate) mod test_guard_sync {
    use super::*;
    use core::cell::Cell;
    use std::sync::{RwLock, RwLockReadGuard};

    static GUARD_LOCK: RwLock<()> = RwLock::new(());

    std::thread_local! {
        static HOLDS_EXCLUSIVE: Cell<bool> = const { Cell::new(false) };
    }

    pub(crate) fn read_guard() -> Option<RwLockReadGuard<'static, ()>> {
        if HOLDS_EXCLUSIVE.with(Cell::get) {
            None
        } else {
            Some(GUARD_LOCK.read().unwrap_or_else(|e| e.into_inner()))
        }
    }

    /// Resets all global `PhysMemGuard` statics to their clean uninitialized defaults.
    ///
    /// # Safety
    /// Caller must hold `GUARD_LOCK` exclusively with no concurrent readers or writers.
    unsafe fn reset_globals() {
        RAM_MAP_STATE.store(RAM_MAP_STATE_UNSET, Ordering::Release);
        RAM_MAP_COUNT.store(0, Ordering::Release);
        PROTECTED_HEAP_START.store(0, Ordering::Release);
        PROTECTED_HEAP_END.store(0, Ordering::Release);
        PROTECTED_BOOT_IMG_START.store(0, Ordering::Release);
        PROTECTED_BOOT_IMG_END.store(0, Ordering::Release);
        BOOT_IMG_WIPED.store(false, Ordering::Release);
    }

    /// Runs `f` with exclusive ownership of the global `PhysMemGuard` statics, resetting them
    /// cleanly both on entry and on drop (including panic unwind).
    pub(crate) fn with_exclusive_phys_mem_guard<R>(f: impl FnOnce() -> R) -> R {
        assert!(
            !HOLDS_EXCLUSIVE.with(Cell::get),
            "nested with_exclusive_phys_mem_guard is not supported"
        );
        let _write = GUARD_LOCK.write().unwrap_or_else(|e| e.into_inner());
        HOLDS_EXCLUSIVE.with(|flag| flag.set(true));

        struct ResetOnDrop;
        impl Drop for ResetOnDrop {
            fn drop(&mut self) {
                // SAFETY: `_write` remains held until after `ResetOnDrop::drop` finishes.
                unsafe { reset_globals() };
                HOLDS_EXCLUSIVE.with(|flag| flag.set(false));
            }
        }
        let _reset = ResetOnDrop;

        // SAFETY: `_write` is held exclusively.
        unsafe { reset_globals() };
        f()
    }
}

/// Validates `(ram_map_phys, ram_map_count)` bounds strictly before any dereference and copies
/// normalized `< IDENTITY_MAP_LIMIT` usable-RAM [`PhysGuardRange`] descriptors into `dst`.
///
/// Return semantics:
/// - `None`: no platform RAM map was supplied (`ram_map_phys == 0 && ram_map_count == 0`).
/// - `Some(0)`: fail-closed empty or malformed RAM map (null/misaligned base, count `0` with
///   non-zero base, count `> MAX_RAM_RANGES`, table reaching `> IDENTITY_MAP_LIMIT`, overflowing
///   entry, or no reachable `< 512 GiB` usable RAM).
/// - `Some(n)` (`1..=MAX_RAM_RANGES`): `n` valid normalized usable-RAM entries written into
///   `dst[..n]`.
///
/// # Safety
/// - `dst` must point to `MAX_RAM_RANGES` aligned, exclusively writable [`PhysGuardRange`] slots
///   with no concurrent readers or writers.
/// - Whenever `ram_map_phys != 0`, `1 <= ram_map_count <= MAX_RAM_RANGES`, `ram_map_phys` is
///   aligned to `align_of::<PhysRange>()`, and `ram_map_phys + ram_map_count * 16 <=
///   IDENTITY_MAP_LIMIT`, any non-null aligned pointer returned by `map_table(ram_map_phys)` must
///   point to `ram_map_count` live, initialized, readable [`PhysRange`] entries with no concurrent
///   writers.
unsafe fn load_ram_map_into<FMap>(
    ram_map_phys: usize,
    ram_map_count: usize,
    dst: *mut PhysGuardRange,
    map_table: FMap,
) -> Option<usize>
where
    FMap: FnOnce(usize) -> *const PhysRange,
{
    if ram_map_phys == 0 && ram_map_count == 0 {
        return None;
    }

    if ram_map_phys == 0
        || ram_map_count == 0
        || ram_map_count > MAX_RAM_RANGES
        || !ram_map_phys.is_multiple_of(core::mem::align_of::<PhysRange>())
    {
        return Some(0);
    }

    let Some(byte_len) = ram_map_count.checked_mul(core::mem::size_of::<PhysRange>()) else {
        return Some(0);
    };
    let Some(table_end) = (ram_map_phys as u64).checked_add(byte_len as u64) else {
        return Some(0);
    };
    if table_end > IDENTITY_MAP_LIMIT {
        return Some(0);
    }

    let src = map_table(ram_map_phys);
    if src.is_null() || !src.addr().is_multiple_of(core::mem::align_of::<PhysRange>()) {
        return Some(0);
    }

    let mut written = 0usize;
    let mut i = 0usize;
    while i < ram_map_count {
        // SAFETY: Caller guarantees `src` points to `ram_map_count` initialized, aligned,
        // readable `PhysRange` descriptors with no concurrent writers.
        let raw = unsafe { core::ptr::read_volatile(src.add(i)) };
        if raw.size != 0 {
            let start = raw.base as u64;
            let Some(end) = start.checked_add(raw.size as u64) else {
                // Overflowing allow-list descriptor: fail closed instead of saturating open.
                return Some(0);
            };
            if start < IDENTITY_MAP_LIMIT {
                let clamped_end = if end > IDENTITY_MAP_LIMIT {
                    IDENTITY_MAP_LIMIT
                } else {
                    end
                };
                if start < clamped_end {
                    // SAFETY: `written <= i < ram_map_count <= MAX_RAM_RANGES`, and caller
                    // guarantees `dst` has exclusive write access to `MAX_RAM_RANGES` slots.
                    unsafe {
                        dst.add(written).write(PhysGuardRange {
                            start,
                            end: clamped_end,
                        });
                    }
                    written += 1;
                }
            }
        }
        i += 1;
    }

    Some(written)
}

/// Publishes the attachment heap (`bi.heap_range`), firmware boot image (`bi.boot_img`), and
/// optional platform usable-RAM map (`bi.ram_map_phys`, `bi.ram_map_count`) for lock-free
/// enforcement in [`mem_read`] and [`mem_write`].
///
/// When both `bi.ram_map_phys == 0` and `bi.ram_map_count == 0`, leaves `ram_ranges` unconfigured
/// (`None`) while still enforcing `heap_range` and `boot_img`. When a RAM map is supplied,
/// validates bounds strictly before dereferencing through [`map_phys`], copies the descriptors
/// into internal static storage, and publishes `Some(ranges)` (failing closed to `Some(&[])` if
/// the supplied descriptor table is malformed or out of bounds).
///
/// # Safety
/// - Write-once single-threaded initialization during `entry_point` strictly before any VMEXIT or
///   hypercall reads [`active_phys_mem_guard`] (no concurrent readers or writers).
/// - Whenever `bi.ram_map_phys != 0` and `1 <= bi.ram_map_count <= MAX_RAM_RANGES` passes bounds
///   and alignment validation (`< IDENTITY_MAP_LIMIT`), `map_phys::<PhysRange>(bi.ram_map_phys)`
///   must reference `bi.ram_map_count` live, initialized, readable [`PhysRange`] entries with no
///   concurrent writers.
#[inline]
pub unsafe fn init_phys_mem_guard(bi: &BootInfo) {
    let heap = PhysGuardRange::from_phys_range(bi.heap_range);
    let boot_img = PhysGuardRange::from_phys_range(bi.boot_img);
    PROTECTED_HEAP_START.store(heap.start, Ordering::Release);
    PROTECTED_HEAP_END.store(heap.end, Ordering::Release);
    PROTECTED_BOOT_IMG_START.store(boot_img.start, Ordering::Release);
    PROTECTED_BOOT_IMG_END.store(boot_img.end, Ordering::Release);
    BOOT_IMG_WIPED.store(false, Ordering::Release);

    // Clear active RAM-map state before populating `PLATFORM_RAM_RANGES`.
    RAM_MAP_STATE.store(RAM_MAP_STATE_UNSET, Ordering::Release);
    RAM_MAP_COUNT.store(0, Ordering::Release);

    let dst = PLATFORM_RAM_RANGES.get().cast::<PhysGuardRange>();
    // SAFETY: Caller guarantees single-threaded exclusive initialization strictly before any
    // concurrent VMEXIT reads `PLATFORM_RAM_RANGES`, and guarantees that any valid non-empty
    // `(bi.ram_map_phys, bi.ram_map_count)` maps live initialized `PhysRange` entries via
    // `map_phys`.
    let loaded = unsafe {
        load_ram_map_into(bi.ram_map_phys, bi.ram_map_count, dst, |pa| {
            map_phys::<PhysRange>(pa).cast_const()
        })
    };

    if let Some(count) = loaded {
        RAM_MAP_COUNT.store(count, Ordering::Release);
        RAM_MAP_STATE.store(RAM_MAP_STATE_ACTIVE, Ordering::Release);
    }
}

/// Releases the `BootInfo::boot_img` protected range from [`active_phys_mem_guard`] while keeping
/// `heap_range` permanently protected and `ram_ranges` unchanged.
///
/// Must be called strictly **after** `vmexit::first::wipe_boot_img` has finished zeroing every
/// byte of `BootInfo::boot_img`. The `Ordering::Release` store pairs with the `Ordering::Acquire`
/// load in [`active_phys_mem_guard`], establishing happens-before from the volatile wipe writes to
/// any concurrent or subsequent memory operation that observes the released range.
///
/// Lock-free, allocation-free, panic-free, and idempotent across repeated or concurrent calls.
#[inline]
pub fn release_boot_img_guard() {
    BOOT_IMG_WIPED.store(true, Ordering::Release);
}

/// Returns `true` iff [`release_boot_img_guard`] has been called since the last
/// [`init_phys_mem_guard`].
///
/// Lock-free, allocation-free, and panic-free.
#[must_use]
#[inline]
pub fn is_boot_img_guard_released() -> bool {
    BOOT_IMG_WIPED.load(Ordering::Acquire)
}

/// Loads the active lock-free [`PhysMemGuard`] published from [`BootInfo`].
///
/// Permanently enforces `heap_range` protection, enforces `boot_img` protection until
/// [`release_boot_img_guard`] is called (strictly after `vmexit::first::wipe_boot_img` finishes
/// zeroing the UEFI boot image), and—whenever `BootInfo` supplied a platform RAM map during
/// [`init_phys_mem_guard`]—returns `ram_ranges: Some(...)` backed by the attachment's immutable
/// post-init static descriptor array.
#[must_use]
#[inline]
pub fn active_phys_mem_guard() -> PhysMemGuard<'static> {
    let ram_ranges = if RAM_MAP_STATE.load(Ordering::Acquire) == RAM_MAP_STATE_ACTIVE {
        let count = RAM_MAP_COUNT.load(Ordering::Acquire).min(MAX_RAM_RANGES);
        let ptr = PLATFORM_RAM_RANGES
            .get()
            .cast::<PhysGuardRange>()
            .cast_const();
        // SAFETY: `init_phys_mem_guard` wrote `count <= MAX_RAM_RANGES` initialized
        // `PhysGuardRange` entries before Release-storing `RAM_MAP_STATE_ACTIVE`, and
        // `PLATFORM_RAM_RANGES` is strictly immutable once VMEXITs begin.
        Some(unsafe { core::slice::from_raw_parts(ptr, count) })
    } else {
        None
    };

    let boot_img = if BOOT_IMG_WIPED.load(Ordering::Acquire) {
        PhysGuardRange::EMPTY
    } else {
        PhysGuardRange {
            start: PROTECTED_BOOT_IMG_START.load(Ordering::Acquire),
            end: PROTECTED_BOOT_IMG_END.load(Ordering::Acquire),
        }
    };

    PhysMemGuard {
        heap_range: PhysGuardRange {
            start: PROTECTED_HEAP_START.load(Ordering::Acquire),
            end: PROTECTED_HEAP_END.load(Ordering::Acquire),
        },
        boot_img,
        ram_ranges,
    }
}

/// Translates a leaf GPA through `slat_cr3` and verifies that `[hpa, hpa + chunk)` lies strictly
/// within `(0, IDENTITY_MAP_LIMIT)`, returning `0` on unmapped entry, physical-zero sentinel, or
/// out-of-bounds HPA.
///
/// # Safety
/// Same SLAT preconditions as [`translate_slat_bounded`].
#[inline]
unsafe fn resolve_gpa_hpa_chunk_bounded(slat_cr3: Cr3, gpa: u64, chunk: usize) -> PhysAddr {
    // SAFETY: Caller guarantees live SLAT tables within the identity map.
    let hpa = unsafe { translate_slat_bounded(slat_cr3, gpa) };
    if hpa == 0
        || hpa
            .checked_add(chunk as u64)
            .is_none_or(|end| end > IDENTITY_MAP_LIMIT)
    {
        return 0;
    }
    hpa
}

/// Transfer direction for bounded memory hypercall operations
/// (`HcType::MemRead` and `HcType::MemWrite`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemOpDirection {
    /// Copy from target memory (virtual via `req.target_cr3` or physical GPA) into the caller
    /// buffer (`caller_cr3`, `req.buf_va`).
    Read,
    /// Copy from the caller buffer (`caller_cr3`, `req.buf_va`) into target memory (virtual via
    /// `req.target_cr3` or physical GPA).
    Write,
}

/// Bounds-checked and physical-range-guarded transfer core for `HcType::MemRead` and
/// `HcType::MemWrite` using explicit `caller_cr3`, `slat_cr3`, and [`PhysMemGuard`].
///
/// Validates `req` upfront (flags, `1..=MAX_MEM_OP_LEN`, canonical 48-bit virtual ranges without
/// wrapping or crossing the non-canonical hole, physical GPA `< 512 GiB` when
/// [`MEM_OP_FLAG_PHYSICAL`] is set, and [`PhysMemGuard::precheck_request`]) before walking any
/// page table. Copies in ascending 4 KiB-bounded chunks
/// (`min(remaining, target_page_left, buf_page_left)`) using overlap-permitting
/// [`core::ptr::copy`] per chunk (`docs/PORTING.md` §5 #33), translating through guest page tables
/// (when virtual) and SLAT while enforcing `< 512 GiB` ([`IDENTITY_MAP_LIMIT`]) on every
/// intermediate and leaf HPA and [`PhysMemGuard::is_phys_range_allowed`] on every resolved target
/// and caller-buffer physical chunk before dereferencing.
///
/// On each chunk, target translation and guard validation run before caller-buffer translation and
/// guard validation, and neither pointer is dereferenced until both endpoints resolve to valid,
/// allowed `< 512 GiB` HPAs. Mid-transfer failures return [`HcMemStatus::TargetTranslationFailed`],
/// [`HcMemStatus::BufferTranslationFailed`], or [`HcMemStatus::InvalidAddress`] (when a resolved
/// physical range overlaps `heap_range`, `boot_img`, or non-RAM/MMIO outside `ram_ranges`) paired
/// with the exact byte count already copied.
///
/// Lock-free, allocation-free, and panic-free.
///
/// # Safety
/// - **Invalid-request exemption:** If [`validate_mem_op_request`] or
///   [`PhysMemGuard::precheck_request`] fails (`InvalidFlags`, `InvalidLength`, or
///   `InvalidAddress`), no page tables, mappings, or buffers are accessed; `caller_cr3` and
///   `slat_cr3` may be arbitrary.
/// - For valid requests:
///   - `slat_cr3`, `caller_cr3`, and (in virtual mode) `Cr3::from_raw(req.target_cr3)` must
///     satisfy [`translate_slat_bounded`] and [`translate_va_with_slat_bounded`] for every table
///     whose HPA lies within `(0, IDENTITY_MAP_LIMIT)`, and tables must remain stable across the
///     transfer (writes must not corrupt live page tables required by later chunks).
///   - For every chunk where both endpoints resolve to allowed `< 512 GiB` HPAs, the source must
///     be valid for reading `chunk` initialized bytes, the destination must be valid for writing
///     `chunk` bytes, and both ranges must carry valid compatible raw provenance, be free of data
///     races, and uphold host/guest memory integrity.
#[must_use]
#[inline]
pub unsafe fn mem_op_with_slat_and_guard(
    direction: MemOpDirection,
    caller_cr3: Cr3,
    slat_cr3: Cr3,
    req: MemOpRequest,
    guard: PhysMemGuard<'_>,
) -> MemOpResponse {
    if let Err(status) = validate_mem_op_request(req) {
        return MemOpResponse::new(status, 0);
    }
    if !guard.precheck_request(req) {
        return MemOpResponse::new(HcMemStatus::InvalidAddress, 0);
    }

    let is_physical = (req.flags & MEM_OP_FLAG_PHYSICAL) != 0;
    let target_cr3 = Cr3::from_raw(req.target_cr3);
    let mut curr_target = req.target_addr;
    let mut curr_buf = req.buf_va;
    let mut remaining = req.len as usize;
    let mut copied: u32 = 0;

    while remaining > 0 {
        let target_page_left = PAGE_SIZE - ((curr_target as usize) & PAGE_MASK);
        let buf_page_left = PAGE_SIZE - ((curr_buf as usize) & PAGE_MASK);
        let chunk = remaining.min(target_page_left.min(buf_page_left));

        // Resolve target endpoint (GPA directly in physical mode; 2D guest->SLAT in virtual mode).
        let target_gpa = if is_physical {
            curr_target
        } else {
            // SAFETY: Caller guarantees live SLAT and target guest tables within `(0, 512 GiB)`.
            let gpa = unsafe { translate_va_with_slat_bounded(target_cr3, slat_cr3, curr_target) };
            if gpa == 0 {
                return MemOpResponse::new(HcMemStatus::TargetTranslationFailed, copied);
            }
            gpa
        };

        // SAFETY: Caller guarantees live SLAT tables within `(0, 512 GiB)`.
        let target_hpa = unsafe { resolve_gpa_hpa_chunk_bounded(slat_cr3, target_gpa, chunk) };
        if target_hpa == 0 {
            return MemOpResponse::new(HcMemStatus::TargetTranslationFailed, copied);
        }
        if !guard.is_phys_range_allowed(target_hpa, chunk as u64) {
            return MemOpResponse::new(HcMemStatus::InvalidAddress, copied);
        }

        // Resolve caller buffer endpoint (always virtual in `caller_cr3`).
        // SAFETY: Caller guarantees live SLAT and caller guest tables within `(0, 512 GiB)`.
        let buf_gpa = unsafe { translate_va_with_slat_bounded(caller_cr3, slat_cr3, curr_buf) };
        if buf_gpa == 0 {
            return MemOpResponse::new(HcMemStatus::BufferTranslationFailed, copied);
        }

        // SAFETY: Caller guarantees live SLAT tables within `(0, 512 GiB)`.
        let buf_hpa = unsafe { resolve_gpa_hpa_chunk_bounded(slat_cr3, buf_gpa, chunk) };
        if buf_hpa == 0 {
            return MemOpResponse::new(HcMemStatus::BufferTranslationFailed, copied);
        }
        if !guard.is_phys_range_allowed(buf_hpa, chunk as u64) {
            return MemOpResponse::new(HcMemStatus::InvalidAddress, copied);
        }

        let target_ptr = map_phys::<u8>(target_hpa as usize);
        let buf_ptr = map_phys::<u8>(buf_hpa as usize);

        match direction {
            MemOpDirection::Read => {
                // SAFETY: Both pointers passed `< 512 GiB` and `PhysMemGuard` checks; caller
                // guarantees readable target and writable caller buffer for `chunk` bytes with
                // compatible provenance (`core::ptr::copy` permits intra-chunk overlap, §5 #33).
                unsafe { core::ptr::copy(target_ptr.cast_const(), buf_ptr, chunk) };
            }
            MemOpDirection::Write => {
                // SAFETY: Both pointers passed `< 512 GiB` and `PhysMemGuard` checks; caller
                // guarantees readable caller buffer and writable target for `chunk` bytes with
                // compatible provenance (`core::ptr::copy` permits intra-chunk overlap, §5 #33).
                unsafe { core::ptr::copy(buf_ptr.cast_const(), target_ptr, chunk) };
            }
        }

        let Some(next_copied) = copied.checked_add(chunk as u32) else {
            return MemOpResponse::new(HcMemStatus::InvalidLength, copied);
        };
        copied = next_copied;
        remaining -= chunk;
        if remaining == 0 {
            break;
        }

        let Some(next_target) = curr_target.checked_add(chunk as u64) else {
            return MemOpResponse::new(HcMemStatus::InvalidAddress, copied);
        };
        let Some(next_buf) = curr_buf.checked_add(chunk as u64) else {
            return MemOpResponse::new(HcMemStatus::InvalidAddress, copied);
        };
        curr_target = next_target;
        curr_buf = next_buf;
    }

    MemOpResponse::new(HcMemStatus::Ok, copied)
}

/// Bounds-checked and [`PhysMemGuard`]-validated copy of `dst_len` bytes from a caller guest
/// virtual buffer `(caller_cr3, guest_va)` through `slat_cr3` into a Ring -1 host buffer `dst`.
///
/// Enforces the exact same `MemRead`-style validation chain on every 4 KiB page-bounded chunk:
/// - canonical non-wrapping 48-bit `[guest_va, guest_va + dst_len)`,
/// - non-empty usable-RAM map when `guard.ram_ranges` is configured (fail-closed),
/// - `< 512 GiB` (`IDENTITY_MAP_LIMIT`) bounds on every intermediate SLAT and guest page table
///   and on every resolved leaf HPA via [`translate_va_with_slat_bounded`] and
///   [`resolve_gpa_hpa_chunk_bounded`],
/// - [`PhysMemGuard::is_phys_range_allowed`] rejecting `heap_range`, `boot_img`, and any non-RAM
///   or MMIO physical address outside `guard.ram_ranges`.
///
/// Returns `true` iff all `dst_len` bytes were validated and copied into `dst`. Lock-free,
/// allocation-free, and panic-free.
///
/// # Safety
/// - **Invalid-input exemption:** If `dst.is_null()`, `dst_len == 0`, `!is_valid_va_range`, or
///   `guard.ram_ranges` is configured empty, returns `false` immediately without walking any
///   page table or dereferencing memory.
/// - Otherwise, `dst` must point to `dst_len` exclusively writable host bytes (disjoint from
///   every live guest and SLAT page table required during the walk), `caller_cr3` and `slat_cr3`
///   must satisfy [`translate_va_with_slat_bounded`] and [`translate_slat_bounded`] for all
///   tables within `(0, IDENTITY_MAP_LIMIT)`, and every resolved allowed `< 512 GiB` guest chunk
///   must be valid for reading initialized bytes with compatible raw provenance and no data races.
#[must_use]
pub unsafe fn copy_from_guest_va_guarded(
    caller_cr3: Cr3,
    slat_cr3: Cr3,
    guest_va: u64,
    dst: *mut u8,
    dst_len: usize,
    guard: PhysMemGuard<'_>,
) -> bool {
    if dst.is_null() || dst_len == 0 {
        return false;
    }
    if !is_valid_va_range(guest_va, dst_len as u64) {
        return false;
    }
    if let Some(ram) = guard.ram_ranges
        && !has_any_nonempty_range(ram)
    {
        return false;
    }

    let mut curr_va = guest_va;
    let mut curr_dst = dst;
    let mut remaining = dst_len;

    while remaining > 0 {
        let page_left = PAGE_SIZE - ((curr_va as usize) & PAGE_MASK);
        let chunk = remaining.min(page_left);

        // SAFETY: Caller guarantees live SLAT and caller guest tables within `(0, 512 GiB)`.
        let gpa = unsafe { translate_va_with_slat_bounded(caller_cr3, slat_cr3, curr_va) };
        if gpa == 0 {
            return false;
        }

        // SAFETY: Caller guarantees live SLAT tables within `(0, 512 GiB)`.
        let hpa = unsafe { resolve_gpa_hpa_chunk_bounded(slat_cr3, gpa, chunk) };
        if hpa == 0 {
            return false;
        }
        if !guard.is_phys_range_allowed(hpa, chunk as u64) {
            return false;
        }

        let src_ptr = map_phys::<u8>(hpa as usize).cast_const();
        // SAFETY: `src_ptr` passed `< 512 GiB` and `PhysMemGuard` validation and caller guarantees
        // readable initialized guest bytes and exclusively writable `curr_dst` for `chunk` bytes
        // (`core::ptr::copy` tolerates overlap if caller passes `PhysMemGuard::UNRESTRICTED`).
        unsafe { core::ptr::copy(src_ptr, curr_dst, chunk) };

        remaining -= chunk;
        if remaining == 0 {
            break;
        }
        let Some(next_va) = curr_va.checked_add(chunk as u64) else {
            return false;
        };
        curr_va = next_va;
        // SAFETY: `chunk < remaining_before <= dst_len`, staying inside `dst`'s `dst_len`-byte span.
        curr_dst = unsafe { curr_dst.add(chunk) };
    }

    true
}

/// Maximum number of 4 KiB page-bounded chunks accepted by [`copy_to_guest_va_guarded`] and
/// [`write_virt_guarded`] for single-walk validate-all-then-copy execution (`64` pages >=
/// `252 KiB`, strictly covering the full 800-entry log ring of `147,200` bytes / at most `37`
/// unaligned pages while keeping stack usage at `640` bytes).
pub const MAX_GUARDED_WRITE_CHUNKS: usize = 64;

/// Computes the exact number of 4 KiB page-bounded chunks spanned by `[guest_va, guest_va + len)`.
#[must_use]
#[inline]
const fn guarded_write_chunk_count(guest_va: u64, len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let first_page_left = PAGE_SIZE - ((guest_va as usize) & PAGE_MASK);
    if len <= first_page_left {
        1
    } else {
        1 + (len - first_page_left).div_ceil(PAGE_SIZE)
    }
}

/// Bounds-checked and [`PhysMemGuard`]-validated copy of `src_len` bytes from a Ring -1 host
/// buffer `src` into a caller guest virtual buffer `(caller_cr3, guest_va)` through `slat_cr3`.
///
/// Enforces the exact same `MemRead`/`MemWrite` validation chain on every 4 KiB page-bounded
/// chunk **before writing any bytes** (all-or-nothing validation with zero partial leak):
/// - non-null `src`, non-zero `src_len`, non-zero `guest_va`,
/// - canonical non-wrapping 48-bit `[guest_va, guest_va + src_len)` via [`is_valid_va_range`],
/// - bounded chunk count `<= MAX_GUARDED_WRITE_CHUNKS` (`64` pages, covering full 800-entry
///   `FlushLogs` transfers of `147,200` bytes / at most `37` pages),
/// - non-empty usable-RAM map when `guard.ram_ranges` is configured (fail-closed),
/// - `< 512 GiB` (`IDENTITY_MAP_LIMIT`) bounds on every intermediate SLAT and guest page table
///   and on every resolved leaf HPA via [`translate_va_with_slat_bounded`] and
///   [`resolve_gpa_hpa_chunk_bounded`],
/// - [`PhysMemGuard::is_phys_range_allowed`] rejecting `heap_range`, `boot_img`, and any non-RAM
///   or MMIO physical address outside `guard.ram_ranges`.
///
/// Pass 1 walks and validates every chunk into a small stack table (`640` bytes), returning
/// `false` with **zero bytes written to guest memory** if any chunk fails. Pass 2 writes strictly
/// to the pre-validated HPAs recorded in Pass 1 (avoiding both partial writes and double-walk
/// TOCTOU). Lock-free, allocation-free, and panic-free.
///
/// # Safety
/// - **Invalid-input exemption:** If `src.is_null()`, `src_len == 0`, `guest_va == 0`,
///   `!is_valid_va_range`, chunk count exceeds [`MAX_GUARDED_WRITE_CHUNKS`], or
///   `guard.ram_ranges` is configured empty, returns `false` immediately without walking any
///   page table or touching memory.
/// - Otherwise, `src` must point to `src_len` initialized readable host bytes (disjoint from
///   every live guest and SLAT page table required during the walk), `caller_cr3` and `slat_cr3`
///   must satisfy [`translate_va_with_slat_bounded`] and [`translate_slat_bounded`] for all
///   tables within `(0, IDENTITY_MAP_LIMIT)`, and every resolved allowed `< 512 GiB` guest chunk
///   must be valid for writing `chunk` bytes with compatible raw provenance, stable mappings, and
///   no data races.
#[must_use]
#[inline(never)]
pub unsafe fn copy_to_guest_va_guarded(
    caller_cr3: Cr3,
    slat_cr3: Cr3,
    guest_va: u64,
    src: *const u8,
    src_len: usize,
    guard: PhysMemGuard<'_>,
) -> bool {
    if src.is_null() || src_len == 0 || guest_va == 0 {
        return false;
    }
    if !is_valid_va_range(guest_va, src_len as u64) {
        return false;
    }
    if let Some(ram) = guard.ram_ranges
        && !has_any_nonempty_range(ram)
    {
        return false;
    }
    let expected_chunks = guarded_write_chunk_count(guest_va, src_len);
    if expected_chunks == 0 || expected_chunks > MAX_GUARDED_WRITE_CHUNKS {
        return false;
    }

    let mut hpas = [0u64; MAX_GUARDED_WRITE_CHUNKS];
    let mut lens = [0u16; MAX_GUARDED_WRITE_CHUNKS];
    let mut chunk_count = 0usize;

    // Pass 1: translate and guard-validate every 4 KiB-bounded chunk before writing any byte.
    let mut curr_va = guest_va;
    let mut remaining = src_len;
    while remaining > 0 {
        if chunk_count >= MAX_GUARDED_WRITE_CHUNKS {
            return false;
        }
        let page_left = PAGE_SIZE - ((curr_va as usize) & PAGE_MASK);
        let chunk = remaining.min(page_left);

        // SAFETY: Caller guarantees live SLAT and caller guest tables within `(0, 512 GiB)`.
        let gpa = unsafe { translate_va_with_slat_bounded(caller_cr3, slat_cr3, curr_va) };
        if gpa == 0 {
            return false;
        }

        // SAFETY: Caller guarantees live SLAT tables within `(0, 512 GiB)`.
        let hpa = unsafe { resolve_gpa_hpa_chunk_bounded(slat_cr3, gpa, chunk) };
        if hpa == 0 {
            return false;
        }
        if !guard.is_phys_range_allowed(hpa, chunk as u64) {
            return false;
        }

        hpas[chunk_count] = hpa;
        lens[chunk_count] = chunk as u16;
        chunk_count += 1;

        remaining -= chunk;
        if remaining == 0 {
            break;
        }
        let Some(next_va) = curr_va.checked_add(chunk as u64) else {
            return false;
        };
        curr_va = next_va;
    }

    // Pass 2: every chunk passed translation, `< 512 GiB`, and `PhysMemGuard`; copy to the
    // exact pre-validated HPAs.
    let mut curr_src = src;
    let mut i = 0usize;
    while i < chunk_count {
        let chunk = usize::from(lens[i]);
        let dst_ptr = map_phys::<u8>(hpas[i] as usize);
        // SAFETY: `dst_ptr` passed `< 512 GiB` and `PhysMemGuard` validation and caller guarantees
        // readable initialized `curr_src` and writable guest destination for `chunk` bytes
        // (`core::ptr::copy` tolerates overlap if caller passes `PhysMemGuard::UNRESTRICTED`).
        unsafe { core::ptr::copy(curr_src, dst_ptr, chunk) };
        i += 1;
        if i < chunk_count {
            // SAFETY: Cumulative written chunks strictly `< src_len`, staying inside `src`.
            curr_src = unsafe { curr_src.add(chunk) };
        }
    }

    true
}

/// Bounds-checked and [`PhysMemGuard`]-validated write of `size` bytes from `host_src` into
/// guest virtual memory `(guest_cr3, guest_va)` using the current vCPU's active SLAT
/// ([`crate::arch::slat_cr3`]) and published [`active_phys_mem_guard`].
///
/// Validates `host_src`, `size`, `guest_va`, canonical VA range, chunk count, and configured
/// `ram_ranges` before reading `arch::slat_cr3()` or walking any page tables, then delegates to
/// [`copy_to_guest_va_guarded`] (all-or-nothing validation with zero partial leak on failure).
///
/// # Safety
/// - **Invalid-input exemption:** If `host_src.is_null()`, `size == 0`, `guest_va == 0`,
///   `!is_valid_va_range`, chunk count exceeds [`MAX_GUARDED_WRITE_CHUNKS`], or the active
///   `PhysMemGuard` has a configured empty `ram_ranges`, returns `false` immediately without
///   calling `arch::slat_cr3()` or accessing memory.
/// - Otherwise, caller must execute on x86-64 hardware (unavailable under Miri) in Ring -1 VMX
///   root / SVM host VMEXIT context strictly after [`crate::arch::init`] and uphold all
///   [`copy_to_guest_va_guarded`] preconditions for `guest_cr3` and the active `slat_cr3`.
#[must_use]
#[inline]
pub unsafe fn write_virt_guarded(
    guest_cr3: Cr3,
    guest_va: u64,
    host_src: *const u8,
    size: usize,
) -> bool {
    if host_src.is_null() || size == 0 || guest_va == 0 {
        return false;
    }
    if !is_valid_va_range(guest_va, size as u64) {
        return false;
    }
    let chunks = guarded_write_chunk_count(guest_va, size);
    if chunks == 0 || chunks > MAX_GUARDED_WRITE_CHUNKS {
        return false;
    }
    #[cfg(test)]
    let _guard_read = test_guard_sync::read_guard();
    let guard = active_phys_mem_guard();
    if let Some(ram) = guard.ram_ranges
        && !has_any_nonempty_range(ram)
    {
        return false;
    }
    // SAFETY: Caller guarantees Ring -1 VMEXIT context after `arch::init`.
    let slat_cr3 = unsafe { crate::arch::slat_cr3() };
    // SAFETY: Caller guarantees active SLAT, guest tables, and buffers satisfy
    // `copy_to_guest_va_guarded`.
    unsafe { copy_to_guest_va_guarded(guest_cr3, slat_cr3, guest_va, host_src, size, guard) }
}

/// Bounds-checked `HcType::MemRead` transfer using explicit `caller_cr3`, `slat_cr3`, and
/// [`PhysMemGuard`].
///
/// # Safety
/// Same preconditions as [`mem_op_with_slat_and_guard`] with [`MemOpDirection::Read`].
#[must_use]
#[inline]
pub unsafe fn mem_read_with_slat_and_guard(
    caller_cr3: Cr3,
    slat_cr3: Cr3,
    req: MemOpRequest,
    guard: PhysMemGuard<'_>,
) -> MemOpResponse {
    // SAFETY: Caller upholds `mem_op_with_slat_and_guard` preconditions for `MemOpDirection::Read`.
    unsafe { mem_op_with_slat_and_guard(MemOpDirection::Read, caller_cr3, slat_cr3, req, guard) }
}

/// Bounds-checked `HcType::MemWrite` transfer using explicit `caller_cr3`, `slat_cr3`, and
/// [`PhysMemGuard`].
///
/// # Safety
/// Same preconditions as [`mem_op_with_slat_and_guard`] with [`MemOpDirection::Write`].
#[must_use]
#[inline]
pub unsafe fn mem_write_with_slat_and_guard(
    caller_cr3: Cr3,
    slat_cr3: Cr3,
    req: MemOpRequest,
    guard: PhysMemGuard<'_>,
) -> MemOpResponse {
    // SAFETY: Caller upholds `mem_op_with_slat_and_guard` preconditions for `MemOpDirection::Write`.
    unsafe { mem_op_with_slat_and_guard(MemOpDirection::Write, caller_cr3, slat_cr3, req, guard) }
}

/// Bounds-checked transfer core for `HcType::MemRead` and `HcType::MemWrite` using an explicit
/// `caller_cr3` and `slat_cr3` together with the currently active [`active_phys_mem_guard`].
///
/// # Safety
/// Same preconditions as [`mem_op_with_slat_and_guard`].
#[must_use]
#[inline]
pub unsafe fn mem_op_with_slat(
    direction: MemOpDirection,
    caller_cr3: Cr3,
    slat_cr3: Cr3,
    req: MemOpRequest,
) -> MemOpResponse {
    #[cfg(test)]
    let _guard_read = test_guard_sync::read_guard();
    // SAFETY: Caller upholds `mem_op_with_slat_and_guard` preconditions under active guard.
    unsafe {
        mem_op_with_slat_and_guard(
            direction,
            caller_cr3,
            slat_cr3,
            req,
            active_phys_mem_guard(),
        )
    }
}

/// Bounds-checked `HcType::MemRead` transfer using explicit `caller_cr3` and `slat_cr3`.
///
/// # Safety
/// Same preconditions as [`mem_op_with_slat`] with [`MemOpDirection::Read`].
#[must_use]
#[inline]
pub unsafe fn mem_read_with_slat(
    caller_cr3: Cr3,
    slat_cr3: Cr3,
    req: MemOpRequest,
) -> MemOpResponse {
    // SAFETY: Caller upholds `mem_op_with_slat` preconditions for `MemOpDirection::Read`.
    unsafe { mem_op_with_slat(MemOpDirection::Read, caller_cr3, slat_cr3, req) }
}

/// Validates that `probe_va` is a canonical upper-half kernel VA that translates under
/// `(guest_cr3, slat_cr3)` through bounded `< 512 GiB` page-table walks to a non-zero leaf GPA
/// whose resolved leaf HPA is non-zero, `< 512 GiB`, and permitted by `guard` (rejecting
/// `heap_range`, `boot_img`, and any non-RAM/MMIO outside `guard.ram_ranges`).
///
/// Lock-free, allocation-free, and panic-free.
///
/// # Safety
/// - **Invalid-input exemption:** If `normalize_cr3(guest_cr3.raw()) == 0`, `!is_kernel_va(probe_va)`,
///   or `guard.ram_ranges` is configured empty, returns `false` immediately without walking any
///   page table or dereferencing memory.
/// - Otherwise, `guest_cr3` and `slat_cr3` must satisfy [`translate_va_with_slat_bounded`] and
///   [`translate_slat_bounded`] for every table whose HPA lies within `(0, IDENTITY_MAP_LIMIT)`.
#[must_use]
#[inline]
pub unsafe fn probe_kernel_va_with_slat_and_guard(
    guest_cr3: Cr3,
    slat_cr3: Cr3,
    probe_va: u64,
    guard: PhysMemGuard<'_>,
) -> bool {
    if shared::hypercall::normalize_cr3(guest_cr3.raw()) == 0 || !is_kernel_va(probe_va) {
        return false;
    }
    if let Some(ram) = guard.ram_ranges
        && !has_any_nonempty_range(ram)
    {
        return false;
    }
    // SAFETY: Caller guarantees live SLAT and guest tables within `(0, IDENTITY_MAP_LIMIT)`.
    let gpa = unsafe { translate_va_with_slat_bounded(guest_cr3, slat_cr3, probe_va) };
    if gpa == 0 {
        return false;
    }
    // SAFETY: Caller guarantees live SLAT tables within `(0, IDENTITY_MAP_LIMIT)`.
    let hpa = unsafe { resolve_gpa_hpa_chunk_bounded(slat_cr3, gpa, 1) };
    if hpa == 0 {
        return false;
    }
    guard.is_phys_range_allowed(hpa, 1)
}

/// Hardware wrapper for [`probe_kernel_va_with_slat_and_guard`] using the current vCPU's active
/// SLAT ([`crate::arch::slat_cr3`]) and published [`active_phys_mem_guard`].
///
/// # Safety
/// - **Invalid-input exemption:** If `normalize_cr3(guest_cr3.raw()) == 0` or
///   `!is_kernel_va(probe_va)`, returns `false` immediately without reading `arch::slat_cr3()`.
/// - Otherwise, caller must execute on x86-64 hardware (unavailable under Miri) in Ring -1 VMX
///   root / SVM host VMEXIT context strictly after [`crate::arch::init`] and uphold all
///   [`probe_kernel_va_with_slat_and_guard`] preconditions for `guest_cr3` and the active SLAT.
#[must_use]
#[inline]
pub unsafe fn probe_kernel_va_guarded(guest_cr3: Cr3, probe_va: u64) -> bool {
    if shared::hypercall::normalize_cr3(guest_cr3.raw()) == 0 || !is_kernel_va(probe_va) {
        return false;
    }
    #[cfg(test)]
    let _guard_read = test_guard_sync::read_guard();
    let guard = active_phys_mem_guard();
    if let Some(ram) = guard.ram_ranges
        && !has_any_nonempty_range(ram)
    {
        return false;
    }
    // SAFETY: Caller guarantees Ring -1 VMEXIT context after `arch::init`.
    let slat_cr3 = unsafe { crate::arch::slat_cr3() };
    // SAFETY: Caller guarantees live SLAT and guest tables within `(0, IDENTITY_MAP_LIMIT)`.
    unsafe { probe_kernel_va_with_slat_and_guard(guest_cr3, slat_cr3, probe_va, guard) }
}

/// Bounds-checked `HcType::MemWrite` transfer using explicit `caller_cr3` and `slat_cr3`.
///
/// # Safety
/// Same preconditions as [`mem_op_with_slat`] with [`MemOpDirection::Write`].
#[must_use]
#[inline]
pub unsafe fn mem_write_with_slat(
    caller_cr3: Cr3,
    slat_cr3: Cr3,
    req: MemOpRequest,
) -> MemOpResponse {
    // SAFETY: Caller upholds `mem_op_with_slat` preconditions for `MemOpDirection::Write`.
    unsafe { mem_op_with_slat(MemOpDirection::Write, caller_cr3, slat_cr3, req) }
}

/// Bounds-checked `HcType::MemRead` transfer using the current vCPU's guest CR3
/// ([`crate::arch::guest_cr3`]) and active SLAT ([`crate::arch::slat_cr3`]), enforcing the
/// published [`active_phys_mem_guard`] ranges.
///
/// Validates `req` and runs [`PhysMemGuard::precheck_request`] before reading any architectural
/// control register or walking any page table.
///
/// # Safety
/// - **Invalid-request exemption:** If [`validate_mem_op_request`] or
///   [`PhysMemGuard::precheck_request`] fails, returns the error response immediately without
///   calling `arch::guest_cr3`, `arch::slat_cr3`, or touching memory.
/// - For valid requests, caller must execute on x86-64 hardware (unavailable under Miri) in
///   Ring -1 VMX root / SVM host VMEXIT context strictly after [`crate::arch::init`] and uphold
///   all [`mem_op_with_slat_and_guard`] preconditions for the active `guest_cr3` and `slat_cr3`.
#[must_use]
#[inline]
pub unsafe fn mem_read(req: MemOpRequest) -> MemOpResponse {
    if let Err(status) = validate_mem_op_request(req) {
        return MemOpResponse::new(status, 0);
    }
    #[cfg(test)]
    let _guard_read = test_guard_sync::read_guard();
    let guard = active_phys_mem_guard();
    if !guard.precheck_request(req) {
        return MemOpResponse::new(HcMemStatus::InvalidAddress, 0);
    }
    // SAFETY: Caller guarantees Ring -1 VMEXIT context after `arch::init`.
    let caller_cr3 = unsafe { crate::arch::guest_cr3() };
    // SAFETY: Caller guarantees Ring -1 VMEXIT context after `arch::init`.
    let slat_cr3 = unsafe { crate::arch::slat_cr3() };
    // SAFETY: Caller guarantees active SLAT, guest tables, and buffers satisfy
    // `mem_op_with_slat_and_guard`.
    unsafe { mem_read_with_slat_and_guard(caller_cr3, slat_cr3, req, guard) }
}

/// Bounds-checked `HcType::MemWrite` transfer using the current vCPU's guest CR3
/// ([`crate::arch::guest_cr3`]) and active SLAT ([`crate::arch::slat_cr3`]), enforcing the
/// published [`active_phys_mem_guard`] ranges.
///
/// Validates `req` and runs [`PhysMemGuard::precheck_request`] before reading any architectural
/// control register or walking any page table.
///
/// # Safety
/// - **Invalid-request exemption:** If [`validate_mem_op_request`] or
///   [`PhysMemGuard::precheck_request`] fails, returns the error response immediately without
///   calling `arch::guest_cr3`, `arch::slat_cr3`, or touching memory.
/// - For valid requests, caller must execute on x86-64 hardware (unavailable under Miri) in
///   Ring -1 VMX root / SVM host VMEXIT context strictly after [`crate::arch::init`] and uphold
///   all [`mem_op_with_slat_and_guard`] preconditions for the active `guest_cr3` and `slat_cr3`.
#[must_use]
#[inline]
pub unsafe fn mem_write(req: MemOpRequest) -> MemOpResponse {
    if let Err(status) = validate_mem_op_request(req) {
        return MemOpResponse::new(status, 0);
    }
    #[cfg(test)]
    let _guard_read = test_guard_sync::read_guard();
    let guard = active_phys_mem_guard();
    if !guard.precheck_request(req) {
        return MemOpResponse::new(HcMemStatus::InvalidAddress, 0);
    }
    // SAFETY: Caller guarantees Ring -1 VMEXIT context after `arch::init`.
    let caller_cr3 = unsafe { crate::arch::guest_cr3() };
    // SAFETY: Caller guarantees Ring -1 VMEXIT context after `arch::init`.
    let slat_cr3 = unsafe { crate::arch::slat_cr3() };
    // SAFETY: Caller guarantees active SLAT, guest tables, and buffers satisfy
    // `mem_op_with_slat_and_guard`.
    unsafe { mem_write_with_slat_and_guard(caller_cr3, slat_cr3, req, guard) }
}

const _: () = {
    assert!(core::mem::size_of::<usize>() == 8);
    assert!(core::mem::size_of::<PhysAddr>() == 8);
    assert!(core::mem::size_of::<BootInfo>() == 96);
    assert!(core::mem::align_of::<BootInfo>() == 8);
    assert!(core::mem::size_of::<PhysRange>() == 16);
    assert!(core::mem::align_of::<PhysRange>() == 8);
    assert!(core::mem::size_of::<PhysGuardRange>() == 16);
    assert!(core::mem::align_of::<PhysGuardRange>() == 8);
    assert!(MAX_RAM_RANGES == 256);
    assert!(PAGE_SIZE == 0x1000);
    assert!(PAGE_MASK == 0x0fff);
    assert!(IDENTITY_MAP_LIMIT == (1u64 << 39));
    assert!(IDENTITY_MAP_LIMIT == 512 * 1024 * 1024 * 1024);
    assert!(IDENTITY_MAP_LIMIT.is_multiple_of(PAGE_SIZE as u64));
    assert!(PHYS_48_LIMIT == (1u64 << 48));
    assert!(CANONICAL_SIGN_BIT == (1u64 << 47));
    assert!(MAX_MEM_OP_LEN == 64 * 1024);
    assert!(MAX_MEM_OP_LEN <= u32::MAX as u64);
    assert!(MAX_GUARDED_WRITE_CHUNKS == 64);
    assert!(guarded_write_chunk_count(0x1000, 0) == 0);
    assert!(guarded_write_chunk_count(0x1000, 1) == 1);
    assert!(guarded_write_chunk_count(0x1000, PAGE_SIZE) == 1);
    assert!(guarded_write_chunk_count(0x1000, PAGE_SIZE + 1) == 2);
    assert!(guarded_write_chunk_count(0x1FFF, 1) == 1);
    assert!(guarded_write_chunk_count(0x1FFF, 2) == 2);
    assert!(guarded_write_chunk_count(0x1000, 800 * 184) == 36);
    assert!(guarded_write_chunk_count(0x1FFF, 800 * 184) == 37);
    assert!(guarded_write_chunk_count(0x1000, 64 * PAGE_SIZE) == 64);
    assert!(guarded_write_chunk_count(0x1001, 64 * PAGE_SIZE) == 65);
    assert!(MEM_OP_FLAG_PHYSICAL == 1);
    assert!(MEM_OP_FLAG_MASK == MEM_OP_FLAG_PHYSICAL);

    assert!(is_canonical_va(0));
    assert!(is_canonical_va(0x0000_7FFF_FFFF_FFFF));
    assert!(!is_canonical_va(0x0000_8000_0000_0000));
    assert!(!is_canonical_va(0xFFFF_7FFF_FFFF_FFFF));
    assert!(is_canonical_va(0xFFFF_8000_0000_0000));
    assert!(is_canonical_va(u64::MAX));

    assert!(is_valid_va_range(0x0000_7FFF_FFFF_F000, 0x1000));
    assert!(!is_valid_va_range(0x0000_7FFF_FFFF_F000, 0x1001));
    assert!(!is_valid_va_range(0x0000_7FFF_FFFF_FFFF, 2));
    assert!(is_valid_va_range(0xFFFF_FFFF_FFFF_F000, 0x1000));
    assert!(!is_valid_va_range(0xFFFF_FFFF_FFFF_F000, 0x1001));
    assert!(!is_valid_va_range(u64::MAX, 2));

    assert!(is_valid_gpa_range(0, 1));
    assert!(is_valid_gpa_range(IDENTITY_MAP_LIMIT - 0x1000, 0x1000));
    assert!(!is_valid_gpa_range(IDENTITY_MAP_LIMIT - 0x1000, 0x1001));
    assert!(!is_valid_gpa_range(IDENTITY_MAP_LIMIT, 1));
    assert!(!is_valid_gpa_range(u64::MAX, 1));

    // Pin `PhysGuardRange` overlap boundaries and `is_covered_by_ram` coverage logic.
    let protected = PhysGuardRange::from_start_end(0x10_0000, 0x12_0000);
    assert!(!protected.is_empty());
    assert!(!protected.overlaps(0x0F_F000, 0x1000));
    assert!(protected.overlaps(0x0F_FFFF, 2));
    assert!(protected.overlaps(0x10_0000, 1));
    assert!(protected.overlaps(0x11_FFFF, 1));
    assert!(protected.overlaps(0x11_FFFF, 2));
    assert!(!protected.overlaps(0x12_0000, 0x1000));

    // Pin `validate_dual_map_request`, `validate_dual_map_remove_gpa`, `WalkedTableSet` size,
    // and strict RAM-only `PhysMemGuard::is_phys_range_allowed_strict_ram`.
    assert!(core::mem::size_of::<WalkedTableSet>() <= 544);
    let dm_valid_gpa = DualMapRequest {
        target_gpa: 0x0010_0000,
        backing_a: 0x0020_0000,
        backing_b: 0x0030_0000,
        flags: 0,
        reserved: 0,
    };
    assert!(validate_dual_map_request(dm_valid_gpa).is_ok());
    let dm_bad_flags = DualMapRequest {
        flags: 1 << 3,
        ..dm_valid_gpa
    };
    assert!(matches!(
        validate_dual_map_request(dm_bad_flags),
        Err(DualMapStatus::InvalidFlags)
    ));
    let dm_bad_reserved = DualMapRequest {
        reserved: 1,
        ..dm_valid_gpa
    };
    assert!(matches!(
        validate_dual_map_request(dm_bad_reserved),
        Err(DualMapStatus::InvalidFlags)
    ));
    let dm_unaligned_target = DualMapRequest {
        target_gpa: 0x0010_0001,
        ..dm_valid_gpa
    };
    assert!(matches!(
        validate_dual_map_request(dm_unaligned_target),
        Err(DualMapStatus::InvalidAddress)
    ));
    let dm_oob_target = DualMapRequest {
        target_gpa: PHYS_48_LIMIT,
        ..dm_valid_gpa
    };
    assert!(matches!(
        validate_dual_map_request(dm_oob_target),
        Err(DualMapStatus::InvalidAddress)
    ));
    let dm_valid_va = DualMapRequest {
        target_gpa: 0x0010_0000,
        backing_a: 0x0000_7FF6_0010_0000,
        backing_b: 0xFFFF_F800_0010_0000,
        flags: DUAL_MAP_FLAG_BACKING_VA,
        reserved: 0,
    };
    assert!(validate_dual_map_request(dm_valid_va).is_ok());
    let dm_noncanon_va = DualMapRequest {
        backing_a: 0x0000_8000_0000_0000,
        ..dm_valid_va
    };
    assert!(matches!(
        validate_dual_map_request(dm_noncanon_va),
        Err(DualMapStatus::InvalidAddress)
    ));
    assert!(validate_dual_map_remove_gpa(0x0010_0000).is_ok());
    assert!(matches!(
        validate_dual_map_remove_gpa(0x0010_0001),
        Err(DualMapStatus::InvalidAddress)
    ));
    assert!(matches!(
        validate_dual_map_remove_gpa(PHYS_48_LIMIT),
        Err(DualMapStatus::InvalidAddress)
    ));
    assert!(!PhysMemGuard::UNRESTRICTED.has_usable_ram());
    assert!(!PhysMemGuard::UNRESTRICTED.is_phys_range_allowed_strict_ram(0x10_0000, 0x1000));
    assert!(protected.overlaps(0x00_0000, 0x20_0000));
    assert!(protected.overlaps(u64::MAX, 2));
    assert!(!PhysGuardRange::EMPTY.overlaps(0x10_0000, 0x1000));

    let ram_map = [
        PhysGuardRange::from_start_end(0x20_0000, 0x30_0000),
        PhysGuardRange::from_start_end(0x10_0000, 0x20_0000),
        PhysGuardRange::from_start_end(0x50_0000, 0x60_0000),
    ];
    assert!(is_covered_by_ram(&ram_map, 0x10_0000, 0x10_0000));
    assert!(is_covered_by_ram(&ram_map, 0x1F_F000, 0x2000)); // spans adjacent unsorted descriptors
    assert!(!is_covered_by_ram(&ram_map, 0x2F_F000, 0x2000)); // enters [0x30_0000, 0x50_0000) hole
    assert!(!is_covered_by_ram(&ram_map, 0x30_0000, 0x1000)); // inside MMIO hole
    assert!(!is_covered_by_ram(&[], 0x10_0000, 0x1000));
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::defs::VirtAddr;
    use crate::mem::map::test_override::with_identity_map;
    use std::alloc::{Layout, alloc_zeroed, dealloc};
    use std::vec;
    use std::vec::Vec;

    const MASK_4K_FRAME: u64 = 0x0000_ffff_ffff_f000;
    const MASK_2M_FRAME: u64 = 0x0000_ffff_ffe0_0000;
    const MASK_1G_FRAME: u64 = 0x0000_ffff_c000_0000;

    const fn make_va(pml4e: usize, pdpte: usize, pde: usize, pte: usize, off: usize) -> usize {
        let raw = ((pml4e & 0x1ff) << 39)
            | ((pdpte & 0x1ff) << 30)
            | ((pde & 0x1ff) << 21)
            | ((pte & 0x1ff) << 12)
            | (off & 0xfff);
        if pml4e & 0x100 != 0 {
            raw | 0xffff_0000_0000_0000
        } else {
            raw
        }
    }

    fn pattern_bytes(len: usize, seed: usize) -> Vec<u8> {
        (0..len)
            .map(|i| ((i.wrapping_mul(37).wrapping_add(seed)) & 0xff) as u8)
            .collect()
    }

    struct AlignedRam {
        ptr: *mut u8,
        layout: Layout,
        num_pages: usize,
    }

    impl AlignedRam {
        fn new(num_pages: usize) -> Self {
            assert!(num_pages >= 2);
            let layout = Layout::from_size_align(num_pages * PAGE_SIZE, PAGE_SIZE)
                .expect("valid RAM layout");
            // SAFETY: Non-zero size and 4 KiB power-of-two alignment.
            let ptr = unsafe { alloc_zeroed(layout) };
            assert!(!ptr.is_null(), "failed to allocate synthetic RAM");
            Self {
                ptr,
                layout,
                num_pages,
            }
        }

        fn base(&self) -> *mut u8 {
            self.ptr
        }

        fn byte_len(&self) -> usize {
            self.num_pages * PAGE_SIZE
        }

        fn entry_ptr(&self, page: usize, index: usize) -> *mut u64 {
            assert!(page < self.num_pages);
            assert!(index < 512);
            // SAFETY: `page * PAGE_SIZE + index * 8 < self.byte_len()` and 8-byte aligned.
            unsafe { self.ptr.add(page * PAGE_SIZE + index * 8).cast::<u64>() }
        }

        fn get_entry(&self, page: usize, index: usize) -> u64 {
            // SAFETY: In-bounds 8-byte-aligned initialized entry inside `self.ptr`.
            unsafe { self.entry_ptr(page, index).read() }
        }

        fn set_entry(&self, page: usize, index: usize, value: u64) {
            // SAFETY: In-bounds 8-byte-aligned entry inside `self.ptr`; no conflicting borrows.
            unsafe { self.entry_ptr(page, index).write(value) };
        }

        fn write_bytes(&self, hpa: usize, data: &[u8]) {
            assert!(hpa + data.len() <= self.byte_len());
            // SAFETY: `data` and `self.ptr` are disjoint live allocations; range is in bounds.
            unsafe {
                core::ptr::copy_nonoverlapping(data.as_ptr(), self.ptr.add(hpa), data.len());
            }
        }

        fn fill_page(&self, page: usize, byte: u8) {
            assert!(page < self.num_pages);
            // SAFETY: Page lies strictly within `self.ptr` with no conflicting borrows.
            unsafe {
                core::ptr::write_bytes(self.ptr.add(page * PAGE_SIZE), byte, PAGE_SIZE);
            }
        }

        fn read_vec(&self, hpa: usize, len: usize) -> Vec<u8> {
            assert!(hpa + len <= self.byte_len());
            let mut out = vec![0u8; len];
            // SAFETY: `out` and `self.ptr` are disjoint live allocations; range is in bounds.
            unsafe {
                core::ptr::copy_nonoverlapping(self.ptr.add(hpa), out.as_mut_ptr(), len);
            }
            out
        }
    }

    impl Drop for AlignedRam {
        fn drop(&mut self) {
            // SAFETY: `self.ptr` was allocated with `self.layout` via `alloc_zeroed`.
            unsafe { dealloc(self.ptr, self.layout) };
        }
    }

    struct TestWorld {
        ram: AlignedRam,
        next_hpa_page: usize,
        next_guest_table_gpa: usize,
        guest_table_map: Vec<(usize, usize)>,
    }

    impl TestWorld {
        fn new(num_pages: usize) -> Self {
            Self {
                ram: AlignedRam::new(num_pages),
                // Page 0 is reserved so HPA 0 stays the physical-zero sentinel.
                next_hpa_page: 1,
                // Place guest page tables at high non-identity GPAs (>= 1 MiB) so
                // accidental GPA-as-HPA table access cannot silently hit RAM.
                next_guest_table_gpa: 0x0010_0000,
                guest_table_map: Vec::new(),
            }
        }

        fn alloc_page(&mut self) -> usize {
            let page = self.next_hpa_page;
            assert!(page < self.ram.num_pages, "synthetic RAM exhausted");
            self.next_hpa_page += 1;
            page
        }

        fn alloc_guest_table(&mut self, slat_pml4_page: usize) -> (usize, usize) {
            let table_gpa = self.next_guest_table_gpa;
            self.next_guest_table_gpa += PAGE_SIZE;
            let table_hpa_page = self.alloc_page();
            self.map_slat_4k(
                slat_pml4_page,
                table_gpa,
                (table_hpa_page * PAGE_SIZE) as u64,
                0x7,
            );
            self.guest_table_map.push((table_gpa, table_hpa_page));
            (table_gpa, table_hpa_page)
        }

        fn guest_table_hpa_page(&self, table_gpa: usize) -> usize {
            self.guest_table_map
                .iter()
                .find_map(|&(gpa, hpa_page)| (gpa == table_gpa).then_some(hpa_page))
                .expect("guest table GPA must be registered")
        }

        fn new_slat_root(&mut self) -> usize {
            self.alloc_page()
        }

        fn new_guest_root(&mut self, slat_pml4_page: usize) -> (usize, usize) {
            self.alloc_guest_table(slat_pml4_page)
        }

        fn slat_cr3(pml4_page: usize, low_flags: u64) -> Cr3 {
            Cr3(((pml4_page * PAGE_SIZE) as u64) | (low_flags & 0xfff))
        }

        fn guest_cr3(pml4_gpa: usize, low_flags: u64) -> Cr3 {
            Cr3((pml4_gpa as u64) | (low_flags & 0xfff))
        }

        fn ensure_slat_child(&mut self, table_page: usize, index: usize) -> usize {
            let existing = self.ram.get_entry(table_page, index);
            if existing != 0 {
                let pa = (existing & MASK_4K_FRAME) as usize;
                assert!(pa.is_multiple_of(PAGE_SIZE));
                pa / PAGE_SIZE
            } else {
                let child_page = self.alloc_page();
                self.ram
                    .set_entry(table_page, index, ((child_page * PAGE_SIZE) as u64) | 0x7);
                child_page
            }
        }

        fn map_slat_4k(
            &mut self,
            slat_pml4_page: usize,
            gpa: usize,
            hpa: u64,
            leaf_flags: u64,
        ) -> [(usize, usize); 4] {
            let va = VirtAddr(gpa as u64);
            let pdpt = self.ensure_slat_child(slat_pml4_page, va.pml4e());
            let pd = self.ensure_slat_child(pdpt, va.pdpte());
            let pt = self.ensure_slat_child(pd, va.pde());
            self.ram
                .set_entry(pt, va.pte(), (hpa & MASK_4K_FRAME) | leaf_flags);
            [
                (slat_pml4_page, va.pml4e()),
                (pdpt, va.pdpte()),
                (pd, va.pde()),
                (pt, va.pte()),
            ]
        }

        fn map_slat_2m(
            &mut self,
            slat_pml4_page: usize,
            gpa: usize,
            hpa_2m: u64,
            leaf_flags: u64,
        ) -> (usize, usize) {
            let va = VirtAddr(gpa as u64);
            let pdpt = self.ensure_slat_child(slat_pml4_page, va.pml4e());
            let pd = self.ensure_slat_child(pdpt, va.pdpte());
            self.ram
                .set_entry(pd, va.pde(), (hpa_2m & MASK_2M_FRAME) | 0x80 | leaf_flags);
            (pd, va.pde())
        }

        fn map_slat_1g(
            &mut self,
            slat_pml4_page: usize,
            gpa: usize,
            hpa_1g: u64,
            leaf_flags: u64,
        ) -> (usize, usize) {
            let va = VirtAddr(gpa as u64);
            let pdpt = self.ensure_slat_child(slat_pml4_page, va.pml4e());
            self.ram.set_entry(
                pdpt,
                va.pdpte(),
                (hpa_1g & MASK_1G_FRAME) | 0x80 | leaf_flags,
            );
            (pdpt, va.pdpte())
        }

        fn ensure_guest_child(
            &mut self,
            slat_pml4_page: usize,
            table_hpa_page: usize,
            index: usize,
        ) -> usize {
            let existing = self.ram.get_entry(table_hpa_page, index);
            if existing != 0 {
                let child_gpa = (existing & MASK_4K_FRAME) as usize;
                self.guest_table_hpa_page(child_gpa)
            } else {
                let (child_gpa, child_hpa_page) = self.alloc_guest_table(slat_pml4_page);
                self.ram
                    .set_entry(table_hpa_page, index, (child_gpa as u64) | 0x3);
                child_hpa_page
            }
        }

        fn map_guest_4k(
            &mut self,
            slat_pml4_page: usize,
            guest_pml4_gpa: usize,
            va_raw: usize,
            leaf_gpa: u64,
            leaf_flags: u64,
        ) -> [(usize, usize); 4] {
            let va = VirtAddr(va_raw as u64);
            let pml4_hpa = self.guest_table_hpa_page(guest_pml4_gpa);
            let pdpt_hpa = self.ensure_guest_child(slat_pml4_page, pml4_hpa, va.pml4e());
            let pd_hpa = self.ensure_guest_child(slat_pml4_page, pdpt_hpa, va.pdpte());
            let pt_hpa = self.ensure_guest_child(slat_pml4_page, pd_hpa, va.pde());
            self.ram
                .set_entry(pt_hpa, va.pte(), (leaf_gpa & MASK_4K_FRAME) | leaf_flags);
            [
                (pml4_hpa, va.pml4e()),
                (pdpt_hpa, va.pdpte()),
                (pd_hpa, va.pde()),
                (pt_hpa, va.pte()),
            ]
        }

        fn map_guest_2m(
            &mut self,
            slat_pml4_page: usize,
            guest_pml4_gpa: usize,
            va_raw: usize,
            gpa_2m: u64,
            leaf_flags: u64,
        ) -> (usize, usize) {
            let va = VirtAddr(va_raw as u64);
            let pml4_hpa = self.guest_table_hpa_page(guest_pml4_gpa);
            let pdpt_hpa = self.ensure_guest_child(slat_pml4_page, pml4_hpa, va.pml4e());
            let pd_hpa = self.ensure_guest_child(slat_pml4_page, pdpt_hpa, va.pdpte());
            self.ram.set_entry(
                pd_hpa,
                va.pde(),
                (gpa_2m & MASK_2M_FRAME) | 0x80 | leaf_flags,
            );
            (pd_hpa, va.pde())
        }

        fn map_guest_1g(
            &mut self,
            slat_pml4_page: usize,
            guest_pml4_gpa: usize,
            va_raw: usize,
            gpa_1g: u64,
            leaf_flags: u64,
        ) -> (usize, usize) {
            let va = VirtAddr(va_raw as u64);
            let pml4_hpa = self.guest_table_hpa_page(guest_pml4_gpa);
            let pdpt_hpa = self.ensure_guest_child(slat_pml4_page, pml4_hpa, va.pml4e());
            self.ram.set_entry(
                pdpt_hpa,
                va.pdpte(),
                (gpa_1g & MASK_1G_FRAME) | 0x80 | leaf_flags,
            );
            (pdpt_hpa, va.pdpte())
        }

        fn with_mapped<R>(&self, f: impl FnOnce() -> R) -> R {
            // SAFETY: `self.ram.base()` is 4 KiB-aligned, zero-initialized, and remains
            // live with consistent raw provenance for all offsets accessed in `f`.
            unsafe { with_identity_map(self.ram.base(), f) }
        }
    }

    #[test]
    fn map_gpa_with_slat_4k_large_missing_and_zero_sentinel() {
        let mut world = TestWorld::new(64);
        let slat_root = world.new_slat_root();
        let slat_cr3 = TestWorld::slat_cr3(slat_root, 0x01e);

        let data_page = world.alloc_page();
        let data_hpa = data_page * PAGE_SIZE;
        world
            .ram
            .write_bytes(data_hpa + 0x120, &0x1122_3344_5566_7788u64.to_le_bytes());

        let gpa_4k = make_va(0x12, 0x34, 0x56, 0x78, 0);
        let slat_path = world.map_slat_4k(slat_root, gpa_4k, data_hpa as u64, 0x7);

        // 2 MiB and 1 GiB SLAT large leaves (high 48-bit frames + in-arena frame 0).
        let gpa_2m_high = make_va(0x21, 0x43, 0x65, 0x87, 0xabc);
        let hpa_2m_high = 0x0000_3456_7800_0000u64;
        world.map_slat_2m(slat_root, gpa_2m_high, hpa_2m_high, 0x7);

        let gpa_1g_high = make_va(0x22, 0x44, 0x66, 0x88, 0xdef);
        let hpa_1g_high = 0x0000_1200_0000_0000u64;
        world.map_slat_1g(slat_root, gpa_1g_high, hpa_1g_high, 0x7);

        // Physical-zero sentinel leaf (HPA PFN 0).
        let gpa_zero_hpa = make_va(0, 0, 1, 5, 0);
        world.map_slat_4k(slat_root, gpa_zero_hpa, 0, 0x7);

        world.with_mapped(|| {
            // SAFETY: All SLAT tables live in `world.ram` and `data_page` is initialized.
            unsafe {
                let ptr = map_gpa_with_slat::<u64>(slat_cr3, gpa_4k | 0x120);
                assert_eq!(ptr.addr(), world.ram.base().addr() + data_hpa + 0x120);
                assert_eq!(ptr.read(), 0x1122_3344_5566_7788);

                let ptr_2m = map_gpa_with_slat::<u8>(slat_cr3, gpa_2m_high);
                let expected_2m = hpa_2m_high | (gpa_2m_high & 0x1f_ffff) as u64;
                assert_eq!(
                    ptr_2m.addr(),
                    world.ram.base().addr().wrapping_add(expected_2m as usize)
                );

                let ptr_1g = map_gpa_with_slat::<u8>(slat_cr3, gpa_1g_high);
                let expected_1g = hpa_1g_high | (gpa_1g_high & 0x3fff_ffff) as u64;
                assert_eq!(
                    ptr_1g.addr(),
                    world.ram.base().addr().wrapping_add(expected_1g as usize)
                );

                // HPA == 0 at offset 0 returns null; offset 1 yields non-zero HPA 1.
                assert!(map_gpa_with_slat::<u8>(slat_cr3, gpa_zero_hpa).is_null());
                let ptr_one = map_gpa_with_slat::<u8>(slat_cr3, gpa_zero_hpa | 1);
                assert_eq!(ptr_one.addr(), world.ram.base().addr() + 1);
            }
        });

        // Clearing each SLAT level individually must return null.
        for &(table_page, index) in &slat_path {
            let saved = world.ram.get_entry(table_page, index);
            world.ram.set_entry(table_page, index, 0);
            world.with_mapped(|| {
                // SAFETY: Remaining SLAT tables are intact inside `world.ram`.
                assert!(unsafe { map_gpa_with_slat::<u8>(slat_cr3, gpa_4k | 0x120) }.is_null());
            });
            world.ram.set_entry(table_page, index, saved);
        }
    }

    #[test]
    fn translate_va_with_slat_4k_2mb_1gb_missing_and_zero_sentinel() {
        let mut world = TestWorld::new(64);
        let slat_root = world.new_slat_root();
        let slat_cr3 = TestWorld::slat_cr3(slat_root, 0x01e);
        let (guest_root_gpa, _) = world.new_guest_root(slat_root);
        let guest_cr3 = TestWorld::guest_cr3(guest_root_gpa, 0x018);

        let va_4k = make_va(0x123, 0x45, 0x67, 0x89, 0);
        let leaf_gpa_4k = 0x0000_5678_9000u64;
        let guest_path = world.map_guest_4k(slat_root, guest_root_gpa, va_4k, leaf_gpa_4k, 0x3);
        let va_4k_table_gpas: Vec<usize> =
            world.guest_table_map.iter().map(|&(gpa, _)| gpa).collect();
        assert_eq!(va_4k_table_gpas.len(), 4);

        let va_2m = make_va(0x124, 0x46, 0x68, 0x8a, 0x345);
        let leaf_gpa_2m = 0x0000_3456_7800_0000u64;
        world.map_guest_2m(slat_root, guest_root_gpa, va_2m, leaf_gpa_2m, 0x3);

        let va_1g = make_va(0x125, 0x47, 0x69, 0x8b, 0x678);
        let leaf_gpa_1g = 0x0000_1200_0000_0000u64;
        world.map_guest_1g(slat_root, guest_root_gpa, va_1g, leaf_gpa_1g, 0x3);

        let va_zero_gpa = make_va(0x126, 0x48, 0x6a, 0x8c, 0);
        world.map_guest_4k(slat_root, guest_root_gpa, va_zero_gpa, 0, 0x3);

        world.with_mapped(|| {
            // SAFETY: SLAT and guest tables are live, aligned, and initialized in `world.ram`.
            unsafe {
                for off in [0usize, 1, 0xabc, 0xfff] {
                    assert_eq!(
                        translate_va_with_slat(guest_cr3, slat_cr3, va_4k | off),
                        leaf_gpa_4k | off as u64
                    );
                }
                assert_eq!(
                    translate_va_with_slat(guest_cr3, slat_cr3, va_2m),
                    leaf_gpa_2m | (va_2m & 0x1f_ffff) as u64
                );
                assert_eq!(
                    translate_va_with_slat(guest_cr3, slat_cr3, va_1g),
                    leaf_gpa_1g | (va_1g & 0x3fff_ffff) as u64
                );
                // Physical-zero sentinel on guest leaf.
                assert_eq!(translate_va_with_slat(guest_cr3, slat_cr3, va_zero_gpa), 0);
                assert_eq!(
                    translate_va_with_slat(guest_cr3, slat_cr3, va_zero_gpa | 1),
                    1
                );
            }
        });

        // Missing guest entry at every level must return 0.
        for &(table_page, index) in &guest_path {
            let saved = world.ram.get_entry(table_page, index);
            world.ram.set_entry(table_page, index, saved & !1);
            world.with_mapped(|| {
                // SAFETY: All reached tables remain valid inside `world.ram`.
                assert_eq!(
                    unsafe { translate_va_with_slat(guest_cr3, slat_cr3, va_4k | 0xabc) },
                    0
                );
            });
            world.ram.set_entry(table_page, index, saved);
        }

        // Missing SLAT mapping for any guest table page must return 0.
        for table_gpa in va_4k_table_gpas {
            let va = VirtAddr(table_gpa as u64);
            let pdpt =
                (world.ram.get_entry(slat_root, va.pml4e()) & MASK_4K_FRAME) as usize / PAGE_SIZE;
            let pd = (world.ram.get_entry(pdpt, va.pdpte()) & MASK_4K_FRAME) as usize / PAGE_SIZE;
            let pt = (world.ram.get_entry(pd, va.pde()) & MASK_4K_FRAME) as usize / PAGE_SIZE;
            let saved = world.ram.get_entry(pt, va.pte());
            world.ram.set_entry(pt, va.pte(), 0);
            world.with_mapped(|| {
                // SAFETY: All remaining tables are valid inside `world.ram`.
                assert_eq!(
                    unsafe { translate_va_with_slat(guest_cr3, slat_cr3, va_4k | 0xabc) },
                    0
                );
            });
            world.ram.set_entry(pt, va.pte(), saved);
        }
    }

    #[test]
    fn guest_ordinary_present_versus_slat_ept_execute_only_presence() {
        let mut world = TestWorld::new(64);
        let slat_root = world.new_slat_root();
        let slat_cr3 = TestWorld::slat_cr3(slat_root, 0);
        let (guest_root_gpa, _) = world.new_guest_root(slat_root);
        let guest_cr3 = TestWorld::guest_cr3(guest_root_gpa, 0);

        let poison_page = world.alloc_page();
        let data_page = world.alloc_page();
        let leaf_gpa = poison_page * PAGE_SIZE;
        let data_hpa = data_page * PAGE_SIZE;
        let payload = [0x13u8, 0x37, 0x42, 0x99, 0xaa, 0xbb, 0xcc, 0xdd];
        world.ram.fill_page(poison_page, 0xee);
        world.ram.write_bytes(data_hpa + 0x40, &payload);

        let slat_leaf_path = world.map_slat_4k(slat_root, leaf_gpa, data_hpa as u64, 0x7);
        let va = make_va(0x101, 0x22, 0x33, 0x44, 0x40);
        let guest_path = world.map_guest_4k(slat_root, guest_root_gpa, va, leaf_gpa as u64, 0x3);

        // 1) Guest page-table entries MUST require bit 0 Present on BOTH Intel and AMD;
        //    execute/user-only (0x4), write-only (0x2), and 0x6 must fail even on `intel`.
        for &(table_page, index) in &guest_path {
            let saved = world.ram.get_entry(table_page, index);
            for flags in [0u64, 2, 4, 6] {
                world.ram.set_entry(table_page, index, (saved & !7) | flags);
                let mut host_out = [0x55u8; 8];
                world.with_mapped(|| {
                    // SAFETY: All tables and buffers are valid and disjoint.
                    unsafe {
                        assert_eq!(translate_va_with_slat(guest_cr3, slat_cr3, va), 0);
                        assert!(!read_virt_with_slat(
                            guest_cr3,
                            slat_cr3,
                            va,
                            host_out.as_mut_ptr(),
                            host_out.len()
                        ));
                    }
                });
                assert_eq!(host_out, [0x55u8; 8]);
            }
            world.ram.set_entry(table_page, index, saved);
        }

        // 2) SLAT entries for a guest table page AND for the leaf GPA MUST obey
        //    Intel EPT R|W|X (flags != 0) on `intel` and AMD NPT Present (flags & 1 != 0) on `amd`.
        let guest_pt_gpa =
            (world.ram.get_entry(guest_path[2].0, guest_path[2].1) & MASK_4K_FRAME) as usize;
        let pt_va = VirtAddr(guest_pt_gpa as u64);
        let slat_pt_pdpt =
            (world.ram.get_entry(slat_root, pt_va.pml4e()) & MASK_4K_FRAME) as usize / PAGE_SIZE;
        let slat_pt_pd =
            (world.ram.get_entry(slat_pt_pdpt, pt_va.pdpte()) & MASK_4K_FRAME) as usize / PAGE_SIZE;
        let slat_pt_pt =
            (world.ram.get_entry(slat_pt_pd, pt_va.pde()) & MASK_4K_FRAME) as usize / PAGE_SIZE;
        let guest_table_slat_slot = (slat_pt_pt, pt_va.pte());

        for &(slot_page, slot_index) in &[guest_table_slat_slot, slat_leaf_path[3]] {
            let saved = world.ram.get_entry(slot_page, slot_index);
            for flags in 0..8u64 {
                world
                    .ram
                    .set_entry(slot_page, slot_index, (saved & !7) | flags);
                let expected_present = if cfg!(feature = "intel") {
                    flags != 0
                } else {
                    flags & 1 != 0
                };
                let mut read_buf = [0x66u8; 8];
                world.with_mapped(|| {
                    // SAFETY: All SLAT/guest tables and buffers are valid and disjoint.
                    unsafe {
                        let ok = read_virt_with_slat(
                            guest_cr3,
                            slat_cr3,
                            va,
                            read_buf.as_mut_ptr(),
                            read_buf.len(),
                        );
                        assert_eq!(ok, expected_present);
                    }
                });
                assert_eq!(
                    read_buf,
                    if expected_present {
                        payload
                    } else {
                        [0x66u8; 8]
                    }
                );
            }

            // Non-R/W/X flags with bits [2:0] == 0 must never be treated as present.
            world
                .ram
                .set_entry(slot_page, slot_index, (saved & !7) | 0x480 | (1u64 << 63));
            let mut read_buf = [0x77u8; 8];
            world.with_mapped(|| {
                // SAFETY: All SLAT/guest tables and buffers are valid and disjoint.
                assert!(!unsafe {
                    read_virt_with_slat(
                        guest_cr3,
                        slat_cr3,
                        va,
                        read_buf.as_mut_ptr(),
                        read_buf.len(),
                    )
                });
            });
            assert_eq!(read_buf, [0x77u8; 8]);
            world.ram.set_entry(slot_page, slot_index, saved);
        }

        // 3) Explicitly exercise Intel EPT execute-only (0x4) across `map_gpa_with_slat`,
        //    `translate_va_with_slat`, `write_virt_with_slat`, and 2 MiB/1 GiB SLAT large leaves.
        let saved_leaf = world
            .ram
            .get_entry(slat_leaf_path[3].0, slat_leaf_path[3].1);
        world.ram.set_entry(
            slat_leaf_path[3].0,
            slat_leaf_path[3].1,
            (saved_leaf & !7) | 0x4,
        );
        let new_bytes = [0x90u8, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97];
        world.with_mapped(|| {
            // SAFETY: Tables and buffers are valid and disjoint inside `world.ram`.
            unsafe {
                let mapped = map_gpa_with_slat::<u8>(slat_cr3, leaf_gpa | 0x40);
                let wrote = write_virt_with_slat(
                    guest_cr3,
                    slat_cr3,
                    va,
                    new_bytes.as_ptr(),
                    new_bytes.len(),
                );
                if cfg!(feature = "intel") {
                    assert_eq!(mapped.addr(), world.ram.base().addr() + data_hpa + 0x40);
                    assert!(wrote);
                } else {
                    assert!(mapped.is_null());
                    assert!(!wrote);
                }
            }
        });
        assert_eq!(
            world.ram.read_vec(data_hpa + 0x40, 8),
            if cfg!(feature = "intel") {
                new_bytes.to_vec()
            } else {
                payload.to_vec()
            }
        );
        assert!(
            world
                .ram
                .read_vec(poison_page * PAGE_SIZE, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0xee)
        );
        world
            .ram
            .set_entry(slat_leaf_path[3].0, slat_leaf_path[3].1, saved_leaf);

        // Execute-only 2 MiB and 1 GiB SLAT large leaves.
        let gpa_2m_x = make_va(0, 1, 5, 0x12, 0x34);
        world.map_slat_2m(slat_root, gpa_2m_x, 0x0000_2000_0000u64, 0x4);
        let gpa_1g_x = make_va(0, 4, 3, 0x21, 0x43);
        world.map_slat_1g(slat_root, gpa_1g_x, 0x0000_4000_0000u64, 0x4);
        world.with_mapped(|| {
            // SAFETY: SLAT tables are valid inside `world.ram`; pointers are not dereferenced.
            unsafe {
                let p2 = map_gpa_with_slat::<u8>(slat_cr3, gpa_2m_x);
                let p1 = map_gpa_with_slat::<u8>(slat_cr3, gpa_1g_x);
                if cfg!(feature = "intel") {
                    assert_eq!(
                        p2.addr(),
                        world
                            .ram
                            .base()
                            .addr()
                            .wrapping_add((0x0000_2000_0000usize) | (gpa_2m_x & 0x1f_ffff))
                    );
                    assert_eq!(
                        p1.addr(),
                        world
                            .ram
                            .base()
                            .addr()
                            .wrapping_add((0x0000_4000_0000usize) | (gpa_1g_x & 0x3fff_ffff))
                    );
                } else {
                    assert!(p2.is_null());
                    assert!(p1.is_null());
                }
            }
        });
    }

    #[test]
    fn copy_host_nonidentity_slat_both_directions_multipage_and_large_pages() {
        let mut world = TestWorld::new(96);
        let slat_root = world.new_slat_root();
        let slat_cr3 = TestWorld::slat_cr3(slat_root, 0x01e);
        let (guest_root_gpa, _) = world.new_guest_root(slat_root);
        let guest_cr3 = TestWorld::guest_cr3(guest_root_gpa, 0x018);

        // Allocate 3 poison GPA pages (where HPA == GPA is poisoned with 0xEE) and
        // 3 distinct real HPA backing pages mapped via non-identity SLAT.
        let mut poison_pages = [0usize; 3];
        let mut real_hpa_pages = [0usize; 3];
        let va_base = make_va(0x105, 0x11, 0x22, 0x30, 0);

        for i in 0..3 {
            poison_pages[i] = world.alloc_page();
            real_hpa_pages[i] = world.alloc_page();
            assert_ne!(poison_pages[i], real_hpa_pages[i]);
            world.ram.fill_page(poison_pages[i], 0xee);
            world.ram.fill_page(real_hpa_pages[i], 0xaa);

            let leaf_gpa = poison_pages[i] * PAGE_SIZE;
            world.map_slat_4k(
                slat_root,
                leaf_gpa,
                (real_hpa_pages[i] * PAGE_SIZE) as u64,
                0x7,
            );
            world.map_guest_4k(
                slat_root,
                guest_root_gpa,
                va_base + i * PAGE_SIZE,
                leaf_gpa as u64,
                0x3,
            );
        }

        // Seed 3-page unaligned range `[0xfe0 .. 0x2020]` (length 0x1040: 0x20 + 0x1000 + 0x20)
        // into the real HPAs.
        let total_len = 0x1040usize;
        let read_expected = pattern_bytes(total_len, 11);
        world.ram.write_bytes(
            real_hpa_pages[0] * PAGE_SIZE + 0xfe0,
            &read_expected[..0x20],
        );
        world
            .ram
            .write_bytes(real_hpa_pages[1] * PAGE_SIZE, &read_expected[0x20..0x1020]);
        world
            .ram
            .write_bytes(real_hpa_pages[2] * PAGE_SIZE, &read_expected[0x1020..]);

        // Direction::FromGuest (`read_virt_with_slat`): must read from real HPAs, NOT poison GPAs.
        let mut host_dest = vec![0x55u8; total_len + 32];
        world.with_mapped(|| {
            // SAFETY: Tables and host buffer are valid and disjoint; offset 16 keeps guards.
            assert!(unsafe {
                read_virt_with_slat(
                    guest_cr3,
                    slat_cr3,
                    va_base + 0xfe0,
                    host_dest.as_mut_ptr().add(16),
                    total_len,
                )
            });
        });
        assert!(host_dest[..16].iter().all(|&b| b == 0x55));
        assert_eq!(&host_dest[16..16 + total_len], read_expected.as_slice());
        assert!(host_dest[16 + total_len..].iter().all(|&b| b == 0x55));
        for &p in &poison_pages {
            assert!(
                world
                    .ram
                    .read_vec(p * PAGE_SIZE, PAGE_SIZE)
                    .iter()
                    .all(|&b| b == 0xee)
            );
        }

        // Direction::ToGuest (`write_virt_with_slat`): must write into real HPAs, NOT poison GPAs.
        let write_payload = pattern_bytes(total_len, 97);
        world.with_mapped(|| {
            // SAFETY: Tables and read-only `write_payload` are valid and disjoint.
            assert!(unsafe {
                write_virt_with_slat(
                    guest_cr3,
                    slat_cr3,
                    va_base + 0xfe0,
                    write_payload.as_ptr(),
                    total_len,
                )
            });
        });
        assert!(
            world
                .ram
                .read_vec(real_hpa_pages[0] * PAGE_SIZE, 0xfe0)
                .iter()
                .all(|&b| b == 0xaa)
        );
        assert_eq!(
            world
                .ram
                .read_vec(real_hpa_pages[0] * PAGE_SIZE + 0xfe0, 0x20),
            &write_payload[..0x20]
        );
        assert_eq!(
            world.ram.read_vec(real_hpa_pages[1] * PAGE_SIZE, PAGE_SIZE),
            &write_payload[0x20..0x1020]
        );
        assert_eq!(
            world.ram.read_vec(real_hpa_pages[2] * PAGE_SIZE, 0x20),
            &write_payload[0x1020..]
        );
        assert!(
            world
                .ram
                .read_vec(real_hpa_pages[2] * PAGE_SIZE + 0x20, PAGE_SIZE - 0x20)
                .iter()
                .all(|&b| b == 0xaa)
        );
        for &p in &poison_pages {
            assert!(
                world
                    .ram
                    .read_vec(p * PAGE_SIZE, PAGE_SIZE)
                    .iter()
                    .all(|&b| b == 0xee)
            );
        }

        // End-to-end non-identity 2 MiB and 1 GiB guest + SLAT large-page copies across a 4 KiB seam.
        let large_p0 = world.alloc_page();
        let large_p1 = world.alloc_page();
        assert_eq!(large_p1, large_p0 + 1);
        world.ram.fill_page(large_p0, 0xcc);
        world.ram.fill_page(large_p1, 0xcc);

        // 2 MiB guest leaf -> GPA 0x0040_0000; 2 MiB SLAT leaf -> HPA 0x0000_0000.
        let va_2m_seam = make_va(0, 1, 2, large_p0, 0xfe0);
        world.map_guest_2m(slat_root, guest_root_gpa, va_2m_seam, 0x0040_0000, 0x3);
        world.map_slat_2m(slat_root, 0x0040_0000, 0, 0x7);

        // 1 GiB guest leaf -> GPA 0x8000_0000; 1 GiB SLAT leaf -> HPA 0x0000_0000.
        let va_1g_seam = make_va(0, 2, 0, large_p0, 0xfe0);
        world.map_guest_1g(slat_root, guest_root_gpa, va_1g_seam, 0x8000_0000, 0x3);
        world.map_slat_1g(slat_root, 0x8000_0000, 0, 0x7);

        for (va_seam, seed) in [(va_2m_seam, 23usize), (va_1g_seam, 41usize)] {
            let src = pattern_bytes(64, seed);
            let mut dst = vec![0x33u8; 64];
            world.with_mapped(|| {
                // SAFETY: Both `large_p0` and `large_p1` are live contiguous pages in `world.ram`.
                unsafe {
                    assert!(write_virt_with_slat(
                        guest_cr3,
                        slat_cr3,
                        va_seam,
                        src.as_ptr(),
                        src.len()
                    ));
                    assert!(read_virt_with_slat(
                        guest_cr3,
                        slat_cr3,
                        va_seam,
                        dst.as_mut_ptr(),
                        dst.len()
                    ));
                }
            });
            assert_eq!(dst, src);
            assert_eq!(
                world.ram.read_vec(large_p0 * PAGE_SIZE + 0xfe0, 32),
                &src[..32]
            );
            assert_eq!(world.ram.read_vec(large_p1 * PAGE_SIZE, 32), &src[32..]);
        }
    }

    #[test]
    fn copy_host_missing_mappings_preserve_only_completed_prefix_both_directions() {
        #[derive(Clone, Copy)]
        enum Fault {
            GuestPage0,
            SlatLeafPage0,
            GuestPage1,
            SlatLeafPage1,
            ZeroGpaLeafPage1,
            ZeroHpaLeafPage1,
        }

        let faults = [
            (Fault::GuestPage0, false),
            (Fault::SlatLeafPage0, false),
            (Fault::GuestPage1, true),
            (Fault::SlatLeafPage1, true),
            (Fault::ZeroGpaLeafPage1, true),
            (Fault::ZeroHpaLeafPage1, true),
        ];

        for (fault, expect_prefix) in faults {
            for direction in [Direction::FromGuest, Direction::ToGuest] {
                let mut world = TestWorld::new(64);
                let slat_root = world.new_slat_root();
                let slat_cr3 = TestWorld::slat_cr3(slat_root, 0);
                let (guest_root_gpa, _) = world.new_guest_root(slat_root);
                let guest_cr3 = TestWorld::guest_cr3(guest_root_gpa, 0);

                let poison0 = world.alloc_page();
                let hpa0 = world.alloc_page();
                let poison1 = world.alloc_page();
                let hpa1 = world.alloc_page();
                let gpa0_live_hpa = world.alloc_page();
                world.ram.fill_page(0, 0x6e);
                world.ram.fill_page(poison0, 0xee);
                world.ram.fill_page(poison1, 0xee);
                world.ram.fill_page(hpa0, 0xaa);
                world.ram.fill_page(hpa1, 0xaa);
                world.ram.fill_page(gpa0_live_hpa, 0x5d);

                let gpa0 = poison0 * PAGE_SIZE;
                let gpa1 = poison1 * PAGE_SIZE;
                // Map GPA 0 to a live non-zero HPA so GPA-0 sentinel failures are non-vacuous.
                world.map_slat_4k(slat_root, 0, (gpa0_live_hpa * PAGE_SIZE) as u64, 0x7);
                let slat0 = world.map_slat_4k(slat_root, gpa0, (hpa0 * PAGE_SIZE) as u64, 0x7);
                let slat1 = world.map_slat_4k(slat_root, gpa1, (hpa1 * PAGE_SIZE) as u64, 0x7);

                let va0 = make_va(0x10, 0x20, 0x30, 0x40, 0);
                let va1 = va0 + PAGE_SIZE;
                let guest0 = world.map_guest_4k(slat_root, guest_root_gpa, va0, gpa0 as u64, 0x3);
                let guest1 = world.map_guest_4k(slat_root, guest_root_gpa, va1, gpa1 as u64, 0x3);

                let guest_seed = pattern_bytes(32, 7);
                world
                    .ram
                    .write_bytes(hpa0 * PAGE_SIZE + 0xff0, &guest_seed[..16]);
                world.ram.write_bytes(hpa1 * PAGE_SIZE, &guest_seed[16..]);

                match fault {
                    Fault::GuestPage0 => world.ram.set_entry(guest0[3].0, guest0[3].1, 0),
                    Fault::SlatLeafPage0 => world.ram.set_entry(slat0[3].0, slat0[3].1, 0),
                    Fault::GuestPage1 => world.ram.set_entry(guest1[3].0, guest1[3].1, 0),
                    Fault::SlatLeafPage1 => world.ram.set_entry(slat1[3].0, slat1[3].1, 0),
                    Fault::ZeroGpaLeafPage1 => {
                        // Guest leaf resolves to GPA 0 at offset 0 -> physical-zero sentinel.
                        world.ram.set_entry(guest1[3].0, guest1[3].1, 0x3);
                    }
                    Fault::ZeroHpaLeafPage1 => {
                        // SLAT leaf resolves to HPA 0 at offset 0 -> physical-zero sentinel.
                        world.ram.set_entry(slat1[3].0, slat1[3].1, 0x7);
                    }
                }

                let mut host_buf = match direction {
                    Direction::FromGuest => vec![0xccu8; 32],
                    Direction::ToGuest => pattern_bytes(32, 83),
                };

                world.with_mapped(|| {
                    // Positive control: GPA 0 IS mapped in SLAT to `gpa0_live_hpa`.
                    // SAFETY: SLAT tables are live in `world.ram`.
                    assert_eq!(
                        unsafe { map_gpa_with_slat::<u8>(slat_cr3, 0) }.addr(),
                        world.ram.base().addr() + gpa0_live_hpa * PAGE_SIZE
                    );
                    // SAFETY: All non-faulted pages and `host_buf` are valid and disjoint;
                    // the faulted page returns false before any dereference.
                    let ok = unsafe {
                        copy_host_with_slat(
                            direction,
                            guest_cr3,
                            slat_cr3,
                            va0 + 0xff0,
                            host_buf.as_mut_ptr(),
                            32,
                        )
                    };
                    assert!(!ok);
                    if !expect_prefix {
                        // Lookup-order / checked-null witness: page-0 guest or SLAT leaf
                        // failure aborts before touching `host_buf` (even when null).
                        assert!(!unsafe {
                            copy_host_with_slat(
                                direction,
                                guest_cr3,
                                slat_cr3,
                                va0 + 0xff0,
                                core::ptr::null_mut(),
                                32,
                            )
                        });
                    }
                });

                match direction {
                    Direction::FromGuest => {
                        let expected_first = if expect_prefix {
                            &guest_seed[..16]
                        } else {
                            &[0xcc; 16]
                        };
                        assert_eq!(&host_buf[..16], expected_first);
                        assert_eq!(&host_buf[16..], &[0xcc; 16]);
                    }
                    Direction::ToGuest => {
                        let expected_first = if expect_prefix {
                            &host_buf[..16]
                        } else {
                            &guest_seed[..16]
                        };
                        assert_eq!(
                            world.ram.read_vec(hpa0 * PAGE_SIZE + 0xff0, 16),
                            expected_first
                        );
                        assert_eq!(world.ram.read_vec(hpa1 * PAGE_SIZE, 16), &guest_seed[16..]);
                    }
                }

                // Poison pages at HPA == GPA, live GPA-0 HPA, and HPA page 0 must stay untouched.
                assert!(
                    world
                        .ram
                        .read_vec(poison0 * PAGE_SIZE, PAGE_SIZE)
                        .iter()
                        .all(|&b| b == 0xee)
                );
                assert!(
                    world
                        .ram
                        .read_vec(poison1 * PAGE_SIZE, PAGE_SIZE)
                        .iter()
                        .all(|&b| b == 0xee)
                );
                assert!(
                    world
                        .ram
                        .read_vec(gpa0_live_hpa * PAGE_SIZE, PAGE_SIZE)
                        .iter()
                        .all(|&b| b == 0x5d)
                );
                assert!(world.ram.read_vec(0, PAGE_SIZE).iter().all(|&b| b == 0x6e));
            }
        }
    }

    #[test]
    fn copy_virt_with_slat_cross_cr3_unaligned_and_partial_prefix() {
        let mut world = TestWorld::new(96);
        let slat_root = world.new_slat_root();
        let slat_cr3 = TestWorld::slat_cr3(slat_root, 0x01e);
        let (src_root_gpa, _) = world.new_guest_root(slat_root);
        let (dst_root_gpa, _) = world.new_guest_root(slat_root);
        let src_cr3 = TestWorld::guest_cr3(src_root_gpa, 0x018);
        let dst_cr3 = TestWorld::guest_cr3(dst_root_gpa, 0x018);

        let src_va_base = make_va(0x11, 0x22, 0x33, 0x10, 0);
        let dst_va_base = make_va(0x44, 0x55, 0x66, 0x20, 0);

        let mut src_hpas = [0usize; 3];
        let mut dst_hpas = [0usize; 3];
        let mut src_poisons = [0usize; 3];
        let mut dst_poisons = [0usize; 3];
        let mut src_guest_paths = [[(0usize, 0usize); 4]; 3];
        let mut src_slat_paths = [[(0usize, 0usize); 4]; 3];
        let mut dst_guest_paths = [[(0usize, 0usize); 4]; 3];
        let mut dst_slat_paths = [[(0usize, 0usize); 4]; 3];

        for i in 0..3 {
            src_poisons[i] = world.alloc_page();
            src_hpas[i] = world.alloc_page();
            dst_poisons[i] = world.alloc_page();
            dst_hpas[i] = world.alloc_page();

            world.ram.fill_page(src_poisons[i], 0xee);
            world.ram.fill_page(dst_poisons[i], 0xdd);
            world.ram.fill_page(dst_hpas[i], 0xcc);

            let src_gpa = src_poisons[i] * PAGE_SIZE;
            let dst_gpa = dst_poisons[i] * PAGE_SIZE;
            src_slat_paths[i] =
                world.map_slat_4k(slat_root, src_gpa, (src_hpas[i] * PAGE_SIZE) as u64, 0x7);
            dst_slat_paths[i] =
                world.map_slat_4k(slat_root, dst_gpa, (dst_hpas[i] * PAGE_SIZE) as u64, 0x7);

            src_guest_paths[i] = world.map_guest_4k(
                slat_root,
                src_root_gpa,
                src_va_base + i * PAGE_SIZE,
                src_gpa as u64,
                0x3,
            );
            dst_guest_paths[i] = world.map_guest_4k(
                slat_root,
                dst_root_gpa,
                dst_va_base + i * PAGE_SIZE,
                dst_gpa as u64,
                0x3,
            );
        }

        // Cross both source (offset 0xff0) and dest (offset 0xff8) page boundaries over 0x1020 bytes.
        let len = 0x1020usize;
        let payload = pattern_bytes(len, 53);
        world
            .ram
            .write_bytes(src_hpas[0] * PAGE_SIZE + 0xff0, &payload[..0x10]);
        world
            .ram
            .write_bytes(src_hpas[1] * PAGE_SIZE, &payload[0x10..0x1010]);
        world
            .ram
            .write_bytes(src_hpas[2] * PAGE_SIZE, &payload[0x1010..]);

        world.with_mapped(|| {
            // SAFETY: Distinct guest and SLAT backing pages; all tables valid in `world.ram`.
            assert!(unsafe {
                copy_virt_with_slat(
                    slat_cr3,
                    src_cr3,
                    src_va_base + 0xff0,
                    dst_cr3,
                    dst_va_base + 0xff8,
                    len as u64,
                )
            });
        });

        assert!(
            world
                .ram
                .read_vec(dst_hpas[0] * PAGE_SIZE, 0xff8)
                .iter()
                .all(|&b| b == 0xcc)
        );
        assert_eq!(
            world.ram.read_vec(dst_hpas[0] * PAGE_SIZE + 0xff8, 0x8),
            &payload[..0x8]
        );
        assert_eq!(
            world.ram.read_vec(dst_hpas[1] * PAGE_SIZE, PAGE_SIZE),
            &payload[0x8..0x1008]
        );
        assert_eq!(
            world.ram.read_vec(dst_hpas[2] * PAGE_SIZE, 0x18),
            &payload[0x1008..]
        );
        assert!(
            world
                .ram
                .read_vec(dst_hpas[2] * PAGE_SIZE + 0x18, PAGE_SIZE - 0x18)
                .iter()
                .all(|&b| b == 0xcc)
        );
        for i in 0..3 {
            assert!(
                world
                    .ram
                    .read_vec(src_poisons[i] * PAGE_SIZE, PAGE_SIZE)
                    .iter()
                    .all(|&b| b == 0xee)
            );
            assert!(
                world
                    .ram
                    .read_vec(dst_poisons[i] * PAGE_SIZE, PAGE_SIZE)
                    .iter()
                    .all(|&b| b == 0xdd)
            );
        }

        // Partial prefix failure when destination page 1 SLAT leaf is missing:
        // first 8 bytes (dst page 0) are copied, dst page 1 remains untouched.
        world.ram.fill_page(dst_hpas[0], 0xaa);
        world.ram.fill_page(dst_hpas[1], 0xaa);
        let saved_dst1_slat = world
            .ram
            .get_entry(dst_slat_paths[1][3].0, dst_slat_paths[1][3].1);
        world
            .ram
            .set_entry(dst_slat_paths[1][3].0, dst_slat_paths[1][3].1, 0);
        world.with_mapped(|| {
            // SAFETY: Valid tables; missing dst page 1 SLAT leaf aborts before copying chunk 2.
            assert!(!unsafe {
                copy_virt_with_slat(
                    slat_cr3,
                    src_cr3,
                    src_va_base + 0xff0,
                    dst_cr3,
                    dst_va_base + 0xff8,
                    32,
                )
            });
        });
        assert_eq!(
            world.ram.read_vec(dst_hpas[0] * PAGE_SIZE + 0xff8, 8),
            &payload[..8]
        );
        assert!(
            world
                .ram
                .read_vec(dst_hpas[1] * PAGE_SIZE, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0xaa)
        );
        world.ram.set_entry(
            dst_slat_paths[1][3].0,
            dst_slat_paths[1][3].1,
            saved_dst1_slat,
        );

        // Partial prefix failure when source page 1 guest entry is missing:
        // chunk 1 (8B -> dst page 0) + chunk 2 (8B -> dst page 1) succeed; remainder stays untouched.
        world.ram.fill_page(dst_hpas[0], 0xaa);
        world.ram.fill_page(dst_hpas[1], 0xaa);
        let saved_src1 = world
            .ram
            .get_entry(src_guest_paths[1][3].0, src_guest_paths[1][3].1);
        world
            .ram
            .set_entry(src_guest_paths[1][3].0, src_guest_paths[1][3].1, 0);
        world.with_mapped(|| {
            // SAFETY: Valid tables; missing src page 1 aborts before copying chunk 3.
            assert!(!unsafe {
                copy_virt_with_slat(
                    slat_cr3,
                    src_cr3,
                    src_va_base + 0xff0,
                    dst_cr3,
                    dst_va_base + 0xff8,
                    32,
                )
            });
        });
        assert_eq!(
            world.ram.read_vec(dst_hpas[0] * PAGE_SIZE + 0xff8, 8),
            &payload[..8]
        );
        assert_eq!(
            world.ram.read_vec(dst_hpas[1] * PAGE_SIZE, 8),
            &payload[8..16]
        );
        assert!(
            world
                .ram
                .read_vec(dst_hpas[1] * PAGE_SIZE + 8, PAGE_SIZE - 8)
                .iter()
                .all(|&b| b == 0xaa)
        );
        world
            .ram
            .set_entry(src_guest_paths[1][3].0, src_guest_paths[1][3].1, saved_src1);

        // Missing source page 0 guest entry aborts before touching destination or resolving
        // `dest_cr3` (non-vacuous lookup-order witness using an out-of-arena `dest_cr3` PML4).
        let bad_dest_pml4_gpa = 0x0020_0000usize;
        world.map_slat_4k(slat_root, bad_dest_pml4_gpa, 0x0000_7000_0000u64, 0x7);
        let bad_dest_cr3 = TestWorld::guest_cr3(bad_dest_pml4_gpa, 0);

        world.ram.fill_page(dst_hpas[0], 0xbb);
        let saved_src0 = world
            .ram
            .get_entry(src_guest_paths[0][3].0, src_guest_paths[0][3].1);
        world
            .ram
            .set_entry(src_guest_paths[0][3].0, src_guest_paths[0][3].1, 0);
        world.with_mapped(|| {
            // SAFETY: Valid tables; missing src page 0 aborts before resolving dst.
            assert!(!unsafe {
                copy_virt_with_slat(
                    slat_cr3,
                    src_cr3,
                    src_va_base + 0xff0,
                    dst_cr3,
                    dst_va_base + 0xff8,
                    16,
                )
            });
            // SAFETY: Missing src page 0 aborts before resolving `bad_dest_cr3`, so its
            // out-of-arena PML4 HPA is never dereferenced.
            assert!(!unsafe {
                copy_virt_with_slat(
                    slat_cr3,
                    src_cr3,
                    src_va_base + 0xff0,
                    bad_dest_cr3,
                    dst_va_base + 0xff8,
                    16,
                )
            });
        });
        assert!(
            world
                .ram
                .read_vec(dst_hpas[0] * PAGE_SIZE, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0xbb)
        );
        world
            .ram
            .set_entry(src_guest_paths[0][3].0, src_guest_paths[0][3].1, saved_src0);

        // Missing source page 0 SLAT leaf (guest translation succeeds -> non-zero GPA, then
        // `map_gpa_with_slat` returns null) must also short-circuit before resolving `bad_dest_cr3`.
        let saved_src0_slat = world
            .ram
            .get_entry(src_slat_paths[0][3].0, src_slat_paths[0][3].1);
        world
            .ram
            .set_entry(src_slat_paths[0][3].0, src_slat_paths[0][3].1, 0);
        world.with_mapped(|| {
            // SAFETY: Guest walk yields a valid non-zero GPA; missing SLAT leaf aborts before
            // resolving `bad_dest_cr3`, so its out-of-arena PML4 HPA is never dereferenced.
            assert!(!unsafe {
                copy_virt_with_slat(
                    slat_cr3,
                    src_cr3,
                    src_va_base + 0xff0,
                    bad_dest_cr3,
                    dst_va_base + 0xff8,
                    16,
                )
            });
        });
        assert!(
            world
                .ram
                .read_vec(dst_hpas[0] * PAGE_SIZE, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0xbb)
        );
        world.ram.set_entry(
            src_slat_paths[0][3].0,
            src_slat_paths[0][3].1,
            saved_src0_slat,
        );

        // Missing dest page 0 guest entry aborts before dereferencing the resolved source pointer
        // or writing destination (also verified with an out-of-arena resolved source HPA).
        let saved_dst0 = world
            .ram
            .get_entry(dst_guest_paths[0][3].0, dst_guest_paths[0][3].1);
        world
            .ram
            .set_entry(dst_guest_paths[0][3].0, dst_guest_paths[0][3].1, 0);
        let unmapped_deref_src_gpa = 0x0020_1000usize;
        world.map_slat_4k(slat_root, unmapped_deref_src_gpa, 0x0000_7000_0000u64, 0x7);
        let unmapped_deref_src_va = make_va(0x11, 0x22, 0x33, 0x18, 0xff0);
        world.map_guest_4k(
            slat_root,
            src_root_gpa,
            unmapped_deref_src_va,
            unmapped_deref_src_gpa as u64,
            0x3,
        );
        world.with_mapped(|| {
            // SAFETY: Valid tables; missing dst page 0 aborts before copying.
            assert!(!unsafe {
                copy_virt_with_slat(
                    slat_cr3,
                    src_cr3,
                    src_va_base + 0xff0,
                    dst_cr3,
                    dst_va_base + 0xff8,
                    16,
                )
            });
            // SAFETY: Missing dst page 0 aborts before dereferencing the non-null out-of-arena
            // source pointer formed by `wrapping_byte_add`.
            assert!(!unsafe {
                copy_virt_with_slat(
                    slat_cr3,
                    src_cr3,
                    unmapped_deref_src_va,
                    dst_cr3,
                    dst_va_base + 0xff8,
                    16,
                )
            });
        });
        assert!(
            world
                .ram
                .read_vec(dst_hpas[0] * PAGE_SIZE, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0xbb)
        );
        world
            .ram
            .set_entry(dst_guest_paths[0][3].0, dst_guest_paths[0][3].1, saved_dst0);
    }

    #[test]
    fn zero_length_cursor_wrap_and_copy_phys_and_overload_signatures() {
        // Pin exact public signatures of all current-backend and explicit-SLAT overloads.
        let _: unsafe fn(Cr3, usize) -> *mut u8 = map_gpa_with_slat::<u8>;
        let _: unsafe fn(usize) -> *mut u8 = map_gpa::<u8>;
        let _: unsafe fn(Cr3, Cr3, usize) -> PhysAddr = translate_va_with_slat;
        let _: unsafe fn(Cr3, usize) -> PhysAddr = translate_va;
        let _: unsafe fn(Cr3, Cr3, usize, Cr3, usize, u64) -> bool = copy_virt_with_slat;
        let _: unsafe fn(Cr3, usize, Cr3, usize, u64) -> bool = copy_virt;
        let _: unsafe fn(usize, usize, u64) -> bool = copy_phys;
        let _: unsafe fn(Direction, Cr3, Cr3, usize, *mut u8, usize) -> bool = copy_host_with_slat;
        let _: unsafe fn(Direction, Cr3, usize, *mut u8, usize) -> bool = copy_host;
        let _: unsafe fn(Cr3, Cr3, usize, *mut u8, usize) -> bool = read_virt_with_slat;
        let _: unsafe fn(Cr3, usize, *mut u8, usize) -> bool = read_virt;
        let _: unsafe fn(Cr3, Cr3, usize, *const u8, usize) -> bool = write_virt_with_slat;
        let _: unsafe fn(Cr3, usize, *const u8, usize) -> bool = write_virt;

        // Zero-length copies must never access page tables, hardware SLAT, or buffers.
        // SAFETY: Zero-length contracts exempt all table, SLAT, and pointer arguments.
        unsafe {
            assert!(copy_virt_with_slat(
                Cr3(0),
                Cr3(0),
                usize::MAX,
                Cr3(0),
                0,
                0
            ));
            assert!(copy_host_with_slat(
                Direction::FromGuest,
                Cr3(0),
                Cr3(0),
                usize::MAX,
                core::ptr::null_mut(),
                0
            ));
            assert!(copy_host_with_slat(
                Direction::ToGuest,
                Cr3(0),
                Cr3(0),
                usize::MAX,
                core::ptr::null_mut(),
                0
            ));
            assert!(read_virt_with_slat(
                Cr3(0),
                Cr3(0),
                usize::MAX,
                core::ptr::null_mut(),
                0
            ));
            assert!(write_virt_with_slat(
                Cr3(0),
                Cr3(0),
                usize::MAX,
                core::ptr::null(),
                0
            ));
            assert!(copy_host(
                Direction::FromGuest,
                Cr3(0),
                usize::MAX,
                core::ptr::null_mut(),
                0
            ));
            assert!(copy_host(
                Direction::ToGuest,
                Cr3(0),
                usize::MAX,
                core::ptr::null_mut(),
                0
            ));
            assert!(read_virt(Cr3(0), usize::MAX, core::ptr::null_mut(), 0));
            assert!(write_virt(Cr3(0), usize::MAX, core::ptr::null(), 0));
            assert!(copy_phys(usize::MAX, 0, 0));
        }

        // Unsigned final-byte cursor wrap at `usize::MAX` (`va = usize::MAX - 7`, `size = 8`).
        let mut world = TestWorld::new(64);
        let slat_root = world.new_slat_root();
        let slat_cr3 = TestWorld::slat_cr3(slat_root, 0);
        let (guest_a_root, _) = world.new_guest_root(slat_root);
        let (guest_b_root, _) = world.new_guest_root(slat_root);
        let cr3_a = TestWorld::guest_cr3(guest_a_root, 0);
        let cr3_b = TestWorld::guest_cr3(guest_b_root, 0);

        let poison_a = world.alloc_page();
        let hpa_a = world.alloc_page();
        let poison_b = world.alloc_page();
        let hpa_b = world.alloc_page();
        world.ram.fill_page(poison_a, 0xee);
        world.ram.fill_page(poison_b, 0xee);

        world.map_slat_4k(
            slat_root,
            poison_a * PAGE_SIZE,
            (hpa_a * PAGE_SIZE) as u64,
            0x7,
        );
        world.map_slat_4k(
            slat_root,
            poison_b * PAGE_SIZE,
            (hpa_b * PAGE_SIZE) as u64,
            0x7,
        );

        let top_va = usize::MAX - 7;
        assert_eq!(top_va, make_va(511, 511, 511, 511, 0xff8));
        world.map_guest_4k(
            slat_root,
            guest_a_root,
            top_va,
            (poison_a * PAGE_SIZE) as u64,
            0x3,
        );
        let low_va = make_va(0, 0, 0, 5, 0x100);
        world.map_guest_4k(
            slat_root,
            guest_b_root,
            low_va,
            (poison_b * PAGE_SIZE) as u64,
            0x3,
        );

        let edge_bytes = [0x10u8, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87];
        let mut read_back = [0u8; 8];
        world.with_mapped(|| {
            // SAFETY: Final byte sits at `usize::MAX`; post-final cursor wraps without access.
            unsafe {
                assert!(write_virt_with_slat(
                    cr3_a,
                    slat_cr3,
                    top_va,
                    edge_bytes.as_ptr(),
                    8
                ));
                assert!(read_virt_with_slat(
                    cr3_a,
                    slat_cr3,
                    top_va,
                    read_back.as_mut_ptr(),
                    8
                ));
                assert!(copy_virt_with_slat(
                    slat_cr3, cr3_a, top_va, cr3_b, low_va, 8
                ));
            }
        });
        assert_eq!(read_back, edge_bytes);
        assert_eq!(world.ram.read_vec(hpa_a * PAGE_SIZE + 0xff8, 8), edge_bytes);
        assert_eq!(world.ram.read_vec(hpa_b * PAGE_SIZE + 0x100, 8), edge_bytes);

        // Also test `dest == usize::MAX - 7` in `copy_virt_with_slat`.
        let edge_bytes_2 = [0xf0u8, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87];
        world
            .ram
            .write_bytes(hpa_b * PAGE_SIZE + 0x100, &edge_bytes_2);
        world.with_mapped(|| {
            // SAFETY: Distinct backing pages; dest final byte sits at `usize::MAX`.
            assert!(unsafe { copy_virt_with_slat(slat_cr3, cr3_b, low_va, cr3_a, top_va, 8) });
        });
        assert_eq!(
            world.ram.read_vec(hpa_a * PAGE_SIZE + 0xff8, 8),
            edge_bytes_2
        );

        // `copy_phys` wrapper over aligned synthetic RAM across page boundaries + wrap-to-null.
        let p_src0 = world.alloc_page();
        let p_src1 = world.alloc_page();
        let p_dst0 = world.alloc_page();
        let p_dst1 = world.alloc_page();
        assert_eq!(p_src1, p_src0 + 1);
        assert_eq!(p_dst1, p_dst0 + 1);
        world.ram.fill_page(p_dst0, 0xaa);
        world.ram.fill_page(p_dst1, 0xaa);
        let phys_payload = pattern_bytes(0x1020, 71);
        world
            .ram
            .write_bytes(p_src0 * PAGE_SIZE + 0xfd0, &phys_payload);

        let wrap_to_null = 0usize.wrapping_sub(world.ram.base().addr());
        world.with_mapped(|| {
            // SAFETY: Source and destination spans are disjoint inside `world.ram`.
            unsafe {
                assert!(copy_phys(
                    p_src0 * PAGE_SIZE + 0xfd0,
                    p_dst0 * PAGE_SIZE + 0xfc8,
                    0x1020
                ));
                assert!(!copy_phys(wrap_to_null, p_dst0 * PAGE_SIZE, 1));
                assert!(!copy_phys(p_src0 * PAGE_SIZE, wrap_to_null, 1));
            }
        });
        assert_eq!(
            world.ram.read_vec(p_dst0 * PAGE_SIZE + 0xfc8, 0x1020),
            phys_payload
        );
        assert!(
            world
                .ram
                .read_vec(p_dst0 * PAGE_SIZE, 0xfc8)
                .iter()
                .all(|&b| b == 0xaa)
        );
        assert!(
            world
                .ram
                .read_vec(
                    p_dst0 * PAGE_SIZE + 0xfc8 + 0x1020,
                    2 * PAGE_SIZE - 0xfc8 - 0x1020
                )
                .iter()
                .all(|&b| b == 0xaa)
        );
    }

    #[test]
    fn copy_host_overlap_same_left_right_and_cross_page_ascending_both_directions() {
        let mut world = TestWorld::new(64);
        let slat_root = world.new_slat_root();
        let slat_cr3 = TestWorld::slat_cr3(slat_root, 0x01e);
        let (guest_root_gpa, _) = world.new_guest_root(slat_root);
        let guest_cr3 = TestWorld::guest_cr3(guest_root_gpa, 0x018);

        // Two poison GPA pages (HPA == GPA filled with 0xEE) mapped via non-identity
        // SLAT to two contiguous real HPA pages in the single `world.ram` allocation.
        let poison0 = world.alloc_page();
        let poison1 = world.alloc_page();
        let hpa0 = world.alloc_page();
        let hpa1 = world.alloc_page();
        assert_eq!(hpa1, hpa0 + 1);
        world.ram.fill_page(poison0, 0xee);
        world.ram.fill_page(poison1, 0xee);

        let gpa0 = poison0 * PAGE_SIZE;
        let gpa1 = poison1 * PAGE_SIZE;
        let base_hpa = hpa0 * PAGE_SIZE;
        world.map_slat_4k(slat_root, gpa0, base_hpa as u64, 0x7);
        world.map_slat_4k(slat_root, gpa1, (base_hpa + PAGE_SIZE) as u64, 0x7);

        let va0 = make_va(0x10a, 0x12, 0x34, 0x50, 0);
        let va1 = va0 + PAGE_SIZE;
        world.map_guest_4k(slat_root, guest_root_gpa, va0, gpa0 as u64, 0x3);
        let guest1 = world.map_guest_4k(slat_root, guest_root_gpa, va1, gpa1 as u64, 0x3);

        let assert_poisons_untouched = |w: &TestWorld| {
            assert!(
                w.ram
                    .read_vec(poison0 * PAGE_SIZE, PAGE_SIZE)
                    .iter()
                    .all(|&b| b == 0xee)
            );
            assert!(
                w.ram
                    .read_vec(poison1 * PAGE_SIZE, PAGE_SIZE)
                    .iter()
                    .all(|&b| b == 0xee)
            );
        };

        // 1) Same-address overlap (`src == dst`) for both FromGuest and ToGuest.
        world.ram.fill_page(hpa0, 0xaa);
        let same_seed: [u8; 16] = core::array::from_fn(|i| 0x10 + i as u8);
        world.ram.write_bytes(base_hpa + 0x100, &same_seed);
        world.with_mapped(|| {
            // SAFETY: Single raw allocation `world.ram.base()` with no active references;
            // non-table data page; per-chunk overlap is permitted (§5 #33).
            unsafe {
                let host = world.ram.base().add(base_hpa + 0x100);
                assert!(read_virt_with_slat(
                    guest_cr3,
                    slat_cr3,
                    va0 + 0x100,
                    host,
                    16
                ));
                assert!(write_virt_with_slat(
                    guest_cr3,
                    slat_cr3,
                    va0 + 0x100,
                    host.cast_const(),
                    16
                ));
            }
        });
        assert_eq!(world.ram.read_vec(base_hpa + 0x100, 16), same_seed);
        assert_eq!(world.ram.read_vec(base_hpa + 0x0f8, 8), [0xaa; 8]);
        assert_eq!(world.ram.read_vec(base_hpa + 0x110, 8), [0xaa; 8]);
        assert_poisons_untouched(&world);

        // 2) Intra-chunk LEFT overlap (`dest < src < dest + len`) for both directions.
        let left_prefix: [u8; 8] = core::array::from_fn(|i| 0x90 + i as u8);
        let left_src: [u8; 16] = core::array::from_fn(|i| 0x20 + i as u8);
        let mut expected_left = Vec::with_capacity(24);
        expected_left.extend_from_slice(&left_src);
        expected_left.extend_from_slice(&left_src[8..]);

        for direction in [Direction::FromGuest, Direction::ToGuest] {
            world.ram.fill_page(hpa0, 0xaa);
            world.ram.write_bytes(base_hpa + 0x200, &left_prefix);
            world.ram.write_bytes(base_hpa + 0x208, &left_src);
            world.with_mapped(|| {
                // SAFETY: Single raw allocation `world.ram.base()` with no active references;
                // intra-chunk overlap is permitted via `core::ptr::copy` (§5 #33).
                unsafe {
                    let ok = match direction {
                        Direction::FromGuest => read_virt_with_slat(
                            guest_cr3,
                            slat_cr3,
                            va0 + 0x208,
                            world.ram.base().add(base_hpa + 0x200),
                            16,
                        ),
                        Direction::ToGuest => write_virt_with_slat(
                            guest_cr3,
                            slat_cr3,
                            va0 + 0x200,
                            world.ram.base().add(base_hpa + 0x208).cast_const(),
                            16,
                        ),
                    };
                    assert!(ok);
                }
            });
            assert_eq!(world.ram.read_vec(base_hpa + 0x200, 24), expected_left);
            assert_eq!(world.ram.read_vec(base_hpa + 0x1f8, 8), [0xaa; 8]);
            assert_eq!(world.ram.read_vec(base_hpa + 0x218, 8), [0xaa; 8]);
            assert_poisons_untouched(&world);
        }

        // 3) Intra-chunk RIGHT overlap (`src < dest < src + len`) for both directions.
        //    Verifies `core::ptr::copy` intra-chunk snapshot semantics rather than
        //    forward byte-by-byte repetition.
        let right_src: [u8; 12] = core::array::from_fn(|i| 0x30 + i as u8);
        let right_tail: [u8; 4] = [0xc0, 0xc1, 0xc2, 0xc3];
        let mut expected_right = Vec::with_capacity(16);
        expected_right.extend_from_slice(&right_src[..4]);
        expected_right.extend_from_slice(&right_src);

        for direction in [Direction::FromGuest, Direction::ToGuest] {
            world.ram.fill_page(hpa0, 0xaa);
            world.ram.write_bytes(base_hpa + 0x300, &right_src);
            world.ram.write_bytes(base_hpa + 0x30c, &right_tail);
            world.with_mapped(|| {
                // SAFETY: Single raw allocation `world.ram.base()` with no active references;
                // intra-chunk right overlap is permitted via `core::ptr::copy` (§5 #33).
                unsafe {
                    let ok = match direction {
                        Direction::FromGuest => read_virt_with_slat(
                            guest_cr3,
                            slat_cr3,
                            va0 + 0x300,
                            world.ram.base().add(base_hpa + 0x304),
                            12,
                        ),
                        Direction::ToGuest => write_virt_with_slat(
                            guest_cr3,
                            slat_cr3,
                            va0 + 0x304,
                            world.ram.base().add(base_hpa + 0x300).cast_const(),
                            12,
                        ),
                    };
                    assert!(ok);
                }
            });
            assert_eq!(world.ram.read_vec(base_hpa + 0x300, 16), expected_right);
            assert_eq!(world.ram.read_vec(base_hpa + 0x2f8, 8), [0xaa; 8]);
            assert_eq!(world.ram.read_vec(base_hpa + 0x310, 8), [0xaa; 8]);
            assert_poisons_untouched(&world);
        }

        // 4) Cross-page RIGHT overlap distinguishing ascending per-chunk semantics
        //    from whole-range `memmove` (both directions).
        let p0: [u8; 16] = core::array::from_fn(|i| 0x10 + i as u8);
        let p1: [u8; 16] = core::array::from_fn(|i| 0x20 + i as u8);
        let p2: [u8; 16] = core::array::from_fn(|i| 0x30 + i as u8);

        // 4a) FromGuest: guest `[0xff0..0x1010]` -> host `[0x1000..0x1020]` (32 bytes).
        //     Chunk 1 (16B): `0xff0..0x1000` (`p0`) -> `0x1000..0x1010` (overwrites `p1`).
        //     Chunk 2 (16B): `0x1000..0x1010` (now `p0`, not original `p1`) -> `0x1010..0x1020`.
        world.ram.fill_page(hpa0, 0xaa);
        world.ram.fill_page(hpa1, 0xaa);
        world.ram.write_bytes(base_hpa + 0xff0, &p0);
        world.ram.write_bytes(base_hpa + 0x1000, &p1);
        world.ram.write_bytes(base_hpa + 0x1010, &p2);
        world.with_mapped(|| {
            // SAFETY: Single raw allocation spanning contiguous `hpa0` and `hpa1`.
            assert!(unsafe {
                read_virt_with_slat(
                    guest_cr3,
                    slat_cr3,
                    va0 + 0xff0,
                    world.ram.base().add(base_hpa + 0x1000),
                    32,
                )
            });
        });
        assert_eq!(world.ram.read_vec(base_hpa + 0xff0, 16), p0);
        assert_eq!(world.ram.read_vec(base_hpa + 0x1000, 16), p0);
        assert_eq!(world.ram.read_vec(base_hpa + 0x1010, 16), p0);
        assert_eq!(world.ram.read_vec(base_hpa + 0x1020, 8), [0xaa; 8]);
        assert_poisons_untouched(&world);

        // 4b) ToGuest: host `[0xff0..0x1008]` -> guest `[0xff8..0x1010]` (24 bytes).
        //     Chunk 1 (8B): `0xff0..0xff8` (`p0[0..8]`) -> `0xff8..0x1000`.
        //     Chunk 2 (16B, intra-chunk right overlap by 8B): `0xff8..0x1008`
        //       (now `[p0[0..8], p1[0..8]]`) -> `0x1000..0x1010`.
        //     Distinguishes per-chunk `ptr::copy` from both whole-range `memmove`
        //     (which would write `p0[8..16]` at `0x1000..0x1008`) and forward `__movsb`
        //     (which would repeat `p0[0..8]` at `0x1008..0x1010`).
        world.ram.fill_page(hpa0, 0xaa);
        world.ram.fill_page(hpa1, 0xaa);
        world.ram.write_bytes(base_hpa + 0xff0, &p0);
        world.ram.write_bytes(base_hpa + 0x1000, &p1);
        world.with_mapped(|| {
            // SAFETY: Single raw allocation spanning contiguous `hpa0` and `hpa1`.
            assert!(unsafe {
                write_virt_with_slat(
                    guest_cr3,
                    slat_cr3,
                    va0 + 0xff8,
                    world.ram.base().add(base_hpa + 0xff0).cast_const(),
                    24,
                )
            });
        });
        assert_eq!(world.ram.read_vec(base_hpa + 0xff0, 8), &p0[..8]);
        assert_eq!(world.ram.read_vec(base_hpa + 0xff8, 8), &p0[..8]);
        assert_eq!(world.ram.read_vec(base_hpa + 0x1000, 8), &p0[..8]);
        assert_eq!(world.ram.read_vec(base_hpa + 0x1008, 8), &p1[..8]);
        assert_eq!(world.ram.read_vec(base_hpa + 0x1010, 8), [0xaa; 8]);
        assert_poisons_untouched(&world);

        // 5) Cross-page LEFT overlap for both directions.
        // 5a) FromGuest: guest `[0xff8..0x1010]` -> host `[0xff0..0x1008]` (24 bytes).
        world.ram.fill_page(hpa0, 0xaa);
        world.ram.fill_page(hpa1, 0xaa);
        world.ram.write_bytes(base_hpa + 0xff0, &p0);
        world.ram.write_bytes(base_hpa + 0x1000, &p1);
        world.with_mapped(|| {
            // SAFETY: Single raw allocation spanning contiguous `hpa0` and `hpa1`.
            assert!(unsafe {
                read_virt_with_slat(
                    guest_cr3,
                    slat_cr3,
                    va0 + 0xff8,
                    world.ram.base().add(base_hpa + 0xff0),
                    24,
                )
            });
        });
        assert_eq!(world.ram.read_vec(base_hpa + 0xff0, 8), &p0[8..]);
        assert_eq!(world.ram.read_vec(base_hpa + 0xff8, 16), p1);
        assert_eq!(world.ram.read_vec(base_hpa + 0x1008, 8), &p1[8..]);
        assert_poisons_untouched(&world);

        // 5b) ToGuest: host `[0xff8..0x1010]` -> guest `[0xff0..0x1008]` (24 bytes).
        world.ram.fill_page(hpa0, 0xaa);
        world.ram.fill_page(hpa1, 0xaa);
        world.ram.write_bytes(base_hpa + 0xff0, &p0);
        world.ram.write_bytes(base_hpa + 0x1000, &p1);
        world.with_mapped(|| {
            // SAFETY: Single raw allocation spanning contiguous `hpa0` and `hpa1`.
            assert!(unsafe {
                write_virt_with_slat(
                    guest_cr3,
                    slat_cr3,
                    va0 + 0xff0,
                    world.ram.base().add(base_hpa + 0xff8).cast_const(),
                    24,
                )
            });
        });
        assert_eq!(world.ram.read_vec(base_hpa + 0xff0, 8), &p0[8..]);
        assert_eq!(world.ram.read_vec(base_hpa + 0xff8, 16), p1);
        assert_eq!(world.ram.read_vec(base_hpa + 0x1008, 8), &p1[8..]);
        assert_poisons_untouched(&world);

        // 6) Overlapping multi-page failure preserves the completed overlapping prefix
        //    and stops before touching unmapped page 1.
        let saved_guest1 = world.ram.get_entry(guest1[3].0, guest1[3].1);
        world.ram.set_entry(guest1[3].0, guest1[3].1, 0);

        // 6a) FromGuest: chunk 1 copies `0xff0..0x1000` -> `0xff4..0x1004` (16B right overlap),
        //     chunk 2 fails on unmapped `va1`.
        world.ram.fill_page(hpa0, 0xaa);
        world.ram.fill_page(hpa1, 0xaa);
        world.ram.write_bytes(base_hpa + 0xff0, &p0);
        world.ram.write_bytes(base_hpa + 0x1000, &p1);
        world.with_mapped(|| {
            // SAFETY: Chunk 1 lies within `world.ram`; chunk 2 returns false before access.
            assert!(!unsafe {
                read_virt_with_slat(
                    guest_cr3,
                    slat_cr3,
                    va0 + 0xff0,
                    world.ram.base().add(base_hpa + 0xff4),
                    32,
                )
            });
        });
        assert_eq!(world.ram.read_vec(base_hpa + 0xff0, 4), &p0[..4]);
        assert_eq!(world.ram.read_vec(base_hpa + 0xff4, 16), p0);
        assert_eq!(world.ram.read_vec(base_hpa + 0x1004, 12), &p1[4..]);
        assert_poisons_untouched(&world);

        // 6b) ToGuest: chunk 1 copies `0xff0..0xffc` -> `0xff4..0x1000` (12B right overlap),
        //     chunk 2 fails on unmapped `va1` leaving `hpa1` untouched.
        world.ram.fill_page(hpa0, 0xaa);
        world.ram.fill_page(hpa1, 0xaa);
        world.ram.write_bytes(base_hpa + 0xff0, &p0);
        world.ram.write_bytes(base_hpa + 0x1000, &p1);
        world.with_mapped(|| {
            // SAFETY: Chunk 1 lies within `world.ram`; chunk 2 returns false before access.
            assert!(!unsafe {
                write_virt_with_slat(
                    guest_cr3,
                    slat_cr3,
                    va0 + 0xff4,
                    world.ram.base().add(base_hpa + 0xff0).cast_const(),
                    32,
                )
            });
        });
        assert_eq!(world.ram.read_vec(base_hpa + 0xff0, 4), &p0[..4]);
        assert_eq!(world.ram.read_vec(base_hpa + 0xff4, 12), &p0[..12]);
        assert_eq!(world.ram.read_vec(base_hpa + 0x1000, 16), p1);
        assert_poisons_untouched(&world);

        world.ram.set_entry(guest1[3].0, guest1[3].1, saved_guest1);
    }

    #[test]
    fn copy_virt_with_slat_and_copy_phys_overlap_alias_and_ascending_chunks() {
        let mut world = TestWorld::new(96);
        let slat_root = world.new_slat_root();
        let slat_cr3 = TestWorld::slat_cr3(slat_root, 0x01e);
        let (guest_a_root, _) = world.new_guest_root(slat_root);
        let (guest_b_root, _) = world.new_guest_root(slat_root);
        let cr3_a = TestWorld::guest_cr3(guest_a_root, 0x018);
        let cr3_b = TestWorld::guest_cr3(guest_b_root, 0x018);

        // Two distinct GPAs (`gpa_a`, `gpa_b`) mapped via SLAT to the SAME real `hpa0`,
        // plus a second guest page (`gpa_a1 -> hpa1`) for cross-page overlap tests.
        let poison_a = world.alloc_page();
        let poison_b = world.alloc_page();
        let poison_a1 = world.alloc_page();
        let hpa0 = world.alloc_page();
        let hpa1 = world.alloc_page();
        assert_eq!(hpa1, hpa0 + 1);
        world.ram.fill_page(poison_a, 0xee);
        world.ram.fill_page(poison_b, 0xdd);
        world.ram.fill_page(poison_a1, 0xcc);

        let gpa_a = poison_a * PAGE_SIZE;
        let gpa_b = poison_b * PAGE_SIZE;
        let gpa_a1 = poison_a1 * PAGE_SIZE;
        let base_hpa = hpa0 * PAGE_SIZE;
        let hpa1_addr = hpa1 * PAGE_SIZE;

        world.map_slat_4k(slat_root, gpa_a, base_hpa as u64, 0x7);
        world.map_slat_4k(slat_root, gpa_b, base_hpa as u64, 0x7);
        world.map_slat_4k(slat_root, gpa_a1, hpa1_addr as u64, 0x7);

        let va_a0 = make_va(0x11, 0x22, 0x33, 0x40, 0);
        let va_a1 = va_a0 + PAGE_SIZE;
        let va_a_alias = make_va(0x11, 0x22, 0x33, 0x45, 0);
        let va_b0 = make_va(0x55, 0x66, 0x77, 0x80, 0);
        world.map_guest_4k(slat_root, guest_a_root, va_a0, gpa_a as u64, 0x3);
        world.map_guest_4k(slat_root, guest_a_root, va_a1, gpa_a1 as u64, 0x3);
        world.map_guest_4k(slat_root, guest_a_root, va_a_alias, gpa_a as u64, 0x3);
        world.map_guest_4k(slat_root, guest_b_root, va_b0, gpa_b as u64, 0x3);

        // 1) Same-address `copy_virt_with_slat` (`cr3_a == cr3_a`, `va_a0 == va_a0`).
        world.ram.fill_page(hpa0, 0xaa);
        let same_seed: [u8; 16] = core::array::from_fn(|i| 0x40 + i as u8);
        world.ram.write_bytes(base_hpa + 0x100, &same_seed);
        world.with_mapped(|| {
            // SAFETY: Valid tables and initialized data page inside `world.ram`.
            assert!(unsafe {
                copy_virt_with_slat(slat_cr3, cr3_a, va_a0 + 0x100, cr3_a, va_a0 + 0x100, 16)
            });
        });
        assert_eq!(world.ram.read_vec(base_hpa + 0x100, 16), same_seed);

        // 2) Distinct CR3 + distinct VA + distinct GPA aliasing the SAME HPA via SLAT:
        //    same-offset, intra-chunk left overlap, and intra-chunk right overlap.
        world.with_mapped(|| {
            // SAFETY: Valid tables; distinct VAs/GPAs resolve to the same live `hpa0`.
            assert!(unsafe {
                copy_virt_with_slat(slat_cr3, cr3_a, va_a0 + 0x100, cr3_b, va_b0 + 0x100, 16)
            });
        });
        assert_eq!(world.ram.read_vec(base_hpa + 0x100, 16), same_seed);

        let left_prefix: [u8; 8] = core::array::from_fn(|i| 0x90 + i as u8);
        let left_src: [u8; 16] = core::array::from_fn(|i| 0x20 + i as u8);
        world.ram.fill_page(hpa0, 0xaa);
        world.ram.write_bytes(base_hpa + 0x200, &left_prefix);
        world.ram.write_bytes(base_hpa + 0x208, &left_src);
        world.with_mapped(|| {
            // SAFETY: Valid tables; distinct VAs/GPAs alias `hpa0` with left overlap.
            assert!(unsafe {
                copy_virt_with_slat(slat_cr3, cr3_a, va_a0 + 0x208, cr3_b, va_b0 + 0x200, 16)
            });
        });
        assert_eq!(world.ram.read_vec(base_hpa + 0x200, 16), left_src);
        assert_eq!(world.ram.read_vec(base_hpa + 0x210, 8), &left_src[8..]);

        let right_src: [u8; 12] = core::array::from_fn(|i| 0x30 + i as u8);
        world.ram.fill_page(hpa0, 0xaa);
        world.ram.write_bytes(base_hpa + 0x300, &right_src);
        world
            .ram
            .write_bytes(base_hpa + 0x30c, &[0xc0, 0xc1, 0xc2, 0xc3]);
        world.with_mapped(|| {
            // SAFETY: Valid tables; distinct VAs/GPAs alias `hpa0` with right overlap.
            assert!(unsafe {
                copy_virt_with_slat(slat_cr3, cr3_a, va_a0 + 0x300, cr3_b, va_b0 + 0x304, 12)
            });
        });
        assert_eq!(world.ram.read_vec(base_hpa + 0x300, 4), &right_src[..4]);
        assert_eq!(world.ram.read_vec(base_hpa + 0x304, 12), right_src);

        // 2b) Distinct guest VAs within the SAME CR3 aliasing the SAME GPA -> HPA.
        world.ram.fill_page(hpa0, 0xaa);
        world.ram.write_bytes(base_hpa + 0x300, &right_src);
        world
            .ram
            .write_bytes(base_hpa + 0x30c, &[0xc0, 0xc1, 0xc2, 0xc3]);
        world.with_mapped(|| {
            // SAFETY: Valid tables; `va_a0` and `va_a_alias` map to the same live `gpa_a -> hpa0`.
            assert!(unsafe {
                copy_virt_with_slat(
                    slat_cr3,
                    cr3_a,
                    va_a0 + 0x300,
                    cr3_a,
                    va_a_alias + 0x304,
                    12,
                )
            });
        });
        assert_eq!(world.ram.read_vec(base_hpa + 0x300, 4), &right_src[..4]);
        assert_eq!(world.ram.read_vec(base_hpa + 0x304, 12), right_src);

        // 3) Cross-page `copy_virt_with_slat` right overlap distinguishing ascending
        //    per-chunk semantics from whole-range `memmove`, plus cross-page left overlap.
        let p0: [u8; 16] = core::array::from_fn(|i| 0x10 + i as u8);
        let p1: [u8; 16] = core::array::from_fn(|i| 0x20 + i as u8);

        world.ram.fill_page(hpa0, 0xaa);
        world.ram.fill_page(hpa1, 0xaa);
        world.ram.write_bytes(base_hpa + 0xff0, &p0);
        world.ram.write_bytes(hpa1_addr, &p1);
        world.with_mapped(|| {
            // SAFETY: Valid tables; chunks 1..=3 run in ascending 8-byte page-bounded steps.
            assert!(unsafe {
                copy_virt_with_slat(slat_cr3, cr3_a, va_a0 + 0xff0, cr3_a, va_a0 + 0xff8, 24)
            });
        });
        // Ascending per-chunk copy propagates `p0[0..8]` across all three 8-byte slots,
        // unlike whole-range `memmove` (which would preserve `p0[8..16]` and `p1[0..8]`).
        assert_eq!(world.ram.read_vec(base_hpa + 0xff0, 8), &p0[..8]);
        assert_eq!(world.ram.read_vec(base_hpa + 0xff8, 8), &p0[..8]);
        assert_eq!(world.ram.read_vec(hpa1_addr, 8), &p0[..8]);
        assert_eq!(world.ram.read_vec(hpa1_addr + 8, 8), &p0[..8]);
        assert_eq!(world.ram.read_vec(hpa1_addr + 16, 8), [0xaa; 8]);

        world.ram.fill_page(hpa0, 0xaa);
        world.ram.fill_page(hpa1, 0xaa);
        world.ram.write_bytes(base_hpa + 0xff0, &p0);
        world.ram.write_bytes(hpa1_addr, &p1);
        world.with_mapped(|| {
            // SAFETY: Valid tables; cross-page left overlap across `hpa0` and `hpa1`.
            assert!(unsafe {
                copy_virt_with_slat(slat_cr3, cr3_a, va_a0 + 0xff8, cr3_a, va_a0 + 0xff0, 24)
            });
        });
        assert_eq!(world.ram.read_vec(base_hpa + 0xff0, 8), &p0[8..]);
        assert_eq!(world.ram.read_vec(base_hpa + 0xff8, 8), &p1[..8]);
        assert_eq!(world.ram.read_vec(hpa1_addr, 8), &p1[8..]);
        assert_eq!(world.ram.read_vec(hpa1_addr + 8, 8), &p1[8..]);

        // 4) `copy_phys` overlap witnesses (same, intra-chunk left/right, cross-page ascending).
        world.ram.fill_page(hpa0, 0xaa);
        world.ram.fill_page(hpa1, 0xaa);
        world.ram.write_bytes(base_hpa + 0x100, &same_seed);
        world.ram.write_bytes(base_hpa + 0x200, &left_prefix);
        world.ram.write_bytes(base_hpa + 0x208, &left_src);
        world.ram.write_bytes(base_hpa + 0x300, &right_src);
        world
            .ram
            .write_bytes(base_hpa + 0x30c, &[0xc0, 0xc1, 0xc2, 0xc3]);
        world.ram.write_bytes(base_hpa + 0xff0, &p0);
        world.ram.write_bytes(hpa1_addr, &p1);
        world.with_mapped(|| {
            // SAFETY: All physical ranges lie inside the single live `world.ram` allocation.
            unsafe {
                assert!(copy_phys(base_hpa + 0x100, base_hpa + 0x100, 16));
                assert!(copy_phys(base_hpa + 0x208, base_hpa + 0x200, 16));
                assert!(copy_phys(base_hpa + 0x300, base_hpa + 0x304, 12));
                assert!(copy_phys(base_hpa + 0xff0, base_hpa + 0xff8, 24));
            }
        });
        assert_eq!(world.ram.read_vec(base_hpa + 0x100, 16), same_seed);
        assert_eq!(world.ram.read_vec(base_hpa + 0x200, 16), left_src);
        assert_eq!(world.ram.read_vec(base_hpa + 0x210, 8), &left_src[8..]);
        assert_eq!(world.ram.read_vec(base_hpa + 0x300, 4), &right_src[..4]);
        assert_eq!(world.ram.read_vec(base_hpa + 0x304, 12), right_src);
        assert_eq!(world.ram.read_vec(base_hpa + 0xff0, 8), &p0[..8]);
        assert_eq!(world.ram.read_vec(base_hpa + 0xff8, 8), &p0[..8]);
        assert_eq!(world.ram.read_vec(hpa1_addr, 8), &p0[..8]);
        assert_eq!(world.ram.read_vec(hpa1_addr + 8, 8), &p0[..8]);

        // Cross-page LEFT overlap for `copy_phys`.
        world.ram.fill_page(hpa0, 0xaa);
        world.ram.fill_page(hpa1, 0xaa);
        world.ram.write_bytes(base_hpa + 0xff0, &p0);
        world.ram.write_bytes(hpa1_addr, &p1);
        world.with_mapped(|| {
            // SAFETY: Single live allocation spanning contiguous `hpa0` and `hpa1`.
            assert!(unsafe { copy_phys(base_hpa + 0xff8, base_hpa + 0xff0, 24) });
        });
        assert_eq!(world.ram.read_vec(base_hpa + 0xff0, 8), &p0[8..]);
        assert_eq!(world.ram.read_vec(base_hpa + 0xff8, 8), &p1[..8]);
        assert_eq!(world.ram.read_vec(hpa1_addr, 8), &p1[8..]);
        assert_eq!(world.ram.read_vec(hpa1_addr + 8, 8), &p1[8..]);
        assert_eq!(world.ram.read_vec(hpa1_addr + 16, 8), [0xaa; 8]);

        // Poison pages (HPA == GPA) remain untouched across all tests.
        assert!(
            world
                .ram
                .read_vec(poison_a * PAGE_SIZE, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0xee)
        );
        assert!(
            world
                .ram
                .read_vec(poison_b * PAGE_SIZE, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0xdd)
        );
        assert!(
            world
                .ram
                .read_vec(poison_a1 * PAGE_SIZE, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0xcc)
        );
    }

    #[test]
    fn non_vacuous_zero_gpa_and_hpa_sentinels_across_host_and_virt_copies() {
        let mut world = TestWorld::new(64);
        let slat_root = world.new_slat_root();
        let slat_cr3 = TestWorld::slat_cr3(slat_root, 0x01e);
        let (guest_root_gpa, _) = world.new_guest_root(slat_root);
        let guest_cr3 = TestWorld::guest_cr3(guest_root_gpa, 0x018);

        // 1) Map GPA 0 -> distinct live non-zero HPA so GPA-0 rejection is strictly non-vacuous.
        let gpa0_hpa_page = world.alloc_page();
        let gpa0_hpa = gpa0_hpa_page * PAGE_SIZE;
        world.ram.fill_page(gpa0_hpa_page, 0x99);
        let gpa0_init: [u8; 16] = core::array::from_fn(|i| 0x40 + i as u8);
        world.ram.write_bytes(gpa0_hpa, &gpa0_init);
        world.map_slat_4k(slat_root, 0, gpa0_hpa as u64, 0x7);

        // 2) Seed HPA page 0 and map a non-zero GPA -> HPA 0 via SLAT.
        world.ram.fill_page(0, 0x88);
        let hpa0_init: [u8; 16] = core::array::from_fn(|i| 0x60 + i as u8);
        world.ram.write_bytes(0, &hpa0_init);
        let hpa0_poison = world.alloc_page();
        world.ram.fill_page(hpa0_poison, 0xee);
        let gpa_to_hpa0 = hpa0_poison * PAGE_SIZE;
        world.map_slat_4k(slat_root, gpa_to_hpa0, 0, 0x7);

        // 3) Peer live guest page for `copy_virt_with_slat` src/dst checks.
        let peer_poison = world.alloc_page();
        let peer_hpa_page = world.alloc_page();
        let peer_hpa = peer_hpa_page * PAGE_SIZE;
        world.ram.fill_page(peer_poison, 0xee);
        world.ram.fill_page(peer_hpa_page, 0xcc);
        let peer_gpa = peer_poison * PAGE_SIZE;
        world.map_slat_4k(slat_root, peer_gpa, peer_hpa as u64, 0x7);

        let va_unmapped = make_va(0x20, 0x10, 0x05, 0x01, 0);
        let va_pfn0 = make_va(0x20, 0x10, 0x05, 0x02, 0);
        let va_hpa0 = make_va(0x20, 0x10, 0x05, 0x03, 0);
        let va_peer = make_va(0x20, 0x10, 0x05, 0x04, 0);
        world.map_guest_4k(slat_root, guest_root_gpa, va_pfn0, 0, 0x3);
        world.map_guest_4k(slat_root, guest_root_gpa, va_hpa0, gpa_to_hpa0 as u64, 0x3);
        world.map_guest_4k(slat_root, guest_root_gpa, va_peer, peer_gpa as u64, 0x3);

        // Positive controls on `map_gpa_with_slat`: GPA 0 resolves non-null; HPA 0 returns null
        // at offset 0 and non-null at offset 1.
        world.with_mapped(|| {
            // SAFETY: SLAT tables and seeded pages are live inside `world.ram`.
            unsafe {
                let p_gpa0 = map_gpa_with_slat::<u8>(slat_cr3, 0);
                assert_eq!(p_gpa0.addr(), world.ram.base().addr() + gpa0_hpa);
                assert_eq!(p_gpa0.read(), gpa0_init[0]);

                let p_gpa1 = map_gpa_with_slat::<u8>(slat_cr3, 1);
                assert_eq!(p_gpa1.addr(), world.ram.base().addr() + gpa0_hpa + 1);
                assert_eq!(p_gpa1.read(), gpa0_init[1]);

                assert!(map_gpa_with_slat::<u8>(slat_cr3, gpa_to_hpa0).is_null());
                let p_hpa1 = map_gpa_with_slat::<u8>(slat_cr3, gpa_to_hpa0 | 1);
                assert_eq!(p_hpa1.addr(), world.ram.base().addr() + 1);
                assert_eq!(p_hpa1.read(), hpa0_init[1]);
            }
        });

        // Unmapped guest VA and present guest PFN-0 offset-0 MUST fail across all wrappers
        // without mutating `gpa0_hpa_page`, host buffers, or `peer_hpa_page`.
        let write_probe = [0x11u8, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18];
        world.ram.write_bytes(peer_hpa + 0x40, &write_probe);
        for zero_va in [va_unmapped, va_pfn0] {
            let mut host_dest = [0xaau8; 16];
            world.with_mapped(|| {
                // SAFETY: Tables and buffers are valid; zero-GPA sentinel fails before access.
                unsafe {
                    assert_eq!(translate_va_with_slat(guest_cr3, slat_cr3, zero_va), 0);
                    assert!(!read_virt_with_slat(
                        guest_cr3,
                        slat_cr3,
                        zero_va,
                        host_dest.as_mut_ptr().add(4),
                        8,
                    ));
                    assert!(!write_virt_with_slat(
                        guest_cr3,
                        slat_cr3,
                        zero_va,
                        write_probe.as_ptr(),
                        8,
                    ));
                    assert!(!copy_virt_with_slat(
                        slat_cr3,
                        guest_cr3,
                        zero_va,
                        guest_cr3,
                        va_peer + 0x20,
                        8,
                    ));
                    assert!(!copy_virt_with_slat(
                        slat_cr3,
                        guest_cr3,
                        va_peer + 0x40,
                        guest_cr3,
                        zero_va,
                        8,
                    ));
                }
            });
            assert_eq!(host_dest, [0xaa; 16]);
            assert_eq!(world.ram.read_vec(gpa0_hpa, 16), gpa0_init);
            assert_eq!(world.ram.read_vec(peer_hpa + 0x20, 8), [0xcc; 8]);
        }

        // Present guest PFN-0 at offset 1 (`gpa == 1 != 0`) MUST succeed for all four wrappers
        // while leaving byte 0 and trailing guards intact.
        let mut host_dest = [0xaau8; 16];
        world.with_mapped(|| {
            // SAFETY: `va_pfn0 + 1` maps to live `gpa0_hpa + 1`; buffers are disjoint and valid.
            assert!(unsafe {
                read_virt_with_slat(
                    guest_cr3,
                    slat_cr3,
                    va_pfn0 + 1,
                    host_dest.as_mut_ptr().add(4),
                    8,
                )
            });
        });
        assert_eq!(&host_dest[..4], &[0xaa; 4]);
        assert_eq!(&host_dest[4..12], &gpa0_init[1..9]);
        assert_eq!(&host_dest[12..], &[0xaa; 4]);

        let gpa0_write = [0x21u8, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28];
        world.with_mapped(|| {
            // SAFETY: `va_pfn0 + 1` maps to live `gpa0_hpa + 1`; `gpa0_write` is disjoint.
            assert!(unsafe {
                write_virt_with_slat(
                    guest_cr3,
                    slat_cr3,
                    va_pfn0 + 1,
                    gpa0_write.as_ptr(),
                    gpa0_write.len(),
                )
            });
        });
        assert_eq!(world.ram.read_vec(gpa0_hpa, 1), &[gpa0_init[0]]);
        assert_eq!(world.ram.read_vec(gpa0_hpa + 1, 8), gpa0_write);
        assert_eq!(world.ram.read_vec(gpa0_hpa + 9, 7), &gpa0_init[9..]);
        assert_eq!(world.ram.read_vec(gpa0_hpa + 16, 8), [0x99; 8]);

        let peer_to_gpa0 = [0x31u8, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38];
        world.ram.write_bytes(peer_hpa + 0x40, &peer_to_gpa0);
        world.with_mapped(|| {
            // SAFETY: Distinct live backing pages `gpa0_hpa` and `peer_hpa`.
            unsafe {
                assert!(copy_virt_with_slat(
                    slat_cr3,
                    guest_cr3,
                    va_pfn0 + 1,
                    guest_cr3,
                    va_peer + 0x20,
                    8,
                ));
                assert!(copy_virt_with_slat(
                    slat_cr3,
                    guest_cr3,
                    va_peer + 0x40,
                    guest_cr3,
                    va_pfn0 + 1,
                    8,
                ));
            }
        });
        assert_eq!(world.ram.read_vec(peer_hpa + 0x18, 8), [0xcc; 8]);
        assert_eq!(world.ram.read_vec(peer_hpa + 0x20, 8), gpa0_write);
        assert_eq!(world.ram.read_vec(peer_hpa + 0x28, 8), [0xcc; 8]);
        assert_eq!(world.ram.read_vec(gpa0_hpa, 1), &[gpa0_init[0]]);
        assert_eq!(world.ram.read_vec(gpa0_hpa + 1, 8), peer_to_gpa0);
        assert_eq!(world.ram.read_vec(gpa0_hpa + 9, 7), &gpa0_init[9..]);

        // HPA-0 sentinel at offset 0 (`gpa == gpa_to_hpa0 != 0`, `hpa == 0`) MUST fail across
        // all four wrappers without mutating HPA page 0, host buffers, or `peer_hpa_page`.
        let mut hpa0_host_dest = [0xbbu8; 16];
        world.with_mapped(|| {
            // SAFETY: Tables and buffers are valid; HPA-0 sentinel fails before dereference.
            unsafe {
                assert_eq!(
                    translate_va_with_slat(guest_cr3, slat_cr3, va_hpa0),
                    gpa_to_hpa0 as u64
                );
                assert!(!read_virt_with_slat(
                    guest_cr3,
                    slat_cr3,
                    va_hpa0,
                    hpa0_host_dest.as_mut_ptr().add(4),
                    8,
                ));
                assert!(!write_virt_with_slat(
                    guest_cr3,
                    slat_cr3,
                    va_hpa0,
                    write_probe.as_ptr(),
                    8,
                ));
                assert!(!copy_virt_with_slat(
                    slat_cr3,
                    guest_cr3,
                    va_hpa0,
                    guest_cr3,
                    va_peer + 0x60,
                    8,
                ));
                assert!(!copy_virt_with_slat(
                    slat_cr3,
                    guest_cr3,
                    va_peer + 0x80,
                    guest_cr3,
                    va_hpa0,
                    8,
                ));
            }
        });
        assert_eq!(hpa0_host_dest, [0xbb; 16]);
        assert_eq!(world.ram.read_vec(0, 16), hpa0_init);
        assert_eq!(world.ram.read_vec(peer_hpa + 0x60, 8), [0xcc; 8]);

        // HPA-0 page at offset 1 (`hpa == 1 != 0`) MUST succeed for all four wrappers while
        // preserving byte 0 and guard bytes.
        world.with_mapped(|| {
            // SAFETY: `va_hpa0 + 1` resolves to HPA 1 inside live `world.ram`.
            assert!(unsafe {
                read_virt_with_slat(
                    guest_cr3,
                    slat_cr3,
                    va_hpa0 + 1,
                    hpa0_host_dest.as_mut_ptr().add(4),
                    8,
                )
            });
        });
        assert_eq!(&hpa0_host_dest[..4], &[0xbb; 4]);
        assert_eq!(&hpa0_host_dest[4..12], &hpa0_init[1..9]);
        assert_eq!(&hpa0_host_dest[12..], &[0xbb; 4]);

        let hpa0_write = [0x71u8, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78];
        let peer_to_hpa0 = [0x81u8, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88];
        world.ram.write_bytes(peer_hpa + 0x80, &peer_to_hpa0);
        world.with_mapped(|| {
            // SAFETY: `va_hpa0 + 1` resolves to HPA 1; distinct from `peer_hpa` and stack arrays.
            unsafe {
                assert!(write_virt_with_slat(
                    guest_cr3,
                    slat_cr3,
                    va_hpa0 + 1,
                    hpa0_write.as_ptr(),
                    8,
                ));
                assert!(copy_virt_with_slat(
                    slat_cr3,
                    guest_cr3,
                    va_hpa0 + 1,
                    guest_cr3,
                    va_peer + 0x60,
                    8,
                ));
                assert!(copy_virt_with_slat(
                    slat_cr3,
                    guest_cr3,
                    va_peer + 0x80,
                    guest_cr3,
                    va_hpa0 + 1,
                    8,
                ));
            }
        });
        assert_eq!(world.ram.read_vec(peer_hpa + 0x58, 8), [0xcc; 8]);
        assert_eq!(world.ram.read_vec(peer_hpa + 0x60, 8), hpa0_write);
        assert_eq!(world.ram.read_vec(peer_hpa + 0x68, 8), [0xcc; 8]);
        assert_eq!(world.ram.read_vec(0, 1), &[hpa0_init[0]]);
        assert_eq!(world.ram.read_vec(1, 8), peer_to_hpa0);
        assert_eq!(world.ram.read_vec(9, 7), &hpa0_init[9..]);
        assert_eq!(world.ram.read_vec(16, 8), [0x88; 8]);

        assert!(
            world
                .ram
                .read_vec(hpa0_poison * PAGE_SIZE, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0xee)
        );
        assert!(
            world
                .ram
                .read_vec(peer_poison * PAGE_SIZE, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0xee)
        );
    }

    #[test]
    fn dual_slat_root_selection_and_inbounds_identity_poison_guest_tables() {
        let mut world = TestWorld::new(96);
        let slat_root_a = world.new_slat_root();
        let slat_root_b = world.new_slat_root();
        let slat_cr3_a = TestWorld::slat_cr3(slat_root_a, 0x01e);
        let slat_cr3_b = TestWorld::slat_cr3(slat_root_b, 0x01e);

        // Build a viable, 100% in-bounds poison subtree (`poison_pdpt -> poison_pd -> poison_pt`)
        // mapped identically under identity, `slat_root_a`, and `slat_root_b`. Any identity
        // shortcut or wrong-SLAT lookup at PML4, PDPT, PD, or PT deterministically diverts into
        // this viable poison subtree instead of masking the bug via equal child GPAs or OOB.
        let poison_pdpt = world.alloc_page();
        let poison_pd = world.alloc_page();
        let poison_pt = world.alloc_page();
        let poison_pdpt_gpa = poison_pdpt * PAGE_SIZE;
        let poison_pd_gpa = poison_pd * PAGE_SIZE;
        let poison_pt_gpa = poison_pt * PAGE_SIZE;
        for &(gpa, page) in &[
            (poison_pdpt_gpa, poison_pdpt),
            (poison_pd_gpa, poison_pd),
            (poison_pt_gpa, poison_pt),
        ] {
            world.map_slat_4k(slat_root_a, gpa, (page * PAGE_SIZE) as u64, 0x7);
            world.map_slat_4k(slat_root_b, gpa, (page * PAGE_SIZE) as u64, 0x7);
        }

        // Level 0 (PML4): shared `guest_cr3` points to in-bounds `pml4_id` (viable identity-poison
        // PML4), while `slat_root_a` -> `pml4_a` and `slat_root_b` -> `pml4_b`.
        let pml4_id = world.alloc_page();
        let pml4_gpa = pml4_id * PAGE_SIZE;
        let guest_cr3 = TestWorld::guest_cr3(pml4_gpa, 0x018);

        // Levels 1..3 (PDPT, PD, PT): distinct child GPAs for SLAT-A vs SLAT-B vs poison!
        // Each child GPA equals an in-bounds identity-poison table page (`*_id_a`, `*_id_b`)
        // populated with viable links into the poison subtree; under the opposite SLAT root, each
        // child GPA maps to the viable `poison_*` table at that level.
        let pdpt_id_a = world.alloc_page();
        let pd_id_a = world.alloc_page();
        let pt_id_a = world.alloc_page();
        let pdpt_id_b = world.alloc_page();
        let pd_id_b = world.alloc_page();
        let pt_id_b = world.alloc_page();

        let child_gpas_a = [
            pdpt_id_a * PAGE_SIZE,
            pd_id_a * PAGE_SIZE,
            pt_id_a * PAGE_SIZE,
        ];
        let child_gpas_b = [
            pdpt_id_b * PAGE_SIZE,
            pd_id_b * PAGE_SIZE,
            pt_id_b * PAGE_SIZE,
        ];
        assert_ne!(child_gpas_a[0], child_gpas_b[0]);
        assert_ne!(child_gpas_a[1], child_gpas_b[1]);
        assert_ne!(child_gpas_a[2], child_gpas_b[2]);

        // Distinct real guest-table HPAs for SLAT A vs SLAT B.
        let tables_a = [
            world.alloc_page(),
            world.alloc_page(),
            world.alloc_page(),
            world.alloc_page(),
        ];
        let tables_b = [
            world.alloc_page(),
            world.alloc_page(),
            world.alloc_page(),
            world.alloc_page(),
        ];

        world.map_slat_4k(slat_root_a, pml4_gpa, (tables_a[0] * PAGE_SIZE) as u64, 0x7);
        world.map_slat_4k(slat_root_b, pml4_gpa, (tables_b[0] * PAGE_SIZE) as u64, 0x7);

        let poison_levels = [poison_pdpt, poison_pd, poison_pt];
        for i in 0..3 {
            // Selected root reaches its own distinct real guest table; opposite root reaches the
            // viable in-bounds poison table for that level.
            world.map_slat_4k(
                slat_root_a,
                child_gpas_a[i],
                (tables_a[i + 1] * PAGE_SIZE) as u64,
                0x7,
            );
            world.map_slat_4k(
                slat_root_b,
                child_gpas_a[i],
                (poison_levels[i] * PAGE_SIZE) as u64,
                0x7,
            );
            world.map_slat_4k(
                slat_root_b,
                child_gpas_b[i],
                (tables_b[i + 1] * PAGE_SIZE) as u64,
                0x7,
            );
            world.map_slat_4k(
                slat_root_a,
                child_gpas_b[i],
                (poison_levels[i] * PAGE_SIZE) as u64,
                0x7,
            );
        }

        // Group 1 (leaf-SLAT discrimination): shared leaf GPAs whose identity HPAs are in-bounds
        // poison (`poison_src`/`poison_dst`), while `slat_root_a` and `slat_root_b` map them to
        // distinct HPAs (`src_hpa_a`/`dst_hpa_a` vs `src_hpa_b`/`dst_hpa_b`).
        let poison_src = world.alloc_page();
        let poison_dst = world.alloc_page();
        let shared_src_gpa = poison_src * PAGE_SIZE;
        let shared_dst_gpa = poison_dst * PAGE_SIZE;
        world.ram.fill_page(poison_src, 0xde);
        world.ram.fill_page(poison_dst, 0xdf);

        let src_hpa_a = world.alloc_page();
        let dst_hpa_a = world.alloc_page();
        let src_hpa_b = world.alloc_page();
        let dst_hpa_b = world.alloc_page();
        world.ram.fill_page(src_hpa_a, 0xaa);
        world.ram.fill_page(dst_hpa_a, 0xaa);
        world.ram.fill_page(src_hpa_b, 0xbb);
        world.ram.fill_page(dst_hpa_b, 0xbb);

        world.map_slat_4k(
            slat_root_a,
            shared_src_gpa,
            (src_hpa_a * PAGE_SIZE) as u64,
            0x7,
        );
        world.map_slat_4k(
            slat_root_a,
            shared_dst_gpa,
            (dst_hpa_a * PAGE_SIZE) as u64,
            0x7,
        );
        world.map_slat_4k(
            slat_root_b,
            shared_src_gpa,
            (src_hpa_b * PAGE_SIZE) as u64,
            0x7,
        );
        world.map_slat_4k(
            slat_root_b,
            shared_dst_gpa,
            (dst_hpa_b * PAGE_SIZE) as u64,
            0x7,
        );

        // Group 2 (guest-table root-selection isolation): leaf GPAs differ across SLAT-A, SLAT-B,
        // and poison guest PTs, AND each leaf GPA is mapped IDENTICALLY under BOTH `slat_root_a`
        // and `slat_root_b` to a distinct live non-identity HPA (while its identity HPA holds
        // in-bounds poison). Leaf-SLAT selection therefore cannot mask a wrong-root or identity
        // guest-table walk in `read_virt_with_slat`, `write_virt_with_slat`, or `copy_virt_with_slat`.
        let tbl_src_id_a = world.alloc_page();
        let tbl_dst_id_a = world.alloc_page();
        let tbl_src_id_b = world.alloc_page();
        let tbl_dst_id_b = world.alloc_page();
        let tbl_src_id_p = world.alloc_page();
        let tbl_dst_id_p = world.alloc_page();
        let tbl_id_pages = [
            (tbl_src_id_a, 0xe1u8),
            (tbl_dst_id_a, 0xe2u8),
            (tbl_src_id_b, 0xe3u8),
            (tbl_dst_id_b, 0xe4u8),
            (tbl_src_id_p, 0xe5u8),
            (tbl_dst_id_p, 0xe6u8),
        ];
        for &(pg, fill) in &tbl_id_pages {
            world.ram.fill_page(pg, fill);
        }

        let tbl_src_gpa_a = tbl_src_id_a * PAGE_SIZE;
        let tbl_dst_gpa_a = tbl_dst_id_a * PAGE_SIZE;
        let tbl_src_gpa_b = tbl_src_id_b * PAGE_SIZE;
        let tbl_dst_gpa_b = tbl_dst_id_b * PAGE_SIZE;
        let tbl_src_gpa_p = tbl_src_id_p * PAGE_SIZE;
        let tbl_dst_gpa_p = tbl_dst_id_p * PAGE_SIZE;

        let tbl_src_hpa_a = world.alloc_page();
        let tbl_dst_hpa_a = world.alloc_page();
        let tbl_src_hpa_b = world.alloc_page();
        let tbl_dst_hpa_b = world.alloc_page();
        let tbl_src_hpa_p = world.alloc_page();
        let tbl_dst_hpa_p = world.alloc_page();
        world.ram.fill_page(tbl_src_hpa_a, 0x1a);
        world.ram.fill_page(tbl_dst_hpa_a, 0x2a);
        world.ram.fill_page(tbl_src_hpa_b, 0x1b);
        world.ram.fill_page(tbl_dst_hpa_b, 0x2b);
        world.ram.fill_page(tbl_src_hpa_p, 0xd1);
        world.ram.fill_page(tbl_dst_hpa_p, 0xd2);

        for &(gpa, hpa) in &[
            (tbl_src_gpa_a, tbl_src_hpa_a),
            (tbl_dst_gpa_a, tbl_dst_hpa_a),
            (tbl_src_gpa_b, tbl_src_hpa_b),
            (tbl_dst_gpa_b, tbl_dst_hpa_b),
            (tbl_src_gpa_p, tbl_src_hpa_p),
            (tbl_dst_gpa_p, tbl_dst_hpa_p),
        ] {
            world.map_slat_4k(slat_root_a, gpa, (hpa * PAGE_SIZE) as u64, 0x7);
            world.map_slat_4k(slat_root_b, gpa, (hpa * PAGE_SIZE) as u64, 0x7);
        }

        let va_src = make_va(0x31, 0x12, 0x23, 0x04, 0);
        let va_dst = make_va(0x31, 0x12, 0x23, 0x05, 0);
        let va_diff = make_va(0x31, 0x12, 0x23, 0x06, 0);
        let va_tbl_src = make_va(0x31, 0x12, 0x23, 0x07, 0);
        let va_tbl_dst = make_va(0x31, 0x12, 0x23, 0x08, 0);
        let v_src = VirtAddr(va_src as u64);
        let v_dst = VirtAddr(va_dst as u64);
        let v_diff = VirtAddr(va_diff as u64);
        let v_tbl_src = VirtAddr(va_tbl_src as u64);
        let v_tbl_dst = VirtAddr(va_tbl_dst as u64);

        let diff_gpa_poison = 0x0050_3000u64;
        let diff_gpa_a = 0x0030_1000u64;
        let diff_gpa_b = 0x0040_2000u64;

        // Wire viable identity-poison tables (L0..L3) and shared poison subtree so any single-level
        // identity shortcut or wrong-SLAT lookup cleanly reaches poison leaves.
        world
            .ram
            .set_entry(pml4_id, v_src.pml4e(), (poison_pdpt_gpa as u64) | 0x3);
        for pdpt_pg in [poison_pdpt, pdpt_id_a, pdpt_id_b] {
            world
                .ram
                .set_entry(pdpt_pg, v_src.pdpte(), (poison_pd_gpa as u64) | 0x3);
        }
        for pd_pg in [poison_pd, pd_id_a, pd_id_b] {
            world
                .ram
                .set_entry(pd_pg, v_src.pde(), (poison_pt_gpa as u64) | 0x3);
        }
        for pt_pg in [poison_pt, pt_id_a, pt_id_b] {
            world
                .ram
                .set_entry(pt_pg, v_src.pte(), (tbl_src_gpa_p as u64) | 0x3);
            world
                .ram
                .set_entry(pt_pg, v_dst.pte(), (tbl_dst_gpa_p as u64) | 0x3);
            world
                .ram
                .set_entry(pt_pg, v_diff.pte(), diff_gpa_poison | 0x3);
            world
                .ram
                .set_entry(pt_pg, v_tbl_src.pte(), (tbl_src_gpa_p as u64) | 0x3);
            world
                .ram
                .set_entry(pt_pg, v_tbl_dst.pte(), (tbl_dst_gpa_p as u64) | 0x3);
        }

        // Wire SLAT-A and SLAT-B real 4-level guest tables with distinct per-level child GPAs,
        // distinct `va_tbl_*` / `va_diff` leaf GPAs, and shared `va_src` / `va_dst` leaf GPAs.
        for (tbls, child_gpas, diff_gpa, tbl_src_gpa, tbl_dst_gpa) in [
            (
                tables_a,
                child_gpas_a,
                diff_gpa_a,
                tbl_src_gpa_a,
                tbl_dst_gpa_a,
            ),
            (
                tables_b,
                child_gpas_b,
                diff_gpa_b,
                tbl_src_gpa_b,
                tbl_dst_gpa_b,
            ),
        ] {
            world
                .ram
                .set_entry(tbls[0], v_src.pml4e(), (child_gpas[0] as u64) | 0x3);
            world
                .ram
                .set_entry(tbls[1], v_src.pdpte(), (child_gpas[1] as u64) | 0x3);
            world
                .ram
                .set_entry(tbls[2], v_src.pde(), (child_gpas[2] as u64) | 0x3);
            world
                .ram
                .set_entry(tbls[3], v_src.pte(), (shared_src_gpa as u64) | 0x3);
            world
                .ram
                .set_entry(tbls[3], v_dst.pte(), (shared_dst_gpa as u64) | 0x3);
            world.ram.set_entry(tbls[3], v_diff.pte(), diff_gpa | 0x3);
            world
                .ram
                .set_entry(tbls[3], v_tbl_src.pte(), (tbl_src_gpa as u64) | 0x3);
            world
                .ram
                .set_entry(tbls[3], v_tbl_dst.pte(), (tbl_dst_gpa as u64) | 0x3);
        }

        let payload_a = pattern_bytes(16, 13);
        let payload_b = pattern_bytes(16, 79);
        world
            .ram
            .write_bytes(src_hpa_a * PAGE_SIZE + 0x20, &payload_a);
        world
            .ram
            .write_bytes(src_hpa_b * PAGE_SIZE + 0x20, &payload_b);

        let tbl_payload_a = pattern_bytes(16, 41);
        let tbl_payload_b = pattern_bytes(16, 157);
        world
            .ram
            .write_bytes(tbl_src_hpa_a * PAGE_SIZE + 0x20, &tbl_payload_a);
        world
            .ram
            .write_bytes(tbl_src_hpa_b * PAGE_SIZE + 0x20, &tbl_payload_b);

        let write_a = pattern_bytes(16, 101);
        let write_b = pattern_bytes(16, 211);
        let tbl_write_a = pattern_bytes(16, 127);
        let tbl_write_b = pattern_bytes(16, 239);
        let mut read_a = [0u8; 16];
        let mut read_b = [0u8; 16];
        let mut tbl_read_a = [0u8; 16];
        let mut tbl_read_b = [0u8; 16];

        world.with_mapped(|| {
            // SAFETY: Both SLAT roots and all guest tables are live and aligned in `world.ram`.
            unsafe {
                // Shared-GPA leaf-SLAT discrimination: `map_gpa_with_slat` selects the explicit root.
                assert_eq!(
                    map_gpa_with_slat::<u8>(slat_cr3_a, shared_src_gpa | 0x20).addr(),
                    world.ram.base().addr() + src_hpa_a * PAGE_SIZE + 0x20
                );
                assert_eq!(
                    map_gpa_with_slat::<u8>(slat_cr3_b, shared_src_gpa | 0x20).addr(),
                    world.ram.base().addr() + src_hpa_b * PAGE_SIZE + 0x20
                );

                // Positive control for table-isolation witness: leaf SLAT maps `tbl_*_gpa_{a,b,p}`
                // identically under BOTH `slat_cr3_a` and `slat_cr3_b`.
                for &(gpa, hpa) in &[
                    (tbl_src_gpa_a, tbl_src_hpa_a),
                    (tbl_dst_gpa_a, tbl_dst_hpa_a),
                    (tbl_src_gpa_b, tbl_src_hpa_b),
                    (tbl_dst_gpa_b, tbl_dst_hpa_b),
                    (tbl_src_gpa_p, tbl_src_hpa_p),
                    (tbl_dst_gpa_p, tbl_dst_hpa_p),
                ] {
                    let expected = world.ram.base().addr() + hpa * PAGE_SIZE + 0x20;
                    assert_eq!(
                        map_gpa_with_slat::<u8>(slat_cr3_a, gpa | 0x20).addr(),
                        expected
                    );
                    assert_eq!(
                        map_gpa_with_slat::<u8>(slat_cr3_b, gpa | 0x20).addr(),
                        expected
                    );
                }

                // `translate_va_with_slat` walks each SLAT root's distinct per-level guest tables.
                assert_eq!(
                    translate_va_with_slat(guest_cr3, slat_cr3_a, va_diff | 0x123),
                    diff_gpa_a | 0x123
                );
                assert_eq!(
                    translate_va_with_slat(guest_cr3, slat_cr3_b, va_diff | 0x123),
                    diff_gpa_b | 0x123
                );
                assert_eq!(
                    translate_va_with_slat(guest_cr3, slat_cr3_a, va_tbl_src | 0x20),
                    (tbl_src_gpa_a | 0x20) as u64
                );
                assert_eq!(
                    translate_va_with_slat(guest_cr3, slat_cr3_b, va_tbl_src | 0x20),
                    (tbl_src_gpa_b | 0x20) as u64
                );

                // Group 1 (`va_src`/`va_dst`): leaf-SLAT root discrimination on `read`/`write`.
                assert!(read_virt_with_slat(
                    guest_cr3,
                    slat_cr3_a,
                    va_src + 0x20,
                    read_a.as_mut_ptr(),
                    16,
                ));
                assert!(read_virt_with_slat(
                    guest_cr3,
                    slat_cr3_b,
                    va_src + 0x20,
                    read_b.as_mut_ptr(),
                    16,
                ));
                assert!(write_virt_with_slat(
                    guest_cr3,
                    slat_cr3_a,
                    va_dst + 0x30,
                    write_a.as_ptr(),
                    16,
                ));

                // Group 2 (`va_tbl_src`/`va_tbl_dst`): guest-table root isolation on `read`/`write`
                // where both SLATs map each leaf GPA identically.
                assert!(read_virt_with_slat(
                    guest_cr3,
                    slat_cr3_a,
                    va_tbl_src + 0x20,
                    tbl_read_a.as_mut_ptr(),
                    16,
                ));
                assert!(read_virt_with_slat(
                    guest_cr3,
                    slat_cr3_b,
                    va_tbl_src + 0x20,
                    tbl_read_b.as_mut_ptr(),
                    16,
                ));
                assert!(write_virt_with_slat(
                    guest_cr3,
                    slat_cr3_a,
                    va_tbl_dst + 0x30,
                    tbl_write_a.as_ptr(),
                    16,
                ));
            }
        });
        assert_eq!(read_a, payload_a.as_slice());
        assert_eq!(read_b, payload_b.as_slice());
        assert_eq!(
            world.ram.read_vec(dst_hpa_a * PAGE_SIZE + 0x30, 16),
            write_a
        );
        assert!(
            world
                .ram
                .read_vec(dst_hpa_b * PAGE_SIZE, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0xbb)
        );
        assert_eq!(tbl_read_a, tbl_payload_a.as_slice());
        assert_eq!(tbl_read_b, tbl_payload_b.as_slice());
        assert_eq!(
            world.ram.read_vec(tbl_dst_hpa_a * PAGE_SIZE + 0x30, 16),
            tbl_write_a
        );
        assert!(
            world
                .ram
                .read_vec(tbl_dst_hpa_b * PAGE_SIZE, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0x2b)
        );

        world.with_mapped(|| {
            // SAFETY: Both SLAT roots and guest tables are live in `world.ram`.
            unsafe {
                assert!(write_virt_with_slat(
                    guest_cr3,
                    slat_cr3_b,
                    va_dst + 0x30,
                    write_b.as_ptr(),
                    16,
                ));
                assert!(copy_virt_with_slat(
                    slat_cr3_a,
                    guest_cr3,
                    va_src + 0x20,
                    guest_cr3,
                    va_dst + 0x80,
                    16,
                ));
                assert!(write_virt_with_slat(
                    guest_cr3,
                    slat_cr3_b,
                    va_tbl_dst + 0x30,
                    tbl_write_b.as_ptr(),
                    16,
                ));
                assert!(copy_virt_with_slat(
                    slat_cr3_a,
                    guest_cr3,
                    va_tbl_src + 0x20,
                    guest_cr3,
                    va_tbl_dst + 0x80,
                    16,
                ));
            }
        });
        assert_eq!(
            world.ram.read_vec(dst_hpa_a * PAGE_SIZE + 0x30, 16),
            write_a
        );
        assert_eq!(
            world.ram.read_vec(dst_hpa_b * PAGE_SIZE + 0x30, 16),
            write_b
        );
        assert_eq!(
            world.ram.read_vec(dst_hpa_a * PAGE_SIZE + 0x80, 16),
            payload_a
        );
        assert_eq!(
            world.ram.read_vec(dst_hpa_b * PAGE_SIZE + 0x80, 16),
            [0xbb; 16]
        );
        assert_eq!(
            world.ram.read_vec(tbl_dst_hpa_a * PAGE_SIZE + 0x30, 16),
            tbl_write_a
        );
        assert_eq!(
            world.ram.read_vec(tbl_dst_hpa_b * PAGE_SIZE + 0x30, 16),
            tbl_write_b
        );
        assert_eq!(
            world.ram.read_vec(tbl_dst_hpa_a * PAGE_SIZE + 0x80, 16),
            tbl_payload_a
        );
        assert_eq!(
            world.ram.read_vec(tbl_dst_hpa_b * PAGE_SIZE + 0x80, 16),
            [0x2b; 16]
        );

        world.with_mapped(|| {
            // SAFETY: Valid tables and distinct src/dst HPAs under `slat_cr3_b`.
            unsafe {
                assert!(copy_virt_with_slat(
                    slat_cr3_b,
                    guest_cr3,
                    va_src + 0x20,
                    guest_cr3,
                    va_dst + 0x80,
                    16,
                ));
                assert!(copy_virt_with_slat(
                    slat_cr3_b,
                    guest_cr3,
                    va_tbl_src + 0x20,
                    guest_cr3,
                    va_tbl_dst + 0x80,
                    16,
                ));
            }
        });
        assert_eq!(
            world.ram.read_vec(dst_hpa_a * PAGE_SIZE + 0x80, 16),
            payload_a
        );
        assert_eq!(
            world.ram.read_vec(dst_hpa_b * PAGE_SIZE + 0x80, 16),
            payload_b
        );
        assert_eq!(
            world.ram.read_vec(tbl_dst_hpa_a * PAGE_SIZE + 0x80, 16),
            tbl_payload_a
        );
        assert_eq!(
            world.ram.read_vec(tbl_dst_hpa_b * PAGE_SIZE + 0x80, 16),
            tbl_payload_b
        );

        // In-bounds identity-poison AND poison-subtree data pages must remain completely untouched.
        assert!(
            world
                .ram
                .read_vec(poison_src * PAGE_SIZE, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0xde)
        );
        assert!(
            world
                .ram
                .read_vec(poison_dst * PAGE_SIZE, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0xdf)
        );
        assert!(
            world
                .ram
                .read_vec(tbl_src_hpa_p * PAGE_SIZE, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0xd1)
        );
        assert!(
            world
                .ram
                .read_vec(tbl_dst_hpa_p * PAGE_SIZE, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0xd2)
        );
        for &(pg, fill) in &tbl_id_pages {
            assert!(
                world
                    .ram
                    .read_vec(pg * PAGE_SIZE, PAGE_SIZE)
                    .iter()
                    .all(|&b| b == fill)
            );
        }
    }

    #[test]
    fn nonleaf_slat_flags_and_copy_virt_presence_and_large_pages() {
        // Part A: Non-leaf SLAT flags (0/1/2/4/6) on disjoint guest-table and leaf walks,
        // direct `translate_va_with_slat` on guest-table execute/write-only SLAT, and
        // `copy_virt_with_slat`'s own ordinary W/U rejection + EPT cases.
        let mut world = TestWorld::new(96);
        let slat_root = world.new_slat_root();
        let slat_cr3 = TestWorld::slat_cr3(slat_root, 0x01e);
        let (src_root_gpa, _) = world.new_guest_root(slat_root);
        let (dst_root_gpa, _) = world.new_guest_root(slat_root);
        let src_cr3 = TestWorld::guest_cr3(src_root_gpa, 0);
        let dst_cr3 = TestWorld::guest_cr3(dst_root_gpa, 0);

        let src_hpa_page = world.alloc_page();
        let dst_hpa_page = world.alloc_page();
        let src_hpa = src_hpa_page * PAGE_SIZE;
        let dst_hpa = dst_hpa_page * PAGE_SIZE;
        let src_payload = pattern_bytes(16, 47);
        world.ram.fill_page(src_hpa_page, 0xaa);
        world.ram.fill_page(dst_hpa_page, 0xcc);
        world.ram.write_bytes(src_hpa + 0x40, &src_payload);

        // Place the src guest PT under SLAT `pml4e = 1`, src leaf under `pml4e = 2`,
        // and dst leaf under `pml4e = 3` so every non-leaf SLAT level is 100% disjoint.
        let src_pt_hpa = world.alloc_page();
        let src_pt_gpa = make_va(1, 0, 0, 0, 0);
        let slat_guest_pt_path =
            world.map_slat_4k(slat_root, src_pt_gpa, (src_pt_hpa * PAGE_SIZE) as u64, 0x7);

        let src_leaf_gpa = make_va(2, 0, 0, 0, 0);
        let dst_leaf_gpa = make_va(3, 0, 0, 0, 0);
        let slat_src_leaf_path = world.map_slat_4k(slat_root, src_leaf_gpa, src_hpa as u64, 0x7);
        let slat_dst_leaf_path = world.map_slat_4k(slat_root, dst_leaf_gpa, dst_hpa as u64, 0x7);

        let va_src = make_va(0x40, 0x11, 0x22, 0x33, 0x40);
        let va_dst = make_va(0x41, 0x12, 0x23, 0x34, 0x50);
        let src_guest_path_init =
            world.map_guest_4k(slat_root, src_root_gpa, va_src, src_leaf_gpa as u64, 0x3);
        // Point src guest PDE to our disjoint `src_pt_gpa` and populate its PTE.
        world.ram.set_entry(
            src_guest_path_init[2].0,
            src_guest_path_init[2].1,
            (src_pt_gpa as u64) | 0x3,
        );
        let src_pte_slot = (src_pt_hpa, VirtAddr(va_src as u64).pte());
        world
            .ram
            .set_entry(src_pte_slot.0, src_pte_slot.1, (src_leaf_gpa as u64) | 0x3);
        let src_pde_slot = src_guest_path_init[2];
        let dst_guest_path =
            world.map_guest_4k(slat_root, dst_root_gpa, va_dst, dst_leaf_gpa as u64, 0x3);

        // 1) Non-leaf SLAT levels (PML4E/PDPTE/PDE) for guest-table walk + direct `translate_va_with_slat`.
        for level in 0..3 {
            let (page, idx) = slat_guest_pt_path[level];
            let saved = world.ram.get_entry(page, idx);
            for flags in [0u64, 1, 2, 4, 6] {
                world.ram.set_entry(page, idx, (saved & !7) | flags);
                let expected = if cfg!(feature = "intel") {
                    flags != 0
                } else {
                    flags & 1 != 0
                };
                let mut host_out = [0x55u8; 16];
                world.with_mapped(|| {
                    // SAFETY: All SLAT/guest tables and `host_out` are valid and disjoint.
                    unsafe {
                        let gpa = translate_va_with_slat(src_cr3, slat_cr3, va_src);
                        assert_eq!(
                            gpa,
                            if expected {
                                (src_leaf_gpa | 0x40) as u64
                            } else {
                                0
                            }
                        );
                        let ok = read_virt_with_slat(
                            src_cr3,
                            slat_cr3,
                            va_src,
                            host_out.as_mut_ptr(),
                            16,
                        );
                        assert_eq!(ok, expected);
                    }
                });
                assert_eq!(
                    host_out.as_slice(),
                    if expected {
                        src_payload.as_slice()
                    } else {
                        &[0x55; 16][..]
                    }
                );
            }
            world.ram.set_entry(page, idx, saved);
        }

        // Direct `translate_va_with_slat` on guest-table leaf SLAT execute-only (0x4) & write-only (0x2).
        let saved_guest_pt_leaf = world
            .ram
            .get_entry(slat_guest_pt_path[3].0, slat_guest_pt_path[3].1);
        for flags in [0x2u64, 0x4] {
            world.ram.set_entry(
                slat_guest_pt_path[3].0,
                slat_guest_pt_path[3].1,
                (saved_guest_pt_leaf & !7) | flags,
            );
            let expected = cfg!(feature = "intel");
            world.with_mapped(|| {
                // SAFETY: All SLAT/guest tables are live inside `world.ram`.
                let gpa = unsafe { translate_va_with_slat(src_cr3, slat_cr3, va_src) };
                assert_eq!(
                    gpa,
                    if expected {
                        (src_leaf_gpa | 0x40) as u64
                    } else {
                        0
                    }
                );
            });
        }
        world.ram.set_entry(
            slat_guest_pt_path[3].0,
            slat_guest_pt_path[3].1,
            saved_guest_pt_leaf,
        );

        // 2) Non-leaf SLAT levels (PML4E/PDPTE/PDE) for leaf-data walk across `map_gpa`, `read_virt`, `copy_virt`.
        for level in 0..3 {
            let (page, idx) = slat_src_leaf_path[level];
            let saved = world.ram.get_entry(page, idx);
            for flags in [0u64, 1, 2, 4, 6] {
                world.ram.set_entry(page, idx, (saved & !7) | flags);
                let expected = if cfg!(feature = "intel") {
                    flags != 0
                } else {
                    flags & 1 != 0
                };
                world.ram.fill_page(dst_hpa_page, 0xcc);
                let mut host_out = [0x66u8; 16];
                world.with_mapped(|| {
                    // SAFETY: All tables and buffers are live and disjoint in `world.ram`.
                    unsafe {
                        let mapped = map_gpa_with_slat::<u8>(slat_cr3, src_leaf_gpa | 0x40);
                        if expected {
                            assert_eq!(mapped.addr(), world.ram.base().addr() + src_hpa + 0x40);
                        } else {
                            assert!(mapped.is_null());
                        }
                        assert_eq!(
                            read_virt_with_slat(
                                src_cr3,
                                slat_cr3,
                                va_src,
                                host_out.as_mut_ptr(),
                                16,
                            ),
                            expected
                        );
                        assert_eq!(
                            copy_virt_with_slat(slat_cr3, src_cr3, va_src, dst_cr3, va_dst, 16),
                            expected
                        );
                    }
                });
                assert_eq!(
                    host_out.as_slice(),
                    if expected {
                        src_payload.as_slice()
                    } else {
                        &[0x66; 16][..]
                    }
                );
                assert_eq!(
                    world.ram.read_vec(dst_hpa + 0x50, 16).as_slice(),
                    if expected {
                        src_payload.as_slice()
                    } else {
                        &[0xcc; 16][..]
                    }
                );
                assert_eq!(world.ram.read_vec(dst_hpa + 0x48, 8), [0xcc; 8]);
                assert_eq!(world.ram.read_vec(dst_hpa + 0x60, 8), [0xcc; 8]);
            }
            world.ram.set_entry(page, idx, saved);
        }

        // 3) `copy_virt_with_slat` own ordinary guest Write/User-only (0/2/4/6) rejection on BOTH
        //    src and dst (PDE + PTE) on both Intel and AMD.
        for &(slot_page, slot_idx) in &[
            src_pde_slot,
            src_pte_slot,
            dst_guest_path[2],
            dst_guest_path[3],
        ] {
            let saved = world.ram.get_entry(slot_page, slot_idx);
            for flags in [0u64, 2, 4, 6] {
                world
                    .ram
                    .set_entry(slot_page, slot_idx, (saved & !7) | flags);
                world.ram.fill_page(dst_hpa_page, 0xcc);
                world.with_mapped(|| {
                    // SAFETY: All tables are live; non-present ordinary entry must reject.
                    assert!(!unsafe {
                        copy_virt_with_slat(slat_cr3, src_cr3, va_src, dst_cr3, va_dst, 16)
                    });
                });
                assert!(
                    world
                        .ram
                        .read_vec(dst_hpa, PAGE_SIZE)
                        .iter()
                        .all(|&b| b == 0xcc)
                );
            }
            world.ram.set_entry(slot_page, slot_idx, saved);
        }

        // 4) `copy_virt_with_slat` own Intel EPT write-only (0x2) / execute-only (0x4) SLAT cases
        //    on both src and dst leaves.
        for &(slot_page, slot_idx) in &[slat_src_leaf_path[3], slat_dst_leaf_path[3]] {
            let saved = world.ram.get_entry(slot_page, slot_idx);
            for flags in [0x2u64, 0x4] {
                world
                    .ram
                    .set_entry(slot_page, slot_idx, (saved & !7) | flags);
                world.ram.fill_page(dst_hpa_page, 0xcc);
                world.with_mapped(|| {
                    // SAFETY: All tables and backing pages are live and disjoint in `world.ram`.
                    let ok = unsafe {
                        copy_virt_with_slat(slat_cr3, src_cr3, va_src, dst_cr3, va_dst, 16)
                    };
                    assert_eq!(ok, cfg!(feature = "intel"));
                });
                assert_eq!(
                    world.ram.read_vec(dst_hpa + 0x50, 16).as_slice(),
                    if cfg!(feature = "intel") {
                        src_payload.as_slice()
                    } else {
                        &[0xcc; 16][..]
                    }
                );
                assert_eq!(world.ram.read_vec(dst_hpa + 0x48, 8), [0xcc; 8]);
                assert_eq!(world.ram.read_vec(dst_hpa + 0x60, 8), [0xcc; 8]);
            }
            world.ram.set_entry(slot_page, slot_idx, saved);
        }

        // Part B: 2 MiB and 1 GiB (with NON-ZERO `pde = 1`!) large-page copies across 4 KiB seams
        // for BOTH `copy_host_with_slat` and `copy_virt_with_slat`, with guard bytes and `pde = 0`
        // poison verification.
        let mut large_world = TestWorld::new(560);
        let l_slat_root = large_world.new_slat_root();
        let l_slat_cr3 = TestWorld::slat_cr3(l_slat_root, 0x01e);
        let (l_guest_root, _) = large_world.new_guest_root(l_slat_root);
        let l_guest_cr3 = TestWorld::guest_cr3(l_guest_root, 0x018);

        // Low pages `p0..=p3` act as `pde = 0` poison; `512 + p0..=512 + p3` are the real `pde = 1`
        // backing pages at offset `0x20_0000 + p * PAGE_SIZE` inside the 560-page arena.
        let p0 = large_world.alloc_page();
        let p1 = large_world.alloc_page();
        let p2 = large_world.alloc_page();
        let p3 = large_world.alloc_page();
        assert_eq!((p1, p2, p3), (p0 + 1, p0 + 2, p0 + 3));
        for p in [p0, p1, p2, p3] {
            large_world.ram.fill_page(p, 0xee);
        }
        let h1g_src0 = 512 + p0;
        let h1g_src1 = 512 + p1;
        let h1g_dst0 = 512 + p2;
        let h1g_dst1 = 512 + p3;

        let m0 = large_world.alloc_page();
        let m1 = large_world.alloc_page();
        let m2 = large_world.alloc_page();
        let m3 = large_world.alloc_page();
        assert_eq!((m1, m2, m3), (m0 + 1, m0 + 2, m0 + 3));

        // 2 MiB guest leaf -> GPA 0x0040_0000; 2 MiB SLAT leaf -> HPA 0.
        let va_2m_src = make_va(0, 1, 2, m0, 0xfe0);
        let va_2m_dst = make_va(0, 1, 2, m2, 0xff0);
        large_world.map_guest_2m(l_slat_root, l_guest_root, va_2m_src, 0x0040_0000, 0x3);
        large_world.map_slat_2m(l_slat_root, 0x0040_0000, 0, 0x7);

        // 1 GiB guest leaf (`pde = 1`!) -> GPA 0x8000_0000; 1 GiB SLAT leaf -> HPA 0.
        let va_1g_src = make_va(0, 2, 1, p0, 0xfe0);
        let va_1g_dst = make_va(0, 2, 1, p2, 0xff0);
        large_world.map_guest_1g(l_slat_root, l_guest_root, va_1g_src, 0x8000_0000, 0x3);
        large_world.map_slat_1g(l_slat_root, 0x8000_0000, 0, 0x7);

        for (va_s, va_d, s0, s1, d0, d1, seed) in [
            (va_2m_src, va_2m_dst, m0, m1, m2, m3, 31usize),
            (
                va_1g_src, va_1g_dst, h1g_src0, h1g_src1, h1g_dst0, h1g_dst1, 67usize,
            ),
        ] {
            for pg in [s0, s1, d0, d1] {
                large_world.ram.fill_page(pg, 0xcc);
            }
            let payload = pattern_bytes(64, seed);
            let mut read_back = vec![0x55u8; 64];
            large_world.with_mapped(|| {
                // SAFETY: All 4 backing pages lie strictly inside `large_world.ram`.
                unsafe {
                    assert!(write_virt_with_slat(
                        l_guest_cr3,
                        l_slat_cr3,
                        va_s,
                        payload.as_ptr(),
                        64,
                    ));
                    assert!(copy_virt_with_slat(
                        l_slat_cr3,
                        l_guest_cr3,
                        va_s,
                        l_guest_cr3,
                        va_d,
                        64,
                    ));
                    assert!(read_virt_with_slat(
                        l_guest_cr3,
                        l_slat_cr3,
                        va_d,
                        read_back.as_mut_ptr(),
                        64,
                    ));
                }
            });
            assert_eq!(read_back, payload);
            // Verify exact seam split + guard bytes on src (`0xfe0`, 32B + 32B) and dst (`0xff0`, 16B + 48B).
            assert!(
                large_world
                    .ram
                    .read_vec(s0 * PAGE_SIZE, 0xfe0)
                    .iter()
                    .all(|&b| b == 0xcc)
            );
            assert_eq!(
                large_world.ram.read_vec(s0 * PAGE_SIZE + 0xfe0, 32),
                &payload[..32]
            );
            assert_eq!(large_world.ram.read_vec(s1 * PAGE_SIZE, 32), &payload[32..]);
            assert!(
                large_world
                    .ram
                    .read_vec(s1 * PAGE_SIZE + 32, PAGE_SIZE - 32)
                    .iter()
                    .all(|&b| b == 0xcc)
            );
            assert!(
                large_world
                    .ram
                    .read_vec(d0 * PAGE_SIZE, 0xff0)
                    .iter()
                    .all(|&b| b == 0xcc)
            );
            assert_eq!(
                large_world.ram.read_vec(d0 * PAGE_SIZE + 0xff0, 16),
                &payload[..16]
            );
            assert_eq!(large_world.ram.read_vec(d1 * PAGE_SIZE, 48), &payload[16..]);
            assert!(
                large_world
                    .ram
                    .read_vec(d1 * PAGE_SIZE + 48, PAGE_SIZE - 48)
                    .iter()
                    .all(|&b| b == 0xcc)
            );
        }

        // `pde = 0` poison pages must remain completely untouched.
        for p in [p0, p1, p2, p3] {
            assert!(
                large_world
                    .ram
                    .read_vec(p * PAGE_SIZE, PAGE_SIZE)
                    .iter()
                    .all(|&b| b == 0xee)
            );
        }
    }

    #[test]
    fn nested_unwind_and_concurrent_distinct_worlds_guest_wrappers() {
        use crate::mem::map::test_override;
        use std::sync::{Condvar, Mutex};

        struct AbortableBarrier {
            state: Mutex<(usize, bool)>,
            cv: Condvar,
            parties: usize,
        }

        impl AbortableBarrier {
            fn new(parties: usize) -> Self {
                Self {
                    state: Mutex::new((0, false)),
                    cv: Condvar::new(),
                    parties,
                }
            }

            fn abort(&self) {
                let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
                g.1 = true;
                self.cv.notify_all();
            }

            fn wait(&self) -> bool {
                let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if g.1 {
                    return false;
                }
                g.0 += 1;
                if g.0 == self.parties {
                    self.cv.notify_all();
                    return true;
                }
                while g.0 < self.parties && !g.1 {
                    g = self.cv.wait(g).unwrap_or_else(|e| e.into_inner());
                }
                !g.1
            }
        }

        struct AbortOnDrop<'a> {
            barriers: [&'a AbortableBarrier; 2],
            armed: bool,
        }

        impl Drop for AbortOnDrop<'_> {
            fn drop(&mut self) {
                if self.armed {
                    for b in self.barriers {
                        b.abort();
                    }
                }
            }
        }

        struct WorkerWorld {
            w: TestWorld,
            slat_cr3: Cr3,
            guest_cr3: Cr3,
            va_src: usize,
            va_dst: usize,
            gpa_src: usize,
            hpa_src: usize,
            hpa_dst: usize,
            poison_src: usize,
            poison_dst: usize,
            payload: Vec<u8>,
        }

        fn build_world(seed: usize) -> WorkerWorld {
            let mut w = TestWorld::new(64);
            let slat_root = w.new_slat_root();
            let slat_cr3 = TestWorld::slat_cr3(slat_root, 0x01e);
            let (guest_root, _) = w.new_guest_root(slat_root);
            let guest_cr3 = TestWorld::guest_cr3(guest_root, 0x018);

            let poison_src = w.alloc_page();
            let hpa_src = w.alloc_page();
            let poison_dst = w.alloc_page();
            let hpa_dst = w.alloc_page();
            w.ram.fill_page(poison_src, 0xee);
            w.ram.fill_page(poison_dst, 0xdd);
            w.ram.fill_page(hpa_src, 0xaa);
            w.ram.fill_page(hpa_dst, 0xbb);

            let gpa_src = poison_src * PAGE_SIZE;
            let gpa_dst = poison_dst * PAGE_SIZE;
            w.map_slat_4k(slat_root, gpa_src, (hpa_src * PAGE_SIZE) as u64, 0x7);
            w.map_slat_4k(slat_root, gpa_dst, (hpa_dst * PAGE_SIZE) as u64, 0x7);

            let va_src = make_va(0x50, 0x10, 0x20, 0x30, 0x40);
            let va_dst = make_va(0x50, 0x10, 0x20, 0x31, 0x80);
            w.map_guest_4k(slat_root, guest_root, va_src, gpa_src as u64, 0x3);
            w.map_guest_4k(slat_root, guest_root, va_dst, gpa_dst as u64, 0x3);

            let payload = pattern_bytes(16, seed);
            w.ram.write_bytes(hpa_src * PAGE_SIZE + 0x40, &payload);
            WorkerWorld {
                w,
                slat_cr3,
                guest_cr3,
                va_src,
                va_dst,
                gpa_src,
                hpa_src,
                hpa_dst,
                poison_src,
                poison_dst,
                payload,
            }
        }

        assert!(test_override::base().is_none());

        // Part A: Nested guest mapping (normal return, caught panic unwind, rejected invalid bases).
        let outer = build_world(19);
        let inner = build_world(137);
        let inner_write = pattern_bytes(16, 201);
        let outer_write = pattern_bytes(16, 233);

        outer.w.with_mapped(|| {
            assert_eq!(test_override::base(), Some(outer.w.ram.base()));
            let mut buf = [0u8; 16];
            // SAFETY: Outer world tables and `buf` are live and disjoint.
            assert!(unsafe {
                read_virt_with_slat(
                    outer.guest_cr3,
                    outer.slat_cr3,
                    outer.va_src,
                    buf.as_mut_ptr(),
                    16,
                )
            });
            assert_eq!(buf.as_slice(), outer.payload.as_slice());

            // Normal nested mapping return restores outer world.
            inner.w.with_mapped(|| {
                assert_eq!(test_override::base(), Some(inner.w.ram.base()));
                let mut inner_buf = [0u8; 16];
                // SAFETY: Inner world tables and buffers are live and disjoint.
                unsafe {
                    assert!(read_virt_with_slat(
                        inner.guest_cr3,
                        inner.slat_cr3,
                        inner.va_src,
                        inner_buf.as_mut_ptr(),
                        16,
                    ));
                    assert!(write_virt_with_slat(
                        inner.guest_cr3,
                        inner.slat_cr3,
                        inner.va_dst,
                        inner_write.as_ptr(),
                        16,
                    ));
                }
                assert_eq!(inner_buf.as_slice(), inner.payload.as_slice());
            });
            assert_eq!(test_override::base(), Some(outer.w.ram.base()));
            assert_eq!(
                outer.w.ram.read_vec(outer.hpa_dst * PAGE_SIZE + 0x80, 16),
                [0xbb; 16]
            );
            assert_eq!(
                inner.w.ram.read_vec(inner.hpa_dst * PAGE_SIZE + 0x80, 16),
                inner_write
            );

            // Caught panic inside nested inner world restores live outer world.
            let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                inner.w.with_mapped(|| {
                    let mut check = [0u8; 16];
                    // SAFETY: Inner world is active and live before intentional panic.
                    assert!(unsafe {
                        read_virt_with_slat(
                            inner.guest_cr3,
                            inner.slat_cr3,
                            inner.va_dst,
                            check.as_mut_ptr(),
                            16,
                        )
                    });
                    assert_eq!(check.as_slice(), inner_write.as_slice());
                    panic!("intentional nested guest world unwind");
                });
            }));
            assert!(unwound.is_err());
            assert_eq!(test_override::base(), Some(outer.w.ram.base()));

            // Rejected invalid bases leave the live outer mapping untouched.
            let null_err = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                // SAFETY: Expected to panic on null validation before installing override.
                unsafe { with_identity_map(core::ptr::null_mut(), || ()) };
            }));
            assert!(null_err.is_err());
            let unaligned_err = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                // SAFETY: Expected to panic on alignment validation before installing override.
                unsafe { with_identity_map(outer.w.ram.base().wrapping_add(1), || ()) };
            }));
            assert!(unaligned_err.is_err());
            assert_eq!(test_override::base(), Some(outer.w.ram.base()));

            // Outer world remains fully live and functional after nested unwind & rejected overrides.
            let mut after_buf = [0u8; 16];
            // SAFETY: Outer world is active and live.
            unsafe {
                assert!(read_virt_with_slat(
                    outer.guest_cr3,
                    outer.slat_cr3,
                    outer.va_src,
                    after_buf.as_mut_ptr(),
                    16,
                ));
                assert!(write_virt_with_slat(
                    outer.guest_cr3,
                    outer.slat_cr3,
                    outer.va_dst,
                    outer_write.as_ptr(),
                    16,
                ));
            }
            assert_eq!(after_buf.as_slice(), outer.payload.as_slice());
        });
        assert!(test_override::base().is_none());
        assert_eq!(
            outer.w.ram.read_vec(outer.hpa_src * PAGE_SIZE + 0x40, 16),
            outer.payload
        );
        assert_eq!(
            outer.w.ram.read_vec(outer.hpa_dst * PAGE_SIZE + 0x80, 16),
            outer_write
        );

        // Part B: Concurrent distinct worlds executing real guest wrappers simultaneously with
        // abort-safe barriers and scoped joins.
        let start_barrier = AbortableBarrier::new(2);
        let done_barrier = AbortableBarrier::new(2);

        std::thread::scope(|scope| {
            for worker_id in 0..2usize {
                let start_b = &start_barrier;
                let done_b = &done_barrier;
                scope.spawn(move || {
                    let mut guard = AbortOnDrop {
                        barriers: [start_b, done_b],
                        armed: true,
                    };
                    let ww = build_world(50 + worker_id * 97);
                    let host_write = pattern_bytes(16, 170 + worker_id * 31);
                    let mut host_read = [0u8; 16];

                    ww.w.with_mapped(|| {
                        assert!(start_b.wait(), "peer aborted before start barrier");
                        assert_eq!(test_override::base(), Some(ww.w.ram.base()));
                        // SAFETY: All tables and buffers belong exclusively to this worker's `ww`.
                        unsafe {
                            let mapped = map_gpa_with_slat::<u8>(ww.slat_cr3, ww.gpa_src | 0x40);
                            assert_eq!(
                                mapped.addr(),
                                ww.w.ram.base().addr() + ww.hpa_src * PAGE_SIZE + 0x40
                            );
                            assert_eq!(
                                translate_va_with_slat(ww.guest_cr3, ww.slat_cr3, ww.va_src),
                                (ww.gpa_src | 0x40) as u64
                            );
                            assert!(read_virt_with_slat(
                                ww.guest_cr3,
                                ww.slat_cr3,
                                ww.va_src,
                                host_read.as_mut_ptr(),
                                16,
                            ));
                            assert!(copy_virt_with_slat(
                                ww.slat_cr3,
                                ww.guest_cr3,
                                ww.va_src,
                                ww.guest_cr3,
                                ww.va_dst,
                                16,
                            ));
                            assert!(write_virt_with_slat(
                                ww.guest_cr3,
                                ww.slat_cr3,
                                ww.va_dst + 0x20,
                                host_write.as_ptr(),
                                16,
                            ));
                            assert!(copy_phys(
                                ww.hpa_src * PAGE_SIZE + 0x40,
                                ww.hpa_dst * PAGE_SIZE + 0xc0,
                                16,
                            ));
                        }
                        assert!(done_b.wait(), "peer aborted before done barrier");
                    });

                    assert!(test_override::base().is_none());
                    assert_eq!(host_read.as_slice(), ww.payload.as_slice());
                    assert_eq!(
                        ww.w.ram.read_vec(ww.hpa_dst * PAGE_SIZE + 0x80, 16),
                        ww.payload
                    );
                    assert_eq!(
                        ww.w.ram.read_vec(ww.hpa_dst * PAGE_SIZE + 0xa0, 16),
                        host_write
                    );
                    assert_eq!(
                        ww.w.ram.read_vec(ww.hpa_dst * PAGE_SIZE + 0xc0, 16),
                        ww.payload
                    );
                    assert!(
                        ww.w.ram
                            .read_vec(ww.poison_src * PAGE_SIZE, PAGE_SIZE)
                            .iter()
                            .all(|&b| b == 0xee)
                    );
                    assert!(
                        ww.w.ram
                            .read_vec(ww.poison_dst * PAGE_SIZE, PAGE_SIZE)
                            .iter()
                            .all(|&b| b == 0xdd)
                    );
                    guard.armed = false;
                });
            }
        });
        assert!(test_override::base().is_none());
    }

    #[test]
    fn mem_op_with_slat_rejects_invalid_requests_before_any_walk() {
        let base_virt = MemOpRequest {
            target_cr3: 0x0000_0000_0010_0000,
            target_addr: 0xFFFF_F800_0000_1000,
            buf_va: 0x0000_7FF6_0000_2000,
            len: 64,
            flags: 0,
        };
        let base_phys = MemOpRequest {
            target_cr3: 0,
            target_addr: 0x0000_0000_0020_0000,
            buf_va: 0x0000_7FF6_0000_2000,
            len: 64,
            flags: MEM_OP_FLAG_PHYSICAL,
        };

        let cases: &[(MemOpRequest, HcMemStatus)] = &[
            // Invalid flags (and flags precedence over length/address).
            (
                MemOpRequest {
                    flags: 1 << 1,
                    len: 0,
                    target_addr: 0x0000_8000_0000_0000,
                    ..base_virt
                },
                HcMemStatus::InvalidFlags,
            ),
            (
                MemOpRequest {
                    flags: MEM_OP_FLAG_PHYSICAL | (1 << 2),
                    ..base_phys
                },
                HcMemStatus::InvalidFlags,
            ),
            (
                MemOpRequest {
                    flags: 1 << 63,
                    ..base_virt
                },
                HcMemStatus::InvalidFlags,
            ),
            (
                MemOpRequest {
                    flags: u64::MAX,
                    ..base_virt
                },
                HcMemStatus::InvalidFlags,
            ),
            // Invalid length (zero, > MAX_MEM_OP_LEN, u64::MAX; precedes address checks).
            (
                MemOpRequest {
                    len: 0,
                    target_addr: 0x0000_8000_0000_0000,
                    ..base_virt
                },
                HcMemStatus::InvalidLength,
            ),
            (
                MemOpRequest {
                    len: 0,
                    ..base_phys
                },
                HcMemStatus::InvalidLength,
            ),
            (
                MemOpRequest {
                    len: MAX_MEM_OP_LEN + 1,
                    ..base_virt
                },
                HcMemStatus::InvalidLength,
            ),
            (
                MemOpRequest {
                    len: MAX_MEM_OP_LEN + 1,
                    ..base_phys
                },
                HcMemStatus::InvalidLength,
            ),
            (
                MemOpRequest {
                    len: u64::MAX,
                    ..base_virt
                },
                HcMemStatus::InvalidLength,
            ),
            // Non-canonical target_addr (virtual) and buf_va (virtual & physical).
            (
                MemOpRequest {
                    target_addr: 0x0000_8000_0000_0000,
                    ..base_virt
                },
                HcMemStatus::InvalidAddress,
            ),
            (
                MemOpRequest {
                    target_addr: 0xFFFF_7FFF_FFFF_FFFF,
                    ..base_virt
                },
                HcMemStatus::InvalidAddress,
            ),
            (
                MemOpRequest {
                    buf_va: 0x0000_8000_0000_0000,
                    ..base_virt
                },
                HcMemStatus::InvalidAddress,
            ),
            (
                MemOpRequest {
                    buf_va: 0xFFFF_7FFF_FFFF_FFFF,
                    ..base_phys
                },
                HcMemStatus::InvalidAddress,
            ),
            // Canonical hole crossing on target_addr and buf_va.
            (
                MemOpRequest {
                    target_addr: 0x0000_7FFF_FFFF_FFFF,
                    len: 2,
                    ..base_virt
                },
                HcMemStatus::InvalidAddress,
            ),
            (
                MemOpRequest {
                    target_addr: 0x0000_7FFF_FFFF_F800,
                    len: 0x1000,
                    ..base_virt
                },
                HcMemStatus::InvalidAddress,
            ),
            (
                MemOpRequest {
                    buf_va: 0x0000_7FFF_FFFF_FFFF,
                    len: 2,
                    ..base_phys
                },
                HcMemStatus::InvalidAddress,
            ),
            // u64 wrapping overflow on target_addr and buf_va.
            (
                MemOpRequest {
                    target_addr: u64::MAX,
                    len: 2,
                    ..base_virt
                },
                HcMemStatus::InvalidAddress,
            ),
            (
                MemOpRequest {
                    target_addr: 0xFFFF_FFFF_FFFF_F000,
                    len: 0x1001,
                    ..base_virt
                },
                HcMemStatus::InvalidAddress,
            ),
            (
                MemOpRequest {
                    buf_va: 0xFFFF_FFFF_FFFF_F800,
                    len: 0x1000,
                    ..base_virt
                },
                HcMemStatus::InvalidAddress,
            ),
            // Physical GPA >= 512 GiB, boundary crossing, and u64 overflow.
            (
                MemOpRequest {
                    target_addr: IDENTITY_MAP_LIMIT,
                    len: 1,
                    ..base_phys
                },
                HcMemStatus::InvalidAddress,
            ),
            (
                MemOpRequest {
                    target_addr: IDENTITY_MAP_LIMIT - 1,
                    len: 2,
                    ..base_phys
                },
                HcMemStatus::InvalidAddress,
            ),
            (
                MemOpRequest {
                    target_addr: IDENTITY_MAP_LIMIT - 0x800,
                    len: 0x1000,
                    ..base_phys
                },
                HcMemStatus::InvalidAddress,
            ),
            (
                MemOpRequest {
                    target_addr: 0xFFFF_8000_0000_0000,
                    len: 16,
                    ..base_phys
                },
                HcMemStatus::InvalidAddress,
            ),
            (
                MemOpRequest {
                    target_addr: u64::MAX,
                    len: 1,
                    ..base_phys
                },
                HcMemStatus::InvalidAddress,
            ),
        ];

        // No identity-map override is active and CR3 values are bogus, proving zero walks or
        // architectural register reads occur on invalid requests.
        for &(req, expected_status) in cases {
            assert_eq!(validate_mem_op_request(req), Err(expected_status));
            let expected = MemOpResponse::new(expected_status, 0);
            for bogus_cr3 in [Cr3(0), Cr3(u64::MAX)] {
                // SAFETY: Invalid-request exemption guarantees zero memory or register accesses.
                unsafe {
                    assert_eq!(mem_read_with_slat(bogus_cr3, bogus_cr3, req), expected);
                    assert_eq!(mem_write_with_slat(bogus_cr3, bogus_cr3, req), expected);
                }
            }
            // SAFETY: Invalid-request exemption returns before calling `arch::{guest,slat}_cr3`.
            unsafe {
                assert_eq!(mem_read(req), expected);
                assert_eq!(mem_write(req), expected);
            }
        }

        // Valid boundary edge cases pass validation.
        assert_eq!(validate_mem_op_request(base_virt), Ok(()));
        assert_eq!(validate_mem_op_request(base_phys), Ok(()));
        assert_eq!(
            validate_mem_op_request(MemOpRequest {
                target_addr: 0x0000_7FFF_FFFF_F000,
                buf_va: 0xFFFF_FFFF_FFFF_F000,
                len: 0x1000,
                ..base_virt
            }),
            Ok(())
        );
        assert_eq!(
            validate_mem_op_request(MemOpRequest {
                target_addr: IDENTITY_MAP_LIMIT - MAX_MEM_OP_LEN,
                buf_va: 0x0000_0000_0001_0000,
                len: MAX_MEM_OP_LEN,
                ..base_phys
            }),
            Ok(())
        );

        #[cfg(not(miri))]
        {
            let read_fn: unsafe fn(MemOpRequest) -> MemOpResponse = mem_read;
            let write_fn: unsafe fn(MemOpRequest) -> MemOpResponse = mem_write;
            assert!(!core::hint::black_box(read_fn as *const ()).is_null());
            assert!(!core::hint::black_box(write_fn as *const ()).is_null());
        }
    }

    #[test]
    fn mem_op_with_slat_2d_paging_virtual_read_and_write_across_page_boundaries() {
        let mut world = TestWorld::new(192);
        let slat_root = world.new_slat_root();
        let slat_cr3 = TestWorld::slat_cr3(slat_root, 0x01e);

        let (target_root_gpa, _) = world.new_guest_root(slat_root);
        let (caller_root_gpa, _) = world.new_guest_root(slat_root);
        let target_cr3 = TestWorld::guest_cr3(target_root_gpa, 0x018);
        let caller_cr3 = TestWorld::guest_cr3(caller_root_gpa, 0x008);

        // Allocate 16 discontiguous target and caller pages (64 KiB = MAX_MEM_OP_LEN), plus
        // poisoned pages at low numeric GPA indices so GPA-as-HPA bugs would corrupt verification.
        let mut target_hpas = Vec::new();
        let mut caller_hpas = Vec::new();
        let mut target_poison_pages = Vec::new();
        let mut caller_poison_pages = Vec::new();

        let target_va_base = make_va(0x140, 0x22, 0x33, 0x10, 0) as u64;
        let caller_va_base = make_va(0x012, 0x04, 0x05, 0x20, 0) as u64;

        for i in 0..16usize {
            let t_poison = world.alloc_page();
            let c_poison = world.alloc_page();
            let t_hpa = world.alloc_page();
            let c_hpa = world.alloc_page();
            world.ram.fill_page(t_poison, 0xee);
            world.ram.fill_page(c_poison, 0xdd);
            world.ram.fill_page(t_hpa, 0xaa);
            world.ram.fill_page(c_hpa, 0xbb);

            let t_gpa = t_poison * PAGE_SIZE;
            let c_gpa = c_poison * PAGE_SIZE;
            world.map_slat_4k(slat_root, t_gpa, (t_hpa * PAGE_SIZE) as u64, 0x7);
            world.map_slat_4k(slat_root, c_gpa, (c_hpa * PAGE_SIZE) as u64, 0x7);
            world.map_guest_4k(
                slat_root,
                target_root_gpa,
                (target_va_base as usize) + i * PAGE_SIZE,
                t_gpa as u64,
                0x3,
            );
            world.map_guest_4k(
                slat_root,
                caller_root_gpa,
                (caller_va_base as usize) + i * PAGE_SIZE,
                c_gpa as u64,
                0x3,
            );

            target_hpas.push(t_hpa);
            caller_hpas.push(c_hpa);
            target_poison_pages.push(t_poison);
            caller_poison_pages.push(c_poison);
        }

        // Helper to write/read contiguous bytes across our mapped page list.
        let write_pages = |ram: &AlignedRam, pages: &[usize], start_off: usize, data: &[u8]| {
            let mut pos = 0usize;
            let mut off = start_off;
            while pos < data.len() {
                let page_idx = off / PAGE_SIZE;
                let in_page = off % PAGE_SIZE;
                let n = (data.len() - pos).min(PAGE_SIZE - in_page);
                ram.write_bytes(pages[page_idx] * PAGE_SIZE + in_page, &data[pos..pos + n]);
                pos += n;
                off += n;
            }
        };
        let read_pages = |ram: &AlignedRam, pages: &[usize], start_off: usize, len: usize| {
            let mut out = Vec::with_capacity(len);
            let mut off = start_off;
            while out.len() < len {
                let page_idx = off / PAGE_SIZE;
                let in_page = off % PAGE_SIZE;
                let n = (len - out.len()).min(PAGE_SIZE - in_page);
                out.extend_from_slice(&ram.read_vec(pages[page_idx] * PAGE_SIZE + in_page, n));
                off += n;
            }
            out
        };

        // 1. Unaligned mid-page-boundary read across 4 target pages & 4 caller pages.
        let read_target_off = 0xE13usize;
        let read_buf_off = 0x7A9usize;
        let read_len = 3 * PAGE_SIZE + 0x456;
        let expected_read = pattern_bytes(read_len, 17);
        write_pages(&world.ram, &target_hpas, read_target_off, &expected_read);

        let read_req = MemOpRequest {
            target_cr3: target_cr3.raw(),
            target_addr: target_va_base + read_target_off as u64,
            buf_va: caller_va_base + read_buf_off as u64,
            len: read_len as u64,
            flags: 0,
        };
        let resp = world.with_mapped(|| {
            // SAFETY: All guest/SLAT tables and data pages live inside `world.ram`.
            unsafe { mem_read_with_slat(caller_cr3, slat_cr3, read_req) }
        });
        assert_eq!(resp, MemOpResponse::new(HcMemStatus::Ok, read_len as u32));
        assert_eq!(
            read_pages(&world.ram, &caller_hpas, read_buf_off, read_len),
            expected_read
        );
        // Untouched bytes immediately before and after the caller buffer must keep sentinel 0xbb.
        assert_eq!(
            read_pages(&world.ram, &caller_hpas, read_buf_off - 1, 1),
            vec![0xbb]
        );
        assert_eq!(
            read_pages(&world.ram, &caller_hpas, read_buf_off + read_len, 1),
            vec![0xbb]
        );

        // 2. Unaligned mid-page-boundary write across distinct page boundaries.
        let write_target_off = 0x555usize;
        let write_buf_off = 0xF01usize;
        let write_len = 2 * PAGE_SIZE + 0x9AB;
        let expected_write = pattern_bytes(write_len, 113);
        write_pages(&world.ram, &caller_hpas, write_buf_off, &expected_write);

        let write_req = MemOpRequest {
            target_cr3: target_cr3.raw(),
            target_addr: target_va_base + write_target_off as u64,
            buf_va: caller_va_base + write_buf_off as u64,
            len: write_len as u64,
            flags: 0,
        };
        let resp = world.with_mapped(|| {
            // SAFETY: All guest/SLAT tables and data pages live inside `world.ram`.
            unsafe { mem_write_with_slat(caller_cr3, slat_cr3, write_req) }
        });
        assert_eq!(resp, MemOpResponse::new(HcMemStatus::Ok, write_len as u32));
        assert_eq!(
            read_pages(&world.ram, &target_hpas, write_target_off, write_len),
            expected_write
        );
        assert_eq!(
            read_pages(&world.ram, &target_hpas, write_target_off - 1, 1),
            vec![0xaa]
        );

        // 3. Full MAX_MEM_OP_LEN (64 KiB) read and write.
        let full_read_data = pattern_bytes(MAX_MEM_OP_LEN as usize, 211);
        write_pages(&world.ram, &target_hpas, 0, &full_read_data);
        let full_read_req = MemOpRequest {
            target_cr3: target_cr3.raw(),
            target_addr: target_va_base,
            buf_va: caller_va_base,
            len: MAX_MEM_OP_LEN,
            flags: 0,
        };
        let resp = world.with_mapped(|| {
            // SAFETY: All 16 target and 16 caller pages live inside `world.ram`.
            unsafe { mem_read_with_slat(caller_cr3, slat_cr3, full_read_req) }
        });
        assert_eq!(
            resp,
            MemOpResponse::new(HcMemStatus::Ok, MAX_MEM_OP_LEN as u32)
        );
        assert_eq!(
            read_pages(&world.ram, &caller_hpas, 0, MAX_MEM_OP_LEN as usize),
            full_read_data
        );

        let full_write_data = pattern_bytes(MAX_MEM_OP_LEN as usize, 73);
        write_pages(&world.ram, &caller_hpas, 0, &full_write_data);
        let resp = world.with_mapped(|| {
            // SAFETY: All 16 target and 16 caller pages live inside `world.ram`.
            unsafe { mem_write_with_slat(caller_cr3, slat_cr3, full_read_req) }
        });
        assert_eq!(
            resp,
            MemOpResponse::new(HcMemStatus::Ok, MAX_MEM_OP_LEN as u32)
        );
        assert_eq!(
            read_pages(&world.ram, &target_hpas, 0, MAX_MEM_OP_LEN as usize),
            full_write_data
        );

        // 4. Exact canonical top-of-high-half (`0xFFFF_FFFF_FFFF_F800..=u64::MAX`) and
        //    top-of-low-half (`0x0000_7FFF_FFFF_F800..=0x0000_7FFF_FFFF_FFFF`) copy with no wrap.
        let top_high_va = 0xFFFF_FFFF_FFFF_F800u64;
        let top_low_va = 0x0000_7FFF_FFFF_F800u64;
        let top_t_hpa = world.alloc_page();
        let top_c_hpa = world.alloc_page();
        let top_t_gpa = 0x0200_0000usize;
        let top_c_gpa = 0x0200_1000usize;
        world.map_slat_4k(slat_root, top_t_gpa, (top_t_hpa * PAGE_SIZE) as u64, 0x7);
        world.map_slat_4k(slat_root, top_c_gpa, (top_c_hpa * PAGE_SIZE) as u64, 0x7);
        world.map_guest_4k(
            slat_root,
            target_root_gpa,
            top_high_va as usize,
            top_t_gpa as u64,
            0x3,
        );
        world.map_guest_4k(
            slat_root,
            caller_root_gpa,
            top_low_va as usize,
            top_c_gpa as u64,
            0x3,
        );
        let edge_payload = pattern_bytes(0x800, 99);
        world
            .ram
            .write_bytes(top_t_hpa * PAGE_SIZE + 0x800, &edge_payload);
        let edge_req = MemOpRequest {
            target_cr3: target_cr3.raw(),
            target_addr: top_high_va,
            buf_va: top_low_va,
            len: 0x800,
            flags: 0,
        };
        let resp = world.with_mapped(|| {
            // SAFETY: Both edge pages are mapped inside `world.ram`.
            unsafe { mem_read_with_slat(caller_cr3, slat_cr3, edge_req) }
        });
        assert_eq!(resp, MemOpResponse::new(HcMemStatus::Ok, 0x800));
        assert_eq!(
            world.ram.read_vec(top_c_hpa * PAGE_SIZE + 0x800, 0x800),
            edge_payload
        );

        // 5. Intra-page overlap (`target_cr3 == caller_cr3`, overlapping range) uses `ptr::copy`.
        let overlap_init = pattern_bytes(48, 5);
        world.ram.write_bytes(top_c_hpa * PAGE_SIZE, &overlap_init);
        let overlap_req = MemOpRequest {
            target_cr3: caller_cr3.raw(),
            target_addr: top_low_va - 0x800,
            buf_va: top_low_va - 0x800 + 3,
            len: 32,
            flags: 0,
        };
        let resp = world.with_mapped(|| {
            // SAFETY: Single mapped page inside `world.ram`; `core::ptr::copy` permits overlap.
            unsafe { mem_read_with_slat(caller_cr3, slat_cr3, overlap_req) }
        });
        assert_eq!(resp, MemOpResponse::new(HcMemStatus::Ok, 32));
        assert_eq!(
            world.ram.read_vec(top_c_hpa * PAGE_SIZE + 3, 32),
            overlap_init[..32]
        );

        // 6. Execute-only SLAT leaf (`0x4`) succeeds on Intel EPT and fails on AMD NPT.
        let xo_path = world.map_slat_4k(slat_root, top_t_gpa, (top_t_hpa * PAGE_SIZE) as u64, 0x4);
        let xo_req = MemOpRequest {
            target_cr3: target_cr3.raw(),
            target_addr: top_high_va,
            buf_va: top_low_va,
            len: 16,
            flags: 0,
        };
        let xo_resp = world.with_mapped(|| {
            // SAFETY: Tables and pages live inside `world.ram`.
            unsafe { mem_read_with_slat(caller_cr3, slat_cr3, xo_req) }
        });
        if cfg!(feature = "intel") {
            assert_eq!(xo_resp, MemOpResponse::new(HcMemStatus::Ok, 16));
        } else {
            assert_eq!(
                xo_resp,
                MemOpResponse::new(HcMemStatus::TargetTranslationFailed, 0)
            );
        }
        world.ram.set_entry(
            xo_path[3].0,
            xo_path[3].1,
            (top_t_hpa * PAGE_SIZE) as u64 | 0x7,
        );

        // 7. 2 MiB guest large page backed by discontiguous 4 KiB SLAT leaves: cross-4 KiB read
        //    succeeds and removing sub-page 1 from SLAT returns the exact 0x100 prefix.
        let va_2m = make_va(0x145, 0x01, 0x02, 0x00, 0) as u64;
        let gpa_2m = 0x0220_0000usize;
        let hpa_2m_0 = world.alloc_page();
        let hpa_2m_1 = world.alloc_page();
        world.map_guest_2m(
            slat_root,
            target_root_gpa,
            va_2m as usize,
            gpa_2m as u64,
            0x3,
        );
        world.map_slat_4k(slat_root, gpa_2m, (hpa_2m_0 * PAGE_SIZE) as u64, 0x7);
        let slat_2m_1 = world.map_slat_4k(
            slat_root,
            gpa_2m + PAGE_SIZE,
            (hpa_2m_1 * PAGE_SIZE) as u64,
            0x7,
        );
        let payload_2m = pattern_bytes(0x200, 61);
        world
            .ram
            .write_bytes(hpa_2m_0 * PAGE_SIZE + 0xF00, &payload_2m[..0x100]);
        world
            .ram
            .write_bytes(hpa_2m_1 * PAGE_SIZE, &payload_2m[0x100..]);
        let req_2m = MemOpRequest {
            target_cr3: target_cr3.raw(),
            target_addr: va_2m + 0xF00,
            buf_va: caller_va_base,
            len: 0x200,
            flags: 0,
        };
        let resp_2m = world.with_mapped(|| {
            // SAFETY: Guest 2 MiB PDE and both 4 KiB SLAT sub-pages live inside `world.ram`.
            unsafe { mem_read_with_slat(caller_cr3, slat_cr3, req_2m) }
        });
        assert_eq!(resp_2m, MemOpResponse::new(HcMemStatus::Ok, 0x200));
        assert_eq!(
            world.ram.read_vec(caller_hpas[0] * PAGE_SIZE, 0x200),
            payload_2m
        );

        world.ram.set_entry(slat_2m_1[3].0, slat_2m_1[3].1, 0);
        world.ram.fill_page(caller_hpas[0], 0x44);
        let resp_2m_partial = world.with_mapped(|| {
            // SAFETY: Sub-page 0 is mapped; sub-page 1 is unmapped in SLAT.
            unsafe { mem_read_with_slat(caller_cr3, slat_cr3, req_2m) }
        });
        assert_eq!(
            resp_2m_partial,
            MemOpResponse::new(HcMemStatus::TargetTranslationFailed, 0x100)
        );
        assert_eq!(
            world.ram.read_vec(caller_hpas[0] * PAGE_SIZE, 0x100),
            payload_2m[..0x100]
        );
        assert_eq!(
            world
                .ram
                .read_vec(caller_hpas[0] * PAGE_SIZE + 0x100, 0x100),
            vec![0x44; 0x100]
        );

        // All poisoned GPA-numbered HPA pages must remain completely untouched.
        for &p in &target_poison_pages {
            assert!(
                world
                    .ram
                    .read_vec(p * PAGE_SIZE, PAGE_SIZE)
                    .iter()
                    .all(|&b| b == 0xee)
            );
        }
        for &p in &caller_poison_pages {
            assert!(
                world
                    .ram
                    .read_vec(p * PAGE_SIZE, PAGE_SIZE)
                    .iter()
                    .all(|&b| b == 0xdd)
            );
        }
    }

    #[test]
    fn mem_op_with_slat_physical_mode_read_and_write_across_page_boundaries() {
        let mut world = TestWorld::new(64);
        let slat_root = world.new_slat_root();
        let slat_cr3 = TestWorld::slat_cr3(slat_root, 0x01e);
        let (caller_root_gpa, _) = world.new_guest_root(slat_root);
        let caller_cr3 = TestWorld::guest_cr3(caller_root_gpa, 0x018);

        let target_gpa_base = 0x0040_0000usize;
        let caller_va_base = make_va(0x007, 0x11, 0x22, 0x30, 0) as u64;

        let mut target_hpas = Vec::new();
        let mut caller_hpas = Vec::new();
        for i in 0..4usize {
            let t_hpa = world.alloc_page();
            let c_hpa = world.alloc_page();
            world.ram.fill_page(t_hpa, 0x22);
            world.ram.fill_page(c_hpa, 0x33);

            world.map_slat_4k(
                slat_root,
                target_gpa_base + i * PAGE_SIZE,
                (t_hpa * PAGE_SIZE) as u64,
                0x7,
            );
            let c_gpa = 0x0080_0000 + i * PAGE_SIZE;
            world.map_slat_4k(slat_root, c_gpa, (c_hpa * PAGE_SIZE) as u64, 0x7);
            world.map_guest_4k(
                slat_root,
                caller_root_gpa,
                (caller_va_base as usize) + i * PAGE_SIZE,
                c_gpa as u64,
                0x3,
            );

            target_hpas.push(t_hpa);
            caller_hpas.push(c_hpa);
        }

        // Write pattern across target physical pages 0..3 starting at offset 0xE50.
        let payload = pattern_bytes(2 * PAGE_SIZE + 0x333, 41);
        {
            let mut pos = 0usize;
            let mut off = 0xE50usize;
            while pos < payload.len() {
                let p = off / PAGE_SIZE;
                let in_p = off % PAGE_SIZE;
                let n = (payload.len() - pos).min(PAGE_SIZE - in_p);
                world
                    .ram
                    .write_bytes(target_hpas[p] * PAGE_SIZE + in_p, &payload[pos..pos + n]);
                pos += n;
                off += n;
            }
        }

        // Physical read with bogus target_cr3 (must be ignored in physical mode).
        let phys_read_req = MemOpRequest {
            target_cr3: 0xDEAD_BEEF_CAFE_0000,
            target_addr: (target_gpa_base + 0xE50) as u64,
            buf_va: caller_va_base + 0x610,
            len: payload.len() as u64,
            flags: MEM_OP_FLAG_PHYSICAL,
        };
        let resp = world.with_mapped(|| {
            // SAFETY: SLAT, caller guest tables, and data pages live inside `world.ram`.
            unsafe { mem_read_with_slat(caller_cr3, slat_cr3, phys_read_req) }
        });
        assert_eq!(
            resp,
            MemOpResponse::new(HcMemStatus::Ok, payload.len() as u32)
        );
        let mut read_back = Vec::new();
        {
            let mut off = 0x610usize;
            while read_back.len() < payload.len() {
                let p = off / PAGE_SIZE;
                let in_p = off % PAGE_SIZE;
                let n = (payload.len() - read_back.len()).min(PAGE_SIZE - in_p);
                read_back
                    .extend_from_slice(&world.ram.read_vec(caller_hpas[p] * PAGE_SIZE + in_p, n));
                off += n;
            }
        }
        assert_eq!(read_back, payload);

        // Physical write back to a different GPA offset (0x120) with `target_cr3 = 0`.
        let write_payload = pattern_bytes(PAGE_SIZE + 0x444, 157);
        {
            let mut pos = 0usize;
            let mut off = 0xD00usize;
            while pos < write_payload.len() {
                let p = off / PAGE_SIZE;
                let in_p = off % PAGE_SIZE;
                let n = (write_payload.len() - pos).min(PAGE_SIZE - in_p);
                world.ram.write_bytes(
                    caller_hpas[p] * PAGE_SIZE + in_p,
                    &write_payload[pos..pos + n],
                );
                pos += n;
                off += n;
            }
        }
        let phys_write_req = MemOpRequest {
            target_cr3: 0,
            target_addr: (target_gpa_base + 0x120) as u64,
            buf_va: caller_va_base + 0xD00,
            len: write_payload.len() as u64,
            flags: MEM_OP_FLAG_PHYSICAL,
        };
        let resp = world.with_mapped(|| {
            // SAFETY: SLAT, caller guest tables, and data pages live inside `world.ram`.
            unsafe { mem_write_with_slat(caller_cr3, slat_cr3, phys_write_req) }
        });
        assert_eq!(
            resp,
            MemOpResponse::new(HcMemStatus::Ok, write_payload.len() as u32)
        );
        let mut written = Vec::new();
        {
            let mut off = 0x120usize;
            while written.len() < write_payload.len() {
                let p = off / PAGE_SIZE;
                let in_p = off % PAGE_SIZE;
                let n = (write_payload.len() - written.len()).min(PAGE_SIZE - in_p);
                written
                    .extend_from_slice(&world.ram.read_vec(target_hpas[p] * PAGE_SIZE + in_p, n));
                off += n;
            }
        }
        assert_eq!(written, write_payload);

        // GPA 0 mapped to a non-zero HPA succeeds; GPA mapped to HPA 0 sentinel fails cleanly.
        let gpa0_hpa = world.alloc_page();
        world
            .ram
            .write_bytes(gpa0_hpa * PAGE_SIZE, &[0x10, 0x20, 0x30, 0x40]);
        world.map_slat_4k(slat_root, 0, (gpa0_hpa * PAGE_SIZE) as u64, 0x7);
        let gpa0_req = MemOpRequest {
            target_cr3: 0,
            target_addr: 0,
            buf_va: caller_va_base,
            len: 4,
            flags: MEM_OP_FLAG_PHYSICAL,
        };
        let resp = world.with_mapped(|| {
            // SAFETY: GPA 0 maps to live `gpa0_hpa` inside `world.ram`.
            unsafe { mem_read_with_slat(caller_cr3, slat_cr3, gpa0_req) }
        });
        assert_eq!(resp, MemOpResponse::new(HcMemStatus::Ok, 4));
        assert_eq!(
            world.ram.read_vec(caller_hpas[0] * PAGE_SIZE, 4),
            vec![0x10, 0x20, 0x30, 0x40]
        );

        let hpa0_gpa = 0x0050_0000usize;
        world.map_slat_4k(slat_root, hpa0_gpa, 0, 0x7);
        let hpa0_req = MemOpRequest {
            target_cr3: 0,
            target_addr: hpa0_gpa as u64,
            buf_va: caller_va_base,
            len: 4,
            flags: MEM_OP_FLAG_PHYSICAL,
        };
        let resp = world.with_mapped(|| {
            // SAFETY: HPA 0 sentinel aborts before dereference.
            unsafe { mem_read_with_slat(caller_cr3, slat_cr3, hpa0_req) }
        });
        assert_eq!(
            resp,
            MemOpResponse::new(HcMemStatus::TargetTranslationFailed, 0)
        );
    }

    #[test]
    fn mem_op_with_slat_mid_transfer_missing_page_returns_exact_prefix_count() {
        let mut world = TestWorld::new(96);
        let slat_root = world.new_slat_root();
        let slat_cr3 = TestWorld::slat_cr3(slat_root, 0x01e);
        let (target_root_gpa, _) = world.new_guest_root(slat_root);
        let (caller_root_gpa, _) = world.new_guest_root(slat_root);
        let target_cr3 = TestWorld::guest_cr3(target_root_gpa, 0x018);
        let caller_cr3 = TestWorld::guest_cr3(caller_root_gpa, 0x008);

        let target_va_base = make_va(0x105, 0x10, 0x20, 0x00, 0) as u64;
        let caller_va_base = make_va(0x005, 0x10, 0x20, 0x00, 0) as u64;

        let mut target_hpas = Vec::new();
        let mut caller_hpas = Vec::new();
        let mut target_guest_ptes = Vec::new();
        let mut target_slat_ptes = Vec::new();
        let mut caller_guest_ptes = Vec::new();
        let mut caller_slat_ptes = Vec::new();

        for i in 0..3usize {
            let t_hpa = world.alloc_page();
            let c_hpa = world.alloc_page();
            let t_gpa = 0x0100_0000 + i * PAGE_SIZE;
            let c_gpa = 0x0110_0000 + i * PAGE_SIZE;

            let t_slat = world.map_slat_4k(slat_root, t_gpa, (t_hpa * PAGE_SIZE) as u64, 0x7);
            let c_slat = world.map_slat_4k(slat_root, c_gpa, (c_hpa * PAGE_SIZE) as u64, 0x7);
            let t_guest = world.map_guest_4k(
                slat_root,
                target_root_gpa,
                (target_va_base as usize) + i * PAGE_SIZE,
                t_gpa as u64,
                0x3,
            );
            let c_guest = world.map_guest_4k(
                slat_root,
                caller_root_gpa,
                (caller_va_base as usize) + i * PAGE_SIZE,
                c_gpa as u64,
                0x3,
            );

            target_hpas.push(t_hpa);
            caller_hpas.push(c_hpa);
            target_guest_ptes.push(t_guest[3]);
            target_slat_ptes.push(t_slat[3]);
            caller_guest_ptes.push(c_guest[3]);
            caller_slat_ptes.push(c_slat[3]);
        }

        // Case A & B: Target page 2 missing (first in guest PT, then in SLAT).
        // Start at target_va + 0xC30 (0x3D0 bytes in page 0 + 0x1000 bytes in page 1 = 0x13D0).
        let expected_target_prefix = 0x13D0usize;
        let total_len = 0x2000usize;
        let req = MemOpRequest {
            target_cr3: target_cr3.raw(),
            target_addr: target_va_base + 0xC30,
            buf_va: caller_va_base + 0x500,
            len: total_len as u64,
            flags: 0,
        };

        for fault_slot in [target_guest_ptes[2], target_slat_ptes[2]] {
            let saved = world.ram.get_entry(fault_slot.0, fault_slot.1);
            world.ram.set_entry(fault_slot.0, fault_slot.1, 0);

            // Virtual Read: exact prefix copied into caller pages, remainder stays 0xCC.
            let src_data = pattern_bytes(expected_target_prefix, 31);
            world
                .ram
                .write_bytes(target_hpas[0] * PAGE_SIZE + 0xC30, &src_data[..0x3D0]);
            world
                .ram
                .write_bytes(target_hpas[1] * PAGE_SIZE, &src_data[0x3D0..]);
            for &p in &caller_hpas {
                world.ram.fill_page(p, 0xCC);
            }

            let resp_r = world.with_mapped(|| {
                // SAFETY: Remaining tables and mapped pages live inside `world.ram`.
                unsafe { mem_read_with_slat(caller_cr3, slat_cr3, req) }
            });
            assert_eq!(
                resp_r,
                MemOpResponse::new(
                    HcMemStatus::TargetTranslationFailed,
                    expected_target_prefix as u32
                )
            );
            let mut got = Vec::new();
            got.extend_from_slice(
                &world
                    .ram
                    .read_vec(caller_hpas[0] * PAGE_SIZE + 0x500, 0xB00),
            );
            got.extend_from_slice(&world.ram.read_vec(caller_hpas[1] * PAGE_SIZE, 0x8D0));
            assert_eq!(got, src_data);
            // Trailing byte in caller page 1 immediately after copied prefix must remain 0xCC.
            assert_eq!(
                world.ram.read_vec(caller_hpas[1] * PAGE_SIZE + 0x8D0, 16),
                vec![0xCC; 16]
            );

            // Virtual Write: exact prefix written into target pages 0..1, page 2 untouched (0xAA).
            let write_data = pattern_bytes(expected_target_prefix, 89);
            world
                .ram
                .write_bytes(caller_hpas[0] * PAGE_SIZE + 0x500, &write_data[..0xB00]);
            world
                .ram
                .write_bytes(caller_hpas[1] * PAGE_SIZE, &write_data[0xB00..]);
            for &p in &target_hpas {
                world.ram.fill_page(p, 0xAA);
            }

            let resp_w = world.with_mapped(|| {
                // SAFETY: Remaining tables and mapped pages live inside `world.ram`.
                unsafe { mem_write_with_slat(caller_cr3, slat_cr3, req) }
            });
            assert_eq!(
                resp_w,
                MemOpResponse::new(
                    HcMemStatus::TargetTranslationFailed,
                    expected_target_prefix as u32
                )
            );
            let mut written = Vec::new();
            written.extend_from_slice(
                &world
                    .ram
                    .read_vec(target_hpas[0] * PAGE_SIZE + 0xC30, 0x3D0),
            );
            written.extend_from_slice(&world.ram.read_vec(target_hpas[1] * PAGE_SIZE, 0x1000));
            assert_eq!(written, write_data);
            assert!(
                world
                    .ram
                    .read_vec(target_hpas[2] * PAGE_SIZE, PAGE_SIZE)
                    .iter()
                    .all(|&b| b == 0xAA)
            );

            world.ram.set_entry(fault_slot.0, fault_slot.1, saved);
        }

        // Case C: Physical mode missing page 1 in SLAT -> exact prefix `0x3D0`.
        {
            let saved = world
                .ram
                .get_entry(target_slat_ptes[1].0, target_slat_ptes[1].1);
            world
                .ram
                .set_entry(target_slat_ptes[1].0, target_slat_ptes[1].1, 0);

            let phys_prefix = 0x3D0usize;
            let phys_src = pattern_bytes(phys_prefix, 53);
            world
                .ram
                .write_bytes(target_hpas[0] * PAGE_SIZE + 0xC30, &phys_src);
            for &p in &caller_hpas {
                world.ram.fill_page(p, 0x77);
            }

            let phys_req = MemOpRequest {
                target_cr3: 0,
                target_addr: 0x0100_0000 + 0xC30,
                buf_va: caller_va_base + 0x500,
                len: 0x1000,
                flags: MEM_OP_FLAG_PHYSICAL,
            };
            let resp = world.with_mapped(|| {
                // SAFETY: Remaining SLAT and caller tables live inside `world.ram`.
                unsafe { mem_read_with_slat(caller_cr3, slat_cr3, phys_req) }
            });
            assert_eq!(
                resp,
                MemOpResponse::new(HcMemStatus::TargetTranslationFailed, phys_prefix as u32)
            );
            assert_eq!(
                world
                    .ram
                    .read_vec(caller_hpas[0] * PAGE_SIZE + 0x500, phys_prefix),
                phys_src
            );
            assert_eq!(
                world
                    .ram
                    .read_vec(caller_hpas[0] * PAGE_SIZE + 0x500 + phys_prefix, 16),
                vec![0x77; 16]
            );

            world
                .ram
                .set_entry(target_slat_ptes[1].0, target_slat_ptes[1].1, saved);
        }

        // Case D: Caller buffer missing page 1 (first in guest PT, then in SLAT).
        // Buffer starts at caller_va + 0x500 -> page 0 has exactly 0xB00 bytes (crossing target's
        // page 0->1 seam at 0x3D0 and copying 0x730 into target page 1 before hitting caller page 1).
        let expected_buf_prefix = 0xB00usize;
        for fault_slot in [caller_guest_ptes[1], caller_slat_ptes[1]] {
            let saved = world.ram.get_entry(fault_slot.0, fault_slot.1);
            world.ram.set_entry(fault_slot.0, fault_slot.1, 0);

            let src_data = pattern_bytes(expected_buf_prefix, 149);
            world
                .ram
                .write_bytes(target_hpas[0] * PAGE_SIZE + 0xC30, &src_data[..0x3D0]);
            world
                .ram
                .write_bytes(target_hpas[1] * PAGE_SIZE, &src_data[0x3D0..]);
            for &p in &caller_hpas {
                world.ram.fill_page(p, 0xEE);
            }

            let resp_r = world.with_mapped(|| {
                // SAFETY: Remaining tables and mapped pages live inside `world.ram`.
                unsafe { mem_read_with_slat(caller_cr3, slat_cr3, req) }
            });
            assert_eq!(
                resp_r,
                MemOpResponse::new(
                    HcMemStatus::BufferTranslationFailed,
                    expected_buf_prefix as u32
                )
            );
            assert_eq!(
                world
                    .ram
                    .read_vec(caller_hpas[0] * PAGE_SIZE + 0x500, expected_buf_prefix),
                src_data
            );
            assert!(
                world
                    .ram
                    .read_vec(caller_hpas[1] * PAGE_SIZE, PAGE_SIZE)
                    .iter()
                    .all(|&b| b == 0xEE)
            );

            let write_data = pattern_bytes(expected_buf_prefix, 193);
            world
                .ram
                .write_bytes(caller_hpas[0] * PAGE_SIZE + 0x500, &write_data);
            for &p in &target_hpas {
                world.ram.fill_page(p, 0x99);
            }

            let resp_w = world.with_mapped(|| {
                // SAFETY: Remaining tables and mapped pages live inside `world.ram`.
                unsafe { mem_write_with_slat(caller_cr3, slat_cr3, req) }
            });
            assert_eq!(
                resp_w,
                MemOpResponse::new(
                    HcMemStatus::BufferTranslationFailed,
                    expected_buf_prefix as u32
                )
            );
            let mut written = Vec::new();
            written.extend_from_slice(
                &world
                    .ram
                    .read_vec(target_hpas[0] * PAGE_SIZE + 0xC30, 0x3D0),
            );
            written.extend_from_slice(&world.ram.read_vec(target_hpas[1] * PAGE_SIZE, 0x730));
            assert_eq!(written, write_data);
            assert_eq!(
                world.ram.read_vec(target_hpas[1] * PAGE_SIZE + 0x730, 16),
                vec![0x99; 16]
            );

            world.ram.set_entry(fault_slot.0, fault_slot.1, saved);
        }
    }

    #[test]
    fn mem_op_with_slat_rejects_intermediate_and_leaf_hpa_at_or_above_512_gib() {
        let mut world = TestWorld::new(96);
        let slat_root = world.new_slat_root();
        let slat_cr3 = TestWorld::slat_cr3(slat_root, 0x01e);
        let (target_root_gpa, _) = world.new_guest_root(slat_root);
        let (caller_root_gpa, _) = world.new_guest_root(slat_root);
        let target_cr3 = TestWorld::guest_cr3(target_root_gpa, 0x018);
        let caller_cr3 = TestWorld::guest_cr3(caller_root_gpa, 0x008);

        let target_va = make_va(0x110, 0x12, 0x34, 0x00, 0) as u64;
        let caller_va = make_va(0x010, 0x12, 0x34, 0x00, 0) as u64;

        let t_hpa0 = world.alloc_page();
        let t_hpa1 = world.alloc_page();
        let c_hpa0 = world.alloc_page();
        let c_hpa1 = world.alloc_page();
        let t_gpa0 = 0x0300_0000usize;
        let t_gpa1 = 0x0300_1000usize;
        let c_gpa0 = 0x0310_0000usize;
        let c_gpa1 = 0x0310_1000usize;

        let t_slat0 = world.map_slat_4k(slat_root, t_gpa0, (t_hpa0 * PAGE_SIZE) as u64, 0x7);
        let t_slat1 = world.map_slat_4k(slat_root, t_gpa1, (t_hpa1 * PAGE_SIZE) as u64, 0x7);
        let c_slat0 = world.map_slat_4k(slat_root, c_gpa0, (c_hpa0 * PAGE_SIZE) as u64, 0x7);
        let c_slat1 = world.map_slat_4k(slat_root, c_gpa1, (c_hpa1 * PAGE_SIZE) as u64, 0x7);

        let t_guest0 = world.map_guest_4k(
            slat_root,
            target_root_gpa,
            target_va as usize,
            t_gpa0 as u64,
            0x3,
        );
        let _t_guest1 = world.map_guest_4k(
            slat_root,
            target_root_gpa,
            (target_va as usize) + PAGE_SIZE,
            t_gpa1 as u64,
            0x3,
        );
        let c_guest0 = world.map_guest_4k(
            slat_root,
            caller_root_gpa,
            caller_va as usize,
            c_gpa0 as u64,
            0x3,
        );
        let _c_guest1 = world.map_guest_4k(
            slat_root,
            caller_root_gpa,
            (caller_va as usize) + PAGE_SIZE,
            c_gpa1 as u64,
            0x3,
        );

        // Place valid-looking entries in reserved HPA page 0 to prove `map_hpa_table_bounded`
        // rejects HPA 0 before dereferencing rather than silently reading page 0.
        for idx in 0..512 {
            world
                .ram
                .set_entry(0, idx, ((t_hpa0 * PAGE_SIZE) as u64) | 0x7);
        }

        let single_req = MemOpRequest {
            target_cr3: target_cr3.raw(),
            target_addr: target_va,
            buf_va: caller_va,
            len: 32,
            flags: 0,
        };

        // 1. Out-of-bounds `slat_cr3` (>= 512 GiB or 0) must fail without dereferencing.
        for bad_slat in [
            Cr3(0),
            Cr3(IDENTITY_MAP_LIMIT),
            Cr3(IDENTITY_MAP_LIMIT + PAGE_SIZE as u64),
            Cr3(0x0000_FFFF_FFFF_F000),
        ] {
            let resp = world.with_mapped(|| {
                // SAFETY: Bounded SLAT walk rejects out-of-range root HPA before dereference.
                unsafe { mem_read_with_slat(caller_cr3, bad_slat, single_req) }
            });
            assert_eq!(
                resp,
                MemOpResponse::new(HcMemStatus::TargetTranslationFailed, 0)
            );
        }

        // 2. Intermediate SLAT tables (PML4E, PDPTE, PDE) and leaf SLAT PTE pointing to
        //    `IDENTITY_MAP_LIMIT` (512 GiB), above 512 GiB, or PFN 0 must fail cleanly.
        for bad_hpa in [0u64, IDENTITY_MAP_LIMIT, IDENTITY_MAP_LIMIT + 0x1000] {
            for &(table_page, idx) in &t_slat0 {
                let saved = world.ram.get_entry(table_page, idx);
                world.ram.set_entry(table_page, idx, bad_hpa | 0x7);
                let resp = world.with_mapped(|| {
                    // SAFETY: Bounded walk rejects `bad_hpa` before dereference.
                    unsafe { mem_read_with_slat(caller_cr3, slat_cr3, single_req) }
                });
                assert_eq!(
                    resp,
                    MemOpResponse::new(HcMemStatus::TargetTranslationFailed, 0)
                );
                world.ram.set_entry(table_page, idx, saved);
            }

            // Same on caller buffer leaf SLAT entry (target succeeds, buffer rejects).
            let saved = world.ram.get_entry(c_slat0[3].0, c_slat0[3].1);
            world
                .ram
                .set_entry(c_slat0[3].0, c_slat0[3].1, bad_hpa | 0x7);
            let resp = world.with_mapped(|| {
                // SAFETY: Bounded walk rejects `bad_hpa` before dereference.
                unsafe { mem_read_with_slat(caller_cr3, slat_cr3, single_req) }
            });
            assert_eq!(
                resp,
                MemOpResponse::new(HcMemStatus::BufferTranslationFailed, 0)
            );
            world.ram.set_entry(c_slat0[3].0, c_slat0[3].1, saved);
        }

        // 3. Guest intermediate table GPA mapped by SLAT to HPA >= 512 GiB must fail cleanly.
        let guest_table_gpas = [
            target_root_gpa,
            (world.ram.get_entry(t_guest0[0].0, t_guest0[0].1) & MASK_4K_FRAME) as usize,
            (world.ram.get_entry(t_guest0[1].0, t_guest0[1].1) & MASK_4K_FRAME) as usize,
            (world.ram.get_entry(t_guest0[2].0, t_guest0[2].1) & MASK_4K_FRAME) as usize,
        ];
        for table_gpa in guest_table_gpas {
            let va = VirtAddr(table_gpa as u64);
            let pdpt =
                (world.ram.get_entry(slat_root, va.pml4e()) & MASK_4K_FRAME) as usize / PAGE_SIZE;
            let pd = (world.ram.get_entry(pdpt, va.pdpte()) & MASK_4K_FRAME) as usize / PAGE_SIZE;
            let pt = (world.ram.get_entry(pd, va.pde()) & MASK_4K_FRAME) as usize / PAGE_SIZE;
            let saved = world.ram.get_entry(pt, va.pte());
            world.ram.set_entry(pt, va.pte(), IDENTITY_MAP_LIMIT | 0x7);
            let resp = world.with_mapped(|| {
                // SAFETY: Bounded walk rejects guest table HPA >= 512 GiB before dereference.
                unsafe { mem_read_with_slat(caller_cr3, slat_cr3, single_req) }
            });
            assert_eq!(
                resp,
                MemOpResponse::new(HcMemStatus::TargetTranslationFailed, 0)
            );
            world.ram.set_entry(pt, va.pte(), saved);
        }

        // Same for a caller guest intermediate table GPA mapped by SLAT to >= 512 GiB.
        {
            let c_pt_gpa =
                (world.ram.get_entry(c_guest0[2].0, c_guest0[2].1) & MASK_4K_FRAME) as usize;
            let va = VirtAddr(c_pt_gpa as u64);
            let pdpt =
                (world.ram.get_entry(slat_root, va.pml4e()) & MASK_4K_FRAME) as usize / PAGE_SIZE;
            let pd = (world.ram.get_entry(pdpt, va.pdpte()) & MASK_4K_FRAME) as usize / PAGE_SIZE;
            let pt = (world.ram.get_entry(pd, va.pde()) & MASK_4K_FRAME) as usize / PAGE_SIZE;
            let saved = world.ram.get_entry(pt, va.pte());
            world.ram.set_entry(pt, va.pte(), IDENTITY_MAP_LIMIT | 0x7);
            let resp = world.with_mapped(|| {
                // SAFETY: Bounded walk rejects caller table HPA >= 512 GiB before dereference.
                unsafe { mem_read_with_slat(caller_cr3, slat_cr3, single_req) }
            });
            assert_eq!(
                resp,
                MemOpResponse::new(HcMemStatus::BufferTranslationFailed, 0)
            );
            world.ram.set_entry(pt, va.pte(), saved);
        }

        // 4. 2 MiB and 1 GiB SLAT leaves resolving to HPA >= 512 GiB must be rejected.
        let gpa_2m_oob = 0x0400_0000usize;
        let gpa_1g_oob = 0x4000_0000usize;
        world.map_slat_2m(slat_root, gpa_2m_oob, IDENTITY_MAP_LIMIT, 0x7);
        world.map_slat_1g(slat_root, gpa_1g_oob, IDENTITY_MAP_LIMIT, 0x7);
        for gpa in [gpa_2m_oob, gpa_1g_oob] {
            let phys_oob_req = MemOpRequest {
                target_cr3: 0,
                target_addr: gpa as u64,
                buf_va: caller_va,
                len: 16,
                flags: MEM_OP_FLAG_PHYSICAL,
            };
            let resp = world.with_mapped(|| {
                // SAFETY: Bounded SLAT rejects large-page HPA >= 512 GiB before dereference.
                unsafe { mem_read_with_slat(caller_cr3, slat_cr3, phys_oob_req) }
            });
            assert_eq!(
                resp,
                MemOpResponse::new(HcMemStatus::TargetTranslationFailed, 0)
            );
        }

        // 5. Mid-transfer HPA >= 512 GiB on page 1 returns exact page-0 prefix count without
        //    dereferencing page 1 (tested for both target and caller buffer).
        let prefix_len = 0x400usize;
        let payload = pattern_bytes(prefix_len, 223);
        world.ram.write_bytes(t_hpa0 * PAGE_SIZE + 0xC00, &payload);
        world.ram.fill_page(c_hpa0, 0x55);
        world.ram.fill_page(c_hpa1, 0x55);

        let saved_t1 = world.ram.get_entry(t_slat1[3].0, t_slat1[3].1);
        world
            .ram
            .set_entry(t_slat1[3].0, t_slat1[3].1, IDENTITY_MAP_LIMIT | 0x7);
        let two_page_req = MemOpRequest {
            target_cr3: target_cr3.raw(),
            target_addr: target_va + 0xC00,
            buf_va: caller_va + 0xC00,
            len: 0x1000,
            flags: 0,
        };
        let resp = world.with_mapped(|| {
            // SAFETY: Page 0 is mapped in `world.ram`; page 1 rejects HPA >= 512 GiB before access.
            unsafe { mem_read_with_slat(caller_cr3, slat_cr3, two_page_req) }
        });
        assert_eq!(
            resp,
            MemOpResponse::new(HcMemStatus::TargetTranslationFailed, prefix_len as u32)
        );
        assert_eq!(
            world.ram.read_vec(c_hpa0 * PAGE_SIZE + 0xC00, prefix_len),
            payload
        );
        world.ram.set_entry(t_slat1[3].0, t_slat1[3].1, saved_t1);

        let saved_c1 = world.ram.get_entry(c_slat1[3].0, c_slat1[3].1);
        world
            .ram
            .set_entry(c_slat1[3].0, c_slat1[3].1, IDENTITY_MAP_LIMIT | 0x7);
        world.ram.fill_page(c_hpa0, 0x66);
        let resp = world.with_mapped(|| {
            // SAFETY: Page 0 is mapped in `world.ram`; caller page 1 rejects HPA >= 512 GiB.
            unsafe { mem_read_with_slat(caller_cr3, slat_cr3, two_page_req) }
        });
        assert_eq!(
            resp,
            MemOpResponse::new(HcMemStatus::BufferTranslationFailed, prefix_len as u32)
        );
        assert_eq!(
            world.ram.read_vec(c_hpa0 * PAGE_SIZE + 0xC00, prefix_len),
            payload
        );
        world.ram.set_entry(c_slat1[3].0, c_slat1[3].1, saved_c1);
    }

    #[test]
    fn mem_op_guard_rejects_overlapping_heap_and_boot_img_and_allows_clean_ranges() {
        let mut world = TestWorld::new(96);
        let slat_root = world.new_slat_root();
        let slat_cr3 = TestWorld::slat_cr3(slat_root, 0x01e);
        let (target_root_gpa, _) = world.new_guest_root(slat_root);
        let (caller_root_gpa, _) = world.new_guest_root(slat_root);
        let target_cr3 = TestWorld::guest_cr3(target_root_gpa, 0x018);
        let caller_cr3 = TestWorld::guest_cr3(caller_root_gpa, 0x008);

        // Allocate 6 contiguous-index HPA frames:
        // [0] clean_before, [1] heap_page_0, [2] heap_page_1, [3] clean_between,
        // [4] boot_img_page, [5] clean_after.
        let clean_before_hpa = world.alloc_page();
        let heap_hpa0 = world.alloc_page();
        let heap_hpa1 = world.alloc_page();
        let clean_between_hpa = world.alloc_page();
        let boot_img_hpa = world.alloc_page();
        let clean_after_hpa = world.alloc_page();
        let caller_clean_hpa0 = world.alloc_page();
        let caller_clean_hpa1 = world.alloc_page();

        assert_eq!(heap_hpa0, clean_before_hpa + 1);
        assert_eq!(heap_hpa1, heap_hpa0 + 1);
        assert_eq!(clean_between_hpa, heap_hpa1 + 1);
        assert_eq!(boot_img_hpa, clean_between_hpa + 1);
        assert_eq!(clean_after_hpa, boot_img_hpa + 1);

        let guard = PhysMemGuard::from_boot_info(
            &BootInfo {
                heap_range: PhysRange {
                    base: heap_hpa0 * PAGE_SIZE,
                    size: 2 * PAGE_SIZE,
                },
                boot_img: PhysRange {
                    base: boot_img_hpa * PAGE_SIZE,
                    size: PAGE_SIZE,
                },
                ..BootInfo::default()
            },
            None,
        );

        // Identity-mapped GPAs for the 6 frames so upfront physical-mode checks can be tested.
        for page in [
            clean_before_hpa,
            heap_hpa0,
            heap_hpa1,
            clean_between_hpa,
            boot_img_hpa,
            clean_after_hpa,
        ] {
            let addr = page * PAGE_SIZE;
            world.map_slat_4k(slat_root, addr, addr as u64, 0x7);
        }

        // Also map non-identity GPAs pointing to heap_hpa0, boot_img_hpa, and clean pages so
        // per-chunk resolved-HPA checks are exercised independently of the GPA value.
        let alias_clean_gpa = 0x0040_0000usize;
        let alias_heap_gpa = 0x0040_1000usize;
        let alias_boot_img_gpa = 0x0040_2000usize;
        let alias_clean2_gpa = 0x0040_3000usize;
        world.map_slat_4k(
            slat_root,
            alias_clean_gpa,
            (clean_before_hpa * PAGE_SIZE) as u64,
            0x7,
        );
        world.map_slat_4k(
            slat_root,
            alias_heap_gpa,
            (heap_hpa0 * PAGE_SIZE) as u64,
            0x7,
        );
        world.map_slat_4k(
            slat_root,
            alias_boot_img_gpa,
            (boot_img_hpa * PAGE_SIZE) as u64,
            0x7,
        );
        world.map_slat_4k(
            slat_root,
            alias_clean2_gpa,
            (clean_after_hpa * PAGE_SIZE) as u64,
            0x7,
        );

        // Map caller buffer pages: 2 clean pages plus 1 poisoned page mapped to `heap_hpa1`.
        let caller_clean_gpa0 = 0x0050_0000usize;
        let caller_clean_gpa1 = 0x0050_1000usize;
        let caller_heap_gpa = 0x0050_2000usize;
        world.map_slat_4k(
            slat_root,
            caller_clean_gpa0,
            (caller_clean_hpa0 * PAGE_SIZE) as u64,
            0x7,
        );
        world.map_slat_4k(
            slat_root,
            caller_clean_gpa1,
            (caller_clean_hpa1 * PAGE_SIZE) as u64,
            0x7,
        );
        world.map_slat_4k(
            slat_root,
            caller_heap_gpa,
            (heap_hpa1 * PAGE_SIZE) as u64,
            0x7,
        );

        let target_va = make_va(0x120, 0x01, 0x02, 0x10, 0) as u64;
        let caller_va = make_va(0x020, 0x01, 0x02, 0x10, 0) as u64;
        let caller_heap_va = make_va(0x020, 0x01, 0x02, 0x20, 0) as u64;

        // Target virtual layout: page 0 = clean_before, page 1 = heap_hpa0, page 2 = boot_img_hpa,
        // page 3 = clean_after.
        world.map_guest_4k(
            slat_root,
            target_root_gpa,
            target_va as usize,
            alias_clean_gpa as u64,
            0x3,
        );
        world.map_guest_4k(
            slat_root,
            target_root_gpa,
            (target_va as usize) + PAGE_SIZE,
            alias_heap_gpa as u64,
            0x3,
        );
        world.map_guest_4k(
            slat_root,
            target_root_gpa,
            (target_va as usize) + 2 * PAGE_SIZE,
            alias_boot_img_gpa as u64,
            0x3,
        );
        world.map_guest_4k(
            slat_root,
            target_root_gpa,
            (target_va as usize) + 3 * PAGE_SIZE,
            alias_clean2_gpa as u64,
            0x3,
        );

        world.map_guest_4k(
            slat_root,
            caller_root_gpa,
            caller_va as usize,
            caller_clean_gpa0 as u64,
            0x3,
        );
        world.map_guest_4k(
            slat_root,
            caller_root_gpa,
            (caller_va as usize) + PAGE_SIZE,
            caller_clean_gpa1 as u64,
            0x3,
        );
        world.map_guest_4k(
            slat_root,
            caller_root_gpa,
            caller_heap_va as usize,
            caller_heap_gpa as u64,
            0x3,
        );

        // Seed distinct canaries so we can assert zero writes/reads hit protected pages.
        world.ram.fill_page(heap_hpa0, 0xA1);
        world.ram.fill_page(heap_hpa1, 0xA2);
        world.ram.fill_page(boot_img_hpa, 0xB1);
        world.ram.fill_page(caller_clean_hpa0, 0xCC);
        world.ram.fill_page(caller_clean_hpa1, 0xCC);

        // 1. Clean ranges immediately adjacent to heap and boot_img succeed for read & write.
        let clean_payload = pattern_bytes(PAGE_SIZE, 19);
        world
            .ram
            .write_bytes(clean_before_hpa * PAGE_SIZE, &clean_payload);
        let clean_phys_read = MemOpRequest {
            target_cr3: 0,
            target_addr: (clean_before_hpa * PAGE_SIZE) as u64,
            buf_va: caller_va,
            len: PAGE_SIZE as u64,
            flags: MEM_OP_FLAG_PHYSICAL,
        };
        let resp = world.with_mapped(|| {
            // SAFETY: Clean range strictly precedes `heap_range`; all tables live in `world.ram`.
            unsafe { mem_read_with_slat_and_guard(caller_cr3, slat_cr3, clean_phys_read, guard) }
        });
        assert_eq!(resp, MemOpResponse::new(HcMemStatus::Ok, PAGE_SIZE as u32));
        assert_eq!(
            world.ram.read_vec(caller_clean_hpa0 * PAGE_SIZE, PAGE_SIZE),
            clean_payload
        );

        let write_payload = pattern_bytes(256, 77);
        world
            .ram
            .write_bytes(caller_clean_hpa0 * PAGE_SIZE, &write_payload);
        let clean_virt_write = MemOpRequest {
            target_cr3: target_cr3.raw(),
            target_addr: target_va + 3 * PAGE_SIZE as u64,
            buf_va: caller_va,
            len: 256,
            flags: 0,
        };
        let resp = world.with_mapped(|| {
            // SAFETY: Target page 3 maps to `clean_after_hpa`, strictly after `boot_img`.
            unsafe { mem_write_with_slat_and_guard(caller_cr3, slat_cr3, clean_virt_write, guard) }
        });
        assert_eq!(resp, MemOpResponse::new(HcMemStatus::Ok, 256));
        assert_eq!(
            world.ram.read_vec(clean_after_hpa * PAGE_SIZE, 256),
            write_payload
        );

        // 2. Physical mode upfront overlap check: straddling into `heap_range` or `boot_img`
        //    must reject BEFORE the chunk loop with `InvalidAddress` and 0 bytes copied.
        world.ram.fill_page(caller_clean_hpa0, 0x55);
        for straddle_addr in [
            (heap_hpa0 * PAGE_SIZE - 0x400) as u64,
            (heap_hpa0 * PAGE_SIZE) as u64,
            (heap_hpa1 * PAGE_SIZE + 0xF00) as u64,
            (boot_img_hpa * PAGE_SIZE - 1) as u64,
            (boot_img_hpa * PAGE_SIZE) as u64,
        ] {
            let req = MemOpRequest {
                target_cr3: 0,
                target_addr: straddle_addr,
                buf_va: caller_va,
                len: 0x800,
                flags: MEM_OP_FLAG_PHYSICAL,
            };
            let resp_r = world.with_mapped(|| {
                // SAFETY: Upfront guard rejects before dereferencing any memory.
                unsafe { mem_read_with_slat_and_guard(caller_cr3, slat_cr3, req, guard) }
            });
            let resp_w = world.with_mapped(|| {
                // SAFETY: Upfront guard rejects before dereferencing any memory.
                unsafe { mem_write_with_slat_and_guard(caller_cr3, slat_cr3, req, guard) }
            });
            assert_eq!(resp_r, MemOpResponse::new(HcMemStatus::InvalidAddress, 0));
            assert_eq!(resp_w, MemOpResponse::new(HcMemStatus::InvalidAddress, 0));
        }
        // Caller buffer remained untouched (`0x55`) and protected pages kept their canaries.
        assert!(
            world
                .ram
                .read_vec(caller_clean_hpa0 * PAGE_SIZE, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0x55)
        );

        // 3. Non-identity SLAT alias GPA targeting `heap_hpa0` and `boot_img_hpa` is caught per
        //    chunk on the resolved HPA for both read and write.
        for alias_gpa in [alias_heap_gpa as u64, alias_boot_img_gpa as u64] {
            let req = MemOpRequest {
                target_cr3: 0,
                target_addr: alias_gpa,
                buf_va: caller_va,
                len: 64,
                flags: MEM_OP_FLAG_PHYSICAL,
            };
            let resp_r = world.with_mapped(|| {
                // SAFETY: Per-chunk guard rejects resolved protected HPA before copy.
                unsafe { mem_read_with_slat_and_guard(caller_cr3, slat_cr3, req, guard) }
            });
            let resp_w = world.with_mapped(|| {
                // SAFETY: Per-chunk guard rejects resolved protected HPA before copy.
                unsafe { mem_write_with_slat_and_guard(caller_cr3, slat_cr3, req, guard) }
            });
            assert_eq!(resp_r, MemOpResponse::new(HcMemStatus::InvalidAddress, 0));
            assert_eq!(resp_w, MemOpResponse::new(HcMemStatus::InvalidAddress, 0));
        }

        // 4. Virtual mode mid-transfer overlap: page 0 is clean (`0x400` bytes copied), page 1
        //    resolves to `heap_hpa0` -> stops before touching `heap_hpa0` and returns
        //    `InvalidAddress` with exact prefix count `0x400`.
        let prefix = pattern_bytes(0x400, 131);
        world
            .ram
            .write_bytes(clean_before_hpa * PAGE_SIZE + 0xC00, &prefix);
        world.ram.fill_page(caller_clean_hpa0, 0xEE);
        let cross_virt_req = MemOpRequest {
            target_cr3: target_cr3.raw(),
            target_addr: target_va + 0xC00,
            buf_va: caller_va,
            len: 0x800,
            flags: 0,
        };
        let resp_r = world.with_mapped(|| {
            // SAFETY: Chunk 0 is clean RAM; chunk 1 rejects `heap_hpa0` before dereference.
            unsafe { mem_read_with_slat_and_guard(caller_cr3, slat_cr3, cross_virt_req, guard) }
        });
        assert_eq!(
            resp_r,
            MemOpResponse::new(HcMemStatus::InvalidAddress, 0x400)
        );
        assert_eq!(
            world.ram.read_vec(caller_clean_hpa0 * PAGE_SIZE, 0x400),
            prefix
        );
        assert!(
            world
                .ram
                .read_vec(caller_clean_hpa0 * PAGE_SIZE + 0x400, 0x400)
                .iter()
                .all(|&b| b == 0xEE)
        );

        let resp_w = world.with_mapped(|| {
            // SAFETY: Chunk 0 is clean RAM; chunk 1 rejects `heap_hpa0` before dereference.
            unsafe { mem_write_with_slat_and_guard(caller_cr3, slat_cr3, cross_virt_req, guard) }
        });
        assert_eq!(
            resp_w,
            MemOpResponse::new(HcMemStatus::InvalidAddress, 0x400)
        );

        // 5. Caller buffer resolving to attachment heap (`caller_heap_va` -> `heap_hpa1`) must be
        //    rejected with `InvalidAddress` for both read (would write heap) and write (would read).
        let buf_overlap_req = MemOpRequest {
            target_cr3: target_cr3.raw(),
            target_addr: target_va,
            buf_va: caller_heap_va,
            len: 64,
            flags: 0,
        };
        let resp_r = world.with_mapped(|| {
            // SAFETY: Per-chunk guard rejects caller buffer HPA inside `heap_range`.
            unsafe { mem_read_with_slat_and_guard(caller_cr3, slat_cr3, buf_overlap_req, guard) }
        });
        let resp_w = world.with_mapped(|| {
            // SAFETY: Per-chunk guard rejects caller buffer HPA inside `heap_range`.
            unsafe { mem_write_with_slat_and_guard(caller_cr3, slat_cr3, buf_overlap_req, guard) }
        });
        assert_eq!(resp_r, MemOpResponse::new(HcMemStatus::InvalidAddress, 0));
        assert_eq!(resp_w, MemOpResponse::new(HcMemStatus::InvalidAddress, 0));

        // Verify none of the protected pages were modified by any rejected write/read attempt.
        assert!(
            world
                .ram
                .read_vec(heap_hpa0 * PAGE_SIZE, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0xA1)
        );
        assert!(
            world
                .ram
                .read_vec(heap_hpa1 * PAGE_SIZE, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0xA2)
        );
        assert!(
            world
                .ram
                .read_vec(boot_img_hpa * PAGE_SIZE, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0xB1)
        );
    }

    #[test]
    fn mem_op_guard_rejects_non_ram_mmio_when_platform_map_available_and_allows_ram() {
        let mut world = TestWorld::new(64);
        let slat_root = world.new_slat_root();
        let slat_cr3 = TestWorld::slat_cr3(slat_root, 0x01e);
        let (target_root_gpa, _) = world.new_guest_root(slat_root);
        let (caller_root_gpa, _) = world.new_guest_root(slat_root);
        let target_cr3 = TestWorld::guest_cr3(target_root_gpa, 0x018);
        let caller_cr3 = TestWorld::guest_cr3(caller_root_gpa, 0x008);

        let ram_a = world.alloc_page();
        let ram_b = world.alloc_page();
        let mmio_hole_page = world.alloc_page();
        let ram_c = world.alloc_page();
        let caller_ram = world.alloc_page();
        assert_eq!(ram_b, ram_a + 1);
        assert_eq!(mmio_hole_page, ram_b + 1);
        assert_eq!(ram_c, mmio_hole_page + 1);

        // Platform memory map: two adjacent RAM descriptors `[ram_a, ram_b)` + `[ram_b, mmio_hole)`,
        // leaving `mmio_hole_page` as non-RAM/MMIO, then `[ram_c, caller_ram + 1)` as RAM.
        let platform_ram = [
            PhysGuardRange::from_start_end(
                (ram_c * PAGE_SIZE) as u64,
                ((caller_ram + 1) * PAGE_SIZE) as u64,
            ),
            PhysGuardRange::from_start_end((ram_a * PAGE_SIZE) as u64, (ram_b * PAGE_SIZE) as u64),
            PhysGuardRange::from_start_end(
                (ram_b * PAGE_SIZE) as u64,
                (mmio_hole_page * PAGE_SIZE) as u64,
            ),
        ];
        let guard = PhysMemGuard {
            heap_range: PhysGuardRange::EMPTY,
            boot_img: PhysGuardRange::EMPTY,
            ram_ranges: Some(&platform_ram),
        };

        let target_va = make_va(0x130, 0x02, 0x03, 0x00, 0) as u64;
        let caller_va = make_va(0x030, 0x02, 0x03, 0x00, 0) as u64;
        let caller_mmio_va = make_va(0x030, 0x02, 0x03, 0x10, 0) as u64;

        let gpa_ram_a = 0x0060_0000usize;
        let gpa_ram_b = 0x0060_1000usize;
        let gpa_mmio = 0x0060_2000usize;
        let gpa_caller = 0x0070_0000usize;

        world.map_slat_4k(slat_root, gpa_ram_a, (ram_a * PAGE_SIZE) as u64, 0x7);
        world.map_slat_4k(slat_root, gpa_ram_b, (ram_b * PAGE_SIZE) as u64, 0x7);
        world.map_slat_4k(slat_root, gpa_mmio, (mmio_hole_page * PAGE_SIZE) as u64, 0x7);
        world.map_slat_4k(slat_root, gpa_caller, (caller_ram * PAGE_SIZE) as u64, 0x7);

        world.map_guest_4k(
            slat_root,
            target_root_gpa,
            target_va as usize,
            gpa_ram_a as u64,
            0x3,
        );
        world.map_guest_4k(
            slat_root,
            target_root_gpa,
            (target_va as usize) + PAGE_SIZE,
            gpa_ram_b as u64,
            0x3,
        );
        world.map_guest_4k(
            slat_root,
            target_root_gpa,
            (target_va as usize) + 2 * PAGE_SIZE,
            gpa_mmio as u64,
            0x3,
        );
        world.map_guest_4k(
            slat_root,
            caller_root_gpa,
            caller_va as usize,
            gpa_caller as u64,
            0x3,
        );
        world.map_guest_4k(
            slat_root,
            caller_root_gpa,
            caller_mmio_va as usize,
            gpa_mmio as u64,
            0x3,
        );

        // 1. Clean access spanning adjacent RAM descriptors (`ram_a` -> `ram_b`) succeeds.
        let payload = pattern_bytes(0x400, 63);
        world
            .ram
            .write_bytes(ram_a * PAGE_SIZE + 0xE00, &payload[..0x200]);
        world.ram.write_bytes(ram_b * PAGE_SIZE, &payload[0x200..]);
        world.ram.fill_page(mmio_hole_page, 0xFA);

        let clean_req = MemOpRequest {
            target_cr3: target_cr3.raw(),
            target_addr: target_va + 0xE00,
            buf_va: caller_va,
            len: 0x400,
            flags: 0,
        };
        let resp = world.with_mapped(|| {
            // SAFETY: Both resolved RAM pages and caller buffer lie inside `platform_ram`.
            unsafe { mem_read_with_slat_and_guard(caller_cr3, slat_cr3, clean_req, guard) }
        });
        assert_eq!(resp, MemOpResponse::new(HcMemStatus::Ok, 0x400));
        assert_eq!(world.ram.read_vec(caller_ram * PAGE_SIZE, 0x400), payload);

        // 2. Non-RAM/MMIO target page is rejected with `InvalidAddress` (physical & virtual).
        for mmio_req in [
            MemOpRequest {
                target_cr3: 0,
                target_addr: gpa_mmio as u64,
                buf_va: caller_va,
                len: 32,
                flags: MEM_OP_FLAG_PHYSICAL,
            },
            MemOpRequest {
                target_cr3: target_cr3.raw(),
                target_addr: target_va + 2 * PAGE_SIZE as u64,
                buf_va: caller_va,
                len: 32,
                flags: 0,
            },
        ] {
            let resp_r = world.with_mapped(|| {
                // SAFETY: Per-chunk guard rejects `mmio_hole_page` before dereference.
                unsafe { mem_read_with_slat_and_guard(caller_cr3, slat_cr3, mmio_req, guard) }
            });
            let resp_w = world.with_mapped(|| {
                // SAFETY: Per-chunk guard rejects `mmio_hole_page` before dereference.
                unsafe { mem_write_with_slat_and_guard(caller_cr3, slat_cr3, mmio_req, guard) }
            });
            assert_eq!(resp_r, MemOpResponse::new(HcMemStatus::InvalidAddress, 0));
            assert_eq!(resp_w, MemOpResponse::new(HcMemStatus::InvalidAddress, 0));
        }

        // 3. Caller buffer resolving to MMIO is also rejected with `InvalidAddress`.
        let caller_mmio_req = MemOpRequest {
            target_cr3: target_cr3.raw(),
            target_addr: target_va,
            buf_va: caller_mmio_va,
            len: 32,
            flags: 0,
        };
        let resp = world.with_mapped(|| {
            // SAFETY: Per-chunk guard rejects caller buffer HPA outside `platform_ram`.
            unsafe { mem_read_with_slat_and_guard(caller_cr3, slat_cr3, caller_mmio_req, guard) }
        });
        assert_eq!(resp, MemOpResponse::new(HcMemStatus::InvalidAddress, 0));

        // 4. Empty platform RAM map rejects upfront before walking any page tables.
        let empty_map_guard = PhysMemGuard {
            heap_range: PhysGuardRange::EMPTY,
            boot_img: PhysGuardRange::EMPTY,
            ram_ranges: Some(&[]),
        };
        // SAFETY: Upfront guard fails closed before walking bogus CR3s.
        let resp = unsafe {
            mem_read_with_slat_and_guard(Cr3(0), Cr3(0), clean_req, empty_map_guard)
        };
        assert_eq!(resp, MemOpResponse::new(HcMemStatus::InvalidAddress, 0));

        // MMIO page canary must remain untouched.
        assert!(
            world
                .ram
                .read_vec(mmio_hole_page * PAGE_SIZE, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0xFA)
        );
    }

    #[test]
    fn mem_op_global_init_phys_mem_guard_enforces_boot_info_ranges_before_arch_reads() {
        test_guard_sync::with_exclusive_phys_mem_guard(|| {
            // Use high physical ranges strictly disjoint from every other unit test's synthetic RAM
            // and GPA ranges (`0x10_0000_0000` = 64 GiB, `0x20_0000_0000` = 128 GiB).
            let bi = BootInfo {
                heap_range: PhysRange {
                    base: 0x10_0000_0000,
                    size: 0x0200_0000,
                },
                boot_img: PhysRange {
                    base: 0x20_0000_0000,
                    size: 0x0002_0000,
                },
                ..BootInfo::default()
            };
            // SAFETY: Serialized exclusively by `with_exclusive_phys_mem_guard`; `ram_map_phys`
            // and `ram_map_count` are both `0` so no memory is dereferenced.
            unsafe { init_phys_mem_guard(&bi) };

            let active = active_phys_mem_guard();
            assert_eq!(
                active.heap_range,
                PhysGuardRange::from_start_end(0x10_0000_0000, 0x10_0200_0000)
            );
            assert_eq!(
                active.boot_img,
                PhysGuardRange::from_start_end(0x20_0000_0000, 0x20_0002_0000)
            );
            assert_eq!(active.ram_ranges, None);

            // Real `mem_read` and `mem_write` must reject physical-mode requests overlapping the
            // published `BootInfo` heap or firmware boot image BEFORE reading `arch::{guest,slat}_cr3`.
            for bad_addr in [
                0x0F_FFFF_F800u64, // straddles heap start
                0x10_0000_0000,    // heap start
                0x10_01FF_FF00,    // straddles heap end
                0x1F_FFFF_FF00,    // straddles boot_img start
                0x20_0000_1000,    // inside boot_img
            ] {
                let req = MemOpRequest {
                    target_cr3: 0,
                    target_addr: bad_addr,
                    buf_va: 0x0000_7FF6_0000_1000,
                    len: 0x1000,
                    flags: MEM_OP_FLAG_PHYSICAL,
                };
                // SAFETY: Upfront guard rejects before calling Ring -1 `arch::{guest,slat}_cr3`.
                unsafe {
                    assert_eq!(
                        mem_read(req),
                        MemOpResponse::new(HcMemStatus::InvalidAddress, 0)
                    );
                    assert_eq!(
                        mem_write(req),
                        MemOpResponse::new(HcMemStatus::InvalidAddress, 0)
                    );
                }
            }
        });
    }

    #[test]
    fn init_phys_mem_guard_copy_bounds_and_fail_closed_validation() {
        let mut dst = [PhysGuardRange::EMPTY; MAX_RAM_RANGES];

        // 1. `(0, 0)` means no platform RAM map supplied -> `None` without calling `map_table`.
        // SAFETY: `dst` has `MAX_RAM_RANGES` writable slots; callback is not called.
        assert_eq!(
            unsafe {
                load_ram_map_into(0, 0, dst.as_mut_ptr(), |_| {
                    panic!("map_table must not run when no map is supplied")
                })
            },
            None
        );

        // 2. Malformed / out-of-bounds `(ram_map_phys, ram_map_count)` pairs fail closed to
        //    `Some(0)` strictly before invoking `map_table`.
        let invalid_tables = [
            (0usize, 1usize),
            (0x1000, 0),
            (0x1004, 1), // misaligned (< 8B)
            (0x1000, MAX_RAM_RANGES + 1),
            (0x1000, usize::MAX),
            (IDENTITY_MAP_LIMIT as usize, 1),
            ((IDENTITY_MAP_LIMIT as usize) - 8, 1), // straddles 512 GiB ceiling
            (usize::MAX - 7, 1),                    // table end overflow
        ];
        for (phys, count) in invalid_tables {
            // SAFETY: Rejected before calling `map_table`.
            let got = unsafe {
                load_ram_map_into(phys, count, dst.as_mut_ptr(), |_| {
                    panic!("map_table must not run for invalid ({phys:#x}, {count})")
                })
            };
            assert_eq!(got, Some(0), "expected fail-closed for ({phys:#x}, {count})");
        }

        // 3. Exact upper boundary (`IDENTITY_MAP_LIMIT - 16`, count = 1) succeeds.
        let one_entry = [PhysRange {
            base: 0x0010_0000,
            size: 0x0020_0000,
        }];
        // SAFETY: `one_entry` holds 1 initialized `PhysRange`; `dst` holds `MAX_RAM_RANGES` slots.
        let boundary_ok = unsafe {
            load_ram_map_into(
                (IDENTITY_MAP_LIMIT as usize) - core::mem::size_of::<PhysRange>(),
                1,
                dst.as_mut_ptr(),
                |_| one_entry.as_ptr(),
            )
        };
        assert_eq!(boundary_ok, Some(1));
        assert_eq!(dst[0], PhysGuardRange::from_start_end(0x0010_0000, 0x0030_0000));

        // 4. Exact `MAX_RAM_RANGES` (256) entries copy completely and preserve order.
        let mut max_entries = [PhysRange::default(); MAX_RAM_RANGES];
        for (i, slot) in max_entries.iter_mut().enumerate() {
            *slot = PhysRange {
                base: (i + 1) * 0x2000,
                size: 0x1000,
            };
        }
        // SAFETY: `max_entries` has `MAX_RAM_RANGES` initialized entries; `dst` has matching capacity.
        let copied_max = unsafe {
            load_ram_map_into(0x2000, MAX_RAM_RANGES, dst.as_mut_ptr(), |_| {
                max_entries.as_ptr()
            })
        };
        assert_eq!(copied_max, Some(MAX_RAM_RANGES));
        for i in 0..MAX_RAM_RANGES {
            let expected_start = ((i + 1) * 0x2000) as u64;
            assert_eq!(
                dst[i],
                PhysGuardRange::from_start_end(expected_start, expected_start + 0x1000)
            );
        }

        // 5. Overflowing allow-list entry (`base + size` wraps u64) fails closed (`Some(0)`),
        //    never saturating open to `u64::MAX`.
        let overflowing_entry = [
            PhysRange {
                base: 0x0010_0000,
                size: 0x0010_0000,
            },
            PhysRange {
                base: usize::MAX - 0x0FFF,
                size: 0x2000,
            },
        ];
        // SAFETY: `overflowing_entry` holds 2 initialized `PhysRange` entries.
        let overflow_res = unsafe {
            load_ram_map_into(0x2000, 2, dst.as_mut_ptr(), |_| overflowing_entry.as_ptr())
        };
        assert_eq!(overflow_res, Some(0));

        // 6. Entries above 512 GiB are skipped, entries straddling 512 GiB are clamped, and
        //    zero-size entries are skipped.
        let mixed = [
            PhysRange { base: 0x1000, size: 0 },
            PhysRange {
                base: (IDENTITY_MAP_LIMIT as usize) + 0x1000,
                size: 0x1000,
            },
            PhysRange {
                base: (IDENTITY_MAP_LIMIT as usize) - 0x2000,
                size: 0x8000,
            },
        ];
        // SAFETY: `mixed` holds 3 initialized `PhysRange` entries.
        let mixed_res =
            unsafe { load_ram_map_into(0x2000, 3, dst.as_mut_ptr(), |_| mixed.as_ptr()) };
        assert_eq!(mixed_res, Some(1));
        assert_eq!(
            dst[0],
            PhysGuardRange::from_start_end(IDENTITY_MAP_LIMIT - 0x2000, IDENTITY_MAP_LIMIT)
        );

        // 7. Global `init_phys_mem_guard` with out-of-bounds `ram_map_count` publishes fail-closed
        //    `Some(&[])`, causing real `mem_read` and `mem_write` to reject upfront.
        test_guard_sync::with_exclusive_phys_mem_guard(|| {
            let bad_bi = BootInfo {
                ram_map_phys: 0x4000,
                ram_map_count: MAX_RAM_RANGES + 1,
                ..BootInfo::default()
            };
            // SAFETY: Serialized exclusively; out-of-bounds count rejects before dereference.
            unsafe { init_phys_mem_guard(&bad_bi) };
            let active = active_phys_mem_guard();
            assert_eq!(active.ram_ranges, Some(&[][..]));

            let req = MemOpRequest {
                target_cr3: 0,
                target_addr: 0x0010_0000,
                buf_va: 0x0000_7FF6_0000_1000,
                len: 0x1000,
                flags: MEM_OP_FLAG_PHYSICAL,
            };
            // SAFETY: Fail-closed empty RAM map rejects in `precheck_request` before `arch` reads.
            unsafe {
                assert_eq!(
                    mem_read(req),
                    MemOpResponse::new(HcMemStatus::InvalidAddress, 0)
                );
                assert_eq!(
                    mem_write(req),
                    MemOpResponse::new(HcMemStatus::InvalidAddress, 0)
                );
            }
        });
    }

    #[test]
    fn init_phys_mem_guard_active_guard_allows_ram_rejects_mmio_and_protects_heap_and_boot_img() {
        test_guard_sync::with_exclusive_phys_mem_guard(|| {
            let mut world = TestWorld::new(64);
            let slat_root = world.new_slat_root();
            let slat_cr3 = TestWorld::slat_cr3(slat_root, 0x01e);
            let (target_root_gpa, _) = world.new_guest_root(slat_root);
            let (caller_root_gpa, _) = world.new_guest_root(slat_root);
            let target_cr3 = TestWorld::guest_cr3(target_root_gpa, 0x018);
            let caller_cr3 = TestWorld::guest_cr3(caller_root_gpa, 0x008);

            // Layout of synthetic physical frames:
            // - `heap_table_page`: part of `heap_range` holding the `PhysRange` array from uefi-boot
            // - `ram_ok_a`, `ram_ok_b`: usable RAM (adjacent)
            // - `boot_img_page`: inside `boot_img` AND covered by usable RAM descriptor (like EfiLoaderCode)
            // - `mmio_page`: outside usable RAM (MMIO hole)
            // - `caller_ram_page`: usable RAM for caller buffer
            let heap_table_page = world.alloc_page();
            let ram_ok_a = world.alloc_page();
            let ram_ok_b = world.alloc_page();
            let boot_img_page = world.alloc_page();
            let mmio_page = world.alloc_page();
            let caller_ram_page = world.alloc_page();

            assert_eq!(ram_ok_b, ram_ok_a + 1);
            assert_eq!(boot_img_page, ram_ok_b + 1);
            assert_eq!(mmio_page, boot_img_page + 1);
            assert_eq!(caller_ram_page, mmio_page + 1);

            let table_phys = heap_table_page * PAGE_SIZE;
            let ram_descriptors = [
                // Covers `ram_ok_a`, `ram_ok_b`, and `boot_img_page` (stops right before `mmio_page`).
                PhysRange {
                    base: ram_ok_a * PAGE_SIZE,
                    size: 3 * PAGE_SIZE,
                },
                // Covers `caller_ram_page` (after `mmio_page`).
                PhysRange {
                    base: caller_ram_page * PAGE_SIZE,
                    size: PAGE_SIZE,
                },
            ];

            // Write the `PhysRange` table into synthetic physical memory at `table_phys`.
            // SAFETY: `table_phys` is 4 KiB-aligned inside `world.ram` with room for 2 `PhysRange`s.
            unsafe {
                let dst = world.ram.base().add(table_phys).cast::<PhysRange>();
                dst.add(0).write(ram_descriptors[0]);
                dst.add(1).write(ram_descriptors[1]);
            }

            let bi = BootInfo {
                heap_range: PhysRange {
                    base: table_phys,
                    size: PAGE_SIZE,
                },
                boot_img: PhysRange {
                    base: boot_img_page * PAGE_SIZE,
                    size: PAGE_SIZE,
                },
                ram_map_phys: table_phys,
                ram_map_count: ram_descriptors.len(),
                ..BootInfo::default()
            };

            world.with_mapped(|| {
                // SAFETY: Serialized exclusively; `table_phys` holds 2 initialized `PhysRange`
                // entries mapped via `world.with_mapped`.
                unsafe { init_phys_mem_guard(&bi) };
            });

            // Clobber the handoff table page in synthetic RAM to verify `active_phys_mem_guard()`
            // serves the copied internal static array rather than re-reading `bi.ram_map_phys`.
            world.ram.fill_page(heap_table_page, 0xCC);

            let active = active_phys_mem_guard();
            assert_eq!(
                active.heap_range,
                PhysGuardRange::from_start_end(table_phys as u64, (table_phys + PAGE_SIZE) as u64)
            );
            assert_eq!(
                active.boot_img,
                PhysGuardRange::from_start_end(
                    (boot_img_page * PAGE_SIZE) as u64,
                    ((boot_img_page + 1) * PAGE_SIZE) as u64
                )
            );
            assert_eq!(
                active.ram_ranges,
                Some(
                    &[
                        PhysGuardRange::from_start_end(
                            (ram_ok_a * PAGE_SIZE) as u64,
                            ((boot_img_page + 1) * PAGE_SIZE) as u64,
                        ),
                        PhysGuardRange::from_start_end(
                            (caller_ram_page * PAGE_SIZE) as u64,
                            ((caller_ram_page + 1) * PAGE_SIZE) as u64,
                        ),
                    ][..]
                )
            );

            // Map SLAT + guest VAs for clean RAM, boot_img, heap_table_page, and mmio_page.
            let gpa_ram_a = 0x0080_0000usize;
            let gpa_ram_b = 0x0080_1000usize;
            let gpa_boot_img = 0x0080_2000usize;
            let gpa_mmio = 0x0080_3000usize;
            let gpa_heap = 0x0080_4000usize;
            let gpa_caller = 0x0090_0000usize;

            world.map_slat_4k(slat_root, gpa_ram_a, (ram_ok_a * PAGE_SIZE) as u64, 0x7);
            world.map_slat_4k(slat_root, gpa_ram_b, (ram_ok_b * PAGE_SIZE) as u64, 0x7);
            world.map_slat_4k(
                slat_root,
                gpa_boot_img,
                (boot_img_page * PAGE_SIZE) as u64,
                0x7,
            );
            world.map_slat_4k(slat_root, gpa_mmio, (mmio_page * PAGE_SIZE) as u64, 0x7);
            world.map_slat_4k(slat_root, gpa_heap, table_phys as u64, 0x7);
            world.map_slat_4k(
                slat_root,
                gpa_caller,
                (caller_ram_page * PAGE_SIZE) as u64,
                0x7,
            );

            let target_va = make_va(0x140, 0x01, 0x01, 0x00, 0) as u64;
            let caller_va = make_va(0x040, 0x01, 0x01, 0x00, 0) as u64;
            let caller_mmio_va = make_va(0x040, 0x01, 0x01, 0x01, 0) as u64;

            world.map_guest_4k(slat_root, target_root_gpa, target_va as usize, gpa_ram_a as u64, 0x3);
            world.map_guest_4k(
                slat_root,
                target_root_gpa,
                (target_va as usize) + PAGE_SIZE,
                gpa_ram_b as u64,
                0x3,
            );
            world.map_guest_4k(
                slat_root,
                target_root_gpa,
                (target_va as usize) + 2 * PAGE_SIZE,
                gpa_boot_img as u64,
                0x3,
            );
            world.map_guest_4k(
                slat_root,
                target_root_gpa,
                (target_va as usize) + 3 * PAGE_SIZE,
                gpa_mmio as u64,
                0x3,
            );
            world.map_guest_4k(
                slat_root,
                target_root_gpa,
                (target_va as usize) + 4 * PAGE_SIZE,
                gpa_heap as u64,
                0x3,
            );

            world.map_guest_4k(slat_root, caller_root_gpa, caller_va as usize, gpa_caller as u64, 0x3);
            world.map_guest_4k(
                slat_root,
                caller_root_gpa,
                caller_mmio_va as usize,
                gpa_mmio as u64,
                0x3,
            );

            world.ram.fill_page(boot_img_page, 0xB7);
            world.ram.fill_page(mmio_page, 0xDF);

            // 1. Usable RAM read & write through global `active_phys_mem_guard()` succeed.
            let payload = pattern_bytes(0x400, 41);
            world.ram.write_bytes(ram_ok_a * PAGE_SIZE + 0xE00, &payload[..0x200]);
            world.ram.write_bytes(ram_ok_b * PAGE_SIZE, &payload[0x200..]);
            let ram_req = MemOpRequest {
                target_cr3: target_cr3.raw(),
                target_addr: target_va + 0xE00,
                buf_va: caller_va,
                len: 0x400,
                flags: 0,
            };
            let resp = world.with_mapped(|| {
                // SAFETY: Global guard allows `ram_ok_a`, `ram_ok_b`, and `caller_ram_page`.
                unsafe { mem_read_with_slat(caller_cr3, slat_cr3, ram_req) }
            });
            assert_eq!(resp, MemOpResponse::new(HcMemStatus::Ok, 0x400));
            assert_eq!(world.ram.read_vec(caller_ram_page * PAGE_SIZE, 0x400), payload);

            let write_data = pattern_bytes(128, 99);
            world.ram.write_bytes(caller_ram_page * PAGE_SIZE, &write_data);
            let ram_write_req = MemOpRequest {
                target_cr3: 0,
                target_addr: gpa_ram_b as u64 + 0x100,
                buf_va: caller_va,
                len: 128,
                flags: MEM_OP_FLAG_PHYSICAL,
            };
            let resp = world.with_mapped(|| {
                // SAFETY: Global guard allows `ram_ok_b` and `caller_ram_page`.
                unsafe { mem_write_with_slat(caller_cr3, slat_cr3, ram_write_req) }
            });
            assert_eq!(resp, MemOpResponse::new(HcMemStatus::Ok, 128));
            assert_eq!(world.ram.read_vec(ram_ok_b * PAGE_SIZE + 0x100, 128), write_data);

            // 2. Non-RAM/MMIO, `boot_img` (even though inside usable RAM!), and `heap_range`
            //    are all rejected by the active global guard for both read and write.
            let rejected_reqs = [
                // MMIO target (physical & virtual)
                MemOpRequest {
                    target_cr3: 0,
                    target_addr: gpa_mmio as u64,
                    buf_va: caller_va,
                    len: 64,
                    flags: MEM_OP_FLAG_PHYSICAL,
                },
                MemOpRequest {
                    target_cr3: target_cr3.raw(),
                    target_addr: target_va + 3 * PAGE_SIZE as u64,
                    buf_va: caller_va,
                    len: 64,
                    flags: 0,
                },
                // Caller buffer mapped to MMIO
                MemOpRequest {
                    target_cr3: target_cr3.raw(),
                    target_addr: target_va,
                    buf_va: caller_mmio_va,
                    len: 64,
                    flags: 0,
                },
                // `boot_img` target (inside usable RAM, still protected!)
                MemOpRequest {
                    target_cr3: target_cr3.raw(),
                    target_addr: target_va + 2 * PAGE_SIZE as u64,
                    buf_va: caller_va,
                    len: 64,
                    flags: 0,
                },
                // `heap_range` target (non-identity alias GPA)
                MemOpRequest {
                    target_cr3: target_cr3.raw(),
                    target_addr: target_va + 4 * PAGE_SIZE as u64,
                    buf_va: caller_va,
                    len: 64,
                    flags: 0,
                },
            ];
            for req in rejected_reqs {
                let r = world.with_mapped(|| {
                    // SAFETY: Active global guard rejects before dereferencing disallowed pages.
                    unsafe { mem_read_with_slat(caller_cr3, slat_cr3, req) }
                });
                let w = world.with_mapped(|| {
                    // SAFETY: Active global guard rejects before dereferencing disallowed pages.
                    unsafe { mem_write_with_slat(caller_cr3, slat_cr3, req) }
                });
                assert_eq!(r, MemOpResponse::new(HcMemStatus::InvalidAddress, 0));
                assert_eq!(w, MemOpResponse::new(HcMemStatus::InvalidAddress, 0));
            }

            // Canaries in MMIO, boot_img, and heap pages must remain completely untouched.
            assert!(world.ram.read_vec(mmio_page * PAGE_SIZE, PAGE_SIZE).iter().all(|&b| b == 0xDF));
            assert!(world.ram.read_vec(boot_img_page * PAGE_SIZE, PAGE_SIZE).iter().all(|&b| b == 0xB7));
            assert!(world.ram.read_vec(heap_table_page * PAGE_SIZE, PAGE_SIZE).iter().all(|&b| b == 0xCC));
        });
    }

    #[test]
    fn copy_from_guest_va_guarded_validates_staging_bounds_and_phys_mem_guard() {
        let mut world = TestWorld::new(256);
        let slat_root = world.new_slat_root();
        let slat_cr3 = TestWorld::slat_cr3(slat_root, 0x01e);
        let (caller_root_gpa, _) = world.new_guest_root(slat_root);
        let caller_cr3 = TestWorld::guest_cr3(caller_root_gpa, 0x008);

        let page_a = world.alloc_page();
        let page_b = world.alloc_page();
        let heap_page = world.alloc_page();
        let boot_page = world.alloc_page();
        let mmio_page = world.alloc_page();

        let payload_a: [u8; PAGE_SIZE] =
            core::array::from_fn(|i| ((i.wrapping_mul(13) ^ 0x5A) & 0xFF) as u8);
        let payload_b: [u8; PAGE_SIZE] =
            core::array::from_fn(|i| ((i.wrapping_mul(29) ^ 0xA5) & 0xFF) as u8);
        world.ram.write_bytes(page_a * PAGE_SIZE, &payload_a);
        world.ram.write_bytes(page_b * PAGE_SIZE, &payload_b);
        world.ram.write_bytes(heap_page * PAGE_SIZE, &[0xCC; PAGE_SIZE]);
        world.ram.write_bytes(boot_page * PAGE_SIZE, &[0xB7; PAGE_SIZE]);
        world.ram.write_bytes(mmio_page * PAGE_SIZE, &[0xDF; PAGE_SIZE]);

        let gpa_a = 0x0080_0000usize;
        let gpa_b = 0x0080_1000usize;
        let gpa_heap = 0x0080_2000usize;
        let gpa_boot = 0x0080_3000usize;
        let gpa_mmio = 0x0080_4000usize;

        world.map_slat_4k(slat_root, gpa_a, (page_a * PAGE_SIZE) as u64, 0x7);
        world.map_slat_4k(slat_root, gpa_b, (page_b * PAGE_SIZE) as u64, 0x7);
        world.map_slat_4k(slat_root, gpa_heap, (heap_page * PAGE_SIZE) as u64, 0x7);
        world.map_slat_4k(slat_root, gpa_boot, (boot_page * PAGE_SIZE) as u64, 0x7);
        world.map_slat_4k(slat_root, gpa_mmio, (mmio_page * PAGE_SIZE) as u64, 0x7);

        let caller_va = 0x0000_7FF6_0010_0000u64;
        world.map_guest_4k(slat_root, caller_root_gpa, caller_va as usize, gpa_a as u64, 0x3);
        world.map_guest_4k(
            slat_root,
            caller_root_gpa,
            (caller_va as usize) + PAGE_SIZE,
            gpa_b as u64,
            0x3,
        );
        world.map_guest_4k(
            slat_root,
            caller_root_gpa,
            (caller_va as usize) + 2 * PAGE_SIZE,
            gpa_heap as u64,
            0x3,
        );
        world.map_guest_4k(
            slat_root,
            caller_root_gpa,
            (caller_va as usize) + 3 * PAGE_SIZE,
            gpa_boot as u64,
            0x3,
        );
        world.map_guest_4k(
            slat_root,
            caller_root_gpa,
            (caller_va as usize) + 4 * PAGE_SIZE,
            gpa_mmio as u64,
            0x3,
        );

        let ram_allow = [
            PhysGuardRange::from_start_end(
                (page_a * PAGE_SIZE) as u64,
                ((page_b + 1) * PAGE_SIZE) as u64,
            ),
            PhysGuardRange::from_start_end(
                (boot_page * PAGE_SIZE) as u64,
                ((boot_page + 1) * PAGE_SIZE) as u64,
            ),
        ];
        let guard = PhysMemGuard {
            heap_range: PhysGuardRange::from_start_end(
                (heap_page * PAGE_SIZE) as u64,
                ((heap_page + 1) * PAGE_SIZE) as u64,
            ),
            boot_img: PhysGuardRange::from_start_end(
                (boot_page * PAGE_SIZE) as u64,
                ((boot_page + 1) * PAGE_SIZE) as u64,
            ),
            ram_ranges: Some(&ram_allow),
        };

        // 1. Aligned 4 KiB staging copy succeeds verbatim.
        let mut dst = [0u8; PAGE_SIZE];
        let ok = world.with_mapped(|| {
            // SAFETY: `world` maps all guest/SLAT tables and `dst` is uniquely writable.
            unsafe {
                copy_from_guest_va_guarded(
                    caller_cr3,
                    slat_cr3,
                    caller_va,
                    dst.as_mut_ptr(),
                    PAGE_SIZE,
                    guard,
                )
            }
        });
        assert!(ok);
        assert_eq!(dst, payload_a);

        // 2. Unaligned 4 KiB staging spanning two valid pages copies exact bytes across boundary.
        dst.fill(0);
        let ok_cross = world.with_mapped(|| {
            // SAFETY: `world` maps both `caller_va` and `caller_va + PAGE_SIZE`.
            unsafe {
                copy_from_guest_va_guarded(
                    caller_cr3,
                    slat_cr3,
                    caller_va + 0x200,
                    dst.as_mut_ptr(),
                    PAGE_SIZE,
                    guard,
                )
            }
        });
        assert!(ok_cross);
        assert_eq!(&dst[..PAGE_SIZE - 0x200], &payload_a[0x200..]);
        assert_eq!(&dst[PAGE_SIZE - 0x200..], &payload_b[..0x200]);

        // 3. Rejects heap_range, boot_img, MMIO, unmapped page, non-canonical VA, empty RAM map,
        //    null dst, and zero length.
        for bad_va in [
            caller_va + 2 * PAGE_SIZE as u64,         // heap_range
            caller_va + 3 * PAGE_SIZE as u64,         // boot_img (even though inside ram_allow)
            caller_va + 4 * PAGE_SIZE as u64,         // MMIO (outside ram_allow)
            caller_va + 5 * PAGE_SIZE as u64,         // unmapped
            caller_va + PAGE_SIZE as u64 + 0x800,     // straddles valid page_b -> protected heap_page
            0x0000_8000_0000_0000u64,                 // non-canonical
            0x0000_7FFF_FFFF_F800u64,                 // crosses canonical hole
        ] {
            let res = world.with_mapped(|| {
                // SAFETY: Guard rejects protected/unmapped/non-canonical ranges before read.
                unsafe {
                    copy_from_guest_va_guarded(
                        caller_cr3,
                        slat_cr3,
                        bad_va,
                        dst.as_mut_ptr(),
                        PAGE_SIZE,
                        guard,
                    )
                }
            });
            assert!(!res, "staging VA {bad_va:#x} must be rejected");
        }

        // Empty configured RAM map fails closed.
        let empty_guard = PhysMemGuard {
            ram_ranges: Some(&[]),
            ..guard
        };
        assert!(!unsafe {
            copy_from_guest_va_guarded(
                caller_cr3,
                slat_cr3,
                caller_va,
                dst.as_mut_ptr(),
                PAGE_SIZE,
                empty_guard,
            )
        });
        assert!(!unsafe {
            copy_from_guest_va_guarded(
                caller_cr3,
                slat_cr3,
                caller_va,
                core::ptr::null_mut(),
                PAGE_SIZE,
                guard,
            )
        });
        assert!(!unsafe {
            copy_from_guest_va_guarded(
                caller_cr3,
                slat_cr3,
                caller_va,
                dst.as_mut_ptr(),
                0,
                guard,
            )
        });

        // 4. Stateless `validate_hook_shadow_request` & `validate_hook_swap_pair_request`.
        let good = HookShadowRequest {
            target_gpa: 0x0000_0001_0000_0000,
            staging_va: caller_va,
            staging_len: HOOK_SHADOW_PAGE_SIZE,
            flags: 0,
            reserved: 0,
        };
        assert!(validate_hook_shadow_request(good));
        assert!(!validate_hook_shadow_request(HookShadowRequest {
            staging_len: 0,
            ..good
        }));
        assert!(!validate_hook_shadow_request(HookShadowRequest {
            staging_len: HOOK_SHADOW_PAGE_SIZE - 1,
            ..good
        }));
        assert!(!validate_hook_shadow_request(HookShadowRequest {
            flags: 1,
            ..good
        }));
        assert!(!validate_hook_shadow_request(HookShadowRequest {
            reserved: 1,
            ..good
        }));
        assert!(!validate_hook_shadow_request(HookShadowRequest {
            target_gpa: PHYS_48_LIMIT,
            ..good
        }));
        assert!(!validate_hook_shadow_request(HookShadowRequest {
            staging_va: 0x0000_8000_0000_0000,
            ..good
        }));

        let good_pair = HookSwapPairRequest {
            target0_gpa: 0x0000_0001_0000_0000,
            staging0_va: caller_va,
            target1_gpa: 0x0000_0001_0000_1000,
            staging1_va: caller_va + PAGE_SIZE as u64,
            staging_len: HOOK_SHADOW_PAGE_SIZE,
        };
        assert!(validate_hook_swap_pair_request(good_pair));
        assert!(!validate_hook_swap_pair_request(HookSwapPairRequest {
            target1_gpa: good_pair.target0_gpa + 0x123, // aliases same 4 KiB page
            ..good_pair
        }));
        assert!(!validate_hook_swap_pair_request(HookSwapPairRequest {
            staging_len: 2048,
            ..good_pair
        }));
        assert!(!validate_hook_swap_pair_request(HookSwapPairRequest {
            staging1_va: 0x0000_7FFF_FFFF_F800,
            ..good_pair
        }));
    }

    #[test]
    fn copy_to_guest_va_guarded_validates_bounds_phys_mem_guard_and_no_partial_leak() {
        let mut world = TestWorld::new(256);
        let slat_root = world.new_slat_root();
        let slat_cr3 = TestWorld::slat_cr3(slat_root, 0x01e);
        let (caller_root_gpa, _) = world.new_guest_root(slat_root);
        let caller_cr3 = TestWorld::guest_cr3(caller_root_gpa, 0x008);

        // Allocate 37 contiguous usable-RAM HPA pages (covering full 800-entry unaligned flush),
        // plus dedicated protected/disallowed pages (`heap_page`, `boot_page`, `mmio_page`).
        let ram_first_page = world.alloc_page();
        let mut ram_pages = Vec::with_capacity(37);
        ram_pages.push(ram_first_page);
        for _ in 1..37 {
            ram_pages.push(world.alloc_page());
        }
        let ram_last_page = *ram_pages.last().unwrap();
        assert_eq!(ram_last_page, ram_first_page + 36);

        let heap_page = world.alloc_page();
        let boot_page = world.alloc_page();
        let mmio_page = world.alloc_page();
        let extra_valid_page = world.alloc_page();

        world.ram.fill_page(heap_page, 0xCC);
        world.ram.fill_page(boot_page, 0xB7);
        world.ram.fill_page(mmio_page, 0xDF);
        world.ram.fill_page(extra_valid_page, 0xA5);

        // Map the 37 normal user buffer pages under non-identity GPAs at `large_va`.
        let large_va = 0x0000_7FF6_0020_0000u64;
        for (i, &hpa_page) in ram_pages.iter().enumerate() {
            let gpa = 0x0090_0000usize + i * PAGE_SIZE;
            world.ram.fill_page(hpa_page, 0x5E);
            world.map_slat_4k(slat_root, gpa, (hpa_page * PAGE_SIZE) as u64, 0x7);
            world.map_guest_4k(
                slat_root,
                caller_root_gpa,
                (large_va as usize) + i * PAGE_SIZE,
                gpa as u64,
                0x3,
            );
        }

        // Build straddle fixtures: each layout puts `extra_valid_page` at page 0 followed by a
        // disallowed page at page 1 (`heap_range`, `boot_img`, `MMIO`, unmapped guest, SLAT-unmapped,
        // and HPA >= 512 GiB) so any partial write into page 0 is immediately caught.
        let gpa_valid = 0x00A0_0000usize;
        let gpa_heap = 0x00A0_1000usize;
        let gpa_boot = 0x00A0_2000usize;
        let gpa_mmio = 0x00A0_3000usize;
        let gpa_slat_unmapped = 0x00A0_4000usize;
        let gpa_high_hpa = 0x00A0_5000usize;

        world.map_slat_4k(slat_root, gpa_valid, (extra_valid_page * PAGE_SIZE) as u64, 0x7);
        world.map_slat_4k(slat_root, gpa_heap, (heap_page * PAGE_SIZE) as u64, 0x7);
        world.map_slat_4k(slat_root, gpa_boot, (boot_page * PAGE_SIZE) as u64, 0x7);
        world.map_slat_4k(slat_root, gpa_mmio, (mmio_page * PAGE_SIZE) as u64, 0x7);
        // `gpa_slat_unmapped` intentionally left unmapped in SLAT.
        world.map_slat_4k(slat_root, gpa_high_hpa, IDENTITY_MAP_LIMIT, 0x7);

        let base_straddle_va = 0x0000_7FF6_0100_0000u64;
        let bad_targets: [(&str, Option<usize>); 6] = [
            ("heap_range", Some(gpa_heap)),
            ("boot_img", Some(gpa_boot)),
            ("mmio_outside_ram", Some(gpa_mmio)),
            ("unmapped_guest_page", None),
            ("unmapped_slat_leaf", Some(gpa_slat_unmapped)),
            ("hpa_at_512gib_limit", Some(gpa_high_hpa)),
        ];
        for (idx, &(_, maybe_gpa)) in bad_targets.iter().enumerate() {
            let slot_va = (base_straddle_va as usize) + idx * 4 * PAGE_SIZE;
            world.map_guest_4k(slat_root, caller_root_gpa, slot_va, gpa_valid as u64, 0x3);
            if let Some(bad_gpa) = maybe_gpa {
                world.map_guest_4k(
                    slat_root,
                    caller_root_gpa,
                    slot_va + PAGE_SIZE,
                    bad_gpa as u64,
                    0x3,
                );
            }
        }

        let ram_allow = [
            PhysGuardRange::from_start_end(
                (ram_first_page * PAGE_SIZE) as u64,
                ((ram_last_page + 1) * PAGE_SIZE) as u64,
            ),
            PhysGuardRange::from_start_end(
                (extra_valid_page * PAGE_SIZE) as u64,
                ((extra_valid_page + 1) * PAGE_SIZE) as u64,
            ),
            // `boot_page` intentionally inside `ram_allow` (like EfiLoaderCode) to verify
            // `boot_img` still overrides `ram_ranges`.
            PhysGuardRange::from_start_end(
                (boot_page * PAGE_SIZE) as u64,
                ((boot_page + 1) * PAGE_SIZE) as u64,
            ),
        ];
        let guard = PhysMemGuard {
            heap_range: PhysGuardRange::from_start_end(
                (heap_page * PAGE_SIZE) as u64,
                ((heap_page + 1) * PAGE_SIZE) as u64,
            ),
            boot_img: PhysGuardRange::from_start_end(
                (boot_page * PAGE_SIZE) as u64,
                ((boot_page + 1) * PAGE_SIZE) as u64,
            ),
            ram_ranges: Some(&ram_allow),
        };

        // 1. Valid large unaligned 800-entry buffer copy (`147,200` bytes across 37 pages) succeeds
        //    verbatim while preserving leading and trailing canary bytes.
        const FULL_LOG_BYTES: usize = 800 * 184;
        const START_OFF: usize = 0x137;
        let large_payload = pattern_bytes(FULL_LOG_BYTES, 73);
        let ok_large = world.with_mapped(|| {
            // SAFETY: `world` maps all 37 usable-RAM pages and `large_payload` is initialized.
            unsafe {
                copy_to_guest_va_guarded(
                    caller_cr3,
                    slat_cr3,
                    large_va + START_OFF as u64,
                    large_payload.as_ptr(),
                    large_payload.len(),
                    guard,
                )
            }
        });
        assert!(ok_large);

        // Verify leading canary, exact 147,200 payload bytes, and trailing canary across 37 pages.
        let mut observed_all = Vec::with_capacity(37 * PAGE_SIZE);
        for &hpa_page in &ram_pages {
            observed_all.extend_from_slice(&world.ram.read_vec(hpa_page * PAGE_SIZE, PAGE_SIZE));
        }
        assert!(observed_all[..START_OFF].iter().all(|&b| b == 0x5E));
        assert_eq!(
            &observed_all[START_OFF..START_OFF + FULL_LOG_BYTES],
            large_payload.as_slice()
        );
        assert!(
            observed_all[START_OFF + FULL_LOG_BYTES..]
                .iter()
                .all(|&b| b == 0x5E)
        );

        // 2. Every straddling disallowed second page (heap, boot_img, MMIO, unmapped guest,
        //    unmapped SLAT, HPA >= 512 GiB) MUST fail closed with ZERO bytes written to page 0
        //    (no partial leak) AND zero bytes written to protected/MMIO pages.
        let straddle_payload = pattern_bytes(PAGE_SIZE, 19);
        for (idx, &(label, _)) in bad_targets.iter().enumerate() {
            world.ram.fill_page(extra_valid_page, 0xA5);
            let slot_va = base_straddle_va + (idx * 4 * PAGE_SIZE) as u64;

            // Direct start on disallowed page 1
            let direct_ok = world.with_mapped(|| {
                // SAFETY: Guard rejects disallowed/unmapped target before writing any byte.
                unsafe {
                    copy_to_guest_va_guarded(
                        caller_cr3,
                        slat_cr3,
                        slot_va + PAGE_SIZE as u64,
                        straddle_payload.as_ptr(),
                        512,
                        guard,
                    )
                }
            });
            assert!(!direct_ok, "direct write to {label} must fail");

            // Straddle from valid page 0 (+0x800) into disallowed page 1
            let straddle_ok = world.with_mapped(|| {
                // SAFETY: Pass 1 rejects page 1 before Pass 2 writes a single byte.
                unsafe {
                    copy_to_guest_va_guarded(
                        caller_cr3,
                        slat_cr3,
                        slot_va + 0x800,
                        straddle_payload.as_ptr(),
                        straddle_payload.len(),
                        guard,
                    )
                }
            });
            assert!(!straddle_ok, "straddling write into {label} must fail");
            assert!(
                world
                    .ram
                    .read_vec(extra_valid_page * PAGE_SIZE, PAGE_SIZE)
                    .iter()
                    .all(|&b| b == 0xA5),
                "valid prefix page must remain completely untouched (no partial leak) on {label}"
            );
        }
        assert!(
            world
                .ram
                .read_vec(heap_page * PAGE_SIZE, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0xCC)
        );
        assert!(
            world
                .ram
                .read_vec(boot_page * PAGE_SIZE, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0xB7)
        );
        assert!(
            world
                .ram
                .read_vec(mmio_page * PAGE_SIZE, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0xDF)
        );

        // 3. Invalid VAs, null/zero inputs, empty RAM map, and chunk-cap overflow fail closed.
        for bad_va in [
            0u64,                       // null VA
            0x0000_8000_0000_0000u64,   // non-canonical
            0xFFFF_7FFF_FFFF_FFFFu64,   // non-canonical
            0x0000_7FFF_FFFF_F800u64,   // crosses canonical hole for 4 KiB write
            u64::MAX - 0x100,           // wraps u64
        ] {
            let ok = world.with_mapped(|| {
                // SAFETY: Invalid VA fails upfront before any table walk.
                unsafe {
                    copy_to_guest_va_guarded(
                        caller_cr3,
                        slat_cr3,
                        bad_va,
                        straddle_payload.as_ptr(),
                        PAGE_SIZE,
                        guard,
                    )
                }
            });
            assert!(!ok, "invalid VA {bad_va:#x} must be rejected");
        }

        let empty_guard = PhysMemGuard {
            ram_ranges: Some(&[]),
            ..guard
        };
        assert!(!unsafe {
            copy_to_guest_va_guarded(
                caller_cr3,
                slat_cr3,
                large_va,
                straddle_payload.as_ptr(),
                PAGE_SIZE,
                empty_guard,
            )
        });
        assert!(!unsafe {
            copy_to_guest_va_guarded(
                caller_cr3,
                slat_cr3,
                large_va,
                core::ptr::null(),
                PAGE_SIZE,
                guard,
            )
        });
        assert!(!unsafe {
            copy_to_guest_va_guarded(
                caller_cr3,
                slat_cr3,
                large_va,
                straddle_payload.as_ptr(),
                0,
                guard,
            )
        });
        // Oversized transfer exceeding `MAX_GUARDED_WRITE_CHUNKS` (`65` pages) fails upfront.
        let oversized = vec![0x42u8; (MAX_GUARDED_WRITE_CHUNKS + 1) * PAGE_SIZE];
        assert!(!unsafe {
            copy_to_guest_va_guarded(
                caller_cr3,
                slat_cr3,
                large_va,
                oversized.as_ptr(),
                oversized.len(),
                guard,
            )
        });

        // 4. Real public `write_virt_guarded` fails closed upfront without calling `arch::slat_cr3`
        //    on invalid inputs and on a fail-closed empty global RAM map.
        assert!(!unsafe {
            write_virt_guarded(caller_cr3, 0, straddle_payload.as_ptr(), PAGE_SIZE)
        });
        assert!(!unsafe {
            write_virt_guarded(
                caller_cr3,
                0x0000_8000_0000_0000,
                straddle_payload.as_ptr(),
                PAGE_SIZE,
            )
        });
        assert!(!unsafe {
            write_virt_guarded(
                caller_cr3,
                0x0000_7FFF_FFFF_F800,
                straddle_payload.as_ptr(),
                PAGE_SIZE,
            )
        });
        assert!(!unsafe { write_virt_guarded(caller_cr3, large_va, core::ptr::null(), PAGE_SIZE) });
        assert!(!unsafe { write_virt_guarded(caller_cr3, large_va, straddle_payload.as_ptr(), 0) });
        assert!(!unsafe {
            write_virt_guarded(caller_cr3, large_va, oversized.as_ptr(), oversized.len())
        });
        test_guard_sync::with_exclusive_phys_mem_guard(|| {
            let bad_bi = BootInfo {
                ram_map_phys: 0x4000,
                ram_map_count: MAX_RAM_RANGES + 1,
                ..BootInfo::default()
            };
            // SAFETY: Serialized exclusively; malformed RAM map publishes fail-closed `Some(&[])`.
            unsafe { init_phys_mem_guard(&bad_bi) };
            assert!(!unsafe {
                write_virt_guarded(caller_cr3, large_va, straddle_payload.as_ptr(), PAGE_SIZE)
            });
        });
    }

    #[test]
    fn boot_img_guard_release_allows_reclaimed_pages_keeps_heap_protected_and_is_idempotent() {
        test_guard_sync::with_exclusive_phys_mem_guard(|| {
            let mut world = TestWorld::new(64);
            let slat_root = world.new_slat_root();
            let slat_cr3 = TestWorld::slat_cr3(slat_root, 0x01e);
            let (target_root_gpa, _) = world.new_guest_root(slat_root);
            let (caller_root_gpa, _) = world.new_guest_root(slat_root);
            let target_cr3 = TestWorld::guest_cr3(target_root_gpa, 0x018);
            let caller_cr3 = TestWorld::guest_cr3(caller_root_gpa, 0x008);

            let heap_table_page = world.alloc_page();
            let ram_ok_page = world.alloc_page();
            let boot_img_page = world.alloc_page();
            let mmio_page = world.alloc_page();
            let caller_ram_page = world.alloc_page();

            assert_eq!(boot_img_page, ram_ok_page + 1);

            let heap_pa = (heap_table_page * PAGE_SIZE) as u64;
            let ram_pa = (ram_ok_page * PAGE_SIZE) as u64;
            let boot_pa = (boot_img_page * PAGE_SIZE) as u64;
            let mmio_pa = (mmio_page * PAGE_SIZE) as u64;
            let caller_pa = (caller_ram_page * PAGE_SIZE) as u64;

            // `ram_descriptors` includes `ram_ok_page`, `boot_img_page` (EfiLoaderCode /
            // EfiBootServicesCode reclaimed by Windows), and `caller_ram_page`; excludes
            // `heap_table_page` and `mmio_page`.
            let ram_descriptors = [
                PhysRange {
                    base: ram_ok_page * PAGE_SIZE,
                    size: 2 * PAGE_SIZE,
                },
                PhysRange {
                    base: caller_ram_page * PAGE_SIZE,
                    size: PAGE_SIZE,
                },
            ];
            // SAFETY: `heap_table_page` is 4 KiB-aligned inside `world.ram` with room for 2 entries.
            unsafe {
                let dst = world.ram.base().add(heap_pa as usize).cast::<PhysRange>();
                dst.add(0).write(ram_descriptors[0]);
                dst.add(1).write(ram_descriptors[1]);
            }

            let bi = BootInfo {
                heap_range: PhysRange {
                    base: heap_pa as usize,
                    size: PAGE_SIZE,
                },
                boot_img: PhysRange {
                    base: boot_pa as usize,
                    size: PAGE_SIZE,
                },
                ram_map_phys: heap_pa as usize,
                ram_map_count: ram_descriptors.len(),
                ..BootInfo::default()
            };

            world.with_mapped(|| {
                // SAFETY: Serialized exclusively; `heap_pa` holds 2 initialized `PhysRange`s.
                unsafe { init_phys_mem_guard(&bi) };
            });

            // Clobber the handoff table page with heap canary to verify heap protection.
            world.ram.fill_page(heap_table_page, 0xCC);
            world.ram.fill_page(boot_img_page, 0xB7);
            world.ram.fill_page(mmio_page, 0xDF);

            let kernel_payload = pattern_bytes(256, 33);
            world.ram.write_bytes(ram_pa as usize, &kernel_payload);

            // Map SLAT entries (non-identity GPAs + direct identity GPA for physical mode tests).
            let gpa_ram = 0x0080_0000usize;
            let gpa_boot_alias = 0x0080_1000usize;
            let gpa_heap_alias = 0x0080_2000usize;
            let gpa_mmio = 0x0080_3000usize;
            let gpa_caller = 0x0090_0000usize;

            world.map_slat_4k(slat_root, gpa_ram, ram_pa, 0x7);
            world.map_slat_4k(slat_root, gpa_boot_alias, boot_pa, 0x7);
            world.map_slat_4k(slat_root, boot_pa as usize, boot_pa, 0x7);
            world.map_slat_4k(slat_root, gpa_heap_alias, heap_pa, 0x7);
            world.map_slat_4k(slat_root, heap_pa as usize, heap_pa, 0x7);
            world.map_slat_4k(slat_root, gpa_mmio, mmio_pa, 0x7);
            world.map_slat_4k(slat_root, gpa_caller, caller_pa, 0x7);

            // Target VAs (kernel upper half so `probe_kernel_va_with_slat_and_guard` also applies).
            let target_ram_va = make_va(0x140, 0x01, 0x01, 0x00, 0) as u64;
            let target_boot_va = target_ram_va + PAGE_SIZE as u64;
            let target_heap_va = target_ram_va + 2 * PAGE_SIZE as u64;
            let target_mmio_va = target_ram_va + 3 * PAGE_SIZE as u64;
            world.map_guest_4k(slat_root, target_root_gpa, target_ram_va as usize, gpa_ram as u64, 0x3);
            world.map_guest_4k(
                slat_root,
                target_root_gpa,
                target_boot_va as usize,
                gpa_boot_alias as u64,
                0x3,
            );
            world.map_guest_4k(
                slat_root,
                target_root_gpa,
                target_heap_va as usize,
                gpa_heap_alias as u64,
                0x3,
            );
            world.map_guest_4k(
                slat_root,
                target_root_gpa,
                target_mmio_va as usize,
                gpa_mmio as u64,
                0x3,
            );

            // Caller VAs: normal staging page, staging page landing in reclaimed `boot_img`,
            // and staging page aliased to `heap_range`.
            let caller_ram_va = make_va(0x040, 0x01, 0x01, 0x00, 0) as u64;
            let caller_boot_staging_va = caller_ram_va + PAGE_SIZE as u64;
            let caller_heap_staging_va = caller_ram_va + 2 * PAGE_SIZE as u64;
            world.map_guest_4k(slat_root, caller_root_gpa, caller_ram_va as usize, gpa_caller as u64, 0x3);
            world.map_guest_4k(
                slat_root,
                caller_root_gpa,
                caller_boot_staging_va as usize,
                gpa_boot_alias as u64,
                0x3,
            );
            world.map_guest_4k(
                slat_root,
                caller_root_gpa,
                caller_heap_staging_va as usize,
                gpa_heap_alias as u64,
                0x3,
            );

            // 1. BEFORE WIPE/RELEASE: `boot_img` and `heap_range` are both rejected everywhere.
            assert!(!is_boot_img_guard_released());
            let before = active_phys_mem_guard();
            assert_eq!(
                before.boot_img,
                PhysGuardRange::from_start_end(boot_pa, boot_pa + PAGE_SIZE as u64)
            );
            assert_eq!(
                before.heap_range,
                PhysGuardRange::from_start_end(heap_pa, heap_pa + PAGE_SIZE as u64)
            );
            assert!(!before.is_phys_range_allowed(boot_pa, PAGE_SIZE as u64));
            assert!(!before.is_phys_range_allowed(heap_pa, PAGE_SIZE as u64));
            assert!(!before.is_phys_range_allowed(mmio_pa, PAGE_SIZE as u64));
            assert!(before.is_phys_range_allowed(ram_pa, PAGE_SIZE as u64));

            // Kernel read into a caller staging buffer located at `boot_img` fails before wipe.
            let staging_in_boot_req = MemOpRequest {
                target_cr3: target_cr3.raw(),
                target_addr: target_ram_va,
                buf_va: caller_boot_staging_va,
                len: 256,
                flags: 0,
            };
            let target_in_boot_virt_req = MemOpRequest {
                target_cr3: target_cr3.raw(),
                target_addr: target_boot_va,
                buf_va: caller_ram_va,
                len: 256,
                flags: 0,
            };
            let target_in_boot_phys_req = MemOpRequest {
                target_cr3: 0,
                target_addr: boot_pa,
                buf_va: caller_ram_va,
                len: 256,
                flags: MEM_OP_FLAG_PHYSICAL,
            };
            for req in [
                staging_in_boot_req,
                target_in_boot_virt_req,
                target_in_boot_phys_req,
            ] {
                world.with_mapped(|| {
                    // SAFETY: Active guard rejects `boot_img` before dereferencing.
                    unsafe {
                        assert_eq!(
                            mem_read_with_slat(caller_cr3, slat_cr3, req),
                            MemOpResponse::new(HcMemStatus::InvalidAddress, 0)
                        );
                        assert_eq!(
                            mem_write_with_slat(caller_cr3, slat_cr3, req),
                            MemOpResponse::new(HcMemStatus::InvalidAddress, 0)
                        );
                    }
                });
            }
            // Other guard consumers (`copy_from_guest_va_guarded`, `copy_to_guest_va_guarded`,
            // `probe_kernel_va_with_slat_and_guard`) also reject `boot_img` before wipe.
            let mut host_tmp = [0u8; 64];
            world.with_mapped(|| {
                // SAFETY: Active guard rejects `boot_img` before accessing it.
                unsafe {
                    assert!(!copy_from_guest_va_guarded(
                        caller_cr3,
                        slat_cr3,
                        caller_boot_staging_va,
                        host_tmp.as_mut_ptr(),
                        host_tmp.len(),
                        before,
                    ));
                    assert!(!copy_to_guest_va_guarded(
                        caller_cr3,
                        slat_cr3,
                        caller_boot_staging_va,
                        kernel_payload.as_ptr(),
                        64,
                        before,
                    ));
                    assert!(!probe_kernel_va_with_slat_and_guard(
                        target_cr3,
                        slat_cr3,
                        target_boot_va,
                        before,
                    ));
                }
            });
            // Boot image and heap canaries must remain untouched before release.
            assert!(
                world
                    .ram
                    .read_vec(boot_pa as usize, PAGE_SIZE)
                    .iter()
                    .all(|&b| b == 0xB7)
            );
            assert!(
                world
                    .ram
                    .read_vec(heap_pa as usize, PAGE_SIZE)
                    .iter()
                    .all(|&b| b == 0xCC)
            );

            // 2. AFTER WIPE/RELEASE: simulate wipe zeroing, then release `boot_img` protection.
            world.ram.fill_page(boot_img_page, 0x00);
            release_boot_img_guard();
            assert!(is_boot_img_guard_released());

            let after = active_phys_mem_guard();
            assert_eq!(after.boot_img, PhysGuardRange::EMPTY);
            assert_eq!(
                after.heap_range,
                PhysGuardRange::from_start_end(heap_pa, heap_pa + PAGE_SIZE as u64)
            );
            assert_eq!(after.ram_ranges, before.ram_ranges);
            assert!(after.is_phys_range_allowed(boot_pa, PAGE_SIZE as u64));
            assert!(!after.is_phys_range_allowed(heap_pa, PAGE_SIZE as u64));
            assert!(!after.is_phys_range_allowed(mmio_pa, PAGE_SIZE as u64));

            // Caller staging buffer landing in reclaimed `boot_img` now succeeds for MemRead.
            let resp_staging_read = world.with_mapped(|| {
                // SAFETY: Reclaimed `boot_img` is now permitted; both pages are mapped in `world`.
                unsafe { mem_read_with_slat(caller_cr3, slat_cr3, staging_in_boot_req) }
            });
            assert_eq!(resp_staging_read, MemOpResponse::new(HcMemStatus::Ok, 256));
            assert_eq!(world.ram.read_vec(boot_pa as usize, 256), kernel_payload);

            // Caller staging buffer landing in reclaimed `boot_img` now succeeds for MemWrite.
            let write_back = pattern_bytes(256, 77);
            world.ram.write_bytes(boot_pa as usize, &write_back);
            let resp_staging_write = world.with_mapped(|| {
                // SAFETY: Reclaimed `boot_img` is now permitted; both pages are mapped in `world`.
                unsafe { mem_write_with_slat(caller_cr3, slat_cr3, staging_in_boot_req) }
            });
            assert_eq!(resp_staging_write, MemOpResponse::new(HcMemStatus::Ok, 256));
            assert_eq!(world.ram.read_vec(ram_pa as usize, 256), write_back);

            // Virtual and physical targets in former `boot_img` also succeed.
            let resp_virt_target = world.with_mapped(|| {
                // SAFETY: Reclaimed `boot_img` is permitted and mapped.
                unsafe { mem_read_with_slat(caller_cr3, slat_cr3, target_in_boot_virt_req) }
            });
            assert_eq!(resp_virt_target, MemOpResponse::new(HcMemStatus::Ok, 256));
            assert_eq!(world.ram.read_vec(caller_pa as usize, 256), write_back);

            let phys_write_data = pattern_bytes(256, 111);
            world.ram.write_bytes(caller_pa as usize, &phys_write_data);
            let resp_phys_target = world.with_mapped(|| {
                // SAFETY: Reclaimed `boot_img` is permitted and mapped.
                unsafe { mem_write_with_slat(caller_cr3, slat_cr3, target_in_boot_phys_req) }
            });
            assert_eq!(resp_phys_target, MemOpResponse::new(HcMemStatus::Ok, 256));
            assert_eq!(world.ram.read_vec(boot_pa as usize, 256), phys_write_data);

            // Other guard consumers (`copy_from_guest_va_guarded`, `copy_to_guest_va_guarded`,
            // `probe_kernel_va_with_slat_and_guard`) now accept former `boot_img` via
            // `active_phys_mem_guard()`.
            world.with_mapped(|| {
                // SAFETY: Reclaimed `boot_img` is permitted and mapped in `world`.
                unsafe {
                    assert!(copy_from_guest_va_guarded(
                        caller_cr3,
                        slat_cr3,
                        caller_boot_staging_va,
                        host_tmp.as_mut_ptr(),
                        host_tmp.len(),
                        after,
                    ));
                    assert_eq!(&host_tmp[..], &phys_write_data[..64]);

                    let flush_bytes = pattern_bytes(64, 145);
                    assert!(copy_to_guest_va_guarded(
                        caller_cr3,
                        slat_cr3,
                        caller_boot_staging_va,
                        flush_bytes.as_ptr(),
                        flush_bytes.len(),
                        after,
                    ));
                    assert_eq!(world.ram.read_vec(boot_pa as usize, 64), flush_bytes);

                    assert!(probe_kernel_va_with_slat_and_guard(
                        target_cr3,
                        slat_cr3,
                        target_boot_va,
                        after,
                    ));
                }
            });

            // 3. `heap_range` and MMIO MUST remain permanently rejected after release.
            let permanent_rejects = [
                MemOpRequest {
                    target_cr3: target_cr3.raw(),
                    target_addr: target_heap_va,
                    buf_va: caller_ram_va,
                    len: 64,
                    flags: 0,
                },
                MemOpRequest {
                    target_cr3: 0,
                    target_addr: heap_pa,
                    buf_va: caller_ram_va,
                    len: 64,
                    flags: MEM_OP_FLAG_PHYSICAL,
                },
                MemOpRequest {
                    target_cr3: target_cr3.raw(),
                    target_addr: target_ram_va,
                    buf_va: caller_heap_staging_va,
                    len: 64,
                    flags: 0,
                },
                MemOpRequest {
                    target_cr3: target_cr3.raw(),
                    target_addr: target_mmio_va,
                    buf_va: caller_ram_va,
                    len: 64,
                    flags: 0,
                },
            ];
            for req in permanent_rejects {
                world.with_mapped(|| {
                    // SAFETY: Guard rejects `heap_range` and MMIO before dereferencing.
                    unsafe {
                        assert_eq!(
                            mem_read_with_slat(caller_cr3, slat_cr3, req),
                            MemOpResponse::new(HcMemStatus::InvalidAddress, 0)
                        );
                        assert_eq!(
                            mem_write_with_slat(caller_cr3, slat_cr3, req),
                            MemOpResponse::new(HcMemStatus::InvalidAddress, 0)
                        );
                    }
                });
            }
            // Upfront `mem_read`/`mem_write` physical precheck still rejects `heap_range` before
            // reading `arch::{guest,slat}_cr3`.
            let heap_phys_req = MemOpRequest {
                target_cr3: 0,
                target_addr: heap_pa,
                buf_va: caller_ram_va,
                len: 64,
                flags: MEM_OP_FLAG_PHYSICAL,
            };
            // SAFETY: Upfront `precheck_request` rejects `heap_range` before any `arch` read.
            unsafe {
                assert_eq!(
                    mem_read(heap_phys_req),
                    MemOpResponse::new(HcMemStatus::InvalidAddress, 0)
                );
                assert_eq!(
                    mem_write(heap_phys_req),
                    MemOpResponse::new(HcMemStatus::InvalidAddress, 0)
                );
            }
            world.with_mapped(|| {
                // SAFETY: Guard rejects `heap_range` and MMIO before dereferencing.
                unsafe {
                    assert!(!copy_from_guest_va_guarded(
                        caller_cr3,
                        slat_cr3,
                        caller_heap_staging_va,
                        host_tmp.as_mut_ptr(),
                        host_tmp.len(),
                        after,
                    ));
                    assert!(!copy_to_guest_va_guarded(
                        caller_cr3,
                        slat_cr3,
                        caller_heap_staging_va,
                        kernel_payload.as_ptr(),
                        64,
                        after,
                    ));
                    assert!(!probe_kernel_va_with_slat_and_guard(
                        target_cr3,
                        slat_cr3,
                        target_heap_va,
                        after,
                    ));
                    assert!(!probe_kernel_va_with_slat_and_guard(
                        target_cr3,
                        slat_cr3,
                        target_mmio_va,
                        after,
                    ));
                }
            });
            assert!(
                world
                    .ram
                    .read_vec(heap_pa as usize, PAGE_SIZE)
                    .iter()
                    .all(|&b| b == 0xCC)
            );
            assert!(
                world
                    .ram
                    .read_vec(mmio_pa as usize, PAGE_SIZE)
                    .iter()
                    .all(|&b| b == 0xDF)
            );

            // 4. Repeated `release_boot_img_guard()` calls are strictly idempotent.
            for _ in 0..3 {
                release_boot_img_guard();
                assert!(is_boot_img_guard_released());
                assert_eq!(active_phys_mem_guard(), after);
            }
            assert!(active_phys_mem_guard().is_phys_range_allowed(boot_pa, PAGE_SIZE as u64));
            assert!(!active_phys_mem_guard().is_phys_range_allowed(heap_pa, PAGE_SIZE as u64));
            assert!(!active_phys_mem_guard().is_phys_range_allowed(mmio_pa, PAGE_SIZE as u64));

            // 5. Re-running `init_phys_mem_guard` resets `BOOT_IMG_WIPED` back to `false`.
            let no_map_bi = BootInfo {
                heap_range: bi.heap_range,
                boot_img: bi.boot_img,
                ..BootInfo::default()
            };
            // SAFETY: Serialized exclusively; `ram_map_phys == 0` so no memory is read.
            unsafe { init_phys_mem_guard(&no_map_bi) };
            assert!(!is_boot_img_guard_released());
            assert_eq!(active_phys_mem_guard().boot_img, before.boot_img);
            assert!(!active_phys_mem_guard().is_phys_range_allowed(boot_pa, PAGE_SIZE as u64));
            assert!(!active_phys_mem_guard().is_phys_range_allowed(heap_pa, PAGE_SIZE as u64));
        });
    }

    #[test]
    fn boot_img_guard_concurrent_mem_ops_and_double_release_are_monotonic_and_safe() {
        #[cfg(miri)]
        const READER_THREADS: usize = 3;
        #[cfg(not(miri))]
        const READER_THREADS: usize = 6;

        #[cfg(miri)]
        const POST_RELEASE_ITERS: usize = 4;
        #[cfg(not(miri))]
        const POST_RELEASE_ITERS: usize = 32;

        #[derive(Clone, Copy)]
        struct SyncRamBase(*mut u8);
        impl SyncRamBase {
            fn as_ptr(self) -> *mut u8 {
                self.0
            }
        }
        // SAFETY: `world.ram` lives for the entire `std::thread::scope`; page tables and
        // `ram_ok_page` are strictly read-only during worker execution, and each worker writes
        // exclusively to its own disjoint 64-byte slot in `boot_img_page`.
        unsafe impl Send for SyncRamBase {}
        unsafe impl Sync for SyncRamBase {}

        test_guard_sync::with_exclusive_phys_mem_guard(|| {
            let mut world = TestWorld::new(64);
            let slat_root = world.new_slat_root();
            let slat_cr3 = TestWorld::slat_cr3(slat_root, 0x01e);
            let (target_root_gpa, _) = world.new_guest_root(slat_root);
            let (caller_root_gpa, _) = world.new_guest_root(slat_root);
            let target_cr3 = TestWorld::guest_cr3(target_root_gpa, 0x018);
            let caller_cr3 = TestWorld::guest_cr3(caller_root_gpa, 0x008);

            let heap_table_page = world.alloc_page();
            let ram_ok_page = world.alloc_page();
            let boot_img_page = world.alloc_page();
            let mmio_page = world.alloc_page();
            assert_eq!(boot_img_page, ram_ok_page + 1);

            let heap_pa = (heap_table_page * PAGE_SIZE) as u64;
            let ram_pa = (ram_ok_page * PAGE_SIZE) as u64;
            let boot_pa = (boot_img_page * PAGE_SIZE) as u64;
            let mmio_pa = (mmio_page * PAGE_SIZE) as u64;

            let ram_descriptors = [PhysRange {
                base: ram_ok_page * PAGE_SIZE,
                size: 2 * PAGE_SIZE,
            }];
            // SAFETY: `heap_pa` is 4 KiB-aligned inside `world.ram` with room for 1 entry.
            unsafe {
                world
                    .ram
                    .base()
                    .add(heap_pa as usize)
                    .cast::<PhysRange>()
                    .write(ram_descriptors[0]);
            }

            let bi = BootInfo {
                heap_range: PhysRange {
                    base: heap_pa as usize,
                    size: PAGE_SIZE,
                },
                boot_img: PhysRange {
                    base: boot_pa as usize,
                    size: PAGE_SIZE,
                },
                ram_map_phys: heap_pa as usize,
                ram_map_count: ram_descriptors.len(),
                ..BootInfo::default()
            };
            world.with_mapped(|| {
                // SAFETY: Serialized exclusively; `heap_pa` holds 1 initialized `PhysRange`.
                unsafe { init_phys_mem_guard(&bi) };
            });

            world.ram.fill_page(heap_table_page, 0xCC);
            world.ram.fill_page(boot_img_page, 0x00);
            let src_payload = pattern_bytes(64, 53);
            world.ram.write_bytes(ram_pa as usize, &src_payload);

            let gpa_ram = 0x0080_0000usize;
            let gpa_boot = 0x0080_1000usize;
            let gpa_heap = 0x0080_2000usize;
            world.map_slat_4k(slat_root, gpa_ram, ram_pa, 0x7);
            world.map_slat_4k(slat_root, gpa_boot, boot_pa, 0x7);
            world.map_slat_4k(slat_root, gpa_heap, heap_pa, 0x7);

            let target_ram_va = make_va(0x140, 0x01, 0x01, 0x00, 0) as u64;
            let target_heap_va = target_ram_va + PAGE_SIZE as u64;
            let caller_boot_va = make_va(0x040, 0x01, 0x01, 0x00, 0) as u64;
            world.map_guest_4k(slat_root, target_root_gpa, target_ram_va as usize, gpa_ram as u64, 0x3);
            world.map_guest_4k(
                slat_root,
                target_root_gpa,
                target_heap_va as usize,
                gpa_heap as u64,
                0x3,
            );
            world.map_guest_4k(
                slat_root,
                caller_root_gpa,
                caller_boot_va as usize,
                gpa_boot as u64,
                0x3,
            );

            let ram_base = SyncRamBase(world.ram.base());
            let observed_pre_reject = AtomicUsize::new(0);

            std::thread::scope(|s| {
                let mut readers = Vec::with_capacity(READER_THREADS);
                for worker_id in 0..READER_THREADS {
                    let slot_off = (worker_id * 64) as u64;
                    let observed_ref = &observed_pre_reject;
                    let expected = &src_payload;

                    readers.push(s.spawn(move || {
                        let boot_staging_req = MemOpRequest {
                            target_cr3: target_cr3.raw(),
                            target_addr: target_ram_va,
                            buf_va: caller_boot_va + slot_off,
                            len: 64,
                            flags: 0,
                        };
                        let heap_req = MemOpRequest {
                            target_cr3: target_cr3.raw(),
                            target_addr: target_heap_va,
                            buf_va: caller_boot_va + slot_off,
                            len: 64,
                            flags: 0,
                        };

                        // SAFETY: `ram_base` stays live for the scope; all page tables and
                        // `ram_ok_page` are read-only, and `[boot_pa + slot_off..+64)` is
                        // exclusively owned by this worker.
                        let base_ptr = ram_base.as_ptr();
                        unsafe {
                            with_identity_map(base_ptr, || {
                                // First observe pre-release rejection at least once.
                                let g0 = active_phys_mem_guard();
                                assert_eq!(
                                    mem_read_with_slat_and_guard(
                                        caller_cr3,
                                        slat_cr3,
                                        boot_staging_req,
                                        g0,
                                    ),
                                    MemOpResponse::new(HcMemStatus::InvalidAddress, 0)
                                );
                                assert_eq!(
                                    mem_read_with_slat_and_guard(
                                        caller_cr3,
                                        slat_cr3,
                                        heap_req,
                                        g0,
                                    ),
                                    MemOpResponse::new(HcMemStatus::InvalidAddress, 0)
                                );
                                observed_ref.fetch_add(1, Ordering::Release);

                                let mut saw_ok = false;
                                let mut post_ok_count = 0usize;
                                while post_ok_count < POST_RELEASE_ITERS {
                                    let g = active_phys_mem_guard();
                                    // `heap_range` and MMIO are always rejected.
                                    assert!(!g.is_phys_range_allowed(heap_pa, PAGE_SIZE as u64));
                                    assert!(!g.is_phys_range_allowed(mmio_pa, PAGE_SIZE as u64));
                                    assert_eq!(
                                        mem_read_with_slat_and_guard(
                                            caller_cr3,
                                            slat_cr3,
                                            heap_req,
                                            g,
                                        ),
                                        MemOpResponse::new(HcMemStatus::InvalidAddress, 0)
                                    );

                                    let resp = mem_read_with_slat_and_guard(
                                        caller_cr3,
                                        slat_cr3,
                                        boot_staging_req,
                                        g,
                                    );
                                    if resp == MemOpResponse::new(HcMemStatus::Ok, 64) {
                                        saw_ok = true;
                                        post_ok_count += 1;
                                    } else {
                                        assert!(
                                            !saw_ok,
                                            "boot_img guard must be monotonic once released"
                                        );
                                        assert_eq!(
                                            resp,
                                            MemOpResponse::new(HcMemStatus::InvalidAddress, 0)
                                        );
                                        std::thread::yield_now();
                                    }
                                }

                                // Verify our private staging slot in former `boot_img` received
                                // exact bytes from `ram_ok_page`.
                                let slot_ptr = base_ptr.add(boot_pa as usize + slot_off as usize);
                                let got = core::slice::from_raw_parts(slot_ptr, 64);
                                assert_eq!(got, expected.as_slice());
                            });
                        }
                    }));
                }

                // Wait until every reader thread has observed pre-release rejection.
                while observed_pre_reject.load(Ordering::Acquire) < READER_THREADS {
                    std::thread::yield_now();
                }

                // Two releaser threads race to call `release_boot_img_guard()` concurrently to
                // validate concurrent double-release idempotency.
                let rel1 = s.spawn(|| {
                    release_boot_img_guard();
                    release_boot_img_guard();
                });
                let rel2 = s.spawn(|| {
                    release_boot_img_guard();
                    release_boot_img_guard();
                });

                rel1.join().expect("releaser 1 panicked");
                rel2.join().expect("releaser 2 panicked");
                for reader in readers {
                    reader.join().expect("concurrent reader panicked");
                }
            });

            assert!(is_boot_img_guard_released());
            assert!(
                world
                    .ram
                    .read_vec(heap_pa as usize, PAGE_SIZE)
                    .iter()
                    .all(|&b| b == 0xCC)
            );
        });
    }
}
