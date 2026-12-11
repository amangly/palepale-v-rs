//! Guest physical/virtual translation and memory-copy helpers from
//! `hyperv-attachment/src/mem/guest.hpp`.
//!
//! Includes the coordinator-signed leaf-GPA SLAT translation fix for host copies
//! (`docs/PORTING.md` §5 #32), deliberate overlap-permitting per-chunk
//! `core::ptr::copy` in ascending page-bounded chunk order (`docs/PORTING.md`
//! §5 #33, not whole-range `memmove`), and separate ordinary-paging versus SLAT
//! presence semantics (`docs/PORTING.md` §5 #12).

use crate::arch::defs::{PAGE_MASK, PAGE_SIZE, PhysAddr};
use crate::mem::{copy_virt_with, map_phys, translate_slat, translate_va_with};
use ia32::cr::Cr3;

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

const _: () = {
    assert!(core::mem::size_of::<usize>() == 8);
    assert!(core::mem::size_of::<PhysAddr>() == 8);
    assert!(PAGE_SIZE == 0x1000);
    assert!(PAGE_MASK == 0x0fff);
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
}
