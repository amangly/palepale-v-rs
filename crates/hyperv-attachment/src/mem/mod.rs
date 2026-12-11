//! Page-table walking and page-bounded copies from `mem/mem.hpp` and `mem/mem.cpp`.

pub mod alloc;
pub mod guest;
pub mod map;

pub use map::{map_phys, pfn_for_map, phys_for_map};

use crate::arch::defs::{
    LARGE_PAGE_1GB_SHIFT, LARGE_PAGE_SHIFT, PAGE_MASK, PAGE_SHIFT, PAGE_SIZE, PhysAddr, VirtAddr,
};
use ia32::cr::Cr3;
use ia32::paging::{Pde2Mb64, Pde64, Pdpte1Gb64, Pdpte64, Pml4e64, Pte64};

/// Walk ordinary x86-64/AMD NPT tables through a supplied physical mapper.
/// Zero means unmapped, preserving the reference's physical-zero sentinel.
///
/// # Safety
/// Every non-null pointer returned by `map_pa` must reference at least 512
/// initialized, 8-byte-aligned `u64` entries for the duration of its read.
/// Tables must remain alive; callers serialize software mutation and prevent
/// Rust data races. Volatile reads observe hardware updates but provide
/// neither locking nor a snapshot. The mapper must uphold provenance and
/// aliasing for every returned pointer. Returning null stops the walk before
/// dereferencing that level.
#[must_use]
#[inline]
pub unsafe fn translate_va_with<F>(cr3: Cr3, va: usize, map_pa: F) -> PhysAddr
where
    F: FnMut(usize) -> *const u64,
{
    // SAFETY: Forwarded mapper/table invariants are the caller's contract.
    unsafe { translate_impl::<false, F>(cr3, va, map_pa) }
}

/// Walk the current platform's SLAT format (Intel EPT or AMD NPT).
///
/// # Safety
/// Same requirements as [`translate_va_with`]. `cr3` must describe the selected
/// feature's SLAT format, not an ordinary guest page table on Intel.
#[must_use]
#[inline]
pub unsafe fn translate_slat_with<F>(cr3: Cr3, va: usize, map_pa: F) -> PhysAddr
where
    F: FnMut(usize) -> *const u64,
{
    // SAFETY: Forwarded mapper/table invariants are the caller's contract.
    unsafe { translate_impl::<{ cfg!(feature = "intel") }, F>(cr3, va, map_pa) }
}

#[inline]
const fn entry_present<const EPT: bool>(entry: u64) -> bool {
    entry & (if EPT { 7 } else { 1 }) != 0
}

// The C++ walk is shared, but EPT tests R|W|X instead of ordinary Present.
#[inline]
unsafe fn translate_impl<const EPT: bool, F>(cr3: Cr3, va_raw: usize, mut map_pa: F) -> PhysAddr
where
    F: FnMut(usize) -> *const u64,
{
    let va = VirtAddr(va_raw as u64);
    let pml4 = map_pa((cr3.address_of_page_directory() << PAGE_SHIFT) as usize);
    if pml4.is_null() {
        return 0;
    }
    // SAFETY: The caller guarantees a live aligned 512-entry mapped table.
    let pml4e = Pml4e64(unsafe { pml4.add(va.pml4e()).read_volatile() });
    if !entry_present::<EPT>(pml4e.0) {
        return 0;
    }

    let pdpt = map_pa((pml4e.page_frame_number() << PAGE_SHIFT) as usize);
    if pdpt.is_null() {
        return 0;
    }
    // SAFETY: The caller guarantees a live aligned 512-entry mapped table.
    let pdpte = Pdpte64(unsafe { pdpt.add(va.pdpte()).read_volatile() });
    if !entry_present::<EPT>(pdpte.0) {
        return 0;
    }
    if pdpte.large_page() {
        let large = Pdpte1Gb64(pdpte.0);
        return (large.page_frame_number() << LARGE_PAGE_1GB_SHIFT)
            | ((va.pde() as u64) << LARGE_PAGE_SHIFT)
            | ((va.pte() as u64) << PAGE_SHIFT)
            | va.off() as u64;
    }

    let pd = map_pa((pdpte.page_frame_number() << PAGE_SHIFT) as usize);
    if pd.is_null() {
        return 0;
    }
    // SAFETY: The caller guarantees a live aligned 512-entry mapped table.
    let pde = Pde64(unsafe { pd.add(va.pde()).read_volatile() });
    if !entry_present::<EPT>(pde.0) {
        return 0;
    }
    if pde.large_page() {
        let large = Pde2Mb64(pde.0);
        return (large.page_frame_number() << LARGE_PAGE_SHIFT)
            | ((va.pte() as u64) << PAGE_SHIFT)
            | va.off() as u64;
    }

    let ptbl = map_pa((pde.page_frame_number() << PAGE_SHIFT) as usize);
    if ptbl.is_null() {
        return 0;
    }
    // SAFETY: The caller guarantees a live aligned 512-entry mapped table.
    let pte = Pte64(unsafe { ptbl.add(va.pte()).read_volatile() });
    if !entry_present::<EPT>(pte.0) {
        return 0;
    }
    (pte.page_frame_number() << PAGE_SHIFT) | va.off() as u64
}

/// Walk ordinary tables using the attachment's identity mapping.
///
/// # Safety
/// All tables reached by `cr3` must be mapped at the identity base, live,
/// readable and aligned; uphold all [`translate_va_with`] requirements.
#[must_use]
#[inline]
pub unsafe fn translate_va(cr3: Cr3, va: usize) -> PhysAddr {
    // SAFETY: The caller establishes identity-map validity for the whole walk.
    unsafe { translate_va_with(cr3, va, |pa| map_phys::<u64>(pa).cast_const()) }
}

/// Walk EPT/NPT using the attachment's identity mapping.
///
/// # Safety
/// Uphold [`translate_slat_with`] requirements and identity-map validity for
/// every table that the walk may access.
#[must_use]
#[inline]
pub unsafe fn translate_slat(cr3: Cr3, va: usize) -> PhysAddr {
    // SAFETY: The caller establishes identity-map validity and the SLAT format.
    unsafe { translate_slat_with(cr3, va, |pa| map_phys::<u64>(pa).cast_const()) }
}

/// Copy bytes between virtual address spaces in ascending page-bounded chunks.
/// A null resolution returns false after preserving any already-copied prefix.
///
/// Per `docs/PORTING.md` §5 #33, each resolved chunk uses overlap-permitting
/// [`core::ptr::copy`] (temporary-snapshot semantics within that chunk,
/// differing from reference `cstd::crt::memcpy` (`__movsb`) forward
/// byte-by-byte behavior on intra-chunk right-overlap). This is **not**
/// whole-range `memmove`: chunks are processed in strictly ascending cursor
/// order, so writes to earlier chunks may affect bytes read by later chunks.
///
/// # Safety
/// When `size == 0`, no tables, mappings, or buffers are accessed and `resolve`
/// is never called; address and `Cr3` arguments may be arbitrary.
/// For `size > 0`, `resolve` is called for `curr_src` first; a null return
/// aborts immediately before resolving `curr_dest` or dereferencing any pointer.
/// A null `curr_dest` return aborts immediately without dereferencing `src_ptr`.
/// Whenever both `src_ptr` and `dest_ptr` are non-null for an iteration, let
/// `chunk = remaining.min(PAGE_SIZE - (curr_src & PAGE_MASK)).min(PAGE_SIZE - (curr_dest & PAGE_MASK))`:
/// `src_ptr` must be valid for reading `chunk` initialized bytes and remain valid
/// across the peer `resolve(dest_cr3, curr_dest)` lookup and copy; `dest_ptr`
/// must be valid for writing `chunk` bytes; both pointers must carry valid
/// provenance (sharing compatible raw provenance whenever ranges overlap within
/// a chunk or across earlier and later chunk resolutions), be free of data
/// races, and preserve live tables, mappings, and ownership/metadata required
/// by ongoing or later resolutions.
/// Virtual cursors must not wrap except for the unused cursor after the last byte.
#[inline]
pub unsafe fn copy_virt_with<F>(
    src_cr3: Cr3,
    src: usize,
    dest_cr3: Cr3,
    dest: usize,
    size: u64,
    mut resolve: F,
) -> bool
where
    F: FnMut(Cr3, usize) -> *mut u8,
{
    let mut remaining = size;
    let mut curr_src = src;
    let mut curr_dest = dest;
    while remaining > 0 {
        let src_ptr = resolve(src_cr3, curr_src);
        if src_ptr.is_null() {
            return false;
        }
        let dest_ptr = resolve(dest_cr3, curr_dest);
        if dest_ptr.is_null() {
            return false;
        }
        let src_page_left = PAGE_SIZE - (curr_src & PAGE_MASK);
        let dest_page_left = PAGE_SIZE - (curr_dest & PAGE_MASK);
        let chunk = remaining.min(src_page_left.min(dest_page_left) as u64) as usize;
        // SAFETY: The resolver contract guarantees initialized readable source,
        // writable destination, and valid compatible provenance for this
        // `chunk`-byte copy; `ptr::copy` permits intra-chunk overlap
        // (`docs/PORTING.md` §5 #33).
        unsafe { core::ptr::copy(src_ptr, dest_ptr, chunk) };
        curr_src = curr_src.wrapping_add(chunk);
        curr_dest = curr_dest.wrapping_add(chunk);
        remaining -= chunk as u64;
    }
    true
}

/// Copy bytes between ordinary virtual address spaces through the identity map.
///
/// Uses ascending page-bounded [`core::ptr::copy`] per chunk (`docs/PORTING.md`
/// §5 #33): intra-chunk overlap/aliasing uses per-chunk snapshot semantics,
/// whereas cross-chunk overlap observes earlier chunk writes (not whole-range
/// `memmove`).
///
/// # Safety
/// When `size == 0`, no tables, mappings, or buffers are accessed.
/// For `size > 0`, every table reached during translation must satisfy
/// [`translate_va`] and remain live and uncorrupted by destination writes, and
/// every non-null resolved pair must satisfy [`copy_virt_with`]'s per-chunk
/// `chunk`-byte validity (including across the peer destination translation),
/// provenance (compatible raw provenance when ranges alias within or across
/// chunks), initialization, data-race, ownership/metadata, and non-wrapping
/// contracts.
/// A zero physical translation or null identity mapping aborts before
/// dereferencing that chunk (and before translating `dest` when `src` fails).
#[inline]
pub unsafe fn copy_virt(src_cr3: Cr3, src: usize, dest_cr3: Cr3, dest: usize, size: u64) -> bool {
    let resolve = |cr3, va| {
        // SAFETY: The caller guarantees readable, live identity-mapped tables.
        let pa = unsafe { translate_va(cr3, va) };
        if pa == 0 {
            core::ptr::null_mut()
        } else {
            map_phys(pa as usize)
        }
    };
    // SAFETY: The caller guarantees stable tables and valid per-chunk buffers.
    unsafe { copy_virt_with(src_cr3, src, dest_cr3, dest, size, resolve) }
}

/// Copy physical bytes through a supplied mapper in ascending page-bounded chunks.
/// A null mapping returns false after preserving any already-copied prefix.
///
/// Per `docs/PORTING.md` §5 #33, each resolved chunk uses overlap-permitting
/// [`core::ptr::copy`] (not whole-range `memmove`: earlier chunk writes may
/// affect later source chunks).
///
/// # Safety
/// Upholds the same zero-size exemption, checked-null short-circuiting, exact
/// per-chunk `chunk`-byte validity across the peer `map_pa(curr_dest)` lookup,
/// provenance (compatible raw provenance on intra- or cross-chunk overlap),
/// initialization, data-race, stable mapping/ownership, and non-wrapping
/// contracts as [`copy_virt_with`].
#[inline]
unsafe fn copy_phys_with<F>(src: usize, dest: usize, size: u64, mut map_pa: F) -> bool
where
    F: FnMut(usize) -> *mut u8,
{
    let mut remaining = size;
    let mut curr_src = src;
    let mut curr_dest = dest;
    while remaining > 0 {
        let src_ptr = map_pa(curr_src);
        if src_ptr.is_null() {
            return false;
        }
        let dest_ptr = map_pa(curr_dest);
        if dest_ptr.is_null() {
            return false;
        }
        let src_page_left = PAGE_SIZE - (curr_src & PAGE_MASK);
        let dest_page_left = PAGE_SIZE - (curr_dest & PAGE_MASK);
        let chunk = remaining.min(src_page_left.min(dest_page_left) as u64) as usize;
        // SAFETY: Each non-null mapping guarantees initialized readable source,
        // writable destination, and valid compatible provenance for this
        // `chunk`-byte copy; `ptr::copy` permits intra-chunk overlap
        // (`docs/PORTING.md` §5 #33).
        unsafe { core::ptr::copy(src_ptr, dest_ptr, chunk) };
        curr_src = curr_src.wrapping_add(chunk);
        curr_dest = curr_dest.wrapping_add(chunk);
        remaining -= chunk as u64;
    }
    true
}

/// Copy physical bytes using the attachment's identity map.
///
/// Per `docs/PORTING.md` §5 #33, each resolved chunk uses overlap-permitting
/// [`core::ptr::copy`] in ascending page-bounded order (per-chunk temporary
/// snapshot on intra-chunk overlap, differing from reference `cstd::crt::memcpy`
/// (`__movsb`) forward byte smear, and **not** whole-range `memmove`).
///
/// # Safety
/// When `size == 0`, no mappings or buffers are accessed.
/// For `size > 0`, `map_phys(curr_src)` is checked for null before mapping
/// `curr_dest`, and `map_phys(curr_dest)` is checked before dereferencing
/// either pointer. Whenever both pointers are non-null for an iteration, let
/// `chunk = remaining.min(PAGE_SIZE - (curr_src & PAGE_MASK)).min(PAGE_SIZE - (curr_dest & PAGE_MASK))`:
/// `map_phys(curr_src)` must be valid for reading `chunk` initialized bytes
/// (remaining valid across the peer mapping and copy), `map_phys(curr_dest)`
/// must be valid for writing `chunk` bytes, and both `chunk`-byte ranges must
/// have valid provenance (compatible raw provenance when overlapping within or
/// across chunks), be free of data races, and preserve live mappings/ownership
/// invariants. Neither cursor may wrap except for the unused cursor after the
/// last byte.
#[inline]
pub unsafe fn copy_phys(src: usize, dest: usize, size: u64) -> bool {
    // SAFETY: The caller guarantees accessible identity mappings and per-chunk validity.
    unsafe { copy_phys_with(src, dest, size, map_phys::<u8>) }
}

const _: () = {
    use ia32::ept::{EptPde, EptPde2Mb, EptPdpte, EptPdpte1Gb, EptPml4e, EptPte};

    assert!(core::mem::size_of::<usize>() == 8);
    assert!(PAGE_SHIFT == 12);
    assert!(LARGE_PAGE_SHIFT == 21);
    assert!(LARGE_PAGE_1GB_SHIFT == 30);
    assert!(PAGE_SIZE == 0x1000);
    assert!(PAGE_MASK == 0x0fff);

    // Independently pin ordinary Present (bit 0 == 0x1) across all ordinary paging types.
    let mut p_pml4 = Pml4e64(0);
    p_pml4.set_present(true);
    assert!(p_pml4.0 == 0x1);
    let mut p_pdpt = Pdpte64(0);
    p_pdpt.set_present(true);
    assert!(p_pdpt.0 == 0x1);
    let mut p_pdpt1g = Pdpte1Gb64(0);
    p_pdpt1g.set_present(true);
    assert!(p_pdpt1g.0 == 0x1);
    let mut p_pd = Pde64(0);
    p_pd.set_present(true);
    assert!(p_pd.0 == 0x1);
    let mut p_pd2m = Pde2Mb64(0);
    p_pd2m.set_present(true);
    assert!(p_pd2m.0 == 0x1);
    let mut p_pt = Pte64(0);
    p_pt.set_present(true);
    assert!(p_pt.0 == 0x1);

    // Independently pin Intel EPT R (0x1), W (0x2), X (0x4), and R|W|X (0x7) on all EPT types.
    macro_rules! assert_ept_rwx {
        ($ty:ident) => {{
            let mut r = $ty(0);
            r.set_read_access(true);
            assert!(r.0 == 0x1);
            let mut w = $ty(0);
            w.set_write_access(true);
            assert!(w.0 == 0x2);
            let mut x = $ty(0);
            x.set_execute_access(true);
            assert!(x.0 == 0x4);
            let mut rwx = $ty(0);
            rwx.set_read_access(true);
            rwx.set_write_access(true);
            rwx.set_execute_access(true);
            assert!(rwx.0 == 0x7);
        }};
    }
    assert_ept_rwx!(EptPml4e);
    assert_ept_rwx!(EptPdpte);
    assert_ept_rwx!(EptPdpte1Gb);
    assert_ept_rwx!(EptPde);
    assert_ept_rwx!(EptPde2Mb);
    assert_ept_rwx!(EptPte);

    // Pin `entry_present` directly against literal masks.
    let mut flags = 0u64;
    while flags < 8 {
        assert!(entry_present::<false>(flags) == (flags & 0x1 != 0));
        assert!(entry_present::<true>(flags) == (flags & 0x7 != 0));
        flags += 1;
    }
    assert!(!entry_present::<false>(0xffff_ffff_ffff_fff8));
    assert!(!entry_present::<true>(0xffff_ffff_ffff_fff8));

    // Independently pin large_page == 0x80 (bit 7) on ordinary and EPT large-capable entries.
    let mut pdpte = Pdpte64(0);
    pdpte.set_large_page(true);
    assert!(pdpte.0 == 0x80);
    let mut pdpte1g = Pdpte1Gb64(0);
    pdpte1g.set_large_page(true);
    assert!(pdpte1g.0 == 0x80);
    let mut ept_pdpte = EptPdpte(0);
    ept_pdpte.set_large_page(true);
    assert!(ept_pdpte.0 == 0x80);
    let mut ept_pdpte1g = EptPdpte1Gb(0);
    ept_pdpte1g.set_large_page(true);
    assert!(ept_pdpte1g.0 == 0x80);

    let mut pde = Pde64(0);
    pde.set_large_page(true);
    assert!(pde.0 == 0x80);
    let mut pde2m = Pde2Mb64(0);
    pde2m.set_large_page(true);
    assert!(pde2m.0 == 0x80);
    let mut ept_pde = EptPde(0);
    ept_pde.set_large_page(true);
    assert!(ept_pde.0 == 0x80);
    let mut ept_pde2m = EptPde2Mb(0);
    ept_pde2m.set_large_page(true);
    assert!(ept_pde2m.0 == 0x80);

    // Pin independent literal PFN bitfields across Cr3 and all 6 ordinary + 6 EPT entry types.
    let probes = [
        u64::MAX,
        0x5555_aaaa_3333_cccc,
        0xaaaa_5555_cccc_3333,
        0x0000_ffff_ffff_f000,
        0xffff_0000_0000_0fff,
    ];
    let mut i = 0;
    while i < probes.len() {
        let probe = probes[i];
        let pfn_4k = (probe >> 12) & 0x000f_ffff_ffff;
        let pfn_2m = (probe >> 21) & 0x07ff_ffff;
        let pfn_1g = (probe >> 30) & 0x0003_ffff;

        assert!(Cr3(probe).address_of_page_directory() == pfn_4k);
        assert!(Pml4e64(probe).page_frame_number() == pfn_4k);
        assert!(EptPml4e(probe).page_frame_number() == pfn_4k);
        assert!(Pdpte64(probe).page_frame_number() == pfn_4k);
        assert!(EptPdpte(probe).page_frame_number() == pfn_4k);
        assert!(Pde64(probe).page_frame_number() == pfn_4k);
        assert!(EptPde(probe).page_frame_number() == pfn_4k);
        assert!(Pte64(probe).page_frame_number() == pfn_4k);
        assert!(EptPte(probe).page_frame_number() == pfn_4k);

        assert!(Pde2Mb64(probe).page_frame_number() == pfn_2m);
        assert!(EptPde2Mb(probe).page_frame_number() == pfn_2m);

        assert!(Pdpte1Gb64(probe).page_frame_number() == pfn_1g);
        assert!(EptPdpte1Gb(probe).page_frame_number() == pfn_1g);
        i += 1;
    }
};

#[cfg(test)]
mod tests;
