//! Recursive 4-level SLAT page-table deep copy with transactional OOM rollback.
//!
//! Reference sources:
//! - `reference-hyper-reV/hyperv-attachment/src/slat/cr3/deep_copy.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/slat/cr3/deep_copy.cpp`
//!
//! # Allocation-Failure, Ownership, & Snapshot-Stability Contracts (`docs/PORTING.md` §5 #35, #36)
//!
//! - [`deep_copy`] receives a caller-owned, exclusively accessible, zero-filled, 4 KiB-aligned
//!   512-entry destination root (`dest_pml4`) disjoint from the source table graph.
//! - Every child table allocated during [`deep_copy`] comes from `mem::alloc::page::alloc(1)`
//!   and is linked into its parent entry **only after** its entire subtree succeeds.
//! - On any failure (allocation failure, null/misaligned mapped child, or unrepresentable
//!   destination PFN), rollback visits only proven-owned completed slots `0..i`, releases every
//!   child page allocated by this call, never frees borrowed source/data/non-present PFNs,
//!   restores `dest_pml4` to zero, and returns `false` while the caller retains ownership of
//!   `dest_pml4`.
//! - Each source entry is fetched once via raw `read_volatile` while retaining read-only raw
//!   source provenance (`*const`) and consumed once from that stack-local snapshot (zero `&mut`
//!   references to table entries). `read_volatile` is **not** portable atomic synchronization and
//!   does **not** permit concurrent Rust software writes; hardware-only Accessed/Dirty (A/D)
//!   updates are admitted only under the explicit x86-64 single-64-bit-snapshot boundary
//!   assumption in `docs/PORTING.md` §5 #36 (actual instruction lowering and live hardware/caller
//!   satisfaction remain separate Tier-4/Tier-5 obligations).
//! - Uses fixed 4-level recursion (`copy_pml4 -> copy_pdpt -> copy_pd -> copy_pt`) with a
//!   constant-size local structure per level (no 512-entry stack arrays; quantitative stack
//!   limits remain a separate codegen gate).
//! - Acquires `PAGE_MTX` (Lock Level 5) via `mem::alloc::page::{alloc, free}` and is **not**
//!   NMI-safe.

use crate::arch::{
    self, SlatPde, SlatPdpte, SlatPml4e, SlatPte,
    defs::{PAGE_SHIFT, PAGE_SIZE, PAGING_ENTRY_COUNT, PagePerm},
};
use crate::mem::{self, alloc::page};
use core::mem::{align_of, size_of};

/// Number of physical frame number bits in 4-KiB x86-64 EPT / AMD NPT entries (`bits [47:12]`).
const PFN_4K_BITS: u32 = 36;

/// Maximum representable 36-bit physical frame number (`0x000F_FFFF_FFFF`).
const PFN_4K_MAX: u64 = (1u64 << PFN_4K_BITS) - 1;

const _: () = {
    assert!(size_of::<usize>() == 8);
    assert!(PAGE_SHIFT == 12);
    assert!(PAGE_SIZE == 0x1000);
    assert!(PAGING_ENTRY_COUNT == 512);
    assert!(size_of::<SlatPml4e>() == 8 && align_of::<SlatPml4e>() == 8);
    assert!(size_of::<SlatPdpte>() == 8 && align_of::<SlatPdpte>() == 8);
    assert!(size_of::<SlatPde>() == 8 && align_of::<SlatPde>() == 8);
    assert!(size_of::<SlatPte>() == 8 && align_of::<SlatPte>() == 8);
    assert!(PFN_4K_MAX == 0x000f_ffff_ffff);
    assert!(pfn_fits_4k(0));
    assert!(pfn_fits_4k(PFN_4K_MAX));
    assert!(!pfn_fits_4k(PFN_4K_MAX + 1));
    assert!(SlatPte::new().raw() == 0);

    // Pin the declared 36-bit `[47:12]` PFN field, preservation of every bit outside
    // `[47:12]` (explicitly including `[51:48]`, `[63:52]`, and `[11:0]`), 36-bit setter
    // truncation at bit 36, and zero `new()` for every copied non-leaf SLAT entry type.
    macro_rules! pin_non_leaf_pfn36 {
        ($ty:ty) => {{
            assert!(<$ty>::new().raw() == 0);

            let mut probe = <$ty>::from_raw(0xffff_0000_0000_0fff);
            assert!(probe.page_frame_number() == 0);
            probe.set_page_frame_number(0x000a_55a5_5aa5);
            assert!(probe.raw() == 0xffff_a55a_55aa_5fff);
            assert!(probe.page_frame_number() == 0x000a_55a5_5aa5);

            let mut cleared = <$ty>::from_raw(0xa55a_ffff_ffff_f5a5);
            assert!(cleared.page_frame_number() == PFN_4K_MAX);
            cleared.set_page_frame_number(0);
            assert!(cleared.raw() == 0xa55a_0000_0000_05a5);
            assert!(cleared.page_frame_number() == 0);

            // Isolate bits `[51:48]` from the 36-bit `[47:12]` PFN field.
            let mut hi_48_51 = <$ty>::from_raw(0x000f_0000_0000_0000);
            assert!(hi_48_51.page_frame_number() == 0);
            hi_48_51.set_page_frame_number(PFN_4K_MAX);
            assert!(hi_48_51.raw() == 0x000f_ffff_ffff_f000);
            assert!(hi_48_51.page_frame_number() == PFN_4K_MAX);

            // Confirm `1 << 36` truncates to 0 in the 36-bit field (matching `!pfn_fits_4k`).
            let mut trunc = <$ty>::from_raw(0x0005_0000_0000_0000);
            trunc.set_page_frame_number(1u64 << PFN_4K_BITS);
            assert!(trunc.raw() == 0x0005_0000_0000_0000);
            assert!(trunc.page_frame_number() == 0);
        }};
    }

    pin_non_leaf_pfn36!(SlatPml4e);
    pin_non_leaf_pfn36!(SlatPdpte);
    pin_non_leaf_pfn36!(SlatPde);
};

/// Returns `true` iff `pfn` fits in the 36-bit `[47:12]` page-frame-number field without
/// truncation.
#[inline]
pub(super) const fn pfn_fits_4k(pfn: u64) -> bool {
    pfn <= PFN_4K_MAX
}

/// Deep-copies a 4-level SLAT page-table hierarchy from `src_pml4` into `dest_pml4`, clearing
/// [`PagePerm::EXECUTE`] on every present leaf (4 KiB PTE, 2 MiB large PDE, 1 GiB large PDPTE)
/// while preserving non-leaf permissions, non-present raw words, and all other entry attributes.
///
/// Mirrors `slat::cr3::deep_copy` in
/// `reference-hyper-reV/hyperv-attachment/src/slat/cr3/deep_copy.cpp`, with transactional
/// allocation-failure rollback (`docs/PORTING.md` §5 #35).
///
/// Returns `true` on complete copy. Returns `false` if either top-level pointer is null or not
/// 4 KiB-aligned (without accessing either pointer), or if any child allocation/mapping/PFN
/// validation fails (after releasing every newly allocated child page and zeroing `dest_pml4`).
///
/// # Safety
/// - Must **never** be called from NMI context (acquires `PAGE_MTX` at Lock Level 5 via
///   `mem::alloc::page::{alloc, free}`).
/// - Checked top-level rejection: null or non-4 KiB-aligned `src_pml4` or `dest_pml4` returns
///   `false` before dereferencing either pointer or allocating memory.
/// - Whenever both `src_pml4` and `dest_pml4` are non-null and 4 KiB-aligned:
///   - `src_pml4` must point to a live, initialized, 512-entry `SlatPml4e` table whose entire
///     reachable present non-large table graph is identity-mapped (via [`crate::mem::map_phys`]),
///     live, initialized, 4 KiB-aligned (making every entry 8-byte aligned), and structurally and
///     software-stable for the duration of the call: no software writer, relocation, reclamation
///     or free, PFN/presence/large-page/permission change, or conflicting Rust reference / Rust
///     data race is permitted during copying.
///   - Hardware-only Accessed/Dirty (A/D) updates by x86-64 page-table walkers are permitted only
///     under the explicit x86-64 boundary assumption (`docs/PORTING.md` §5 #36): each 8-byte-aligned
///     source word resides in suitable page-table RAM and is obtained once as a single-copy-atomic
///     64-bit snapshot with only architectural A/D bits varying. No coherent whole-tree A/D
///     snapshot or preservation of the latest A/D state is promised. Each entry is fetched and
///     consumed once with read-only raw source provenance (`*const`); `read_volatile` is neither
///     portable atomic synchronization nor permission for concurrent Rust software writes, and
///     actual instruction lowering and live hardware/caller satisfaction remain separate
///     Tier-4/Tier-5 obligations.
///   - `dest_pml4` must point to an exclusively owned, unpublished, zero-filled, 4 KiB-aligned
///     512-entry `SlatPml4e` table disjoint from the entire source table graph.
///   - Every page returned by `mem::alloc::page::alloc(1)` must be disjoint from the source
///     table graph, `dest_pml4`, and all other live ownership, and must round-trip with valid
///     provenance through [`crate::mem::pfn_for_map`] and [`crate::mem::map_phys`] for rollback.
/// - On `false`, the caller retains exclusive ownership of `dest_pml4` (restored to zero);
///   `deep_copy` never frees `dest_pml4`.
#[must_use]
pub unsafe fn deep_copy(src_pml4: *const SlatPml4e, dest_pml4: *mut SlatPml4e) -> bool {
    if src_pml4.is_null()
        || dest_pml4.is_null()
        || !src_pml4.addr().is_multiple_of(PAGE_SIZE)
        || !dest_pml4.addr().is_multiple_of(PAGE_SIZE)
    {
        return false;
    }

    // SAFETY: Top-level pointers are non-null and 4 KiB-aligned; caller upholds source table
    // graph validity, zero-filled exclusive `dest_pml4`, and disjoint allocator arena invariants.
    unsafe { copy_pml4(src_pml4, dest_pml4) }
}

/// Copies a 512-entry PML4 table (`SlatPml4e` -> `SlatPdpte`).
///
/// # Safety
/// Upholds [`deep_copy`] invariants for non-null, 4 KiB-aligned `src` and `dest`.
unsafe fn copy_pml4(src: *const SlatPml4e, dest: *mut SlatPml4e) -> bool {
    for i in 0..PAGING_ENTRY_COUNT {
        // SAFETY: `i < 512` addresses an 8-byte-aligned entry in the live, initialized,
        // structurally/software-stable source PML4 (consumed once; hardware-only A/D variation
        // admitted only under `docs/PORTING.md` §5 #36).
        let src_ent = unsafe { src.add(i).read_volatile() };
        if !arch::slat_is_present(src_ent) {
            // SAFETY: `i < 512` is within the exclusively owned destination PML4.
            unsafe { dest.add(i).write_volatile(src_ent) };
            continue;
        }

        let src_child_pa = (src_ent.page_frame_number() << PAGE_SHIFT) as usize;
        let src_child = mem::map_phys::<SlatPdpte>(src_child_pa).cast_const();
        if src_child.is_null() || !src_child.addr().is_multiple_of(PAGE_SIZE) {
            // SAFETY: Slots `0..i` contain only entries written by this call.
            unsafe { rollback_pml4(dest, i) };
            return false;
        }

        let Some(dest_page) = page::alloc(1) else {
            // SAFETY: Slots `0..i` contain only entries written by this call.
            unsafe { rollback_pml4(dest, i) };
            return false;
        };
        let dest_pfn = mem::pfn_for_map(dest_page.as_ptr());
        if !pfn_fits_4k(dest_pfn) {
            // SAFETY: `dest_page` is exclusively owned, unpublished, and from `page::alloc(1)`.
            // Slots `0..i` contain only completed entries written by this call.
            unsafe {
                page::free(dest_page.as_ptr(), 1);
                rollback_pml4(dest, i);
            }
            return false;
        }

        let dest_child = dest_page.as_ptr().cast::<SlatPdpte>();
        // SAFETY: `src_child` is a non-null, 4 KiB-aligned source PDPT in the stable source graph;
        // `dest_child` is a freshly zeroed, exclusively owned 4 KiB page from `page::alloc(1)`.
        if !unsafe { copy_pdpt(src_child, dest_child) } {
            // `copy_pdpt` already freed every descendant it allocated and zeroed `dest_child`.
            // SAFETY: `dest_page` is exclusively owned, unpublished, and from `page::alloc(1)`.
            // Slots `0..i` contain only completed entries written by this call.
            unsafe {
                page::free(dest_page.as_ptr(), 1);
                rollback_pml4(dest, i);
            }
            return false;
        }

        let mut dest_ent = src_ent;
        dest_ent.set_page_frame_number(dest_pfn);
        // SAFETY: `i < 512` is within the exclusively owned destination PML4. Written only after
        // the entire child subtree succeeded, so no borrowed source PFN ever enters `dest`.
        unsafe { dest.add(i).write_volatile(dest_ent) };
    }
    true
}

/// Copies a 512-entry PDPT (`SlatPdpte` -> 1 GiB leaf or `SlatPde`).
///
/// # Safety
/// `src` is a live, initialized, 4 KiB-aligned source PDPT; `dest` is an exclusively owned,
/// unpublished, zero-filled, 4 KiB-aligned 512-entry `SlatPdpte` table disjoint from `src`.
unsafe fn copy_pdpt(src: *const SlatPdpte, dest: *mut SlatPdpte) -> bool {
    for i in 0..PAGING_ENTRY_COUNT {
        // SAFETY: `i < 512` addresses an 8-byte-aligned entry in the live, initialized,
        // structurally/software-stable source PDPT (consumed once; hardware-only A/D variation
        // admitted only under `docs/PORTING.md` §5 #36).
        let src_ent = unsafe { src.add(i).read_volatile() };
        if !arch::slat_is_present(src_ent) {
            // SAFETY: `i < 512` is within the exclusively owned destination PDPT.
            unsafe { dest.add(i).write_volatile(src_ent) };
            continue;
        }

        if arch::slat_is_large(src_ent) {
            let mut leaf = src_ent;
            let perm = arch::slat_perm(leaf) & !PagePerm::EXECUTE;
            arch::slat_set_perm(&mut leaf, perm);
            // SAFETY: `i < 512` is within the exclusively owned destination PDPT.
            unsafe { dest.add(i).write_volatile(leaf) };
            continue;
        }

        let src_child_pa = (src_ent.page_frame_number() << PAGE_SHIFT) as usize;
        let src_child = mem::map_phys::<SlatPde>(src_child_pa).cast_const();
        if src_child.is_null() || !src_child.addr().is_multiple_of(PAGE_SIZE) {
            // SAFETY: Slots `0..i` contain only entries written by this call.
            unsafe { rollback_pdpt(dest, i) };
            return false;
        }

        let Some(dest_page) = page::alloc(1) else {
            // SAFETY: Slots `0..i` contain only entries written by this call.
            unsafe { rollback_pdpt(dest, i) };
            return false;
        };
        let dest_pfn = mem::pfn_for_map(dest_page.as_ptr());
        if !pfn_fits_4k(dest_pfn) {
            // SAFETY: `dest_page` is exclusively owned, unpublished, and from `page::alloc(1)`.
            // Slots `0..i` contain only completed entries written by this call.
            unsafe {
                page::free(dest_page.as_ptr(), 1);
                rollback_pdpt(dest, i);
            }
            return false;
        }

        let dest_child = dest_page.as_ptr().cast::<SlatPde>();
        // SAFETY: `src_child` is a non-null, 4 KiB-aligned source PD in the stable source graph;
        // `dest_child` is a freshly zeroed, exclusively owned 4 KiB page from `page::alloc(1)`.
        if !unsafe { copy_pd(src_child, dest_child) } {
            // `copy_pd` already freed every PT child it allocated and zeroed `dest_child`.
            // SAFETY: `dest_page` is exclusively owned, unpublished, and from `page::alloc(1)`.
            // Slots `0..i` contain only completed entries written by this call.
            unsafe {
                page::free(dest_page.as_ptr(), 1);
                rollback_pdpt(dest, i);
            }
            return false;
        }

        let mut dest_ent = src_ent;
        dest_ent.set_page_frame_number(dest_pfn);
        // SAFETY: `i < 512` is within the exclusively owned destination PDPT. Written only after
        // the entire child subtree succeeded, so no borrowed source PFN ever enters `dest`.
        unsafe { dest.add(i).write_volatile(dest_ent) };
    }
    true
}

/// Copies a 512-entry PD (`SlatPde` -> 2 MiB leaf or `SlatPte`).
///
/// # Safety
/// `src` is a live, initialized, 4 KiB-aligned source PD; `dest` is an exclusively owned,
/// unpublished, zero-filled, 4 KiB-aligned 512-entry `SlatPde` table disjoint from `src`.
unsafe fn copy_pd(src: *const SlatPde, dest: *mut SlatPde) -> bool {
    for i in 0..PAGING_ENTRY_COUNT {
        // SAFETY: `i < 512` addresses an 8-byte-aligned entry in the live, initialized,
        // structurally/software-stable source PD (consumed once; hardware-only A/D variation
        // admitted only under `docs/PORTING.md` §5 #36).
        let src_ent = unsafe { src.add(i).read_volatile() };
        if !arch::slat_is_present(src_ent) {
            // SAFETY: `i < 512` is within the exclusively owned destination PD.
            unsafe { dest.add(i).write_volatile(src_ent) };
            continue;
        }

        if arch::slat_is_large(src_ent) {
            let mut leaf = src_ent;
            let perm = arch::slat_perm(leaf) & !PagePerm::EXECUTE;
            arch::slat_set_perm(&mut leaf, perm);
            // SAFETY: `i < 512` is within the exclusively owned destination PD.
            unsafe { dest.add(i).write_volatile(leaf) };
            continue;
        }

        let src_child_pa = (src_ent.page_frame_number() << PAGE_SHIFT) as usize;
        let src_child = mem::map_phys::<SlatPte>(src_child_pa).cast_const();
        if src_child.is_null() || !src_child.addr().is_multiple_of(PAGE_SIZE) {
            // SAFETY: Slots `0..i` contain only entries written by this call.
            unsafe { rollback_pd(dest, i) };
            return false;
        }

        let Some(dest_page) = page::alloc(1) else {
            // SAFETY: Slots `0..i` contain only entries written by this call.
            unsafe { rollback_pd(dest, i) };
            return false;
        };
        let dest_pfn = mem::pfn_for_map(dest_page.as_ptr());
        if !pfn_fits_4k(dest_pfn) {
            // SAFETY: `dest_page` is exclusively owned, unpublished, and from `page::alloc(1)`.
            // Slots `0..i` contain only completed entries written by this call.
            unsafe {
                page::free(dest_page.as_ptr(), 1);
                rollback_pd(dest, i);
            }
            return false;
        }

        let dest_child = dest_page.as_ptr().cast::<SlatPte>();
        // SAFETY: `src_child` is a non-null, 4 KiB-aligned source PT in the stable source graph;
        // `dest_child` is a freshly zeroed, exclusively owned 4 KiB page from `page::alloc(1)`.
        unsafe { copy_pt(src_child, dest_child) };

        let mut dest_ent = src_ent;
        dest_ent.set_page_frame_number(dest_pfn);
        // SAFETY: `i < 512` is within the exclusively owned destination PD. Written only after
        // `copy_pt` succeeded, so no borrowed source PFN ever enters `dest`.
        unsafe { dest.add(i).write_volatile(dest_ent) };
    }
    true
}

/// Copies a 512-entry PT (`SlatPte`, 4 KiB leaf level).
///
/// # Safety
/// `src` is a live, initialized, 4 KiB-aligned source PT; `dest` is an exclusively owned,
/// unpublished, 4 KiB-aligned 512-entry `SlatPte` table disjoint from `src`.
unsafe fn copy_pt(src: *const SlatPte, dest: *mut SlatPte) {
    for i in 0..PAGING_ENTRY_COUNT {
        // SAFETY: `i < 512` addresses an 8-byte-aligned entry in the live, initialized,
        // structurally/software-stable source PT (consumed once; hardware-only A/D variation
        // admitted only under `docs/PORTING.md` §5 #36).
        let mut ent = unsafe { src.add(i).read_volatile() };
        if arch::slat_is_present(ent) {
            let perm = arch::slat_perm(ent) & !PagePerm::EXECUTE;
            arch::slat_set_perm(&mut ent, perm);
        }
        // SAFETY: `i < 512` is within the exclusively owned destination PT.
        unsafe { dest.add(i).write_volatile(ent) };
    }
}

/// Releases every owned PDPT subtree linked in `dest[0..completed]` and zeros those slots.
/// Does **not** free `dest` itself.
///
/// # Safety
/// `dest` must be an exclusively owned, unpublished, 4 KiB-aligned `SlatPml4e` table whose
/// `0..completed` prefix (`completed <= 512`) was populated solely by [`copy_pml4`] so every
/// present entry links a unique, unpublished, `page::alloc(1)`-owned child PDPT tree.
unsafe fn rollback_pml4(dest: *mut SlatPml4e, completed: usize) {
    for j in 0..completed {
        // SAFETY: `j < completed <= 512` is within the exclusively owned `dest`.
        let ent = unsafe { dest.add(j).read_volatile() };
        // SAFETY: `j < completed <= 512` is within the exclusively owned `dest`.
        unsafe { dest.add(j).write_volatile(SlatPml4e::new()) };
        if arch::slat_is_present(ent) {
            let child_pa = (ent.page_frame_number() << PAGE_SHIFT) as usize;
            let child_pdpt = mem::map_phys::<SlatPdpte>(child_pa);
            // SAFETY: `ent` was linked only after `copy_pdpt` succeeded with an exclusively owned
            // `page::alloc(1)` page whose PFN fit 36 bits and exposed provenance via `pfn_for_map`.
            unsafe {
                rollback_pdpt(child_pdpt, PAGING_ENTRY_COUNT);
                page::free(child_pdpt.cast::<u8>(), 1);
            }
        }
    }
}

/// Releases every owned PD subtree linked in `dest[0..completed]` and zeros those slots.
/// Does **not** free `dest` itself, and never frees 1 GiB leaf or non-present PFNs.
///
/// # Safety
/// `dest` must be an exclusively owned, unpublished, 4 KiB-aligned `SlatPdpte` table whose
/// `0..completed` prefix (`completed <= 512`) was populated solely by [`copy_pdpt`] so every
/// present non-large entry links a unique, unpublished, `page::alloc(1)`-owned child PD tree.
unsafe fn rollback_pdpt(dest: *mut SlatPdpte, completed: usize) {
    for j in 0..completed {
        // SAFETY: `j < completed <= 512` is within the exclusively owned `dest`.
        let ent = unsafe { dest.add(j).read_volatile() };
        // SAFETY: `j < completed <= 512` is within the exclusively owned `dest`.
        unsafe { dest.add(j).write_volatile(SlatPdpte::new()) };
        if arch::slat_is_present(ent) && !arch::slat_is_large(ent) {
            let child_pa = (ent.page_frame_number() << PAGE_SHIFT) as usize;
            let child_pd = mem::map_phys::<SlatPde>(child_pa);
            // SAFETY: `ent` was linked only after `copy_pd` succeeded with an exclusively owned
            // `page::alloc(1)` page whose PFN fit 36 bits and exposed provenance via `pfn_for_map`.
            unsafe {
                rollback_pd(child_pd, PAGING_ENTRY_COUNT);
                page::free(child_pd.cast::<u8>(), 1);
            }
        }
    }
}

/// Releases every owned PT page linked in `dest[0..completed]` and zeros those slots.
/// Does **not** free `dest` itself, and never frees 2 MiB leaf or non-present PFNs.
///
/// # Safety
/// `dest` must be an exclusively owned, unpublished, 4 KiB-aligned `SlatPde` table whose
/// `0..completed` prefix (`completed <= 512`) was populated solely by [`copy_pd`] so every
/// present non-large entry links a unique, unpublished, `page::alloc(1)`-owned child PT page.
unsafe fn rollback_pd(dest: *mut SlatPde, completed: usize) {
    for j in 0..completed {
        // SAFETY: `j < completed <= 512` is within the exclusively owned `dest`.
        let ent = unsafe { dest.add(j).read_volatile() };
        // SAFETY: `j < completed <= 512` is within the exclusively owned `dest`.
        unsafe { dest.add(j).write_volatile(SlatPde::new()) };
        if arch::slat_is_present(ent) && !arch::slat_is_large(ent) {
            let child_pa = (ent.page_frame_number() << PAGE_SHIFT) as usize;
            let child_pt = mem::map_phys::<u8>(child_pa);
            // SAFETY: `ent` was linked only after `copy_pt` succeeded with an exclusively owned
            // `page::alloc(1)` page whose PFN fit 36 bits and exposed provenance via `pfn_for_map`.
            unsafe { page::free(child_pt, 1) };
        }
    }
}

/// Test-only direct forwarder to [`copy_pdpt`] for exercising completed owned PFN-0 sibling
/// rollback inside `rollback_pdpt` without altering production behavior.
///
/// # Safety
/// Upholds [`copy_pdpt`] invariants for non-null, 4 KiB-aligned `src` and `dest`.
#[cfg(test)]
pub(super) unsafe fn copy_pdpt_for_test(src: *const SlatPdpte, dest: *mut SlatPdpte) -> bool {
    // SAFETY: Forwarded directly to `copy_pdpt` under identical caller preconditions.
    unsafe { copy_pdpt(src, dest) }
}

/// Test-only direct forwarder to [`copy_pd`] for exercising completed owned PFN-0 sibling
/// rollback inside `rollback_pd` without altering production behavior.
///
/// # Safety
/// Upholds [`copy_pd`] invariants for non-null, 4 KiB-aligned `src` and `dest`.
#[cfg(test)]
pub(super) unsafe fn copy_pd_for_test(src: *const SlatPde, dest: *mut SlatPde) -> bool {
    // SAFETY: Forwarded directly to `copy_pd` under identical caller preconditions.
    unsafe { copy_pd(src, dest) }
}

/// Test-only helper releasing all child tables owned by a quiescent `deep_copy` root without
/// freeing `root_pml4` itself.
///
/// # Safety
/// `root_pml4` must be a quiescent, exclusively owned, 4 KiB-aligned `SlatPml4e` table produced
/// by [`deep_copy`] with no live hardware or concurrent reader accesses remaining.
#[cfg(test)]
pub(super) unsafe fn free_unpublished_children(root_pml4: *mut SlatPml4e) {
    // SAFETY: Caller guarantees `root_pml4` is a quiescent `deep_copy` tree.
    unsafe { rollback_pml4(root_pml4, PAGING_ENTRY_COUNT) };
}

/// Test-only helper releasing a quiescent `deep_copy` root page and all of its owned child tables.
///
/// # Safety
/// `root_pml4` must be a quiescent, exclusively owned `page::alloc(1)` root produced by
/// [`deep_copy`] with no live hardware or concurrent reader accesses remaining.
#[cfg(test)]
pub(super) unsafe fn free_unpublished_tree(root_pml4: *mut SlatPml4e) {
    // SAFETY: Caller guarantees `root_pml4` is a quiescent `page::alloc(1)` `deep_copy` tree.
    unsafe {
        rollback_pml4(root_pml4, PAGING_ENTRY_COUNT);
        page::free(root_pml4.cast::<u8>(), 1);
    }
}
