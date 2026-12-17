//! SLAT large-page splitting and 2 MiB merging (`split.hpp` / `split.cpp`).
//!
//! Reference sources:
//! - `reference-hyper-reV/hyperv-attachment/src/slat/cr3/split.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/slat/cr3/split.cpp`
//!
//! # Scope, Physical-Address Schema, & Publication Contract (`docs/PORTING.md` §5 #10, #11, #36, #37, #62)
//!
//! - **Deferred reclamation for [`merge`] (`docs/PORTING.md` §5 #10, #62):** [`merge`]
//!   replaces a 4 KiB page-table PDE with a 2 MiB large PDE via one aligned `AtomicU64`
//!   `Release` store and reports the retired page-table HPA plus whether it belongs to the
//!   attachment page-allocator arena via [`MergeOutcome`]. It deliberately never calls
//!   `mem::alloc::page::free` inline; callers (`slat::hook::remove`) broadcast a bounded
//!   epoch-tracked SLAT shootdown (`slat::hook::cache::flush_all`) and reclaim heap-owned
//!   frames only once `min_acked_epoch() >= retire_epoch`.
//! - **Below-48-bit physical address schema:** All paging/SLAT PFN fields declared in `crates/ia32`
//!   encode only physical address bits below bit 48 (`[47:12]` 36-bit 4 KiB PFN, `[47:21]` 27-bit
//!   2 MiB PFN, `[47:30]` 18-bit 1 GiB PFN). This port does **not** claim 52-bit HPA support.
//!   [`find_split_leaf`] takes `gpa: PhysAddr` (`u64`) and performs the reference four-level index
//!   walk (`[47:39]`, `[38:30]`, `[29:21]`, `[20:12]`), ignoring high GPA bits `[63:48]`.
//! - **Private-page validation & atomic Release publication (`docs/PORTING.md` §5 #11, #37):**
//!   Before encoding an allocated child table into its parent, [`split_1gb`] and [`split_2mb`]
//!   check the unmasked physical address from [`phys_for_map`] for 4 KiB alignment and the
//!   declared 36-bit PFN range (`0..=0x000F_FFFF_FFFF`, with PFN `0` valid). On rejection they
//!   return only that still-private page to `mem::alloc::page::free` and fail with `None`/null
//!   without freeing or rolling back any earlier published `PD`. After all 512 private child
//!   entries are initialized, the live parent slot is published with one aligned 64-bit
//!   `AtomicU64::from_ptr(...).store(..., Ordering::Release)`.

use crate::arch::defs::{PAGE_MASK, PAGE_SHIFT, PAGE_SIZE, PAGING_ENTRY_COUNT, PhysAddr, VirtAddr};
use crate::arch::{self, SlatPde, SlatPde2Mb, SlatPdpte, SlatPdpte1Gb, SlatPml4e, SlatPte};
use crate::mem::alloc::page;
use crate::mem::{map_phys, phys_for_map};
use core::mem::{align_of, size_of};
use core::ptr;
use core::sync::atomic::{AtomicU64, Ordering};
use ia32::cr::Cr3;

/// Number of physical frame number bits in 4 KiB SLAT non-leaf entries (`bits [47:12]`).
const PFN_4K_BITS: u32 = 36;

/// Maximum representable 36-bit physical frame number (`0x000F_FFFF_FFFF`) under this port's
/// below-48-bit physical address schema.
const PFN_4K_MAX: u64 = (1u64 << PFN_4K_BITS) - 1;

/// Validates an unmasked physical address returned by [`phys_for_map`] for 4 KiB alignment and
/// representability in this port's declared 36-bit `[47:12]` PFN field (`0..=0x000F_FFFF_FFFF`).
///
/// Physical address `0` (PFN `0`) is valid. This numeric check does **not** establish round-trip
/// mapping validity, lifetime, provenance, or disjoint ownership, which remain caller obligations
/// (`docs/PORTING.md` §5 #37).
#[inline]
const fn checked_child_pfn(phys: usize) -> Option<u64> {
    if (phys & PAGE_MASK) != 0 {
        return None;
    }
    let pfn = (phys >> PAGE_SHIFT) as u64;
    if pfn > PFN_4K_MAX {
        return None;
    }
    Some(pfn)
}

const _: () = {
    assert!(size_of::<usize>() == 8);
    assert!(PAGE_SHIFT == 12);
    assert!(PAGE_SIZE == 0x1000);
    assert!(PAGE_MASK == PAGE_SIZE - 1);
    assert!(PAGING_ENTRY_COUNT == 512);
    assert!(PFN_4K_MAX == 0x000F_FFFF_FFFF);
    assert!(size_of::<AtomicU64>() == 8 && align_of::<AtomicU64>() == 8);
    assert!(size_of::<SlatPml4e>() == 8 && align_of::<SlatPml4e>() == 8);
    assert!(size_of::<SlatPdpte>() == 8 && align_of::<SlatPdpte>() == 8);
    assert!(size_of::<SlatPdpte1Gb>() == 8 && align_of::<SlatPdpte1Gb>() == 8);
    assert!(size_of::<SlatPde>() == 8 && align_of::<SlatPde>() == 8);
    assert!(size_of::<SlatPde2Mb>() == 8 && align_of::<SlatPde2Mb>() == 8);
    assert!(size_of::<SlatPte>() == 8 && align_of::<SlatPte>() == 8);
    assert!(PAGING_ENTRY_COUNT * size_of::<SlatPte>() == PAGE_SIZE);
    assert!(PAGING_ENTRY_COUNT * size_of::<SlatPde2Mb>() == PAGE_SIZE);

    assert!(matches!(checked_child_pfn(0), Some(0)));
    assert!(matches!(checked_child_pfn(PAGE_SIZE), Some(1)));
    assert!(matches!(
        checked_child_pfn((PFN_4K_MAX as usize) << PAGE_SHIFT),
        Some(0x000F_FFFF_FFFF)
    ));
    assert!(checked_child_pfn(((PFN_4K_MAX + 1) as usize) << PAGE_SHIFT).is_none());
    assert!(checked_child_pfn(usize::MAX & !PAGE_MASK).is_none());
    assert!(checked_child_pfn(1).is_none());
    assert!(checked_child_pfn(PAGE_MASK).is_none());
    assert!(checked_child_pfn(PAGE_SIZE | 1).is_none());
    assert!(checked_child_pfn(((PFN_4K_MAX as usize) << PAGE_SHIFT) | 1).is_none());
};

/// Splits a live 2 MiB SLAT PDE snapshot (`large`) into a newly allocated 512-entry 4 KiB
/// page table and publishes the replacement non-leaf PDE to `pde_ptr` (`split.cpp:7-20`).
///
/// Validates the unmasked physical address of the newly allocated page for 4 KiB alignment and
/// 36-bit PFN representability (`docs/PORTING.md` §5 #37), freeing only that still-private page
/// and returning `None` if validation fails. Otherwise initializes all 512 private child PTEs
/// and publishes the replacement parent PDE with one aligned `AtomicU64` `Release` store
/// (`docs/PORTING.md` §5 #11, #37). Returns `None` if page allocation or private PFN validation
/// fails (leaving `pde_ptr` untouched).
///
/// # Safety
/// - **No NMI & lock ordering:** Must not be called from NMI context (acquires `PAGE_MTX`,
///   Lock Level 5, via `mem::alloc::page::{alloc, free}`).
/// - **Exclusive software ownership & provenance:** `pde_ptr` must be non-null, 8-byte-aligned,
///   live, and readable/writable with compatible raw provenance under externally serialized
///   structural mutation and exclusive software ownership of the target slot (no concurrent Rust
///   or external software readers/writers and no conflicting Rust `&`/`&mut` references).
/// - **Parent-publication hardware-reader / hardware-updater boundary (separate from
///   `docs/PORTING.md` §5 #36):** §5 #36 applies only to read-only source snapshots and does
///   **not** authorize racing this parent write against concurrent hardware A/D updates or live
///   hardware page walks. Caller must independently establish either hardware walker/updater
///   quiescence on `pde_ptr`, or all architectural x86-64 conditions required to overwrite a
///   live page-directory entry in place (including memory type/alignment, tolerance of lost
///   concurrent hardware A/D updates, and subsequent SLAT/TLB cache synchronization). An aligned
///   `AtomicU64` `Release` store does **not** establish hardware A/D preservation, latest-A/D
///   state, page-walker/updater quiescence, remote SLAT/TLB cache invalidation/flushing, or live
///   reclamation.
/// - **Allocator mapping, lifetime, and disjointness:** Every 4 KiB page accepted from
///   `mem::alloc::page::alloc(1)` must be disjoint from pre-existing SLAT tables and guest
///   memory, and whenever its unmasked physical address passes `checked_child_pfn`, it must
///   round-trip via `mem::map_phys((pfn << PAGE_SHIFT) as usize)` back to that exact allocated
///   page with valid read/write provenance and lifetime (not established by the numeric check).
unsafe fn split_2mb(pde_ptr: *mut SlatPde, large: SlatPde2Mb) -> Option<SlatPde> {
    let pt_page = page::alloc(1)?;
    let Some(pt_pfn) = checked_child_pfn(phys_for_map(pt_page.as_ptr())) else {
        // SAFETY: `pt_page` is a freshly allocated, still-private, exclusively owned 1-page
        // allocation from `page::alloc(1)` that was never published into any table.
        unsafe { page::free(pt_page.as_ptr(), 1) };
        return None;
    };
    let pt = pt_page.as_ptr().cast::<SlatPte>();

    for i in 0..PAGING_ENTRY_COUNT {
        let mut entry = SlatPte::new();
        arch::slat_init_split_pte(&mut entry, large, i as u64);
        // SAFETY: `pt` points to a freshly allocated, privately owned, 4 KiB-aligned
        // 512-entry page table (`PAGING_ENTRY_COUNT * 8 == PAGE_SIZE`), and `i < 512`.
        unsafe { pt.add(i).write_volatile(entry) };
    }

    let mut table_pde = SlatPde::new();
    arch::slat_set_table_pde(&mut table_pde, pt_pfn);
    // SAFETY: Caller guarantees `pde_ptr` is non-null, 8-byte-aligned, live, and valid for
    // atomic read/write with exclusive software ownership (no concurrent software readers/writers
    // and no conflicting Rust `&`/`&mut` references) plus the separate hardware-reader/updater
    // assumptions for live parent publication (`docs/PORTING.md` §5 #11, #37). `SlatPde` is
    // `#[repr(transparent)]` over `u64` (8-byte size/align matching `AtomicU64`). All 512 private
    // child PTEs were initialized above before this aligned `Release` publication.
    unsafe {
        AtomicU64::from_ptr(pde_ptr.cast::<u64>()).store(table_pde.raw(), Ordering::Release);
    }
    Some(table_pde)
}

/// Splits a live 1 GiB SLAT PDPTE snapshot (`large`) into a newly allocated 512-entry 2 MiB
/// page directory and publishes the replacement non-leaf PDPTE to `pdpte_ptr`
/// (`split.cpp:22-35`).
///
/// Validates the unmasked physical address of the newly allocated page for 4 KiB alignment and
/// 36-bit PFN representability (`docs/PORTING.md` §5 #37), freeing only that still-private page
/// and returning `None` if validation fails. Otherwise initializes all 512 private child 2 MiB
/// PDEs and publishes the replacement parent PDPTE with one aligned `AtomicU64` `Release` store
/// (`docs/PORTING.md` §5 #11, #37). Returns `None` if page allocation or private PFN validation
/// fails (leaving `pdpte_ptr` untouched).
///
/// # Safety
/// - **No NMI & lock ordering:** Must not be called from NMI context (acquires `PAGE_MTX`,
///   Lock Level 5, via `mem::alloc::page::{alloc, free}`).
/// - **Exclusive software ownership & provenance:** `pdpte_ptr` must be non-null, 8-byte-aligned,
///   live, and readable/writable with compatible raw provenance under externally serialized
///   structural mutation and exclusive software ownership of the target slot (no concurrent Rust
///   or external software readers/writers and no conflicting Rust `&`/`&mut` references).
/// - **Parent-publication hardware-reader / hardware-updater boundary (separate from
///   `docs/PORTING.md` §5 #36):** §5 #36 applies only to read-only source snapshots and does
///   **not** authorize racing this parent write against concurrent hardware A/D updates or live
///   hardware page walks. Caller must independently establish either hardware walker/updater
///   quiescence on `pdpte_ptr`, or all architectural x86-64 conditions required to overwrite a
///   live PDPTE in place (including memory type/alignment, tolerance of lost concurrent hardware
///   A/D updates, and subsequent SLAT/TLB cache synchronization). An aligned `AtomicU64` `Release`
///   store does **not** establish hardware A/D preservation, latest-A/D state, page-walker/updater
///   quiescence, remote SLAT/TLB cache invalidation/flushing, or live reclamation.
/// - **Allocator mapping, lifetime, and disjointness:** Every 4 KiB page accepted from
///   `mem::alloc::page::alloc(1)` must be disjoint from pre-existing SLAT tables and guest
///   memory, and whenever its unmasked physical address passes `checked_child_pfn`, it must
///   round-trip via `mem::map_phys((pfn << PAGE_SHIFT) as usize)` back to that exact allocated
///   page with valid read/write provenance and lifetime (not established by the numeric check).
unsafe fn split_1gb(pdpte_ptr: *mut SlatPdpte, large: SlatPdpte1Gb) -> Option<SlatPdpte> {
    let pd_page = page::alloc(1)?;
    let Some(pd_pfn) = checked_child_pfn(phys_for_map(pd_page.as_ptr())) else {
        // SAFETY: `pd_page` is a freshly allocated, still-private, exclusively owned 1-page
        // allocation from `page::alloc(1)` that was never published into any table.
        unsafe { page::free(pd_page.as_ptr(), 1) };
        return None;
    };
    let pd = pd_page.as_ptr().cast::<SlatPde2Mb>();

    for i in 0..PAGING_ENTRY_COUNT {
        let mut entry = SlatPde2Mb::new();
        arch::slat_init_split_pde(&mut entry, large, i as u64);
        // SAFETY: `pd` points to a freshly allocated, privately owned, 4 KiB-aligned
        // 512-entry page directory (`PAGING_ENTRY_COUNT * 8 == PAGE_SIZE`), and `i < 512`.
        unsafe { pd.add(i).write_volatile(entry) };
    }

    let mut table_pdpte = SlatPdpte::new();
    arch::slat_set_table_pdpte(&mut table_pdpte, pd_pfn);
    // SAFETY: Caller guarantees `pdpte_ptr` is non-null, 8-byte-aligned, live, and valid for
    // atomic read/write with exclusive software ownership (no concurrent software readers/writers
    // and no conflicting Rust `&`/`&mut` references) plus the separate hardware-reader/updater
    // assumptions for live parent publication (`docs/PORTING.md` §5 #11, #37). `SlatPdpte` is
    // `#[repr(transparent)]` over `u64` (8-byte size/align matching `AtomicU64`). All 512 private
    // child 2 MiB PDEs were initialized above before this aligned `Release` publication.
    unsafe {
        AtomicU64::from_ptr(pdpte_ptr.cast::<u64>()).store(table_pdpte.raw(), Ordering::Release);
    }
    Some(table_pdpte)
}

/// Walks the SLAT hierarchy rooted at `slat_cr3` to the 4 KiB leaf PTE slot for `gpa`,
/// splitting an encountered 1 GiB `PDPTE` and/or 2 MiB `PDE` along the path
/// (`split.cpp:38-79`).
///
/// - **Four-level GPA indexing & below-48-bit physical schema:** Extracts four 9-bit table indices
///   (`[47:39]`, `[38:30]`, `[29:21]`, `[20:12]`) from `gpa: PhysAddr` (`u64`) and ignores high
///   GPA bits `[63:48]` (and page offset `[11:0]`), matching `split.cpp:40-78`. Declared entry
///   PFN fields encode only physical address bits below bit 48 (no 52-bit HPA support).
/// - Returns null if the selected `PML4E`, `PDPTE`, or `PDE` is not present under the active
///   architecture's SLAT presence rule (Intel EPT: `read | write | execute != 0`; AMD NPT:
///   bit 0 `present != 0`), if page allocation fails while splitting a large entry, or if a newly
///   allocated child page's unmasked physical address fails 4 KiB alignment or 36-bit PFN
///   validation (`docs/PORTING.md` §5 #37).
/// - If the path already resolves to a 4 KiB page table, returns the pointer to `&pt[va.pte()]`
///   even if that leaf PTE is currently non-present (zero allocations and zero writes).
/// - Physical frame zero (`0`) is a valid frame number at every table level, newly allocated child
///   table, and leaf; it is never treated as an unmapped sentinel.
/// - **Partial-publication ownership (`docs/PORTING.md` §5 #37):** If splitting a 1 GiB `PDPTE`
///   succeeds (publishing the new 512×2 MiB `PD` into the live tree) and the subsequent 2 MiB
///   `PDE` split fails (OOM or unrepresentable private `PT` PFN/alignment), only the still-private
///   `PT` page (if allocated) is returned to the allocator; this function returns null while
///   leaving the earlier published `PD` owned by the live SLAT tree (it never frees or rolls back
///   an already-published live table).
///
/// # Safety
/// - **No NMI & lock ordering:** Must never be called from NMI context; splitting invokes
///   `mem::alloc::page::{alloc, free}` which acquires `PAGE_MTX` (Lock Level 5 in
///   `docs/PORTING.md` §4). Callers must not already hold `PAGE_MTX`.
/// - **Serialized structural mutation & software ownership:** Software mutations to the SLAT
///   hierarchy rooted at `slat_cr3` (and any software writes, relocations, reclamations, or
///   permission/PFN changes on reached tables) must be externally serialized (for example,
///   under `slat::hook::HOOKS` write lock). No concurrent Rust or external software writer,
///   and no conflicting live Rust `&`/`&mut` reference, may overlap any reached table; any
///   large `PDPTE`/`PDE` slot overwritten during a split requires exclusive software ownership
///   (no concurrent software readers or writers).
/// - **Mapping, alignment, provenance, and lifetime:** `slat_cr3` must reference a live SLAT
///   hierarchy matching the compiled architecture feature (`intel` EPT or `amd` NPT). Every
///   table reached during the walk (`PML4`, and if present `PDPT`, `PD`, `PT`) must be mapped
///   through `mem::map_phys` to a live, 4 KiB-aligned allocation of at least 512 initialized
///   8-byte entries (`4096` bytes) with compatible raw provenance: `PML4` must be readable,
///   reached `PDPT`/`PD` slots must be readable (and readable/writable for atomic publication when
///   `slat_is_large` is true), and the final `PT` must cover all 512 `SlatPte` slots. Returning a
///   non-null `*mut SlatPte` does not by itself authorize unsynchronized dereferencing; callers
///   must uphold lifetime, provenance, and synchronization before reading or writing the returned
///   slot.
/// - **Allocator initialization, disjoint ownership, & round-trip mapping:** `mem::alloc::page`
///   must be initialized before splitting (if uninitialized, `alloc(1)` returns `None`, so any
///   needed split returns null leaving parent entries untouched, whereas an already-4 KiB path
///   performs zero allocations). Every 4 KiB page returned by `mem::alloc::page::alloc(1)` must
///   be disjoint from pre-existing SLAT tables and guest memory. Defensive validation of unmasked
///   4 KiB alignment and the declared 36-bit `[47:12]` PFN field (`docs/PORTING.md` §5 #37)
///   extends rejection beyond the prior representability precondition (rather than implying UB for
///   in-contract callers), and does **not** establish round-trip mapping validity, lifetime, or
///   provenance: for every accepted child PFN, `mem::map_phys((pfn << PAGE_SHIFT) as usize)` must
///   still round-trip back to that exact allocated page with valid read/write provenance and
///   lifetime.
/// - **Read-only source snapshots (`docs/PORTING.md` §5 #36):** Applies **only** to the
///   `read_volatile` loads of `PML4E`, `PDPTE`, and `PDE`. Under §5 #36's explicit x86-64
///   boundary assumption, asynchronous hardware-only Accessed/Dirty variation during those
///   read-only snapshots is admitted only if each read word resides in 8-byte-aligned ordinary
///   page-table RAM and lowers to a single-copy-atomic 64-bit load, with each fetched entry
///   consumed once. §5 #36 does **not** authorize racing a parent write against hardware
///   updates.
/// - **Split parent publication (`docs/PORTING.md` §5 #11, #37; separate from §5 #36):** Whenever
///   `PDPTE` or `PDE` is large, `split_1gb`/`split_2mb` privately initializes all 512 child
///   entries and then publishes the replacement parent slot with one aligned `AtomicU64` `Release`
///   store. Because §5 #36 covers read-only snapshots only, the caller must separately establish
///   at parent publication: (1) exclusive software ownership and compatible raw provenance of the
///   overwritten parent slot, and (2) either hardware page-walker / hardware A/D-updater
///   quiescence on the target table, or all architectural x86-64 conditions required to replace a
///   live large entry in place (including memory type/alignment, tolerance of overwritten
///   concurrent hardware A/D bits, and caller-managed SLAT/TLB cache synchronization). An
///   `AtomicU64` `Release` store does **not** establish hardware A/D preservation, latest-A/D
///   state, hardware quiescence, remote SLAT/TLB cache invalidation/flushing, or live reclamation.
///   Actual single-word instruction lowering and whether live reference callers satisfy these
///   hardware-reader/updater requirements remain separate, unverified Tier-4/Tier-5 and
///   caller-integration runtime boundaries.
#[must_use]
pub unsafe fn find_split_leaf(slat_cr3: Cr3, gpa: PhysAddr) -> *mut SlatPte {
    let va = VirtAddr(gpa);

    let pml4 = map_phys::<SlatPml4e>((slat_cr3.address_of_page_directory() << PAGE_SHIFT) as usize)
        .cast_const();
    // SAFETY: Caller guarantees `pml4` maps a live, 4 KiB-aligned 512-entry PML4 with
    // initialized 8-byte entries and no conflicting software writes/references (`va.pml4e() < 512`);
    // read-only snapshot boundary per `docs/PORTING.md` §5 #36.
    let pml4e = unsafe { pml4.add(va.pml4e()).read_volatile() };
    if !arch::slat_is_present(pml4e) {
        return ptr::null_mut();
    }

    let pdpt = map_phys::<SlatPdpte>((pml4e.page_frame_number() << PAGE_SHIFT) as usize);
    // SAFETY: Caller guarantees `pdpt` maps a live, 4 KiB-aligned 512-entry PDPT; `va.pdpte() < 512`.
    let pdpte_ptr = unsafe { pdpt.add(va.pdpte()) };
    // SAFETY: Caller guarantees an initialized 8-byte-aligned live PDPTE slot without
    // concurrent software writes or conflicting Rust references; read-only snapshot boundary
    // per `docs/PORTING.md` §5 #36.
    let mut pdpte = unsafe { pdpte_ptr.read_volatile() };
    if !arch::slat_is_present(pdpte) {
        return ptr::null_mut();
    }

    if arch::slat_is_large(pdpte) {
        // SAFETY: `pdpte_ptr` points to the live large PDPTE slot; caller upholds non-NMI
        // context, allocator initialization, disjointness/round-trip mapping, exclusive software
        // ownership, and the separate parent-publication hardware-reader/updater preconditions
        // (`docs/PORTING.md` §5 #11, #37; not authorized by §5 #36).
        let updated = unsafe { split_1gb(pdpte_ptr, SlatPdpte1Gb::from_raw(pdpte.raw())) };
        let Some(updated) = updated else {
            return ptr::null_mut();
        };
        pdpte = updated;
    }

    let pd = map_phys::<SlatPde>((pdpte.page_frame_number() << PAGE_SHIFT) as usize);
    // SAFETY: Caller guarantees `pd` (existing or newly published) maps a live, 4 KiB-aligned
    // 512-entry PD; `va.pde() < 512`.
    let pde_ptr = unsafe { pd.add(va.pde()) };
    // SAFETY: Caller guarantees an initialized 8-byte-aligned live PDE slot without
    // concurrent software writes or conflicting Rust references; read-only snapshot boundary
    // per `docs/PORTING.md` §5 #36.
    let mut pde = unsafe { pde_ptr.read_volatile() };
    if !arch::slat_is_present(pde) {
        return ptr::null_mut();
    }

    if arch::slat_is_large(pde) {
        // SAFETY: `pde_ptr` points to the live large PDE slot; caller upholds non-NMI context,
        // allocator initialization, disjointness/round-trip mapping, exclusive software ownership,
        // and the separate parent-publication hardware-reader/updater preconditions
        // (`docs/PORTING.md` §5 #11, #37; not authorized by §5 #36).
        let updated = unsafe { split_2mb(pde_ptr, SlatPde2Mb::from_raw(pde.raw())) };
        let Some(updated) = updated else {
            return ptr::null_mut();
        };
        pde = updated;
    }

    let pt = map_phys::<SlatPte>((pde.page_frame_number() << PAGE_SHIFT) as usize);
    // SAFETY: Caller guarantees `pt` (existing or newly published) maps a live, 4 KiB-aligned
    // 512-entry PT; `va.pte() < 512`, so `pt.add(va.pte())` remains strictly in bounds.
    unsafe { pt.add(va.pte()) }
}

/// Result of attempting to merge a 4 KiB SLAT page table back into a 2 MiB large PDE
/// (`docs/PORTING.md` §5 #10, #62).
///
/// [`merge`] never calls `mem::alloc::page::free` inline; instead it reports the replaced
/// page table's physical address and whether that frame resides inside the attachment's
/// page-allocator arena so callers (`slat::hook::remove`) can defer reclamation until after
/// cross-vCPU shootdown acknowledgement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MergeOutcome {
    /// `true` if the target PDE is now a 2 MiB large entry or was already non-present / 2 MiB
    /// large; `false` if the walk terminated earlier (non-present `PML4E`, non-present `PDPTE`,
    /// or 1 GiB large `PDPTE`).
    pub ok: bool,
    /// Physical address of the 4 KiB page table retired by overwriting its parent PDE, or `None`
    /// if no PDE replacement occurred.
    pub replaced_pt_phys: Option<PhysAddr>,
    /// `true` iff a page table was replaced (`replaced_pt_phys.is_some()`) and its identity-mapped
    /// address falls inside `mem::alloc::page`'s arena (Hyper-V-owned / external tables report
    /// `false`).
    pub owned_by_heap: bool,
}

/// Validates that all 512 4 KiB entries in `pt` are present, map contiguous 4 KiB frames starting
/// at a 2 MiB-aligned base PFN, and collapse to the exact same 2 MiB large-page PDE (identical
/// permissions and memory attributes, tolerating per-page hardware Accessed/Dirty variation).
///
/// Returns `Some(large)` iff all 512 entries are merge-compatible; returns `None` if any entry is
/// non-present, misaligned, non-contiguous, or differs in permissions/attributes (for example due
/// to an active hook, split-execute grant, hidden page, or Hyper-V per-page permission difference).
///
/// # Safety
/// `pt` must map a live, 4 KiB-aligned 512-entry `SlatPte` table with initialized 8-byte entries
/// and no conflicting software writes/references (`docs/PORTING.md` §5 #36).
unsafe fn mergeable_2mb_pde(pt: *const SlatPte) -> Option<SlatPde2Mb> {
    // SAFETY: Caller guarantees `pt` maps a live, 4 KiB-aligned 512-entry PT (`docs/PORTING.md` §5 #36).
    let first = unsafe { pt.read_volatile() };
    if !arch::slat_is_present(first) {
        return None;
    }

    let base_pfn = first.page_frame_number();
    if (base_pfn & 0x1FF) != 0 {
        return None;
    }

    let mut large = SlatPde2Mb::new();
    arch::slat_init_merge_pde(&mut large, first);

    for i in 1..PAGING_ENTRY_COUNT {
        // SAFETY: `i < 512` stays strictly in bounds of the live 512-entry PT (`docs/PORTING.md` §5 #36).
        let entry = unsafe { pt.add(i).read_volatile() };
        if !arch::slat_is_present(entry) {
            return None;
        }
        if entry.page_frame_number() != base_pfn.wrapping_add(i as u64) {
            return None;
        }
        let mut cand = SlatPde2Mb::new();
        arch::slat_init_merge_pde(&mut cand, entry);
        if cand.raw() != large.raw() {
            return None;
        }
    }

    Some(large)
}

/// Attempts to collapse the 4 KiB SLAT page table covering `gpa` back into a 2 MiB large PDE
/// using an already-locked [`crate::slat::hook::HookState`] (`split.cpp:81-115`,
/// `docs/PORTING.md` §5 #10, #11, #36, #62).
///
/// Refuses to merge (returning `MergeOutcome { ok: false, replaced_pt_phys: None, owned_by_heap: false }`
/// without modifying any table entry) whenever:
/// - [`crate::slat::hook::is_2mb_merge_blocked`] reports any active hook, hidden heap page,
///   arbitrary hidden page, or split-execute grant in `gpa`'s 2 MiB region, OR
/// - any of the 512 4 KiB PTEs in the target page table is non-present, non-contiguous/unaligned
///   relative to a 2 MiB base frame, or differs in merged permissions/attributes (tolerating
///   per-page hardware Accessed/Dirty bits).
///
/// # Safety
/// - Callers must already hold `slat::hook::HOOKS` (or an exclusive quiescent `HookState`) so
///   `state` reflects serialized attachment hook/hide/split-grant inventories; this function
///   acquires no locks itself.
/// - Upholds all [`merge`] table-mapping, software-ownership, §5 #36 snapshot, and §5 #11/#62
///   parent-publication preconditions.
pub(in crate::slat) unsafe fn merge_with_state(
    slat_cr3: Cr3,
    gpa: PhysAddr,
    state: &crate::slat::hook::HookState,
) -> MergeOutcome {
    if crate::slat::hook::is_2mb_merge_blocked(state, gpa) {
        return MergeOutcome {
            ok: false,
            replaced_pt_phys: None,
            owned_by_heap: false,
        };
    }

    let va = VirtAddr(gpa);

    let pml4 = map_phys::<SlatPml4e>((slat_cr3.address_of_page_directory() << PAGE_SHIFT) as usize)
        .cast_const();
    // SAFETY: Caller guarantees `pml4` maps a live, 4 KiB-aligned 512-entry PML4 with
    // initialized 8-byte entries and no conflicting software writes/references (`va.pml4e() < 512`);
    // read-only snapshot boundary per `docs/PORTING.md` §5 #36.
    let pml4e = unsafe { pml4.add(va.pml4e()).read_volatile() };
    if !arch::slat_is_present(pml4e) {
        return MergeOutcome {
            ok: false,
            replaced_pt_phys: None,
            owned_by_heap: false,
        };
    }

    let pdpt = map_phys::<SlatPdpte>((pml4e.page_frame_number() << PAGE_SHIFT) as usize)
        .cast_const();
    // SAFETY: Caller guarantees `pdpt` maps a live, 4 KiB-aligned 512-entry PDPT with
    // initialized 8-byte entries and no conflicting software writes/references (`va.pdpte() < 512`);
    // read-only snapshot boundary per `docs/PORTING.md` §5 #36.
    let pdpte = unsafe { pdpt.add(va.pdpte()).read_volatile() };
    if !arch::slat_is_present(pdpte) || arch::slat_is_large(pdpte) {
        return MergeOutcome {
            ok: false,
            replaced_pt_phys: None,
            owned_by_heap: false,
        };
    }

    let pd = map_phys::<SlatPde>((pdpte.page_frame_number() << PAGE_SHIFT) as usize);
    // SAFETY: Caller guarantees `pd` maps a live, 4 KiB-aligned 512-entry PD; `va.pde() < 512`.
    let pde_ptr = unsafe { pd.add(va.pde()) };
    // SAFETY: Caller guarantees an initialized 8-byte-aligned live PDE slot without
    // concurrent software writes or conflicting Rust references; read-only snapshot boundary
    // per `docs/PORTING.md` §5 #36.
    let pde = unsafe { pde_ptr.read_volatile() };
    if !arch::slat_is_present(pde) || arch::slat_is_large(pde) {
        return MergeOutcome {
            ok: true,
            replaced_pt_phys: None,
            owned_by_heap: false,
        };
    }

    let pt_phys: PhysAddr = pde.page_frame_number() << PAGE_SHIFT;
    let pt = map_phys::<SlatPte>(pt_phys as usize).cast_const();
    // SAFETY: Caller guarantees `pt` maps a live, 4 KiB-aligned 512-entry PT with initialized
    // 8-byte entries and no conflicting software writes/references (`docs/PORTING.md` §5 #36).
    let Some(large) = (unsafe { mergeable_2mb_pde(pt) }) else {
        return MergeOutcome {
            ok: false,
            replaced_pt_phys: None,
            owned_by_heap: false,
        };
    };

    // SAFETY: Caller guarantees `pde_ptr` is non-null, 8-byte-aligned, live, and valid for
    // atomic read/write with exclusive software ownership (no concurrent software readers/writers
    // and no conflicting Rust `&`/`&mut` references) plus the separate hardware-reader/updater
    // assumptions for live parent publication (`docs/PORTING.md` §5 #11, #62). `SlatPde` and
    // `SlatPde2Mb` are `#[repr(transparent)]` over `u64` (8-byte size/align matching `AtomicU64`).
    unsafe {
        AtomicU64::from_ptr(pde_ptr.cast::<u64>()).store(large.raw(), Ordering::Release);
    }

    let owned_by_heap = page::index_of(map_phys::<u8>(pt_phys as usize).cast_const()).is_some();

    MergeOutcome {
        ok: true,
        replaced_pt_phys: Some(pt_phys),
        owned_by_heap,
    }
}

/// Attempts to collapse the 4 KiB SLAT page table covering `gpa` back into a 2 MiB large PDE
/// after verifying both attachment hook/hide/split-grant merge eligibility and full 512-entry
/// page-table contiguity and attribute homogeneity (`split.cpp:81-115`, `docs/PORTING.md` §5 #10,
/// #11, #36, #62).
///
/// Acquires `slat::hook::HOOKS.read()` (Lock Level 2) to check all four merge-blocking
/// inventories (active hooks, hidden heap, arbitrary hidden pages, and split-execute grants);
/// callers already holding `HOOKS.write()` must invoke [`merge_with_state`] instead to avoid
/// self-deadlock.
///
/// - **Conservative non-reclamation (`docs/PORTING.md` §5 #10, #62):** Never calls
///   `mem::alloc::page::free` on the retired page-table frame. `owned_by_heap` is computed
///   lock-free via `mem::alloc::page::index_of`.
///
/// # Safety
/// - **No NMI & lock ordering:** Must never be called from NMI context or while already holding
///   `slat::hook::HOOKS.write()` (acquires `HOOKS.read()` at Lock Level 2).
/// - **Serialized structural mutation & software ownership:** Software mutations to the SLAT
///   hierarchy rooted at `slat_cr3` (and any software writes, relocations, reclamations, or
///   permission/PFN changes on reached tables) must be externally serialized. No concurrent Rust
///   or external software writer, and no conflicting live Rust `&`/`&mut` reference, may overlap
///   any reached table; any 4 KiB-table `PDE` slot overwritten during a merge requires exclusive
///   software ownership (no concurrent software readers or writers).
/// - **Mapping, alignment, provenance, and lifetime:** `slat_cr3` must reference a live SLAT
///   hierarchy matching the compiled architecture feature (`intel` EPT or `amd` NPT). Every table
///   reached during the walk (`PML4`, and if present `PDPT`, `PD`, `PT`) must be mapped through
///   `mem::map_phys` to a live, 4 KiB-aligned allocation of at least 512 initialized 8-byte entries
///   (`4096` bytes) with compatible raw provenance: `PML4`, `PDPT`, and `PT` must be readable,
///   and the reached `PD` slot must be readable (and readable/writable for atomic publication
///   when `pde` is a present non-large 4 KiB table entry).
/// - **Read-only source snapshots (`docs/PORTING.md` §5 #36) & Parent publication (`docs/PORTING.md`
///   §5 #11, #62):** Read-only snapshots of `PML4E`, `PDPTE`, `PDE`, and `pt[0..512]` rely on
///   §5 #36; replacing `pde_ptr` via aligned `AtomicU64::store(..., Ordering::Release)` requires
///   caller-managed hardware walker/updater quiescence or architectural live-PDE tolerances plus
///   subsequent SLAT/TLB cache synchronization.
pub unsafe fn merge(slat_cr3: Cr3, gpa: PhysAddr) -> MergeOutcome {
    let state = crate::slat::hook::HOOKS.read();
    // SAFETY: `HOOKS.read()` is held (Lock Level 2); caller upholds all table-mapping, software
    // ownership, §5 #36 snapshot, and §5 #11/#62 parent-publication preconditions.
    unsafe { merge_with_state(slat_cr3, gpa, &state) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::map::test_override;
    use crate::mem::{pfn_for_map, translate_slat};
    use core::ptr::NonNull;
    use shared::heap::HVA_HEAP_PAGE_COUNT;

    const MASK_1GB_PFN_IN_RAW: u64 = 0x0000_FFFF_C000_0000;
    const MASK_2MB_PFN_IN_RAW: u64 = 0x0000_FFFF_FFE0_0000;
    const MASK_4KB_PFN_IN_RAW: u64 = 0x0000_FFFF_FFFF_F000;
    const BIT_LARGE_PAGE: u64 = 1u64 << 7;

    // Independent architectural literal bitmask oracles (never delegating to production
    // `arch::slat_init_split_*` or `arch::slat_set_table_*` helpers).
    #[cfg(feature = "intel")]
    const NONLEAF_TABLE_FLAGS: u64 = 0x0000_0000_0000_0407; // R | W | X | UserModeExec
    #[cfg(feature = "amd")]
    const NONLEAF_TABLE_FLAGS: u64 = 0x0000_0000_0000_0007; // Present | Write | Supervisor

    #[cfg(feature = "intel")]
    const INTEL_SPLIT_ATTR_MASK: u64 = 0x9600_0000_0000_077F;
    #[cfg(feature = "amd")]
    const AMD_SPLIT_1GB_ATTR_MASK: u64 = 0xF800_0000_0000_117F;
    #[cfg(feature = "amd")]
    const AMD_SPLIT_2MB_ATTR_MASK: u64 = 0xF800_0000_0000_017F;

    // Exact complement of (copied attributes | large_page bit 7 | 2 MiB PFN [47:21]) under this
    // port's below-48-bit physical schema. Note that bits `[51:48]` are included here solely as
    // inert uncopied-schema poison bits to catch leakage in host fixtures, NOT as valid hardware
    // encodings or universally reserved hardware bits on >48-bit MAXPHYADDR processors.
    #[cfg(feature = "intel")]
    const DIRECT_2MB_UNCOPIED_MASK: u64 = 0x69FF_0000_001F_F800;
    #[cfg(feature = "amd")]
    const DIRECT_2MB_UNCOPIED_MASK: u64 = 0x07FF_0000_001F_EE00;

    #[cfg(feature = "intel")]
    const _: () = {
        let used_2mb = INTEL_SPLIT_ATTR_MASK | BIT_LARGE_PAGE | MASK_2MB_PFN_IN_RAW;
        assert!(used_2mb & DIRECT_2MB_UNCOPIED_MASK == 0);
        assert!(used_2mb | DIRECT_2MB_UNCOPIED_MASK == u64::MAX);
        assert!(!used_2mb == DIRECT_2MB_UNCOPIED_MASK);
    };

    #[cfg(feature = "amd")]
    const _: () = {
        // `AMD_SPLIT_1GB_ATTR_MASK` is the exact set of copied 2 MiB input bits (including `pat`
        // at bit 12 before it translates to `Pte64` bit 7).
        let used_2mb = AMD_SPLIT_1GB_ATTR_MASK | BIT_LARGE_PAGE | MASK_2MB_PFN_IN_RAW;
        assert!(used_2mb & DIRECT_2MB_UNCOPIED_MASK == 0);
        assert!(used_2mb | DIRECT_2MB_UNCOPIED_MASK == u64::MAX);
        assert!(!used_2mb == DIRECT_2MB_UNCOPIED_MASK);
    };

    fn expected_table_entry(child_pfn: u64) -> u64 {
        ((child_pfn & 0x000F_FFFF_FFFF) << 12) | NONLEAF_TABLE_FLAGS
    }

    #[cfg(feature = "intel")]
    fn expected_split_pde2mb(large_1gb_raw: u64, idx: u64) -> u64 {
        (large_1gb_raw & INTEL_SPLIT_ATTR_MASK)
            | BIT_LARGE_PAGE
            | (large_1gb_raw & MASK_1GB_PFN_IN_RAW)
            | (idx << 21)
    }

    #[cfg(feature = "amd")]
    fn expected_split_pde2mb(large_1gb_raw: u64, idx: u64) -> u64 {
        (large_1gb_raw & AMD_SPLIT_1GB_ATTR_MASK)
            | BIT_LARGE_PAGE
            | (large_1gb_raw & MASK_1GB_PFN_IN_RAW)
            | (idx << 21)
    }

    #[cfg(feature = "intel")]
    fn expected_split_pte(large_2mb_raw: u64, idx: u64) -> u64 {
        (large_2mb_raw & INTEL_SPLIT_ATTR_MASK)
            | (large_2mb_raw & MASK_2MB_PFN_IN_RAW)
            | (idx << 12)
    }

    #[cfg(feature = "amd")]
    fn expected_split_pte(large_2mb_raw: u64, idx: u64) -> u64 {
        // AMD translates `pat` from `Pde2Mb64` bit 12 to `Pte64` bit 7 while clearing `large_page`.
        let pat_bit7 = ((large_2mb_raw >> 12) & 1) << 7;
        (large_2mb_raw & AMD_SPLIT_2MB_ATTR_MASK)
            | pat_bit7
            | (large_2mb_raw & MASK_2MB_PFN_IN_RAW)
            | (idx << 12)
    }

    fn make_gpa(pml4e: usize, pdpte: usize, pde: usize, pte: usize, off: usize) -> PhysAddr {
        (((pml4e & 0x1FF) as u64) << 39)
            | (((pdpte & 0x1FF) as u64) << 30)
            | (((pde & 0x1FF) as u64) << 21)
            | (((pte & 0x1FF) as u64) << 12)
            | ((off & 0xFFF) as u64)
    }

    fn make_cr3(root_frame: usize, non_pfn_bits: u64) -> Cr3 {
        Cr3((((root_frame as u64) & 0x000F_FFFF_FFFF) << 12)
            | (non_pfn_bits & !MASK_4KB_PFN_IN_RAW))
    }

    /// Runs `f(arena_base, reserved_count)` inside a serialized 32 MiB raw page-allocator arena
    /// whose last `usable_pages` (`1..=HVA_HEAP_PAGE_COUNT`) frames are free for `page::alloc`,
    /// with the thread-local identity map overridden to frame 0 (`arena_base`).
    ///
    /// Asserts clean thread-local identity-map state strictly before installing allocator or
    /// mapping teardown guards, and guarantees unwind-safe teardown of both the identity-map
    /// override and the global page allocator.
    ///
    /// Note: direct runtime testing of an uninitialized global allocator state (`ARENA_BASE == 0`)
    /// is intentionally omitted in this module because `mem::alloc::page::test_support::SERIAL` is
    /// `pub(super)` and cannot be acquired here without racing with concurrent allocator tests.
    ///
    /// # Safety
    /// Forwards the exact `page::test_support::with_reserved` and
    /// `test_override::with_identity_map` no-escape, quiescence, thread-join, and mapping
    /// contracts:
    /// - No code outside the serialized `page::test_support` fixtures may concurrently initialize
    ///   or access the global page or slab allocators while this test runs.
    /// - No allocation, raw pointer, or reference derived from `arena_base`, `map_phys`, or the
    ///   page/slab allocators may escape `f`, whether `f` returns normally or unwinds.
    /// - Any worker threads spawned by `f` that access the allocators or arena must be joined
    ///   before `f` exits, even on unwind (for example, via `std::thread::scope`).
    /// - No thread may access the allocators or arena memory after `f` exits or unwinds, and no
    ///   pointer derived from `arena_base` may be dereferenced outside the 32 MiB arena or escape
    ///   across threads.
    unsafe fn with_split_arena(usable_pages: usize, f: impl FnOnce(*mut u8, usize)) {
        assert!(
            (1..=HVA_HEAP_PAGE_COUNT).contains(&usable_pages),
            "usable_pages must be within 1..={HVA_HEAP_PAGE_COUNT}"
        );
        assert!(
            test_override::base().is_none(),
            "identity-map override must be clean before installing arena teardown guards"
        );
        let reserved = HVA_HEAP_PAGE_COUNT - usable_pages;
        let run = || {
            assert!(
                test_override::base().is_none(),
                "identity-map override must be clean on entry"
            );
            assert_eq!(page::free_count(), usable_pages);

            let probe = page::alloc(1).expect("probe page must allocate from usable tail");
            assert_eq!(page::index_of(probe.as_ptr()), Some(reserved));
            // SAFETY: `probe` came from the single contiguous `ARENA_SIZE` allocation at page
            // index `reserved`, so subtracting `reserved * PAGE_SIZE` stays in bounds at byte 0
            // with provenance covering the entire 32 MiB arena.
            let arena_base = unsafe { probe.as_ptr().sub(reserved * PAGE_SIZE) };
            // SAFETY: `probe` is the exact 1-page allocation acquired above with no live aliases.
            unsafe { page::free(probe.as_ptr(), 1) };
            assert_eq!(page::free_count(), usable_pages);

            // SAFETY: `arena_base` is non-null, 4 KiB-aligned, covers `ARENA_SIZE` zeroed bytes,
            // remains live for the full closure, and caller upholds no-escape/quiescence/
            // thread-join/mapping-bounds invariants across normal return and panic unwind.
            unsafe {
                test_override::with_identity_map(arena_base, || {
                    assert_eq!(pfn_for_map(arena_base), 0);
                    assert_eq!(map_phys::<u8>(0), arena_base);
                    f(arena_base, reserved);
                });
            }
            assert!(
                test_override::base().is_none(),
                "identity-map override must be restored on exit"
            );
        };
        // SAFETY: Caller upholds the serialized no-escape, quiescence, thread-join, and mapping
        // contract across normal return and panic unwind.
        unsafe { page::test_support::with_reserved(reserved, run) };
    }

    unsafe fn read_word(frame: usize, idx: usize) -> u64 {
        assert!(frame < HVA_HEAP_PAGE_COUNT && idx < PAGING_ENTRY_COUNT);
        // SAFETY: `frame` and `idx` stay strictly within the 32 MiB identity-mapped test arena.
        unsafe { map_phys::<u64>(frame * PAGE_SIZE).add(idx).read_volatile() }
    }

    unsafe fn write_word(frame: usize, idx: usize, val: u64) {
        assert!(frame < HVA_HEAP_PAGE_COUNT && idx < PAGING_ENTRY_COUNT);
        // SAFETY: `frame` and `idx` stay strictly within the 32 MiB identity-mapped test arena.
        unsafe {
            map_phys::<u64>(frame * PAGE_SIZE)
                .add(idx)
                .write_volatile(val);
        }
    }

    unsafe fn zero_frame(frame: usize) {
        assert!(frame < HVA_HEAP_PAGE_COUNT);
        // SAFETY: `frame` stays strictly within the 32 MiB identity-mapped test arena.
        unsafe {
            map_phys::<u8>(frame * PAGE_SIZE).write_bytes(0, PAGE_SIZE);
        }
    }

    unsafe fn read_page_word(page_ptr: NonNull<u8>, idx: usize) -> u64 {
        assert!(idx < PAGING_ENTRY_COUNT);
        // SAFETY: `page_ptr` is a live 4 KiB-aligned arena page and `idx < 512`.
        unsafe { page_ptr.as_ptr().cast::<u64>().add(idx).read_volatile() }
    }

    unsafe fn write_page_word(page_ptr: NonNull<u8>, idx: usize, val: u64) {
        assert!(idx < PAGING_ENTRY_COUNT);
        // SAFETY: `page_ptr` is a live 4 KiB-aligned arena page and `idx < 512`.
        unsafe {
            page_ptr.as_ptr().cast::<u64>().add(idx).write_volatile(val);
        }
    }

    #[test]
    fn split_1gb_through_2mb_to_4kb_all_512_entries_and_boundaries_0_and_511() {
        // SAFETY: Serialized single-threaded test; no allocations, pointers, or references escape
        // the closure on normal return or unwind, and all accesses stay within the 32 MiB arena.
        unsafe {
            with_split_arena(16, |_base, reserved| {
                let mut next_free_expected = 16usize;
                let mut next_alloc_frame = reserved;

                #[cfg(feature = "intel")]
                let leaf_patterns: [u64; 2] = [
                    // Boundary 0: full attributes + non-zero 1 GiB PFN + every uncopied schema bit
                    // set (exact complement of copied/PFN/large bits under this port's below-48-bit
                    // physical schema; bits `[51:48]` are inert uncopied-schema poison, not asserted
                    // to be valid hardware encodings or universally reserved hardware bits).
                    (0x123u64 << 30)
                        | 0x077F // R|W|X | MT=7 | IPAT | A | D | UME
                        | BIT_LARGE_PAGE
                        | 0x9600_0000_0000_0000 // verify_guest_paging | paging_write | sss | suppress_ve
                        | 0x69FF_0000_3FFF_F800, // all uncopied schema bits
                    // Boundary 511: execute-only (R=0, W=0, X=1) with distinct MT=6 (WB) and max
                    // 18-bit 1 GiB PFN (0x3_FFFF) to verify 18->27->36-bit PFN shifting without overflow.
                    (0x3_FFFFu64 << 30)
                        | 0x0004 // X only (R=0, W=0)
                        | (6u64 << 3) // MT=6 (WB)
                        | (1u64 << 10) // UME
                        | BIT_LARGE_PAGE
                        | (1u64 << 63), // suppress_ve
                ];

                #[cfg(feature = "amd")]
                let leaf_patterns: [u64; 2] = [
                    // Boundary 0: pat=1 (bit 12 -> Pte64 bit 7), full attributes, XD=1, PKEY=0xA,
                    // non-zero 1 GiB PFN + every uncopied schema bit set (under this port's
                    // below-48-bit physical schema; bits `[51:48]` are inert uncopied-schema poison,
                    // not asserted to be valid hardware encodings or universally reserved bits).
                    (0x123u64 << 30)
                        | 0x117F // P|W|U|PWT|PCD|A|D | G | PAT(bit 12)
                        | BIT_LARGE_PAGE
                        | 0xD000_0000_0000_0000 // XD(63) | PKEY=0xA (bits 62:59 = 0b1010)
                        | 0x07FF_0000_3FFF_EE00, // all uncopied schema bits
                    // Boundary 511: pat=0 (bit 12 clear -> Pte64 bit 7 MUST be 0 even though large_page
                    // bit 7 was 1!), P=1 only (W=0, U=0), PKEY=0x5, max 18-bit 1 GiB PFN (0x3_FFFF).
                    (0x3_FFFFu64 << 30)
                        | 0x0001 // Present only
                        | BIT_LARGE_PAGE
                        | (0x5u64 << 59), // PKEY=5, XD=0
                ];

                let boundary_cases: [(usize, usize, usize, usize, usize, usize, u64, u64); 2] = [
                    (
                        1,
                        0,
                        0,
                        0,
                        0,
                        0xABC,
                        leaf_patterns[0],
                        (0x123u64 << 30) | 0xABC,
                    ),
                    (
                        3,
                        511,
                        511,
                        511,
                        511,
                        0xFFF,
                        leaf_patterns[1],
                        0x0000_FFFF_FFFF_FFFFu64,
                    ),
                ];

                for (
                    pml4_frame,
                    pml4e_idx,
                    pdpte_idx,
                    pde_idx,
                    pte_idx,
                    off,
                    large_1gb_raw,
                    expected_hpa,
                ) in boundary_cases
                {
                    let pdpt_frame = pml4_frame + 1;
                    let sibling_slot = if pml4e_idx == 0 { 511 } else { 0 };
                    let pml4_sentinel = 0xDEAD_BEEF_0000_1234u64;
                    let pdpt_sentinel = 0xCAFE_BABE_0000_5678u64;

                    // Include non-PFN bits in Cr3 and upper ignored GPA bits [63:48] to verify
                    // four-level GPA indexing.
                    let slat_cr3 = make_cr3(pml4_frame, 0xF00F_0000_0000_005Eu64);
                    let gpa = make_gpa(pml4e_idx, pdpte_idx, pde_idx, pte_idx, off)
                        | 0xA5A5_0000_0000_0000u64;

                    // SAFETY: Frames reside in the reserved synthetic arena and are exclusively owned.
                    {
                        zero_frame(pml4_frame);
                        zero_frame(pdpt_frame);
                        write_word(
                            pml4_frame,
                            pml4e_idx,
                            expected_table_entry(pdpt_frame as u64),
                        );
                        write_word(pml4_frame, sibling_slot, pml4_sentinel);
                        write_word(pdpt_frame, pdpte_idx, large_1gb_raw);
                        write_word(pdpt_frame, sibling_slot, pdpt_sentinel);
                    }

                    // SAFETY: Valid synthetic SLAT hierarchy inside the active identity-mapped arena.
                    let hpa_before = translate_slat(slat_cr3, gpa as usize);
                    assert_eq!(hpa_before, expected_hpa);

                    // SAFETY: Valid serialized synthetic SLAT with initialized allocator and valid PFNs.
                    let leaf_ptr = find_split_leaf(slat_cr3, gpa);
                    assert!(!leaf_ptr.is_null());

                    next_free_expected -= 2;
                    assert_eq!(page::free_count(), next_free_expected);
                    let pd_frame = next_alloc_frame;
                    let pt_frame = next_alloc_frame + 1;
                    next_alloc_frame += 2;

                    // Exact returned pointer identity.
                    let expected_leaf_ptr =
                        // SAFETY: `pt_frame` is a live 512-entry page table and `pte_idx < 512`.
                        map_phys::<SlatPte>(pt_frame * PAGE_SIZE).add(pte_idx);
                    assert_eq!(leaf_ptr, expected_leaf_ptr);

                    // SAFETY: All inspected frames are live within the synthetic arena.
                    {
                        // Unrelated sibling entries must remain untouched.
                        assert_eq!(read_word(pml4_frame, sibling_slot), pml4_sentinel);
                        assert_eq!(read_word(pdpt_frame, sibling_slot), pdpt_sentinel);

                        // PDPTE must now be a non-leaf table entry pointing to `pd_frame`.
                        assert_eq!(
                            read_word(pdpt_frame, pdpte_idx),
                            expected_table_entry(pd_frame as u64)
                        );

                        // All 512 entries of the newly allocated PD must match independent bitmasks.
                        for i in 0..PAGING_ENTRY_COUNT {
                            let actual = read_word(pd_frame, i);
                            if i == pde_idx {
                                assert_eq!(actual, expected_table_entry(pt_frame as u64));
                            } else {
                                assert_eq!(actual, expected_split_pde2mb(large_1gb_raw, i as u64));
                            }
                        }

                        // All 512 entries of the newly allocated PT must match independent bitmasks.
                        let intermediate_2mb = expected_split_pde2mb(large_1gb_raw, pde_idx as u64);
                        for j in 0..PAGING_ENTRY_COUNT {
                            let actual = read_word(pt_frame, j);
                            let expected = expected_split_pte(intermediate_2mb, j as u64);
                            assert_eq!(actual, expected);
                        }

                        // Direct volatile read through returned pointer must match the selected PTE.
                        assert_eq!(
                            leaf_ptr.read_volatile().raw(),
                            expected_split_pte(intermediate_2mb, pte_idx as u64)
                        );

                        // On AMD, explicitly pin PAT bit translation (bit 12 -> bit 7) on both cases.
                        #[cfg(feature = "amd")]
                        {
                            let pte0 = read_word(pt_frame, 0);
                            let pte1 = read_word(pt_frame, 1);
                            let expect_pat = (large_1gb_raw >> 12) & 1;
                            assert_eq!((pte0 >> 7) & 1, expect_pat);
                            assert_eq!((pte1 >> 7) & 1, expect_pat);
                            assert_eq!((pte0 >> 12) & 1, 0);
                            assert_eq!((pte1 >> 12) & 1, 1);
                        }

                        // Translation must yield the exact same HPA after splitting.
                        assert_eq!(translate_slat(slat_cr3, gpa as usize), hpa_before);

                        // Re-calling on the same GPA (now 4 KiB) allocates 0 pages and returns the
                        // exact same slot.
                        let repeat_ptr = find_split_leaf(slat_cr3, gpa);
                        assert_eq!(repeat_ptr, leaf_ptr);
                        assert_eq!(page::free_count(), next_free_expected);

                        // Splitting a sibling 2 MiB slice in the same 1 GiB region allocates only 1 page.
                        let sibling_pde = if pde_idx == 0 { 511 } else { 0 };
                        let sibling_pte = if pte_idx == 0 { 511 } else { 0 };
                        let sibling_gpa =
                            make_gpa(pml4e_idx, pdpte_idx, sibling_pde, sibling_pte, 0);
                        let sibling_leaf = find_split_leaf(slat_cr3, sibling_gpa);
                        assert!(!sibling_leaf.is_null());
                        next_free_expected -= 1;
                        assert_eq!(page::free_count(), next_free_expected);
                        let sibling_pt_frame = next_alloc_frame;
                        next_alloc_frame += 1;

                        assert_eq!(
                            sibling_leaf,
                            map_phys::<SlatPte>(sibling_pt_frame * PAGE_SIZE).add(sibling_pte)
                        );
                        assert_eq!(
                            read_word(pd_frame, sibling_pde),
                            expected_table_entry(sibling_pt_frame as u64)
                        );
                        let sibling_2mb = expected_split_pde2mb(large_1gb_raw, sibling_pde as u64);
                        for j in 0..PAGING_ENTRY_COUNT {
                            assert_eq!(
                                read_word(sibling_pt_frame, j),
                                expected_split_pte(sibling_2mb, j as u64)
                            );
                        }
                    }
                }
            });
        }
    }

    #[test]
    fn split_2mb_only_preserves_pdpt_and_verifies_all_512_ptes() {
        // SAFETY: Serialized single-threaded test; no allocations, pointers, or references escape
        // the closure on normal return or unwind, and all accesses stay within the 32 MiB arena.
        unsafe {
            with_split_arena(8, |_base, reserved| {
                let pml4_frame = 10;
                let pdpt_frame = 11;
                let pd_frame = 12;

                #[cfg(feature = "intel")]
                let large_2mb_raw = (0x5_4321u64 << 21)
                    | 0x053B // R|W | MT=7 | A=1 | UME=1
                    | BIT_LARGE_PAGE
                    | 0x8200_0000_0000_0000; // verify_guest_paging | suppress_ve
                #[cfg(feature = "amd")]
                let large_2mb_raw = (0x5_4321u64 << 21)
                    | 0x1167 // P|W|U | A|D | G | PAT(bit 12)
                    | BIT_LARGE_PAGE
                    | (0x9u64 << 59)
                    | (1u64 << 63);

                let pdpte_orig = expected_table_entry(pd_frame as u64);
                let sibling_pde_val = 0x0000_0000_1234_5087u64;
                let slat_cr3 = make_cr3(pml4_frame, 0);
                let gpa = make_gpa(7, 19, 255, 511, 0x777);
                const EXPECTED_STANDALONE_HPA: u64 = 0x0000_00A8_643F_F777;

                // SAFETY: Frames reside inside the reserved synthetic arena.
                {
                    zero_frame(pml4_frame);
                    zero_frame(pdpt_frame);
                    zero_frame(pd_frame);
                    write_word(pml4_frame, 7, expected_table_entry(pdpt_frame as u64));
                    write_word(pdpt_frame, 19, pdpte_orig);
                    write_word(pd_frame, 255, large_2mb_raw);
                    write_word(pd_frame, 0, sibling_pde_val);
                    write_word(pd_frame, 511, sibling_pde_val);

                    let hpa_before = translate_slat(slat_cr3, gpa as usize);
                    assert_eq!(hpa_before, EXPECTED_STANDALONE_HPA);

                    let leaf_ptr = find_split_leaf(slat_cr3, gpa);
                    assert!(!leaf_ptr.is_null());
                    assert_eq!(page::free_count(), 7);

                    let pt_frame = reserved;
                    assert_eq!(leaf_ptr, map_phys::<SlatPte>(pt_frame * PAGE_SIZE).add(511));
                    assert_eq!(read_word(pdpt_frame, 19), pdpte_orig);
                    assert_eq!(read_word(pd_frame, 0), sibling_pde_val);
                    assert_eq!(read_word(pd_frame, 511), sibling_pde_val);
                    assert_eq!(
                        read_word(pd_frame, 255),
                        expected_table_entry(pt_frame as u64)
                    );

                    for j in 0..PAGING_ENTRY_COUNT {
                        assert_eq!(
                            read_word(pt_frame, j),
                            expected_split_pte(large_2mb_raw, j as u64)
                        );
                    }
                    assert_eq!(
                        translate_slat(slat_cr3, gpa as usize),
                        EXPECTED_STANDALONE_HPA
                    );
                }
            });
        }
    }

    #[test]
    fn already_4kb_returns_selected_pte_slot_even_when_nonpresent_or_raw_zero() {
        // SAFETY: Serialized single-threaded test; no allocations, pointers, or references escape
        // the closure on normal return or unwind, and all accesses stay within the 32 MiB arena.
        unsafe {
            with_split_arena(4, |_base, _reserved| {
                let pml4_frame = 20;
                let pdpt_frame = 21;
                let pd_frame = 22;
                let pt_frame = 23;
                let slat_cr3 = make_cr3(pml4_frame, 0);

                // Non-present nonzero PTE (PFN set, architectural presence bits all clear).
                let nonpresent_nonzero_pte = 0x0000_0000_0005_F000u64;
                let present_pte = expected_table_entry(0x42);

                // SAFETY: Frames reside inside the reserved synthetic arena.
                {
                    zero_frame(pml4_frame);
                    zero_frame(pdpt_frame);
                    zero_frame(pd_frame);
                    zero_frame(pt_frame);
                    write_word(pml4_frame, 0, expected_table_entry(pdpt_frame as u64));
                    write_word(pdpt_frame, 511, expected_table_entry(pd_frame as u64));
                    write_word(pd_frame, 0, expected_table_entry(pt_frame as u64));
                    write_word(pt_frame, 0, 0);
                    write_word(pt_frame, 511, nonpresent_nonzero_pte);
                    write_word(pt_frame, 123, present_pte);

                    // Case A: raw zero PTE at boundary 0 -> non-null pointer to slot 0, 0 allocs.
                    let slot0 = find_split_leaf(slat_cr3, make_gpa(0, 511, 0, 0, 0));
                    assert_eq!(slot0, map_phys::<SlatPte>(pt_frame * PAGE_SIZE));
                    assert_eq!(slot0.read_volatile().raw(), 0);
                    assert_eq!(page::free_count(), 4);

                    // Case B: non-present nonzero PTE at boundary 511 -> non-null pointer, unchanged.
                    let slot511 = find_split_leaf(slat_cr3, make_gpa(0, 511, 0, 511, 0x123));
                    assert_eq!(slot511, map_phys::<SlatPte>(pt_frame * PAGE_SIZE).add(511));
                    assert_eq!(slot511.read_volatile().raw(), nonpresent_nonzero_pte);
                    assert_eq!(page::free_count(), 4);

                    // Case C: present PTE at interior slot 123 -> non-null pointer, mutable in place.
                    let slot123 = find_split_leaf(slat_cr3, make_gpa(0, 511, 0, 123, 0));
                    assert_eq!(slot123, map_phys::<SlatPte>(pt_frame * PAGE_SIZE).add(123));
                    assert_eq!(slot123.read_volatile().raw(), present_pte);
                    slot123.write_volatile(SlatPte::from_raw(expected_table_entry(0x99)));
                    assert_eq!(read_word(pt_frame, 123), expected_table_entry(0x99));
                    assert_eq!(page::free_count(), 4);
                }
            });
        }
    }

    #[test]
    fn nonpresent_parents_return_null_with_arch_presence_semantics_and_zero_allocs() {
        // SAFETY: Serialized single-threaded test; no allocations, pointers, or references escape
        // the closure on normal return or unwind, and all accesses stay within the 32 MiB arena.
        unsafe {
            with_split_arena(32, |_base, _reserved| {
                let pml4_frame = 30;
                let pdpt_frame = 31;
                let pd_frame = 32;
                let pt_frame = 33;
                let chain0_pd = 34;
                let chain0_pt = 35;
                let slat_cr3 = make_cr3(pml4_frame, 0);
                // Distinct indices (3, 4, 5, 6) so frame 0 can host viable downstream slots for
                // all three parent levels simultaneously without slot collisions.
                let gpa = make_gpa(3, 4, 5, 6, 0);

                const SENTINEL_ZERO_CHAIN: u64 = 0x1020_3040_5060_7080;
                const SENTINEL_NZ_CHAIN: u64 = 0x1122_3344_5566_7788;

                // Architectural non-present non-zero metadata (all presence bits strictly clear):
                #[cfg(feature = "intel")]
                const NP_NONLARGE_META: u64 = (1u64 << 8) | (1u64 << 10) | (1u64 << 63);
                #[cfg(feature = "amd")]
                const NP_NONLARGE_META: u64 = 0x0006 | (1u64 << 63); // W|U|XD with bit 0 Present=0

                #[cfg(feature = "intel")]
                let present_parent_flags: &[u64] = &[0x1, 0x2, 0x4];
                #[cfg(feature = "amd")]
                let present_parent_flags: &[u64] = &[0x1];

                // SAFETY: Frames 0 and 30..=35 reside inside the reserved synthetic arena.
                {
                    let seed_viable_chains = || {
                        // SAFETY: Frames 0 and 30..=35 reside inside the reserved synthetic arena.
                        {
                            zero_frame(0);
                            zero_frame(pml4_frame);
                            zero_frame(pdpt_frame);
                            zero_frame(pd_frame);
                            zero_frame(pt_frame);
                            zero_frame(chain0_pd);
                            zero_frame(chain0_pt);

                            // Viable downstream chain rooted at frame 0 (for raw `0` and PFN-0 bad words):
                            // - If stepped into as PDPT (slot 4) -> `chain0_pd[5] -> chain0_pt[6]`
                            // - If stepped into as PD (slot 5) -> `chain0_pt[6]`
                            // - If stepped into as PT (slot 6) -> `SENTINEL_ZERO_CHAIN`
                            write_word(0, 4, expected_table_entry(chain0_pd as u64));
                            write_word(0, 5, expected_table_entry(chain0_pt as u64));
                            write_word(0, 6, SENTINEL_ZERO_CHAIN);
                            write_word(chain0_pd, 5, expected_table_entry(chain0_pt as u64));
                            write_word(chain0_pt, 6, SENTINEL_ZERO_CHAIN);

                            // Viable downstream chain rooted at nonzero frames `31 -> 32 -> 33`:
                            write_word(pdpt_frame, 4, expected_table_entry(pd_frame as u64));
                            write_word(pd_frame, 5, expected_table_entry(pt_frame as u64));
                            write_word(pt_frame, 6, SENTINEL_NZ_CHAIN);
                        }
                    };

                    // 1. Root (`PML4E`) non-present: raw 0, nonzero PFN-0, nonzero PFN=`pdpt_frame`
                    //    (both non-large and large-bit set), each with viable downstream chain and
                    //    same-chain positive control.
                    let pml4_bad_cases: [(u64, usize, u64); 4] = [
                        (0, chain0_pt, SENTINEL_ZERO_CHAIN),
                        (NP_NONLARGE_META, chain0_pt, SENTINEL_ZERO_CHAIN),
                        (
                            ((pdpt_frame as u64) << 12) | NP_NONLARGE_META,
                            pt_frame,
                            SENTINEL_NZ_CHAIN,
                        ),
                        (
                            ((pdpt_frame as u64) << 12) | NP_NONLARGE_META | BIT_LARGE_PAGE,
                            pt_frame,
                            SENTINEL_NZ_CHAIN,
                        ),
                    ];
                    for (bad_word, expected_pt, expected_sentinel) in pml4_bad_cases {
                        seed_viable_chains();
                        write_word(pml4_frame, 3, bad_word);
                        let free_before = page::free_count();
                        assert!(find_split_leaf(slat_cr3, gpa).is_null());
                        assert_eq!(read_word(pml4_frame, 3), bad_word);
                        assert_eq!(page::free_count(), free_before);

                        // Same-chain positive control: adding minimal present bit to this exact
                        // `bad_word` without touching downstream tables MUST resolve non-null.
                        for &pflag in present_parent_flags {
                            write_word(pml4_frame, 3, bad_word | pflag);
                            let slot = find_split_leaf(slat_cr3, gpa);
                            assert_eq!(slot, map_phys::<SlatPte>(expected_pt * PAGE_SIZE).add(6));
                            assert_eq!(slot.read_volatile().raw(), expected_sentinel);
                            assert_eq!(page::free_count(), free_before);
                        }
                    }

                    // 2a. `PDPTE` non-present, non-large (`large_page == 0`): raw 0, nonzero PFN-0,
                    //     and nonzero PFN=`pd_frame`, each with viable downstream PD->PT chain and
                    //     same-chain positive control.
                    let pdpte_nonlarge_cases: [(u64, usize, u64); 3] = [
                        (0, chain0_pt, SENTINEL_ZERO_CHAIN),
                        (NP_NONLARGE_META, chain0_pt, SENTINEL_ZERO_CHAIN),
                        (
                            ((pd_frame as u64) << 12) | NP_NONLARGE_META,
                            pt_frame,
                            SENTINEL_NZ_CHAIN,
                        ),
                    ];
                    for (bad_word, expected_pt, expected_sentinel) in pdpte_nonlarge_cases {
                        seed_viable_chains();
                        write_word(pml4_frame, 3, expected_table_entry(pdpt_frame as u64));
                        write_word(pdpt_frame, 4, bad_word);
                        let free_before = page::free_count();
                        assert!(find_split_leaf(slat_cr3, gpa).is_null());
                        assert_eq!(read_word(pdpt_frame, 4), bad_word);
                        assert_eq!(page::free_count(), free_before);

                        for &pflag in present_parent_flags {
                            write_word(pdpt_frame, 4, bad_word | pflag);
                            let slot = find_split_leaf(slat_cr3, gpa);
                            assert_eq!(slot, map_phys::<SlatPte>(expected_pt * PAGE_SIZE).add(6));
                            assert_eq!(slot.read_volatile().raw(), expected_sentinel);
                            assert_eq!(page::free_count(), free_before);
                        }
                    }

                    // 2b. `PDPTE` non-present, LARGE (`large_page == 1`): PFN-0 and nonzero 1 GiB
                    //     PFN, with same-chain positive control proving setting present bit splits.
                    let pdpte_large_cases: [u64; 2] = [
                        NP_NONLARGE_META | BIT_LARGE_PAGE,
                        (0x12u64 << 30) | NP_NONLARGE_META | BIT_LARGE_PAGE,
                    ];
                    for bad_word in pdpte_large_cases {
                        for &pflag in present_parent_flags {
                            seed_viable_chains();
                            write_word(pml4_frame, 3, expected_table_entry(pdpt_frame as u64));
                            write_word(pdpt_frame, 4, bad_word);
                            let free_before = page::free_count();
                            assert!(find_split_leaf(slat_cr3, gpa).is_null());
                            assert_eq!(read_word(pdpt_frame, 4), bad_word);
                            assert_eq!(page::free_count(), free_before);

                            // Same-chain positive control: enabling presence triggers 1 GiB -> 4 KiB
                            // split (allocating 2 pages) and returns non-null.
                            write_word(pdpt_frame, 4, bad_word | pflag);
                            let slot = find_split_leaf(slat_cr3, gpa);
                            assert!(!slot.is_null());
                            assert_eq!(page::free_count(), free_before - 2);
                            assert_eq!(read_word(pdpt_frame, 4) & BIT_LARGE_PAGE, 0);
                        }
                    }

                    // 3a. `PDE` non-present, non-large (`large_page == 0`): raw 0, nonzero PFN-0,
                    //     and nonzero PFN=`pt_frame`, each with viable leaf slot and same-chain
                    //     positive control.
                    let pde_nonlarge_cases: [(u64, usize, u64); 3] = [
                        (0, 0, SENTINEL_ZERO_CHAIN),
                        (NP_NONLARGE_META, 0, SENTINEL_ZERO_CHAIN),
                        (
                            ((pt_frame as u64) << 12) | NP_NONLARGE_META,
                            pt_frame,
                            SENTINEL_NZ_CHAIN,
                        ),
                    ];
                    for (bad_word, expected_pt, expected_sentinel) in pde_nonlarge_cases {
                        seed_viable_chains();
                        write_word(pml4_frame, 3, expected_table_entry(pdpt_frame as u64));
                        write_word(pd_frame, 5, bad_word);
                        let free_before = page::free_count();
                        assert!(find_split_leaf(slat_cr3, gpa).is_null());
                        assert_eq!(read_word(pd_frame, 5), bad_word);
                        assert_eq!(page::free_count(), free_before);

                        for &pflag in present_parent_flags {
                            write_word(pd_frame, 5, bad_word | pflag);
                            let slot = find_split_leaf(slat_cr3, gpa);
                            assert_eq!(slot, map_phys::<SlatPte>(expected_pt * PAGE_SIZE).add(6));
                            assert_eq!(slot.read_volatile().raw(), expected_sentinel);
                            assert_eq!(page::free_count(), free_before);
                        }
                    }

                    // 3b. `PDE` non-present, LARGE (`large_page == 1`): PFN-0 and nonzero 2 MiB
                    //     PFN, with same-chain positive control proving setting present bit splits.
                    let pde_large_cases: [u64; 2] = [
                        NP_NONLARGE_META | BIT_LARGE_PAGE,
                        (0x34u64 << 21) | NP_NONLARGE_META | BIT_LARGE_PAGE,
                    ];
                    for bad_word in pde_large_cases {
                        for &pflag in present_parent_flags {
                            seed_viable_chains();
                            write_word(pml4_frame, 3, expected_table_entry(pdpt_frame as u64));
                            write_word(pd_frame, 5, bad_word);
                            let free_before = page::free_count();
                            assert!(find_split_leaf(slat_cr3, gpa).is_null());
                            assert_eq!(read_word(pd_frame, 5), bad_word);
                            assert_eq!(page::free_count(), free_before);

                            // Same-chain positive control: enabling presence triggers 2 MiB -> 4 KiB
                            // split (allocating 1 page) and returns non-null.
                            write_word(pd_frame, 5, bad_word | pflag);
                            let slot = find_split_leaf(slat_cr3, gpa);
                            assert!(!slot.is_null());
                            assert_eq!(page::free_count(), free_before - 1);
                            assert_eq!(read_word(pd_frame, 5) & BIT_LARGE_PAGE, 0);
                        }
                    }

                    // Positive architectural presence controls across all three parent levels at
                    // once (preserved from original test):
                    // Intel: R-only (0x1), W-only (0x2), X-only (0x4) are all present non-leaf parents.
                    // AMD: Present-only (0x1, W=0, U=0) is a present non-leaf parent.
                    let free_before_ctrl = page::free_count();
                    for &flags in present_parent_flags {
                        zero_frame(pml4_frame);
                        zero_frame(pdpt_frame);
                        zero_frame(pd_frame);
                        zero_frame(pt_frame);
                        write_word(pml4_frame, 3, ((pdpt_frame as u64) << 12) | flags);
                        write_word(pdpt_frame, 4, ((pd_frame as u64) << 12) | flags);
                        write_word(pd_frame, 5, ((pt_frame as u64) << 12) | flags);
                        write_word(pt_frame, 6, SENTINEL_NZ_CHAIN);

                        let slot = find_split_leaf(slat_cr3, gpa);
                        assert_eq!(slot, map_phys::<SlatPte>(pt_frame * PAGE_SIZE).add(6));
                        assert_eq!(slot.read_volatile().raw(), SENTINEL_NZ_CHAIN);
                        assert_eq!(page::free_count(), free_before_ctrl);
                    }
                }
            });
        }
    }

    #[test]
    fn frame_zero_valid_at_root_child_tables_and_leaf_data() {
        // SAFETY: Serialized single-threaded test; no allocations, pointers, or references escape
        // the closure on normal return or unwind, and all accesses stay within the 32 MiB arena.
        unsafe {
            with_split_arena(8, |arena_base, reserved| {
                // SAFETY: Frames 0..4 and allocated split frames stay inside the live 32 MiB arena.
                {
                    // Case A: Raw zero root `Cr3(0)` (PML4 at frame 0) with 2 MiB leaf at PFN 0.
                    for f in 0..4 {
                        zero_frame(f);
                    }
                    let large_2mb_pfn0 = NONLEAF_TABLE_FLAGS | BIT_LARGE_PAGE; // PFN 0!
                    write_word(0, 0, expected_table_entry(1));
                    write_word(1, 0, expected_table_entry(2));
                    write_word(2, 0, large_2mb_pfn0);

                    let slot_a = find_split_leaf(Cr3(0), 0);
                    assert_eq!(page::free_count(), 7);
                    let pt_a = reserved;
                    assert_eq!(slot_a, map_phys::<SlatPte>(pt_a * PAGE_SIZE));
                    for j in 0..PAGING_ENTRY_COUNT {
                        assert_eq!(
                            read_word(pt_a, j),
                            expected_split_pte(large_2mb_pfn0, j as u64)
                        );
                    }
                    // Non-PFN flags with root frame 0 must resolve the same already-split slot.
                    assert_eq!(find_split_leaf(make_cr3(0, 0x001E), 0), slot_a);
                    assert_eq!(page::free_count(), 7);

                    // Case B: Source child PDPT at frame 0 (`pml4e.pfn == 0`) with 1 GiB leaf at PFN 0.
                    for f in 0..4 {
                        zero_frame(f);
                    }
                    let large_1gb_pfn0 = NONLEAF_TABLE_FLAGS | BIT_LARGE_PAGE; // 1 GiB PFN 0!
                    write_word(1, 0, expected_table_entry(0)); // child PDPT at frame 0
                    write_word(0, 0, large_1gb_pfn0);

                    let slot_b = find_split_leaf(make_cr3(1, 0), make_gpa(0, 0, 0, 511, 0));
                    assert_eq!(page::free_count(), 5);
                    let pd_b = reserved + 1;
                    let pt_b = reserved + 2;
                    assert_eq!(slot_b, map_phys::<SlatPte>(pt_b * PAGE_SIZE).add(511));
                    assert_eq!(read_word(0, 0), expected_table_entry(pd_b as u64));
                    for i in 0..PAGING_ENTRY_COUNT {
                        if i == 0 {
                            assert_eq!(read_word(pd_b, i), expected_table_entry(pt_b as u64));
                        } else {
                            assert_eq!(
                                read_word(pd_b, i),
                                expected_split_pde2mb(large_1gb_pfn0, i as u64)
                            );
                        }
                    }
                    let pde0_b = expected_split_pde2mb(large_1gb_pfn0, 0);
                    for j in 0..PAGING_ENTRY_COUNT {
                        assert_eq!(read_word(pt_b, j), expected_split_pte(pde0_b, j as u64));
                    }

                    // Case C: Source child PD at frame 0 (`pdpte.pfn == 0`) pointing to PT at frame 3.
                    for f in 0..4 {
                        zero_frame(f);
                    }
                    write_word(1, 2, expected_table_entry(2));
                    write_word(2, 3, expected_table_entry(0)); // child PD at frame 0
                    write_word(0, 4, expected_table_entry(3));
                    write_word(3, 5, 0xABCD_0000_0000_0007);

                    let slot_c = find_split_leaf(make_cr3(1, 0), make_gpa(2, 3, 4, 5, 0));
                    assert_eq!(slot_c, map_phys::<SlatPte>(3 * PAGE_SIZE).add(5));
                    assert_eq!(slot_c.read_volatile().raw(), 0xABCD_0000_0000_0007);
                    assert_eq!(page::free_count(), 5);

                    // Case D: Source child PT at frame 0 (`pde.pfn == 0`), slot 0 == `arena_base`.
                    for f in 0..4 {
                        zero_frame(f);
                    }
                    write_word(1, 0, expected_table_entry(2));
                    write_word(2, 0, expected_table_entry(3));
                    write_word(3, 0, expected_table_entry(0)); // child PT at frame 0
                    write_word(0, 0, 0); // raw zero leaf in frame 0

                    let slot_d = find_split_leaf(make_cr3(1, 0), 0);
                    assert_eq!(slot_d, arena_base.cast::<SlatPte>());
                    assert_eq!(slot_d.read_volatile().raw(), 0);
                    assert_eq!(page::free_count(), 5);
                }
            });
        }
    }

    #[test]
    fn oom_at_both_stages_and_partial_publication_preserved_then_retry() {
        // SAFETY: Serialized single-threaded test; no allocations, pointers, or references escape
        // the closure on normal return or unwind, and all accesses stay within the 32 MiB arena.
        unsafe {
            with_split_arena(3, |_base, reserved| {
                let pml4_frame = 40;
                let pdpt_frame = 41;
                let pd_frame = 42;
                let slat_cr3 = make_cr3(pml4_frame, 0);
                let large_1gb_raw = (0x77u64 << 30) | NONLEAF_TABLE_FLAGS | BIT_LARGE_PAGE;
                let large_2mb_raw = (0x88u64 << 21) | NONLEAF_TABLE_FLAGS | BIT_LARGE_PAGE;

                let target_gpa = make_gpa(1, 2, 3, 4, 0x345);
                let expected_1gb_hpa = (0x77u64 << 30) | (3u64 << 21) | (4u64 << 12) | 0x345;
                let standalone_2mb_gpa = make_gpa(1, 5, 6, 7, 0x456);
                let expected_2mb_hpa = (0x88u64 << 21) | (7u64 << 12) | 0x456;

                // SAFETY: Frames reside inside the live 32 MiB synthetic arena.
                {
                    // Hold all 3 free pages so `free_count() == 0` for Stage-1 immediate OOM tests.
                    let hold_a = page::alloc(1).expect("first reserve page");
                    let hold_b = page::alloc(1).expect("second reserve page");
                    let hold_c = page::alloc(1).expect("third reserve page");
                    assert_eq!(page::index_of(hold_a.as_ptr()), Some(reserved));
                    assert_eq!(page::index_of(hold_b.as_ptr()), Some(reserved + 1));
                    assert_eq!(page::index_of(hold_c.as_ptr()), Some(reserved + 2));
                    assert_eq!(page::free_count(), 0);

                    // Stage-1 OOM on 1 GiB split: returns null, PDPTE untouched, free_count == 0,
                    // translation unchanged.
                    zero_frame(pml4_frame);
                    zero_frame(pdpt_frame);
                    write_word(pml4_frame, 1, expected_table_entry(pdpt_frame as u64));
                    write_word(pdpt_frame, 2, large_1gb_raw);
                    assert_eq!(
                        translate_slat(slat_cr3, target_gpa as usize),
                        expected_1gb_hpa
                    );
                    assert!(find_split_leaf(slat_cr3, target_gpa).is_null());
                    assert_eq!(read_word(pdpt_frame, 2), large_1gb_raw);
                    assert_eq!(page::free_count(), 0);
                    assert_eq!(
                        translate_slat(slat_cr3, target_gpa as usize),
                        expected_1gb_hpa
                    );

                    // Stage-1 OOM on standalone 2 MiB split: returns null, PDE untouched,
                    // free_count == 0, translation unchanged.
                    zero_frame(pd_frame);
                    write_word(pdpt_frame, 5, expected_table_entry(pd_frame as u64));
                    write_word(pd_frame, 6, large_2mb_raw);
                    assert_eq!(
                        translate_slat(slat_cr3, standalone_2mb_gpa as usize),
                        expected_2mb_hpa
                    );
                    assert!(find_split_leaf(slat_cr3, standalone_2mb_gpa).is_null());
                    assert_eq!(read_word(pd_frame, 6), large_2mb_raw);
                    assert_eq!(page::free_count(), 0);
                    assert_eq!(
                        translate_slat(slat_cr3, standalone_2mb_gpa as usize),
                        expected_2mb_hpa
                    );

                    // Stage-2 OOM (reference partial publication): release exactly 1 page (`hold_a`).
                    // 1 GiB split succeeds and publishes `PD` at `reserved`; 2 MiB split fails OOM.
                    // Published `PD` MUST remain owned by the tree (NOT freed / NOT rolled back)
                    // and translation parity MUST hold across the partially-split tree.
                    page::free(hold_a.as_ptr(), 1);
                    assert_eq!(page::free_count(), 1);

                    assert!(find_split_leaf(slat_cr3, target_gpa).is_null());
                    assert_eq!(page::free_count(), 0);

                    let published_pd_frame = reserved;
                    assert_eq!(
                        read_word(pdpt_frame, 2),
                        expected_table_entry(published_pd_frame as u64)
                    );
                    for i in 0..PAGING_ENTRY_COUNT {
                        assert_eq!(
                            read_word(published_pd_frame, i),
                            expected_split_pde2mb(large_1gb_raw, i as u64)
                        );
                    }
                    assert_eq!(
                        translate_slat(slat_cr3, target_gpa as usize),
                        expected_1gb_hpa
                    );

                    // Release `hold_b` (now 1 page free) and retry the same 1 GiB GPA:
                    // PDPTE is already non-large, so only `split_2mb` allocates 1 page (`reserved + 1`).
                    page::free(hold_b.as_ptr(), 1);
                    assert_eq!(page::free_count(), 1);

                    let leaf_ptr = find_split_leaf(slat_cr3, target_gpa);
                    let pt_frame = reserved + 1;
                    assert_eq!(leaf_ptr, map_phys::<SlatPte>(pt_frame * PAGE_SIZE).add(4));
                    assert_eq!(page::free_count(), 0);
                    assert_eq!(
                        read_word(pdpt_frame, 2),
                        expected_table_entry(published_pd_frame as u64)
                    );
                    for i in 0..PAGING_ENTRY_COUNT {
                        if i == 3 {
                            assert_eq!(
                                read_word(published_pd_frame, i),
                                expected_table_entry(pt_frame as u64)
                            );
                        } else {
                            assert_eq!(
                                read_word(published_pd_frame, i),
                                expected_split_pde2mb(large_1gb_raw, i as u64)
                            );
                        }
                    }
                    let expected_2mb_3 = expected_split_pde2mb(large_1gb_raw, 3);
                    for j in 0..PAGING_ENTRY_COUNT {
                        assert_eq!(
                            read_word(pt_frame, j),
                            expected_split_pte(expected_2mb_3, j as u64)
                        );
                    }
                    assert_eq!(
                        translate_slat(slat_cr3, target_gpa as usize),
                        expected_1gb_hpa
                    );

                    // Release `hold_c` (now 1 page free) and retry the standalone 2 MiB GPA that
                    // previously failed OOM: must allocate `reserved + 2`, populate all 512 PTEs,
                    // and preserve exact HPA translation.
                    page::free(hold_c.as_ptr(), 1);
                    assert_eq!(page::free_count(), 1);

                    let standalone_leaf = find_split_leaf(slat_cr3, standalone_2mb_gpa);
                    let standalone_pt = reserved + 2;
                    assert_eq!(
                        standalone_leaf,
                        map_phys::<SlatPte>(standalone_pt * PAGE_SIZE).add(7)
                    );
                    assert_eq!(page::free_count(), 0);
                    assert_eq!(
                        read_word(pd_frame, 6),
                        expected_table_entry(standalone_pt as u64)
                    );
                    for j in 0..PAGING_ENTRY_COUNT {
                        assert_eq!(
                            read_word(standalone_pt, j),
                            expected_split_pte(large_2mb_raw, j as u64)
                        );
                    }
                    assert_eq!(
                        translate_slat(slat_cr3, standalone_2mb_gpa as usize),
                        expected_2mb_hpa
                    );
                }
            });
        }
    }

    #[test]
    fn arena_fixture_unwind_restores_clean_state_for_subsequent_run() {
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // SAFETY: Serialized single-threaded test; no allocations, pointers, or references
            // escape the closure on unwind, and all accesses stay within the 32 MiB arena.
            unsafe {
                with_split_arena(4, |_base, _reserved| {
                    // SAFETY: Frames 1..3 reside in the live synthetic arena.
                    {
                        zero_frame(1);
                        zero_frame(2);
                        write_word(1, 0, expected_table_entry(2));
                        write_word(2, 0, (0x10u64 << 30) | NONLEAF_TABLE_FLAGS | BIT_LARGE_PAGE);
                        let leaf = find_split_leaf(make_cr3(1, 0), 0);
                        assert!(!leaf.is_null());
                        assert_eq!(page::free_count(), 2);
                    }
                    panic!("intentional unwind after split to verify fixture cleanup");
                });
            }
        }));
        assert!(unwound.is_err());
        assert!(test_override::base().is_none());

        // Subsequent arena entry must observe a completely clean state.
        // SAFETY: Serialized single-threaded test; no allocations, pointers, or references escape.
        unsafe {
            with_split_arena(4, |_base, _reserved| {
                assert_eq!(page::free_count(), 4);
            });
        }
    }

    #[test]
    fn independent_per_bit_attribute_vectors_at_both_1gb_and_2mb_stages() {
        // SAFETY: Serialized single-threaded test; no allocations, pointers, or references escape
        // the closure on normal return or unwind, and all accesses stay within the 32 MiB arena.
        unsafe {
            with_split_arena(128, |_base, reserved| {
                // Independent per-bit and field-enumeration attribute vectors exercised at BOTH
                // the 1 GiB -> 2 MiB stage and the direct 2 MiB -> 4 KiB stage.
                #[cfg(feature = "intel")]
                let attr_vectors: &[u64] = &[
                    // UME=0 with R-only, W-only, X-only:
                    0x0001, // R only, UME=0, MT=0
                    0x0002, // W only, UME=0, MT=0
                    0x0004, // X only, UME=0, MT=0
                    // Exhaustive 3-bit memory_type 0..=7 (R=1, UME=0):
                    0x0001 | (0u64 << 3),
                    0x0001 | (1u64 << 3),
                    0x0001 | (2u64 << 3),
                    0x0001 | (3u64 << 3),
                    0x0001 | (4u64 << 3),
                    0x0001 | (5u64 << 3),
                    0x0001 | (6u64 << 3),
                    0x0001 | (7u64 << 3),
                    // Asymmetric single-bit flags (R=1, all other optional bits 0):
                    0x0001 | (1u64 << 6),  // IPAT alone
                    0x0001 | (1u64 << 8),  // Accessed alone (A=1, D=0)
                    0x0001 | (1u64 << 9),  // Dirty alone (A=0, D=1)
                    0x0001 | (1u64 << 10), // UME alone
                    0x0001 | (1u64 << 57), // verify_guest_paging alone
                    0x0001 | (1u64 << 58), // paging_write_access alone
                    0x0001 | (1u64 << 60), // supervisor_shadow_stack alone
                    0x0001 | (1u64 << 63), // suppress_ve alone
                    // Asymmetric mixed combinations (verifying no cross-bit clobbering):
                    0x0002 | (5u64 << 3) | (1u64 << 6) | (1u64 << 8) | (1u64 << 57) | (1u64 << 60),
                    0x0004 | (2u64 << 3) | (1u64 << 9) | (1u64 << 10) | (1u64 << 58) | (1u64 << 63),
                ];

                #[cfg(feature = "amd")]
                let attr_vectors: &[u64] = &[
                    // Present only (W=0, U=0, PWT=0, PCD=0, A=0, D=0, G=0, PAT=0, PKEY=0, XD=0):
                    0x0001,
                    // Single-bit toggles on W, U, PWT, PCD, A, D, G, PAT(bit 12), XD(bit 63):
                    0x0001 | (1u64 << 1),  // Write alone
                    0x0001 | (1u64 << 2),  // Supervisor/User alone
                    0x0001 | (1u64 << 3),  // PWT alone
                    0x0001 | (1u64 << 4),  // PCD alone
                    0x0001 | (1u64 << 5),  // Accessed alone (A=1, D=0)
                    0x0001 | (1u64 << 6),  // Dirty alone (A=0, D=1)
                    0x0001 | (1u64 << 8),  // Global alone
                    0x0001 | (1u64 << 12), // PAT alone (bit 12 -> 2 MiB bit 12 -> 4 KiB bit 7)
                    0x0001 | (1u64 << 63), // XD alone
                    // Single-bit PKEY values 1, 2, 4, 8:
                    0x0001 | (1u64 << 59),
                    0x0001 | (2u64 << 59),
                    0x0001 | (4u64 << 59),
                    0x0001 | (8u64 << 59),
                    // Asymmetric combinations:
                    0x0001 | (1u64 << 1) | (1u64 << 3) | (1u64 << 5) | (1u64 << 8) | (0x5u64 << 59),
                    0x0001
                        | (1u64 << 2)
                        | (1u64 << 4)
                        | (1u64 << 6)
                        | (1u64 << 12)
                        | (0xAu64 << 59)
                        | (1u64 << 63),
                ];

                let pml4_frame = 50;
                let pdpt_frame = 51;
                let pd_frame = 52;
                let slat_cr3 = make_cr3(pml4_frame, 0);

                let mut next_alloc = reserved;
                let mut free_expected = 128usize;

                // SAFETY: Frames 50..=52 and allocated tail pages reside in the live 32 MiB arena.
                {
                    zero_frame(pml4_frame);
                    zero_frame(pdpt_frame);
                    zero_frame(pd_frame);
                    write_word(pml4_frame, 1, expected_table_entry(pdpt_frame as u64));

                    // Stage 1: Independent 1 GiB -> 2 MiB -> 4 KiB vectors.
                    for (case_idx, &attrs) in attr_vectors.iter().enumerate() {
                        let pfn_1gb = (0x20u64 + case_idx as u64) << 30;
                        let large_1gb = pfn_1gb | attrs | BIT_LARGE_PAGE;
                        let pde_idx = case_idx % PAGING_ENTRY_COUNT;
                        let pte_idx = (case_idx * 17 + 3) % PAGING_ENTRY_COUNT;
                        let gpa = make_gpa(1, case_idx, pde_idx, pte_idx, 0x123);

                        write_word(pdpt_frame, case_idx, large_1gb);
                        let leaf = find_split_leaf(slat_cr3, gpa);
                        assert!(!leaf.is_null());

                        let pd_out = next_alloc;
                        let pt_out = next_alloc + 1;
                        next_alloc += 2;
                        free_expected -= 2;
                        assert_eq!(page::free_count(), free_expected);
                        assert_eq!(leaf, map_phys::<SlatPte>(pt_out * PAGE_SIZE).add(pte_idx));
                        assert_eq!(
                            read_word(pdpt_frame, case_idx),
                            expected_table_entry(pd_out as u64)
                        );

                        for i in 0..PAGING_ENTRY_COUNT {
                            if i == pde_idx {
                                assert_eq!(
                                    read_word(pd_out, i),
                                    expected_table_entry(pt_out as u64)
                                );
                            } else {
                                assert_eq!(
                                    read_word(pd_out, i),
                                    expected_split_pde2mb(large_1gb, i as u64)
                                );
                            }
                        }

                        let mid_2mb = expected_split_pde2mb(large_1gb, pde_idx as u64);
                        for j in 0..PAGING_ENTRY_COUNT {
                            assert_eq!(read_word(pt_out, j), expected_split_pte(mid_2mb, j as u64));
                        }
                    }

                    // Stage 2: Direct 2 MiB -> 4 KiB vectors (NOT fed through `split_1gb`).
                    write_word(pdpt_frame, 500, expected_table_entry(pd_frame as u64));
                    for (case_idx, &attrs) in attr_vectors.iter().enumerate() {
                        let pfn_2mb = (0x1_0000u64 + case_idx as u64) << 21;
                        let large_2mb = pfn_2mb | attrs | BIT_LARGE_PAGE;
                        let pte_idx = (case_idx * 19 + 5) % PAGING_ENTRY_COUNT;
                        let gpa = make_gpa(1, 500, case_idx, pte_idx, 0x456);

                        write_word(pd_frame, case_idx, large_2mb);
                        let leaf = find_split_leaf(slat_cr3, gpa);
                        assert!(!leaf.is_null());

                        let pt_out = next_alloc;
                        next_alloc += 1;
                        free_expected -= 1;
                        assert_eq!(page::free_count(), free_expected);
                        assert_eq!(leaf, map_phys::<SlatPte>(pt_out * PAGE_SIZE).add(pte_idx));
                        assert_eq!(
                            read_word(pd_frame, case_idx),
                            expected_table_entry(pt_out as u64)
                        );

                        for j in 0..PAGING_ENTRY_COUNT {
                            assert_eq!(
                                read_word(pt_out, j),
                                expected_split_pte(large_2mb, j as u64)
                            );
                        }
                    }
                }
            });
        }
    }

    #[test]
    fn direct_2mb_split_strips_all_uncopied_complement_bits_across_all_512_ptes() {
        // SAFETY: Serialized single-threaded test; no allocations, pointers, or references escape
        // the closure on normal return or unwind, and all accesses stay within the 32 MiB arena.
        unsafe {
            with_split_arena(8, |_base, reserved| {
                let pml4_frame = 60;
                let pdpt_frame = 61;
                let pd_frame = 62;
                let slat_cr3 = make_cr3(pml4_frame, 0);

                // Direct 2 MiB inputs carrying EVERY uncopied schema complement bit
                // (`DIRECT_2MB_UNCOPIED_MASK`: Intel `0x69FF_0000_001F_F800`,
                // AMD `0x07FF_0000_001F_EE00`), fed straight to `split_2mb` without an earlier
                // 1 GiB split stripping them.
                #[cfg(feature = "intel")]
                let dirty_2mb_cases: [(u64, u64); 3] = [
                    // All copied attrs + every uncopied complement bit + max 27-bit 2 MiB PFN.
                    (
                        (0x07FF_FFFFu64 << 21)
                            | INTEL_SPLIT_ATTR_MASK
                            | BIT_LARGE_PAGE
                            | DIRECT_2MB_UNCOPIED_MASK,
                        0x07FF_FFFFu64,
                    ),
                    // Minimal R-only (UME=0) + every uncopied complement bit + interior PFN.
                    (
                        (0x0012_3456u64 << 21) | 0x0001 | BIT_LARGE_PAGE | DIRECT_2MB_UNCOPIED_MASK,
                        0x0012_3456u64,
                    ),
                    // Minimal X-only (R=0, W=0, UME=0) + every uncopied complement bit + PFN 0.
                    (0x0004 | BIT_LARGE_PAGE | DIRECT_2MB_UNCOPIED_MASK, 0),
                ];

                #[cfg(feature = "amd")]
                let dirty_2mb_cases: [(u64, u64); 3] = [
                    // All copied attrs (PAT=1) + every uncopied complement bit + max 27-bit PFN.
                    (
                        (0x07FF_FFFFu64 << 21)
                            | AMD_SPLIT_1GB_ATTR_MASK
                            | BIT_LARGE_PAGE
                            | DIRECT_2MB_UNCOPIED_MASK,
                        0x07FF_FFFFu64,
                    ),
                    // Minimal Present-only (PAT=0 -> Pte64 bit 7 MUST be 0) + every uncopied bit.
                    (
                        (0x0012_3456u64 << 21) | 0x0001 | BIT_LARGE_PAGE | DIRECT_2MB_UNCOPIED_MASK,
                        0x0012_3456u64,
                    ),
                    // Present + PAT=1 only + every uncopied complement bit + PFN 0.
                    (
                        0x0001 | (1u64 << 12) | BIT_LARGE_PAGE | DIRECT_2MB_UNCOPIED_MASK,
                        0,
                    ),
                ];

                // SAFETY: Frames 60..=62 and allocated tail frames stay inside the 32 MiB arena.
                {
                    zero_frame(pml4_frame);
                    zero_frame(pdpt_frame);
                    zero_frame(pd_frame);
                    write_word(pml4_frame, 2, expected_table_entry(pdpt_frame as u64));
                    write_word(pdpt_frame, 3, expected_table_entry(pd_frame as u64));

                    for (idx, &(dirty_2mb_raw, pfn_2mb)) in dirty_2mb_cases.iter().enumerate() {
                        let pde_idx = idx * 10 + 1;
                        let pte_idx = if idx == 0 { 511 } else { idx * 33 };
                        let off = 0x321;
                        let gpa = make_gpa(2, 3, pde_idx, pte_idx, off);
                        let expected_hpa =
                            (pfn_2mb << 21) | ((pte_idx as u64) << 12) | (off as u64);

                        write_word(pd_frame, pde_idx, dirty_2mb_raw);
                        assert_eq!(translate_slat(slat_cr3, gpa as usize), expected_hpa);

                        let leaf = find_split_leaf(slat_cr3, gpa);
                        let pt_frame = reserved + idx;
                        assert_eq!(leaf, map_phys::<SlatPte>(pt_frame * PAGE_SIZE).add(pte_idx));
                        assert_eq!(page::free_count(), 8 - (idx + 1));
                        assert_eq!(
                            read_word(pd_frame, pde_idx),
                            expected_table_entry(pt_frame as u64)
                        );

                        for j in 0..PAGING_ENTRY_COUNT {
                            let actual = read_word(pt_frame, j);
                            let expected = expected_split_pte(dirty_2mb_raw, j as u64);
                            assert_eq!(actual, expected);
                            // Explicitly assert no uncopied bits outside copied attrs + 4 KiB PFN
                            // survived into any of the 512 output PTEs.
                            #[cfg(feature = "intel")]
                            assert_eq!(actual & !(INTEL_SPLIT_ATTR_MASK | MASK_4KB_PFN_IN_RAW), 0);
                            #[cfg(feature = "amd")]
                            assert_eq!(
                                actual
                                    & !(AMD_SPLIT_2MB_ATTR_MASK
                                        | (1u64 << 7)
                                        | MASK_4KB_PFN_IN_RAW),
                                0
                            );
                        }

                        assert_eq!(translate_slat(slat_cr3, gpa as usize), expected_hpa);
                    }
                }
            });
        }
    }

    #[test]
    fn in_arena_2mb_data_ram_read_write_and_single_4kb_page_redirection() {
        // SAFETY: Serialized single-threaded test; no allocations, pointers, or references escape
        // the closure on normal return or unwind, and all accesses stay within the 32 MiB arena.
        unsafe {
            with_split_arena(8, |_base, reserved| {
                // Place SLAT tables in low frames 1..=3, a genuine 2 MiB-aligned data region at
                // 2 MiB PFN 1 (4 KiB frames 512..1024, 2 MiB inside the 32 MiB arena), and a
                // disjoint 4 KiB redirect target page at frame 1024.
                let pml4_frame = 1;
                let pdpt_frame = 2;
                let pd_frame = 3;
                let data_2mb_pfn = 1u64;
                let data_base_4k_frame = (data_2mb_pfn as usize) * PAGING_ENTRY_COUNT; // 512
                let redirect_frame = data_base_4k_frame + PAGING_ENTRY_COUNT; // 1024
                assert!(redirect_frame < reserved);

                let slat_cr3 = make_cr3(pml4_frame, 0);
                let large_2mb = (data_2mb_pfn << 21) | NONLEAF_TABLE_FLAGS | BIT_LARGE_PAGE;

                let off0 = 0x108usize;
                let off255 = 0x238usize;
                let off511 = 0xFF0usize;

                let gpa0 = make_gpa(0, 1, 2, 0, off0);
                let gpa254 = make_gpa(0, 1, 2, 254, 0x040);
                let gpa255 = make_gpa(0, 1, 2, 255, off255);
                let gpa256 = make_gpa(0, 1, 2, 256, 0x040);
                let gpa511 = make_gpa(0, 1, 2, 511, off511);

                const ORIG_P0: u64 = 0x1111_2222_3333_4444;
                const PRE_SPLIT_WRITE_P0: u64 = 0x1111_2222_AAAA_BBBB;
                const ORIG_P254: u64 = 0x2540_2540_2540_2540;
                const ORIG_P255: u64 = 0x5555_6666_7777_8888;
                const ORIG_P256: u64 = 0x2560_2560_2560_2560;
                const ORIG_P511: u64 = 0x9999_AAAA_BBBB_CCCC;
                const POST_SPLIT_WRITE_P511: u64 = 0x9999_DDDD_EEEE_FFFF;
                const REDIRECT_INIT: u64 = 0xF00D_CAFE_BEEF_1234;
                const REDIRECT_WRITE: u64 = 0xDEAD_C0DE_5678_9ABC;

                // SAFETY: All table, data (frames 512..1024), redirect (frame 1024), and allocator
                // frames stay strictly within the live 32 MiB synthetic arena.
                {
                    zero_frame(pml4_frame);
                    zero_frame(pdpt_frame);
                    zero_frame(pd_frame);
                    write_word(pml4_frame, 0, expected_table_entry(pdpt_frame as u64));
                    write_word(pdpt_frame, 1, expected_table_entry(pd_frame as u64));
                    write_word(pd_frame, 2, large_2mb);

                    // Seed genuine in-arena RAM payloads in sub-pages 0, 254, 255, 256, 511 and
                    // the separate redirect page.
                    let ram_ptr = |frame: usize, byte_off: usize| -> *mut u64 {
                        map_phys::<u8>(frame * PAGE_SIZE + byte_off).cast::<u64>()
                    };
                    ram_ptr(data_base_4k_frame, off0).write_volatile(ORIG_P0);
                    ram_ptr(data_base_4k_frame + 254, 0x040).write_volatile(ORIG_P254);
                    ram_ptr(data_base_4k_frame + 255, off255).write_volatile(ORIG_P255);
                    ram_ptr(data_base_4k_frame + 256, 0x040).write_volatile(ORIG_P256);
                    ram_ptr(data_base_4k_frame + 511, off511).write_volatile(ORIG_P511);
                    ram_ptr(redirect_frame, off255).write_volatile(REDIRECT_INIT);

                    // Pre-split: translate & read/write genuine data RAM across pages 0, 255, 511.
                    let hpa0_pre = translate_slat(slat_cr3, gpa0 as usize);
                    let hpa255_pre = translate_slat(slat_cr3, gpa255 as usize);
                    let hpa511_pre = translate_slat(slat_cr3, gpa511 as usize);
                    assert_eq!(hpa0_pre, ((data_base_4k_frame as u64) << 12) | off0 as u64);
                    assert_eq!(
                        hpa255_pre,
                        (((data_base_4k_frame + 255) as u64) << 12) | off255 as u64
                    );
                    assert_eq!(
                        hpa511_pre,
                        (((data_base_4k_frame + 511) as u64) << 12) | off511 as u64
                    );

                    assert_eq!(map_phys::<u64>(hpa0_pre as usize).read_volatile(), ORIG_P0);
                    assert_eq!(
                        map_phys::<u64>(hpa255_pre as usize).read_volatile(),
                        ORIG_P255
                    );
                    assert_eq!(
                        map_phys::<u64>(hpa511_pre as usize).read_volatile(),
                        ORIG_P511
                    );

                    // Mutate sub-page 0 through the pre-split translation.
                    map_phys::<u64>(hpa0_pre as usize).write_volatile(PRE_SPLIT_WRITE_P0);
                    assert_eq!(
                        ram_ptr(data_base_4k_frame, off0).read_volatile(),
                        PRE_SPLIT_WRITE_P0
                    );

                    // Split the 2 MiB region on sub-page 255.
                    let leaf_255 = find_split_leaf(slat_cr3, gpa255);
                    let pt_frame = reserved;
                    assert_eq!(leaf_255, map_phys::<SlatPte>(pt_frame * PAGE_SIZE).add(255));
                    assert_eq!(page::free_count(), 7);

                    // Post-split (before redirect): exact same HPAs and RAM visibility on 0/255/511.
                    assert_eq!(translate_slat(slat_cr3, gpa0 as usize), hpa0_pre);
                    assert_eq!(translate_slat(slat_cr3, gpa255 as usize), hpa255_pre);
                    assert_eq!(translate_slat(slat_cr3, gpa511 as usize), hpa511_pre);
                    assert_eq!(
                        map_phys::<u64>(hpa0_pre as usize).read_volatile(),
                        PRE_SPLIT_WRITE_P0
                    );
                    assert_eq!(
                        map_phys::<u64>(hpa255_pre as usize).read_volatile(),
                        ORIG_P255
                    );
                    assert_eq!(
                        map_phys::<u64>(hpa511_pre as usize).read_volatile(),
                        ORIG_P511
                    );

                    // Write through the post-split translation of sub-page 511.
                    map_phys::<u64>(hpa511_pre as usize).write_volatile(POST_SPLIT_WRITE_P511);
                    assert_eq!(
                        ram_ptr(data_base_4k_frame + 511, off511).read_volatile(),
                        POST_SPLIT_WRITE_P511
                    );

                    // Redirect ONLY sub-page 255 via the returned `*mut SlatPte`.
                    let mut redirected = leaf_255.read_volatile();
                    redirected.set_page_frame_number(redirect_frame as u64);
                    leaf_255.write_volatile(redirected);

                    // Sub-page 255 now resolves to `redirect_frame`; writes hit ONLY `redirect_frame`
                    // and leave the original backing frame (512 + 255) untouched.
                    let hpa255_redir = translate_slat(slat_cr3, gpa255 as usize);
                    assert_eq!(
                        hpa255_redir,
                        ((redirect_frame as u64) << 12) | off255 as u64
                    );
                    assert_eq!(
                        map_phys::<u64>(hpa255_redir as usize).read_volatile(),
                        REDIRECT_INIT
                    );
                    map_phys::<u64>(hpa255_redir as usize).write_volatile(REDIRECT_WRITE);
                    assert_eq!(
                        ram_ptr(redirect_frame, off255).read_volatile(),
                        REDIRECT_WRITE
                    );
                    assert_eq!(
                        ram_ptr(data_base_4k_frame + 255, off255).read_volatile(),
                        ORIG_P255
                    );

                    // Sibling pages 0, 254, 256, and 511 MUST remain mapped to their original frames
                    // with all data intact.
                    assert_eq!(translate_slat(slat_cr3, gpa0 as usize), hpa0_pre);
                    assert_eq!(
                        translate_slat(slat_cr3, gpa254 as usize),
                        (((data_base_4k_frame + 254) as u64) << 12) | 0x040
                    );
                    assert_eq!(
                        translate_slat(slat_cr3, gpa256 as usize),
                        (((data_base_4k_frame + 256) as u64) << 12) | 0x040
                    );
                    assert_eq!(translate_slat(slat_cr3, gpa511 as usize), hpa511_pre);
                    assert_eq!(
                        map_phys::<u64>(translate_slat(slat_cr3, gpa0 as usize) as usize)
                            .read_volatile(),
                        PRE_SPLIT_WRITE_P0
                    );
                    assert_eq!(
                        map_phys::<u64>(translate_slat(slat_cr3, gpa254 as usize) as usize)
                            .read_volatile(),
                        ORIG_P254
                    );
                    assert_eq!(
                        map_phys::<u64>(translate_slat(slat_cr3, gpa256 as usize) as usize)
                            .read_volatile(),
                        ORIG_P256
                    );
                    assert_eq!(
                        map_phys::<u64>(translate_slat(slat_cr3, gpa511 as usize) as usize)
                            .read_volatile(),
                        POST_SPLIT_WRITE_P511
                    );

                    // Re-invoking `find_split_leaf` on redirected page 255 allocates 0 pages and
                    // returns the exact same redirected PTE slot.
                    assert_eq!(find_split_leaf(slat_cr3, gpa255), leaf_255);
                    assert_eq!(leaf_255.read_volatile(), redirected);
                    assert_eq!(page::free_count(), 7);
                }
            });
        }
    }

    #[test]
    fn allocated_child_pfn_zero_and_large_pde_stored_in_frame_zero() {
        // SAFETY: Serialized single-threaded test; no allocations, pointers, or references escape
        // the closure on normal return or unwind, and all accesses stay within the 32 MiB arena.
        unsafe {
            with_split_arena(HVA_HEAP_PAGE_COUNT, |arena_base, reserved| {
                assert_eq!(reserved, 0);

                // SAFETY: All allocated and accessed frames stay within the live 32 MiB arena.
                {
                    // Hold page 0 temporarily while allocating table pages at indices 1, 2, 3, then
                    // free page 0 so the allocator's first-fit returns PFN 0 for newly allocated
                    // child tables.
                    let p0 = page::alloc(1).expect("page 0");
                    let pml4_pg = page::alloc(1).expect("pml4 page");
                    let pdpt_pg = page::alloc(1).expect("pdpt page");
                    let pd_pg = page::alloc(1).expect("pd page");
                    assert_eq!(page::index_of(p0.as_ptr()), Some(0));
                    assert_eq!(page::index_of(pml4_pg.as_ptr()), Some(1));
                    assert_eq!(page::index_of(pdpt_pg.as_ptr()), Some(2));
                    assert_eq!(page::index_of(pd_pg.as_ptr()), Some(3));

                    // --- Case A: Newly allocated `PD` gets PFN 0 during `split_1gb` ---
                    page::free(p0.as_ptr(), 1);
                    let free_before_a = page::free_count();

                    let large_1gb = (0x21u64 << 30) | NONLEAF_TABLE_FLAGS | BIT_LARGE_PAGE;
                    let gpa_a = make_gpa(1, 2, 3, 4, 0x222);
                    let expected_hpa_a = (0x21u64 << 30) | (3u64 << 21) | (4u64 << 12) | 0x222;
                    let cr3_a = make_cr3(1, 0);

                    write_word(1, 1, expected_table_entry(2));
                    write_word(2, 2, large_1gb);
                    assert_eq!(translate_slat(cr3_a, gpa_a as usize), expected_hpa_a);

                    let leaf_a = find_split_leaf(cr3_a, gpa_a);
                    assert_eq!(page::free_count(), free_before_a - 2);
                    // Newly allocated PD is frame 0 (PFN 0); newly allocated PT is frame 4.
                    assert_eq!(read_word(2, 2), expected_table_entry(0));
                    assert_eq!(leaf_a, map_phys::<SlatPte>(4 * PAGE_SIZE).add(4));
                    for i in 0..PAGING_ENTRY_COUNT {
                        if i == 3 {
                            assert_eq!(read_word(0, i), expected_table_entry(4));
                        } else {
                            assert_eq!(read_word(0, i), expected_split_pde2mb(large_1gb, i as u64));
                        }
                    }
                    let mid_2mb_a = expected_split_pde2mb(large_1gb, 3);
                    for j in 0..PAGING_ENTRY_COUNT {
                        assert_eq!(read_word(4, j), expected_split_pte(mid_2mb_a, j as u64));
                    }
                    assert_eq!(translate_slat(cr3_a, gpa_a as usize), expected_hpa_a);

                    // Release the split PD (frame 0) and PT (frame 4) for Case B.
                    page::free(arena_base, 1);
                    page::free(map_phys::<u8>(4 * PAGE_SIZE), 1);

                    // --- Case B: Newly allocated `PT` gets PFN 0 during `split_2mb` ---
                    let free_before_b = page::free_count();
                    let large_2mb = (0x45u64 << 21) | NONLEAF_TABLE_FLAGS | BIT_LARGE_PAGE;
                    let gpa_b = make_gpa(1, 5, 6, 7, 0x333);
                    let expected_hpa_b = (0x45u64 << 21) | (7u64 << 12) | 0x333;

                    write_word(2, 5, expected_table_entry(3));
                    write_word(3, 6, large_2mb);
                    assert_eq!(translate_slat(cr3_a, gpa_b as usize), expected_hpa_b);

                    let leaf_b = find_split_leaf(cr3_a, gpa_b);
                    assert_eq!(page::free_count(), free_before_b - 1);
                    // Newly allocated PT is frame 0 (PFN 0); returned pointer lands inside `arena_base`.
                    assert_eq!(read_word(3, 6), expected_table_entry(0));
                    assert_eq!(leaf_b, arena_base.cast::<SlatPte>().add(7));
                    for j in 0..PAGING_ENTRY_COUNT {
                        assert_eq!(read_word(0, j), expected_split_pte(large_2mb, j as u64));
                    }
                    assert_eq!(translate_slat(cr3_a, gpa_b as usize), expected_hpa_b);

                    // Re-acquire frame 0 as a pre-existing table page for Case C (now disjoint
                    // from allocator free pages `4..`).
                    page::free(arena_base, 1);
                    let pd_frame0_pg = page::alloc(1).expect("re-acquire frame 0 as PD");
                    assert_eq!(page::index_of(pd_frame0_pg.as_ptr()), Some(0));

                    // --- Case C: Large 2 MiB PDE stored directly in frame 0 (`pdpte.pfn == 0`) ---
                    let free_before_c = page::free_count();
                    let large_2mb_cases: [(usize, u64, u64); 2] = [
                        // Nonzero 2 MiB data PFN stored in frame 0:
                        (
                            11,
                            (0x33u64 << 21) | NONLEAF_TABLE_FLAGS | BIT_LARGE_PAGE,
                            (0x33u64 << 21) | (12u64 << 12) | 0x444,
                        ),
                        // 2 MiB data PFN 0 ALSO stored in frame 0:
                        (
                            22,
                            NONLEAF_TABLE_FLAGS | BIT_LARGE_PAGE,
                            (12u64 << 12) | 0x444,
                        ),
                    ];
                    write_word(2, 8, expected_table_entry(0)); // PDPT[8] -> PD at frame 0!

                    for (idx, &(pde_slot, large_pde_raw, expected_hpa_c)) in
                        large_2mb_cases.iter().enumerate()
                    {
                        let gpa_c = make_gpa(1, 8, pde_slot, 12, 0x444);
                        write_word(0, pde_slot, large_pde_raw);
                        assert_eq!(translate_slat(cr3_a, gpa_c as usize), expected_hpa_c);

                        let leaf_c = find_split_leaf(cr3_a, gpa_c);
                        let expected_pt_frame = 4 + idx;
                        assert_eq!(page::free_count(), free_before_c - (idx + 1));
                        assert_eq!(
                            read_word(0, pde_slot),
                            expected_table_entry(expected_pt_frame as u64)
                        );
                        assert_eq!(
                            leaf_c,
                            map_phys::<SlatPte>(expected_pt_frame * PAGE_SIZE).add(12)
                        );
                        for j in 0..PAGING_ENTRY_COUNT {
                            assert_eq!(
                                read_word(expected_pt_frame, j),
                                expected_split_pte(large_pde_raw, j as u64)
                            );
                        }
                        assert_eq!(translate_slat(cr3_a, gpa_c as usize), expected_hpa_c);
                    }

                    // Clean up all test-owned pages and assert exact free-count accounting.
                    page::free(map_phys::<u8>(4 * PAGE_SIZE), 1);
                    page::free(map_phys::<u8>(5 * PAGE_SIZE), 1);
                    page::free(pd_frame0_pg.as_ptr(), 1);
                    page::free(pml4_pg.as_ptr(), 1);
                    page::free(pdpt_pg.as_ptr(), 1);
                    page::free(pd_pg.as_ptr(), 1);
                    assert_eq!(page::free_count(), HVA_HEAP_PAGE_COUNT);
                }
            });
        }
    }

    #[test]
    fn private_child_pfn_and_alignment_rejection_preserves_published_pd_with_same_map_controls() {
        // Direct runtime pins on `checked_child_pfn` (alignment + exact 36-bit PFN boundary).
        assert_eq!(checked_child_pfn(0), Some(0));
        assert_eq!(checked_child_pfn(PAGE_SIZE), Some(1));
        assert_eq!(
            checked_child_pfn((PFN_4K_MAX as usize) << PAGE_SHIFT),
            Some(PFN_4K_MAX)
        );
        assert_eq!(
            checked_child_pfn(((PFN_4K_MAX + 1) as usize) << PAGE_SHIFT),
            None
        );
        assert_eq!(checked_child_pfn(usize::MAX & !PAGE_MASK), None);
        for misaligned in [
            1usize,
            8,
            PAGE_MASK,
            PAGE_SIZE | 1,
            ((PFN_4K_MAX as usize) << PAGE_SHIFT) | 1,
            ((PFN_4K_MAX as usize) << PAGE_SHIFT) | PAGE_MASK,
            usize::MAX,
        ] {
            assert_eq!(checked_child_pfn(misaligned), None);
        }

        // SAFETY: Serialized single-threaded test; no allocations, pointers, or references escape
        // the closure on normal return or unwind, and all dereferenced pointers stay within the
        // live 32 MiB arena with preserved provenance.
        unsafe {
            with_split_arena(HVA_HEAP_PAGE_COUNT, |arena_base, reserved| {
                assert_eq!(reserved, 0);

                // Position `boundary_base` so arena pages `0..k_valid` have valid 36-bit PFNs
                // `((1 << 36) - k_valid)..=PFN_4K_MAX` and page `k_valid` has exact overflow PFN
                // `1 << 36` (`PFN_4K_MAX + 1`).
                let mut k_valid = 8usize;
                let mut boundary_base =
                    arena_base.wrapping_byte_sub(((1usize << 36) - k_valid) * PAGE_SIZE);
                if boundary_base.is_null() {
                    k_valid = 9;
                    boundary_base =
                        arena_base.wrapping_byte_sub(((1usize << 36) - k_valid) * PAGE_SIZE);
                }
                assert!(!boundary_base.is_null());
                assert!(boundary_base.addr().is_multiple_of(PAGE_SIZE));

                let base_pfn = (1u64 << 36) - (k_valid as u64);
                let pfn_of = |idx: usize| -> u64 { base_pfn + (idx as u64) };
                assert_eq!(pfn_of(k_valid - 1), PFN_4K_MAX);
                assert_eq!(pfn_of(k_valid), PFN_4K_MAX + 1);

                // Allocate pages `0..k_valid` upfront so page `k_valid` (PFN `1 << 36`) is the
                // very first free page in the allocator.
                let mut valid_pages = std::vec::Vec::with_capacity(k_valid);
                for idx in 0..k_valid {
                    let pg = page::alloc(1).expect("valid-prefix page allocation");
                    assert_eq!(page::index_of(pg.as_ptr()), Some(idx));
                    valid_pages.push(pg);
                }
                let free_baseline = page::free_count();
                assert_eq!(free_baseline, HVA_HEAP_PAGE_COUNT - k_valid);

                let pml4_pg = valid_pages[0];
                let pdpt_pg = valid_pages[1];
                let pd_standalone_pg = valid_pages[2];
                let ctrl_a_pd_pg = valid_pages[3];
                let ctrl_a_pt_pg = valid_pages[4];
                let ctrl_b_pt_pg = valid_pages[5];
                let ctrl_c_pt_pg = valid_pages[6];
                let max_pfn_pd_pg = valid_pages[k_valid - 1];

                // SAFETY: `boundary_base` is non-null, 4 KiB-aligned, carries `arena_base`'s
                // provenance, and every dereferenced `map_phys(pa)` resolves strictly into
                // `arena_base[0..k_valid * PAGE_SIZE]`; restored on exit or unwind by `ResetGuard`.
                {
                    test_override::with_identity_map(boundary_base, || {
                        // SAFETY: All accessed table pages (`valid_pages[0..k_valid]`) are live,
                        // exclusively owned 4 KiB arena pages valid under `boundary_base`, and all
                        // freed pages belong exclusively to this serialized test.
                        {
                            // Self-verify exact boundary arithmetic and provenance round-trip.
                            for (idx, &pg) in valid_pages.iter().enumerate() {
                                let expected_pfn = pfn_of(idx);
                                let expected_pa = (expected_pfn as usize) << PAGE_SHIFT;
                                assert_eq!(phys_for_map(pg.as_ptr()), expected_pa);
                                assert_eq!(checked_child_pfn(expected_pa), Some(expected_pfn));
                                assert_eq!(map_phys::<u8>(expected_pa), pg.as_ptr());
                            }
                            let bad_page_ptr = arena_base.add(k_valid * PAGE_SIZE);
                            let bad_pa = phys_for_map(bad_page_ptr);
                            assert_eq!(bad_pa, 1usize << 48);
                            assert_eq!(checked_child_pfn(bad_pa), None);

                            let cr3 = make_cr3(pfn_of(0) as usize, 0);
                            write_page_word(pml4_pg, 1, expected_table_entry(pfn_of(1)));

                            // --- Subtest A: isolated `split_1gb` bad PFN (`1 << 36`) + same-map control ---
                            let large_1gb_a =
                                (0x44u64 << 30) | NONLEAF_TABLE_FLAGS | BIT_LARGE_PAGE;
                            let gpa_a = make_gpa(1, 2, 3, 4, 0x123);
                            let expected_hpa_a =
                                (0x44u64 << 30) | (3u64 << 21) | (4u64 << 12) | 0x123;
                            write_page_word(pdpt_pg, 2, large_1gb_a);
                            assert_eq!(translate_slat(cr3, gpa_a as usize), expected_hpa_a);

                            assert!(find_split_leaf(cr3, gpa_a).is_null());
                            assert_eq!(read_page_word(pdpt_pg, 2), large_1gb_a);
                            assert_eq!(page::free_count(), free_baseline);
                            assert_eq!(translate_slat(cr3, gpa_a as usize), expected_hpa_a);

                            // Prove page `k_valid` was freed back to allocator (exact ownership accounting).
                            let probe_a = page::alloc(1).expect("probe rejected split_1gb page");
                            assert_eq!(page::index_of(probe_a.as_ptr()), Some(k_valid));
                            page::free(probe_a.as_ptr(), 1);
                            assert_eq!(page::free_count(), free_baseline);

                            // Same-map positive control: release valid pages 3 and 4; retry succeeds.
                            page::free(ctrl_a_pd_pg.as_ptr(), 1);
                            page::free(ctrl_a_pt_pg.as_ptr(), 1);
                            assert_eq!(page::free_count(), free_baseline + 2);

                            let leaf_a = find_split_leaf(cr3, gpa_a);
                            assert_eq!(
                                leaf_a,
                                map_phys::<SlatPte>((pfn_of(4) as usize) << PAGE_SHIFT).add(4)
                            );
                            assert_eq!(page::free_count(), free_baseline);
                            assert_eq!(read_page_word(pdpt_pg, 2), expected_table_entry(pfn_of(3)));
                            for i in 0..PAGING_ENTRY_COUNT {
                                if i == 3 {
                                    assert_eq!(
                                        read_page_word(ctrl_a_pd_pg, i),
                                        expected_table_entry(pfn_of(4))
                                    );
                                } else {
                                    assert_eq!(
                                        read_page_word(ctrl_a_pd_pg, i),
                                        expected_split_pde2mb(large_1gb_a, i as u64)
                                    );
                                }
                            }
                            let mid_2mb_a = expected_split_pde2mb(large_1gb_a, 3);
                            for j in 0..PAGING_ENTRY_COUNT {
                                assert_eq!(
                                    read_page_word(ctrl_a_pt_pg, j),
                                    expected_split_pte(mid_2mb_a, j as u64)
                                );
                            }
                            assert_eq!(translate_slat(cr3, gpa_a as usize), expected_hpa_a);

                            // --- Subtest B: isolated `split_2mb` bad PFN (`1 << 36`) + same-map control ---
                            let large_2mb_b =
                                (0x55u64 << 21) | NONLEAF_TABLE_FLAGS | BIT_LARGE_PAGE;
                            let gpa_b = make_gpa(1, 5, 6, 7, 0x234);
                            let expected_hpa_b = (0x55u64 << 21) | (7u64 << 12) | 0x234;
                            write_page_word(pdpt_pg, 5, expected_table_entry(pfn_of(2)));
                            write_page_word(pd_standalone_pg, 6, large_2mb_b);
                            assert_eq!(translate_slat(cr3, gpa_b as usize), expected_hpa_b);

                            assert!(find_split_leaf(cr3, gpa_b).is_null());
                            assert_eq!(read_page_word(pd_standalone_pg, 6), large_2mb_b);
                            assert_eq!(page::free_count(), free_baseline);
                            assert_eq!(translate_slat(cr3, gpa_b as usize), expected_hpa_b);

                            let probe_b = page::alloc(1).expect("probe rejected split_2mb page");
                            assert_eq!(page::index_of(probe_b.as_ptr()), Some(k_valid));
                            page::free(probe_b.as_ptr(), 1);
                            assert_eq!(page::free_count(), free_baseline);

                            // Same-map positive control: release valid page 5; retry succeeds.
                            page::free(ctrl_b_pt_pg.as_ptr(), 1);
                            assert_eq!(page::free_count(), free_baseline + 1);

                            let leaf_b = find_split_leaf(cr3, gpa_b);
                            assert_eq!(
                                leaf_b,
                                map_phys::<SlatPte>((pfn_of(5) as usize) << PAGE_SHIFT).add(7)
                            );
                            assert_eq!(page::free_count(), free_baseline);
                            assert_eq!(
                                read_page_word(pd_standalone_pg, 6),
                                expected_table_entry(pfn_of(5))
                            );
                            for j in 0..PAGING_ENTRY_COUNT {
                                assert_eq!(
                                    read_page_word(ctrl_b_pt_pg, j),
                                    expected_split_pte(large_2mb_b, j as u64)
                                );
                            }
                            assert_eq!(translate_slat(cr3, gpa_b as usize), expected_hpa_b);

                            // --- Subtest C: `split_1gb` publishes valid PD at `PFN_4K_MAX`, then
                            // `split_2mb` rejects `PFN_4K_MAX + 1`, freeing ONLY the private PT and
                            // NEVER rolling back or freeing the published PD; same-map retry succeeds.
                            let large_1gb_c =
                                (0x66u64 << 30) | NONLEAF_TABLE_FLAGS | BIT_LARGE_PAGE;
                            let gpa_c = make_gpa(1, 8, 9, 10, 0x345);
                            let expected_hpa_c =
                                (0x66u64 << 30) | (9u64 << 21) | (10u64 << 12) | 0x345;
                            write_page_word(pdpt_pg, 8, large_1gb_c);
                            assert_eq!(translate_slat(cr3, gpa_c as usize), expected_hpa_c);

                            // Release ONLY `k_valid - 1` (`PFN_4K_MAX`): first free is `PFN_4K_MAX`
                            // (valid for PD), second free is `k_valid` (`PFN_4K_MAX + 1`, invalid for PT).
                            page::free(max_pfn_pd_pg.as_ptr(), 1);
                            assert_eq!(page::free_count(), free_baseline + 1);

                            assert!(find_split_leaf(cr3, gpa_c).is_null());
                            // Exact accounting: `free_count` dropped by 1 (published PD owned by tree;
                            // rejected private PT freed back to allocator).
                            assert_eq!(page::free_count(), free_baseline);
                            assert_eq!(
                                read_page_word(pdpt_pg, 8),
                                expected_table_entry(PFN_4K_MAX)
                            );
                            for i in 0..PAGING_ENTRY_COUNT {
                                assert_eq!(
                                    read_page_word(max_pfn_pd_pg, i),
                                    expected_split_pde2mb(large_1gb_c, i as u64)
                                );
                            }
                            assert_eq!(translate_slat(cr3, gpa_c as usize), expected_hpa_c);

                            // Prove `k_valid` is free while `k_valid - 1` (published PD) remains allocated.
                            let probe_c =
                                page::alloc(1).expect("probe rejected PT after published PD");
                            assert_eq!(page::index_of(probe_c.as_ptr()), Some(k_valid));
                            page::free(probe_c.as_ptr(), 1);
                            assert_eq!(page::free_count(), free_baseline);

                            // Same-map retry: release valid page 6 so `split_2mb` completes against the
                            // already-published `PFN_4K_MAX` PD.
                            page::free(ctrl_c_pt_pg.as_ptr(), 1);
                            assert_eq!(page::free_count(), free_baseline + 1);

                            let leaf_c = find_split_leaf(cr3, gpa_c);
                            assert_eq!(
                                leaf_c,
                                map_phys::<SlatPte>((pfn_of(6) as usize) << PAGE_SHIFT).add(10)
                            );
                            assert_eq!(page::free_count(), free_baseline);
                            assert_eq!(
                                read_page_word(pdpt_pg, 8),
                                expected_table_entry(PFN_4K_MAX)
                            );
                            for i in 0..PAGING_ENTRY_COUNT {
                                if i == 9 {
                                    assert_eq!(
                                        read_page_word(max_pfn_pd_pg, i),
                                        expected_table_entry(pfn_of(6))
                                    );
                                } else {
                                    assert_eq!(
                                        read_page_word(max_pfn_pd_pg, i),
                                        expected_split_pde2mb(large_1gb_c, i as u64)
                                    );
                                }
                            }
                            let mid_2mb_c = expected_split_pde2mb(large_1gb_c, 9);
                            for j in 0..PAGING_ENTRY_COUNT {
                                assert_eq!(
                                    read_page_word(ctrl_c_pt_pg, j),
                                    expected_split_pte(mid_2mb_c, j as u64)
                                );
                            }
                            assert_eq!(translate_slat(cr3, gpa_c as usize), expected_hpa_c);
                        }
                    });
                }

                // Release all `0..k_valid` pages (held tables + published split pages) and verify
                // exact allocator restoration.
                for pg in valid_pages {
                    // SAFETY: Every page in `0..k_valid` is currently allocated (held or published
                    // into our test tree) and exclusively owned inside this serialized arena.
                    page::free(pg.as_ptr(), 1);
                }
                assert_eq!(page::free_count(), HVA_HEAP_PAGE_COUNT);
            });
        }
    }

    // Independent architectural literal bitmask oracles for `merge` (never delegating to
    // production `arch::slat_init_merge_pde`).
    #[cfg(feature = "intel")]
    const INTEL_MERGE_ATTR_MASK: u64 = 0x9600_0000_0000_047F;
    #[cfg(feature = "intel")]
    const INTEL_MERGE_CLEARED_MASK: u64 = 0x69FF_0000_001F_FB00;

    #[cfg(feature = "amd")]
    const AMD_MERGE_ATTR_MASK: u64 = 0xF800_0000_0000_011F;
    #[cfg(feature = "amd")]
    const AMD_MERGE_CLEARED_MASK: u64 = 0x07FF_0000_001F_FE60;

    #[cfg(feature = "intel")]
    const _: () = {
        let out_mask = INTEL_MERGE_ATTR_MASK | BIT_LARGE_PAGE | MASK_2MB_PFN_IN_RAW;
        assert!(INTEL_MERGE_ATTR_MASK & BIT_LARGE_PAGE == 0);
        assert!(INTEL_MERGE_ATTR_MASK & MASK_2MB_PFN_IN_RAW == 0);
        assert!(out_mask == 0x9600_FFFF_FFE0_04FF);
        assert!(out_mask & INTEL_MERGE_CLEARED_MASK == 0);
        assert!(out_mask | INTEL_MERGE_CLEARED_MASK == u64::MAX);
    };

    #[cfg(feature = "amd")]
    const _: () = {
        let src_used = AMD_MERGE_ATTR_MASK | (1u64 << 7) | MASK_2MB_PFN_IN_RAW;
        assert!(AMD_MERGE_ATTR_MASK & (1u64 << 7) == 0);
        assert!(AMD_MERGE_ATTR_MASK & MASK_2MB_PFN_IN_RAW == 0);
        assert!(src_used == 0xF800_FFFF_FFE0_019F);
        assert!(src_used & AMD_MERGE_CLEARED_MASK == 0);
        assert!(src_used | AMD_MERGE_CLEARED_MASK == u64::MAX);

        let dst_mask = AMD_MERGE_ATTR_MASK | BIT_LARGE_PAGE | (1u64 << 12) | MASK_2MB_PFN_IN_RAW;
        assert!(dst_mask == 0xF800_FFFF_FFE0_119F);
    };

    #[cfg(feature = "intel")]
    fn expected_merge_pde2mb(pte_raw: u64) -> u64 {
        (pte_raw & INTEL_MERGE_ATTR_MASK) | BIT_LARGE_PAGE | (pte_raw & MASK_2MB_PFN_IN_RAW)
    }

    #[cfg(feature = "amd")]
    fn expected_merge_pde2mb(pte_raw: u64) -> u64 {
        // AMD translates `pat` from `Pte64` bit 7 to `Pde2Mb64` bit 12 while setting
        // `large_page` at bit 7.
        let pat_bit12 = ((pte_raw >> 7) & 1) << 12;
        (pte_raw & AMD_MERGE_ATTR_MASK) | BIT_LARGE_PAGE | pat_bit12 | (pte_raw & MASK_2MB_PFN_IN_RAW)
    }

    /// Populates all 512 slots of `pt_frame` with contiguous 4 KiB entries derived from
    /// `template_leaf`'s 2 MiB base PFN and attributes.
    unsafe fn fill_contiguous_2mb_pt(pt_frame: usize, template_leaf: u64) {
        let base_pfn = (template_leaf & MASK_2MB_PFN_IN_RAW) >> PAGE_SHIFT;
        let attrs = template_leaf & !MASK_4KB_PFN_IN_RAW;
        for j in 0..PAGING_ENTRY_COUNT {
            let entry = attrs | ((base_pfn + j as u64) << PAGE_SHIFT);
            // SAFETY: Caller guarantees `pt_frame` is within the active identity-mapped arena.
            unsafe { write_word(pt_frame, j, entry) };
        }
    }

    /// Unwind-safe 4 KiB-aligned external page buffer allocated strictly outside the
    /// `mem::alloc::page` 32 MiB arena to model Hyper-V-owned page tables under host/Miri.
    struct ExternalAlignedPages {
        ptr: *mut u8,
        layout: std::alloc::Layout,
    }

    impl ExternalAlignedPages {
        fn zeroed(pages: usize) -> Self {
            assert!(pages > 0);
            let layout = std::alloc::Layout::from_size_align(pages * PAGE_SIZE, PAGE_SIZE)
                .expect("valid page-aligned external layout");
            // SAFETY: Non-zero size and power-of-two `PAGE_SIZE` alignment.
            let ptr = unsafe { std::alloc::alloc_zeroed(layout) };
            if ptr.is_null() {
                std::alloc::handle_alloc_error(layout);
            }
            Self { ptr, layout }
        }
    }

    impl Drop for ExternalAlignedPages {
        fn drop(&mut self) {
            // SAFETY: `self.ptr` was allocated with `self.layout` via `std::alloc::alloc_zeroed`.
            unsafe { std::alloc::dealloc(self.ptr, self.layout) };
        }
    }

    #[test]
    fn merge_returns_false_on_missing_pml4e_missing_pdpte_and_1gb_pdpte_leaving_tables_untouched() {
        // SAFETY: Serialized single-threaded test; no allocations, pointers, or references escape
        // the closure on normal return or unwind, and all accesses stay within the 32 MiB arena.
        unsafe {
            with_split_arena(16, |_base, _reserved| {
                let pml4_frame = 30;
                let pdpt_frame = 31;
                let pd_frame = 32;
                let pt_frame = 33;
                let chain0_pd = 34;
                let chain0_pt = 35;
                let slat_cr3 = make_cr3(pml4_frame, 0xF00F_0000_0000_005Eu64);
                // Distinct indices (3, 4, 5, 6) + ignored high GPA bits [63:48] so frame 0 can
                // host viable downstream slots for all levels simultaneously without collision.
                let gpa = make_gpa(3, 4, 5, 6, 0x321) | 0xBEEF_0000_0000_0000u64;

                const LEAF_ZERO_CHAIN: u64 = (0x0012_3456u64 << 21) | (0x123u64 << 12) | 0x0007;
                const LEAF_NZ_CHAIN: u64 = (0x000A_BCDEu64 << 21) | (0x1FFu64 << 12) | 0x0007;
                const SIBLING_SENTINEL: u64 = 0xCAFE_BABE_1234_5678u64;

                #[cfg(feature = "intel")]
                const NP_META: u64 = (1u64 << 8) | (1u64 << 10) | (1u64 << 63);
                #[cfg(feature = "amd")]
                const NP_META: u64 = 0x0006 | (1u64 << 63); // W|U|XD with bit 0 Present=0

                #[cfg(feature = "intel")]
                let present_flags: &[u64] = &[0x1, 0x2, 0x4];
                #[cfg(feature = "amd")]
                let present_flags: &[u64] = &[0x1];

                let expected_fail = MergeOutcome {
                    ok: false,
                    replaced_pt_phys: None,
                    owned_by_heap: false,
                };

                // SAFETY: Frames 0 and 30..=35 reside inside the reserved synthetic arena.
                {
                    let seed_viable_chains = || {
                        // SAFETY: Frames 0 and 30..=35 reside inside the reserved synthetic arena.
                        {
                            zero_frame(0);
                            zero_frame(pml4_frame);
                            zero_frame(pdpt_frame);
                            zero_frame(pd_frame);
                            zero_frame(pt_frame);
                            zero_frame(chain0_pd);
                            zero_frame(chain0_pt);

                            // Viable downstream chain rooted at frame 0 (for raw `0` and PFN-0 words):
                            write_word(0, 4, expected_table_entry(chain0_pd as u64));
                            write_word(0, 5, expected_table_entry(chain0_pt as u64));
                            write_word(chain0_pd, 5, expected_table_entry(chain0_pt as u64));
                            write_word(chain0_pd, 0, SIBLING_SENTINEL);
                            fill_contiguous_2mb_pt(chain0_pt, LEAF_ZERO_CHAIN);

                            // Viable downstream chain rooted at nonzero frames `31 -> 32 -> 33`:
                            write_word(pdpt_frame, 4, expected_table_entry(pd_frame as u64));
                            write_word(pdpt_frame, 0, SIBLING_SENTINEL);
                            write_word(pd_frame, 5, expected_table_entry(pt_frame as u64));
                            write_word(pd_frame, 0, SIBLING_SENTINEL);
                            fill_contiguous_2mb_pt(pt_frame, LEAF_NZ_CHAIN);
                        }
                    };

                    // 1. Non-present PML4E (raw 0, nonzero PFN-0, nonzero PFN=`pdpt_frame`, and
                    //    nonzero PFN with bit 7 set): all return `ok: false` leaving tables intact;
                    //    same-chain positive control (adding minimal present bit) merges cleanly.
                    let pml4_bad_cases: [(u64, usize, usize, u64); 4] = [
                        (0, chain0_pd, chain0_pt, LEAF_ZERO_CHAIN),
                        (NP_META, chain0_pd, chain0_pt, LEAF_ZERO_CHAIN),
                        (
                            ((pdpt_frame as u64) << 12) | NP_META,
                            pd_frame,
                            pt_frame,
                            LEAF_NZ_CHAIN,
                        ),
                        (
                            ((pdpt_frame as u64) << 12) | NP_META | BIT_LARGE_PAGE,
                            pd_frame,
                            pt_frame,
                            LEAF_NZ_CHAIN,
                        ),
                    ];
                    for (bad_word, target_pd, target_pt, expected_leaf) in pml4_bad_cases {
                        seed_viable_chains();
                        write_word(pml4_frame, 3, bad_word);
                        let pd_orig = read_word(target_pd, 5);
                        let free_before = page::free_count();

                        assert_eq!(merge(slat_cr3, gpa), expected_fail);
                        assert_eq!(read_word(pml4_frame, 3), bad_word);
                        assert_eq!(read_word(target_pd, 5), pd_orig);
                        assert_eq!(read_word(target_pd, 0), SIBLING_SENTINEL);
                        assert_eq!(page::free_count(), free_before);

                        for &pflag in present_flags {
                            seed_viable_chains();
                            write_word(pml4_frame, 3, bad_word | pflag);
                            let out = merge(slat_cr3, gpa);
                            assert_eq!(
                                out,
                                MergeOutcome {
                                    ok: true,
                                    replaced_pt_phys: Some((target_pt * PAGE_SIZE) as u64),
                                    owned_by_heap: true,
                                }
                            );
                            assert_eq!(
                                read_word(target_pd, 5),
                                expected_merge_pde2mb(expected_leaf)
                            );
                            assert_eq!(read_word(target_pd, 0), SIBLING_SENTINEL);
                            assert_eq!(page::free_count(), free_before);
                        }
                    }

                    // 2. Non-present PDPTE (raw 0, nonzero PFN-0, nonzero PFN=`pd_frame`, and
                    //    non-present with large_page bit set): all return `ok: false` leaving
                    //    parent/child tables untouched; non-large positive controls merge cleanly.
                    //    Note: for PFN-0 PDPTEs (`0`, `NP_META`), `pd` is frame `0` itself
                    //    (`write_word(0, 5, expected_table_entry(chain0_pt))` in
                    //    `seed_viable_chains`), not `chain0_pd` (which is only reached when
                    //    frame `0` is entered as PDPT in `pml4_bad_cases`).
                    let pdpte_bad_cases: [(u64, usize, usize, u64, bool); 4] = [
                        (0, 0, chain0_pt, LEAF_ZERO_CHAIN, true),
                        (NP_META, 0, chain0_pt, LEAF_ZERO_CHAIN, true),
                        (
                            ((pd_frame as u64) << 12) | NP_META,
                            pd_frame,
                            pt_frame,
                            LEAF_NZ_CHAIN,
                            true,
                        ),
                        (
                            ((pd_frame as u64) << 12) | NP_META | BIT_LARGE_PAGE,
                            pd_frame,
                            pt_frame,
                            LEAF_NZ_CHAIN,
                            false,
                        ),
                    ];
                    for (bad_word, target_pd, target_pt, expected_leaf, can_enable_present) in
                        pdpte_bad_cases
                    {
                        seed_viable_chains();
                        write_word(pml4_frame, 3, expected_table_entry(pdpt_frame as u64));
                        write_word(pdpt_frame, 4, bad_word);
                        let pd_orig = read_word(target_pd, 5);
                        let free_before = page::free_count();

                        assert_eq!(merge(slat_cr3, gpa), expected_fail);
                        assert_eq!(read_word(pdpt_frame, 4), bad_word);
                        assert_eq!(read_word(pdpt_frame, 0), SIBLING_SENTINEL);
                        assert_eq!(read_word(target_pd, 5), pd_orig);
                        assert_eq!(page::free_count(), free_before);

                        if can_enable_present {
                            for &pflag in present_flags {
                                seed_viable_chains();
                                write_word(pml4_frame, 3, expected_table_entry(pdpt_frame as u64));
                                write_word(pdpt_frame, 4, bad_word | pflag);
                                let out = merge(slat_cr3, gpa);
                                assert_eq!(
                                    out,
                                    MergeOutcome {
                                        ok: true,
                                        replaced_pt_phys: Some((target_pt * PAGE_SIZE) as u64),
                                        owned_by_heap: true,
                                    }
                                );
                                assert_eq!(
                                    read_word(target_pd, 5),
                                    expected_merge_pde2mb(expected_leaf)
                                );
                                assert_eq!(page::free_count(), free_before);
                            }
                        }
                    }

                    // 3. Present 1 GiB large PDPTE: craft both realistic 1 GiB PDPTE and a
                    //    non-vacuous discriminator whose `[47:12]` bits equal `pd_frame` (so
                    //    removing `slat_is_large(pdpte)` would descend and overwrite `pd[5]`).
                    //    Clearing ONLY `BIT_LARGE_PAGE` on that exact word forms the positive control.
                    let realistic_1gb = (0x42u64 << 30) | NONLEAF_TABLE_FLAGS | BIT_LARGE_PAGE;
                    seed_viable_chains();
                    write_word(pml4_frame, 3, expected_table_entry(pdpt_frame as u64));
                    write_word(pdpt_frame, 4, realistic_1gb);
                    let free_before = page::free_count();
                    assert_eq!(merge(slat_cr3, gpa), expected_fail);
                    assert_eq!(read_word(pdpt_frame, 4), realistic_1gb);
                    assert_eq!(read_word(pd_frame, 5), expected_table_entry(pt_frame as u64));
                    assert_eq!(page::free_count(), free_before);

                    for &pflag in present_flags {
                        let large_pointing_at_pd =
                            ((pd_frame as u64) << 12) | pflag | BIT_LARGE_PAGE;
                        seed_viable_chains();
                        write_word(pml4_frame, 3, expected_table_entry(pdpt_frame as u64));
                        write_word(pdpt_frame, 4, large_pointing_at_pd);

                        assert_eq!(merge(slat_cr3, gpa), expected_fail);
                        assert_eq!(read_word(pdpt_frame, 4), large_pointing_at_pd);
                        assert_eq!(read_word(pd_frame, 5), expected_table_entry(pt_frame as u64));
                        assert_eq!(page::free_count(), free_before);

                        // Same-chain positive control: clearing ONLY bit 7 enables the 4 KiB merge.
                        write_word(pdpt_frame, 4, large_pointing_at_pd & !BIT_LARGE_PAGE);
                        assert_eq!(
                            merge(slat_cr3, gpa),
                            MergeOutcome {
                                ok: true,
                                replaced_pt_phys: Some((pt_frame * PAGE_SIZE) as u64),
                                owned_by_heap: true,
                            }
                        );
                        assert_eq!(read_word(pd_frame, 5), expected_merge_pde2mb(LEAF_NZ_CHAIN));
                        assert_eq!(page::free_count(), free_before);
                    }
                }
            });
        }
    }

    #[test]
    fn merge_returns_true_noop_on_missing_pde_and_already_2mb_large_pde_leaving_pde_untouched() {
        // SAFETY: Serialized single-threaded test; no allocations, pointers, or references escape
        // the closure on normal return or unwind, and all accesses stay within the 32 MiB arena.
        unsafe {
            with_split_arena(16, |_base, _reserved| {
                let pml4_frame = 36;
                let pdpt_frame = 37;
                let pd_frame = 38;
                let pt_frame = 39;
                let slat_cr3 = make_cr3(pml4_frame, 0);
                let gpa = make_gpa(2, 3, 5, 6, 0x111);

                const LEAF_FRAME0: u64 = (0x0001_2345u64 << 21) | (0x55u64 << 12) | 0x0007;
                const LEAF_PT: u64 = (0x0005_4321u64 << 21) | (0xAAu64 << 12) | 0x0007;
                const SIBLING_SENTINEL: u64 = 0xFEED_FACE_8765_4321u64;

                #[cfg(feature = "intel")]
                const NP_META: u64 = (1u64 << 8) | (1u64 << 10) | (1u64 << 63);
                #[cfg(feature = "amd")]
                const NP_META: u64 = 0x0006 | (1u64 << 63);

                #[cfg(feature = "intel")]
                let present_flags: &[u64] = &[0x1, 0x2, 0x4];
                #[cfg(feature = "amd")]
                let present_flags: &[u64] = &[0x1];

                let expected_noop = MergeOutcome {
                    ok: true,
                    replaced_pt_phys: None,
                    owned_by_heap: false,
                };

                // SAFETY: Frames 0 and 36..=39 reside inside the reserved synthetic arena.
                {
                    let seed = || {
                        // SAFETY: Frames 0 and 36..=39 reside inside the reserved synthetic arena.
                        {
                            zero_frame(0);
                            zero_frame(pml4_frame);
                            zero_frame(pdpt_frame);
                            zero_frame(pd_frame);
                            zero_frame(pt_frame);

                            fill_contiguous_2mb_pt(0, LEAF_FRAME0);
                            write_word(pml4_frame, 2, expected_table_entry(pdpt_frame as u64));
                            write_word(pdpt_frame, 3, expected_table_entry(pd_frame as u64));
                            write_word(pd_frame, 0, SIBLING_SENTINEL);
                            write_word(pd_frame, 511, SIBLING_SENTINEL);
                            fill_contiguous_2mb_pt(pt_frame, LEAF_PT);
                        }
                    };

                    // 1. Missing (non-present) PDE: raw 0, PFN-0 non-present, PFN=`pt_frame`
                    //    non-present, and non-present with large_page bit set.
                    let pde_missing_cases: [(u64, u64, u64, bool); 4] = [
                        (0, 0, LEAF_FRAME0, true),
                        (NP_META, 0, LEAF_FRAME0, true),
                        (
                            ((pt_frame as u64) << 12) | NP_META,
                            (pt_frame * PAGE_SIZE) as u64,
                            LEAF_PT,
                            true,
                        ),
                        (
                            ((pt_frame as u64) << 12) | NP_META | BIT_LARGE_PAGE,
                            (pt_frame * PAGE_SIZE) as u64,
                            LEAF_PT,
                            false,
                        ),
                    ];
                    for (bad_pde, expected_pt_phys, expected_leaf, can_enable_present) in
                        pde_missing_cases
                    {
                        seed();
                        write_word(pd_frame, 5, bad_pde);
                        let free_before = page::free_count();

                        assert_eq!(merge(slat_cr3, gpa), expected_noop);
                        assert_eq!(read_word(pd_frame, 5), bad_pde);
                        assert_eq!(read_word(pd_frame, 0), SIBLING_SENTINEL);
                        assert_eq!(read_word(pd_frame, 511), SIBLING_SENTINEL);
                        assert_eq!(page::free_count(), free_before);

                        if can_enable_present {
                            for &pflag in present_flags {
                                seed();
                                write_word(pd_frame, 5, bad_pde | pflag);
                                assert_eq!(
                                    merge(slat_cr3, gpa),
                                    MergeOutcome {
                                        ok: true,
                                        replaced_pt_phys: Some(expected_pt_phys),
                                        owned_by_heap: true,
                                    }
                                );
                                assert_eq!(
                                    read_word(pd_frame, 5),
                                    expected_merge_pde2mb(expected_leaf)
                                );
                                assert_eq!(page::free_count(), free_before);
                            }
                        }
                    }

                    // 2. Already 2 MiB large PDE: both realistic 2 MiB leaf (with A/D bits set
                    //    to prove the entry is NOT rewritten!) and a non-vacuous discriminator
                    //    pointing at `pt_frame` with bit 7 set.
                    #[cfg(feature = "intel")]
                    let realistic_2mb = (0x77u64 << 21) | 0x077F | BIT_LARGE_PAGE | (1u64 << 63);
                    #[cfg(feature = "amd")]
                    let realistic_2mb = (0x77u64 << 21) | 0x117F | BIT_LARGE_PAGE | (0x5u64 << 59);

                    seed();
                    write_word(pd_frame, 5, realistic_2mb);
                    let hpa_before = translate_slat(slat_cr3, gpa as usize);
                    assert_eq!(hpa_before, (0x77u64 << 21) | (6u64 << 12) | 0x111);
                    let free_before = page::free_count();

                    assert_eq!(merge(slat_cr3, gpa), expected_noop);
                    assert_eq!(read_word(pd_frame, 5), realistic_2mb);
                    assert_eq!(translate_slat(slat_cr3, gpa as usize), hpa_before);
                    assert_eq!(page::free_count(), free_before);

                    for &pflag in present_flags {
                        let large_pointing_at_pt =
                            ((pt_frame as u64) << 12) | pflag | BIT_LARGE_PAGE;
                        seed();
                        write_word(pd_frame, 5, large_pointing_at_pt);

                        assert_eq!(merge(slat_cr3, gpa), expected_noop);
                        assert_eq!(read_word(pd_frame, 5), large_pointing_at_pt);
                        assert_eq!(page::free_count(), free_before);

                        // Same-chain positive control: clearing ONLY bit 7 merges from `pt_frame[6]`.
                        write_word(pd_frame, 5, large_pointing_at_pt & !BIT_LARGE_PAGE);
                        assert_eq!(
                            merge(slat_cr3, gpa),
                            MergeOutcome {
                                ok: true,
                                replaced_pt_phys: Some((pt_frame * PAGE_SIZE) as u64),
                                owned_by_heap: true,
                            }
                        );
                        assert_eq!(read_word(pd_frame, 5), expected_merge_pde2mb(LEAF_PT));
                        assert_eq!(page::free_count(), free_before);
                    }
                }
            });
        }
    }

    #[test]
    fn merge_in_arena_pt_produces_exact_2mb_pde_preserves_free_count_and_respects_va_pte_index() {
        // SAFETY: Serialized single-threaded test; no allocations, pointers, or references escape
        // the closure on normal return or unwind, and all accesses stay within the 32 MiB arena.
        unsafe {
            with_split_arena(16, |_base, reserved| {
                let pml4_frame = 10;
                let pdpt_frame = 11;
                let pd_frame = 12;
                let slat_cr3 = make_cr3(pml4_frame, 0xAAAA_0000_0000_005Eu64);
                const SIBLING_SENTINEL: u64 = 0x1357_9BDF_2468_ACE0u64;

                // Distinct poison PTE seeded in all 511 non-target slots of every PT so reading
                // `pt[0]` or any wrong slot fails immediately.
                #[cfg(feature = "intel")]
                let poison_pte = (0x0001_1111u64 << 21) | 0x0001 | (1u64 << 3);
                #[cfg(feature = "amd")]
                let poison_pte = (0x0001_1111u64 << 21) | 0x0001 | (0x3u64 << 59);

                // Target PTE patterns at boundary/interior `va.pte()` indices (0, 257, 511):
                #[cfg(feature = "intel")]
                let target_cases: [(usize, usize, u64, u64); 3] = [
                    // Boundary 0: all copied attrs + max 27-bit 2 MiB PFN + all low 9 4-KiB PFN
                    // bits + every cleared/uncopied bit (including A, D, sub_page_write_permissions).
                    (
                        0,
                        0,
                        (0x07FF_FFFFu64 << 21)
                            | (0x1FFu64 << 12)
                            | INTEL_MERGE_ATTR_MASK
                            | INTEL_MERGE_CLEARED_MASK,
                        0x07FF_FFFFu64,
                    ),
                    // Interior slot 257: execute-only (R=0, W=0, X=1), MT=6, UME=1, A=1, D=1,
                    // sub_page_write_permissions=1, interior 2 MiB PFN + nonzero low 9 PFN bits.
                    (
                        257,
                        257,
                        (0x0034_5678u64 << 21)
                            | (0x101u64 << 12)
                            | 0x0004
                            | (6u64 << 3)
                            | (1u64 << 8)
                            | (1u64 << 9)
                            | (1u64 << 10)
                            | (1u64 << 61)
                            | (1u64 << 63),
                        0x0034_5678u64,
                    ),
                    // Boundary 511: minimal R-only (UME=0) + PFN 0 + A=1, D=1.
                    (
                        511,
                        511,
                        (0x1FFu64 << 12) | 0x0001 | (1u64 << 8) | (1u64 << 9),
                        0,
                    ),
                ];

                #[cfg(feature = "amd")]
                let target_cases: [(usize, usize, u64, u64); 3] = [
                    // Boundary 0: PAT=1 (bit 7) + bit 12 (PFN[0]) = 0 + all copied attrs + max
                    // 27-bit 2 MiB PFN + A/D/ignored/restart bits set (must clear; PAT -> bit 12).
                    (
                        0,
                        0,
                        (0x07FF_FFFFu64 << 21)
                            | (0x1FEu64 << 12) // bit 12 == 0!
                            | (1u64 << 7) // PAT == 1 -> must appear at output bit 12!
                            | AMD_MERGE_ATTR_MASK
                            | (AMD_MERGE_CLEARED_MASK & !(1u64 << 12)),
                        0x07FF_FFFFu64,
                    ),
                    // Interior slot 257: PAT=0 (bit 7 == 0) + bit 12 (PFN[0]) = 1 + A/D set
                    // -> output bit 7 (large_page) MUST be 1 and output bit 12 (PAT) MUST be 0!
                    (
                        257,
                        257,
                        (0x0034_5678u64 << 21)
                            | (0x101u64 << 12) // bit 12 == 1!
                            | 0x0001
                            | (1u64 << 1)
                            | (1u64 << 5)
                            | (1u64 << 6)
                            | (1u64 << 8)
                            | (0xAu64 << 59),
                        0x0034_5678u64,
                    ),
                    // Boundary 511: Present-only + PAT=1 + PFN 0 + all cleared bits set.
                    (
                        511,
                        511,
                        (1u64 << 7) | 0x0001 | AMD_MERGE_CLEARED_MASK,
                        0,
                    ),
                ];

                // SAFETY: Frames 10..=12 and allocator tail pages reside inside the 32 MiB arena.
                {
                    zero_frame(pml4_frame);
                    zero_frame(pdpt_frame);
                    zero_frame(pd_frame);
                    write_word(pml4_frame, 4, expected_table_entry(pdpt_frame as u64));
                    write_word(pdpt_frame, 7, expected_table_entry(pd_frame as u64));
                    write_word(pd_frame, 1, SIBLING_SENTINEL);
                    write_word(pd_frame, 510, SIBLING_SENTINEL);

                    let mut retired_pts = std::vec::Vec::new();
                    for (case_idx, &(pde_idx, pte_idx, target_pte_raw, expected_pfn_2mb)) in
                        target_cases.iter().enumerate()
                    {
                        let pt_pg = page::alloc(1).expect("allocate in-arena PT");
                        let pt_frame = page::index_of(pt_pg.as_ptr()).expect("in-arena PT index");
                        assert_eq!(pt_frame, reserved + case_idx);
                        retired_pts.push(pt_pg);

                        // First confirm heterogeneous PT (with 1 differing poison slot) is refused.
                        fill_contiguous_2mb_pt(pt_frame, target_pte_raw);
                        let poison_slot = if pte_idx == 0 { 1 } else { 0 };
                        write_word(pt_frame, poison_slot, poison_pte);
                        write_word(pd_frame, pde_idx, expected_table_entry(pt_frame as u64));

                        let free_before_merge = page::free_count();
                        let off = 0x246usize;
                        let gpa = make_gpa(4, 7, pde_idx, pte_idx, off) | 0xCAFE_0000_0000_0000u64;

                        assert_eq!(
                            merge(slat_cr3, gpa),
                            MergeOutcome {
                                ok: false,
                                replaced_pt_phys: None,
                                owned_by_heap: false,
                            }
                        );
                        assert_eq!(
                            read_word(pd_frame, pde_idx),
                            expected_table_entry(pt_frame as u64)
                        );

                        // Restore full 512-entry homogeneity (with differing A/D bits across
                        // siblings to prove hardware A/D variation is tolerated).
                        fill_contiguous_2mb_pt(pt_frame, target_pte_raw);
                        #[cfg(feature = "intel")]
                        const AD_BITS: u64 = (1u64 << 8) | (1u64 << 9);
                        #[cfg(feature = "amd")]
                        const AD_BITS: u64 = (1u64 << 5) | (1u64 << 6);
                        let toggled = read_word(pt_frame, poison_slot) ^ AD_BITS;
                        write_word(pt_frame, poison_slot, toggled);

                        let out = merge(slat_cr3, gpa);
                        assert_eq!(
                            out,
                            MergeOutcome {
                                ok: true,
                                replaced_pt_phys: Some((pt_frame * PAGE_SIZE) as u64),
                                owned_by_heap: true,
                            }
                        );
                        // Conservative non-reclamation: `free_count` MUST NOT increase!
                        assert_eq!(page::free_count(), free_before_merge);

                        let actual_pde = read_word(pd_frame, pde_idx);
                        let expected_pde = expected_merge_pde2mb(target_pte_raw);
                        assert_eq!(actual_pde, expected_pde);
                        assert_ne!(actual_pde, expected_merge_pde2mb(poison_pte));
                        assert_eq!(actual_pde & BIT_LARGE_PAGE, BIT_LARGE_PAGE);

                        #[cfg(feature = "intel")]
                        assert_eq!(actual_pde & INTEL_MERGE_CLEARED_MASK, 0);
                        #[cfg(feature = "amd")]
                        {
                            let expected_pat = (target_pte_raw >> 7) & 1;
                            assert_eq!((actual_pde >> 12) & 1, expected_pat);
                            assert_eq!(
                                actual_pde
                                    & !(AMD_MERGE_ATTR_MASK
                                        | BIT_LARGE_PAGE
                                        | (1u64 << 12)
                                        | MASK_2MB_PFN_IN_RAW),
                                0
                            );
                        }

                        // Sibling PDEs and parent entries remain untouched.
                        assert_eq!(read_word(pd_frame, 1), SIBLING_SENTINEL);
                        assert_eq!(read_word(pd_frame, 510), SIBLING_SENTINEL);
                        assert_eq!(
                            read_word(pdpt_frame, 7),
                            expected_table_entry(pd_frame as u64)
                        );

                        // Translation through the newly merged 2 MiB PDE hits the exact expected HPA.
                        let expected_hpa =
                            (expected_pfn_2mb << 21) | ((pte_idx as u64) << 12) | (off as u64);
                        assert_eq!(translate_slat(slat_cr3, gpa as usize), expected_hpa);

                        // Second merge on the now-2-MiB PDE is an idempotent no-op.
                        assert_eq!(
                            merge(slat_cr3, gpa),
                            MergeOutcome {
                                ok: true,
                                replaced_pt_phys: None,
                                owned_by_heap: false,
                            }
                        );
                        assert_eq!(read_word(pd_frame, pde_idx), expected_pde);
                        assert_eq!(page::free_count(), free_before_merge);
                    }

                    // Proves none of the 3 retired PT pages were returned to the free bitmap:
                    // the next allocation MUST come from `reserved + 3`, not `reserved + 0..3`.
                    let probe = page::alloc(1).expect("probe after retired PTs");
                    assert_eq!(page::index_of(probe.as_ptr()), Some(reserved + 3));
                    page::free(probe.as_ptr(), 1);
                    for pg in retired_pts {
                        page::free(pg.as_ptr(), 1);
                    }
                    assert_eq!(page::free_count(), 16);
                }
            });
        }
    }

    #[test]
    fn merge_external_hyperv_pt_outside_arena_reports_not_owned_by_heap_and_preserves_arena() {
        // SAFETY: Serialized single-threaded test; no allocations, pointers, or references escape
        // the closure on normal return or unwind, and every dereference stays inside its own
        // active identity-mapped backing allocation with valid provenance.
        unsafe {
            with_split_arena(8, |arena_base, _reserved| {
                // Confirm the global page allocator arena IS live (not null/uninitialized) while
                // we test external Hyper-V-owned PTs outside `[ARENA_BASE, ARENA_BASE + ARENA_SIZE)`.
                assert_eq!(page::index_of(arena_base), Some(0));
                assert_eq!(page::free_count(), 8);

                let ext = ExternalAlignedPages::zeroed(6);
                for f in 0..6 {
                    // SAFETY: `f * PAGE_SIZE < 6 * PAGE_SIZE` stays inside `ext`.
                    let ext_page = ext.ptr.add(f * PAGE_SIZE);
                    assert_eq!(
                        page::index_of(ext_page),
                        None,
                        "external Hyper-V page must lie outside the attachment page arena"
                    );
                }

                // SAFETY: `ext.ptr` is non-null, 4 KiB-aligned, covers 6 zeroed pages, and
                // outlives the nested `with_identity_map` scope (which restores `arena_base` on
                // exit or unwind before `ext` drops).
                {
                    test_override::with_identity_map(ext.ptr, || {
                        let pml4_frame = 1;
                        let pdpt_frame = 2;
                        let pd_frame = 3;
                        let ext_pt_nonzero = 4;
                        let ext_pt_zero = 0; // External PT at PA 0 (`pt_phys == 0`)
                        let slat_cr3 = make_cr3(pml4_frame, 0);
                        const SIBLING_SENTINEL: u64 = 0x55AA_33CC_11EE_7799u64;

                        #[cfg(feature = "intel")]
                        let (leaf_a, pfn_a, leaf_b, pfn_b, poison) = (
                            (0x001A_BCDEu64 << 21)
                                | (0x123u64 << 12)
                                | 0x077F
                                | (1u64 << 57)
                                | (1u64 << 61)
                                | (1u64 << 63),
                            0x001A_BCDEu64,
                            (0x0000_0042u64 << 21) | (0x1FFu64 << 12) | 0x0004 | (6u64 << 3),
                            0x0000_0042u64,
                            (0x0009_9999u64 << 21) | 0x0001,
                        );
                        #[cfg(feature = "amd")]
                        let (leaf_a, pfn_a, leaf_b, pfn_b, poison) = (
                            (0x001A_BCDEu64 << 21)
                                | (0x122u64 << 12) // bit 12 == 0
                                | 0x01FF // P|W|U|PWT|PCD|A|D|PAT(bit 7)|G
                                | (0xCu64 << 59)
                                | (1u64 << 63),
                            0x001A_BCDEu64,
                            (0x0000_0042u64 << 21) | (0x1FFu64 << 12) | 0x0001 | (0x3u64 << 59),
                            0x0000_0042u64,
                            (0x0009_9999u64 << 21) | 0x0001,
                        );

                        // SAFETY: Frames 0..=4 stay strictly inside the 6-page `ext` allocation.
                        {
                            write_word(pml4_frame, 0, expected_table_entry(pdpt_frame as u64));
                            write_word(pdpt_frame, 0, expected_table_entry(pd_frame as u64));
                            write_word(pd_frame, 0, SIBLING_SENTINEL);
                            write_word(pd_frame, 10, expected_table_entry(ext_pt_nonzero as u64));
                            write_word(pd_frame, 20, expected_table_entry(ext_pt_zero as u64));

                            fill_contiguous_2mb_pt(ext_pt_nonzero, leaf_a);
                            fill_contiguous_2mb_pt(ext_pt_zero, leaf_b);

                            // Heterogeneous PT negative control: a single differing sibling blocks merge.
                            let saved_a0 = read_word(ext_pt_nonzero, 0);
                            write_word(ext_pt_nonzero, 0, poison);
                            let gpa_a = make_gpa(0, 0, 10, 137, 0x345);
                            assert_eq!(
                                merge(slat_cr3, gpa_a),
                                MergeOutcome {
                                    ok: false,
                                    replaced_pt_phys: None,
                                    owned_by_heap: false,
                                }
                            );
                            assert_eq!(
                                read_word(pd_frame, 10),
                                expected_table_entry(ext_pt_nonzero as u64)
                            );
                            write_word(ext_pt_nonzero, 0, saved_a0);

                            // Case A: Nonzero external PT (`pt_phys == 4 * PAGE_SIZE`).
                            let out_a = merge(slat_cr3, gpa_a);
                            assert_eq!(
                                out_a,
                                MergeOutcome {
                                    ok: true,
                                    replaced_pt_phys: Some((ext_pt_nonzero * PAGE_SIZE) as u64),
                                    owned_by_heap: false,
                                }
                            );
                            assert_eq!(read_word(pd_frame, 10), expected_merge_pde2mb(leaf_a));
                            assert_eq!(read_word(pd_frame, 0), SIBLING_SENTINEL);
                            assert_eq!(
                                read_word(ext_pt_nonzero, 137),
                                (leaf_a & !MASK_4KB_PFN_IN_RAW)
                                    | (leaf_a & MASK_2MB_PFN_IN_RAW)
                                    | (137u64 << PAGE_SHIFT)
                            );
                            assert_eq!(
                                translate_slat(slat_cr3, gpa_a as usize),
                                (pfn_a << 21) | (137u64 << 12) | 0x345
                            );
                            assert_eq!(page::free_count(), 8);

                            // Re-merging the now-2-MiB PDE is a no-op.
                            assert_eq!(
                                merge(slat_cr3, gpa_a),
                                MergeOutcome {
                                    ok: true,
                                    replaced_pt_phys: None,
                                    owned_by_heap: false,
                                }
                            );
                            assert_eq!(read_word(pd_frame, 10), expected_merge_pde2mb(leaf_a));

                            // Case B: External PT at physical address `0` (`pt_phys == 0`).
                            let gpa_b = make_gpa(0, 0, 20, 511, 0xABC);
                            let out_b = merge(slat_cr3, gpa_b);
                            assert_eq!(
                                out_b,
                                MergeOutcome {
                                    ok: true,
                                    replaced_pt_phys: Some(0),
                                    owned_by_heap: false,
                                }
                            );
                            assert_eq!(read_word(pd_frame, 20), expected_merge_pde2mb(leaf_b));
                            assert_eq!(
                                read_word(ext_pt_zero, 511),
                                (leaf_b & !MASK_4KB_PFN_IN_RAW)
                                    | (leaf_b & MASK_2MB_PFN_IN_RAW)
                                    | (511u64 << PAGE_SHIFT)
                            );
                            assert_eq!(
                                translate_slat(slat_cr3, gpa_b as usize),
                                (pfn_b << 21) | (511u64 << 12) | 0xABC
                            );
                            assert_eq!(page::free_count(), 8);
                        }
                    });
                }

                assert_eq!(page::free_count(), 8);
            });
        }
    }

    #[test]
    fn find_split_leaf_and_merge_round_trip_preserves_translation_and_never_reclaims_retired_pt() {
        // SAFETY: Serialized single-threaded test; no allocations, pointers, or references escape
        // the closure on normal return or unwind, and all accesses stay within the 32 MiB arena.
        unsafe {
            with_split_arena(16, |_base, reserved| {
                let pml4_frame = 1;
                let pdpt_frame = 2;
                let pd_frame = 3;
                let data_2mb_pfn = 1u64;
                let data_base_4k_frame = (data_2mb_pfn as usize) * PAGING_ENTRY_COUNT; // 512
                assert!(data_base_4k_frame + PAGING_ENTRY_COUNT <= reserved);

                let slat_cr3 = make_cr3(pml4_frame, 0);

                #[cfg(feature = "intel")]
                const AD_MASK: u64 = (1u64 << 8) | (1u64 << 9);
                #[cfg(feature = "amd")]
                const AD_MASK: u64 = (1u64 << 5) | (1u64 << 6);

                #[cfg(feature = "intel")]
                let orig_2mb = (data_2mb_pfn << 21)
                    | 0x077F // R|W|X | MT=7 | IPAT | A | D | UME
                    | BIT_LARGE_PAGE
                    | 0x9600_0000_0000_0000;
                #[cfg(feature = "amd")]
                let orig_2mb = (data_2mb_pfn << 21)
                    | 0x117F // P|W|U|PWT|PCD|A|D | G | PAT(bit 12)
                    | BIT_LARGE_PAGE
                    | (0xAu64 << 59);

                let gpa_0 = make_gpa(0, 1, 2, 0, 0x080);
                let gpa_123 = make_gpa(0, 1, 2, 123, 0x108);
                let gpa_511 = make_gpa(0, 1, 2, 511, 0xF00);

                const DATA_0: u64 = 0x1111_2222_3333_4444;
                const DATA_123: u64 = 0x5555_6666_7777_8888;
                const DATA_511: u64 = 0x9999_AAAA_BBBB_CCCC;

                // SAFETY: Table frames 1..=3, data frames 512..1024, and allocator tail frames
                // stay strictly within the live 32 MiB synthetic arena.
                {
                    zero_frame(pml4_frame);
                    zero_frame(pdpt_frame);
                    zero_frame(pd_frame);
                    write_word(pml4_frame, 0, expected_table_entry(pdpt_frame as u64));
                    write_word(pdpt_frame, 1, expected_table_entry(pd_frame as u64));
                    write_word(pd_frame, 2, orig_2mb);

                    let ram_ptr = |frame: usize, byte_off: usize| -> *mut u64 {
                        map_phys::<u8>(frame * PAGE_SIZE + byte_off).cast::<u64>()
                    };
                    ram_ptr(data_base_4k_frame, 0x080).write_volatile(DATA_0);
                    ram_ptr(data_base_4k_frame + 123, 0x108).write_volatile(DATA_123);
                    ram_ptr(data_base_4k_frame + 511, 0xF00).write_volatile(DATA_511);

                    let hpa_0 = translate_slat(slat_cr3, gpa_0 as usize);
                    let hpa_123 = translate_slat(slat_cr3, gpa_123 as usize);
                    let hpa_511 = translate_slat(slat_cr3, gpa_511 as usize);
                    assert_eq!(hpa_0, ((data_base_4k_frame as u64) << 12) | 0x080);
                    assert_eq!(hpa_123, (((data_base_4k_frame + 123) as u64) << 12) | 0x108);
                    assert_eq!(hpa_511, (((data_base_4k_frame + 511) as u64) << 12) | 0xF00);

                    // --- Path A: 2 MiB -> find_split_leaf -> merge -> re-split -> merge ---
                    let leaf_123 = find_split_leaf(slat_cr3, gpa_123);
                    let pt1_frame = reserved;
                    assert_eq!(leaf_123, map_phys::<SlatPte>(pt1_frame * PAGE_SIZE).add(123));
                    assert_eq!(page::free_count(), 15);
                    let leaf_123_raw = leaf_123.read_volatile().raw();
                    assert_eq!(leaf_123_raw, expected_split_pte(orig_2mb, 123));

                    let merge1 = merge(slat_cr3, gpa_123);
                    assert_eq!(
                        merge1,
                        MergeOutcome {
                            ok: true,
                            replaced_pt_phys: Some((pt1_frame * PAGE_SIZE) as u64),
                            owned_by_heap: true,
                        }
                    );
                    // Retired PT is conservatively retained (`free_count` remains 15).
                    assert_eq!(page::free_count(), 15);

                    let merged_pde = read_word(pd_frame, 2);
                    assert_eq!(merged_pde, expected_merge_pde2mb(leaf_123_raw));
                    assert_eq!(merged_pde, orig_2mb & !AD_MASK);

                    // Exact HPA translation and RAM contents survive split -> merge across the 2 MiB span.
                    assert_eq!(translate_slat(slat_cr3, gpa_0 as usize), hpa_0);
                    assert_eq!(translate_slat(slat_cr3, gpa_123 as usize), hpa_123);
                    assert_eq!(translate_slat(slat_cr3, gpa_511 as usize), hpa_511);
                    assert_eq!(map_phys::<u64>(hpa_0 as usize).read_volatile(), DATA_0);
                    assert_eq!(map_phys::<u64>(hpa_123 as usize).read_volatile(), DATA_123);
                    assert_eq!(map_phys::<u64>(hpa_511 as usize).read_volatile(), DATA_511);

                    // Re-splitting allocates a DISTINCT PT frame (`reserved + 1`), confirming `pt1`
                    // was never returned to `page::free`.
                    let leaf_511 = find_split_leaf(slat_cr3, gpa_511);
                    let pt2_frame = reserved + 1;
                    assert_ne!(pt2_frame, pt1_frame);
                    assert_eq!(leaf_511, map_phys::<SlatPte>(pt2_frame * PAGE_SIZE).add(511));
                    assert_eq!(page::free_count(), 14);

                    let merge2 = merge(slat_cr3, gpa_0);
                    assert_eq!(
                        merge2,
                        MergeOutcome {
                            ok: true,
                            replaced_pt_phys: Some((pt2_frame * PAGE_SIZE) as u64),
                            owned_by_heap: true,
                        }
                    );
                    assert_eq!(page::free_count(), 14);
                    // Now that A/D were already 0, second round-trip is bit-for-bit identical.
                    assert_eq!(read_word(pd_frame, 2), merged_pde);
                    assert_eq!(translate_slat(slat_cr3, gpa_0 as usize), hpa_0);
                    assert_eq!(translate_slat(slat_cr3, gpa_511 as usize), hpa_511);

                    // --- Path B: 1 GiB -> find_split_leaf (PD + PT) -> merge (collapses ONLY PDE) ---
                    #[cfg(feature = "intel")]
                    let large_1gb = (0x55u64 << 30) | 0x0457 | BIT_LARGE_PAGE | (1u64 << 63);
                    #[cfg(feature = "amd")]
                    let large_1gb = (0x55u64 << 30) | 0x111F | BIT_LARGE_PAGE | (0x7u64 << 59);

                    write_word(pdpt_frame, 10, large_1gb);
                    let gpa_1gb = make_gpa(0, 10, 77, 333, 0x248);
                    let expected_hpa_1gb =
                        (0x55u64 << 30) | (77u64 << 21) | (333u64 << 12) | 0x248;
                    assert_eq!(translate_slat(slat_cr3, gpa_1gb as usize), expected_hpa_1gb);

                    let leaf_1gb = find_split_leaf(slat_cr3, gpa_1gb);
                    let pd_1gb_frame = reserved + 2;
                    let pt_1gb_frame = reserved + 3;
                    assert_eq!(
                        leaf_1gb,
                        map_phys::<SlatPte>(pt_1gb_frame * PAGE_SIZE).add(333)
                    );
                    assert_eq!(page::free_count(), 12);
                    let leaf_1gb_raw = leaf_1gb.read_volatile().raw();

                    let merge_1gb = merge(slat_cr3, gpa_1gb);
                    assert_eq!(
                        merge_1gb,
                        MergeOutcome {
                            ok: true,
                            replaced_pt_phys: Some((pt_1gb_frame * PAGE_SIZE) as u64),
                            owned_by_heap: true,
                        }
                    );
                    assert_eq!(page::free_count(), 12);
                    // PDPTE remains a non-leaf table pointer to `pd_1gb_frame`.
                    assert_eq!(
                        read_word(pdpt_frame, 10),
                        expected_table_entry(pd_1gb_frame as u64)
                    );
                    assert_eq!(
                        read_word(pd_1gb_frame, 77),
                        expected_merge_pde2mb(leaf_1gb_raw)
                    );
                    assert_eq!(
                        read_word(pd_1gb_frame, 77),
                        expected_split_pde2mb(large_1gb, 77)
                    );
                    for sibling in [0usize, 76, 78, 511] {
                        assert_eq!(
                            read_word(pd_1gb_frame, sibling),
                            expected_split_pde2mb(large_1gb, sibling as u64)
                        );
                    }
                    assert_eq!(translate_slat(slat_cr3, gpa_1gb as usize), expected_hpa_1gb);
                }
            });
        }
    }

    #[test]
    fn merge_per_bit_attribute_vectors_and_frame_zero_tables() {
        // SAFETY: Serialized single-threaded test; no allocations, pointers, or references escape
        // the closure on normal return or unwind, and all accesses stay within the 32 MiB arena.
        unsafe {
            with_split_arena(8, |_base, _reserved| {
                #[cfg(feature = "intel")]
                let pte_vectors: &[u64] = &[
                    0,                     // all-zero leaf -> only large_page bit 7 set
                    0x0001,                // R alone
                    0x0002,                // W alone
                    0x0004,                // X alone
                    0x0001 | (0u64 << 3),  // MT=0
                    0x0001 | (1u64 << 3),  // MT=1
                    0x0001 | (2u64 << 3),  // MT=2
                    0x0001 | (3u64 << 3),  // MT=3
                    0x0001 | (4u64 << 3),  // MT=4
                    0x0001 | (5u64 << 3),  // MT=5
                    0x0001 | (6u64 << 3),  // MT=6
                    0x0001 | (7u64 << 3),  // MT=7
                    0x0001 | (1u64 << 6),  // IPAT alone
                    0x0001 | (1u64 << 8),  // Accessed alone (must clear)
                    0x0001 | (1u64 << 9),  // Dirty alone (must clear)
                    0x0001 | (1u64 << 10), // UME alone
                    0x0001 | (1u64 << 57), // verify_guest_paging alone
                    0x0001 | (1u64 << 58), // paging_write_access alone
                    0x0001 | (1u64 << 60), // supervisor_shadow_stack alone
                    0x0001 | (1u64 << 61), // sub_page_write_permissions alone (must clear)
                    0x0001 | (1u64 << 63), // suppress_ve alone
                    u64::MAX,              // every bit set -> exact output mask
                ];

                #[cfg(feature = "amd")]
                let pte_vectors: &[u64] = &[
                    0,                                     // all-zero leaf -> only large_page bit 7
                    0x0001,                                // Present alone
                    0x0001 | (1u64 << 1),                  // Write alone
                    0x0001 | (1u64 << 2),                  // Supervisor/User alone
                    0x0001 | (1u64 << 3),                  // PWT alone
                    0x0001 | (1u64 << 4),                  // PCD alone
                    0x0001 | (1u64 << 5),                  // Accessed alone (must clear)
                    0x0001 | (1u64 << 6),                  // Dirty alone (must clear)
                    0x0001 | (1u64 << 7),                  // PAT=1 alone, bit 12=0 -> output bit 12=1
                    0x0001 | (1u64 << 12),                 // PAT=0, bit 12 (PFN[0])=1 -> output bit 12=0
                    0x0001 | (1u64 << 7) | (1u64 << 12),   // PAT=1 and bit 12=1 -> output bit 12=1
                    0x0001 | (1u64 << 8),                  // Global alone
                    0x0001 | (0x3u64 << 9) | (1u64 << 11), // ignored_1 + restart (must clear)
                    0x0001 | (0x7Fu64 << 52),              // ignored_2 (must clear)
                    0x0001 | (1u64 << 59),                 // PKEY bit 0
                    0x0001 | (2u64 << 59),                 // PKEY bit 1
                    0x0001 | (4u64 << 59),                 // PKEY bit 2
                    0x0001 | (8u64 << 59),                 // PKEY bit 3
                    0x0001 | (1u64 << 63),                 // XD alone
                    u64::MAX,                              // every bit set -> exact output mask
                ];

                let pml4_frame = 50;
                let pdpt_frame = 51;
                let pd_frame = 52;
                let pt_frame = 53;
                let slat_cr3 = make_cr3(pml4_frame, 0);

                // SAFETY: Frames 0..=3 and 50..=53 stay inside the reserved synthetic arena.
                {
                    zero_frame(pml4_frame);
                    zero_frame(pdpt_frame);
                    zero_frame(pd_frame);
                    zero_frame(pt_frame);
                    write_word(pml4_frame, 1, expected_table_entry(pdpt_frame as u64));
                    write_word(pdpt_frame, 2, expected_table_entry(pd_frame as u64));

                    for (idx, &raw_attrs) in pte_vectors.iter().enumerate() {
                        let pte_idx = (idx * 13 + 1) % PAGING_ENTRY_COUNT;
                        let gpa = make_gpa(1, 2, idx, pte_idx, 0);
                        write_word(pd_frame, idx, expected_table_entry(pt_frame as u64));

                        if raw_attrs == 0 {
                            // Non-present leaves must be refused rather than merged into a
                            // non-present 2 MiB PDE.
                            zero_frame(pt_frame);
                            assert_eq!(
                                merge(slat_cr3, gpa),
                                MergeOutcome {
                                    ok: false,
                                    replaced_pt_phys: None,
                                    owned_by_heap: false,
                                }
                            );
                            assert_eq!(
                                read_word(pd_frame, idx),
                                expected_table_entry(pt_frame as u64)
                            );
                            continue;
                        }

                        let template_raw = if raw_attrs == u64::MAX {
                            // Every non-PFN attribute bit set with max 2 MiB-aligned PFN.
                            (0x07FF_FFFFu64 << 21) | (u64::MAX & !MASK_4KB_PFN_IN_RAW)
                        } else {
                            ((0x10u64 + idx as u64) << 21) | raw_attrs
                        };
                        fill_contiguous_2mb_pt(pt_frame, template_raw);

                        let out = merge(slat_cr3, gpa);
                        assert_eq!(
                            out,
                            MergeOutcome {
                                ok: true,
                                replaced_pt_phys: Some((pt_frame * PAGE_SIZE) as u64),
                                owned_by_heap: true,
                            }
                        );
                        assert_eq!(
                            read_word(pd_frame, idx),
                            expected_merge_pde2mb(template_raw)
                        );
                    }
                    assert_eq!(page::free_count(), 8);

                    // Physical frame `0` valid at every table level during `merge`:
                    let sample_leaf = (0x33u64 << 21) | NONLEAF_TABLE_FLAGS;

                    // Case A: Raw zero root `Cr3(0)` (PML4 at frame 0).
                    for f in 0..4 {
                        zero_frame(f);
                    }
                    write_word(0, 0, expected_table_entry(1));
                    write_word(1, 0, expected_table_entry(2));
                    write_word(2, 0, expected_table_entry(3));
                    fill_contiguous_2mb_pt(3, sample_leaf);
                    assert_eq!(
                        merge(Cr3(0), make_gpa(0, 0, 0, 9, 0)),
                        MergeOutcome {
                            ok: true,
                            replaced_pt_phys: Some((3 * PAGE_SIZE) as u64),
                            owned_by_heap: true,
                        }
                    );
                    assert_eq!(read_word(2, 0), expected_merge_pde2mb(sample_leaf));

                    // Case B: Child PDPT at frame 0.
                    for f in 0..4 {
                        zero_frame(f);
                    }
                    write_word(1, 1, expected_table_entry(0));
                    write_word(0, 2, expected_table_entry(2));
                    write_word(2, 3, expected_table_entry(3));
                    fill_contiguous_2mb_pt(3, sample_leaf);
                    assert_eq!(
                        merge(make_cr3(1, 0), make_gpa(1, 2, 3, 4, 0)),
                        MergeOutcome {
                            ok: true,
                            replaced_pt_phys: Some((3 * PAGE_SIZE) as u64),
                            owned_by_heap: true,
                        }
                    );
                    assert_eq!(read_word(2, 3), expected_merge_pde2mb(sample_leaf));

                    // Case C: Child PD at frame 0.
                    for f in 0..4 {
                        zero_frame(f);
                    }
                    write_word(1, 1, expected_table_entry(2));
                    write_word(2, 2, expected_table_entry(0));
                    write_word(0, 3, expected_table_entry(3));
                    fill_contiguous_2mb_pt(3, sample_leaf);
                    assert_eq!(
                        merge(make_cr3(1, 0), make_gpa(1, 2, 3, 4, 0)),
                        MergeOutcome {
                            ok: true,
                            replaced_pt_phys: Some((3 * PAGE_SIZE) as u64),
                            owned_by_heap: true,
                        }
                    );
                    assert_eq!(read_word(0, 3), expected_merge_pde2mb(sample_leaf));

                    // Case D: Child PT at frame 0 (`pt_phys == 0`, in-arena -> `owned_by_heap: true`).
                    for f in 0..4 {
                        zero_frame(f);
                    }
                    write_word(1, 1, expected_table_entry(2));
                    write_word(2, 2, expected_table_entry(3));
                    write_word(3, 3, expected_table_entry(0));
                    fill_contiguous_2mb_pt(0, sample_leaf);
                    assert_eq!(
                        merge(make_cr3(1, 0), make_gpa(1, 2, 3, 4, 0)),
                        MergeOutcome {
                            ok: true,
                            replaced_pt_phys: Some(0),
                            owned_by_heap: true,
                        }
                    );
                    assert_eq!(read_word(3, 3), expected_merge_pde2mb(sample_leaf));
                    assert_eq!(page::free_count(), 8);
                }
            });
        }
    }

    #[test]
    fn merge_refuses_on_active_hook_split_grant_or_pt_heterogeneity() {
        use crate::slat::hook::{HOOKS, HookInfo, HookState, SplitExecGrant};
        use crate::sync::SlabVec;

        struct HooksResetGuard;
        impl Drop for HooksResetGuard {
            fn drop(&mut self) {
                let mut state = HOOKS.write();
                let old = core::mem::replace(&mut *state, HookState::new());
                drop(old);
            }
        }

        // SAFETY: Serialized single-threaded test; `HooksResetGuard` releases all `HOOKS` slab
        // backing strictly before arena teardown, and no pointers escape.
        unsafe {
            with_split_arena(16, |_base, _reserved| {
                let _reset = HooksResetGuard;
                let pml4_frame = 60;
                let pdpt_frame = 61;
                let pd_frame = 62;
                let pt_frame = 63;
                let slat_cr3 = make_cr3(pml4_frame, 0);
                let target_gpa = make_gpa(0, 0, 2, 7, 0); // 0x0040_7000 (2 MiB region 0x0040_0000)

                #[cfg(feature = "intel")]
                let nx_leaf_template = (0x20u64 << 21) | 0x0000_0000_0000_0033; // R|W, X=0, UME=0, MT=6
                #[cfg(feature = "intel")]
                let exec_bits = (1u64 << 2) | (1u64 << 10);
                #[cfg(feature = "amd")]
                let nx_leaf_template = (0x20u64 << 21) | 0x8000_0000_0000_0007; // P|W|U, XD=1
                #[cfg(feature = "amd")]
                let exec_bits = 1u64 << 63;

                let refused = MergeOutcome {
                    ok: false,
                    replaced_pt_phys: None,
                    owned_by_heap: false,
                };

                zero_frame(pml4_frame);
                zero_frame(pdpt_frame);
                zero_frame(pd_frame);
                write_word(pml4_frame, 0, expected_table_entry(pdpt_frame as u64));
                write_word(pdpt_frame, 0, expected_table_entry(pd_frame as u64));
                write_word(pd_frame, 2, expected_table_entry(pt_frame as u64));
                fill_contiguous_2mb_pt(pt_frame, nx_leaf_template);

                // 1. Homogeneous PT still refused when `HOOKS` contains an active hook in the
                //    same 2 MiB region.
                {
                    let mut state = HOOKS.write();
                    assert_eq!(
                        state.list.push_front(HookInfo {
                            gpa: make_gpa(0, 0, 2, 100, 0),
                            original_hpa: 0x0406_4000,
                            shadow_hpa: 0x0900_0000,
                            shadow_owned: false,
                            ..HookInfo::default()
                        }),
                        Ok(())
                    );
                }
                assert_eq!(merge(slat_cr3, target_gpa), refused);
                assert_eq!(
                    read_word(pd_frame, 2),
                    expected_table_entry(pt_frame as u64)
                );
                {
                    let mut state = HOOKS.write();
                    state.list.clear();
                }

                // 2. Homogeneous PT still refused when `HOOKS` contains a tracked split-execute
                //    grant in the same 2 MiB region (even if merging `HYPERV`, whose PT is uniform).
                {
                    let mut state = HOOKS.write();
                    let mut grants = SlabVec::with_capacity(4).expect("grants alloc");
                    assert!(
                        grants
                            .try_push(SplitExecGrant {
                                hook_gpa: make_gpa(0, 0, 1, 511, 0), // adjacent 2 MiB region
                                page_gpa: make_gpa(0, 0, 2, 0, 0),   // first page of region 0x40_0000
                            })
                            .is_ok()
                    );
                    state.split_exec_grants = grants;
                }
                assert_eq!(merge(slat_cr3, target_gpa), refused);
                assert_eq!(
                    read_word(pd_frame, 2),
                    expected_table_entry(pt_frame as u64)
                );
                {
                    let mut state = HOOKS.write();
                    state.split_exec_grants.clear();
                }

                // 3. With `HOOKS` clean, PT heterogeneity (single split-execute PTE in `SHADOW`,
                //    single redirected PFN, single non-present hole, or misaligned base PFN) must
                //    each refuse merge without modifying the PDE.
                // 3a. Single split-execute PTE (X=1/UME=1 on Intel, XD=0 on AMD) at slot 42.
                fill_contiguous_2mb_pt(pt_frame, nx_leaf_template);
                let orig_42 = read_word(pt_frame, 42);
                write_word(pt_frame, 42, orig_42 ^ exec_bits);
                assert_eq!(merge(slat_cr3, target_gpa), refused);
                assert_eq!(
                    read_word(pd_frame, 2),
                    expected_table_entry(pt_frame as u64)
                );

                // 3b. Single redirected PFN (e.g. shadow_hpa or zero_page_hpa) at slot 7.
                fill_contiguous_2mb_pt(pt_frame, nx_leaf_template);
                let orig_7 = read_word(pt_frame, 7);
                write_word(
                    pt_frame,
                    7,
                    (orig_7 & !MASK_4KB_PFN_IN_RAW) | (0x0000_0099_0000u64 << PAGE_SHIFT),
                );
                assert_eq!(merge(slat_cr3, target_gpa), refused);
                assert_eq!(
                    read_word(pd_frame, 2),
                    expected_table_entry(pt_frame as u64)
                );

                // 3c. Single non-present entry at slot 511.
                fill_contiguous_2mb_pt(pt_frame, nx_leaf_template);
                write_word(pt_frame, 511, 0);
                assert_eq!(merge(slat_cr3, target_gpa), refused);
                assert_eq!(
                    read_word(pd_frame, 2),
                    expected_table_entry(pt_frame as u64)
                );

                // 3d. Misaligned 2 MiB base PFN (`base_pfn & 0x1FF == 1`, contiguous +1).
                let attrs = nx_leaf_template & !MASK_4KB_PFN_IN_RAW;
                let bad_base = (0x20u64 << 9) + 1;
                for j in 0..PAGING_ENTRY_COUNT {
                    write_word(pt_frame, j, attrs | ((bad_base + j as u64) << PAGE_SHIFT));
                }
                assert_eq!(merge(slat_cr3, target_gpa), refused);
                assert_eq!(
                    read_word(pd_frame, 2),
                    expected_table_entry(pt_frame as u64)
                );

                // 4. Positive control: all 512 entries contiguous uniform NX -> merges to 2 MiB NX PDE.
                fill_contiguous_2mb_pt(pt_frame, nx_leaf_template);
                assert_eq!(
                    merge(slat_cr3, target_gpa),
                    MergeOutcome {
                        ok: true,
                        replaced_pt_phys: Some((pt_frame * PAGE_SIZE) as u64),
                        owned_by_heap: true,
                    }
                );
                let merged_pde = read_word(pd_frame, 2);
                assert_eq!(merged_pde, expected_merge_pde2mb(nx_leaf_template));
                #[cfg(feature = "intel")]
                assert_eq!(merged_pde & ((1u64 << 2) | (1u64 << 10)), 0);
                #[cfg(feature = "amd")]
                assert_ne!(merged_pde & (1u64 << 63), 0);
            });
        }
    }
}
