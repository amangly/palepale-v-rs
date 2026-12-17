//! Split-instruction cross-page execute-grant handling for SLAT shadow hooks.
//!
//! Reference sources:
//! - `reference-hyper-reV/hyperv-attachment/src/slat/hook/page_split.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/slat/hook/page_split.cpp`
//!
//! # Locking, Soundness, & Hardware Boundaries (`docs/PORTING.md` §4, §5 #5, #11, #36, #37)
//!
//! - [`handle_page_split`] receives `state: &mut HookState` already locked under
//!   `slat::hook::HOOKS.write()` (Lock Level 2) by `slat::violation::handle` (or an exclusive
//!   private test `HookState` over quiescent tables). It **never** acquires `HOOKS` itself and
//!   never performs an in-place read-to-write lock upgrade.
//! - Holding `&mut HookState` / `HOOKS.write()` proves **only** attachment-level software
//!   serialization; it does **not** quiesce Hyper-V, peer processors, external software writers,
//!   or hardware page-table walkers / Accessed-Dirty updaters.
//! - Live leaf PTE modification snapshots the entry by value with `read_volatile`, mutates only
//!   the local `SlatPte` value via `arch::slat_perm` / `arch::slat_set_perm`, and commits back
//!   with one aligned 64-bit `AtomicU64` `Release` store — never forming `&` or `&mut` to live
//!   page-table memory.

use super::{HookState, SplitExecGrant};
use crate::arch::{
    self, SlatPte,
    defs::{PAGE_MASK, PAGE_SIZE, PagePerm, PhysAddr, VirtAddr},
};
use crate::mem::alloc::slab;
use crate::mem::guest;
use crate::slat::cr3;
use crate::sync::SlabVec;
use core::mem::{align_of, size_of};
use core::sync::atomic::{AtomicU64, Ordering};
use ia32::cr::Cr3;

/// Conservative x86-64 maximum instruction length in bytes (`page_split.cpp:25`).
const MAX_INSN_LEN: usize = 15;

/// First page offset where a single x86-64 instruction can cross into the next 4 KiB page
/// (`4096 - 15 == 4081 == 0xFF1`, `page_split.cpp:26`).
pub(in crate::slat) const BOUNDARY: usize = PAGE_SIZE - MAX_INSN_LEN;

/// Bitmask clearing the 12-bit 4 KiB page offset (`~page_mask`, `0xFFFF_FFFF_FFFF_F000`).
const PAGE_ALIGN_MASK: u64 = !(PAGE_MASK as u64);

/// Maximum number of tracked [`SplitExecGrant`] records representable in `HookState.split_exec_grants`,
/// bounded by `slab::MAX_RAW_PAGES` (`63 * 4096 / 16 == 16_128` entries).
const MAX_SPLIT_EXEC_GRANTS: usize = (slab::MAX_RAW_PAGES * PAGE_SIZE) / size_of::<SplitExecGrant>();

/// Minimum non-zero initial capacity for `HookState.split_exec_grants` (`8 * 16 == 128` bytes,
/// matching `slab::SIZE_CLASSES[3]`).
const MIN_SPLIT_CAP: usize = 8;

/// Returns `true` iff `rip` lies within [`MAX_INSN_LEN`] bytes of the end of its 4 KiB page
/// (`VirtAddr(rip).off() >= 4081`), meaning a single x86-64 instruction may straddle the page
/// boundary.
#[must_use]
#[inline]
pub(in crate::slat) const fn is_split_boundary(rip: u64) -> bool {
    VirtAddr(rip).off() >= BOUNDARY
}

/// Computes the preferred geometric growth target for `HookState.split_exec_grants`, clamped to
/// [`MAX_SPLIT_EXEC_GRANTS`], or `None` if `required > MAX_SPLIT_EXEC_GRANTS`.
#[inline]
const fn next_split_grant_capacity(current_cap: usize, required: usize) -> Option<usize> {
    if required > MAX_SPLIT_EXEC_GRANTS {
        return None;
    }
    if required <= current_cap {
        return Some(current_cap);
    }
    let doubled = current_cap.saturating_mul(2);
    let target = if doubled > required {
        doubled
    } else {
        required
    };
    let target = if target < MIN_SPLIT_CAP {
        MIN_SPLIT_CAP
    } else {
        target
    };
    let target = if target > MAX_SPLIT_EXEC_GRANTS {
        MAX_SPLIT_EXEC_GRANTS
    } else {
        target
    };
    Some(target)
}

const _: () = {
    assert!(size_of::<usize>() == 8);
    assert!(size_of::<PhysAddr>() == 8);
    assert!(PAGE_SIZE == 0x1000);
    assert!(PAGE_MASK == 0x0FFF);
    assert!(MAX_INSN_LEN == 15);
    assert!(BOUNDARY == 4081);
    assert!(PAGE_ALIGN_MASK == 0xFFFF_FFFF_FFFF_F000);
    assert!(size_of::<SplitExecGrant>() == 16);
    assert!(MAX_SPLIT_EXEC_GRANTS == 16_128);
    assert!(MAX_SPLIT_EXEC_GRANTS * size_of::<SplitExecGrant>() == slab::MAX_RAW_PAGES * PAGE_SIZE);
    assert!(MIN_SPLIT_CAP * size_of::<SplitExecGrant>() == slab::SIZE_CLASSES[3]);
    assert!(size_of::<AtomicU64>() == 8 && align_of::<AtomicU64>() == 8);
    assert!(size_of::<SlatPte>() == 8 && align_of::<SlatPte>() == 8);
    assert!(!is_split_boundary(0));
    assert!(!is_split_boundary(4080));
    assert!(is_split_boundary(4081));
    assert!(is_split_boundary(4095));
    assert!(matches!(next_split_grant_capacity(0, 1), Some(8)));
    assert!(matches!(next_split_grant_capacity(8, 9), Some(16)));
    assert!(next_split_grant_capacity(0, MAX_SPLIT_EXEC_GRANTS + 1).is_none());
};

/// Fallibly ensures `grants` has room for at least one additional [`SplitExecGrant`] entry
/// before mutating any SLAT PTE, leaving `grants` completely unchanged on OOM or cap exhaustion.
fn reserve_split_exec_grant(grants: &mut SlabVec<SplitExecGrant>) -> bool {
    let Some(required) = grants.len().checked_add(1) else {
        return false;
    };
    if required > MAX_SPLIT_EXEC_GRANTS {
        return false;
    }
    if required <= grants.capacity() {
        return true;
    }
    let Some(preferred) = next_split_grant_capacity(grants.capacity(), required) else {
        return false;
    };
    let mut replacement = match SlabVec::with_capacity(preferred) {
        Some(vec) => vec,
        None if preferred > required => match SlabVec::with_capacity(required) {
            Some(vec) => vec,
            None => return false,
        },
        None => return false,
    };
    for &entry in grants.as_slice() {
        if replacement.try_push(entry).is_err() {
            return false;
        }
    }
    *grants = replacement;
    true
}

/// Returns `true` if any entry in `state.list` matches `gpa` after 4 KiB page-mask alignment
/// (`page_split.cpp:10-21`). Preserves list order, unaligned GPAs, and duplicates verbatim.
#[inline]
fn is_gpa_hooked(gpa: PhysAddr, state: &HookState) -> bool {
    let page = gpa & PAGE_ALIGN_MASK;

    for entry in &state.list {
        if (entry.gpa & PAGE_ALIGN_MASK) == page {
            return true;
        }
    }

    false
}

/// Identifies the 4 KiB-aligned hooked page GPA responsible for a cross-page split instruction
/// faulting on `page_gpa`, or `None` if no split-execute grant is warranted (`page_split.cpp:23-46`,
/// hardened to bind `page_gpa` to the current or next instruction page).
///
/// Returns `None` immediately without calling `read_guest_cr3` or walking page tables if
/// `VirtAddr(rip).off() < 4081`, `state.list` is empty, or `page_gpa` is itself an active hook.
/// Otherwise reads `guest_cr3` once and translates `rip` and `(rip & !PAGE_MASK).wrapping_add(PAGE_SIZE)`
/// through `(guest_cr3, slat_cr3)` (using the reference zero-GPA sentinel `!= 0`). Returns
/// `Some(hook_gpa)` iff:
/// - `rip_page` is hooked and `next_page == Some(target_page)` (hooked -> unhooked), OR
/// - `next_page` is hooked and `rip_page == Some(target_page)` (unhooked -> hooked).
///
/// # Safety
/// Whenever `VirtAddr(rip).off() >= 4081`, `!state.list.is_empty()`, and `page_gpa` is not itself
/// hooked, `slat_cr3` and `read_guest_cr3()` must uphold all [`guest::translate_va_with_slat`]
/// preconditions (live, identity-mapped, 4 KiB-aligned 512-entry tables with initialized entries,
/// compatible raw provenance, no Rust data races or conflicting `&mut` references, and read-only
/// snapshot stability under `docs/PORTING.md` §5 #36).
unsafe fn find_split_hook_gpa_with<FGuestCr3>(
    slat_cr3: Cr3,
    page_gpa: PhysAddr,
    rip: u64,
    state: &HookState,
    read_guest_cr3: FGuestCr3,
) -> Option<PhysAddr>
where
    FGuestCr3: FnOnce() -> Cr3,
{
    if !is_split_boundary(rip) || state.list.is_empty() {
        return None;
    }

    let target_page = page_gpa & PAGE_ALIGN_MASK;
    if is_gpa_hooked(target_page, state) {
        return None;
    }

    let guest_cr3 = read_guest_cr3();

    // SAFETY: Caller guarantees `guest_cr3` and `slat_cr3` satisfy `translate_va_with_slat`.
    let rip_gpa = unsafe { guest::translate_va_with_slat(guest_cr3, slat_cr3, rip as usize) };
    let rip_page = (rip_gpa != 0).then_some(rip_gpa & PAGE_ALIGN_MASK);

    let next_page_va = (rip & PAGE_ALIGN_MASK).wrapping_add(PAGE_SIZE as u64);
    // SAFETY: Caller guarantees `guest_cr3` and `slat_cr3` satisfy `translate_va_with_slat`.
    let next_gpa =
        unsafe { guest::translate_va_with_slat(guest_cr3, slat_cr3, next_page_va as usize) };
    let next_page = (next_gpa != 0).then_some(next_gpa & PAGE_ALIGN_MASK);

    if let Some(rp) = rip_page
        && next_page == Some(target_page)
        && is_gpa_hooked(rp, state)
    {
        return Some(rp);
    }

    if let Some(np) = next_page
        && rip_page == Some(target_page)
        && is_gpa_hooked(np, state)
    {
        return Some(np);
    }

    None
}

/// Result of [`handle_page_split`] for a cross-page split-instruction violation in `SHADOW`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::slat) enum PageSplitOutcome {
    /// No split-execute grant applies (non-boundary RIP, empty hook list, target page is hooked
    /// or unrelated to the straddling instruction, non-present SLAT table/leaf, or tracking/split
    /// allocator OOM). Caller must fall back to `HYPERV`.
    NothingToDo,
    /// The `SHADOW` neighbor leaf already granted `PagePerm::EXECUTE` (including Intel MBEC
    /// `UME`); no PTE store occurred. Caller may invalidate the local `SHADOW` SLAT cache and stay
    /// in `SHADOW` under a bounded per-vCPU retry guard before falling back to `HYPERV`.
    AlreadyExecutable,
    /// The `SHADOW` neighbor leaf strictly transitioned from non-executable to executable via an
    /// aligned `Release` store. Caller must drop all locks, broadcast an epoch-acked cross-vCPU
    /// SLAT flush, and stay in `SHADOW`.
    NewlyGranted,
}

/// Outcome of attempting to grant `PagePerm::EXECUTE` on a leaf PTE in `SHADOW`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GrantOutcome {
    /// Leaf lookup/split failed (non-present table, non-present leaf, or allocator OOM).
    Failed,
    /// Leaf already had execute permission (including Intel MBEC `UME`); no PTE store occurred.
    AlreadyExecutable,
    /// Leaf transitioned from non-executable to executable via aligned `Release` store.
    NewlyGranted,
}

/// Ensures `gpa` maps to a present 4 KiB leaf in `slat_cr3` (splitting 1 GiB / 2 MiB leaves if
/// needed) and grants `PagePerm::EXECUTE` on that leaf PTE (`page_split.cpp:48-56`).
///
/// Returns [`GrantOutcome::Failed`] if `find_split_leaf` returns null (non-present table,
/// allocator OOM, or unrepresentable child PFN) or if the leaf itself is non-present. Any
/// already-published intermediate `PD` from a partial 1 GiB split stays owned by the live SLAT
/// tree (`docs/PORTING.md` §5 #37).
///
/// # Safety
/// - Upholds every [`cr3::find_split_leaf`] precondition: non-NMI context, lock order below
///   `PAGE_MTX` (Lock Level 5), initialized/disjoint/round-trip-mapped page allocator when
///   splitting is needed, live identity-mapped 4 KiB-aligned 512-entry SLAT tables matching the
///   compiled architecture (`intel`/`amd`) with compatible raw provenance, serialized structural
///   mutation with exclusive software ownership of any overwritten parent slot, and the separate
///   §5 #36 (read-only snapshots) vs §5 #11/#37 (parent publication) hardware boundaries.
/// - When `find_split_leaf` returns a non-null `*mut SlatPte`, that 8-byte-aligned slot must be
///   live, initialized, and exclusively software-owned (no concurrent Rust or external software
///   readers/writers and no conflicting Rust `&`/`&mut` references) with compatible raw read/write
///   provenance.
/// - Committing the modified leaf `SlatPte` with an aligned `AtomicU64` `Release` store is **not**
///   authorized by §5 #36's read-only snapshot assumption: caller must separately establish either
///   hardware page-walker / A/D-updater quiescence on that PTE or all architectural x86-64
///   conditions required for in-place live leaf-PTE updates (memory type/alignment, tolerance of
///   overwritten concurrent hardware A/D bits, and caller-managed SLAT/TLB cache synchronization).
///   An atomic store does **not** establish hardware A/D preservation, hardware quiescence, remote
///   SLAT/TLB cache invalidation, or live reclamation.
unsafe fn grant_page_execute(slat_cr3: Cr3, gpa: PhysAddr) -> GrantOutcome {
    // SAFETY: Caller upholds all `slat::cr3::find_split_leaf` preconditions.
    let pte = unsafe { cr3::find_split_leaf(slat_cr3, gpa) };
    if pte.is_null() {
        return GrantOutcome::Failed;
    }

    // SAFETY: `pte` is non-null, 8-byte-aligned, live, initialized, and exclusively software-owned
    // with valid raw read/write provenance; snapshot by value via volatile load without forming
    // `&` or `&mut` to live page-table memory (`docs/PORTING.md` §5 #11, #36).
    let mut entry = unsafe { pte.read_volatile() };
    if !arch::slat_is_present(entry) {
        return GrantOutcome::Failed;
    }
    let old_raw = entry.raw();
    let perm = arch::slat_perm(entry) | PagePerm::EXECUTE;
    arch::slat_set_perm(&mut entry, perm);
    if entry.raw() == old_raw {
        return GrantOutcome::AlreadyExecutable;
    }

    // SAFETY: `pte` is non-null, 8-byte-aligned, live, and exclusively software-owned with
    // compatible raw write provenance; `SlatPte` is `#[repr(transparent)]` over `u64`
    // (8-byte size/align matching `AtomicU64`). Caller upholds the separate hardware-reader /
    // hardware-updater and cache-synchronization boundary (`docs/PORTING.md` §5 #11, #37).
    unsafe {
        AtomicU64::from_ptr(pte.cast::<u64>()).store(entry.raw(), Ordering::Release);
    }
    GrantOutcome::NewlyGranted
}

/// Core split-instruction handler parameterized only over the shadow SLAT root and privileged
/// `guest_cr3` read (`page_split.cpp:59-63`).
///
/// Pre-reserves [`SplitExecGrant`] tracking capacity before mutating `shadow_cr3` so OOM fails
/// closed (`PageSplitOutcome::NothingToDo`) without creating untracked executable shadow pages.
/// Distinguishes [`PageSplitOutcome::NewlyGranted`] (strict NX -> X transition requiring a
/// cross-vCPU shootdown after releasing locks), [`PageSplitOutcome::AlreadyExecutable`] (leaf
/// already grants execute, so the current fault is at most a stale local `SHADOW` translation
/// handled under a bounded local-flush retry guard), and [`PageSplitOutcome::NothingToDo`]
/// (non-split fault or OOM requiring `HYPERV` fallback).
///
/// # Safety
/// Upholds all [`find_split_hook_gpa_with`] and [`grant_page_execute`] preconditions for
/// `shadow_cr3`, `page_gpa`, `rip`, and `read_guest_cr3()`. Passing `state: &mut HookState`
/// establishes only attachment-level software serialization, not hardware or external-software
/// quiescence.
unsafe fn handle_page_split_with<FGuestCr3>(
    shadow_cr3: Cr3,
    page_gpa: PhysAddr,
    rip: u64,
    state: &mut HookState,
    read_guest_cr3: FGuestCr3,
) -> PageSplitOutcome
where
    FGuestCr3: FnOnce() -> Cr3,
{
    // SAFETY: Caller upholds `find_split_hook_gpa_with` preconditions.
    let Some(hook_gpa) =
        (unsafe { find_split_hook_gpa_with(shadow_cr3, page_gpa, rip, state, read_guest_cr3) })
    else {
        return PageSplitOutcome::NothingToDo;
    };

    let target_page = page_gpa & PAGE_ALIGN_MASK;
    let grant = SplitExecGrant {
        hook_gpa,
        page_gpa: target_page,
    };
    let already_tracked = state.split_exec_grants.as_slice().contains(&grant);
    if !already_tracked && !reserve_split_exec_grant(&mut state.split_exec_grants) {
        return PageSplitOutcome::NothingToDo;
    }

    // SAFETY: Caller upholds `grant_page_execute` preconditions for `shadow_cr3` and `target_page`.
    match unsafe { grant_page_execute(shadow_cr3, target_page) } {
        GrantOutcome::Failed => PageSplitOutcome::NothingToDo,
        GrantOutcome::AlreadyExecutable => {
            if !already_tracked {
                let pushed = state.split_exec_grants.try_push(grant);
                debug_assert!(
                    pushed.is_ok(),
                    "pre-reserved split_exec_grants capacity must accommodate grant"
                );
                let _ = pushed;
            }
            PageSplitOutcome::AlreadyExecutable
        }
        GrantOutcome::NewlyGranted => {
            if !already_tracked {
                let pushed = state.split_exec_grants.try_push(grant);
                debug_assert!(
                    pushed.is_ok(),
                    "pre-reserved split_exec_grants capacity must accommodate grant"
                );
                let _ = pushed;
            }
            PageSplitOutcome::NewlyGranted
        }
    }
}

/// Test-only crate-SLAT forwarder exposing [`handle_page_split_with`] so `slat::violation` host
/// tests can drive the real production page-split path over synthetic RAM and real `HOOKS` without
/// invoking privileged VMCS/VMCB instructions.
#[cfg(test)]
pub(in crate::slat) unsafe fn handle_page_split_with_shadow<FGuestCr3>(
    shadow_cr3: Cr3,
    page_gpa: PhysAddr,
    rip: u64,
    state: &mut HookState,
    read_guest_cr3: FGuestCr3,
) -> PageSplitOutcome
where
    FGuestCr3: FnOnce() -> Cr3,
{
    // SAFETY: Forwarded directly to `handle_page_split_with` under identical caller preconditions.
    unsafe { handle_page_split_with(shadow_cr3, page_gpa, rip, state, read_guest_cr3) }
}

/// Handles a potential cross-page split instruction by granting `PagePerm::EXECUTE` to `page_gpa`
/// in `slat::cr3::SHADOW` and recording the [`SplitExecGrant`] in `state` when `rip` is within 15
/// bytes of a 4 KiB page boundary (`>= 4081`), `page_gpa` is not itself hooked, and `page_gpa`
/// matches the unhooked neighbor of a hooked current or next instruction page (`page_split.cpp:59-63`).
///
/// Returns [`PageSplitOutcome::NewlyGranted`] iff `page_gpa` strictly transitioned from
/// non-executable to executable in `SHADOW`, [`PageSplitOutcome::AlreadyExecutable`] iff `page_gpa`
/// is a valid split neighbor whose `SHADOW` leaf already granted execute (including Intel MBEC
/// `UME`), and [`PageSplitOutcome::NothingToDo`] otherwise (non-split violation, non-present leaf,
/// or tracking/split OOM). Does **not** acquire `slat::hook::HOOKS` or read `arch::rip()`; callers
/// (`violation::handle`) read `rip` before acquiring `HOOKS.write()` and pass
/// `state: &mut HookState` borrowed from the active `HOOKS.write()` guard (Lock Level 2).
///
/// # Concurrency & Lock Order (`docs/PORTING.md` §4, §5 #5)
/// - Must **never** be called from NMI context (may grow `split_exec_grants` via `slab::BUCKETS`
///   at Lock Level 4 and split large SLAT entries via `page::PAGE_MTX` at Lock Level 5).
/// - Callers must hold `HOOKS.write()` (Lock Level 2) and must not hold any lock at level `>= 3`
///   (`logs::STATE`, `slab::BUCKETS`, `page::PAGE_MTX`).
/// - Borrowing `state: &mut HookState` from `HOOKS.write()` proves **only** attachment-level
///   software serialization; it does **not** quiesce Hyper-V, peer processors, external software
///   writers, or hardware page-table walkers / A/D updaters.
///
/// # Safety
/// - **Hardware & architecture initialization:** Must execute on x86-64 hardware (unavailable
///   under Miri) in Ring -1 VMX root / SVM host VMEXIT context after [`crate::arch::init`],
///   forwarding all [`arch::guest_cr3`] preconditions.
/// - **Published shadow SLAT:** `slat::cr3::init_shadow()` must have completed (happens-before
///   this call) so `slat::cr3::shadow()` holds a valid, live, identity-mapped SLAT root matching
///   the compiled architecture (`intel` EPT or `amd` NPT).
/// - **Table mapping, lifetime, provenance, & allocator:** Every reached `SHADOW` SLAT table and
///   every guest page table reached from `arch::guest_cr3()` through `SHADOW` must satisfy
///   [`guest::translate_va_with_slat`] and [`cr3::find_split_leaf`] (live, 4 KiB-aligned,
///   initialized 512-entry tables with compatible raw provenance, no concurrent software writers
///   or conflicting Rust `&`/`&mut` references, exclusive software ownership on any overwritten
///   large `PDPTE`/`PDE` and leaf `SlatPte`, and initialized/disjoint/round-trip-mapped
///   `mem::alloc::page` when splitting is needed).
/// - **Hardware A/D, page-walk, & cache boundaries (`docs/PORTING.md` §5 #11, #36, #37):**
///   Read-only table snapshots rely on §5 #36's x86-64 single-copy-atomic boundary assumption.
///   Any in-place large-page split publication or leaf `SlatPte` `AtomicU64` `Release` commit is
///   **not** authorized by §5 #36: the caller must separately establish either hardware
///   page-walker / A/D-updater quiescence or all architectural x86-64 conditions for live entry
///   updates plus subsequent local/remote SLAT/TLB cache synchronization.
pub(in crate::slat) unsafe fn handle_page_split(
    page_gpa: PhysAddr,
    rip: u64,
    state: &mut HookState,
) -> PageSplitOutcome {
    let shadow_cr3 = cr3::shadow();
    let read_guest_cr3 = || {
        // SAFETY: Caller upholds `arch::guest_cr3` Ring -1 VMEXIT and post-`arch::init` preconditions.
        unsafe { arch::guest_cr3() }
    };
    // SAFETY: Caller upholds published-`SHADOW`, guest/SLAT table validity, allocator, non-NMI,
    // lock-hierarchy, and §5 #11 / #36 / #37 preconditions.
    unsafe { handle_page_split_with(shadow_cr3, page_gpa, rip, state, read_guest_cr3) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::defs::{PAGE_SHIFT, PAGING_ENTRY_COUNT};
    use crate::mem::alloc::page::{self, test_support::with_reserved};
    use crate::mem::map::test_override;
    use crate::mem::{map_phys, pfn_for_map};
    use crate::slat::hook::{HOOKS, HookInfo};
    use core::cell::RefCell;
    use core::ptr::NonNull;
    use shared::heap::HVA_HEAP_PAGE_COUNT;
    use std::vec::Vec;

    const MASK_4K_PFN_IN_RAW: u64 = 0x0000_FFFF_FFFF_F000;
    const MASK_2M_PFN_IN_RAW: u64 = 0x0000_FFFF_FFE0_0000;
    const MASK_1G_PFN_IN_RAW: u64 = 0x0000_FFFF_C000_0000;
    const BIT_LARGE_PAGE: u64 = 1u64 << 7;

    #[cfg(feature = "intel")]
    const NONLEAF_SLAT_FLAGS: u64 = 0x0000_0000_0000_0407; // R | W | X | UME
    #[cfg(feature = "amd")]
    const NONLEAF_SLAT_FLAGS: u64 = 0x0000_0000_0000_0007; // Present | Write | Supervisor

    /// Non-present SLAT non-leaf entry pointing to a live child table:
    /// - Intel EPT: `R=W=X=0` (`bits [2:0] == 0`) with `A=1`, `UME=1`, and high ignored bits set.
    /// - AMD NPT: `Present=0` (`bit 0 == 0`) with `Write=1`, `Supervisor=1` (`bits [2:1] == 0b11`,
    ///   so `(raw & 7) != 0` catches any EPT-style presence bug), `XD=0`, and high ignored bits.
    #[cfg(feature = "intel")]
    const fn non_present_slat_table_entry(child_pfn: u64) -> u64 {
        ((child_pfn & 0x000F_FFFF_FFFF) << 12) | (1u64 << 8) | (1u64 << 10) | (0x5A5u64 << 52)
    }

    #[cfg(feature = "amd")]
    const fn non_present_slat_table_entry(child_pfn: u64) -> u64 {
        ((child_pfn & 0x000F_FFFF_FFFF) << 12) | (1u64 << 1) | (1u64 << 2) | (0x3A5u64 << 52)
    }

    /// Minimal single-bit presence flip distinguishing Intel EPT (`R|W|X != 0`, using Execute-only
    /// bit 2 with `R=0, W=0`) from AMD NPT (ordinary bit 0 `Present`).
    #[cfg(feature = "intel")]
    const SLAT_PRESENT_BIT_ONLY: u64 = 1u64 << 2;
    #[cfg(feature = "amd")]
    const SLAT_PRESENT_BIT_ONLY: u64 = 1u64 << 0;

    /// Dedicated GPA carrier subtree `(pml4=0, pdpt=0, pde=128)` (`0x1000_0000..0x1020_0000`)
    /// reserved exclusively for synthetic guest page tables, strictly disjoint from low target
    /// PDEs (`0..64`) and large-leaf test subtrees (`pdpt >= 1`, `pml4 >= 1`).
    const GUEST_TABLE_CARRIER_BASE: u64 = make_gpa(0, 0, 128, 0, 0);
    const GUEST_TABLE_CARRIER_LIMIT: u64 = make_gpa(0, 0, 129, 0, 0);

    #[cfg(feature = "intel")]
    const INTEL_SPLIT_ATTR_MASK: u64 = 0x9600_0000_0000_077F;
    #[cfg(feature = "amd")]
    const AMD_SPLIT_1GB_ATTR_MASK: u64 = 0xF800_0000_0000_117F;
    #[cfg(feature = "amd")]
    const AMD_SPLIT_2MB_ATTR_MASK: u64 = 0xF800_0000_0000_017F;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Event {
        ReadGuestCr3,
    }

    struct Trace(RefCell<Vec<Event>>);

    impl Trace {
        fn new() -> Self {
            Self(RefCell::new(Vec::new()))
        }

        fn push(&self, ev: Event) {
            self.0.borrow_mut().push(ev);
        }

        fn take(&self) -> Vec<Event> {
            core::mem::take(&mut *self.0.borrow_mut())
        }
    }

    struct TempRunGuard {
        ptr: NonNull<u8>,
        pages: usize,
        active: bool,
    }

    impl TempRunGuard {
        fn alloc(pages: usize) -> Self {
            let ptr = page::alloc(pages).expect("temp run allocation must succeed");
            Self {
                ptr,
                pages,
                active: true,
            }
        }
    }

    impl Drop for TempRunGuard {
        fn drop(&mut self) {
            if self.active {
                self.active = false;
                // SAFETY: Exclusively owned contiguous allocation from `page::alloc(self.pages)`.
                unsafe { page::free(self.ptr.as_ptr(), self.pages) };
            }
        }
    }

    struct HooksResetGuard;

    impl Drop for HooksResetGuard {
        fn drop(&mut self) {
            let mut state = HOOKS.write();
            *state = HookState::new();
        }
    }

    fn assert_hooks_clean() {
        let state = HOOKS.read();
        assert!(state.list.is_empty());
        assert_eq!(state.list.len(), 0);
        assert_eq!(state.zero_page_hpa, 0);
        assert_eq!(state.heap_gpa, 0);
        assert_eq!(state.heap_pages, 0);
        assert!(state.hidden_pages.is_empty());
        assert_eq!(state.hidden_pages.capacity(), 0);
        assert!(state.split_exec_grants.is_empty());
        assert_eq!(state.split_exec_grants.capacity(), 0);
        assert!(state.retired_pts.is_empty());
        drop(state);
        assert_eq!(HOOKS.active_hook_count(), 0);
        assert_eq!(HOOKS.retired_pt_count(), 0);
    }

    /// Independent literal architectural grant-execute expectation (never calling production
    /// `arch::slat_perm` or `arch::slat_set_perm`):
    /// - Intel EPT: sets execute bit 2 AND MBEC user-mode-execute bit 10 (`raw | (1 << 2) | (1 << 10)`),
    ///   preserving every other bit.
    /// - AMD NPT: clears execute-disable bit 63 (`raw & !(1 << 63)`), preserving every other bit.
    const fn expected_grant_exec(raw: u64) -> u64 {
        #[cfg(feature = "intel")]
        {
            raw | (1u64 << 2) | (1u64 << 10)
        }
        #[cfg(feature = "amd")]
        {
            raw & !(1u64 << 63)
        }
    }

    const fn expected_table_slat_entry(child_pfn: u64) -> u64 {
        ((child_pfn & 0x000F_FFFF_FFFF) << 12) | NONLEAF_SLAT_FLAGS
    }

    #[cfg(feature = "intel")]
    const fn expected_split_pde2mb(large_1gb_raw: u64, idx: u64) -> u64 {
        (large_1gb_raw & INTEL_SPLIT_ATTR_MASK)
            | BIT_LARGE_PAGE
            | (large_1gb_raw & MASK_1G_PFN_IN_RAW)
            | (idx << 21)
    }

    #[cfg(feature = "amd")]
    const fn expected_split_pde2mb(large_1gb_raw: u64, idx: u64) -> u64 {
        (large_1gb_raw & AMD_SPLIT_1GB_ATTR_MASK)
            | BIT_LARGE_PAGE
            | (large_1gb_raw & MASK_1G_PFN_IN_RAW)
            | (idx << 21)
    }

    #[cfg(feature = "intel")]
    const fn expected_split_pte(large_2mb_raw: u64, idx: u64) -> u64 {
        (large_2mb_raw & INTEL_SPLIT_ATTR_MASK) | (large_2mb_raw & MASK_2M_PFN_IN_RAW) | (idx << 12)
    }

    #[cfg(feature = "amd")]
    const fn expected_split_pte(large_2mb_raw: u64, idx: u64) -> u64 {
        let pat_bit7 = ((large_2mb_raw >> 12) & 1) << 7;
        (large_2mb_raw & AMD_SPLIT_2MB_ATTR_MASK)
            | pat_bit7
            | (large_2mb_raw & MASK_2M_PFN_IN_RAW)
            | (idx << 12)
    }

    const fn make_va(pml4e: usize, pdpte: usize, pde: usize, pte: usize, off: usize) -> u64 {
        let low = (((pml4e & 0x1FF) as u64) << 39)
            | (((pdpte & 0x1FF) as u64) << 30)
            | (((pde & 0x1FF) as u64) << 21)
            | (((pte & 0x1FF) as u64) << 12)
            | ((off & 0xFFF) as u64);
        if (pml4e & 0x100) != 0 {
            low | 0xFFFF_0000_0000_0000
        } else {
            low
        }
    }

    const fn make_gpa(pml4e: usize, pdpte: usize, pde: usize, pte: usize, off: usize) -> PhysAddr {
        (((pml4e & 0x1FF) as u64) << 39)
            | (((pdpte & 0x1FF) as u64) << 30)
            | (((pde & 0x1FF) as u64) << 21)
            | (((pte & 0x1FF) as u64) << 12)
            | ((off & 0xFFF) as u64)
    }

    const fn make_cr3(root_frame: usize, non_pfn_bits: u64) -> Cr3 {
        Cr3((((root_frame as u64) & 0x000F_FFFF_FFFF) << 12) | (non_pfn_bits & !MASK_4K_PFN_IN_RAW))
    }

    const fn make_guest_cr3(pml4_gpa: u64, non_pfn_bits: u64) -> Cr3 {
        Cr3((pml4_gpa & MASK_4K_PFN_IN_RAW) | (non_pfn_bits & !MASK_4K_PFN_IN_RAW))
    }

    /// Runs `f(arena_base, reserved_pages)` inside a serialized 32 MiB page-allocator arena
    /// whose last `usable_pages` frames are available to `page::alloc`, with the thread-local
    /// identity map overridden to frame 0 (`arena_base`).
    ///
    /// # Safety
    /// Forwards the exact `page::test_support::with_reserved` and
    /// `test_override::with_identity_map` no-escape, quiescence, thread-join, and mapping
    /// contracts across normal return and panic unwind.
    unsafe fn with_page_split_arena(usable_pages: usize, f: impl FnOnce(*mut u8, usize)) {
        assert!(
            (1..=HVA_HEAP_PAGE_COUNT).contains(&usable_pages),
            "usable_pages must be in 1..={HVA_HEAP_PAGE_COUNT}"
        );
        assert!(
            test_override::base().is_none(),
            "identity-map override must be clean before installing teardown guards"
        );
        let reserved = HVA_HEAP_PAGE_COUNT - usable_pages;
        let run = || {
            assert!(
                test_override::base().is_none(),
                "identity-map override must be clean on entry"
            );
            assert_eq!(page::free_count(), usable_pages);

            let probe = page::alloc(1).expect("probe allocation must succeed");
            assert_eq!(page::index_of(probe.as_ptr()), Some(reserved));
            // SAFETY: `probe` came from the single contiguous 32 MiB arena at frame `reserved`;
            // subtracting `reserved * PAGE_SIZE` recovers frame 0 with full arena provenance.
            let arena_base = unsafe { probe.as_ptr().sub(reserved * PAGE_SIZE) };
            // SAFETY: `probe` is the exact 1-page allocation acquired above with no live aliases.
            unsafe { page::free(probe.as_ptr(), 1) };
            assert_eq!(page::free_count(), usable_pages);

            // SAFETY: `arena_base` is non-null, 4 KiB-aligned, live for the full 32 MiB arena,
            // and caller upholds no-escape, quiescence, thread-join, and bounds contracts.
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
        // SAFETY: Caller upholds the serialized no-escape, quiescence, and thread-join contract.
        unsafe { with_reserved(reserved, run) };
    }

    /// Bump-allocator over reserved frames `1..reserved` (keeping frame 0 available for explicit
    /// frame-zero tests) for constructing synthetic SLAT and non-identity guest page tables.
    struct SyntheticTables {
        next_frame: usize,
        limit_frame: usize,
        next_guest_table_gpa: u64,
        guest_tables: Vec<(u64, usize)>,
    }

    impl SyntheticTables {
        fn new(reserved_frames: usize) -> Self {
            assert!(reserved_frames >= 64);
            Self {
                next_frame: 1,
                limit_frame: reserved_frames,
                // Place guest page tables in the dedicated carrier PDE 128 (`0x1000_0000`),
                // strictly disjoint from target/large-leaf GPAs so no target mapping can clobber
                // guest-table carrier entries.
                next_guest_table_gpa: GUEST_TABLE_CARRIER_BASE,
                guest_tables: Vec::new(),
            }
        }

        fn zero_frame(frame: usize) {
            assert!(frame < HVA_HEAP_PAGE_COUNT);
            // SAFETY: `frame` is within the live 32 MiB arena under active `with_identity_map`.
            unsafe {
                map_phys::<u8>(frame * PAGE_SIZE).write_bytes(0, PAGE_SIZE);
            }
        }

        fn alloc_frame(&mut self) -> usize {
            let f = self.next_frame;
            assert!(f < self.limit_frame, "reserved synthetic frames exhausted");
            self.next_frame += 1;
            Self::zero_frame(f);
            f
        }

        fn read_word(frame: usize, idx: usize) -> u64 {
            assert!(frame < HVA_HEAP_PAGE_COUNT && idx < PAGING_ENTRY_COUNT);
            // SAFETY: In-bounds 8-byte-aligned entry inside the active synthetic RAM arena.
            unsafe { map_phys::<u64>(frame * PAGE_SIZE).add(idx).read_volatile() }
        }

        fn write_word(frame: usize, idx: usize, val: u64) {
            assert!(frame < HVA_HEAP_PAGE_COUNT && idx < PAGING_ENTRY_COUNT);
            // SAFETY: In-bounds 8-byte-aligned entry inside the active synthetic RAM arena.
            unsafe {
                map_phys::<u64>(frame * PAGE_SIZE)
                    .add(idx)
                    .write_volatile(val);
            }
        }

        fn ensure_slat_child(&mut self, table_frame: usize, idx: usize) -> usize {
            let existing = Self::read_word(table_frame, idx);
            if existing != 0 {
                assert_eq!(
                    existing & BIT_LARGE_PAGE,
                    0,
                    "refusing to interpret an existing large-page SLAT leaf as a child table"
                );
                #[cfg(feature = "intel")]
                assert_ne!(
                    existing & 0x7,
                    0,
                    "refusing to traverse a non-present EPT entry as a child table"
                );
                #[cfg(feature = "amd")]
                assert_ne!(
                    existing & 0x1,
                    0,
                    "refusing to traverse a non-present NPT entry as a child table"
                );
                let pa = (existing & MASK_4K_PFN_IN_RAW) as usize;
                assert!(pa.is_multiple_of(PAGE_SIZE));
                let child_frame = pa / PAGE_SIZE;
                assert!(
                    child_frame < HVA_HEAP_PAGE_COUNT,
                    "existing SLAT child table frame {child_frame} lies outside synthetic RAM"
                );
                child_frame
            } else {
                let child = self.alloc_frame();
                Self::write_word(table_frame, idx, expected_table_slat_entry(child as u64));
                child
            }
        }

        fn map_slat_4k(
            &mut self,
            slat_pml4_frame: usize,
            gpa: PhysAddr,
            leaf_raw: u64,
        ) -> (usize, usize) {
            let va = VirtAddr(gpa);
            let pdpt = self.ensure_slat_child(slat_pml4_frame, va.pml4e());
            let pd = self.ensure_slat_child(pdpt, va.pdpte());
            let pt = self.ensure_slat_child(pd, va.pde());
            Self::write_word(pt, va.pte(), leaf_raw);
            (pt, va.pte())
        }

        fn map_slat_2m(
            &mut self,
            slat_pml4_frame: usize,
            gpa: PhysAddr,
            large_2m_raw: u64,
        ) -> (usize, usize) {
            assert_ne!(
                large_2m_raw & BIT_LARGE_PAGE,
                0,
                "map_slat_2m requires a 2 MiB large-page leaf entry"
            );
            let va = VirtAddr(gpa);
            let pdpt = self.ensure_slat_child(slat_pml4_frame, va.pml4e());
            let pd = self.ensure_slat_child(pdpt, va.pdpte());
            assert_eq!(
                Self::read_word(pd, va.pde()),
                0,
                "map_slat_2m target PDE slot must be empty before installing a large leaf"
            );
            Self::write_word(pd, va.pde(), large_2m_raw);
            (pd, va.pde())
        }

        fn map_slat_1g(
            &mut self,
            slat_pml4_frame: usize,
            gpa: PhysAddr,
            large_1g_raw: u64,
        ) -> (usize, usize) {
            assert_ne!(
                large_1g_raw & BIT_LARGE_PAGE,
                0,
                "map_slat_1g requires a 1 GiB large-page leaf entry"
            );
            let va = VirtAddr(gpa);
            let pdpt = self.ensure_slat_child(slat_pml4_frame, va.pml4e());
            assert_eq!(
                Self::read_word(pdpt, va.pdpte()),
                0,
                "map_slat_1g target PDPTE slot must be empty before installing a large leaf"
            );
            Self::write_word(pdpt, va.pdpte(), large_1g_raw);
            (pdpt, va.pdpte())
        }

        fn alloc_guest_table(&mut self, slat_pml4_frame: usize) -> (u64, usize) {
            let gpa = self.next_guest_table_gpa;
            assert!(
                gpa < GUEST_TABLE_CARRIER_LIMIT,
                "guest table carrier GPA subtree exhausted"
            );
            self.next_guest_table_gpa += PAGE_SIZE as u64;
            let hpa_frame = self.alloc_frame();
            self.map_slat_4k(
                slat_pml4_frame,
                gpa,
                expected_table_slat_entry(hpa_frame as u64),
            );
            self.guest_tables.push((gpa, hpa_frame));
            (gpa, hpa_frame)
        }

        fn guest_table_frame(&self, gpa: u64) -> usize {
            self.guest_tables
                .iter()
                .find_map(|&(g, f)| (g == gpa).then_some(f))
                .expect("guest table GPA must be registered")
        }

        fn ensure_guest_child(
            &mut self,
            slat_pml4_frame: usize,
            table_frame: usize,
            idx: usize,
        ) -> usize {
            let existing = Self::read_word(table_frame, idx);
            if existing != 0 {
                assert_eq!(
                    existing & BIT_LARGE_PAGE,
                    0,
                    "refusing to interpret a large guest leaf as a child guest table"
                );
                assert_ne!(
                    existing & 0x1,
                    0,
                    "refusing to traverse a non-present guest entry as a child table"
                );
                let child_gpa = existing & MASK_4K_PFN_IN_RAW;
                self.guest_table_frame(child_gpa)
            } else {
                let (child_gpa, child_frame) = self.alloc_guest_table(slat_pml4_frame);
                Self::write_word(table_frame, idx, child_gpa | 0x3);
                child_frame
            }
        }

        fn map_guest_4k_returning_pd_pt(
            &mut self,
            slat_pml4_frame: usize,
            guest_pml4_gpa: u64,
            va_raw: u64,
            leaf_gpa: PhysAddr,
        ) -> (usize, usize, usize, usize) {
            let va = VirtAddr(va_raw);
            let pml4 = self.guest_table_frame(guest_pml4_gpa);
            let pdpt = self.ensure_guest_child(slat_pml4_frame, pml4, va.pml4e());
            let pd = self.ensure_guest_child(slat_pml4_frame, pdpt, va.pdpte());
            let pt = self.ensure_guest_child(slat_pml4_frame, pd, va.pde());
            Self::write_word(pt, va.pte(), (leaf_gpa & MASK_4K_PFN_IN_RAW) | 0x3);
            (pd, va.pde(), pt, va.pte())
        }

        fn map_guest_4k(
            &mut self,
            slat_pml4_frame: usize,
            guest_pml4_gpa: u64,
            va_raw: u64,
            leaf_gpa: PhysAddr,
        ) {
            let _ = self.map_guest_4k_returning_pd_pt(
                slat_pml4_frame,
                guest_pml4_gpa,
                va_raw,
                leaf_gpa,
            );
        }
    }

    #[cfg(feature = "intel")]
    const fn rich_nx_4k_leaf(pfn: u64) -> u64 {
        // R=1, W=1, X=0, MT=6 (WB), IPAT=1, A=1, D=1, UME=1, verify_guest_paging, paging_write,
        // supervisor_shadow_stack, sub_page_write_permissions, suppress_ve, plus ignored bit 11.
        ((pfn & 0x000F_FFFF_FFFF) << 12) | 0x0000_0000_0000_0F73 | 0xB600_0000_0000_0000
    }

    #[cfg(feature = "amd")]
    const fn rich_nx_4k_leaf(pfn: u64) -> u64 {
        // Present=1, Write=1, Supervisor=1, PWT=1, PCD=1, A=1, D=1, PAT=1, Global=1,
        // ignored_1=0b10, restart=1, ignored_2=0x55, PKEY=0xA, XD=1 (bit 63).
        ((pfn & 0x000F_FFFF_FFFF) << 12) | 0x0000_0000_0000_0BFF | 0xD550_0000_0000_0000
    }

    #[cfg(feature = "intel")]
    const fn rich_nx_2m_leaf(pfn_2m: u64) -> u64 {
        ((pfn_2m & 0x07FF_FFFF) << 21)
            | BIT_LARGE_PAGE
            | 0x0000_0000_0000_0773
            | 0x9600_0000_0000_0000
    }

    #[cfg(feature = "amd")]
    const fn rich_nx_2m_leaf(pfn_2m: u64) -> u64 {
        // PAT at bit 12 (translates to bit 7 on 4 KiB split), XD=1, PKEY=0xA.
        ((pfn_2m & 0x07FF_FFFF) << 21)
            | BIT_LARGE_PAGE
            | 0x0000_0000_0000_117F
            | 0xD000_0000_0000_0000
    }

    #[cfg(feature = "intel")]
    const fn rich_nx_1g_leaf(pfn_1g: u64) -> u64 {
        ((pfn_1g & 0x3_FFFF) << 30) | BIT_LARGE_PAGE | 0x0000_0000_0000_0773 | 0x9600_0000_0000_0000
    }

    #[cfg(feature = "amd")]
    const fn rich_nx_1g_leaf(pfn_1g: u64) -> u64 {
        ((pfn_1g & 0x3_FFFF) << 30) | BIT_LARGE_PAGE | 0x0000_0000_0000_117F | 0xD000_0000_0000_0000
    }

    #[test]
    fn offset_boundary_4080_4081_4095_and_early_guard_skips_guest_cr3() {
        // SAFETY: Serialized single-threaded test; all allocations and pointers stay within the
        // closure and drop before arena teardown.
        unsafe {
            with_page_split_arena(16, |_base, reserved| {
                let mut tables = SyntheticTables::new(reserved);
                let shadow_pml4 = tables.alloc_frame();
                let shadow_cr3 = make_cr3(shadow_pml4, 0x005E);
                let (guest_pml4_gpa, _) = tables.alloc_guest_table(shadow_pml4);
                let guest_cr3 = make_guest_cr3(guest_pml4_gpa, 0x0018);

                let rip_page_va = make_va(1, 2, 3, 4, 0);
                let next_page_va = rip_page_va + PAGE_SIZE as u64;
                let hooked_gpa = make_gpa(0, 0, 2, 5, 0);
                let target_gpa = make_gpa(0, 0, 2, 6, 0);

                tables.map_guest_4k(shadow_pml4, guest_pml4_gpa, rip_page_va, hooked_gpa);
                tables.map_guest_4k(shadow_pml4, guest_pml4_gpa, next_page_va, target_gpa);

                let nx_word = rich_nx_4k_leaf(0x12345);
                let (target_pt, target_pte_idx) =
                    tables.map_slat_4k(shadow_pml4, target_gpa, nx_word);

                let mut state = HookState::new();
                assert_eq!(
                    state.list.push_front(HookInfo {
                        gpa: hooked_gpa,
                        original_hpa: 0x10_0000,
                        shadow_hpa: 0x20_0000,
                        shadow_owned: false,
                        ..HookInfo::default()
                    }),
                    Ok(())
                );

                // Offsets < 4081 (including 0, 4079, and exact threshold-1 = 4080) must return
                // early without calling `read_guest_cr3` or modifying `target_gpa`'s PTE.
                for off in [0usize, 1, 4079, 4080] {
                    let trace = Trace::new();
                    let rip = rip_page_va | (off as u64);
                    // SAFETY: Valid synthetic tables under active `with_identity_map`.
                    let outcome = handle_page_split_with(
                        shadow_cr3,
                        target_gpa,
                        rip,
                        &mut state,
                        || {
                            trace.push(Event::ReadGuestCr3);
                            guest_cr3
                        },
                    );
                    assert_eq!(outcome, PageSplitOutcome::NothingToDo);
                    assert!(trace.take().is_empty());
                    assert_eq!(
                        SyntheticTables::read_word(target_pt, target_pte_idx),
                        nx_word
                    );
                    assert!(state.split_exec_grants.is_empty());
                }

                // Positive controls at offsets 4081 (exact boundary) and 4095 (page end).
                for off in [4081usize, 4095] {
                    SyntheticTables::write_word(target_pt, target_pte_idx, nx_word);
                    let trace = Trace::new();
                    let rip = rip_page_va | (off as u64);
                    // SAFETY: Valid synthetic tables under active `with_identity_map`.
                    let outcome = handle_page_split_with(
                        shadow_cr3,
                        target_gpa,
                        rip,
                        &mut state,
                        || {
                            trace.push(Event::ReadGuestCr3);
                            guest_cr3
                        },
                    );
                    assert_eq!(outcome, PageSplitOutcome::NewlyGranted);
                    assert_eq!(trace.take(), [Event::ReadGuestCr3]);
                    assert_eq!(
                        SyntheticTables::read_word(target_pt, target_pte_idx),
                        expected_grant_exec(nx_word)
                    );
                    assert_eq!(
                        state.split_exec_grants.as_slice(),
                        &[SplitExecGrant {
                            hook_gpa: hooked_gpa,
                            page_gpa: target_gpa,
                        }]
                    );
                }

                // Next-page-only boundary witness: current page maps to a NON-HOOKED GPA
                // (`unhooked_gpa`, which is the faulting target page) while only the next virtual
                // page maps to `hooked_gpa`.
                let next_only_va = make_va(1, 2, 4, 4, 0);
                let unhooked_gpa = make_gpa(0, 0, 2, 7, 0);
                let (unhooked_pt, unhooked_pte_idx) =
                    tables.map_slat_4k(shadow_pml4, unhooked_gpa, nx_word);
                tables.map_guest_4k(shadow_pml4, guest_pml4_gpa, next_only_va, unhooked_gpa);
                tables.map_guest_4k(
                    shadow_pml4,
                    guest_pml4_gpa,
                    next_only_va + PAGE_SIZE as u64,
                    hooked_gpa,
                );

                // Offset 4080: early guard stops before reading `guest_cr3` and leaves PTE NX.
                SyntheticTables::write_word(unhooked_pt, unhooked_pte_idx, nx_word);
                let trace = Trace::new();
                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                let outcome = handle_page_split_with(
                    shadow_cr3,
                    unhooked_gpa,
                    next_only_va | 4080u64,
                    &mut state,
                    || {
                        trace.push(Event::ReadGuestCr3);
                        guest_cr3
                    },
                );
                assert_eq!(outcome, PageSplitOutcome::NothingToDo);
                assert!(trace.take().is_empty());
                assert_eq!(
                    SyntheticTables::read_word(unhooked_pt, unhooked_pte_idx),
                    nx_word
                );

                // Offsets 4081 and 4095: next-page lookup matches `hooked_gpa` and grants execute
                // on `unhooked_gpa` (`rip_page`).
                for off in [4081usize, 4095] {
                    SyntheticTables::write_word(unhooked_pt, unhooked_pte_idx, nx_word);
                    let trace = Trace::new();
                    let rip = next_only_va | (off as u64);
                    // SAFETY: Valid synthetic tables under active `with_identity_map`.
                    let outcome = handle_page_split_with(
                        shadow_cr3,
                        unhooked_gpa,
                        rip,
                        &mut state,
                        || {
                            trace.push(Event::ReadGuestCr3);
                            guest_cr3
                        },
                    );
                    assert_eq!(outcome, PageSplitOutcome::NewlyGranted);
                    assert_eq!(trace.take(), [Event::ReadGuestCr3]);
                    assert_eq!(
                        SyntheticTables::read_word(unhooked_pt, unhooked_pte_idx),
                        expected_grant_exec(nx_word)
                    );
                }
                assert_eq!(
                    state.split_exec_grants.as_slice(),
                    &[
                        SplitExecGrant {
                            hook_gpa: hooked_gpa,
                            page_gpa: target_gpa,
                        },
                        SplitExecGrant {
                            hook_gpa: hooked_gpa,
                            page_gpa: unhooked_gpa,
                        },
                    ]
                );
            });
        }
    }

    #[test]
    fn next_page_va_u64_wrap_from_top_page_to_zero() {
        // SAFETY: Serialized single-threaded test; all allocations and pointers stay within the
        // closure and drop before arena teardown.
        unsafe {
            with_page_split_arena(16, |_base, reserved| {
                let mut tables = SyntheticTables::new(reserved);
                let shadow_pml4 = tables.alloc_frame();
                let shadow_cr3 = make_cr3(shadow_pml4, 0x005E);
                let (guest_pml4_gpa, _) = tables.alloc_guest_table(shadow_pml4);
                let guest_cr3 = make_guest_cr3(guest_pml4_gpa, 0);

                // Top 64-bit page: 0xFFFF_FFFF_FFFF_F000 (pml4=511, pdpt=511, pd=511, pt=511).
                let top_page_va = 0xFFFF_FFFF_FFFF_F000u64;
                let target_gpa = make_gpa(0, 0, 3, 1, 0);
                let hooked_gpa = make_gpa(0, 0, 3, 2, 0);

                tables.map_guest_4k(shadow_pml4, guest_pml4_gpa, top_page_va, target_gpa);
                let nx_word = rich_nx_4k_leaf(0x22222);
                let (target_pt, target_idx) = tables.map_slat_4k(shadow_pml4, target_gpa, nx_word);

                let mut state = HookState::new();
                assert_eq!(
                    state.list.push_front(HookInfo {
                        gpa: hooked_gpa,
                        original_hpa: 0x30_0000,
                        shadow_hpa: 0x40_0000,
                        shadow_owned: false,
                        ..HookInfo::default()
                    }),
                    Ok(())
                );

                // Negative control: VA 0x0 is unmapped -> top-page wrap produces 0x0 -> no match.
                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3,
                        target_gpa,
                        0xFFFF_FFFF_FFFF_FFFFu64,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::NothingToDo
                );
                assert_eq!(SyntheticTables::read_word(target_pt, target_idx), nx_word);

                // Now map VA 0x0000_0000_0000_0000 -> hooked_gpa.
                tables.map_guest_4k(shadow_pml4, guest_pml4_gpa, 0, hooked_gpa);

                // Negative boundary control AFTER VA 0 is mapped: 0xFFFF_FFFF_FFFF_FFF0 has
                // offset 4080 (< 4081), so it must stop before querying `guest_cr3` or wrapping
                // to VA 0.
                let trace = Trace::new();
                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3,
                        target_gpa,
                        0xFFFF_FFFF_FFFF_FFF0u64,
                        &mut state,
                        || {
                            trace.push(Event::ReadGuestCr3);
                            guest_cr3
                        },
                    ),
                    PageSplitOutcome::NothingToDo
                );
                assert!(trace.take().is_empty());
                assert_eq!(SyntheticTables::read_word(target_pt, target_idx), nx_word);

                // Positive wrap controls: both 0x...FFF1 (offset 4081) and 0x...FFFF (offset 4095)
                // wrap `(rip & !0xFFF).wrapping_add(0x1000)` to 0 and match the hooked page.
                for rip in [0xFFFF_FFFF_FFFF_FFF1u64, 0xFFFF_FFFF_FFFF_FFFFu64] {
                    SyntheticTables::write_word(target_pt, target_idx, nx_word);
                    // SAFETY: Valid synthetic tables under active `with_identity_map`.
                    assert_eq!(
                        handle_page_split_with(shadow_cr3, target_gpa, rip, &mut state, || {
                            guest_cr3
                        }),
                        PageSplitOutcome::NewlyGranted
                    );
                    assert_eq!(
                        SyntheticTables::read_word(target_pt, target_idx),
                        expected_grant_exec(nx_word)
                    );
                }
                assert_eq!(
                    state.split_exec_grants.as_slice(),
                    &[SplitExecGrant {
                        hook_gpa: hooked_gpa,
                        page_gpa: target_gpa,
                    }]
                );
            });
        }
    }

    #[test]
    fn current_and_next_gpa_zero_sentinels_unaligned_and_duplicate_hooks() {
        // SAFETY: Serialized single-threaded test; all allocations and pointers stay within the
        // closure and drop before arena teardown.
        unsafe {
            with_page_split_arena(16, |_base, reserved| {
                let mut tables = SyntheticTables::new(reserved);
                let shadow_pml4 = tables.alloc_frame();
                let shadow_cr3 = make_cr3(shadow_pml4, 0x005E);
                let (guest_pml4_gpa, _) = tables.alloc_guest_table(shadow_pml4);
                let guest_cr3 = make_guest_cr3(guest_pml4_gpa, 0);

                let target_gpa = make_gpa(0, 0, 4, 10, 0);
                let nx_word = rich_nx_4k_leaf(0x33333);
                let (target_pt, target_idx) = tables.map_slat_4k(shadow_pml4, target_gpa, nx_word);

                let hooked_gpa = make_gpa(0, 0, 4, 20, 0);
                let unhooked_gpa = make_gpa(0, 0, 4, 21, 0);

                // Keep GPA 0's SLAT mapping viable (nonzero HPA backing) so zero-GPA sentinel
                // rejections cannot be masked by an unmapped GPA 0 in SLAT.
                tables.map_slat_4k(shadow_pml4, 0, rich_nx_4k_leaf(0x0000_0000_0700));

                // Populate duplicates and unaligned offsets (including page-0 entries).
                let e_zero_exact = HookInfo {
                    gpa: 0,
                    original_hpa: 0x1000,
                    shadow_hpa: 0x2000,
                    shadow_owned: false,
                    ..HookInfo::default()
                };
                let e_zero_unaligned = HookInfo {
                    gpa: 0x0ABC,
                    original_hpa: 0x3000,
                    shadow_hpa: 0x4000,
                    shadow_owned: false,
                    ..HookInfo::default()
                };
                let e_dup_1 = HookInfo {
                    gpa: hooked_gpa | 0x0123,
                    original_hpa: 0x5000,
                    shadow_hpa: 0x6000,
                    shadow_owned: false,
                    ..HookInfo::default()
                };
                let e_dup_2 = HookInfo {
                    gpa: hooked_gpa | 0x0FFF,
                    original_hpa: 0x7000,
                    shadow_hpa: 0x8000,
                    shadow_owned: false,
                    ..HookInfo::default()
                };

                let mut state = HookState::new();
                for entry in [e_zero_exact, e_zero_unaligned, e_dup_1, e_dup_2] {
                    assert_eq!(state.list.push_front(entry), Ok(()));
                }
                let expected_list: Vec<HookInfo> = state.list.iter().copied().collect();

                // 1. Both current and next VAs unmapped -> both translate to 0 -> zero sentinel
                //    prevents matching `e_zero_exact` / `e_zero_unaligned`.
                let unmapped_va = make_va(2, 0, 0, 0, 0xFF1);
                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3,
                        target_gpa,
                        unmapped_va,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::NothingToDo
                );
                assert_eq!(SyntheticTables::read_word(target_pt, target_idx), nx_word);

                // 1b. Isolated `rip_gpa == 0` sentinel: current VA is unmapped (`rip_gpa == 0`),
                //     while next VA maps to `target_gpa`, GPA 0 is hooked in `state.list`, and
                //     GPA 0 has a viable SLAT mapping -> removing `rip_gpa != 0` would match
                //     `e_zero_*` and grant execute on `target_gpa`.
                let va_curr_zero_next_target = make_va(2, 0, 6, 0, 0);
                tables.map_guest_4k(
                    shadow_pml4,
                    guest_pml4_gpa,
                    va_curr_zero_next_target + PAGE_SIZE as u64,
                    target_gpa,
                );
                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3,
                        target_gpa,
                        va_curr_zero_next_target | 0xFF1,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::NothingToDo
                );
                assert_eq!(SyntheticTables::read_word(target_pt, target_idx), nx_word);

                // 2. Current VA maps to `target_gpa`, next VA (offset 0) maps to guest frame 0
                //    so `next_gpa == 0` -> zero sentinel MUST NOT match `e_zero_*`!
                let va_next_is_frame0 = make_va(2, 0, 1, 0, 0);
                tables.map_guest_4k(shadow_pml4, guest_pml4_gpa, va_next_is_frame0, target_gpa);
                tables.map_guest_4k(
                    shadow_pml4,
                    guest_pml4_gpa,
                    va_next_is_frame0 + PAGE_SIZE as u64,
                    0,
                );
                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3,
                        target_gpa,
                        va_next_is_frame0 | 0xFF5,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::NothingToDo
                );
                assert_eq!(SyntheticTables::read_word(target_pt, target_idx), nx_word);

                // 3. Current VA (offset 0xFF1) maps to guest frame 0 -> `rip_gpa == 0x0FF1 != 0`
                //    -> masks to page 0 and matches `e_zero_*`, while next VA maps to `target_gpa`
                //    -> grants execute on `target_gpa`!
                let va_curr_is_frame0 = make_va(2, 0, 2, 0, 0);
                tables.map_guest_4k(shadow_pml4, guest_pml4_gpa, va_curr_is_frame0, 0);
                tables.map_guest_4k(
                    shadow_pml4,
                    guest_pml4_gpa,
                    va_curr_is_frame0 + PAGE_SIZE as u64,
                    target_gpa,
                );
                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3,
                        target_gpa,
                        va_curr_is_frame0 | 0xFF1,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::NewlyGranted
                );
                assert_eq!(
                    SyntheticTables::read_word(target_pt, target_idx),
                    expected_grant_exec(nx_word)
                );

                // 4. Current VA maps to `target_gpa`, next VA maps to hooked GPA (matched via
                //    page-masked duplicate entries `e_dup_1`/`e_dup_2`) -> grants execute.
                SyntheticTables::write_word(target_pt, target_idx, nx_word);
                let va_curr_target_next_hooked = make_va(2, 0, 3, 0, 0);
                tables.map_guest_4k(
                    shadow_pml4,
                    guest_pml4_gpa,
                    va_curr_target_next_hooked,
                    target_gpa,
                );
                tables.map_guest_4k(
                    shadow_pml4,
                    guest_pml4_gpa,
                    va_curr_target_next_hooked + PAGE_SIZE as u64,
                    hooked_gpa,
                );
                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3,
                        target_gpa,
                        va_curr_target_next_hooked | 0xFFF,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::NewlyGranted
                );
                assert_eq!(
                    SyntheticTables::read_word(target_pt, target_idx),
                    expected_grant_exec(nx_word)
                );

                // 5. Negative control: current VA maps to hooked GPA while next VA is unmapped ->
                //    `target_gpa` does NOT match `rip_page` or `next_page`, so NO grant occurs.
                SyntheticTables::write_word(target_pt, target_idx, nx_word);
                let va_curr_hooked_next_unmapped = make_va(2, 0, 4, 0, 0);
                tables.map_guest_4k(
                    shadow_pml4,
                    guest_pml4_gpa,
                    va_curr_hooked_next_unmapped,
                    hooked_gpa,
                );
                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3,
                        target_gpa,
                        va_curr_hooked_next_unmapped | 0xFF1,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::NothingToDo
                );
                assert_eq!(SyntheticTables::read_word(target_pt, target_idx), nx_word);

                // 6. Non-present ordinary guest paging entries with Write=1, User=1 (`0x6`)
                //    pointing to a viable hooked guest chain must still translate to 0 (rejecting
                //    EPT-style R|W|X presence in ordinary guest paging), while flipping ONLY bit 0
                //    (`Present=1`) grants execute.
                let va_guest_np = make_va(2, 0, 5, 0, 0);
                let (g_pd, g_pde_idx, g_pt, g_pte_idx) = tables.map_guest_4k_returning_pd_pt(
                    shadow_pml4,
                    guest_pml4_gpa,
                    va_guest_np,
                    hooked_gpa,
                );
                tables.map_guest_4k(
                    shadow_pml4,
                    guest_pml4_gpa,
                    va_guest_np + PAGE_SIZE as u64,
                    target_gpa,
                );

                // 6a. Non-present guest PDE (`Present=0, Write=1, User=1`) -> no grant.
                let present_guest_pde = SyntheticTables::read_word(g_pd, g_pde_idx);
                let np_wu_guest_pde = (present_guest_pde & !0x1) | 0x6;
                SyntheticTables::write_word(g_pd, g_pde_idx, np_wu_guest_pde);
                SyntheticTables::write_word(target_pt, target_idx, nx_word);
                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3,
                        target_gpa,
                        va_guest_np | 0xFF1,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::NothingToDo
                );
                assert_eq!(SyntheticTables::read_word(target_pt, target_idx), nx_word);

                // Positive control: flip ONLY bit 0 (`Present=1`) on the guest PDE -> grants exec.
                SyntheticTables::write_word(g_pd, g_pde_idx, np_wu_guest_pde | 0x1);
                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3,
                        target_gpa,
                        va_guest_np | 0xFF1,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::NewlyGranted
                );
                assert_eq!(
                    SyntheticTables::read_word(target_pt, target_idx),
                    expected_grant_exec(nx_word)
                );

                // 6b. Non-present guest PTE (`Present=0, Write=1, User=1`) with valid unhooked
                //     next page -> no grant; flipping ONLY bit 0 (`Present=1`) grants execute.
                let present_guest_pte = SyntheticTables::read_word(g_pt, g_pte_idx);
                let np_wu_guest_pte = (present_guest_pte & !0x1) | 0x6;
                SyntheticTables::write_word(g_pt, g_pte_idx, np_wu_guest_pte);
                SyntheticTables::write_word(target_pt, target_idx, nx_word);
                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3,
                        target_gpa,
                        va_guest_np | 0xFF1,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::NothingToDo
                );
                assert_eq!(SyntheticTables::read_word(target_pt, target_idx), nx_word);

                SyntheticTables::write_word(g_pt, g_pte_idx, np_wu_guest_pte | 0x1);
                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3,
                        target_gpa,
                        va_guest_np | 0xFF1,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::NewlyGranted
                );
                assert_eq!(
                    SyntheticTables::read_word(target_pt, target_idx),
                    expected_grant_exec(nx_word)
                );
                let _ = unhooked_gpa;

                // Duplicate and unaligned hook entries must remain completely intact in order.
                let after_list: Vec<HookInfo> = state.list.iter().copied().collect();
                assert_eq!(after_list, expected_list);
            });
        }
    }

    #[test]
    fn selected_shadow_root_vs_wrong_root_in_synthetic_ram() {
        // SAFETY: Serialized single-threaded test; all allocations and pointers stay within the
        // closure and drop before arena teardown.
        unsafe {
            with_page_split_arena(16, |_base, reserved| {
                let mut tables = SyntheticTables::new(reserved);
                let arena_bytes = (HVA_HEAP_PAGE_COUNT * PAGE_SIZE) as u64;
                let frame_pa = |frame: usize| {
                    let pa = (frame * PAGE_SIZE) as u64;
                    assert!(pa < arena_bytes, "poison GPA must lie inside 32 MiB RAM");
                    pa
                };

                let shadow_pml4 = tables.alloc_frame();
                let wrong_pml4 = tables.alloc_frame();
                let shadow_cr3 = make_cr3(shadow_pml4, 0x005E);
                let wrong_cr3 = make_cr3(wrong_pml4, 0x001E);

                // Allocate live in-bounds poison frames whose exact HPAs equal the guest-table GPAs
                // so identity shortcuts read initialized in-bounds tables instead of out-of-bounds
                // memory. Dedicated poison descendants are mapped under the relevant SLAT roots as
                // well as identity-backed, and never point back to genuine child GPAs so single-
                // level PDPT/PD shortcuts cannot reconverge onto the real guest chain.
                let poison_pml4 = tables.alloc_frame();
                let poison_pdpt = tables.alloc_frame();
                let poison_pd = tables.alloc_frame();
                let poison_pt = tables.alloc_frame();
                let guest_pml4_gpa = frame_pa(poison_pml4);
                let poison_pdpt_gpa = frame_pa(poison_pdpt);
                let poison_pd_gpa = frame_pa(poison_pd);
                let poison_pt_gpa = frame_pa(poison_pt);

                // Distinct backing frames for `shadow_cr3` vs `wrong_cr3` mapped at the SAME
                // in-bounds `guest_pml4_gpa`.
                let shadow_guest_pml4 = tables.alloc_frame();
                let wrong_guest_pml4 = tables.alloc_frame();
                tables.map_slat_4k(
                    shadow_pml4,
                    guest_pml4_gpa,
                    expected_table_slat_entry(shadow_guest_pml4 as u64),
                );
                tables.map_slat_4k(
                    wrong_pml4,
                    guest_pml4_gpa,
                    expected_table_slat_entry(wrong_guest_pml4 as u64),
                );

                // Map the shared top-level PML4 poison descendants in BOTH SLAT roots (identity-
                // backed) so a PML4-only identity shortcut followed by normal SLAT translation of
                // PDPT/PD/PT stays viable and reaches `poison_pt` instead of stopping at an
                // unmapped SLAT entry.
                for root_pml4 in [shadow_pml4, wrong_pml4] {
                    tables.map_slat_4k(
                        root_pml4,
                        poison_pdpt_gpa,
                        expected_table_slat_entry(poison_pdpt as u64),
                    );
                    tables.map_slat_4k(
                        root_pml4,
                        poison_pd_gpa,
                        expected_table_slat_entry(poison_pd as u64),
                    );
                    tables.map_slat_4k(
                        root_pml4,
                        poison_pt_gpa,
                        expected_table_slat_entry(poison_pt as u64),
                    );
                }

                // In-bounds poison frames backing `shadow`'s intermediate guest-table GPAs
                // (distinct from `shadow`'s actual SLAT-mapped guest tables), plus dedicated
                // non-reconverging poison descendants mapped under `shadow_pml4` and identity.
                let shadow_pdpt_id_poison = tables.alloc_frame();
                let shadow_pd_id_poison = tables.alloc_frame();
                let shadow_pt_id_poison = tables.alloc_frame();
                let shadow_guest_pdpt_gpa = frame_pa(shadow_pdpt_id_poison);
                let shadow_guest_pd_gpa = frame_pa(shadow_pd_id_poison);
                let shadow_guest_pt_gpa = frame_pa(shadow_pt_id_poison);
                let shadow_poison_desc_pd = tables.alloc_frame();
                let shadow_poison_desc_pt = tables.alloc_frame();
                let shadow_poison_desc_pd_gpa = frame_pa(shadow_poison_desc_pd);
                let shadow_poison_desc_pt_gpa = frame_pa(shadow_poison_desc_pt);
                let shadow_guest_pdpt = tables.alloc_frame();
                let shadow_guest_pd = tables.alloc_frame();
                let shadow_guest_pt = tables.alloc_frame();
                tables.map_slat_4k(
                    shadow_pml4,
                    shadow_guest_pdpt_gpa,
                    expected_table_slat_entry(shadow_guest_pdpt as u64),
                );
                tables.map_slat_4k(
                    shadow_pml4,
                    shadow_guest_pd_gpa,
                    expected_table_slat_entry(shadow_guest_pd as u64),
                );
                tables.map_slat_4k(
                    shadow_pml4,
                    shadow_guest_pt_gpa,
                    expected_table_slat_entry(shadow_guest_pt as u64),
                );
                tables.map_slat_4k(
                    shadow_pml4,
                    shadow_poison_desc_pd_gpa,
                    expected_table_slat_entry(shadow_poison_desc_pd as u64),
                );
                tables.map_slat_4k(
                    shadow_pml4,
                    shadow_poison_desc_pt_gpa,
                    expected_table_slat_entry(shadow_poison_desc_pt as u64),
                );

                // In-bounds poison frames backing `wrong`'s intermediate guest-table GPAs
                // (distinct from `wrong`'s actual SLAT-mapped guest tables), plus dedicated
                // non-reconverging poison descendants mapped under `wrong_pml4` and identity.
                let wrong_pdpt_id_poison = tables.alloc_frame();
                let wrong_pd_id_poison = tables.alloc_frame();
                let wrong_pt_id_poison = tables.alloc_frame();
                let wrong_guest_pdpt_gpa = frame_pa(wrong_pdpt_id_poison);
                let wrong_guest_pd_gpa = frame_pa(wrong_pd_id_poison);
                let wrong_guest_pt_gpa = frame_pa(wrong_pt_id_poison);
                let wrong_poison_desc_pd = tables.alloc_frame();
                let wrong_poison_desc_pt = tables.alloc_frame();
                let wrong_poison_desc_pd_gpa = frame_pa(wrong_poison_desc_pd);
                let wrong_poison_desc_pt_gpa = frame_pa(wrong_poison_desc_pt);
                let wrong_guest_pdpt = tables.alloc_frame();
                let wrong_guest_pd = tables.alloc_frame();
                let wrong_guest_pt = tables.alloc_frame();
                tables.map_slat_4k(
                    wrong_pml4,
                    wrong_guest_pdpt_gpa,
                    expected_table_slat_entry(wrong_guest_pdpt as u64),
                );
                tables.map_slat_4k(
                    wrong_pml4,
                    wrong_guest_pd_gpa,
                    expected_table_slat_entry(wrong_guest_pd as u64),
                );
                tables.map_slat_4k(
                    wrong_pml4,
                    wrong_guest_pt_gpa,
                    expected_table_slat_entry(wrong_guest_pt as u64),
                );
                tables.map_slat_4k(
                    wrong_pml4,
                    wrong_poison_desc_pd_gpa,
                    expected_table_slat_entry(wrong_poison_desc_pd as u64),
                );
                tables.map_slat_4k(
                    wrong_pml4,
                    wrong_poison_desc_pt_gpa,
                    expected_table_slat_entry(wrong_poison_desc_pt as u64),
                );

                // VA pair 1 (`7 -> 8`): hooked under `shadow_cr3`, unhooked under `wrong_cr3`.
                // VA pair 2 (`9 -> 10`): unhooked under `shadow_cr3`, hooked under `wrong_cr3`.
                let rip_va_1 = make_va(0, 0, 0, 7, 0);
                let next_va_1 = make_va(0, 0, 0, 8, 0);
                let rip_va_2 = make_va(0, 0, 0, 9, 0);
                let next_va_2 = make_va(0, 0, 0, 10, 0);
                assert_eq!(
                    (rip_va_1 & PAGE_ALIGN_MASK).wrapping_add(PAGE_SIZE as u64),
                    next_va_1
                );
                assert_eq!(
                    (rip_va_2 & PAGE_ALIGN_MASK).wrapping_add(PAGE_SIZE as u64),
                    next_va_2
                );
                let unhooked_gpa = make_gpa(0, 0, 5, 1, 0);
                let hooked_gpa = make_gpa(0, 0, 5, 2, 0);
                // `target_gpa` is `unhooked_gpa` (the current instruction page straddling into
                // `hooked_gpa`).
                let target_gpa = unhooked_gpa;

                // Shared top-level PML4 poison chain at `guest_pml4_gpa`: maps current slots
                // (7, 9) to `target_gpa` and next slots (8, 10) to `hooked_gpa` and is SLAT-mapped
                // in both roots. This distinguishes the negative paths (`wrong_cr3` on VA pair 1,
                // `shadow_cr3` on VA pair 2) under a PML4-only or full-walk identity shortcut.
                SyntheticTables::write_word(poison_pml4, 0, poison_pdpt_gpa | 0x3);
                SyntheticTables::write_word(poison_pdpt, 0, poison_pd_gpa | 0x3);
                SyntheticTables::write_word(poison_pd, 0, poison_pt_gpa | 0x3);
                SyntheticTables::write_word(poison_pt, 7, target_gpa | 0x3);
                SyntheticTables::write_word(poison_pt, 8, hooked_gpa | 0x3);
                SyntheticTables::write_word(poison_pt, 9, target_gpa | 0x3);
                SyntheticTables::write_word(poison_pt, 10, hooked_gpa | 0x3);

                // Intermediate poison tables for `shadow`: point ONLY to dedicated
                // `shadow_poison_desc_*` GPAs (never to `shadow_guest_{pd,pt}_gpa`), so a
                // single-level PDPT, PD, or PT identity shortcut enters the opposite-verdict
                // poison leaf without reconverging on `shadow`'s real guest tables.
                SyntheticTables::write_word(
                    shadow_pdpt_id_poison,
                    0,
                    shadow_poison_desc_pd_gpa | 0x3,
                );
                SyntheticTables::write_word(
                    shadow_poison_desc_pd,
                    0,
                    shadow_poison_desc_pt_gpa | 0x3,
                );
                SyntheticTables::write_word(
                    shadow_pd_id_poison,
                    0,
                    shadow_poison_desc_pt_gpa | 0x3,
                );
                for pt_frame in [shadow_poison_desc_pt, shadow_pt_id_poison] {
                    SyntheticTables::write_word(pt_frame, 7, unhooked_gpa | 0x3);
                    SyntheticTables::write_word(pt_frame, 8, unhooked_gpa | 0x3);
                    SyntheticTables::write_word(pt_frame, 9, target_gpa | 0x3);
                    SyntheticTables::write_word(pt_frame, 10, hooked_gpa | 0x3);
                }

                // Intermediate poison tables for `wrong`: point ONLY to dedicated
                // `wrong_poison_desc_*` GPAs (never to `wrong_guest_{pd,pt}_gpa`), so a
                // single-level PDPT, PD, or PT identity shortcut enters the opposite-verdict
                // poison leaf without reconverging on `wrong`'s real guest tables.
                SyntheticTables::write_word(
                    wrong_pdpt_id_poison,
                    0,
                    wrong_poison_desc_pd_gpa | 0x3,
                );
                SyntheticTables::write_word(
                    wrong_poison_desc_pd,
                    0,
                    wrong_poison_desc_pt_gpa | 0x3,
                );
                SyntheticTables::write_word(wrong_pd_id_poison, 0, wrong_poison_desc_pt_gpa | 0x3);
                for pt_frame in [wrong_poison_desc_pt, wrong_pt_id_poison] {
                    SyntheticTables::write_word(pt_frame, 7, target_gpa | 0x3);
                    SyntheticTables::write_word(pt_frame, 8, hooked_gpa | 0x3);
                    SyntheticTables::write_word(pt_frame, 9, unhooked_gpa | 0x3);
                    SyntheticTables::write_word(pt_frame, 10, unhooked_gpa | 0x3);
                }

                // Real two-stage tables under `shadow_cr3`:
                // VA pair 1 (`7 -> 8`): unhooked -> hooked; VA pair 2 (`9 -> 10`): unhooked -> unhooked.
                SyntheticTables::write_word(shadow_guest_pml4, 0, shadow_guest_pdpt_gpa | 0x3);
                SyntheticTables::write_word(shadow_guest_pdpt, 0, shadow_guest_pd_gpa | 0x3);
                SyntheticTables::write_word(shadow_guest_pd, 0, shadow_guest_pt_gpa | 0x3);
                SyntheticTables::write_word(shadow_guest_pt, 7, unhooked_gpa | 0x3);
                SyntheticTables::write_word(shadow_guest_pt, 8, hooked_gpa | 0x3);
                SyntheticTables::write_word(shadow_guest_pt, 9, unhooked_gpa | 0x3);
                SyntheticTables::write_word(shadow_guest_pt, 10, unhooked_gpa | 0x3);

                // Real two-stage tables under `wrong_cr3`:
                // VA pair 1 (`7 -> 8`): unhooked -> unhooked; VA pair 2 (`9 -> 10`): unhooked -> hooked.
                SyntheticTables::write_word(wrong_guest_pml4, 0, wrong_guest_pdpt_gpa | 0x3);
                SyntheticTables::write_word(wrong_guest_pdpt, 0, wrong_guest_pd_gpa | 0x3);
                SyntheticTables::write_word(wrong_guest_pd, 0, wrong_guest_pt_gpa | 0x3);
                SyntheticTables::write_word(wrong_guest_pt, 7, unhooked_gpa | 0x3);
                SyntheticTables::write_word(wrong_guest_pt, 8, unhooked_gpa | 0x3);
                SyntheticTables::write_word(wrong_guest_pt, 9, unhooked_gpa | 0x3);
                SyntheticTables::write_word(wrong_guest_pt, 10, hooked_gpa | 0x3);

                let shadow_nx = rich_nx_4k_leaf(0x44444);
                let wrong_nx = rich_nx_4k_leaf(0x55555);
                let (shadow_pt, shadow_idx) =
                    tables.map_slat_4k(shadow_pml4, target_gpa, shadow_nx);
                let (wrong_pt, wrong_idx) = tables.map_slat_4k(wrong_pml4, target_gpa, wrong_nx);

                let mut state = HookState::new();
                assert_eq!(
                    state.list.push_front(HookInfo {
                        gpa: hooked_gpa,
                        original_hpa: 0x90_0000,
                        shadow_hpa: 0xA0_0000,
                        shadow_owned: false,
                        ..HookInfo::default()
                    }),
                    Ok(())
                );

                let guest_cr3 = make_guest_cr3(guest_pml4_gpa, 0);

                // 1. VA pair 1 with `wrong_cr3` (negative): translates both pages to unhooked ->
                //    neither root changes (exposing single-level PML4/PDPT/PD/PT or full-walk
                //    identity shortcuts into the hooked poison chains).
                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(
                        wrong_cr3,
                        target_gpa,
                        rip_va_1 | 0xFF1,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::NothingToDo
                );
                assert_eq!(SyntheticTables::read_word(shadow_pt, shadow_idx), shadow_nx);
                assert_eq!(SyntheticTables::read_word(wrong_pt, wrong_idx), wrong_nx);

                // 2. VA pair 1 with `shadow_cr3` (positive): translates `next_va_1` through
                //    `shadow_cr3` -> matches hook and updates ONLY `shadow_cr3`'s target PTE.
                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3,
                        target_gpa,
                        rip_va_1 | 0xFF1,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::NewlyGranted
                );
                assert_eq!(
                    SyntheticTables::read_word(shadow_pt, shadow_idx),
                    expected_grant_exec(shadow_nx)
                );
                assert_eq!(SyntheticTables::read_word(wrong_pt, wrong_idx), wrong_nx);

                // 3. VA pair 2 with `shadow_cr3` (negative): resets `shadow_pt`; translates both
                //    pages to unhooked under `shadow_cr3` -> neither root changes (exposing
                //    single-level PML4/PDPT/PD/PT or full-walk identity shortcuts into the hooked
                //    poison chains).
                SyntheticTables::write_word(shadow_pt, shadow_idx, shadow_nx);
                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3,
                        target_gpa,
                        rip_va_2 | 0xFF1,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::NothingToDo
                );
                assert_eq!(SyntheticTables::read_word(shadow_pt, shadow_idx), shadow_nx);
                assert_eq!(SyntheticTables::read_word(wrong_pt, wrong_idx), wrong_nx);

                // 4. VA pair 2 with `wrong_cr3` (positive): translates `next_va_2` through
                //    `wrong_cr3` -> updates ONLY `wrong_cr3`'s target PTE (leaving `shadow_cr3`
                //    untouched).
                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(
                        wrong_cr3,
                        target_gpa,
                        rip_va_2 | 0xFF1,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::NewlyGranted
                );
                assert_eq!(SyntheticTables::read_word(shadow_pt, shadow_idx), shadow_nx);
                assert_eq!(
                    SyntheticTables::read_word(wrong_pt, wrong_idx),
                    expected_grant_exec(wrong_nx)
                );
            });
        }
    }

    #[test]
    fn grant_page_execute_4kb_2mb_1gb_intel_amd_metadata_frame0_and_oom_noop() {
        // SAFETY: Serialized single-threaded test; all allocations and pointers stay within the
        // closure and drop before arena teardown.
        unsafe {
            with_page_split_arena(16, |_base, reserved| {
                let mut tables = SyntheticTables::new(reserved);
                let shadow_pml4 = tables.alloc_frame();
                let shadow_cr3 = make_cr3(shadow_pml4, 0x005E);
                let (guest_pml4_gpa, _) = tables.alloc_guest_table(shadow_pml4);
                let guest_cr3 = make_guest_cr3(guest_pml4_gpa, 0);

                let rip_va = make_va(0, 0, 1, 0, 0xFF1);
                let next_va = (rip_va & PAGE_ALIGN_MASK) + PAGE_SIZE as u64;
                let hooked_gpa = make_gpa(0, 0, 1, 0, 0);
                tables.map_guest_4k(
                    shadow_pml4,
                    guest_pml4_gpa,
                    rip_va & PAGE_ALIGN_MASK,
                    hooked_gpa,
                );

                let mut state = HookState::new();
                assert_eq!(
                    state.list.push_front(HookInfo {
                        gpa: hooked_gpa,
                        original_hpa: 0x10_0000,
                        shadow_hpa: 0x20_0000,
                        shadow_owned: false,
                        ..HookInfo::default()
                    }),
                    Ok(())
                );
                // Pre-allocate `split_exec_grants` capacity (16 slots = 256 bytes = 1 slab refill)
                // so exact SLAT-split page counts below are isolated from vector growth.
                state.split_exec_grants = SlabVec::with_capacity(16).expect("grants alloc");
                let free_after_hook = page::free_count();
                assert_eq!(free_after_hook, 14);

                // 1. 4 KiB leaf with rich metadata + non-zero PFN (no split, 0 allocations,
                //    sibling untouched, idempotent on second call).
                let gpa_4k = make_gpa(0, 0, 6, 17, 0);
                let sibling_gpa_4k = make_gpa(0, 0, 6, 18, 0);
                let nx_4k = rich_nx_4k_leaf(0x000A_BCDE_F012);
                let sibling_raw = rich_nx_4k_leaf(0x0000_0000_0777);
                let (pt_4k, idx_4k) = tables.map_slat_4k(shadow_pml4, gpa_4k, nx_4k);
                let (_, sibling_idx) = tables.map_slat_4k(shadow_pml4, sibling_gpa_4k, sibling_raw);
                tables.map_guest_4k(shadow_pml4, guest_pml4_gpa, next_va, gpa_4k);

                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(shadow_cr3, gpa_4k, rip_va, &mut state, || guest_cr3),
                    PageSplitOutcome::NewlyGranted
                );
                let granted_4k = expected_grant_exec(nx_4k);
                assert_ne!(granted_4k, nx_4k);
                assert_eq!(SyntheticTables::read_word(pt_4k, idx_4k), granted_4k);
                assert_eq!(
                    SyntheticTables::read_word(pt_4k, idx_4k) & MASK_4K_PFN_IN_RAW,
                    nx_4k & MASK_4K_PFN_IN_RAW
                );
                assert_eq!(SyntheticTables::read_word(pt_4k, sibling_idx), sibling_raw);
                assert_eq!(page::free_count(), free_after_hook);

                // Idempotent when execute is already granted: returns `AlreadyExecutable` so caller
                // can distinguish a stale local `SHADOW` translation from `NothingToDo`, without
                // duplicating tracking.
                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(shadow_cr3, gpa_4k, rip_va, &mut state, || guest_cr3),
                    PageSplitOutcome::AlreadyExecutable
                );
                assert_eq!(SyntheticTables::read_word(pt_4k, idx_4k), granted_4k);
                assert_eq!(state.split_exec_grants.len(), 1);

                // Read-only NX leaf (`R=1, W=0, X=0`) transitions to `RX` without setting `W`.
                let ro_nx_4k = nx_4k & !(1u64 << 1);
                SyntheticTables::write_word(pt_4k, idx_4k, ro_nx_4k);
                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(shadow_cr3, gpa_4k, rip_va, &mut state, || guest_cr3),
                    PageSplitOutcome::NewlyGranted
                );
                assert_eq!(
                    SyntheticTables::read_word(pt_4k, idx_4k),
                    expected_grant_exec(ro_nx_4k)
                );
                assert_eq!(SyntheticTables::read_word(pt_4k, idx_4k) & (1u64 << 1), 0);

                // 2. 4 KiB leaf with physical frame 0 (`PFN == 0`): must grant execute and keep
                //    PFN == 0 and all unrelated metadata intact.
                let gpa_frame0 = make_gpa(0, 0, 6, 19, 0);
                let nx_frame0 = rich_nx_4k_leaf(0);
                assert_eq!(nx_frame0 & MASK_4K_PFN_IN_RAW, 0);
                let (pt_f0, idx_f0) = tables.map_slat_4k(shadow_pml4, gpa_frame0, nx_frame0);
                tables.map_guest_4k(shadow_pml4, guest_pml4_gpa, next_va, gpa_frame0);
                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3,
                        gpa_frame0,
                        rip_va,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::NewlyGranted
                );
                let granted_f0 = SyntheticTables::read_word(pt_f0, idx_f0);
                assert_eq!(granted_f0, expected_grant_exec(nx_frame0));
                assert_eq!(granted_f0 & MASK_4K_PFN_IN_RAW, 0);
                assert_eq!(page::free_count(), free_after_hook);

                // 2b. Real `page_gpa == 0` target: physical GPA 0 is a valid target page when `rip`
                //     (offset >= 4081) maps to frame 0 (`rip_gpa == 0xFF1 != 0`) straddling into
                //     `hooked_gpa` on the next page.
                let rip_frame0_va = make_va(0, 0, 1, 10, 0xFF1);
                tables.map_guest_4k(
                    shadow_pml4,
                    guest_pml4_gpa,
                    rip_frame0_va & PAGE_ALIGN_MASK,
                    0,
                );
                tables.map_guest_4k(
                    shadow_pml4,
                    guest_pml4_gpa,
                    (rip_frame0_va & PAGE_ALIGN_MASK) + PAGE_SIZE as u64,
                    hooked_gpa,
                );
                let nx_target_gpa0 = rich_nx_4k_leaf(0x0000_0000_0456);
                let (pt_gpa0, idx_gpa0) = tables.map_slat_4k(shadow_pml4, 0, nx_target_gpa0);
                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3,
                        0,
                        rip_frame0_va,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::NewlyGranted
                );
                assert_eq!(
                    SyntheticTables::read_word(pt_gpa0, idx_gpa0),
                    expected_grant_exec(nx_target_gpa0)
                );
                assert_eq!(page::free_count(), free_after_hook);

                // 3. 2 MiB large leaf -> splits into 512 4 KiB PTEs, grants execute ONLY on the
                //    selected leaf while preserving all 511 sibling PTEs as NX.
                let gpa_2m = make_gpa(0, 0, 7, 33, 0);
                let large_2m = rich_nx_2m_leaf(0x0000_0234);
                let (pd_2m, pde_idx_2m) = tables.map_slat_2m(shadow_pml4, gpa_2m, large_2m);
                tables.map_guest_4k(shadow_pml4, guest_pml4_gpa, next_va, gpa_2m);
                // SAFETY: Valid synthetic tables with free pages for 2 MiB split.
                assert_eq!(
                    handle_page_split_with(shadow_cr3, gpa_2m, rip_va, &mut state, || guest_cr3),
                    PageSplitOutcome::NewlyGranted
                );
                assert_eq!(page::free_count(), free_after_hook - 1);
                let new_pde = SyntheticTables::read_word(pd_2m, pde_idx_2m);
                let new_pt_frame = ((new_pde & MASK_4K_PFN_IN_RAW) >> PAGE_SHIFT) as usize;
                assert_eq!(new_pde, expected_table_slat_entry(new_pt_frame as u64));
                for j in 0..PAGING_ENTRY_COUNT {
                    let base = expected_split_pte(large_2m, j as u64);
                    let expected = if j == 33 {
                        expected_grant_exec(base)
                    } else {
                        base
                    };
                    assert_eq!(SyntheticTables::read_word(new_pt_frame, j), expected);
                }

                // 4. 1 GiB large leaf -> splits 1 GiB -> 2 MiB -> 4 KiB (2 pages allocated),
                //    verifying exact new PDPTE, exact new target PDE, all 511 sibling 2 MiB PDEs,
                //    and all 512 4 KiB PTEs (Execute granted ONLY on target PTE 9).
                let gpa_1g = make_gpa(0, 1, 5, 9, 0);
                let large_1g = rich_nx_1g_leaf(0x0015);
                let (pdpt_1g, pdpte_idx_1g) = tables.map_slat_1g(shadow_pml4, gpa_1g, large_1g);
                tables.map_guest_4k(shadow_pml4, guest_pml4_gpa, next_va, gpa_1g);
                // SAFETY: Valid synthetic tables with free pages for 1 GiB -> 2 MiB -> 4 KiB split.
                assert_eq!(
                    handle_page_split_with(shadow_cr3, gpa_1g, rip_va, &mut state, || guest_cr3),
                    PageSplitOutcome::NewlyGranted
                );
                assert_eq!(page::free_count(), free_after_hook - 3);
                let new_pdpte = SyntheticTables::read_word(pdpt_1g, pdpte_idx_1g);
                let new_pd_frame = ((new_pdpte & MASK_4K_PFN_IN_RAW) >> PAGE_SHIFT) as usize;
                assert_eq!(new_pdpte, expected_table_slat_entry(new_pd_frame as u64));
                let new_pde_1g = SyntheticTables::read_word(new_pd_frame, 5);
                let new_pt_frame_1g = ((new_pde_1g & MASK_4K_PFN_IN_RAW) >> PAGE_SHIFT) as usize;
                assert_eq!(
                    new_pde_1g,
                    expected_table_slat_entry(new_pt_frame_1g as u64)
                );
                for i in 0..PAGING_ENTRY_COUNT {
                    if i != 5 {
                        assert_eq!(
                            SyntheticTables::read_word(new_pd_frame, i),
                            expected_split_pde2mb(large_1g, i as u64)
                        );
                    }
                }
                let expected_mid_2m = expected_split_pde2mb(large_1g, 5);
                for j in 0..PAGING_ENTRY_COUNT {
                    let base = expected_split_pte(expected_mid_2m, j as u64);
                    let expected = if j == 9 {
                        expected_grant_exec(base)
                    } else {
                        base
                    };
                    assert_eq!(SyntheticTables::read_word(new_pt_frame_1g, j), expected);
                }

                // 5. Non-present SLAT entries at PML4, PDPT, and PD with viable downstream NX
                //    leaves (including a frame-0 child PT path): assert exact unchanged leaf word
                //    and zero allocations, then flip ONLY the architectural presence bit (Intel
                //    EPT Execute-only bit 2 vs AMD NPT bit 0) as positive controls.
                let free_before_unmapped = page::free_count();

                // 5a. Non-present PML4E with viable PDPT -> PD -> PT -> NX leaf.
                let np_pml4_gpa = make_gpa(7, 1, 2, 3, 0);
                let np_pml4_pdpt = tables.alloc_frame();
                let np_pml4_pd = tables.alloc_frame();
                let np_pml4_pt = tables.alloc_frame();
                let np_pml4_leaf = rich_nx_4k_leaf(0x11111);
                SyntheticTables::write_word(
                    np_pml4_pdpt,
                    1,
                    expected_table_slat_entry(np_pml4_pd as u64),
                );
                SyntheticTables::write_word(
                    np_pml4_pd,
                    2,
                    expected_table_slat_entry(np_pml4_pt as u64),
                );
                SyntheticTables::write_word(np_pml4_pt, 3, np_pml4_leaf);
                let np_pml4_entry = non_present_slat_table_entry(np_pml4_pdpt as u64);
                SyntheticTables::write_word(shadow_pml4, 7, np_pml4_entry);
                tables.map_guest_4k(shadow_pml4, guest_pml4_gpa, next_va, np_pml4_gpa);
                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3,
                        np_pml4_gpa,
                        rip_va,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::NothingToDo
                );
                assert_eq!(SyntheticTables::read_word(np_pml4_pt, 3), np_pml4_leaf);
                assert_eq!(page::free_count(), free_before_unmapped);

                SyntheticTables::write_word(shadow_pml4, 7, np_pml4_entry | SLAT_PRESENT_BIT_ONLY);
                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3,
                        np_pml4_gpa,
                        rip_va,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::NewlyGranted
                );
                assert_eq!(
                    SyntheticTables::read_word(np_pml4_pt, 3),
                    expected_grant_exec(np_pml4_leaf)
                );
                assert_eq!(page::free_count(), free_before_unmapped);

                // 5b. Non-present PDPTE with viable PD -> PT -> NX leaf.
                let np_pdpt_gpa = make_gpa(8, 2, 3, 4, 0);
                let np_pdpt_table = tables.alloc_frame();
                let np_pdpt_pd = tables.alloc_frame();
                let np_pdpt_pt = tables.alloc_frame();
                let np_pdpt_leaf = rich_nx_4k_leaf(0x22222);
                SyntheticTables::write_word(
                    shadow_pml4,
                    8,
                    expected_table_slat_entry(np_pdpt_table as u64),
                );
                SyntheticTables::write_word(
                    np_pdpt_pd,
                    3,
                    expected_table_slat_entry(np_pdpt_pt as u64),
                );
                SyntheticTables::write_word(np_pdpt_pt, 4, np_pdpt_leaf);
                let np_pdpt_entry = non_present_slat_table_entry(np_pdpt_pd as u64);
                SyntheticTables::write_word(np_pdpt_table, 2, np_pdpt_entry);
                tables.map_guest_4k(shadow_pml4, guest_pml4_gpa, next_va, np_pdpt_gpa);
                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3,
                        np_pdpt_gpa,
                        rip_va,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::NothingToDo
                );
                assert_eq!(SyntheticTables::read_word(np_pdpt_pt, 4), np_pdpt_leaf);
                assert_eq!(page::free_count(), free_before_unmapped);

                SyntheticTables::write_word(
                    np_pdpt_table,
                    2,
                    np_pdpt_entry | SLAT_PRESENT_BIT_ONLY,
                );
                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3,
                        np_pdpt_gpa,
                        rip_va,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::NewlyGranted
                );
                assert_eq!(
                    SyntheticTables::read_word(np_pdpt_pt, 4),
                    expected_grant_exec(np_pdpt_leaf)
                );
                assert_eq!(page::free_count(), free_before_unmapped);

                // 5c. Non-present PDE pointing to a viable physical frame-0 PT -> NX leaf.
                let np_pd_gpa = make_gpa(9, 3, 4, 5, 0);
                let np_pd_pdpt = tables.alloc_frame();
                let np_pd_table = tables.alloc_frame();
                SyntheticTables::zero_frame(0);
                let np_pd_leaf = rich_nx_4k_leaf(0x33333);
                SyntheticTables::write_word(0, 5, np_pd_leaf);
                SyntheticTables::write_word(
                    shadow_pml4,
                    9,
                    expected_table_slat_entry(np_pd_pdpt as u64),
                );
                SyntheticTables::write_word(
                    np_pd_pdpt,
                    3,
                    expected_table_slat_entry(np_pd_table as u64),
                );
                let np_pd_entry = non_present_slat_table_entry(0);
                SyntheticTables::write_word(np_pd_table, 4, np_pd_entry);
                tables.map_guest_4k(shadow_pml4, guest_pml4_gpa, next_va, np_pd_gpa);
                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3,
                        np_pd_gpa,
                        rip_va,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::NothingToDo
                );
                assert_eq!(SyntheticTables::read_word(0, 5), np_pd_leaf);
                assert_eq!(page::free_count(), free_before_unmapped);

                SyntheticTables::write_word(np_pd_table, 4, np_pd_entry | SLAT_PRESENT_BIT_ONLY);
                // SAFETY: Valid synthetic tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3,
                        np_pd_gpa,
                        rip_va,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::NewlyGranted
                );
                assert_eq!(
                    SyntheticTables::read_word(0, 5),
                    expected_grant_exec(np_pd_leaf)
                );
                assert_eq!(page::free_count(), free_before_unmapped);

                // 6. OOM during 2 MiB split (0 free pages) on unused PDE 10 (disjoint from guest
                //    carrier PDE 128): clean no-op with 2 MiB PDE untouched, followed by full
                //    retry after releasing the drain guard.
                let gpa_2m_oom = make_gpa(0, 0, 10, 12, 0);
                let large_2m_oom = rich_nx_2m_leaf(0x0000_0567);
                let (pd_oom, pde_oom_idx) =
                    tables.map_slat_2m(shadow_pml4, gpa_2m_oom, large_2m_oom);
                tables.map_guest_4k(shadow_pml4, guest_pml4_gpa, next_va, gpa_2m_oom);
                {
                    let _drain = TempRunGuard::alloc(page::free_count());
                    assert_eq!(page::free_count(), 0);
                    // SAFETY: Valid synthetic tables; allocator cleanly returns None on OOM.
                    assert_eq!(
                        handle_page_split_with(
                            shadow_cr3,
                            gpa_2m_oom,
                            rip_va,
                            &mut state,
                            || guest_cr3,
                        ),
                        PageSplitOutcome::NothingToDo
                    );
                    assert_eq!(
                        SyntheticTables::read_word(pd_oom, pde_oom_idx),
                        large_2m_oom
                    );
                    assert_eq!(page::free_count(), 0);
                }
                assert_eq!(page::free_count(), free_before_unmapped);

                // Retry 2 MiB split after releasing drain: succeeds with exact split PTEs.
                // SAFETY: Valid synthetic tables with restored free pages.
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3,
                        gpa_2m_oom,
                        rip_va,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::NewlyGranted
                );
                assert_eq!(page::free_count(), free_before_unmapped - 1);
                let retried_2m_pde = SyntheticTables::read_word(pd_oom, pde_oom_idx);
                let retried_2m_pt = ((retried_2m_pde & MASK_4K_PFN_IN_RAW) >> PAGE_SHIFT) as usize;
                assert_eq!(
                    retried_2m_pde,
                    expected_table_slat_entry(retried_2m_pt as u64)
                );
                for j in 0..PAGING_ENTRY_COUNT {
                    let base = expected_split_pte(large_2m_oom, j as u64);
                    let expected = if j == 12 {
                        expected_grant_exec(base)
                    } else {
                        base
                    };
                    assert_eq!(SyntheticTables::read_word(retried_2m_pt, j), expected);
                }

                // 7. 1 GiB split OOM progression:
                //    7a. Full OOM (0 free pages): initial PD allocation fails cleanly, leaving the
                //        original 1 GiB PDPTE untouched and restoring the exact free count after
                //        releasing the drain guard.
                //    7b. Partial OOM (only 1 free page): PD is published, PT alloc fails -> leaf
                //        grant is a no-op and all 512 published 2 MiB PDEs remain NX, followed by
                //        retry after releasing the drain guard reusing the published PD.
                let free_before_partial = page::free_count();
                assert_eq!(free_before_partial, free_after_hook - 4);
                let gpa_1g_partial = make_gpa(0, 2, 11, 22, 0);
                let large_1g_partial = rich_nx_1g_leaf(0x0023);
                let (pdpt_part, pdpte_part_idx) =
                    tables.map_slat_1g(shadow_pml4, gpa_1g_partial, large_1g_partial);
                tables.map_guest_4k(shadow_pml4, guest_pml4_gpa, next_va, gpa_1g_partial);
                assert_eq!(page::free_count(), free_before_partial);

                // 7a. Zero-free-page 1 GiB OOM: original large PDPTE stays untouched.
                {
                    let _drain_all = TempRunGuard::alloc(free_before_partial);
                    assert_eq!(page::free_count(), 0);
                    // SAFETY: Valid synthetic tables; initial 1 GiB split allocation hits OOM cleanly.
                    assert_eq!(
                        handle_page_split_with(
                            shadow_cr3,
                            gpa_1g_partial,
                            rip_va,
                            &mut state,
                            || guest_cr3,
                        ),
                        PageSplitOutcome::NothingToDo
                    );
                    assert_eq!(
                        SyntheticTables::read_word(pdpt_part, pdpte_part_idx),
                        large_1g_partial
                    );
                    assert_eq!(page::free_count(), 0);
                }
                assert_eq!(page::free_count(), free_before_partial);

                // 7b. One-free-page partial 1 GiB OOM + published-PD reuse retry.
                let published_pdpte;
                let published_pd_frame;
                {
                    let _leave_one = TempRunGuard::alloc(free_before_partial - 1);
                    assert_eq!(page::free_count(), 1);
                    // SAFETY: Valid synthetic tables; second split allocation hits OOM cleanly.
                    assert_eq!(
                        handle_page_split_with(
                            shadow_cr3,
                            gpa_1g_partial,
                            rip_va,
                            &mut state,
                            || guest_cr3,
                        ),
                        PageSplitOutcome::NothingToDo
                    );
                    assert_eq!(page::free_count(), 0);
                    published_pdpte = SyntheticTables::read_word(pdpt_part, pdpte_part_idx);
                    published_pd_frame =
                        ((published_pdpte & MASK_4K_PFN_IN_RAW) >> PAGE_SHIFT) as usize;
                    assert_eq!(
                        published_pdpte,
                        expected_table_slat_entry(published_pd_frame as u64)
                    );
                    for i in 0..PAGING_ENTRY_COUNT {
                        assert_eq!(
                            SyntheticTables::read_word(published_pd_frame, i),
                            expected_split_pde2mb(large_1g_partial, i as u64)
                        );
                    }
                }
                assert_eq!(page::free_count(), free_before_partial - 1);

                // Retry partial 1 GiB split after drain released: reuses published PD, allocates
                // only 1 PT page, preserves all 511 sibling PDEs, and grants execute on PTE 22.
                // SAFETY: Valid synthetic tables with restored free pages.
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3,
                        gpa_1g_partial,
                        rip_va,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::NewlyGranted
                );
                assert_eq!(page::free_count(), free_before_partial - 2);
                assert_eq!(
                    SyntheticTables::read_word(pdpt_part, pdpte_part_idx),
                    published_pdpte
                );
                let retried_1g_pde = SyntheticTables::read_word(published_pd_frame, 11);
                let retried_1g_pt = ((retried_1g_pde & MASK_4K_PFN_IN_RAW) >> PAGE_SHIFT) as usize;
                assert_eq!(
                    retried_1g_pde,
                    expected_table_slat_entry(retried_1g_pt as u64)
                );
                for i in 0..PAGING_ENTRY_COUNT {
                    if i != 11 {
                        assert_eq!(
                            SyntheticTables::read_word(published_pd_frame, i),
                            expected_split_pde2mb(large_1g_partial, i as u64)
                        );
                    }
                }
                let expected_partial_2m = expected_split_pde2mb(large_1g_partial, 11);
                for j in 0..PAGING_ENTRY_COUNT {
                    let base = expected_split_pte(expected_partial_2m, j as u64);
                    let expected = if j == 22 {
                        expected_grant_exec(base)
                    } else {
                        base
                    };
                    assert_eq!(SyntheticTables::read_word(retried_1g_pt, j), expected);
                }

                // 8. Real frame-0 SLAT root (`shadow_cr3` rooted at physical frame 0, including
                //    literal AMD `Cr3(0)`): not rejected as an uninitialized zero sentinel.
                SyntheticTables::zero_frame(0);
                #[cfg(feature = "intel")]
                let shadow_cr3_f0 = make_cr3(0, 0x005E);
                #[cfg(feature = "amd")]
                let shadow_cr3_f0 = {
                    let cr3 = make_cr3(0, 0);
                    assert_eq!(cr3.raw(), 0);
                    cr3
                };
                let (guest_pml4_f0_gpa, _) = tables.alloc_guest_table(0);
                let guest_cr3_f0 = make_guest_cr3(guest_pml4_f0_gpa, 0);
                let gpa_root_f0 = make_gpa(0, 0, 12, 3, 0);
                tables.map_guest_4k(0, guest_pml4_f0_gpa, rip_va & PAGE_ALIGN_MASK, hooked_gpa);
                tables.map_guest_4k(0, guest_pml4_f0_gpa, next_va, gpa_root_f0);
                let nx_root_f0 = rich_nx_4k_leaf(0x0000_0000_0888);
                let (pt_root_f0, idx_root_f0) = tables.map_slat_4k(0, gpa_root_f0, nx_root_f0);
                // SAFETY: Valid frame-0 SLAT root and guest tables under active `with_identity_map`.
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3_f0,
                        gpa_root_f0,
                        rip_va,
                        &mut state,
                        || guest_cr3_f0,
                    ),
                    PageSplitOutcome::NewlyGranted
                );
                assert_eq!(
                    SyntheticTables::read_word(pt_root_f0, idx_root_f0),
                    expected_grant_exec(nx_root_f0)
                );
            });
        }
    }

    #[test]
    fn handle_page_split_does_not_reacquire_hooks_lock() {
        // SAFETY: Serialized single-threaded test; `_hooks_guard` drops before arena teardown and
        // no pointers or threads escape.
        unsafe {
            with_page_split_arena(16, |_base, reserved| {
                assert_hooks_clean();
                let _hooks_guard = HooksResetGuard;

                let mut tables = SyntheticTables::new(reserved);
                let shadow_pml4 = tables.alloc_frame();
                let shadow_cr3 = make_cr3(shadow_pml4, 0x005E);
                let (guest_pml4_gpa, _) = tables.alloc_guest_table(shadow_pml4);
                let guest_cr3 = make_guest_cr3(guest_pml4_gpa, 0);

                let rip_va = make_va(0, 0, 9, 0, 0xFFF);
                let hooked_gpa = make_gpa(0, 0, 9, 0, 0);
                let target_gpa = make_gpa(0, 0, 9, 1, 0);
                tables.map_guest_4k(
                    shadow_pml4,
                    guest_pml4_gpa,
                    rip_va & PAGE_ALIGN_MASK,
                    hooked_gpa,
                );
                tables.map_guest_4k(
                    shadow_pml4,
                    guest_pml4_gpa,
                    (rip_va & PAGE_ALIGN_MASK) + PAGE_SIZE as u64,
                    target_gpa,
                );
                let nx_word = rich_nx_4k_leaf(0x9999);
                let (pt, idx) = tables.map_slat_4k(shadow_pml4, target_gpa, nx_word);

                // Hold `HOOKS.write()` on the current thread across `handle_page_split_with`;
                // any attempt by the helper to re-acquire `HOOKS` (read or write) would deadlock.
                {
                    let mut state = HOOKS.write();
                    assert!(HOOKS.try_read().is_none());
                    assert!(HOOKS.try_write().is_none());
                    assert_eq!(
                        state.list.push_front(HookInfo {
                            gpa: hooked_gpa,
                            original_hpa: 0x1000,
                            shadow_hpa: 0x2000,
                            shadow_owned: false,
                            ..HookInfo::default()
                        }),
                        Ok(())
                    );

                    // SAFETY: Valid synthetic tables under active `with_identity_map`.
                    assert_eq!(
                        handle_page_split_with(
                            shadow_cr3,
                            target_gpa,
                            rip_va,
                            &mut state,
                            || guest_cr3,
                        ),
                        PageSplitOutcome::NewlyGranted
                    );
                    assert_eq!(
                        state.split_exec_grants.as_slice(),
                        &[SplitExecGrant {
                            hook_gpa: hooked_gpa,
                            page_gpa: target_gpa,
                        }]
                    );
                }

                assert!(HOOKS.try_write().is_some());
                assert_eq!(
                    SyntheticTables::read_word(pt, idx),
                    expected_grant_exec(nx_word)
                );
            });
        }
    }

    #[test]
    fn rejects_unrelated_target_gpa_already_hooked_target_and_tracking_oom() {
        // SAFETY: Serialized single-threaded test; all allocations and pointers stay within the
        // closure and drop before arena teardown.
        unsafe {
            with_page_split_arena(16, |_base, reserved| {
                let mut tables = SyntheticTables::new(reserved);
                let shadow_pml4 = tables.alloc_frame();
                let shadow_cr3 = make_cr3(shadow_pml4, 0x005E);
                let (guest_pml4_gpa, _) = tables.alloc_guest_table(shadow_pml4);
                let guest_cr3 = make_guest_cr3(guest_pml4_gpa, 0);

                let rip_va = make_va(0, 0, 2, 0, 0xFF5);
                let next_va = (rip_va & PAGE_ALIGN_MASK) + PAGE_SIZE as u64;
                let hooked_gpa = make_gpa(0, 0, 2, 0, 0);
                let valid_neighbor_gpa = make_gpa(0, 0, 2, 1, 0);
                let unrelated_gpa = make_gpa(0, 0, 2, 2, 0);

                tables.map_guest_4k(shadow_pml4, guest_pml4_gpa, rip_va & PAGE_ALIGN_MASK, hooked_gpa);
                tables.map_guest_4k(shadow_pml4, guest_pml4_gpa, next_va, valid_neighbor_gpa);

                let nx_neighbor = rich_nx_4k_leaf(0x1111);
                let nx_unrelated = rich_nx_4k_leaf(0x2222);
                let nx_hooked = rich_nx_4k_leaf(0x3333);
                let (pt_n, idx_n) = tables.map_slat_4k(shadow_pml4, valid_neighbor_gpa, nx_neighbor);
                let (pt_u, idx_u) = tables.map_slat_4k(shadow_pml4, unrelated_gpa, nx_unrelated);
                let (pt_h, idx_h) = tables.map_slat_4k(shadow_pml4, hooked_gpa, nx_hooked);

                let mut state = HookState::new();
                assert_eq!(
                    state.list.push_front(HookInfo {
                        gpa: hooked_gpa,
                        original_hpa: 0x10_0000,
                        shadow_hpa: 0x20_0000,
                        shadow_owned: false,
                        ..HookInfo::default()
                    }),
                    Ok(())
                );

                // 1. Unrelated `target_gpa` (matches neither `rip_page` nor `next_page`) -> rejected.
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3,
                        unrelated_gpa,
                        rip_va,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::NothingToDo
                );
                assert_eq!(SyntheticTables::read_word(pt_u, idx_u), nx_unrelated);
                assert!(state.split_exec_grants.is_empty());

                // 2. `target_gpa` is itself an active hook -> rejected without calling `guest_cr3`.
                assert_eq!(
                    handle_page_split_with(shadow_cr3, hooked_gpa, rip_va, &mut state, || {
                        panic!("already-hooked target must reject before guest_cr3 walk")
                    }),
                    PageSplitOutcome::NothingToDo
                );
                assert_eq!(SyntheticTables::read_word(pt_h, idx_h), nx_hooked);
                assert!(state.split_exec_grants.is_empty());

                // 3. Tracking reservation OOM (0 free pages before first grant) -> fails closed
                //    leaving PTE NX and `split_exec_grants` empty.
                {
                    let _drain = TempRunGuard::alloc(page::free_count());
                    assert_eq!(page::free_count(), 0);
                    assert_eq!(
                        handle_page_split_with(
                            shadow_cr3,
                            valid_neighbor_gpa,
                            rip_va,
                            &mut state,
                            || guest_cr3,
                        ),
                        PageSplitOutcome::NothingToDo
                    );
                    assert_eq!(SyntheticTables::read_word(pt_n, idx_n), nx_neighbor);
                    assert!(state.split_exec_grants.is_empty());
                }

                // 4. After memory returns, valid neighbor succeeds (`NewlyGranted`), records grant,
                //    and repeat call returns `AlreadyExecutable` without duplicating the grant.
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3,
                        valid_neighbor_gpa,
                        rip_va,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::NewlyGranted
                );
                assert_eq!(
                    SyntheticTables::read_word(pt_n, idx_n),
                    expected_grant_exec(nx_neighbor)
                );
                assert_eq!(
                    state.split_exec_grants.as_slice(),
                    &[SplitExecGrant {
                        hook_gpa: hooked_gpa,
                        page_gpa: valid_neighbor_gpa,
                    }]
                );
                assert_eq!(
                    handle_page_split_with(
                        shadow_cr3,
                        valid_neighbor_gpa,
                        rip_va,
                        &mut state,
                        || guest_cr3,
                    ),
                    PageSplitOutcome::AlreadyExecutable
                );
                assert_eq!(state.split_exec_grants.len(), 1);
            });
        }
    }
}
