//! SLAT violation (Intel EPT violation / AMD NPF) VMEXIT handler.
//!
//! Reference sources:
//! - `reference-hyper-reV/hyperv-attachment/src/slat/violation/violation.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/slat/violation/violation.cpp`
//!
//! # Locking, Soundness, & Hardware Boundaries (`docs/PORTING.md` §4, §5 #5, #6, #11, #36, #37)
//!
//! - Fixes the reference C++ data race (`docs/PORTING.md` §5 #5): on the `SHADOW` branch
//!   (`shadow_cr3.raw() != 0 && active_cr3.raw() == shadow_cr3.raw()`), [`handle`] reads
//!   `arch::rip()` **before** taking any lock and acquires `slat::hook::HOOKS.write()` (Lock
//!   Level 2) only when `VirtAddr(rip).off() >= 4081` and at least one hook is active, passing
//!   `(page_gpa, rip, &mut HookState)` to [`crate::slat::hook::page_split::handle_page_split`]
//!   (never performing an in-place read-to-write lock upgrade, which would deadlock `RwSpinLock`).
//!   `HOOKS.write()` is strictly dropped before any root switch or SLAT cache flush:
//!   - [`PageSplitOutcome::NewlyGranted`]: the neighbor leaf strictly transitioned NX -> X in
//!     `SHADOW`. [`handle`] broadcasts an epoch-acked cross-vCPU flush via
//!     [`crate::slat::hook::cache::flush_all`] (invalidating both local and remote caches so peer
//!     vCPUs cannot retain stale NX translations in `SHADOW`), clears per-vCPU split-retry state,
//!     and stays in `SHADOW`.
//!   - [`PageSplitOutcome::AlreadyExecutable`]: the `SHADOW` neighbor leaf already grants execute
//!     (including Intel MBEC `UME`), so the fault is at most a stale local `SHADOW` translation
//!     (e.g., racing before a peer's `flush_all` NMI arrives). Under a bounded per-vCPU retry guard
//!     ([`MAX_ALREADY_EXEC_RETRIES`] per `(vcpu, rip, page_gpa, epoch)`), [`handle`] invalidates
//!     the local `SHADOW` cache via [`arch::flush_slat_single`] and stays in `SHADOW`; if retries
//!     are exhausted (unrelated persistent fault) or per-vCPU tracking is unavailable, it falls
//!     back to `hyperv_cr3` + [`arch::flush_slat_on_root_switch`].
//!   - [`PageSplitOutcome::NothingToDo`] (non-boundary RIP, zero active hooks, unrelated fault,
//!     non-present leaf, or tracking/split OOM): switches back to `hyperv_cr3` and invokes
//!     [`arch::flush_slat_on_root_switch`] (no-op on Intel where EPT translations are tagged by
//!     `EPTP[51:12]`, guest TLB flush on AMD where TLBs are tagged by `ASID`).
//! - Multi-root (VBS/HVCI) safety: [`handle`] never treats an arbitrary `active_cr3 != hyperv_cr3`
//!   as the shadow root. It switches back to `hyperv_cr3` **only** when `shadow_cr3` is published
//!   (`raw() != 0`) and matches `active_cr3.raw()` across all 64 bits. When `active_cr3` is
//!   neither `hyperv_cr3` nor our published `shadow_cr3` (for example a VBS/HVCI VTL1 or
//!   secondary-partition root), [`handle`] fails closed (`false`) without locking, reading `rip`,
//!   splitting, switching roots, or flushing.
//! - On the `HYPERV` branch (`active_cr3.raw() == hyperv_cr3.raw()`), [`handle`] checks the
//!   lock-free `HOOKS.active_hook_count()` fast path first (returning `false` immediately when
//!   zero hooks exist). Otherwise it acquires `slat::hook::HOOKS.read()` (Lock Level 2) for the
//!   page-masked hook-list scan, copies `shadow_cr3` out, **drops the `HOOKS.read()` guard**, and
//!   then switches to `shadow_cr3`, invokes [`arch::flush_slat_on_root_switch`], and returns
//!   `true`. On miss or unpublished `shadow_cr3` (`raw() == 0`) it returns `false` without
//!   switching or flushing.
//! - Acquiring `HOOKS` proves **only** attachment-level software serialization of `HookState` and
//!   attachment SLAT mutations; it does **not** quiesce Hyper-V, peer processors, external
//!   software writers, or hardware page-table walkers / Accessed-Dirty updaters.

use crate::arch::{
    self,
    defs::{PAGE_MASK, PagePerm, PhysAddr, SlatViolation},
};
use crate::slat::{
    cr3,
    hook::{self, HookState, HooksLock, page_split::PageSplitOutcome},
};
use crate::vcpu::{self, Vcpu};
use core::mem::size_of;
use ia32::cr::Cr3;

/// Bitmask clearing the 12-bit 4 KiB page offset (`~page_mask`, `0xFFFF_FFFF_FFFF_F000`).
const PAGE_ALIGN_MASK: u64 = !(PAGE_MASK as u64);

/// Maximum consecutive local `SHADOW` flush retries permitted per `(vcpu, rip, page_gpa, epoch)`
/// on [`PageSplitOutcome::AlreadyExecutable`] before falling back to `HYPERV`.
///
/// One synchronous local `SHADOW` invalidation (`INVEPT SingleContext(SHADOW)` on Intel / guest
/// ASID TLB flush on AMD) is both necessary and sufficient to evict any stale local NX translation;
/// bounding retries to `1` guarantees an unrelated persistent EPT/NPF fault cannot loop forever.
pub(in crate::slat) const MAX_ALREADY_EXEC_RETRIES: u8 = 1;

const _: () = {
    assert!(size_of::<usize>() == 8);
    assert!(size_of::<PhysAddr>() == 8);
    assert!(PAGE_MASK == 0x0FFF);
    assert!(PAGE_ALIGN_MASK == 0xFFFF_FFFF_FFFF_F000);
    assert!(MAX_ALREADY_EXEC_RETRIES == 1);
};

/// Core SLAT violation state machine parameterized only over lock reference, root/RIP loads,
/// page-split helper dispatch, and privileged VMCS/VMCB operations (`violation.cpp:7-41`, hardened
/// for multi-root VBS/HVCI environments and low-contention hot paths).
///
/// Guard and branch order:
/// 1. Reads the violation first; returns `false` immediately if `!caused_by_translation` or
///    `(access & PagePerm::EXECUTE) == PagePerm::NONE` without querying `slat_cr3`, `cr3::hyperv`,
///    `cr3::shadow`, `rip`, or acquiring `hooks`.
/// 2. Page-aligns `violation.gpa` (`& !PAGE_MASK`) and compares the full 64-bit active
///    `slat_cr3.raw()` (including flags) against `hyperv_cr3.raw()`.
/// 3. `HYPERV` branch (`active_cr3.raw() == hyperv_cr3.raw()`): checks the lock-free
///    `hooks.active_hook_count() == 0` fast path first (returning `false` without locking when
///    zero hooks exist). Otherwise acquires `hooks.read()`, scans `state.list` matching
///    `(hook.gpa & !PAGE_MASK) == page_gpa`, loads `shadow_cr3` on match (failing closed if
///    `shadow_cr3.raw() == 0`), copies `shadow_cr3` out, **drops `hooks.read()`**, and then calls
///    `set_slat_cr3(shadow_cr3)`, calls `flush_on_root_switch()`, and returns `true`.
/// 4. `SHADOW` branch (`active_cr3.raw() != hyperv_cr3.raw()`): loads `shadow_cr3` and checks
///    `shadow_cr3.raw() != 0 && active_cr3.raw() == shadow_cr3.raw()`. On an exact 64-bit match
///    against our published shadow root, reads `rip` **before** taking any lock. Only when
///    `is_split_boundary(rip)` (`off >= 4081`) and `hooks.active_hook_count() != 0` does it
///    acquire `hooks.write()`, invoke `on_page_split(page_gpa, rip, &mut state)`, and drop the
///    write guard strictly before any root switch or flush:
///    - [`PageSplitOutcome::NewlyGranted`]: invokes `flush_all()` (local + cross-vCPU epoch-acked
///      shootdown with zero locks held), clears per-vCPU split-retry state via `read_curr_vcpu()`,
///      and stays in `SHADOW`.
///    - [`PageSplitOutcome::AlreadyExecutable`]: queries `read_flush_epoch()` and
///      `read_curr_vcpu()`. If a per-vCPU tracker is available and within
///      [`MAX_ALREADY_EXEC_RETRIES`] for `(rip, page_gpa, epoch)`, calls `flush_single(shadow_cr3)`
///      and stays in `SHADOW`; otherwise falls back to `set_slat_cr3(hyperv_cr3)` and
///      `flush_on_root_switch()`.
///    - [`PageSplitOutcome::NothingToDo`]: restores `hyperv_cr3` and calls
///      `flush_on_root_switch()`.
///    Returns `true` in all `SHADOW` cases (even when `on_page_split` is skipped, a no-op, or hits
///    split/tracking OOM).
/// 5. Unknown/foreign root branch (`active_cr3` is neither `hyperv_cr3` nor our published
///    `shadow_cr3`): fails closed (`false`) without reading `rip`, acquiring `hooks`, splitting,
///    modifying the active SLAT root, or flushing.
#[allow(clippy::too_many_arguments)]
fn handle_with<
    'a,
    FViolation,
    FActiveCr3,
    FHypervCr3,
    FShadowCr3,
    FRip,
    FCurrVcpu,
    FFlushEpoch,
    FPageSplit,
    FSetCr3,
    FFlushRootSwitch,
    FFlushSingle,
    FFlushAll,
>(
    hooks: &HooksLock,
    read_violation: FViolation,
    read_active_cr3: FActiveCr3,
    read_hyperv_cr3: FHypervCr3,
    read_shadow_cr3: FShadowCr3,
    read_rip: FRip,
    read_curr_vcpu: FCurrVcpu,
    read_flush_epoch: FFlushEpoch,
    on_page_split: FPageSplit,
    set_slat_cr3: FSetCr3,
    flush_on_root_switch: FFlushRootSwitch,
    flush_single: FFlushSingle,
    flush_all: FFlushAll,
) -> bool
where
    FViolation: FnOnce() -> SlatViolation,
    FActiveCr3: FnOnce() -> Cr3,
    FHypervCr3: FnOnce() -> Cr3,
    FShadowCr3: FnOnce() -> Cr3,
    FRip: FnOnce() -> u64,
    FCurrVcpu: FnOnce() -> Option<&'a Vcpu>,
    FFlushEpoch: FnOnce() -> u64,
    FPageSplit: FnOnce(PhysAddr, u64, &mut HookState) -> PageSplitOutcome,
    FSetCr3: FnOnce(Cr3),
    FFlushRootSwitch: FnOnce(),
    FFlushSingle: FnOnce(Cr3),
    FFlushAll: FnOnce(),
{
    let violation = read_violation();

    if !violation.caused_by_translation {
        return false;
    }

    if (violation.access & PagePerm::EXECUTE) == PagePerm::NONE {
        return false;
    }

    let page_gpa = violation.gpa & PAGE_ALIGN_MASK;

    let active_cr3 = read_active_cr3();
    let hyperv_cr3 = read_hyperv_cr3();

    if active_cr3.raw() == hyperv_cr3.raw() {
        // Lock-free fast path: skip `HOOKS.read()` when zero hooks exist.
        // `hook::add` publishes the incremented count (`Release`) before making the HYPERV leaf
        // non-executable, so any violation caused by a new hook observes `!= 0` here (`Acquire`).
        if hooks.active_hook_count() == 0 {
            return false;
        }

        let target_shadow = {
            let state = hooks.read();
            let mut matched = false;
            for hook in &state.list {
                if (hook.gpa & PAGE_ALIGN_MASK) == page_gpa {
                    matched = true;
                    break;
                }
            }
            if !matched {
                return false;
            }
            let shadow_cr3 = read_shadow_cr3();
            if shadow_cr3.raw() == 0 {
                return false;
            }
            shadow_cr3
        };
        // `HOOKS.read()` is dropped before switching SLAT CR3 or flushing the SLAT cache.
        set_slat_cr3(target_shadow);
        flush_on_root_switch();
        return true;
    }

    let shadow_cr3 = read_shadow_cr3();
    if shadow_cr3.raw() != 0 && active_cr3.raw() == shadow_cr3.raw() {
        // Read guest RIP before acquiring `HOOKS.write()` so ordinary non-boundary SHADOW exits
        // (`off < 4081`) never contend on the global write lock.
        let rip = read_rip();
        let split_outcome =
            if hook::page_split::is_split_boundary(rip) && hooks.active_hook_count() != 0 {
                let mut state = hooks.write();
                on_page_split(page_gpa, rip, &mut state)
            } else {
                PageSplitOutcome::NothingToDo
            };
        // `HOOKS.write()` is strictly dropped before any SLAT root switch, local flush, or
        // cross-vCPU `flush_all` broadcast (preserving lock order and NMI safety).
        match split_outcome {
            PageSplitOutcome::NewlyGranted => {
                // `SHADOW` neighbor leaf strictly transitioned NX -> X. Broadcast an epoch-acked
                // cross-vCPU flush (invalidating both local and remote SLAT caches) with zero
                // locks held so peer vCPUs cannot retain stale NX translations, clear per-vCPU
                // retry state, and stay in `SHADOW`.
                flush_all();
                if let Some(cpu) = read_curr_vcpu() {
                    cpu.clear_split_retry();
                }
            }
            PageSplitOutcome::AlreadyExecutable => {
                // `SHADOW` neighbor leaf already grants execute (including Intel MBEC `UME`), so
                // the fault can only be a stale local `SHADOW` translation (or an unrelated
                // persistent EPT/NPF fault). Allow at most `MAX_ALREADY_EXEC_RETRIES` local
                // `SHADOW` flush retries per `(vcpu, rip, page_gpa, epoch)` to avoid `HYPERV`
                // ping-pong while preventing unbounded retry loops.
                let epoch = read_flush_epoch();
                let allow_local_retry = read_curr_vcpu().is_some_and(|cpu| {
                    cpu.try_consume_split_retry(rip, page_gpa, epoch, MAX_ALREADY_EXEC_RETRIES)
                });
                if allow_local_retry {
                    flush_single(shadow_cr3);
                } else {
                    set_slat_cr3(hyperv_cr3);
                    flush_on_root_switch();
                }
            }
            PageSplitOutcome::NothingToDo => {
                // Non-boundary exit, empty hooks, non-split violation, or split/tracking OOM:
                // restore `hyperv_cr3` via a pure root switch (`flush_on_root_switch`: no-op on
                // Intel, guest ASID TLB flush on AMD).
                set_slat_cr3(hyperv_cr3);
                flush_on_root_switch();
            }
        }
        return true;
    }

    false
}

/// Handles a SLAT violation VMEXIT (Intel EPT violation or AMD NPF), switching between
/// `slat::cr3::HYPERV` and `slat::cr3::SHADOW` on hooked execute transitions and handling
/// cross-page split instructions (`violation.cpp:7-41`).
///
/// Returns `true` if the attachment handled the violation (restoring `HYPERV` from a non-`HYPERV`
/// SLAT root, staying in `SHADOW` after a split-execute grant or bounded stale-TLB retry, or
/// entering `SHADOW` on a hooked page), or `false` if the violation should be left to Hyper-V.
///
/// # Concurrency & Lock Order (`docs/PORTING.md` §4, §5 #5)
/// - Must **never** be called from NMI context (acquires `slat::hook::HOOKS` at Lock Level 2 and,
///   on the `SHADOW` branch, may reach `slab::BUCKETS` / `page::PAGE_MTX` at Lock Levels 4–5 via
///   `handle_page_split` -> `find_split_leaf`, and may invoke `hook::cache::flush_all()` after
///   dropping `HOOKS.write()` on `NewlyGranted`).
/// - Caller must hold **no** attachment locks (`SHADOW_MTX`, `HOOKS`, `logs::STATE`,
///   `slab::BUCKETS`, `page::PAGE_MTX`).
/// - Acquiring `HOOKS` establishes **only** attachment-level software serialization; it does
///   **not** quiesce Hyper-V, peer processors, external software writers, or hardware page-table
///   walkers / A/D updaters.
/// - On `NewlyGranted`, `HOOKS.write()` is strictly dropped before calling
///   [`hook::cache::flush_all`] to broadcast an epoch-acked cross-vCPU NMI shootdown. On
///   `AlreadyExecutable` (within [`MAX_ALREADY_EXEC_RETRIES`]), local [`arch::flush_slat_single`]
///   invalidates only `SHADOW` on the current logical processor without cross-vCPU NMIs.
///
/// # Safety
/// - **Hardware, VMEXIT, & architecture initialization:** Must execute on x86-64 hardware
///   (unavailable under Miri) in Ring -1 VMX root (Intel: CPL 0 with an active current VMCS
///   loaded via `VMPTRLD` on a CPU supporting `INVEPT AllContext`) or SVM host VMEXIT context
///   (AMD: strictly after [`crate::arch::init`] has completed with `VMCB_GADGET` stable,
///   executable, and instruction-cache-coherent with no concurrent writes, under Hyper-V's
///   expected VMEXIT `GS`/register state yielding a live, 8-byte-aligned current-vCPU `Vmcb` with
///   initialized, readable, race-free `control.first_exit_info` / `control.second_exit_info` /
///   `control.nested_cr3` / `save_state.rip` / `save_state.cr3`, initialized, readable, and
///   exclusively writable `control.clean` (volatile read-modify-written by AMD `set_slat_cr3`),
///   and exclusively writable `control.nested_cr3` / `control.tlb_control`, with no concurrent
///   reads/writes or conflicting live Rust `&`/`&mut` references). Must
///   execute on an actual SLAT-violation VMEXIT (Intel EPT violation / AMD NPF) where the
///   architectural qualification / exit-info and guest physical address fields are valid.
/// - **Published SLAT roots, vCPU table, & NMI broadcast readiness:** `slat::cr3::init()`,
///   `crate::vcpu::init()`, and `crate::intr::nmi::init()` (`vmexit::first::handle`) must have
///   completed (happens-before this call) so `slat::cr3::hyperv()` holds the valid, live Hyper-V
///   SLAT root pointer (raw `0` can be a valid AMD `nested_cr3`), `vcpu::try_curr` / `vcpu::curr_id`
///   `GS` preconditions hold, and `hook::cache::flush_all` (`intr::nmi::send_all_but_self`)
///   preconditions hold whenever `active_cr3` matches published `SHADOW`. Whenever
///   `active_cr3.raw() != hyperv_cr3.raw()` or `HOOKS.list` is non-empty, `slat::cr3::init_shadow()`
///   must also have completed so `slat::cr3::shadow()` holds a valid, live, identity-mapped shadow
///   SLAT root matching the compiled architecture.
/// - **Non-`HYPERV` split & PTE-update boundaries:** When `active_cr3.raw() != hyperv_cr3.raw()`,
///   caller must uphold every [`hook::page_split::handle_page_split`] precondition: live
///   identity-mapped 4 KiB-aligned 512-entry `SHADOW` and guest page tables with compatible raw
///   provenance, initialized/disjoint/round-trip-mapped `mem::alloc::page` when splitting is
///   needed, exclusive software ownership on overwritten large parent entries and the leaf
///   `SlatPte`, and the separate `docs/PORTING.md` §5 #36 (read-only snapshots) vs §5 #11/#37
///   (live in-place atomic entry publication and hardware-walker/A/D/cache synchronization)
///   boundaries.
#[must_use]
pub unsafe fn handle() -> bool {
    handle_with(
        &hook::HOOKS,
        || {
            // SAFETY: Caller upholds `arch::slat_violation` Ring -1 SLAT-violation VMEXIT and
            // post-`arch::init` preconditions.
            unsafe { arch::slat_violation() }
        },
        || {
            // SAFETY: Caller upholds `arch::slat_cr3` Ring -1 VMEXIT and post-`arch::init`
            // preconditions.
            unsafe { arch::slat_cr3() }
        },
        cr3::hyperv,
        cr3::shadow,
        || {
            // SAFETY: Caller upholds `arch::rip` Ring -1 VMEXIT and post-`arch::init`
            // preconditions.
            unsafe { arch::rip() }
        },
        || {
            if vcpu::is_initialized() {
                // SAFETY: `vcpu::is_initialized()` is true; caller upholds `vcpu::try_curr` `GS`
                // hardware preconditions.
                unsafe { vcpu::try_curr() }
            } else {
                None
            }
        },
        hook::cache::current_epoch,
        |page_gpa, rip, state| {
            // SAFETY: `HOOKS.write()` is held exclusively (Lock Level 2); caller upholds all
            // `handle_page_split` Ring -1, published-`SHADOW`, table-mapping, allocator, non-NMI,
            // and §5 #11 / #36 / #37 preconditions.
            unsafe { hook::page_split::handle_page_split(page_gpa, rip, state) }
        },
        |new_cr3| {
            // SAFETY: Caller upholds `arch::set_slat_cr3` Ring -1 VMEXIT, post-`arch::init`, and
            // valid live `HYPERV`/`SHADOW` SLAT root preconditions.
            unsafe { arch::set_slat_cr3(new_cr3) };
        },
        || {
            // SAFETY: Caller upholds `arch::flush_slat_on_root_switch` Ring -1 VMEXIT and
            // post-`arch::init` preconditions for a pure `HYPERV <-> SHADOW` switch.
            unsafe { arch::flush_slat_on_root_switch() };
        },
        |root| {
            // SAFETY: Caller upholds `arch::flush_slat_single` Ring -1 VMEXIT, post-`arch::init`,
            // and valid published `SHADOW` SLAT root preconditions.
            unsafe { arch::flush_slat_single(root) };
        },
        || {
            // SAFETY: `HOOKS.write()` was strictly dropped before calling `flush_all`; caller
            // guarantees non-NMI Ring -1 VMEXIT context, zero held attachment locks, and all
            // `hook::cache::flush_all` (`vcpu`, `arch`, `intr::nmi`) preconditions.
            let _ = unsafe { hook::cache::flush_all() };
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::defs::{PAGE_SHIFT, PAGE_SIZE, PAGING_ENTRY_COUNT};
    use crate::mem::alloc::page::{self, test_support::with_reserved};
    use crate::mem::map::test_override;
    use crate::mem::{map_phys, pfn_for_map};
    use crate::slat::hook::{HOOKS, HookInfo, HooksLock, SplitExecGrant, page_split};
    use core::cell::RefCell;
    use core::ptr::NonNull;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use shared::heap::HVA_HEAP_PAGE_COUNT;
    use std::alloc::{Layout, alloc_zeroed, dealloc};
    use std::vec::Vec;

    #[cfg(miri)]
    const MAX_WAIT_YIELDS: usize = 20_000;
    #[cfg(not(miri))]
    const MAX_WAIT_YIELDS: usize = 10_000_000;
    const POST_FINISH_GRACE_YIELDS: usize = 1024;

    const MASK_4K_PFN_IN_RAW: u64 = 0x0000_FFFF_FFFF_F000;
    const BIT_LARGE_PAGE: u64 = 1u64 << 7;

    #[cfg(feature = "intel")]
    const NONLEAF_SLAT_FLAGS: u64 = 0x0000_0000_0000_0407; // R | W | X | UME
    #[cfg(feature = "amd")]
    const NONLEAF_SLAT_FLAGS: u64 = 0x0000_0000_0000_0007; // Present | Write | Supervisor

    #[cfg(feature = "intel")]
    const INTEL_SPLIT_ATTR_MASK: u64 = 0x9600_0000_0000_077F;
    #[cfg(feature = "amd")]
    const AMD_SPLIT_2MB_ATTR_MASK: u64 = 0xF800_0000_0000_017F;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Event {
        ReadViolation,
        ReadActiveCr3,
        ReadHypervCr3,
        ReadShadowCr3 {
            hooks_read_locked: bool,
            hooks_unlocked: bool,
        },
        ReadRip {
            hooks_unlocked: bool,
        },
        PageSplit {
            page_gpa: PhysAddr,
            rip: u64,
            hooks_write_locked: bool,
        },
        SetSlatCr3 {
            cr3_raw: u64,
            hooks_read_locked: bool,
            hooks_unlocked: bool,
        },
        FlushOnRootSwitch {
            hooks_read_locked: bool,
            hooks_unlocked: bool,
        },
        FlushSingle {
            root_raw: u64,
            hooks_read_locked: bool,
            hooks_unlocked: bool,
        },
        FlushAll {
            hooks_read_locked: bool,
            hooks_unlocked: bool,
        },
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

    struct HooksResetGuard;

    impl Drop for HooksResetGuard {
        fn drop(&mut self) {
            let mut state = HOOKS.write();
            let old = core::mem::replace(&mut *state, HookState::new());
            drop(old);
        }
    }

    fn assert_hooks_clean() {
        assert_eq!(HOOKS.active_hook_count(), 0);
        let state = HOOKS.read();
        assert!(state.list.is_empty());
        assert_eq!(state.list.len(), 0);
        assert!(state.list.iter().next().is_none());
        assert_eq!(state.zero_page_hpa, 0);
        assert_eq!(state.heap_gpa, 0);
        assert_eq!(state.heap_pages, 0);
        assert!(state.hidden_pages.is_empty());
        assert_eq!(state.hidden_pages.capacity(), 0);
        assert!(state.split_exec_grants.is_empty());
        assert_eq!(state.split_exec_grants.capacity(), 0);
        assert!(state.retired_pts.is_empty());
        drop(state);
        assert_eq!(HOOKS.retired_pt_count(), 0);
    }

    fn is_write_locked(hooks: &HooksLock) -> bool {
        hooks.is_write_locked()
    }

    fn is_read_locked(hooks: &HooksLock) -> bool {
        hooks.is_read_locked()
    }

    fn is_unlocked(hooks: &HooksLock) -> bool {
        hooks.try_write().is_some()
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

    struct AbortFlagOnDrop<'a> {
        aborted: &'a AtomicBool,
        armed: bool,
    }

    impl<'a> AbortFlagOnDrop<'a> {
        fn new(aborted: &'a AtomicBool) -> Self {
            Self {
                aborted,
                armed: true,
            }
        }

        fn disarm(&mut self) {
            self.armed = false;
        }
    }

    impl Drop for AbortFlagOnDrop<'_> {
        fn drop(&mut self) {
            if self.armed {
                // Relaxed-only abort signaling wakes peers on unwind without introducing any
                // Release/Acquire happens-before edge for `HOOKS` payloads.
                self.aborted.store(true, Ordering::Relaxed);
            }
        }
    }

    fn wait_until_bounded(aborted: &AtomicBool, mut cond: impl FnMut() -> bool, timeout_msg: &str) {
        let mut yields = 0usize;
        while !cond() {
            assert!(
                !aborted.load(Ordering::Relaxed),
                "peer aborted while waiting: {timeout_msg}"
            );
            yields += 1;
            assert!(yields < MAX_WAIT_YIELDS, "timed out waiting: {timeout_msg}");
            std::thread::yield_now();
        }
    }

    struct AlignedRam {
        ptr: *mut u8,
        layout: Layout,
        num_pages: usize,
    }

    impl AlignedRam {
        fn new(num_pages: usize) -> Self {
            assert!(num_pages >= 8);
            let layout = Layout::from_size_align(num_pages * PAGE_SIZE, PAGE_SIZE)
                .expect("valid aligned RAM layout");
            // SAFETY: Non-zero size and 4 KiB power-of-two alignment.
            let ptr = unsafe { alloc_zeroed(layout) };
            assert!(!ptr.is_null(), "aligned RAM allocation failed");
            Self {
                ptr,
                layout,
                num_pages,
            }
        }

        fn base(&self) -> *mut u8 {
            self.ptr
        }

        fn read_word(&self, frame: usize, idx: usize) -> u64 {
            assert!(frame < self.num_pages && idx < PAGING_ENTRY_COUNT);
            // SAFETY: In-bounds 8-byte-aligned entry inside `self.ptr`.
            unsafe {
                self.ptr
                    .add(frame * PAGE_SIZE)
                    .cast::<u64>()
                    .add(idx)
                    .read_volatile()
            }
        }

        fn write_word(&self, frame: usize, idx: usize, val: u64) {
            assert!(frame < self.num_pages && idx < PAGING_ENTRY_COUNT);
            // SAFETY: In-bounds 8-byte-aligned entry inside `self.ptr` with no conflicting borrows.
            unsafe {
                self.ptr
                    .add(frame * PAGE_SIZE)
                    .cast::<u64>()
                    .add(idx)
                    .write_volatile(val);
            }
        }
    }

    impl Drop for AlignedRam {
        fn drop(&mut self) {
            // SAFETY: `self.ptr` was allocated with `self.layout` via `alloc_zeroed`.
            unsafe { dealloc(self.ptr, self.layout) };
        }
    }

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
    const fn expected_split_pte(large_2mb_raw: u64, idx: u64) -> u64 {
        (large_2mb_raw & INTEL_SPLIT_ATTR_MASK)
            | (large_2mb_raw & 0x0000_FFFF_FFE0_0000)
            | (idx << 12)
    }

    #[cfg(feature = "amd")]
    const fn expected_split_pte(large_2mb_raw: u64, idx: u64) -> u64 {
        let pat_bit7 = ((large_2mb_raw >> 12) & 1) << 7;
        (large_2mb_raw & AMD_SPLIT_2MB_ATTR_MASK)
            | pat_bit7
            | (large_2mb_raw & 0x0000_FFFF_FFE0_0000)
            | (idx << 12)
    }

    #[cfg(feature = "intel")]
    const fn rich_nx_4k_leaf(pfn: u64) -> u64 {
        ((pfn & 0x000F_FFFF_FFFF) << 12) | 0x0000_0000_0000_0F73 | 0xB600_0000_0000_0000
    }

    #[cfg(feature = "amd")]
    const fn rich_nx_4k_leaf(pfn: u64) -> u64 {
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
        ((pfn_2m & 0x07FF_FFFF) << 21)
            | BIT_LARGE_PAGE
            | 0x0000_0000_0000_117F
            | 0xD000_0000_0000_0000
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

    /// Runs `f(arena_base, reserved_pages)` inside a serialized 32 MiB page-allocator arena
    /// with clean `HOOKS` entry/unwind reset and thread-local identity-map override.
    ///
    /// # Safety
    /// - **Serialized exclusive access to global `HOOKS` and allocators:** No code outside this
    ///   serialized fixture may concurrently access, lock, or mutate global `HOOKS` or the page /
    ///   slab allocators across the entire execution of `with_violation_arena` (entry check,
    ///   closure `f`, and teardown reset/deallocation). `HOOKS` must be clean and unlocked on
    ///   entry, and no `HOOKS` read/write guard may remain held when `f` exits or unwinds.
    /// - **No escape & worker quiescence before backing teardown:** Every worker thread spawned
    ///   by `f` that accesses `HOOKS`, the allocators, or `arena_base` must be joined strictly
    ///   before `f` exits or unwinds (e.g., via `std::thread::scope`), and no allocation,
    ///   `HookState`/list node, `SlabVec`, raw pointer, or reference derived from `arena_base` or
    ///   the allocators may escape `f` or be accessed after `f` returns/unwinds so
    ///   `HooksResetGuard` releases all `HOOKS` backing strictly before `with_reserved` tears
    ///   down the page/slab arena.
    /// - **Identity-map override:** Forwards `page::test_support::with_reserved` and
    ///   `test_override::with_identity_map` preconditions across normal return and panic unwind:
    ///   all dereferences through `map_phys` on this thread must stay within the live 32 MiB
    ///   `arena_base` with consistent raw provenance, and no derived pointer may escape or
    ///   outlive the backing allocation.
    unsafe fn with_violation_arena(usable_pages: usize, f: impl FnOnce(*mut u8, usize)) {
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
            assert_hooks_clean();
            let _hooks_guard = HooksResetGuard;

            let probe = page::alloc(1).expect("probe allocation must succeed");
            assert_eq!(page::index_of(probe.as_ptr()), Some(reserved));
            // SAFETY: `probe` came from the contiguous 32 MiB arena at frame `reserved`.
            let arena_base = unsafe { probe.as_ptr().sub(reserved * PAGE_SIZE) };
            // SAFETY: `probe` is the exact 1-page allocation acquired above with no live aliases.
            unsafe { page::free(probe.as_ptr(), 1) };
            assert_eq!(page::free_count(), usable_pages);

            // SAFETY: `arena_base` is non-null, 4 KiB-aligned, covers 32 MiB for the closure,
            // and caller upholds no-escape, quiescence, thread-join, and mapping contracts.
            unsafe {
                test_override::with_identity_map(arena_base, || {
                    assert_eq!(pfn_for_map(arena_base), 0);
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

    fn read_arena_word(frame: usize, idx: usize) -> u64 {
        assert!(frame < HVA_HEAP_PAGE_COUNT && idx < PAGING_ENTRY_COUNT);
        // SAFETY: In-bounds 8-byte-aligned entry inside the active synthetic RAM arena.
        unsafe { map_phys::<u64>(frame * PAGE_SIZE).add(idx).read_volatile() }
    }

    fn write_arena_word(frame: usize, idx: usize, val: u64) {
        assert!(frame < HVA_HEAP_PAGE_COUNT && idx < PAGING_ENTRY_COUNT);
        // SAFETY: In-bounds 8-byte-aligned entry inside the active synthetic RAM arena.
        unsafe {
            map_phys::<u64>(frame * PAGE_SIZE)
                .add(idx)
                .write_volatile(val);
        }
    }

    #[test]
    fn early_guards_reject_without_later_arch_queries_or_locks() {
        let local_hooks = HooksLock::new();
        // Hold write lock on the SAME thread: any attempt by early-rejected paths to acquire
        // `local_hooks` (read or write) would immediately deadlock.
        let _held_write = local_hooks.write();

        // 1. `caused_by_translation == false` rejects immediately even with execute access.
        for access in [
            PagePerm::NONE,
            PagePerm::READ,
            PagePerm::WRITE,
            PagePerm::EXECUTE,
            PagePerm::RWX,
        ] {
            let trace = Trace::new();
            let handled = handle_with(
                &local_hooks,
                || {
                    trace.push(Event::ReadViolation);
                    SlatViolation {
                        gpa: 0x5000,
                        access,
                        caused_by_translation: false,
                    }
                },
                || {
                    trace.push(Event::ReadActiveCr3);
                    Cr3(0x1000)
                },
                || {
                    trace.push(Event::ReadHypervCr3);
                    Cr3(0x2000)
                },
                || {
                    trace.push(Event::ReadShadowCr3 {
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                    Cr3(0x3000)
                },
                || {
                    trace.push(Event::ReadRip {
                        hooks_unlocked: false,
                    });
                    0x1000_0FF1
                },
                || panic!("early/HYPERV path must not read curr vcpu"),
                || panic!("early/HYPERV path must not read flush epoch"),
                |page_gpa, rip, _state| {
                    trace.push(Event::PageSplit {
                        page_gpa,
                        rip,
                        hooks_write_locked: true,
                    });
                    PageSplitOutcome::NothingToDo
                },
                |cr3| {
                    trace.push(Event::SetSlatCr3 {
                        cr3_raw: cr3.raw(),
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                },
                || {
                    trace.push(Event::FlushOnRootSwitch {
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                },
                |root| {
                    trace.push(Event::FlushSingle {
                        root_raw: root.raw(),
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                },
                || {
                    trace.push(Event::FlushAll {
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                },
            );
            assert!(!handled);
            assert_eq!(trace.take(), [Event::ReadViolation]);
        }

        // 2. Missing execute bit rejects immediately even when `caused_by_translation == true`.
        for access in [
            PagePerm::NONE,
            PagePerm::READ,
            PagePerm::WRITE,
            PagePerm::RW,
            PagePerm(0xFB), // all bits set except EXECUTE (bit 2)
        ] {
            let trace = Trace::new();
            let handled = handle_with(
                &local_hooks,
                || {
                    trace.push(Event::ReadViolation);
                    SlatViolation {
                        gpa: 0x5000,
                        access,
                        caused_by_translation: true,
                    }
                },
                || {
                    trace.push(Event::ReadActiveCr3);
                    Cr3(0x1000)
                },
                || {
                    trace.push(Event::ReadHypervCr3);
                    Cr3(0x2000)
                },
                || {
                    trace.push(Event::ReadShadowCr3 {
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                    Cr3(0x3000)
                },
                || {
                    trace.push(Event::ReadRip {
                        hooks_unlocked: false,
                    });
                    0x1000_0FF1
                },
                || panic!("early/HYPERV path must not read curr vcpu"),
                || panic!("early/HYPERV path must not read flush epoch"),
                |page_gpa, rip, _state| {
                    trace.push(Event::PageSplit {
                        page_gpa,
                        rip,
                        hooks_write_locked: true,
                    });
                    PageSplitOutcome::NothingToDo
                },
                |cr3| {
                    trace.push(Event::SetSlatCr3 {
                        cr3_raw: cr3.raw(),
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                },
                || {
                    trace.push(Event::FlushOnRootSwitch {
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                },
                |root| {
                    trace.push(Event::FlushSingle {
                        root_raw: root.raw(),
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                },
                || {
                    trace.push(Event::FlushAll {
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                },
            );
            assert!(!handled);
            assert_eq!(trace.take(), [Event::ReadViolation]);
        }

        drop(_held_write);

        // 3. Positive controls: any access mask containing bit 2 (`EXECUTE`) passes both guards.
        for access in [
            PagePerm::EXECUTE,
            PagePerm::RX,
            PagePerm::WRITE | PagePerm::EXECUTE,
            PagePerm::RWX,
            PagePerm(0xFC),
        ] {
            let trace = Trace::new();
            let handled = handle_with(
                &local_hooks,
                || {
                    trace.push(Event::ReadViolation);
                    SlatViolation {
                        gpa: 0x5000,
                        access,
                        caused_by_translation: true,
                    }
                },
                || {
                    trace.push(Event::ReadActiveCr3);
                    Cr3(0x105E)
                },
                || {
                    trace.push(Event::ReadHypervCr3);
                    Cr3(0x105E)
                },
                || {
                    trace.push(Event::ReadShadowCr3 {
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                    Cr3(0x205E)
                },
                || {
                    trace.push(Event::ReadRip {
                        hooks_unlocked: false,
                    });
                    0x1000_0FF1
                },
                || panic!("early/HYPERV path must not read curr vcpu"),
                || panic!("early/HYPERV path must not read flush epoch"),
                |page_gpa, rip, _state| {
                    trace.push(Event::PageSplit {
                        page_gpa,
                        rip,
                        hooks_write_locked: true,
                    });
                    PageSplitOutcome::NothingToDo
                },
                |cr3| {
                    trace.push(Event::SetSlatCr3 {
                        cr3_raw: cr3.raw(),
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                },
                || {
                    trace.push(Event::FlushOnRootSwitch {
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                },
                |root| {
                    trace.push(Event::FlushSingle {
                        root_raw: root.raw(),
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                },
                || {
                    trace.push(Event::FlushAll {
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                },
            );
            assert!(!handled);
            assert_eq!(
                trace.take(),
                [
                    Event::ReadViolation,
                    Event::ReadActiveCr3,
                    Event::ReadHypervCr3
                ]
            );
        }
    }

    #[test]
    fn raw_root_flag_equality_compares_all_64_bits() {
        let local_hooks = HooksLock::new();
        let base_pfn = 0x0000_0001_2345_6000u64;

        // Same PFN [47:12], differing in low flags [11:0] or high bits [63:48]:
        // 1. When active_cr3 == shadow_cr3 (matching all 64 bits, nonzero) and differs from
        //    hyperv_cr3 only in flags -> enters SHADOW branch and switches back to hyperv_cr3
        //    (skipping `HOOKS.write()` / `on_page_split` on empty `local_hooks`).
        // 2. When active_cr3 matches NEITHER hyperv_cr3 nor shadow_cr3 (same PFN, differing
        //    flags) -> fails closed without reading RIP, locking, splitting, switching, or flushing.
        let mismatch_pairs = [
            (Cr3(base_pfn | 0x005E), Cr3(base_pfn | 0x001E)),
            (Cr3(base_pfn | 0x0001), Cr3(base_pfn)),
            (
                Cr3(base_pfn | 0x0001_0000_0000_005E),
                Cr3(base_pfn | 0x005E),
            ),
            (Cr3(0x8000_0000_0000_0000), Cr3(0)),
        ];

        for (active_cr3, hyperv_cr3) in mismatch_pairs {
            assert_eq!(
                active_cr3.address_of_page_directory(),
                hyperv_cr3.address_of_page_directory()
            );
            assert_ne!(active_cr3.raw(), hyperv_cr3.raw());

            // 1. Exact 64-bit match with published `shadow_cr3` -> SHADOW branch.
            let trace = Trace::new();
            let handled = handle_with(
                &local_hooks,
                || {
                    trace.push(Event::ReadViolation);
                    SlatViolation {
                        gpa: 0x9ABC,
                        access: PagePerm::EXECUTE,
                        caused_by_translation: true,
                    }
                },
                || {
                    trace.push(Event::ReadActiveCr3);
                    active_cr3
                },
                || {
                    trace.push(Event::ReadHypervCr3);
                    hyperv_cr3
                },
                || {
                    trace.push(Event::ReadShadowCr3 {
                        hooks_read_locked: is_read_locked(&local_hooks),
                        hooks_unlocked: is_unlocked(&local_hooks),
                    });
                    active_cr3
                },
                || {
                    trace.push(Event::ReadRip {
                        hooks_unlocked: is_unlocked(&local_hooks),
                    });
                    0x1000_0FF1
                },
                || panic!("empty-hook/foreign SHADOW path must not read curr vcpu"),
                || panic!("empty-hook/foreign SHADOW path must not read flush epoch"),
                |page_gpa, rip, _state| {
                    trace.push(Event::PageSplit {
                        page_gpa,
                        rip,
                        hooks_write_locked: is_write_locked(&local_hooks),
                    });
                    PageSplitOutcome::NothingToDo
                },
                |cr3| {
                    trace.push(Event::SetSlatCr3 {
                        cr3_raw: cr3.raw(),
                        hooks_read_locked: is_read_locked(&local_hooks),
                        hooks_unlocked: is_unlocked(&local_hooks),
                    });
                },
                || {
                    trace.push(Event::FlushOnRootSwitch {
                        hooks_read_locked: is_read_locked(&local_hooks),
                        hooks_unlocked: is_unlocked(&local_hooks),
                    });
                },
                |root| {
                    trace.push(Event::FlushSingle {
                        root_raw: root.raw(),
                        hooks_read_locked: is_read_locked(&local_hooks),
                        hooks_unlocked: is_unlocked(&local_hooks),
                    });
                },
                || {
                    trace.push(Event::FlushAll {
                        hooks_read_locked: is_read_locked(&local_hooks),
                        hooks_unlocked: is_unlocked(&local_hooks),
                    });
                },
            );
            assert!(handled);
            assert_eq!(
                trace.take(),
                [
                    Event::ReadViolation,
                    Event::ReadActiveCr3,
                    Event::ReadHypervCr3,
                    Event::ReadShadowCr3 {
                        hooks_read_locked: false,
                        hooks_unlocked: true,
                    },
                    Event::ReadRip {
                        hooks_unlocked: true,
                    },
                    Event::SetSlatCr3 {
                        cr3_raw: hyperv_cr3.raw(),
                        hooks_read_locked: false,
                        hooks_unlocked: true,
                    },
                    Event::FlushOnRootSwitch {
                        hooks_read_locked: false,
                        hooks_unlocked: true,
                    },
                ]
            );
            assert!(is_unlocked(&local_hooks));

            // 2. Same PFN as `hyperv_cr3`, but distinct from both `hyperv_cr3` and `shadow_cr3`
            //    -> must fail closed without touching SLAT root, reading RIP, or locking.
            let trace = Trace::new();
            let handled = handle_with(
                &local_hooks,
                || {
                    trace.push(Event::ReadViolation);
                    SlatViolation {
                        gpa: 0x9ABC,
                        access: PagePerm::EXECUTE,
                        caused_by_translation: true,
                    }
                },
                || {
                    trace.push(Event::ReadActiveCr3);
                    active_cr3
                },
                || {
                    trace.push(Event::ReadHypervCr3);
                    hyperv_cr3
                },
                || {
                    trace.push(Event::ReadShadowCr3 {
                        hooks_read_locked: is_read_locked(&local_hooks),
                        hooks_unlocked: is_unlocked(&local_hooks),
                    });
                    Cr3(0x7000)
                },
                || {
                    trace.push(Event::ReadRip {
                        hooks_unlocked: is_unlocked(&local_hooks),
                    });
                    0x1000_0FF1
                },
                || panic!("empty-hook/foreign SHADOW path must not read curr vcpu"),
                || panic!("empty-hook/foreign SHADOW path must not read flush epoch"),
                |page_gpa, rip, _state| {
                    trace.push(Event::PageSplit {
                        page_gpa,
                        rip,
                        hooks_write_locked: is_write_locked(&local_hooks),
                    });
                    PageSplitOutcome::NothingToDo
                },
                |cr3| {
                    trace.push(Event::SetSlatCr3 {
                        cr3_raw: cr3.raw(),
                        hooks_read_locked: is_read_locked(&local_hooks),
                        hooks_unlocked: is_unlocked(&local_hooks),
                    });
                },
                || {
                    trace.push(Event::FlushOnRootSwitch {
                        hooks_read_locked: is_read_locked(&local_hooks),
                        hooks_unlocked: is_unlocked(&local_hooks),
                    });
                },
                |root| {
                    trace.push(Event::FlushSingle {
                        root_raw: root.raw(),
                        hooks_read_locked: is_read_locked(&local_hooks),
                        hooks_unlocked: is_unlocked(&local_hooks),
                    });
                },
                || {
                    trace.push(Event::FlushAll {
                        hooks_read_locked: is_read_locked(&local_hooks),
                        hooks_unlocked: is_unlocked(&local_hooks),
                    });
                },
            );
            assert!(!handled);
            assert_eq!(
                trace.take(),
                [
                    Event::ReadViolation,
                    Event::ReadActiveCr3,
                    Event::ReadHypervCr3,
                    Event::ReadShadowCr3 {
                        hooks_read_locked: false,
                        hooks_unlocked: true,
                    },
                ]
            );
            assert!(is_unlocked(&local_hooks));
        }

        // Exact 64-bit equality (including AMD raw-zero `Cr3(0) == Cr3(0)`) -> HYPERV branch
        // miss on empty `local_hooks`.
        for equal_cr3 in [Cr3(base_pfn | 0xA55A_0000_0000_005E), Cr3(0)] {
            let trace = Trace::new();
            let handled = handle_with(
                &local_hooks,
                || {
                    trace.push(Event::ReadViolation);
                    SlatViolation {
                        gpa: 0x9ABC,
                        access: PagePerm::EXECUTE,
                        caused_by_translation: true,
                    }
                },
                || {
                    trace.push(Event::ReadActiveCr3);
                    equal_cr3
                },
                || {
                    trace.push(Event::ReadHypervCr3);
                    equal_cr3
                },
                || {
                    trace.push(Event::ReadShadowCr3 {
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                    Cr3(0x7000)
                },
                || {
                    trace.push(Event::ReadRip {
                        hooks_unlocked: false,
                    });
                    0x1000_0FF1
                },
                || panic!("early/HYPERV path must not read curr vcpu"),
                || panic!("early/HYPERV path must not read flush epoch"),
                |page_gpa, rip, _state| {
                    trace.push(Event::PageSplit {
                        page_gpa,
                        rip,
                        hooks_write_locked: true,
                    });
                    PageSplitOutcome::NothingToDo
                },
                |cr3| {
                    trace.push(Event::SetSlatCr3 {
                        cr3_raw: cr3.raw(),
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                },
                || {
                    trace.push(Event::FlushOnRootSwitch {
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                },
                |root| {
                    trace.push(Event::FlushSingle {
                        root_raw: root.raw(),
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                },
                || {
                    trace.push(Event::FlushAll {
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                },
            );
            assert!(!handled);
            assert_eq!(
                trace.take(),
                [
                    Event::ReadViolation,
                    Event::ReadActiveCr3,
                    Event::ReadHypervCr3,
                ]
            );
        }

        // Positive hooked match when `active == HYPERV`, explicitly including AMD valid raw-zero
        // `Cr3(0) == Cr3(0)`: must return `true` with `HOOKS.read()` held during `ReadShadowCr3`
        // and dropped strictly before `SetSlatCr3` and `FlushOnRootSwitch`.
        // SAFETY: Serialized single-threaded test with exclusive access to global `HOOKS` and
        // allocators; no `HOOKS` guard remains held on exit/unwind, no workers are spawned, and
        // no pointers or allocations escape before `HooksResetGuard` and backing teardown.
        unsafe {
            with_violation_arena(16, |_base, _reserved| {
                let shadow_cr3 = Cr3(0x0000_0000_0000_705E);
                {
                    let mut state = HOOKS.write();
                    assert_eq!(
                        state.list.push_front(HookInfo {
                            gpa: 0x9000 | 0x321,
                            original_hpa: 0x10_0000,
                            shadow_hpa: 0x20_0000,
                            shadow_owned: false,
                            ..HookInfo::default()
                        }),
                        Ok(())
                    );
                }

                for equal_cr3 in [Cr3(base_pfn | 0xA55A_0000_0000_005E), Cr3(0)] {
                    let trace = Trace::new();
                    let handled = handle_with(
                        &HOOKS,
                        || {
                            trace.push(Event::ReadViolation);
                            SlatViolation {
                                gpa: 0x9ABC,
                                access: PagePerm::EXECUTE,
                                caused_by_translation: true,
                            }
                        },
                        || {
                            trace.push(Event::ReadActiveCr3);
                            equal_cr3
                        },
                        || {
                            trace.push(Event::ReadHypervCr3);
                            equal_cr3
                        },
                        || {
                            trace.push(Event::ReadShadowCr3 {
                                hooks_read_locked: is_read_locked(&HOOKS),
                                hooks_unlocked: is_unlocked(&HOOKS),
                            });
                            shadow_cr3
                        },
                        || {
                            trace.push(Event::ReadRip {
                                hooks_unlocked: false,
                            });
                            0x1000_0FF1
                        },
                        || panic!("HYPERV branch must not read curr vcpu"),
                        || panic!("HYPERV branch must not read flush epoch"),
                        |page_gpa, rip, _state| {
                            trace.push(Event::PageSplit {
                                page_gpa,
                                rip,
                                hooks_write_locked: true,
                            });
                            PageSplitOutcome::NothingToDo
                        },
                        |cr3| {
                            trace.push(Event::SetSlatCr3 {
                                cr3_raw: cr3.raw(),
                                hooks_read_locked: is_read_locked(&HOOKS),
                                hooks_unlocked: is_unlocked(&HOOKS),
                            });
                        },
                        || {
                            trace.push(Event::FlushOnRootSwitch {
                                hooks_read_locked: is_read_locked(&HOOKS),
                                hooks_unlocked: is_unlocked(&HOOKS),
                            });
                        },
                        |root| {
                            trace.push(Event::FlushSingle {
                                root_raw: root.raw(),
                                hooks_read_locked: is_read_locked(&HOOKS),
                                hooks_unlocked: is_unlocked(&HOOKS),
                            });
                        },
                        || {
                            trace.push(Event::FlushAll {
                                hooks_read_locked: is_read_locked(&HOOKS),
                                hooks_unlocked: is_unlocked(&HOOKS),
                            });
                        },
                    );
                    assert!(handled);
                    assert_eq!(
                        trace.take(),
                        [
                            Event::ReadViolation,
                            Event::ReadActiveCr3,
                            Event::ReadHypervCr3,
                            Event::ReadShadowCr3 {
                                hooks_read_locked: true,
                                hooks_unlocked: false,
                            },
                            Event::SetSlatCr3 {
                                cr3_raw: shadow_cr3.raw(),
                                hooks_read_locked: false,
                                hooks_unlocked: true,
                            },
                            Event::FlushOnRootSwitch {
                                hooks_read_locked: false,
                                hooks_unlocked: true,
                            },
                        ]
                    );
                    assert!(is_unlocked(&HOOKS));
                }

                // Non-empty miss control when `active == HYPERV == Cr3(0)` for an unhooked GPA.
                let trace = Trace::new();
                let handled = handle_with(
                    &HOOKS,
                    || {
                        trace.push(Event::ReadViolation);
                        SlatViolation {
                            gpa: 0xAABC,
                            access: PagePerm::EXECUTE,
                            caused_by_translation: true,
                        }
                    },
                    || {
                        trace.push(Event::ReadActiveCr3);
                        Cr3(0)
                    },
                    || {
                        trace.push(Event::ReadHypervCr3);
                        Cr3(0)
                    },
                    || {
                        trace.push(Event::ReadShadowCr3 {
                            hooks_read_locked: false,
                            hooks_unlocked: false,
                        });
                        shadow_cr3
                    },
                    || {
                        trace.push(Event::ReadRip {
                            hooks_unlocked: false,
                        });
                        0x1000_0FF1
                    },
                    || panic!("HYPERV branch must not read curr vcpu"),
                    || panic!("HYPERV branch must not read flush epoch"),
                    |page_gpa, rip, _state| {
                        trace.push(Event::PageSplit {
                            page_gpa,
                            rip,
                            hooks_write_locked: true,
                        });
                        PageSplitOutcome::NothingToDo
                    },
                    |cr3| {
                        trace.push(Event::SetSlatCr3 {
                            cr3_raw: cr3.raw(),
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    || {
                        trace.push(Event::FlushOnRootSwitch {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    |root| {
                        trace.push(Event::FlushSingle {
                            root_raw: root.raw(),
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    || {
                        trace.push(Event::FlushAll {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                );
                assert!(!handled);
                assert_eq!(
                    trace.take(),
                    [
                        Event::ReadViolation,
                        Event::ReadActiveCr3,
                        Event::ReadHypervCr3,
                    ]
                );
                assert!(is_unlocked(&HOOKS));
            });
        }
    }

    #[test]
    fn hyperv_branch_page_mask_lookup_duplicates_unaligned_match_and_miss() {
        // SAFETY: Serialized single-threaded test with exclusive access to global `HOOKS` and
        // allocators; no `HOOKS` guard remains held on exit/unwind, no workers are spawned, and
        // no pointers or allocations escape before `HooksResetGuard` and backing teardown.
        unsafe {
            with_violation_arena(16, |_base, _reserved| {
                let hv_cr3 = Cr3(0x0000_0000_0010_005E);
                let sh_cr3 = Cr3(0x0000_0000_0020_005E);

                // Empty list -> miss.
                let trace = Trace::new();
                let handled = handle_with(
                    &HOOKS,
                    || {
                        trace.push(Event::ReadViolation);
                        SlatViolation {
                            gpa: 0x5123,
                            access: PagePerm::EXECUTE,
                            caused_by_translation: true,
                        }
                    },
                    || {
                        trace.push(Event::ReadActiveCr3);
                        hv_cr3
                    },
                    || {
                        trace.push(Event::ReadHypervCr3);
                        hv_cr3
                    },
                    || {
                        trace.push(Event::ReadShadowCr3 {
                            hooks_read_locked: false,
                            hooks_unlocked: false,
                        });
                        sh_cr3
                    },
                    || {
                        trace.push(Event::ReadRip {
                            hooks_unlocked: false,
                        });
                        0x1000_0FF1
                    },
                    || panic!("HYPERV miss must not read curr vcpu"),
                    || panic!("HYPERV miss must not read flush epoch"),
                    |page_gpa, rip, _state| {
                        trace.push(Event::PageSplit {
                            page_gpa,
                            rip,
                            hooks_write_locked: true,
                        });
                        PageSplitOutcome::NothingToDo
                    },
                    |cr3| {
                        trace.push(Event::SetSlatCr3 {
                            cr3_raw: cr3.raw(),
                            hooks_read_locked: false,
                            hooks_unlocked: false,
                        });
                    },
                    || {
                        trace.push(Event::FlushOnRootSwitch {
                            hooks_read_locked: false,
                            hooks_unlocked: false,
                        });
                    },
                    |root| {
                        trace.push(Event::FlushSingle {
                            root_raw: root.raw(),
                            hooks_read_locked: false,
                            hooks_unlocked: false,
                        });
                    },
                    || {
                        trace.push(Event::FlushAll {
                            hooks_read_locked: false,
                            hooks_unlocked: false,
                        });
                    },
                );
                assert!(!handled);
                assert_eq!(
                    trace.take(),
                    [
                        Event::ReadViolation,
                        Event::ReadActiveCr3,
                        Event::ReadHypervCr3,
                    ]
                );

                // Populate unaligned, duplicate, and page-0 hooks in `HOOKS`.
                let entries = [
                    HookInfo {
                        gpa: 0x0000 | 0x055,
                        original_hpa: 0x1000,
                        shadow_hpa: 0x2000,
                        shadow_owned: false,
                        ..HookInfo::default()
                    },
                    HookInfo {
                        gpa: 0x5000 | 0x321,
                        original_hpa: 0x3000,
                        shadow_hpa: 0x4000,
                        shadow_owned: false,
                        ..HookInfo::default()
                    },
                    HookInfo {
                        gpa: 0x5000 | 0xFFF,
                        original_hpa: 0x5000,
                        shadow_hpa: 0x6000,
                        shadow_owned: false,
                        ..HookInfo::default()
                    },
                    HookInfo {
                        gpa: 0x8000 | 0x001,
                        original_hpa: 0x7000,
                        shadow_hpa: 0x8000,
                        shadow_owned: false,
                        ..HookInfo::default()
                    },
                ];
                let expected_list = {
                    let mut state = HOOKS.write();
                    for entry in entries {
                        assert_eq!(state.list.push_front(entry), Ok(()));
                    }
                    state.list.iter().copied().collect::<Vec<_>>()
                };

                // Match unaligned violation GPAs (including page 0 and duplicated page 0x5000).
                for gpa in [0x5000 | 0xABC, 0x0000 | 0x999, 0x8000] {
                    let trace = Trace::new();
                    let handled = handle_with(
                        &HOOKS,
                        || {
                            trace.push(Event::ReadViolation);
                            SlatViolation {
                                gpa,
                                access: PagePerm::RX,
                                caused_by_translation: true,
                            }
                        },
                        || {
                            trace.push(Event::ReadActiveCr3);
                            hv_cr3
                        },
                        || {
                            trace.push(Event::ReadHypervCr3);
                            hv_cr3
                        },
                        || {
                            trace.push(Event::ReadShadowCr3 {
                                hooks_read_locked: is_read_locked(&HOOKS),
                                hooks_unlocked: is_unlocked(&HOOKS),
                            });
                            sh_cr3
                        },
                        || {
                            trace.push(Event::ReadRip {
                                hooks_unlocked: false,
                            });
                            0x1000_0FF1
                        },
                        || panic!("HYPERV branch must not read curr vcpu"),
                        || panic!("HYPERV branch must not read flush epoch"),
                        |page_gpa, rip, _state| {
                            trace.push(Event::PageSplit {
                                page_gpa,
                                rip,
                                hooks_write_locked: true,
                            });
                            PageSplitOutcome::NothingToDo
                        },
                        |cr3| {
                            // `HOOKS.read()` must be dropped strictly BEFORE `SetSlatCr3` and
                            // `FlushOnRootSwitch`.
                            trace.push(Event::SetSlatCr3 {
                                cr3_raw: cr3.raw(),
                                hooks_read_locked: is_read_locked(&HOOKS),
                                hooks_unlocked: is_unlocked(&HOOKS),
                            });
                        },
                        || {
                            trace.push(Event::FlushOnRootSwitch {
                                hooks_read_locked: is_read_locked(&HOOKS),
                                hooks_unlocked: is_unlocked(&HOOKS),
                            });
                        },
                        |root| {
                            trace.push(Event::FlushSingle {
                                root_raw: root.raw(),
                                hooks_read_locked: is_read_locked(&HOOKS),
                                hooks_unlocked: is_unlocked(&HOOKS),
                            });
                        },
                        || {
                            trace.push(Event::FlushAll {
                                hooks_read_locked: is_read_locked(&HOOKS),
                                hooks_unlocked: is_unlocked(&HOOKS),
                            });
                        },
                    );
                    assert!(handled);
                    assert_eq!(
                        trace.take(),
                        [
                            Event::ReadViolation,
                            Event::ReadActiveCr3,
                            Event::ReadHypervCr3,
                            Event::ReadShadowCr3 {
                                hooks_read_locked: true,
                                hooks_unlocked: false,
                            },
                            Event::SetSlatCr3 {
                                cr3_raw: sh_cr3.raw(),
                                hooks_read_locked: false,
                                hooks_unlocked: true,
                            },
                            Event::FlushOnRootSwitch {
                                hooks_read_locked: false,
                                hooks_unlocked: true,
                            },
                        ]
                    );
                    assert!(is_unlocked(&HOOKS));
                }

                // Adjacent non-hooked page misses cleanly without reading shadow or flushing.
                let trace = Trace::new();
                let handled = handle_with(
                    &HOOKS,
                    || {
                        trace.push(Event::ReadViolation);
                        SlatViolation {
                            gpa: 0x6000 | 0x321,
                            access: PagePerm::EXECUTE,
                            caused_by_translation: true,
                        }
                    },
                    || {
                        trace.push(Event::ReadActiveCr3);
                        hv_cr3
                    },
                    || {
                        trace.push(Event::ReadHypervCr3);
                        hv_cr3
                    },
                    || {
                        trace.push(Event::ReadShadowCr3 {
                            hooks_read_locked: false,
                            hooks_unlocked: false,
                        });
                        sh_cr3
                    },
                    || {
                        trace.push(Event::ReadRip {
                            hooks_unlocked: false,
                        });
                        0x1000_0FF1
                    },
                    || panic!("HYPERV miss must not read curr vcpu"),
                    || panic!("HYPERV miss must not read flush epoch"),
                    |page_gpa, rip, _state| {
                        trace.push(Event::PageSplit {
                            page_gpa,
                            rip,
                            hooks_write_locked: true,
                        });
                        PageSplitOutcome::NothingToDo
                    },
                    |cr3| {
                        trace.push(Event::SetSlatCr3 {
                            cr3_raw: cr3.raw(),
                            hooks_read_locked: false,
                            hooks_unlocked: false,
                        });
                    },
                    || {
                        trace.push(Event::FlushOnRootSwitch {
                            hooks_read_locked: false,
                            hooks_unlocked: false,
                        });
                    },
                    |root| {
                        trace.push(Event::FlushSingle {
                            root_raw: root.raw(),
                            hooks_read_locked: false,
                            hooks_unlocked: false,
                        });
                    },
                    || {
                        trace.push(Event::FlushAll {
                            hooks_read_locked: false,
                            hooks_unlocked: false,
                        });
                    },
                );
                assert!(!handled);
                assert_eq!(
                    trace.take(),
                    [
                        Event::ReadViolation,
                        Event::ReadActiveCr3,
                        Event::ReadHypervCr3,
                    ]
                );

                // Verify hook list (including duplicates) was never modified.
                let after_list = HOOKS.read().list.iter().copied().collect::<Vec<_>>();
                assert_eq!(after_list, expected_list);
            });
        }
    }

    #[test]
    fn non_hyperv_branch_order_helper_then_set_hyperv_then_flush_including_noop_and_split_oom() {
        // SAFETY: Serialized single-threaded test with exclusive access to global `HOOKS` and
        // allocators; no `HOOKS` guard remains held on exit/unwind, no workers are spawned, and
        // no pointers or allocations escape before `HooksResetGuard` and backing teardown.
        unsafe {
            with_violation_arena(16, |_base, _reserved| {
                // Build a real synthetic shadow SLAT + non-identity guest page tables in reserved
                // frames 1..32.
                let hv_cr3 = make_cr3(1, 0x005E);
                let shadow_pml4 = 2usize;
                let shadow_pdpt = 3usize;
                let shadow_pd = 4usize;
                let shadow_guest_pt_slat = 5usize;
                let guest_pml4_frame = 6usize;
                let guest_pdpt_frame = 7usize;
                let guest_pd_frame = 8usize;
                let guest_pt_frame = 9usize;

                let shadow_cr3 = make_cr3(shadow_pml4, 0x005E);
                let guest_pml4_gpa = make_gpa(0, 0, 1, 0, 0);
                let guest_pdpt_gpa = make_gpa(0, 0, 1, 1, 0);
                let guest_pd_gpa = make_gpa(0, 0, 1, 2, 0);
                let guest_pt_gpa = make_gpa(0, 0, 1, 3, 0);
                let guest_cr3 = Cr3(guest_pml4_gpa);

                // Wire shadow SLAT non-leaf chain for pml4=0, pdpt=0.
                write_arena_word(
                    shadow_pml4,
                    0,
                    expected_table_slat_entry(shadow_pdpt as u64),
                );
                write_arena_word(shadow_pdpt, 0, expected_table_slat_entry(shadow_pd as u64));
                // Map guest page tables at pd=1, pt=0..3 through shadow SLAT.
                write_arena_word(
                    shadow_pd,
                    1,
                    expected_table_slat_entry(shadow_guest_pt_slat as u64),
                );
                write_arena_word(
                    shadow_guest_pt_slat,
                    0,
                    expected_table_slat_entry(guest_pml4_frame as u64),
                );
                write_arena_word(
                    shadow_guest_pt_slat,
                    1,
                    expected_table_slat_entry(guest_pdpt_frame as u64),
                );
                write_arena_word(
                    shadow_guest_pt_slat,
                    2,
                    expected_table_slat_entry(guest_pd_frame as u64),
                );
                write_arena_word(
                    shadow_guest_pt_slat,
                    3,
                    expected_table_slat_entry(guest_pt_frame as u64),
                );

                // Wire guest VA `rip_page_va` -> `hooked_gpa` and its next page -> `target_split_gpa`.
                let rip_page_va = make_va(0, 0, 0, 4, 0);
                let hooked_gpa = make_gpa(0, 0, 2, 0, 0);
                let target_split_gpa = make_gpa(0, 0, 3, 15, 0);
                let target_oom_gpa = make_gpa(0, 0, 4, 27, 0);
                write_arena_word(guest_pml4_frame, 0, guest_pdpt_gpa | 0x3);
                write_arena_word(guest_pdpt_frame, 0, guest_pd_gpa | 0x3);
                write_arena_word(guest_pd_frame, 0, guest_pt_gpa | 0x3);
                write_arena_word(guest_pt_frame, 4, hooked_gpa | 0x3);
                write_arena_word(guest_pt_frame, 5, target_split_gpa | 0x3);

                // Map two 2 MiB NX leaves in `shadow_pd` at indices 3 and 4.
                let large_2m_split = rich_nx_2m_leaf(0x0000_0123);
                write_arena_word(shadow_pd, 3, large_2m_split);

                let large_2m_oom = rich_nx_2m_leaf(0x0000_0456);
                write_arena_word(shadow_pd, 4, large_2m_oom);

                {
                    let mut state = HOOKS.write();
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
                }
                let free_after_hook = page::free_count();
                assert_eq!(free_after_hook, 15);
                let test_cpu = Vcpu::new();

                // Case A: Split-instruction match -> real `handle_page_split_with_shadow` splits
                // 2 MiB leaf, records the `SplitExecGrant`, and grants execute on page 15
                // (`NewlyGranted`) -> stays in SHADOW (skips `SetSlatCr3`) -> broadcasts
                // `FlushAll` strictly after releasing `HOOKS.write()` -> true.
                let trace = Trace::new();
                let handled = handle_with(
                    &HOOKS,
                    || {
                        trace.push(Event::ReadViolation);
                        SlatViolation {
                            gpa: target_split_gpa | 0x789,
                            access: PagePerm::EXECUTE,
                            caused_by_translation: true,
                        }
                    },
                    || {
                        trace.push(Event::ReadActiveCr3);
                        shadow_cr3
                    },
                    || {
                        trace.push(Event::ReadHypervCr3);
                        hv_cr3
                    },
                    || {
                        trace.push(Event::ReadShadowCr3 {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                        shadow_cr3
                    },
                    || {
                        trace.push(Event::ReadRip {
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                        rip_page_va | 0xFF1
                    },
                    || Some(&test_cpu),
                    || 0,
                    |page_gpa, rip, state| {
                        trace.push(Event::PageSplit {
                            page_gpa,
                            rip,
                            hooks_write_locked: is_write_locked(&HOOKS),
                        });
                        // SAFETY: Valid synthetic tables under active `with_identity_map`.
                        page_split::handle_page_split_with_shadow(
                            shadow_cr3,
                            page_gpa,
                            rip,
                            state,
                            || guest_cr3,
                        )
                    },
                    |cr3| {
                        trace.push(Event::SetSlatCr3 {
                            cr3_raw: cr3.raw(),
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    || {
                        trace.push(Event::FlushOnRootSwitch {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    |root| {
                        trace.push(Event::FlushSingle {
                            root_raw: root.raw(),
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    || {
                        trace.push(Event::FlushAll {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                );
                assert!(handled);
                assert_eq!(
                    trace.take(),
                    [
                        Event::ReadViolation,
                        Event::ReadActiveCr3,
                        Event::ReadHypervCr3,
                        Event::ReadShadowCr3 {
                            hooks_read_locked: false,
                            hooks_unlocked: true,
                        },
                        Event::ReadRip {
                            hooks_unlocked: true,
                        },
                        Event::PageSplit {
                            page_gpa: target_split_gpa,
                            rip: rip_page_va | 0xFF1,
                            hooks_write_locked: true,
                        },
                        Event::FlushAll {
                            hooks_read_locked: false,
                            hooks_unlocked: true,
                        },
                    ]
                );
                // 1 slab bucket page for `split_exec_grants` + 1 split PT page.
                assert_eq!(page::free_count(), free_after_hook - 2);
                assert_eq!(
                    HOOKS.read().split_exec_grants.as_slice(),
                    &[SplitExecGrant {
                        hook_gpa: hooked_gpa,
                        page_gpa: target_split_gpa,
                    }]
                );
                let split_pde = read_arena_word(shadow_pd, 3);
                let split_pt_frame = ((split_pde & MASK_4K_PFN_IN_RAW) >> PAGE_SHIFT) as usize;
                assert_eq!(split_pde, expected_table_slat_entry(split_pt_frame as u64));
                assert_eq!(
                    read_arena_word(split_pt_frame, 15),
                    expected_grant_exec(expected_split_pte(large_2m_split, 15))
                );
                assert_eq!(
                    read_arena_word(split_pt_frame, 14),
                    expected_split_pte(large_2m_split, 14)
                );

                // Case A2: First repeat violation on the already-executable `target_split_gpa` ->
                // `handle_page_split_with_shadow` returns `AlreadyExecutable`, so `handle_with`
                // flushes local `SHADOW` (`FlushSingle(shadow_cr3)`) and stays in `SHADOW`
                // instead of ping-ponging back to `HYPERV`.
                let trace = Trace::new();
                let handled = handle_with(
                    &HOOKS,
                    || {
                        trace.push(Event::ReadViolation);
                        SlatViolation {
                            gpa: target_split_gpa | 0x789,
                            access: PagePerm::EXECUTE,
                            caused_by_translation: true,
                        }
                    },
                    || {
                        trace.push(Event::ReadActiveCr3);
                        shadow_cr3
                    },
                    || {
                        trace.push(Event::ReadHypervCr3);
                        hv_cr3
                    },
                    || {
                        trace.push(Event::ReadShadowCr3 {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                        shadow_cr3
                    },
                    || {
                        trace.push(Event::ReadRip {
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                        rip_page_va | 0xFF1
                    },
                    || Some(&test_cpu),
                    || 1,
                    |page_gpa, rip, state| {
                        trace.push(Event::PageSplit {
                            page_gpa,
                            rip,
                            hooks_write_locked: is_write_locked(&HOOKS),
                        });
                        // SAFETY: Valid synthetic tables under active `with_identity_map`.
                        page_split::handle_page_split_with_shadow(
                            shadow_cr3,
                            page_gpa,
                            rip,
                            state,
                            || guest_cr3,
                        )
                    },
                    |cr3| {
                        trace.push(Event::SetSlatCr3 {
                            cr3_raw: cr3.raw(),
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    || {
                        trace.push(Event::FlushOnRootSwitch {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    |root| {
                        trace.push(Event::FlushSingle {
                            root_raw: root.raw(),
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    || {
                        trace.push(Event::FlushAll {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                );
                assert!(handled);
                assert_eq!(
                    trace.take(),
                    [
                        Event::ReadViolation,
                        Event::ReadActiveCr3,
                        Event::ReadHypervCr3,
                        Event::ReadShadowCr3 {
                            hooks_read_locked: false,
                            hooks_unlocked: true,
                        },
                        Event::ReadRip {
                            hooks_unlocked: true,
                        },
                        Event::PageSplit {
                            page_gpa: target_split_gpa,
                            rip: rip_page_va | 0xFF1,
                            hooks_write_locked: true,
                        },
                        Event::FlushSingle {
                            root_raw: shadow_cr3.raw(),
                            hooks_read_locked: false,
                            hooks_unlocked: true,
                        },
                    ]
                );

                // Case A3: Second repeat violation on the exact same `(rip, target_split_gpa, epoch)`
                // -> retry budget exhausted -> falls back to restoring `HYPERV` and
                // `FlushOnRootSwitch` (preventing infinite loops on unrelated EPT faults).
                let trace = Trace::new();
                let handled = handle_with(
                    &HOOKS,
                    || {
                        trace.push(Event::ReadViolation);
                        SlatViolation {
                            gpa: target_split_gpa | 0x789,
                            access: PagePerm::EXECUTE,
                            caused_by_translation: true,
                        }
                    },
                    || {
                        trace.push(Event::ReadActiveCr3);
                        shadow_cr3
                    },
                    || {
                        trace.push(Event::ReadHypervCr3);
                        hv_cr3
                    },
                    || {
                        trace.push(Event::ReadShadowCr3 {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                        shadow_cr3
                    },
                    || {
                        trace.push(Event::ReadRip {
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                        rip_page_va | 0xFF1
                    },
                    || Some(&test_cpu),
                    || 1,
                    |page_gpa, rip, state| {
                        trace.push(Event::PageSplit {
                            page_gpa,
                            rip,
                            hooks_write_locked: is_write_locked(&HOOKS),
                        });
                        // SAFETY: Valid synthetic tables under active `with_identity_map`.
                        page_split::handle_page_split_with_shadow(
                            shadow_cr3,
                            page_gpa,
                            rip,
                            state,
                            || guest_cr3,
                        )
                    },
                    |cr3| {
                        trace.push(Event::SetSlatCr3 {
                            cr3_raw: cr3.raw(),
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    || {
                        trace.push(Event::FlushOnRootSwitch {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    |root| {
                        trace.push(Event::FlushSingle {
                            root_raw: root.raw(),
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    || {
                        trace.push(Event::FlushAll {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                );
                assert!(handled);
                assert_eq!(
                    trace.take(),
                    [
                        Event::ReadViolation,
                        Event::ReadActiveCr3,
                        Event::ReadHypervCr3,
                        Event::ReadShadowCr3 {
                            hooks_read_locked: false,
                            hooks_unlocked: true,
                        },
                        Event::ReadRip {
                            hooks_unlocked: true,
                        },
                        Event::PageSplit {
                            page_gpa: target_split_gpa,
                            rip: rip_page_va | 0xFF1,
                            hooks_write_locked: true,
                        },
                        Event::SetSlatCr3 {
                            cr3_raw: hv_cr3.raw(),
                            hooks_read_locked: false,
                            hooks_unlocked: true,
                        },
                        Event::FlushOnRootSwitch {
                            hooks_read_locked: false,
                            hooks_unlocked: true,
                        },
                    ]
                );

                // Point next instruction page to `target_oom_gpa` for Cases B and C.
                write_arena_word(guest_pt_frame, 5, target_oom_gpa | 0x3);

                // Case B: Non-boundary `rip` offset 4080 (`0xFF0 < 4081`) -> `handle_with` avoids
                // acquiring `HOOKS.write()` and skips `on_page_split` completely, yet STILL sets
                // HYPERV, flushes local SLAT cache, and returns `true`, without allocating or
                // splitting.
                let free_before_noop = page::free_count();
                let trace = Trace::new();
                let handled = handle_with(
                    &HOOKS,
                    || {
                        trace.push(Event::ReadViolation);
                        SlatViolation {
                            gpa: target_oom_gpa | 0x333,
                            access: PagePerm::EXECUTE,
                            caused_by_translation: true,
                        }
                    },
                    || {
                        trace.push(Event::ReadActiveCr3);
                        shadow_cr3
                    },
                    || {
                        trace.push(Event::ReadHypervCr3);
                        hv_cr3
                    },
                    || {
                        trace.push(Event::ReadShadowCr3 {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                        shadow_cr3
                    },
                    || {
                        trace.push(Event::ReadRip {
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                        rip_page_va | 0xFF0
                    },
                    || panic!("non-boundary SHADOW path must not read curr vcpu"),
                    || panic!("non-boundary SHADOW path must not read flush epoch"),
                    |page_gpa, rip, state| {
                        trace.push(Event::PageSplit {
                            page_gpa,
                            rip,
                            hooks_write_locked: is_write_locked(&HOOKS),
                        });
                        // SAFETY: Valid synthetic tables under active `with_identity_map`.
                        page_split::handle_page_split_with_shadow(
                            shadow_cr3,
                            page_gpa,
                            rip,
                            state,
                            || guest_cr3,
                        )
                    },
                    |cr3| {
                        trace.push(Event::SetSlatCr3 {
                            cr3_raw: cr3.raw(),
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    || {
                        trace.push(Event::FlushOnRootSwitch {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    |root| {
                        trace.push(Event::FlushSingle {
                            root_raw: root.raw(),
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    || {
                        trace.push(Event::FlushAll {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                );
                assert!(handled);
                assert_eq!(page::free_count(), free_before_noop);
                assert_eq!(read_arena_word(shadow_pd, 4), large_2m_oom);
                assert_eq!(
                    trace.take(),
                    [
                        Event::ReadViolation,
                        Event::ReadActiveCr3,
                        Event::ReadHypervCr3,
                        Event::ReadShadowCr3 {
                            hooks_read_locked: false,
                            hooks_unlocked: true,
                        },
                        Event::ReadRip {
                            hooks_unlocked: true,
                        },
                        Event::SetSlatCr3 {
                            cr3_raw: hv_cr3.raw(),
                            hooks_read_locked: false,
                            hooks_unlocked: true,
                        },
                        Event::FlushOnRootSwitch {
                            hooks_read_locked: false,
                            hooks_unlocked: true,
                        },
                    ]
                );

                // Case C: Helper hits real split OOM (0 free pages) -> 2 MiB PDE stays untouched
                // and no grant is recorded, yet `handle_with` STILL sets HYPERV, flushes local
                // SLAT cache, and returns `true`.
                let _drain = TempRunGuard::alloc(page::free_count());
                assert_eq!(page::free_count(), 0);
                let trace = Trace::new();
                let handled = handle_with(
                    &HOOKS,
                    || {
                        trace.push(Event::ReadViolation);
                        SlatViolation {
                            gpa: target_oom_gpa | 0xFFF,
                            access: PagePerm::EXECUTE,
                            caused_by_translation: true,
                        }
                    },
                    || {
                        trace.push(Event::ReadActiveCr3);
                        shadow_cr3
                    },
                    || {
                        trace.push(Event::ReadHypervCr3);
                        hv_cr3
                    },
                    || {
                        trace.push(Event::ReadShadowCr3 {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                        shadow_cr3
                    },
                    || {
                        trace.push(Event::ReadRip {
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                        rip_page_va | 0xFFF
                    },
                    || panic!("NothingToDo/OOM SHADOW path must not read curr vcpu"),
                    || panic!("NothingToDo/OOM SHADOW path must not read flush epoch"),
                    |page_gpa, rip, state| {
                        trace.push(Event::PageSplit {
                            page_gpa,
                            rip,
                            hooks_write_locked: is_write_locked(&HOOKS),
                        });
                        // SAFETY: Valid synthetic tables; allocator cleanly returns None on OOM.
                        page_split::handle_page_split_with_shadow(
                            shadow_cr3,
                            page_gpa,
                            rip,
                            state,
                            || guest_cr3,
                        )
                    },
                    |cr3| {
                        trace.push(Event::SetSlatCr3 {
                            cr3_raw: cr3.raw(),
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    || {
                        trace.push(Event::FlushOnRootSwitch {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    |root| {
                        trace.push(Event::FlushSingle {
                            root_raw: root.raw(),
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    || {
                        trace.push(Event::FlushAll {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                );
                assert!(handled);
                assert_eq!(read_arena_word(shadow_pd, 4), large_2m_oom);
                assert_eq!(
                    HOOKS.read().split_exec_grants.as_slice(),
                    &[SplitExecGrant {
                        hook_gpa: hooked_gpa,
                        page_gpa: target_split_gpa,
                    }]
                );
                assert_eq!(
                    trace.take(),
                    [
                        Event::ReadViolation,
                        Event::ReadActiveCr3,
                        Event::ReadHypervCr3,
                        Event::ReadShadowCr3 {
                            hooks_read_locked: false,
                            hooks_unlocked: true,
                        },
                        Event::ReadRip {
                            hooks_unlocked: true,
                        },
                        Event::PageSplit {
                            page_gpa: target_oom_gpa,
                            rip: rip_page_va | 0xFFF,
                            hooks_write_locked: true,
                        },
                        Event::SetSlatCr3 {
                            cr3_raw: hv_cr3.raw(),
                            hooks_read_locked: false,
                            hooks_unlocked: true,
                        },
                        Event::FlushOnRootSwitch {
                            hooks_read_locked: false,
                            hooks_unlocked: true,
                        },
                    ]
                );
            });
        }
    }

    #[test]
    fn concurrent_hooks_readers_writers_and_violation_handlers_never_race_or_deadlock() {
        const ITERS: usize = 24;
        const READER_COUNT: usize = 2;
        const WORKER_COUNT: usize = READER_COUNT + 2;

        let hv_cr3 = Cr3(0x0000_0000_0010_005E);
        let sh_cr3 = Cr3(0x0000_0000_0020_005E);
        let hooked_gpa = make_gpa(0, 0, 2, 0, 0);
        let unhooked_gpa = make_gpa(0, 0, 2, 1, 0);
        let post_start_hook_gpa = make_gpa(0, 0, 2, 2, 0);
        let target_gpa = make_gpa(0, 0, 3, 5, 0);
        let post_start_target_gpa = make_gpa(0, 0, 3, 6, 0);

        // SAFETY: Serialized test with exclusive access to global `HOOKS` and allocators;
        // `std::thread::scope` joins every worker thread (even on unwind) strictly before
        // `HooksResetGuard` resets `HOOKS` and before `with_violation_arena` tears down the
        // backing page/slab arena, no `HOOKS` guard remains held on exit/unwind, and no
        // allocations or pointers escape.
        unsafe {
            with_violation_arena(32, |_base, _reserved| {
                // Keep `HOOKS` empty before spawning so thread creation publishes no hook payload.
                assert_hooks_clean();

                let aborted = AtomicBool::new(false);
                let start_arrived = AtomicUsize::new(0);
                let writer_holding_phase1 = AtomicBool::new(false);
                let workers_saw_phase1_write_contention = AtomicUsize::new(0);
                let phase1_validated = AtomicUsize::new(0);
                let readers_holding_phase2 = AtomicUsize::new(0);
                let writer_saw_read_contention = AtomicBool::new(false);
                let readers_in_set_cr3_phase2 = AtomicUsize::new(0);
                let writer_verified_drop_before_switch = AtomicBool::new(false);
                let post_start_reader_validated = AtomicUsize::new(0);
                let post_start_non_hv_validated = AtomicUsize::new(0);
                let post_start_non_hv_polls = AtomicUsize::new(0);
                let worker_observed_write_lock = AtomicUsize::new(0);
                let phase3_start = AtomicBool::new(false);
                let writer_finished = AtomicBool::new(false);

                let reader_matches = AtomicUsize::new(0);
                let reader_misses = AtomicUsize::new(0);
                let non_hv_runs = AtomicUsize::new(0);
                let non_hv_grants = AtomicUsize::new(0);

                let aborted_ref = &aborted;
                let start_arrived_ref = &start_arrived;
                let writer_holding_phase1_ref = &writer_holding_phase1;
                let workers_saw_phase1_write_contention_ref = &workers_saw_phase1_write_contention;
                let phase1_validated_ref = &phase1_validated;
                let readers_holding_phase2_ref = &readers_holding_phase2;
                let writer_saw_read_contention_ref = &writer_saw_read_contention;
                let readers_in_set_cr3_phase2_ref = &readers_in_set_cr3_phase2;
                let writer_verified_drop_before_switch_ref = &writer_verified_drop_before_switch;
                let post_start_reader_validated_ref = &post_start_reader_validated;
                let post_start_non_hv_validated_ref = &post_start_non_hv_validated;
                let post_start_non_hv_polls_ref = &post_start_non_hv_polls;
                let worker_observed_write_lock_ref = &worker_observed_write_lock;
                let phase3_start_ref = &phase3_start;
                let writer_finished_ref = &writer_finished;
                let reader_matches_ref = &reader_matches;
                let reader_misses_ref = &reader_misses;
                let non_hv_runs_ref = &non_hv_runs;
                let non_hv_grants_ref = &non_hv_grants;

                std::thread::scope(|scope| {
                    // Keep `writer_abort` armed through thread spawns, all producer writes and
                    // assertions, and every worker join so any unwind immediately releases peers.
                    let mut writer_abort = AbortFlagOnDrop::new(aborted_ref);
                    let mut reader_handles = Vec::with_capacity(READER_COUNT);

                    // Workers 1 & 2: Concurrent HYPERV-branch violation readers (`HOOKS.read()`).
                    for _ in 0..READER_COUNT {
                        reader_handles.push(scope.spawn(move || {
                            let mut reader_abort = AbortFlagOnDrop::new(aborted_ref);

                            start_arrived_ref.fetch_add(1, Ordering::Relaxed);
                            wait_until_bounded(
                                aborted_ref,
                                || start_arrived_ref.load(Ordering::Relaxed) >= WORKER_COUNT,
                                "all participants to reach start",
                            );

                            // Phase 1: Observe explicit `HOOKS` write contention while mutator
                            // holds `HOOKS.write()`, then poll `handle_with` directly with `HOOKS`
                            // as the sole payload-publication edge for baseline `hooked_gpa`.
                            wait_until_bounded(
                                aborted_ref,
                                || writer_holding_phase1_ref.load(Ordering::Relaxed),
                                "writer to hold HOOKS.write() for Phase 1 baseline",
                            );
                            assert!(
                                HOOKS.try_read().is_none(),
                                "try_read must fail while writer holds HOOKS.write()"
                            );
                            assert!(
                                HOOKS.try_write().is_none(),
                                "try_write must fail while writer holds HOOKS.write()"
                            );
                            workers_saw_phase1_write_contention_ref.fetch_add(1, Ordering::Relaxed);

                            let mut saw_baseline = false;
                            let mut wait_yields = 0usize;
                            let mut post_finish_yields = 0usize;
                            while !saw_baseline {
                                assert!(
                                    !aborted_ref.load(Ordering::Relaxed),
                                    "peer aborted while waiting for Phase 1 baseline hook"
                                );
                                let mut switched_to: Option<u64> = None;
                                let mut flushed = false;
                                let hit = handle_with(
                                    &HOOKS,
                                    || SlatViolation {
                                        gpa: hooked_gpa | 0x456,
                                        access: PagePerm::EXECUTE,
                                        caused_by_translation: true,
                                    },
                                    || hv_cr3,
                                    || hv_cr3,
                                    || {
                                        assert!(is_read_locked(&HOOKS));
                                        sh_cr3
                                    },
                                    || panic!("HYPERV branch must not read RIP"),
                                    || panic!("HYPERV branch must not read curr vcpu"),
                                    || panic!("HYPERV branch must not read flush epoch"),
                                    |_, _, _| panic!("HYPERV branch must not call page_split"),
                                    |c| {
                                        switched_to = Some(c.raw());
                                    },
                                    || {
                                        flushed = true;
                                    },
                                    |_| panic!("HYPERV -> SHADOW pure switch must not call flush_single"),
                                    || panic!("HYPERV -> SHADOW pure switch must not call flush_all"),
                                );
                                assert!(
                                    !aborted_ref.load(Ordering::Relaxed),
                                    "peer aborted during Phase 1 baseline read"
                                );
                                if hit {
                                    assert_eq!(switched_to, Some(sh_cr3.raw()));
                                    assert!(flushed);
                                    assert!(
                                        !writer_finished_ref.load(Ordering::Relaxed),
                                        "reader must observe baseline hook while writer is active"
                                    );
                                    saw_baseline = true;
                                } else {
                                    assert_eq!(switched_to, None);
                                    assert!(!flushed);
                                    if writer_finished_ref.load(Ordering::Relaxed) {
                                        post_finish_yields += 1;
                                        assert!(
                                            post_finish_yields < POST_FINISH_GRACE_YIELDS,
                                            "writer finished without publishing Phase 1 baseline hook"
                                        );
                                    }
                                    wait_yields += 1;
                                    assert!(
                                        wait_yields < MAX_WAIT_YIELDS,
                                        "timed out waiting for Phase 1 baseline hook"
                                    );
                                    std::thread::yield_now();
                                }
                            }
                            reader_matches_ref.fetch_add(1, Ordering::Relaxed);

                            // Negative baseline controls: both `unhooked_gpa` and the distinct
                            // future `post_start_hook_gpa` must miss cleanly while only baseline
                            // is installed.
                            for absent_gpa in [unhooked_gpa | 0x456, post_start_hook_gpa | 0x456] {
                                let miss = handle_with(
                                    &HOOKS,
                                    || SlatViolation {
                                        gpa: absent_gpa,
                                        access: PagePerm::EXECUTE,
                                        caused_by_translation: true,
                                    },
                                    || hv_cr3,
                                    || hv_cr3,
                                    || sh_cr3,
                                    || panic!("HYPERV branch must not read RIP"),
                                    || panic!("HYPERV branch must not read curr vcpu"),
                                    || panic!("HYPERV branch must not read flush epoch"),
                                    |_, _, _| panic!("HYPERV branch must not call page_split"),
                                    |_| panic!("miss must not switch SLAT CR3"),
                                    || panic!("miss must not flush SLAT cache"),
                                    |_| panic!("miss must not call flush_single"),
                                    || panic!("miss must not call flush_all"),
                                );
                                assert!(!miss);
                            }
                            reader_misses_ref.fetch_add(1, Ordering::Relaxed);
                            phase1_validated_ref.fetch_add(1, Ordering::Relaxed);

                            // Phase 2a: Wait until all workers finish Phase 1 (so the non-HYPERV
                            // writer is not blocked), hold `HOOKS.read()` simultaneously inside
                            // `read_shadow_cr3` so the mutator observes read->write contention,
                            // then park inside `set_slat_cr3` so the mutator proves `HOOKS.read()`
                            // was dropped strictly before switching SLAT CR3.
                            wait_until_bounded(
                                aborted_ref,
                                || phase1_validated_ref.load(Ordering::Relaxed) == READER_COUNT + 1,
                                "all workers to complete Phase 1 baseline validation",
                            );
                            {
                                let mut switched_to: Option<u64> = None;
                                let mut flushed = false;
                                let hit = handle_with(
                                    &HOOKS,
                                    || SlatViolation {
                                        gpa: hooked_gpa | 0x456,
                                        access: PagePerm::EXECUTE,
                                        caused_by_translation: true,
                                    },
                                    || hv_cr3,
                                    || hv_cr3,
                                    || {
                                        assert!(is_read_locked(&HOOKS));
                                        readers_holding_phase2_ref.fetch_add(1, Ordering::Relaxed);
                                        wait_until_bounded(
                                            aborted_ref,
                                            || {
                                                writer_saw_read_contention_ref
                                                    .load(Ordering::Relaxed)
                                            },
                                            "writer to observe reader contention inside handle_with",
                                        );
                                        assert!(is_read_locked(&HOOKS));
                                        sh_cr3
                                    },
                                    || panic!("HYPERV branch must not read RIP"),
                                    || panic!("HYPERV branch must not read curr vcpu"),
                                    || panic!("HYPERV branch must not read flush epoch"),
                                    |_, _, _| panic!("HYPERV branch must not call page_split"),
                                    |c| {
                                        switched_to = Some(c.raw());
                                        readers_in_set_cr3_phase2_ref
                                            .fetch_add(1, Ordering::Relaxed);
                                        wait_until_bounded(
                                            aborted_ref,
                                            || {
                                                writer_verified_drop_before_switch_ref
                                                    .load(Ordering::Relaxed)
                                            },
                                            "writer to verify HOOKS.read() dropped before set_slat_cr3",
                                        );
                                    },
                                    || {
                                        flushed = true;
                                    },
                                    |_| panic!("HYPERV -> SHADOW pure switch must not call flush_single"),
                                    || panic!("HYPERV -> SHADOW pure switch must not call flush_all"),
                                );
                                assert!(hit);
                                assert_eq!(switched_to, Some(sh_cr3.raw()));
                                assert!(flushed);
                            }

                            // Phase 2b: Poll `handle_with` directly with NO post-publication
                            // atomic flag; `HOOKS` WriteGuard Release -> ReadGuard Acquire is the
                            // sole edge publishing the distinct `post_start_hook_gpa`. Validate
                            // the new hook before join while the writer remains active.
                            let mut saw_post_start = false;
                            let mut wait_yields = 0usize;
                            let mut post_finish_yields = 0usize;
                            while !saw_post_start {
                                assert!(
                                    !aborted_ref.load(Ordering::Relaxed),
                                    "peer aborted while waiting for post-start hook publication"
                                );
                                let mut switched_to: Option<u64> = None;
                                let mut flushed = false;
                                let hit = handle_with(
                                    &HOOKS,
                                    || SlatViolation {
                                        gpa: post_start_hook_gpa | 0x89A,
                                        access: PagePerm::EXECUTE,
                                        caused_by_translation: true,
                                    },
                                    || hv_cr3,
                                    || hv_cr3,
                                    || {
                                        assert!(is_read_locked(&HOOKS));
                                        sh_cr3
                                    },
                                    || panic!("HYPERV branch must not read RIP"),
                                    || panic!("HYPERV branch must not read curr vcpu"),
                                    || panic!("HYPERV branch must not read flush epoch"),
                                    |_, _, _| panic!("HYPERV branch must not call page_split"),
                                    |c| {
                                        switched_to = Some(c.raw());
                                    },
                                    || {
                                        flushed = true;
                                    },
                                    |_| panic!("HYPERV -> SHADOW pure switch must not call flush_single"),
                                    || panic!("HYPERV -> SHADOW pure switch must not call flush_all"),
                                );
                                assert!(
                                    !aborted_ref.load(Ordering::Relaxed),
                                    "peer aborted during post-start hook read"
                                );
                                if hit {
                                    assert_eq!(switched_to, Some(sh_cr3.raw()));
                                    assert!(flushed);
                                    assert!(
                                        !writer_finished_ref.load(Ordering::Relaxed),
                                        "reader must validate post-start hook while writer is active"
                                    );
                                    saw_post_start = true;
                                } else {
                                    assert_eq!(switched_to, None);
                                    assert!(!flushed);
                                    if writer_finished_ref.load(Ordering::Relaxed) {
                                        post_finish_yields += 1;
                                        assert!(
                                            post_finish_yields < POST_FINISH_GRACE_YIELDS,
                                            "writer finished without publishing post-start hook"
                                        );
                                    }
                                    wait_yields += 1;
                                    assert!(
                                        wait_yields < MAX_WAIT_YIELDS,
                                        "timed out waiting for post-start hook publication"
                                    );
                                    std::thread::yield_now();
                                }
                            }
                            let miss = handle_with(
                                &HOOKS,
                                || SlatViolation {
                                    gpa: unhooked_gpa | 0x89A,
                                    access: PagePerm::EXECUTE,
                                    caused_by_translation: true,
                                },
                                || hv_cr3,
                                || hv_cr3,
                                || sh_cr3,
                                || panic!("HYPERV branch must not read RIP"),
                                || panic!("HYPERV branch must not read curr vcpu"),
                                || panic!("HYPERV branch must not read flush epoch"),
                                |_, _, _| panic!("HYPERV branch must not call page_split"),
                                |_| panic!("miss must not switch SLAT CR3"),
                                || panic!("miss must not flush SLAT cache"),
                                |_| panic!("miss must not call flush_single"),
                                || panic!("miss must not call flush_all"),
                            );
                            assert!(!miss);
                            post_start_reader_validated_ref.fetch_add(1, Ordering::Relaxed);

                            // Phase 3: Concurrent stress loop while mutator removes/re-adds
                            // baseline `hooked_gpa`.
                            wait_until_bounded(
                                aborted_ref,
                                || phase3_start_ref.load(Ordering::Relaxed),
                                "writer to start Phase 3 concurrent stress",
                            );
                            for iter in 0..(ITERS * 2) {
                                assert!(
                                    !aborted_ref.load(Ordering::Relaxed),
                                    "peer aborted during Phase 3 reader stress"
                                );
                                let query_gpa = if iter % 2 == 0 {
                                    hooked_gpa | 0x777
                                } else {
                                    unhooked_gpa | 0x777
                                };
                                let mut set_raw = None;
                                let mut did_flush = false;
                                let handled = handle_with(
                                    &HOOKS,
                                    || SlatViolation {
                                        gpa: query_gpa,
                                        access: PagePerm::EXECUTE,
                                        caused_by_translation: true,
                                    },
                                    || hv_cr3,
                                    || hv_cr3,
                                    || {
                                        assert!(is_read_locked(&HOOKS));
                                        sh_cr3
                                    },
                                    || panic!("HYPERV branch must not read RIP"),
                                    || panic!("HYPERV branch must not read curr vcpu"),
                                    || panic!("HYPERV branch must not read flush epoch"),
                                    |_, _, _| panic!("HYPERV branch must not call page_split"),
                                    |c| {
                                        set_raw = Some(c.raw());
                                    },
                                    || {
                                        did_flush = true;
                                    },
                                    |_| panic!("HYPERV -> SHADOW pure switch must not call flush_single"),
                                    || panic!("HYPERV -> SHADOW pure switch must not call flush_all"),
                                );
                                if iter % 2 == 1 {
                                    assert!(!handled);
                                    assert_eq!(set_raw, None);
                                    assert!(!did_flush);
                                    reader_misses_ref.fetch_add(1, Ordering::Relaxed);
                                } else if handled {
                                    assert_eq!(set_raw, Some(sh_cr3.raw()));
                                    assert!(did_flush);
                                    reader_matches_ref.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    assert_eq!(set_raw, None);
                                    assert!(!did_flush);
                                    reader_misses_ref.fetch_add(1, Ordering::Relaxed);
                                }
                                std::thread::yield_now();
                            }

                            reader_abort.disarm();
                        }));
                    }

                    // Worker 3: Non-HYPERV violation writer (`HOOKS.write()`) exercising real
                    // `page_split::handle_page_split_with_shadow` over a private quiescent 4 KiB
                    // shadow/guest RAM fixture (zero `page::alloc` calls).
                    let non_hv_handle = scope.spawn(move || {
                        let mut worker_abort = AbortFlagOnDrop::new(aborted_ref);

                        assert!(test_override::base().is_none());
                        let worker_cpu = Vcpu::new();
                        let ram = AlignedRam::new(16);
                        let worker_shadow_pml4 = 1usize;
                        let worker_shadow_pdpt = 2usize;
                        let worker_shadow_pd = 3usize;
                        let worker_guest_slat_pt = 4usize;
                        let worker_target_pt = 5usize;
                        let worker_guest_pml4 = 6usize;
                        let worker_guest_pdpt = 7usize;
                        let worker_guest_pd = 8usize;
                        let worker_guest_pt = 9usize;

                        let worker_shadow_cr3 = make_cr3(worker_shadow_pml4, 0x005E);
                        let guest_pml4_gpa = make_gpa(0, 0, 1, 0, 0);
                        let guest_pdpt_gpa = make_gpa(0, 0, 1, 1, 0);
                        let guest_pd_gpa = make_gpa(0, 0, 1, 2, 0);
                        let guest_pt_gpa = make_gpa(0, 0, 1, 3, 0);
                        let guest_cr3 = Cr3(guest_pml4_gpa);
                        let rip_va = make_va(0, 0, 0, 2, 0xFF1);
                        let post_start_rip_va = make_va(0, 0, 0, 6, 0xFF1);
                        let nx_leaf = rich_nx_4k_leaf(0x0001_2345);
                        let post_start_nx_leaf = rich_nx_4k_leaf(0x0006_789A);
                        assert_ne!(nx_leaf, expected_grant_exec(nx_leaf));
                        assert_ne!(post_start_nx_leaf, expected_grant_exec(post_start_nx_leaf));

                        ram.write_word(
                            worker_shadow_pml4,
                            0,
                            expected_table_slat_entry(worker_shadow_pdpt as u64),
                        );
                        ram.write_word(
                            worker_shadow_pdpt,
                            0,
                            expected_table_slat_entry(worker_shadow_pd as u64),
                        );
                        ram.write_word(
                            worker_shadow_pd,
                            1,
                            expected_table_slat_entry(worker_guest_slat_pt as u64),
                        );
                        ram.write_word(
                            worker_shadow_pd,
                            3,
                            expected_table_slat_entry(worker_target_pt as u64),
                        );
                        ram.write_word(
                            worker_guest_slat_pt,
                            0,
                            expected_table_slat_entry(worker_guest_pml4 as u64),
                        );
                        ram.write_word(
                            worker_guest_slat_pt,
                            1,
                            expected_table_slat_entry(worker_guest_pdpt as u64),
                        );
                        ram.write_word(
                            worker_guest_slat_pt,
                            2,
                            expected_table_slat_entry(worker_guest_pd as u64),
                        );
                        ram.write_word(
                            worker_guest_slat_pt,
                            3,
                            expected_table_slat_entry(worker_guest_pt as u64),
                        );
                        ram.write_word(worker_guest_pml4, 0, guest_pdpt_gpa | 0x3);
                        ram.write_word(worker_guest_pdpt, 0, guest_pd_gpa | 0x3);
                        ram.write_word(worker_guest_pd, 0, guest_pt_gpa | 0x3);
                        ram.write_word(worker_guest_pt, 2, hooked_gpa | 0x3);
                        ram.write_word(worker_guest_pt, 3, target_gpa | 0x3);
                        ram.write_word(worker_guest_pt, 6, post_start_hook_gpa | 0x3);
                        ram.write_word(worker_guest_pt, 7, post_start_target_gpa | 0x3);
                        ram.write_word(worker_target_pt, 5, nx_leaf);
                        ram.write_word(worker_target_pt, 6, post_start_nx_leaf);

                        // SAFETY: `ram` is a private 4 KiB-aligned allocation live for the full
                        // closure on this worker thread only; no derived pointers escape.
                        {
                            test_override::with_identity_map(ram.base(), || {
                                start_arrived_ref.fetch_add(1, Ordering::Relaxed);
                                wait_until_bounded(
                                    aborted_ref,
                                    || start_arrived_ref.load(Ordering::Relaxed) >= WORKER_COUNT,
                                    "all participants to reach start",
                                );

                                // Phase 1: Observe explicit `HOOKS` write contention while mutator
                                // holds `HOOKS.write()`, then validate baseline grant via real
                                // `handle_page_split_with_shadow` with `HOOKS` as the sole edge.
                                wait_until_bounded(
                                    aborted_ref,
                                    || writer_holding_phase1_ref.load(Ordering::Relaxed),
                                    "writer to hold HOOKS.write() for Phase 1 baseline",
                                );
                                assert!(
                                    HOOKS.try_read().is_none(),
                                    "try_read must fail while writer holds HOOKS.write()"
                                );
                                assert!(
                                    HOOKS.try_write().is_none(),
                                    "try_write must fail while writer holds HOOKS.write()"
                                );
                                workers_saw_phase1_write_contention_ref
                                    .fetch_add(1, Ordering::Relaxed);

                                {
                                    let mut saw_baseline_grant = false;
                                    let mut wait_yields = 0usize;
                                    let mut post_finish_yields = 0usize;
                                    while !saw_baseline_grant {
                                        assert!(
                                            !aborted_ref.load(Ordering::Relaxed),
                                            "peer aborted while waiting for Phase 1 baseline grant"
                                        );
                                        let mut restored = None;
                                        let mut flushed_root_switch = false;
                                        let mut flushed_single = None;
                                        let mut flushed_all = false;
                                        let handled = handle_with(
                                            &HOOKS,
                                            || SlatViolation {
                                                gpa: target_gpa | 0x555,
                                                access: PagePerm::EXECUTE,
                                                caused_by_translation: true,
                                            },
                                            || worker_shadow_cr3,
                                            || hv_cr3,
                                            || worker_shadow_cr3,
                                            || rip_va,
                                            || Some(&worker_cpu),
                                            || 0,
                                            |page_gpa, rip, state| {
                                                assert!(is_write_locked(&HOOKS));
                                                worker_observed_write_lock_ref
                                                    .fetch_add(1, Ordering::Relaxed);
                                                // SAFETY: Private quiescent 4 KiB tables inside `ram`.
                                                page_split::handle_page_split_with_shadow(
                                                    worker_shadow_cr3,
                                                    page_gpa,
                                                    rip,
                                                    state,
                                                    || guest_cr3,
                                                )
                                            },
                                            |c| restored = Some(c.raw()),
                                            || flushed_root_switch = true,
                                            |r| flushed_single = Some(r.raw()),
                                            || flushed_all = true,
                                        );
                                        assert!(
                                            !aborted_ref.load(Ordering::Relaxed),
                                            "peer aborted during Phase 1 baseline page_split"
                                        );
                                        assert!(handled);
                                        let after = ram.read_word(worker_target_pt, 5);
                                        assert!(
                                            after == nx_leaf
                                                || after == expected_grant_exec(nx_leaf),
                                            "baseline PTE must be unchanged NX or exact granted-exec word"
                                        );
                                        if after == expected_grant_exec(nx_leaf) {
                                            assert_eq!(restored, None);
                                            assert!(!flushed_root_switch);
                                            assert_eq!(flushed_single, None);
                                            assert!(flushed_all);
                                            assert!(
                                                !writer_finished_ref.load(Ordering::Relaxed),
                                                "non-HYPERV worker must validate baseline grant while writer is active"
                                            );
                                            saw_baseline_grant = true;
                                        } else {
                                            assert_eq!(restored, Some(hv_cr3.raw()));
                                            assert!(flushed_root_switch);
                                            assert_eq!(flushed_single, None);
                                            assert!(!flushed_all);
                                            if writer_finished_ref.load(Ordering::Relaxed) {
                                                post_finish_yields += 1;
                                                assert!(
                                                    post_finish_yields < POST_FINISH_GRACE_YIELDS,
                                                    "writer finished without publishing Phase 1 baseline hook"
                                                );
                                            }
                                            wait_yields += 1;
                                            assert!(
                                                wait_yields < MAX_WAIT_YIELDS,
                                                "timed out waiting for Phase 1 baseline page_split grant"
                                            );
                                            std::thread::yield_now();
                                        }
                                    }
                                }

                                // Negative baseline control: `post_start_hook_gpa` is absent from
                                // baseline, so `worker_target_pt[6]` must stay unchanged NX.
                                {
                                    let mut restored = None;
                                    let mut flushed = false;
                                    let handled = handle_with(
                                        &HOOKS,
                                        || SlatViolation {
                                            gpa: post_start_target_gpa | 0x555,
                                            access: PagePerm::EXECUTE,
                                            caused_by_translation: true,
                                        },
                                        || worker_shadow_cr3,
                                        || hv_cr3,
                                        || worker_shadow_cr3,
                                        || post_start_rip_va,
                                        || panic!("unhooked baseline control must not read curr vcpu"),
                                        || panic!("unhooked baseline control must not read flush epoch"),
                                        |page_gpa, rip, state| {
                                            assert!(is_write_locked(&HOOKS));
                                            worker_observed_write_lock_ref
                                                .fetch_add(1, Ordering::Relaxed);
                                            // SAFETY: Private quiescent 4 KiB tables inside `ram`.
                                            page_split::handle_page_split_with_shadow(
                                                worker_shadow_cr3,
                                                page_gpa,
                                                rip,
                                                state,
                                                || guest_cr3,
                                            )
                                        },
                                        |c| restored = Some(c.raw()),
                                        || flushed = true,
                                        |_| panic!("unhooked baseline control must not call flush_single"),
                                        || panic!("unhooked baseline control must not call flush_all"),
                                    );
                                    assert!(handled);
                                    assert_eq!(restored, Some(hv_cr3.raw()));
                                    assert!(flushed);
                                    assert_eq!(
                                        ram.read_word(worker_target_pt, 6),
                                        post_start_nx_leaf,
                                        "post-start hook GPA must be absent from baseline"
                                    );
                                }
                                non_hv_runs_ref.fetch_add(1, Ordering::Relaxed);
                                non_hv_grants_ref.fetch_add(1, Ordering::Relaxed);
                                phase1_validated_ref.fetch_add(1, Ordering::Relaxed);

                                // Phase 2: Wait for pre-publication Phase 2a drop-before-switch
                                // verification, then poll `handle_with` directly with NO
                                // post-publication atomic flag so `HOOKS` is the sole edge
                                // publishing `post_start_hook_gpa`. Validate exact execute grant
                                // on `worker_target_pt[6]` in the worker before join while the
                                // writer remains active.
                                wait_until_bounded(
                                    aborted_ref,
                                    || {
                                        writer_verified_drop_before_switch_ref
                                            .load(Ordering::Relaxed)
                                    },
                                    "writer to finish Phase 2a drop-before-switch verification",
                                );
                                {
                                    let mut saw_post_start_grant = false;
                                    let mut wait_yields = 0usize;
                                    let mut post_finish_yields = 0usize;
                                    while !saw_post_start_grant {
                                        assert!(
                                            !aborted_ref.load(Ordering::Relaxed),
                                            "peer aborted while waiting for post-start page_split grant"
                                        );
                                        let mut restored = None;
                                        let mut flushed_root_switch = false;
                                        let mut flushed_single = None;
                                        let mut flushed_all = false;
                                        let handled = handle_with(
                                            &HOOKS,
                                            || SlatViolation {
                                                gpa: post_start_target_gpa | 0x678,
                                                access: PagePerm::EXECUTE,
                                                caused_by_translation: true,
                                            },
                                            || worker_shadow_cr3,
                                            || hv_cr3,
                                            || worker_shadow_cr3,
                                            || post_start_rip_va,
                                            || Some(&worker_cpu),
                                            || 0,
                                            |page_gpa, rip, state| {
                                                assert!(is_write_locked(&HOOKS));
                                                worker_observed_write_lock_ref
                                                    .fetch_add(1, Ordering::Relaxed);
                                                // SAFETY: Private quiescent 4 KiB tables inside `ram`.
                                                page_split::handle_page_split_with_shadow(
                                                    worker_shadow_cr3,
                                                    page_gpa,
                                                    rip,
                                                    state,
                                                    || guest_cr3,
                                                )
                                            },
                                            |c| restored = Some(c.raw()),
                                            || flushed_root_switch = true,
                                            |r| flushed_single = Some(r.raw()),
                                            || flushed_all = true,
                                        );
                                        assert!(
                                            !aborted_ref.load(Ordering::Relaxed),
                                            "peer aborted during post-start page_split poll"
                                        );
                                        assert!(handled);
                                        post_start_non_hv_polls_ref
                                            .fetch_add(1, Ordering::Relaxed);

                                        let after = ram.read_word(worker_target_pt, 6);
                                        assert!(
                                            after == post_start_nx_leaf
                                                || after == expected_grant_exec(post_start_nx_leaf),
                                            "post-start PTE must be unchanged NX or exact granted-exec word"
                                        );
                                        if after == expected_grant_exec(post_start_nx_leaf) {
                                            assert_eq!(restored, None);
                                            assert!(!flushed_root_switch);
                                            assert_eq!(flushed_single, None);
                                            assert!(flushed_all);
                                            assert!(
                                                !writer_finished_ref.load(Ordering::Relaxed),
                                                "non-HYPERV worker must validate post-start grant while writer is active"
                                            );
                                            saw_post_start_grant = true;
                                        } else {
                                            assert_eq!(restored, Some(hv_cr3.raw()));
                                            assert!(flushed_root_switch);
                                            assert_eq!(flushed_single, None);
                                            assert!(!flushed_all);
                                            if writer_finished_ref.load(Ordering::Relaxed) {
                                                post_finish_yields += 1;
                                                assert!(
                                                    post_finish_yields < POST_FINISH_GRACE_YIELDS,
                                                    "writer finished without publishing post-start hook for page_split"
                                                );
                                            }
                                            wait_yields += 1;
                                            assert!(
                                                wait_yields < MAX_WAIT_YIELDS,
                                                "timed out waiting for post-start hook in non-HYPERV page_split"
                                            );
                                            std::thread::yield_now();
                                        }
                                    }
                                }
                                post_start_non_hv_validated_ref.fetch_add(1, Ordering::Relaxed);

                                // Phase 3: Concurrent stress loop while mutator removes/re-adds
                                // baseline `hooked_gpa`.
                                wait_until_bounded(
                                    aborted_ref,
                                    || phase3_start_ref.load(Ordering::Relaxed),
                                    "writer to start Phase 3 concurrent stress",
                                );
                                for _ in 0..ITERS {
                                    assert!(
                                        !aborted_ref.load(Ordering::Relaxed),
                                        "peer aborted during Phase 3 non-HYPERV stress"
                                    );
                                    ram.write_word(worker_target_pt, 5, nx_leaf);
                                    let mut restored = None;
                                    let mut flushed_root_switch = false;
                                    let mut flushed_single = None;
                                    let mut flushed_all = false;
                                    let handled = handle_with(
                                        &HOOKS,
                                        || SlatViolation {
                                            gpa: target_gpa | 0xABC,
                                            access: PagePerm::EXECUTE,
                                            caused_by_translation: true,
                                        },
                                        || worker_shadow_cr3,
                                        || hv_cr3,
                                        || worker_shadow_cr3,
                                        || rip_va,
                                        || Some(&worker_cpu),
                                        || 0,
                                        |page_gpa, rip, state| {
                                            assert!(is_write_locked(&HOOKS));
                                            worker_observed_write_lock_ref
                                                .fetch_add(1, Ordering::Relaxed);
                                            // SAFETY: Private quiescent 4 KiB tables inside `ram`.
                                            page_split::handle_page_split_with_shadow(
                                                worker_shadow_cr3,
                                                page_gpa,
                                                rip,
                                                state,
                                                || guest_cr3,
                                            )
                                        },
                                        |c| restored = Some(c.raw()),
                                        || flushed_root_switch = true,
                                        |r| flushed_single = Some(r.raw()),
                                        || flushed_all = true,
                                    );
                                    assert!(handled);
                                    let after = ram.read_word(worker_target_pt, 5);
                                    assert!(
                                        after == nx_leaf || after == expected_grant_exec(nx_leaf),
                                        "PTE must be either unchanged NX or exact granted-exec word"
                                    );
                                    if after == expected_grant_exec(nx_leaf) {
                                        assert_eq!(restored, None);
                                        assert!(!flushed_root_switch);
                                        assert_eq!(flushed_single, None);
                                        assert!(flushed_all);
                                        non_hv_grants_ref.fetch_add(1, Ordering::Relaxed);
                                    } else {
                                        assert_eq!(restored, Some(hv_cr3.raw()));
                                        assert!(flushed_root_switch);
                                        assert_eq!(flushed_single, None);
                                        assert!(!flushed_all);
                                    }
                                    non_hv_runs_ref.fetch_add(1, Ordering::Relaxed);
                                    std::thread::yield_now();
                                }
                            });
                        }
                        assert!(test_override::base().is_none());
                        worker_abort.disarm();
                    });

                    // Mutator (main thread inside scope): simulates concurrent `hook::add` /
                    // `hook::remove` while driving explicit contention and post-start publication.
                    start_arrived_ref.fetch_add(1, Ordering::Relaxed);
                    wait_until_bounded(
                        aborted_ref,
                        || start_arrived_ref.load(Ordering::Relaxed) >= WORKER_COUNT,
                        "workers to reach start",
                    );

                    // Phase 1: Acquire `HOOKS.write()`, let all 3 workers observe explicit
                    // write contention, then publish baseline `hooked_gpa` solely via `HOOKS`.
                    {
                        let mut state = HOOKS.write();
                        assert!(state.list.is_empty());
                        writer_holding_phase1_ref.store(true, Ordering::Relaxed);
                        wait_until_bounded(
                            aborted_ref,
                            || {
                                workers_saw_phase1_write_contention_ref.load(Ordering::Relaxed)
                                    == READER_COUNT + 1
                            },
                            "workers to observe Phase 1 write contention",
                        );
                        assert!(HOOKS.try_read().is_none());
                        assert!(HOOKS.try_write().is_none());
                        assert_eq!(
                            state.list.push_front(HookInfo {
                                gpa: hooked_gpa | 0x123,
                                original_hpa: 0x10_0000,
                                shadow_hpa: 0x20_0000,
                                shadow_owned: false,
                                ..HookInfo::default()
                            }),
                            Ok(())
                        );
                    }
                    wait_until_bounded(
                        aborted_ref,
                        || phase1_validated_ref.load(Ordering::Relaxed) == READER_COUNT + 1,
                        "workers to validate Phase 1 baseline and post-start absence",
                    );

                    // Phase 2: Observe explicit `HOOKS` read->write contention while both HYPERV
                    // readers hold `HOOKS.read()` inside `handle_with`, then publish the new
                    // distinct `post_start_hook_gpa` solely via `HOOKS` and remain active until
                    // both readers and the non-HYPERV page_split worker validate it before join.
                    wait_until_bounded(
                        aborted_ref,
                        || readers_holding_phase2_ref.load(Ordering::Relaxed) == READER_COUNT,
                        "readers to hold HOOKS.read() inside handle_with",
                    );
                    assert!(
                        HOOKS.try_write().is_none(),
                        "try_write must fail while HYPERV readers hold HOOKS.read()"
                    );
                    {
                        let probe = HOOKS
                            .try_read()
                            .expect("try_read must succeed alongside active handle_with readers");
                        assert_eq!(probe.list.len(), 1);
                        assert!(
                            probe
                                .list
                                .iter()
                                .all(|h| (h.gpa & PAGE_ALIGN_MASK) == hooked_gpa)
                        );
                    }
                    writer_saw_read_contention_ref.store(true, Ordering::Relaxed);

                    // Wait until both HYPERV readers have exited `read_shadow_cr3` and paused
                    // inside `set_slat_cr3`; Worker 3 is still parked on
                    // `writer_verified_drop_before_switch`, so `HOOKS.try_write()` MUST succeed,
                    // proving `HOOKS.read()` was dropped strictly before `set_slat_cr3`.
                    wait_until_bounded(
                        aborted_ref,
                        || readers_in_set_cr3_phase2_ref.load(Ordering::Relaxed) == READER_COUNT,
                        "readers to reach set_slat_cr3 after dropping HOOKS.read()",
                    );
                    {
                        let probe_write = HOOKS.try_write().expect(
                            "try_write must succeed once HYPERV readers reach set_slat_cr3",
                        );
                        assert_eq!(probe_write.list.len(), 1);
                    }
                    writer_verified_drop_before_switch_ref.store(true, Ordering::Relaxed);

                    {
                        let mut state = HOOKS.write();
                        assert_eq!(
                            state.list.push_front(HookInfo {
                                gpa: post_start_hook_gpa | 0x345,
                                original_hpa: 0x50_0000,
                                shadow_hpa: 0x60_0000,
                                shadow_owned: false,
                                ..HookInfo::default()
                            }),
                            Ok(())
                        );
                        assert_eq!(state.list.len(), 2);
                    }
                    wait_until_bounded(
                        aborted_ref,
                        || {
                            post_start_reader_validated_ref.load(Ordering::Relaxed) == READER_COUNT
                                && post_start_non_hv_validated_ref.load(Ordering::Relaxed) == 1
                        },
                        "readers and non-HYPERV worker to validate live post-start hook",
                    );
                    {
                        let mut state = HOOKS.write();
                        assert_eq!(
                            state
                                .list
                                .remove_if(|h| (h.gpa & PAGE_ALIGN_MASK) == post_start_hook_gpa),
                            1
                        );
                        assert_eq!(state.list.len(), 1);
                    }
                    phase3_start_ref.store(true, Ordering::Relaxed);

                    // Phase 3: Concurrent add/remove stress on baseline `hooked_gpa`.
                    for i in 0..ITERS {
                        assert!(
                            !aborted_ref.load(Ordering::Relaxed),
                            "peer aborted during Phase 3 mutator stress"
                        );
                        {
                            let mut state = HOOKS.write();
                            assert_eq!(
                                state
                                    .list
                                    .remove_if(|h| (h.gpa & PAGE_ALIGN_MASK) == hooked_gpa),
                                if i == 0 { 1 } else { 2 }
                            );
                        }
                        std::thread::yield_now();
                        {
                            let mut state = HOOKS.write();
                            assert_eq!(
                                state.list.push_front(HookInfo {
                                    gpa: hooked_gpa | ((i as u64) & 0xFFF),
                                    original_hpa: 0x10_0000,
                                    shadow_hpa: 0x20_0000,
                                    shadow_owned: false,
                                    ..HookInfo::default()
                                }),
                                Ok(())
                            );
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
                        }
                        std::thread::yield_now();
                    }
                    {
                        let mut state = HOOKS.write();
                        assert_eq!(
                            state
                                .list
                                .remove_if(|h| (h.gpa & PAGE_ALIGN_MASK) == hooked_gpa),
                            2
                        );
                        assert!(state.list.is_empty());
                    }
                    writer_finished_ref.store(true, Ordering::Relaxed);

                    for handle in reader_handles {
                        handle.join().expect("reader thread should not panic");
                    }
                    non_hv_handle
                        .join()
                        .expect("non-HYPERV worker thread should not panic");

                    assert_eq!(
                        workers_saw_phase1_write_contention_ref.load(Ordering::Relaxed),
                        READER_COUNT + 1
                    );
                    assert_eq!(
                        phase1_validated_ref.load(Ordering::Relaxed),
                        READER_COUNT + 1
                    );
                    assert_eq!(
                        readers_holding_phase2_ref.load(Ordering::Relaxed),
                        READER_COUNT
                    );
                    assert!(writer_saw_read_contention_ref.load(Ordering::Relaxed));
                    assert_eq!(
                        post_start_reader_validated_ref.load(Ordering::Relaxed),
                        READER_COUNT
                    );
                    assert_eq!(post_start_non_hv_validated_ref.load(Ordering::Relaxed), 1);
                    assert!(post_start_non_hv_polls_ref.load(Ordering::Relaxed) >= 1);
                    assert!(worker_observed_write_lock_ref.load(Ordering::Relaxed) >= 3);

                    writer_abort.disarm();
                });

                assert!(is_unlocked(&HOOKS));
                assert_eq!(HOOKS.active_hook_count(), 0);
                assert!(HOOKS.read().list.is_empty());
                assert!(reader_matches.load(Ordering::Relaxed) >= 2);
                assert!(reader_misses.load(Ordering::Relaxed) >= 2 + ITERS * 2);
                assert_eq!(non_hv_runs.load(Ordering::Relaxed), 1 + ITERS);
                assert!(non_hv_grants.load(Ordering::Relaxed) >= 1);
            });
        }
    }

    #[test]
    fn multi_root_handler_distinguishes_ours_hyperv_and_other_roots() {
        let hv_cr3 = Cr3(0x0000_0001_0010_005E);
        let shadow_cr3 = Cr3(0x0000_0001_0020_005E);
        let other_vbs_root = Cr3(0x0000_0002_0030_005E);
        let shadow_flag_mismatch = Cr3(0x0000_0001_0020_001E);
        let hooked_gpa = 0x0000_0000_0040_5000u64;

        // SAFETY: Serialized single-threaded fixture with exclusive access to global `HOOKS` and
        // allocators; all state resets cleanly before teardown.
        unsafe {
            with_violation_arena(16, |_base, _reserved| {
                {
                    let mut state = HOOKS.write();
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
                }

                // 1. Active == HYPERV on hooked page -> switches to published shadow root with
                //    `HOOKS.read()` dropped strictly before `SetSlatCr3` and `FlushOnRootSwitch`.
                let trace = Trace::new();
                let handled = handle_with(
                    &HOOKS,
                    || {
                        trace.push(Event::ReadViolation);
                        SlatViolation {
                            gpa: hooked_gpa | 0x123,
                            access: PagePerm::EXECUTE,
                            caused_by_translation: true,
                        }
                    },
                    || {
                        trace.push(Event::ReadActiveCr3);
                        hv_cr3
                    },
                    || {
                        trace.push(Event::ReadHypervCr3);
                        hv_cr3
                    },
                    || {
                        trace.push(Event::ReadShadowCr3 {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                        shadow_cr3
                    },
                    || panic!("HYPERV branch must not read RIP"),
                    || panic!("HYPERV branch must not read curr vcpu"),
                    || panic!("HYPERV branch must not read flush epoch"),
                    |_, _, _| panic!("HYPERV branch must not invoke on_page_split"),
                    |cr3| {
                        trace.push(Event::SetSlatCr3 {
                            cr3_raw: cr3.raw(),
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    || {
                        trace.push(Event::FlushOnRootSwitch {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    |root| {
                        trace.push(Event::FlushSingle {
                            root_raw: root.raw(),
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    || {
                        trace.push(Event::FlushAll {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                );
                assert!(handled);
                assert_eq!(
                    trace.take(),
                    [
                        Event::ReadViolation,
                        Event::ReadActiveCr3,
                        Event::ReadHypervCr3,
                        Event::ReadShadowCr3 {
                            hooks_read_locked: true,
                            hooks_unlocked: false,
                        },
                        Event::SetSlatCr3 {
                            cr3_raw: shadow_cr3.raw(),
                            hooks_read_locked: false,
                            hooks_unlocked: true,
                        },
                        Event::FlushOnRootSwitch {
                            hooks_read_locked: false,
                            hooks_unlocked: true,
                        },
                    ]
                );

                // 2. Active == HYPERV on hooked page while shadow root is unpublished (`Cr3(0)`)
                //    -> must fail closed without switching to `Cr3(0)` or flushing.
                let trace = Trace::new();
                let handled = handle_with(
                    &HOOKS,
                    || {
                        trace.push(Event::ReadViolation);
                        SlatViolation {
                            gpa: hooked_gpa | 0x123,
                            access: PagePerm::EXECUTE,
                            caused_by_translation: true,
                        }
                    },
                    || {
                        trace.push(Event::ReadActiveCr3);
                        hv_cr3
                    },
                    || {
                        trace.push(Event::ReadHypervCr3);
                        hv_cr3
                    },
                    || {
                        trace.push(Event::ReadShadowCr3 {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                        Cr3(0)
                    },
                    || panic!("HYPERV branch must not read RIP"),
                    || panic!("HYPERV branch must not read curr vcpu"),
                    || panic!("HYPERV branch must not read flush epoch"),
                    |_, _, _| panic!("HYPERV branch must not invoke on_page_split"),
                    |_| panic!("unpublished shadow root must not call set_slat_cr3"),
                    || panic!("unpublished shadow root must not flush SLAT cache"),
                    |_| panic!("unpublished shadow root must not call flush_single"),
                    || panic!("unpublished shadow root must not call flush_all"),
                );
                assert!(!handled);
                assert_eq!(
                    trace.take(),
                    [
                        Event::ReadViolation,
                        Event::ReadActiveCr3,
                        Event::ReadHypervCr3,
                        Event::ReadShadowCr3 {
                            hooks_read_locked: true,
                            hooks_unlocked: false,
                        },
                    ]
                );

                // 3. Active == our published SHADOW root with boundary RIP (>= 4081) -> reads RIP
                //    before locking, runs on_page_split under write lock, switches to HYPERV on
                //    `false`, flushes, and returns true.
                let trace = Trace::new();
                let handled = handle_with(
                    &HOOKS,
                    || {
                        trace.push(Event::ReadViolation);
                        SlatViolation {
                            gpa: 0x0000_0000_0050_2ABC,
                            access: PagePerm::EXECUTE,
                            caused_by_translation: true,
                        }
                    },
                    || {
                        trace.push(Event::ReadActiveCr3);
                        shadow_cr3
                    },
                    || {
                        trace.push(Event::ReadHypervCr3);
                        hv_cr3
                    },
                    || {
                        trace.push(Event::ReadShadowCr3 {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                        shadow_cr3
                    },
                    || {
                        trace.push(Event::ReadRip {
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                        0x0000_1234_5678_9FF1
                    },
                    || panic!("NothingToDo SHADOW path must not read curr vcpu"),
                    || panic!("NothingToDo SHADOW path must not read flush epoch"),
                    |page_gpa, rip, _state| {
                        trace.push(Event::PageSplit {
                            page_gpa,
                            rip,
                            hooks_write_locked: is_write_locked(&HOOKS),
                        });
                        PageSplitOutcome::NothingToDo
                    },
                    |cr3| {
                        trace.push(Event::SetSlatCr3 {
                            cr3_raw: cr3.raw(),
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    || {
                        trace.push(Event::FlushOnRootSwitch {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    |root| {
                        trace.push(Event::FlushSingle {
                            root_raw: root.raw(),
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    || {
                        trace.push(Event::FlushAll {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                );
                assert!(handled);
                assert_eq!(
                    trace.take(),
                    [
                        Event::ReadViolation,
                        Event::ReadActiveCr3,
                        Event::ReadHypervCr3,
                        Event::ReadShadowCr3 {
                            hooks_read_locked: false,
                            hooks_unlocked: true,
                        },
                        Event::ReadRip {
                            hooks_unlocked: true,
                        },
                        Event::PageSplit {
                            page_gpa: 0x0000_0000_0050_2000,
                            rip: 0x0000_1234_5678_9FF1,
                            hooks_write_locked: true,
                        },
                        Event::SetSlatCr3 {
                            cr3_raw: hv_cr3.raw(),
                            hooks_read_locked: false,
                            hooks_unlocked: true,
                        },
                        Event::FlushOnRootSwitch {
                            hooks_read_locked: false,
                            hooks_unlocked: true,
                        },
                    ]
                );

                // 4. Active == third/other SLAT root (VBS/HVCI VTL1 root, flag-mismatched shadow
                //    root, or raw-zero foreign root when shadow is unpublished `Cr3(0)`) ->
                //    must fail closed without reading RIP, acquiring `HOOKS`, splitting,
                //    switching, or flushing. Hold `HOOKS.write()` across these calls to prove
                //    zero lock acquisition occurs.
                let _held_write = HOOKS.write();
                for (foreign_active, current_shadow) in [
                    (other_vbs_root, shadow_cr3),
                    (other_vbs_root, Cr3(0)),
                    (shadow_flag_mismatch, shadow_cr3),
                    (Cr3(0), Cr3(0)),
                ] {
                    let trace = Trace::new();
                    let handled = handle_with(
                        &HOOKS,
                        || {
                            trace.push(Event::ReadViolation);
                            SlatViolation {
                                gpa: hooked_gpa | 0x456,
                                access: PagePerm::EXECUTE,
                                caused_by_translation: true,
                            }
                        },
                        || {
                            trace.push(Event::ReadActiveCr3);
                            foreign_active
                        },
                        || {
                            trace.push(Event::ReadHypervCr3);
                            hv_cr3
                        },
                        || {
                            trace.push(Event::ReadShadowCr3 {
                                hooks_read_locked: false,
                                hooks_unlocked: false,
                            });
                            current_shadow
                        },
                        || panic!("foreign root must not read RIP"),
                        || panic!("foreign root must not read curr vcpu"),
                        || panic!("foreign root must not read flush epoch"),
                        |_, _, _| panic!("foreign root must not invoke on_page_split"),
                        |_| panic!("foreign root must not modify active SLAT root"),
                        || panic!("foreign root must not flush SLAT cache"),
                        |_| panic!("foreign root must not call flush_single"),
                        || panic!("foreign root must not call flush_all"),
                    );
                    assert!(!handled);
                    assert_eq!(
                        trace.take(),
                        [
                            Event::ReadViolation,
                            Event::ReadActiveCr3,
                            Event::ReadHypervCr3,
                            Event::ReadShadowCr3 {
                                hooks_read_locked: false,
                                hooks_unlocked: false,
                            },
                        ]
                    );
                }
                drop(_held_write);
            });
        }
    }

    #[test]
    fn shadow_boundary_below_4081_avoids_write_lock_and_page_split() {
        let hv_cr3 = Cr3(0x0000_0001_0010_005E);
        let shadow_cr3 = Cr3(0x0000_0001_0020_005E);
        let hooked_gpa = 0x0000_0000_0040_5000u64;

        // SAFETY: Serialized single-threaded fixture with exclusive access to global `HOOKS` and
        // allocators; all state resets cleanly before teardown.
        unsafe {
            with_violation_arena(16, |_base, _reserved| {
                {
                    let mut state = HOOKS.write();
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
                }
                assert_eq!(HOOKS.active_hook_count(), 1);

                // Hold `HOOKS.read()` on the same thread: any attempt to acquire `HOOKS.write()`
                // for RIP offsets `< 4081` would deadlock immediately.
                let held_read = HOOKS.read();
                for off in [0u64, 1, 2048, 4079, 4080] {
                    let rip = 0xFFFF_F800_1234_0000u64 | off;
                    let trace = Trace::new();
                    let handled = handle_with(
                        &HOOKS,
                        || {
                            trace.push(Event::ReadViolation);
                            SlatViolation {
                                gpa: 0x0000_0000_0060_7ABC,
                                access: PagePerm::EXECUTE,
                                caused_by_translation: true,
                            }
                        },
                        || {
                            trace.push(Event::ReadActiveCr3);
                            shadow_cr3
                        },
                        || {
                            trace.push(Event::ReadHypervCr3);
                            hv_cr3
                        },
                        || {
                            trace.push(Event::ReadShadowCr3 {
                                hooks_read_locked: is_read_locked(&HOOKS),
                                hooks_unlocked: is_unlocked(&HOOKS),
                            });
                            shadow_cr3
                        },
                        || {
                            trace.push(Event::ReadRip {
                                hooks_unlocked: is_unlocked(&HOOKS),
                            });
                            rip
                        },
                        || panic!("offset {off} < 4081 must never read curr vcpu"),
                        || panic!("offset {off} < 4081 must never read flush epoch"),
                        |_, _, _| panic!("offset {off} < 4081 must never call on_page_split"),
                        |cr3| {
                            trace.push(Event::SetSlatCr3 {
                                cr3_raw: cr3.raw(),
                                hooks_read_locked: is_read_locked(&HOOKS),
                                hooks_unlocked: is_unlocked(&HOOKS),
                            });
                        },
                        || {
                            trace.push(Event::FlushOnRootSwitch {
                                hooks_read_locked: is_read_locked(&HOOKS),
                                hooks_unlocked: is_unlocked(&HOOKS),
                            });
                        },
                        |root| {
                            trace.push(Event::FlushSingle {
                                root_raw: root.raw(),
                                hooks_read_locked: is_read_locked(&HOOKS),
                                hooks_unlocked: is_unlocked(&HOOKS),
                            });
                        },
                        || {
                            trace.push(Event::FlushAll {
                                hooks_read_locked: is_read_locked(&HOOKS),
                                hooks_unlocked: is_unlocked(&HOOKS),
                            });
                        },
                    );
                    assert!(handled);
                    assert_eq!(
                        trace.take(),
                        [
                            Event::ReadViolation,
                            Event::ReadActiveCr3,
                            Event::ReadHypervCr3,
                            Event::ReadShadowCr3 {
                                hooks_read_locked: true,
                                hooks_unlocked: false,
                            },
                            Event::ReadRip {
                                hooks_unlocked: false,
                            },
                            Event::SetSlatCr3 {
                                cr3_raw: hv_cr3.raw(),
                                hooks_read_locked: true,
                                hooks_unlocked: false,
                            },
                            Event::FlushOnRootSwitch {
                                hooks_read_locked: true,
                                hooks_unlocked: false,
                            },
                        ]
                    );
                }
                drop(held_read);

                // Also hold `HOOKS.write()` on the same thread for `off == 4080`: proves neither
                // read nor write lock is touched below 4081.
                let held_write = HOOKS.write();
                let mut switched = None;
                let mut flushed = false;
                let handled = handle_with(
                    &HOOKS,
                    || SlatViolation {
                        gpa: 0x0000_0000_0060_7000,
                        access: PagePerm::EXECUTE,
                        caused_by_translation: true,
                    },
                    || shadow_cr3,
                    || hv_cr3,
                    || shadow_cr3,
                    || 0xFFFF_F800_1234_0FF0,
                    || panic!("offset 4080 must never read curr vcpu"),
                    || panic!("offset 4080 must never read flush epoch"),
                    |_, _, _| panic!("offset 4080 must never call on_page_split"),
                    |cr3| switched = Some(cr3),
                    || flushed = true,
                    |_| panic!("pure SHADOW -> HYPERV switch must not call flush_single"),
                    || panic!("pure SHADOW -> HYPERV switch must not call flush_all"),
                );
                assert!(handled);
                assert_eq!(switched, Some(hv_cr3));
                assert!(flushed);
                drop(held_write);

                // Positive boundary controls (`4081..=4095`): reads RIP BEFORE taking write lock,
                // then acquires `HOOKS.write()` and invokes `on_page_split` with exact `(page_gpa, rip)`.
                // Test all three `PageSplitOutcome` variants: `NewlyGranted` (stay + `FlushAll`),
                // `AlreadyExecutable` (stay + `FlushSingle(shadow_cr3)`), and `NothingToDo`
                // (switch to HYPERV + `FlushOnRootSwitch`).
                let test_cpu = Vcpu::new();
                for (off, outcome) in [
                    (4081u64, PageSplitOutcome::NewlyGranted),
                    (4088u64, PageSplitOutcome::NothingToDo),
                    (4095u64, PageSplitOutcome::AlreadyExecutable),
                ] {
                    let rip = 0xFFFF_F800_1234_0000u64 | off;
                    let trace = Trace::new();
                    let handled = handle_with(
                        &HOOKS,
                        || {
                            trace.push(Event::ReadViolation);
                            SlatViolation {
                                gpa: 0x0000_0000_0060_7DEF,
                                access: PagePerm::EXECUTE,
                                caused_by_translation: true,
                            }
                        },
                        || {
                            trace.push(Event::ReadActiveCr3);
                            shadow_cr3
                        },
                        || {
                            trace.push(Event::ReadHypervCr3);
                            hv_cr3
                        },
                        || {
                            trace.push(Event::ReadShadowCr3 {
                                hooks_read_locked: is_read_locked(&HOOKS),
                                hooks_unlocked: is_unlocked(&HOOKS),
                            });
                            shadow_cr3
                        },
                        || {
                            trace.push(Event::ReadRip {
                                hooks_unlocked: is_unlocked(&HOOKS),
                            });
                            rip
                        },
                        || Some(&test_cpu),
                        || 0,
                        |page_gpa, passed_rip, _state| {
                            trace.push(Event::PageSplit {
                                page_gpa,
                                rip: passed_rip,
                                hooks_write_locked: is_write_locked(&HOOKS),
                            });
                            outcome
                        },
                        |cr3| {
                            trace.push(Event::SetSlatCr3 {
                                cr3_raw: cr3.raw(),
                                hooks_read_locked: is_read_locked(&HOOKS),
                                hooks_unlocked: is_unlocked(&HOOKS),
                            });
                        },
                        || {
                            trace.push(Event::FlushOnRootSwitch {
                                hooks_read_locked: is_read_locked(&HOOKS),
                                hooks_unlocked: is_unlocked(&HOOKS),
                            });
                        },
                        |root| {
                            trace.push(Event::FlushSingle {
                                root_raw: root.raw(),
                                hooks_read_locked: is_read_locked(&HOOKS),
                                hooks_unlocked: is_unlocked(&HOOKS),
                            });
                        },
                        || {
                            trace.push(Event::FlushAll {
                                hooks_read_locked: is_read_locked(&HOOKS),
                                hooks_unlocked: is_unlocked(&HOOKS),
                            });
                        },
                    );
                    assert!(handled);
                    let mut expected = vec![
                        Event::ReadViolation,
                        Event::ReadActiveCr3,
                        Event::ReadHypervCr3,
                        Event::ReadShadowCr3 {
                            hooks_read_locked: false,
                            hooks_unlocked: true,
                        },
                        Event::ReadRip {
                            hooks_unlocked: true,
                        },
                        Event::PageSplit {
                            page_gpa: 0x0000_0000_0060_7000,
                            rip,
                            hooks_write_locked: true,
                        },
                    ];
                    match outcome {
                        PageSplitOutcome::NewlyGranted => {
                            expected.push(Event::FlushAll {
                                hooks_read_locked: false,
                                hooks_unlocked: true,
                            });
                        }
                        PageSplitOutcome::AlreadyExecutable => {
                            expected.push(Event::FlushSingle {
                                root_raw: shadow_cr3.raw(),
                                hooks_read_locked: false,
                                hooks_unlocked: true,
                            });
                        }
                        PageSplitOutcome::NothingToDo => {
                            expected.push(Event::SetSlatCr3 {
                                cr3_raw: hv_cr3.raw(),
                                hooks_read_locked: false,
                                hooks_unlocked: true,
                            });
                            expected.push(Event::FlushOnRootSwitch {
                                hooks_read_locked: false,
                                hooks_unlocked: true,
                            });
                        }
                    }
                    assert_eq!(trace.take(), expected);
                    assert!(is_unlocked(&HOOKS));
                }
            });
        }
    }

    #[test]
    fn hyperv_read_guard_dropped_before_switch_and_zero_hook_fast_path_skips_lock() {
        let hv_cr3 = Cr3(0x0000_0001_0010_005E);
        let shadow_cr3 = Cr3(0x0000_0001_0020_005E);
        let hooked_gpa = 0x0000_0000_0040_5000u64;

        // SAFETY: Serialized single-threaded fixture with exclusive access to global `HOOKS` and
        // allocators; all state resets cleanly before teardown.
        unsafe {
            with_violation_arena(16, |_base, _reserved| {
                // Part 1: Zero-hook lock-free fast path.
                // Hold `HOOKS.write()` while `active_hook_count() == 0`: any attempt to acquire
                // `HOOKS.read()` on HYPERV or `HOOKS.write()` on SHADOW would deadlock immediately.
                assert_eq!(HOOKS.active_hook_count(), 0);
                let held_write = HOOKS.write();

                let handled_hv = handle_with(
                    &HOOKS,
                    || SlatViolation {
                        gpa: hooked_gpa,
                        access: PagePerm::EXECUTE,
                        caused_by_translation: true,
                    },
                    || hv_cr3,
                    || hv_cr3,
                    || panic!("zero-hook HYPERV fast path must not read shadow_cr3"),
                    || panic!("HYPERV branch must not read RIP"),
                    || panic!("zero-hook HYPERV fast path must not read curr vcpu"),
                    || panic!("zero-hook HYPERV fast path must not read flush epoch"),
                    |_, _, _| panic!("HYPERV branch must not invoke on_page_split"),
                    |_| panic!("zero-hook HYPERV fast path must not switch SLAT CR3"),
                    || panic!("zero-hook HYPERV fast path must not flush SLAT cache"),
                    |_| panic!("zero-hook HYPERV fast path must not call flush_single"),
                    || panic!("zero-hook HYPERV fast path must not call flush_all"),
                );
                assert!(!handled_hv);

                // Even on the SHADOW branch with a boundary RIP (`>= 4081`), zero active hooks
                // skips `HOOKS.write()` and `on_page_split`, while STILL restoring `HYPERV` and
                // flushing so a vCPU stranded in SHADOW after the last hook removal recovers.
                let mut restored = None;
                let mut flushed = false;
                let handled_sh = handle_with(
                    &HOOKS,
                    || SlatViolation {
                        gpa: hooked_gpa,
                        access: PagePerm::EXECUTE,
                        caused_by_translation: true,
                    },
                    || shadow_cr3,
                    || hv_cr3,
                    || shadow_cr3,
                    || 0xFFFF_F800_0000_0FFF,
                    || panic!("zero-hook SHADOW path must not read curr vcpu"),
                    || panic!("zero-hook SHADOW path must not read flush epoch"),
                    |_, _, _| panic!("zero-hook SHADOW path must not acquire write lock or split"),
                    |cr3| restored = Some(cr3),
                    || flushed = true,
                    |_| panic!("zero-hook SHADOW return must not call flush_single"),
                    || panic!("zero-hook SHADOW return must not call flush_all"),
                );
                assert!(handled_sh);
                assert_eq!(restored, Some(hv_cr3));
                assert!(flushed);
                drop(held_write);

                // Part 2: With a hook installed, `HOOKS.read()` MUST be held during hook scan /
                // `read_shadow_cr3` and DROPPED strictly before `set_slat_cr3` and
                // `flush_on_root_switch` (proven by acquiring `HOOKS.write()` inside both callbacks).
                {
                    let mut state = HOOKS.write();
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
                }
                assert_eq!(HOOKS.active_hook_count(), 1);

                let mut read_locked_at_shadow_load = false;
                let mut acquired_write_in_set_cr3 = false;
                let mut acquired_write_in_flush = false;
                let handled = handle_with(
                    &HOOKS,
                    || SlatViolation {
                        gpa: hooked_gpa | 0x222,
                        access: PagePerm::EXECUTE,
                        caused_by_translation: true,
                    },
                    || hv_cr3,
                    || hv_cr3,
                    || {
                        read_locked_at_shadow_load = is_read_locked(&HOOKS);
                        shadow_cr3
                    },
                    || panic!("HYPERV branch must not read RIP"),
                    || panic!("HYPERV branch must not read curr vcpu"),
                    || panic!("HYPERV branch must not read flush epoch"),
                    |_, _, _| panic!("HYPERV branch must not invoke on_page_split"),
                    |cr3| {
                        assert_eq!(cr3, shadow_cr3);
                        let guard = HOOKS
                            .try_write()
                            .expect("HOOKS.read() must be dropped before set_slat_cr3");
                        assert_eq!(guard.list.len(), 1);
                        acquired_write_in_set_cr3 = true;
                    },
                    || {
                        let guard = HOOKS
                            .try_write()
                            .expect("HOOKS.read() must be dropped before flush_on_root_switch");
                        assert_eq!(guard.list.len(), 1);
                        acquired_write_in_flush = true;
                    },
                    |_| panic!("HYPERV -> SHADOW pure switch must not call flush_single"),
                    || panic!("HYPERV -> SHADOW pure switch must not call flush_all"),
                );
                assert!(handled);
                assert!(read_locked_at_shadow_load);
                assert!(acquired_write_in_set_cr3);
                assert!(acquired_write_in_flush);
                assert!(is_unlocked(&HOOKS));
            });
        }
    }

    #[cfg(feature = "intel")]
    #[test]
    fn intel_violation_page_split_keeps_mbec_user_mode_execute_consistent() {
        // SAFETY: Serialized single-threaded fixture with exclusive access to global `HOOKS` and
        // allocators; all state resets cleanly before teardown.
        unsafe {
            with_violation_arena(16, |_base, _reserved| {
                let hv_cr3 = make_cr3(1, 0x005E);
                let shadow_pml4 = 2usize;
                let shadow_pdpt = 3usize;
                let shadow_pd = 4usize;
                let shadow_guest_pt = 5usize;
                let shadow_target_pt = 6usize;
                let guest_pml4_frame = 7usize;
                let guest_pdpt_frame = 8usize;
                let guest_pd_frame = 9usize;
                let guest_pt_frame = 10usize;

                let shadow_cr3 = make_cr3(shadow_pml4, 0x005E);
                let guest_pml4_gpa = make_gpa(0, 0, 1, 0, 0);
                let guest_pdpt_gpa = make_gpa(0, 0, 1, 1, 0);
                let guest_pd_gpa = make_gpa(0, 0, 1, 2, 0);
                let guest_pt_gpa = make_gpa(0, 0, 1, 3, 0);
                let guest_cr3 = Cr3(guest_pml4_gpa);

                write_arena_word(
                    shadow_pml4,
                    0,
                    expected_table_slat_entry(shadow_pdpt as u64),
                );
                write_arena_word(shadow_pdpt, 0, expected_table_slat_entry(shadow_pd as u64));
                write_arena_word(
                    shadow_pd,
                    1,
                    expected_table_slat_entry(shadow_guest_pt as u64),
                );
                write_arena_word(
                    shadow_pd,
                    3,
                    expected_table_slat_entry(shadow_target_pt as u64),
                );
                write_arena_word(
                    shadow_guest_pt,
                    0,
                    expected_table_slat_entry(guest_pml4_frame as u64),
                );
                write_arena_word(
                    shadow_guest_pt,
                    1,
                    expected_table_slat_entry(guest_pdpt_frame as u64),
                );
                write_arena_word(
                    shadow_guest_pt,
                    2,
                    expected_table_slat_entry(guest_pd_frame as u64),
                );
                write_arena_word(
                    shadow_guest_pt,
                    3,
                    expected_table_slat_entry(guest_pt_frame as u64),
                );

                let rip_page_va = make_va(0, 0, 0, 4, 0);
                let hooked_gpa = make_gpa(0, 0, 2, 0, 0);
                let target_gpa = make_gpa(0, 0, 3, 9, 0);
                write_arena_word(guest_pml4_frame, 0, guest_pdpt_gpa | 0x3);
                write_arena_word(guest_pdpt_frame, 0, guest_pd_gpa | 0x3);
                write_arena_word(guest_pd_frame, 0, guest_pt_gpa | 0x3);
                write_arena_word(guest_pt_frame, 4, hooked_gpa | 0x3);
                write_arena_word(guest_pt_frame, 5, target_gpa | 0x3);

                // Realistic MBEC shadow NX leaf: R=1, W=1, X=0 (bit 2 = 0), UME=0 (bit 10 = 0).
                let nx_leaf_mbec_clear = ((0x0001_2345u64) << 12) | 0x0000_0000_0000_0B73;
                assert_eq!(nx_leaf_mbec_clear & (1u64 << 2), 0);
                assert_eq!(nx_leaf_mbec_clear & (1u64 << 10), 0);
                write_arena_word(shadow_target_pt, 9, nx_leaf_mbec_clear);

                {
                    let mut state = HOOKS.write();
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
                }

                let test_cpu = Vcpu::new();

                // First violation: transitions leaf from NX to X+UME (`NewlyGranted`) -> stays in
                // SHADOW (no `set_slat_cr3`) and broadcasts `flush_all` strictly after releasing
                // `HOOKS.write()`.
                let mut switched = None;
                let mut flushed_all = false;
                let handled = handle_with(
                    &HOOKS,
                    || SlatViolation {
                        gpa: target_gpa | 0x10,
                        access: PagePerm::EXECUTE,
                        caused_by_translation: true,
                    },
                    || shadow_cr3,
                    || hv_cr3,
                    || shadow_cr3,
                    || rip_page_va | 0xFF1,
                    || Some(&test_cpu),
                    || 0,
                    |page_gpa, rip, state| {
                        // SAFETY: Valid synthetic tables under active `with_identity_map`.
                        page_split::handle_page_split_with_shadow(
                            shadow_cr3,
                            page_gpa,
                            rip,
                            state,
                            || guest_cr3,
                        )
                    },
                    |cr3| switched = Some(cr3),
                    || panic!("NewlyGranted stay_in_shadow must not call flush_on_root_switch"),
                    |_| panic!("NewlyGranted stay_in_shadow must broadcast flush_all, not flush_single"),
                    || {
                        assert!(is_unlocked(&HOOKS));
                        flushed_all = true;
                    },
                );
                assert!(handled);
                assert_eq!(switched, None);
                assert!(flushed_all);

                // Granting execute on the split-instruction neighbor page must enable BOTH
                // supervisor execute (bit 2) AND MBEC user-mode-execute (bit 10).
                let updated = read_arena_word(shadow_target_pt, 9);
                assert_eq!(updated, nx_leaf_mbec_clear | (1u64 << 2) | (1u64 << 10));

                // First repeat violation on the already-executable leaf (`AlreadyExecutable`):
                // invalidates local `SHADOW` via `flush_single(shadow_cr3)` and stays in `SHADOW`.
                let mut switched_stale = None;
                let mut flushed_single_stale = None;
                let handled_stale = handle_with(
                    &HOOKS,
                    || SlatViolation {
                        gpa: target_gpa | 0x10,
                        access: PagePerm::EXECUTE,
                        caused_by_translation: true,
                    },
                    || shadow_cr3,
                    || hv_cr3,
                    || shadow_cr3,
                    || rip_page_va | 0xFF1,
                    || Some(&test_cpu),
                    || 1,
                    |page_gpa, rip, state| {
                        // SAFETY: Valid synthetic tables under active `with_identity_map`.
                        page_split::handle_page_split_with_shadow(
                            shadow_cr3,
                            page_gpa,
                            rip,
                            state,
                            || guest_cr3,
                        )
                    },
                    |cr3| switched_stale = Some(cr3),
                    || panic!("first AlreadyExecutable retry must not call flush_on_root_switch"),
                    |root| flushed_single_stale = Some(root),
                    || panic!("AlreadyExecutable must not call flush_all"),
                );
                assert!(handled_stale);
                assert_eq!(switched_stale, None);
                assert_eq!(flushed_single_stale, Some(shadow_cr3));

                // Second repeat violation on the same `(rip, target_gpa, epoch)`: bounded retry
                // budget exhausted -> falls back to restoring `HYPERV` + `flush_on_root_switch`.
                let mut switched_repeat = None;
                let mut flushed_repeat = false;
                let handled_repeat = handle_with(
                    &HOOKS,
                    || SlatViolation {
                        gpa: target_gpa | 0x10,
                        access: PagePerm::EXECUTE,
                        caused_by_translation: true,
                    },
                    || shadow_cr3,
                    || hv_cr3,
                    || shadow_cr3,
                    || rip_page_va | 0xFF1,
                    || Some(&test_cpu),
                    || 1,
                    |page_gpa, rip, state| {
                        // SAFETY: Valid synthetic tables under active `with_identity_map`.
                        page_split::handle_page_split_with_shadow(
                            shadow_cr3,
                            page_gpa,
                            rip,
                            state,
                            || guest_cr3,
                        )
                    },
                    |cr3| switched_repeat = Some(cr3),
                    || flushed_repeat = true,
                    |_| panic!("exhausted AlreadyExecutable fallback must not call flush_single"),
                    || panic!("exhausted AlreadyExecutable fallback must not call flush_all"),
                );
                assert!(handled_repeat);
                assert_eq!(switched_repeat, Some(hv_cr3));
                assert!(flushed_repeat);
            });
        }
    }

    #[test]
    fn intel_violation_pure_switch_zero_invept_and_stay_in_shadow_single_context_only() {
        use crate::arch::intel::{
            CPUID_01_ECX_VMX, IA32_VMX_EPT_VPID_CAP, IA32_VMX_EPT_VPID_CAP_SINGLE_CONTEXT_INVEPT,
            IA32_VMX_PROCBASED_CTLS, IA32_VMX_PROCBASED_CTLS_SECONDARY_CONTROLS,
            IA32_VMX_PROCBASED_CTLS2, IA32_VMX_PROCBASED_CTLS2_ENABLE_EPT, Intel,
            test_support::IntelGlobalsGuard,
        };
        use ia32::vmx::{InveptDescriptor, InveptType};
        use shared::boot_info::BootInfo;

        // SAFETY: Serialized single-threaded fixture with exclusive access to global `HOOKS`,
        // allocators, and Intel flush-capability static; lock order is arena -> Intel globals.
        unsafe {
            with_violation_arena(16, |_base, _reserved| {
                let _intel_guard = IntelGlobalsGuard::acquire();
                let default_bi = BootInfo::default();
                Intel::init_with(
                    &default_bi,
                    || CPUID_01_ECX_VMX,
                    |msr| match msr {
                        IA32_VMX_PROCBASED_CTLS => IA32_VMX_PROCBASED_CTLS_SECONDARY_CONTROLS,
                        IA32_VMX_PROCBASED_CTLS2 => IA32_VMX_PROCBASED_CTLS2_ENABLE_EPT,
                        IA32_VMX_EPT_VPID_CAP => IA32_VMX_EPT_VPID_CAP_SINGLE_CONTEXT_INVEPT,
                        _ => 0,
                    },
                );
                assert!(Intel::single_context_invept_supported());

                let hv_cr3 = make_cr3(1, 0x001E);
                let shadow_pml4 = 2usize;
                let shadow_pdpt = 3usize;
                let shadow_pd = 4usize;
                let shadow_guest_pt = 5usize;
                let shadow_target_pt = 6usize;
                let guest_pml4_frame = 7usize;
                let guest_pdpt_frame = 8usize;
                let guest_pd_frame = 9usize;
                let guest_pt_frame = 10usize;

                let shadow_cr3 = make_cr3(shadow_pml4, 0x001E);
                let guest_pml4_gpa = make_gpa(0, 0, 1, 0, 0);
                let guest_pdpt_gpa = make_gpa(0, 0, 1, 1, 0);
                let guest_pd_gpa = make_gpa(0, 0, 1, 2, 0);
                let guest_pt_gpa = make_gpa(0, 0, 1, 3, 0);
                let guest_cr3 = Cr3(guest_pml4_gpa);

                write_arena_word(
                    shadow_pml4,
                    0,
                    expected_table_slat_entry(shadow_pdpt as u64),
                );
                write_arena_word(shadow_pdpt, 0, expected_table_slat_entry(shadow_pd as u64));
                write_arena_word(
                    shadow_pd,
                    1,
                    expected_table_slat_entry(shadow_guest_pt as u64),
                );
                write_arena_word(
                    shadow_pd,
                    3,
                    expected_table_slat_entry(shadow_target_pt as u64),
                );
                write_arena_word(
                    shadow_guest_pt,
                    0,
                    expected_table_slat_entry(guest_pml4_frame as u64),
                );
                write_arena_word(
                    shadow_guest_pt,
                    1,
                    expected_table_slat_entry(guest_pdpt_frame as u64),
                );
                write_arena_word(
                    shadow_guest_pt,
                    2,
                    expected_table_slat_entry(guest_pd_frame as u64),
                );
                write_arena_word(
                    shadow_guest_pt,
                    3,
                    expected_table_slat_entry(guest_pt_frame as u64),
                );

                let rip_page_va = make_va(0, 0, 0, 4, 0);
                let hooked_gpa = make_gpa(0, 0, 2, 0, 0);
                let target_gpa = make_gpa(0, 0, 3, 9, 0);
                write_arena_word(guest_pml4_frame, 0, guest_pdpt_gpa | 0x3);
                write_arena_word(guest_pdpt_frame, 0, guest_pd_gpa | 0x3);
                write_arena_word(guest_pd_frame, 0, guest_pt_gpa | 0x3);
                write_arena_word(guest_pt_frame, 4, hooked_gpa | 0x3);
                write_arena_word(guest_pt_frame, 5, target_gpa | 0x3);
                write_arena_word(shadow_target_pt, 9, rich_nx_4k_leaf(0x0001_2345));

                {
                    let mut state = HOOKS.write();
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
                }

                use core::cell::Cell;

                let test_cpu = Vcpu::new();

                // 1. HYPERV -> SHADOW pure entry: switches to `shadow_cr3` with ZERO INVEPT.
                let active = Cell::new(hv_cr3);
                let invept_calls: RefCell<Vec<(InveptType, InveptDescriptor)>> =
                    RefCell::new(Vec::new());
                let broadcast_count = Cell::new(0usize);
                let entered = handle_with(
                    &HOOKS,
                    || SlatViolation {
                        gpa: hooked_gpa | 0x123,
                        access: PagePerm::EXECUTE,
                        caused_by_translation: true,
                    },
                    || active.get(),
                    || hv_cr3,
                    || shadow_cr3,
                    || panic!("HYPERV entry must not read RIP"),
                    || panic!("HYPERV entry must not read curr vcpu"),
                    || panic!("HYPERV entry must not read flush epoch"),
                    |_, _, _| panic!("HYPERV entry must not run page_split"),
                    |cr3| active.set(cr3),
                    || {
                        Intel::flush_slat_on_root_switch_with(|ty, desc| {
                            invept_calls.borrow_mut().push((ty, *desc));
                        });
                    },
                    |root| {
                        Intel::flush_slat_single_with(root, |ty, desc| {
                            invept_calls.borrow_mut().push((ty, *desc));
                        });
                    },
                    || {
                        broadcast_count.set(broadcast_count.get() + 1);
                    },
                );
                assert!(entered);
                assert_eq!(active.get(), shadow_cr3);
                assert_eq!(broadcast_count.get(), 0);
                assert!(
                    invept_calls.borrow().is_empty(),
                    "Intel HYPERV -> SHADOW pure switch must perform zero INVEPT"
                );

                // 2. SHADOW -> HYPERV pure return (non-boundary RIP): switches back to `hv_cr3`
                //    with ZERO INVEPT.
                let returned = handle_with(
                    &HOOKS,
                    || SlatViolation {
                        gpa: target_gpa | 0x456,
                        access: PagePerm::EXECUTE,
                        caused_by_translation: true,
                    },
                    || active.get(),
                    || hv_cr3,
                    || shadow_cr3,
                    || rip_page_va | 0x100,
                    || panic!("non-boundary SHADOW return must not read curr vcpu"),
                    || panic!("non-boundary SHADOW return must not read flush epoch"),
                    |_, _, _| panic!("non-boundary SHADOW return must not run page_split"),
                    |cr3| active.set(cr3),
                    || {
                        Intel::flush_slat_on_root_switch_with(|ty, desc| {
                            invept_calls.borrow_mut().push((ty, *desc));
                        });
                    },
                    |root| {
                        Intel::flush_slat_single_with(root, |ty, desc| {
                            invept_calls.borrow_mut().push((ty, *desc));
                        });
                    },
                    || {
                        broadcast_count.set(broadcast_count.get() + 1);
                    },
                );
                assert!(returned);
                assert_eq!(active.get(), hv_cr3);
                assert_eq!(broadcast_count.get(), 0);
                assert!(
                    invept_calls.borrow().is_empty(),
                    "Intel full hooked round-trip (HYPERV -> SHADOW -> HYPERV) must perform zero INVEPT"
                );

                // 3. `NewlyGranted` after real `page_split` grants execute: stays in `shadow_cr3`
                //    and invokes `flush_all` (local both-root INVEPT + cross-vCPU broadcast).
                active.set(shadow_cr3);
                let stayed = handle_with(
                    &HOOKS,
                    || SlatViolation {
                        gpa: target_gpa | 0x10,
                        access: PagePerm::EXECUTE,
                        caused_by_translation: true,
                    },
                    || active.get(),
                    || hv_cr3,
                    || shadow_cr3,
                    || rip_page_va | 0xFF1,
                    || Some(&test_cpu),
                    || 0,
                    |page_gpa, rip, state| {
                        // SAFETY: Valid synthetic tables under active `with_identity_map`.
                        page_split::handle_page_split_with_shadow(
                            shadow_cr3,
                            page_gpa,
                            rip,
                            state,
                            || guest_cr3,
                        )
                    },
                    |cr3| active.set(cr3),
                    || {
                        Intel::flush_slat_on_root_switch_with(|ty, desc| {
                            invept_calls.borrow_mut().push((ty, *desc));
                        });
                    },
                    |root| {
                        Intel::flush_slat_single_with(root, |ty, desc| {
                            invept_calls.borrow_mut().push((ty, *desc));
                        });
                    },
                    || {
                        broadcast_count.set(broadcast_count.get() + 1);
                        Intel::flush_slat_both_with(hv_cr3, shadow_cr3, |ty, desc| {
                            invept_calls.borrow_mut().push((ty, *desc));
                        });
                    },
                );
                assert!(stayed);
                assert_eq!(active.get(), shadow_cr3);
                assert_eq!(broadcast_count.get(), 1);
                assert_eq!(
                    invept_calls.borrow().as_slice(),
                    &[
                        (
                            InveptType::SingleContext,
                            InveptDescriptor::new(hv_cr3.raw())
                        ),
                        (
                            InveptType::SingleContext,
                            InveptDescriptor::new(shadow_cr3.raw())
                        ),
                    ]
                );

                // 4a. First `AlreadyExecutable` boundary fault (stale local `SHADOW` translation):
                //     stays in `shadow_cr3` and performs EXACTLY ONE `INVEPT SingleContext(shadow_cr3)`
                //     with zero cross-vCPU broadcast.
                invept_calls.borrow_mut().clear();
                let stayed_stale = handle_with(
                    &HOOKS,
                    || SlatViolation {
                        gpa: target_gpa | 0x10,
                        access: PagePerm::EXECUTE,
                        caused_by_translation: true,
                    },
                    || active.get(),
                    || hv_cr3,
                    || shadow_cr3,
                    || rip_page_va | 0xFF1,
                    || Some(&test_cpu),
                    || 1,
                    |page_gpa, rip, state| {
                        // SAFETY: Valid synthetic tables under active `with_identity_map`.
                        page_split::handle_page_split_with_shadow(
                            shadow_cr3,
                            page_gpa,
                            rip,
                            state,
                            || guest_cr3,
                        )
                    },
                    |cr3| active.set(cr3),
                    || {
                        Intel::flush_slat_on_root_switch_with(|ty, desc| {
                            invept_calls.borrow_mut().push((ty, *desc));
                        });
                    },
                    |root| {
                        Intel::flush_slat_single_with(root, |ty, desc| {
                            invept_calls.borrow_mut().push((ty, *desc));
                        });
                    },
                    || {
                        broadcast_count.set(broadcast_count.get() + 1);
                    },
                );
                assert!(stayed_stale);
                assert_eq!(active.get(), shadow_cr3);
                assert_eq!(broadcast_count.get(), 1);
                assert_eq!(
                    invept_calls.borrow().as_slice(),
                    &[(
                        InveptType::SingleContext,
                        InveptDescriptor::new(shadow_cr3.raw())
                    )]
                );

                // 4b. Second repeat `AlreadyExecutable` boundary fault on the same `(rip, gpa, epoch)`:
                //     bounded retry exhausted -> returns to `hv_cr3` with ZERO INVEPT.
                invept_calls.borrow_mut().clear();
                let returned_after_repeat = handle_with(
                    &HOOKS,
                    || SlatViolation {
                        gpa: target_gpa | 0x10,
                        access: PagePerm::EXECUTE,
                        caused_by_translation: true,
                    },
                    || active.get(),
                    || hv_cr3,
                    || shadow_cr3,
                    || rip_page_va | 0xFF1,
                    || Some(&test_cpu),
                    || 1,
                    |page_gpa, rip, state| {
                        // SAFETY: Valid synthetic tables under active `with_identity_map`.
                        page_split::handle_page_split_with_shadow(
                            shadow_cr3,
                            page_gpa,
                            rip,
                            state,
                            || guest_cr3,
                        )
                    },
                    |cr3| active.set(cr3),
                    || {
                        Intel::flush_slat_on_root_switch_with(|ty, desc| {
                            invept_calls.borrow_mut().push((ty, *desc));
                        });
                    },
                    |root| {
                        Intel::flush_slat_single_with(root, |ty, desc| {
                            invept_calls.borrow_mut().push((ty, *desc));
                        });
                    },
                    || {
                        broadcast_count.set(broadcast_count.get() + 1);
                    },
                );
                assert!(returned_after_repeat);
                assert_eq!(active.get(), hv_cr3);
                assert_eq!(broadcast_count.get(), 1);
                assert!(invept_calls.borrow().is_empty());

                // 5. Mutation flush (`flush_slat_both_with` / `flush_slat_cache_with`) still
                //    flushes BOTH `HYPERV` and `SHADOW`.
                let mut mutation_calls: Vec<(InveptType, InveptDescriptor)> = Vec::new();
                Intel::flush_slat_both_with(hv_cr3, shadow_cr3, |ty, desc| {
                    mutation_calls.push((ty, *desc));
                });
                assert_eq!(
                    mutation_calls,
                    [
                        (
                            InveptType::SingleContext,
                            InveptDescriptor::new(hv_cr3.raw())
                        ),
                        (
                            InveptType::SingleContext,
                            InveptDescriptor::new(shadow_cr3.raw())
                        ),
                    ]
                );

                // 6. Without single-context INVEPT (bit 25 = 0): pure switch STILL emits ZERO
                //    INVEPT, while `AlreadyExecutable` local retry falls back to `AllContext(0)`.
                Intel::init_with(
                    &default_bi,
                    || CPUID_01_ECX_VMX,
                    |msr| match msr {
                        IA32_VMX_PROCBASED_CTLS => IA32_VMX_PROCBASED_CTLS_SECONDARY_CONTROLS,
                        IA32_VMX_PROCBASED_CTLS2 => IA32_VMX_PROCBASED_CTLS2_ENABLE_EPT,
                        IA32_VMX_EPT_VPID_CAP => (1u64 << 20) | (1u64 << 26),
                        _ => 0,
                    },
                );
                assert!(!Intel::single_context_invept_supported());

                let fallback_cpu = Vcpu::new();
                invept_calls.borrow_mut().clear();
                let stayed_fallback = handle_with(
                    &HOOKS,
                    || SlatViolation {
                        gpa: target_gpa | 0x10,
                        access: PagePerm::EXECUTE,
                        caused_by_translation: true,
                    },
                    || shadow_cr3,
                    || hv_cr3,
                    || shadow_cr3,
                    || rip_page_va | 0xFF1,
                    || Some(&fallback_cpu),
                    || 2,
                    |_, _, _| PageSplitOutcome::AlreadyExecutable,
                    |_| panic!("AlreadyExecutable retry must not call set_slat_cr3"),
                    || {
                        Intel::flush_slat_on_root_switch_with(|ty, desc| {
                            invept_calls.borrow_mut().push((ty, *desc));
                        });
                    },
                    |root| {
                        Intel::flush_slat_single_with(root, |ty, desc| {
                            invept_calls.borrow_mut().push((ty, *desc));
                        });
                    },
                    || panic!("AlreadyExecutable must not call flush_all"),
                );
                assert!(stayed_fallback);
                assert_eq!(
                    invept_calls.borrow().as_slice(),
                    &[(InveptType::AllContext, InveptDescriptor::default())]
                );
            });
        }
    }

    #[test]
    fn amd_violation_pure_switch_and_stay_in_shadow_write_tlb_control_0x03_and_0x01() {
        use crate::arch::amd::{
            Amd, CPUID_EXT_FEATURES_ECX_SVM, CPUID_EXT_FEATURES_LEAF, CPUID_EXT_MAX_LEAF,
            CPUID_SVM_FEATURES_EDX_FLUSH_BY_ASID, CPUID_SVM_FEATURES_LEAF, CpuidRegs,
            VMCB_GADGET_DEREF_CHECK_OFFSET, VMCB_GADGET_DEREF_MARKER, VMCB_GADGET_SRC_LEN,
            test_support::AmdGlobalsGuard,
        };
        use crate::arch::amd_def::{TlbControl, Vmcb, VmcbClean, VmcbControl, VmcbSaveState};
        use core::cell::UnsafeCell;
        use core::ptr::{addr_of, addr_of_mut};
        use shared::boot_info::BootInfo;

        let make_vmcb = |nested_cr3: Cr3| Vmcb {
            control: VmcbControl {
                pad_one: [0; 0xC],
                intercept_misc_vector_3: 0,
                pad_two: [0; 0x4C],
                tlb_control: TlbControl::DO_NOT_FLUSH,
                pad_three: [0; 0x13],
                vmexit_reason: 0,
                first_exit_info: 0,
                second_exit_info: 0,
                pad_four: [0; 0x28],
                nested_cr3,
                pad_five: [0; 8],
                clean: VmcbClean(0xFFFF_FFFF),
                pad_six: [0; 4],
                next_rip: 0,
                pad_seven: [0; 0x330],
            },
            save_state: VmcbSaveState {
                pad_one: [0; 0xCB],
                cpl: 0,
                pad_after_cpl: [0; 0x84],
                cr3: 0,
                pad_two: [0; 0x20],
                rip: 0,
                pad_three: [0; 0x58],
                rsp: 0,
                pad_four: [0; 0x18],
                rax: 0,
            },
        };

        // SAFETY: Serialized single-threaded fixture with exclusive access to global `HOOKS`,
        // allocators, and AMD globals; lock order is arena -> AMD globals.
        unsafe {
            with_violation_arena(16, |_base, _reserved| {
                let _amd_guard = AmdGlobalsGuard::acquire();
                let mut gadget_src = [0x90u8; VMCB_GADGET_SRC_LEN];
                gadget_src[VMCB_GADGET_DEREF_CHECK_OFFSET] = VMCB_GADGET_DEREF_MARKER;
                let bi = BootInfo {
                    vmcb_gadget: gadget_src.as_mut_ptr(),
                    ..BootInfo::default()
                };

                let hv_cr3 = Cr3::from_raw(0x0000_0001_0010_0000);
                let shadow_cr3 = Cr3::from_raw(0x0000_0001_0020_0000);
                let hooked_gpa = 0x0000_0000_0040_5000u64;

                {
                    let mut state = HOOKS.write();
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
                }

                let vmcb_cell = UnsafeCell::new(make_vmcb(hv_cr3));
                let vmcb_ptr: *mut Vmcb = vmcb_cell.get();

                for (flush_by_asid, expected_tlb) in [
                    (true, TlbControl::FLUSH_GUEST_TLB_ENTRIES),
                    (false, TlbControl::FLUSH_ENTIRE_TLB),
                ] {
                    Amd::init_with(&bi, |leaf| match leaf {
                        CPUID_EXT_MAX_LEAF => CpuidRegs {
                            eax: CPUID_SVM_FEATURES_LEAF,
                            ..CpuidRegs::default()
                        },
                        CPUID_EXT_FEATURES_LEAF => CpuidRegs {
                            ecx: CPUID_EXT_FEATURES_ECX_SVM,
                            ..CpuidRegs::default()
                        },
                        CPUID_SVM_FEATURES_LEAF => CpuidRegs {
                            edx: if flush_by_asid {
                                CPUID_SVM_FEATURES_EDX_FLUSH_BY_ASID
                            } else {
                                0
                            },
                            ..CpuidRegs::default()
                        },
                        _ => CpuidRegs::default(),
                    });
                    assert_eq!(Amd::flush_by_asid_supported(), flush_by_asid);

                    // 1. HYPERV -> SHADOW pure switch MUST still write `0x03` / `0x01`.
                    addr_of_mut!((*vmcb_ptr).control.nested_cr3).write_volatile(hv_cr3);
                    addr_of_mut!((*vmcb_ptr).control.clean)
                        .write_volatile(VmcbClean(0xFFFF_FFFF));
                    addr_of_mut!((*vmcb_ptr).control.tlb_control)
                        .write_volatile(TlbControl::DO_NOT_FLUSH);

                    let entered = handle_with(
                        &HOOKS,
                        || SlatViolation {
                            gpa: hooked_gpa | 0x42,
                            access: PagePerm::EXECUTE,
                            caused_by_translation: true,
                        },
                        || Amd::slat_cr3_from_vmcb(vmcb_ptr.cast_const()),
                        || hv_cr3,
                        || shadow_cr3,
                        || panic!("HYPERV entry must not read RIP"),
                        || panic!("HYPERV entry must not read curr vcpu"),
                        || panic!("HYPERV entry must not read flush epoch"),
                        |_, _, _| panic!("HYPERV entry must not run page_split"),
                        |cr3| Amd::set_slat_cr3_in_vmcb(vmcb_ptr, cr3),
                        || Amd::flush_slat_on_root_switch_in_vmcb(vmcb_ptr),
                        |root| Amd::flush_slat_single_in_vmcb(vmcb_ptr, root),
                        || panic!("HYPERV entry must not call flush_all"),
                    );
                    assert!(entered);
                    assert_eq!(Amd::slat_cr3_from_vmcb(vmcb_ptr.cast_const()), shadow_cr3);
                    assert_eq!(
                        addr_of!((*vmcb_ptr).control.clean).read_volatile(),
                        VmcbClean(0xFFFF_FFEF)
                    );
                    assert_eq!(
                        addr_of!((*vmcb_ptr).control.tlb_control).read_volatile(),
                        expected_tlb
                    );

                    // 2. SHADOW -> HYPERV pure return MUST still write `0x03` / `0x01`.
                    addr_of_mut!((*vmcb_ptr).control.clean)
                        .write_volatile(VmcbClean(0xFFFF_FFFF));
                    addr_of_mut!((*vmcb_ptr).control.tlb_control)
                        .write_volatile(TlbControl::DO_NOT_FLUSH);

                    let returned = handle_with(
                        &HOOKS,
                        || SlatViolation {
                            gpa: hooked_gpa + 0x1000,
                            access: PagePerm::EXECUTE,
                            caused_by_translation: true,
                        },
                        || Amd::slat_cr3_from_vmcb(vmcb_ptr.cast_const()),
                        || hv_cr3,
                        || shadow_cr3,
                        || 0xFFFF_F800_1234_0100,
                        || panic!("non-boundary SHADOW return must not read curr vcpu"),
                        || panic!("non-boundary SHADOW return must not read flush epoch"),
                        |_, _, _| panic!("non-boundary SHADOW return must not run page_split"),
                        |cr3| Amd::set_slat_cr3_in_vmcb(vmcb_ptr, cr3),
                        || Amd::flush_slat_on_root_switch_in_vmcb(vmcb_ptr),
                        |root| Amd::flush_slat_single_in_vmcb(vmcb_ptr, root),
                        || panic!("non-boundary SHADOW return must not call flush_all"),
                    );
                    assert!(returned);
                    assert_eq!(Amd::slat_cr3_from_vmcb(vmcb_ptr.cast_const()), hv_cr3);
                    assert_eq!(
                        addr_of!((*vmcb_ptr).control.clean).read_volatile(),
                        VmcbClean(0xFFFF_FFEF)
                    );
                    assert_eq!(
                        addr_of!((*vmcb_ptr).control.tlb_control).read_volatile(),
                        expected_tlb
                    );

                    // 3. Already-pending `FLUSH_ENTIRE_TLB` (`0x01`) is never downgraded on pure
                    //    root switch even when `FlushByAsid` is supported.
                    addr_of_mut!((*vmcb_ptr).control.tlb_control)
                        .write_volatile(TlbControl::FLUSH_ENTIRE_TLB);
                    let entered_preserve = handle_with(
                        &HOOKS,
                        || SlatViolation {
                            gpa: hooked_gpa | 0x42,
                            access: PagePerm::EXECUTE,
                            caused_by_translation: true,
                        },
                        || Amd::slat_cr3_from_vmcb(vmcb_ptr.cast_const()),
                        || hv_cr3,
                        || shadow_cr3,
                        || panic!("HYPERV entry must not read RIP"),
                        || panic!("HYPERV entry must not read curr vcpu"),
                        || panic!("HYPERV entry must not read flush epoch"),
                        |_, _, _| panic!("HYPERV entry must not run page_split"),
                        |cr3| Amd::set_slat_cr3_in_vmcb(vmcb_ptr, cr3),
                        || Amd::flush_slat_on_root_switch_in_vmcb(vmcb_ptr),
                        |root| Amd::flush_slat_single_in_vmcb(vmcb_ptr, root),
                        || panic!("HYPERV entry must not call flush_all"),
                    );
                    assert!(entered_preserve);
                    assert_eq!(Amd::slat_cr3_from_vmcb(vmcb_ptr.cast_const()), shadow_cr3);
                    assert_eq!(
                        addr_of!((*vmcb_ptr).control.tlb_control).read_volatile(),
                        TlbControl::FLUSH_ENTIRE_TLB
                    );

                    // 4a. `NewlyGranted` keeps `nested_cr3 == shadow_cr3`, calls `flush_all`,
                    //     and writes `0x03` / `0x01`.
                    let amd_cpu = Vcpu::new();
                    addr_of_mut!((*vmcb_ptr).control.clean)
                        .write_volatile(VmcbClean(0xFFFF_FFFF));
                    addr_of_mut!((*vmcb_ptr).control.tlb_control)
                        .write_volatile(TlbControl::DO_NOT_FLUSH);
                    let mut amd_flushed_all = false;
                    let stayed_new = handle_with(
                        &HOOKS,
                        || SlatViolation {
                            gpa: hooked_gpa + 0x1000,
                            access: PagePerm::EXECUTE,
                            caused_by_translation: true,
                        },
                        || Amd::slat_cr3_from_vmcb(vmcb_ptr.cast_const()),
                        || hv_cr3,
                        || shadow_cr3,
                        || 0xFFFF_F800_1234_0FF1,
                        || Some(&amd_cpu),
                        || 0,
                        |_, _, _| PageSplitOutcome::NewlyGranted,
                        |_| panic!("NewlyGranted stay_in_shadow must not rewrite nested_cr3"),
                        || panic!("NewlyGranted stay_in_shadow must not call flush_on_root_switch"),
                        |_| panic!("NewlyGranted stay_in_shadow must broadcast flush_all"),
                        || {
                            amd_flushed_all = true;
                            Amd::flush_slat_both_in_vmcb(vmcb_ptr);
                        },
                    );
                    assert!(stayed_new);
                    assert!(amd_flushed_all);
                    assert_eq!(Amd::slat_cr3_from_vmcb(vmcb_ptr.cast_const()), shadow_cr3);
                    assert_eq!(
                        addr_of!((*vmcb_ptr).control.clean).read_volatile(),
                        VmcbClean(0xFFFF_FFFF)
                    );
                    assert_eq!(
                        addr_of!((*vmcb_ptr).control.tlb_control).read_volatile(),
                        expected_tlb
                    );

                    // 4b. First `AlreadyExecutable` keeps `nested_cr3 == shadow_cr3`, calls
                    //     `flush_single`, and writes `0x03` / `0x01`.
                    addr_of_mut!((*vmcb_ptr).control.clean)
                        .write_volatile(VmcbClean(0xFFFF_FFFF));
                    addr_of_mut!((*vmcb_ptr).control.tlb_control)
                        .write_volatile(TlbControl::DO_NOT_FLUSH);
                    let stayed_already = handle_with(
                        &HOOKS,
                        || SlatViolation {
                            gpa: hooked_gpa + 0x1000,
                            access: PagePerm::EXECUTE,
                            caused_by_translation: true,
                        },
                        || Amd::slat_cr3_from_vmcb(vmcb_ptr.cast_const()),
                        || hv_cr3,
                        || shadow_cr3,
                        || 0xFFFF_F800_1234_0FF1,
                        || Some(&amd_cpu),
                        || 1,
                        |_, _, _| PageSplitOutcome::AlreadyExecutable,
                        |_| panic!("first AlreadyExecutable must not rewrite nested_cr3"),
                        || panic!("first AlreadyExecutable must not call flush_on_root_switch"),
                        |root| Amd::flush_slat_single_in_vmcb(vmcb_ptr, root),
                        || panic!("AlreadyExecutable must not call flush_all"),
                    );
                    assert!(stayed_already);
                    assert_eq!(Amd::slat_cr3_from_vmcb(vmcb_ptr.cast_const()), shadow_cr3);
                    assert_eq!(
                        addr_of!((*vmcb_ptr).control.clean).read_volatile(),
                        VmcbClean(0xFFFF_FFFF)
                    );
                    assert_eq!(
                        addr_of!((*vmcb_ptr).control.tlb_control).read_volatile(),
                        expected_tlb
                    );

                    // 4c. Second `AlreadyExecutable` on the same `(rip, gpa, epoch)` falls back
                    //     to `hv_cr3` and writes `0x03` / `0x01`.
                    addr_of_mut!((*vmcb_ptr).control.clean)
                        .write_volatile(VmcbClean(0xFFFF_FFFF));
                    addr_of_mut!((*vmcb_ptr).control.tlb_control)
                        .write_volatile(TlbControl::DO_NOT_FLUSH);
                    let fallback_already = handle_with(
                        &HOOKS,
                        || SlatViolation {
                            gpa: hooked_gpa + 0x1000,
                            access: PagePerm::EXECUTE,
                            caused_by_translation: true,
                        },
                        || Amd::slat_cr3_from_vmcb(vmcb_ptr.cast_const()),
                        || hv_cr3,
                        || shadow_cr3,
                        || 0xFFFF_F800_1234_0FF1,
                        || Some(&amd_cpu),
                        || 1,
                        |_, _, _| PageSplitOutcome::AlreadyExecutable,
                        |cr3| Amd::set_slat_cr3_in_vmcb(vmcb_ptr, cr3),
                        || Amd::flush_slat_on_root_switch_in_vmcb(vmcb_ptr),
                        |_| panic!("exhausted AlreadyExecutable must not call flush_single"),
                        || panic!("exhausted AlreadyExecutable must not call flush_all"),
                    );
                    assert!(fallback_already);
                    assert_eq!(Amd::slat_cr3_from_vmcb(vmcb_ptr.cast_const()), hv_cr3);
                    assert_eq!(
                        addr_of!((*vmcb_ptr).control.clean).read_volatile(),
                        VmcbClean(0xFFFF_FFEF)
                    );
                    assert_eq!(
                        addr_of!((*vmcb_ptr).control.tlb_control).read_volatile(),
                        expected_tlb
                    );
                }
            });
        }
    }

    #[test]
    fn newly_granted_broadcasts_epoch_acked_flush_and_peer_stale_tlb_recovers_without_ping_pong() {
        use crate::arch::intel::{
            CPUID_01_ECX_VMX, IA32_VMX_EPT_VPID_CAP, IA32_VMX_EPT_VPID_CAP_SINGLE_CONTEXT_INVEPT,
            IA32_VMX_PROCBASED_CTLS, IA32_VMX_PROCBASED_CTLS_SECONDARY_CONTROLS,
            IA32_VMX_PROCBASED_CTLS2, IA32_VMX_PROCBASED_CTLS2_ENABLE_EPT, Intel,
            test_support::IntelGlobalsGuard,
        };
        use crate::intr::nmi::test_support::{SyntheticXApicPage, with_xapic_mmio};
        use crate::slat::hook::cache;
        use crate::vcpu::test_support::with_vcpu_heap;
        use apic::ICR_REG;
        use core::cell::Cell;
        use ia32::vmx::{InveptDescriptor, InveptType};
        use shared::boot_info::BootInfo;

        // Lock hierarchy across test fixtures: `with_vcpu_heap` (page/vcpu arena) ->
        // `with_xapic_mmio` (`APIC_INST`) -> `IntelGlobalsGuard`.
        let run = || {
            assert_hooks_clean();
            let _hooks_guard = HooksResetGuard;

            let bi = BootInfo {
                curr_cpu_id_gs_off: 0x184,
                cpu_count: 3,
                ..BootInfo::default()
            };
            assert_eq!(vcpu::init(&bi), Ok(()));
            vcpu::foreach(|cpu, _| {
                let _ = cpu.mark_active();
            });
            assert_eq!(cache::current_epoch(), 0);
            assert_eq!(cache::min_acked_epoch(), 0);

            const POISON: u32 = 0xA5A5_5A5A;
            let apic_page = SyntheticXApicPage::new(POISON);
            let icr_low_off = ICR_REG.xapic() as usize;
            let icr_high_off = icr_low_off + 0x10;

            let ram = AlignedRam::new(16);
            let hv_cr3 = make_cr3(1, 0x001E);
            let shadow_pml4 = 2usize;
            let shadow_pdpt = 3usize;
            let shadow_pd = 4usize;
            let shadow_guest_pt = 5usize;
            let shadow_target_pt = 6usize;
            let guest_pml4_frame = 7usize;
            let guest_pdpt_frame = 8usize;
            let guest_pd_frame = 9usize;
            let guest_pt_frame = 10usize;

            let shadow_cr3 = make_cr3(shadow_pml4, 0x001E);
            let guest_pml4_gpa = make_gpa(0, 0, 1, 0, 0);
            let guest_pdpt_gpa = make_gpa(0, 0, 1, 1, 0);
            let guest_pd_gpa = make_gpa(0, 0, 1, 2, 0);
            let guest_pt_gpa = make_gpa(0, 0, 1, 3, 0);
            let guest_cr3 = Cr3(guest_pml4_gpa);

            ram.write_word(
                shadow_pml4,
                0,
                expected_table_slat_entry(shadow_pdpt as u64),
            );
            ram.write_word(shadow_pdpt, 0, expected_table_slat_entry(shadow_pd as u64));
            ram.write_word(
                shadow_pd,
                1,
                expected_table_slat_entry(shadow_guest_pt as u64),
            );
            ram.write_word(
                shadow_pd,
                3,
                expected_table_slat_entry(shadow_target_pt as u64),
            );
            ram.write_word(
                shadow_guest_pt,
                0,
                expected_table_slat_entry(guest_pml4_frame as u64),
            );
            ram.write_word(
                shadow_guest_pt,
                1,
                expected_table_slat_entry(guest_pdpt_frame as u64),
            );
            ram.write_word(
                shadow_guest_pt,
                2,
                expected_table_slat_entry(guest_pd_frame as u64),
            );
            ram.write_word(
                shadow_guest_pt,
                3,
                expected_table_slat_entry(guest_pt_frame as u64),
            );

            let rip_page_va = make_va(0, 0, 0, 4, 0);
            let hooked_gpa = make_gpa(0, 0, 2, 0, 0);
            let neighbor_gpa = make_gpa(0, 0, 3, 9, 0);
            ram.write_word(guest_pml4_frame, 0, guest_pdpt_gpa | 0x3);
            ram.write_word(guest_pdpt_frame, 0, guest_pd_gpa | 0x3);
            ram.write_word(guest_pd_frame, 0, guest_pt_gpa | 0x3);
            ram.write_word(guest_pt_frame, 4, hooked_gpa | 0x3);
            ram.write_word(guest_pt_frame, 5, neighbor_gpa | 0x3);
            let nx_neighbor = rich_nx_4k_leaf(0x0001_2345);
            ram.write_word(shadow_target_pt, 9, nx_neighbor);

            {
                let mut state = HOOKS.write();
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
            }

            let run_mmio = || {
                let _intel_guard = IntelGlobalsGuard::acquire();
                let default_bi = BootInfo::default();
                Intel::init_with(
                    &default_bi,
                    || CPUID_01_ECX_VMX,
                    |msr| match msr {
                        IA32_VMX_PROCBASED_CTLS => IA32_VMX_PROCBASED_CTLS_SECONDARY_CONTROLS,
                        IA32_VMX_PROCBASED_CTLS2 => IA32_VMX_PROCBASED_CTLS2_ENABLE_EPT,
                        IA32_VMX_EPT_VPID_CAP => IA32_VMX_EPT_VPID_CAP_SINGLE_CONTEXT_INVEPT,
                        _ => 0,
                    },
                );
                assert!(Intel::single_context_invept_supported());

                // SAFETY: `ram` is a live 4 KiB-aligned allocation scoped strictly inside this
                // single-threaded closure; no derived pointers escape.
                unsafe {
                    test_override::with_identity_map(ram.base(), || {
                        // 1. vCPU 0 hits cross-page split on `neighbor_gpa` (NX -> X, `NewlyGranted`):
                        //    - `HOOKS.write()` is released strictly before `flush_all`.
                        //    - `flush_all` bumps `FLUSH_EPOCH`, runs local both-root INVEPT, acks
                        //      vCPU 0, flags peers 1 & 2, and writes xAPIC `AllButSelf` NMI ICR.
                        //    - vCPU 0 stays in `SHADOW` without touching `set_slat_cr3`.
                        let vcpu0_active = Cell::new(shadow_cr3);
                        let vcpu0_invept: RefCell<Vec<(InveptType, InveptDescriptor)>> =
                            RefCell::new(Vec::new());
                        let flush_all_ran_unlocked = Cell::new(false);

                        let handled_0 = handle_with(
                            &HOOKS,
                            || SlatViolation {
                                gpa: neighbor_gpa | 0x10,
                                access: PagePerm::EXECUTE,
                                caused_by_translation: true,
                            },
                            || vcpu0_active.get(),
                            || hv_cr3,
                            || shadow_cr3,
                            || rip_page_va | 0xFF1,
                            || Some(vcpu::get(0)),
                            cache::current_epoch,
                            |page_gpa, rip, state| {
                                assert!(is_write_locked(&HOOKS));
                                // SAFETY: Valid synthetic tables inside `ram`.
                                page_split::handle_page_split_with_shadow(
                                    shadow_cr3,
                                    page_gpa,
                                    rip,
                                    state,
                                    || guest_cr3,
                                )
                            },
                            |cr3| vcpu0_active.set(cr3),
                            || panic!("NewlyGranted must not call flush_on_root_switch"),
                            |_| panic!("NewlyGranted must broadcast via flush_all, not flush_single"),
                            || {
                                assert!(
                                    is_unlocked(&HOOKS),
                                    "HOOKS.write() must be dropped strictly before flush_all"
                                );
                                flush_all_ran_unlocked.set(true);
                                let _ = cache::flush_all_with(
                                    || {
                                        Intel::flush_slat_both_with(
                                            hv_cr3,
                                            shadow_cr3,
                                            |ty, desc| {
                                                vcpu0_invept.borrow_mut().push((ty, *desc));
                                            },
                                        );
                                    },
                                    || 0,
                                    || {
                                        // SAFETY: `APIC_INST` holds a live `XApic` backed by `apic_page`.
                                        crate::intr::nmi::send_all_but_self();
                                    },
                                );
                            },
                        );
                        assert!(handled_0);
                        assert!(flush_all_ran_unlocked.get());
                        assert_eq!(vcpu0_active.get(), shadow_cr3);
                        assert_eq!(
                            ram.read_word(shadow_target_pt, 9),
                            expected_grant_exec(nx_neighbor)
                        );
                        assert_eq!(cache::current_epoch(), 1);
                        assert_eq!(
                            vcpu0_invept.borrow().as_slice(),
                            &[
                                (
                                    InveptType::SingleContext,
                                    InveptDescriptor::new(hv_cr3.raw())
                                ),
                                (
                                    InveptType::SingleContext,
                                    InveptDescriptor::new(shadow_cr3.raw())
                                ),
                            ]
                        );
                        assert_eq!(vcpu::get(0).flush_epoch_acked.load(Ordering::Acquire), 1);
                        assert!(!vcpu::get(0).flush_needed.load(Ordering::Acquire));
                        assert!(vcpu::get(1).flush_needed.load(Ordering::Acquire));
                        assert!(vcpu::get(2).flush_needed.load(Ordering::Acquire));

                        // 2. Peer vCPU 1 receives its broadcast NMI and flushes both roots locally.
                        let mut vcpu1_invept: Vec<(InveptType, InveptDescriptor)> = Vec::new();
                        assert!(cache::handle_vcpu_with(vcpu::get(1), || {
                            Intel::flush_slat_both_with(hv_cr3, shadow_cr3, |ty, desc| {
                                vcpu1_invept.push((ty, *desc));
                            });
                        }));
                        assert_eq!(
                            vcpu1_invept,
                            [
                                (
                                    InveptType::SingleContext,
                                    InveptDescriptor::new(hv_cr3.raw())
                                ),
                                (
                                    InveptType::SingleContext,
                                    InveptDescriptor::new(shadow_cr3.raw())
                                ),
                            ]
                        );
                        assert!(!vcpu::get(1).flush_needed.load(Ordering::Acquire));
                        assert_eq!(vcpu::get(1).flush_epoch_acked.load(Ordering::Acquire), 1);

                        // 3. Peer vCPU 2 races BEFORE its NMI arrives with a stale local NX entry
                        //    for `neighbor_gpa` in `SHADOW`:
                        //    - `HYPERV -> SHADOW` on `hooked_gpa` issues ZERO INVEPT.
                        //    - Execute fault on `neighbor_gpa` returns `AlreadyExecutable`.
                        //    - vCPU 2 invalidates local `SHADOW` (`SingleContext(shadow_cr3)` ONLY),
                        //      stays in `SHADOW` (ZERO ping-pong back to `HYPERV`), does NOT
                        //      broadcast another NMI, and does NOT clear its pending `flush_needed`
                        //      or falsely ack epoch 1.
                        let vcpu2_active = Cell::new(hv_cr3);
                        let vcpu2_invept: RefCell<Vec<(InveptType, InveptDescriptor)>> =
                            RefCell::new(Vec::new());

                        let vcpu2_entered = handle_with(
                            &HOOKS,
                            || SlatViolation {
                                gpa: hooked_gpa | 0xFF1,
                                access: PagePerm::EXECUTE,
                                caused_by_translation: true,
                            },
                            || vcpu2_active.get(),
                            || hv_cr3,
                            || shadow_cr3,
                            || panic!("HYPERV entry must not read RIP"),
                            || panic!("HYPERV entry must not read curr vcpu"),
                            || panic!("HYPERV entry must not read flush epoch"),
                            |_, _, _| panic!("HYPERV entry must not run page_split"),
                            |cr3| vcpu2_active.set(cr3),
                            || {
                                Intel::flush_slat_on_root_switch_with(|ty, desc| {
                                    vcpu2_invept.borrow_mut().push((ty, *desc));
                                });
                            },
                            |_| panic!("HYPERV -> SHADOW must not call flush_single"),
                            || panic!("HYPERV -> SHADOW must not call flush_all"),
                        );
                        assert!(vcpu2_entered);
                        assert_eq!(vcpu2_active.get(), shadow_cr3);
                        assert!(vcpu2_invept.borrow().is_empty());

                        let vcpu2_stale = handle_with(
                            &HOOKS,
                            || SlatViolation {
                                gpa: neighbor_gpa | 0x10,
                                access: PagePerm::EXECUTE,
                                caused_by_translation: true,
                            },
                            || vcpu2_active.get(),
                            || hv_cr3,
                            || shadow_cr3,
                            || rip_page_va | 0xFF1,
                            || Some(vcpu::get(2)),
                            cache::current_epoch,
                            |page_gpa, rip, state| {
                                // SAFETY: Valid synthetic tables inside `ram`.
                                page_split::handle_page_split_with_shadow(
                                    shadow_cr3,
                                    page_gpa,
                                    rip,
                                    state,
                                    || guest_cr3,
                                )
                            },
                            |cr3| vcpu2_active.set(cr3),
                            || panic!("stale AlreadyExecutable must not fall back to HYPERV"),
                            |root| {
                                assert!(is_unlocked(&HOOKS));
                                Intel::flush_slat_single_with(root, |ty, desc| {
                                    vcpu2_invept.borrow_mut().push((ty, *desc));
                                });
                            },
                            || panic!("AlreadyExecutable must not broadcast flush_all"),
                        );
                        assert!(vcpu2_stale);
                        assert_eq!(vcpu2_active.get(), shadow_cr3);
                        assert_eq!(
                            vcpu2_invept.borrow().as_slice(),
                            &[(
                                InveptType::SingleContext,
                                InveptDescriptor::new(shadow_cr3.raw())
                            )]
                        );
                        // Single-root `SHADOW` retry must NEVER clear `flush_needed` or advance
                        // `flush_epoch_acked` (HYPERV has not been flushed on vCPU 2 yet).
                        assert!(vcpu::get(2).flush_needed.load(Ordering::Acquire));
                        assert_eq!(vcpu::get(2).flush_epoch_acked.load(Ordering::Acquire), 0);
                        assert_eq!(cache::current_epoch(), 1);
                        assert_eq!(cache::min_acked_epoch(), 0);

                        // 4. vCPU 2 finally services its NMI, completing epoch 1 across all vCPUs.
                        assert!(cache::handle_vcpu_with(vcpu::get(2), || {}));
                        assert!(!vcpu::get(2).flush_needed.load(Ordering::Acquire));
                        assert_eq!(vcpu::get(2).flush_epoch_acked.load(Ordering::Acquire), 1);
                        assert_eq!(cache::min_acked_epoch(), 1);
                    });
                }
            };

            // SAFETY: Serialized single-threaded test; `apic_page` outlives `with_xapic_mmio` and
            // `read_reg` runs strictly after `with_xapic_mmio` exits.
            unsafe {
                with_xapic_mmio(&apic_page, run_mmio);
            }

            // Confirm the exact `AllButSelf` NMI command landed in the synthetic xAPIC ICR.
            assert_eq!(apic_page.read_reg(icr_high_off), 0x0000_0000);
            assert_eq!(apic_page.read_reg(icr_low_off), 0x000C_4400);
        };

        // SAFETY: Serialized single-threaded fixture with clean entry; no `&'static Vcpu` escapes.
        unsafe {
            with_vcpu_heap(run);
        }
    }

    #[test]
    fn already_executable_bounded_retry_prevents_infinite_loop_and_preserves_fallbacks() {
        let hv_cr3 = Cr3(0x0000_0001_0010_001E);
        let shadow_cr3 = Cr3(0x0000_0001_0020_001E);
        let hooked_gpa = 0x0000_0000_0040_5000u64;
        let neighbor_gpa_1 = 0x0000_0000_0040_6000u64;
        let neighbor_gpa_2 = 0x0000_0000_0040_7000u64;
        let rip_1 = 0xFFFF_F800_1234_0FF1u64;
        let rip_2 = 0xFFFF_F800_1234_0FF5u64;

        // SAFETY: Serialized single-threaded fixture with exclusive access to global `HOOKS` and
        // allocators; all state resets cleanly before teardown.
        unsafe {
            with_violation_arena(16, |_base, _reserved| {
                {
                    let mut state = HOOKS.write();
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
                }

                let vcpu_b = Vcpu::new();
                let vcpu_c = Vcpu::new();

                let drive_already_exec = |cpu: Option<&Vcpu>, rip: u64, gpa: u64, epoch: u64| {
                    let mut switched_to = None;
                    let mut flushed_root_switch = false;
                    let mut flushed_single = None;
                    let mut flushed_all = false;
                    let handled = handle_with(
                        &HOOKS,
                        || SlatViolation {
                            gpa: gpa | 0x34,
                            access: PagePerm::EXECUTE,
                            caused_by_translation: true,
                        },
                        || shadow_cr3,
                        || hv_cr3,
                        || shadow_cr3,
                        || rip,
                        || cpu,
                        || epoch,
                        |_, _, _| PageSplitOutcome::AlreadyExecutable,
                        |cr3| {
                            assert!(is_unlocked(&HOOKS));
                            switched_to = Some(cr3);
                        },
                        || {
                            assert!(is_unlocked(&HOOKS));
                            flushed_root_switch = true;
                        },
                        |root| {
                            assert!(is_unlocked(&HOOKS));
                            flushed_single = Some(root);
                        },
                        || {
                            flushed_all = true;
                        },
                    );
                    assert!(handled);
                    assert!(!flushed_all);
                    (switched_to, flushed_root_switch, flushed_single)
                };

                // 1. First `AlreadyExecutable` on vCPU B for `(rip_1, neighbor_gpa_1, epoch=5)`:
                //    flushes local `SHADOW` and stays in `SHADOW` (no HYPERV ping-pong).
                assert_eq!(
                    drive_already_exec(Some(&vcpu_b), rip_1, neighbor_gpa_1, 5),
                    (None, false, Some(shadow_cr3))
                );

                // 2. Repeated `AlreadyExecutable` on the same `(vcpu_b, rip_1, neighbor_gpa_1, 5)`
                //    stays saturated and falls back to `HYPERV` on EVERY repeat (no oscillation).
                for _ in 0..4 {
                    assert_eq!(
                        drive_already_exec(Some(&vcpu_b), rip_1, neighbor_gpa_1, 5),
                        (Some(hv_cr3), true, None)
                    );
                }

                // 3. An intervening `HYPERV -> SHADOW` bounce on `hooked_gpa` does NOT clear
                //    `vcpu_b`'s saturated retry guard, preventing `HYPERV <-> SHADOW` retry
                //    oscillation on a persistent unrelated EPT violation.
                let mut bounced_to = None;
                let mut bounced_flushed = false;
                let entered = handle_with(
                    &HOOKS,
                    || SlatViolation {
                        gpa: hooked_gpa | 0xFF1,
                        access: PagePerm::EXECUTE,
                        caused_by_translation: true,
                    },
                    || hv_cr3,
                    || hv_cr3,
                    || shadow_cr3,
                    || panic!("HYPERV branch must not read RIP"),
                    || panic!("HYPERV branch must not read curr vcpu"),
                    || panic!("HYPERV branch must not read flush epoch"),
                    |_, _, _| panic!("HYPERV branch must not run page_split"),
                    |cr3| bounced_to = Some(cr3),
                    || bounced_flushed = true,
                    |_| panic!("HYPERV -> SHADOW must not call flush_single"),
                    || panic!("HYPERV -> SHADOW must not call flush_all"),
                );
                assert!(entered);
                assert_eq!(bounced_to, Some(shadow_cr3));
                assert!(bounced_flushed);
                assert_eq!(
                    drive_already_exec(Some(&vcpu_b), rip_1, neighbor_gpa_1, 5),
                    (Some(hv_cr3), true, None)
                );

                // 4. Independent peer vCPU C gets its own single retry on the exact same tuple,
                //    then falls back on repeat.
                assert_eq!(
                    drive_already_exec(Some(&vcpu_c), rip_1, neighbor_gpa_1, 5),
                    (None, false, Some(shadow_cr3))
                );
                assert_eq!(
                    drive_already_exec(Some(&vcpu_c), rip_1, neighbor_gpa_1, 5),
                    (Some(hv_cr3), true, None)
                );

                // 5. Different RIP, different GPA, or newer global shootdown epoch on vCPU B each
                //    grant a fresh single local-flush retry before falling back.
                assert_eq!(
                    drive_already_exec(Some(&vcpu_b), rip_2, neighbor_gpa_1, 5),
                    (None, false, Some(shadow_cr3))
                );
                assert_eq!(
                    drive_already_exec(Some(&vcpu_b), rip_2, neighbor_gpa_1, 5),
                    (Some(hv_cr3), true, None)
                );

                assert_eq!(
                    drive_already_exec(Some(&vcpu_b), rip_2, neighbor_gpa_2, 5),
                    (None, false, Some(shadow_cr3))
                );
                assert_eq!(
                    drive_already_exec(Some(&vcpu_b), rip_2, neighbor_gpa_2, 5),
                    (Some(hv_cr3), true, None)
                );

                assert_eq!(
                    drive_already_exec(Some(&vcpu_b), rip_2, neighbor_gpa_2, 6),
                    (None, false, Some(shadow_cr3))
                );
                assert_eq!(
                    drive_already_exec(Some(&vcpu_b), rip_2, neighbor_gpa_2, 6),
                    (Some(hv_cr3), true, None)
                );

                // 6. `NewlyGranted` on vCPU B broadcasts `flush_all`, stays in `SHADOW`, and
                //    clears `vcpu_b`'s retry state so a subsequent `AlreadyExecutable` gets a
                //    fresh single retry even at the same epoch.
                let mut did_flush_all = false;
                let handled_grant = handle_with(
                    &HOOKS,
                    || SlatViolation {
                        gpa: neighbor_gpa_2 | 0x34,
                        access: PagePerm::EXECUTE,
                        caused_by_translation: true,
                    },
                    || shadow_cr3,
                    || hv_cr3,
                    || shadow_cr3,
                    || rip_2,
                    || Some(&vcpu_b),
                    || 6,
                    |_, _, _| PageSplitOutcome::NewlyGranted,
                    |_| panic!("NewlyGranted must not switch to HYPERV"),
                    || panic!("NewlyGranted must not call flush_on_root_switch"),
                    |_| panic!("NewlyGranted must not call flush_single"),
                    || {
                        assert!(is_unlocked(&HOOKS));
                        did_flush_all = true;
                    },
                );
                assert!(handled_grant);
                assert!(did_flush_all);
                assert_eq!(
                    drive_already_exec(Some(&vcpu_b), rip_2, neighbor_gpa_2, 6),
                    (None, false, Some(shadow_cr3))
                );
                assert_eq!(
                    drive_already_exec(Some(&vcpu_b), rip_2, neighbor_gpa_2, 6),
                    (Some(hv_cr3), true, None)
                );

                // 7. Missing per-vCPU tracker (`None`) fails closed to `HYPERV` immediately on
                //    `AlreadyExecutable` without local retry or unbounded loop risk.
                assert_eq!(
                    drive_already_exec(None, rip_1, neighbor_gpa_1, 99),
                    (Some(hv_cr3), true, None)
                );

                // 8. `NothingToDo` fallback path remains completely unchanged and never touches
                //    per-vCPU retry state, epoch, `flush_single`, or `flush_all`.
                let mut nothing_switched = None;
                let mut nothing_flushed_switch = false;
                let handled_nothing = handle_with(
                    &HOOKS,
                    || SlatViolation {
                        gpa: neighbor_gpa_1 | 0x34,
                        access: PagePerm::EXECUTE,
                        caused_by_translation: true,
                    },
                    || shadow_cr3,
                    || hv_cr3,
                    || shadow_cr3,
                    || rip_1,
                    || panic!("NothingToDo must not read curr vcpu"),
                    || panic!("NothingToDo must not read flush epoch"),
                    |_, _, _| PageSplitOutcome::NothingToDo,
                    |cr3| nothing_switched = Some(cr3),
                    || nothing_flushed_switch = true,
                    |_| panic!("NothingToDo must not call flush_single"),
                    || panic!("NothingToDo must not call flush_all"),
                );
                assert!(handled_nothing);
                assert_eq!(nothing_switched, Some(hv_cr3));
                assert!(nothing_flushed_switch);
            });
        }
    }
}
