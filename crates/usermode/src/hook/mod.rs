//! Kernel hook encoding, relocation, shadow pages, stub arena, and owned hook manager.
//!
//! Reference source: `reference-hyper-reV/usermode/src/hook/`.
//!
//! Enforces `docs/PORTING.md` §5 #2, #16, and #67:
//! - Zero global `static` owners with `Drop`; [`HookManager`] and [`HookArena`] are owned
//!   by `AppState` with `hooks` declared before `arena`.
//! - Stub layout matches `hook.cpp:31-55`: `pre` -> optional `monitor` -> relocated
//!   `orig_bytes` -> `post` -> absolute jump back to `target_va + consumed`.
//! - [`HookManager`] keys shared 4 KiB [`Shadow`] pages by page-aligned target GPA with a
//!   reference count so multiple non-overlapping hooks on the same 4 KiB page compose into one
//!   shadow page (invoking Ring -1 `hook_add` once on first install and `hook_remove` once when
//!   the last hook on that page is removed).
//! - Live `SHADOW` backing pages reside exclusively in Ring -1's hidden heap (`BootInfo::heap_range`),
//!   never in usermode `VirtualAlloc` memory. Usermode keeps a local 4 KiB working image per
//!   active [`Shadow`] strictly for offline multi-hook composition; `HookAdd`, `HookSwap`, and
//!   `HookSwapPair` pass a transient pre-faulted, `VirtualLock`ed staging buffer VA + length
//!   (`4096`), Ring -1 copies the image into a Ring -1 hidden-heap page, and usermode frees the
//!   transient staging buffer immediately after the hypercall returns. Superseded and removed
//!   Ring -1 shadow pages are reclaimed strictly through Ring -1's epoch-acknowledged deferred
//!   queue after SLAT shootdown — usermode never calls `VirtualFree` on a live shadow backing.
//! - [`HookArena`] publishes each newly assembled trampoline stub into Ring -1's hidden-heap
//!   `Pad` shadow page via [`HookArena::alloc_and_publish`] (`HcType::HookSwap`) strictly before
//!   [`HookManager`] redirects any target page to `stub_va`.
//! - **Cross-page hooks (`target` + `overflow`):**
//!   - When both pages are already shadowed, both replacement pages are prepared offline and
//!     published together in a single `HcType::HookSwapPair` call (one `HOOKS.write()` lock,
//!     all-or-nothing validation, one `cache::flush_all()` shootdown).
//!   - When neither page is shadowed (install) or both drop to refcount zero (remove), the
//!     existing `HookAdd`/`HookRemove` fast path runs with zero copy-on-write swaps.
//!   - When one page is shared and the other is fresh (install) or departing (remove), the shared
//!     page is prepared offline up front (install) or swapped first (remove) so every failure path
//!     rolls back cleanly without mutating any live shadow page, serialized across the existing
//!     `HookAdd`/`HookRemove` + `HookSwap` boundary.
//!   - Residual hardware boundary: x86-64 hardware does not provide a single-instruction cross-page
//!     atomic PTE+TLB switch across peer vCPUs without stop-the-world vCPU quiescing, and mixed
//!     shared/unshared cross-page transitions span two hypercalls.
//! - [`HookManager::remove`] detaches the hook's target and optional overflow patches strictly
//!   BEFORE returning the stub slot to [`HookArena`]; if a shared-page `HookSwap`/`HookSwapPair`
//!   fails, `remove` fails closed without modifying `records`, live shadow pages, or freeing the
//!   trampoline slot.

pub mod arena;
pub mod encode;
pub mod orig_bytes;
pub mod shadow;

pub use arena::{HookArena, Slot};
pub use shadow::Shadow;

use std::collections::HashMap;

use crate::arch;
use crate::sys::kernel::KernelState;

const PAGE_SIZE_USIZE: usize = arch::PAGE_SIZE as usize;
const PAGE_ALIGN_MASK_U64: u64 = !(arch::PAGE_SIZE - 1);

const _: () = {
    assert!(core::mem::size_of::<usize>() == 8);
    assert!(PAGE_SIZE_USIZE == 4096);
    assert!(PAGE_ALIGN_MASK_U64 == 0xFFFF_FFFF_FFFF_F000);
};

#[inline]
const fn page_align_gpa(gpa: u64) -> u64 {
    gpa & PAGE_ALIGN_MASK_U64
}

/// Single-page patch slice owned by an active [`HookRecord`] on a shared 4 KiB shadow page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PagePatch {
    /// Page-aligned target guest physical address identifying the shared [`Shadow`] page.
    pub page_gpa: u64,
    /// Byte offset within the 4 KiB page (`0..PAGE_SIZE`).
    pub offset: usize,
    /// Number of patched bytes on this page (`1..=ABS_JMP_SIZE`).
    pub len: usize,
    /// Unmodified original bytes captured before applying this patch (`orig_bytes[..len]` valid).
    orig_bytes: [u8; encode::ABS_JMP_SIZE],
}

impl PagePatch {
    /// Returns the exact unmodified original bytes displaced by this patch slice.
    #[inline]
    pub fn orig_bytes(&self) -> &[u8] {
        &self.orig_bytes[..self.len]
    }
}

/// Active inline hook record describing its primary target page patch, optional cross-page
/// overflow page patch, and stub allocation metadata inside [`HookArena`].
///
/// Backing [`Shadow`] pages are owned by [`HookManager`] keyed by page-aligned GPA with a
/// reference count so multiple hooks residing on the same 4 KiB page share one shadow page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookRecord {
    pub target: PagePatch,
    pub overflow: Option<PagePatch>,
    pub stub_va: usize,
    pub stub_size: usize,
}

/// Reference-counted 4 KiB SLAT [`Shadow`] page shared by all active hooks on one page GPA.
#[derive(Debug)]
struct SharedShadow {
    shadow: Shadow,
    refcount: usize,
    /// Disjoint active `(offset, len)` patch ranges currently written into `shadow`.
    patches: Vec<(usize, usize)>,
}

impl SharedShadow {
    #[inline]
    fn overlaps(&self, off: usize, len: usize) -> bool {
        let end = off + len;
        self.patches
            .iter()
            .any(|&(p_off, p_len)| off < p_off + p_len && p_off < end)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StubBuildError {
    MissingBootKey,
    SizeOverflow,
}

impl StubBuildError {
    #[inline]
    const fn log_message(self) -> &'static str {
        match self {
            Self::MissingBootKey => "hook::install: monitor hook requires an active boot key",
            Self::SizeOverflow => "hook::install: stub size overflow",
        }
    }
}

#[inline]
const fn checked_stub_size(
    pre_len: usize,
    orig_len: usize,
    post_len: usize,
    monitor: bool,
) -> Option<usize> {
    let monitor_len = if monitor {
        encode::MONITOR_STUB_SIZE
    } else {
        0
    };
    let Some(n) = pre_len.checked_add(monitor_len) else {
        return None;
    };
    let Some(n) = n.checked_add(orig_len) else {
        return None;
    };
    let Some(n) = n.checked_add(post_len) else {
        return None;
    };
    n.checked_add(encode::ABS_JMP_SIZE)
}

/// Assembles the trampoline stub bytes matching `hook.cpp:31-55`:
/// `pre` + optional `monitor` + relocated `orig_bytes` + `post` + `abs_jmp(return_va)`.
fn collect_stub_bytes(
    pre: &[u8],
    orig_bytes: &[u8],
    post: &[u8],
    return_va: usize,
    monitor: bool,
) -> Result<Vec<u8>, StubBuildError> {
    let total = checked_stub_size(pre.len(), orig_bytes.len(), post.len(), monitor)
        .ok_or(StubBuildError::SizeOverflow)?;

    let monitor_key = if monitor {
        Some(crate::hypercall::active_key().ok_or(StubBuildError::MissingBootKey)?)
    } else {
        None
    };

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(pre);
    if let Some(key) = monitor_key {
        out.extend_from_slice(&encode::encode_monitor_stub(key));
    }
    out.extend_from_slice(orig_bytes);
    out.extend_from_slice(post);
    out.extend_from_slice(&encode::encode_abs_jmp(return_va));
    Ok(out)
}

/// Owned manager of all installed inline kernel SLAT hooks and their GPA-keyed shared shadow
/// pages.
///
/// Replaces the reference file-static `hook::list` so deterministic `Drop` runs before
/// [`HookArena`] teardown (`PORTING.md` §5 #2 & #16).
#[derive(Debug, Default)]
pub struct HookManager {
    records: HashMap<usize, HookRecord>,
    shadows: HashMap<u64, SharedShadow>,
}

impl HookManager {
    /// Creates an empty [`HookManager`].
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if `target_va` currently has an installed hook.
    #[inline]
    pub fn is_hooked(&self, target_va: usize) -> bool {
        self.records.contains_key(&target_va)
    }

    /// Returns the number of currently active hooks.
    #[inline]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Returns `true` when no hooks are installed.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Returns a read-only reference to the [`HookRecord`] installed at `target_va`, if any.
    #[inline]
    pub fn get(&self, target_va: usize) -> Option<&HookRecord> {
        self.records.get(&target_va)
    }

    /// Returns the number of currently active shared 4 KiB [`Shadow`] pages.
    #[inline]
    pub fn shadow_page_count(&self) -> usize {
        self.shadows.len()
    }

    /// Returns the active patch reference count for `page_gpa` (4 KiB page-aligned), or `0` if
    /// no shadow page is installed for that GPA.
    #[inline]
    pub fn shadow_refcount(&self, page_gpa: u64) -> usize {
        self.shadows
            .get(&page_align_gpa(page_gpa))
            .map_or(0, |s| s.refcount)
    }

    /// Returns a read-only reference to the shared [`Shadow`] page installed for `page_gpa`
    /// (4 KiB page-aligned), if any.
    #[inline]
    pub fn shadow(&self, page_gpa: u64) -> Option<&Shadow> {
        self.shadows
            .get(&page_align_gpa(page_gpa))
            .map(|s| &s.shadow)
    }

    /// Installs an inline SLAT shadow hook at `target_va`, placing the trampoline stub into
    /// `arena` and patching the target entry page(s) under `kernel.kernel_cr3`.
    ///
    /// Multiple non-overlapping hooks on the same 4 KiB physical page share one [`Shadow`] page:
    /// Ring -1 `hook_add` runs only when the first hook on that page GPA is installed.
    ///
    /// # Safety
    /// - Compatible `hyperv-attachment` must be active in Ring -1.
    /// - `kernel.kernel_cr3` must reflect valid, live guest kernel mappings for `target_va`.
    /// - `pre` and `post` must contain valid x86-64 machine code safe to execute in kernel
    ///   context at `target_va`.
    pub unsafe fn install(
        &mut self,
        arena: &mut HookArena,
        kernel: &KernelState,
        target_va: usize,
        pre: &[u8],
        post: &[u8],
        monitor: bool,
    ) -> bool {
        let kernel_cr3 = kernel.kernel_cr3;
        self.install_with(
            arena,
            target_va,
            pre,
            post,
            monitor,
            |va, out| {
                // SAFETY: Forwarded to `HookManager::install` caller contract.
                unsafe { kernel.read_bytes_curr(va, out) }
            },
            |page_va| {
                // SAFETY: Forwarded to `HookManager::install` caller contract.
                unsafe { crate::hypercall::translate_va(kernel_cr3, page_va) }
            },
            |page_va, page_gpa, off, patch| {
                // SAFETY: Forwarded to `HookManager::install` caller contract.
                unsafe { Shadow::create_for_gpa(kernel_cr3, page_va, page_gpa, off, patch) }
            },
        )
    }

    /// Injectable hook-installation core shared by [`HookManager::install`] and host/Miri tests.
    ///
    /// Rolls back cleanly on every failure path: frees any allocated `arena` slot and detaches
    /// any partially attached page-0 patch (restoring bytes on a shared shadow or dropping a newly
    /// created [`Shadow`]) before returning `false`.
    #[allow(clippy::too_many_arguments)]
    pub fn install_with<ReadMem, TranslatePage, CreateShadow>(
        &mut self,
        arena: &mut HookArena,
        target_va: usize,
        pre: &[u8],
        post: &[u8],
        monitor: bool,
        mut read_mem: ReadMem,
        mut translate_page: TranslatePage,
        mut create_shadow: CreateShadow,
    ) -> bool
    where
        ReadMem: FnMut(u64, &mut [u8]) -> bool,
        TranslatePage: FnMut(u64) -> u64,
        CreateShadow: FnMut(u64, u64, usize, &[u8]) -> Option<Shadow>,
    {
        if self.records.contains_key(&target_va) {
            crate::log_err!("hook::install: already hooked");
            return false;
        }

        let mut fallback_orig = [0u8; encode::ABS_JMP_SIZE];
        let Some(orig) = orig_bytes::collect_orig_bytes(target_va, encode::ABS_JMP_SIZE, |va, out| {
            let ok = read_mem(va, out);
            if ok && va == target_va as u64 && out.len() >= encode::ABS_JMP_SIZE {
                fallback_orig.copy_from_slice(&out[..encode::ABS_JMP_SIZE]);
            }
            ok
        }) else {
            return false;
        };

        let Some(return_va) = target_va.checked_add(orig.consumed) else {
            crate::log_err!("hook::install: return VA overflow");
            return false;
        };

        let stub = match collect_stub_bytes(pre, &orig.bytes, post, return_va, monitor) {
            Ok(stub) => stub,
            Err(err) => {
                crate::log_err!("{}", err.log_message());
                return false;
            }
        };
        let stub_size = stub.len();

        // Relocated original bytes sit immediately after `pre` and the optional monitor stub
        // (`hook.cpp:122-123`). Publish the assembled stub into Ring -1's hidden-heap `Pad` page
        // via `HookSwap` strictly before redirecting target code to `stub_va`.
        let orig_off = pre.len() + if monitor { encode::MONITOR_STUB_SIZE } else { 0 };
        let Some(stub_va) = arena.alloc_and_publish(stub_size, |stub_va, dst| {
            dst.copy_from_slice(&stub);
            orig_bytes::resolve_fixups(dst, orig_off, &orig.fixups, stub_va)
        }) else {
            return false;
        };

        let (target, overflow) = match self.redirect_entry(
            target_va,
            stub_va,
            &fallback_orig,
            &mut translate_page,
            &mut create_shadow,
        ) {
            Ok(pair) => pair,
            Err(was_published) => {
                if was_published {
                    arena.free(stub_va, stub_size);
                } else {
                    arena.free_unpublished(stub_va, stub_size);
                }
                return false;
            }
        };

        self.records.insert(
            target_va,
            HookRecord {
                target,
                overflow,
                stub_va,
                stub_size,
            },
        );
        true
    }

    /// Removes the hook installed at `target_va`, detaching its target and optional overflow
    /// patches (restoring bytes on shared pages or unhook+freeing any shadow whose refcount
    /// reaches zero) strictly BEFORE freeing its stub slot in `arena`
    /// (`PORTING.md` §5 #2, #16, and #67).
    pub fn remove(&mut self, arena: &mut HookArena, target_va: usize) -> bool {
        self.remove_with(arena, target_va, |arena, stub_va, stub_size| {
            arena.free(stub_va, stub_size);
        })
    }

    /// Injectable hook-removal core verifying that target and overflow page patches are detached
    /// (via offline `HookSwap`/`HookSwapPair` when siblings remain, or by dropping any
    /// zero-refcount [`Shadow`] via `HookRemove` without `VirtualFree`ing live Ring -1 backing)
    /// strictly BEFORE `free_slot` returns the trampoline slot to `arena`.
    ///
    /// Transactional on shared-page swap failure: if preparing or publishing a replacement shadow
    /// page fails, leaves `self.records`, all live shadow pages, and `arena` untouched and returns
    /// `false` so no live jump can target a freed trampoline stub.
    pub fn remove_with<F>(
        &mut self,
        arena: &mut HookArena,
        target_va: usize,
        free_slot: F,
    ) -> bool
    where
        F: FnOnce(&mut HookArena, usize, usize),
    {
        let Some(rec) = self.records.get(&target_va).cloned() else {
            crate::log_err!("hook::remove: not hooked");
            return false;
        };

        let target_survives = self
            .shadows
            .get(&rec.target.page_gpa)
            .is_some_and(|s| s.refcount > 1);
        let overflow_survives = rec.overflow.is_some_and(|ov| {
            self.shadows
                .get(&ov.page_gpa)
                .is_some_and(|s| s.refcount > 1)
        });

        match (rec.overflow, target_survives, overflow_survives) {
            // Single-page fast path: last hook on page -> HookRemove before VirtualFree.
            (None, false, _) => {
                let _ = self.shadows.remove(&rec.target.page_gpa);
            }

            // Single-page shared path: sibling(s) remain -> offline restore + HookSwap.
            (None, true, _) => {
                if !self.detach_shared_page_single(rec.target) {
                    return false;
                }
            }

            // Cross-page fast path: both pages reach refcount 0 -> drop target then overflow.
            (Some(overflow), false, false) => {
                let _ = self.shadows.remove(&rec.target.page_gpa);
                let _ = self.shadows.remove(&overflow.page_gpa);
            }

            // Cross-page shared path: BOTH pages retain sibling hooks -> offline restore both
            // and publish together in one `HcType::HookSwapPair` call before freeing old pages.
            (Some(overflow), true, true) => {
                if !self.detach_shared_page_pair(rec.target, overflow) {
                    return false;
                }
            }

            // Cross-page mixed paths: perform the fallible `HookSwap` on the surviving shared
            // page FIRST (so any swap failure leaves both pages and `records` completely intact),
            // then drop the departing page (`HookRemove` -> `VirtualFree`).
            (Some(overflow), true, false) => {
                if !self.detach_shared_page_single(rec.target) {
                    return false;
                }
                let _ = self.shadows.remove(&overflow.page_gpa);
            }
            (Some(overflow), false, true) => {
                if !self.detach_shared_page_single(overflow) {
                    return false;
                }
                let _ = self.shadows.remove(&rec.target.page_gpa);
            }
        }

        let _ = self.records.remove(&target_va);
        free_slot(arena, rec.stub_va, rec.stub_size);
        true
    }

    /// Translates and pre-validates target (and optional overflow) pages, then attaches the
    /// 14-byte entry jump via Ring -1 hidden-heap shadow pages.
    ///
    /// - Single-hook fast path (unshadowed page(s)) uses `create_shadow` (`HookAdd`).
    /// - Single-page shared update composes offline into a transient staging buffer, publishes via
    ///   `HcType::HookSwap`, updates the local working image, and frees the transient staging page.
    /// - Cross-page dual-shared update prepares both candidate images into transient staging
    ///   buffers offline and commits both via a single `HcType::HookSwapPair`.
    /// - Cross-page mixed update prepares the shared page offline FIRST, then creates the fresh
    ///   shadow (`HookAdd`), then commits `HookSwap` (rolling back the fresh shadow via
    ///   `HookRemove` if `HookSwap` fails).
    ///
    /// On failure, returns `Err(true)` if any shadow page had transiently published `stub_va`
    /// (requiring [`HookArena`] quarantine) or `Err(false)` if failure occurred strictly before
    /// `stub_va` became visible in any live shadow page.
    fn redirect_entry<TranslatePage, CreateShadow>(
        &mut self,
        target_va: usize,
        stub_va: usize,
        fallback_orig: &[u8; encode::ABS_JMP_SIZE],
        translate_page: &mut TranslatePage,
        create_shadow: &mut CreateShadow,
    ) -> Result<(PagePatch, Option<PagePatch>), bool>
    where
        TranslatePage: FnMut(u64) -> u64,
        CreateShadow: FnMut(u64, u64, usize, &[u8]) -> Option<Shadow>,
    {
        let entry = encode::encode_abs_jmp(stub_va);
        let page0_va = arch::page_base(target_va);
        let off0 = target_va & (PAGE_SIZE_USIZE - 1);
        let len0 = entry.len().min(PAGE_SIZE_USIZE - off0);

        let overflow_span = if len0 < entry.len() {
            let Some(page1_va) = page0_va.checked_add(PAGE_SIZE_USIZE) else {
                return Err(false);
            };
            Some((page1_va, 0usize, entry.len() - len0))
        } else {
            None
        };

        let page0_gpa = page_align_gpa(translate_page(page0_va as u64));
        if page0_gpa == 0 {
            crate::log_err!("hook: failed to translate target page {:#x}", page0_va);
            return Err(false);
        }
        if !self.can_attach_to_existing(page0_va as u64, page0_gpa, off0, len0) {
            return Err(false);
        }

        let overflow_info = if let Some((page1_va, off1, len1)) = overflow_span {
            let gpa1 = page_align_gpa(translate_page(page1_va as u64));
            if gpa1 == 0 {
                crate::log_err!("hook: failed to translate overflow page {:#x}", page1_va);
                return Err(false);
            }
            if gpa1 == page0_gpa {
                crate::log_err!(
                    "hook: cross-page target {:#x} and overflow {:#x} alias same GPA {:#x}",
                    page0_va,
                    page1_va,
                    page0_gpa
                );
                return Err(false);
            }
            if !self.can_attach_to_existing(page1_va as u64, gpa1, off1, len1) {
                return Err(false);
            }
            Some((page1_va as u64, gpa1, off1, len1))
        } else {
            None
        };

        let p0_shared = self.shadows.contains_key(&page0_gpa);
        let p1_shared = overflow_info.is_some_and(|(_, g1, _, _)| self.shadows.contains_key(&g1));

        match (overflow_info, p0_shared, p1_shared) {
            // Case 1: Single-page, unshadowed (single-hook fast path).
            (None, false, _) => {
                let (shadow, patch) = Self::create_fresh_page_shadow(
                    page0_va as u64,
                    page0_gpa,
                    off0,
                    &entry[..len0],
                    &fallback_orig[..len0],
                    create_shadow,
                )?;
                self.shadows.insert(
                    page0_gpa,
                    SharedShadow {
                        shadow,
                        refcount: 1,
                        patches: vec![(off0, len0)],
                    },
                );
                Ok((patch, None))
            }

            // Case 2: Single-page, already shadowed (offline copy + HookSwap -> VirtualFree old).
            (None, true, _) => {
                let patch = self
                    .attach_shared_page_single(page0_gpa, off0, &entry[..len0])
                    .ok_or(false)?;
                Ok((patch, None))
            }

            // Case 3: Cross-page, neither shadowed (existing fast path with page-0 rollback).
            (Some((page1_va, page1_gpa, off1, len1)), false, false) => {
                let (shadow0, patch0) = Self::create_fresh_page_shadow(
                    page0_va as u64,
                    page0_gpa,
                    off0,
                    &entry[..len0],
                    &fallback_orig[..len0],
                    create_shadow,
                )?;
                let (shadow1, patch1) = match Self::create_fresh_page_shadow(
                    page1_va,
                    page1_gpa,
                    off1,
                    &entry[len0..len0 + len1],
                    &fallback_orig[len0..len0 + len1],
                    create_shadow,
                ) {
                    Ok(pair) => pair,
                    Err(_) => {
                        // Drop `shadow0`: calls `hook_remove(page0_gpa)` before `VirtualFree`.
                        drop(shadow0);
                        return Err(true);
                    }
                };
                self.shadows.insert(
                    page0_gpa,
                    SharedShadow {
                        shadow: shadow0,
                        refcount: 1,
                        patches: vec![(off0, len0)],
                    },
                );
                self.shadows.insert(
                    page1_gpa,
                    SharedShadow {
                        shadow: shadow1,
                        refcount: 1,
                        patches: vec![(off1, len1)],
                    },
                );
                Ok((patch0, Some(patch1)))
            }

            // Case 4: Cross-page, BOTH already shadowed -> offline prepare both + single
            // `HcType::HookSwapPair` -> free both superseded pages strictly after shootdown.
            (Some((_, page1_gpa, off1, len1)), true, true) => {
                let (patch0, patch1) = self
                    .attach_shared_page_pair(
                        page0_gpa,
                        off0,
                        &entry[..len0],
                        page1_gpa,
                        off1,
                        &entry[len0..len0 + len1],
                    )
                    .ok_or(false)?;
                Ok((patch0, Some(patch1)))
            }

            // Case 5a: Cross-page, page 0 shared + page 1 unshadowed.
            // Prepare page 0 offline FIRST, then `create_shadow(page 1)`, then `HookSwap(page 0)`.
            // If `create_shadow(page 1)` fails, page 0 is never touched (`Err(false)`).
            // If `HookSwap(page 0)` fails, drop page 1 (`HookRemove` + `VirtualFree`, `Err(true)`).
            (Some((page1_va, page1_gpa, off1, len1)), true, false) => {
                let (prep0, orig0) = {
                    let shared0 = self.shadows.get(&page0_gpa).ok_or(false)?;
                    if shared0.refcount.checked_add(1).is_none() {
                        return Err(false);
                    }
                    shared0
                        .shadow
                        .prepare_replacement(off0, &entry[..len0])
                        .ok_or(false)?
                };
                let (shadow1, patch1) = Self::create_fresh_page_shadow(
                    page1_va,
                    page1_gpa,
                    off1,
                    &entry[len0..len0 + len1],
                    &fallback_orig[len0..len0 + len1],
                    create_shadow,
                )?;
                let swap_ok = self
                    .shadows
                    .get(&page0_gpa)
                    .is_some_and(|s0| s0.shadow.publish_replacement(&prep0));
                if !swap_ok {
                    crate::log_err!("hook: hook_swap failed for shared target GPA {:#x}", page0_gpa);
                    drop(prep0);
                    drop(shadow1);
                    return Err(true);
                }

                let shared0 = self
                    .shadows
                    .get_mut(&page0_gpa)
                    .expect("shared page0 exists");
                shared0.shadow.commit_prepared(prep0);
                shared0.refcount += 1;
                shared0.patches.push((off0, len0));
                debug_assert_eq!(shared0.refcount, shared0.patches.len());

                self.shadows.insert(
                    page1_gpa,
                    SharedShadow {
                        shadow: shadow1,
                        refcount: 1,
                        patches: vec![(off1, len1)],
                    },
                );

                let patch0 = Self::build_page_patch(page0_gpa, off0, &orig0);
                Ok((patch0, Some(patch1)))
            }

            // Case 5b: Cross-page, page 0 unshadowed + page 1 shared.
            // Prepare page 1 offline FIRST, then `create_shadow(page 0)`, then `HookSwap(page 1)`.
            (Some((_, page1_gpa, off1, len1)), false, true) => {
                let (prep1, orig1) = {
                    let shared1 = self.shadows.get(&page1_gpa).ok_or(false)?;
                    if shared1.refcount.checked_add(1).is_none() {
                        return Err(false);
                    }
                    shared1
                        .shadow
                        .prepare_replacement(off1, &entry[len0..len0 + len1])
                        .ok_or(false)?
                };
                let (shadow0, patch0) = Self::create_fresh_page_shadow(
                    page0_va as u64,
                    page0_gpa,
                    off0,
                    &entry[..len0],
                    &fallback_orig[..len0],
                    create_shadow,
                )?;
                let swap_ok = self
                    .shadows
                    .get(&page1_gpa)
                    .is_some_and(|s1| s1.shadow.publish_replacement(&prep1));
                if !swap_ok {
                    crate::log_err!(
                        "hook: hook_swap failed for shared overflow GPA {:#x}",
                        page1_gpa
                    );
                    drop(prep1);
                    drop(shadow0);
                    return Err(true);
                }

                let shared1 = self
                    .shadows
                    .get_mut(&page1_gpa)
                    .expect("shared page1 exists");
                shared1.shadow.commit_prepared(prep1);
                shared1.refcount += 1;
                shared1.patches.push((off1, len1));
                debug_assert_eq!(shared1.refcount, shared1.patches.len());

                self.shadows.insert(
                    page0_gpa,
                    SharedShadow {
                        shadow: shadow0,
                        refcount: 1,
                        patches: vec![(off0, len0)],
                    },
                );

                let patch1 = Self::build_page_patch(page1_gpa, off1, &orig1);
                Ok((patch0, Some(patch1)))
            }
        }
    }

    /// Pre-checks overlap and backing availability if `page_gpa` already has an active shared
    /// [`Shadow`] page, avoiding partial mutations or unnecessary Ring -1 `hook_add` churn.
    fn can_attach_to_existing(&self, page_va: u64, page_gpa: u64, off: usize, len: usize) -> bool {
        let Some(end) = off.checked_add(len) else {
            crate::log_err!("hook: patch offset overflow on page {:#x}", page_va);
            return false;
        };
        if end > PAGE_SIZE_USIZE {
            crate::log_err!(
                "hook: patch out of bounds on page {:#x} (off={:#x}, len={:#x})",
                page_va,
                off,
                len
            );
            return false;
        }
        let Some(shared) = self.shadows.get(&page_gpa) else {
            return true;
        };
        if shared.overlaps(off, len) {
            crate::log_err!(
                "hook: patch at {:#x}+{:#x}..{:#x} overlaps existing hook on page GPA {:#x}",
                page_va,
                off,
                end,
                page_gpa
            );
            return false;
        }
        let Some(slice) = shared.shadow.as_slice() else {
            crate::log_err!("hook: shared shadow page {:#x} is not readable", page_gpa);
            return false;
        };
        if end > slice.len() {
            crate::log_err!(
                "hook: shared shadow page {:#x} shorter than patch end {:#x}",
                page_gpa,
                end
            );
            return false;
        }
        true
    }

    #[inline]
    fn build_page_patch(page_gpa: u64, offset: usize, displaced: &[u8]) -> PagePatch {
        debug_assert!(!displaced.is_empty() && displaced.len() <= encode::ABS_JMP_SIZE);
        let mut orig_bytes = [0u8; encode::ABS_JMP_SIZE];
        orig_bytes[..displaced.len()].copy_from_slice(displaced);
        PagePatch {
            page_gpa,
            offset,
            len: displaced.len(),
            orig_bytes,
        }
    }

    /// Creates a brand-new [`Shadow`] for an unshadowed page GPA (`HookAdd` fast path), verifying
    /// the returned GPA matches `page_gpa` and returning `Err(true)` if a mismatched shadow had to
    /// be dropped (so caller quarantines any transiently published stub VA).
    fn create_fresh_page_shadow<CreateShadow>(
        page_va: u64,
        page_gpa: u64,
        off: usize,
        patch: &[u8],
        fallback_orig: &[u8],
        create_shadow: &mut CreateShadow,
    ) -> Result<(Shadow, PagePatch), bool>
    where
        CreateShadow: FnMut(u64, u64, usize, &[u8]) -> Option<Shadow>,
    {
        debug_assert!(page_gpa != 0 && (page_gpa & (arch::PAGE_SIZE - 1)) == 0);
        debug_assert!(!patch.is_empty() && patch.len() <= encode::ABS_JMP_SIZE);
        debug_assert_eq!(patch.len(), fallback_orig.len());

        let shadow = create_shadow(page_va, page_gpa, off, patch).ok_or(false)?;
        let actual_gpa = page_align_gpa(shadow.gpa());
        if actual_gpa == 0 || actual_gpa != page_gpa {
            crate::log_err!(
                "hook: shadow GPA mismatch for {:#x} (expected {:#x}, got {:#x})",
                page_va,
                page_gpa,
                actual_gpa
            );
            drop(shadow);
            return Err(true);
        }

        let saved = shadow.initial_orig_bytes();
        let orig_slice = if saved.len() == patch.len() {
            saved
        } else {
            fallback_orig
        };
        let page_patch = Self::build_page_patch(page_gpa, off, orig_slice);
        Ok((shadow, page_patch))
    }

    /// Composes `patch` into an already-shadowed single page offline and publishes it to Ring -1
    /// via `HcType::HookSwap` (Ring -1 retires the superseded hidden-heap page after epoch ack).
    fn attach_shared_page_single(
        &mut self,
        page_gpa: u64,
        off: usize,
        patch: &[u8],
    ) -> Option<PagePatch> {
        let shared = self.shadows.get_mut(&page_gpa)?;
        if shared.overlaps(off, patch.len()) {
            return None;
        }
        let next_refcount = shared.refcount.checked_add(1)?;
        let displaced = shared.shadow.replace_patch(off, patch)?;

        shared.refcount = next_refcount;
        shared.patches.push((off, patch.len()));
        debug_assert_eq!(shared.refcount, shared.patches.len());

        Some(Self::build_page_patch(page_gpa, off, &displaced))
    }

    /// Composes two cross-page slices into two already-shadowed pages offline and publishes both
    /// in a single `HcType::HookSwapPair` hypercall.
    fn attach_shared_page_pair(
        &mut self,
        page0_gpa: u64,
        off0: usize,
        patch0: &[u8],
        page1_gpa: u64,
        off1: usize,
        patch1: &[u8],
    ) -> Option<(PagePatch, PagePatch)> {
        if page0_gpa == page1_gpa {
            return None;
        }
        let (prep0, disp0, prep1, disp1) = {
            let s0 = self.shadows.get(&page0_gpa)?;
            let s1 = self.shadows.get(&page1_gpa)?;
            if s0.overlaps(off0, patch0.len()) || s1.overlaps(off1, patch1.len()) {
                return None;
            }
            let _ = s0.refcount.checked_add(1)?;
            let _ = s1.refcount.checked_add(1)?;

            let (prep0, disp0) = s0.shadow.prepare_replacement(off0, patch0)?;
            let (prep1, disp1) = s1.shadow.prepare_replacement(off1, patch1)?;
            if !Shadow::publish_replacement_pair(&s0.shadow, &prep0, &s1.shadow, &prep1) {
                crate::log_err!(
                    "hook: hook_swap_pair failed for GPAs ({:#x}, {:#x})",
                    page0_gpa,
                    page1_gpa
                );
                return None;
            }
            (prep0, disp0, prep1, disp1)
        };

        let s0 = self.shadows.get_mut(&page0_gpa)?;
        s0.shadow.commit_prepared(prep0);
        s0.refcount += 1;
        s0.patches.push((off0, patch0.len()));
        debug_assert_eq!(s0.refcount, s0.patches.len());

        let s1 = self.shadows.get_mut(&page1_gpa)?;
        s1.shadow.commit_prepared(prep1);
        s1.refcount += 1;
        s1.patches.push((off1, patch1.len()));
        debug_assert_eq!(s1.refcount, s1.patches.len());

        Some((
            Self::build_page_patch(page0_gpa, off0, &disp0),
            Self::build_page_patch(page1_gpa, off1, &disp1),
        ))
    }

    /// Restores `patch.orig_bytes()` on a surviving (`refcount > 1`) shared page offline and
    /// publishes via `HcType::HookSwap`.
    ///
    /// Returns `false` leaving `self.shadows` completely untouched if offline prep or `HookSwap`
    /// fails.
    fn detach_shared_page_single(&mut self, patch: PagePatch) -> bool {
        let Some(shared) = self.shadows.get_mut(&patch.page_gpa) else {
            return false;
        };
        if shared.refcount <= 1 {
            return false;
        }
        if shared
            .shadow
            .replace_patch(patch.offset, patch.orig_bytes())
            .is_none()
        {
            return false;
        }
        if let Some(idx) = shared
            .patches
            .iter()
            .position(|&(p_off, p_len)| p_off == patch.offset && p_len == patch.len)
        {
            shared.patches.swap_remove(idx);
        }
        shared.refcount = shared.refcount.saturating_sub(1);
        debug_assert_eq!(shared.refcount, shared.patches.len());
        true
    }

    /// Restores both halves of a cross-page hook on two surviving (`refcount > 1`) shared pages
    /// offline and publishes via a single `HcType::HookSwapPair`.
    fn detach_shared_page_pair(&mut self, patch0: PagePatch, patch1: PagePatch) -> bool {
        if patch0.page_gpa == patch1.page_gpa {
            return false;
        }
        let (prep0, prep1) = {
            let Some(s0) = self.shadows.get(&patch0.page_gpa) else {
                return false;
            };
            let Some(s1) = self.shadows.get(&patch1.page_gpa) else {
                return false;
            };
            if s0.refcount <= 1 || s1.refcount <= 1 {
                return false;
            }
            let Some((prep0, _)) = s0
                .shadow
                .prepare_replacement(patch0.offset, patch0.orig_bytes())
            else {
                return false;
            };
            let Some((prep1, _)) = s1
                .shadow
                .prepare_replacement(patch1.offset, patch1.orig_bytes())
            else {
                return false;
            };
            if !Shadow::publish_replacement_pair(&s0.shadow, &prep0, &s1.shadow, &prep1) {
                crate::log_err!(
                    "hook: hook_swap_pair restore failed for GPAs ({:#x}, {:#x})",
                    patch0.page_gpa,
                    patch1.page_gpa
                );
                return false;
            }
            (prep0, prep1)
        };

        for (patch, prep) in [(patch0, prep0), (patch1, prep1)] {
            if let Some(shared) = self.shadows.get_mut(&patch.page_gpa) {
                shared.shadow.commit_prepared(prep);
                if let Some(idx) = shared
                    .patches
                    .iter()
                    .position(|&(p_off, p_len)| p_off == patch.offset && p_len == patch.len)
                {
                    shared.patches.swap_remove(idx);
                }
                shared.refcount = shared.refcount.saturating_sub(1);
                debug_assert_eq!(shared.refcount, shared.patches.len());
            }
        }
        true
    }
}

impl Drop for HookManager {
    fn drop(&mut self) {
        // Bulk teardown drops every active `Shadow` directly (`HookRemove` once per shared GPA,
        // zero usermode `VirtualFree` of live Ring -1 backing) without issuing redundant
        // `HookSwap` calls, while preserving `target` -> `overflow` order for cross-page hooks.
        let records = core::mem::take(&mut self.records);
        for (_, rec) in records {
            let _ = self.shadows.remove(&rec.target.page_gpa);
            if let Some(overflow) = rec.overflow {
                let _ = self.shadows.remove(&overflow.page_gpa);
            }
        }
        self.shadows.clear();
    }
}

#[cfg(test)]
mod tests {
    use core::cell::{Cell, RefCell};
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::rc::Rc;

    use iced_x86::{Code, Decoder, DecoderOptions, Mnemonic, Register};

    use super::{HookArena, HookManager, PAGE_SIZE_USIZE, Shadow, encode};
    use crate::hook::shadow::{TestShadowOps, TestShadowPage};

    const TEST_CR3: u64 = 0x0000_0001_5555_0000;
    const PAD_BASE: usize = 0xFFFF_F801_2010_0000;
    const PAD_GPA: u64 = 0x0000_0000_1111_0000;

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum HookEvent {
        ShadowCreate {
            page_va: u64,
            off: usize,
            patch_len: usize,
            gpa: u64,
        },
        HookAdd(u64),
        HookSwap {
            target_gpa: u64,
            staging_va: u64,
            staging_len: u64,
        },
        HookSwapPair {
            target0_gpa: u64,
            staging0_va: u64,
            target1_gpa: u64,
            staging1_va: u64,
            staging_len: u64,
        },
        HookRemove(u64),
        FreeStaging(usize),
        ArenaFree {
            stub_va: usize,
            stub_size: usize,
        },
    }

    struct SwapTestControl {
        swap_ok: Cell<bool>,
        swap_pair_ok: Cell<bool>,
        published_images: RefCell<Vec<(u64, Vec<u8>)>>,
    }

    impl SwapTestControl {
        fn new() -> Rc<Self> {
            Rc::new(Self {
                swap_ok: Cell::new(true),
                swap_pair_ok: Cell::new(true),
                published_images: RefCell::new(Vec::new()),
            })
        }
    }

    fn copy_staging_image(staging_va: u64) -> Vec<u8> {
        let ptr = core::ptr::with_exposed_provenance::<u8>(staging_va as usize);
        // SAFETY: `staging_va` points to a live, locked 4 KiB `TestShadowPage` for the duration of
        // the `HookAdd`/`HookSwap`/`HookSwapPair` callback.
        unsafe { core::slice::from_raw_parts(ptr, PAGE_SIZE_USIZE).to_vec() }
    }

    fn make_recorded_shadow_with_control<F>(
        events: &Rc<RefCell<Vec<HookEvent>>>,
        control: &Rc<SwapTestControl>,
        page_va: u64,
        off: usize,
        patch: &[u8],
        gpa: u64,
        mut fill_snapshot: F,
    ) -> Shadow
    where
        F: FnMut(&mut [u8]),
    {
        events.borrow_mut().push(HookEvent::ShadowCreate {
            page_va,
            off,
            patch_len: patch.len(),
            gpa,
        });
        let ev_free = Rc::clone(events);
        let ev_add = Rc::clone(events);
        let ctrl_add = Rc::clone(control);
        let ev_rem = Rc::clone(events);
        let mut shadow = Shadow::create_for_gpa_with(
            TEST_CR3,
            page_va,
            gpa,
            off,
            patch,
            move |size| {
                let fl = Rc::clone(&ev_free);
                TestShadowPage::new(
                    size,
                    None,
                    Some(Box::new(move |ptr| {
                        fl.borrow_mut().push(HookEvent::FreeStaging(ptr.addr()));
                    })),
                )
            },
            move |_cr3, _va, dst| {
                fill_snapshot(dst);
                true
            },
            move |_cr3, va| {
                assert_eq!(va, page_va);
                gpa
            },
            move |target_gpa, staging_va, staging_len| {
                assert_eq!(staging_len, PAGE_SIZE_USIZE as u64);
                ctrl_add
                    .published_images
                    .borrow_mut()
                    .push((target_gpa, copy_staging_image(staging_va)));
                ev_add.borrow_mut().push(HookEvent::HookAdd(target_gpa));
                true
            },
            Some(Box::new(move |removed_gpa| {
                ev_rem.borrow_mut().push(HookEvent::HookRemove(removed_gpa));
                true
            })),
        )
        .expect("recorded test shadow must succeed");

        let ev_alloc = Rc::clone(events);
        let ev_swap = Rc::clone(events);
        let ctrl_swap = Rc::clone(control);
        let ev_pair = Rc::clone(events);
        let ctrl_pair = Rc::clone(control);
        shadow.set_test_ops(TestShadowOps {
            alloc_staging: Box::new(move |size| {
                let fl = Rc::clone(&ev_alloc);
                TestShadowPage::new(
                    size,
                    None,
                    Some(Box::new(move |ptr| {
                        fl.borrow_mut().push(HookEvent::FreeStaging(ptr.addr()));
                    })),
                )
            }),
            hook_swap: Box::new(move |target_gpa, staging_va, staging_len| {
                assert_eq!(staging_len, PAGE_SIZE_USIZE as u64);
                let ok = ctrl_swap.swap_ok.get();
                if ok {
                    ctrl_swap
                        .published_images
                        .borrow_mut()
                        .push((target_gpa, copy_staging_image(staging_va)));
                }
                ev_swap.borrow_mut().push(HookEvent::HookSwap {
                    target_gpa,
                    staging_va,
                    staging_len,
                });
                ok
            }),
            hook_swap_pair: Some(Box::new(
                move |target0_gpa, staging0_va, target1_gpa, staging1_va, staging_len| {
                    assert_eq!(staging_len, PAGE_SIZE_USIZE as u64);
                    let ok = ctrl_pair.swap_pair_ok.get();
                    if ok {
                        let mut imgs = ctrl_pair.published_images.borrow_mut();
                        imgs.push((target0_gpa, copy_staging_image(staging0_va)));
                        imgs.push((target1_gpa, copy_staging_image(staging1_va)));
                    }
                    ev_pair.borrow_mut().push(HookEvent::HookSwapPair {
                        target0_gpa,
                        staging0_va,
                        target1_gpa,
                        staging1_va,
                        staging_len,
                    });
                    ok
                },
            )),
        });
        shadow
    }

    fn make_recorded_shadow_with_snapshot<F>(
        events: &Rc<RefCell<Vec<HookEvent>>>,
        page_va: u64,
        off: usize,
        patch: &[u8],
        gpa: u64,
        fill_snapshot: F,
    ) -> Shadow
    where
        F: FnMut(&mut [u8]),
    {
        let control = SwapTestControl::new();
        make_recorded_shadow_with_control(events, &control, page_va, off, patch, gpa, fill_snapshot)
    }

    fn make_recorded_shadow(
        events: &Rc<RefCell<Vec<HookEvent>>>,
        page_va: u64,
        off: usize,
        patch: &[u8],
        gpa: u64,
        fill_byte: u8,
    ) -> Shadow {
        make_recorded_shadow_with_snapshot(events, page_va, off, patch, gpa, |dst| {
            dst.fill(fill_byte);
        })
    }

    fn make_test_arena(events: &Rc<RefCell<Vec<HookEvent>>>, capacity: usize) -> HookArena {
        let pad = make_recorded_shadow(events, PAD_BASE as u64, 0, &[], PAD_GPA, 0xCC);
        HookArena::from_test_shadow(pad, PAD_BASE, capacity)
    }

    fn decode_all(bytes: &[u8], ip: usize) -> Vec<iced_x86::Instruction> {
        let mut decoder = Decoder::with_ip(64, bytes, ip as u64, DecoderOptions::NONE);
        let mut out = Vec::new();
        while decoder.can_decode() {
            let insn = decoder.decode();
            assert!(!insn.is_invalid(), "decoded invalid instruction at {ip:#x}");
            out.push(insn);
        }
        assert_eq!(decoder.position(), bytes.len());
        out
    }

    #[test]
    fn install_with_single_page_builds_exact_stub_relocates_fixups_and_patches_target() {
        let events = Rc::new(RefCell::new(Vec::new()));
        let mut arena = make_test_arena(&events, 512);
        let mut hooks = HookManager::new();
        assert!(hooks.is_empty());
        assert_eq!(hooks.len(), 0);

        // Mixed 14-byte kernel prologue:
        //   0..5:   mov [rsp+8], rbx          (5B verbatim)
        //   5..12:  mov rax, [rip + 0x1000]   (7B RIP-relative load)
        //   12..14: je short +0x10            (2B short branch widened to 6B rel32)
        // Consumed = 14B, relocated = 18B.
        let prologue: [u8; 14] = [
            0x48, 0x89, 0x5C, 0x24, 0x08, // mov [rsp+8], rbx
            0x48, 0x8B, 0x05, 0x00, 0x10, 0x00, 0x00, // mov rax, [rip + 0x1000]
            0x74, 0x10, // je short +0x10
        ];

        let target_va: usize = 0xFFFF_F801_2000_1200;
        let target_gpa: u64 = 0x0000_0000_3333_1000;
        let pre: [u8; 2] = [0x90, 0x50];
        let post: [u8; 3] = [0x58, 0x90, 0x90];
        const TEST_MONITOR_KEY: u64 = 0x0000_B4E1_92D3_47A5;

        // With no active runtime key, installing a `monitor = true` hook must fail closed.
        let ok_uninit = crate::hypercall::with_test_key(None, || {
            hooks.install_with(
                &mut arena,
                target_va,
                &pre,
                &post,
                true,
                |va, out| {
                    assert_eq!(va, target_va as u64);
                    out.fill(0x90);
                    out[..prologue.len()].copy_from_slice(&prologue);
                    true
                },
                |_page_va| target_gpa,
                |_page_va, _page_gpa, _off, _patch| {
                    panic!("monitor hook without runtime key must not create shadow page")
                },
            )
        });
        assert!(!ok_uninit);
        assert!(hooks.is_empty());

        let ok = crate::hypercall::with_test_key(Some(TEST_MONITOR_KEY), || {
            hooks.install_with(
                &mut arena,
                target_va,
                &pre,
                &post,
                true,
                |va, out| {
                    assert_eq!(va, target_va as u64);
                    out.fill(0x90);
                    out[..prologue.len()].copy_from_slice(&prologue);
                    true
                },
                |page_va| {
                    assert_eq!(page_va, 0xFFFF_F801_2000_1000);
                    target_gpa
                },
                |page_va, page_gpa, off, patch| {
                    assert_eq!(page_va, 0xFFFF_F801_2000_1000);
                    assert_eq!(page_gpa, target_gpa);
                    assert_eq!(off, 0x200);
                    assert_eq!(patch.len(), encode::ABS_JMP_SIZE);
                    Some(make_recorded_shadow(
                        &events, page_va, off, patch, page_gpa, 0xA5,
                    ))
                },
            )
        });
        assert!(ok);
        assert!(hooks.is_hooked(target_va));
        assert_eq!(hooks.len(), 1);
        assert!(!hooks.is_empty());
        assert_eq!(hooks.shadow_page_count(), 1);
        assert_eq!(hooks.shadow_refcount(target_gpa), 1);

        let rec = hooks.get(target_va).expect("installed HookRecord");
        assert_eq!(rec.target.page_gpa, target_gpa);
        assert_eq!(rec.target.offset, 0x200);
        assert_eq!(rec.target.len, encode::ABS_JMP_SIZE);
        assert!(rec.overflow.is_none());
        assert_eq!(rec.stub_va, PAD_BASE);
        // 2 (pre) + 14 (monitor) + 18 (reloc orig) + 3 (post) + 14 (abs jmp) = 51 bytes.
        assert_eq!(rec.stub_size, 51);

        // Verify target shadow page received exact 14-byte jump to `stub_va` at offset 0x200.
        let expected_entry_jmp = encode::encode_abs_jmp(PAD_BASE);
        let target_shadow = hooks.shadow(target_gpa).expect("target shadow");
        assert!(target_shadow.is_active());
        assert_eq!(target_shadow.gpa(), target_gpa);
        let target_page = target_shadow.as_slice().expect("target shadow slice");
        assert!(target_page[..0x200].iter().all(|&b| b == 0xA5));
        assert_eq!(&target_page[0x200..0x20E], &expected_entry_jmp);
        assert!(target_page[0x20E..].iter().all(|&b| b == 0xA5));

        // Verify exact byte-for-byte stub layout matching `hook.cpp:31-55`:
        // pre -> monitor -> relocated orig_bytes -> post -> abs_jmp(target_va + 14).
        let stub = &arena.shadow_bytes().expect("arena shadow")[..51];
        let mut expected_stub = Vec::new();
        expected_stub.extend_from_slice(&pre);
        expected_stub.extend_from_slice(&encode::encode_monitor_stub(TEST_MONITOR_KEY));
        expected_stub.extend_from_slice(&[0x48, 0x89, 0x5C, 0x24, 0x08]);
        // `mov rax, [rip + disp1]`: target = target_va + 12 + 0x1000, end = PAD_BASE + 16 + 12.
        let disp1: i32 = -0x000F_DE10;
        expected_stub.extend_from_slice(&[0x48, 0x8B, 0x05]);
        expected_stub.extend_from_slice(&disp1.to_le_bytes());
        // `je rel32`: target = target_va + 14 + 0x10, end = PAD_BASE + 16 + 18.
        let disp2: i32 = -0x000F_EE04;
        expected_stub.extend_from_slice(&[0x0F, 0x84]);
        expected_stub.extend_from_slice(&disp2.to_le_bytes());
        expected_stub.extend_from_slice(&post);
        expected_stub.extend_from_slice(&encode::encode_abs_jmp(target_va + 14));
        assert_eq!(stub, expected_stub.as_slice());

        // Independently decode relocated original bytes at `stub_va + 16` via iced-x86.
        let decoded = decode_all(&stub[16..34], PAD_BASE + 16);
        assert_eq!(decoded.len(), 3);
        assert_eq!(decoded[0].mnemonic(), Mnemonic::Mov);
        assert_eq!(decoded[1].mnemonic(), Mnemonic::Mov);
        assert_eq!(decoded[1].memory_base(), Register::RIP);
        assert_eq!(
            decoded[1].ip_rel_memory_address(),
            (target_va + 12 + 0x1000) as u64
        );
        assert_eq!(decoded[2].code(), Code::Je_rel32_64);
        assert_eq!(decoded[2].near_branch_target(), (target_va + 14 + 0x10) as u64);

        // Second hook with `monitor = false`: omits 14-byte monitor stub and resolves fixups at `orig_off = pre.len()`.
        let target_va_2: usize = 0xFFFF_F801_2000_1300;
        let target_gpa_2: u64 = 0x0000_0000_3333_2000;
        let pre_2: [u8; 1] = [0x90];
        let ok2 = hooks.install_with(
            &mut arena,
            target_va_2,
            &pre_2,
            &[],
            false,
            |_va, out| {
                out.fill(0x90);
                out[..prologue.len()].copy_from_slice(&prologue);
                true
            },
            |_page_va| target_gpa_2,
            |page_va, page_gpa, off, patch| {
                Some(make_recorded_shadow(
                    &events,
                    page_va,
                    off,
                    patch,
                    page_gpa,
                    0xB4,
                ))
            },
        );
        assert!(ok2);
        assert_eq!(hooks.len(), 2);
        assert_eq!(hooks.shadow_page_count(), 2);

        let rec2 = hooks.get(target_va_2).expect("second HookRecord");
        assert_eq!(rec2.stub_va, PAD_BASE + 51);
        assert_eq!(rec2.stub_size, 33); // 1 (pre) + 18 (reloc orig) + 14 (abs jmp)
        let stub2 = &arena.shadow_bytes().expect("arena shadow")[51..84];
        let mut expected_stub2 = Vec::new();
        expected_stub2.extend_from_slice(&pre_2);
        expected_stub2.extend_from_slice(&[0x48, 0x89, 0x5C, 0x24, 0x08]);
        let disp1_2: i32 = -0x000F_DD34;
        expected_stub2.extend_from_slice(&[0x48, 0x8B, 0x05]);
        expected_stub2.extend_from_slice(&disp1_2.to_le_bytes());
        let disp2_2: i32 = -0x000F_ED28;
        expected_stub2.extend_from_slice(&[0x0F, 0x84]);
        expected_stub2.extend_from_slice(&disp2_2.to_le_bytes());
        expected_stub2.extend_from_slice(&encode::encode_abs_jmp(target_va_2 + 14));
        assert_eq!(stub2, expected_stub2.as_slice());

        // Non-invoked native codegen retention for production `HookManager::install`.
        #[cfg(not(miri))]
        {
            let install_fn: unsafe fn(
                &mut HookManager,
                &mut HookArena,
                &super::KernelState,
                usize,
                &[u8],
                &[u8],
                bool,
            ) -> bool = HookManager::install;
            let _ = core::hint::black_box(install_fn as *const ());
        }
    }

    #[test]
    fn install_with_cross_page_splits_14_byte_jump_across_two_shadows() {
        let events = Rc::new(RefCell::new(Vec::new()));
        let mut arena = make_test_arena(&events, 512);
        let mut hooks = HookManager::new();

        // 16 plain `nop` bytes (consumed = 14).
        let read_nops = |_va: u64, out: &mut [u8]| {
            out.fill(0x90);
            true
        };

        // Case 1: `off = 0xFF8` -> 8 bytes on page 0 (`0xFF8..0x1000`) + 6 bytes on page 1 (`0x000..0x006`).
        let cross_va: usize = 0xFFFF_F801_2000_1FF8;
        let page0_va: u64 = 0xFFFF_F801_2000_1000;
        let page1_va: u64 = 0xFFFF_F801_2000_2000;
        let page0_gpa: u64 = 0x0000_0000_4444_1000;
        let page1_gpa: u64 = 0x0000_0000_4444_2000;

        let ok = hooks.install_with(
            &mut arena,
            cross_va,
            &[],
            &[],
            false,
            read_nops,
            |page_va| {
                if page_va == page0_va {
                    page0_gpa
                } else {
                    assert_eq!(page_va, page1_va);
                    page1_gpa
                }
            },
            |page_va, page_gpa, off, patch| {
                let fill = if page_va == page0_va {
                    assert_eq!(page_gpa, page0_gpa);
                    assert_eq!(off, 0xFF8);
                    assert_eq!(patch.len(), 8);
                    0x11
                } else {
                    assert_eq!(page_va, page1_va);
                    assert_eq!(page_gpa, page1_gpa);
                    assert_eq!(off, 0);
                    assert_eq!(patch.len(), 6);
                    0x22
                };
                Some(make_recorded_shadow(
                    &events, page_va, off, patch, page_gpa, fill,
                ))
            },
        );
        assert!(ok);

        let rec = hooks.get(cross_va).expect("cross-page HookRecord");
        let overflow = rec.overflow.as_ref().expect("overflow patch must exist");
        assert_eq!(rec.target.page_gpa, page0_gpa);
        assert_eq!(overflow.page_gpa, page1_gpa);

        let shadow0 = hooks.shadow(page0_gpa).expect("page 0 shadow");
        let shadow1 = hooks.shadow(page1_gpa).expect("page 1 shadow");
        assert!(shadow0.is_active());
        assert!(shadow1.is_active());
        assert_eq!(shadow0.gpa(), page0_gpa);
        assert_eq!(shadow1.gpa(), page1_gpa);

        let expected_jmp = encode::encode_abs_jmp(rec.stub_va);
        let p0 = shadow0.as_slice().expect("page 0 slice");
        let p1 = shadow1.as_slice().expect("page 1 slice");
        assert!(p0[..0xFF8].iter().all(|&b| b == 0x11));
        assert_eq!(&p0[0xFF8..PAGE_SIZE_USIZE], &expected_jmp[..8]);
        assert_eq!(&p1[..6], &expected_jmp[8..14]);
        assert!(p1[6..].iter().all(|&b| b == 0x22));

        // Case 2: Exact boundary `off = 4096 - 14 = 0xFF2` fits in single shadow (NO overflow).
        let exact_fit_va: usize = 0xFFFF_F801_2000_3FF2;
        assert!(hooks.install_with(
            &mut arena,
            exact_fit_va,
            &[],
            &[],
            false,
            read_nops,
            |page_va| {
                assert_eq!(page_va, 0xFFFF_F801_2000_3000);
                0x0000_0000_4444_3000
            },
            |page_va, page_gpa, off, patch| {
                assert_eq!(page_va, 0xFFFF_F801_2000_3000);
                assert_eq!(page_gpa, 0x0000_0000_4444_3000);
                assert_eq!(off, 0xFF2);
                assert_eq!(patch.len(), 14);
                Some(make_recorded_shadow(
                    &events, page_va, off, patch, page_gpa, 0x33,
                ))
            },
        ));
        assert!(
            hooks
                .get(exact_fit_va)
                .expect("exact-fit record")
                .overflow
                .is_none()
        );

        // Case 3: One byte over (`off = 0xFF3`) splits 13 bytes + 1 byte across two shadows.
        let one_over_va: usize = 0xFFFF_F801_2000_4FF3;
        assert!(hooks.install_with(
            &mut arena,
            one_over_va,
            &[],
            &[],
            false,
            read_nops,
            |page_va| {
                if page_va == 0xFFFF_F801_2000_4000 {
                    0x0000_0000_4444_4000
                } else {
                    assert_eq!(page_va, 0xFFFF_F801_2000_5000);
                    0x0000_0000_4444_5000
                }
            },
            |page_va, page_gpa, off, patch| {
                if page_va == 0xFFFF_F801_2000_4000 {
                    assert_eq!(off, 0xFF3);
                    assert_eq!(patch.len(), 13);
                    assert_eq!(page_gpa, 0x0000_0000_4444_4000);
                } else {
                    assert_eq!(page_va, 0xFFFF_F801_2000_5000);
                    assert_eq!(off, 0);
                    assert_eq!(patch.len(), 1);
                    assert_eq!(page_gpa, 0x0000_0000_4444_5000);
                }
                Some(make_recorded_shadow(
                    &events, page_va, off, patch, page_gpa, 0x44,
                ))
            },
        ));
        let rec3 = hooks.get(one_over_va).expect("13+1 record");
        let ov3 = rec3.overflow.as_ref().expect("1-byte overflow patch");
        let jmp3 = encode::encode_abs_jmp(rec3.stub_va);
        assert_eq!(
            &hooks
                .shadow(rec3.target.page_gpa)
                .unwrap()
                .as_slice()
                .unwrap()[0xFF3..],
            &jmp3[..13]
        );
        assert_eq!(
            hooks.shadow(ov3.page_gpa).unwrap().as_slice().unwrap()[0],
            jmp3[13]
        );
    }

    #[test]
    fn install_with_rejects_duplicate_target_without_mutating_state_or_arena() {
        let events = Rc::new(RefCell::new(Vec::new()));
        let mut arena = make_test_arena(&events, 256);
        let mut hooks = HookManager::new();
        let target_va: usize = 0xFFFF_F801_2000_6000;

        assert!(hooks.install_with(
            &mut arena,
            target_va,
            &[0x90],
            &[],
            false,
            |_va, out| {
                out.fill(0x90);
                true
            },
            |_page_va| 0x0000_0000_6666_0000,
            |page_va, page_gpa, off, patch| {
                Some(make_recorded_shadow(
                    &events, page_va, off, patch, page_gpa, 0x90,
                ))
            },
        ));

        let holes_before = arena.hole_pairs();
        let read_called = Cell::new(false);
        let translate_called = Cell::new(false);
        let shadow_called = Cell::new(false);

        let dup = hooks.install_with(
            &mut arena,
            target_va,
            &[0xCC],
            &[],
            true,
            |_va, _out| {
                read_called.set(true);
                true
            },
            |_page_va| {
                translate_called.set(true);
                0
            },
            |_page_va, _page_gpa, _off, _patch| {
                shadow_called.set(true);
                None
            },
        );
        assert!(!dup);
        assert!(!read_called.get());
        assert!(!translate_called.get());
        assert!(!shadow_called.get());
        assert_eq!(hooks.len(), 1);
        assert_eq!(arena.hole_pairs(), holes_before);
    }

    #[test]
    fn install_with_rolls_back_arena_and_page0_shadow_on_overflow_or_fixup_failure() {
        // Subcase A: Cross-page page-1 shadow creation failure rolls back BOTH page-0 shadow
        // (hook_remove BEFORE VirtualFree) AND the allocated arena slot.
        let events = Rc::new(RefCell::new(Vec::new()));
        let mut arena = make_test_arena(&events, 256);
        events.borrow_mut().clear();

        let mut hooks = HookManager::new();
        let cross_va: usize = 0xFFFF_F801_2000_1FF9;
        let page0_va: u64 = 0xFFFF_F801_2000_1000;
        let page1_va: u64 = 0xFFFF_F801_2000_2000;
        let page0_gpa: u64 = 0x0000_0000_7777_1000;
        let page1_gpa: u64 = 0x0000_0000_7777_2000;

        let ok = crate::hypercall::with_test_key(Some(0x7B21_88C4_3109), || {
            hooks.install_with(
                &mut arena,
                cross_va,
                &[0x90, 0x90],
                &[0x90],
                true,
                |_va, out| {
                    out.fill(0x90);
                    true
                },
                |page_va| {
                    if page_va == page0_va {
                        page0_gpa
                    } else {
                        assert_eq!(page_va, page1_va);
                        page1_gpa
                    }
                },
                |page_va, page_gpa, off, patch| {
                    if page_va == page0_va {
                        Some(make_recorded_shadow(&events, page_va, off, patch, page_gpa, 0xEE))
                    } else {
                        None
                    }
                },
            )
        });
        assert!(!ok);
        assert!(!hooks.is_hooked(cross_va));
        assert!(hooks.is_empty());
        assert_eq!(hooks.shadow_page_count(), 0);
        // Page-0 shadow was transiently published before page-1 failed, so the rolled-back stub
        // enters quarantine rather than becoming immediately reusable.
        assert_eq!(arena.quarantine_len(), 1);
        assert_ne!(arena.hole_pairs(), vec![(0, 256)]);
        assert_eq!(arena.drain_quarantine(), 1);
        assert_eq!(arena.hole_pairs(), vec![(0, 256)]);

        {
            let captured = events.borrow();
            // Pad HookSwap -> Pad FreeStaging -> ShadowCreate(page0) -> HookAdd(page0)
            // -> FreeStaging(page0) -> HookRemove(page0) [ZERO VirtualFree on HookRemove!].
            assert_eq!(captured.len(), 6);
            assert!(matches!(
                captured[0],
                HookEvent::HookSwap {
                    target_gpa: PAD_GPA,
                    staging_len: 4096,
                    ..
                }
            ));
            assert!(matches!(captured[1], HookEvent::FreeStaging(a) if a != 0));
            assert_eq!(
                captured[2],
                HookEvent::ShadowCreate {
                    page_va: page0_va,
                    off: 0xFF9,
                    patch_len: 7,
                    gpa: page0_gpa,
                }
            );
            assert_eq!(captured[3], HookEvent::HookAdd(page0_gpa));
            assert!(matches!(captured[4], HookEvent::FreeStaging(a) if a != 0));
            assert_eq!(captured[5], HookEvent::HookRemove(page0_gpa));
        }

        // Subcase B: Page-0 shadow failure frees the allocated arena slot cleanly.
        let ok_p0 = hooks.install_with(
            &mut arena,
            0xFFFF_F801_2000_8000,
            &[],
            &[],
            false,
            |_va, out| {
                out.fill(0x90);
                true
            },
            |_page_va| 0x0000_0000_7777_8000,
            |_page_va, _page_gpa, _off, _patch| None,
        );
        assert!(!ok_p0);
        assert!(hooks.is_empty());
        assert_eq!(arena.hole_pairs(), vec![(0, 256)]);

        // Subcase C: Out-of-range RIP-relative fixup (> 2 GiB from stub VA) rejects before
        // translating or creating any shadow and returns the arena slot.
        let far_target: usize = PAD_BASE.wrapping_add(0x1_0000_0000); // +4 GiB > i32::MAX
        let rip_prologue: [u8; 14] = [
            0x48, 0x8B, 0x05, 0x00, 0x10, 0x00, 0x00, // mov rax, [rip + 0x1000] (7B)
            0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 7x nop
        ];
        let translate_invoked = Cell::new(false);
        let shadow_invoked = Cell::new(false);
        let ok_far = hooks.install_with(
            &mut arena,
            far_target,
            &[],
            &[],
            false,
            |_va, out| {
                out.fill(0x90);
                out[..rip_prologue.len()].copy_from_slice(&rip_prologue);
                true
            },
            |_page_va| {
                translate_invoked.set(true);
                0
            },
            |_page_va, _page_gpa, _off, _patch| {
                shadow_invoked.set(true);
                None
            },
        );
        assert!(!ok_far);
        assert!(!translate_invoked.get());
        assert!(!shadow_invoked.get());
        assert!(hooks.is_empty());
        assert_eq!(arena.hole_pairs(), vec![(0, 256)]);

        // Subcase D: `return_va = target_va + consumed` overflow rejects cleanly before arena alloc.
        let ok_wrap = hooks.install_with(
            &mut arena,
            usize::MAX - 5,
            &[],
            &[],
            false,
            |_va, out| {
                out.fill(0x90);
                true
            },
            |_page_va| panic!("translate must not run on return VA overflow"),
            |_page_va, _page_gpa, _off, _patch| panic!("shadow must not run on return VA overflow"),
        );
        assert!(!ok_wrap);
        assert!(hooks.is_empty());
        assert_eq!(arena.hole_pairs(), vec![(0, 256)]);
    }

    #[test]
    fn remove_drops_hook_record_shadows_strictly_before_arena_free() {
        let events = Rc::new(RefCell::new(Vec::new()));
        let mut arena = make_test_arena(&events, 256);
        let mut hooks = HookManager::new();

        // Install a cross-page hook owning BOTH `target` and `overflow` shadows.
        let cross_va: usize = 0xFFFF_F801_2000_9FFA;
        let page0_va: u64 = 0xFFFF_F801_2000_9000;
        let page1_va: u64 = 0xFFFF_F801_2000_A000;
        let page0_gpa: u64 = 0x0000_0000_8888_1000;
        let page1_gpa: u64 = 0x0000_0000_8888_2000;

        assert!(crate::hypercall::with_test_key(Some(0x7B21_88C4_3109), || {
            hooks.install_with(
                &mut arena,
                cross_va,
                &[0x90],
                &[0x90],
                true,
                |_va, out| {
                    out.fill(0x90);
                    true
                },
                |page_va| {
                    if page_va == page0_va {
                        page0_gpa
                    } else {
                        assert_eq!(page_va, page1_va);
                        page1_gpa
                    }
                },
                |page_va, page_gpa, off, patch| {
                    Some(make_recorded_shadow(
                        &events, page_va, off, patch, page_gpa, 0xCC,
                    ))
                },
            )
        }));

        let (stub_va, stub_size) = {
            let rec = hooks.get(cross_va).expect("cross-page record");
            (rec.stub_va, rec.stub_size)
        };
        events.borrow_mut().clear();

        let ev_free_slot = Rc::clone(&events);
        assert!(hooks.remove_with(&mut arena, cross_va, move |arena, va, size| {
            ev_free_slot.borrow_mut().push(HookEvent::ArenaFree {
                stub_va: va,
                stub_size: size,
            });
            arena.free(va, size);
        }));

        assert!(!hooks.is_hooked(cross_va));
        assert!(hooks.is_empty());
        assert_eq!(arena.quarantine_len(), 1);
        assert_eq!(arena.quarantine_bytes(), stub_size);
        assert_eq!(arena.drain_quarantine(), 1);
        assert_eq!(arena.hole_pairs(), vec![(0, 256)]);

        // Exact drop-before-arena-free witness with ZERO usermode VirtualFree of live backing:
        // target unhook -> overflow unhook -> arena.free!
        assert_eq!(
            *events.borrow(),
            vec![
                HookEvent::HookRemove(page0_gpa),
                HookEvent::HookRemove(page1_gpa),
                HookEvent::ArenaFree { stub_va, stub_size },
            ]
        );

        // Removing a non-existent or already-removed hook returns false without mutating state.
        assert!(!hooks.remove(&mut arena, cross_va));
        assert!(!hooks.remove(&mut arena, 0xFFFF_F801_DEAD_BEEF));
    }

    #[test]
    fn app_state_drop_order_unhooks_all_hooks_before_pad_arena_teardown() {
        /// Models `AppState` field order mandated by `PORTING.md` §5 #2 & #16:
        /// `hooks` declared BEFORE `arena` so every SLAT hook unhooks before Pad teardown.
        struct TestAppState {
            hooks: HookManager,
            arena: HookArena,
        }

        for unwind_via_panic in [false, true] {
            let events = Rc::new(RefCell::new(Vec::new()));
            let pad = make_recorded_shadow(&events, PAD_BASE as u64, 0, &[], PAD_GPA, 0xCC);
            let mut state = TestAppState {
                hooks: HookManager::new(),
                arena: HookArena::from_test_shadow(pad, PAD_BASE, 512),
            };

            let single_va: usize = 0xFFFF_F801_2000_B100;
            let single_gpa: u64 = 0x0000_0000_9999_1000;
            assert!(state.hooks.install_with(
                &mut state.arena,
                single_va,
                &[],
                &[],
                false,
                |_va, out| {
                    out.fill(0x90);
                    true
                },
                |_page_va| single_gpa,
                |page_va, page_gpa, off, patch| {
                    Some(make_recorded_shadow(
                        &events, page_va, off, patch, page_gpa, 0xAA,
                    ))
                },
            ));

            let cross_va: usize = 0xFFFF_F801_2000_CFF8;
            let cross0_gpa: u64 = 0x0000_0000_9999_2000;
            let cross1_gpa: u64 = 0x0000_0000_9999_3000;
            assert!(state.hooks.install_with(
                &mut state.arena,
                cross_va,
                &[],
                &[],
                false,
                |_va, out| {
                    out.fill(0x90);
                    true
                },
                |page_va| {
                    if page_va == 0xFFFF_F801_2000_C000 {
                        cross0_gpa
                    } else {
                        cross1_gpa
                    }
                },
                |page_va, page_gpa, off, patch| {
                    Some(make_recorded_shadow(
                        &events, page_va, off, patch, page_gpa, 0xBB,
                    ))
                },
            ));

            events.borrow_mut().clear();

            if unwind_via_panic {
                let res = catch_unwind(AssertUnwindSafe(move || {
                    let _owned = state;
                    panic!("simulated panic unwind");
                }));
                assert!(res.is_err());
            } else {
                drop(state);
            }

            let log = events.borrow();
            // 3 target/overflow HookRemoves + 1 Pad HookRemove, ZERO VirtualFree!
            assert_eq!(log.len(), 4);

            let pos = |ev: HookEvent| {
                log.iter()
                    .position(|x| *x == ev)
                    .unwrap_or_else(|| panic!("missing event {ev:?} in {log:?}"))
            };

            let _p_single_rem = pos(HookEvent::HookRemove(single_gpa));
            let p_cross0_rem = pos(HookEvent::HookRemove(cross0_gpa));
            let p_cross1_rem = pos(HookEvent::HookRemove(cross1_gpa));
            assert!(p_cross0_rem < p_cross1_rem);

            // Pad arena shadow teardown MUST be strictly last (index 3).
            let p_pad_rem = pos(HookEvent::HookRemove(PAD_GPA));
            assert_eq!(p_pad_rem, 3);
        }
    }

    #[test]
    fn two_hooks_on_same_page_coexist_restore_independently_and_unhook_once() {
        // Verify both removal orders: remove first-installed first, and remove second-installed first.
        for remove_a_first in [true, false] {
            let events = Rc::new(RefCell::new(Vec::new()));
            let mut arena = make_test_arena(&events, 512);
            events.borrow_mut().clear();

            let mut hooks = HookManager::new();
            let page_va: u64 = 0xFFFF_F801_2000_5000;
            let page_gpa: u64 = 0x0000_0000_AAAA_5000;
            let va_a: usize = (page_va + 0x100) as usize;
            let va_b: usize = (page_va + 0x240) as usize;

            // Non-uniform 4 KiB page snapshot so restoring either hook proves exact per-byte
            // recovery rather than a constant fill.
            let mut snapshot = [0u8; PAGE_SIZE_USIZE];
            for (i, b) in snapshot.iter_mut().enumerate() {
                *b = ((i.wrapping_mul(131).wrapping_add(17)) & 0xFF) as u8;
            }
            let read_nops = |_va: u64, out: &mut [u8]| {
                out.fill(0x90);
                true
            };

            let create_count = Cell::new(0usize);

            // Install Hook A (first on `page_gpa` -> publishes Pad via HookSwap, creates shared
            // shadow via `hook_add` once, frees transient staging immediately).
            assert!(hooks.install_with(
                &mut arena,
                va_a,
                &[0x90],
                &[],
                false,
                read_nops,
                |pva| {
                    assert_eq!(pva, page_va);
                    page_gpa
                },
                |pva, pgpa, off, patch| {
                    create_count.set(create_count.get() + 1);
                    assert_eq!(pva, page_va);
                    assert_eq!(pgpa, page_gpa);
                    Some(make_recorded_shadow_with_snapshot(
                        &events,
                        pva,
                        off,
                        patch,
                        pgpa,
                        |dst| dst.copy_from_slice(&snapshot),
                    ))
                },
            ));

            // Install Hook B (same 4 KiB page GPA -> publishes Pad via HookSwap, stages new
            // composed working image and calls `HookSwap(page_gpa)` + frees transient staging).
            assert!(crate::hypercall::with_test_key(Some(0x7B21_88C4_3109), || {
                hooks.install_with(
                    &mut arena,
                    va_b,
                    &[0x90, 0x90],
                    &[0x90],
                    true,
                    read_nops,
                    |pva| {
                        assert_eq!(pva, page_va);
                        page_gpa
                    },
                    |_pva, _pgpa, _off, _patch| {
                        create_count.set(create_count.get() + 1);
                        panic!("second hook on same page GPA must swap existing shadow, not hook_add");
                    },
                )
            }));

            assert_eq!(create_count.get(), 1);
            assert_eq!(hooks.len(), 2);
            assert!(hooks.is_hooked(va_a));
            assert!(hooks.is_hooked(va_b));
            assert_eq!(hooks.shadow_page_count(), 1);
            assert_eq!(hooks.shadow_refcount(page_gpa), 2);
            {
                let log = events.borrow();
                assert_eq!(log.len(), 9);
                // Install A: Pad HookSwap -> FreeStaging -> ShadowCreate -> HookAdd -> FreeStaging.
                assert!(matches!(log[0], HookEvent::HookSwap { target_gpa: PAD_GPA, .. }));
                assert!(matches!(log[1], HookEvent::FreeStaging(_)));
                assert_eq!(
                    log[2],
                    HookEvent::ShadowCreate {
                        page_va,
                        off: 0x100,
                        patch_len: encode::ABS_JMP_SIZE,
                        gpa: page_gpa,
                    }
                );
                assert_eq!(log[3], HookEvent::HookAdd(page_gpa));
                assert!(matches!(log[4], HookEvent::FreeStaging(_)));
                // Install B: Pad HookSwap -> FreeStaging -> target HookSwap -> FreeStaging.
                assert!(matches!(log[5], HookEvent::HookSwap { target_gpa: PAD_GPA, .. }));
                assert!(matches!(log[6], HookEvent::FreeStaging(_)));
                assert!(matches!(
                    log[7],
                    HookEvent::HookSwap { target_gpa, staging_len: 4096, .. } if target_gpa == page_gpa
                ));
                assert!(matches!(log[8], HookEvent::FreeStaging(_)));
            }

            let rec_a = hooks.get(va_a).expect("hook A").clone();
            let rec_b = hooks.get(va_b).expect("hook B").clone();
            let jmp_a = encode::encode_abs_jmp(rec_a.stub_va);
            let jmp_b = encode::encode_abs_jmp(rec_b.stub_va);

            // Both 14-byte entry jumps coexist on the same 4 KiB working image with untouched bytes intact.
            {
                let page = hooks
                    .shadow(page_gpa)
                    .expect("shared shadow")
                    .as_slice()
                    .expect("shadow slice");
                assert_eq!(&page[..0x100], &snapshot[..0x100]);
                assert_eq!(&page[0x100..0x10E], &jmp_a);
                assert_eq!(&page[0x10E..0x240], &snapshot[0x10E..0x240]);
                assert_eq!(&page[0x240..0x24E], &jmp_b);
                assert_eq!(&page[0x24E..], &snapshot[0x24E..]);
            }

            events.borrow_mut().clear();

            // Remove the first hook: must NOT call `hook_remove`, must stage offline restore and
            // call `HookSwap` -> `FreeStaging(transient)` strictly before `ArenaFree`, leaving
            // the sibling hook active and still patched.
            let (first_va, first_rec, second_va, second_rec) = if remove_a_first {
                (va_a, rec_a, va_b, rec_b)
            } else {
                (va_b, rec_b, va_a, rec_a)
            };

            let ev_free1 = Rc::clone(&events);
            assert!(hooks.remove_with(&mut arena, first_va, move |arena, va, size| {
                ev_free1.borrow_mut().push(HookEvent::ArenaFree {
                    stub_va: va,
                    stub_size: size,
                });
                arena.free(va, size);
            }));

            assert!(!hooks.is_hooked(first_va));
            assert!(hooks.is_hooked(second_va));
            assert_eq!(hooks.len(), 1);
            assert_eq!(hooks.shadow_page_count(), 1);
            assert_eq!(hooks.shadow_refcount(page_gpa), 1);
            {
                let log = events.borrow();
                assert_eq!(log.len(), 3);
                let stg = match log[0] {
                    HookEvent::HookSwap {
                        target_gpa,
                        staging_va,
                        staging_len: 4096,
                    } => {
                        assert_eq!(target_gpa, page_gpa);
                        staging_va as usize
                    }
                    ref other => panic!("expected HookSwap, got {other:?}"),
                };
                assert_eq!(log[1], HookEvent::FreeStaging(stg));
                assert_eq!(
                    log[2],
                    HookEvent::ArenaFree {
                        stub_va: first_rec.stub_va,
                        stub_size: first_rec.stub_size,
                    }
                );
            }

            {
                let page = hooks
                    .shadow(page_gpa)
                    .expect("shared shadow stays live")
                    .as_slice()
                    .expect("shadow slice");
                let second_jmp = encode::encode_abs_jmp(second_rec.stub_va);
                let first_off = first_rec.target.offset;
                let second_off = second_rec.target.offset;
                assert_eq!(
                    &page[first_off..first_off + encode::ABS_JMP_SIZE],
                    &snapshot[first_off..first_off + encode::ABS_JMP_SIZE],
                    "removed hook bytes must be restored verbatim"
                );
                assert_eq!(
                    &page[second_off..second_off + encode::ABS_JMP_SIZE],
                    &second_jmp,
                    "surviving hook patch must remain intact"
                );
            }

            events.borrow_mut().clear();

            // Remove the second (last) hook: must call `hook_remove` ONCE with ZERO VirtualFree,
            // strictly before `arena.free`.
            let ev_free2 = Rc::clone(&events);
            assert!(hooks.remove_with(&mut arena, second_va, move |arena, va, size| {
                ev_free2.borrow_mut().push(HookEvent::ArenaFree {
                    stub_va: va,
                    stub_size: size,
                });
                arena.free(va, size);
            }));

            assert!(hooks.is_empty());
            assert_eq!(hooks.shadow_page_count(), 0);
            assert_eq!(hooks.shadow_refcount(page_gpa), 0);
            assert!(hooks.shadow(page_gpa).is_none());
            assert_eq!(arena.quarantine_len(), 2);
            assert_eq!(arena.drain_quarantine(), 2);
            assert_eq!(arena.hole_pairs(), vec![(0, 512)]);
            assert_eq!(
                *events.borrow(),
                vec![
                    HookEvent::HookRemove(page_gpa),
                    HookEvent::ArenaFree {
                        stub_va: second_rec.stub_va,
                        stub_size: second_rec.stub_size,
                    },
                ]
            );
        }
    }

    #[test]
    fn different_pages_create_and_remove_independent_shadows() {
        let events = Rc::new(RefCell::new(Vec::new()));
        let mut arena = make_test_arena(&events, 512);
        events.borrow_mut().clear();

        let mut hooks = HookManager::new();
        let page_a_va: u64 = 0xFFFF_F801_2000_1000;
        let page_b_va: u64 = 0xFFFF_F801_2000_2000;
        let page_a_gpa: u64 = 0x0000_0000_BBBB_1000;
        let page_b_gpa: u64 = 0x0000_0000_BBBB_2000;
        let va_a: usize = (page_a_va + 0x100) as usize;
        let va_b: usize = (page_b_va + 0x100) as usize;
        let read_nops = |_va: u64, out: &mut [u8]| {
            out.fill(0x90);
            true
        };

        assert!(hooks.install_with(
            &mut arena,
            va_a,
            &[],
            &[],
            false,
            read_nops,
            |pva| {
                assert_eq!(pva, page_a_va);
                page_a_gpa
            },
            |pva, pgpa, off, patch| {
                Some(make_recorded_shadow(&events, pva, off, patch, pgpa, 0x11))
            },
        ));
        assert!(hooks.install_with(
            &mut arena,
            va_b,
            &[],
            &[],
            false,
            read_nops,
            |pva| {
                assert_eq!(pva, page_b_va);
                page_b_gpa
            },
            |pva, pgpa, off, patch| {
                Some(make_recorded_shadow(&events, pva, off, patch, pgpa, 0x22))
            },
        ));

        assert_eq!(hooks.len(), 2);
        assert_eq!(hooks.shadow_page_count(), 2);
        assert_eq!(hooks.shadow_refcount(page_a_gpa), 1);
        assert_eq!(hooks.shadow_refcount(page_b_gpa), 1);

        let stub_b_jmp = encode::encode_abs_jmp(hooks.get(va_b).unwrap().stub_va);

        {
            let log = events.borrow();
            assert_eq!(log.len(), 10);
            assert!(matches!(log[0], HookEvent::HookSwap { target_gpa: PAD_GPA, .. }));
            assert!(matches!(log[1], HookEvent::FreeStaging(_)));
            assert_eq!(
                log[2],
                HookEvent::ShadowCreate {
                    page_va: page_a_va,
                    off: 0x100,
                    patch_len: encode::ABS_JMP_SIZE,
                    gpa: page_a_gpa,
                }
            );
            assert_eq!(log[3], HookEvent::HookAdd(page_a_gpa));
            assert!(matches!(log[4], HookEvent::FreeStaging(_)));
            assert!(matches!(log[5], HookEvent::HookSwap { target_gpa: PAD_GPA, .. }));
            assert!(matches!(log[6], HookEvent::FreeStaging(_)));
            assert_eq!(
                log[7],
                HookEvent::ShadowCreate {
                    page_va: page_b_va,
                    off: 0x100,
                    patch_len: encode::ABS_JMP_SIZE,
                    gpa: page_b_gpa,
                }
            );
            assert_eq!(log[8], HookEvent::HookAdd(page_b_gpa));
            assert!(matches!(log[9], HookEvent::FreeStaging(_)));
        }
        events.borrow_mut().clear();

        // Removing hook A unhooks only page A with ZERO VirtualFree while page B stays active.
        assert!(hooks.remove(&mut arena, va_a));
        assert_eq!(*events.borrow(), vec![HookEvent::HookRemove(page_a_gpa)]);
        assert_eq!(hooks.shadow_page_count(), 1);
        assert_eq!(hooks.shadow_refcount(page_a_gpa), 0);
        assert_eq!(hooks.shadow_refcount(page_b_gpa), 1);
        assert_eq!(
            &hooks.shadow(page_b_gpa).unwrap().as_slice().unwrap()[0x100..0x10E],
            &stub_b_jmp
        );

        events.borrow_mut().clear();
        assert!(hooks.remove(&mut arena, va_b));
        assert_eq!(*events.borrow(), vec![HookEvent::HookRemove(page_b_gpa)]);
        assert!(hooks.is_empty());
        assert_eq!(hooks.shadow_page_count(), 0);
        assert_eq!(arena.quarantine_len(), 2);
        assert_eq!(arena.drain_quarantine(), 2);
        assert_eq!(arena.hole_pairs(), vec![(0, 512)]);
    }

    #[test]
    fn cross_page_hook_shares_existing_shadows_and_rolls_back_shared_page0_cleanly() {
        let events = Rc::new(RefCell::new(Vec::new()));
        let mut arena = make_test_arena(&events, 512);
        events.borrow_mut().clear();

        let mut hooks = HookManager::new();
        let page0_va: u64 = 0xFFFF_F801_2000_1000;
        let page1_va: u64 = 0xFFFF_F801_2000_2000;
        let page0_gpa: u64 = 0x0000_0000_CCCC_1000;
        let page1_gpa: u64 = 0x0000_0000_CCCC_2000;
        let va_a: usize = (page0_va + 0x100) as usize;
        let va_b: usize = (page1_va + 0x200) as usize;
        let va_cross: usize = (page0_va + 0xFF8) as usize; // 8 bytes on page0 + 6 bytes on page1

        let read_nops = |_va: u64, out: &mut [u8]| {
            out.fill(0x90);
            true
        };

        let mut snap0 = [0u8; PAGE_SIZE_USIZE];
        let mut snap1 = [0u8; PAGE_SIZE_USIZE];
        for i in 0..PAGE_SIZE_USIZE {
            snap0[i] = ((i ^ 0x5A) & 0xFF) as u8;
            snap1[i] = ((i.wrapping_mul(7) ^ 0xA5) & 0xFF) as u8;
        }

        // Install Hook A on page0 and Hook B on page1.
        assert!(hooks.install_with(
            &mut arena,
            va_a,
            &[],
            &[],
            false,
            read_nops,
            |_| page0_gpa,
            |pva, pgpa, off, patch| {
                Some(make_recorded_shadow_with_snapshot(
                    &events,
                    pva,
                    off,
                    patch,
                    pgpa,
                    |dst| dst.copy_from_slice(&snap0),
                ))
            },
        ));
        assert!(hooks.install_with(
            &mut arena,
            va_b,
            &[],
            &[],
            false,
            read_nops,
            |_| page1_gpa,
            |pva, pgpa, off, patch| {
                Some(make_recorded_shadow_with_snapshot(
                    &events,
                    pva,
                    off,
                    patch,
                    pgpa,
                    |dst| dst.copy_from_slice(&snap1),
                ))
            },
        ));
        events.borrow_mut().clear();

        // Install cross-page Hook C spanning ALREADY-SHADOWED page0 + page1:
        // publishes Pad via HookSwap, composes both target pages offline into transient staging
        // buffers, publishes them together via ONE `HookSwapPair`, and frees both staging pages.
        assert!(hooks.install_with(
            &mut arena,
            va_cross,
            &[],
            &[],
            false,
            read_nops,
            |pva| if pva == page0_va { page0_gpa } else { page1_gpa },
            |_pva, _pgpa, _off, _patch| {
                panic!("cross-page hook over two already-shadowed pages must not call create_shadow")
            },
        ));
        {
            let log = events.borrow();
            assert_eq!(log.len(), 5);
            assert!(matches!(log[0], HookEvent::HookSwap { target_gpa: PAD_GPA, .. }));
            assert!(matches!(log[1], HookEvent::FreeStaging(_)));
            let (s0, s1) = match log[2] {
                HookEvent::HookSwapPair {
                    target0_gpa,
                    staging0_va,
                    target1_gpa,
                    staging1_va,
                    staging_len: 4096,
                } => {
                    assert_eq!(target0_gpa, page0_gpa);
                    assert_eq!(target1_gpa, page1_gpa);
                    (staging0_va as usize, staging1_va as usize)
                }
                ref other => panic!("expected HookSwapPair, got {other:?}"),
            };
            assert_eq!(log[3], HookEvent::FreeStaging(s0));
            assert_eq!(log[4], HookEvent::FreeStaging(s1));
        }
        assert_eq!(hooks.shadow_page_count(), 2);
        assert_eq!(hooks.shadow_refcount(page0_gpa), 2);
        assert_eq!(hooks.shadow_refcount(page1_gpa), 2);

        let jmp_a = encode::encode_abs_jmp(hooks.get(va_a).unwrap().stub_va);
        let jmp_b = encode::encode_abs_jmp(hooks.get(va_b).unwrap().stub_va);
        let jmp_c = encode::encode_abs_jmp(hooks.get(va_cross).unwrap().stub_va);
        {
            let p0 = hooks.shadow(page0_gpa).unwrap().as_slice().unwrap();
            let p1 = hooks.shadow(page1_gpa).unwrap().as_slice().unwrap();
            assert_eq!(&p0[0x100..0x10E], &jmp_a);
            assert_eq!(&p0[0xFF8..PAGE_SIZE_USIZE], &jmp_c[..8]);
            assert_eq!(&p1[..6], &jmp_c[8..14]);
            assert_eq!(&p1[0x200..0x20E], &jmp_b);
        }

        // Remove Hook C: restores both halves offline and publishes together via ONE `HookSwapPair`,
        // freeing ONLY the two transient staging buffers (without unhooking page0 or page1).
        events.borrow_mut().clear();
        assert!(hooks.remove(&mut arena, va_cross));
        {
            let log = events.borrow();
            assert_eq!(log.len(), 3);
            let (s0, s1) = match log[0] {
                HookEvent::HookSwapPair {
                    target0_gpa,
                    staging0_va,
                    target1_gpa,
                    staging1_va,
                    staging_len: 4096,
                } => {
                    assert_eq!(target0_gpa, page0_gpa);
                    assert_eq!(target1_gpa, page1_gpa);
                    (staging0_va as usize, staging1_va as usize)
                }
                ref other => panic!("expected HookSwapPair, got {other:?}"),
            };
            assert_eq!(log[1], HookEvent::FreeStaging(s0));
            assert_eq!(log[2], HookEvent::FreeStaging(s1));
        }
        assert_eq!(hooks.shadow_refcount(page0_gpa), 1);
        assert_eq!(hooks.shadow_refcount(page1_gpa), 1);
        {
            let p0 = hooks.shadow(page0_gpa).unwrap().as_slice().unwrap();
            let p1 = hooks.shadow(page1_gpa).unwrap().as_slice().unwrap();
            assert_eq!(&p0[0x100..0x10E], &jmp_a);
            assert_eq!(&p0[0xFF8..PAGE_SIZE_USIZE], &snap0[0xFF8..PAGE_SIZE_USIZE]);
            assert_eq!(&p1[..6], &snap1[..6]);
            assert_eq!(&p1[0x200..0x20E], &jmp_b);
        }

        // Remove Hook B so page1 is unhooked, leaving only Hook A on page0.
        assert!(hooks.remove(&mut arena, va_b));
        assert_eq!(hooks.shadow_page_count(), 1);
        assert_eq!(hooks.shadow_refcount(page0_gpa), 1);
        assert_eq!(hooks.shadow_refcount(page1_gpa), 0);
        events.borrow_mut().clear();

        // Now install a cross-page hook where page0 is ALREADY shared (with Hook A) and creating
        // the new overflow shadow on page1 FAILS: page0 is prepared offline FIRST, `create_shadow`
        // for page1 fails BEFORE `HookSwap(page0)` is ever invoked, so only the unused transient
        // staging buffer is freed, page0's working image stays untouched, `hook_remove(page0_gpa)`
        // is never called, and the unpublished stub returns directly to the free list!
        let working0_before_fail = hooks.shadow(page0_gpa).unwrap().as_slice().unwrap().to_vec();
        let quarantine_before_fail = arena.quarantine_len();
        let holes_before_fail = arena.hole_pairs();
        let failed = hooks.install_with(
            &mut arena,
            va_cross,
            &[0x90],
            &[],
            false,
            read_nops,
            |pva| if pva == page0_va { page0_gpa } else { page1_gpa },
            |pva, _pgpa, _off, _patch| {
                assert_eq!(pva, page1_va, "only unshadowed overflow page1 should invoke create_shadow");
                None
            },
        );
        assert!(!failed);
        {
            let log = events.borrow();
            // Pad HookSwap -> Pad FreeStaging -> FreeStaging(unused prep0); ZERO page0 swap/remove!
            assert_eq!(log.len(), 3);
            assert!(matches!(log[0], HookEvent::HookSwap { target_gpa: PAD_GPA, .. }));
            assert!(matches!(log[1], HookEvent::FreeStaging(_)));
            assert!(matches!(log[2], HookEvent::FreeStaging(_)));
        }
        assert_eq!(hooks.len(), 1);
        assert_eq!(hooks.shadow_refcount(page0_gpa), 1);
        assert_eq!(
            hooks.shadow(page0_gpa).unwrap().as_slice().unwrap(),
            working0_before_fail.as_slice()
        );
        assert_eq!(arena.quarantine_len(), quarantine_before_fail);
        assert_eq!(arena.hole_pairs(), holes_before_fail);
        {
            let p0 = hooks.shadow(page0_gpa).unwrap().as_slice().unwrap();
            assert_eq!(&p0[0x100..0x10E], &jmp_a);
            assert_eq!(&p0[0xFF8..PAGE_SIZE_USIZE], &snap0[0xFF8..PAGE_SIZE_USIZE]);
        }

        // Finally remove Hook A -> unhooks page0 once with ZERO VirtualFree.
        events.borrow_mut().clear();
        assert!(hooks.remove(&mut arena, va_a));
        assert_eq!(*events.borrow(), vec![HookEvent::HookRemove(page0_gpa)]);
        assert!(hooks.is_empty());
        assert_eq!(arena.quarantine_len(), quarantine_before_fail + 1);
        arena.drain_quarantine();
        assert_eq!(arena.hole_pairs(), vec![(0, 512)]);
    }

    #[test]
    fn same_page_overlap_rejection_adjacent_coexistence_va_alias_rehook_and_drop_once() {
        struct TestAppState {
            hooks: HookManager,
            arena: HookArena,
        }

        let events = Rc::new(RefCell::new(Vec::new()));
        let pad = make_recorded_shadow(&events, PAD_BASE as u64, 0, &[], PAD_GPA, 0xCC);
        events.borrow_mut().clear();

        let mut state = TestAppState {
            hooks: HookManager::new(),
            arena: HookArena::from_test_shadow(pad, PAD_BASE, 512),
        };

        let page_va: u64 = 0xFFFF_F801_2000_7000;
        let alias_page_va: u64 = 0xFFFF_F801_2000_9000;
        let prev_page_va: u64 = 0xFFFF_F801_2000_6000;
        let shared_gpa: u64 = 0x0000_0000_DDDD_7000;
        let prev_gpa: u64 = 0x0000_0000_DDDD_6000;
        let read_nops = |_va: u64, out: &mut [u8]| {
            out.fill(0x90);
            true
        };

        // 1. Install base hook at `page_va + 0x100` (`0x100..0x10E`).
        let va_mid = (page_va + 0x100) as usize;
        assert!(state.hooks.install_with(
            &mut state.arena,
            va_mid,
            &[],
            &[],
            false,
            read_nops,
            |_| shared_gpa,
            |pva, pgpa, off, patch| {
                Some(make_recorded_shadow(&events, pva, off, patch, pgpa, 0x77))
            },
        ));
        let holes_after_mid = state.arena.hole_pairs();

        // 2. Reject overlapping patches on either side without leaking arena slots or mutating shadow.
        for overlapping_va in [
            (page_va + 0x0F3) as usize, // overlaps byte 0x100
            (page_va + 0x10D) as usize, // overlaps byte 0x10D
            (page_va + 0x104) as usize, // interior overlap
        ] {
            assert!(!state.hooks.install_with(
                &mut state.arena,
                overlapping_va,
                &[],
                &[],
                false,
                read_nops,
                |_| shared_gpa,
                |_pva, _pgpa, _off, _patch| panic!("overlapping patch must not create shadow"),
            ));
            assert!(!state.hooks.is_hooked(overlapping_va));
            assert_eq!(state.hooks.shadow_refcount(shared_gpa), 1);
            assert_eq!(state.arena.hole_pairs(), holes_after_mid);
        }

        // 3. Exact adjacent boundaries (`0x0F2..0x100` and `0x10E..0x11C`) MUST succeed and coexist.
        let va_left = (page_va + 0x0F2) as usize;
        let va_right = (page_va + 0x10E) as usize;
        for va in [va_left, va_right] {
            assert!(state.hooks.install_with(
                &mut state.arena,
                va,
                &[],
                &[],
                false,
                read_nops,
                |_| shared_gpa,
                |_pva, _pgpa, _off, _patch| panic!("adjacent patch must reuse shared shadow"),
            ));
        }
        assert_eq!(state.hooks.shadow_refcount(shared_gpa), 3);

        // 4. Different virtual page aliasing the SAME `shared_gpa` reuses the shared shadow page.
        let va_alias = (alias_page_va + 0x004) as usize;
        assert!(state.hooks.install_with(
            &mut state.arena,
            va_alias,
            &[],
            &[],
            false,
            read_nops,
            |pva| {
                assert_eq!(pva, alias_page_va);
                shared_gpa
            },
            |_pva, _pgpa, _off, _patch| panic!("VA alias of same page GPA must reuse shared shadow"),
        ));
        assert_eq!(state.hooks.shadow_refcount(shared_gpa), 4);

        // 5. Cross-page hook whose overflow (`0x000..0x006` on `shared_gpa`) overlaps `va_alias`
        //    (`0x004..0x012`) must reject BEFORE calling `create_shadow` on `prev_page_va`.
        let prev_shadow_called = Cell::new(false);
        assert!(!state.hooks.install_with(
            &mut state.arena,
            (prev_page_va + 0xFF8) as usize,
            &[],
            &[],
            false,
            read_nops,
            |pva| if pva == prev_page_va { prev_gpa } else { shared_gpa },
            |_pva, _pgpa, _off, _patch| {
                prev_shadow_called.set(true);
                None
            },
        ));
        assert!(!prev_shadow_called.get());
        assert_eq!(state.hooks.shadow_page_count(), 1);
        assert_eq!(state.hooks.shadow_refcount(shared_gpa), 4);

        // 6. Remove `va_mid` while siblings remain, then re-hook `va_mid` cleanly.
        //    The removed stub must be quarantined so immediate re-hook gets a distinct stub VA.
        let old_mid_stub_va = state.hooks.get(va_mid).unwrap().stub_va;
        assert!(state.hooks.remove(&mut state.arena, va_mid));
        assert_eq!(state.hooks.shadow_refcount(shared_gpa), 3);
        assert_eq!(state.arena.quarantine_len(), 1);
        assert!(state.hooks.install_with(
            &mut state.arena,
            va_mid,
            &[0x90],
            &[],
            false,
            read_nops,
            |_| shared_gpa,
            |_pva, _pgpa, _off, _patch| panic!("re-hook on live shared page must reuse shadow"),
        ));
        assert_ne!(
            state.hooks.get(va_mid).unwrap().stub_va,
            old_mid_stub_va,
            "quarantine must prevent immediate reuse of a just-removed trampoline slot"
        );
        assert_eq!(state.hooks.shadow_refcount(shared_gpa), 4);

        // Confirm `hook_add` was called ONCE and each of the 5 shared-page updates (va_left,
        // va_right, va_alias, remove va_mid, re-hook va_mid) ran `HookSwap` cleanly.
        {
            let log = events.borrow();
            let hook_add_count = log
                .iter()
                .filter(|e| matches!(e, HookEvent::HookAdd(g) if *g == shared_gpa))
                .count();
            let hook_swap_count = log
                .iter()
                .filter(|e| matches!(e, HookEvent::HookSwap { target_gpa, .. } if *target_gpa == shared_gpa))
                .count();
            let hook_rem_count = log
                .iter()
                .filter(|e| matches!(e, HookEvent::HookRemove(_)))
                .count();
            assert_eq!(hook_add_count, 1);
            assert_eq!(hook_swap_count, 5);
            assert_eq!(hook_rem_count, 0);
        }
        events.borrow_mut().clear();

        // 7. Dropping `TestAppState` with 4 hooks sharing `shared_gpa` must call `HookRemove`
        //    ONCE for `shared_gpa` and ONCE for `PAD_GPA` (strictly last), with ZERO VirtualFree!
        drop(state);
        assert_eq!(
            *events.borrow(),
            vec![
                HookEvent::HookRemove(shared_gpa),
                HookEvent::HookRemove(PAD_GPA),
            ]
        );
    }

    #[test]
    fn shared_page_swap_publishes_composed_images_via_transient_staging_and_never_virtual_frees_live_backing()
    {
        let events = Rc::new(RefCell::new(Vec::new()));
        let control = SwapTestControl::new();
        let mut arena = make_test_arena(&events, 512);
        events.borrow_mut().clear();

        let mut hooks = HookManager::new();
        let page_va: u64 = 0xFFFF_F801_2000_E000;
        let page_gpa: u64 = 0x0000_0000_EEEE_0000;
        let va_a: usize = (page_va + 0x080) as usize;
        let va_b: usize = (page_va + 0x1C0) as usize;

        let mut base_snapshot = [0u8; PAGE_SIZE_USIZE];
        for (i, b) in base_snapshot.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(73) ^ 0x3C) & 0xFF) as u8;
        }
        let read_nops = |_va: u64, out: &mut [u8]| {
            out.fill(0x90);
            true
        };

        // 1. Install Hook A (fast path -> Pad HookSwap + target HookAdd, Ring -1 receives v1).
        assert!(hooks.install_with(
            &mut arena,
            va_a,
            &[0x90],
            &[],
            false,
            read_nops,
            |_| page_gpa,
            |pva, pgpa, off, patch| {
                Some(make_recorded_shadow_with_control(
                    &events,
                    &control,
                    pva,
                    off,
                    patch,
                    pgpa,
                    |dst| dst.copy_from_slice(&base_snapshot),
                ))
            },
        ));
        let bytes_v1 = hooks.shadow(page_gpa).unwrap().as_slice().unwrap().to_vec();
        let jmp_a = encode::encode_abs_jmp(hooks.get(va_a).unwrap().stub_va);
        assert_eq!(&bytes_v1[0x080..0x08E], &jmp_a);
        assert_eq!(control.published_images.borrow().len(), 1);
        assert_eq!(control.published_images.borrow()[0].0, page_gpa);
        assert_eq!(control.published_images.borrow()[0].1, bytes_v1);

        // 2. Install sibling Hook B on same page:
        //    - Ring -1 receives v2 with BOTH Hook A and Hook B patches intact.
        //    - Transient staging buffer is freed immediately after HookSwap returns.
        events.borrow_mut().clear();
        control.published_images.borrow_mut().clear();
        assert!(hooks.install_with(
            &mut arena,
            va_b,
            &[0x90, 0x90],
            &[],
            false,
            read_nops,
            |_| page_gpa,
            |_pva, _pgpa, _off, _patch| panic!("must swap, not create"),
        ));
        let bytes_v2 = hooks.shadow(page_gpa).unwrap().as_slice().unwrap().to_vec();
        let jmp_b = encode::encode_abs_jmp(hooks.get(va_b).unwrap().stub_va);
        assert_eq!(&bytes_v2[0x080..0x08E], &jmp_a, "sibling Hook A patch must survive swap");
        assert_eq!(&bytes_v2[0x1C0..0x1CE], &jmp_b);
        {
            let log = events.borrow();
            assert_eq!(log.len(), 4);
            assert!(matches!(log[0], HookEvent::HookSwap { target_gpa: PAD_GPA, .. }));
            assert!(matches!(log[1], HookEvent::FreeStaging(_)));
            let stg = match log[2] {
                HookEvent::HookSwap {
                    target_gpa,
                    staging_va,
                    staging_len: 4096,
                } => {
                    assert_eq!(target_gpa, page_gpa);
                    staging_va as usize
                }
                ref other => panic!("expected target HookSwap, got {other:?}"),
            };
            assert_eq!(log[3], HookEvent::FreeStaging(stg));
        }
        {
            let imgs = control.published_images.borrow();
            assert_eq!(imgs.len(), 1);
            assert_eq!(imgs[0].0, page_gpa);
            assert_eq!(imgs[0].1, bytes_v2);
        }

        // 3. Remove Hook A while sibling Hook B survives:
        //    - HookSwap delivers v3 (Hook A restored, Hook B intact), frees transient staging,
        //      and calls ArenaFree strictly afterward.
        events.borrow_mut().clear();
        control.published_images.borrow_mut().clear();
        let rec_a = hooks.get(va_a).unwrap().clone();
        let ev_af = Rc::clone(&events);
        assert!(hooks.remove_with(&mut arena, va_a, move |arena, va, size| {
            ev_af.borrow_mut().push(HookEvent::ArenaFree {
                stub_va: va,
                stub_size: size,
            });
            arena.free(va, size);
        }));
        let bytes_v3 = hooks.shadow(page_gpa).unwrap().as_slice().unwrap().to_vec();
        assert_eq!(&bytes_v3[0x080..0x08E], &base_snapshot[0x080..0x08E]);
        assert_eq!(&bytes_v3[0x1C0..0x1CE], &jmp_b, "surviving Hook B patch must survive swap");
        {
            let log = events.borrow();
            assert_eq!(log.len(), 3);
            let stg = match log[0] {
                HookEvent::HookSwap {
                    target_gpa,
                    staging_va,
                    staging_len: 4096,
                } => {
                    assert_eq!(target_gpa, page_gpa);
                    staging_va as usize
                }
                ref other => panic!("expected target HookSwap, got {other:?}"),
            };
            assert_eq!(log[1], HookEvent::FreeStaging(stg));
            assert_eq!(
                log[2],
                HookEvent::ArenaFree {
                    stub_va: rec_a.stub_va,
                    stub_size: rec_a.stub_size,
                }
            );
        }
        {
            let imgs = control.published_images.borrow();
            assert_eq!(imgs.len(), 1);
            assert_eq!(imgs[0].0, page_gpa);
            assert_eq!(imgs[0].1, bytes_v3);
        }

        // 4. Removing last Hook B calls HookRemove with ZERO VirtualFree of any live shadow backing.
        events.borrow_mut().clear();
        assert!(hooks.remove(&mut arena, va_b));
        assert_eq!(*events.borrow(), vec![HookEvent::HookRemove(page_gpa)]);
    }

    #[test]
    fn swap_failures_and_mixed_cross_page_paths_preserve_invariants_and_roll_back_cleanly() {
        let events = Rc::new(RefCell::new(Vec::new()));
        let control = SwapTestControl::new();
        let pad_control = SwapTestControl::new();
        let pad = make_recorded_shadow_with_control(
            &events,
            &pad_control,
            PAD_BASE as u64,
            0,
            &[],
            PAD_GPA,
            |dst| dst.fill(0xCC),
        );
        let mut arena = HookArena::from_test_shadow(pad, PAD_BASE, 512);
        events.borrow_mut().clear();

        let mut hooks = HookManager::new();
        let page0_va: u64 = 0xFFFF_F801_2000_1000;
        let page1_va: u64 = 0xFFFF_F801_2000_2000;
        let page0_gpa: u64 = 0x0000_0000_F111_1000;
        let page1_gpa: u64 = 0x0000_0000_F111_2000;
        let va_a: usize = (page0_va + 0x100) as usize;
        let va_b: usize = (page0_va + 0x200) as usize;
        let va_c: usize = (page1_va + 0x100) as usize;
        let va_cross: usize = (page0_va + 0xFF8) as usize;
        let read_nops = |_va: u64, out: &mut [u8]| {
            out.fill(0x90);
            true
        };

        // 0. Pad `HookSwap` failure rejects install cleanly before target translation/shadowing.
        pad_control.swap_ok.set(false);
        assert!(!hooks.install_with(
            &mut arena,
            va_a,
            &[],
            &[],
            false,
            read_nops,
            |_| panic!("Pad swap failure must abort before translate_page"),
            |_, _, _, _| panic!("Pad swap failure must abort before create_shadow"),
        ));
        assert!(hooks.is_empty());
        assert_eq!(arena.hole_pairs(), vec![(0, 512)]);
        pad_control.swap_ok.set(true);

        // Install Hook A on page0.
        assert!(hooks.install_with(
            &mut arena,
            va_a,
            &[],
            &[],
            false,
            read_nops,
            |_| page0_gpa,
            |pva, pgpa, off, patch| {
                Some(make_recorded_shadow_with_control(
                    &events,
                    &control,
                    pva,
                    off,
                    patch,
                    pgpa,
                    |dst| dst.fill(0x41),
                ))
            },
        ));
        let snap_a = hooks.shadow(page0_gpa).unwrap().as_slice().unwrap().to_vec();
        let holes_after_a = arena.hole_pairs();

        // 1. Single-page `HookSwap` failure on install leaves working image, refcount, and arena intact.
        control.swap_ok.set(false);
        events.borrow_mut().clear();
        assert!(!hooks.install_with(
            &mut arena,
            va_b,
            &[],
            &[],
            false,
            read_nops,
            |_| page0_gpa,
            |_pva, _pgpa, _off, _patch| panic!("must attempt swap, not create"),
        ));
        assert!(!hooks.is_hooked(va_b));
        assert_eq!(hooks.shadow_refcount(page0_gpa), 1);
        assert_eq!(hooks.shadow(page0_gpa).unwrap().as_slice().unwrap(), snap_a.as_slice());
        assert_eq!(arena.hole_pairs(), holes_after_a);
        assert_eq!(arena.quarantine_len(), 0);
        {
            let log = events.borrow();
            assert_eq!(log.len(), 4);
            assert!(matches!(log[0], HookEvent::HookSwap { target_gpa: PAD_GPA, .. }));
            assert!(matches!(log[1], HookEvent::FreeStaging(_)));
            let stg = match log[2] {
                HookEvent::HookSwap {
                    target_gpa,
                    staging_va,
                    staging_len: 4096,
                } => {
                    assert_eq!(target_gpa, page0_gpa);
                    staging_va as usize
                }
                ref other => panic!("expected target HookSwap, got {other:?}"),
            };
            assert_eq!(log[3], HookEvent::FreeStaging(stg));
        }

        // 2. Allow Hook B to install, then fail `HookSwap` during `remove(va_b)`:
        //    must return `false`, keep `va_b` in `records`, keep working image untouched, and NOT
        //    free `va_b`'s trampoline slot!
        control.swap_ok.set(true);
        assert!(hooks.install_with(
            &mut arena,
            va_b,
            &[],
            &[],
            false,
            read_nops,
            |_| page0_gpa,
            |_pva, _pgpa, _off, _patch| panic!("must swap"),
        ));
        let snap_ab = hooks.shadow(page0_gpa).unwrap().as_slice().unwrap().to_vec();
        control.swap_ok.set(false);
        let free_slot_called = Cell::new(false);
        assert!(!hooks.remove_with(&mut arena, va_b, |_arena, _va, _sz| {
            free_slot_called.set(true);
        }));
        assert!(!free_slot_called.get(), "failed swap on remove must NOT free trampoline stub");
        assert!(hooks.is_hooked(va_b));
        assert_eq!(hooks.shadow_refcount(page0_gpa), 2);
        assert_eq!(hooks.shadow(page0_gpa).unwrap().as_slice().unwrap(), snap_ab.as_slice());

        // Re-enable swap and remove Hook B cleanly.
        control.swap_ok.set(true);
        assert!(hooks.remove(&mut arena, va_b));
        assert_eq!(hooks.shadow_refcount(page0_gpa), 1);

        // 3. Mixed cross-page install (page0 shared + page1 unshadowed) where `create_shadow(page1)`
        //    succeeds and `HookSwap(page0)` FAILS -> must unhook newly created page1 (ZERO
        //    VirtualFree of live backing), leave page0 untouched, and quarantine the stub!
        let snap_p0_live = hooks.shadow(page0_gpa).unwrap().as_slice().unwrap().to_vec();
        let q_before = arena.quarantine_len();
        control.swap_ok.set(false);
        events.borrow_mut().clear();
        assert!(!hooks.install_with(
            &mut arena,
            va_cross,
            &[],
            &[],
            false,
            read_nops,
            |pva| if pva == page0_va { page0_gpa } else { page1_gpa },
            |pva, pgpa, off, patch| {
                assert_eq!(pva, page1_va);
                Some(make_recorded_shadow_with_control(
                    &events,
                    &control,
                    pva,
                    off,
                    patch,
                    pgpa,
                    |dst| dst.fill(0x42),
                ))
            },
        ));
        assert!(!hooks.is_hooked(va_cross));
        assert_eq!(hooks.shadow_page_count(), 1);
        assert_eq!(hooks.shadow_refcount(page0_gpa), 1);
        assert_eq!(
            hooks.shadow(page0_gpa).unwrap().as_slice().unwrap(),
            snap_p0_live.as_slice()
        );
        assert_eq!(arena.quarantine_len(), q_before + 1);
        {
            let log = events.borrow();
            assert!(log.iter().any(|e| *e == HookEvent::HookAdd(page1_gpa)));
            assert!(log.iter().any(|e| *e == HookEvent::HookRemove(page1_gpa)));
        }

        // 4. Mixed cross-page install succeeds (page0 shared + page1 unshadowed), then test mixed
        //    cross-page remove failure (`HookSwap(page0)` fails -> page1 NOT unhooked!), followed
        //    by successful mixed remove (swaps page0 + unhooks page1 with ZERO live VirtualFree).
        control.swap_ok.set(true);
        assert!(hooks.install_with(
            &mut arena,
            va_cross,
            &[],
            &[],
            false,
            read_nops,
            |pva| if pva == page0_va { page0_gpa } else { page1_gpa },
            |pva, pgpa, off, patch| {
                Some(make_recorded_shadow_with_control(
                    &events,
                    &control,
                    pva,
                    off,
                    patch,
                    pgpa,
                    |dst| dst.fill(0x42),
                ))
            },
        ));
        assert_eq!(hooks.shadow_refcount(page0_gpa), 2);
        assert_eq!(hooks.shadow_refcount(page1_gpa), 1);

        control.swap_ok.set(false);
        assert!(!hooks.remove(&mut arena, va_cross));
        assert!(hooks.is_hooked(va_cross));
        assert_eq!(hooks.shadow_refcount(page0_gpa), 2);
        assert_eq!(hooks.shadow_refcount(page1_gpa), 1);

        control.swap_ok.set(true);
        events.borrow_mut().clear();
        assert!(hooks.remove(&mut arena, va_cross));
        assert_eq!(hooks.shadow_refcount(page0_gpa), 1);
        assert_eq!(hooks.shadow_refcount(page1_gpa), 0);
        {
            let log = events.borrow();
            assert_eq!(log.len(), 3);
            let stg = match log[0] {
                HookEvent::HookSwap {
                    target_gpa,
                    staging_va,
                    staging_len: 4096,
                } => {
                    assert_eq!(target_gpa, page0_gpa);
                    staging_va as usize
                }
                ref other => panic!("expected page0 HookSwap, got {other:?}"),
            };
            assert_eq!(log[1], HookEvent::FreeStaging(stg));
            assert_eq!(log[2], HookEvent::HookRemove(page1_gpa));
        }

        // 5. Dual-shared cross-page `HookSwapPair` failure on install and remove leaves both
        //    working images untouched and never frees any live page or trampoline slot.
        assert!(hooks.install_with(
            &mut arena,
            va_c,
            &[],
            &[],
            false,
            read_nops,
            |_| page1_gpa,
            |pva, pgpa, off, patch| {
                Some(make_recorded_shadow_with_control(
                    &events,
                    &control,
                    pva,
                    off,
                    patch,
                    pgpa,
                    |dst| dst.fill(0x43),
                ))
            },
        ));
        let snap0_dual = hooks.shadow(page0_gpa).unwrap().as_slice().unwrap().to_vec();
        let snap1_dual = hooks.shadow(page1_gpa).unwrap().as_slice().unwrap().to_vec();

        control.swap_pair_ok.set(false);
        assert!(!hooks.install_with(
            &mut arena,
            va_cross,
            &[],
            &[],
            false,
            read_nops,
            |pva| if pva == page0_va { page0_gpa } else { page1_gpa },
            |_pva, _pgpa, _off, _patch| panic!("must use HookSwapPair"),
        ));
        assert!(!hooks.is_hooked(va_cross));
        assert_eq!(hooks.shadow(page0_gpa).unwrap().as_slice().unwrap(), snap0_dual.as_slice());
        assert_eq!(hooks.shadow(page1_gpa).unwrap().as_slice().unwrap(), snap1_dual.as_slice());

        // Succeed on dual-shared install, then fail `HookSwapPair` on remove -> leaves both intact!
        control.swap_pair_ok.set(true);
        assert!(hooks.install_with(
            &mut arena,
            va_cross,
            &[],
            &[],
            false,
            read_nops,
            |pva| if pva == page0_va { page0_gpa } else { page1_gpa },
            |_pva, _pgpa, _off, _patch| panic!("must use HookSwapPair"),
        ));
        let snap0_with_cross = hooks.shadow(page0_gpa).unwrap().as_slice().unwrap().to_vec();
        let snap1_with_cross = hooks.shadow(page1_gpa).unwrap().as_slice().unwrap().to_vec();
        control.swap_pair_ok.set(false);
        assert!(!hooks.remove(&mut arena, va_cross));
        assert!(hooks.is_hooked(va_cross));
        assert_eq!(
            hooks.shadow(page0_gpa).unwrap().as_slice().unwrap(),
            snap0_with_cross.as_slice()
        );
        assert_eq!(
            hooks.shadow(page1_gpa).unwrap().as_slice().unwrap(),
            snap1_with_cross.as_slice()
        );

        // Re-enable pair swap and verify clean removal delivers exact restored images to Ring -1.
        control.swap_pair_ok.set(true);
        control.published_images.borrow_mut().clear();
        assert!(hooks.remove(&mut arena, va_cross));
        {
            let imgs = control.published_images.borrow();
            assert_eq!(imgs.len(), 2);
            assert_eq!(imgs[0].0, page0_gpa);
            assert_eq!(imgs[0].1, snap0_dual);
            assert_eq!(imgs[1].0, page1_gpa);
            assert_eq!(imgs[1].1, snap1_dual);
        }
    }

    #[test]
    fn collect_stub_bytes_distinguishes_missing_boot_key_from_size_overflow() {
        let orig = [0x90u8; encode::ABS_JMP_SIZE];
        let return_va: usize = 0xFFFF_F801_2000_1210;

        // 1. `monitor = true` with no active boot key returns `MissingBootKey` with a clear
        //    missing-key diagnostic (never misreported as "stub size overflow").
        let missing = crate::hypercall::with_test_key(None, || {
            super::collect_stub_bytes(&[0x90], &orig, &[0x90], return_va, true)
        });
        assert_eq!(missing, Err(super::StubBuildError::MissingBootKey));
        let msg = super::StubBuildError::MissingBootKey.log_message();
        assert!(
            msg.contains("boot key"),
            "missing-key diagnostic should mention boot key: {msg}"
        );
        assert!(
            !msg.contains("overflow"),
            "missing-key diagnostic must not misreport size overflow: {msg}"
        );

        // 2. Size overflow remains distinct and reports "stub size overflow".
        assert_eq!(super::checked_stub_size(usize::MAX, 0, 0, false), None);
        assert_eq!(
            super::checked_stub_size(usize::MAX - encode::ABS_JMP_SIZE, 0, 0, true),
            None
        );
        assert_eq!(
            super::StubBuildError::SizeOverflow.log_message(),
            "hook::install: stub size overflow"
        );

        // 3. `monitor = false` does not require an active key, and `monitor = true` succeeds once
        //    an active key is present.
        let no_mon = crate::hypercall::with_test_key(None, || {
            super::collect_stub_bytes(&[], &orig, &[], return_va, false)
        });
        assert!(no_mon.is_ok());

        let with_mon = crate::hypercall::with_test_key(Some(0x0000_B4E1_92D3_47A5), || {
            super::collect_stub_bytes(&[], &orig, &[], return_va, true)
        });
        assert!(with_mon.is_ok());

        // 4. `install_with(..., monitor = true)` without an active boot key fails cleanly without
        //    mutating `hooks` or `arena`.
        let events = Rc::new(RefCell::new(Vec::new()));
        let mut arena = make_test_arena(&events, 256);
        let mut hooks = HookManager::new();
        let ok = crate::hypercall::with_test_key(None, || {
            hooks.install_with(
                &mut arena,
                0xFFFF_F801_2000_4200,
                &[],
                &[],
                true,
                |_va, out| {
                    out.fill(0x90);
                    true
                },
                |_page_va| panic!("missing boot key must fail before translate_page"),
                |_page_va, _page_gpa, _off, _patch| {
                    panic!("missing boot key must fail before create_shadow")
                },
            )
        });
        assert!(!ok);
        assert!(hooks.is_empty());
        assert_eq!(arena.hole_pairs(), vec![(0, 256)]);
        assert_eq!(arena.quarantine_len(), 0);
    }

    #[test]
    fn install_and_remove_churn_on_tight_arena_evicts_quarantine_fifo_instead_of_wedging() {
        // Each plain NOP-prologue hook (`pre = &[]`, `post = &[]`, `monitor = false`) needs
        // exactly 14 (orig) + 14 (abs_jmp) = 28 bytes. A 112-byte arena fits exactly 4 hooks
        // (< DEFAULT_QUARANTINE_LEN = 8), so 4 install+remove cycles fill quarantine completely.
        // Further installs MUST succeed by FIFO-evicting the oldest quarantined slot.
        let events = Rc::new(RefCell::new(Vec::new()));
        let mut arena = make_test_arena(&events, 112);
        let mut hooks = HookManager::new();
        let target_va: usize = 0xFFFF_F801_2000_F100;
        let target_gpa: u64 = 0x0000_0000_5555_F000;

        let mut observed_stub_vas = Vec::new();
        for iter in 0..12 {
            assert!(
                hooks.install_with(
                    &mut arena,
                    target_va,
                    &[],
                    &[],
                    false,
                    |_va, out| {
                        out.fill(0x90);
                        true
                    },
                    |_page_va| target_gpa,
                    |pva, pgpa, off, patch| {
                        Some(make_recorded_shadow(&events, pva, off, patch, pgpa, 0x90))
                    },
                ),
                "install iteration {iter} must not fail due to un-evicted quarantine"
            );
            let stub_va = hooks.get(target_va).expect("installed").stub_va;
            observed_stub_vas.push(stub_va);
            assert!(hooks.remove(&mut arena, target_va));
        }

        // Slots cycle strictly FIFO across the 4 x 28-byte offsets (`0, 28, 56, 84`).
        for (i, &va) in observed_stub_vas.iter().enumerate() {
            assert_eq!(va, PAD_BASE + (i % 4) * 28, "iteration {i}");
        }
        assert!(hooks.is_empty());
        assert_eq!(arena.quarantine_len(), 4);
    }
}
