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
//! - [`HookManager::remove`] detaches the hook's target and optional overflow patches (restoring
//!   only that hook's displaced bytes when sibling hooks remain on the page, or dropping the
//!   shared [`Shadow`] when its refcount reaches zero) strictly BEFORE returning the stub slot to
//!   [`HookArena`].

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

/// Assembles the trampoline stub bytes matching `hook.cpp:31-55`:
/// `pre` + optional `monitor` + relocated `orig_bytes` + `post` + `abs_jmp(return_va)`.
fn collect_stub_bytes(
    pre: &[u8],
    orig_bytes: &[u8],
    post: &[u8],
    return_va: usize,
    monitor: bool,
) -> Option<Vec<u8>> {
    let monitor_len = if monitor {
        encode::MONITOR_STUB_SIZE
    } else {
        0
    };
    let total = pre
        .len()
        .checked_add(monitor_len)?
        .checked_add(orig_bytes.len())?
        .checked_add(post.len())?
        .checked_add(encode::ABS_JMP_SIZE)?;

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(pre);
    if monitor {
        out.extend_from_slice(&encode::encode_monitor_stub());
    }
    out.extend_from_slice(orig_bytes);
    out.extend_from_slice(post);
    out.extend_from_slice(&encode::encode_abs_jmp(return_va));
    Some(out)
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
    /// `arena` and patching the target entry page(s) under `kernel.curr_cr3`.
    ///
    /// Multiple non-overlapping hooks on the same 4 KiB physical page share one [`Shadow`] page:
    /// Ring -1 `hook_add` runs only when the first hook on that page GPA is installed.
    ///
    /// # Safety
    /// - Compatible `hyperv-attachment` must be active in Ring -1.
    /// - `kernel.curr_cr3` must reflect valid, live guest kernel mappings for `target_va`.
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
        let curr_cr3 = kernel.curr_cr3;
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
                unsafe { crate::hypercall::translate_va(curr_cr3, page_va) }
            },
            |page_va, page_gpa, off, patch| {
                // SAFETY: Forwarded to `HookManager::install` caller contract.
                unsafe { Shadow::create_for_gpa(curr_cr3, page_va, page_gpa, off, patch) }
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

        let Some(stub) = collect_stub_bytes(pre, &orig.bytes, post, return_va, monitor) else {
            crate::log_err!("hook::install: stub size overflow");
            return false;
        };
        let stub_size = stub.len();

        let Some(slot) = arena.alloc(stub_size) else {
            return false;
        };
        let stub_va = slot.va;
        slot.bytes.copy_from_slice(&stub);

        // Relocated original bytes sit immediately after `pre` and the optional monitor stub
        // (`hook.cpp:122-123`).
        let orig_off = pre.len() + if monitor { encode::MONITOR_STUB_SIZE } else { 0 };

        if !orig_bytes::resolve_fixups(slot.bytes, orig_off, &orig.fixups, stub_va) {
            arena.free(stub_va, stub_size);
            return false;
        }

        let Some((target, overflow)) = self.redirect_entry(
            target_va,
            stub_va,
            &fallback_orig,
            &mut translate_page,
            &mut create_shadow,
        ) else {
            arena.free(stub_va, stub_size);
            return false;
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
    /// (and any zero-refcount [`Shadow`] pages dropped) strictly BEFORE `free_slot` returns the
    /// trampoline slot to `arena`.
    pub fn remove_with<F>(
        &mut self,
        arena: &mut HookArena,
        target_va: usize,
        free_slot: F,
    ) -> bool
    where
        F: FnOnce(&mut HookArena, usize, usize),
    {
        let Some(rec) = self.records.remove(&target_va) else {
            crate::log_err!("hook::remove: not hooked");
            return false;
        };

        let stub_va = rec.stub_va;
        let stub_size = rec.stub_size;
        self.detach_page_patch(rec.target);
        if let Some(overflow) = rec.overflow {
            self.detach_page_patch(overflow);
        }
        free_slot(arena, stub_va, stub_size);
        true
    }

    /// Translates and pre-validates target (and optional overflow) pages, then attaches the
    /// 14-byte entry jump, rolling back page 0 cleanly if attaching the overflow page fails.
    fn redirect_entry<TranslatePage, CreateShadow>(
        &mut self,
        target_va: usize,
        stub_va: usize,
        fallback_orig: &[u8; encode::ABS_JMP_SIZE],
        translate_page: &mut TranslatePage,
        create_shadow: &mut CreateShadow,
    ) -> Option<(PagePatch, Option<PagePatch>)>
    where
        TranslatePage: FnMut(u64) -> u64,
        CreateShadow: FnMut(u64, u64, usize, &[u8]) -> Option<Shadow>,
    {
        let entry = encode::encode_abs_jmp(stub_va);
        let page0_va = arch::page_base(target_va);
        let off0 = target_va & (PAGE_SIZE_USIZE - 1);
        let len0 = entry.len().min(PAGE_SIZE_USIZE - off0);

        let overflow_span = if len0 < entry.len() {
            let page1_va = page0_va.checked_add(PAGE_SIZE_USIZE)?;
            Some((page1_va, 0usize, entry.len() - len0))
        } else {
            None
        };

        let page0_gpa = page_align_gpa(translate_page(page0_va as u64));
        if page0_gpa == 0 {
            crate::log_err!("hook: failed to translate target page {:#x}", page0_va);
            return None;
        }
        if !self.can_attach_to_existing(page0_va as u64, page0_gpa, off0, len0) {
            return None;
        }

        let overflow_gpa = if let Some((page1_va, off1, len1)) = overflow_span {
            let gpa1 = page_align_gpa(translate_page(page1_va as u64));
            if gpa1 == 0 {
                crate::log_err!("hook: failed to translate overflow page {:#x}", page1_va);
                return None;
            }
            if !self.can_attach_to_existing(page1_va as u64, gpa1, off1, len1) {
                return None;
            }
            Some(gpa1)
        } else {
            None
        };

        let target = self.attach_page_patch(
            page0_va as u64,
            page0_gpa,
            off0,
            &entry[..len0],
            &fallback_orig[..len0],
            create_shadow,
        )?;

        let overflow = if let Some((page1_va, off1, len1)) = overflow_span {
            let page1_gpa = overflow_gpa?;
            let Some(ov) = self.attach_page_patch(
                page1_va as u64,
                page1_gpa,
                off1,
                &entry[len0..len0 + len1],
                &fallback_orig[len0..len0 + len1],
                create_shadow,
            ) else {
                self.detach_page_patch(target);
                return None;
            };
            Some(ov)
        } else {
            None
        };

        Some((target, overflow))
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
            crate::log_err!("hook: shared shadow page {:#x} is not writable", page_gpa);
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

    /// Composes `patch` into an existing shared [`Shadow`] for `page_gpa` (incrementing its
    /// refcount without invoking `create_shadow` / Ring -1 `hook_add`), or creates a new
    /// [`Shadow`] with `refcount = 1` when `page_gpa` is not yet shadowed.
    fn attach_page_patch<CreateShadow>(
        &mut self,
        page_va: u64,
        page_gpa: u64,
        off: usize,
        patch: &[u8],
        fallback_orig: &[u8],
        create_shadow: &mut CreateShadow,
    ) -> Option<PagePatch>
    where
        CreateShadow: FnMut(u64, u64, usize, &[u8]) -> Option<Shadow>,
    {
        debug_assert!(page_gpa != 0 && (page_gpa & (arch::PAGE_SIZE - 1)) == 0);
        debug_assert!(!patch.is_empty() && patch.len() <= encode::ABS_JMP_SIZE);
        debug_assert_eq!(patch.len(), fallback_orig.len());

        let patch_end = off.checked_add(patch.len())?;
        if patch_end > PAGE_SIZE_USIZE {
            crate::log_err!(
                "hook: patch out of bounds on page {:#x} (off={:#x}, len={:#x})",
                page_va,
                off,
                patch.len()
            );
            return None;
        }

        if let Some(shared) = self.shadows.get_mut(&page_gpa) {
            if shared.overlaps(off, patch.len()) {
                crate::log_err!(
                    "hook: patch at {:#x}+{:#x}..{:#x} overlaps existing hook on page GPA {:#x}",
                    page_va,
                    off,
                    patch_end,
                    page_gpa
                );
                return None;
            }
            let next_refcount = shared.refcount.checked_add(1)?;
            let Some(slice) = shared.shadow.as_mut_slice() else {
                crate::log_err!("hook: shared shadow page {:#x} is not writable", page_gpa);
                return None;
            };
            if patch_end > slice.len() {
                crate::log_err!(
                    "hook: shared shadow page {:#x} shorter than patch end {:#x}",
                    page_gpa,
                    patch_end
                );
                return None;
            }

            let mut orig_bytes = [0u8; encode::ABS_JMP_SIZE];
            orig_bytes[..patch.len()].copy_from_slice(&slice[off..patch_end]);
            slice[off..patch_end].copy_from_slice(patch);

            shared.refcount = next_refcount;
            shared.patches.push((off, patch.len()));
            debug_assert_eq!(shared.refcount, shared.patches.len());

            return Some(PagePatch {
                page_gpa,
                offset: off,
                len: patch.len(),
                orig_bytes,
            });
        }

        let shadow = create_shadow(page_va, page_gpa, off, patch)?;
        let actual_gpa = page_align_gpa(shadow.gpa());
        if actual_gpa == 0 || actual_gpa != page_gpa {
            crate::log_err!(
                "hook: shadow GPA mismatch for {:#x} (expected {:#x}, got {:#x})",
                page_va,
                page_gpa,
                actual_gpa
            );
            return None;
        }

        let mut orig_bytes = [0u8; encode::ABS_JMP_SIZE];
        let saved = shadow.initial_orig_bytes();
        if saved.len() == patch.len() {
            orig_bytes[..patch.len()].copy_from_slice(saved);
        } else {
            orig_bytes[..patch.len()].copy_from_slice(fallback_orig);
        }

        self.shadows.insert(
            page_gpa,
            SharedShadow {
                shadow,
                refcount: 1,
                patches: vec![(off, patch.len())],
            },
        );

        Some(PagePatch {
            page_gpa,
            offset: off,
            len: patch.len(),
            orig_bytes,
        })
    }

    /// Detaches a single-page patch from its shared shadow page.
    ///
    /// - When sibling hooks remain (`refcount > 0`), restores only `patch`'s original bytes in
    ///   place without invoking Ring -1 `hook_remove` and without clobbering other patches.
    /// - When the last hook leaves (`refcount == 0`), removes and drops the [`Shadow`], invoking
    ///   Ring -1 `hook_remove(page_gpa)` strictly before freeing its backing page.
    fn detach_page_patch(&mut self, patch: PagePatch) {
        let remove_page = if let Some(shared) = self.shadows.get_mut(&patch.page_gpa) {
            if let Some(idx) = shared
                .patches
                .iter()
                .position(|&(p_off, p_len)| p_off == patch.offset && p_len == patch.len)
            {
                shared.patches.swap_remove(idx);
            }
            shared.refcount = shared.refcount.saturating_sub(1);
            debug_assert_eq!(shared.refcount, shared.patches.len());

            if shared.refcount == 0 {
                true
            } else {
                if let Some(slice) = shared.shadow.as_mut_slice()
                    && let Some(end) = patch.offset.checked_add(patch.len)
                    && end <= slice.len()
                {
                    slice[patch.offset..end].copy_from_slice(patch.orig_bytes());
                }
                false
            }
        } else {
            false
        };

        if remove_page {
            // Drops `Shadow`: calls `hook_remove(page_gpa)` strictly before `VirtualFree`.
            let _ = self.shadows.remove(&patch.page_gpa);
        }
    }
}

impl Drop for HookManager {
    fn drop(&mut self) {
        let records = core::mem::take(&mut self.records);
        for (_, rec) in records {
            self.detach_page_patch(rec.target);
            if let Some(overflow) = rec.overflow {
                self.detach_page_patch(overflow);
            }
        }
        debug_assert!(self.shadows.is_empty());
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
    use crate::hook::shadow::TestShadowPage;

    const TEST_CR3: u64 = 0x0000_0001_5555_0000;
    const PAD_BASE: usize = 0xFFFF_F801_2010_0000;
    const PAD_GPA: u64 = 0x0000_0000_1111_0000;
    const SHADOW_GPA_BASE: u64 = 0x0000_0000_2222_0000;

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum HookEvent {
        ShadowCreate {
            page_va: u64,
            off: usize,
            patch_len: usize,
            gpa: u64,
        },
        HookAdd(u64),
        HookRemove(u64),
        VirtualFree(usize),
        ArenaFree {
            stub_va: usize,
            stub_size: usize,
        },
    }

    fn make_recorded_shadow_with_snapshot<F>(
        events: &Rc<RefCell<Vec<HookEvent>>>,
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
        let ev_rem = Rc::clone(events);
        Shadow::create_for_gpa_with(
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
                        fl.borrow_mut().push(HookEvent::VirtualFree(ptr.addr()));
                    })),
                )
            },
            move |_cr3, _va, dst| {
                fill_snapshot(dst);
                true
            },
            move |_cr3, va| {
                if va == page_va {
                    gpa
                } else {
                    SHADOW_GPA_BASE + (gpa & 0xFFFF)
                }
            },
            move |target_gpa, _shadow_gpa| {
                ev_add.borrow_mut().push(HookEvent::HookAdd(target_gpa));
                true
            },
            Some(Box::new(move |removed_gpa| {
                ev_rem.borrow_mut().push(HookEvent::HookRemove(removed_gpa));
                true
            })),
        )
        .expect("recorded test shadow must succeed")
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

        let ok = hooks.install_with(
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
        );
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
        expected_stub.extend_from_slice(&encode::encode_monitor_stub());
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
        let page0_ptr = Cell::new(0usize);

        let ok = hooks.install_with(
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
                    let s = make_recorded_shadow(&events, page_va, off, patch, page_gpa, 0xEE);
                    page0_ptr.set(s.as_ptr().addr());
                    Some(s)
                } else {
                    None
                }
            },
        );
        assert!(!ok);
        assert!(!hooks.is_hooked(cross_va));
        assert!(hooks.is_empty());
        assert_eq!(hooks.shadow_page_count(), 0);
        assert_eq!(arena.hole_pairs(), vec![(0, 256)]);

        let captured = events.borrow();
        assert_eq!(captured.len(), 4);
        assert_eq!(
            captured[0],
            HookEvent::ShadowCreate {
                page_va: page0_va,
                off: 0xFF9,
                patch_len: 7,
                gpa: page0_gpa,
            }
        );
        assert_eq!(captured[1], HookEvent::HookAdd(page0_gpa));
        assert_eq!(captured[2], HookEvent::HookRemove(page0_gpa));
        assert_eq!(captured[3], HookEvent::VirtualFree(page0_ptr.get()));
        drop(captured);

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

        assert!(hooks.install_with(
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
        ));

        let (target_ptr, overflow_ptr, stub_va, stub_size) = {
            let rec = hooks.get(cross_va).expect("cross-page record");
            let ov_gpa = rec.overflow.expect("overflow").page_gpa;
            (
                hooks.shadow(rec.target.page_gpa).unwrap().as_ptr().addr(),
                hooks.shadow(ov_gpa).unwrap().as_ptr().addr(),
                rec.stub_va,
                rec.stub_size,
            )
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
        assert_eq!(arena.hole_pairs(), vec![(0, 256)]);

        // Exact drop-before-arena-free witness:
        // target unhook -> target free -> overflow unhook -> overflow free -> arena.free!
        assert_eq!(
            *events.borrow(),
            vec![
                HookEvent::HookRemove(page0_gpa),
                HookEvent::VirtualFree(target_ptr),
                HookEvent::HookRemove(page1_gpa),
                HookEvent::VirtualFree(overflow_ptr),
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
            let pad_ptr = pad.as_ptr().addr();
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

            let single_ptr = state
                .hooks
                .shadow(single_gpa)
                .expect("single shadow")
                .as_ptr()
                .addr();
            let cross0_ptr = state
                .hooks
                .shadow(cross0_gpa)
                .expect("cross0 shadow")
                .as_ptr()
                .addr();
            let cross1_ptr = state
                .hooks
                .shadow(cross1_gpa)
                .expect("cross1 shadow")
                .as_ptr()
                .addr();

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
            assert_eq!(log.len(), 8);

            let pos = |ev: HookEvent| {
                log.iter()
                    .position(|x| *x == ev)
                    .unwrap_or_else(|| panic!("missing event {ev:?} in {log:?}"))
            };

            // Every shadow removes its hook strictly before freeing its own backing page.
            let p_single_rem = pos(HookEvent::HookRemove(single_gpa));
            let p_single_free = pos(HookEvent::VirtualFree(single_ptr));
            assert!(p_single_rem < p_single_free);

            let p_cross0_rem = pos(HookEvent::HookRemove(cross0_gpa));
            let p_cross0_free = pos(HookEvent::VirtualFree(cross0_ptr));
            let p_cross1_rem = pos(HookEvent::HookRemove(cross1_gpa));
            let p_cross1_free = pos(HookEvent::VirtualFree(cross1_ptr));
            assert!(p_cross0_rem < p_cross0_free);
            assert!(p_cross1_rem < p_cross1_free);
            assert!(p_cross0_free < p_cross1_rem);

            // Pad arena shadow teardown MUST be strictly last (indices 6 and 7).
            let p_pad_rem = pos(HookEvent::HookRemove(PAD_GPA));
            let p_pad_free = pos(HookEvent::VirtualFree(pad_ptr));
            assert_eq!(p_pad_rem, 6);
            assert_eq!(p_pad_free, 7);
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

            // Install Hook A (first on `page_gpa` -> creates shared shadow and calls `hook_add` once).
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

            // Install Hook B (same 4 KiB page GPA -> composes into existing shadow without
            // allocating a second shadow or calling `hook_add` again).
            assert!(hooks.install_with(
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
                    panic!("second hook on same page GPA must reuse existing shadow");
                },
            ));

            assert_eq!(create_count.get(), 1);
            assert_eq!(hooks.len(), 2);
            assert!(hooks.is_hooked(va_a));
            assert!(hooks.is_hooked(va_b));
            assert_eq!(hooks.shadow_page_count(), 1);
            assert_eq!(hooks.shadow_refcount(page_gpa), 2);
            assert_eq!(
                *events.borrow(),
                vec![
                    HookEvent::ShadowCreate {
                        page_va,
                        off: 0x100,
                        patch_len: encode::ABS_JMP_SIZE,
                        gpa: page_gpa,
                    },
                    HookEvent::HookAdd(page_gpa),
                ]
            );

            let rec_a = hooks.get(va_a).expect("hook A").clone();
            let rec_b = hooks.get(va_b).expect("hook B").clone();
            let jmp_a = encode::encode_abs_jmp(rec_a.stub_va);
            let jmp_b = encode::encode_abs_jmp(rec_b.stub_va);
            let shadow_ptr = hooks.shadow(page_gpa).expect("shared shadow").as_ptr().addr();

            // Both 14-byte entry jumps coexist on the same 4 KiB shadow page with untouched bytes intact.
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

            // Remove the first hook: must NOT call `hook_remove` or `VirtualFree`, must restore
            // only its 14 bytes, and must leave the sibling hook active and still patched.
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
            assert_eq!(
                *events.borrow(),
                vec![HookEvent::ArenaFree {
                    stub_va: first_rec.stub_va,
                    stub_size: first_rec.stub_size,
                }],
                "removing first of two hooks on one page must not invoke hook_remove or VirtualFree"
            );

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

            // Remove the second (last) hook: must call `hook_remove` ONCE, strictly before
            // `VirtualFree`, strictly before `arena.free`.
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
            assert_eq!(arena.hole_pairs(), vec![(0, 512)]);
            assert_eq!(
                *events.borrow(),
                vec![
                    HookEvent::HookRemove(page_gpa),
                    HookEvent::VirtualFree(shadow_ptr),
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

        let ptr_a = hooks.shadow(page_a_gpa).unwrap().as_ptr().addr();
        let ptr_b = hooks.shadow(page_b_gpa).unwrap().as_ptr().addr();
        assert_ne!(ptr_a, ptr_b);
        let stub_b_jmp = encode::encode_abs_jmp(hooks.get(va_b).unwrap().stub_va);

        assert_eq!(
            *events.borrow(),
            vec![
                HookEvent::ShadowCreate {
                    page_va: page_a_va,
                    off: 0x100,
                    patch_len: encode::ABS_JMP_SIZE,
                    gpa: page_a_gpa,
                },
                HookEvent::HookAdd(page_a_gpa),
                HookEvent::ShadowCreate {
                    page_va: page_b_va,
                    off: 0x100,
                    patch_len: encode::ABS_JMP_SIZE,
                    gpa: page_b_gpa,
                },
                HookEvent::HookAdd(page_b_gpa),
            ]
        );
        events.borrow_mut().clear();

        // Removing hook A unhooks only page A while page B remains active and patched.
        assert!(hooks.remove(&mut arena, va_a));
        assert_eq!(
            *events.borrow(),
            vec![
                HookEvent::HookRemove(page_a_gpa),
                HookEvent::VirtualFree(ptr_a),
            ]
        );
        assert_eq!(hooks.shadow_page_count(), 1);
        assert_eq!(hooks.shadow_refcount(page_a_gpa), 0);
        assert_eq!(hooks.shadow_refcount(page_b_gpa), 1);
        assert_eq!(
            &hooks.shadow(page_b_gpa).unwrap().as_slice().unwrap()[0x100..0x10E],
            &stub_b_jmp
        );

        events.borrow_mut().clear();
        assert!(hooks.remove(&mut arena, va_b));
        assert_eq!(
            *events.borrow(),
            vec![
                HookEvent::HookRemove(page_b_gpa),
                HookEvent::VirtualFree(ptr_b),
            ]
        );
        assert!(hooks.is_empty());
        assert_eq!(hooks.shadow_page_count(), 0);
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
        // must NOT create any shadow or call `hook_add`.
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
        assert!(events.borrow().is_empty());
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

        // Remove Hook C: restores both halves cleanly without unhooking page0 or page1.
        assert!(hooks.remove(&mut arena, va_cross));
        assert!(events.borrow().is_empty());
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
        // the new overflow shadow on page1 FAILS: rollback must restore page0[0xFF8..] and leave
        // Hook A intact without calling `hook_remove(page0_gpa)`.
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
        assert!(events.borrow().is_empty());
        assert_eq!(hooks.len(), 1);
        assert_eq!(hooks.shadow_refcount(page0_gpa), 1);
        assert_eq!(arena.hole_pairs(), holes_before_fail);
        {
            let p0 = hooks.shadow(page0_gpa).unwrap().as_slice().unwrap();
            assert_eq!(&p0[0x100..0x10E], &jmp_a);
            assert_eq!(&p0[0xFF8..PAGE_SIZE_USIZE], &snap0[0xFF8..PAGE_SIZE_USIZE]);
        }

        // Finally remove Hook A -> unhooks page0 once.
        let ptr0 = hooks.shadow(page0_gpa).unwrap().as_ptr().addr();
        assert!(hooks.remove(&mut arena, va_a));
        assert_eq!(
            *events.borrow(),
            vec![
                HookEvent::HookRemove(page0_gpa),
                HookEvent::VirtualFree(ptr0),
            ]
        );
        assert!(hooks.is_empty());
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
        let pad_ptr = pad.as_ptr().addr();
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
        let shared_ptr = state.hooks.shadow(shared_gpa).unwrap().as_ptr().addr();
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
        assert!(state.hooks.remove(&mut state.arena, va_mid));
        assert_eq!(state.hooks.shadow_refcount(shared_gpa), 3);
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
        assert_eq!(state.hooks.shadow_refcount(shared_gpa), 4);

        // Confirm `hook_add` was called exactly once across all installs/re-hooks on `shared_gpa`.
        assert_eq!(
            *events.borrow(),
            vec![
                HookEvent::ShadowCreate {
                    page_va,
                    off: 0x100,
                    patch_len: encode::ABS_JMP_SIZE,
                    gpa: shared_gpa,
                },
                HookEvent::HookAdd(shared_gpa),
            ]
        );
        events.borrow_mut().clear();

        // 7. Dropping `TestAppState` with 4 hooks sharing `shared_gpa` must call `HookRemove`
        //    ONCE for `shared_gpa` and `VirtualFree` ONCE, strictly before `PAD_GPA` teardown.
        drop(state);
        assert_eq!(
            *events.borrow(),
            vec![
                HookEvent::HookRemove(shared_gpa),
                HookEvent::VirtualFree(shared_ptr),
                HookEvent::HookRemove(PAD_GPA),
                HookEvent::VirtualFree(pad_ptr),
            ]
        );
    }
}
