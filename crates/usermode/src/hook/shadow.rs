//! Owned SLAT shadow page wrapper (`hook::shadow`).
//!
//! Reference source: `reference-hyper-reV/usermode/src/hook/shadow.hpp`.
//!
//! Enforces `docs/PORTING.md` §5 #2, #13, #16, and #67:
//! - No global `static` owners with `Drop`.
//! - Validates `off + patch.len() <= PAGE_SIZE` before allocating or mutating.
//! - On `reset()` and `Drop`, clears `gpa` and calls `hypercall::hook_remove(gpa)`
//!   strictly BEFORE `VirtualAllocBuf::reset()` (`VirtualFree`).

use core::fmt;
#[cfg(test)]
use core::ptr::NonNull;
#[cfg(test)]
use std::alloc::{Layout, alloc_zeroed, dealloc};

use crate::arch::PAGE_SIZE;
use crate::nt::alloc::VirtualAllocBuf;

const PAGE_SIZE_USIZE: usize = PAGE_SIZE as usize;
const PAGE_ALIGN_MASK_U64: u64 = !(PAGE_SIZE - 1);

const _: () = {
    assert!(core::mem::size_of::<usize>() == 8);
    assert!(PAGE_SIZE == 0x1000);
    assert!(PAGE_SIZE_USIZE == 4096);
    assert!(PAGE_ALIGN_MASK_U64 == 0xFFFF_FFFF_FFFF_F000);
};

#[cfg(not(test))]
#[derive(Default)]
struct ShadowMem(VirtualAllocBuf);

#[cfg(not(test))]
impl ShadowMem {
    #[inline]
    fn from_native(buf: VirtualAllocBuf) -> Self {
        Self(buf)
    }

    #[inline]
    fn is_valid(&self) -> bool {
        self.0.is_valid()
    }

    #[inline]
    fn lock(&self) -> bool {
        self.0.lock()
    }

    #[inline]
    fn reset(&mut self) {
        self.0.reset();
    }

    #[inline]
    fn release(&mut self) -> *mut u8 {
        self.0.release()
    }

    #[inline]
    fn as_ptr(&self) -> *const u8 {
        self.0.as_ptr()
    }

    #[inline]
    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.0.as_mut_ptr()
    }

    #[inline]
    fn try_as_slice(&self) -> Option<&[u8]> {
        self.0.try_as_slice()
    }

    #[inline]
    fn try_as_mut_slice(&mut self) -> Option<&mut [u8]> {
        self.0.try_as_mut_slice()
    }
}

#[cfg(test)]
fn test_page_layout(size: usize) -> Option<Layout> {
    if size == 0 || size > isize::MAX as usize {
        return None;
    }
    let rem = size % PAGE_SIZE_USIZE;
    let aligned = if rem == 0 {
        size
    } else {
        size.checked_add(PAGE_SIZE_USIZE - rem)?
    };
    Layout::from_size_align(aligned, PAGE_SIZE_USIZE).ok()
}

#[cfg(test)]
struct TestDeallocGuard {
    ptr: NonNull<u8>,
    layout: Layout,
}

#[cfg(test)]
impl Drop for TestDeallocGuard {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was allocated with `alloc_zeroed(self.layout)` and is freed once.
        unsafe {
            dealloc(self.ptr.as_ptr(), self.layout);
        }
    }
}

/// Host/Miri-safe synthetic backing page used by `Shadow::create_with` in unit tests.
///
/// Uses raw `alloc_zeroed` with page alignment (`4096`) and `NonNull<u8>` so moving
/// `Shadow` never retags the backing pointer under Miri Stacked Borrows.
#[cfg(test)]
pub(crate) struct TestShadowPage {
    ptr: Option<NonNull<u8>>,
    len: usize,
    layout: Layout,
    on_lock: Option<Box<dyn Fn() -> bool>>,
    on_lock_inspect: Option<Box<dyn Fn(*const u8) -> bool>>,
    on_free: Option<Box<dyn FnOnce(*mut u8)>>,
}

#[cfg(test)]
impl TestShadowPage {
    pub(crate) fn new(
        size: usize,
        on_lock: Option<Box<dyn Fn() -> bool>>,
        on_free: Option<Box<dyn FnOnce(*mut u8)>>,
    ) -> Option<Self> {
        let layout = test_page_layout(size)?;
        // SAFETY: `layout.size() >= PAGE_SIZE_USIZE > 0`.
        let raw = unsafe { alloc_zeroed(layout) };
        let ptr = NonNull::new(raw)?;
        Some(Self {
            ptr: Some(ptr),
            len: size,
            layout,
            on_lock,
            on_lock_inspect: None,
            on_free,
        })
    }

    /// Allocates a synthetic page seeded with `initial_byte` and invokes `on_lock_inspect` with
    /// the root backing pointer inside `lock()` so tests can observe pre-fault writes under Miri
    /// without violating Stacked Borrows.
    fn new_with_lock_probe(
        size: usize,
        initial_byte: u8,
        on_lock_inspect: Box<dyn Fn(*const u8) -> bool>,
        on_free: Option<Box<dyn FnOnce(*mut u8)>>,
    ) -> Option<Self> {
        let mut page = Self::new(size, None, on_free)?;
        if let Some(buf) = page.try_as_mut_slice() {
            buf.fill(initial_byte);
        }
        page.on_lock_inspect = Some(on_lock_inspect);
        Some(page)
    }

    /// Reclaims a raw pointer relinquished by `Shadow::release()` in tests so Miri observes
    /// zero memory leaks.
    ///
    /// # Safety
    /// `ptr` must have been allocated by `TestShadowPage::new(size, ..)` and relinquished via
    /// `Shadow::release()`, and must not be dereferenced or freed again after this call.
    pub(crate) unsafe fn dealloc_released(ptr: *mut u8, size: usize) {
        if ptr.is_null() {
            return;
        }
        let layout = test_page_layout(size).expect("released test shadow page has valid layout");
        // SAFETY: Caller guarantees `ptr` came from `alloc_zeroed(layout)` via `TestShadowPage::new`.
        unsafe {
            dealloc(ptr, layout);
        }
    }

    fn is_valid(&self) -> bool {
        self.ptr.is_some()
    }

    fn lock(&self) -> bool {
        let Some(ptr) = self.ptr else {
            return false;
        };
        if let Some(cb) = &self.on_lock_inspect {
            return cb(ptr.as_ptr().cast_const());
        }
        match &self.on_lock {
            Some(cb) => cb(),
            None => true,
        }
    }

    fn reset(&mut self) {
        let ptr = self.ptr.take();
        self.len = 0;
        self.on_lock = None;
        self.on_lock_inspect = None;
        let on_free = self.on_free.take();

        if let Some(ptr) = ptr {
            let _dealloc = TestDeallocGuard {
                ptr,
                layout: self.layout,
            };
            if let Some(cb) = on_free {
                cb(ptr.as_ptr());
            }
        }
    }

    fn release(&mut self) -> *mut u8 {
        let ptr = self.ptr.take();
        self.len = 0;
        self.on_lock = None;
        self.on_lock_inspect = None;
        self.on_free = None;
        ptr.map_or(core::ptr::null_mut(), NonNull::as_ptr)
    }

    fn as_ptr(&self) -> *const u8 {
        self.ptr
            .map_or(core::ptr::null(), |p| p.as_ptr().cast_const())
    }

    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr.map_or(core::ptr::null_mut(), NonNull::as_ptr)
    }

    fn try_as_slice(&self) -> Option<&[u8]> {
        let ptr = self.ptr?;
        // SAFETY: `ptr` owns a live, zero-initialized allocation of at least `self.len` bytes
        // (`<= isize::MAX`), and `&self` prevents conflicting Rust mutation.
        Some(unsafe { core::slice::from_raw_parts(ptr.as_ptr().cast_const(), self.len) })
    }

    fn try_as_mut_slice(&mut self) -> Option<&mut [u8]> {
        let ptr = self.ptr?;
        // SAFETY: `ptr` uniquely owns a live, zero-initialized allocation of at least `self.len`
        // bytes (`<= isize::MAX`), and `&mut self` ensures exclusive Rust access.
        Some(unsafe { core::slice::from_raw_parts_mut(ptr.as_ptr(), self.len) })
    }
}

#[cfg(test)]
impl Drop for TestShadowPage {
    fn drop(&mut self) {
        self.reset();
    }
}

#[cfg(test)]
enum ShadowMem {
    Native(VirtualAllocBuf),
    Test(TestShadowPage),
}

#[cfg(test)]
impl Default for ShadowMem {
    fn default() -> Self {
        Self::Native(VirtualAllocBuf::default())
    }
}

#[cfg(test)]
impl ShadowMem {
    #[inline]
    fn from_native(buf: VirtualAllocBuf) -> Self {
        Self::Native(buf)
    }

    #[inline]
    fn is_valid(&self) -> bool {
        match self {
            Self::Native(buf) => buf.is_valid(),
            Self::Test(page) => page.is_valid(),
        }
    }

    #[inline]
    fn lock(&self) -> bool {
        match self {
            Self::Native(buf) => buf.lock(),
            Self::Test(page) => page.lock(),
        }
    }

    #[inline]
    fn reset(&mut self) {
        match self {
            Self::Native(buf) => buf.reset(),
            Self::Test(page) => page.reset(),
        }
    }

    #[inline]
    fn release(&mut self) -> *mut u8 {
        match self {
            Self::Native(buf) => buf.release(),
            Self::Test(page) => page.release(),
        }
    }

    #[inline]
    fn as_ptr(&self) -> *const u8 {
        match self {
            Self::Native(buf) => buf.as_ptr(),
            Self::Test(page) => page.as_ptr(),
        }
    }

    #[inline]
    fn as_mut_ptr(&mut self) -> *mut u8 {
        match self {
            Self::Native(buf) => buf.as_mut_ptr(),
            Self::Test(page) => page.as_mut_ptr(),
        }
    }

    #[inline]
    fn try_as_slice(&self) -> Option<&[u8]> {
        match self {
            Self::Native(buf) => buf.try_as_slice(),
            Self::Test(page) => page.try_as_slice(),
        }
    }

    #[inline]
    fn try_as_mut_slice(&mut self) -> Option<&mut [u8]> {
        match self {
            Self::Native(buf) => buf.try_as_mut_slice(),
            Self::Test(page) => page.try_as_mut_slice(),
        }
    }
}

/// Move-only RAII owner of a single 4 KiB SLAT shadow page and its active hypervisor hook.
///
/// Dropping or calling [`Shadow::reset`] removes the SLAT hook on `gpa` strictly before
/// freeing the backing allocation (`PORTING.md` §5 #2 & #16).
pub struct Shadow {
    mem: ShadowMem,
    gpa: u64,
    initial_orig: Vec<u8>,
    #[cfg(test)]
    remove_hook: Option<Box<dyn FnOnce(u64) -> bool>>,
}

impl Default for Shadow {
    fn default() -> Self {
        Self {
            mem: ShadowMem::default(),
            gpa: 0,
            initial_orig: Vec::new(),
            #[cfg(test)]
            remove_hook: None,
        }
    }
}

impl fmt::Debug for Shadow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shadow")
            .field("active", &self.is_active())
            .field("gpa", &format_args!("{:#x}", self.gpa))
            .field("ptr", &self.mem.as_ptr())
            .finish()
    }
}

#[allow(clippy::too_many_arguments)]
fn create_core<Alloc, Snapshot, Translate, HookAdd>(
    curr_cr3: u64,
    page_va: u64,
    expected_target_gpa: Option<u64>,
    off: usize,
    patch: &[u8],
    alloc_page: Alloc,
    snapshot_page: Snapshot,
    mut translate_va: Translate,
    hook_add: HookAdd,
) -> Option<Shadow>
where
    Alloc: FnOnce(usize) -> Option<ShadowMem>,
    Snapshot: FnOnce(u64, u64, *mut u8, usize) -> bool,
    Translate: FnMut(u64, u64) -> u64,
    HookAdd: FnOnce(u64, u64) -> bool,
{
    let Some(patch_end) = off.checked_add(patch.len()) else {
        crate::log_err!("hook: shadow patch offset overflow");
        return None;
    };
    if patch_end > PAGE_SIZE_USIZE {
        crate::log_err!(
            "hook: shadow patch out of bounds (off={:#x}, len={:#x})",
            off,
            patch.len()
        );
        return None;
    }

    let expected_page_gpa = match expected_target_gpa {
        Some(gpa) => {
            let aligned = gpa & PAGE_ALIGN_MASK_U64;
            if aligned == 0 {
                crate::log_err!(
                    "hook: invalid expected target GPA {:#x} for {:#x}",
                    gpa,
                    page_va
                );
                return None;
            }
            Some(aligned)
        }
        None => None,
    };

    let Some(mut mem) = alloc_page(PAGE_SIZE_USIZE) else {
        crate::log_err!("hook: shadow alloc failed");
        return None;
    };

    // Touch every 4 KiB page with a volatile write to fault demand-zero pages into hardware PTEs
    // (`P=0 -> P=1`) before locking and before Ring -1 `hypercall::virt_copy`, because the
    // hypervisor cannot service guest `#PF` (`docs/PORTING.md` §5 #13).
    {
        let Some(dst) = mem.try_as_mut_slice() else {
            crate::log_err!("hook: shadow page is not writable");
            return None;
        };
        let base_ptr = dst.as_mut_ptr();
        for page_off in (0..dst.len()).step_by(PAGE_SIZE_USIZE) {
            // SAFETY: `page_off < dst.len()` lies within the uniquely borrowed writable slice;
            // volatile zero store forces demand-zero page residency without compiler elision.
            unsafe {
                core::ptr::write_volatile(base_ptr.add(page_off), 0u8);
            }
        }
    }

    if !mem.lock() {
        crate::log_err!("hook: shadow lock failed for {:#x}", page_va);
        return None;
    }

    let dst_ptr = mem.as_mut_ptr();
    if !snapshot_page(curr_cr3, page_va, dst_ptr, PAGE_SIZE_USIZE) {
        crate::log_err!("hook: snapshot failed for {:#x}", page_va);
        return None;
    }

    let initial_orig = if !patch.is_empty() {
        let Some(dst) = mem.try_as_mut_slice() else {
            crate::log_err!("hook: shadow page is not writable");
            return None;
        };
        let orig = dst[off..patch_end].to_vec();
        dst[off..patch_end].copy_from_slice(patch);
        orig
    } else {
        Vec::new()
    };

    let shadow_va = mem.as_ptr().expose_provenance() as u64;
    let target_gpa = translate_va(curr_cr3, page_va);
    let shadow_gpa = translate_va(curr_cr3, shadow_va);

    if let Some(expected) = expected_page_gpa {
        let actual_page_gpa = target_gpa & PAGE_ALIGN_MASK_U64;
        if actual_page_gpa == 0 || actual_page_gpa != expected {
            crate::log_err!(
                "hook: shadow target GPA changed for {:#x} (expected {:#x}, got {:#x})",
                page_va,
                expected,
                actual_page_gpa
            );
            return None;
        }
    }

    if target_gpa == 0 || shadow_gpa == 0 || !hook_add(target_gpa, shadow_gpa) {
        crate::log_err!("hook: hook_add failed for {:#x}", page_va);
        return None;
    }

    Some(Shadow {
        mem,
        gpa: target_gpa,
        initial_orig,
        #[cfg(test)]
        remove_hook: None,
    })
}

impl Shadow {
    /// Allocates a 4 KiB shadow page, pre-faults and working-set locks it, snapshots `page_va`
    /// under `curr_cr3`, applies `patch` at `off..off + patch.len()`, translates both pages,
    /// and installs a SLAT shadow hook.
    ///
    /// Returns `None` if `off + patch.len() > PAGE_SIZE`, allocation fails, the backing page is
    /// not writable, `VirtualLock` fails, snapshot fails, either translation returns `0`, or
    /// `hook_add` fails. On failure, any allocated backing page is freed without invoking
    /// `hook_remove`.
    ///
    /// # Safety
    /// - Compatible `hyperv-attachment` must be active in Ring -1.
    /// - `curr_cr3` must be a valid, live guest CR3 for this process and kernel address space.
    /// - `page_va` must refer to a mapped, resident guest code page whose patched copy is
    ///   safe to execute via SLAT redirection.
    pub unsafe fn create(
        curr_cr3: u64,
        page_va: u64,
        off: usize,
        patch: &[u8],
    ) -> Option<Self> {
        create_core(
            curr_cr3,
            page_va,
            None,
            off,
            patch,
            |size| VirtualAllocBuf::new(size).map(ShadowMem::from_native),
            |cr3, va, dst_ptr, len| {
                let dst_va = dst_ptr.expose_provenance() as u64;
                // SAFETY: Caller upholds `Shadow::create`'s hypervisor/CR3/mapping contract.
                // `dst_ptr` points to a freshly committed, pre-faulted, working-set-locked,
                // zero-initialized 4096-byte `VirtualAllocBuf` page with exposed provenance and
                // no live Rust references.
                unsafe { crate::hypercall::virt_copy(cr3, va, cr3, dst_va, len as u64) }
            },
            |cr3, va| {
                // SAFETY: Caller upholds `Shadow::create`'s hypervisor/CR3 contract.
                unsafe { crate::hypercall::translate_va(cr3, va) }
            },
            |target_gpa, shadow_gpa| {
                // SAFETY: Caller upholds `Shadow::create`'s hypervisor/SLAT contract; the
                // backing allocation stays owned by `Shadow` until `hook_remove` completes.
                unsafe { crate::hypercall::hook_add(target_gpa, shadow_gpa) }
            },
        )
    }

    /// Identical to [`Shadow::create`], but additionally verifies that the translated target
    /// page GPA still matches `expected_target_gpa` (4 KiB page-aligned) strictly before
    /// invoking Ring -1 `hook_add`.
    ///
    /// Prevents a page-remapping race from calling `hook_add` on a different physical page
    /// (which might already have an active shared shadow page in `HookManager`).
    ///
    /// # Safety
    /// Same preconditions as [`Shadow::create`].
    pub unsafe fn create_for_gpa(
        curr_cr3: u64,
        page_va: u64,
        expected_target_gpa: u64,
        off: usize,
        patch: &[u8],
    ) -> Option<Self> {
        create_core(
            curr_cr3,
            page_va,
            Some(expected_target_gpa),
            off,
            patch,
            |size| VirtualAllocBuf::new(size).map(ShadowMem::from_native),
            |cr3, va, dst_ptr, len| {
                let dst_va = dst_ptr.expose_provenance() as u64;
                // SAFETY: Caller upholds `Shadow::create_for_gpa`'s hypervisor/CR3/mapping contract.
                // `dst_ptr` points to a freshly committed, pre-faulted, working-set-locked,
                // zero-initialized 4096-byte `VirtualAllocBuf` page with exposed provenance and
                // no live Rust references.
                unsafe { crate::hypercall::virt_copy(cr3, va, cr3, dst_va, len as u64) }
            },
            |cr3, va| {
                // SAFETY: Caller upholds `Shadow::create_for_gpa`'s hypervisor/CR3 contract.
                unsafe { crate::hypercall::translate_va(cr3, va) }
            },
            |target_gpa, shadow_gpa| {
                // SAFETY: Caller upholds `Shadow::create_for_gpa`'s hypervisor/SLAT contract; the
                // backing allocation stays owned by `Shadow` until `hook_remove` completes.
                unsafe { crate::hypercall::hook_add(target_gpa, shadow_gpa) }
            },
        )
    }

    /// Injectable test core sharing the exact creation sequence with [`Shadow::create`]
    /// without invoking Win32 `VirtualAlloc` or live `cpuid` hypercalls.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn create_with<Alloc, Snapshot, Translate, HookAdd>(
        curr_cr3: u64,
        page_va: u64,
        off: usize,
        patch: &[u8],
        alloc_page: Alloc,
        mut snapshot_page: Snapshot,
        translate_va: Translate,
        hook_add: HookAdd,
        remove_hook: Option<Box<dyn FnOnce(u64) -> bool>>,
    ) -> Option<Self>
    where
        Alloc: FnOnce(usize) -> Option<TestShadowPage>,
        Snapshot: FnMut(u64, u64, &mut [u8]) -> bool,
        Translate: FnMut(u64, u64) -> u64,
        HookAdd: FnOnce(u64, u64) -> bool,
    {
        let mut shadow = create_core(
            curr_cr3,
            page_va,
            None,
            off,
            patch,
            |size| alloc_page(size).map(ShadowMem::Test),
            |cr3, va, dst_ptr, len| {
                // SAFETY: `dst_ptr` comes from `TestShadowPage::new(PAGE_SIZE_USIZE, ..)` and
                // owns `len` initialized writable bytes with no active Rust borrows.
                let dst = unsafe { core::slice::from_raw_parts_mut(dst_ptr, len) };
                snapshot_page(cr3, va, dst)
            },
            translate_va,
            hook_add,
        )?;
        shadow.remove_hook = remove_hook;
        Some(shadow)
    }

    /// Injectable test core sharing the exact creation sequence with [`Shadow::create_for_gpa`].
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn create_for_gpa_with<Alloc, Snapshot, Translate, HookAdd>(
        curr_cr3: u64,
        page_va: u64,
        expected_target_gpa: u64,
        off: usize,
        patch: &[u8],
        alloc_page: Alloc,
        mut snapshot_page: Snapshot,
        translate_va: Translate,
        hook_add: HookAdd,
        remove_hook: Option<Box<dyn FnOnce(u64) -> bool>>,
    ) -> Option<Self>
    where
        Alloc: FnOnce(usize) -> Option<TestShadowPage>,
        Snapshot: FnMut(u64, u64, &mut [u8]) -> bool,
        Translate: FnMut(u64, u64) -> u64,
        HookAdd: FnOnce(u64, u64) -> bool,
    {
        let mut shadow = create_core(
            curr_cr3,
            page_va,
            Some(expected_target_gpa),
            off,
            patch,
            |size| alloc_page(size).map(ShadowMem::Test),
            |cr3, va, dst_ptr, len| {
                // SAFETY: `dst_ptr` comes from `TestShadowPage::new(PAGE_SIZE_USIZE, ..)` and
                // owns `len` initialized writable bytes with no active Rust borrows.
                let dst = unsafe { core::slice::from_raw_parts_mut(dst_ptr, len) };
                snapshot_page(cr3, va, dst)
            },
            translate_va,
            hook_add,
        )?;
        shadow.remove_hook = remove_hook;
        Some(shadow)
    }

    /// Returns `true` if this shadow owns an active SLAT hook (`gpa != 0`).
    #[inline]
    pub fn is_active(&self) -> bool {
        self.gpa != 0
    }

    /// Returns the hooked target guest physical address, or `0` when inactive.
    #[inline]
    pub fn gpa(&self) -> u64 {
        self.gpa
    }

    /// Returns the unmodified snapshot bytes overwritten by the initial `patch` applied during
    /// [`Shadow::create`] / [`Shadow::create_for_gpa`], or an empty slice when no initial patch
    /// was applied or after [`Shadow::reset`] / [`Shadow::release`].
    #[inline]
    pub fn initial_orig_bytes(&self) -> &[u8] {
        &self.initial_orig
    }

    /// Relinquishes ownership of both the SLAT hook and its backing allocation without
    /// calling `hook_remove` or `VirtualFree`, leaving them in place.
    ///
    /// Returns `(backing_ptr, target_gpa)` (or `(null_mut(), 0)` when already empty).
    #[must_use]
    pub fn release(&mut self) -> (*mut u8, u64) {
        let gpa = core::mem::replace(&mut self.gpa, 0);
        self.initial_orig.clear();
        #[cfg(test)]
        let _remove_hook = self.remove_hook.take();
        let ptr = self.mem.release();
        (ptr, gpa)
    }

    /// Removes the active SLAT shadow hook (if any) strictly BEFORE freeing the backing page.
    ///
    /// Clears `self.gpa` before invoking `hook_remove` so repeated `reset()` calls or an
    /// unwind during teardown never remove the same hook twice.
    pub fn reset(&mut self) {
        let gpa = core::mem::replace(&mut self.gpa, 0);
        self.initial_orig.clear();
        #[cfg(test)]
        let remove_hook = self.remove_hook.take();

        if gpa != 0 {
            #[cfg(not(test))]
            {
                // SAFETY: `self` exclusively owns the active SLAT hook on `gpa` installed by
                // `Shadow::create`; `hook_remove` completes strictly before `self.mem.reset()`
                // frees the backing page (`PORTING.md` §5 #2 & #16).
                let _ = unsafe { crate::hypercall::hook_remove(gpa) };
            }
            #[cfg(test)]
            {
                if let Some(remover) = remove_hook {
                    let _ = remover(gpa);
                } else {
                    // SAFETY: Native-backed test `Shadow` forwards to `hypercall::hook_remove`
                    // strictly before `self.mem.reset()`.
                    let _ = unsafe { crate::hypercall::hook_remove(gpa) };
                }
            }
        }

        self.mem.reset();
    }

    /// Returns a read-only view of the 4 KiB shadow page, or `None` when empty/reset.
    #[inline]
    pub fn as_slice(&self) -> Option<&[u8]> {
        if !self.mem.is_valid() {
            return None;
        }
        self.mem.try_as_slice()
    }

    /// Returns a mutable view of the 4 KiB shadow page, or `None` when empty/reset.
    #[inline]
    pub fn as_mut_slice(&mut self) -> Option<&mut [u8]> {
        if !self.mem.is_valid() {
            return None;
        }
        self.mem.try_as_mut_slice()
    }

    /// Returns a raw const pointer to the shadow page, or null when empty/reset.
    #[inline]
    pub fn as_ptr(&self) -> *const u8 {
        self.mem.as_ptr()
    }

    /// Returns a raw mutable pointer to the shadow page, or null when empty/reset.
    #[inline]
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.mem.as_mut_ptr()
    }
}

impl Drop for Shadow {
    fn drop(&mut self) {
        self.reset();
    }
}

#[cfg(test)]
mod tests {
    use core::cell::{Cell, RefCell};
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::rc::Rc;

    use super::{PAGE_SIZE_USIZE, Shadow, TestShadowPage};

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum ShadowEvent {
        Alloc(usize),
        Lock,
        Snapshot { cr3: u64, page_va: u64, len: usize },
        Translate { cr3: u64, va: u64 },
        HookAdd { target_gpa: u64, shadow_gpa: u64 },
        HookRemove(u64),
        VirtualFree(usize),
    }

    const TEST_CR3: u64 = 0x0000_0001_2345_6000;
    const TEST_PAGE_VA: u64 = 0xFFFF_F801_2000_4000;
    const TEST_TARGET_GPA: u64 = 0x0000_0000_8888_4000;
    const TEST_SHADOW_GPA: u64 = 0x0000_0000_9999_5000;

    fn make_recording_shadow(
        events: &Rc<RefCell<Vec<ShadowEvent>>>,
        off: usize,
        patch: &[u8],
        fill_byte: u8,
        lock_result: bool,
    ) -> Option<Shadow> {
        let ev_alloc = Rc::clone(events);
        let ev_lock = Rc::clone(events);
        let ev_free = Rc::clone(events);
        let ev_snap = Rc::clone(events);
        let ev_trans = Rc::clone(events);
        let ev_add = Rc::clone(events);
        let ev_rem = Rc::clone(events);

        Shadow::create_with(
            TEST_CR3,
            TEST_PAGE_VA,
            off,
            patch,
            move |size| {
                ev_alloc.borrow_mut().push(ShadowEvent::Alloc(size));
                let lock_log = Rc::clone(&ev_lock);
                let free_log = Rc::clone(&ev_free);
                TestShadowPage::new(
                    size,
                    Some(Box::new(move || {
                        lock_log.borrow_mut().push(ShadowEvent::Lock);
                        lock_result
                    })),
                    Some(Box::new(move |ptr| {
                        free_log
                            .borrow_mut()
                            .push(ShadowEvent::VirtualFree(ptr.addr()));
                    })),
                )
            },
            move |cr3, page_va, dst| {
                assert!(
                    dst.iter().all(|&b| b == 0),
                    "fresh shadow page must be zero-initialized before snapshot"
                );
                ev_snap.borrow_mut().push(ShadowEvent::Snapshot {
                    cr3,
                    page_va,
                    len: dst.len(),
                });
                dst.fill(fill_byte);
                true
            },
            move |cr3, va| {
                ev_trans.borrow_mut().push(ShadowEvent::Translate { cr3, va });
                if va == TEST_PAGE_VA {
                    TEST_TARGET_GPA
                } else {
                    TEST_SHADOW_GPA
                }
            },
            move |target_gpa, shadow_gpa| {
                ev_add.borrow_mut().push(ShadowEvent::HookAdd {
                    target_gpa,
                    shadow_gpa,
                });
                true
            },
            Some(Box::new(move |gpa| {
                ev_rem.borrow_mut().push(ShadowEvent::HookRemove(gpa));
                true
            })),
        )
    }

    #[test]
    fn default_empty_shadow_is_inactive_and_idempotent() {
        let mut s = Shadow::default();
        assert!(!s.is_active());
        assert_eq!(s.gpa(), 0);
        assert!(s.as_ptr().is_null());
        assert!(s.as_mut_ptr().is_null());
        assert!(s.as_slice().is_none());
        assert!(s.as_mut_slice().is_none());
        assert!(!format!("{s:?}").is_empty());

        let (ptr, gpa) = s.release();
        assert!(ptr.is_null());
        assert_eq!(gpa, 0);

        s.reset();
        s.reset();
        drop(s);

        // Non-invoked native codegen retention for production `Shadow::create` and
        // `Shadow::create_for_gpa` (`PORTING.md` §5 #41).
        #[cfg(not(miri))]
        {
            let create_fn: unsafe fn(u64, u64, usize, &[u8]) -> Option<Shadow> = Shadow::create;
            let create_for_gpa_fn: unsafe fn(u64, u64, u64, usize, &[u8]) -> Option<Shadow> =
                Shadow::create_for_gpa;
            let _ = core::hint::black_box(create_fn as *const ());
            let _ = core::hint::black_box(create_for_gpa_fn as *const ());
        }
    }

    #[test]
    fn create_with_rejects_out_of_bounds_and_overflow_before_allocating() {
        let oversized = vec![0x90u8; PAGE_SIZE_USIZE + 1];
        let rejected_cases: [(usize, &[u8]); 6] = [
            (PAGE_SIZE_USIZE, &[0x90]),
            (PAGE_SIZE_USIZE - 1, &[0x90, 0x90]),
            (PAGE_SIZE_USIZE + 1, &[]),
            (usize::MAX, &[0x90]),
            (usize::MAX, &[]),
            (0, &oversized),
        ];

        for (off, patch) in rejected_cases {
            let events = Rc::new(RefCell::new(Vec::new()));
            let res = make_recording_shadow(&events, off, patch, 0xCC, true);
            assert!(
                res.is_none(),
                "off={off:#x} len={:#x} must be rejected",
                patch.len()
            );
            assert!(
                events.borrow().is_empty(),
                "bounds rejection must happen before allocation/snapshot/hypercalls"
            );
        }

        // Exact boundary positive controls: last byte, empty patch at end, and full 4096-byte patch.
        let events_last = Rc::new(RefCell::new(Vec::new()));
        let s_last = make_recording_shadow(&events_last, PAGE_SIZE_USIZE - 1, &[0xAB], 0x11, true)
            .expect("single byte at offset 4095 must succeed");
        let bytes_last = s_last.as_slice().expect("active shadow slice");
        assert!(bytes_last[..PAGE_SIZE_USIZE - 1].iter().all(|&b| b == 0x11));
        assert_eq!(bytes_last[PAGE_SIZE_USIZE - 1], 0xAB);
        drop(s_last);

        let events_end_empty = Rc::new(RefCell::new(Vec::new()));
        let s_end_empty = make_recording_shadow(&events_end_empty, PAGE_SIZE_USIZE, &[], 0x22, true)
            .expect("empty patch at offset 4096 must succeed");
        assert!(
            s_end_empty
                .as_slice()
                .expect("active shadow slice")
                .iter()
                .all(|&b| b == 0x22)
        );
        drop(s_end_empty);

        let full_patch = vec![0x5Au8; PAGE_SIZE_USIZE];
        let events_full = Rc::new(RefCell::new(Vec::new()));
        let s_full = make_recording_shadow(&events_full, 0, &full_patch, 0x33, true)
            .expect("exact 4096-byte patch at offset 0 must succeed");
        assert_eq!(
            s_full.as_slice().expect("active shadow slice"),
            full_patch.as_slice()
        );
        drop(s_full);
    }

    #[test]
    fn create_with_snapshots_patches_and_locks_cleanly() {
        let events = Rc::new(RefCell::new(Vec::new()));
        let patch: [u8; 6] = [0x68, 0x11, 0x22, 0x33, 0x44, 0xC3];
        let off = 0x120usize;

        let mut shadow = make_recording_shadow(&events, off, &patch, 0xE9, true)
            .expect("shadow creation must succeed when prefault and VirtualLock succeed");

        assert!(shadow.is_active());
        assert_eq!(shadow.gpa(), TEST_TARGET_GPA);
        let ptr_addr = shadow.as_ptr().addr();
        assert_ne!(ptr_addr, 0);
        assert_eq!(ptr_addr % PAGE_SIZE_USIZE, 0);
        assert_eq!(shadow.as_mut_ptr().addr(), ptr_addr);

        {
            let slice = shadow.as_slice().expect("active shadow must expose slice");
            assert_eq!(slice.len(), PAGE_SIZE_USIZE);
            assert!(slice[..off].iter().all(|&b| b == 0xE9));
            assert_eq!(&slice[off..off + patch.len()], &patch);
            assert!(slice[off + patch.len()..].iter().all(|&b| b == 0xE9));
        }

        shadow.as_mut_slice().expect("mutable shadow slice")[0] = 0x77;
        assert_eq!(shadow.as_slice().expect("shadow slice")[0], 0x77);

        assert_eq!(
            *events.borrow(),
            vec![
                ShadowEvent::Alloc(PAGE_SIZE_USIZE),
                ShadowEvent::Lock,
                ShadowEvent::Snapshot {
                    cr3: TEST_CR3,
                    page_va: TEST_PAGE_VA,
                    len: PAGE_SIZE_USIZE,
                },
                ShadowEvent::Translate {
                    cr3: TEST_CR3,
                    va: TEST_PAGE_VA,
                },
                ShadowEvent::Translate {
                    cr3: TEST_CR3,
                    va: ptr_addr as u64,
                },
                ShadowEvent::HookAdd {
                    target_gpa: TEST_TARGET_GPA,
                    shadow_gpa: TEST_SHADOW_GPA,
                },
            ]
        );

        drop(shadow);
        assert_eq!(
            events.borrow()[6..],
            [
                ShadowEvent::HookRemove(TEST_TARGET_GPA),
                ShadowEvent::VirtualFree(ptr_addr),
            ]
        );
    }

    #[test]
    fn drop_and_reset_remove_hook_strictly_before_free_and_are_idempotent() {
        // Explicit `reset()` followed by second `reset()` and `drop()`.
        let events = Rc::new(RefCell::new(Vec::new()));
        let mut shadow =
            make_recording_shadow(&events, 0, &[0x90], 0xCC, true).expect("shadow created");
        let ptr_addr = shadow.as_ptr().addr();
        events.borrow_mut().clear();

        shadow.reset();
        assert!(!shadow.is_active());
        assert_eq!(shadow.gpa(), 0);
        assert!(shadow.as_ptr().is_null());
        assert!(shadow.as_mut_ptr().is_null());
        assert!(shadow.as_slice().is_none());
        assert!(shadow.as_mut_slice().is_none());
        assert_eq!(
            *events.borrow(),
            vec![
                ShadowEvent::HookRemove(TEST_TARGET_GPA),
                ShadowEvent::VirtualFree(ptr_addr),
            ]
        );

        shadow.reset();
        drop(shadow);
        assert_eq!(
            events.borrow().len(),
            2,
            "repeated reset and Drop must not re-invoke hook_remove or VirtualFree"
        );

        // Move semantics + direct `Drop` without prior `reset()`.
        let move_events = Rc::new(RefCell::new(Vec::new()));
        let original =
            make_recording_shadow(&move_events, 0x10, &[0xC3], 0x90, true).expect("shadow created");
        let moved_ptr = original.as_ptr().addr();
        let moved = original;
        assert!(moved.is_active());
        assert_eq!(moved.as_ptr().addr(), moved_ptr);
        move_events.borrow_mut().clear();

        drop(moved);
        assert_eq!(
            *move_events.borrow(),
            vec![
                ShadowEvent::HookRemove(TEST_TARGET_GPA),
                ShadowEvent::VirtualFree(moved_ptr),
            ]
        );

        // Unwind safety: if `hook_remove` panics during `reset()`, `gpa` is already cleared
        // so `Drop` frees the backing page once without double-removing the hook.
        let panic_events = Rc::new(RefCell::new(Vec::new()));
        let ev_free = Rc::clone(&panic_events);
        let ev_rem = Rc::clone(&panic_events);
        let mut panicking_shadow = Shadow::create_with(
            TEST_CR3,
            TEST_PAGE_VA,
            0,
            &[],
            move |size| {
                let free_log = Rc::clone(&ev_free);
                TestShadowPage::new(
                    size,
                    None,
                    Some(Box::new(move |ptr| {
                        free_log
                            .borrow_mut()
                            .push(ShadowEvent::VirtualFree(ptr.addr()));
                    })),
                )
            },
            |_cr3, _va, _dst| true,
            |_cr3, va| {
                if va == TEST_PAGE_VA {
                    TEST_TARGET_GPA
                } else {
                    TEST_SHADOW_GPA
                }
            },
            |_t, _s| true,
            Some(Box::new(move |gpa| {
                ev_rem.borrow_mut().push(ShadowEvent::HookRemove(gpa));
                panic!("simulated hook_remove panic");
            })),
        )
        .expect("shadow created");
        let panic_ptr = panicking_shadow.as_ptr().addr();

        let caught = catch_unwind(AssertUnwindSafe(|| {
            panicking_shadow.reset();
        }));
        assert!(caught.is_err());
        assert!(!panicking_shadow.is_active());
        assert_eq!(panicking_shadow.gpa(), 0);
        assert_eq!(
            *panic_events.borrow(),
            vec![ShadowEvent::HookRemove(TEST_TARGET_GPA)]
        );
        // `mem` is still freed cleanly when `panicking_shadow` drops after catch.
        drop(panicking_shadow);
        assert_eq!(
            *panic_events.borrow(),
            vec![
                ShadowEvent::HookRemove(TEST_TARGET_GPA),
                ShadowEvent::VirtualFree(panic_ptr),
            ]
        );
    }

    #[test]
    fn create_with_failures_free_backing_without_calling_hook_remove() {
        // 1. Allocation failure.
        let snap_called = Cell::new(false);
        let rem_called = Rc::new(Cell::new(false));
        let rem_called_cb = Rc::clone(&rem_called);
        let res_alloc = Shadow::create_with(
            TEST_CR3,
            TEST_PAGE_VA,
            0,
            &[0x90],
            |_size| None,
            |_cr3, _va, _dst| {
                snap_called.set(true);
                true
            },
            |_cr3, _va| TEST_TARGET_GPA,
            |_t, _s| true,
            Some(Box::new(move |_gpa| {
                rem_called_cb.set(true);
                true
            })),
        );
        assert!(res_alloc.is_none());
        assert!(!snap_called.get());
        assert!(!rem_called.get());

        // 2. Snapshot failure frees page without translating or calling hook_add/hook_remove.
        let snap_events = Rc::new(RefCell::new(Vec::new()));
        let ev_alloc = Rc::clone(&snap_events);
        let ev_free = Rc::clone(&snap_events);
        let ev_trans = Rc::clone(&snap_events);
        let ev_add = Rc::clone(&snap_events);
        let ev_rem = Rc::clone(&snap_events);
        let res_snap = Shadow::create_with(
            TEST_CR3,
            TEST_PAGE_VA,
            0,
            &[0x90],
            move |size| {
                ev_alloc.borrow_mut().push(ShadowEvent::Alloc(size));
                let fl = Rc::clone(&ev_free);
                TestShadowPage::new(
                    size,
                    None,
                    Some(Box::new(move |ptr| {
                        fl.borrow_mut().push(ShadowEvent::VirtualFree(ptr.addr()));
                    })),
                )
            },
            |_cr3, _va, _dst| false,
            move |cr3, va| {
                ev_trans.borrow_mut().push(ShadowEvent::Translate { cr3, va });
                TEST_TARGET_GPA
            },
            move |target_gpa, shadow_gpa| {
                ev_add.borrow_mut().push(ShadowEvent::HookAdd {
                    target_gpa,
                    shadow_gpa,
                });
                true
            },
            Some(Box::new(move |gpa| {
                ev_rem.borrow_mut().push(ShadowEvent::HookRemove(gpa));
                true
            })),
        );
        assert!(res_snap.is_none());
        assert_eq!(snap_events.borrow().len(), 2);
        assert_eq!(snap_events.borrow()[0], ShadowEvent::Alloc(PAGE_SIZE_USIZE));
        assert!(matches!(
            snap_events.borrow()[1],
            ShadowEvent::VirtualFree(addr) if addr != 0
        ));

        // 3. Target GPA == 0 and Shadow GPA == 0 both reject without calling hook_add or hook_remove.
        for (target_res, shadow_res) in [(0u64, TEST_SHADOW_GPA), (TEST_TARGET_GPA, 0u64)] {
            let trans_events = Rc::new(RefCell::new(Vec::new()));
            let ev_free = Rc::clone(&trans_events);
            let ev_add = Rc::clone(&trans_events);
            let ev_rem = Rc::clone(&trans_events);
            let res = Shadow::create_with(
                TEST_CR3,
                TEST_PAGE_VA,
                0,
                &[0x90],
                move |size| {
                    let fl = Rc::clone(&ev_free);
                    TestShadowPage::new(
                        size,
                        None,
                        Some(Box::new(move |ptr| {
                            fl.borrow_mut().push(ShadowEvent::VirtualFree(ptr.addr()));
                        })),
                    )
                },
                |_cr3, _va, _dst| true,
                move |_cr3, va| {
                    if va == TEST_PAGE_VA {
                        target_res
                    } else {
                        shadow_res
                    }
                },
                move |target_gpa, shadow_gpa| {
                    ev_add.borrow_mut().push(ShadowEvent::HookAdd {
                        target_gpa,
                        shadow_gpa,
                    });
                    true
                },
                Some(Box::new(move |gpa| {
                    ev_rem.borrow_mut().push(ShadowEvent::HookRemove(gpa));
                    true
                })),
            );
            assert!(res.is_none());
            assert_eq!(trans_events.borrow().len(), 1);
            assert!(matches!(
                trans_events.borrow()[0],
                ShadowEvent::VirtualFree(addr) if addr != 0
            ));
        }

        // 4. `hook_add` returns false -> frees backing without calling `hook_remove`.
        let add_events = Rc::new(RefCell::new(Vec::new()));
        let ev_free = Rc::clone(&add_events);
        let ev_add = Rc::clone(&add_events);
        let ev_rem = Rc::clone(&add_events);
        let res_add = Shadow::create_with(
            TEST_CR3,
            TEST_PAGE_VA,
            0,
            &[0xCC],
            move |size| {
                let fl = Rc::clone(&ev_free);
                TestShadowPage::new(
                    size,
                    None,
                    Some(Box::new(move |ptr| {
                        fl.borrow_mut().push(ShadowEvent::VirtualFree(ptr.addr()));
                    })),
                )
            },
            |_cr3, _va, _dst| true,
            |_cr3, va| {
                if va == TEST_PAGE_VA {
                    TEST_TARGET_GPA
                } else {
                    TEST_SHADOW_GPA
                }
            },
            move |target_gpa, shadow_gpa| {
                ev_add.borrow_mut().push(ShadowEvent::HookAdd {
                    target_gpa,
                    shadow_gpa,
                });
                false
            },
            Some(Box::new(move |gpa| {
                ev_rem.borrow_mut().push(ShadowEvent::HookRemove(gpa));
                true
            })),
        );
        assert!(res_add.is_none());
        assert_eq!(add_events.borrow().len(), 2);
        assert_eq!(
            add_events.borrow()[0],
            ShadowEvent::HookAdd {
                target_gpa: TEST_TARGET_GPA,
                shadow_gpa: TEST_SHADOW_GPA,
            }
        );
        assert!(matches!(
            add_events.borrow()[1],
            ShadowEvent::VirtualFree(addr) if addr != 0
        ));
    }

    #[test]
    fn release_relinquishes_ownership_without_unhooking_or_freeing() {
        let events = Rc::new(RefCell::new(Vec::new()));
        let mut shadow =
            make_recording_shadow(&events, 4, &[0xDE, 0xAD], 0x55, true).expect("shadow created");
        let orig_ptr = shadow.as_ptr().addr();
        events.borrow_mut().clear();

        let (raw_ptr, gpa) = shadow.release();
        assert_eq!(raw_ptr.addr(), orig_ptr);
        assert_eq!(gpa, TEST_TARGET_GPA);
        assert!(!shadow.is_active());
        assert_eq!(shadow.gpa(), 0);
        assert!(shadow.as_ptr().is_null());
        assert!(shadow.as_slice().is_none());

        shadow.reset();
        drop(shadow);
        assert!(
            events.borrow().is_empty(),
            "release must prevent both hook_remove and VirtualFree on reset/Drop"
        );

        // Backing remains live until explicitly freed by the caller that took ownership.
        // SAFETY: `raw_ptr` points to a live 4096-byte `TestShadowPage` relinquished by `release`.
        let observed = unsafe { core::slice::from_raw_parts(raw_ptr.cast_const(), 8) };
        assert_eq!(observed, &[0x55, 0x55, 0x55, 0x55, 0xDE, 0xAD, 0x55, 0x55]);

        // SAFETY: `raw_ptr` was allocated by `TestShadowPage::new(PAGE_SIZE_USIZE, ..)` and
        // released above; deallocate once so Miri reports zero leaks.
        unsafe {
            TestShadowPage::dealloc_released(raw_ptr, PAGE_SIZE_USIZE);
        }
    }

    #[test]
    fn create_with_prefaults_page_and_propagates_lock_failure() {
        // 1. When VirtualLock fails: backing page MUST already have been touched/prefaulted
        //    (byte 0 written to 0x00 from nonzero sentinel 0xA5) strictly before `lock()`, and
        //    `Shadow::create_with` MUST propagate failure (`None`) without invoking snapshot,
        //    translate, hook_add, or hook_remove, while freeing the backing page.
        let fail_events = Rc::new(RefCell::new(Vec::new()));
        let byte0_at_lock = Rc::new(Cell::new(None::<u8>));
        let byte1_at_lock = Rc::new(Cell::new(None::<u8>));
        let ev_alloc = Rc::clone(&fail_events);
        let ev_lock = Rc::clone(&fail_events);
        let ev_free = Rc::clone(&fail_events);
        let b0_cb = Rc::clone(&byte0_at_lock);
        let b1_cb = Rc::clone(&byte1_at_lock);
        let snap_called = Cell::new(false);
        let trans_called = Cell::new(false);
        let add_called = Cell::new(false);
        let rem_called = Rc::new(Cell::new(false));
        let rem_cb = Rc::clone(&rem_called);

        let res_lock_fail = Shadow::create_with(
            TEST_CR3,
            TEST_PAGE_VA,
            0,
            &[0x90],
            move |size| {
                ev_alloc.borrow_mut().push(ShadowEvent::Alloc(size));
                let lock_log = Rc::clone(&ev_lock);
                let free_log = Rc::clone(&ev_free);
                let b0 = Rc::clone(&b0_cb);
                let b1 = Rc::clone(&b1_cb);
                TestShadowPage::new_with_lock_probe(
                    size,
                    0xA5,
                    Box::new(move |base| {
                        // SAFETY: `base` is the root 4096-byte allocation pointer; the prefault
                        // `&mut` slice borrow ended strictly before `mem.lock()` ran.
                        unsafe {
                            b0.set(Some(base.read()));
                            b1.set(Some(base.add(1).read()));
                        }
                        lock_log.borrow_mut().push(ShadowEvent::Lock);
                        false
                    }),
                    Some(Box::new(move |ptr| {
                        free_log
                            .borrow_mut()
                            .push(ShadowEvent::VirtualFree(ptr.addr()));
                    })),
                )
            },
            |_cr3, _va, _dst| {
                snap_called.set(true);
                true
            },
            |_cr3, _va| {
                trans_called.set(true);
                TEST_TARGET_GPA
            },
            |_t, _s| {
                add_called.set(true);
                true
            },
            Some(Box::new(move |_gpa| {
                rem_cb.set(true);
                true
            })),
        );

        assert!(
            res_lock_fail.is_none(),
            "VirtualLock failure must propagate as None instead of calling Ring -1 virt_copy"
        );
        assert_eq!(
            byte0_at_lock.get(),
            Some(0x00),
            "backing page must be pre-faulted (volatile 0 write at page offset 0) before VirtualLock"
        );
        assert_eq!(
            byte1_at_lock.get(),
            Some(0xA5),
            "sentinel at offset 1 confirms backing started nonzero and byte 0 was actively written"
        );
        assert!(!snap_called.get(), "snapshot_page must not run when VirtualLock fails");
        assert!(!trans_called.get(), "translate_va must not run when VirtualLock fails");
        assert!(!add_called.get(), "hook_add must not run when VirtualLock fails");
        assert!(!rem_called.get(), "hook_remove must not run when VirtualLock fails");
        let recorded = fail_events.borrow();
        assert_eq!(recorded.len(), 3);
        assert_eq!(recorded[0], ShadowEvent::Alloc(PAGE_SIZE_USIZE));
        assert_eq!(recorded[1], ShadowEvent::Lock);
        assert!(matches!(recorded[2], ShadowEvent::VirtualFree(addr) if addr != 0));
        drop(recorded);

        // 2. Positive control: when VirtualLock succeeds, prefault write occurred strictly before
        //    both `lock()` and `snapshot_page()`, and shadow creation succeeds cleanly.
        let ok_events = Rc::new(RefCell::new(Vec::new()));
        let ok_byte0_at_lock = Rc::new(Cell::new(None::<u8>));
        let ok_byte0_at_snap = Cell::new(None::<u8>);
        let ev_alloc = Rc::clone(&ok_events);
        let ev_lock = Rc::clone(&ok_events);
        let ev_free = Rc::clone(&ok_events);
        let ev_rem = Rc::clone(&ok_events);
        let b0_ok_cb = Rc::clone(&ok_byte0_at_lock);

        let shadow = Shadow::create_with(
            TEST_CR3,
            TEST_PAGE_VA,
            0,
            &[0xC3],
            move |size| {
                ev_alloc.borrow_mut().push(ShadowEvent::Alloc(size));
                let lock_log = Rc::clone(&ev_lock);
                let free_log = Rc::clone(&ev_free);
                let b0 = Rc::clone(&b0_ok_cb);
                TestShadowPage::new_with_lock_probe(
                    size,
                    0x5A,
                    Box::new(move |base| {
                        // SAFETY: Root 4096-byte allocation pointer; no active `&mut` borrow.
                        b0.set(Some(unsafe { base.read() }));
                        lock_log.borrow_mut().push(ShadowEvent::Lock);
                        true
                    }),
                    Some(Box::new(move |ptr| {
                        free_log
                            .borrow_mut()
                            .push(ShadowEvent::VirtualFree(ptr.addr()));
                    })),
                )
            },
            |_cr3, _va, dst| {
                ok_byte0_at_snap.set(Some(dst[0]));
                dst.fill(0x90);
                true
            },
            |_cr3, va| {
                if va == TEST_PAGE_VA {
                    TEST_TARGET_GPA
                } else {
                    TEST_SHADOW_GPA
                }
            },
            |_t, _s| true,
            Some(Box::new(move |gpa| {
                ev_rem.borrow_mut().push(ShadowEvent::HookRemove(gpa));
                true
            })),
        )
        .expect("shadow creation must succeed when prefault and VirtualLock succeed");

        assert_eq!(ok_byte0_at_lock.get(), Some(0x00));
        assert_eq!(ok_byte0_at_snap.get(), Some(0x00));
        assert!(shadow.is_active());
        assert_eq!(shadow.as_slice().unwrap()[0], 0xC3);
        drop(shadow);
    }

    #[test]
    fn initial_orig_bytes_and_create_for_gpa_guard_gpa_mismatch() {
        // 1. Non-uniform snapshot captures exact overwritten bytes in `initial_orig_bytes()`,
        //    and clears them on `reset()` and `release()`.
        let patch = [0xAA, 0xBB, 0xCC, 0xDD];
        let off = 0x120usize;
        let expected_orig: [u8; 4] = [0x20, 0x21, 0x22, 0x23];
        let mut s = Shadow::create_for_gpa_with(
            TEST_CR3,
            TEST_PAGE_VA,
            TEST_TARGET_GPA,
            off,
            &patch,
            |size| TestShadowPage::new(size, None, None),
            |_cr3, _va, dst| {
                for (i, b) in dst.iter_mut().enumerate() {
                    *b = (i & 0xFF) as u8;
                }
                true
            },
            |_cr3, va| {
                if va == TEST_PAGE_VA {
                    TEST_TARGET_GPA
                } else {
                    TEST_SHADOW_GPA
                }
            },
            |_t, _s| true,
            Some(Box::new(|_gpa| true)),
        )
        .expect("matching GPA must succeed");
        assert_eq!(s.initial_orig_bytes(), &expected_orig);
        assert_eq!(&s.as_slice().unwrap()[off..off + 4], &patch);
        s.reset();
        assert!(s.initial_orig_bytes().is_empty());

        // 2. Zero expected GPA rejects before allocating.
        let alloc_called = Cell::new(false);
        assert!(
            Shadow::create_for_gpa_with(
                TEST_CR3,
                TEST_PAGE_VA,
                0,
                0,
                &[0x90],
                |size| {
                    alloc_called.set(true);
                    TestShadowPage::new(size, None, None)
                },
                |_cr3, _va, _dst| true,
                |_cr3, _va| TEST_TARGET_GPA,
                |_t, _s| true,
                Some(Box::new(|_gpa| true)),
            )
            .is_none()
        );
        assert!(!alloc_called.get());

        // 3. Migrated target GPA rejects strictly BEFORE `hook_add` and frees backing without
        //    calling `hook_remove`.
        let events = Rc::new(RefCell::new(Vec::new()));
        let ev_free = Rc::clone(&events);
        let ev_add = Rc::clone(&events);
        let ev_rem = Rc::clone(&events);
        let res = Shadow::create_for_gpa_with(
            TEST_CR3,
            TEST_PAGE_VA,
            TEST_TARGET_GPA,
            0,
            &[0x90],
            move |size| {
                let fl = Rc::clone(&ev_free);
                TestShadowPage::new(
                    size,
                    None,
                    Some(Box::new(move |ptr| {
                        fl.borrow_mut().push(ShadowEvent::VirtualFree(ptr.addr()));
                    })),
                )
            },
            |_cr3, _va, dst| {
                dst.fill(0x55);
                true
            },
            |_cr3, va| {
                if va == TEST_PAGE_VA {
                    TEST_TARGET_GPA + 0x1000
                } else {
                    TEST_SHADOW_GPA
                }
            },
            move |target_gpa, shadow_gpa| {
                ev_add.borrow_mut().push(ShadowEvent::HookAdd {
                    target_gpa,
                    shadow_gpa,
                });
                true
            },
            Some(Box::new(move |gpa| {
                ev_rem.borrow_mut().push(ShadowEvent::HookRemove(gpa));
                true
            })),
        );
        assert!(res.is_none());
        let recorded = events.borrow();
        assert_eq!(recorded.len(), 1);
        assert!(matches!(recorded[0], ShadowEvent::VirtualFree(addr) if addr != 0));
    }
}
