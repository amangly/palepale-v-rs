//! Owned SLAT shadow page handle (`hook::shadow`).
//!
//! Reference source: `reference-hyper-reV/usermode/src/hook/shadow.hpp`.
//!
//! Enforces Ring -1 hidden-heap shadow backing and `docs/PORTING.md` §5 #2, #13, #16, and #67:
//! - No global `static` owners with `Drop`.
//! - Live `SHADOW` backing pages live exclusively inside the Ring -1 hidden heap
//!   (`BootInfo::heap_range`), never in usermode `VirtualAlloc` memory.
//! - Usermode allocates a page-aligned `VirtualAllocBuf` strictly as a **transient staging
//!   buffer** for `HookAdd`, `HookSwap`, and `HookSwapPair` (pre-faulted and `VirtualLock`ed
//!   for the duration of the hypercall, then freed immediately after Ring -1 copies it into a
//!   Ring -1 hidden-heap page).
//! - [`Shadow`] retains only a local 4 KiB working image (`Box<[u8; 4096]>`) for composing
//!   multi-hook patches offline; it is never published to SLAT and never passed to `VirtualFree`.
//! - Validates `off + patch.len() <= PAGE_SIZE` before allocating or mutating.
//! - On `reset()` and `Drop`, clears `gpa`, invokes `hypercall::hook_remove(gpa)` (which queues
//!   deferred epoch-acknowledged reclamation of the Ring -1-owned shadow page), and drops only
//!   the local working image — never calling `VirtualFree` on a live shadow backing.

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
struct StagingMem(VirtualAllocBuf);

#[cfg(not(test))]
impl StagingMem {
    #[inline]
    fn from_native(buf: VirtualAllocBuf) -> Self {
        Self(buf)
    }

    #[inline]
    fn lock(&self) -> bool {
        self.0.lock()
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

/// Host/Miri-safe synthetic transient staging page used by `Shadow::create_with` and
/// `TestShadowOps` in unit tests.
///
/// Uses raw `alloc_zeroed` with page alignment (`4096`) and `NonNull<u8>` so moving
/// `PreparedShadowPage` never retags the staging pointer under Miri Stacked Borrows.
#[cfg(test)]
pub(crate) struct TestShadowPage {
    ptr: Option<NonNull<u8>>,
    len: usize,
    layout: Layout,
    on_lock: Option<Box<dyn Fn() -> bool>>,
    on_lock_inspect: Option<Box<dyn Fn(*const u8) -> bool>>,
    on_read_slice: Option<Box<dyn Fn() -> bool>>,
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
            on_read_slice: None,
            on_free,
        })
    }

    /// Attaches a probe invoked by [`TestShadowPage::try_as_slice`]; returning `false` causes
    /// `try_as_slice` to return `None` to exercise unreadable-staging failure handling.
    fn with_read_slice_probe(mut self, probe: Box<dyn Fn() -> bool>) -> Self {
        self.on_read_slice = Some(probe);
        self
    }

    /// Allocates a synthetic staging page seeded with `initial_byte` and invokes `on_lock_inspect`
    /// with the root backing pointer inside `lock()` so tests can observe pre-fault writes under
    /// Miri without violating Stacked Borrows.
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
        self.on_read_slice = None;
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

    fn as_ptr(&self) -> *const u8 {
        self.ptr
            .map_or(core::ptr::null(), |p| p.as_ptr().cast_const())
    }

    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr.map_or(core::ptr::null_mut(), NonNull::as_ptr)
    }

    fn try_as_slice(&self) -> Option<&[u8]> {
        if let Some(probe) = &self.on_read_slice
            && !probe()
        {
            return None;
        }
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
enum StagingMem {
    Native(VirtualAllocBuf),
    Test(TestShadowPage),
}

#[cfg(test)]
impl StagingMem {
    #[inline]
    fn from_native(buf: VirtualAllocBuf) -> Self {
        Self::Native(buf)
    }

    #[inline]
    fn lock(&self) -> bool {
        match self {
            Self::Native(buf) => buf.lock(),
            Self::Test(page) => page.lock(),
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

/// Injectable transient staging + `HookSwap`/`HookSwapPair` callbacks for test-backed
/// [`Shadow`] instances.
#[cfg(test)]
pub(crate) struct TestShadowOps {
    pub(crate) alloc_staging: Box<dyn Fn(usize) -> Option<TestShadowPage>>,
    pub(crate) hook_swap: Box<dyn Fn(u64, u64, u64) -> bool>,
    pub(crate) hook_swap_pair: Option<Box<dyn Fn(u64, u64, u64, u64, u64) -> bool>>,
}

/// A freshly composed 4 KiB candidate shadow image paired with its transient, pre-faulted,
/// working-set-locked staging buffer ready to hand to Ring -1 via `HookSwap` or `HookSwapPair`.
///
/// The transient staging buffer is freed immediately when [`PreparedShadowPage`] is dropped
/// (either on failure without mutating `Shadow::working_image`, or right after
/// [`Shadow::commit_prepared`] installs `candidate_image` once Ring -1 has copied the bytes into
/// its hidden heap).
pub(crate) struct PreparedShadowPage {
    _staging: StagingMem,
    staging_va: u64,
    candidate_image: Box<[u8; PAGE_SIZE_USIZE]>,
}

/// Move-only RAII handle to a single 4 KiB SLAT shadow hook backed by a Ring -1 hidden-heap page.
///
/// Usermode retains only a local 4 KiB working image (`working_image`) for composing sibling
/// patches offline; it never publishes `working_image` to SLAT and never owns or `VirtualFree`s
/// the live Ring -1 shadow page. Dropping or calling [`Shadow::reset`] invokes
/// `hypercall::hook_remove(gpa)` (triggering Ring -1 deferred epoch-acked reclamation of the
/// hidden-heap page) and releases the local working image.
pub struct Shadow {
    working_image: Option<Box<[u8; PAGE_SIZE_USIZE]>>,
    gpa: u64,
    kernel_cr3: u64,
    initial_orig: Vec<u8>,
    #[cfg(test)]
    is_test_backed: bool,
    #[cfg(test)]
    remove_hook: Option<Box<dyn FnOnce(u64) -> bool>>,
    #[cfg(test)]
    test_ops: Option<TestShadowOps>,
}

impl Default for Shadow {
    fn default() -> Self {
        Self {
            working_image: None,
            gpa: 0,
            kernel_cr3: 0,
            initial_orig: Vec::new(),
            #[cfg(test)]
            is_test_backed: false,
            #[cfg(test)]
            remove_hook: None,
            #[cfg(test)]
            test_ops: None,
        }
    }
}

impl fmt::Debug for Shadow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shadow")
            .field("active", &self.is_active())
            .field("gpa", &format_args!("{:#x}", self.gpa))
            .field("has_working_image", &self.working_image.is_some())
            .finish()
    }
}

#[allow(clippy::too_many_arguments)]
fn create_core<Alloc, Snapshot, Translate, HookAdd>(
    kernel_cr3: u64,
    page_va: u64,
    expected_target_gpa: Option<u64>,
    off: usize,
    patch: &[u8],
    alloc_staging: Alloc,
    snapshot_page: Snapshot,
    mut translate_va: Translate,
    hook_add: HookAdd,
    #[cfg(test)] remove_hook: Option<Box<dyn FnOnce(u64) -> bool>>,
) -> Option<Shadow>
where
    Alloc: FnOnce(usize) -> Option<StagingMem>,
    Snapshot: FnOnce(u64, u64, *mut u8, usize) -> bool,
    Translate: FnMut(u64, u64) -> u64,
    HookAdd: FnOnce(u64, u64, u64) -> bool,
{
    if (page_va & (PAGE_SIZE - 1)) != 0 {
        crate::log_err!("hook: shadow page_va {:#x} is not 4 KiB aligned", page_va);
        return None;
    }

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

    let Some(mut staging) = alloc_staging(PAGE_SIZE_USIZE) else {
        crate::log_err!("hook: shadow staging alloc failed");
        return None;
    };

    #[cfg(test)]
    let is_test_backed = matches!(staging, StagingMem::Test(_));

    // Touch every 4 KiB page with a volatile write to fault demand-zero staging pages into
    // hardware PTEs (`P=0 -> P=1`) before `VirtualLock` and before Ring -1 `virt_copy` /
    // `hook_add`, because the hypervisor cannot service guest `#PF` (`docs/PORTING.md` §5 #13).
    {
        let Some(dst) = staging.try_as_mut_slice() else {
            crate::log_err!("hook: shadow staging page is not writable");
            return None;
        };
        if dst.len() < PAGE_SIZE_USIZE {
            crate::log_err!("hook: shadow staging page shorter than 4 KiB");
            return None;
        }
        let base_ptr = dst.as_mut_ptr();
        for page_off in (0..PAGE_SIZE_USIZE).step_by(PAGE_SIZE_USIZE) {
            // SAFETY: `page_off < PAGE_SIZE_USIZE <= dst.len()` lies within uniquely owned
            // `staging`; volatile zero store forces demand-zero page residency without elision.
            unsafe {
                core::ptr::write_volatile(base_ptr.add(page_off), 0u8);
            }
        }
    }

    if !staging.lock() {
        crate::log_err!("hook: shadow staging lock failed for {:#x}", page_va);
        return None;
    }

    let dst_ptr = staging.as_mut_ptr();
    if !snapshot_page(kernel_cr3, page_va, dst_ptr, PAGE_SIZE_USIZE) {
        crate::log_err!("hook: snapshot failed for {:#x}", page_va);
        return None;
    }

    let initial_orig = if !patch.is_empty() {
        let Some(dst) = staging.try_as_mut_slice() else {
            crate::log_err!("hook: shadow staging page is not writable");
            return None;
        };
        let orig = dst[off..patch_end].to_vec();
        dst[off..patch_end].copy_from_slice(patch);
        orig
    } else {
        Vec::new()
    };

    let target_gpa = translate_va(kernel_cr3, page_va);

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

    if target_gpa == 0 {
        crate::log_err!("hook: hook_add failed for {:#x}", page_va);
        return None;
    }

    // Populate the local 4 KiB working image strictly BEFORE calling `hook_add` so no fallible
    // staging read or heap allocation remains after Ring -1 installs the live SLAT hook.
    let mut working_image = Box::new([0u8; PAGE_SIZE_USIZE]);
    {
        let Some(src) = staging.try_as_slice() else {
            crate::log_err!("hook: shadow staging page is not readable");
            return None;
        };
        if src.len() < PAGE_SIZE_USIZE {
            crate::log_err!("hook: shadow staging page shorter than 4 KiB");
            return None;
        }
        working_image.copy_from_slice(&src[..PAGE_SIZE_USIZE]);
    }

    let staging_va = staging.as_ptr().expose_provenance() as u64;
    if staging_va == 0 || !hook_add(target_gpa, staging_va, PAGE_SIZE_USIZE as u64) {
        crate::log_err!("hook: hook_add failed for {:#x}", page_va);
        return None;
    }

    // Bind ownership of `target_gpa` into the RAII `Shadow` (with `remove_hook` already armed)
    // strictly BEFORE dropping the transient staging buffer so any unwind or failure after
    // `hook_add` removes the live Ring -1 hook rather than leaking it.
    let shadow = Shadow {
        working_image: Some(working_image),
        gpa: target_gpa,
        kernel_cr3,
        initial_orig,
        #[cfg(test)]
        is_test_backed,
        #[cfg(test)]
        remove_hook,
        #[cfg(test)]
        test_ops: None,
    };

    // Ring -1 has already copied the 4 KiB staging image into its own hidden-heap shadow page;
    // release the transient usermode staging allocation immediately.
    drop(staging);

    Some(shadow)
}

impl Shadow {
    /// Allocates a transient 4 KiB staging buffer, pre-faults and working-set locks it, snapshots
    /// `page_va` under `kernel_cr3`, applies `patch` at `off..off + patch.len()`, translates
    /// `page_va -> target_gpa` under `kernel_cr3`, populates the local 4 KiB working image
    /// offline, submits `(target_gpa, staging_va, 4096)` to Ring -1 `hook_add` (which resolves
    /// `staging_va` under the caller's CPL-3 `user_cr3` and populates a Ring -1 hidden-heap shadow
    /// page), and immediately frees the transient staging buffer.
    ///
    /// Returns `None` if `page_va` is not 4 KiB page-aligned, `off + patch.len() > PAGE_SIZE`,
    /// staging allocation fails, the staging page is not writable/readable, `VirtualLock` fails,
    /// snapshot fails, target translation returns `0`, or `hook_add` fails. On pre-`hook_add`
    /// failure, the transient staging page is freed without invoking `hook_remove`; once
    /// `hook_add` succeeds, RAII ownership is armed immediately so any post-add unwind removes the
    /// live Ring -1 hook.
    ///
    /// # Safety
    /// - Compatible `hyperv-attachment` must be active in Ring -1.
    /// - `kernel_cr3` must be a valid, live kernel-capable guest CR3 mapping `page_va`.
    /// - `page_va` must refer to a 4 KiB page-aligned, mapped, resident guest code page whose
    ///   patched copy is safe to execute via SLAT redirection.
    pub unsafe fn create(
        kernel_cr3: u64,
        page_va: u64,
        off: usize,
        patch: &[u8],
    ) -> Option<Self> {
        create_core(
            kernel_cr3,
            page_va,
            None,
            off,
            patch,
            |size| VirtualAllocBuf::new(size).map(StagingMem::from_native),
            |cr3, va, dst_ptr, len| {
                // SAFETY: Caller upholds `Shadow::create`'s hypervisor/CR3/mapping contract.
                // `dst_ptr` points to a freshly committed, pre-faulted, working-set-locked,
                // zero-initialized 4096-byte transient `VirtualAllocBuf` page with no other
                // live Rust references; Ring -1 resolves `dst` under the caller's CPL-3 CR3
                // (`user_cr3`) and `va` under `cr3` (`kernel_cr3`).
                unsafe {
                    let dst = core::slice::from_raw_parts_mut(dst_ptr, len);
                    crate::hypercall::mem_read_locked(0, cr3, va, dst).is_ok()
                }
            },
            |cr3, va| {
                // SAFETY: Caller upholds `Shadow::create`'s hypervisor/CR3 contract.
                unsafe { crate::hypercall::translate_va(cr3, va) }
            },
            |target_gpa, staging_va, staging_len| {
                // SAFETY: Caller upholds `Shadow::create`'s hypervisor/SLAT contract; `staging_va`
                // points to a live, pre-faulted, working-set-locked 4096-byte buffer for the
                // duration of `hook_add`.
                unsafe { crate::hypercall::hook_add(target_gpa, staging_va, staging_len) }
            },
            #[cfg(test)]
            None,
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
        kernel_cr3: u64,
        page_va: u64,
        expected_target_gpa: u64,
        off: usize,
        patch: &[u8],
    ) -> Option<Self> {
        create_core(
            kernel_cr3,
            page_va,
            Some(expected_target_gpa),
            off,
            patch,
            |size| VirtualAllocBuf::new(size).map(StagingMem::from_native),
            |cr3, va, dst_ptr, len| {
                // SAFETY: Caller upholds `Shadow::create_for_gpa`'s hypervisor/CR3/mapping
                // contract. `dst_ptr` points to a freshly committed, pre-faulted,
                // working-set-locked, zero-initialized 4096-byte transient `VirtualAllocBuf` page
                // with no other live Rust references; Ring -1 resolves `dst` under the caller's
                // CPL-3 CR3 (`user_cr3`) and `va` under `cr3` (`kernel_cr3`).
                unsafe {
                    let dst = core::slice::from_raw_parts_mut(dst_ptr, len);
                    crate::hypercall::mem_read_locked(0, cr3, va, dst).is_ok()
                }
            },
            |cr3, va| {
                // SAFETY: Caller upholds `Shadow::create_for_gpa`'s hypervisor/CR3 contract.
                unsafe { crate::hypercall::translate_va(cr3, va) }
            },
            |target_gpa, staging_va, staging_len| {
                // SAFETY: Caller upholds `Shadow::create_for_gpa`'s hypervisor/SLAT contract;
                // `staging_va` points to a live, pre-faulted, working-set-locked 4096-byte buffer
                // for the duration of `hook_add`.
                unsafe { crate::hypercall::hook_add(target_gpa, staging_va, staging_len) }
            },
            #[cfg(test)]
            None,
        )
    }

    /// Injectable test core sharing the exact creation sequence with [`Shadow::create`]
    /// without invoking Win32 `VirtualAlloc` or live `cpuid` hypercalls.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn create_with<Alloc, Snapshot, Translate, HookAdd>(
        kernel_cr3: u64,
        page_va: u64,
        off: usize,
        patch: &[u8],
        alloc_staging: Alloc,
        mut snapshot_page: Snapshot,
        translate_va: Translate,
        hook_add: HookAdd,
        remove_hook: Option<Box<dyn FnOnce(u64) -> bool>>,
    ) -> Option<Self>
    where
        Alloc: FnOnce(usize) -> Option<TestShadowPage>,
        Snapshot: FnMut(u64, u64, &mut [u8]) -> bool,
        Translate: FnMut(u64, u64) -> u64,
        HookAdd: FnOnce(u64, u64, u64) -> bool,
    {
        create_core(
            kernel_cr3,
            page_va,
            None,
            off,
            patch,
            |size| alloc_staging(size).map(StagingMem::Test),
            |cr3, va, dst_ptr, len| {
                // SAFETY: `dst_ptr` comes from `TestShadowPage::new(PAGE_SIZE_USIZE, ..)` and
                // owns `len` initialized writable bytes with no active Rust borrows.
                let dst = unsafe { core::slice::from_raw_parts_mut(dst_ptr, len) };
                snapshot_page(cr3, va, dst)
            },
            translate_va,
            hook_add,
            remove_hook,
        )
    }

    /// Injectable test core sharing the exact creation sequence with [`Shadow::create_for_gpa`].
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn create_for_gpa_with<Alloc, Snapshot, Translate, HookAdd>(
        kernel_cr3: u64,
        page_va: u64,
        expected_target_gpa: u64,
        off: usize,
        patch: &[u8],
        alloc_staging: Alloc,
        mut snapshot_page: Snapshot,
        translate_va: Translate,
        hook_add: HookAdd,
        remove_hook: Option<Box<dyn FnOnce(u64) -> bool>>,
    ) -> Option<Self>
    where
        Alloc: FnOnce(usize) -> Option<TestShadowPage>,
        Snapshot: FnMut(u64, u64, &mut [u8]) -> bool,
        Translate: FnMut(u64, u64) -> u64,
        HookAdd: FnOnce(u64, u64, u64) -> bool,
    {
        create_core(
            kernel_cr3,
            page_va,
            Some(expected_target_gpa),
            off,
            patch,
            |size| alloc_staging(size).map(StagingMem::Test),
            |cr3, va, dst_ptr, len| {
                // SAFETY: `dst_ptr` comes from `TestShadowPage::new(PAGE_SIZE_USIZE, ..)` and
                // owns `len` initialized writable bytes with no active Rust borrows.
                let dst = unsafe { core::slice::from_raw_parts_mut(dst_ptr, len) };
                snapshot_page(cr3, va, dst)
            },
            translate_va,
            hook_add,
            remove_hook,
        )
    }

    /// Attaches injectable transient-staging + `HookSwap`/`HookSwapPair` callbacks for synthetic
    /// test-backed shadows.
    #[cfg(test)]
    pub(crate) fn set_test_ops(&mut self, ops: TestShadowOps) {
        self.test_ops = Some(ops);
    }

    /// Composes a candidate 4 KiB image offline from `self.working_image` with `replacement`
    /// applied at `off..off + replacement.len()` (taking `&self`, so `self.working_image` is
    /// untouched until commit), allocates a transient 4 KiB staging buffer, pre-faults and
    /// working-set locks it, and copies the candidate image into it.
    ///
    /// Returns `Some((prepared, displaced_bytes))` on success, or `None` on bounds, allocation,
    /// or lock failure (automatically freeing the transient staging buffer while leaving `self`
    /// untouched).
    pub(crate) fn prepare_replacement(
        &self,
        off: usize,
        replacement: &[u8],
    ) -> Option<(PreparedShadowPage, Vec<u8>)> {
        if !self.is_active() {
            crate::log_err!("hook: cannot prepare replacement for inactive shadow");
            return None;
        }
        let Some(patch_end) = off.checked_add(replacement.len()) else {
            crate::log_err!("hook: replacement patch offset overflow");
            return None;
        };
        if patch_end > PAGE_SIZE_USIZE {
            crate::log_err!(
                "hook: replacement patch out of bounds (off={:#x}, len={:#x})",
                off,
                replacement.len()
            );
            return None;
        }
        let Some(current) = self.working_image.as_deref() else {
            crate::log_err!("hook: working image missing for shadow GPA {:#x}", self.gpa);
            return None;
        };

        let mut staging = {
            #[cfg(not(test))]
            {
                VirtualAllocBuf::new(PAGE_SIZE_USIZE).map(StagingMem::from_native)?
            }
            #[cfg(test)]
            {
                if self.is_test_backed {
                    let ops = self.test_ops.as_ref()?;
                    (ops.alloc_staging)(PAGE_SIZE_USIZE).map(StagingMem::Test)?
                } else {
                    VirtualAllocBuf::new(PAGE_SIZE_USIZE).map(StagingMem::from_native)?
                }
            }
        };

        // Pre-fault the transient staging page (`P=0 -> P=1`) before `VirtualLock` so Ring -1
        // never sees an unmapped demand-zero PTE (`docs/PORTING.md` §5 #13).
        {
            let Some(dst) = staging.try_as_mut_slice() else {
                crate::log_err!("hook: replacement staging page is not writable");
                return None;
            };
            if dst.len() < PAGE_SIZE_USIZE {
                crate::log_err!("hook: replacement staging page shorter than 4 KiB");
                return None;
            }
            let base_ptr = dst.as_mut_ptr();
            for page_off in (0..PAGE_SIZE_USIZE).step_by(PAGE_SIZE_USIZE) {
                // SAFETY: `page_off < PAGE_SIZE_USIZE <= dst.len()` lies within uniquely owned
                // `staging`; volatile store forces residency before `VirtualLock`.
                unsafe {
                    core::ptr::write_volatile(base_ptr.add(page_off), 0u8);
                }
            }
        }

        if !staging.lock() {
            crate::log_err!("hook: replacement staging lock failed for {:#x}", self.gpa);
            return None;
        }

        let displaced = current[off..patch_end].to_vec();
        let mut candidate_image = Box::new(*current);
        candidate_image[off..patch_end].copy_from_slice(replacement);

        {
            let Some(dst) = staging.try_as_mut_slice() else {
                crate::log_err!("hook: replacement staging page is not writable");
                return None;
            };
            dst[..PAGE_SIZE_USIZE].copy_from_slice(&candidate_image[..]);
        }

        let staging_va = staging.as_ptr().expose_provenance() as u64;
        if staging_va == 0 {
            return None;
        }

        Some((
            PreparedShadowPage {
                _staging: staging,
                staging_va,
                candidate_image,
            },
            displaced,
        ))
    }

    /// Submits `prepared`'s transient staging buffer to Ring -1 via `HcType::HookSwap` without yet
    /// updating `self.working_image`.
    ///
    /// On `true`, Ring -1 has allocated a new hidden-heap shadow page, copied the 4 KiB staging
    /// bytes into it, atomically updated the `SHADOW` leaf PFN, completed its bounded epoch-acked
    /// SLAT shootdown, and scheduled deferred reclamation of the superseded Ring -1-owned page.
    /// Caller then invokes [`Shadow::commit_prepared`] to update `self.working_image` and drop the
    /// transient staging buffer. On `false`, the old Ring -1 shadow page remains live and
    /// `self.working_image` stays unchanged.
    pub(crate) fn publish_replacement(&self, prepared: &PreparedShadowPage) -> bool {
        if !self.is_active() || prepared.staging_va == 0 {
            return false;
        }
        #[cfg(not(test))]
        {
            // SAFETY: `self` owns the active SLAT hook on `self.gpa` and `prepared._staging` is
            // live, pre-faulted, working-set locked, and stays alive across `hook_swap`.
            unsafe {
                crate::hypercall::hook_swap(self.gpa, prepared.staging_va, PAGE_SIZE_USIZE as u64)
            }
        }
        #[cfg(test)]
        {
            if self.is_test_backed {
                let Some(ops) = self.test_ops.as_ref() else {
                    return false;
                };
                (ops.hook_swap)(self.gpa, prepared.staging_va, PAGE_SIZE_USIZE as u64)
            } else {
                // SAFETY: Native-backed test `Shadow` forwards to `hypercall::hook_swap`.
                unsafe {
                    crate::hypercall::hook_swap(
                        self.gpa,
                        prepared.staging_va,
                        PAGE_SIZE_USIZE as u64,
                    )
                }
            }
        }
    }

    /// Submits two distinct offline-prepared transient staging buffers in a single Ring -1
    /// `HcType::HookSwapPair` hypercall (one `HOOKS.write()` critical section and one bounded
    /// epoch-acked SLAT shootdown) without yet mutating either `working_image`.
    pub(crate) fn publish_replacement_pair(
        s0: &Shadow,
        p0: &PreparedShadowPage,
        s1: &Shadow,
        p1: &PreparedShadowPage,
    ) -> bool {
        if !s0.is_active()
            || !s1.is_active()
            || (s0.gpa & PAGE_ALIGN_MASK_U64) == (s1.gpa & PAGE_ALIGN_MASK_U64)
            || p0.staging_va == 0
            || p1.staging_va == 0
        {
            return false;
        }
        #[cfg(not(test))]
        {
            // SAFETY: `s0` and `s1` own distinct active SLAT hooks and both `p0`/`p1` keep their
            // pre-faulted, working-set-locked staging buffers alive across `hook_swap_pair`.
            unsafe {
                crate::hypercall::hook_swap_pair(
                    s0.gpa,
                    p0.staging_va,
                    s1.gpa,
                    p1.staging_va,
                    PAGE_SIZE_USIZE as u64,
                )
            }
        }
        #[cfg(test)]
        {
            match (s0.is_test_backed, s1.is_test_backed) {
                (true, true) => {
                    let Some(ops) = s0.test_ops.as_ref() else {
                        return false;
                    };
                    let Some(pair_fn) = ops.hook_swap_pair.as_ref() else {
                        return false;
                    };
                    pair_fn(
                        s0.gpa,
                        p0.staging_va,
                        s1.gpa,
                        p1.staging_va,
                        PAGE_SIZE_USIZE as u64,
                    )
                }
                (false, false) => {
                    // SAFETY: Native-backed test `Shadow`s forward to `hypercall::hook_swap_pair`.
                    unsafe {
                        crate::hypercall::hook_swap_pair(
                            s0.gpa,
                            p0.staging_va,
                            s1.gpa,
                            p1.staging_va,
                            PAGE_SIZE_USIZE as u64,
                        )
                    }
                }
                _ => false,
            }
        }
    }

    /// Commits an already-published [`PreparedShadowPage`] into `self.working_image` and
    /// immediately drops (frees) the transient staging buffer.
    pub(crate) fn commit_prepared(&mut self, prepared: PreparedShadowPage) {
        self.working_image = Some(prepared.candidate_image);
        drop(prepared._staging);
    }

    /// Convenience single-page replacement: composes the new 4 KiB working image offline into a
    /// transient staging buffer, publishes it to Ring -1 via `HcType::HookSwap`, updates
    /// `self.working_image`, and immediately frees the transient staging buffer.
    ///
    /// Returns the displaced bytes (`orig`) on success, or `None` leaving `self.working_image`
    /// and Ring -1's live hidden-heap shadow page untouched.
    pub(crate) fn replace_patch(&mut self, off: usize, replacement: &[u8]) -> Option<Vec<u8>> {
        let (prepared, displaced) = self.prepare_replacement(off, replacement)?;
        if !self.publish_replacement(&prepared) {
            crate::log_err!("hook: hook_swap failed for GPA {:#x}", self.gpa);
            return None;
        }
        self.commit_prepared(prepared);
        Some(displaced)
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

    /// Relinquishes ownership of the SLAT hook without calling `hook_remove`, leaving the Ring -1
    /// hidden-heap shadow hook installed and dropping the local working image.
    ///
    /// Returns the relinquished `target_gpa` (or `0` when already empty).
    #[must_use]
    pub fn release(&mut self) -> u64 {
        let gpa = core::mem::replace(&mut self.gpa, 0);
        self.kernel_cr3 = 0;
        self.initial_orig.clear();
        self.working_image = None;
        #[cfg(test)]
        {
            self.is_test_backed = false;
            let _remove_hook = self.remove_hook.take();
            let _test_ops = self.test_ops.take();
        }
        gpa
    }

    /// Removes the active SLAT shadow hook (if any) via `hypercall::hook_remove(gpa)` (scheduling
    /// Ring -1 deferred epoch-acked reclamation of the hidden-heap shadow page) and drops the
    /// local working image without ever calling `VirtualFree` on live shadow backing.
    ///
    /// Clears `self.gpa` before invoking `hook_remove` so repeated `reset()` calls or an unwind
    /// during teardown never remove the same hook twice.
    pub fn reset(&mut self) {
        let gpa = core::mem::replace(&mut self.gpa, 0);
        self.kernel_cr3 = 0;
        self.initial_orig.clear();
        self.working_image = None;
        #[cfg(test)]
        let remove_hook = {
            self.is_test_backed = false;
            let _test_ops = self.test_ops.take();
            self.remove_hook.take()
        };

        if gpa != 0 {
            #[cfg(not(test))]
            {
                // SAFETY: `self` exclusively owns the active SLAT hook on `gpa` installed by
                // `Shadow::create`; Ring -1 owns the live shadow backing page and reclaims it
                // strictly after shootdown epoch acknowledgement.
                let _ = unsafe { crate::hypercall::hook_remove(gpa) };
            }
            #[cfg(test)]
            {
                if let Some(remover) = remove_hook {
                    let _ = remover(gpa);
                } else {
                    // SAFETY: Native-backed test `Shadow` forwards to `hypercall::hook_remove`.
                    let _ = unsafe { crate::hypercall::hook_remove(gpa) };
                }
            }
        }
    }

    /// Returns a read-only view of the local 4 KiB working image, or `None` when empty/reset.
    #[inline]
    pub fn as_slice(&self) -> Option<&[u8]> {
        self.working_image.as_deref().map(|b| &b[..])
    }

    /// Returns a mutable view of the local 4 KiB working image, or `None` when empty/reset.
    ///
    /// Note: mutating this local working image does **not** mutate the live Ring -1 hidden-heap
    /// shadow page until published via `HookSwap` (e.g. [`Shadow::replace_patch`]).
    #[inline]
    pub fn as_mut_slice(&mut self) -> Option<&mut [u8]> {
        self.working_image.as_deref_mut().map(|b| &mut b[..])
    }

    /// Returns a raw const pointer to the local 4 KiB working image, or null when empty/reset.
    #[inline]
    pub fn as_ptr(&self) -> *const u8 {
        self.working_image
            .as_deref()
            .map_or(core::ptr::null(), |b| b.as_ptr())
    }

    /// Returns a raw mutable pointer to the local 4 KiB working image, or null when empty/reset.
    #[inline]
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.working_image
            .as_deref_mut()
            .map_or(core::ptr::null_mut(), |b| b.as_mut_ptr())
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

    use super::{PAGE_SIZE_USIZE, Shadow, TestShadowOps, TestShadowPage};

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum ShadowEvent {
        AllocStaging(usize),
        LockStaging,
        Snapshot { cr3: u64, page_va: u64, len: usize },
        Translate { cr3: u64, va: u64 },
        HookAdd {
            target_gpa: u64,
            staging_va: u64,
            staging_len: u64,
        },
        HookRemove(u64),
        FreeStaging(usize),
    }

    const TEST_CR3: u64 = 0x0000_0001_2345_6000;
    const TEST_PAGE_VA: u64 = 0xFFFF_F801_2000_4000;
    const TEST_TARGET_GPA: u64 = 0x0000_0000_8888_4000;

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
                ev_alloc.borrow_mut().push(ShadowEvent::AllocStaging(size));
                let lock_log = Rc::clone(&ev_lock);
                let free_log = Rc::clone(&ev_free);
                TestShadowPage::new(
                    size,
                    Some(Box::new(move || {
                        lock_log.borrow_mut().push(ShadowEvent::LockStaging);
                        lock_result
                    })),
                    Some(Box::new(move |ptr| {
                        free_log
                            .borrow_mut()
                            .push(ShadowEvent::FreeStaging(ptr.addr()));
                    })),
                )
            },
            move |cr3, page_va, dst| {
                assert!(
                    dst.iter().all(|&b| b == 0),
                    "fresh staging page must be zero-initialized before snapshot"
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
                assert_eq!(va, TEST_PAGE_VA, "only target page_va should be translated");
                TEST_TARGET_GPA
            },
            move |target_gpa, staging_va, staging_len| {
                ev_add.borrow_mut().push(ShadowEvent::HookAdd {
                    target_gpa,
                    staging_va,
                    staging_len,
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

        let gpa = s.release();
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
        let bytes_last = s_last.as_slice().expect("active shadow working image");
        assert!(bytes_last[..PAGE_SIZE_USIZE - 1].iter().all(|&b| b == 0x11));
        assert_eq!(bytes_last[PAGE_SIZE_USIZE - 1], 0xAB);
        drop(s_last);

        let events_end_empty = Rc::new(RefCell::new(Vec::new()));
        let s_end_empty = make_recording_shadow(&events_end_empty, PAGE_SIZE_USIZE, &[], 0x22, true)
            .expect("empty patch at offset 4096 must succeed");
        assert!(
            s_end_empty
                .as_slice()
                .expect("active shadow working image")
                .iter()
                .all(|&b| b == 0x22)
        );
        drop(s_end_empty);

        let full_patch = vec![0x5Au8; PAGE_SIZE_USIZE];
        let events_full = Rc::new(RefCell::new(Vec::new()));
        let s_full = make_recording_shadow(&events_full, 0, &full_patch, 0x33, true)
            .expect("exact 4096-byte patch at offset 0 must succeed");
        assert_eq!(
            s_full.as_slice().expect("active shadow working image"),
            full_patch.as_slice()
        );
        drop(s_full);
    }

    #[test]
    fn create_with_stages_transient_buffer_frees_immediately_and_never_virtual_frees_on_drop() {
        let events = Rc::new(RefCell::new(Vec::new()));
        let patch: [u8; 6] = [0x68, 0x11, 0x22, 0x33, 0x44, 0xC3];
        let off = 0x120usize;

        let mut shadow = make_recording_shadow(&events, off, &patch, 0xE9, true)
            .expect("shadow creation must succeed when prefault and VirtualLock succeed");

        assert!(shadow.is_active());
        assert_eq!(shadow.gpa(), TEST_TARGET_GPA);
        assert!(!shadow.as_ptr().is_null());

        {
            let slice = shadow.as_slice().expect("active working image");
            assert_eq!(slice.len(), PAGE_SIZE_USIZE);
            assert!(slice[..off].iter().all(|&b| b == 0xE9));
            assert_eq!(&slice[off..off + patch.len()], &patch);
            assert!(slice[off + patch.len()..].iter().all(|&b| b == 0xE9));
        }

        // Transient staging buffer MUST ALREADY be freed immediately after HookAdd returns,
        // while the live shadow page remains Ring -1-owned!
        let staging_addr = {
            let log = events.borrow();
            assert_eq!(log.len(), 6);
            assert_eq!(log[0], ShadowEvent::AllocStaging(PAGE_SIZE_USIZE));
            assert_eq!(log[1], ShadowEvent::LockStaging);
            assert_eq!(
                log[2],
                ShadowEvent::Snapshot {
                    cr3: TEST_CR3,
                    page_va: TEST_PAGE_VA,
                    len: PAGE_SIZE_USIZE,
                }
            );
            assert_eq!(
                log[3],
                ShadowEvent::Translate {
                    cr3: TEST_CR3,
                    va: TEST_PAGE_VA,
                }
            );
            let va = match log[4] {
                ShadowEvent::HookAdd {
                    target_gpa,
                    staging_va,
                    staging_len,
                } => {
                    assert_eq!(target_gpa, TEST_TARGET_GPA);
                    assert_ne!(staging_va, 0);
                    assert_eq!(staging_va as usize % PAGE_SIZE_USIZE, 0);
                    assert_eq!(staging_len, PAGE_SIZE_USIZE as u64);
                    staging_va as usize
                }
                ref other => panic!("expected HookAdd, got {other:?}"),
            };
            assert_eq!(
                log[5],
                ShadowEvent::FreeStaging(va),
                "transient staging buffer must be freed immediately after HookAdd"
            );
            // Local working image is distinct from the already-freed transient staging page.
            assert_ne!(shadow.as_ptr().addr(), va);
            va
        };
        assert_ne!(staging_addr, 0);

        shadow.as_mut_slice().expect("mutable working image")[0] = 0x77;
        assert_eq!(shadow.as_slice().expect("working image")[0], 0x77);

        // Dropping `shadow` calls `HookRemove` ONLY — ZERO `VirtualFree` of live backing!
        events.borrow_mut().clear();
        drop(shadow);
        assert_eq!(
            *events.borrow(),
            vec![ShadowEvent::HookRemove(TEST_TARGET_GPA)]
        );
    }

    #[test]
    fn drop_and_reset_remove_hook_without_virtual_free_and_are_idempotent() {
        // Explicit `reset()` followed by second `reset()` and `drop()`.
        let events = Rc::new(RefCell::new(Vec::new()));
        let mut shadow =
            make_recording_shadow(&events, 0, &[0x90], 0xCC, true).expect("shadow created");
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
            vec![ShadowEvent::HookRemove(TEST_TARGET_GPA)]
        );

        shadow.reset();
        drop(shadow);
        assert_eq!(
            events.borrow().len(),
            1,
            "repeated reset and Drop must not re-invoke hook_remove or VirtualFree"
        );

        // Move semantics + direct `Drop` without prior `reset()`.
        let move_events = Rc::new(RefCell::new(Vec::new()));
        let original =
            make_recording_shadow(&move_events, 0x10, &[0xC3], 0x90, true).expect("shadow created");
        let moved = original;
        assert!(moved.is_active());
        move_events.borrow_mut().clear();

        drop(moved);
        assert_eq!(
            *move_events.borrow(),
            vec![ShadowEvent::HookRemove(TEST_TARGET_GPA)]
        );

        // Unwind safety: if `hook_remove` panics during `reset()`, `gpa` is already cleared
        // so `Drop` never double-removes the hook.
        let panic_events = Rc::new(RefCell::new(Vec::new()));
        let ev_rem = Rc::clone(&panic_events);
        let mut panicking_shadow = Shadow::create_with(
            TEST_CR3,
            TEST_PAGE_VA,
            0,
            &[],
            |size| TestShadowPage::new(size, None, None),
            |_cr3, _va, _dst| true,
            |_cr3, _va| TEST_TARGET_GPA,
            |_t, _va, _len| true,
            Some(Box::new(move |gpa| {
                ev_rem.borrow_mut().push(ShadowEvent::HookRemove(gpa));
                panic!("simulated hook_remove panic");
            })),
        )
        .expect("shadow created");

        let caught = catch_unwind(AssertUnwindSafe(|| {
            panicking_shadow.reset();
        }));
        assert!(caught.is_err());
        assert!(!panicking_shadow.is_active());
        assert_eq!(panicking_shadow.gpa(), 0);
        assert!(panicking_shadow.as_slice().is_none());
        assert_eq!(
            *panic_events.borrow(),
            vec![ShadowEvent::HookRemove(TEST_TARGET_GPA)]
        );
        drop(panicking_shadow);
        assert_eq!(
            *panic_events.borrow(),
            vec![ShadowEvent::HookRemove(TEST_TARGET_GPA)]
        );
    }

    #[test]
    fn create_with_failures_free_transient_staging_without_calling_hook_remove() {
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
            |_t, _va, _len| true,
            Some(Box::new(move |_gpa| {
                rem_called_cb.set(true);
                true
            })),
        );
        assert!(res_alloc.is_none());
        assert!(!snap_called.get());
        assert!(!rem_called.get());

        // 2. Snapshot failure frees transient staging without translating or calling hook_add/remove.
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
                ev_alloc.borrow_mut().push(ShadowEvent::AllocStaging(size));
                let fl = Rc::clone(&ev_free);
                TestShadowPage::new(
                    size,
                    None,
                    Some(Box::new(move |ptr| {
                        fl.borrow_mut().push(ShadowEvent::FreeStaging(ptr.addr()));
                    })),
                )
            },
            |_cr3, _va, _dst| false,
            move |cr3, va| {
                ev_trans.borrow_mut().push(ShadowEvent::Translate { cr3, va });
                TEST_TARGET_GPA
            },
            move |target_gpa, staging_va, staging_len| {
                ev_add.borrow_mut().push(ShadowEvent::HookAdd {
                    target_gpa,
                    staging_va,
                    staging_len,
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
        assert_eq!(
            snap_events.borrow()[0],
            ShadowEvent::AllocStaging(PAGE_SIZE_USIZE)
        );
        assert!(matches!(
            snap_events.borrow()[1],
            ShadowEvent::FreeStaging(addr) if addr != 0
        ));

        // 3. Target GPA == 0 rejects without calling hook_add or hook_remove and frees staging.
        let trans_events = Rc::new(RefCell::new(Vec::new()));
        let ev_free = Rc::clone(&trans_events);
        let ev_add = Rc::clone(&trans_events);
        let ev_rem = Rc::clone(&trans_events);
        let res_trans = Shadow::create_with(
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
                        fl.borrow_mut().push(ShadowEvent::FreeStaging(ptr.addr()));
                    })),
                )
            },
            |_cr3, _va, _dst| true,
            |_cr3, _va| 0,
            move |target_gpa, staging_va, staging_len| {
                ev_add.borrow_mut().push(ShadowEvent::HookAdd {
                    target_gpa,
                    staging_va,
                    staging_len,
                });
                true
            },
            Some(Box::new(move |gpa| {
                ev_rem.borrow_mut().push(ShadowEvent::HookRemove(gpa));
                true
            })),
        );
        assert!(res_trans.is_none());
        assert_eq!(trans_events.borrow().len(), 1);
        assert!(matches!(
            trans_events.borrow()[0],
            ShadowEvent::FreeStaging(addr) if addr != 0
        ));

        // 4. `hook_add` returns false -> frees transient staging without calling `hook_remove`.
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
                        fl.borrow_mut().push(ShadowEvent::FreeStaging(ptr.addr()));
                    })),
                )
            },
            |_cr3, _va, _dst| true,
            |_cr3, _va| TEST_TARGET_GPA,
            move |target_gpa, staging_va, staging_len| {
                ev_add.borrow_mut().push(ShadowEvent::HookAdd {
                    target_gpa,
                    staging_va,
                    staging_len,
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
        assert!(matches!(
            add_events.borrow()[0],
            ShadowEvent::HookAdd {
                target_gpa: TEST_TARGET_GPA,
                staging_va,
                staging_len: 4096,
            } if staging_va != 0
        ));
        assert!(matches!(
            add_events.borrow()[1],
            ShadowEvent::FreeStaging(addr) if addr != 0
        ));
    }

    #[test]
    fn release_relinquishes_ownership_without_unhooking() {
        let events = Rc::new(RefCell::new(Vec::new()));
        let mut shadow =
            make_recording_shadow(&events, 4, &[0xDE, 0xAD], 0x55, true).expect("shadow created");
        events.borrow_mut().clear();

        let gpa = shadow.release();
        assert_eq!(gpa, TEST_TARGET_GPA);
        assert!(!shadow.is_active());
        assert_eq!(shadow.gpa(), 0);
        assert!(shadow.as_ptr().is_null());
        assert!(shadow.as_slice().is_none());

        shadow.reset();
        drop(shadow);
        assert!(
            events.borrow().is_empty(),
            "release must prevent hook_remove on reset/Drop"
        );
    }

    #[test]
    fn create_with_prefaults_staging_page_and_propagates_lock_failure() {
        // 1. When VirtualLock fails: transient staging page MUST already have been pre-faulted
        //    strictly before `lock()`, and `Shadow::create_with` MUST propagate failure (`None`)
        //    without invoking snapshot, translate, hook_add, or hook_remove, while freeing staging.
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
                ev_alloc.borrow_mut().push(ShadowEvent::AllocStaging(size));
                let lock_log = Rc::clone(&ev_lock);
                let free_log = Rc::clone(&ev_free);
                let b0 = Rc::clone(&b0_cb);
                let b1 = Rc::clone(&b1_cb);
                TestShadowPage::new_with_lock_probe(
                    size,
                    0xA5,
                    Box::new(move |base| {
                        // SAFETY: `base` is the root 4096-byte allocation pointer; the prefault
                        // `&mut` slice borrow ended strictly before `staging.lock()` ran.
                        unsafe {
                            b0.set(Some(base.read()));
                            b1.set(Some(base.add(1).read()));
                        }
                        lock_log.borrow_mut().push(ShadowEvent::LockStaging);
                        false
                    }),
                    Some(Box::new(move |ptr| {
                        free_log
                            .borrow_mut()
                            .push(ShadowEvent::FreeStaging(ptr.addr()));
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
            |_t, _va, _len| {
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
        assert_eq!(byte0_at_lock.get(), Some(0x00));
        assert_eq!(byte1_at_lock.get(), Some(0xA5));
        assert!(!snap_called.get());
        assert!(!trans_called.get());
        assert!(!add_called.get());
        assert!(!rem_called.get());
        let recorded = fail_events.borrow();
        assert_eq!(recorded.len(), 3);
        assert_eq!(recorded[0], ShadowEvent::AllocStaging(PAGE_SIZE_USIZE));
        assert_eq!(recorded[1], ShadowEvent::LockStaging);
        assert!(matches!(recorded[2], ShadowEvent::FreeStaging(addr) if addr != 0));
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
                ev_alloc.borrow_mut().push(ShadowEvent::AllocStaging(size));
                let lock_log = Rc::clone(&ev_lock);
                let free_log = Rc::clone(&ev_free);
                let b0 = Rc::clone(&b0_ok_cb);
                TestShadowPage::new_with_lock_probe(
                    size,
                    0x5A,
                    Box::new(move |base| {
                        // SAFETY: Root 4096-byte allocation pointer; no active `&mut` borrow.
                        b0.set(Some(unsafe { base.read() }));
                        lock_log.borrow_mut().push(ShadowEvent::LockStaging);
                        true
                    }),
                    Some(Box::new(move |ptr| {
                        free_log
                            .borrow_mut()
                            .push(ShadowEvent::FreeStaging(ptr.addr()));
                    })),
                )
            },
            |_cr3, _va, dst| {
                ok_byte0_at_snap.set(Some(dst[0]));
                dst.fill(0x90);
                true
            },
            |_cr3, _va| TEST_TARGET_GPA,
            |_t, _va, _len| true,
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
        //    and clears them on `reset()`.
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
            |_cr3, _va| TEST_TARGET_GPA,
            |_t, _va, _len| true,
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
                |_t, _va, _len| true,
                Some(Box::new(|_gpa| true)),
            )
            .is_none()
        );
        assert!(!alloc_called.get());

        // 3. Migrated target GPA rejects strictly BEFORE `hook_add` and frees transient staging
        //    without calling `hook_remove`.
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
                        fl.borrow_mut().push(ShadowEvent::FreeStaging(ptr.addr()));
                    })),
                )
            },
            |_cr3, _va, dst| {
                dst.fill(0x55);
                true
            },
            |_cr3, _va| TEST_TARGET_GPA + 0x1000,
            move |target_gpa, staging_va, staging_len| {
                ev_add.borrow_mut().push(ShadowEvent::HookAdd {
                    target_gpa,
                    staging_va,
                    staging_len,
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
        assert!(matches!(recorded[0], ShadowEvent::FreeStaging(addr) if addr != 0));
    }

    #[test]
    fn replace_patch_stages_offline_publishes_via_hook_swap_frees_transient_staging_and_leaves_working_image_consistent_on_failure() {
        #[derive(Debug, Clone, PartialEq, Eq)]
        enum SwapEv {
            AllocStaging(usize),
            LockStaging,
            HookSwap {
                target_gpa: u64,
                staging_va: u64,
                staging_len: u64,
            },
            HookRemove(u64),
            FreeStaging(usize),
        }

        let log = Rc::new(RefCell::new(Vec::<SwapEv>::new()));
        let ring1_received = Rc::new(RefCell::new(Vec::<Vec<u8>>::new()));
        let swap_ok = Rc::new(Cell::new(true));

        let make_staging = |log: &Rc<RefCell<Vec<SwapEv>>>, lock_ok: bool| {
            let log_l = Rc::clone(log);
            let log_f = Rc::clone(log);
            TestShadowPage::new(
                PAGE_SIZE_USIZE,
                Some(Box::new(move || {
                    log_l.borrow_mut().push(SwapEv::LockStaging);
                    lock_ok
                })),
                Some(Box::new(move |ptr| {
                    log_f.borrow_mut().push(SwapEv::FreeStaging(ptr.addr()));
                })),
            )
        };

        let log_rem = Rc::clone(&log);
        let log_init_f = Rc::clone(&log);
        let mut shadow = Shadow::create_for_gpa_with(
            TEST_CR3,
            TEST_PAGE_VA,
            TEST_TARGET_GPA,
            0x100,
            &[0x11, 0x22, 0x33, 0x44],
            move |size| {
                assert_eq!(size, PAGE_SIZE_USIZE);
                make_staging(&log_init_f, true)
            },
            |_cr3, _va, dst| {
                for (i, b) in dst.iter_mut().enumerate() {
                    *b = ((i.wrapping_mul(37)) & 0xFF) as u8;
                }
                true
            },
            |_cr3, _va| TEST_TARGET_GPA,
            |_t, _va, _len| true,
            Some(Box::new(move |gpa| {
                log_rem.borrow_mut().push(SwapEv::HookRemove(gpa));
                true
            })),
        )
        .expect("initial shadow");

        let log_a = Rc::clone(&log);
        let log_s = Rc::clone(&log);
        let recv_s = Rc::clone(&ring1_received);
        let ok_s = Rc::clone(&swap_ok);
        shadow.set_test_ops(TestShadowOps {
            alloc_staging: Box::new(move |size| {
                log_a.borrow_mut().push(SwapEv::AllocStaging(size));
                make_staging(&log_a, true)
            }),
            hook_swap: Box::new(move |target_gpa, staging_va, staging_len| {
                assert_eq!(staging_len, PAGE_SIZE_USIZE as u64);
                // Simulate Ring -1 copying the 4 KiB transient staging image into its hidden heap.
                let ptr = core::ptr::with_exposed_provenance::<u8>(staging_va as usize);
                // SAFETY: `staging_va` points to the live locked 4 KiB `TestShadowPage` for the
                // duration of `hook_swap`.
                let copied = unsafe { core::slice::from_raw_parts(ptr, PAGE_SIZE_USIZE).to_vec() };
                recv_s.borrow_mut().push(copied);
                log_s.borrow_mut().push(SwapEv::HookSwap {
                    target_gpa,
                    staging_va,
                    staging_len,
                });
                ok_s.get()
            }),
            hook_swap_pair: None,
        });

        let old_working = shadow.as_slice().unwrap().to_vec();
        log.borrow_mut().clear();

        // 1. Successful replacement: allocates transient staging, locks, passes staging VA + 4096
        //    to HookSwap, updates local working_image, and immediately frees transient staging.
        let displaced = shadow
            .replace_patch(0x200, &[0xAA, 0xBB, 0xCC, 0xDD])
            .expect("replace_patch must succeed");
        assert_eq!(displaced, old_working[0x200..0x204]);

        {
            let cur = shadow.as_slice().unwrap();
            assert_eq!(&cur[0x100..0x104], &[0x11, 0x22, 0x33, 0x44]);
            assert_eq!(&cur[0x200..0x204], &[0xAA, 0xBB, 0xCC, 0xDD]);
            assert_eq!(&cur[..0x100], &old_working[..0x100]);
            assert_eq!(&cur[0x104..0x200], &old_working[0x104..0x200]);
            assert_eq!(&cur[0x204..], &old_working[0x204..]);
            // Ring -1 received the exact composed 4 KiB image.
            assert_eq!(ring1_received.borrow().len(), 1);
            assert_eq!(ring1_received.borrow()[0].as_slice(), cur);
        }

        // Exact event sequence: AllocStaging -> LockStaging -> HookSwap -> FreeStaging(staging_va).
        {
            let evs = log.borrow();
            assert_eq!(evs.len(), 4);
            assert_eq!(evs[0], SwapEv::AllocStaging(PAGE_SIZE_USIZE));
            assert_eq!(evs[1], SwapEv::LockStaging);
            let staging_va = match evs[2] {
                SwapEv::HookSwap {
                    target_gpa: TEST_TARGET_GPA,
                    staging_va,
                    staging_len: 4096,
                } => staging_va as usize,
                ref other => panic!("expected HookSwap, got {other:?}"),
            };
            assert_eq!(evs[3], SwapEv::FreeStaging(staging_va));
        }

        // 2. Failed HookSwap frees ONLY the transient staging page and leaves `working_image`
        //    consistent and completely untouched.
        log.borrow_mut().clear();
        let working_before_fail = shadow.as_slice().unwrap().to_vec();
        swap_ok.set(false);
        assert!(shadow.replace_patch(0x300, &[0xFF, 0xEE]).is_none());
        assert_eq!(shadow.as_slice().unwrap(), working_before_fail.as_slice());
        {
            let evs = log.borrow();
            assert_eq!(evs.len(), 4);
            let staging_va = match evs[2] {
                SwapEv::HookSwap { staging_va, .. } => staging_va as usize,
                ref other => panic!("expected HookSwap, got {other:?}"),
            };
            assert_eq!(evs[3], SwapEv::FreeStaging(staging_va));
        }

        // 3. Dropping `shadow` calls `HookRemove` ONLY — ZERO `VirtualFree` of live backing!
        log.borrow_mut().clear();
        drop(shadow);
        assert_eq!(*log.borrow(), vec![SwapEv::HookRemove(TEST_TARGET_GPA)]);
    }

    #[test]
    fn create_with_rejects_unaligned_page_va_before_allocating() {
        let unaligned_vas: [u64; 6] = [
            TEST_PAGE_VA + 1,
            TEST_PAGE_VA + 0x10,
            TEST_PAGE_VA + 0xFFF,
            0x1,
            0xFFF,
            u64::MAX,
        ];

        for bad_va in unaligned_vas {
            let called = Cell::new(false);
            let res = Shadow::create_with(
                TEST_CR3,
                bad_va,
                0,
                &[0x90],
                |size| {
                    called.set(true);
                    TestShadowPage::new(size, None, None)
                },
                |_cr3, _va, _dst| {
                    called.set(true);
                    true
                },
                |_cr3, _va| {
                    called.set(true);
                    TEST_TARGET_GPA
                },
                |_t, _va, _len| {
                    called.set(true);
                    true
                },
                Some(Box::new(|_gpa| true)),
            );
            assert!(res.is_none(), "create_with must reject unaligned page_va {bad_va:#x}");
            assert!(
                !called.get(),
                "unaligned page_va {bad_va:#x} must be rejected before allocation/hypercalls"
            );

            let res_gpa = Shadow::create_for_gpa_with(
                TEST_CR3,
                bad_va,
                TEST_TARGET_GPA,
                0,
                &[0x90],
                |size| {
                    called.set(true);
                    TestShadowPage::new(size, None, None)
                },
                |_cr3, _va, _dst| {
                    called.set(true);
                    true
                },
                |_cr3, _va| {
                    called.set(true);
                    TEST_TARGET_GPA
                },
                |_t, _va, _len| {
                    called.set(true);
                    true
                },
                Some(Box::new(|_gpa| true)),
            );
            assert!(
                res_gpa.is_none(),
                "create_for_gpa_with must reject unaligned page_va {bad_va:#x}"
            );
            assert!(
                !called.get(),
                "create_for_gpa_with must reject unaligned page_va {bad_va:#x} up front"
            );
        }
    }

    #[test]
    fn create_with_populates_working_image_before_hook_add_and_removes_hook_on_post_add_failure() {
        // 1. If reading the staging slice (`try_as_slice`) fails, `create_core` MUST reject
        //    strictly BEFORE `hook_add` (freeing staging with ZERO `hook_add` or `hook_remove`).
        let pre_events = Rc::new(RefCell::new(Vec::new()));
        let ev_alloc = Rc::clone(&pre_events);
        let ev_free = Rc::clone(&pre_events);
        let ev_add = Rc::clone(&pre_events);
        let ev_rem = Rc::clone(&pre_events);
        let res_unreadable = Shadow::create_with(
            TEST_CR3,
            TEST_PAGE_VA,
            0x20,
            &[0x90, 0xC3],
            move |size| {
                ev_alloc.borrow_mut().push(ShadowEvent::AllocStaging(size));
                let fl = Rc::clone(&ev_free);
                TestShadowPage::new(
                    size,
                    None,
                    Some(Box::new(move |ptr| {
                        fl.borrow_mut().push(ShadowEvent::FreeStaging(ptr.addr()));
                    })),
                )
                .map(|p| p.with_read_slice_probe(Box::new(|| false)))
            },
            |_cr3, _va, dst| {
                dst.fill(0xCC);
                true
            },
            |_cr3, _va| TEST_TARGET_GPA,
            move |target_gpa, staging_va, staging_len| {
                ev_add.borrow_mut().push(ShadowEvent::HookAdd {
                    target_gpa,
                    staging_va,
                    staging_len,
                });
                true
            },
            Some(Box::new(move |gpa| {
                ev_rem.borrow_mut().push(ShadowEvent::HookRemove(gpa));
                true
            })),
        );
        assert!(res_unreadable.is_none());
        {
            let log = pre_events.borrow();
            assert_eq!(log.len(), 2);
            assert_eq!(log[0], ShadowEvent::AllocStaging(PAGE_SIZE_USIZE));
            assert!(matches!(log[1], ShadowEvent::FreeStaging(addr) if addr != 0));
        }

        // 2. Positive ordering witness: `try_as_slice` (populating `working_image`) executes
        //    strictly BEFORE `hook_add`, leaving no fallible staging read after `hook_add`.
        let order = Rc::new(RefCell::new(Vec::<&'static str>::new()));
        let ord_read = Rc::clone(&order);
        let ord_add = Rc::clone(&order);
        let ord_free = Rc::clone(&order);
        let ord_rem = Rc::clone(&order);
        let ok_shadow = Shadow::create_with(
            TEST_CR3,
            TEST_PAGE_VA,
            0x10,
            &[0xDE, 0xAD],
            move |size| {
                let r = Rc::clone(&ord_read);
                let f = Rc::clone(&ord_free);
                TestShadowPage::new(
                    size,
                    None,
                    Some(Box::new(move |_ptr| {
                        f.borrow_mut().push("free_staging");
                    })),
                )
                .map(|p| {
                    p.with_read_slice_probe(Box::new(move || {
                        r.borrow_mut().push("read_slice");
                        true
                    }))
                })
            },
            |_cr3, _va, dst| {
                dst.fill(0x55);
                true
            },
            |_cr3, _va| TEST_TARGET_GPA,
            move |_t, _va, _len| {
                ord_add.borrow_mut().push("hook_add");
                true
            },
            Some(Box::new(move |_gpa| {
                ord_rem.borrow_mut().push("hook_remove");
                true
            })),
        )
        .expect("shadow creation must succeed");
        assert_eq!(
            *order.borrow(),
            vec!["read_slice", "hook_add", "free_staging"],
            "working_image copy must complete strictly before hook_add"
        );
        assert_eq!(&ok_shadow.as_slice().unwrap()[0x10..0x12], &[0xDE, 0xAD]);
        drop(ok_shadow);
        assert_eq!(
            *order.borrow(),
            vec!["read_slice", "hook_add", "free_staging", "hook_remove"]
        );

        // 3. Post-`hook_add` failure/unwind (e.g., panic during transient `drop(staging)` after
        //    `hook_add` has already installed the live Ring -1 hook) MUST invoke `hook_remove`
        //    so no live Ring -1 SLAT hook is leaked, for both `create_with` and `create_for_gpa_with`.
        for use_for_gpa in [false, true] {
            let unwind_events = Rc::new(RefCell::new(Vec::new()));
            let ev_alloc = Rc::clone(&unwind_events);
            let ev_lock = Rc::clone(&unwind_events);
            let ev_free = Rc::clone(&unwind_events);
            let ev_add = Rc::clone(&unwind_events);
            let ev_rem = Rc::clone(&unwind_events);

            let caught = catch_unwind(AssertUnwindSafe(move || {
                let alloc = move |size| {
                    ev_alloc.borrow_mut().push(ShadowEvent::AllocStaging(size));
                    let ll = Rc::clone(&ev_lock);
                    let fl = Rc::clone(&ev_free);
                    TestShadowPage::new(
                        size,
                        Some(Box::new(move || {
                            ll.borrow_mut().push(ShadowEvent::LockStaging);
                            true
                        })),
                        Some(Box::new(move |ptr| {
                            fl.borrow_mut().push(ShadowEvent::FreeStaging(ptr.addr()));
                            panic!("simulated post-hook_add staging teardown failure");
                        })),
                    )
                };
                let snap = |_cr3: u64, _va: u64, dst: &mut [u8]| {
                    dst.fill(0x90);
                    true
                };
                let trans = |_cr3: u64, _va: u64| TEST_TARGET_GPA;
                let add = move |target_gpa: u64, staging_va: u64, staging_len: u64| {
                    ev_add.borrow_mut().push(ShadowEvent::HookAdd {
                        target_gpa,
                        staging_va,
                        staging_len,
                    });
                    true
                };
                let rem: Option<Box<dyn FnOnce(u64) -> bool>> = Some(Box::new(move |gpa| {
                    ev_rem.borrow_mut().push(ShadowEvent::HookRemove(gpa));
                    true
                }));
                if use_for_gpa {
                    Shadow::create_for_gpa_with(
                        TEST_CR3,
                        TEST_PAGE_VA,
                        TEST_TARGET_GPA,
                        0,
                        &[0xC3],
                        alloc,
                        snap,
                        trans,
                        add,
                        rem,
                    )
                } else {
                    Shadow::create_with(
                        TEST_CR3,
                        TEST_PAGE_VA,
                        0,
                        &[0xC3],
                        alloc,
                        snap,
                        trans,
                        add,
                        rem,
                    )
                }
            }));
            assert!(caught.is_err());

            let log = unwind_events.borrow();
            assert_eq!(log.len(), 5, "events={log:?}");
            assert_eq!(log[0], ShadowEvent::AllocStaging(PAGE_SIZE_USIZE));
            assert_eq!(log[1], ShadowEvent::LockStaging);
            assert!(matches!(
                log[2],
                ShadowEvent::HookAdd {
                    target_gpa: TEST_TARGET_GPA,
                    staging_len: 4096,
                    ..
                }
            ));
            assert!(matches!(log[3], ShadowEvent::FreeStaging(addr) if addr != 0));
            assert_eq!(
                log[4],
                ShadowEvent::HookRemove(TEST_TARGET_GPA),
                "post-hook_add unwind must remove the live Ring -1 hook instead of leaking"
            );
        }
    }
}
