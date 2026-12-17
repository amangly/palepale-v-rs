//! Move-only RAII wrapper around `VirtualAlloc` / `VirtualLock` / `VirtualFree`.
//!
//! Reference source: `reference-hyper-reV/usermode/src/nt/alloc.hpp`.

use core::ffi::c_void;
use core::ptr::NonNull;
use core::slice;

use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_READONLY,
    PAGE_READWRITE,
};
#[cfg(any(not(test), not(miri)))]
use windows_sys::Win32::System::Memory::{VirtualAlloc, VirtualFree, VirtualLock, VirtualUnlock};
use windows_sys::core::BOOL;

#[cfg(any(not(test), not(miri)))]
unsafe extern "system" fn native_virtual_alloc(
    address: *const c_void,
    size: usize,
    alloc_type: u32,
    protect: u32,
) -> *mut c_void {
    // SAFETY: Caller upholds the Win32 `VirtualAlloc` contract.
    unsafe { VirtualAlloc(address, size, alloc_type, protect) }
}

#[cfg(any(not(test), not(miri)))]
unsafe extern "system" fn native_virtual_lock(address: *const c_void, size: usize) -> BOOL {
    // SAFETY: Caller upholds the Win32 `VirtualLock` contract.
    unsafe { VirtualLock(address, size) }
}

#[cfg(any(not(test), not(miri)))]
unsafe extern "system" fn native_virtual_unlock(address: *const c_void, size: usize) -> BOOL {
    // SAFETY: Caller upholds the Win32 `VirtualUnlock` contract.
    unsafe { VirtualUnlock(address, size) }
}

#[cfg(any(not(test), not(miri)))]
unsafe extern "system" fn native_virtual_free(
    address: *mut c_void,
    size: usize,
    free_type: u32,
) -> BOOL {
    // SAFETY: Caller upholds the Win32 `VirtualFree` contract.
    unsafe { VirtualFree(address, size, free_type) }
}

#[cfg(not(test))]
type TransportCtx = ();
#[cfg(test)]
type TransportCtx = test_backend::BackendHandle;

unsafe fn dispatch_alloc(
    address: *const c_void,
    size: usize,
    alloc_type: u32,
    protect: u32,
) -> (*mut c_void, TransportCtx) {
    #[cfg(not(test))]
    {
        // SAFETY: Caller upholds the Win32 `VirtualAlloc` contract.
        let raw = unsafe { native_virtual_alloc(address, size, alloc_type, protect) };
        (raw, ())
    }
    #[cfg(test)]
    {
        let backend = test_backend::active_backend();
        // SAFETY: Caller upholds the `AllocBackend::virtual_alloc` contract.
        let raw = unsafe { backend.virtual_alloc(address, size, alloc_type, protect) };
        (raw, backend)
    }
}

unsafe fn dispatch_lock(ctx: &TransportCtx, address: *const c_void, size: usize) -> BOOL {
    #[cfg(not(test))]
    {
        let () = *ctx;
        // SAFETY: Caller upholds the Win32 `VirtualLock` contract.
        unsafe { native_virtual_lock(address, size) }
    }
    #[cfg(test)]
    {
        // SAFETY: Caller upholds the `AllocBackend::virtual_lock` contract.
        unsafe { ctx.virtual_lock(address, size) }
    }
}

unsafe fn dispatch_unlock(ctx: &TransportCtx, address: *const c_void, size: usize) -> BOOL {
    #[cfg(not(test))]
    {
        let () = *ctx;
        // SAFETY: Caller upholds the Win32 `VirtualUnlock` contract.
        unsafe { native_virtual_unlock(address, size) }
    }
    #[cfg(test)]
    {
        // SAFETY: Caller upholds the `AllocBackend::virtual_unlock` contract.
        unsafe { ctx.virtual_unlock(address, size) }
    }
}

unsafe fn dispatch_free(
    ctx: TransportCtx,
    address: *mut c_void,
    size: usize,
    free_type: u32,
) -> BOOL {
    #[cfg(not(test))]
    {
        let () = ctx;
        // SAFETY: Caller upholds the Win32 `VirtualFree` contract.
        unsafe { native_virtual_free(address, size, free_type) }
    }
    #[cfg(test)]
    {
        // SAFETY: Caller upholds the `AllocBackend::virtual_free` contract;
        // `ctx` stays alive locally for this single release attempt.
        unsafe { ctx.virtual_free(address, size, free_type) }
    }
}

const fn allows_shared_slice(protect: u32) -> bool {
    matches!(
        protect,
        PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE
    )
}

const fn allows_mut_slice(protect: u32) -> bool {
    matches!(protect, PAGE_READWRITE | PAGE_EXECUTE_READWRITE)
}

/// Move-only owner of a committed `VirtualAlloc` region (zero-initialized by Windows)
/// that frees the region once via `VirtualFree(base, 0, MEM_RELEASE)` on `reset`/`Drop`.
///
/// The stored protection records only the value requested at allocation time and
/// is not a live protection query. Raw pointers obtained from [`Self::as_ptr`] or
/// [`Self::as_mut_ptr`] do not grant permission to call `VirtualFree` or
/// `VirtualProtect` behind a live `VirtualAllocBuf` or active slice borrow;
/// external out-of-band protection/free changes, aliasing, and concurrent
/// mutation remain the caller's responsibility.
pub struct VirtualAllocBuf {
    ptr: Option<NonNull<u8>>,
    size: usize,
    protect: u32,
    #[cfg(test)]
    backend: Option<test_backend::BackendHandle>,
}

impl core::fmt::Debug for VirtualAllocBuf {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VirtualAllocBuf")
            .field("ptr", &self.ptr)
            .field("size", &self.size)
            .field("protect", &self.protect)
            .finish()
    }
}

impl Default for VirtualAllocBuf {
    fn default() -> Self {
        Self {
            ptr: None,
            size: 0,
            protect: 0,
            #[cfg(test)]
            backend: None,
        }
    }
}

impl VirtualAllocBuf {
    /// Allocates `size` bytes of committed, zero-initialized `PAGE_READWRITE` memory.
    ///
    /// Returns `None` without invoking the OS if `size == 0` or `size > isize::MAX as usize`,
    /// or if allocation fails.
    pub fn new(size: usize) -> Option<Self> {
        Self::with_protect(size, PAGE_READWRITE)
    }

    /// Allocates `size` bytes of committed, zero-initialized memory forwarding
    /// `protect` unchanged to `VirtualAlloc`.
    ///
    /// Rejects `size == 0` and `size > isize::MAX as usize` before invoking the OS
    /// (an intentional constructor/LastError adaptation relative to C++).
    /// Unsupported-for-slicing protections remain accessible through raw pointers
    /// while [`Self::try_as_slice`] / [`Self::try_as_mut_slice`] return `None`.
    pub fn with_protect(size: usize, protect: u32) -> Option<Self> {
        if size == 0 || size > isize::MAX as usize {
            return None;
        }
        // SAFETY: Requesting a null base with `MEM_COMMIT | MEM_RESERVE` and
        // `0 < size <= isize::MAX` returns either null or a single page-aligned,
        // zero-initialized allocation covering at least `size` bytes without
        // address wraparound under the selected transport's contract.
        let (raw, backend) =
            unsafe { dispatch_alloc(core::ptr::null(), size, MEM_COMMIT | MEM_RESERVE, protect) };
        let ptr = NonNull::new(raw.cast::<u8>())?;
        #[cfg(not(test))]
        let () = backend;
        Some(Self {
            ptr: Some(ptr),
            size,
            protect,
            #[cfg(test)]
            backend: Some(backend),
        })
    }

    /// Returns `true` if this buffer currently owns a non-null allocation.
    pub fn is_valid(&self) -> bool {
        self.ptr.is_some()
    }

    /// Attempts to lock the exact requested byte range into the process working set
    /// via `VirtualLock`.
    ///
    /// Returns `false` without invoking the OS when the buffer is empty; otherwise
    /// treats any non-zero `BOOL` result as `true`. `VirtualLock` is not a guarantee
    /// of permanent physical-frame (PFN/HPA) identity.
    pub fn lock(&self) -> bool {
        let Some(ptr) = self.ptr else {
            return false;
        };
        #[cfg(not(test))]
        let ctx: &TransportCtx = &();
        #[cfg(test)]
        let ctx: &TransportCtx = self
            .backend
            .as_ref()
            .expect("live test VirtualAllocBuf must retain its allocating backend");
        // SAFETY: `ptr` is a live allocation covering `self.size` bytes owned by
        // the selected transport.
        unsafe { dispatch_lock(ctx, ptr.as_ptr().cast_const().cast::<c_void>(), self.size) != 0 }
    }

    /// Attempts to unlock the exact requested byte range from the process working set
    /// via `VirtualUnlock`.
    ///
    /// Returns `false` without invoking the OS when the buffer is empty; otherwise
    /// treats any non-zero `BOOL` result as `true`.
    pub fn unlock(&self) -> bool {
        let Some(ptr) = self.ptr else {
            return false;
        };
        #[cfg(not(test))]
        let ctx: &TransportCtx = &();
        #[cfg(test)]
        let ctx: &TransportCtx = self
            .backend
            .as_ref()
            .expect("live test VirtualAllocBuf must retain its allocating backend");
        // SAFETY: `ptr` is a live allocation covering `self.size` bytes owned by
        // the selected transport.
        unsafe { dispatch_unlock(ctx, ptr.as_ptr().cast_const().cast::<c_void>(), self.size) != 0 }
    }

    /// Relinquishes ownership without freeing, returning the original
    /// provenance-bearing raw pointer (or null if empty).
    ///
    /// Clears pointer, length, and requested protection. The caller becomes
    /// responsible for managing and freeing any non-null native allocation.
    #[must_use]
    pub fn release(&mut self) -> *mut u8 {
        let ptr = self.ptr.take();
        self.size = 0;
        self.protect = 0;
        #[cfg(test)]
        let backend = self.backend.take();
        let raw = ptr.map_or(core::ptr::null_mut(), NonNull::as_ptr);
        #[cfg(test)]
        drop(backend);
        raw
    }

    /// Immediately frees the owned allocation, if any, via a single
    /// `VirtualFree(base, 0, MEM_RELEASE)` attempt and ignores the returned `BOOL`.
    ///
    /// Clears pointer, length, and requested protection before calling `VirtualFree`
    /// so failure or panic leaves the owner empty with no retry during later `Drop`.
    pub fn reset(&mut self) {
        let ptr = self.ptr.take();
        self.size = 0;
        self.protect = 0;
        #[cfg(test)]
        let backend = self.backend.take();

        if let Some(ptr) = ptr {
            #[cfg(not(test))]
            let ctx: TransportCtx = ();
            #[cfg(test)]
            let ctx: TransportCtx =
                backend.expect("live test VirtualAllocBuf must retain its allocating backend");
            // SAFETY: `ptr` was returned by the selected transport and has not
            // been freed or released; ownership has been removed from `self`
            // while `ctx` stays alive locally for this single release attempt.
            unsafe {
                let _ = dispatch_free(ctx, ptr.as_ptr().cast::<c_void>(), 0, MEM_RELEASE);
            }
        }
    }

    /// Returns the exact requested byte length (`0` when empty).
    pub fn len(&self) -> usize {
        self.size
    }

    /// Returns `true` when the requested byte length is `0`.
    pub fn is_empty(&self) -> bool {
        self.size == 0
    }

    /// Returns a raw const pointer to the allocation base, or null when empty.
    ///
    /// Does not authorize calling `VirtualFree` or `VirtualProtect` behind this owner.
    pub fn as_ptr(&self) -> *const u8 {
        self.ptr
            .map_or(core::ptr::null(), |p| p.as_ptr().cast_const())
    }

    /// Returns a raw mutable pointer to the allocation base, or null when empty.
    ///
    /// Does not authorize calling `VirtualFree` or `VirtualProtect` behind this owner.
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr.map_or(core::ptr::null_mut(), NonNull::as_ptr)
    }

    /// Returns a shared byte slice if the buffer is empty or was allocated with
    /// an exact readable protection (`PAGE_READONLY`, `PAGE_READWRITE`,
    /// `PAGE_EXECUTE_READ`, or `PAGE_EXECUTE_READWRITE`).
    ///
    /// Returns `None` before constructing any reference for non-empty buffers
    /// allocated with any other or modifier-combined protection.
    pub fn try_as_slice(&self) -> Option<&[u8]> {
        let Some(ptr) = self.ptr else {
            return Some(&[]);
        };
        if self.size == 0 {
            return Some(&[]);
        }
        if !allows_shared_slice(self.protect) {
            return None;
        }
        // SAFETY: `ptr` is non-null and owns a single committed, initialized
        // allocation covering `self.size` bytes (`<= isize::MAX`, non-wrapping)
        // requested with an exact readable protection, and `&self` prevents
        // conflicting Rust mutation for the returned borrow (assuming no external
        // out-of-band `VirtualProtect`/`VirtualFree` or raw-pointer write races).
        Some(unsafe { slice::from_raw_parts(ptr.as_ptr().cast_const(), self.size) })
    }

    /// Returns a mutable byte slice if the buffer is empty or was allocated with
    /// an exact writable protection (`PAGE_READWRITE` or `PAGE_EXECUTE_READWRITE`).
    ///
    /// Returns `None` before constructing any reference for non-empty buffers
    /// allocated with any other or modifier-combined protection.
    pub fn try_as_mut_slice(&mut self) -> Option<&mut [u8]> {
        let Some(ptr) = self.ptr else {
            return Some(&mut []);
        };
        if self.size == 0 {
            return Some(&mut []);
        }
        if !allows_mut_slice(self.protect) {
            return None;
        }
        // SAFETY: `ptr` is non-null and uniquely owns a single committed,
        // initialized allocation covering `self.size` bytes (`<= isize::MAX`,
        // non-wrapping) requested with an exact writable protection, and `&mut self`
        // guarantees unique Rust access for the returned borrow (assuming no
        // external out-of-band `VirtualProtect`/`VirtualFree` or raw-pointer aliasing).
        Some(unsafe { slice::from_raw_parts_mut(ptr.as_ptr(), self.size) })
    }

    /// Returns a shared byte slice over the owned allocation.
    ///
    /// # Panics
    ///
    /// Panics before constructing a reference if the buffer is non-empty and its
    /// requested protection is outside the readable allowlist of [`Self::try_as_slice`].
    #[track_caller]
    pub fn as_slice(&self) -> &[u8] {
        self.try_as_slice().unwrap_or_else(|| {
            panic!(
                "VirtualAllocBuf::as_slice called on non-empty buffer with unsupported protection 0x{:08x}",
                self.protect
            )
        })
    }

    /// Returns a mutable byte slice over the owned allocation.
    ///
    /// # Panics
    ///
    /// Panics before constructing a reference if the buffer is non-empty and its
    /// requested protection is outside the writable allowlist of [`Self::try_as_mut_slice`].
    #[track_caller]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        let protect = self.protect;
        self.try_as_mut_slice().unwrap_or_else(|| {
            panic!(
                "VirtualAllocBuf::as_mut_slice called on non-empty buffer with unsupported protection 0x{:08x}",
                protect
            )
        })
    }
}

impl Drop for VirtualAllocBuf {
    fn drop(&mut self) {
        self.reset();
    }
}

#[cfg(test)]
pub(crate) mod test_backend {
    use core::cell::{Cell, RefCell};
    use core::ffi::c_void;
    use core::ptr::NonNull;
    use std::alloc::{Layout, alloc_zeroed, dealloc};
    use std::collections::VecDeque;
    use std::rc::Rc;

    use windows_sys::core::BOOL;

    #[cfg(not(miri))]
    use super::{
        native_virtual_alloc, native_virtual_free, native_virtual_lock, native_virtual_unlock,
    };

    pub(super) const ABSENT_BACKEND_PANIC: &str =
        "VirtualAllocBuf test backend is not installed; select an explicit transport scope";

    const SYNTHETIC_PAGE_SIZE: usize = 0x1000;
    pub(super) const MAX_SYNTHETIC_ALLOC_BYTES: usize = 64 * 1024;

    /// Internal test-only backend contract for `VirtualAllocBuf`.
    ///
    /// # Safety
    ///
    /// Any non-null pointer returned by [`Self::virtual_alloc`] MUST:
    /// - point to a single live, initialized allocation covering at least `size`
    ///   bytes (`size <= isize::MAX`) without address-space wraparound,
    /// - carry valid read/write provenance compatible with any protection admitted
    ///   by `VirtualAllocBuf::try_as_slice` / `try_as_mut_slice`, and
    /// - remain live and exclusively owned by the `VirtualAllocBuf` until
    ///   [`Self::virtual_free`] is called for that base pointer or ownership is
    ///   relinquished via `VirtualAllocBuf::release` (including after the
    ///   installing TLS scope exits).
    pub(crate) unsafe trait AllocBackend {
        unsafe fn virtual_alloc(
            &self,
            address: *const c_void,
            size: usize,
            alloc_type: u32,
            protect: u32,
        ) -> *mut c_void;

        unsafe fn virtual_lock(&self, address: *const c_void, size: usize) -> BOOL;

        unsafe fn virtual_unlock(&self, _address: *const c_void, _size: usize) -> BOOL {
            1
        }

        unsafe fn virtual_free(&self, address: *mut c_void, size: usize, free_type: u32) -> BOOL;
    }

    pub(crate) type BackendHandle = Rc<dyn AllocBackend>;

    /// `(dropped_scope_id, observed_tls_after_restore, was_panicking)` where
    /// `Ok(None)` = TLS cleanly restored to empty, `Ok(Some(id))` = restored to `id`,
    /// `Err(())` = TLS still mutably borrowed during context drop.
    pub(crate) type DropObservation = (u64, Result<Option<u64>, ()>, bool);
    pub(crate) type DropRecords = Rc<RefCell<Vec<DropObservation>>>;

    struct DropStateRecorder {
        scope_id: u64,
        records: DropRecords,
    }

    impl Drop for DropStateRecorder {
        fn drop(&mut self) {
            // Record-only: no assertions, no panics, no dispatch through stale contexts.
            let observed = try_current_scope_id();
            let panicking = std::thread::panicking();
            if let Ok(mut rec) = self.records.try_borrow_mut() {
                rec.push((self.scope_id, observed, panicking));
            }
        }
    }

    struct InstalledScope {
        id: u64,
        backend: BackendHandle,
        _drop_probe: Option<DropStateRecorder>,
    }

    thread_local! {
        static ACTIVE_BACKEND: RefCell<Option<InstalledScope>> = const { RefCell::new(None) };
    }

    struct BackendScopeGuard {
        prev: Option<InstalledScope>,
        prev_mem_staging: crate::hypercall::SavedThreadStaging,
    }

    impl Drop for BackendScopeGuard {
        fn drop(&mut self) {
            let prev = self.prev.take();
            let prev_staging = core::mem::replace(
                &mut self.prev_mem_staging,
                crate::hypercall::SavedThreadStaging::empty(),
            );
            // Restore TLS and end the `RefCell` borrow BEFORE dropping any inner-scope
            // cached hypercall staging buffer or `old` scope so any installed-context
            // destructor observes the already-restored TLS slot and zero leaked staging.
            let old = ACTIVE_BACKEND.with(|slot| slot.replace(prev));
            let inner_staging = crate::hypercall::swap_thread_staging_for_test(prev_staging);
            drop(inner_staging);
            drop(old);
        }
    }

    pub(super) fn active_backend() -> BackendHandle {
        ACTIVE_BACKEND.with(|slot| {
            slot.borrow()
                .as_ref()
                .map(|installed| Rc::clone(&installed.backend))
                .expect(ABSENT_BACKEND_PANIC)
        })
    }

    pub(super) fn current_scope_id() -> Option<u64> {
        ACTIVE_BACKEND.with(|slot| slot.borrow().as_ref().map(|installed| installed.id))
    }

    pub(super) fn try_current_scope_id() -> Result<Option<u64>, ()> {
        ACTIVE_BACKEND
            .try_with(|slot| {
                slot.try_borrow()
                    .map(|guard| guard.as_ref().map(|installed| installed.id))
                    .map_err(|_| ())
            })
            .unwrap_or(Err(()))
    }

    fn install_scope<R>(
        scope_id: u64,
        drop_records: Option<DropRecords>,
        backend: BackendHandle,
        f: impl FnOnce() -> R,
    ) -> R {
        let installed = InstalledScope {
            id: scope_id,
            backend,
            _drop_probe: drop_records.map(|records| DropStateRecorder { scope_id, records }),
        };
        let prev_mem_staging = crate::hypercall::swap_thread_staging_for_test(
            crate::hypercall::SavedThreadStaging::empty(),
        );
        let prev = ACTIVE_BACKEND.with(|slot| slot.replace(Some(installed)));
        let _guard = BackendScopeGuard {
            prev,
            prev_mem_staging,
        };
        f()
    }

    #[cfg(not(miri))]
    struct NativeBackend;

    #[cfg(not(miri))]
    // SAFETY: Delegates directly to Windows `VirtualAlloc` / `VirtualLock` / `VirtualFree`.
    unsafe impl AllocBackend for NativeBackend {
        unsafe fn virtual_alloc(
            &self,
            address: *const c_void,
            size: usize,
            alloc_type: u32,
            protect: u32,
        ) -> *mut c_void {
            // SAFETY: Caller upholds the `AllocBackend` / Win32 `VirtualAlloc` contract.
            unsafe { native_virtual_alloc(address, size, alloc_type, protect) }
        }

        unsafe fn virtual_lock(&self, address: *const c_void, size: usize) -> BOOL {
            // SAFETY: Caller upholds the `AllocBackend` / Win32 `VirtualLock` contract.
            unsafe { native_virtual_lock(address, size) }
        }

        unsafe fn virtual_unlock(&self, address: *const c_void, size: usize) -> BOOL {
            // SAFETY: Caller upholds the `AllocBackend` / Win32 `VirtualUnlock` contract.
            unsafe { native_virtual_unlock(address, size) }
        }

        unsafe fn virtual_free(&self, address: *mut c_void, size: usize, free_type: u32) -> BOOL {
            // SAFETY: Caller upholds the `AllocBackend` / Win32 `VirtualFree` contract.
            unsafe { native_virtual_free(address, size, free_type) }
        }
    }

    #[cfg(not(miri))]
    pub(super) fn with_native_backend<R>(f: impl FnOnce() -> R) -> R {
        install_scope(0, None, Rc::new(NativeBackend), f)
    }

    /// Selects the explicit transport for `alloc_is_zeroed_and_writable`:
    /// real Windows `VirtualAlloc`/`VirtualFree` on native runs, and initialized
    /// synthetic storage under Miri.
    pub(crate) fn with_default_alloc_transport<R>(f: impl FnOnce() -> R) -> R {
        #[cfg(not(miri))]
        {
            with_native_backend(f)
        }
        #[cfg(miri)]
        {
            let model = SyntheticModel::new();
            let result = with_synthetic_backend(1, None, &model, f);
            assert_eq!(model.live_count(), 0);
            result
        }
    }

    /// Installs a caller-supplied custom backend for the duration of `f`.
    ///
    /// # Safety
    ///
    /// `backend` must uphold every validity, initialization, provenance,
    /// non-wrapping, and lifetime invariant documented on [`AllocBackend`],
    /// including for any `VirtualAllocBuf` that escapes `f`.
    pub(crate) unsafe fn with_custom_backend<R>(
        scope_id: u64,
        drop_records: Option<DropRecords>,
        backend: BackendHandle,
        f: impl FnOnce() -> R,
    ) -> R {
        install_scope(scope_id, drop_records, backend, f)
    }

    /// Raw heap-allocated backing page(s) with stable root provenance (never
    /// retagged by `Box` moves under Miri Stacked Borrows).
    pub(super) struct OwnedBacking {
        ptr: NonNull<u8>,
        layout: Layout,
        requested_len: usize,
        backing_len: usize,
        id: u64,
    }

    impl OwnedBacking {
        pub(super) fn new(id: u64, requested_len: usize, tail_sentinel: Option<u8>) -> Self {
            assert!(
                requested_len > 0 && requested_len <= MAX_SYNTHETIC_ALLOC_BYTES,
                "synthetic backing size out of test bounds: {requested_len}"
            );
            let backing_len = requested_len.next_multiple_of(SYNTHETIC_PAGE_SIZE);
            let layout =
                Layout::from_size_align(backing_len, SYNTHETIC_PAGE_SIZE).expect("valid layout");
            // SAFETY: `layout.size()` is non-zero (`>= 0x1000`).
            let raw = unsafe { alloc_zeroed(layout) };
            let ptr = NonNull::new(raw).expect("synthetic host allocation failed");
            if let Some(sentinel) = tail_sentinel {
                for offset in requested_len..backing_len {
                    // SAFETY: `offset < backing_len` lies strictly inside the newly
                    // allocated `OwnedBacking` before its pointer is handed out.
                    unsafe {
                        ptr.as_ptr().add(offset).write(sentinel);
                    }
                }
            }
            Self {
                ptr,
                layout,
                requested_len,
                backing_len,
                id,
            }
        }

        pub(super) fn as_ptr(&self) -> *mut u8 {
            self.ptr.as_ptr()
        }

        pub(super) fn requested_len(&self) -> usize {
            self.requested_len
        }

        pub(super) fn backing_len(&self) -> usize {
            self.backing_len
        }
    }

    impl Drop for OwnedBacking {
        fn drop(&mut self) {
            // SAFETY: `self.ptr` was allocated with `alloc_zeroed(self.layout)` and
            // is deallocated exactly once here.
            unsafe {
                dealloc(self.ptr.as_ptr(), self.layout);
            }
        }
    }

    /// Separate fixture owner that keeps a released synthetic pointer alive across
    /// `VirtualAllocBuf` destruction and TLS scope exit, then reclaims it once on
    /// `Drop` without invoking `VirtualFree`.
    pub(super) struct RetainedBacking {
        backing: Option<OwnedBacking>,
        reclaimed: Rc<Cell<usize>>,
    }

    impl RetainedBacking {
        pub(super) fn backing_len(&self) -> usize {
            self.backing.as_ref().map_or(0, OwnedBacking::backing_len)
        }

        pub(super) fn requested_len(&self) -> usize {
            self.backing.as_ref().map_or(0, OwnedBacking::requested_len)
        }
    }

    impl Drop for RetainedBacking {
        fn drop(&mut self) {
            if let Some(backing) = self.backing.take() {
                drop(backing);
                self.reclaimed.set(self.reclaimed.get() + 1);
            }
        }
    }

    /// Separate fixture owner that retains failed-free or panic-during-reset
    /// synthetic backing until assertions finish, then deallocates each backing
    /// once on `Drop` without treating that cleanup as a second `VirtualFree` call.
    pub(super) struct RetainedPool {
        entries: Rc<RefCell<Vec<OwnedBacking>>>,
        reclaimed: Rc<Cell<usize>>,
    }

    impl RetainedPool {
        pub(super) fn new() -> Self {
            Self {
                entries: Rc::new(RefCell::new(Vec::new())),
                reclaimed: Rc::new(Cell::new(0)),
            }
        }

        pub(super) fn handle(&self) -> RetainedPoolHandle {
            RetainedPoolHandle {
                entries: Rc::clone(&self.entries),
            }
        }

        pub(super) fn reclaimed_counter(&self) -> Rc<Cell<usize>> {
            Rc::clone(&self.reclaimed)
        }

        pub(super) fn retained_len(&self) -> usize {
            self.entries.borrow().len()
        }
    }

    pub(super) struct RetainedPoolHandle {
        entries: Rc<RefCell<Vec<OwnedBacking>>>,
    }

    impl RetainedPoolHandle {
        fn push(&self, backing: OwnedBacking) {
            self.entries.borrow_mut().push(backing);
        }
    }

    impl Drop for RetainedPool {
        fn drop(&mut self) {
            if let Ok(mut guard) = self.entries.try_borrow_mut() {
                let drained = core::mem::take(&mut *guard);
                drop(guard);
                for backing in drained {
                    drop(backing);
                    self.reclaimed.set(self.reclaimed.get() + 1);
                }
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum ModelEvent {
        Alloc {
            id: Option<u64>,
            address_is_null: bool,
            size: usize,
            alloc_type: u32,
            protect: u32,
            ptr_addr: Option<usize>,
        },
        Lock {
            id: Option<u64>,
            ptr_addr: usize,
            size: usize,
            result: BOOL,
            panicked: bool,
        },
        Free {
            id: Option<u64>,
            ptr_addr: usize,
            size: usize,
            free_type: u32,
            result: BOOL,
            panicked: bool,
        },
        Marker(&'static str),
    }

    struct SyntheticState {
        next_id: u64,
        live: Vec<OwnedBacking>,
        events: Vec<ModelEvent>,
        force_alloc_null: bool,
        tail_sentinel: Option<u8>,
        lock_results: VecDeque<BOOL>,
        default_lock_result: BOOL,
        free_result: BOOL,
        retained_pool: Option<RetainedPoolHandle>,
        panic_on_alloc: Option<&'static str>,
        panic_on_lock: Option<&'static str>,
        panic_on_free: Option<&'static str>,
        reentry_on_alloc: Option<Box<dyn FnOnce()>>,
    }

    #[derive(Clone)]
    pub(crate) struct SyntheticModel {
        state: Rc<RefCell<SyntheticState>>,
    }

    impl SyntheticModel {
        pub(crate) fn new() -> Self {
            Self {
                state: Rc::new(RefCell::new(SyntheticState {
                    next_id: 1,
                    live: Vec::new(),
                    events: Vec::new(),
                    force_alloc_null: false,
                    tail_sentinel: None,
                    lock_results: VecDeque::new(),
                    default_lock_result: 1,
                    free_result: 1,
                    retained_pool: None,
                    panic_on_alloc: None,
                    panic_on_lock: None,
                    panic_on_free: None,
                    reentry_on_alloc: None,
                })),
            }
        }

        pub(crate) fn set_force_alloc_null(&self, fail: bool) {
            self.state.borrow_mut().force_alloc_null = fail;
        }

        pub(super) fn set_tail_sentinel(&self, sentinel: Option<u8>) {
            self.state.borrow_mut().tail_sentinel = sentinel;
        }

        pub(crate) fn push_lock_result(&self, result: BOOL) {
            self.state.borrow_mut().lock_results.push_back(result);
        }

        pub(crate) fn set_default_lock_result(&self, result: BOOL) {
            self.state.borrow_mut().default_lock_result = result;
        }

        pub(super) fn set_free_result(&self, result: BOOL) {
            self.state.borrow_mut().free_result = result;
        }

        pub(super) fn attach_retained_pool(&self, pool: RetainedPoolHandle) {
            self.state.borrow_mut().retained_pool = Some(pool);
        }

        pub(super) fn set_panic_on_alloc(&self, msg: Option<&'static str>) {
            self.state.borrow_mut().panic_on_alloc = msg;
        }

        pub(super) fn set_panic_on_lock(&self, msg: Option<&'static str>) {
            self.state.borrow_mut().panic_on_lock = msg;
        }

        pub(super) fn set_panic_on_free(&self, msg: Option<&'static str>) {
            self.state.borrow_mut().panic_on_free = msg;
        }

        pub(super) fn set_reentry_on_alloc(&self, cb: impl FnOnce() + 'static) {
            self.state.borrow_mut().reentry_on_alloc = Some(Box::new(cb));
        }

        pub(super) fn push_marker(&self, label: &'static str) {
            self.state
                .borrow_mut()
                .events
                .push(ModelEvent::Marker(label));
        }

        pub(crate) fn events(&self) -> Vec<ModelEvent> {
            self.state.borrow().events.clone()
        }

        pub(crate) fn live_count(&self) -> usize {
            self.state.borrow().live.len()
        }

        pub(super) fn take_retained(
            &self,
            ptr: *mut u8,
            reclaimed: Rc<Cell<usize>>,
        ) -> RetainedBacking {
            let mut state = self.state.borrow_mut();
            let pos = state
                .live
                .iter()
                .position(|entry| core::ptr::eq(entry.as_ptr(), ptr))
                .expect("released synthetic pointer must match a live allocation");
            let backing = state.live.remove(pos);
            RetainedBacking {
                backing: Some(backing),
                reclaimed,
            }
        }
    }

    // SAFETY: Every non-null pointer returned by `SyntheticModel::virtual_alloc` is
    // freshly zero-initialized via `OwnedBacking` with page alignment, covers at
    // least `size` bytes (`<= MAX_SYNTHETIC_ALLOC_BYTES <= isize::MAX`), preserves
    // root provenance without `Box` retagging, and remains live until removed by
    // `virtual_free` or transferred to `RetainedBacking` / `RetainedPool`.
    unsafe impl AllocBackend for SyntheticModel {
        unsafe fn virtual_alloc(
            &self,
            address: *const c_void,
            size: usize,
            alloc_type: u32,
            protect: u32,
        ) -> *mut c_void {
            let reentry = {
                let mut state = self.state.borrow_mut();
                if let Some(msg) = state.panic_on_alloc.take() {
                    state.events.push(ModelEvent::Alloc {
                        id: None,
                        address_is_null: address.is_null(),
                        size,
                        alloc_type,
                        protect,
                        ptr_addr: None,
                    });
                    drop(state);
                    panic!("{msg}");
                }
                let cb = state.reentry_on_alloc.take();
                if cb.is_some() {
                    state.events.push(ModelEvent::Marker("reentry_before"));
                }
                cb
            };

            // Invoke any reentry callback with zero active `RefCell` borrow on `self.state`.
            if let Some(cb) = reentry {
                cb();
            }

            let mut state = self.state.borrow_mut();
            if state.force_alloc_null || size == 0 || size > MAX_SYNTHETIC_ALLOC_BYTES {
                state.events.push(ModelEvent::Alloc {
                    id: None,
                    address_is_null: address.is_null(),
                    size,
                    alloc_type,
                    protect,
                    ptr_addr: None,
                });
                return core::ptr::null_mut();
            }

            let id = state.next_id;
            state.next_id += 1;
            let backing = OwnedBacking::new(id, size, state.tail_sentinel);
            let ptr = backing.as_ptr();
            state.live.push(backing);
            state.events.push(ModelEvent::Alloc {
                id: Some(id),
                address_is_null: address.is_null(),
                size,
                alloc_type,
                protect,
                ptr_addr: Some(ptr.addr()),
            });
            ptr.cast::<c_void>()
        }

        unsafe fn virtual_lock(&self, address: *const c_void, size: usize) -> BOOL {
            let mut state = self.state.borrow_mut();
            let id = state
                .live
                .iter()
                .find(|entry| core::ptr::eq(entry.as_ptr().cast_const(), address.cast::<u8>()))
                .map(|entry| entry.id);
            if let Some(msg) = state.panic_on_lock.take() {
                state.events.push(ModelEvent::Lock {
                    id,
                    ptr_addr: address.addr(),
                    size,
                    result: 0,
                    panicked: true,
                });
                drop(state);
                panic!("{msg}");
            }
            let result = state
                .lock_results
                .pop_front()
                .unwrap_or(state.default_lock_result);
            state.events.push(ModelEvent::Lock {
                id,
                ptr_addr: address.addr(),
                size,
                result,
                panicked: false,
            });
            result
        }

        unsafe fn virtual_free(&self, address: *mut c_void, size: usize, free_type: u32) -> BOOL {
            let mut state = self.state.borrow_mut();
            let pos = state.live.iter().position(|entry| {
                core::ptr::eq(
                    entry.as_ptr().cast_const(),
                    address.cast::<u8>().cast_const(),
                )
            });
            let removed = pos.map(|idx| state.live.remove(idx));
            let id = removed.as_ref().map(|entry| entry.id);

            let panic_msg = if std::thread::panicking() {
                None
            } else {
                state.panic_on_free.take()
            };
            if let Some(msg) = panic_msg {
                if let Some(backing) = removed {
                    let pool = state
                        .retained_pool
                        .as_ref()
                        .expect("panic-on-free test must attach a RetainedPool");
                    pool.push(backing);
                }
                state.events.push(ModelEvent::Free {
                    id,
                    ptr_addr: address.addr(),
                    size,
                    free_type,
                    result: 0,
                    panicked: true,
                });
                drop(state);
                panic!("{msg}");
            }

            let result = state.free_result;
            state.events.push(ModelEvent::Free {
                id,
                ptr_addr: address.addr(),
                size,
                free_type,
                result,
                panicked: false,
            });

            if let Some(backing) = removed {
                if result == 0 {
                    let pool = state
                        .retained_pool
                        .as_ref()
                        .expect("failed-free test must attach a RetainedPool");
                    pool.push(backing);
                } else {
                    drop(backing);
                }
            }
            result
        }
    }

    pub(crate) fn with_synthetic_backend<R>(
        scope_id: u64,
        drop_records: Option<DropRecords>,
        model: &SyntheticModel,
        f: impl FnOnce() -> R,
    ) -> R {
        install_scope(scope_id, drop_records, Rc::new(model.clone()), f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::{Cell, RefCell};
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::rc::Rc;
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::Duration;
    use test_backend::{
        ABSENT_BACKEND_PANIC, AllocBackend, DropRecords, MAX_SYNTHETIC_ALLOC_BYTES, ModelEvent,
        OwnedBacking, RetainedPool, SyntheticModel, current_scope_id, try_current_scope_id,
        with_custom_backend, with_default_alloc_transport, with_synthetic_backend,
    };
    use windows_sys::Win32::System::Memory::{
        PAGE_EXECUTE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_NOCACHE,
        PAGE_WRITECOMBINE, PAGE_WRITECOPY,
    };

    #[track_caller]
    fn assert_empty_private_state(buf: &VirtualAllocBuf) {
        assert!(buf.ptr.is_none());
        assert_eq!(buf.size, 0);
        assert_eq!(buf.protect, 0);
        assert!(buf.backend.is_none());
    }

    /// Cleanup-only guard for post-catch owner-state assertions.
    ///
    /// If a broken mutant leaves `ptr` populated after removing `backend`,
    /// disarm the inconsistent fields during cleanup so a failing post-catch
    /// state assertion unwinds cleanly instead of aborting with a second panic
    /// in `VirtualAllocBuf::drop`. Correct runs (and any state with `ptr`
    /// already cleared or `backend` still present) execute
    /// `VirtualAllocBuf::drop` unmodified.
    struct SafeMutantBufGuard(VirtualAllocBuf);

    impl Drop for SafeMutantBufGuard {
        fn drop(&mut self) {
            if self.0.ptr.is_some() && self.0.backend.is_none() {
                self.0.ptr = None;
                self.0.size = 0;
                self.0.protect = 0;
            }
        }
    }

    fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
        if let Some(s) = payload.downcast_ref::<&'static str>() {
            (*s).to_string()
        } else if let Some(s) = payload.downcast_ref::<String>() {
            s.clone()
        } else {
            "<non-string panic payload>".to_string()
        }
    }

    #[test]
    fn alloc_is_zeroed_and_writable() {
        with_default_alloc_transport(|| {
            let mut buf = VirtualAllocBuf::new(0x1000).expect("VirtualAlloc should succeed");
            assert_eq!(buf.len(), 0x1000);
            assert!(buf.as_slice().iter().all(|&b| b == 0));
            buf.as_mut_slice()[0] = 0xAA;
            buf.as_mut_slice()[0xFFF] = 0x55;
            assert_eq!(buf.as_slice()[0], 0xAA);
            assert_eq!(buf.as_slice()[0xFFF], 0x55);
            buf.reset();
            assert!(buf.is_empty());
            assert!(buf.as_ptr().is_null());
        });
    }

    #[test]
    fn default_empty_limits_and_absent_backend_fail_closed() {
        // Default empty owner requires no backend selection and performs no OS calls.
        assert_eq!(current_scope_id(), None);
        let mut empty = VirtualAllocBuf::default();
        assert_empty_private_state(&empty);
        assert!(!empty.is_valid());
        assert_eq!(empty.len(), 0);
        assert!(empty.is_empty());
        assert!(empty.as_ptr().is_null());
        assert!(empty.as_mut_ptr().is_null());
        assert_eq!(empty.try_as_slice(), Some(&[][..]));
        assert_eq!(empty.try_as_mut_slice(), Some(&mut [][..]));
        assert!(empty.as_slice().is_empty());
        let empty_slice_ptr: *const u8 = core::ptr::from_ref(empty.as_slice()).cast();
        assert!(!empty_slice_ptr.is_null());
        assert!(empty.as_mut_slice().is_empty());
        let empty_mut_slice_ptr: *mut u8 = core::ptr::from_mut(empty.as_mut_slice()).cast();
        assert!(!empty_mut_slice_ptr.is_null());
        assert!(!empty.lock());
        assert!(empty.release().is_null());
        assert_empty_private_state(&empty);
        empty.reset();
        assert_empty_private_state(&empty);
        drop(empty);

        // Zero and > isize::MAX reject before touching TLS or any OS call.
        assert!(VirtualAllocBuf::new(0).is_none());
        assert!(VirtualAllocBuf::with_protect(0, PAGE_READWRITE).is_none());
        assert!(VirtualAllocBuf::new((isize::MAX as usize) + 1).is_none());
        assert!(VirtualAllocBuf::with_protect((isize::MAX as usize) + 1, PAGE_READONLY).is_none());
        assert!(VirtualAllocBuf::new(usize::MAX).is_none());

        // Absent backend selection must fail closed for any nonzero admissible allocation.
        let err_new = catch_unwind(|| VirtualAllocBuf::new(1)).expect_err("must fail closed");
        assert_eq!(panic_message(err_new), ABSENT_BACKEND_PANIC);
        let err_prot = catch_unwind(|| VirtualAllocBuf::with_protect(0x1000, PAGE_READONLY))
            .expect_err("must fail closed");
        assert_eq!(panic_message(err_prot), ABSENT_BACKEND_PANIC);

        // With a recording backend: empty/zero/oversize make zero calls; exact isize::MAX
        // is forwarded and returns null without allocating huge backing.
        let model = SyntheticModel::new();
        with_synthetic_backend(10, None, &model, || {
            let mut empty = VirtualAllocBuf::default();
            assert_empty_private_state(&empty);
            assert!(!empty.is_valid());
            assert!(!empty.lock());
            assert!(empty.release().is_null());
            assert_empty_private_state(&empty);
            empty.reset();
            assert_empty_private_state(&empty);
            drop(empty);

            assert!(VirtualAllocBuf::new(0).is_none());
            assert!(VirtualAllocBuf::with_protect(0, PAGE_READONLY).is_none());
            assert!(VirtualAllocBuf::new((isize::MAX as usize) + 1).is_none());
            assert!(VirtualAllocBuf::new(usize::MAX).is_none());
            assert!(model.events().is_empty());

            assert!(VirtualAllocBuf::new(isize::MAX as usize).is_none());
            assert!(VirtualAllocBuf::with_protect(isize::MAX as usize, PAGE_READONLY).is_none());
        });

        assert_eq!(model.live_count(), 0);
        assert_eq!(
            model.events(),
            vec![
                ModelEvent::Alloc {
                    id: None,
                    address_is_null: true,
                    size: isize::MAX as usize,
                    alloc_type: 0x3000,
                    protect: 0x04,
                    ptr_addr: None,
                },
                ModelEvent::Alloc {
                    id: None,
                    address_is_null: true,
                    size: isize::MAX as usize,
                    alloc_type: 0x3000,
                    protect: 0x02,
                    ptr_addr: None,
                },
            ]
        );
    }

    #[test]
    fn allocation_null_failure_default_rw_non_page_size_and_arbitrary_protect() {
        // Null allocation failure.
        let fail_model = SyntheticModel::new();
        fail_model.set_force_alloc_null(true);
        with_synthetic_backend(11, None, &fail_model, || {
            assert!(VirtualAllocBuf::new(0x1000).is_none());
        });
        assert_eq!(fail_model.live_count(), 0);
        assert_eq!(
            fail_model.events(),
            vec![ModelEvent::Alloc {
                id: None,
                address_is_null: true,
                size: 0x1000,
                alloc_type: 0x3000,
                protect: 0x04,
                ptr_addr: None,
            }]
        );

        // Default RW forwarding, size 17 with initialized tail sentinel not exposed,
        // and arbitrary protection forwarding unchanged.
        let model = SyntheticModel::new();
        model.set_tail_sentinel(Some(0x5A));
        let reclaimed = Rc::new(Cell::new(0usize));

        let (raw17, retained17, addr64, addr_arb) =
            with_synthetic_backend(12, None, &model, || {
                let mut buf64 = VirtualAllocBuf::new(64).expect("64-byte alloc");
                assert!(buf64.is_valid());
                assert_eq!(buf64.len(), 64);
                assert!(!buf64.is_empty());
                assert_eq!(buf64.as_ptr(), buf64.as_mut_ptr().cast_const());
                assert!(buf64.as_slice().iter().all(|&b| b == 0));
                let addr64 = buf64.as_ptr().addr();
                drop(buf64);

                let mut buf17 = VirtualAllocBuf::new(17).expect("17-byte alloc");
                assert!(buf17.is_valid());
                assert_eq!(buf17.len(), 17);
                assert_eq!(buf17.as_slice().len(), 17);
                assert!(buf17.as_slice().iter().all(|&b| b == 0));
                assert!(buf17.lock());
                buf17.as_mut_slice().fill(0xA5);
                assert_eq!(buf17.as_slice(), &[0xA5; 17]);
                let raw17 = buf17.release();
                let retained17 = model.take_retained(raw17, Rc::clone(&reclaimed));
                assert_eq!(retained17.requested_len(), 17);
                assert_eq!(retained17.backing_len(), 0x1000);

                let arb_protect = 0x1234_5678u32;
                let buf_arb = VirtualAllocBuf::with_protect(32, arb_protect)
                    .expect("arbitrary protect alloc");
                assert!(buf_arb.is_valid());
                assert_eq!(buf_arb.len(), 32);
                let addr_arb = buf_arb.as_ptr().addr();
                drop(buf_arb);

                (raw17, retained17, addr64, addr_arb)
            });

        // Verify bytes [0..17) hold written 0xA5 and extra backing [17..0x1000) stayed 0x5A.
        for offset in 0..17 {
            // SAFETY: `retained17` keeps `raw17` live across its 0x1000-byte backing.
            assert_eq!(unsafe { raw17.add(offset).read() }, 0xA5);
        }
        for offset in 17..0x1000 {
            // SAFETY: `retained17` keeps `raw17` live across its 0x1000-byte backing.
            assert_eq!(unsafe { raw17.add(offset).read() }, 0x5A);
        }
        let raw17_addr = raw17.addr();
        drop(retained17);
        assert_eq!(reclaimed.get(), 1);
        assert_eq!(model.live_count(), 0);
        assert_eq!(
            model.events(),
            vec![
                ModelEvent::Alloc {
                    id: Some(1),
                    address_is_null: true,
                    size: 64,
                    alloc_type: 0x3000,
                    protect: 0x04,
                    ptr_addr: Some(addr64),
                },
                ModelEvent::Free {
                    id: Some(1),
                    ptr_addr: addr64,
                    size: 0,
                    free_type: 0x8000,
                    result: 1,
                    panicked: false,
                },
                ModelEvent::Alloc {
                    id: Some(2),
                    address_is_null: true,
                    size: 17,
                    alloc_type: 0x3000,
                    protect: 0x04,
                    ptr_addr: Some(raw17_addr),
                },
                ModelEvent::Lock {
                    id: Some(2),
                    ptr_addr: raw17_addr,
                    size: 17,
                    result: 1,
                    panicked: false,
                },
                ModelEvent::Alloc {
                    id: Some(3),
                    address_is_null: true,
                    size: 32,
                    alloc_type: 0x3000,
                    protect: 0x1234_5678,
                    ptr_addr: Some(addr_arb),
                },
                ModelEvent::Free {
                    id: Some(3),
                    ptr_addr: addr_arb,
                    size: 0,
                    free_type: 0x8000,
                    result: 1,
                    panicked: false,
                },
            ]
        );

        // Exercise the explicit `unsafe` custom-backend contract with a sound single-slot
        // backend that rejects overlapping live allocations without disturbing live backing
        // and supports reuse after free.
        struct CustomRawBackend {
            backing: RefCell<Option<OwnedBacking>>,
            alloc_attempts: Cell<usize>,
            alloc_successes: Cell<usize>,
            freed: Cell<usize>,
            free_records: RefCell<Vec<(usize, u32)>>,
        }
        // SAFETY: Hands out at most one initialized page-aligned `OwnedBacking` covering
        // `size` bytes (`0 < size <= MAX_SYNTHETIC_ALLOC_BYTES`). Any overlapping request
        // while the slot is occupied returns null without allocating, replacing, or
        // freeing the live backing, which remains alive until `virtual_free` matches its
        // base pointer and drops it.
        unsafe impl AllocBackend for CustomRawBackend {
            unsafe fn virtual_alloc(
                &self,
                _address: *const c_void,
                size: usize,
                _alloc_type: u32,
                _protect: u32,
            ) -> *mut c_void {
                self.alloc_attempts.set(self.alloc_attempts.get() + 1);
                let mut slot = self.backing.borrow_mut();
                if slot.is_some() || size == 0 || size > MAX_SYNTHETIC_ALLOC_BYTES {
                    return core::ptr::null_mut();
                }
                let backing = OwnedBacking::new(99, size, None);
                let ptr = backing.as_ptr();
                *slot = Some(backing);
                self.alloc_successes.set(self.alloc_successes.get() + 1);
                ptr.cast::<c_void>()
            }

            unsafe fn virtual_lock(&self, _address: *const c_void, _size: usize) -> BOOL {
                1
            }

            unsafe fn virtual_free(
                &self,
                address: *mut c_void,
                size: usize,
                free_type: u32,
            ) -> BOOL {
                // Record-only callback: no validation assertions or deliberate panics
                // during owner `Drop` / unwind; release borrows before dropping backing.
                if let Ok(mut records) = self.free_records.try_borrow_mut() {
                    records.push((size, free_type));
                }
                let owned = if let Ok(mut slot) = self.backing.try_borrow_mut() {
                    let matches = matches!(
                        slot.as_ref(),
                        Some(owned) if core::ptr::eq(owned.as_ptr(), address.cast::<u8>())
                    );
                    if matches { slot.take() } else { None }
                } else {
                    None
                };
                if let Some(owned) = owned {
                    drop(owned);
                    self.freed.set(self.freed.get() + 1);
                    1
                } else {
                    0
                }
            }
        }

        let custom = Rc::new(CustomRawBackend {
            backing: RefCell::new(None),
            alloc_attempts: Cell::new(0),
            alloc_successes: Cell::new(0),
            freed: Cell::new(0),
            free_records: RefCell::new(Vec::new()),
        });
        // SAFETY: `CustomRawBackend` satisfies `AllocBackend` storage/lifetime invariants
        // for all callers, including rejecting a second concurrent allocation.
        unsafe {
            with_custom_backend(13, None, Rc::clone(&custom) as Rc<dyn AllocBackend>, || {
                let mut buf = VirtualAllocBuf::new(24).expect("custom alloc");
                assert_eq!(buf.as_slice().len(), 24);
                buf.as_mut_slice()[0] = 0x3C;
                buf.as_mut_slice()[23] = 0xC3;
                assert_eq!(buf.as_slice()[0], 0x3C);
                assert_eq!(buf.as_slice()[23], 0xC3);
                assert!(buf.lock());

                // Second live allocation must fail with null without touching first backing.
                assert!(VirtualAllocBuf::new(16).is_none());
                assert_eq!(custom.alloc_attempts.get(), 2);
                assert_eq!(custom.alloc_successes.get(), 1);
                assert_eq!(custom.freed.get(), 0);
                assert!(buf.is_valid());
                assert_eq!(buf.as_slice()[0], 0x3C);
                assert_eq!(buf.as_slice()[23], 0xC3);
                buf.as_mut_slice()[1] = 0x55;
                assert_eq!(buf.as_slice()[1], 0x55);
                assert!(buf.lock());

                // Dropping first buffer performs exact single cleanup.
                drop(buf);
                assert_eq!(custom.freed.get(), 1);
                assert!(custom.backing.borrow().is_none());

                // Slot is reusable after free with freshly zeroed backing.
                let mut buf2 = VirtualAllocBuf::new(40).expect("custom alloc reuse after free");
                assert_eq!(buf2.len(), 40);
                assert!(buf2.as_slice().iter().all(|&b| b == 0));
                buf2.as_mut_slice()[0] = 0x99;
                assert_eq!(buf2.as_slice()[0], 0x99);
                assert!(buf2.lock());
            });
        }
        assert_eq!(custom.alloc_attempts.get(), 3);
        assert_eq!(custom.alloc_successes.get(), 2);
        assert_eq!(custom.freed.get(), 2);
        assert_eq!(
            *custom.free_records.borrow(),
            vec![(0, 0x8000), (0, 0x8000)]
        );
        assert!(custom.backing.borrow().is_none());

        // Bounded body-unwind subcase using a separate instance of the same custom
        // backend: dropping a live `VirtualAllocBuf` during unwind records exact free
        // arguments and reclaims backing without asserting inside `virtual_free`.
        let custom_unwind = Rc::new(CustomRawBackend {
            backing: RefCell::new(None),
            alloc_attempts: Cell::new(0),
            alloc_successes: Cell::new(0),
            freed: Cell::new(0),
            free_records: RefCell::new(Vec::new()),
        });
        let unwind_err = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: `CustomRawBackend` satisfies `AllocBackend` storage/lifetime invariants
            // for all callers, including bounded single-slot cleanup during unwind.
            unsafe {
                with_custom_backend(
                    14,
                    None,
                    Rc::clone(&custom_unwind) as Rc<dyn AllocBackend>,
                    || {
                        let mut buf = VirtualAllocBuf::new(24).expect("custom unwind alloc");
                        assert!(buf.is_valid());
                        assert_eq!(buf.len(), 24);
                        assert!(buf.as_slice().iter().all(|&b| b == 0));
                        buf.as_mut_slice()[0] = 0x5A;
                        buf.as_mut_slice()[23] = 0xA5;
                        assert_eq!(buf.as_slice()[0], 0x5A);
                        assert_eq!(buf.as_slice()[23], 0xA5);
                        assert!(buf.lock());
                        assert_eq!(custom_unwind.freed.get(), 0);
                        assert!(custom_unwind.free_records.borrow().is_empty());
                        panic!("injected_custom_backend_body_unwind_panic");
                    },
                );
            }
        }))
        .expect_err("custom backend body must unwind with injected panic");
        assert_eq!(
            panic_message(unwind_err),
            "injected_custom_backend_body_unwind_panic"
        );
        assert_eq!(current_scope_id(), None);
        assert_eq!(custom_unwind.alloc_attempts.get(), 1);
        assert_eq!(custom_unwind.alloc_successes.get(), 1);
        assert_eq!(custom_unwind.freed.get(), 1);
        assert_eq!(*custom_unwind.free_records.borrow(), vec![(0, 0x8000)]);
        assert!(custom_unwind.backing.borrow().is_none());
    }

    #[test]
    fn protection_allowlist_raw_only_classes_and_checked_panics() {
        let model = SyntheticModel::new();
        with_synthetic_backend(20, None, &model, || {
            // Writable + readable exact allowlist: 0x04 and 0x40.
            for protect in [PAGE_READWRITE, PAGE_EXECUTE_READWRITE] {
                let mut buf = VirtualAllocBuf::with_protect(24, protect)
                    .expect("admitted RW protection should allocate");
                assert!(buf.is_valid());
                assert_eq!(buf.len(), 24);
                assert_eq!(buf.try_as_slice().map(|s| s.len()), Some(24));
                assert!(buf.as_slice().iter().all(|&b| b == 0));
                {
                    let slice = buf
                        .try_as_mut_slice()
                        .expect("admitted writable protection must yield Some");
                    slice[0] = 0x5E;
                    slice[23] = 0xA1;
                }
                assert_eq!(buf.as_slice()[0], 0x5E);
                assert_eq!(buf.as_slice()[23], 0xA1);
                buf.as_mut_slice()[1] = 0x77;
                assert_eq!(buf.as_slice()[1], 0x77);
            }

            // Read-only exact allowlist: 0x02 and 0x20 (shared positive, mutable negative).
            for protect in [PAGE_READONLY, PAGE_EXECUTE_READ] {
                let mut buf = VirtualAllocBuf::with_protect(24, protect)
                    .expect("admitted RO protection should allocate");
                assert!(buf.is_valid());
                assert_eq!(buf.try_as_slice().map(|s| s.len()), Some(24));
                assert!(buf.as_slice().iter().all(|&b| b == 0));
                assert!(buf.try_as_mut_slice().is_none());

                let panic_err = catch_unwind(AssertUnwindSafe(|| {
                    let _ = buf.as_mut_slice();
                }))
                .expect_err("as_mut_slice must panic for read-only protection");
                assert_eq!(
                    panic_message(panic_err),
                    format!(
                        "VirtualAllocBuf::as_mut_slice called on non-empty buffer with unsupported protection 0x{protect:08x}"
                    )
                );

                // Buffer remains valid and readable after caught panic.
                assert!(buf.is_valid());
                assert_eq!(buf.as_slice(), &[0u8; 24]);
            }

            // Raw-only negative classes: noaccess, execute-only, write-copy, guard,
            // modifier combinations, zero, and unknown arbitrary flags.
            let raw_only = [
                PAGE_NOACCESS,
                PAGE_WRITECOPY,
                PAGE_EXECUTE,
                PAGE_EXECUTE_WRITECOPY,
                PAGE_GUARD,
                PAGE_READWRITE | PAGE_GUARD,
                PAGE_READONLY | PAGE_GUARD,
                PAGE_EXECUTE_READWRITE | PAGE_GUARD,
                PAGE_READWRITE | PAGE_NOCACHE,
                PAGE_READWRITE | PAGE_WRITECOMBINE,
                0x0000_0000,
                0xDEAD_BEEF,
            ];
            for protect in raw_only {
                let mut buf = VirtualAllocBuf::with_protect(24, protect)
                    .expect("raw-only protection should still allocate");
                assert!(buf.is_valid());
                assert_eq!(buf.len(), 24);
                assert!(!buf.as_ptr().is_null());
                assert_eq!(buf.as_ptr(), buf.as_mut_ptr().cast_const());
                assert!(buf.try_as_slice().is_none());
                assert!(buf.try_as_mut_slice().is_none());

                let err_shared = catch_unwind(AssertUnwindSafe(|| {
                    let _ = buf.as_slice();
                }))
                .expect_err("as_slice must panic for raw-only protection");
                assert_eq!(
                    panic_message(err_shared),
                    format!(
                        "VirtualAllocBuf::as_slice called on non-empty buffer with unsupported protection 0x{protect:08x}"
                    )
                );

                let err_mut = catch_unwind(AssertUnwindSafe(|| {
                    let _ = buf.as_mut_slice();
                }))
                .expect_err("as_mut_slice must panic for raw-only protection");
                assert_eq!(
                    panic_message(err_mut),
                    format!(
                        "VirtualAllocBuf::as_mut_slice called on non-empty buffer with unsupported protection 0x{protect:08x}"
                    )
                );

                // Empty views short-circuit on `ptr == None`, so assert the private fields
                // directly to verify `reset` clears pointer, length, protection, and backend
                // in addition to confirming empty views succeed without panic.
                assert_eq!(buf.protect, protect);
                assert!(buf.backend.is_some());
                buf.reset();
                assert_empty_private_state(&buf);
                assert!(!buf.is_valid());
                assert_eq!(buf.try_as_slice(), Some(&[][..]));
                assert_eq!(buf.try_as_mut_slice(), Some(&mut [][..]));
                assert!(buf.as_slice().is_empty());
                assert!(buf.as_mut_slice().is_empty());
            }

            // Raw-only storage cleared via `release` must also clear private protection/backend.
            let reclaimed_raw = Rc::new(Cell::new(0usize));
            let mut raw_buf = VirtualAllocBuf::with_protect(24, PAGE_NOACCESS)
                .expect("raw-only protection for release should allocate");
            assert_eq!(raw_buf.protect, PAGE_NOACCESS);
            assert!(raw_buf.backend.is_some());
            assert!(raw_buf.try_as_slice().is_none());
            assert!(raw_buf.try_as_mut_slice().is_none());
            let raw_ptr = raw_buf.release();
            let retained_raw = model.take_retained(raw_ptr, Rc::clone(&reclaimed_raw));
            assert!(!raw_ptr.is_null());
            assert_empty_private_state(&raw_buf);
            assert!(!raw_buf.is_valid());
            assert_eq!(raw_buf.try_as_slice(), Some(&[][..]));
            assert_eq!(raw_buf.try_as_mut_slice(), Some(&mut [][..]));
            assert!(raw_buf.as_slice().is_empty());
            assert!(raw_buf.as_mut_slice().is_empty());
            drop(raw_buf);
            drop(retained_raw);
            assert_eq!(reclaimed_raw.get(), 1);
        });
        assert_eq!(model.live_count(), 0);
    }

    #[test]
    fn lock_empty_no_call_exact_args_and_bool_semantics() {
        let model = SyntheticModel::new();
        for b in [0, 1, -1, 42, i32::MIN, i32::MAX] {
            model.push_lock_result(b);
        }
        let reclaimed = Rc::new(Cell::new(0usize));

        let (addr17, addr_page, retained_rel) = with_synthetic_backend(30, None, &model, || {
            let empty = VirtualAllocBuf::default();
            assert_empty_private_state(&empty);
            assert!(!empty.lock());

            let mut buf17 = VirtualAllocBuf::new(17).expect("alloc 17");
            let addr17 = buf17.as_ptr().addr();
            assert!(!buf17.lock()); // BOOL 0
            assert!(buf17.lock()); // BOOL 1
            assert!(buf17.lock()); // BOOL -1
            assert!(buf17.lock()); // BOOL 42
            buf17.reset();
            assert_empty_private_state(&buf17);
            assert!(!buf17.lock()); // post-reset empty: no call

            let mut buf_page = VirtualAllocBuf::new(0x1000).expect("alloc page");
            let addr_page = buf_page.as_ptr().addr();
            assert!(buf_page.lock()); // BOOL i32::MIN
            assert!(buf_page.lock()); // BOOL i32::MAX
            let raw = buf_page.release();
            let retained_rel = model.take_retained(raw, Rc::clone(&reclaimed));
            assert_empty_private_state(&buf_page);
            assert!(!buf_page.lock()); // post-release empty: no call

            (addr17, addr_page, retained_rel)
        });

        drop(retained_rel);
        assert_eq!(reclaimed.get(), 1);
        assert_eq!(model.live_count(), 0);
        assert_eq!(
            model.events(),
            vec![
                ModelEvent::Alloc {
                    id: Some(1),
                    address_is_null: true,
                    size: 17,
                    alloc_type: 0x3000,
                    protect: 0x04,
                    ptr_addr: Some(addr17),
                },
                ModelEvent::Lock {
                    id: Some(1),
                    ptr_addr: addr17,
                    size: 17,
                    result: 0,
                    panicked: false,
                },
                ModelEvent::Lock {
                    id: Some(1),
                    ptr_addr: addr17,
                    size: 17,
                    result: 1,
                    panicked: false,
                },
                ModelEvent::Lock {
                    id: Some(1),
                    ptr_addr: addr17,
                    size: 17,
                    result: -1,
                    panicked: false,
                },
                ModelEvent::Lock {
                    id: Some(1),
                    ptr_addr: addr17,
                    size: 17,
                    result: 42,
                    panicked: false,
                },
                ModelEvent::Free {
                    id: Some(1),
                    ptr_addr: addr17,
                    size: 0,
                    free_type: 0x8000,
                    result: 1,
                    panicked: false,
                },
                ModelEvent::Alloc {
                    id: Some(2),
                    address_is_null: true,
                    size: 0x1000,
                    alloc_type: 0x3000,
                    protect: 0x04,
                    ptr_addr: Some(addr_page),
                },
                ModelEvent::Lock {
                    id: Some(2),
                    ptr_addr: addr_page,
                    size: 0x1000,
                    result: i32::MIN,
                    panicked: false,
                },
                ModelEvent::Lock {
                    id: Some(2),
                    ptr_addr: addr_page,
                    size: 0x1000,
                    result: i32::MAX,
                    panicked: false,
                },
            ]
        );
    }

    #[test]
    fn release_survives_wrapper_and_scope_exit_with_separate_owner() {
        let model = SyntheticModel::new();
        let reclaimed = Rc::new(Cell::new(0usize));
        let drop_records: DropRecords = Rc::new(RefCell::new(Vec::new()));

        let (raw, retained, expected_addr) =
            with_synthetic_backend(40, Some(Rc::clone(&drop_records)), &model, || {
                let mut buf = VirtualAllocBuf::new(32).expect("alloc 32");
                let expected_addr = buf.as_ptr().addr();
                for (i, byte) in buf.as_mut_slice().iter_mut().enumerate() {
                    *byte = 0x10 + i as u8;
                }

                let raw = buf.release();
                // Establish separate cleanup ownership before fallible assertions.
                let retained = model.take_retained(raw, Rc::clone(&reclaimed));

                assert!(!raw.is_null());
                assert_eq!(raw.addr(), expected_addr);
                assert_empty_private_state(&buf);
                assert!(!buf.is_valid());
                assert!(buf.is_empty());
                assert_eq!(buf.len(), 0);
                assert!(buf.as_ptr().is_null());
                assert!(buf.as_mut_ptr().is_null());
                assert_eq!(buf.try_as_slice(), Some(&[][..]));
                assert_eq!(buf.try_as_mut_slice(), Some(&mut [][..]));
                assert!(!buf.lock());
                assert!(buf.release().is_null());
                buf.reset();
                assert_empty_private_state(&buf);
                drop(buf);

                (raw, retained, expected_addr)
            });

        // Scope guard exited and restored TLS to None without freeing released backing.
        assert_eq!(current_scope_id(), None);
        assert_eq!(*drop_records.borrow(), vec![(40, Ok(None), false)]);
        assert_eq!(reclaimed.get(), 0);
        assert_eq!(
            model.events(),
            vec![ModelEvent::Alloc {
                id: Some(1),
                address_is_null: true,
                size: 32,
                alloc_type: 0x3000,
                protect: 0x04,
                ptr_addr: Some(expected_addr),
            }]
        );

        // Even after dropping the model itself, the released pointer remains live
        // through the separate fixture owner until assertions complete.
        drop(model);
        for i in 0..32usize {
            // SAFETY: `retained` owns the live 0x1000-byte allocation backing `raw`.
            assert_eq!(unsafe { raw.add(i).read() }, 0x10 + i as u8);
        }
        // SAFETY: `retained` exclusively owns the live allocation backing `raw`.
        unsafe {
            raw.write(0xFE);
            assert_eq!(raw.read(), 0xFE);
        }

        drop(retained);
        assert_eq!(reclaimed.get(), 1);
    }

    #[test]
    fn release_clears_state_before_last_backend_drop_panic() {
        struct RetainedSlotGuard {
            slot: Rc<RefCell<Option<OwnedBacking>>>,
            reclaimed: Rc<Cell<usize>>,
        }

        impl Drop for RetainedSlotGuard {
            fn drop(&mut self) {
                // Record-only cleanup: no assertions, no panics.
                if let Ok(mut guard) = self.slot.try_borrow_mut() {
                    if let Some(backing) = guard.take() {
                        drop(guard);
                        drop(backing);
                        self.reclaimed.set(self.reclaimed.get() + 1);
                    }
                }
            }
        }

        struct PanicOnDropBackend {
            slot: Rc<RefCell<Option<OwnedBacking>>>,
            free_calls: Rc<Cell<usize>>,
            drop_events: Rc<RefCell<Vec<(Result<Option<u64>, ()>, bool)>>>,
            panic_msg: Cell<Option<&'static str>>,
        }

        // SAFETY: Single-slot backend handing out at most one live, zero-initialized,
        // page-aligned `OwnedBacking` owned independently by the outer
        // `RetainedSlotGuard` until all pointer assertions finish.
        unsafe impl AllocBackend for PanicOnDropBackend {
            unsafe fn virtual_alloc(
                &self,
                _address: *const c_void,
                size: usize,
                _alloc_type: u32,
                _protect: u32,
            ) -> *mut c_void {
                let mut slot = self.slot.borrow_mut();
                if slot.is_some() || size == 0 || size > MAX_SYNTHETIC_ALLOC_BYTES {
                    return core::ptr::null_mut();
                }
                let backing = OwnedBacking::new(77, size, None);
                let ptr = backing.as_ptr();
                *slot = Some(backing);
                ptr.cast::<c_void>()
            }

            unsafe fn virtual_lock(&self, _address: *const c_void, _size: usize) -> BOOL {
                1
            }

            unsafe fn virtual_free(
                &self,
                _address: *mut c_void,
                _size: usize,
                _free_type: u32,
            ) -> BOOL {
                self.free_calls.set(self.free_calls.get() + 1);
                1
            }
        }

        impl Drop for PanicOnDropBackend {
            fn drop(&mut self) {
                // Record-only observer before injecting exact panic (never while unwinding).
                let tls_state = try_current_scope_id();
                let was_panicking = std::thread::panicking();
                if let Ok(mut events) = self.drop_events.try_borrow_mut() {
                    events.push((tls_state, was_panicking));
                }
                if !was_panicking {
                    if let Some(msg) = self.panic_msg.take() {
                        panic!("{msg}");
                    }
                }
            }
        }

        let slot: Rc<RefCell<Option<OwnedBacking>>> = Rc::new(RefCell::new(None));
        let reclaimed = Rc::new(Cell::new(0usize));
        let free_calls = Rc::new(Cell::new(0usize));
        let backend_drop_events: Rc<RefCell<Vec<(Result<Option<u64>, ()>, bool)>>> =
            Rc::new(RefCell::new(Vec::new()));
        let scope_drop_records: DropRecords = Rc::new(RefCell::new(Vec::new()));

        // Independent retained backing owner declared FIRST so it drops LAST.
        let retained_guard = RetainedSlotGuard {
            slot: Rc::clone(&slot),
            reclaimed: Rc::clone(&reclaimed),
        };

        let escaped = {
            let backend: Rc<dyn AllocBackend> = Rc::new(PanicOnDropBackend {
                slot: Rc::clone(&slot),
                free_calls: Rc::clone(&free_calls),
                drop_events: Rc::clone(&backend_drop_events),
                panic_msg: Cell::new(Some("injected_release_last_backend_drop_panic")),
            });
            // SAFETY: `PanicOnDropBackend` hands out one valid page-aligned `OwnedBacking`
            // kept live by `retained_guard` beyond scope exit and `VirtualAllocBuf` drop.
            unsafe {
                with_custom_backend(41, Some(Rc::clone(&scope_drop_records)), backend, || {
                    let mut b = VirtualAllocBuf::with_protect(32, PAGE_READWRITE)
                        .expect("alloc with panic-on-drop backend");
                    b.as_mut_slice()[0] = 0xAB;
                    b.as_mut_slice()[31] = 0xCD;
                    b
                })
            }
        };

        // TLS scope exited cleanly, and `escaped` now owns the sole remaining backend `Rc`.
        assert_eq!(current_scope_id(), None);
        assert_eq!(*scope_drop_records.borrow(), vec![(41, Ok(None), false)]);
        assert!(backend_drop_events.borrow().is_empty());
        assert_eq!(free_calls.get(), 0);
        assert_eq!(reclaimed.get(), 0);

        let mut buf_guard = SafeMutantBufGuard(escaped);
        assert_eq!(buf_guard.0.protect, PAGE_READWRITE);
        assert!(buf_guard.0.backend.is_some());
        let released_ptr = buf_guard.0.as_mut_ptr();
        assert!(!released_ptr.is_null());

        let err = catch_unwind(AssertUnwindSafe(|| {
            let _ = buf_guard.0.release();
        }))
        .expect_err("dropping last backend handle during release must propagate exact panic");
        assert_eq!(
            panic_message(err),
            "injected_release_last_backend_drop_panic"
        );
        assert_eq!(*backend_drop_events.borrow(), vec![(Ok(None), false)]);

        // Assert full private-field clearing AFTER catch while `buf_guard` is still live.
        assert_empty_private_state(&buf_guard.0);
        assert!(!buf_guard.0.is_valid());
        assert!(buf_guard.0.is_empty());
        assert_eq!(buf_guard.0.len(), 0);
        assert!(buf_guard.0.as_ptr().is_null());
        assert!(buf_guard.0.as_mut_ptr().is_null());
        assert_eq!(free_calls.get(), 0);

        // Dropping the cleared buffer must perform zero frees and zero panics.
        drop(buf_guard);
        assert_eq!(free_calls.get(), 0);
        assert_eq!(reclaimed.get(), 0);

        // Independent retained backing still survives and preserves exact written bytes.
        let backing_ptr = slot
            .borrow()
            .as_ref()
            .expect("retained backing must remain alive")
            .as_ptr();
        assert!(core::ptr::eq(released_ptr, backing_ptr));
        // SAFETY: `retained_guard` keeps the 0x1000-byte allocation live and exclusively
        // accessible here after `VirtualAllocBuf` dropped without freeing.
        unsafe {
            assert_eq!(released_ptr.read(), 0xAB);
            assert_eq!(released_ptr.add(31).read(), 0xCD);
            released_ptr.write(0xEF);
            assert_eq!(released_ptr.read(), 0xEF);
        }

        drop(retained_guard);
        assert_eq!(reclaimed.get(), 1);
        assert_eq!(free_calls.get(), 0);
        assert!(slot.borrow().is_none());
    }

    #[test]
    fn reset_single_free_ignored_failure_and_explicit_reset_panic_no_retry() {
        // 1. Normal single reset + idempotent second reset + Drop.
        let ok_model = SyntheticModel::new();
        let ok_addr = with_synthetic_backend(50, None, &ok_model, || {
            let mut buf = VirtualAllocBuf::with_protect(48, PAGE_NOACCESS).expect("alloc 48");
            assert_eq!(buf.protect, PAGE_NOACCESS);
            assert!(buf.backend.is_some());
            let addr = buf.as_ptr().addr();
            buf.reset();
            assert_empty_private_state(&buf);
            assert!(!buf.is_valid());
            assert!(buf.is_empty());
            assert_eq!(buf.len(), 0);
            assert!(buf.as_ptr().is_null());
            assert!(buf.as_mut_ptr().is_null());
            assert_eq!(buf.try_as_slice(), Some(&[][..]));
            assert_eq!(buf.try_as_mut_slice(), Some(&mut [][..]));
            buf.reset();
            assert_empty_private_state(&buf);
            drop(buf);
            addr
        });
        assert_eq!(ok_model.live_count(), 0);
        assert_eq!(
            ok_model.events(),
            vec![
                ModelEvent::Alloc {
                    id: Some(1),
                    address_is_null: true,
                    size: 48,
                    alloc_type: 0x3000,
                    protect: PAGE_NOACCESS,
                    ptr_addr: Some(ok_addr),
                },
                ModelEvent::Free {
                    id: Some(1),
                    ptr_addr: ok_addr,
                    size: 0,
                    free_type: 0x8000,
                    result: 1,
                    panicked: false,
                },
            ]
        );

        // 2. Ignored VirtualFree failure (BOOL = 0) with separate RetainedPool cleanup.
        let fail_pool = RetainedPool::new();
        let fail_reclaimed = fail_pool.reclaimed_counter();
        let fail_model = SyntheticModel::new();
        fail_model.attach_retained_pool(fail_pool.handle());
        fail_model.set_free_result(0);

        let fail_addr = with_synthetic_backend(51, None, &fail_model, || {
            let mut buf = VirtualAllocBuf::new(64).expect("alloc 64");
            assert_eq!(buf.protect, PAGE_READWRITE);
            assert!(buf.backend.is_some());
            let addr = buf.as_ptr().addr();
            buf.reset();
            assert_empty_private_state(&buf);
            assert!(!buf.is_valid());
            assert!(buf.is_empty());
            assert!(buf.as_ptr().is_null());
            assert_eq!(buf.try_as_slice(), Some(&[][..]));
            buf.reset();
            assert_empty_private_state(&buf);
            drop(buf);
            addr
        });
        assert_eq!(fail_pool.retained_len(), 1);
        assert_eq!(fail_reclaimed.get(), 0);
        drop(fail_pool);
        assert_eq!(fail_reclaimed.get(), 1);
        assert_eq!(fail_model.live_count(), 0);
        assert_eq!(
            fail_model.events(),
            vec![
                ModelEvent::Alloc {
                    id: Some(1),
                    address_is_null: true,
                    size: 64,
                    alloc_type: 0x3000,
                    protect: 0x04,
                    ptr_addr: Some(fail_addr),
                },
                ModelEvent::Free {
                    id: Some(1),
                    ptr_addr: fail_addr,
                    size: 0,
                    free_type: 0x8000,
                    result: 0,
                    panicked: false,
                },
            ]
        );

        // 3a. Explicit reset panic with owner outside catch_unwind: owner is already
        // cleared before the free call, so later Drop performs zero retry attempts.
        let panic_pool_a = RetainedPool::new();
        let panic_reclaimed_a = panic_pool_a.reclaimed_counter();
        let panic_model_a = SyntheticModel::new();
        panic_model_a.attach_retained_pool(panic_pool_a.handle());
        panic_model_a.set_panic_on_free(Some("injected_explicit_reset_free_panic"));

        let addr_a = with_synthetic_backend(52, None, &panic_model_a, || {
            let mut buf_guard = SafeMutantBufGuard(VirtualAllocBuf::new(64).expect("alloc 64"));
            assert_eq!(buf_guard.0.protect, PAGE_READWRITE);
            assert!(buf_guard.0.backend.is_some());
            let addr = buf_guard.0.as_ptr().addr();
            let err = catch_unwind(AssertUnwindSafe(|| buf_guard.0.reset()))
                .expect_err("explicit reset must propagate mock panic");
            assert_eq!(panic_message(err), "injected_explicit_reset_free_panic");
            assert_empty_private_state(&buf_guard.0);
            assert!(!buf_guard.0.is_valid());
            assert!(buf_guard.0.is_empty());
            assert_eq!(buf_guard.0.len(), 0);
            assert!(buf_guard.0.as_ptr().is_null());
            assert_eq!(buf_guard.0.try_as_slice(), Some(&[][..]));
            drop(buf_guard);
            addr
        });
        assert_eq!(panic_pool_a.retained_len(), 1);
        drop(panic_pool_a);
        assert_eq!(panic_reclaimed_a.get(), 1);
        assert_eq!(panic_model_a.live_count(), 0);
        assert_eq!(
            panic_model_a.events(),
            vec![
                ModelEvent::Alloc {
                    id: Some(1),
                    address_is_null: true,
                    size: 64,
                    alloc_type: 0x3000,
                    protect: 0x04,
                    ptr_addr: Some(addr_a),
                },
                ModelEvent::Free {
                    id: Some(1),
                    ptr_addr: addr_a,
                    size: 0,
                    free_type: 0x8000,
                    result: 0,
                    panicked: true,
                },
            ]
        );

        // 3b. Explicit reset panic with owner dropped during unwind: no second free
        // attempt and no double-panic abort.
        let panic_pool_b = RetainedPool::new();
        let panic_reclaimed_b = panic_pool_b.reclaimed_counter();
        let panic_model_b = SyntheticModel::new();
        panic_model_b.attach_retained_pool(panic_pool_b.handle());
        panic_model_b.set_panic_on_free(Some("injected_explicit_reset_unwind_panic"));
        let addr_b_cell = Cell::new(0usize);

        let err_b = catch_unwind(AssertUnwindSafe(|| {
            with_synthetic_backend(53, None, &panic_model_b, || {
                let mut buf = VirtualAllocBuf::new(32).expect("alloc 32");
                addr_b_cell.set(buf.as_ptr().addr());
                buf.reset();
            });
        }))
        .expect_err("explicit reset panic must unwind cleanly");
        assert_eq!(panic_message(err_b), "injected_explicit_reset_unwind_panic");
        assert_eq!(panic_pool_b.retained_len(), 1);
        drop(panic_pool_b);
        assert_eq!(panic_reclaimed_b.get(), 1);
        assert_eq!(panic_model_b.live_count(), 0);
        let addr_b = addr_b_cell.get();
        assert_ne!(addr_b, 0);
        let free_events_b: Vec<_> = panic_model_b
            .events()
            .into_iter()
            .filter(|e| matches!(e, ModelEvent::Free { .. }))
            .collect();
        assert_eq!(free_events_b.len(), 1);
        assert_eq!(
            panic_model_b.events(),
            vec![
                ModelEvent::Alloc {
                    id: Some(1),
                    address_is_null: true,
                    size: 32,
                    alloc_type: 0x3000,
                    protect: 0x04,
                    ptr_addr: Some(addr_b),
                },
                ModelEvent::Free {
                    id: Some(1),
                    ptr_addr: addr_b,
                    size: 0,
                    free_type: 0x8000,
                    result: 0,
                    panicked: true,
                },
            ]
        );
    }

    #[test]
    fn move_swap_and_overwrite_order_and_counts() {
        let model = SyntheticModel::new();
        let (addr1, addr2, addr3, addr4) = with_synthetic_backend(60, None, &model, || {
            // Move transfers ownership with zero frees.
            let mut a = VirtualAllocBuf::new(64).expect("alloc 1");
            a.as_mut_slice()[0] = 0x11;
            let addr1 = a.as_ptr().addr();
            let mut b = a;
            assert_eq!(b.as_ptr().addr(), addr1);
            assert_eq!(b.len(), 64);
            assert_eq!(b.as_slice()[0], 0x11);

            // Swap exchanges identities with zero frees; drop order reflects swapped owners.
            let mut c = VirtualAllocBuf::new(128).expect("alloc 2");
            c.as_mut_slice()[0] = 0x22;
            let addr2 = c.as_ptr().addr();
            core::mem::swap(&mut b, &mut c);
            assert_eq!(b.as_ptr().addr(), addr2);
            assert_eq!(b.len(), 128);
            assert_eq!(b.as_slice()[0], 0x22);
            assert_eq!(c.as_ptr().addr(), addr1);
            assert_eq!(c.len(), 64);
            assert_eq!(c.as_slice()[0], 0x11);

            let frees_before_drop = model
                .events()
                .iter()
                .filter(|e| matches!(e, ModelEvent::Free { .. }))
                .count();
            assert_eq!(frees_before_drop, 0);

            drop(b); // frees id 2 first
            drop(c); // frees id 1 second

            // Overwrite drops old owner immediately, then default overwrite drops replacement.
            let mut x = VirtualAllocBuf::new(32).expect("alloc 3");
            x.as_mut_slice()[0] = 0x33;
            let addr3 = x.as_ptr().addr();
            let mut y = VirtualAllocBuf::new(48).expect("alloc 4");
            y.as_mut_slice()[0] = 0x44;
            let addr4 = y.as_ptr().addr();

            x = y;
            assert_eq!(x.as_ptr().addr(), addr4);
            assert_eq!(x.len(), 48);
            assert_eq!(x.as_slice()[0], 0x44);
            assert_eq!(model.live_count(), 1);

            x = VirtualAllocBuf::default();
            assert_empty_private_state(&x);
            assert!(!x.is_valid());
            assert_eq!(model.live_count(), 0);
            drop(x);

            (addr1, addr2, addr3, addr4)
        });

        let frees: Vec<(Option<u64>, usize)> = model
            .events()
            .into_iter()
            .filter_map(|ev| match ev {
                ModelEvent::Free {
                    id,
                    ptr_addr,
                    size,
                    free_type,
                    result,
                    panicked,
                } => {
                    assert_eq!(size, 0);
                    assert_eq!(free_type, 0x8000);
                    assert_eq!(result, 1);
                    assert!(!panicked);
                    Some((id, ptr_addr))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            frees,
            vec![
                (Some(2), addr2),
                (Some(1), addr1),
                (Some(3), addr3),
                (Some(4), addr4),
            ]
        );
    }

    #[test]
    fn retained_backend_identity_across_nesting_and_scope_exit() {
        let outer_model = SyntheticModel::new();
        outer_model.set_default_lock_result(1);
        let inner_model = SyntheticModel::new();
        inner_model.set_default_lock_result(0);
        let reclaimed_outer = Rc::new(Cell::new(0usize));

        let (
            mut escaped_outer,
            mut escaped_inner,
            outer_addr1,
            inner_addr1,
            inner_addr2,
            outer_addr2,
        ) = with_synthetic_backend(70, None, &outer_model, || {
            let mut outer_buf = VirtualAllocBuf::new(64).expect("outer alloc 1");
            let outer_addr1 = outer_buf.as_ptr().addr();

            let (mut escaped_inner, inner_addr1, inner_addr2) =
                with_synthetic_backend(71, None, &inner_model, || {
                    let inner_buf = VirtualAllocBuf::new(32).expect("inner alloc 1");
                    let inner_addr1 = inner_buf.as_ptr().addr();

                    // Locking and resetting `outer_buf` inside inner scope MUST use outer_model.
                    assert!(outer_buf.lock());
                    assert!(!inner_buf.lock());
                    outer_buf.reset();

                    let escaped_inner = VirtualAllocBuf::new(48).expect("inner alloc 2");
                    let inner_addr2 = escaped_inner.as_ptr().addr();
                    drop(inner_buf);
                    (escaped_inner, inner_addr1, inner_addr2)
                });

            // Back under outer_model: `escaped_inner` MUST still route lock to inner_model.
            assert!(!escaped_inner.lock());
            escaped_inner.as_mut_slice()[0] = 0x77;
            assert_eq!(escaped_inner.as_slice()[0], 0x77);

            let mut escaped_outer = VirtualAllocBuf::new(80).expect("outer alloc 2");
            escaped_outer.as_mut_slice()[0] = 0x88;
            let outer_addr2 = escaped_outer.as_ptr().addr();

            (
                escaped_outer,
                escaped_inner,
                outer_addr1,
                inner_addr1,
                inner_addr2,
                outer_addr2,
            )
        });

        // Outside all scopes: TLS is absent and new allocation fails closed, yet
        // both returned owners remain live and use their own original backends.
        assert_eq!(current_scope_id(), None);
        let absent_err = catch_unwind(|| VirtualAllocBuf::new(16)).expect_err("absent TLS");
        assert_eq!(panic_message(absent_err), ABSENT_BACKEND_PANIC);

        assert_eq!(escaped_outer.as_slice()[0], 0x88);
        assert_eq!(escaped_inner.as_slice()[0], 0x77);
        escaped_inner.as_mut_slice()[1] = 0x78;
        assert_eq!(escaped_inner.as_slice()[1], 0x78);
        assert!(escaped_outer.lock());
        assert!(!escaped_inner.lock());

        let raw_outer = escaped_outer.release();
        let retained_outer = outer_model.take_retained(raw_outer, Rc::clone(&reclaimed_outer));
        drop(escaped_outer);
        drop(escaped_inner);

        assert_eq!(outer_model.live_count(), 0);
        assert_eq!(inner_model.live_count(), 0);
        assert_eq!(
            outer_model.events(),
            vec![
                ModelEvent::Alloc {
                    id: Some(1),
                    address_is_null: true,
                    size: 64,
                    alloc_type: 0x3000,
                    protect: 0x04,
                    ptr_addr: Some(outer_addr1),
                },
                ModelEvent::Lock {
                    id: Some(1),
                    ptr_addr: outer_addr1,
                    size: 64,
                    result: 1,
                    panicked: false,
                },
                ModelEvent::Free {
                    id: Some(1),
                    ptr_addr: outer_addr1,
                    size: 0,
                    free_type: 0x8000,
                    result: 1,
                    panicked: false,
                },
                ModelEvent::Alloc {
                    id: Some(2),
                    address_is_null: true,
                    size: 80,
                    alloc_type: 0x3000,
                    protect: 0x04,
                    ptr_addr: Some(outer_addr2),
                },
                ModelEvent::Lock {
                    id: Some(2),
                    ptr_addr: outer_addr2,
                    size: 80,
                    result: 1,
                    panicked: false,
                },
            ]
        );
        assert_eq!(
            inner_model.events(),
            vec![
                ModelEvent::Alloc {
                    id: Some(1),
                    address_is_null: true,
                    size: 32,
                    alloc_type: 0x3000,
                    protect: 0x04,
                    ptr_addr: Some(inner_addr1),
                },
                ModelEvent::Lock {
                    id: Some(1),
                    ptr_addr: inner_addr1,
                    size: 32,
                    result: 0,
                    panicked: false,
                },
                ModelEvent::Alloc {
                    id: Some(2),
                    address_is_null: true,
                    size: 48,
                    alloc_type: 0x3000,
                    protect: 0x04,
                    ptr_addr: Some(inner_addr2),
                },
                ModelEvent::Free {
                    id: Some(1),
                    ptr_addr: inner_addr1,
                    size: 0,
                    free_type: 0x8000,
                    result: 1,
                    panicked: false,
                },
                ModelEvent::Lock {
                    id: Some(2),
                    ptr_addr: inner_addr2,
                    size: 48,
                    result: 0,
                    panicked: false,
                },
                ModelEvent::Lock {
                    id: Some(2),
                    ptr_addr: inner_addr2,
                    size: 48,
                    result: 0,
                    panicked: false,
                },
                ModelEvent::Free {
                    id: Some(2),
                    ptr_addr: inner_addr2,
                    size: 0,
                    free_type: 0x8000,
                    result: 1,
                    panicked: false,
                },
            ]
        );

        // Released raw backing survives model destruction and reclaims once on drop.
        drop(outer_model);
        drop(inner_model);
        // SAFETY: `retained_outer` keeps `raw_outer` live until dropped below.
        assert_eq!(unsafe { raw_outer.read() }, 0x88);
        drop(retained_outer);
        assert_eq!(reclaimed_outer.get(), 1);
    }

    #[test]
    fn scope_integrity_nesting_panics_drop_order_and_bounded_reentry() {
        // 1. Nested normal return: drop observers verify TLS restored BEFORE context drop.
        let drops_normal: DropRecords = Rc::new(RefCell::new(Vec::new()));
        let outer = SyntheticModel::new();
        let inner = SyntheticModel::new();
        with_synthetic_backend(101, Some(Rc::clone(&drops_normal)), &outer, || {
            assert_eq!(current_scope_id(), Some(101));
            with_synthetic_backend(102, Some(Rc::clone(&drops_normal)), &inner, || {
                assert_eq!(current_scope_id(), Some(102));
                let _b = VirtualAllocBuf::new(16).expect("inner alloc");
            });
            assert_eq!(current_scope_id(), Some(101));
        });
        assert_eq!(current_scope_id(), None);
        assert_eq!(
            *drops_normal.borrow(),
            vec![(102, Ok(Some(101)), false), (101, Ok(None), false)]
        );

        // 2. Nested body panic + outermost body panic.
        let drops_body: DropRecords = Rc::new(RefCell::new(Vec::new()));
        let outer_body = SyntheticModel::new();
        let inner_body = SyntheticModel::new();
        let inner_body_addr_cell = Cell::new(0usize);
        let (outer_body_addr1, outer_body_addr2) =
            with_synthetic_backend(110, Some(Rc::clone(&drops_body)), &outer_body, || {
                let outer_buf = VirtualAllocBuf::new(32).expect("outer alloc");
                let outer_addr1 = outer_buf.as_ptr().addr();
                let err = catch_unwind(AssertUnwindSafe(|| {
                    with_synthetic_backend(111, Some(Rc::clone(&drops_body)), &inner_body, || {
                        let inner_buf = VirtualAllocBuf::new(16).expect("inner alloc");
                        inner_body_addr_cell.set(inner_buf.as_ptr().addr());
                        inner_body.push_marker("before_body_panic");
                        panic!("injected_nested_body_panic");
                    });
                }))
                .expect_err("inner body must panic");
                assert_eq!(panic_message(err), "injected_nested_body_panic");
                assert_eq!(current_scope_id(), Some(110));
                assert_eq!(*drops_body.borrow(), vec![(111, Ok(Some(110)), true)]);
                assert_eq!(inner_body.live_count(), 0);
                // Outer scope remains operational.
                let after = VirtualAllocBuf::new(24).expect("outer alloc after inner panic");
                let outer_addr2 = after.as_ptr().addr();
                (outer_addr1, outer_addr2)
            });
        assert_eq!(current_scope_id(), None);
        assert_eq!(
            *drops_body.borrow(),
            vec![(111, Ok(Some(110)), true), (110, Ok(None), false)]
        );
        assert_eq!(inner_body.live_count(), 0);
        assert_eq!(outer_body.live_count(), 0);
        let inner_body_addr = inner_body_addr_cell.get();
        assert_ne!(inner_body_addr, 0);
        assert_ne!(outer_body_addr1, 0);
        assert_ne!(outer_body_addr2, 0);
        assert_ne!(outer_body_addr1, outer_body_addr2);
        // Verify exact event ordering in inner_body: Alloc -> Marker -> Free (during unwind).
        let inner_body_events = inner_body.events();
        assert_eq!(inner_body_events.len(), 3);
        assert!(matches!(inner_body_events[0], ModelEvent::Alloc { .. }));
        assert_eq!(
            inner_body_events[1],
            ModelEvent::Marker("before_body_panic")
        );
        assert!(matches!(
            inner_body_events[2],
            ModelEvent::Free {
                panicked: false,
                ..
            }
        ));
        assert_eq!(
            inner_body_events,
            vec![
                ModelEvent::Alloc {
                    id: Some(1),
                    address_is_null: true,
                    size: 16,
                    alloc_type: 0x3000,
                    protect: 0x04,
                    ptr_addr: Some(inner_body_addr),
                },
                ModelEvent::Marker("before_body_panic"),
                ModelEvent::Free {
                    id: Some(1),
                    ptr_addr: inner_body_addr,
                    size: 0,
                    free_type: 0x8000,
                    result: 1,
                    panicked: false,
                },
            ]
        );
        assert_eq!(
            outer_body.events(),
            vec![
                ModelEvent::Alloc {
                    id: Some(1),
                    address_is_null: true,
                    size: 32,
                    alloc_type: 0x3000,
                    protect: 0x04,
                    ptr_addr: Some(outer_body_addr1),
                },
                ModelEvent::Alloc {
                    id: Some(2),
                    address_is_null: true,
                    size: 24,
                    alloc_type: 0x3000,
                    protect: 0x04,
                    ptr_addr: Some(outer_body_addr2),
                },
                ModelEvent::Free {
                    id: Some(2),
                    ptr_addr: outer_body_addr2,
                    size: 0,
                    free_type: 0x8000,
                    result: 1,
                    panicked: false,
                },
                ModelEvent::Free {
                    id: Some(1),
                    ptr_addr: outer_body_addr1,
                    size: 0,
                    free_type: 0x8000,
                    result: 1,
                    panicked: false,
                },
            ]
        );

        let drops_outermost: DropRecords = Rc::new(RefCell::new(Vec::new()));
        let outermost_model = SyntheticModel::new();
        let outermost_addr_cell = Cell::new(0usize);
        let err_outermost = catch_unwind(AssertUnwindSafe(|| {
            with_synthetic_backend(
                112,
                Some(Rc::clone(&drops_outermost)),
                &outermost_model,
                || {
                    let b = VirtualAllocBuf::new(16).expect("alloc");
                    outermost_addr_cell.set(b.as_ptr().addr());
                    panic!("injected_outermost_body_panic");
                },
            );
        }))
        .expect_err("outermost body must panic");
        assert_eq!(
            panic_message(err_outermost),
            "injected_outermost_body_panic"
        );
        assert_eq!(current_scope_id(), None);
        assert_eq!(*drops_outermost.borrow(), vec![(112, Ok(None), true)]);
        assert_eq!(outermost_model.live_count(), 0);
        let outermost_addr = outermost_addr_cell.get();
        assert_ne!(outermost_addr, 0);
        assert_eq!(
            outermost_model.events(),
            vec![
                ModelEvent::Alloc {
                    id: Some(1),
                    address_is_null: true,
                    size: 16,
                    alloc_type: 0x3000,
                    protect: 0x04,
                    ptr_addr: Some(outermost_addr),
                },
                ModelEvent::Free {
                    id: Some(1),
                    ptr_addr: outermost_addr,
                    size: 0,
                    free_type: 0x8000,
                    result: 1,
                    panicked: false,
                },
            ]
        );

        // 3. Callback panics (nested alloc, outermost alloc, nested lock, nested free).
        let drops_cb: DropRecords = Rc::new(RefCell::new(Vec::new()));
        let outer_cb = SyntheticModel::new();
        let inner_alloc_cb = SyntheticModel::new();
        inner_alloc_cb.set_panic_on_alloc(Some("injected_alloc_callback_panic"));
        let inner_lock_cb = SyntheticModel::new();
        inner_lock_cb.set_panic_on_lock(Some("injected_lock_callback_panic"));
        let free_pool = RetainedPool::new();
        let free_reclaimed = free_pool.reclaimed_counter();
        let inner_free_cb = SyntheticModel::new();
        inner_free_cb.attach_retained_pool(free_pool.handle());
        inner_free_cb.set_panic_on_free(Some("injected_free_callback_panic"));
        let lock_cb_addr_cell = Cell::new(0usize);
        let free_cb_addr_cell = Cell::new(0usize);

        with_synthetic_backend(120, Some(Rc::clone(&drops_cb)), &outer_cb, || {
            let err_a = catch_unwind(AssertUnwindSafe(|| {
                with_synthetic_backend(121, Some(Rc::clone(&drops_cb)), &inner_alloc_cb, || {
                    let _ = VirtualAllocBuf::new(16);
                });
            }))
            .expect_err("alloc callback must panic");
            assert_eq!(panic_message(err_a), "injected_alloc_callback_panic");
            assert_eq!(current_scope_id(), Some(120));
            assert_eq!(inner_alloc_cb.live_count(), 0);
            assert_eq!(
                inner_alloc_cb.events(),
                vec![ModelEvent::Alloc {
                    id: None,
                    address_is_null: true,
                    size: 16,
                    alloc_type: 0x3000,
                    protect: 0x04,
                    ptr_addr: None,
                }]
            );

            let err_l = catch_unwind(AssertUnwindSafe(|| {
                with_synthetic_backend(122, Some(Rc::clone(&drops_cb)), &inner_lock_cb, || {
                    let b = VirtualAllocBuf::new(16).expect("alloc before lock panic");
                    lock_cb_addr_cell.set(b.as_ptr().addr());
                    let _ = b.lock();
                });
            }))
            .expect_err("lock callback must panic");
            assert_eq!(panic_message(err_l), "injected_lock_callback_panic");
            assert_eq!(current_scope_id(), Some(120));
            assert_eq!(inner_lock_cb.live_count(), 0);
            let lock_cb_addr = lock_cb_addr_cell.get();
            assert_ne!(lock_cb_addr, 0);
            let lock_ev = inner_lock_cb.events();
            assert_eq!(lock_ev.len(), 3);
            assert!(matches!(lock_ev[0], ModelEvent::Alloc { size: 16, .. }));
            assert!(matches!(
                lock_ev[1],
                ModelEvent::Lock {
                    size: 16,
                    panicked: true,
                    ..
                }
            ));
            assert!(matches!(
                lock_ev[2],
                ModelEvent::Free {
                    size: 0,
                    free_type: 0x8000,
                    panicked: false,
                    ..
                }
            ));
            assert_eq!(
                lock_ev,
                vec![
                    ModelEvent::Alloc {
                        id: Some(1),
                        address_is_null: true,
                        size: 16,
                        alloc_type: 0x3000,
                        protect: 0x04,
                        ptr_addr: Some(lock_cb_addr),
                    },
                    ModelEvent::Lock {
                        id: Some(1),
                        ptr_addr: lock_cb_addr,
                        size: 16,
                        result: 0,
                        panicked: true,
                    },
                    ModelEvent::Free {
                        id: Some(1),
                        ptr_addr: lock_cb_addr,
                        size: 0,
                        free_type: 0x8000,
                        result: 1,
                        panicked: false,
                    },
                ]
            );

            let err_f = catch_unwind(AssertUnwindSafe(|| {
                with_synthetic_backend(123, Some(Rc::clone(&drops_cb)), &inner_free_cb, || {
                    let mut b = VirtualAllocBuf::new(16).expect("alloc before free panic");
                    free_cb_addr_cell.set(b.as_ptr().addr());
                    b.reset();
                });
            }))
            .expect_err("free callback must panic");
            assert_eq!(panic_message(err_f), "injected_free_callback_panic");
            assert_eq!(current_scope_id(), Some(120));
            assert_eq!(inner_free_cb.live_count(), 0);
            let free_cb_addr = free_cb_addr_cell.get();
            assert_ne!(free_cb_addr, 0);
            assert_eq!(
                inner_free_cb.events(),
                vec![
                    ModelEvent::Alloc {
                        id: Some(1),
                        address_is_null: true,
                        size: 16,
                        alloc_type: 0x3000,
                        protect: 0x04,
                        ptr_addr: Some(free_cb_addr),
                    },
                    ModelEvent::Free {
                        id: Some(1),
                        ptr_addr: free_cb_addr,
                        size: 0,
                        free_type: 0x8000,
                        result: 0,
                        panicked: true,
                    },
                ]
            );
        });
        assert_eq!(free_pool.retained_len(), 1);
        drop(free_pool);
        assert_eq!(free_reclaimed.get(), 1);
        assert_eq!(outer_cb.live_count(), 0);
        assert!(outer_cb.events().is_empty());
        assert_eq!(current_scope_id(), None);
        assert_eq!(
            *drops_cb.borrow(),
            vec![
                (121, Ok(Some(120)), true),
                (122, Ok(Some(120)), true),
                (123, Ok(Some(120)), true),
                (120, Ok(None), false),
            ]
        );

        let drops_outer_cb: DropRecords = Rc::new(RefCell::new(Vec::new()));
        let outer_alloc_cb = SyntheticModel::new();
        outer_alloc_cb.set_panic_on_alloc(Some("injected_outer_alloc_callback_panic"));
        let err_oa = catch_unwind(AssertUnwindSafe(|| {
            with_synthetic_backend(
                124,
                Some(Rc::clone(&drops_outer_cb)),
                &outer_alloc_cb,
                || {
                    let _ = VirtualAllocBuf::new(16);
                },
            );
        }))
        .expect_err("outer alloc callback must panic");
        assert_eq!(panic_message(err_oa), "injected_outer_alloc_callback_panic");
        assert_eq!(current_scope_id(), None);
        assert_eq!(*drops_outer_cb.borrow(), vec![(124, Ok(None), true)]);
        assert_eq!(outer_alloc_cb.live_count(), 0);
        assert_eq!(
            outer_alloc_cb.events(),
            vec![ModelEvent::Alloc {
                id: None,
                address_is_null: true,
                size: 16,
                alloc_type: 0x3000,
                protect: 0x04,
                ptr_addr: None,
            }]
        );

        // 4. Bounded reentry: release interior borrows before callback re-enters both
        // the same backend and a nested distinct backend.
        let drops_reentry: DropRecords = Rc::new(RefCell::new(Vec::new()));
        let outer_re = SyntheticModel::new();
        let nested_re = SyntheticModel::new();
        let outer_re_clone = outer_re.clone();
        let nested_re_clone = nested_re.clone();
        let drops_reentry_clone = Rc::clone(&drops_reentry);
        let same_re_addr = Rc::new(Cell::new(0usize));
        let nested_re_addr = Rc::new(Cell::new(0usize));
        let same_re_addr_cb = Rc::clone(&same_re_addr);
        let nested_re_addr_cb = Rc::clone(&nested_re_addr);

        outer_re.set_reentry_on_alloc(move || {
            // Re-enter the same backend (depth 1).
            let mut same_buf = VirtualAllocBuf::new(32).expect("same-backend reentrant alloc");
            same_re_addr_cb.set(same_buf.as_ptr().addr());
            same_buf.as_mut_slice()[0] = 0xCC;
            assert!(same_buf.lock());
            drop(same_buf);

            // Install and exit a nested distinct backend inside the reentry callback.
            with_synthetic_backend(131, Some(drops_reentry_clone), &nested_re_clone, || {
                assert_eq!(current_scope_id(), Some(131));
                let nested_buf = VirtualAllocBuf::new(20).expect("nested reentrant alloc");
                nested_re_addr_cb.set(nested_buf.as_ptr().addr());
                assert!(nested_buf.lock());
            });
            assert_eq!(current_scope_id(), Some(130));
            outer_re_clone.push_marker("reentry_done");
        });

        let top_re_addr =
            with_synthetic_backend(130, Some(Rc::clone(&drops_reentry)), &outer_re, || {
                let mut top_buf = VirtualAllocBuf::new(64).expect("top-level alloc");
                let top_addr = top_buf.as_ptr().addr();
                top_buf.as_mut_slice()[0] = 0xDD;
                assert_eq!(top_buf.as_slice()[0], 0xDD);
                top_addr
            });
        assert_eq!(current_scope_id(), None);
        assert_eq!(outer_re.live_count(), 0);
        assert_eq!(nested_re.live_count(), 0);
        assert_eq!(
            *drops_reentry.borrow(),
            vec![(131, Ok(Some(130)), false), (130, Ok(None), false)]
        );
        let same_addr = same_re_addr.get();
        let nested_addr = nested_re_addr.get();
        assert_ne!(same_addr, 0);
        assert_ne!(nested_addr, 0);
        assert_ne!(top_re_addr, 0);
        // Verify outer_re event sequence:
        // reentry_before -> Alloc(32) -> Lock(32) -> Free(32) -> reentry_done -> Alloc(64) -> Free(64)
        let ev = outer_re.events();
        assert_eq!(ev.len(), 7);
        assert_eq!(ev[0], ModelEvent::Marker("reentry_before"));
        assert!(matches!(ev[1], ModelEvent::Alloc { size: 32, .. }));
        assert!(matches!(ev[2], ModelEvent::Lock { size: 32, .. }));
        assert!(matches!(ev[3], ModelEvent::Free { .. }));
        assert_eq!(ev[4], ModelEvent::Marker("reentry_done"));
        assert!(matches!(ev[5], ModelEvent::Alloc { size: 64, .. }));
        assert!(matches!(ev[6], ModelEvent::Free { .. }));
        assert_eq!(
            ev,
            vec![
                ModelEvent::Marker("reentry_before"),
                ModelEvent::Alloc {
                    id: Some(1),
                    address_is_null: true,
                    size: 32,
                    alloc_type: 0x3000,
                    protect: 0x04,
                    ptr_addr: Some(same_addr),
                },
                ModelEvent::Lock {
                    id: Some(1),
                    ptr_addr: same_addr,
                    size: 32,
                    result: 1,
                    panicked: false,
                },
                ModelEvent::Free {
                    id: Some(1),
                    ptr_addr: same_addr,
                    size: 0,
                    free_type: 0x8000,
                    result: 1,
                    panicked: false,
                },
                ModelEvent::Marker("reentry_done"),
                ModelEvent::Alloc {
                    id: Some(2),
                    address_is_null: true,
                    size: 64,
                    alloc_type: 0x3000,
                    protect: 0x04,
                    ptr_addr: Some(top_re_addr),
                },
                ModelEvent::Free {
                    id: Some(2),
                    ptr_addr: top_re_addr,
                    size: 0,
                    free_type: 0x8000,
                    result: 1,
                    panicked: false,
                },
            ]
        );
        let nested_ev = nested_re.events();
        assert_eq!(nested_ev.len(), 3);
        assert_eq!(
            nested_ev,
            vec![
                ModelEvent::Alloc {
                    id: Some(1),
                    address_is_null: true,
                    size: 20,
                    alloc_type: 0x3000,
                    protect: 0x04,
                    ptr_addr: Some(nested_addr),
                },
                ModelEvent::Lock {
                    id: Some(1),
                    ptr_addr: nested_addr,
                    size: 20,
                    result: 1,
                    panicked: false,
                },
                ModelEvent::Free {
                    id: Some(1),
                    ptr_addr: nested_addr,
                    size: 0,
                    free_type: 0x8000,
                    result: 1,
                    panicked: false,
                },
            ]
        );
    }

    struct RendezvousState {
        arrived: usize,
        aborted: bool,
    }

    struct AbortableRendezvous {
        inner: Arc<(Mutex<RendezvousState>, Condvar)>,
    }

    struct RendezvousAbortGuard {
        inner: Arc<(Mutex<RendezvousState>, Condvar)>,
    }

    impl Drop for RendezvousAbortGuard {
        fn drop(&mut self) {
            let (lock, cvar) = &*self.inner;
            let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
            state.aborted = true;
            cvar.notify_all();
        }
    }

    impl AbortableRendezvous {
        fn new() -> Self {
            Self {
                inner: Arc::new((
                    Mutex::new(RendezvousState {
                        arrived: 0,
                        aborted: false,
                    }),
                    Condvar::new(),
                )),
            }
        }

        fn clone_handle(&self) -> Self {
            Self {
                inner: Arc::clone(&self.inner),
            }
        }

        fn abort_guard(&self) -> RendezvousAbortGuard {
            RendezvousAbortGuard {
                inner: Arc::clone(&self.inner),
            }
        }

        fn arrive_and_wait(&self, expected: usize, timeout: Duration) -> Result<(), &'static str> {
            let (lock, cvar) = &*self.inner;
            let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
            if state.arrived < expected && state.aborted {
                return Err("peer aborted");
            }
            state.arrived += 1;
            if state.arrived >= expected {
                cvar.notify_all();
                return Ok(());
            }
            let (mut state, wait_res) = cvar
                .wait_timeout_while(state, timeout, |s| !s.aborted && s.arrived < expected)
                .unwrap_or_else(|e| e.into_inner());
            if state.arrived >= expected {
                Ok(())
            } else if state.aborted {
                Err("peer aborted")
            } else if wait_res.timed_out() {
                state.aborted = true;
                cvar.notify_all();
                Err("rendezvous timed out")
            } else {
                Err("rendezvous failed")
            }
        }
    }

    struct JoinGuard<T>(Vec<std::thread::JoinHandle<T>>);

    impl<T> Drop for JoinGuard<T> {
        fn drop(&mut self) {
            for handle in self.0.drain(..) {
                let _ = handle.join();
            }
        }
    }

    #[test]
    fn concurrent_distinct_backends_isolated_with_abortable_rendezvous() {
        #[derive(Debug, PartialEq, Eq)]
        struct WorkerSummary {
            scope_id: u64,
            observed_scope_inside: Option<u64>,
            observed_scope_after: Option<u64>,
            lock_result: bool,
            byte_readback: u8,
            buf_addr: usize,
            event_count: usize,
            events: Vec<ModelEvent>,
            live_after: usize,
            drop_records: Vec<test_backend::DropObservation>,
        }

        let timeout = Duration::from_secs(5);
        let gate_enter = AbortableRendezvous::new();
        let gate_exit = AbortableRendezvous::new();

        // Declare `join_guard` BEFORE abort guards so unwind drops abort guards first,
        // waking any waiting peer before `join_guard` joins remaining handles.
        let mut join_guard: JoinGuard<WorkerSummary> = JoinGuard(Vec::new());
        let _parent_abort_enter = gate_enter.abort_guard();
        let _parent_abort_exit = gate_exit.abort_guard();

        fn spawn_worker(
            name: &str,
            scope_id: u64,
            lock_bool: BOOL,
            byte_val: u8,
            timeout: Duration,
            enter: AbortableRendezvous,
            exit: AbortableRendezvous,
        ) -> std::io::Result<std::thread::JoinHandle<WorkerSummary>> {
            std::thread::Builder::new()
                .name(name.to_string())
                .spawn(move || {
                    let _abort_enter = enter.abort_guard();
                    let _abort_exit = exit.abort_guard();

                    let model = SyntheticModel::new();
                    model.set_default_lock_result(lock_bool);
                    let drop_records: DropRecords = Rc::new(RefCell::new(Vec::new()));

                    let (observed_inside, lock_res, byte_readback, buf_addr) =
                        with_synthetic_backend(
                            scope_id,
                            Some(Rc::clone(&drop_records)),
                            &model,
                            || {
                                enter
                                    .arrive_and_wait(2, timeout)
                                    .expect("both workers must overlap inside distinct scopes");
                                let observed_inside = current_scope_id();
                                let mut buf = VirtualAllocBuf::new(64).expect("worker alloc");
                                let buf_addr = buf.as_ptr().addr();
                                buf.as_mut_slice()[0] = byte_val;
                                let lock_res = buf.lock();
                                let byte_readback = buf.as_slice()[0];
                                exit.arrive_and_wait(2, timeout)
                                    .expect("both workers must synchronize before scope exit");
                                drop(buf);
                                (observed_inside, lock_res, byte_readback, buf_addr)
                            },
                        );

                    let observed_after = current_scope_id();
                    let absent_err =
                        catch_unwind(|| VirtualAllocBuf::new(8)).expect_err("absent after exit");
                    assert_eq!(panic_message(absent_err), ABSENT_BACKEND_PANIC);

                    assert_ne!(buf_addr, 0);
                    let events = model.events();
                    assert_eq!(
                        events,
                        vec![
                            ModelEvent::Alloc {
                                id: Some(1),
                                address_is_null: true,
                                size: 64,
                                alloc_type: 0x3000,
                                protect: 0x04,
                                ptr_addr: Some(buf_addr),
                            },
                            ModelEvent::Lock {
                                id: Some(1),
                                ptr_addr: buf_addr,
                                size: 64,
                                result: lock_bool,
                                panicked: false,
                            },
                            ModelEvent::Free {
                                id: Some(1),
                                ptr_addr: buf_addr,
                                size: 0,
                                free_type: 0x8000,
                                result: 1,
                                panicked: false,
                            },
                        ]
                    );
                    let event_count = events.len();

                    WorkerSummary {
                        scope_id,
                        observed_scope_inside: observed_inside,
                        observed_scope_after: observed_after,
                        lock_result: lock_res,
                        byte_readback,
                        buf_addr,
                        event_count,
                        events,
                        live_after: model.live_count(),
                        drop_records: drop_records.borrow().clone(),
                    }
                })
        }

        let h1 = spawn_worker(
            "alloc-worker-1",
            201,
            1,
            0x11,
            timeout,
            gate_enter.clone_handle(),
            gate_exit.clone_handle(),
        )
        .expect("spawn worker 1");
        join_guard.0.push(h1);

        let h2 = spawn_worker(
            "alloc-worker-2",
            202,
            0,
            0x22,
            timeout,
            gate_enter.clone_handle(),
            gate_exit.clone_handle(),
        )
        .expect("spawn worker 2");
        join_guard.0.push(h2);

        let sum2 = join_guard.0.pop().unwrap().join().expect("worker 2 ok");
        let sum1 = join_guard.0.pop().unwrap().join().expect("worker 1 ok");

        let sum1_addr = sum1.buf_addr;
        let sum2_addr = sum2.buf_addr;
        assert_ne!(sum1_addr, 0);
        assert_ne!(sum2_addr, 0);
        assert_ne!(sum1_addr, sum2_addr);
        assert_eq!(
            sum1,
            WorkerSummary {
                scope_id: 201,
                observed_scope_inside: Some(201),
                observed_scope_after: None,
                lock_result: true,
                byte_readback: 0x11,
                buf_addr: sum1_addr,
                event_count: 3,
                events: vec![
                    ModelEvent::Alloc {
                        id: Some(1),
                        address_is_null: true,
                        size: 64,
                        alloc_type: 0x3000,
                        protect: 0x04,
                        ptr_addr: Some(sum1_addr),
                    },
                    ModelEvent::Lock {
                        id: Some(1),
                        ptr_addr: sum1_addr,
                        size: 64,
                        result: 1,
                        panicked: false,
                    },
                    ModelEvent::Free {
                        id: Some(1),
                        ptr_addr: sum1_addr,
                        size: 0,
                        free_type: 0x8000,
                        result: 1,
                        panicked: false,
                    },
                ],
                live_after: 0,
                drop_records: vec![(201, Ok(None), false)],
            }
        );
        assert_eq!(
            sum2,
            WorkerSummary {
                scope_id: 202,
                observed_scope_inside: Some(202),
                observed_scope_after: None,
                lock_result: false,
                byte_readback: 0x22,
                buf_addr: sum2_addr,
                event_count: 3,
                events: vec![
                    ModelEvent::Alloc {
                        id: Some(1),
                        address_is_null: true,
                        size: 64,
                        alloc_type: 0x3000,
                        protect: 0x04,
                        ptr_addr: Some(sum2_addr),
                    },
                    ModelEvent::Lock {
                        id: Some(1),
                        ptr_addr: sum2_addr,
                        size: 64,
                        result: 0,
                        panicked: false,
                    },
                    ModelEvent::Free {
                        id: Some(1),
                        ptr_addr: sum2_addr,
                        size: 0,
                        free_type: 0x8000,
                        result: 1,
                        panicked: false,
                    },
                ],
                live_after: 0,
                drop_records: vec![(202, Ok(None), false)],
            }
        );

        // Verify peer unwind aborts rendezvous immediately without stranding the peer.
        let abort_gate = AbortableRendezvous::new();
        let mut abort_joins: JoinGuard<Result<(), &'static str>> = JoinGuard(Vec::new());
        let _parent_abort = abort_gate.abort_guard();

        let waiter_gate = abort_gate.clone_handle();
        let waiter = std::thread::Builder::new()
            .name("alloc-abort-waiter".to_string())
            .spawn(move || {
                let _g = waiter_gate.abort_guard();
                waiter_gate.arrive_and_wait(2, timeout)
            })
            .expect("spawn waiter");
        abort_joins.0.push(waiter);

        let panicker_gate = abort_gate.clone_handle();
        let panicker = std::thread::Builder::new()
            .name("alloc-abort-panicker".to_string())
            .spawn(move || -> Result<(), &'static str> {
                let _g = panicker_gate.abort_guard();
                panic!("injected_peer_abort_before_rendezvous");
            })
            .expect("spawn panicker");
        abort_joins.0.push(panicker);

        let panicker_res = abort_joins.0.pop().unwrap().join();
        let waiter_res = abort_joins
            .0
            .pop()
            .unwrap()
            .join()
            .expect("waiter must not panic");
        assert_eq!(
            panic_message(panicker_res.expect_err("panicker must panic")),
            "injected_peer_abort_before_rendezvous"
        );
        assert_eq!(waiter_res, Err("peer aborted"));
    }

    #[test]
    fn native_transport_signatures_and_retention() {
        // Independently pinned Win32 Memory ABI constants and BOOL representation.
        assert_eq!(core::mem::size_of::<BOOL>(), 4);
        assert!((-1 as BOOL) < 0);
        assert_eq!(MEM_COMMIT, 0x0000_1000);
        assert_eq!(MEM_RESERVE, 0x0000_2000);
        assert_eq!(MEM_COMMIT | MEM_RESERVE, 0x0000_3000);
        assert_eq!(MEM_RELEASE, 0x0000_8000);
        assert_eq!(PAGE_NOACCESS, 0x01);
        assert_eq!(PAGE_READONLY, 0x02);
        assert_eq!(PAGE_READWRITE, 0x04);
        assert_eq!(PAGE_WRITECOPY, 0x08);
        assert_eq!(PAGE_EXECUTE, 0x10);
        assert_eq!(PAGE_EXECUTE_READ, 0x20);
        assert_eq!(PAGE_EXECUTE_READWRITE, 0x40);
        assert_eq!(PAGE_EXECUTE_WRITECOPY, 0x80);
        assert_eq!(PAGE_GUARD, 0x100);
        assert_eq!(PAGE_NOCACHE, 0x200);
        assert_eq!(PAGE_WRITECOMBINE, 0x400);

        // Pin exact native Windows signatures and retain opaque raw pointers through
        // `black_box` without ever invoking the retained entries.
        #[cfg(not(miri))]
        {
            type VirtualAllocFn =
                unsafe extern "system" fn(*const c_void, usize, u32, u32) -> *mut c_void;
            type VirtualLockFn = unsafe extern "system" fn(*const c_void, usize) -> BOOL;
            type VirtualFreeFn = unsafe extern "system" fn(*mut c_void, usize, u32) -> BOOL;

            let win_alloc: VirtualAllocFn = VirtualAlloc;
            let win_lock: VirtualLockFn = VirtualLock;
            let win_free: VirtualFreeFn = VirtualFree;

            let win_alloc_raw: *const () = core::hint::black_box(win_alloc as *const ());
            let win_lock_raw: *const () = core::hint::black_box(win_lock as *const ());
            let win_free_raw: *const () = core::hint::black_box(win_free as *const ());
            assert!(!win_alloc_raw.is_null());
            assert!(!win_lock_raw.is_null());
            assert!(!win_free_raw.is_null());

            let transport_alloc: VirtualAllocFn = native_virtual_alloc;
            let transport_lock: VirtualLockFn = native_virtual_lock;
            let transport_free: VirtualFreeFn = native_virtual_free;

            let transport_alloc_raw: *const () =
                core::hint::black_box(transport_alloc as *const ());
            let transport_lock_raw: *const () = core::hint::black_box(transport_lock as *const ());
            let transport_free_raw: *const () = core::hint::black_box(transport_free as *const ());
            assert!(!transport_alloc_raw.is_null());
            assert!(!transport_lock_raw.is_null());
            assert!(!transport_free_raw.is_null());
        }
    }
}
