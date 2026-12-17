//! Owned kernel metadata cache and guest virtual-memory transport.
//!
//! Reference source: `reference-hyper-reV/usermode/src/sys/kernel.{hpp,cpp}`.
//!
//! Preserves the signed offline metadata cache subset (`docs/PORTING.md` §5 #49 /
//! `docs/PORT_INTERFACE_A4_KERNEL_METADATA.md`) and extends `KernelState` with full
//! native and injectable initialization, module snapshot parsing, and hypercall-backed
//! virtual memory read/write operations (`docs/PORTING.md` §5 #66).

use core::cell::Cell;
use core::mem::size_of;
use core::ptr::from_ref;
use std::collections::{HashMap, HashSet};

use pe::ImageRef;
use shared::hypercall::normalize_cr3;

use crate::hypercall::MemOpError;
use crate::nt::kernel_module::KernelModules;

const NTOSKRNL_NAME: &[u8] = b"ntoskrnl.exe";

/// Cached metadata and resolved non-forwarded export addresses for a single kernel module.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelModule {
    pub base: u64,
    pub size: u32,
    pub exports: HashMap<Vec<u8>, u64>,
}

/// Owned kernel metadata cache replacing the reference file-static `sys::kern` globals.
///
/// Separates the controller's hardware CPL-3 CR3 (`user_cr3`) from the kernel-capable CR3
/// (`kernel_cr3`, `KPROCESS.DirectoryTableBase`) so both non-KVA (`user_cr3 == kernel_cr3`)
/// and Windows KVA Shadow / KPTI (`user_cr3 != kernel_cr3`) systems route usermode buffer
/// accesses and upper-half kernel accesses to the right page-table root.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelState {
    /// Controller's CPL-3 CR3 (`KPROCESS.UserDirectoryTableBase` under KVA Shadow;
    /// equal to `kernel_cr3` when KVA Shadow is inactive).
    pub user_cr3: u64,
    /// Kernel-capable CR3 (`KPROCESS.DirectoryTableBase`) mapping `ntoskrnl.exe` and
    /// kernel structures. Equal to `user_cr3` on non-KVA systems.
    pub kernel_cr3: u64,
    pub modules_list: HashMap<Vec<u8>, KernelModule>,
}

impl KernelState {
    /// Creates an empty [`KernelState`] with `user_cr3 == 0`, `kernel_cr3 == 0`, and no cached
    /// modules.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` iff both CR3s are non-zero and refer to distinct physical PML4 roots
    /// (Windows KVA Shadow / KPTI split user/kernel page tables).
    #[inline]
    pub const fn is_kva_split(&self) -> bool {
        let u = normalize_cr3(self.user_cr3);
        let k = normalize_cr3(self.kernel_cr3);
        u != 0 && k != 0 && u != k
    }

    /// Looks up exact `b"ntoskrnl.exe"` metadata in `modules_list`.
    pub fn nt(&self) -> Option<&KernelModule> {
        self.modules_list.get(NTOSKRNL_NAME)
    }

    /// Refreshes `modules_list` from an optional snapshot of
    /// `(exact_name_bytes, base, reported_size, optional_mapped_image_bytes)` tuples.
    ///
    /// - `None` indicates unavailable snapshot input and preserves the entire state unchanged.
    /// - `Some(iter)` iterates once in supplied order, updates cached modules sequentially, and
    ///   prunes unseen entries only after normal iterator completion.
    /// - `user_cr3` and `kernel_cr3` are never queried or modified.
    /// - Numeric `base` and `rva` values are metadata only and are never dereferenced.
    pub fn refresh_from_images<'n, 'i, I>(&mut self, snapshot: Option<I>)
    where
        I: IntoIterator<Item = (&'n [u8], u64, u32, Option<&'i [u8]>)>,
    {
        let Some(modules) = snapshot else {
            return;
        };

        let mut seen: HashSet<Vec<u8>> = HashSet::new();

        for (name_bytes, base, size, image_bytes) in modules {
            if base == 0 {
                continue;
            }

            if !seen.contains(name_bytes) {
                seen.insert(name_bytes.to_vec());
            }

            if self
                .modules_list
                .get(name_bytes)
                .is_some_and(|existing| existing.base == base && existing.size == size)
            {
                continue;
            }

            let Some(raw_image) = image_bytes else {
                continue;
            };

            let Some(image) = ImageRef::from_bytes(raw_image) else {
                continue;
            };

            let mut exports = HashMap::new();
            for exp in image.exports_bytes() {
                if exp.forwarded {
                    continue;
                }

                if !exports.contains_key(exp.name) {
                    exports.insert(exp.name.to_vec(), base.wrapping_add(u64::from(exp.rva)));
                }
            }

            self.modules_list.insert(
                name_bytes.to_vec(),
                KernelModule {
                    base,
                    size,
                    exports,
                },
            );
        }

        self.modules_list.retain(|name, _| seen.contains(name));
    }
}

const _: () = assert!(size_of::<usize>() == 8);

const NTOSKRNL_UNAVAILABLE_ERR: &str =
    "kernel initialization: ntoskrnl.exe metadata or image reads are unavailable";
const KERNEL_CR3_UNAVAILABLE_ERR: &str =
    "kernel initialization: failed to acquire a kernel-capable CR3";

fn parse_single_module<FRead>(base: u64, size: u32, read_virt: &mut FRead) -> Option<KernelModule>
where
    FRead: FnMut(u64, &mut [u8]) -> bool,
{
    let dumped = crate::sys::dump::run(base, read_virt)?;
    let image = dumped.image();
    let mut exports = HashMap::new();
    for exp in image.exports_bytes() {
        if exp.forwarded {
            continue;
        }
        if !exports.contains_key(exp.name) {
            exports.insert(exp.name.to_vec(), base.wrapping_add(u64::from(exp.rva)));
        }
    }
    Some(KernelModule {
        base,
        size,
        exports,
    })
}

#[cfg(test)]
fn read_bytes_with_copy<FCopy>(
    user_cr3: u64,
    va: u64,
    out: &mut [u8],
    target_cr3: u64,
    mut virt_copy: FCopy,
) -> bool
where
    FCopy: FnMut(u64, u64, u64, u64, u64) -> bool,
{
    if out.is_empty() {
        return true;
    }
    let size = out.len() as u64;
    let dst_va = out.as_mut_ptr().expose_provenance() as u64;
    virt_copy(target_cr3, va, user_cr3, dst_va, size)
}

impl KernelState {
    #[allow(clippy::too_many_arguments)]
    fn init_with_split_logger<FUserCr3, FKernelCr3, FSnap, FRead, FResolveSelf, FLog>(
        &mut self,
        get_user_cr3: FUserCr3,
        mut acquire_kernel_cr3: FKernelCr3,
        snapshot_modules: FSnap,
        mut read_virt: FRead,
        resolve_self_cr3: FResolveSelf,
        mut log_err: FLog,
    ) -> bool
    where
        FUserCr3: FnOnce() -> u64,
        FKernelCr3: FnMut(u64, bool) -> Option<u64>,
        FSnap: FnOnce() -> KernelModules,
        FRead: FnMut(u64, u64, &mut [u8]) -> bool,
        FResolveSelf: FnOnce(&KernelState) -> Option<u64>,
        FLog: FnMut(&str),
    {
        self.user_cr3 = get_user_cr3();
        self.kernel_cr3 = 0;
        let norm_user = normalize_cr3(self.user_cr3);
        if norm_user == 0 {
            return false;
        }

        let snapshot = snapshot_modules();
        if snapshot.is_empty() {
            log_err(NTOSKRNL_UNAVAILABLE_ERR);
            return false;
        }

        let Some((nt_base, nt_size)) = snapshot
            .iter()
            .find(|m| m.is_valid() && m.name_bytes == NTOSKRNL_NAME)
            .map(|m| (m.base as u64, m.size))
        else {
            log_err(NTOSKRNL_UNAVAILABLE_ERR);
            return false;
        };

        let Some(raw_kcr3) = acquire_kernel_cr3(nt_base, false) else {
            log_err(KERNEL_CR3_UNAVAILABLE_ERR);
            return false;
        };
        let norm_kcr3 = normalize_cr3(raw_kcr3);
        if norm_kcr3 == 0 {
            log_err(KERNEL_CR3_UNAVAILABLE_ERR);
            return false;
        }
        self.kernel_cr3 = if norm_kcr3 == norm_user {
            self.user_cr3
        } else {
            norm_kcr3
        };

        // Parse `ntoskrnl.exe` first; on failure (e.g., transient/exited bootstrap CR3 under
        // KVA Shadow), retry once with an explicit Ring -1 refresh capture.
        let mut parsed_nt = parse_single_module(nt_base, nt_size, &mut |va, buf| {
            read_virt(self.kernel_cr3, va, buf)
        });
        if parsed_nt.is_none()
            && let Some(refreshed) = acquire_kernel_cr3(nt_base, true)
        {
            let norm_refreshed = normalize_cr3(refreshed);
            if norm_refreshed != 0 {
                self.kernel_cr3 = if norm_refreshed == norm_user {
                    self.user_cr3
                } else {
                    norm_refreshed
                };
                parsed_nt = parse_single_module(nt_base, nt_size, &mut |va, buf| {
                    read_virt(self.kernel_cr3, va, buf)
                });
            }
        }

        let Some(nt_mod) = parsed_nt else {
            log_err(NTOSKRNL_UNAVAILABLE_ERR);
            return false;
        };
        self.modules_list.insert(NTOSKRNL_NAME.to_vec(), nt_mod);

        // Under KVA Shadow (`user_cr3 != kernel_cr3`), pin `kernel_cr3` to the controller's own
        // persistent `KPROCESS.DirectoryTableBase` (`self_proc.cr3`) before parsing remaining
        // modules so a transient bootstrap process CR3 cannot become stale later.
        if normalize_cr3(self.user_cr3) != normalize_cr3(self.kernel_cr3)
            && let Some(self_cr3) = resolve_self_cr3(self)
        {
            let norm_self = normalize_cr3(self_cr3);
            if norm_self != 0 {
                self.kernel_cr3 = norm_self;
            }
        }

        let active_kcr3 = self.kernel_cr3;
        self.parse_modules_snapshot(&snapshot, |va, buf| read_virt(active_kcr3, va, buf));
        if self.nt().is_none() {
            log_err(NTOSKRNL_UNAVAILABLE_ERR);
            return false;
        }

        true
    }

    /// Queries the controller's CPL-3 CR3 (`user_cr3`), snapshots loaded kernel modules to
    /// locate `ntoskrnl.exe`, acquires a validated kernel-capable CR3 (`kernel_cr3`, returning
    /// `user_cr3` immediately on non-KVA systems or capturing a CPL-0 CR3 under KVA Shadow),
    /// parses `ntoskrnl.exe` first (retrying once with refresh on failure), pins `kernel_cr3`
    /// to the controller's own `KPROCESS.DirectoryTableBase` when split, and parses remaining
    /// kernel modules.
    ///
    /// # Safety
    /// Caller must uphold all preconditions of `hypercall::curr_cr3`,
    /// `hypercall::acquire_kernel_cr3`, `hypercall::mem_read`, `hypercall::translate_va`,
    /// and [`Self::parse_modules`] (compatible `hyperv-attachment` active in Ring -1 and
    /// valid guest kernel address space / module mappings).
    pub unsafe fn init(&mut self) -> bool {
        let active_user_cr3 = Cell::new(0u64);
        self.init_with_split(
            || {
                // SAFETY: Forwarded to caller's `KernelState::init` contract.
                let cr3 = unsafe { crate::hypercall::curr_cr3() };
                active_user_cr3.set(cr3);
                cr3
            },
            |probe_va, refresh| {
                // SAFETY: Forwarded to caller's `KernelState::init` contract.
                if refresh {
                    unsafe { crate::hypercall::acquire_kernel_cr3_refresh(probe_va) }
                } else {
                    unsafe { crate::hypercall::acquire_kernel_cr3(probe_va) }
                }
            },
            KernelModules::snapshot,
            |target_cr3, va, buf| {
                let user_cr3 = active_user_cr3.get();
                // SAFETY: Forwarded to caller's `KernelState::init` contract; `user_cr3` is
                // the controller's CPL-3 CR3 and `target_cr3` is the validated kernel CR3.
                unsafe { crate::hypercall::mem_read(user_cr3, target_cr3, va, buf).is_ok() }
            },
            |k| {
                // SAFETY: `k` has valid `user_cr3`, bootstrap `kernel_cr3`, and cached `nt()`.
                match unsafe { crate::sys::process::derive_offsets_and_self(k) } {
                    Ok((_, self_proc)) => Some(self_proc.cr3),
                    Err(err) => {
                        crate::log_err!(
                            "kernel initialization: failed to pin controller DirectoryTableBase ({err}); continuing with bootstrap kernel CR3"
                        );
                        None
                    }
                }
            },
        )
    }

    /// Injectable split-CR3 equivalent of [`Self::init`] over caller-supplied user CR3,
    /// kernel CR3 acquisition, kernel module snapshot, CR3-explicit virtual-memory reader,
    /// and controller self-CR3 pinning callbacks.
    pub fn init_with_split<FUserCr3, FKernelCr3, FSnap, FRead, FResolveSelf>(
        &mut self,
        get_user_cr3: FUserCr3,
        acquire_kernel_cr3: FKernelCr3,
        snapshot_modules: FSnap,
        read_virt: FRead,
        resolve_self_cr3: FResolveSelf,
    ) -> bool
    where
        FUserCr3: FnOnce() -> u64,
        FKernelCr3: FnMut(u64, bool) -> Option<u64>,
        FSnap: FnOnce() -> KernelModules,
        FRead: FnMut(u64, u64, &mut [u8]) -> bool,
        FResolveSelf: FnOnce(&KernelState) -> Option<u64>,
    {
        self.init_with_split_logger(
            get_user_cr3,
            acquire_kernel_cr3,
            snapshot_modules,
            read_virt,
            resolve_self_cr3,
            |msg| {
                crate::log_err!("{msg}");
            },
        )
    }

    /// Injectable unified-CR3 (non-KVA) equivalent of [`Self::init`] over caller-supplied
    /// CR3 query, kernel module snapshot, and guest virtual-memory reader callbacks.
    pub fn init_with<FCr3, FSnap, FRead>(
        &mut self,
        get_cr3: FCr3,
        snapshot_modules: FSnap,
        mut read_virt: FRead,
    ) -> bool
    where
        FCr3: FnOnce() -> u64,
        FSnap: FnOnce() -> KernelModules,
        FRead: FnMut(u64, &mut [u8]) -> bool,
    {
        let captured = Cell::new(0u64);
        self.init_with_split(
            || {
                let cr3 = get_cr3();
                captured.set(cr3);
                cr3
            },
            |_probe_va, refresh| (!refresh).then(|| captured.get()),
            snapshot_modules,
            |_cr3, va, buf| read_virt(va, buf),
            |_k| None,
        )
    }

    #[cfg(test)]
    fn init_with_logger<FCr3, FSnap, FRead, FLog>(
        &mut self,
        get_cr3: FCr3,
        snapshot_modules: FSnap,
        mut read_virt: FRead,
        log_err: FLog,
    ) -> bool
    where
        FCr3: FnOnce() -> u64,
        FSnap: FnOnce() -> KernelModules,
        FRead: FnMut(u64, &mut [u8]) -> bool,
        FLog: FnMut(&str),
    {
        let captured = Cell::new(0u64);
        self.init_with_split_logger(
            || {
                let cr3 = get_cr3();
                captured.set(cr3);
                cr3
            },
            |_probe_va, refresh| (!refresh).then(|| captured.get()),
            snapshot_modules,
            |_cr3, va, buf| read_virt(va, buf),
            |_k| None,
            log_err,
        )
    }

    /// Snapshots loaded kernel modules via [`KernelModules::snapshot`], dumps any new or
    /// changed module images under `self.kernel_cr3` (writing controller buffers under
    /// `self.user_cr3`), updates non-forwarded export tables, and prunes unseen modules.
    ///
    /// # Safety
    /// Caller must uphold all preconditions of `hypercall::mem_read` for reading loaded
    /// kernel module headers and sections under `self.kernel_cr3`.
    pub unsafe fn parse_modules(&mut self) {
        let user_cr3 = self.user_cr3;
        let kernel_cr3 = self.kernel_cr3;
        self.parse_modules_with(KernelModules::snapshot, |va, buf| {
            // SAFETY: Forwarded to caller's `KernelState::parse_modules` contract.
            unsafe { crate::hypercall::mem_read(user_cr3, kernel_cr3, va, buf).is_ok() }
        });
    }

    fn parse_modules_snapshot<FRead>(&mut self, current: &KernelModules, mut read_virt: FRead)
    where
        FRead: FnMut(u64, &mut [u8]) -> bool,
    {
        if current.is_empty() {
            return;
        }

        let mut seen: HashSet<Vec<u8>> = HashSet::new();

        for module in current.iter() {
            if !module.is_valid() {
                continue;
            }

            let base = module.base as u64;
            let size = module.size;
            let name_bytes = module.name_bytes;

            if !seen.contains(name_bytes) {
                seen.insert(name_bytes.to_vec());
            }

            if self
                .modules_list
                .get(name_bytes)
                .is_some_and(|existing| existing.base == base && existing.size == size)
            {
                continue;
            }

            let Some(parsed) = parse_single_module(base, size, &mut read_virt) else {
                continue;
            };

            self.modules_list.insert(name_bytes.to_vec(), parsed);
        }

        self.modules_list.retain(|name, _| seen.contains(name));
    }

    /// Injectable equivalent of [`Self::parse_modules`] over caller-supplied snapshot
    /// and virtual-memory reader callbacks.
    ///
    /// Preserves the existing cache when the snapshot is unavailable (`is_empty()`), skips
    /// `base == 0` entries, retains unchanged `(base, size)` entries without re-dumping,
    /// dumps new/changed modules via [`crate::sys::dump::run`], extracts non-forwarded
    /// [`pe::ImageRef::exports_bytes`] entries, and prunes unseen modules at completion.
    pub fn parse_modules_with<FSnap, FRead>(&mut self, snapshot_modules: FSnap, read_virt: FRead)
    where
        FSnap: FnOnce() -> KernelModules,
        FRead: FnMut(u64, &mut [u8]) -> bool,
    {
        let current = snapshot_modules();
        self.parse_modules_snapshot(&current, read_virt);
    }

    #[cfg(test)]
    fn read_bytes_with<FCopy>(
        &self,
        va: u64,
        out: &mut [u8],
        cr3: u64,
        virt_copy: FCopy,
    ) -> bool
    where
        FCopy: FnMut(u64, u64, u64, u64, u64) -> bool,
    {
        read_bytes_with_copy(self.user_cr3, va, out, cr3, virt_copy)
    }

    #[cfg(test)]
    fn read_bytes_curr_with<FCopy>(&self, va: u64, out: &mut [u8], virt_copy: FCopy) -> bool
    where
        FCopy: FnMut(u64, u64, u64, u64, u64) -> bool,
    {
        self.read_bytes_with(va, out, self.kernel_cr3, virt_copy)
    }

    #[cfg(test)]
    fn write_bytes_with<FCopy>(
        &self,
        va: u64,
        data: &[u8],
        cr3: u64,
        mut virt_copy: FCopy,
    ) -> bool
    where
        FCopy: FnMut(u64, u64, u64, u64, u64) -> bool,
    {
        if data.is_empty() {
            return true;
        }
        let size = data.len() as u64;
        let src_va = data.as_ptr().expose_provenance() as u64;
        virt_copy(self.user_cr3, src_va, cr3, va, size)
    }

    #[cfg(test)]
    fn write_bytes_curr_with<FCopy>(&self, va: u64, data: &[u8], virt_copy: FCopy) -> bool
    where
        FCopy: FnMut(u64, u64, u64, u64, u64) -> bool,
    {
        self.write_bytes_with(va, data, self.kernel_cr3, virt_copy)
    }

    #[cfg(test)]
    fn read_val_with<T: Copy + Default, FCopy>(&self, va: u64, cr3: u64, mut virt_copy: FCopy) -> T
    where
        FCopy: FnMut(u64, u64, u64, u64, u64) -> bool,
    {
        let mut out = T::default();
        let size = size_of::<T>();
        if size == 0 {
            return out;
        }
        let dst_va = (&raw mut out).expose_provenance() as u64;
        let _ = virt_copy(cr3, va, self.user_cr3, dst_va, size as u64);
        out
    }

    #[cfg(test)]
    fn write_val_with<T: Copy, FCopy>(
        &self,
        va: u64,
        val: &T,
        cr3: u64,
        mut virt_copy: FCopy,
    ) -> bool
    where
        FCopy: FnMut(u64, u64, u64, u64, u64) -> bool,
    {
        let size = size_of::<T>();
        if size == 0 {
            return true;
        }
        let src_va = from_ref(val).expose_provenance() as u64;
        virt_copy(self.user_cr3, src_va, cr3, va, size as u64)
    }

    /// Reads `out.len()` bytes from `(cr3, va)` into `out` (controller buffer under
    /// `self.user_cr3`) via guarded `HcType::MemRead`, returning the underlying [`MemOpError`]
    /// on failure.
    ///
    /// Returns `Ok(())` immediately when `out` is empty.
    ///
    /// # Safety
    /// Caller must uphold all preconditions of `hypercall::mem_read` for reading
    /// `out.len()` bytes from `(cr3, va)`.
    pub unsafe fn read_bytes_result(
        &self,
        va: u64,
        out: &mut [u8],
        cr3: u64,
    ) -> Result<(), MemOpError> {
        // SAFETY: Forwarded to caller's `read_bytes_result` contract.
        unsafe { crate::hypercall::mem_read(self.user_cr3, cr3, va, out) }
    }

    /// Reads `out.len()` bytes from `(self.kernel_cr3, va)` into `out` (controller buffer
    /// under `self.user_cr3`), returning the underlying [`MemOpError`] on failure.
    ///
    /// # Safety
    /// Caller must uphold all preconditions of [`Self::read_bytes_result`] with
    /// `cr3 = self.kernel_cr3`.
    pub unsafe fn read_bytes_curr_result(&self, va: u64, out: &mut [u8]) -> Result<(), MemOpError> {
        // SAFETY: Forwarded to caller's `read_bytes_curr_result` contract.
        unsafe { crate::hypercall::mem_read(self.user_cr3, self.kernel_cr3, va, out) }
    }

    /// Reads `out.len()` bytes from `(cr3, va)` into `out` (controller buffer under
    /// `self.user_cr3`) via guarded `HcType::MemRead`.
    ///
    /// Returns `true` immediately when `out` is empty.
    ///
    /// # Safety
    /// Caller must uphold all preconditions of `hypercall::mem_read` for reading
    /// `out.len()` bytes from `(cr3, va)`.
    pub unsafe fn read_bytes(&self, va: u64, out: &mut [u8], cr3: u64) -> bool {
        // SAFETY: Forwarded to caller's `read_bytes` contract.
        unsafe { self.read_bytes_result(va, out, cr3).is_ok() }
    }

    /// Reads `out.len()` bytes from `(self.kernel_cr3, va)` into `out` (controller buffer
    /// under `self.user_cr3`).
    ///
    /// # Safety
    /// Caller must uphold all preconditions of [`Self::read_bytes`] with `cr3 = self.kernel_cr3`.
    pub unsafe fn read_bytes_curr(&self, va: u64, out: &mut [u8]) -> bool {
        // SAFETY: Forwarded to caller's `read_bytes_curr` contract.
        unsafe { self.read_bytes_curr_result(va, out).is_ok() }
    }

    /// Writes `data` (controller buffer under `self.user_cr3`) into `(cr3, va)` via guarded
    /// `HcType::MemWrite`.
    ///
    /// Returns `true` immediately when `data` is empty.
    ///
    /// # Safety
    /// Caller must uphold all preconditions of `hypercall::mem_write` for writing
    /// `data.len()` bytes into `(cr3, va)`.
    pub unsafe fn write_bytes(&self, va: u64, data: &[u8], cr3: u64) -> bool {
        // SAFETY: Forwarded to caller's `write_bytes` contract.
        unsafe { crate::hypercall::mem_write(self.user_cr3, cr3, va, data).is_ok() }
    }

    /// Writes `data` (controller buffer under `self.user_cr3`) into `(self.kernel_cr3, va)`.
    ///
    /// # Safety
    /// Caller must uphold all preconditions of [`Self::write_bytes`] with `cr3 = self.kernel_cr3`.
    pub unsafe fn write_bytes_curr(&self, va: u64, data: &[u8]) -> bool {
        // SAFETY: Forwarded to caller's `write_bytes_curr` contract.
        unsafe { crate::hypercall::mem_write(self.user_cr3, self.kernel_cr3, va, data).is_ok() }
    }

    /// Reads a value of type `T` from `(cr3, va)` via guarded `HcType::MemRead` into an
    /// initialized default-constructed local (never `MaybeUninit`, `docs/PORTING.md` §5 #13).
    ///
    /// Returns `T::default()` (or a partially written value on partial-prefix copy failure),
    /// matching `reference-hyper-reV/usermode/src/sys/kernel.hpp:31-36`.
    ///
    /// # Safety
    /// - Caller must uphold all preconditions of `hypercall::mem_read` for reading
    ///   `size_of::<T>()` bytes from `(cr3, va)`.
    /// - Any bytes written into the destination (including on partial failure) must form
    ///   a valid bit pattern for `T` (e.g., plain integer/POD types).
    pub unsafe fn read_val<T: Copy + Default>(&self, va: u64, cr3: u64) -> T {
        let mut out = T::default();
        let size = size_of::<T>();
        if size == 0 {
            return out;
        }
        let mut bytes = vec![0u8; size];
        // SAFETY: Forwarded to caller's `read_val` contract.
        let copied = match unsafe { crate::hypercall::mem_read(self.user_cr3, cr3, va, &mut bytes) }
        {
            Ok(()) => size,
            Err(err) => err.bytes_transferred.min(size),
        };
        if copied > 0 {
            // SAFETY: `copied <= size == size_of::<T>()`, `bytes` is disjoint from `out`,
            // and caller guarantees any transferred bytes form a valid bit pattern for `T`.
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), (&raw mut out).cast::<u8>(), copied);
            }
        }
        out
    }

    /// Writes `val` into `(cr3, va)` via guarded `HcType::MemWrite`.
    ///
    /// # Safety
    /// - Caller must uphold all preconditions of `hypercall::mem_write` for writing
    ///   `size_of::<T>()` bytes to `(cr3, va)`.
    /// - Reading `size_of::<T>()` bytes from `val` must be valid for the destination
    ///   (e.g., `T` contains no uninitialized padding bytes incompatible with the transfer).
    pub unsafe fn write_val<T: Copy>(&self, va: u64, val: &T, cr3: u64) -> bool {
        let size = size_of::<T>();
        if size == 0 {
            return true;
        }
        // SAFETY: Caller guarantees reading `size_of::<T>()` bytes from `val` is valid
        // (no uninitialized padding bytes); `val` stays live for the duration of `mem_write`.
        let src = unsafe { core::slice::from_raw_parts(from_ref(val).cast::<u8>(), size) };
        // SAFETY: Forwarded to caller's `write_val` contract.
        unsafe { crate::hypercall::mem_write(self.user_cr3, cr3, va, src).is_ok() }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;
    use std::panic::{AssertUnwindSafe, catch_unwind, panic_any};

    use pe::ImageRef;

    use super::{KernelModule, KernelState};

    type SnapshotRow<'n, 'i> = (&'n [u8], u64, u32, Option<&'i [u8]>);

    const DOS_MAGIC: u16 = 0x5A4D;
    const NT_SIGNATURE: u32 = 0x0000_4550;
    const MACHINE_X64: u16 = 0x8664;
    const OPT_HDR_SIZE: u16 = 0x00F0;
    const OPT_HDR64_MAGIC: u16 = 0x020B;
    const NUM_DATA_DIRS: u32 = 16;
    const EXPORT_DIR_RVA: u32 = 0x0180;
    const EXPORT_DIR_SIZE: u32 = 0x0080;
    const FORWARDER_STR_RVA: u32 = 0x01A8;
    const TABLES_START_RVA: usize = 0x0200;

    #[derive(Clone, Copy)]
    enum ExportSpec {
        Ordinary(u32),
        Forwarded,
    }

    #[repr(C, align(8))]
    struct AlignedBacking<const N: usize>([u8; N]);

    fn write_u16_le(buf: &mut [u8], offset: usize, value: u16) {
        buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u32_le(buf: &mut [u8], offset: usize, value: u32) {
        buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn write_i32_le(buf: &mut [u8], offset: usize, value: i32) {
        buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn build_pe_no_exports(lfanew: usize) -> Vec<u8> {
        assert!(lfanew >= 0x40 && lfanew + 0x108 <= EXPORT_DIR_RVA as usize);
        let mut buf = vec![0u8; EXPORT_DIR_RVA as usize];
        write_u16_le(&mut buf, 0x00, DOS_MAGIC);
        write_i32_le(&mut buf, 0x3C, lfanew as i32);
        write_u32_le(&mut buf, lfanew, NT_SIGNATURE);
        write_u16_le(&mut buf, lfanew + 0x04, MACHINE_X64);
        write_u16_le(&mut buf, lfanew + 0x14, OPT_HDR_SIZE);
        write_u16_le(&mut buf, lfanew + 0x18, OPT_HDR64_MAGIC);
        let size_of_image = buf.len() as u32;
        write_u32_le(&mut buf, lfanew + 0x50, size_of_image);
        write_u32_le(&mut buf, lfanew + 0x84, NUM_DATA_DIRS);
        buf
    }

    fn build_pe_with_exports(lfanew: usize, entries: &[(&[u8], ExportSpec)]) -> Vec<u8> {
        let mut buf = build_pe_no_exports(lfanew);
        buf.resize(TABLES_START_RVA, 0);

        write_u32_le(&mut buf, lfanew + 0x88, EXPORT_DIR_RVA);
        write_u32_le(&mut buf, lfanew + 0x8C, EXPORT_DIR_SIZE);

        let fwd_target = b"FWD.Target\0";
        let fwd_start = FORWARDER_STR_RVA as usize;
        buf[fwd_start..fwd_start + fwd_target.len()].copy_from_slice(fwd_target);

        let count = entries.len();
        let funcs_rva = TABLES_START_RVA;
        let names_rva = funcs_rva + count * 4;
        let ords_rva = names_rva + count * 4;
        let strings_start = ords_rva + count * 2;
        buf.resize(strings_start, 0);

        let dir_off = EXPORT_DIR_RVA as usize;
        write_u32_le(&mut buf, dir_off + 0x10, 1);
        write_u32_le(&mut buf, dir_off + 0x14, count as u32);
        write_u32_le(&mut buf, dir_off + 0x18, count as u32);
        write_u32_le(&mut buf, dir_off + 0x1C, funcs_rva as u32);
        write_u32_le(&mut buf, dir_off + 0x20, names_rva as u32);
        write_u32_le(&mut buf, dir_off + 0x24, ords_rva as u32);

        for (idx, &(name, spec)) in entries.iter().enumerate() {
            assert!(
                !name.contains(&0),
                "PE export C-string fixture names must not contain interior NULs"
            );
            let func_rva = match spec {
                ExportSpec::Ordinary(rva) => {
                    assert!(
                        rva < EXPORT_DIR_RVA || rva >= EXPORT_DIR_RVA + EXPORT_DIR_SIZE,
                        "ordinary export RVA must lie outside the forwarder range"
                    );
                    rva
                }
                ExportSpec::Forwarded => FORWARDER_STR_RVA,
            };
            write_u32_le(&mut buf, funcs_rva + idx * 4, func_rva);
            let name_rva = buf.len() as u32;
            buf.extend_from_slice(name);
            buf.push(0);
            write_u32_le(&mut buf, names_rva + idx * 4, name_rva);
            write_u16_le(&mut buf, ords_rva + idx * 2, idx as u16);
        }

        let size_of_image = buf.len() as u32;
        write_u32_le(&mut buf, lfanew + 0x50, size_of_image);
        buf
    }

    fn copy_into_aligned<const N: usize>(bytes: &[u8], offset: usize) -> AlignedBacking<N> {
        let mut backing = AlignedBacking([0u8; N]);
        backing.0[offset..offset + bytes.len()].copy_from_slice(bytes);
        backing
    }

    struct CountingIntoIter<'a, 'n, 'i> {
        into_iter_calls: &'a Cell<usize>,
        next_calls: &'a Cell<usize>,
        yielded_names: &'a RefCell<Vec<Vec<u8>>>,
        rows: &'a [SnapshotRow<'n, 'i>],
    }

    struct CountingIter<'a, 'n, 'i> {
        next_calls: &'a Cell<usize>,
        yielded_names: &'a RefCell<Vec<Vec<u8>>>,
        rows: &'a [SnapshotRow<'n, 'i>],
        index: usize,
    }

    impl<'a, 'n, 'i> IntoIterator for CountingIntoIter<'a, 'n, 'i> {
        type Item = SnapshotRow<'n, 'i>;
        type IntoIter = CountingIter<'a, 'n, 'i>;

        fn into_iter(self) -> Self::IntoIter {
            self.into_iter_calls.set(self.into_iter_calls.get() + 1);
            CountingIter {
                next_calls: self.next_calls,
                yielded_names: self.yielded_names,
                rows: self.rows,
                index: 0,
            }
        }
    }

    impl<'a, 'n, 'i> Iterator for CountingIter<'a, 'n, 'i> {
        type Item = SnapshotRow<'n, 'i>;

        fn next(&mut self) -> Option<Self::Item> {
            self.next_calls.set(self.next_calls.get() + 1);
            let row = *self.rows.get(self.index)?;
            self.index += 1;
            self.yielded_names.borrow_mut().push(row.0.to_vec());
            Some(row)
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    struct SnapshotIterPanic(u32);

    struct PanickingSnapshotIter<'a, 'n, 'i> {
        rows: &'a [SnapshotRow<'n, 'i>],
        index: usize,
        panic_at: usize,
        panicked: bool,
        panic_code: u32,
        events: &'a RefCell<Vec<&'static str>>,
    }

    impl<'a, 'n, 'i> Iterator for PanickingSnapshotIter<'a, 'n, 'i> {
        type Item = SnapshotRow<'n, 'i>;

        fn next(&mut self) -> Option<Self::Item> {
            if self.index == self.panic_at && !self.panicked {
                self.panicked = true;
                self.events.borrow_mut().push("iter_panic");
                panic_any(SnapshotIterPanic(self.panic_code));
            }

            let row = *self.rows.get(self.index)?;
            self.index += 1;
            self.events.borrow_mut().push("iter_yield");
            Some(row)
        }
    }

    impl Drop for PanickingSnapshotIter<'_, '_, '_> {
        fn drop(&mut self) {
            self.events.borrow_mut().push("iter_drop");
        }
    }

    #[test]
    fn default_new_and_nt_lookup_are_exact() {
        let default_mod = KernelModule::default();
        assert_eq!(default_mod.base, 0);
        assert_eq!(default_mod.size, 0);
        assert_eq!(default_mod.exports, HashMap::new());

        let new_state = KernelState::new();
        let default_state = KernelState::default();
        assert_eq!(new_state, default_state);
        assert_eq!(new_state.user_cr3, 0);
        assert_eq!(new_state.kernel_cr3, 0);
        assert!(!new_state.is_kva_split());
        assert_eq!(new_state.modules_list, HashMap::new());
        assert_eq!(new_state.nt(), None);

        let mut state = KernelState::new();
        let near_misses: [&[u8]; 6] = [
            b"NTOSKRNL.EXE",
            b"Ntoskrnl.exe",
            b"ntoskrnl.exe\0",
            b"ntoskrnl.exe ",
            b"",
            b"ntoskrnl.exe\xff",
        ];
        for (idx, key) in near_misses.iter().enumerate() {
            state.modules_list.insert(
                key.to_vec(),
                KernelModule {
                    base: 0xFFFF_F800_0010_0000 + (idx as u64) * 0x1_0000,
                    size: 0x2000,
                    exports: HashMap::from([(b"Decoy".to_vec(), 0xFFFF_F800_0010_0500)]),
                },
            );
        }
        assert_eq!(state.nt(), None);

        let exact_nt = KernelModule {
            base: 0xFFFF_F800_0100_0000,
            size: 0x0020_0000,
            exports: HashMap::from([(b"NtClose".to_vec(), 0xFFFF_F800_0100_1234)]),
        };
        state
            .modules_list
            .insert(b"ntoskrnl.exe".to_vec(), exact_nt.clone());
        assert_eq!(state.nt(), Some(&exact_nt));

        let mut cloned_state = state.clone();
        cloned_state.user_cr3 = 0x1234_5000;
        cloned_state.kernel_cr3 = 0x1234_5000;
        cloned_state
            .modules_list
            .get_mut(b"ntoskrnl.exe".as_slice())
            .expect("cloned state contains ntoskrnl.exe")
            .exports
            .insert(b"Mutated".to_vec(), 0xFFFF_F800_0100_9999);
        cloned_state.modules_list.remove(b"NTOSKRNL.EXE".as_slice());

        let mut cloned_mod = exact_nt.clone();
        cloned_mod.base = 0xFFFF_F800_0900_0000;
        cloned_mod.size = 0x3000;
        cloned_mod.exports.clear();

        assert_eq!(state.user_cr3, 0);
        assert_eq!(state.kernel_cr3, 0);
        assert_eq!(state.modules_list.len(), 7);
        assert_eq!(state.nt(), Some(&exact_nt));
        assert_eq!(
            exact_nt.exports,
            HashMap::from([(b"NtClose".to_vec(), 0xFFFF_F800_0100_1234)])
        );
        assert_ne!(state, cloned_state);
        assert_ne!(exact_nt, cloned_mod);
        assert!(!format!("{state:?}").is_empty());
    }

    #[test]
    fn unavailable_snapshot_preserves_and_available_empty_prunes() {
        let mut state = KernelState {
            user_cr3: 0x0000_0001_2345_6000,
            kernel_cr3: 0x0000_0001_2345_6000,
            modules_list: HashMap::from([
                (
                    b"ntoskrnl.exe".to_vec(),
                    KernelModule {
                        base: 0xFFFF_F800_1000_0000,
                        size: 0x0040_0000,
                        exports: HashMap::from([(b"NtOpenFile".to_vec(), 0xFFFF_F800_1000_2000)]),
                    },
                ),
                (
                    b"hal.dll".to_vec(),
                    KernelModule {
                        base: 0xFFFF_F800_2000_0000,
                        size: 0x0008_0000,
                        exports: HashMap::from([(b"HalInit".to_vec(), 0xFFFF_F800_2000_0800)]),
                    },
                ),
            ]),
        };
        let original = state.clone();

        state.refresh_from_images(None::<std::iter::Empty<SnapshotRow<'static, 'static>>>);
        assert_eq!(state, original);
        assert_eq!(state.user_cr3, 0x0000_0001_2345_6000);
        assert_eq!(state.kernel_cr3, 0x0000_0001_2345_6000);

        let empty_into_calls = Cell::new(0usize);
        let empty_next_calls = Cell::new(0usize);
        let empty_yielded = RefCell::new(Vec::new());
        let empty_rows: [SnapshotRow<'static, 'static>; 0] = [];
        state.refresh_from_images(Some(CountingIntoIter {
            into_iter_calls: &empty_into_calls,
            next_calls: &empty_next_calls,
            yielded_names: &empty_yielded,
            rows: &empty_rows,
        }));

        assert_eq!(empty_into_calls.get(), 1);
        assert_eq!(empty_next_calls.get(), 1);
        assert!(empty_yielded.borrow().is_empty());
        assert_eq!(state.user_cr3, 0x0000_0001_2345_6000);
        assert_eq!(state.kernel_cr3, 0x0000_0001_2345_6000);
        assert_eq!(state.modules_list, HashMap::new());

        let img_zeta = build_pe_with_exports(0x40, &[(b"ZetaSym", ExportSpec::Ordinary(0x1100))]);
        let img_alpha = build_pe_with_exports(0x40, &[(b"AlphaSym", ExportSpec::Ordinary(0x1200))]);
        let ordered_rows: [SnapshotRow<'_, '_>; 2] = [
            (
                b"zeta.sys",
                0x0000_0010_0000_0000,
                0x3000,
                Some(img_zeta.as_slice()),
            ),
            (
                b"alpha.sys",
                0x0000_0020_0000_0000,
                0x4000,
                Some(img_alpha.as_slice()),
            ),
        ];
        let into_calls = Cell::new(0usize);
        let next_calls = Cell::new(0usize);
        let yielded = RefCell::new(Vec::new());
        state.refresh_from_images(Some(CountingIntoIter {
            into_iter_calls: &into_calls,
            next_calls: &next_calls,
            yielded_names: &yielded,
            rows: &ordered_rows,
        }));

        assert_eq!(into_calls.get(), 1);
        assert_eq!(next_calls.get(), 3);
        assert_eq!(
            yielded.borrow().as_slice(),
            &[b"zeta.sys".to_vec(), b"alpha.sys".to_vec()]
        );
        assert_eq!(state.user_cr3, 0x0000_0001_2345_6000);
        assert_eq!(state.kernel_cr3, 0x0000_0001_2345_6000);
        assert_eq!(
            state.modules_list,
            HashMap::from([
                (
                    b"zeta.sys".to_vec(),
                    KernelModule {
                        base: 0x0000_0010_0000_0000,
                        size: 0x3000,
                        exports: HashMap::from([(b"ZetaSym".to_vec(), 0x0000_0010_0000_1100)]),
                    },
                ),
                (
                    b"alpha.sys".to_vec(),
                    KernelModule {
                        base: 0x0000_0020_0000_0000,
                        size: 0x4000,
                        exports: HashMap::from([(b"AlphaSym".to_vec(), 0x0000_0020_0000_1200)]),
                    },
                ),
            ])
        );
    }

    #[test]
    fn base_zero_is_skipped_before_seen_and_zero_size_is_valid() {
        let img = build_pe_with_exports(0x40, &[(b"ExpA", ExportSpec::Ordinary(0x1230))]);

        let mut state = KernelState {
            user_cr3: 0x0000_0000_ABCD_0000,
            kernel_cr3: 0x0000_0000_ABCD_0000,
            modules_list: HashMap::from([(
                b"zero_cached.sys".to_vec(),
                KernelModule {
                    base: 0x0000_1000_0000_0000,
                    size: 0x2000,
                    exports: HashMap::from([(b"OldExp".to_vec(), 0x0000_1000_0000_0500)]),
                },
            )]),
        };

        let rows: [SnapshotRow<'_, '_>; 3] = [
            (b"zero_cached.sys", 0, 0x2000, Some(img.as_slice())),
            (b"zero_new.sys", 0, 0x1000, Some(img.as_slice())),
            (
                b"zero_size_ok.sys",
                0xFFFF_F801_0000_0000,
                0,
                Some(img.as_slice()),
            ),
        ];
        state.refresh_from_images(Some(rows));

        assert_eq!(state.user_cr3, 0x0000_0000_ABCD_0000);
        assert_eq!(state.kernel_cr3, 0x0000_0000_ABCD_0000);
        assert_eq!(
            state.modules_list,
            HashMap::from([(
                b"zero_size_ok.sys".to_vec(),
                KernelModule {
                    base: 0xFFFF_F801_0000_0000,
                    size: 0,
                    exports: HashMap::from([(b"ExpA".to_vec(), 0xFFFF_F801_0000_1230)]),
                },
            )])
        );

        let positive_rows: [SnapshotRow<'_, '_>; 2] = [
            (
                b"zero_cached.sys",
                0xFFFF_F802_0000_0000,
                0x2000,
                Some(img.as_slice()),
            ),
            (
                b"zero_new.sys",
                0xFFFF_F803_0000_0000,
                0x1000,
                Some(img.as_slice()),
            ),
        ];
        state.refresh_from_images(Some(positive_rows));

        assert_eq!(state.user_cr3, 0x0000_0000_ABCD_0000);
        assert_eq!(state.kernel_cr3, 0x0000_0000_ABCD_0000);
        assert_eq!(
            state.modules_list,
            HashMap::from([
                (
                    b"zero_cached.sys".to_vec(),
                    KernelModule {
                        base: 0xFFFF_F802_0000_0000,
                        size: 0x2000,
                        exports: HashMap::from([(b"ExpA".to_vec(), 0xFFFF_F802_0000_1230)]),
                    },
                ),
                (
                    b"zero_new.sys".to_vec(),
                    KernelModule {
                        base: 0xFFFF_F803_0000_0000,
                        size: 0x1000,
                        exports: HashMap::from([(b"ExpA".to_vec(), 0xFFFF_F803_0000_1230)]),
                    },
                ),
            ])
        );
    }

    #[test]
    fn unchanged_pair_skips_replacement_and_either_metadata_change_refreshes() {
        let poison_img = build_pe_with_exports(
            0x40,
            &[(b"PoisonShouldNotAppear", ExportSpec::Ordinary(0x0900))],
        );
        let base_new_img =
            build_pe_with_exports(0x40, &[(b"NewBaseExp", ExportSpec::Ordinary(0x1100))]);
        let size_new_img =
            build_pe_with_exports(0x40, &[(b"NewSizeExp", ExportSpec::Ordinary(0x1200))]);
        let bad_bytes = [0xDEu8, 0xAD, 0xBE, 0xEF];

        let mut state = KernelState {
            user_cr3: 0x0000_0000_4444_0000,
            kernel_cr3: 0x0000_0000_4444_0000,
            modules_list: HashMap::from([
                (
                    b"same_with_diff_valid.sys".to_vec(),
                    KernelModule {
                        base: 0x0010_0000,
                        size: 0x4000,
                        exports: HashMap::from([(b"OldValid".to_vec(), 0x0010_00AA)]),
                    },
                ),
                (
                    b"same_with_none.sys".to_vec(),
                    KernelModule {
                        base: 0x0020_0000,
                        size: 0x5000,
                        exports: HashMap::from([(b"OldNone".to_vec(), 0x0020_00BB)]),
                    },
                ),
                (
                    b"same_with_bad_pe.sys".to_vec(),
                    KernelModule {
                        base: 0x0030_0000,
                        size: 0x6000,
                        exports: HashMap::from([(b"OldBad".to_vec(), 0x0030_00CC)]),
                    },
                ),
                (
                    b"base_changed.sys".to_vec(),
                    KernelModule {
                        base: 0x0040_0000,
                        size: 0x7000,
                        exports: HashMap::from([(b"OldBase".to_vec(), 0x0040_00DD)]),
                    },
                ),
                (
                    b"size_changed.sys".to_vec(),
                    KernelModule {
                        base: 0x0050_0000,
                        size: 0x8000,
                        exports: HashMap::from([(b"OldSize".to_vec(), 0x0050_00EE)]),
                    },
                ),
            ]),
        };

        let rows: [SnapshotRow<'_, '_>; 5] = [
            (
                b"same_with_diff_valid.sys",
                0x0010_0000,
                0x4000,
                Some(poison_img.as_slice()),
            ),
            (b"same_with_none.sys", 0x0020_0000, 0x5000, None),
            (
                b"same_with_bad_pe.sys",
                0x0030_0000,
                0x6000,
                Some(bad_bytes.as_slice()),
            ),
            (
                b"base_changed.sys",
                0x0041_0000,
                0x7000,
                Some(base_new_img.as_slice()),
            ),
            (
                b"size_changed.sys",
                0x0050_0000,
                0x9000,
                Some(size_new_img.as_slice()),
            ),
        ];
        state.refresh_from_images(Some(rows));

        assert_eq!(state.user_cr3, 0x0000_0000_4444_0000);
        assert_eq!(state.kernel_cr3, 0x0000_0000_4444_0000);
        assert_eq!(
            state.modules_list,
            HashMap::from([
                (
                    b"same_with_diff_valid.sys".to_vec(),
                    KernelModule {
                        base: 0x0010_0000,
                        size: 0x4000,
                        exports: HashMap::from([(b"OldValid".to_vec(), 0x0010_00AA)]),
                    },
                ),
                (
                    b"same_with_none.sys".to_vec(),
                    KernelModule {
                        base: 0x0020_0000,
                        size: 0x5000,
                        exports: HashMap::from([(b"OldNone".to_vec(), 0x0020_00BB)]),
                    },
                ),
                (
                    b"same_with_bad_pe.sys".to_vec(),
                    KernelModule {
                        base: 0x0030_0000,
                        size: 0x6000,
                        exports: HashMap::from([(b"OldBad".to_vec(), 0x0030_00CC)]),
                    },
                ),
                (
                    b"base_changed.sys".to_vec(),
                    KernelModule {
                        base: 0x0041_0000,
                        size: 0x7000,
                        exports: HashMap::from([(b"NewBaseExp".to_vec(), 0x0041_1100)]),
                    },
                ),
                (
                    b"size_changed.sys".to_vec(),
                    KernelModule {
                        base: 0x0050_0000,
                        size: 0x9000,
                        exports: HashMap::from([(b"NewSizeExp".to_vec(), 0x0050_1200)]),
                    },
                ),
            ])
        );

        let mut poison_control = KernelState::new();
        poison_control.refresh_from_images(Some([(
            b"poison_check.sys".as_slice(),
            0x0060_0000u64,
            0x1000u32,
            Some(poison_img.as_slice()),
        )]));
        assert_eq!(
            poison_control.modules_list,
            HashMap::from([(
                b"poison_check.sys".to_vec(),
                KernelModule {
                    base: 0x0060_0000,
                    size: 0x1000,
                    exports: HashMap::from([(b"PoisonShouldNotAppear".to_vec(), 0x0060_0900)]),
                },
            )])
        );
    }

    #[test]
    fn failed_replacements_retain_empty_exports_replace_and_unseen_prunes() {
        let no_dir_img = build_pe_no_exports(0x40);
        let all_fwd_img = build_pe_with_exports(
            0x40,
            &[
                (b"FwdOnly1", ExportSpec::Forwarded),
                (b"FwdOnly2", ExportSpec::Forwarded),
            ],
        );
        let repaired_img =
            build_pe_with_exports(0x40, &[(b"RepairedSym", ExportSpec::Ordinary(0x1450))]);
        let mut malformed_img = repaired_img.clone();
        assert_eq!(&malformed_img[0x40..0x44], b"PE\0\0");
        malformed_img[0x40..0x44].copy_from_slice(b"XX\0\0");

        let mut state = KernelState {
            user_cr3: 0x0000_0000_5555_0000,
            kernel_cr3: 0x0000_0000_5555_0000,
            modules_list: HashMap::from([
                (
                    b"keep_absent.sys".to_vec(),
                    KernelModule {
                        base: 0x0100_0000,
                        size: 0x1000,
                        exports: HashMap::from([(b"PriorAbsent".to_vec(), 0x0100_0111)]),
                    },
                ),
                (
                    b"keep_malformed.sys".to_vec(),
                    KernelModule {
                        base: 0x0200_0000,
                        size: 0x1000,
                        exports: HashMap::from([(b"PriorBad".to_vec(), 0x0200_0222)]),
                    },
                ),
                (
                    b"replace_no_dir.sys".to_vec(),
                    KernelModule {
                        base: 0x0300_0000,
                        size: 0x1000,
                        exports: HashMap::from([(b"OldNoDir".to_vec(), 0x0300_0333)]),
                    },
                ),
                (
                    b"replace_all_fwd.sys".to_vec(),
                    KernelModule {
                        base: 0x0400_0000,
                        size: 0x1000,
                        exports: HashMap::from([(b"OldAllFwd".to_vec(), 0x0400_0444)]),
                    },
                ),
                (
                    b"unseen_prune.sys".to_vec(),
                    KernelModule {
                        base: 0x0500_0000,
                        size: 0x1000,
                        exports: HashMap::from([(b"OldUnseen".to_vec(), 0x0500_0555)]),
                    },
                ),
            ]),
        };

        let first_rows: [SnapshotRow<'_, '_>; 6] = [
            (b"keep_absent.sys", 0x0100_1000, 0x2000, None),
            (
                b"keep_malformed.sys",
                0x0200_1000,
                0x2000,
                Some(malformed_img.as_slice()),
            ),
            (b"new_absent.sys", 0x0600_0000, 0x1000, None),
            (
                b"new_malformed.sys",
                0x0700_0000,
                0x1000,
                Some(malformed_img.as_slice()),
            ),
            (
                b"replace_no_dir.sys",
                0x0300_1000,
                0x2000,
                Some(no_dir_img.as_slice()),
            ),
            (
                b"replace_all_fwd.sys",
                0x0400_1000,
                0x2000,
                Some(all_fwd_img.as_slice()),
            ),
        ];
        state.refresh_from_images(Some(first_rows));

        assert_eq!(state.user_cr3, 0x0000_0000_5555_0000);
        assert_eq!(state.kernel_cr3, 0x0000_0000_5555_0000);
        assert_eq!(
            state.modules_list,
            HashMap::from([
                (
                    b"keep_absent.sys".to_vec(),
                    KernelModule {
                        base: 0x0100_0000,
                        size: 0x1000,
                        exports: HashMap::from([(b"PriorAbsent".to_vec(), 0x0100_0111)]),
                    },
                ),
                (
                    b"keep_malformed.sys".to_vec(),
                    KernelModule {
                        base: 0x0200_0000,
                        size: 0x1000,
                        exports: HashMap::from([(b"PriorBad".to_vec(), 0x0200_0222)]),
                    },
                ),
                (
                    b"replace_no_dir.sys".to_vec(),
                    KernelModule {
                        base: 0x0300_1000,
                        size: 0x2000,
                        exports: HashMap::new(),
                    },
                ),
                (
                    b"replace_all_fwd.sys".to_vec(),
                    KernelModule {
                        base: 0x0400_1000,
                        size: 0x2000,
                        exports: HashMap::new(),
                    },
                ),
            ])
        );

        malformed_img[0x40..0x44].copy_from_slice(b"PE\0\0");
        assert_eq!(malformed_img, repaired_img);

        let second_rows: [SnapshotRow<'_, '_>; 2] = [
            (
                b"keep_malformed.sys",
                0x0200_1000,
                0x2000,
                Some(malformed_img.as_slice()),
            ),
            (
                b"new_malformed.sys",
                0x0700_0000,
                0x1000,
                Some(malformed_img.as_slice()),
            ),
        ];
        state.refresh_from_images(Some(second_rows));

        assert_eq!(state.user_cr3, 0x0000_0000_5555_0000);
        assert_eq!(state.kernel_cr3, 0x0000_0000_5555_0000);
        assert_eq!(
            state.modules_list,
            HashMap::from([
                (
                    b"keep_malformed.sys".to_vec(),
                    KernelModule {
                        base: 0x0200_1000,
                        size: 0x2000,
                        exports: HashMap::from([(b"RepairedSym".to_vec(), 0x0200_2450)]),
                    },
                ),
                (
                    b"new_malformed.sys".to_vec(),
                    KernelModule {
                        base: 0x0700_0000,
                        size: 0x1000,
                        exports: HashMap::from([(b"RepairedSym".to_vec(), 0x0700_1450)]),
                    },
                ),
            ])
        );
    }

    #[test]
    fn duplicate_modules_follow_sequential_cache_state() {
        let img_a1 = build_pe_with_exports(0x40, &[(b"A1", ExportSpec::Ordinary(0x1000))]);
        let img_poison = build_pe_with_exports(0x40, &[(b"Poison", ExportSpec::Ordinary(0x1010))]);
        let img_b1 = build_pe_with_exports(0x40, &[(b"B1", ExportSpec::Ordinary(0x1020))]);
        let img_b2 = build_pe_with_exports(0x40, &[(b"B2", ExportSpec::Ordinary(0x1030))]);
        let img_c1 = build_pe_with_exports(0x40, &[(b"C1", ExportSpec::Ordinary(0x1040))]);
        let img_d2 = build_pe_with_exports(0x40, &[(b"D2", ExportSpec::Ordinary(0x1050))]);
        let img_e2 = build_pe_with_exports(0x40, &[(b"E2", ExportSpec::Ordinary(0x1060))]);
        let img_f1 = build_pe_with_exports(0x40, &[(b"F1", ExportSpec::Ordinary(0x1070))]);
        let bad_pe = [0u8; 64];

        let mut state = KernelState::new();
        let rows: [SnapshotRow<'_, '_>; 12] = [
            // success -> equal (poison image must be skipped)
            (
                b"dup_succ_eq.sys",
                0x1000_0000,
                0x1000,
                Some(img_a1.as_slice()),
            ),
            (
                b"dup_succ_eq.sys",
                0x1000_0000,
                0x1000,
                Some(img_poison.as_slice()),
            ),
            // success -> different success (later entry replaces)
            (
                b"dup_succ_diff.sys",
                0x2000_0000,
                0x1000,
                Some(img_b1.as_slice()),
            ),
            (
                b"dup_succ_diff.sys",
                0x2001_0000,
                0x2000,
                Some(img_b2.as_slice()),
            ),
            // success -> different failure (earlier entry retained)
            (
                b"dup_succ_fail.sys",
                0x3000_0000,
                0x1000,
                Some(img_c1.as_slice()),
            ),
            (
                b"dup_succ_fail.sys",
                0x3001_0000,
                0x2000,
                Some(bad_pe.as_slice()),
            ),
            // failure -> success (later entry populates)
            (b"dup_fail_succ.sys", 0x4000_0000, 0x1000, None),
            (
                b"dup_fail_succ.sys",
                0x4000_0000,
                0x1000,
                Some(img_d2.as_slice()),
            ),
            // zero -> valid (valid entry populates)
            (
                b"dup_zero_valid.sys",
                0,
                0x1000,
                Some(img_poison.as_slice()),
            ),
            (
                b"dup_zero_valid.sys",
                0x5000_0000,
                0x1000,
                Some(img_e2.as_slice()),
            ),
            // valid -> zero (seen record and valid entry remain intact)
            (
                b"dup_valid_zero.sys",
                0x6000_0000,
                0x1000,
                Some(img_f1.as_slice()),
            ),
            (
                b"dup_valid_zero.sys",
                0,
                0x2000,
                Some(img_poison.as_slice()),
            ),
        ];
        state.refresh_from_images(Some(rows));

        assert_eq!(
            state.modules_list,
            HashMap::from([
                (
                    b"dup_succ_eq.sys".to_vec(),
                    KernelModule {
                        base: 0x1000_0000,
                        size: 0x1000,
                        exports: HashMap::from([(b"A1".to_vec(), 0x1000_1000)]),
                    },
                ),
                (
                    b"dup_succ_diff.sys".to_vec(),
                    KernelModule {
                        base: 0x2001_0000,
                        size: 0x2000,
                        exports: HashMap::from([(b"B2".to_vec(), 0x2001_1030)]),
                    },
                ),
                (
                    b"dup_succ_fail.sys".to_vec(),
                    KernelModule {
                        base: 0x3000_0000,
                        size: 0x1000,
                        exports: HashMap::from([(b"C1".to_vec(), 0x3000_1040)]),
                    },
                ),
                (
                    b"dup_fail_succ.sys".to_vec(),
                    KernelModule {
                        base: 0x4000_0000,
                        size: 0x1000,
                        exports: HashMap::from([(b"D2".to_vec(), 0x4000_1050)]),
                    },
                ),
                (
                    b"dup_zero_valid.sys".to_vec(),
                    KernelModule {
                        base: 0x5000_0000,
                        size: 0x1000,
                        exports: HashMap::from([(b"E2".to_vec(), 0x5000_1060)]),
                    },
                ),
                (
                    b"dup_valid_zero.sys".to_vec(),
                    KernelModule {
                        base: 0x6000_0000,
                        size: 0x1000,
                        exports: HashMap::from([(b"F1".to_vec(), 0x6000_1070)]),
                    },
                ),
            ])
        );

        let mut poison_ctrl = KernelState::new();
        poison_ctrl.refresh_from_images(Some([(
            b"poison_ctrl.sys".as_slice(),
            0x7000_0000u64,
            0x1000u32,
            Some(img_poison.as_slice()),
        )]));
        assert_eq!(
            poison_ctrl.modules_list,
            HashMap::from([(
                b"poison_ctrl.sys".to_vec(),
                KernelModule {
                    base: 0x7000_0000,
                    size: 0x1000,
                    exports: HashMap::from([(b"Poison".to_vec(), 0x7000_1010)]),
                },
            )])
        );

        let mut reversed = KernelState::new();
        let reversed_rows: [SnapshotRow<'_, '_>; 2] = [
            (
                b"dup_succ_diff.sys",
                0x2001_0000,
                0x2000,
                Some(img_b2.as_slice()),
            ),
            (
                b"dup_succ_diff.sys",
                0x2000_0000,
                0x1000,
                Some(img_b1.as_slice()),
            ),
        ];
        reversed.refresh_from_images(Some(reversed_rows));
        assert_eq!(
            reversed.modules_list,
            HashMap::from([(
                b"dup_succ_diff.sys".to_vec(),
                KernelModule {
                    base: 0x2000_0000,
                    size: 0x1000,
                    exports: HashMap::from([(b"B1".to_vec(), 0x2000_1020)]),
                },
            )])
        );
    }

    #[test]
    fn module_and_export_byte_keys_are_owned_without_normalization() {
        let mut state = KernelState::new();

        {
            let mut mod_bad_utf8 = vec![0xFFu8, 0xFE, b'm', 0x80];
            let mut mod_empty: Vec<u8> = Vec::new();
            let mut mod_nul = vec![b'a', 0x00, b'b', 0x00];
            let mut mod_lower = b"case.sys".to_vec();
            let mut mod_upper = b"CASE.SYS".to_vec();

            let mut img_bad_utf8 = build_pe_with_exports(
                0x40,
                &[
                    (
                        &[0xFFu8, 0x80, b'b', b'a', b'd'],
                        ExportSpec::Ordinary(0x1100),
                    ),
                    (b"AfterBadUtf8", ExportSpec::Ordinary(0x1200)),
                ],
            );
            let mut img_empty =
                build_pe_with_exports(0x40, &[(b"EmptyModExp", ExportSpec::Ordinary(0x1300))]);
            let mut img_nul =
                build_pe_with_exports(0x40, &[(b"NulModExp", ExportSpec::Ordinary(0x1400))]);
            let mut img_lower = build_pe_with_exports(
                0x40,
                &[
                    (b"sym", ExportSpec::Ordinary(0x1500)),
                    (b"SYM", ExportSpec::Ordinary(0x1600)),
                ],
            );
            let mut img_upper =
                build_pe_with_exports(0x40, &[(b"Sym", ExportSpec::Ordinary(0x1700))]);

            let rows: [SnapshotRow<'_, '_>; 5] = [
                (
                    mod_bad_utf8.as_slice(),
                    0x0011_0000,
                    0x1000,
                    Some(img_bad_utf8.as_slice()),
                ),
                (
                    mod_empty.as_slice(),
                    0x0022_0000,
                    0x2000,
                    Some(img_empty.as_slice()),
                ),
                (
                    mod_nul.as_slice(),
                    0x0033_0000,
                    0x3000,
                    Some(img_nul.as_slice()),
                ),
                (
                    mod_lower.as_slice(),
                    0x0044_0000,
                    0x4000,
                    Some(img_lower.as_slice()),
                ),
                (
                    mod_upper.as_slice(),
                    0x0055_0000,
                    0x5000,
                    Some(img_upper.as_slice()),
                ),
            ];
            state.refresh_from_images(Some(rows));

            for buf in [
                &mut mod_bad_utf8,
                &mut mod_empty,
                &mut mod_nul,
                &mut mod_lower,
                &mut mod_upper,
                &mut img_bad_utf8,
                &mut img_empty,
                &mut img_nul,
                &mut img_lower,
                &mut img_upper,
            ] {
                buf.fill(0xAA);
                buf.clear();
            }
        }

        assert_eq!(
            state.modules_list,
            HashMap::from([
                (
                    vec![0xFFu8, 0xFE, b'm', 0x80],
                    KernelModule {
                        base: 0x0011_0000,
                        size: 0x1000,
                        exports: HashMap::from([
                            (vec![0xFFu8, 0x80, b'b', b'a', b'd'], 0x0011_1100),
                            (b"AfterBadUtf8".to_vec(), 0x0011_1200),
                        ]),
                    },
                ),
                (
                    Vec::new(),
                    KernelModule {
                        base: 0x0022_0000,
                        size: 0x2000,
                        exports: HashMap::from([(b"EmptyModExp".to_vec(), 0x0022_1300)]),
                    },
                ),
                (
                    vec![b'a', 0x00, b'b', 0x00],
                    KernelModule {
                        base: 0x0033_0000,
                        size: 0x3000,
                        exports: HashMap::from([(b"NulModExp".to_vec(), 0x0033_1400)]),
                    },
                ),
                (
                    b"case.sys".to_vec(),
                    KernelModule {
                        base: 0x0044_0000,
                        size: 0x4000,
                        exports: HashMap::from([
                            (b"sym".to_vec(), 0x0044_1500),
                            (b"SYM".to_vec(), 0x0044_1600),
                        ]),
                    },
                ),
                (
                    b"CASE.SYS".to_vec(),
                    KernelModule {
                        base: 0x0055_0000,
                        size: 0x5000,
                        exports: HashMap::from([(b"Sym".to_vec(), 0x0055_1700)]),
                    },
                ),
            ])
        );
    }

    #[test]
    fn forwarded_entries_do_not_reserve_names_and_nonforwarded_first_wins() {
        let img_one = build_pe_with_exports(
            0x40,
            &[
                (b"FwdThenOrd", ExportSpec::Forwarded),
                (b"FwdThenOrd", ExportSpec::Ordinary(0x1100)),
                (b"OrdThenOrd", ExportSpec::Ordinary(0x1200)),
                (b"OrdThenOrd", ExportSpec::Ordinary(0x1250)),
                (b"OrdThenFwd", ExportSpec::Ordinary(0x1300)),
                (b"OrdThenFwd", ExportSpec::Forwarded),
                (b"StandaloneFwd", ExportSpec::Forwarded),
                (b"", ExportSpec::Ordinary(0x1400)),
                (b"RvaZero", ExportSpec::Ordinary(0x0000)),
            ],
        );
        let img_two = build_pe_with_exports(
            0x40,
            &[
                (b"SecondOnly", ExportSpec::Ordinary(0x1500)),
                (b"OrdThenOrd", ExportSpec::Ordinary(0x1600)),
            ],
        );

        let parsed_one = ImageRef::from_bytes(&img_one).expect("fixture image one must be valid");
        assert_eq!(parsed_one.exports_bytes().count(), 9);

        let mut state = KernelState::new();
        let rows: [SnapshotRow<'_, '_>; 2] = [
            (
                b"mod_one.sys",
                0x0000_0001_0000_0000,
                0x4000,
                Some(img_one.as_slice()),
            ),
            (
                b"mod_two.sys",
                0x0000_0002_0000_0000,
                0x3000,
                Some(img_two.as_slice()),
            ),
        ];
        state.refresh_from_images(Some(rows));

        assert_eq!(
            state.modules_list,
            HashMap::from([
                (
                    b"mod_one.sys".to_vec(),
                    KernelModule {
                        base: 0x0000_0001_0000_0000,
                        size: 0x4000,
                        exports: HashMap::from([
                            (b"FwdThenOrd".to_vec(), 0x0000_0001_0000_1100),
                            (b"OrdThenOrd".to_vec(), 0x0000_0001_0000_1200),
                            (b"OrdThenFwd".to_vec(), 0x0000_0001_0000_1300),
                            (Vec::new(), 0x0000_0001_0000_1400),
                            (b"RvaZero".to_vec(), 0x0000_0001_0000_0000),
                        ]),
                    },
                ),
                (
                    b"mod_two.sys".to_vec(),
                    KernelModule {
                        base: 0x0000_0002_0000_0000,
                        size: 0x3000,
                        exports: HashMap::from([
                            (b"SecondOnly".to_vec(), 0x0000_0002_0000_1500),
                            (b"OrdThenOrd".to_vec(), 0x0000_0002_0000_1600),
                        ]),
                    },
                ),
            ])
        );
    }

    #[test]
    fn numeric_export_addresses_wrap_without_dereference() {
        let wrap_img = build_pe_with_exports(
            0x40,
            &[
                (b"WrapPastZero", ExportSpec::Ordinary(0x3000)),
                (b"HitU64Max", ExportSpec::Ordinary(0x1FFF)),
                (b"ZeroRva", ExportSpec::Ordinary(0x0000)),
            ],
        );
        let ordinary_img = build_pe_with_exports(
            0x40,
            &[
                (b"OrdLow", ExportSpec::Ordinary(0x1000)),
                (b"OrdMid", ExportSpec::Ordinary(0x2345)),
                (b"OrdZero", ExportSpec::Ordinary(0x0000)),
            ],
        );

        let mut state = KernelState::new();
        let rows: [SnapshotRow<'_, '_>; 2] = [
            (
                b"wrap_mod.sys",
                0xFFFF_FFFF_FFFF_E000,
                0x4000,
                Some(wrap_img.as_slice()),
            ),
            (
                b"ordinary_arith.sys",
                0x0000_7FF6_1000_0000,
                0x5000,
                Some(ordinary_img.as_slice()),
            ),
        ];
        state.refresh_from_images(Some(rows));

        assert_eq!(
            state.modules_list,
            HashMap::from([
                (
                    b"wrap_mod.sys".to_vec(),
                    KernelModule {
                        base: 0xFFFF_FFFF_FFFF_E000,
                        size: 0x4000,
                        exports: HashMap::from([
                            (b"WrapPastZero".to_vec(), 0x0000_0000_0000_1000),
                            (b"HitU64Max".to_vec(), u64::MAX),
                            (b"ZeroRva".to_vec(), 0xFFFF_FFFF_FFFF_E000),
                        ]),
                    },
                ),
                (
                    b"ordinary_arith.sys".to_vec(),
                    KernelModule {
                        base: 0x0000_7FF6_1000_0000,
                        size: 0x5000,
                        exports: HashMap::from([
                            (b"OrdLow".to_vec(), 0x0000_7FF6_1000_1000),
                            (b"OrdMid".to_vec(), 0x0000_7FF6_1000_2345),
                            (b"OrdZero".to_vec(), 0x0000_7FF6_1000_0000),
                        ]),
                    },
                ),
            ])
        );
    }

    #[test]
    fn unaligned_mapped_images_and_invalid_headers_use_real_pe_parser() {
        let img_lfanew_mod4 =
            build_pe_with_exports(0x44, &[(b"UnalignedSym", ExportSpec::Ordinary(0x1A00))]);
        let img_lfanew_aligned =
            build_pe_with_exports(0x40, &[(b"OffsetOneSym", ExportSpec::Ordinary(0x1B00))]);

        let backing_mod4 = copy_into_aligned::<1024>(&img_lfanew_mod4, 0);
        let backing_off1 = copy_into_aligned::<1024>(&img_lfanew_aligned, 1);
        let backing_both = copy_into_aligned::<1024>(&img_lfanew_mod4, 1);

        assert_eq!(backing_mod4.0.as_ptr().addr() % 8, 0);
        assert_eq!(backing_off1.0.as_ptr().addr() % 8, 0);
        assert_eq!(backing_both.0.as_ptr().addr() % 8, 0);

        let slice_mod4 = &backing_mod4.0[..img_lfanew_mod4.len()];
        let slice_off1 = &backing_off1.0[1..1 + img_lfanew_aligned.len()];
        let slice_both = &backing_both.0[1..1 + img_lfanew_mod4.len()];

        assert_eq!(slice_mod4.as_ptr().addr() % 8, 0);
        assert_eq!(
            ImageRef::from_bytes(slice_mod4)
                .expect("lfanew 0x44 image must parse")
                .lfanew()
                % 8,
            4
        );
        assert_eq!(slice_off1.as_ptr().addr() % 8, 1);
        assert_eq!(slice_both.as_ptr().addr() % 8, 1);

        let mut unaligned_state = KernelState::new();
        let unaligned_rows: [SnapshotRow<'_, '_>; 3] = [
            (b"mod4_only.sys", 0x0010_0000, 0x2000, Some(slice_mod4)),
            (b"off1_only.sys", 0x0020_0000, 0x2000, Some(slice_off1)),
            (b"both_unaligned.sys", 0x0030_0000, 0x2000, Some(slice_both)),
        ];
        unaligned_state.refresh_from_images(Some(unaligned_rows));
        assert_eq!(
            unaligned_state.modules_list,
            HashMap::from([
                (
                    b"mod4_only.sys".to_vec(),
                    KernelModule {
                        base: 0x0010_0000,
                        size: 0x2000,
                        exports: HashMap::from([(b"UnalignedSym".to_vec(), 0x0010_1A00)]),
                    },
                ),
                (
                    b"off1_only.sys".to_vec(),
                    KernelModule {
                        base: 0x0020_0000,
                        size: 0x2000,
                        exports: HashMap::from([(b"OffsetOneSym".to_vec(), 0x0020_1B00)]),
                    },
                ),
                (
                    b"both_unaligned.sys".to_vec(),
                    KernelModule {
                        base: 0x0030_0000,
                        size: 0x2000,
                        exports: HashMap::from([(b"UnalignedSym".to_vec(), 0x0030_1A00)]),
                    },
                ),
            ])
        );

        let valid_payload =
            build_pe_with_exports(0x44, &[(b"HeaderRepaired", ExportSpec::Ordinary(0x1C00))]);
        let payload_len = valid_payload.len();

        let mut bad_dos_magic = copy_into_aligned::<1024>(&valid_payload, 1);
        assert_eq!(&bad_dos_magic.0[1..3], &0x5A4Du16.to_le_bytes());
        bad_dos_magic.0[1..3].copy_from_slice(&0x0000u16.to_le_bytes());

        let mut bad_dos_lfanew = copy_into_aligned::<1024>(&valid_payload, 1);
        assert_eq!(
            &bad_dos_lfanew.0[1 + 0x3C..1 + 0x40],
            &0x44i32.to_le_bytes()
        );
        bad_dos_lfanew.0[1 + 0x3C..1 + 0x40].copy_from_slice(&0x20i32.to_le_bytes());

        let mut bad_pe_sig = copy_into_aligned::<1024>(&valid_payload, 1);
        assert_eq!(
            &bad_pe_sig.0[1 + 0x44..1 + 0x48],
            &0x0000_4550u32.to_le_bytes()
        );
        bad_pe_sig.0[1 + 0x44..1 + 0x48].copy_from_slice(&0x0100_4550u32.to_le_bytes());

        let mut bad_opt_magic = copy_into_aligned::<1024>(&valid_payload, 1);
        assert_eq!(
            &bad_opt_magic.0[1 + 0x5C..1 + 0x5E],
            &0x020Bu16.to_le_bytes()
        );
        bad_opt_magic.0[1 + 0x5C..1 + 0x5E].copy_from_slice(&0x010Bu16.to_le_bytes());

        let mut bad_opt_size = copy_into_aligned::<1024>(&valid_payload, 1);
        assert_eq!(
            &bad_opt_size.0[1 + 0x58..1 + 0x5A],
            &0x00F0u16.to_le_bytes()
        );
        bad_opt_size.0[1 + 0x58..1 + 0x5A].copy_from_slice(&0x006Fu16.to_le_bytes());

        let mut header_state = KernelState {
            user_cr3: 0x0000_0000_AA55_0000,
            kernel_cr3: 0x0000_0000_AA55_0000,
            modules_list: HashMap::from([
                (
                    b"bad_dos_magic.sys".to_vec(),
                    KernelModule {
                        base: 0x1100_0000,
                        size: 0x1000,
                        exports: HashMap::from([(b"OldDosMagic".to_vec(), 0x1100_0001)]),
                    },
                ),
                (
                    b"bad_dos_lfanew.sys".to_vec(),
                    KernelModule {
                        base: 0x1200_0000,
                        size: 0x1000,
                        exports: HashMap::from([(b"OldLfanew".to_vec(), 0x1200_0002)]),
                    },
                ),
                (
                    b"bad_pe_sig.sys".to_vec(),
                    KernelModule {
                        base: 0x1300_0000,
                        size: 0x1000,
                        exports: HashMap::from([(b"OldPeSig".to_vec(), 0x1300_0003)]),
                    },
                ),
                (
                    b"bad_opt_magic.sys".to_vec(),
                    KernelModule {
                        base: 0x1400_0000,
                        size: 0x1000,
                        exports: HashMap::from([(b"OldOptMagic".to_vec(), 0x1400_0004)]),
                    },
                ),
                (
                    b"bad_opt_size.sys".to_vec(),
                    KernelModule {
                        base: 0x1500_0000,
                        size: 0x1000,
                        exports: HashMap::from([(b"OldOptSize".to_vec(), 0x1500_0005)]),
                    },
                ),
            ]),
        };
        let prior_snapshot = header_state.clone();

        let invalid_rows: [SnapshotRow<'_, '_>; 5] = [
            (
                b"bad_dos_magic.sys",
                0x2100_0000,
                0x2000,
                Some(&bad_dos_magic.0[1..1 + payload_len]),
            ),
            (
                b"bad_dos_lfanew.sys",
                0x2200_0000,
                0x2000,
                Some(&bad_dos_lfanew.0[1..1 + payload_len]),
            ),
            (
                b"bad_pe_sig.sys",
                0x2300_0000,
                0x2000,
                Some(&bad_pe_sig.0[1..1 + payload_len]),
            ),
            (
                b"bad_opt_magic.sys",
                0x2400_0000,
                0x2000,
                Some(&bad_opt_magic.0[1..1 + payload_len]),
            ),
            (
                b"bad_opt_size.sys",
                0x2500_0000,
                0x2000,
                Some(&bad_opt_size.0[1..1 + payload_len]),
            ),
        ];
        header_state.refresh_from_images(Some(invalid_rows));
        assert_eq!(header_state, prior_snapshot);

        bad_dos_magic.0[1..3].copy_from_slice(&0x5A4Du16.to_le_bytes());
        bad_dos_lfanew.0[1 + 0x3C..1 + 0x40].copy_from_slice(&0x44i32.to_le_bytes());
        bad_pe_sig.0[1 + 0x44..1 + 0x48].copy_from_slice(&0x0000_4550u32.to_le_bytes());
        bad_opt_magic.0[1 + 0x5C..1 + 0x5E].copy_from_slice(&0x020Bu16.to_le_bytes());
        bad_opt_size.0[1 + 0x58..1 + 0x5A].copy_from_slice(&0x00F0u16.to_le_bytes());

        let repaired_rows: [SnapshotRow<'_, '_>; 5] = [
            (
                b"bad_dos_magic.sys",
                0x2100_0000,
                0x2000,
                Some(&bad_dos_magic.0[1..1 + payload_len]),
            ),
            (
                b"bad_dos_lfanew.sys",
                0x2200_0000,
                0x2000,
                Some(&bad_dos_lfanew.0[1..1 + payload_len]),
            ),
            (
                b"bad_pe_sig.sys",
                0x2300_0000,
                0x2000,
                Some(&bad_pe_sig.0[1..1 + payload_len]),
            ),
            (
                b"bad_opt_magic.sys",
                0x2400_0000,
                0x2000,
                Some(&bad_opt_magic.0[1..1 + payload_len]),
            ),
            (
                b"bad_opt_size.sys",
                0x2500_0000,
                0x2000,
                Some(&bad_opt_size.0[1..1 + payload_len]),
            ),
        ];
        header_state.refresh_from_images(Some(repaired_rows));

        assert_eq!(header_state.user_cr3, 0x0000_0000_AA55_0000);
        assert_eq!(header_state.kernel_cr3, 0x0000_0000_AA55_0000);
        assert_eq!(
            header_state.modules_list,
            HashMap::from([
                (
                    b"bad_dos_magic.sys".to_vec(),
                    KernelModule {
                        base: 0x2100_0000,
                        size: 0x2000,
                        exports: HashMap::from([(b"HeaderRepaired".to_vec(), 0x2100_1C00)]),
                    },
                ),
                (
                    b"bad_dos_lfanew.sys".to_vec(),
                    KernelModule {
                        base: 0x2200_0000,
                        size: 0x2000,
                        exports: HashMap::from([(b"HeaderRepaired".to_vec(), 0x2200_1C00)]),
                    },
                ),
                (
                    b"bad_pe_sig.sys".to_vec(),
                    KernelModule {
                        base: 0x2300_0000,
                        size: 0x2000,
                        exports: HashMap::from([(b"HeaderRepaired".to_vec(), 0x2300_1C00)]),
                    },
                ),
                (
                    b"bad_opt_magic.sys".to_vec(),
                    KernelModule {
                        base: 0x2400_0000,
                        size: 0x2000,
                        exports: HashMap::from([(b"HeaderRepaired".to_vec(), 0x2400_1C00)]),
                    },
                ),
                (
                    b"bad_opt_size.sys".to_vec(),
                    KernelModule {
                        base: 0x2500_0000,
                        size: 0x2000,
                        exports: HashMap::from([(b"HeaderRepaired".to_vec(), 0x2500_1C00)]),
                    },
                ),
            ])
        );
    }

    #[test]
    fn malformed_exports_preserve_bounded_iterator_prefix_behavior() {
        let mut prefix_img = build_pe_with_exports(
            0x40,
            &[
                (b"PrefixSym", ExportSpec::Ordinary(0x1100)),
                (b"MiddleSym", ExportSpec::Ordinary(0x1200)),
                (b"SentinelSym", ExportSpec::Ordinary(0x1300)),
            ],
        );
        // For 3 exports starting at 0x200: funcs=0x200..0x20C, names=0x20C..0x218, ords=0x218..0x21E.
        // Entry 1 ("MiddleSym\0") name RVA sits at 0x210..0x214 and points to 0x228.
        let orig_mid_name_rva = 0x0000_0228u32.to_le_bytes();
        assert_eq!(&prefix_img[0x210..0x214], &orig_mid_name_rva);
        prefix_img[0x210..0x214].copy_from_slice(&0u32.to_le_bytes());

        let valid_bounds_img =
            build_pe_with_exports(0x40, &[(b"ValidSym", ExportSpec::Ordinary(0x1400))]);
        let mut bad_export_bounds_img = valid_bounds_img.clone();
        // Corrupt ExportDirectory::address_of_names (+0x20 within ExportDirectory at 0x180) OOB.
        write_u32_le(&mut bad_export_bounds_img, 0x1A0, 0x0001_0000);

        let mut bad_pe_header_img = valid_bounds_img.clone();
        write_u32_le(&mut bad_pe_header_img, 0x40, 0x0000_0000);

        let mut state = KernelState {
            user_cr3: 0x0000_0000_7777_0000,
            kernel_cr3: 0x0000_0000_7777_0000,
            modules_list: HashMap::from([
                (
                    b"prefix_mod.sys".to_vec(),
                    KernelModule {
                        base: 0x0100_0000,
                        size: 0x1000,
                        exports: HashMap::from([(b"Stale".to_vec(), 0x0100_0001)]),
                    },
                ),
                (
                    b"bad_exp_tbl.sys".to_vec(),
                    KernelModule {
                        base: 0x0200_0000,
                        size: 0x1000,
                        exports: HashMap::from([(b"OldExpTbl".to_vec(), 0x0200_0050)]),
                    },
                ),
                (
                    b"bad_pe_hdr.sys".to_vec(),
                    KernelModule {
                        base: 0x0300_0000,
                        size: 0x1000,
                        exports: HashMap::from([(b"OldPeHdr".to_vec(), 0x0300_0060)]),
                    },
                ),
            ]),
        };

        let first_rows: [SnapshotRow<'_, '_>; 3] = [
            (
                b"prefix_mod.sys",
                0x0100_2000,
                0x2000,
                Some(prefix_img.as_slice()),
            ),
            (
                b"bad_exp_tbl.sys",
                0x0200_2000,
                0x2000,
                Some(bad_export_bounds_img.as_slice()),
            ),
            (
                b"bad_pe_hdr.sys",
                0x0300_2000,
                0x2000,
                Some(bad_pe_header_img.as_slice()),
            ),
        ];
        state.refresh_from_images(Some(first_rows));

        assert_eq!(state.user_cr3, 0x0000_0000_7777_0000);
        assert_eq!(state.kernel_cr3, 0x0000_0000_7777_0000);
        assert_eq!(
            state.modules_list,
            HashMap::from([
                (
                    b"prefix_mod.sys".to_vec(),
                    KernelModule {
                        base: 0x0100_2000,
                        size: 0x2000,
                        exports: HashMap::from([(b"PrefixSym".to_vec(), 0x0100_3100)]),
                    },
                ),
                (
                    b"bad_exp_tbl.sys".to_vec(),
                    KernelModule {
                        base: 0x0200_2000,
                        size: 0x2000,
                        exports: HashMap::new(),
                    },
                ),
                (
                    b"bad_pe_hdr.sys".to_vec(),
                    KernelModule {
                        base: 0x0300_0000,
                        size: 0x1000,
                        exports: HashMap::from([(b"OldPeHdr".to_vec(), 0x0300_0060)]),
                    },
                ),
            ])
        );

        // Repair the bad export name RVA and re-verify the sentinel is now exposed, alongside
        // positive controls for the repaired table/header images.
        prefix_img[0x210..0x214].copy_from_slice(&orig_mid_name_rva);
        let repaired_rows: [SnapshotRow<'_, '_>; 3] = [
            (
                b"prefix_mod.sys",
                0x0100_4000,
                0x3000,
                Some(prefix_img.as_slice()),
            ),
            (
                b"bad_exp_tbl.sys",
                0x0200_4000,
                0x3000,
                Some(valid_bounds_img.as_slice()),
            ),
            (
                b"bad_pe_hdr.sys",
                0x0300_4000,
                0x3000,
                Some(valid_bounds_img.as_slice()),
            ),
        ];
        state.refresh_from_images(Some(repaired_rows));

        assert_eq!(state.user_cr3, 0x0000_0000_7777_0000);
        assert_eq!(state.kernel_cr3, 0x0000_0000_7777_0000);
        assert_eq!(
            state.modules_list,
            HashMap::from([
                (
                    b"prefix_mod.sys".to_vec(),
                    KernelModule {
                        base: 0x0100_4000,
                        size: 0x3000,
                        exports: HashMap::from([
                            (b"PrefixSym".to_vec(), 0x0100_5100),
                            (b"MiddleSym".to_vec(), 0x0100_5200),
                            (b"SentinelSym".to_vec(), 0x0100_5300),
                        ]),
                    },
                ),
                (
                    b"bad_exp_tbl.sys".to_vec(),
                    KernelModule {
                        base: 0x0200_4000,
                        size: 0x3000,
                        exports: HashMap::from([(b"ValidSym".to_vec(), 0x0200_5400)]),
                    },
                ),
                (
                    b"bad_pe_hdr.sys".to_vec(),
                    KernelModule {
                        base: 0x0300_4000,
                        size: 0x3000,
                        exports: HashMap::from([(b"ValidSym".to_vec(), 0x0300_5400)]),
                    },
                ),
            ])
        );
    }

    #[test]
    fn input_iterator_unwind_keeps_committed_entries_and_defers_prune() {
        let committed_img =
            build_pe_with_exports(0x40, &[(b"CommittedSym", ExportSpec::Ordinary(0x1110))]);
        let brand_new_img =
            build_pe_with_exports(0x40, &[(b"BrandNewSym", ExportSpec::Ordinary(0x1220))]);
        let unyielded_img =
            build_pe_with_exports(0x40, &[(b"UnyieldedSym", ExportSpec::Ordinary(0x1250))]);
        let followup_img =
            build_pe_with_exports(0x40, &[(b"FollowupSym", ExportSpec::Ordinary(0x1330))]);

        let mut state = KernelState {
            user_cr3: 0x0000_0009_8765_4000,
            kernel_cr3: 0x0000_0009_8765_4000,
            modules_list: HashMap::from([
                (
                    b"preexisting_unseen.sys".to_vec(),
                    KernelModule {
                        base: 0x0100_0000,
                        size: 0x1000,
                        exports: HashMap::from([(b"PreSym".to_vec(), 0x0100_00AA)]),
                    },
                ),
                (
                    b"committed.sys".to_vec(),
                    KernelModule {
                        base: 0x0200_0000,
                        size: 0x1000,
                        exports: HashMap::from([(b"OldCommitted".to_vec(), 0x0200_00BB)]),
                    },
                ),
            ]),
        };

        let events_first = RefCell::new(Vec::new());
        let first_rows: [SnapshotRow<'_, '_>; 2] = [
            (
                b"committed.sys",
                0x0200_5000,
                0x2000,
                Some(committed_img.as_slice()),
            ),
            (
                b"unyielded.sys",
                0x0300_0000,
                0x1000,
                Some(unyielded_img.as_slice()),
            ),
        ];
        let caught_first = catch_unwind(AssertUnwindSafe(|| {
            state.refresh_from_images(Some(PanickingSnapshotIter {
                rows: &first_rows,
                index: 0,
                panic_at: 1,
                panicked: false,
                panic_code: 0x252A,
                events: &events_first,
            }));
        }));

        let Err(payload_first) = caught_first else {
            panic!("expected first panicking snapshot iterator to unwind");
        };
        assert_eq!(
            payload_first.downcast_ref::<SnapshotIterPanic>(),
            Some(&SnapshotIterPanic(0x252A))
        );
        assert_eq!(
            events_first.borrow().as_slice(),
            &["iter_yield", "iter_panic", "iter_drop"]
        );
        assert_eq!(state.user_cr3, 0x0000_0009_8765_4000);
        assert_eq!(state.kernel_cr3, 0x0000_0009_8765_4000);
        assert_eq!(
            state.modules_list,
            HashMap::from([
                (
                    b"preexisting_unseen.sys".to_vec(),
                    KernelModule {
                        base: 0x0100_0000,
                        size: 0x1000,
                        exports: HashMap::from([(b"PreSym".to_vec(), 0x0100_00AA)]),
                    },
                ),
                (
                    b"committed.sys".to_vec(),
                    KernelModule {
                        base: 0x0200_5000,
                        size: 0x2000,
                        exports: HashMap::from([(b"CommittedSym".to_vec(), 0x0200_6110)]),
                    },
                ),
            ])
        );

        let events_second = RefCell::new(Vec::new());
        let second_rows: [SnapshotRow<'_, '_>; 2] = [
            (
                b"committed_brand_new.sys",
                0x0300_0000,
                0x1500,
                Some(brand_new_img.as_slice()),
            ),
            (
                b"unyielded_second.sys",
                0x0350_0000,
                0x1000,
                Some(unyielded_img.as_slice()),
            ),
        ];
        let caught_second = catch_unwind(AssertUnwindSafe(|| {
            state.refresh_from_images(Some(PanickingSnapshotIter {
                rows: &second_rows,
                index: 0,
                panic_at: 1,
                panicked: false,
                panic_code: 0x252B,
                events: &events_second,
            }));
        }));

        let Err(payload_second) = caught_second else {
            panic!("expected second panicking snapshot iterator to unwind");
        };
        assert_eq!(
            payload_second.downcast_ref::<SnapshotIterPanic>(),
            Some(&SnapshotIterPanic(0x252B))
        );
        assert_eq!(
            events_second.borrow().as_slice(),
            &["iter_yield", "iter_panic", "iter_drop"]
        );
        assert_eq!(state.user_cr3, 0x0000_0009_8765_4000);
        assert_eq!(state.kernel_cr3, 0x0000_0009_8765_4000);
        assert_eq!(
            state.modules_list,
            HashMap::from([
                (
                    b"preexisting_unseen.sys".to_vec(),
                    KernelModule {
                        base: 0x0100_0000,
                        size: 0x1000,
                        exports: HashMap::from([(b"PreSym".to_vec(), 0x0100_00AA)]),
                    },
                ),
                (
                    b"committed.sys".to_vec(),
                    KernelModule {
                        base: 0x0200_5000,
                        size: 0x2000,
                        exports: HashMap::from([(b"CommittedSym".to_vec(), 0x0200_6110)]),
                    },
                ),
                (
                    b"committed_brand_new.sys".to_vec(),
                    KernelModule {
                        base: 0x0300_0000,
                        size: 0x1500,
                        exports: HashMap::from([(b"BrandNewSym".to_vec(), 0x0300_1220)]),
                    },
                ),
            ])
        );

        let followup_rows: [SnapshotRow<'_, '_>; 1] = [(
            b"followup.sys",
            0x0400_0000,
            0x3000,
            Some(followup_img.as_slice()),
        )];
        state.refresh_from_images(Some(followup_rows));

        assert_eq!(state.user_cr3, 0x0000_0009_8765_4000);
        assert_eq!(state.kernel_cr3, 0x0000_0009_8765_4000);
        assert_eq!(
            state.modules_list,
            HashMap::from([(
                b"followup.sys".to_vec(),
                KernelModule {
                    base: 0x0400_0000,
                    size: 0x3000,
                    exports: HashMap::from([(b"FollowupSym".to_vec(), 0x0400_1330)]),
                },
            )])
        );
    }
}

#[cfg(test)]
mod sys_kernel_tests {
    use core::cell::RefCell;
    use core::ffi::c_void;
    use core::mem::size_of;
    use std::collections::HashMap;

    use crate::nt::kernel_module::{KernelModules, RawKernelModule};

    use super::{
        KERNEL_CR3_UNAVAILABLE_ERR, KernelModule, KernelState, NTOSKRNL_UNAVAILABLE_ERR,
    };

    const DOS_MAGIC: u16 = 0x5A4D;
    const NT_SIGNATURE: u32 = 0x0000_4550;
    const MACHINE_X64: u16 = 0x8664;
    const OPT_HDR_SIZE: u16 = 0x00F0;
    const OPT_HDR64_MAGIC: u16 = 0x020B;
    const LFANEW: usize = 0x80;
    const IMAGE_SIZE: usize = 0x2000;
    const RDATA_RVA: u32 = 0x1000;
    const RDATA_SIZE: u32 = 0x1000;
    const EXPORT_DIR_RVA: u32 = 0x1000;
    const EXPORT_DIR_SIZE: u32 = 0x0100;
    const FORWARDER_RVA: u32 = 0x1040;
    const TABLES_RVA: usize = 0x1100;

    #[derive(Clone, Copy)]
    enum MappedExport {
        Ordinary(u32),
        Forwarded,
    }

    fn write_u16_le(buf: &mut [u8], off: usize, val: u16) {
        buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
    }

    fn write_u32_le(buf: &mut [u8], off: usize, val: u32) {
        buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn write_i32_le(buf: &mut [u8], off: usize, val: i32) {
        buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn build_mapped_pe_image(exports: &[(&[u8], MappedExport)]) -> Vec<u8> {
        let mut buf = vec![0u8; IMAGE_SIZE];
        write_u16_le(&mut buf, 0x00, DOS_MAGIC);
        write_i32_le(&mut buf, 0x3C, LFANEW as i32);

        write_u32_le(&mut buf, LFANEW, NT_SIGNATURE);
        write_u16_le(&mut buf, LFANEW + 0x04, MACHINE_X64);
        write_u16_le(&mut buf, LFANEW + 0x06, 1);
        write_u16_le(&mut buf, LFANEW + 0x14, OPT_HDR_SIZE);
        write_u16_le(&mut buf, LFANEW + 0x18, OPT_HDR64_MAGIC);
        write_u32_le(&mut buf, LFANEW + 0x50, IMAGE_SIZE as u32);
        write_u32_le(&mut buf, LFANEW + 0x54, 0x0400);
        write_u32_le(&mut buf, LFANEW + 0x84, 16);

        let sec_off = LFANEW + 0x18 + usize::from(OPT_HDR_SIZE);
        buf[sec_off..sec_off + 8].copy_from_slice(b".rdata\0\0");
        write_u32_le(&mut buf, sec_off + 0x08, RDATA_SIZE);
        write_u32_le(&mut buf, sec_off + 0x0C, RDATA_RVA);
        write_u32_le(&mut buf, sec_off + 0x10, RDATA_SIZE);
        write_u32_le(&mut buf, sec_off + 0x14, RDATA_RVA);
        write_u32_le(&mut buf, sec_off + 0x24, 0x4000_0040);

        if !exports.is_empty() {
            write_u32_le(&mut buf, LFANEW + 0x88, EXPORT_DIR_RVA);
            write_u32_le(&mut buf, LFANEW + 0x8C, EXPORT_DIR_SIZE);

            let fwd = b"NTDLL.Fwd\0";
            let fwd_off = FORWARDER_RVA as usize;
            buf[fwd_off..fwd_off + fwd.len()].copy_from_slice(fwd);

            let count = exports.len();
            let funcs_rva = TABLES_RVA;
            let names_rva = funcs_rva + count * 4;
            let ords_rva = names_rva + count * 4;
            let mut str_cursor = ords_rva + count * 2;

            let dir_off = EXPORT_DIR_RVA as usize;
            write_u32_le(&mut buf, dir_off + 0x10, 1);
            write_u32_le(&mut buf, dir_off + 0x14, count as u32);
            write_u32_le(&mut buf, dir_off + 0x18, count as u32);
            write_u32_le(&mut buf, dir_off + 0x1C, funcs_rva as u32);
            write_u32_le(&mut buf, dir_off + 0x20, names_rva as u32);
            write_u32_le(&mut buf, dir_off + 0x24, ords_rva as u32);

            for (idx, &(name, spec)) in exports.iter().enumerate() {
                assert!(!name.contains(&0));
                let func_rva = match spec {
                    MappedExport::Ordinary(rva) => {
                        assert!(rva < EXPORT_DIR_RVA || rva >= EXPORT_DIR_RVA + EXPORT_DIR_SIZE);
                        rva
                    }
                    MappedExport::Forwarded => FORWARDER_RVA,
                };
                write_u32_le(&mut buf, funcs_rva + idx * 4, func_rva);
                assert!(str_cursor + name.len() + 1 <= IMAGE_SIZE);
                buf[str_cursor..str_cursor + name.len()].copy_from_slice(name);
                buf[str_cursor + name.len()] = 0;
                write_u32_le(&mut buf, names_rva + idx * 4, str_cursor as u32);
                write_u16_le(&mut buf, ords_rva + idx * 2, idx as u16);
                str_cursor += name.len() + 1;
            }
        }

        buf
    }

    fn build_kernel_modules(entries: &[(&[u8], u64, u32)]) -> KernelModules {
        let rec_size = size_of::<RawKernelModule>();
        let total_bytes = 8 + entries.len() * rec_size;
        assert_eq!(total_bytes % 8, 0);
        let mut words = vec![0u64; total_bytes / 8];
        let base_ptr = words.as_mut_ptr().cast::<u8>();
        // SAFETY: `words` owns `total_bytes` 8-byte-aligned initialized bytes.
        unsafe {
            let count_bytes = (entries.len() as u32).to_le_bytes();
            core::ptr::copy_nonoverlapping(count_bytes.as_ptr(), base_ptr, 4);
            let mod_dst = base_ptr.add(8).cast::<RawKernelModule>();
            for (idx, &(name, base, size)) in entries.iter().enumerate() {
                assert!(name.len() < 256);
                let mut raw = RawKernelModule {
                    section: core::ptr::null_mut(),
                    mapped_base: core::ptr::null_mut(),
                    image_base: core::ptr::without_provenance_mut::<c_void>(base as usize),
                    image_size: size,
                    flags: 0,
                    load_order_index: idx as u16,
                    init_order_index: idx as u16,
                    load_count: 1,
                    offset_to_file_name: 0,
                    full_path: [0u8; 256],
                };
                raw.full_path[..name.len()].copy_from_slice(name);
                mod_dst.add(idx).write(raw);
            }
        }
        KernelModules::from_raw_buffer(words)
    }

    fn read_from_images(images: &[(u64, &[u8])], va: u64, out: &mut [u8]) -> bool {
        for &(base, bytes) in images {
            let Some(off_u64) = va.checked_sub(base) else {
                continue;
            };
            let Ok(off) = usize::try_from(off_u64) else {
                continue;
            };
            let Some(end) = off.checked_add(out.len()) else {
                continue;
            };
            if end <= bytes.len() {
                out.copy_from_slice(&bytes[off..end]);
                return true;
            }
        }
        false
    }

    #[test]
    fn init_with_returns_false_on_zero_cr3_without_querying_or_logging() {
        let preserved_entry = KernelModule {
            base: 0xFFFF_F800_0100_0000,
            size: 0x2000,
            exports: HashMap::from([(b"KeBugCheck".to_vec(), 0xFFFF_F800_0100_1800)]),
        };
        let mut state = KernelState {
            user_cr3: 0x0000_0000_001A_D000,
            kernel_cr3: 0x0000_0000_001A_D000,
            modules_list: HashMap::from([(b"ntoskrnl.exe".to_vec(), preserved_entry.clone())]),
        };

        let events = RefCell::new(Vec::<&'static str>::new());
        let ok = state.init_with_logger(
            || {
                events.borrow_mut().push("get_cr3");
                0
            },
            || {
                events.borrow_mut().push("snapshot");
                panic!("snapshot_modules must not run when user_cr3 == 0");
            },
            |_, _| {
                events.borrow_mut().push("read_virt");
                panic!("read_virt must not run when user_cr3 == 0");
            },
            |_| {
                events.borrow_mut().push("log_err");
                panic!("log_err must not run when user_cr3 == 0");
            },
        );

        assert!(!ok);
        assert_eq!(state.user_cr3, 0);
        assert_eq!(state.kernel_cr3, 0);
        assert_eq!(*events.borrow(), vec!["get_cr3"]);
        assert_eq!(state.nt(), Some(&preserved_entry));

        let mut fresh = KernelState::new();
        assert!(!fresh.init_with(
            || 0,
            || panic!("snapshot_modules must not run when user_cr3 == 0"),
            |_, _| panic!("read_virt must not run when user_cr3 == 0"),
        ));
        assert_eq!(fresh.user_cr3, 0);
        assert_eq!(fresh.kernel_cr3, 0);
        assert!(fresh.modules_list.is_empty());
    }

    #[test]
    fn init_with_fails_and_logs_exact_message_when_ntoskrnl_missing_or_unreadable() {
        let hal_base = 0xFFFF_F800_0200_0000u64;
        let nt_base = 0xFFFF_F800_0100_0000u64;
        let hal_img =
            build_mapped_pe_image(&[(b"HalInit", MappedExport::Ordinary(0x1800))]);

        // Case A: snapshot contains only hal.dll (no ntoskrnl.exe).
        let mut state = KernelState::new();
        let logged = RefCell::new(Vec::<String>::new());
        let ok = state.init_with_logger(
            || 0x0000_0000_001A_D000,
            || build_kernel_modules(&[(b"hal.dll", hal_base, IMAGE_SIZE as u32)]),
            |va, out| read_from_images(&[(hal_base, hal_img.as_slice())], va, out),
            |msg| logged.borrow_mut().push(msg.to_owned()),
        );
        assert!(!ok);
        assert_eq!(state.user_cr3, 0x0000_0000_001A_D000);
        assert_eq!(state.kernel_cr3, 0);
        assert!(state.nt().is_none());
        assert_eq!(*logged.borrow(), vec![NTOSKRNL_UNAVAILABLE_ERR.to_owned()]);

        // Case B: ntoskrnl.exe is present in snapshot, but reading its image fails.
        let mut state_unreadable = KernelState::new();
        logged.borrow_mut().clear();
        let ok_unreadable = state_unreadable.init_with_logger(
            || 0x0000_0000_002B_E000,
            || build_kernel_modules(&[(b"ntoskrnl.exe", nt_base, IMAGE_SIZE as u32)]),
            |_, _| false,
            |msg| logged.borrow_mut().push(msg.to_owned()),
        );
        assert!(!ok_unreadable);
        assert_eq!(state_unreadable.user_cr3, 0x0000_0000_002B_E000);
        assert_eq!(state_unreadable.kernel_cr3, 0x0000_0000_002B_E000);
        assert!(state_unreadable.nt().is_none());
        assert_eq!(*logged.borrow(), vec![NTOSKRNL_UNAVAILABLE_ERR.to_owned()]);

        // Case C: unavailable empty snapshot on fresh state fails via public init_with.
        let mut fresh = KernelState::new();
        assert!(!fresh.init_with(
            || 0x0000_0000_003C_F000,
            || KernelModules::from_raw_buffer(Vec::new()),
            |_, _| panic!("read_virt must not run for unavailable snapshot"),
        ));
        assert_eq!(fresh.user_cr3, 0x0000_0000_003C_F000);
        assert_eq!(fresh.kernel_cr3, 0);
        assert!(fresh.nt().is_none());
    }

    #[test]
    fn init_with_succeeds_with_ntoskrnl_exports_and_skips_forwarded() {
        let nt_base = 0xFFFF_F800_0100_0000u64;
        let acpi_base = 0xFFFF_F800_0400_0000u64;
        let nt_img = build_mapped_pe_image(&[
            (b"NtClose", MappedExport::Ordinary(0x1810)),
            (b"RtlForwarded", MappedExport::Forwarded),
            (b"NtClose", MappedExport::Ordinary(0x1990)),
            (b"Raw\xffSym", MappedExport::Ordinary(0x1820)),
        ]);
        let acpi_img =
            build_mapped_pe_image(&[(b"AcpiInit", MappedExport::Ordinary(0x1850))]);

        let mut state = KernelState::new();
        let ok = state.init_with(
            || 0x0000_0001_001A_D000,
            || {
                build_kernel_modules(&[
                    (b"ntoskrnl.exe", nt_base, IMAGE_SIZE as u32),
                    (b"acpi.sys", acpi_base, IMAGE_SIZE as u32),
                ])
            },
            |va, out| {
                read_from_images(
                    &[
                        (nt_base, nt_img.as_slice()),
                        (acpi_base, acpi_img.as_slice()),
                    ],
                    va,
                    out,
                )
            },
        );

        assert!(ok);
        assert_eq!(state.user_cr3, 0x0000_0001_001A_D000);
        assert_eq!(state.kernel_cr3, 0x0000_0001_001A_D000);
        assert!(!state.is_kva_split());
        assert_eq!(state.modules_list.len(), 2);

        let nt = state.nt().expect("ntoskrnl.exe must be cached");
        assert_eq!(nt.base, nt_base);
        assert_eq!(nt.size, IMAGE_SIZE as u32);
        assert_eq!(
            nt.exports,
            HashMap::from([
                (b"NtClose".to_vec(), nt_base + 0x1810),
                (b"Raw\xffSym".to_vec(), nt_base + 0x1820),
            ])
        );

        let acpi = state
            .modules_list
            .get(b"acpi.sys".as_slice())
            .expect("acpi.sys must be cached");
        assert_eq!(
            acpi.exports,
            HashMap::from([(b"AcpiInit".to_vec(), acpi_base + 0x1850)])
        );
    }

    #[test]
    fn parse_modules_with_cache_hit_change_redump_prune_and_empty_snapshot_preservation() {
        let nt_base = 0xFFFF_F800_1000_0000u64;
        let same_base = 0xFFFF_F800_2000_0000u64;
        let unload_base = 0xFFFF_F800_3000_0000u64;
        let new_base = 0xFFFF_F800_4000_0000u64;

        let nt_img_v1 =
            build_mapped_pe_image(&[(b"NtV1", MappedExport::Ordinary(0x1800))]);
        let nt_img_v2 =
            build_mapped_pe_image(&[(b"NtV2", MappedExport::Ordinary(0x1840))]);
        let same_img =
            build_mapped_pe_image(&[(b"SameOrig", MappedExport::Ordinary(0x1810))]);
        let unload_img =
            build_mapped_pe_image(&[(b"UnloadSym", MappedExport::Ordinary(0x1820))]);
        let new_img =
            build_mapped_pe_image(&[(b"BrandNew", MappedExport::Ordinary(0x1830))]);

        let mut state = KernelState::new();
        state.user_cr3 = 0x0000_0000_001A_D000;
        state.kernel_cr3 = 0x0000_0000_001A_D000;

        // Pass 1: initial populate; base == 0 entry is skipped without reading.
        let mut reads_pass1 = Vec::new();
        state.parse_modules_with(
            || {
                build_kernel_modules(&[
                    (b"zero_base.sys", 0, 0x1000),
                    (b"ntoskrnl.exe", nt_base, 0x2000),
                    (b"keep_same.sys", same_base, 0x2000),
                    (b"will_unload.sys", unload_base, 0x2000),
                ])
            },
            |va, out| {
                reads_pass1.push((va, out.len()));
                read_from_images(
                    &[
                        (nt_base, nt_img_v1.as_slice()),
                        (same_base, same_img.as_slice()),
                        (unload_base, unload_img.as_slice()),
                    ],
                    va,
                    out,
                )
            },
        );

        assert!(!state.modules_list.contains_key(b"zero_base.sys".as_slice()));
        assert_eq!(state.modules_list.len(), 3);
        assert!(reads_pass1.iter().any(|&(va, _)| va == same_base));

        // Pass 2: keep_same.sys unchanged -> MUST NOT re-dump; ntoskrnl.exe size changed ->
        // re-dumps; brand_new.sys added; will_unload.sys omitted -> pruned.
        let mut reads_pass2 = Vec::new();
        state.parse_modules_with(
            || {
                build_kernel_modules(&[
                    (b"keep_same.sys", same_base, 0x2000),
                    (b"ntoskrnl.exe", nt_base, 0x3000),
                    (b"brand_new.sys", new_base, 0x2000),
                ])
            },
            |va, out| {
                reads_pass2.push((va, out.len()));
                assert!(
                    va < same_base || va >= same_base + IMAGE_SIZE as u64,
                    "unchanged module keep_same.sys must not be re-dumped"
                );
                read_from_images(
                    &[
                        (nt_base, nt_img_v2.as_slice()),
                        (new_base, new_img.as_slice()),
                    ],
                    va,
                    out,
                )
            },
        );

        assert!(!reads_pass2.iter().any(|&(va, _)| va == same_base));
        assert!(reads_pass2.iter().any(|&(va, _)| va == nt_base));
        assert!(reads_pass2.iter().any(|&(va, _)| va == new_base));
        assert_eq!(state.modules_list.len(), 3);
        assert!(!state.modules_list.contains_key(b"will_unload.sys".as_slice()));
        assert_eq!(
            state.nt().expect("ntoskrnl.exe cached").exports,
            HashMap::from([(b"NtV2".to_vec(), nt_base + 0x1840)])
        );
        assert_eq!(state.nt().expect("ntoskrnl.exe cached").size, 0x3000);
        assert_eq!(
            state
                .modules_list
                .get(b"keep_same.sys".as_slice())
                .expect("keep_same.sys retained")
                .exports,
            HashMap::from([(b"SameOrig".to_vec(), same_base + 0x1810)])
        );
        assert_eq!(
            state
                .modules_list
                .get(b"brand_new.sys".as_slice())
                .expect("brand_new.sys added")
                .exports,
            HashMap::from([(b"BrandNew".to_vec(), new_base + 0x1830)])
        );

        // Pass 3: unavailable snapshot (`is_empty() == true`) preserves cache untouched.
        let saved_before_empty = state.modules_list.clone();
        state.parse_modules_with(
            || KernelModules::from_raw_buffer(Vec::new()),
            |_, _| panic!("unavailable snapshot must not call read_virt"),
        );
        assert_eq!(state.modules_list, saved_before_empty);

        // Pass 4: available zero-count snapshot (`!is_empty() && count() == 0`) prunes all.
        state.parse_modules_with(
            || KernelModules::from_raw_buffer(vec![0u64]),
            |_, _| panic!("zero-count snapshot must not call read_virt"),
        );
        assert!(state.modules_list.is_empty());
        assert_eq!(state.user_cr3, 0x0000_0000_001A_D000);
        assert_eq!(state.kernel_cr3, 0x0000_0000_001A_D000);
    }

    #[test]
    fn read_and_write_bytes_core_forwards_cr3_addresses_lengths_and_empty_short_circuit() {
        let mut state = KernelState::new();
        state.user_cr3 = 0x0000_0000_001A_D000;
        state.kernel_cr3 = 0x0000_0000_004D_F000;
        assert!(state.is_kva_split());
        let target_cr3 = 0x0000_0000_002B_E000;
        let target_va = 0xFFFF_F800_1234_5678u64;

        // Empty slices return true immediately without calling virt_copy.
        assert!(state.read_bytes_with(target_va, &mut [], target_cr3, |_, _, _, _, _| {
            panic!("empty read_bytes must not invoke virt_copy");
        }));
        assert!(state.read_bytes_curr_with(target_va, &mut [], |_, _, _, _, _| {
            panic!("empty read_bytes_curr must not invoke virt_copy");
        }));
        assert!(state.write_bytes_with(target_va, &[], target_cr3, |_, _, _, _, _| {
            panic!("empty write_bytes must not invoke virt_copy");
        }));
        assert!(state.write_bytes_curr_with(target_va, &[], |_, _, _, _, _| {
            panic!("empty write_bytes_curr must not invoke virt_copy");
        }));

        // Nonempty read_bytes forwards (target_cr3, target_va, user_cr3, dst_va, len)
        // and writes back through exposed provenance.
        let mut dst = [0xAAu8; 6];
        let expected_dst_addr = dst.as_ptr().addr() as u64;
        let payload = [0x10u8, 0x20, 0x30, 0x40, 0x50, 0x60];
        let mut observed_read = None;
        let ok = state.read_bytes_with(
            target_va,
            &mut dst,
            target_cr3,
            |sc, sv, dc, dv, sz| {
                observed_read = Some((sc, sv, dc, dv, sz));
                let ptr = core::ptr::with_exposed_provenance_mut::<u8>(dv as usize);
                // SAFETY: `read_bytes_with` exposed writable provenance for `dst` (`sz == 6`).
                unsafe {
                    core::ptr::copy_nonoverlapping(payload.as_ptr(), ptr, sz as usize);
                }
                true
            },
        );
        assert!(ok);
        assert_eq!(
            observed_read,
            Some((target_cr3, target_va, state.user_cr3, expected_dst_addr, 6))
        );
        assert_eq!(dst, payload);

        // read_bytes_curr uses self.kernel_cr3 as src CR3 and self.user_cr3 as dst CR3.
        let mut dst_curr = [0u8; 4];
        let expected_curr_addr = dst_curr.as_ptr().addr() as u64;
        let mut observed_read_curr = None;
        let ok_curr = state.read_bytes_curr_with(target_va, &mut dst_curr, |sc, sv, dc, dv, sz| {
            observed_read_curr = Some((sc, sv, dc, dv, sz));
            false
        });
        assert!(!ok_curr);
        assert_eq!(
            observed_read_curr,
            Some((
                state.kernel_cr3,
                target_va,
                state.user_cr3,
                expected_curr_addr,
                4
            ))
        );

        // Nonempty write_bytes forwards (user_cr3, src_va, target_cr3, target_va, len)
        // and reads back exact bytes through exposed provenance.
        let src = [0xDEu8, 0xAD, 0xBE, 0xEF, 0x42];
        let expected_src_addr = src.as_ptr().addr() as u64;
        let mut copied_out = Vec::new();
        let mut observed_write = None;
        let write_ok = state.write_bytes_with(
            target_va,
            &src,
            target_cr3,
            |sc, sv, dc, dv, sz| {
                observed_write = Some((sc, sv, dc, dv, sz));
                let ptr = core::ptr::with_exposed_provenance::<u8>(sv as usize);
                // SAFETY: `write_bytes_with` exposed readable provenance for `src` (`sz == 5`).
                let slice = unsafe { core::slice::from_raw_parts(ptr, sz as usize) };
                copied_out.extend_from_slice(slice);
                true
            },
        );
        assert!(write_ok);
        assert_eq!(
            observed_write,
            Some((state.user_cr3, expected_src_addr, target_cr3, target_va, 5))
        );
        assert_eq!(copied_out, src);

        // write_bytes_curr uses self.user_cr3 as src CR3 and self.kernel_cr3 as dst CR3.
        let mut observed_write_curr = None;
        let write_curr_ok = state.write_bytes_curr_with(target_va, &src, |sc, sv, dc, dv, sz| {
            observed_write_curr = Some((sc, sv, dc, dv, sz));
            false
        });
        assert!(!write_curr_ok);
        assert_eq!(
            observed_write_curr,
            Some((
                state.user_cr3,
                expected_src_addr,
                state.kernel_cr3,
                target_va,
                5
            ))
        );
    }

    #[test]
    fn read_and_write_val_core_initializes_default_exposes_provenance_and_handles_zst() {
        let mut state = KernelState::new();
        state.user_cr3 = 0x0000_0000_001A_D000;
        state.kernel_cr3 = 0x0000_0000_005E_F000;
        let target_cr3 = 0x0000_0000_003C_F000;
        let target_va = 0xFFFF_F800_CAFE_BABEu64;

        // read_val_with pre-initializes local to T::default() (never MaybeUninit, §5 #13)
        // and returns bytes written via exposed provenance.
        let expected_u64 = 0x0123_4567_89AB_CDEFu64;
        let mut observed_read = None;
        let got: u64 = state.read_val_with(target_va, target_cr3, |sc, sv, dc, dv, sz| {
            observed_read = Some((sc, sv, dc, sz));
            let ptr = core::ptr::with_exposed_provenance_mut::<u8>(dv as usize);
            // SAFETY: `read_val_with` initialized `out = 0u64` and exposed writable provenance.
            unsafe {
                let pre = core::slice::from_raw_parts(ptr.cast_const(), sz as usize);
                assert_eq!(pre, &[0u8; 8]);
                core::ptr::copy_nonoverlapping(expected_u64.to_le_bytes().as_ptr(), ptr, 8);
            }
            true
        });
        assert_eq!(got, expected_u64);
        assert_eq!(observed_read, Some((target_cr3, target_va, state.user_cr3, 8)));

        // Failed read returns T::default().
        let failed_val: u32 = state.read_val_with(target_va, target_cr3, |_, _, _, _, _| false);
        assert_eq!(failed_val, 0u32);

        // write_val_with reads initialized bytes through exposed provenance.
        let to_write = 0xFEDC_BA98_7654_3210u64;
        let mut written_bytes = [0u8; 8];
        let mut observed_write = None;
        let wrote = state.write_val_with(
            target_va,
            &to_write,
            target_cr3,
            |sc, sv, dc, dv, sz| {
                observed_write = Some((sc, dc, dv, sz));
                let ptr = core::ptr::with_exposed_provenance::<u8>(sv as usize);
                // SAFETY: `write_val_with` exposed readable provenance for `to_write`.
                let slice = unsafe { core::slice::from_raw_parts(ptr, sz as usize) };
                written_bytes.copy_from_slice(slice);
                true
            },
        );
        assert!(wrote);
        assert_eq!(
            observed_write,
            Some((state.user_cr3, target_cr3, target_va, 8))
        );
        assert_eq!(written_bytes, to_write.to_le_bytes());

        let wrote_false = state.write_val_with(target_va, &to_write, target_cr3, |_, _, _, _, _| {
            false
        });
        assert!(!wrote_false);

        // ZST short-circuits without invoking transport.
        let zst_read: () = state.read_val_with(target_va, target_cr3, |_, _, _, _, _| {
            panic!("ZST read_val must not invoke virt_copy");
        });
        assert_eq!(zst_read, ());
        assert!(state.write_val_with(target_va, &(), target_cr3, |_, _, _, _, _| {
            panic!("ZST write_val must not invoke virt_copy");
        }));

        // Bounded native-only non-invoked function-pointer retention for public unsafe wrappers.
        #[cfg(not(miri))]
        {
            let f_init: unsafe fn(&mut KernelState) -> bool = KernelState::init;
            let f_parse: unsafe fn(&mut KernelState) = KernelState::parse_modules;
            let f_rb: unsafe fn(&KernelState, u64, &mut [u8], u64) -> bool =
                KernelState::read_bytes;
            let f_rbr: unsafe fn(&KernelState, u64, &mut [u8], u64) -> Result<(), crate::hypercall::MemOpError> =
                KernelState::read_bytes_result;
            let f_rbc: unsafe fn(&KernelState, u64, &mut [u8]) -> bool =
                KernelState::read_bytes_curr;
            let f_rbcr: unsafe fn(&KernelState, u64, &mut [u8]) -> Result<(), crate::hypercall::MemOpError> =
                KernelState::read_bytes_curr_result;
            let f_wb: unsafe fn(&KernelState, u64, &[u8], u64) -> bool = KernelState::write_bytes;
            let f_wbc: unsafe fn(&KernelState, u64, &[u8]) -> bool =
                KernelState::write_bytes_curr;
            let f_rv: unsafe fn(&KernelState, u64, u64) -> u64 = KernelState::read_val::<u64>;
            let f_wv: unsafe fn(&KernelState, u64, &u64, u64) -> bool =
                KernelState::write_val::<u64>;

            let ptrs: [*const (); 10] = [
                f_init as *const (),
                f_parse as *const (),
                f_rb as *const (),
                f_rbr as *const (),
                f_rbc as *const (),
                f_rbcr as *const (),
                f_wb as *const (),
                f_wbc as *const (),
                f_rv as *const (),
                f_wv as *const (),
            ];
            for ptr in ptrs {
                assert!(!core::hint::black_box(ptr).is_null());
            }
        }
    }

    #[test]
    fn init_with_split_parses_ntoskrnl_pins_self_cr3_retries_refresh_and_preserves_non_split() {
        const USER_CR3: u64 = 0x0000_0001_1111_0001;
        const STALE_KCR3: u64 = 0x0000_0000_0BAD_0000;
        const FRESH_KCR3: u64 = 0x0000_0000_001A_D000;
        const PINNED_SELF_CR3: u64 = 0x0000_0001_4455_6000;

        let nt_base = 0xFFFF_F800_0100_0000u64;
        let hal_base = 0xFFFF_F800_0200_0000u64;
        let acpi_base = 0xFFFF_F800_0300_0000u64;
        let nt_img = build_mapped_pe_image(&[(b"NtClose", MappedExport::Ordinary(0x1810))]);
        let hal_img = build_mapped_pe_image(&[(b"HalInit", MappedExport::Ordinary(0x1820))]);
        let acpi_img = build_mapped_pe_image(&[(b"AcpiInit", MappedExport::Ordinary(0x1830))]);

        // 1. Split CR3 with stale bootstrap CR3 -> retries ONCE with refresh=true -> parses
        //    ntoskrnl.exe under FRESH_KCR3 -> pins self_proc.cr3 -> parses remaining modules
        //    under PINNED_SELF_CR3 without re-dumping ntoskrnl.exe.
        let mut state = KernelState::new();
        let acquire_calls = RefCell::new(Vec::<(u64, bool)>::new());
        let read_calls = RefCell::new(Vec::<(u64, u64)>::new());
        let pin_saw = RefCell::new(None::<(u64, u64, bool)>);

        let ok = state.init_with_split(
            || USER_CR3,
            |probe_va, refresh| {
                acquire_calls.borrow_mut().push((probe_va, refresh));
                if !refresh {
                    Some(STALE_KCR3)
                } else {
                    Some(FRESH_KCR3)
                }
            },
            || {
                build_kernel_modules(&[
                    (b"hal.dll", hal_base, IMAGE_SIZE as u32),
                    (b"ntoskrnl.exe", nt_base, IMAGE_SIZE as u32),
                    (b"acpi.sys", acpi_base, IMAGE_SIZE as u32),
                ])
            },
            |cr3, va, out| {
                read_calls.borrow_mut().push((cr3, va));
                if cr3 == STALE_KCR3 {
                    return false;
                }
                read_from_images(
                    &[
                        (nt_base, nt_img.as_slice()),
                        (hal_base, hal_img.as_slice()),
                        (acpi_base, acpi_img.as_slice()),
                    ],
                    va,
                    out,
                )
            },
            |k| {
                *pin_saw.borrow_mut() = Some((k.user_cr3, k.kernel_cr3, k.nt().is_some()));
                Some(PINNED_SELF_CR3 | 0x0002) // normalized when pinned
            },
        );

        assert!(ok);
        assert_eq!(state.user_cr3, USER_CR3);
        assert_eq!(state.kernel_cr3, PINNED_SELF_CR3);
        assert!(state.is_kva_split());
        assert_eq!(
            *acquire_calls.borrow(),
            vec![(nt_base, false), (nt_base, true)]
        );
        assert_eq!(*pin_saw.borrow(), Some((USER_CR3, FRESH_KCR3, true)));
        assert_eq!(state.modules_list.len(), 3);
        assert_eq!(
            state.nt().unwrap().exports.get(b"NtClose".as_slice()),
            Some(&(nt_base + 0x1810))
        );
        assert_eq!(
            state
                .modules_list
                .get(b"hal.dll".as_slice())
                .unwrap()
                .exports
                .get(b"HalInit".as_slice()),
            Some(&(hal_base + 0x1820))
        );
        assert_eq!(
            state
                .modules_list
                .get(b"acpi.sys".as_slice())
                .unwrap()
                .exports
                .get(b"AcpiInit".as_slice()),
            Some(&(acpi_base + 0x1830))
        );

        // Verify read routing: ntoskrnl was read under STALE_KCR3 (failed) then FRESH_KCR3,
        // and hal.dll / acpi.sys were read strictly under PINNED_SELF_CR3 (never STALE/USER/FRESH).
        let reads = read_calls.borrow();
        assert!(reads.iter().any(|&(c, va)| c == STALE_KCR3 && va == nt_base));
        assert!(reads.iter().any(|&(c, va)| c == FRESH_KCR3 && va == nt_base));
        assert!(
            reads
                .iter()
                .filter(|&&(_, va)| va >= hal_base && va < hal_base + IMAGE_SIZE as u64)
                .all(|&(c, _)| c == PINNED_SELF_CR3)
        );
        assert!(
            reads
                .iter()
                .filter(|&&(_, va)| va >= acpi_base && va < acpi_base + IMAGE_SIZE as u64)
                .all(|&(c, _)| c == PINNED_SELF_CR3)
        );
        assert!(
            !reads
                .iter()
                .any(|&(c, va)| c == PINNED_SELF_CR3 && va >= nt_base && va < nt_base + IMAGE_SIZE as u64),
            "ntoskrnl.exe must not be re-dumped after initial parse"
        );

        // 2. Non-split fast path (acquired kernel_cr3 normalizes to user_cr3): skips
        //    resolve_self_cr3, preserves raw user_cr3 in kernel_cr3, and does not refresh.
        let mut non_split = KernelState::new();
        let non_split_acquires = RefCell::new(Vec::<(u64, bool)>::new());
        let ok_non_split = non_split.init_with_split(
            || USER_CR3,
            |probe_va, refresh| {
                non_split_acquires.borrow_mut().push((probe_va, refresh));
                Some(USER_CR3 & !0xFFF)
            },
            || {
                build_kernel_modules(&[
                    (b"ntoskrnl.exe", nt_base, IMAGE_SIZE as u32),
                    (b"hal.dll", hal_base, IMAGE_SIZE as u32),
                ])
            },
            |cr3, va, out| {
                assert_eq!(cr3, USER_CR3);
                read_from_images(
                    &[
                        (nt_base, nt_img.as_slice()),
                        (hal_base, hal_img.as_slice()),
                    ],
                    va,
                    out,
                )
            },
            |_| panic!("resolve_self_cr3 must not run when user_cr3 == kernel_cr3"),
        );
        assert!(ok_non_split);
        assert_eq!(non_split.user_cr3, USER_CR3);
        assert_eq!(non_split.kernel_cr3, USER_CR3);
        assert!(!non_split.is_kva_split());
        assert_eq!(*non_split_acquires.borrow(), vec![(nt_base, false)]);
        assert_eq!(non_split.modules_list.len(), 2);

        // 3. Failure when acquire_kernel_cr3 returns None logs KERNEL_CR3_UNAVAILABLE_ERR.
        let mut fail_acquire = KernelState::new();
        let logged = RefCell::new(Vec::<String>::new());
        let ok_fail_acq = fail_acquire.init_with_split_logger(
            || USER_CR3,
            |probe_va, refresh| {
                assert_eq!(probe_va, nt_base);
                assert!(!refresh);
                None
            },
            || build_kernel_modules(&[(b"ntoskrnl.exe", nt_base, IMAGE_SIZE as u32)]),
            |_, _, _| panic!("read_virt must not run when kernel_cr3 acquisition fails"),
            |_| panic!("resolve_self_cr3 must not run when kernel_cr3 acquisition fails"),
            |msg| logged.borrow_mut().push(msg.to_owned()),
        );
        assert!(!ok_fail_acq);
        assert_eq!(fail_acquire.user_cr3, USER_CR3);
        assert_eq!(fail_acquire.kernel_cr3, 0);
        assert_eq!(*logged.borrow(), vec![KERNEL_CR3_UNAVAILABLE_ERR.to_owned()]);

        // 4. Failure when both initial and refresh ntoskrnl dumps fail retries only once.
        let mut fail_refresh = KernelState::new();
        let refresh_acquires = RefCell::new(Vec::<bool>::new());
        logged.borrow_mut().clear();
        let ok_fail_ref = fail_refresh.init_with_split_logger(
            || USER_CR3,
            |_, refresh| {
                refresh_acquires.borrow_mut().push(refresh);
                Some(if refresh { FRESH_KCR3 } else { STALE_KCR3 })
            },
            || build_kernel_modules(&[(b"ntoskrnl.exe", nt_base, IMAGE_SIZE as u32)]),
            |_, _, _| false,
            |_| panic!("resolve_self_cr3 must not run when ntoskrnl dump fails"),
            |msg| logged.borrow_mut().push(msg.to_owned()),
        );
        assert!(!ok_fail_ref);
        assert_eq!(*refresh_acquires.borrow(), vec![false, true]);
        assert_eq!(*logged.borrow(), vec![NTOSKRNL_UNAVAILABLE_ERR.to_owned()]);
    }

    #[test]
    fn read_bytes_result_and_read_bytes_curr_result_propagate_mem_op_error_and_success() {
        use shared::hypercall::{HcMemStatus, MemOpRequest, MemOpResponse};

        use crate::hypercall::test_transport::with_mock_transport;
        use crate::hypercall::{MemOpError, MemOpErrorKind, with_test_key};
        use crate::nt::alloc::test_backend::{SyntheticModel, with_synthetic_backend};

        const TEST_KEY: u64 = 0x0000_B4E1_92D3_47A5;
        const USER_CR3: u64 = 0x0000_0001_1111_0000;
        const KERNEL_CR3: u64 = 0x0000_0002_2222_0000;
        const OTHER_CR3: u64 = 0x0000_0003_3333_0000;
        const TARGET_VA: u64 = 0xFFFF_F800_10FC_6AF0;

        let mut state = KernelState::new();
        state.user_cr3 = USER_CR3;
        state.kernel_cr3 = KERNEL_CR3;

        let model = SyntheticModel::new();
        let expected_payload = 0xFFFF_C000_0010_0000u64.to_le_bytes();

        with_synthetic_backend(201, None, &model, || {
            with_test_key(Some(TEST_KEY), || {
                // 1. Empty slice short-circuits with Ok(()) and zero dispatches.
                with_mock_transport(
                    |_params| panic!("empty read_bytes*_result must not dispatch"),
                    || {
                        assert_eq!(
                            unsafe { state.read_bytes_result(TARGET_VA, &mut [], OTHER_CR3) },
                            Ok(())
                        );
                        assert_eq!(
                            unsafe { state.read_bytes_curr_result(TARGET_VA, &mut []) },
                            Ok(())
                        );
                    },
                );

                // 2. Successful read routes exact CR3 and copies bytes for both result and bool wrappers.
                let seen_cr3s = RefCell::new(Vec::<u64>::new());
                with_mock_transport(
                    |params| {
                        let req = MemOpRequest::from_args(unsafe { (*params).args });
                        seen_cr3s.borrow_mut().push(req.target_cr3);
                        assert_eq!(req.target_addr, TARGET_VA);
                        assert_eq!(req.len, 8);
                        let dst: *mut u8 =
                            core::ptr::with_exposed_provenance_mut(req.buf_va as usize);
                        unsafe {
                            core::ptr::copy_nonoverlapping(expected_payload.as_ptr(), dst, 8);
                        }
                        MemOpResponse::new(HcMemStatus::Ok, 8).raw()
                    },
                    || {
                        let mut out_a = [0u8; 8];
                        assert_eq!(
                            unsafe { state.read_bytes_result(TARGET_VA, &mut out_a, OTHER_CR3) },
                            Ok(())
                        );
                        assert_eq!(out_a, expected_payload);

                        let mut out_b = [0u8; 8];
                        assert_eq!(
                            unsafe { state.read_bytes_curr_result(TARGET_VA, &mut out_b) },
                            Ok(())
                        );
                        assert_eq!(out_b, expected_payload);

                        let mut out_c = [0u8; 8];
                        assert!(unsafe { state.read_bytes_curr(TARGET_VA, &mut out_c) });
                        assert_eq!(out_c, expected_payload);
                    },
                );
                assert_eq!(*seen_cr3s.borrow(), vec![OTHER_CR3, KERNEL_CR3, KERNEL_CR3]);

                // 3. TargetTranslationFailed propagates exact MemOpError while bool wrapper returns false.
                let ttf_resp = MemOpResponse::new(HcMemStatus::TargetTranslationFailed, 3);
                with_mock_transport(
                    |_params| ttf_resp.raw(),
                    || {
                        let mut out = [0u8; 8];
                        let err = unsafe { state.read_bytes_curr_result(TARGET_VA, &mut out) }
                            .expect_err("TargetTranslationFailed must return Err");
                        assert_eq!(
                            err,
                            MemOpError {
                                kind: MemOpErrorKind::HypervisorStatus(
                                    HcMemStatus::TargetTranslationFailed
                                ),
                                status: Some(HcMemStatus::TargetTranslationFailed),
                                raw_response: ttf_resp,
                                bytes_transferred: 3,
                            }
                        );
                        assert!(!unsafe { state.read_bytes_curr(TARGET_VA, &mut out) });
                        assert!(!unsafe { state.read_bytes(TARGET_VA, &mut out, OTHER_CR3) });
                    },
                );

                // 4. Unacknowledged leaf-0 response propagates AttachmentNotPresent.
                with_mock_transport(
                    |_params| 0x0000_0000_0000_0016,
                    || {
                        let mut out = [0u8; 8];
                        let err = unsafe { state.read_bytes_result(TARGET_VA, &mut out, OTHER_CR3) }
                            .expect_err("unacked response must return Err");
                        assert!(err.is_attachment_not_present());
                        assert_eq!(err.kind, MemOpErrorKind::AttachmentNotPresent);
                        assert_eq!(err.status, None);
                        assert_eq!(err.raw_response, MemOpResponse::from_raw(0x16));
                        assert_eq!(err.bytes_transferred, 0);
                    },
                );
            });
        });
        assert_eq!(model.live_count(), 0);
    }
}
